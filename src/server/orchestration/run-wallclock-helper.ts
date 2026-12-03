/**
 * C2-B run wall-clock + board-reset + bounded planner-stage retry helpers.
 *
 * Extracted from `execution.ts` / `exec-recon-planner.ts` so the per-run wall-clock resolver, its
 * persisted `run.wall_clock_budget` event, the terminal-assignment board roster reset, and the
 * bounded `seedInvariants` retry ledger each live behind one authoritative primitive.
 */
import { isTerminalRunStatus } from '../run-status.ts'
import { PLANNER_STAGE_RETRY_DEFAULTS, resolveRunWallClockBudget } from '../run-safety-budgets.ts'
import type { Run, Store } from '../store.ts'

type EmitEvent = (runId: string, kind: string, message: string, detail?: Record<string, unknown>) => void

/** Bounded, single-line error summary for structured telemetry detail. */
function errorSummary(err: unknown, max = 200): string {
  return (err instanceof Error ? err.message : String(err)).slice(0, max)
}

/** Host-level wall-clock options merged into `ExecutionOptions`. */
export interface ExecutionWallClockOptions {
  /**
   * Operator-requested run duration floor (CLI `--timeout-sec`): `max(scaled, requested)` clamped to a finite 3h
   * ceiling. Unlike `maxDurationMs` it never shortens a run below the workload-scaled budget.
   */
  requestedMaxDurationMs?: number
}

export interface RunWallClockHost {
  storage: Pick<Store, 'client' | 'run'>
  approvedHostCount(run: Run): number
  mountedRepoCount(projectId: string): number
  event: EmitEvent
}

/**
 * Single authoritative per-run wall-clock reader. Precedence: an explicit per-run `maxDurationMs`
 * on the row object > the per-run memo (restored from the persisted `run.wall_clock_budget` event
 * after restart) > `resolveRunWallClockBudget` scaled by approved hosts, mounted repos, and USD
 * budget (explicit `ExecutionOptions.maxDurationMs` and `KOVO_MAX_DURATION_MS` still win inside the
 * resolver). Resolution is persisted once per run, only after scope approval (an unapproved run has
 * no workload to scale by yet).
 */
export class RunWallClockBudgets {
  /** Host-level default (explicit option > `KOVO_MAX_DURATION_MS` > base). */
  readonly defaultMs: number
  private readonly explicitMs?: number
  private readonly requestedMs?: number
  private readonly memo = new Map<string, number>()
  private readonly host: RunWallClockHost

  constructor(host: RunWallClockHost, optionMaxDurationMs?: unknown, optionRequestedMaxDurationMs?: unknown) {
    this.host = host
    const explicit = Number(optionMaxDurationMs)
    this.explicitMs = Number.isFinite(explicit) && explicit > 0 ? explicit : undefined
    const requested = Number(optionRequestedMaxDurationMs)
    this.requestedMs = Number.isFinite(requested) && requested > 0 ? requested : undefined
    this.defaultMs = resolveRunWallClockBudget({ explicitMs: this.explicitMs, requestedMaxDurationMs: this.requestedMs }).ms
  }

  resolve(run?: { id: string; maxDurationMs?: number } | null): number {
    if (!run) return this.defaultMs
    const onRow = Number(run.maxDurationMs)
    if (Number.isFinite(onRow) && onRow > 0) return onRow
    const cached = this.memo.get(run.id) ?? this.restore(run.id)
    if (cached !== undefined) return cached
    let full: Run
    try { full = 'candidates' in run && 'projectId' in run ? run as Run : this.host.storage.run(run.id) } catch { return this.defaultMs }
    const approvedHosts = this.host.approvedHostCount(full)
    const mountedRepos = this.host.mountedRepoCount(full.projectId)
    const resolved = resolveRunWallClockBudget({ budgetUsd: full.budgetUsd, approvedHosts, mountedRepos, explicitMs: this.explicitMs, requestedMaxDurationMs: this.requestedMs })
    if (approvedHosts === 0) return resolved.ms
    this.memo.set(run.id, resolved.ms)
    this.host.event(
      run.id,
      'run.wall_clock_budget',
      `Run wall-clock budget ${Math.round(resolved.ms / 60_000)}m (${resolved.source}; ${approvedHosts} host(s), ${mountedRepos} repo(s), $${full.budgetUsd}).`,
      {
        maxDurationMs: resolved.ms, source: resolved.source, scaledMs: resolved.scaledMs, hardMaxMs: resolved.hardMaxMs,
        clamped: resolved.clamped, approvedHosts, mountedRepos, budgetUsd: full.budgetUsd,
      },
    )
    return resolved.ms
  }

  dispose(runId: string): void {
    this.memo.delete(runId)
  }

  private restore(runId: string): number | undefined {
    try {
      const row = this.host.storage.client.prepare(
        `SELECT detail FROM events WHERE run_id = ? AND kind = 'run.wall_clock_budget' ORDER BY id DESC LIMIT 1`,
      ).get(runId) as { detail?: string } | undefined
      const persisted = row?.detail ? Number((JSON.parse(row.detail) as { maxDurationMs?: unknown }).maxDurationMs) : NaN
      if (Number.isFinite(persisted) && persisted > 0) {
        this.memo.set(runId, persisted)
        return persisted
      }
    } catch (err) {
      this.host.event(runId, 'run.wall_clock_budget_restore_failed', 'Persisted run wall-clock budget could not be restored; re-resolving.', { error: errorSummary(err) })
    }
    return undefined
  }
}

interface BoardRoster {
  finishBoardMember(run: Run, assignmentId: string): void
  settleTerminalAssignmentMembers(run: Run, liveAssignmentIds: ReadonlySet<string>): number
}

/**
 * Wake-loop liveness pre-pass: synchronously settle roster members whose assignment is terminal with
 * no live handle, so `working_board_member_idle` is never a false positive for the liveness checker.
 */
export function settleTerminalBoardMembers(board: BoardRoster, run: Run, live: ReadonlySet<string>, event: EmitEvent): void {
  if (isTerminalRunStatus(run.status)) return
  try {
    const settled = board.settleTerminalAssignmentMembers(run, live)
    if (settled > 0) event(run.id, 'board.member.settled', `Settled ${settled} board member(s) whose assignment already ended.`, { settled })
  } catch (err) {
    event(run.id, 'board.member.settle_failed', 'Board member settle sweep failed.', { error: errorSummary(err) })
  }
}

export interface BoundedSeedHost<R, O> {
  /** Whether the stage already succeeded for this run (no further attempts). */
  seeded(runId: string): boolean
  seed(run: R, options: O): Promise<unknown>
  warn(runId: string, site: string, err: unknown, detail?: Record<string, unknown>): void
  event(runId: string, kind: string, message: string, detail: Record<string, unknown>): void
}

/**
 * Bounded per-run `seedInvariants` entry point: attempt cap + post-failure backoff (no per-round
 * retry spam). Each failure is reported once via `warn`; one `planner.seed_invariants_exhausted`
 * event is emitted when the cap is hit.
 */
export class BoundedSeedRetry<R extends { id: string }, O extends { signal?: AbortSignal }> {
  private readonly attempts = new Map<string, { attempts: number; lastFailedAt: number; exhaustedReported: boolean }>()

  private readonly host: BoundedSeedHost<R, O>

  constructor(host: BoundedSeedHost<R, O>) {
    this.host = host
  }

  /** Whether another attempt is allowed for `runId` (not yet seeded, under attempt cap, past backoff). */
  allowed(runId: string, now = Date.now()): boolean {
    if (this.host.seeded(runId)) return false
    const entry = this.attempts.get(runId)
    if (!entry) return true
    if (entry.attempts >= PLANNER_STAGE_RETRY_DEFAULTS.seedInvariantsMaxAttempts) return false
    return now - entry.lastFailedAt >= PLANNER_STAGE_RETRY_DEFAULTS.seedInvariantsRetryBackoffMs
  }

  /** Single bounded entry point for every call site; returns true when this call seeded. Never throws. */
  async seed(run: R, options: O, site: string): Promise<boolean> {
    if (!this.allowed(run.id)) return false
    try {
      await this.host.seed(run, options)
      this.attempts.delete(run.id)
      return true
    } catch (err) {
      if (options.signal?.aborted) return false
      const entry = this.attempts.get(run.id) ?? { attempts: 0, lastFailedAt: 0, exhaustedReported: false }
      entry.attempts += 1
      entry.lastFailedAt = Date.now()
      this.attempts.set(run.id, entry)
      const maxAttempts = PLANNER_STAGE_RETRY_DEFAULTS.seedInvariantsMaxAttempts
      this.host.warn(run.id, site, err, { attempt: entry.attempts, maxAttempts })
      if (entry.attempts >= maxAttempts && !entry.exhaustedReported) {
        entry.exhaustedReported = true
        try {
          this.host.event(run.id, 'planner.seed_invariants_exhausted',
            `Invariant seeding gave up after ${entry.attempts} failed attempt(s); continuing without Layer-2 invariant leads.`,
            { attempts: entry.attempts, maxAttempts, site })
        } catch (eventErr) {
          this.host.warn(run.id, `${site}.exhausted_event`, eventErr)
        }
      }
      return false
    }
  }

  dispose(runId: string): void {
    this.attempts.delete(runId)
  }
}
