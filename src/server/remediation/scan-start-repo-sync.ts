/**
 * REPO-SYNC-DESIGN (a): automatic, bounded shallow re-sync of a project's linked GitHub repos at scan
 * start (before threat model / discovery / code audit), pinning the exact scanned HEAD SHA on the run.
 *
 * - Reuses the single authoritative `resyncProjectRepo` primitive (shallow `historyDepth: 1`, spec
 *   invalidation on SHA change, spec re-extraction skipped when HEAD is unchanged).
 * - "Linked GitHub repo" = a mounted `<owner>/<repo>` checkout created by the GitHub sync (its `.git`
 *   origin ends in `/<owner>/<repo>(.git)`). Benchmark / local-lab copies (no `.git` or a foreign
 *   origin) are never touched.
 * - Never fails a scan: sync errors (offline, rate limit, expired PAT, timeout) fall back to the cached
 *   clone with a `repo.scan_sync_warning`; a missing credential emits a quiet `repo.scan_sync_notice`.
 *   Only a run-level abort propagates.
 * - Opt-out: `KOVO_SKIP_SCAN_REPO_SYNC=1`.
 */
import { execFile } from 'node:child_process'
import { existsSync, lstatSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { redact } from '../redact.ts'
import { resolveBoundedBudgetCap, resolveStartupConcurrency, runBoundedParallel, settledValuesOrThrow } from '../run-safety-budgets.ts'
import { hasGithubPat } from '../github-auth.ts'
import { listMountedRepos, projectReposDir } from './github-repo-sync.ts'
import type { GithubSyncOptions } from './github-repo-sync.ts'
import { resyncProjectRepo } from './project-repo-resync.ts'
import type { ProjectRepoResyncOptions, ProjectRepoResyncResult, ProjectRepoResyncStore } from './project-repo-resync.ts'

const PER_REPO_TIMEOUT_DEFAULT = 30_000
const TOTAL_TIMEOUT_DEFAULT = 60_000
const TIMEOUT_HARD_CEILING = 600_000
/** Extra grace after the abort signal fires before a non-cooperative sync is abandoned. */
const ABANDON_GRACE = 2_000
const RECORDED_EVENT_KINDS = ['repo.scan_synced', 'repo.scan_sync_notice'] as const

export type ScanStartRepoSyncStore = ProjectRepoResyncStore & {
  readonly client: { prepare(sql: string): { get(...params: string[]): unknown } }
}

export type ScanStartResyncFn = (
  projectId: string,
  fullName: string,
  options: ProjectRepoResyncOptions,
) => Promise<Pick<ProjectRepoResyncResult, 'fullName' | 'commitSha' | 'defaultBranch' | 'warnings' | 'specsUnchanged'>>

export interface ScanStartRepoSyncOptions {
  signal?: AbortSignal
  env?: Readonly<Record<string, string | undefined>>
  /** Forwarded to the GitHub sync (credential path, git base URL, …). */
  syncOptions?: GithubSyncOptions
  /** Injectable syncer (defaults to `resyncProjectRepo` against `store`). */
  resync?: ScanStartResyncFn
  /** Injectable credential probe (defaults to `hasGithubPat`). */
  hasCredential?: () => boolean
  perRepoTimeoutMs?: number
  totalTimeoutMs?: number
  /** Linked repos synced in parallel (default `DEFAULT_REPO_SYNC_CONCURRENCY`; env `KOVO_REPO_SYNC_CONCURRENCY`). */
  concurrency?: number
}

export interface ScanStartRepoRecord {
  fullName: string
  commitSha: string | null
  branch: string | null
  warningsCount: number
  source: 'synced' | 'cached'
  specsUnchanged?: boolean
}

export interface ScanStartSyncWarning {
  fullName: string | null
  reasonCode: 'timeout' | 'total_budget_exhausted' | 'auth' | 'rate_limited' | 'network' | 'error'
  reason: string
  fallbackCommitSha: string | null
}

export interface ScanStartRepoSyncOutcome {
  status: 'skipped_opt_out' | 'already_recorded' | 'skipped_no_repos' | 'skipped_no_credential' | 'synced' | 'failed_open'
  repos: ScanStartRepoRecord[]
  warnings: ScanStartSyncWarning[]
  elapsedMs: number
}

interface LinkedRepo { fullName: string; dir: string }

function optedOut(env: Readonly<Record<string, string | undefined>>): boolean {
  return /^(?:1|true|yes|on)$/i.test((env.KOVO_SKIP_SCAN_REPO_SYNC ?? '').trim())
}

function readOriginUrl(repoDir: string): string | null {
  const gitDir = join(repoDir, '.git')
  const configPath = join(gitDir, 'config')
  try {
    if (!lstatSync(gitDir).isDirectory() || !existsSync(configPath) || !lstatSync(configPath).isFile()) return null
    let inOrigin = false
    for (const line of readFileSync(configPath, 'utf8').split('\n')) {
      const section = /^\s*\[([^\]]+)\]\s*$/.exec(line)
      if (section) {
        inOrigin = /^remote\s+"origin"$/i.test(section[1]!.trim())
        continue
      }
      const url = inOrigin ? /^\s*url\s*=\s*(\S+)\s*$/i.exec(line) : null
      if (url) return url[1]!
    }
  } catch {
    return null // missing / unreadable `.git` ⇒ not a sync-created checkout
  }
  return null
}

/** Mounted checkouts created by the GitHub sync (origin path matches `<owner>/<repo>`). */
function listLinkedGithubRepos(dataDir: string, projectId: string): LinkedRepo[] {
  const reposDir = projectReposDir(dataDir, projectId)
  const linked: LinkedRepo[] = []
  for (const mountPath of listMountedRepos(reposDir)) {
    const fullName = mountPath.slice('/repos/'.length)
    const dir = join(reposDir, fullName)
    const origin = readOriginUrl(dir)
    if (!origin) continue
    const path = origin.replace(/\/+$/, '').replace(/\.git$/i, '').toLowerCase()
    if (path.endsWith(`/${fullName.toLowerCase()}`)) linked.push({ fullName, dir })
  }
  return linked
}

function readCachedHead(repoDir: string): Promise<{ commitSha: string | null; branch: string | null }> {
  const git = (args: string[]) => new Promise<string | null>(resolve => {
    execFile('git', [
      '-C', repoDir,
      '-c', 'safe.directory=*',
      '-c', 'core.fsmonitor=false',
      '-c', 'core.hooksPath=/dev/null',
      '-c', 'protocol.file.allow=never',
      '-c', 'protocol.ext.allow=never',
      ...args,
    ], { encoding: 'utf8', timeout: 5_000 }, (err, stdout) => resolve(err ? null : stdout.trim() || null))
  })
  if (!existsSync(join(repoDir, '.git'))) return Promise.resolve({ commitSha: null, branch: null })
  return Promise.all([git(['rev-parse', '--short', 'HEAD']), git(['rev-parse', '--abbrev-ref', 'HEAD'])])
    .then(([commitSha, branch]) => ({ commitSha, branch: branch === 'HEAD' ? null : branch }))
}

function classifyFailure(message: string, timedOut: boolean): ScanStartSyncWarning['reasonCode'] {
  if (timedOut) return 'timeout'
  if (/\b429\b|rate.?limit/i.test(message)) return 'rate_limited'
  if (/\b40[13]\b|expired|not connected|credential|unauthori[sz]ed|authentication|sign in/i.test(message)) return 'auth'
  if (/ENOTFOUND|ECONNREFUSED|ECONNRESET|EAI_AGAIN|ETIMEDOUT|network|could not resolve|unable to access|fetch failed/i.test(message)) return 'network'
  return 'error'
}

function alreadyRecorded(store: ScanStartRepoSyncStore, runId: string): boolean {
  try {
    return Boolean(store.client
      .prepare(`SELECT 1 FROM events WHERE run_id = ? AND kind IN (${RECORDED_EVENT_KINDS.map(() => '?').join(', ')}) LIMIT 1`)
      .get(runId, ...RECORDED_EVENT_KINDS))
  } catch {
    return false // unreadable event log ⇒ re-sync (idempotent) rather than skip pinning the SHA
  }
}

function emit(store: ScanStartRepoSyncStore, runId: string, kind: string, message: string, detail: Record<string, unknown>): void {
  try {
    store.event(runId, kind, message, detail)
  } catch (error) {
    // Telemetry must never fail a scan; surface the write failure on stderr instead of dropping it.
    console.warn(`[scan-start-repo-sync] failed to record ${kind}: ${error instanceof Error ? error.message : String(error)}`)
  }
}

async function syncOneBounded(
  resync: ScanStartResyncFn,
  projectId: string,
  repo: LinkedRepo,
  previousCommitSha: string | null,
  timeoutMs: number,
  timeout: AbortSignal,
  runSignal: AbortSignal | undefined,
  syncOptions: GithubSyncOptions,
): Promise<Awaited<ReturnType<ScanStartResyncFn>>> {
  const signal = runSignal ? AbortSignal.any([runSignal, timeout]) : timeout
  let abandonTimer: NodeJS.Timeout | undefined
  const abandoned = new Promise<never>((_, reject) => {
    abandonTimer = setTimeout(() => reject(new Error(`Repo sync exceeded ${timeoutMs}ms.`)), timeoutMs + ABANDON_GRACE)
    abandonTimer.unref?.()
  })
  try {
    return await Promise.race([
      resync(projectId, repo.fullName, {
        ...syncOptions,
        signal,
        cloneTimeoutMs: Math.min(syncOptions.cloneTimeoutMs ?? timeoutMs, timeoutMs),
        previousCommitSha,
        skipSpecsIfUnchanged: true,
      }),
      abandoned,
    ])
  } finally {
    clearTimeout(abandonTimer)
  }
}

/**
 * Refresh every linked GitHub repo for `run.projectId` at scan start and pin the scanned HEAD SHAs on
 * the run (`repo.scan_synced`). Idempotent per run (resumes do not re-sync). Throws only on run abort;
 * any other unexpected failure is recorded as a structured `repo.scan_sync_warning` and the scan proceeds.
 */
export async function syncLinkedReposAtScanStart(
  store: ScanStartRepoSyncStore,
  run: { id: string; projectId: string },
  options: ScanStartRepoSyncOptions = {},
): Promise<ScanStartRepoSyncOutcome> {
  const startedAt = Date.now()
  try {
    return await syncLinkedReposUnguarded(store, run, options, startedAt)
  } catch (error) {
    if (options.signal?.aborted) throw options.signal.reason ?? error
    const warning: ScanStartSyncWarning = {
      fullName: null,
      reasonCode: 'error',
      reason: redact(error instanceof Error ? error.message : String(error)).slice(0, 240),
      fallbackCommitSha: null,
    }
    emit(store, run.id, 'repo.scan_sync_warning', `Scan-start repo sync failed open: ${warning.reason}`, { ...warning })
    return { status: 'failed_open', repos: [], warnings: [warning], elapsedMs: Date.now() - startedAt }
  }
}

async function syncLinkedReposUnguarded(
  store: ScanStartRepoSyncStore,
  run: { id: string; projectId: string },
  options: ScanStartRepoSyncOptions,
  startedAt: number,
): Promise<ScanStartRepoSyncOutcome> {
  const env = options.env ?? process.env
  const outcome = (status: ScanStartRepoSyncOutcome['status'], repos: ScanStartRepoRecord[] = [], warnings: ScanStartSyncWarning[] = []): ScanStartRepoSyncOutcome =>
    ({ status, repos, warnings, elapsedMs: Date.now() - startedAt })
  if (optedOut(env)) return outcome('skipped_opt_out')
  if (alreadyRecorded(store, run.id)) return outcome('already_recorded')

  const linked = listLinkedGithubRepos(store.directory, run.projectId)
  if (linked.length === 0) return outcome('skipped_no_repos')

  const syncOptions = options.syncOptions ?? {}
  const hasCredential = options.hasCredential
    ?? (() => hasGithubPat({ dataDir: store.directory, patPath: syncOptions.patPath }))
  if (!hasCredential()) {
    const cached: ScanStartRepoRecord[] = []
    for (const repo of linked) {
      const head = await readCachedHead(repo.dir)
      cached.push({ fullName: repo.fullName, ...head, warningsCount: 0, source: 'cached' })
    }
    emit(store, run.id, 'repo.scan_sync_notice',
      `GitHub is not connected; scanning ${cached.length} cached ${cached.length === 1 ? 'repo' : 'repos'} without refresh.`,
      { reason: 'no_github_credential', repos: cached, elapsedMs: Date.now() - startedAt })
    return outcome('skipped_no_credential', cached)
  }

  const resync: ScanStartResyncFn = options.resync ?? ((projectId, fullName, opts) => resyncProjectRepo(store, projectId, fullName, opts))
  const perRepoMs = resolveBoundedBudgetCap(options.perRepoTimeoutMs, 'KOVO_SCAN_REPO_SYNC_PER_REPO_TIMEOUT_MS', PER_REPO_TIMEOUT_DEFAULT, TIMEOUT_HARD_CEILING, env)
  const totalMs = resolveBoundedBudgetCap(options.totalTimeoutMs, 'KOVO_SCAN_REPO_SYNC_TOTAL_TIMEOUT_MS', TOTAL_TIMEOUT_DEFAULT, TIMEOUT_HARD_CEILING, env)
  const deadline = startedAt + totalMs
  const concurrency = resolveStartupConcurrency('repoSyncConcurrency', { explicit: options.concurrency, env })

  // Bounded parallel fan-out (SPEEDUP-DYAD d): each repo is independent (own clone dir + repo
  // operation lock; the project disk-quota commit is serialized inside the GitHub sync), and
  // records/warnings are re-assembled in linked order so pinned output stays deterministic.
  const settled = await runBoundedParallel(linked, concurrency, async (repo): Promise<{ record: ScanStartRepoRecord; warning?: ScanStartSyncWarning }> => {
    options.signal?.throwIfAborted()
    const before = await readCachedHead(repo.dir)
    const remaining = deadline - Date.now()
    const attemptStartedAt = Date.now()
    const budgetMs = Math.min(perRepoMs, remaining)
    let timeout: AbortSignal | undefined
    try {
      if (remaining <= 0) throw new Error(`Scan-start repo sync total budget (${totalMs}ms) exhausted.`)
      timeout = AbortSignal.timeout(budgetMs)
      const synced = await syncOneBounded(resync, run.projectId, repo, before.commitSha, budgetMs, timeout, options.signal, syncOptions)
      return {
        record: {
          fullName: synced.fullName,
          commitSha: synced.commitSha,
          branch: synced.defaultBranch,
          warningsCount: synced.warnings.length,
          source: 'synced',
          specsUnchanged: synced.specsUnchanged,
        },
      }
    } catch (error) {
      if (options.signal?.aborted) throw options.signal.reason ?? error
      const message = redact(error instanceof Error ? error.message : String(error)).slice(0, 240)
      // The per-repo timeout signal is authoritative: libuv's monotonic timer and the wall clock truncate
      // to ms at different phases, so the abort can fire at 79ms wall-clock for an 80ms budget. The
      // wall-clock check is kept only for syncers that fail on their own (e.g. git child timeout) a tick
      // before the signal timer lands.
      const timedOut = remaining > 0 && (timeout?.aborted === true || Date.now() - attemptStartedAt >= budgetMs)
      const fallback = await readCachedHead(repo.dir)
      const warning: ScanStartSyncWarning = {
        fullName: repo.fullName,
        reasonCode: remaining <= 0 ? 'total_budget_exhausted' : classifyFailure(message, timedOut),
        reason: message,
        fallbackCommitSha: fallback.commitSha,
      }
      emit(store, run.id, 'repo.scan_sync_warning',
        `Could not refresh ${repo.fullName} (${warning.reasonCode}); scanning cached clone${fallback.commitSha ? ` at ${fallback.commitSha}` : ''}.`,
        { ...warning })
      return { record: { fullName: repo.fullName, ...fallback, warningsCount: 0, source: 'cached' }, warning }
    }
  }, { signal: options.signal })
  options.signal?.throwIfAborted()
  // Only an abort escapes a per-repo task (every other failure falls back to the cached clone).
  const perRepo = settledValuesOrThrow(settled)
  const repos: ScanStartRepoRecord[] = perRepo.map(entry => entry.record)
  const warnings: ScanStartSyncWarning[] = perRepo.flatMap(entry => entry.warning ? [entry.warning] : [])

  const elapsedMs = Date.now() - startedAt
  const pinned = repos.map(r => [r.fullName, r.commitSha].filter(Boolean).join('@')).join(', ')
  emit(store, run.id, 'repo.scan_synced', `Scan pinned ${repos.length} linked ${repos.length === 1 ? 'repo' : 'repos'}: ${pinned}.`, {
    repos,
    warningsCount: warnings.length,
    elapsedMs,
  })
  return { status: 'synced', repos, warnings, elapsedMs }
}
