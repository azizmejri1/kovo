/**
 * Council 12 Wave 1B: run-scoped turn-economics runtime for the Option 7 coordinator (`option7-coordinator.ts`).
 *
 * One instance per engine run owns the four Wave 1A primitives so the coordinator only calls a handful of methods:
 *
 *   - {@link VerdictGate}: every `verified: false` verdict on an investigator branch is keyed by the normalized
 *     `(opKey, oracleClass, reasonCode)` triple within the branch's evidence epoch (model-issued wire exchanges /
 *     canary mints so far, so a retry after new evidence is a repair, never an identical duplicate). Strike #1 returns
 *     structured repair guidance inside the tool result; strike #2 on the same key (`branch_circuit_tripped`) or the
 *     branch's total reject budget (`branch_reject_budget_exhausted`) trips the circuit. A tripped verdict never counts
 *     as branch progress, so rejected verdicts no longer reset the identical-action stall guard: an identical replay
 *     loop ends within `OPTION7_BRANCH_STALL_TURNS`. Ending the branch AT the trip (immediate frontier advance) is
 *     behavior-changing and stays default-OFF behind `KOVO_V12_VERDICT_GATE_HALT` until it clears the Layer-1/2 gate.
 *   - `resolveBranchMaxTurns`: finite, workload-scaled per-branch turn ceiling (never `Infinity`); an explicit
 *     operator `maxTurnsPerBranch` is still honoured, clamped to the same hard ceiling.
 *   - `startStartupLanes` + {@link WorldEscrow}: Lane A (host-known reachability / principals / seed operations) and
 *     Lane B (Stage 0.5 World Builder) run through one coordinator. Lane B publishes every materialized persona /
 *     tenant plus {@link WORLD_READY_REQUIREMENT} into the run's escrow. By default the coordinator awaits Lane B
 *     before Turn 1 (identical ordering to the sequential path); `KOVO_V12_TWO_LANE_STARTUP=1` lets Turn-1 work
 *     proceed while Lane B runs, and investigator branches park on the escrow at zero turn penalty.
 *   - {@link CodeMemo}: run-shared, byte-bounded memo of handler source windows so repeated Lead Market passes over
 *     the same handler reuse one jailed read.
 *
 * Everything recorded here is secret-free (operation templates, oracle classes, reason codes, counters).
 */
import { resolveBranchMaxTurns } from '../run-safety-budgets.ts'
import { disposeCodeMemo, getOrCreateCodeMemo, type CodeMemo, type CodeMemoStats } from './code-memo.ts'
import { startStartupLanes, type StartupLanesHandle, type StartupTimingMetrics } from './startup-lanes.ts'
import { VerdictGate, type VerdictGateDecision, type VerdictGateStats, type VerdictGateTripRecord } from './verdict-gate.ts'
import { disposeWorldEscrow, getOrCreateWorldEscrow, type WorldEscrow, type WorldEscrowOutcome, type WorldEscrowStats, type WorldRequirement } from './world-escrow.ts'

/** Behavior-changing 2-lane startup (Turn 1 without awaiting the World Builder) stays default-OFF behind this flag. */
export const TWO_LANE_STARTUP_ENV = 'KOVO_V12_TWO_LANE_STARTUP'
/** Immediate branch halt at a VerdictGate trip (default-OFF until Layer-1/2 dogfood; trips still end progress credit). */
export const VERDICT_GATE_HALT_ENV = 'KOVO_V12_VERDICT_GATE_HALT'
/** Requirement Lane B fulfills once the World Builder settled (branches park on it under 2-lane startup). */
export const WORLD_READY_REQUIREMENT: WorldRequirement = Object.freeze({ kind: 'handle', id: 'world_builder' })
/** Verdict tools whose `verified: false` outcomes are gated (mirrors the coordinator's `VERDICT_TOOLS`). */
const GATED_VERDICT_TOOLS: ReadonlySet<string> = new Set(['verify_chain', 'verify_corroborated', 'submit_verify_script', 'verify_claim', 'run_experiment', 'prove_boundary'])
/** Snake-case reason-code head of a prose kernel reason (`victim_anchor_public_or_shared: ...`). */
const REASON_CODE_HEAD_RE = /^[a-z][a-z0-9]*(?:_[a-z0-9]+)+(?::[a-z0-9_]+)?/i
/** Reason-code byte bound when a reject carries only prose (digits / exchange ids templated first). */
const PROSE_REASON_CODE_BYTES = 64

function envFlag(env: Readonly<Record<string, string | undefined>>, key: string): boolean {
  const raw = env[key]?.trim().toLowerCase()
  return raw === '1' || raw === 'true' || raw === 'on' || raw === 'yes'
}
export const isTwoLaneStartupEnabled = (env: Readonly<Record<string, string | undefined>> = process.env): boolean => envFlag(env, TWO_LANE_STARTUP_ENV)
export const isVerdictGateHaltEnabled = (env: Readonly<Record<string, string | undefined>> = process.env): boolean => envFlag(env, VERDICT_GATE_HALT_ENV)

export interface VerdictRejectSignal {
  readonly opKey: string
  readonly oracleClass: string
  readonly reasonCode: string
  readonly failedStage: string
}

export interface VerdictSignalInput {
  readonly tool: string
  readonly args: Readonly<Record<string, unknown>>
  readonly summary: string
  /** Branch evidence watermark (model-issued wire exchanges + canary mints so far). */
  readonly evidenceEpoch?: number
  /** Resolve a recorded exchange id to its `METHOD /path` operation (verify_chain terminals). */
  readonly resolveExchangeOp?: (exchangeId: string) => string | undefined
}

function str(value: unknown): string | undefined {
  return typeof value === 'string' && value.trim().length > 0 ? value.trim() : undefined
}

function reasonCodeOf(out: Readonly<Record<string, unknown>>): string {
  const explicit = str(out.reasonCode) ?? str(out.errorCode)
  if (explicit) return explicit
  const reason = str(out.reason)
  if (!reason) return 'rejected'
  const head = REASON_CODE_HEAD_RE.exec(reason)?.[0]
  if (head) return head
  const templated: string = reason.toLowerCase().replace(/\bex_\w+/g, 'ex_#').replace(/\d+/g, '#').replace(/\s+/g, ' ')
  return templated.slice(0, PROSE_REASON_CODE_BYTES) // kovo-cap: render:reason-code-key
}

function opKeyOf(input: VerdictSignalInput, out: Readonly<Record<string, unknown>>): string {
  const a = input.args
  const exchangeId = str(a.terminalExchangeId) ?? str(out.terminalExchangeId)
  const fromExchange = exchangeId ? input.resolveExchangeOp?.(exchangeId) : undefined
  if (fromExchange) return fromExchange
  const method = str(a.method) ?? str(out.method), path = str(a.pathTemplate) ?? str(a.path) ?? str(out.pathTemplate) ?? str(out.path)
  if (method && path) return `${method} ${path}`
  return str(a.operationId) ?? str(a.opId) ?? str(out.opId) ?? path ?? `${input.tool}:${exchangeId ? 'unresolved_exchange' : 'no_operation'}`
}

/** Extract the gate key from a verdict tool's JSON summary; `null` unless it is a `verified: false` verdict. */
export function verdictRejectSignal(input: VerdictSignalInput): VerdictRejectSignal | null {
  if (!GATED_VERDICT_TOOLS.has(input.tool)) return null
  let out: Record<string, unknown>
  try {
    const parsed: unknown = JSON.parse(input.summary)
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null
    out = parsed as Record<string, unknown>
  } catch { return null } // non-JSON summaries are host refusals (policy / not offered), never kernel rejects
  if (out.verified !== false || out.alreadyConfirmed === true) return null
  const oracleClass = str(out.directOracle) ?? str(out.oracle) ?? (out.compiled === true ? 'compiled' : input.tool)
  const failedStage = str(out.failedStage) ?? (out.cachedDenial === true ? 'preflight_cap' : out.compiled === false && str(out.errorCode) ? 'preflight' : 'verify')
  return { opKey: opKeyOf(input, out), oracleClass, reasonCode: reasonCodeOf(out), failedStage }
}

export interface BranchVerdictOutcome {
  /** Tool summary to record (the original JSON plus a structured `verdictGate` diagnostic). */
  readonly summary: string
  readonly decision: VerdictGateDecision
  /** The key's circuit (or the branch reject budget) is tripped: this verdict is never branch progress. */
  readonly tripped: boolean
  /** True when the branch must end now and advance the frontier (tripped + `KOVO_V12_VERDICT_GATE_HALT`). */
  readonly halt: boolean
}

function annotateSummary(summary: string, decision: VerdictGateDecision): string {
  const d = decision.diagnostic
  const gate = decision.tripped
    ? { haltCode: decision.haltCode, attempt: decision.attempt, totalRejects: decision.totalRejects, failedStage: d.failedStage, reasonCode: d.reasonCode, nextValidAction: d.nextValidAction }
    : { attempt: decision.attempt, strikesRemaining: decision.strikesRemaining, totalRejects: decision.totalRejects, failedStage: d.failedStage, reasonCode: d.reasonCode, nextValidAction: d.nextValidAction }
  const parsed = JSON.parse(summary) as Record<string, unknown>
  return JSON.stringify({ ...parsed, verdictGate: gate })
}

/** Per-branch economy handle: tracks the branch evidence epoch and gates each tool outcome in call order. */
export interface BranchEconomy {
  /** Gate a tool outcome: verdict rejects go through the VerdictGate; wire sends / canary mints advance the evidence epoch. */
  observe(input: Omit<VerdictSignalInput, 'evidenceEpoch'>): { readonly summary: string; readonly tripped: boolean }
  /** True once a trip must end the branch (`KOVO_V12_VERDICT_GATE_HALT`). */
  readonly halted: boolean
}

export interface StartupLaneBWorld {
  readonly personas: ReadonlyArray<{ readonly personaId: string }>
  readonly appTenants: ReadonlyArray<{ readonly tenantId: string; readonly appTenantId: string }>
}

export interface Option7StartupInput {
  readonly signal?: AbortSignal
  /** Host-known Lane A state (already resolved before startup): approved origins, principals, seed operations. */
  readonly readiness: { readonly origins: number; readonly principals: number; readonly seedOps: number }
  /** Lane B body (World Builder); resolves with the materialized world (or undefined when disabled / skipped). */
  readonly laneB: () => Promise<StartupLaneBWorld | undefined>
}

export interface Option7TurnEconomicsSnapshot {
  readonly verdictGate: VerdictGateStats & { readonly trips: readonly VerdictGateTripRecord[] }
  readonly codeMemo: CodeMemoStats
  readonly escrow: WorldEscrowStats
  readonly startup: (StartupTimingMetrics & { readonly twoLane: boolean }) | null
}

export interface Option7C12RuntimeOptions {
  readonly runId: string
  readonly env?: Readonly<Record<string, string | undefined>>
  readonly twoLaneStartup?: boolean
  readonly haltOnTrip?: boolean
  readonly onNote?: (note: string) => void
}

export class Option7C12Runtime {
  readonly runId: string
  readonly gate: VerdictGate
  readonly memo: CodeMemo
  readonly escrow: WorldEscrow
  readonly twoLaneStartup: boolean
  readonly haltOnTrip: boolean
  readonly #env: Readonly<Record<string, string | undefined>>
  readonly #onNote: (note: string) => void
  /** One record per tripped key / exhausted branch; bounded by the gate itself (each record ends a branch). */
  readonly #trips: VerdictGateTripRecord[] = []
  #startup: StartupLanesHandle<number, number, number, StartupLaneBWorld | undefined> | null = null
  #laneBError: { readonly error: unknown } | null = null

  constructor(options: Option7C12RuntimeOptions) {
    this.runId = options.runId
    this.#env = options.env ?? process.env
    this.#onNote = options.onNote ?? (() => undefined)
    this.twoLaneStartup = options.twoLaneStartup ?? isTwoLaneStartupEnabled(this.#env)
    this.haltOnTrip = options.haltOnTrip ?? isVerdictGateHaltEnabled(this.#env)
    this.gate = new VerdictGate({ env: this.#env, onTrip: record => this.#recordTrip(record) })
    this.memo = getOrCreateCodeMemo(options.runId)
    this.escrow = getOrCreateWorldEscrow(options.runId)
  }

  /** Finite per-branch turn ceiling: explicit operator cap when set, else workload-scaled (never `Infinity`). */
  branchMaxTurns(input: { readonly explicit?: number; readonly workload: number }): number {
    const explicit = typeof input.explicit === 'number' && Number.isFinite(input.explicit) ? input.explicit : undefined
    return resolveBranchMaxTurns({ workload: input.workload, env: this.#env, ...(explicit !== undefined ? { overrides: { maxTurns: explicit } } : {}) })
  }

  /** Gate one verdict-tool outcome on a branch; `null` when the summary is not a kernel reject. */
  gateVerdict(branchId: string, input: VerdictSignalInput): BranchVerdictOutcome | null {
    const signal = verdictRejectSignal(input)
    if (!signal) return null
    const decision = this.gate.recordReject({ branchId, ...signal, ...(input.evidenceEpoch !== undefined ? { evidenceEpoch: input.evidenceEpoch } : {}) })
    return { summary: annotateSummary(input.summary, decision), decision, tripped: decision.tripped, halt: decision.tripped && this.haltOnTrip }
  }

  /**
   * Open a branch's economy handle. Under 2-lane startup the branch first parks on the escrow until Lane B published the
   * world (zero turn penalty; a not-ready release is noted and the branch proceeds).
   */
  async openBranch(branchId: string, signal?: AbortSignal): Promise<BranchEconomy> {
    const parked = await this.awaitWorld(signal)
    if (parked && !parked.ready) this.#onNote(`branch ${branchId} started before World Builder (${parked.cause} after ${parked.waitedMs}ms)`)
    let evidenceEpoch = 0, halted = false
    return {
      get halted() { return halted },
      observe: input => {
        if (!GATED_VERDICT_TOOLS.has(input.tool)) {
          if (input.tool === 'mint_canary' || input.summary.includes('"wireSent":true')) evidenceEpoch += 1
          return { summary: input.summary, tripped: false }
        }
        const gated = this.gateVerdict(branchId, { ...input, evidenceEpoch })
        if (gated?.halt) halted = true
        return { summary: gated?.summary ?? input.summary, tripped: gated?.tripped ?? false }
      },
    }
  }

  releaseBranch(branchId: string): void {
    this.gate.releaseBranch(branchId)
  }

  /**
   * Run Lane A + Lane B through `startStartupLanes`. Sequential mode (default) awaits Lane B and rethrows its error
   * (run-stop errors keep propagating exactly as before); 2-lane mode returns once Lane A is ready.
   */
  async startup(input: Option7StartupInput): Promise<void> {
    const { readiness } = input
    const handle = startStartupLanes<number, number, number, StartupLaneBWorld | undefined>({
      runId: this.runId,
      ...(input.signal ? { signal: input.signal } : {}),
      escrow: this.escrow,
      memo: this.memo,
      laneA: {
        reachability: async () => readiness.origins,
        primaryAuth: async () => readiness.principals,
        seedOps: async () => readiness.seedOps,
      },
      laneB: async ctx => {
        try {
          const world = await input.laneB()
          for (const p of world?.personas ?? []) ctx.publish({ kind: 'persona', id: p.personaId })
          for (const t of world?.appTenants ?? []) ctx.publish({ kind: 'tenant', id: `${t.tenantId}:${t.appTenantId}` })
          ctx.publish(WORLD_READY_REQUIREMENT)
          return world
        } catch (error) {
          this.#laneBError = { error }
          throw error
        }
      },
      onEvent: event => { if (event.kind !== 'startup.lane_a_ready') this.#onNote(`startup: ${event.kind}${'status' in event ? ` status=${event.status}` : ''}`) },
    })
    this.#startup = handle
    try {
      await handle.laneA
    } catch (err) {
      if (!input.signal?.aborted) throw err
      // Aborted before Turn 1: the coordinator's stop checks end the run; Lane B was aborted with Lane A.
    }
    if (this.twoLaneStartup) return
    await handle.laneB
    const failure = this.#laneBError
    if (failure) throw failure.error
  }

  /**
   * 2-lane startup only: park a branch until Lane B published the world (zero turn penalty, bounded by the escrow
   * timeout). Returns `null` when nothing was awaited (sequential startup, or the world is already published).
   */
  async awaitWorld(signal?: AbortSignal): Promise<WorldEscrowOutcome | null> {
    if (!this.twoLaneStartup || !this.#startup || this.escrow.isReady(WORLD_READY_REQUIREMENT)) return null
    return this.escrow.awaitOrEscrow(WORLD_READY_REQUIREMENT, undefined, signal)
  }

  /** Memoize a handler source window (`filePath`, `line`) across Lead Market passes and lenses. */
  sourceWindow<T extends { readonly relPath: string; readonly startLine: number; readonly endLine: number; readonly content: string }>(filePath: string, line: number, read: () => T | null): Pick<T, 'relPath' | 'startLine' | 'endLine' | 'content'> | null {
    const key = { filePath, symbolOrRange: `window:${line}` }
    const hit = this.memo.get(key, 'authz-tenancy')
    if (hit) return JSON.parse(hit.summary) as Pick<T, 'relPath' | 'startLine' | 'endLine' | 'content'>
    const fresh = read()
    if (!fresh) return null
    const window = { relPath: fresh.relPath, startLine: fresh.startLine, endLine: fresh.endLine, content: fresh.content }
    this.memo.put(key, { kind: 'handler', summary: JSON.stringify(window), lens: 'authz-tenancy' })
    return window
  }

  snapshot(): Option7TurnEconomicsSnapshot {
    return {
      verdictGate: { ...this.gate.stats(), trips: [...this.#trips] },
      codeMemo: this.memo.stats(),
      escrow: this.escrow.stats(),
      startup: this.#startup ? { ...this.#startup.metrics(), twoLane: this.twoLaneStartup } : null,
    }
  }

  /** Run teardown: abort and join a still-running Lane B, then dispose the run-scoped escrow + memo. */
  async dispose(): Promise<void> {
    const handle = this.#startup
    if (handle) {
      if (handle.metrics().laneBStatus === 'running') handle.abort('option7_run_ended')
      await handle.laneB
    }
    disposeWorldEscrow(this.runId)
    disposeCodeMemo(this.runId)
  }

  #recordTrip(record: VerdictGateTripRecord): void {
    this.#trips.push(record)
    this.#onNote(`verdict gate: branch ${record.branchId} ${record.haltCode} on ${record.opKey} [${record.oracleClass}/${record.reasonCode}] after ${record.attempt} identical / ${record.totalRejects} total reject(s) (evidence epoch ${record.evidenceEpoch}); ${this.haltOnTrip ? 'advancing frontier' : 'identical retries no longer count as progress'}`)
  }
}
