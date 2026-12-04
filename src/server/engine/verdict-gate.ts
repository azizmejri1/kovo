/**
 * Branch-local VerdictGate circuit breaker (Council 12 Wave 1A).
 *
 * Live Flash runs burned 26 consecutive identical verify rejects on one branch (same operation, same oracle, same
 * `victim_anchor_public_or_shared` reason) because nothing host-side counted strikes: every reject came back as fresh
 * prose and the model replayed the same attempt. The gate counts verify rejects per branch, keyed by the normalized
 * `(opKey, oracleClass, reasonCode)` triple, and answers each reject with a concise structured decision:
 *
 *   - Strike #1 on a key: `allowed: true` + `{ failedStage, reasonCode, nextValidAction: 'repair_then_retry' }`.
 *   - Strike #`maxIdenticalRejects` (default `MAX_IDENTICAL_REJECTS_PER_BRANCH` = 2): the key's circuit trips
 *     (`haltCode: 'branch_circuit_tripped'`, `nextValidAction: 'advance_frontier'`) and one structured telemetry record
 *     is emitted. Later rejects on the tripped key return the frozen trip decision without counting again.
 *   - Strike #`maxTotalRejects` across ANY keys (default `MAX_TOTAL_REJECTS_PER_BRANCH`): the whole branch halts
 *     (`haltCode: 'branch_reject_budget_exhausted'`), so a branch cycling through distinct broken attempts also ends.
 *   - Zero-penalty escrow (`world_not_ready`): the world is still materializing, not a broken attempt — never counted,
 *     never trips; the decision says `await_world_ready`.
 *
 * Evidence epochs (Wave 1B): callers may pass `evidenceEpoch` (e.g. the count of model-issued wire exchanges / canary
 * mints on the branch so far). Strikes are keyed per epoch, so a retry after NEW evidence is a repair attempt with a
 * fresh identical-strike budget, never an identical duplicate; it still spends the branch's total reject budget.
 *
 * The gate never inspects request/response bodies: keys are normalized operation templates, oracle classes and reason
 * codes only, so telemetry stays secret-free. Memory is bounded: a branch holds at most `maxTotalRejects` keys (a key
 * is created only by a counted strike), and `releaseBranch` drops a finished branch's state.
 */
import { resolveBranchEconomyBudgets } from '../run-safety-budgets.ts'
import type { BranchEconomyBudgetInput, BranchEconomyBudgets } from '../run-safety-budgets.ts'

export type VerdictNextAction = 'repair_then_retry' | 'advance_frontier' | 'await_world_ready'
export type VerdictHaltCode = 'branch_circuit_tripped' | 'branch_reject_budget_exhausted'

export interface VerdictRejectInput {
  readonly branchId: string
  /** Operation identity (`METHOD /path/template`, operationId, or GraphQL op key); concrete IDs are templated. */
  readonly opKey: string
  /** Oracle family that rejected (e.g. `tenancy_canary`). */
  readonly oracleClass: string
  /** Kernel/oracle reject reason code (e.g. `victim_anchor_public_or_shared`). */
  readonly reasonCode: string
  /** Stage that failed (receipt / oracle stage); defaults to `verify`. */
  readonly failedStage?: string
  /** Branch evidence watermark at reject time; identical strikes only accumulate within one epoch (absent => 0). */
  readonly evidenceEpoch?: number
}

export interface VerdictDiagnostic {
  readonly failedStage: string
  readonly reasonCode: string
  readonly nextValidAction: VerdictNextAction
}

export interface VerdictAllowedDecision {
  readonly allowed: true
  readonly tripped: false
  /** True for a zero-penalty escrow wait (nothing counted). */
  readonly escrow: boolean
  /** Counted strikes on this key (0 for escrow). */
  readonly attempt: number
  /** Identical strikes left on this key before its circuit trips. */
  readonly strikesRemaining: number
  readonly totalRejects: number
  readonly diagnostic: VerdictDiagnostic
}

export interface VerdictTrippedDecision {
  readonly allowed: false
  readonly tripped: true
  readonly haltCode: VerdictHaltCode
  readonly opKey: string
  readonly oracleClass: string
  readonly reasonCode: string
  /** Strike count at the moment the circuit tripped (frozen for later repeats). */
  readonly attempt: number
  readonly totalRejects: number
  /** True when this reject hit an already-tripped key / halted branch (no telemetry re-emitted). */
  readonly repeat: boolean
  readonly diagnostic: VerdictDiagnostic
}

export type VerdictGateDecision = VerdictAllowedDecision | VerdictTrippedDecision

/** Structured, secret-free trip telemetry (one record per tripped key / exhausted branch). */
export interface VerdictGateTripRecord {
  readonly event: 'verdict_gate_trip'
  readonly branchId: string
  readonly haltCode: VerdictHaltCode
  readonly opKey: string
  readonly oracleClass: string
  readonly reasonCode: string
  readonly failedStage: string
  readonly evidenceEpoch: number
  readonly attempt: number
  readonly totalRejects: number
  readonly maxIdenticalRejects: number
  readonly maxTotalRejects: number
}

export interface VerdictGateStats {
  readonly branches: number
  readonly countedRejects: number
  readonly escrowWaits: number
  readonly trippedKeys: number
  readonly exhaustedBranches: number
  readonly suppressedRepeats: number
}

export interface VerdictGateOptions extends BranchEconomyBudgetInput {
  /** Telemetry sink invoked once per trip (key circuit or branch exhaustion). */
  readonly onTrip?: (record: VerdictGateTripRecord) => void
}

/** Reason codes meaning "the world is not ready yet" — escrow waits that never cost a strike. */
const ZERO_PENALTY_ESCROW_REASON_CODES: ReadonlySet<string> = new Set(['world_not_ready'])

/** Per-part key length bound (opKey / oracleClass / reasonCode) so a messy model argument cannot bloat gate memory. */
const MAX_VERDICT_KEY_PART_BYTES = 256
const UUID_SEGMENT_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
/** Numeric IDs, long hex digests, and digit-bearing opaque tokens (cuid / nanoid / ObjectId) are concrete IDs. */
const ID_SEGMENT_RE = /^(?:\d+|[0-9a-f]{16,}|(?=[A-Za-z_-]*\d)[A-Za-z0-9_-]{16,})$/i
const HTTP_METHOD_RE = /^[A-Za-z]+$/

function normalizeCode(raw: string): string {
  const code = String(raw ?? '').trim().toLowerCase().replace(/\s+/g, '_')
  return code ? code.slice(0, MAX_VERDICT_KEY_PART_BYTES) : 'unknown'
}

function templatePath(path: string): string {
  const noQuery = path.split('?')[0] ?? path
  return noQuery.split('/').map((seg) => (UUID_SEGMENT_RE.test(seg) || ID_SEGMENT_RE.test(seg) ? '{id}' : seg.toLowerCase())).join('/')
}

/**
 * Normalize an operation key so retries against different concrete objects of the same operation share one strike
 * budget: `get /api/Orders/42?x=1` and `GET /api/orders/7` both become `GET /api/orders/{id}`.
 */
export function normalizeVerdictOpKey(raw: string): string {
  const trimmed = String(raw ?? '').trim().replace(/\s+/g, ' ')
  if (!trimmed) return 'unknown'
  const space = trimmed.indexOf(' ')
  const head = space > 0 ? trimmed.slice(0, space) : ''
  const op = space > 0 && HTTP_METHOD_RE.test(head)
    ? `${head.toUpperCase()} ${templatePath(trimmed.slice(space + 1))}`
    : trimmed.startsWith('/') ? templatePath(trimmed) : trimmed.toLowerCase()
  return op.slice(0, MAX_VERDICT_KEY_PART_BYTES)
}

/** True when a reject reason is a zero-penalty escrow wait (`world_not_ready`, optionally `world_not_ready:<detail>`). */
export function isZeroPenaltyEscrow(reasonCode: string | null | undefined): boolean {
  const code = normalizeCode(reasonCode ?? '')
  const base = code.split(':')[0] ?? code
  return ZERO_PENALTY_ESCROW_REASON_CODES.has(base)
}

interface KeyState { count: number; trip: VerdictTrippedDecision | null }
interface BranchState { total: number; halt: VerdictTrippedDecision | null; keys: Map<string, KeyState> }
interface NormalizedReject { readonly branchId: string; readonly opKey: string; readonly oracleClass: string; readonly reasonCode: string; readonly failedStage: string; readonly evidenceEpoch: number }

export class VerdictGate {
  readonly budgets: BranchEconomyBudgets
  readonly #onTrip: ((record: VerdictGateTripRecord) => void) | undefined
  readonly #branches = new Map<string, BranchState>()
  #countedRejects = 0
  #escrowWaits = 0
  #trippedKeys = 0
  #exhaustedBranches = 0
  #suppressedRepeats = 0

  constructor(options: VerdictGateOptions = {}) {
    this.budgets = resolveBranchEconomyBudgets(options)
    this.#onTrip = options.onTrip
  }

  /** Record one verify reject on a branch and return the structured gate decision. */
  recordReject(input: VerdictRejectInput): VerdictGateDecision {
    const r = normalizeReject(input)
    const branch = this.#branch(r.branchId)
    if (branch.halt) return this.#repeat(branch.halt)
    if (isZeroPenaltyEscrow(r.reasonCode)) {
      this.#escrowWaits += 1
      return allowed(r, 0, this.budgets.maxIdenticalRejects, branch.total, true)
    }
    const keyId = JSON.stringify([r.opKey, r.oracleClass, r.reasonCode, r.evidenceEpoch])
    const existing = branch.keys.get(keyId)
    if (existing?.trip) return this.#repeat(existing.trip)
    const key = existing ?? { count: 0, trip: null }
    key.count += 1
    branch.total += 1
    branch.keys.set(keyId, key)
    this.#countedRejects += 1
    if (branch.total >= this.budgets.maxTotalRejects) {
      branch.halt = this.#trip(r, 'branch_reject_budget_exhausted', key.count, branch.total)
      if (key.count >= this.budgets.maxIdenticalRejects) key.trip = branch.halt
      this.#exhaustedBranches += 1
      return branch.halt
    }
    if (key.count >= this.budgets.maxIdenticalRejects) {
      key.trip = this.#trip(r, 'branch_circuit_tripped', key.count, branch.total)
      this.#trippedKeys += 1
      return key.trip
    }
    return allowed(r, key.count, this.budgets.maxIdenticalRejects - key.count, branch.total, false)
  }

  /** True once the branch spent its total reject budget (callers end the branch and advance the frontier). */
  isBranchHalted(branchId: string): boolean {
    return this.#branches.get(branchId)?.halt != null
  }

  /** Drop a finished branch's strike state. */
  releaseBranch(branchId: string): void {
    this.#branches.delete(branchId)
  }

  stats(): VerdictGateStats {
    return {
      branches: this.#branches.size,
      countedRejects: this.#countedRejects,
      escrowWaits: this.#escrowWaits,
      trippedKeys: this.#trippedKeys,
      exhaustedBranches: this.#exhaustedBranches,
      suppressedRepeats: this.#suppressedRepeats,
    }
  }

  #branch(branchId: string): BranchState {
    let state = this.#branches.get(branchId)
    if (!state) {
      state = { total: 0, halt: null, keys: new Map() }
      this.#branches.set(branchId, state)
    }
    return state
  }

  #repeat(trip: VerdictTrippedDecision): VerdictTrippedDecision {
    this.#suppressedRepeats += 1
    return { ...trip, repeat: true }
  }

  #trip(r: NormalizedReject, haltCode: VerdictHaltCode, attempt: number, totalRejects: number): VerdictTrippedDecision {
    const diagnostic: VerdictDiagnostic = { failedStage: r.failedStage, reasonCode: r.reasonCode, nextValidAction: 'advance_frontier' }
    const decision: VerdictTrippedDecision = {
      allowed: false, tripped: true, haltCode, opKey: r.opKey, oracleClass: r.oracleClass, reasonCode: r.reasonCode,
      attempt, totalRejects, repeat: false, diagnostic,
    }
    this.#onTrip?.({
      event: 'verdict_gate_trip', branchId: r.branchId, haltCode, opKey: r.opKey, oracleClass: r.oracleClass,
      reasonCode: r.reasonCode, failedStage: r.failedStage, evidenceEpoch: r.evidenceEpoch, attempt, totalRejects,
      maxIdenticalRejects: this.budgets.maxIdenticalRejects, maxTotalRejects: this.budgets.maxTotalRejects,
    })
    return decision
  }
}

function normalizeReject(input: VerdictRejectInput): NormalizedReject {
  return {
    branchId: String(input.branchId ?? '').trim() || 'unknown',
    opKey: normalizeVerdictOpKey(input.opKey),
    oracleClass: normalizeCode(input.oracleClass),
    reasonCode: normalizeCode(input.reasonCode),
    failedStage: normalizeCode(input.failedStage ?? 'verify'),
    evidenceEpoch: typeof input.evidenceEpoch === 'number' && Number.isFinite(input.evidenceEpoch) ? Math.max(0, Math.floor(input.evidenceEpoch)) : 0,
  }
}

function allowed(r: NormalizedReject, attempt: number, strikesRemaining: number, totalRejects: number, escrow: boolean): VerdictAllowedDecision {
  const nextValidAction: VerdictNextAction = escrow ? 'await_world_ready' : 'repair_then_retry'
  return {
    allowed: true, tripped: false, escrow, attempt, strikesRemaining, totalRejects,
    diagnostic: { failedStage: r.failedStage, reasonCode: r.reasonCode, nextValidAction },
  }
}
