/**
 * Branch-local VerdictGate soft cooldown (Council 12 Wave 1A; C17 Move 1: never fatal).
 *
 * Live Flash runs burned 26 consecutive identical verify rejects on one branch (same operation, same oracle, same
 * `victim_anchor_public_or_shared` reason) because nothing host-side counted strikes. The gate counts verify rejects per
 * branch, keyed by the normalized `(opKey, oracleClass, reasonCode)` claim, and answers each reject with a concise
 * structured decision — but it NEVER ends the worker branch (C17: the old `2/6`-strike breaker killed branches that were
 * one repair away from a confirmation):
 *
 *   - Strike #1 on a key: `{ failedStage, reasonCode, nextValidAction: 'repair_then_retry' }` + `strikesRemaining`.
 *   - Strike #`maxIdenticalRejects` (default `MAX_IDENTICAL_REJECTS_PER_BRANCH` = 2): the `(opKey, claim)` key enters a
 *     cooldown (`cooldown: true`, `nextValidAction: 'pivot_to_new_evidence'`) and one structured telemetry record is
 *     emitted. Later identical rejects return the cooldown hint without counting again.
 *   - Strike #`maxTotalRejects` across ANY keys (default `MAX_TOTAL_REJECTS_PER_BRANCH`): every key on the branch cools
 *     down until new evidence arrives, so a branch cycling through distinct broken attempts is steered to fresh evidence.
 *   - Zero-penalty escrow (`world_not_ready`): never counted, never cools; the decision says `await_world_ready`.
 *
 * Evidence epochs (Wave 1B): callers pass `evidenceEpoch` (model-issued wire exchanges / canary mints so far). A reject in
 * a NEWER epoch lifts every cooldown and refills the branch budget (the retry is a repair attempt, not a duplicate).
 *
 * Every decision is `allowed: true, tripped: false`; the `VerdictTrippedDecision` shape survives only as the consumer
 * contract of `option7-c12-runtime.ts`. The gate never inspects request/response bodies (keys are normalized operation
 * templates, oracle classes and reason codes), and memory is bounded: a branch holds at most `maxTotalRejects` keys of
 * its current epoch, and `releaseBranch` drops a finished branch's state.
 */
import { resolveBranchEconomyBudgets } from '../run-safety-budgets.ts'
import type { BranchEconomyBudgetInput, BranchEconomyBudgets } from '../run-safety-budgets.ts'

export type VerdictNextAction = 'repair_then_retry' | 'pivot_to_new_evidence' | 'advance_frontier' | 'await_world_ready'
/** Cooldown scope: one `(opKey, claim)` key, or the whole branch after its total reject budget. */
export type VerdictHaltCode = 'key_cooldown' | 'branch_reject_budget_cooldown'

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
  /** True while this `(opKey, claim)` key (or the whole branch budget) is cooling down until new evidence arrives. */
  readonly cooldown: boolean
  /** Counted strikes on this key (0 for escrow). */
  readonly attempt: number
  /** Identical strikes left on this key before it cools down (0 while cooling). */
  readonly strikesRemaining: number
  readonly totalRejects: number
  readonly diagnostic: VerdictDiagnostic
}

/** Legacy halt shape kept only as the `option7-c12-runtime.ts` consumer contract; the C17 gate never emits it. */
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

/** Structured, secret-free cooldown telemetry (one record per cooled key / spent branch budget per epoch). */
export interface VerdictGateTripRecord {
  readonly event: 'verdict_gate_cooldown'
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
  /** `trippedKeys` / `exhaustedBranches` count cooldowns entered (key / branch budget); nothing halts a branch. */
  readonly countedRejects: number
  readonly escrowWaits: number
  readonly trippedKeys: number
  readonly exhaustedBranches: number
  readonly suppressedRepeats: number
}

export interface VerdictGateOptions extends BranchEconomyBudgetInput {
  /** Telemetry sink invoked once per cooldown entered (key or branch budget). */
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

interface KeyState { count: number; cooling: boolean }
interface BranchState { epoch: number; total: number; cooling: boolean; keys: Map<string, KeyState> }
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

  /** Record one verify reject on a branch and return the structured (always non-fatal) gate decision. */
  recordReject(input: VerdictRejectInput): VerdictAllowedDecision {
    const r = normalizeReject(input)
    const branch = this.#branch(r.branchId)
    if (isZeroPenaltyEscrow(r.reasonCode)) {
      this.#escrowWaits += 1
      const strikesRemaining = this.budgets.maxIdenticalRejects
      return allowed(r, { attempt: 0, strikesRemaining, totalRejects: branch.total, escrow: true, cooldown: false })
    }
    if (r.evidenceEpoch > branch.epoch) { // new evidence lifts every cooldown and refills the branch budget
      Object.assign(branch, { epoch: r.evidenceEpoch, total: 0, cooling: false }).keys.clear()
    }
    const keyId = JSON.stringify([r.opKey, r.oracleClass, r.reasonCode])
    const key = branch.keys.get(keyId) ?? { count: 0, cooling: false }
    if (key.cooling || branch.cooling) {
      this.#suppressedRepeats += 1
      return this.#cooldown(r, key.count, branch.total)
    }
    key.count += 1
    branch.total += 1
    branch.keys.set(keyId, key)
    this.#countedRejects += 1
    if (branch.total >= this.budgets.maxTotalRejects) {
      branch.cooling = true
      key.cooling = key.count >= this.budgets.maxIdenticalRejects
      this.#exhaustedBranches += 1
      this.#emit(r, 'branch_reject_budget_cooldown', key.count, branch.total)
      return this.#cooldown(r, key.count, branch.total)
    }
    if (key.count >= this.budgets.maxIdenticalRejects) {
      key.cooling = true
      this.#trippedKeys += 1
      this.#emit(r, 'key_cooldown', key.count, branch.total)
      return this.#cooldown(r, key.count, branch.total)
    }
    const strikesRemaining = this.budgets.maxIdenticalRejects - key.count
    return allowed(r, { attempt: key.count, strikesRemaining, totalRejects: branch.total, escrow: false, cooldown: false })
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
      state = { epoch: 0, total: 0, cooling: false, keys: new Map() }
      this.#branches.set(branchId, state)
    }
    return state
  }

  #cooldown(r: NormalizedReject, attempt: number, totalRejects: number): VerdictAllowedDecision {
    return allowed(r, { attempt, strikesRemaining: 0, totalRejects, escrow: false, cooldown: true })
  }

  #emit(r: NormalizedReject, haltCode: VerdictHaltCode, attempt: number, totalRejects: number): void {
    this.#onTrip?.({
      event: 'verdict_gate_cooldown', branchId: r.branchId, haltCode, opKey: r.opKey, oracleClass: r.oracleClass,
      reasonCode: r.reasonCode, failedStage: r.failedStage, evidenceEpoch: r.evidenceEpoch, attempt, totalRejects,
      maxIdenticalRejects: this.budgets.maxIdenticalRejects, maxTotalRejects: this.budgets.maxTotalRejects,
    })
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

interface AllowedShape {
  readonly attempt: number; readonly strikesRemaining: number; readonly totalRejects: number
  readonly escrow: boolean; readonly cooldown: boolean
}

function allowed(r: NormalizedReject, d: AllowedShape): VerdictAllowedDecision {
  const nextValidAction: VerdictNextAction = d.escrow ? 'await_world_ready' : d.cooldown ? 'pivot_to_new_evidence' : 'repair_then_retry'
  return { allowed: true, tripped: false, ...d, diagnostic: { failedStage: r.failedStage, reasonCode: r.reasonCode, nextValidAction } }
}
