/**
 * Authoritative persisted lifecycle transition contract (`R3-20`), hosted in `core` so the storage
 * layer enforces it without importing `app`:
 *  1. Total transition tables for persisted entities (`run`, `worker`, `chainStep`,
 *     `approval`, `lease`, `boardMember`) in warn mode by default (structured telemetry)
 *     or enforced mode (`KOVO_LIFECYCLE_ENFORCE=1` / `{ mode: 'enforce' }`).
 *  2. The per-store startup-recovery marker and reclaimed `lab_containers` stash.
 *
 * SQL co-transitions and startup crash recovery live in `storage/repos/lifecycle-persistence.ts`;
 * `src/server/lifecycle.ts` re-exports both and adds the emit-only liveness checker.
 */
import type { RunStatus, WorkerStatus } from '../../../domain.ts'
import { STEP_STATUS, type ChainStepStatus } from '../../../step-status.ts'
import { assertNever } from '../../run-status.ts'

export type ApprovalRequestStatus = 'pending' | 'approved' | 'denied' | 'expired' | 'canceled'
export type ApprovalLeaseStatus = 'active' | 'exhausted' | 'expired' | 'revoked'
export type BoardMemberLifecycleState = 'waiting' | 'working' | 'retired'

export type LifecycleEntityKind =
  | 'run'
  | 'worker'
  | 'chainStep'
  | 'approval'
  | 'lease'
  | 'boardMember'

export type LifecycleEnforcementMode = 'warn' | 'enforce'

export interface ReclaimedLabContainerRef {
  runId: string
  containerName: string
}

const pendingStoreStartupReclaimedContainers = new WeakMap<object, ReclaimedLabContainerRef[]>()
const recoveredStartupStores = new WeakSet<object>()

/** Record that `storeKey` has completed startup recovery at open (preventing duplicate recovery after live runs start). */
export function markStoreStartupRecovered(storeKey: object): void {
  recoveredStartupStores.add(storeKey)
}

/** True when `storeKey` already executed startup recovery (at `Store` open or `AppRuntime.startupRecover()`). */
export function isStoreStartupRecovered(storeKey: object): boolean {
  return recoveredStartupStores.has(storeKey)
}

/**
 * Stash `lab_containers` rows reclaimed during standalone `Store` startup so a subsequent
 * `AppRuntime.startupRecover()` or `Execution.start()` call still hands them to `LabRunner.ensureStartupRecovery`.
 */
export function recordStoreStartupReclaimedContainers(
  storeKey: object,
  containers: readonly ReclaimedLabContainerRef[],
): void {
  markStoreStartupRecovered(storeKey)
  if (containers.length === 0) return
  const existing = pendingStoreStartupReclaimedContainers.get(storeKey) ?? []
  pendingStoreStartupReclaimedContainers.set(storeKey, [...existing, ...containers])
}

/** Drain and return any stashed reclaimed `lab_containers` rows for `storeKey`. */
export function consumeStoreStartupReclaimedContainers(storeKey: object): ReclaimedLabContainerRef[] {
  const existing = pendingStoreStartupReclaimedContainers.get(storeKey)
  if (!existing || existing.length === 0) return []
  pendingStoreStartupReclaimedContainers.delete(storeKey)
  return existing
}

const NON_TERMINAL_STEP_TARGETS: readonly ChainStepStatus[] = [
  'pending',
  'ready',
  'running',
  'blocked',
  'complete',
  'tainted',
  'canceled',
  'infra_failed',
  'turn_capped',
  'nudged_out',
  'rotated_partial',
  'model_failure',
]

function buildChainStepTransitionTable(): Readonly<Record<ChainStepStatus, ReadonlySet<ChainStepStatus>>> {
  const table = {} as Record<ChainStepStatus, ReadonlySet<ChainStepStatus>>
  const allStatuses = Object.keys(STEP_STATUS) as ChainStepStatus[]
  for (const status of allStatuses) {
    switch (status) {
      case 'pending':
        table[status] = new Set<ChainStepStatus>(['ready', 'blocked', 'tainted', 'canceled', 'running'])
        break
      case 'ready':
        table[status] = new Set<ChainStepStatus>(['running', 'blocked', 'tainted', 'canceled', 'pending'])
        break
      case 'running':
        table[status] = new Set<ChainStepStatus>(NON_TERMINAL_STEP_TARGETS.filter(s => s !== 'running'))
        break
      case 'blocked':
        table[status] = new Set<ChainStepStatus>(['pending', 'ready', 'tainted', 'canceled'])
        break
      case 'complete':
      case 'canceled':
      case 'infra_failed':
      case 'turn_capped':
      case 'nudged_out':
      case 'rotated_partial':
      case 'model_failure':
        // Terminal step statuses can only be tainted on retroactive scope revocation or re-opened to ready by explicit retry/requeue.
        table[status] = new Set<ChainStepStatus>(['tainted', 'ready'])
        break
      case 'tainted':
        table[status] = new Set<ChainStepStatus>()
        break
      default:
        assertNever(status, 'Unhandled ChainStepStatus in lifecycle transition table')
    }
  }
  return Object.freeze(table)
}

/**
 * Total persisted transition tables for all 6 lifecycle entities.
 * Terminal run statuses (`stopped`, `failed`, `complete`) have ZERO outgoing edges.
 */
export const LIFECYCLE_TRANSITION_TABLES = Object.freeze({
  run: Object.freeze<Record<RunStatus, ReadonlySet<RunStatus>>>({
    waiting: new Set<RunStatus>(['running', 'paused', 'stopped', 'failed', 'complete']),
    running: new Set<RunStatus>(['waiting', 'paused', 'budget_paused', 'stopped', 'failed', 'complete']),
    paused: new Set<RunStatus>(['waiting', 'running', 'budget_paused', 'stopped', 'failed', 'complete']),
    budget_paused: new Set<RunStatus>(['waiting', 'running', 'paused', 'stopped', 'failed', 'complete']),
    stopped: new Set<RunStatus>(),
    failed: new Set<RunStatus>(),
    complete: new Set<RunStatus>(),
  }),
  worker: Object.freeze<Record<WorkerStatus, ReadonlySet<WorkerStatus>>>({
    queued: new Set<WorkerStatus>(['running', 'paused', 'waiting_approval', 'complete', 'canceled', 'failed']),
    running: new Set<WorkerStatus>(['queued', 'paused', 'waiting_approval', 'complete', 'canceled', 'failed']),
    paused: new Set<WorkerStatus>(['queued', 'running', 'canceled', 'failed']),
    waiting_approval: new Set<WorkerStatus>(['queued', 'running', 'paused', 'canceled', 'failed']),
    complete: new Set<WorkerStatus>(),
    canceled: new Set<WorkerStatus>(),
    failed: new Set<WorkerStatus>(),
  }),
  chainStep: buildChainStepTransitionTable(),
  approval: Object.freeze<Record<ApprovalRequestStatus, ReadonlySet<ApprovalRequestStatus>>>({
    pending: new Set<ApprovalRequestStatus>(['approved', 'denied', 'expired', 'canceled']),
    approved: new Set<ApprovalRequestStatus>(),
    denied: new Set<ApprovalRequestStatus>(),
    expired: new Set<ApprovalRequestStatus>(),
    canceled: new Set<ApprovalRequestStatus>(),
  }),
  lease: Object.freeze<Record<ApprovalLeaseStatus, ReadonlySet<ApprovalLeaseStatus>>>({
    active: new Set<ApprovalLeaseStatus>(['exhausted', 'expired', 'revoked']),
    exhausted: new Set<ApprovalLeaseStatus>(['active', 'revoked']),
    expired: new Set<ApprovalLeaseStatus>(['active', 'revoked']),
    revoked: new Set<ApprovalLeaseStatus>(),
  }),
  boardMember: Object.freeze<Record<BoardMemberLifecycleState, ReadonlySet<BoardMemberLifecycleState>>>({
    waiting: new Set<BoardMemberLifecycleState>(['working', 'retired']),
    working: new Set<BoardMemberLifecycleState>(['waiting', 'retired']),
    retired: new Set<BoardMemberLifecycleState>(['waiting']),
  }),
})

export class IllegalLifecycleTransitionError extends Error {
  readonly code = 'ILLEGAL_LIFECYCLE_TRANSITION'
  readonly entity: LifecycleEntityKind
  readonly from: string
  readonly to: string

  constructor(entity: LifecycleEntityKind, from: string, to: string, context?: string) {
    super(`Illegal ${entity} lifecycle transition: ${from} -> ${to}${context ? ` (${context})` : ''}.`)
    this.name = 'IllegalLifecycleTransitionError'
    this.entity = entity
    this.from = from
    this.to = to
  }
}

export interface TransitionValidationOptions {
  mode?: LifecycleEnforcementMode
  context?: string
  runId?: string | null
  entityId?: string | null
  onWarning?: (warning: LifecycleTransitionWarning) => void
  env?: NodeJS.ProcessEnv
}

export interface LifecycleTransitionWarning {
  entity: LifecycleEntityKind
  from: string
  to: string
  context?: string
  runId?: string | null
  entityId?: string | null
  at: number
}

export interface TransitionValidationResult {
  allowed: boolean
  sameState: boolean
  warning?: LifecycleTransitionWarning
}

function resolveEnforcementMode(options?: TransitionValidationOptions): LifecycleEnforcementMode {
  if (options?.mode) return options.mode
  const env = options?.env ?? process.env
  return env.KOVO_LIFECYCLE_ENFORCE === '1' ? 'enforce' : 'warn'
}

/**
 * Validate a persisted lifecycle transition against `LIFECYCLE_TRANSITION_TABLES`.
 * Runs in warn mode with structured telemetry by default; throws `IllegalLifecycleTransitionError`
 * when `mode === 'enforce'` or `KOVO_LIFECYCLE_ENFORCE=1`.
 */
export function validateLifecycleTransition(
  entity: LifecycleEntityKind,
  from: string,
  to: string,
  options?: TransitionValidationOptions,
): TransitionValidationResult {
  if (from === to) return { allowed: true, sameState: true }
  const table = LIFECYCLE_TRANSITION_TABLES[entity] as Readonly<Record<string, ReadonlySet<string>>>
  const allowedNext = table[from]
  if (allowedNext && allowedNext.has(to)) {
    return { allowed: true, sameState: false }
  }
  const warning: LifecycleTransitionWarning = {
    entity,
    from,
    to,
    ...(options?.context ? { context: options.context } : {}),
    ...(options?.runId !== undefined ? { runId: options.runId } : {}),
    ...(options?.entityId !== undefined ? { entityId: options.entityId } : {}),
    at: Date.now(),
  }
  const mode = resolveEnforcementMode(options)
  if (mode === 'enforce') {
    throw new IllegalLifecycleTransitionError(entity, from, to, options?.context)
  }
  options?.onWarning?.(warning)
  return { allowed: false, sameState: false, warning }
}
