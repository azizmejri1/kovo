/**
 * W7-P1: run-scoped RBAC weak-permission hunter pivot (layer `engine`, non-kernel).
 *
 * A live `intra_tenant_rbac_bfla` rejection whose missing role premise settled on an operation the policy model guards ONLY
 * with a weak (role-less) permission guard (`premiseBasis: weak_perm_only`) cannot become a role bypass: member access is the
 * expected behaviour. The memo records that operation, the hunter gets a fixed secret-free pivot hint (test object ownership
 * with `tenancy_canary`, or pivot RBAC to a role-premised operation), and a REPEAT RBAC attempt on the memoized operation is
 * refused before the kernel as an argument-shape rejection (`verify_finding_args`: never settled, no cell / tap / escrow
 * effect). The first attempt on any operation always reaches the kernel; this can only reduce kernel calls, never confirm.
 */
import type {
  PolicyOperationIndex,
  RecordedRequestShape,
} from '../verify/inline/role-premise-coverage.ts'
import { decodeRecordedRequest } from '../verify/inline/role-premise-coverage.ts'
import { finalRbacPremiseRejectCode } from '../verify/leads/reject-lattice.ts'
import { leadOrigin } from '../verify/leads/rejection-tap.ts'
import { splitLeadOperationKey } from '../core/url/lead-operation-key.ts'
import { splitOperationSuffix, type CanonicalOperationKey } from '../protocol/operation-key.ts'
import { reject } from './tools/verify-finding-host-claim.ts'

const RBAC_ORACLE = 'intra_tenant_rbac_bfla'
const WEAK_PERM_REPEAT_CODE = 'rbac_weak_perm_only_repeat'
// kovo-cap: physical:WEAK_PERM_PIVOT_MEMO_OOM_GUARD — run-scoped memo entries (FIFO eviction, reported via `onEvicted`).
const PIVOT_MEMO_ENTRY_LIMIT = 256
// kovo-cap: render:lane=weak_perm_pivot_hint — role-premised pivot keys rendered per hint (the tail is counted as `+N more`).
const PIVOT_HINT_KEY_LIMIT = 5

export interface WeakPermPivotDeps {
  /** Host exchange resolver (recorded seam exchanges, else the host fact log); cited ids are never LLM-authored requests. */
  readonly resolveExchange: (id: string) => RecordedRequestShape | undefined
  readonly policyIndex: () => PolicyOperationIndex | null | undefined
  /** Truncation telemetry: the memo evicted its oldest entry at the physical cap. */
  readonly onEvicted: (memoSize: number) => void
}
/** The `verify_finding` argument subset the pivot reads. */
export interface WeakPermPivotArgs {
  readonly oracle?: string
  readonly terminalExchangeId?: string
}
type PivotRejection = ReturnType<typeof reject>

export interface WeakPermPivot {
  /** Repeat RBAC attempt on a memoized weak-perm-only operation -> pre-kernel rejection carrying the pivot hint; else null. */
  preGate(args: WeakPermPivotArgs, citedIds: readonly string[]): PivotRejection | null
  /** Record a settled weak-perm-only missing-premise rejection; returns the pivot hint to hand the hunter (else null).
   * `judgedExchangeId` is the kernel's host-replayed probe (`out.probeExchangeId`): the memo keys on the operation the
   * settlement actually judged, never on a trailing readback / setup cite. */
  observe(
    args: WeakPermPivotArgs,
    citedIds: readonly string[],
    settled: { readonly reason: string; readonly premiseBasis?: 'weak_perm_only' } | null,
    judgedExchangeId?: string,
  ): string | null
}

/** The lattice's own missing-premise set: exactly the codes an `op_unguarded` coverage would re-code as final. */
const isMissingPremiseCode = (code: string): boolean =>
  finalRbacPremiseRejectCode(code, 'op_unguarded') !== code

/** True when a `[socketio:]METHOD path[#opId]` key carries a recognized protocol opId (never a bare `#fragment`). */
const isMultiplexedKey = (key: string): boolean =>
  splitOperationSuffix(splitLeadOperationKey(key).path).opId !== ''

/** Same transport first: a multiplexed (`#opId`) key ranks first for a non-REST probe, a bare-path key for a REST probe. */
function pivotHint(transport: string, index: PolicyOperationIndex | null | undefined): string {
  const weak = new Set(index?.weakPermOnly ?? [])
  const multiplexed = transport !== 'rest'
  const premised = (index?.guarded ?? []).filter(k => !weak.has(k))
  const ranked = [
    ...premised.filter(k => isMultiplexedKey(k) === multiplexed),
    ...premised.filter(k => isMultiplexedKey(k) !== multiplexed),
  ]
  // kovo-cap: render:lane=weak_perm_pivot_hint — tail counted below.
  const shown = ranked.slice(0, PIVOT_HINT_KEY_LIMIT)
  const more = ranked.length - shown.length
  const siblings =
    shown.length > 0
      ? ` or pivot intra_tenant_rbac_bfla to a role-premised operation: ${shown.join(', ')}${more > 0 ? ` (+${more} more)` : ''}`
      : ''
  return (
    'Member access to this operation is expected: the policy model guards it only with a permission guard naming no ' +
    'privileged role, so a role bypass cannot apply. Do not retry intra_tenant_rbac_bfla on it; test object ownership ' +
    `with oracle tenancy_canary instead${siblings}.`
  )
}

export function createWeakPermPivot(deps: WeakPermPivotDeps): WeakPermPivot {
  const memo = new Set<string>()
  // Memo key: origin + the decoded request's full CanonicalOperationKey (protocol opId included, never path-truncated).
  const memoKey = (origin: string, op: CanonicalOperationKey): string =>
    `${leadOrigin(origin)} ${op}`
  const operationOf = (id: string | undefined) => {
    const ex = id ? deps.resolveExchange(id) : undefined
    if (!ex) return null
    const req = decodeRecordedRequest(ex)
    return { key: memoKey(ex.origin, req.operationKey), transport: req.transport }
  }
  // BH21-04: the target is unambiguous only when explicitly named or singly cited; a multi-cite without a terminal never
  // guesses its trailing id (often a readback), so preGate fails open to the kernel and observe needs the judged probe.
  const terminalOf = (args: WeakPermPivotArgs, citedIds: readonly string[]) =>
    operationOf(
      args.terminalExchangeId?.trim() || (citedIds.length === 1 ? citedIds[0] : undefined),
    )
  const isRbac = (args: WeakPermPivotArgs): boolean => args.oracle?.trim() === RBAC_ORACLE
  return {
    preGate(args, citedIds) {
      if (!isRbac(args) || memo.size === 0) return null
      const term = terminalOf(args, citedIds)
      if (!term || !memo.has(term.key)) return null
      return reject(WEAK_PERM_REPEAT_CODE, pivotHint(term.transport, deps.policyIndex()))
    },
    observe(args, citedIds, settled, judgedExchangeId) {
      if (settled?.premiseBasis !== 'weak_perm_only' || !isMissingPremiseCode(settled.reason))
        return null
      const term = operationOf(judgedExchangeId?.trim()) ?? terminalOf(args, citedIds)
      if (!term) return null
      if (!memo.has(term.key)) {
        memo.add(term.key)
        if (memo.size > PIVOT_MEMO_ENTRY_LIMIT) {
          memo.delete(memo.values().next().value!)
          deps.onEvicted(memo.size)
        }
      }
      return pivotHint(term.transport, deps.policyIndex())
    },
  }
}
