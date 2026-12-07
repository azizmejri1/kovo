/**
 * C19 W1: the ONE settlement of a rejected live `verify_chain` attempt (coverage cell + silent lead tap).
 *
 * Coverage laundering fix: a rejection reports `no_issue_found` ONLY when its reject code classifies `refuted` on the
 * closed lattice (`classifyKernelRejectCode`) AND the terminal was host-recorded. A `premise_gap` / `flash_suppliable` /
 * `glue` / custody / integrity rejection is not evidence of safety: it reports `needs_follow_up` with a structured
 * `proofGapReason` (`<class>:<code>`). The same structured codes feed the run's review-lead escrow through the tap;
 * nothing here changes the tool response returned to the model.
 */
import {
  classifyKernelRejectCode,
  finalRbacPremiseRejectCode,
  isClassifiedRejectCode,
} from '../verify/leads/reject-lattice.ts'
import {
  classifyExchangePremiseCoverage,
  type PolicyOperationIndex,
  type PremiseCoverage,
} from '../verify/inline/role-premise-coverage.ts'
import type { RecordedRequestExchange } from '../verify/compiler/trace-proof-compiler-types.ts'
import type { HostFactLog } from '../host-fact-log.ts'
import {
  createLeadRejectionTap,
  leadOperationKey,
  type LeadRejectionTap,
} from '../verify/leads/rejection-tap.ts'
import { isNonAuthzOracle } from '../verify/compiler/non-authz-trace-verify.ts'
import { splitOperationSuffix } from '../protocol/operation-key.ts'
import type { LiveRunSession } from './live-bootstrap.ts'
import { V9_SWEEP_COVERAGE_CATEGORY, type V9CoverageLedger } from './live-seam-helpers.ts'
import { isAuthzVerifyFindingOracle } from './tools/verify-finding.ts'

export interface V9RejectedVerify {
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly vulnClass: string
  readonly category: string
  readonly cleanReason: string
  /** Host verify gap (`v9_kernel_rejected` when the kernel judged; a glue gap otherwise). */
  readonly gap: string
  readonly kernelRan: boolean
  readonly kernelReason?: string | null
  readonly kernelRejectedBy?: string | null
  readonly oracle?: string | null
  readonly terminalExchangeId: string
  /** The terminal exchange was host-recorded on the draft's origin. */
  readonly terminalRecorded: boolean
  readonly exchangeIds: readonly string[]
  /** Host replay probe that keyed the rejecting kernel input snapshot (witness-replayed verify); tap-only. */
  readonly tapProbeExchangeId?: string
}

/** Structural reject code of one attempt: the first lattice-classified kernel code, else the kernel reason / gap. */
export function v9RejectCode(
  r: Pick<V9RejectedVerify, 'gap' | 'kernelRan' | 'kernelReason' | 'kernelRejectedBy'>,
): string {
  if (r.gap !== 'v9_kernel_rejected' || !r.kernelRan) return r.gap
  const codes = [r.kernelReason, r.kernelRejectedBy].filter((c): c is string => !!c?.trim())
  return codes.find(isClassifiedRejectCode) ?? codes[0] ?? r.gap
}

export function settleV9RejectedVerify(
  coverage: Pick<V9CoverageLedger, 'report'>,
  tap: LeadRejectionTap | null | undefined,
  r: V9RejectedVerify,
): void {
  const code = v9RejectCode(r)
  const cls = classifyKernelRejectCode(code)
  const refuted = cls === 'refuted' && r.terminalRecorded
  coverage.report({
    origin: r.origin,
    category: r.category,
    route: `${r.method.toUpperCase()} ${r.path.split('?')[0]}`,
    summary: `Option 7 v9 verify_chain rejected a ${r.vulnClass} candidate: ${r.cleanReason}`,
    ...(refuted
      ? { status: 'no_issue_found', exchangeIds: [r.terminalExchangeId] }
      : {
          status: 'needs_follow_up',
          proofGapReason: r.terminalRecorded ? `${cls}:${code}` : r.gap,
        }),
  })
  tap?.observe({
    family: r.vulnClass,
    oracle: r.oracle ?? r.vulnClass,
    reasonCode: code,
    origin: r.origin,
    method: r.method,
    path: r.path,
    probeExchangeId: r.tapProbeExchangeId ?? r.terminalExchangeId,
    exchangeIds: r.exchangeIds,
  })
}

const OP_KEY_RE = /^([A-Z]+)\s+(\/\S*)$/

/** Tap one host-adjudicated / script-proof kernel rejection (codes + host exchange ids only). */
export function tapAdjudicatedRejection(
  tap: LeadRejectionTap | null | undefined,
  r: {
    readonly family: string
    readonly oracle: string
    /** Candidate reject codes, most specific first; the first lattice-classified one wins. */
    readonly codes: ReadonlyArray<string | null | undefined>
    readonly operationKey?: string | null
    readonly exchangeIds: readonly string[]
  },
): void {
  if (!tap) return
  const codes = r.codes.filter((c): c is string => !!c?.trim())
  const op = r.operationKey ? OP_KEY_RE.exec(r.operationKey.split('#')[0]!.trim()) : null
  tap.observe({
    family: r.family,
    oracle: r.oracle,
    reasonCode: codes.find(isClassifiedRejectCode) ?? codes[0] ?? null,
    // BH16-04: the multiplexed `#<opId>` suffix stays part of the lead identity (wire path matching drops it).
    ...(op
      ? { method: op[1]!, path: op[2]!, opId: splitOperationSuffix(r.operationKey).opId }
      : {}),
    exchangeIds: r.exchangeIds,
  })
}

/** Structured, secret-free settlement of one rejected `verify_finding` (feeds `v9.option7.verify_result`). */
export interface VerifyFindingRejectSettlement {
  /** Vulnerability family the lead/coverage cell is keyed by (the requested non-AuthZ class, else the oracle). */
  readonly family: string
  /** Kernel (sub-)oracle that judged, else the requested oracle. */
  readonly oracleId: string
  /** Lattice reject code the tap/escrow classified (never blank). */
  readonly reason: string
  readonly rejectClass: string
  readonly failedStage: string
  readonly operationKey: string | null
  /** RBAC only: structural policy coverage of the terminal operation
   * (`op_guarded | op_guarded_unbindable | op_unguarded | op_unbound`). */
  readonly premiseCoverage?: PremiseCoverage
  /** RBAC `op_guarded_unbindable` only (a restricting guard binds but no kernel-bindable role premise does, e.g. a weak
   * role-less permission guard): feeds the hunter weak-permission pivot memo instead of a generic missing-premise retry
   * loop. Never changes the reason / class / cell (the attempt stays a `premise_gap` follow-up). */
  readonly premiseBasis?: 'weak_perm_only'
}

/**
 * Witness-replay preflight failures (`rejectedBy: witness_replay`, e.g. `no_victim_setup`) never reached the kernel:
 * they settle as `preflight_<code>` (lattice `glue`), so they can neither poison the escrow key nor report the cell
 * `no_issue_found`.
 */
const WITNESS_REPLAY_REJECTOR = 'witness_replay'

/** The request shape settlement reads from a terminal exchange (recorded, or resolved from the host fact log). */
type VerifyRejectExchange = Pick<
  RecordedRequestExchange,
  'exchangeId' | 'origin' | 'method' | 'pathAndQuery' | 'requestHeaders' | 'requestBody'
>

/** REPL-cited (`ExploreRpcServer`) exchanges land only in the host fact log, never in the seam's `recordedExchanges`. */
export function factLogExchangeResolver(
  factLog: Pick<HostFactLog, 'getExchange'>,
): (id: string) => VerifyRejectExchange | undefined {
  return id => {
    const f = factLog.getExchange(id)
    if (!f) return undefined
    const { exchangeId, origin, method, pathAndQuery, requestHeaders } = f
    return {
      exchangeId,
      origin,
      method,
      pathAndQuery,
      requestHeaders,
      ...(f.rawRequestBody !== null ? { requestBody: f.rawRequestBody } : {}),
    }
  }
}
const RBAC_ORACLE = 'intra_tenant_rbac_bfla'

/**
 * C17 `verify_finding` kernel rejection (Modes A/B/C) -> the ONE settlement (`settleV9RejectedVerify`: coverage cell +
 * silent tap) when the terminal resolves to an origin, else a bare tap. Mode D rides on `submit_verify_script`, which
 * taps itself; argument-shape rejections (`verify_finding_args`) carry no kernel evidence and are never settled.
 * Returns the structured settlement (null when nothing settled) for the caller's verify-result telemetry.
 */
export function settleVerifyFindingRejection(
  coverage: Pick<V9CoverageLedger, 'report'>,
  tap: LeadRejectionTap | null | undefined,
  args: {
    readonly oracle?: string
    readonly terminalExchangeId?: string
    readonly reproducer?: ReadonlyArray<{
      readonly origin: string
      readonly method: string
      readonly path: string
    }>
  },
  out: {
    readonly verified: boolean
    readonly mode: string | null
    readonly failureCode?: string
    readonly rejectedBy?: string
    readonly nextHint?: string
    readonly probeExchangeId?: string
  },
  exchangeIds: readonly string[],
  recordedExchanges: readonly RecordedRequestExchange[],
  policyIndex?: PolicyOperationIndex | null,
  /** Host fact-log fallback for cited ids that never entered `recordedExchanges` (REPL / `ExploreRpcServer` sends). */
  resolveExchange?: (id: string) => VerifyRejectExchange | undefined,
): VerifyFindingRejectSettlement | null {
  if (out.verified || out.mode === 'D' || out.rejectedBy === 'verify_finding_args') return null
  const requested = args.oracle?.trim() || null
  const kernelOracle = out.rejectedBy?.startsWith('kernel:')
    ? out.rejectedBy.slice('kernel:'.length)
    : null
  const oracle = kernelOracle ?? requested ?? 'verify_finding'
  // Non-AuthZ kernels judge under sub-oracle ids (`authority_twin_mass_assign`); the family is the requested class.
  const nonAuthz = !!requested && isNonAuthzOracle(requested)
  const family = nonAuthz ? requested : oracle
  const preflight = out.rejectedBy === WITNESS_REPLAY_REJECTOR
  const failureCode = out.failureCode?.trim() || null
  const lookupEx = (id: string | null | undefined): VerifyRejectExchange | undefined =>
    id ? (recordedExchanges.find(ex => ex.exchangeId === id) ?? resolveExchange?.(id)) : undefined
  const citedProbeId = args.terminalExchangeId ?? exchangeIds.at(-1) ?? null
  // Kernel-first: a non-preflight rejection judged the host-replayed `out.probeExchangeId`; the cited ids may live only
  // in the REPL fact log or end on a non-probe arm (setup / readback), so they are the fallback.
  const termEx = (!preflight ? lookupEx(out.probeExchangeId) : undefined) ?? lookupEx(citedProbeId)
  const probeExchangeId = termEx?.exchangeId ?? out.probeExchangeId ?? citedProbeId
  const last = args.reproducer?.at(-1)
  const target = termEx
    ? { origin: termEx.origin, method: termEx.method, path: termEx.pathAndQuery }
    : last
  const failedStage = failureCode ?? out.rejectedBy ?? 'rejected'
  // An RBAC premise miss on an operation the policy model extracted WITHOUT a restricting guard is final (not a premise gap).
  const premiseCoverage =
    oracle === RBAC_ORACLE && !preflight && termEx
      ? classifyExchangePremiseCoverage(termEx, policyIndex)
      : undefined
  const weakPermOnly = premiseCoverage === 'op_guarded_unbindable'
  const r: Omit<V9RejectedVerify, 'origin' | 'method' | 'path'> = {
    vulnClass: family,
    // AuthZ (incl. the omitted-oracle default) covers the access-control cell; non-AuthZ families are class names.
    category: nonAuthz && !isAuthzVerifyFindingOracle(oracle) ? family : V9_SWEEP_COVERAGE_CATEGORY,
    cleanReason: `verify_finding ${failedStage}`,
    gap: preflight ? `preflight_${failureCode ?? WITNESS_REPLAY_REJECTOR}` : 'v9_kernel_rejected',
    kernelRan: !preflight,
    kernelReason:
      preflight || !failureCode ? null : finalRbacPremiseRejectCode(failureCode, premiseCoverage),
    kernelRejectedBy: preflight ? null : (out.rejectedBy ?? null),
    oracle,
    terminalExchangeId: termEx?.exchangeId ?? probeExchangeId ?? '',
    terminalRecorded: !!termEx,
    exchangeIds,
    ...(out.probeExchangeId ? { tapProbeExchangeId: out.probeExchangeId } : {}),
  }
  const reason = v9RejectCode(r)
  const settled: VerifyFindingRejectSettlement = {
    family,
    oracleId: oracle,
    reason,
    rejectClass: classifyKernelRejectCode(reason),
    failedStage,
    operationKey: target ? leadOperationKey(target.method, target.path) : null,
    ...(premiseCoverage ? { premiseCoverage } : {}),
    ...(weakPermOnly ? { premiseBasis: 'weak_perm_only' as const } : {}),
  }
  if (!target) {
    tap?.observe({
      family,
      oracle,
      reasonCode: reason,
      probeExchangeId: out.probeExchangeId ?? probeExchangeId,
      exchangeIds,
    })
    return settled
  }
  settleV9RejectedVerify(coverage, tap, {
    ...r,
    origin: target.origin,
    method: target.method,
    path: target.path,
  })
  return settled
}

/** `verify_claim` / `run_experiment` host-adjudicated rejection (unpersisted outcome) -> silent tap. */
export function tapAdjudicationOutcome(
  tap: LeadRejectionTap | null | undefined,
  out: {
    readonly vulnClass: string
    readonly oracleId: string
    readonly rejectedBy: string | null
    readonly operationKey: string | null
    readonly exchangeIds: readonly string[]
  },
): void {
  tapAdjudicatedRejection(tap, {
    family: out.vulnClass,
    oracle: out.oracleId,
    codes: [out.rejectedBy],
    operationKey: out.operationKey,
    exchangeIds: out.exchangeIds,
  })
}

/** `submit_verify_script` kernel rejection (script proof + optional host adjudication) -> silent tap. */
export function tapScriptProofRejection(
  tap: LeadRejectionTap | null | undefined,
  adj: Parameters<typeof tapAdjudicationOutcome>[1] | null | undefined,
  proof: {
    readonly verdict: { readonly reason?: string | null; readonly rejectedBy?: string | null }
    readonly hostTranscript?: {
      readonly entries?: ReadonlyArray<{ readonly exchangeId: string }>
    } | null
  },
  vulnClassHint: string | null | undefined,
): void {
  tapAdjudicatedRejection(tap, {
    family: adj?.vulnClass ?? vulnClassHint ?? 'unknown',
    oracle: adj?.oracleId ?? 'submit_verify_script',
    codes: [adj?.rejectedBy, proof.verdict.rejectedBy, proof.verdict.reason],
    operationKey: adj?.operationKey,
    exchangeIds: adj?.exchangeIds ?? (proof.hostTranscript?.entries ?? []).map(e => e.exchangeId),
  })
}

/** The live seam's ONE rejection tap over its brokered exchanges + session statics (C19-E1). */
export function createSessionLeadTap(
  session: Pick<
    LiveRunSession,
    'reviewLeadEscrow' | 'run' | 'graph' | 'grant' | 'policyLeads' | 'hostRolePremises' | 'routes'
  >,
  recordedExchanges: readonly RecordedRequestExchange[],
  onEvent: (kind: string, message: string, detail: Record<string, unknown>) => void,
): LeadRejectionTap {
  const { graph } = session
  return createLeadRejectionTap({
    escrow: session.reviewLeadEscrow,
    runId: session.run.id,
    kisStore: graph.storage,
    recordedExchanges: () => recordedExchanges,
    ...(session.grant.personas ? { personas: session.grant.personas } : {}),
    policyLeads: session.policyLeads,
    hostRolePremises: session.hostRolePremises,
    runWorkload: session.routes.length,
    onTapped: () => graph.trace.count('seam.lead.tapped'),
    onTapFailed: errorName =>
      onEvent('v9.lead.tap_failed', 'Review lead tap failed.', { errorName }),
  })
}
