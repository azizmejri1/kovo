/**
 * C19 W1: the ONE settlement of a rejected live `verify_chain` attempt (coverage cell + silent lead tap).
 *
 * Coverage laundering fix: a rejection reports `no_issue_found` ONLY when its reject code classifies `refuted` on the
 * closed lattice (`classifyKernelRejectCode`) AND the terminal was host-recorded. A `premise_gap` / `flash_suppliable` /
 * `glue` / custody / integrity rejection is not evidence of safety: it reports `needs_follow_up` with a structured
 * `proofGapReason` (`<class>:<code>`). The same structured codes feed the run's review-lead escrow through the tap;
 * nothing here changes the tool response returned to the model.
 */
import { classifyKernelRejectCode, isClassifiedRejectCode } from '../verify/leads/reject-lattice.ts'
import type { RecordedRequestExchange } from '../verify/compiler/trace-proof-compiler-types.ts'
import { createLeadRejectionTap, type LeadRejectionTap } from '../verify/leads/rejection-tap.ts'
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
    ...(op ? { method: op[1]!, path: op[2]! } : {}),
    exchangeIds: r.exchangeIds,
  })
}

/**
 * C17 `verify_finding` kernel rejection (Modes A/B/C) -> the ONE settlement (`settleV9RejectedVerify`: coverage cell +
 * silent tap) when the terminal resolves to an origin, else a bare tap. Mode D rides on `submit_verify_script`, which
 * taps itself; argument-shape rejections (`verify_finding_args`) carry no kernel evidence and are never settled.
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
): void {
  if (out.verified || out.mode === 'D' || out.rejectedBy === 'verify_finding_args') return
  const oracle = out.rejectedBy?.startsWith('kernel:')
    ? out.rejectedBy.slice('kernel:'.length)
    : (args.oracle?.trim() ?? 'verify_finding')
  const probeExchangeId = args.terminalExchangeId ?? exchangeIds.at(-1) ?? null
  const termEx = probeExchangeId
    ? recordedExchanges.find(ex => ex.exchangeId === probeExchangeId)
    : undefined
  const last = args.reproducer?.at(-1)
  const target = termEx
    ? { origin: termEx.origin, method: termEx.method, path: termEx.pathAndQuery }
    : last
  if (!target) {
    tap?.observe({
      family: oracle,
      oracle,
      reasonCode: out.failureCode ?? out.rejectedBy ?? null,
      probeExchangeId,
      exchangeIds,
    })
    return
  }
  settleV9RejectedVerify(coverage, tap, {
    origin: target.origin,
    method: target.method,
    path: target.path,
    vulnClass: oracle,
    // AuthZ oracles cover the access-control cell; non-AuthZ oracle ids are class names the coverage recorder maps.
    category: isAuthzVerifyFindingOracle(oracle) ? V9_SWEEP_COVERAGE_CATEGORY : oracle,
    cleanReason: `verify_finding ${out.failureCode ?? out.rejectedBy ?? 'rejected'}`,
    gap: 'v9_kernel_rejected',
    kernelRan: true,
    kernelReason: out.failureCode ?? null,
    kernelRejectedBy: out.rejectedBy ?? null,
    oracle,
    terminalExchangeId: termEx?.exchangeId ?? probeExchangeId ?? '',
    terminalRecorded: !!termEx,
    exchangeIds,
    ...(out.probeExchangeId ? { tapProbeExchangeId: out.probeExchangeId } : {}),
  })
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
