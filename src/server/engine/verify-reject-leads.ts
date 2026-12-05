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
import type { LeadRejectionTap } from '../verify/leads/rejection-tap.ts'
import type { V9CoverageLedger } from './live-seam-helpers.ts'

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
    probeExchangeId: r.terminalExchangeId,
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
