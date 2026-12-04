/**
 * Exact `CompositeFailureStage` recovery for verify-rejection telemetry (kovo-bench funnel + OSS dogfood scorecard).
 *
 * Composite rejections are emitted as `failedStage: "composite_stage_rejected"` / `rejectedBy: "composite_receipt"`,
 * which collapses all 7 composite stages into one bucket. This resolver restores the exact stage from a structured
 * field when the emitter carries one (`compositeFailedStage` / `compositeStage` / a stage-valued `failedStage`), else
 * from the kernel's own `rejected at stage '<stage>'` marker — matched against the fixed 7-value allowlist, so only an
 * enum value can ever come out (never reason text, URLs, bodies, or secrets).
 *
 * `scripts/oss-dogfood-vm.sh` (findings_js) inlines the same table because it runs inside the VM; the parity is
 * locked by `tests/oss-dogfood-vm.test.ts`.
 */

/**
 * Mirror of the kernel's `CompositeFailureStage` (`src/server/composite-receipt.ts`). kovo-bench's front-door law
 * forbids `src/server` imports in its closure, so the two-way exhaustiveness check lives in
 * `tests/oss-dogfood-vm.test.ts` (compile-time, under `tsc`).
 */
export const COMPOSITE_FAILURE_STAGES = [
  'schema', 'dag_topology', 'transcript_integrity', 'edge_binding', 'attacker_provenance', 'replay_mode', 'terminal_impact',
] as const
export type CompositeFailureStage = (typeof COMPOSITE_FAILURE_STAGES)[number]

export const COMPOSITE_STAGE_REJECTED = 'composite_stage_rejected'
const MARKER_RE = /\brejected at stage '([a-z_]{1,32})'/
const MARKER_SCAN_CHARS = 400

const asStage = (v: unknown): CompositeFailureStage | null => {
  if (typeof v !== 'string') return null
  const t = v.trim()
  return (COMPOSITE_FAILURE_STAGES as readonly string[]).includes(t) ? (t as CompositeFailureStage) : null
}

const isCompositeRejection = (d: Readonly<Record<string, unknown>>): boolean =>
  d.failedStage === COMPOSITE_STAGE_REJECTED || d.rejectedBy === 'composite_receipt'
  || (typeof d.reason === 'string' && d.reason.trim().startsWith(COMPOSITE_STAGE_REJECTED))

/** Exact composite stage of one verify event detail, or null when it is not a (resolvable) composite rejection. */
export function compositeRejectStage(d: Readonly<Record<string, unknown>>): CompositeFailureStage | null {
  const direct = asStage(d.compositeFailedStage) ?? asStage(d.compositeStage) ?? asStage(d.failedStage)
  if (direct || !isCompositeRejection(d)) return direct
  for (const text of [d.reason, d.scriptReason]) {
    const m = typeof text === 'string' ? MARKER_RE.exec(text.slice(0, MARKER_SCAN_CHARS)) : null
    const stage = m ? asStage(m[1]) : null
    if (stage) return stage
  }
  return null
}
