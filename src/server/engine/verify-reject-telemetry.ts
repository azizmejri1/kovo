/**
 * Structured, enum-safe verify rejection telemetry for v9 verify events (`v9.option7.verify_result`, and any
 * other verify-family emitter that adopts it). Rejected events carry short `failedStage` / `rejectedBy` codes so
 * dogfood scorecards (`verify_reject_counts`) tally exact rejection stages instead of `unclassified`.
 *
 * Privacy invariant: codes are drawn from fixed tables or from already code-shaped kernel enums. Any free-form
 * input (URLs, paths, tokens, bodies, headers, hex digests) is refused — never transformed into a code — so no
 * target data can leak through a telemetry key.
 */

/** Host-side v9 verify gap (also the coverage `proofGapReason`). */
export type V9VerifyGap =
  | 'v9_kernel_rejected'
  | 'v9_kernel_compile_failed'
  | 'v9_kernel_script_error'
  | 'v9_no_verify_backend'
  | 'v9_no_recorded_exchanges'
  | 'v9_no_matched_host_exchanges'

export interface V9VerifyRejectCodes {
  readonly failedStage: string
  readonly rejectedBy: string
}

const GAP_CODES: Readonly<Record<V9VerifyGap, V9VerifyRejectCodes>> = {
  v9_kernel_rejected: { failedStage: 'kernel_verdict_rejected', rejectedBy: 'confirmation_kernel' },
  v9_kernel_compile_failed: { failedStage: 'trace_compile_failed', rejectedBy: 'trace_compiler' },
  v9_kernel_script_error: { failedStage: 'script_execution_error', rejectedBy: 'script_runtime' },
  v9_no_verify_backend: { failedStage: 'verify_backend_unavailable', rejectedBy: 'host_preflight' },
  v9_no_recorded_exchanges: { failedStage: 'exchange_capture_missing', rejectedBy: 'host_preflight' },
  v9_no_matched_host_exchanges: { failedStage: 'exchange_match_missing', rejectedBy: 'host_preflight' },
}

/**
 * Rejectors that name no concrete preflight stage: generic runner buckets plus the kernel's own multi-word single-hop
 * rule validators (`status_differential` stays a `claims_missing` validator, never a stage). Engine may not import the
 * kernel oracle registry, so `tests/worldstate-personas-wiring.test.ts` pins this set against
 * `REGISTERED_SINGLE_HOP_RULES` (single-word rules are namespaced to `kernel_*` and never promoted).
 */
const NON_PREFLIGHT_REJECTORS: ReadonlySet<string> = new Set([
  'claims',
  'execution',
  'sdk_preflight',
  'status_differential',
  'conserved_balance',
  'auth_bypass',
])

/** Final code shape (identical to the dogfood scorecard's acceptance shape): snake_case with >= 1 underscore. */
export const VERIFY_REJECT_CODE_RE = /^[a-z][a-z0-9]*(?:_[a-z0-9]+)+$/
const MAX_CODE_LEN = 48

/**
 * Accept an already code-shaped token (`oracle_failed`, `execution`, `claims-missing`) and namespace single words
 * (`execution` -> `kernel_execution`). Returns null for anything that is not a bare identifier — never rewrites
 * URLs/paths/free text into a code.
 */
export function toVerifyRejectCode(raw: unknown, namespace: string): string | null {
  if (typeof raw !== 'string') return null
  const t = raw.trim().toLowerCase().replace(/-/g, '_')
  if (!/^[a-z][a-z0-9_]*$/.test(t) || t.length > MAX_CODE_LEN || /[0-9a-f]{16,}/.test(t)) return null
  const collapsed = t.replace(/_+/g, '_').replace(/_$/, '')
  const code = collapsed.includes('_') ? collapsed : `${namespace}_${collapsed}`
  return code.length <= 64 && VERIFY_REJECT_CODE_RE.test(code) ? code : null
}

/**
 * Classify one rejected v9 verify. For a kernel rejection the kernel's own enum verdict (`oracle_failed`,
 * `claims_missing`, ...) and first rejecting validator become the stage / rejector when code-shaped; a kernel
 * `confirmed` verdict without a confirmed receipt is `receipt_unconfirmed`.
 */
export function classifyV9VerifyRejection(input: {
  readonly gap: V9VerifyGap
  readonly kernelReason?: string | null
  readonly kernelRejectedBy?: string | null
}): V9VerifyRejectCodes {
  const base = GAP_CODES[input.gap] ?? GAP_CODES.v9_kernel_rejected
  if (input.gap !== 'v9_kernel_rejected') return base
  const reason = input.kernelReason?.trim().toLowerCase()
  const failedStage = reason === 'confirmed' ? 'receipt_unconfirmed' : toVerifyRejectCode(reason, 'kernel') ?? base.failedStage
  const rejectedBy = toVerifyRejectCode(input.kernelRejectedBy, 'kernel') ?? base.rejectedBy
  // A concrete host/SDK preflight rejector (`oob_privileged_persona_forbidden`) IS the stage: never erase it into the
  // opaque `claims_missing` a claim-free fail-fast result otherwise settles as.
  const rawRejectedBy = input.kernelRejectedBy?.trim().toLowerCase()
  if (failedStage === 'claims_missing' && rejectedBy === rawRejectedBy && !NON_PREFLIGHT_REJECTORS.has(rejectedBy)) {
    return { failedStage: rejectedBy, rejectedBy }
  }
  return { failedStage, rejectedBy }
}

/**
 * Kernel OOB custody boundary codes that ARE the failed stage (fixed table). The single-hop receipt rule and the
 * `oob_custody` kernel prefix their rejection with the code, but script-proof classification relabels the verdict
 * (`receipt_unbuildable`, `baseline_unhealthy`, ...); the code is matched as a whole token, never derived from text.
 */
const OOB_BOUNDARY_STAGE_RE = /(?:^|[^a-z0-9_])(oob_external_blind_webhook_only)(?![a-z0-9_])/

/** Mode D pivot for a blind external callback: the host-brokered `ctx.prove.oob` readback / IMDS boundary tier. */
export const OOB_BLIND_WEBHOOK_PIVOT_HINT =
  'Blind callback, no K4 boundary tier. Pivot: Mode D verify_finding({ oracle: "ssrf", script }) with ' +
  "await ctx.prove.oob({ vulnClass: 'ssrf', inject: { target, method, body: { url: '{{readbackJsonUrl}}' }, " +
  "persona: '<non-owner>', readback: { target: '/<route>/{{probe.id}}' } } }) or url '{{imdsUrl}}'; no ctx.oob.mint()."

/** Verdict fields scanned for the boundary code: bare strings, or an object's enum `reason` / `rejectedBy` / `detail`. */
const boundaryFieldTexts = (f: unknown): readonly unknown[] =>
  f && typeof f === 'object'
    ? [(f as { reason?: unknown }).reason, (f as { rejectedBy?: unknown }).rejectedBy, (f as { detail?: unknown }).detail]
    : [f]

/** The boundary stage code carried by any verdict field, else null. */
export function oobBoundaryStageOf(fields: readonly unknown[]): string | null {
  for (const t of fields.flatMap(boundaryFieldTexts)) {
    const m = typeof t === 'string' ? OOB_BOUNDARY_STAGE_RE.exec(t.toLowerCase()) : null
    if (m) return m[1]!
  }
  return null
}

/**
 * Preserve an OOB custody boundary rejection as its exact `failedStage` and replace the usage / recovery hint with the
 * Mode D `ctx.prove.oob` pivot when any verdict field (verdict, adjudication, reason) carries the boundary code; the
 * classified rejection is returned unchanged otherwise.
 */
export function withOobBoundaryPivot<D extends { readonly usageHint?: string }, A extends { readonly recoveryHint?: string }>(
  rejection: { readonly codes: V9VerifyRejectCodes; readonly diag: D; readonly adj: A | null },
  fields: readonly unknown[],
): { readonly codes: V9VerifyRejectCodes; readonly diag: D; readonly adj: A | null } {
  const stage = oobBoundaryStageOf(fields)
  if (!stage) return rejection
  const { codes, diag, adj } = rejection, usageHint = OOB_BLIND_WEBHOOK_PIVOT_HINT
  return {
    codes: { failedStage: stage, rejectedBy: codes.rejectedBy },
    diag: { ...diag, usageHint },
    adj: adj ? { ...adj, recoveryHint: usageHint } : null,
  }
}
