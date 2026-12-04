/**
 * Script-proof seam: `submit_verify_script` + `verify_chain` kernel scripts -> HostTranscriptAdjudicator.
 *
 * Single authoritative path that retires `claims_missing` for transcript-bearing reproducers and routes
 * single-boundary composite `edge_binding` rejections through `adjudicateTranscript` instead of failing closed.
 */
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import type { CredentialProvenanceStore } from '../../core/auth/credential-provenance.ts'
import type { HostSignedTranscript } from '../../composite-receipt.ts'
import type { BoundKernel, HostCanaryMintRecord, IntraTenantRolePremise } from '../../kernel/index.ts'
import {
  adjudicateTranscript, bugClassFromVulnClassHint,
  type AdjudicatorBugClass, type TranscriptAdjudicationOutcome,
} from './transcript-adjudicator.ts'
import type { V11KisSink } from './v11-claim-adjudicator.ts'

/** Why a rejected `runAgentScriptProof` result is re-adjudicated from its host transcript instead of failing closed. */
export type ScriptProofAdjudicationTrigger = 'claims_missing' | 'single_boundary_composite'

/** Structural view of `AgentScriptProofResult` (structural so `verify/script` stays the demoted I/O shell). */
export interface ScriptProofTranscriptView {
  readonly verdict: { readonly confirmed: boolean; readonly reason: string }
  readonly receipt: { readonly verification: { readonly confirmed: boolean } } | null
  readonly compositeReceipt: {
    readonly receipt: { readonly terminalVulnClass: string; readonly causalEdges: readonly unknown[] }
    readonly verification: { readonly confirmed: boolean; readonly failedStage?: string }
  } | null
  readonly hostTranscript: HostSignedTranscript | null
  /** Host transcript records of the SAME capture as `hostTranscript` (source of each exchange's host-recorded origin). */
  readonly transcriptRecords?: readonly { readonly exchangeId: string; readonly request?: { readonly origin?: string } }[]
}

export interface ScriptProofAdjudication extends TranscriptAdjudicationOutcome {
  readonly trigger: ScriptProofAdjudicationTrigger
}

const SINGLE_BOUNDARY_AUTHZ_CLASSES: ReadonlySet<AdjudicatorBugClass> = new Set(['authz_tenancy', 'authz_rbac', 'authz_anon'])

/** exchangeId → host-recorded request origin (signed transcript entries carry none, so receipts built from them need this). */
function hostExchangeOrigins(records: ScriptProofTranscriptView['transcriptRecords']): ReadonlyMap<string, string> {
  const out = new Map<string, string>()
  for (const r of records ?? []) { const o = r.request?.origin?.trim(); if (o) out.set(r.exchangeId, o) }
  return out
}

function hasTranscriptEvidence(t: HostSignedTranscript | null | undefined): boolean {
  return Boolean(t) && ((t!.entries?.length ?? 0) > 0 || (t!.oobEvents?.length ?? 0) > 0 || (t!.browserTraces?.length ?? 0) > 0)
}

/**
 * Decide whether an unconfirmed script proof carries host-recorded evidence that the adjudicator must judge:
 *   - `claims_missing`: plain 5-primitive reproducers (and scripts that threw after sending) emit zero SDK claims.
 *   - `single_boundary_composite`: a composite rejected at `edge_binding` that is really ONE authz boundary
 *     (zero agent-declared causal edges, or a tenancy/RBAC/anon class) — never a multi-hop chain verdict.
 * Every other rejection (bad claims, multi-hop edge failures, preflight) stays final.
 */
export function scriptProofAdjudicationTrigger(
  proof: ScriptProofTranscriptView,
  vulnClassHint?: string | null,
): ScriptProofAdjudicationTrigger | null {
  if (proof.receipt?.verification.confirmed === true || proof.compositeReceipt?.verification.confirmed === true) return null
  if (!hasTranscriptEvidence(proof.hostTranscript)) return null
  if (proof.verdict.reason === 'claims_missing') return 'claims_missing'
  const comp = proof.compositeReceipt
  if (!comp || comp.verification.failedStage !== 'edge_binding') return null
  const authz = (h: string | null | undefined): boolean => {
    const c = bugClassFromVulnClassHint(h)
    return c !== null && SINGLE_BOUNDARY_AUTHZ_CLASSES.has(c)
  }
  return comp.receipt.causalEdges.length === 0 || authz(comp.receipt.terminalVulnClass) || authz(vulnClassHint)
    ? 'single_boundary_composite'
    : null
}

/**
 * Single authoritative script-proof adjudication: feeds the attempt's HMAC-signed host transcript (worker prose and
 * claims are never read) through `adjudicateTranscript`. Returns `null` when the proof is already confirmed or the
 * rejection is not transcript-adjudicable; otherwise a typed outcome whose rejections carry `missingFact` instead
 * of `claims_missing`.
 */
export function adjudicateScriptProofTranscript(input: {
  readonly proof: ScriptProofTranscriptView
  readonly runId: string
  readonly personas?: ReadonlyMap<string, ResolvedPersona>
  readonly vulnClassHint?: string | null
  readonly hostMintLedger?: readonly HostCanaryMintRecord[]
  readonly hostRolePremises?: readonly IntraTenantRolePremise[]
  readonly credentialProvenance?: CredentialProvenanceStore | null
  readonly kernel?: BoundKernel
  readonly kisSink?: V11KisSink
}): ScriptProofAdjudication | null {
  const trigger = scriptProofAdjudicationTrigger(input.proof, input.vulnClassHint)
  if (!trigger || !input.proof.hostTranscript) return null
  const hint = input.vulnClassHint?.trim()
    || (trigger === 'single_boundary_composite' ? input.proof.compositeReceipt?.receipt.terminalVulnClass : undefined)
  const out = adjudicateTranscript({
    hostTranscript: input.proof.hostTranscript,
    exchangeOrigins: hostExchangeOrigins(input.proof.transcriptRecords),
    runId: input.runId,
    personas: input.personas ?? new Map(),
    ...(hint ? { vulnClassHint: hint } : {}),
    ...(input.hostMintLedger ? { hostMintLedger: input.hostMintLedger } : {}),
    ...(input.hostRolePremises ? { hostRolePremises: input.hostRolePremises } : {}),
    credentialProvenance: input.credentialProvenance ?? null,
    ...(input.kernel ? { kernel: input.kernel } : {}),
    ...(input.kisSink ? { kisSink: input.kisSink } : {}),
  })
  return { ...out, trigger }
}

/** Strict snake_case kernel code (>= 1 underscore, no long hex run): anything else is refused, never transformed. */
const KERNEL_CODE_RE = /^[a-z][a-z0-9]*(?:_[a-z0-9]+)+$/

/**
 * Enum-only telemetry codes for a transcript-adjudicated rejection: the typed missing fact becomes the stage
 * (`missing_privileged_control`, ...) so scorecards never count an adjudicated transcript as `claims_missing`.
 */
export function scriptAdjudicationRejectCodes(
  adj: Pick<TranscriptAdjudicationOutcome, 'missingFact' | 'rejectedBy'>,
): { readonly failedStage: string; readonly rejectedBy: string } {
  const rb = typeof adj.rejectedBy === 'string' ? adj.rejectedBy.trim().toLowerCase() : ''
  return {
    failedStage: adj.missingFact ? `missing_${adj.missingFact}` : 'transcript_adjudication_rejected',
    rejectedBy: rb.length <= 48 && KERNEL_CODE_RE.test(rb) && !/[0-9a-f]{16,}/.test(rb) ? rb : 'host_transcript_adjudicator',
  }
}
