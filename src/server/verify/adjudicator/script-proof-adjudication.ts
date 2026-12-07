/**
 * Script-proof seam: `submit_verify_script` + `verify_chain` kernel scripts -> HostTranscriptAdjudicator.
 *
 * Single authoritative path that retires `claims_missing` for transcript-bearing reproducers, routes
 * single-boundary composite `edge_binding` rejections through `adjudicateTranscript` instead of failing closed,
 * and maps Mode-D script classes that have no single-hop receipt rule (`identity_binding`, `jwt_oauth`) onto their
 * existing confirmation-kernel evaluators (v11 `identity_binding`, protocol-state `jwt_oauth_bypass`).
 */
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import type { CredentialProvenanceStore } from '../../core/auth/credential-provenance.ts'
import type { HostSignedTranscript } from '../../composite-receipt.ts'
import { HostFactLog, resolveCanonicalArm, type HostExchangeFact } from '../../host-fact-log.ts'
import type { BoundKernel, HostCanaryMintRecord, IntraTenantRolePremise } from '../../kernel/index.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import { NonAuthzLeafDepthExceededError } from '../compiler/non-authz-choreo-primitives.ts'
import { buildNonAuthzCustodyFromFactLog } from '../compiler/non-authz-trace-verify.ts'
import { nonAuthzScriptUsageHint } from '../compiler/non-authz-trace-verify.ts'
import {
  consumeBooleanDiffPreflightRejection,
  drainZeroExchangeBooleanDiffPreflight,
  type BooleanDiffPreflightRejection,
} from '../inline/boolean-diff-style-ladder.ts'
import { dispatchNonAuthzCustody } from '../inline/non-authz-dispatch.ts'
import { parseKernelCustodyRejectionToken } from '../inline/verify-prove-handlers-differential.ts'
import {
  adjudicateTranscript, bugClassFromVulnClassHint, classifyMissingFactSlot, describeMissingFactRecovery,
  type AdjudicatorBugClass, type MissingFactSlot, type TranscriptAdjudicationOutcome,
} from './transcript-adjudicator.ts'
import type { V11IdentityBindingClaim, V11KisSink } from './v11-claim-adjudicator.ts'
import {
  adjudicateScriptNonAuthzCustody,
  scriptNonAuthzCustodyOracleFor,
  scriptNonAuthzRecoveryHint,
} from './script-nonauthz-custody.ts'

/** Why a rejected `runAgentScriptProof` result is re-adjudicated from its host transcript instead of failing closed. */
export type ScriptProofAdjudicationTrigger =
  | 'claims_missing' | 'single_boundary_composite' | 'kernel_oracle_class' | 'rbac_role_premise' | 'non_authz_custody_class'
  | 'authz_receipt_unbuildable' | 'inline_kernel_custody'

/** Confirmation-kernel evaluator behind a Mode-D script class that has no single-hop receipt rule. */
export type ScriptKernelOracle = 'identity_binding' | 'jwt_oauth_bypass'
/** Canonical script class label persisted for each kernel evaluator (matches the `verify_finding` oracle id). */
const SCRIPT_KERNEL_ORACLE_CLASS: Readonly<Record<ScriptKernelOracle, string>> = {
  identity_binding: 'identity_binding',
  jwt_oauth_bypass: 'jwt_oauth',
}
/** Exact (normalized) script `vulnClass` labels -> kernel evaluator; anything else keeps the receipt / transcript path. */
const SCRIPT_KERNEL_ORACLE_ALIASES: ReadonlyMap<string, ScriptKernelOracle> = new Map([
  ['identity_binding', 'identity_binding'],
  ['jwt_oauth', 'jwt_oauth_bypass'],
  ['jwt_oauth_bypass', 'jwt_oauth_bypass'],
])
/**
 * Replay-path pointer appended to a kernel rejection: signed script transcripts carry no raw credential headers, so the
 * credential-custody stages of these oracles are proven by the host's 2x vault-credential replay of http_send exchanges.
 */
const SCRIPT_KERNEL_ORACLE_REPLAY_HINT: Readonly<Record<ScriptKernelOracle, string>> = {
  identity_binding: 'Or cite the http_send flow: verify_finding({"oracle":"identity_binding","exchangeIds":[victimSeedWrite, attackerRead, '
    + 'attackerBinding, attackerSelfRead],"attackerSteps":[attackerBinding, attackerSelfRead]}) so the host replays it under vault credentials.',
  jwt_oauth_bypass: 'Or cite the http_send arms: verify_finding({"oracle":"jwt_oauth","exchangeIds":[validBaseline, invalidControl, tamperedProbe]}) '
    + 'so the kernel sees each arm\'s credential custody.',
}
/**
 * Crisp 3-line Mode-D idiom rendered in `VERIFY_FINDING_PROMPT_RULE` ahead of the universal-proof guide: every script must
 * settle through >= 1 host-settled `ctx.prove.*` call (a bare `ctx.http` transcript has no claim to adjudicate).
 */
export const SCRIPT_MODE_D_PROVE_IDIOM =
  '- Mode D idiom: EVERY script must call >=1 ctx.prove.* (ctx.http alone is rejected as claims_missing); copy this 3-line shape:\n'
  + '  export default async function (ctx) {\n'
  + "    await ctx.prove.isolation({ controlPersona: '<owner>', probePersona: '<attacker>', route: '/api/<resource>/<id>', method: 'GET' })"
  + ' // or ctx.prove.mutation / headerContract / revocation / conservation'
  + ' / fileBoundary / authTakeover / bindingHijack / artifactReplay\n'
  + '  }\n'
/** Script rejections that carry no kernel verdict yet (the receipt had no rule, or the script recorded no claims). */
const KERNEL_ORACLE_CLASS_REASONS: ReadonlySet<string> = new Set(['claims_missing', 'receipt_unbuildable'])
const READ_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS'])

/** Map a Mode-D script `vulnClass` onto its confirmation-kernel evaluator (`null` = keep the receipt / transcript path). */
export function scriptKernelOracleFor(vulnClass: string | null | undefined): ScriptKernelOracle | null {
  const key = typeof vulnClass === 'string' ? vulnClass.trim().toLowerCase().replace(/[\s-]+/g, '_') : ''
  return SCRIPT_KERNEL_ORACLE_ALIASES.get(key) ?? null
}

/** Structural view of `AgentScriptProofResult` (structural so `verify/script` stays the demoted I/O shell). */
export interface ScriptProofTranscriptView {
  readonly verdict: {
    readonly confirmed: boolean; readonly reason: string; readonly rejectedBy?: string | null
    /** SDK-relayed preflight / kernel evidence tokens (code-shaped) and the redacted script stderr preview. */
    readonly missingEvidence?: readonly string[]; readonly stderrPreview?: string
  }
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
/** Every `ctx.prove.booleanDiff` rejector that can record a zero-exchange preflight (drained once reported). */
const BOOLEAN_DIFF_PREFLIGHT_REJECTORS: ReadonlySet<string> = new Set([
  'boolean_base_mismatch',
  'boolean_privileged_persona_forbidden',
  'boolean_style_invalid',
  'boolean_pair_style_unresolved',
  'captured_slot_not_found',
  'arm_server_error',
  'arm_client_error',
  'structural_diff',
  'differential_round_aborted',
])

/** Actionable recovery per exact inline kernel reasonCode (operand-free; unknown codes keep the class hint). */
const INLINE_KERNEL_RECOVERY: Readonly<Record<string, string>> = {
  route_mismatch: 'Keep the baseline, control and every probe arm on ONE method + path; vary only the injected slot.',
  same_request_arms: 'Put {{boolTrue}} / {{boolFalse}} in the injected slot so the true and false arms send different requests.',
  true_arm_replays_baseline: 'The true arm must carry the host predicate in the slot, not replay the baseline request verbatim.',
  baseline_error: 'Pick a booleanBase the endpoint accepts: the baseline must be a 2xx, non-error response.',
  identical_error_envelopes: 'Both arms hit the same error envelope: pass a booleanStyle matching the sink quoting context.',
  true_not_baseline_equivalent: 'The true arm must return the baseline rows: pick a booleanStyle whose true predicate is inert.',
  identical_true_false: 'True and false arms matched: the slot never reached a query predicate; try another parameter or style.',
  volatile_only_divergence: 'Arms differed only in volatile fields (time / ids); target a parameter whose predicate filters rows.',
  non_repeatable_pair: 'Divergence did not repeat: keep rounds >= 2 and the target state stable between both pairs.',
  false_arm_unstable: 'False arms disagreed across pairs: keep the target state stable and avoid paginated / random sinks.',
  false_arm_error: 'The false arm 5xx/throttled instead of filtering rows: slow down or pass a matching booleanStyle.',
  false_arm_not_error: 'For sqli_error the false arm must surface an error outcome; otherwise prove sqli_boolean instead.',
  control_not_prior: 'Send the benign control before both host-minted challenges (one ctx.prove.injection call does this).',
  control_lacks_literal: 'The control must carry a non-empty benign literal in the SAME slot the probe wraps around {{expr}}.',
  control_not_ok: 'The benign control must be a 2xx, non-error response.',
  probe_not_ok: 'Each challenge arm must be a 2xx, non-error response: keep {{expr}} inside a slot the endpoint accepts.',
  raw_expression_echoed: 'The response echoed the raw expression (reflection, not evaluation): target a rendering / eval sink.',
  challenge_unsolved: 'No host-minted challenge was evaluated: the slot is rendered as data; try another sink or syntax.',
  single_challenge_only: 'Only one challenge evaluated: keep both randomized challenges on the same stable sink.',
  answer_in_benign_control: 'The control already carried an answer: use a fresh benign literal and a page without cached output.',
}

/**
 * Exact inline `query_differential` / `compute_expr` kernel custody rejection relayed by the SDK (`<family>_kernel_*`
 * evidence token). Rejection-only: a token can never confirm, it only keeps the kernel's own reasonCode final.
 */
function inlineKernelCustodyRejection(
  verdict: ScriptProofTranscriptView['verdict'],
): { readonly family: 'query_differential' | 'compute_expr'; readonly reasonCode: string } | null {
  for (const token of verdict.missingEvidence ?? []) {
    const hit = typeof token === 'string' ? parseKernelCustodyRejectionToken(token) : null
    if (hit) return hit
  }
  return null
}

/** The SDK's `preflight[<rejectedBy>]: <reason>` stderr line for this verdict's exact rejector (full line, no boilerplate). */
export function scriptPreflightReason(verdict: ScriptProofTranscriptView['verdict']): string | null {
  const rb = verdict.rejectedBy, stderr = verdict.stderrPreview ?? ''
  const marker = rb ? `preflight[${rb}]: ` : ''
  const at = marker ? stderr.indexOf(marker) : -1
  if (at < 0) return null
  const line = stderr.slice(at + marker.length).split('\n', 1)[0]!.trim()
  return line || null
}

function adjudicateInlineKernelCustody(
  proof: ScriptProofTranscriptView,
  hit: NonNullable<ReturnType<typeof inlineKernelCustodyRejection>>,
  vulnClassHint: string | null | undefined,
): TranscriptAdjudicationOutcome {
  const oracle = scriptNonAuthzCustodyOracleFor(vulnClassHint)
  const vulnClass = oracle ?? hit.family
  const classHint = nonAuthzScriptUsageHint(oracle ?? (hit.family === 'compute_expr' ? 'ssti' : 'sqli_boolean'))
  const recoveryHint = [INLINE_KERNEL_RECOVERY[hit.reasonCode], classHint].filter(Boolean).join(' ')
  const reason = scriptPreflightReason(proof.verdict)
    ?? `${hit.family} kernel custody rejected the host-stamped arms (${hit.reasonCode}).`
  const facts = proof.hostTranscript ? HostFactLog.fromTranscript(proof.hostTranscript).orderedExchanges() : []
  const stamped = facts.filter(f => (hit.family === 'compute_expr' ? f.hostExpressionChallenge : f.hostBooleanPair) != null)
  return {
    confirmed: false, adjudicatorPath: 'v8_family_kernel', oracleId: hit.family, vulnClass, transport: 'unknown',
    operationKey: null, reason, rejectedBy: hit.reasonCode,
    missingFact: classifyMissingFactSlot(hit.family, hit.reasonCode),
    ...(recoveryHint ? { recoveryHint } : {}),
    exchangeIds: stamped.map(e => e.exchangeId), oobEventIds: [], browserTraceIds: [],
    evidence: {
      adjudicator: 'inline_kernel_custody', kernelOracle: hit.family, kernelConfirmed: false, reasonCode: hit.reasonCode,
    },
  }
}

/** exchangeId → host-recorded request origin (signed transcript entries carry none, so receipts built from them need this). */
function hostExchangeOrigins(records: ScriptProofTranscriptView['transcriptRecords']): ReadonlyMap<string, string> {
  const out = new Map<string, string>()
  for (const r of records ?? []) { const o = r.request?.origin?.trim(); if (o) out.set(r.exchangeId, o) }
  return out
}

/** Distinct authenticated (persona-attributed) actors in the HMAC-signed transcript; anonymous exchanges carry no actor. */
function distinctAuthenticatedActors(t: HostSignedTranscript): number {
  return new Set(HostFactLog.fromTranscript(t).orderedExchanges().map(f => f.actor).filter(Boolean)).size
}

/**
 * AuthZ bug class of a `receipt_unbuildable` script (the single-hop receipt only models GET/HEAD access probes, so POST
 * queries / mutations on GraphQL / RPC endpoints are unbuildable by construction): the hinted single-boundary AuthZ
 * class, or `'auto'` for an unlabeled script whose signed transcript cites >= 2 distinct authenticated actors.
 */
function receiptUnbuildableAuthzClass(t: HostSignedTranscript, hint: string | null | undefined): AdjudicatorBugClass | null {
  const c = bugClassFromVulnClassHint(hint)
  if (c) return SINGLE_BOUNDARY_AUTHZ_CLASSES.has(c) ? c : null
  const h = hint?.trim().toLowerCase() ?? ''
  return (h === '' || h === 'script') && distinctAuthenticatedActors(t) >= 2 ? 'auto' : null
}

function hasTranscriptEvidence(t: HostSignedTranscript | null | undefined): boolean {
  return Boolean(t) && ((t!.entries?.length ?? 0) > 0 || (t!.oobEvents?.length ?? 0) > 0 || (t!.browserTraces?.length ?? 0) > 0)
}

/**
 * Decide whether an unconfirmed script proof carries host-recorded evidence that the adjudicator must judge:
 *   - `claims_missing`: plain 5-primitive reproducers (and scripts that threw after sending) emit zero SDK claims.
 *   - `single_boundary_composite`: a composite rejected at `edge_binding` that is really ONE authz boundary
 *     (zero agent-declared causal edges, or a tenancy/RBAC/anon class) — never a multi-hop chain verdict.
 *   - `kernel_oracle_class`: a `claims_missing` / `receipt_unbuildable` script whose class (`identity_binding`,
 *     `jwt_oauth`) has no single-hop receipt rule but does have a confirmation-kernel evaluator.
 *   - `non_authz_custody_class`: a claim-less script whose non-AuthZ class (`sqli_boolean`, `blind_time_*`) has no
 *     single-hop receipt rule but a host-stamped custody kernel family (`script-nonauthz-custody.ts`).
 *   - `rbac_role_premise`: a same-tenant RBAC / BFLA script (e.g. `ctx.prove.isolation({ vulnClass: 'bfla' })`) whose
 *     single-hop receipt / `impact` / `boundary` claim rejected it. That 1-node envelope never sees the host role premises, so its verdict is
 *     uninformed; the transcript adjudicator re-runs the untouched `intra_tenant_rbac_bfla` kernel WITH them (a denied
 *     probe or a missing `role_restriction_premise` still rejects).
 *   - `authz_receipt_unbuildable`: a `receipt_unbuildable` script (any rejector, incl. `boundary`) whose class is a
 *     single-boundary AuthZ class (or unlabeled with >= 2 authenticated actors); RBAC-class hits map to `rbac_role_premise`.
 * Every other rejection (bad claims, multi-hop edge failures, preflight) stays final.
 */
/**
 * Single-hop claim rejectors that never see host role premises (`receipt`, `ctx.prove.mutation` -> `impact`,
 * `ctx.prove.isolation` -> `boundary`), whatever health reason the outcome layer stamped. Script-integrity and
 * execution failures (nonce / transcript / composite / checkpoint) stay final: their transcript is not trustworthy.
 */
function rbacSingleHopRejected(verdict: ScriptProofTranscriptView['verdict']): boolean {
  const rb = verdict.rejectedBy
  if (rb !== 'receipt' && rb !== 'impact' && rb !== 'boundary') return false
  const r: string = verdict.reason
  return (
    r !== 'nonce_reuse' &&
    r !== 'nonce_mismatch' &&
    r !== 'transcript_mismatch' &&
    r !== 'execution_failed' &&
    r !== 'composite_stage_rejected' &&
    r !== 'checkpoint_only'
  )
}

export function scriptProofAdjudicationTrigger(
  proof: ScriptProofTranscriptView,
  vulnClassHint?: string | null,
): ScriptProofAdjudicationTrigger | null {
  if (proof.receipt?.verification.confirmed === true || proof.compositeReceipt?.verification.confirmed === true) return null
  if (proof.verdict.confirmed !== true && inlineKernelCustodyRejection(proof.verdict)) return 'inline_kernel_custody'
  if (!hasTranscriptEvidence(proof.hostTranscript)) return null
  if (KERNEL_ORACLE_CLASS_REASONS.has(proof.verdict.reason) && scriptKernelOracleFor(vulnClassHint)) return 'kernel_oracle_class'
  if (proof.verdict.reason === 'claims_missing' && scriptNonAuthzCustodyOracleFor(vulnClassHint)) return 'non_authz_custody_class'
  if (proof.verdict.reason === 'claims_missing') return 'claims_missing'
  // Any rejector (`boundary` included): the receipt never judged the POST probe, so the transcript kernels must.
  const unbuildable = proof.verdict.reason === 'receipt_unbuildable' && proof.hostTranscript
    ? receiptUnbuildableAuthzClass(proof.hostTranscript, vulnClassHint)
    : null
  if (unbuildable) return unbuildable === 'authz_rbac' ? 'rbac_role_premise' : 'authz_receipt_unbuildable'
  if (bugClassFromVulnClassHint(vulnClassHint) === 'authz_rbac' && rbacSingleHopRejected(proof.verdict)) return 'rbac_role_premise'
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
  /** Secondary-FK scan-budget truncation telemetry, forwarded to the tenancy adjudicator (never alters a verdict). */
  readonly onSecondaryFkScanTruncated?: (counter: string) => void
  /** Receives the zero-exchange booleanDiff preflight drained for this verdict (its actionable hint, unclipped). */
  readonly onPreflightDrained?: (rejection: BooleanDiffPreflightRejection) => void
}): ScriptProofAdjudication | null {
  const trigger = scriptProofAdjudicationTrigger(input.proof, input.vulnClassHint)
  const inlineKernel = trigger === 'inline_kernel_custody' ? inlineKernelCustodyRejection(input.proof.verdict) : null
  if (inlineKernel) {
    return { ...adjudicateInlineKernelCustody(input.proof, inlineKernel, input.vulnClassHint), trigger: 'inline_kernel_custody' }
  }
  if (!trigger || !input.proof.hostTranscript) {
    const rb = input.proof.verdict.rejectedBy
    if (typeof rb === 'string' && BOOLEAN_DIFF_PREFLIGHT_REJECTORS.has(rb)) {
      if (!input.onPreflightDrained) drainZeroExchangeBooleanDiffPreflight(input.runId)
      else {
        // Zero exchange ids => only the latest zero-exchange entry matches (same entry the drain removes).
        const drained = consumeBooleanDiffPreflightRejection(input.runId, [])
        if (drained && drained.rejectedBy === rb) input.onPreflightDrained(drained)
      }
    }
    return null
  }
  const kernelOracle = trigger === 'kernel_oracle_class' ? scriptKernelOracleFor(input.vulnClassHint) : null
  if (kernelOracle) {
    const out = adjudicateScriptKernelOracle(kernelOracle, input, input.proof.hostTranscript)
    if (out.confirmed) return { ...out, trigger }
    const slotHint = out.missingFact ? describeMissingFactRecovery(out.missingFact) : ''
    const recoveryHint = [slotHint, SCRIPT_KERNEL_ORACLE_REPLAY_HINT[kernelOracle]].filter(Boolean).join(' ')
    return { ...out, recoveryHint, trigger }
  }
  const custodyOracle = trigger === 'non_authz_custody_class' ? scriptNonAuthzCustodyOracleFor(input.vulnClassHint) : null
  if (custodyOracle) {
    const origins = hostExchangeOrigins(input.proof.transcriptRecords)
    return { ...adjudicateScriptNonAuthzCustody(custodyOracle, input.proof.hostTranscript, input.runId, origins), trigger }
  }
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
    ...(input.onSecondaryFkScanTruncated ? { onSecondaryFkScanTruncated: input.onSecondaryFkScanTruncated } : {}),
  })
  const recoveryHint = out.confirmed ? out.recoveryHint : scriptNonAuthzRecoveryHint(hint, out.recoveryHint)
  return { ...out, ...(recoveryHint ? { recoveryHint } : {}), trigger }
}

/**
 * Route a Mode-D transcript to its confirmation-kernel evaluator. The host only picks exchange-id pointers from its own
 * signed transcript (never worker claims or prose); the untouched kernel re-derives every fact and fails closed.
 */
function adjudicateScriptKernelOracle(
  oracle: ScriptKernelOracle,
  input: Parameters<typeof adjudicateScriptProofTranscript>[0],
  hostTranscript: HostSignedTranscript,
): TranscriptAdjudicationOutcome {
  const vulnClass = SCRIPT_KERNEL_ORACLE_CLASS[oracle]
  const exchangeOrigins = hostExchangeOrigins(input.proof.transcriptRecords)
  const factLog = HostFactLog.fromTranscript(hostTranscript, { runId: input.runId })
  if (oracle === 'identity_binding') {
    return adjudicateTranscript({
      hostTranscript, factLog, exchangeOrigins, runId: input.runId, personas: input.personas ?? new Map(), vulnClassHint: vulnClass,
      v11Claim: identityBindingClaimFromTranscript(factLog.orderedExchanges(), input.hostMintLedger ?? []),
      ...(input.hostMintLedger ? { hostMintLedger: input.hostMintLedger } : {}),
      ...(input.hostRolePremises ? { hostRolePremises: input.hostRolePremises } : {}),
      credentialProvenance: input.credentialProvenance ?? null,
      ...(input.kernel ? { kernel: input.kernel } : {}),
      ...(input.kisSink ? { kisSink: input.kisSink } : {}),
      ...(input.onSecondaryFkScanTruncated ? { onSecondaryFkScanTruncated: input.onSecondaryFkScanTruncated } : {}),
    })
  }
  return adjudicateJwtOauthBypass(factLog.orderedExchanges(), exchangeOrigins, input.runId, vulnClass)
}

/**
 * K4 identity-binding pointers: the newest host `victim_seed` mint whose canary a NON-owner actor reads back
 * (`selfReadExchangeId`), plus that actor's latest state-changing exchange before the read (`bindingExchangeId`).
 * Missing slots stay empty so the kernel names the missing fact; the credential owner is resolved by the kernel host.
 */
export function identityBindingClaimFromTranscript(
  ordered: readonly HostExchangeFact[],
  ledger: readonly HostCanaryMintRecord[],
): V11IdentityBindingClaim {
  const newestFirst = [...ordered].reverse()
  for (const mint of [...ledger].reverse()) {
    if (mint.purpose !== 'victim_seed' || !mint.canary) continue
    const selfRead = newestFirst.find(f =>
      Boolean(f.actor) && f.actor !== mint.ownerPersona && (f.rawResponseBody ?? '').includes(mint.canary))
    if (!selfRead) continue
    const binding = newestFirst.find(f => f.seq < selfRead.seq && f.actor === selfRead.actor && !READ_METHODS.has(f.method.toUpperCase()))
    return {
      oracle: 'identity_binding', canary: mint.canary, attackerPrincipal: selfRead.actor ?? '', victimPrincipal: mint.ownerPersona,
      bindingExchangeId: binding?.exchangeId ?? '', selfReadExchangeId: selfRead.exchangeId,
    }
  }
  return {
    oracle: 'identity_binding', canary: '', attackerPrincipal: '', victimPrincipal: '', bindingExchangeId: '', selfReadExchangeId: '',
  }
}

const targetKey = (f: HostExchangeFact): string => `${f.method.toUpperCase()} ${f.pathAndQuery.split('?', 1)[0]}`
const statusIn = (f: HostExchangeFact, lo: number, hi: number): boolean => typeof f.status === 'number' && f.status >= lo && f.status < hi

/**
 * Protocol-state `jwt_oauth_bypass` arms: the tampered probe is the terminal probe-arm exchange; the invalid control /
 * valid baseline are the latest auth-denied / accepted exchanges on the SAME target before it (absent arms stay unset).
 */
export function jwtOauthArmsFromTranscript(ordered: readonly HostExchangeFact[]): {
  readonly validBaseline?: HostExchangeFact; readonly invalidControl?: HostExchangeFact; readonly tamperedProbe?: HostExchangeFact
} {
  const probe = [...ordered].reverse().find(f => resolveCanonicalArm(f.sessionRole, f.arm) === 'probe') ?? ordered.at(-1)
  if (!probe) return {}
  const before = ordered.filter(f => f.seq < probe.seq && targetKey(f) === targetKey(probe)).reverse()
  const control = before.find(f => f.status === 401 || f.status === 403)
  const baseline = before.find(f => statusIn(f, 200, 300))
  return { ...(baseline ? { validBaseline: baseline } : {}), ...(control ? { invalidControl: control } : {}), tamperedProbe: probe }
}

function adjudicateJwtOauthBypass(
  ordered: readonly HostExchangeFact[],
  exchangeOrigins: ReadonlyMap<string, string>,
  runId: string,
  vulnClass: string,
): TranscriptAdjudicationOutcome {
  const { validBaseline, invalidControl, tamperedProbe: probe } = jwtOauthArmsFromTranscript(ordered)
  const arms = validBaseline && invalidControl && probe ? [validBaseline, invalidControl, probe] : null
  const decoded = probe
    ? decodeProtocolRequest({ origin: probe.origin, method: probe.method, path: probe.pathAndQuery, headers: probe.requestHeaders,
      ...(probe.rawRequestBody !== null ? { body: probe.rawRequestBody } : {}) })
    : null
  let out: { readonly oracle: string; readonly confirmed: boolean; readonly reasonCode: string; readonly reason: string }
  try {
    out = arms
      ? dispatchNonAuthzCustody(buildNonAuthzCustodyFromFactLog('jwt_oauth', arms, runId))
      : { oracle: 'jwt_oauth_bypass', confirmed: false, reasonCode: 'arm_custody', reason: 'jwt_oauth_bypass needs a valid baseline, an auth-denied control and a tampered probe on the same target.' }
  } catch (err) {
    if (!(err instanceof NonAuthzLeafDepthExceededError)) throw err
    out = { oracle: 'jwt_oauth_bypass', confirmed: false, reasonCode: err.failureCode, reason: `jwt_oauth_bypass: ${err.message}` }
  }
  const exchangeIds = (arms ?? (probe ? [probe] : [])).map(f => f.exchangeId)
  const confirmed = Boolean(arms) && out.confirmed && probe !== undefined
  const missingFact: MissingFactSlot | null = confirmed ? null
    : !invalidControl ? 'denied_control' : !validBaseline ? 'attacker_baseline'
    : (classifyMissingFactSlot(out.oracle, out.reasonCode, out.reason) ?? 'successful_probe')
  const origin = probe ? (probe.origin || exchangeOrigins.get(probe.exchangeId) || '') : ''
  return {
    confirmed, adjudicatorPath: 'v8_family_kernel', oracleId: out.oracle, vulnClass, transport: decoded?.transport ?? 'unknown',
    operationKey: decoded?.operationKey ?? null, reason: out.reason, rejectedBy: confirmed ? null : out.reasonCode, missingFact,
    exchangeIds, oobEventIds: [], browserTraceIds: [],
    ...(confirmed && probe ? { receiptRow: {
      receipt: { vulnClass, target: { origin, method: probe.method, pathAndQuery: probe.pathAndQuery }, exchangeIds: [...exchangeIds],
        oobEventIds: [], browserTraceIds: [], claimedDelta: out.reason },
      verification: { confirmed, vulnClass, rule: out.oracle, reason: out.reason,
        observed: 'forged credential accepted with baseline response parity', expected: 'forged or tampered credentials are rejected like the invalid control' },
    } } : {}),
    evidence: {
      adjudicator: 'host_transcript_adjudicator', kernelOracle: out.oracle, kernelConfirmed: confirmed, reasonCode: out.reasonCode,
    },
  }
}

/**
 * Seed / control evidence slots the host 2x witness replay re-creates itself (fresh factory victim seed, privileged /
 * denied / anon controls, attacker baseline). Any other missing fact (role premise, terminal impact, OOB, browser
 * witness, ...) is a substantive gap the replay cannot supply, so that rejection stays final.
 */
const WITNESS_RECOVERABLE_SLOTS: ReadonlySet<MissingFactSlot> = new Set<MissingFactSlot>([
  'victim_seed',
  'victim_anchor',
  'privileged_control',
  'anon_denied_control',
  'denied_control',
  'attacker_baseline',
  'before_after_readback',
])

/**
 * Triggers whose rejection never reached a host-built receipt: claim-less scripts, and AuthZ scripts whose single-hop
 * receipt was unbuildable (an RBAC `rbac_role_premise` only when the receipt was unbuildable, not when it judged the probe).
 */
function witnessFallbackTrigger(proof: ScriptProofTranscriptView, trigger: ScriptProofAdjudicationTrigger): boolean {
  if (trigger === 'claims_missing' || trigger === 'authz_receipt_unbuildable') return true
  if (trigger !== 'rbac_role_premise') return false
  // `impact` / `boundary`: the single-hop claim (no host role premises) judged it, never the RBAC kernel.
  const rb = proof.verdict.rejectedBy
  return proof.verdict.reason === 'receipt_unbuildable' || rb === 'impact' || rb === 'boundary'
}

/** A claim-less script transcript handed to the AuthZ witness replay: its HMAC-signed host fact log + ordered exchange ids. */
export interface ScriptWitnessFallback {
  readonly factLog: HostFactLog
  readonly exchangeIds: readonly string[]
}

/**
 * C25 Mode-D fallback: a claim-less (`claims_missing`) or receipt-unbuildable AuthZ script whose transcript adjudication
 * failed SOLELY for a missing seed / control exchange yields its signed host fact log (origins backfilled from the same
 * capture's host records) for the host witness replay instead of a final rejection. Only authenticated persona exchanges are cited; worker
 * claims and prose are never read. `null` = the rejection stays final.
 */
export function scriptWitnessFallback(
  proof: ScriptProofTranscriptView,
  adj: Pick<ScriptProofAdjudication, 'trigger' | 'confirmed' | 'missingFact'> | null,
  runId: string,
): ScriptWitnessFallback | null {
  if (!adj || adj.confirmed || !witnessFallbackTrigger(proof, adj.trigger)) return null
  if (!adj.missingFact || !WITNESS_RECOVERABLE_SLOTS.has(adj.missingFact) || !proof.hostTranscript)
    return null
  const origins = hostExchangeOrigins(proof.transcriptRecords)
  const entries = (proof.hostTranscript.entries ?? []).map(e => {
    const origin = (e as { origin?: string }).origin || origins.get(e.exchangeId)
    return origin ? { ...e, origin } : e
  })
  const factLog = HostFactLog.fromTranscript({ ...proof.hostTranscript, entries }, { runId })
  const exchangeIds = factLog
    .orderedExchanges()
    .filter(f => Boolean(f.actor) && Boolean(f.origin))
    .map(f => f.exchangeId)
  return exchangeIds.length > 0 ? { factLog, exchangeIds } : null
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
  const kernelCode = rb.length <= 48 && KERNEL_CODE_RE.test(rb) && !/[0-9a-f]{16,}/.test(rb) ? rb : null
  // The exact kernel rejector (`probe_not_ok`, `public_operation_veto`, ...) is the stage when no typed fact is missing.
  return {
    failedStage: adj.missingFact ? `missing_${adj.missingFact}` : (kernelCode ?? 'transcript_adjudication_rejected'),
    rejectedBy: kernelCode ?? 'host_transcript_adjudicator',
  }
}
