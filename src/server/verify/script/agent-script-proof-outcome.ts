/**
 * Agent-script proof outcome assembly after the kernel composite decision declined to confirm:
 * a host-recorded composite rejection (A1, final), the unconfirmed / fallback-classified path, and
 * the standard single-hop ProofReceipt path run through the production envelope (A2).
 */
import type { HostSignedTranscript } from '../../composite-receipt.ts'
import type { DerivedCapabilityMeta } from '../../boundary/custody/derived.ts'
import type { V8CompositeProofBundle } from '../../kernel/receipts/composite-script.ts'
import type { EgressSanitizer } from '../../boundary/egress/sanitizer.ts'
import { buildAgentScriptReceipt, receiptRuleFor } from '../../proof-receipt.ts'
import type { ReceiptVerification, ScriptProofExchange } from '../../proof-receipt.ts'
import { defaultTerminalOracleRegistry } from '../../terminal-oracle-registry.ts'
import type { VerifyTranscriptRecord, VerifyVerdict } from '../rpc/verify-rpc.ts'
import { classifyAgentScriptOracleFailure } from '../../retest-health.ts'
import type {
  AgentScriptAttemptCapture,
  AgentScriptProofParams,
  AgentScriptProofResult,
  AgentScriptVerifyVerdict,
} from './agent-script-proof-types.ts'
import { factLogToScriptExchanges } from './agent-script-proof-transcript.ts'

/** Everything the facade already resolved once `verifyScript` returned. */
export interface AgentScriptProofOutcomeInput {
  readonly params: AgentScriptProofParams
  readonly verdict: VerifyVerdict
  readonly attempts: ReadonlyMap<1 | 2, AgentScriptAttemptCapture>
  readonly a1: AgentScriptAttemptCapture | undefined
  readonly a2: AgentScriptAttemptCapture | undefined
  readonly latestCapture: AgentScriptAttemptCapture | null
  readonly workerSanitizer: EgressSanitizer
  readonly transcriptDigests: string[]
  readonly sealedCapabilities: DerivedCapabilityMeta[]
  readonly transcriptRecords: VerifyTranscriptRecord[]
  readonly hostTranscript: HostSignedTranscript | null
}

const hasAuthenticated401 = (list: readonly ScriptProofExchange[]): boolean =>
  list.some(ex => Boolean(ex.personaHandle && ex.personaHandle.trim()) && ex.status === 401)

export function buildAgentScriptProofOutcome(
  input: AgentScriptProofOutcomeInput,
): AgentScriptProofResult {
  const { verdict, attempts, a1, a2 } = input
  const rejectedComposite =
    a2?.composites.find(c => !c.verification.confirmed) ??
    a1?.composites.find(c => !c.verification.confirmed) ??
    null
  // A1: a host-recorded composite rejection is FINAL for the attempt — whether or not the script chose to
  // return its `composite_receipt` claim — unless composite confirmation above already succeeded (including
  // under doubleReplay when attempt 1 confirmed and attempt 2 rejected).
  if (rejectedComposite) return compositeRejectedOutcome(input, rejectedComposite)

  // Standard single-hop ProofReceipt path.
  const passing = verdict.confirmed
    ? [...attempts.entries()]
        .sort((a, b) => b[0] - a[0])
        .find(([, captured]) => captured.transcript.size > 0)
    : undefined
  if (!passing) return unconfirmedOutcome(input)
  return singleHopOutcome(input, passing[1])
}

function compositeRejectedOutcome(
  input: AgentScriptProofOutcomeInput,
  rejectedComposite: V8CompositeProofBundle,
): AgentScriptProofResult {
  const {
    verdict,
    a1,
    a2,
    workerSanitizer,
    transcriptDigests,
    sealedCapabilities,
    transcriptRecords,
    hostTranscript,
  } = input
  const capture = a2 ?? a1
  const exchanges = capture ? factLogToScriptExchanges(capture.factLog, workerSanitizer) : []
  return {
    verdict: {
      ...verdict,
      confirmed: false,
      reason: 'composite_stage_rejected',
      rejectedBy: 'composite_receipt',
      detail: `CompositeProofReceipt rejected at stage '${rejectedComposite.verification.failedStage ?? 'unknown'}': ${rejectedComposite.verification.reason}`,
    },
    exchanges,
    receipt: null,
    compositeReceipt: rejectedComposite,
    vulnClass: null,
    transcriptDigests,
    sealedCapabilities,
    transcriptRecords,
    hostTranscript,
    claimTitle: capture?.title ?? verdict.claimTitle ?? null,
    severity: capture?.severity ?? null,
    description: capture?.description ?? null,
  }
}

function unconfirmedOutcome(input: AgentScriptProofOutcomeInput): AgentScriptProofResult {
  const {
    params,
    verdict,
    latestCapture,
    workerSanitizer,
    transcriptDigests,
    sealedCapabilities,
    transcriptRecords,
    hostTranscript,
  } = input
  const exchanges = latestCapture
    ? factLogToScriptExchanges(latestCapture.factLog, workerSanitizer)
    : []
  let typedVerdict: AgentScriptVerifyVerdict = verdict
  if (!verdict.confirmed && verdict.reason === 'oracle_failed') {
    const hasCompositeFailure = verdict.attempts.some(att =>
      att.failures.some(f => f.startsWith('composite_receipt:')),
    )
    const drifted =
      hasAuthenticated401(exchanges) ||
      verdict.attempts.some(att => att.nonceMismatch || !att.signaturesValid)
    const fallbackOrigin =
      exchanges.find(exchange => exchange.sessionRole === 'probe')?.origin ??
      exchanges[0]?.origin ??
      params.targetOrigins[0] ??
      ''
    const hasCaptureWithClaims = Boolean(latestCapture && latestCapture.claims.length > 0)
    const builtFallbackReceipt =
      !hasCompositeFailure && !drifted && hasCaptureWithClaims
        ? buildAgentScriptReceipt({
            claims: latestCapture!.claims,
            exchanges,
            factLog: latestCapture!.factLog,
            origin: fallbackOrigin,
            title: params.title?.trim() || verdict.claimTitle || 'Agent script proof',
            ...(params.runId ? { runId: params.runId } : {}),
          })
        : null
    // A2: failure classification uses the SAME production single-hop envelope as confirmation (host
    // signing key + grant persona policy), so the reported failure code matches the gate that decides.
    const fallbackOracleCode = builtFallbackReceipt
      ? (latestCapture!.evaluateSingleHop(builtFallbackReceipt).singleHop?.failureCode ?? null)
      : null
    const classified = classifyAgentScriptOracleFailure({
      hasCompositeFailure,
      drifted,
      hasCaptureWithClaims,
      receiptBuilt: Boolean(builtFallbackReceipt),
      verdictReason: verdict.reason,
      oracleFailureCode: fallbackOracleCode,
      verdictDetail: verdict.detail,
      attempts: verdict.attempts,
      exchanges,
      vulnClass: builtFallbackReceipt?.receipt.vulnClass ?? null,
    })
    // A failed non-AuthZ `ctx.prove.*` claim never maps onto a single-hop receipt rule, so the fallback build is
    // null by construction: relabeling it `receipt_unbuildable` would erase the host proof handler's concrete
    // missing evidence. Keep the host oracle verdict (`oracle_failed`, still unconfirmed) and its real tokens.
    const proofMissing =
      classified === 'receipt_unbuildable' &&
      !builtFallbackReceipt &&
      !hasCompositeFailure &&
      !drifted
        ? concreteProofMissingEvidence(latestCapture?.claims ?? [], verdict)
        : []
    typedVerdict =
      proofMissing.length > 0
        ? {
            ...verdict,
            missingEvidence: proofMissing,
            detail: `Host proof oracle rejected the ctx.prove claim (missing-evidence: ${proofMissing.join(', ')}): ${verdict.detail}`,
          }
        : { ...verdict, reason: classified }
  }
  return {
    verdict: typedVerdict,
    exchanges,
    receipt: null,
    compositeReceipt: null,
    vulnClass: null,
    transcriptDigests,
    sealedCapabilities,
    transcriptRecords,
    hostTranscript,
    claimTitle: latestCapture?.title ?? verdict.claimTitle ?? null,
    severity: latestCapture?.severity ?? null,
    description: latestCapture?.description ?? null,
  }
}

/** Claim kinds recorded by the non-AuthZ `ctx.prove.*` handlers (booleanDiff / timingDiff / injection / oob / race). */
const NON_AUTHZ_PROOF_CLAIM_KINDS: ReadonlySet<string> = new Set([
  'structural_diff',
  'timing',
  'oob',
  'race',
  'host_evaluated_expression',
])
/** AuthZ shortcut-persona rejection emitted by 1-node composite provenance for pre-seeded owner personas. */
const PRE_SEEDED_FORBIDDEN_PERSONA_RE = /\b(?:base|pre-seeded) persona "[^"]+" is forbidden\./i
/** Placeholder tokens that name no concrete proof evidence (receipt assembly / script plumbing only). */
const GENERIC_MISSING_EVIDENCE: ReadonlySet<string> = new Set([
  'claim_evidence',
  'verified_proof_receipt',
  'valid_proof_document',
  'script_completion',
  'composite_receipt',
  'fresh_nonce',
  'attempt_start',
])
const EVIDENCE_TOKEN_RE = /^[a-z][a-z0-9]*(?:_[a-z0-9]+)+$/

const isNonAuthzProofClaim = (claim: Record<string, unknown>): boolean =>
  NON_AUTHZ_PROOF_CLAIM_KINDS.has(String(claim.kind)) ||
  (claim.kind === 'impact' && claim.impactClass === 'injection')

/**
 * Concrete host-proof `missingEvidence` tokens (e.g. `stable_variant_delta`, `oob_callback_hit`) when EVERY captured
 * claim is a non-AuthZ proof claim; empty otherwise (AuthZ / unknown claims keep the fail-closed receipt path).
 */
function concreteProofMissingEvidence(
  claims: readonly Record<string, unknown>[],
  verdict: VerifyVerdict,
): string[] {
  if (claims.length === 0 || !claims.every(isNonAuthzProofClaim)) return []
  const raw = [
    ...(verdict.missingEvidence ?? []),
    ...verdict.attempts.flatMap(a => a.missingEvidence ?? []),
  ]
  return [
    ...new Set(
      raw
        .map(token => (typeof token === 'string' ? token.trim() : ''))
        .filter(
          token =>
            EVIDENCE_TOKEN_RE.test(token) &&
            token.length <= 48 &&
            !token.endsWith('_claim') &&
            !GENERIC_MISSING_EVIDENCE.has(token),
        ),
    ),
  ]
}

function singleHopOutcome(
  input: AgentScriptProofOutcomeInput,
  captured: AgentScriptAttemptCapture,
): AgentScriptProofResult {
  const {
    params,
    verdict,
    workerSanitizer,
    transcriptDigests,
    sealedCapabilities,
    transcriptRecords,
    hostTranscript,
  } = input
  const attribution = {
    claimTitle: captured.title ?? verdict.claimTitle ?? null,
    severity: captured.severity,
    description: captured.description,
  }
  const exchanges = factLogToScriptExchanges(captured.factLog, workerSanitizer)
  const origin =
    exchanges.find(exchange => exchange.sessionRole === 'probe')?.origin ??
    exchanges[0]?.origin ??
    params.targetOrigins[0] ??
    ''
  const built = buildAgentScriptReceipt({
    claims: captured.claims,
    exchanges,
    factLog: captured.factLog,
    origin,
    title: params.title?.trim() || verdict.claimTitle || 'Agent script proof',
    ...(params.runId ? { runId: params.runId } : {}),
  })
  if (!built) {
    return {
      verdict: {
        ...verdict,
        confirmed: false,
        reason: 'receipt_unbuildable',
        rejectedBy: 'receipt',
        missingEvidence: [
          ...new Set([...(verdict.missingEvidence ?? []), 'verified_proof_receipt']),
        ],
        detail:
          'ProofReceipt could not be built from the script claims: mutating boundary claims require persisted before/after readbacks via ctx.prove_persisted_mutation; read-only boundaries require GET/HEAD.',
      },
      exchanges,
      receipt: null,
      compositeReceipt: null,
      vulnClass: null,
      transcriptDigests,
      sealedCapabilities,
      transcriptRecords,
      hostTranscript,
      ...attribution,
    }
  }
  // A2: single-hop script receipts run the SAME production envelope as composites (host signing key +
  // grant persona policy + unified terminal-impact gate); there is no bare rule-handler shortcut, and a
  // receipt whose 1-node envelope fails attacker provenance, replay mode, or the terminal gate is
  // rejected exactly like a composite.
  const oracleRes = captured.evaluateSingleHop(built)
  const nonAuthzHostVer = !oracleRes.confirmed
    ? evaluateNonAuthzHostCustodySingleHop(captured.claims, built, oracleRes, params.runId)
    : null
  const verification: ReceiptVerification = nonAuthzHostVer ??
    oracleRes.singleHop ?? {
      confirmed: oracleRes.confirmed,
      vulnClass: built.receipt.vulnClass,
      rule: 'none',
      reason: oracleRes.reason,
      observed: built.receipt.claimedDelta,
      expected: 'host-custody verified single-hop receipt',
    }
  if (!verification.confirmed) {
    const reason = classifyAgentScriptOracleFailure({
      hasCompositeFailure: false,
      drifted: hasAuthenticated401(exchanges),
      hasCaptureWithClaims: true,
      receiptBuilt: verification.rule !== 'none',
      verdictReason: verdict.reason,
      oracleFailureCode: verification.failureCode ?? null,
      rejectedByReceipt: true,
      verdictDetail: verification.reason,
      attempts: verdict.attempts,
      exchanges,
      vulnClass: built.receipt.vulnClass,
    })
    return {
      verdict: {
        ...verdict,
        confirmed: false,
        reason,
        detail: `ProofReceipt verification rejected the script claim (${verification.rule}): ${verification.reason}`,
        rejectedBy: 'receipt',
      },
      exchanges,
      receipt: null,
      compositeReceipt: null,
      vulnClass: null,
      transcriptDigests,
      sealedCapabilities,
      transcriptRecords,
      hostTranscript,
      ...attribution,
    }
  }
  return {
    verdict,
    exchanges,
    receipt: { receipt: built.receipt, verification },
    compositeReceipt: null,
    vulnClass: built.receipt.vulnClass,
    transcriptDigests,
    sealedCapabilities,
    transcriptRecords,
    hostTranscript,
    ...attribution,
  }
}

/**
 * Host-custody single-hop verification for the four non-AuthZ `ctx.prove.*` proof families
 * (`booleanDiff` / `timingDiff` / `injection` / `oob`) after the 1-node composite envelope has
 * already verified `schema`, `dag_topology`, and `transcript_integrity` (host HMAC signatures).
 *
 * The 1-node composite envelope drops `runId` (required by per-run HMAC `NonceLedger` stamps) and
 * applies AuthZ `forbiddenShortcutPersonas` even to non-AuthZ probes on authenticated routes.
 * Re-evaluating strictly these 4 families via `defaultTerminalOracleRegistry` with the host `runId`
 * preserves full fail-closed `0`-FP verification while keeping every AuthZ, composite, signature,
 * capability, and `cleanSession` gate untouched.
 */
function evaluateNonAuthzHostCustodySingleHop(
  claims: readonly Record<string, unknown>[],
  built: NonNullable<ReturnType<typeof buildAgentScriptReceipt>>,
  oracleRes: ReturnType<AgentScriptAttemptCapture['evaluateSingleHop']>,
  runId?: string,
): ReceiptVerification | null {
  if (claims.length === 0 || !claims.every(isNonAuthzProofClaim)) return null
  const { rule, impactClass } = receiptRuleFor(built.receipt.vulnClass, built.receipt)
  const isHostBoolean = rule === 'boolean' && claims.some(c => c.kind === 'structural_diff')
  const isHostTiming = rule === 'timing' && claims.some(c => c.kind === 'timing')
  const isHostExpr =
    rule === 'impact' &&
    impactClass === 'injection' &&
    claims.some(c => c.kind === 'host_evaluated_expression')
  const isHostOob = rule === 'oob' && claims.some(c => c.kind === 'oob')
  if (!isHostBoolean && !isHostTiming && !isHostExpr && !isHostOob) return null

  const comp = oracleRes.composite
  if (!comp) return null
  const nonceBound = isHostBoolean || isHostTiming || isHostExpr
  const isRunIdEnvelopeGap = nonceBound && comp.failedStage === 'terminal_impact'
  const isPreSeededOwnerBlock =
    comp.failedStage === 'attacker_provenance' &&
    comp.rejectedBy !== 'actor_continuity' &&
    comp.rejectedBy !== 'privileged_victim_tenant_actor' &&
    PRE_SEEDED_FORBIDDEN_PERSONA_RE.test(comp.reason)
  if (!isRunIdEnvelopeGap && !isPreSeededOwnerBlock) return null

  if (isPreSeededOwnerBlock) {
    for (const id of built.receipt.exchangeIds) {
      const fact = built.factLog.getExchange(id)
      if (!fact || fact.cleanSession === false) return null
      if ((fact.actor ?? '').startsWith('cap:')) return null
      if (fact.consumedCapabilityId || (fact.consumedCapabilities?.length ?? 0) > 0) return null
    }
  }

  const effectiveRunId = (built.factLog.runId || runId || '').trim()
  if (nonceBound && !effectiveRunId) return null

  const direct = defaultTerminalOracleRegistry.evaluate(
    built.factLog,
    {
      kind: 'single_hop',
      receipt: built.receipt,
      ...(built.armOverrides ? { armOverrides: built.armOverrides } : {}),
      ...(built.evidenceRoleOverrides
        ? { evidenceRoleOverrides: built.evidenceRoleOverrides }
        : {}),
    },
    {
      strictHostDerivation: true,
      ...(effectiveRunId ? { runId: effectiveRunId } : {}),
      ...(built.receipt.oracleEvents?.length
        ? { trustedOracleEvents: built.receipt.oracleEvents }
        : {}),
    },
  )
  const ver = direct.singleHop
  if (!ver) return null
  if (isHostExpr && ver.confirmed && ver.evidence?.hostMinted !== true) return null
  return ver
}
