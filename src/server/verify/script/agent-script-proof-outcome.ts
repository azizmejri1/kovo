/**
 * Agent-script proof outcome assembly after the kernel composite decision declined to confirm:
 * a host-recorded composite rejection (A1, final), the unconfirmed / fallback-classified path, and
 * the standard single-hop ProofReceipt path run through the production envelope (A2).
 */
import type { HostSignedTranscript } from '../../composite-receipt.ts'
import type { DerivedCapabilityMeta } from '../../boundary/custody/derived.ts'
import type { V8CompositeProofBundle } from '../../kernel/receipts/composite-script.ts'
import type { EgressSanitizer } from '../../boundary/egress/sanitizer.ts'
import { buildAgentScriptReceipt } from '../../proof-receipt.ts'
import type { ReceiptVerification, ScriptProofExchange } from '../../proof-receipt.ts'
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
          })
        : null
    // A2: failure classification uses the SAME production single-hop envelope as confirmation (host
    // signing key + grant persona policy), so the reported failure code matches the gate that decides.
    const fallbackOracleCode = builtFallbackReceipt
      ? (latestCapture!.evaluateSingleHop(builtFallbackReceipt).singleHop?.failureCode ?? null)
      : null
    typedVerdict = {
      ...verdict,
      reason: classifyAgentScriptOracleFailure({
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
      }),
    }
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
  const verification: ReceiptVerification = oracleRes.singleHop ?? {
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
