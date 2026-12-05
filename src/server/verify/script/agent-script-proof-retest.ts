/**
 * Persisted agent-script proof retest support: envelope integrity (R2-H-16), fail-closed
 * `inconclusive` results for legacy / tampered scripts, and the retest replay assembly that maps a
 * fresh `AgentScriptProofResult` onto broker exchanges + retest-health verdicts.
 */
import { createHash } from 'node:crypto'
import { agentScriptProofEnvelopeSchema } from '../../../replay-spec.ts'
import type { AgentScriptProofEnvelope } from '../../../replay-spec.ts'
import type { BrokerExchangeResult } from '../../boundary/transport/broker.ts'
import {
  assessRetestHealth,
  buildAgentScriptRetestInputs,
  isFixedEligibleFailureReason,
  type RetestHealthAssessment,
} from '../../retest-health.ts'
import type {
  ReplayVerificationResult,
  RetestReplayResult,
  VerifyReplaySpecParams,
} from '../replay/replay-verifier.ts'
import type { AgentScriptProofResult } from './agent-script-proof-types.ts'

export const PERSISTED_SCRIPT_INTEGRITY_ERROR =
  'Persisted proof script integrity check failed (SHA-256 mismatch; script was redacted or modified after confirmation).'

/**
 * R2-H-16: Verify that a persisted executable proof script's SHA-256 matches its recorded
 * `scriptSha256` (and optional proof-table `expectedSha256`) before re-execution. A mismatch
 * (e.g. from legacy heuristic redaction or tampering) MUST fail closed as `inconclusive` — never
 * `fixed` or `dismissed`.
 */
export function verifyPersistedScriptIntegrity(
  envelope: Pick<AgentScriptProofEnvelope, 'script' | 'scriptSha256'>,
  expectedSha256?: string | null,
): { ok: true; actualSha256: string } | { ok: false; actualSha256: string; reason: string } {
  const actualSha256 = createHash('sha256').update(envelope.script).digest('hex')
  const recorded =
    typeof envelope.scriptSha256 === 'string' ? envelope.scriptSha256.trim().toLowerCase() : ''
  if (!recorded || actualSha256 !== recorded) {
    return { ok: false, actualSha256, reason: PERSISTED_SCRIPT_INTEGRITY_ERROR }
  }
  if (expectedSha256 && actualSha256 !== expectedSha256.trim().toLowerCase()) {
    return { ok: false, actualSha256, reason: PERSISTED_SCRIPT_INTEGRITY_ERROR }
  }
  return { ok: true, actualSha256 }
}

export function persistedAgentScriptOf(
  spec: unknown,
): { envelope: AgentScriptProofEnvelope; origin: string } | null {
  if (!spec || typeof spec !== 'object' || Array.isArray(spec)) return null
  const record = spec as Record<string, unknown>
  const parsed = agentScriptProofEnvelopeSchema.safeParse(record.agentScript)
  if (!parsed.success) return null
  return { envelope: parsed.data, origin: typeof record.origin === 'string' ? record.origin : '' }
}

export const LEGACY_PYTHON_PROOF_REASON =
  "Legacy Python agent_script proof is no longer supported; re-verify with TypeScript (runtime='ts')."

/** Fail-closed `inconclusive` retest for a persisted non-TypeScript (legacy Python) proof script. */
export function legacyPythonRetestResult(envelope: AgentScriptProofEnvelope): RetestReplayResult {
  const replay: ReplayVerificationResult = {
    verdict: 'inconclusive',
    outcome: {
      confirmed: false,
      controlPassed: false,
      observed: LEGACY_PYTHON_PROOF_REASON,
      expected: 'the persisted proof script reproduces its confirmation',
      reason: LEGACY_PYTHON_PROOF_REASON,
    },
    exchangeIds: [],
    exchanges: [],
    evidencePayload: {
      mode: 'agent_script',
      runtime: envelope.runtime,
      scriptSha256: envelope.scriptSha256,
      transcriptDigests: [],
      receipt: null,
    },
    evidenceSha256: createHash('sha256')
      .update(
        JSON.stringify({
          script: envelope.scriptSha256,
          digests: [],
          verdict: 'inconclusive',
          reason: 'legacy_python_unsupported',
        }),
      )
      .digest('hex'),
  }
  return { verdict: 'inconclusive', replay }
}

/** Fail-closed `inconclusive` retest for a persisted script whose SHA-256 no longer matches its confirmation. */
export function integrityMismatchRetestResult(
  envelope: AgentScriptProofEnvelope,
  integrity: { readonly actualSha256: string; readonly reason: string },
): RetestReplayResult {
  const replay: ReplayVerificationResult = {
    verdict: 'inconclusive',
    outcome: {
      confirmed: false,
      controlPassed: false,
      observed: integrity.reason,
      expected: 'the persisted proof script SHA-256 matches its recorded confirmation digest',
      reason: integrity.reason,
    },
    exchangeIds: [],
    exchanges: [],
    evidencePayload: {
      mode: 'agent_script',
      runtime: envelope.runtime,
      scriptSha256: envelope.scriptSha256,
      actualScriptSha256: integrity.actualSha256,
      integrityMismatch: true,
      transcriptDigests: [],
      receipt: null,
    },
    evidenceSha256: createHash('sha256')
      .update(
        JSON.stringify({
          script: envelope.scriptSha256,
          actual: integrity.actualSha256,
          digests: [],
          verdict: 'inconclusive',
          reason: 'script_integrity_mismatch',
        }),
      )
      .digest('hex'),
  }
  return { verdict: 'inconclusive', replay }
}

/** Map a fresh agent-script proof run onto broker exchanges + the retest-health gated replay verdict. */
export function buildAgentScriptRetestResult(
  envelope: AgentScriptProofEnvelope,
  result: AgentScriptProofResult,
  params: Pick<VerifyReplaySpecParams, 'onExchange'>,
): RetestReplayResult {
  const exchangeIds: string[] = []
  const exchanges: BrokerExchangeResult[] = []
  for (const exchange of result.exchanges) {
    const status = exchange.status ?? 0
    const body = exchange.body ?? ''
    const bodyHash = createHash('sha256').update(body).digest('hex')
    const brokerExchange: BrokerExchangeResult = {
      origin: exchange.origin,
      finalOrigin: exchange.origin,
      redirectOrigins: [],
      method: exchange.method.toUpperCase(),
      pathAndQuery: exchange.pathAndQuery,
      personaHandle: exchange.personaHandle ?? null,
      status,
      mediaType: 'application/octet-stream',
      reqHeaders: exchange.requestHeaders ?? {},
      respHeaders: exchange.responseHeaders ?? {},
      setCookies: [],
      bodyPreview: body.slice(0, 4_096),
      body,
      bodySha256: bodyHash,
      bodyBytes: Buffer.byteLength(body),
      bodyTruncated: false,
      durationMs: exchange.durationMs ?? 0,
      secretMatches: [],
      observation: {
        origin: exchange.origin,
        finalOrigin: exchange.origin,
        status,
        mediaType: 'application/octet-stream',
        transportMaxAge: null,
        includeSubDomains: false,
        source: 'public response' as const,
      },
    }
    exchanges.push(brokerExchange)
    const saved = params.onExchange?.(brokerExchange)
    exchangeIds.push(typeof saved === 'string' && saved ? saved : exchange.exchangeId)
  }
  const hasConfirmedProof =
    result.receipt?.verification.confirmed === true ||
    result.compositeReceipt?.verification.confirmed === true
  const confirmed = result.verdict.confirmed && hasConfirmedProof
  const healthInputs = buildAgentScriptRetestInputs({
    confirmed,
    verdictReason: result.verdict.reason,
    verdictDetail: result.verdict.detail,
    attempts: result.verdict.attempts,
    exchanges: result.exchanges,
    compositeRejectedStage:
      result.compositeReceipt && !result.compositeReceipt.verification.confirmed
        ? (result.compositeReceipt.verification.failedStage ?? 'unknown')
        : null,
    vulnClass: envelope.vulnClass ?? result.vulnClass ?? null,
  })
  const health: RetestHealthAssessment = assessRetestHealth(
    healthInputs.baseline,
    healthInputs.probeArms,
    healthInputs.session,
  )
  const fixedEligible =
    !confirmed &&
    isFixedEligibleFailureReason(result.verdict.reason) &&
    health.healthy &&
    health.failureReason === 'claim_not_reproduced'
  const replayVerdict = confirmed ? 'confirmed' : fixedEligible ? 'dismissed' : 'inconclusive'
  const outcomeReason = confirmed
    ? result.verdict.detail
    : fixedEligible
      ? result.verdict.detail
      : (health.reason ?? result.verdict.detail)
  const replay: ReplayVerificationResult = {
    verdict: replayVerdict,
    ...(confirmed ? { verificationTier: 'runtime_confirmed' as const } : {}),
    outcome: {
      confirmed,
      controlPassed: confirmed || fixedEligible,
      observed: confirmed
        ? `Agent script ${envelope.runtime} proof reproduced (${result.verdict.attempts.length} fresh runs).`
        : `Agent script proof did not reproduce: ${result.verdict.reason}.`,
      expected: 'the persisted proof script reproduces its confirmation',
      ...(outcomeReason ? { reason: outcomeReason } : {}),
    },
    exchangeIds,
    exchanges,
    evidencePayload: {
      mode: 'agent_script',
      runtime: envelope.runtime,
      scriptSha256: envelope.scriptSha256,
      transcriptDigests: result.transcriptDigests,
      retestHealth: health,
      receipt: result.receipt?.verification ?? result.compositeReceipt?.verification ?? null,
      ...(result.compositeReceipt
        ? {
            compositeReceipt: result.compositeReceipt.receipt,
            compositeVerification: result.compositeReceipt.verification,
          }
        : {}),
    },
    evidenceSha256: createHash('sha256')
      .update(
        JSON.stringify({
          script: envelope.scriptSha256,
          digests: result.transcriptDigests,
          verdict: result.verdict.reason,
          health: health.failureReason,
        }),
      )
      .digest('hex'),
    ...(result.receipt
      ? {
          receipt: {
            mode: 'strict' as const,
            receipt: result.receipt.receipt,
            verification: result.receipt.verification,
          },
        }
      : {}),
  }
  return {
    verdict:
      replay.verdict === 'confirmed'
        ? 'reproduced'
        : replay.verdict === 'dismissed'
          ? 'fixed'
          : 'inconclusive',
    replay,
  }
}
