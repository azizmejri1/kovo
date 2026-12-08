import { setTimeout as delay } from 'node:timers/promises'
import { z } from 'zod'
import { llmJudgePort } from '../../core/ports/llm-judge.ts'
import type {
  LlmJudgeProfile,
  LlmJudgeStreamOptions,
  ProviderFailureKind,
} from '../../core/ports/llm-judge.ts'
import { redact } from '../../redact.ts'
import type { NamedSecret } from '../../redact.ts'
import type { Tier3ApprovalInput } from './approval-judge.ts'
import type {
  ApprovalFailSafeReason,
  ApprovalRiskLevel,
  SafetyJudgeLlmCall,
  Tier3ApprovalEvaluation,
} from './approval-judge-types.ts'
import { maxApprovalRiskLevel } from './approval-judge-types.ts'
import {
  detectNonOverridableEscalationReason,
  detectRouteStructuralEscalationReason,
} from './approval-judge-request-shape.ts'

// Fail-closed Safety Judge response schema: NO `.default('medium')` on `riskLevel`.
// Missing or invalid `riskLevel` is parsed as `null` (`originalRiskLevel: null`) and escalated
// to effective `'high'` risk so an incomplete model reply can NEVER auto-approve.
const safetyJudgeResponseSchema = z.object({
  decision: z.enum(['approve', 'escalate_human', 'deny']),
  riskLevel: z.unknown().optional(),
  reason: z.string().trim().min(1).max(400),
})

function parseExplicitJudgeRiskLevel(raw: unknown): ApprovalRiskLevel | null {
  return raw === 'low' || raw === 'medium' || raw === 'high' ? raw : null
}

export type SafetyJudgeResponse = z.infer<typeof safetyJudgeResponseSchema>

function extractJsonObject(raw: string): unknown {
  const trimmed = raw.trim()
  const fenced = /```(?:json)?\s*([\s\S]*?)\s*```/i.exec(trimmed)
  const candidate = fenced?.[1]?.trim() ?? trimmed
  const start = candidate.indexOf('{')
  const end = candidate.lastIndexOf('}')
  if (start < 0 || end <= start) {
    throw new Error('Safety judge did not return a JSON object.')
  }
  return JSON.parse(candidate.slice(start, end + 1))
}

export function createSafetyJudgeLlmCall(
  profiles: readonly LlmJudgeProfile[],
  options: LlmJudgeStreamOptions = {},
): SafetyJudgeLlmCall {
  return async ({ systemPrompt, userPrompt }) => {
    const port = llmJudgePort()
    const stream = await port.openFastStream(
      profiles,
      'approval-safety-judge',
      {
        systemPrompt: redact(systemPrompt, options.secrets),
        messages: [
          { role: 'user', content: redact(userPrompt, options.secrets), timestamp: Date.now() },
        ],
        tools: [],
      },
      {
        ...(options.runId !== undefined ? { runId: options.runId } : {}),
        ...(options.signal !== undefined ? { signal: options.signal } : {}),
        ...(options.secrets !== undefined ? { secrets: options.secrets } : {}),
        ...(options.onUsage !== undefined ? { onUsage: options.onUsage } : {}),
        ...(options.onTelemetry !== undefined ? { onTelemetry: options.onTelemetry } : {}),
        ...(options.fetch ? { fetch: options.fetch } : {}),
      },
    )
    let text = ''
    for await (const event of stream) {
      if (event.type === 'text_delta' && typeof event.delta === 'string') {
        text += event.delta
      }
    }
    const result = await stream.result()
    if (result.stopReason === 'error') {
      const msg = result.errorMessage ?? 'Safety Judge provider stream failed.'
      const typed = port.classifyFailure(msg, { emitted: text.length > 0 })
      throw typed ?? new Error(msg)
    }
    if (!text && Array.isArray(result.content)) {
      text = result.content
        .filter(
          (part): part is { type: 'text'; text: string } =>
            part.type === 'text' && typeof part.text === 'string',
        )
        .map(part => part.text)
        .join('')
    }
    return text.trim()
  }
}

function judgeFailSafeReasonForKind(kind: ProviderFailureKind): ApprovalFailSafeReason {
  switch (kind) {
    case 'rate_limited':
      return 'judge_provider_rate_limited'
    case 'quota':
      return 'judge_provider_quota'
    case 'auth':
      return 'judge_provider_auth'
    case 'server':
      return 'judge_provider_server'
    case 'stall':
      return 'judge_provider_stall'
    case 'stream_drop':
      return 'judge_provider_stream_drop'
    case 'context_overflow':
      return 'judge_provider_context_overflow'
  }
}

export interface SafetyJudgeRunResult {
  parsed: SafetyJudgeResponse | undefined
  attempts: number
  lastJudgeError: unknown
  lastWasInvalidResponse: boolean
}

/**
 * Stage 2 Safety Judge call with a single bounded transient-provider retry (budgeted, abortable).
 * Invalid JSON never retries; the caller fails safe to human approval when `parsed` is undefined.
 */
export async function runSafetyJudgeWithRetry(
  llmCall: SafetyJudgeLlmCall,
  systemPrompt: string,
  userPrompt: string,
  input: Pick<Tier3ApprovalInput, 'signal'>,
): Promise<SafetyJudgeRunResult> {
  const maxJudgeTransientRetries = 1
  const judgeRetryBudgetMs = 30_000
  const judgeRetryBackoffCapMs = 1_500
  const judgeStartedAt = Date.now()
  let attempts = 0
  let lastJudgeError: unknown
  let lastWasInvalidResponse = false
  let parsed: SafetyJudgeResponse | undefined

  for (let attempt = 1; attempt <= 1 + maxJudgeTransientRetries; attempt++) {
    attempts = attempt
    lastWasInvalidResponse = false
    try {
      const raw = await llmCall({
        systemPrompt,
        userPrompt,
      })
      try {
        parsed = safetyJudgeResponseSchema.parse(extractJsonObject(raw))
        break
      } catch (parseErr) {
        lastWasInvalidResponse = true
        lastJudgeError = parseErr
        break
      }
    } catch (err) {
      lastJudgeError = err
      const providerErr = llmJudgePort().classifyFailure(err)
      const elapsedMs = Date.now() - judgeStartedAt
      const canRetryTransient =
        attempt <= maxJudgeTransientRetries &&
        !input.signal?.aborted &&
        providerErr !== null &&
        providerErr.retryable &&
        elapsedMs < judgeRetryBudgetMs
      if (!canRetryTransient) break
      const remainingMs = Math.max(0, judgeRetryBudgetMs - elapsedMs)
      const waitMs = Math.min(
        remainingMs,
        judgeRetryBackoffCapMs,
        providerErr.retryAfterMs !== undefined && Number.isFinite(providerErr.retryAfterMs)
          ? Math.max(0, Math.floor(providerErr.retryAfterMs))
          : 50,
      )
      if (waitMs > 0) {
        try {
          await delay(waitMs, undefined, { signal: input.signal })
        } catch {
          break
        }
      }
    }
  }
  return { parsed, attempts, lastJudgeError, lastWasInvalidResponse }
}

/** Fail-safe escalation when the Stage 2 Safety Judge produced no valid verdict. */
export function buildSafetyJudgeFailSafeEvaluation(
  run: SafetyJudgeRunResult,
  secrets: readonly NamedSecret[],
  effectiveHostFloor: ApprovalRiskLevel,
): Tier3ApprovalEvaluation {
  const { attempts, lastJudgeError, lastWasInvalidResponse } = run
  const providerErr = lastWasInvalidResponse ? null : llmJudgePort().classifyFailure(lastJudgeError)
  const failSafeReason: ApprovalFailSafeReason = lastWasInvalidResponse
    ? 'judge_invalid_response'
    : providerErr
      ? judgeFailSafeReasonForKind(providerErr.kind)
      : 'judge_provider_unavailable'
  const rawDetail =
    lastJudgeError instanceof Error ? lastJudgeError.message : String(lastJudgeError ?? '')
  const failSafeDetail = redact(rawDetail, secrets).slice(0, 200)
  return {
    decision: 'escalate_human',
    decidedBy: 'operator',
    riskLevel: maxApprovalRiskLevel(effectiveHostFloor, 'high'),
    reason: `Safety Judge unavailable (${failSafeReason}); failing safe to human approval.`,
    hostFloor: effectiveHostFloor,
    usedLlm: true,
    stage: 'fail_safe',
    failSafe: true,
    failSafeReason,
    ...(failSafeDetail ? { failSafeDetail } : {}),
    judgeAttempts: attempts,
  }
}

export interface SafetyJudgeVerdictContext {
  method: string
  pathAndQuery: string
  secrets: readonly NamedSecret[]
  effectiveHostFloor: ApprovalRiskLevel
  attempts: number
  /** Deterministic Stage 2 high-impact route safeguard (evaluated lazily, exactly where needed). */
  detectHighImpactSafeguard: () => string | null
}

/**
 * Deterministic host policy over a parsed Stage 2 Safety Judge verdict: effective risk is
 * `max(hostFloor, judgeRisk)`, missing/invalid `riskLevel` fails closed, and `escalate_human` is
 * normalized to `approve` only for explicit low/medium risk with no structural or high-impact safeguard.
 */
export function applySafetyJudgeVerdictPolicy(
  input: Tier3ApprovalInput,
  parsed: SafetyJudgeResponse,
  ctx: SafetyJudgeVerdictContext,
): Tier3ApprovalEvaluation {
  const { method, pathAndQuery, secrets, effectiveHostFloor, attempts, detectHighImpactSafeguard } =
    ctx
  const redactedReason = redact(parsed.reason, secrets)
  const originalJudgeDecision = parsed.decision
  const originalRiskLevel = parseExplicitJudgeRiskLevel(parsed.riskLevel)
  const riskLevelMissingOrInvalid = originalRiskLevel === null
  // Fail-closed: missing or invalid Judge `riskLevel` is always treated as `'high'`.
  const judgeRisk: ApprovalRiskLevel = originalRiskLevel ?? 'high'
  const effectiveRisk = maxApprovalRiskLevel(effectiveHostFloor, judgeRisk)
  const auditFields = {
    originalJudgeDecision,
    originalRiskLevel,
    hostFloor: effectiveHostFloor,
    judgeAttempts: attempts,
  } as const

  if (parsed.decision === 'deny') {
    return {
      decision: 'deny',
      decidedBy: 'auto-review:judge',
      riskLevel: effectiveRisk,
      reason: redactedReason,
      ...auditFields,
      usedLlm: true,
      stage: 'safety_judge',
    }
  }

  if (parsed.decision === 'approve') {
    // Never auto-approve when `riskLevel` was omitted/invalid, when `hostFloor > 'low'`,
    // or when the Judge itself marked the request `'high'` risk.
    if (riskLevelMissingOrInvalid) {
      return {
        decision: 'escalate_human',
        decidedBy: 'operator',
        riskLevel: 'high',
        reason: `${redactedReason} (Safety Judge omitted or returned invalid riskLevel; failing closed to human review.)`,
        ...auditFields,
        usedLlm: true,
        stage: 'safety_judge',
      }
    }
    if (effectiveHostFloor !== 'low' || effectiveRisk === 'high') {
      const highImpactSafeguardReason = detectHighImpactSafeguard()
      const detail =
        highImpactSafeguardReason ??
        `Host risk floor "${effectiveHostFloor}" prohibits auto-approval; escalating to human review.`
      return {
        decision: 'escalate_human',
        decidedBy: 'operator',
        riskLevel: effectiveRisk,
        reason: `${redactedReason} (${detail})`,
        ...auditFields,
        usedLlm: true,
        stage: 'safety_judge',
      }
    }
    return {
      decision: 'approve',
      decidedBy: 'auto-review:judge',
      riskLevel: effectiveRisk,
      reason: redactedReason,
      ...auditFields,
      usedLlm: true,
      stage: 'safety_judge',
    }
  }

  // Stage 2 deterministic `auto_review` verdict policy (`parsed.decision === 'escalate_human'`):
  // NEVER convert `escalate_human` -> `approve` unless `hostFloor === 'low'` AND the Judge
  // explicitly supplied `riskLevel: 'low' | 'medium'` AND no structural or high-impact
  // safeguard applies. When Stage 2 policy does normalize `escalate_human` -> `approve`,
  // attribute `decidedBy: 'auto-review:policy'` and preserve `originalJudgeDecision` +
  // `originalRiskLevel` as structured audit fields.
  const nonOverridableCheck = detectNonOverridableEscalationReason({
    method,
    pathAndQuery,
    bodyPreview: input.bodyPreview,
    headers: input.headers,
    hasMultipart: input.hasMultipart,
    isRceProof: input.isRceProof,
    isRaceBurst: input.isRaceBurst,
    hasCompressedBody: input.hasCompressedBody,
  })
  const routeStructuralCheck = detectRouteStructuralEscalationReason({
    method,
    pathAndQuery,
    bodyPreview: input.bodyPreview,
    headers: input.headers,
    hasMultipart: input.hasMultipart,
  })
  const highImpactSafeguardReason = detectHighImpactSafeguard()

  if (
    !riskLevelMissingOrInvalid &&
    effectiveHostFloor === 'low' &&
    (judgeRisk === 'low' || judgeRisk === 'medium') &&
    !nonOverridableCheck &&
    !routeStructuralCheck &&
    !highImpactSafeguardReason
  ) {
    const probeKind =
      input.personaHandle == null
        ? 'unauthenticated auth-boundary probe'
        : 'bounded non-destructive in-app probe'
    const policyNote = `Auto-approved under auto_review (${effectiveRisk}-risk ${probeKind}; human review reserved for high-risk, destructive, structural, or external-side-effect actions). Judge note: ${redactedReason}`
    return {
      decision: 'approve',
      decidedBy: 'auto-review:policy',
      riskLevel: effectiveRisk,
      reason: policyNote,
      policyNote,
      ...auditFields,
      usedLlm: true,
      stage: 'safety_judge',
    }
  }

  if (highImpactSafeguardReason) {
    return {
      decision: 'escalate_human',
      decidedBy: 'operator',
      riskLevel: 'high',
      reason: `${redactedReason} (${highImpactSafeguardReason})`,
      ...auditFields,
      usedLlm: true,
      stage: 'safety_judge',
    }
  }
  if (riskLevelMissingOrInvalid) {
    return {
      decision: 'escalate_human',
      decidedBy: 'operator',
      riskLevel: 'high',
      reason: `${redactedReason} (Safety Judge omitted or returned invalid riskLevel; failing closed to human review.)`,
      ...auditFields,
      usedLlm: true,
      stage: 'safety_judge',
    }
  }
  return {
    decision: 'escalate_human',
    decidedBy: 'operator',
    riskLevel: effectiveRisk,
    reason: redactedReason,
    ...auditFields,
    usedLlm: true,
    stage: 'safety_judge',
  }
}
