import { z } from 'zod'
import {
  ORIGIN_WIDE_CWE_KEYS,
  normalizeCwe,
  normalizeEndpointTemplate,
  normalizeHandlerRef,
  normalizeMutatedInput,
  normalizeOrigin,
} from './finding-fingerprint.ts'
import { DEFAULT_ORIGIN_POLICY } from './origin-policy.ts'
import type { OriginPolicy } from './origin-policy.ts'
import { evaluateSameFindingPredicate, sameFindingPredicate } from './dedupe-same-finding.ts'
import { severityRank } from './dedupe-structural.ts'
import type {
  DedupeCandidate,
  ExistingFindingRef,
  SemanticDedupeLlmCall,
  SemanticDuplicateResult,
} from './dedupe-types.ts'

function deterministicSemanticFallback(
  candidate: DedupeCandidate,
  nearbyFindings: readonly ExistingFindingRef[],
  originPolicy: OriginPolicy = DEFAULT_ORIGIN_POLICY,
): SemanticDuplicateResult {
  const candOrigin = normalizeOrigin(candidate.origin)
  const candCwe = normalizeCwe(candidate.cwe, candidate.category)
  const candEndpoint = normalizeEndpointTemplate(candidate.endpoint)

  for (const existing of nearbyFindings) {
    const exCwe = normalizeCwe(existing.cwe, existing.category)
    const sameCwe = candCwe !== 'unknown' && candCwe === exCwe
    if (!sameCwe) continue

    if (!sameFindingPredicate(candidate, existing, originPolicy)) continue

    const shouldUpgrade = severityRank(candidate.severity) > severityRank(existing.severity)

    // Same origin + origin-wide CWE (e.g., CORS / CSP / HSTS / TLS / cookies):
    // collapse duplicate Low/Medium CORS findings on the same host automatically!
    if (ORIGIN_WIDE_CWE_KEYS.has(candCwe)) {
      return {
        isDuplicate: true,
        duplicateOfId: existing.id,
        shouldUpgrade,
        rationale: `Deterministic fallback: same origin (${candOrigin}) and origin-wide class ${candCwe} as existing finding ${existing.id}.`,
        usedLlm: false,
      }
    }

    // Same origin + same CWE + same normalized endpoint template. Cross-endpoint title similarity
    // is deliberately NOT a duplicate signal: two BOLA routes or two resolvers on one host are
    // separate findings even when the prose is near-identical.
    return {
      isDuplicate: true,
      duplicateOfId: existing.id,
      shouldUpgrade,
      rationale: `Deterministic fallback: same origin (${candOrigin}), ${candCwe}, and normalized endpoint (${candEndpoint}) as existing finding ${existing.id}.`,
      usedLlm: false,
    }
  }

  return {
    isDuplicate: false,
    duplicateOfId: null,
    shouldUpgrade: false,
    rationale: 'Deterministic fallback: distinct root cause or endpoint from nearby findings.',
    usedLlm: false,
  }
}

const semanticJudgeSchema = z.object({
  isDuplicate: z.boolean(),
  duplicateOfId: z.string().nullable(),
  shouldUpgrade: z.boolean().default(false),
  rationale: z.string().min(1).max(1000),
})

function extractJsonObject(raw: string): unknown {
  const trimmed = raw.trim()
  const fenceMatch = trimmed.match(/```(?:json)?\s*([\s\S]*?)```/i)
  const candidate = fenceMatch ? fenceMatch[1].trim() : trimmed
  const firstBrace = candidate.indexOf('{')
  const lastBrace = candidate.lastIndexOf('}')
  if (firstBrace === -1 || lastBrace <= firstBrace) {
    throw new Error('No JSON object found in semantic dedupe judge response.')
  }
  return JSON.parse(candidate.slice(firstBrace, lastBrace + 1))
}

export async function judgeSemanticDuplicate(
  candidate: DedupeCandidate,
  nearbyFindings: readonly ExistingFindingRef[],
  llmCall?: SemanticDedupeLlmCall,
  originPolicy: OriginPolicy = DEFAULT_ORIGIN_POLICY,
): Promise<SemanticDuplicateResult> {
  if (!nearbyFindings.length) {
    return {
      isDuplicate: false,
      duplicateOfId: null,
      shouldUpgrade: false,
      rationale: 'No nearby findings to compare.',
      usedLlm: false,
    }
  }

  if (!llmCall) {
    return deterministicSemanticFallback(candidate, nearbyFindings, originPolicy)
  }

  const systemPrompt = [
    'You are Kovo’s security finding deduplication judge.',
    'Determine whether the CANDIDATE vulnerability shares the SAME underlying root cause and single remediation fix as one of the EXISTING findings.',
    'Rules:',
    '- Return STRICT JSON only with keys: {"isDuplicate": boolean, "duplicateOfId": string | null, "shouldUpgrade": boolean, "rationale": string}.',
    '- Mark isDuplicate=true ONLY if fixing one existing finding fixes the candidate (same root cause, same component/middleware/handler).',
    '- Different endpoints with distinct authorization/injection bugs are NOT duplicates, even if they share a CWE.',
    '- Findings that mutate a different parameter, header, GraphQL operation or RPC procedure on the same endpoint are NOT duplicates.',
    '- Findings with distinct vulnerability classes / CWE families (e.g., SQLi vs command injection vs SSTI vs XXE, or BOLA vs mass assignment) on the same endpoint and parameter are NOT duplicates.',
    '- Findings that resolve to a different verified handler/service path behind a reverse proxy are NOT duplicates.',
    '- Near-identical origin-level misconfigurations (e.g., two CORS reflections on the same host, one Low and one Medium with credentials) ARE duplicates, and shouldUpgrade=true if the candidate proves higher severity/impact.',
    '- If isDuplicate=false, duplicateOfId MUST be null and shouldUpgrade MUST be false.',
  ].join('\n')

  const userPrompt = JSON.stringify(
    {
      candidate: {
        origin: candidate.origin,
        title: candidate.title,
        cwe: candidate.cwe ?? null,
        category: candidate.category ?? null,
        severity: candidate.severity,
        endpoint: normalizeEndpointTemplate(candidate.endpoint),
        authState: candidate.authState ?? 'anonymous',
        specKind: candidate.specKind ?? 'http_chain',
        method: candidate.method ?? 'ANY',
        param: candidate.param ?? null,
        graphqlField: candidate.graphqlField ?? null,
        mutated: normalizeMutatedInput(candidate.mutated),
        handler:
          normalizeHandlerRef(
            candidate.handler?.trim() ? candidate.handler : candidate.verifiedEndpoint,
          ) || null,
        reason: (candidate.reason ?? '').slice(0, 600),
        impact: (candidate.impact ?? '').slice(0, 400),
        remediation: (candidate.remediation ?? '').slice(0, 400),
      },
      existingFindings: nearbyFindings.map(f => ({
        id: f.id,
        origin: f.origin,
        title: f.title,
        status: f.status,
        cwe: f.cwe ?? null,
        category: f.category ?? null,
        severity: f.severity,
        endpoint: normalizeEndpointTemplate(f.endpoint),
        authState: f.authState ?? 'anonymous',
        specKind: f.specKind ?? 'http_chain',
        method: f.method ?? 'ANY',
        param: f.param ?? null,
        graphqlField: f.graphqlField ?? null,
        mutated: normalizeMutatedInput(f.mutated),
        handler: normalizeHandlerRef(f.handler?.trim() ? f.handler : f.verifiedEndpoint) || null,
        reason: (f.reason ?? '').slice(0, 400),
        remediation: (f.remediation ?? '').slice(0, 300),
      })),
    },
    null,
    2,
  )

  try {
    const raw = await llmCall({ systemPrompt, userPrompt })
    const parsed = semanticJudgeSchema.parse(extractJsonObject(raw))
    if (!parsed.isDuplicate) {
      return {
        isDuplicate: false,
        duplicateOfId: null,
        shouldUpgrade: false,
        rationale: parsed.rationale,
        usedLlm: true,
      }
    }

    const matched = nearbyFindings.find(f => f.id === parsed.duplicateOfId)
    if (!matched) {
      return deterministicSemanticFallback(candidate, nearbyFindings, originPolicy)
    }

    // Hard deterministic veto: the LLM may ONLY merge a candidate into an existing finding when
    // `sameFindingPredicate` confirms they target the same attack surface (or origin-wide CWE).
    if (!sameFindingPredicate(candidate, matched, originPolicy)) {
      const predicate = evaluateSameFindingPredicate(candidate, matched, originPolicy)
      return {
        isDuplicate: false,
        duplicateOfId: null,
        shouldUpgrade: false,
        rationale: `Deterministic veto overrode LLM duplicate verdict against sibling ${matched.id} (${predicate.reason}: ${predicate.detail}); proceeding to verification.`,
        usedLlm: true,
        vetoedDuplicateOfId: matched.id,
        vetoReason: predicate.reason,
      }
    }

    const higherSeverity = severityRank(candidate.severity) > severityRank(matched.severity)
    return {
      isDuplicate: true,
      duplicateOfId: matched.id,
      shouldUpgrade: parsed.shouldUpgrade || higherSeverity,
      rationale: parsed.rationale,
      usedLlm: true,
    }
  } catch {
    return deterministicSemanticFallback(candidate, nearbyFindings, originPolicy)
  }
}
