/**
 * Per-`(endpoint, model)` reasoning-parameter capability cache for OpenAI-compatible providers.
 *
 * Some OpenAI-compatible `responses` / `chat-completions` deployments (e.g. Azure-hosted DeepSeek
 * models) reject the reasoning request knobs with HTTP 400 `Unsupported parameter: 'reasoning.effort'
 * is not supported with this model.` The provider transport (`makeFetch` in `provider.ts`) uses this
 * module to:
 *   1. detect that exact 400 class (`isUnsupportedReasoningParam400`),
 *   2. cache the `(endpoint, model)` pair as reasoning-unsupported for the process, and
 *   3. retry the identical request ONCE without the reasoning knobs (`reasoningUnsupportedRetryBody`).
 * Every later request to the same pair is stripped before egress (`withReasoningCapability`), so it
 * never pays the 400 round-trip again. The retry is self-bounding: a stripped body carries no reasoning
 * knobs, so a second 400 on it can never trigger another retry.
 *
 * Only top-level protocol config is touched (`reasoning`, `reasoning_effort`, and `reasoning.*` entries
 * of `include`); content-bearing transcript items are never modified. Anthropic `messages` is out of
 * scope (its thinking config is a different contract).
 */
import type { ProviderSettings } from '../../../domain.ts'

type CapabilitySettings = Pick<ProviderSettings, 'endpoint' | 'model' | 'protocol'>

/** Bound on cached unsupported `(endpoint, model)` pairs (oldest evicted on overflow). */
export const MAX_REASONING_CAPABILITY_ENTRIES = 256

const reasoningUnsupportedPairs = new Set<string>()

/** `Unsupported parameter: 'reasoning.effort'`, `Unrecognized request argument supplied: reasoning_effort`, ... */
const UNSUPPORTED_PARAM_NAMING_REASONING_RE = /\b(?:unsupported|unrecognized|unknown)\s+(?:request\s+)?(?:parameter|argument|field)s?\b[^\n]{0,80}?\breasoning(?:[._](?:effort|summary))?\b/i
/** `'reasoning.effort' is not supported with this model`, `reasoning_effort is not supported`, ... */
const REASONING_NOT_SUPPORTED_RE = /\breasoning(?:[._](?:effort|summary))?['"`]?\s+(?:is\s+)?(?:not\s+supported|unsupported|not\s+allowed)\b/i

function capabilityKey(settings: CapabilitySettings): string {
  return `${settings.endpoint.trim().replace(/\/+$/, '').toLowerCase()}\u0000${settings.model.trim()}`
}

function appliesTo(settings: CapabilitySettings): boolean {
  return settings.protocol === 'responses' || settings.protocol === 'chat-completions'
}

/** True when a provider HTTP 400 body says the reasoning request parameter is unsupported. */
export function isUnsupportedReasoningParam400(errText: string): boolean {
  if (!errText) return false
  return UNSUPPORTED_PARAM_NAMING_REASONING_RE.test(errText) || REASONING_NOT_SUPPORTED_RE.test(errText)
}

export function isReasoningUnsupported(settings: CapabilitySettings): boolean {
  return appliesTo(settings) && reasoningUnsupportedPairs.has(capabilityKey(settings))
}

export function noteReasoningUnsupported(settings: CapabilitySettings): void {
  if (!appliesTo(settings)) return
  const key = capabilityKey(settings)
  reasoningUnsupportedPairs.delete(key)
  while (reasoningUnsupportedPairs.size >= MAX_REASONING_CAPABILITY_ENTRIES) {
    const oldest = reasoningUnsupportedPairs.values().next()
    if (oldest.done) break
    reasoningUnsupportedPairs.delete(oldest.value)
  }
  reasoningUnsupportedPairs.add(key)
}

/** Return a JSON body with the reasoning knobs removed, or `null` when the body carries none. */
export function stripReasoningParams(rawBody: string): string | null {
  let payload: unknown
  try { payload = JSON.parse(rawBody) } catch { return null }
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return null
  const rec = payload as Record<string, unknown>
  let changed = false
  for (const key of ['reasoning', 'reasoning_effort'] as const) {
    if (Object.prototype.hasOwnProperty.call(rec, key)) { delete rec[key]; changed = true }
  }
  if (Array.isArray(rec.include)) {
    const kept = rec.include.filter(entry => !(typeof entry === 'string' && entry.startsWith('reasoning.')))
    if (kept.length !== rec.include.length) {
      changed = true
      if (kept.length) rec.include = kept
      else delete rec.include
    }
  }
  return changed ? JSON.stringify(rec) : null
}

/** Pre-egress: strip the reasoning knobs for a pair already known not to support them. */
export function withReasoningCapability(settings: CapabilitySettings, rawBody: string): string {
  if (!isReasoningUnsupported(settings)) return rawBody
  return stripReasoningParams(rawBody) ?? rawBody
}

/**
 * On an HTTP 400 that rejects the reasoning parameter: cache the pair as unsupported and return the
 * stripped body for exactly one immediate retry. Returns `null` (no retry) for any other failure, for
 * `messages` protocol, or when the body has no reasoning knobs left to strip.
 */
export function reasoningUnsupportedRetryBody(
  settings: CapabilitySettings,
  rawBody: string,
  status: number,
  errText: string,
): string | null {
  if (status !== 400 || !appliesTo(settings) || !isUnsupportedReasoningParam400(errText)) return null
  const stripped = stripReasoningParams(rawBody)
  if (stripped === null) return null
  noteReasoningUnsupported(settings)
  return stripped
}
