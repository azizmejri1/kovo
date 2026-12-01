/**
 * Pure sanitization helpers preventing worker-authored cross-peer persona bindings
 * (e.g. `{ as: "<other_tenant_persona>", arm: "control" }`) from carrying over verbatim
 * into continuation proof drafts or search/discovery continuation hypotheses.
 */

const PROOF_DRAFT_PERSONA_PROP_RE = /(\b(?:as|persona|personaHandle|actorPersona|controlPersona)\b|["'](?:as|persona|personaHandle|actorPersona|controlPersona)["'])\s*:\s*(["'`])([^"'`\r\n]{1,64})\2/g
const PROOF_DRAFT_CONTROL_PROP_RE = /(?:["']?(?:as|persona|personaHandle|actorPersona|controlPersona|arm|purpose)["']?\s*:\s*["'`](?:[^"'`\r\n]{1,64})["'`]\s*,?\s*)/g
const SAFE_PERSONA_PLACEHOLDER_RE = /^(?:anon|anonymous|unauthenticated|<persona>|<assigned_persona>)$/i
const SEARCH_DISCOVERY_CONTINUATION_RE = /(?:\/(?:search|query|facets?|autocomplete|suggest(?:ions)?|filters?|discover|index)(?:\/|[?#]|$)|\b(?:search|facet|discovery|autocomplete)\b)/i

/** True when a continuation hypothesis/title/target routes onto a search/discovery/facet surface. */
export function isSearchDiscoveryContinuation(...parts: Array<string | null | undefined>): boolean {
  return parts.some(p => typeof p === 'string' && SEARCH_DISCOVERY_CONTINUATION_RE.test(p))
}

/**
 * Neutralize worker-authored persona bindings (e.g. `{ as: "peer_user", arm: "control" }`) so
 * cross-peer persona handles never carry over verbatim into continuation proof drafts or prompts.
 * When `stripControlArm` is true (search/discovery continuations), persona + control-arm keys are
 * removed from inline option objects altogether.
 */
export function scrubProofDraftPersonaCarryover(raw: string, options: { stripControlArm?: boolean } = {}): string {
  if (!raw) return ''
  let out = raw.replace(PROOF_DRAFT_PERSONA_PROP_RE, (full, key: string, quote: string, val: string) =>
    SAFE_PERSONA_PLACEHOLDER_RE.test(val.trim()) ? full : `${key}: ${quote}<persona>${quote}`,
  )
  if (options.stripControlArm) {
    out = out
      .replace(PROOF_DRAFT_CONTROL_PROP_RE, '')
      .replace(/,\s*([}\]])/g, ' $1')
      .replace(/\{\s*,+/g, '{ ')
      .replace(/\{\s+\}/g, '{}')
      .replace(/\s{2,}/g, ' ')
      .trim()
  }
  return out
}
