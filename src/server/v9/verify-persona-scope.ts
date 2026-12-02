/**
 * verify_chain persona origin scoping (v9). The broker denies any request sent as a persona outside that persona's
 * `originAllowlist`; a compiled `kovo_verify` proof script carrying even one such binding exits 1 with zero claims
 * after paying for a Docker verify container. This module keeps compiled verify scripts inside the broker's persona
 * admission rules (same `personaAllowsOrigin` semantics) BEFORE the container boots: pre-compile input scoping, a
 * fail-fast `ORIGIN_NOT_IN_PERSONA_ALLOWLIST` hint, and a post-compile script guard. The broker stays the authority.
 */
import type { Grant } from '../boundary/transport/broker.ts'
import type { RecordedRequestExchange } from '../trace-proof-compiler.ts'
import { normalizeOriginAllowlist, personaAllowsOrigin } from './broker-policy.ts'
import type { CompiledReplayDraft } from './causal-autocompiler.ts'

/** Named (non-anonymous) persona handle. */
export const isNamedPersona = (p?: string): p is string => Boolean(p && p.trim() && !/^(?:anon|anonymous)$/i.test(p.trim()))

/** Persona handle -> broker `originAllowlist` (`undefined` = unrestricted). Same admission semantics as the broker. */
export type V9PersonaOriginScopes = ReadonlyMap<string, readonly string[] | undefined>
/** Pre-compile policy hint: a verify_chain principal the broker is guaranteed to deny on the step's origin. */
export const V9_ORIGIN_NOT_IN_PERSONA_ALLOWLIST = 'ORIGIN_NOT_IN_PERSONA_ALLOWLIST'
/** Request-shaped tokens in a generated verify script: keyed origin/url/method/persona fields and absolute-URL call targets. */
const SCRIPT_REQ_TOKEN_RE = /(?<![\w$."'`])(origin|url|method|as|persona):\s*(["`])((?:[^"`\\]|\\.)*)\2|\(\s*(["`])(https?:\/\/[^/"`\s?#]+)/g

/** `true` unless `persona` is a known grant persona whose broker `originAllowlist` excludes `origin` (anonymous/unknown always pass). */
export function v9PersonaAdmitsOrigin(scopes: V9PersonaOriginScopes | undefined, persona: string | undefined, origin: string): boolean {
  if (!scopes || !isNamedPersona(persona) || !scopes.has(persona.trim())) return true
  return personaAllowsOrigin(scopes.get(persona.trim()), origin)
}

/** Build the persona -> originAllowlist scope map from a run grant (the exact lists the broker enforces). */
export function v9PersonaOriginScopesFromGrant(grant: Pick<Grant, 'personas'>): V9PersonaOriginScopes {
  return new Map([...(grant.personas?.entries() ?? [])].map(([handle, p]) => [handle, p.originAllowlist] as const))
}

const urlOrigin = (raw: string): string | undefined => { try { return new URL(raw).origin } catch { return undefined } }

/**
 * Post-compile persona-scope guard for a generated `kovo_verify` script: every `as:`/`persona:` binding on a request
 * whose origin (explicit `origin:`/`url:`/absolute-URL target, else `runOrigin`) is outside that persona's broker
 * `originAllowlist` is stripped, so the request runs anonymously instead of being guaranteed a broker denial that
 * exits the whole proof script with zero claims. Requests are delimited per line by their single `method:` field.
 */
export function scopeV9ScriptPersonas(script: string, runOrigin: string, scopes: V9PersonaOriginScopes | undefined): { script: string; stripped: Array<{ persona: string; origin: string }> } {
  if (!scopes || scopes.size === 0) return { script, stripped: [] }
  const stripped: Array<{ persona: string; origin: string }> = []
  const lines = script.split('\n').map(line => {
    let pending: string | undefined, reqOrigin = runOrigin
    const drops: Array<[number, number]> = []
    for (const m of line.matchAll(SCRIPT_REQ_TOKEN_RE)) {
      const key = m[1], raw = m[3] ?? ''
      if (!key) { pending = urlOrigin(m[5] ?? '') ?? pending; continue }
      if (key === 'origin' || key === 'url') { pending = urlOrigin(raw.split('${')[0] ?? '') ?? pending; continue }
      if (key === 'method') { reqOrigin = pending ?? runOrigin; pending = undefined; continue }
      let persona = raw
      try { persona = JSON.parse(`"${raw}"`) as string } catch { /* keep raw literal */ }
      const origin = pending ?? reqOrigin
      if (v9PersonaAdmitsOrigin(scopes, persona, origin)) continue
      drops.push([m.index, m.index + m[0].length])
      if (!stripped.some(x => x.persona === persona && x.origin === origin)) stripped.push({ persona, origin })
    }
    let out = line
    for (const [start, end] of drops.reverse()) {
      const before = /,\s*$/.exec(out.slice(0, start)), after = /^\s*,\s*/.exec(out.slice(end))
      out = before ? out.slice(0, before.index) + out.slice(end) : after ? out.slice(0, start) + out.slice(end + after[0].length) : out.slice(0, start) + out.slice(end)
    }
    return out
  })
  return { script: lines.join('\n'), stripped }
}

/** Structured `ORIGIN_NOT_IN_PERSONA_ALLOWLIST` reason (handle, origin, and the persona's allowlist; no secrets). */
function originPolicyReason(persona: string, origin: string, scopes: V9PersonaOriginScopes | undefined): string {
  const allow = normalizeOriginAllowlist(scopes?.get(persona.trim())) ?? []
  return `${V9_ORIGIN_NOT_IN_PERSONA_ALLOWLIST}: principal "${persona}" is not admitted on ${origin} (originAllowlist: ${allow.join(', ') || 'none'}); verify this step with a persona allowlisted for ${origin} or anonymously`
}

/**
 * Pre-compile persona-origin scoping for one verify_chain trace (broker `originAllowlist` semantics):
 * - a hop principal outside its origin's allowlist fails fast with {@link V9_ORIGIN_NOT_IN_PERSONA_ALLOWLIST} (no Docker
 *   boot that is guaranteed to exit 1 with zero claims) unless the recorded exchange proves the step works anonymously;
 * - recorded exchanges never carry a persona their origin does not admit (stripped to anonymous);
 * - the compiler's attacker pool keeps only personas admitted on the terminal origin.
 */
export function scopeV9TraceInputs(p: {
  draft: CompiledReplayDraft; matched: { exchangeIds: string[]; terminalExchangeId?: string }
  compileExchanges: RecordedRequestExchange[]; allowedPersonas: string[]; scopes: V9PersonaOriginScopes | undefined
}): { compileExchanges: RecordedRequestExchange[]; allowedPersonas: string[] } | { reason: string } {
  const { draft, matched, scopes } = p
  if (!scopes || scopes.size === 0) return { compileExchanges: p.compileExchanges, allowedPersonas: p.allowedPersonas }
  const byId = new Map(p.compileExchanges.map(ex => [ex.exchangeId, ex] as const))
  const used = new Set([...matched.exchangeIds, ...(matched.terminalExchangeId ? [matched.terminalExchangeId] : [])])
  for (const hop of draft.hops) {
    if (!used.has(hop.exchangeId) || v9PersonaAdmitsOrigin(scopes, hop.personaId, hop.origin)) continue
    const rec = byId.get(hop.exchangeId)
    const worksAnonymously = rec !== undefined && !isNamedPersona(rec.persona) && rec.status >= 200 && rec.status < 400
    if (!worksAnonymously) return { reason: originPolicyReason(hop.personaId!, hop.origin, scopes) }
  }
  const compileExchanges = p.compileExchanges.map(ex => {
    if (v9PersonaAdmitsOrigin(scopes, ex.persona, ex.origin)) return ex
    const { persona: _dropped, ...anon } = ex
    return anon
  })
  return { compileExchanges, allowedPersonas: p.allowedPersonas.filter(h => v9PersonaAdmitsOrigin(scopes, h, draft.terminal.origin)) }
}
