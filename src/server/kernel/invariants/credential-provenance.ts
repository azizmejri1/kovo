/**
 * Invariant 3 — Revoked / Stale / Lower-Role Credential Provenance (V9-C1 formal confirmation microkernel).
 * Strictly pure: no I/O, no clocks/randomness/env, no async, no module-level mutable state, regex literals only.
 */
import type { CompositeProofReceipt, CompositeVerifyOptions, HostTranscriptEntry } from '../../composite-receipt.ts'
import { normalizeExchangeOrigin, originsAgree } from '../../v8-oracle-families.ts'
import { cleanExactPath, matchesNormalizedDotSegmentPath, type TerminalContractKind } from '../../v8-oracle-hydrate.ts'
import { isHttpAuthDenied } from '../fact-graph/predicates.ts'
import {
  controlDefect, evaluateStalePrivilegeUseGuard,
  type ControlCredentialDefect, type StalePrivilegeEntry, type StalePrivilegeGuardParams,
} from '../support/stale-privilege-guard.ts'
import { sha256Hex } from './crypto-forgery.ts'

const ANON_ACTOR_RE = /^(?:anon(?:ymous)?|unauth(?:enticated)?|guest)$/i
/** Fixed low-entropy anon header-presence-only guard differential sentinel (local to preserve kernel -> boundary DAG). */
export const KERNEL_SYNTHETIC_INVALID_BEARER_SENTINEL = 'kovo-invalid-probe'
const SYNTHETIC_INVALID_PROBE_BEARER_RE = /^[ \t]*Bearer[ \t]+kovo-invalid-probe[ \t]*$/i
const CREDENTIAL_HEADER_RE = /^(?:(?:proxy-)?authorization|cookie|(?:x-)?(?:api|auth|access|session|bearer|jwt|token|secret)[-_]?(?:key|token|id|secret)?)$/i
const UNAUTH_CRED_HEADER_RES: readonly RegExp[] = [
  /^(?:(?:proxy-)?authorization|cookie|private[-_]?token|ocp[-_]apim[-_]subscription[-_]key)/i,
  /(?:^|[-_])(?:key|token|secret|auth|session|sig|signature|cookie|credential|ticket|bearer|jwt)$/i,
  /(?:^|[-_])(?:apikey|sessionid|pwd|pass|pw|pin|passcode|passphrase|otp)$/i,
]
const CRED_QUERY_KEY_RES: readonly RegExp[] = [
  /^(?:(?:access|refresh|id|auth|oauth|session|bearer|share|invite|reset|verify|magic)?[-_]?tokens?)$/i,
  /^(?:(?:api|security|csrf|xsrf|private|client|signing)[-_]?tokens?)$/i,
  /^(?:(?:api|access|auth|secret|private|signing|client|subscription)?[-_]?keys?|apikey|jwt|auth|session(?:_?id)?|sid|code|invite_?code)$/i,
  /^(?:auth_?ticket|ticket|sig|signature|hmac|mac|secret|password|passwd|pwd|pass|pw|pin|passcode|passphrase|otp|credential)$/i,
  /^x[-_](?:amz|goog)[-_](?:signature|credential|security[-_]token)$/i,
]
const ALLOWED_ANON_BYPASS_HEADERS: ReadonlySet<string> = new Set([
  'x-forwarded-for', 'x-real-ip', 'x-client-ip', 'true-client-ip', 'cf-connecting-ip',
  'forwarded', 'x-original-url', 'x-rewrite-url',
])
const URL_REWRITE_BYPASS_HEADERS: ReadonlySet<string> = new Set(['x-original-url', 'x-rewrite-url'])
const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?)?$/i
const JWT_SHAPE_RE = /^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}$/
const HEX_TOKEN_RE = /^(?:[a-z]{1,8}[_-])?[0-9a-f]{10,}$/i
const UUID_TOKEN_RE = /^(?:[a-z]{1,8}[_-])?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const INLINE_CRED_ASSIGN_RES: readonly RegExp[] = [
  /(?:^|[\s(,;{&"'`])(?:password|passwd|pwd|pass|pw|pin|passcode|passphrase|otp|secret|bearer|jwt)\s*[:=]\s*["']?[^\s"',;)}&]+/i,
  /(?:^|[\s(,;{&"'`])(?:(?:api|access)[-_]?key|apikey|(?:auth|access)[-_]?token|session[-_]?id|credential|signature|hmac)\s*[:=]\s*["']?[^\s"',;)}&]+/i,
]
const SHA256_PREFIX_RE = /^[0-9a-f]{12,64}$/i
const AUTH_SCHEME_PREFIX_RE = /^(?:Bearer|Basic|Token|ApiKey|Key)\s+/i
const FORBIDDEN_MAP_KEY_RE = /^(?:__proto__|constructor|prototype)$/i
const THROTTLE_OR_WAF_RES: readonly RegExp[] = [
  /\b(?:rate[-_\s]?limit(?:ed|ing)?|too\s+many\s+requests|throttl(?:ed|ing)|quota\s+exceeded|slow\s+down|retry[-_\s]?after)\b/i,
  /\b(?:bot\s+(?:detected|blocked|challenge|protection)|captcha|cloudflare|just\s+a\s+moment|attention\s+required)\b/i,
  /\b(?:access\s+blocked\s+by\s+(?:waf|firewall)|web\s+application\s+firewall|waf\s+(?:block|challenge|denied))\b/i,
  /\b(?:ddos\s+protection|automated\s+(?:traffic|requests?)|suspicious\s+activity)\b/i,
]
const SENTINEL_DENIED_VAL_RES: readonly RegExp[] = [
  /^(?:denied|forbidden|unauthorized|unauthorised|unauthenticated|rejected|refused|failed|error|not_?found|blocked|disallowed|skipped)$/i,
  /^(?:not[_\s-]?(?:authed|authenticated|allowed|authorized)|invalid[_\s-]?(?:token|auth(?:entication)?|credentials?))$/i,
  /^(?:token[_\s-]?(?:expired|invalid)|access[_\s-]?denied|authentication[_\s-]?required|login[_\s-]?required)$/i,
]
const SENTINEL_INVALID_TOKEN_BODY_RES: readonly RegExp[] = [
  /\b(?:invalid[_\s-]?(?:token|auth(?:entication)?|credentials?)|not[_\s-]?(?:authed|authenticated)|unauthenticated)\b/i,
  /\b(?:token[_\s-]?(?:expired|invalid)|authentication[_\s-]?required|login[_\s-]?required|please\s+log\s*in)\b/i,
  /\b(?:jwt\s+(?:malformed|expired|invalid)|unauthorized|forbidden|access[_\s-]?denied)\b/i,
]
const SENTINEL_HTML_PASSWORD_INPUT_RE = /<input\b[^>]{0,1024}\btype\s*=\s*(?:"password"|'password'|password(?=[\s/>]|$))/i
const SENTINEL_HTML_META_TAG_RE = /<meta\b[^>]{0,2048}/gi
const SENTINEL_HTML_REFRESH_RE = /\bhttp-equiv\s*=\s*["']?refresh["']?/i
const SENTINEL_HTML_META_LOGIN_RE = /\bcontent\s*=\s*["'][^"']{0,512}\/(?:log[-_]?in|sign[-_]?in|auth|sso|oauth)(?:[/?#"'&\s;]|$)/i
const SENTINEL_HTML_FORM_TAG_RE = /<form\b[^>]{0,1024}/gi
const SENTINEL_HTML_FORM_ACTION_RE = /\baction\s*=\s*["']?[^"'>\s]{0,512}\/(?:log[-_]?in|sign[-_]?in|auth|sso|oauth)(?:[/?#"'\s>]|$)/i
const SENTINEL_HTML_SSO_RES: readonly RegExp[] = [
  /<(?:button|a|h1|h2|title)\b[^>]{0,256}>\s*(?:sign\s*in|log\s*in)(?:\s+with\s+\w+)?\b/i,
  /<(?:button|a|h1|h2|title)\b[^>]{0,256}>\s*(?:continue\s+with\s+(?:sso|okta|google|github|microsoft|saml|oidc)|single\s+sign[- ]on)\b/i,
]
const UNAUTH_SKIP_HDR_NAMES: ReadonlySet<string> = new Set(
  'host accept accept-encoding accept-language content-type content-length connection user-agent origin referer cache-control pragma'.split(' '),
)
const HOP_BY_HOP_HDR_NAMES: ReadonlySet<string> = new Set(['content-length', 'connection', 'accept-encoding'])
const DENIAL_FALSE_KEYS = ['ok', 'success', 'authenticated', 'allowed', 'authorized', 'permitted', 'granted'] as const
const DENIAL_TRUE_KEYS = ['denied', 'forbidden', 'unauthorized', 'unauthenticated', 'rejected', 'failed'] as const
const MAX_REQ_WALK_DEPTH = 16
const MAX_REQ_WALK_TOKENS = 2048
const MAX_REQ_BODY_CHARS = 65_536
const MAX_ANON_CONTROL_AGE_MS = 300_000
const READ_ONLY_HTTP_METHOD_RE = /^(?:GET|HEAD|OPTIONS)$/i

const matchesAny = (res: readonly RegExp[], s: string): boolean => res.some(re => re.test(s))
const normAct = (a: string | null | undefined): string | null => (!a || ANON_ACTOR_RE.test(a.trim())) ? null : a.trim().toLowerCase()
const actorOf = (e: HostTranscriptEntry): string | null => (e.actorPersona !== undefined ? e.actorPersona : (e.step.actor.handle ?? null))
const splitCamelKey = (k: string): string => k.replace(/([a-z0-9])([A-Z])/g, '$1_$2').trim().toLowerCase()
const sha256Prefix12 = (raw: string): string => sha256Hex(raw.length > 4096 ? raw.slice(0, 4096) : raw).slice(0, 12)
const normOriginLocal = (o: string | null | undefined): string => normalizeExchangeOrigin({ origin: o }) ?? ''
const isCredQueryKey = (k: string): boolean => Boolean(k && matchesAny(CRED_QUERY_KEY_RES, splitCamelKey(k)))
const isFinNum = (n: unknown): n is number => typeof n === 'number' && Number.isFinite(n)
const strOf = (v: unknown): string => (typeof v === 'string' ? v : String(v ?? ''))
const entryPath = (e: HostTranscriptEntry): string => e.step.pathAndQuery ?? e.step.route ?? ''

function splitPathQuery(raw: string | undefined): { path: string; query: string } {
  const noHash = (raw ?? '').split('#', 1)[0] ?? ''
  const qIdx = noHash.indexOf('?')
  return qIdx >= 0 ? { path: noHash.slice(0, qIdx), query: noHash.slice(qIdx + 1) } : { path: noHash, query: '' }
}

function safeDecode(raw: string, plusAsSpace = false): string {
  try { return decodeURIComponent(plusAsSpace ? raw.replace(/\+/g, ' ') : raw) } catch { return raw }
}

function forEachKv(raw: string, sep: RegExp, fn: (k: string, v: string, hasEq: boolean) => boolean | void): boolean {
  for (const part of raw.split(sep)) { if (!part) continue
    const eq = part.indexOf('=')
    if (fn(eq >= 0 ? part.slice(0, eq) : part, eq >= 0 ? part.slice(eq + 1) : '', eq >= 0) === true) return true
  }
  return false
}

/** True when a string has high-entropy credential/token shape (JWT, hex/UUID capability, or mixed-class secret). */
function isHighEntropyCredentialValue(raw: string, minMixedLen = 16): boolean {
  const cleaned = raw.trim().replace(AUTH_SCHEME_PREFIX_RE, '').trim()
  const floorLen = Math.min(10, minMixedLen)
  if (cleaned.length < floorLen || cleaned.length > 4096 || ISO_DATE_RE.test(cleaned)) return false
  for (const part of cleaned.split(/[\s;]+/)) { const t = part.includes('=') ? part.slice(part.indexOf('=') + 1).trim() : part.trim()
    if (t.length < floorLen || ISO_DATE_RE.test(t)) continue
    if (JWT_SHAPE_RE.test(t) || UUID_TOKEN_RE.test(t)) return true
    const counts = new Map<string, number>()
    for (const ch of t) counts.set(ch, (counts.get(ch) ?? 0) + 1)
    let h = 0
    for (const c of counts.values()) { const p = c / t.length; h -= p * Math.log2(p) }
    if (HEX_TOKEN_RE.test(t) && (t.length >= 16 ? h >= 2.5 : h >= 2.7)) return true
    const classes = Number(/[a-z]/.test(t)) + Number(/[A-Z]/.test(t)) + Number(/\d/.test(t))
    if (t.length >= 16 && classes >= 2 && counts.size >= 7 && h >= 2.8) return true
    if (t.length >= minMixedLen && t.length < 16 && /^[A-Za-z0-9_]+$/.test(t) && counts.size >= 7 && h >= 2.8
      && (classes >= 3 || (classes >= 2 && (t.match(/\d/g)?.length ?? 0) >= 2 && (t.match(/[A-Za-z]/g)?.length ?? 0) >= 2))) return true
    if (t.length >= 24 && /^[A-Za-z0-9+/=_-]+$/.test(t) && counts.size >= 10 && h >= 3.5) return true
  }
  return false
}

function hasQueryCredential(e: HostTranscriptEntry): boolean {
  const { query } = splitPathQuery(entryPath(e))
  return Boolean(query) && forEachKv(query, /[&?]/, rawK => isCredQueryKey(safeDecode(rawK.trim()).trim()))
}

function hasUrlHighEntropyCredential(e: HostTranscriptEntry): boolean {
  const { path, query } = splitPathQuery(entryPath(e))
  for (const seg of path.split('/')) { if (seg && (isHighEntropyCredentialValue(seg, 10) || isHighEntropyCredentialValue(safeDecode(seg), 10))) return true
  }
  return Boolean(query) && forEachKv(query, /[&?]/, (_k, rawV, hasEq) =>
    Boolean(hasEq && rawV && (isHighEntropyCredentialValue(rawV, 12) || isHighEntropyCredentialValue(safeDecode(rawV, true), 12))),
  )
}

/** True ONLY when `headerName` is exact `Authorization` and `headerValue` is exact `Bearer kovo-invalid-probe`. */
export const isSyntheticProbeSentinelHeader = (headerName: string, headerValue: unknown): boolean =>
  headerName.trim().toLowerCase() === 'authorization'
  && typeof headerValue === 'string'
  && SYNTHETIC_INVALID_PROBE_BEARER_RE.test(headerValue)

function hasSyntheticSentinelAuthorizationOnly(e: HostTranscriptEntry): boolean {
  let saw = false
  for (const [k, v] of Object.entries(e.step.requestHeaders ?? {})) { const lk = k.trim().toLowerCase()
    if (!CREDENTIAL_HEADER_RE.test(lk) && !matchesAny(UNAUTH_CRED_HEADER_RES, lk)) continue
    if (!isSyntheticProbeSentinelHeader(k, v)) return false
    saw = true
  }
  return saw
}

function isSyntheticSentinelOnlyWireProvenance(e: HostTranscriptEntry): boolean {
  const w = e.wireCredentialProvenance
  if (!w) return true
  if (w.personaHandle || w.session || w.authMutated) return false
  if ([w.vaultHeaderNames, w.vaultCookieNames, w.jarCookieNames, w.cookieNames].some(a => (a?.length ?? 0) > 0)) return false
  if (!(w.sources ?? []).every(s => s === 'caller_self_minted')) return false
  if (![...(w.headerNames ?? []), ...(w.callerAuthHeaderNames ?? [])].every(h => h.trim().toLowerCase() === 'authorization')) return false
  if (!w.authenticated) return !w.source || w.source === 'none' || w.source === 'caller_self_minted'
  return w.source === 'caller_self_minted' && (w.sources?.length ?? 0) > 0
}

const hasNoActorIdentity = (e: HostTranscriptEntry): boolean =>
  !normAct(actorOf(e)) && !normAct(e.step.actor.handle) && !e.step.actor.role && !e.step.actor.tenant
  && !e.actorRoleLabel && !e.actorTenant && !e.actorPrivilege && !e.sessionId && !e.consumedCapabilityId
  && !(e.consumedCapabilities?.length) && !(e.cryptoAttestations?.length) && !hasQueryCredential(e)

/** Public/unauthenticated request: no actor, role/tenant/auth, wire credential, capability, attestation, or cred header/query. */
export const isCredentiallessEntry = (e: HostTranscriptEntry): boolean =>
  hasNoActorIdentity(e)
  && (!e.step.actor.auth || e.step.actor.auth === 'unknown')
  && !e.wireCredentialProvenance?.personaHandle && !e.wireCredentialProvenance?.authenticated && !e.wireCredentialProvenance?.session
  && !Object.keys(e.step.requestHeaders ?? {}).some(h => CREDENTIAL_HEADER_RE.test(h.trim()))

/** Unauthenticated (`anon`) probe whose SOLE auth header is exact `Authorization: Bearer kovo-invalid-probe`. */
export const isSyntheticSentinelCredentiallessEntry = (e: HostTranscriptEntry): boolean =>
  hasSyntheticSentinelAuthorizationOnly(e) && hasNoActorIdentity(e)
  && (!e.step.actor.auth || e.step.actor.auth === 'unknown' || e.step.actor.auth === 'bearer')
  && isSyntheticSentinelOnlyWireProvenance(e)

/** Anon-equivalent: synthetic sentinel, or credentialless with only empty/anon/public actor labels. */
export const isAnonEquivalentEntry = (e: HostTranscriptEntry): boolean => isSyntheticSentinelCredentiallessEntry(e)
  || ([e.step.actor.role, e.step.actor.tenant, e.actorRoleLabel, e.actorTenant, e.actorPrivilege].every(v => /^(?:anon(?:ymous)?|public)?$/i.test(strOf(v)))
    && isCredentiallessEntry({ ...e, actorRoleLabel: null, actorTenant: null, actorPrivilege: null, step: { ...e.step, actor: { ...e.step.actor,
      role: null, tenant: null } } }))
/** HTML document: text/html or XHTML Content-Type, or an HTML document body (any media type). */
export const isHtmlDocumentEntry = (e?: HostTranscriptEntry): boolean => /^\s*<(?:!doctype\s+html|html|head|body)\b/i.test(strOf(e?.step.body))
  || Object.entries(e?.step.responseHeaders ?? {}).some(h => /^\s*content-type\s*:\s*(?:text\/html|application\/xhtml\+xml)\b/i.test(h.join(':')))

/** Capabilities minted by the given (upstream, executed) exchanges: emitted plus host-attested derived capabilities. */
export function collectMintedCapabilities(entries: readonly HostTranscriptEntry[]): Set<string> {
  return new Set(entries.flatMap(e => [
    ...(e.emittedCapabilities ?? []),
    ...(e.cryptoAttestations ?? []).flatMap(a => (a.derivedCapabilityId ? [a.derivedCapabilityId] : [])),
  ]))
}

/** DAG-minted credential provenance: terminal authenticates with a capability minted inside the verified upstream DAG. */
export function isDagMintedCredential(
  termEx: HostTranscriptEntry | undefined,
  termRawActor: string | null,
  upstreamMintedCaps: ReadonlySet<string>,
  isPersonaLoginCap: (cap: string) => boolean,
): boolean {
  return Boolean(termEx && termRawActor?.startsWith('cap:') && !isPersonaLoginCap(termRawActor) && (upstreamMintedCaps.has(termRawActor)
      || (termEx.cryptoAttestations ?? []).some(x => x.derivedCapabilityId === termRawActor && upstreamMintedCaps.has(x.derivedFromCapabilityId))))
}

export type ControlCredentialLegitimacy = 'absent' | 'legitimate' | ControlCredentialDefect

/** Legitimacy of a denied control's credential relative to the terminal it is paired with. */
export function classifyControlCredentialLegitimacy<T extends StalePrivilegeEntry>(
  control: T | undefined,
  terminal: T | undefined,
  sameCred: (a: T, b: T) => boolean,
): ControlCredentialLegitimacy {
  return !control || !terminal ? 'absent' : (controlDefect(control, terminal, sameCred) ?? 'legitimate')
}

export interface CredentialProvenanceVerdict {
  readonly invariant: 'credential_provenance'
  readonly holds: boolean
  readonly reason: string | null
  readonly controlLegitimacy: ControlCredentialLegitimacy
}

/** Invariant 3: revoked / stale / lower-role credential provenance verdict for a composite terminal exchange. */
export function evaluateCredentialProvenanceInvariant<T extends StalePrivilegeEntry>(
  p: StalePrivilegeGuardParams<T>,
): CredentialProvenanceVerdict {
  const reason = evaluateStalePrivilegeUseGuard(p)
  return { invariant: 'credential_provenance', holds: reason === null, reason,
    controlLegitimacy: classifyControlCredentialLegitimacy(p.terminalCtrl, p.termEx, p.sameCred),
  }
}

function grantSecretPrefixSet(options: Pick<CompositeVerifyOptions, 'grantSecretPrefixes'>): Set<string> {
  const out = new Set<string>()
  for (const raw of options.grantSecretPrefixes ?? []) { const p = raw.trim().toLowerCase()
    if (SHA256_PREFIX_RE.test(p)) out.add(p.slice(0, 12))
  }
  return out
}

function hasRequestJsonCredential(node: unknown, depth = 0, state: { count: number } = { count: 0 }): boolean {
  if (node == null) return false
  if (depth > MAX_REQ_WALK_DEPTH || state.count >= MAX_REQ_WALK_TOKENS) return true
  if (typeof node === 'string') { state.count += 1; return isHighEntropyCredentialValue(node) || matchesAny(INLINE_CRED_ASSIGN_RES, node) }
  if (typeof node !== 'object') return false
  if (Array.isArray(node)) { return node.length > MAX_REQ_WALK_TOKENS || node.some(x => hasRequestJsonCredential(x, depth + 1, state))
  }
  const entries = Object.entries(node as Record<string, unknown>)
  if (entries.length > MAX_REQ_WALK_TOKENS) return true
  for (const [k, v] of entries) { state.count += 1
    if (state.count > MAX_REQ_WALK_TOKENS || isCredQueryKey(k) || hasRequestJsonCredential(v, depth + 1, state)) return true
  }
  return false
}

function hasRequestBodyCredential(rawBody: string | undefined): boolean {
  if (typeof rawBody !== 'string' || rawBody.trim().length === 0) return false
  if (rawBody.length > MAX_REQ_BODY_CHARS) return true
  const trimmed = rawBody.trim()
  if (/^[\[{]/.test(trimmed)) {
    try { if (hasRequestJsonCredential(JSON.parse(trimmed))) return true } catch { /* inspect raw tokens below */ }
  }
  if (matchesAny(INLINE_CRED_ASSIGN_RES, trimmed)) return true
  return forEachKv(trimmed, /[&\r\n]+/, (rk, rv, hasEq) => { const seg = rk.trim()
    if (!hasEq) return Boolean(seg && isHighEntropyCredentialValue(seg, 12))
    const k = safeDecode(seg, true).trim(), v = safeDecode(rv.trim(), true).trim()
    return isCredQueryKey(k) || Boolean(v && isHighEntropyCredentialValue(v, 12))
  })
}

function canonicalizeRequestJson(node: unknown, depth = 0, st: { count: number } = { count: 0 }): string | null {
  if (node === undefined) return ''
  if (node === null || typeof node !== 'object') return JSON.stringify(node)
  if (depth > MAX_REQ_WALK_DEPTH || st.count >= MAX_REQ_WALK_TOKENS) return null
  if (Array.isArray(node)) { if (node.length > MAX_REQ_WALK_TOKENS) return null
    const items: string[] = []
    for (const x of node) { st.count += 1; const c = canonicalizeRequestJson(x, depth + 1, st); if (c === null) return null; items.push(c) }
    return `[${items.join(',')}]`
  }
  const rec = node as Record<string, unknown>, keys = Object.keys(rec).sort()
  if (keys.length > MAX_REQ_WALK_TOKENS) return null
  const pairs: string[] = []
  for (const k of keys) { st.count += 1; if (rec[k] === undefined) continue
    const c = canonicalizeRequestJson(rec[k], depth + 1, st); if (c === null) return null
    pairs.push(`${JSON.stringify(k)}:${c}`)
  }
  return `{${pairs.join(',')}}`
}

function collectUnauthRequestPrefixHashes(entry: HostTranscriptEntry): { overflow: true } | { overflow: false; prefixHashes: Set<string> } {
  const tokens = new Set<string>(), prefixHashes = new Set<string>()
  let overflow = false
  const addRaw = (v: unknown): void => { if (overflow || (typeof v !== 'string' && typeof v !== 'number')) return
    const raw = String(v).trim(); if (raw.length < 2) return
    if (tokens.size >= MAX_REQ_WALK_TOKENS) { overflow = true; return }
    tokens.add(raw.toLowerCase()); prefixHashes.add(sha256Prefix12(raw))
    const stripped = raw.replace(AUTH_SCHEME_PREFIX_RE, '').trim()
    if (stripped.length >= 2 && stripped !== raw) { tokens.add(stripped.toLowerCase()); prefixHashes.add(sha256Prefix12(stripped)) }
  }
  const addPair = (s: string, plus = false): void => { if (!s) return; addRaw(s); const d = safeDecode(s, plus); if (d !== s) addRaw(d) }
  const { path, query } = splitPathQuery(entryPath(entry))
  for (const seg of path.split('/')) addPair(seg)
  if (query) forEachKv(query, /[&?]/, (rk, rv) => { addPair(rk, true); addPair(rv, true) })
  const walk = (node: unknown, depth: number): void => { if (overflow || node == null) return
    if (depth > MAX_REQ_WALK_DEPTH) { overflow = true; return }
    if (typeof node === 'string' || typeof node === 'number') { addRaw(node); return }
    if (typeof node !== 'object') return
    const list = Array.isArray(node) ? node : Object.values(node as Record<string, unknown>)
    if (list.length > MAX_REQ_WALK_TOKENS) { overflow = true; return }
    for (const x of list) { walk(x, depth + 1); if (overflow) return }
  }
  if (entry.step.requestJson !== undefined) { walk(entry.step.requestJson, 0)
    try { JSON.stringify(entry.step.requestJson) } catch { return { overflow: true } }
  }
  if (typeof entry.step.requestBody === 'string' && entry.step.requestBody.trim().length > 0) {
    if (entry.step.requestBody.length > MAX_REQ_BODY_CHARS) return { overflow: true }
    const rb = entry.step.requestBody.trim()
    addRaw(rb)
    if (/^[\[{]/.test(rb)) { try { walk(JSON.parse(rb), 0) } catch { /* ignore */ } }
    forEachKv(rb, /[&\r\n]+/, (rk, rv, hasEq) => { if (hasEq) { addPair(rk.trim(), true); addPair(rv.trim(), true) } else addRaw(rk.trim()) })
  }
  for (const [k, v] of Object.entries(entry.step.requestHeaders ?? {})) { if (!UNAUTH_SKIP_HDR_NAMES.has(k.trim().toLowerCase())) addRaw(v)
  }
  return overflow ? { overflow: true } : { overflow: false, prefixHashes }
}

function matchesGrantSecretPrefixForSentinel(rawValue: string, grantPrefixes: ReadonlySet<string>): boolean {
  if (grantPrefixes.size === 0) return false
  const trimmed = rawValue.trim()
  return grantPrefixes.has(sha256Prefix12(trimmed)) || grantPrefixes.has(sha256Prefix12(trimmed.toLowerCase()))
    || grantPrefixes.has(sha256Prefix12(KERNEL_SYNTHETIC_INVALID_BEARER_SENTINEL))
    || grantPrefixes.has(sha256Prefix12(`Bearer ${KERNEL_SYNTHETIC_INVALID_BEARER_SENTINEL}`))
}

function hasSmuggledRequestCredential(
  e: HostTranscriptEntry,
  options?: Pick<CompositeVerifyOptions, 'grantSecretPrefixes'>,
  opts?: { allowSyntheticSentinel?: boolean },
): boolean {
  if (hasUrlHighEntropyCredential(e)) return true
  const grantPrefixes = options ? grantSecretPrefixSet(options) : new Set<string>()
  for (const [k, v] of Object.entries(e.step.requestHeaders ?? {})) { const lk = k.trim().toLowerCase()
    if (UNAUTH_SKIP_HDR_NAMES.has(lk)) continue
    if (opts?.allowSyntheticSentinel && isSyntheticProbeSentinelHeader(k, v)) { if (matchesGrantSecretPrefixForSentinel(v, grantPrefixes)) return true
      continue
    }
    if (matchesAny(UNAUTH_CRED_HEADER_RES, lk) || isHighEntropyCredentialValue(strOf(v))) return true
  }
  if (e.step.requestJson !== undefined && hasRequestJsonCredential(e.step.requestJson)) return true
  if (hasRequestBodyCredential(e.step.requestBody)) return true
  if (grantPrefixes.size > 0) { const refl = collectUnauthRequestPrefixHashes(e)
    if (refl.overflow) return true
    for (const h of refl.prefixHashes) if (grantPrefixes.has(h)) return true
  }
  return false
}

function wwwSiblingOfOrigin(normed: string): string | null {
  let parsed: URL
  try { parsed = new URL(normed) } catch { return null }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return null
  const host = parsed.hostname.toLowerCase().replace(/\.$/, '')
  if (!host || host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') || host.endsWith('.internal')) return null
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host) || host.includes(':')) return null
  const labels = host.split('.').filter(Boolean)
  if (labels.length < 2) return null
  const siblingHost = labels[0] === 'www' ? (labels.length >= 3 ? labels.slice(1).join('.') : null) : `www.${host}`
  if (!siblingHost) return null
  const defaultPort = parsed.protocol === 'https:' ? '443' : '80'
  const port = parsed.port && parsed.port !== defaultPort ? `:${parsed.port}` : ''
  return `${parsed.protocol}//${siblingHost}${port}`
}

/** True when ANY configured grant persona can reach `origin` (including exact `apex <-> www.` siblings; fail-closed). */
export function originHasAllowlistedAttacker(
  origin: string | null | undefined,
  options: Pick<
    CompositeVerifyOptions, 'attackerPersonas' | 'forbiddenShortcutPersonas' | 'dualTenantAbacPersonas' | 'personaRoleLabels' | 'personaOriginAllowlists'
  >,
): boolean {
  const personas = [...new Set([...(options.attackerPersonas ?? []), ...(options.forbiddenShortcutPersonas ?? []),
    ...(options.dualTenantAbacPersonas ?? []), ...Object.keys(options.personaRoleLabels ?? {}),
  ])]
  if (personas.length === 0) return false
  const target = normOriginLocal(origin)
  if (!target || !options.personaOriginAllowlists) return true
  const byLower = new Map<string, readonly string[]>()
  for (const [k, v] of Object.entries(options.personaOriginAllowlists)) {
    const lk = k.trim().toLowerCase()
    if (lk && !FORBIDDEN_MAP_KEY_RE.test(lk) && Array.isArray(v)) byLower.set(lk, v)
  }
  return personas.some(p => {
    const lp = p.trim().toLowerCase()
    if (!lp) return false
    const allow = byLower.get(lp)
    return allow === undefined || allow.some(entry => { const n = normOriginLocal(entry)
      return Boolean(n) && (n === target || wwwSiblingOfOrigin(n) === target)
    })
  })
}

function canonicalFullQuery(rawPath: string): string {
  const { query } = splitPathQuery(rawPath)
  if (!query) return ''
  const pairs: Array<[string, string]> = []
  forEachKv(query, /[&?]/, (rk, rv) => {
    const k = safeDecode(rk.trim(), true).trim(), v = safeDecode(rv.trim(), true).trim()
    if (k) pairs.push([k.toLowerCase(), v])
  })
  return pairs.sort((a, b) => a[0].localeCompare(b[0]) || a[1].localeCompare(b[1])).map(([k, v]) => `${k}=${v}`).join('&')
}

function normalizedComparableHeaders(e: HostTranscriptEntry): Map<string, string> {
  const out = new Map<string, string>()
  for (const [k, v] of Object.entries(e.step.requestHeaders ?? {})) {
    const lk = k.trim().toLowerCase()
    if (HOP_BY_HOP_HDR_NAMES.has(lk)) continue
    const sv = strOf(v).trim(), val = lk === 'host' ? sv.toLowerCase() : sv
    out.set(lk, out.has(lk) ? `${out.get(lk)}\0${val}` : val)
  }
  return out
}

function combinedResponseText(e: HostTranscriptEntry): string | null {
  const parts: string[] = []
  if (typeof e.step.body === 'string' && e.step.body.trim().length > 0) parts.push(e.step.body)
  if (e.step.json !== undefined) { try { parts.push(JSON.stringify(e.step.json)) } catch { return null } }
  return parts.join('\n')
}

function isErrorOrDeniedSentinelObj(obj: Record<string, unknown>, depth = 0): boolean {
  if (DENIAL_FALSE_KEYS.some(k => obj[k] === false) || DENIAL_TRUE_KEYS.some(k => obj[k] === true)) return true
  if (obj.error === true || (typeof obj.error === 'string' && obj.error.trim().length > 0)
    || (obj.error !== null && typeof obj.error === 'object') || (Array.isArray(obj.errors) && obj.errors.length > 0)) return true
  for (const [k, v] of Object.entries(obj)) {
    const lk = k.toLowerCase()
    if (typeof v === 'number' && v >= 400 && v <= 599 && /^(?:status|status_?code|http_?status|code)$/.test(lk)) return true
    if (typeof v === 'string' && /^(?:status|state|result|outcome|reason|code)$/.test(lk) && matchesAny(SENTINEL_DENIED_VAL_RES, v.trim())) return true
    if (typeof v === 'string' && /^(?:message|detail|msg)$/.test(lk)
      && (matchesAny(SENTINEL_DENIED_VAL_RES, v.trim()) || matchesAny(SENTINEL_INVALID_TOKEN_BODY_RES, v))) return true
    if (depth === 0 && (lk === 'data' || lk === 'result') && v !== null && typeof v === 'object' && !Array.isArray(v)) {
      if (isErrorOrDeniedSentinelObj(v as Record<string, unknown>, 1)) return true
    }
  }
  return false
}

function hasHtmlLoginChallenge(body: string): boolean {
  if (SENTINEL_HTML_PASSWORD_INPUT_RE.test(body) || matchesAny(SENTINEL_HTML_SSO_RES, body)) return true
  for (const m of body.matchAll(SENTINEL_HTML_META_TAG_RE)) if (SENTINEL_HTML_REFRESH_RE.test(m[0]) && SENTINEL_HTML_META_LOGIN_RE.test(m[0])) return true
  for (const m of body.matchAll(SENTINEL_HTML_FORM_TAG_RE)) if (SENTINEL_HTML_FORM_ACTION_RE.test(m[0])) return true
  return false
}

function isSyntheticSentinelDenialResponse(e: HostTranscriptEntry): boolean {
  let parsed: unknown = e.step.json
  if (parsed === undefined && typeof e.step.body === 'string' && /^[\[{]/.test(e.step.body.trim())) {
    try { parsed = JSON.parse(e.step.body) } catch { /* inspect raw text below */ }
  }
  if (parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed) && isErrorOrDeniedSentinelObj(parsed as Record<string, unknown>)) return true
  const combined = combinedResponseText(e)
  if (combined === null || (combined && matchesAny(SENTINEL_INVALID_TOKEN_BODY_RES, combined))) return true
  let hasCT = false, isHtml = false
  for (const [k, v] of Object.entries(e.step.responseHeaders ?? {})) {
    if (k.trim().toLowerCase() !== 'content-type') continue
    hasCT = true; if (/\b(?:text\/html|application\/xhtml\+xml)\b/i.test(strOf(v))) { isHtml = true; break }
  }
  if (!hasCT && typeof e.step.body === 'string' && /^\s*(?:<!doctype\s+html|<html\b|<head\b|<body\b|<meta\b|<form\b)/i.test(e.step.body)) isHtml = true
  return isHtml && typeof e.step.body === 'string' && hasHtmlLoginChallenge(e.step.body)
}

function isThrottledOrWafControl(c: HostTranscriptEntry): boolean {
  for (const [k, v] of Object.entries(c.step.responseHeaders ?? {})) {
    const lk = k.trim().toLowerCase(), lv = strOf(v).trim().toLowerCase()
    if ((lk === 'retry-after' || lk === 'cf-mitigated' || lk === 'x-waf-action' || lk === 'x-amzn-waf-action') && lv.length > 0) return true
    if ((lk === 'x-ratelimit-remaining' || lk === 'ratelimit-remaining') && lv === '0') return true
  }
  const combined = combinedResponseText(c)
  return combined === null || (combined.length > 0 && matchesAny(THROTTLE_OR_WAF_RES, combined))
}

function isBoundAnonDeniedControl(
  c: HostTranscriptEntry | undefined,
  probe: HostTranscriptEntry,
  options: CompositeVerifyOptions,
  entriesById: ReadonlyMap<string, HostTranscriptEntry>,
): boolean {
  if (!c || c.exchangeId === probe.exchangeId || c.step.arm !== 'control' || c.cleanSession === false) return false
  const probeUsesSentinel = isSyntheticSentinelCredentiallessEntry(probe)
  if (!isHttpAuthDenied(c.step.status) || !isCredentiallessEntry(c) || (!isCredentiallessEntry(probe) && !probeUsesSentinel) || !originsAgree(c, probe)) {
    return false
  }
  if (!isFinNum(c.timestampMs) || !isFinNum(probe.timestampMs) || c.timestampMs > probe.timestampMs
    || probe.timestampMs - c.timestampMs > MAX_ANON_CONTROL_AGE_MS) return false
  for (const e of entriesById.values()) {
    if (e.exchangeId === c.exchangeId || e.exchangeId === probe.exchangeId) continue
    if (READ_ONLY_HTTP_METHOD_RE.test(e.step.method.trim()) && isCredentiallessEntry(e) && !hasSmuggledRequestCredential(e, options)) continue
    if (!isFinNum(e.timestampMs) || (e.timestampMs >= c.timestampMs && e.timestampMs <= probe.timestampMs)) return false
  }
  if (isThrottledOrWafControl(c)) return false
  if (hasSmuggledRequestCredential(c, options) || hasSmuggledRequestCredential(probe, options, { allowSyntheticSentinel: probeUsesSentinel })) return false
  if (c.step.method.trim().toUpperCase() !== probe.step.method.trim().toUpperCase()) return false
  const cPath = entryPath(c), pPath = entryPath(probe), cQuery = canonicalFullQuery(cPath)
  if (cQuery !== canonicalFullQuery(pPath)) return false
  const cClean = cleanExactPath(cPath), pClean = cleanExactPath(pPath)
  const hasDotSegmentPathDiff = splitPathQuery(cPath).path !== splitPathQuery(pPath).path && matchesNormalizedDotSegmentPath(cPath, pPath)
  if (!cClean || !pClean || (cClean !== pClean && !hasDotSegmentPathDiff)) return false
  const cJson = canonicalizeRequestJson(c.step.requestJson), pJson = canonicalizeRequestJson(probe.step.requestJson)
  if (cJson === null || pJson === null || cJson !== pJson) return false
  if ((c.step.requestBody ?? '') !== (probe.step.requestBody ?? '')) return false
  const grantPrefixes = grantSecretPrefixSet(options)
  const ctrlHdrs = normalizedComparableHeaders(c), probeHdrs = normalizedComparableHeaders(probe)
  let hasAllowedBypassHeaderDiff = false
  for (const hk of new Set([...ctrlHdrs.keys(), ...probeHdrs.keys()])) {
    const cv = ctrlHdrs.get(hk), pv = probeHdrs.get(hk)
    if (cv === pv) continue
    if (probeUsesSentinel && cv === undefined && pv !== undefined
      && isSyntheticProbeSentinelHeader(hk, pv) && !matchesGrantSecretPrefixForSentinel(pv, grantPrefixes)) { hasAllowedBypassHeaderDiff = true; continue
    }
    if (pv === undefined || !ALLOWED_ANON_BYPASS_HEADERS.has(hk) || isHighEntropyCredentialValue(pv) || grantPrefixes.has(sha256Prefix12(pv))) return false
    if (URL_REWRITE_BYPASS_HEADERS.has(hk) && (cleanExactPath(pv) !== cClean || canonicalFullQuery(pv) !== cQuery)) return false
    hasAllowedBypassHeaderDiff = true
  }
  return hasAllowedBypassHeaderDiff || hasDotSegmentPathDiff
}

/** True when a 1-hop credential-less (`anon`) root hop may proceed without a downstream authenticated attacker-arm hop. */
export function canAllowCredentiallessRootWithoutAuthHop(p: {
  receipt: CompositeProofReceipt; execEntries: readonly HostTranscriptEntry[]; termHopExchangeIds: readonly string[]
  termEx: HostTranscriptEntry | undefined; termContract: TerminalContractKind | null; isCrossTenantCls: boolean
  entriesById: ReadonlyMap<string, HostTranscriptEntry>; options: CompositeVerifyOptions
}): boolean {
  const { receipt, execEntries, termEx, termContract, entriesById, options } = p
  if (receipt.hops.length !== 1 || execEntries.length === 0) return false
  const rootProbe = termEx ?? execEntries[0]!
  const ctrlPool = [...receipt.terminalImpact.preChainControlExchangeIds, ...p.termHopExchangeIds]
  if (execEntries.some(e => isSyntheticSentinelCredentiallessEntry(e))) {
    if (!execEntries.every(e => isCredentiallessEntry(e) || isSyntheticSentinelCredentiallessEntry(e))) return false
    if (p.isCrossTenantCls || (termContract !== 'access_control' && termContract !== 'auth_or_logic')) return false
    if (!execEntries.every(e => !hasSmuggledRequestCredential(e, options, { allowSyntheticSentinel: isSyntheticSentinelCredentiallessEntry(e) }))) return false
    if (!isSyntheticSentinelCredentiallessEntry(rootProbe) || isSyntheticSentinelDenialResponse(rootProbe)) return false
    return ctrlPool.some(id => isBoundAnonDeniedControl(entriesById.get(id), rootProbe, options, entriesById))
  }
  if (!execEntries.every(e => isCredentiallessEntry(e))) return false
  if (termContract === 'oob' || termContract === 'browser' || termContract === 'injection_or_redirect') return true
  if (receipt.terminalImpact.proofReceipt || typeof options.verifyTerminalImpact === 'function') return true
  if (p.isCrossTenantCls) return false
  if (termContract !== 'access_control' && termContract !== 'auth_or_logic') {
    return execEntries.every(e => !originHasAllowlistedAttacker(e.origin, options) && !hasSmuggledRequestCredential(e, options))
  }
  return ctrlPool.some(id => isBoundAnonDeniedControl(entriesById.get(id), rootProbe, options, entriesById))
}
