/**
 * Invariant 3 — Revoked / Stale / Lower-Role Credential Provenance (V9-C1 formal confirmation microkernel).
 *
 * A stale-privilege / revoked-credential / privilege-tier claim confirms only when the credential that succeeded is the
 * one whose revocation or lower tier the denied control proves, and that control used a legitimate credential:
 *
 *   - Control legitimacy (`classifyControlCredentialLegitimacy`): mutated / synthetic, unauthenticated, or URL-
 *     signature-only controls never prove the unmodified credential was refused.
 *   - Credential issuance / lineage (`isDagMintedCredential`, `collectMintedCapabilities`): a terminal credential
 *     minted inside the verified upstream DAG is distinguished from a pre-seeded persona login credential or a
 *     silently regenerated session.
 *   - Unauthenticated provenance (`isCredentiallessEntry`, `originHasAllowlistedAttacker`,
 *     `canAllowCredentiallessRootWithoutAuthHop`): no host-attributed actor, wire credential, capability,
 *     attestation, credential header, or credential query parameter; fail-closed per-origin allowlist across every
 *     grant persona (including `apex <-> www.` siblings); strict symmetric-header-allowlist + canonical request-body
 *     equality + differential bypass + finite monotonic timestamp + non-throttled/non-WAF checks on bound anon
 *     401/403 controls; and grant-secret SHA-256 prefix + high-entropy + inline credential smuggling rejection across
 *     URL query/path, headers, `requestJson`, and `requestBody`.
 *   - `evaluateCredentialProvenanceInvariant`: pre- vs. post-revocation wire-credential continuity, control legitimacy,
 *     and own-scope privilege-tier provenance, delegated to the shared primitives of
 *     `kernel/support/stale-privilege-guard.ts` (single implementation; no duplicated provenance predicates).
 *
 * Strictly pure: no I/O, no clocks/randomness/env, no async, no module-level mutable state, regex literals only.
 */
import type { CompositeProofReceipt, CompositeVerifyOptions, HostTranscriptEntry } from '../../composite-receipt.ts'
import { normalizeExchangeOrigin, originsAgree } from '../../v8-oracle-families.ts'
import { cleanExactPath, matchesNormalizedDotSegmentPath, type TerminalContractKind } from '../../v8-oracle-hydrate.ts'
import { controlDefect, evaluateStalePrivilegeUseGuard, type ControlCredentialDefect, type StalePrivilegeEntry, type StalePrivilegeGuardParams } from '../support/stale-privilege-guard.ts'
import { sha256Hex } from './crypto-forgery.ts'

const ANON_ACTOR_RE = /^(?:anon(?:ymous)?|unauth(?:enticated)?|guest)$/i
/** Fixed low-entropy anon header-presence-only guard differential sentinel (mirrors `SYNTHETIC_INVALID_BEARER_SENTINEL` in `boundary/transport/request-admission.ts`; local to preserve the kernel -> boundary layer DAG). */
export const KERNEL_SYNTHETIC_INVALID_BEARER_SENTINEL = 'kovo-invalid-probe'
const SYNTHETIC_INVALID_PROBE_BEARER_RE = /^[ \t]*Bearer[ \t]+kovo-invalid-probe[ \t]*$/i
const CREDENTIAL_HEADER_RE = /^(?:(?:proxy-)?authorization|cookie|(?:x-)?(?:api|auth|access|session|bearer|jwt|token|secret)[-_]?(?:key|token|id|secret)?)$/i
const UNAUTH_CREDENTIAL_HEADER_RE = /^(?:(?:proxy-)?authorization|cookie|private[-_]?token|ocp[-_]apim[-_]subscription[-_]key)|(?:^|[-_])(?:key|token|secret|auth|session|sig|signature|cookie|credential|ticket|bearer|jwt|apikey|sessionid|pwd|pass|pw|pin|passcode|passphrase|otp)$/i
const CREDENTIAL_QUERY_KEY_RE = /^(?:(?:access|refresh|id|auth|oauth|session|bearer|share|invite|reset|verify|magic|api|security|csrf|xsrf|private|client|signing)?[-_]?tokens?|(?:api|access|auth|secret|private|signing|client|subscription)?[-_]?keys?|apikey|jwt|auth|session|session_?id|sessionid|sid|code|invite_?code|auth_?ticket|ticket|sig|signature|hmac|mac|secret|password|passwd|pwd|pass|pw|pin|passcode|passphrase|otp|credential|x[-_](?:amz|goog)[-_](?:signature|credential|security[-_]token))$/i
const ALLOWED_ANON_BYPASS_HEADERS: ReadonlySet<string> = new Set([
  'x-forwarded-for', 'x-real-ip', 'x-client-ip', 'true-client-ip', 'cf-connecting-ip',
  'forwarded', 'x-original-url', 'x-rewrite-url',
])
const URL_REWRITE_BYPASS_HEADERS: ReadonlySet<string> = new Set(['x-original-url', 'x-rewrite-url'])
const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?)?$/i
const JWT_SHAPE_RE = /^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}$/
const HEX_TOKEN_RE = /^(?:[a-z]{1,8}[_-])?[0-9a-f]{10,}$/i
const UUID_TOKEN_RE = /^(?:[a-z]{1,8}[_-])?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const INLINE_CRED_ASSIGN_RE = /(?:^|[\s(,;{&"'`])(?:password|passwd|pwd|pass|pw|pin|passcode|passphrase|otp|secret|api[-_]?key|apikey|access[-_]?key|auth[-_]?token|access[-_]?token|session[-_]?id|sessionid|bearer|jwt|credential|signature|hmac)\s*[:=]\s*["']?[^\s"',;)}&]+/i
const SHA256_PREFIX_RE = /^[0-9a-f]{12,64}$/i
const normAct = (a: string | null | undefined): string | null => (!a || ANON_ACTOR_RE.test(a.trim())) ? null : a.trim().toLowerCase()
const actorOf = (e: HostTranscriptEntry): string | null => (e.actorPersona !== undefined ? e.actorPersona : (e.step.actor.handle ?? null))
const splitCamelKey = (k: string): string => k.replace(/([a-z0-9])([A-Z])/g, '$1_$2').trim().toLowerCase()
const sha256Prefix12 = (raw: string): string => sha256Hex(raw.length > 4096 ? raw.slice(0, 4096) : raw).slice(0, 12)

/** True when a string has high-entropy credential/token shape (JWT, hex/UUID capability, or mixed-class secret). */
function isHighEntropyCredentialValue(raw: string, minMixedLen = 16): boolean {
  const cleaned = raw.trim().replace(/^(?:Bearer|Basic|Token|ApiKey|Key)\s+/i, '').trim()
  if (cleaned.length < Math.min(10, minMixedLen) || cleaned.length > 4096 || ISO_DATE_RE.test(cleaned)) return false
  for (const part of cleaned.split(/[\s;]+/)) {
    const t = part.includes('=') ? part.slice(part.indexOf('=') + 1).trim() : part.trim()
    if (t.length < Math.min(10, minMixedLen) || ISO_DATE_RE.test(t)) continue
    if (JWT_SHAPE_RE.test(t) || UUID_TOKEN_RE.test(t)) return true
    const counts = new Map<string, number>()
    for (const ch of t) counts.set(ch, (counts.get(ch) ?? 0) + 1)
    let h = 0
    for (const c of counts.values()) { const p = c / t.length; h -= p * Math.log2(p) }
    if (HEX_TOKEN_RE.test(t) && (t.length >= 16 ? h >= 2.5 : h >= 2.7)) return true
    const hasLower = /[a-z]/.test(t), hasUpper = /[A-Z]/.test(t), hasDigit = /\d/.test(t)
    const classes = Number(hasLower) + Number(hasUpper) + Number(hasDigit)
    if (t.length >= 16 && classes >= 2 && counts.size >= 7 && h >= 2.8) return true
    if (t.length >= minMixedLen && t.length < 16 && /^[A-Za-z0-9_]+$/.test(t) && counts.size >= 7 && h >= 2.8 && (classes >= 3 || (classes >= 2 && (t.match(/\d/g)?.length ?? 0) >= 2 && (t.match(/[A-Za-z]/g)?.length ?? 0) >= 2))) return true
    if (t.length >= 24 && /^[A-Za-z0-9+/=_-]+$/.test(t) && counts.size >= 10 && h >= 3.5) return true
  }
  return false
}

/** True when the request URL carries any credential/token/signature query parameter (splits on both `&` and `?`). */
function hasQueryCredential(e: HostTranscriptEntry): boolean {
  const noHash = (e.step.pathAndQuery ?? e.step.route ?? '').split('#', 1)[0] ?? ''
  const qIdx = noHash.indexOf('?')
  if (qIdx < 0) return false
  for (const part of noHash.slice(qIdx + 1).split(/[&?]/)) {
    if (!part) continue
    const eq = part.indexOf('=')
    let k = (eq >= 0 ? part.slice(0, eq) : part).trim()
    try { k = decodeURIComponent(k).trim() } catch { /* ignore */ }
    if (k && CREDENTIAL_QUERY_KEY_RE.test(splitCamelKey(k))) return true
  }
  return false
}

/** True when any URL query value or path segment carries a high-entropy credential/capability token (10-char mixed-alnum threshold on path segments). */
function hasUrlHighEntropyCredential(e: HostTranscriptEntry): boolean {
  const noHash = (e.step.pathAndQuery ?? e.step.route ?? '').split('#', 1)[0] ?? ''
  const qIdx = noHash.indexOf('?')
  const pathPart = qIdx >= 0 ? noHash.slice(0, qIdx) : noHash
  const queryPart = qIdx >= 0 ? noHash.slice(qIdx + 1) : ''
  for (const seg of pathPart.split('/')) {
    if (!seg) continue
    let d = seg
    try { d = decodeURIComponent(seg) } catch { /* ignore */ }
    if (isHighEntropyCredentialValue(seg, 10) || isHighEntropyCredentialValue(d, 10)) return true
  }
  if (queryPart) {
    for (const part of queryPart.split(/[&?]/)) {
      if (!part) continue
      const eq = part.indexOf('=')
      const rawV = eq >= 0 ? part.slice(eq + 1) : ''
      if (!rawV) continue
      let v = rawV
      try { v = decodeURIComponent(rawV.replace(/\+/g, ' ')) } catch { /* ignore */ }
      if (isHighEntropyCredentialValue(rawV, 12) || isHighEntropyCredentialValue(v, 12)) return true
    }
  }
  return false
}

/**
 * True ONLY when `headerName` is exact `Authorization` (case-insensitive) and `headerValue` is exact
 * `Bearer kovo-invalid-probe` (case-insensitive, ASCII spaces/tabs only — rejects CRLF, extra tokens,
 * suffixes, prefixes, other schemes, or any other header name).
 */
export function isSyntheticProbeSentinelHeader(headerName: string, headerValue: unknown): boolean {
  return headerName.trim().toLowerCase() === 'authorization'
    && typeof headerValue === 'string'
    && SYNTHETIC_INVALID_PROBE_BEARER_RE.test(headerValue)
}

function hasSyntheticSentinelAuthorizationOnly(e: HostTranscriptEntry): boolean {
  let sawSentinel = false
  for (const [k, v] of Object.entries(e.step.requestHeaders ?? {})) {
    const lk = k.trim().toLowerCase()
    if (!CREDENTIAL_HEADER_RE.test(lk) && !UNAUTH_CREDENTIAL_HEADER_RE.test(lk)) continue
    if (!isSyntheticProbeSentinelHeader(k, v)) return false
    sawSentinel = true
  }
  return sawSentinel
}

function isSyntheticSentinelOnlyWireProvenance(e: HostTranscriptEntry): boolean {
  const w = e.wireCredentialProvenance
  if (!w) return true
  if (w.personaHandle || w.session || w.authMutated) return false
  if ((w.vaultHeaderNames?.length ?? 0) > 0 || (w.vaultCookieNames?.length ?? 0) > 0 || (w.jarCookieNames?.length ?? 0) > 0 || (w.cookieNames?.length ?? 0) > 0) return false
  if (!(w.sources ?? []).every(s => s === 'caller_self_minted')) return false
  if (!(w.headerNames ?? []).every(h => h.trim().toLowerCase() === 'authorization')) return false
  if (!(w.callerAuthHeaderNames ?? []).every(h => h.trim().toLowerCase() === 'authorization')) return false
  if (!w.authenticated) return !w.source || w.source === 'none' || w.source === 'caller_self_minted'
  return w.source === 'caller_self_minted' && (w.sources?.length ?? 0) > 0
}

/** Public/unauthenticated request: no host-attributed actor, role/tenant/auth, wire credential, capability, attestation, credential header, or query credential. */
export const isCredentiallessEntry = (e: HostTranscriptEntry): boolean => !normAct(actorOf(e)) && !normAct(e.step.actor.handle) && !e.step.actor.role && !e.step.actor.tenant && (!e.step.actor.auth || e.step.actor.auth === 'unknown') && !e.actorRoleLabel && !e.actorTenant && !e.actorPrivilege && !e.sessionId && !e.consumedCapabilityId && !e.wireCredentialProvenance?.personaHandle && !e.wireCredentialProvenance?.authenticated && !e.wireCredentialProvenance?.session && !(e.consumedCapabilities?.length) && !(e.cryptoAttestations?.length) && !Object.keys(e.step.requestHeaders ?? {}).some(h => CREDENTIAL_HEADER_RE.test(h.trim())) && !hasQueryCredential(e)

/** Unauthenticated (`anon`) probe whose SOLE auth header is the exact fixed low-entropy synthetic sentinel `Authorization: Bearer kovo-invalid-probe` (zero persona/role/tenant/session/capability/cookie/query/non-sentinel wire credentials). */
export const isSyntheticSentinelCredentiallessEntry = (e: HostTranscriptEntry): boolean => hasSyntheticSentinelAuthorizationOnly(e) && !normAct(actorOf(e)) && !normAct(e.step.actor.handle) && !e.step.actor.role && !e.step.actor.tenant && (!e.step.actor.auth || e.step.actor.auth === 'unknown' || e.step.actor.auth === 'bearer') && !e.actorRoleLabel && !e.actorTenant && !e.actorPrivilege && !e.sessionId && !e.consumedCapabilityId && isSyntheticSentinelOnlyWireProvenance(e) && !(e.consumedCapabilities?.length) && !(e.cryptoAttestations?.length) && !hasQueryCredential(e)

/** Capabilities minted by the given (upstream, executed) exchanges: emitted capabilities plus host-attested derived capabilities. */
export function collectMintedCapabilities(entries: readonly HostTranscriptEntry[]): Set<string> {
  return new Set(entries.flatMap(e => [...(e.emittedCapabilities ?? []), ...(e.cryptoAttestations ?? []).flatMap(a => a.derivedCapabilityId ? [a.derivedCapabilityId] : [])]))
}

/**
 * DAG-minted credential provenance: the terminal authenticates with a capability minted inside the verified upstream DAG
 * (directly, or via a host attestation derived from an upstream-minted capability), never with a persona login
 * capability borrowing another persona's control.
 */
export function isDagMintedCredential(termEx: HostTranscriptEntry | undefined, termRawActor: string | null, upstreamMintedCaps: ReadonlySet<string>, isPersonaLoginCap: (cap: string) => boolean): boolean {
  return Boolean(termEx && termRawActor?.startsWith('cap:') && !isPersonaLoginCap(termRawActor) && (upstreamMintedCaps.has(termRawActor) || (termEx.cryptoAttestations ?? []).some(x => x.derivedCapabilityId === termRawActor && upstreamMintedCaps.has(x.derivedFromCapabilityId))))
}

export type ControlCredentialLegitimacy = 'absent' | 'legitimate' | ControlCredentialDefect
/** Legitimacy of a denied control's credential relative to the terminal it is paired with. */
export function classifyControlCredentialLegitimacy<T extends StalePrivilegeEntry>(control: T | undefined, terminal: T | undefined, sameCred: (a: T, b: T) => boolean): ControlCredentialLegitimacy {
  if (!control || !terminal) return 'absent'
  return controlDefect(control, terminal, sameCred) ?? 'legitimate'
}

export interface CredentialProvenanceVerdict {
  readonly invariant: 'credential_provenance'
  /** Control legitimacy, revocation credential continuity, and own-scope privilege-tier provenance all hold (or out of scope). */
  readonly holds: boolean
  readonly reason: string | null
  /** Legitimacy of the bound terminal control's credential (explanatory evidence). */
  readonly controlLegitimacy: ControlCredentialLegitimacy
}

/** Invariant 3: revoked / stale / lower-role credential provenance verdict for a composite terminal exchange. */
export function evaluateCredentialProvenanceInvariant<T extends StalePrivilegeEntry>(p: StalePrivilegeGuardParams<T>): CredentialProvenanceVerdict {
  const reason = evaluateStalePrivilegeUseGuard(p)
  return { invariant: 'credential_provenance', holds: reason === null, reason, controlLegitimacy: classifyControlCredentialLegitimacy(p.terminalCtrl, p.termEx, p.sameCred) }
}

// --- Per-Origin Grant Persona Reach & Bound Anon Control Verification ---------------------------------------------

const FORBIDDEN_MAP_KEY_RE = /^(?:__proto__|constructor|prototype)$/i
const THROTTLE_OR_WAF_CONTROL_RE = /\b(?:rate[-_\s]?limit(?:ed|ing)?|too\s+many\s+requests|throttl(?:ed|ing)|quota\s+exceeded|slow\s+down|retry[-_\s]?after|bot\s+(?:detected|blocked|challenge|protection)|captcha|cloudflare|just\s+a\s+moment|attention\s+required|access\s+blocked\s+by\s+(?:waf|firewall)|web\s+application\s+firewall|waf\s+(?:block|challenge|denied)|ddos\s+protection|automated\s+(?:traffic|requests?)|suspicious\s+activity)\b/i
const SENTINEL_DENIED_VAL_RE = /^(?:denied|forbidden|unauthorized|unauthorised|unauthenticated|rejected|refused|failed|error|not_?found|blocked|disallowed|skipped|not[_\s-]?(?:authed|authenticated|allowed|authorized)|invalid[_\s-]?(?:token|auth(?:entication)?|credentials?)|token[_\s]?(?:expired|invalid)|access[_\s-]?denied|authentication[_\s-]?required|login[_\s-]?required)$/i
const SENTINEL_INVALID_TOKEN_BODY_RE = /\b(?:invalid[_\s-]?(?:token|auth(?:entication)?|credentials?)|not[_\s-]?(?:authed|authenticated)|unauthenticated|token[_\s-]?(?:expired|invalid)|authentication[_\s-]?required|login[_\s-]?required|please\s+log\s*in|jwt\s+(?:malformed|expired|invalid)|unauthorized|forbidden|access[_\s-]?denied)\b/i
const SENTINEL_HTML_PASSWORD_INPUT_RE = /<input\b[^>]{0,1024}\btype\s*=\s*(?:"password"|'password'|password(?=[\s/>]|$))/i
const SENTINEL_HTML_META_REFRESH_LOGIN_RE = /<meta\b[^>]{0,1024}(?:\bhttp-equiv\s*=\s*["']?refresh["']?[^>]{0,1024}\bcontent\s*=\s*["'][^"']{0,512}\/(?:log[-_]?in|sign[-_]?in|auth|sso|oauth)(?:[/?#"'&\s;]|$)|\bcontent\s*=\s*["'][^"']{0,512}\/(?:log[-_]?in|sign[-_]?in|auth|sso|oauth)(?:[/?#"'&\s;]|$)[^>]{0,1024}\bhttp-equiv\s*=\s*["']?refresh["']?)/i
const SENTINEL_HTML_LOGIN_FORM_RE = /<form\b[^>]{0,1024}\baction\s*=\s*["']?[^"'>\s]{0,512}\/(?:log[-_]?in|sign[-_]?in|auth(?:\/(?:login|signin|sso))?|sso|oauth(?:\/authorize)?)(?:[/?#"'\s>]|$)/i
const SENTINEL_HTML_SSO_SIGNIN_RE = /<(?:button|a|h1|h2|title)\b[^>]{0,256}>\s*(?:sign\s*in(?:\s+with\s+\w+)?|log\s*in(?:\s+with\s+\w+)?|continue\s+with\s+(?:sso|okta|google|github|microsoft|saml|oidc)|single\s+sign[- ]on)\b/i
const UNAUTH_SKIP_HDR_NAMES: ReadonlySet<string> = new Set(['host', 'accept', 'accept-encoding', 'accept-language', 'content-type', 'content-length', 'connection', 'user-agent', 'origin', 'referer', 'cache-control', 'pragma'])
const HOP_BY_HOP_HDR_NAMES: ReadonlySet<string> = new Set(['content-length', 'connection', 'accept-encoding'])
const MAX_REQ_WALK_DEPTH = 16
const MAX_REQ_WALK_TOKENS = 2048
const MAX_REQ_BODY_CHARS = 65_536
const MAX_ANON_CONTROL_AGE_MS = 300_000
const READ_ONLY_HTTP_METHOD_RE = /^(?:GET|HEAD|OPTIONS)$/i
const normOriginLocal = (o: string | null | undefined): string => normalizeExchangeOrigin({ origin: o }) ?? ''

function grantSecretPrefixSet(options: Pick<CompositeVerifyOptions, 'grantSecretPrefixes'>): Set<string> {
  const out = new Set<string>()
  for (const raw of options.grantSecretPrefixes ?? []) {
    const p = raw.trim().toLowerCase()
    if (SHA256_PREFIX_RE.test(p)) out.add(p.slice(0, 12))
  }
  return out
}

/** True when a request JSON payload contains a credential key, a high-entropy credential string, or exceeds walk caps (fail closed). */
function hasRequestJsonCredential(node: unknown, depth = 0, state: { count: number } = { count: 0 }): boolean {
  if (node == null) return false
  if (depth > MAX_REQ_WALK_DEPTH || state.count >= MAX_REQ_WALK_TOKENS) return true
  if (typeof node === 'string') { state.count += 1; return isHighEntropyCredentialValue(node) || INLINE_CRED_ASSIGN_RE.test(node) }
  if (typeof node !== 'object') return false
  if (Array.isArray(node)) {
    if (node.length > MAX_REQ_WALK_TOKENS) return true
    for (const x of node) if (hasRequestJsonCredential(x, depth + 1, state)) return true
    return false
  }
  const entries = Object.entries(node as Record<string, unknown>)
  if (entries.length > MAX_REQ_WALK_TOKENS) return true
  for (const [k, v] of entries) {
    state.count += 1
    if (state.count > MAX_REQ_WALK_TOKENS) return true
    if (CREDENTIAL_QUERY_KEY_RE.test(splitCamelKey(k))) return true
    if (hasRequestJsonCredential(v, depth + 1, state)) return true
  }
  return false
}

/** True when a raw `requestBody` (form-urlencoded, JSON, or text) carries a credential key, high-entropy token, or exceeds cap (fail closed). */
function hasRequestBodyCredential(rawBody: string | undefined): boolean {
  if (typeof rawBody !== 'string' || rawBody.trim().length === 0) return false
  if (rawBody.length > MAX_REQ_BODY_CHARS) return true
  const trimmed = rawBody.trim()
  if (/^[\[{]/.test(trimmed)) {
    try { if (hasRequestJsonCredential(JSON.parse(trimmed))) return true } catch { /* inspect raw tokens below */ }
  }
  if (INLINE_CRED_ASSIGN_RE.test(trimmed)) return true
  for (const part of trimmed.split(/[&\r\n]+/)) {
    const seg = part.trim()
    if (!seg) continue
    const eq = seg.indexOf('=')
    if (eq >= 0) {
      let k = seg.slice(0, eq).trim(), v = seg.slice(eq + 1).trim()
      try { k = decodeURIComponent(k.replace(/\+/g, ' ')).trim() } catch { /* ignore */ }
      try { v = decodeURIComponent(v.replace(/\+/g, ' ')).trim() } catch { /* ignore */ }
      if (k && CREDENTIAL_QUERY_KEY_RE.test(splitCamelKey(k))) return true
      if (v && isHighEntropyCredentialValue(v, 12)) return true
    } else if (isHighEntropyCredentialValue(seg, 12)) {
      return true
    }
  }
  return false
}

/** Deterministic canonical serialization of `requestJson` (sorted object keys; returns null on depth/size overflow so equality fails closed). */
function canonicalizeRequestJson(node: unknown, depth = 0, state: { count: number } = { count: 0 }): string | null {
  if (node === undefined) return ''
  if (node === null || typeof node !== 'object') return JSON.stringify(node)
  if (depth > MAX_REQ_WALK_DEPTH || state.count >= MAX_REQ_WALK_TOKENS) return null
  if (Array.isArray(node)) {
    if (node.length > MAX_REQ_WALK_TOKENS) return null
    const items: string[] = []
    for (const x of node) {
      state.count += 1
      const c = canonicalizeRequestJson(x, depth + 1, state)
      if (c === null) return null
      items.push(c)
    }
    return `[${items.join(',')}]`
  }
  const keys = Object.keys(node as Record<string, unknown>).sort()
  if (keys.length > MAX_REQ_WALK_TOKENS) return null
  const pairs: string[] = []
  for (const k of keys) {
    state.count += 1
    const v = (node as Record<string, unknown>)[k]
    if (v === undefined) continue
    const c = canonicalizeRequestJson(v, depth + 1, state)
    if (c === null) return null
    pairs.push(`${JSON.stringify(k)}:${c}`)
  }
  return `{${pairs.join(',')}}`
}

/** Collect all request tokens (lowercased + original-case 12-char SHA-256 prefixes) and raw surface; fails closed on cap overflow. */
function collectUnauthRequestReflection(entry: HostTranscriptEntry): { overflow: true } | { overflow: false; tokens: Set<string>; prefixHashes: Set<string>; rawSurface: string } {
  const tokens = new Set<string>()
  const prefixHashes = new Set<string>()
  const surfaceParts: string[] = []
  let overflow = false
  const addRaw = (v: unknown): void => {
    if (overflow || (typeof v !== 'string' && typeof v !== 'number')) return
    const raw = String(v).trim()
    if (raw.length < 2) return
    if (tokens.size >= MAX_REQ_WALK_TOKENS) { overflow = true; return }
    tokens.add(raw.toLowerCase())
    prefixHashes.add(sha256Prefix12(raw))
    const stripped = raw.replace(/^(?:Bearer|Basic|Token|ApiKey|Key)\s+/i, '').trim()
    if (stripped.length >= 2 && stripped !== raw) {
      tokens.add(stripped.toLowerCase())
      prefixHashes.add(sha256Prefix12(stripped))
    }
  }
  const pq = (entry.step.pathAndQuery ?? entry.step.route ?? '').split('#', 1)[0] ?? ''
  if (pq) {
    surfaceParts.push(pq.toLowerCase())
    let dec = pq
    for (let i = 0; i < 3 && /%[0-9a-f]{2}/i.test(dec); i++) {
      try { dec = decodeURIComponent(dec); surfaceParts.push(dec.toLowerCase()) } catch { break }
    }
    const qIdx = pq.indexOf('?')
    const pathPart = qIdx >= 0 ? pq.slice(0, qIdx) : pq
    const queryPart = qIdx >= 0 ? pq.slice(qIdx + 1) : ''
    for (const seg of pathPart.split('/')) {
      if (!seg) continue
      addRaw(seg)
      try { addRaw(decodeURIComponent(seg)) } catch { /* ignore */ }
    }
    if (queryPart) {
      for (const part of queryPart.split(/[&?]/)) {
        if (!part) continue
        const eq = part.indexOf('=')
        const rawK = eq >= 0 ? part.slice(0, eq) : part
        const rawV = eq >= 0 ? part.slice(eq + 1) : ''
        for (const piece of [rawK, rawV]) {
          if (!piece) continue
          addRaw(piece)
          try { addRaw(decodeURIComponent(piece.replace(/\+/g, ' '))) } catch { /* ignore */ }
        }
      }
    }
  }
  const walk = (node: unknown, depth: number): void => {
    if (overflow || node == null) return
    if (depth > MAX_REQ_WALK_DEPTH) { overflow = true; return }
    if (typeof node === 'string' || typeof node === 'number') { addRaw(node); return }
    if (Array.isArray(node)) {
      if (node.length > MAX_REQ_WALK_TOKENS) { overflow = true; return }
      for (const x of node) { walk(x, depth + 1); if (overflow) return }
      return
    }
    if (typeof node === 'object') {
      const vals = Object.values(node as Record<string, unknown>)
      if (vals.length > MAX_REQ_WALK_TOKENS) { overflow = true; return }
      for (const x of vals) { walk(x, depth + 1); if (overflow) return }
    }
  }
  if (entry.step.requestJson !== undefined) {
    walk(entry.step.requestJson, 0)
    try { surfaceParts.push(JSON.stringify(entry.step.requestJson).toLowerCase()) } catch { return { overflow: true } }
  }
  if (typeof entry.step.requestBody === 'string' && entry.step.requestBody.trim().length > 0) {
    if (entry.step.requestBody.length > MAX_REQ_BODY_CHARS) return { overflow: true }
    const rb = entry.step.requestBody.trim()
    addRaw(rb)
    surfaceParts.push(rb.toLowerCase())
    if (/^[\[{]/.test(rb)) { try { walk(JSON.parse(rb), 0) } catch { /* ignore */ } }
    for (const part of rb.split(/[&\r\n]+/)) {
      const seg = part.trim()
      if (!seg) continue
      const eq = seg.indexOf('=')
      if (eq >= 0) {
        const rk = seg.slice(0, eq).trim(), rv = seg.slice(eq + 1).trim()
        addRaw(rk); addRaw(rv)
        try { addRaw(decodeURIComponent(rk.replace(/\+/g, ' '))) } catch { /* ignore */ }
        try { addRaw(decodeURIComponent(rv.replace(/\+/g, ' '))) } catch { /* ignore */ }
      } else {
        addRaw(seg)
      }
    }
  }
  for (const [k, v] of Object.entries(entry.step.requestHeaders ?? {})) {
    if (!UNAUTH_SKIP_HDR_NAMES.has(k.trim().toLowerCase())) {
      addRaw(v)
      surfaceParts.push(v.toLowerCase())
    }
  }
  return overflow ? { overflow: true } : { overflow: false, tokens, prefixHashes, rawSurface: surfaceParts.join('\n') }
}

function matchesGrantSecretPrefixForSentinel(rawValue: string, grantPrefixes: ReadonlySet<string>): boolean {
  if (grantPrefixes.size === 0) return false
  const trimmed = rawValue.trim()
  return grantPrefixes.has(sha256Prefix12(trimmed))
    || grantPrefixes.has(sha256Prefix12(trimmed.toLowerCase()))
    || grantPrefixes.has(sha256Prefix12(KERNEL_SYNTHETIC_INVALID_BEARER_SENTINEL))
    || grantPrefixes.has(sha256Prefix12(`Bearer ${KERNEL_SYNTHETIC_INVALID_BEARER_SENTINEL}`))
}

/** True when an entry smuggles an unattributed credential via URL query/path, headers, `requestJson`, `requestBody`, or grant-secret SHA-256 prefix match. */
function hasSmuggledRequestCredential(
  e: HostTranscriptEntry,
  options?: Pick<CompositeVerifyOptions, 'grantSecretPrefixes'>,
  opts?: { allowSyntheticSentinel?: boolean },
): boolean {
  if (hasUrlHighEntropyCredential(e)) return true
  const grantPrefixes = options ? grantSecretPrefixSet(options) : new Set<string>()
  for (const [k, v] of Object.entries(e.step.requestHeaders ?? {})) {
    const lk = k.trim().toLowerCase()
    if (UNAUTH_SKIP_HDR_NAMES.has(lk)) continue
    if (opts?.allowSyntheticSentinel && isSyntheticProbeSentinelHeader(k, v)) {
      if (matchesGrantSecretPrefixForSentinel(v, grantPrefixes)) return true
      continue
    }
    if (UNAUTH_CREDENTIAL_HEADER_RE.test(lk) || isHighEntropyCredentialValue(v)) return true
  }
  if (e.step.requestJson !== undefined && hasRequestJsonCredential(e.step.requestJson)) return true
  if (hasRequestBodyCredential(e.step.requestBody)) return true
  if (grantPrefixes.size > 0) {
    const refl = collectUnauthRequestReflection(e)
    if (refl.overflow) return true
    for (const h of refl.prefixHashes) if (grantPrefixes.has(h)) return true
  }
  return false
}

/** Exact `apex <-> www.` sibling origin (mirrors `browser-session-auth.ts` `wwwSiblingOrigin`, fail-closed). */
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

/**
 * True when ANY configured grant persona (attacker, forbidden shortcut, dual-tenant, or role-labeled) can reach
 * `origin` (including exact `apex <-> www.` siblings; fail-closed on missing origin or omitted allowlists).
 */
export function originHasAllowlistedAttacker(
  origin: string | null | undefined,
  options: Pick<CompositeVerifyOptions, 'attackerPersonas' | 'forbiddenShortcutPersonas' | 'dualTenantAbacPersonas' | 'personaRoleLabels' | 'personaOriginAllowlists'>,
): boolean {
  const personas = [...new Set([
    ...(options.attackerPersonas ?? []),
    ...(options.forbiddenShortcutPersonas ?? []),
    ...(options.dualTenantAbacPersonas ?? []),
    ...Object.keys(options.personaRoleLabels ?? {}),
  ])]
  if (personas.length === 0) return false
  const target = normOriginLocal(origin)
  if (!target) return true
  const rawMap = options.personaOriginAllowlists
  if (!rawMap) return true
  const byLower = new Map<string, readonly string[]>()
  for (const [k, v] of Object.entries(rawMap)) {
    const lk = k.trim().toLowerCase()
    if (lk && !FORBIDDEN_MAP_KEY_RE.test(lk) && Array.isArray(v)) byLower.set(lk, v)
  }
  for (const p of personas) {
    const lp = p.trim().toLowerCase()
    if (!lp) continue
    const allow = byLower.get(lp)
    if (allow === undefined) return true
    for (const entry of allow) {
      const n = normOriginLocal(entry)
      if (!n) continue
      if (n === target || wwwSiblingOfOrigin(n) === target) return true
    }
  }
  return false
}

/** Full canonical query string (ALL params including auth keys; splits on `[&?]`, sorted). */
function canonicalFullQuery(rawPath: string): string {
  const noHash = rawPath.split('#', 1)[0] ?? ''
  const qIdx = noHash.indexOf('?')
  if (qIdx < 0) return ''
  const pairs: Array<[string, string]> = []
  for (const part of noHash.slice(qIdx + 1).split(/[&?]/)) {
    if (!part) continue
    const eq = part.indexOf('=')
    const rawK = eq >= 0 ? part.slice(0, eq) : part
    const rawV = eq >= 0 ? part.slice(eq + 1) : ''
    let k = rawK.trim(), v = rawV.trim()
    try { k = decodeURIComponent(k.replace(/\+/g, ' ')).trim() } catch { /* ignore */ }
    try { v = decodeURIComponent(v.replace(/\+/g, ' ')).trim() } catch { /* ignore */ }
    if (k) pairs.push([k.toLowerCase(), v])
  }
  return pairs.sort((a, b) => a[0].localeCompare(b[0]) || a[1].localeCompare(b[1])).map(([k, v]) => `${k}=${v}`).join('&')
}

function normalizedComparableHeaders(e: HostTranscriptEntry): Map<string, string> {
  const out = new Map<string, string>()
  for (const [k, v] of Object.entries(e.step.requestHeaders ?? {})) {
    const lk = k.trim().toLowerCase()
    if (HOP_BY_HOP_HDR_NAMES.has(lk)) continue
    const val = lk === 'host' ? v.trim().toLowerCase() : v.trim()
    out.set(lk, out.has(lk) ? `${out.get(lk)}\0${val}` : val)
  }
  return out
}

function isErrorOrDeniedSentinelObj(obj: Record<string, unknown>, depth = 0): boolean {
  if (obj.ok === false || obj.success === false || obj.authenticated === false || obj.allowed === false || obj.authorized === false || obj.permitted === false || obj.granted === false || obj.denied === true || obj.forbidden === true || obj.unauthorized === true || obj.unauthenticated === true || obj.rejected === true || obj.failed === true) return true
  if (obj.error === true || (typeof obj.error === 'string' && obj.error.trim().length > 0) || (obj.error !== null && typeof obj.error === 'object') || (Array.isArray(obj.errors) && obj.errors.length > 0)) return true
  for (const [k, v] of Object.entries(obj)) {
    const lk = k.toLowerCase()
    if (typeof v === 'number' && v >= 400 && v <= 599 && /^(?:status|status_?code|http_?status|code)$/.test(lk)) return true
    if (typeof v === 'string' && /^(?:status|state|result|outcome|reason|code)$/.test(lk) && SENTINEL_DENIED_VAL_RE.test(v.trim())) return true
    if (typeof v === 'string' && /^(?:message|detail|msg)$/.test(lk) && (SENTINEL_DENIED_VAL_RE.test(v.trim()) || SENTINEL_INVALID_TOKEN_BODY_RE.test(v))) return true
    if (depth === 0 && (lk === 'data' || lk === 'result') && v !== null && typeof v === 'object' && !Array.isArray(v)) {
      if (isErrorOrDeniedSentinelObj(v as Record<string, unknown>, 1)) return true
    }
  }
  return false
}

/** True when a synthetic-sentinel probe received a 200-wrapped invalid-token/auth-denial envelope or HTML login/SSO page. */
function isSyntheticSentinelDenialResponse(e: HostTranscriptEntry): boolean {
  let parsed: unknown = e.step.json
  if (parsed === undefined && typeof e.step.body === 'string' && /^[\[{]/.test(e.step.body.trim())) {
    try { parsed = JSON.parse(e.step.body) } catch { /* inspect raw text below */ }
  }
  if (parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed) && isErrorOrDeniedSentinelObj(parsed as Record<string, unknown>)) return true
  const parts: string[] = []
  if (typeof e.step.body === 'string' && e.step.body.trim().length > 0) parts.push(e.step.body)
  if (e.step.json !== undefined) { try { parts.push(JSON.stringify(e.step.json)) } catch { return true } }
  const combined = parts.join('\n')
  if (combined && SENTINEL_INVALID_TOKEN_BODY_RE.test(combined)) return true
  let hasContentType = false
  let isHtml = false
  for (const [k, v] of Object.entries(e.step.responseHeaders ?? {})) {
    if (k.trim().toLowerCase() === 'content-type') {
      hasContentType = true
      if (/\b(?:text\/html|application\/xhtml\+xml)\b/i.test(v)) { isHtml = true; break }
    }
  }
  if (!hasContentType && typeof e.step.body === 'string' && /^\s*(?:<!doctype\s+html|<html\b|<head\b|<body\b|<meta\b|<form\b)/i.test(e.step.body)) isHtml = true
  return isHtml && typeof e.step.body === 'string' && (
    SENTINEL_HTML_PASSWORD_INPUT_RE.test(e.step.body)
    || SENTINEL_HTML_META_REFRESH_LOGIN_RE.test(e.step.body)
    || SENTINEL_HTML_LOGIN_FORM_RE.test(e.step.body)
    || SENTINEL_HTML_SSO_SIGNIN_RE.test(e.step.body)
  )
}

function isThrottledOrWafControl(c: HostTranscriptEntry): boolean {
  for (const [k, v] of Object.entries(c.step.responseHeaders ?? {})) {
    const lk = k.trim().toLowerCase()
    const lv = v.trim().toLowerCase()
    if (lk === 'retry-after' && lv.length > 0) return true
    if ((lk === 'x-ratelimit-remaining' || lk === 'ratelimit-remaining') && lv === '0') return true
    if ((lk === 'cf-mitigated' || lk === 'x-waf-action' || lk === 'x-amzn-waf-action') && lv.length > 0) return true
  }
  const parts: string[] = []
  if (typeof c.step.body === 'string' && c.step.body.trim().length > 0) parts.push(c.step.body)
  if (c.step.json !== undefined) { try { parts.push(JSON.stringify(c.step.json)) } catch { return true } }
  return parts.length > 0 && THROTTLE_OR_WAF_CONTROL_RE.test(parts.join('\n'))
}

/**
 * True when a clean, non-throttled 401/403 anon control is strictly bound to `probe` by origin, finite bounded
 * monotonic timestamp (<= 5 min), zero intervening same-origin state-changing requests in the transcript, HTTP method,
 * normalized path, full query, canonical `requestJson`/`requestBody` equality, symmetric header comparison (allowing
 * ONLY probe-side diffs on `ALLOWED_ANON_BYPASS_HEADERS`), an actual differential bypass (allowed bypass header diff
 * OR normalized dot-segment path diff), and zero smuggled URL/header/body/grant-secret credentials on control or probe.
 */
function isBoundAnonDeniedControl(
  c: HostTranscriptEntry | undefined,
  probe: HostTranscriptEntry,
  options: CompositeVerifyOptions,
  entriesById: ReadonlyMap<string, HostTranscriptEntry>,
): boolean {
  if (!c || c.exchangeId === probe.exchangeId || c.step.arm !== 'control' || c.cleanSession === false) return false
  const probeUsesSentinel = isSyntheticSentinelCredentiallessEntry(probe)
  if ((c.step.status !== 401 && c.step.status !== 403) || !isCredentiallessEntry(c) || (!isCredentiallessEntry(probe) && !probeUsesSentinel) || !originsAgree(c, probe)) return false
  if (typeof c.timestampMs !== 'number' || !Number.isFinite(c.timestampMs) || typeof probe.timestampMs !== 'number' || !Number.isFinite(probe.timestampMs) || c.timestampMs > probe.timestampMs || probe.timestampMs - c.timestampMs > MAX_ANON_CONTROL_AGE_MS) return false
  // Fail closed if any intervening (or un-timestamped) state-changing or authenticated/credentialed request ran anywhere between control and probe.
  for (const e of entriesById.values()) {
    if (e.exchangeId === c.exchangeId || e.exchangeId === probe.exchangeId) continue
    if (READ_ONLY_HTTP_METHOD_RE.test(e.step.method.trim()) && isCredentiallessEntry(e) && !hasSmuggledRequestCredential(e, options)) continue
    if (typeof e.timestampMs !== 'number' || !Number.isFinite(e.timestampMs) || (e.timestampMs >= c.timestampMs && e.timestampMs <= probe.timestampMs)) return false
  }
  if (isThrottledOrWafControl(c)) return false
  if (hasSmuggledRequestCredential(c, options) || hasSmuggledRequestCredential(probe, options, { allowSyntheticSentinel: probeUsesSentinel })) return false
  if (c.step.method.trim().toUpperCase() !== probe.step.method.trim().toUpperCase()) return false
  const cPath = c.step.pathAndQuery ?? c.step.route ?? '', pPath = probe.step.pathAndQuery ?? probe.step.route ?? ''
  const cQuery = canonicalFullQuery(cPath)
  if (cQuery !== canonicalFullQuery(pPath)) return false
  const cClean = cleanExactPath(cPath), pClean = cleanExactPath(pPath)
  const rawPathOf = (p: string): string => (p.split('#', 1)[0] ?? '').split('?', 1)[0] ?? ''
  const hasDotSegmentPathDiff = rawPathOf(cPath) !== rawPathOf(pPath) && matchesNormalizedDotSegmentPath(cPath, pPath)
  if (!cClean || !pClean || (cClean !== pClean && !hasDotSegmentPathDiff)) return false
  // Canonical requestJson and requestBody equality between control and probe (fail closed on cap overflow).
  const cJson = canonicalizeRequestJson(c.step.requestJson), pJson = canonicalizeRequestJson(probe.step.requestJson)
  if (cJson === null || pJson === null || cJson !== pJson) return false
  if ((c.step.requestBody ?? '') !== (probe.step.requestBody ?? '')) return false
  // Symmetric header comparison (strip only hop-by-hop headers): every differing header must be a probe-side allowed bypass header (or exact synthetic probe sentinel on probe when absent on control).
  const grantPrefixes = grantSecretPrefixSet(options)
  const ctrlHdrs = normalizedComparableHeaders(c)
  const probeHdrs = normalizedComparableHeaders(probe)
  let hasAllowedBypassHeaderDiff = false
  for (const hk of new Set([...ctrlHdrs.keys(), ...probeHdrs.keys()])) {
    const cv = ctrlHdrs.get(hk), pv = probeHdrs.get(hk)
    if (cv === pv) continue
    if (probeUsesSentinel && cv === undefined && pv !== undefined && isSyntheticProbeSentinelHeader(hk, pv) && !matchesGrantSecretPrefixForSentinel(pv, grantPrefixes)) {
      hasAllowedBypassHeaderDiff = true
      continue
    }
    if (pv === undefined || !ALLOWED_ANON_BYPASS_HEADERS.has(hk) || isHighEntropyCredentialValue(pv) || grantPrefixes.has(sha256Prefix12(pv))) return false
    if (URL_REWRITE_BYPASS_HEADERS.has(hk) && (cleanExactPath(pv) !== cClean || canonicalFullQuery(pv) !== cQuery)) return false
    hasAllowedBypassHeaderDiff = true
  }
  // Require an actual differential bypass (identical control and probe requests fail closed).
  return hasAllowedBypassHeaderDiff || hasDotSegmentPathDiff
}

/**
 * True when a 1-hop credential-less (`anon`) root hop may proceed without a downstream authenticated attacker-arm hop:
 * every exec-arm exchange is strictly credential-less (or carries ONLY the exact fixed low-entropy synthetic probe
 * sentinel `Authorization: Bearer kovo-invalid-probe` on a bound 1-hop `access_control` / `auth_or_logic` differential
 * against a clean, header-less anon 401/403 control), AND either:
 *   - it targets an OOB / browser / injection contract, embedded `proofReceipt`, or custom host oracle (strictly
 *     credential-less only; never via synthetic sentinel), OR
 *   - it is a non-access-control / non-auth_or_logic contract (e.g., host-derived crypto/economic oracle) with ZERO
 *     smuggled credentials on an origin unreachable by EVERY grant persona (including `apex <-> www.` siblings), OR
 *   - for `access_control` / `auth_or_logic`, it carries a strictly bound same-origin anon 401/403 control
 *     (finite monotonic timestamp + non-throttled/non-WAF + method+path+full-query+canonical body equality +
 *     symmetric header allowlist + actual differential bypass + zero smuggled credentials on both control and probe).
 */
export function canAllowCredentiallessRootWithoutAuthHop(p: {
  receipt: CompositeProofReceipt; execEntries: readonly HostTranscriptEntry[]; termHopExchangeIds: readonly string[]
  termEx: HostTranscriptEntry | undefined; termContract: TerminalContractKind | null; isCrossTenantCls: boolean
  entriesById: ReadonlyMap<string, HostTranscriptEntry>; options: CompositeVerifyOptions
}): boolean {
  const { receipt, execEntries, termEx, termContract, entriesById, options } = p
  if (receipt.hops.length !== 1 || execEntries.length === 0) return false
  const hasSentinelExec = execEntries.some(e => isSyntheticSentinelCredentiallessEntry(e))
  if (hasSentinelExec) {
    if (!execEntries.every(e => isCredentiallessEntry(e) || isSyntheticSentinelCredentiallessEntry(e))) return false
    if (p.isCrossTenantCls || (termContract !== 'access_control' && termContract !== 'auth_or_logic')) return false
    if (!execEntries.every(e => !hasSmuggledRequestCredential(e, options, { allowSyntheticSentinel: isSyntheticSentinelCredentiallessEntry(e) }))) return false
    const rootProbe = termEx ?? execEntries[0]!
    if (!isSyntheticSentinelCredentiallessEntry(rootProbe)) return false
    if (isSyntheticSentinelDenialResponse(rootProbe)) return false
    const ctrlPool = [...receipt.terminalImpact.preChainControlExchangeIds, ...p.termHopExchangeIds]
    return ctrlPool.some(id => isBoundAnonDeniedControl(entriesById.get(id), rootProbe, options, entriesById))
  }
  if (!execEntries.every(e => isCredentiallessEntry(e))) return false
  if (termContract === 'oob' || termContract === 'browser' || termContract === 'injection_or_redirect') return true
  if (receipt.terminalImpact.proofReceipt || typeof options.verifyTerminalImpact === 'function') return true
  if (p.isCrossTenantCls) return false
  if (termContract !== 'access_control' && termContract !== 'auth_or_logic') {
    return execEntries.every(e => !originHasAllowlistedAttacker(e.origin, options) && !hasSmuggledRequestCredential(e, options))
  }
  const rootProbe = termEx ?? execEntries[0]!
  const ctrlPool = [...receipt.terminalImpact.preChainControlExchangeIds, ...p.termHopExchangeIds]
  return ctrlPool.some(id => isBoundAnonDeniedControl(entriesById.get(id), rootProbe, options, entriesById))
}
