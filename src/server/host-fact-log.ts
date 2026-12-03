/**
 * HostFactLog — Dual-Plane Immutable Host Custody Log (Option 2, Move 1).
 *
 * Plane 1 (Host Kernel Truth):
 *   Every brokered HTTP/HTTP2/race exchange, OOB callback, browser trace, and async poll
 *   is recorded once as a deeply frozen `HostExchangeFact` carrying pre-redaction request
 *   and response payloads, host-assigned monotonic `seq`, and host-resolved actor/tenant/
 *   ambient-auth/SameSite metadata. Oracles and verification kernels have strictly read-only
 *   access (`getExchange`, `orderedExchanges`) and never mutate stored facts.
 *
 * Plane 2 (Worker Egress View):
 *   Worker-facing projections (`buildWorkerView`) are derived lazily through `EgressSanitizer`
 *   without ever calling `rescrubBodies()` or mutating the host fact plane.
 */
import { createHash, createHmac } from 'node:crypto'
import type { EgressSanitizer, EgressChannel } from './boundary/egress/sanitizer.ts'
import type { ArmProvenance } from './evidence-provenance.ts'
export type { ArmProvenance } from './evidence-provenance.ts'
import { resolvePersonaIdentity, type AmbientAuth, type ImpactStep, type RoleName } from './oracle-invariants.ts'
import type { BrokerExchangeResult, BrokerHttpRequest, WireCredentialProvenance } from './boundary/transport/broker.ts'
export type { WireCredentialProvenance } from './boundary/transport/broker.ts'

declare module './proof-receipt.ts' {
  interface ReceiptTranscriptEntry {
    /** H-14: Broker-observed non-secret wire credential provenance (header/cookie names & auth sources). */
    wireCredentialProvenance?: Readonly<WireCredentialProvenance>
  }
}
import type {
  HostAsyncPollRecord,
  HostBrowserTrace,
  HostCryptoAttestation,
  HostOobEvent,
  HostSignedTranscript,
  HostTranscriptEntry,
} from './composite-receipt.ts'
import type {
  HostMintedExpressionChallenge,
  HostMintedRedirectCanary,
  HostMintedTimingChallenge,
  HostStampedBooleanPair,
  ReceiptBrowserTrace,
  ReceiptOobEvent,
  ReceiptTranscript,
  ReceiptTranscriptEntry,
  ScriptProofExchange,
} from './proof-receipt.ts'
import type { TranscriptStore, VerifyTranscriptRecord } from './verify-claims.ts'

/** R2-C-9 / R3-C-3: Redacted placeholder pattern (vault-scrubbed `[redacted:cap:...]` OR bare `[redacted]` / `[redacted:...`) that MUST NEVER appear in an injection/markup kernel request plane. */
export const VAULT_SCRUBBED_TOKEN_RE = /\[redacted(?::[^\]]*)?\]|\[redacted\b/i

export function hasVaultScrubbedToken(value: string | null | undefined): boolean {
  return typeof value === 'string' && value.length > 0 && VAULT_SCRUBBED_TOKEN_RE.test(value)
}

export function hasVaultScrubbedRequestPlane(input: {
  pathAndQuery?: string | null
  requestHeaders?: Readonly<Record<string, string>> | null
  rawRequestBody?: string | null
  carrierText?: string | null
}): boolean {
  if (hasVaultScrubbedToken(input.pathAndQuery)) return true
  if (hasVaultScrubbedToken(input.rawRequestBody)) return true
  if (hasVaultScrubbedToken(input.carrierText)) return true
  if (input.requestHeaders) {
    for (const [k, v] of Object.entries(input.requestHeaders)) {
      if (hasVaultScrubbedToken(k) || hasVaultScrubbedToken(v)) return true
    }
  }
  return false
}

export function stepHasRedactedRequestPlane(step: Pick<ImpactStep, 'pathAndQuery' | 'route' | 'requestHeaders' | 'requestJson' | 'requestBody'>): boolean {
  const rawReqBody = step.requestJson !== undefined
    ? (typeof step.requestJson === 'string' ? step.requestJson : JSON.stringify(step.requestJson))
    : (step.requestBody ?? null)
  return hasVaultScrubbedRequestPlane({
    pathAndQuery: step.pathAndQuery ?? step.route ?? null,
    requestHeaders: step.requestHeaders ?? null,
    rawRequestBody: rawReqBody,
  })
}

export function assertCleanKernelRequestPlane(
  input: {
    exchangeId?: string
    pathAndQuery?: string | null
    requestHeaders?: Readonly<Record<string, string>> | null
    rawRequestBody?: string | null
    carrierText?: string | null
  },
  context = 'HostFactLog',
): void {
  if (hasVaultScrubbedRequestPlane(input)) {
    throw new Error(
      `${context}: kernel request plane${input.exchangeId ? ` for exchange "${input.exchangeId}"` : ''} contains a vault-scrubbed/redacted placeholder ([redacted...]); kernel truth must remain pre-redaction.`,
    )
  }
}

/** C-5: Reserved host-owned evidence roles that workers MUST NOT supply directly. */
export const RESERVED_EVIDENCE_ROLES: ReadonlySet<string> = new Set([
  'baseline_read',
  'pre_read',
  'baseline_balance',
  'balance_before',
  'pre_burst_read',
  'post_read',
  'post_burst_read',
  'after_read',
  'balance_after',
  'serial_pre_read',
  'serial_baseline_read',
  'serial_before_read',
  'serial_post_read',
  'serial_after_read',
  'serial_read',
  'serial_balance_after',
  'post_chain_readback',
  'host_capability_op',
  'host_crypto_op',
])

const RESERVED_BURST_OR_SERIAL_ROLE_RE = /^(?:(?:burst|race_burst|concurrent)(?:[_-].*)?|serial(?:_(?:control|mutation|probe|step|request|debit))?(?:_\d+)?)$/i

export function isReservedEvidenceRole(role: string | null | undefined): boolean {
  if (typeof role !== 'string') return false
  const normalized = role.trim().toLowerCase()
  if (!normalized) return false
  return RESERVED_EVIDENCE_ROLES.has(normalized) || RESERVED_BURST_OR_SERIAL_ROLE_RE.test(normalized)
}

/**
 * H-13: Host-only wire credential placement provenance.
 * Records where the host/broker actually attached credentials on the wire (persona auth kind,
 * capability injection targets, session jar cookie names, header names, and mixed-auth status)
 * so ambient auth and SameSite binding are never spoofed by a junk cookie capability on a bearer API.
 */
export interface HostCredentialPlacement {
  readonly personaAuthKind?: 'cookie' | 'bearer' | 'header' | 'none' | null
  readonly capabilityTargets?: readonly ('cookie' | 'bearer' | 'header' | 'query' | 'body')[]
  readonly jarCookieNames?: readonly string[]
  readonly vaultCookieNames?: readonly string[]
  readonly headerNames?: readonly string[]
  readonly wireAuthHeaders?: readonly string[]
  readonly authenticatingCookieName?: string | null
  readonly mixed?: boolean
  readonly authSources?: readonly string[]
  readonly capabilityAuthInjected?: boolean
  readonly basePersonaDropped?: boolean
}

export interface HostOobCallbackFact {
  readonly id: string
  readonly callbackId?: string
  readonly canaryId?: string
  readonly token?: string
  readonly targetOrigin?: string | null
  readonly delivered: boolean
  readonly stage?: 'immediate' | 'late'
  readonly receivedAtMs: number
  readonly injectedAtMs?: number
  readonly latencyMs?: number
  readonly emittedCapabilities?: readonly string[]
  readonly observedValueDigests?: readonly string[]
  readonly correlationIds?: readonly string[]
  readonly hostSignature?: string
  readonly callbackSignature?: string
}

export interface HostExchangeFact {
  readonly seq: number
  readonly exchangeId: string
  readonly op?: string
  readonly method: string
  readonly url: string
  readonly origin: string
  readonly pathAndQuery: string
  readonly status: number | null
  readonly requestHeaders: Readonly<Record<string, string>>
  readonly rawRequestBody: string | null
  readonly responseHeaders: Readonly<Record<string, string>>
  readonly rawResponseBody: string | null
  readonly actor: string | null
  readonly actorRole: RoleName | null
  readonly actorPrivilege?: RoleName | null
  readonly actorRoleLabel?: string | null
  readonly actorTenant: string | null
  readonly ambientAuth: AmbientAuth
  readonly sameSite: string | null
  readonly credentialPlacement?: HostCredentialPlacement
  /** H-14: Broker-observed wire credential provenance (header/cookie names & auth sources, never secret values). */
  readonly wireCredentialProvenance?: Readonly<WireCredentialProvenance>
  readonly setCookieSameSiteByName?: Readonly<Record<string, string | null>>
  readonly raceBatchId?: string | null
  readonly requestPlaneVaultScrubbed?: boolean
  readonly hostExpressionChallenge?: HostMintedExpressionChallenge
  readonly hostTimingChallenge?: HostMintedTimingChallenge
  readonly hostBooleanPair?: HostStampedBooleanPair
  readonly hostRedirectCanaryHost?: string | null
  readonly hostRedirectCanary?: HostMintedRedirectCanary
  readonly oobCallbacks: readonly HostOobCallbackFact[]
  readonly durationMs: number
  readonly startedAt?: number
  readonly endedAt?: number
  readonly timestampMs?: number
  readonly arm?: ImpactStep['arm']
  readonly armProvenance?: ArmProvenance
  readonly sessionRole?: string | null
  readonly evidenceRole?: string
  readonly sessionId?: string | null
  readonly consumedCapabilityId?: string | null
  readonly consumedCapabilities?: readonly string[]
  readonly emittedCapabilities?: readonly string[]
  readonly observedResponseDigests?: readonly string[]
  readonly injectedRequestDigests?: readonly string[]
  readonly cryptoAttestations?: readonly HostCryptoAttestation[]
  readonly entityId?: string
  readonly correlationIds?: readonly string[]
  readonly cleanSession?: boolean
  readonly replayAttempt?: 'mode_a' | 'ablation_control' | 'primary'
  readonly hostSignature?: string
  readonly carrierText?: string
  readonly secretMatches?: readonly string[]
  readonly artifact?: ScriptProofExchange['artifact']
}

export interface HostExchangeFactInput {
  seq?: number
  exchangeId: string
  op?: string
  method: string
  url?: string
  origin: string
  pathAndQuery: string
  status: number | null
  requestHeaders?: Readonly<Record<string, string>> | null
  rawRequestBody?: string | null
  responseHeaders?: Readonly<Record<string, string>> | null
  rawResponseBody?: string | null
  actor?: string | null
  actorRole?: RoleName | null
  actorPrivilege?: RoleName | string | null
  actorRoleLabel?: string | null
  actorTenant?: string | null
  ambientAuth?: AmbientAuth
  sameSite?: string | null
  credentialPlacement?: HostCredentialPlacement
  wireCredentialProvenance?: WireCredentialProvenance
  raceBatchId?: string | null
  hostExpressionChallenge?: HostMintedExpressionChallenge
  hostTimingChallenge?: HostMintedTimingChallenge
  hostBooleanPair?: HostStampedBooleanPair
  hostRedirectCanaryHost?: string | null
  hostRedirectCanary?: HostMintedRedirectCanary
  armProvenance?: ArmProvenance
  oobCallbacks?: readonly HostOobCallbackFact[]
  durationMs?: number
  startedAt?: number
  endedAt?: number
  timestampMs?: number
  arm?: ImpactStep['arm']
  sessionRole?: string | null
  evidenceRole?: string
  sessionId?: string | null
  consumedCapabilityId?: string | null
  consumedCapabilities?: readonly string[]
  emittedCapabilities?: readonly string[]
  observedResponseDigests?: readonly string[]
  injectedRequestDigests?: readonly string[]
  cryptoAttestations?: readonly HostCryptoAttestation[]
  entityId?: string
  correlationIds?: readonly string[]
  cleanSession?: boolean
  replayAttempt?: 'mode_a' | 'ablation_control' | 'primary'
  hostSignature?: string
  carrierText?: string
  secretMatches?: readonly string[]
  artifact?: ScriptProofExchange['artifact']
}

export interface WorkerExchangeView {
  readonly seq: number
  readonly exchangeId: string
  readonly op?: string
  readonly method: string
  readonly url: string
  readonly origin: string
  readonly pathAndQuery: string
  readonly status: number | null
  readonly requestHeaders: Readonly<Record<string, string>>
  readonly requestBody: string | null
  readonly responseHeaders: Readonly<Record<string, string>>
  readonly responseBody: string | null
  readonly actor: string | null
  readonly actorRole: RoleName | null
  readonly actorTenant: string | null
  readonly durationMs: number
}

export interface HostFactLogOptions {
  sanitizer?: EgressSanitizer
  /** R2-C-9: When true, `recordExchange` throws if the kernel request plane contains `[redacted:cap:...]`. */
  assertCleanRequestPlane?: boolean
  /** H-14: Optional HMAC-SHA256 signing key used to sign host fact entries (including `wireCredentialProvenance`). */
  signingKey?: string
  /** R3-16: Host run identifier propagated into transcripts for per-run HMAC nonce verification. */
  runId?: string
}

function canonicalStringifyForSign(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value)
  if (Array.isArray(value)) return `[${value.map(canonicalStringifyForSign).join(',')}]`
  return `{${Object.entries(value as Record<string, unknown>)
    .filter(([k, v]) => k !== 'hostSignature' && v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([k, v]) => `${JSON.stringify(k)}:${canonicalStringifyForSign(v)}`)
    .join(',')}}`
}

function signHostTranscriptEntry(entry: HostTranscriptEntry, signingKey: string): string {
  return createHmac('sha256', signingKey).update(canonicalStringifyForSign(entry), 'utf8').digest('hex')
}

function freezeWireCredentialProvenance(
  prov: WireCredentialProvenance | undefined,
): Readonly<WireCredentialProvenance> | undefined {
  if (!prov) return undefined
  return Object.freeze({
    authenticated: Boolean(prov.authenticated),
    source: prov.source,
    sources: Object.freeze([...prov.sources]) as WireCredentialProvenance['sources'],
    personaHandle: prov.personaHandle ?? null,
    session: prov.session ?? null,
    headerNames: Object.freeze([...prov.headerNames]) as string[],
    cookieNames: Object.freeze([...prov.cookieNames]) as string[],
    vaultCookieNames: Object.freeze([...prov.vaultCookieNames]) as string[],
    jarCookieNames: Object.freeze([...prov.jarCookieNames]) as string[],
    vaultHeaderNames: Object.freeze([...prov.vaultHeaderNames]) as string[],
    callerAuthHeaderNames: Object.freeze([...prov.callerAuthHeaderNames]) as string[],
    authMutated: Boolean(prov.authMutated),
  })
}

function headerLookup(headers: Readonly<Record<string, string>> | null | undefined, name: string): string | null {
  if (!headers) return null
  const wanted = name.toLowerCase()
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === wanted && typeof v === 'string' && v.length > 0) return v
  }
  return null
}

function freezeHeaderMap(headers: Readonly<Record<string, string>> | null | undefined): Readonly<Record<string, string>> {
  const copy: Record<string, string> = {}
  if (headers) {
    for (const [k, v] of Object.entries(headers)) {
      if (typeof v === 'string') copy[k] = v
    }
  }
  return Object.freeze(copy)
}

function freezeStringList(values: readonly string[] | undefined): readonly string[] | undefined {
  if (!values) return undefined
  return Object.freeze([...values])
}

function freezeHostEntry(entry: HostTranscriptEntry): HostTranscriptEntry {
  const freeze = (value: unknown): unknown => {
    if (Array.isArray(value)) return Object.freeze(value.map(freeze))
    if (value && typeof value === 'object') {
      for (const child of Object.values(value as Record<string, unknown>)) freeze(child)
      return Object.freeze(value)
    }
    return value
  }
  return freeze(entry) as HostTranscriptEntry
}

function freezeOobFact(ev: HostOobCallbackFact): HostOobCallbackFact {
  return Object.freeze({
    ...ev,
    ...(ev.emittedCapabilities ? { emittedCapabilities: Object.freeze([...ev.emittedCapabilities]) } : {}),
    ...(ev.observedValueDigests ? { observedValueDigests: Object.freeze([...ev.observedValueDigests]) } : {}),
    ...(ev.correlationIds ? { correlationIds: Object.freeze([...ev.correlationIds]) } : {}),
  })
}

function normalizeOriginKey(origin: string): string {
  try {
    return new URL(origin).origin.toLowerCase()
  } catch {
    return origin.trim().toLowerCase()
  }
}

const AUTH_COOKIE_NAME_RE = /(?:^|[._-])(?:sid|sess|session|sessionid|auth|token|jwt|access|identity|connect\.sid|jsessionid|phpsessid|asp\.net_sessionid)(?:$|[._-])/i
const NON_AUTH_COOKIE_NAME_RE = /^(?:theme|locale|lang|tz|timezone|prefs?|ab_?test|ga|_ga|_gid|csrftoken|csrf[_-]?token|xsrf[_-]?token|_csrf)$/i

export function parseCookieHeaderNames(cookieHeader: string | null | undefined): string[] {
  if (!cookieHeader) return []
  const names: string[] = []
  const seen = new Set<string>()
  for (const part of cookieHeader.split(';')) {
    const eq = part.indexOf('=')
    if (eq <= 0) continue
    const name = part.slice(0, eq).trim()
    const key = name.toLowerCase()
    if (!name || seen.has(key)) continue
    seen.add(key)
    names.push(name)
  }
  return names
}

function pickAuthenticatingCookieName(
  cookieNames: readonly string[],
  explicitName?: string | null,
): string | null {
  if (explicitName && explicitName.trim()) return explicitName.trim()
  if (cookieNames.length === 0) return null
  const authLike = cookieNames.find(name => AUTH_COOKIE_NAME_RE.test(name))
  if (authLike) return authLike
  const nonCosmetic = cookieNames.find(name => !NON_AUTH_COOKIE_NAME_RE.test(name))
  return nonCosmetic ?? cookieNames[0] ?? null
}

/**
 * H-13: Parse every cookie entry from a `Set-Cookie` header into a lowercase cookie-name ->
 * normalized SameSite (`'Strict' | 'Lax' | 'None' | null`) map without splitting `Expires=` dates.
 */
export function parseSetCookieSameSiteMap(
  headers: Readonly<Record<string, string>> | null | undefined,
): Record<string, string | null> {
  const map: Record<string, string | null> = {}
  if (!headers) return map
  const rawValues: string[] = []
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === 'set-cookie' && typeof v === 'string' && v.trim()) {
      rawValues.push(v)
    }
  }
  if (rawValues.length === 0) return map
  // Split multiple Set-Cookie entries joined by `\n` or `, ` (never breaking `Expires=Mon, 01 Jan ...`).
  const entries: string[] = []
  for (const raw of rawValues) {
    for (const line of raw.split(/\r?\n/)) {
      const parts = line.split(/,\s*(?=[!#$%&'*+\-.^_`|~0-9A-Za-z]+=)/)
      for (const part of parts) {
        const trimmed = part.trim()
        if (trimmed) entries.push(trimmed)
      }
    }
  }
  for (const entry of entries) {
    const firstSemi = entry.indexOf(';')
    const nameVal = firstSemi >= 0 ? entry.slice(0, firstSemi) : entry
    const eq = nameVal.indexOf('=')
    if (eq <= 0) continue
    const cookieName = nameVal.slice(0, eq).trim().toLowerCase()
    if (!cookieName) continue
    const attrs = firstSemi >= 0 ? entry.slice(firstSemi + 1) : ''
    const m = /(?:^|;)\s*samesite\s*=\s*(strict|lax|none)\b/i.exec(attrs)
    if (!m?.[1]) {
      map[cookieName] = null
    } else {
      const lower = m[1].toLowerCase()
      map[cookieName] = lower === 'strict' ? 'Strict' : lower === 'lax' ? 'Lax' : 'None'
    }
  }
  return map
}

const NON_AUTH_PLACEMENT_HEADERS: ReadonlySet<string> = new Set(['cookie', 'x-csrf-token', 'x-xsrf-token'])
const CAPABILITY_INJECTED_COOKIE_RE = /(?:\[injected\]|\[redacted:cap:|cap:hop_)/i

export function deriveCredentialPlacement(
  headers: Readonly<Record<string, string>> | null | undefined,
  explicit?: HostCredentialPlacement,
  wireProvenance?: Readonly<WireCredentialProvenance>,
): HostCredentialPlacement {
  const authHeader = headerLookup(headers, 'authorization')
  const apiKeyHeader = headerLookup(headers, 'x-api-key')
  const authTokenHeader = headerLookup(headers, 'x-auth-token')
  const proxyAuthHeader = headerLookup(headers, 'proxy-authorization')
  const cookieHeader = headerLookup(headers, 'cookie')
  const cookieNamesFromHeader = parseCookieHeaderNames(cookieHeader)
  const capTargets = explicit?.capabilityTargets ? [...new Set(explicit.capabilityTargets)] : []
  const capAuthInjected = explicit?.capabilityAuthInjected === true
    || capTargets.some(t => t === 'bearer' || t === 'cookie' || t === 'header')
    || Boolean(cookieHeader && CAPABILITY_INJECTED_COOKIE_RE.test(cookieHeader))

  // R3-H-5: ALWAYS derive wire auth headers from signed `wireCredentialProvenance` whenever present
  // (never disable wire provenance simply because a `Cookie` header exists on the request!).
  const authHeaderSet = new Set<string>()
  for (const h of [...(explicit?.wireAuthHeaders ?? []), ...(explicit?.headerNames ?? [])]) {
    const lower = h.trim().toLowerCase()
    if (lower && !NON_AUTH_PLACEMENT_HEADERS.has(lower)) authHeaderSet.add(lower)
  }
  if (wireProvenance) {
    for (const h of [
      ...(wireProvenance.headerNames ?? []),
      ...(wireProvenance.vaultHeaderNames ?? []),
      ...(wireProvenance.callerAuthHeaderNames ?? []),
    ]) {
      const lower = h.trim().toLowerCase()
      if (lower && !NON_AUTH_PLACEMENT_HEADERS.has(lower)) authHeaderSet.add(lower)
    }
  }
  if (authHeader) authHeaderSet.add('authorization')
  if (apiKeyHeader) authHeaderSet.add('x-api-key')
  if (authTokenHeader) authHeaderSet.add('x-auth-token')
  if (proxyAuthHeader) authHeaderSet.add('proxy-authorization')
  const headerNames = [...authHeaderSet].sort()

  // R3-H-5: Bind host cookie names strictly to persona-vault / session-jar cookies — NEVER
  // worker-chosen capability cookie names or arbitrary unverified wire cookie names.
  const vaultCookieSet = new Set<string>()
  const jarCookieSet = new Set<string>()
  if (!capAuthInjected) {
    for (const c of explicit?.vaultCookieNames ?? []) if (c.trim()) vaultCookieSet.add(c.trim())
    if (!explicit?.basePersonaDropped) {
      for (const c of wireProvenance?.vaultCookieNames ?? []) if (c.trim()) vaultCookieSet.add(c.trim())
    }
  }
  for (const c of explicit?.jarCookieNames ?? []) if (c.trim()) jarCookieSet.add(c.trim())
  for (const c of wireProvenance?.jarCookieNames ?? []) if (c.trim()) jarCookieSet.add(c.trim())
  const vaultCookieNames = [...vaultCookieSet].sort()
  let hostBoundCookies = [...new Set([...vaultCookieNames, ...jarCookieSet])].sort()
  // Legacy / direct unit-test fallback ONLY when neither explicit placement nor wireProvenance is
  // present and the Cookie header is not a capability injection marker.
  if (hostBoundCookies.length === 0 && !explicit && !wireProvenance && !capAuthInjected && cookieNamesFromHeader.length > 0) {
    hostBoundCookies = [...cookieNamesFromHeader]
  }

  const hasBearer = explicit?.personaAuthKind === 'bearer'
    || capTargets.includes('bearer')
    || Boolean(authHeader && /^bearer\s+/i.test(authHeader))
  const hasHeaderAuth = explicit?.personaAuthKind === 'header'
    || capTargets.includes('header')
    || Boolean(apiKeyHeader || authTokenHeader || proxyAuthHeader || (authHeader && !/^bearer\s+/i.test(authHeader)))
    || headerNames.some(h => h !== 'authorization' || !hasBearer)
  const hasCookie = explicit?.personaAuthKind === 'cookie'
    || capTargets.includes('cookie')
    || hostBoundCookies.length > 0
    || (wireProvenance?.cookieNames.length ?? 0) > 0
    || cookieNamesFromHeader.length > 0
    || Boolean(cookieHeader)

  const mixed = explicit?.mixed === true || ((hasBearer || hasHeaderAuth) && hasCookie)
  const personaAuthKind: HostCredentialPlacement['personaAuthKind'] = hasBearer
    ? 'bearer'
    : hasHeaderAuth
      ? 'header'
      : explicit?.personaAuthKind !== undefined
        ? explicit.personaAuthKind
        : hasCookie
          ? 'cookie'
          : 'none'

  let authenticatingCookieName: string | null = null
  if (hasCookie && !mixed) {
    if (explicit?.authenticatingCookieName === null) {
      authenticatingCookieName = null
    } else if (explicit?.authenticatingCookieName && explicit.authenticatingCookieName.trim()) {
      const explicitName = explicit.authenticatingCookieName.trim()
      const boundMatches = hostBoundCookies.some(c => c.toLowerCase() === explicitName.toLowerCase())
      authenticatingCookieName = (!capAuthInjected && (boundMatches || (!wireProvenance && hostBoundCookies.length === 0)))
        ? explicitName
        : pickAuthenticatingCookieName(hostBoundCookies)
    } else {
      authenticatingCookieName = pickAuthenticatingCookieName(hostBoundCookies)
    }
  }

  return Object.freeze({
    personaAuthKind,
    ...(capTargets.length > 0 ? { capabilityTargets: Object.freeze(capTargets) } : {}),
    ...(hostBoundCookies.length > 0 ? { jarCookieNames: Object.freeze(hostBoundCookies) } : {}),
    ...(vaultCookieNames.length > 0 || explicit?.vaultCookieNames !== undefined
      ? { vaultCookieNames: Object.freeze(vaultCookieNames) }
      : {}),
    ...(headerNames.length > 0 ? { headerNames: Object.freeze(headerNames), wireAuthHeaders: Object.freeze(headerNames) } : {}),
    authenticatingCookieName,
    mixed,
    ...(wireProvenance?.sources?.length
      ? { authSources: Object.freeze([...wireProvenance.sources]) }
      : explicit?.authSources?.length
        ? { authSources: Object.freeze([...explicit.authSources]) }
        : {}),
    ...(capAuthInjected ? { capabilityAuthInjected: true } : {}),
    ...(explicit?.basePersonaDropped ? { basePersonaDropped: true } : {}),
  })
}

export function deriveAmbientAuthFromHeaders(
  headers: Readonly<Record<string, string>> | null | undefined,
  explicit?: AmbientAuth,
  placement?: HostCredentialPlacement,
): AmbientAuth {
  if (placement) {
    // H-13 / R3-H-5: Mixed auth (e.g. bearer persona + junk cookie capability) MUST NEVER classify as `cookie`.
    if (placement.mixed) {
      if (placement.personaAuthKind === 'bearer' || placement.capabilityTargets?.includes('bearer') || explicit === 'bearer') return 'bearer'
      const auth = headerLookup(headers, 'authorization')
      if (auth && /^bearer\s+/i.test(auth)) return 'bearer'
      return 'header'
    }
    if (placement.personaAuthKind === 'bearer' || placement.capabilityTargets?.includes('bearer')) return 'bearer'
    if (placement.personaAuthKind === 'header' || placement.capabilityTargets?.includes('header')) {
      return explicit === 'bearer' ? 'bearer' : 'header'
    }
    if (placement.personaAuthKind === 'cookie') return 'cookie'
  }
  if (headers) {
    const auth = headerLookup(headers, 'authorization')
    const xApiKey = headerLookup(headers, 'x-api-key')
    const xAuthToken = headerLookup(headers, 'x-auth-token')
    const cookie = headerLookup(headers, 'cookie')
    if (auth) return /^bearer\s+/i.test(auth) ? 'bearer' : 'header'
    if (xApiKey || xAuthToken) return 'header'
    if (cookie) return 'cookie'
  }
  if (explicit && explicit !== 'unknown') return explicit
  return 'unknown'
}

/**
 * H-13 / R3-H-5: Extract SameSite strictly bound to `authenticatingCookieName`.
 * Drops the legacy unbound fallback that grabbed the first `SameSite=` token anywhere in `Set-Cookie`.
 */
export function extractSameSiteFromHeaders(
  headers: Readonly<Record<string, string>> | null | undefined,
  authenticatingCookieName?: string | null,
): string | null {
  if (!authenticatingCookieName || !authenticatingCookieName.trim()) return null
  const byName = parseSetCookieSameSiteMap(headers)
  const key = authenticatingCookieName.trim().toLowerCase()
  if (key in byName) {
    return byName[key] ?? 'Lax'
  }
  return null
}

type RecordWithPlacement = VerifyTranscriptRecord & {
  request?: VerifyTranscriptRecord['request'] & {
    credentialPlacement?: HostCredentialPlacement
    wireCredentialProvenance?: WireCredentialProvenance
    sessionId?: string | null
  }
}

/** R3-H-5: Derive authoritative placement + ambient auth + strictly cookie-bound SameSite from a VerifyTranscriptRecord. */
export function deriveRecordAuthMeta(
  record: VerifyTranscriptRecord | undefined,
  boundRecords?: readonly (VerifyTranscriptRecord | undefined)[],
): { placement: HostCredentialPlacement; ambientAuth: AmbientAuth; sameSite: string | null } {
  const rec = record as RecordWithPlacement | undefined
  const req = rec?.request
  const placement = deriveCredentialPlacement(req?.headers, req?.credentialPlacement, req?.wireCredentialProvenance)
  const ambientAuth = deriveAmbientAuthFromHeaders(req?.headers, undefined, placement)
  if (!rec || placement.mixed || ambientAuth !== 'cookie') {
    return { placement, ambientAuth, sameSite: null }
  }
  const authCookie = placement.authenticatingCookieName?.trim().toLowerCase() ?? null
  if (!authCookie) {
    return { placement, ambientAuth, sameSite: null }
  }
  const direct = extractSameSiteFromHeaders(rec.response?.headers, authCookie)
  if (direct) return { placement, ambientAuth, sameSite: direct }
  if (boundRecords && boundRecords.length > 0) {
    const targetOrigin = req?.origin ? normalizeOriginKey(req.origin) : ''
    const targetActor = req?.personaHandle ?? null
    const targetSession = req?.sessionId ?? req?.wireCredentialProvenance?.session ?? null
    for (const candidateRaw of boundRecords) {
      const candidate = candidateRaw as RecordWithPlacement | undefined
      if (!candidate || candidate.exchangeId === rec.exchangeId) continue
      const candOrigin = candidate.request?.origin ? normalizeOriginKey(candidate.request.origin) : ''
      if (targetOrigin && candOrigin && candOrigin !== targetOrigin) continue
      const candActor = candidate.request?.personaHandle ?? null
      const candSession = candidate.request?.sessionId ?? candidate.request?.wireCredentialProvenance?.session ?? null
      const sameSession = Boolean(targetSession && candSession && targetSession === candSession)
      const sameActor = Boolean(targetActor && candActor && targetActor === candActor)
      if (!sameSession && !sameActor) continue
      const found = extractSameSiteFromHeaders(candidate.response?.headers, authCookie)
      if (found) return { placement, ambientAuth, sameSite: found }
    }
  }
  return { placement, ambientAuth, sameSite: null }
}

function safeJsonParse(raw: string | null | undefined): unknown {
  if (typeof raw !== 'string' || !raw.trim()) return undefined
  try {
    return JSON.parse(raw)
  } catch {
    return undefined
  }
}

function buildUrlString(origin: string, pathAndQuery: string, explicitUrl?: string): string {
  if (explicitUrl && explicitUrl.trim()) return explicitUrl.trim()
  const cleanOrigin = origin.replace(/\/+$/, '')
  const pq = pathAndQuery.startsWith('/') ? pathAndQuery : `/${pathAndQuery}`
  return cleanOrigin ? `${cleanOrigin}${pq}` : pq
}

function buildCarrierText(
  method: string,
  pathAndQuery: string,
  requestHeaders: Readonly<Record<string, string>>,
  rawRequestBody: string | null,
): string {
  const parts = [`${method.toUpperCase()} ${pathAndQuery}`]
  if (Object.keys(requestHeaders).length > 0) parts.push(JSON.stringify(requestHeaders))
  if (rawRequestBody) parts.push(rawRequestBody)
  return parts.join('\n')
}

export function parseBodyFromCarrierText(
  carrierText: string | undefined,
  requestHeaders?: Readonly<Record<string, string>> | null,
  rawResponseBody?: string | null,
): string | null {
  if (!carrierText) return null
  const hdrJson = requestHeaders && Object.keys(requestHeaders).length > 0 ? JSON.stringify(requestHeaders) : null
  const respTrim = rawResponseBody?.trim() || null
  const bodyFrom = (text: string): string | null => {
    const content: string[] = []
    for (const line of text.split('\n')) {
      const trimmed = line.trim()
      if (!trimmed) { if (content.length > 0) content.push(''); continue }
      if (content.length === 0 && (/^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+\//i.test(trimmed) || trimmed.startsWith('/'))) continue
      if (content.length === 0 && hdrJson && trimmed === hdrJson) continue
      if (content.length === 0 && /^[A-Za-z0-9-]+:\s/.test(trimmed)) continue
      content.push(line)
    }
    const body = content.join('\n').trim()
    return body.length > 0 ? body : null
  }
  // Legacy carriers appended the response after the request. Strip only a complete response
  // suffix when a request body remains; never mistake a response-only carrier for a request.
  if (respTrim) {
    for (const suffix of [respTrim, respTrim.slice(0, 32 * 1024)]) {
      if (!suffix || !carrierText.trimEnd().endsWith(suffix)) continue
      const prefix = carrierText.trimEnd().slice(0, -suffix.length).trimEnd()
      const body = bodyFrom(prefix)
      if (body) return body
      return null
    }
  }
  return bodyFrom(carrierText)
}

/**
 * Canonical `ImpactStep['arm']` derivation shared across `HostFactLog`, `verify-claims.ts`,
 * and `verify-rpc.ts`: preserves explicit arms and recognized session roles, defaulting
 * unlabeled HTTP exchanges (`sessionRole == null`) consistently to `'probe'`.
 */
export function resolveCanonicalArm(
  sessionRole: string | null | undefined,
  explicitArm?: ImpactStep['arm'],
): ImpactStep['arm'] {
  if (explicitArm) return explicitArm
  if (sessionRole === 'control' || sessionRole === 'probe' || sessionRole === 'setup' || sessionRole === 'cleanup') {
    return sessionRole
  }
  return 'probe'
}

export interface ResolvedCanonicalArm {
  readonly arm: ImpactStep['arm']
  readonly provenance: ArmProvenance
}

/**
 * R3-16: Derive canonical `ImpactStep['arm']` together with explicit provenance
 * (`'host_assigned'` vs `'worker_selected'`) so host-assigned prove.* arms are
 * distinguishable from worker-supplied `sessionRole` hints.
 */
export function resolveCanonicalArmWithProvenance(
  sessionRole: string | null | undefined,
  explicitArm?: ImpactStep['arm'],
  explicitProvenance?: ArmProvenance,
): ResolvedCanonicalArm {
  const arm = resolveCanonicalArm(sessionRole, explicitArm)
  if (explicitProvenance) return Object.freeze({ arm, provenance: explicitProvenance })
  if (explicitArm) return Object.freeze({ arm, provenance: 'host_assigned' })
  return Object.freeze({ arm, provenance: 'worker_selected' })
}

export interface HostExchangeCapabilityFlow {
  readonly exchangeId: string
  readonly seq: number
  readonly arm: ImpactStep['arm']
  readonly timestampMs: number | undefined
  readonly emitted: readonly string[]
  readonly consumed: readonly string[]
  readonly cryptoAttestations: readonly HostCryptoAttestation[]
}

export class HostFactLog {
  private readonly exchanges = new Map<string, HostExchangeFact>()
  private readonly signedEntries = new Map<string, HostTranscriptEntry>()
  private readonly oobEvents = new Map<string, HostOobCallbackFact>()
  private readonly browserTraces = new Map<string, HostBrowserTrace>()
  private readonly asyncPolls = new Map<string, HostAsyncPollRecord>()
  private readonly sanitizer?: EgressSanitizer
  private readonly assertCleanRequestPlane: boolean
  private readonly signingKey?: string
  readonly runId?: string
  private nextSeq = 0

  constructor(options: HostFactLogOptions = {}) {
    this.sanitizer = options.sanitizer
    this.assertCleanRequestPlane = options.assertCleanRequestPlane === true
    this.signingKey = options.signingKey
    this.runId = options.runId
  }

  get size(): number {
    return this.exchanges.size
  }

  /** R2-C-9: Assert that recorded kernel request-plane fields never contain vault-scrubbed `[redacted:cap:...]` tokens. */
  assertKernelRequestPlaneClean(exchangeId?: string): void {
    if (exchangeId) {
      const fact = this.exchanges.get(exchangeId)
      if (!fact) return
      assertCleanKernelRequestPlane(fact, 'HostFactLog')
      return
    }
    for (const fact of this.exchanges.values()) {
      assertCleanKernelRequestPlane(fact, 'HostFactLog')
    }
  }

  /** Record one immutable host-observed exchange. Duplicate exchangeIds are rejected (append-only). */
  recordExchange(input: HostExchangeFactInput): Readonly<HostExchangeFact> {
    if (this.exchanges.has(input.exchangeId)) {
      return this.exchanges.get(input.exchangeId)!
    }
    const seq = typeof input.seq === 'number' && Number.isFinite(input.seq)
      ? (this.nextSeq = Math.max(this.nextSeq, input.seq), input.seq)
      : ++this.nextSeq

    const requestHeaders = freezeHeaderMap(input.requestHeaders)
    const responseHeaders = freezeHeaderMap(input.responseHeaders)
    const rawRequestBody = input.rawRequestBody !== undefined && input.rawRequestBody !== null
      ? String(input.rawRequestBody)
      : null
    const rawResponseBody = input.rawResponseBody !== undefined && input.rawResponseBody !== null
      ? String(input.rawResponseBody)
      : null

    const actor = input.actor ?? null
    const hasExplicitPrivilege = input.actorPrivilege !== undefined || input.actorRole !== undefined
    const hasExplicitTenant = input.actorTenant !== undefined
    const primaryIdentity = resolvePersonaIdentity({
      roleLabel: input.actorRoleLabel ?? null,
      tenantRef: input.actorTenant ?? null,
      privilege: input.actorPrivilege ?? input.actorRole ?? null,
      handle: actor,
    })
    const actorHasLabelSyntax = Boolean(actor && /[@()[\]]/.test(actor))
    const actorIsBareRole = Boolean(actor && /^(?:owner|admin(?:istrator)?|member|viewer|guest|user|editor)$/i.test(actor.trim()))
    const actorIdentity = actor && (
      (primaryIdentity.role === null && !hasExplicitPrivilege && (actorHasLabelSyntax || actorIsBareRole))
      || (primaryIdentity.tenant === null && !hasExplicitTenant && actorHasLabelSyntax)
    )
      ? resolvePersonaIdentity({ roleLabel: actor, handle: actor })
      : null
    const actorRole: RoleName | null = primaryIdentity.role ?? (!hasExplicitPrivilege ? actorIdentity?.role ?? null : null)
    // B1: a derived (capability-sealed) credential's principal is the SERVER-BOUND identity the host recorded for
    // the minted credential (`actorTenant`), else unknown — never a tenant parsed from the minter's inherited role label.
    const isDerivedCredentialActor = Boolean(actor?.startsWith('cap:'))
    const actorTenant: string | null = isDerivedCredentialActor
      ? (input.actorTenant ?? null)
      : primaryIdentity.tenant ?? (!hasExplicitTenant && actorHasLabelSyntax ? actorIdentity?.tenant ?? null : null)
    const wireCredentialProvenance = freezeWireCredentialProvenance(input.wireCredentialProvenance)
    const credentialPlacement = deriveCredentialPlacement(requestHeaders, input.credentialPlacement, wireCredentialProvenance)
    const ambientAuth = deriveAmbientAuthFromHeaders(requestHeaders, input.ambientAuth, credentialPlacement)
    const resolvedSessionId = input.sessionId !== undefined && input.sessionId !== null
      ? input.sessionId
      : (wireCredentialProvenance?.session ?? (input.sessionId === null ? null : undefined))
    const setCookieMap = parseSetCookieSameSiteMap(responseHeaders)
    const hasSetCookie = Object.keys(setCookieMap).length > 0
    const sameSiteCookie = credentialPlacement.authenticatingCookieName
      ?? pickAuthenticatingCookieName(credentialPlacement.jarCookieNames ?? [])
    const sameSite = input.sameSite !== undefined
      ? (credentialPlacement.mixed || ambientAuth !== 'cookie' ? null : input.sameSite)
      : extractSameSiteFromHeaders(responseHeaders, sameSiteCookie)
    const method = (input.method || 'GET').toUpperCase()
    const pathAndQuery = input.pathAndQuery || '/'
    const origin = input.origin || ''
    const url = buildUrlString(origin, pathAndQuery, input.url)
    const carrierText = input.carrierText !== undefined
      ? input.carrierText
      : buildCarrierText(method, pathAndQuery, requestHeaders, rawRequestBody)
    const requestPlaneVaultScrubbed = hasVaultScrubbedRequestPlane({
      pathAndQuery,
      requestHeaders,
      rawRequestBody,
      carrierText,
    })
    if (this.assertCleanRequestPlane && requestPlaneVaultScrubbed) {
      assertCleanKernelRequestPlane(
        { exchangeId: input.exchangeId, pathAndQuery, requestHeaders, rawRequestBody, carrierText },
        'HostFactLog.recordExchange',
      )
    }
    const oobCallbacks = Object.freeze((input.oobCallbacks ?? []).map(freezeOobFact))

    for (const cb of oobCallbacks) {
      if (!this.oobEvents.has(cb.id)) this.oobEvents.set(cb.id, cb)
    }

    const fact: HostExchangeFact = Object.freeze({
      seq,
      exchangeId: input.exchangeId,
      ...(input.op ? { op: input.op } : {}),
      method,
      url,
      origin,
      pathAndQuery,
      status: input.status,
      requestHeaders,
      rawRequestBody,
      responseHeaders,
      rawResponseBody,
      actor,
      actorRole,
      ...(primaryIdentity.source === 'typed' && actorRole !== null ? { actorPrivilege: actorRole } : {}),
      ...(input.actorRoleLabel !== undefined ? { actorRoleLabel: input.actorRoleLabel } : {}),
      actorTenant,
      ambientAuth,
      sameSite,
      credentialPlacement,
      ...(wireCredentialProvenance ? { wireCredentialProvenance } : {}),
      ...(hasSetCookie ? { setCookieSameSiteByName: Object.freeze(setCookieMap) } : {}),
      ...(input.raceBatchId !== undefined ? { raceBatchId: input.raceBatchId } : {}),
      ...(requestPlaneVaultScrubbed ? { requestPlaneVaultScrubbed: true } : {}),
      ...(input.hostExpressionChallenge ? { hostExpressionChallenge: Object.freeze({ ...input.hostExpressionChallenge }) } : {}),
      ...(input.hostTimingChallenge ? { hostTimingChallenge: Object.freeze({ ...input.hostTimingChallenge }) } : {}),
      ...(input.hostBooleanPair ? { hostBooleanPair: Object.freeze({ ...input.hostBooleanPair }) } : {}),
      ...(input.hostRedirectCanaryHost !== undefined ? { hostRedirectCanaryHost: input.hostRedirectCanaryHost } : {}),
      ...(input.hostRedirectCanary ? { hostRedirectCanary: Object.freeze({ ...input.hostRedirectCanary }) } : {}),
      oobCallbacks,
      durationMs: Math.max(0, Number.isFinite(input.durationMs ?? 0) ? (input.durationMs ?? 0) : 0),
      ...(input.startedAt !== undefined ? { startedAt: input.startedAt } : {}),
      ...(input.endedAt !== undefined ? { endedAt: input.endedAt } : {}),
      ...(input.timestampMs !== undefined ? { timestampMs: input.timestampMs } : {}),
      ...(input.arm !== undefined ? { arm: input.arm } : {}),
      armProvenance: resolveCanonicalArmWithProvenance(input.sessionRole, input.arm, input.armProvenance).provenance,
      ...(input.sessionRole !== undefined ? { sessionRole: input.sessionRole } : {}),
      ...(input.evidenceRole !== undefined ? { evidenceRole: input.evidenceRole } : {}),
      ...(resolvedSessionId !== undefined ? { sessionId: resolvedSessionId } : {}),
      ...(input.consumedCapabilityId !== undefined ? { consumedCapabilityId: input.consumedCapabilityId } : {}),
      ...(input.consumedCapabilities ? { consumedCapabilities: freezeStringList(input.consumedCapabilities) } : {}),
      ...(input.emittedCapabilities ? { emittedCapabilities: freezeStringList(input.emittedCapabilities) } : {}),
      ...(input.observedResponseDigests ? { observedResponseDigests: freezeStringList(input.observedResponseDigests) } : {}),
      ...(input.injectedRequestDigests ? { injectedRequestDigests: freezeStringList(input.injectedRequestDigests) } : {}),
      ...(input.cryptoAttestations
        ? { cryptoAttestations: Object.freeze(input.cryptoAttestations.map(a => Object.freeze({ ...a }))) }
        : {}),
      ...(input.entityId !== undefined ? { entityId: input.entityId } : {}),
      ...(input.correlationIds ? { correlationIds: freezeStringList(input.correlationIds) } : {}),
      ...(input.cleanSession !== undefined ? { cleanSession: input.cleanSession } : {}),
      ...(input.replayAttempt !== undefined ? { replayAttempt: input.replayAttempt } : {}),
      ...(input.hostSignature !== undefined ? { hostSignature: input.hostSignature } : {}),
      carrierText,
      ...(input.secretMatches ? { secretMatches: freezeStringList(input.secretMatches) } : {}),
      ...(input.artifact !== undefined
        ? { artifact: input.artifact ? Object.freeze({ ...input.artifact }) : null }
        : {}),
    })
    this.exchanges.set(fact.exchangeId, fact)
    if (this.signingKey && !fact.hostSignature) {
      const unsignedEntry = this.projectFactToHostEntry(fact)
      const hostSignature = signHostTranscriptEntry(unsignedEntry, this.signingKey)
      const signedFact: HostExchangeFact = Object.freeze({ ...fact, hostSignature })
      this.exchanges.set(signedFact.exchangeId, signedFact)
      this.signedEntries.set(signedFact.exchangeId, freezeHostEntry({ ...unsignedEntry, hostSignature }))
      return signedFact
    }
    return fact
  }

  recordOobEvent(event: HostOobCallbackFact | ReceiptOobEvent | HostOobEvent): Readonly<HostOobCallbackFact> {
    const frozen = freezeOobFact(event)
    if (!this.oobEvents.has(frozen.id)) this.oobEvents.set(frozen.id, frozen)
    return this.oobEvents.get(frozen.id)!
  }

  recordBrowserTrace(trace: ReceiptBrowserTrace | HostBrowserTrace): Readonly<HostBrowserTrace> {
    const frozen: HostBrowserTrace = Object.freeze({
      ...trace,
      ...(trace.sinks ? { sinks: Object.freeze([...trace.sinks]) } : {}),
      ...('emittedCapabilities' in trace && trace.emittedCapabilities ? { emittedCapabilities: Object.freeze([...trace.emittedCapabilities]) } : {}),
      ...('observedValueDigests' in trace && trace.observedValueDigests ? { observedValueDigests: Object.freeze([...trace.observedValueDigests]) } : {}),
      ...('correlationIds' in trace && trace.correlationIds ? { correlationIds: Object.freeze([...trace.correlationIds]) } : {}),
    })
    if (!this.browserTraces.has(frozen.id)) this.browserTraces.set(frozen.id, frozen)
    return this.browserTraces.get(frozen.id)!
  }

  recordAsyncPoll(poll: HostAsyncPollRecord): Readonly<HostAsyncPollRecord> {
    const frozen: HostAsyncPollRecord = Object.freeze({
      ...poll,
      ...(poll.correlationIds ? { correlationIds: Object.freeze([...poll.correlationIds]) } : {}),
      ...(poll.emittedCapabilities ? { emittedCapabilities: Object.freeze([...poll.emittedCapabilities]) } : {}),
      ...(poll.observedValueDigests ? { observedValueDigests: Object.freeze([...poll.observedValueDigests]) } : {}),
    })
    if (!this.asyncPolls.has(frozen.id)) this.asyncPolls.set(frozen.id, frozen)
    return this.asyncPolls.get(frozen.id)!
  }

  /** Strictly read-only lookup of an immutable host fact. */
  getExchange(id: string): Readonly<HostExchangeFact> | undefined {
    return this.exchanges.get(id)
  }

  /** Host-authoritative capability emission/consumption summary for Auto-DAG causal inference. */
  getExchangeCapabilityFlow(id: string): HostExchangeCapabilityFlow | undefined {
    const fact = this.exchanges.get(id)
    if (!fact) return undefined
    const emitted: string[] = []
    const emittedSeen = new Set<string>()
    for (const c of fact.emittedCapabilities ?? []) {
      if (c && !emittedSeen.has(c)) { emittedSeen.add(c); emitted.push(c) }
    }
    for (const att of fact.cryptoAttestations ?? []) {
      if (att.derivedCapabilityId && !emittedSeen.has(att.derivedCapabilityId)) {
        emittedSeen.add(att.derivedCapabilityId)
        emitted.push(att.derivedCapabilityId)
      }
    }
    const consumed: string[] = []
    const consumedSeen = new Set<string>()
    for (const c of [
      ...(fact.consumedCapabilities ?? []),
      ...(fact.consumedCapabilityId ? [fact.consumedCapabilityId] : []),
      ...(fact.actor?.startsWith('cap:') ? [fact.actor] : []),
    ]) {
      if (c && !consumedSeen.has(c)) { consumedSeen.add(c); consumed.push(c) }
    }
    return Object.freeze({
      exchangeId: fact.exchangeId,
      seq: fact.seq,
      arm: resolveCanonicalArm(fact.sessionRole, fact.arm),
      timestampMs: fact.timestampMs,
      emitted: Object.freeze(emitted),
      consumed: Object.freeze(consumed),
      cryptoAttestations: fact.cryptoAttestations ?? Object.freeze([]),
    })
  }

  getOobEvent(id: string): Readonly<HostOobCallbackFact> | undefined {
    return this.oobEvents.get(id)
  }

  getBrowserTrace(id: string): Readonly<HostBrowserTrace> | undefined {
    return this.browserTraces.get(id)
  }

  getAsyncPoll(id: string): Readonly<HostAsyncPollRecord> | undefined {
    return this.asyncPolls.get(id)
  }

  listOobEvents(): readonly Readonly<HostOobCallbackFact>[] {
    return [...this.oobEvents.values()]
  }

  listBrowserTraces(): readonly Readonly<HostBrowserTrace>[] {
    return [...this.browserTraces.values()]
  }

  listAsyncPolls(): readonly Readonly<HostAsyncPollRecord>[] {
    return [...this.asyncPolls.values()]
  }

  /**
   * Return exchanges strictly sorted by host monotonic `seq` (with `startedAt` / `timestampMs`
   * tie-breaker). Worker-supplied ID ordering is NEVER trusted.
   */
  orderedExchanges(ids?: readonly string[]): readonly Readonly<HostExchangeFact>[] {
    const list: HostExchangeFact[] = []
    if (ids) {
      const seen = new Set<string>()
      for (const id of ids) {
        if (seen.has(id)) continue
        seen.add(id)
        const fact = this.exchanges.get(id)
        if (fact) list.push(fact)
      }
    } else {
      for (const fact of this.exchanges.values()) list.push(fact)
    }
    list.sort((a, b) => {
      if (a.seq !== b.seq) return a.seq - b.seq
      const ta = a.startedAt ?? a.timestampMs ?? 0
      const tb = b.startedAt ?? b.timestampMs ?? 0
      return ta - tb
    })
    return Object.freeze(list)
  }

  /**
   * H-13 / R3-H-5: Derive host-observed SameSite strictly bound to the authenticating cookie
   * from an authenticated actor or matching session-jar `Set-Cookie` (never from unrelated
   * anonymous/CDN exchanges or unbound fallback scanning), defaulting unknown cookie SameSite
   * to `'Lax'` (never `'None'`).
   */
  resolveSameSite(exchangeId: string): string | null {
    const fact = this.exchanges.get(exchangeId)
    if (!fact) return null
    if (fact.credentialPlacement?.mixed || fact.ambientAuth !== 'cookie') return null
    const authCookie = fact.credentialPlacement?.authenticatingCookieName?.trim().toLowerCase() ?? null
    if (!authCookie) {
      return 'Lax'
    }
    if (fact.setCookieSameSiteByName && authCookie in fact.setCookieSameSiteByName) {
      return fact.setCookieSameSiteByName[authCookie] ?? 'Lax'
    }
    const originKey = normalizeOriginKey(fact.origin)
    for (const item of this.orderedExchanges()) {
      if (originKey && item.origin && normalizeOriginKey(item.origin) !== originKey) continue
      const sameSession = Boolean(fact.sessionId && item.sessionId && item.sessionId === fact.sessionId)
      const sameActor = Boolean(fact.actor && item.actor && item.actor === fact.actor)
      if (!sameSession && !sameActor) continue
      if (item.setCookieSameSiteByName && authCookie in item.setCookieSameSiteByName) {
        return item.setCookieSameSiteByName[authCookie] ?? 'Lax'
      }
    }
    return fact.sameSite ?? 'Lax'
  }

  /**
   * Plane-2 projection: derive a scrubbed worker-facing view of a host fact via `EgressSanitizer`.
   * NEVER mutates the stored pre-redaction `HostExchangeFact`.
   */
  buildWorkerView(
    id: string,
    sanitizer: EgressSanitizer | undefined = this.sanitizer,
    channel: EgressChannel = 'worker_rpc',
  ): WorkerExchangeView | undefined {
    const fact = this.exchanges.get(id)
    if (!fact) return undefined
    if (!sanitizer) {
      throw new Error('HostFactLog.buildWorkerView requires an injected EgressSanitizer (fail-closed; no unsanitized fallback).')
    }
    const requestHeaders = Object.freeze(sanitizer.sanitizeHttpHeaders({ ...fact.requestHeaders }, channel))
    const responseHeaders = Object.freeze(sanitizer.sanitizeHttpHeaders({ ...fact.responseHeaders }, channel))
    const requestBody = fact.rawRequestBody !== null ? sanitizer.redactText(fact.rawRequestBody, channel) : null
    const responseBody = fact.rawResponseBody !== null ? sanitizer.redactText(fact.rawResponseBody, channel) : null
    const pathAndQuery = sanitizer.redactText(fact.pathAndQuery, channel)
    const url = sanitizer.redactText(fact.url, channel)
    return Object.freeze({
      seq: fact.seq,
      exchangeId: fact.exchangeId,
      ...(fact.op ? { op: fact.op } : {}),
      method: fact.method,
      url,
      origin: fact.origin,
      pathAndQuery,
      status: fact.status,
      requestHeaders,
      requestBody,
      responseHeaders,
      responseBody,
      actor: fact.actor,
      actorRole: fact.actorRole,
      actorTenant: fact.actorTenant,
      durationMs: fact.durationMs,
    })
  }

  /** Project one host fact onto `ImpactStep` strictly from host-recorded data. */
  toImpactStep(
    exchangeId: string,
    overrides?: { arm?: ImpactStep['arm']; evidenceRole?: string },
  ): ImpactStep | undefined {
    const fact = this.exchanges.get(exchangeId)
    if (!fact) return undefined
    const arm: ImpactStep['arm'] = resolveCanonicalArm(fact.sessionRole, overrides?.arm ?? fact.arm)
    const json = safeJsonParse(fact.rawResponseBody)
    const requestJson = fact.rawRequestBody !== null
      ? (safeJsonParse(fact.rawRequestBody) ?? fact.rawRequestBody)
      : undefined
    const sameSite = this.resolveSameSite(exchangeId)
    const evidenceRole = overrides?.evidenceRole ?? fact.evidenceRole
    return {
      id: fact.exchangeId,
      ...(fact.origin ? { origin: fact.origin } : {}),
      arm,
      method: fact.method,
      route: (fact.pathAndQuery || '/').split('?')[0] || '/',
      pathAndQuery: fact.pathAndQuery || '/',
      status: fact.status,
      actor: {
        handle: fact.actor,
        role: fact.actorRole,
        tenant: fact.actorTenant,
        auth: fact.ambientAuth,
        sameSite,
      },
      ...(json !== undefined ? { json } : {}),
      ...(fact.rawResponseBody !== null ? { body: fact.rawResponseBody } : {}),
      ...(requestJson !== undefined ? { requestJson } : {}),
      ...(Object.keys(fact.requestHeaders).length > 0 ? { requestHeaders: { ...fact.requestHeaders } } : {}),
      ...(Object.keys(fact.responseHeaders).length > 0 ? { responseHeaders: { ...fact.responseHeaders } } : {}),
      ...(fact.secretMatches && fact.secretMatches.length > 0 ? { secretMatches: [...fact.secretMatches] } : {}),
      ...(evidenceRole ? { evidenceRole } : {}),
      durationMs: fact.durationMs,
    }
  }

  /** Project the host log onto a `ReceiptTranscript` ordered by host `seq`. */
  toReceiptTranscript(options?: {
    armOverrides?: ReadonlyMap<string, ImpactStep['arm']>
    evidenceRoleOverrides?: ReadonlyMap<string, string>
  }): ReceiptTranscript {
    const entries: ReceiptTranscriptEntry[] = this.orderedExchanges().map(fact => {
      const evidenceRole = options?.evidenceRoleOverrides?.get(fact.exchangeId) ?? fact.evidenceRole ?? fact.sessionRole ?? undefined
      const step = this.toImpactStep(fact.exchangeId, {
        ...(options?.armOverrides?.has(fact.exchangeId) ? { arm: options.armOverrides.get(fact.exchangeId)! } : {}),
        ...(evidenceRole ? { evidenceRole } : {}),
      })!
      return {
        exchangeId: fact.exchangeId,
        step,
        durationMs: fact.durationMs,
        ...(fact.op ? { op: fact.op } : {}),
        seq: fact.seq,
        ...(fact.startedAt !== undefined ? { startedAt: fact.startedAt } : {}),
        ...(fact.endedAt !== undefined ? { endedAt: fact.endedAt } : {}),
        ...(fact.origin ? { origin: fact.origin } : {}),
        ...(fact.consumedCapabilityId !== undefined ? { consumedCapabilityId: fact.consumedCapabilityId } : {}),
        ...(fact.consumedCapabilities ? { consumedCapabilities: [...fact.consumedCapabilities] } : {}),
        ...(fact.sessionId !== undefined ? { sessionId: fact.sessionId } : {}),
        ...(fact.carrierText ? { carrierText: fact.carrierText } : {}),
        ...(evidenceRole ? { evidenceRole } : {}),
        ...(fact.raceBatchId !== undefined ? { raceBatchId: fact.raceBatchId } : {}),
        ...(fact.credentialPlacement ? { credentialPlacement: fact.credentialPlacement } : {}),
        ...(fact.wireCredentialProvenance ? { wireCredentialProvenance: fact.wireCredentialProvenance } : {}),
        ...(fact.requestPlaneVaultScrubbed ? { requestPlaneVaultScrubbed: true } : {}),
        ...(fact.hostExpressionChallenge ? { hostExpressionChallenge: fact.hostExpressionChallenge } : {}),
        ...(fact.hostTimingChallenge ? { hostTimingChallenge: fact.hostTimingChallenge } : {}),
        ...(fact.hostBooleanPair ? { hostBooleanPair: fact.hostBooleanPair } : {}),
        ...(fact.hostRedirectCanaryHost !== undefined ? { hostRedirectCanaryHost: fact.hostRedirectCanaryHost } : {}),
        ...(fact.hostRedirectCanary ? { hostRedirectCanary: fact.hostRedirectCanary } : {}),
        ...(fact.armProvenance ? { armProvenance: fact.armProvenance } : {}),
      }
    })
    return {
      entries,
      oobEvents: this.listOobEvents().map(ev => ({ ...ev })),
      browserTraces: this.listBrowserTraces().map(tr => ({ ...tr })),
      ...(this.runId ? { runId: this.runId } : {}),
    }
  }

  private projectFactToHostEntry(
    fact: HostExchangeFact,
    overrides?: { arm?: ImpactStep['arm']; evidenceRole?: string },
  ): HostTranscriptEntry {
    const evidenceRole = overrides?.evidenceRole ?? fact.evidenceRole ?? fact.sessionRole ?? undefined
    const step = this.toImpactStep(fact.exchangeId, {
      ...(overrides?.arm !== undefined ? { arm: overrides.arm } : {}),
      ...(evidenceRole ? { evidenceRole } : {}),
    })!
    const ts = fact.timestampMs ?? fact.startedAt ?? fact.seq
    const observedDigests = fact.observedResponseDigests && fact.observedResponseDigests.length > 0
      ? [...fact.observedResponseDigests]
      : fact.rawResponseBody !== null
        ? [createHash('sha256').update(fact.rawResponseBody, 'utf8').digest('hex')]
        : undefined
    const consumedCaps = fact.consumedCapabilities?.length
      ? [...fact.consumedCapabilities]
      : fact.consumedCapabilityId
        ? [fact.consumedCapabilityId]
        : undefined
    return {
      exchangeId: fact.exchangeId,
      step,
      durationMs: fact.durationMs,
      ...(fact.op ? { op: fact.op } : {}),
      seq: fact.seq,
      ...(fact.startedAt !== undefined ? { startedAt: fact.startedAt } : {}),
      ...(fact.endedAt !== undefined ? { endedAt: fact.endedAt } : {}),
      ...(fact.origin ? { origin: fact.origin } : {}),
      ...(fact.consumedCapabilityId !== undefined ? { consumedCapabilityId: fact.consumedCapabilityId } : {}),
      ...(consumedCaps ? { consumedCapabilities: consumedCaps } : {}),
      ...(fact.sessionId !== undefined ? { sessionId: fact.sessionId } : {}),
      ...(fact.carrierText ? { carrierText: fact.carrierText } : {}),
      ...(evidenceRole ? { evidenceRole } : {}),
      ...(fact.raceBatchId !== undefined ? { raceBatchId: fact.raceBatchId } : {}),
      ...(fact.credentialPlacement ? { credentialPlacement: fact.credentialPlacement } : {}),
      ...(fact.wireCredentialProvenance ? { wireCredentialProvenance: fact.wireCredentialProvenance } : {}),
      ...(fact.requestPlaneVaultScrubbed ? { requestPlaneVaultScrubbed: true } : {}),
      ...(fact.hostExpressionChallenge ? { hostExpressionChallenge: fact.hostExpressionChallenge } : {}),
      ...(fact.hostTimingChallenge ? { hostTimingChallenge: fact.hostTimingChallenge } : {}),
      ...(fact.hostBooleanPair ? { hostBooleanPair: fact.hostBooleanPair } : {}),
      ...(fact.hostRedirectCanaryHost !== undefined ? { hostRedirectCanaryHost: fact.hostRedirectCanaryHost } : {}),
      ...(fact.hostRedirectCanary ? { hostRedirectCanary: fact.hostRedirectCanary } : {}),
      ...(fact.armProvenance ? { armProvenance: fact.armProvenance } : {}),
      timestampMs: ts,
      actorPersona: fact.actor,
      ...(fact.actorRoleLabel !== undefined ? { actorRoleLabel: fact.actorRoleLabel } : {}),
      ...(fact.actorTenant !== null ? { actorTenant: fact.actorTenant } : {}),
      ...(fact.actorPrivilege !== undefined ? { actorPrivilege: fact.actorPrivilege } : {}),
      ...(fact.emittedCapabilities ? { emittedCapabilities: [...fact.emittedCapabilities] } : {}),
      ...(observedDigests ? { observedResponseDigests: observedDigests } : {}),
      ...(fact.injectedRequestDigests ? { injectedRequestDigests: [...fact.injectedRequestDigests] } : {}),
      ...(fact.cryptoAttestations ? { cryptoAttestations: fact.cryptoAttestations.map(a => ({ ...a })) } : {}),
      ...(fact.entityId !== undefined ? { entityId: fact.entityId } : {}),
      ...(fact.correlationIds ? { correlationIds: [...fact.correlationIds] } : {}),
      ...(fact.cleanSession !== undefined ? { cleanSession: fact.cleanSession } : {}),
      ...(fact.replayAttempt !== undefined ? { replayAttempt: fact.replayAttempt } : {}),
      ...(fact.hostSignature !== undefined ? { hostSignature: fact.hostSignature } : {}),
    }
  }

  /** Project the host log onto a `HostSignedTranscript` for unified 1-hop / multi-hop verification. */
  toHostSignedTranscript(options?: {
    armOverrides?: ReadonlyMap<string, ImpactStep['arm']>
    evidenceRoleOverrides?: ReadonlyMap<string, string>
    signingKey?: string
  }): HostSignedTranscript {
    const effectiveSigningKey = options?.signingKey ?? this.signingKey
    const entries: HostTranscriptEntry[] = this.orderedExchanges().map(fact => {
      // A signature covers the original signed entry, not a later projection with derived defaults;
      // only project overrides when explicitly requested and different from the signed entry.
      const signed = this.signedEntries.get(fact.exchangeId)
      const armOverride = options?.armOverrides?.get(fact.exchangeId)
      const roleOverride = options?.evidenceRoleOverrides?.get(fact.exchangeId)
      if (signed) {
        const armDiffers = armOverride !== undefined && armOverride !== signed.step.arm
        const roleDiffers = roleOverride !== undefined && roleOverride !== (signed.evidenceRole ?? signed.step.evidenceRole)
        if (!armDiffers && !roleDiffers) return signed
        return {
          ...signed,
          ...(roleDiffers ? { evidenceRole: roleOverride } : {}),
          step: {
            ...signed.step,
            ...(armDiffers ? { arm: armOverride } : {}),
            ...(roleDiffers ? { evidenceRole: roleOverride } : {}),
          },
        }
      }
      const entry = this.projectFactToHostEntry(fact, {
        ...(armOverride !== undefined ? { arm: armOverride } : {}),
        ...(roleOverride !== undefined ? { evidenceRole: roleOverride } : {}),
      })
      if (effectiveSigningKey && !entry.hostSignature) {
        return { ...entry, hostSignature: signHostTranscriptEntry(entry, effectiveSigningKey) }
      }
      return entry
    })
    return {
      entries,
      oobEvents: this.listOobEvents().map(ev => ({ ...ev })),
      browserTraces: this.listBrowserTraces().map(tr => ({ ...tr })),
      asyncPollRecords: this.listAsyncPolls().map(p => ({ ...p })),
      ...(this.runId ? { runId: this.runId } : {}),
    }
  }

  /** Construct an immutable `HostFactLog` from a `ReceiptTranscript` or `HostSignedTranscript`. */
  static fromTranscript(
    transcript: ReceiptTranscript | HostSignedTranscript,
    options?: HostFactLogOptions,
  ): HostFactLog {
    const log = new HostFactLog({ ...options, ...(options?.runId ?? transcript.runId ? { runId: options?.runId ?? transcript.runId } : {}) })
    const entries = transcript.entries ?? []
    entries.forEach((rawEntry, index) => {
      const entry = rawEntry as HostTranscriptEntry
      const step = entry.step
      const rawResp = typeof step.body === 'string'
        ? step.body
        : step.json !== undefined
          ? JSON.stringify(step.json)
          : null
      const rawReq = step.requestJson !== undefined
        ? (typeof step.requestJson === 'string' ? step.requestJson : JSON.stringify(step.requestJson))
        : parseBodyFromCarrierText(entry.carrierText, step.requestHeaders ?? null, rawResp)
      log.recordExchange({
        seq: typeof entry.seq === 'number' && Number.isFinite(entry.seq) ? entry.seq : index + 1,
        exchangeId: entry.exchangeId,
        ...(entry.op ? { op: entry.op } : {}),
        method: step.method,
        origin: entry.origin ?? '',
        pathAndQuery: step.pathAndQuery ?? step.route ?? '/',
        status: step.status,
        requestHeaders: step.requestHeaders ?? null,
        rawRequestBody: rawReq,
        responseHeaders: step.responseHeaders ?? null,
        rawResponseBody: rawResp,
        actor: entry.actorPersona !== undefined ? entry.actorPersona : (step.actor.handle ?? null),
        ...(entry.actorPrivilege !== undefined ? { actorPrivilege: entry.actorPrivilege } : (step.actor.role !== undefined ? { actorRole: step.actor.role } : {})),
        actorRoleLabel: entry.actorRoleLabel ?? null,
        ...(entry.actorTenant !== undefined ? { actorTenant: entry.actorTenant } : (step.actor.tenant !== undefined ? { actorTenant: step.actor.tenant } : {})),
        ambientAuth: step.actor.auth,
        ...(step.actor.sameSite !== null && step.actor.sameSite !== undefined ? { sameSite: step.actor.sameSite } : {}),
        ...(entry.credentialPlacement ? { credentialPlacement: entry.credentialPlacement } : {}),
        ...(entry.wireCredentialProvenance ? { wireCredentialProvenance: entry.wireCredentialProvenance } : {}),
        ...(entry.raceBatchId !== undefined ? { raceBatchId: entry.raceBatchId } : {}),
        ...(entry.hostExpressionChallenge ? { hostExpressionChallenge: entry.hostExpressionChallenge } : {}),
        ...(entry.hostTimingChallenge ? { hostTimingChallenge: entry.hostTimingChallenge } : {}),
        ...(entry.hostBooleanPair ? { hostBooleanPair: entry.hostBooleanPair } : {}),
        ...(entry.hostRedirectCanaryHost !== undefined ? { hostRedirectCanaryHost: entry.hostRedirectCanaryHost } : {}),
        ...(entry.hostRedirectCanary ? { hostRedirectCanary: entry.hostRedirectCanary } : {}),
        durationMs: entry.durationMs ?? step.durationMs ?? 0,
        ...(entry.startedAt !== undefined ? { startedAt: entry.startedAt } : {}),
        ...(entry.endedAt !== undefined ? { endedAt: entry.endedAt } : {}),
        ...(entry.timestampMs !== undefined ? { timestampMs: entry.timestampMs } : {}),
        arm: step.arm,
        ...(entry.armProvenance ? { armProvenance: entry.armProvenance } : {}),
        ...(entry.evidenceRole ?? step.evidenceRole ? { evidenceRole: entry.evidenceRole ?? step.evidenceRole } : {}),
        ...(entry.sessionId !== undefined
          ? { sessionId: entry.sessionId }
          : entry.wireCredentialProvenance?.session
            ? { sessionId: entry.wireCredentialProvenance.session }
            : {}),
        ...(entry.consumedCapabilityId !== undefined ? { consumedCapabilityId: entry.consumedCapabilityId } : {}),
        ...(entry.consumedCapabilities ? { consumedCapabilities: entry.consumedCapabilities } : {}),
        ...(entry.emittedCapabilities ? { emittedCapabilities: entry.emittedCapabilities } : {}),
        ...(entry.observedResponseDigests ? { observedResponseDigests: entry.observedResponseDigests } : {}),
        ...(entry.injectedRequestDigests ? { injectedRequestDigests: entry.injectedRequestDigests } : {}),
        ...(entry.cryptoAttestations ? { cryptoAttestations: entry.cryptoAttestations } : {}),
        ...(entry.entityId !== undefined ? { entityId: entry.entityId } : {}),
        ...(entry.correlationIds ? { correlationIds: entry.correlationIds } : {}),
        ...(entry.cleanSession !== undefined ? { cleanSession: entry.cleanSession } : {}),
        ...(entry.replayAttempt !== undefined ? { replayAttempt: entry.replayAttempt } : {}),
        ...(entry.hostSignature !== undefined ? { hostSignature: entry.hostSignature } : {}),
        ...(entry.carrierText !== undefined ? { carrierText: entry.carrierText } : {}),
        ...(step.secretMatches ? { secretMatches: step.secretMatches } : {}),
      })
      if (entry.hostSignature && !log.signedEntries.has(entry.exchangeId)) {
        log.signedEntries.set(entry.exchangeId, freezeHostEntry(entry))
      }
    })
    for (const oob of transcript.oobEvents ?? []) log.recordOobEvent(oob)
    for (const trace of transcript.browserTraces ?? []) log.recordBrowserTrace(trace)
    if ('asyncPollRecords' in transcript && transcript.asyncPollRecords) {
      for (const poll of transcript.asyncPollRecords) log.recordAsyncPoll(poll)
    }
    return log
  }

  /** Construct an immutable `HostFactLog` from host-recorded `ScriptProofExchange` items. */
  static fromScriptExchanges(
    exchanges: readonly ScriptProofExchange[],
    oobEvents?: readonly ReceiptOobEvent[],
    options?: HostFactLogOptions,
  ): HostFactLog {
    const log = new HostFactLog(options)
    exchanges.forEach((ex, index) => {
      log.recordExchange({
        seq: typeof ex.seq === 'number' && Number.isFinite(ex.seq) ? ex.seq : index + 1,
        exchangeId: ex.exchangeId,
        ...(ex.op ? { op: ex.op } : {}),
        method: ex.method,
        origin: ex.origin,
        pathAndQuery: ex.pathAndQuery,
        status: ex.status,
        requestHeaders: ex.requestHeaders ?? null,
        rawRequestBody: ex.requestBody ?? null,
        responseHeaders: ex.responseHeaders ?? null,
        rawResponseBody: ex.body ?? null,
        actor: ex.personaHandle ?? null,
        actorRoleLabel: ex.actorRoleLabel ?? null,
        ambientAuth: ex.ambientAuth,
        ...(ex.sessionSameSite !== undefined ? { sameSite: ex.sessionSameSite } : {}),
        ...(ex.credentialPlacement ? { credentialPlacement: ex.credentialPlacement } : {}),
        ...(ex.wireCredentialProvenance ? { wireCredentialProvenance: ex.wireCredentialProvenance } : {}),
        ...(ex.raceBatchId !== undefined ? { raceBatchId: ex.raceBatchId } : {}),
        ...(ex.hostExpressionChallenge ? { hostExpressionChallenge: ex.hostExpressionChallenge } : {}),
        ...(ex.hostTimingChallenge ? { hostTimingChallenge: ex.hostTimingChallenge } : {}),
        ...(ex.hostBooleanPair ? { hostBooleanPair: ex.hostBooleanPair } : {}),
        ...(ex.hostRedirectCanaryHost !== undefined ? { hostRedirectCanaryHost: ex.hostRedirectCanaryHost } : {}),
        durationMs: ex.durationMs ?? 0,
        ...(ex.startedAt !== undefined ? { startedAt: ex.startedAt } : {}),
        ...(ex.endedAt !== undefined ? { endedAt: ex.endedAt } : {}),
        ...(ex.sessionRole !== undefined ? { sessionRole: ex.sessionRole } : {}),
        ...(ex.sessionId !== undefined
          ? { sessionId: ex.sessionId }
          : ex.wireCredentialProvenance?.session
            ? { sessionId: ex.wireCredentialProvenance.session }
            : {}),
        ...(ex.consumedCapabilityId !== undefined ? { consumedCapabilityId: ex.consumedCapabilityId } : {}),
        ...(ex.consumedCapabilities ? { consumedCapabilities: ex.consumedCapabilities } : {}),
        ...(ex.artifact !== undefined ? { artifact: ex.artifact } : {}),
      })
    })
    for (const ev of oobEvents ?? []) log.recordOobEvent(ev)
    return log
  }

  /** Construct an immutable `HostFactLog` from a Layer-3 `TranscriptStore` + optional host transcript/raw bodies. */
  static fromTranscriptStore(
    store: TranscriptStore,
    opts?: {
      rawRequestBodies?: ReadonlyMap<string, string>
      rawResponseBodies?: ReadonlyMap<string, string>
      hostTranscript?: HostSignedTranscript | null
      sanitizer?: EgressSanitizer
      runId?: string
    },
  ): HostFactLog {
    const effRunId = opts?.runId ?? opts?.hostTranscript?.runId ?? store.runId
    const log = new HostFactLog({ sanitizer: opts?.sanitizer, ...(effRunId ? { runId: effRunId } : {}) })
    const hostEntriesById = new Map((opts?.hostTranscript?.entries ?? []).map(e => [e.exchangeId, e]))
    for (const record of store.list() as readonly VerifyTranscriptRecord[]) {
      const hostEntry = hostEntriesById.get(record.exchangeId)
      const req = record.request
      const rawResp = opts?.rawResponseBodies?.get(record.exchangeId)
        ?? hostEntry?.step.body
        ?? (hostEntry?.step.json !== undefined ? JSON.stringify(hostEntry.step.json) : undefined)
        ?? store.body(record.exchangeId)
        ?? null
      const rawReq = opts?.rawRequestBodies?.get(record.exchangeId)
        ?? store.requestBody?.(record.exchangeId)
        ?? (hostEntry?.step.requestJson !== undefined
          ? (typeof hostEntry.step.requestJson === 'string'
            ? hostEntry.step.requestJson
            : JSON.stringify(hostEntry.step.requestJson))
          : parseBodyFromCarrierText(hostEntry?.carrierText, hostEntry?.step.requestHeaders, rawResp))
      const reqExtra = req as (typeof req & {
        kernelPathAndQuery?: string
        rawPathAndQuery?: string
        kernelHeaders?: Record<string, string>
        rawHeaders?: Record<string, string>
        raceBatchId?: string | null
        credentialPlacement?: HostCredentialPlacement
        wireCredentialProvenance?: WireCredentialProvenance
        sessionId?: string | null
      }) | undefined
      const artExtra = record.artifact as (typeof record.artifact & {
        subscriptionId?: string
        canaryId?: string
        callbackId?: string
        receivedAtMs?: number
        hostSignature?: string
        callbackSignature?: string
      }) | undefined
      const kernelPathAndQuery = reqExtra?.kernelPathAndQuery
        ?? reqExtra?.rawPathAndQuery
        ?? req?.pathAndQuery
        ?? hostEntry?.step.pathAndQuery
        ?? hostEntry?.step.route
        ?? '/'
      const kernelHeaders = reqExtra?.kernelHeaders
        ?? reqExtra?.rawHeaders
        ?? req?.headers
        ?? hostEntry?.step.requestHeaders
        ?? null
      const kernelCarrierText = hostEntry?.carrierText && !hasVaultScrubbedToken(hostEntry.carrierText)
        ? hostEntry.carrierText
        : undefined
      const rawActorPrivilege = req?.actorPrivilege !== undefined ? req.actorPrivilege : (hostEntry?.actorPrivilege !== undefined ? hostEntry.actorPrivilege : (hostEntry?.step.actor.role ?? undefined))
      const rawActorTenant = req?.actorTenant !== undefined ? req.actorTenant : (hostEntry?.actorTenant !== undefined ? hostEntry.actorTenant : (hostEntry?.step.actor.tenant ?? undefined))
      log.recordExchange({
        seq: record.seq, exchangeId: record.exchangeId, op: record.op,
        method: req?.method ?? hostEntry?.step.method ?? (record.op === 'oob' ? 'OOB' : 'GET'),
        origin: req?.origin ?? hostEntry?.origin ?? '', pathAndQuery: kernelPathAndQuery,
        status: record.response?.status ?? hostEntry?.step.status ?? null,
        requestHeaders: kernelHeaders, rawRequestBody: rawReq,
        responseHeaders: record.response?.headers ?? hostEntry?.step.responseHeaders ?? null, rawResponseBody: rawResp,
        actor: req?.personaHandle ?? hostEntry?.actorPersona ?? hostEntry?.step.actor.handle ?? null,
        ...(rawActorPrivilege !== undefined ? { actorPrivilege: rawActorPrivilege } : {}),
        actorRoleLabel: req?.actorRoleLabel ?? hostEntry?.actorRoleLabel ?? null,
        ...(rawActorTenant !== undefined ? { actorTenant: rawActorTenant } : {}),
        ambientAuth: hostEntry?.step.actor.auth,
        ...(hostEntry?.step.actor.sameSite !== null && hostEntry?.step.actor.sameSite !== undefined
          ? { sameSite: hostEntry.step.actor.sameSite }
          : {}),
        ...(reqExtra?.credentialPlacement ?? hostEntry?.credentialPlacement
          ? { credentialPlacement: reqExtra?.credentialPlacement ?? hostEntry?.credentialPlacement }
          : {}),
        ...(reqExtra?.wireCredentialProvenance ?? hostEntry?.wireCredentialProvenance
          ? { wireCredentialProvenance: reqExtra?.wireCredentialProvenance ?? hostEntry?.wireCredentialProvenance }
          : {}),
        ...(reqExtra?.raceBatchId ?? hostEntry?.raceBatchId !== undefined
          ? { raceBatchId: reqExtra?.raceBatchId ?? hostEntry?.raceBatchId }
          : {}),
        ...(hostEntry?.hostExpressionChallenge ?? record.hostExpressionChallenge ? { hostExpressionChallenge: hostEntry?.hostExpressionChallenge ?? record.hostExpressionChallenge } : {}),
        ...(hostEntry?.hostTimingChallenge ?? record.hostTimingStamp ? { hostTimingChallenge: hostEntry?.hostTimingChallenge ?? record.hostTimingStamp } : {}),
        ...(hostEntry?.hostBooleanPair ?? record.hostBooleanPair ? { hostBooleanPair: hostEntry?.hostBooleanPair ?? record.hostBooleanPair } : {}),
        ...((hostEntry?.hostRedirectCanaryHost ?? record.hostRedirectHost ?? record.hostRedirectCanary?.host) !== undefined ? { hostRedirectCanaryHost: hostEntry?.hostRedirectCanaryHost ?? record.hostRedirectHost ?? record.hostRedirectCanary?.host } : {}),
        ...(hostEntry?.hostRedirectCanary ?? record.hostRedirectCanary ? { hostRedirectCanary: hostEntry?.hostRedirectCanary ?? record.hostRedirectCanary } : {}),
        durationMs: record.durationMs,
        startedAt: record.startedAt,
        endedAt: record.startedAt + Math.max(0, record.durationMs),
        timestampMs: hostEntry?.timestampMs ?? record.startedAt,
        arm: hostEntry?.step.arm,
        ...(hostEntry?.armProvenance ? { armProvenance: hostEntry.armProvenance } : {}),
        sessionRole: req?.sessionRole ?? null,
        ...((reqExtra?.sessionId ?? hostEntry?.sessionId ?? reqExtra?.wireCredentialProvenance?.session ?? hostEntry?.wireCredentialProvenance?.session) !== undefined
          ? { sessionId: reqExtra?.sessionId ?? hostEntry?.sessionId ?? reqExtra?.wireCredentialProvenance?.session ?? hostEntry?.wireCredentialProvenance?.session ?? null }
          : {}),
        ...(hostEntry?.evidenceRole ? { evidenceRole: hostEntry.evidenceRole } : {}),
        ...(req?.consumedCapabilityId !== undefined ? { consumedCapabilityId: req.consumedCapabilityId } : {}),
        ...(hostEntry?.consumedCapabilities
          ? { consumedCapabilities: hostEntry.consumedCapabilities }
          : req?.consumedCapabilityId
            ? { consumedCapabilities: [req.consumedCapabilityId] }
            : {}),
        ...(hostEntry?.emittedCapabilities
          ? { emittedCapabilities: hostEntry.emittedCapabilities }
          : record.op === 'capability' && typeof record.artifact?.capabilityHandle === 'string' && record.artifact.capabilityHandle
            ? { emittedCapabilities: [record.artifact.capabilityHandle] }
            : {}),
        ...(hostEntry?.observedResponseDigests ? { observedResponseDigests: hostEntry.observedResponseDigests } : {}),
        ...(hostEntry?.injectedRequestDigests ? { injectedRequestDigests: hostEntry.injectedRequestDigests } : {}),
        ...(hostEntry?.cryptoAttestations ? { cryptoAttestations: hostEntry.cryptoAttestations } : {}),
        ...(hostEntry?.entityId ? { entityId: hostEntry.entityId } : {}),
        ...(hostEntry?.correlationIds ? { correlationIds: hostEntry.correlationIds } : {}),
        ...(hostEntry?.cleanSession !== undefined ? { cleanSession: hostEntry.cleanSession } : {}),
        ...(hostEntry?.replayAttempt ? { replayAttempt: hostEntry.replayAttempt } : {}),
        ...(hostEntry?.hostSignature ? { hostSignature: hostEntry.hostSignature } : {}),
        ...(kernelCarrierText ? { carrierText: kernelCarrierText } : {}),
        ...(record.artifact
          ? {
              artifact: {
                kind: record.artifact.kind,
                token: record.artifact.token,
                url: record.artifact.url,
                dnsHost: record.artifact.dnsHost,
                hit: record.artifact.hit,
                ...(artExtra?.subscriptionId ? { subscriptionId: artExtra.subscriptionId } : {}),
                ...(artExtra?.canaryId ? { canaryId: artExtra.canaryId } : {}),
                ...(artExtra?.callbackId ? { callbackId: artExtra.callbackId } : {}),
                ...(artExtra?.receivedAtMs !== undefined ? { receivedAtMs: artExtra.receivedAtMs } : {}),
                ...(artExtra?.hostSignature ? { hostSignature: artExtra.hostSignature } : {}),
                ...(artExtra?.callbackSignature ? { callbackSignature: artExtra.callbackSignature } : {}),
              },
            }
          : {}),
      })
      if (hostEntry?.hostSignature && !log.signedEntries.has(record.exchangeId)) {
        log.signedEntries.set(record.exchangeId, freezeHostEntry(hostEntry))
      }
    }
    for (const oob of opts?.hostTranscript?.oobEvents ?? []) log.recordOobEvent(oob)
    for (const tr of opts?.hostTranscript?.browserTraces ?? []) log.recordBrowserTrace(tr)
    for (const poll of opts?.hostTranscript?.asyncPollRecords ?? []) log.recordAsyncPoll(poll)
    return log
  }

  /** Record a brokered HTTP exchange + its originating request directly into this log. */
  recordBrokerExchange(
    exchangeId: string,
    request: Pick<BrokerHttpRequest, 'origin' | 'method' | 'pathAndQuery' | 'headers' | 'body' | 'persona' | 'session'>,
    exchange: BrokerExchangeResult,
    meta?: {
      arm?: ImpactStep['arm']
      armProvenance?: ArmProvenance
      actorRoleLabel?: string | null
      actorRole?: RoleName | null
      actorPrivilege?: RoleName | null
      actorTenant?: string | null
      evidenceRole?: string
      startedAt?: number
    },
  ): Readonly<HostExchangeFact> {
    return this.recordExchange({
      exchangeId,
      op: 'http',
      method: exchange.method || request.method,
      origin: exchange.origin || request.origin,
      pathAndQuery: exchange.pathAndQuery || request.pathAndQuery,
      status: exchange.status,
      requestHeaders: { ...(request.headers ?? {}), ...(exchange.reqHeaders ?? {}) },
      rawRequestBody: request.body ?? null,
      responseHeaders: exchange.respHeaders ?? null,
      rawResponseBody: exchange.body,
      actor: exchange.personaHandle ?? request.persona ?? null,
      ...(meta?.actorPrivilege !== undefined ? { actorPrivilege: meta.actorPrivilege } : {}),
      ...(meta?.actorRole !== undefined ? { actorRole: meta.actorRole } : {}),
      ...(meta?.actorRoleLabel !== undefined ? { actorRoleLabel: meta.actorRoleLabel } : {}),
      ...(meta?.actorTenant !== undefined ? { actorTenant: meta.actorTenant } : {}),
      durationMs: exchange.durationMs,
      ...(meta?.startedAt !== undefined ? { startedAt: meta.startedAt, endedAt: meta.startedAt + exchange.durationMs } : {}),
      ...(meta?.arm ? { arm: meta.arm } : {}),
      ...(meta?.armProvenance ? { armProvenance: meta.armProvenance } : {}),
      ...(meta?.evidenceRole ? { evidenceRole: meta.evidenceRole } : {}),
      ...(request.session ? { sessionId: request.session } : {}),
      ...(exchange.wireCredentialProvenance ? { wireCredentialProvenance: exchange.wireCredentialProvenance } : {}),
      ...(exchange.secretMatches?.length
        ? { secretMatches: exchange.secretMatches.slice(0, 16).map(m => m.sha256Prefix) }
        : {}),
    })
  }
}
