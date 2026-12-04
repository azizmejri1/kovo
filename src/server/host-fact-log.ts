/**
 * HostFactLog — Dual-Plane Immutable Host Custody Log (Option 2, Move 1).
 *
 * Plane 1 (Host Kernel Truth): every brokered HTTP/HTTP2/race exchange, OOB callback, browser
 * trace, and async poll is stored once as a frozen `HostExchangeFact` carrying pre-redaction
 * payloads, monotonic host `seq`, and host-resolved actor/tenant/auth/SameSite metadata.
 * Plane 2 (Worker Egress View): worker views (`buildWorkerView`) are derived lazily through
 * `EgressSanitizer` without ever mutating the host fact plane.
 */
import type { EgressChannel, EgressSanitizer } from './boundary/egress/sanitizer.ts'
import type { ArmProvenance } from './evidence-provenance.ts'
export type { ArmProvenance } from './evidence-provenance.ts'
import { resolvePersonaIdentity, type AmbientAuth, type ImpactStep, type RoleName } from './oracle-invariants.ts'
import type { BrokerExchangeResult, BrokerHttpRequest, WireCredentialProvenance } from './boundary/transport/broker.ts'
export type { WireCredentialProvenance } from './boundary/transport/broker.ts'
import { sha256Hex, signHostRecord } from './kernel/invariants/crypto-forgery.ts'
import type {
  HostAsyncPollRecord, HostBrowserTrace, HostCryptoAttestation,
  HostOobEvent, HostSignedTranscript, HostTranscriptEntry,
} from './composite-receipt.ts'
import type {
  HostMintedExpressionChallenge, HostMintedRedirectCanary, HostMintedTimingChallenge,
  HostStampedBooleanPair, ReceiptBrowserTrace, ReceiptOobEvent,
  ReceiptTranscript, ReceiptTranscriptEntry, ScriptProofExchange,
} from './proof-receipt.ts'
import type { TranscriptStore, VerifyTranscriptRecord } from './verify-claims.ts'

declare module './proof-receipt.ts' {
  interface ReceiptTranscriptEntry {
    /** H-14: Broker-observed non-secret wire credential provenance (header/cookie names & auth sources). */
    wireCredentialProvenance?: Readonly<WireCredentialProvenance>
  }
}

const BEARER_RE = /^bearer\s+/i
const PROTO_KEYS: ReadonlySet<string> = new Set(['__proto__', 'constructor', 'prototype'])

function omitUndefined<T extends object>(obj: T): T {
  return Object.fromEntries(
    Object.entries(obj).filter(([k, v]) => v !== undefined && !PROTO_KEYS.has(k)),
  ) as T
}

function pickKeys<T extends object, K extends keyof T>(
  src: T | null | undefined,
  keys: readonly K[],
): Partial<Pick<T, K>> {
  const out: Partial<Pick<T, K>> = {}
  if (!src) return out
  for (const k of keys) {
    if (Object.hasOwn(src, k) && src[k] !== undefined && !PROTO_KEYS.has(String(k))) out[k] = src[k]
  }
  return out
}

const freezeCompact = <T extends object>(obj: T): Readonly<T> => Object.freeze(omitUndefined(obj))
const freezeShallow = <T extends object>(v: T | null | undefined): Readonly<T> | undefined => (v ? Object.freeze({ ...v }) : undefined)
const freezeStringList = (values: readonly string[] | undefined): readonly string[] | undefined => (values ? Object.freeze([...values]) : undefined)
const freezeArr = <T>(values: readonly T[] | undefined): T[] => Object.freeze([...(values ?? [])]) as T[]
const cloneList = (values: readonly string[] | undefined): string[] | undefined => (values ? [...values] : undefined)
const cloneValues = <T extends object>(items: Iterable<T>): T[] => [...items].map(v => ({ ...v }))
const resolveEntrySessionId = (
  sessionId: string | null | undefined,
  wire?: WireCredentialProvenance,
): string | null | undefined => (sessionId !== undefined ? sessionId : (wire?.session || undefined))
const stringifyJsonOrRaw = (value: unknown): string | null =>
  value === undefined ? null : (typeof value === 'string' ? value : JSON.stringify(value))
const seqOrIndex = (seq: number | undefined, index: number): number =>
  typeof seq === 'number' && Number.isFinite(seq) ? seq : index + 1

function dedupNonEmpty(values: Iterable<string | null | undefined>): string[] {
  const out: string[] = []
  const seen = new Set<string>()
  for (const v of values) {
    if (v && !seen.has(v)) { seen.add(v); out.push(v) }
  }
  return out
}

function addTrimmedTokens(
  target: Set<string>,
  values: readonly string[] | undefined,
  opts?: { lower?: boolean; exclude?: ReadonlySet<string> },
): void {
  if (!values) return
  for (const raw of values) {
    if (typeof raw !== 'string') continue
    const token = opts?.lower ? raw.trim().toLowerCase() : raw.trim()
    if (token && !opts?.exclude?.has(token)) target.add(token)
  }
}

/**
 * R2-C-9 / R3-C-3: Redacted placeholder pattern (vault-scrubbed `[redacted:cap:...]` OR bare
 * `[redacted]` / `[redacted:...`) that MUST NEVER appear in an injection/markup kernel request plane.
 */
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
  if (hasVaultScrubbedToken(input.pathAndQuery) || hasVaultScrubbedToken(input.rawRequestBody) || hasVaultScrubbedToken(input.carrierText)) {
    return true
  }
  if (input.requestHeaders && typeof input.requestHeaders === 'object') {
    for (const [k, v] of Object.entries(input.requestHeaders)) {
      if (hasVaultScrubbedToken(k)) return true
      if (Array.isArray(v) ? v.some(hasVaultScrubbedToken) : hasVaultScrubbedToken(v)) return true
    }
  }
  return false
}

export function stepHasRedactedRequestPlane(
  step: Pick<ImpactStep, 'pathAndQuery' | 'route' | 'requestHeaders' | 'requestJson' | 'requestBody'>,
): boolean {
  return hasVaultScrubbedRequestPlane({
    pathAndQuery: step.pathAndQuery ?? step.route ?? null,
    requestHeaders: step.requestHeaders ?? null,
    rawRequestBody: stringifyJsonOrRaw(step.requestJson) ?? step.requestBody ?? null,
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
    const idTag = input.exchangeId ? ` for exchange "${input.exchangeId}"` : ''
    throw new Error(
      `${context}: kernel request plane${idTag} contains a vault-scrubbed/redacted placeholder ([redacted...]); `
      + 'kernel truth must remain pre-redaction.',
    )
  }
}

/** C-5: Reserved host-owned evidence roles that workers MUST NOT supply directly. */
export const RESERVED_EVIDENCE_ROLES: ReadonlySet<string> = new Set([
  'baseline_read', 'pre_read', 'baseline_balance', 'balance_before', 'pre_burst_read',
  'post_read', 'post_burst_read', 'after_read', 'balance_after',
  'serial_pre_read', 'serial_baseline_read', 'serial_before_read', 'serial_post_read',
  'serial_after_read', 'serial_read', 'serial_balance_after',
  'post_chain_readback', 'host_capability_op', 'host_crypto_op',
])

const RESERVED_BURST_OR_SERIAL_ROLE_RE =
  /^(?:(?:burst|race_burst|concurrent)(?:[_-].*)?|serial(?:_(?:control|mutation|probe|step|request|debit))?(?:_\d+)?)$/i

export function isReservedEvidenceRole(role: string | null | undefined): boolean {
  if (typeof role !== 'string') return false
  const normalized = role.trim().toLowerCase()
  return normalized.length > 0 && (RESERVED_EVIDENCE_ROLES.has(normalized) || RESERVED_BURST_OR_SERIAL_ROLE_RE.test(normalized))
}

/** H-13: Host-only wire credential placement provenance. */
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

interface HostExchangeCommonFields {
  op?: string
  actorRoleLabel?: string | null
  credentialPlacement?: HostCredentialPlacement
  raceBatchId?: string | null
  hostRedirectCanary?: HostMintedRedirectCanary
  startedAt?: number
  endedAt?: number
  timestampMs?: number
  arm?: ImpactStep['arm']
  armProvenance?: ArmProvenance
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

export interface HostExchangeFact extends Readonly<HostExchangeCommonFields> {
  readonly seq: number
  readonly exchangeId: string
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
  readonly actorTenant: string | null
  readonly ambientAuth: AmbientAuth
  readonly sameSite: string | null
  /** H-14: Broker-observed wire credential provenance (header/cookie names & auth sources, never secret values). */
  readonly wireCredentialProvenance?: Readonly<WireCredentialProvenance>
  readonly setCookieSameSiteByName?: Readonly<Record<string, string | null>>
  readonly requestPlaneVaultScrubbed?: boolean
  readonly hostExpressionChallenge?: HostMintedExpressionChallenge
  readonly hostTimingChallenge?: HostMintedTimingChallenge
  readonly hostBooleanPair?: HostStampedBooleanPair
  readonly hostRedirectCanaryHost?: string | null
  readonly oobCallbacks: readonly HostOobCallbackFact[]
  readonly durationMs: number
}

export interface HostExchangeFactInput extends HostExchangeCommonFields {
  seq?: number
  exchangeId: string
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
  actorTenant?: string | null
  ambientAuth?: AmbientAuth
  sameSite?: string | null
  wireCredentialProvenance?: WireCredentialProvenance
  hostExpressionChallenge?: HostMintedExpressionChallenge
  hostTimingChallenge?: HostMintedTimingChallenge
  hostBooleanPair?: HostStampedBooleanPair
  hostRedirectCanaryHost?: string | null
  oobCallbacks?: readonly HostOobCallbackFact[]
  durationMs?: number
}

export interface WorkerExchangeView extends Pick<
  HostExchangeFact,
  | 'seq' | 'exchangeId' | 'op' | 'method' | 'url' | 'origin' | 'pathAndQuery'
  | 'status' | 'requestHeaders' | 'responseHeaders' | 'actor' | 'actorRole' | 'actorTenant' | 'durationMs'
> {
  readonly requestBody: string | null
  readonly responseBody: string | null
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

const COMMON_EXCHANGE_KEYS = [
  'credentialPlacement', 'wireCredentialProvenance', 'raceBatchId', 'hostExpressionChallenge',
  'hostTimingChallenge', 'hostBooleanPair', 'hostRedirectCanaryHost', 'startedAt', 'endedAt',
  'consumedCapabilityId',
] as const

const FACT_SCALAR_KEYS = [
  'actorRoleLabel', 'raceBatchId', 'hostRedirectCanaryHost', 'startedAt', 'endedAt', 'timestampMs',
  'arm', 'sessionRole', 'evidenceRole', 'consumedCapabilityId', 'entityId', 'cleanSession',
  'replayAttempt', 'hostSignature',
] as const

const BASE_ENTRY_KEYS = [...COMMON_EXCHANGE_KEYS, 'sessionId', 'hostRedirectCanary', 'armProvenance'] as const

const HOST_ENTRY_SCALAR_KEYS = [
  'actorRoleLabel', 'actorPrivilege', 'entityId', 'cleanSession', 'replayAttempt', 'hostSignature',
] as const

const TRANSCRIPT_PASSTHROUGH_KEYS = [
  ...COMMON_EXCHANGE_KEYS, 'hostRedirectCanary', 'timestampMs', 'armProvenance',
  'consumedCapabilities', 'emittedCapabilities', 'observedResponseDigests', 'injectedRequestDigests',
  'cryptoAttestations', 'entityId', 'correlationIds', 'cleanSession', 'replayAttempt',
  'hostSignature', 'carrierText',
] as const

const SCRIPT_EXCHANGE_KEYS = [...COMMON_EXCHANGE_KEYS, 'sessionRole', 'consumedCapabilities', 'artifact'] as const

const STORE_HOST_ENTRY_KEYS = [
  'armProvenance', 'observedResponseDigests', 'injectedRequestDigests', 'cryptoAttestations',
  'correlationIds', 'cleanSession',
] as const

const BROKER_META_KEYS = [
  'actorPrivilege', 'actorRole', 'actorRoleLabel', 'actorTenant', 'startedAt', 'armProvenance',
] as const

function freezeWireCredentialProvenance(
  prov: WireCredentialProvenance | undefined,
): Readonly<WireCredentialProvenance> | undefined {
  if (!prov) return undefined
  return Object.freeze({
    authenticated: Boolean(prov.authenticated),
    source: prov.source,
    sources: freezeArr(prov.sources) as WireCredentialProvenance['sources'],
    personaHandle: prov.personaHandle ?? null,
    session: prov.session ?? null,
    headerNames: freezeArr(prov.headerNames),
    cookieNames: freezeArr(prov.cookieNames),
    vaultCookieNames: freezeArr(prov.vaultCookieNames),
    jarCookieNames: freezeArr(prov.jarCookieNames),
    vaultHeaderNames: freezeArr(prov.vaultHeaderNames),
    callerAuthHeaderNames: freezeArr(prov.callerAuthHeaderNames),
    authMutated: Boolean(prov.authMutated),
  })
}

function headerValues(
  headers: Readonly<Record<string, string>> | null | undefined,
  name: string,
): string[] {
  if (!headers || typeof headers !== 'object') return []
  const wanted = name.toLowerCase()
  const out: string[] = []
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() !== wanted) continue
    if (typeof v === 'string' && v.length > 0) out.push(v)
    else if (Array.isArray(v)) {
      for (const item of v) if (typeof item === 'string' && item.length > 0) out.push(item)
    }
  }
  return out
}

function freezeHeaderMap(headers: Readonly<Record<string, string>> | null | undefined): Readonly<Record<string, string>> {
  const entries: [string, string][] = []
  if (headers && typeof headers === 'object') {
    for (const [k, v] of Object.entries(headers)) {
      if (typeof v === 'string' && !PROTO_KEYS.has(k)) entries.push([k, v])
    }
  }
  return Object.freeze(Object.fromEntries(entries))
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

interface SideChannelLists {
  readonly emittedCapabilities?: readonly string[]
  readonly observedValueDigests?: readonly string[]
  readonly correlationIds?: readonly string[]
  readonly sinks?: readonly string[]
}

function freezeSideChannel<T extends object>(item: T): Readonly<T> {
  const s = item as T & SideChannelLists
  return freezeCompact({
    ...item,
    ...(s.sinks ? { sinks: freezeStringList(s.sinks) } : {}),
    emittedCapabilities: freezeStringList(s.emittedCapabilities),
    observedValueDigests: freezeStringList(s.observedValueDigests),
    correlationIds: freezeStringList(s.correlationIds),
  }) as Readonly<T>
}

function normalizeOriginKey(origin: string): string {
  try {
    return new URL(origin).origin.toLowerCase()
  } catch {
    return origin.trim().toLowerCase()
  }
}

const AUTH_COOKIE_NAME_RE =
  /(?:^|[._-])(?:sid|sess|session|sessionid|auth|token|jwt|access|identity|connect\.sid|jsessionid|phpsessid|asp\.net_sessionid)(?:$|[._-])/i
const NON_AUTH_COOKIE_NAME_RE =
  /^(?:theme|locale|lang|tz|timezone|prefs?|ab_?test|ga|_ga|_gid|csrftoken|csrf[_-]?token|xsrf[_-]?token|_csrf)$/i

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

function pickAuthenticatingCookieName(cookieNames: readonly string[], explicitName?: string | null): string | null {
  if (explicitName && explicitName.trim()) return explicitName.trim()
  if (cookieNames.length === 0) return null
  return cookieNames.find(n => AUTH_COOKIE_NAME_RE.test(n))
    ?? cookieNames.find(n => !NON_AUTH_COOKIE_NAME_RE.test(n))
    ?? cookieNames[0]
    ?? null
}

/**
 * H-13: Parse every cookie entry from a `Set-Cookie` header into a lowercase cookie-name ->
 * normalized SameSite (`'Strict' | 'Lax' | 'None' | null`) map without splitting `Expires=` dates.
 */
export function parseSetCookieSameSiteMap(
  headers: Readonly<Record<string, string>> | null | undefined,
): Record<string, string | null> {
  const map: Record<string, string | null> = {}
  const rawValues = headerValues(headers, 'set-cookie').filter(v => v.trim().length > 0)
  if (rawValues.length === 0) return map
  // Split multiple Set-Cookie entries joined by `\n` or `, ` (never breaking `Expires=Mon, 01 Jan ...`).
  for (const raw of rawValues) {
    for (const line of raw.split(/\r?\n/)) {
      for (const part of line.split(/,\s*(?=[!#$%&'*+\-.^_`|~0-9A-Za-z]+=)/)) {
        const entry = part.trim()
        if (!entry) continue
        const firstSemi = entry.indexOf(';')
        const nameVal = firstSemi >= 0 ? entry.slice(0, firstSemi) : entry
        const eq = nameVal.indexOf('=')
        if (eq <= 0) continue
        const cookieName = nameVal.slice(0, eq).trim().toLowerCase()
        if (!cookieName || PROTO_KEYS.has(cookieName)) continue
        const attrs = firstSemi >= 0 ? entry.slice(firstSemi + 1) : ''
        const m = /(?:^|;)\s*samesite\s*=\s*(strict|lax|none)\b/i.exec(attrs)
        if (!m?.[1]) {
          map[cookieName] = null
        } else {
          const lower = m[1].toLowerCase()
          map[cookieName] = lower === 'strict' ? 'Strict' : lower === 'lax' ? 'Lax' : 'None'
        }
      }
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
  const authVals = headerValues(headers, 'authorization')
  const hasApiKey = headerValues(headers, 'x-api-key').length > 0
  const hasAuthToken = headerValues(headers, 'x-auth-token').length > 0
  const hasProxyAuth = headerValues(headers, 'proxy-authorization').length > 0
  const cookieVals = headerValues(headers, 'cookie')
  const cookieHeader = cookieVals.length > 0 ? cookieVals.join('; ') : null
  const cookieNamesFromHeader = parseCookieHeaderNames(cookieHeader)
  const capTargets = explicit?.capabilityTargets ? [...new Set(explicit.capabilityTargets)] : []
  const capAuthInjected = explicit?.capabilityAuthInjected === true
    || capTargets.some(t => t === 'bearer' || t === 'cookie' || t === 'header')
    || Boolean(cookieHeader && CAPABILITY_INJECTED_COOKIE_RE.test(cookieHeader))

  // R3-H-5: ALWAYS derive wire auth headers from signed `wireCredentialProvenance` whenever present
  // (never disable wire provenance simply because a `Cookie` header exists on the request!).
  const authHeaderSet = new Set<string>()
  const hdrOpts = { lower: true, exclude: NON_AUTH_PLACEMENT_HEADERS }
  addTrimmedTokens(authHeaderSet, explicit?.wireAuthHeaders, hdrOpts)
  addTrimmedTokens(authHeaderSet, explicit?.headerNames, hdrOpts)
  if (wireProvenance) {
    addTrimmedTokens(authHeaderSet, wireProvenance.headerNames, hdrOpts)
    addTrimmedTokens(authHeaderSet, wireProvenance.vaultHeaderNames, hdrOpts)
    addTrimmedTokens(authHeaderSet, wireProvenance.callerAuthHeaderNames, hdrOpts)
  }
  if (authVals.length > 0) authHeaderSet.add('authorization')
  if (hasApiKey) authHeaderSet.add('x-api-key')
  if (hasAuthToken) authHeaderSet.add('x-auth-token')
  if (hasProxyAuth) authHeaderSet.add('proxy-authorization')
  const headerNames = [...authHeaderSet].sort()

  // R3-H-5: Bind host cookie names strictly to persona-vault / session-jar cookies — NEVER
  // worker-chosen capability cookie names or arbitrary unverified wire cookie names.
  const vaultCookieSet = new Set<string>()
  const jarCookieSet = new Set<string>()
  if (!capAuthInjected) {
    addTrimmedTokens(vaultCookieSet, explicit?.vaultCookieNames)
    if (!explicit?.basePersonaDropped) addTrimmedTokens(vaultCookieSet, wireProvenance?.vaultCookieNames)
  }
  addTrimmedTokens(jarCookieSet, explicit?.jarCookieNames)
  addTrimmedTokens(jarCookieSet, wireProvenance?.jarCookieNames)
  const vaultCookieNames = [...vaultCookieSet].sort()
  let hostBoundCookies = [...new Set([...vaultCookieNames, ...jarCookieSet])].sort()
  // Legacy / direct unit-test fallback ONLY when neither explicit placement nor wireProvenance is
  // present and the Cookie header is not a capability injection marker.
  if (hostBoundCookies.length === 0 && !explicit && !wireProvenance && !capAuthInjected && cookieNamesFromHeader.length > 0) {
    hostBoundCookies = [...cookieNamesFromHeader]
  }

  const hasBearer = explicit?.personaAuthKind === 'bearer'
    || capTargets.includes('bearer')
    || authVals.some(v => BEARER_RE.test(v))
  const hasHeaderAuth = explicit?.personaAuthKind === 'header'
    || capTargets.includes('header')
    || hasApiKey || hasAuthToken || hasProxyAuth
    || authVals.some(v => !BEARER_RE.test(v))
    || headerNames.some(h => h !== 'authorization' || !hasBearer)
  const hasCookie = explicit?.personaAuthKind === 'cookie'
    || capTargets.includes('cookie')
    || hostBoundCookies.length > 0
    || (wireProvenance?.cookieNames?.length ?? 0) > 0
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

  const frozenHeaderNames = headerNames.length > 0 ? Object.freeze(headerNames) : undefined
  const rawSources = wireProvenance?.sources?.length ? wireProvenance.sources : explicit?.authSources
  return freezeCompact({
    personaAuthKind,
    capabilityTargets: capTargets.length > 0 ? Object.freeze(capTargets) : undefined,
    jarCookieNames: hostBoundCookies.length > 0 ? Object.freeze(hostBoundCookies) : undefined,
    vaultCookieNames: vaultCookieNames.length > 0 || explicit?.vaultCookieNames !== undefined
      ? Object.freeze(vaultCookieNames)
      : undefined,
    headerNames: frozenHeaderNames,
    wireAuthHeaders: frozenHeaderNames,
    authenticatingCookieName,
    mixed,
    authSources: rawSources?.length ? Object.freeze([...rawSources]) : undefined,
    capabilityAuthInjected: capAuthInjected ? true : undefined,
    basePersonaDropped: explicit?.basePersonaDropped ? true : undefined,
  })
}

export function deriveAmbientAuthFromHeaders(
  headers: Readonly<Record<string, string>> | null | undefined,
  explicit?: AmbientAuth,
  placement?: HostCredentialPlacement,
): AmbientAuth {
  const authVals = headerValues(headers, 'authorization')
  if (placement) {
    // H-13 / R3-H-5: Mixed auth (e.g. bearer persona + junk cookie capability) MUST NEVER classify as `cookie`.
    if (placement.mixed) {
      if (placement.personaAuthKind === 'bearer' || placement.capabilityTargets?.includes('bearer') || explicit === 'bearer') return 'bearer'
      return authVals.some(v => BEARER_RE.test(v)) ? 'bearer' : 'header'
    }
    if (placement.personaAuthKind === 'bearer' || placement.capabilityTargets?.includes('bearer')) return 'bearer'
    if (placement.personaAuthKind === 'header' || placement.capabilityTargets?.includes('header')) {
      return explicit === 'bearer' ? 'bearer' : 'header'
    }
    if (placement.personaAuthKind === 'cookie') return 'cookie'
  }
  if (headers) {
    if (authVals.length > 0) return authVals.some(v => BEARER_RE.test(v)) ? 'bearer' : 'header'
    if (headerValues(headers, 'x-api-key').length > 0 || headerValues(headers, 'x-auth-token').length > 0) return 'header'
    if (headerValues(headers, 'cookie').length > 0) return 'cookie'
  }
  return explicit && explicit !== 'unknown' ? explicit : 'unknown'
}

const lookupBoundSameSite = (
  map: Readonly<Record<string, string | null>> | undefined,
  key: string,
): string | null => (map && Object.hasOwn(map, key) ? (map[key] ?? 'Lax') : null)

/**
 * H-13 / R3-H-5: Extract SameSite strictly bound to `authenticatingCookieName`.
 * Drops the legacy unbound fallback that grabbed the first `SameSite=` token anywhere in `Set-Cookie`.
 */
export function extractSameSiteFromHeaders(
  headers: Readonly<Record<string, string>> | null | undefined,
  authenticatingCookieName?: string | null,
): string | null {
  if (!authenticatingCookieName || !authenticatingCookieName.trim()) return null
  return lookupBoundSameSite(parseSetCookieSameSiteMap(headers), authenticatingCookieName.trim().toLowerCase())
}

function isBoundSameSiteCandidate(
  targetRawOrigin: string | null | undefined,
  targetActor: string | null,
  targetSession: string | null,
  candRawOrigin: string | null | undefined,
  candActor: string | null,
  candSession: string | null,
): boolean {
  const targetOrigin = targetRawOrigin ? normalizeOriginKey(targetRawOrigin) : ''
  const candOrigin = candRawOrigin ? normalizeOriginKey(candRawOrigin) : ''
  if ((targetRawOrigin && !targetOrigin) || (candRawOrigin && !candOrigin)) return false
  if (targetOrigin && candOrigin && candOrigin !== targetOrigin) return false
  return Boolean((targetSession && candSession && targetSession === candSession) || (targetActor && candActor && targetActor === candActor))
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
  const authCookie = placement.authenticatingCookieName?.trim().toLowerCase() ?? null
  if (!rec || placement.mixed || ambientAuth !== 'cookie' || !authCookie) {
    return { placement, ambientAuth, sameSite: null }
  }
  const direct = extractSameSiteFromHeaders(rec.response?.headers, authCookie)
  if (direct) return { placement, ambientAuth, sameSite: direct }
  if (boundRecords && boundRecords.length > 0) {
    const targetActor = req?.personaHandle ?? null
    const targetSession = req?.sessionId ?? req?.wireCredentialProvenance?.session ?? null
    for (const candidateRaw of boundRecords) {
      const cand = candidateRaw as RecordWithPlacement | undefined
      if (!cand || cand.exchangeId === rec.exchangeId) continue
      const candSession = cand.request?.sessionId ?? cand.request?.wireCredentialProvenance?.session ?? null
      if (!isBoundSameSiteCandidate(req?.origin, targetActor, targetSession, cand.request?.origin, cand.request?.personaHandle ?? null, candSession)) {
        continue
      }
      const found = extractSameSiteFromHeaders(cand.response?.headers, authCookie)
      if (found) return { placement, ambientAuth, sameSite: found }
    }
  }
  return { placement, ambientAuth, sameSite: null }
}

function safeJsonParse(raw: string | null | undefined): unknown {
  if (typeof raw !== 'string' || !raw.trim()) return undefined
  try { return JSON.parse(raw) } catch { return undefined }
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
    const trimmedCarrier = carrierText.trimEnd()
    for (const suffix of [respTrim, respTrim.slice(0, 32 * 1024)]) {
      if (!suffix || !trimmedCarrier.endsWith(suffix)) continue
      return bodyFrom(trimmedCarrier.slice(0, -suffix.length).trimEnd())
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
  return Object.freeze({ arm, provenance: explicitProvenance ?? (explicitArm ? 'host_assigned' : 'worker_selected') })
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

function recordOnce<T extends { readonly id: string }>(map: Map<string, T>, frozen: T): Readonly<T> {
  if (!map.has(frozen.id)) map.set(frozen.id, frozen)
  return map.get(frozen.id)!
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

  get size(): number { return this.exchanges.size }

  /** R2-C-9: Assert that recorded kernel request-plane fields never contain vault-scrubbed `[redacted:cap:...]` tokens. */
  assertKernelRequestPlaneClean(exchangeId?: string): void {
    if (exchangeId) {
      const fact = this.exchanges.get(exchangeId)
      if (fact) assertCleanKernelRequestPlane(fact, 'HostFactLog')
      return
    }
    for (const fact of this.exchanges.values()) assertCleanKernelRequestPlane(fact, 'HostFactLog')
  }

  /** Record one immutable host-observed exchange. Duplicate exchangeIds are rejected (append-only). */
  recordExchange(input: HostExchangeFactInput): Readonly<HostExchangeFact> {
    const existing = this.exchanges.get(input.exchangeId)
    if (existing) return existing
    const seq = typeof input.seq === 'number' && Number.isFinite(input.seq)
      ? (this.nextSeq = Math.max(this.nextSeq, input.seq), input.seq)
      : ++this.nextSeq

    const requestHeaders = freezeHeaderMap(input.requestHeaders)
    const responseHeaders = freezeHeaderMap(input.responseHeaders)
    const rawRequestBody = input.rawRequestBody != null ? String(input.rawRequestBody) : null
    const rawResponseBody = input.rawResponseBody != null ? String(input.rawResponseBody) : null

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
    const actorTenant: string | null = actor?.startsWith('cap:')
      ? (input.actorTenant ?? null)
      : primaryIdentity.tenant ?? (!hasExplicitTenant && actorHasLabelSyntax ? actorIdentity?.tenant ?? null : null)

    const wireCredentialProvenance = freezeWireCredentialProvenance(input.wireCredentialProvenance)
    const credentialPlacement = deriveCredentialPlacement(requestHeaders, input.credentialPlacement, wireCredentialProvenance)
    const ambientAuth = deriveAmbientAuthFromHeaders(requestHeaders, input.ambientAuth, credentialPlacement)
    const resolvedSessionId = input.sessionId ?? wireCredentialProvenance?.session ?? (input.sessionId === null ? null : undefined)
    const setCookieMap = parseSetCookieSameSiteMap(responseHeaders)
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
    const requestPlaneVaultScrubbed = hasVaultScrubbedRequestPlane({ pathAndQuery, requestHeaders, rawRequestBody, carrierText })
    if (this.assertCleanRequestPlane && requestPlaneVaultScrubbed) {
      assertCleanKernelRequestPlane(
        { exchangeId: input.exchangeId, pathAndQuery, requestHeaders, rawRequestBody, carrierText },
        'HostFactLog.recordExchange',
      )
    }

    const oobCallbacks = Object.freeze((input.oobCallbacks ?? []).map(freezeSideChannel))
    for (const cb of oobCallbacks) recordOnce(this.oobEvents, cb)

    const fact: HostExchangeFact = freezeCompact({
      ...pickKeys(input, FACT_SCALAR_KEYS),
      seq,
      exchangeId: input.exchangeId,
      op: input.op || undefined,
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
      actorPrivilege: primaryIdentity.source === 'typed' && actorRole !== null ? actorRole : undefined,
      actorTenant,
      ambientAuth,
      sameSite,
      credentialPlacement,
      wireCredentialProvenance,
      setCookieSameSiteByName: Object.keys(setCookieMap).length > 0 ? Object.freeze(setCookieMap) : undefined,
      requestPlaneVaultScrubbed: requestPlaneVaultScrubbed ? true : undefined,
      hostExpressionChallenge: freezeShallow(input.hostExpressionChallenge),
      hostTimingChallenge: freezeShallow(input.hostTimingChallenge),
      hostBooleanPair: freezeShallow(input.hostBooleanPair),
      hostRedirectCanary: freezeShallow(input.hostRedirectCanary),
      oobCallbacks,
      durationMs: Math.max(0, Number.isFinite(input.durationMs ?? 0) ? (input.durationMs ?? 0) : 0),
      armProvenance: resolveCanonicalArmWithProvenance(input.sessionRole, input.arm, input.armProvenance).provenance,
      sessionId: resolvedSessionId,
      consumedCapabilities: freezeStringList(input.consumedCapabilities),
      emittedCapabilities: freezeStringList(input.emittedCapabilities),
      observedResponseDigests: freezeStringList(input.observedResponseDigests),
      injectedRequestDigests: freezeStringList(input.injectedRequestDigests),
      cryptoAttestations: input.cryptoAttestations
        ? Object.freeze(input.cryptoAttestations.map(a => Object.freeze({ ...a })))
        : undefined,
      correlationIds: freezeStringList(input.correlationIds),
      carrierText,
      secretMatches: freezeStringList(input.secretMatches),
      artifact: input.artifact === undefined ? undefined : (input.artifact ? Object.freeze({ ...input.artifact }) : null),
    })
    this.exchanges.set(fact.exchangeId, fact)
    if (this.signingKey && !fact.hostSignature) {
      const unsignedEntry = this.projectFactToHostEntry(fact)
      const hostSignature = signHostRecord(unsignedEntry, this.signingKey)
      const signedFact: HostExchangeFact = Object.freeze({ ...fact, hostSignature })
      this.exchanges.set(signedFact.exchangeId, signedFact)
      this.signedEntries.set(signedFact.exchangeId, freezeHostEntry({ ...unsignedEntry, hostSignature }))
      return signedFact
    }
    return fact
  }

  recordOobEvent(event: HostOobCallbackFact | ReceiptOobEvent | HostOobEvent): Readonly<HostOobCallbackFact> {
    return recordOnce(this.oobEvents, freezeSideChannel(event))
  }

  recordBrowserTrace(trace: ReceiptBrowserTrace | HostBrowserTrace): Readonly<HostBrowserTrace> {
    return recordOnce(this.browserTraces, freezeSideChannel(trace as HostBrowserTrace))
  }

  recordAsyncPoll(poll: HostAsyncPollRecord): Readonly<HostAsyncPollRecord> {
    return recordOnce(this.asyncPolls, freezeSideChannel(poll))
  }

  private rememberSignedEntry(entry: HostTranscriptEntry | undefined): void {
    if (entry?.hostSignature && !this.signedEntries.has(entry.exchangeId)) {
      this.signedEntries.set(entry.exchangeId, freezeHostEntry(entry))
    }
  }

  private recordSideChannels(src: {
    oobEvents?: readonly (HostOobCallbackFact | ReceiptOobEvent | HostOobEvent)[]
    browserTraces?: readonly (ReceiptBrowserTrace | HostBrowserTrace)[]
    asyncPollRecords?: readonly HostAsyncPollRecord[]
  } | null | undefined): void {
    if (!src) return
    for (const oob of src.oobEvents ?? []) this.recordOobEvent(oob)
    for (const tr of src.browserTraces ?? []) this.recordBrowserTrace(tr)
    for (const poll of src.asyncPollRecords ?? []) this.recordAsyncPoll(poll)
  }

  /** Strictly read-only lookup of an immutable host fact. */
  getExchange(id: string): Readonly<HostExchangeFact> | undefined { return this.exchanges.get(id) }

  /** Host-authoritative capability emission/consumption summary for Auto-DAG causal inference. */
  getExchangeCapabilityFlow(id: string): HostExchangeCapabilityFlow | undefined {
    const fact = this.exchanges.get(id)
    if (!fact) return undefined
    const emitted = dedupNonEmpty([
      ...(fact.emittedCapabilities ?? []),
      ...(fact.cryptoAttestations ?? []).map(att => att.derivedCapabilityId),
    ])
    const consumed = dedupNonEmpty([
      ...(fact.consumedCapabilities ?? []),
      fact.consumedCapabilityId,
      fact.actor?.startsWith('cap:') ? fact.actor : undefined,
    ])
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

  getOobEvent(id: string): Readonly<HostOobCallbackFact> | undefined { return this.oobEvents.get(id) }
  getBrowserTrace(id: string): Readonly<HostBrowserTrace> | undefined { return this.browserTraces.get(id) }
  getAsyncPoll(id: string): Readonly<HostAsyncPollRecord> | undefined { return this.asyncPolls.get(id) }
  listOobEvents(): readonly Readonly<HostOobCallbackFact>[] { return [...this.oobEvents.values()] }
  listBrowserTraces(): readonly Readonly<HostBrowserTrace>[] { return [...this.browserTraces.values()] }
  listAsyncPolls(): readonly Readonly<HostAsyncPollRecord>[] { return [...this.asyncPolls.values()] }

  /**
   * Return exchanges strictly sorted by host monotonic `seq` (with `startedAt` / `timestampMs`
   * tie-breaker). Worker-supplied ID ordering is NEVER trusted.
   */
  orderedExchanges(ids?: readonly string[]): readonly Readonly<HostExchangeFact>[] {
    const list: HostExchangeFact[] = []
    if (ids) {
      for (const id of dedupNonEmpty(ids)) {
        const fact = this.exchanges.get(id)
        if (fact) list.push(fact)
      }
    } else {
      list.push(...this.exchanges.values())
    }
    list.sort((a, b) => (a.seq !== b.seq ? a.seq - b.seq : (a.startedAt ?? a.timestampMs ?? 0) - (b.startedAt ?? b.timestampMs ?? 0)))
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
    if (!fact || fact.credentialPlacement?.mixed || fact.ambientAuth !== 'cookie') return null
    const authCookie = fact.credentialPlacement?.authenticatingCookieName?.trim().toLowerCase() ?? null
    if (!authCookie) return 'Lax'
    const direct = lookupBoundSameSite(fact.setCookieSameSiteByName, authCookie)
    if (direct) return direct
    for (const item of this.orderedExchanges()) {
      if (!isBoundSameSiteCandidate(fact.origin, fact.actor, fact.sessionId ?? null, item.origin, item.actor, item.sessionId ?? null)) {
        continue
      }
      const found = lookupBoundSameSite(item.setCookieSameSiteByName, authCookie)
      if (found) return found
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
    return freezeCompact({
      seq: fact.seq,
      exchangeId: fact.exchangeId,
      op: fact.op || undefined,
      method: fact.method,
      url: sanitizer.redactText(fact.url, channel),
      origin: fact.origin,
      pathAndQuery: sanitizer.redactText(fact.pathAndQuery, channel),
      status: fact.status,
      requestHeaders: Object.freeze(sanitizer.sanitizeHttpHeaders({ ...fact.requestHeaders }, channel)),
      requestBody: fact.rawRequestBody !== null ? sanitizer.redactText(fact.rawRequestBody, channel) : null,
      responseHeaders: Object.freeze(sanitizer.sanitizeHttpHeaders({ ...fact.responseHeaders }, channel)),
      responseBody: fact.rawResponseBody !== null ? sanitizer.redactText(fact.rawResponseBody, channel) : null,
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
    const json = safeJsonParse(fact.rawResponseBody)
    const requestJson = fact.rawRequestBody !== null ? (safeJsonParse(fact.rawRequestBody) ?? fact.rawRequestBody) : undefined
    const evidenceRole = overrides?.evidenceRole ?? fact.evidenceRole
    return omitUndefined({
      id: fact.exchangeId,
      origin: fact.origin || undefined,
      arm: resolveCanonicalArm(fact.sessionRole, overrides?.arm ?? fact.arm),
      method: fact.method,
      route: (fact.pathAndQuery || '/').split('?')[0] || '/',
      pathAndQuery: fact.pathAndQuery || '/',
      status: fact.status,
      actor: {
        handle: fact.actor,
        role: fact.actorRole,
        tenant: fact.actorTenant,
        auth: fact.ambientAuth,
        sameSite: this.resolveSameSite(exchangeId),
      },
      json,
      body: fact.rawResponseBody !== null ? fact.rawResponseBody : undefined,
      requestJson,
      requestHeaders: Object.keys(fact.requestHeaders).length > 0 ? { ...fact.requestHeaders } : undefined,
      responseHeaders: Object.keys(fact.responseHeaders).length > 0 ? { ...fact.responseHeaders } : undefined,
      secretMatches: fact.secretMatches && fact.secretMatches.length > 0 ? [...fact.secretMatches] : undefined,
      evidenceRole: evidenceRole || undefined,
      durationMs: fact.durationMs,
      startedAt: fact.startedAt,
      endedAt: fact.endedAt,
    })
  }

  private projectBaseEntry(
    fact: HostExchangeFact,
    overrides: { arm?: ImpactStep['arm']; evidenceRole?: string } | undefined,
    fallbackCapId: boolean,
  ): ReceiptTranscriptEntry {
    const evidenceRole = overrides?.evidenceRole ?? fact.evidenceRole ?? fact.sessionRole ?? undefined
    const step = this.toImpactStep(fact.exchangeId, omitUndefined({ arm: overrides?.arm, evidenceRole: evidenceRole || undefined }))!
    const consumedCapabilities = fallbackCapId
      ? (fact.consumedCapabilities?.length ? [...fact.consumedCapabilities] : fact.consumedCapabilityId ? [fact.consumedCapabilityId] : undefined)
      : cloneList(fact.consumedCapabilities)
    return omitUndefined({
      ...pickKeys(fact, BASE_ENTRY_KEYS),
      exchangeId: fact.exchangeId,
      step,
      durationMs: fact.durationMs,
      op: fact.op || undefined,
      seq: fact.seq,
      origin: fact.origin || undefined,
      consumedCapabilities,
      carrierText: fact.carrierText || undefined,
      evidenceRole: evidenceRole || undefined,
      requestPlaneVaultScrubbed: fact.requestPlaneVaultScrubbed ? true : undefined,
    })
  }

  /** Project the host log onto a `ReceiptTranscript` ordered by host `seq`. */
  toReceiptTranscript(options?: {
    armOverrides?: ReadonlyMap<string, ImpactStep['arm']>
    evidenceRoleOverrides?: ReadonlyMap<string, string>
  }): ReceiptTranscript {
    const entries = this.orderedExchanges().map(fact => this.projectBaseEntry(
      fact,
      { arm: options?.armOverrides?.get(fact.exchangeId), evidenceRole: options?.evidenceRoleOverrides?.get(fact.exchangeId) },
      false,
    ))
    return omitUndefined({
      entries,
      oobEvents: cloneValues(this.oobEvents.values()),
      browserTraces: cloneValues(this.browserTraces.values()),
      runId: this.runId || undefined,
    })
  }

  private projectFactToHostEntry(
    fact: HostExchangeFact,
    overrides?: { arm?: ImpactStep['arm']; evidenceRole?: string },
  ): HostTranscriptEntry {
    const observedResponseDigests = fact.observedResponseDigests?.length
      ? [...fact.observedResponseDigests]
      : fact.rawResponseBody !== null
        ? [sha256Hex(fact.rawResponseBody)]
        : undefined
    return omitUndefined({
      ...this.projectBaseEntry(fact, overrides, true),
      ...pickKeys(fact, HOST_ENTRY_SCALAR_KEYS),
      timestampMs: fact.timestampMs ?? fact.startedAt ?? fact.seq,
      actorPersona: fact.actor,
      actorTenant: fact.actorTenant !== null ? fact.actorTenant : undefined,
      emittedCapabilities: cloneList(fact.emittedCapabilities),
      observedResponseDigests,
      injectedRequestDigests: cloneList(fact.injectedRequestDigests),
      cryptoAttestations: fact.cryptoAttestations?.map(a => ({ ...a })),
      correlationIds: cloneList(fact.correlationIds),
    })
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
      const entry = this.projectFactToHostEntry(fact, omitUndefined({ arm: armOverride, evidenceRole: roleOverride }))
      return effectiveSigningKey && !entry.hostSignature
        ? { ...entry, hostSignature: signHostRecord(entry, effectiveSigningKey) }
        : entry
    })
    return omitUndefined({
      entries,
      oobEvents: cloneValues(this.oobEvents.values()),
      browserTraces: cloneValues(this.browserTraces.values()),
      asyncPollRecords: cloneValues(this.asyncPolls.values()),
      runId: this.runId || undefined,
    })
  }

  /** Construct an immutable `HostFactLog` from a `ReceiptTranscript` or `HostSignedTranscript`. */
  static fromTranscript(
    transcript: ReceiptTranscript | HostSignedTranscript,
    options?: HostFactLogOptions,
  ): HostFactLog {
    const runId = options?.runId ?? transcript.runId
    const log = new HostFactLog(omitUndefined({ ...options, runId: runId || undefined }))
    ;(transcript.entries ?? []).forEach((rawEntry, index) => {
      const entry = rawEntry as HostTranscriptEntry
      const step = entry.step
      const rawResp = typeof step.body === 'string' ? step.body : stringifyJsonOrRaw(step.json)
      const rawReq = step.requestJson !== undefined
        ? stringifyJsonOrRaw(step.requestJson)
        : parseBodyFromCarrierText(entry.carrierText, step.requestHeaders ?? null, rawResp)
      const hasActorPriv = entry.actorPrivilege !== undefined
      log.recordExchange(omitUndefined({
        ...pickKeys(entry, TRANSCRIPT_PASSTHROUGH_KEYS),
        seq: seqOrIndex(entry.seq, index),
        exchangeId: entry.exchangeId,
        op: entry.op || undefined,
        method: step.method,
        origin: entry.origin ?? '',
        pathAndQuery: step.pathAndQuery ?? step.route ?? '/',
        status: step.status,
        requestHeaders: step.requestHeaders ?? null,
        rawRequestBody: rawReq,
        responseHeaders: step.responseHeaders ?? null,
        rawResponseBody: rawResp,
        actor: entry.actorPersona !== undefined ? entry.actorPersona : (step.actor.handle ?? null),
        actorPrivilege: hasActorPriv ? entry.actorPrivilege : undefined,
        actorRole: !hasActorPriv ? step.actor.role : undefined,
        actorRoleLabel: entry.actorRoleLabel ?? null,
        actorTenant: entry.actorTenant !== undefined ? entry.actorTenant : step.actor.tenant,
        ambientAuth: step.actor.auth,
        sameSite: step.actor.sameSite ?? undefined,
        durationMs: entry.durationMs ?? step.durationMs ?? 0,
        arm: step.arm,
        evidenceRole: (entry.evidenceRole ?? step.evidenceRole) || undefined,
        sessionId: resolveEntrySessionId(entry.sessionId, entry.wireCredentialProvenance),
        secretMatches: step.secretMatches,
      }))
      log.rememberSignedEntry(entry)
    })
    log.recordSideChannels(transcript)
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
      log.recordExchange(omitUndefined({
        ...pickKeys(ex, SCRIPT_EXCHANGE_KEYS),
        seq: seqOrIndex(ex.seq, index),
        exchangeId: ex.exchangeId,
        op: ex.op || undefined,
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
        sameSite: ex.sessionSameSite,
        durationMs: ex.durationMs ?? 0,
        sessionId: resolveEntrySessionId(ex.sessionId, ex.wireCredentialProvenance),
      }))
    })
    log.recordSideChannels({ oobEvents })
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
    const log = new HostFactLog(omitUndefined({ sanitizer: opts?.sanitizer, runId: effRunId || undefined }))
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
          ? stringifyJsonOrRaw(hostEntry.step.requestJson)
          : parseBodyFromCarrierText(hostEntry?.carrierText, hostEntry?.step.requestHeaders, rawResp))
      const reqExtra = req as (typeof req & {
        kernelPathAndQuery?: string; rawPathAndQuery?: string
        kernelHeaders?: Record<string, string>; rawHeaders?: Record<string, string>
        raceBatchId?: string | null; credentialPlacement?: HostCredentialPlacement
        wireCredentialProvenance?: WireCredentialProvenance; sessionId?: string | null
      }) | undefined
      const artExtra = record.artifact as (typeof record.artifact & {
        subscriptionId?: string; canaryId?: string; callbackId?: string
        receivedAtMs?: number; hostSignature?: string; callbackSignature?: string
      }) | undefined
      const kernelPathAndQuery = reqExtra?.kernelPathAndQuery ?? reqExtra?.rawPathAndQuery
        ?? req?.pathAndQuery ?? hostEntry?.step.pathAndQuery ?? hostEntry?.step.route ?? '/'
      const kernelHeaders = reqExtra?.kernelHeaders ?? reqExtra?.rawHeaders
        ?? req?.headers ?? hostEntry?.step.requestHeaders ?? null
      const rawActorPrivilege = req?.actorPrivilege !== undefined
        ? req.actorPrivilege
        : hostEntry?.actorPrivilege !== undefined ? hostEntry.actorPrivilege : (hostEntry?.step.actor.role ?? undefined)
      const rawActorTenant = req?.actorTenant !== undefined
        ? req.actorTenant
        : hostEntry?.actorTenant !== undefined ? hostEntry.actorTenant : (hostEntry?.step.actor.tenant ?? undefined)
      const capHandle = record.op === 'capability' && typeof record.artifact?.capabilityHandle === 'string'
        ? record.artifact.capabilityHandle : ''
      const artifact = record.artifact
        ? {
            kind: record.artifact.kind,
            token: record.artifact.token,
            url: record.artifact.url,
            dnsHost: record.artifact.dnsHost,
            hit: record.artifact.hit,
            ...omitUndefined({
              subscriptionId: artExtra?.subscriptionId || undefined,
              canaryId: artExtra?.canaryId || undefined,
              callbackId: artExtra?.callbackId || undefined,
              receivedAtMs: artExtra?.receivedAtMs,
              hostSignature: artExtra?.hostSignature || undefined,
              callbackSignature: artExtra?.callbackSignature || undefined,
            }),
          }
        : undefined
      log.recordExchange(omitUndefined({
        ...pickKeys(hostEntry, STORE_HOST_ENTRY_KEYS),
        seq: record.seq,
        exchangeId: record.exchangeId,
        op: record.op,
        method: req?.method ?? hostEntry?.step.method ?? (record.op === 'oob' ? 'OOB' : 'GET'),
        origin: req?.origin ?? hostEntry?.origin ?? '',
        pathAndQuery: kernelPathAndQuery,
        status: record.response?.status ?? hostEntry?.step.status ?? null,
        requestHeaders: kernelHeaders,
        rawRequestBody: rawReq,
        responseHeaders: record.response?.headers ?? hostEntry?.step.responseHeaders ?? null,
        rawResponseBody: rawResp,
        actor: req?.personaHandle ?? hostEntry?.actorPersona ?? hostEntry?.step.actor.handle ?? null,
        actorPrivilege: rawActorPrivilege,
        actorRoleLabel: req?.actorRoleLabel ?? hostEntry?.actorRoleLabel ?? null,
        actorTenant: rawActorTenant,
        ambientAuth: hostEntry?.step.actor.auth,
        sameSite: hostEntry?.step.actor.sameSite ?? undefined,
        credentialPlacement: reqExtra?.credentialPlacement ?? hostEntry?.credentialPlacement,
        wireCredentialProvenance: reqExtra?.wireCredentialProvenance ?? hostEntry?.wireCredentialProvenance,
        raceBatchId: reqExtra?.raceBatchId ?? hostEntry?.raceBatchId,
        hostExpressionChallenge: hostEntry?.hostExpressionChallenge ?? record.hostExpressionChallenge,
        hostTimingChallenge: hostEntry?.hostTimingChallenge ?? record.hostTimingStamp,
        hostBooleanPair: hostEntry?.hostBooleanPair ?? record.hostBooleanPair,
        hostRedirectCanaryHost: hostEntry?.hostRedirectCanaryHost ?? record.hostRedirectHost ?? record.hostRedirectCanary?.host,
        hostRedirectCanary: hostEntry?.hostRedirectCanary ?? record.hostRedirectCanary,
        durationMs: record.durationMs,
        startedAt: record.startedAt,
        endedAt: record.startedAt + Math.max(0, record.durationMs),
        timestampMs: hostEntry?.timestampMs ?? record.startedAt,
        arm: hostEntry?.step.arm,
        sessionRole: req?.sessionRole ?? null,
        sessionId: reqExtra?.sessionId ?? hostEntry?.sessionId
          ?? reqExtra?.wireCredentialProvenance?.session ?? hostEntry?.wireCredentialProvenance?.session,
        evidenceRole: hostEntry?.evidenceRole || undefined,
        consumedCapabilityId: req?.consumedCapabilityId,
        consumedCapabilities: hostEntry?.consumedCapabilities
          ?? (req?.consumedCapabilityId ? [req.consumedCapabilityId] : undefined),
        emittedCapabilities: hostEntry?.emittedCapabilities ?? (capHandle ? [capHandle] : undefined),
        entityId: hostEntry?.entityId || undefined,
        replayAttempt: hostEntry?.replayAttempt || undefined,
        hostSignature: hostEntry?.hostSignature || undefined,
        carrierText: hostEntry?.carrierText && !hasVaultScrubbedToken(hostEntry.carrierText) ? hostEntry.carrierText : undefined,
        artifact,
      }))
      log.rememberSignedEntry(hostEntry)
    }
    log.recordSideChannels(opts?.hostTranscript)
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
    return this.recordExchange(omitUndefined({
      ...pickKeys(meta, BROKER_META_KEYS),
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
      durationMs: exchange.durationMs,
      endedAt: meta?.startedAt !== undefined ? meta.startedAt + exchange.durationMs : undefined,
      arm: meta?.arm || undefined,
      evidenceRole: meta?.evidenceRole || undefined,
      sessionId: request.session || undefined,
      wireCredentialProvenance: exchange.wireCredentialProvenance,
      secretMatches: exchange.secretMatches?.length
        ? exchange.secretMatches.slice(0, 16).map(m => m.sha256Prefix)
        : undefined,
    }))
  }
}
