/**
 * Verify-layer auth support: host-derived wire auth placement stamp (R3-H-5), derived capability
 * argument parsing, persona auth-kind resolution, and `authMutation` RPC argument validation.
 * Split out of `verify-support.ts` (which re-exports every symbol here unchanged).
 */
import type { WireCredentialProvenance } from '../../boundary/transport/broker.ts'
import {
  isDerivedCapabilityHandle,
  type InjectCapabilityTarget,
} from '../../boundary/custody/derived.ts'
import type { HostCredentialPlacement } from '../../host-fact-log.ts'
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'

// ---------------------------------------------------------------------------
// R3-H-5: Explicit host-derived wire auth placement stamp
// ---------------------------------------------------------------------------

/**
 * Authoritative host-derived wire credential placement stamped directly from host injection
 * and broker wire provenance (R3-H-5), extending `HostCredentialPlacement` for Stream 4b.
 */
export interface HostAuthPlacement extends HostCredentialPlacement {
  readonly wireAuthHeaders?: readonly string[]
  readonly vaultCookieNames?: readonly string[]
  readonly authSources?: readonly string[]
  readonly capabilityAuthInjected?: boolean
  readonly basePersonaDropped?: boolean
}

const NON_AUTH_WIRE_HEADERS = new Set(['cookie', 'x-csrf-token', 'x-xsrf-token'])
const AUTH_COOKIE_PICK_RE =
  /(?:^|[._-])(?:sid|sess|session|sessionid|auth|token|jwt|access|identity|connect\.sid|jsessionid|phpsessid|asp\.net_sessionid)(?:$|[._-])/i
const COSMETIC_COOKIE_PICK_RE =
  /^(?:theme|locale|lang|tz|timezone|prefs?|ab_?test|ga|_ga|_gid|csrftoken|csrf[_-]?token|xsrf[_-]?token|_csrf)$/i

function pickHostVaultCookieName(names: readonly string[]): string | null {
  if (names.length === 0) return null
  return (
    names.find(n => AUTH_COOKIE_PICK_RE.test(n)) ??
    names.find(n => !COSMETIC_COOKIE_PICK_RE.test(n)) ??
    names[0] ??
    null
  )
}

/**
 * Build an explicit, authoritative `HostAuthPlacement` directly from host injection state and
 * broker-observed `WireCredentialProvenance` (never fooled by worker-named capability cookies).
 */
export function buildHostAuthPlacement(input: {
  wireProvenance?: WireCredentialProvenance
  injectedAuthHeaders?: Readonly<Record<string, string>>
  capabilityTargets?: readonly ('cookie' | 'bearer' | 'header' | 'query' | 'body')[]
  basePersonaAuthKind?: 'cookie' | 'bearer' | 'header' | 'none' | null
  basePersonaDropped?: boolean
  requestHeaders?: Readonly<Record<string, string>> | null
}): HostAuthPlacement {
  const wp = input.wireProvenance
  const capTargets = [...new Set(input.capabilityTargets ?? [])]
  const capAuthInjected = Boolean(
    (input.injectedAuthHeaders && Object.keys(input.injectedAuthHeaders).length > 0) ||
    capTargets.some(t => t === 'bearer' || t === 'cookie' || t === 'header'),
  )
  const wireAuthSet = new Set<string>()
  for (const h of [
    ...(wp?.headerNames ?? []),
    ...(wp?.vaultHeaderNames ?? []),
    ...(wp?.callerAuthHeaderNames ?? []),
  ]) {
    const lower = h.toLowerCase()
    if (!NON_AUTH_WIRE_HEADERS.has(lower)) wireAuthSet.add(lower)
  }
  for (const k of Object.keys(input.injectedAuthHeaders ?? {})) {
    const lower = k.toLowerCase()
    if (!NON_AUTH_WIRE_HEADERS.has(lower)) wireAuthSet.add(lower)
  }
  for (const [k, v] of Object.entries(input.requestHeaders ?? {})) {
    const lower = k.toLowerCase()
    if (
      v &&
      (lower === 'authorization' ||
        lower === 'x-api-key' ||
        lower === 'x-auth-token' ||
        lower === 'proxy-authorization')
    ) {
      wireAuthSet.add(lower)
    }
  }
  const wireAuthHeaders = [...wireAuthSet].sort()

  // Only host persona-vault cookies (never worker-named capability cookies) populate vaultCookieNames.
  const vaultCookieNames = capAuthInjected ? [] : [...new Set(wp?.vaultCookieNames ?? [])].sort()
  const jarCookieNames = [...new Set(wp?.jarCookieNames ?? [])].sort()
  const hostBoundCookies = [...new Set([...vaultCookieNames, ...jarCookieNames])].sort()

  const injectedAuthVal = Object.entries(input.injectedAuthHeaders ?? {}).find(([k]) =>
    /^authorization$/i.test(k),
  )?.[1]
  const reqAuthVal = Object.entries(input.requestHeaders ?? {}).find(([k]) =>
    /^authorization$/i.test(k),
  )?.[1]
  const activeBaseKind = input.basePersonaDropped ? null : (input.basePersonaAuthKind ?? null)

  const hasBearer =
    activeBaseKind === 'bearer' ||
    capTargets.includes('bearer') ||
    Boolean(injectedAuthVal && /^bearer\s+/i.test(injectedAuthVal)) ||
    Boolean(reqAuthVal && /^bearer\s+/i.test(reqAuthVal))
  const hasHeaderAuth =
    activeBaseKind === 'header' ||
    capTargets.includes('header') ||
    wireAuthHeaders.some(h => h !== 'authorization' || !hasBearer)
  const hasCookie =
    (wp?.cookieNames.length ?? 0) > 0 ||
    (wp?.vaultCookieNames.length ?? 0) > 0 ||
    jarCookieNames.length > 0 ||
    capTargets.includes('cookie') ||
    Object.keys(input.injectedAuthHeaders ?? {}).some(k => /^cookie$/i.test(k)) ||
    Boolean(
      !wp &&
      Object.entries(input.requestHeaders ?? {}).some(
        ([k, v]) => /^cookie$/i.test(k) && v.length > 0,
      ),
    )

  const mixed = (hasBearer || hasHeaderAuth) && hasCookie
  const personaAuthKind: HostAuthPlacement['personaAuthKind'] = hasBearer
    ? 'bearer'
    : hasHeaderAuth
      ? 'header'
      : hasCookie
        ? 'cookie'
        : 'none'
  const authenticatingCookieName =
    hasCookie && !mixed ? pickHostVaultCookieName(hostBoundCookies) : null

  return Object.freeze({
    personaAuthKind,
    mixed,
    ...(capTargets.length > 0 ? { capabilityTargets: Object.freeze(capTargets) } : {}),
    ...(hostBoundCookies.length > 0 ? { jarCookieNames: Object.freeze(hostBoundCookies) } : {}),
    vaultCookieNames: Object.freeze(vaultCookieNames),
    ...(wireAuthHeaders.length > 0
      ? {
          headerNames: Object.freeze(wireAuthHeaders),
          wireAuthHeaders: Object.freeze(wireAuthHeaders),
        }
      : {}),
    authenticatingCookieName,
    ...(wp?.sources?.length ? { authSources: Object.freeze([...wp.sources]) } : {}),
    ...(capAuthInjected ? { capabilityAuthInjected: true } : {}),
    ...(input.basePersonaDropped ? { basePersonaDropped: true } : {}),
  })
}

export interface ParsedCapabilityArg {
  handle: string
  target?: InjectCapabilityTarget
  headerName?: string
  cookieName?: string
  queryParam?: string
}

const INJECT_CAPABILITY_TARGETS = new Set<InjectCapabilityTarget>([
  'bearer',
  'header',
  'cookie',
  'url',
])
const CAPABILITY_OBJECT_HANDLE_KEYS = [
  'handle',
  'derivedHandle',
  'cap_id',
  'capabilityHandle',
  'capability',
  'sealedHandle',
  'capId',
  'capabilityId',
] as const

export function parseCapabilityArg(args: Record<string, unknown>): ParsedCapabilityArg | null {
  const raw = args.capability
  if (raw === undefined || raw === null) return null
  let targetRaw = args.capabilityTarget ?? args.capability_target
  let headerNameRaw = args.capabilityHeaderName ?? args.capability_header_name
  let cookieNameRaw = args.capabilityCookieName ?? args.capability_cookie_name
  let queryParamRaw = args.capabilityQueryParam ?? args.capability_query_param
  let handle = ''
  if (typeof raw === 'string') {
    handle = raw.trim()
  } else {
    const obj =
      raw && typeof raw === 'object' && !Array.isArray(raw)
        ? (raw as Record<string, unknown>)
        : null
    const aliasVals = obj
      ? CAPABILITY_OBJECT_HANDLE_KEYS.map(k => obj[k]).filter(v => v !== undefined && v !== null)
      : []
    const trimmedHandles = aliasVals.every(
      (v): v is string => typeof v === 'string' && v.trim().length > 0,
    )
      ? [...new Set(aliasVals.map(v => v.trim()))]
      : []
    if (!obj || aliasVals.length === 0 || trimmedHandles.length !== 1)
      throw new Error(
        'capability must be a handle string or { handle, target?, headerName?, cookieName?, queryParam? }.',
      )
    handle = trimmedHandles[0]!
    targetRaw = obj.target ?? targetRaw
    headerNameRaw = obj.headerName ?? obj.header_name ?? headerNameRaw
    cookieNameRaw = obj.cookieName ?? obj.cookie_name ?? cookieNameRaw
    queryParamRaw = obj.queryParam ?? obj.query_param ?? queryParamRaw
  }
  if (!isDerivedCapabilityHandle(handle))
    throw new Error(`Invalid derived capability handle "${handle}".`)
  let target: InjectCapabilityTarget | undefined
  if (targetRaw !== undefined) {
    if (
      typeof targetRaw !== 'string' ||
      !INJECT_CAPABILITY_TARGETS.has(targetRaw as InjectCapabilityTarget)
    )
      throw new Error(`Unsupported capability target "${String(targetRaw)}".`)
    target = targetRaw as InjectCapabilityTarget
  }
  return {
    handle,
    ...(target ? { target } : {}),
    ...(typeof headerNameRaw === 'string' && headerNameRaw.trim()
      ? { headerName: headerNameRaw.trim() }
      : {}),
    ...(typeof cookieNameRaw === 'string' && cookieNameRaw.trim()
      ? { cookieName: cookieNameRaw.trim() }
      : {}),
    ...(typeof queryParamRaw === 'string' && queryParamRaw.trim()
      ? { queryParam: queryParamRaw.trim() }
      : {}),
  }
}

export function resolvePersonaAuthKind(
  persona: ResolvedPersona | undefined,
): 'cookie' | 'bearer' | 'header' | 'none' | null {
  if (!persona) return null
  if (persona.authKind === 'bearer' || persona.session?.headerType === 'bearer') return 'bearer'
  if (persona.authKind === 'cookie' || persona.session?.headerType === 'cookie') return 'cookie'
  if (persona.authKind === 'header' || persona.session?.headerType === 'header') return 'header'
  return null
}
// ---------------------------------------------------------------------------
// Synthetic authMutation passthrough validation (paired with @fix-synth-auth-probe)
// ---------------------------------------------------------------------------

const SYNTHETIC_AUTH_MUTATION_KINDS = new Set([
  'synthetic_invalid_bearer',
  'synthetic_invalid_api_key',
])
const PERSONA_AUTH_MUTATION_KINDS = new Set([
  'alg_none',
  'strip_signature',
  'expired_replay',
  'rs256_to_hs256_jwks',
  'kid_inject',
  'jku_x5u_canary',
  'claim_swap',
])
const SAFE_API_KEY_HEADER_RE = /^[A-Za-z0-9_-]{1,64}$/

/**
 * Validate and normalize RPC `authMutation` arguments.
 * Allows `synthetic_invalid_bearer` and `synthetic_invalid_api_key` without a persona handle,
 * while keeping persona-mutating kinds strictly fail-closed when `persona` is absent.
 */
export function parseVerifyAuthMutation(
  raw: unknown,
  persona: string | undefined,
): Record<string, unknown> | undefined {
  if (raw === undefined || raw === null) return undefined
  if (typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('authMutation must be an object with a valid `kind`.')
  }
  const rec = raw as Record<string, unknown>
  const kind = typeof rec.kind === 'string' ? rec.kind.trim() : ''
  if (SYNTHETIC_AUTH_MUTATION_KINDS.has(kind)) {
    if (kind === 'synthetic_invalid_api_key' && rec.headerName !== undefined) {
      if (
        typeof rec.headerName !== 'string' ||
        !SAFE_API_KEY_HEADER_RE.test(rec.headerName.trim())
      ) {
        throw new Error('authMutation.headerName must be a valid HTTP header token.')
      }
      return { kind, headerName: rec.headerName.trim() }
    }
    return { kind }
  }
  if (!PERSONA_AUTH_MUTATION_KINDS.has(kind)) {
    throw new Error(`Unsupported authMutation kind "${kind || '<empty>'}".`)
  }
  if (!persona) {
    throw new Error('authMutation requires an approved persona handle.')
  }
  return { ...rec, kind }
}
