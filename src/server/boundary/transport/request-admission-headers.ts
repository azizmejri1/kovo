/**
 * Caller-header, bearer, and synthetic auth-probe primitives for request admission (split from `request-admission.ts`).
 */
import { createHash } from 'node:crypto'
import type {
  BrokerAuthMutation,
  SyntheticAuthMutation,
  ValidateCallerHeadersOptions,
} from './request-admission-types.ts'

export const FORBIDDEN_CALLER_HEADERS =
  /^(?:authorization|proxy-authorization|cookie|host|content-length|transfer-encoding|x-kovo-trace-id)$/i

export const SYNTHETIC_INVALID_BEARER_PREFIX = 'kovo-invalid-auth-probe-'
export const SYNTHETIC_INVALID_BEARER_SENTINEL = 'kovo-invalid-probe'
export const SYNTHETIC_INVALID_API_KEY_PREFIX = 'kovo-invalid-api-key-probe-'
const SYNTHETIC_INVALID_BEARER_HEADER_RE = /^Bearer\s+kovo-invalid-auth-probe-[a-f0-9]{12,64}\s*$/i
const SYNTHETIC_INVALID_PROBE_BEARER_RE = /^[ \t]*Bearer[ \t]+kovo-invalid-probe[ \t]*$/i

const SYNTHETIC_API_KEY_HEADER_ALLOWLIST: Readonly<Record<string, string>> = {
  'x-api-key': 'X-API-Key',
  'x-auth-token': 'X-Auth-Token',
  'x-access-token': 'X-Access-Token',
  'x-session-token': 'X-Session-Token',
}

export function isSyntheticAuthMutation(
  mutation: BrokerAuthMutation | undefined,
): mutation is SyntheticAuthMutation {
  return (
    mutation?.kind === 'synthetic_invalid_bearer' || mutation?.kind === 'synthetic_invalid_api_key'
  )
}

export function resolveSyntheticApiKeyHeaderName(headerName?: string): string | null {
  if (headerName === undefined || headerName.trim() === '') return 'X-API-Key'
  const trimmed = headerName.trim()
  if (!isValidHttpToken(trimmed) || FORBIDDEN_CALLER_HEADERS.test(trimmed)) return null
  return SYNTHETIC_API_KEY_HEADER_ALLOWLIST[trimmed.toLowerCase()] ?? null
}

export function isSyntheticInvalidBearerHeader(
  name: string,
  value: string,
  allowFixedSentinel = true,
): boolean {
  return (
    /^authorization$/i.test(name) &&
    (SYNTHETIC_INVALID_BEARER_HEADER_RE.test(value) ||
      (allowFixedSentinel && SYNTHETIC_INVALID_PROBE_BEARER_RE.test(value)))
  )
}

/**
 * Positive-only self-minted unsigned JWT shape (`alg:none` / signature-bypass probe): a three-segment
 * JWT whose signature segment is empty. Every other caller-set Authorization value stays forbidden.
 */
export function isSelfMintedBearer(name: string, value: string): boolean {
  if (!/^authorization$/i.test(name)) return false
  const match = /^Bearer\s+([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)\.\s*$/i.exec(value)
  if (!match) return false
  try {
    const header = JSON.parse(Buffer.from(match[1]!, 'base64url').toString('utf8')) as {
      alg?: unknown
    }
    return (
      typeof header?.alg === 'string' &&
      /^(?:none|HS256|HS384|HS512|RS256|RS384|RS512|ES256)$/.test(header.alg)
    )
  } catch {
    return false
  }
}

/**
 * Extract the credential token from an `Authorization: Bearer <token>` header and compute its
 * SHA-256 hex digest for provenance-bound ephemeral channel verification. Returns null for
 * non-Bearer, malformed, or implausibly short/long values.
 */
export function extractBearerTokenDigest(
  name: string,
  value: string,
): { token: string; sha256: string } | null {
  if (!/^authorization$/i.test(name)) return null
  const match = /^Bearer\s+([^\s\r\n\0]+)\s*$/i.exec(value.trim())
  if (!match) return null
  const token = match[1]!
  if (token.length < 16 || token.length > 8192) return null
  const sha256 = createHash('sha256').update(token, 'utf8').digest('hex')
  return { token, sha256 }
}

const HTTP_TOKEN_RE = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/
const WS_SUBPROTOCOL_RE = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/

/** RFC 7230 token validation shared by caller headers and WebSocket subprotocol offers. */
export function isValidHttpToken(value: string): boolean {
  return value.length > 0 && HTTP_TOKEN_RE.test(value)
}

export function isValidWebsocketSubprotocol(value: string): boolean {
  return value.length > 0 && WS_SUBPROTOCOL_RE.test(value) && !/[\x00-\x20\x7f]/.test(value)
}

export function validateCallerHeaders(
  headers: Record<string, string> | undefined,
  options: ValidateCallerHeadersOptions = {},
):
  | { ok: true; headers: Record<string, string>; ephemeralObservedAuth?: boolean }
  | { ok: false; reasonCode: 'forbidden_header' | 'invalid_header'; reason: string } {
  const allowSelfMinted = options.allowSelfMintedBearer ?? true,
    allowSynthProbe = options.allowSyntheticInvalidProbe ?? true
  const stripPseudo = options.stripPseudoHeaders ?? false
  const normalized: Record<string, string> = {}
  let ephemeralObservedAuth = false
  for (const [k, v] of Object.entries(headers ?? {})) {
    if (stripPseudo && k.trimStart().startsWith(':')) continue
    if (!isValidHttpToken(k) || /[\r\n\0]/.test(v)) {
      return { ok: false, reasonCode: 'invalid_header', reason: 'Invalid request header.' }
    }
    const canonicalName = k.toLowerCase()
    if (Object.prototype.hasOwnProperty.call(normalized, canonicalName)) {
      return {
        ok: false,
        reasonCode: 'invalid_header',
        reason: `Duplicate case-insensitive request header "${canonicalName}".`,
      }
    }
    if (FORBIDDEN_CALLER_HEADERS.test(canonicalName)) {
      const selfMintedOk =
        allowSelfMinted &&
        (isSelfMintedBearer(canonicalName, v) ||
          isSyntheticInvalidBearerHeader(canonicalName, v, allowSynthProbe))
      let ephemeralOk = false
      if (
        !selfMintedOk &&
        canonicalName === 'authorization' &&
        options.isAuthorizedEphemeralBearer
      ) {
        const bearer = extractBearerTokenDigest(canonicalName, v)
        if (bearer && options.isAuthorizedEphemeralBearer(bearer.sha256)) {
          ephemeralOk = true
          ephemeralObservedAuth = true
        }
      }
      if (!selfMintedOk && !ephemeralOk) {
        return {
          ok: false,
          reasonCode: 'forbidden_header',
          reason:
            canonicalName === 'authorization'
              ? `Header "${k}" cannot be set directly; reference an approved persona handle instead, ` +
                `or for an in-run minted/leaked token use kovo_verify with ctx.seal_capability(...) + ` +
                `{ capability: { handle, target: "bearer" } } (omit as/persona).` +
                (allowSelfMinted && allowSynthProbe
                  ? ` For an anon header-presence-only guard differential, the ONLY allowed synthetic value is ` +
                    `exactly "Authorization: Bearer ${SYNTHETIC_INVALID_BEARER_SENTINEL}".`
                  : '')
              : `Header "${k}" cannot be set directly; reference an approved persona handle instead.`,
        }
      }
    }
    normalized[canonicalName] = v
  }
  return ephemeralObservedAuth
    ? { ok: true, headers: normalized, ephemeralObservedAuth: true }
    : { ok: true, headers: normalized }
}
