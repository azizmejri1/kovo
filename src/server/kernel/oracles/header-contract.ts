/**
 * Pure R3-05 universal impact oracle: HTTP header contract (Council 23 Move 3).
 *
 * Synchronous, deterministic, zero-I/O, fail-closed. Two sub-rules over Plane-1 host-witnessed exchanges, with every
 * header and body value read through the canonical `extractWireLeaves` codec:
 *   - `cors_credentialed_read`: the host-minted canary `Origin` is echoed byte-exactly in `Access-Control-Allow-Origin`
 *     (never `*` / `null` / another origin) with `Access-Control-Allow-Credentials: true`, AND the authenticated
 *     response carries victim-private leaves absent from an anonymous control on the same surface. A browser only
 *     replays ambient credentials cross-origin, and `SameSite` can block cookies even when the headers look
 *     permissive, so unless the only credential is an ambient HTTP-auth scheme on a GET/HEAD read the verdict also needs an isolated
 *     Chromium witness that read one of those private leaves cross-origin from the same canary origin.
 *   - `open_redirect`: a 3xx whose `Location` resolves to the host-minted external canary origin, where the canary was
 *     supplied by the variant probe and is absent from a benign control on the same path (which must not reach it).
 */
import type { UniversalImpactVerdict } from './universal-impact.ts'
import {
  exchangePathname, exchangeSurface, isAnonymousExchange, exchangeSucceeded, normalizeWireOrigin, privateWireLeaves,
  requestHeaderValues, responseWireLeaves, wireLeafValueDigest, wireLeafValuesAt, wireOriginsRelated, witnessedExchangesError,
  type WitnessedWireExchange,
} from '../wire-leaves.ts'
import { isHostVerifiedExchangeWitness, type HostVerifiedExchangeWitness } from './sca-corroborated-cve.ts'

/** Host record of an isolated Chromium session that fetched the target with credentials from the canary origin. */
export interface BrowserCrossOriginReadWitness {
  readonly hostWitness: HostVerifiedExchangeWitness
  readonly engine: 'chromium'
  readonly isolated: boolean
  readonly crossOriginRead: boolean
  readonly canaryOrigin: string
  /** `wireLeafValueDigest` of the victim leaf value the page script read cross-origin. */
  readonly leakedLeafDigest: string
}
export interface CorsCredentialedReadInput {
  readonly mode: 'cors_credentialed_read'
  readonly canaryOrigin: string
  readonly victimRead: WitnessedWireExchange
  readonly anonControl: WitnessedWireExchange
  readonly browserExecWitness?: BrowserCrossOriginReadWitness | null
}
export interface OpenRedirectInput {
  readonly mode: 'open_redirect'
  readonly canaryOrigin: string
  readonly variantProbe: WitnessedWireExchange
  readonly benignControl: WitnessedWireExchange
}
export type HeaderContractInput = CorsCredentialedReadInput | OpenRedirectInput
export type HeaderContractVerdict = UniversalImpactVerdict & { readonly oracleId: 'header_contract' }

const REDIRECT_STATUSES: ReadonlySet<number> = new Set([301, 302, 303, 307, 308])
/** HTTP authentication schemes a browser re-sends ambiently on cross-origin credentialed requests (RFC 7617/7616/4559). */
const AMBIENT_AUTH_SCHEMES: ReadonlySet<string> = new Set(['basic', 'digest', 'negotiate', 'ntlm'])
const DIGEST_HEX_RE = /^[0-9a-f]{64}$/
/** Only a no-preflight GET/HEAD read can skip the browser witness: other methods need an (unwitnessed) CORS preflight. */
const AMBIENT_READ_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD'])

const verdict = (confirmed: boolean, subRule: string | null, rejectedBy: string | null, reason: string,
  evidence: Record<string, unknown> = {}): HeaderContractVerdict =>
  Object.freeze({ confirmed, oracleId: 'header_contract' as const, subRule, rejectedBy, reason, evidence: Object.freeze(evidence) })
const reject = (subRule: string | null, rejectedBy: string, reason: string, evidence?: Record<string, unknown>): HeaderContractVerdict =>
  verdict(false, subRule, rejectedBy, `Header contract not proven: ${reason}`, evidence)

/** The single value of a response header (via canonical `hdr:` leaves); `null` when absent, repeated, or truncated. */
function singleResponseHeader(ex: WitnessedWireExchange, name: string): string | null {
  const set = responseWireLeaves(ex)
  const vals = wireLeafValuesAt(set.leaves, `hdr:${name}`)
  return !set.truncated && vals.length === 1 ? vals[0]! : null
}

function canaryFor(raw: unknown, target: WitnessedWireExchange): string | null {
  const canary = normalizeWireOrigin(raw), targetOrigin = normalizeWireOrigin(target.origin)
  return canary && targetOrigin && !wireOriginsRelated(canary, targetOrigin) ? canary : null
}

function ambientCredentialOnly(ex: WitnessedWireExchange): boolean {
  if (requestHeaderValues(ex, 'cookie').length > 0 || !AMBIENT_READ_METHODS.has(ex.method)) return false
  const auth = requestHeaderValues(ex, 'authorization')
  return auth.length === 1 && AMBIENT_AUTH_SCHEMES.has((auth[0]!.split(' ', 1)[0] ?? '').toLowerCase())
}

function browserWitnessError(w: BrowserCrossOriginReadWitness | null | undefined, canary: string, digests: ReadonlySet<string>,
  usedIds: ReadonlySet<string>): string | null {
  if (!w || typeof w !== 'object') return 'cors_browser_witness_missing'
  if (!isHostVerifiedExchangeWitness(w.hostWitness) || usedIds.has(w.hostWitness.signedExchangeId)) return 'cors_browser_witness_not_host_witnessed'
  if (w.engine !== 'chromium' || w.isolated !== true) return 'cors_browser_witness_not_isolated_chromium'
  if (w.crossOriginRead !== true) return 'cors_browser_cross_origin_read_blocked'
  if (normalizeWireOrigin(w.canaryOrigin) !== canary) return 'cors_browser_witness_canary_mismatch'
  if (typeof w.leakedLeafDigest !== 'string' || !DIGEST_HEX_RE.test(w.leakedLeafDigest) || !digests.has(w.leakedLeafDigest)) {
    return 'cors_browser_witness_leaf_mismatch'
  }
  return null
}

function evaluateCorsCredentialedRead(input: CorsCredentialedReadInput): HeaderContractVerdict {
  const sub = 'cors_credentialed_read'
  const exErr = witnessedExchangesError([[input.victimRead, 'cors_victim_read'], [input.anonControl, 'cors_anon_control']])
  if (exErr) return reject(sub, exErr, 'victim read and anonymous control must be distinct host-witnessed exchanges')
  const v = input.victimRead, anon = input.anonControl
  const canary = canaryFor(input.canaryOrigin, v)
  if (!canary) return reject(sub, 'cors_canary_origin_invalid', 'the canary must be a valid http(s) origin unrelated to the target')
  if (exchangeSurface(anon) !== exchangeSurface(v)) return reject(sub, 'cors_anon_control_surface_mismatch', 'anonymous control targets another surface')
  if (!exchangeSucceeded(v)) return reject(sub, 'cors_victim_read_not_2xx', 'the credentialed read did not succeed')
  const reqOrigin = requestHeaderValues(v, 'origin')
  if (reqOrigin.length !== 1 || normalizeWireOrigin(reqOrigin[0]) !== canary) {
    return reject(sub, 'cors_request_origin_not_canary', 'the credentialed read did not send the host-minted canary Origin')
  }
  const acao = singleResponseHeader(v, 'access-control-allow-origin')
  if (acao === '*') return reject(sub, 'cors_wildcard_acao', 'a wildcard ACAO is never honoured for credentialed reads')
  if (acao === null || acao !== reqOrigin[0] || normalizeWireOrigin(acao) !== canary) {
    return reject(sub, 'cors_acao_not_canary_origin', 'ACAO does not echo the exact canary origin')
  }
  if (singleResponseHeader(v, 'access-control-allow-credentials') !== 'true') {
    return reject(sub, 'cors_credentials_not_allowed', 'ACAC is not exactly "true"')
  }
  if (isAnonymousExchange(v) || !String(v.credentialFingerprint ?? '').trim()) {
    return reject(sub, 'cors_victim_read_unauthenticated', 'the victim read carries no credential binding')
  }
  if (!isAnonymousExchange(anon)) return reject(sub, 'cors_anon_control_not_anonymous', 'the control carries credentials')
  const diff = privateWireLeaves(v, anon)
  if (diff.reason) return reject(sub, `cors_${diff.reason}`, 'no victim-private leaf beyond the anonymous control (public endpoint)')
  const digests = new Set(diff.leaves.map(l => wireLeafValueDigest(l.value)))
  const ambient = ambientCredentialOnly(v)
  if (!ambient) {
    const used = new Set([v.hostWitness.signedExchangeId, anon.hostWitness.signedExchangeId])
    const wErr = browserWitnessError(input.browserExecWitness, canary, digests, used)
    if (wErr) {
      return reject(sub, wErr, 'cookie / non-ambient credentials need an isolated Chromium cross-origin read of a victim-private leaf '
        + '(SameSite and bearer-only auth defeat header-only evidence)')
    }
  }
  return verdict(true, sub, null, 'Credentialed cross-origin read of victim-private data confirmed from the host-minted canary origin.', {
    canaryOrigin: canary, targetOrigin: normalizeWireOrigin(v.origin), authMode: ambient ? 'ambient_http_auth' : 'browser_witnessed',
    privateLeafPaths: diff.leaves.map(l => l.path), victimReadId: v.hostWitness.signedExchangeId, anonControlId: anon.hostWitness.signedExchangeId,
  })
}

function locationTarget(ex: WitnessedWireExchange): string | null {
  const loc = singleResponseHeader(ex, 'location')
  if (loc === null || !loc.trim()) return null
  try {
    const u = new URL(loc.trim(), `${normalizeWireOrigin(ex.origin)}${ex.path}`)
    return u.protocol === 'http:' || u.protocol === 'https:' ? u.origin.toLowerCase() : null
  } catch {
    return null
  }
}
const requestCarries = (ex: WitnessedWireExchange, host: string): boolean => {
  let decoded = ex.path
  try { decoded = decodeURIComponent(ex.path) } catch { /* undecodable path: match the raw form only */ }
  const h = host.toLowerCase()
  return ex.path.toLowerCase().includes(h) || decoded.toLowerCase().includes(h) || String(ex.requestBody ?? '').toLowerCase().includes(h)
}

function evaluateOpenRedirect(input: OpenRedirectInput): HeaderContractVerdict {
  const sub = 'open_redirect'
  const exErr = witnessedExchangesError([[input.variantProbe, 'redirect_variant'], [input.benignControl, 'redirect_control']])
  if (exErr) return reject(sub, exErr, 'variant and control must be distinct host-witnessed exchanges')
  const v = input.variantProbe, c = input.benignControl
  const canary = canaryFor(input.canaryOrigin, v)
  if (!canary) return reject(sub, 'redirect_canary_origin_invalid', 'the canary must be a valid http(s) origin unrelated to the target')
  if (normalizeWireOrigin(c.origin) !== normalizeWireOrigin(v.origin) || c.method !== v.method || exchangePathname(c) !== exchangePathname(v)) {
    return reject(sub, 'redirect_control_surface_mismatch', 'control and variant target different endpoints')
  }
  if (v.status === null || !REDIRECT_STATUSES.has(v.status)) return reject(sub, 'redirect_variant_not_3xx', 'the variant is not a redirect')
  if (locationTarget(v) !== canary) {
    return reject(sub, 'redirect_location_not_canary_origin', 'Location does not resolve to the external canary (same-origin / relative / other host)')
  }
  const canaryHost = new URL(canary).host
  if (!requestCarries(v, canaryHost)) return reject(sub, 'redirect_canary_not_supplied_by_variant', 'the variant probe never supplied the canary')
  if (requestCarries(c, canaryHost)) return reject(sub, 'redirect_control_contains_canary', 'the benign control already carried the canary')
  if (locationTarget(c) === canary) return reject(sub, 'redirect_control_also_reaches_canary', 'the benign control redirects to the canary too')
  return verdict(true, sub, null, 'Input-controlled redirect to the host-minted external canary origin confirmed.', {
    canaryOrigin: canary, targetOrigin: normalizeWireOrigin(v.origin), status: v.status,
    variantProbeId: v.hostWitness.signedExchangeId, benignControlId: c.hostWitness.signedExchangeId,
  })
}

/** Header-contract verdict (`cors_credentialed_read` | `open_redirect`); fail-closed on any missing or ambiguous fact. */
export function evaluateHeaderContract(input: HeaderContractInput): HeaderContractVerdict {
  if (input === null || typeof input !== 'object') return reject(null, 'missing_input', 'no input')
  if (input.mode === 'cors_credentialed_read') return evaluateCorsCredentialedRead(input)
  if (input.mode === 'open_redirect') return evaluateOpenRedirect(input)
  return reject(null, 'unknown_header_contract_mode', 'unknown mode')
}
