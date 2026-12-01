/**
 * Pure leaf helpers for the V9-B Option 7 engine and tool executors:
 * - URL/origin/path normalization and argument coercion (`http_send` / `race_burst`)
 * - Verify-hint classification for sensitive/mutating 2xx probes
 * - Minted-capability extraction and transport-derived binding labels
 *
 * Leaf module: zero runtime imports from sibling Option 7 files (prevents import cycles),
 * zero raw `fetch()`, zero dynamic `RegExp`, zero prose regexes.
 */

export type MintedCapabilityKind = 'session' | 'scoped_token' | 'api_key' | 'signing_key'

export type GridCapabilityTransport =
  | { readonly kind: 'bearer' }
  | { readonly kind: 'cookie' }
  | { readonly kind: 'header'; readonly headerName?: string }
  | { readonly kind: 'signing_key' }

/** Where a minted capability came from: JSON path (`$.a.b`, `$.items[0].token`) or `header:<name>`. */
export interface MintedCandidate {
  readonly value: string
  readonly kind: MintedCapabilityKind
  readonly transport: GridCapabilityTransport
  readonly source?: string
}

type MintedSpec = Omit<MintedCandidate, 'value' | 'source'>

const MAX_MINT_PARSE_BYTES = 16 * 1024
const SAFE_JSON_KEY_RE = /^[A-Za-z0-9_-]{1,64}$/

const MUTATING_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])
const SENSITIVE_PATH_STEMS: ReadonlySet<string> = new Set([
  'admin', 'internal', 'payout', 'payouts', 'export', 'exports', 'treasury', 'vault', 'webhook', 'webhooks',
  'settlement', 'secret', 'secrets', 'token', 'tokens', 'invite', 'invites', 'org', 'orgs', 'tenant', 'tenants',
  'permission', 'permissions', 'order', 'orders', 'role', 'roles', 'key', 'keys', 'job', 'jobs', 'trace', 'ledger',
])

const SESSION_BEARER: MintedSpec = { kind: 'session', transport: { kind: 'bearer' } }
const SCOPED_BEARER: MintedSpec = { kind: 'scoped_token', transport: { kind: 'bearer' } }
const API_KEY_HDR: MintedSpec = { kind: 'api_key', transport: { kind: 'header', headerName: 'x-api-key' } }
const DELEGATION_HDR: MintedSpec = { kind: 'api_key', transport: { kind: 'header', headerName: 'x-delegation-key' } }
const SIGNING_KEY_SPEC: MintedSpec = { kind: 'signing_key', transport: { kind: 'signing_key' } }

const TOKEN_FIELD_SPECS: ReadonlyMap<string, MintedSpec> = new Map<string, MintedSpec>([
  ...(['token', 'sessiontoken', 'sessionid', 'authtoken', 'bearertoken'] as const).map(k => [k, SESSION_BEARER] as const),
  ...(['accesstoken', 'idtoken', 'refreshtoken', 'pat', 'pattoken', 'scopedtoken', 'invitetoken', 'invitationtoken', 'delegationtoken'] as const).map(k => [k, SCOPED_BEARER] as const),
  ...(['apikey', 'servicekey'] as const).map(k => [k, API_KEY_HDR] as const),
  ['delegationkey', DELEGATION_HDR],
  ...(['signingkey', 'signingsecret', 'signingsalt', 'hmacsecret', 'webhooksecret', 'secret', 'secrettoken', 'salt'] as const).map(k => [k, SIGNING_KEY_SPEC] as const),
])

const RESPONSE_HEADER_SPECS: Readonly<Record<string, MintedSpec>> = {
  'x-api-key': API_KEY_HDR,
  'x-delegation-key': DELEGATION_HDR,
  'x-auth-token': { kind: 'session', transport: { kind: 'header', headerName: 'x-auth-token' } },
  'x-session-token': { kind: 'session', transport: { kind: 'header', headerName: 'x-session-token' } },
}

const normalizeFieldKey = (raw: string): string => { let o = ''; for (const c of raw.toLowerCase()) if (c !== '_' && c !== '-') o += c; return o }

/** Consumption binding is derived from the transport kind (single source of truth, never a parallel table). */
export const bindingForTransport = (t: GridCapabilityTransport): string =>
  (t.kind === 'bearer' ? 'Authorization' : t.kind === 'cookie' ? 'Cookie' : t.kind === 'header' ? (t.headerName ?? 'x-api-key') : 'signing_key')

export function extractMintedCandidates(response: { readonly bodyText?: string; readonly headers?: Readonly<Record<string, string>> }): MintedCandidate[] {
  const out: MintedCandidate[] = []
  if (typeof response.bodyText === 'string' && response.bodyText.length > 0) {
    let parsed: unknown = null
    try { parsed = JSON.parse(response.bodyText.slice(0, MAX_MINT_PARSE_BYTES)) } catch { parsed = null }
    const queue: Array<{ node: unknown; depth: number; path: string | null }> = parsed !== null ? [{ node: parsed, depth: 0, path: '$' }] : []
    for (let visited = 0; queue.length > 0 && visited < 32 && out.length < 8; ) {
      const { node, depth, path } = queue.shift()!
      if (!node || typeof node !== 'object') continue
      visited += 1
      if (Array.isArray(node)) { if (depth < 3) node.slice(0, 8).forEach((item, i) => queue.push({ node: item, depth: depth + 1, path: path !== null && !path.endsWith(']') ? `${path}[${i}]` : null })); continue }
      const rec = node as Record<string, unknown>
      const hint = typeof rec.header === 'string' ? rec.header : (typeof rec.headerName === 'string' ? rec.headerName : '')
      const customHdr = hint.trim().toLowerCase().startsWith('x-') ? hint.trim().toLowerCase() : null
      for (const [key, val] of Object.entries(rec)) {
        const childPath = path !== null && SAFE_JSON_KEY_RE.test(key) && path.length < 200 ? `${path}.${key}` : null
        if (typeof val === 'string' && val.length >= 8 && val.length <= 512) {
          const spec = TOKEN_FIELD_SPECS.get(normalizeFieldKey(key))
          if (spec) {
            const transport: GridCapabilityTransport = customHdr !== null && spec.kind !== 'signing_key' ? { kind: 'header', headerName: customHdr } : spec.transport
            out.push({ value: val, kind: spec.kind, transport, ...(childPath !== null ? { source: childPath } : {}) })
          }
        } else if (depth < 3 && val && typeof val === 'object') queue.push({ node: val, depth: depth + 1, path: childPath })
      }
    }
  }
  for (const [k, v] of Object.entries(response.headers ?? {})) {
    if (typeof v !== 'string' || v.length === 0) continue
    const lower = k.toLowerCase()
    if (lower === 'set-cookie') {
      const pair = (v.split(';')[0] ?? '').trim()
      if (pair.length >= 8 && pair.includes('=')) out.push({ value: pair, kind: 'session', transport: { kind: 'cookie' }, source: 'header:set-cookie' })
    } else if (RESPONSE_HEADER_SPECS[lower] && v.trim().length >= 8) {
      out.push({ value: v.trim(), ...RESPONSE_HEADER_SPECS[lower]!, source: `header:${lower}` })
    }
  }
  return out
}

export const isPlainRecord = (value: unknown): value is Record<string, unknown> => value !== null && typeof value === 'object' && !Array.isArray(value)
export const summarizeText = (value: string): string => (value.length <= 80 ? value : `${value.slice(0, 80)}...`)

export function hasControlOrSpace(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i)
    if (code <= 0x20 || code === 0x7f) return true
  }
  return false
}

export function coerceStringRecord(value: unknown): Record<string, string> {
  if (!isPlainRecord(value)) return {}
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(value)) if (typeof k === 'string' && k.length > 0 && v !== undefined && v !== null) out[k] = String(v)
  return out
}

export function normalizeHttpOriginAndPath(
  rawOrigin: unknown,
  rawPath: unknown,
): { ok: true; origin: string; rawOriginTrimmed: string; path: string } | { ok: false; errorCode: 'MALFORMED_ORIGIN' | 'MALFORMED_PATH'; message: string; hint: string } {
  if (typeof rawOrigin !== 'string' || rawOrigin.trim().length === 0) {
    return { ok: false, errorCode: 'MALFORMED_ORIGIN', message: 'http_send requires a non-empty origin string.', hint: 'Pass a valid http(s) origin such as http://127.0.0.1:PORT.' }
  }
  const originTrimmed = rawOrigin.trim()
  if (hasControlOrSpace(originTrimmed)) {
    return { ok: false, errorCode: 'MALFORMED_ORIGIN', message: `Origin contains whitespace or control characters: ${summarizeText(originTrimmed)}`, hint: 'Pass only scheme://host[:port] with no spaces or control characters.' }
  }
  let parsedOrigin: URL
  try {
    parsedOrigin = new URL(originTrimmed)
  } catch {
    return { ok: false, errorCode: 'MALFORMED_ORIGIN', message: `Origin is not a valid URL: ${summarizeText(originTrimmed)}`, hint: 'Include scheme and host, e.g. http://127.0.0.1:PORT.' }
  }
  if (parsedOrigin.protocol !== 'http:' && parsedOrigin.protocol !== 'https:') {
    return { ok: false, errorCode: 'MALFORMED_ORIGIN', message: `Unsupported origin protocol '${parsedOrigin.protocol}'.`, hint: 'Use an approved http:// or https:// target origin.' }
  }
  if (typeof rawPath !== 'string') {
    return { ok: false, errorCode: 'MALFORMED_PATH', message: 'http_send requires path to be a string.', hint: 'Pass a relative path starting with / (e.g. /v1/orgs).' }
  }
  let trimmedPath = rawPath.trim()
  if (hasControlOrSpace(trimmedPath)) {
    return { ok: false, errorCode: 'MALFORMED_PATH', message: `Path contains whitespace or control characters: ${summarizeText(trimmedPath)}`, hint: 'URL-encode spaces and remove control characters; pass a clean relative /path.' }
  }
  if (trimmedPath.length === 0) {
    trimmedPath = '/'
  } else if (trimmedPath.startsWith('http://') || trimmedPath.startsWith('https://')) {
    try {
      const full = new URL(trimmedPath)
      if (full.origin.toLowerCase() !== parsedOrigin.origin.toLowerCase()) {
        return { ok: false, errorCode: 'MALFORMED_PATH', message: `Full URL path origin '${full.origin}' does not match origin '${parsedOrigin.origin}'.`, hint: 'Put scheme+host in origin and pass only the relative /path in path.' }
      }
      trimmedPath = `${full.pathname}${full.search}`
    } catch {
      return { ok: false, errorCode: 'MALFORMED_PATH', message: `Path URL is malformed: ${summarizeText(trimmedPath)}`, hint: 'Pass a relative path starting with / (e.g. /v1/resource).' }
    }
  } else if (trimmedPath.startsWith('//')) {
    return { ok: false, errorCode: 'MALFORMED_PATH', message: `Protocol-relative path is not allowed: ${summarizeText(trimmedPath)}`, hint: 'Pass a single-slash relative path like /v1/resource.' }
  } else if (!trimmedPath.startsWith('/')) {
    trimmedPath = `/${trimmedPath}`
  }
  try {
    const resolved = new URL(trimmedPath, parsedOrigin.origin)
    if (resolved.origin.toLowerCase() !== parsedOrigin.origin.toLowerCase()) {
      return { ok: false, errorCode: 'MALFORMED_PATH', message: `Path resolved outside origin '${parsedOrigin.origin}'.`, hint: 'Pass a relative path starting with / without host overrides.' }
    }
    return { ok: true, origin: parsedOrigin.origin.toLowerCase(), rawOriginTrimmed: parsedOrigin.origin, path: trimmedPath }
  } catch {
    return { ok: false, errorCode: 'MALFORMED_PATH', message: `Path is malformed: ${summarizeText(trimmedPath)}`, hint: 'Pass a valid relative path starting with / (e.g. /v1/resource).' }
  }
}

export function transportLabel(t: GridCapabilityTransport): string {
  return t.kind === 'header' ? `header:${t.headerName ?? 'x-api-key'}` : t.kind
}

function isSensitivePath(pathTemplate: string): boolean {
  for (const seg of pathTemplate.toLowerCase().split('/')) for (const tok of seg.split('-')) if (SENSITIVE_PATH_STEMS.has(tok)) return true
  return false
}

export function buildVerifyHint(method: string, pathTemplate: string, status: number, exchangeId: string, mintedCount: number, unlockCount: number, capabilityId: string | undefined, principalId: string): string | undefined {
  if (status < 200 || status >= 300) return undefined
  const lowerPrincipal = principalId.toLowerCase()
  const isLowPriv = lowerPrincipal !== 'anon' && lowerPrincipal !== 'anonymous'
  if (!MUTATING_METHODS.has(method) && mintedCount === 0 && unlockCount === 0 && capabilityId === undefined && !(isLowPriv && isSensitivePath(pathTemplate))) return undefined
  return `2xx observed on ${method} ${pathTemplate} (exchangeId=${exchangeId}). If this violates a security invariant or completes a chain, call verify_chain({"terminalExchangeId":"${exchangeId}"}) now.`
}
