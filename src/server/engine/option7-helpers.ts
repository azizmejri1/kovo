/**
 * Pure leaf helpers for the V9-B Option 7 engine and tool executors:
 * - URL/origin/path normalization and argument coercion (`http_send` / `race_burst`)
 * - Verify-hint classification for sensitive/mutating 2xx probes
 * - Minted-capability extraction and transport-derived binding labels
 *
 * Leaf module: zero runtime imports from sibling Option 7 files (prevents import cycles),
 * zero raw `fetch()`, zero dynamic `RegExp`, zero prose regexes.
 */

export {
  extractEntityCollectionTargets, findCollectionArrayMatch, hasDuplicateJsonKey, inferEconomicEquationFromJson,
  NON_TERMINAL_ENTITY_STATUSES, TERMINAL_ENTITY_STATUSES, type CollectionArrayMatch, type ValidEconomicEquation,
} from '../trace-proof-compiler.ts'

export type MintedCapabilityKind = 'session' | 'scoped_token' | 'api_key' | 'signing_key'
export type GridCapabilityTransport = { readonly kind: 'bearer' } | { readonly kind: 'cookie' } | { readonly kind: 'header'; readonly headerName?: string } | { readonly kind: 'signing_key' }
/** Where a minted capability came from: JSON path (`$.a.b`, `$.items[0].token`) or `header:<name>`. */
export interface MintedCandidate { readonly value: string; readonly kind: MintedCapabilityKind; readonly transport: GridCapabilityTransport; readonly source?: string }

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
const URL_HANDLE_SPEC: MintedSpec = { kind: 'scoped_token', transport: { kind: 'signing_key' } }
export const SIGNED_URL_KEYS: ReadonlySet<string> = new Set(['signedurl', 'downloadurl', 'presignedurl', 'exporturl', 'artifacturl', 'traceurl', 'redirecturl', 'inviteurl', 'callbackurl'])
export const JOB_HANDLE_KEYS: ReadonlySet<string> = new Set(['jobid', 'exportid', 'jobhandle', 'exporthandle', 'downloadhandle', 'tracehandle', 'artifactid', 'batchid'])
const URL_QUERY_SECRET_PARAMS: ReadonlySet<string> = new Set(['sig', 'signature', 'token', 'accesstoken', 'key', 'apikey', 'auth', 'hmac', 'downloadtoken', 'code'])
const NON_AUTH_TOKEN_KEYS: ReadonlySet<string> = new Set(['pagetoken', 'nextpagetoken', 'prevpagetoken', 'continuationtoken', 'cursortoken'])
const TOKEN_FIELD_SPECS: ReadonlyMap<string, MintedSpec> = new Map<string, MintedSpec>([
  ...(['token', 'sessiontoken', 'sessionid', 'authtoken', 'bearertoken', 'bearer', 'jwt'] as const).map(k => [k, SESSION_BEARER] as const),
  ...(['accesstoken', 'idtoken', 'refreshtoken', 'pat', 'pattoken', 'scopedtoken', 'invitetoken', 'invitationtoken', 'delegationtoken', 'scimtoken'] as const).map(k => [k, SCOPED_BEARER] as const),
  ...(['apikey', 'servicekey'] as const).map(k => [k, API_KEY_HDR] as const),
  ['delegationkey', DELEGATION_HDR],
  ...(['signingkey', 'signingsecret', 'signingsalt', 'signingmaterial', 'hmacsecret', 'hmackey', 'webhooksecret', 'webhookkey', 'webhooksalt', 'leakedsecret', 'secret', 'secrettoken', 'salt'] as const).map(k => [k, SIGNING_KEY_SPEC] as const),
])

const RESPONSE_HEADER_SPECS: Readonly<Record<string, MintedSpec>> = {
  'x-api-key': API_KEY_HDR, 'x-delegation-key': DELEGATION_HDR,
  'x-auth-token': { kind: 'session', transport: { kind: 'header', headerName: 'x-auth-token' } },
  'x-session-token': { kind: 'session', transport: { kind: 'header', headerName: 'x-session-token' } },
  'x-signing-key': SIGNING_KEY_SPEC, 'x-signing-salt': SIGNING_KEY_SPEC, 'x-webhook-secret': SIGNING_KEY_SPEC, 'x-hmac-secret': SIGNING_KEY_SPEC,
}
const NON_SECRET_DIAGNOSTIC_WORDS: ReadonlySet<string> = new Set([
  'required', 'invalid', 'missing', 'expired', 'unauthorized', 'forbidden', 'expected', 'mismatch',
  'undefined', 'rejected', 'disabled', 'revoked', 'unknown', 'anonymous', 'internal', 'external',
  'function', 'localhost', 'application/json', 'text/plain', 'text/html',
])

const normalizeFieldKey = (raw: string): string => { let o = ''; for (const c of raw.toLowerCase()) if (c !== '_' && c !== '-') o += c; return o }
const isKeyIdentChar = (code: number): boolean => (code >= 48 && code <= 57) || (code >= 65 && code <= 90) || (code >= 97 && code <= 122) || code === 95 || code === 45
const isWordBoundaryBreak = (code: number): boolean => !((code >= 48 && code <= 57) || (code >= 65 && code <= 90) || (code >= 97 && code <= 122) || code === 95)
const isUnquotedStop = (code: number): boolean => code <= 0x20 || code === 0x7f || code === 44 || code === 59 || code === 125 || code === 93 || code === 41 || code === 34 || code === 39 || code === 60 || code === 62 || code === 38
function lookupFieldSpec(rawKey: string): MintedSpec | undefined {
  const lower = rawKey.toLowerCase()
  const norm = normalizeFieldKey(lower.startsWith('data-') ? lower.slice(5) : lower)
  const direct = TOKEN_FIELD_SPECS.get(norm)
  if (direct) return direct
  if (norm.endsWith('secret') || norm.endsWith('salt') || norm.endsWith('signingkey') || norm.endsWith('hmackey') || norm.endsWith('webhookkey') || norm.endsWith('signaturekey')) return SIGNING_KEY_SPEC
  if (norm.endsWith('delegationkey')) return DELEGATION_HDR
  if (norm.endsWith('apikey') || norm.endsWith('servicekey') || norm.endsWith('accesskey') || norm.endsWith('secretkey') || norm.endsWith('scimkey') || norm.endsWith('adminkey') || norm.endsWith('internalkey') || norm.endsWith('workerkey') || norm.endsWith('clientkey')) return API_KEY_HDR
  if (norm.endsWith('token') && !NON_AUTH_TOKEN_KEYS.has(norm)) return SCOPED_BEARER
  return undefined
}
function isUsableDiagnosticSecret(val: string): boolean {
  if (val.length < 8 || val.length > 512 || hasControlOrSpace(val)) return false
  if (val.startsWith('[') || val.startsWith('cap:') || val.startsWith('{{') || val.startsWith('${')) return false
  const lower = val.toLowerCase()
  if (lower.startsWith('http://') || lower.startsWith('https://') || lower.startsWith('//')) return false
  return !NON_SECRET_DIAGNOSTIC_WORDS.has(lower)
}
function extractUrlCandidates(rawUrl: string, baseSource: string | null, explicitSignedField: boolean, seenValues: Set<string>, out: MintedCandidate[], maxOut: number): boolean {
  const val = rawUrl.trim()
  if (out.length >= maxOut || val.length < 8 || val.length > 1024 || hasControlOrSpace(val)) return false
  const lower = val.toLowerCase()
  if (!val.startsWith('/') && !lower.startsWith('http://') && !lower.startsWith('https://')) return false
  let foundParam = false
  if (val.includes('?')) {
    try {
      const parsed = new URL(val, 'http://local.invalid')
      for (const [qpKey, qpVal] of parsed.searchParams.entries()) {
        if (out.length >= maxOut) break
        if (!URL_QUERY_SECRET_PARAMS.has(normalizeFieldKey(qpKey)) || !isUsableDiagnosticSecret(qpVal) || seenValues.has(qpVal)) continue
        seenValues.add(qpVal)
        foundParam = true
        out.push({ value: qpVal, ...URL_HANDLE_SPEC, source: `${baseSource ?? 'url'}?${qpKey}` })
      }
    } catch { /* ignore malformed URL */ }
  }
  if (!foundParam && explicitSignedField && val.length <= 512 && !seenValues.has(val) && !val.startsWith('cap:')) {
    seenValues.add(val)
    out.push({ value: val, ...URL_HANDLE_SPEC, ...(baseSource ? { source: baseSource } : {}) })
    return true
  }
  return foundParam
}
/** Zero-RegExp O(n) character scanner for key=value, key: value, CSS custom props, and diagnostic dumps. */
function scanDiagnosticText(text: string, seenValues: Set<string>, out: MintedCandidate[], maxOut: number): void {
  const n = Math.min(text.length, MAX_MINT_PARSE_BYTES)
  for (let i = 0; i < n && out.length < maxOut; i += 1) {
    const ch = text.charCodeAt(i)
    if (ch !== 61 /* = */ && ch !== 58 /* : */) continue
    let k = i - 1
    while (k >= 0 && (text.charCodeAt(k) === 32 || text.charCodeAt(k) === 9)) k -= 1
    let quote = 0
    if (k >= 0 && (text.charCodeAt(k) === 34 || text.charCodeAt(k) === 39)) { quote = text.charCodeAt(k); k -= 1 }
    const keyEnd = k + 1
    while (k >= 0 && isKeyIdentChar(text.charCodeAt(k))) k -= 1
    const keyStart = k + 1
    if (keyEnd - keyStart < 3 || keyEnd - keyStart > 64) continue
    if (quote !== 0) { if (k < 0 || text.charCodeAt(k) !== quote) continue; k -= 1 }
    if (k >= 0 && !isWordBoundaryBreak(text.charCodeAt(k))) continue
    const rawKey = text.slice(keyStart, keyEnd)
    const isSigParam = rawKey.toLowerCase() === 'sig'
    const spec = isSigParam ? URL_HANDLE_SPEC : lookupFieldSpec(rawKey)
    if (!spec) continue
    let j = i + 1
    while (j < n && (text.charCodeAt(j) === 32 || text.charCodeAt(j) === 9)) j += 1
    if (j >= n) continue
    let val = ''
    const vStartCh = text.charCodeAt(j)
    if (vStartCh === 34 || vStartCh === 39) {
      const start = j + 1
      let end = start
      while (end < n && end - start <= 512) {
        const c = text.charCodeAt(end)
        if (c === 10 || c === 13) break
        if (c === vStartCh && (end === start || text.charCodeAt(end - 1) !== 92)) break
        end += 1
      }
      if (end < n && text.charCodeAt(end) === vStartCh) val = text.slice(start, end)
    } else {
      const start = j
      let end = start
      while (end < n && end - start <= 512 && !isUnquotedStop(text.charCodeAt(end))) end += 1
      val = text.slice(start, end)
      while (val.length > 0 && (val.endsWith('.') || val.endsWith('!') || val.endsWith('?') || val.endsWith(':'))) val = val.slice(0, -1)
    }
    if (!isUsableDiagnosticSecret(val) || seenValues.has(val)) continue
    seenValues.add(val)
    const prefix = rawKey.startsWith('--') ? 'css' : 'text'
    out.push({ value: val, kind: spec.kind, transport: spec.transport, source: isSigParam ? `${prefix}:url?sig` : `${prefix}:${rawKey}` })
  }
}
/** Consumption binding is derived from the transport kind (single source of truth, never a parallel table). */
export const bindingForTransport = (t: GridCapabilityTransport): string =>
  (t.kind === 'bearer' ? 'Authorization' : t.kind === 'cookie' ? 'Cookie' : t.kind === 'header' ? (t.headerName ?? 'x-api-key') : 'signing_key')

export function extractMintedCandidates(response: { readonly status?: number; readonly bodyText?: string; readonly headers?: Readonly<Record<string, string>> }): MintedCandidate[] {
  if (typeof response.status === 'number' && (response.status < 200 || response.status >= 600)) return []
  const out: MintedCandidate[] = []
  const seenValues = new Set<string>()
  const maxOut = 8
  if (typeof response.bodyText === 'string' && response.bodyText.length > 0) {
    const slice = response.bodyText.slice(0, MAX_MINT_PARSE_BYTES)
    let parsed: unknown = null
    try { parsed = JSON.parse(slice) } catch { parsed = null }
    const diagnosticTexts: string[] = []
    let visited = 0
    const walk = (node: unknown, depth: number, path: string | null): void => {
      if (!node || typeof node !== 'object' || visited >= 64 || out.length >= maxOut) return
      visited += 1
      if (Array.isArray(node)) { if (depth < 5) node.slice(0, 8).forEach((item, i) => walk(item, depth + 1, path !== null && !path.endsWith(']') ? `${path}[${i}]` : null)); return }
      const rec = node as Record<string, unknown>
      const hint = typeof rec.header === 'string' ? rec.header : (typeof rec.headerName === 'string' ? rec.headerName : '')
      const customHdr = hint.trim().toLowerCase().startsWith('x-') ? hint.trim().toLowerCase() : null
      for (const [key, val] of Object.entries(rec)) {
        if (out.length >= maxOut) break
        const childPath = path !== null && SAFE_JSON_KEY_RE.test(key) && path.length < 200 ? `${path}.${key}` : null
        if (typeof val === 'string') {
          const normKey = normalizeFieldKey(key)
          const spec = isUsableDiagnosticSecret(val) ? lookupFieldSpec(key) : undefined
          if (spec && !seenValues.has(val)) {
            seenValues.add(val)
            const transport: GridCapabilityTransport = customHdr !== null && spec.kind !== 'signing_key' ? { kind: 'header', headerName: customHdr } : spec.transport
            out.push({ value: val, kind: spec.kind, transport, ...(childPath !== null ? { source: childPath } : {}) })
          } else if (SIGNED_URL_KEYS.has(normKey) || (val.includes('?') && (val.startsWith('/') || val.toLowerCase().startsWith('http://') || val.toLowerCase().startsWith('https://')))) {
            extractUrlCandidates(val, childPath, SIGNED_URL_KEYS.has(normKey), seenValues, out, maxOut)
          } else if (JOB_HANDLE_KEYS.has(normKey) && isUsableDiagnosticSecret(val) && !seenValues.has(val)) {
            seenValues.add(val)
            out.push({ value: val, ...URL_HANDLE_SPEC, ...(childPath !== null ? { source: childPath } : {}) })
          } else if (!spec && diagnosticTexts.length < 24 && val.length >= 12 && (val.includes('=') || val.includes(':'))) {
            diagnosticTexts.push(val)
          }
        } else if (depth < 5 && val && typeof val === 'object') walk(val, depth + 1, childPath)
      }
    }
    if (parsed !== null) walk(parsed, 0, '$')
    if (parsed === null) scanDiagnosticText(slice, seenValues, out, maxOut)
    else for (const diag of diagnosticTexts) { if (out.length >= maxOut) break; scanDiagnosticText(diag, seenValues, out, maxOut) }
  }
  for (const [k, v] of Object.entries(response.headers ?? {})) {
    if (typeof v !== 'string' || v.length === 0 || out.length >= maxOut) continue
    const lower = k.toLowerCase(), trimmed = v.trim()
    if (lower === 'set-cookie') {
      const pair = (v.split(';')[0] ?? '').trim()
      if (pair.length >= 8 && pair.includes('=') && !seenValues.has(pair)) { seenValues.add(pair); out.push({ value: pair, kind: 'session', transport: { kind: 'cookie' }, source: 'header:set-cookie' }) }
    } else if (lower === 'location') {
      extractUrlCandidates(trimmed, 'header:location', false, seenValues, out, maxOut)
    } else if (lower === 'authorization') {
      const tok = trimmed.toLowerCase().startsWith('bearer ') ? trimmed.slice(7).trim() : trimmed
      if (isUsableDiagnosticSecret(tok) && !seenValues.has(tok)) { seenValues.add(tok); out.push({ value: tok, ...SESSION_BEARER, source: 'header:authorization' }) }
    } else if (RESPONSE_HEADER_SPECS[lower] && trimmed.length >= 8 && !seenValues.has(trimmed)) {
      seenValues.add(trimmed); out.push({ value: trimmed, ...RESPONSE_HEADER_SPECS[lower]!, source: `header:${lower}` })
    } else if (lower.startsWith('x-') && isUsableDiagnosticSecret(trimmed) && !seenValues.has(trimmed)) {
      const hdrSpec = lookupFieldSpec(lower.slice(2))
      if (hdrSpec) {
        seenValues.add(trimmed)
        const transport: GridCapabilityTransport = hdrSpec.kind === 'signing_key' ? hdrSpec.transport : { kind: 'header', headerName: lower }
        out.push({ value: trimmed, kind: hdrSpec.kind, transport, source: `header:${lower}` })
      }
    }
  }
  return out
}
export interface MintedCapabilitySummary {
  readonly id: string
  readonly kind: string
  readonly transport: string
  readonly source?: string
}
export function buildMintedCapabilitySummaries(
  mintedIds: readonly string[],
  getCapability: (id: string) => { readonly kind: string } | undefined,
  vault: ReadonlyMap<string, { readonly transport: GridCapabilityTransport }>,
  nodes: ReadonlyArray<{ readonly capabilityId: string; readonly sourceSelector?: string }>,
): { readonly mintedTransports: Record<string, string>; readonly capabilitiesMinted: MintedCapabilitySummary[] } {
  const mintedTransports: Record<string, string> = {}
  const capabilitiesMinted: MintedCapabilitySummary[] = []
  for (const id of mintedIds) {
    const cap = getCapability(id), rec = vault.get(id)
    if (!cap || !rec) continue
    const transport = cap.kind !== 'signing_key' && rec.transport.kind === 'signing_key' ? 'url' : transportLabel(rec.transport)
    mintedTransports[id] = transport
    const source = nodes.find(n => n.capabilityId === id)?.sourceSelector
    capabilitiesMinted.push({ id: `cap:${id}`, kind: cap.kind, transport, ...(source ? { source } : {}) })
  }
  return { mintedTransports, capabilitiesMinted }
}
export const isPlainRecord = (value: unknown): value is Record<string, unknown> => value !== null && typeof value === 'object' && !Array.isArray(value)
export const summarizeText = (value: string): string => (value.length <= 80 ? value : `${value.slice(0, 80)}...`)
/** Raw C0 control chars or DEL (NUL, TAB, CR, LF): never valid in any wire field. `hasWhitespace`: any `\s` (valid only in query values). */
export const hasControlChars = (value: string): boolean => /[\u0000-\u001f\u007f]/.test(value)
export const hasWhitespace = (value: string): boolean => /\s/u.test(value)
/** Combined guard for opaque single-token fields (origins, URLs, secrets, persona / class ids). */
export const hasControlOrSpace = (value: string): boolean => hasControlChars(value) || hasWhitespace(value)
/** Percent-encode whitespace inside the query component only (path segments with whitespace stay invalid -> null). */
function encodeQueryWhitespace(pathAndQuery: string): string | null {
  const q = pathAndQuery.indexOf('?'), pathPart = q < 0 ? pathAndQuery : pathAndQuery.slice(0, q)
  return hasWhitespace(pathPart) ? null : q < 0 ? pathAndQuery : `${pathPart}${pathAndQuery.slice(q).replace(/\s/gu, encodeURIComponent)}`
}
export function coerceStringRecord(value: unknown): Record<string, string> {
  if (!isPlainRecord(value)) return {}
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(value)) if (typeof k === 'string' && k.length > 0 && v !== undefined && v !== null) out[k] = String(v)
  return out
}
const INTERNAL_TOOL_NAMES: ReadonlySet<string> = new Set(['http_send', 'hmac_sign', 'race_burst', 'fork_branch', 'verify_chain', 'read_source', 'grep_source', 'complete'])
const ASYNC_STUB_KEYS: ReadonlySet<string> = new Set(['jobid', 'exportid', 'signedurl', 'downloadurl', 'pollurl', 'statusurl', 'traceurl'])
const ASYNC_NEXT_STEP_HINT = '202/async job or download URL returned — do NOT call verify_chain on this stub! Poll the job/export/trace endpoint with the exact returned ID and fetch any returned signed/download URL to reach terminal impact, then call verify_chain on that terminal exchange.'
/** Coerce `action.query` while stripping leaked internal tool metadata (`tool`, `callId`). */
export function sanitizeQueryRecord(value: unknown): Record<string, string> | undefined {
  if (!isPlainRecord(value)) return undefined
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(value)) {
    if (typeof k !== 'string' || k.length === 0 || v === undefined || v === null) continue
    const sv = String(v)
    if (k === 'tool' && INTERNAL_TOOL_NAMES.has(sv)) continue
    if (k === 'callId' && (sv.startsWith('call_') || sv.includes('|fc_'))) continue
    out[k] = sv
  }
  return Object.keys(out).length > 0 ? out : undefined
}
/** Detect 202 Accepted or async job/signed-URL JSON stubs so the investigator polls/fetches instead of verifying the stub. */
export function buildAsyncNextStepHint(status: number, bodyText?: string): string | undefined {
  if (status === 202) return ASYNC_NEXT_STEP_HINT
  if (status < 200 || status >= 300 || typeof bodyText !== 'string' || bodyText.length === 0) return undefined
  let parsed: unknown = null
  try { parsed = JSON.parse(bodyText.slice(0, MAX_MINT_PARSE_BYTES)) } catch { return undefined }
  const q: Array<{ node: unknown; depth: number }> = [{ node: parsed, depth: 0 }]
  for (let visited = 0; q.length > 0 && visited < 32; ) {
    const { node, depth } = q.shift()!
    if (!node || typeof node !== 'object' || Array.isArray(node)) continue
    visited += 1
    for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
      if (typeof v === 'string' && v.trim().length > 0 && ASYNC_STUB_KEYS.has(normalizeFieldKey(k))) return ASYNC_NEXT_STEP_HINT
      if (depth < 2 && v && typeof v === 'object' && !Array.isArray(v)) q.push({ node: v, depth: depth + 1 })
    }
  }
  return undefined
}
export function normalizeHttpOriginAndPath(
  rawOrigin: unknown,
  rawPath: unknown,
): { ok: true; origin: string; rawOriginTrimmed: string; path: string } | { ok: false; errorCode: 'MALFORMED_ORIGIN' | 'MALFORMED_PATH'; message: string; hint: string } {
  const errO = (message: string, hint: string) => ({ ok: false as const, errorCode: 'MALFORMED_ORIGIN' as const, message, hint })
  const errP = (message: string, hint: string) => ({ ok: false as const, errorCode: 'MALFORMED_PATH' as const, message, hint })
  if (typeof rawOrigin !== 'string' || rawOrigin.trim().length === 0) return errO('http_send requires a non-empty origin string.', 'Pass a valid http(s) origin such as http://127.0.0.1:PORT.')
  const originTrimmed = rawOrigin.trim()
  if (hasControlOrSpace(originTrimmed)) return errO(`Origin contains whitespace or control characters: ${summarizeText(originTrimmed)}`, 'Pass only scheme://host[:port] with no spaces or control characters.')
  let parsedOrigin: URL
  try { parsedOrigin = new URL(originTrimmed) } catch { return errO(`Origin is not a valid URL: ${summarizeText(originTrimmed)}`, 'Include scheme and host, e.g. http://127.0.0.1:PORT.') }
  if (parsedOrigin.protocol !== 'http:' && parsedOrigin.protocol !== 'https:') return errO(`Unsupported origin protocol '${parsedOrigin.protocol}'.`, 'Use an approved http:// or https:// target origin.')
  if (typeof rawPath !== 'string') return errP('http_send requires path to be a string.', 'Pass a relative path starting with / (e.g. /v1/orgs).')
  const encodedPath = hasControlChars(rawPath.trim()) ? null : encodeQueryWhitespace(rawPath.trim())
  if (encodedPath === null) return errP(`Path contains whitespace or control characters: ${summarizeText(rawPath.trim())}`, 'URL-encode spaces and remove control characters; pass a clean relative /path.')
  let trimmedPath = encodedPath
  if (trimmedPath.length === 0) trimmedPath = '/'
  else if (trimmedPath.startsWith('http://') || trimmedPath.startsWith('https://')) {
    try {
      const full = new URL(trimmedPath)
      if (full.origin.toLowerCase() !== parsedOrigin.origin.toLowerCase()) return errP(`Full URL path origin '${full.origin}' does not match origin '${parsedOrigin.origin}'.`, 'Put scheme+host in origin and pass only the relative /path in path.')
      trimmedPath = `${full.pathname}${full.search}`
    } catch { return errP(`Path URL is malformed: ${summarizeText(trimmedPath)}`, 'Pass a relative path starting with / (e.g. /v1/resource).') }
  } else if (trimmedPath.startsWith('//')) return errP(`Protocol-relative path is not allowed: ${summarizeText(trimmedPath)}`, 'Pass a single-slash relative path like /v1/resource.')
  else if (!trimmedPath.startsWith('/')) trimmedPath = `/${trimmedPath}`
  try {
    const resolved = new URL(trimmedPath, parsedOrigin.origin)
    if (resolved.origin.toLowerCase() !== parsedOrigin.origin.toLowerCase()) return errP(`Path resolved outside origin '${parsedOrigin.origin}'.`, 'Pass a relative path starting with / without host overrides.')
    return { ok: true, origin: parsedOrigin.origin.toLowerCase(), rawOriginTrimmed: parsedOrigin.origin, path: trimmedPath }
  } catch { return errP(`Path is malformed: ${summarizeText(trimmedPath)}`, 'Pass a valid relative path starting with / (e.g. /v1/resource).') }
}
export function transportLabel(t: GridCapabilityTransport): string {
  return t.kind === 'header' ? `header:${t.headerName ?? 'x-api-key'}` : t.kind
}
function isSensitivePath(pathTemplate: string): boolean {
  for (const seg of pathTemplate.toLowerCase().split('/')) for (const tok of seg.split('-')) if (SENSITIVE_PATH_STEMS.has(tok)) return true
  return false
}
export interface CreatedResourceIdCandidate {
  readonly value: string
  readonly jsPath: string
  readonly isIdKey: boolean
}
const CREATED_ID_KEY_RE = /^(?:id|.*_id|.*Id|slug|ref|handle|code)$/i
const SAFE_JS_IDENT_RE = /^[A-Za-z_$][A-Za-z0-9_$]*$/

/** Extract string/integer values from a POST 200/201 response JSON (across deep GraphQL/tRPC/REST nesting) that literally occur in downstream request path/query/body values. */
export function extractCreatedResourceIds(responseJson: unknown, downstreamTokens: ReadonlySet<string>): CreatedResourceIdCandidate[] {
  if (!responseJson || typeof responseJson !== 'object' || downstreamTokens.size === 0) return []
  const byValue = new Map<string, CreatedResourceIdCandidate>()
  let visited = 0
  const walk = (node: unknown, jsPath: string, depth: number, lastKey: string): void => {
    if (depth > 12 || visited >= 512 || node === null || node === undefined) return
    visited += 1
    if (typeof node === 'string' || (typeof node === 'number' && Number.isSafeInteger(node) && CREATED_ID_KEY_RE.test(lastKey))) {
      const val = String(node).trim()
      const minLen = typeof node === 'number' ? 1 : 4
      if (val.length < minLen || val.length > 128 || val.startsWith('cap:') || val.toLowerCase().includes('[redacted')) return
      if (!downstreamTokens.has(val) || TOKEN_FIELD_SPECS.has(normalizeFieldKey(lastKey))) return
      const isIdKey = CREATED_ID_KEY_RE.test(lastKey)
      const prev = byValue.get(val)
      if (!prev || (!prev.isIdKey && isIdKey)) byValue.set(val, { value: val, jsPath, isIdKey })
      return
    }
    if (Array.isArray(node)) {
      for (let i = 0; i < Math.min(node.length, 24); i += 1) walk(node[i], `${jsPath}?.[${i}]`, depth + 1, lastKey)
      return
    }
    if (typeof node === 'object') {
      for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
        const nextPath = SAFE_JS_IDENT_RE.test(k) ? `${jsPath}?.${k}` : `${jsPath}?.[${JSON.stringify(k)}]`
        walk(v, nextPath, depth + 1, k)
      }
    }
  }
  walk(responseJson, 'json', 0, '')
  return [...byValue.values()].sort((a, b) => Number(b.isIdKey) - Number(a.isIdKey) || b.value.length - a.value.length || (a.value < b.value ? -1 : 1))
}

const API_VERSION_SEGMENTS: ReadonlySet<string> = new Set(['api', 'v1', 'v2', 'v3'])
const TERMINAL_READ_STEMS: ReadonlySet<string> = new Set('file files export exports download downloads document documents vault vaults secret secrets artifact artifacts trace traces report reports archive backup'.split(' '))
const isAnonId = (id: string): boolean => id === '' || id === 'anon' || id === 'anonymous'

/** True for object/file/export/document/vault GET targets (>=2 non-version segments, terminal data stem, or non-empty query token); excludes bare collection GETs. */
export function isTerminalReadTarget(rawPath: string, hasQueryToken = false): boolean {
  const [pathname = '/', rawQuery = ''] = rawPath.split('?')
  if (hasQueryToken || rawQuery.trim().length > 0) return true
  const rawSegs = pathname.toLowerCase().split('/').filter(Boolean)
  let start = 0
  while (start < rawSegs.length && API_VERSION_SEGMENTS.has(rawSegs[start]!)) start += 1
  const segs = rawSegs.slice(start)
  return segs.length >= 2 || segs.some(s => TERMINAL_READ_STEMS.has(s))
}

export function buildVerifyHint(
  method: string, pathTemplate: string, status: number, exchangeId: string,
  mintedCount: number, unlockCount: number, capabilityId: string | undefined, principalId: string,
  opts?: { readonly priorDeniedOnRoute?: boolean; readonly usedCapability?: boolean; readonly hasQueryToken?: boolean },
): string | undefined {
  if (status < 200 || status >= 300 || status === 202) return undefined
  const upperMethod = method.toUpperCase(), isMutating = MUTATING_METHODS.has(upperMethod)
  const usedCap = capabilityId !== undefined || opts?.usedCapability === true
  if (isMutating && opts?.priorDeniedOnRoute === true) {
    return `Mutating 2xx (${status}) succeeded on ${upperMethod} ${pathTemplate} (exchangeId=${exchangeId}) ${usedCap ? 'using a capability ' : ''}after another persona/credential received 401/403 on this route template. Call verify_chain({"terminalExchangeId":"${exchangeId}"}) now.`
  }
  if (upperMethod === 'GET' && status === 200) {
    const terminalTarget = isTerminalReadTarget(pathTemplate, opts?.hasQueryToken === true)
    if (usedCap && (terminalTarget || pathTemplate.includes('cap:cap'))) {
      return `Capability-unlocked GET 200 succeeded on ${pathTemplate} (exchangeId=${exchangeId}). Call verify_chain({"terminalExchangeId":"${exchangeId}"}) now.`
    }
    if (opts?.priorDeniedOnRoute === true && terminalTarget) {
      return `GET 200 succeeded on ${pathTemplate} (exchangeId=${exchangeId}) after a prior 400/401/403/404 on this route template. Call verify_chain({"terminalExchangeId":"${exchangeId}"}) now.`
    }
    if ((mintedCount === 0 && unlockCount === 0) || !terminalTarget) return undefined
  }
  const isLowPriv = !isAnonId(principalId.toLowerCase())
  if (!isMutating && mintedCount === 0 && unlockCount === 0 && !usedCap && !(isLowPriv && isSensitivePath(pathTemplate))) return undefined
  return `2xx observed on ${upperMethod} ${pathTemplate} (exchangeId=${exchangeId}). If this violates a security invariant or completes a chain, call verify_chain({"terminalExchangeId":"${exchangeId}"}) now.`
}

export interface AutoVerifyExchangeView {
  readonly exchangeId: string; readonly seq: number; readonly origin: string; readonly method: string; readonly path: string
  readonly query?: Readonly<Record<string, string>>; readonly headers?: Readonly<Record<string, string>>; readonly status: number
  readonly personaId?: string; readonly consumedCapabilities?: readonly string[]; readonly mintedCapabilities?: readonly string[]
  readonly derivedCryptoBindings?: ReadonlyArray<{ readonly kind: string }>; readonly isRaceBurst?: boolean
  readonly arm?: 'probe' | 'setup' | 'control' // experiment arm (absent => probe)
}

export interface AutoVerifyCandidate {
  readonly exchangeId: string
  readonly reason: 'capability_bypass_mutation' | 'cross_persona_bypass_mutation' | 'race_burst_anomaly' | 'post_race_readback' | 'capability_terminal_get' | 'prior_denied_terminal_get'
  readonly invariant?: string
}

const isStateSnapshotPath = (path: string): boolean =>
  path.split('?')[0]!.toLowerCase().split('/').filter(Boolean).some(s => STATE_SNAPSHOT_SEGMENTS.has(s))

/** Select up to `maxCandidates` unverified high-signal terminal exchanges for the end-of-branch auto-verify safety net. */
export function selectAutoVerifyCandidates(params: {
  readonly allExchanges: readonly AutoVerifyExchangeView[]; readonly branchStartIndex: number
  readonly alreadyVerifiedIds: ReadonlySet<string>; readonly normalizePathTemplate: (path: string) => string; readonly maxCandidates?: number
}): AutoVerifyCandidate[] {
  const { allExchanges, branchStartIndex, alreadyVerifiedIds, normalizePathTemplate } = params
  const maxCandidates = Math.max(0, Math.min(2, params.maxCandidates ?? 2))
  if (maxCandidates === 0 || branchStartIndex >= allExchanges.length) return []

  // Index route templates where any exchange observed 400/401/403/404 (with persona/status/cap info).
  const deniedByRoute = new Map<string, Array<{ persona: string; status: number; hasCap: boolean; seq: number }>>()
  for (const ex of allExchanges) {
    if (ex.status !== 400 && ex.status !== 401 && ex.status !== 403 && ex.status !== 404) continue
    const key = `${ex.origin.toLowerCase()} ${ex.method.toUpperCase()} ${normalizePathTemplate(ex.path)}`
    const list = deniedByRoute.get(key) ?? []
    list.push({ persona: (ex.personaId ?? '').trim().toLowerCase(), status: ex.status, hasCap: (ex.consumedCapabilities?.length ?? 0) > 0, seq: ex.seq })
    deniedByRoute.set(key, list)
  }

  const branchEx = allExchanges.slice(Math.max(0, branchStartIndex))
  const raceCounts = new Map<string, number>()
  for (const ex of branchEx) {
    if (ex.isRaceBurst === true && ex.status >= 200 && ex.status < 300 && MUTATING_METHODS.has(ex.method.toUpperCase())) {
      const k = `${ex.origin.toLowerCase()}|${ex.method.toUpperCase()}|${ex.path.split('?')[0]}`
      raceCounts.set(k, (raceCounts.get(k) ?? 0) + 1)
    }
  }
  const ranked: Array<{ score: number; seq: number; dedupKey: string; candidate: AutoVerifyCandidate }> = []
  for (let i = 0; i < branchEx.length; i += 1) {
    const ex = branchEx[i]!
    if ((ex.arm ?? 'probe') !== 'probe') continue // C17: setup / control arms are never verify terminals
    if (alreadyVerifiedIds.has(ex.exchangeId) || ex.status < 200 || ex.status >= 300 || ex.status === 202) continue
    const method = ex.method.toUpperCase(), origin = ex.origin.toLowerCase(), pathTpl = normalizePathTemplate(ex.path)
    const routeKey = `${origin} ${method} ${pathTpl}`, persona = (ex.personaId ?? '').trim().toLowerCase()
    const hasDerived = (ex.derivedCryptoBindings?.length ?? 0) > 0
    const hasCap = (ex.consumedCapabilities?.length ?? 0) > 0 || hasDerived

    if (MUTATING_METHODS.has(method)) {
      const denials = deniedByRoute.get(routeKey)
      const hasDistinctDenial = Boolean(denials?.some(d => (d.status === 401 || d.status === 403) && d.seq < ex.seq && (d.persona !== persona || (hasCap && !d.hasCap))))
      if (hasDistinctDenial) {
        ranked.push({
          score: hasDerived ? 100 : (hasCap ? 95 : 85), seq: ex.seq, dedupKey: `mut:${routeKey}`,
          candidate: { exchangeId: ex.exchangeId, reason: hasCap ? 'capability_bypass_mutation' : 'cross_persona_bypass_mutation', ...(hasDerived ? { invariant: 'trust_boundary_forgery' } : {}) },
        })
        continue
      }
      const clusterKey = `${origin}|${method}|${ex.path.split('?')[0]}`
      if (ex.isRaceBurst === true && (raceCounts.get(clusterKey) ?? 0) >= 2) {
        ranked.push({ score: 80, seq: ex.seq, dedupKey: `race:${clusterKey}`, candidate: { exchangeId: ex.exchangeId, reason: 'race_burst_anomaly', invariant: 'state_conservation' } })
      }
    } else if (method === 'GET') {
      if (ex.status === 200) {
        const hasQuery = Boolean(ex.query && Object.keys(ex.query).length > 0)
        const hasInlineCap = ex.path.includes('cap:cap') || Object.values(ex.query ?? {}).some(v => v.includes('cap:cap')) || Object.values(ex.headers ?? {}).some(v => v.includes('cap:cap'))
        const terminalTarget = isTerminalReadTarget(ex.path, hasQuery)
        if ((hasCap || hasInlineCap) && (terminalTarget || hasInlineCap)) {
          ranked.push({ score: (ex.mintedCapabilities?.length ?? 0) > 0 ? 78 : 90, seq: ex.seq, dedupKey: `getcap:${routeKey}`, candidate: { exchangeId: ex.exchangeId, reason: 'capability_terminal_get' } })
          continue
        }
        if (terminalTarget && deniedByRoute.get(routeKey)?.some(d => d.seq < ex.seq && !(d.status === 401 && isAnonId(d.persona) && !isAnonId(persona)))) {
          ranked.push({ score: 82, seq: ex.seq, dedupKey: `getdeny:${routeKey}`, candidate: { exchangeId: ex.exchangeId, reason: 'prior_denied_terminal_get' } })
          continue
        }
      }
      if (!isStateSnapshotPath(ex.path)) continue
      let prevRace: AutoVerifyExchangeView | undefined
      for (let j = i - 1; j >= 0; j -= 1) {
        const p = branchEx[j]!
        if (p.method.toUpperCase() === 'GET') continue
        const pk = `${p.origin.toLowerCase()}|${p.method.toUpperCase()}|${p.path.split('?')[0]}`
        if (p.status >= 200 && p.status < 300 && MUTATING_METHODS.has(p.method.toUpperCase())
          && p.isRaceBurst === true && (raceCounts.get(pk) ?? 0) >= 2 && sameAccountOrAnon(p.personaId, ex.personaId)) prevRace = p
        break
      }
      if (prevRace && !alreadyVerifiedIds.has(prevRace.exchangeId)) {
        const pk = `${prevRace.origin.toLowerCase()}|${prevRace.method.toUpperCase()}|${prevRace.path.split('?')[0]}`
        ranked.push({ score: 75, seq: ex.seq, dedupKey: `race:${pk}`, candidate: { exchangeId: ex.exchangeId, reason: 'post_race_readback', invariant: 'state_conservation' } })
      }
    }
  }

  ranked.sort((a, b) => b.score - a.score || b.seq - a.seq)
  const out: AutoVerifyCandidate[] = []
  const seenKeys = new Set<string>()
  for (const item of ranked) {
    if (seenKeys.has(item.dedupKey)) continue
    seenKeys.add(item.dedupKey)
    out.push(item.candidate)
    if (out.length >= maxCandidates) break
  }
  return out
}

export interface DerivedScriptDraftView {
  readonly terminal: {
    readonly origin: string; readonly method: string; readonly path: string; readonly status?: number; readonly hostExchangeId?: string
    readonly readbacks?: {
      readonly preMutation?: { readonly source?: string; readonly hostExchangeId?: string; readonly request: { readonly origin: string; readonly method: string; readonly path: string; readonly personaId?: string } }
      readonly postMutation?: { readonly source?: string; readonly hostExchangeId?: string; readonly request: { readonly origin: string; readonly method: string; readonly path: string; readonly personaId?: string } }
    }
  }
  readonly control?: { readonly source: 'observed' | 'synthesized'; readonly observedStatus?: number; readonly hostExchangeId?: string; readonly request: { readonly origin: string; readonly method: string; readonly path: string; readonly personaId?: string } }
  readonly hops: ReadonlyArray<{
    readonly hopId: string; readonly origin: string; readonly method: string; readonly path: string; readonly status: number; readonly hostExchangeId?: string
    readonly personaId?: string; readonly consumedCapabilities?: readonly string[]
    readonly derivations: ReadonlyArray<{ readonly kind: 'hmac' | 'hash'; readonly alg?: string; readonly inputHandles: readonly string[]; readonly outputHandle: string; readonly bindingLocation?: string }>
  }>
  readonly causalEdges: ReadonlyArray<{ readonly kind: string; readonly fromHopId: string; readonly toHopId: string; readonly sourceCapabilityId?: string; readonly alg?: string }>
}

const sameAccountOrAnon = (a?: string, b?: string): boolean => {
  const na = (a ?? '').trim().toLowerCase(), nb = (b ?? '').trim().toLowerCase()
  if (!na || !nb || na === 'anon' || na === 'anonymous' || nb === 'anon' || nb === 'anonymous') return true
  return na === nb || na.split('__')[0] === nb.split('__')[0]
}
const hasFiniteNum = (node: unknown, d = 0): boolean => {
  if (typeof node === 'number' && Number.isFinite(node)) return true
  if (d > 2 || !node || typeof node !== 'object') return false
  return (Array.isArray(node) ? node.slice(0, 8) : Object.values(node as Record<string, unknown>)).some(v => hasFiniteNum(v, d + 1))
}
const STATE_SNAPSHOT_SEGMENTS: ReadonlySet<string> = new Set('balance balances ledger wallet wallets credits account accounts'.split(' '))
const REVOCATION_ACTION_SEGMENTS: ReadonlySet<string> = new Set('revoke revocation revoked logout log_out log-out signout sign_out sign-out logoff invalidate terminate deactivate disable suspend demote downgrade expire'.split(' '))
const REVOCATION_CRED_SEGMENTS: ReadonlySet<string> = new Set('session sessions token tokens api_key api_keys api-key api-keys apikey apikeys keys pat pats credential credentials grant grants membership memberships members invite invites invitation invitations refresh_token refresh_tokens refresh-token refresh-tokens role roles'.split(' '))

export function isRevocationExchange(ex: Pick<DerivedScriptRecordedExchange, 'method' | 'pathAndQuery' | 'status'>): boolean {
  const method = (ex.method || 'GET').toUpperCase()
  if (!MUTATING_METHODS.has(method) || ex.status < 200 || ex.status >= 300) return false
  const segs = (ex.pathAndQuery.split('?')[0] ?? '/').toLowerCase().split('/').filter(Boolean)
  return segs.some(s => REVOCATION_ACTION_SEGMENTS.has(s)) || (method === 'DELETE' && segs.slice(-3).some(s => REVOCATION_CRED_SEGMENTS.has(s)))
}

/** Resolve a draft to host exchange ids: every threaded `hostExchangeId` (terminal/hops/control/readback, or the caller's verbatim `terminalExchangeId`) resolves VERBATIM by id — never fuzzily re-matched to a different exchange; origin/method/path matching is only the fallback for draft nodes that carry no host id (recorded-transcript stubs, legacy callers). */
export function matchHostExchangeIds(
  draft: Pick<DerivedScriptDraftView, 'terminal' | 'hops' | 'control'> & { readonly causalEdges?: DerivedScriptDraftView['causalEdges'] },
  recorded: readonly DerivedScriptRecordedExchange[],
  vulnClass?: string,
  opts: { readonly victimSetup?: boolean; readonly terminalExchangeId?: string | undefined } = {},
): { exchangeIds: string[]; terminalExchangeId?: string; controlExchangeId?: string; readbackExchangeId?: string; revocationExchangeId?: string } {
  const used = new Set<string>()
  const pathMatches = (recPath: string, draftPath: string): boolean => {
    if (recPath === draftPath) return true
    if (!draftPath.includes('cap:cap')) return false
    const rs = recPath.split('/'), ds = draftPath.split('/')
    if (ds.length === 2 && ds[1]!.startsWith('cap:cap')) return recPath.startsWith('/')
    return rs.length === ds.length && ds.every((d, i) => d === rs[i] || (d.includes('cap:cap') && rs[i]!.length > 0))
  }
  const pick = (origin: string, method: string, path: string, status?: number, maxIdx = recorded.length - 1, preferredPersona?: string): string | undefined => {
    const o = origin.toLowerCase(), m = method.toUpperCase(), p = path.split('?')[0] ?? '/', pref = (preferredPersona ?? '').trim().toLowerCase()
    const matches = (ex: DerivedScriptRecordedExchange): boolean =>
      !used.has(ex.exchangeId) && ex.origin.toLowerCase() === o && ex.method.toUpperCase() === m && pathMatches(ex.pathAndQuery.split('?')[0] ?? '/', p) && (status === undefined || ex.status === status)
    if (pref && pref !== 'anon' && pref !== 'anonymous') {
      for (let i = Math.min(maxIdx, recorded.length - 1); i >= 0; i -= 1) {
        const ex = recorded[i]!
        if (matches(ex) && (!ex.persona || sameAccountOrAnon(ex.persona, pref))) { used.add(ex.exchangeId); return ex.exchangeId }
      }
    }
    for (let i = Math.min(maxIdx, recorded.length - 1); i >= 0; i -= 1) {
      const ex = recorded[i]!
      if (matches(ex)) { used.add(ex.exchangeId); return ex.exchangeId }
    }
    return undefined
  }
  // C17-E1 verbatim host id (the broker id IS the engine id): never fuzzily re-matched; unresolved / mis-threaded => unbound.
  type Ok = (ex: DerivedScriptRecordedExchange) => boolean
  const exact = (id: string | undefined, n: { origin: string; method: string }, fuzzy: () => string | undefined, ok: Ok = () => true) => {
    if (!id) return fuzzy() // legacy fallback ONLY for draft nodes carrying no host id
    const ex = recorded.find(r => r.exchangeId === id), sameOrigin = ex?.origin.toLowerCase() === n.origin.toLowerCase()
    if (!ex || !sameOrigin || ex.method.toUpperCase() !== n.method.toUpperCase() || !ok(ex)) return undefined
    used.add(ex.exchangeId); return ex.exchangeId
  }
  const t = draft.terminal
  let terminalExchangeId = exact(opts.terminalExchangeId ?? t.hostExchangeId, t, () => pick(t.origin, t.method, t.path, t.status))
  let termIdx = terminalExchangeId ? recorded.findIndex(ex => ex.exchangeId === terminalExchangeId) : recorded.length - 1
  let termEx = termIdx >= 0 ? recorded[termIdx] : undefined, readbackExchangeId: string | undefined

  // Pivot `economic_conservation` GET readback after a race_burst to that race_burst + readbackExchangeId.
  if (vulnClass === 'economic_conservation' && termEx && termEx.method.toUpperCase() === 'GET' && termIdx > 0) {
    let lastMutIdx = -1
    for (let i = termIdx - 1; i >= 0; i -= 1) {
      const cand = recorded[i]!
      if (cand.method.toUpperCase() === 'GET') continue
      if (MUTATING_METHODS.has(cand.method.toUpperCase()) && cand.status >= 200 && cand.status < 300 && sameAccountOrAnon(cand.persona, termEx.persona)) lastMutIdx = i
      break
    }
    if (lastMutIdx >= 0) {
      const raceRep = recorded[lastMutIdx]!
      const raceSibs = recorded.slice(0, termIdx).filter(ex => ex.origin.toLowerCase() === raceRep.origin.toLowerCase() && ex.method.toUpperCase() === raceRep.method.toUpperCase() && ex.pathAndQuery === raceRep.pathAndQuery && sameAccountOrAnon(ex.persona, raceRep.persona))
      if (raceSibs.length >= 2) { readbackExchangeId = termEx.exchangeId; terminalExchangeId = raceRep.exchangeId; termIdx = lastMutIdx; termEx = raceRep; used.add(raceRep.exchangeId) }
    }
  }
  const termOrigin = draft.terminal.origin.toLowerCase()
  const edgeHops = new Set((draft.causalEdges ?? []).flatMap(e => [e.fromHopId, e.toHopId]))
  const matchedHops: string[] = []
  for (let i = 0; i < draft.hops.length; i += 1) {
    const hop = draft.hops[i]!
    if (opts.victimSetup && hop.origin.toLowerCase() !== termOrigin && !edgeHops.has(hop.hopId)) continue
    const lastSame = i === draft.hops.length - 1 && hop.method.toUpperCase() === termEx?.method.toUpperCase() ? terminalExchangeId : ''
    const maxIdx = termIdx >= 0 ? termIdx : recorded.length - 1
    const fuzzy = (): string | undefined => (lastSame || pick(hop.origin, hop.method, hop.path, hop.status, maxIdx, hop.personaId))
    const id = exact(hop.hostExchangeId, hop, fuzzy)
    if (id && id !== readbackExchangeId && !matchedHops.includes(id)) matchedHops.push(id)
  }
  if (terminalExchangeId && !matchedHops.includes(terminalExchangeId)) matchedHops.push(terminalExchangeId)
  if (vulnClass === 'economic_conservation' && termEx && MUTATING_METHODS.has(termEx.method.toUpperCase())) {
    const siblings = recorded.filter(ex => ex.exchangeId !== termEx.exchangeId && ex.origin.toLowerCase() === termEx.origin.toLowerCase() && ex.method.toUpperCase() === termEx.method.toUpperCase() && ex.pathAndQuery === termEx.pathAndQuery && sameAccountOrAnon(ex.persona, termEx.persona)).slice(-9)
    for (const s of siblings) if (!matchedHops.includes(s.exchangeId)) matchedHops.push(s.exchangeId)
  }
  let revocationExchangeId: string | undefined
  if (vulnClass === 'temporal_revocation' && termEx && termIdx > 0) {
    const prior = recorded.slice(0, termIdx)
    const revEx = [...prior].reverse().find(c => isRevocationExchange(c) && sameAccountOrAnon(c.persona, termEx.persona)) ?? [...prior].reverse().find(c => isRevocationExchange(c))
    if (revEx) { revocationExchangeId = revEx.exchangeId; if (!matchedHops.includes(revocationExchangeId)) matchedHops.unshift(revocationExchangeId) }
  }
  const termHop = draft.hops[draft.hops.length - 1]
  const termUsesCap = (termHop?.consumedCapabilities?.length ?? 0) > 0 || draft.terminal.path.includes('cap:')
  const termPersona = (termEx?.persona ?? termHop?.personaId ?? '').trim().toLowerCase()
  const requireExactCtrlPersona = !termUsesCap && !isAnonId(termPersona)
  // 2-persona victim-setup: keep the autocompiler's OBSERVED anon 401/403 denial (a clean unauthenticated control the kernel's
  // victim-setup invariant accepts) instead of dropping it for a synthesized attacker control that 200s on the vulnerable route.
  const ctrl = draft.control, anonCtrl = opts.victimSetup === true && ctrl?.source === 'observed' && isAnonId((ctrl.request.personaId ?? '').trim().toLowerCase()) && (ctrl.observedStatus === 401 || ctrl.observedStatus === 403)
  const ctrlPersonaOk = (persona?: string): boolean => { const p = (persona ?? '').trim().toLowerCase(); return anonCtrl ? isAnonId(p) : p === termPersona }
  const pickCtrl = (origin: string, method: string, path: string, status?: number): string | undefined => {
    if (!requireExactCtrlPersona) return pick(origin, method, path, status, recorded.length - 1, draft.control?.request.personaId ?? (isAnonId(termPersona) ? undefined : termPersona))
    const o = origin.toLowerCase(), m = method.toUpperCase(), p = path.split('?')[0] ?? '/'
    for (let i = recorded.length - 1; i >= 0; i -= 1) {
      const ex = recorded[i]!
      if (!used.has(ex.exchangeId) && ex.origin.toLowerCase() === o && ex.method.toUpperCase() === m && pathMatches(ex.pathAndQuery.split('?')[0] ?? '/', p) && (status === undefined || ex.status === status) && ctrlPersonaOk(ex.persona)) { used.add(ex.exchangeId); return ex.exchangeId }
    }
    return undefined
  }
  const ctrlReq = draft.control?.request, obsStatus = draft.control?.observedStatus
  const observedCtrl = (): string | undefined => (ctrlReq ? pickCtrl(ctrlReq.origin, ctrlReq.method, ctrlReq.path, obsStatus) : undefined)
  const ctrlOk: Ok = ex => !used.has(ex.exchangeId) && (obsStatus === undefined || ex.status === obsStatus)
    && (!requireExactCtrlPersona || ctrlPersonaOk(ex.persona))
  let controlExchangeId = draft.control?.source === 'observed'
    ? exact(draft.control.hostExchangeId, draft.control.request, observedCtrl, ctrlOk) ?? observedCtrl() // guarded fallback, never weaker
    : (pickCtrl(draft.terminal.origin, draft.terminal.method, draft.terminal.path, 403) ?? pickCtrl(draft.terminal.origin, draft.terminal.method, draft.terminal.path, 401))
  if (vulnClass === 'temporal_revocation' && termEx) {
    const revIdx = revocationExchangeId ? recorded.findIndex(ex => ex.exchangeId === revocationExchangeId) : -1
    const afterRev = revIdx >= 0 ? recorded.slice(revIdx + 1) : recorded, termPath = termEx.pathAndQuery.split('?')[0]
    const isDenied = (ex: DerivedScriptRecordedExchange) => (ex.status === 401 || ex.status === 403) && sameAccountOrAnon(ex.persona, termEx.persona)
    const picked = afterRev.find(ex => isDenied(ex) && (ex.origin.toLowerCase() !== termEx.origin.toLowerCase() || ex.pathAndQuery.split('?')[0] !== termPath)) ?? afterRev.find(isDenied)
    if (picked && (revIdx >= 0 || !controlExchangeId)) controlExchangeId = picked.exchangeId
  }
  if (termEx && !readbackExchangeId && (vulnClass === 'economic_conservation' || MUTATING_METHODS.has(termEx.method.toUpperCase()))) {
    const obsRbD = draft.terminal.readbacks?.postMutation?.source === 'observed' ? draft.terminal.readbacks.postMutation : (vulnClass === 'economic_conservation' && draft.terminal.readbacks?.preMutation?.source === 'observed' ? draft.terminal.readbacks.preMutation : undefined), obsRb = obsRbD?.request
    const econ = vulnClass === 'economic_conservation', rb = obsRb
    const rbOk: Ok = ex => ex.exchangeId !== terminalExchangeId && (!econ || ex.status === 200)
    const rbPick = (): string | undefined => rb && pick(rb.origin, rb.method, rb.path, econ ? 200 : undefined, undefined, rb.personaId)
    if (rb) readbackExchangeId = exact(obsRbD?.hostExchangeId, rb, rbPick, rbOk)
    if (!readbackExchangeId && vulnClass === 'economic_conservation') {
      readbackExchangeId = recorded.filter(ex => ex.method.toUpperCase() === 'GET' && ex.status >= 200 && ex.status < 300 && ex.origin.toLowerCase() === termEx.origin.toLowerCase() && ex.exchangeId !== terminalExchangeId && sameAccountOrAnon(ex.persona, termEx.persona))
        .map(ex => {
          const json = ex.responseJson ?? (() => { try { return ex.responseBody ? JSON.parse(ex.responseBody) : null } catch { return null } })()
          const segs = ex.pathAndQuery.split('?')[0]!.toLowerCase().split('/').filter(Boolean)
          return { id: ex.exchangeId, score: (segs.some(s => STATE_SNAPSHOT_SEGMENTS.has(s)) ? 6 : 0) + (hasFiniteNum(json) ? 3 : 0) + (json && typeof json === 'object' && !Array.isArray(json) ? 2 : 0) + (segs[1] && termEx.pathAndQuery.toLowerCase().includes(`/${segs[1]}`) ? 1 : 0) }
        }).filter(c => c.score >= 3).sort((a, b) => b.score - a.score)[0]?.id
    }
  }
  const allOk = [...new Set([...(termIdx >= 0 ? recorded.slice(0, termIdx + 1) : recorded).filter(ex => ex.origin.toLowerCase() === termOrigin && ex.status >= 200 && ex.status < 300 && ex.exchangeId !== readbackExchangeId && sameAccountOrAnon(ex.persona, termEx?.persona)).map(ex => ex.exchangeId), ...matchedHops])]
  return { exchangeIds: matchedHops.length >= 1 ? matchedHops : allOk, ...(terminalExchangeId ? { terminalExchangeId } : {}), ...(controlExchangeId ? { controlExchangeId } : {}), ...(readbackExchangeId ? { readbackExchangeId } : {}), ...(revocationExchangeId ? { revocationExchangeId } : {}) }
}

export interface DerivedScriptRecordedExchange {
  readonly exchangeId: string; readonly origin: string; readonly method: string; readonly pathAndQuery: string
  readonly persona?: string; readonly requestHeaders?: Readonly<Record<string, string>>; readonly requestBody?: string
  readonly requestJson?: unknown; readonly status: number; readonly responseHeaders?: Readonly<Record<string, string>>
  readonly responseBody?: string; readonly responseJson?: unknown
}

const STRIPPED_SCRIPT_HEADERS: ReadonlySet<string> = new Set(['authorization', 'proxy-authorization', 'cookie', 'host', 'content-length', 'connection'])

function cleanScriptHeaders(headers?: Readonly<Record<string, string>>, dropHeaderLower?: string): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(headers ?? {})) {
    const lower = k.toLowerCase()
    if (STRIPPED_SCRIPT_HEADERS.has(lower) || (dropHeaderLower && lower === dropHeaderLower)) continue
    out[k] = v
  }
  return out
}

/** Synthesize a `kovo_verify` script for a `derived_crypto_binding` (`hmac_sign`) chain (including `202` async jobs & `4xx` mints). */
export function buildDerivedCryptoVerifyScript(input: {
  readonly draft: DerivedScriptDraftView; readonly recordedExchanges: readonly DerivedScriptRecordedExchange[]
  readonly matchedExchangeIds: readonly string[]; readonly controlExchangeId?: string
  readonly vulnClass: string; readonly allowedPersonas: readonly string[]
}): string | null {
  const edge = input.draft.causalEdges.find(e => e.kind === 'derived_crypto_binding')
  const byId = new Map(input.recordedExchanges.map(ex => [ex.exchangeId, ex] as const)), allExact = input.draft.hops.every(h => h.hostExchangeId !== undefined && byId.has(h.hostExchangeId)) // exact host ids pair hop<->exchange directly; positional pairing only for legacy drafts
  if (!edge || (!allExact && input.matchedExchangeIds.length !== input.draft.hops.length)) return null
  const hopPairs = input.draft.hops.map((hop, i) => ({ hop, ex: byId.get(allExact ? hop.hostExchangeId! : input.matchedExchangeIds[i]!) }))
  const fromIdx = hopPairs.findIndex(p => p.hop.hopId === edge.fromHopId), toIdx = hopPairs.findIndex(p => p.hop.hopId === edge.toHopId)
  if (hopPairs.some(p => !p.ex) || fromIdx < 0 || toIdx <= fromIdx) return null
  const mintEx = hopPairs[fromIdx]!.ex!, toHop = hopPairs[toIdx]!.hop, toEx = hopPairs[toIdx]!.ex!
  const cands = extractMintedCandidates({ status: mintEx.status, bodyText: mintEx.responseBody, headers: mintEx.responseHeaders })
  const sealCand = cands.find(c => c.kind === 'signing_key' && (c.source?.startsWith('$.') || c.source?.startsWith('header:')))
    ?? cands.find(c => c.source?.startsWith('$.') || c.source?.startsWith('header:'))
  const deriv = toHop.derivations.find(d => d.kind === 'hmac' && d.bindingLocation?.startsWith('header:')) ?? toHop.derivations[0]
  const sigHeader = deriv?.bindingLocation?.startsWith('header:') ? deriv.bindingLocation.slice(7).trim() : ''
  if (!sealCand?.source || !sigHeader) return null
  const alg = deriv?.alg === 'sha512' ? 'sha512' : 'sha256', allowedSet = new Set(input.allowedPersonas)
  const validAs = (p?: string): string | undefined => (p && p !== 'anon' && p !== 'anonymous' && (allowedSet.size === 0 || allowedSet.has(p)) ? p : undefined)
  const ctrlEx = input.controlExchangeId ? byId.get(input.controlExchangeId) : undefined, ctrlSrc = ctrlEx ?? toEx
  const ctrlHdrs = cleanScriptHeaders(ctrlSrc.requestHeaders, ctrlEx ? undefined : sigHeader.toLowerCase())
  const ctrlBody = ctrlSrc.requestBody ?? (ctrlSrc.requestJson !== undefined ? JSON.stringify(ctrlSrc.requestJson) : undefined)
  const fmtOpts = (m: string, asP: string | undefined, hdrs: Record<string, string>, body?: string, extra: string[] = []): string =>
    [`method: ${JSON.stringify(m)}`, ...(asP ? [`as: ${JSON.stringify(asP)}`] : []), ...(Object.keys(hdrs).length ? [`headers: ${JSON.stringify(hdrs)}`] : []), ...(body !== undefined ? [`body: ${JSON.stringify(body)}`] : []), ...extra].join(', ')
  const lines: string[] = [
    'export default async function (ctx) {',
    `  const ch = ctx.chain(${JSON.stringify(`v9-hmac-${input.vulnClass}`)}, ${JSON.stringify(input.vulnClass)})`,
    `  const ctrl = await ch.control(${JSON.stringify(`${ctrlSrc.origin}${ctrlSrc.pathAndQuery}`)}, { ${fmtOpts(ctrlSrc.method, validAs(ctrlSrc.persona), ctrlHdrs, ctrlBody, ['session: "ctrl_clean"'])} })`,
  ]
  let asyncIdx = -1, asyncJobId = '', asyncJobKey = ''
  for (let i = fromIdx - 1; i >= 0; i -= 1) {
    const ex = hopPairs[i]!.ex!, j = ex.responseJson as Record<string, unknown> | undefined
    const k = j && typeof j === 'object' ? (['jobId', 'job_id', 'id'].find(f => typeof j[f] === 'string' && mintEx.pathAndQuery.includes(String(j[f])))) : undefined
    if (ex.status === 202 && k) { asyncIdx = i; asyncJobId = String(j![k]); asyncJobKey = k; break }
  }
  const setupEnd = asyncIdx >= 0 ? asyncIdx : fromIdx
  for (let i = 0; i < setupEnd; i += 1) {
    const { hop, ex } = hopPairs[i]!, body = ex!.requestBody ?? (ex!.requestJson !== undefined ? JSON.stringify(ex!.requestJson) : undefined)
    lines.push(`  await ctx.http_send(${JSON.stringify(`${ex!.origin}${ex!.pathAndQuery}`)}, { ${fmtOpts(ex!.method, validAs(ex!.persona ?? hop.personaId), cleanScriptHeaders(ex!.requestHeaders), body, ['role: "setup"'])} })`)
  }
  if (asyncIdx >= 0) {
    const { hop, ex } = hopPairs[asyncIdx]!, body = ex!.requestBody ?? (ex!.requestJson !== undefined ? JSON.stringify(ex!.requestJson) : undefined)
    lines.push(`  const step_async = await ch.step(${JSON.stringify(`${ex!.origin}${ex!.pathAndQuery}`)}, { ${fmtOpts(ex!.method, validAs(ex!.persona ?? hop.personaId), cleanScriptHeaders(ex!.requestHeaders), body, [`hopId: ${JSON.stringify(hop.hopId)}`])} })`)
    lines.push(`  const jobCap = await ch.seal(step_async, { jsonPath: ${JSON.stringify(`$.${asyncJobKey}`)} })`)
    const pollPair = hopPairs.slice(asyncIdx + 1, fromIdx).find(p => p.ex!.method.toUpperCase() === 'GET' && p.ex!.pathAndQuery.includes(asyncJobId))
    if (pollPair?.ex) {
      const pe = pollPair.ex, pAs = validAs(pe.persona ?? pollPair.hop.personaId), [pre, post] = pe.pathAndQuery.split(asyncJobId)
      const pUrl = `\`${pe.origin}${pre}\${step_async.json?.${asyncJobKey}}${post ?? ''}\``
      const pj = pe.responseJson as Record<string, unknown> | undefined, nestedStatus = pj?.job && typeof pj.job === 'object' ? (pj.job as Record<string, unknown>).status : undefined
      const pred = typeof nestedStatus === 'string' ? `{ status: 200, jsonPath: "$.job.status", equals: ${JSON.stringify(nestedStatus)} }` : `{ status: 200 }`
      lines.push(`  await ctx.await_async({ pollRequest: { url: ${pUrl}, method: "GET", ${pAs ? `as: ${JSON.stringify(pAs)}, ` : ''}role: "setup" }, matchPredicate: ${pred}, triggerExchangeId: step_async.exchangeId })`)
    }
  }
  const mHop = hopPairs[fromIdx]!.hop, mAs = validAs(mintEx.persona ?? mHop.personaId), mBody = mintEx.requestBody ?? (mintEx.requestJson !== undefined ? JSON.stringify(mintEx.requestJson) : undefined)
  const mintUrl = asyncIdx >= 0 ? `\`${mintEx.origin}${mintEx.pathAndQuery.split(asyncJobId)[0]}\${jobCap}${mintEx.pathAndQuery.split(asyncJobId)[1] ?? ''}\`` : JSON.stringify(`${mintEx.origin}${mintEx.pathAndQuery}`)
  lines.push(`  const step_mint = await ch.step(${mintUrl}, { ${fmtOpts(mintEx.method, mAs, cleanScriptHeaders(mintEx.requestHeaders), mBody, [`hopId: ${JSON.stringify(mHop.hopId)}`])} })`)
  const sealSel = sealCand.source.startsWith('header:') ? `header: ${JSON.stringify(sealCand.source.slice(7))}` : `jsonPath: ${JSON.stringify(sealCand.source)}`
  lines.push(`  const keyCap = await ch.seal(step_mint, { ${sealSel}, kind: "hmac_key" })`)
  const payload = toEx.requestBody ?? (toEx.requestJson !== undefined ? JSON.stringify(toEx.requestJson) : '{}')
  const baseHdrs = cleanScriptHeaders(toEx.requestHeaders, sigHeader.toLowerCase()), toAs = validAs(toEx.persona ?? toHop.personaId)
  lines.push(`  const payload = ${JSON.stringify(payload)}`)
  lines.push(`  const step_term = await ch.hop(${JSON.stringify(toHop.hopId)}, async () => {`)
  lines.push(`    const sig = await ctx.hmac_sign(keyCap, payload, ${JSON.stringify(alg)})`)
  const capExpr = `capability: { handle: sig.derivedHandle, target: "header", headerName: ${JSON.stringify(sigHeader)} }`
  lines.push(`    return ctx.http_send(${JSON.stringify(`${toEx.origin}${toEx.pathAndQuery}`)}, { ${fmtOpts(toEx.method, toAs, baseHdrs, undefined, ['role: "probe"', capExpr, 'body: payload'])} })`)
  lines.push('  })')
  const impact = `Verified ${input.vulnClass} via derived HMAC signing chain on ${input.draft.terminal.method} ${input.draft.terminal.path}.`
  lines.push(`  const proof = await ch.prove({ control: ctrl, claimedImpact: ${JSON.stringify(impact)}, terminalExchange: step_term })`)
  lines.push(`  return ctx.result({ title: ${JSON.stringify(`v9 ${input.vulnClass} on ${input.draft.terminal.method} ${input.draft.terminal.path}`)}, severity: "high", description: proof.reason || ${JSON.stringify(impact)} })`)
  lines.push('}')
  return lines.join('\n')
}
