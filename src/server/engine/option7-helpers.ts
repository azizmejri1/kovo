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
import { stripSyntheticOperationFragment } from '../protocol/wire-target.ts'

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
  // Synthetic opKey suffixes (`#gql:` / `#next-action:` / ...) stay on the path as operation identity; the wire egress
  // (`translateSyntheticWireTarget`) turns them into a clean request-target + protocol header. Malformed ones fail here.
  const synthetic = stripSyntheticOperationFragment(encodedPath)
  if (!synthetic.ok) return errP(synthetic.message, synthetic.hint)
  const keptSuffix = synthetic.suffix ? `#${synthetic.suffix.protocol}:${synthetic.suffix.opId}` : ''
  let trimmedPath = encodedPath
  if (trimmedPath.length === 0) trimmedPath = '/'
  else if (trimmedPath.startsWith('http://') || trimmedPath.startsWith('https://')) {
    try {
      const full = new URL(synthetic.path)
      if (full.origin.toLowerCase() !== parsedOrigin.origin.toLowerCase()) return errP(`Full URL path origin '${full.origin}' does not match origin '${parsedOrigin.origin}'.`, 'Put scheme+host in origin and pass only the relative /path in path.')
      trimmedPath = `${full.pathname}${full.search}${keptSuffix}`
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
