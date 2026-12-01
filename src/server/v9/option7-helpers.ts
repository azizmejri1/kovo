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
  ...(['signingkey', 'signingsecret', 'signingsalt', 'signingmaterial', 'hmacsecret', 'hmackey', 'webhooksecret', 'webhookkey', 'webhooksalt', 'leakedsecret', 'secret', 'secrettoken', 'salt'] as const).map(k => [k, SIGNING_KEY_SPEC] as const),
])

const RESPONSE_HEADER_SPECS: Readonly<Record<string, MintedSpec>> = {
  'x-api-key': API_KEY_HDR,
  'x-delegation-key': DELEGATION_HDR,
  'x-auth-token': { kind: 'session', transport: { kind: 'header', headerName: 'x-auth-token' } },
  'x-session-token': { kind: 'session', transport: { kind: 'header', headerName: 'x-session-token' } },
  'x-signing-key': SIGNING_KEY_SPEC,
  'x-signing-salt': SIGNING_KEY_SPEC,
  'x-webhook-secret': SIGNING_KEY_SPEC,
  'x-hmac-secret': SIGNING_KEY_SPEC,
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
  const direct = TOKEN_FIELD_SPECS.get(normalizeFieldKey(rawKey))
  if (direct) return direct
  const lower = rawKey.toLowerCase()
  return lower.startsWith('data-') ? TOKEN_FIELD_SPECS.get(normalizeFieldKey(lower.slice(5))) : undefined
}

function isUsableDiagnosticSecret(val: string): boolean {
  if (val.length < 8 || val.length > 512 || hasControlOrSpace(val)) return false
  if (val.startsWith('[') || val.startsWith('cap:') || val.startsWith('{{') || val.startsWith('${')) return false
  const lower = val.toLowerCase()
  if (lower.startsWith('http://') || lower.startsWith('https://') || lower.startsWith('//')) return false
  return !NON_SECRET_DIAGNOSTIC_WORDS.has(lower)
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
    if (keyEnd - keyStart < 4 || keyEnd - keyStart > 64) continue
    if (quote !== 0) { if (k < 0 || text.charCodeAt(k) !== quote) continue; k -= 1 }
    if (k >= 0 && !isWordBoundaryBreak(text.charCodeAt(k))) continue
    const rawKey = text.slice(keyStart, keyEnd)
    const spec = lookupFieldSpec(rawKey)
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
    out.push({ value: val, kind: spec.kind, transport: spec.transport, source: `${prefix}:${rawKey}` })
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
    const queue: Array<{ node: unknown; depth: number; path: string | null }> = parsed !== null ? [{ node: parsed, depth: 0, path: '$' }] : []
    for (let visited = 0; queue.length > 0 && visited < 64 && out.length < maxOut; ) {
      const { node, depth, path } = queue.shift()!
      if (!node || typeof node !== 'object') continue
      visited += 1
      if (Array.isArray(node)) { if (depth < 5) node.slice(0, 8).forEach((item, i) => queue.push({ node: item, depth: depth + 1, path: path !== null && !path.endsWith(']') ? `${path}[${i}]` : null })); continue }
      const rec = node as Record<string, unknown>
      const hint = typeof rec.header === 'string' ? rec.header : (typeof rec.headerName === 'string' ? rec.headerName : '')
      const customHdr = hint.trim().toLowerCase().startsWith('x-') ? hint.trim().toLowerCase() : null
      for (const [key, val] of Object.entries(rec)) {
        const childPath = path !== null && SAFE_JSON_KEY_RE.test(key) && path.length < 200 ? `${path}.${key}` : null
        if (typeof val === 'string') {
          const spec = val.length >= 8 && val.length <= 512 ? TOKEN_FIELD_SPECS.get(normalizeFieldKey(key)) : undefined
          if (spec && !seenValues.has(val)) {
            seenValues.add(val)
            const transport: GridCapabilityTransport = customHdr !== null && spec.kind !== 'signing_key' ? { kind: 'header', headerName: customHdr } : spec.transport
            out.push({ value: val, kind: spec.kind, transport, ...(childPath !== null ? { source: childPath } : {}) })
          } else if (!spec && diagnosticTexts.length < 24 && val.length >= 12 && (val.includes('=') || val.includes(':'))) {
            diagnosticTexts.push(val)
          }
        } else if (depth < 5 && val && typeof val === 'object') queue.push({ node: val, depth: depth + 1, path: childPath })
      }
    }
    if (parsed === null) scanDiagnosticText(slice, seenValues, out, maxOut)
    else for (const diag of diagnosticTexts) { if (out.length >= maxOut) break; scanDiagnosticText(diag, seenValues, out, maxOut) }
  }
  for (const [k, v] of Object.entries(response.headers ?? {})) {
    if (typeof v !== 'string' || v.length === 0 || out.length >= maxOut) continue
    const lower = k.toLowerCase()
    if (lower === 'set-cookie') {
      const pair = (v.split(';')[0] ?? '').trim()
      if (pair.length >= 8 && pair.includes('=') && !seenValues.has(pair)) {
        seenValues.add(pair)
        out.push({ value: pair, kind: 'session', transport: { kind: 'cookie' }, source: 'header:set-cookie' })
      }
    } else if (RESPONSE_HEADER_SPECS[lower] && v.trim().length >= 8 && !seenValues.has(v.trim())) {
      const trimmed = v.trim()
      seenValues.add(trimmed)
      out.push({ value: trimmed, ...RESPONSE_HEADER_SPECS[lower]!, source: `header:${lower}` })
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
    const transport = transportLabel(rec.transport)
    mintedTransports[id] = transport
    const source = nodes.find(n => n.capabilityId === id)?.sourceSelector
    capabilitiesMinted.push({ id: `cap:${id}`, kind: cap.kind, transport, ...(source ? { source } : {}) })
  }
  return { mintedTransports, capabilitiesMinted }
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

export interface DerivedScriptDraftView {
  readonly terminal: { readonly origin: string; readonly method: string; readonly path: string; readonly status?: number }
  readonly control?: { readonly source: 'observed' | 'synthesized'; readonly observedStatus?: number; readonly request: { readonly origin: string; readonly method: string; readonly path: string } }
  readonly hops: ReadonlyArray<{
    readonly hopId: string; readonly origin: string; readonly method: string; readonly path: string; readonly status: number
    readonly personaId?: string
    readonly derivations: ReadonlyArray<{ readonly kind: 'hmac' | 'hash'; readonly alg?: string; readonly inputHandles: readonly string[]; readonly outputHandle: string; readonly bindingLocation?: string }>
  }>
  readonly causalEdges: ReadonlyArray<{ readonly kind: string; readonly fromHopId: string; readonly toHopId: string; readonly sourceCapabilityId?: string; readonly alg?: string }>
}

export function matchHostExchangeIds(
  draft: Pick<DerivedScriptDraftView, 'terminal' | 'hops' | 'control'>,
  recorded: readonly DerivedScriptRecordedExchange[],
): { exchangeIds: string[]; terminalExchangeId?: string; controlExchangeId?: string } {
  const used = new Set<string>()
  const pick = (origin: string, method: string, path: string, status?: number, maxIdx = recorded.length - 1): string | undefined => {
    const o = origin.toLowerCase(), m = method.toUpperCase(), p = path.split('?')[0]
    for (let i = Math.min(maxIdx, recorded.length - 1); i >= 0; i -= 1) {
      const ex = recorded[i]!
      if (!used.has(ex.exchangeId) && ex.origin.toLowerCase() === o && ex.method.toUpperCase() === m && ex.pathAndQuery.split('?')[0] === p && (status === undefined || ex.status === status)) {
        used.add(ex.exchangeId); return ex.exchangeId
      }
    }
    return undefined
  }
  const terminalExchangeId = pick(draft.terminal.origin, draft.terminal.method, draft.terminal.path, draft.terminal.status)
  const termIdx = terminalExchangeId ? recorded.findIndex(ex => ex.exchangeId === terminalExchangeId) : recorded.length - 1
  const matchedHops: string[] = []
  for (let i = 0; i < draft.hops.length; i += 1) {
    const hop = draft.hops[i]!
    const id = i === draft.hops.length - 1 && terminalExchangeId ? terminalExchangeId : pick(hop.origin, hop.method, hop.path, hop.status, termIdx >= 0 ? termIdx : recorded.length - 1)
    if (id) matchedHops.push(id)
  }
  const controlExchangeId = draft.control?.source === 'observed'
    ? pick(draft.control.request.origin, draft.control.request.method, draft.control.request.path, draft.control.observedStatus)
    : (pick(draft.terminal.origin, draft.terminal.method, draft.terminal.path, 403) ?? pick(draft.terminal.origin, draft.terminal.method, draft.terminal.path, 401))
  const allOk = [...new Set([...(termIdx >= 0 ? recorded.slice(0, termIdx + 1) : recorded).filter(ex => ex.status >= 200 && ex.status < 300).map(ex => ex.exchangeId), ...matchedHops])]
  return { exchangeIds: matchedHops.length >= 2 ? matchedHops : allOk, ...(terminalExchangeId ? { terminalExchangeId } : {}), ...(controlExchangeId ? { controlExchangeId } : {}) }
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

/** Synthesize a `kovo_verify` script for a `derived_crypto_binding` (`hmac_sign`) chain (including `4xx`-minted signing material). */
export function buildDerivedCryptoVerifyScript(input: {
  readonly draft: DerivedScriptDraftView
  readonly recordedExchanges: readonly DerivedScriptRecordedExchange[]
  readonly matchedExchangeIds: readonly string[]
  readonly controlExchangeId?: string
  readonly vulnClass: string
  readonly allowedPersonas: readonly string[]
}): string | null {
  const edge = input.draft.causalEdges.find(e => e.kind === 'derived_crypto_binding')
  if (!edge) return null
  const byId = new Map(input.recordedExchanges.map(ex => [ex.exchangeId, ex] as const))
  if (input.matchedExchangeIds.length !== input.draft.hops.length) return null
  const hopPairs = input.draft.hops.map((hop, i) => ({ hop, ex: byId.get(input.matchedExchangeIds[i]!) }))
  if (hopPairs.some(p => !p.ex)) return null
  const fromIdx = hopPairs.findIndex(p => p.hop.hopId === edge.fromHopId)
  const toIdx = hopPairs.findIndex(p => p.hop.hopId === edge.toHopId)
  if (fromIdx < 0 || toIdx <= fromIdx) return null
  const mintEx = hopPairs[fromIdx]!.ex!, toHop = hopPairs[toIdx]!.hop, toEx = hopPairs[toIdx]!.ex!
  const candidates = extractMintedCandidates({ status: mintEx.status, bodyText: mintEx.responseBody, headers: mintEx.responseHeaders })
  const sealCand = candidates.find(c => c.kind === 'signing_key' && (c.source?.startsWith('$.') || c.source?.startsWith('header:')))
    ?? candidates.find(c => c.source?.startsWith('$.') || c.source?.startsWith('header:'))
  if (!sealCand?.source) return null
  const deriv = toHop.derivations.find(d => d.kind === 'hmac' && d.bindingLocation?.startsWith('header:')) ?? toHop.derivations[0]
  const sigHeader = deriv?.bindingLocation?.startsWith('header:') ? deriv.bindingLocation.slice(7).trim() : ''
  if (!sigHeader) return null
  const alg = deriv?.alg === 'sha512' ? 'sha512' : 'sha256'
  const allowedSet = new Set(input.allowedPersonas)
  const validAs = (p?: string): string | undefined => (p && p !== 'anon' && p !== 'anonymous' && (allowedSet.size === 0 || allowedSet.has(p)) ? p : undefined)
  const ctrlEx = input.controlExchangeId ? byId.get(input.controlExchangeId) : undefined
  const ctrlSrc = ctrlEx ?? toEx
  const ctrlHeaders = cleanScriptHeaders(ctrlSrc.requestHeaders, ctrlEx ? undefined : sigHeader.toLowerCase())
  const ctrlBody = ctrlSrc.requestBody ?? (ctrlSrc.requestJson !== undefined ? JSON.stringify(ctrlSrc.requestJson) : undefined)
  const ctrlAs = validAs(ctrlSrc.persona)
  const ctrlOpts = [
    `method: ${JSON.stringify(ctrlSrc.method)}`, ...(ctrlAs ? [`as: ${JSON.stringify(ctrlAs)}`] : []),
    ...(Object.keys(ctrlHeaders).length > 0 ? [`headers: ${JSON.stringify(ctrlHeaders)}`] : []),
    ...(ctrlBody !== undefined ? [`body: ${JSON.stringify(ctrlBody)}`] : []), `session: "ctrl_clean"`,
  ]
  const lines: string[] = [
    'export default async function (ctx) {',
    `  const ch = ctx.chain(${JSON.stringify(`v9-hmac-${input.vulnClass}`)}, ${JSON.stringify(input.vulnClass)})`,
    `  await ch.control(${JSON.stringify(`${ctrlSrc.origin}${ctrlSrc.pathAndQuery}`)}, { ${ctrlOpts.join(', ')} })`,
  ]
  for (let i = 0; i < hopPairs.length; i += 1) {
    const { hop, ex } = hopPairs[i]!, stepVar = `step_${i + 1}`, url = `${ex!.origin}${ex!.pathAndQuery}`
    const asPersona = validAs(ex!.persona ?? hop.personaId)
    if (i === toIdx) {
      const payload = ex!.requestBody ?? (ex!.requestJson !== undefined ? JSON.stringify(ex!.requestJson) : '{}')
      const baseHdrs = cleanScriptHeaders(ex!.requestHeaders, sigHeader.toLowerCase())
      lines.push(`  const payload = ${JSON.stringify(payload)}`)
      lines.push(`  const ${stepVar} = await ch.hop(${JSON.stringify(hop.hopId)}, async () => {`)
      lines.push(`    const sig = await ctx.hmac_sign(keyCap, payload, ${JSON.stringify(alg)})`)
      const hdrExpr = `{ ...${JSON.stringify(baseHdrs)}, ${JSON.stringify(sigHeader)}: sig.derivedHandle }`
      const hopOpts = [`method: ${JSON.stringify(ex!.method)}`, ...(asPersona ? [`as: ${JSON.stringify(asPersona)}`] : []), `role: "probe"`, `headers: ${hdrExpr}`, `body: payload`]
      lines.push(`    return ctx.http_send(${JSON.stringify(url)}, { ${hopOpts.join(', ')} })`)
      lines.push('  })')
      continue
    }
    const hdrs = cleanScriptHeaders(ex!.requestHeaders)
    const body = ex!.requestBody ?? (ex!.requestJson !== undefined ? JSON.stringify(ex!.requestJson) : undefined)
    const opts = [
      `hopId: ${JSON.stringify(hop.hopId)}`, `method: ${JSON.stringify(ex!.method)}`, ...(asPersona ? [`as: ${JSON.stringify(asPersona)}`] : []),
      ...(Object.keys(hdrs).length > 0 ? [`headers: ${JSON.stringify(hdrs)}`] : []), ...(body !== undefined ? [`body: ${JSON.stringify(body)}`] : []),
    ]
    lines.push(`  const ${stepVar} = await ch.step(${JSON.stringify(url)}, { ${opts.join(', ')} })`)
    if (i === fromIdx) {
      const sealSelector = sealCand.source.startsWith('header:') ? `header: ${JSON.stringify(sealCand.source.slice(7))}` : `jsonPath: ${JSON.stringify(sealCand.source)}`
      lines.push(`  const keyCap = await ch.seal(${stepVar}, { ${sealSelector}, kind: "hmac_key" })`)
    }
  }
  const impact = `Verified ${input.vulnClass} via ${hopPairs.length}-hop derived HMAC signing chain on ${input.draft.terminal.method} ${input.draft.terminal.path}.`
  lines.push(`  return await ch.prove({ claimedImpact: ${JSON.stringify(impact)}, terminalExchange: step_${hopPairs.length} })`)
  lines.push('}')
  return lines.join('\n')
}
