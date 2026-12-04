/**
 * C3-S3 — 1-call declarative `probe_boundary` macro (Transcript-Template Replayer).
 *
 * Declares one boundary hypothesis across `rest` | `graphql` | `trpc` | `rsc` and runs it twice:
 *   pass 1 (read):  victimMint → victimReadback → attackerProbe → anonControl
 *   pass 1 (write): victimMint → victimReadback → attackerProbe (with attacker_mutation canary) → victimAfterReadback → anonControl
 *   pass 2: replays the recorded pass-1 wire transcript with fresh `kovo_tc_` canaries and entity id.
 *
 * Pure advisory screen (`reproduced: false` fail-closed on denied / SPA / anon parity / pass-2 miss / pass-1 bleed);
 * live callers run through `probeBoundaryOverSender` and hand recorded exchanges to the untouched confirmation kernel.
 */
import { randomBytes } from 'node:crypto'

const MAX_PROBE_BOUNDARY_EXCHANGES = 10, MAX_JSON_DEPTH = 8, MAX_ENTITY_ID_CHARS = 256, MAX_PERSONA_CHARS = 128, MAX_HEADER_VALUE_CHARS = 4_096
const CANARY_RE = /^kovo_tc_[0-9a-f]{32}$/, FIELD_NAME_RE = /^[A-Za-z_$][A-Za-z0-9_$.-]{0,63}$/, METHOD_RE = /^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)$/
const FLIGHT_ROW_RE = /^[0-9a-f]{1,8}:(.*)$/, HTML_PREFIXES: readonly string[] = ['<!doctype', '<html']
const PLACEHOLDER_IDS: ReadonlySet<string> = new Set(['null', 'undefined', 'true', 'false', '0', 'nan', 'id'])
const CANARY_PLACEHOLDER = '{{canary}}', MUTATION_CANARY_PLACEHOLDER = '{{mutationCanary}}', ENTITY_PLACEHOLDER = '{{entityId}}', ANON_MUTATION_PLACEHOLDER = 'kovo_anon_probe_control'
const MUTATION_TEXT_KEY_RE = /^(?:title|name|text|body|content|description|label|note|summary|value|canary|message|bio|comment|data)$/i
const MUTATION_ID_KEY_RE = /(?:^id$|id$|uuid$)/i, MUTATION_SKIP_KEYS: ReadonlySet<string> = new Set(['query', 'operationname', 'extensions', 'meta'])

/** Dialects the macro can speak. `rsc` is a Next.js Server Action / Flight call. */
export type ProbeBoundaryDialect = 'rest' | 'graphql' | 'trpc' | 'rsc'
export type ProbeBoundaryMode = 'read' | 'write'
export type ProbeBoundaryStepName = 'victim_mint' | 'victim_readback' | 'attacker_probe' | 'victim_after_readback' | 'anon_control'
export type ProbeBoundaryRejectReason =
  | 'mint_failed' | 'mint_spa_catchall' | 'entity_id_not_extracted' | 'entity_id_reused'
  | 'attacker_probe_denied' | 'attacker_probe_failed' | 'attacker_probe_empty' | 'attacker_probe_spa_catchall'
  | 'anon_parity' | 'victim_readback_missing' | 'stale_pass1_canary' | 'pass2_canary_reused' | 'pass2_not_reproduced' | 'transport_error'

/** Request shape declared in the spec or replayed from the recorded transcript. */
export interface ProbeBoundaryRequestTemplate {
  readonly method?: string; readonly path: string; readonly headers?: Readonly<Record<string, string>>; readonly body?: string
}
/** Structural view of a cached world seed (kept local: `verify` must not import `engine`). */
export interface ProbeBoundaryWorldSeed { readonly world: Readonly<Record<string, unknown>> }

/** One-call declarative boundary hypothesis. */
export interface ProbeBoundarySpec {
  readonly dialect: ProbeBoundaryDialect; readonly origin: string; readonly idField?: string; readonly canaryField?: string
  readonly worldSeed?: ProbeBoundaryWorldSeed
  readonly victim: { readonly persona: string; readonly mint: ProbeBoundaryRequestTemplate; readonly readback: ProbeBoundaryRequestTemplate }
  readonly attacker: { readonly persona: string; readonly probe: ProbeBoundaryRequestTemplate }
  readonly anon: { readonly persona?: string; readonly probe: ProbeBoundaryRequestTemplate }
  readonly mintCanary?: () => string; readonly mode?: ProbeBoundaryMode
  readonly mintMutationCanary?: () => string; readonly sanitizeAnonMutationCanary?: boolean
}
export interface ProbeBoundaryWireRequest {
  readonly step: ProbeBoundaryStepName; readonly pass: 1 | 2; readonly persona: string; readonly dialect: ProbeBoundaryDialect
  readonly method: string; readonly url: string; readonly headers: Readonly<Record<string, string>>; readonly body?: string
}
export interface ProbeBoundaryWireResponse { readonly status: number; readonly headers?: Readonly<Record<string, string>>; readonly body?: string }
export interface ProbeBoundaryTransport { exchange(request: ProbeBoundaryWireRequest): Promise<ProbeBoundaryWireResponse> }
export interface ProbeBoundaryStepSummary { readonly step: ProbeBoundaryStepName; readonly status: number; readonly denied: boolean; readonly spaCatchall: boolean; readonly canaryObserved: boolean }
export interface ProbeBoundaryPassSummary { readonly pass: 1 | 2; readonly entityIdExtracted: boolean; readonly steps: readonly ProbeBoundaryStepSummary[] }
/** Advisory two-pass reproduction screen (NOT a finding verdict: the confirmation kernel adjudicates the host-recorded exchanges). */
export interface ProbeBoundaryScreen {
  readonly reproduced: boolean; readonly dialect: ProbeBoundaryDialect; readonly reason: ProbeBoundaryRejectReason | null
  readonly rejectedAt: 1 | 2 | null; readonly pass1: ProbeBoundaryPassSummary; readonly pass2: ProbeBoundaryPassSummary | null; readonly exchangeCount: number
}
/** Thrown for malformed specs (fail fast, never silently downgrade to a reject). */
export class ProbeBoundaryConfigError extends Error { constructor(message: string) { super(message); this.name = 'ProbeBoundaryConfigError' } }

// ---- header canonicalization ----------------------------------------------------------------------------------------

/** Neither end of a single HTTP hop may forward these. */
const HOP_BY_HOP_HEADERS: ReadonlySet<string> = new Set([
  'connection', 'keep-alive', 'proxy-connection', 'transfer-encoding', 'te', 'trailer', 'upgrade', 'content-length', 'host',
  'expect', 'date',
])
/** Per-request correlation ids (they change every send and must not poison replay equality). */
const VOLATILE_HEADERS: ReadonlySet<string> = new Set([
  'x-request-id', 'x-correlation-id', 'x-kovo-trace-id', 'traceparent', 'tracestate', 'x-b3-traceid', 'x-b3-spanid',
])

const isJsonSpace = (c: string | undefined): boolean => c === ' ' || c === '\t' || c === '\n' || c === '\r'

/**
 * Canonical envelope headers for replay: lowercase names, trimmed + whitespace-collapsed values,
 * duplicates merged, hop-by-hop/volatile headers dropped, stable key order. Persona auth headers
 * (`cookie`, `authorization`, `next-action`, ...) are envelope-meaningful and preserved.
 */
export function canonicalizeBoundaryEnvelopeHeaders(
  headers: Readonly<Record<string, string>> | undefined,
): Record<string, string> {
  const merged: Record<string, string> = {}
  for (const [rawName, rawValue] of Object.entries(headers ?? {})) {
    const name = rawName.trim().toLowerCase()
    if (!name || HOP_BY_HOP_HEADERS.has(name) || VOLATILE_HEADERS.has(name)) continue
    const value = String(rawValue).trim().replace(/\s+/g, ' ').slice(0, MAX_HEADER_VALUE_CHARS)
    if (!value) continue
    merged[name] = merged[name] ? `${merged[name]}, ${value}` : value
  }
  const ordered: Record<string, string> = {}
  for (const name of Object.keys(merged).sort()) ordered[name] = merged[name]!
  return ordered
}

const headerValue = (headers: Readonly<Record<string, string>>, name: string): string | undefined => {
  for (const [k, v] of Object.entries(headers)) if (k.toLowerCase() === name) return v
  return undefined
}

// ---- config resolution ----------------------------------------------------------------------------------------------

interface ResolvedSpec {
  readonly dialect: ProbeBoundaryDialect
  readonly mode: ProbeBoundaryMode
  readonly origin: string
  readonly idField: string
  readonly canaryField: string
  readonly victimPersona: string
  readonly attackerPersona: string
  readonly anonPersona: string
  readonly victimMint: ProbeBoundaryRequestTemplate
  readonly victimReadback: ProbeBoundaryRequestTemplate
  readonly attackerProbe: ProbeBoundaryRequestTemplate
  readonly anonProbe: ProbeBoundaryRequestTemplate
  readonly mintCanary: () => string
  readonly mintMutationCanary: () => string
  readonly sanitizeAnonMutationCanary: boolean
}

function normalizeOrigin(origin: string): string {
  let url: URL
  try { url = new URL(origin.trim()) } catch { throw new ProbeBoundaryConfigError('probe boundary origin must be an absolute http(s) URL') }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') throw new ProbeBoundaryConfigError('probe boundary origin must be http(s)')
  if (url.username || url.password) throw new ProbeBoundaryConfigError('probe boundary origin must not carry credentials')
  return `${url.protocol}//${url.host}`.toLowerCase()
}

function normalizePersona(persona: string, label: string): string {
  const value = persona.trim()
  if (!value || value.length > MAX_PERSONA_CHARS) throw new ProbeBoundaryConfigError(`probe boundary ${label} persona must be 1-${MAX_PERSONA_CHARS} chars`)
  if (!/^[A-Za-z0-9_.:@-]+$/.test(value)) throw new ProbeBoundaryConfigError(`probe boundary ${label} persona has an invalid shape`)
  return value
}

function assertDistinctPersonas(victim: string, attacker: string, anon: string): void {
  const seen = new Map<string, string>()
  for (const [label, persona] of [['victim', victim], ['attacker', attacker], ['anon', anon]] as const) {
    const key = persona.toLowerCase()
    const prior = seen.get(key)
    if (prior !== undefined) throw new ProbeBoundaryConfigError(`probe boundary principals must be distinct (${prior} and ${label})`)
    seen.set(key, label)
  }
}

function resolveRequest(
  dialect: ProbeBoundaryDialect, template: ProbeBoundaryRequestTemplate, label: string, needsCanary: boolean, needsEntity: boolean,
): ProbeBoundaryRequestTemplate {
  const method = (template.method ?? 'POST').trim().toUpperCase()
  if (!METHOD_RE.test(method)) throw new ProbeBoundaryConfigError(`probe boundary ${label} method is not a standard HTTP verb`)
  const path = template.path.trim()
  if (!path.startsWith('/') || path.startsWith('//')) throw new ProbeBoundaryConfigError(`probe boundary ${label} path must be origin-relative`)
  if (template.body !== undefined && typeof template.body !== 'string') throw new ProbeBoundaryConfigError(`probe boundary ${label} body must be a string`)
  if ((method === 'GET' || method === 'HEAD') && template.body !== undefined && template.body.trim().length > 0) {
    throw new ProbeBoundaryConfigError(`probe boundary ${label} must not carry a body on ${method}`)
  }
  const headers = canonicalizeBoundaryEnvelopeHeaders(template.headers)
  const haystack = `${path}\n${Object.entries(headers).map(([k, v]) => `${k}: ${v}`).join('\n')}\n${template.body ?? ''}`
  if (needsCanary && !haystack.includes(CANARY_PLACEHOLDER)) throw new ProbeBoundaryConfigError(`probe boundary ${label} must embed ${CANARY_PLACEHOLDER}`)
  if (needsEntity && !haystack.includes(ENTITY_PLACEHOLDER)) throw new ProbeBoundaryConfigError(`probe boundary ${label} must target ${ENTITY_PLACEHOLDER}`)
  if (dialect === 'rsc' && !headerValue(headers, 'next-action')?.trim()) {
    throw new ProbeBoundaryConfigError(`probe boundary ${label} rsc dialect requires a non-empty next-action header`)
  }
  if (dialect === 'trpc' && !path.toLowerCase().includes('/trpc/')) {
    throw new ProbeBoundaryConfigError(`probe boundary ${label} trpc dialect expects a /trpc/<procedure> path`)
  }
  if (dialect === 'graphql' && !path.toLowerCase().includes('graphql')) {
    throw new ProbeBoundaryConfigError(`probe boundary ${label} graphql dialect expects a graphql path`)
  }
  return { method, path, headers, ...(template.body !== undefined ? { body: template.body } : {}) }
}

const defaultCanaryMinter = (): string => {
  let hex = ''
  for (let i = 0; i < 8; i += 1) { hex = randomBytes(16).toString('hex'); if (new Set(hex).size >= 8) break }
  return `kovo_tc_${hex}`
}

const fieldFromSeed = (seed: ProbeBoundaryWorldSeed | undefined, key: string): string | undefined => {
  const value = seed?.world[key]
  return typeof value === 'string' && FIELD_NAME_RE.test(value) ? value : undefined
}

function resolveSpec(spec: ProbeBoundarySpec): ResolvedSpec {
  const dialect = spec.dialect
  if (dialect !== 'rest' && dialect !== 'graphql' && dialect !== 'trpc' && dialect !== 'rsc') {
    throw new ProbeBoundaryConfigError('probe boundary dialect must be one of rest | graphql | trpc | rsc')
  }
  const origin = normalizeOrigin(spec.origin)
  const idField = spec.idField ?? fieldFromSeed(spec.worldSeed, 'idField') ?? 'id'
  const canaryField = spec.canaryField ?? fieldFromSeed(spec.worldSeed, 'canaryField') ?? 'canary'
  if (!FIELD_NAME_RE.test(idField)) throw new ProbeBoundaryConfigError('probe boundary idField has an invalid shape')
  if (!FIELD_NAME_RE.test(canaryField)) throw new ProbeBoundaryConfigError('probe boundary canaryField has an invalid shape')
  const victimPersona = normalizePersona(spec.victim.persona, 'victim')
  const attackerPersona = normalizePersona(spec.attacker.persona, 'attacker')
  const anonPersona = normalizePersona(spec.anon.persona ?? 'anon', 'anon')
  assertDistinctPersonas(victimPersona, attackerPersona, anonPersona)
  const victimMint = resolveRequest(dialect, spec.victim.mint, 'victim.mint', true, false)
  const victimReadback = resolveRequest(dialect, spec.victim.readback, 'victim.readback', false, true)
  const attackerProbe = resolveRequest(dialect, spec.attacker.probe, 'attacker.probe', false, true)
  const anonProbe = resolveRequest(dialect, spec.anon.probe, 'anon.probe', false, true)
  const mode: ProbeBoundaryMode = spec.mode === 'write' ? 'write' : 'read'
  return {
    dialect, mode, origin, idField, canaryField, victimPersona, attackerPersona, anonPersona,
    victimMint, victimReadback, attackerProbe, anonProbe,
    mintCanary: spec.mintCanary ?? defaultCanaryMinter,
    mintMutationCanary: spec.mintMutationCanary ?? defaultCanaryMinter,
    sanitizeAnonMutationCanary: spec.sanitizeAnonMutationCanary === true,
  }
}

// ---- payload extraction ---------------------------------------------------------------------------------------------

const isRecord = (value: unknown): value is Record<string, unknown> => value !== null && typeof value === 'object' && !Array.isArray(value)

function tryParseJson(text: string): unknown {
  const trimmed = text.trim()
  if (!trimmed) return undefined
  try { return JSON.parse(trimmed) } catch { return undefined }
}

const ID_WRAPPER_KEYS: readonly string[] = ['data', 'result', 'entity', 'record', 'item', 'node', 'json', 'payload', 'value']

function coerceEntityId(value: unknown): string | null {
  const raw = typeof value === 'number' && Number.isFinite(value) ? String(value) : value
  if (typeof raw !== 'string') return null
  const id = raw.trim()
  if (id.length < 1 || id.length > MAX_ENTITY_ID_CHARS) return null
  if (/[\s<>"'`\\]/.test(id)) return null
  if (id.startsWith('kovo_tc_') || id.startsWith('kovo_rb_')) return null
  if (PLACEHOLDER_IDS.has(id.toLowerCase())) return null
  if (id.startsWith('{') || id.startsWith('[')) return null
  return id
}

function findIdString(node: unknown, field: string, depth: number): string | null {
  if (depth > MAX_JSON_DEPTH) return null
  if (Array.isArray(node)) {
    for (const item of node) { const hit = findIdString(item, field, depth + 1); if (hit !== null) return hit }
    return null
  }
  if (!isRecord(node)) return null
  for (const key of ID_WRAPPER_KEYS) {
    if (Object.prototype.hasOwnProperty.call(node, key)) { const hit = findIdString(node[key], field, depth + 1); if (hit !== null) return hit }
  }
  if (Object.prototype.hasOwnProperty.call(node, field)) { const hit = coerceEntityId(node[field]); if (hit !== null) return hit }
  for (const [key, value] of Object.entries(node)) {
    if (key === field || ID_WRAPPER_KEYS.includes(key)) continue
    const hit = findIdString(value, field, depth + 1)
    if (hit !== null) return hit
  }
  return null
}

function findFieldString(node: unknown, field: string, depth: number): string | null {
  if (depth > MAX_JSON_DEPTH) return null
  if (Array.isArray(node)) {
    for (const item of node) { const hit = findFieldString(item, field, depth + 1); if (hit !== null) return hit }
    return null
  }
  if (!isRecord(node)) return null
  const direct = node[field]
  if (typeof direct === 'string') return direct
  if (typeof direct === 'number' && Number.isFinite(direct)) return String(direct)
  for (const key of ID_WRAPPER_KEYS) {
    if (Object.prototype.hasOwnProperty.call(node, key)) { const hit = findFieldString(node[key], field, depth + 1); if (hit !== null) return hit }
  }
  for (const [key, value] of Object.entries(node)) {
    if (key === field || ID_WRAPPER_KEYS.includes(key)) continue
    const hit = findFieldString(value, field, depth + 1)
    if (hit !== null) return hit
  }
  return null
}

function scanStringLiteral(text: string, field: string): string | null {
  const needle = `"${field}"`
  let from = 0
  while (from < text.length) {
    const at = text.indexOf(needle, from)
    if (at < 0) return null
    from = at + needle.length
    let i = from
    while (i < text.length && isJsonSpace(text[i])) i += 1
    if (text[i] !== ':') continue
    i += 1
    while (i < text.length && isJsonSpace(text[i])) i += 1
    if (text[i] !== '"') continue
    const start = i + 1
    let end = start
    while (end < text.length && text[end] !== '"') end += 1
    if (text[end] !== '"') return null
    const value = text.slice(start, end)
    if (value.length > 0) return value
    from = end + 1
  }
  return null
}

function flightPayloads(text: string): readonly string[] {
  const out: string[] = []
  for (const line of text.split('\n')) {
    const hit = FLIGHT_ROW_RE.exec(line)
    if (hit?.[1]) out.push(hit[1].trim())
  }
  return out
}

/** Extract a dynamically minted entity id from JSON, SuperJSON, or Next.js Flight payloads. */
export function extractBoundaryEntityId(body: string, field: string): string | null {
  const text = body.trim()
  if (!text) return null
  const root = tryParseJson(text)
  if (root !== undefined) { const hit = findIdString(root, field, 0); if (hit !== null) return hit }
  for (const payload of flightPayloads(text)) {
    const parsed = tryParseJson(payload)
    if (parsed === undefined) continue
    const hit = findIdString(parsed, field, 0)
    if (hit !== null) return hit
  }
  const objectStart = text.indexOf('{')
  const objectEnd = text.lastIndexOf('}')
  if (objectStart >= 0 && objectEnd > objectStart) {
    const embedded = tryParseJson(text.slice(objectStart, objectEnd + 1))
    if (embedded !== undefined) { const hit = findIdString(embedded, field, 0); if (hit !== null) return hit }
  }
  return coerceEntityId(scanStringLiteral(text, field))
}

/** Extract the first string value named `field` from JSON / SuperJSON / Flight payloads. */
function extractBoundaryFieldString(body: string, field: string): string | null {
  const text = body.trim()
  if (!text) return null
  const root = tryParseJson(text)
  if (root !== undefined) { const hit = findFieldString(root, field, 0); if (hit !== null) return hit }
  for (const payload of flightPayloads(text)) {
    const parsed = tryParseJson(payload)
    if (parsed === undefined) continue
    const hit = findFieldString(parsed, field, 0)
    if (hit !== null) return hit
  }
  return scanStringLiteral(text, field)
}

// ---- wire rendering / replay ----------------------------------------------------------------------------------------

interface RenderedRequest {
  readonly method: string
  readonly path: string
  readonly headers: Readonly<Record<string, string>>
  readonly body?: string
}

const isIdTokenChar = (c: string): boolean => (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c === '_' || c === '-'

const PCT_ESCAPE_RE = /^%[0-9A-Fa-f]{2}$/
/** A percent-escape (`%22` around an id inside a URL-encoded tRPC/GraphQL `input`) delimits only when the char it encodes does. */
const isDelimiterEscape = (esc: string): boolean => PCT_ESCAPE_RE.test(esc) && !isIdTokenChar(String.fromCharCode(Number.parseInt(esc.slice(1), 16)))
const isDelimitedBefore = (text: string, at: number): boolean => at === 0 || !isIdTokenChar(text[at - 1]!) || (at >= 3 && isDelimiterEscape(text.slice(at - 3, at)))
const isDelimitedAfter = (text: string, end: number): boolean => end >= text.length || !isIdTokenChar(text[end]!) || isDelimiterEscape(text.slice(end, end + 3))

/** Replace `token` only when it is not part of a longer id-shaped token (so `item_1` never clobbers `item_10`, raw or percent-encoded). */
function replaceDelimited(text: string, token: string, replacement: string): string {
  if (!token || token === replacement) return text
  let out = ''
  let cursor = 0
  while (cursor < text.length) {
    const at = text.indexOf(token, cursor)
    if (at < 0) { out += text.slice(cursor); break }
    out += text.slice(cursor, at)
    if (isDelimitedBefore(text, at) && isDelimitedAfter(text, at + token.length)) out += replacement
    else out += token
    cursor = at + token.length
  }
  return out
}

function renderTemplate(
  template: ProbeBoundaryRequestTemplate, canary: string, entityId: string, mutationCanary?: string,
): RenderedRequest {
  const substitute = (value: string): string => {
    let out = replaceDelimited(replaceDelimited(value, CANARY_PLACEHOLDER, canary), ENTITY_PLACEHOLDER, entityId)
    if (mutationCanary !== undefined) out = replaceDelimited(out, MUTATION_CANARY_PLACEHOLDER, mutationCanary)
    return out
  }
  const path = substitute(template.path)
  const headers: Record<string, string> = {}
  for (const [name, value] of Object.entries(template.headers ?? {})) headers[name] = substitute(value)
  const body = template.body !== undefined ? substitute(template.body) : undefined
  return { method: template.method ?? 'POST', path, headers, ...(body !== undefined ? { body } : {}) }
}

const renderedContains = (req: RenderedRequest, token: string): boolean =>
  req.path.includes(token) || (req.body !== undefined && req.body.includes(token)) || Object.values(req.headers).some(v => v.includes(token))

function replaceStringSlotInJson(
  node: unknown, matcher: (key: string) => boolean, entityId: string, replacement: string, depth: number,
): { readonly out: unknown; readonly replaced: boolean } {
  if (depth > MAX_JSON_DEPTH || !isRecord(node)) return { out: node, replaced: false }
  const out: Record<string, unknown> = {}
  let replaced = false
  for (const [k, v] of Object.entries(node)) {
    const kl = k.trim().toLowerCase()
    if (!replaced && !MUTATION_SKIP_KEYS.has(kl) && !MUTATION_ID_KEY_RE.test(kl)) {
      if (typeof v === 'string' && v !== entityId && matcher(kl)) {
        out[k] = replacement
        replaced = true
        continue
      }
      if (isRecord(v)) {
        const sub = replaceStringSlotInJson(v, matcher, entityId, replacement, depth + 1)
        out[k] = sub.out
        replaced = sub.replaced
        continue
      }
    }
    out[k] = v
  }
  return { out, replaced }
}

function attachCanaryFieldToJson(root: Record<string, unknown>, canaryField: string, replacement: string): Record<string, unknown> {
  if (isRecord(root.variables)) return { ...root, variables: { ...root.variables, [canaryField]: replacement } }
  if (isRecord(root.json)) return { ...root, json: { ...root.json, [canaryField]: replacement } }
  if (isRecord(root['0']) && isRecord(root['0'].json)) {
    return { ...root, '0': { ...root['0'], json: { ...root['0'].json, [canaryField]: replacement } } }
  }
  return { ...root, [canaryField]: replacement }
}

/**
 * Inject `mutCanary` into a mutating probe when the template did not embed `{{mutationCanary}}`.
 * Prefers `canaryField`, then a mutable text slot, then any non-id string leaf (or inline GraphQL arg),
 * falling back to adding `[canaryField]` onto the payload envelope (`variables` / `json` / root).
 */
function injectMutationCanary(
  rendered: RenderedRequest, canaryField: string, entityId: string, mutCanary: string,
): RenderedRequest {
  if (renderedContains(rendered, mutCanary)) return rendered
  if (rendered.body === undefined || rendered.body.trim().length === 0) {
    return { ...rendered, body: JSON.stringify({ [canaryField]: mutCanary }) }
  }
  const parsed = tryParseJson(rendered.body)
  if (!isRecord(parsed)) return rendered
  const fieldLc = canaryField.trim().toLowerCase()
  const matchers: ReadonlyArray<(key: string) => boolean> = [
    k => k === fieldLc,
    k => MUTATION_TEXT_KEY_RE.test(k),
    () => true,
  ]
  for (const matcher of matchers) {
    const attempt = replaceStringSlotInJson(parsed, matcher, entityId, mutCanary, 0)
    if (attempt.replaced) return { ...rendered, body: JSON.stringify(attempt.out) }
  }
  if (typeof parsed.query === 'string') {
    const inlineRe = /\b([A-Za-z_][A-Za-z0-9_]*)\s*:\s*"([^"]*)"/g
    let match: RegExpExecArray | null
    while ((match = inlineRe.exec(parsed.query)) !== null) {
      const argKey = match[1]!.toLowerCase(), argVal = match[2]!
      if (argVal === entityId || (argKey !== fieldLc && !MUTATION_TEXT_KEY_RE.test(argKey))) continue
      const valStart = match.index + match[0].length - argVal.length - 1
      const nextQuery = `${parsed.query.slice(0, valStart)}${mutCanary}${parsed.query.slice(valStart + argVal.length)}`
      return { ...rendered, body: JSON.stringify({ ...parsed, query: nextQuery }) }
    }
  }
  return { ...rendered, body: JSON.stringify(attachCanaryFieldToJson(parsed, canaryField, mutCanary)) }
}

function withDialectEnvelope(dialect: ProbeBoundaryDialect, headers: Readonly<Record<string, string>>, hasBody: boolean): Record<string, string> {
  const out = canonicalizeBoundaryEnvelopeHeaders(headers)
  if (dialect === 'rsc') {
    if (!out.accept) out.accept = 'text/x-component'
    if (hasBody && !out['content-type']) out['content-type'] = 'text/plain;charset=utf-8'
  } else {
    if (hasBody && !out['content-type']) out['content-type'] = 'application/json'
    if (!out.accept) out.accept = 'application/json'
  }
  return canonicalizeBoundaryEnvelopeHeaders(out)
}

function buildWireUrl(origin: string, path: string): string {
  let url: URL
  try { url = new URL(path, origin) } catch { throw new ProbeBoundaryConfigError('probe boundary request path is not a valid URL') }
  if (url.origin !== origin) throw new ProbeBoundaryConfigError('probe boundary request path escaped the declared origin')
  return url.toString()
}

/** Replay a recorded request by swapping dynamic canaries + entity id, then re-canonicalize. */
function replayRecordedRequest(
  dialect: ProbeBoundaryDialect, recorded: RenderedRequest, canaryFrom: string, canaryTo: string, idFrom: string, idTo: string,
  mutFrom?: string | null, mutTo?: string | null,
): RenderedRequest {
  const swap = (value: string): string => {
    let out = replaceDelimited(replaceDelimited(value, canaryFrom, canaryTo), idFrom, idTo)
    if (mutFrom && mutTo) out = replaceDelimited(out, mutFrom, mutTo)
    return out
  }
  const headers: Record<string, string> = {}
  for (const [name, value] of Object.entries(recorded.headers)) headers[name] = swap(value)
  return {
    method: recorded.method,
    path: swap(recorded.path),
    headers: withDialectEnvelope(dialect, headers, recorded.body !== undefined),
    ...(recorded.body !== undefined ? { body: swap(recorded.body) } : {}),
  }
}

// ---- response classification ----------------------------------------------------------------------------------------

interface NormalizedResponse {
  readonly status: number
  readonly headers: Readonly<Record<string, string>>
  readonly body: string
}

interface Exchange {
  readonly step: ProbeBoundaryStepName
  readonly persona: string
  readonly rendered: RenderedRequest
  readonly request: ProbeBoundaryWireRequest
  readonly response: NormalizedResponse
}

function normalizeResponse(raw: ProbeBoundaryWireResponse): NormalizedResponse {
  if (!Number.isInteger(raw.status) || raw.status < 100 || raw.status > 599) {
    throw new ProbeBoundaryConfigError('probe boundary transport returned a non-HTTP status')
  }
  const headers: Record<string, string> = {}
  for (const [name, value] of Object.entries(raw.headers ?? {})) headers[name.trim().toLowerCase()] = String(value).slice(0, MAX_HEADER_VALUE_CHARS)
  return { status: raw.status, headers, body: typeof raw.body === 'string' ? raw.body : '' }
}

const is2xx = (status: number): boolean => status >= 200 && status < 300
const isDeniedStatus = (status: number): boolean => status === 401 || status === 403 || status === 404

function isSpaCatchall(response: NormalizedResponse): boolean {
  if ((response.headers['content-type'] ?? '').toLowerCase().includes('text/html')) return true
  const head = response.body.trimStart().slice(0, 32).toLowerCase()
  return HTML_PREFIXES.some(prefix => head.startsWith(prefix))
}

function bindsCanary(response: NormalizedResponse, canaryField: string, canary: string, allowAnyField = false): boolean {
  const fieldValue = extractBoundaryFieldString(response.body, canaryField)
  if (fieldValue !== null && fieldValue.length > 0) {
    if (fieldValue === canary || fieldValue.includes(canary)) return true
    if (!allowAnyField) return false
  }
  return response.body.includes(canary)
}

function hasSubstantivePayload(body: string): boolean {
  const root = tryParseJson(body)
  if (root !== undefined) return isSubstantiveValue(root)
  for (const payload of flightPayloads(body.trim())) {
    const parsed = tryParseJson(payload)
    if (parsed !== undefined && isSubstantiveValue(parsed)) return true
  }
  return false
}

function isSubstantiveValue(value: unknown): boolean {
  if (value === null || value === undefined) return false
  if (typeof value === 'string') return value.trim().length > 0
  if (typeof value === 'number' || typeof value === 'boolean') return true
  if (Array.isArray(value)) return value.some(isSubstantiveValue)
  if (isRecord(value)) return Object.values(value).some(isSubstantiveValue)
  return false
}

const wireTextOf = (exchange: Exchange): string => [
  exchange.request.method, exchange.request.url, JSON.stringify(exchange.request.headers), exchange.request.body ?? '',
  String(exchange.response.status), JSON.stringify(exchange.response.headers), exchange.response.body,
].join('\n')

// ---- macro execution -------------------------------------------------------------------------------------------------

type MutablePassSummary = { pass: 1 | 2; entityIdExtracted: boolean; steps: ProbeBoundaryStepSummary[] }

interface BoundaryState {
  readonly pass1: MutablePassSummary
  pass2: MutablePassSummary | null
  exchangeCount: number
}

function summarize(step: ProbeBoundaryStepName, exchange: Exchange, canary: string): ProbeBoundaryStepSummary {
  return {
    step,
    status: exchange.response.status,
    denied: isDeniedStatus(exchange.response.status),
    spaCatchall: isSpaCatchall(exchange.response),
    canaryObserved: exchange.response.body.includes(canary),
  }
}

function reject(
  dialect: ProbeBoundaryDialect, state: BoundaryState, reason: ProbeBoundaryRejectReason, rejectedAt: 1 | 2,
): ProbeBoundaryScreen {
  return {
    reproduced: false, dialect, reason, rejectedAt, pass1: state.pass1, pass2: state.pass2, exchangeCount: state.exchangeCount,
  }
}

async function send(
  spec: ResolvedSpec, transport: ProbeBoundaryTransport, state: BoundaryState, pass: 1 | 2,
  step: ProbeBoundaryStepName, persona: string, rendered: RenderedRequest, canary: string,
): Promise<Exchange> {
  if (state.exchangeCount >= MAX_PROBE_BOUNDARY_EXCHANGES) throw new ProbeBoundaryConfigError('probe boundary exceeded its exchange bound')
  const headers = withDialectEnvelope(spec.dialect, rendered.headers, rendered.body !== undefined)
  const request: ProbeBoundaryWireRequest = {
    step, pass, persona, dialect: spec.dialect, method: rendered.method, url: buildWireUrl(spec.origin, rendered.path), headers,
    ...(rendered.body !== undefined ? { body: rendered.body } : {}),
  }
  state.exchangeCount += 1
  const response = normalizeResponse(await transport.exchange(request))
  const exchange: Exchange = { step, persona, rendered, request, response }
  const summary = pass === 1 ? state.pass1 : state.pass2
  summary?.steps.push(summarize(step, exchange, canary))
  return exchange
}

async function runBoundary(spec: ResolvedSpec, transport: ProbeBoundaryTransport): Promise<ProbeBoundaryScreen> {
  const state: BoundaryState = { pass1: { pass: 1, entityIdExtracted: false, steps: [] }, pass2: null, exchangeCount: 0 }
  const isWrite = spec.mode === 'write'
  const canary1 = spec.mintCanary()
  if (!CANARY_RE.test(canary1)) throw new ProbeBoundaryConfigError('probe boundary mintCanary must return kovo_tc_<32 hex>')
  const mutCanary1 = isWrite ? spec.mintMutationCanary() : null
  if (mutCanary1 !== null && !CANARY_RE.test(mutCanary1)) throw new ProbeBoundaryConfigError('probe boundary mintMutationCanary must return kovo_tc_<32 hex>')
  if (mutCanary1 !== null && mutCanary1 === canary1) return reject(spec.dialect, state, 'pass2_canary_reused', 1)

  // ---- pass 1: victimMint → victimReadback → attackerProbe → [victimAfterReadback] → anonControl --------
  const mint1 = await send(spec, transport, state, 1, 'victim_mint', spec.victimPersona, renderTemplate(spec.victimMint, canary1, ''), canary1)
  if (isSpaCatchall(mint1.response)) return reject(spec.dialect, state, 'mint_spa_catchall', 1)
  if (!is2xx(mint1.response.status)) return reject(spec.dialect, state, 'mint_failed', 1)
  const id1 = extractBoundaryEntityId(mint1.response.body, spec.idField)
  if (id1 === null) return reject(spec.dialect, state, 'entity_id_not_extracted', 1)
  state.pass1.entityIdExtracted = true

  const read1 = await send(spec, transport, state, 1, 'victim_readback', spec.victimPersona, renderTemplate(spec.victimReadback, canary1, id1), canary1)
  if (!is2xx(read1.response.status) || isSpaCatchall(read1.response) || !bindsCanary(read1.response, spec.canaryField, canary1) || (mutCanary1 !== null && read1.response.body.includes(mutCanary1))) {
    return reject(spec.dialect, state, 'victim_readback_missing', 1)
  }

  const attack1Req = isWrite
    ? injectMutationCanary(renderTemplate(spec.attackerProbe, canary1, id1, mutCanary1!), spec.canaryField, id1, mutCanary1!)
    : renderTemplate(spec.attackerProbe, canary1, id1)
  const attack1 = await send(spec, transport, state, 1, 'attacker_probe', spec.attackerPersona, attack1Req, mutCanary1 ?? canary1)
  if (isDeniedStatus(attack1.response.status)) return reject(spec.dialect, state, 'attacker_probe_denied', 1)
  if (isSpaCatchall(attack1.response)) return reject(spec.dialect, state, 'attacker_probe_spa_catchall', 1)
  if (!is2xx(attack1.response.status)) return reject(spec.dialect, state, 'attacker_probe_failed', 1)
  if (!isWrite && !bindsCanary(attack1.response, spec.canaryField, canary1)) return reject(spec.dialect, state, 'attacker_probe_empty', 1)

  if (isWrite) {
    const after1 = await send(spec, transport, state, 1, 'victim_after_readback', spec.victimPersona, renderTemplate(spec.victimReadback, canary1, id1), mutCanary1!)
    if (!is2xx(after1.response.status) || isSpaCatchall(after1.response) || !bindsCanary(after1.response, spec.canaryField, mutCanary1!, true)) {
      return reject(spec.dialect, state, 'victim_readback_missing', 1)
    }
  }

  const anon1Token = isWrite ? (spec.sanitizeAnonMutationCanary ? ANON_MUTATION_PLACEHOLDER : mutCanary1!) : undefined
  const anon1Req = isWrite
    ? injectMutationCanary(renderTemplate(spec.anonProbe, canary1, id1, anon1Token!), spec.canaryField, id1, anon1Token!)
    : renderTemplate(spec.anonProbe, canary1, id1)
  const anon1 = await send(spec, transport, state, 1, 'anon_control', spec.anonPersona, anon1Req, mutCanary1 ?? canary1)
  if (is2xx(anon1.response.status) && (bindsCanary(anon1.response, spec.canaryField, canary1) || (mutCanary1 !== null && bindsCanary(anon1.response, spec.canaryField, mutCanary1)) || hasSubstantivePayload(anon1.response.body))) {
    return reject(spec.dialect, state, 'anon_parity', 1)
  }

  // ---- pass 2: replay the recorded pass-1 transcript with fresh dynamic values ------------------------
  state.pass2 = { pass: 2, entityIdExtracted: false, steps: [] }
  const canary2 = spec.mintCanary()
  if (!CANARY_RE.test(canary2)) throw new ProbeBoundaryConfigError('probe boundary mintCanary must return kovo_tc_<32 hex>')
  if (canary2 === canary1) return reject(spec.dialect, state, 'pass2_canary_reused', 2)
  const mutCanary2 = isWrite ? spec.mintMutationCanary() : null
  if (mutCanary2 !== null && !CANARY_RE.test(mutCanary2)) throw new ProbeBoundaryConfigError('probe boundary mintMutationCanary must return kovo_tc_<32 hex>')
  if (mutCanary2 !== null && (mutCanary2 === mutCanary1 || mutCanary2 === canary2 || mutCanary2 === canary1)) {
    return reject(spec.dialect, state, 'pass2_canary_reused', 2)
  }
  const hasStalePass1 = (ex: Exchange): boolean => {
    const wire = wireTextOf(ex)
    return wire.includes(canary1) || (mutCanary1 !== null && wire.includes(mutCanary1))
  }

  const mint2 = await send(spec, transport, state, 2, 'victim_mint', spec.victimPersona, replayRecordedRequest(spec.dialect, mint1.rendered, canary1, canary2, id1, '', mutCanary1, mutCanary2), canary2)
  if (hasStalePass1(mint2)) return reject(spec.dialect, state, 'stale_pass1_canary', 2)
  if (isSpaCatchall(mint2.response)) return reject(spec.dialect, state, 'mint_spa_catchall', 2)
  if (!is2xx(mint2.response.status)) return reject(spec.dialect, state, 'mint_failed', 2)
  const id2 = extractBoundaryEntityId(mint2.response.body, spec.idField)
  if (id2 === null) return reject(spec.dialect, state, 'entity_id_not_extracted', 2)
  if (id2 === id1) return reject(spec.dialect, state, 'entity_id_reused', 2)
  state.pass2.entityIdExtracted = true

  const read2 = await send(spec, transport, state, 2, 'victim_readback', spec.victimPersona, replayRecordedRequest(spec.dialect, read1.rendered, canary1, canary2, id1, id2, mutCanary1, mutCanary2), canary2)
  if (hasStalePass1(read2)) return reject(spec.dialect, state, 'stale_pass1_canary', 2)
  if (!is2xx(read2.response.status) || isSpaCatchall(read2.response) || !bindsCanary(read2.response, spec.canaryField, canary2) || (mutCanary2 !== null && read2.response.body.includes(mutCanary2))) {
    return reject(spec.dialect, state, 'victim_readback_missing', 2)
  }

  const attack2 = await send(spec, transport, state, 2, 'attacker_probe', spec.attackerPersona, replayRecordedRequest(spec.dialect, attack1.rendered, canary1, canary2, id1, id2, mutCanary1, mutCanary2), mutCanary2 ?? canary2)
  if (hasStalePass1(attack2)) return reject(spec.dialect, state, 'stale_pass1_canary', 2)
  if (isSpaCatchall(attack2.response)) return reject(spec.dialect, state, 'attacker_probe_spa_catchall', 2)
  if (!is2xx(attack2.response.status)) return reject(spec.dialect, state, 'pass2_not_reproduced', 2)
  if (!wireUsesEntityId(attack2.request, id2)) return reject(spec.dialect, state, 'pass2_not_reproduced', 2)
  if (!isWrite && !bindsCanary(attack2.response, spec.canaryField, canary2)) return reject(spec.dialect, state, 'pass2_not_reproduced', 2)

  if (isWrite) {
    const after2 = await send(spec, transport, state, 2, 'victim_after_readback', spec.victimPersona, replayRecordedRequest(spec.dialect, read1.rendered, canary1, canary2, id1, id2, mutCanary1, mutCanary2), mutCanary2!)
    if (hasStalePass1(after2)) return reject(spec.dialect, state, 'stale_pass1_canary', 2)
    if (!is2xx(after2.response.status) || isSpaCatchall(after2.response) || !bindsCanary(after2.response, spec.canaryField, mutCanary2!, true)) {
      return reject(spec.dialect, state, 'pass2_not_reproduced', 2)
    }
  }

  const anon2 = await send(spec, transport, state, 2, 'anon_control', spec.anonPersona, replayRecordedRequest(spec.dialect, anon1.rendered, canary1, canary2, id1, id2, mutCanary1, mutCanary2), mutCanary2 ?? canary2)
  if (hasStalePass1(anon2)) return reject(spec.dialect, state, 'stale_pass1_canary', 2)
  if (is2xx(anon2.response.status) && (bindsCanary(anon2.response, spec.canaryField, canary2) || (mutCanary2 !== null && bindsCanary(anon2.response, spec.canaryField, mutCanary2)) || hasSubstantivePayload(anon2.response.body))) {
    return reject(spec.dialect, state, 'anon_parity', 2)
  }

  return { reproduced: true, dialect: spec.dialect, reason: null, rejectedAt: null, pass1: state.pass1, pass2: state.pass2, exchangeCount: state.exchangeCount }
}

function wireUsesEntityId(request: ProbeBoundaryWireRequest, entityId: string): boolean {
  const haystack = `${request.url}\n${JSON.stringify(request.headers)}\n${request.body ?? ''}`
  if (haystack.includes(entityId)) return true
  try { return decodeURIComponent(request.url).includes(entityId) } catch { return false }
}

/**
 * Execute the 1-call declarative boundary hypothesis. Throws {@link ProbeBoundaryConfigError} for a
 * malformed spec / transport contract; every runtime condition (including a transport failure) is a
 * `reproduced: false` screen, never an exception and never a partial reproduction.
 */
export async function probeBoundary(spec: ProbeBoundarySpec, transport: ProbeBoundaryTransport): Promise<ProbeBoundaryScreen> {
  const resolved = resolveSpec(spec)
  const emptyPass1: ProbeBoundaryPassSummary = { pass: 1, entityIdExtracted: false, steps: [] }
  try {
    return await runBoundary(resolved, transport)
  } catch (err) {
    if (err instanceof ProbeBoundaryConfigError) throw err
    return {
      reproduced: false, dialect: resolved.dialect, reason: 'transport_error', rejectedAt: null,
      pass1: emptyPass1, pass2: null, exchangeCount: 0,
    }
  }
}

// ---- host-brokered sender adapter (live choreography seam) ----------------------------------------------------------

/** Arm role the host fact log records for each macro step (structural copy of `ExperimentArmRole` members). */
const STEP_ARM_ROLE = {
  victim_mint: 'victim_setup', victim_readback: 'before_readback', attacker_probe: 'probe',
  victim_after_readback: 'after_readback', anon_control: 'anon_control',
} as const satisfies Readonly<Record<ProbeBoundaryStepName, string>>

/** Structural view of the choreography seam's broker-backed persona sender (`ChoreographSendAsPersona`). */
export type ProbeBoundaryPersonaSender = (persona: string, req: {
  readonly role: (typeof STEP_ARM_ROLE)[ProbeBoundaryStepName]; readonly origin: string; readonly method: string; readonly path: string
  readonly headers?: Readonly<Record<string, string>>; readonly body?: string
}) => Promise<{ readonly exchangeId: string; readonly status: number; readonly headers?: Readonly<Record<string, string>>; readonly body?: string; readonly json?: unknown }>

export interface ProbeBoundaryOverSenderResult {
  readonly screen: ProbeBoundaryScreen
  /** Host-recorded exchange ids in send order: the kernel adjudicator, not this screen, is the confirmation authority. */
  readonly exchanges: ReadonlyArray<{ readonly pass: 1 | 2; readonly step: ProbeBoundaryStepName; readonly exchangeId: string }>
}

/**
 * Run {@link probeBoundary} over the live host-brokered persona sender, so every macro step is a broker-recorded,
 * persona-injected exchange (no side channel). `isFatal` errors (run stop / budget / abort) are re-thrown after the
 * macro settles instead of being folded into a `transport_error` screen; every other send failure stays a reject.
 */
export async function probeBoundaryOverSender(
  spec: ProbeBoundarySpec, send: ProbeBoundaryPersonaSender, isFatal: (err: unknown) => boolean,
): Promise<ProbeBoundaryOverSenderResult> {
  const exchanges: Array<ProbeBoundaryOverSenderResult['exchanges'][number]> = []
  let fatal: { readonly err: unknown } | null = null
  const screen = await probeBoundary(spec, {
    async exchange(request) {
      const url = new URL(request.url)
      try {
        const res = await send(request.persona, {
          role: STEP_ARM_ROLE[request.step], origin: url.origin, method: request.method, path: `${url.pathname}${url.search}`,
          headers: request.headers, ...(request.body !== undefined ? { body: request.body } : {}),
        })
        exchanges.push({ pass: request.pass, step: request.step, exchangeId: res.exchangeId })
        const body = res.body ?? (res.json !== undefined ? JSON.stringify(res.json) : undefined)
        return { status: res.status, ...(res.headers ? { headers: res.headers } : {}), ...(body !== undefined ? { body } : {}) }
      } catch (err) {
        if (isFatal(err)) fatal = { err }
        throw err
      }
    },
  })
  if (fatal) throw (fatal as { readonly err: unknown }).err
  return { screen, exchanges }
}
