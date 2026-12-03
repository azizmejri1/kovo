/**
 * V10-P1 GraphQL codec — decodes `{ operationName, query, variables }` envelopes (POST JSON, GET query
 * params, `application/graphql` bodies, batched arrays, persisted-query hashes) into a canonical
 * `gql:<query|mutation|subscription>:<sorted root fields | opName>` operation id, and classifies the
 * classic `200 + errors[]` response so an authorization denial is never counted as a succeeding read.
 *
 * Defensive QA framing only. Pure, synchronous, zero I/O, zero dependencies; a bounded hand-rolled
 * tokenizer (no GraphQL library) and static regex literals only (WS-20).
 */
import type { ArgSlot, CodecRequestMatch, CodecResponseDecode, ProtocolRequestView, ProtocolResponseView, SemanticOutcome } from '../operation-ir.ts'
import { classifyErrorObject, headerCI, isRecord, isSubstantive, outcomeFromHttpStatus, parseJsonLoose, slotsFromRecord, worstOutcome } from './rest.ts'

type GqlOpType = 'query' | 'mutation' | 'subscription'
interface GqlOperation { readonly type: GqlOpType; readonly name?: string; readonly rootFields: string[] }
interface GqlEnvelope { readonly query?: string; readonly operationName?: string; readonly variables?: Record<string, unknown>; readonly persistedHash?: string }

const MAX_QUERY_CHARS = 65_536
const MAX_TOKENS = 8_192
const MAX_BATCH = 32
const NAME_RE = /^[A-Za-z_][A-Za-z0-9_]*$/
const NAME_START_RE = /[A-Za-z_]/
const NAME_CHAR_RE = /[A-Za-z0-9_]/
const GRAPHQL_PATH_SEGMENTS: ReadonlySet<string> = new Set(['graphql', 'gql', 'graphiql', 'graphql-api'])
const OP_KEYWORDS: ReadonlySet<string> = new Set(['query', 'mutation', 'subscription'])
const PUNCT = '{}()[]:@$!=|&'

function tokenize(src: string): string[] {
  const out: string[] = []
  const n = Math.min(src.length, MAX_QUERY_CHARS)
  let i = 0
  while (i < n && out.length < MAX_TOKENS) {
    const c = src[i]!
    if (c === '#') { while (i < n && src[i] !== '\n') i += 1; continue }
    if (c === '"') {
      if (src.startsWith('"""', i)) { const end = src.indexOf('"""', i + 3); i = end < 0 ? n : end + 3 }
      else { i += 1; while (i < n && src[i] !== '"' && src[i] !== '\n') i += src[i] === '\\' ? 2 : 1; i += 1 }
      out.push('"s"'); continue
    }
    if (src.startsWith('...', i)) { out.push('...'); i += 3; continue }
    if (PUNCT.includes(c)) { out.push(c); i += 1; continue }
    if (NAME_START_RE.test(c)) { let j = i + 1; while (j < n && NAME_CHAR_RE.test(src[j]!)) j += 1; out.push(src.slice(i, j)); i = j; continue }
    i += 1
  }
  return out
}

function skipBalanced(t: readonly string[], i: number, open: string, close: string): number {
  let depth = 0
  for (let j = i; j < t.length; j += 1) {
    if (t[j] === open) depth += 1
    else if (t[j] === close && --depth === 0) return j + 1
  }
  return t.length
}

function skipDirectives(t: readonly string[], j: number): number {
  while (t[j] === '@') { j += 2; if (t[j] === '(') j = skipBalanced(t, j, '(', ')') }
  return j
}

/** Root selection-set field names (aliases resolved to field names; inline fragments flattened; spreads as `...Name`). */
function readSelection(t: readonly string[], start: number): { fields: string[]; next: number } {
  const fields: string[] = []
  let j = start + 1
  while (j < t.length && t[j] !== '}') {
    const tok = t[j]!
    if (tok === '...') {
      j += 1
      if (t[j] === 'on') j += 2
      else if (t[j] !== undefined && NAME_RE.test(t[j]!)) { fields.push(`...${t[j]}`); j += 1 }
      j = skipDirectives(t, j)
      if (t[j] === '{') { const inner = readSelection(t, j); fields.push(...inner.fields); j = inner.next }
      continue
    }
    if (!NAME_RE.test(tok)) { j += 1; continue }
    let field = tok
    j += 1
    if (t[j] === ':' && t[j + 1] !== undefined && NAME_RE.test(t[j + 1]!)) { field = t[j + 1]!; j += 2 }
    if (field !== '__typename') fields.push(field)
    if (t[j] === '(') j = skipBalanced(t, j, '(', ')')
    j = skipDirectives(t, j)
    if (t[j] === '{') j = skipBalanced(t, j, '{', '}')
  }
  return { fields, next: j + 1 }
}

function parseOperations(query: string): GqlOperation[] {
  const t = tokenize(query)
  const ops: GqlOperation[] = []
  let i = 0
  while (i < t.length) {
    const tok = t[i]!
    if (tok === '{') { const sel = readSelection(t, i); ops.push({ type: 'query', rootFields: sel.fields }); i = sel.next; continue }
    if (tok === 'fragment') { while (i < t.length && t[i] !== '{') i += 1; i = skipBalanced(t, i, '{', '}'); continue }
    if (!OP_KEYWORDS.has(tok)) { i += 1; continue }
    const type = tok as GqlOpType
    i += 1
    const name = t[i] !== undefined && NAME_RE.test(t[i]!) ? t[i++] : undefined
    while (i < t.length && t[i] !== '{') i = t[i] === '(' ? skipBalanced(t, i, '(', ')') : i + 1
    if (i >= t.length) break
    const sel = readSelection(t, i)
    ops.push({ type, ...(name !== undefined ? { name } : {}), rootFields: sel.fields })
    i = sel.next
  }
  return ops
}

/** A record given inline or as a JSON-encoded string (GET query params); `undefined` otherwise. */
function recordOrJson(v: unknown): Record<string, unknown> | undefined {
  if (isRecord(v)) return v
  const parsed = typeof v === 'string' ? parseJsonLoose(v) : undefined
  return isRecord(parsed) ? parsed : undefined
}

function envelopeOf(raw: unknown): GqlEnvelope | null {
  if (!isRecord(raw)) return null
  const variables = recordOrJson(raw.variables)
  const ext = recordOrJson(raw.extensions)
  const pq = recordOrJson(ext?.persistedQuery)
  const persistedHash = typeof pq?.sha256Hash === 'string' ? pq.sha256Hash.trim().toLowerCase() : undefined
  const query = typeof raw.query === 'string' ? raw.query : undefined
  if (query === undefined && persistedHash === undefined) return null
  return {
    ...(query !== undefined ? { query } : {}), ...(typeof raw.operationName === 'string' && raw.operationName.trim() ? { operationName: raw.operationName.trim() } : {}),
    ...(variables ? { variables } : {}), ...(persistedHash ? { persistedHash } : {}),
  }
}

function selectOperation(env: GqlEnvelope): GqlOperation | null {
  if (env.query === undefined) return null
  const ops = parseOperations(env.query)
  if (ops.length === 0) return null
  return (env.operationName ? ops.find(o => o.name === env.operationName) : undefined) ?? ops[0]!
}

function opIdOf(env: GqlEnvelope, op: GqlOperation | null): string {
  if (!op) return `gql:persisted:${env.operationName ?? (env.persistedHash ?? 'unknown').slice(0, 16)}`
  const fields = [...new Set(op.rootFields)].sort()
  return `gql:${op.type}:${fields.length > 0 ? fields.join(',') : (op.name ?? env.operationName ?? 'anonymous')}`
}

/** Decode a GraphQL request; `null` when the request is not GraphQL-shaped. */
export function decodeGraphqlRequest(req: ProtocolRequestView): CodecRequestMatch | null {
  const segs = req.pathTemplate.toLowerCase().split('/').filter(Boolean)
  const gqlPath = segs.some(s => GRAPHQL_PATH_SEGMENTS.has(s))
  const ct = headerCI(req.headers, 'content-type').toLowerCase()
  let raws: unknown[]
  if (ct.includes('application/graphql') && typeof req.bodyText === 'string') raws = [{ query: req.bodyText, ...req.query }]
  else if (Array.isArray(req.bodyJson)) raws = req.bodyJson.slice(0, MAX_BATCH)
  else if (isRecord(req.bodyJson)) raws = [req.bodyJson]
  else raws = typeof req.query.query === 'string' || typeof req.query.extensions === 'string' ? [req.query] : []
  const envs = raws.map(envelopeOf)
  if (envs.length === 0 || envs.some(e => e === null)) return null
  const pairs = (envs as GqlEnvelope[]).map(env => ({ env, op: selectOperation(env) }))
  if (pairs.some(p => p.op === null && (p.env.persistedHash === undefined || !gqlPath))) return null
  if (!gqlPath && pairs.some(p => p.op !== null && p.op.rootFields.length === 0)) return null
  const location: ArgSlot['location'] = req.method === 'GET' ? 'query' : 'body'
  const isBatch = Array.isArray(req.bodyJson)
  const subOperations = pairs.map(p => opIdOf(p.env, p.op))
  const args: Record<string, unknown> = {}
  const argSlots: ArgSlot[] = []
  pairs.forEach((p, i) => {
    const vars = p.env.variables ?? {}
    const prefix = isBatch ? `${i}.` : ''
    for (const [k, v] of Object.entries(vars)) args[`${prefix}${k}`] = v
    argSlots.push(...slotsFromRecord(vars, location, prefix))
  })
  const isReadOperation = pairs.every(p => p.op?.type === 'query')
  const opId = isBatch ? `gql:batch:[${[...subOperations].sort().join('|')}]` : subOperations[0]!
  return { opId, isReadOperation, ...(isBatch ? { isBatch: true, subOperations } : {}), args, argSlots }
}

interface OneDecode { readonly outcome: SemanticOutcome; readonly reason?: string; readonly substantive: boolean; readonly data?: unknown }

function decodeOne(result: unknown, status: number): OneDecode {
  const httpBase = outcomeFromHttpStatus(status)
  if (!isRecord(result)) return { outcome: httpBase === 'ok' ? 'error' : httpBase, substantive: false }
  const data = isRecord(result.data) ? result.data : undefined
  const substantive = data !== undefined && Object.values(data).some(isSubstantive)
  const errors = Array.isArray(result.errors) ? result.errors : []
  if (httpBase === 'denied') return { outcome: 'denied', reason: `http_${status}`, substantive }
  const hits: Array<{ outcome: SemanticOutcome; reason: string }> = []
  for (const err of errors) {
    const hit = classifyErrorObject(err)
    if (!hit) continue
    if (hit.reason === 'message') {
      const root = isRecord(err) && Array.isArray(err.path) && typeof err.path[0] === 'string' ? err.path[0] : undefined
      const targetEmpty = data === undefined || (root !== undefined ? !isSubstantive(data[root]) : !substantive)
      if (!targetEmpty) continue
    }
    hits.push(hit)
  }
  if (hits.length > 0) {
    const outcome = worstOutcome(hits.map(h => h.outcome))
    return { outcome, reason: hits.find(h => h.outcome === outcome)!.reason, substantive, ...(data ? { data } : {}) }
  }
  if (httpBase !== 'ok') return { outcome: httpBase, substantive }
  if (errors.length > 0 && !substantive) return { outcome: 'error', reason: 'unclassified_errors', substantive }
  if (data === undefined) return { outcome: 'error', reason: 'missing_data', substantive: false }
  return { outcome: 'ok', substantive, data }
}

/** Classify a GraphQL response (single or batched), fail-closed: unparseable 2xx bodies are `error`, never `ok`. */
export function decodeGraphqlResponse(res: ProtocolResponseView): CodecResponseDecode {
  const results = Array.isArray(res.json) ? res.json.slice(0, MAX_BATCH) : [res.json]
  const decoded = results.map(r => decodeOne(r, res.status))
  const outcome = worstOutcome(decoded.map(d => d.outcome))
  const reason = decoded.find(d => d.outcome === outcome)?.reason
  const payload = Array.isArray(res.json) ? decoded.map(d => d.data ?? null) : decoded[0]?.data
  return {
    outcome, ...(outcome === 'denied' ? { denialReason: reason ?? 'graphql_error' } : {}),
    hasSubstantiveData: decoded.some(d => d.substantive), ...(payload !== undefined ? { dataPayload: payload } : {}),
  }
}
