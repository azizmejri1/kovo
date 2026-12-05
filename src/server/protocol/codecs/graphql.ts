/**
 * V10-P1 GraphQL codec — decodes `{ operationName, query, variables }` envelopes (POST JSON, GET query
 * params, `application/graphql` bodies, batched arrays, persisted-query hashes) into a canonical
 * `gql:<query|mutation|subscription>:<sorted root fields | opName>` operation id (position-preserving
 * for batches; full hash for persisted queries; root fragment spreads resolved), and classifies the
 * classic `200 + errors[]` response so an authorization denial is never counted as a succeeding read.
 *
 * Defensive QA framing only. Pure, synchronous, zero I/O, zero dependencies; a bounded hand-rolled
 * tokenizer (no GraphQL library) and static regex literals only (WS-20).
 */
import type { ArgSlot, CodecRequestMatch, CodecResponseDecode, ProtocolRequestView, ProtocolResponseView, SemanticOutcome } from '../operation-ir.ts'
import { classifyErrorCode, classifyErrorObject, headerCI, isRecord, isSubstantive, outcomeFromHttpStatus, parseJsonLoose, slotsFromRecord, worstOutcome } from './rest.ts'

type GqlOpType = 'query' | 'mutation' | 'subscription'
export interface GraphqlSlotSelection { readonly field: string; readonly responseKey: string }
export interface GraphqlSlotInfo {
  readonly opId: string
  readonly type: GqlOpType | 'persisted'
  readonly rootSelections: readonly GraphqlSlotSelection[]
  readonly normalizedQuery: string | null
  readonly persistedHash: string | null
  readonly canonicalSignature: string
  /** True when the tokenizer hit `MAX_QUERY_CHARS`/`MAX_TOKENS` or fragment expansion hit `MAX_FRAG_DEPTH`/cycle (fail-closed). */
  readonly truncated: boolean
}
interface GqlOperation { readonly type: GqlOpType; readonly name?: string; readonly rootFields: string[]; readonly rootSelections: GraphqlSlotSelection[]; readonly truncated: boolean }
interface GqlEnvelope { readonly query?: string; readonly operationName?: string; readonly variables?: Record<string, unknown>; readonly persistedHash?: string }

const MAX_QUERY_CHARS = 65_536
const MAX_TOKENS = 8_192
const MAX_BATCH = 32
const MAX_FRAG_DEPTH = 8
const NAME_RE = /^[A-Za-z_][A-Za-z0-9_]*$/
const NAME_START_RE = /[A-Za-z_]/
const NAME_CHAR_RE = /[A-Za-z0-9_]/
const GRAPHQL_PATH_SEGMENTS: ReadonlySet<string> = new Set(['graphql', 'gql', 'graphiql', 'graphql-api', 'metadata'])
const OP_KEYWORDS: ReadonlySet<string> = new Set(['query', 'mutation', 'subscription'])
const PUNCT = '{}()[]:@$!=|&'
const SHA256_RE = /^[0-9a-f]{64}$/
/** Own-property write that never mutates a prototype on a `__proto__` key. */
const setOwn = (o: Record<string, unknown>, k: string, value: unknown): void => {
  Object.defineProperty(o, k, { value, enumerable: true, writable: true, configurable: true })
}

function tokenize(src: string): { tokens: string[]; truncated: boolean } {
  const out: string[] = []
  const n = Math.min(src.length, MAX_QUERY_CHARS)
  let i = 0, badStr = false
  while (i < n && out.length < MAX_TOKENS) {
    const c = src[i]!
    if (c === '#') { while (i < n && src[i] !== '\n' && src[i] !== '\r') i += 1; continue }
    if (c === '"') {
      if (src.startsWith('"""', i)) {
        let j = i + 3
        while (j < n) {
          if (src[j] === '\\' && src.startsWith('"""', j + 1)) { j += 4; continue }
          if (src.startsWith('"""', j)) break
          j += 1
        }
        if (j >= n) { badStr = true; i = n } else i = j + 3
      } else {
        i += 1
        while (i < n && src[i] !== '"' && src[i] !== '\n' && src[i] !== '\r') i += src[i] === '\\' ? 2 : 1
        if (i >= n || src[i] !== '"') { badStr = true; i = n } else i += 1
      }
      out.push('"s"'); continue
    }
    if (src.startsWith('...', i)) { out.push('...'); i += 3; continue }
    if (PUNCT.includes(c)) { out.push(c); i += 1; continue }
    if (NAME_START_RE.test(c)) { let j = i + 1; while (j < n && NAME_CHAR_RE.test(src[j]!)) j += 1; out.push(src.slice(i, j)); i = j; continue }
    i += 1
  }
  return { tokens: out, truncated: badStr || src.length > MAX_QUERY_CHARS || i < n }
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

/** Root selection-set fields (aliases map `responseKey -> field`; inline fragments flattened; spreads recorded as `...Name` for fragment resolution). */
function readSelection(t: readonly string[], start: number): { selections: GraphqlSlotSelection[]; next: number } {
  const selections: GraphqlSlotSelection[] = []
  let j = start + 1
  while (j < t.length && t[j] !== '}') {
    const tok = t[j]!
    if (tok === '...') {
      j += 1
      if (t[j] === 'on') j += 2
      else if (t[j] !== undefined && NAME_RE.test(t[j]!)) { const sp = `...${t[j]}`; selections.push({ field: sp, responseKey: sp }); j += 1 }
      j = skipDirectives(t, j)
      if (t[j] === '{') { const inner = readSelection(t, j); selections.push(...inner.selections); j = inner.next }
      continue
    }
    if (!NAME_RE.test(tok)) { j += 1; continue }
    let field = tok
    const responseKey = tok
    j += 1
    if (t[j] === ':' && t[j + 1] !== undefined && NAME_RE.test(t[j + 1]!)) { field = t[j + 1]!; j += 2 }
    if (field !== '__typename') selections.push({ field, responseKey })
    if (t[j] === '(') j = skipBalanced(t, j, '(', ')')
    j = skipDirectives(t, j)
    if (t[j] === '{') j = skipBalanced(t, j, '{', '}')
  }
  return { selections, next: j + 1 }
}

/** Cycle-safe, depth- and visit-bounded (`n <= MAX_TOKENS`, diamond-DAG safe) root fragment spread resolution; sets `state.truncated` on overflow/cycle. */
function resolveFragmentSpreads(
  raw: readonly GraphqlSlotSelection[], fragments: ReadonlyMap<string, readonly GraphqlSlotSelection[]>, state: { truncated: boolean; n: number },
  seen: ReadonlySet<string> = new Set(), depth = 0,
): GraphqlSlotSelection[] {
  if (depth > MAX_FRAG_DEPTH || state.n > MAX_TOKENS) { state.truncated = true; return [] }
  const out: GraphqlSlotSelection[] = []
  for (const s of raw) {
    if ((state.n += 1) > MAX_TOKENS) { state.truncated = true; break }
    if (s.field.startsWith('...')) {
      const name = s.field.slice(3)
      const target = fragments.get(name)
      if (target && !seen.has(name)) {
        const nextSeen = new Set(seen); nextSeen.add(name)
        out.push(...resolveFragmentSpreads(target, fragments, state, nextSeen, depth + 1))
      } else if (target && seen.has(name)) {
        state.truncated = true
      } else {
        out.push(s)
      }
    } else {
      out.push(s)
    }
  }
  return out
}

function parseOperations(query: string): { ops: GqlOperation[]; truncated: boolean } {
  const { tokens: t, truncated: tokTrunc } = tokenize(query)
  const rawOps: Array<{ type: GqlOpType; name?: string; rawSelections: GraphqlSlotSelection[] }> = []
  const fragments = new Map<string, GraphqlSlotSelection[]>()
  let i = 0
  while (i < t.length) {
    const tok = t[i]!
    if (tok === '{') { const sel = readSelection(t, i); rawOps.push({ type: 'query', rawSelections: sel.selections }); i = sel.next; continue }
    if (tok === 'fragment') {
      const fragName = t[i + 1] !== undefined && NAME_RE.test(t[i + 1]!) ? t[i + 1]! : undefined
      i += 2
      while (i < t.length && t[i] !== '{') i = t[i] === '(' ? skipBalanced(t, i, '(', ')') : i + 1
      if (i < t.length) {
        const sel = readSelection(t, i)
        if (fragName) fragments.set(fragName, sel.selections)
        i = sel.next
      }
      continue
    }
    if (!OP_KEYWORDS.has(tok)) { i += 1; continue }
    const type = tok as GqlOpType
    i += 1
    const name = t[i] !== undefined && NAME_RE.test(t[i]!) ? t[i++] : undefined
    while (i < t.length && t[i] !== '{') i = t[i] === '(' ? skipBalanced(t, i, '(', ')') : i + 1
    if (i >= t.length) break
    const sel = readSelection(t, i)
    rawOps.push({ type, ...(name !== undefined ? { name } : {}), rawSelections: sel.selections })
    i = sel.next
  }
  let spent = 0
  const ops = rawOps.map(op => {
    const state = { truncated: tokTrunc, n: spent }
    const rootSelections = resolveFragmentSpreads(op.rawSelections, fragments, state)
    spent = state.n
    return { type: op.type, ...(op.name !== undefined ? { name: op.name } : {}), rootSelections, rootFields: rootSelections.map(s => s.field), truncated: state.truncated }
  })
  return { ops, truncated: tokTrunc || ops.some(o => o.truncated) }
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
  const rawHash = typeof pq?.sha256Hash === 'string' ? pq.sha256Hash.trim().toLowerCase() : ''
  const persistedHash = rawHash.length > 0 ? rawHash : pq ? 'invalid' : undefined
  const query = typeof raw.query === 'string' ? raw.query : undefined
  if (query === undefined && persistedHash === undefined) return null
  return {
    ...(query !== undefined ? { query } : {}), ...(typeof raw.operationName === 'string' && raw.operationName.trim() ? { operationName: raw.operationName.trim() } : {}),
    ...(variables ? { variables } : {}), ...(persistedHash ? { persistedHash } : {}),
  }
}

function selectOperation(env: GqlEnvelope): { op: GqlOperation | null; multiOp: boolean; truncated: boolean } {
  if (env.query === undefined) return { op: null, multiOp: false, truncated: false }
  const { ops, truncated } = parseOperations(env.query)
  if (ops.length === 0) {
    // If padding truncated the query before any operation token, keep a synthetic truncated slot so GraphQL paths fail closed instead of dropping to REST.
    return truncated
      ? { op: { type: 'mutation', rootFields: [], rootSelections: [], truncated: true }, multiOp: false, truncated: true }
      : { op: null, multiOp: false, truncated: false }
  }
  if (env.operationName) {
    const matched = ops.find(o => o.name === env.operationName)
    if (!matched) {
      return { op: { type: 'mutation', rootFields: [], rootSelections: [], truncated: true }, multiOp: ops.length > 1, truncated: true }
    }
    return { op: matched, multiOp: ops.length > 1, truncated: truncated || matched.truncated }
  }
  // A multi-operation document without `operationName` is a spec error: never assume the first op executed.
  if (ops.length > 1) return { op: { type: 'mutation', rootFields: [], rootSelections: [], truncated: true }, multiOp: true, truncated: true }
  const op = ops[0]!
  return { op, multiOp: false, truncated: truncated || op.truncated }
}

/** Canonical opId: persisted queries ALWAYS key on full `sha256Hash` (never client-chosen `operationName`). */
function opIdOf(env: GqlEnvelope, op: GqlOperation | null): string {
  if (!op) return `gql:persisted:${env.persistedHash ?? 'unknown'}`
  if (op.truncated && op.rootFields.length === 0) return 'gql:truncated'
  const fields = [...new Set(op.rootFields)].sort()
  return `gql:${op.type}:${fields.length > 0 ? fields.join(',') : (op.name ?? env.operationName ?? 'anonymous')}`
}

interface ParsedGqlRequest {
  readonly isBatch: boolean
  readonly pairs: ReadonlyArray<{ readonly env: GqlEnvelope; readonly op: GqlOperation | null; readonly multiOp: boolean; readonly truncated: boolean }>
  readonly overflow: boolean
}

function parseGraphqlRequestView(req: ProtocolRequestView): ParsedGqlRequest | null {
  const segs = req.pathTemplate.toLowerCase().split('/').filter(Boolean)
  const gqlPath = segs.some(s => GRAPHQL_PATH_SEGMENTS.has(s))
  const ct = headerCI(req.headers, 'content-type').toLowerCase()
  let raws: unknown[]
  // For `application/graphql`, body ALWAYS wins over URL `?query=` so a query param cannot spoof a mutation as a read.
  // `application/graphql+json` / `-response+json` JSON bodies are envelopes; any other graphql-typed body is a raw document.
  const jsonEnv = ct.split(';')[0]!.trim() !== 'application/graphql' && (isRecord(req.bodyJson) || Array.isArray(req.bodyJson))
  if (ct.includes('application/graphql') && !jsonEnv && typeof req.bodyText === 'string') raws = [{ ...req.query, query: req.bodyText }]
  else if (Array.isArray(req.bodyJson)) raws = req.bodyJson.slice(0, MAX_BATCH)
  else if (isRecord(req.bodyJson)) raws = [req.bodyJson]
  else raws = typeof req.query.query === 'string' || typeof req.query.extensions === 'string' ? [req.query] : []
  const envs = raws.map(envelopeOf)
  if (envs.length === 0 || envs.some(e => e === null)) return null
  // Oversized batches (> MAX_BATCH) are never silently sliced as if complete: every slot fails closed.
  const overflow = Array.isArray(req.bodyJson) && req.bodyJson.length > MAX_BATCH
  const pairs = (envs as GqlEnvelope[]).map(env => { const s = selectOperation(env); return { env, ...s, truncated: s.truncated || overflow } })
  if (pairs.some(p => p.op === null && (p.env.persistedHash === undefined || !gqlPath))) return null
  if (!gqlPath && pairs.some(p => p.op !== null && p.op.rootFields.length === 0)) return null
  return { isBatch: Array.isArray(req.bodyJson), pairs, overflow }
}

/** Per-slot GraphQL inspection for confirmation-kernel binding (per-slot query/hash signature + resolved root fields). */
export function inspectGraphqlRequestView(req: ProtocolRequestView): GraphqlSlotInfo[] | null {
  const parsed = parseGraphqlRequestView(req)
  if (!parsed) return null
  return parsed.pairs.map(({ env, op, multiOp, truncated }) => {
    const normalizedQuery = typeof env.query === 'string' ? env.query.replace(/\s+/g, ' ').trim() : null
    const persistedHash = env.persistedHash ?? null
    const opPart = multiOp ? `|op:${op?.name ?? ''}` : ''
    const canonicalSignature = normalizedQuery !== null
      ? `q:${normalizedQuery}${opPart}${persistedHash ? `|p:${persistedHash}` : ''}`
      : `p:${persistedHash ?? 'unknown'}`
    return {
      opId: opIdOf(env, op),
      type: op ? op.type : 'persisted',
      rootSelections: op ? op.rootSelections : [],
      normalizedQuery,
      persistedHash,
      canonicalSignature,
      truncated,
    }
  })
}

/** Extract canonical GraphQL root-field / persisted-hash overlap tokens for public-route veto checks. */
export function graphqlOverlapSets(slots: readonly GraphqlSlotInfo[], resJson: unknown, side: 'anon' | 'probe'): { typed: Set<string>; anyField: Set<string>; persisted: Set<string> } {
  const typed = new Set<string>(), anyField = new Set<string>(), persisted = new Set<string>()
  const items = Array.isArray(resJson) ? resJson : [resJson]
  for (let i = 0; i < slots.length; i += 1) {
    const slot = slots[i]!
    const item = i < items.length && isRecord(items[i]) ? items[i] as Record<string, unknown> : undefined
    const data = item && isRecord(item.data) ? item.data : undefined
    const dataSubsKeys = data ? Object.keys(data).filter(k => k !== '__typename' && isSubstantive(data[k])) : []
    if (side === 'anon') {
      if (dataSubsKeys.length === 0) continue
      for (const sel of slot.rootSelections) {
        if (isSubstantive(data![sel.responseKey])) { typed.add(`${slot.type}:${sel.field}`); anyField.add(sel.field) }
      }
      if (slot.rootSelections.length === 0) {
        for (const k of dataSubsKeys) anyField.add(k)
        if (slot.persistedHash) persisted.add(slot.persistedHash)
      }
    } else {
      let addedData = false
      if (data) {
        for (const sel of slot.rootSelections) {
          if (isSubstantive(data[sel.responseKey])) { typed.add(`${slot.type}:${sel.field}`); anyField.add(sel.field); addedData = true }
        }
        if (!addedData) for (const k of dataSubsKeys) { anyField.add(k); addedData = true }
      }
      if (!addedData) for (const sel of slot.rootSelections) { typed.add(`${slot.type}:${sel.field}`); anyField.add(sel.field) }
      if (slot.persistedHash) persisted.add(slot.persistedHash)
    }
  }
  return { typed, anyField, persisted }
}

/** True iff every target GraphQL slot/root-field carries a typed denial error bound to that field (`path[0]`, or pathless ONLY when it is the sole root field). */
export function graphqlResponseHasTypedTargetDenial(
  slots: readonly GraphqlSlotInfo[] | null,
  ctrlResJson: unknown,
  isTypedError: (err: unknown) => boolean,
  probeResJson?: unknown,
): boolean {
  if (!slots || slots.length === 0 || slots.some(s => s.truncated)) return false
  const items = Array.isArray(ctrlResJson) ? ctrlResJson : [ctrlResJson]
  if (items.length !== slots.length) return false
  const pItems = probeResJson !== undefined ? (Array.isArray(probeResJson) ? probeResJson : [probeResJson]) : null
  const dataSubsIndices = pItems && pItems.length === slots.length
    ? slots.map((_, i) => i).filter(i => {
      const pi = pItems[i]
      const pd = isRecord(pi) && isRecord(pi.data) ? pi.data : undefined
      return Boolean(pd && Object.entries(pd).some(([k, v]) => k !== '__typename' && isSubstantive(v)))
    })
    : []
  const targetSlots = dataSubsIndices.length > 0 ? dataSubsIndices : slots.map((_, i) => i)
  for (const i of targetSlots) {
    const it = items[i], slot = slots[i]!
    if (!isRecord(it) || !Array.isArray(it.errors)) return false
    const typedErrs = it.errors.filter(isTypedError)
    if (typedErrs.length === 0) return false
    const pData = pItems && isRecord(pItems[i]) && isRecord((pItems[i] as Record<string, unknown>).data) ? (pItems[i] as Record<string, unknown>).data as Record<string, unknown> : undefined
    const probeSubsKeys = pData ? Object.keys(pData).filter(k => k !== '__typename' && isSubstantive(pData[k])) : []
    const cData = isRecord(it.data) ? it.data as Record<string, unknown> : undefined
    const cDataKeys = cData ? Object.keys(cData).filter(k => k !== '__typename') : []
    const selKeys = [...new Set(slot.rootSelections.map(s => s.responseKey))]
    const targetKeys = probeSubsKeys.length > 0 ? probeSubsKeys : (selKeys.length > 0 ? selKeys : cDataKeys)
    const soleRootField = slot.rootSelections.length === 1 || (slot.rootSelections.length === 0 && targetKeys.length <= 1 && cDataKeys.length <= 1)
    if (targetKeys.length === 0) {
      if (!typedErrs.some(err => !isRecord(err) || !Array.isArray(err.path) || err.path.length === 0)) return false
      continue
    }
    for (const tk of targetKeys) {
      const canonField = slot.rootSelections.find(s => s.responseKey === tk)?.field ?? tk
      const bound = typedErrs.some(err => {
        const p = isRecord(err) && Array.isArray(err.path) ? err.path : []
        return p.length > 0 ? (typeof p[0] === 'string' && (p[0] === tk || p[0] === canonField)) : soleRootField
      })
      if (!bound) return false
    }
  }
  return true
}

/** Decode a GraphQL request; `null` when the request is not GraphQL-shaped. */
export function decodeGraphqlRequest(req: ProtocolRequestView): CodecRequestMatch | null {
  const parsed = parseGraphqlRequestView(req)
  if (!parsed) return null
  const { isBatch, pairs, overflow } = parsed
  const location: ArgSlot['location'] = req.method === 'GET' ? 'query' : 'body'
  const subOperations = pairs.map(p => opIdOf(p.env, p.op))
  const args: Record<string, unknown> = {}
  const argSlots: ArgSlot[] = []
  pairs.forEach((p, i) => {
    const vars = p.env.variables ?? {}
    const prefix = isBatch ? `${i}.` : ''
    for (const [k, v] of Object.entries(vars)) setOwn(args, `${prefix}${k}`, v)
    argSlots.push(...slotsFromRecord(vars, location, prefix))
  })
  // Truncated/overflowed slots fail closed via `truncated` + opId (never a phantom write); hash-only persisted reads need GET + a well-formed sha256.
  const isReadOperation = pairs.every(p => (p.op ? p.op.type === 'query' : req.method === 'GET' && SHA256_RE.test(p.env.persistedHash ?? '')))
  // Position-preserving batch opId so slot swaps (`[getRecord, preview]` vs `[preview, getRecord]`) never collide.
  const opId = isBatch ? `gql:batch:[${subOperations.join('|')}]${overflow ? ':overflow' : ''}` : subOperations[0]!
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
    // Spring GraphQL / graphql-java `extensions.classification` (`UNAUTHORIZED`/`FORBIDDEN`/...) is a structured code.
    const cls = isRecord(err) && isRecord(err.extensions) ? classifyErrorCode(err.extensions.classification) : null
    const hit = cls ? { outcome: cls, reason: String(err.extensions.classification).toUpperCase() } : classifyErrorObject(err)
    if (!hit) continue
    if (hit.reason === 'message') {
      const root = isRecord(err) && Array.isArray(err.path) && typeof err.path[0] === 'string' ? err.path[0] : undefined
      // Only dismiss a message-only denial when it explicitly names a root field whose data IS substantive; pathless denials fail closed.
      const targetEmpty = data === undefined || (root !== undefined ? !isSubstantive(data[root]) : true)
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
  const payload = Array.isArray(res.json) ? decoded.map(d => d.data ?? null) : decoded[0]?.data
  // An oversized batch response floors at `error` (never `ok`) since the tail went unclassified.
  if (results.length < (Array.isArray(res.json) ? res.json.length : 1)) decoded.push({ outcome: 'error', reason: 'batch_overflow', substantive: false })
  const outcome = worstOutcome(decoded.map(d => d.outcome))
  const reason = decoded.find(d => d.outcome === outcome)?.reason
  return {
    outcome, ...(outcome === 'denied' ? { denialReason: reason ?? 'graphql_error' } : {}),
    hasSubstantiveData: decoded.some(d => d.substantive), ...(payload !== undefined ? { dataPayload: payload } : {}),
  }
}

const hasOwn = Object.prototype.hasOwnProperty
const GQL_ID_LEAVES: ReadonlySet<string> = new Set('id uuid resourceid objectid recordid entityid itemid'.split(' '))
const GQL_LIST_WRAPPERS: ReadonlySet<string> = new Set('edges node nodes items records entries results data'.split(' '))
const GQL_NUM_RE = /^-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?$/
const MAX_GQL_ARG_DEPTH = 6

interface GqlTok { readonly k: 'n' | 's' | 'd' | 'p'; readonly v: string }
interface GqlSelNode { readonly out: string; readonly f: string; readonly dirs: readonly string[]; readonly argAt?: number; readonly ch: readonly GqlSelNode[] }
const isP = (tk: GqlTok | undefined, v: string): boolean => tk?.k === 'p' && tk.v === v
const isCondDir = (ds: readonly string[]): boolean => ds.some(d => /^@(?:skip|include|defer|stream|on\()/.test(d))

function lexGqlValue(src: string): { t: GqlTok[]; trunc: boolean } {
  const t: GqlTok[] = [], n = Math.min(src.length, MAX_QUERY_CHARS)
  let i = 0, bad = false
  while (i < n && t.length < 4096) {
    const c = src[i]!
    if (c === '#') { while (i < n && src[i] !== '\n' && src[i] !== '\r') i += 1; continue }
    if (c === '"') {
      if (src.startsWith('"""', i)) {
        let j = i + 3, b = ''
        while (j < n) {
          if (src[j] === '\\' && src.startsWith('"""', j + 1)) { b += '"""'; j += 4; continue }
          if (src.startsWith('"""', j)) break
          b += src[j]!; j += 1
        }
        if (j >= n) { bad = true; i = n } else { t.push({ k: 's', v: b }); i = j + 3 }
      } else {
        let j = i + 1, b = ''
        while (j < n && src[j] !== '"' && src[j] !== '\n' && src[j] !== '\r') {
          if (src[j] === '\\' && j + 1 < n) { b += src[j + 1]!; j += 2 } else { b += src[j]!; j += 1 }
        }
        if (j >= n || src[j] !== '"') { bad = true; i = n } else { t.push({ k: 's', v: b }); i = j + 1 }
      }
      continue
    }
    if ('{}()[]:$@!=|&,.'.includes(c)) { t.push({ k: 'p', v: c }); i += 1; continue }
    if (/[A-Za-z_]/.test(c)) { let j = i + 1; while (j < n && /[A-Za-z0-9_]/.test(src[j]!)) j += 1; t.push({ k: 'n', v: src.slice(i, j) }); i = j; continue }
    if (/[0-9-]/.test(c)) { let j = i + 1; while (j < n && /[0-9.eE+-]/.test(src[j]!)) j += 1; t.push({ k: 'd', v: src.slice(i, j) }); i = j; continue }
    i += 1
  }
  return { t, trunc: bad || src.length > MAX_QUERY_CHARS || i < n }
}
type LitR = { ok: boolean; has: boolean; val?: unknown; next: number }
function parseGqlLit(t: readonly GqlTok[], i: number, d: number, vars: Readonly<Record<string, unknown>>): LitR {
  const no = (nx: number): LitR => ({ ok: false, has: false, next: nx }), tk = t[i]
  if (d > MAX_GQL_ARG_DEPTH || !tk) return no(i)
  if (isP(tk, '$')) {
    if (t[i + 1]?.k !== 'n') return no(i + 1)
    const nm = t[i + 1]!.v, has = hasOwn.call(vars, nm) && vars[nm] !== undefined
    return { ok: true, has, ...(has ? { val: vars[nm] } : {}), next: i + 2 }
  }
  if (tk.k === 's') return { ok: true, has: true, val: tk.v, next: i + 1 }
  if (tk.k === 'd' && GQL_NUM_RE.test(tk.v)) return { ok: true, has: true, val: Number(tk.v), next: i + 1 }
  if (tk.k === 'n') return { ok: true, has: true, val: tk.v === 'true' ? true : tk.v === 'false' ? false : tk.v === 'null' ? null : tk.v, next: i + 1 }
  if (isP(tk, '[')) {
    const arr: unknown[] = []; let j = i + 1
    while (j < t.length && !isP(t[j], ']')) {
      if (isP(t[j], ',')) { j += 1; continue }
      const r = parseGqlLit(t, j, d + 1, vars); if (!r.ok) return r
      if (r.has) arr.push(r.val); j = r.next
    }
    return j < t.length ? { ok: true, has: true, val: arr, next: j + 1 } : no(j)
  }
  if (isP(tk, '{')) {
    const obj: Record<string, unknown> = {}; let j = i + 1
    while (j < t.length && !isP(t[j], '}')) {
      if (isP(t[j], ',')) { j += 1; continue }
      if (t[j]?.k !== 'n' || !isP(t[j + 1], ':')) return no(j)
      const r = parseGqlLit(t, j + 2, d + 1, vars); if (!r.ok) return r
      if (r.has) setOwn(obj, t[j]!.v, r.val); j = r.next
    }
    return j < t.length ? { ok: true, has: true, val: obj, next: j + 1 } : no(j)
  }
  return no(i)
}
function skipParens(t: readonly GqlTok[], i: number): number {
  let d = 0, j = i
  while (j < t.length) { if (isP(t[j], '(')) d += 1; else if (isP(t[j], ')') && --d === 0) return j + 1; j += 1 }
  return t.length
}
function readDirs(t: readonly GqlTok[], i: number): [string[], number] {
  const dirs: string[] = []; let j = i
  while (isP(t[j], '@') && t[j + 1]?.k === 'n') {
    const nm = t[j + 1]!.v.toLowerCase(); j += 2
    let a = ''
    if (isP(t[j], '(')) { const e = skipParens(t, j); a = t.slice(j, e).map(x => x.v).join(''); j = e }
    dirs.push(`@${nm}${a}`)
  }
  return [dirs, j]
}
function parseOpVars(t: readonly GqlTok[], start: number, raw: Readonly<Record<string, unknown>>): Record<string, unknown> | null {
  const eff: Record<string, unknown> = {}, adv = (x: number): number => isP(t[x], '(') ? skipParens(t, x) : x + 1
  let j = start + 1
  while (j < t.length && !isP(t[j], ')')) {
    if (isP(t[j], '$') && t[j + 1]?.k === 'n') {
      const vn = t[j + 1]!.v; j += 2
      if (hasOwn.call(raw, vn) && raw[vn] !== undefined) setOwn(eff, vn, raw[vn])
      while (j < t.length && !isP(t[j], '=') && !isP(t[j], ',') && !isP(t[j], ')') && !isP(t[j], '$')) j = adv(j)
      if (isP(t[j], '=')) {
        const dr = parseGqlLit(t, j + 1, 1, eff); if (!dr.ok) return null
        if (dr.has && !hasOwn.call(eff, vn)) setOwn(eff, vn, dr.val); j = dr.next
      }
      while (j < t.length && !isP(t[j], ',') && !isP(t[j], ')') && !isP(t[j], '$')) j = adv(j)
      continue
    }
    j = adv(j)
  }
  return j < t.length ? eff : null
}
function parseSelSet(t: readonly GqlTok[], start: number, d: number): [GqlSelNode[], number] | null {
  if (d > MAX_GQL_ARG_DEPTH + 2 || !isP(t[start], '{')) return null
  const nodes: GqlSelNode[] = []; let j = start + 1
  while (j < t.length && !isP(t[j], '}')) {
    if (isP(t[j], '.') && isP(t[j + 1], '.') && isP(t[j + 2], '.')) {
      j += 3; const ex: string[] = []
      if (t[j]?.k === 'n' && t[j]!.v === 'on') { if (t[j + 1]?.k !== 'n') return null; ex.push(`@on(${t[j + 1]!.v})`); j += 2 }
      else if (t[j]?.k === 'n') {
        const sp = `...${t[j]!.v}`, [dr, nx] = readDirs(t, j + 1); j = nx
        nodes.push({ out: sp, f: sp, dirs: dr, ch: [] }); continue
      }
      const [dr, nx] = readDirs(t, j), inner = parseSelSet(t, nx, d + 1); if (!inner) return null
      for (const n of inner[0]) nodes.push({ ...n, dirs: [...ex, ...dr, ...n.dirs] })
      j = inner[1]; continue
    }
    if (t[j]?.k !== 'n') { j += 1; continue }
    const out = t[j]!.v.toLowerCase(); let f = out; j += 1
    if (isP(t[j], ':') && t[j + 1]?.k === 'n') { f = t[j + 1]!.v.toLowerCase(); j += 2 }
    let argAt: number | undefined
    if (isP(t[j], '(')) { argAt = j; j = skipParens(t, j) }
    const [dr, nx] = readDirs(t, j); j = nx; let ch: GqlSelNode[] = []
    if (isP(t[j], '{')) { const sub = parseSelSet(t, j, d + 1); if (!sub) return null; ch = sub[0]; j = sub[1] }
    if (f !== '__typename') nodes.push({ out, f, dirs: dr, ...(argAt !== undefined ? { argAt } : {}), ch })
  }
  return j < t.length ? [nodes, j + 1] : null
}
function resolveTree(
  nodes: readonly GqlSelNode[], frags: ReadonlyMap<string, { onType: string; nodes: readonly GqlSelNode[] }>,
  seen: ReadonlySet<string>, d: number, b = { n: 0 },
): GqlSelNode[] | null {
  if (d > MAX_FRAG_DEPTH) return null
  const out: GqlSelNode[] = []
  for (const n of nodes) {
    if ((b.n += 1) > MAX_TOKENS) return null // diamond fragment DAG visit budget (fail-closed, never exponential)
    if (n.f.startsWith('...')) {
      const fn = n.f.slice(3), tgt = frags.get(fn); if (!tgt || seen.has(fn)) return null
      const ns = new Set(seen); ns.add(fn)
      const exp = resolveTree(tgt.nodes, frags, ns, d + 1, b); if (!exp) return null
      for (const e of exp) out.push({ ...e, dirs: [`@on(${tgt.onType})`, ...n.dirs, ...e.dirs] })
    } else { const ch = resolveTree(n.ch, frags, seen, d + 1, b); if (!ch) return null; out.push({ ...n, ch }) }
  }
  return out
}
function collectPathArgs(
  t: readonly GqlTok[], nodes: readonly GqlSelNode[], pfx: string, vars: Readonly<Record<string, unknown>>, out: Record<string, unknown>,
): boolean {
  for (const n of nodes) {
    const path = pfx ? `${pfx}.${n.out}` : n.out
    if (n.argAt !== undefined) {
      let j = n.argAt + 1
      while (j < t.length && !isP(t[j], ')')) {
        if (isP(t[j], ',')) { j += 1; continue }
        if (t[j]?.k !== 'n' || !isP(t[j + 1], ':')) return false
        const vr = parseGqlLit(t, j + 2, 1, vars); if (!vr.ok) return false
        if (vr.has) {
          const key = `${path}.${t[j]!.v}`
          if (hasOwn.call(out, key) && JSON.stringify(out[key]) !== JSON.stringify(vr.val)) return false
          setOwn(out, key, vr.val)
        }
        j = vr.next
      }
      if (j >= t.length) return false
    }
    if (!collectPathArgs(t, n.ch, path, vars, out)) return false
  }
  return true
}
function itemHasDirectId(nodes: readonly GqlSelNode[], wrap: number): boolean {
  let found = false
  for (const n of nodes) {
    if (n.ch.length === 0 && GQL_ID_LEAVES.has(n.f)) { if (isCondDir(n.dirs) || !GQL_ID_LEAVES.has(n.out)) return false; found = true }
    else if (wrap < 2 && n.ch.length > 0 && GQL_LIST_WRAPPERS.has(n.f) && !isCondDir(n.dirs) && itemHasDirectId(n.ch, wrap + 1)) found = true
  }
  return found
}
const sigTree = (ns: readonly GqlSelNode[]): string => ns.map(n =>
  `${n.out === n.f ? n.f : `${n.out}:${n.f}`}${[...n.dirs].sort().join('')}${n.ch.length ? `{${sigTree(n.ch)}}` : ''}`).sort().join(',')

/** Fail-closed GraphQL operation selection signature, unconditional direct-`id` check, and path-keyed inline arg extraction. */
export function parseGraphqlOperationSelection(
  query: string, opName?: string, rawVars?: Readonly<Record<string, unknown>>,
): { sig: string; hasDirectId: boolean; inlineArgs: Record<string, unknown> } | null {
  const { t, trunc } = lexGqlValue(query); if (trunc) return null
  const frags = new Map<string, { onType: string; nodes: GqlSelNode[] }>()
  const ops: Array<{ name?: string; varAt?: number; nodes: GqlSelNode[] }> = []
  let i = 0
  while (i < t.length) {
    const tk = t[i]!
    if (isP(tk, '{')) { const s = parseSelSet(t, i, 0); if (!s) return null; ops.push({ nodes: s[0] }); i = s[1]; continue }
    if (tk.k === 'n' && tk.v === 'fragment' && t[i + 1]?.k === 'n') {
      const fn = t[i + 1]!.v; i += 2
      if (!(t[i]?.k === 'n' && t[i]!.v === 'on' && t[i + 1]?.k === 'n')) return null
      const onType = t[i + 1]!.v; i += 2
      if (!isP(t[i], '{')) return null
      const s = parseSelSet(t, i, 0); if (!s) return null; frags.set(fn, { onType, nodes: s[0] }); i = s[1]; continue
    }
    if (tk.k === 'n' && (tk.v === 'query' || tk.v === 'mutation' || tk.v === 'subscription')) {
      i += 1; const name = t[i]?.k === 'n' ? t[i++]!.v : undefined
      const varAt = isP(t[i], '(') ? i : undefined; if (varAt !== undefined) i = skipParens(t, i)
      if (!isP(t[i], '{')) return null
      const s = parseSelSet(t, i, 0); if (!s) return null
      ops.push({ ...(name ? { name } : {}), ...(varAt !== undefined ? { varAt } : {}), nodes: s[0] }); i = s[1]; continue
    }
    return null
  }
  const ch = opName ? ops.find(o => o.name === opName) : (ops.length === 1 ? ops[0] : undefined)
  if (!ch?.nodes.length) return null
  const res = resolveTree(ch.nodes, frags, new Set(), 0); if (!res?.length) return null
  const inlineArgs: Record<string, unknown> = {}
  if (rawVars !== undefined) {
    const eff = ch.varAt !== undefined ? parseOpVars(t, ch.varAt, rawVars) : {}
    if (!eff || !collectPathArgs(t, res, '', eff, inlineArgs)) return null
  }
  return { sig: sigTree(res), hasDirectId: res.every(r => !isCondDir(r.dirs) && itemHasDirectId(r.ch, 0)), inlineArgs }
}
