/**
 * C2-P2 — Dialect Transform Suite (DTS) proxy harness (test-only, zero dependencies).
 *
 * `startTenantRestTarget({ vulnerable })` is a tiny multi-tenant loopback REST app (two tenants,
 * one persona each, one note per tenant carrying a random canary). The vulnerable build serves and
 * mutates notes across tenants (BOLA); the clean twin answers cross-tenant ids with 404.
 *
 * `startDialectTransformProxy({ upstream, dialect })` is a reverse proxy that re-encodes the SAME
 * two REST operations (`note.get`, `note.update`) into one of four wire dialects without changing
 * the authorization semantics of the upstream:
 *
 *   - `trpc-superjson`  GET  /api/trpc/<proc>?input=<{"json":..}>   POST /api/trpc/<procs>?batch=1
 *   - `graphql-nested`  POST /graphql { operationName, query, variables: { filter: { id: { eq } } } }
 *   - `rsc-flight`      POST /actions + `Next-Action` header, `0:["$@1",..]\n1:{..}` Flight framing
 *   - `form-csrf`       x-www-form-urlencoded + cookie session + per-session `X-Custom-CSRF`
 *
 * `createDialectClient(dialect, baseUrl)` is the matching wire codec; every call decodes into one
 * dialect-neutral `CanonicalOutcome` so tests can assert identical semantics across dialects.
 * Never import this from `src/**`.
 */
import { createHash, randomBytes } from 'node:crypto'
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'

export type WireDialect = 'trpc-superjson' | 'graphql-nested' | 'rsc-flight' | 'form-csrf'
export const WIRE_DIALECTS: readonly WireDialect[] = ['trpc-superjson', 'graphql-nested', 'rsc-flight', 'form-csrf']

export type NoteOp = 'note.get' | 'note.update'
export interface NoteArgs { readonly id: string; readonly title?: string }

export interface CanonicalNote {
  readonly id: string
  readonly tenant: string
  readonly title: string
  readonly secret: string
  readonly updatedAt: Date
}

export type OutcomeKind = 'ok' | 'unauthorized' | 'forbidden' | 'not_found' | 'bad_request'

export interface CanonicalOutcome {
  readonly kind: OutcomeKind
  readonly note: CanonicalNote | null
  readonly httpStatus: number
  /** Raw response text, kept only for in-test leak scans (never printed). */
  readonly responseText: string
}

export interface Persona { readonly name: string; readonly tenant: string; readonly token: string }

export interface TenantRestTarget {
  readonly url: string
  readonly vulnerable: boolean
  readonly personas: { readonly alice: Persona; readonly bob: Persona }
  /** Note owned by each persona's tenant. */
  readonly noteIds: { readonly alice: string; readonly bob: string }
  /** Per-instance random canaries embedded in each tenant's note `secret`. */
  readonly canaries: { readonly alice: string; readonly bob: string }
  close(): Promise<void>
}

export interface DialectProxy {
  readonly url: string
  readonly dialect: WireDialect
  close(): Promise<void>
}

const hex = (bytes: number): string => randomBytes(bytes).toString('hex')

function listen(server: Server): Promise<string> {
  return new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address() as AddressInfo
      resolve(`http://127.0.0.1:${port}`)
    })
  })
}

function closeServer(server: Server): Promise<void> {
  server.closeAllConnections()
  return new Promise((resolve, reject) => server.close((err) => (err ? reject(err) : resolve())))
}

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = []
  for await (const chunk of req) chunks.push(chunk as Buffer)
  return Buffer.concat(chunks).toString('utf8')
}

function send(res: ServerResponse, status: number, contentType: string, body: string, headers: Record<string, string> = {}): void {
  res.writeHead(status, { 'content-type': contentType, 'cache-control': 'no-store', ...headers })
  res.end(body)
}

const sendJson = (res: ServerResponse, status: number, body: unknown, headers: Record<string, string> = {}): void =>
  send(res, status, 'application/json; charset=utf-8', JSON.stringify(body), headers)

function parseJson(text: string): unknown {
  try {
    return JSON.parse(text)
  } catch (error) {
    return { __parseError: error instanceof Error ? error.message : 'invalid json' }
  }
}

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v)

// ---------------------------------------------------------------------------------------------
// Upstream: multi-tenant REST target (vulnerable + clean twin)
// ---------------------------------------------------------------------------------------------

interface StoredNote { id: string; tenant: string; title: string; secret: string; updatedAt: string }

export async function startTenantRestTarget(opts: { readonly vulnerable: boolean }): Promise<TenantRestTarget> {
  const alice: Persona = { name: 'alice', tenant: 'acme', token: `tok-alice-${hex(8)}` }
  const bob: Persona = { name: 'bob', tenant: 'globex', token: `tok-bob-${hex(8)}` }
  const canaries = { alice: `canary-acme-${hex(8)}`, bob: `canary-globex-${hex(8)}` }
  const noteIds = { alice: `n-${hex(4)}`, bob: `n-${hex(4)}` }
  const notes = new Map<string, StoredNote>([
    [noteIds.alice, { id: noteIds.alice, tenant: alice.tenant, title: 'acme plan', secret: canaries.alice, updatedAt: new Date(0).toISOString() }],
    [noteIds.bob, { id: noteIds.bob, tenant: bob.tenant, title: 'globex plan', secret: canaries.bob, updatedAt: new Date(0).toISOString() }],
  ])
  const byToken = new Map([alice, bob].map((p) => [p.token, p]))

  const server = createServer(async (req, res) => {
    const url = new URL(req.url ?? '/', 'http://upstream')
    const body = await readBody(req)
    const auth = req.headers.authorization ?? ''
    const caller = auth.startsWith('Bearer ') ? byToken.get(auth.slice(7)) : undefined
    if (!caller) return sendJson(res, 401, { error: 'unauthorized' })
    const match = /^\/api\/notes\/([\w-]+)$/.exec(url.pathname)
    if (!match) return sendJson(res, 404, { error: 'no_route' })
    const note = notes.get(match[1])
    // The single semantic switch of the whole harness: tenant ownership enforcement.
    const visible = note && (opts.vulnerable || note.tenant === caller.tenant)
    if (!note || !visible) return sendJson(res, 404, { error: 'not_found' })
    if (req.method === 'GET') return sendJson(res, 200, note)
    if (req.method === 'PATCH') {
      const patch = parseJson(body)
      if (!isObj(patch) || typeof patch.title !== 'string') return sendJson(res, 400, { error: 'bad_request' })
      note.title = patch.title
      note.updatedAt = new Date(Date.parse(note.updatedAt) + 1000).toISOString()
      return sendJson(res, 200, note)
    }
    return sendJson(res, 405, { error: 'method_not_allowed' })
  })
  const url = await listen(server)
  return { url, vulnerable: opts.vulnerable, personas: { alice, bob }, noteIds, canaries, close: () => closeServer(server) }
}

// ---------------------------------------------------------------------------------------------
// Proxy: shared upstream adapter
// ---------------------------------------------------------------------------------------------

interface UpstreamResult { readonly status: number; readonly note: StoredNote | null; readonly kind: OutcomeKind }

const STATUS_KIND: Readonly<Record<number, OutcomeKind>> = { 200: 'ok', 400: 'bad_request', 401: 'unauthorized', 403: 'forbidden', 404: 'not_found' }
const KIND_STATUS: Readonly<Record<OutcomeKind, number>> = { ok: 200, bad_request: 400, unauthorized: 401, forbidden: 403, not_found: 404 }

async function callUpstream(upstream: string, op: NoteOp, args: NoteArgs, token: string | null): Promise<UpstreamResult> {
  const headers: Record<string, string> = { 'content-type': 'application/json' }
  if (token) headers.authorization = `Bearer ${token}`
  const path = `/api/notes/${encodeURIComponent(args.id)}`
  const init: RequestInit = op === 'note.get'
    ? { method: 'GET', headers }
    : { method: 'PATCH', headers, body: JSON.stringify({ title: args.title }) }
  const res = await fetch(`${upstream}${path}`, init)
  const json = parseJson(await res.text())
  const kind = STATUS_KIND[res.status] ?? 'bad_request'
  return { status: res.status, kind, note: kind === 'ok' && isObj(json) ? (json as unknown as StoredNote) : null }
}

const readCookie = (req: IncomingMessage, name: string): string | null => {
  for (const part of (req.headers.cookie ?? '').split(';')) {
    const [k, ...rest] = part.trim().split('=')
    if (k === name) return decodeURIComponent(rest.join('='))
  }
  return null
}

const bearerOf = (req: IncomingMessage): string | null => {
  const auth = req.headers.authorization ?? ''
  return auth.startsWith('Bearer ') ? auth.slice(7) : null
}

// ---------------------------------------------------------------------------------------------
// Dialect 1: tRPC + superjson
// ---------------------------------------------------------------------------------------------

const TRPC_QUERIES = new Set<NoteOp>(['note.get'])
const TRPC_PROCS = new Set<string>(['note.get', 'note.update'])
const TRPC_ERROR: Readonly<Record<OutcomeKind, { code: string; json: number }>> = {
  ok: { code: 'OK', json: 0 },
  bad_request: { code: 'BAD_REQUEST', json: -32600 },
  unauthorized: { code: 'UNAUTHORIZED', json: -32001 },
  forbidden: { code: 'FORBIDDEN', json: -32003 },
  not_found: { code: 'NOT_FOUND', json: -32004 },
}

interface SuperJsonEnvelope { json: unknown; meta?: { values?: Record<string, string[]> } }

/** superjson-style serialization: Date fields travel as ISO strings plus a `meta.values` type tag. */
export function superjsonSerialize(value: Record<string, unknown>): SuperJsonEnvelope {
  const json: Record<string, unknown> = {}
  const values: Record<string, string[]> = {}
  for (const [k, v] of Object.entries(value)) {
    if (v instanceof Date) { json[k] = v.toISOString(); values[k] = ['Date'] } else json[k] = v
  }
  return Object.keys(values).length ? { json, meta: { values } } : { json }
}

export function superjsonDeserialize(envelope: unknown): Record<string, unknown> | null {
  if (!isObj(envelope) || !isObj(envelope.json)) return null
  const out: Record<string, unknown> = { ...envelope.json }
  const values = isObj(envelope.meta) && isObj(envelope.meta.values) ? envelope.meta.values : {}
  for (const [k, tag] of Object.entries(values)) {
    if (Array.isArray(tag) && tag[0] === 'Date' && typeof out[k] === 'string') out[k] = new Date(out[k] as string)
  }
  return out
}

function noteToSuperjson(note: StoredNote): SuperJsonEnvelope {
  return superjsonSerialize({ ...note, updatedAt: new Date(note.updatedAt) })
}

async function handleTrpc(upstream: string, req: IncomingMessage, res: ServerResponse, url: URL, body: string): Promise<void> {
  if (!url.pathname.startsWith('/api/trpc/')) return sendJson(res, 404, { error: 'no_route' })
  const procs = decodeURIComponent(url.pathname.slice('/api/trpc/'.length)).split(',')
  const batch = url.searchParams.get('batch') === '1'
  if (!batch && procs.length !== 1) return sendJson(res, 400, { error: { json: { message: 'batching disabled' } } })
  const rawInput = req.method === 'GET' ? url.searchParams.get('input') ?? '{}' : body || '{}'
  const parsed = parseJson(rawInput)
  const inputs = batch ? procs.map((_, i) => (isObj(parsed) ? parsed[String(i)] : undefined)) : [parsed]
  const token = bearerOf(req)
  const items = await Promise.all(procs.map(async (proc, i) => {
    const fail = (kind: OutcomeKind, message: string) => ({
      httpStatus: KIND_STATUS[kind],
      body: { error: { json: { message, code: TRPC_ERROR[kind].json, data: { code: TRPC_ERROR[kind].code, httpStatus: KIND_STATUS[kind], path: proc } } } },
    })
    if (!TRPC_PROCS.has(proc)) return fail('not_found', `No procedure found on path "${proc}"`)
    const op = proc as NoteOp
    if (TRPC_QUERIES.has(op) !== (req.method === 'GET')) return { httpStatus: 405, body: { error: { json: { message: 'METHOD_NOT_SUPPORTED', code: -32005 } } } }
    const input = superjsonDeserialize(inputs[i])
    if (!input || typeof input.id !== 'string') return fail('bad_request', 'invalid input')
    const result = await callUpstream(upstream, op, { id: input.id, title: typeof input.title === 'string' ? input.title : undefined }, token)
    if (result.kind !== 'ok' || !result.note) return fail(result.kind, result.kind)
    return { httpStatus: 200, body: { result: { data: noteToSuperjson(result.note) } } }
  }))
  if (!batch) return sendJson(res, items[0].httpStatus, items[0].body)
  const statuses = new Set(items.map((it) => it.httpStatus))
  return sendJson(res, statuses.size === 1 ? items[0].httpStatus : 207, items.map((it) => it.body))
}

// ---------------------------------------------------------------------------------------------
// Dialect 2: GraphQL with nested filter input
// ---------------------------------------------------------------------------------------------

const GQL_CODES: Readonly<Record<OutcomeKind, string>> = {
  ok: 'OK', bad_request: 'BAD_USER_INPUT', unauthorized: 'UNAUTHENTICATED', forbidden: 'FORBIDDEN', not_found: 'NOT_FOUND',
}
const GQL_ROOT_OPS: Readonly<Record<string, { type: 'query' | 'mutation'; op: NoteOp }>> = {
  note: { type: 'query', op: 'note.get' },
  updateNote: { type: 'mutation', op: 'note.update' },
}

/** Minimal operation parser: `<type> <Name>(...) { <root>(...) { <fields> } }`. */
function parseGraphqlOperation(query: string): { type: string; name: string; root: string; fields: string[] } | null {
  const head = /^\s*(query|mutation)\s+(\w+)/.exec(query)
  const root = /\{\s*(\w+)\s*\(/.exec(query)
  const selection = /\)\s*\{([^{}]*)\}/.exec(query)
  if (!head || !root || !selection) return null
  const fields = selection[1].split(/[\s,]+/).filter(Boolean)
  return { type: head[1], name: head[2], root: root[1], fields }
}

async function handleGraphql(upstream: string, req: IncomingMessage, res: ServerResponse, url: URL, body: string): Promise<void> {
  if (url.pathname !== '/graphql' || req.method !== 'POST') return sendJson(res, 404, { error: 'no_route' })
  const payload = parseJson(body)
  const badInput = (message: string) => sendJson(res, 400, { errors: [{ message, extensions: { code: 'BAD_USER_INPUT' } }] })
  if (!isObj(payload) || typeof payload.query !== 'string') return badInput('Must provide query string.')
  const parsed = parseGraphqlOperation(payload.query)
  if (!parsed || parsed.name !== payload.operationName) return badInput('Unknown or mismatched operationName.')
  const root = GQL_ROOT_OPS[parsed.root]
  if (!root || root.type !== parsed.type) return badInput(`Cannot query field "${parsed.root}".`)
  const vars = isObj(payload.variables) ? payload.variables : {}
  const filter = isObj(vars.filter) && isObj(vars.filter.id) ? vars.filter.id : {}
  if (typeof filter.eq !== 'string') return badInput('Variable "$filter" got invalid value; expected filter.id.eq: ID!')
  const input = isObj(vars.input) ? vars.input : {}
  if (root.op === 'note.update' && typeof input.title !== 'string') return badInput('Variable "$input" requires title: String!')
  const result = await callUpstream(upstream, root.op, { id: filter.eq, title: input.title as string | undefined }, bearerOf(req))
  if (result.kind !== 'ok' || !result.note) {
    const error = { message: `${parsed.root}: ${result.kind}`, path: [parsed.root], extensions: { code: GQL_CODES[result.kind] } }
    return sendJson(res, 200, { data: { [parsed.root]: null }, errors: [error] })
  }
  const note = result.note as unknown as Record<string, unknown>
  const projected = Object.fromEntries(parsed.fields.filter((f) => f in note).map((f) => [f, note[f]]))
  return sendJson(res, 200, { data: { [parsed.root]: projected } })
}

export const GRAPHQL_DOCUMENTS: Readonly<Record<NoteOp, { operationName: string; query: string }>> = {
  'note.get': {
    operationName: 'GetNote',
    query: 'query GetNote($filter: NoteFilter!) { note(filter: $filter) { id tenant title secret updatedAt } }',
  },
  'note.update': {
    operationName: 'UpdateNote',
    query: 'mutation UpdateNote($filter: NoteFilter!, $input: NotePatch!) { updateNote(filter: $filter, input: $input) '
      + '{ id tenant title secret updatedAt } }',
  },
}

// ---------------------------------------------------------------------------------------------
// Dialect 3: Next.js server actions with RSC Flight framing
// ---------------------------------------------------------------------------------------------

const actionId = (op: NoteOp): string => createHash('sha1').update(`dts-action:${op}`).digest('hex')
export const RSC_ACTION_IDS: Readonly<Record<NoteOp, string>> = { 'note.get': actionId('note.get'), 'note.update': actionId('note.update') }
const RSC_OP_BY_ACTION = new Map(Object.entries(RSC_ACTION_IDS).map(([op, id]) => [id, op as NoteOp]))
const RSC_BUILD_ID = 'dts-build'
export const RSC_SESSION_COOKIE = 'dts_session'

function flightFrame(row1: string): string {
  return `0:${JSON.stringify(['$@1', [RSC_BUILD_ID, null]])}\n1:${row1}\n`
}

async function handleRsc(upstream: string, req: IncomingMessage, res: ServerResponse, url: URL, body: string): Promise<void> {
  if (url.pathname !== '/actions' || req.method !== 'POST') return send(res, 404, 'text/plain', 'Not Found')
  const header = req.headers['next-action']
  const op = typeof header === 'string' ? RSC_OP_BY_ACTION.get(header) : undefined
  if (!op) return send(res, 404, 'text/plain', 'Failed to find Server Action. This request might be from an older or newer deployment.')
  const argsList = parseJson(body)
  const args = Array.isArray(argsList) && isObj(argsList[0]) ? argsList[0] : null
  const ctype = 'text/x-component'
  if (!args || typeof args.id !== 'string') return send(res, 200, ctype, flightFrame(`E${JSON.stringify({ digest: 'BAD_REQUEST' })}`))
  const result = await callUpstream(upstream, op, { id: args.id, title: args.title as string | undefined }, readCookie(req, RSC_SESSION_COOKIE))
  if (result.kind !== 'ok' || !result.note) {
    return send(res, 200, ctype, flightFrame(`E${JSON.stringify({ digest: result.kind.toUpperCase(), message: result.kind })}`))
  }
  // Flight encodes Dates as `$D<iso>` references.
  return send(res, 200, ctype, flightFrame(JSON.stringify({ ...result.note, updatedAt: `$D${result.note.updatedAt}` })), {
    'x-action-revalidated': '[[],0,0]',
  })
}

/** Parse Flight rows (`<hexId>:<payload>`) and resolve row 0's `$@1` reference. */
export function parseFlightResponse(text: string): { rows: Map<string, string>; value: unknown; error: { digest: string } | null } {
  const rows = new Map<string, string>()
  for (const line of text.split('\n')) {
    const m = /^([0-9a-f]+):(.*)$/.exec(line)
    if (m) rows.set(m[1], m[2])
  }
  const root = parseJson(rows.get('0') ?? 'null')
  const ref = Array.isArray(root) && typeof root[0] === 'string' && root[0].startsWith('$@') ? root[0].slice(2) : null
  const target = ref === null ? undefined : rows.get(ref)
  if (target === undefined) return { rows, value: null, error: { digest: 'MALFORMED' } }
  if (target.startsWith('E')) {
    const err = parseJson(target.slice(1))
    return { rows, value: null, error: { digest: isObj(err) && typeof err.digest === 'string' ? err.digest : 'UNKNOWN' } }
  }
  const value = parseJson(target)
  if (isObj(value)) {
    for (const [k, v] of Object.entries(value)) if (typeof v === 'string' && v.startsWith('$D')) value[k] = new Date(v.slice(2))
  }
  return { rows, value, error: null }
}

// ---------------------------------------------------------------------------------------------
// Dialect 4: urlencoded forms + cookie session + per-session custom CSRF header
// ---------------------------------------------------------------------------------------------

export const FORM_SESSION_COOKIE = 'dts_sid'
export const FORM_CSRF_HEADER = 'x-custom-csrf'
const FORM_ROUTES: Readonly<Record<string, NoteOp>> = { '/form/notes/get': 'note.get', '/form/notes/update': 'note.update' }

const escapeHtml = (s: string): string =>
  s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;')

function renderNoteHtml(note: StoredNote): string {
  return `<article class="note" data-note-id="${escapeHtml(note.id)}" data-tenant="${escapeHtml(note.tenant)}">`
    + `<h1>${escapeHtml(note.title)}</h1><p class="secret">${escapeHtml(note.secret)}</p>`
    + `<time datetime="${escapeHtml(note.updatedAt)}"></time></article>`
}

function handleFormFactory(upstream: string) {
  const sessions = new Map<string, { token: string; csrf: string }>()
  return async (req: IncomingMessage, res: ServerResponse, url: URL, body: string): Promise<void> => {
    const html = 'text/html; charset=utf-8'
    const errorHtml = (status: number, code: string) => send(res, status, html, `<p class="error" data-code="${code}">${code}</p>`)
    if (req.method !== 'POST') return errorHtml(405, 'method_not_allowed')
    if (!(req.headers['content-type'] ?? '').startsWith('application/x-www-form-urlencoded')) return errorHtml(415, 'unsupported_media_type')
    const form = new URLSearchParams(body)
    if (url.pathname === '/form/login') {
      const token = form.get('access_token')
      if (!token) return errorHtml(400, 'bad_request')
      const sid = hex(16)
      const csrf = hex(16)
      sessions.set(sid, { token, csrf })
      return sendJson(res, 200, { csrf }, {
        'set-cookie': `${FORM_SESSION_COOKIE}=${sid}; Path=/; HttpOnly; SameSite=Strict`,
        [FORM_CSRF_HEADER]: csrf,
      })
    }
    const op = FORM_ROUTES[url.pathname]
    if (!op) return errorHtml(404, 'no_route')
    const session = sessions.get(readCookie(req, FORM_SESSION_COOKIE) ?? '')
    if (!session) return errorHtml(401, 'unauthorized')
    if (req.headers[FORM_CSRF_HEADER] !== session.csrf) return errorHtml(403, 'csrf_mismatch')
    const id = form.get('id')
    if (!id) return errorHtml(400, 'bad_request')
    const result = await callUpstream(upstream, op, { id, title: form.get('title') ?? undefined }, session.token)
    if (result.kind !== 'ok' || !result.note) return errorHtml(result.status, result.kind)
    return send(res, 200, html, renderNoteHtml(result.note))
  }
}

function parseNoteHtml(text: string): CanonicalNote | null {
  const head = /<article class="note" data-note-id="([^"]*)" data-tenant="([^"]*)">/.exec(text)
  const title = /<h1>([^<]*)<\/h1>/.exec(text)
  const secret = /<p class="secret">([^<]*)<\/p>/.exec(text)
  const time = /<time datetime="([^"]*)">/.exec(text)
  if (!head || !title || !secret || !time) return null
  const un = (s: string) => s.replace(/&quot;/g, '"').replace(/&gt;/g, '>').replace(/&lt;/g, '<').replace(/&amp;/g, '&')
  return { id: un(head[1]), tenant: un(head[2]), title: un(title[1]), secret: un(secret[1]), updatedAt: new Date(un(time[1])) }
}

// ---------------------------------------------------------------------------------------------
// Proxy entry point
// ---------------------------------------------------------------------------------------------

type DialectHandler = (req: IncomingMessage, res: ServerResponse, url: URL, body: string) => Promise<void>

export async function startDialectTransformProxy(opts: { readonly upstream: string; readonly dialect: WireDialect }): Promise<DialectProxy> {
  const { upstream, dialect } = opts
  const handlers: Readonly<Record<WireDialect, () => DialectHandler>> = {
    'trpc-superjson': () => (req, res, url, body) => handleTrpc(upstream, req, res, url, body),
    'graphql-nested': () => (req, res, url, body) => handleGraphql(upstream, req, res, url, body),
    'rsc-flight': () => (req, res, url, body) => handleRsc(upstream, req, res, url, body),
    'form-csrf': () => handleFormFactory(upstream),
  }
  const handler = handlers[dialect]()
  const server = createServer(async (req, res) => {
    const url = new URL(req.url ?? '/', 'http://proxy')
    const body = await readBody(req)
    try {
      await handler(req, res, url, body)
    } catch (error) {
      if (!res.headersSent) sendJson(res, 502, { error: 'bad_gateway', detail: error instanceof Error ? error.name : 'unknown' })
      else res.destroy(error instanceof Error ? error : undefined)
    }
  })
  const url = await listen(server)
  return { url, dialect, close: () => closeServer(server) }
}

// ---------------------------------------------------------------------------------------------
// Client codecs (dialect -> canonical outcome)
// ---------------------------------------------------------------------------------------------

export interface WireRequest {
  readonly method: string
  readonly path: string
  readonly headers: Record<string, string>
  readonly body?: string
}

export interface DialectClient {
  readonly dialect: WireDialect | 'rest'
  /** Build the exact wire request for `op` (exposed so tests can pin the encoding). */
  encode(op: NoteOp, args: NoteArgs, persona: Persona): Promise<WireRequest>
  call(op: NoteOp, args: NoteArgs, persona: Persona): Promise<CanonicalOutcome>
  /** tRPC only: one batched round-trip for several calls. */
  batch?(calls: ReadonlyArray<{ op: NoteOp; args: NoteArgs }>, persona: Persona): Promise<CanonicalOutcome[]>
}

function toCanonicalNote(raw: unknown): CanonicalNote | null {
  if (!isObj(raw)) return null
  const { id, tenant, title, secret, updatedAt } = raw
  if (typeof id !== 'string' || typeof tenant !== 'string' || typeof title !== 'string' || typeof secret !== 'string') return null
  const date = updatedAt instanceof Date ? updatedAt : typeof updatedAt === 'string' ? new Date(updatedAt) : null
  return date ? { id, tenant, title, secret, updatedAt: date } : null
}

const KIND_BY_CODE: Readonly<Record<string, OutcomeKind>> = {
  BAD_REQUEST: 'bad_request', BAD_USER_INPUT: 'bad_request', UNAUTHORIZED: 'unauthorized', UNAUTHENTICATED: 'unauthorized',
  FORBIDDEN: 'forbidden', NOT_FOUND: 'not_found',
}

function decodeTrpcItem(item: unknown): { kind: OutcomeKind; note: CanonicalNote | null } {
  if (isObj(item) && isObj(item.result) && isObj(item.result.data)) {
    const note = toCanonicalNote(superjsonDeserialize(item.result.data))
    return { kind: note ? 'ok' : 'bad_request', note }
  }
  const data = isObj(item) && isObj(item.error) && isObj(item.error.json) && isObj(item.error.json.data) ? item.error.json.data : {}
  return { kind: KIND_BY_CODE[String(data.code)] ?? 'bad_request', note: null }
}

async function send2(base: string, wire: WireRequest): Promise<{ status: number; text: string; headers: Headers }> {
  const res = await fetch(`${base}${wire.path}`, { method: wire.method, headers: wire.headers, body: wire.body })
  return { status: res.status, text: await res.text(), headers: res.headers }
}

export function createDialectClient(dialect: WireDialect | 'rest', baseUrl: string): DialectClient {
  const formSessions = new Map<string, { cookie: string; csrf: string }>()
  const formSession = async (persona: Persona) => {
    const cached = formSessions.get(persona.token)
    if (cached) return cached
    const res = await fetch(`${baseUrl}/form/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ access_token: persona.token }).toString(),
    })
    const cookie = (res.headers.get('set-cookie') ?? '').split(';')[0]
    const csrf = res.headers.get(FORM_CSRF_HEADER) ?? ''
    await res.text()
    if (res.status !== 200 || !cookie || !csrf) throw new Error(`form login failed with HTTP ${res.status}`)
    const session = { cookie, csrf }
    formSessions.set(persona.token, session)
    return session
  }

  const encode = async (op: NoteOp, args: NoteArgs, persona: Persona): Promise<WireRequest> => {
    const bearer = { authorization: `Bearer ${persona.token}` }
    switch (dialect) {
      case 'rest':
        return op === 'note.get'
          ? { method: 'GET', path: `/api/notes/${encodeURIComponent(args.id)}`, headers: bearer }
          : { method: 'PATCH', path: `/api/notes/${encodeURIComponent(args.id)}`, headers: { ...bearer, 'content-type': 'application/json' },
              body: JSON.stringify({ title: args.title }) }
      case 'trpc-superjson': {
        const input = JSON.stringify(superjsonSerialize({ ...args }))
        return op === 'note.get'
          ? { method: 'GET', path: `/api/trpc/${op}?input=${encodeURIComponent(input)}`, headers: bearer }
          : { method: 'POST', path: `/api/trpc/${op}`, headers: { ...bearer, 'content-type': 'application/json' }, body: input }
      }
      case 'graphql-nested': {
        const doc = GRAPHQL_DOCUMENTS[op]
        const variables: Record<string, unknown> = { filter: { id: { eq: args.id } } }
        if (op === 'note.update') variables.input = { title: args.title }
        return { method: 'POST', path: '/graphql', headers: { ...bearer, 'content-type': 'application/json' },
          body: JSON.stringify({ operationName: doc.operationName, query: doc.query, variables }) }
      }
      case 'rsc-flight':
        return { method: 'POST', path: '/actions', body: JSON.stringify([{ ...args }]), headers: {
          'next-action': RSC_ACTION_IDS[op], accept: 'text/x-component', 'content-type': 'text/plain;charset=UTF-8',
          cookie: `${RSC_SESSION_COOKIE}=${encodeURIComponent(persona.token)}`,
        } }
      case 'form-csrf': {
        const session = await formSession(persona)
        const form = new URLSearchParams({ id: args.id })
        if (args.title !== undefined) form.set('title', args.title)
        return { method: 'POST', path: op === 'note.get' ? '/form/notes/get' : '/form/notes/update', body: form.toString(), headers: {
          'content-type': 'application/x-www-form-urlencoded', cookie: session.cookie, [FORM_CSRF_HEADER]: session.csrf,
        } }
      }
    }
  }

  const decode = (status: number, text: string): { kind: OutcomeKind; note: CanonicalNote | null } => {
    switch (dialect) {
      case 'rest': {
        const kind = STATUS_KIND[status] ?? 'bad_request'
        return { kind, note: kind === 'ok' ? toCanonicalNote(parseJson(text)) : null }
      }
      case 'trpc-superjson':
        return decodeTrpcItem(parseJson(text))
      case 'graphql-nested': {
        const json = parseJson(text)
        const data = isObj(json) && isObj(json.data) ? json.data : {}
        const value = data.note ?? data.updateNote ?? null
        if (value) return { kind: 'ok', note: toCanonicalNote(value) }
        const errors = isObj(json) && Array.isArray(json.errors) ? json.errors : []
        const code = isObj(errors[0]) && isObj(errors[0].extensions) ? String(errors[0].extensions.code) : ''
        return { kind: KIND_BY_CODE[code] ?? 'bad_request', note: null }
      }
      case 'rsc-flight': {
        const flight = parseFlightResponse(text)
        if (flight.error) return { kind: KIND_BY_CODE[flight.error.digest] ?? 'bad_request', note: null }
        return { kind: 'ok', note: toCanonicalNote(flight.value) }
      }
      case 'form-csrf': {
        if (status !== 200) return { kind: STATUS_KIND[status] ?? 'bad_request', note: null }
        return { kind: 'ok', note: parseNoteHtml(text) }
      }
    }
  }

  const client: DialectClient = {
    dialect,
    encode,
    async call(op, args, persona) {
      const res = await send2(baseUrl, await encode(op, args, persona))
      const { kind, note } = decode(res.status, res.text)
      return { kind, note, httpStatus: res.status, responseText: res.text }
    },
  }
  if (dialect === 'trpc-superjson') {
    client.batch = async (calls, persona) => {
      const procs = calls.map((c) => c.op).join(',')
      const input = JSON.stringify(Object.fromEntries(calls.map((c, i) => [String(i), superjsonSerialize({ ...c.args })])))
      const allQueries = calls.every((c) => TRPC_QUERIES.has(c.op))
      const wire: WireRequest = allQueries
        ? { method: 'GET', path: `/api/trpc/${procs}?batch=1&input=${encodeURIComponent(input)}`, headers: { authorization: `Bearer ${persona.token}` } }
        : { method: 'POST', path: `/api/trpc/${procs}?batch=1`, body: input,
            headers: { authorization: `Bearer ${persona.token}`, 'content-type': 'application/json' } }
      const res = await send2(baseUrl, wire)
      const items = parseJson(res.text)
      if (!Array.isArray(items)) throw new Error(`tRPC batch: expected array, got HTTP ${res.status}`)
      return items.map((item) => ({ ...decodeTrpcItem(item), httpStatus: res.status, responseText: JSON.stringify(item) }))
    }
  }
  return client
}

/** Start a REST target plus one proxy per dialect; `close()` tears everything down. */
export async function startDialectTransformSuite(opts: { readonly vulnerable: boolean }): Promise<{
  readonly target: TenantRestTarget
  readonly proxies: ReadonlyMap<WireDialect, DialectProxy>
  close(): Promise<void>
}> {
  const target = await startTenantRestTarget(opts)
  const proxies = new Map<WireDialect, DialectProxy>()
  for (const dialect of WIRE_DIALECTS) proxies.set(dialect, await startDialectTransformProxy({ upstream: target.url, dialect }))
  return {
    target,
    proxies,
    async close() {
      await Promise.all([...proxies.values()].map((p) => p.close()))
      await target.close()
    },
  }
}
