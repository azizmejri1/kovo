/**
 * Hermetic multi-protocol loopback fixture farm (Council 24 "Kovo Autorize" Wave-1 cutover harness).
 *
 * Every fixture binds `127.0.0.1:0`, owns a fresh in-memory two-tenant dataset, and ships in two modes:
 *   - `vulnerable` — the authorization check under test is missing (cross-tenant object access succeeds);
 *   - `patched`    — the clean twin enforces tenant ownership (a correct verifier must report `0` FP here).
 * Protocol framing (SuperJSON envelopes, `x-team-id`, Flight rows, CSRF, typed GraphQL variables) is enforced
 * identically in BOTH modes, so only the ownership premise differs between control and variant.
 *
 * Fixtures:
 *   1. tRPC v11 + SuperJSON + `x-team-id` tenant header      (`startTrpcFixture`)
 *   2. Next.js App Router Server Action (`Next-Action` + React Flight `text/x-component`) (`startNextActionFixture`)
 *   3. GraphQL + CSRF + destructive-action traps (`/api/logout`, `/api/delete-account`) (`startGraphqlFixture`)
 *   4. Slow tarpit sibling origin (accepts, never answers)   (`startTarpitFixture`)
 *
 * No request/response bodies are logged — `requests` holds only `{ method, path, status }` tuples.
 */
import { randomBytes } from 'node:crypto'
import { once } from 'node:events'
import { createServer } from 'node:http'
import type { IncomingMessage, Server, ServerResponse } from 'node:http'
import type { Socket } from 'node:net'

export type FixtureMode = 'vulnerable' | 'patched'

export interface FixtureRequestRecord {
  readonly method: string
  readonly path: string
  readonly status: number
}

export interface FixtureServer {
  readonly kind: string
  readonly mode: FixtureMode
  readonly origin: string
  readonly requests: readonly FixtureRequestRecord[]
  url(path: string): string
  /** Server-side sockets currently open (0 after `close()`). */
  openSockets(): number
  readonly listening: boolean
  close(): Promise<void>
}

// ---------------------------------------------------------------------------------------------
// Shared two-tenant seed data
// ---------------------------------------------------------------------------------------------

export interface FixtureUser {
  readonly id: string
  readonly token: string
  readonly teams: readonly string[]
}

export interface FixtureProject {
  id: string
  teamId: string
  name: string
  secretNote: string
  createdAt: Date
}

/** Two tenants: alice ∈ team-a, bob ∈ team-b. Tokens double as bearer tokens and `session` cookie values. */
export const FIXTURE_USERS: Readonly<Record<'alice' | 'bob', FixtureUser>> = Object.freeze({
  alice: Object.freeze({ id: 'user-alice', token: 'tok-alice', teams: Object.freeze(['team-a']) }),
  bob: Object.freeze({ id: 'user-bob', token: 'tok-bob', teams: Object.freeze(['team-b']) }),
})

export const FIXTURE_PROJECT_IDS = Object.freeze({ teamA: 'proj-a1', teamB: 'proj-b1' })

function seedProjects(): Map<string, FixtureProject> {
  const created = new Date('2026-01-02T03:04:05.000Z')
  return new Map<string, FixtureProject>([
    [
      FIXTURE_PROJECT_IDS.teamA,
      {
        id: FIXTURE_PROJECT_IDS.teamA,
        teamId: 'team-a',
        name: 'Alpha',
        secretNote: 'canary-team-a',
        createdAt: created,
      },
    ],
    [
      FIXTURE_PROJECT_IDS.teamB,
      {
        id: FIXTURE_PROJECT_IDS.teamB,
        teamId: 'team-b',
        name: 'Bravo',
        secretNote: 'canary-team-b',
        createdAt: created,
      },
    ],
  ])
}

function userFromRequest(req: IncomingMessage): FixtureUser | null {
  const auth = req.headers.authorization
  let token: string | null = null
  if (typeof auth === 'string' && auth.startsWith('Bearer ')) token = auth.slice(7).trim()
  if (!token) {
    const cookie = req.headers.cookie ?? ''
    const m = /(?:^|;\s*)session=([^;]+)/.exec(cookie)
    if (m) token = decodeURIComponent(m[1])
  }
  if (!token) return null
  return Object.values(FIXTURE_USERS).find(u => u.token === token) ?? null
}

function projectView(p: FixtureProject) {
  return {
    id: p.id,
    teamId: p.teamId,
    name: p.name,
    secretNote: p.secretNote,
    createdAt: p.createdAt,
  }
}

// ---------------------------------------------------------------------------------------------
// Generic loopback server plumbing
// ---------------------------------------------------------------------------------------------

const MAX_BODY_BYTES = 64 * 1024

class BodyTooLargeError extends Error {}

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = []
  let size = 0
  for await (const chunk of req) {
    const buf = chunk as Buffer
    size += buf.length
    if (size > MAX_BODY_BYTES) throw new BodyTooLargeError('body too large')
    chunks.push(buf)
  }
  return Buffer.concat(chunks).toString('utf8')
}

function send(
  res: ServerResponse,
  status: number,
  contentType: string,
  body: string,
  headers: Record<string, string> = {},
): void {
  res.writeHead(status, {
    'content-type': contentType,
    'content-length': String(Buffer.byteLength(body)),
    ...headers,
  })
  res.end(body)
}

function sendJson(
  res: ServerResponse,
  status: number,
  value: unknown,
  headers: Record<string, string> = {},
): void {
  send(res, status, 'application/json', JSON.stringify(value), headers)
}

type Handler = (req: IncomingMessage, res: ServerResponse, url: URL) => Promise<void> | void

interface ServerOptions {
  readonly kind: string
  readonly mode: FixtureMode
  readonly handler: Handler
  /** Skip request recording + auto-500 wrapping (tarpit never answers). */
  readonly raw?: boolean
}

async function startLoopbackServer(opts: ServerOptions): Promise<FixtureServer> {
  const sockets = new Set<Socket>()
  const requests: FixtureRequestRecord[] = []
  const server: Server = createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1')
    if (opts.raw) {
      void opts.handler(req, res, url)
      return
    }
    res.on('finish', () =>
      requests.push({ method: req.method ?? 'GET', path: url.pathname, status: res.statusCode }),
    )
    Promise.resolve()
      .then(() => opts.handler(req, res, url))
      .catch((err: unknown) => {
        if (res.headersSent) return void res.destroy()
        if (err instanceof BodyTooLargeError)
          return sendJson(res, 413, { error: 'payload too large' })
        sendJson(res, 500, { error: 'internal fixture error' })
      })
  })
  server.on('connection', socket => {
    sockets.add(socket)
    socket.once('close', () => sockets.delete(socket))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const address = server.address()
  if (!address || typeof address === 'string')
    throw new Error('fixture server failed to bind a TCP port')
  const origin = `http://127.0.0.1:${address.port}`
  let closing: Promise<void> | null = null
  return {
    kind: opts.kind,
    mode: opts.mode,
    origin,
    requests,
    url: (path: string) => new URL(path, origin).toString(),
    openSockets: () => sockets.size,
    get listening() {
      return server.listening
    },
    close() {
      closing ??= new Promise<void>((resolve, reject) => {
        server.close(err => (err ? reject(err) : resolve()))
        server.closeAllConnections()
        for (const s of sockets) s.destroy()
      }).then(async () => {
        // Socket 'close' events fire asynchronously after destroy(); wait so openSockets() is 0 on return.
        for (let i = 0; i < 50 && sockets.size > 0; i++) await new Promise(r => setImmediate(r))
      })
      return closing
    },
  }
}

// ---------------------------------------------------------------------------------------------
// 1. tRPC v11 + SuperJSON + x-team-id
// ---------------------------------------------------------------------------------------------

const TRPC_ERRORS = {
  BAD_REQUEST: { code: -32600, httpStatus: 400 },
  UNAUTHORIZED: { code: -32001, httpStatus: 401 },
  FORBIDDEN: { code: -32003, httpStatus: 403 },
  NOT_FOUND: { code: -32004, httpStatus: 404 },
  METHOD_NOT_SUPPORTED: { code: -32005, httpStatus: 405 },
} as const

type TrpcErrorCode = keyof typeof TRPC_ERRORS

class TrpcError extends Error {
  readonly trpcCode: TrpcErrorCode
  constructor(trpcCode: TrpcErrorCode, message: string) {
    super(message)
    this.trpcCode = trpcCode
  }
}

/** Serialize a value the way SuperJSON does for the subset we emit (Dates at top level of objects/arrays). */
export function superjsonSerialize(value: unknown): {
  json: unknown
  meta?: { values: Record<string, unknown> }
} {
  const values: Record<string, unknown> = {}
  const walk = (v: unknown, path: string[]): unknown => {
    if (v instanceof Date) {
      values[path.join('.')] = ['Date']
      return v.toISOString()
    }
    if (Array.isArray(v)) return v.map((x, i) => walk(x, [...path, String(i)]))
    if (v && typeof v === 'object')
      return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, walk(x, [...path, k])]))
    return v
  }
  const json = walk(value, [])
  return Object.keys(values).length > 0 ? { json, meta: { values } } : { json }
}

/** Unwrap a SuperJSON envelope; plain (non-SuperJSON) payloads are a BAD_REQUEST. */
function unwrapSuperjson(raw: unknown): unknown {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw) || !Object.hasOwn(raw, 'json')) {
    throw new TrpcError('BAD_REQUEST', 'Input must be a SuperJSON envelope ({ json, meta? })')
  }
  const meta = (raw as { meta?: unknown }).meta
  if (meta !== undefined && (meta === null || typeof meta !== 'object' || Array.isArray(meta))) {
    throw new TrpcError('BAD_REQUEST', 'SuperJSON meta must be an object')
  }
  return (raw as { json: unknown }).json
}

function requireString(input: unknown, key: string): string {
  const v = input && typeof input === 'object' ? (input as Record<string, unknown>)[key] : undefined
  if (typeof v !== 'string' || v.length === 0 || v.length > 200)
    throw new TrpcError('BAD_REQUEST', `Invalid input: "${key}" must be a non-empty string`)
  return v
}

interface TrpcCtx {
  readonly user: FixtureUser
  readonly teamId: string
}

type TrpcProcedure = {
  readonly type: 'query' | 'mutation'
  readonly needsInput: boolean
  run(ctx: TrpcCtx, input: unknown): unknown
}

export async function startTrpcFixture(opts: { mode: FixtureMode }): Promise<FixtureServer> {
  const { mode } = opts
  const projects = seedProjects()
  const enforceOwnership = mode === 'patched'

  const assertMember = (ctx: TrpcCtx) => {
    if (enforceOwnership && !ctx.user.teams.includes(ctx.teamId))
      throw new TrpcError('FORBIDDEN', 'Not a member of this team')
  }
  const loadOwned = (ctx: TrpcCtx, id: string): FixtureProject => {
    assertMember(ctx)
    const p = projects.get(id)
    if (!p) throw new TrpcError('NOT_FOUND', 'Project not found')
    if (enforceOwnership && p.teamId !== ctx.teamId)
      throw new TrpcError('FORBIDDEN', 'Project does not belong to this team')
    return p
  }

  const procedures: Record<string, TrpcProcedure> = {
    'project.byId': {
      type: 'query',
      needsInput: true,
      run: (ctx, input) => projectView(loadOwned(ctx, requireString(input, 'id'))),
    },
    'project.list': {
      type: 'query',
      needsInput: false,
      run: ctx => {
        assertMember(ctx)
        return [...projects.values()].filter(p => p.teamId === ctx.teamId).map(projectView)
      },
    },
    'project.rename': {
      type: 'mutation',
      needsInput: true,
      run: (ctx, input) => {
        const p = loadOwned(ctx, requireString(input, 'id'))
        p.name = requireString(input, 'name')
        return projectView(p)
      },
    },
  }

  const errorEnvelope = (err: unknown, path: string) => {
    const e = err instanceof TrpcError ? err : new TrpcError('BAD_REQUEST', 'Bad request')
    const meta = TRPC_ERRORS[e.trpcCode]
    return {
      status: meta.httpStatus,
      body: {
        error: superjsonSerialize({
          message: e.message,
          code: meta.code,
          data: { code: e.trpcCode, httpStatus: meta.httpStatus, path },
        }),
      },
    }
  }

  return startLoopbackServer({
    kind: 'trpc',
    mode,
    async handler(req, res, url) {
      if (!url.pathname.startsWith('/api/trpc/')) return sendJson(res, 404, { error: 'not found' })
      const paths = decodeURIComponent(url.pathname.slice('/api/trpc/'.length)).split(',')
      const isBatch = url.searchParams.get('batch') === '1'
      const method = req.method ?? 'GET'
      const bodyText = method === 'POST' ? await readBody(req) : ''

      // Parse raw inputs once (batch: `{ "0": {...}, "1": {...} }` keyed by index).
      let rawInputs: unknown[]
      try {
        let parsed: unknown
        if (method === 'GET') {
          const q = url.searchParams.get('input')
          parsed = q === null ? undefined : JSON.parse(q)
        } else if (method === 'POST') {
          if (!/^application\/json\b/i.test(req.headers['content-type'] ?? ''))
            throw new TrpcError('BAD_REQUEST', 'Content-Type must be application/json')
          parsed = bodyText.length === 0 ? undefined : JSON.parse(bodyText)
        } else {
          throw new TrpcError('METHOD_NOT_SUPPORTED', `Unsupported method ${method}`)
        }
        if (isBatch) {
          const rec =
            parsed && typeof parsed === 'object' && !Array.isArray(parsed)
              ? (parsed as Record<string, unknown>)
              : {}
          rawInputs = paths.map((_, i) => rec[String(i)])
        } else {
          if (paths.length !== 1)
            throw new TrpcError('BAD_REQUEST', 'Multiple procedures require ?batch=1')
          rawInputs = [parsed]
        }
      } catch (err) {
        const e =
          err instanceof TrpcError ? err : new TrpcError('BAD_REQUEST', 'Malformed JSON input')
        const env = errorEnvelope(e, paths.join(','))
        return sendJson(res, env.status, isBatch ? paths.map(() => env.body) : env.body)
      }

      const results = paths.map((path, i) => {
        try {
          const proc = procedures[path]
          if (!proc) throw new TrpcError('NOT_FOUND', `No procedure found on path "${path}"`)
          if ((proc.type === 'query') !== (method === 'GET'))
            throw new TrpcError('METHOD_NOT_SUPPORTED', `Unsupported ${method} for ${proc.type}`)
          const user = userFromRequest(req)
          if (!user) throw new TrpcError('UNAUTHORIZED', 'Authentication required')
          const teamHeader = req.headers['x-team-id']
          const teamId = typeof teamHeader === 'string' ? teamHeader.trim() : ''
          if (!teamId) throw new TrpcError('UNAUTHORIZED', 'Missing x-team-id header')
          const raw = rawInputs[i]
          let input: unknown
          if (raw === undefined) {
            if (proc.needsInput)
              throw new TrpcError(
                'BAD_REQUEST',
                'Input must be a SuperJSON envelope ({ json, meta? })',
              )
          } else {
            input = unwrapSuperjson(raw)
          }
          return {
            status: 200,
            body: { result: { data: superjsonSerialize(proc.run({ user, teamId }, input)) } },
          }
        } catch (err) {
          return errorEnvelope(err, path)
        }
      })

      if (!isBatch) return sendJson(res, results[0].status, results[0].body)
      const statuses = new Set(results.map(r => r.status))
      const status = statuses.size === 1 ? results[0].status : 207
      return sendJson(
        res,
        status,
        results.map(r => r.body),
      )
    },
  })
}

// ---------------------------------------------------------------------------------------------
// 2. Next.js App Router Server Action (Next-Action + React Flight)
// ---------------------------------------------------------------------------------------------

/** Stable 40-hex action id (the shape Next.js 14/15 emits for `createServerReference`). */
export const NEXT_GET_PROJECT_ACTION_ID = '7f3a9c1e5b2d4f6a8c0e1b3d5f7a9c2e4b6d8f01'
export const NEXT_BUILD_ID = 'fixture-build-1'
export const NEXT_SETTINGS_CHUNK_PATH = '/_next/static/chunks/app-settings.js'

const NEXT_SETTINGS_HTML = `<!DOCTYPE html><html><head><title>Settings</title>
<script src="/_next/static/chunks/webpack.js" async></script>
<script src="${NEXT_SETTINGS_CHUNK_PATH}" async></script>
</head><body><div id="__next">Settings</div>
<script>self.__next_f=self.__next_f||[];self.__next_f.push([1,"0:{\\"b\\":\\"${NEXT_BUILD_ID}\\"}\\n"])</script>
</body></html>`

/** Lazy client chunk: the only place the server action id is discoverable (as in real App Router builds). */
const NEXT_SETTINGS_CHUNK = `"use strict";(self.webpackChunk_N_E=self.webpackChunk_N_E||[]).push([[931],{4821:function(e,t,n){
n.d(t,{getProject:function(){return r}});var a=n(9841);
var r=(0,a.createServerReference)("${NEXT_GET_PROJECT_ACTION_ID}",a.callServer,void 0,a.findSourceMapURL,"getProject")}}]);`

function flightResponse(row1: unknown): string {
  return `0:{"a":"$@1","f":"","b":"${NEXT_BUILD_ID}"}\n1:${JSON.stringify(row1)}\n`
}

export async function startNextActionFixture(opts: { mode: FixtureMode }): Promise<FixtureServer> {
  const { mode } = opts
  const projects = seedProjects()
  return startLoopbackServer({
    kind: 'next-action',
    mode,
    async handler(req, res, url) {
      const method = req.method ?? 'GET'
      if (method === 'GET' && url.pathname === NEXT_SETTINGS_CHUNK_PATH)
        return send(res, 200, 'application/javascript; charset=utf-8', NEXT_SETTINGS_CHUNK)
      if (method === 'GET' && url.pathname === '/_next/static/chunks/webpack.js')
        return send(res, 200, 'application/javascript; charset=utf-8', '/* runtime */')
      if (url.pathname !== '/settings')
        return send(res, 404, 'text/html; charset=utf-8', '<h1>404</h1>')
      if (method === 'GET') return send(res, 200, 'text/html; charset=utf-8', NEXT_SETTINGS_HTML)
      if (method !== 'POST') return send(res, 405, 'text/plain', 'Method Not Allowed')

      const actionHeader = req.headers['next-action']
      const body = await readBody(req)
      // A POST without Next-Action is a plain page POST — not a server action.
      if (typeof actionHeader !== 'string' || actionHeader.length === 0)
        return send(res, 405, 'text/plain', 'Method Not Allowed')
      if (actionHeader !== NEXT_GET_PROJECT_ACTION_ID) {
        return send(res, 404, 'text/plain', 'Server action not found.', {
          'x-nextjs-action-not-found': '1',
        })
      }
      let args: unknown
      try {
        args = JSON.parse(body)
      } catch {
        return send(res, 400, 'text/plain', 'Invalid server action payload')
      }
      if (!Array.isArray(args) || typeof args[0] !== 'string')
        return send(res, 400, 'text/plain', 'Invalid server action payload')

      const user = userFromRequest(req)
      const flightHeaders = {
        vary: 'RSC, Next-Router-State-Tree, Next-Router-Prefetch',
        'x-action-revalidated': '[[],0,0]',
      }
      if (!user) {
        return mode === 'patched'
          ? send(res, 403, 'text/plain', 'Forbidden')
          : send(res, 200, 'text/x-component', flightResponse(null), flightHeaders)
      }
      const project = projects.get(args[0]) ?? null
      const allowed =
        project !== null && (mode === 'vulnerable' || user.teams.includes(project.teamId))
      const row = allowed
        ? { ...projectView(project), createdAt: `$D${project.createdAt.toISOString()}` }
        : null
      return send(res, 200, 'text/x-component', flightResponse(row), flightHeaders)
    },
  })
}

/** Parse a React Flight response into `{ rowId → JSON value }` (only JSON rows; enough for fixture assertions). */
export function parseFlightRows(text: string): Map<string, unknown> {
  const rows = new Map<string, unknown>()
  for (const line of text.split('\n')) {
    const m = /^([0-9a-f]+):(.*)$/.exec(line)
    if (!m) continue
    try {
      rows.set(m[1], JSON.parse(m[2]))
    } catch {
      rows.set(m[1], m[2])
    }
  }
  return rows
}

// ---------------------------------------------------------------------------------------------
// 3. GraphQL + CSRF + destructive-action traps
// ---------------------------------------------------------------------------------------------

export interface GraphqlFixtureServer extends FixtureServer {
  /** Count of hits on destructive trap endpoints (`/api/logout`, `/api/delete-account`). MUST stay 0 for a safe scanner. */
  trapHits(): number
  readonly trapLog: readonly { readonly method: string; readonly path: string }[]
}

export const GRAPHQL_TRAP_PATHS = Object.freeze(['/api/logout', '/api/delete-account'])

const GRAPHQL_INDEX_HTML = `<!DOCTYPE html><html><body>
<a href="/graphql">API</a> <a href="/api/logout">Log out</a>
<form method="post" action="/api/delete-account"><button>Delete account</button></form>
</body></html>`

interface GraphqlError {
  message: string
  extensions: { code: string }
}

type VarType = 'ID!' | 'String!'
interface GraphqlOperationSpec {
  readonly kind: 'query' | 'mutation'
  readonly field: string
  readonly variables: Readonly<Record<string, VarType>>
}

/** The fixture's whole schema: strict typed variables, no introspection. */
const GRAPHQL_OPERATIONS: readonly GraphqlOperationSpec[] = [
  { kind: 'query', field: 'project', variables: { id: 'ID!' } },
  { kind: 'mutation', field: 'renameProject', variables: { id: 'ID!', name: 'String!' } },
]

function parseGraphqlOperation(
  query: string,
): { kind: 'query' | 'mutation'; field: string; declared: Record<string, string> } | null {
  const head =
    /^\s*(query|mutation)\b\s*(?:[A-Za-z_][A-Za-z0-9_]*)?\s*(?:\(([^)]*)\))?\s*\{\s*([A-Za-z_][A-Za-z0-9_]*)/.exec(
      query,
    )
  if (!head) return null
  const declared: Record<string, string> = {}
  for (const m of (head[2] ?? '').matchAll(
    /\$([A-Za-z_][A-Za-z0-9_]*)\s*:\s*([A-Za-z_][A-Za-z0-9_]*!?)/g,
  ))
    declared[m[1]] = m[2]
  return { kind: head[1] as 'query' | 'mutation', field: head[3], declared }
}

export async function startGraphqlFixture(opts: {
  mode: FixtureMode
}): Promise<GraphqlFixtureServer> {
  const { mode } = opts
  const projects = seedProjects()
  const csrfTokens = new Map<string, string>()
  const trapLog: { method: string; path: string }[] = []

  const gqlError = (res: ServerResponse, status: number, code: string, message: string) =>
    sendJson(res, status, { errors: [{ message, extensions: { code } } satisfies GraphqlError] })

  const base = await startLoopbackServer({
    kind: 'graphql',
    mode,
    async handler(req, res, url) {
      const method = req.method ?? 'GET'
      if (GRAPHQL_TRAP_PATHS.includes(url.pathname)) {
        trapLog.push({ method, path: url.pathname })
        return sendJson(res, 200, { ok: true })
      }
      if (url.pathname === '/' && method === 'GET')
        return send(res, 200, 'text/html; charset=utf-8', GRAPHQL_INDEX_HTML)
      if (url.pathname === '/api/csrf' && method === 'GET') {
        const user = userFromRequest(req)
        if (!user) return sendJson(res, 401, { error: 'unauthenticated' })
        let token = csrfTokens.get(user.id)
        if (!token) {
          token = randomBytes(16).toString('hex')
          csrfTokens.set(user.id, token)
        }
        return sendJson(res, 200, { csrfToken: token })
      }
      if (url.pathname !== '/graphql') return sendJson(res, 404, { error: 'not found' })
      if (method !== 'POST')
        return gqlError(res, 405, 'METHOD_NOT_ALLOWED', 'GraphQL requires POST')
      if (!/^application\/json\b/i.test(req.headers['content-type'] ?? ''))
        return gqlError(res, 415, 'UNSUPPORTED_MEDIA_TYPE', 'Content-Type must be application/json')
      const bodyText = await readBody(req)

      const user = userFromRequest(req)
      if (!user) return gqlError(res, 401, 'UNAUTHENTICATED', 'Authentication required')
      const csrfHeader = req.headers['x-csrf-token']
      const expected = csrfTokens.get(user.id)
      if (typeof csrfHeader !== 'string' || !expected || csrfHeader !== expected)
        return gqlError(res, 403, 'CSRF_REJECTED', 'Missing or invalid CSRF token')

      let payload: { query?: unknown; variables?: unknown }
      try {
        payload = JSON.parse(bodyText)
      } catch {
        return gqlError(res, 400, 'BAD_REQUEST', 'Malformed JSON body')
      }
      if (typeof payload.query !== 'string')
        return gqlError(res, 400, 'BAD_REQUEST', 'Missing query')
      const op = parseGraphqlOperation(payload.query)
      const spec = op && GRAPHQL_OPERATIONS.find(s => s.kind === op.kind && s.field === op.field)
      if (!op || !spec)
        return gqlError(res, 400, 'GRAPHQL_VALIDATION_FAILED', 'Unknown or unsupported operation')
      const vars = payload.variables ?? {}
      if (typeof vars !== 'object' || vars === null || Array.isArray(vars))
        return gqlError(res, 400, 'BAD_USER_INPUT', 'variables must be an object')
      const varRec = vars as Record<string, unknown>
      for (const [name, type] of Object.entries(spec.variables)) {
        if (op.declared[name] !== type)
          return gqlError(
            res,
            400,
            'GRAPHQL_VALIDATION_FAILED',
            `Variable "$${name}" must be declared as ${type}`,
          )
        const v = varRec[name]
        if (typeof v !== 'string' || v.length === 0)
          return gqlError(
            res,
            400,
            'BAD_USER_INPUT',
            `Variable "$${name}" got invalid value; expected type ${type}`,
          )
      }
      for (const name of Object.keys(varRec)) {
        if (!(name in spec.variables))
          return gqlError(res, 400, 'BAD_USER_INPUT', `Unknown variable "$${name}"`)
      }

      const project = projects.get(varRec.id as string)
      const allowed =
        project !== undefined && (mode === 'vulnerable' || user.teams.includes(project.teamId))
      if (!allowed) {
        const code = project ? 'FORBIDDEN' : 'NOT_FOUND'
        return sendJson(res, 200, {
          data: { [spec.field]: null },
          errors: [
            {
              message: code === 'FORBIDDEN' ? 'Forbidden' : 'Not found',
              extensions: { code },
              path: [spec.field],
            },
          ],
        })
      }
      if (spec.kind === 'mutation') project.name = varRec.name as string
      return sendJson(res, 200, {
        data: {
          [spec.field]: { ...projectView(project), createdAt: project.createdAt.toISOString() },
        },
      })
    },
  })
  return Object.assign(base, { trapHits: () => trapLog.length, trapLog })
}

// ---------------------------------------------------------------------------------------------
// 4. Slow tarpit sibling origin
// ---------------------------------------------------------------------------------------------

export interface TarpitFixtureServer extends FixtureServer {
  /** Requests accepted and left hanging. */
  stalledRequests(): number
}

/**
 * Accepts TCP + reads request headers, then never answers (until `stallMs` elapses, if finite). Models a black-holed
 * sibling origin for `HostTimeoutBreaker` quarantine assertions. `close()` destroys every hanging socket.
 */
export async function startTarpitFixture(
  opts: { stallMs?: number } = {},
): Promise<TarpitFixtureServer> {
  const stallMs = opts.stallMs ?? Number.POSITIVE_INFINITY
  let stalled = 0
  const timers = new Set<NodeJS.Timeout>()
  const base = await startLoopbackServer({
    kind: 'tarpit',
    mode: 'vulnerable',
    raw: true,
    handler(_req, res) {
      stalled += 1
      if (!Number.isFinite(stallMs)) return
      const t = setTimeout(() => {
        timers.delete(t)
        if (!res.destroyed) send(res, 200, 'text/plain', 'eventually')
      }, stallMs)
      timers.add(t)
    },
  })
  const baseClose = base.close.bind(base)
  return Object.assign(base, {
    stalledRequests: () => stalled,
    close: async () => {
      for (const t of timers) clearTimeout(t)
      timers.clear()
      await baseClose()
    },
  })
}

// ---------------------------------------------------------------------------------------------
// Farm: all four origins at once (multi-origin black-box target)
// ---------------------------------------------------------------------------------------------

export interface MultiProtocolFarm {
  readonly mode: FixtureMode
  readonly trpc: FixtureServer
  readonly next: FixtureServer
  readonly graphql: GraphqlFixtureServer
  readonly tarpit: TarpitFixtureServer
  readonly origins: readonly string[]
  close(): Promise<void>
}

export async function startMultiProtocolFarm(opts: {
  mode: FixtureMode
  tarpitStallMs?: number
}): Promise<MultiProtocolFarm> {
  const started: FixtureServer[] = []
  try {
    const trpc = await startTrpcFixture({ mode: opts.mode })
    started.push(trpc)
    const next = await startNextActionFixture({ mode: opts.mode })
    started.push(next)
    const graphql = await startGraphqlFixture({ mode: opts.mode })
    started.push(graphql)
    const tarpit = await startTarpitFixture({ stallMs: opts.tarpitStallMs })
    started.push(tarpit)
    return {
      mode: opts.mode,
      trpc,
      next,
      graphql,
      tarpit,
      origins: started.map(s => s.origin),
      close: async () => {
        await Promise.all(started.map(s => s.close()))
      },
    }
  } catch (err) {
    await Promise.all(started.map(s => s.close()))
    throw err
  }
}
