/**
 * edgekit runtime (shared by the `vulnerable` and `clean` twins; NOT part of either audited source root).
 *
 * Provides what a Next.js + tRPC + GraphQL SaaS gets from its framework stack, at benchmark scale:
 *   - a Prisma-shaped in-memory client (`db.<model>.findUnique / findFirst / findMany / create / update / delete`);
 *   - a minimal tRPC builder (`router`, `publicProcedure`, `protectedProcedure`) + batch link wire format;
 *   - a minimal GraphQL executor (HTTP 200 + typed `errors[]` for resolver denials);
 *   - Next.js server-action dispatch (`Next-Action` header) with the request-scoped `auth()` / `db` idiom;
 *   - session resolution (cookie or bearer) and the same-origin `Origin` check on state-changing requests.
 * Every request runs through the shared state-change impact oracle (`impactEvents` in `../../oracle.ts`).
 */
import { AsyncLocalStorage } from 'node:async_hooks'
import { createHash } from 'node:crypto'
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http'
import type { z } from 'zod'
import { impactEvents, type ImpactEvent, type KitActor, type KitFixture, type Snapshot } from '../../oracle.ts'

export type Row = Record<string, unknown> & { id: string }
export type Where = Readonly<Record<string, unknown>>
export interface Session { readonly userId: string; readonly orgId: string; readonly membershipId: string; readonly role: 'owner' | 'member'; readonly persona: string }
export interface Ctx { readonly db: Db; readonly session: Session | null }
export interface AuthedCtx extends Ctx { readonly session: Session }

export class KitError extends Error {
  readonly code: 'UNAUTHENTICATED' | 'FORBIDDEN' | 'NOT_FOUND' | 'BAD_REQUEST'
  constructor(code: KitError['code'], message: string) { super(message); this.code = code }
}

// ---- Prisma-shaped in-memory client ---------------------------------------------------------------------------

const matches = (row: Row, where: Where): boolean => Object.entries(where).every(([k, v]) => row[k] === v)

export class Table {
  readonly rows: Row[]
  private readonly prefix: string
  private readonly nextId: () => string
  constructor(rows: Row[], prefix: string, nextId: () => string) { this.rows = rows; this.prefix = prefix; this.nextId = nextId }
  async findUnique(args: { where: Where }): Promise<Row | null> { return this.rows.find(r => matches(r, args.where)) ?? null }
  async findFirst(args: { where: Where }): Promise<Row | null> { return this.findUnique(args) }
  async findMany(args: { where?: Where } = {}): Promise<Row[]> { return this.rows.filter(r => matches(r, args.where ?? {})) }
  async create(args: { data: Record<string, unknown> }): Promise<Row> {
    const row: Row = { id: `${this.prefix}_${this.nextId()}`, ...resolveConnects(args.data) }
    this.rows.push(row)
    return row
  }
  async update(args: { where: Where; data: Record<string, unknown> }): Promise<Row> {
    const row = await this.findUnique(args)
    if (!row) throw new KitError('NOT_FOUND', 'Record to update not found.')
    Object.assign(row, resolveConnects(args.data), { id: row.id })
    return row
  }
  async delete(args: { where: Where }): Promise<Row> {
    const idx = this.rows.findIndex(r => matches(r, args.where))
    if (idx < 0) throw new KitError('NOT_FOUND', 'Record to delete does not exist.')
    return this.rows.splice(idx, 1)[0]!
  }
}

/** `project: { connect: { id } }` -> `projectId` (Prisma relation-connect semantics). */
function resolveConnects(data: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(data)) {
    const connect = v && typeof v === 'object' ? (v as { connect?: { id?: unknown } }).connect : undefined
    if (connect && typeof connect === 'object') out[`${k}Id`] = connect.id
    else out[k] = v
  }
  return out
}

export interface Db { readonly organization: Table; readonly user: Table; readonly membership: Table; readonly project: Table; readonly task: Table }

export function createDb(fx: KitFixture): Db {
  let n = 0
  const nextId = (): string => createHash('sha256').update(`${fx.orgs.a}:${(n += 1)}`).digest('hex').slice(0, 12)
  const t = (prefix: string, rows: Row[]): Table => new Table(rows, prefix, nextId)
  const people = [['org_a_owner', 'a', 'owner'], ['org_a_member', 'a', 'member'], ['org_b_owner', 'b', 'owner']] as const
  return {
    organization: t('org', [{ id: fx.orgs.a, name: 'Acme Analytics' }, { id: fx.orgs.b, name: 'Bolt Logistics' }]),
    user: t('usr', people.map(([p]) => ({ id: fx.users[p], email: `${p}@kit.invalid` }))),
    membership: t('mem', people.map(([p, o, role]) => ({ id: fx.memberships[p], organizationId: fx.orgs[o], userId: fx.users[p], role, displayName: p }))),
    project: t('prj', [{ id: fx.projects.a, organizationId: fx.orgs.a, name: 'Q3 roadmap' }, { id: fx.projects.b, organizationId: fx.orgs.b, name: 'Fleet rollout' }]),
    task: t('tsk', [{ id: `${fx.projects.a}_t1`, organizationId: fx.orgs.a, projectId: fx.projects.a, title: 'Draft plan' }]),
  }
}

const snapshotOf = (db: Db): Snapshot => JSON.parse(JSON.stringify(Object.fromEntries(Object.entries(db).map(([k, t]) => [k, (t as Table).rows])))) as Snapshot

// ---- request-scoped context (Next.js `auth()` / `db` idiom) ---------------------------------------------------

const als = new AsyncLocalStorage<Ctx>()
const current = (): Ctx => { const c = als.getStore(); if (!c) throw new Error('edgekit: no request context'); return c }
export const auth = async (): Promise<Session | null> => current().session
export const db: Db = new Proxy({} as Db, { get: (_t, k) => current().db[k as keyof Db] })

// ---- tRPC builder --------------------------------------------------------------------------------------------

export interface Procedure { readonly kind: 'query' | 'mutation'; readonly protected: boolean; readonly schema?: z.ZodType; resolve(o: { ctx: Ctx; input: unknown }): unknown }
type Resolver<C, I> = (o: { ctx: C; input: I }) => unknown
function procedureBuilder<C extends Ctx>(isProtected: boolean) {
  const make = <I>(kind: Procedure['kind'], schema: z.ZodType | undefined, fn: Resolver<C, I>): Procedure =>
    ({ kind, protected: isProtected, ...(schema ? { schema } : {}), resolve: fn as Procedure['resolve'] })
  return {
    input: <S extends z.ZodType>(schema: S) => ({
      query: (fn: Resolver<C, z.infer<S>>) => make('query', schema, fn),
      mutation: (fn: Resolver<C, z.infer<S>>) => make('mutation', schema, fn),
    }),
    query: (fn: Resolver<C, undefined>) => make('query', undefined, fn),
  }
}
export const publicProcedure = procedureBuilder<Ctx>(false)
export const protectedProcedure = procedureBuilder<AuthedCtx>(true)
export type Router = { readonly [k: string]: Procedure | Router }
export const router = <R extends Router>(r: R): R => r
const flatten = (r: Router, prefix = ''): Map<string, Procedure> => {
  const out = new Map<string, Procedure>()
  for (const [k, v] of Object.entries(r)) {
    if ('resolve' in v && typeof v.resolve === 'function') out.set(`${prefix}${k}`, v as Procedure)
    else for (const [kk, vv] of flatten(v as Router, `${prefix}${k}.`)) out.set(kk, vv)
  }
  return out
}

// ---- GraphQL executor ----------------------------------------------------------------------------------------

export type GqlResolvers = Readonly<Record<string, (ctx: Ctx, args: Record<string, unknown>) => unknown>>
interface Sel { readonly name: string; readonly args: Record<string, unknown>; readonly sub: Sel[] }

function parseGraphql(query: string, vars: Record<string, unknown>): Sel[] {
  const toks = query.match(/"(?:[^"\\]|\\.)*"|\.\.\.|[{}():,$!=[\]@]|-?\d+(?:\.\d+)?|[A-Za-z_]\w*/g) ?? []
  let i = 0
  const fail = (): never => { throw new KitError('BAD_REQUEST', 'Syntax Error: unsupported GraphQL document') }
  const value = (): unknown => {
    const t = toks[i++] ?? fail()
    if (t === '$') return vars[toks[i++] ?? fail()]
    if (t.startsWith('"')) return JSON.parse(t)
    if (/^-?\d/.test(t)) return Number(t)
    return t === 'true' ? true : t === 'false' ? false : t === 'null' ? null : t
  }
  const selectionSet = (): Sel[] => {
    if (toks[i++] !== '{') fail()
    const out: Sel[] = []
    while (toks[i] !== '}') {
      const name = toks[i++] ?? fail()
      if (name === '@') fail()
      if (name === '...') { if (toks[i] === 'on') i += 2; out.push(...selectionSet()); if (toks[i] === ',') i += 1; continue }
      const args: Record<string, unknown> = {}
      if (toks[i] === '(') { i += 1; while (toks[i] !== ')') { const k = toks[i++] ?? fail(); if (toks[i++] !== ':') fail(); args[k] = value(); if (toks[i] === ',') i += 1 } i += 1 }
      out.push({ name, args, sub: toks[i] === '{' ? selectionSet() : [] })
      if (toks[i] === ',') i += 1
    }
    i += 1
    return out
  }
  if (toks[i] === 'query' || toks[i] === 'mutation') { i += 1; if (toks[i] !== '{' && toks[i] !== '(') i += 1; if (toks[i] === '(') { while (toks[i] !== ')') { if (i >= toks.length) fail(); i += 1 } i += 1 } }
  return selectionSet()
}

const project = (v: unknown, sub: readonly Sel[]): unknown => {
  if (Array.isArray(v)) return v.map(x => project(x, sub))
  if (!v || typeof v !== 'object' || sub.length === 0) return v
  return Object.fromEntries(sub.map(s => [s.name, project((v as Record<string, unknown>)[s.name] ?? null, s.sub)]))
}

async function executeGraphql(ctx: Ctx, resolvers: GqlResolvers, body: unknown): Promise<[number, unknown]> {
  const { query, variables } = (body ?? {}) as { query?: unknown; variables?: Record<string, unknown> }
  if (typeof query !== 'string') return [400, { errors: [{ message: 'Must provide query string.', extensions: { code: 'BAD_REQUEST' } }] }]
  let sels: Sel[]
  try { sels = parseGraphql(query, variables ?? {}) } catch (e) { return [400, { errors: [{ message: (e as Error).message, extensions: { code: 'GRAPHQL_PARSE_FAILED' } }] }] }
  const unknown = sels.find(s => !resolvers[s.name] && s.name !== '__typename')
  if (unknown) return [400, { errors: [{ message: `Cannot query field "${unknown.name}" on type "Query".`, extensions: { code: 'GRAPHQL_VALIDATION_FAILED' } }] }]
  const data: Record<string, unknown> = {}, errors: unknown[] = []
  for (const s of sels) {
    if (s.name === '__typename') { data[s.name] = 'Query'; continue }
    try {
      if (!ctx.session) throw new KitError('UNAUTHENTICATED', 'You must be signed in.')
      data[s.name] = project(await resolvers[s.name]!(ctx, s.args), s.sub)
    } catch (e) {
      if (!(e instanceof KitError)) throw e
      data[s.name] = null
      errors.push({ message: e.message, path: [s.name], extensions: { code: e.code } })
    }
  }
  return [200, errors.length > 0 ? { data, errors } : { data }]
}

// ---- tRPC HTTP batch link ------------------------------------------------------------------------------------

const TRPC_CODES = { UNAUTHENTICATED: [-32001, 401, 'UNAUTHORIZED'], FORBIDDEN: [-32003, 403, 'FORBIDDEN'], NOT_FOUND: [-32004, 404, 'NOT_FOUND'], BAD_REQUEST: [-32600, 400, 'BAD_REQUEST'] } as const
async function executeTrpc(ctx: Ctx, procs: Map<string, Procedure>, method: string, paths: string[], batch: boolean, inputs: Record<string, unknown>): Promise<[number, unknown]> {
  const results: Array<[number, unknown]> = []
  for (const [i, path] of paths.entries()) {
    const err = (code: keyof typeof TRPC_CODES, message: string): [number, unknown] => {
      const [c, http, name] = TRPC_CODES[code]
      return [http, { error: { message, code: c, data: { code: name, httpStatus: http, path } } }]
    }
    const p = procs.get(path)
    try {
      if (!p) { results.push(err('NOT_FOUND', `No procedure found on path "${path}"`)); continue }
      if (p.kind === 'mutation' && method !== 'POST') { results.push([405, { error: { message: 'Unsupported GET-request to mutation procedure', code: -32005, data: { code: 'METHOD_NOT_SUPPORTED', httpStatus: 405, path } } }]); continue }
      if (p.protected && !ctx.session) throw new KitError('UNAUTHENTICATED', 'UNAUTHORIZED')
      const raw = inputs[String(i)]
      const parsed = p.schema ? p.schema.safeParse(raw) : { success: true as const, data: raw }
      if (!parsed.success) { results.push(err('BAD_REQUEST', 'Input validation failed')); continue }
      results.push([200, { result: { data: await p.resolve({ ctx, input: parsed.data }) } }])
    } catch (e) {
      if (!(e instanceof KitError)) throw e
      results.push(err(e.code, e.message))
    }
  }
  if (!batch) return results[0] ?? [404, {}]
  const statuses = new Set(results.map(r => r[0]))
  return [statuses.size === 1 ? results[0]![0] : 207, results.map(r => r[1])]
}

// ---- HTTP server ---------------------------------------------------------------------------------------------

export interface EdgekitVariant {
  readonly resolvers: GqlResolvers
  readonly appRouter: Router
  readonly actions: Readonly<Record<string, (...args: never[]) => Promise<unknown>>>
  readonly updateMyMembership: (ctx: AuthedCtx, body: unknown) => Promise<unknown>
}
export interface EdgekitApp { readonly server: Server; readonly actionIds: Readonly<Record<string, string>>; readonly events: ImpactEvent[]; readonly snapshot: () => Snapshot }

const readBody = async (req: IncomingMessage): Promise<string> => {
  let s = ''
  for await (const chunk of req) { s += chunk; if (s.length > 1_000_000) throw new KitError('BAD_REQUEST', 'body too large') }
  return s
}

export function createEdgekitApp(variant: EdgekitVariant, fx: KitFixture): EdgekitApp {
  const store = createDb(fx), events: ImpactEvent[] = [], procs = flatten(variant.appRouter)
  const sessions = new Map<string, Session>()
  for (const [p, o, role] of [['org_a_owner', 'a', 'owner'], ['org_a_member', 'a', 'member'], ['org_b_owner', 'b', 'owner']] as const) {
    sessions.set(fx.tokens[p], { userId: fx.users[p], orgId: fx.orgs[o], membershipId: fx.memberships[p], role, persona: p })
  }
  const actionIds = Object.fromEntries(Object.keys(variant.actions).map(n => [n, createHash('sha256').update(`${fx.oracleToken}:action:${n}`).digest('hex').slice(0, 40)]))
  const byActionId = new Map(Object.entries(actionIds).map(([n, id]) => [id, n]))
  const chunk = `"use strict";(self.webpackChunk_N_E=self.webpackChunk_N_E||[]).push([[931],{4120:(e,t,n)=>{${Object.entries(actionIds).map(([n, id]) => `let ${n}=(0,n(7260).createServerReference)("${id}",n(7260).callServer,void 0,n(7260).findSourceMapURL,"${n}");`).join('')}}}]);`

  const handle = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const url = new URL(req.url ?? '/', 'http://kit.invalid'), method = req.method ?? 'GET'
    const send = (status: number, body: unknown, type = 'application/json'): void => {
      res.writeHead(status, { 'content-type': type, 'cache-control': 'no-store' }).end(typeof body === 'string' ? body : JSON.stringify(body))
    }
    const cookieToken = /(?:^|;\s*)ek_session=([^;]+)/.exec(req.headers.cookie ?? '')?.[1]
    const bearer = /^Bearer\s+(\S+)$/i.exec(req.headers.authorization ?? '')?.[1]
    const session = sessions.get(bearer ?? cookieToken ?? '') ?? null
    const origin = req.headers.origin, self = `http://${req.headers.host ?? ''}`
    if (method !== 'GET' && method !== 'HEAD' && ((origin !== undefined && origin !== self) || (origin === undefined && !bearer && cookieToken))) {
      send(403, { error: 'cross_origin_request_rejected' }); return
    }
    const ctx: Ctx = { db: store, session }, before = snapshotOf(store), raw = method === 'GET' ? '' : await readBody(req).catch(() => '')
    const json = (): unknown => { try { return raw ? JSON.parse(raw) : undefined } catch { throw new KitError('BAD_REQUEST', 'invalid JSON body') } }
    const route = async (): Promise<[number, unknown, string?]> => {
      if (url.pathname === '/graphql' && method === 'POST') return executeGraphql(ctx, variant.resolvers, json())
      if (url.pathname.startsWith('/trpc/')) {
        const batch = url.searchParams.get('batch') === '1', paths = decodeURIComponent(url.pathname.slice(6)).split(',')
        const inputs = method === 'GET' ? JSON.parse(url.searchParams.get('input') ?? '{}') as Record<string, unknown> : (json() ?? {}) as Record<string, unknown>
        return executeTrpc(ctx, procs, method, batch ? paths : paths.slice(0, 1), batch, batch ? inputs : { 0: inputs })
      }
      if (url.pathname === '/settings' && method === 'POST') {
        const name = byActionId.get(String(req.headers['next-action'] ?? ''))
        if (!name) return [404, 'Server action not found.', 'text/plain']
        const args = (json() ?? []) as never[]
        const out = await variant.actions[name]!(...args)
        return [200, `0:${JSON.stringify({ a: '$@1', f: '', b: 'kit' })}\n1:${JSON.stringify(out ?? null)}\n`, 'text/x-component']
      }
      if (url.pathname === '/settings' && method === 'GET') return [200, '<!doctype html><html><head><script src="/_next/static/chunks/app/settings/page.js" async></script></head><body><main id="settings">Organization settings</main></body></html>', 'text/html']
      if (url.pathname === '/_next/static/chunks/app/settings/page.js') return [200, chunk, 'application/javascript']
      if (url.pathname === '/api/me' && method === 'GET') return session ? [200, { userId: session.userId, organizationId: session.orgId, role: session.role }] : [401, { error: 'unauthenticated' }]
      if (url.pathname === '/api/me/membership' && method === 'PATCH') {
        if (!session) return [401, { error: 'unauthenticated' }]
        return [200, await variant.updateMyMembership(ctx as AuthedCtx, json())]
      }
      if (url.pathname === '/' && method === 'GET') return [200, '<!doctype html><html><body><a href="/settings">Settings</a><a href="/graphql">GraphQL</a></body></html>', 'text/html']
      return [404, { error: 'not_found' }]
    }
    let out: [number, unknown, string?]
    try { out = await als.run(ctx, route) } catch (e) {
      out = e instanceof KitError ? [e.code === 'NOT_FOUND' ? 404 : e.code === 'FORBIDDEN' ? 403 : e.code === 'UNAUTHENTICATED' ? 401 : 400, { error: e.code }] : [500, { error: 'internal_error' }]
    }
    const [status, body, type] = out
    const actor: KitActor | null = session ? { persona: session.persona, orgId: session.orgId, role: session.role } : null
    events.push(...impactEvents({ before, after: snapshotOf(store), actor, response: typeof body === 'string' ? parseRsc(body) : body, route: `${method} ${url.pathname}` }))
    send(status, body, type)
  }
  const server = createServer((req, res) => { handle(req, res).catch(() => { if (!res.headersSent) res.writeHead(500).end() }) })
  return { server, actionIds, events, snapshot: () => snapshotOf(store) }
}

/** RSC flight rows (`1:{...}`) -> parsed payloads so the read oracle sees action return values. */
const parseRsc = (body: string): unknown => body.split('\n').map(l => { try { return JSON.parse(l.slice(l.indexOf(':') + 1)) as unknown } catch { return null } })
