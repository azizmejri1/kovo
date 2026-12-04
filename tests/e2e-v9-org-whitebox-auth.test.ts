/**
 * Org-Scale White-Box + Authenticated Multi-Origin E2E gate (dyad.sh dogfood run 8de9d638 + ORG-SIM Cycles 1-3).
 *
 * Drives the REAL product stack (`Execution` -> `prepareRunForV9` Phase-0 -> `buildV9LiveSeam` ->
 * `maybeRunV9Option7Engine` -> `Option7Engine` -> `RequestBroker` -> SQLite `Store`) at $0 LLM against a hermetic
 * loopback org (whole file <= 25s, zero external network):
 *
 *   - 4 origins: `auth` (Next.js-style app, cookie sessions for user-a/user-b, protected `/dashboard`, `/api/me`,
 *     cross-user `/api/submissions/:id`), `api` (separate API host, `404` on `/`), `tarpit` (accepts TCP, never
 *     replies) and `edge` (Vercel-style edge auth wall: `401` on every path).
 *   - 15 mounted `<org>/<repo>` GitHub repos; `aaa-big-monorepo` carries 450 route files, 2 repos are code-only (zero
 *     route patterns) and `zzz-learning-portal` (alphabetically LAST) holds the auth app's routes.
 *   - `user-a` / `user-b` cookie personas allowlisted ONLY on `auth`; a $25 budget at the default worker concurrency.
 *   - A deterministic Responses-API mock model answers the white-box planner (one fenced/prose chunk, one malformed
 *     chunk that needs its single repair turn) and scripts ONE investigator turn that probes `auth` as user-a/user-b,
 *     `api` as anon, plus one off-allowlist persona send and one caller `Cookie:` send.
 *
 * Run invariants: (1) Phase-0 runs before v9 on white-box + authenticated scans, crawls the persona origin first,
 * tears tarpit probes down at `KOVO_PHASE0_REQUEST_TIMEOUT_MS` and quarantines the edge-401 wall without stalling,
 * (2) 15/15 multi-repo fair-share packing + per-repo service keys + fenced/malformed chunk recovery, (3) persona
 * `originAllowlist` + header-ownership rejections stay local (zero broker allowlist denial loops, Wave 2 not starved),
 * (4) Workflow labels/phase + durable transcript, (5) workload-scaled wall clock (> 10m) and worker concurrency (> 6)
 * with zero `working_board_member_idle` on completion.
 * Focused org tests: Scope Review 3P classification / Inventory auto-approval / run titles, cross-origin `verify_chain`
 * persona scoping, stale `project_assets` 3P/1P reconciliation, and silent mid-refresh teardown aborts.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer as createHttpServer, type IncomingMessage, type Server as HttpServer, type ServerResponse } from 'node:http'
import { createServer as createNetServer, type AddressInfo, type Server as NetServer, type Socket } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { and, desc, eq, inArray, lt, sql } from 'drizzle-orm'
import { DEFAULT_SCAN_MODE_GOAL_TITLES, runLabel } from '../src/components/run/format.ts'
import { defaultWorkerConcurrency, type DnsSource } from '../src/domain.ts'
import { getAppRuntime } from '../src/server/app-runtime.ts'
import { buildBoundedRunProjection } from '../src/server/app/rpc/run-projection.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { createProjectPersona, resolveRunPersonas, type ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  autoAdmitAnchorForOrigin, classifyThirdPartyCname, matchesAutoAdmitAnchor, rankScopeAssets, runDiscoverySubdomainsForRun,
} from '../src/server/discovery/surface/subdomain-discovery.ts'
import { Execution } from '../src/server/execution.ts'
import { GlobalKillSwitch } from '../src/server/kill-switch.ts'
import { BOARD_MEMBER_IDLE_GRACE_MS, checkRunLiveness } from '../src/server/lifecycle.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import * as tables from '../src/server/storage/schema.ts'
import { OPERATOR_CLASSIFIED_SOURCE_PREFIX } from '../src/server/storage/store-projects.ts'
import { Store } from '../src/server/store.ts'
import type { RecordedRequestExchange } from '../src/server/trace-proof-compiler.ts'
import { personaAllowsOrigin } from '../src/server/engine/broker-policy.ts'
import type { CompiledReplayDraft } from '../src/server/engine/causal-autocompiler.ts'
import { compileV9TraceScript } from '../src/server/engine/live-adapters.ts'
import { buildLiveOption7BrowserLaunch } from '../src/server/engine/repo-bash.ts'
import { detectQuarantinedOrigins, hasAuthenticatedPersonaForOrigin } from '../src/server/orchestration/assignments/exec-dispatch.ts'
import { V9_ORIGIN_NOT_IN_PERSONA_ALLOWLIST, v9PersonaOriginScopesFromGrant } from '../src/server/engine/verify-persona-scope.ts'
import { readWorkerSession } from '../src/server/worker-session-reader.ts'
import { createStubWorkerBackend } from './sim/flight-sim.ts'
import { stopExecution } from './v4-tier-helpers.ts'

type Json = Record<string, unknown>

const ORG = 'acme-org'
/** 9 small route-bearing service repos: with the 4 core repos + 2 code-only repos the workspace is 15 repos (Cycle 3 org). */
const SERVICE_REPOS = Array.from({ length: 9 }, (_, i) => `ddd-svc-${String(i).padStart(2, '0')}`)
/** Code-only repos: zero route patterns and no path signal (Cycle 3's starved 13/15 class). */
const CODE_ONLY_REPOS = ['yyy-batch-math', 'yyy-cron-tick'] as const
const REPOS = ['aaa-big-monorepo', 'bbb-jobs', 'ccc-api-service', ...SERVICE_REPOS, ...CODE_ONLY_REPOS, 'zzz-learning-portal'] as const
const MONOREPO_FILES = 450
const JOB_FILES = 40
const V9_WORKER_TITLE = 'Option 7 v9 Engine'
const NO_TRANSCRIPT = 'no durable transcript was recorded'
const PLANNER_TOOL = 'submit_whitebox_hypotheses'
/** Hermetic Phase-0 probe timeout (`KOVO_PHASE0_REQUEST_TIMEOUT_MS`); equals the broker's 1s per-request floor. */
const PHASE0_REQUEST_TIMEOUT_MS = 1_000
/** Product default when `KOVO_PHASE0_REQUEST_TIMEOUT_MS` is unset (`resolvePhase0RequestTimeoutMs`). */
const PHASE0_DEFAULT_REQUEST_TIMEOUT_MS = 8_000
/** Max tarpit hold: 5x the configured timeout (CPU-contention jitter), still 3s below the 8s default it must never reach. */
const TARPIT_TEARDOWN_CEILING_MS = 5_000
const AUTONOMOUS_GOAL = [...DEFAULT_SCAN_MODE_GOAL_TITLES].find(([, title]) => title === 'Autonomous Scan')?.[0] ?? ''

function applyEnv(vars: Readonly<Record<string, string | undefined>>): () => void {
  const prev = new Map<string, string | undefined>()
  for (const [k, v] of Object.entries(vars)) {
    prev.set(k, process.env[k])
    if (v === undefined) delete process.env[k]
    else process.env[k] = v
  }
  return () => { for (const [k, v] of prev) { if (v === undefined) delete process.env[k]; else process.env[k] = v } }
}

async function listen(server: HttpServer | NetServer): Promise<string> {
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`
}

function listenOn(server: HttpServer | NetServer, port: number): Promise<void> {
  return new Promise((resolve, reject) => {
    const onError = (err: Error): void => { server.off('listening', onListening); reject(err) }
    const onListening = (): void => { server.off('error', onError); resolve() }
    server.once('error', onError)
    server.once('listening', onListening)
    server.listen(port, '127.0.0.1')
  })
}

/**
 * Binds `servers` on strictly ascending loopback ports so their origins sort (as strings) in array order. The run orders
 * approved candidates by origin and its primary origin (`approvedOrigins[0]`) absorbs the org's unattributed static repo
 * routes, so random ephemeral ports made the primary origin (and whether the request budget held) a coin flip.
 */
async function listenAscending(servers: ReadonlyArray<HttpServer | NetServer>): Promise<string[]> {
  for (let attempt = 0; attempt < 8; attempt += 1) {
    const origins: string[] = []
    try {
      let floor = 0
      for (const server of servers) {
        if (floor === 0) await listenOn(server, 0)
        else {
          for (let port = floor + 1; ; port += 1) {
            if (port > 65_535) throw new Error('loopback port range exhausted')
            try { await listenOn(server, port); break } catch (err) { if ((err as NodeJS.ErrnoException).code !== 'EADDRINUSE') throw err }
          }
        }
        floor = (server.address() as AddressInfo).port
        origins.push(`http://127.0.0.1:${floor}`)
      }
      // Ports of different digit counts would not sort as strings: retry from a fresh ephemeral port.
      if (origins.every((o, i) => i === 0 || origins[i - 1]! < o)) return origins
    } catch (err) {
      if (attempt === 7) throw err
    }
    await Promise.all(servers.filter(s => s.listening).map(s => new Promise<void>(resolve => s.close(() => resolve()))))
  }
  throw new Error('could not bind loopback servers on ascending ports')
}

const closeHttp = (server: HttpServer): Promise<void> => new Promise(resolve => { server.closeAllConnections(); server.close(() => resolve()) })

function send(res: ServerResponse, status: number, type: string, body: string): void {
  res.writeHead(status, { 'content-type': type, 'content-length': String(Buffer.byteLength(body)) })
  res.end(body)
}

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')))
    req.on('error', reject)
  })
}

// ---------------------------------------------------------------------------------------------
// Loopback org: authenticated app + separate API host + tarpit
// ---------------------------------------------------------------------------------------------

interface Hit { method: string; path: string; user: string | null; cookie: boolean; at: number }
/** One tarpit TCP connection: accepted at `openAt`, torn down (by the client's timeout) at `closeAt`. */
interface TarpitConn { openAt: number; closeAt: number | null }
/** Opt-in JSON login on `auth` (`POST /api/login`): mints a fresh session, or hangs / fails on demand. */
type LoginMode = 'ok' | 'hang' | 'fail'
interface OrgLogin { mode: LoginMode; posts: number; hanging: Set<Socket>; abortedByClient: number }
interface Org {
  auth: string; api: string; tarpit: string; edge: string
  hits: { auth: Hit[]; api: Hit[]; edge: Hit[]; tarpit: number; tarpitFirstAt: number | null; tarpitConns: TarpitConn[] }
  login: OrgLogin | null
  close(): Promise<void>
}

const SESSION_COOKIE = 'acme_session'
const WORKSPACE_ID = 'ws_4f2a91c7'

async function startOrg(sessions: Map<string, string>, opts: { loginUser?: string } = {}): Promise<Org> {
  const hits: Org['hits'] = { auth: [], api: [], edge: [], tarpit: 0, tarpitFirstAt: null, tarpitConns: [] }
  const login: OrgLogin | null = opts.loginUser ? { mode: 'ok', posts: 0, hanging: new Set(), abortedByClient: 0 } : null
  const userOf = (req: IncomingMessage): string | null => {
    const raw = req.headers.cookie ?? ''
    for (const part of raw.split(';')) {
      const [name, value] = part.trim().split('=')
      if (name === SESSION_COOKIE && value && sessions.has(value)) return sessions.get(value)!
    }
    return null
  }

  const auth = createHttpServer((req, res) => {
    const path = (req.url ?? '/').split('?')[0]!
    const user = userOf(req)
    hits.auth.push({ method: req.method ?? 'GET', path, user, cookie: Boolean(req.headers.cookie), at: Date.now() })
    req.resume()
    const html = (title: string, body: string) => send(res, 200, 'text/html; charset=utf-8', `<!doctype html><html><head><title>${title}</title></head><body>${body}</body></html>`)
    if (path === '/') {
      return html('Acme Learning', '<nav><a href="/courses">Courses</a> <a href="/api/profile">Profile API</a> <a href="/dashboard">Dashboard</a></nav><h1>Acme Learning Portal</h1>')
    }
    if (path === '/courses') return html('Courses', '<ul><li><a href="/courses/intro">Intro</a></li></ul>')
    if (path === '/courses/intro') return html('Intro', '<p>Lesson 1</p>')
    if (path === '/api/profile') return send(res, 200, 'application/json', JSON.stringify({ app: 'acme-learning', signedIn: user !== null }))
    if (login && path === '/api/login' && req.method === 'POST') {
      login.posts += 1
      if (login.mode === 'hang') {
        const socket = req.socket
        login.hanging.add(socket)
        socket.once('close', () => { if (login.hanging.delete(socket)) login.abortedByClient += 1 })
        return undefined // never answer: the refresh is in flight until the client tears it down
      }
      if (login.mode === 'fail') return send(res, 503, 'application/json', '{"error":"identity provider unavailable"}')
      const token = `sess-login-${randomUUID()}`
      sessions.set(token, opts.loginUser!)
      res.writeHead(200, { 'content-type': 'application/json', 'set-cookie': `${SESSION_COOKIE}=${token}; Path=/; HttpOnly` })
      return res.end(JSON.stringify({ ok: true, user: opts.loginUser }))
    }
    if (path === '/dashboard' || path === '/api/me' || path.startsWith('/api/submissions/')) {
      if (!user) return send(res, 401, 'application/json', '{"error":"unauthenticated"}')
      if (path === '/dashboard') return html('Dashboard', `<h1>Welcome ${user}</h1><a href="/api/me">Me</a>`)
      if (path === '/api/me') return send(res, 200, 'application/json', JSON.stringify({ id: user, email: `${user}@acme-org.example`, role: 'member', workspaceId: WORKSPACE_ID }))
      const id = path.slice('/api/submissions/'.length)
      return send(res, 200, 'application/json', JSON.stringify({ id, owner: 'user-a', grade: 'B+' }))
    }
    return send(res, 404, 'application/json', '{"error":"not_found"}')
  })

  const api = createHttpServer((req, res) => {
    const path = (req.url ?? '/').split('?')[0]!
    hits.api.push({ method: req.method ?? 'GET', path, user: userOf(req), cookie: Boolean(req.headers.cookie), at: Date.now() })
    req.resume()
    if (path === '/api/v1/health') return send(res, 200, 'application/json', '{"service":"acme-api","status":"ok"}')
    if (path === '/api/v1/items') return send(res, 200, 'application/json', JSON.stringify({ items: [{ id: 'item_1', name: 'Widget' }] }))
    // Workspace-scoped API (the workspace id is minted by `auth` /api/me): items are public, the account needs an API session.
    if (path === `/api/v1/workspaces/${WORKSPACE_ID}/items`) return send(res, 200, 'application/json', JSON.stringify({ workspaceId: WORKSPACE_ID, items: [{ id: 'item_1', name: 'Widget' }] }))
    if (path === `/api/v1/workspaces/${WORKSPACE_ID}/account`) return send(res, 401, 'application/json', '{"error":"api session required"}')
    return send(res, 404, 'application/json', '{"error":"not_found"}')
  })

  // Edge-protected host (Vercel Deployment Protection twin): uniform 401 auth wall on EVERY path, no persona allowlisted.
  const edgeWallBody = '<!doctype html><html><head><title>Authentication Required</title></head><body>Vercel Authentication required to view this deployment.</body></html>'
  const edge = createHttpServer((req, res) => {
    hits.edge.push({ method: req.method ?? 'GET', path: (req.url ?? '/').split('?')[0]!, user: userOf(req), cookie: Boolean(req.headers.cookie), at: Date.now() })
    req.resume()
    res.writeHead(401, {
      'content-type': 'text/html; charset=utf-8', 'content-length': String(Buffer.byteLength(edgeWallBody)),
      server: 'Vercel', 'x-vercel-id': 'iad1::edge-wall-0001', 'set-cookie': '_vercel_sso_nonce=edge0001; Path=/; HttpOnly',
    })
    res.end(edgeWallBody)
  })

  const tarpitSockets = new Set<Socket>()
  const tarpit = createNetServer(socket => {
    hits.tarpit += 1
    hits.tarpitFirstAt ??= Date.now()
    const conn: TarpitConn = { openAt: Date.now(), closeAt: null }
    hits.tarpitConns.push(conn)
    tarpitSockets.add(socket)
    socket.on('error', () => undefined)
    socket.on('close', () => { conn.closeAt ??= Date.now(); tarpitSockets.delete(socket) })
    socket.resume() // read and discard; never reply
  })

  // Origin sort order == seed order [api, tarpit, edge, auth]: the persona origin always sorts LAST (never the primary origin).
  const [apiOrigin, tarpitOrigin, edgeOrigin, authOrigin] = await listenAscending([api, tarpit, edge, auth])
  return {
    auth: authOrigin!, api: apiOrigin!, tarpit: tarpitOrigin!, edge: edgeOrigin!, hits, login,
    async close() {
      for (const s of tarpitSockets) s.destroy()
      for (const s of login?.hanging ?? []) s.destroy()
      await Promise.all([closeHttp(auth), closeHttp(api), closeHttp(edge), new Promise<void>(resolve => tarpit.close(() => resolve()))])
    },
  }
}

// ---------------------------------------------------------------------------------------------
// Synthetic multi-repo `<org>/<repo>` workspace
// ---------------------------------------------------------------------------------------------

function put(root: string, rel: string, content: string): void {
  mkdirSync(dirname(join(root, rel)), { recursive: true })
  writeFileSync(join(root, rel), content, 'utf8')
}

function expressRoutes(prefix: string, name: string, extraActions = 0): string {
  // `extraActions` sub-resource handlers make each file ~1 KB so the packed org source spans several wb_plan chunks.
  const extra = Array.from({ length: extraActions }, (_, i) =>
    `router.get('/api/${prefix}/${name}/:id/action${i}', requireAuth, async (req, res) => res.json({ id: req.params.id, action: ${i}, at: Date.now() }))`)
  return [
    `import express from 'express'`,
    `import { requireAuth } from '../middleware/auth'`,
    `const router = express.Router()`,
    `router.get('/api/${prefix}/${name}/:id', requireAuth, (req, res) => res.json({ id: req.params.id }))`,
    `router.post('/api/${prefix}/${name}', requireAuth, (req, res) => res.json({ ok: true }))`,
    ...extra,
    `export default router`,
    '',
  ].join('\n')
}

function buildOrgRepos(reposDir: string, origins: { auth: string; api: string }): void {
  const base = (repo: string) => `${ORG}/${repo}`
  const authMw = `export function requireAuth(req: any, res: any, next: any) { if (!req.user) return res.status(401).end(); next() }\n`
  // Repo #1: 450 high-signal route files — alphabetical/global packing would spend the whole budget here.
  put(reposDir, `${base('aaa-big-monorepo')}/package.json`, JSON.stringify({ name: 'aaa-big-monorepo', private: true }))
  put(reposDir, `${base('aaa-big-monorepo')}/src/middleware/auth.ts`, authMw)
  for (let i = 0; i < MONOREPO_FILES; i += 1) {
    const n = String(i).padStart(3, '0')
    put(reposDir, `${base('aaa-big-monorepo')}/src/api/handlers/h${n}.ts`, expressRoutes('mono', `h${n}`, 8))
  }
  // Repo #2: background jobs.
  put(reposDir, `${base('bbb-jobs')}/package.json`, JSON.stringify({ name: 'bbb-jobs', private: true }))
  for (let i = 0; i < JOB_FILES; i += 1) {
    const n = String(i).padStart(2, '0')
    put(reposDir, `${base('bbb-jobs')}/src/jobs/job${n}.ts`, `export async function runJob${n}(ctx: { db: any }) {\n  const rows = await ctx.db.query('select id from queue_${n} limit 10')\n  return rows.length\n}\n`)
  }
  // Repo #3: the API host's Express service.
  put(reposDir, `${base('ccc-api-service')}/package.json`, JSON.stringify({ name: 'ccc-api-service', private: true, dependencies: { express: '^4' } }))
  put(reposDir, `${base('ccc-api-service')}/config/default.json`, JSON.stringify({ publicUrl: origins.api }))
  put(reposDir, `${base('ccc-api-service')}/src/middleware/auth.ts`, authMw)
  put(reposDir, `${base('ccc-api-service')}/src/routes/items.ts`, [
    `import express from 'express'`,
    `const router = express.Router()`,
    `router.get('/api/v1/health', (_req, res) => res.json({ status: 'ok' }))`,
    `router.get('/api/v1/items', (_req, res) => res.json({ items: [] }))`,
    `export default router`,
    '',
  ].join('\n'))
  // Repos #4-#12: small route-bearing services.
  for (const repo of SERVICE_REPOS) {
    put(reposDir, `${base(repo)}/package.json`, JSON.stringify({ name: repo, private: true, dependencies: { express: '^4' } }))
    put(reposDir, `${base(repo)}/src/routes/index.ts`, expressRoutes(repo.slice(4), 'records'))
  }
  // Repos #13-#14: code-only (no routes, no handlers, no config): must still get >= 1 packed file.
  put(reposDir, `${base('yyy-batch-math')}/package.json`, JSON.stringify({ name: 'yyy-batch-math', private: true }))
  put(reposDir, `${base('yyy-batch-math')}/src/index.ts`, 'export function scale(n: number): number { return n * 2 }\n')
  put(reposDir, `${base('yyy-batch-math')}/src/helpers.ts`, 'export const clamp = (n: number, lo: number, hi: number): number => Math.min(hi, Math.max(lo, n))\n')
  put(reposDir, `${base('yyy-cron-tick')}/package.json`, JSON.stringify({ name: 'yyy-cron-tick', private: true }))
  put(reposDir, `${base('yyy-cron-tick')}/src/index.ts`, 'export const tick = (): number => Date.now()\n')
  // Repo #15 (alphabetically LAST): the authenticated Next.js app behind `auth`.
  const portal = base('zzz-learning-portal')
  put(reposDir, `${portal}/package.json`, JSON.stringify({ name: 'zzz-learning-portal', private: true, dependencies: { next: '^15' } }))
  put(reposDir, `${portal}/vercel.json`, JSON.stringify({ env: { NEXT_PUBLIC_APP_URL: origins.auth } }))
  put(reposDir, `${portal}/lib/session.ts`, [
    `export async function getSession(req: Request): Promise<{ userId: string } | null> {`,
    `  const sid = req.headers.get('cookie')?.match(/${SESSION_COOKIE}=([^;]+)/)?.[1]`,
    `  return sid ? { userId: sid } : null`,
    `}`,
    '',
  ].join('\n'))
  put(reposDir, `${portal}/app/api/me/route.ts`, [
    `import { getSession } from '../../../lib/session'`,
    `export async function GET(req: Request) {`,
    `  const session = await getSession(req)`,
    `  if (!session) return new Response(null, { status: 401 })`,
    `  return Response.json({ id: session.userId })`,
    `}`,
    '',
  ].join('\n'))
  put(reposDir, `${portal}/app/api/submissions/[id]/route.ts`, [
    `import { getSession } from '../../../../lib/session'`,
    `import { db } from '../../../../lib/db'`,
    `export async function GET(req: Request, { params }: { params: { id: string } }) {`,
    `  const session = await getSession(req)`,
    `  if (!session) return new Response(null, { status: 401 })`,
    `  // Loads by id only: no owner check against session.userId.`,
    `  return Response.json(await db.submission.findUnique({ where: { id: params.id } }))`,
    `}`,
    '',
  ].join('\n'))
  put(reposDir, `${portal}/lib/db.ts`, `export const db: any = globalThis.__db\n`)
  put(reposDir, `${portal}/app/dashboard/page.tsx`, `export default function Dashboard() { return <main>Dashboard</main> }\n`)
}

// ---------------------------------------------------------------------------------------------
// Deterministic Responses-API mock model
// ---------------------------------------------------------------------------------------------

interface MockTurn { reasoning: string; text: string; calls: Array<{ name: string; arguments: Json }> }
interface MockRequest { kind: 'wb_plan' | 'world_seeder' | 'investigator' | 'other'; key: string; step: number; system: string; input: string }
interface MockModel { baseUrl: string; requests: MockRequest[]; close(): Promise<void> }

function textOf(value: unknown): string {
  return typeof value === 'string' ? value : JSON.stringify(value ?? '')
}

/** System prompt as the model sees it: Responses `instructions` plus any system/developer input items. */
function systemPromptOf(body: Json): string {
  const parts = typeof body.instructions === 'string' ? [body.instructions] : []
  for (const item of Array.isArray(body.input) ? body.input as Json[] : []) {
    if (item.role !== 'system' && item.role !== 'developer') continue
    if (typeof item.content === 'string') parts.push(item.content)
    else if (Array.isArray(item.content)) for (const c of item.content as Json[]) if (typeof c.text === 'string') parts.push(c.text)
  }
  return parts.join('\n')
}

async function startMockModel(script: (req: MockRequest) => MockTurn): Promise<MockModel> {
  const requests: MockRequest[] = []
  const steps = new Map<string, number>()
  const server = createHttpServer((req, res) => {
    void readBody(req).then(raw => {
      let body: Json = {}
      try { body = JSON.parse(raw) as Json } catch { /* malformed -> empty */ }
      const tools = JSON.stringify(body.tools ?? [])
      const system = systemPromptOf(body)
      const input = textOf(body.input)
      const key = String(body.prompt_cache_key ?? '') || system
      // One-shot planner turns (including the JSON repair turn) belong to the `asset_whitebox_planner` session.
      // The default-ON Stage 0.5 Flash world seeder (KOVO_V11_WORLD_BUILDER) also offers http_send; keep its session apart from investigators.
      const kind: MockRequest['kind'] = tools.includes(PLANNER_TOOL) || key.includes(':asset_whitebox_plan') ? 'wb_plan' : system.includes('Stage 0.5 World Seeder') ? 'world_seeder' : tools.includes('"http_send"') ? 'investigator' : 'other'
      const step = steps.get(key) ?? 0
      steps.set(key, step + 1)
      const mreq: MockRequest = { kind, key, step, system, input }
      requests.push(mreq)
      const turn = script(mreq)
      const seq = requests.length
      const items: Json[] = [
        { id: `rs_${seq}`, type: 'reasoning', summary: [{ type: 'summary_text', text: turn.reasoning }] },
        { id: `msg_${seq}`, type: 'message', status: 'completed', role: 'assistant', content: [{ type: 'output_text', text: turn.text, annotations: [] }] },
        ...turn.calls.map((c, i) => ({ id: `fc_${seq}_${i}`, type: 'function_call', status: 'completed', call_id: `call_${seq}_${i}`, name: c.name, arguments: JSON.stringify(c.arguments) })),
      ]
      const usage = { input_tokens: 200, output_tokens: 60, total_tokens: 260, input_tokens_details: { cached_tokens: 0 }, output_tokens_details: { reasoning_tokens: 0 } }
      const response = { id: `resp_${seq}`, object: 'response', created_at: 0, status: 'completed', model: String(body.model ?? 'kovo-org-mock'), output: items, usage }
      if (body.stream !== true) return send(res, 200, 'application/json', JSON.stringify(response))
      res.writeHead(200, { 'content-type': 'text/event-stream; charset=utf-8', 'cache-control': 'no-cache' })
      const emit = (data: Json) => res.write(`event: ${String(data.type)}\ndata: ${JSON.stringify(data)}\n\n`)
      emit({ type: 'response.created', response: { ...response, status: 'in_progress', output: [] } })
      items.forEach((item, outputIndex) => {
        const id = String(item.id)
        if (item.type === 'reasoning') {
          emit({ type: 'response.output_item.added', output_index: outputIndex, item: { id, type: 'reasoning', summary: [] } })
          emit({ type: 'response.reasoning_summary_text.delta', item_id: id, output_index: outputIndex, summary_index: 0, delta: turn.reasoning })
          emit({ type: 'response.reasoning_summary_text.done', item_id: id, output_index: outputIndex, summary_index: 0, text: turn.reasoning })
        } else if (item.type === 'message') {
          emit({ type: 'response.output_item.added', output_index: outputIndex, item: { id, type: 'message', status: 'in_progress', role: 'assistant', content: [] } })
          emit({ type: 'response.content_part.added', item_id: id, output_index: outputIndex, content_index: 0, part: { type: 'output_text', text: '', annotations: [] } })
          emit({ type: 'response.output_text.delta', item_id: id, output_index: outputIndex, content_index: 0, delta: turn.text })
          emit({ type: 'response.output_text.done', item_id: id, output_index: outputIndex, content_index: 0, text: turn.text })
          emit({ type: 'response.content_part.done', item_id: id, output_index: outputIndex, content_index: 0, part: { type: 'output_text', text: turn.text, annotations: [] } })
        } else {
          emit({ type: 'response.output_item.added', output_index: outputIndex, item: { ...item, status: 'in_progress', arguments: '' } })
          emit({ type: 'response.function_call_arguments.delta', item_id: id, output_index: outputIndex, delta: String(item.arguments) })
          emit({ type: 'response.function_call_arguments.done', item_id: id, output_index: outputIndex, name: item.name, arguments: item.arguments })
        }
        emit({ type: 'response.output_item.done', output_index: outputIndex, item })
      })
      emit({ type: 'response.completed', response })
      res.end('data: [DONE]\n\n')
    }, () => send(res, 400, 'application/json', '{"error":"bad request"}'))
  })
  const url = await listen(server)
  return { baseUrl: `${url}/v1`, requests, close: () => closeHttp(server) }
}

// ---------------------------------------------------------------------------------------------
// Store helpers
// ---------------------------------------------------------------------------------------------

type EventRow = { kind: string; message: string; detail: Json }
function runEvents(storage: Store, runId: string): EventRow[] {
  const rows = storage.client.prepare('SELECT kind, message, detail FROM events WHERE run_id = ? ORDER BY id ASC').all(runId) as Array<{ kind: string; message: string; detail: string | null }>
  return rows.map(r => ({ kind: r.kind, message: r.message, detail: r.detail ? JSON.parse(r.detail) as Json : {} }))
}

async function waitForTerminal(storage: Store, runId: string, timeoutMs: number): Promise<ReturnType<Store['run']>> {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    const cur = storage.run(runId)
    if (['complete', 'failed', 'stopped', 'budget_paused'].includes(cur.status)) return cur
    await delay(25)
  }
  return storage.run(runId)
}

/** Handles that must not survive teardown (servers/sockets/child processes); timers are compared by count. */
const HANDLE_TYPES = new Set(['TCPServerWrap', 'TCPSocketWrap', 'TCPWRAP', 'PipeWrap', 'ProcessWrap', 'TTYWrap'])
function liveHandles(): Map<string, number> {
  const out = new Map<string, number>()
  for (const r of process.getActiveResourcesInfo()) if (HANDLE_TYPES.has(r) || r === 'Timeout') out.set(r, (out.get(r) ?? 0) + 1)
  return out
}

// ---------------------------------------------------------------------------------------------
// 1. Org-scale white-box + authenticated multi-origin run
// ---------------------------------------------------------------------------------------------

test('org-scale white-box + authenticated multi-origin v9 run: Phase-0 first, fair-share multi-repo, local persona/header policy, durable transcript', { timeout: 60_000 }, async t => {
  const wallStart = Date.now()
  assert.ok(AUTONOMOUS_GOAL.length > 0, 'built-in Autonomous Scan goal preset must exist')
  const baselineHandles = liveHandles()
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-org-wb-'))
  const restoreEnv = applyEnv({
    KOVO_DATA_DIR: dataDir, KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1',
    KOVO_V9_ENGINE: undefined, // default-ON
    // Pins the classic flow: the inline multi-repo wb_plan planner only runs with the Lead Market OFF (v11 hunters mode is $0-LLM).
    KOVO_V10_LEAD_MARKET: '0',
    KOVO_V9_HTTP_TIMEOUT_MS: '1000', KOVO_V9_MAX_CONSECUTIVE_TIMEOUTS: '2',
    // Phase-0 dead-host detection pays 3 sequential probe timeouts on the tarpit; 1s keeps it ~3s instead of 24s. (1s is
    // also the broker's per-request floor: a lower value is silently raised to 1s on the wire.)
    KOVO_PHASE0_REQUEST_TIMEOUT_MS: String(PHASE0_REQUEST_TIMEOUT_MS),
    // 2-wide Phase-0 origin pool + persona origin listed LAST among seeds: correct prioritization runs [auth, api] first
    // and only reaches the tarpit after api finishes, so persona-origin-first ordering is observable on the wire.
    KOVO_PHASE0_ORIGIN_CONCURRENCY: '2',
    KOVO_OFFLINE: undefined, KOVO_NETWORK_FIXTURE: undefined, KOVO_LLM_CASSETTE_PLAYBACK: undefined, KOVO_LLM_CASSETTE_RECORD: undefined,
  })
  const tokenA = `sess-a-${randomUUID()}`, tokenB = `sess-b-${randomUUID()}`
  const org = await startOrg(new Map([[tokenA, 'user-a'], [tokenB, 'user-b']]))
  const { auth, api, tarpit, edge } = org

  let investigatorScripted = false
  // wb_plan chunk faults (Cycle 3 chunk-4 class): the FIRST planner chunk request answers with markdown-fenced,
  // prose-wrapped JSON text (no tool call) and the SECOND with malformed non-JSON prose. The repair turn is recognised by
  // carrying that malformed reply back (provider cache keys are truncated, so chunks are told apart by arrival order).
  const MALFORMED_MARKER = 'wb-malformed-7c1e'
  const wbFaults: Array<'fenced' | 'malformed'> = []
  let wbRepairTurns = 0
  const wbHypothesis = {
    title: 'Submission cross-user read', priority: 90, invariant: 'tenant_isolation', routes: ['GET /api/submissions/:id'],
    steps: [`1. as user-a call GET ${auth}/api/submissions/1`, `2. as user-b call GET ${auth}/api/submissions/1 and compare owner`],
    sourceFiles: [`${ORG}/zzz-learning-portal/app/api/submissions/[id]/route.ts:7`],
  }
  const mock = await startMockModel(req => {
    if (req.kind === 'wb_plan') {
      const isRepair = req.input.includes(MALFORMED_MARKER)
      if (isRepair) wbRepairTurns += 1
      const fault = isRepair || wbFaults.length >= 2 ? undefined : wbFaults.length === 0 ? 'fenced' : 'malformed'
      if (fault) wbFaults.push(fault)
      if (fault === 'fenced') {
        return { reasoning: 'Chunk reviewed.', text: `Here are the hypotheses for this chunk:\n\`\`\`json\n${JSON.stringify({ hypotheses: [wbHypothesis] }, null, 2)}\n\`\`\`\nLet me know if you need more [details].`, calls: [] }
      }
      if (fault === 'malformed') {
        return { reasoning: 'Chunk reviewed.', text: `Hypotheses (${MALFORMED_MARKER}): title Submission cross-user read, route GET /api/submissions/:id (owner check missing`, calls: [] }
      }
      return {
        reasoning: 'Packed multi-repo source: the learning portal loads submissions by id without an owner check.',
        text: 'Submitting white-box hypotheses.',
        calls: [{ name: PLANNER_TOOL, arguments: { hypotheses: [wbHypothesis] } }],
      }
    }
    if (req.kind === 'investigator' && req.step === 0 && !investigatorScripted) {
      investigatorScripted = true
      return {
        reasoning: 'Baseline the persona-scoped portal routes, the anonymous API host, then confirm the policy guard rails.',
        text: 'Control probes: user-a and user-b on the portal, anon on the API host.',
        calls: [
          { name: 'http_send', arguments: { principalId: 'user-a', origin: auth, method: 'GET', path: '/api/me' } },
          { name: 'http_send', arguments: { principalId: 'user-b', origin: auth, method: 'GET', path: '/api/submissions/1' } },
          { name: 'http_send', arguments: { principalId: 'anon', origin: api, method: 'GET', path: '/api/v1/items' } },
          // Intentional policy violations: both must be rejected locally with actionable codes and zero wire bytes.
          { name: 'http_send', arguments: { principalId: 'user-a', origin: api, method: 'GET', path: '/api/v1/health' } },
          { name: 'http_send', arguments: { principalId: 'anon', origin: auth, method: 'GET', path: '/dashboard', headers: { Cookie: `${SESSION_COOKIE}=forged-by-model` } } },
          { name: 'http_send', arguments: { principalId: 'anon', origin: tarpit, method: 'GET', path: '/status' } },
        ],
      }
    }
    if (req.kind === 'world_seeder') return { reasoning: 'No setup state to seed in this fixture.', text: 'Seeding settled.', calls: [{ name: 'complete', arguments: { summary: '{"tenants":[],"objects":[],"credentials":[]}' } }] }
    if (req.kind === 'investigator') return { reasoning: 'No differential signal remains on this asset.', text: 'Asset settled.', calls: [{ name: 'complete', arguments: { summary: 'org sweep settled' } }] }
    return { reasoning: 'Not a v9 investigator request.', text: '{}', calls: [] }
  })

  let storage: Store | null = new Store(dataDir)
  let runtime: ReturnType<typeof getAppRuntime> | null = getAppRuntime({ dataDir, store: storage })
  let execution: Execution | null = null
  let phase0Browser: { close(): Promise<void> } | undefined
  let tornDown = false
  const teardown = async (): Promise<void> => {
    if (tornDown) return
    tornDown = true
    if (execution) await stopExecution(execution as never).catch(() => undefined)
    execution = null
    await phase0Browser?.close().catch(() => undefined)
    if (runtime) await runtime.dispose({ timeoutMs: 2_000 }).catch(() => undefined)
    runtime = null
    if (storage) try { storage.close() } catch { /* already closed */ }
    storage = null
    await mock.close().catch(() => undefined)
    await org.close().catch(() => undefined)
    restoreEnv()
    if (!process.env.KOVO_ORG_E2E_KEEP_DIR) rmSync(dataDir, { recursive: true, force: true })
  }
  t.after(teardown)

  await saveModelProfile({
    name: 'Org-WB-Mock', endpoint: mock.baseUrl, model: 'kovo-org-mock', protocol: 'responses',
    key: `sk-org-${randomUUID().replace(/-/g, '')}`, priority: 100, enabled: true,
    contextWindow: 128_000, maxTokens: 4096, thinkingLevel: 'medium', roleAffinity: 'tactical',
    inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0,
  }, storage, { skipConnectionCheck: true })

  // Project + partial-allowlist cookie personas + 15 mounted repos + approved scope (operator path, real Store).
  const project = storage.createProject({ requestId: randomUUID(), name: `${ORG}-${randomUUID().slice(0, 6)}`, seeds: [api, tarpit, edge, auth], environment: 'local-lab' } as Parameters<Store['createProject']>[0])
  const personaIds = [['user-a', tokenA], ['user-b', tokenB]].map(([handle, token]) => createProjectPersona(storage!, {
    requestId: randomUUID(), projectId: project.id, handle: handle!, roleLabel: 'member', originAllowlist: [auth],
    authKind: 'cookie', headerName: 'Cookie', secret: `${SESSION_COOKIE}=${token}`, canaryMarkers: [],
  } as Parameters<typeof createProjectPersona>[1]).id)
  const reposDir = join(dataDir, 'repos', project.id)
  buildOrgRepos(reposDir, { auth, api })
  const created = storage.createRun({
    requestId: randomUUID(), projectId: project.id, goal: AUTONOMOUS_GOAL, sourceMode: 'public', capabilityTier: 2,
    // $25 org run at the product-default worker concurrency: the startup scaler (15 repos) must raise it above 6.
    approvalPolicy: 'auto_review', approvedPersonaIds: personaIds, budgetUsd: 25, budgetRequests: 400, maxRpsPerOrigin: 20,
    workerConcurrency: defaultWorkerConcurrency, workerMaxTurns: 40, multiTrialEnabled: true,
  } as unknown as Parameters<Store['createRun']>[0])
  const runId = created.id
  storage.command({ requestId: randomUUID(), runId, action: 'discover', consent: true })
  storage.command({
    requestId: randomUUID(), runId, action: 'scope', expectedScopeRevision: 0, consent: true, approvedPersonaIds: personaIds,
    assetIds: storage.runDetail(runId).run.candidates.map(c => c.id),
  })

  const before = storage.run(runId)
  // Fixture precondition (deterministic origin order): the anonymous API host is the primary origin and the persona origin
  // is last, so the org's unattributed monorepo routes never land on the persona origin's matrix sweep.
  assert.deepEqual([...new Set(before.candidates.filter(c => before.approved.includes(c.id)).map(c => c.origin))], [api, tarpit, edge, auth], 'approved origins follow the pinned ascending-port order')
  assert.equal(new Set(before.candidates.filter(c => before.approved.includes(c.id)).map(c => c.origin)).size, 4, '4 approved origins')
  assert.equal(before.approvedPersonaIds.length, 2)
  assert.equal(runLabel(before.goal, before.label), 'Autonomous Scan', 'built-in Autonomous Scan goal renders as a concise run title')
  const personaRows = storage.runDetail(runId).personas
  for (const p of personaRows) assert.deepEqual(p.originAllowlist, [auth], `${p.handle} is allowlisted ONLY on the auth origin`)

  // Observe (never alter) run-phase writes so the investigation -> complete transition is asserted deterministically.
  const phases: string[] = []
  const updateRun = storage.updateRun.bind(storage)
  storage.updateRun = ((id: string, patch: Parameters<Store['updateRun']>[1]) => {
    if (id === runId && typeof patch?.phase === 'string') phases.push(patch.phase)
    return updateRun(id, patch)
  }) as Store['updateRun']

  const runStart = Date.now()
  execution = new Execution(storage, { backend: createStubWorkerBackend(), deterministicSweep: false, runtime })
  phase0Browser = (execution as unknown as { browser?: { close(): Promise<void> } }).browser
  execution.start()
  if (process.env.KOVO_ORG_E2E_KEEP_DIR) t.diagnostic(`dataDir=${dataDir}`)
  // 45s (was 22s): Phase-0 SPA crawl (24 pages) takes ~14.5s under 24-worker worker-gate CPU load; generous headroom so it never flakes.
  const finalRun = await waitForTerminal(storage, runId, 45_000)
  if (process.env.KOVO_ORG_E2E_TRACE) {
    const rows = storage.client.prepare('SELECT created_at AS t, kind, message FROM events WHERE run_id = ? ORDER BY id ASC').all(runId) as Array<{ t: number; kind: string; message: string }>
    for (const r of rows) t.diagnostic(`+${r.t - runStart}ms ${r.kind} ${r.message.slice(0, 140)}`)
    for (const r of mock.requests) t.diagnostic(`model ${r.kind} step=${r.step} key=${r.key.slice(0, 160)}${r.kind === 'other' ? ` system=${r.system.slice(0, 90).replace(/\s+/g, ' ')}` : ''}`)
    t.diagnostic(`tarpit first contact +${(org.hits.tarpitFirstAt ?? NaN) - runStart}ms, connections=${org.hits.tarpit}`)
    for (const [name, list] of [['auth', org.hits.auth], ['api', org.hits.api], ['edge', org.hits.edge]] as const) for (const h of list) t.diagnostic(`hit +${h.at - runStart}ms ${name} ${h.method} ${h.path.slice(0, 60)} user=${h.user ?? '-'}`)
  }
  const runMs = Date.now() - runStart
  await stopExecution(execution as never)
  execution = null

  const events = runEvents(storage, runId)
  const kinds = events.map(e => e.kind)
  const byKind = (kind: string) => events.filter(e => e.kind === kind)
  const evTime = (kind: string): number => (storage!.client.prepare('SELECT MIN(created_at) AS t FROM events WHERE run_id = ? AND kind = ?').get(runId, kind) as { t: number | null }).t ?? NaN
  t.diagnostic(`run ${finalRun.status} in ${runMs}ms; model requests=${mock.requests.length} (${['wb_plan', 'world_seeder', 'investigator', 'other'].map(k => `${k}=${mock.requests.filter(r => r.kind === k).length}`).join(' ')}); phase0=${evTime('phase0.completed') - runStart}ms`)
  assert.equal(finalRun.status, 'complete', `run must complete, got ${finalRun.status}`)
  const completed = byKind('v9.option7.completed')[0]
  assert.ok(completed, `v9 Option 7 must run (default ON); events=${[...new Set(kinds)].join(',')}`)

  // (1) Phase-0 ran before v9 even though 15 GitHub repos are mounted, and crawled the persona origin.
  assert.ok(finalRun.phase0CompletedAt != null, 'phase0CompletedAt must be set on a white-box + authenticated scan')
  assert.ok(evTime('phase0.completed') < evTime('v9.option7.completed'), 'Phase-0 must complete before the v9 engine finishes')
  const authEndpoints = storage.listEndpoints(runId, { limit: 500 }).filter(e => e.origin === auth && e.source !== 'surface_probe')
  t.diagnostic(`auth endpoints: ${authEndpoints.map(e => `${e.method} ${e.pathTemplate} [${e.source}]`).join(', ')}`)
  assert.ok(new Set(authEndpoints.map(e => `${e.method} ${e.pathTemplate}`)).size >= 2, 'Phase-0 must map >= 2 real endpoints on the persona origin')
  const phase0DoneAt = evTime('phase0.completed')
  const phase0AuthHits = org.hits.auth.filter(h => h.at <= phase0DoneAt)
  assert.ok(phase0AuthHits.some(h => h.path === '/courses'), 'Phase-0 must crawl /courses linked from the auth landing page')
  assert.ok(phase0AuthHits.some(h => h.user !== null), 'Phase-0 must crawl the persona origin WITH a persona session (authenticated discovery)')
  // Persona-allowlisted origin first: it is in the first wave of the 2-wide Phase-0 pool even though it is the LAST seed, so a
  // hanging host can never delay it. (Seeds share one rank, so the co-starter is api, tarpit or edge; a regression queues auth
  // behind a seed and starts it only after that seed finishes or is declared dead, >= 3 x the Phase-0 request timeout later.)
  const firstAuthAt = Math.min(...phase0AuthHits.map(h => h.at))
  assert.ok(org.hits.tarpitFirstAt !== null, 'Phase-0 must still reach the tarpit')
  const firstOtherAt = Math.min(org.hits.tarpitFirstAt!, ...org.hits.api.map(h => h.at), ...org.hits.edge.map(h => h.at))
  assert.ok(firstAuthAt <= firstOtherAt + 750, `persona origin must start in Phase-0's first wave (auth +${firstAuthAt - runStart}ms, first other origin +${firstOtherAt - runStart}ms)`)
  assert.ok(byKind('host.quarantined').some(e => String(e.detail.origin ?? '').startsWith(tarpit)), 'tarpit must be quarantined')
  assert.ok(!byKind('host.quarantined').some(e => [auth, api].some(o => String(e.detail.origin ?? '').startsWith(o))), 'healthy origins are never quarantined')
  // Tarpit physics: every Phase-0 connection is torn down by the client at ~KOVO_PHASE0_REQUEST_TIMEOUT_MS (never left
  // hanging, never waits out the 8s default), and dead-host detection stops dialing after a bounded few attempts.
  const phase0Tarpit = org.hits.tarpitConns.filter(c => c.openAt <= phase0DoneAt)
  const holds = phase0Tarpit.map(c => (c.closeAt ?? Number.POSITIVE_INFINITY) - c.openAt)
  t.diagnostic(`tarpit phase0 connections=${phase0Tarpit.length} hold(ms)=${holds.join(',')}`)
  assert.ok(phase0Tarpit.length >= 1 && phase0Tarpit.length <= 6, `Phase-0 dead-host detection must stop dialing the tarpit quickly, got ${phase0Tarpit.length} connection(s)`)
  // The teardown ceiling separates "client timeout fired" from "waited out the 8s default" with jitter headroom: under
  // 24-way CPU contention timer + socket-close latency stretched a 1s teardown to ~2.15s, while a regression that drops
  // the configured timeout holds each connection >= PHASE0_DEFAULT_REQUEST_TIMEOUT_MS (or until the tarpit is closed).
  for (const hold of holds) assert.ok(hold < TARPIT_TEARDOWN_CEILING_MS, `tarpit connection must be torn down by the ${PHASE0_REQUEST_TIMEOUT_MS}ms Phase-0 timeout (< ${TARPIT_TEARDOWN_CEILING_MS}ms, well under the ${PHASE0_DEFAULT_REQUEST_TIMEOUT_MS}ms default), held ${hold}ms`)
  assert.ok(Math.max(...holds) >= PHASE0_REQUEST_TIMEOUT_MS * 0.75, `the Phase-0 request timeout (not an instant reset) ends tarpit probes: ${holds.join(',')}`)

  // Edge-401 wall host: Phase-0 fingerprints the uniform edge-protection wall after 3 distinct anonymous paths, quarantines
  // it in the same pass (no stall, no dead-host misdiagnosis), and nothing ever probes it again or sends it credentials.
  const edgeProtected = byKind('phase0.edge_protected').filter(e => e.detail.origin === edge)
  assert.equal(edgeProtected.length, 1, `edge-wall host must be quarantined exactly once by Phase-0: ${[...new Set(kinds)].filter(k => k.startsWith('phase0.')).join(',')}`)
  assert.ok(Number(edgeProtected[0]!.detail.probesObserved) >= 3 && Number(edgeProtected[0]!.detail.requestsUsed) <= 6, `edge wall detected within a bounded probe budget: ${JSON.stringify({ probes: edgeProtected[0]!.detail.probesObserved, used: edgeProtected[0]!.detail.requestsUsed })}`)
  assert.equal(edgeProtected[0]!.detail.status, 401)
  const edgeFirstAt = Math.min(...org.hits.edge.map(h => h.at))
  assert.ok(evTime('phase0.edge_protected') - edgeFirstAt < 2_000, `edge wall quarantined promptly (${evTime('phase0.edge_protected') - edgeFirstAt}ms after first probe)`)
  assert.ok(org.hits.edge.length <= 6, `edge-wall host must not be hammered: ${org.hits.edge.length} hit(s)`)
  assert.deepEqual(org.hits.edge.filter(h => h.at > phase0DoneAt).map(h => h.path), [], 'a quarantined edge-wall host is never probed after Phase-0')
  assert.ok(!org.hits.edge.some(h => h.cookie || h.user !== null), 'persona credentials never reach the edge-wall host')
  assert.ok(!byKind('host.quarantined').some(e => String(e.detail.origin ?? '').startsWith(edge) && /dead_host|timeout/i.test(e.message)), 'an edge auth wall is never misdiagnosed as a dead host')

  // (2) Multi-repo white-box: the alphabetically LAST repo is packed despite 450 files in repo #1; per-repo service keys.
  assert.equal(completed.detail.repoDirResolved, true, 'v9 must resolve the multi-repo workspace')
  const wbRequests = mock.requests.filter(r => r.kind === 'wb_plan')
  assert.ok(wbRequests.length >= 1, 'the white-box planner must call the model')
  const wbPrompts = wbRequests.map(r => r.input).join('\n')
  const wbEvent = byKind('v9.option7.wb_plan')[0]
  assert.ok(wbEvent, 'v9.option7.wb_plan telemetry event')
  const packed = ((wbEvent.detail.chunkResults ?? []) as Array<{ files?: string[] }>).flatMap(c => c.files ?? [])
  const packedPerRepo = new Map<string, number>(REPOS.map(repo => [repo, packed.filter(f => f.startsWith(`${ORG}/${repo}/`)).length]))
  t.diagnostic(`wb_plan packed ${packed.length} file(s): ${[...packedPerRepo].map(([r, n]) => `${r}=${n}`).join(' ')}`)
  assert.ok(wbPrompts.includes(`${ORG}/zzz-learning-portal/app/api/submissions`), 'wb_plan must pack source from repo #4 (zzz-learning-portal)')
  assert.ok(packedPerRepo.get('zzz-learning-portal')! >= 2, 'packing must not starve the alphabetically last repo')
  for (const [repo, n] of packedPerRepo) assert.ok(n >= 1, `15/15: repo ${repo} must get >= 1 packed file (code-only repos included)`)
  for (const repo of CODE_ONLY_REPOS) assert.ok(packed.includes(`${ORG}/${repo}/src/index.ts`), `code-only repo ${repo} packs its entry file`)
  assert.equal(Number(wbEvent.detail.reposDetected ?? REPOS.length), REPOS.length, '15 repos detected')
  // Fenced / noisy / malformed chunk resilience: the org source spans several chunks, one answered with fenced prose-wrapped
  // JSON and one with malformed prose; both recover (the malformed one via exactly ONE repair turn), zero parse failures.
  const chunkResults = (wbEvent.detail.chunkResults ?? []) as Array<{ chunkIndex: number; status: string; repairAttempted?: boolean; hypothesesCount?: number; error?: string }>
  t.diagnostic(`wb_plan chunks: ${chunkResults.map(c => `#${c.chunkIndex}=${c.status}${c.repairAttempted ? '+repair' : ''}(${c.hypothesesCount ?? 0})`).join(' ')}; faults=${wbFaults.join(',')} repairTurns=${wbRepairTurns}`)
  assert.ok(chunkResults.length >= 2, `org source must span >= 2 wb_plan chunks, got ${chunkResults.length}`)
  assert.deepEqual(wbFaults, ['fenced', 'malformed'], 'both chunk faults were injected')
  for (const c of chunkResults) assert.equal(c.status, 'ok', `chunk ${c.chunkIndex} must recover cleanly: ${c.status} ${c.error ?? ''}`)
  for (const c of chunkResults) assert.ok((c.hypothesesCount ?? 0) >= 1, `chunk ${c.chunkIndex} yields its hypothesis`)
  assert.equal(chunkResults.filter(c => c.repairAttempted).length, 1, 'exactly the malformed chunk pays ONE repair turn; the fenced chunk parses without repair')
  assert.equal(wbRepairTurns, 1, 'exactly one repair turn (for the malformed chunk), never a loop')
  assert.equal(wbRequests.length, chunkResults.length + 1, 'one model call per chunk plus the single repair turn')
  assert.equal(Number(wbEvent.detail.parseFailures ?? 0), 0, 'zero wb_plan parse failures')
  // Signal-first round-robin: every repo's route files are dealt before repo #1's surplus fills the remaining budget.
  for (const route of ['app/api/me/route.ts', 'app/api/submissions/[id]/route.ts']) {
    assert.ok(packed.includes(`${ORG}/zzz-learning-portal/${route}`), `repo #4 route file ${route} must be packed despite 450 files in repo #1`)
  }
  for (const [repo, n] of packedPerRepo) if (n > 0) assert.ok(wbPrompts.includes(`service:${repo}`), `packed repo ${repo} keeps its own service key`)
  assert.ok(!wbPrompts.includes(`service:${ORG}`), 'service keys must never collapse into service:<org>')
  assert.ok(Number(completed.detail.codeAuditHypotheses) >= 1, 'the planned white-box hypothesis reaches the engine')

  // (3) Persona originAllowlist reaches the system prompt; policy violations are local, actionable, and never loop.
  const investigator = mock.requests.filter(r => r.kind === 'investigator')
  assert.ok(investigator.length >= 1, 'v9 investigator turns must hit the model')
  for (const handle of ['user-a', 'user-b']) {
    assert.ok(investigator[0]!.system.includes(`${handle}: role=`) && investigator[0]!.system.includes(`valid ONLY on: ${auth}; use principalId="anon" for all other origins`),
      `system prompt must render ${handle}'s exact originAllowlist`)
  }
  const v9Worker = storage.workerList(runId).find(w => w.title === V9_WORKER_TITLE)
  assert.ok(v9Worker, 'v9 engine worker assignment exists')
  const deniedEvents = byKind('broker.denied')
  const v9Denied = deniedEvents.filter(e => e.detail.assignmentId === v9Worker.id)
  const otherDenied = deniedEvents.filter(e => e.detail.assignmentId !== v9Worker.id)
  t.diagnostic(`broker.denied: v9=${v9Denied.length} other=${otherDenied.length} reasons=${[...new Set(deniedEvents.map(e => String(e.detail.reason).slice(0, 60)))].join(' | ') || 'none'}`)
  assert.ok(v9Denied.length <= 2, `v9 leg broker.denied must stay <= 2 (dogfood death spiral was 331), got ${v9Denied.length}`)
  assert.equal(deniedEvents.filter(e => /originAllowlist|origin_not_in_persona_allowlist/i.test(`${String(e.detail.reason)} ${e.message}`)).length, 0, 'zero persona-allowlist broker denials run-wide')
  // Known, bounded Phase-0 class: safe-template probes whose encoded dot-segment paths the broker's static path
  // admission always rejects. Any OTHER denial class outside the v9 leg is a new regression.
  for (const e of otherDenied) assert.match(String(e.detail.reason), /ambiguous dot-segment/, `unexpected non-v9 broker denial: ${String(e.detail.reason)}`)
  assert.ok(Number(completed.detail.policyDenials) >= 2, `both policy violations are counted locally: ${String(completed.detail.policyDenials)}`)
  assert.ok(!/global turn cap/.test(String(completed.detail.wave2SkippedReason ?? '')), `policy-only turns must not starve Wave 2: ${String(completed.detail.wave2SkippedReason)}`)
  assert.ok(!org.hits.api.some(h => h.cookie || h.user !== null), 'persona credentials never reach the off-allowlist API host')
  assert.ok(!org.hits.auth.some(h => h.path === '/dashboard' && h.user === null && h.cookie), 'the model-forged Cookie header never reaches the wire')

  // Authenticated probes succeed; multi-origin coverage is recorded per origin.
  const exchanges = storage.client.prepare('SELECT origin, method, path_and_query AS path, status, persona_handle AS persona, assignment_id AS aid FROM broker_exchanges WHERE run_id = ?')
    .all(runId) as Array<{ origin: string; method: string; path: string; status: number; persona: string | null; aid: string }>
  const v9Ex = exchanges.filter(x => x.aid === v9Worker.id)
  t.diagnostic(`v9 exchanges: ${v9Ex.map(x => `${x.method} ${x.origin === auth ? 'auth' : x.origin === api ? 'api' : x.origin}${x.path} as=${x.persona ?? 'null'} -> ${x.status}`).join(' | ')}`)
  assert.ok(v9Ex.some(x => x.origin === auth && x.path === '/api/me' && x.persona === 'user-a' && x.status === 200), 'user-a reads /api/me (200) through the broker')
  assert.ok(v9Ex.some(x => x.origin === auth && x.path === '/api/submissions/1' && x.persona === 'user-b' && x.status === 200), 'user-b reads a submission (200)')
  assert.ok(v9Ex.some(x => x.origin === api && x.path === '/api/v1/items' && (x.persona === null || x.persona === 'anon') && x.status === 200), 'anon reads the API host (200)')
  assert.ok(org.hits.auth.some(h => h.path === '/api/me' && h.user === 'user-a'), 'the broker injected user-a\'s stored session cookie')
  const coverage = new Map<string, string>()
  for (const f of storage.client.prepare('SELECT origin, data FROM facts WHERE run_id = ?').all(runId) as Array<{ origin: string; data: string | null }>) {
    const d = f.data ? JSON.parse(f.data) as Json : {}
    if (typeof d.v9OriginStatus === 'string') coverage.set(f.origin, d.v9OriginStatus)
  }
  t.diagnostic(`v9 coverage: ${[...coverage].map(([o, s]) => `${o}=${s}`).join(' ')}`)
  assert.equal(coverage.get(auth), 'probed')
  assert.equal(coverage.get(api), 'probed')
  assert.equal(coverage.get(tarpit), 'quarantined')

  // (4) Workflow: origin-named sweep cards, investigation phase, durable transcript on disk.
  const workers = storage.workerList(runId)
  const sweepCards = workers.filter(w => w.title.startsWith('Option 7 v9') && w.id !== v9Worker.id)
  const originOfAsset = new Map(finalRun.candidates.map(c => [c.id, c.origin]))
  const cardFor = (origin: string) => [v9Worker, ...sweepCards].find(w => originOfAsset.get(w.assetId ?? '') === origin)
  t.diagnostic(`workers: ${workers.map(w => `${w.title}[${w.status},turns=${w.turnsUsed}]`).join(' | ')}`)
  assert.ok(sweepCards.length >= 2, 'every non-primary probed origin gets its own sweep card')
  for (const w of sweepCards) assert.equal(w.title, `Option 7 v9 · ${new URL(originOfAsset.get(w.assetId ?? '') ?? 'http://invalid').hostname}`, 'sweep card is titled by its origin hostname')
  assert.ok(!workers.some(w => w.title === 'Option 7 v9 Origin Sweep'), 'never the generic sweep title')
  for (const origin of [auth, api, tarpit]) assert.ok(cardFor(origin), `Workflow card exists for ${origin}`)
  // The primary approved asset reuses the engine card (status = engine outcome); every other origin's own card reflects its coverage.
  if (cardFor(tarpit) !== v9Worker) assert.equal(cardFor(tarpit)!.status, 'failed', `the quarantined tarpit sweep card is failed, not complete: ${String(cardFor(tarpit)!.outcome)}`)
  if (cardFor(api) !== v9Worker) assert.equal(cardFor(api)!.status, 'complete')
  assert.ok(!workers.some(w => w.title === 'Option 7 v9 Origin Sweep'), 'never the generic sweep title')
  const invIdx = phases.indexOf('investigation'), doneIdx = phases.lastIndexOf('complete')
  assert.ok(invIdx >= 0 && doneIdx > invIdx, `run.phase must pass through investigation before complete: ${phases.join(' -> ')}`)
  assert.equal(finalRun.phase, 'complete')
  assert.ok(v9Worker.turnsUsed > 0, 'v9 worker must record turnsUsed')
  for (const w of workers.filter(x => x.turnsUsed > 0)) {
    assert.ok(existsSync(join(dataDir, 'agent-sessions', `${w.sessionId}.sqlite`)), `turnsUsed > 0 => durable transcript for ${w.title}`)
  }
  const session = readWorkerSession(storage, runId, v9Worker.id)
  assert.ok(session.turns.length > 0, 'durable transcript has entries')
  const sends = session.turns.flatMap(turn => turn.tools).filter(tool => tool.name === 'http_send')
  const errorCodes = sends.map(s => /"errorCode":"([A-Z_]+)"/.exec(s.resultPreview ?? '')?.[1]).filter(Boolean)
  t.diagnostic(`http_send error codes: ${errorCodes.join(',')}`)
  assert.ok(errorCodes.includes('ORIGIN_NOT_IN_PERSONA_ALLOWLIST'), 'off-allowlist persona send is rejected locally with ORIGIN_NOT_IN_PERSONA_ALLOWLIST')
  assert.ok(errorCodes.includes('HEADER_COOKIE_DIRECT'), 'caller Cookie header is rejected locally with HEADER_COOKIE_DIRECT')
  assert.ok(!errorCodes.includes('BROKER_DENIED'), 'policy rejections never collapse into a generic BROKER_DENIED')
  assert.ok(!events.some(e => e.message.includes(NO_TRANSCRIPT)), 'no run event may report a missing durable transcript')

  // (5) Org-scale budgets: a 4-host / 15-repo / $25 run resolves a workload-scaled wall clock (> the 10m base) and a
  // worker concurrency above the default 6, persisted once; on completion no board member is left `working` idle.
  const wallClock = byKind('run.wall_clock_budget')
  assert.equal(wallClock.length, 1, 'wall-clock budget is resolved and persisted exactly once per run')
  t.diagnostic(`wall clock ${String(wallClock[0]!.detail.maxDurationMs)}ms (${String(wallClock[0]!.detail.source)}; hosts=${String(wallClock[0]!.detail.approvedHosts)} repos=${String(wallClock[0]!.detail.mountedRepos)}); workerConcurrency=${storage.run(runId).workerConcurrency}`)
  assert.ok(Number(wallClock[0]!.detail.maxDurationMs) > 600_000, `scaled wall clock must exceed 600_000ms, got ${String(wallClock[0]!.detail.maxDurationMs)}`)
  assert.equal(wallClock[0]!.detail.source, 'scaled')
  assert.equal(Number(wallClock[0]!.detail.mountedRepos), REPOS.length, 'all 15 mounted repos count toward the wall clock')
  assert.ok(Number(wallClock[0]!.detail.approvedHosts) >= 4, 'every approved host counts toward the wall clock')
  const scaledConcurrency = byKind('run.worker_concurrency_scaled')
  assert.equal(scaledConcurrency.length, 1, 'worker concurrency is scaled exactly once per scope revision')
  assert.ok(Number(scaledConcurrency[0]!.detail.workerConcurrency) > defaultWorkerConcurrency, `workerConcurrency must scale above ${defaultWorkerConcurrency}: ${String(scaledConcurrency[0]!.detail.workerConcurrency)}`)
  assert.ok(storage.run(runId).workerConcurrency > defaultWorkerConcurrency, 'the scaled concurrency is the persisted authoritative value')
  const idleViolations = byKind('run.invariant_violation').filter(e => e.detail.code === 'working_board_member_idle')
  assert.deepEqual(idleViolations.map(e => e.message), [], 'zero working_board_member_idle violations during the run')
  const liveness = (run: Parameters<typeof checkRunLiveness>[0]['run']) => checkRunLiveness({
    run, assignments: storage!.workerList(runId), chainSteps: storage!.listChainSteps(runId, run.goalRevision),
    boardMembers: storage!.listBoardMembers(runId), approvalRequests: storage!.listApprovalRequests(runId), approvalLeases: storage!.listApprovalLeases(runId),
    activeAssignmentIds: new Set(), now: Date.now() + BOARD_MEMBER_IDLE_GRACE_MS + 1,
  })
  const settledRun = storage.run(runId)
  assert.deepEqual(liveness(settledRun).map(v => v.code), [], 'completed run passes every terminal liveness invariant')
  // Same roster evaluated as if the run were still live, past the in-flight grace and with no live handles: a member left
  // `working` after its assignment ended is exactly the Cycle 1-3 false-positive / leak class.
  assert.deepEqual(liveness({ ...settledRun, status: 'running', phase: 'investigation' }).filter(v => v.code === 'working_board_member_idle').map(v => v.message), [],
    'no board member is left working without a live assignment')

  // Clean teardown: no leaked servers/sockets/child processes/timers, bounded wall time.
  await teardown()
  await delay(50)
  const after = liveHandles()
  for (const [type, n] of after) {
    assert.ok(n <= (baselineHandles.get(type) ?? 0), `leaked ${type} handle(s) after teardown: ${n} > baseline ${baselineHandles.get(type) ?? 0}`)
  }
  const wallMs = Date.now() - wallStart
  t.diagnostic(`total wall ${wallMs}ms`)
  assert.ok(wallMs < 50_000, `org E2E run must stay < 50s, took ${wallMs}ms`)
})

// ---------------------------------------------------------------------------------------------
// 2. Scope Review + 3P classifier + Inventory approval + run title (public-DNS twin of the same org)
// ---------------------------------------------------------------------------------------------

test('scope review on the org: Vercel 1P / Clerk 3P classification, Inventory auto-approval, persona host pre-selection, run title', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-org-scope-'))
  const db = new Store(dir, { ftsMode: 'preview' })
  t.after(() => { try { db.close() } catch { /* closed */ } rmSync(dir, { recursive: true, force: true }) })

  const APEX = 'acme-org.example'
  const seed = `https://app.${APEX}`, status = `https://status.${APEX}`, learn = `https://learn.${APEX}`
  const clerkHost = `https://clerk.${APEX}`, accounts = `https://accounts.${APEX}`, apiHost = `https://api.${APEX}`

  // 3P classifier: numbered Vercel per-project DNS is first-party PaaS; Clerk (CNAME or flattened label) is third-party.
  const vercel = classifyThirdPartyCname(['05a3dddf27bd1086.vercel-dns-016.com'], `status.${APEX}`)
  assert.equal(vercel.thirdParty, false, 'numbered vercel-dns apex stays first-party')
  const clerkCname = classifyThirdPartyCname(['accounts.clerk.services'], `accounts.${APEX}`)
  assert.equal(clerkCname.thirdParty, true, 'accounts.clerk.services CNAME is third-party')
  assert.equal(classifyThirdPartyCname([], 'clerk.example.com').thirdParty, true, 'flattened clerk.<apex> is third-party')
  const clerkFlat = classifyThirdPartyCname([], `clerk.${APEX}`)
  assert.equal(clerkFlat.thirdParty, true)

  const project = db.createProject({ requestId: randomUUID(), name: 'Acme Org Scope', seeds: [seed], environment: 'public', includeSubdomains: false } as Parameters<Store['createProject']>[0])
  // Inventory -> Add host: first-party is auto-approved into defaultScope, third-party is not.
  const addHost = (origin: string, thirdParty: boolean) => db.addProjectAsset({ requestId: randomUUID(), projectId: project.id, origin, source: 'Manual entry', thirdParty, includeSubdomains: false } as Parameters<Store['addProjectAsset']>[0])
  assert.equal(addHost(status, vercel.thirdParty).approvedInDefaultScope, true, 'manual first-party host is auto-approved')
  assert.equal(addHost(clerkHost, clerkFlat.thirdParty).approvedInDefaultScope, false, 'manual third-party host stays unapproved')
  assert.ok(db.project(project.id).defaultScope.includes(status))
  assert.ok(!db.project(project.id).defaultScope.includes(clerkHost))

  // user-a starts on `learn` (the authOrigin twin) and signs in through the Clerk host (3P IdP: never pre-selected).
  createProjectPersona(db, {
    requestId: randomUUID(), projectId: project.id, handle: 'user-a', roleLabel: 'member', originAllowlist: [learn],
    authKind: 'login', loginConfig: { adapter: 'json', email: 'user-a@acme-org.example', loginUrl: `${clerkHost}/v1/client/sign_ins` },
    secret: 'fixture-secret-not-real', canaryMarkers: [],
  } as Parameters<typeof createProjectPersona>[1])
  const run = db.createRun({
    requestId: randomUUID(), projectId: project.id, goal: AUTONOMOUS_GOAL, sourceMode: 'public', capabilityTier: 1,
    approvalPolicy: 'auto_review', budgetUsd: 5, budgetRequests: 500, maxRpsPerOrigin: 5, workerConcurrency: 1, workerMaxTurns: 5,
  } as unknown as Parameters<Store['createRun']>[0])
  db.suggestCandidateHost(db.run(run.id), seed, 'Project seed', false)
  db.suggestCandidateHost(db.run(run.id), status, 'phase0_ct_discovery', vercel.thirdParty)
  db.suggestCandidateHost(db.run(run.id), learn, 'phase0_ct_discovery', false)
  db.suggestCandidateHost(db.run(run.id), apiHost, 'phase0_ct_discovery', false)
  db.suggestCandidateHost(db.run(run.id), clerkHost, 'phase0_ct_discovery', clerkFlat.thirdParty)
  db.suggestCandidateHost(db.run(run.id), accounts, 'phase0_ct_discovery', clerkCname.thirdParty)

  const projected = buildBoundedRunProjection(db, run.id, { rankScopeAssets, autoAdmitAnchorForOrigin, matchesAutoAdmitAnchor, tables, and, desc, eq, inArray, lt, sql })
  const idOf = (origin: string) => projected.run.candidates.find(c => c.origin === origin)?.id ?? `missing:${origin}`
  assert.ok(projected.scopePersonaOrigins.includes(learn), 'bound persona starting host is exposed to Scope Review')
  for (const [label, ids] of [['recommended', projected.recommendedScopeAssetIds], ['high-signal', projected.highSignalScopeAssetIds]] as const) {
    assert.ok(ids.includes(idOf(seed)), `${label}: seed pre-selected`)
    assert.ok(ids.includes(idOf(status)), `${label}: approved Inventory host pre-selected`)
    assert.ok(ids.includes(idOf(learn)), `${label}: bound persona starting host pre-selected`)
    for (const thirdParty of [clerkHost, accounts]) assert.ok(!ids.includes(idOf(thirdParty)), `${label}: 3P host ${thirdParty} stays unchecked`)
    assert.ok(!ids.includes(idOf(apiHost)), `${label}: unapproved discovered sibling stays unchecked`)
  }
  assert.equal(runLabel(db.run(run.id).goal, db.run(run.id).label), 'Autonomous Scan')
  assert.equal(runLabel(AUTONOMOUS_GOAL, 'Weekly org sweep'), 'Weekly org sweep', 'explicit label wins')
})

// ---------------------------------------------------------------------------------------------
// 3. Cross-origin verify_chain persona originAllowlist guard (Cycle 3 `21/21` class)
// ---------------------------------------------------------------------------------------------

interface ScriptSend { origin: string; path: string; persona?: string; status: number }

/**
 * Execute a compiled `kovo_verify` script against the LIVE loopback org. Persona-bound requests mirror the broker: the
 * stored persona credential is injected only when that persona's `originAllowlist` admits the origin; anything else is a
 * broker denial (recorded, never sent). Returns every wire send plus every would-be denial.
 */
async function runVerifyScriptOnOrg(script: string, runOrigin: string, personas: ReadonlyMap<string, ResolvedPersona>): Promise<{ sent: ScriptSend[]; denied: Array<{ origin: string; persona: string }> }> {
  const sent: ScriptSend[] = [], denied: Array<{ origin: string; persona: string }> = []
  const send = async (target: unknown, opts?: Record<string, unknown>) => {
    const tgt = (typeof target === 'string' ? { path: target } : target ?? {}) as { origin?: string; path?: string; url?: string }
    const raw = tgt.url ?? tgt.path ?? '/'
    const url = /^https?:\/\//.test(raw) ? new URL(raw) : new URL(raw, tgt.origin ?? runOrigin)
    const handle = typeof opts?.as === 'string' ? opts.as : typeof opts?.persona === 'string' ? opts.persona : undefined
    const persona = handle && handle !== 'anon' ? personas.get(handle) : undefined
    if (persona && !personaAllowsOrigin(persona.originAllowlist, url.origin)) {
      denied.push({ origin: url.origin, persona: persona.handle })
      return { status: 0, json: null, headers: {}, body: '', exchangeId: `denied_${denied.length}`, error: 'BROKER_DENIED' }
    }
    const res = await fetch(url, { method: String(opts?.method ?? 'GET'), headers: persona ? { [persona.headerName ?? 'Cookie']: persona.secret } : {} })
    const body = await res.text()
    let json: unknown = null
    try { json = JSON.parse(body) } catch { /* non-JSON */ }
    sent.push({ origin: url.origin, path: url.pathname, ...(persona ? { persona: persona.handle } : {}), status: res.status })
    return { status: res.status, json, headers: Object.fromEntries(res.headers), body, exchangeId: `ex_${sent.length}` }
  }
  const known: Record<string, unknown> = {
    control: send, step: send, readback: send, seal: async () => WORKSPACE_ID, prove: async () => ({ reason: 'ok' }),
    race: async (o: { requests?: Array<Record<string, unknown>> }) => Promise.all((o.requests ?? []).map(r => send(r, r))),
  }
  const chain = new Proxy(known, { get: (o, k) => (typeof k === 'string' && k in o ? o[k] : () => ({})) })
  const ctx = new Proxy({ chain: () => chain, http_send: send, http: send, result: (r: unknown) => r } as Record<string, unknown>,
    { get: (o, k) => (typeof k === 'string' && k in o ? o[k] : async () => ({})) })
  const mod = await import(`data:text/javascript,${encodeURIComponent(script)}`) as { default: (c: unknown) => Promise<unknown> }
  await mod.default(ctx)
  return { sent, denied }
}

test('verify_chain on the org: user-a (allowlisted on auth only) is never bound to apiOrigin, still used on authOrigin, fails fast when apiOrigin needs it', { timeout: 10_000 }, async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-org-verify-'))
  const restoreEnv = applyEnv({ KOVO_DATA_DIR: dir, KOVO_ALLOW_LOCAL_LAB: '1' })
  const db = new Store(dir)
  const tokenA = `sess-a-${randomUUID()}`
  const org = await startOrg(new Map([[tokenA, 'user-a']]))
  t.after(async () => { try { db.close() } catch { /* closed */ } await org.close(); restoreEnv(); rmSync(dir, { recursive: true, force: true }) })
  const { auth, api } = org

  const project = db.createProject({ requestId: randomUUID(), name: `${ORG}-verify`, seeds: [auth, api], environment: 'local-lab' } as Parameters<Store['createProject']>[0])
  const userA = createProjectPersona(db, {
    requestId: randomUUID(), projectId: project.id, handle: 'user-a', roleLabel: 'member', originAllowlist: [auth],
    authKind: 'cookie', headerName: 'Cookie', secret: `${SESSION_COOKIE}=${tokenA}`, canaryMarkers: [],
  } as Parameters<typeof createProjectPersona>[1])
  // The exact persona map the v9 grant carries (`buildV9Grant` personas) -> the broker's originAllowlist scopes.
  const personas = resolveRunPersonas(db, project.id, [userA.id])
  const scopes = v9PersonaOriginScopesFromGrant({ personas })
  assert.deepEqual(scopes.get('user-a'), [auth])

  // Record the real causal trace on the wire: user-a reads its profile on auth (minting the workspace id), then the API
  // host serves that workspace's items anonymously, while its account route needs an API session user-a cannot carry.
  const itemsPath = `/api/v1/workspaces/${WORKSPACE_ID}/items`, accountPath = `/api/v1/workspaces/${WORKSPACE_ID}/account`
  const me = await fetch(`${auth}/api/me`, { headers: { Cookie: personas.get('user-a')!.secret } })
  const meJson = await me.json() as Json
  const items = await fetch(`${api}${itemsPath}`)
  const itemsJson = await items.json() as Json
  const account = await fetch(`${api}${accountPath}`)
  assert.deepEqual([me.status, items.status, account.status, meJson.workspaceId], [200, 200, 401, WORKSPACE_ID])

  const hop = (hopId: string, exchangeId: string, seq: number, origin: string, path: string, personaId?: string) => ({
    hopId, exchangeId, seq, origin, method: 'GET', path, status: 200, ...(personaId ? { personaId } : {}), consumedCapabilities: [], mintedCapabilities: [], derivations: [],
  })
  const trace = (terminalPath: string, terminalStatus: number, terminalJson: unknown) => ({
    draft: {
      hops: [hop('hop_1', 'r_me', 1, auth, '/api/me', 'user-a'), hop('hop_2', 'r_api', 2, api, terminalPath, 'user-a')],
      terminal: { exchangeId: 'r_api', origin: api, method: 'GET', path: terminalPath, status: terminalStatus, resourceFamily: 'items', impactTier: 'read_disclosure', forced: false, candidateRanking: [], readbacks: {} },
      control: { source: 'synthesized', request: { origin: api, method: 'GET', path: terminalPath, personaId: 'user-a' }, expectedStatus: [401, 403] },
    } as unknown as CompiledReplayDraft,
    compileExchanges: [
      { exchangeId: 'r_me', origin: auth, method: 'GET', pathAndQuery: '/api/me', persona: 'user-a', status: 200, responseJson: meJson, timestampMs: 1 },
      { exchangeId: 'r_api', origin: api, method: 'GET', pathAndQuery: terminalPath, status: terminalStatus, responseJson: terminalJson, timestampMs: 2 },
    ] as RecordedRequestExchange[],
    matched: { exchangeIds: ['r_me', 'r_api'], terminalExchangeId: 'r_api' },
  })
  const compileBase = { vulnClass: 'broken_access_control', allowedPersonas: ['user-a'], personaMetadata: [{ handle: 'user-a', roleLabel: 'member' }], personaOriginScopes: scopes }

  // Non-vacuity: the unscoped (pre-fix) compile of the same trace binds user-a to the API host -> guaranteed broker denial.
  const unscoped = compileV9TraceScript({ ...trace(itemsPath, 200, itemsJson), ...compileBase, personaOriginScopes: undefined })
  assert.ok(unscoped.script, `unscoped compile: ${unscoped.reason ?? ''}`)
  assert.ok((await runVerifyScriptOnOrg(unscoped.script, api, personas)).denied.some(d => d.origin === api && d.persona === 'user-a'), 'fixture must reproduce the off-allowlist binding')

  // (a) apiOrigin works anonymously: the script compiles, runs user-a ONLY on auth, and the API host is exercised anonymously.
  const ok = compileV9TraceScript({ ...trace(itemsPath, 200, itemsJson), ...compileBase })
  assert.ok(ok.script, `scoped compile must succeed: ${ok.reason ?? ''}`)
  const apiHitsBefore = org.hits.api.length, authHitsBefore = org.hits.auth.length
  const { sent, denied } = await runVerifyScriptOnOrg(ok.script, api, personas)
  t.diagnostic(`verify sends: ${sent.map(x => `${x.origin === auth ? 'auth' : 'api'}${x.path} as=${x.persona ?? 'anon'} -> ${x.status}`).join(' | ')}`)
  assert.deepEqual(denied, [], 'the compiled script never carries a persona binding the broker would deny')
  assert.ok(sent.some(x => x.origin === api), 'the apiOrigin terminal is still exercised')
  assert.deepEqual(sent.filter(x => x.origin === api && x.persona === 'user-a'), [], 'user-a is NEVER emitted for apiOrigin requests')
  assert.ok(sent.some(x => x.origin === auth && x.persona === 'user-a' && x.status === 200), 'user-a IS used when verifying authOrigin')
  assert.ok(!org.hits.api.slice(apiHitsBefore).some(h => h.cookie), 'no persona credential reaches the API host on the wire')
  assert.ok(org.hits.auth.slice(authHitsBefore).some(h => h.user === 'user-a'), 'user-a\'s stored session reaches the auth host')

  // (b) apiOrigin needs a session user-a cannot carry there: fail fast with ORIGIN_NOT_IN_PERSONA_ALLOWLIST, no script.
  const blocked = compileV9TraceScript({ ...trace(accountPath, 401, { error: 'api session required' }), ...compileBase })
  assert.equal(blocked.script, undefined, 'no script => no verify container that is guaranteed to exit 1 with zero claims')
  const reason = blocked.reason ?? ''
  assert.ok(reason.startsWith(V9_ORIGIN_NOT_IN_PERSONA_ALLOWLIST), reason || 'no reason')
  assert.ok(reason.includes(api) && reason.includes(auth), `reason names the origin and the allowlist: ${reason}`)
  assert.ok(!reason.includes(tokenA), 'the reason never leaks the persona secret')
})

// ---------------------------------------------------------------------------------------------
// 4. Stale persisted project_assets 3P/1P reconciliation through real subdomain discovery (Cycle 1/2 class)
// ---------------------------------------------------------------------------------------------

test('discovery reconciles stale persisted 3P/1P project assets (Clerk auth host -> 3P, Vercel PaaS host -> 1P) without touching operator-owned assets', { timeout: 10_000 }, async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-org-reconcile-'))
  const db = new Store(dir)
  t.after(() => { try { db.close() } catch { /* closed */ } rmSync(dir, { recursive: true, force: true }) })

  const APEX = 'acme-org-sim.com'
  const host = (label: string) => `${label}.${APEX}`, origin = (label: string) => `https://${host(label)}`
  const VERCEL_CNAME = '05a3dddf27bd1086.vercel-dns-016.com', CLERK_CNAME = 'accounts.clerk.services'
  // Live DNS (hermetic resolver): accounts is a Clerk CNAME (3P), status a numbered Vercel CNAME (1P PaaS), sso/admin carry
  // verdicts that CONTRADICT their operator-owned rows, and the seed is first-party.
  const dns = new Map<string, { cnames: string[]; addresses: string[] }>([
    [host('app'), { cnames: [], addresses: ['192.0.2.10'] }],
    [host('accounts'), { cnames: [CLERK_CNAME], addresses: ['192.0.2.20'] }],
    [host('status'), { cnames: [VERCEL_CNAME], addresses: ['192.0.2.30'] }],
    [host('sso'), { cnames: [], addresses: ['192.0.2.40'] }],
    [host('admin'), { cnames: ['frontend-api.clerk.services'], addresses: ['192.0.2.50'] }],
  ])
  assert.equal(classifyThirdPartyCname(dns.get(host('accounts'))!.cnames, host('accounts')).thirdParty, true, 'fixture: accounts is 3P today')
  assert.equal(classifyThirdPartyCname(dns.get(host('status'))!.cnames, host('status')).thirdParty, false, 'fixture: status is 1P today')
  assert.equal(classifyThirdPartyCname(dns.get(host('admin'))!.cnames, host('admin')).thirdParty, true, 'fixture: admin DNS now says 3P')
  const fetched: string[] = []
  const fetchImpl = (async (input: string | URL | Request) => {
    const url = String(input instanceof Request ? input.url : input)
    fetched.push(new URL(url).hostname)
    if (new URL(url).hostname === 'crt.sh') return new Response(JSON.stringify([{ name_value: [...dns.keys()].join('\n'), common_name: host('app') }]), { status: 200, headers: { 'content-type': 'application/json' } })
    if (new URL(url).hostname.endsWith('certspotter.com')) return new Response('[]', { status: 200, headers: { 'content-type': 'application/json' } })
    return new Response('', { status: 200 })
  }) as typeof fetch
  const dnsResolver = async (hostname: string) => dns.get(hostname) ?? { cnames: [], addresses: [] }

  const project = db.createProject({ requestId: randomUUID(), name: `${ORG}-reconcile`, seeds: [origin('app')], environment: 'public', includeSubdomains: false } as Parameters<Store['createProject']>[0])
  const run = db.createRun({
    requestId: randomUUID(), projectId: project.id, goal: AUTONOMOUS_GOAL, sourceMode: 'public', capabilityTier: 1,
    approvalPolicy: 'auto_review', budgetUsd: 5, budgetRequests: 0, maxRpsPerOrigin: 3, workerConcurrency: 1, workerMaxTurns: 5,
  } as unknown as Parameters<Store['createRun']>[0])
  db.command({ requestId: randomUUID(), runId: run.id, action: 'discover', consent: true })
  const dnsSource = (cnames: string[]): DnsSource => ({ zone: APEX, recordTypes: cnames.length ? ['A', 'CNAME'] : ['A'], externalAliases: cnames })
  const row = (o: string) => db.projectDetail(project.id).assets.find(a => a.origin === o)!
  const cand = (o: string) => db.run(run.id).candidates.find(c => c.origin === o)

  // Stale discovery-classified rows persisted by an older classifier.
  db.suggestCandidateHost(db.run(run.id), origin('accounts'), 'phase0_ct_discovery', false, dnsSource([]))
  db.updateProjectAssetScope({ requestId: randomUUID(), projectId: project.id, assetId: row(origin('accounts')).id, includeSubdomains: true, approveInDefaultScope: true })
  db.suggestCandidateHost(db.run(run.id), origin('status'), 'phase0_ct_discovery', true, dnsSource([VERCEL_CNAME]))
  // Operator-owned rows: an explicit operator 3P pin on a discovery row, and an Inventory -> Add host first-party approval.
  db.suggestCandidateHost(db.run(run.id), origin('sso'), 'subdomain_discovery', false, dnsSource([]))
  db.projectsRepo.updateProjectAsset({ requestId: randomUUID(), projectId: project.id, assetId: row(origin('sso')).id, thirdParty: true })
  db.addProjectAsset({ requestId: randomUUID(), projectId: project.id, origin: origin('admin'), source: 'Manual entry', thirdParty: false, includeSubdomains: false } as Parameters<Store['addProjectAsset']>[0])
  assert.equal(row(origin('accounts')).thirdParty, false)
  assert.equal(row(origin('status')).thirdParty, true)
  assert.ok(db.project(project.id).defaultScope.includes(origin('accounts')))
  const pinnedSource = row(origin('sso')).source
  assert.ok(pinnedSource.startsWith(OPERATOR_CLASSIFIED_SOURCE_PREFIX), 'operator classification pins the row')

  const discover = () => runDiscoverySubdomainsForRun(db, run.id, { fetchImpl, dnsResolver, retryDelayMs: 0, timeoutMs: 5_000 })
  const res = await discover()
  assert.equal(res.skipped, false, `discovery must run on the public org: ${res.reason ?? ''}`)
  assert.ok(fetched.every(h => ['crt.sh', 'api.certspotter.com', 'api.hackertarget.com'].includes(h)), `hermetic: only stubbed CT sources are fetched (${[...new Set(fetched)].join(',')})`)

  // Both stale verdicts flip, on the project asset AND the run candidate; the now-3P host leaves default scope.
  assert.equal(row(origin('accounts')).thirdParty, true, 'stale 1P Clerk auth host reclassified 3P')
  assert.equal(cand(origin('accounts'))?.thirdParty, true)
  assert.equal(row(origin('accounts')).includeSubdomains, false, 'a 3P host never keeps includeSubdomains')
  assert.ok(!db.project(project.id).defaultScope.includes(origin('accounts')), 'a now-3P host is dropped from default scope')
  assert.equal(row(origin('status')).thirdParty, false, 'stale 3P Vercel PaaS host reclassified 1P')
  assert.equal(cand(origin('status'))?.thirdParty, false)
  const reclassified = db.db.select().from(tables.events).where(eq(tables.events.kind, 'asset.reclassified')).all()
    .map(e => (e.detail as { origin?: string; prevThirdParty?: boolean; nextThirdParty?: boolean } | null) ?? {})
  assert.deepEqual(reclassified.map(d => `${d.origin}:${String(d.prevThirdParty)}->${String(d.nextThirdParty)}`).sort(),
    [`${origin('accounts')}:false->true`, `${origin('status')}:true->false`], 'exactly the two stale rows are reclassified')

  // Operator-owned assets never flip, whatever DNS says.
  assert.equal(row(origin('sso')).thirdParty, true, 'operator 3P pin survives a 1P DNS verdict')
  assert.equal(row(origin('sso')).source, pinnedSource)
  assert.equal(row(origin('admin')).thirdParty, false, 'Inventory Add host stays 1P despite a 3P CNAME')
  assert.ok(db.project(project.id).defaultScope.includes(origin('admin')), 'operator approval is preserved')
  assert.equal(row(origin('app')).thirdParty, false, 'the project seed never flips')

  // Idempotent: a second discovery pass reconciles nothing new.
  await discover()
  assert.equal(db.db.select().from(tables.events).where(eq(tables.events.kind, 'asset.reclassified')).all().length, 2, 'repeat discovery is a no-op')
})

// ---------------------------------------------------------------------------------------------
// 5. Mid-refresh teardown abort (Cycle 1/2 class): zero spurious persona.refresh_failed
// ---------------------------------------------------------------------------------------------

test('persona refresh aborted mid-flight by run teardown is silent (0 persona.refresh_failed); a genuine refresh failure still warns once', { timeout: 10_000 }, async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-org-refresh-'))
  const restoreEnv = applyEnv({ KOVO_DATA_DIR: dir, KOVO_ALLOW_LOCAL_LAB: '1' })
  const db = new Store(dir)
  const org = await startOrg(new Map(), { loginUser: 'user-a' })
  const login = org.login!
  const mgr = new PersonaAuthManager({ resolveHost: async () => ['127.0.0.1'], killSwitch: new GlobalKillSwitch(), sessionPoolOptions: { minRefreshIntervalMs: 0, failureBackoffBaseMs: 0 } })
  t.after(async () => { mgr.stopAll(); try { db.close() } catch { /* closed */ } await org.close(); restoreEnv(); rmSync(dir, { recursive: true, force: true }) })

  const project = db.createProject({ requestId: randomUUID(), name: `${ORG}-refresh`, seeds: [org.auth], environment: 'local-lab' } as Parameters<Store['createProject']>[0])
  const persona = createProjectPersona(db, {
    requestId: randomUUID(), projectId: project.id, handle: 'user-a', roleLabel: 'member', originAllowlist: [org.auth],
    authKind: 'login', loginConfig: { adapter: 'json', email: 'user-a@acme-org.example', loginUrl: `${org.auth}/api/login` },
    secret: `pw-${randomUUID()}`, canaryMarkers: [],
  } as Parameters<typeof createProjectPersona>[1])
  const newRun = () => db.createRun({
    requestId: randomUUID(), projectId: project.id, goal: AUTONOMOUS_GOAL, sourceMode: 'public', capabilityTier: 2,
    approvalPolicy: 'auto_review', approvedPersonaIds: [persona.id], budgetUsd: 5, budgetRequests: 0, maxRpsPerOrigin: 5, workerConcurrency: 1, workerMaxTurns: 5,
  } as unknown as Parameters<Store['createRun']>[0]).id
  const refreshFailed = (runId: string) => { db.flushNow(); return db.eventsAfter(runId, 0, 1_000).filter(e => e.kind === 'persona.refresh_failed') }
  const waitFor = async (cond: () => boolean, what: string) => {
    const deadline = Date.now() + 3_000
    while (!cond()) { if (Date.now() > deadline) assert.fail(`timed out waiting for ${what}`); await delay(5) }
  }

  // (a) Teardown abort: the refresh POST is in flight (the IdP never answers) when the run's refreshers are stopped.
  const runId = newRun()
  const started = await mgr.startRunRefreshers(db, runId, project.id, [persona.id])
  assert.equal(started[0]?.adapterUsed, 'json', 'user-a logs in through the org JSON login')
  assert.equal(login.posts, 1)
  login.mode = 'hang'
  const reauth = mgr.requestReauth('user-a', undefined, runId)
  await waitFor(() => login.hanging.size === 1, 'the refresh login POST to reach the wire')
  mgr.stopRunRefreshers(runId)
  mgr.stopRunRefreshers(runId) // idempotent
  assert.equal(await reauth, false, 'an aborted refresh reports no new session')
  await waitFor(() => login.abortedByClient === 1, 'the client to tear down the in-flight refresh socket')
  await delay(20)
  assert.deepEqual(refreshFailed(runId).map(e => e.message), [], 'run teardown mid-refresh must not surface persona.refresh_failed')
  assert.equal(mgr.sessions.has('user-a', runId), false, 'the stopped run releases its session pool entry')

  // (b) Control: a genuine (non-aborted) refresh failure on a live run still warns exactly once.
  login.mode = 'ok'
  const liveRun = newRun()
  await mgr.startRunRefreshers(db, liveRun, project.id, [persona.id])
  login.mode = 'fail'
  assert.equal(await mgr.requestReauth('user-a', undefined, liveRun), false)
  const warnings = refreshFailed(liveRun)
  assert.equal(warnings.length, 1, 'a real IdP failure keeps warning the operator')
  assert.match(warnings[0]!.message, /Session refresh warning for persona user-a/)
  mgr.stopRunRefreshers(liveRun)
})

test('edge-wall quarantine is port-exact on a shared host: a sibling-port persona never releases it and browser discovery never enters it', () => {
  // Root cause of the org E2E line-643 failure: hostname-only persona matching let `user-a` (allowlisted on the auth
  // port) count as an authenticated persona for the edge wall on ANOTHER port of 127.0.0.1, so Phase-0's
  // `edge_protected` verdict was dropped and default-ON browser discovery navigated the wall anonymously.
  const auth = 'http://127.0.0.1:41001', edge = 'http://127.0.0.1:41002', api = 'http://127.0.0.1:41003'
  const personas = [{ handle: 'user-a', originAllowlist: [auth] }, { handle: 'user-b', originAllowlist: [`${auth}/`] }]
  assert.equal(hasAuthenticatedPersonaForOrigin(auth, personas), true)
  assert.equal(hasAuthenticatedPersonaForOrigin(edge, personas), false, 'a sibling port is a different origin')
  assert.equal(hasAuthenticatedPersonaForOrigin('https://127.0.0.1:41001', personas), false, 'scheme is part of the origin')
  assert.equal(hasAuthenticatedPersonaForOrigin(edge, [{ handle: 'bare', originAllowlist: ['127.0.0.1'] }]), true, 'bare-host entries stay host-wide')
  assert.equal(hasAuthenticatedPersonaForOrigin(edge, [{ handle: 'bare', originAllowlist: ['127.0.0.1:41001'] }]), false)
  assert.equal(hasAuthenticatedPersonaForOrigin(edge, [{ handle: 'bad', originAllowlist: ['http://[bad'] }]), false, 'malformed entries never grant')
  assert.equal(hasAuthenticatedPersonaForOrigin(edge, [{ handle: 'any', originAllowlist: [] }]), true, 'an unrestricted persona still releases')
  const detected = detectQuarantinedOrigins({
    approvedOrigins: [auth, edge, api], personas,
    edgeProtectedOrigins: [{ origin: edge, reason: 'uniform edge-protection wall', status: 401, requestsUsed: 3 }],
  })
  assert.deepEqual(detected.records.map(r => [r.origin, r.reason]), [[edge, 'edge_protected']])

  const launch = buildLiveOption7BrowserLaunch({ enabled: true, allowedOrigins: [auth, edge, api], edgeProtectedOrigins: [`${edge}/`] })
  assert.deepEqual(launch?.entryUrls, [`${auth}/`, `${api}/`], 'browser discovery never navigates an edge_protected wall')
  assert.equal(buildLiveOption7BrowserLaunch({ enabled: true, allowedOrigins: [edge], edgeProtectedOrigins: [edge] }), null)
  assert.deepEqual(buildLiveOption7BrowserLaunch({ enabled: true, allowedOrigins: [auth, edge] })?.entryUrls, [`${auth}/`, `${edge}/`])
})
