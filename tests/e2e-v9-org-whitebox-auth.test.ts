/**
 * Org-Scale White-Box + Authenticated Multi-Origin E2E gate (dyad.sh dogfood run 8de9d638 failure class).
 *
 * Drives the REAL product stack (`Execution` -> `prepareRunForV9` Phase-0 -> `buildV9LiveSeam` ->
 * `maybeRunV9Option7Engine` -> `Option7Engine` -> `RequestBroker` -> SQLite `Store`) at $0 LLM against a hermetic
 * loopback org:
 *
 *   - 3 origins: `auth` (Next.js-style app, cookie sessions for user-a/user-b, protected `/dashboard`, `/api/me`,
 *     cross-user `/api/submissions/:id`), `api` (separate API host, `404` on `/`), `tarpit` (accepts TCP, never replies).
 *   - 4 mounted `<org>/<repo>` GitHub repos; `aaa-big-monorepo` carries 450 route files and `zzz-learning-portal`
 *     (alphabetically LAST) holds the auth app's routes.
 *   - `user-a` / `user-b` cookie personas allowlisted ONLY on `auth`.
 *   - A deterministic Responses-API mock model answers the white-box planner and scripts ONE investigator turn that
 *     probes `auth` as user-a/user-b, `api` as anon, plus one off-allowlist persona send and one caller `Cookie:` send.
 *
 * It permanently pins the 5 dogfood invariants: (1) Phase-0 runs before v9 on white-box + authenticated scans and
 * crawls the persona origin first, (2) multi-repo fair-share packing + per-repo service keys, (3) persona
 * `originAllowlist` + header-ownership rejections stay local (zero broker allowlist denial loops, Wave 2 not
 * starved), (4) Workflow labels/phase + durable transcript, (5) Scope Review 3P classification, Inventory
 * auto-approval and concise run titles (second test).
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
import { getAppRuntime } from '../src/server/app-runtime.ts'
import { buildBoundedRunProjection } from '../src/server/app/rpc/run-projection.ts'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import {
  autoAdmitAnchorForOrigin, classifyThirdPartyCname, matchesAutoAdmitAnchor, rankScopeAssets,
} from '../src/server/discovery/surface/subdomain-discovery.ts'
import { Execution } from '../src/server/execution.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import * as tables from '../src/server/storage/schema.ts'
import { Store } from '../src/server/store.ts'
import { readWorkerSession } from '../src/server/worker-session-reader.ts'
import { createStubWorkerBackend } from './sim/flight-sim.ts'
import { stopExecution } from './v4-tier-helpers.ts'

type Json = Record<string, unknown>

const ORG = 'acme-org'
const REPOS = ['aaa-big-monorepo', 'bbb-jobs', 'ccc-api-service', 'zzz-learning-portal'] as const
const MONOREPO_FILES = 450
const JOB_FILES = 40
const V9_WORKER_TITLE = 'Option 7 v9 Engine'
const NO_TRANSCRIPT = 'no durable transcript was recorded'
const PLANNER_TOOL = 'submit_whitebox_hypotheses'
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
interface Org {
  auth: string; api: string; tarpit: string
  hits: { auth: Hit[]; api: Hit[]; tarpit: number; tarpitFirstAt: number | null }
  close(): Promise<void>
}

const SESSION_COOKIE = 'acme_session'

async function startOrg(sessions: ReadonlyMap<string, string>): Promise<Org> {
  const hits: Org['hits'] = { auth: [], api: [], tarpit: 0, tarpitFirstAt: null }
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
    if (path === '/dashboard' || path === '/api/me' || path.startsWith('/api/submissions/')) {
      if (!user) return send(res, 401, 'application/json', '{"error":"unauthenticated"}')
      if (path === '/dashboard') return html('Dashboard', `<h1>Welcome ${user}</h1><a href="/api/me">Me</a>`)
      if (path === '/api/me') return send(res, 200, 'application/json', JSON.stringify({ id: user, email: `${user}@acme-org.example`, role: 'member' }))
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
    return send(res, 404, 'application/json', '{"error":"not_found"}')
  })

  const tarpitSockets = new Set<Socket>()
  const tarpit = createNetServer(socket => {
    hits.tarpit += 1
    hits.tarpitFirstAt ??= Date.now()
    tarpitSockets.add(socket)
    socket.on('error', () => undefined)
    socket.on('close', () => tarpitSockets.delete(socket))
    socket.resume() // read and discard; never reply
  })

  const [authOrigin, apiOrigin, tarpitOrigin] = await Promise.all([listen(auth), listen(api), listen(tarpit)])
  return {
    auth: authOrigin!, api: apiOrigin!, tarpit: tarpitOrigin!, hits,
    async close() {
      for (const s of tarpitSockets) s.destroy()
      await Promise.all([closeHttp(auth), closeHttp(api), new Promise<void>(resolve => tarpit.close(() => resolve()))])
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

function expressRoutes(prefix: string, name: string): string {
  return [
    `import express from 'express'`,
    `import { requireAuth } from '../middleware/auth'`,
    `const router = express.Router()`,
    `router.get('/api/${prefix}/${name}/:id', requireAuth, (req, res) => res.json({ id: req.params.id }))`,
    `router.post('/api/${prefix}/${name}', requireAuth, (req, res) => res.json({ ok: true }))`,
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
    put(reposDir, `${base('aaa-big-monorepo')}/src/api/handlers/h${n}.ts`, expressRoutes('mono', `h${n}`))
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
  // Repo #4 (alphabetically LAST): the authenticated Next.js app behind `auth`.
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
interface MockRequest { kind: 'wb_plan' | 'investigator' | 'other'; key: string; step: number; system: string; input: string }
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
      const kind: MockRequest['kind'] = tools.includes(PLANNER_TOOL) ? 'wb_plan' : tools.includes('"http_send"') ? 'investigator' : 'other'
      const key = String(body.prompt_cache_key ?? '') || system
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

test('org-scale white-box + authenticated multi-origin v9 run: Phase-0 first, fair-share multi-repo, local persona/header policy, durable transcript', { timeout: 30_000 }, async t => {
  const wallStart = Date.now()
  assert.ok(AUTONOMOUS_GOAL.length > 0, 'built-in Autonomous Scan goal preset must exist')
  const baselineHandles = liveHandles()
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-org-wb-'))
  const restoreEnv = applyEnv({
    KOVO_DATA_DIR: dataDir, KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1',
    KOVO_V9_ENGINE: undefined, // default-ON
    KOVO_V9_HTTP_TIMEOUT_MS: '1000', KOVO_V9_MAX_CONSECUTIVE_TIMEOUTS: '2',
    // Phase-0 dead-host detection pays 3 sequential probe timeouts on the tarpit; 600ms keeps it ~2s instead of 24s.
    KOVO_PHASE0_REQUEST_TIMEOUT_MS: '600',
    // 2-wide Phase-0 origin pool + persona origin listed LAST among seeds: correct prioritization runs [auth, api] first
    // and only reaches the tarpit after api finishes, so persona-origin-first ordering is observable on the wire.
    KOVO_PHASE0_ORIGIN_CONCURRENCY: '2',
    KOVO_OFFLINE: undefined, KOVO_NETWORK_FIXTURE: undefined, KOVO_LLM_CASSETTE_PLAYBACK: undefined, KOVO_LLM_CASSETTE_RECORD: undefined,
  })
  const tokenA = `sess-a-${randomUUID()}`, tokenB = `sess-b-${randomUUID()}`
  const org = await startOrg(new Map([[tokenA, 'user-a'], [tokenB, 'user-b']]))
  const { auth, api, tarpit } = org

  let investigatorScripted = false
  const mock = await startMockModel(req => {
    if (req.kind === 'wb_plan') {
      return {
        reasoning: 'Packed multi-repo source: the learning portal loads submissions by id without an owner check.',
        text: 'Submitting white-box hypotheses.',
        calls: [{
          name: PLANNER_TOOL,
          arguments: {
            hypotheses: [{
              title: 'Submission cross-user read', priority: 90, invariant: 'tenant_isolation', routes: ['GET /api/submissions/:id'],
              steps: [`1. as user-a call GET ${auth}/api/submissions/1`, `2. as user-b call GET ${auth}/api/submissions/1 and compare owner`],
              sourceFiles: [`${ORG}/zzz-learning-portal/app/api/submissions/[id]/route.ts:7`],
            }],
          },
        }],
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

  // Project + partial-allowlist cookie personas + 4 mounted repos + approved scope (operator path, real Store).
  const project = storage.createProject({ requestId: randomUUID(), name: `${ORG}-${randomUUID().slice(0, 6)}`, seeds: [api, tarpit, auth], environment: 'local-lab' } as Parameters<Store['createProject']>[0])
  const personaIds = [['user-a', tokenA], ['user-b', tokenB]].map(([handle, token]) => createProjectPersona(storage!, {
    requestId: randomUUID(), projectId: project.id, handle: handle!, roleLabel: 'member', originAllowlist: [auth],
    authKind: 'cookie', headerName: 'Cookie', secret: `${SESSION_COOKIE}=${token}`, canaryMarkers: [],
  } as Parameters<typeof createProjectPersona>[1]).id)
  const reposDir = join(dataDir, 'repos', project.id)
  buildOrgRepos(reposDir, { auth, api })
  const created = storage.createRun({
    requestId: randomUUID(), projectId: project.id, goal: AUTONOMOUS_GOAL, sourceMode: 'public', capabilityTier: 2,
    approvalPolicy: 'auto_review', approvedPersonaIds: personaIds, budgetUsd: 5, budgetRequests: 400, maxRpsPerOrigin: 20,
    workerConcurrency: 4, workerMaxTurns: 40, multiTrialEnabled: true,
  } as unknown as Parameters<Store['createRun']>[0])
  const runId = created.id
  storage.command({ requestId: randomUUID(), runId, action: 'discover', consent: true })
  storage.command({
    requestId: randomUUID(), runId, action: 'scope', expectedScopeRevision: 0, consent: true, approvedPersonaIds: personaIds,
    assetIds: storage.runDetail(runId).run.candidates.map(c => c.id),
  })

  const before = storage.run(runId)
  assert.equal(new Set(before.candidates.filter(c => before.approved.includes(c.id)).map(c => c.origin)).size, 3, '3 approved origins')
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
  const finalRun = await waitForTerminal(storage, runId, 22_000)
  if (process.env.KOVO_ORG_E2E_TRACE) {
    const rows = storage.client.prepare('SELECT created_at AS t, kind, message FROM events WHERE run_id = ? ORDER BY id ASC').all(runId) as Array<{ t: number; kind: string; message: string }>
    for (const r of rows) t.diagnostic(`+${r.t - runStart}ms ${r.kind} ${r.message.slice(0, 140)}`)
    for (const r of mock.requests) t.diagnostic(`model ${r.kind} step=${r.step} key=${r.key.slice(0, 60)}`)
    t.diagnostic(`tarpit first contact +${(org.hits.tarpitFirstAt ?? NaN) - runStart}ms, connections=${org.hits.tarpit}`)
    for (const [name, list] of [['auth', org.hits.auth], ['api', org.hits.api]] as const) for (const h of list) t.diagnostic(`hit +${h.at - runStart}ms ${name} ${h.method} ${h.path.slice(0, 60)} user=${h.user ?? '-'}`)
  }
  const runMs = Date.now() - runStart
  await stopExecution(execution as never)
  execution = null

  const events = runEvents(storage, runId)
  const kinds = events.map(e => e.kind)
  const byKind = (kind: string) => events.filter(e => e.kind === kind)
  const evTime = (kind: string): number => (storage!.client.prepare('SELECT MIN(created_at) AS t FROM events WHERE run_id = ? AND kind = ?').get(runId, kind) as { t: number | null }).t ?? NaN
  t.diagnostic(`run ${finalRun.status} in ${runMs}ms; model requests=${mock.requests.length} (${['wb_plan', 'investigator', 'other'].map(k => `${k}=${mock.requests.filter(r => r.kind === k).length}`).join(' ')}); phase0=${evTime('phase0.completed') - runStart}ms`)
  assert.equal(finalRun.status, 'complete', `run must complete, got ${finalRun.status}`)
  const completed = byKind('v9.option7.completed')[0]
  assert.ok(completed, `v9 Option 7 must run (default ON); events=${[...new Set(kinds)].join(',')}`)

  // (1) Phase-0 ran before v9 even though 4 GitHub repos are mounted, and crawled the persona origin.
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
  // hanging host can never delay it. (Seeds share one rank, so the co-starter is api or tarpit; a regression queues auth
  // behind a seed and starts it only after that seed finishes or is declared dead, >= 3 x 600ms later.)
  const firstAuthAt = Math.min(...phase0AuthHits.map(h => h.at))
  assert.ok(org.hits.tarpitFirstAt !== null, 'Phase-0 must still reach the tarpit')
  const firstOtherAt = Math.min(org.hits.tarpitFirstAt!, ...org.hits.api.map(h => h.at))
  assert.ok(firstAuthAt <= firstOtherAt + 750, `persona origin must start in Phase-0's first wave (auth +${firstAuthAt - runStart}ms, first other origin +${firstOtherAt - runStart}ms)`)
  assert.ok(byKind('host.quarantined').some(e => String(e.detail.origin ?? '').startsWith(tarpit)), 'tarpit must be quarantined')
  assert.ok(!byKind('host.quarantined').some(e => [auth, api].some(o => String(e.detail.origin ?? '').startsWith(o))), 'healthy origins are never quarantined')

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
  for (const repo of ['aaa-big-monorepo', 'ccc-api-service', 'zzz-learning-portal']) assert.ok(packedPerRepo.get(repo)! > 0, `route-bearing repo ${repo} is packed`)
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

  // Clean teardown: no leaked servers/sockets/child processes/timers, bounded wall time.
  await teardown()
  await delay(50)
  const after = liveHandles()
  for (const [type, n] of after) {
    assert.ok(n <= (baselineHandles.get(type) ?? 0), `leaked ${type} handle(s) after teardown: ${n} > baseline ${baselineHandles.get(type) ?? 0}`)
  }
  const wallMs = Date.now() - wallStart
  t.diagnostic(`total wall ${wallMs}ms`)
  assert.ok(wallMs < 30_000, `org E2E must stay < 30s, took ${wallMs}ms`)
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
