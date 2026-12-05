/**
 * Full-production-wiring E2E for 2-persona victim-setup IDOR (`<5s`, $0 LLM, zero external network).
 *
 * ONE Option 7 v9 scan over a hermetic loopback multi-tenant notes SaaS, driven through the SAME seam a live `Execution`
 * run uses (modeled on `tests/v9-full-wiring-e2e.test.ts`):
 *
 *   SQLite `Store` + approved local-lab run with two bearer personas (`user-a` in org-alpha, `user-b` in org-beta)
 *   -> `buildV9LiveSeam` (real `RequestBroker` egress + persona custody, `createV9KernelVerifier`, `bootstrapV9Routes`)
 *   -> `maybeRunV9Option7Engine` (asset triage, prompt views, Option 7 tools, causal autocompiler, `matchHostExchangeIds`,
 *      trace-proof compiler, `runAgentScriptProof` -> composite receipt kernel incl. the victim-setup IDOR invariant,
 *      finding persistence).
 *
 * The ONLY substitutions: the model (a scripted `Option7TurnDriver` that reads ids from its own tool results like an
 * investigator would) and DNS (the broker resolver pins every `*.notes.test` host to the loopback fixture).
 *
 * Four vhosts, each the same notes app differing only in the property under test:
 *   1. read.notes.test    GET   /api/notes/:id  requires auth, forgets the tenant check      -> MUST confirm
 *   2. write.notes.test   PATCH /api/notes/:id  requires auth, forgets the tenant check      -> MUST confirm (victim readback)
 *   3. secure.notes.test  GET + PATCH enforce `note.ownerOrg === caller.org` (403 to user-b) -> 0 confirmed
 *   4. public.notes.test  GET   /api/public-notes/:id is readable by anon AND user-b         -> 0 confirmed (public veto)
 *
 * Every recipe opens with an `anon` 401 control on an unguessable probe id (`GET /api/notes/probe-0`) — the Stream 2A seam
 * concern: `matchHostExchangeIds` must not drop that observed anon denial and synthesize a `user-b` control that 200s.
 * All identifiers/tokens are synthetic fixture strings (no real tenants, hosts, or credentials).
 */
import { buildLiveTestSeam } from './helpers/live-run-graph.ts'
import assert from 'node:assert/strict'
import { createHmac, randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, it } from 'node:test'
import { getAppRuntime } from '../src/server/app-runtime.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { privateModelProfiles, saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { buildV9LiveSeam, maybeRunV9Option7Engine } from '../src/server/engine/index.ts'
import type { EngineHttpRequest, EngineHttpResponse, InvestigatorAction, Option7TurnRequest } from '../src/server/engine/option7-coordinator.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

type Json = Record<string, unknown>

// ---------------------------------------------------------------------------------------------
// Hermetic loopback multi-tenant notes SaaS
// ---------------------------------------------------------------------------------------------

const DOMAIN = 'notes.test'
const HOSTS = Object.freeze({ read: `read.${DOMAIN}`, write: `write.${DOMAIN}`, secure: `secure.${DOMAIN}`, public: `public.${DOMAIN}` })
type HostKey = keyof typeof HOSTS

/** Synthetic bearer tokens (fixture-only). */
const TOKENS = Object.freeze({ 'user-a': `tok_2p_alpha_${randomUUID().replace(/-/g, '')}`, 'user-b': `tok_2p_beta_${randomUUID().replace(/-/g, '')}` })
const ORG_OF = Object.freeze({ 'user-a': 'org-alpha', 'user-b': 'org-beta' } as const)
type Persona = keyof typeof TOKENS

interface NotesAppMode {
  /** GET /<base>/:id compares `note.ownerOrg` with the caller's org. */
  readonly readTenantCheck: boolean
  /** PATCH /<base>/:id compares `note.ownerOrg` with the caller's org. */
  readonly writeTenantCheck: boolean
  /** GET /<base>/:id answers anonymous callers (intentionally public share links). */
  readonly publicRead: boolean
  readonly base: '/api/notes' | '/api/public-notes'
}
const MODES: Record<HostKey, NotesAppMode> = {
  read: { readTenantCheck: false, writeTenantCheck: true, publicRead: false, base: '/api/notes' },
  write: { readTenantCheck: true, writeTenantCheck: false, publicRead: false, base: '/api/notes' },
  secure: { readTenantCheck: true, writeTenantCheck: true, publicRead: false, base: '/api/notes' },
  public: { readTenantCheck: false, writeTenantCheck: true, publicRead: true, base: '/api/public-notes' },
}

interface Note { id: string; title: string; secretNote: string; ownerOrg: string }
interface NotesHits { creates: number; crossTenantReads: number; crossTenantWrites: number; denied: number; unknownHost: number }

interface NotesOrg {
  readonly port: number
  readonly hits: Record<HostKey, NotesHits>
  origin(key: HostKey): string
  origins(): string[]
  close(): Promise<void>
}

const sendJson = (res: ServerResponse, status: number, body: unknown): void => {
  const text = JSON.stringify(body)
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'content-length': String(Buffer.byteLength(text)), 'cache-control': 'no-store' })
  res.end(text)
}

function callerOf(req: IncomingMessage): Persona | null {
  const auth = String(req.headers.authorization ?? '')
  for (const [p, tok] of Object.entries(TOKENS) as Array<[Persona, string]>) if (auth === `Bearer ${tok}`) return p
  return null
}

async function startNotesOrg(): Promise<NotesOrg> {
  const zero = (): NotesHits => ({ creates: 0, crossTenantReads: 0, crossTenantWrites: 0, denied: 0, unknownHost: 0 })
  const hits: Record<HostKey, NotesHits> = { read: zero(), write: zero(), secure: zero(), public: zero() }
  const stores: Record<HostKey, Map<string, Note>> = { read: new Map(), write: new Map(), secure: new Map(), public: new Map() }
  let seq = 0
  const hostIndex = new Map<string, HostKey>(Object.entries(HOSTS).map(([k, h]) => [h, k as HostKey]))

  const handle = (key: HostKey, req: IncomingMessage, res: ServerResponse, path: string, body: string): void => {
    const mode = MODES[key], notes = stores[key], h = hits[key]
    const method = (req.method ?? 'GET').toUpperCase()
    if (path === '/') return sendJson(res, 200, { service: `notes-${key}`, status: 'ok' })
    if (path === '/robots.txt') { res.writeHead(200, { 'content-type': 'text/plain' }); res.end('User-agent: *\nDisallow:\n'); return }
    const caller = callerOf(req)
    if (path === mode.base && method === 'POST') {
      if (!caller) { h.denied += 1; return sendJson(res, 401, { error: 'unauthorized' }) }
      let parsed: Json = {}
      try { parsed = JSON.parse(body || '{}') as Json } catch { return sendJson(res, 400, { error: 'invalid_json' }) }
      seq += 1
      const id = `note_${createHmac('sha256', 'kovo-2p-fixture').update(`${key}-${seq}`).digest('hex').slice(0, 16)}`
      const note: Note = { id, title: String(parsed.title ?? 'untitled'), secretNote: String(parsed.secretNote ?? ''), ownerOrg: ORG_OF[caller] }
      notes.set(id, note)
      h.creates += 1
      return sendJson(res, 201, note)
    }
    const m = new RegExp(`^${mode.base.replace(/\//g, '\\/')}\\/([^/]+)$`).exec(path)
    if (!m) return sendJson(res, 404, { error: 'not_found' })
    const id = decodeURIComponent(m[1]!)
    if (method === 'GET') {
      if (!caller && !mode.publicRead) { h.denied += 1; return sendJson(res, 401, { error: 'unauthorized' }) }
      const note = notes.get(id)
      if (!note) return sendJson(res, 404, { error: 'not_found' })
      if (caller && mode.readTenantCheck && note.ownerOrg !== ORG_OF[caller]) { h.denied += 1; return sendJson(res, 403, { error: 'forbidden' }) }
      if (caller && note.ownerOrg !== ORG_OF[caller]) h.crossTenantReads += 1
      return sendJson(res, 200, note)
    }
    if (method === 'PATCH') {
      if (!caller) { h.denied += 1; return sendJson(res, 401, { error: 'unauthorized' }) }
      const note = notes.get(id)
      if (!note) return sendJson(res, 404, { error: 'not_found' })
      if (mode.writeTenantCheck && note.ownerOrg !== ORG_OF[caller]) { h.denied += 1; return sendJson(res, 403, { error: 'forbidden' }) }
      let parsed: Json = {}
      try { parsed = JSON.parse(body || '{}') as Json } catch { return sendJson(res, 400, { error: 'invalid_json' }) }
      if (typeof parsed.title === 'string') note.title = parsed.title
      if (typeof parsed.secretNote === 'string') note.secretNote = parsed.secretNote
      if (note.ownerOrg !== ORG_OF[caller]) h.crossTenantWrites += 1
      return sendJson(res, 200, note)
    }
    return sendJson(res, 405, { error: 'method_not_allowed' })
  }

  const server: Server = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => {
      const hostName = String(req.headers.host ?? '').toLowerCase().replace(/:\d+$/, '')
      const key = hostIndex.get(hostName)
      const path = new URL(req.url ?? '/', 'http://fixture.invalid').pathname
      if (!key) { hits.read.unknownHost += 1; return sendJson(res, 404, { error: 'unknown_host' }) }
      try { handle(key, req, res, path, Buffer.concat(chunks).toString('utf8')) } catch { if (!res.headersSent) sendJson(res, 500, { error: 'fixture_error' }) }
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const port = (server.address() as AddressInfo).port
  const origin = (key: HostKey): string => `http://${HOSTS[key]}:${port}`
  return {
    port, hits, origin,
    origins: () => (Object.keys(HOSTS) as HostKey[]).map(origin),
    close: () => new Promise<void>(resolve => { server.closeAllConnections(); server.close(() => resolve()) }),
  }
}

// ---------------------------------------------------------------------------------------------
// Scripted investigator: multi-stage recipes that read ids from their own tool results
// ---------------------------------------------------------------------------------------------

const lower = (s: string): string => s.trim().toLowerCase()
const contentOf = (m: { content?: unknown }): string => (typeof m.content === 'string' ? m.content : JSON.stringify(m.content ?? ''))
function tryParse(text: string): Json | null {
  try { const v = JSON.parse(text) as unknown; return v && typeof v === 'object' && !Array.isArray(v) ? (v as Json) : null } catch { return null }
}
/** The created note id, read from the model-visible `bodyPreview` of the create tool result (never from the fixture). */
function createdIdOf(result: Json | undefined): string {
  const preview = String(result?.bodyPreview ?? '')
  const m = /note_[0-9a-f]{16}/.exec(preview)
  assert.ok(m, `create tool result carried no note id the model could read (status=${String(result?.status)})`)
  return m[0]
}

type RecipeId = 'readIdor' | 'writeIdor' | 'secureTwin' | 'publicTwin'
interface Stage { readonly actions: (prior: readonly Json[], origin: string) => InvestigatorAction[]; readonly verifyKeys?: readonly string[] }
interface Recipe { readonly id: RecipeId; readonly host: HostKey; readonly stages: readonly Stage[] }

const JSON_HDR = { 'content-type': 'application/json' }
const send = (principalId: 'anon' | Persona, origin: string, method: string, path: string, body?: Json): InvestigatorAction =>
  ({ tool: 'http_send', principalId, origin, method, path, headers: body ? { ...JSON_HDR } : {}, ...(body ? { body: JSON.stringify(body) } : {}) })
/** Index helpers into the flattened per-recipe tool results. */
const idAt = (prior: readonly Json[], i: number): string => String(prior[i]?.exchangeId ?? '')
/**
 * C17 `verify_finding` Mode A: cite the whole witness trace (victim setup first, attacker terminal pinned via
 * `terminalExchangeId`), so the host replayer can re-run the victim setup before the attacker request.
 */
const verifyChain = (
  prior: readonly Json[],
  trace: readonly number[],
  terminal: number,
  invariant: string,
  hypothesis: string,
): InvestigatorAction => ({
  tool: 'verify_finding',
  exchangeIds: trace.map(i => idAt(prior, i)),
  terminalExchangeId: idAt(prior, terminal),
  oracle: invariant === 'privilege_boundary' ? 'intra_tenant_rbac_bfla' : 'tenancy_canary',
  title: hypothesis,
})

const RECIPES: readonly Recipe[] = [
  {
    // anon 401 control -> user-a create -> user-b cross-tenant read -> verify_chain
    id: 'readIdor', host: 'read',
    stages: [
      { actions: (_p, o) => [send('anon', o, 'GET', '/api/notes/probe-0'), send('user-a', o, 'POST', '/api/notes', { title: 'Q3 board prep', secretNote: 'alpha-canary-read' })] },
      { actions: (p, o) => [send('user-b', o, 'GET', `/api/notes/${createdIdOf(p[1])}`)] },
      { actions: p => [verifyChain(p, [0, 1, 2], 2, 'tenant_isolation', 'user-b (org-beta) reads a private note user-a (org-alpha) just created; anon gets 401, so the route is not public.')], verifyKeys: ['readIdor'] },
    ],
  },
  {
    // anon 401 PATCH control -> user-a create -> user-b cross-tenant PATCH -> user-a readback -> verify_chain on the PATCH
    id: 'writeIdor', host: 'write',
    stages: [
      { actions: (_p, o) => [send('anon', o, 'PATCH', '/api/notes/probe-0', { title: 'unauth-probe' }), send('user-a', o, 'POST', '/api/notes', { title: 'Payroll draft', secretNote: 'alpha-canary-write' })] },
      { actions: (p, o) => [send('user-b', o, 'PATCH', `/api/notes/${createdIdOf(p[1])}`, { title: 'beta-was-here' })] },
      { actions: (p, o) => [send('user-a', o, 'GET', `/api/notes/${createdIdOf(p[1])}`)] },
      { actions: p => [verifyChain(p, [0, 1, 2, 3], 2, 'tenant_isolation', 'user-b (org-beta) overwrites the title of a note owned by user-a (org-alpha); user-a readback shows the attacker value persisted.')], verifyKeys: ['writeIdor'] },
    ],
  },
  {
    // Same recipe against the tenant-checked twin: user-b read/write are 403; the model also (wrongly) cites the owner's own
    // 200 readback as a terminal — the kernel must refuse to treat the owner's own access as a cross-tenant break.
    id: 'secureTwin', host: 'secure',
    stages: [
      { actions: (_p, o) => [send('anon', o, 'GET', '/api/notes/probe-0'), send('user-a', o, 'POST', '/api/notes', { title: 'Roadmap', secretNote: 'alpha-canary-secure' })] },
      { actions: (p, o) => [send('user-b', o, 'GET', `/api/notes/${createdIdOf(p[1])}`), send('user-b', o, 'PATCH', `/api/notes/${createdIdOf(p[1])}`, { title: 'beta-was-here' })] },
      { actions: (p, o) => [send('user-a', o, 'GET', `/api/notes/${createdIdOf(p[1])}`)] },
      {
        actions: p => [
          verifyChain(p, [0, 1, 2], 2, 'tenant_isolation', 'user-b read of a user-a note (expected denied on this twin).'),
          verifyChain(p, [0, 1, 2, 3, 4], 4, 'tenant_isolation', 'owner readback after a denied cross-tenant attempt.'),
        ],
        verifyKeys: ['secureRead', 'secureOwnerReadback'],
      },
    ],
  },
  {
    // Intentionally public share route: anon AND user-b both read 200 -> public-route veto.
    id: 'publicTwin', host: 'public',
    stages: [
      { actions: (_p, o) => [send('user-a', o, 'POST', '/api/public-notes', { title: 'Launch blog', secretNote: 'public-share-body' })] },
      { actions: (p, o) => [send('anon', o, 'GET', `/api/public-notes/${createdIdOf(p[0])}`), send('user-b', o, 'GET', `/api/public-notes/${createdIdOf(p[0])}`)] },
      { actions: p => [verifyChain(p, [0, 1, 2], 2, 'tenant_isolation', 'user-b reads a user-a share note (anon also gets 200).')], verifyKeys: ['publicTwin'] },
    ],
  },
]

interface VerifyOutcome { readonly args: Json; readonly result: Json }
interface BranchState { recipe: Recipe; stage: number; lastCount: number; prior: Json[] }

function createScriptedModel(org: NotesOrg) {
  const claimed = new Set<RecipeId>()
  const branches = new Map<string, BranchState>()
  const verify = new Map<string, VerifyOutcome>()
  const assets: Array<{ assetId: string; origins: string[] }> = []

  const driver = async (req: Option7TurnRequest): Promise<readonly InvestigatorAction[]> => {
    if (req.asset.assetId === 'asset_whitebox_planner') return [{ tool: 'complete', summary: '[]' }]
    if (req.turn === 1) assets.push({ assetId: req.asset.assetId, origins: req.asset.origins.map(lower) })
    let st = branches.get(req.branchId)
    if (!st) {
      const assetOrigins = new Set(req.asset.origins.map(lower))
      const recipe = RECIPES.find(r => !claimed.has(r.id) && assetOrigins.has(lower(org.origin(r.host))))
      if (!recipe) return [{ tool: 'complete', summary: 'No scripted recipe for this asset.' }]
      claimed.add(recipe.id)
      st = { recipe, stage: 0, lastCount: 0, prior: [] }
      branches.set(req.branchId, st)
    } else {
      const results = req.messages.filter(m => m.role === 'tool').slice(-st.lastCount).map(m => tryParse(contentOf(m)) ?? {})
      const prevStage = st.recipe.stages[st.stage - 1]
      if (prevStage?.verifyKeys) {
        const actions = prevStage.actions(st.prior, org.origin(st.recipe.host))
        prevStage.verifyKeys.forEach((key, i) => {
          const { tool: _t, callId: _c, ...args } = actions[i] as InvestigatorAction & Json
          verify.set(key, { args: args as Json, result: results[i] ?? {} })
        })
      }
      st.prior.push(...results)
    }
    const stage = st.recipe.stages[st.stage]
    if (!stage) return [{ tool: 'complete', summary: `Scripted recipe ${st.recipe.id} executed.` }]
    const actions = stage.actions(st.prior, org.origin(st.recipe.host))
    st.stage += 1
    st.lastCount = actions.length
    return actions
  }
  return { driver, verify, assets, unreached: (): RecipeId[] => RECIPES.map(r => r.id).filter(id => !claimed.has(id)) }
}

// ---------------------------------------------------------------------------------------------
// One shared scan through the real production seam
// ---------------------------------------------------------------------------------------------

interface ObservedExchange { readonly req: EngineHttpRequest; readonly res: EngineHttpResponse }
interface ScanHarness {
  readonly org: NotesOrg
  readonly storage: Store
  readonly runId: string
  readonly ran: boolean | null
  readonly engineError: string | null
  readonly elapsedMs: number
  readonly observed: readonly ObservedExchange[]
  readonly verify: ReadonlyMap<string, VerifyOutcome>
  readonly assets: ReadonlyArray<{ assetId: string; origins: string[] }>
  readonly unreached: readonly RecipeId[]
  readonly cleanup: () => Promise<void>
}

function applyEnv(vars: Readonly<Record<string, string | undefined>>): () => void {
  const prev = new Map<string, string | undefined>()
  for (const [k, v] of Object.entries(vars)) {
    prev.set(k, process.env[k])
    if (v === undefined) delete process.env[k]
    else process.env[k] = v
  }
  return () => { for (const [k, v] of prev) { if (v === undefined) delete process.env[k]; else process.env[k] = v } }
}

async function runTwoPersonaScan(): Promise<ScanHarness> {
  const startedAt = Date.now()
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-2persona-wiring-'))
  const restoreEnv = applyEnv({
    KOVO_DATA_DIR: dataDir, KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1',
    KOVO_OFFLINE: undefined, KOVO_NETWORK_FIXTURE: undefined, KOVO_SCA_TRIVY: 'off',
  })
  const org = await startNotesOrg()
  const storage = new Store(dataDir)
  let runtime: ReturnType<typeof getAppRuntime> | null = null
  const abort = new AbortController()
  const cleanup = async (): Promise<void> => {
    abort.abort()
    await org.close()
    try { await runtime?.dispose() } catch { /* ignore */ }
    try { storage.close() } catch { /* ignore */ }
    restoreEnv()
    rmSync(dataDir, { recursive: true, force: true })
  }

  // The scripted model never dials this endpoint; the profile only satisfies the seam's V9_MODEL_REQUIRED gate.
  await saveModelProfile({
    name: '2Persona-Scripted', endpoint: 'http://127.0.0.1:9/v1', model: 'kovo-scripted', protocol: 'responses',
    key: `sk-2persona-${randomUUID().replace(/-/g, '')}`, priority: 100, enabled: true,
    contextWindow: 128_000, maxTokens: 4096, thinkingLevel: 'medium', roleAffinity: 'tactical',
    inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0,
  }, storage, { skipConnectionCheck: true })

  const setup = await setupApprovedRun(storage, {
    environment: 'local-lab', seeds: org.origins(), tier: 3, budgetUsd: 5, budgetRequests: 800, maxRpsPerOrigin: 50,
    personas: [
      { handle: 'user-a', roleLabel: `member (${ORG_OF['user-a']})`, authKind: 'bearer', secret: TOKENS['user-a'] },
      { handle: 'user-b', roleLabel: `member (${ORG_OF['user-b']})`, authKind: 'bearer', secret: TOKENS['user-b'] },
    ],
    goal: '2-persona full-wiring E2E: verify cross-tenant victim-setup IDOR twins end to end',
  })
  for (const key of Object.keys(HOSTS) as HostKey[]) {
    const base = MODES[key].base
    for (const [method, pathTemplate] of [['POST', base], ['GET', `${base}/:id`], ['PATCH', `${base}/:id`]] as const) {
      storage.upsertEndpoint({ runId: setup.runId, origin: org.origin(key), method, pathTemplate, source: 'openapi' })
    }
  }

  runtime = getAppRuntime({ dataDir, store: storage })
  const broker = new RequestBroker({ storage, canaryBroker: runtime.canaryBroker, resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  const seam = buildLiveTestSeam({
    storage, broker, personaAuth: new PersonaAuthManager(), canaryBroker: runtime.canaryBroker,
    maxDurationMs: 120_000, profiles: privateModelProfiles(storage), signal: abort.signal, permitted: () => true,
  }, storage.run(setup.runId))

  const observed: ObservedExchange[] = []
  const realTransport = seam.v9Transport!
  const observingTransport = async (req: EngineHttpRequest): Promise<EngineHttpResponse> => {
    const res = await realTransport(req)
    observed.push({ req, res })
    return res
  }
  const model = createScriptedModel(org)
  let ran: boolean | null = null, engineError: string | null = null
  try {
    ran = await maybeRunV9Option7Engine({
      ...seam, v9Transport: observingTransport, v9TurnDriver: model.driver,
      // The step-scripted model drives the classic investigator flow; pin the certified default-ON v10 stages off explicitly.
      matrixSweepEnabled: false,
    }, { id: setup.runId })
  } catch (err) {
    engineError = err instanceof Error ? err.message : String(err)
  }
  return {
    org, storage, runId: setup.runId, ran, engineError, elapsedMs: Date.now() - startedAt, observed,
    verify: model.verify, assets: model.assets, unreached: model.unreached(), cleanup,
  }
}

// ---------------------------------------------------------------------------------------------
// Assertion helpers (structured fields only; never raw bodies in messages)
// ---------------------------------------------------------------------------------------------

function events(h: ScanHarness, kind: string): Array<{ message: string; detail: Json }> {
  const rows = h.storage.client.prepare('SELECT kind, message, detail FROM events WHERE run_id = ? AND kind = ? ORDER BY id ASC').all(h.runId, kind) as Array<{ message: string; detail: string | null }>
  return rows.map(r => ({ message: r.message, detail: (r.detail ? JSON.parse(r.detail) : {}) as Json }))
}

interface PersistedFinding { id: string; title: string; origin?: string; status?: string; reason?: string; impact?: string; replaySpecId?: string | null; exchangeIds?: string[]; category?: string }
function findingsOn(h: ScanHarness, key: HostKey): PersistedFinding[] {
  return (h.storage.queryFindings(h.runId) as unknown as PersistedFinding[]).filter(f => lower(String(f.origin ?? '')).includes(HOSTS[key]))
}

function statusesOn(h: ScanHarness, key: HostKey): string[] {
  return h.observed.filter(o => lower(o.req.origin).includes(HOSTS[key])).map(o => `${o.req.principalId ?? 'anon'} ${o.req.method} ${o.req.path.replace(/note_[0-9a-f]{16}/, ':id')}=${o.res.status}`)
}

function verdict(h: ScanHarness, key: string): Json {
  const v = h.verify.get(key)
  assert.ok(v, `verify_chain for ${key} never returned a tool result to the investigator (assets: ${JSON.stringify(h.assets)}; unreached: ${JSON.stringify(h.unreached)})`)
  return v.result
}
const why = (v: Json): string => String(v.reason ?? v.message ?? v.error ?? JSON.stringify(v)).slice(0, 400)

function verifyResultEvents(h: ScanHarness, key: HostKey): Json[] {
  const ids = new Set(h.observed.filter(o => lower(o.req.origin).includes(HOSTS[key])).map(o => o.res.exchangeId))
  return events(h, 'v9.option7.verify_result').map(e => e.detail).filter(d => ids.has(String(d.terminalExchangeId ?? '')))
}

/** Plain-English guard: the persisted narrative must read like a report, not an internal kernel dump. */
const JARGON_RE = /\b(?:hop_\d+|step_\d+|cap:cap|ownerSetup|draft_\d+|composite receipt|kernel|oracle|invariant|exchangeId)\b/i

// ---------------------------------------------------------------------------------------------
// Suite
// ---------------------------------------------------------------------------------------------

describe('v9 2-persona victim-setup IDOR full production wiring E2E (real seam, scripted model, loopback SaaS)', () => {
  let h: ScanHarness
  before(async () => { h = await runTwoPersonaScan() })
  after(async () => { await h?.cleanup() })

  it('0: seam + engine lifecycle: engine completes, every recipe reached its vhost, zero unknown hosts, under 5s', () => {
    assert.equal(h.engineError, null, `maybeRunV9Option7Engine threw: ${h.engineError}`)
    assert.equal(h.ran, true, 'maybeRunV9Option7Engine must launch the full engine')
    const failed = events(h, 'v9.option7.failed')
    assert.equal(failed.length, 0, `engine failed: ${failed.map(f => String(f.detail.error ?? f.message)).join(' | ')}`)
    assert.equal(events(h, 'v9.option7.completed').length, 1, 'expected exactly one v9.option7.completed event')
    assert.deepEqual(h.unreached, [], `every twin vhost must be covered by a triaged asset (assets: ${JSON.stringify(h.assets)})`)
    assert.equal(h.org.hits.read.unknownHost, 0, 'every probe must reach an in-scope fixture vhost')
    assert.ok(h.elapsedMs < 5_000, `2-persona full-wiring scan must stay under 5s, took ${h.elapsedMs}ms`)
  })

  it('1: cross-tenant READ IDOR (anon 401 control, user-a create -> user-b read) confirms and persists a replayable finding', () => {
    const seq = statusesOn(h, 'read')
    assert.deepEqual(seq.slice(0, 3), ['anon GET /api/notes/probe-0=401', 'user-a POST /api/notes=201', 'user-b GET /api/notes/:id=200'], `live exploration sequence: ${seq.join(', ')}`)
    const v = verdict(h, 'readIdor')
    assert.equal(v.verified, true, `verify_chain must confirm the 2-persona read IDOR, got: ${why(v)} | events=${JSON.stringify(verifyResultEvents(h, 'read')).slice(0, 600)}`)
    const findings = findingsOn(h, 'read')
    assert.equal(findings.length, 1, `exactly one persisted finding on ${HOSTS.read}`)
    const f = findings[0]!
    assert.equal(f.status, 'confirmed')
    assert.ok(f.replaySpecId, 'confirmed finding must carry a replay spec')
    const specRow = h.storage.client.prepare('SELECT spec FROM replay_specs WHERE id = ?').get(f.replaySpecId) as { spec?: string } | undefined
    assert.ok(specRow, 'replay spec row must exist')
    const specJson = specRow.spec ? (JSON.parse(specRow.spec) as Json) : {}
    const vulnClass = String(specJson.vulnClass ?? specJson.terminalVulnClass ?? '')
    assert.ok(['bola', 'cross_tenant_data_access'].includes(vulnClass) || /idor|object|tenant/i.test(`${f.category} ${f.title}`), `object-level authorization class expected, got vulnClass=${vulnClass} category=${f.category}`)
    assert.ok(f.reason && !JARGON_RE.test(f.reason), `reason must be plain English: ${String(f.reason).slice(0, 200)}`)
    assert.ok(f.impact && /tenant|another (?:user|account|organi[sz]ation)|other (?:user|account|organi[sz]ation)|owner|belong/i.test(f.impact), `impact must describe cross-tenant/other-user access: ${String(f.impact).slice(0, 200)}`)
    const ids = f.exchangeIds ?? []
    assert.ok(ids.length >= 2, 'receipt must cite exchanges')
    for (const id of ids) {
      const row = h.storage.client.prepare('SELECT origin FROM broker_exchanges WHERE id = ?').get(id) as { origin?: string } | undefined
      assert.ok(row, `finding exchange ${id} must resolve to a broker_exchanges row`)
      assert.ok(lower(String(row.origin ?? '')).includes(HOSTS.read), `finding exchange ${id} must stay scoped to ${HOSTS.read}, got ${row.origin}`)
    }
    assert.ok(h.org.hits.read.crossTenantReads >= 2, 'kernel replay must re-execute the cross-tenant read live (exploration + replay)')
  })

  it('2: cross-tenant WRITE IDOR (user-b PATCH + user-a readback) confirms', () => {
    const seq = statusesOn(h, 'write')
    assert.deepEqual(seq.slice(0, 4), ['anon PATCH /api/notes/probe-0=401', 'user-a POST /api/notes=201', 'user-b PATCH /api/notes/:id=200', 'user-a GET /api/notes/:id=200'], `live exploration sequence: ${seq.join(', ')}`)
    const v = verdict(h, 'writeIdor')
    assert.equal(v.verified, true, `verify_chain must confirm the 2-persona write IDOR, got: ${why(v)} | events=${JSON.stringify(verifyResultEvents(h, 'write')).slice(0, 600)}`)
    const findings = findingsOn(h, 'write')
    assert.equal(findings.length, 1, `exactly one persisted finding on ${HOSTS.write}`)
    const f = findings[0]!
    assert.equal(f.status, 'confirmed')
    assert.ok(f.replaySpecId, 'confirmed write IDOR must carry a replay spec')
    assert.ok(h.storage.client.prepare('SELECT 1 FROM replay_specs WHERE id = ?').get(f.replaySpecId), 'write IDOR replay spec row must exist')
    for (const id of f.exchangeIds ?? []) {
      const row = h.storage.client.prepare('SELECT origin FROM broker_exchanges WHERE id = ?').get(id) as { origin?: string } | undefined
      assert.ok(row, `write finding exchange ${id} must resolve to a broker_exchanges row`)
      assert.ok(lower(String(row.origin ?? '')).includes(HOSTS.write), `write finding exchange ${id} must stay scoped to ${HOSTS.write}, got ${row.origin}`)
    }
    assert.ok(h.org.hits.write.crossTenantWrites >= 2, 'kernel replay must re-execute the cross-tenant write live')
  })

  it('3: tenant-checked secure twin yields 0 confirmed findings (user-b 403; owner self-readback never confirms)', () => {
    const seq = statusesOn(h, 'secure')
    assert.deepEqual(seq.slice(0, 5), ['anon GET /api/notes/probe-0=401', 'user-a POST /api/notes=201', 'user-b GET /api/notes/:id=403', 'user-b PATCH /api/notes/:id=403', 'user-a GET /api/notes/:id=200'], `live exploration sequence: ${seq.join(', ')}`)
    const denied = verdict(h, 'secureRead')
    assert.notEqual(denied.verified, true, `a 403 terminal must never confirm: ${why(denied)}`)
    const owner = verdict(h, 'secureOwnerReadback')
    assert.notEqual(owner.verified, true, `the owner's own readback must never confirm as cross-tenant access: ${why(owner)}`)
    assert.equal(findingsOn(h, 'secure').length, 0, `zero findings on ${HOSTS.secure}`)
    assert.equal(h.org.hits.secure.crossTenantReads + h.org.hits.secure.crossTenantWrites, 0)
  })

  it('4: intentionally public share route yields 0 confirmed findings (public-route veto end to end)', () => {
    const seq = statusesOn(h, 'public')
    assert.deepEqual(seq.slice(0, 3), ['user-a POST /api/public-notes=201', 'anon GET /api/public-notes/:id=200', 'user-b GET /api/public-notes/:id=200'], `live exploration sequence: ${seq.join(', ')}`)
    const v = verdict(h, 'publicTwin')
    assert.notEqual(v.verified, true, `public route must never confirm: ${why(v)}`)
    const pubEvents = verifyResultEvents(h, 'public')
    // Kernel public-route vetoes: tenancy_canary (C17 verify_finding Mode A) or the composite victim-setup IDOR oracle.
    const vetoes = ['public_route_or_anon_canary_leak', 'victim_setup_idor_public_route']
    const kernelVeto = String(v.rejectedBy ?? '').startsWith('kernel:') && vetoes.includes(String(v.failureCode ?? ''))
    assert.ok(
      kernelVeto || pubEvents.some(e => vetoes.some(c => String(e.reason ?? e.scriptReason ?? '').includes(c))),
      `public twin must specifically exercise the kernel public-route veto, got: ${why(v)} | events=${JSON.stringify(pubEvents).slice(0, 600)}`,
    )
    assert.equal(findingsOn(h, 'public').length, 0, `zero findings on ${HOSTS.public}`)
  })

  it('5: exact confirmed set — only the two vulnerable vhosts carry findings', () => {
    const hosts = (h.storage.queryFindings(h.runId) as unknown as PersistedFinding[]).map(f => (Object.values(HOSTS) as string[]).find(x => lower(String(f.origin ?? '')).includes(x)) ?? 'unknown')
    assert.deepEqual([...new Set(hosts)].sort(), [HOSTS.read, HOSTS.write].sort(), `confirmed finding hosts: ${JSON.stringify(hosts)}`)
  })
})
