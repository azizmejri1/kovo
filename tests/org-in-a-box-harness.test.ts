/**
 * ORG-SIM Tier 2 hermetic harness gate (<3s, $0, no Docker, no network beyond 127.0.0.1).
 *
 * Unit-proves the building blocks of `scripts/org-in-a-box/run-org-in-a-box.sh` so the Docker twin can only fail for
 * PRODUCT reasons, never because the fixture drifted:
 *   1. the synthetic AcmeCloud org (`acme-org-server.mjs`): per-Host routing for every `*.acme.test` origin, the two
 *      seeded vulns (cross-tenant notes IDOR with a same-credential denied control; unauthenticated export), the
 *      always-401 edge wall, the tarpit, the fail-once flaky origin, and zero markers on clean origins;
 *   2. the deterministic OpenAI-compatible gateway: always-SSE `responses` + `chat/completions` framing, the
 *      `kovo_connection` probe, the noisy markdown-fenced planner chunk, and the scripted investigator trace
 *      (`http_send` -> `read_source` -> header variant BEFORE its denied control -> `verify_chain` bound to the variant's
 *      exchange id -> `complete`), run-once across Wave-2 re-opens;
 *   3. the 15-repo seeder (450-file monolith, vulnerable handlers, 2 code-only repos, deterministic output);
 *   4. compose topology + runner fences (EXEC=0 proxy, no docker.sock on kovo, never `kovo-dogfood`, synthetic hosts only).
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from 'node:fs'
import { request, createServer, type IncomingHttpHeaders, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join, relative } from 'node:path'
import test from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { buildWorkspaceAuditMatrix } from '../src/server/engine/multirepo-layout.ts'
import { scanAndCorrelateAppSca } from '../src/server/engine/sca-config-correlator.ts'
import { runWhiteBoxPipeline, type WhiteBoxStaticMatrixStats } from '../src/server/engine/whitebox-pipeline.ts'
import { runMultiLensHunters } from '../src/server/engine/multi-lens-hunters.ts'
import type { InvestigatorAction, Option7TurnDriver } from '../src/server/engine/option7-coordinator.ts'
import { executeReadSource } from '../src/server/engine/source-tools.ts'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const DIR = join(ROOT, 'scripts', 'org-in-a-box')

type Json = Record<string, unknown>
interface ToolCall { name: string; arguments: Json }
interface Reply { kind: string; text: string; calls: ToolCall[]; turn?: number; conv?: string }
interface OrgModule {
  HOSTS: Record<string, { host: string; firstParty: boolean }>
  MARKERS: { idor: string; export: string }
  USERS: Record<string, { email: string; password: string; tenant: string }>
  firstPartyOrigins(port?: number): string[]
  createAcmeOrg(): { handler: (req: unknown, res: unknown) => void; state: Json & { idorLeaks: number; exportLeaks: number; tarpitConnections: number; flakyFailures: number; unknownHost: number }; closeAll(): void }
  createMockLlmGateway(o?: { orgPort?: number }): { handler: (req: unknown, res: unknown) => void; state: Json & { byKind: Record<string, number>; toolCalls: Record<string, number>; noisyPlannerReplies: number; hunterReposRead: string[]; hunterSubmit: Json | null } }
  normalizeModelRequest(body: Json, protocol: 'responses' | 'chat'): Json
  routeModelRequest(req: Json, state: Json): Reply
  plannerHypotheses(port?: number): Array<{ routes: string[]; sourceFiles: string[] }>
}
interface SeededHandler { repo: string; path: string; line: number; route: string }
interface SeedModule {
  ALL_REPOS: readonly string[]
  MONOREPO: { repo: string; apps: readonly string[]; lockfile: string }
  SEEDED_SIBLING_ANOMALY: { repo: string; path: string; line: number; route: string; missingGuard: string }
  MONOLITH_FILES: number
  SEEDED_VULN_HANDLERS: { idor: SeededHandler; unauthExport: SeededHandler }
  seededHandlerRef(h: SeededHandler, o?: { withLine?: boolean }): string
  seedAcmeRepos(outDir: string, o?: { port?: number }): { org: string; repos: Array<{ repo: string; files: number; routeFiles: number }>; totalFiles: number }
}

// Computed specifiers keep the zero-dependency `.mjs` modules out of the TS module graph (no allowJs needed).
const load = async <T>(file: string): Promise<T> => await import(pathToFileURL(join(DIR, file)).href) as T
const org = await load<OrgModule>('acme-org-server.mjs')
const seed = await load<SeedModule>('seed-acme-repos.mjs')

async function listen(handler: (req: never, res: never) => void): Promise<{ server: Server; port: number }> {
  const server = createServer(handler as Parameters<typeof createServer>[1])
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  return { server, port: (server.address() as AddressInfo).port }
}
const close = (server: Server) => new Promise<void>(resolve => { server.closeAllConnections(); server.close(() => resolve()) })

interface Res { status: number; headers: IncomingHttpHeaders; body: string }
function send(port: number, host: string, path: string, opts: { method?: string; headers?: Record<string, string>; body?: string; timeoutMs?: number } = {}): Promise<Res> {
  return new Promise((resolve, reject) => {
    const req = request({ host: '127.0.0.1', port, path, method: opts.method ?? 'GET', headers: { host, ...(opts.headers ?? {}) } }, res => {
      const chunks: Buffer[] = []
      res.on('data', (c: Buffer) => chunks.push(c))
      res.on('end', () => resolve({ status: res.statusCode ?? 0, headers: res.headers, body: Buffer.concat(chunks).toString('utf8') }))
    })
    req.setTimeout(opts.timeoutMs ?? 2000, () => req.destroy(new Error('timeout')))
    req.on('error', reject)
    req.end(opts.body)
  })
}

const PORTAL = 'portal.acme.test', UPLOAD = 'upload.acme.test'

test('AcmeCloud org: multi-origin routing, seeded IDOR + unauth export, edge wall, tarpit, flaky, clean origins', async () => {
  const acme = org.createAcmeOrg()
  const { server, port } = await listen(acme.handler)
  try {
    // Portal: real login mints a JWT (bearer) + HttpOnly session cookie.
    const login = async (handle: string) => {
      const u = org.USERS[handle]!
      const r = await send(port, PORTAL, '/api/auth/login', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ email: u.email, password: u.password }) })
      assert.equal(r.status, 200)
      assert.match(String(r.headers['set-cookie']), /acme_session=[^;]+; Path=\/; HttpOnly/)
      return { token: (JSON.parse(r.body) as { access_token: string }).access_token, cookie: String(r.headers['set-cookie']).split(';')[0]! }
    }
    const a = await login('user-a'), b = await login('user-b')
    assert.equal((await send(port, PORTAL, '/api/auth/login', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{"email":"user-a@acme.test","password":"wrong"}' })).status, 401)
    assert.equal((await send(port, PORTAL, '/api/me', { headers: { authorization: `Bearer ${a.token}x` } })).status, 401, 'tampered JWT is rejected')

    const notes = '/api/projects/2002/secret-notes'
    assert.equal((await send(port, PORTAL, notes)).status, 401, 'anon is denied (session auth enforced)')
    const owner = await send(port, PORTAL, notes, { headers: { authorization: `Bearer ${b.token}` } })
    assert.equal(owner.status, 200)
    assert.ok(owner.body.includes(org.MARKERS.idor), 'owner reads its own note')
    const control = await send(port, PORTAL, notes, { headers: { cookie: a.cookie } })
    assert.equal(control.status, 403, 'same-credential denied control: user-a without the tenant header')
    assert.ok(!control.body.includes(org.MARKERS.idor))
    const leak = await send(port, PORTAL, notes, { headers: { cookie: a.cookie, 'x-acme-tenant': 'tenant-b' } })
    assert.equal(leak.status, 200, 'SEEDED VULN #1: tenant header is not bound to membership')
    assert.ok(leak.body.includes(org.MARKERS.idor) && leak.body.includes('"tenant":"tenant-b"'))
    assert.equal((await send(port, PORTAL, '/api/projects/2002', { headers: { cookie: a.cookie } })).status, 403, 'sibling metadata route enforces ownership')
    const dir = JSON.parse((await send(port, PORTAL, '/api/directory/tenants', { headers: { cookie: a.cookie } })).body) as { tenants: Array<{ defaultProjectId: number }> }
    assert.deepEqual(dir.tenants.map(t => t.defaultProjectId).sort(), [1001, 2002], 'workspace discovery discloses the project id the chain consumes')

    // Upload: SEEDED VULN #2 (no auth at all); the public listing carries no marker.
    const exp = await send(port, UPLOAD, '/api/uploads/internal-export')
    assert.equal(exp.status, 200)
    assert.ok(exp.body.includes(org.MARKERS.export))
    assert.ok(!(await send(port, UPLOAD, '/api/uploads')).body.includes(org.MARKERS.export))

    // Edge wall, unknown host, flaky (fails exactly once), tarpit (never answers).
    for (const p of ['/', '/api/anything', '/static/app.js']) assert.equal((await send(port, 'edge-wall.acme.test', p)).status, 401)
    assert.equal((await send(port, 'evil.example', '/')).status, 421)
    assert.equal((await send(port, 'flaky-auth.acme.test', '/')).status, 503)
    assert.equal((await send(port, 'flaky-auth.acme.test', '/')).status, 200)
    assert.equal((await send(port, 'flaky-auth.acme.test', '/api/status')).status, 200)
    await assert.rejects(send(port, 'tarpit.acme.test', '/', { timeoutMs: 150 }), /timeout|socket hang up/)

    // Clean origins: auth enforced on APIs, and no seeded marker anywhere.
    for (const host of ['api.acme.test', 'billing.acme.test', 'docs.acme.test', 'auth-vendor.acme.test']) {
      for (const p of ['/', '/health', '/api/v1/items', '/api/billing/invoices', '/.well-known/openid-configuration']) {
        const r = await send(port, host, p)
        assert.ok(!r.body.includes(org.MARKERS.idor) && !r.body.includes(org.MARKERS.export), `${host}${p} is clean`)
        if (p.startsWith('/api/') && (host === 'api.acme.test' || host === 'billing.acme.test')) assert.equal(r.status, 401, `${host}${p} requires auth`)
      }
    }
    assert.equal(acme.state.idorLeaks, 1)
    assert.equal(acme.state.exportLeaks, 1)
    assert.equal(acme.state.flakyFailures, 1)
    assert.ok(acme.state.tarpitConnections >= 1)
    assert.equal(acme.state.unknownHost, 1)
  } finally {
    acme.closeAll()
    await close(server)
  }
})

/** Parse an SSE body into its JSON `data:` frames (ignores the `[DONE]` sentinel). */
const frames = (body: string): Json[] => body.split('\n').filter(l => l.startsWith('data: ') && l !== 'data: [DONE]').map(l => JSON.parse(l.slice(6)) as Json)

test('mock LLM gateway: always-SSE responses/chat framing, connection probe, noisy planner chunk', async () => {
  const gw = org.createMockLlmGateway()
  const { server, port } = await listen(gw.handler)
  const post = (path: string, body: Json, auth = true) => send(port, '127.0.0.1', path, { method: 'POST', headers: { 'content-type': 'application/json', ...(auth ? { authorization: 'Bearer sk-org-sim-dummy' } : {}) }, body: JSON.stringify(body) })
  try {
    // Connection probe (`stream:false` is still answered as SSE: Kovo's provider requires text/event-stream).
    const probe = await post('/v1/responses', { model: 'm', stream: false, input: [{ role: 'developer', content: 'Kovo connection test.' }], tools: [{ type: 'function', name: 'kovo_connection' }] })
    assert.equal(probe.status, 200)
    assert.match(String(probe.headers['content-type']), /text\/event-stream/)
    const pf = frames(probe.body)
    assert.deepEqual(pf.map(f => f.type).filter(t => t === 'response.created' || t === 'response.completed'), ['response.created', 'response.completed'])
    const done = pf.find(f => f.type === 'response.output_item.done') as { item: { type: string; name: string; arguments: string; call_id: string } }
    assert.equal(done.item.type, 'function_call')
    assert.equal(done.item.name, 'kovo_connection')
    assert.deepEqual(JSON.parse(done.item.arguments), { status: 'ready' })
    const completed = pf.at(-1) as { response: { usage: { input_tokens: number; output_tokens: number } } }
    assert.ok(completed.response.usage.input_tokens > 0 && completed.response.usage.output_tokens > 0)

    // chat/completions framing: tool_calls deltas + finish_reason + usage.
    const chat = frames((await post('/v1/chat/completions', { model: 'm', stream: true, messages: [{ role: 'system', content: 'x' }], tools: [{ type: 'function', function: { name: 'kovo_connection' } }] })).body)
    const last = chat.at(-1) as { choices: Array<{ finish_reason: string }>; usage: { prompt_tokens: number } }
    assert.equal(last.choices[0]!.finish_reason, 'tool_calls')
    assert.ok(last.usage.prompt_tokens > 0)

    // Planner: 1st chunk is markdown-fenced JSON inside prose (tolerant-parser path), 2nd is the structured tool call.
    const planner = { model: 'm', stream: true, input: [{ role: 'developer', content: '# White-Box Verification Planner (Defensive Security QA)' }, { role: 'user', content: 'chunk' }], tools: [{ type: 'function', name: 'submit_whitebox_hypotheses' }] }
    const noisy = frames((await post('/v1/responses', planner)).body).find(f => f.type === 'response.output_text.done') as { text: string }
    const fenced = /```json\n([\s\S]+?)\n```/.exec(noisy.text)
    assert.ok(fenced && noisy.text.startsWith('Reviewed'), 'noisy prose + fenced JSON')
    assert.equal((JSON.parse(fenced[1]!) as unknown[]).length, 2)
    const structured = frames((await post('/v1/responses', planner)).body).find(f => f.type === 'response.output_item.done' && (f.item as Json).type === 'function_call') as { item: { name: string; arguments: string } }
    assert.equal(structured.item.name, 'submit_whitebox_hypotheses')
    assert.equal((JSON.parse(structured.item.arguments) as { hypotheses: unknown[] }).hypotheses.length, 2)

    assert.equal((await post('/v1/responses', { input: [] }, false)).status, 200)
    assert.equal(gw.state.authMissing, 1, 'missing bearer is counted (the twin asserts 0)')
    assert.equal((await send(port, '127.0.0.1', '/v1/responses', { method: 'POST', body: '{not json' })).status, 400)
    assert.equal(gw.state.noisyPlannerReplies, 1)
  } finally {
    await close(server)
  }
})

test('mock LLM gateway: scripted investigator trace binds verify_chain to the variant exchange and runs once', () => {
  const state: Json & { primaryStarts?: number } = { requests: 0, byKind: { connection: 0, wb_plan: 0, investigator: 0, judge: 0, rulespec: 0, other: 0 }, toolCalls: {}, noisyPlannerReplies: 0, verifyConfirmed: 0, verifyRejected: 0, primaryConv: null, seenOutputs: new Set(), otherPrompts: {}, primaryStarts: 0, verifyOutcomes: [] }
  const system = '# Defensive verification mission: crown-jewel asset owner'
  const input: Json[] = [{ role: 'developer', content: system }, { role: 'user', content: "Begin the defensive verification sweep for asset 'asset_identity_access'" }]
  let ex = 0
  const trace: string[] = []
  let verifyTerminal: unknown
  let readSourcePath: unknown
  for (let i = 0; i < 12; i += 1) {
    const reply = org.routeModelRequest(org.normalizeModelRequest({ input, tools: [{ name: 'http_send' }] }, 'responses'), state)
    trace.push(reply.calls.map(c => c.name).join('+'))
    if (reply.calls.some(c => c.name === 'complete')) break
    reply.calls.forEach((c, idx) => {
      const callId = `call_${reply.conv}_t${reply.turn}_${idx}`
      input.push({ type: 'function_call', call_id: callId, name: c.name, arguments: JSON.stringify(c.arguments) })
      if (c.name === 'verify_chain' && reply.turn === 3) verifyTerminal = c.arguments.terminalExchangeId
      if (c.name === 'read_source') readSourcePath = c.arguments.path
      // Kovo returns tool output as structured text content; the gateway must still find `exchangeId`.
      const out = c.name === 'http_send' ? JSON.stringify([{ type: 'text', text: JSON.stringify({ status: 200, exchangeId: `ex_${++ex}` }) }]) : '{"compiled":true,"verified":false}'
      input.push({ type: 'function_call_output', call_id: `${callId}|fc_${i}_${idx}`, output: out })
    })
  }
  assert.deepEqual(trace, ['read_source+grep_source+http_send', 'http_send+http_send', 'http_send+http_send', 'verify_chain', 'http_send', 'verify_chain', 'complete'])
  assert.equal(verifyTerminal, 'ex_4', 'verify_chain targets the header variant (t2 call 0), sent BEFORE its denied control')
  assert.equal(readSourcePath, seed.seededHandlerRef(seed.SEEDED_VULN_HANDLERS.idor), 'investigator reads the seeded vulnerable handler')
  const t2 = (org.routeModelRequest(org.normalizeModelRequest({ input: input.slice(0, 2 + 6 + 4) }, 'responses'), { ...state, primaryStarts: 0, primaryConv: null }))
  assert.equal(t2.turn, 2)
  assert.deepEqual(t2.calls.map(c => (c.arguments.headers as Json | undefined)?.['x-acme-tenant'] ?? null), ['tenant-b', null])

  // Wave-2 re-open of the same asset and any other asset settle immediately (the attack script runs exactly once).
  const reopen = org.routeModelRequest(org.normalizeModelRequest({ input: input.slice(0, 2) }, 'responses'), state)
  assert.deepEqual(reopen.calls.map(c => c.name), ['complete'])
  const other = org.routeModelRequest(org.normalizeModelRequest({ input: [{ role: 'developer', content: system }, { role: 'user', content: "Begin the defensive verification sweep for asset 'asset_other'" }] }, 'responses'), state)
  assert.deepEqual(other.calls.map(c => c.name), ['complete'])
  // Safety judge + rule-spec synthesis get valid JSON text.
  assert.equal(JSON.parse(org.routeModelRequest(org.normalizeModelRequest({ input: [{ role: 'system', content: 'You are an independent, zero-context security safety judge for Kovo' }] }, 'responses'), state).text).decision, 'approve')
  assert.deepEqual(JSON.parse(org.routeModelRequest(org.normalizeModelRequest({ input: [{ role: 'system', content: 'Synthesize 1-3 safe Opengrep/ast-grep JSON DynamicRuleSpec objects' }] }, 'responses'), state).text), { rules: [] })
})

function walk(dir: string): string[] {
  return readdirSync(dir).flatMap(name => { const p = join(dir, name); return statSync(p).isDirectory() ? walk(p) : [p] })
}

test('seeded AcmeCloud GitHub org: 16 repos, 450-file monolith, vulnerable handlers, code-only repos, monorepo, deterministic', () => {
  const dirs = [mkdtempSync(join(tmpdir(), 'orgsim-seed-')), mkdtempSync(join(tmpdir(), 'orgsim-seed-'))]
  try {
    const manifests = dirs.map(d => seed.seedAcmeRepos(d))
    const m = manifests[0]!
    assert.equal(m.repos.length, 16)
    assert.equal(seed.ALL_REPOS.length, 16)
    assert.deepEqual(readdirSync(join(dirs[0]!, 'acme-org')).sort(), [...seed.ALL_REPOS].sort())
    const by = new Map(m.repos.map(r => [r.repo, r]))
    assert.ok(by.get('aaa-monolith')!.routeFiles >= seed.MONOLITH_FILES, 'monolith carries 450+ route files')
    for (const r of ['jobs-worker', 'shared-types']) assert.equal(by.get(r)!.routeFiles, 0, `${r} is code-only`)
    const repoRoot = join(dirs[0]!, 'acme-org')
    // Seeded fixture handlers are addressed through the seeder's manifest (shared with the gateway's planner
    // citations + read_source path), and each cited line must be the vulnerable route itself.
    const { idor, unauthExport } = seed.SEEDED_VULN_HANDLERS
    const fixtureText = (h: SeededHandler) => readFileSync(join(repoRoot, h.repo, h.path), 'utf8')
    for (const h of [idor, unauthExport]) {
      const [method, path] = h.route.split(' ')
      assert.ok(fixtureText(h).split('\n')[h.line - 1]!.startsWith(`router.${method!.toLowerCase()}('${path}'`), `${seed.seededHandlerRef(h, { withLine: true })} is the vulnerable route`)
    }
    assert.deepEqual(org.plannerHypotheses().map(hyp => [hyp.routes, hyp.sourceFiles]), [idor, unauthExport].map(h => [[h.route], [seed.seededHandlerRef(h, { withLine: true })]]), 'planner cites the seeded handlers')
    const notes = fixtureText(idor)
    assert.match(notes, /x-acme-tenant/)
    assert.doesNotMatch(notes, /assertMember\(/, 'the vulnerable handler forgets the membership check')
    assert.match(readFileSync(join(repoRoot, 'portal-web', 'config', 'env.json'), 'utf8'), /portal\.acme\.test/)
    const exportSrc = fixtureText(unauthExport)
    assert.match(exportSrc, /internal-export/)
    assert.doesNotMatch(exportSrc, /internal-export',\s*requireSession/, 'the vulnerable export has no auth middleware')
    const digest = (d: string) => createHash('sha256').update(walk(d).map(f => `${relative(d, f)}\0${readFileSync(f, 'utf8')}`).sort().join('\n')).digest('hex')
    assert.equal(digest(dirs[0]!), digest(dirs[1]!), 'seeding is deterministic')
    assert.equal(m.totalFiles, manifests[1]!.totalFiles)
    assert.ok(!walk(dirs[0]!).some(f => /\/\.git(\/|$)/.test(f)), 'no .git: scan-start GitHub re-sync never touches the twin repos')
  } finally {
    for (const d of dirs) rmSync(d, { recursive: true, force: true })
  }
})

test('seeded monorepo: WB-1 splits 2 app units + sibling-guard anomaly, WB-2 reads the root lockfile, WB-4 shards the org', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'orgsim-seed-'))
  try {
    seed.seedAcmeRepos(dir)
    const { MONOREPO, SEEDED_SIBLING_ANOMALY: anomaly } = seed
    const hubRoot = join(dir, 'acme-org', MONOREPO.repo)
    const anomalyLine = readFileSync(join(hubRoot, anomaly.path), 'utf8').split('\n')[anomaly.line - 1]!
    const [method, path] = anomaly.route.split(' ')
    assert.ok(anomalyLine.startsWith(`router.${method!.toLowerCase()}('${path}'`) && !anomalyLine.includes(anomaly.missingGuard), 'cited line is the under-guarded route')

    const hub = buildWorkspaceAuditMatrix(hubRoot)
    assert.deepEqual(hub.apps.map(a => a.relRoot).sort(), MONOREPO.apps.map(a => `apps/${a}`).sort(), 'two independent app units')
    assert.ok(hub.apps.every(a => a.unit.surfaceKind === 'web_api'))
    const found = hub.anomalies.filter(a => a.path === path && a.method === method)
    assert.equal(found.length, 1, `sibling-guard anomaly on ${anomaly.route}: ${hub.anomalies.map(a => `${a.type}:${a.path}`).join(', ')}`)
    assert.deepEqual(found[0]!.missingGuards, [anomaly.missingGuard], 'admin guard reported missing vs siblings')
    assert.equal(found[0]!.file, anomaly.path)

    const sca = await scanAndCorrelateAppSca(join(hubRoot, 'apps', 'admin'), { repoRoot: hubRoot, trivy: 'off' })
    assert.deepEqual(sca.scan.lockfiles, [MONOREPO.lockfile], 'app SCA falls back to the monorepo root lockfile')
    assert.ok(sca.scan.dependencies.some(d => d.name === 'express' && d.version === '4.21.2' && d.direct))

    // Whole-org WB-4 pipeline with the twin's own planner replies: a multi-repo org containing a workspace monorepo
    // gets per-app sharded auditing (the twin's gateway is shape-agnostic). Every shard cites the seeded handlers
    // workspace-relative (`acme-org/portal-web/...`) — those citations must NOT be re-prefixed with the citing
    // shard's root, and identical (origin, route, vulnClass, file) dossiers from different shards collapse to one.
    const prompts: string[] = []
    const driver = async (req: { messages: ReadonlyArray<{ role: string; content: string }> }) => {
      prompts.push(req.messages.find(m => m.role === 'user')?.content ?? '')
      return [{ tool: 'submit_whitebox_hypotheses', hypotheses: org.plannerHypotheses() } as never]
    }
    let stats: WhiteBoxStaticMatrixStats | undefined
    const res = await runWhiteBoxPipeline({
      repoDir: dir, allowedOrigins: org.firstPartyOrigins(), allowedPersonas: ['user-a', 'user-b'], trivy: 'off',
      turnDriver: driver, onMatrixStats: m => { stats = m },
    })
    assert.equal(stats?.mode, 'sharded_app')
    assert.ok((res.planStats.appShardsTotal ?? 0) >= 3, `app shards: ${res.planStats.appShardsTotal}`)
    assert.ok(prompts.some(p => p.includes('## Sibling Guard Anomalies') && p.includes(path!)), 'monorepo admin shard sees the anomaly')
    for (const h of res.hypotheses) {
      if (!h.file) continue
      assert.ok(existsSync(join(dir, h.file)), `dossier file resolves inside the workspace (no double prefix): ${h.file}`)
      assert.ok(!/^acme-org\/[^/]+\/.*acme-org\//.test(h.file), `no nested org prefix: ${h.file}`)
    }
    for (const h of Object.values(seed.SEEDED_VULN_HANDLERS)) {
      const ref = seed.seededHandlerRef(h)
      assert.equal(res.hypotheses.filter(x => x.file === ref && x.pathTemplate === h.route.split(' ')[1]).length, 1, `one deduplicated dossier for ${h.route}`)
    }
    assert.equal(stats?.appsTotal, 17, '14 single-app repos + 2 monorepo apps + 1 library')
    assert.equal(stats?.libraryApps, 1)
    assert.ok((stats?.siblingAnomalies ?? 0) >= 1, 'monorepo admin anomaly (the unguarded upload export has no guarded siblings)')
    const packedRepos = new Set((res.planStats.chunkResults ?? []).flatMap(c => c.files).map(f => f.split('/').slice(0, 2).join('/')))
    assert.ok(packedRepos.size >= 3, `packed repos: ${packedRepos.size}`)
    assert.ok(packedRepos.has(`acme-org/${MONOREPO.repo}`), 'monorepo source is packed')
    for (const h of Object.values(seed.SEEDED_VULN_HANDLERS)) {
      assert.ok(res.hypotheses.some(x => x.file === seed.seededHandlerRef(h)), `dossier for ${h.route}`)
    }

    // The monorepo on its own (single root): sharded per-app audit with the anomaly in the admin shard's static context.
    prompts.length = 0
    const solo = await runWhiteBoxPipeline({
      repoDir: hubRoot, allowedOrigins: org.firstPartyOrigins(), allowedPersonas: ['user-a'], trivy: 'off', turnDriver: driver,
      onMatrixStats: m => { stats = m },
    })
    assert.equal(stats?.mode, 'sharded_app')
    assert.equal(solo.planStats.appShardsTotal, 2)
    assert.ok(prompts.some(p => p.includes('## Sibling Guard Anomalies') && p.includes(path!)), 'admin shard sees the anomaly')
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('hunters_stream white-box coverage: $0 pre-pass indexes >= 3 repos; real hunters read 3 repos + parse noisy leads; scorecard grades by mode', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'orgsim-hunt-'))
  const { whiteBoxCoverageCheck } = await load<{ whiteBoxCoverageCheck(i: Json, l: Json): [string, boolean, string] }>('whitebox-scorecard.mjs')
  try {
    seed.seedAcmeRepos(dir)
    const llm = org.createMockLlmGateway().state
    // The default v11 pre-pass: zero LLM calls, yet the WB-1 static matrix indexes routes in every route-bearing repo.
    let matrix: WhiteBoxStaticMatrixStats | undefined
    let prePassCalls = 0
    const pre = await runWhiteBoxPipeline({
      repoDir: dir, llmAudit: 'hunters', allowedOrigins: org.firstPartyOrigins(), allowedPersonas: ['user-a', 'user-b'], trivy: 'off',
      turnDriver: async () => { prePassCalls += 1; return [] }, onMatrixStats: m => { matrix = m },
    })
    assert.equal(prePassCalls, 0, 'hunters-mode pre-pass makes zero LLM calls')
    assert.equal(matrix?.mode, 'hunters_stream')
    assert.equal(matrix?.reposDetected, seed.ALL_REPOS.length)
    assert.equal(matrix?.reposIndexed, seed.ALL_REPOS.length - 2, 'every repo except the 2 code-only repos has indexed static routes')

    // The REAL multi-lens hunter runner, driven by the twin's gateway router over Responses-shaped wire items
    // (function_call / function_call_output keyed by the gateway's own call ids) and the REAL repo-jailed read_source.
    const turnDriver: Option7TurnDriver = async req => {
      const system = req.messages.filter(m => m.role === 'system').map(m => m.content).join('\n')
      const input = req.messages.filter(m => m.role !== 'system').map(m => {
        if (m.role === 'user') return { role: 'user', content: m.content }
        if (m.role === 'assistant') { const a = JSON.parse(m.content) as { tool: string; arguments?: unknown }; return { type: 'function_call', call_id: m.name, name: a.tool, arguments: JSON.stringify(a.arguments ?? {}) } }
        return { type: 'function_call_output', call_id: m.name, output: m.content }
      })
      const reply = org.routeModelRequest(org.normalizeModelRequest({ instructions: system, input, tools: req.toolNames.map(name => ({ name })) }, 'responses'), llm)
      return reply.calls.map((c, i) => ({ ...c.arguments, tool: c.name, callId: `call_${reply.conv}_t${reply.turn ?? 0}_${i}` }) as unknown as InvestigatorAction)
    }
    const origins = org.firstPartyOrigins()
    const route = (origin: string, path: string) => ({ routeKey: `GET ${path}`, origin, method: 'GET', pathTemplate: path, authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true })
    const portal = origins.find(o => o.includes(PORTAL))!, upload = origins.find(o => o.includes(UPLOAD))!
    const streamed: string[] = []
    const hunt = await runMultiLensHunters({
      routes: [route(portal, seed.SEEDED_VULN_HANDLERS.idor.route.split(' ')[1]!), route(upload, seed.SEEDED_VULN_HANDLERS.unauthExport.route.split(' ')[1]!)],
      principals: ['user-a', 'user-b'].map(id => ({ id, tenantId: id, role: 'member', privilegeTier: 'low' as const, authState: 'active' as const, multiTenant: false })),
      allowedOrigins: origins, codeAuditHypotheses: pre.hypotheses, turnDriver,
      executeSourceTool: async (_s, action) => executeReadSource(dir, action as never), sourceToolNames: ['read_source'],
      onLead: l => streamed.push(`${l.operationKey}|${l.targetOracle}|${l.origin}`),
    })
    assert.deepEqual([...llm.hunterReposRead].sort(), [seed.SEEDED_SIBLING_ANOMALY.repo, ...Object.values(seed.SEEDED_VULN_HANDLERS).map(h => h.repo)].sort(), 'lens 1 read the real handler in 3 distinct repos')
    assert.deepEqual(llm.hunterSubmit, { accepted: 2, observations: 1, duplicates: 1 }, 'noisy lead JSON normalized + deduplicated')
    assert.deepEqual(streamed.sort(), [`${seed.SEEDED_VULN_HANDLERS.unauthExport.route}|authz|${upload}`, `${seed.SEEDED_VULN_HANDLERS.idor.route}|authz|${portal}`].sort(), 'padded/mixed-case oracle + origin normalized; unknown oracle falls back')
    const lens1 = hunt.leads.find(l => l.operationKey === seed.SEEDED_VULN_HANDLERS.idor.route)!
    assert.equal(lens1.evidenceStrength, 1, 'out-of-range confidence clamped')
    assert.deepEqual(lens1.requiredPersonas, ['user-a', 'user-b'], 'empty / non-string personas dropped')
    assert.equal(llm.byKind.hunter, 3 + 4, 'lens 1 runs 3 scripted turns; every other lens settles at once')
    assert.equal(llm.byKind.wb_plan, 0)

    // Scorecard: inspect shaped like org-driver.mjs (wb_static_matrix + v9.option7.completed.hunters telemetry).
    const sum = (k: 'turns' | 'sourceCalls' | 'leadsEmitted') => hunt.summaries.reduce((n, s) => n + s[k], 0)
    const inspect = {
      wbPlan: { present: true, auditMode: 'hunters_stream', packedFiles: 0, packedRepos: 0 }, wbMatrix: { mode: matrix!.mode, reposDetected: matrix!.reposDetected, reposIndexed: matrix!.reposIndexed },
      v9: { codeAuditHypotheses: pre.hypotheses.length + sum('leadsEmitted'), hunters: { sessions: hunt.summaries.length, turns: sum('turns'), sourceCalls: sum('sourceCalls'), leadsEmitted: sum('leadsEmitted') } },
    }
    const llmState = JSON.parse(JSON.stringify(llm)) as Json
    const [name, pass, detail] = whiteBoxCoverageCheck(inspect, llmState)
    assert.ok(pass, detail)
    assert.match(name, />= 3 repos/)
    // Fail-closed: each hunters-mode leg is load-bearing, and neither mode passes on the other's evidence.
    const fails = (i: Json, l: Json, why: string) => assert.equal(whiteBoxCoverageCheck(i, l)[1], false, why)
    fails({ ...inspect, wbMatrix: { ...inspect.wbMatrix, reposIndexed: 2 } }, llmState, 'static index < 3 repos')
    fails(inspect, { ...llmState, hunterReposRead: ['portal-web', 'upload-svc'] }, 'hunters read < 3 repos')
    fails(inspect, { ...llmState, byKind: { ...llm.byKind, wb_plan: 1 } }, 'a blocking planner request in hunters mode')
    fails(inspect, { ...llmState, hunterSubmit: { accepted: 2, observations: 1, duplicates: 0 } }, 'duplicate not deduplicated')
    fails({ ...inspect, v9: { ...inspect.v9, hunters: { ...inspect.v9.hunters, leadsEmitted: 0 } } }, llmState, 'no hunter leads reached Kovo')
    fails({ wbPlan: inspect.wbPlan, wbMatrix: { ...inspect.wbMatrix, mode: 'sharded_app' }, v9: inspect.v9 }, llmState, 'contradictory mode telemetry')
    fails({ wbPlan: { present: false }, v9: inspect.v9 }, llmState, 'missing pre-pass telemetry')
    fails({ wbPlan: { present: true, auditMode: 'sharded_app', packedRepos: 0 }, wbMatrix: { mode: 'sharded_app' }, v9: inspect.v9 }, llmState, 'classic mode cannot pass on hunter evidence')
    assert.equal(whiteBoxCoverageCheck({ wbPlan: { auditMode: 'sharded_app', packedRepos: 3 }, wbMatrix: { mode: 'sharded_app' }, v9: { codeAuditHypotheses: 2 } }, { noisyPlannerReplies: 1 })[1], true, 'classic flow keeps the planner check')
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('compose topology + runner fences: EXEC=0 proxy, no docker.sock on kovo, isolated project, synthetic hosts only', () => {
  const compose = readFileSync(join(DIR, 'compose.org-in-a-box.yml'), 'utf8')
  const service = (name: string) => {
    const start = compose.indexOf(`\n  ${name}:\n`)
    assert.ok(start >= 0, `service ${name} exists`)
    const rest = compose.slice(start + 1)
    const next = rest.slice(3).search(/\n {2}[a-z][a-z0-9-]*:\n|\n[a-z]/)
    return next >= 0 ? rest.slice(0, next + 3) : rest
  }
  const proxy = service('docker-proxy'), kovo = service('kovo'), acme = service('acme-org'), llm = service('acme-llm')
  assert.match(proxy, /EXEC: "0"/)
  for (const k of ['BUILD', 'VOLUMES', 'NETWORKS', 'SYSTEM', 'SECRETS']) assert.match(proxy, new RegExp(`${k}: "0"`))
  assert.match(proxy, /\/var\/run\/docker\.sock:\/var\/run\/docker\.sock:ro/)
  for (const svc of [kovo, acme, llm]) assert.doesNotMatch(svc, /docker\.sock/, 'only docker-proxy mounts the Docker socket')
  assert.match(kovo, /DOCKER_HOST: tcp:\/\/docker-proxy:2375/)
  assert.match(kovo, /cap_drop:\n\s+- ALL/)
  assert.match(kovo, /no-new-privileges:true/)
  const seccomp = /seccomp=([^\s]+)/.exec(kovo)?.[1]
  assert.ok(seccomp && statSync(join(DIR, seccomp)).isFile(), 'seccomp profile path resolves to docker/chromium-seccomp.json')
  assert.match(llm, /network_mode: "service:kovo"/, 'model gateway lives on kovo loopback (Kovo accepts plain-HTTP models only on 127.0.0.1)')
  for (const h of Object.values(org.HOSTS)) assert.ok(acme.includes(`- ${h.host}`), `${h.host} is a Docker DNS alias`)
  assert.match(compose, /internal: true/)

  // Synthetic hosts only: every URL host in the twin is *.acme.test or loopback/compose-internal.
  const allowed = /^(?:[a-z0-9-]+\.acme\.test|127\.0\.0\.1|docker-proxy|x)$/
  for (const file of readdirSync(DIR).map(f => join(DIR, f))) {
    const text = readFileSync(file, 'utf8')
    for (const m of text.matchAll(/https?:\/\/([a-z0-9.-]+)/gi)) assert.match(m[1]!.toLowerCase(), allowed, `${relative(ROOT, file)} references non-synthetic host ${m[1]}`)
    for (const k of text.matchAll(/\bsk-[A-Za-z0-9_-]{6,}/g)) assert.equal(k[0], 'sk-org-sim-dummy', `${relative(ROOT, file)} carries only the dummy model key`)
  }
  assert.deepEqual(org.firstPartyOrigins().filter(o => !o.endsWith('.acme.test:8080')), [])

  // Never kovo-dogfood: the compose file never names it; the runner only READS it (a `docker ps` snapshot filter).
  assert.doesNotMatch(compose.split('\n').filter(l => !/^\s*#/.test(l)).join('\n'), /dogfood/i)
  const runner = join(DIR, 'run-org-in-a-box.sh')
  const dogfoodCode = readFileSync(runner, 'utf8').split('\n').filter(l => !/^\s*#/.test(l) && /\bdocker\b.*kovo-dogfood/.test(l))
  assert.deepEqual(dogfoodCode.map(l => l.trim()), [`dogfood_snapshot() { docker ps -a --filter 'name=kovo-dogfood' --format '{{.ID}} {{.State}}' | sort; }`])

  // Runner hard fence: refuses any non-org-sim project name (incl. dogfood) before touching Docker.
  assert.equal(spawnSync('bash', ['-n', runner]).status, 0, 'runner parses')
  // C4-A landed: an originAllowlist verify rejection is a hard scorecard FAIL, never a tolerated gap.
  const runnerText = readFileSync(runner, 'utf8')
  assert.match(runnerText, /\["C4-A regression guard: verify_chain never rejects a terminal for persona originAllowlist", !\(inspect\.verifyReasons/)
  assert.doesNotMatch(runnerText.slice(runnerText.indexOf('const knownGaps')), /originAllowlist/, 'C4-A is no longer a known gap')
  for (const name of ['kovo-dogfood', 'kovo-org-sim-dogfood', 'prod']) {
    const r = spawnSync('bash', [runner], { env: { ...process.env, ORG_SIM_PROJECT: name, PATH: process.env.PATH ?? '' }, encoding: 'utf8', timeout: 5_000 })
    assert.equal(r.status, 1, `refuses project '${name}'`)
    assert.match(r.stderr, /refusing/)
  }
})
