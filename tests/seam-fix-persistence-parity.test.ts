/**
 * Seam fixes between the v9 live seam, the shared matrix-sweep pipeline and persistence:
 *   1. kernel-confirmed findings (`persistConfirmedKernelFinding`) carry the canonical endpoint template, endpointId,
 *      method, a deterministic fingerprint and clean repo-relative codeLocations (no SARIF `endpoint: "/"` collisions);
 *   2. `canaryRunId` reaches the sweep recorder, so floor proof plans bind into the RUN's canary registry (never detached);
 *   3. `--no-llm` runs the same `runOption7MatrixSweepPipeline` (Phase-0 runtime catalog routes included) and writes a
 *      real `partial` report flag;
 *   4. `followRedirects` on a v9 engine request reaches the broker request;
 *   5. the planner and the confirmer sweep every `topology.pairs()` (victim tenant, attacker tenant) pair, 0 FP on the clean twin;
 *   6. the agentic coordinator threads its run id as `canaryRunId` (parity with `--no-llm`), and dedup-merged kernel findings
 *      return the PERSISTED row id;
 *   7. live v9 exchanges persist the broker's alias-invariant principal `credential_fingerprint` (additive migration on legacy DBs).
 */
import { recordWireExchange } from '../src/server/verify/exchange-recorder.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test, { type TestContext } from 'node:test'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import type { CompiledReplayDraft } from '../src/server/engine/causal-autocompiler.ts'
import { RunCanaryRegistry } from '../src/server/engine/entity-factory.ts'
import { toRepoRelativeCodeLocation } from '../src/server/engine/finding-attribution.ts'
import { createV9BrokerTransport, persistConfirmedKernelFinding, toBrokerRequest, type V9EgressCtx } from '../src/server/engine/live-adapters.ts'
import { createV9CoverageLedger } from '../src/server/engine/live-seam-helpers.ts'
import { resolveMatrixSweepActors, runOption7MatrixSweepPipeline } from '../src/server/engine/matrix-sweep-confirm.ts'
import { buildMatrixSweepPlan, personasFromGridPrincipals, type MatrixSweepHttpRequest, type MatrixSweepHttpResponse } from '../src/server/engine/matrix-sweep.ts'
import { HostTimeoutBreaker } from '../src/server/engine/host-timeout-breaker.ts'
import { runOption7V9Engine } from '../src/server/engine/option7-coordinator.ts'
import { PersonaObjectLedger } from '../src/server/engine/persona-object-ledger.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
import { WireTemplateCatalog } from '../src/server/engine/wire-template-catalog.ts'
import { runNullTestSession } from './helpers/live-run-graph.ts'
import { Store } from '../src/server/store.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'http://127.0.0.1:4402'
const TENANTS = ['org-a', 'org-b', 'org-c'] as const
const PRINCIPALS: readonly GridPrincipal[] = [
  ...TENANTS.map((t): GridPrincipal => ({ id: `${t.replace('-', '_')}_owner`, role: 'owner', tenantId: t, privilegeTier: 'high', authState: 'active', multiTenant: false })),
  { id: 'anon', role: 'anon', tenantId: 'public', privilegeTier: 'anon', authState: 'unverified', multiTenant: false },
]
const route = (method: string, pathTemplate: string): GridRoute => ({ routeKey: `${ORIGIN} ${method} ${pathTemplate}`, origin: ORIGIN, method, pathTemplate, authSchemes: ['bearer'], isMutation: method !== 'GET', isAuthInfra: false, authoritative: true })
const ROUTES: readonly GridRoute[] = [route('GET', '/api/notes'), route('GET', '/api/notes/:noteId'), route('POST', '/api/notes')]

async function withStore(t: TestContext, seeds: string[] = [ORIGIN]) {
  const prev = process.env.KOVO_ALLOW_LOCAL_LAB
  process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  const dir = mkdtempSync(join(tmpdir(), 'kovo-seam-parity-')), storage = new Store(dir)
  t.after(() => { storage.close(); rmSync(dir, { recursive: true, force: true }); if (prev === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB; else process.env.KOVO_ALLOW_LOCAL_LAB = prev })
  return { storage, ...(await setupApprovedRun(storage, { seeds })) }
}

/** In-memory 3-tenant notes app: `GET /api/notes/:id` skips the tenant check unless `clean`. Anonymous callers get 401. */
function notesApp(clean: boolean) {
  const notes = new Map<string, { id: string; title: string; tenant: string }>(TENANTS.map((t, i) => [`note_${t}_${i}`, { id: `note_${t}_${i}`, title: `seed ${t}`, tenant: t }]))
  const tenantOf = (p?: string): string | null => PRINCIPALS.find(x => x.id === p && x.privilegeTier !== 'anon')?.tenantId ?? null
  let seq = 0
  const attackers = new Set<string>()
  const transport = async (req: MatrixSweepHttpRequest): Promise<MatrixSweepHttpResponse> => {
    const json = (status: number, body: unknown): MatrixSweepHttpResponse => ({ status, exchangeId: `ex_${++seq}`, headers: { 'content-type': 'application/json' }, bodyText: JSON.stringify(body) })
    const tenant = tenantOf(req.principalId), path = req.path.split('?')[0] ?? ''
    if (!tenant) return json(401, { error: 'unauthorized' })
    if (req.method === 'GET' && path === '/api/notes') return json(200, [...notes.values()].filter(n => n.tenant === tenant))
    if (req.method === 'POST' && path === '/api/notes') {
      const body = JSON.parse(req.body ?? '{}') as { title?: string; name?: string }, id = `note_new_${seq}`
      notes.set(id, { id, title: String(body.title ?? body.name ?? ''), tenant }); return json(200, notes.get(id))
    }
    const m = /^\/api\/notes\/([^/]+)$/.exec(path)
    if (req.method === 'GET' && m) {
      const note = notes.get(decodeURIComponent(m[1]!))
      if (!note || (clean && note.tenant !== tenant)) return json(404, { error: 'not_found' })
      if (note.tenant !== tenant) attackers.add(`${tenant}->${note.tenant}`)
      return json(200, note)
    }
    return json(404, { error: 'not_found' })
  }
  const ledger = new PersonaObjectLedger({ principals: PRINCIPALS })
  for (const n of notes.values()) ledger.record({ resourceId: n.id, entityKind: 'note', ownerPersona: `${n.tenant.replace('-', '_')}_owner`, tenant: n.tenant, role: 'owner', fieldName: 'id', mintSource: 'resource_harvest' })
  return { transport, ledger, attackers, tenantOfNote: (id: string) => notes.get(id)?.tenant }
}

test('kernel-confirmed findings persist canonical endpoint/endpointId/method/fingerprint + clean codeLocations', async t => {
  assert.deepEqual(toRepoRelativeCodeLocation({ repo: 'local', file: 'local/3f9a2c/src/notes.ts', startLine: 1, endLine: 2 }), { repo: 'local/3f9a2c', file: 'src/notes.ts', startLine: 1, endLine: 2 })
  assert.deepEqual(toRepoRelativeCodeLocation({ repo: 'acme/api', file: './acme/api/src/a.ts', startLine: 3, endLine: 4 }), { repo: 'acme/api', file: 'src/a.ts', startLine: 3, endLine: 4 })
  assert.equal(toRepoRelativeCodeLocation({ repo: 'local', file: 'local/3f9a2c/../../etc/x', startLine: 1, endLine: 1 }), null)

  const { storage, run } = await withStore(t)
  const assignment = storage.makeWorker(run, 'investigation', run.candidates[0]!, 'seam', 'test')
  const coverage = createV9CoverageLedger({ storage, recordCoverage: undefined } as unknown as Parameters<typeof createV9CoverageLedger>[0], run, assignment.id)
  const ep = storage.upsertEndpoint({ runId: run.id, origin: ORIGIN, method: 'GET', pathTemplate: '/api/notes/:noteId', source: 'repo_ast', codeLocation: { repo: 'local', file: 'local/3f9a2c/src/notes.ts', startLine: 9, endLine: 20 } })
  const persist = (method: string, path: string) => {
    const hops = [{ hopId: 'step_1', personaId: 'org_a_owner', method: 'POST', path: '/api/notes' }, { hopId: 'step_2', personaId: 'org_b_owner', method, path }]
    const draft = {
      causalEdges: [], hops: hops.map((h, i) => ({ seq: i + 1, origin: ORIGIN, consumedCapabilities: [], mintedCapabilities: [], derivations: [], ...h })),
      terminal: { origin: ORIGIN, method, path, impactTier: 'read_disclosure', exchangeId: 'x-term' },
      replaySpec: { version: 1, kind: 'http_chain', origin: ORIGIN, title: 'replay', category: 'broken-access-control', cwe: 'CWE-639', severity: 'medium', severityRationale: 'r', impact: 'r', remediation: 'r', recheckInstructions: 'r', assertionsJq: '.status == 200', spaCatchallControl: false,
        steps: [{ id: 'probe-1', role: 'probe', description: 'terminal', request: { origin: ORIGIN, method, pathAndQuery: path, followRedirects: false } }] },
    } as unknown as CompiledReplayDraft
    const receiptRow = { receipt: { vulnClass: 'bola', target: { origin: ORIGIN, method, pathAndQuery: path }, exchangeIds: [], oobEventIds: [], browserTraceIds: [], claimedDelta: '200' },
      verification: { confirmed: true, vulnClass: 'bola', rule: 'composite', reason: 'confirmed', observed: '200', expected: '404' }, hopActors: { step_1: 'org_a_owner', step_2: 'org_b_owner' }, compositeReceipt: { hops: hops.map(h => ({ hopId: h.hopId })), causalEdges: [] } } as unknown as Parameters<typeof persistConfirmedKernelFinding>[0]['receiptRow']
    const id = persistConfirmedKernelFinding({ storage, run, assignment, draft, vulnClass: 'bola', reason: 'confirmed', script: '// replay', receiptRow, exchangeIds: [], secrets: [], coverage })
    return storage.queryFindings(run.id).find(f => f.id === id) as (ReturnType<Store['queryFindings']>[number] & { endpointId?: string; endpoint?: string; method?: string }) | undefined
  }
  const note = persist('GET', '/api/notes/note_org-a_0?view=full'), user = persist('DELETE', '/api/users/42')
  assert.ok(note && user)
  assert.deepEqual([note.endpointId, note.endpoint, note.method], [ep.id, '/api/notes/:noteId', 'GET'], 'shape-matched recon row, never the concrete id or "/"')
  assert.deepEqual(note.codeLocations, [{ repo: 'local/3f9a2c', file: 'src/notes.ts', startLine: 9, endLine: 20 }])
  assert.match(note.fingerprintHash ?? '', /^[0-9a-f]{64}$/)
  assert.equal(user.method, 'DELETE')
  assert.ok(user.endpoint && user.endpoint !== '/' && !user.endpoint.includes('42'), `normalized surface_probe template, got ${user.endpoint}`)
  assert.equal(storage.listEndpoints(run.id).find(e => e.id === user.endpointId)?.source, 'surface_probe')
  assert.notEqual(note.fingerprintHash, user.fingerprintHash, 'distinct endpoints never collide')
  const dup = persist('GET', '/api/notes/note_org-b_1')
  assert.equal(dup?.id, note.id, 'same (origin, template, method, cwe) dedupes; the PERSISTED row id is returned, never a dangling fresh id')
})

test('v9 engine requests forward followRedirects to the broker request (absent => broker default)', () => {
  const e = { run: { id: 'r', scopeRevision: 1 }, assignmentId: 'a', grant: { personas: new Map() } as unknown as Grant, secrets: [] } as unknown as Parameters<typeof toBrokerRequest>[0]
  const base = { origin: ORIGIN, method: 'POST', path: '/api/notes', headers: {} }
  assert.equal(toBrokerRequest(e, { ...base, followRedirects: false }, () => undefined).brokerReq.followRedirects, false)
  assert.equal(toBrokerRequest(e, { ...base, followRedirects: true }, () => undefined).brokerReq.followRedirects, true)
  assert.equal('followRedirects' in toBrokerRequest(e, base, () => undefined).brokerReq, false)
})

test('3-tenant planner + confirmer sweep every topology pair; canaryRunId binds into the run registry; clean twin 0 FP', async () => {
  const personas = personasFromGridPrincipals(PRINCIPALS), { ledger } = notesApp(false)
  const plan = buildMatrixSweepPlan({ ledger, routes: ROUTES, personas })
  const pairs = new Set(plan.slots.filter(s => s.kind === 'cross_tenant_primary_id').map(s => `${s.attackerTenant}->${s.victimTenant}`))
  assert.equal(pairs.size, 6, `every ordered tenant pair is planned, got ${[...pairs].join(', ')}`)
  assert.equal(resolveMatrixSweepActors(PRINCIPALS).pairs.length, 6)

  const boundRunIds: string[] = [], origRegister = RunCanaryRegistry.prototype.register
  RunCanaryRegistry.prototype.register = function (this: RunCanaryRegistry, handle) { boundRunIds.push(this.runId); return origRegister.call(this, handle) }
  try {
    for (const clean of [false, true]) {
      const app = notesApp(clean), confirmed: string[] = []
      const out = await runOption7MatrixSweepPipeline({ allowedOrigins: [ORIGIN], routes: ROUTES, principals: PRINCIPALS, transport: app.transport, wireCatalog: new WireTemplateCatalog(), personaLedger: app.ledger, canaryRunId: 'run_seam_parity', onConfirmed: o => { confirmed.push(`${o.method} ${o.path}`) } })
      if (clean) { assert.equal(confirmed.length, 0, 'clean twin: 0 FP'); continue }
      assert.ok(app.attackers.size >= 3, `cross-tenant reads from more than the primary pair, got ${[...app.attackers].join(', ')}`)
      assert.ok(confirmed.length >= 1 && out.confirm.confirmed.length === confirmed.length && out.confirm.attempted >= confirmed.length)
      const victimTenants = new Set(confirmed.map(c => app.tenantOfNote(decodeURIComponent(c.split('/').pop() ?? ''))))
      assert.ok(victimTenants.size >= 2, `kernel confirmations beyond the primary pair's victim tenant, got ${[...victimTenants].join(', ')} from ${confirmed.join(', ')}`)
    }
    assert.ok(boundRunIds.length > 0 && boundRunIds.every(id => id === 'run_seam_parity'), `floor proof plans bind into the run registry, got ${JSON.stringify([...new Set(boundRunIds)])}`)
  } finally { RunCanaryRegistry.prototype.register = origRegister }
})

test('--no-llm runner: Phase-0 runtime catalog routes reach the shared pipeline; report partial flag is real', async t => {
  const seen: string[] = []
  const server = createServer((req, res) => { seen.push(`${req.method} ${req.url}`); res.writeHead(200, { 'content-type': 'application/json' }); res.end('[]') })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r)); t.after(() => server.close())
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  for (const aborted of [false, true]) {
    const prev = process.env.KOVO_ALLOW_LOCAL_LAB
    process.env.KOVO_ALLOW_LOCAL_LAB = '1'
    const dir = mkdtempSync(join(tmpdir(), 'kovo-seam-nollm-')), storage = new Store(dir)
    t.after(() => { storage.close(); rmSync(dir, { recursive: true, force: true }); if (prev === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB; else process.env.KOVO_ALLOW_LOCAL_LAB = prev })
    const { run } = await setupApprovedRun(storage, { environment: 'local-lab', seeds: [origin], tier: 3, personas: [
      { handle: 'org_a_owner', roleLabel: 'owner', authKind: 'bearer', secret: 'tok-a-0123456789abcdef' }, { handle: 'org_b_owner', roleLabel: 'owner', authKind: 'bearer', secret: 'tok-b-0123456789abcdef' }] })
    const phase0 = storage.makeWorker(run, 'discovery', run.candidates[0]!, 'phase0', 'test')
    storage.addFact(run, phase0, { kind: 'note', origin, summary: 'runtime openapi catalog', data: { subkind: 'runtime_openapi_catalog', origin, openApiOperations: [{ method: 'GET', path: '/api/phase0-only/widgets', serviceOrigin: origin }] } })
    const events: string[] = []; storage.onRunEvent(run.id, ev => { events.push(ev.kind) })
    const ctrl = new AbortController(); if (aborted) ctrl.abort()
    seen.length = 0
    await runNullTestSession({
      storage, broker: new RequestBroker(), personaAuth: new PersonaAuthManager(), canaryBroker: new CanaryBroker({ storage }),
      maxDurationMs: 10_000, profiles: [], signal: ctrl.signal, permitted: () => true,
    } as unknown as Parameters<typeof runNullTestSession>[0], run)
    assert.equal(storage.run(run.id).status, 'complete')
    if (aborted) { assert.ok(events.includes('report.partial') && !events.includes('report.complete'), 'aborted run writes a partial report'); continue }
    assert.ok(seen.some(s => s.startsWith('GET /api/phase0-only/widgets')), `Phase-0 catalog route seeded by --no-llm, saw ${seen.slice(0, 8).join(', ')}`)
    assert.ok(events.includes('report.complete') && !events.includes('report.partial'), 'clean completion writes a complete report')
  }
})

test('agentic coordinator threads its run id as canaryRunId into the matrix sweep (parity with --no-llm)', async () => {
  const app = notesApp(false), boundRunIds: string[] = [], origRegister = RunCanaryRegistry.prototype.register
  RunCanaryRegistry.prototype.register = function (this: RunCanaryRegistry, handle) { boundRunIds.push(this.runId); return origRegister.call(this, handle) }
  try {
    await runOption7V9Engine({ runId: 'run_seam_agentic', leadMarketEnabled: false, matrixSweepEnabled: true, routes: ROUTES, principals: PRINCIPALS, allowedOrigins: [ORIGIN], assetConcurrency: 1, maxAssets: 1,
      transport: req => app.transport(req), wireCatalog: new WireTemplateCatalog(), personaLedger: app.ledger,
      verifier: async () => ({ verified: false, reason: 'none' }), turnDriver: async () => [{ tool: 'complete', summary: 'done' }] })
  } finally { RunCanaryRegistry.prototype.register = origRegister }
  assert.ok(app.attackers.size >= 1, 'agentic matrix sweep reached the cross-tenant read')
  assert.ok(boundRunIds.length > 0 && boundRunIds.every(id => id === 'run_seam_agentic'), `agentic floor proof plans bind into the run registry, got ${JSON.stringify([...new Set(boundRunIds)])}`)
})

test('live v9 exchanges persist the alias-invariant principal credential_fingerprint; legacy DBs gain the column additively', async t => {
  const { storage, run } = await withStore(t)
  const assignment = storage.makeWorker(run, 'investigation', run.candidates[0]!, 'seam', 'test')
  const brokerRes = (persona: string | null, principalFp: string | undefined) => ({ origin: ORIGIN, finalOrigin: ORIGIN, redirectOrigins: [], method: 'GET', pathAndQuery: '/api/notes', personaHandle: persona, status: 200, mediaType: 'application/json',
    reqHeaders: {}, respHeaders: { 'content-type': 'application/json' }, body: '[]', bodySha256: 'x', bodyBytes: 2, bodyTruncated: false, durationMs: 1, credentialFingerprint: `salted-${persona}`, ...(principalFp ? { principalCredentialFingerprint: principalFp } : {}) })
  const queue = [brokerRes('org_a_owner', '0123456789abcdef0123456789abcdef'), brokerRes(null, undefined)]
  const e = { host: { storage, signal: new AbortController().signal, broker: { executeHttp: async () => queue.shift()! },
    exchangeRecorder: {
      record: (input: Omit<Parameters<typeof recordWireExchange>[1], 'run'>) => recordWireExchange(storage, { run, ...input }),
    } }, run, assignmentId: assignment.id, grant: { personas: new Map() }, secrets: [],
    metrics: { terminationReason: 'completed', probesSent: 0 }, recordedExchanges: [], exchangeMeta: new Map(), principalTiers: new Map(), deadlineMs: Date.now() + 60_000, breaker: new HostTimeoutBreaker({ requestTimeoutMs: 5_000, maxConsecutiveTimeouts: 2 }, {}) } as unknown as V9EgressCtx
  const send = createV9BrokerTransport(e)
  const persona = await send({ origin: ORIGIN, method: 'GET', path: '/api/notes', headers: {}, principalId: 'org_a_owner' }), anon = await send({ origin: ORIGIN, method: 'GET', path: '/api/notes', headers: {} })
  assert.equal(storage.getExchange(run.id, persona.exchangeId).credentialFingerprint, '0123456789abcdef0123456789abcdef', 'principal (not persona-salted) fingerprint persisted')
  assert.equal(storage.getExchange(run.id, anon.exchangeId).credentialFingerprint, null, 'absent fingerprint persists as NULL, never a placeholder')

  const dir = mkdtempSync(join(tmpdir(), 'kovo-seam-legacy-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  new Store(dir).close()
  const raw = new DatabaseSync(join(dir, 'kovo.sqlite')); raw.exec('ALTER TABLE broker_exchanges DROP COLUMN credential_fingerprint'); raw.close()
  const reopened = new Store(dir)
  try {
    const cols = reopened.client.prepare('PRAGMA table_info(broker_exchanges)').all() as Array<{ name: string; notnull: number }>
    assert.deepEqual(cols.filter(c => c.name === 'credential_fingerprint').map(c => c.notnull), [0], 'legacy DB gains a nullable credential_fingerprint column on open')
  } finally { reopened.close() }
})
