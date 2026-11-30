/**
 * Fast hermetic guards for three defensive-verification fixes:
 *   1. kovo_verify ChainBuilder: a 1-hop ch.race / ch.raceBurst terminal promotes prior in-script 2xx
 *      setup mutations (sent outside ch.hop) into upstream hops ONLY when a concrete identifier they
 *      returned appears in a later hop's request path — linked with host-verifiable sha256
 *      value_binding edges and checked end-to-end against the real host composite verifier.
 *      Unrelated / read-only / non-2xx / control / cross-persona traffic is never promoted.
 *   2. upsertChainFinding keeps a caller-provided findingKind and does not stamp single-hop proof
 *      shapes (resolveProofChainShape: multiStepChain=false, hopCount<2) as multi_step_chain.
 *   3. benchmark-multihop telemetry counts ChainBuilder v2 `.prove(` calls as composite proofs.
 */
import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import type { IncomingMessage, ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import { newProject, newRun } from '../src/domain.ts'
import type { Finding } from '../src/domain.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { resetRunCustodyBudgets } from '../src/server/boundary/custody/derived.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { resolveProofChainShape } from '../src/server/oracle-spec.ts'
import { Store } from '../src/server/store.ts'
import {
  VERIFY_NONCE_ENV,
  VERIFY_RPC_CONTEXT_ENV,
  VERIFY_RPC_SOCKET_ENV,
  VERIFY_RPC_TOKEN_ENV,
  VerifyRpcServer,
} from '../src/server/verify/rpc/verify-rpc.ts'
import { COMPOSITE_PROOF_CALL_RE } from '../scripts/benchmark-multihop.ts'
import { VerifyContext } from '../worker/kovo_verify/kovo_verify.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ENTITY = 'ord-99'
const sha = (v: string) => createHash('sha256').update(v).digest('hex')

function sendJson(res: ServerResponse, status: number, payload: unknown): void {
  const body = JSON.stringify(payload)
  res.writeHead(status, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) })
  res.end(body)
}

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = []
  for await (const chunk of req) chunks.push(Buffer.from(chunk))
  return Buffer.concat(chunks).toString('utf8')
}

function persona(id: string, origin: string): ResolvedPersona {
  const secret = `${id}-race-chain-session-secret`
  return {
    id, handle: id, roleLabel: 'member (tenant-a)', originAllowlist: [origin], authKind: 'bearer', headerName: 'Authorization',
    secret, canaryMarkers: [], session: { headerType: 'bearer', value: secret, adapterUsed: 'static' },
  }
}

function makeGrant(origin: string, port: number): Grant {
  return {
    origin,
    canRead: o => { try { return new URL(o).origin === origin } catch { return o === origin } },
    audit: () => undefined,
    allowLocalLab: true,
    allowedPorts: [port],
    maxRpsPerOrigin: 300,
    tier: 3,
    isStateChangeApproved: () => true,
    personas: new Map([['member_a', persona('member_a', origin)], ['member_b', persona('member_b', origin)]]),
    secrets: [],
  }
}

/** Synthetic benign order ledger: setup routes mint/echo the order id; settle-race has a non-atomic TOCTOU check. */
async function startFixture(t: TestContext, runId: string): Promise<VerifyContext> {
  resetRunCustodyBudgets(runId)
  t.after(() => resetRunCustodyBudgets(runId))
  const paidAmount = 100
  let refundedTotal = 0
  const httpServer = createServer(async (req, res) => {
    const u = new URL(req.url ?? '/', 'http://127.0.0.1')
    const m = req.method ?? 'GET'
    if (u.pathname === '/v1/orders' && m === 'POST') return sendJson(res, 201, { id: ENTITY, status: 'pending' })
    if (u.pathname === '/v1/other' && m === 'POST') return sendJson(res, 201, { id: 'oth-555', status: 'created' })
    if (u.pathname === `/v1/orders/${ENTITY}` && m === 'GET') return sendJson(res, 200, { orderId: ENTITY, paidAmount, refundedTotal })
    if (u.pathname === `/v1/orders/${ENTITY}/reject`) return sendJson(res, 409, { id: ENTITY, error: 'conflict' })
    if (u.pathname === `/v1/orders/${ENTITY}/settle-race` && m === 'POST') {
      const snapshot = refundedTotal
      const body = JSON.parse((await readBody(req)) || '{}') as { amount?: number }
      const amt = Number(body.amount ?? 60)
      await new Promise(r => setTimeout(r, 25))
      if (snapshot + amt <= paidAmount) { refundedTotal += amt; return sendJson(res, 200, { ok: true, refunded: amt, refundedTotal }) }
      return sendJson(res, 409, { error: 'over_refund' })
    }
    if (u.pathname.startsWith(`/v1/orders/${ENTITY}/`) && (m === 'PATCH' || m === 'POST')) return sendJson(res, 200, { order: { id: ENTITY, step: u.pathname.split('/').pop() } })
    return sendJson(res, 404, { error: 'not_found' })
  }).listen(0, '127.0.0.1')
  t.after(() => new Promise<void>(r => { httpServer.closeAllConnections(); httpServer.close(() => r()) }))
  await once(httpServer, 'listening')
  const port = (httpServer.address() as AddressInfo).port
  const origin = `http://127.0.0.1:${port}`
  const server = new VerifyRpcServer({
    broker: new RequestBroker({ transportConfig: { http2: false } }),
    grant: makeGrant(origin, port), runId, assignmentId: `asg-${runId}`, targetOrigins: [origin], maxSealsPerExchange: 40,
  })
  await server.start()
  t.after(() => server.close())
  const keys = [VERIFY_RPC_SOCKET_ENV, VERIFY_RPC_TOKEN_ENV, VERIFY_RPC_CONTEXT_ENV, VERIFY_NONCE_ENV] as const
  const prev = keys.map(k => process.env[k])
  process.env[VERIFY_RPC_SOCKET_ENV] = server.socketPath
  process.env[VERIFY_RPC_TOKEN_ENV] = join(server.hostDir, 'token')
  process.env[VERIFY_RPC_CONTEXT_ENV] = join(server.hostDir, 'context.json')
  process.env[VERIFY_NONCE_ENV] = server.nonce
  t.after(() => keys.forEach((k, i) => { if (prev[i] === undefined) delete process.env[k]; else process.env[k] = prev[i] }))
  return new VerifyContext()
}

const AS = { as: 'member_a' } as const
const raceOpts = { request: { method: 'POST', path: `/v1/orders/${ENTITY}/settle-race`, as: 'member_a', body: { amount: 60 } }, count: 3 }

test('Fix 1: 1-hop ch.race promotes causal in-script setup mutations and the host verifier confirms the 3-hop chain', async t => {
  const ctx = await startFixture(t, 'run-race-setup-promote')
  const created = await ctx.http_send('POST /v1/orders', { ...AS, body: { sku: 'benign-canary' } })
  const rebound = await ctx.http_send(`PATCH /v1/orders/${ENTITY}/rebind`, { ...AS, body: { bind: true } })
  assert.equal(created.status, 201)
  assert.equal(rebound.status, 200)
  const ch = ctx.chain('race-setup-promote', 'economic_conservation')
  const base = await ch.control(`GET /v1/orders/${ENTITY}`, AS)
  const burst = await ch.race(raceOpts)
  const fin = await ch.readback(`GET /v1/orders/${ENTITY}`, AS)
  assert.ok((fin.json as { refundedTotal: number }).refundedTotal > 100, 'fixture must exhibit the concurrent over-settlement')

  const built = ch.build({ claimedImpact: 'Concurrent settlement exceeded the paid amount.' })
  assert.deepEqual(built.hops.map(h => h.hopId), ['setup_1', 'setup_2', 'hop_1'])
  assert.deepEqual(built.hops.map(h => h.exchangeIds), [[created.exchangeId], [rebound.exchangeId], burst.results.map(r => r.exchangeId)])
  assert.deepEqual(built.causalEdges, [
    { kind: 'value_binding', fromHopId: 'setup_1', toHopId: 'setup_2', valueDigest: sha(ENTITY), sourceExchangeId: created.exchangeId, targetExchangeId: rebound.exchangeId },
    { kind: 'value_binding', fromHopId: 'setup_2', toHopId: 'hop_1', valueDigest: sha(ENTITY), sourceExchangeId: rebound.exchangeId },
  ])
  assert.equal(built.terminalImpact.terminalHopId, 'hop_1')
  assert.deepEqual(built.terminalImpact.oracleInput, {
    baselineReadbackExchangeId: base.exchangeId, finalReadbackExchangeId: fin.exchangeId, actionExchangeIds: burst.results.map(r => r.exchangeId),
  })
  // Idempotent: build twice, then prove — promotion never accumulates.
  assert.deepEqual(ch.build({ claimedImpact: 'x' }).hops.map(h => h.hopId), ['setup_1', 'setup_2', 'hop_1'])

  const proved = await ch.prove({ claimedImpact: 'Concurrent settlement exceeded the paid amount.' })
  assert.equal(proved.confirmed, true, `host verifier must confirm the promoted chain: ${proved.reason}`)
  assert.equal(proved.hopCount, 3)
  assert.equal(resolveProofChainShape({ receipt: { hops: built.hops }, verification: { confirmed: proved.confirmed } }).multiStepChain, true)
})

test('Fix 1: more than 4 causal setup mutations are capped at 4 (clean-session root + 3 nearest the race), in chronological order', async t => {
  const ctx = await startFixture(t, 'run-race-setup-cap')
  const muts = [await ctx.http_send('POST /v1/orders', AS)]
  for (let i = 1; i <= 5; i++) muts.push(await ctx.http_send(`PATCH /v1/orders/${ENTITY}/adjust-${i}`, AS))
  const ch = ctx.chain('race-setup-cap', 'economic_conservation')
  await ch.control(`GET /v1/orders/${ENTITY}`, AS)
  await ch.race(raceOpts)
  await ch.readback(`GET /v1/orders/${ENTITY}`, AS)
  const built = ch.build()
  assert.equal(built.hops.length, 5)
  assert.deepEqual(built.hops.slice(0, 4).map(h => h.exchangeIds?.[0]), [muts[0], ...muts.slice(3)].map(m => m!.exchangeId))
  assert.equal(built.causalEdges?.length, 4)
  const proved = await ch.prove()
  assert.equal(proved.confirmed, true, proved.reason)
  assert.equal(proved.hopCount, 5)
})

test('Fix 1 (no fabrication): unrelated, read-only, non-2xx, control, cross-persona, and post-race traffic is never promoted', async t => {
  const ctx = await startFixture(t, 'run-race-setup-negative')
  // Zero prior mutations stays a 1-hop race.
  const ch0 = ctx.chain('race-none', 'economic_conservation')
  await ch0.race(raceOpts)
  const b0 = ch0.build()
  assert.deepEqual(b0.hops.map(h => h.hopId), ['hop_1'])
  assert.deepEqual(b0.causalEdges, [])

  await ctx.http_send('POST /v1/other', AS) // different entity id, never referenced by the race path
  await ctx.http_send(`GET /v1/orders/${ENTITY}`, AS) // read-only
  await ctx.http_send(`POST /v1/orders/${ENTITY}/reject`, AS) // 409 mutation
  await ctx.http_send(`PATCH /v1/orders/${ENTITY}/rebind`, { ...AS, role: 'control' }) // control arm
  await ctx.http_send(`PATCH /v1/orders/${ENTITY}/rebind`, { as: 'member_b' }) // different actor than the race
  const ch = ctx.chain('race-unrelated', 'economic_conservation')
  await ch.race(raceOpts)
  await ctx.http_send(`PATCH /v1/orders/${ENTITY}/after`, AS) // after the race: not causal setup
  const b1 = ch.build()
  assert.deepEqual(b1.hops.map(h => h.hopId), ['hop_1'])
  assert.deepEqual(b1.causalEdges, [])
})

test('Fix 1 (no fabrication): an earlier unlinkable mutation on the same entity blocks promotion (no dirty-session root)', async t => {
  const ctx = await startFixture(t, 'run-race-setup-dirty-root')
  await ctx.http_send(`PATCH /v1/orders/${ENTITY}/rebind`, { as: 'member_b' }) // touches the entity under another actor
  await ctx.http_send(`PATCH /v1/orders/${ENTITY}/rebind`, AS) // linkable, but not the first mutation of the entity
  const ch = ctx.chain('race-dirty-root', 'economic_conservation')
  await ch.race(raceOpts)
  assert.deepEqual(ch.build().hops.map(h => h.hopId), ['hop_1'])
})

test('Fix 1: chains that are already multi-hop are never altered by setup promotion', async t => {
  const ctx = await startFixture(t, 'run-race-setup-multihop')
  await ctx.http_send('POST /v1/orders', AS)
  const ch = ctx.chain('race-multihop', 'economic_conservation')
  await ch.step(`PATCH /v1/orders/${ENTITY}/rebind`, AS)
  await ch.race(raceOpts)
  const built = ch.build()
  assert.deepEqual(built.hops.map(h => h.hopId), ['hop_1', 'hop_2'])
  assert.ok(!built.hops.some(h => h.hopId.startsWith('setup_')))
})

function setupStore(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-race-chain-kind-'))
  const store = new Store(dir)
  t.after(() => { try { store.close() } catch { /* already closed */ } rmSync(dir, { recursive: true, force: true }) })
  const origin = 'https://kind.example.test'
  const proj = store.createProject(newProject.parse({ requestId: randomUUID(), name: 'Kind App', environment: 'public', seeds: [origin] }))
  const created = store.createRun(newRun.parse({ requestId: randomUUID(), projectId: proj.id, goal: 'Assess Kind App', capabilityTier: 1 }))
  store.command({ requestId: randomUUID(), runId: created.id, action: 'discover', consent: true })
  const discovered = store.run(created.id)
  store.command({ requestId: randomUUID(), runId: created.id, action: 'scope', assetIds: discovered.candidates.map(c => c.id), expectedScopeRevision: discovered.scopeRevision, consent: true, saveProject: true, capabilityTier: 1 })
  const run = store.run(created.id)
  const asset = run.candidates[0]!
  const worker = store.makeWorker(run, 'investigation', asset, 'Kind Worker', 'Verify controls')
  const spec = (title: string) => store.createReplaySpec(run, worker, randomUUID(), {
    version: 1, kind: 'http_chain', origin, title, category: 'broken-access-control', cwe: 'CWE-639', severity: 'high', severityRationale: 'r', impact: 'i', remediation: 'm', recheckInstructions: 'replay', assertionsJq: '.status == 200', spaCatchallControl: false,
    steps: [{ id: 'probe-1', role: 'probe', description: 'probe', request: { origin, method: 'GET', pathAndQuery: '/api/items/1', followRedirects: false } }],
  } as never, [origin])
  const finding = (title: string, extra: Partial<Finding> & { evidence?: Record<string, unknown> } = {}): Finding => ({
    id: randomUUID(), origin, title, status: 'needs_review', severity: 'high', category: 'broken-access-control', cwe: 'CWE-639', reason: 'r', remediation: 'm', evidenceIds: [], scopeRevision: run.scopeRevision, ...extra,
  } as Finding)
  return { store, run, asset, origin, spec, finding }
}

test('Fix 2: upsertChainFinding accepts kind-less single-hop proof shapes and preserves explicit/legacy multi_step_chain', t => {
  const { store, run, asset, origin, spec, finding } = setupStore(t)
  const singleShape = resolveProofChainShape({ receipt: { hops: [{}] }, verification: { confirmed: true } })
  assert.equal(singleShape.findingKind, undefined)
  // Single-hop proof (exec-verify leaves findingKind undefined and records the shape in evidence).
  const single = finding('Single-hop proof', { evidence: { hopCount: singleShape.hopCount, multiStepChain: singleShape.multiStepChain } })
  const s1 = spec('single')
  store.upsertChainFinding(run, asset.id, single, s1.id, [origin])
  const updated = store.upsertChainFinding(run, asset.id, { ...single, reason: 'r2' }, s1.id, [origin])
  assert.equal(updated.reason, 'r2')
  const rawJson = (id: string) => JSON.parse((store.client.prepare('SELECT finding FROM findings WHERE id = ?').get(id) as { finding: string }).finding) as Finding

  // Explicit multi-hop proof keeps its kind.
  const multiShape = resolveProofChainShape({ receipt: { hops: [{}, {}] }, verification: { confirmed: true } })
  const multi = finding('Multi-hop proof', { findingKind: multiShape.findingKind, evidence: { hopCount: multiShape.hopCount, multiStepChain: true } })
  const m1 = spec('multi')
  assert.equal(store.upsertChainFinding(run, asset.id, multi, m1.id, [origin]).findingKind, 'multi_step_chain')
  assert.equal(store.upsertChainFinding(run, asset.id, { ...multi, reason: 'r2' }, m1.id, [origin]).findingKind, 'multi_step_chain')

  // Legacy chain callers (no findingKind, no chain-shape evidence) still default to multi_step_chain.
  const legacy = finding('Legacy chain')
  const l1 = spec('legacy')
  assert.equal(store.upsertChainFinding(run, asset.id, legacy, l1.id, [origin]).findingKind, 'multi_step_chain')
  assert.equal(store.upsertChainFinding(run, asset.id, { ...legacy, reason: 'r2' }, l1.id, [origin]).findingKind, 'multi_step_chain')
  assert.equal(rawJson(legacy.id).findingKind, 'multi_step_chain')
})

test('Fix 3: composite-proof telemetry pattern counts prove_composite(, proveComposite(, composite.verify, and ChainBuilder .prove(', () => {
  const count = (text: string) => text.match(COMPOSITE_PROOF_CALL_RE)?.length ?? 0
  assert.equal(count('await ctx.prove_composite(r)'), 1)
  assert.equal(count('await ctx.proveComposite(r)'), 1)
  assert.equal(count(`callRpc('composite.verify', norm)`), 1)
  assert.equal(count('const res = await ch.prove({ claimedImpact: "x" })'), 1)
  assert.equal(count('await chain\n  .prove()'), 1)
  assert.equal(count('ctx.prove_composite(a); ctx.proveComposite(b); "composite.verify"; ch.prove(); ch2 . prove ()'), 5)
  assert.equal(count('ctx.prove_idor(x); approve(); ch.proveIt(); improve()'), 0)
})
