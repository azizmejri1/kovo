/**
 * Council 4 Rank-1 zero-FP move: retire the 1-hop authz composite fallthrough and the backwards reject-side Tier-2 judge.
 *
 * Proves against a hermetic loopback multi-tenant app + real `RequestBroker` + real `Store` + real `createV9KernelVerifier`
 * (local-lab verify backend, so a fallthrough WOULD really compile + replay a composite script):
 *   1. A single-hop authz draft that the HostTranscriptAdjudicator judged and rejected is FINAL: no compileV9TraceScript →
 *      runAgentScriptProof → 1-hop composite confirmation, and zero replay traffic reaches the target.
 *   2. A victim-setup draft (owner seed hop + attacker hop) still confirms through a genuine >=2-hop composite chain.
 *   3. `TerminalOracleRegistry.evaluate({ kind: 'composite' })` runs the terminal spec's `must_be_non_public` stage on 1-hop
 *      authz composites (a header-presence differential mislabeled as object authorization is dismissed as public; the same
 *      evidence labeled as an authentication bypass still confirms), and never re-judges a rejected composite with Tier-2.
 * Synthetic benign fixtures only.
 */
import { composeRun } from '../src/server/app/compose/compose-run.ts'
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { once } from 'node:events'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import test, { type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { signHostRecord, type CompositeProofReceipt, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { SYNTHETIC_INVALID_BEARER_SENTINEL } from '../src/server/engine/broker-policy.ts'
import { compileCausalReplayDraft, type BrokerExchangeRecord } from '../src/server/engine/causal-autocompiler.ts'
import type { CrownJewelAsset } from '../src/server/engine/asset-triage.ts'
import { createV9KernelVerifier, type V9LiveMetrics } from '../src/server/engine/live-adapters.ts'
import { createV9CoverageLedger } from '../src/server/engine/live-seam-helpers.ts'
import { isGenuineMultiHopDraft } from '../src/server/engine/option7-tools.ts'
import { isVictimSetupDraft } from '../src/server/engine/verify-persona-scope.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { Store } from '../src/server/store.ts'
import { TerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'
import { compileTraceToKovoVerifyScript, type RecordedRequestExchange } from '../src/server/trace-proof-compiler.ts'
import { createLocalAttemptFactory } from '../src/server/verify/rpc/verify-rpc.ts'
import { verifyScript } from '../src/server/verify/script/verify-runner.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const TOKENS = { org_a_member: 'tok-r1h-member-a-1111', org_b_member: 'tok-r1h-member-b-3333' } as const
const VICTIM_CANARY = 'kovo_tc_3a5c7e9b1d2f4a6c8e0b2d4f6a8c1e3b'
type PersonaKey = keyof typeof TOKENS

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.statusCode = status
  res.setHeader('content-type', 'application/json')
  res.end(JSON.stringify(body))
}

const readBody = (req: IncomingMessage): Promise<string> => new Promise((ok, fail) => {
  const chunks: Buffer[] = []
  req.on('data', c => chunks.push(Buffer.from(c)))
  req.on('end', () => ok(Buffer.concat(chunks).toString('utf8')))
  req.on('error', fail)
})

function actorOf(req: IncomingMessage): { handle: PersonaKey; tenant: string } | null {
  const h = req.headers.authorization
  const tok = typeof h === 'string' && h.startsWith('Bearer ') ? h.slice(7).trim() : ''
  if (tok === TOKENS.org_a_member) return { handle: 'org_a_member', tenant: 'org-a' }
  if (tok === TOKENS.org_b_member) return { handle: 'org_b_member', tenant: 'org-b' }
  return null
}

/** Leaky item route (any authenticated caller reads any tenant's item); item `1` is pre-seeded out of band for org-a. */
async function startApp(t: TestContext): Promise<{ origin: string; hits: { leaky: number } }> {
  const items = new Map<string, { id: string; tenant: string; note: string; name: string }>([['1', { id: '1', tenant: 'org-a', note: 'quarterly plan', name: 'preseed' }]])
  const hits = { leaky: 0 }
  const server = createServer((req, res) => {
    void (async () => {
      const url = req.url ?? '/', method = (req.method ?? 'GET').toUpperCase(), parts = (url.split('?')[0] ?? '/').split('/').filter(Boolean)
      const actor = actorOf(req)
      const raw = method === 'GET' ? '' : await readBody(req)
      const body = raw ? JSON.parse(raw) as Record<string, unknown> : {}
      if (method === 'POST' && url === '/api/items') {
        if (!actor) return sendJson(res, 401, { error: 'auth_required' })
        const name = String(body.name ?? 'item')
        const item = { id: `item_${randomBytes(8).toString('hex')}`, tenant: actor.tenant, note: String(body.note ?? ''), name }
        items.set(item.id, item)
        return sendJson(res, 200, item)
      }
      if (method === 'GET' && url === '/api/me') return actor ? sendJson(res, 200, { handle: actor.handle, tenant: actor.tenant }) : sendJson(res, 401, { error: 'auth_required' })
      if (method === 'GET' && parts[0] === 'api' && parts[1] === 'leaky' && parts[2] === 'items' && parts.length === 4) {
        hits.leaky += 1
        const item = items.get(parts[3]!)
        if (!item) return sendJson(res, 404, { error: 'not_found' })
        if (!actor) return sendJson(res, 401, { error: 'auth_required' })
        return sendJson(res, 200, item)
      }
      return sendJson(res, 404, { error: 'not_found' })
    })()
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(async () => { server.closeAllConnections(); await new Promise<void>(r => server.close(() => r())) })
  return { origin: `http://127.0.0.1:${(server.address() as { port: number }).port}`, hits }
}

function makePersonas(origin: string): Map<string, ResolvedPersona> {
  const mk = (handle: PersonaKey, tenantRef: string, canaryMarkers: string[] = []): ResolvedPersona => ({
    id: `p_${handle}`, handle, roleLabel: `${tenantRef} member`, tenantRef, privilege: 'member', originAllowlist: [origin],
    authKind: 'bearer', headerName: 'Authorization', secret: TOKENS[handle], canaryMarkers,
  })
  return new Map<string, ResolvedPersona>([['org_a_member', mk('org_a_member', 'org-a', [VICTIM_CANARY])], ['org_b_member', mk('org_b_member', 'org-b')]])
}

async function setupHarness(t: TestContext, origin: string) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-retire-1hop-'))
  const storage = new Store(dir)
  t.after(() => { storage.close(); rmSync(dir, { recursive: true, force: true }) })
  const setup = await setupApprovedRun(storage, { environment: 'local-lab', seeds: [origin], tier: 3, budgetUsd: 5, budgetRequests: 500 })
  const run = storage.run(setup.runId)
  const assignment = storage.makeWorker(run, 'investigation', run.candidates[0]!, 'Option 7 v9', 'test')
  const personas = makePersonas(origin)
  const secrets = [...personas.values()].map(p => ({ value: p.secret, placeholder: `[SECRET:${p.handle}]` }))
  const broker = new RequestBroker()
  const grant: Grant = {
    canRead: o => { try { return new URL(o).origin === origin } catch { return o === origin } },
    audit: () => undefined, allowLocalLab: true, maxRpsPerOrigin: 100, tier: 3, isStateChangeApproved: () => true, personas, secrets,
  }
  const ac = new AbortController()
  const host = composeRun({
    storage, broker, personaAuth: new PersonaAuthManager(), canaryBroker: new CanaryBroker({ storage }),
    maxDurationMs: 60_000, profiles: [], signal: ac.signal, permitted: () => true,
  }, run)
  const metrics: V9LiveMetrics = { probesSent: 0, costUsd: 0, tokens: 0, confirmedPersisted: 0, startedAt: Date.now(), terminationReason: 'completed' }
  const coverage = createV9CoverageLedger(host, run, assignment.id)
  const recordedExchanges: RecordedRequestExchange[] = [], brokerRecords: BrokerExchangeRecord[] = []
  const send = async (method: 'GET' | 'POST', path: string, persona?: PersonaKey, jsonBody?: unknown): Promise<RecordedRequestExchange> => {
    const body = jsonBody !== undefined ? JSON.stringify(jsonBody) : undefined
    const headers: Record<string, string> = body !== undefined ? { 'content-type': 'application/json' } : {}
    let rawBody = ''
    const res = await broker.executeHttp({
      origin, method, pathAndQuery: path, headers, ...(body !== undefined ? { body } : {}), ...(persona ? { persona } : {}),
      runId: run.id, assignmentId: assignment.id, scopeRevision: run.scopeRevision, secrets, onRawResponse: r => { rawBody = r.body },
    }, grant, ac.signal)
    const saved = storage.recordExchange({
      runId: run.id, assignmentId: assignment.id, scopeRevision: run.scopeRevision, origin: res.origin, finalOrigin: res.finalOrigin,
      redirectOrigins: res.redirectOrigins, method: res.method, pathAndQuery: res.pathAndQuery, personaHandle: persona ?? null, status: res.status,
      mediaType: res.mediaType, reqHeaders: res.reqHeaders, respHeaders: res.respHeaders, body: res.body, durationMs: res.durationMs, secrets,
    })
    const traceBody = rawBody || res.body
    let responseJson: unknown
    try { responseJson = JSON.parse(traceBody) } catch { responseJson = undefined }
    const rec: RecordedRequestExchange = {
      exchangeId: saved.id, origin: res.origin, method: res.method, pathAndQuery: res.pathAndQuery, ...(persona ? { persona } : {}),
      requestHeaders: headers, ...(body !== undefined ? { requestBody: body } : {}), ...(jsonBody !== undefined ? { requestJson: jsonBody } : {}),
      status: res.status, responseHeaders: res.respHeaders, responseBody: traceBody, ...(responseJson !== undefined ? { responseJson } : {}), timestampMs: Date.now(),
    }
    recordedExchanges.push(rec)
    brokerRecords.push({
      exchangeId: saved.id, seq: brokerRecords.length + 1, origin: res.origin, method: res.method, path: res.pathAndQuery, status: res.status,
      headers, ...(jsonBody !== undefined ? { body: jsonBody } : {}), ...(persona ? { personaId: persona } : {}),
      ...(responseJson !== undefined ? { responseJson } : {}), responseHeaders: res.respHeaders, responseBody: traceBody,
    })
    return rec
  }
  const asset: CrownJewelAsset = {
    assetId: 'asset_retire_1hop', category: 'tenant_data', title: 'Multi-tenant items', origins: [origin], routes: [], principals: [],
    invariants: [{ id: 'inv_tenant', kind: 'tenant_isolation', targetRouteKeys: [], requiredEvidence: ['cross_tenant'], priority: 100 }],
    crossServiceSecretFlows: [], asymmetryCount: 0, score: 90,
  }
  const verifyEvents = (): Array<Record<string, unknown>> => (storage.client.prepare(`SELECT detail FROM events WHERE run_id = ? AND kind = 'v9.option7.verify_result' ORDER BY id ASC`).all(run.id) as Array<{ detail: string | null }>)
    .map(r => (r.detail ? JSON.parse(r.detail) as Record<string, unknown> : {}))
  const verifier = createV9KernelVerifier(host, run, assignment, grant, secrets, metrics, recordedExchanges, coverage)
  return { storage, run, brokerRecords, send, asset, verifyEvents, verifier }
}

const noReplay = async (): Promise<{ status: number; exchangeId: string }> => ({ status: 200, exchangeId: 'unused' })

test('single-hop authz draft rejected by the HostTranscriptAdjudicator is final: no 1-hop composite fallthrough, zero replay traffic, 0 findings', async t => {
  const { origin, hits } = await startApp(t)
  const h = await setupHarness(t, origin)
  // org-b reads org-a's out-of-band pre-seeded item (it never carries org-a's canary); the anon control is denied.
  await h.send('GET', '/api/me', 'org_a_member')
  const probe = await h.send('GET', '/api/leaky/items/1', 'org_b_member')
  await h.send('GET', '/api/leaky/items/1')
  const draft = compileCausalReplayDraft({ brokerExchanges: h.brokerRecords, capabilityNodes: [], terminalExchangeId: probe.exchangeId })
  assert.equal(isGenuineMultiHopDraft(draft), false)
  assert.equal(isVictimSetupDraft(draft), false, 'no owner setup hop: the fallthrough would compile a 1-hop composite')
  const before = hits.leaky
  const res = await h.verifier({ draft, asset: h.asset, invariant: h.asset.invariants[0]!, replay: noReplay })
  assert.equal(res.verified, false, res.reason)
  assert.equal(hits.leaky, before, 'no compileV9TraceScript → runAgentScriptProof replay may reach the target')
  assert.equal(h.storage.queryFindings(h.run.id).length, 0, '0 FP')
  const events = h.verifyEvents()
  assert.equal(events.length, 1)
  const ev = events[0]!
  assert.equal(ev.oracleId, 'tenancy_canary', 'the typed adjudicator verdict is the final verdict')
  assert.equal(ev.compositeFailedStage, undefined)
  assert.equal(ev.hopCount, draft.hops.length)
})

test('victim-setup draft (owner seed hop + attacker hop) still confirms via a genuine >=2-hop composite after the adjudicator rejects', async t => {
  const { origin, hits } = await startApp(t)
  const h = await setupHarness(t, origin)
  // The owner seed carries no host-minted canary, so tenancy_canary rejects; the 2-hop composite proves ownership by replay.
  const seed = await h.send('POST', '/api/items', 'org_a_member', { note: 'board minutes', name: 'r1h-victim-seed' })
  const id = (seed.responseJson as { id: string }).id
  const probe = await h.send('GET', `/api/leaky/items/${id}`, 'org_b_member')
  await h.send('GET', `/api/leaky/items/${id}`)
  const draft = compileCausalReplayDraft({ brokerExchanges: h.brokerRecords, capabilityNodes: [], terminalExchangeId: probe.exchangeId })
  assert.equal(isVictimSetupDraft(draft), true)
  const before = hits.leaky
  const res = await h.verifier({ draft, asset: h.asset, invariant: h.asset.invariants[0]!, replay: noReplay })
  assert.equal(res.verified, true, res.reason)
  assert.equal(res.evidence?.composite, true, 'confirmed by the composite chain, not a single-hop receipt or transcript re-judge')
  assert.ok(hits.leaky > before, 'the composite chain is replayed live')
  assert.equal(h.storage.queryFindings(h.run.id).length, 1)
})

async function startSentinelApp(t: TestContext): Promise<{ origin: string; port: number }> {
  const srv = createServer((req, res) => {
    const u = new URL(req.url ?? '/', 'http://127.0.0.1')
    if (u.pathname !== '/api/reports/summary') return sendJson(res, 404, { error: 'not_found' })
    // Header-presence-only guard: any Authorization header passes (an authentication bypass, not an object-authorization flaw).
    const ok = typeof req.headers.authorization === 'string' && req.headers.authorization.length > 0
    return sendJson(res, ok ? 200 : 401, ok ? { reports: [{ id: 'rpt_1001', total: 42 }] } : { error: 'unauthorized' })
  })
  srv.listen(0, '127.0.0.1')
  await once(srv, 'listening')
  t.after(() => new Promise<void>(r => { srv.closeAllConnections(); srv.close(() => r()) }))
  const port = (srv.address() as { port: number }).port
  return { origin: `http://127.0.0.1:${port}`, port }
}

/** `rawLabel` re-sends the composite over the raw `composite.verify` RPC with an un-normalized terminalVulnClass (no SDK `normVulnClass`). */
async function runCompiledSentinel(t: TestContext, vulnClass: string, rawLabel?: string) {
  const { origin, port } = await startSentinelApp(t)
  const ex: RecordedRequestExchange = {
    exchangeId: 'ex_variant', origin, method: 'GET', pathAndQuery: '/api/reports/summary', status: 200, timestampMs: 2,
    requestHeaders: { Authorization: `Bearer ${SYNTHETIC_INVALID_BEARER_SENTINEL}` }, responseBody: '{"reports":[{"id":"rpt_1001","total":42}]}',
  }
  const compiled = compileTraceToKovoVerifyScript({
    submission: { title: 'header presence guard', vulnClass, exchangeIds: [ex.exchangeId], terminalExchangeId: ex.exchangeId },
    exchanges: [ex], allowedPersonas: ['alice'], runOrigin: origin,
  })
  assert.equal(compiled.ok, true, compiled.uncompilableReasons.join('; '))
  const grant: Grant = {
    origin, tier: 3, allowLocalLab: true, allowedPorts: [port], maxRpsPerOrigin: 200, personas: new Map(),
    canRead: c => c === origin, isStateChangeApproved: () => true, audit: () => {},
  }
  const openAttempt = createLocalAttemptFactory({
    sdkDir: join(REPO_ROOT, 'worker', 'kovo_verify'), timeoutMs: 15_000,
    createRpcOptions: (_nonce, attempt) => ({
      broker: new RequestBroker({ transportConfig: { http2: false } }), grant, runId: `retire-1hop-${attempt}`, assignmentId: 'assign-retire-1hop', targetOrigins: [origin],
    }),
  })
  const code = rawLabel === undefined ? compiled.script! : compiled.script!.replace('  const proof = ', '  const rpc = ctx.callRpc.bind(ctx)\n'
    + `  ctx.callRpc = (op, a, ms) => rpc(op, op === 'composite.verify' ? { ...a, receipt: { ...a.receipt, terminalVulnClass: ${JSON.stringify(rawLabel)} } } : a, ms)\n`
    + '  const proof = ')
  const verdict = await verifyScript({
    candidate: { name: 'retire-1hop.ts', runtime: 'ts', title: 'compiled 1-hop replay', code }, openAttempt, fastFailOnAttempt1: true, timeoutMs: 20_000,
  })
  return { confirmed: verdict.confirmed, detail: `${verdict.detail} ${verdict.attempts.flatMap(a => a.failures).join(' ')}` }
}

test('1-hop authz composite runs the terminal spec must_be_non_public stage in TerminalOracleRegistry (mislabeled public differential dismissed)', async t => {
  const mislabeled = await runCompiledSentinel(t, 'broken_access_control')
  assert.equal(mislabeled.confirmed, false, 'an unauthenticated caller served on the same route is not an object-authorization finding')
  assert.match(mislabeled.detail, /publicness/)
  const authBypass = await runCompiledSentinel(t, 'auth_bypass')
  assert.equal(authBypass.confirmed, true, authBypass.detail)
})

test('registry composite gate resolves the terminal spec from the normalized label (raw RPC "Broken Access Control" cannot skip publicness)', async t => {
  for (const label of ['Broken Access Control', 'privilege escalation', 'Information-Disclosure']) {
    const res = await runCompiledSentinel(t, 'broken_access_control', label)
    assert.equal(res.confirmed, false, `${label}: ${res.detail}`)
    assert.match(res.detail, /publicness/, label)
  }
  const authBypass = await runCompiledSentinel(t, 'auth_bypass', 'Auth Bypass')
  assert.equal(authBypass.confirmed, true, authBypass.detail)
})

test('a rejected composite is final: TerminalOracleRegistry never invokes the retired reject-side Tier-2 judge', () => {
  const KEY = 'retire-1hop-signing-key-0123456789abcdef', ORIGIN = 'https://app.example.test'
  const entry = (exchangeId: string, status: number, arm: 'control' | 'probe', json: unknown, timestampMs: number): HostTranscriptEntry => {
    const base: HostTranscriptEntry = {
      exchangeId, origin: ORIGIN, timestampMs, actorPersona: 'member_a',
      step: {
        id: exchangeId, arm, method: 'GET', route: '/api/docs/42', pathAndQuery: '/api/docs/42', status,
        actor: { handle: 'member_a', role: 'member', tenant: 'tenant-a', auth: 'bearer', sameSite: null }, json, body: JSON.stringify(json),
      },
    }
    return { ...base, hostSignature: signHostRecord(base, KEY) }
  }
  const factLog = HostFactLog.fromTranscript({ entries: [entry('rj-ctrl', 403, 'control', { error: 'forbidden' }, 1_000), entry('rj-probe', 200, 'probe', { id: 42 }, 2_000)] })
  const receipt: CompositeProofReceipt = {
    chainId: 'retire-1hop-rejected', terminalVulnClass: 'custom_unmodeled_policy', replayMode: 'fresh_clean_replay', causalEdges: [],
    hops: [{
      hopId: 'hop_1', surface: 'http', target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/docs/42' }, exchangeIds: ['rj-probe'],
      oobEventIds: [], browserTraceIds: [], claimedDelta: 'unmodeled', producedCapabilities: [], consumedCapabilities: [],
    }],
    terminalImpact: {
      terminalHopId: 'hop_1', terminalExchangeId: 'rj-probe', claimedImpact: 'unmodeled', summary: 'unmodeled',
      preChainControlExchangeIds: ['rj-ctrl'], postChainReadbackExchangeIds: [],
    },
  }
  let judgeCalls = 0, predicateCalls = 0
  const out = new TerminalOracleRegistry().evaluate(factLog, { kind: 'composite', receipt }, {
    signingKey: KEY,
    policyJudgeEvaluator: () => { judgeCalls += 1; throw new Error('reject-side Tier-2 judge must never run') },
    compileFixPredicate: () => { predicateCalls += 1; return null },
  })
  assert.equal(out.confirmed, false)
  assert.equal(judgeCalls, 0)
  assert.equal(predicateCalls, 0, 'no Verify Fix predicate compiles from a rejected composite')
  assert.equal(out.policyJudgeDecision, undefined)
  assert.equal(out.verdict, undefined)
})
