/**
 * Recall v11 bug-hunt P0 #2 + P1 #4: derived-credential provenance custody and record-time RSC Flight decoding.
 *
 * Proves, with zero external network and zero LLM:
 *   1. ONE run-scoped `CredentialProvenanceStore`: the coordinator adopts the store the live seam attaches to its
 *      verifier, so World Builder registrations land in the SAME instance the verifier/adjudicator reads (an explicit
 *      `deps.credentialProvenance` still wins; a bare verifier keeps a private run store).
 *   2. `adoptWorldCredential`'s `capN` is bound back onto the provenance context as `cap:capN`, so a capability handle
 *      resolves to the minting parent persona lineage.
 *   3. A capability-authenticated broker send (`capabilityId`, never persona-injected) is recorded with
 *      `consumedCapabilities` + `derivedCredentialId` + injected value digest instead of as an unattributed anon send.
 *   4. A Next.js `text/x-component` Flight response is decoded ONCE at record time, so the recorded `responseJson` and
 *      the tenancy baseline-id registry see structured JSON; error/denial frames and non-Flight bodies stay undecoded.
 */
import { composeRun, type RunComposeDeps } from '../src/server/app/compose/compose-run.ts'
import { buildLiveTestSeam } from './helpers/live-run-graph.ts'
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { BrokerExchangeResult, BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { CredentialProvenanceStore, digestCredentialValue } from '../src/server/core/auth/credential-provenance.ts'
import { decodeRecordedResponseJson, type V9RecordedExchange } from '../src/server/engine/corroborated-verify-helpers.ts'
import { materializeDomainState } from '../src/server/engine/domain-state-materializer.ts'
import { HostTimeoutBreaker } from '../src/server/engine/host-timeout-breaker.ts'
import { createV9BrokerTransport, type V9EgressCtx, type V9LiveMetrics } from '../src/server/engine/live-adapters.ts'
import { buildDomainTopologyManifest } from '../src/server/engine/multi-lens-hunters.ts'
import { runOption7V9Engine, type InvestigatorAction, type Option7Verifier, type Option7TurnRequest } from '../src/server/engine/option7-coordinator.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
import type { HostCanaryMintRecord } from '../src/server/kernel/index.ts'
import { privateModelProfiles, saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import type { RecordedRequestExchange } from '../src/server/trace-proof-compiler.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

// ---- hermetic World Builder app (in-process; derived API keys + identity readback) ---------------------------------
const ORIGIN = 'http://127.0.0.1:47811'
const PRINCIPALS: GridPrincipal[] = [
  { id: 'alice', tenantId: 'org-a', role: 'admin', privilegeTier: 'high', authState: 'active', multiTenant: false },
  { id: 'bob', tenantId: 'org-b', role: 'admin', privilegeTier: 'high', authState: 'active', multiTenant: false },
  { id: 'anon', tenantId: 'none', role: 'anon', privilegeTier: 'anon', authState: 'active', multiTenant: false },
]
const ROUTES: GridRoute[] = ([['GET', '/api/me'], ['POST', '/api/orgs/{orgId}/api-keys']] as const).map(([method, pathTemplate]) => ({
  routeKey: `${ORIGIN} ${method} ${pathTemplate}`, origin: ORIGIN, method, pathTemplate, authSchemes: ['bearer'], isMutation: method !== 'GET', isAuthInfra: false, authoritative: true,
}))

function worldApp(): (req: { readonly method: string; readonly path: string; readonly headers: Readonly<Record<string, string>>; readonly principalId?: string }) => { status: number; bodyText: string; headers: Record<string, string> } {
  const users: Record<string, { id: string; org: string }> = { alice: { id: 'u-alice', org: 'org-a' }, bob: { id: 'u-bob', org: 'org-b' } }
  const apiKeys = new Map<string, string>()
  const json = (status: number, body: unknown) => ({ status, bodyText: JSON.stringify(body), headers: { 'content-type': 'application/json' } })
  return req => {
    const key = Object.entries(req.headers).find(([k]) => k.toLowerCase() === 'x-api-key')?.[1]
    const who = key !== undefined ? apiKeys.get(key) : req.principalId
    const user = who ? users[who] : undefined
    if (!user || !who) return json(401, { error: 'unauthenticated' })
    if (req.method === 'GET' && req.path === '/api/me') return json(200, { id: user.id, role: 'admin', orgId: user.org })
    const m = /^\/api\/orgs\/([^/]+)\/api-keys$/.exec(req.path)
    if (req.method === 'POST' && m && m[1] === user.org) { const k = `ak_${randomBytes(12).toString('hex')}`; apiKeys.set(k, who); return json(201, { apiKey: k }) }
    return json(404, { error: 'not found' })
  }
}

// ---- 2. capabilityHandle binding (materializer) ------------------------------------------------------------------
test('materializer binds the adopted capability id as `cap:<id>` on the derived credential provenance context', async () => {
  const app = worldApp(), store = new CredentialProvenanceStore(), adopted: Array<{ contextId?: string; cap: string; owner: string }> = []
  let seq = 0
  const world = await materializeDomainState({
    manifest: buildDomainTopologyManifest({ routes: ROUTES, principals: PRINCIPALS }), routes: ROUTES, principals: PRINCIPALS, allowedOrigins: [ORIGIN],
    provenance: store, transport: async req => ({ exchangeId: `hx_${++seq}`, ...app(req) }),
    onCredential: s => { const cap = `cap${adopted.length + 1}`; adopted.push({ ...(s.contextId ? { contextId: s.contextId } : {}), cap, owner: s.ownerPrincipalId }); return cap },
  })
  assert.equal(world.derivedCredentials.length, 2, 'one derived API key per test tenant')
  assert.equal(adopted.length, 2)
  for (const a of adopted) {
    const ctx = store.resolveByCapabilityHandle(`cap:${a.cap}`)
    assert.ok(ctx, `cap:${a.cap} resolves`)
    assert.equal(ctx.contextId, a.contextId, 'handle binds the SAME context (no duplicate registration)')
    assert.equal(ctx.capabilityHandle, `cap:${a.cap}`)
    assert.equal(ctx.parentPersona, a.owner)
    assert.equal(store.resolveFactActorProvenance({ actorPersona: 'anon', consumedCapabilities: [`cap:${a.cap}`] }).effectivePersona, a.owner)
    assert.equal(store.resolveByCapabilityHandle(a.cap)?.contextId, a.contextId, 'bare capN normalizes to cap:capN')
  }
  assert.equal(store.size, 2, 're-binding the handle does not grow the store')

  // A void-returning consumer (vault adoption only) keeps the pre-existing behavior: no handle bound.
  const store2 = new CredentialProvenanceStore(), app2 = worldApp()
  await materializeDomainState({
    manifest: buildDomainTopologyManifest({ routes: ROUTES, principals: PRINCIPALS }), routes: ROUTES, principals: PRINCIPALS, allowedOrigins: [ORIGIN],
    provenance: store2, transport: async req => ({ exchangeId: `hy_${++seq}`, ...app2(req) }), onCredential: () => undefined,
  })
  assert.equal(store2.size, 2)
  assert.ok(store2.snapshot().every(c => c.capabilityHandle === undefined))
})

// ---- 1 + 2. single shared store through the coordinator ----------------------------------------------------------
async function runWorldEngine(opts: { verifierStore?: CredentialProvenanceStore; depsStore?: CredentialProvenanceStore }): Promise<{ prompts: string[]; caps: string[] }> {
  const repoDir = mkdtempSync(join(tmpdir(), 'kovo-v11-dcred-')), app = worldApp(), prompts: string[] = []
  let seq = 0
  const baseVerifier = async () => ({ verified: false, reason: 'not reproduced' })
  const verifier: Option7Verifier = opts.verifierStore ? Object.assign(baseVerifier, { credentialProvenance: opts.verifierStore }) : baseVerifier
  try {
    await runOption7V9Engine({
      runId: 'run_v11_dcred', leadMarketEnabled: false, matrixSweepEnabled: false, routes: ROUTES, principals: PRINCIPALS, allowedOrigins: [ORIGIN],
      maxTurnsPerBranch: 1, maxAssets: 1, repoDir, worldBuilderEnabled: true, ...(opts.depsStore ? { credentialProvenance: opts.depsStore } : {}),
      transport: async req => ({ exchangeId: `ex_${++seq}`, ...app(req) }), verifier,
      turnDriver: async (req: Option7TurnRequest): Promise<readonly InvestigatorAction[]> => {
        prompts.push(req.messages.map(m => m.content).join('\n'))
        return [{ tool: 'complete', summary: 'done' } as unknown as InvestigatorAction]
      },
    })
  } finally { rmSync(repoDir, { recursive: true, force: true }) }
  const caps = [...new Set([...prompts.join('\n').matchAll(/capability (cap:cap\d+) -> persona (?:alice|bob)\b/g)].map(m => m[1]!))]
  return { prompts, caps }
}

test('coordinator uses the RunGraph store from deps.credentialProvenance: World Builder credentials resolve by `cap:capN` there', async () => {
  const runStore = new CredentialProvenanceStore(), smuggled = new CredentialProvenanceStore()
  const { caps } = await runWorldEngine({ verifierStore: smuggled, depsStore: runStore })
  assert.ok(runStore.size >= 2, 'World Builder registered into the run store (not a private second store)')
  assert.ok(caps.length >= 2, 'derived credentials adopted as capabilities')
  for (const cap of caps) {
    const ctx = runStore.resolveByCapabilityHandle(cap)
    assert.ok(ctx, `${cap} resolves in the shared store`)
    assert.ok(ctx.parentPersona === 'alice' || ctx.parentPersona === 'bob')
  }
  // The retired verifier-attached smuggling path is never read, even when it is the only store offered.
  assert.equal(smuggled.size, 0)
  await runWorldEngine({ verifierStore: smuggled })
  assert.equal(smuggled.size, 0, 'a store attached to the verifier function is ignored (one authoritative RunGraph path)')
})

test('live seam: v9Verifier exposes the run CredentialProvenanceStore (the one the live transport stamps lineage from)', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v11-dcred-seam-'))
  using _env = withEnv({ KOVO_DATA_DIR: dataDir, KOVO_ALLOW_LOCAL_LAB: undefined, KOVO_OFFLINE: undefined, KOVO_NETWORK_FIXTURE: undefined })
  const storage = new Store(dataDir)
  try {
    await saveModelProfile({
      name: 'V11-Dcred-Inert', endpoint: 'http://127.0.0.1:9/v1', model: 'kovo-v11-inert', protocol: 'responses', key: `sk-v11-dcred-${randomBytes(12).toString('hex')}`,
      priority: 100, enabled: true, contextWindow: 128_000, maxTokens: 4096, thinkingLevel: 'medium', roleAffinity: 'tactical', inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0,
    }, storage, { skipConnectionCheck: true })
    const api = 'https://api.example.test', setup = await setupApprovedRun(storage, { environment: 'public', seeds: [api], tier: 2, budgetRequests: 500 })
    storage.updateRun(setup.runId, { status: 'running', phase: 'threat_model' })
    const broker = { executeHttp: async (req: BrokerHttpRequest) => ({ origin: req.origin, finalOrigin: req.origin, redirectOrigins: [], method: req.method, pathAndQuery: req.pathAndQuery, personaHandle: null, status: 200, mediaType: 'application/json', reqHeaders: {}, respHeaders: { 'content-type': 'application/json' }, body: '{"ok":true}', durationMs: 1 }) }
    const host: RunComposeDeps = {
      storage, broker: broker as never, canaryBroker: {} as never, maxDurationMs: 600_000, profiles: privateModelProfiles(storage), signal: new AbortController().signal, permitted: () => true,
      personaAuth: { cloneSession: () => null, sessions: { session: () => null }, stopRunRefreshers: () => undefined } as never,
    }
    const seam = buildLiveTestSeam(host, storage.run(setup.runId))
    const store = seam.credentialProvenance
    assert.ok(store instanceof CredentialProvenanceStore, 'live seam carries the RunGraph credential-provenance store for the coordinator (never smuggled on the verifier)')
    const ctx = store.registerDerived({ parentPersona: 'org_a_owner', mintedExchangeId: 'ex_mint', mintedSeq: 1, kind: 'api_key', transport: 'header', origin: api, rawSecret: `ak_${randomBytes(12).toString('hex')}`, capabilityHandle: 'cap:cap1' })
    assert.equal((await seam.v9Transport!({ origin: api, method: 'GET', path: '/v1/me', headers: {}, capabilityId: 'cap1' })).status, 200, 'capability send admitted through the live seam')
    assert.equal(store.resolveByCapabilityHandle('cap1')?.contextId, ctx.contextId)
    seam.onComplete?.({ turnsExecuted: 1, confirmedFindings: [], notes: [] } as never)
  } finally {
    try { storage.close() } catch { /* ignore */ }
    rmSync(dataDir, { recursive: true, force: true })
  }
})

// ---- live broker transport harness (real Store, stubbed broker) --------------------------------------------------
const OWNER_TOKEN = 'tok-dcred-owner-a-91827364'
const persona: ResolvedPersona = {
  id: 'p_org_a_owner', handle: 'org_a_owner', roleLabel: 'org_a_owner (org-a owner)', tenantRef: 'org-a', privilege: 'owner', originAllowlist: [ORIGIN],
  authKind: 'bearer', headerName: 'Authorization', secret: OWNER_TOKEN, canaryMarkers: [],
}

async function setupEgress(t: { after: (fn: () => void) => void }, respond: (req: BrokerHttpRequest) => { status: number; body: string; contentType: string }) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-v11-dcred-egress-')), storage = new Store(dir)
  t.after(() => { storage.close(); rmSync(dir, { recursive: true, force: true }) })
  const setup = await setupApprovedRun(storage, { environment: 'local-lab', seeds: [ORIGIN], tier: 3, budgetUsd: 5, budgetRequests: 500 })
  const run = storage.run(setup.runId), assignment = storage.makeWorker(run, 'investigation', run.candidates[0]!, 'Option 7 v9', 'test')
  const personas = new Map([[persona.handle, persona]]), secrets = [{ value: OWNER_TOKEN, placeholder: '[SECRET:org_a_owner]' }]
  const grant: Grant = { canRead: () => true, audit: () => undefined, allowLocalLab: true, maxRpsPerOrigin: 100, tier: 3, isStateChangeApproved: () => true, personas, secrets }
  const sent: BrokerHttpRequest[] = []
  const broker = {
    executeHttp: async (req: BrokerHttpRequest): Promise<BrokerExchangeResult> => {
      sent.push(req)
      const r = respond(req), reqHeaders = { ...req.headers, ...(req.persona ? { authorization: '[redacted]' } : {}) }
      return {
        origin: req.origin, finalOrigin: req.origin, redirectOrigins: [], method: req.method, pathAndQuery: req.pathAndQuery, personaHandle: req.persona ?? null,
        status: r.status, mediaType: r.contentType.split(';')[0]!, reqHeaders, respHeaders: { 'content-type': r.contentType }, setCookies: [], body: r.body,
        bodySha256: digestCredentialValue(r.body || 'empty'), durationMs: 1,
      } as unknown as BrokerExchangeResult
    },
  }
  const ac = new AbortController()
  const deps = { storage, broker, signal: ac.signal, maxDurationMs: 60_000, profiles: [], permitted: () => true }
  const host = composeRun(deps as unknown as RunComposeDeps, run)
  const metrics: V9LiveMetrics = { probesSent: 0, costUsd: 0, tokens: 0, confirmedPersisted: 0, startedAt: Date.now(), terminationReason: 'completed' }
  const recordedExchanges: RecordedRequestExchange[] = [], hostMintLedger: HostCanaryMintRecord[] = [], credentialProvenance = new CredentialProvenanceStore()
  const egress: V9EgressCtx = {
    host, run, assignmentId: assignment.id, grant, secrets, metrics, recordedExchanges, exchangeMeta: new Map(),
    principalTiers: new Map([['org_a_owner', 'high']]), deadlineMs: Date.now() + 60_000, breaker: new HostTimeoutBreaker(), hostMintLedger, credentialProvenance,
  }
  return { transport: createV9BrokerTransport(egress), recordedExchanges, hostMintLedger, credentialProvenance, sent, exchangeMeta: egress.exchangeMeta }
}

// ---- 3. capability sends keep provenance -------------------------------------------------------------------------
test('recordV9Exchange stamps consumedCapabilities + derivedCredentialId + injected digest on capability sends', async t => {
  const apiKey = `ak_${randomBytes(12).toString('hex')}`
  const h = await setupEgress(t, () => ({ status: 200, body: JSON.stringify({ id: 'u-alice', orgId: 'org-a' }), contentType: 'application/json' }))
  const ctx = h.credentialProvenance.registerDerived({
    parentPersona: 'org_a_owner', parentTenant: 'org-a', parentRole: 'owner', mintedExchangeId: 'ex_mint', mintedSeq: 1, kind: 'api_key', transport: 'header',
    headerName: 'x-api-key', origin: ORIGIN, rawSecret: apiKey, capabilityHandle: 'cap3',
  })

  const res = await h.transport({ origin: ORIGIN, method: 'GET', path: '/api/me', headers: { 'x-api-key': apiKey }, principalId: 'org_a_owner', capabilityId: 'cap3' })
  assert.equal(res.status, 200)
  assert.equal(h.sent[0]!.persona, undefined, 'capability send is never persona-injected')
  const rec = h.recordedExchanges[0] as V9RecordedExchange
  assert.deepEqual(rec.consumedCapabilities, ['cap:cap3'])
  assert.equal(rec.derivedCredentialId, ctx.contextId)
  assert.deepEqual(rec.injectedRequestDigests, [ctx.valueDigest])
  assert.equal(rec.persona, undefined, 'no persona claim is fabricated for a non-persona send')
  const resolved = h.credentialProvenance.resolveFactActorProvenance({ actorPersona: rec.persona ?? null, consumedCapabilities: rec.consumedCapabilities, derivedCredentialId: rec.derivedCredentialId ?? null })
  assert.equal(resolved.effectivePersona, 'org_a_owner', 'adjudicator enrichment resolves the derived send to its parent persona')
  assert.equal(resolved.effectiveTenant, 'org-a')

  // Untracked capability: the consumed handle is still stamped (attributed), but no lineage is invented.
  await h.transport({ origin: ORIGIN, method: 'GET', path: '/api/me', headers: { 'x-api-key': 'ak_untracked_000000000000' }, capabilityId: 'cap:cap9' })
  const untracked = h.recordedExchanges[1] as V9RecordedExchange
  assert.deepEqual(untracked.consumedCapabilities, ['cap:cap9'])
  assert.equal(untracked.derivedCredentialId, undefined)
  assert.equal(untracked.injectedRequestDigests, undefined)

  // Persona send: unchanged custody (persona attribution, no capability stamp).
  await h.transport({ origin: ORIGIN, method: 'GET', path: '/api/me', headers: {}, principalId: 'org_a_owner' })
  const personaRec = h.recordedExchanges[2] as V9RecordedExchange
  assert.equal(personaRec.persona, 'org_a_owner')
  assert.equal(personaRec.consumedCapabilities, undefined)
  assert.equal(personaRec.derivedCredentialId, undefined)
})

// ---- 4. RSC Flight decode at record time --------------------------------------------------------------------------
const FLIGHT_CT = 'text/x-component; charset=utf-8'
const FLIGHT_OK = '0:{"a":"$@1","f":"","b":"build-123"}\n1:{"ok":true,"data":[{"id":"inv_a1b2c3d4e5","amount":1200},{"id":"inv_f6g7h8i9j0","amount":300}]}'
const FLIGHT_DENIED = '0:["$@1",["dev",null]]\n1:{"error":"Unauthorized"}'

test('RSC Flight responses are decoded once at record time for tenancy baselines and recorded custody', async t => {
  const bodies: Record<string, { status: number; body: string; contentType: string }> = {
    '/billing/invoices': { status: 200, body: FLIGHT_OK, contentType: FLIGHT_CT },
    '/billing/denied': { status: 200, body: FLIGHT_DENIED, contentType: FLIGHT_CT },
    '/billing/plain': { status: 200, body: '{"items":[{"id":"inv_plainjson01"}]}', contentType: 'application/json' },
    '/billing/text': { status: 200, body: '1:{"id":"inv_notflight0001"}', contentType: 'text/plain' },
  }
  const h = await setupEgress(t, req => bodies[req.pathAndQuery]!)
  for (const path of Object.keys(bodies)) await h.transport({ origin: ORIGIN, method: 'GET', path, headers: {}, principalId: 'org_a_owner' })
  const [flight, denied, plain, text] = h.recordedExchanges

  assert.deepEqual(flight!.responseJson, { ok: true, data: [{ id: 'inv_a1b2c3d4e5', amount: 1200 }, { id: 'inv_f6g7h8i9j0', amount: 300 }] })
  assert.equal(flight!.responseBody, FLIGHT_OK, 'raw Flight body is kept verbatim beside the decoded JSON')
  const baselineIds = h.hostMintLedger.filter(m => m.purpose === 'victim_baseline_id').map(m => m.canary).sort()
  assert.deepEqual(baselineIds, ['inv_a1b2c3d4e5', 'inv_f6g7h8i9j0', 'inv_plainjson01'], 'tenancy baseline registry sees Flight ids (and plain JSON as before)')
  assert.ok(h.hostMintLedger.every(m => m.ownerPersona === 'org_a_owner' && m.ownerTenant === 'org-a'))

  assert.equal(denied!.responseJson, undefined, 'Flight auth-denial frames are never decoded into data')
  assert.deepEqual(plain!.responseJson, { items: [{ id: 'inv_plainjson01' }] })
  assert.equal(text!.responseJson, undefined, 'non-Flight media types are never Flight-decoded')
})

test('decodeRecordedResponseJson: parsed JSON wins; Flight decode only fills a failed parse', () => {
  assert.deepEqual(decodeRecordedResponseJson({ a: 1 }, { 'content-type': FLIGHT_CT }, FLIGHT_OK, ORIGIN), { a: 1 })
  assert.equal(decodeRecordedResponseJson(null, { 'content-type': FLIGHT_CT }, FLIGHT_OK, ORIGIN), null, 'a parsed JSON null is kept')
  assert.equal((decodeRecordedResponseJson(undefined, { 'Content-Type': FLIGHT_CT }, FLIGHT_OK, ORIGIN) as { ok?: boolean }).ok, true)
  assert.equal(decodeRecordedResponseJson(undefined, { 'content-type': FLIGHT_CT }, FLIGHT_DENIED, ORIGIN), undefined)
  assert.equal(decodeRecordedResponseJson(undefined, {}, FLIGHT_OK, ORIGIN), undefined)
  assert.equal(decodeRecordedResponseJson(undefined, { 'content-type': FLIGHT_CT }, '', ORIGIN), undefined)
})
