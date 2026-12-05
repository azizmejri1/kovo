/**
 * Recall v11 — single-hop `verify_chain` (incl. `oracle: null`) and empty-transcript `submit_verify_script` route through
 * the HostTranscriptAdjudicator; `composite-receipt` is reserved for genuine multi-hop chains.
 *
 * Run #2 forensics: `composite_stage_rejected:{terminal_impact,edge_binding}` on oracle-null single-hop authz probes and
 * `claims_missing` on `submit_verify_script` (`bfla` / `tenant_isolation` / `race_condition_business_logic`). Proves against a
 * hermetic loopback multi-tenant app + real `RequestBroker` + real `Store` + real `createV9KernelVerifier`:
 *   1. `isGenuineMultiHopDraft` treats victim seeds and read-only prerequisites as single-boundary premises.
 *   2. Oracle-null single-hop tenancy (victim-seed `value_binding` edge) confirms via the adjudicator with zero composite stage;
 *      clean twins (public route, own-tenant read) reject with 0 FP and never surface `composite_stage_rejected`.
 *   3. Oracle-null single-hop RBAC confirms; the clean twin returns structured `missingFacts` (verifier evidence + tool outcome).
 *   4. `submit_verify_script` empty-transcript `claims_missing` (bfla / tenant_isolation / race) becomes a structured
 *      HostTranscriptAdjudicator outcome — confirmed on vulnerable transcripts, typed rejection on clean twins (0 FP).
 */
import { composeRun } from '../src/server/app/compose/compose-run.ts'
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { Store } from '../src/server/store.ts'
import type { RecordedRequestExchange } from '../src/server/trace-proof-compiler.ts'
import type { CrownJewelAsset } from '../src/server/engine/asset-triage.ts'
import { compileCausalReplayDraft, type BrokerExchangeRecord, type CompiledReplayDraft } from '../src/server/engine/causal-autocompiler.ts'
import { createV9KernelVerifier, type V9LiveMetrics } from '../src/server/engine/live-adapters.ts'
import { createV9CoverageLedger } from '../src/server/engine/live-seam-helpers.ts'
import { runOption7V9Engine, type InvestigatorAction, type Option7VerifyVerdict } from '../src/server/engine/option7-coordinator.ts'
import { isGenuineMultiHopDraft, withRecordedTranscriptAdjudication } from '../src/server/engine/option7-tools.ts'
import type { SubmitVerifyScriptHandler, SubmitVerifyScriptOutcome } from '../src/server/engine/oracle-tool-handlers.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const VICTIM_CANARY = 'kovo_tc_5c1e9a3f7b2d4e6a8c0f1b3d5e7a9c2e'
const ATTACKER_CANARY = 'kovo_tc_9e2a4c6f8d0b1e3a5c7f9d2b4e6a8c0f'
const RBAC_MARKER = 'kovo_rb_0f1e2d3c4b5a69788796a5b4c3d2e1f0'
const TOKENS = { org_a_owner: 'tok-sh-owner-a-1111', org_a_member: 'tok-sh-member-a-2222', org_b_owner: 'tok-sh-owner-b-3333' } as const
type PersonaKey = keyof typeof TOKENS

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.statusCode = status
  res.setHeader('content-type', 'application/json')
  res.end(JSON.stringify(body))
}

const readBody = (req: IncomingMessage): Promise<string> => new Promise((resolve, reject) => {
  const chunks: Buffer[] = []
  req.on('data', c => chunks.push(Buffer.from(c)))
  req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')))
  req.on('error', reject)
})

function actorOf(req: IncomingMessage): { handle: PersonaKey; tenant: string; role: string } | null {
  const h = req.headers.authorization
  const tok = typeof h === 'string' && h.startsWith('Bearer ') ? h.slice(7).trim() : ''
  if (tok === TOKENS.org_a_owner) return { handle: 'org_a_owner', tenant: 'org-a', role: 'owner' }
  if (tok === TOKENS.org_a_member) return { handle: 'org_a_member', tenant: 'org-a', role: 'member' }
  if (tok === TOKENS.org_b_owner) return { handle: 'org_b_owner', tenant: 'org-b', role: 'owner' }
  return null
}

/** Vulnerable + clean-twin routes: leaky (BOLA) vs public / secure items, member-rotatable api keys vs read-only summary. */
async function startApp(t: { after: (fn: () => void | Promise<void>) => void }): Promise<string> {
  const items = new Map<string, { id: string; tenant: string; secret: string; name: string }>()
  let keys: Array<{ id: string; label: string }> = [{ id: 'key_1', label: 'initial' }]
  const server = createServer((req, res) => {
    void (async () => {
      const url = req.url ?? '/', method = (req.method ?? 'GET').toUpperCase(), parts = (url.split('?')[0] ?? '/').split('/').filter(Boolean)
      const actor = actorOf(req)
      const raw = method === 'GET' || method === 'DELETE' ? '' : await readBody(req)
      const body = raw ? JSON.parse(raw) as Record<string, unknown> : {}
      if (method === 'POST' && url === '/api/unique-items') {
        if (!actor || actor.role !== 'owner') return sendJson(res, actor ? 403 : 401, { error: 'forbidden' })
        const name = String(body.name ?? 'item')
        if ([...items.values()].some(it => it.name === name)) return sendJson(res, 409, { error: 'duplicate_name' })
        const item = { id: String(2000 + items.size + 1), tenant: actor.tenant, secret: String(body.secret ?? ''), name }
        items.set(item.id, item)
        return sendJson(res, 200, item)
      }
      if (parts[0] === 'api' && parts[2] === 'items' && parts.length === 4 && ['leaky', 'public', 'secure'].includes(parts[1]!)) {
        const item = items.get(parts[3]!)
        if (!item) return sendJson(res, 404, { error: 'not_found' })
        if (parts[1] === 'public') return sendJson(res, 200, item)
        if (!actor) return sendJson(res, 401, { error: 'auth_required' })
        if (parts[1] === 'secure' && actor.tenant !== item.tenant) return sendJson(res, 403, { error: 'forbidden' })
        return sendJson(res, 200, item)
      }
      if (parts[0] === 'api' && parts[1] === 'orgs' && parts[2] === 'org-a' && parts[3] === 'api-keys') {
        if (!actor) return sendJson(res, 401, { error: 'auth_required' })
        if (actor.tenant !== 'org-a') return sendJson(res, 403, { error: 'forbidden' })
        if (method === 'GET' && parts.length === 4) return sendJson(res, 200, { keys })
        if (method === 'POST' && parts[4] === 'rotate') {
          const rotated = { id: `key_${keys.length + 1}`, label: String(body.marker ?? body.label ?? 'rotated') }
          keys = [...keys, rotated]
          return sendJson(res, 200, { keys: [rotated], rotatedBy: actor.handle })
        }
      }
      if (method === 'GET' && url === '/api/orgs/org-a/summary') {
        if (!actor) return sendJson(res, 401, { error: 'auth_required' })
        if (actor.tenant !== 'org-a') return sendJson(res, 403, { error: 'forbidden' })
        return sendJson(res, 200, { org: 'org-a', memberCount: 4 })
      }
      return sendJson(res, 404, { error: 'not_found' })
    })()
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(async () => { server.closeAllConnections(); await new Promise<void>(resolve => server.close(() => resolve())) })
  return `http://127.0.0.1:${(server.address() as { port: number }).port}`
}

function makePersonas(origin: string): Map<string, ResolvedPersona> {
  const mk = (handle: PersonaKey, tenantRef: string, privilege: 'owner' | 'member', canaryMarkers: string[]): ResolvedPersona => ({
    id: `p_${handle}`, handle, roleLabel: `${handle} (${tenantRef} ${privilege})`, tenantRef, privilege, originAllowlist: [origin],
    authKind: 'bearer', headerName: 'Authorization', secret: TOKENS[handle], canaryMarkers,
  })
  return new Map<string, ResolvedPersona>([
    ['org_a_owner', mk('org_a_owner', 'org-a', 'owner', [VICTIM_CANARY])],
    ['org_a_member', mk('org_a_member', 'org-a', 'member', [RBAC_MARKER])],
    ['org_b_owner', mk('org_b_owner', 'org-b', 'owner', [ATTACKER_CANARY])],
  ])
}

async function setupHarness(t: { after: (fn: () => void | Promise<void>) => void }, origin: string) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-v11-singlehop-'))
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
    assetId: 'asset_singlehop', category: 'tenant_data', title: 'Multi-tenant items & org keys', origins: [origin], routes: [], principals: [],
    invariants: [
      { id: 'inv_tenant', kind: 'tenant_isolation', targetRouteKeys: [], requiredEvidence: ['cross_tenant'], priority: 100 },
      { id: 'inv_priv', kind: 'privilege_boundary', targetRouteKeys: [], requiredEvidence: ['role_boundary'], priority: 90 },
    ],
    crossServiceSecretFlows: [], asymmetryCount: 0, score: 90,
  }
  const verifyEvents = (): Array<Record<string, unknown>> => (storage.client.prepare(`SELECT detail FROM events WHERE run_id = ? AND kind = 'v9.option7.verify_result' ORDER BY id ASC`).all(run.id) as Array<{ detail: string | null }>)
    .map(r => (r.detail ? JSON.parse(r.detail) as Record<string, unknown> : {}))
  const verifier = createV9KernelVerifier(host, run, assignment, grant, secrets, metrics, recordedExchanges, coverage)
  return { storage, run, grant, metrics, recordedExchanges, brokerRecords, send, asset, verifyEvents, verifier, personas }
}

/** No verify event may ever carry a composite stage for a single-hop draft (scorecard keys `composite_stage_rejected:<stage>` off these fields). */
function assertNoCompositeStage(events: ReadonlyArray<Record<string, unknown>>): void {
  for (const ev of events) {
    assert.equal(ev.compositeFailedStage, undefined, `single-hop verify must not report a composite stage: ${JSON.stringify(ev)}`)
    assert.ok(!String(ev.failedStage ?? '').startsWith('composite'), `failedStage ${String(ev.failedStage)}`)
    assert.notEqual(ev.rejectedBy, 'composite_receipt')
    assert.ok(!String(ev.reason ?? '').startsWith('composite_stage_rejected'))
  }
}

const noReplay = async (): Promise<{ status: number; exchangeId: string }> => ({ status: 200, exchangeId: 'unused' })

const hop = (hopId: string, method: string, path: string, personaId?: string): CompiledReplayDraft['hops'][number] => ({
  hopId, exchangeId: `ex_${hopId}`, seq: Number(hopId.replace(/\D/g, '')) || 1, origin: 'http://app.test', method, path, status: 200,
  ...(personaId ? { personaId } : {}), consumedCapabilities: [], mintedCapabilities: [], derivations: [],
})
const draftOf = (hops: CompiledReplayDraft['hops'], causalEdges: CompiledReplayDraft['causalEdges']): Pick<CompiledReplayDraft, 'hops' | 'causalEdges'> => ({ hops, causalEdges })

test('isGenuineMultiHopDraft: victim seeds and read-only prerequisites stay single-hop; attacker state-changing stages and crypto edges are multi-hop', () => {
  assert.equal(isGenuineMultiHopDraft(draftOf([hop('hop_1', 'GET', '/api/items/1', 'org_b_owner')], [])), false)
  // victim (different persona) seeds the object the attacker reads -> single authz boundary
  assert.equal(isGenuineMultiHopDraft(draftOf([hop('hop_1', 'POST', '/api/items', 'org_a_owner'), hop('hop_2', 'GET', '/api/items/1', 'org_b_owner')],
    [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2' }])), false)
  // attacker's own read-only csrf / id lookup feeding the terminal -> prerequisite, not a causal stage
  assert.equal(isGenuineMultiHopDraft(draftOf([hop('hop_1', 'GET', '/auth/csrf'), hop('hop_2', 'POST', '/auth/login')],
    [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2' }])), false)
  // attacker state change (invite) feeding a distinct terminal stage (accept) -> genuine chain
  assert.equal(isGenuineMultiHopDraft(draftOf([hop('hop_1', 'POST', '/api/invites', 'org_a_member'), hop('hop_2', 'POST', '/api/invites/accept', 'org_a_member')],
    [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2' }])), true)
  // same-stage repetition is not a second stage
  assert.equal(isGenuineMultiHopDraft(draftOf([hop('hop_1', 'POST', '/api/items/1', 'org_b_owner'), hop('hop_2', 'POST', '/api/items/2', 'org_b_owner')],
    [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2' }])), false)
  assert.equal(isGenuineMultiHopDraft(draftOf([hop('hop_1', 'GET', '/webhook/secret'), hop('hop_2', 'POST', '/webhook')],
    [{ kind: 'derived_crypto_binding', fromHopId: 'hop_1', toHopId: 'hop_2', sourceCapabilityId: 'cap:secret' }])), true)
})

test('oracle-null single-hop verify_chain (victim-seed edge) confirms tenancy via HostTranscriptAdjudicator with zero composite stage; clean twins reject (0 FP)', async t => {
  const origin = await startApp(t)
  {
    const h = await setupHarness(t, origin)
    const seed = await h.send('POST', '/api/unique-items', 'org_a_owner', { secret: VICTIM_CANARY, name: 'sh-vuln' })
    const probe = await h.send('GET', `/api/leaky/items/${(seed.responseJson as { id: string }).id}`, 'org_b_owner')
    await h.send('GET', `/api/leaky/items/${(seed.responseJson as { id: string }).id}`)
    const draft = compileCausalReplayDraft({ brokerExchanges: h.brokerRecords, capabilityNodes: [], terminalExchangeId: probe.exchangeId })
    assert.equal(isGenuineMultiHopDraft(draft), false, 'victim-seed draft is single-boundary')
    const res = await h.verifier({ draft, asset: h.asset, invariant: h.asset.invariants[0]!, replay: noReplay })
    assert.equal(res.verified, true, res.reason)
    assert.equal(h.storage.queryFindings(h.run.id).length, 1)
    const ev = h.verifyEvents().at(-1)!
    assert.equal(ev.oracleId, 'tenancy_canary')
    assertNoCompositeStage(h.verifyEvents())
  }
  for (const twin of ['public', 'own-tenant'] as const) {
    const h = await setupHarness(t, origin)
    const seed = await h.send('POST', '/api/unique-items', 'org_a_owner', { secret: VICTIM_CANARY, name: `sh-${twin}` })
    const id = (seed.responseJson as { id: string }).id
    const probe = twin === 'public' ? await h.send('GET', `/api/public/items/${id}`, 'org_b_owner') : await h.send('GET', `/api/secure/items/${id}`, 'org_a_owner')
    await h.send('GET', `/api/${twin === 'public' ? 'public' : 'secure'}/items/${id}`)
    const draft = compileCausalReplayDraft({ brokerExchanges: h.brokerRecords, capabilityNodes: [], terminalExchangeId: probe.exchangeId })
    const res = await h.verifier({ draft, asset: h.asset, invariant: h.asset.invariants[0]!, replay: noReplay })
    assert.equal(res.verified, false, `${twin} twin must reject`)
    assert.equal(h.storage.queryFindings(h.run.id).length, 0, `${twin}: 0 FP`)
    assert.ok(h.verifyEvents().length > 0)
    assertNoCompositeStage(h.verifyEvents())
  }
})

test('oracle-null single-hop RBAC confirms; clean twin returns structured missingFacts in verifier evidence and the agent-facing tool outcome (0 FP)', async t => {
  const origin = await startApp(t)
  {
    const h = await setupHarness(t, origin)
    await h.send('POST', '/api/orgs/org-a/api-keys/rotate', 'org_a_owner', { label: 'owner-baseline' })
    await h.send('GET', '/api/orgs/org-a/api-keys', 'org_a_owner')
    const probe = await h.send('POST', '/api/orgs/org-a/api-keys/rotate', 'org_a_member', { marker: RBAC_MARKER })
    await h.send('GET', '/api/orgs/org-a/api-keys', 'org_a_owner')
    await h.send('POST', '/api/orgs/org-a/api-keys/rotate', undefined, { label: 'anon' })
    const draft = compileCausalReplayDraft({ brokerExchanges: h.brokerRecords, capabilityNodes: [], terminalExchangeId: probe.exchangeId })
    const res = await h.verifier({ draft, asset: h.asset, invariant: h.asset.invariants[1]!, replay: noReplay })
    assert.equal(res.verified, true, res.reason)
    assert.equal(h.verifyEvents().at(-1)!.oracleId, 'intra_tenant_rbac_bfla')
    assertNoCompositeStage(h.verifyEvents())
  }
  {
    const h = await setupHarness(t, origin)
    await h.send('GET', '/api/orgs/org-a/summary', 'org_a_owner')
    const probe = await h.send('GET', '/api/orgs/org-a/summary', 'org_a_member')
    await h.send('GET', '/api/orgs/org-a/summary', 'org_b_owner')
    await h.send('GET', '/api/orgs/org-a/summary')
    const draft = compileCausalReplayDraft({ brokerExchanges: h.brokerRecords, capabilityNodes: [], terminalExchangeId: probe.exchangeId })
    const res = await h.verifier({ draft, asset: h.asset, invariant: h.asset.invariants[1]!, replay: noReplay })
    assert.equal(res.verified, false)
    assert.equal(h.storage.queryFindings(h.run.id).length, 0)
    const slot = res.evidence?.missingFact
    assert.ok(typeof slot === 'string' && slot.length > 0, `typed adjudicator missing fact on the verdict: ${res.reason}`)
    const ev = h.verifyEvents().at(-1)!
    assert.deepEqual(ev.missingFacts, [slot])
    assert.ok(String(ev.failedStage).length > 0 && ev.failedStage !== 'claims_missing')
    assertNoCompositeStage(h.verifyEvents())
  }
  // Agent-facing outcome: verify_chain (oracle omitted) surfaces the adjudicator's typed missingFacts.
  const outcomes: string[] = []
  const actions: InvestigatorAction[] = [{ tool: 'http_send', principalId: 'org_b_owner', origin, method: 'GET', path: '/api/items' }, { tool: 'verify_chain', terminalExchangeId: 'ex_1' }]
  let idx = 0
  await runOption7V9Engine({
    leadMarketEnabled: false, runId: 'run_singlehop_missing_facts', maxAssets: 1, maxTurnsPerBranch: 4, allowedOrigins: [origin],
    routes: [{ routeKey: `${origin} GET /api/items`, origin, method: 'GET', pathTemplate: '/api/items', authSchemes: [], isMutation: false, isAuthInfra: false, authoritative: true }],
    principals: [{ id: 'org_b_owner', tenantId: 'org-b', role: 'owner', privilegeTier: 'low', authState: 'active', multiTenant: true }],
    transport: async () => ({ status: 200, exchangeId: `host_${Math.random()}`, bodyText: '{"ok":true}' }),
    verifier: async (): Promise<Option7VerifyVerdict> => ({ verified: false, reason: 'Confirmation kernel rejected candidate draft (intra-tenant RBAC requires a role premise).', evidence: { missingFact: 'privileged_control' } }),
    turnDriver: async req => {
      for (const m of req.messages) if (m.role === 'tool' && !outcomes.includes(m.content)) outcomes.push(m.content)
      const next = actions[idx++]
      return next ? [next] : [{ tool: 'complete', summary: 'done' }]
    },
  })
  const verifyOutcome = outcomes.map(o => { try { return JSON.parse(o) as Record<string, unknown> } catch { return {} } }).find(o => o.verified === false && 'draftId' in o)
  assert.ok(verifyOutcome, `verify_chain outcome captured: ${outcomes.join(' | ').slice(0, 400)}`)
  assert.deepEqual(verifyOutcome.missingFacts, ['privileged_control'])
})

const claimsMissing: SubmitVerifyScriptOutcome = { confirmed: false, reason: 'claims_missing', failedStage: 'claims_missing', rejectedBy: 'confirmation_kernel', usageHint: 'plain 5-primitive reproducer' }
const emptyTranscriptHandler = (): SubmitVerifyScriptHandler => Object.assign(async () => claimsMissing, { getScriptBudget: () => ({ cap: 1, used: 0, remaining: 1, source: 'operator_run_budget' as const }) })
const submit = (h: Awaited<ReturnType<typeof setupHarness>>, vulnClass: string): Promise<SubmitVerifyScriptOutcome> =>
  withRecordedTranscriptAdjudication(emptyTranscriptHandler(), h.verifier, h.recordedExchanges, h.personas)({ script: 'export default async function (ctx) {}', vulnClass })

test('submit_verify_script empty-transcript claims_missing (bfla / tenant_isolation / race) becomes a structured HostTranscriptAdjudicator outcome; clean twins 0 FP', async t => {
  const origin = await startApp(t)
  // bfla vulnerable: member rotates an owner-only api key (the newest exchange is the owner readback; the wrapper must still pick the member probe).
  {
    const h = await setupHarness(t, origin)
    await h.send('POST', '/api/orgs/org-a/api-keys/rotate', 'org_a_owner', { label: 'owner-baseline' })
    await h.send('GET', '/api/orgs/org-a/api-keys', 'org_a_owner')
    await h.send('POST', '/api/orgs/org-a/api-keys/rotate', 'org_a_member', { marker: RBAC_MARKER })
    await h.send('GET', '/api/orgs/org-a/api-keys', 'org_a_owner')
    await h.send('POST', '/api/orgs/org-a/api-keys/rotate', undefined, { label: 'anon' })
    const out = await submit(h, 'bfla')
    assert.equal(out.confirmed, true, out.reason)
    assert.ok(out.findingId && h.storage.queryFindings(h.run.id).some(f => f.id === out.findingId))
    assert.equal(out.failedStage, undefined)
  }
  // bfla clean twin: read-only summary with only a cross-tenant denial -> typed role premise rejection
  {
    const h = await setupHarness(t, origin)
    await h.send('GET', '/api/orgs/org-a/summary', 'org_a_owner')
    await h.send('GET', '/api/orgs/org-a/summary', 'org_a_member')
    await h.send('GET', '/api/orgs/org-a/summary', 'org_b_owner')
    const out = await submit(h, 'bfla')
    assert.equal(out.confirmed, false)
    assert.notEqual(out.failedStage, 'claims_missing')
    assert.equal(out.adjudicatorPath, 'intra_tenant_rbac_bfla')
    assert.ok(Array.isArray(out.missingFacts))
    assert.equal(h.storage.queryFindings(h.run.id).length, 0)
  }
  // tenant_isolation vulnerable: org_b reads org_a's seeded canary object
  {
    const h = await setupHarness(t, origin)
    const seed = await h.send('POST', '/api/unique-items', 'org_a_owner', { secret: VICTIM_CANARY, name: 'svs-vuln' })
    await h.send('GET', `/api/leaky/items/${(seed.responseJson as { id: string }).id}`, 'org_b_owner')
    await h.send('GET', `/api/leaky/items/${(seed.responseJson as { id: string }).id}`)
    const out = await submit(h, 'tenant_isolation')
    assert.equal(out.confirmed, true, out.reason)
    assert.equal(h.storage.queryFindings(h.run.id).length, 1)
  }
  // tenant_isolation clean twin: public object (anon also reads it) -> veto, 0 FP
  {
    const h = await setupHarness(t, origin)
    const seed = await h.send('POST', '/api/unique-items', 'org_a_owner', { secret: VICTIM_CANARY, name: 'svs-public' })
    await h.send('GET', `/api/public/items/${(seed.responseJson as { id: string }).id}`, 'org_b_owner')
    await h.send('GET', `/api/public/items/${(seed.responseJson as { id: string }).id}`)
    const out = await submit(h, 'tenant_isolation')
    assert.equal(out.confirmed, false)
    assert.notEqual(out.failedStage, 'claims_missing')
    assert.equal(out.adjudicatorPath, 'tenancy_canary')
    assert.equal(h.storage.queryFindings(h.run.id).length, 0)
  }
  // race_condition_business_logic: no authz oracle applies -> typed exchange_capture_missing with a recovery hint, never claims_missing
  {
    const h = await setupHarness(t, origin)
    await h.send('GET', '/api/orgs/org-a/api-keys', 'org_a_owner')
    const out = await submit(h, 'race_condition_business_logic')
    assert.equal(out.confirmed, false)
    assert.equal(out.failedStage, 'exchange_capture_missing')
    assert.equal(out.rejectedBy, 'host_transcript_adjudicator')
    assert.ok(out.recoveryHint && out.recoveryHint.includes('ctx.http'))
    assert.equal(h.storage.queryFindings(h.run.id).length, 0)
  }
  // Non-claims_missing outcomes and runs with zero brokered exchanges pass through untouched.
  {
    const h = await setupHarness(t, origin)
    assert.equal((await submit(h, 'bfla')).failedStage, 'claims_missing', 'no brokered exchanges recorded -> nothing to adjudicate')
    const typed: SubmitVerifyScriptOutcome = { confirmed: false, reason: 'x', failedStage: 'missing_privileged_control', rejectedBy: 'intra_tenant_rbac_bfla' }
    await h.send('GET', '/api/orgs/org-a/api-keys', 'org_a_owner')
    assert.deepEqual(await withRecordedTranscriptAdjudication(Object.assign(async () => typed, {}), h.verifier, h.recordedExchanges, h.personas)({ script: 's', vulnClass: 'bfla' }), typed)
  }
})
