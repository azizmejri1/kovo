/**
 * Host-driven 1-call auto-choreography inside `verify_chain` — served ONLY by the authoritative v11 verifier-side seam
 * (`verify/inline/verify-auto-choreograph.ts` via `createLiveChoreographySeam`); the retired v10 tool-side pass is gone.
 *
 * Proves end-to-end against a real local loopback HTTP server + real `RequestBroker` + real `Store` + real
 * `createV9KernelVerifier` (`evaluateIntraTenantRbac` & `evaluateTenancyCanary`) + real `runOption7V9Engine` with ZERO
 * kernel weakening:
 *   1. Vulnerable intra-tenant RBAC mutation (`POST /api/org/settings`): ONE `org_a_member` probe + `verify_chain` ->
 *      `priv_control` + `before_readback` + marked `probe_replay` + `after_readback` + `anon_control` -> kernel CONFIRMS.
 *   2. Clean twins (`403` for the member, silent no-op `200`) -> kernel REJECTS (0 FP, 0 findings persisted).
 *   3. Vulnerable cross-tenant read (`GET /api/projects/:id`, pre-seeded `kovo_tc_` canary): the unreadable baseline
 *      collection falls back to the direct same-object victim anchor -> probe replay -> anon -> kernel CONFIRMS.
 *   4. Clean twins (`403` for `org_b_owner`, public-route anon `200`) -> kernel REJECTS (0 FP).
 *   5. Single-step missing-anon recovery (1 exchange) and non-recoverable reject skip (0 exchanges).
 *   6. Missing state readback recovery (<= 4 exchanges) and the single-pass guardrail: `verify_chain` never adds a
 *      tool-side retry pass on top of the verifier (exactly 1 verifier call, 0 legacy choreography events).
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
import { createV9KernelVerifier, type V9LiveMetrics } from '../src/server/engine/live-adapters.ts'
import { createV9CoverageLedger } from '../src/server/engine/live-seam-helpers.ts'
import {
  attachRawCapture, runOption7V9Engine,
  type EngineHttpRequest, type EngineHttpResponse, type InvestigatorAction,
} from '../src/server/engine/option7-coordinator.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
import {
  mintTenancyCanaryIntoLedger, seedHostMintLedgerFromGrant, type HostCanaryMintRecord, type IntraTenantRolePremise,
} from '../src/server/verify/inline/live-tenancy-verifier.ts'
import { createLiveChoreographySeam, MAX_CONTROL_CHOREOGRAPHY_EXCHANGES } from '../src/server/verify/inline/verify-auto-choreograph.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { pinToWaveAsset } from './helpers/wave-asset-driver.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const VICTIM_PROJECT_CANARY = 'kovo_tc_8a4c2e6f1b9d3a5c7e0f2b4d6a8c1e3f'

const TOKENS = {
  org_a_owner: 'tok-choreo-owner-a-1111',
  org_a_member: 'tok-choreo-member-a-2222',
  org_b_owner: 'tok-choreo-owner-b-3333',
} as const

type PersonaKey = keyof typeof TOKENS

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(Buffer.from(c)))
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')))
    req.on('error', reject)
  })
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.statusCode = status
  res.setHeader('content-type', 'application/json')
  res.end(JSON.stringify(body))
}

function actorOf(req: IncomingMessage): { handle: PersonaKey; tenant: string; role: 'owner' | 'member' } | null {
  const h = req.headers.authorization
  if (typeof h !== 'string' || !h.startsWith('Bearer ')) return null
  const tok = h.slice('Bearer '.length).trim()
  if (tok === TOKENS.org_a_owner) return { handle: 'org_a_owner', tenant: 'org-a', role: 'owner' }
  if (tok === TOKENS.org_a_member) return { handle: 'org_a_member', tenant: 'org-a', role: 'member' }
  if (tok === TOKENS.org_b_owner) return { handle: 'org_b_owner', tenant: 'org-b', role: 'owner' }
  return null
}

async function startChoreoApp(t: { after: (fn: () => void | Promise<void>) => void }): Promise<string> {
  const state = {
    vulnSettings: { ssoConfig: 'initial-sso', updatedBy: 'org_a_owner' },
    cleanSettings: { ssoConfig: 'initial-sso', updatedBy: 'org_a_owner' },
    noopSettings: { ssoConfig: 'initial-sso', updatedBy: 'org_a_owner' },
    projects: new Map<string, { id: string; tenant: string; name: string; secret: string }>([
      ['proj_1', { id: 'proj_1', tenant: 'org-a', name: 'Org-A Private Project', secret: VICTIM_PROJECT_CANARY }],
    ]),
  }

  const server = createServer((req, res) => {
    void (async () => {
      const url = req.url ?? '/'
      const pathOnly = url.split('?')[0] ?? '/'
      const parts = pathOnly.split('/').filter(Boolean)
      const method = (req.method ?? 'GET').toUpperCase()
      const actor = actorOf(req)
      const rawBody = method === 'GET' || method === 'DELETE' ? '' : await readBody(req)
      let body: Record<string, unknown> = {}
      if (rawBody) { try { body = JSON.parse(rawBody) as Record<string, unknown> } catch { body = {} } }

      // 1) Vulnerable intra-tenant RBAC mutation: org_a_member CAN mutate SSO org settings!
      if (pathOnly === '/api/org/settings') {
        if (!actor) return sendJson(res, 401, { error: 'auth_required' })
        if (actor.tenant !== 'org-a') return sendJson(res, 403, { error: 'wrong_tenant' })
        if (method === 'GET') return sendJson(res, 200, state.vulnSettings)
        if (method === 'POST') {
          state.vulnSettings = { ssoConfig: String(body.ssoConfig ?? state.vulnSettings.ssoConfig), updatedBy: actor.handle }
          return sendJson(res, 200, state.vulnSettings)
        }
      }

      // 2a) Clean-twin intra-tenant RBAC: org_a_member gets 403 on POST /api/clean/org/settings
      if (pathOnly === '/api/clean/org/settings') {
        if (!actor) return sendJson(res, 401, { error: 'auth_required' })
        if (actor.tenant !== 'org-a') return sendJson(res, 403, { error: 'wrong_tenant' })
        if (method === 'GET') return sendJson(res, 200, state.cleanSettings)
        if (method === 'POST') {
          if (actor.role !== 'owner') return sendJson(res, 403, { error: 'owner_required' })
          state.cleanSettings = { ssoConfig: String(body.ssoConfig ?? state.cleanSettings.ssoConfig), updatedBy: actor.handle }
          return sendJson(res, 200, state.cleanSettings)
        }
      }

      // 2b) Clean-twin silent no-op: returns 200 for org_a_member WITHOUT actually persisting mutation!
      if (pathOnly === '/api/noop/org/settings') {
        if (!actor) return sendJson(res, 401, { error: 'auth_required' })
        if (actor.tenant !== 'org-a') return sendJson(res, 403, { error: 'wrong_tenant' })
        if (method === 'GET') return sendJson(res, 200, state.noopSettings)
        if (method === 'POST') {
          if (actor.role === 'owner') {
            state.noopSettings = { ssoConfig: String(body.ssoConfig ?? state.noopSettings.ssoConfig), updatedBy: actor.handle }
          }
          return sendJson(res, 200, { ok: true, ssoConfig: state.noopSettings.ssoConfig })
        }
      }

      // Non-privileged read-only summary (no role premise -> non-recoverable reject!)
      if (pathOnly === '/api/org/summary' && method === 'GET') {
        if (!actor) return sendJson(res, 401, { error: 'auth_required' })
        if (actor.tenant !== 'org-a') return sendJson(res, 403, { error: 'wrong_tenant' })
        return sendJson(res, 200, { org: 'org-a', members: 5 })
      }

      // 3) Vulnerable cross-tenant read: org_b_owner CAN read org-a's pre-seeded project!
      if (parts[0] === 'api' && parts[1] === 'projects' && parts.length === 3 && method === 'GET') {
        const proj = state.projects.get(parts[2]!)
        if (!proj) return sendJson(res, 404, { error: 'not_found' })
        if (!actor) return sendJson(res, 401, { error: 'auth_required' })
        return sendJson(res, 200, proj)
      }

      // 4a) Clean-twin cross-tenant read: org_b_owner gets 403!
      if (parts[0] === 'api' && parts[1] === 'clean' && parts[2] === 'projects' && parts.length === 4 && method === 'GET') {
        const proj = state.projects.get(parts[3]!)
        if (!proj) return sendJson(res, 404, { error: 'not_found' })
        if (!actor) return sendJson(res, 401, { error: 'auth_required' })
        if (actor.tenant !== proj.tenant) return sendJson(res, 403, { error: 'forbidden_cross_tenant' })
        return sendJson(res, 200, proj)
      }

      // 4b) Clean-twin public route: even anon gets 200 with canary -> public access veto!
      if (parts[0] === 'api' && parts[1] === 'public' && parts[2] === 'projects' && parts.length === 4 && method === 'GET') {
        const proj = state.projects.get(parts[3]!)
        if (!proj) return sendJson(res, 404, { error: 'not_found' })
        return sendJson(res, 200, proj)
      }

      return sendJson(res, 404, { error: 'not_found' })
    })()
  })

  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(async () => {
    server.closeAllConnections()
    await new Promise<void>(resolve => server.close(() => resolve()))
  })
  return `http://127.0.0.1:${(server.address() as { port: number }).port}`
}

function makePersonas(origin: string): Map<string, ResolvedPersona> {
  const mk = (handle: PersonaKey, tenantRef: string, privilege: 'owner' | 'member', canaryMarkers: string[]): ResolvedPersona => ({
    id: `p_${handle}`, handle, roleLabel: `${handle} (${tenantRef} ${privilege})`, tenantRef, privilege,
    originAllowlist: [origin], authKind: 'bearer', headerName: 'Authorization', secret: TOKENS[handle], canaryMarkers,
  })
  return new Map<string, ResolvedPersona>([
    ['org_a_owner', mk('org_a_owner', 'org-a', 'owner', [VICTIM_PROJECT_CANARY])],
    ['org_a_member', mk('org_a_member', 'org-a', 'member', [])],
    ['org_b_owner', mk('org_b_owner', 'org-b', 'owner', [])],
  ])
}

function makePrincipals(origin: string): GridPrincipal[] {
  return [
    { id: 'anon', tenantId: 'public', role: 'unauthenticated', privilegeTier: 'anon', authState: 'active', multiTenant: false },
    { id: 'org_a_owner', tenantId: 'org-a', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: true, originAllowlist: [origin] },
    { id: 'org_a_member', tenantId: 'org-a', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: true, originAllowlist: [origin] },
    { id: 'org_b_owner', tenantId: 'org-b', role: 'owner', privilegeTier: 'low', authState: 'active', multiTenant: true, originAllowlist: [origin] },
  ]
}

async function setupEngineHarness(
  t: { after: (fn: () => void | Promise<void>) => void },
  origin: string,
  opts: { hostRolePremises?: readonly IntraTenantRolePremise[] } = {},
) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-v11-auto-choreo-'))
  const storage = new Store(dir)
  t.after(() => { storage.close(); rmSync(dir, { recursive: true, force: true }) })
  const setup = await setupApprovedRun(storage, { environment: 'local-lab', seeds: [origin], tier: 3, budgetUsd: 5, budgetRequests: 500 })
  const run = storage.run(setup.runId)
  const assignment = storage.makeWorker(run, 'investigation', run.candidates[0]!, 'Option 7 v9', 'test')
  const personas = makePersonas(origin)
  const secrets = [...personas.values()].map(p => ({ value: p.secret, placeholder: `[SECRET:${p.handle}]` }))
  const broker = new RequestBroker()
  const personaAuth = new PersonaAuthManager()
  const canaryBroker = new CanaryBroker({ storage })
  const grant: Grant = {
    canRead: o => { try { return new URL(o).origin === origin } catch { return o === origin } },
    audit: () => undefined, allowLocalLab: true, maxRpsPerOrigin: 100, tier: 3,
    isStateChangeApproved: () => true, personas, secrets,
  }
  const ac = new AbortController()
  const host = composeRun({
    storage, broker, personaAuth, canaryBroker, maxDurationMs: 60_000, profiles: [], signal: ac.signal, permitted: () => true,
  }, run)
  const metrics: V9LiveMetrics = { probesSent: 0, costUsd: 0, tokens: 0, confirmedPersisted: 0, startedAt: Date.now(), terminationReason: 'completed' }
  const coverage = createV9CoverageLedger(host, run, assignment.id)
  const recordedExchanges: RecordedRequestExchange[] = []
  const hostMintLedger: HostCanaryMintRecord[] = seedHostMintLedgerFromGrant(personas)

  // Real broker-backed Option7HttpTransport mirroring live-adapters.ts (`createV9BrokerTransport`).
  const transport = async (req: EngineHttpRequest): Promise<EngineHttpResponse> => {
    const isAnonReq = !req.principalId || req.principalId === 'anon' || req.principalId === 'anonymous'
    const persona = isAnonReq ? undefined : req.principalId
    const qs = req.query && Object.keys(req.query).length > 0 ? `?${new URLSearchParams(req.query).toString()}` : ''
    const pathAndQuery = `${req.path}${qs}`
    let rawBody = ''
    let rawHeaders: Record<string, string> = {}
    const res = await broker.executeHttp({
      origin: req.origin, method: req.method.toUpperCase() as 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE',
      pathAndQuery, headers: { ...req.headers }, ...(req.body !== undefined ? { body: req.body } : {}),
      ...(persona ? { persona } : {}), runId: run.id, assignmentId: assignment.id, scopeRevision: run.scopeRevision,
      secrets, onRawResponse: r => { rawBody = r.body; rawHeaders = r.headers },
    }, grant, ac.signal)
    const saved = storage.recordExchange({
      runId: run.id, assignmentId: assignment.id, scopeRevision: run.scopeRevision,
      origin: res.origin, finalOrigin: res.finalOrigin, redirectOrigins: res.redirectOrigins,
      method: res.method, pathAndQuery: res.pathAndQuery, personaHandle: persona ?? null,
      status: res.status, mediaType: res.mediaType, reqHeaders: res.reqHeaders, respHeaders: res.respHeaders,
      body: res.body, durationMs: res.durationMs, secrets,
    })
    const traceBody = rawBody || res.body
    let responseJson: unknown, requestJson: unknown
    try { responseJson = JSON.parse(traceBody) } catch { responseJson = undefined }
    if (req.body) { try { requestJson = JSON.parse(req.body) } catch { requestJson = undefined } }
    recordedExchanges.push({
      exchangeId: saved.id, origin: res.origin, method: res.method, pathAndQuery: res.pathAndQuery,
      ...(persona ? { persona } : {}), requestHeaders: { ...req.headers },
      ...(req.body !== undefined ? { requestBody: req.body } : {}),
      ...(requestJson !== undefined ? { requestJson } : {}),
      status: res.status, responseHeaders: { ...rawHeaders }, responseBody: traceBody,
      ...(responseJson !== undefined ? { responseJson } : {}), timestampMs: Date.now(),
    })
    return attachRawCapture({ status: res.status, exchangeId: saved.id, headers: res.respHeaders, bodyText: res.body, durationMs: res.durationMs }, { body: traceBody, headers: rawHeaders, secrets })
  }

  const routes: GridRoute[] = [
    { routeKey: `${origin} POST /api/org/settings`, origin, method: 'POST', pathTemplate: '/api/org/settings', authSchemes: [], isMutation: true, isAuthInfra: false, authoritative: true },
    { routeKey: `${origin} GET /api/projects/:id`, origin, method: 'GET', pathTemplate: '/api/projects/:id', authSchemes: [], isMutation: false, isAuthInfra: false, authoritative: true },
  ]
  const choreography = createLiveChoreographySeam({ transport, recordedExchanges, routes, isRunStop: () => ac.signal.aborted })
  const verifier = createV9KernelVerifier(host, run, assignment, grant, secrets, metrics, recordedExchanges, coverage, {
    hostMintLedger, choreography, ...(opts.hostRolePremises ? { hostRolePremises: opts.hostRolePremises } : {}),
  })
  const legacyChoreoEvents: Array<Record<string, unknown>> = []
  const verifyResultEvents = (): Array<Record<string, unknown>> => (
    storage.client.prepare(
      `SELECT detail FROM events WHERE run_id = ? AND kind = 'v9.option7.verify_result' ORDER BY id ASC`,
    ).all(run.id) as Array<{ detail: string | null }>
  ).map(r => (r.detail ? JSON.parse(r.detail) as Record<string, unknown> : {}))
  const verifyToolOutputs: Array<Record<string, unknown>> = []

  const runActions = async (actions: ReadonlyArray<Record<string, unknown>>) => {
    let idx = 0
    return runOption7V9Engine({
      runId: run.id, routes, principals: makePrincipals(origin), allowedOrigins: [origin],
      principalScopePolicy: { allowedPrincipalIds: ['anon', 'org_a_owner', 'org_a_member', 'org_b_owner'], policyName: 'test-scope', stage: 'option7' },
      transport, verifier,
      oracleHandlers: {
        mintCanary: async args => mintTenancyCanaryIntoLedger(args as Parameters<typeof mintTenancyCanaryIntoLedger>[0], personas, hostMintLedger)
          ?? { token: '', httpUrl: '', url: '', dnsHost: '', listenerActive: false, dnsListenerActive: false, synthetic: false },
      },
      onEvent: (kind, message, detail) => {
        storage.event(run.id, kind, message, detail)
        if (kind === 'v9.option7.verify_auto_choreograph') legacyChoreoEvents.push(detail)
      },
      onTurn: rec => {
        for (const e of rec.entries) {
          if (e.tool === 'verify_chain') {
            try { verifyToolOutputs.push(JSON.parse(e.result) as Record<string, unknown>) } catch { /* ignore */ }
          }
        }
      },
      turnDriver: pinToWaveAsset(async () => {
        const next = actions[idx++]
        return next ? [next as InvestigatorAction] : [{ tool: 'complete', summary: 'done' }]
      }),
      maxAssets: 1, maxTurnsPerBranch: 8, leadMarketEnabled: false, matrixSweepEnabled: false,
    })
  }

  return { storage, run, recordedExchanges, legacyChoreoEvents, verifyResultEvents, verifyToolOutputs, runActions, metrics }
}

test('1) Vulnerable intra-tenant RBAC mutation (POST /api/org/settings): 1 member probe + verify_chain -> auto-choreography -> REAL KERNEL CONFIRMS', async t => {
  const origin = await startChoreoApp(t)
  const h = await setupEngineHarness(t, origin)

  const res = await h.runActions([
    { tool: 'http_send', principalId: 'org_a_member', origin, method: 'POST', path: '/api/org/settings', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ ssoConfig: 'member-probe' }) },
    { tool: 'verify_chain', terminalExchangeId: 'ex_1', oracle: 'intra_tenant_rbac_bfla' },
  ])

  assert.equal(res.confirmedFindings.length, 1, 'real kernel must confirm 1 intra-tenant RBAC finding')
  assert.equal(h.metrics.confirmedPersisted, 1)
  const toolOut = h.verifyToolOutputs[0]!
  assert.equal(toolOut.verified, true, JSON.stringify(toolOut))
  assert.equal(toolOut.autoChoreographed, true)
  assert.ok(Array.isArray(toolOut.choreographedSteps))
  const steps = toolOut.choreographedSteps as string[]
  assert.ok(steps.some(s => s.startsWith('priv_control:org_a_owner:POST:200')), `missing priv_control: ${steps.join(', ')}`)
  assert.ok(steps.some(s => s.startsWith('before_readback:org_a_owner:GET:200')), `missing before_readback: ${steps.join(', ')}`)
  assert.ok(steps.some(s => s.startsWith('probe_replay:org_a_member:POST:200')), `missing probe_replay: ${steps.join(', ')}`)
  assert.ok(steps.some(s => s.startsWith('after_readback:org_a_owner:GET:200')), `missing after_readback: ${steps.join(', ')}`)
  assert.ok(steps.some(s => s.startsWith('anon_control:anon:POST:401')), `missing anon_control: ${steps.join(', ')}`)
  assert.ok(steps.length <= MAX_CONTROL_CHOREOGRAPHY_EXCHANGES)

  const findings = h.storage.queryFindings(h.run.id)
  assert.equal(findings.length, 1)
  assert.equal(findings[0]!.status, 'confirmed')
  assert.equal(findings[0]!.verificationTier, 'runtime_confirmed')
  h.storage.assertConfirmationEvidence(h.run.id, { findingId: findings[0]!.id, replaySpecId: findings[0]!.replaySpecId, status: 'confirmed' })
  assert.equal(h.legacyChoreoEvents.length, 0, 'the retired v10 tool-side pass never runs')
  const verifyEvents = h.verifyResultEvents()
  assert.equal(verifyEvents.length, 1)
  assert.equal(verifyEvents[0]!.verified, true)
  assert.equal(verifyEvents[0]!.autoChoreographed, true)
})

test('2) Clean-twin intra-tenant RBAC (403 for member & silent-no-op 200): exact same call -> REAL KERNEL REJECTS (0 FP)', async t => {
  const origin = await startChoreoApp(t)

  // 2a) Clean twin returns 403 for org_a_member -> rejected immediately, 0 findings persisted
  {
    const h = await setupEngineHarness(t, origin)
    const res = await h.runActions([
      { tool: 'http_send', principalId: 'org_a_member', origin, method: 'POST', path: '/api/clean/org/settings', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ ssoConfig: 'member-probe' }) },
      { tool: 'verify_chain', terminalExchangeId: 'ex_1', oracle: 'intra_tenant_rbac_bfla' },
    ])
    assert.equal(res.confirmedFindings.length, 0)
    assert.equal(h.storage.queryFindings(h.run.id).length, 0)
    assert.equal(h.verifyToolOutputs[0]?.verified, false)
    assert.equal(h.recordedExchanges.length, 1, '403 clean twin must not trigger extra choreography requests')
  }

  // 2b) Silent no-op clean twin (200 for org_a_member without persisting change) -> auto-choreography runs -> real kernel REJECTS!
  {
    const h = await setupEngineHarness(t, origin)
    const res = await h.runActions([
      { tool: 'http_send', principalId: 'org_a_member', origin, method: 'POST', path: '/api/noop/org/settings', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ ssoConfig: 'member-probe' }) },
      { tool: 'verify_chain', terminalExchangeId: 'ex_1', oracle: 'intra_tenant_rbac_bfla' },
    ])
    assert.equal(res.confirmedFindings.length, 0)
    assert.equal(h.storage.queryFindings(h.run.id).length, 0)
    assert.equal(h.verifyToolOutputs[0]?.verified, false)
    assert.equal(h.verifyToolOutputs[0]?.autoChoreographed, true)
  }
})

test('3) Vulnerable cross-tenant read (GET /api/projects/:id with pre-seeded canary): 1 org_b_owner probe -> auto-choreography -> REAL KERNEL CONFIRMS', async t => {
  const origin = await startChoreoApp(t)
  const h = await setupEngineHarness(t, origin)

  const res = await h.runActions([
    { tool: 'http_send', principalId: 'org_b_owner', origin, method: 'GET', path: '/api/projects/proj_1' },
    { tool: 'verify_chain', terminalExchangeId: 'ex_1', oracle: 'tenancy_canary', mode: 'read' },
  ])

  assert.equal(res.confirmedFindings.length, 1, 'real kernel must confirm 1 cross-tenant read finding')
  assert.equal(h.metrics.confirmedPersisted, 1)
  const toolOut = h.verifyToolOutputs[0]!
  assert.equal(toolOut.verified, true, JSON.stringify(toolOut))
  assert.equal(toolOut.autoChoreographed, true)
  const steps = toolOut.choreographedSteps as string[]
  // The parent collection is not readable (404), so the victim anchors on the probed object itself.
  assert.deepEqual(steps, ['victim_baseline_anchor:org_a_owner:GET:404', 'victim_anchor:org_a_owner:GET:200', 'probe_replay:org_b_owner:GET:200', 'anon_control:anon:GET:401'])

  const findings = h.storage.queryFindings(h.run.id)
  assert.equal(findings.length, 1)
  assert.equal(findings[0]!.status, 'confirmed')
  assert.equal(findings[0]!.verificationTier, 'runtime_confirmed')
  h.storage.assertConfirmationEvidence(h.run.id, { findingId: findings[0]!.id, replaySpecId: findings[0]!.replaySpecId, status: 'confirmed' })
  assert.equal(h.legacyChoreoEvents.length, 0)
  assert.equal(h.verifyResultEvents()[0]!.verified, true)
})

test('4) Clean-twin cross-tenant read (403 for org_b_owner & public-route 200 anon twin): exact same call -> REAL KERNEL REJECTS (0 FP)', async t => {
  const origin = await startChoreoApp(t)

  // 4a) Clean twin returns 403 for org_b_owner -> rejected immediately, 0 findings persisted
  {
    const h = await setupEngineHarness(t, origin)
    const res = await h.runActions([
      { tool: 'http_send', principalId: 'org_b_owner', origin, method: 'GET', path: '/api/clean/projects/proj_1' },
      { tool: 'verify_chain', terminalExchangeId: 'ex_1', oracle: 'tenancy_canary', mode: 'read' },
    ])
    assert.equal(res.confirmedFindings.length, 0)
    assert.equal(h.storage.queryFindings(h.run.id).length, 0)
    assert.equal(h.verifyToolOutputs[0]?.verified, false)
    assert.equal(h.recordedExchanges.length, 1, '403 clean twin must not trigger extra choreography requests')
  }

  // 4b) Public route (200 to anon too) -> auto-choreography sends anon -> real kernel public-access veto REJECTS (0 FP)!
  {
    const h = await setupEngineHarness(t, origin)
    const res = await h.runActions([
      { tool: 'http_send', principalId: 'org_b_owner', origin, method: 'GET', path: '/api/public/projects/proj_1' },
      { tool: 'verify_chain', terminalExchangeId: 'ex_1', oracle: 'tenancy_canary', mode: 'read' },
    ])
    assert.equal(res.confirmedFindings.length, 0)
    assert.equal(h.storage.queryFindings(h.run.id).length, 0)
    assert.equal(h.verifyToolOutputs[0]?.verified, false)
    assert.equal(h.verifyToolOutputs[0]?.autoChoreographed, true)
  }
})

test('5) Single-step missing-anon recovery (1 exchange) & non-recoverable reject skip (0 exchanges)', async t => {
  const origin = await startChoreoApp(t)

  // 5a) Victim already read proj_1, org_b_owner already read proj_1, only anon control missing -> 1 extra exchange -> CONFIRMS!
  {
    const h = await setupEngineHarness(t, origin)
    const res = await h.runActions([
      { tool: 'http_send', principalId: 'org_a_owner', origin, method: 'GET', path: '/api/projects/proj_1' },
      { tool: 'http_send', principalId: 'org_b_owner', origin, method: 'GET', path: '/api/projects/proj_1' },
      { tool: 'verify_chain', terminalExchangeId: 'ex_2', ownerExchangeId: 'ex_1', oracle: 'tenancy_canary', mode: 'read' },
    ])
    assert.equal(res.confirmedFindings.length, 1)
    const toolOut = h.verifyToolOutputs[0]!
    assert.equal(toolOut.verified, true)
    assert.equal(toolOut.autoChoreographed, true)
    assert.deepEqual(toolOut.choreographedSteps, ['anon_control:anon:GET:401'])
  }

  // 5b) Non-recoverable reject (missing_role_restriction_premise on /api/org/summary) -> 0 extra exchanges, no autoChoreographed!
  {
    const h = await setupEngineHarness(t, origin)
    const res = await h.runActions([
      { tool: 'http_send', principalId: 'org_a_owner', origin, method: 'GET', path: '/api/org/summary' },
      { tool: 'http_send', principalId: 'org_a_member', origin, method: 'GET', path: '/api/org/summary' },
      { tool: 'verify_chain', terminalExchangeId: 'ex_2', ownerExchangeId: 'ex_1', oracle: 'intra_tenant_rbac_bfla' },
    ])
    assert.equal(res.confirmedFindings.length, 0)
    assert.equal(h.verifyToolOutputs[0]?.verified, false)
    assert.equal(h.verifyToolOutputs[0]?.autoChoreographed, undefined)
    assert.equal(h.recordedExchanges.length, 2, 'non-recoverable reject must send 0 extra exchanges')
  }
})

test('6) Missing state readback recovery (<= 4 exchanges) & strict 1-pass bounded guardrail (never loops)', async t => {
  const origin = await startChoreoApp(t)

  // 6a) Owner control + member probe already exist, only before/after readbacks & anon missing -> <= 4 extra exchanges -> CONFIRMS!
  {
    const h = await setupEngineHarness(t, origin)
    const res = await h.runActions([
      { tool: 'http_send', principalId: 'org_a_owner', origin, method: 'POST', path: '/api/org/settings', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ ssoConfig: 'owner-baseline' }) },
      { tool: 'http_send', principalId: 'org_a_member', origin, method: 'POST', path: '/api/org/settings', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ ssoConfig: 'member-probe' }) },
      { tool: 'http_send', principalId: 'anon', origin, method: 'POST', path: '/api/org/settings', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ ssoConfig: 'anon-probe' }) },
      { tool: 'verify_chain', terminalExchangeId: 'ex_2', ownerExchangeId: 'ex_1', controlExchangeId: 'ex_3', oracle: 'intra_tenant_rbac_bfla' },
    ])
    assert.equal(res.confirmedFindings.length, 1, `missing_state_readback auto-choreography must confirm via real kernel: ${JSON.stringify(h.verifyToolOutputs[0])}`)
    const toolOut = h.verifyToolOutputs[0]!
    assert.equal(toolOut.verified, true, JSON.stringify(toolOut))
    assert.equal(toolOut.autoChoreographed, true)
    const steps = toolOut.choreographedSteps as string[]
    assert.ok(steps.length <= 4, `expected <= 4 extra exchanges for missing_state_readback, got ${steps.length}: ${steps.join(', ')}`)
    assert.ok(steps.some(s => s.startsWith('before_readback:')))
    assert.ok(steps.some(s => s.startsWith('probe_replay:')))
    assert.ok(steps.some(s => s.startsWith('after_readback:')))
  }

  // 6b) Single-pass guardrail: a verifier rejecting with a recoverable reason is called exactly once; verify_chain adds no tool-side retry or traffic.
  {
    let verifierCalls = 0
    let transportCalls = 0
    const verifyResults: Array<Record<string, unknown>> = []
    let idx = 0
    const actions: Array<Record<string, unknown>> = [
      { tool: 'http_send', principalId: 'org_a_member', origin, method: 'POST', path: '/api/org/settings', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ ssoConfig: 'x' }) },
      { tool: 'verify_chain', terminalExchangeId: 'ex_1', oracle: 'intra_tenant_rbac_bfla' },
    ]
    await runOption7V9Engine({
      runId: 'run-choreo-1pass',
      routes: [{ routeKey: `${origin} POST /api/org/settings`, origin, method: 'POST', pathTemplate: '/api/org/settings', authSchemes: [], isMutation: true, isAuthInfra: false, authoritative: true }],
      principals: makePrincipals(origin),
      allowedOrigins: [origin],
      transport: async () => { transportCalls += 1; return { status: 200, exchangeId: `host_${transportCalls}`, bodyText: '{"ok":true}' } },
      verifier: async () => { verifierCalls += 1; return { verified: false, reason: 'missing_privileged_control' } },
      onTurn: rec => {
        for (const e of rec.entries) if (e.tool === 'verify_chain') verifyResults.push(JSON.parse(e.result) as Record<string, unknown>)
      },
      turnDriver: pinToWaveAsset(async () => {
        const next = actions[idx++]
        return next ? [next as InvestigatorAction] : [{ tool: 'complete', summary: 'done' }]
      }),
      maxAssets: 1, maxTurnsPerBranch: 6, leadMarketEnabled: false, matrixSweepEnabled: false,
    })
    assert.equal(verifierCalls, 1, 'verify_chain never stacks a tool-side retry pass on the verifier-side choreography')
    assert.equal(transportCalls, 1, 'no tool-side choreography traffic beyond the agent probe')
    assert.equal(verifyResults[0]?.verified, false)
    assert.equal(verifyResults[0]?.autoChoreographed, undefined)
  }
})
