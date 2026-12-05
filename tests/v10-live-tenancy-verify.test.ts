/**
 * V10 Phase 2 Funnel Fix B — Live `tenancy_canary` & `intra_tenant_rbac_bfla` Kernel Wiring,
 * Preflight Reject Telemetry, Tool Schema, and Tier-2 ProofSynthesizer Guidance.
 *
 * Proves against a live hermetic loopback multi-persona app + real `RequestBroker` + real `Store`:
 *   1. Vulnerable cross-tenant read & write brokered transcripts confirm (`confirmed: true`) via
 *      `createV9KernelVerifier` -> `evaluateTenancyCanary` and persist through the authoritative
 *      `Store` confirmation pipeline (`createReplaySpec` + `upsertChainFinding` + `assertConfirmationEvidence`).
 *   2. Vulnerable intra-tenant RBAC/BFLA brokered transcript (`org_a_member` executing `org_a_owner`
 *      api-key rotation with host-minted marker readback) confirms (`confirmed: true`) via
 *      `createV9KernelVerifier` -> `evaluateIntraTenantRbac`.
 *   3. Clean-twin transcripts (denied cross-tenant 403, public route 200 to anon, own-tenant access,
 *      unminted canary, and intra-tenant cross-tenant-denial-only without a role premise) REJECT
 *      fail-closed (`confirmed: false`, 0 FP, 0 findings persisted).
 *   4. Secondary fail-closed evaluation after `composite_stage_rejected` on `tenant_isolation` confirms
 *      a vulnerable multi-persona transcript and rejects its clean twin.
 *   5. All 6 preflight early-return paths in `executeInvestigatorAction(verify_chain)` emit structured
 *      `v9.option7.verify_result` telemetry (`outcome: 'rejected'`, `failedStage: 'preflight_...'`).
 *   6. `OPTION7_PI_TOOLS` `verify_chain` schema exposes `oracle`, `mode`, `ownerExchangeId`,
 *      `controlExchangeId`, and Tier-2 `buildProofSynthesisUserBrief` guides stuck leads to them.
 */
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
import type { WorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import { Store } from '../src/server/store.ts'
import type { RecordedRequestExchange } from '../src/server/trace-proof-compiler.ts'
import type { CrownJewelAsset, SecurityInvariant } from '../src/server/engine/asset-triage.ts'
import { compileCausalReplayDraft, type BrokerExchangeRecord } from '../src/server/engine/causal-autocompiler.ts'
import { createV9KernelVerifier, type V9LiveMetrics, type V9LiveSeamHost } from '../src/server/engine/live-adapters.ts'
import { createV9CoverageLedger } from '../src/server/engine/live-seam-helpers.ts'
import { OPTION7_PI_TOOLS } from '../src/server/engine/live-turn-driver.ts'
import { runOption7V9Engine, type InvestigatorAction, type Option7VerifyRequest } from '../src/server/engine/option7-coordinator.ts'
import { buildVerifyRecoveryHint } from '../src/server/engine/option7-tools.ts'
import {
  buildHostRolePremisesFromPolicy, evaluateLiveTenancyOrRbac, mintTenancyCanaryIntoLedger, seedHostMintLedgerFromGrant,
  selectSecondaryTenancyOracle, type HostCanaryMintRecord, type VerifyChainOracleHints,
} from '../src/server/verify/inline/live-tenancy-verifier.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const VICTIM_READ_CANARY = 'kovo_tc_7f3a9c1e5b8d2f4a6c0e9b7d3a5f1c8e'
const VICTIM_WRITE_CANARY = 'kovo_tc_b41d8e6a0c3f5d7b9e2a4c6f8d0b1e3a'
const MUTATION_CANARY = 'kovo_tc_e2a4c6f8d0b1e3a5c7f9d2b4e6a8c0f1'
const RBAC_MARKER = 'kovo_rb_a1b2c3d4e5f60718293a4b5c6d7e8f90'
const UNMINTED_CANARY = 'kovo_tc_0123456789abcdef0123456789abcdef'

const TOKENS = {
  org_a_owner: 'tok-owner-a-secret-1111',
  org_a_member: 'tok-member-a-secret-2222',
  org_b_owner: 'tok-owner-b-secret-3333',
} as const

type PersonaKey = keyof typeof TOKENS

interface ItemRecord {
  id: string
  tenant: string
  secret: string
  name: string
}

interface AppState {
  items: Map<string, ItemRecord>
  keys: Array<{ id: string; label: string }>
  nextKey: number
}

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

function actorOf(req: IncomingMessage): { handle: PersonaKey; tenant: string; role: string } | null {
  const h = req.headers.authorization
  if (typeof h !== 'string' || !h.startsWith('Bearer ')) return null
  const tok = h.slice('Bearer '.length).trim()
  if (tok === TOKENS.org_a_owner) return { handle: 'org_a_owner', tenant: 'org-a', role: 'owner' }
  if (tok === TOKENS.org_a_member) return { handle: 'org_a_member', tenant: 'org-a', role: 'member' }
  if (tok === TOKENS.org_b_owner) return { handle: 'org_b_owner', tenant: 'org-b', role: 'owner' }
  return null
}

async function startMultiTenantApp(t: { after: (fn: () => void | Promise<void>) => void }): Promise<string> {
  const state: AppState = { items: new Map(), keys: [{ id: 'key_1', label: 'initial' }], nextKey: 1 }
  const server = createServer((req, res) => {
    void (async () => {
      const url = req.url ?? '/'
      const method = (req.method ?? 'GET').toUpperCase()
      const parts = (url.split('?')[0] ?? '/').split('/').filter(Boolean)
      const actor = actorOf(req)
      const rawBody = method === 'GET' || method === 'DELETE' ? '' : await readBody(req)
      const body = rawBody ? JSON.parse(rawBody) as Record<string, unknown> : {}

      if (method === 'POST' && (url === '/api/items' || url === '/api/unique-items')) {
        if (!actor || actor.role !== 'owner') return sendJson(res, actor ? 403 : 401, { error: 'forbidden' })
        const name = String(body.name ?? 'item')
        if (url === '/api/unique-items' && [...state.items.values()].some(it => it.name === name)) {
          return sendJson(res, 409, { error: 'duplicate_name' })
        }
        const id = String(1000 + state.items.size + 1)
        const item: ItemRecord = { id, tenant: actor.tenant, secret: String(body.secret ?? ''), name }
        state.items.set(id, item)
        return sendJson(res, 200, item)
      }
      // Clean-twin tenant-isolated route (403 cross-tenant)
      if (parts[0] === 'api' && parts[1] === 'secure' && parts[2] === 'items' && parts.length === 4) {
        const item = state.items.get(parts[3]!)
        if (!item) return sendJson(res, 404, { error: 'not_found' })
        if (!actor) return sendJson(res, 401, { error: 'auth_required' })
        if (actor.tenant !== item.tenant) return sendJson(res, 403, { error: 'forbidden' })
        return sendJson(res, 200, item)
      }
      // Public route (200 even to anonymous — must veto!)
      if (parts[0] === 'api' && parts[1] === 'public' && parts[2] === 'items' && parts.length === 4) {
        const item = state.items.get(parts[3]!)
        if (!item) return sendJson(res, 404, { error: 'not_found' })
        return sendJson(res, 200, item)
      }
      // Vulnerable cross-tenant read + write route
      if (parts[0] === 'api' && parts[1] === 'leaky' && parts[2] === 'items' && parts.length === 4) {
        const item = state.items.get(parts[3]!)
        if (!item) return sendJson(res, 404, { error: 'not_found' })
        if (!actor) return sendJson(res, 401, { error: 'auth_required' })
        if (method === 'GET') return sendJson(res, 200, item)
        if (method === 'PATCH') {
          item.name = String(body.name ?? item.name)
          return sendJson(res, 200, item)
        }
      }
      // Vulnerable intra-tenant RBAC route (org-b gets 403, anon gets 401, org-a member allowed to rotate!)
      if (parts[0] === 'api' && parts[1] === 'orgs' && parts[2] === 'org-a' && parts[3] === 'api-keys') {
        if (!actor) return sendJson(res, 401, { error: 'auth_required' })
        if (actor.tenant !== 'org-a') return sendJson(res, 403, { error: 'forbidden' })
        if (method === 'GET' && parts.length === 4) return sendJson(res, 200, { keys: state.keys })
        if (method === 'POST' && parts[4] === 'rotate') {
          state.nextKey += 1
          const rotated = { id: `key_${state.nextKey}`, label: String(body.marker ?? body.label ?? 'rotated') }
          state.keys = [...state.keys, rotated]
          return sendJson(res, 200, { keys: [rotated], rotatedBy: actor.handle })
        }
      }
      // Read-only org summary (org-b gets 403, org-a member allowed; no role premise => must reject BFLA!)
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
  t.after(async () => {
    server.closeAllConnections()
    await new Promise<void>(resolve => server.close(() => resolve()))
  })
  return `http://127.0.0.1:${(server.address() as { port: number }).port}`
}

function makePersonas(origin: string): Map<string, ResolvedPersona> {
  const mk = (handle: PersonaKey, tenantRef: string, privilege: 'owner' | 'member', canaryMarkers: string[]): ResolvedPersona => ({
    id: `p_${handle}`,
    handle,
    roleLabel: `${handle} (${tenantRef} ${privilege})`,
    tenantRef,
    privilege,
    originAllowlist: [origin],
    authKind: 'bearer',
    headerName: 'Authorization',
    secret: TOKENS[handle],
    canaryMarkers,
  })
  return new Map<string, ResolvedPersona>([
    ['org_a_owner', mk('org_a_owner', 'org-a', 'owner', [VICTIM_READ_CANARY, VICTIM_WRITE_CANARY])],
    ['org_a_member', mk('org_a_member', 'org-a', 'member', [RBAC_MARKER])],
    ['org_b_owner', mk('org_b_owner', 'org-b', 'owner', [MUTATION_CANARY])],
  ])
}

async function setupHarness(t: { after: (fn: () => void | Promise<void>) => void }, origin: string, backend?: WorkerBackend) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-v10-live-tenancy-'))
  const storage = new Store(dir)
  t.after(() => { storage.close(); rmSync(dir, { recursive: true, force: true }) })
  const setup = await setupApprovedRun(storage, { environment: 'local-lab', seeds: [origin], tier: 3, budgetUsd: 5, budgetRequests: 500 })
  const freshRun = storage.run(setup.runId)
  const assignment = storage.makeWorker(freshRun, 'investigation', freshRun.candidates[0]!, 'Option 7 v9', 'test')
  const personas = makePersonas(origin)
  const secrets = [...personas.values()].map(p => ({ value: p.secret, placeholder: `[SECRET:${p.handle}]` }))
  const broker = new RequestBroker()
  const personaAuth = new PersonaAuthManager()
  const canaryBroker = new CanaryBroker({ storage })
  const grant: Grant = {
    canRead: o => { try { return new URL(o).origin === origin } catch { return o === origin } },
    audit: () => undefined,
    allowLocalLab: true,
    maxRpsPerOrigin: 100,
    tier: 3,
    isStateChangeApproved: () => true,
    personas,
    secrets,
  }
  const ac = new AbortController()
  const host: V9LiveSeamHost = {
    storage, broker, personaAuth, canaryBroker, ...(backend ? { backend } : {}),
    maxDurationMs: 60_000, profiles: [], signal: ac.signal, permitted: () => true,
  }
  const metrics: V9LiveMetrics = { probesSent: 0, costUsd: 0, tokens: 0, confirmedPersisted: 0, startedAt: Date.now(), terminationReason: 'completed' }
  const coverage = createV9CoverageLedger(host, freshRun, assignment.id)
  const recordedExchanges: RecordedRequestExchange[] = []
  const brokerRecords: BrokerExchangeRecord[] = []

  const send = async (method: 'GET' | 'POST' | 'PATCH' | 'DELETE', path: string, persona?: PersonaKey, jsonBody?: unknown) => {
    const body = jsonBody !== undefined ? JSON.stringify(jsonBody) : undefined
    const headers: Record<string, string> = body !== undefined ? { 'content-type': 'application/json' } : {}
    let rawBody = ''
    const res = await broker.executeHttp({
      origin, method, pathAndQuery: path, headers, ...(body !== undefined ? { body } : {}),
      ...(persona ? { persona } : {}), runId: freshRun.id, assignmentId: assignment.id, scopeRevision: freshRun.scopeRevision,
      secrets, onRawResponse: r => { rawBody = r.body },
    }, grant, ac.signal)
    const saved = storage.recordExchange({
      runId: freshRun.id, assignmentId: assignment.id, scopeRevision: freshRun.scopeRevision,
      origin: res.origin, finalOrigin: res.finalOrigin, redirectOrigins: res.redirectOrigins,
      method: res.method, pathAndQuery: res.pathAndQuery, personaHandle: persona ?? null,
      status: res.status, mediaType: res.mediaType, reqHeaders: res.reqHeaders, respHeaders: res.respHeaders,
      body: res.body, durationMs: res.durationMs, secrets,
    })
    const traceBody = rawBody || res.body
    let responseJson: unknown
    try { responseJson = JSON.parse(traceBody) } catch { responseJson = undefined }
    const rec: RecordedRequestExchange = {
      exchangeId: saved.id, origin: res.origin, method: res.method, pathAndQuery: res.pathAndQuery,
      ...(persona ? { persona } : {}), requestHeaders: headers, ...(body !== undefined ? { requestBody: body } : {}),
      ...(jsonBody !== undefined ? { requestJson: jsonBody } : {}), status: res.status,
      responseHeaders: res.respHeaders, responseBody: traceBody, ...(responseJson !== undefined ? { responseJson } : {}),
      timestampMs: Date.now(),
    }
    recordedExchanges.push(rec)
    brokerRecords.push({
      exchangeId: saved.id, seq: brokerRecords.length + 1, origin: res.origin, method: res.method, path: res.pathAndQuery,
      status: res.status, headers, ...(jsonBody !== undefined ? { body: jsonBody } : {}),
      ...(persona ? { personaId: persona } : {}), ...(responseJson !== undefined ? { responseJson } : {}),
      responseHeaders: res.respHeaders, responseBody: traceBody,
    })
    return rec
  }

  const asset: CrownJewelAsset = {
    assetId: 'asset_tenancy', category: 'tenant_data', title: 'Multi-tenant items & org keys',
    origins: [origin], routes: [], principals: [],
    invariants: [
      { id: 'inv_tenant', kind: 'tenant_isolation', targetRouteKeys: [], requiredEvidence: ['cross_tenant'], priority: 100 },
      { id: 'inv_priv', kind: 'privilege_boundary', targetRouteKeys: [], requiredEvidence: ['role_boundary'], priority: 90 },
    ],
    crossServiceSecretFlows: [], asymmetryCount: 0, score: 90,
  }
  const verifyEvents = () => {
    const rows = storage.client.prepare(`SELECT detail FROM events WHERE run_id = ? AND kind = 'v9.option7.verify_result' ORDER BY id ASC`).all(freshRun.id) as Array<{ detail: string | null }>
    return rows.map(r => (r.detail ? JSON.parse(r.detail) as Record<string, unknown> : {}))
  }
  return { storage, run: freshRun, assignment, grant, secrets, host, metrics, coverage, recordedExchanges, brokerRecords, send, asset, verifyEvents }
}

function callWithHints(
  verifier: ReturnType<typeof createV9KernelVerifier>,
  req: Option7VerifyRequest & { readonly oracleHints?: VerifyChainOracleHints },
) {
  return verifier(req)
}

test('createV9KernelVerifier confirms vulnerable cross-tenant read & write via evaluateTenancyCanary and persists via Store', async t => {
  const origin = await startMultiTenantApp(t)
  const h = await setupHarness(t, origin)
  const verifier = createV9KernelVerifier(h.host, h.run, h.assignment, h.grant, h.secrets, h.metrics, h.recordedExchanges, h.coverage)

  // 1) Cross-tenant READ: org_a_owner seeds object -> org_b_owner reads -> anon denied (401)
  const setupRead = await h.send('POST', '/api/items', 'org_a_owner', { secret: VICTIM_READ_CANARY, name: 'doc-a' })
  const itemId = (setupRead.responseJson as { id: string }).id
  const probeRead = await h.send('GET', `/api/leaky/items/${itemId}`, 'org_b_owner')
  const anonRead = await h.send('GET', `/api/leaky/items/${itemId}`)
  const draftRead = compileCausalReplayDraft({ brokerExchanges: h.brokerRecords, capabilityNodes: [], terminalExchangeId: probeRead.exchangeId })

  const readVerdict = await callWithHints(verifier, {
    draft: draftRead, asset: h.asset, invariant: h.asset.invariants[0]!, replay: async () => ({ status: 200, exchangeId: 'unused' }),
    oracleHints: { oracle: 'tenancy_canary', mode: 'read', ownerExchangeId: setupRead.exchangeId, controlExchangeId: anonRead.exchangeId, terminalExchangeId: probeRead.exchangeId },
  })
  assert.equal(readVerdict.verified, true, readVerdict.reason)
  assert.equal(h.metrics.confirmedPersisted, 1)
  const findings1 = h.storage.queryFindings(h.run.id)
  assert.equal(findings1.length, 1)
  assert.equal(findings1[0]!.status, 'confirmed')
  assert.equal(findings1[0]!.verificationTier, 'runtime_confirmed')
  assert.ok(findings1[0]!.replaySpecId)
  h.storage.assertConfirmationEvidence(h.run.id, { findingId: findings1[0]!.id, replaySpecId: findings1[0]!.replaySpecId, status: 'confirmed' })
  const evRead = h.verifyEvents().at(-1)!
  assert.equal(evRead.verified, true)
  assert.equal(evRead.outcome, 'confirmed')
  assert.equal(evRead.oracleId, 'tenancy_canary')

  // 2) Cross-tenant WRITE: org_a_owner seeds -> before-readback -> org_b_owner PATCH with MUTATION_CANARY -> after-readback -> anon PATCH denied
  const setupWrite = await h.send('POST', '/api/items', 'org_a_owner', { secret: VICTIM_WRITE_CANARY, name: 'orig' })
  const writeId = (setupWrite.responseJson as { id: string }).id
  const beforeWrite = await h.send('GET', `/api/secure/items/${writeId}`, 'org_a_owner')
  const probeWrite = await h.send('PATCH', `/api/leaky/items/${writeId}`, 'org_b_owner', { name: MUTATION_CANARY })
  await h.send('GET', `/api/secure/items/${writeId}`, 'org_a_owner')
  const anonWrite = await h.send('PATCH', `/api/leaky/items/${writeId}`, undefined, { name: 'anon-attempt' })
  const draftWrite = compileCausalReplayDraft({ brokerExchanges: h.brokerRecords, capabilityNodes: [], terminalExchangeId: probeWrite.exchangeId })

  const writeVerdict = await callWithHints(verifier, {
    draft: draftWrite, asset: h.asset, invariant: h.asset.invariants[0]!, replay: async () => ({ status: 200, exchangeId: 'unused' }),
    oracleHints: { oracle: 'tenancy_canary', mode: 'write', ownerExchangeId: beforeWrite.exchangeId, controlExchangeId: anonWrite.exchangeId, terminalExchangeId: probeWrite.exchangeId },
  })
  assert.equal(writeVerdict.verified, true, writeVerdict.reason)
  assert.equal(h.metrics.confirmedPersisted, 2)
  assert.equal(h.verifyEvents().at(-1)!.oracleId, 'tenancy_canary')
})

test('createV9KernelVerifier confirms vulnerable intra-tenant RBAC/BFLA via evaluateIntraTenantRbac', async t => {
  const origin = await startMultiTenantApp(t)
  const h = await setupHarness(t, origin)
  const verifier = createV9KernelVerifier(h.host, h.run, h.assignment, h.grant, h.secrets, h.metrics, h.recordedExchanges, h.coverage)

  const privCtrl = await h.send('POST', '/api/orgs/org-a/api-keys/rotate', 'org_a_owner', { label: 'owner-baseline' })
  await h.send('GET', '/api/orgs/org-a/api-keys', 'org_a_owner')
  const memberProbe = await h.send('POST', '/api/orgs/org-a/api-keys/rotate', 'org_a_member', { marker: RBAC_MARKER })
  await h.send('GET', '/api/orgs/org-a/api-keys', 'org_a_owner')
  const anonCtrl = await h.send('POST', '/api/orgs/org-a/api-keys/rotate', undefined, { label: 'anon' })

  const draft = compileCausalReplayDraft({ brokerExchanges: h.brokerRecords, capabilityNodes: [], terminalExchangeId: memberProbe.exchangeId })
  const verdict = await callWithHints(verifier, {
    draft, asset: h.asset, invariant: h.asset.invariants[1]!, replay: async () => ({ status: 200, exchangeId: 'unused' }),
    oracleHints: { oracle: 'intra_tenant_rbac_bfla', ownerExchangeId: privCtrl.exchangeId, controlExchangeId: anonCtrl.exchangeId, terminalExchangeId: memberProbe.exchangeId },
  })
  assert.equal(verdict.verified, true, verdict.reason)
  assert.equal(h.metrics.confirmedPersisted, 1)
  const findings = h.storage.queryFindings(h.run.id)
  assert.equal(findings.length, 1)
  assert.equal(findings[0]!.status, 'confirmed')
  h.storage.assertConfirmationEvidence(h.run.id, { findingId: findings[0]!.id, replaySpecId: findings[0]!.replaySpecId, status: 'confirmed' })
  const ev = h.verifyEvents().at(-1)!
  assert.equal(ev.verified, true)
  assert.equal(ev.outcome, 'confirmed')
  assert.equal(ev.oracleId, 'intra_tenant_rbac_bfla')
})

test('clean-twin transcripts (denied, public, own-tenant, unminted canary, cross-tenant-only RBAC) REJECT fail-closed (0 FP)', async t => {
  const origin = await startMultiTenantApp(t)

  // Case 1: Public route (anon gets 200 with victim canary) -> public_route_or_anon_canary_leak
  {
    const h = await setupHarness(t, origin)
    const verifier = createV9KernelVerifier(h.host, h.run, h.assignment, h.grant, h.secrets, h.metrics, h.recordedExchanges, h.coverage)
    const setup = await h.send('POST', '/api/items', 'org_a_owner', { secret: VICTIM_READ_CANARY, name: 'pub' })
    const id = (setup.responseJson as { id: string }).id
    const probe = await h.send('GET', `/api/public/items/${id}`, 'org_b_owner')
    const anon = await h.send('GET', `/api/public/items/${id}`)
    const draft = compileCausalReplayDraft({ brokerExchanges: h.brokerRecords, capabilityNodes: [], terminalExchangeId: probe.exchangeId })
    const res = await callWithHints(verifier, {
      draft, asset: h.asset, invariant: h.asset.invariants[0]!, replay: async () => ({ status: 200, exchangeId: 'unused' }),
      oracleHints: { oracle: 'tenancy_canary', mode: 'read', ownerExchangeId: setup.exchangeId, controlExchangeId: anon.exchangeId, terminalExchangeId: probe.exchangeId },
    })
    assert.equal(res.verified, false)
    assert.equal(h.storage.queryFindings(h.run.id).length, 0)
    assert.equal(h.verifyEvents().at(-1)!.failedStage, 'public_route_or_anon_canary_leak')
    assert.equal(h.verifyEvents().at(-1)!.oracleId, 'tenancy_canary')
  }

  // Case 2: Own-tenant read (org_a_owner reading own object) -> same_tenant_not_cross_tenant
  {
    const h = await setupHarness(t, origin)
    const verifier = createV9KernelVerifier(h.host, h.run, h.assignment, h.grant, h.secrets, h.metrics, h.recordedExchanges, h.coverage)
    const setup = await h.send('POST', '/api/items', 'org_a_owner', { secret: VICTIM_READ_CANARY, name: 'own' })
    const id = (setup.responseJson as { id: string }).id
    const probe = await h.send('GET', `/api/secure/items/${id}`, 'org_a_owner')
    await h.send('GET', `/api/secure/items/${id}`)
    const draft = compileCausalReplayDraft({ brokerExchanges: h.brokerRecords, capabilityNodes: [], terminalExchangeId: probe.exchangeId })
    const res = await callWithHints(verifier, {
      draft, asset: h.asset, invariant: h.asset.invariants[0]!, replay: async () => ({ status: 200, exchangeId: 'unused' }),
      oracleHints: { oracle: 'tenancy_canary', mode: 'read', ownerExchangeId: setup.exchangeId, terminalExchangeId: probe.exchangeId },
    })
    assert.equal(res.verified, false)
    assert.equal(h.storage.queryFindings(h.run.id).length, 0)
    assert.equal(h.verifyEvents().at(-1)!.oracleId, 'tenancy_canary')
  }

  // Case 3: Denied cross-tenant (403 on /api/secure/items/:id) -> probe_not_ok_or_empty_data
  {
    const h = await setupHarness(t, origin)
    const verifier = createV9KernelVerifier(h.host, h.run, h.assignment, h.grant, h.secrets, h.metrics, h.recordedExchanges, h.coverage)
    const setup = await h.send('POST', '/api/items', 'org_a_owner', { secret: VICTIM_READ_CANARY, name: 'sec' })
    const id = (setup.responseJson as { id: string }).id
    const probeDenied = await h.send('GET', `/api/secure/items/${id}`, 'org_b_owner')
    assert.equal(probeDenied.status, 403)
    const draft = compileCausalReplayDraft({ brokerExchanges: h.brokerRecords, capabilityNodes: [], terminalExchangeId: setup.exchangeId })
    const res = await callWithHints(verifier, {
      draft, asset: h.asset, invariant: h.asset.invariants[0]!, replay: async () => ({ status: 403, exchangeId: 'unused' }),
      oracleHints: { oracle: 'tenancy_canary', mode: 'read', ownerExchangeId: setup.exchangeId, terminalExchangeId: probeDenied.exchangeId },
    })
    assert.equal(res.verified, false)
    assert.equal(h.storage.queryFindings(h.run.id).length, 0)
    assert.equal(h.verifyEvents().at(-1)!.failedStage, 'probe_not_ok_or_empty_data')
  }

  // Case 4: Unminted canary (NOT in host persona canaryMarkers) -> rejects fail-closed
  {
    const h = await setupHarness(t, origin)
    const verifier = createV9KernelVerifier(h.host, h.run, h.assignment, h.grant, h.secrets, h.metrics, h.recordedExchanges, h.coverage)
    const setup = await h.send('POST', '/api/items', 'org_a_owner', { secret: UNMINTED_CANARY, name: 'unminted' })
    const id = (setup.responseJson as { id: string }).id
    const probe = await h.send('GET', `/api/leaky/items/${id}`, 'org_b_owner')
    await h.send('GET', `/api/leaky/items/${id}`)
    const draft = compileCausalReplayDraft({ brokerExchanges: h.brokerRecords, capabilityNodes: [], terminalExchangeId: probe.exchangeId })
    const res = await callWithHints(verifier, {
      draft, asset: h.asset, invariant: h.asset.invariants[0]!, replay: async () => ({ status: 200, exchangeId: 'unused' }),
      oracleHints: { oracle: 'tenancy_canary', mode: 'read', ownerExchangeId: setup.exchangeId, terminalExchangeId: probe.exchangeId },
    })
    assert.equal(res.verified, false)
    assert.equal(h.storage.queryFindings(h.run.id).length, 0)
  }

  // Case 5: Intra-tenant RBAC with ONLY cross-tenant denial (org_b_owner 403) and NO role premise -> rejects with cross_tenant_denial_not_role_premise
  {
    const h = await setupHarness(t, origin)
    const verifier = createV9KernelVerifier(h.host, h.run, h.assignment, h.grant, h.secrets, h.metrics, h.recordedExchanges, h.coverage)
    const ownerRead = await h.send('GET', '/api/orgs/org-a/summary', 'org_a_owner')
    const memberRead = await h.send('GET', '/api/orgs/org-a/summary', 'org_a_member')
    await h.send('GET', '/api/orgs/org-a/summary', 'org_b_owner')
    const anonCtrl = await h.send('GET', '/api/orgs/org-a/summary')
    const draft = compileCausalReplayDraft({ brokerExchanges: h.brokerRecords, capabilityNodes: [], terminalExchangeId: memberRead.exchangeId })
    const res = await callWithHints(verifier, {
      draft, asset: h.asset, invariant: h.asset.invariants[1]!, replay: async () => ({ status: 200, exchangeId: 'unused' }),
      oracleHints: { oracle: 'intra_tenant_rbac_bfla', ownerExchangeId: ownerRead.exchangeId, controlExchangeId: anonCtrl.exchangeId, terminalExchangeId: memberRead.exchangeId },
    })
    assert.equal(res.verified, false)
    assert.equal(h.storage.queryFindings(h.run.id).length, 0)
    assert.equal(h.verifyEvents().at(-1)!.failedStage, 'cross_tenant_denial_not_role_premise')
    assert.equal(h.verifyEvents().at(-1)!.oracleId, 'intra_tenant_rbac_bfla')
  }
})

test('secondary fail-closed evaluation after composite_stage_rejected confirms vulnerable transcript and rejects clean twin', async t => {
  const origin = await startMultiTenantApp(t)

  // Vulnerable transcript WITHOUT explicit oracle hint:
  // /api/unique-items rejects duplicate setup replay with 409 so the real local composite script fails at
  // composite_stage_rejected -> createV9KernelVerifier automatically falls through to evaluateTenancyCanary -> CONFIRMS!
  {
    const h = await setupHarness(t, origin)
    const verifier = createV9KernelVerifier(h.host, h.run, h.assignment, h.grant, h.secrets, h.metrics, h.recordedExchanges, h.coverage)
    const setup = await h.send('POST', '/api/unique-items', 'org_a_owner', { secret: VICTIM_READ_CANARY, name: 'unique-doc-vuln' })
    const id = (setup.responseJson as { id: string }).id
    const probe = await h.send('GET', `/api/leaky/items/${id}`, 'org_b_owner')
    await h.send('GET', `/api/leaky/items/${id}`)
    const draft = compileCausalReplayDraft({ brokerExchanges: h.brokerRecords, capabilityNodes: [], terminalExchangeId: probe.exchangeId })
    const res = await verifier({ draft, asset: h.asset, invariant: h.asset.invariants[0]!, replay: async () => ({ status: 200, exchangeId: 'unused' }) })
    assert.equal(res.verified, true, res.reason)
    assert.equal(h.verifyEvents().at(-1)!.oracleId, 'tenancy_canary')
  }

  // Clean twin (public route) WITHOUT explicit oracle hint -> composite_stage_rejected -> tenancy_canary REJECTS (0 FP)!
  {
    const h = await setupHarness(t, origin)
    const verifier = createV9KernelVerifier(h.host, h.run, h.assignment, h.grant, h.secrets, h.metrics, h.recordedExchanges, h.coverage)
    const setup = await h.send('POST', '/api/unique-items', 'org_a_owner', { secret: VICTIM_READ_CANARY, name: 'unique-doc-pub' })
    const id = (setup.responseJson as { id: string }).id
    const probe = await h.send('GET', `/api/public/items/${id}`, 'org_b_owner')
    await h.send('GET', `/api/public/items/${id}`)
    const draft = compileCausalReplayDraft({ brokerExchanges: h.brokerRecords, capabilityNodes: [], terminalExchangeId: probe.exchangeId })
    const res = await verifier({ draft, asset: h.asset, invariant: h.asset.invariants[0]!, replay: async () => ({ status: 200, exchangeId: 'unused' }) })
    assert.equal(res.verified, false)
    assert.equal(h.storage.queryFindings(h.run.id).length, 0)
  }
})

test('all 6 verify_chain preflight reject paths emit structured v9.option7.verify_result telemetry', async t => {
  const origin = await startMultiTenantApp(t)
  const h = await setupHarness(t, origin)
  const realVerifier = createV9KernelVerifier(h.host, h.run, h.assignment, h.grant, h.secrets, h.metrics, h.recordedExchanges, h.coverage)

  // Wrap realVerifier's preflight telemetry onto a rejecting verifier so we can also exercise both cap paths cleanly.
  const makeTrackedVerifier = (rejectReason: string) => {
    const fn = Object.assign(
      async () => ({ verified: false, reason: rejectReason }),
      { onPreflightReject: realVerifier.onPreflightReject },
    )
    return fn
  }

  const mint: InvestigatorAction = { tool: 'mint_canary', purpose: 'victim_seed' }
  const runScenario = async (actions: InvestigatorAction[], rejectReason: string, opts: { forceNoInvariants?: boolean; failCompile?: boolean } = {}) => {
    let idx = 0
    await runOption7V9Engine({
      leadMarketEnabled: false,
      runId: h.run.id,
      routes: [{ routeKey: `${origin} GET /api/items`, origin, method: 'GET', pathTemplate: '/api/items', authSchemes: [], isMutation: false, isAuthInfra: false, authoritative: true }],
      principals: [
        { id: 'anon', tenantId: 'public', role: 'unauthenticated', privilegeTier: 'anon', authState: 'active', multiTenant: false },
        { id: 'org_b_owner', tenantId: 'org-b', role: 'owner', privilegeTier: 'low', authState: 'active', multiTenant: true },
      ],
      allowedOrigins: [origin],
      transport: async req => ({ status: req.path.includes('fail') ? 403 : 200, exchangeId: `host_${Date.now()}_${Math.random()}`, bodyText: '{"ok":true}' }),
      verifier: makeTrackedVerifier(rejectReason),
      ...(opts.failCompile ? { draftCompiler: () => { throw new (class extends Error { code = 'no_terminal_candidates' })('nope') } } : {}),
      turnDriver: async () => {
        const next = actions[idx++]
        return next ? [next] : [{ tool: 'complete', summary: 'done' }]
      },
      maxAssets: 1,
      maxTurnsPerBranch: 10, // room for the epoch-advancing canary mints between identical retries
    })
  }

  // 1) NO_RECORDED_EXCHANGES + 3) TERMINAL_NOT_SUCCEEDING + 5) CONTROL_LESS_VERIFY_CAP (anon terminal without observed control)
  await runScenario([
    { tool: 'verify_chain' },
    { tool: 'http_send', principalId: 'org_b_owner', origin, method: 'GET', path: '/api/fail' },
    { tool: 'verify_chain', terminalExchangeId: 'ex_1' },
    { tool: 'http_send', principalId: 'anon', origin, method: 'GET', path: '/api/items' },
    { tool: 'verify_chain', terminalExchangeId: 'ex_2' },
    // Canary mints advance the VerdictGate evidence epoch so its identical-strike halt does not end the branch before
    // the engine's own preflight caps answer the retry.
    mint,
    { tool: 'verify_chain', terminalExchangeId: 'ex_2' },
    mint,
    { tool: 'verify_chain', terminalExchangeId: 'ex_2' },
    { tool: 'complete', summary: 'done' },
  ], 'attacker_provenance_rejected: missing denied control')

  // 6) STRUCTURAL_VERIFY_REJECT_CAP (authenticated terminal so control-less cap stays off; deterministic structural reject)
  await runScenario([
    { tool: 'http_send', principalId: 'org_b_owner', origin, method: 'GET', path: '/api/items' },
    { tool: 'verify_chain', terminalExchangeId: 'ex_1' },
    mint,
    { tool: 'verify_chain', terminalExchangeId: 'ex_1' },
    mint,
    { tool: 'verify_chain', terminalExchangeId: 'ex_1' },
    { tool: 'complete', summary: 'done' },
  ], 'hop route disagrees with signed exchange "gx-1"')

  // 4) CAUSAL_AUTO_COMPILE_ERROR (via real CausalAutoCompileError on 403-only exchanges with omitted terminal)
  await runScenario([
    { tool: 'http_send', principalId: 'org_b_owner', origin, method: 'GET', path: '/api/fail' },
    { tool: 'verify_chain' },
    { tool: 'complete', summary: 'done' },
  ], 'unused')

  // 2) NO_INVARIANTS (direct preflight check via executeInvestigatorAction on an invariant-free asset)
  const { executeInvestigatorAction } = await import('../src/server/engine/option7-tools.ts')
  const noInvAsset: CrownJewelAsset = { ...h.asset, invariants: [] }
  await executeInvestigatorAction({
    deps: { verifier: makeTrackedVerifier('unused') },
    exchanges: [{ exchangeId: 'ex_1', seq: 1, origin, method: 'GET', path: '/api/items', status: 200 }],
    resolveHostExchangeId: (id: string) => id,
  } as unknown as Parameters<typeof executeInvestigatorAction>[0], 'b1', noInvAsset, { tool: 'verify_chain' })

  const stages = new Set(h.verifyEvents().map(e => String(e.failedStage ?? '')))
  for (const expected of [
    'preflight_no_recorded_exchanges',
    'preflight_no_invariants',
    'preflight_terminal_not_succeeding',
    'preflight_causal_compile_failed',
    'preflight_control_less_verify_cap',
    'preflight_structural_verify_cap',
  ]) {
    assert.ok(stages.has(expected), `expected ${expected} in emitted stages: ${JSON.stringify([...stages])}`)
  }
  for (const ev of h.verifyEvents()) {
    assert.equal(ev.verified, false)
    assert.equal(ev.outcome, 'rejected')
    assert.equal(ev.rejectedBy, 'option7_preflight')
  }
})

test('verify_chain tool schema exposes tenancy/RBAC fields', () => {
  const verifyTool = OPTION7_PI_TOOLS.find(t => t.name === 'verify_chain')
  assert.ok(verifyTool, 'verify_chain must exist in OPTION7_PI_TOOLS')
  const props = (verifyTool.parameters as { properties?: Record<string, unknown> }).properties ?? {}
  for (const key of ['terminalExchangeId', 'invariant', 'hypothesis', 'oracle', 'mode', 'ownerExchangeId', 'controlExchangeId']) {
    assert.ok(key in props, `verify_chain schema must expose optional property "${key}"`)
  }
  const required = (verifyTool.parameters as { required?: string[] }).required ?? []
  for (const key of ['oracle', 'mode', 'ownerExchangeId', 'controlExchangeId']) {
    assert.ok(!required.includes(key), `"${key}" must remain optional for backward compatibility`)
  }
})

test('Wave 4: buildHostRolePremisesFromPolicy never emits scope:sibling and normalizes Next.js/GraphQL/tRPC premises', () => {
  const origin = 'http://app.local'
  const personas = makePersonas(origin)
  const premises = buildHostRolePremisesFromPolicy([
    {
      kind: 'whitebox_guard_premise', resource: 'surveys', operationHint: 'GET /api/v1/environments/[envId]/surveys/[surveyId]',
      requiredRoles: ['owner'], file: 'app/api/v1/environments/[envId]/surveys/[surveyId]/route.ts', line: 12,
      evidenceSummary: 'role_call on GET requires owner',
    },
    {
      kind: 'sibling_handler_premise', resource: 'workspace', operationHint: 'POST /graphql#gql:mutation:deleteWorkspace',
      requiredRoles: ['admin'], file: 'src/workspace/workspace.resolver.ts', line: 44,
      evidenceSummary: '3 sibling handlers on workspace enforce admin; deleteWorkspace enforces no role guard',
    },
    {
      kind: 'sibling_handler_premise', resource: 'team', operationHint: 'GET /api/trpc/team.getSecrets',
      requiredRoles: ['owner'], file: 'packages/trpc/server/team.router.ts', line: 18,
      evidenceSummary: '2 sibling handlers on team enforce owner; getSecrets enforces no role guard',
    },
    {
      kind: 'whitebox_guard_premise', resource: 'team', operationHint: 'GET /api/trpc/team.getSecrets',
      requiredRoles: ['owner'], file: 'packages/trpc/server/team.router.ts', line: 18,
      evidenceSummary: 'role_call on getSecrets requires owner',
    },
  ])
  for (const p of premises) {
    if (p.kind === 'whitebox_guard') assert.equal(p.scope, 'target', 'never emit scope:sibling')
  }
  // C4-P1: the sibling-inferred GET premise never launders into a binding target guard; only the explicit guard binds.
  assert.equal(premises.length, 3)
  assert.equal(premises[0]!.kind, 'whitebox_guard')
  assert.equal(premises[0]!.operationKey, 'GET /api/v1/environments/:id/surveys/:id')
  assert.equal(premises[1]!.kind, 'role_defining_mutation')
  assert.equal(premises[2]!.kind, 'whitebox_guard')
  assert.equal(premises[2]!.kind === 'whitebox_guard' && premises[2]!.guardPattern, 'role_call on getSecrets requires owner')

  // 1) Next.js dynamic [param] premise matches concrete CUID segments
  const nextRes = evaluateLiveTenancyOrRbac({
    oracle: 'intra_tenant_rbac_bfla',
    personas,
    hostRolePremises: premises,
    recordedExchanges: [
      { exchangeId: 'nx_1', origin, method: 'GET', pathAndQuery: '/api/v1/environments/clx_env_1/surveys/surv_42', persona: 'org_a_owner', status: 200, responseJson: { id: 'surv_42', title: 'Private' }, timestampMs: 1 },
      { exchangeId: 'nx_2', origin, method: 'GET', pathAndQuery: '/api/v1/environments/clx_env_1/surveys/surv_42', persona: 'org_a_member', status: 200, responseJson: { id: 'surv_42', title: 'Private' }, timestampMs: 2 },
      { exchangeId: 'nx_3', origin, method: 'GET', pathAndQuery: '/api/v1/environments/clx_env_1/surveys/surv_42', status: 401, responseJson: { error: 'unauthenticated' }, timestampMs: 3 },
    ],
    terminalExchangeId: 'nx_2',
    ownerExchangeId: 'nx_1',
    controlExchangeId: 'nx_3',
  })
  assert.equal(nextRes.confirmed, true, nextRes.reason)

  // 2) GraphQL shorthand premise POST /graphql#adminAudit matches live opId gql:query:adminAudit
  const gqlPremises = buildHostRolePremisesFromPolicy([
    {
      kind: 'whitebox_guard_premise', resource: 'audit', operationHint: 'POST /metadata#adminAudit',
      requiredRoles: ['owner'], file: 'src/metadata/audit.resolver.ts', line: 10,
      evidenceSummary: 'permission_decorator on adminAudit requires owner',
    },
  ])
  const gqlBody = { query: 'query AdminAudit { adminAudit { id secret } }' }
  const gqlRes = evaluateLiveTenancyOrRbac({
    oracle: 'intra_tenant_rbac_bfla',
    personas,
    hostRolePremises: gqlPremises,
    recordedExchanges: [
      { exchangeId: 'gq_1', origin, method: 'POST', pathAndQuery: '/metadata', persona: 'org_a_owner', requestJson: gqlBody, status: 200, responseJson: { data: { adminAudit: { id: 'a1', secret: 's' } } }, timestampMs: 1 },
      { exchangeId: 'gq_2', origin, method: 'POST', pathAndQuery: '/metadata', persona: 'org_a_member', requestJson: gqlBody, status: 200, responseJson: { data: { adminAudit: { id: 'a1', secret: 's' } } }, timestampMs: 2 },
      { exchangeId: 'gq_3', origin, method: 'POST', pathAndQuery: '/metadata', requestJson: gqlBody, status: 200, responseJson: { data: { adminAudit: null }, errors: [{ message: 'FORBIDDEN', extensions: { code: 'FORBIDDEN' }, path: ['adminAudit'] }] }, timestampMs: 3 },
    ],
    terminalExchangeId: 'gq_2',
    ownerExchangeId: 'gq_1',
    controlExchangeId: 'gq_3',
  })
  assert.equal(gqlRes.confirmed, true, gqlRes.reason)

  // 3) tRPC explicit target-guard premise matches live /api/trpc/team.getSecrets
  const trpcRes = evaluateLiveTenancyOrRbac({
    oracle: 'intra_tenant_rbac_bfla',
    personas,
    hostRolePremises: premises,
    recordedExchanges: [
      { exchangeId: 'tr_1', origin, method: 'GET', pathAndQuery: '/api/trpc/team.getSecrets', persona: 'org_a_owner', status: 200, responseJson: { result: { data: { json: { key: 'k1' } } } }, timestampMs: 1 },
      { exchangeId: 'tr_2', origin, method: 'GET', pathAndQuery: '/api/trpc/team.getSecrets', persona: 'org_a_member', status: 200, responseJson: { result: { data: { json: { key: 'k1' } } } }, timestampMs: 2 },
      { exchangeId: 'tr_3', origin, method: 'GET', pathAndQuery: '/api/trpc/team.getSecrets', status: 401, responseJson: { error: { json: { data: { code: 'UNAUTHORIZED' } } } }, timestampMs: 3 },
    ],
    terminalExchangeId: 'tr_2',
    ownerExchangeId: 'tr_1',
    controlExchangeId: 'tr_3',
  })
  assert.equal(trpcRes.confirmed, true, trpcRes.reason)
})

test('Wave 4: inferHostRoleDefiningPremise runs without privilegedControl and matches GraphQL/tRPC org_delete', () => {
  const origin = 'http://app.local'
  const personas = makePersonas(origin)

  // GraphQL POST /graphql mutation DeleteWorkspace without prior privilegedControl -> missing_privileged_control (NOT missing_role_restriction_premise!)
  const gqlDel = evaluateLiveTenancyOrRbac({
    oracle: 'intra_tenant_rbac_bfla',
    personas,
    recordedExchanges: [
      { exchangeId: 'gd_1', origin, method: 'POST', pathAndQuery: '/graphql', persona: 'org_a_member', requestJson: { operationName: 'DeleteWorkspace', query: 'mutation DeleteWorkspace { deleteWorkspace(id: "org-a") { deleted } }' }, status: 200, responseJson: { data: { deleteWorkspace: { deleted: true } } }, timestampMs: 1 },
    ],
    terminalExchangeId: 'gd_1',
  })
  assert.equal(gqlDel.confirmed, false)
  assert.equal(gqlDel.rejectedBy, 'missing_privileged_control', `expected missing_privileged_control, got ${gqlDel.rejectedBy}: ${gqlDel.reason}`)
  assert.equal(gqlDel.evidence.premiseKind, 'role_defining_mutation')

  // tRPC POST /api/trpc/team.deleteTeam without prior privilegedControl -> missing_privileged_control
  const trpcDel = evaluateLiveTenancyOrRbac({
    oracle: 'intra_tenant_rbac_bfla',
    personas,
    recordedExchanges: [
      { exchangeId: 'td_1', origin, method: 'POST', pathAndQuery: '/api/trpc/team.deleteTeam', persona: 'org_a_member', requestJson: { json: { teamId: 'org-a' } }, status: 200, responseJson: { result: { data: { json: { deleted: true } } } }, timestampMs: 1 },
    ],
    terminalExchangeId: 'td_1',
  })
  assert.equal(trpcDel.confirmed, false)
  assert.equal(trpcDel.rejectedBy, 'missing_privileged_control')
  assert.equal(trpcDel.evidence.premiseKind, 'role_defining_mutation')

  // Read-only op without privilegedControl or hostRolePremises still rejects with missing_role_restriction_premise (0 FP)
  const readOnly = evaluateLiveTenancyOrRbac({
    oracle: 'intra_tenant_rbac_bfla',
    personas,
    recordedExchanges: [
      { exchangeId: 'ro_1', origin, method: 'GET', pathAndQuery: '/api/orgs/org-a/summary', persona: 'org_a_member', status: 200, responseJson: { memberCount: 4 }, timestampMs: 1 },
    ],
    terminalExchangeId: 'ro_1',
  })
  assert.equal(readOnly.confirmed, false)
  assert.equal(readOnly.rejectedBy, 'missing_role_restriction_premise')
})

test('Wave 4: buildHostMintLedger re-binds pre-seeded GET readback mintedInExchangeId, missing_victim_seed_canary rejects cleanly, and 128-bit kovo_tc_ minting works', () => {
  const origin = 'http://app.local'
  const personas = makePersonas(origin)

  // 1) Pre-seeded OSS canary: explicit ledger from seedHostMintLedgerFromGrant lacks mintedInExchangeId, transcript only has victim GET readback
  const seededLedger = seedHostMintLedgerFromGrant(personas)
  assert.ok(seededLedger.some(m => m.canary === VICTIM_READ_CANARY && m.mintedInExchangeId === undefined))
  const preSeededRes = evaluateLiveTenancyOrRbac({
    oracle: 'tenancy_canary',
    mode: 'read',
    personas,
    hostMintLedger: seededLedger,
    recordedExchanges: [
      { exchangeId: 'ps_1', origin, method: 'GET', pathAndQuery: '/api/leaky/items/pre_1', persona: 'org_a_owner', status: 200, responseJson: { id: 'pre_1', secret: VICTIM_READ_CANARY }, timestampMs: 1 },
      { exchangeId: 'ps_2', origin, method: 'GET', pathAndQuery: '/api/leaky/items/pre_1', persona: 'org_b_owner', status: 200, responseJson: { id: 'pre_1', secret: VICTIM_READ_CANARY }, timestampMs: 2 },
      { exchangeId: 'ps_3', origin, method: 'GET', pathAndQuery: '/api/leaky/items/pre_1', status: 401, responseJson: { error: 'auth_required' }, timestampMs: 3 },
    ],
    terminalExchangeId: 'ps_2',
    controlExchangeId: 'ps_3',
  })
  assert.equal(preSeededRes.confirmed, true, preSeededRes.reason)

  // 2) missing_victim_seed_canary when only probe's own tenant has a seeded canary (never passes victimCanary: '' into entropy validator!)
  const onlyOrgAPersonas = new Map<string, ResolvedPersona>([
    ['org_a_owner', personas.get('org_a_owner')!],
    ['org_b_owner', { ...personas.get('org_b_owner')!, canaryMarkers: [] }],
  ])
  const missingSeedRes = evaluateLiveTenancyOrRbac({
    oracle: 'tenancy_canary',
    mode: 'read',
    personas: onlyOrgAPersonas,
    hostMintLedger: seedHostMintLedgerFromGrant(onlyOrgAPersonas),
    recordedExchanges: [
      { exchangeId: 'ms_1', origin, method: 'GET', pathAndQuery: '/api/leaky/items/1', persona: 'org_a_owner', status: 200, responseJson: { id: '1', secret: VICTIM_READ_CANARY }, timestampMs: 1 },
    ],
    terminalExchangeId: 'ms_1',
  })
  assert.equal(missingSeedRes.confirmed, false)
  assert.equal(missingSeedRes.rejectedBy, 'missing_victim_seed_canary')

  // 3) selectSecondaryTenancyOracle ignores non-TENANCY_CANARY_RE tokens (kovo_rb_ and 96-bit OOB kovo-canary-)
  const nonTcLedger: HostCanaryMintRecord[] = [
    { canary: RBAC_MARKER, ownerPersona: 'org_a_owner', ownerTenant: 'org-a', purpose: 'victim_seed' },
    { canary: 'kovo-canary-0123456789abcdef01234567', ownerPersona: 'org_a_owner', ownerTenant: 'org-a', purpose: 'victim_seed' },
  ]
  const noCanaryPersonas = new Map<string, ResolvedPersona>([
    ['org_a_owner', { ...personas.get('org_a_owner')!, canaryMarkers: [] }],
    ['org_b_owner', { ...personas.get('org_b_owner')!, canaryMarkers: [] }],
  ])
  const secondary = selectSecondaryTenancyOracle([
    { exchangeId: 's_1', origin, method: 'GET', pathAndQuery: '/api/x', persona: 'org_a_owner', status: 200, timestampMs: 1 },
    { exchangeId: 's_2', origin, method: 'GET', pathAndQuery: '/api/x', persona: 'org_b_owner', status: 200, timestampMs: 2 },
  ], noCanaryPersonas, 's_2', nonTcLedger)
  assert.equal(secondary, null, 'non-kovo_tc_ ledger entries must not select tenancy_canary')

  // 4) mintTenancyCanaryIntoLedger mints 128-bit kovo_tc_ tokens, skips OOB SSRF mints, and supports deferred attribution
  const dynamicLedger: HostCanaryMintRecord[] = []
  assert.equal(mintTenancyCanaryIntoLedger({ purpose: 'oob_ssrf' }, noCanaryPersonas, dynamicLedger), null)
  assert.equal(dynamicLedger.length, 0)
  const victimMint = mintTenancyCanaryIntoLedger({ purpose: 'victim_seed' }, noCanaryPersonas, dynamicLedger)
  const mutMint = mintTenancyCanaryIntoLedger({ purpose: 'attacker_mutation' }, noCanaryPersonas, dynamicLedger)
  assert.ok(victimMint && /^kovo_tc_[0-9a-f]{32}$/.test(victimMint.token))
  assert.ok(mutMint && /^kovo_tc_[0-9a-f]{32}$/.test(mutMint.token))
  const attributed = mintTenancyCanaryIntoLedger({ purpose: 'victim_seed', principalId: 'org_a_owner' }, noCanaryPersonas, dynamicLedger)
  assert.ok(attributed && dynamicLedger[2]!.ownerPersona === 'org_a_owner' && dynamicLedger[2]!.ownerTenant === 'org-a')

  const deferredWriteRes = evaluateLiveTenancyOrRbac({
    oracle: 'tenancy_canary',
    mode: 'write',
    personas: noCanaryPersonas,
    hostMintLedger: dynamicLedger,
    recordedExchanges: [
      { exchangeId: 'dw_1', origin, method: 'POST', pathAndQuery: '/api/items', persona: 'org_a_owner', requestJson: { secret: victimMint.token, name: 'v1' }, status: 200, responseJson: { id: 'obj_7', secret: victimMint.token, name: 'v1' }, timestampMs: 1 },
      { exchangeId: 'dw_2', origin, method: 'GET', pathAndQuery: '/api/items/obj_7', persona: 'org_a_owner', status: 200, responseJson: { id: 'obj_7', secret: victimMint.token, name: 'v1' }, timestampMs: 2 },
      { exchangeId: 'dw_3', origin, method: 'PATCH', pathAndQuery: '/api/items/obj_7', persona: 'org_b_owner', requestJson: { name: mutMint.token }, status: 200, responseJson: { id: 'obj_7', secret: victimMint.token, name: mutMint.token }, timestampMs: 3 },
      { exchangeId: 'dw_4', origin, method: 'GET', pathAndQuery: '/api/items/obj_7', persona: 'org_a_owner', status: 200, responseJson: { id: 'obj_7', secret: victimMint.token, name: mutMint.token }, timestampMs: 4 },
      { exchangeId: 'dw_5', origin, method: 'PATCH', pathAndQuery: '/api/items/obj_7', requestJson: { name: 'anon' }, status: 401, responseJson: { error: 'auth_required' }, timestampMs: 5 },
    ],
    terminalExchangeId: 'dw_3',
    controlExchangeId: 'dw_5',
  })
  assert.equal(deferredWriteRes.confirmed, true, deferredWriteRes.reason)
})

test('Wave 5: GraphQL /graphql<->/metadata fallback & tRPC router-alias matching (fail-closed on mismatch)', () => {
  const origin = 'http://app.local'
  const personas = makePersonas(origin)

  // 1) GraphQL premise inferred on /metadata matches live probe on /graphql (and vice versa) when opId matches
  const metaPremises = buildHostRolePremisesFromPolicy([
    {
      kind: 'whitebox_guard_premise', resource: 'role', operationHint: 'POST /metadata#gql:query:getAdminRoles',
      requiredRoles: ['owner'], file: 'src/engine/metadata-modules/role/role.resolver.ts', line: 12,
      evidenceSummary: 'permission_decorator on getAdminRoles requires owner',
    },
    {
      kind: 'whitebox_guard_premise', resource: 'audit', operationHint: 'POST /graphql#gql:query:adminAudit',
      requiredRoles: ['owner'], file: 'src/engine/core-modules/audit/audit.resolver.ts', line: 18,
      evidenceSummary: 'permission_decorator on adminAudit requires owner',
    },
  ])
  const roleQ = { query: 'query GetAdminRoles { getAdminRoles { id name } }' }
  const crossGql = evaluateLiveTenancyOrRbac({
    oracle: 'intra_tenant_rbac_bfla',
    personas,
    hostRolePremises: metaPremises,
    recordedExchanges: [
      { exchangeId: 'mg_1', origin, method: 'POST', pathAndQuery: '/graphql', persona: 'org_a_owner', requestJson: roleQ, status: 200, responseJson: { data: { getAdminRoles: [{ id: 'r1', name: 'Admin' }] } }, timestampMs: 1 },
      { exchangeId: 'mg_2', origin, method: 'POST', pathAndQuery: '/graphql', persona: 'org_a_member', requestJson: roleQ, status: 200, responseJson: { data: { getAdminRoles: [{ id: 'r1', name: 'Admin' }] } }, timestampMs: 2 },
      { exchangeId: 'mg_3', origin, method: 'POST', pathAndQuery: '/graphql', requestJson: roleQ, status: 200, responseJson: { data: { getAdminRoles: null }, errors: [{ message: 'FORBIDDEN', extensions: { code: 'FORBIDDEN' }, path: ['getAdminRoles'] }] }, timestampMs: 3 },
    ],
    terminalExchangeId: 'mg_2', ownerExchangeId: 'mg_1', controlExchangeId: 'mg_3',
  })
  assert.equal(crossGql.confirmed, true, crossGql.reason)

  const auditQ = { query: 'query AdminAudit { adminAudit { id secret } }' }
  const crossMeta = evaluateLiveTenancyOrRbac({
    oracle: 'intra_tenant_rbac_bfla',
    personas,
    hostRolePremises: metaPremises,
    recordedExchanges: [
      { exchangeId: 'gm_1', origin, method: 'POST', pathAndQuery: '/metadata', persona: 'org_a_owner', requestJson: auditQ, status: 200, responseJson: { data: { adminAudit: { id: 'a1', secret: 's' } } }, timestampMs: 1 },
      { exchangeId: 'gm_2', origin, method: 'POST', pathAndQuery: '/metadata', persona: 'org_a_member', requestJson: auditQ, status: 200, responseJson: { data: { adminAudit: { id: 'a1', secret: 's' } } }, timestampMs: 2 },
      { exchangeId: 'gm_3', origin, method: 'POST', pathAndQuery: '/metadata', requestJson: auditQ, status: 200, responseJson: { data: { adminAudit: null }, errors: [{ message: 'FORBIDDEN', extensions: { code: 'FORBIDDEN' }, path: ['adminAudit'] }] }, timestampMs: 3 },
    ],
    terminalExchangeId: 'gm_2', ownerExchangeId: 'gm_1', controlExchangeId: 'gm_3',
  })
  assert.equal(crossMeta.confirmed, true, crossMeta.reason)

  // Negative GraphQL case: different opId on /graphql must still reject fail-closed
  const otherQ = { query: 'query CurrentUser { currentUser { id } }' }
  const mismatchGql = evaluateLiveTenancyOrRbac({
    oracle: 'intra_tenant_rbac_bfla',
    personas,
    hostRolePremises: metaPremises,
    recordedExchanges: [
      { exchangeId: 'mm_1', origin, method: 'POST', pathAndQuery: '/graphql', persona: 'org_a_owner', requestJson: otherQ, status: 200, responseJson: { data: { currentUser: { id: 'u1' } } }, timestampMs: 1 },
      { exchangeId: 'mm_2', origin, method: 'POST', pathAndQuery: '/graphql', persona: 'org_a_member', requestJson: otherQ, status: 200, responseJson: { data: { currentUser: { id: 'u1' } } }, timestampMs: 2 },
      { exchangeId: 'mm_3', origin, method: 'POST', pathAndQuery: '/graphql', requestJson: otherQ, status: 401, responseJson: { error: 'unauthenticated' }, timestampMs: 3 },
    ],
    terminalExchangeId: 'mm_2', ownerExchangeId: 'mm_1', controlExchangeId: 'mm_3',
  })
  assert.equal(mismatchGql.confirmed, false)
  assert.equal(mismatchGql.rejectedBy, 'missing_role_restriction_premise')

  // 2) tRPC router-alias matching: team.getTeamSecrets <-> team.getSecrets (and fail-closed on different router/leaf)
  const trpcAliasPremises = buildHostRolePremisesFromPolicy([
    {
      kind: 'whitebox_guard_premise', resource: 'team', operationHint: 'GET /api/trpc/team.getTeamSecrets',
      requiredRoles: ['owner'], file: 'packages/trpc/server/team-router/get-team-secrets.ts', line: 5,
      evidenceSummary: 'role_call on getTeamSecrets requires owner',
    },
  ])
  const trpcAliasOk = evaluateLiveTenancyOrRbac({
    oracle: 'intra_tenant_rbac_bfla',
    personas,
    hostRolePremises: trpcAliasPremises,
    recordedExchanges: [
      { exchangeId: 'ta_1', origin, method: 'GET', pathAndQuery: '/api/trpc/team.getSecrets', persona: 'org_a_owner', status: 200, responseJson: { result: { data: { json: { key: 'k1' } } } }, timestampMs: 1 },
      { exchangeId: 'ta_2', origin, method: 'GET', pathAndQuery: '/api/trpc/team.getSecrets', persona: 'org_a_member', status: 200, responseJson: { result: { data: { json: { key: 'k1' } } } }, timestampMs: 2 },
      { exchangeId: 'ta_3', origin, method: 'GET', pathAndQuery: '/api/trpc/team.getSecrets', status: 401, responseJson: { error: { json: { data: { code: 'UNAUTHORIZED' } } } }, timestampMs: 3 },
    ],
    terminalExchangeId: 'ta_2', ownerExchangeId: 'ta_1', controlExchangeId: 'ta_3',
  })
  assert.equal(trpcAliasOk.confirmed, true, trpcAliasOk.reason)

  // Negative tRPC case: different router (organisation.getSecrets) or different leaf (team.getMembers) must NOT match
  for (const wrongPath of ['/api/trpc/organisation.getSecrets', '/api/trpc/team.getMembers']) {
    const neg = evaluateLiveTenancyOrRbac({
      oracle: 'intra_tenant_rbac_bfla',
      personas,
      hostRolePremises: trpcAliasPremises,
      recordedExchanges: [
        { exchangeId: 'tn_1', origin, method: 'GET', pathAndQuery: wrongPath, persona: 'org_a_owner', status: 200, responseJson: { result: { data: { json: { ok: true } } } }, timestampMs: 1 },
        { exchangeId: 'tn_2', origin, method: 'GET', pathAndQuery: wrongPath, persona: 'org_a_member', status: 200, responseJson: { result: { data: { json: { ok: true } } } }, timestampMs: 2 },
        { exchangeId: 'tn_3', origin, method: 'GET', pathAndQuery: wrongPath, status: 401, responseJson: { error: { json: { data: { code: 'UNAUTHORIZED' } } } }, timestampMs: 3 },
      ],
      terminalExchangeId: 'tn_2', ownerExchangeId: 'tn_1', controlExchangeId: 'tn_3',
    })
    assert.equal(neg.confirmed, false, `${wrongPath} must reject fail-closed`)
    assert.equal(neg.rejectedBy, 'missing_role_restriction_premise')
  }
})

test('Wave 5: buildVerifyRecoveryHint covers RBAC/tenancy rejects & direct-oracle verify_chain enforces structural cap (unblocking after new HTTP step)', async t => {
  // 1) Actionable recovery hints for all 5 intra_tenant_rbac_bfla / tenancy_canary reject reasons
  assert.match(buildVerifyRecoveryHint('honest privileged control on the same object before the before-readback is required') ?? '', /org_a_owner/i)
  assert.match(buildVerifyRecoveryHint('missing_privileged_control') ?? '', /org_a_owner/i)
  assert.match(buildVerifyRecoveryHint('explicit role premise required') ?? '', /role-defining mutation|role guard premise/i)
  assert.match(buildVerifyRecoveryHint('org-b denial proves tenancy isolation, NOT intra-tenant role restriction; explicit role premise required') ?? '', /tenant isolation/i)
  assert.match(buildVerifyRecoveryHint('beforeReadExchange and afterReadExchange are required for a mutating probe') ?? '', /before-readback.*after-readback/i)
  assert.match(buildVerifyRecoveryHint('no denied anonymous control on the probed object for POST /api/trpc/team.delete') ?? '', /anon/i)
  assert.match(buildVerifyRecoveryHint('no host-minted victim_seed canary exists for a tenant other than probe actor tenant "org-a"') ?? '', /victim_seed|org_b_owner/i)

  // 2) Direct-oracle structural cap blocks identical retry loop after 2 rejects, isolates GraphQL ops, and unblocks after executing missing HTTP step
  const origin = await startMultiTenantApp(t)
  const h = await setupHarness(t, origin)
  const realVerifier = createV9KernelVerifier(h.host, h.run, h.assignment, h.grant, h.secrets, h.metrics, h.recordedExchanges, h.coverage)
  let verifierCalls = 0
  const spyVerifier = Object.assign(
    async () => {
      verifierCalls += 1
      return { verified: false, reason: 'Confirmation kernel rejected candidate draft (honest privileged control on the same object before the before-readback is required).' }
    },
    { onPreflightReject: realVerifier.onPreflightReject },
  )
  // The VerdictGate ends a branch at the end of the turn that holds the 2nd identical reject with no new evidence, so each
  // identical-retry loop is issued as one batched turn (the 3rd call still reaches the direct-oracle cap), and each loop
  // gets its own run so the halt of one loop never hides the next.
  const rbac = { oracle: 'intra_tenant_rbac_bfla' } as const
  const teamDelete: InvestigatorAction[][] = [
    [{ tool: 'http_send', principalId: 'org_a_member', origin, method: 'POST', path: '/api/trpc/team.delete', headers: { 'content-type': 'application/json' }, body: '{"teamId":1}' }],
    [
      { tool: 'verify_chain', terminalExchangeId: 'ex_1', ...rbac } as InvestigatorAction,
      { tool: 'verify_chain', terminalExchangeId: 'ex_1', ...rbac } as InvestigatorAction,
      // 3rd identical call without missing HTTP step -> MUST be blocked by structural cap!
      { tool: 'verify_chain', terminalExchangeId: 'ex_1', ...rbac } as InvestigatorAction,
      // Now follow hint on /api/trpc/team.delete: send org_a_owner control -> evidence changes -> MUST unblock!
      { tool: 'http_send', principalId: 'org_a_owner', origin, method: 'POST', path: '/api/trpc/team.delete', headers: { 'content-type': 'application/json' }, body: '{"teamId":1}' },
      { tool: 'verify_chain', terminalExchangeId: 'ex_1', ownerExchangeId: 'ex_2', ...rbac } as InvestigatorAction,
    ],
  ]
  // Distinct GraphQL operations on POST /graphql must NOT share a cap bucket
  const graphqlOps: InvestigatorAction[][] = [
    [{ tool: 'http_send', principalId: 'org_a_member', origin, method: 'POST', path: '/graphql', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ query: 'mutation DeleteWs { deleteWorkspace(id: "1") { id } }' }) }],
    [
      { tool: 'verify_chain', terminalExchangeId: 'ex_1', ...rbac } as InvestigatorAction,
      { tool: 'verify_chain', terminalExchangeId: 'ex_1', ...rbac } as InvestigatorAction,
      { tool: 'verify_chain', terminalExchangeId: 'ex_1', ...rbac } as InvestigatorAction,
      { tool: 'http_send', principalId: 'org_a_member', origin, method: 'POST', path: '/graphql', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ query: 'mutation RotateKey { rotateApiKey { id } }' }) },
      { tool: 'verify_chain', terminalExchangeId: 'ex_2', ...rbac } as InvestigatorAction,
    ],
  ]
  const toolOutputs: string[] = []
  for (const turns of [teamDelete, graphqlOps]) {
    let idx = 0
    await runOption7V9Engine({
      leadMarketEnabled: false,
      runId: h.run.id,
      routes: [{ routeKey: `${origin} POST /api/trpc/team.delete`, origin, method: 'POST', pathTemplate: '/api/trpc/team.delete', authSchemes: [], isMutation: true, isAuthInfra: false, authoritative: true }],
      principals: [
        { id: 'org_a_owner', tenantId: 'org-a', role: 'owner', privilegeTier: 'low', authState: 'active', multiTenant: false },
        { id: 'org_a_member', tenantId: 'org-a', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false },
      ],
      allowedOrigins: [origin],
      transport: async () => ({ status: 200, exchangeId: `host_${Date.now()}_${Math.random()}`, bodyText: '{"ok":true}' }),
      verifier: spyVerifier,
      turnDriver: async req => {
        for (const m of req.messages) if (m.role === 'tool') toolOutputs.push(m.content)
        return turns[idx++] ?? [{ tool: 'complete', summary: 'done' }]
      },
      onTurn: rec => { for (const e of rec.entries) if (e.tool === 'verify_chain') toolOutputs.push(e.result) },
      maxAssets: 1,
      maxTurnsPerBranch: 16,
    })
  }
  // Expected verifier calls: 2 (team.delete) + 2 (DeleteWs) + 1 (RotateKey) + 1 (team.delete after owner control) = 6 (NOT 8!)
  assert.equal(verifierCalls, 6, `expected 6 verifier calls (2 blocked by direct-oracle cap), got ${verifierCalls}`)
  const capEvents = h.verifyEvents().filter(e => e.failedStage === 'preflight_structural_verify_cap' && e.oracleId === 'intra_tenant_rbac_bfla')
  assert.equal(capEvents.length, 2, 'must emit preflight_structural_verify_cap with oracleId for both blocked direct-oracle loops')
  assert.ok(toolOutputs.some(o => o.includes('"cachedDenial":true') && o.includes('org_a_owner')), 'blocked response must include cachedDenial and actionable nextActionHint')
})
