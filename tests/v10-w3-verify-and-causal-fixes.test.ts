/**
 * Wave 3 Stream 3 — Hermetic verification tests for:
 *   1. Direct `tenancy_canary` & `intra_tenant_rbac_bfla` dispatch in `executeVerifyChain` bypassing `compileCausalReplayDraft`
 *      (accepting both `ex_N` & host `gx-*` IDs, auto-picking latest non-anon 2xx when omitted, `UNKNOWN_EXCHANGE_ID` error).
 *   2. `causal-autocompiler` hardening: `executeHttpSend` verb validation, skipping unrelated malformed exchanges,
 *      cookie-persona `rankTerminalCandidates` fallback, and `ReplaySpec` field/step clamping for long batched tRPC URLs.
 *   3. `live-adapters.ts` wiring: canonical `p.privilege` role precedence, `hostMintLedger` seeding + `mint_canary` recording,
 *      `onMatrixConfirmed` persistence via `persistMatrixTenancyFinding`, and `checkRunLimit` honoring `metrics.terminationReason`.
 *   4. 128-bit `kovo_tc_` OSS dogfood target canaries (`documenso.sh`, `formbricks.sh`, `twenty.sh`) + `oss-dogfood-vm.sh`
 *      `preflight_*:errorCode` sub-code telemetry.
 *   5. `verify_chain` prompt alignment (`terminalExchangeId` required), `isLeadEligibleForEscalation` (>=0.7 at 1 reject),
 *      and `code_graph` source budget charging.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { httpChainReplaySpecSchema } from '../src/replay-spec.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { Store } from '../src/server/store.ts'
import type { RecordedRequestExchange } from '../src/server/trace-proof-compiler.ts'
import type { CrownJewelAsset } from '../src/server/engine/asset-triage.ts'
import { CausalAutoCompileError, compileCausalReplayDraft, type BrokerExchangeRecord } from '../src/server/engine/causal-autocompiler.ts'
import { buildV9LiveSeam, createV9KernelVerifier, type V9LiveMetrics, type V9LiveSeamHost } from '../src/server/engine/live-adapters.ts'
import { createV9CoverageLedger } from '../src/server/engine/live-seam-helpers.ts'
import { runOption7V9Engine, type InvestigatorAction } from '../src/server/engine/option7-coordinator.ts'
import { executeInvestigatorAction, type Option7ToolContext } from '../src/server/engine/option7-tools.ts'
import { renderAssetOwnerSystemPrompt } from '../src/server/engine/prompt-views.ts'
import { buildProofSynthesisUserBrief, isLeadEligibleForEscalation } from '../src/server/engine/proof-synthesizer.ts'
import { seedHostMintLedgerFromGrant } from '../src/server/verify/inline/live-tenancy-verifier.ts'
import { evaluateMatrixTenancyCorroboration } from '../src/server/verify/inline/matrix-tenancy-corroborator.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const VICTIM_CANARY = 'kovo_tc_7f3a9c1e5b8d2f4a6c0e9b7d3a5f1c8e'
const RBAC_MARKER = 'kovo_rb_a1b2c3d4e5f60718293a4b5c6d7e8f90'
const TOKENS = {
  org_a_owner: 'tok-w3-owner-a-1111',
  org_a_member: 'tok-w3-member-a-2222',
  org_b_owner: 'tok-w3-owner-b-3333',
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

function actorOf(req: IncomingMessage): { handle: PersonaKey; tenant: string; role: string } | null {
  const h = req.headers.authorization
  if (typeof h !== 'string' || !h.startsWith('Bearer ')) return null
  const tok = h.slice('Bearer '.length).trim()
  if (tok === TOKENS.org_a_owner) return { handle: 'org_a_owner', tenant: 'org-a', role: 'owner' }
  if (tok === TOKENS.org_a_member) return { handle: 'org_a_member', tenant: 'org-a', role: 'member' }
  if (tok === TOKENS.org_b_owner) return { handle: 'org_b_owner', tenant: 'org-b', role: 'owner' }
  return null
}

async function startApp(t: { after: (fn: () => void | Promise<void>) => void }): Promise<string> {
  const items = new Map<string, { id: string; tenant: string; secret: string }>()
  let keys = [{ id: 'key_1', label: 'initial' }]
  const server = createServer((req, res) => {
    void (async () => {
      const url = req.url ?? '/'
      const method = (req.method ?? 'GET').toUpperCase()
      const parts = (url.split('?')[0] ?? '/').split('/').filter(Boolean)
      const actor = actorOf(req)
      const raw = method === 'GET' || method === 'DELETE' ? '' : await readBody(req)
      const body = raw ? JSON.parse(raw) as Record<string, unknown> : {}
      if (method === 'POST' && url === '/api/items') {
        if (!actor || actor.role !== 'owner') return sendJson(res, actor ? 403 : 401, { error: 'forbidden' })
        const id = `item_${items.size + 1}`
        const rec = { id, tenant: actor.tenant, secret: String(body.secret ?? '') }
        items.set(id, rec)
        return sendJson(res, 200, rec)
      }
      if (parts[0] === 'api' && parts[1] === 'leaky' && parts[2] === 'items' && parts.length === 4) {
        const rec = items.get(parts[3]!)
        if (!rec) return sendJson(res, 404, { error: 'not_found' })
        if (!actor) return sendJson(res, 401, { error: 'auth_required' })
        return sendJson(res, 200, rec)
      }
      if (parts[0] === 'api' && parts[1] === 'public' && parts[2] === 'items' && parts.length === 4) {
        const rec = items.get(parts[3]!)
        if (!rec) return sendJson(res, 404, { error: 'not_found' })
        return sendJson(res, 200, rec)
      }
      if (parts[0] === 'api' && parts[1] === 'orgs' && parts[2] === 'org-a' && parts[3] === 'api-keys') {
        if (!actor) return sendJson(res, 401, { error: 'auth_required' })
        if (actor.tenant !== 'org-a') return sendJson(res, 403, { error: 'forbidden' })
        if (method === 'GET' && parts.length === 4) return sendJson(res, 200, { keys })
        if (method === 'POST' && parts[4] === 'rotate') {
          const rotated = { id: `key_${keys.length + 1}`, label: String(body.marker ?? body.label ?? 'rot') }
          keys = [...keys, rotated]
          return sendJson(res, 200, { keys: [rotated] })
        }
      }
      if (method === 'GET' && url === '/api/health') return sendJson(res, 200, { ok: true })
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
    ['org_a_owner', mk('org_a_owner', 'org-a', 'owner', [VICTIM_CANARY])],
    ['org_a_member', mk('org_a_member', 'org-a', 'member', [RBAC_MARKER])],
    ['org_b_owner', mk('org_b_owner', 'org-b', 'owner', [])],
  ])
}

test('direct tenancy_canary and intra_tenant_rbac_bfla dispatch bypasses compileCausalReplayDraft, accepts ex_N & gx-*, auto-picks non-anon, and rejects clean twin', async t => {
  const origin = await startApp(t)
  const dir = mkdtempSync(join(tmpdir(), 'kovo-w3-direct-tenancy-'))
  const storage = new Store(dir)
  t.after(() => { storage.close(); rmSync(dir, { recursive: true, force: true }) })
  const setup = await setupApprovedRun(storage, { environment: 'local-lab', seeds: [origin], tier: 3, budgetUsd: 5, budgetRequests: 500 })
  const run = storage.run(setup.runId)
  const assignment = storage.makeWorker(run, 'investigation', run.candidates[0]!, 'Option 7 v9', 'test')
  const personas = makePersonas(origin)
  const secrets = [...personas.values()].map(p => ({ value: p.secret, placeholder: `[SECRET:${p.handle}]` }))
  const broker = new RequestBroker(), personaAuth = new PersonaAuthManager(), canaryBroker = new CanaryBroker({ storage })
  const grant: Grant = {
    canRead: o => o.startsWith(origin), audit: () => undefined, allowLocalLab: true, maxRpsPerOrigin: 100, tier: 3,
    isStateChangeApproved: () => true, personas, secrets,
  }
  const ac = new AbortController()
  const host: V9LiveSeamHost = { storage, broker, personaAuth, canaryBroker, maxDurationMs: 60_000, profiles: [], signal: ac.signal, permitted: () => true }
  const metrics: V9LiveMetrics = { probesSent: 0, costUsd: 0, tokens: 0, confirmedPersisted: 0, startedAt: Date.now(), terminationReason: 'completed' }
  const coverage = createV9CoverageLedger(host, run, assignment.id)
  const recordedExchanges: RecordedRequestExchange[] = []
  let compilerCalls = 0
  const hostIds: string[] = []

  const transport = async (req: { origin: string; method: string; path: string; headers: Record<string, string>; body?: string; principalId?: string }) => {
    const persona = req.principalId && req.principalId !== 'anon' ? req.principalId : undefined
    let rawBody = ''
    const res = await broker.executeHttp({
      origin: req.origin, method: req.method as 'GET' | 'POST', pathAndQuery: req.path, headers: req.headers,
      ...(req.body ? { body: req.body } : {}), ...(persona ? { persona } : {}),
      runId: run.id, assignmentId: assignment.id, scopeRevision: run.scopeRevision, secrets, onRawResponse: r => { rawBody = r.body },
    }, grant, ac.signal)
    const saved = storage.recordExchange({
      runId: run.id, assignmentId: assignment.id, scopeRevision: run.scopeRevision, origin: res.origin, finalOrigin: res.finalOrigin,
      redirectOrigins: res.redirectOrigins, method: res.method, pathAndQuery: res.pathAndQuery, personaHandle: persona ?? null,
      status: res.status, mediaType: res.mediaType, reqHeaders: res.reqHeaders, respHeaders: res.respHeaders, body: res.body, durationMs: res.durationMs, secrets,
    })
    const traceBody = rawBody || res.body
    let responseJson: unknown
    try { responseJson = JSON.parse(traceBody) } catch { responseJson = undefined }
    let requestJson: unknown
    try { requestJson = req.body ? JSON.parse(req.body) : undefined } catch { requestJson = undefined }
    recordedExchanges.push({
      exchangeId: saved.id, origin: res.origin, method: res.method, pathAndQuery: res.pathAndQuery,
      ...(persona ? { persona } : {}), requestHeaders: req.headers, ...(req.body ? { requestBody: req.body } : {}),
      ...(requestJson !== undefined ? { requestJson } : {}), status: res.status, responseHeaders: res.respHeaders,
      responseBody: traceBody, ...(responseJson !== undefined ? { responseJson } : {}), timestampMs: Date.now(),
    })
    hostIds.push(saved.id)
    return { status: res.status, exchangeId: saved.id, headers: res.respHeaders, bodyText: res.body, durationMs: res.durationMs }
  }

  const verifier = createV9KernelVerifier(host, run, assignment, grant, secrets, metrics, recordedExchanges, coverage, {
    hostMintLedger: seedHostMintLedgerFromGrant(personas),
  })

  // 1) Cross-tenant read confirmed via direct tenancy_canary using HOST gx-* exchange ID (and draftCompiler throws if ever touched!)
  const toolResults: string[] = []
  let turn = 0
  await runOption7V9Engine({
    leadMarketEnabled: false,
    runId: run.id,
    routes: [{ routeKey: `${origin} GET /api/leaky/items/:id`, origin, method: 'GET', pathTemplate: '/api/leaky/items/:id', authSchemes: [], isMutation: false, isAuthInfra: false, authoritative: true }],
    principals: [
      { id: 'anon', tenantId: 'public', role: 'unauthenticated', privilegeTier: 'anon', authState: 'active', multiTenant: false },
      { id: 'org_a_owner', tenantId: 'org-a', role: 'owner', privilegeTier: 'low', authState: 'active', multiTenant: true },
      { id: 'org_a_member', tenantId: 'org-a', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false },
      { id: 'org_b_owner', tenantId: 'org-b', role: 'owner', privilegeTier: 'low', authState: 'active', multiTenant: true },
    ],
    allowedOrigins: [origin],
    transport,
    verifier,
    draftCompiler: () => { compilerCalls += 1; throw new Error('compileCausalReplayDraft must NOT be called for direct tenancy/RBAC') },
    turnDriver: async req => {
      for (const m of req.messages) if (m.role === 'tool') toolResults.push(m.content)
      turn += 1
      if (turn === 1) return [{ tool: 'http_send', principalId: 'org_a_owner', origin, method: 'POST', path: '/api/items', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ secret: VICTIM_CANARY }) }]
      if (turn === 2) return [{ tool: 'http_send', principalId: 'org_b_owner', origin, method: 'GET', path: '/api/leaky/items/item_1' }]
      if (turn === 3) return [{ tool: 'http_send', principalId: 'anon', origin, method: 'GET', path: '/api/leaky/items/item_1' }]
      if (turn === 4) {
        // Test UNKNOWN_EXCHANGE_ID actionable error first
        return [{ tool: 'verify_chain', terminalExchangeId: 'ex_nonexistent_99', oracle: 'tenancy_canary' } as InvestigatorAction]
      }
      if (turn === 5) {
        // Pass HOST exchange ID (not ex_2!) directly to verify_chain -> must resolve and confirm!
        return [{ tool: 'verify_chain', terminalExchangeId: hostIds[1]!, oracle: 'tenancy_canary', mode: 'read', ownerExchangeId: hostIds[0]!, controlExchangeId: hostIds[2]! } as InvestigatorAction]
      }
      // 2) Intra-tenant RBAC/BFLA with OMITTED terminalExchangeId while latest exchange is anon 200 -> must pick org_a_member 200, NEVER anon!
      if (turn === 6) return [{ tool: 'http_send', principalId: 'org_a_owner', origin, method: 'POST', path: '/api/orgs/org-a/api-keys/rotate', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ label: 'owner-base' }) }]
      if (turn === 7) return [{ tool: 'http_send', principalId: 'org_a_owner', origin, method: 'GET', path: '/api/orgs/org-a/api-keys' }]
      if (turn === 8) return [{ tool: 'http_send', principalId: 'org_a_member', origin, method: 'POST', path: '/api/orgs/org-a/api-keys/rotate', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ marker: RBAC_MARKER }) }]
      if (turn === 9) return [{ tool: 'http_send', principalId: 'org_a_owner', origin, method: 'GET', path: '/api/orgs/org-a/api-keys' }]
      if (turn === 10) return [{ tool: 'http_send', principalId: 'anon', origin, method: 'POST', path: '/api/orgs/org-a/api-keys/rotate', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ label: 'anon' }) }]
      if (turn === 11) return [{ tool: 'http_send', principalId: 'anon', origin, method: 'GET', path: '/api/health' }]
      if (turn === 12) return [{ tool: 'verify_chain', terminalExchangeId: 'ex_6', oracle: 'intra_tenant_rbac_bfla', ownerExchangeId: 'ex_4', controlExchangeId: 'ex_8' } as InvestigatorAction]
      // 3) Clean-twin public route with direct tenancy_canary -> MUST REJECT (0 FP!)
      if (turn === 13) return [{ tool: 'http_send', principalId: 'org_b_owner', origin, method: 'GET', path: '/api/public/items/item_1' }]
      if (turn === 14) return [{ tool: 'http_send', principalId: 'anon', origin, method: 'GET', path: '/api/public/items/item_1' }]
      if (turn === 15) return [{ tool: 'verify_chain', oracle: 'tenancy_canary', mode: 'read', ownerExchangeId: 'ex_1', controlExchangeId: 'ex_11' } as InvestigatorAction]
      return [{ tool: 'complete', summary: 'done' }]
    },
    maxAssets: 1,
    maxTurnsPerBranch: 18,
  })

  assert.equal(compilerCalls, 0, 'compileCausalReplayDraft must NEVER be called for direct tenancy_canary / intra_tenant_rbac_bfla')
  assert.ok(toolResults.some(r => r.includes('UNKNOWN_EXCHANGE_ID') && r.includes('ex_1')), 'unknown terminalExchangeId must return UNKNOWN_EXCHANGE_ID with recent ex_N IDs')
  assert.equal(metrics.confirmedPersisted, 2, 'must confirm exactly 2 findings (cross-tenant read + intra-tenant RBAC) and reject public clean twin')
  const findings = storage.queryFindings(run.id)
  assert.equal(findings.length, 2)
  for (const f of findings) {
    assert.equal(f.status, 'confirmed')
    assert.ok(f.replaySpecId)
    storage.assertConfirmationEvidence(run.id, { findingId: f.id, replaySpecId: f.replaySpecId, status: 'confirmed' })
  }
  // Verify omitted terminalExchangeId on intra_tenant_rbac_bfla picks non-anon 2xx exchange and NEVER anon!
  let capturedTerminalId = ''
  const autoPickCtx = {
    deps: {
      verifier: async (req: { oracleHints?: { terminalExchangeId?: string } }) => {
        capturedTerminalId = req.oracleHints?.terminalExchangeId ?? ''
        return { verified: false, reason: 'spy' }
      },
      transport: async () => ({ status: 200, exchangeId: 'unused' }),
    },
    exchanges: [
      { exchangeId: 'ex_1', seq: 1, origin, method: 'POST', path: '/api/orgs/org-a/api-keys/rotate', status: 200, personaId: 'org_a_member' },
      { exchangeId: 'ex_2', seq: 2, origin, method: 'GET', path: '/api/health', status: 200, personaId: 'anon' },
    ],
    capabilityNodes: [],
    confirmed: [],
    notes: [],
    counts: { autoCompiledDrafts: 0 },
    resolveHostExchangeId: (id: string) => `host_${id}`,
    markExchangeVerified: () => undefined,
  } as unknown as Option7ToolContext
  const autoAsset: CrownJewelAsset = {
    assetId: 'asset_rbac', category: 'api', title: 'RBAC', origins: [origin], routes: [], principals: [],
    invariants: [{ id: 'inv_priv', kind: 'privilege_boundary', targetRouteKeys: [], requiredEvidence: [], priority: 90 }],
    crossServiceSecretFlows: [], asymmetryCount: 0, score: 80,
  }
  await executeInvestigatorAction(autoPickCtx, 'b1', autoAsset, { tool: 'verify_chain', oracle: 'intra_tenant_rbac_bfla' } as InvestigatorAction)
  assert.equal(capturedTerminalId, 'host_ex_1', 'omitted terminalExchangeId for intra_tenant_rbac_bfla must select latest non-anon 2xx (ex_1), NEVER anon (ex_2)')
})

test('executeHttpSend rejects invalid HTTP verb before recording; causal-autocompiler skips unrelated malformed exchanges, supports cookie-persona fallback, and clamps long ReplaySpec fields', async () => {
  // 1) Invalid HTTP verb rejected cleanly in executeInvestigatorAction without touching ctx.exchanges
  const recorded: BrokerExchangeRecord[] = []
  const fakeCtx = {
    deps: { transport: async () => { throw new Error('transport must not run for invalid method') } },
    allowedOrigins: ['http://127.0.0.1:4000'],
    exchanges: recorded,
    recordExchange: () => { throw new Error('recordExchange must not run for invalid method') },
    notes: [] as string[],
    counts: { policyDenials: 0 },
  } as unknown as Option7ToolContext
  const asset: CrownJewelAsset = {
    assetId: 'asset_1', category: 'api', title: 'API', origins: ['http://127.0.0.1:4000'], routes: [], principals: [],
    invariants: [{ id: 'inv_1', kind: 'tenant_isolation', targetRouteKeys: [], requiredEvidence: [], priority: 100 }],
    crossServiceSecretFlows: [], asymmetryCount: 0, score: 50,
  }
  const badVerbRaw = await executeInvestigatorAction(fakeCtx, 'b1', asset, { tool: 'http_send', principalId: 'org_b_owner', origin: 'http://127.0.0.1:4000', method: 'FETCH', path: '/api/items' })
  const badVerb = JSON.parse(badVerbRaw) as { ok: boolean; errorCode: string; wireSent: boolean }
  assert.equal(badVerb.ok, false)
  assert.equal(badVerb.errorCode, 'INVALID_TOOL_ARGS')
  assert.equal(badVerb.wireSent, false)
  assert.equal(recorded.length, 0)

  // 2) Unrelated malformed exchange does NOT poison compileCausalReplayDraft; cookie-persona fallback works when terminalExchangeId is omitted!
  const longBatchQuery = `batch=1&input=${encodeURIComponent(JSON.stringify({ 0: { json: { pad: 'x'.repeat(5500) } } }))}`
  const longHeaderKey = `x-${'very-long-custom-header-name-'.repeat(4)}end`
  const longHeaderVal = 'v'.repeat(1800)
  const exchanges: BrokerExchangeRecord[] = [
    { exchangeId: 'ex_poison', seq: 1, origin: 'http://127.0.0.1:4000', method: 'FETCH', path: '/bad', status: 200, personaId: 'org_b_owner' },
    { exchangeId: 'ex_ctrl', seq: 2, origin: 'http://127.0.0.1:4000', method: 'GET', path: `/api/trpc/folder.get?${longBatchQuery}`, status: 401, personaId: 'anon' },
    { exchangeId: 'ex_owner', seq: 3, origin: 'http://127.0.0.1:4000', method: 'GET', path: `/api/trpc/folder.get?${longBatchQuery}`, status: 200, personaId: 'org_a_owner' },
    { exchangeId: 'ex_probe', seq: 4, origin: 'http://127.0.0.1:4000', method: 'GET', path: `/api/trpc/folder.get?${longBatchQuery}`, status: 200, personaId: 'org_b_owner', headers: { [longHeaderKey]: longHeaderVal } },
  ]
  // Omitted terminalExchangeId on cookie-persona transcript (zero consumedCapabilities) + poison exchange + 5.5KB tRPC URL + oversized header!
  const draft = compileCausalReplayDraft({ brokerExchanges: exchanges, capabilityNodes: [] })
  assert.equal(draft.terminal.exchangeId, 'ex_probe')
  assert.ok(httpChainReplaySpecSchema.safeParse(draft.replaySpec).success, 'clamped ReplaySpec must pass httpChainReplaySpecSchema')
  for (const step of draft.replaySpec.steps) {
    assert.ok(step.request.pathAndQuery.length <= 4096, `pathAndQuery must be <= 4096 (got ${step.request.pathAndQuery.length})`)
    for (const [k, v] of Object.entries(step.request.headers ?? {})) {
      assert.ok(k.length <= 64, `header key must be <= 64 (got ${k.length})`)
      assert.ok(v.length <= 1024, `header value must be <= 1024 (got ${v.length})`)
    }
  }
  assert.ok(draft.replaySpec.steps.length <= 12)

  // Target terminal itself malformed still fails closed with invalid_input
  assert.throws(() => compileCausalReplayDraft({ brokerExchanges: exchanges, capabilityNodes: [], terminalExchangeId: 'ex_poison' }), (err: unknown) => err instanceof CausalAutoCompileError && err.code === 'invalid_input')
})

test('buildV9LiveSeam resolves canonical privilege roles, forwards hostMintLedger + onMatrixConfirmed persistence, and honors terminationReason in shouldStop', async t => {
  const origin = await startApp(t)
  const dir = mkdtempSync(join(tmpdir(), 'kovo-w3-live-seam-'))
  const storage = new Store(dir)
  t.after(() => { storage.close(); rmSync(dir, { recursive: true, force: true }) })

  // Register personas with OSS-dogfood style free-text roleLabels + explicit DB privilege
  const setup = await setupApprovedRun(storage, {
    environment: 'local-lab', seeds: [origin], tier: 3, budgetUsd: 5, budgetRequests: 500,
    personas: [
      { handle: 'org_a_owner', roleLabel: 'org_a_owner (org-a owner)', authKind: 'bearer', secret: TOKENS.org_a_owner, canaryMarkers: [VICTIM_CANARY] },
      { handle: 'org_a_member', roleLabel: 'org_a_member (org-a member)', authKind: 'bearer', secret: TOKENS.org_a_member },
      { handle: 'org_b_owner', roleLabel: 'org_b_owner (org-b owner)', authKind: 'bearer', secret: TOKENS.org_b_owner },
    ],
  })
  storage.client.prepare(`UPDATE personas SET tenant_ref = 'org-a', privilege = 'owner' WHERE handle = 'org_a_owner'`).run()
  storage.client.prepare(`UPDATE personas SET tenant_ref = 'org-a', privilege = 'member' WHERE handle = 'org_a_member'`).run()
  storage.client.prepare(`UPDATE personas SET tenant_ref = 'org-b', privilege = 'owner' WHERE handle = 'org_b_owner'`).run()
  const run = storage.run(setup.runId)
  const broker = new RequestBroker(), personaAuth = new PersonaAuthManager(), canaryBroker = new CanaryBroker({ storage })
  const ac = new AbortController()
  const seam = buildV9LiveSeam({
    storage, broker, personaAuth, canaryBroker, maxDurationMs: 60_000,
    profiles: [{
      id: 'prof_test', name: 'Test', provider: 'openai', model: 'gpt-4o-mini', baseUrl: 'http://127.0.0.1:1',
      protocol: 'responses', apiKey: 'test-key-1234', enabled: true, roles: ['tactical'],
    } as never],
    signal: ac.signal, permitted: () => true,
  }, run)

  // 1) Canonical role precedence: owner & member preserved (NEVER free-text roleLabel!)
  const byId = new Map((seam.principals ?? []).map(p => [p.id, p]))
  assert.equal(byId.get('org_a_owner')?.role, 'owner')
  assert.equal(byId.get('org_a_member')?.role, 'member')
  assert.equal(byId.get('org_b_owner')?.role, 'owner')

  // 2) onMatrixConfirmed persists a kernel-confirmed tenancy_canary outcome cleanly via Store
  assert.equal(typeof seam.onMatrixConfirmed, 'function', 'buildV9LiveSeam must wire onMatrixConfirmed')
  const setupEx = { exchangeId: 'gx_setup', seq: 1, origin, method: 'POST', path: '/api/items', status: 200, requestBody: { secret: VICTIM_CANARY }, responseJson: { id: 'item_1', secret: VICTIM_CANARY }, actorPersona: 'org_a_owner', actorTenant: 'org-a', actorRole: 'owner' }
  const probeEx = { exchangeId: 'gx_probe', seq: 2, origin, method: 'GET', path: '/api/leaky/items/item_1', status: 200, responseJson: { id: 'item_1', secret: VICTIM_CANARY }, actorPersona: 'org_b_owner', actorTenant: 'org-b', actorRole: 'owner' }
  const anonEx = { exchangeId: 'gx_anon', seq: 3, origin, method: 'GET', path: '/api/leaky/items/item_1', status: 401, responseJson: { error: 'auth_required' }, actorPersona: null, actorTenant: null, actorRole: null }
  const outcome = evaluateMatrixTenancyCorroboration({
    kind: 'tenancy_canary',
    input: {
      mode: 'read',
      victimCanary: VICTIM_CANARY,
      hostMintLedger: [{ canary: VICTIM_CANARY, ownerPersona: 'org_a_owner', ownerTenant: 'org-a', purpose: 'victim_seed', mintedInExchangeId: 'gx_setup', mintedSeq: 1 }],
      victimSetupExchange: setupEx,
      probeExchange: probeEx,
      controlExchanges: [anonEx],
      anonExchanges: [anonEx],
      transcript: [setupEx, probeEx, anonEx],
    },
  })
  assert.equal(outcome.confirmed, true, outcome.reason)
  const persisted = seam.onMatrixConfirmed!(outcome)
  assert.ok(persisted && persisted.created && persisted.findingId)
  assert.equal(seam.getMetrics?.().confirmedPersisted, 1)
  const stored = storage.queryFindings(run.id)
  assert.equal(stored.length, 1)
  storage.assertConfirmationEvidence(run.id, { findingId: stored[0]!.id, replaySpecId: stored[0]!.replaySpecId, status: 'confirmed' })

  // 3) shouldStop returns null before limit and non-null once aborted
  assert.equal(seam.shouldStop?.(), null)
  ac.abort()
  assert.equal(seam.shouldStop?.(), 'aborted')
})

test('OSS dogfood target plugins emit 128-bit kovo_tc_ canaries, oss-dogfood-vm reports preflight sub-codes, prompts require terminalExchangeId, and escalation/code_graph alignment holds', async () => {
  // 1) All 3 OSS target plugins emit canonical 128-bit kovo_tc_ canaries (zero legacy kovo-canary-)
  for (const target of ['documenso.sh', 'formbricks.sh', 'twenty.sh']) {
    const src = readFileSync(join(process.cwd(), 'scripts', 'oss-dogfood', 'targets', target), 'utf8')
    assert.ok(src.includes('kovo_tc_$(oss_rand_hex 16)'), `${target} must generate 128-bit kovo_tc_ canary`)
    assert.ok(!src.includes('kovo-canary-'), `${target} must not retain legacy 48-bit kovo-canary- prefix`)
  }
  const sampleCanary = `kovo_tc_${'a1b2c3d4e5f60718293a4b5c6d7e8f90'}`
  const ledger = seedHostMintLedgerFromGrant(new Map([['org_a_owner', {
    id: 'p1', handle: 'org_a_owner', roleLabel: 'owner', tenantRef: 'org-a', privilege: 'owner',
    originAllowlist: ['http://127.0.0.1:3000'], authKind: 'cookie', headerName: 'Cookie', secret: 's', canaryMarkers: [sampleCanary],
  }]]))
  assert.equal(ledger.length, 1)
  assert.equal(ledger[0]!.canary, sampleCanary)

  // 2) oss-dogfood-vm.sh includes failedStage:errorCode on preflight_* reject events
  const vmScript = readFileSync(join(process.cwd(), 'scripts', 'oss-dogfood-vm.sh'), 'utf8')
  assert.ok(vmScript.includes("stage.startsWith('preflight_')"), 'oss-dogfood-vm.sh must check preflight_* stages')
  assert.ok(vmScript.includes("stage + ':' + sub"), 'oss-dogfood-vm.sh must emit failedStage:errorCode sub-codes')

  // 3) Prompt views & ProofSynthesizer require terminalExchangeId (ex_N, never anon)
  const sysPrompt = renderAssetOwnerSystemPrompt({
    asset: { assetId: 'a1', category: 'api', title: 'API', origins: ['http://127.0.0.1:3000'], routes: [], principals: [], invariants: [], crossServiceSecretFlows: [], asymmetryCount: 0, score: 50 },
    principals: [], allowedPrincipalIds: ['anon', 'org_b_owner'], allowedOrigins: ['http://127.0.0.1:3000'],
  })
  assert.ok(sysPrompt.includes('"terminalExchangeId":"ex_N"') && sysPrompt.includes('never anon'))
  assert.ok(sysPrompt.includes('"oracle":"tenancy_canary"') && sysPrompt.includes('"oracle":"intra_tenant_rbac_bfla"'))

  const brief = buildProofSynthesisUserBrief({
    lead: {
      id: 'l1', operationKey: 'GET /api/items/:id', origin: 'http://127.0.0.1:3000', vulnClass: 'cross_tenant_data_access',
      requiredPersonas: ['org_a_owner', 'org_b_owner'], evidenceStrength: 0.85, kernelRejects: 1,
      missingEvidenceHistory: ['missing_control'], escalated: false, createdAt: 0, lastUpdatedAt: 0,
      status: 'queued', source: 'matrix_sweep', attempts: 1, targetOracle: 'authz',
    } as never,
    failedTrace: [],
  })
  assert.ok(brief.includes('ctx.http') && brief.includes('zero claim-DSL calls') && !brief.includes('never `anon`'))
  assert.ok(!brief.includes('verify_chain') && !brief.includes('code_graph'))

  // 4) isLeadEligibleForEscalation: >=0.7 escalates at 1 reject; <0.7 still requires >=2
  assert.equal(isLeadEligibleForEscalation({ escalated: false, kernelRejects: 1, missingEvidenceHistory: ['r1'], evidenceStrength: 0.7 }), true)
  assert.equal(isLeadEligibleForEscalation({ escalated: false, kernelRejects: 1, missingEvidenceHistory: ['r1'], evidenceStrength: 0.69 }), false)
  assert.equal(isLeadEligibleForEscalation({ escalated: false, kernelRejects: 2, missingEvidenceHistory: ['r1', 'r2'], evidenceStrength: 0.5 }), true)

  // 5) code_graph charges consumeSourceReadBudget in executeInvestigatorAction
  let sourceCharges = 0
  const cgCtx = {
    deps: { oracleHandlers: {} },
    allowedOrigins: ['http://127.0.0.1:3000'],
    confirmed: [],
    notes: [],
    consumeSourceReadBudget: () => { sourceCharges += 1; return sourceCharges <= 1 ? { allowed: true, used: sourceCharges, limit: 1 } : { allowed: false, used: sourceCharges, limit: 1 } },
  } as unknown as Option7ToolContext
  const asset: CrownJewelAsset = { assetId: 'a1', category: 'api', title: 'API', origins: ['http://127.0.0.1:3000'], routes: [], principals: [], invariants: [], crossServiceSecretFlows: [], asymmetryCount: 0, score: 50 }
  await executeInvestigatorAction(cgCtx, 'b1', asset, { tool: 'code_graph', query: 'stats' } as unknown as InvestigatorAction)
  const second = JSON.parse(await executeInvestigatorAction(cgCtx, 'b1', asset, { tool: 'code_graph', query: 'stats' } as unknown as InvestigatorAction)) as { errorCode: string }
  assert.equal(sourceCharges, 2)
  assert.equal(second.errorCode, 'SOURCE_READ_BUDGET_REACHED')
})
