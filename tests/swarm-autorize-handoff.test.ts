/**
 * `$0` Autorize -> swarm handoff over the production composition root (hermetic loopback, scripted model, `$0` LLM):
 *
 *   RunSession (composeRun + openRunSession) -> Plane-1 `RunGraph.capturedWireVault` (Phase-0-style harvested frames)
 *   -> shared pre-swarm stage (`runSessionPreSwarmStage`: Autorize replay + kernel confirm, matrix sweep) BEFORE the swarm
 *   -> `buildV9LiveSeam(session, { preSwarm })`:
 *        - REPL `ExploreRpcServer` over the run vault: `ctx.captured({ anomalyOnly })` lists the dossier's template,
 *          `ctx.replay()` re-sends it host-side (`autorize.repl.template_replays`), `ctx.trpc` frames SuperJSON + the
 *          persona's observed tenant header from captured wire alone;
 *        - engine: every unconfirmed dossier is a Tier-0 `autorize/<transport>/<op>` unit claimed BEFORE route modules
 *          (`autorize.handoff.tier0_units_scheduled`), its brief carries the structured replay arms, and the frozen Turn-1
 *          environment context carries the SuperJSON transformer, per-persona tenant headers and `autorize_anomalies`.
 *   Clean twin: zero dossiers -> zero Tier-0 units (0 FP).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { getAppRuntime } from '../src/server/app-runtime.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import {
  AUTORIZE_HANDOFF_TIER0_UNITS,
  planAutorizeWorkUnits,
} from '../src/server/engine/autorize-handoff.ts'
import { buildV9LiveSeam, maybeRunV9Option7Engine } from '../src/server/engine/index.ts'
import { PersonaObjectLedger } from '../src/server/engine/persona-object-ledger.ts'
import type { Option7TurnRequest } from '../src/server/engine/option7-types.ts'
import { resolveRunCapturedWireVault } from '../src/server/engine/run-world-state.ts'
import { runSandboxScript } from '../src/server/engine/sandbox-repl.ts'
import { runSessionPreSwarmStage } from '../src/server/orchestration/run-session-pre-swarm.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { privateModelProfiles, saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import type { RecordedRequestExchange } from '../src/server/verify/compiler/trace-proof-compiler-types.ts'
import { AUTORIZE_REPL_TEMPLATE_REPLAYS } from '../src/server/verify/rpc/explore-rpc-captured.ts'
import { openLiveTestSession } from './helpers/live-run-graph.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

type TwinMode = 'vulnerable' | 'clean'
interface Actor {
  readonly id: string
  readonly tenant: string
  readonly team: string
  readonly role: 'owner' | 'member'
}

const TOKENS: Readonly<Record<string, string>> = {
  org_a_owner: `tok-az-a-owner-${randomUUID().slice(0, 8)}`,
  org_a_member: `tok-az-a-member-${randomUUID().slice(0, 8)}`,
  org_b_owner: `tok-az-b-owner-${randomUUID().slice(0, 8)}`,
}
const ACTORS: Readonly<Record<string, Actor>> = {
  [TOKENS.org_a_owner!]: { id: 'org_a_owner', tenant: 'org-a', team: 'team-a1', role: 'owner' },
  [TOKENS.org_a_member!]: { id: 'org_a_member', tenant: 'org-a', team: 'team-a1', role: 'member' },
  [TOKENS.org_b_owner!]: { id: 'org_b_owner', tenant: 'org-b', team: 'team-b1', role: 'owner' },
}
const TRPC_INPUT = encodeURIComponent(JSON.stringify({ json: { teamId: 41 } }))

function send(res: ServerResponse, status: number, body: unknown): void {
  const text = JSON.stringify(body)
  res.writeHead(status, {
    'content-type': 'application/json',
    'content-length': Buffer.byteLength(text),
  })
  res.end(text)
}

/**
 * Loopback SaaS twin: an intra-tenant privileged admin read (vulnerable: members read the owner-only settings) and a
 * tenant-scoped, owner-only tRPC v11 + SuperJSON query that requires the caller's own `x-team-id` header.
 */
async function startTwin(
  t: test.TestContext,
  mode: TwinMode,
): Promise<{ origin: string; trpcCalls: string[] }> {
  const trpcCalls: string[] = []
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const url = new URL(req.url ?? '/', 'http://x')
    const auth = String(req.headers.authorization ?? '')
    const actor = auth.startsWith('Bearer ') ? (ACTORS[auth.slice(7).trim()] ?? null) : null
    if (!actor) return send(res, 401, { error: 'unauthenticated' })
    if (req.method === 'GET' && url.pathname === '/api/admin/audit-settings') {
      if (mode === 'clean' && actor.role !== 'owner')
        return send(res, 403, { error: 'owner_required' })
      return send(res, 200, {
        tenant: actor.tenant,
        retentionDays: 365,
        webhookSigningMode: 'strict',
        auditSinkId: `sink-${actor.tenant}-01`,
      })
    }
    if (req.method === 'GET' && url.pathname === '/api/trpc/team.get') {
      const team = String(req.headers['x-team-id'] ?? '')
      let input: unknown = null
      try {
        input = JSON.parse(url.searchParams.get('input') ?? 'null')
      } catch {
        input = null
      }
      const enveloped = input !== null && typeof input === 'object' && 'json' in input
      trpcCalls.push(`${actor.id} team=${team || 'none'} superjson=${enveloped}`)
      if (!enveloped) return send(res, 400, { error: 'expected superjson envelope' })
      if (team !== actor.team) return send(res, 403, { error: 'team_mismatch' })
      if (actor.role !== 'owner') return send(res, 403, { error: 'owner_required' })
      return send(res, 200, {
        result: {
          data: { json: { team, members: 3, tenant: actor.tenant }, meta: { values: {} } },
        },
      })
    }
    return send(res, 404, { error: 'not_found' })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  return { origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, trpcCalls }
}

/** Env overrides restored after the test (local-lab loopback + scripted local model profile). */
function applyEnv(t: test.TestContext, vars: Record<string, string>): void {
  const prev = Object.fromEntries(Object.keys(vars).map(k => [k, process.env[k]]))
  Object.assign(process.env, vars)
  t.after(() => {
    for (const [k, v] of Object.entries(prev)) {
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
    }
  })
}

async function openTwinSession(t: test.TestContext, mode: TwinMode) {
  const dataDir = mkdtempSync(join(tmpdir(), `kovo-az-handoff-${mode}-`))
  applyEnv(t, {
    KOVO_DATA_DIR: dataDir,
    KOVO_ALLOW_LOCAL_LAB: '1',
    KOVO_ALLOW_LOCAL_MODEL: '1',
    KOVO_SCA_TRIVY: 'off',
  })
  const twin = await startTwin(t, mode)
  const storage = new Store(dataDir)
  // The scripted model never dials this endpoint; the profile only satisfies the seam's model-required gate.
  await saveModelProfile(
    {
      name: 'Autorize-Handoff-Scripted',
      endpoint: 'http://127.0.0.1:9/v1',
      model: 'kovo-scripted',
      protocol: 'responses',
      key: `sk-az-${randomUUID().replace(/-/g, '')}`,
      priority: 100,
      enabled: true,
      contextWindow: 128_000,
      maxTokens: 4096,
      thinkingLevel: 'medium',
      roleAffinity: 'tactical',
      inputCostPerMtok: 0,
      cachedInputCostPerMtok: 0,
      outputCostPerMtok: 0,
    },
    storage,
    { skipConnectionCheck: true },
  )
  const { runId } = await setupApprovedRun(storage, {
    environment: 'local-lab',
    seeds: [twin.origin],
    tier: 3,
    budgetUsd: 5,
    budgetRequests: 800,
    maxRpsPerOrigin: 100,
    personas: [
      {
        handle: 'org_a_owner',
        roleLabel: 'owner',
        tenantRef: 'org-a',
        authKind: 'bearer',
        secret: TOKENS.org_a_owner!,
      },
      {
        handle: 'org_a_member',
        roleLabel: 'member',
        tenantRef: 'org-a',
        authKind: 'bearer',
        secret: TOKENS.org_a_member!,
      },
      {
        handle: 'org_b_owner',
        roleLabel: 'owner',
        tenantRef: 'org-b',
        authKind: 'bearer',
        secret: TOKENS.org_b_owner!,
      },
    ],
    goal: 'Autorize -> swarm handoff wiring',
  })
  for (const pathTemplate of ['/api/admin/audit-settings', '/api/trpc/team.get'])
    storage.upsertEndpoint({
      runId,
      origin: twin.origin,
      method: 'GET',
      pathTemplate,
      source: 'openapi',
    })
  storage.updateRun(runId, { status: 'running', phase: 'threat_model' })

  // Phase-0 ScopedBrowser harvest stand-in: owner-session frames land on the run's Plane-1 vault BEFORE composeRun.
  const vault = resolveRunCapturedWireVault(runId)
  const harvest = async (persona: string, path: string, headers: Record<string, string> = {}) => {
    const res = await fetch(`${twin.origin}${path}`, {
      headers: {
        accept: 'application/json',
        authorization: `Bearer ${TOKENS[persona]}`,
        ...headers,
      },
    })
    vault.record({
      origin: twin.origin,
      method: 'GET',
      path,
      requestHeaders: { accept: 'application/json', ...headers },
      responseStatus: res.status,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: await res.text(),
      personaLabel: persona,
    })
  }
  await harvest('org_a_owner', '/api/admin/audit-settings')
  await harvest('org_a_owner', `/api/trpc/team.get?input=${TRPC_INPUT}`, { 'x-team-id': 'team-a1' })
  await harvest('org_b_owner', `/api/trpc/team.get?input=${TRPC_INPUT}`, { 'x-team-id': 'team-b1' })

  const runtime = getAppRuntime({ dataDir, store: storage })
  const abort = new AbortController()
  const broker = new RequestBroker({
    storage,
    canaryBroker: runtime.canaryBroker,
    resolve: async () => [{ address: '127.0.0.1', family: 4 }],
  })
  const session = openLiveTestSession(
    {
      storage,
      broker,
      personaAuth: new PersonaAuthManager(),
      canaryBroker: runtime.canaryBroker,
      maxDurationMs: 60_000,
      profiles: privateModelProfiles(storage),
      signal: abort.signal,
      permitted: () => true,
    },
    storage.run(runId),
  )
  t.after(async () => {
    abort.abort()
    await session.dispose().catch(() => undefined)
    disposeRunScope(runId)
    await runtime.dispose().catch(() => undefined)
    storage.close()
    rmSync(dataDir, { recursive: true, force: true })
  })
  return { twin, storage, runId, session }
}

const eventKinds = (storage: Store, runId: string, kind: string): Array<Record<string, unknown>> =>
  (
    storage.client
      .prepare('SELECT detail FROM events WHERE run_id = ? AND kind = ? ORDER BY id')
      .all(runId, kind) as Array<{
      detail: string | null
    }>
  ).map(r => (r.detail ? (JSON.parse(r.detail) as Record<string, unknown>) : {}))

test('RunSession -> vault -> $0 Autorize -> Tier-0 autorize units + frozen Turn-1 knowledge + live ctx.captured/ctx.replay', async t => {
  const { twin, storage, runId, session } = await openTwinSession(t, 'vulnerable')

  // 1. Shared pre-swarm stage (agentic order): Autorize finishes BEFORE the swarm, its dossiers freeze on the session.
  const executed: RecordedRequestExchange[] = []
  const preSwarm = await runSessionPreSwarmStage(session, executed, {
    reserveForInvestigator: true,
  })
  const autorizeDone = eventKinds(storage, runId, 'autorize.pre_swarm.completed')
  assert.equal(autorizeDone.length, 1, 'Autorize ran exactly once, before the swarm')
  assert.ok(Number(autorizeDone[0]!.framesConsidered) >= 1, 'replayed the Plane-1 harvested frames')
  const dossier = preSwarm.handoff.autorizeDossiers.find(d =>
    d.operationKey.includes('/api/admin/audit-settings'),
  )
  assert.ok(
    dossier,
    `privileged-read dossier: ${preSwarm.handoff.autorizeDossiers.map(d => `${d.kind}:${d.status}`).join(',')}`,
  )
  assert.equal(dossier.kind, 'ANOMALY_INTRA_TENANT_RBAC')
  assert.equal(dossier.status, 'unpremised_dossier', 'no host role premise: never force-confirmed')
  assert.equal(dossier.rejectedBy, 'missing_role_restriction_premise')
  assert.ok(
    dossier.armExchangeIds.probe && dossier.armExchangeIds.anon,
    'structured replay arms are host exchange ids',
  )
  assert.ok(executed.length > 0, 'pre-swarm exchanges close coverage with the swarm')
  // Cross-tenant swap probes the stage sent (recorded into the run vault) never re-attribute a victim tenant header.
  const headersOf = (p: string) =>
    session.personaLedger.listTenantHeaders(p).map(h => `${h.headerName}=${h.value}`)
  assert.deepEqual(headersOf('org_a_owner'), ['x-team-id=team-a1'])
  assert.deepEqual(headersOf('org_b_owner'), ['x-team-id=team-b1'])

  // 2. Live seam over the SAME session: vault + handoff ride into the engine and the REPL.
  const seam = buildV9LiveSeam(session, { preSwarm: preSwarm.handoff, executed })
  assert.equal(seam.capturedWireVault, session.graph.capturedWireVault)
  assert.equal(seam.preSwarm, preSwarm.handoff)
  const pool = seam.swarmRuntime?.sandboxReplPool
  assert.ok(pool, 'local-lab seam leases a REPL pool')
  t.after(() => pool.close())
  const out = await runSandboxScript(
    pool,
    {
      code: `async (ctx) => {
        const listed = await ctx.captured({ anomalyOnly: true })
        const tpl = listed.templates[0]
        const replay = await ctx.replay(tpl.captureId, { persona: 'org_a_member' })
        const trpc = await ctx.trpc('org_b_owner', 'team.get', { teamId: 7 })
        return { total: listed.total, captureId: tpl.captureId, op: tpl.operationKey, diff: tpl.diffClass,
          replay: { status: replay.status, id: replay.exchangeId }, trpc: { status: trpc.status } }
      }`,
    },
    AbortSignal.timeout(15_000),
  )
  assert.equal(out.ok, true, out.error ?? out.stderr)
  const r = out.result as {
    total: number
    captureId: string
    op: string
    diff: string
    replay: { status: number; id: string }
    trpc: { status: number }
  }
  assert.equal(
    r.total,
    1,
    `ctx.captured({ anomalyOnly }) lists exactly the unconfirmed dossier template: ${JSON.stringify(r)}`,
  )
  assert.equal(r.captureId, dossier.captureId)
  assert.equal(r.diff, dossier.kind)
  assert.equal(
    r.replay.status,
    200,
    'ctx.replay re-sends the captured template as the attacker persona',
  )
  assert.ok(r.replay.id, 'replay returns a host exchange id')
  assert.equal(
    r.trpc.status,
    200,
    'ctx.trpc framed SuperJSON + the observed tenant header from captured wire alone',
  )
  assert.ok(
    twin.trpcCalls.includes('org_b_owner team=team-b1 superjson=true'),
    twin.trpcCalls.join(' | '),
  )
  assert.ok(
    session.graph.trace.get(AUTORIZE_REPL_TEMPLATE_REPLAYS) > 0,
    'autorize.repl.template_replays > 0',
  )

  // 3. Engine: Tier-0 `autorize/*` unit first, structured brief, frozen environment context.
  const requests: Option7TurnRequest[] = []
  const ran = await maybeRunV9Option7Engine(
    {
      ...seam,
      v9TurnDriver: async req => {
        requests.push(req)
        return [{ tool: 'complete', summary: 'done' }]
      },
    },
    { id: runId },
  )
  assert.equal(ran, true)
  assert.ok(
    session.graph.trace.get(AUTORIZE_HANDOFF_TIER0_UNITS) > 0,
    'autorize.handoff.tier0_units_scheduled > 0',
  )
  const scheduled = eventKinds(storage, runId, AUTORIZE_HANDOFF_TIER0_UNITS)
  assert.equal(scheduled.length, 1)
  assert.deepEqual(scheduled[0]!.byTransport, { [dossier.transport]: 1 })
  const texts = requests.map(q => JSON.stringify(q.messages))
  const autorizeTurn = texts.find(s => s.includes('Tier-0 Autorize anomaly'))
  assert.ok(autorizeTurn, `a hunter claimed the Tier-0 unit (${requests.length} turn(s))`)
  for (const field of [
    `templateId=${dossier.captureId}`,
    `probeExchangeId=${dossier.armExchangeIds.probe}`,
    `anonExchangeId=${dossier.armExchangeIds.anon}`,
    'ownerExchangeId=',
    'attackerBaselineExchangeId=',
    'missingForKernel=missing_role_restriction_premise',
  ])
    assert.ok(autorizeTurn.includes(field), `brief carries ${field}`)
  for (const knowledge of [
    'tRPC transformer: superjson',
    'org_a_owner: x-team-id=team-a1',
    'org_b_owner: x-team-id=team-b1',
    `captureId=${dossier.captureId}`,
  ])
    assert.ok(
      autorizeTurn.includes(knowledge),
      `frozen Turn-1 environment context carries ${knowledge}`,
    )
})

test('clean twin: zero Autorize dossiers -> zero Tier-0 units (0 FP)', async t => {
  const { session } = await openTwinSession(t, 'clean')
  const preSwarm = await runSessionPreSwarmStage(session, [], { reserveForInvestigator: true })
  assert.equal(preSwarm.handoff.confirmed.length, 0, 'clean twin: 0 confirmed')
  assert.equal(preSwarm.handoff.autorizeDossiers.filter(d => d.status !== 'rejected').length, 0)
  assert.deepEqual(
    planAutorizeWorkUnits(session.approvedOrigins, preSwarm.handoff.autorizeDossiers),
    [],
  )
})

test('tenant-header ledger: a swapped victim value recorded under the attacker persona is never attributed to it', () => {
  const ledger = new PersonaObjectLedger()
  ledger.registerPrincipals([
    {
      id: 'org_a_owner',
      tenantId: 'org-a',
      role: 'owner',
      privilegeTier: 'high',
      authState: 'active',
      multiTenant: false,
    },
    {
      id: 'org_a_member',
      tenantId: 'org-a',
      role: 'member',
      privilegeTier: 'low',
      authState: 'active',
      multiTenant: false,
    },
    {
      id: 'org_b_owner',
      tenantId: 'org-b',
      role: 'owner',
      privilegeTier: 'high',
      authState: 'active',
      multiTenant: false,
    },
  ])
  const frame = (persona: string, team: string) =>
    ({
      persona,
      origin: 'http://127.0.0.1:1',
      method: 'GET',
      pathAndQuery: '/api/x',
      status: 403,
      requestHeaders: { 'x-team-id': team },
    }) as unknown as Parameters<PersonaObjectLedger['ingestCapturedFrame']>[0]
  ledger.ingestCapturedFrame(frame('org_a_owner', 'team-a1'))
  ledger.ingestCapturedFrame(frame('org_b_owner', 'team-b1'))
  ledger.ingestCapturedFrame(frame('org_b_owner', 'team-a1')) // cross-tenant swap probe
  ledger.ingestCapturedFrame(frame('org_a_owner', 'team-b1')) // reverse swap probe
  ledger.ingestCapturedFrame(frame('org_a_member', 'team-a1')) // same tenant: legitimately shared
  const of = (p: string) => ledger.listTenantHeaders(p).map(h => h.value)
  assert.deepEqual(of('org_a_owner'), ['team-a1'])
  assert.deepEqual(of('org_b_owner'), ['team-b1'])
  assert.deepEqual(of('org_a_member'), ['team-a1'])
})
