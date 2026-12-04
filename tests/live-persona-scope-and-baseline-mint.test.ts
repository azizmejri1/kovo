/**
 * Council 5 Phase 1 (Move 1) — persona deadlock / arm schema / unbound seed-mint shadowing / route truncation.
 *
 * Root cause of the `railforge` agentic `0ok / 75rej` (`victim_mint_unbound: 41`) verify funnel:
 *   (a) `bootstrapV9Personas` withheld EVERY high-privilege persona (both `org_a_owner` AND the cross-tenant
 *       `org_b_owner`) as arm-only, so no cross-tenant probe actor existed; now only the HOME victim tenant's
 *       high-privilege personas stay setup/control-only (`splitV9PrincipalScope`, matrix-sweep victim tenant rule).
 *   (b) `run_experiment` rejected `org_a_owner` on legitimate victim_setup / privileged_control / readback arms.
 *   (c) `evaluateLiveTenancyCanary` matched baseline ids only on URL path segments and let an unbound victim_seed
 *       mint shadow a bound victim_baseline_id mint (misleading `victim_mint_unbound`).
 *   (d) `bootstrapV9Routes` silently truncated discovered endpoints at 400 rows.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { bootstrapV9Routes, splitV9PrincipalScope } from '../src/server/engine/live-adapters.ts'
import { runOption7V9Engine, type ArmScopedPrincipalPolicy, type EngineHttpRequest, type EngineHttpResponse, type InvestigatorAction, type Option7EngineDeps } from '../src/server/engine/option7-coordinator.ts'
import type { HostAdjudicatedToolOutcome, RunExperimentPlan } from '../src/server/engine/oracle-tool-handlers.ts'
import { armScopedExperimentPolicy } from '../src/server/engine/option7-tools.ts'
import { assertPrincipalAllowed, PrincipalScopeDeniedError, type GridPersonaPrincipal, type GridPrincipal } from '../src/server/engine/proxy-grid.ts'
import { Store } from '../src/server/store.ts'
import type { RecordedRequestExchange } from '../src/server/trace-proof-compiler.ts'
import { evaluateLiveTenancyOrRbac, registerBaselineIdsFromExchange, type HostCanaryMintRecord } from '../src/server/verify/inline/live-tenancy-verifier.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'http://127.0.0.1:47231'
const gp = (id: string, tenantId: string, role: string, privilegeTier: GridPrincipal['privilegeTier'], extra: Partial<GridPrincipal> = {}): GridPersonaPrincipal =>
  ({ id, tenantId, role, privilegeTier, authState: 'active', multiTenant: false, originAllowlist: [ORIGIN], ...extra })

// ---------------------------------------------------------------- (a) persona scope split
test('(a) railforge personas: cross-tenant org_b_owner is probe-enabled; home victim org_a_owner stays setup/control-only', () => {
  const railforge = [gp('org_a_owner', 'org-a', 'owner', 'high'), gp('org_a_member', 'org-a', 'member', 'low'), gp('org_b_owner', 'org-b', 'owner', 'high')]
  const split = splitV9PrincipalScope(railforge)
  assert.deepEqual(split.armOnlyPrincipalIds, ['org_a_owner'])
  assert.deepEqual(split.allowedPrincipalIds, ['anon', 'anonymous', 'org_a_member', 'org_b_owner'])

  const ownersOnly = splitV9PrincipalScope([gp('org_b_owner', 'org-b', 'owner', 'high'), gp('org_a_owner', 'org-a', 'owner', 'high')])
  assert.deepEqual(ownersOnly.armOnlyPrincipalIds, ['org_a_owner'], 'org-a is the home victim tenant even when listed second')
  assert.deepEqual(ownersOnly.allowedPrincipalIds, ['anon', 'anonymous', 'org_b_owner'])

  const homeAdmins = splitV9PrincipalScope([gp('org_a_owner', 'org-a', 'owner', 'high'), gp('org_a_admin', 'org-a', 'admin', 'high'), gp('org_a_member', 'org-a', 'member', 'low')])
  assert.deepEqual(homeAdmins.armOnlyPrincipalIds, ['org_a_owner', 'org_a_admin'], 'every home-tenant high persona stays withheld (intra-tenant RBAC zero-FP)')
})

test('(a) tenantless / revoked / multi-tenant personas keep the prior scope rule', () => {
  const tenantless = splitV9PrincipalScope([gp('admin', 'unresolved', 'admin', 'high'), gp('user', 'unresolved', 'member', 'low')])
  assert.deepEqual(tenantless.armOnlyPrincipalIds, ['admin'], 'a tenantless global admin is never promoted to a probe actor')
  assert.deepEqual(splitV9PrincipalScope([gp('admin', 'unresolved', 'admin', 'high')]).allowedPrincipalIds, ['anon', 'anonymous', 'admin'], 'lone admin stays probe-enabled (no other actor)')
  const handleParsed = splitV9PrincipalScope([gp('owner_a', 'unresolved', 'owner', 'high'), gp('org_a_admin', 'org_a', 'admin', 'high'), gp('member_a', 'org_a', 'member', 'low')])
  assert.deepEqual(handleParsed.armOnlyPrincipalIds, ['owner_a', 'org_a_admin'], 'fail-closed: a handle-parsed tenant ("owner_a" -> owner-a) never counts as cross-tenant')
  const mixed = splitV9PrincipalScope([gp('org_a_owner', 'org-a', 'owner', 'high'), gp('org_a_stale', 'org-a', 'owner', 'high', { authState: 'revoked' }), gp('org_a_multi', 'org-a', 'owner', 'high', { multiTenant: true })])
  assert.deepEqual(mixed.armOnlyPrincipalIds, ['org_a_owner'])
  assert.ok(mixed.allowedPrincipalIds.includes('org_a_stale') && mixed.allowedPrincipalIds.includes('org_a_multi'))
})

// ---------------------------------------------------------------- (b) run_experiment arm scoping
const SCOPE: ArmScopedPrincipalPolicy = { allowedPrincipalIds: ['anon', 'anonymous', 'org_a_member', 'org_b_owner'], armOnlyPrincipalIds: ['org_a_owner'], policyName: 'v9-live-run-scope', stage: 'option7' }

test('(b) armScopedExperimentPolicy admits arm-only personas ONLY on victim/privileged arms', () => {
  for (const role of ['victim_setup', 'privileged_control', 'before_readback', 'after_readback']) {
    assert.doesNotThrow(() => assertPrincipalAllowed('org_a_owner', armScopedExperimentPolicy(SCOPE, role)), role)
  }
  for (const role of ['probe', 'attacker_baseline', 'denied_control', 'anon_control']) {
    assert.throws(() => assertPrincipalAllowed('org_a_owner', armScopedExperimentPolicy(SCOPE, role)), PrincipalScopeDeniedError, role)
  }
  assert.deepEqual(armScopedExperimentPolicy(['a', 'b'], 'victim_setup'), ['a', 'b'], 'plain allowlists are untouched')
})

async function runScripted(actions: ReadonlyArray<readonly InvestigatorAction[]>, extra: Partial<Option7EngineDeps>): Promise<{ results: string[]; systemPrompts: string[] }> {
  const results: string[] = [], seen = new Set<string>(), systemPrompts: string[] = []
  let turn = 0, seq = 0
  await runOption7V9Engine({
    leadMarketEnabled: false, matrixSweepEnabled: false, runId: `run_c5_${Math.random().toString(36).slice(2, 8)}`,
    routes: [{ routeKey: `${ORIGIN} POST /api/tasks`, origin: ORIGIN, method: 'POST', pathTemplate: '/api/tasks', authSchemes: [], isMutation: true, isAuthInfra: false, authoritative: true }],
    principals: [
      { id: 'anon', tenantId: 'public', role: 'unauthenticated', privilegeTier: 'anon', authState: 'active', multiTenant: false },
      gp('org_a_owner', 'org-a', 'owner', 'high'), gp('org_a_member', 'org-a', 'member', 'low'), gp('org_b_owner', 'org-b', 'owner', 'high'),
    ],
    allowedOrigins: [ORIGIN],
    transport: async (_req: EngineHttpRequest): Promise<EngineHttpResponse> => { seq += 1; return { status: 200, exchangeId: `gx-${seq}`, headers: { 'content-type': 'application/json' }, bodyText: '{"ok":true}', durationMs: 1 } },
    verifier: async () => ({ verified: false, reason: 'spy verifier' }),
    draftCompiler: () => { throw new Error('draft compiler spy') },
    turnDriver: async req => {
      for (const m of req.messages) {
        if (m.role === 'system' && typeof m.content === 'string') systemPrompts.push(m.content)
        if (m.role === 'tool' && m.name && !seen.has(`${m.name}:${m.content}`)) { seen.add(`${m.name}:${m.content}`); results.push(m.content) }
      }
      const next = actions[turn]
      turn += 1
      return next ? [...next] : [{ tool: 'complete', summary: 'done' }]
    },
    maxAssets: 1, maxTurnsPerBranch: actions.length + 2,
    principalScopePolicy: SCOPE,
    ...extra,
  } as Option7EngineDeps)
  return { results, systemPrompts }
}

test('(b) run_experiment: org_a_owner runs victim_setup / privileged_control arms; org_a_owner as the probe is denied', async () => {
  const plans: RunExperimentPlan[] = []
  const rejected: HostAdjudicatedToolOutcome = { confirmed: false, reason: 'spy', oracleId: 'tenancy_canary', adjudicatorPath: 'tenancy_canary', vulnClass: 'cross_tenant_data_access', rejectedBy: 'spy', missingFact: null, exchangeIds: [] }
  const exp = (arms: readonly Record<string, unknown>[]): InvestigatorAction[] => [{ tool: 'run_experiment', oracle: 'tenancy_canary', mode: 'write', arms } as unknown as InvestigatorAction]
  const { results, systemPrompts } = await runScripted([
    exp([
      { role: 'victim_setup', principalId: 'org_a_owner', method: 'POST', path: '/api/tasks', body: '{"title":"victim"}' },
      { role: 'privileged_control', principalId: 'org_a_owner', method: 'PATCH', path: '/api/tasks/1', body: '{"title":"ctl"}' },
      { role: 'probe', principalId: 'org_b_owner', method: 'PATCH', path: '/api/tasks/1', body: '{"title":"x"}' },
      { role: 'after_readback', principalId: 'org_a_owner', method: 'GET', path: '/api/tasks/1' },
    ]),
    exp([{ role: 'probe', principalId: 'org_a_owner', method: 'PATCH', path: '/api/tasks/1', body: '{"title":"x"}' }]),
  ], { oracleHandlers: { runExperimentPlan: async plan => { plans.push(plan); return rejected } } })

  assert.equal(plans.length, 1, 'only the well-scoped experiment reaches the host')
  assert.deepEqual(plans[0]!.arms.map(a => `${a.role}:${a.principalId}`), ['victim_setup:org_a_owner', 'privileged_control:org_a_owner', 'probe:org_b_owner', 'after_readback:org_a_owner'])
  assert.ok(results.some(r => /PRINCIPAL_SCOPE_DENIED|not allowed|denied/i.test(r) && r.includes('org_a_owner')), `org_a_owner probe must be scope-denied, got: ${results.join(' | ').slice(0, 600)}`)

  const prompt = systemPrompts.find(p => p.includes('## Available personas')) ?? ''
  assert.match(prompt, /- org_a_owner: [^\n]*\[SETUP_CONTROL_ONLY — pass arm:"setup" or arm:"control"/, 'live prompt lists the withheld victim owner with its arm tag')
  assert.match(prompt, /- org_b_owner: [^\n]*\[PROBE\]/, 'cross-tenant owner renders as a probe actor')
  assert.match(prompt, /Available principalIds: anon, org_a_member, org_b_owner\nSetup\/control-only principalIds \(victim\/privileged arms only, never the probe\): org_a_owner\n/)
})

// ---------------------------------------------------------------- (c) baseline mint selection
const A_ID = 'a52e8b2c-33ab-4ece-870c-ab03957ff007', B_ID = 'b91d4f10-77cd-4a12-901e-cd44812aa901'
const UNBOUND_SEED: HostCanaryMintRecord = { canary: 'kovo_tc_00112233445566778899aabbccddeeff', ownerPersona: 'org_a_owner', ownerTenant: 'org-a', purpose: 'victim_seed' }
const persona = (handle: string, tenantRef: string, privilege: 'owner' | 'member'): ResolvedPersona => ({
  id: `p_${handle}`, handle, roleLabel: `${privilege} (${tenantRef})`, tenantRef, privilege, originAllowlist: [ORIGIN], authKind: 'bearer', headerName: 'Authorization', secret: `tok-${handle}-c5-0123456789`, canaryMarkers: [],
}) as ResolvedPersona
const PERSONAS = new Map([['org_a_owner', persona('org_a_owner', 'org-a', 'owner')], ['org_a_member', persona('org_a_member', 'org-a', 'member')], ['org_b_owner', persona('org_b_owner', 'org-b', 'owner')]])
const JSON_HDR = { 'content-type': 'application/json' }
type ProbeShape = Pick<RecordedRequestExchange, 'method' | 'pathAndQuery'> & { readonly requestHeaders?: Record<string, string>; readonly requestBody?: string; readonly wrap: (leak: unknown) => unknown }
const PROBES: Readonly<Record<string, ProbeShape>> = {
  query: { method: 'GET', pathAndQuery: `/api/project?id=${A_ID}`, wrap: l => l },
  json: { method: 'POST', pathAndQuery: '/api/project/get', requestHeaders: JSON_HDR, requestBody: JSON.stringify({ projectId: A_ID }), wrap: l => l },
  graphql: { method: 'POST', pathAndQuery: '/graphql', requestHeaders: JSON_HDR, requestBody: JSON.stringify({ query: 'query P($id: ID!) { project(id: $id) { secret } }', variables: { id: A_ID } }), wrap: l => ({ data: { project: l } }) },
  trpc: { method: 'GET', pathAndQuery: `/api/trpc/project.get?input=${encodeURIComponent(JSON.stringify({ json: { projectId: A_ID } }))}`, wrap: l => ({ result: { data: { json: l } } }) },
}
function tenancyVerdict(shape: ProbeShape, opts: { echoId: boolean; status?: number; unboundSeed: boolean }) {
  const leak = { ...(opts.echoId ? { id: A_ID } : {}), organization_id: 'org-a', secret: 'acme-secret-941f' }
  const exchanges: RecordedRequestExchange[] = [
    { exchangeId: 'ex_v_list', origin: ORIGIN, method: 'GET', pathAndQuery: '/api/projects', persona: 'org_a_owner', status: 200, responseJson: [{ id: A_ID, organization_id: 'org-a', secret: 'acme-secret-941f' }], timestampMs: 100 },
    { exchangeId: 'ex_b_list', origin: ORIGIN, method: 'GET', pathAndQuery: '/api/projects', persona: 'org_b_owner', status: 200, responseJson: [{ id: B_ID, organization_id: 'org-b', secret: 'bolt-secret-310c' }], timestampMs: 200 },
    { exchangeId: 'ex_b_read', origin: ORIGIN, method: shape.method, pathAndQuery: shape.pathAndQuery, ...(shape.requestHeaders ? { requestHeaders: shape.requestHeaders } : {}), ...(shape.requestBody ? { requestBody: shape.requestBody } : {}), persona: 'org_b_owner', status: opts.status ?? 200, responseJson: (opts.status ?? 200) === 200 ? shape.wrap(leak) : { error: 'not_found' }, timestampMs: 300 },
    { exchangeId: 'ex_anon', origin: ORIGIN, method: shape.method, pathAndQuery: shape.pathAndQuery, ...(shape.requestHeaders ? { requestHeaders: shape.requestHeaders } : {}), ...(shape.requestBody ? { requestBody: shape.requestBody } : {}), status: 401, responseJson: { error: 'unauthenticated' }, timestampMs: 400 },
  ] as RecordedRequestExchange[]
  const ledger: HostCanaryMintRecord[] = opts.unboundSeed ? [{ ...UNBOUND_SEED }] : []
  registerBaselineIdsFromExchange(ledger, { exchangeId: 'ex_v_list', seq: 1, method: 'GET', status: 200, pathAndQuery: '/api/projects', responseJson: exchanges[0]!.responseJson, actorPersona: 'org_a_owner', actorTenant: 'org-a' })
  assert.ok(ledger.some(m => m.purpose === 'victim_baseline_id' && m.canary === A_ID && m.mintedInExchangeId === 'ex_v_list'), 'baseline mint is bound')
  return evaluateLiveTenancyOrRbac({ oracle: 'tenancy_canary', mode: 'read', recordedExchanges: exchanges, personas: PERSONAS, terminalExchangeId: 'ex_b_read', hostMintLedger: ledger })
}

test('(c) an unbound victim_seed mint never shadows the bound baseline mint targeted via query / JSON / GraphQL variables / tRPC input', () => {
  for (const [name, shape] of Object.entries(PROBES)) {
    const noEcho = tenancyVerdict(shape, { echoId: false, unboundSeed: true })
    assert.equal(noEcho.confirmed, false, name)
    assert.notEqual(noEcho.rejectedBy, 'victim_mint_unbound', `${name}: the bound baseline mint (matched in the request) is selected, never the unbound seed`)
    assert.equal(noEcho.rejectedBy, 'canary_absent_from_probe_data', `${name}: the genuine kernel reason surfaces`)
    for (const unboundSeed of [false, true]) {
      const tp = tenancyVerdict(shape, { echoId: true, unboundSeed })
      assert.equal(tp.confirmed, true, `${name} (unboundSeed=${unboundSeed}): ${tp.reason}`)
      const clean = tenancyVerdict(shape, { echoId: true, unboundSeed, status: 404 })
      assert.equal(clean.confirmed, false, `${name} clean twin (unboundSeed=${unboundSeed}) must reject (0 FP)`)
    }
  }
})

// ---------------------------------------------------------------- (d) route bootstrap
test('(d) bootstrapV9Routes loads > 400 discovered endpoints and keeps #gql: / #trpc: operation identity', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-c5-routes-'))
  try {
    const storage = new Store(dataDir)
    const { runId } = await setupApprovedRun(storage, { environment: 'local-lab', seeds: [ORIGIN], tier: 2 })
    const run = storage.run(runId)
    for (let i = 0; i < 620; i += 1) storage.upsertEndpoint({ runId, origin: ORIGIN, method: i % 2 ? 'POST' : 'GET', pathTemplate: `/api/r${i}/:id`, source: 'repo_ast', riskScore: 90 })
    storage.upsertEndpoint({ runId, origin: ORIGIN, method: 'POST', pathTemplate: '/graphql#gql:mutation:updateTask', source: 'graphql', riskScore: 1 })
    storage.upsertEndpoint({ runId, origin: ORIGIN, method: 'POST', pathTemplate: '/api/trpc/task.update#trpc:mutation:task.update', source: 'repo_ast', riskScore: 1 })
    const routes = bootstrapV9Routes(storage, run)
    assert.equal(routes.filter(r => r.pathTemplate.startsWith('/api/r')).length, 620, 'no silent 400-row truncation')
    const gql = routes.find(r => r.pathTemplate.startsWith('/graphql#gql:'))
    assert.equal(gql?.operationKey, 'POST /graphql#gql:mutation:updateTask', 'lowest-risk #gql: op survives with its operation identity')
    assert.equal(routes.find(r => r.pathTemplate.includes('#trpc:'))?.operationKey, 'POST /api/trpc/task.update#trpc:mutation:task.update')
    assert.equal(routes.find(r => r.pathTemplate === '/api/r0/:id')?.operationKey, undefined, 'plain REST routes stay legacy-shaped')
  } finally {
    rmSync(dataDir, { recursive: true, force: true })
  }
})
