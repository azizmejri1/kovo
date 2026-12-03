/**
 * V10 Recall Accelerator — Confirmed-Endpoint Dedup & Unconfirmed-Anomalies Digest.
 *
 * Verifies:
 *   1. Run-scoped `ConfirmedEndpointLedger` normalization (UUID/numeric/`:param`/known-route
 *      templates, protocol `#gql:`/`#next-action:` op suffixes, multi-origin isolation) and
 *      fail-closed vulnClass/oracle compatibility (same authz family dedups; distinct class
 *      like `sqli` vs `bola` and distinct pathTemplate like `PATCH /membership` vs
 *      `PATCH /memberships/:id/role` are NEVER suppressed).
 *   2. Duplicate `verify_chain` calls on an already-confirmed endpoint+oracle short-circuit
 *      BEFORE `structuralVerifyRejects`, BEFORE `verifier`, and BEFORE auto-choreography HTTP
 *      calls, returning `{ verified: true, alreadyConfirmed: true, findingId, message }` with
 *      zero duplicate findings.
 *   3. Compact (`<= 600` char) confirmed-vs-remaining digest injected at kickoff after
 *      `matrix_sweep` and updated ephemerally on rolling turns whenever new findings confirm,
 *      keeping the `system` prompt byte-identical (prefix cache preserved).
 *   4. Cross-source tracking (`matrix_sweep`, `verify_chain`, `submit_verify_script`) and
 *      strict per-run isolation (zero module-level leaks between runs).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  ConfirmedEndpointLedger,
  formatAlreadyConfirmedVerifyResponse,
  matchConfirmedForVerifyChain,
  renderConfirmedStatusDigest,
} from '../src/server/v9/confirmed-endpoint-ledger.ts'
import {
  runOption7V9Engine,
  type EngineHttpRequest,
  type EngineHttpResponse,
  type InvestigatorAction,
  type Option7EngineDeps,
  type Option7TurnRequest,
} from '../src/server/v9/option7-coordinator.ts'
import type { GridPrincipal, GridRoute } from '../src/server/v9/proxy-grid.ts'
import type { VerifyChainPreflightRejectEvent, VerifyChainPreflightSink } from '../src/server/verify/inline/live-tenancy-verifier.ts'

const ORIGIN = 'http://127.0.0.1:4666'
const ORIGIN_B = 'http://127.0.0.1:4667'

const RAILFORGE_ROUTES: readonly GridRoute[] = [
  { routeKey: `${ORIGIN} GET /projects/:id`, origin: ORIGIN, method: 'GET', pathTemplate: '/projects/:id', authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true },
  { routeKey: `${ORIGIN} PATCH /membership`, origin: ORIGIN, method: 'PATCH', pathTemplate: '/membership', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
  { routeKey: `${ORIGIN} PATCH /memberships/:id/role`, origin: ORIGIN, method: 'PATCH', pathTemplate: '/memberships/:id/role', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
  { routeKey: `${ORIGIN} POST /tasks`, origin: ORIGIN, method: 'POST', pathTemplate: '/tasks', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
]

const PRINCIPALS: readonly GridPrincipal[] = [
  { id: 'org_a_owner', tenantId: 'org-a', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: false },
  { id: 'org_a_member', tenantId: 'org-a', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false },
  { id: 'org_b_owner', tenantId: 'org-b', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: false },
  { id: 'anon', tenantId: 'public', role: 'anon', privilegeTier: 'low', authState: 'active', multiTenant: false },
]

const systemOf = (req: Option7TurnRequest): string => req.messages.find(m => m.role === 'system')?.content ?? ''
const allTextOf = (req: Option7TurnRequest): string => req.messages.map(m => m.content).join('\n')

test('1: ConfirmedEndpointLedger normalizes route templates, respects distinct pathTemplates/classes/ops/origins', () => {
  const ledger = new ConfirmedEndpointLedger()
  ledger.setKnownRoutes(RAILFORGE_ROUTES)

  const e1 = ledger.record({
    findingId: 'f_proj', origin: ORIGIN, method: 'GET', path: '/projects/proj_alpha_1',
    oracleId: 'tenancy_canary', vulnClass: 'idor', invariantKind: 'tenant_isolation', source: 'matrix_sweep',
  })
  const e2 = ledger.record({
    findingId: 'f_mem', origin: ORIGIN, method: 'PATCH', path: '/membership',
    oracleId: 'intra_tenant_rbac_bfla', vulnClass: 'mass_assignment', invariantKind: 'privilege_boundary', source: 'matrix_sweep',
  })
  assert.equal(e1.pathTemplate, '/projects/:id')
  assert.equal(e2.pathTemplate, '/membership')
  assert.equal(ledger.size, 2)

  // Same route template with different concrete ID matches tenancy_canary + implicit authz
  assert.equal(matchConfirmedForVerifyChain(ledger, { origin: ORIGIN, method: 'GET', path: '/projects/proj_beta_9', oracle: 'tenancy_canary' })?.findingId, 'f_proj')
  assert.equal(matchConfirmedForVerifyChain(ledger, { origin: ORIGIN, method: 'GET', path: '/projects/12345', resolvedInvariant: 'tenant_isolation' })?.findingId, 'f_proj')

  // Same PATCH /membership matches intra_tenant_rbac_bfla, privilege_boundary, and implicit authz
  assert.equal(matchConfirmedForVerifyChain(ledger, { origin: ORIGIN, method: 'PATCH', path: '/membership', oracle: 'intra_tenant_rbac_bfla' })?.findingId, 'f_mem')
  assert.equal(matchConfirmedForVerifyChain(ledger, { origin: ORIGIN, method: 'PATCH', path: '/membership', invariant: 'privilege_boundary' })?.findingId, 'f_mem')
  assert.equal(matchConfirmedForVerifyChain(ledger, { origin: ORIGIN, method: 'PATCH', path: '/membership', resolvedInvariant: 'privilege_boundary' })?.findingId, 'f_mem')

  // Distinct pathTemplate PATCH /memberships/:id/role MUST NOT be suppressed by PATCH /membership
  assert.equal(matchConfirmedForVerifyChain(ledger, { origin: ORIGIN, method: 'PATCH', path: '/memberships/mem_a_2/role', oracle: 'intra_tenant_rbac_bfla' }), undefined)
  assert.equal(matchConfirmedForVerifyChain(ledger, { origin: ORIGIN, method: 'POST', path: '/tasks', oracle: 'tenancy_canary' }), undefined)

  // Distinct vulnClass on same endpoint MUST NOT be suppressed: sqli confirmed -> bola / tenancy_canary allowed!
  ledger.record({ findingId: 'f_sqli', origin: ORIGIN, method: 'GET', path: '/foo', vulnClass: 'sqli', source: 'submit_verify_script' })
  assert.equal(matchConfirmedForVerifyChain(ledger, { origin: ORIGIN, method: 'GET', path: '/foo', oracle: 'tenancy_canary' }), undefined)
  assert.equal(matchConfirmedForVerifyChain(ledger, { origin: ORIGIN, method: 'GET', path: '/foo', resolvedInvariant: 'tenant_isolation' }), undefined)
  // Explicit different oracle on same endpoint also stays allowed (tenancy vs rbac, race vs authz)
  assert.equal(matchConfirmedForVerifyChain(ledger, { origin: ORIGIN, method: 'GET', path: '/projects/proj_alpha_1', oracle: 'intra_tenant_rbac_bfla' }), undefined)
  assert.equal(matchConfirmedForVerifyChain(ledger, { origin: ORIGIN, method: 'PATCH', path: '/membership', isRaceBurst: true }), undefined)

  // Protocol-multiplexed GraphQL ops stay isolated by `#gql:...` suffix
  ledger.record({ findingId: 'f_gql_q', origin: ORIGIN, method: 'POST', path: '/graphql', operationKey: 'POST /graphql#gql:query:getProject', oracleId: 'tenancy_canary', vulnClass: 'idor', source: 'matrix_sweep' })
  assert.equal(matchConfirmedForVerifyChain(ledger, { origin: ORIGIN, method: 'POST', path: '/graphql', operationKey: 'POST /graphql#gql:query:getProject', oracle: 'tenancy_canary' })?.findingId, 'f_gql_q')
  assert.equal(matchConfirmedForVerifyChain(ledger, { origin: ORIGIN, method: 'POST', path: '/graphql', operationKey: 'POST /graphql#gql:mutation:updateRole', oracle: 'tenancy_canary' }), undefined)

  // Multi-origin isolation
  assert.equal(matchConfirmedForVerifyChain(ledger, { origin: ORIGIN_B, method: 'PATCH', path: '/membership', oracle: 'intra_tenant_rbac_bfla' }), undefined)

  // Exact formatted response shape
  const formatted = JSON.parse(formatAlreadyConfirmedVerifyResponse(e2)) as Record<string, unknown>
  assert.equal(formatted.verified, true)
  assert.equal(formatted.alreadyConfirmed, true)
  assert.equal(formatted.findingId, 'f_mem')
  assert.equal(
    formatted.message,
    'ALREADY CONFIRMED on PATCH /membership (mass_assignment). Do NOT re-verify this endpoint — immediately pivot to remaining unconfirmed endpoints/anomalies.',
  )
})

test('2: renderConfirmedStatusDigest is empty when nothing confirmed/queued, filters confirmed leads, and enforces <= 600 chars', () => {
  const emptyLedger = new ConfirmedEndpointLedger()
  assert.equal(renderConfirmedStatusDigest({ ledger: emptyLedger }), '')

  const ledger = new ConfirmedEndpointLedger()
  ledger.setKnownRoutes(RAILFORGE_ROUTES)
  ledger.record({ findingId: 'f1', origin: ORIGIN, method: 'GET', path: '/projects/proj_a_1', oracleId: 'tenancy_canary', vulnClass: 'idor', source: 'matrix_sweep' })
  ledger.record({ findingId: 'f2', origin: ORIGIN, method: 'PATCH', path: '/membership', oracleId: 'intra_tenant_rbac_bfla', vulnClass: 'mass_assignment', source: 'matrix_sweep' })

  const digest = renderConfirmedStatusDigest({
    ledger,
    matrixRemainingLeads: [
      { origin: ORIGIN, method: 'PATCH', pathTemplate: '/membership', operationKey: 'PATCH /membership', vulnClass: 'bfla', targetOracle: 'authz' },
      { origin: ORIGIN, method: 'PATCH', pathTemplate: '/memberships/:id/role', operationKey: 'PATCH /memberships/:id/role', vulnClass: 'bfla', targetOracle: 'authz' },
      { origin: ORIGIN, method: 'POST', pathTemplate: '/tasks', operationKey: 'POST /tasks', vulnClass: 'cross_tenant_data_access', targetOracle: 'authz' },
    ],
  })
  assert.ok(digest.length > 0 && digest.length <= 600, `digest must be <= 600 chars, got ${digest.length}`)
  assert.ok(digest.includes('Already confirmed (DO NOT re-probe or re-verify): [GET /projects/:id (idor), PATCH /membership (mass_assignment)]'), digest)
  assert.ok(digest.includes('Remaining unconfirmed leads/anomalies (PRIORITIZE THESE): [PATCH /memberships/:id/role (bfla), POST /tasks (cross_tenant_data_access)]'), digest)

  // Stress test: 20 confirmed + 20 remaining leads MUST stay strictly <= 600 chars
  const big = new ConfirmedEndpointLedger()
  const manyLeads = []
  for (let i = 0; i < 20; i += 1) {
    big.record({ findingId: `fc_${i}`, origin: ORIGIN, method: 'PATCH', path: `/api/v1/workspaces/${i}/memberships/settings_${i}`, vulnClass: 'mass_assignment', source: 'matrix_sweep' })
    manyLeads.push({ origin: ORIGIN, method: 'POST', pathTemplate: `/api/v1/organizations/:id/pipelines/trigger_${i}`, vulnClass: 'cross_tenant_data_access', targetOracle: 'authz' as const })
  }
  const bigDigest = renderConfirmedStatusDigest({ ledger: big, matrixRemainingLeads: manyLeads })
  assert.ok(bigDigest.length <= 600, `big digest exceeded 600 chars: ${bigDigest.length}`)
  assert.ok(bigDigest.includes('more]'), `expected bounded +N more truncation: ${bigDigest}`)
})

test('3: runOption7V9Engine short-circuits duplicate verify_chain after matrix_sweep without verifier/auto-choreo/rejects, and allows distinct endpoints', async () => {
  // Real-ish matrix_sweep transport where PATCH /membership is vulnerable to intra-tenant role mass assignment,
  // while PATCH /memberships/:id/role and POST /tasks remain unconfirmed leads for the LLM investigator.
  const roleByPersona = new Map<string, string>([['org_a_owner', 'owner'], ['org_a_member', 'member']])
  const httpCalls: Array<{ method: string; path: string; principalId?: string; phase: 'matrix' | 'llm' }> = []
  let phase: 'matrix' | 'llm' = 'matrix'
  let exSeq = 0

  const transport = async (req: EngineHttpRequest): Promise<EngineHttpResponse> => {
    httpCalls.push({ method: req.method, path: req.path, ...(req.principalId ? { principalId: req.principalId } : {}), phase })
    const exchangeId = `host_ex_${++exSeq}`
    const p = req.principalId ?? 'anon'
    if (req.path === '/membership') {
      if (p === 'anon') return { status: 401, exchangeId, bodyText: '{"error":"unauth"}' }
      if (p === 'org_b_owner') return { status: 403, exchangeId, bodyText: '{"error":"wrong_org"}' }
      if (req.method === 'GET') return { status: 200, exchangeId, bodyText: JSON.stringify({ id: 'mem_a_2', role: roleByPersona.get(p) ?? 'member' }) }
      if (req.method === 'PATCH') {
        try {
          const parsed = JSON.parse(req.body ?? '{}') as { role?: string }
          if (typeof parsed.role === 'string') roleByPersona.set(p, parsed.role)
        } catch { /* ignore */ }
        return { status: 200, exchangeId, bodyText: JSON.stringify({ id: 'mem_a_2', role: roleByPersona.get(p) ?? 'member' }), stateMutated: true }
      }
    }
    if (req.path.startsWith('/memberships/') && req.path.endsWith('/role')) {
      if (p === 'anon') return { status: 401, exchangeId, bodyText: '{"error":"unauth"}' }
      if (p === 'org_b_owner') return { status: 403, exchangeId, bodyText: '{"error":"wrong_org"}' }
      return { status: 200, exchangeId, bodyText: JSON.stringify({ id: 'mem_a_2', role: 'admin' }), stateMutated: true }
    }
    if (req.path === '/tasks') {
      if (p === 'anon') return { status: 401, exchangeId, bodyText: '{"error":"unauth"}' }
      return { status: 201, exchangeId, bodyText: '{"id":"task_1"}' }
    }
    return { status: 404, exchangeId, bodyText: '{"error":"not_found"}' }
  }

  const verifiedPaths: string[] = []
  const preflightRejects: VerifyChainPreflightRejectEvent[] = []
  const verifierFn: Option7EngineDeps['verifier'] & VerifyChainPreflightSink = Object.assign(
    async (req: Parameters<Option7EngineDeps['verifier']>[0]) => {
      verifiedPaths.push(`${req.draft.terminal.method} ${req.draft.terminal.path}`)
      if (req.draft.terminal.path.includes('/memberships/')) {
        return { verified: true, reason: 'confirmed intra-tenant RBAC on PATCH /memberships/:id/role', evidence: { vulnClass: 'bfla' } }
      }
      return { verified: false, reason: 'missing_privileged_control: honest privileged control required' }
    },
    { onPreflightReject: (ev: VerifyChainPreflightRejectEvent) => { preflightRejects.push(ev) } },
  )

  const matrixConfirmedIds: string[] = []
  const turnRequests: Option7TurnRequest[] = []
  const verifyOutputs: Array<Record<string, unknown>> = []
  let llmMembershipHttpBeforeVerify = 0
  let llmMembershipHttpAfterDupVerify = 0

  const result = await runOption7V9Engine({
    runId: 'run_v10_confirmed_dedup_matrix',
    routes: RAILFORGE_ROUTES,
    principals: PRINCIPALS,
    allowedOrigins: [ORIGIN],
    assetConcurrency: 1,
    maxAssets: 1,
    maxTurnsPerBranch: 8,
    leadMarketEnabled: false,
    matrixSweepEnabled: true,
    policyLeads: [
      {
        id: 'pl_1', language: 'typescript', resource: 'membership', file: 'routes/membership.ts', line: 10,
        enclosingSymbol: 'patchMembership', operationHint: 'PATCH /membership', routeHint: 'PATCH /membership',
        requiredRoles: ['owner'], guardedSiblings: [], confidence: 'high', reason: 'role_defining_mutation',
        rolePremise: { kind: 'whitebox_guard_premise', resource: 'membership', operationHint: 'PATCH /membership', requiredRoles: ['owner'], file: 'routes/membership.ts', line: 10, evidenceSummary: 'role write without owner check' },
      },
      {
        id: 'pl_2', language: 'typescript', resource: 'memberships', file: 'routes/memberships.ts', line: 22,
        enclosingSymbol: 'patchMemberRole', operationHint: 'PATCH /memberships/:id/role', routeHint: 'PATCH /memberships/:id/role',
        requiredRoles: ['owner'], guardedSiblings: [], confidence: 'high', reason: 'role_defining_mutation',
        rolePremise: { kind: 'whitebox_guard_premise', resource: 'memberships', operationHint: 'PATCH /memberships/:id/role', requiredRoles: ['owner'], file: 'routes/memberships.ts', line: 22, evidenceSummary: 'member role write without owner check' },
      },
    ],
    onMatrixConfirmed: outcome => {
      const findingId = `mxs_persisted_${matrixConfirmedIds.length + 1}`
      matrixConfirmedIds.push(`${findingId}:${outcome.method} ${outcome.path}`)
      return { findingId, created: true }
    },
    transport,
    verifier: verifierFn,
    onTurn: rec => {
      for (const e of rec.entries) {
        if (e.tool === 'verify_chain') {
          try { verifyOutputs.push(JSON.parse(e.result) as Record<string, unknown>) } catch { /* ignore */ }
        }
      }
    },
    turnDriver: async req => {
      phase = 'llm'
      turnRequests.push(req)
      if (req.turn === 1) {
        return [{ tool: 'http_send', principalId: 'org_a_member', origin: ORIGIN, method: 'PATCH', path: '/membership', body: '{"role":"owner"}' } as InvestigatorAction]
      }
      if (req.turn === 2) {
        llmMembershipHttpBeforeVerify = httpCalls.filter(c => c.phase === 'llm').length
        // Repeat duplicate verify_chain 3 times on already-confirmed PATCH /membership (both explicit oracle and implicit)
        return [
          { tool: 'verify_chain', terminalExchangeId: 'ex_1', oracle: 'intra_tenant_rbac_bfla' } as InvestigatorAction,
          { tool: 'verify_chain', terminalExchangeId: 'ex_1', oracle: 'intra_tenant_rbac_bfla' } as InvestigatorAction,
          { tool: 'verify_chain', terminalExchangeId: 'ex_1' } as InvestigatorAction,
        ]
      }
      if (req.turn === 3) {
        llmMembershipHttpAfterDupVerify = httpCalls.filter(c => c.phase === 'llm').length
        // Now probe the DIFFERENT unconfirmed endpoint PATCH /memberships/mem_a_2/role
        return [{ tool: 'http_send', principalId: 'org_a_member', origin: ORIGIN, method: 'PATCH', path: '/memberships/mem_a_2/role', body: '{"role":"admin"}' } as InvestigatorAction]
      }
      if (req.turn === 4) {
        return [{ tool: 'verify_chain', terminalExchangeId: 'ex_2', oracle: 'intra_tenant_rbac_bfla' } as InvestigatorAction]
      }
      return [{ tool: 'complete', summary: 'verified remaining endpoint' }]
    },
  })

  // Matrix sweep confirmed PATCH /membership upfront
  assert.ok(matrixConfirmedIds.some(s => s.includes('PATCH /membership')), `expected matrix_sweep to confirm PATCH /membership, got ${JSON.stringify(matrixConfirmedIds)}`)

  // Turn 1 kickoff prompt includes compact <=600-char digest with confirmed PATCH /membership and unconfirmed PATCH /memberships/:id/role
  assert.ok(turnRequests.length >= 5, `expected >= 5 turns, got ${turnRequests.length}`)
  const turn1Text = allTextOf(turnRequests[0]!)
  assert.ok(turn1Text.includes('Already confirmed (DO NOT re-probe or re-verify):'), `turn 1 missing confirmed digest: ${turn1Text.slice(0, 400)}`)
  assert.ok(turn1Text.includes('PATCH /membership'), 'turn 1 digest must list confirmed PATCH /membership')
  assert.ok(turn1Text.includes('Remaining unconfirmed leads/anomalies (PRIORITIZE THESE):'), 'turn 1 missing remaining leads section')
  assert.ok(turn1Text.includes('PATCH /memberships/:id/role'), 'turn 1 digest must prioritize PATCH /memberships/:id/role')

  // System prompt stays byte-identical across every turn (provider prefix cache preserved!)
  for (const tr of turnRequests) {
    assert.equal(systemOf(tr), systemOf(turnRequests[0]!), 'system prompt must stay byte-identical across turns')
  }

  // All 3 duplicate verify_chain calls on PATCH /membership short-circuited cleanly!
  assert.equal(verifyOutputs.length, 4, `expected 4 verify_chain outputs (3 deduped + 1 new), got ${verifyOutputs.length}`)
  for (let i = 0; i < 3; i += 1) {
    assert.equal(verifyOutputs[i]!.verified, true)
    assert.equal(verifyOutputs[i]!.alreadyConfirmed, true)
    assert.equal(verifyOutputs[i]!.findingId, 'mxs_persisted_1')
    assert.ok(String(verifyOutputs[i]!.message).includes('ALREADY CONFIRMED on PATCH /membership'), String(verifyOutputs[i]!.message))
  }
  // Zero auto-choreography HTTP calls and zero verifier calls and zero preflight rejects on PATCH /membership!
  assert.equal(llmMembershipHttpAfterDupVerify, llmMembershipHttpBeforeVerify, 'duplicate verify_chain must trigger 0 auto-choreography HTTP calls')
  assert.equal(preflightRejects.length, 0, `expected 0 preflight rejects, got ${JSON.stringify(preflightRejects)}`)
  assert.deepEqual(verifiedPaths, ['PATCH /memberships/mem_a_2/role'], 'verifier must run ONLY for unconfirmed PATCH /memberships/:id/role, never for already-confirmed PATCH /membership')

  // 4th verify_chain confirmed the distinct endpoint PATCH /memberships/:id/role
  assert.equal(verifyOutputs[3]!.verified, true)
  assert.equal(verifyOutputs[3]!.alreadyConfirmed, undefined)
  assert.equal(result.confirmedFindings.filter(f => f.terminal.path === '/membership').length, 1, 'must NOT create duplicate findings for PATCH /membership')
  assert.equal(result.confirmedFindings.filter(f => f.terminal.path.includes('/memberships/')).length, 1, 'must confirm distinct PATCH /memberships/:id/role')

  // Turn 5 rolling update reflects BOTH confirmed endpoints and removes PATCH /memberships/:id/role from Remaining!
  const turn5LastUser = [...turnRequests[4]!.messages].reverse().find(m => m.role === 'user')?.content ?? ''
  assert.ok(turn5LastUser.includes('PATCH /membership') && turn5LastUser.includes('PATCH /memberships/:id/role'), `turn 5 rolling digest should list both confirmed endpoints: ${turn5LastUser}`)
  const remIdx = turn5LastUser.indexOf('Remaining unconfirmed leads/anomalies')
  assert.ok(remIdx >= 0 && !turn5LastUser.slice(remIdx).includes('/memberships/:id/role'), `confirmed endpoint must be removed from Remaining: ${turn5LastUser}`)
})

test('4: submit_verify_script sqli allows subsequent bola verify_chain on same endpoint; repeat verify_chain dedups; runs are strictly isolated', async () => {
  const routes: GridRoute[] = [
    { routeKey: `${ORIGIN} GET /items/:id`, origin: ORIGIN, method: 'GET', pathTemplate: '/items/:id', authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true },
  ]
  const runOnce = async (runId: string) => {
    let verifierCalls = 0
    const verifyOuts: Array<Record<string, unknown>> = []
    const res = await runOption7V9Engine({
      runId,
      routes,
      principals: PRINCIPALS,
      allowedOrigins: [ORIGIN],
      assetConcurrency: 1,
      maxAssets: 1,
      maxTurnsPerBranch: 6,
      leadMarketEnabled: false,
      matrixSweepEnabled: false,
      oracleHandlers: {
        submitVerifyScript: async () => ({
          confirmed: true, reason: 'sqli confirmed via script', findingId: `${runId}_sqli`,
          origin: ORIGIN, method: 'GET', path: '/items/42', vulnClass: 'sqli',
        }),
      },
      transport: async req => ({ status: 200, exchangeId: `h_${req.path}`, bodyText: '{"item":"secret"}' }),
      verifier: async () => {
        verifierCalls += 1
        return { verified: true, reason: 'confirmed cross-tenant read', evidence: { vulnClass: 'idor' } }
      },
      onTurn: rec => {
        for (const e of rec.entries) if (e.tool === 'verify_chain') verifyOuts.push(JSON.parse(e.result) as Record<string, unknown>)
      },
      turnDriver: async req => {
        if (req.turn === 1) {
          return [{
            tool: 'submit_verify_script',
            script: "export default async function (ctx) { const ch = ctx.chain('sqli', 'sqli'); await ch.prove({ control: { status: 200 }, terminalExchange: { status: 200 }, claimedImpact: 'sqli' }); return ctx.result({ title: 'sqli' }); }",
            vulnClass: 'sqli',
          } as InvestigatorAction]
        }
        if (req.turn === 2) {
          return [
            { tool: 'http_send', principalId: 'org_b_owner', origin: ORIGIN, method: 'GET', path: '/items/42' } as InvestigatorAction,
            { tool: 'http_send', principalId: 'org_b_owner', origin: ORIGIN, method: 'GET', path: '/items/99' } as InvestigatorAction,
          ]
        }
        if (req.turn === 3) {
          // Different class (tenancy_canary / bola) on GET /items/42 after sqli MUST be allowed!
          return [{ tool: 'verify_chain', terminalExchangeId: 'ex_1', oracle: 'tenancy_canary' } as InvestigatorAction]
        }
        if (req.turn === 4) {
          // Duplicate tenancy_canary on GET /items/99 (same /items/:id!) MUST short-circuit!
          return [{ tool: 'verify_chain', terminalExchangeId: 'ex_2', oracle: 'tenancy_canary' } as InvestigatorAction]
        }
        return [{ tool: 'complete', summary: 'done' }]
      },
    })
    return { res, verifierCalls, verifyOuts }
  }

  const r1 = await runOnce('run_iso_1')
  assert.equal(r1.verifierCalls, 1, 'bola verify_chain after sqli must run once, then dedup on /items/99')
  assert.equal(r1.verifyOuts.length, 2)
  assert.equal(r1.verifyOuts[0]!.verified, true)
  assert.equal(r1.verifyOuts[0]!.alreadyConfirmed, undefined)
  assert.equal(r1.verifyOuts[1]!.verified, true)
  assert.equal(r1.verifyOuts[1]!.alreadyConfirmed, true)
  assert.equal(r1.res.confirmedFindings.length, 2, '1 sqli + 1 idor, zero duplicate idor')

  // Second independent run MUST NOT inherit Run 1's confirmed set (zero module-level state leak!)
  const r2 = await runOnce('run_iso_2')
  assert.equal(r2.verifierCalls, 1, 'second run must start with an empty run-scoped confirmed ledger')
  assert.equal(r2.verifyOuts[0]!.alreadyConfirmed, undefined)
  assert.equal(r2.verifyOuts[1]!.alreadyConfirmed, true)
})

test('5: causal-chain verify_chain (no oracle / omitted terminalExchangeId) records and short-circuits repeats without burning autoCompiledDrafts or verifier calls', async () => {
  const causalOrigin = 'https://railforge.example.test'
  const routes: GridRoute[] = [
    { routeKey: `${causalOrigin} PATCH /membership`, origin: causalOrigin, method: 'PATCH', pathTemplate: '/membership', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
  ]
  let verifierCalls = 0
  const verifyOuts: Array<Record<string, unknown>> = []
  const res = await runOption7V9Engine({
    runId: 'run_v10_causal_dedup',
    routes,
    principals: PRINCIPALS,
    allowedOrigins: [causalOrigin],
    assetConcurrency: 1,
    maxAssets: 1,
    maxTurnsPerBranch: 6,
    leadMarketEnabled: false,
    matrixSweepEnabled: false,
    transport: async req => ({
      status: req.principalId === 'anon' ? 401 : 200,
      exchangeId: `h_${req.principalId}_${req.path}`,
      bodyText: req.principalId === 'anon' ? '{"error":"unauth"}' : '{"role":"owner"}',
      stateMutated: req.principalId !== 'anon',
    }),
    verifier: async () => {
      verifierCalls += 1
      return { verified: true, reason: 'causal chain confirmed privilege escalation', evidence: { vulnClass: 'bfla' } }
    },
    onTurn: rec => {
      for (const e of rec.entries) if (e.tool === 'verify_chain') verifyOuts.push(JSON.parse(e.result) as Record<string, unknown>)
    },
    turnDriver: async req => {
      if (req.turn === 1) {
        return [
          { tool: 'http_send', principalId: 'anon', origin: causalOrigin, method: 'PATCH', path: '/membership', body: '{"role":"owner"}' } as InvestigatorAction,
          { tool: 'http_send', principalId: 'org_a_member', origin: causalOrigin, method: 'PATCH', path: '/membership', body: '{"role":"owner"}' } as InvestigatorAction,
        ]
      }
      if (req.turn === 2) return [{ tool: 'verify_chain', terminalExchangeId: 'ex_2' } as InvestigatorAction]
      if (req.turn === 3) {
        // Repeat BOTH with omitted terminalExchangeId (alreadyCompiled path) AND explicit oracle (alreadyDirect path)
        return [
          { tool: 'verify_chain' } as InvestigatorAction,
          { tool: 'verify_chain', terminalExchangeId: 'ex_2', oracle: 'intra_tenant_rbac_bfla' } as InvestigatorAction,
        ]
      }
      return [{ tool: 'complete', summary: 'done' }]
    },
  })

  assert.equal(verifierCalls, 1, 'verifier must run once for initial causal verify_chain and 0 times for repeats')
  assert.equal(res.autoCompiledDrafts, 1, 'short-circuited duplicate verify_chain must not increment autoCompiledDrafts')
  assert.equal(res.confirmedFindings.length, 1, 'must not create duplicate confirmed findings')
  assert.equal(verifyOuts.length, 3)
  assert.equal(verifyOuts[0]!.verified, true)
  assert.equal(verifyOuts[0]!.alreadyConfirmed, undefined)
  assert.equal(verifyOuts[1]!.verified, true)
  assert.equal(verifyOuts[1]!.alreadyConfirmed, true)
  assert.equal(verifyOuts[2]!.verified, true)
  assert.equal(verifyOuts[2]!.alreadyConfirmed, true)
})

