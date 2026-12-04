/**
 * Council Option C — Move 1a: GraphQL negative-cache poisoning, hidden turn/fork micro-caps, and the
 * `ctx.canary.mint` tenancy mode.
 *
 *   1. Structural / control-less `verify_chain` dedup keys use the decoded logical operation (GraphQL
 *      `operationName`, Next-Action id, JSON-RPC method), so two rejects on `OpA` at `POST /graphql` never
 *      block `OpB` on the same URL. Glue/preflight misses are never negatively cached.
 *   2. Glue/preflight rejects never record a `PERMANENTLY NON-QUALIFYING` endpoint veto.
 *   3. `computeV9MaxTurnsPerBranch` passes the operator budget through unclamped, and `ContextForkManager`
 *      admits more than 8 concurrently active branches.
 *   4. `ctx.canary.mint({ purpose: 'victim_seed' | 'attacker_mutation' })` routes to the host
 *      `mint_tenancy_canary` op (real `kovo_tc_` ledger mint), never to the OOB SSRF listener.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { CompiledReplayDraft } from '../src/server/engine/causal-autocompiler.ts'
import {
  checkVerifyChainLedgerShortCircuit, ConfirmedEndpointLedger, isGlueOrPreflightVerifyReject,
} from '../src/server/engine/confirmed-endpoint-ledger.ts'
import { computeV9MaxTurnsPerBranch } from '../src/server/engine/live-adapters.ts'
import { runOption7V9Engine, type InvestigatorAction } from '../src/server/engine/option7-coordinator.ts'
import {
  checkControlLessVerifyCap, checkStructuralVerifyRejectCap, controlLessVerifyKey, createVerifyDedupLedger,
  MAX_CONTROLLESS_ATTACKER_PROVENANCE_RETRIES, MAX_IDENTICAL_STRUCTURAL_VERIFY_REJECTS, recordControlLessVerifyRejection,
  recordStructuralVerifyReject, structuralVerifyKey,
} from '../src/server/engine/probing-helpers.ts'
import { TENANCY_CANARY_RPC_OP, withReproducerPrimitives } from '../src/server/verify/script/plain-reproducer-shim.ts'
import { readVerifySdkFiles } from '../src/server/runtime/sandbox/worker-backend.ts'
import { prepareVerifyScript } from '../src/server/verify/script/verify-runner.ts'
import { VERIFY_RPC_CONTEXT_NAME, VERIFY_RPC_SOCKET_NAME, VERIFY_RPC_TOKEN_NAME } from '../src/server/verify/rpc/verify-rpc.ts'
import { runVerifyScript } from '../worker/bridge.ts'

const API = 'https://api.example.test'

function graphqlDraft(operationName: string, personaId?: string): CompiledReplayDraft {
  const hop = { hopId: 'step_1', exchangeId: `ex_${operationName}`, seq: 1, origin: API, method: 'POST', path: '/graphql', status: 200, ...(personaId ? { personaId } : {}), consumedCapabilities: [], mintedCapabilities: [], derivations: [] }
  return {
    replaySpec: { steps: [{ id: 'step_1', role: 'probe', description: 'probe', request: { origin: API, method: 'POST', pathAndQuery: '/graphql', headers: { 'content-type': 'application/json' }, jsonBody: { operationName, query: `query ${operationName} { ${operationName === 'OpA' ? 'projects' : 'invoices'} { id } }` }, followRedirects: false } }] },
    causalEdges: [], hops: [hop],
    terminal: { exchangeId: hop.exchangeId, origin: API, method: 'POST', path: '/graphql', status: 200, resourceFamily: '/graphql', impactTier: 'read_disclosure', forced: false, candidateRanking: [], readbacks: {} },
    control: { source: 'synthesized', request: { origin: API, method: 'POST', path: '/graphql' }, expectedStatus: [401, 403] },
    kovoVerifySnippet: '',
    diagnostics: { maxDepth: 1, cycleBreaks: [], depthTruncations: [], prunedExchangeCount: 0, prunedExchangeIds: [], redactedSecretCount: 0, droppedCredentialHeaders: [] },
  } as unknown as CompiledReplayDraft
}

const STRUCTURAL_REASON = 'Hop "step_1" target route "/[redacted:cap:hop_step_1:cap_1_a1b2c3]" disagrees with signed exchange "gx-0a1b2c3d4e" path "/graphql".'

test('1a: two structural rejects on GraphQL OpA at POST /graphql never block OpB on the same URL', () => {
  const opA = graphqlDraft('OpA'), opB = graphqlDraft('OpB')
  assert.notEqual(structuralVerifyKey(opA), structuralVerifyKey(opB), 'per-operation structural key')
  assert.ok(structuralVerifyKey(opA).includes('#gql:query:projects'), structuralVerifyKey(opA))
  const ledger = createVerifyDedupLedger()
  for (let i = 0; i < MAX_IDENTICAL_STRUCTURAL_VERIFY_REJECTS; i += 1) {
    const cap = checkStructuralVerifyRejectCap(ledger, opA)
    assert.equal(cap.blocked, false)
    if (!cap.blocked) recordStructuralVerifyReject(ledger, cap.key, STRUCTURAL_REASON)
  }
  assert.equal(checkStructuralVerifyRejectCap(ledger, opA).blocked, true, 'OpA itself is capped after identical rejects')
  assert.equal(checkStructuralVerifyRejectCap(ledger, opB).blocked, false, 'OpB on the same POST /graphql stays open')
  assert.equal(checkStructuralVerifyRejectCap(ledger, opA, { oracle: 'tenancy_canary' }).blocked, false, 'a different oracle/obligation scope is a distinct key')
})

test('1b: control-less cap is per decoded operation, and glue/preflight misses never count toward it', () => {
  const opA = graphqlDraft('OpA'), opB = graphqlDraft('OpB')
  assert.notEqual(controlLessVerifyKey(opA), controlLessVerifyKey(opB))
  const ledger = createVerifyDedupLedger()
  // Glue misses first: they must not consume the run-wide budget.
  for (const glue of ['Confirmation kernel rejected candidate draft (no matched host exchanges).', 'Confirmation kernel rejected candidate draft (script proof error: socket closed).']) {
    const cap = checkControlLessVerifyCap(ledger, opA)
    assert.equal(cap.blocked, false)
    if (!cap.blocked) assert.equal(recordControlLessVerifyRejection(ledger, cap.key, cap.controlLess, glue).count, 0, glue)
  }
  const cap0 = checkControlLessVerifyCap(ledger, opA)
  if (!cap0.blocked) assert.equal(recordControlLessVerifyRejection(ledger, cap0.key, cap0.controlLess, 'attacker_provenance: x', { rejectClass: 'glue_preflight' }).count, 0, 'structured glue evidence wins')
  for (let i = 0; i < MAX_CONTROLLESS_ATTACKER_PROVENANCE_RETRIES; i += 1) {
    const cap = checkControlLessVerifyCap(ledger, opA)
    assert.equal(cap.blocked, false, `kernel reject ${i + 1} still admitted`)
    if (!cap.blocked) recordControlLessVerifyRejection(ledger, cap.key, cap.controlLess, 'attacker_provenance: no denied control')
  }
  assert.equal(checkControlLessVerifyCap(ledger, opA).blocked, true, 'OpA capped after kernel semantic rejects')
  assert.equal(checkControlLessVerifyCap(ledger, opB).blocked, false, 'OpB is NOT vetoed by OpA rejects')
  const rest = { ...graphqlDraft('OpA'), replaySpec: undefined } as unknown as CompiledReplayDraft
  assert.equal(controlLessVerifyKey(rest), 'https://api.example.test|POST|/graphql', 'drafts without a replay spec keep the REST key shape')
})

test('2: glue/preflight rejects never record a PERMANENTLY NON-QUALIFYING endpoint veto', () => {
  const ledger = new ConfirmedEndpointLedger()
  const base = { origin: API, method: 'POST', path: '/graphql', operationKey: 'POST /graphql#gql:query:OpA', oracle: 'intra_tenant_rbac_bfla' }
  const reason = 'Confirmation kernel rejected candidate draft (missing_role_restriction_premise).'
  assert.equal(ledger.recordNonRecoverableReject({ ...base, reason, evidence: { rejectClass: 'glue_preflight', failedStage: 'exchange_match_missing' } }), undefined)
  assert.equal(ledger.recordNonRecoverableReject({ ...base, reason: `${reason} | no matched host exchanges` }), undefined, 'glue reason text alone also refuses')
  assert.equal(ledger.recordNonRecoverableReject({ ...base, reason, evidence: { failedStage: 'preflight_terminal_not_succeeding' } }), undefined)
  assert.equal(checkVerifyChainLedgerShortCircuit(ledger, base), undefined, 'no cached veto after glue misses')
  assert.equal(isGlueOrPreflightVerifyReject({ reason, evidence: { rejectClass: 'kernel_semantic', failedStage: 'exchange_match_missing' } }), false, 'kernel_semantic class wins')
  const kept = ledger.recordNonRecoverableReject({ ...base, reason, evidence: { rejectClass: 'kernel_semantic' } })
  assert.equal(kept?.reasonCode, 'missing_role_restriction_premise', 'kernel semantic rejects still cache')
  assert.match(checkVerifyChainLedgerShortCircuit(ledger, base) ?? '', /PERMANENTLY NON-QUALIFYING/)
  assert.equal(checkVerifyChainLedgerShortCircuit(ledger, { ...base, operationKey: 'POST /graphql#gql:query:OpB' }), undefined, 'OpB is not vetoed')
})

test('3a: computeV9MaxTurnsPerBranch passes the operator budget through, never clamped to [18, 28]', () => {
  assert.equal(computeV9MaxTurnsPerBranch({ workerMaxTurns: 10 }), 10)
  assert.equal(computeV9MaxTurnsPerBranch({ workerMaxTurns: 22 }), 22)
  assert.equal(computeV9MaxTurnsPerBranch({ workerMaxTurns: 180 }), 180)
  assert.equal(computeV9MaxTurnsPerBranch({ workerMaxTurns: 0 }), undefined, 'invalid -> Option7Engine.maxTurns() governs')
})

test('3b: the engine ContextForkManager admits more than 8 concurrently active branches', async () => {
  const forkOutcomes: Array<Record<string, unknown>> = []
  const result = await runOption7V9Engine({
    runId: 'run-c2-p1-fork-cap', leadMarketEnabled: false, matrixSweepEnabled: false, worldBuilderEnabled: false,
    allowedOrigins: [API], maxAssets: 1, assetConcurrency: 1, maxForkDepth: 8, maxTurnsPerBranch: 2,
    routes: [{ routeKey: `${API} GET /api/items/:id`, origin: API, method: 'GET', pathTemplate: '/api/items/:id', authSchemes: [], isMutation: false, isAuthInfra: false, authoritative: true }],
    principals: [
      { id: 'anon', tenantId: 'public', role: 'anonymous', privilegeTier: 'anon', authState: 'active', multiTenant: false },
      { id: 'user-a', tenantId: 't1', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: true },
    ],
    transport: async () => ({ status: 200, exchangeId: 'ex_1', headers: {}, bodyText: '{}', durationMs: 1 }),
    verifier: async () => ({ verified: false, reason: 'unused' }),
    // Every branch forks on its first turn, so all ancestors stay active while descendants run (nested active set).
    turnDriver: async req => (req.turn === 1 ? [{ tool: 'fork_branch', reason: `nest ${req.branchId}` }] : [{ tool: 'complete', summary: 'done' }]) as InvestigatorAction[],
    onTurn: rec => { for (const e of rec.entries) if (e.tool === 'fork_branch') { try { forkOutcomes.push(JSON.parse(e.result)) } catch { /* ignore */ } } },
  })
  assert.equal(forkOutcomes.some(o => o.code === 'concurrency_exceeded'), false, JSON.stringify(forkOutcomes.filter(o => o.forked !== true)))
  assert.equal(result.forksCreated, 8, '1 root + 8 nested children = 9 active branches (> the old 8-slot cap)')
})

test('4: ctx.canary.mint tenancy purposes route to mint_tenancy_canary; labels and ctx.oast stay on OOB', { timeout: 30_000 }, async t => {
  assert.equal(TENANCY_CANARY_RPC_OP, 'mint_tenancy_canary')
  const dir = mkdtempSync(join(tmpdir(), 'c2p1-shim-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const nonce = 'c2c2a1b2c3d4e5f60718293a4b5c6d7e'
  writeFileSync(join(dir, VERIFY_RPC_TOKEN_NAME), 'rpc-token-c2p1', { mode: 0o600 })
  writeFileSync(join(dir, VERIFY_RPC_CONTEXT_NAME), JSON.stringify({ nonce, runId: 'run', targetOrigins: [API], sdkVersion: 'kovo_verify/v8' }))
  const ops: Array<{ op: string; args: Record<string, unknown> }> = []
  const rpc = createServer((req, res) => {
    let body = ''
    req.on('data', c => { body += c })
    req.on('end', () => {
      const { op, args } = JSON.parse(body) as { op: string; args: Record<string, unknown> }
      ops.push({ op, args })
      const result = op === 'hello' ? { sdkVersion: args.sdkVersion, nonce, runId: 'run' }
        : op === TENANCY_CANARY_RPC_OP ? { token: 'kovo_tc_0123456789abcdef0123456789abcdef', kind: 'tenancy_canary', purpose: args.purpose }
          : op === 'oob' ? { exchangeId: 'oob_1', token: 'oobtok', url: 'http://oob.test/x', dnsHost: 'x.oob.test' } : {}
      res.setHeader('content-type', 'application/json')
      res.end(JSON.stringify({ ok: true, result }))
    })
  })
  const socketPath = join(dir, VERIFY_RPC_SOCKET_NAME)
  rpc.listen(socketPath)
  await once(rpc, 'listening')
  t.after(() => new Promise<void>(r => rpc.close(() => r())))
  const script = [
    'export default async function (ctx) {',
    "  const seed = await ctx.canary.mint({ purpose: 'victim_seed', principalId: 'org_a_owner' })",
    "  if (!String(seed.token).startsWith('kovo_tc_')) throw new Error('not a tenancy canary')",
    "  await ctx.canary.mint({ purpose: 'attacker_mutation', principalId: 'org_b_member' })",
    "  await ctx.canary.mint({ label: 'dom' })",
    "  await ctx.oast.mint({ purpose: 'victim_seed' })",
    "  return ctx.summary({ title: 'tenancy canary routing', vulnClass: 'authz_tenancy', severity: 'high' })",
    '}',
  ].join('\n')
  const out = await runVerifyScript({
    runtime: 'ts', nonce, code: prepareVerifyScript(withReproducerPrimitives(script), 'ts', 'shim'), sdkFiles: readVerifySdkFiles(),
    rpcSocket: socketPath, rpcTokenFile: join(dir, VERIFY_RPC_TOKEN_NAME), rpcContextFile: join(dir, VERIFY_RPC_CONTEXT_NAME),
  } as Parameters<typeof runVerifyScript>[0])
  assert.equal(out.exitCode, 0, out.stderr.slice(0, 400))
  const tenancy = ops.filter(o => o.op === TENANCY_CANARY_RPC_OP)
  assert.deepEqual(tenancy.map(o => o.args), [{ purpose: 'victim_seed', principalId: 'org_a_owner' }, { purpose: 'attacker_mutation', principalId: 'org_b_member' }])
  assert.equal(ops.filter(o => o.op === 'oob' && o.args.action === 'mint').length, 2, 'label-only ctx.canary.mint and every ctx.oast.mint stay on the OOB SSRF listener')
})
