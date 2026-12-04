/**
 * Recall v10 Wave 4 Stream B — ProofSynthesizer SDK Contract, Bounded Repair & Finding Persistence.
 *
 * Verifies:
 *   1. Exact `kovo_verify` TypeScript SDK prompt contract (2-arg `ctx.chain(id, vulnClass)`, `ch.control`,
 *      `ch.step`, `ch.prove`, `ctx.prove_access_boundary`, `ctx.prove_persisted_mutation`, `ctx.result`),
 *      `targetOrigin` + `availablePersonas` + bounded `handlerSlice` in the user brief, and ZERO instructions
 *      to call unavailable `verify_chain` / `code_graph` tools.
 *   2. Strengthened `validateSynthesizedVerifyScript` pre-check: rejects missing claim-producing API calls
 *      (including comment-only mentions) and 1-arg `ctx.chain('x')`; accepts valid `ch.prove`,
 *      `ctx.prove_access_boundary`, `ctx.prove_persisted_mutation`, `ctx.expect.*`, and object-form `ctx.chain`.
 *   3. 1 bounded repair turn (`maxTurns = 2`) in `escalateStuckLead`: recovers on turn 2 from turn-1 static
 *      validation failure or `claims_missing`/`stderrPreview`/`usageHint` rejection, caps strictly at 2 turns,
 *      and honors `shouldStop` / budget / non-repairable backend rejections.
 *   4. `createV9LiveOracleHandlers().submitVerifyScript` surfaces redacted `stderrPreview` + `usageHint` on
 *      rejection (never leaking secrets) AND persists real `replay_specs` + `findings` rows via
 *      `Store.createReplaySpec` + `Store.upsertChainFinding` on kernel confirmation (returning the real `findingId`).
 *   5. `executeLeadMarketSweep` passes `targetOrigin`, `availablePersonas`, and bounded `handlerSlice` into
 *      Tier-2 `escalateStuckLead`.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { resolveVerifyScriptSubmissionCap, VERIFY_SCRIPT_CAP_ENV_KEYS } from '../src/server/run-safety-budgets.ts'
import type { WorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import { Store } from '../src/server/store.ts'
import type { CrownJewelAsset } from '../src/server/engine/asset-triage.ts'
import { LeadMarket, type ExecutableLead } from '../src/server/engine/lead-market.ts'
import { buildV9Grant, type V9LiveMetrics, type V9LiveSeamHost } from '../src/server/engine/live-adapters.ts'
import { createV9LiveOracleHandlers } from '../src/server/engine/oracle-tool-handlers.ts'
import {
  buildProofSynthesisUserBrief,
  escalateStuckLead,
  MAX_PROOF_SYNTHESIS_TURNS,
  PROOF_SYNTHESIZER_SYSTEM_PROMPT,
  validateSynthesizedVerifyScript,
} from '../src/server/engine/proof-synthesizer.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
import { executeLeadMarketSweep } from '../src/server/engine/specialist-auditors.ts'
import { SpendController } from '../src/server/engine/spend-controller.ts'
import { runCandidateLocally } from '../src/server/verify/script/verify-runner.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'http://127.0.0.1:4920'
const SECRET_TOKEN = 'sk-synth-secret-canary-9b8e7d6c5a4f3e2d'

const SAMPLE_PRINCIPALS: readonly GridPrincipal[] = [
  { id: 'org_a_owner', tenantId: 'org_a', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: false, originAllowlist: [ORIGIN] },
  { id: 'org_a_member', tenantId: 'org_a', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false, originAllowlist: [ORIGIN] },
  { id: 'org_b_owner', tenantId: 'org_b', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: false, originAllowlist: [ORIGIN] },
]

const SAMPLE_ROUTES: readonly GridRoute[] = [
  { routeKey: `${ORIGIN} GET /api/items/:id`, origin: ORIGIN, method: 'GET', pathTemplate: '/api/items/:id', authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true },
]

function makeSampleLead(over: Partial<ExecutableLead> = {}): ExecutableLead {
  return {
    id: 'lead_synth_1',
    operationKey: 'GET /api/items/:id',
    origin: ORIGIN,
    method: 'GET',
    pathTemplate: '/api/items/:id',
    vulnClass: 'cross_tenant_data_access',
    targetOracle: 'authz',
    handlerFileLine: 'src/routes/items.ts:42',
    missingCheck: 'organizationId',
    requiredPersonas: ['org_a_owner', 'org_b_owner'],
    evidenceStrength: 0.9,
    kernelRejects: 2,
    missingEvidenceHistory: ['missing denied control before probe'],
    escalated: false,
    createdAt: 0,
    lastUpdatedAt: 0,
    status: 'in_flight',
    source: 'specialist_auditor',
    attempts: 2,
    ...over,
  } as ExecutableLead
}

function makeSampleAsset(): CrownJewelAsset {
  return {
    assetId: 'asset_items',
    category: 'api',
    title: 'Items API',
    origins: [ORIGIN],
    routes: [...SAMPLE_ROUTES],
    principals: [...SAMPLE_PRINCIPALS],
    invariants: [],
    crossServiceSecretFlows: [],
    asymmetryCount: 0,
    score: 90,
  }
}

const VALID_CHAIN_SCRIPT = `
export default async function (ctx) {
  const ch = ctx.chain('items-authz', 'cross_tenant_data_access')
  const ctrl = await ch.control(\`\${ctx.targetOrigin}/api/items/101\`, { method: 'GET' })
  const step = await ch.step(\`\${ctx.targetOrigin}/api/items/101\`, { method: 'GET', as: 'org_b_owner', hopId: 'hop_read' })
  await ch.prove({ control: ctrl, terminalExchange: step, claimedImpact: 'Cross-tenant item read' })
  return ctx.result({ title: 'Cross-tenant item read on GET /api/items/:id', severity: 'high' })
}
`.trim()

test('1: ProofSynthesizer system prompt & user brief match kovo_verify SDK verbatim and omit unavailable tools', () => {
  assert.ok(PROOF_SYNTHESIZER_SYSTEM_PROMPT.includes("ctx.chain('chain-id', terminalVulnClass)"))
  assert.ok(PROOF_SYNTHESIZER_SYSTEM_PROMPT.includes('BOTH arguments are REQUIRED'))
  assert.ok(PROOF_SYNTHESIZER_SYSTEM_PROMPT.includes('ch.control('))
  assert.ok(PROOF_SYNTHESIZER_SYSTEM_PROMPT.includes('ch.step('))
  assert.ok(PROOF_SYNTHESIZER_SYSTEM_PROMPT.includes('ch.prove({ control: ctrl, terminalExchange: step, claimedImpact'))
  assert.ok(PROOF_SYNTHESIZER_SYSTEM_PROMPT.includes('ctx.prove_access_boundary('))
  assert.ok(PROOF_SYNTHESIZER_SYSTEM_PROMPT.includes('ctx.prove_persisted_mutation('))
  assert.ok(PROOF_SYNTHESIZER_SYSTEM_PROMPT.includes('return ctx.result({ title'))
  assert.ok(PROOF_SYNTHESIZER_SYSTEM_PROMPT.includes('submit_verify_script'))
  assert.ok(!PROOF_SYNTHESIZER_SYSTEM_PROMPT.includes('verify_chain'), 'system prompt must never tell model to call unavailable verify_chain')
  assert.ok(!PROOF_SYNTHESIZER_SYSTEM_PROMPT.includes('code_graph'), 'system prompt must never tell model to call unavailable code_graph')

  const longSlice = `export function getItem(req) {\n${'  // context line\n'.repeat(350)}}`
  const brief = buildProofSynthesisUserBrief({
    lead: makeSampleLead(),
    targetOrigin: ORIGIN,
    availablePersonas: SAMPLE_PRINCIPALS,
    failedTrace: [{ exchangeId: 'ex_1', method: 'GET', origin: ORIGIN, path: '/api/items/101', status: 200, principalId: 'org_b_owner' }],
    handlerSlice: longSlice,
  })
  assert.ok(brief.includes(`Target origin: ${ORIGIN}`))
  assert.ok(brief.includes('Available personas:'))
  assert.ok(brief.includes('org_a_owner (role=owner, tenant=org_a'))
  assert.ok(brief.includes('org_b_owner (role=owner, tenant=org_b'))
  assert.ok(brief.includes('Relevant handler source slice:'))
  assert.ok(brief.length < longSlice.length, 'handlerSlice must be bounded')
  assert.ok(!brief.includes('verify_chain'), 'user brief must not instruct calling unavailable verify_chain')
  assert.ok(!brief.includes('code_graph'), 'user brief must not instruct calling unavailable code_graph')
})

test('2: validateSynthesizedVerifyScript rejects missing claim calls & 1-arg ctx.chain, accepts valid SDK scripts', () => {
  const noClaim = 'export default async function (ctx) { const ch = ctx.chain("c1", "idor"); await ch.step("/api/items/1"); return ctx.result({ title: "t" }) }'
  const resNoClaim = validateSynthesizedVerifyScript(noClaim)
  assert.equal(resNoClaim.ok, false)
  assert.match(resNoClaim.reason ?? '', /claim-producing API|claims_missing/)

  const commentedClaim = 'export default async function (ctx) { const r = await ctx.http("/api/items/1"); /* ch.prove({}) */ // ctx.expect.status(r, 200)\n return ctx.result({ title: "t" }) }'
  assert.equal(validateSynthesizedVerifyScript(commentedClaim).ok, false, 'commented-out claim calls must not pass pre-check')

  const oneArgChain = 'export default async function (ctx) { const ch = ctx.chain("only-id"); const s = await ch.step("/api/items/1"); await ch.prove({ terminalExchange: s }); return ctx.result({ title: "t" }) }'
  const resOneArg = validateSynthesizedVerifyScript(oneArgChain)
  assert.equal(resOneArg.ok, false)
  assert.match(resOneArg.reason ?? '', /terminalVulnClass|TWO arguments/i)

  const zeroArgChain = 'export default async function (ctx) { const ch = ctx.chain(); await ch.prove({}); return ctx.result({ title: "t" }) }'
  assert.equal(validateSynthesizedVerifyScript(zeroArgChain).ok, false)

  const emptySecondArg = 'export default async function (ctx) { const ch = ctx.chain("c1", ""); await ch.prove({}); return ctx.result({ title: "t" }) }'
  assert.equal(validateSynthesizedVerifyScript(emptySecondArg).ok, false)

  assert.equal(validateSynthesizedVerifyScript(VALID_CHAIN_SCRIPT).ok, true)

  const objectFormChain = 'export default async function (ctx) { const ch = ctx.chain({ chainId: "c1", terminalVulnClass: "idor" }); const s = await ch.step("/api/items/1"); await ch.prove({ terminalExchange: s }); return ctx.result({ title: "t" }) }'
  assert.equal(validateSynthesizedVerifyScript(objectFormChain).ok, true)

  const accessBoundaryScript = 'export default async function (ctx) { await ctx.prove_access_boundary({ controlPersona: "anon", probePersona: "org_a_member", route: "/api/admin", method: "GET", vulnClass: "bfla", expectControlDenied: true }); return ctx.result({ title: "t" }) }'
  assert.equal(validateSynthesizedVerifyScript(accessBoundaryScript).ok, true)

  const persistedMutationScript = 'export default async function (ctx) { await ctx.prove_persisted_mutation({ readRoute: "/api/items/1", mutation: { target: "/api/items/1", method: "PATCH", body: "{}" }, fieldPath: "$.title", expectDelta: (a, b) => a !== b }); return ctx.result({ title: "t" }) }'
  assert.equal(validateSynthesizedVerifyScript(persistedMutationScript).ok, true)
})

test('3: escalateStuckLead runs 1 bounded repair turn (maxTurns=2) on claims_missing/stderrPreview & stops strictly at 2', async () => {
  assert.equal(MAX_PROOF_SYNTHESIS_TURNS, 2)
  const seenTurns: number[] = []
  let turn2Feedback = ''
  let submitCount = 0

  const recovered = await escalateStuckLead({
    lead: makeSampleLead(),
    asset: makeSampleAsset(),
    targetOrigin: ORIGIN,
    availablePersonas: SAMPLE_PRINCIPALS,
    failedTrace: [],
    turnDriver: async req => {
      seenTurns.push(req.turn)
      if (req.turn === 1) {
        return [{ tool: 'submit_verify_script', script: VALID_CHAIN_SCRIPT, title: 'Attempt 1', vulnClass: 'cross_tenant_data_access', leadId: 'lead_synth_1' }]
      }
      turn2Feedback = req.messages.at(-1)?.content ?? ''
      return [{ tool: 'submit_verify_script', script: VALID_CHAIN_SCRIPT, title: 'Attempt 2', vulnClass: 'cross_tenant_data_access', leadId: 'lead_synth_1' }]
    },
    submitVerifyScript: async () => {
      submitCount += 1
      if (submitCount === 1) {
        return {
          confirmed: false,
          reason: 'claims_missing: verification script returned 0 claims',
          failedStage: 'claims_missing',
          rejectedBy: 'kernel_execution',
          stderrPreview: 'Error: ChainBuilder requires a non-empty terminalVulnClass.',
          usageHint: 'Call await ch.prove({ control, terminalExchange, claimedImpact }) before ctx.result.',
        }
      }
      return { confirmed: true, reason: 'Confirmed on repair turn 2', findingId: 'finding_repaired_2' }
    },
  })

  assert.deepEqual(seenTurns, [1, 2])
  assert.equal(recovered.confirmed, true)
  assert.equal(recovered.turnsUsed, 2)
  assert.equal(recovered.findingId, 'finding_repaired_2')
  assert.ok(turn2Feedback.includes('ChainBuilder requires a non-empty terminalVulnClass.'))
  assert.ok(turn2Feedback.includes('Call await ch.prove'))
  assert.ok(turn2Feedback.includes('claims_missing'))

  // Turn 1 fails static validation (1-arg ctx.chain) -> Turn 2 repairs & confirms
  const precheckTurns: number[] = []
  let precheckFeedback = ''
  const precheckRecovered = await escalateStuckLead({
    lead: makeSampleLead(),
    asset: makeSampleAsset(),
    failedTrace: [],
    turnDriver: async req => {
      precheckTurns.push(req.turn)
      if (req.turn === 1) {
        return [{ tool: 'submit_verify_script', script: 'export default async function (ctx) { const ch = ctx.chain("bad"); await ch.prove({}); return ctx.result({ title: "t" }) }' }]
      }
      precheckFeedback = req.messages.at(-1)?.content ?? ''
      return [{ tool: 'submit_verify_script', script: VALID_CHAIN_SCRIPT }]
    },
    submitVerifyScript: async () => ({ confirmed: true, reason: 'Confirmed after preflight repair', findingId: 'finding_precheck_2' }),
  })
  assert.deepEqual(precheckTurns, [1, 2])
  assert.equal(precheckRecovered.confirmed, true)
  assert.ok(precheckFeedback.includes('terminalVulnClass'))

  // Cap strictly at 2 turns even when turn 2 also fails (and even if caller asks for maxTurns=5)
  let capCalls = 0
  const capped = await escalateStuckLead({
    lead: makeSampleLead(),
    asset: makeSampleAsset(),
    failedTrace: [],
    maxTurns: 5,
    turnDriver: async () => {
      capCalls += 1
      return [{ tool: 'submit_verify_script', script: VALID_CHAIN_SCRIPT }]
    },
    submitVerifyScript: async () => ({ confirmed: false, reason: 'claims_missing', failedStage: 'claims_missing', stderrPreview: 'still failing' }),
  })
  assert.equal(capCalls, 2, 'must never exceed hard ceiling of 2 turns')
  assert.equal(capped.turnsUsed, 2)
  assert.equal(capped.confirmed, false)

  // Honors shouldStop before turn 2
  let stopTurns = 0
  let stopped = false
  const halted = await escalateStuckLead({
    lead: makeSampleLead(),
    asset: makeSampleAsset(),
    failedTrace: [],
    shouldStop: () => (stopped ? 'wall_clock_expired' : null),
    turnDriver: async () => {
      stopTurns += 1
      return [{ tool: 'submit_verify_script', script: VALID_CHAIN_SCRIPT }]
    },
    submitVerifyScript: async () => {
      stopped = true
      return { confirmed: false, reason: 'claims_missing', failedStage: 'claims_missing' }
    },
  })
  assert.equal(stopTurns, 1, 'shouldStop must prevent turn 2')
  assert.equal(halted.confirmed, false)

  // Non-repairable backend unavailable does not waste turn 2
  let nonRepairCalls = 0
  await escalateStuckLead({
    lead: makeSampleLead(),
    asset: makeSampleAsset(),
    failedTrace: [],
    turnDriver: async () => {
      nonRepairCalls += 1
      return [{ tool: 'submit_verify_script', script: VALID_CHAIN_SCRIPT }]
    },
    submitVerifyScript: async () => ({ confirmed: false, errorCode: 'VERIFY_BACKEND_UNAVAILABLE', reason: 'no backend' }),
  })
  assert.equal(nonRepairCalls, 1)
})

test('4: submit_verify_script surfaces redacted stderrPreview/usageHint on rejection AND persists confirmed finding to Store', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-v10-synth-persist-'))
  const server = createServer((req, res) => {
    const auth = String(req.headers.authorization ?? '')
    const url = new URL(req.url ?? '/', 'http://127.0.0.1')
    if (url.pathname === '/api/v1/items/101' && req.method === 'GET') {
      if (auth === 'Bearer member-tok-1') {
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ id: 'item-101', owner_id: 'owner-acme', tenant_id: 'acme', email: 'owner@acme.example', private_note: 'confidential-acme-record-101' }))
        return
      }
      res.writeHead(403, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ error: 'forbidden' }))
      return
    }
    res.writeHead(404, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ error: 'not found' }))
  })
  await new Promise<void>(resolveListen => server.listen(0, '127.0.0.1', resolveListen))
  const port = (server.address() as AddressInfo).port
  const liveOrigin = `http://127.0.0.1:${port}`

  const store = new Store(dir)
  try {
    const setup = await setupApprovedRun(store, {
      environment: 'local-lab',
      seeds: [liveOrigin],
      goal: 'Verify Tier-2 script persistence',
      personas: [
        { handle: 'org_a_member', roleLabel: 'member', authKind: 'bearer', headerName: 'Authorization', secret: 'member-tok-1' },
        { handle: 'org_b_member', roleLabel: 'member', authKind: 'bearer', headerName: 'Authorization', secret: 'member-tok-2' },
      ],
    })
    const approvedRun = setup.run
    const candidate = approvedRun.candidates[0]!
    const assignment = store.makeWorker(approvedRun, 'investigation', candidate, 'Option 7 v10', 'Script proof persistence test')
    const broker = new RequestBroker()
    const canaryBroker = new CanaryBroker()
    const memberPersona: ResolvedPersona = {
      ...setup.personaMap.get('org_a_member')!,
      roleLabel: 'member (beta)',
      privilege: 'member',
      tenantRef: 'beta',
    }
    const controlPersona: ResolvedPersona = {
      ...setup.personaMap.get('org_b_member')!,
      roleLabel: 'member (beta)',
      privilege: 'member',
      tenantRef: 'beta',
    }
    const host = {
      storage: store,
      broker,
      canaryBroker,
      signal: new AbortController().signal,
      permitted: () => true,
    } as unknown as V9LiveSeamHost
    const secrets = [
      { value: SECRET_TOKEN, placeholder: '[secret:test]' },
      { value: memberPersona.secret, placeholder: '[persona:org_a_member]' },
      { value: controlPersona.secret, placeholder: '[persona:org_b_member]' },
    ]
    const grant = buildV9Grant(host, approvedRun, assignment.id, new Map([['org_a_member', memberPersona], ['org_b_member', controlPersona]]), secrets)

    const sdkDir = resolve(process.cwd(), 'worker', 'kovo_verify')
    const localBackend: WorkerBackend = {
      async run() { return { exitCode: 0, stdout: '{}', stderr: '', outputs: {} } },
      async openSession(_id, _sig, opts) {
        const rpcDir = opts?.rpcMountDir
        assert.ok(rpcDir, 'rpcMountDir required')
        return {
          stage: async n => `/evidence/${n}`,
          exec: async () => ({ exitCode: 0, stdout: '', stderr: '', outputs: {} }),
          analyze: async () => ({ ok: true }),
          sast: async r => ({ repo: r.repo, enginesRun: [], engineStatus: {}, findings: [], totalFindings: 0, truncated: false, durationMs: 1 }),
          runScript: async r => ({ runtime: r.runtime, exitCode: 0, stdout: '', stderr: '', durationMs: 1, timedOut: false }),
          verifyStaticAst: async r => ({ verified: false, engine: r.engine, repo: r.repo, file: r.file, startLine: r.startLine, endLine: r.endLine, matchedLines: [], codeExcerpt: '', matchCount: 0, durationMs: 1 }),
          verifyScript: async (req, opSignal) => {
            const exec = await runCandidateLocally(
              { name: 'synth-proof.ts', runtime: 'ts', code: req.code, ...(req.title ? { title: req.title } : {}) },
              {
                socketPath: join(rpcDir, 'verify.sock'),
                tokenPath: join(rpcDir, 'token'),
                contextPath: join(rpcDir, 'context.json'),
                nonce: req.nonce,
                sdkDir,
                timeoutMs: req.timeoutMs ?? 20_000,
                signal: opSignal,
              },
            )
            return { runtime: 'ts', exitCode: exec.exitCode, result: exec.result, stdout: exec.stdout, stderr: exec.stderr, durationMs: exec.durationMs, timedOut: exec.timedOut === true }
          },
          close: async () => undefined,
        }
      },
      async verifyStaticAst(_id, r) { return { verified: false, engine: r.engine, repo: r.repo, file: r.file, startLine: r.startLine, endLine: r.endLine, matchedLines: [], codeExcerpt: '', matchCount: 0, durationMs: 1 } },
    }

    const metrics: V9LiveMetrics = { probesSent: 0, costUsd: 0, tokens: 0, confirmedPersisted: 0, startedAt: Date.now(), terminationReason: 'completed' }
    const handlers = createV9LiveOracleHandlers({
      host,
      run: approvedRun,
      assignment,
      grant,
      secrets,
      metrics,
      approvedOrigins: [liveOrigin],
      verifyBackend: localBackend,
    })

    // A) Failing script that writes a secret to stderr -> surfaces redacted stderrPreview + usageHint
    const failingScript = `
      export default async function (ctx) {
        const ch = ctx.chain('err-case', 'bfla')
        process.stderr.write('boom-diagnostic token=${SECRET_TOKEN}\\n')
        throw new Error('simulated runtime failure')
        await ch.prove({})
      }
    `
    const rejected = await handlers.submitVerifyScript!({ script: failingScript, vulnClass: 'bfla', leadId: 'lead_rej' })
    assert.equal(rejected.confirmed, false)
    assert.ok(rejected.stderrPreview && rejected.stderrPreview.includes('boom-diagnostic'), `expected stderrPreview, got ${JSON.stringify(rejected)}`)
    assert.ok(!JSON.stringify(rejected).includes(SECRET_TOKEN), 'stderrPreview and reason must redact run secrets')
    assert.ok(rejected.usageHint && rejected.usageHint.length > 10, `expected usageHint on script failure, got ${JSON.stringify(rejected)}`)
    assert.equal(metrics.confirmedPersisted, 0)
    assert.equal(store.queryFindings(approvedRun.id).length, 0)

    // B) Real confirmed access-boundary script -> persists replay_spec + confirmed finding row and returns real findingId
    const confirmingScript = `
      export default async function (ctx) {
        await ctx.prove_access_boundary({
          controlPersona: 'org_b_member',
          probePersona: 'org_a_member',
          route: '${liveOrigin}/api/v1/items/101',
          method: 'GET',
          boundaryClass: 'access',
          vulnClass: 'bola',
          expectControlDenied: true,
        })
        return ctx.result({ title: 'Cross-tenant item read on GET /api/v1/items/101', severity: 'high' })
      }
    `
    const confirmed = await handlers.submitVerifyScript!({
      script: confirmingScript,
      title: 'Cross-tenant item read on GET /api/v1/items/101',
      vulnClass: 'bola',
      leadId: 'lead_conf',
    })
    assert.equal(confirmed.confirmed, true, `expected kernel confirmation, got ${JSON.stringify(confirmed)}`)
    assert.ok(confirmed.findingId, 'confirmed submit_verify_script must return the persisted findingId')
    assert.equal(metrics.confirmedPersisted, 1)

    const findings = store.queryFindings(approvedRun.id)
    assert.equal(findings.length, 1, 'confirmed submit_verify_script must persist a finding row in host.storage')
    const row = findings[0]!
    assert.equal(row.id, confirmed.findingId)
    assert.equal(row.status, 'confirmed')
    assert.equal(row.verificationTier, 'runtime_confirmed')
    assert.ok(row.replaySpecId, 'finding row must link to the persisted replay spec')
    const specs = store.listReplaySpecs(approvedRun.id)
    assert.equal(specs.length, 1)
    assert.equal(specs[0]!.findingId, confirmed.findingId)
    assert.equal(specs[0]!.verifiedInline, true)
    assert.doesNotThrow(() => store.assertConfirmationEvidence(approvedRun.id, {
      findingId: confirmed.findingId!,
      replaySpecId: row.replaySpecId,
      verificationTier: row.verificationTier,
      status: row.status,
    }))
  } finally {
    store.close()
    await new Promise<void>(resolveClose => server.close(() => resolveClose()))
    rmSync(dir, { recursive: true, force: true })
  }
})

test('5: executeLeadMarketSweep forwards targetOrigin, availablePersonas, and bounded handlerSlice to Tier-2 ProofSynthesizer', async () => {
  let capturedTier2UserBrief = ''
  let tier2Turns = 0

  const sweep = await executeLeadMarketSweep({
    routes: SAMPLE_ROUTES,
    principals: SAMPLE_PRINCIPALS,
    allowedOrigins: [ORIGIN],
    seedLeads: [{
      id: 'lead_sweep_escalate',
      operationKey: 'GET /api/items/:id',
      origin: ORIGIN,
      method: 'GET',
      pathTemplate: '/api/items/:id',
      vulnClass: 'cross_tenant_data_access',
      targetOracle: 'authz',
      handlerFileLine: 'src/routes/items.ts:42',
      requiredPersonas: ['org_a_owner', 'org_b_owner'],
      evidenceStrength: 0.92,
    }],
    budgetUsd: 5,
    hasReasoningPool: false,
    turnDriver: async req => {
      if (req.branchId.startsWith('specialist_')) return [{ tool: 'complete', summary: 'done' }]
      if (req.branchId === 'tier2_synth_lead_sweep_escalate') {
        tier2Turns += 1
        if (req.turn === 1) capturedTier2UserBrief = req.messages.find(m => m.role === 'user')?.content ?? ''
        return [{ tool: 'submit_verify_script', script: VALID_CHAIN_SCRIPT, vulnClass: 'cross_tenant_data_access', leadId: 'lead_sweep_escalate' }]
      }
      return [{ tool: 'complete', summary: 'done' }]
    },
    runFocusedAsset: async () => ({
      confirmedDelta: 0,
      kernelRejectReasons: ['missing_denied_control'],
      failedTrace: [{ exchangeId: 'ex_t1', method: 'GET', origin: ORIGIN, path: '/api/items/101', status: 200, principalId: 'org_b_owner' }],
      handlerSlice: 'export async function getItem(req, res) { return db.items.findById(req.params.id) }',
      turnsUsed: 2,
    }),
    submitVerifyScript: async () => ({ confirmed: true, reason: 'Confirmed by Tier-2 script', findingId: 'f_sweep_1' }),
  })

  assert.equal(tier2Turns, 1)
  assert.ok(capturedTier2UserBrief.includes(`Target origin: ${ORIGIN}`))
  assert.ok(capturedTier2UserBrief.includes('org_a_owner (role=owner, tenant=org_a'))
  assert.ok(capturedTier2UserBrief.includes('db.items.findById(req.params.id)'))
  assert.equal(sweep.market.totalConfirmed, 1)
  // Silence unused SpendController import lint if any — verify SpendController works cleanly alongside sweep
  assert.ok(new SpendController({ budgetUsd: 5 }).canSpendFromPool('reasoning', 0.02))
})

test('6: resolveVerifyScriptSubmissionCap scales with budgetUsd, clamps [16,64], and honors KOVO_VERIFY_SCRIPT_CAP [4,128]', () => {
  const def = resolveVerifyScriptSubmissionCap({ env: {} })
  assert.equal(def.cap, 16)
  assert.equal(def.source, 'default')
  assert.equal(def.clamped, false)

  const usd1 = resolveVerifyScriptSubmissionCap({ budgetUsd: 1, env: {} })
  assert.equal(usd1.cap, 16)
  assert.equal(usd1.source, 'default')
  assert.equal(usd1.clamped, true)

  const usd3 = resolveVerifyScriptSubmissionCap({ budgetUsd: 3, env: {} })
  assert.equal(usd3.cap, 24)
  assert.equal(usd3.source, 'budget_scaled')
  assert.equal(usd3.clamped, false)

  const usd8 = resolveVerifyScriptSubmissionCap({ budgetUsd: 8, env: {} })
  assert.equal(usd8.cap, 64)
  assert.equal(usd8.source, 'budget_scaled')
  assert.equal(usd8.clamped, false)

  const usd20 = resolveVerifyScriptSubmissionCap({ budgetUsd: 20, env: {} })
  assert.equal(usd20.cap, 64)
  assert.equal(usd20.source, 'budget_scaled')
  assert.equal(usd20.clamped, true)

  const envLow = resolveVerifyScriptSubmissionCap({ budgetUsd: 8, env: { [VERIFY_SCRIPT_CAP_ENV_KEYS.maxSubmissions]: '1' } })
  assert.equal(envLow.cap, 4)
  assert.equal(envLow.source, 'env')
  assert.equal(envLow.clamped, true)

  const envMid = resolveVerifyScriptSubmissionCap({ budgetUsd: 1, env: { [VERIFY_SCRIPT_CAP_ENV_KEYS.maxSubmissions]: '40' } })
  assert.equal(envMid.cap, 40)
  assert.equal(envMid.source, 'env')
  assert.equal(envMid.clamped, false)

  const envHigh = resolveVerifyScriptSubmissionCap({ budgetUsd: 1, env: { [VERIFY_SCRIPT_CAP_ENV_KEYS.maxSubmissions]: '500' } })
  assert.equal(envHigh.cap, 128)
  assert.equal(envHigh.source, 'env')
  assert.equal(envHigh.clamped, true)

  const envBad = resolveVerifyScriptSubmissionCap({ budgetUsd: 8, env: { [VERIFY_SCRIPT_CAP_ENV_KEYS.maxSubmissions]: 'not-a-number' } })
  assert.equal(envBad.cap, 64)
  assert.equal(envBad.source, 'budget_scaled')
})

test('7: createV9LiveOracleHandlers scales cap via budgetUsd/env, emits structured cap telemetry, and executeLeadMarketSweep skips Tier-2 LLM turns when exhausted', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-v10-script-cap-'))
  const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
  try {
    const host = {
      storage: {
        directory: dir,
        event: (_runId: string, kind: string, _msg: string, detail: Record<string, unknown>) => { events.push({ kind, detail }) },
      },
      broker: {},
      canaryBroker: {},
      signal: new AbortController().signal,
    } as unknown as V9LiveSeamHost
    const failingBackend = {
      openSession: async () => { throw new Error('offline') },
    } as unknown as WorkerBackend

    const handlers = createV9LiveOracleHandlers({
      host,
      run: { id: 'run_cap_test', budgetUsd: 8 } as unknown as Parameters<typeof createV9LiveOracleHandlers>[0]['run'],
      assignment: { id: 'asg_cap_test' } as unknown as Parameters<typeof createV9LiveOracleHandlers>[0]['assignment'],
      grant: { canRead: () => true, secrets: [] } as unknown as Parameters<typeof createV9LiveOracleHandlers>[0]['grant'],
      secrets: [],
      metrics: { probesSent: 0, costUsd: 0, tokens: 0, confirmedPersisted: 0, startedAt: Date.now(), terminationReason: 'completed' },
      approvedOrigins: [ORIGIN],
      verifyBackend: failingBackend,
      env: { [VERIFY_SCRIPT_CAP_ENV_KEYS.maxSubmissions]: '4' },
    })

    assert.equal(handlers.getVerifyScriptBudget?.().cap, 4)
    assert.equal(handlers.submitVerifyScript?.getScriptBudget?.().remaining, 4)
    for (let i = 0; i < 4; i += 1) {
      await handlers.submitVerifyScript!({ script: VALID_CHAIN_SCRIPT, leadId: `lead_${i}` })
    }
    assert.equal(handlers.submitVerifyScript?.getScriptBudget?.().remaining, 0)
    assert.equal(handlers.submitVerifyScript?.getScriptBudget?.().used, 4)

    const capHit = await handlers.submitVerifyScript!({ script: VALID_CHAIN_SCRIPT, leadId: 'lead_cap_5' })
    assert.equal(capHit.confirmed, false)
    assert.equal(capHit.errorCode, 'VERIFY_SCRIPT_CAP_REACHED')
    assert.equal(capHit.failedStage, 'script_submission_cap_reached')
    assert.equal(capHit.rejectedBy, 'host_budget')
    const lastEv = events.at(-1)
    assert.equal(lastEv?.kind, 'v9.option7.submit_verify_script')
    assert.equal(lastEv?.detail.scriptCap, 4)
    assert.equal(lastEv?.detail.scriptSubmissionsUsed, 4)
    assert.equal(lastEv?.detail.scriptSubmissionsRemaining, 0)
    assert.equal(lastEv?.detail.scriptCapSource, 'env')
    assert.equal(lastEv?.detail.scriptCapTruncated, true)
    assert.equal(lastEv?.detail.scriptCapRejectedCount, 1)

    // Pre-escalation gate in executeLeadMarketSweep: 0 Tier-2 LLM turns burned once script budget is exhausted!
    let tier2TurnsBurned = 0
    const notes: string[] = []
    const sweep = await executeLeadMarketSweep({
      routes: SAMPLE_ROUTES,
      principals: SAMPLE_PRINCIPALS,
      allowedOrigins: [ORIGIN],
      seedLeads: [
        {
          id: 'lead_exhausted_1', operationKey: 'GET /api/items/:id', origin: ORIGIN, method: 'GET',
          pathTemplate: '/api/items/:id', vulnClass: 'cross_tenant_data_access', targetOracle: 'authz',
          requiredPersonas: ['org_a_owner', 'org_b_owner'], evidenceStrength: 0.92,
        },
        {
          id: 'lead_exhausted_2', operationKey: 'GET /api/items/:id', origin: ORIGIN, method: 'GET',
          pathTemplate: '/api/items/:id', vulnClass: 'bfla', targetOracle: 'authz',
          requiredPersonas: ['org_a_owner', 'org_a_member'], evidenceStrength: 0.91,
        },
      ],
      budgetUsd: 8,
      hasReasoningPool: false,
      turnDriver: async req => {
        if (req.branchId.startsWith('tier2_synth_')) tier2TurnsBurned += 1
        return [{ tool: 'complete', summary: 'done' }]
      },
      runFocusedAsset: async () => ({
        confirmedDelta: 0,
        kernelRejectReasons: ['missing_denied_control'],
        failedTrace: [{ exchangeId: 'ex_cap_1', method: 'GET', origin: ORIGIN, path: '/api/items/101', status: 200, principalId: 'org_b_owner' }],
        turnsUsed: 2,
      }),
      submitVerifyScript: handlers.submitVerifyScript!,
      onNote: n => notes.push(n),
    })

    assert.equal(tier2TurnsBurned, 0, 'exhausted script cap must skip Tier-2 ProofSynthesizer with 0 LLM turns burned')
    assert.equal(sweep.market.totalEscalated, 0, 'skipped leads must not be marked escalated')
    assert.ok(notes.some(n => n.includes('verify_script_cap_reached') && n.includes('used=4/4')), `expected cap-skip note, got ${JSON.stringify(notes)}`)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})
