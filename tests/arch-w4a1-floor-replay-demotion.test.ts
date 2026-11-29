// @kernel @fixes R3-05
/**
 * W4-A1 — Tier-A demotion of the live floor/replay runners (D1=A, D6=B).
 *
 * The live `ScopedBrowser`/broker/HTTP runners moved to `src/server/verify/{floor,replay}/**` (layer
 * `verify`, outside the R3-05 kernel) behind D3=A `export *` shims at their old flat paths. Their pure,
 * synchronous verdict halves live in `src/server/kernel/floor/{recipe,engine}-verdicts.ts` (inside the
 * kernel manifest). This suite pins the ledger, kernel membership, purity, layering and verdict
 * tripwires, and checks control-vs-variant behavioral parity between the runners and the kernel halves.
 * Hermetic: no Docker, network, or database.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { loadDefaultGuardedUnions } from '../scripts/check-exhaustive.ts'
import { createLayerResolver } from '../scripts/check-layer-boundaries.ts'
import { classifyKernelFile, KERNEL_RUNNER_FILES, runKernelPurity, scanKernelFilePurity } from '../scripts/check-kernel-purity.ts'
import { CONFIRMATION_ENTRY_ROOTS, loadKernelManifestStrict, runVerdictTripwire, scanSourceForVerdictTripwires } from '../scripts/gen-kernel-manifest.ts'
import {
  computeDeclarationsAstFingerprint,
  loadRepoMoveLedger,
  resolveCanonicalPath,
  validateLedgerEntries,
} from '../scripts/lib/path-aliases.ts'
import type { DeclarativeReplaySpec, ReplayAssertionOutcome } from '../src/replay-spec.ts'
import type { Grant, RequestBroker } from '../src/server/broker.ts'
import {
  applyReceiptGate,
  assessBflaImpact,
  floorRecipeVerdictDecision,
  receiptCheckForResult,
  receiptVulnClassFor,
  staticAstProofDecision,
  typedRunnerDecision,
  type BuiltReplayReceipt,
  type ReceiptCheckInput,
} from '../src/server/kernel/floor/engine-verdicts.ts'
import * as engineVerdicts from '../src/server/kernel/floor/engine-verdicts.ts'
import { assessHttpChainProofStrength, classifyHttpChainAssertion, settleFloorRecipeVerdict } from '../src/server/kernel/floor/recipe-verdicts.ts'
import * as recipeVerdicts from '../src/server/kernel/floor/recipe-verdicts.ts'
import { buildProofReceipt, type ProofReceipt, type ReceiptVerification } from '../src/server/proof-receipt.ts'
import type { WorkerBackend } from '../src/server/worker-backend.ts'
import * as flatEngine from '../src/server/floor-recipe-engine.ts'
import * as flatRecipes from '../src/server/floor-recipes.ts'
import * as flatReplay from '../src/server/replay-verifier.ts'
import * as verifyEngine from '../src/server/verify/floor/floor-recipe-engine.ts'
import * as verifyRecipes from '../src/server/verify/floor/floor-recipes.ts'
import * as verifyReplay from '../src/server/verify/replay/replay-verifier.ts'
import type { FloorExchange, FloorRecipeDeps, FloorRequestSpec, PersistedMutationArgs } from '../src/server/verify/floor/floor-recipes.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const ORIGIN = 'https://app.example.invalid'

const MOVES = [
  ['src/server/floor-recipes.ts', 'src/server/verify/floor/floor-recipes.ts'],
  ['src/server/floor-recipe-engine.ts', 'src/server/verify/floor/floor-recipe-engine.ts'],
  ['src/server/replay-verifier.ts', 'src/server/verify/replay/replay-verifier.ts'],
] as const
const KERNEL_FLOOR_FILES = ['src/server/kernel/floor/recipe-verdicts.ts', 'src/server/kernel/floor/engine-verdicts.ts'] as const
const DEMOTED_FILES = MOVES.flatMap(([from, to]) => [from, to])

const read = (rel: string): string => readFileSync(join(REPO_ROOT, rel), 'utf8')

describe('1. Scoped W4 move-ledger entries + D3=A shims', () => {
  test('exactly the 3 W4 verify/ moves, fingerprinted, resolvable, shim-expiring at W4-D', () => {
    const ledger = loadRepoMoveLedger(REPO_ROOT)
    const mine = ledger.moves.filter(m => m.wave === 'W4' && (m.to.startsWith('src/server/verify/floor/') || m.to.startsWith('src/server/verify/replay/')))
    assert.deepEqual(mine.map(m => `${m.from}->${m.to}`).sort(), MOVES.map(([f, t]) => `${f}->${t}`).sort())
    for (const m of mine) {
      assert.equal(m.kind, 'move')
      assert.equal(m.shimExpiresWave, 'W4-D')
      assert.equal(resolveCanonicalPath(m.from, ledger), m.to)
      assert.equal(m.astFingerprint?.length, 64)
      assert.equal(computeDeclarationsAstFingerprint(join(REPO_ROOT, m.to), m.symbols), m.astFingerprint)
    }
    const validation = validateLedgerEntries(REPO_ROOT, { ...ledger, moves: mine })
    assert.equal(validation.errors.length, 0, validation.errors.join('\n'))
  })

  test('each flat path is a single-line pure export * shim with identity-equal exports', () => {
    const pairs: Array<[string, Record<string, unknown>, Record<string, unknown>]> = [
      ['floor-recipes', flatRecipes, verifyRecipes],
      ['floor-recipe-engine', flatEngine, verifyEngine],
      ['replay-verifier', flatReplay, verifyReplay],
    ]
    for (const [[from, to], [name, shim, canonical]] of MOVES.map((m, i) => [m, pairs[i]!] as const)) {
      assert.equal(read(from), `export * from './${to.slice('src/server/'.length)}'\n`, `${name} shim text`)
      assert.deepEqual(Object.keys(shim).sort(), Object.keys(canonical).sort(), `${name} export surface`)
      assert.ok(Object.keys(canonical).length > 0)
      for (const key of Object.keys(canonical)) assert.equal(shim[key], canonical[key], `${name}.${key}`)
    }
  })
})

describe('2. Kernel membership, purity and layering', () => {
  const manifest = loadKernelManifestStrict(REPO_ROOT)
  const layerMap = JSON.parse(read('scripts/layer-map.json'))
  const { layerOf } = createLayerResolver(layerMap)

  test('kernel/floor verdict files are manifest entry roots; demoted runners and shims are not', () => {
    for (const f of KERNEL_FLOOR_FILES) {
      assert.ok(manifest.files.has(f), `${f} must be in scripts/kernel-manifest.json`)
      assert.ok(CONFIRMATION_ENTRY_ROOTS.some(r => r.file === f), `${f} must be a confirmation entry root`)
      assert.equal(layerOf(f), 'kernel')
    }
    for (const f of DEMOTED_FILES) {
      assert.equal(manifest.files.has(f), false, `${f} must be outside the kernel manifest`)
      assert.equal(KERNEL_RUNNER_FILES.has(f), false, `${f} must not be a kernel runner file`)
      assert.equal(CONFIRMATION_ENTRY_ROOTS.some(r => r.file === f), false, `${f} must not be an entry root`)
    }
    for (const [, to] of MOVES) assert.equal(layerOf(to), 'verify', `${to} must resolve to layer verify`)
    assert.ok(manifest.files.size >= 20, `expected non-trivial kernel manifest, got ${manifest.files.size}`)
  })

  test('kernel/floor files are <= 500 LOC, verdict-core, and have 0 purity violations in every category', () => {
    for (const f of KERNEL_FLOOR_FILES) {
      const src = read(f)
      assert.ok(src.split('\n').length <= 500, `${f} exceeds 500 LOC`)
      assert.equal(classifyKernelFile(f), 'verdict-core')
      assert.deepEqual(scanKernelFilePurity(f, src, manifest.files), [], `${f} purity violations`)
      const specifiers = src.split('\n').filter(line => line.startsWith('import ') || line.startsWith('export ')).filter(line => line.includes(" from '"))
      assert.ok(specifiers.length > 0)
      for (const banned of ['scoped-browser', 'broker.ts', 'canary-broker', 'store.ts', 'worker-backend', '/verify/', 'node:']) {
        assert.equal(specifiers.some(line => line.includes(banned)), false, `${f} must not import ${banned}`)
      }
      assert.equal(src.includes('async '), false, `${f} must stay synchronous`)
    }
    const report = runKernelPurity({ rootDir: REPO_ROOT })
    assert.equal(report.error, null)
    assert.deepEqual(report.violations.filter(v => v.file.startsWith('src/server/kernel/floor/')), [])
    assert.deepEqual(report.regressions, [])
  })

  test('demoted runners and shims carry zero verdict tripwire hits; repo tripwire is clean', () => {
    for (const f of DEMOTED_FILES) assert.deepEqual(scanSourceForVerdictTripwires(f, read(f)), [], `${f} tripwire hits`)
    const verify = read('src/server/verify/floor/floor-recipe-engine.ts')
    for (const moved of ['assessBflaImpact', 'assessHttpChainProofStrength', 'applyReceiptGate', 'receiptCheckForResult', 'assessRetestHealth']) {
      assert.equal(Object.hasOwn(verifyEngine, moved), false, `verify engine must not export ${moved}`)
    }
    assert.equal(verify.includes('confirmed: true'), false)
    assert.equal(runVerdictTripwire(REPO_ROOT).ok, true)
  })

  test('check-exhaustive still extracts ReplayVerdict/RetestVerdict from the canonical replay verifier', () => {
    const unions = loadDefaultGuardedUnions(REPO_ROOT)
    const replay = unions.find(u => u.name === 'ReplayVerdict')
    const retest = unions.find(u => u.name === 'RetestVerdict')
    assert.equal(replay?.sourceFile, 'src/server/verify/replay/replay-verifier.ts')
    assert.deepEqual([...(replay?.members ?? [])].sort(), ['confirmed', 'dismissed', 'inconclusive', 'static_verified'])
    assert.deepEqual([...(retest?.members ?? [])].sort(), ['fixed', 'inconclusive', 'reproduced'])
  })
})

// ---------------------------------------------------------------------------
// Behavioral parity
// ---------------------------------------------------------------------------

function fixtureDeps(handler: (spec: FloorRequestSpec) => FloorExchange): FloorRecipeDeps {
  let seq = 0
  return { runId: 'run-w4a1-parity', request: spec => handler(spec), nextExchangeId: () => `fx-${++seq}` }
}

function mutationArgs(): PersistedMutationArgs {
  return {
    origin: ORIGIN,
    method: 'PATCH',
    pathAndQuery: '/api/invoices/42',
    vulnClass: 'mass_assignment',
    actor: { handle: 'member', role: 'member', tenant: 'acme' },
    body: { owner_id: 'u2' },
  }
}

function mutationDeps(after: { owner_id: string }): FloorRecipeDeps {
  return fixtureDeps(spec => {
    if (spec.role === 'baseline_read') return { exchangeId: 'ex-before', status: 200, json: { owner_id: 'u1', status: 'open' } }
    if (spec.role === 'mutation_probe') return { exchangeId: 'ex-write', status: 200, json: after }
    return { exchangeId: 'ex-after', status: 200, json: { ...after, status: 'open' } }
  })
}

describe('3. floor-recipes runner relays the kernel settlement', () => {
  for (const [label, after, expectConfirmed] of [
    ['variant persisted (TP)', { owner_id: 'u2' }, true],
    ['readback unchanged vs control (FP)', { owner_id: 'u1' }, false],
  ] as const) {
    test(`persisted_mutation ${label}: runner verdict === settleFloorRecipeVerdict over the same receipt`, async () => {
      for (const mod of [flatRecipes, verifyRecipes]) {
        const run = await mod.runFloorRecipe(mod.floorRecipe('persisted_mutation', mutationArgs()), mutationDeps(after))
        assert.equal(run.result.confirmed, expectConfirmed)
        const settled = settleFloorRecipeVerdict({
          recipeId: run.result.recipeId,
          receipt: run.receipt,
          transcript: run.result.transcript,
          runId: 'run-w4a1-parity',
          missing: [],
        })
        assert.equal(settled.confirmed, run.result.confirmed)
        assert.deepEqual(settled.verification, run.result.verification)
        assert.deepEqual(settled.failure, run.failure)
      }
    })
  }

  test('settlement: an abort or an unsatisfied precondition never confirms, roles are deduplicated', () => {
    const receipt = buildProofReceipt({
      vulnClass: 'mass_assignment',
      target: { origin: ORIGIN, method: 'PATCH', pathAndQuery: '/api/invoices/42' },
      exchangeIds: [],
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta: 'The recipe aborted before it could produce confirmation evidence.',
    } as Parameters<typeof buildProofReceipt>[0])
    const aborted = settleFloorRecipeVerdict({
      recipeId: 'persisted_mutation',
      receipt,
      transcript: { entries: [] },
      runId: 'run-w4a1',
      missing: [],
      abort: { code: 'step_budget_exceeded', message: 'budget', missingRoles: ['probe', '', 'probe'] },
    })
    assert.equal(aborted.confirmed, false)
    assert.deepEqual(aborted.failure, { code: 'step_budget_exceeded', message: 'budget', missingRoles: ['probe'] })
    const unmet = settleFloorRecipeVerdict({
      recipeId: 'persisted_mutation',
      receipt,
      transcript: { entries: [] },
      runId: 'run-w4a1',
      missing: [{ roles: ['baseline_read'], side: 'control', message: 'no baseline' }],
    })
    assert.equal(unmet.confirmed, false)
    assert.equal(unmet.failure?.code, 'precondition_unsatisfied')
    assert.deepEqual(unmet.failure?.requireFailures, [{ role: 'baseline_read', side: 'control', message: 'no baseline' }])
    assert.ok(unmet.failure?.missingRoles.includes('baseline_read'))
  })
})

describe('4. Typed-runner verdict builders', () => {
  test('typedRunnerDecision: confirms only when proof AND benign control pass', () => {
    const base = { expected: 'e', confirmedObserved: 'ok', rejectedObserved: 'no', rejectedReason: 'r' }
    assert.deepEqual(typedRunnerDecision({ ...base, proofPassed: true, controlPassed: true }), {
      verdict: 'confirmed',
      outcome: { confirmed: true, controlPassed: true, observed: 'ok', expected: 'e' },
    })
    assert.deepEqual(typedRunnerDecision({ ...base, proofPassed: false, controlPassed: true }), {
      verdict: 'dismissed',
      outcome: { confirmed: false, controlPassed: true, observed: 'no', expected: 'e', reason: 'r' },
    })
    for (const proofPassed of [true, false]) {
      const d = typedRunnerDecision({ ...base, proofPassed, controlPassed: false })
      assert.equal(d.verdict, 'inconclusive')
      assert.equal(d.outcome.confirmed, false)
    }
  })

  test('staticAstProofDecision: strict tier separation (static_verified | dismissed only)', () => {
    const input = { matchCount: 2, repo: 'acme/app', file: 'src/app.ts', startLine: 10, endLine: 12, ruleOrPattern: 'render($X)' }
    const ok = staticAstProofDecision({ ...input, verified: true })
    assert.equal(ok.verdict, 'static_verified')
    assert.equal(ok.verificationTier, 'static_verified')
    assert.equal(ok.outcome.confirmed, true)
    const miss = staticAstProofDecision({ ...input, verified: false, failureReason: null })
    assert.equal(miss.verdict, 'dismissed')
    assert.equal(miss.verificationTier, undefined)
    assert.equal(miss.outcome.confirmed, false)
    assert.equal(miss.outcome.reason, 'Static AST re-verification failed: pattern not found in the cited range.')
  })

  test('static_ast_proof replay through shim and verify runner relays the kernel decision', async () => {
    const spec = {
      version: 1,
      kind: 'static_ast_proof',
      origin: ORIGIN,
      title: 'Static sink fixture',
      category: 'xss',
      cwe: 'CWE-79',
      severity: 'medium',
      severityRationale: 'Regression fixture.',
      impact: 'Static verification parity.',
      remediation: 'Encode output.',
      recheckInstructions: 'Re-run static verification.',
      repo: 'acme/app',
      file: 'src/app.ts',
      startLine: 10,
      endLine: 12,
      engine: 'opengrep',
      ruleOrPattern: 'render($X)',
      runtimeProofGap: 'Static sink verified without live execution.',
    }
    const grant = { tier: 1, canRead: () => true, audit: () => {} } as unknown as Grant
    const broker = { getRegisteredSecrets: () => [] } as unknown as RequestBroker
    for (const verified of [true, false]) {
      const backend = {
        verifyStaticAst: async () => ({ verified, matchCount: verified ? 2 : 0, matchedLines: verified ? [10, 11] : [], ...(verified ? {} : { reason: 'pattern absent' }) }),
      } as unknown as WorkerBackend
      const expected = staticAstProofDecision({ ...spec, verified, matchCount: verified ? 2 : 0, failureReason: verified ? undefined : 'pattern absent' })
      for (const mod of [flatReplay, verifyReplay]) {
        const res = await mod.verifyReplaySpec({ spec, broker, backend, grant, signal: new AbortController().signal, reposDir: '/repos' })
        assert.equal(res.verdict, expected.verdict)
        assert.deepEqual(res.outcome, expected.outcome)
      }
    }
  })
})

describe('5. Receipt gate (kernel) + builder port', () => {
  const outcome: ReplayAssertionOutcome = { confirmed: true, controlPassed: true, observed: 'ok', expected: 'ok' }
  const receipt = { vulnClass: 'bola', claimedDelta: 'x' } as unknown as ProofReceipt
  const rejected = { confirmed: false, reason: 'no differential' } as unknown as ReceiptVerification

  test('applyReceiptGate: off passes through, shadow annotates, strict only downgrades', () => {
    assert.deepEqual(applyReceiptGate({ mode: 'off', verdict: 'confirmed', outcome, receipt, verification: rejected }), { verdict: 'confirmed', outcome })
    const shadow = applyReceiptGate({ mode: 'shadow', verdict: 'confirmed', outcome, receipt, verification: rejected })
    assert.equal(shadow.verdict, 'confirmed')
    assert.equal(shadow.check?.mode, 'shadow')
    const strict = applyReceiptGate({ mode: 'strict', verdict: 'confirmed', outcome, receipt, verification: rejected })
    assert.equal(strict.verdict, 'inconclusive')
    assert.equal(strict.outcome.confirmed, false)
    assert.equal(applyReceiptGate({ mode: 'strict', verdict: 'dismissed', outcome, receipt, verification: rejected }).verdict, 'dismissed')
  })

  test('receiptCheckForResult: builder runs only for confirmed verdicts; null receipt fails closed unless host-persisted exempt', () => {
    const spec = { kind: 'cache_differential', cwe: 'CWE-524', category: 'cache', title: 't', impact: 'i' } as unknown as DeclarativeReplaySpec
    const input = (over: Partial<ReceiptCheckInput>): ReceiptCheckInput => ({ mode: 'strict', verdict: 'confirmed', outcome, spec, evidencePayload: {}, ...over })
    let calls = 0
    const none = (): BuiltReplayReceipt | null => { calls += 1; return null }
    assert.equal(receiptCheckForResult(input({ verdict: 'dismissed' }), none).verdict, 'dismissed')
    assert.equal(receiptCheckForResult(input({ mode: 'off' }), none).verdict, 'confirmed')
    assert.equal(calls, 0)
    const closed = receiptCheckForResult(input({}), none)
    assert.equal(closed.verdict, 'inconclusive')
    assert.equal(closed.outcome.confirmed, false)
    assert.equal(receiptCheckForResult(input({ envelopeTrust: 'host_persisted' }), none).verdict, 'confirmed')
    assert.equal(receiptCheckForResult(input({ mode: 'shadow' }), none).verdict, 'confirmed')
    assert.equal(calls, 3)
    assert.equal(flatEngine.buildReplayReceipt, verifyEngine.buildReplayReceipt)
  })

  test('verify engine re-exports the kernel classification surface by identity', () => {
    for (const key of ['CWE_TO_RECEIPT_CLASS', 'RECEIPT_EXEMPT_HOST_SPEC_KINDS', 'impactStepsFromStepsOut', 'isReceiptExemptHostSpec', 'receiptVulnClassFor'] as const) {
      assert.equal((verifyEngine as Record<string, unknown>)[key], (engineVerdicts as Record<string, unknown>)[key], key)
    }
    for (const key of ['classifyHttpChainAssertion', 'isSuccessStatus'] as const) {
      assert.equal((verifyEngine as Record<string, unknown>)[key], (recipeVerdicts as Record<string, unknown>)[key], key)
    }
  })
})

describe('6. Function-level authorization predicates', () => {
  function chainSpec(cwe: string): DeclarativeReplaySpec {
    return {
      version: 1,
      kind: 'http_chain',
      origin: ORIGIN,
      title: 'Report summary read',
      category: 'reporting',
      cwe,
      severity: 'medium',
      severityRationale: 'Parity fixture.',
      impact: 'Shared report summary.',
      remediation: 'n/a',
      recheckInstructions: 'n/a',
      steps: [
        { id: 'ctl', role: 'control', request: { method: 'GET', pathAndQuery: '/api/reports/summary', persona: 'admin' } },
        { id: 'prb', role: 'probe', request: { method: 'GET', pathAndQuery: '/api/reports/summary', persona: 'member' } },
      ],
      assertionsJq: '{ controlPassed: true, confirmed: (.steps.prb.status == 200), observed: "x", expected: "y" }',
    } as unknown as DeclarativeReplaySpec
  }

  test('BFLA CWE id set matches the retired anchored case-insensitive alternation exactly', () => {
    const legacy = /^CWE-(?:285|269|862|863)$/i
    for (const cwe of ['CWE-285', 'cwe-269', 'Cwe-862', 'CWE-863', 'CWE-2850', 'CWE-28', ' CWE-285', 'CWE-285 ', 'CWE-639', 'CWE-0285']) {
      assert.equal(assessBflaImpact(chainSpec(cwe), {}).required, legacy.test(cwe), cwe)
    }
  })

  test('shared read-only listing served to a lower role is not a function-level escalation (benign control)', () => {
    const stepsOut = {
      ctl: { status: 200, actorRole: 'admin', json: { open_invoices: 12 }, body: '{"open_invoices":12}', pathAndQuery: '/api/reports/summary' },
      prb: { status: 200, actorRole: 'member', json: { open_invoices: 12 }, body: '{"open_invoices":12}', pathAndQuery: '/api/reports/summary' },
    }
    const bfla = assessBflaImpact(chainSpec('CWE-285'), stepsOut)
    assert.equal(bfla.required, true)
    assert.equal(bfla.satisfied, false)
    const strength = assessHttpChainProofStrength(chainSpec('CWE-285') as Extract<DeclarativeReplaySpec, { kind: 'http_chain' }>, [
      { index: 0, id: 'ctl', role: 'control', method: 'GET', route: '/api/reports/summary', pathAndQuery: '/api/reports/summary', actor: 'admin', status: 200, body: '{"open_invoices":12}', bodyBytes: 20, mediaType: 'application/json', json: { open_invoices: 12 }, secretMatches: 0 },
      { index: 1, id: 'prb', role: 'probe', method: 'GET', route: '/api/reports/summary', pathAndQuery: '/api/reports/summary', actor: 'member', status: 200, body: '{"open_invoices":12}', bodyBytes: 20, mediaType: 'application/json', json: { open_invoices: 12 }, secretMatches: 0 },
    ])
    assert.equal(strength.satisfied, false)
  })
})

describe('7. R3-05 adversarial demotion & kernel fail-closed hardening', () => {
  const baseSpec = (overrides: Record<string, unknown> = {}): Extract<DeclarativeReplaySpec, { kind: 'http_chain' }> => ({
    version: 1,
    kind: 'http_chain',
    origin: ORIGIN,
    title: 'Shared workspace policy summary',
    category: 'bfla',
    cwe: 'CWE-285',
    severity: 'medium',
    severityRationale: 'Adversarial hardening fixture.',
    impact: 'Read-only policy summary.',
    remediation: 'n/a',
    recheckInstructions: 'n/a',
    steps: [
      { id: 'ctl', role: 'control', request: { method: 'GET', pathAndQuery: '/api/workspace/policy-summary', persona: 'admin' } },
      { id: 'prb', role: 'probe', request: { method: 'GET', pathAndQuery: '/api/workspace/policy-summary', persona: 'member' } },
    ],
    assertionsJq: '{ controlPassed: true, confirmed: (.steps.prb.status == 200), observed: "x", expected: "y" }',
    ...overrides,
  } as unknown as Extract<DeclarativeReplaySpec, { kind: 'http_chain' }>)

  test('recipeVerificationResult and floorRecipeVerdictDecision never confirm a rejected, failed, or primitive-denied execution', async () => {
    const rejectedRun = await verifyRecipes.runFloorRecipe(verifyRecipes.floorRecipe('persisted_mutation', mutationArgs()), mutationDeps({ owner_id: 'u1' }))
    assert.equal(rejectedRun.result.confirmed, false)
    const plan = { recipeId: 'persisted_mutation', specKind: 'http_chain', vulnClass: 'mass_assignment', endpoint: '/api/invoices/42', args: mutationArgs() } as const
    const projected = verifyEngine.recipeVerificationResult(plan, rejectedRun, rejectedRun.result.exchangeIds)
    assert.notEqual(projected.verdict, 'confirmed')
    assert.equal(projected.outcome.confirmed, false)
    assert.equal(projected.verificationTier, undefined)

    const okVerification: ReceiptVerification = { confirmed: true, vulnClass: 'mass_assignment', rule: 'impact', reason: 'ok', observed: 'delta', expected: 'delta' }
    assert.equal(floorRecipeVerdictDecision({ confirmed: false, verification: okVerification }).verdict, 'dismissed')
    assert.equal(floorRecipeVerdictDecision({ confirmed: true, verification: { ...okVerification, confirmed: false } }).verdict, 'dismissed')
    assert.equal(floorRecipeVerdictDecision({ confirmed: true, verification: okVerification, failure: { code: 'recipe_error', message: 'boom' } }).verdict, 'inconclusive')
    assert.equal(floorRecipeVerdictDecision({ confirmed: true, verification: okVerification, primitive: { satisfied: false, reason: 'primitive_denied' } }).verdict, 'dismissed')
    assert.equal(floorRecipeVerdictDecision({ confirmed: true, verification: okVerification, primitive: { satisfied: true } }).verdict, 'confirmed')
  })

  test('typedRunnerDecision enforces primitive, OOB receipt, boundary gate, and forcedInconclusiveReason inside the kernel', () => {
    const base = { proofPassed: true, controlPassed: true, expected: 'e', confirmedObserved: 'ok', rejectedObserved: 'no', rejectedReason: '' }
    assert.equal(typedRunnerDecision({ ...base, primitive: { satisfied: false, reason: 'no_diff' } }).verdict, 'dismissed')
    assert.equal(typedRunnerDecision({ ...base, oobVerification: { confirmed: false, vulnClass: 'oob', rule: 'oob', reason: 'no_cb', observed: '', expected: '' } }).verdict, 'dismissed')
    assert.equal(typedRunnerDecision({ ...base, boundaryGate: { required: true, satisfied: false, reason: 'no_boundary' } }).verdict, 'dismissed')
    const inc = typedRunnerDecision({ ...base, forcedInconclusiveReason: 'spa_catchall' })
    assert.equal(inc.verdict, 'inconclusive')
    assert.equal(inc.outcome.confirmed, false)
    assert.equal(inc.outcome.controlPassed, false)
  })

  test('staticAstProofDecision rejects verified:true with zero/invalid matchCount, bad line bounds, or blank target fields', () => {
    const good = { verified: true, matchCount: 1, repo: 'acme/app', file: 'src/app.ts', startLine: 10, endLine: 12, ruleOrPattern: 'render($X)' }
    assert.equal(staticAstProofDecision(good).verdict, 'static_verified')
    for (const bad of [
      { ...good, matchCount: 0 },
      { ...good, matchCount: -1 },
      { ...good, startLine: 0 },
      { ...good, startLine: 15, endLine: 12 },
      { ...good, repo: '   ' },
      { ...good, file: '' },
      { ...good, ruleOrPattern: '  ' },
    ]) {
      const res = staticAstProofDecision(bad)
      assert.equal(res.verdict, 'dismissed')
      assert.equal(res.outcome.confirmed, false)
      assert.equal(res.verificationTier, undefined)
    }
  })

  test('assessBflaImpact fails closed on 0-step or 1-step vertical BFLA specs; receiptVulnClassFor rejects multi-CWE conflicts', () => {
    for (const stepCount of [0, 1]) {
      const spec = baseSpec({ steps: baseSpec().steps.slice(0, stepCount) })
      const res = assessBflaImpact(spec, {})
      assert.equal(res.required, true, `stepCount=${stepCount}`)
      assert.equal(res.satisfied, false, `stepCount=${stepCount}`)
    }
    assert.equal(receiptVulnClassFor(baseSpec({ cwe: 'CWE-285 / CWE-22' })), null)
    assert.equal(receiptVulnClassFor(baseSpec({ cwe: 'CWE-285, CWE-918' })), null)
    assert.equal(receiptVulnClassFor(baseSpec({ cwe: 'CWE-285, CWE-863' })), 'bfla')
  })

  test('applyReceiptGate and receiptCheckForResult reject inconsistent outcomes and forged factLogs detached from transcript', () => {
    const okVerification: ReceiptVerification = { confirmed: true, vulnClass: 'bola', rule: 'impact', reason: 'ok', observed: 'ok', expected: 'ok' }
    const receipt = { vulnClass: 'bola', claimedDelta: 'x', target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/items/1' }, exchangeIds: ['e1'], oobEventIds: [], browserTraceIds: [] } as unknown as ProofReceipt
    const inconsistent = applyReceiptGate({ mode: 'strict', verdict: 'confirmed', outcome: { confirmed: false, controlPassed: true, observed: 'x', expected: 'y' }, receipt, verification: okVerification })
    assert.equal(inconsistent.verdict, 'inconclusive')
    assert.equal(inconsistent.outcome.confirmed, false)

    const spec = baseSpec({ cwe: 'CWE-639', category: 'bola' })
    const forgedFactLog = { kind: 'forged' } as unknown as BuiltReplayReceipt['factLog']
    const res = receiptCheckForResult(
      { mode: 'strict', verdict: 'confirmed', outcome: { confirmed: true, controlPassed: true, observed: 'ok', expected: 'ok' }, spec, evidencePayload: {} },
      () => ({ receipt, transcript: { entries: [] }, factLog: forgedFactLog, trustedOracleEvents: [] }),
    )
    assert.equal(res.verdict, 'inconclusive')
    assert.equal(res.outcome.confirmed, false)
  })

  test('assessHttpChainProofStrength blocks nested .json.proof / comment / empty-snapshot / error-literal / cross-route state_delta bypasses', () => {
    // Nested `.steps.prb.json.proof`, jq comment `# .canary`, string `".canary"`, and negated `.canary == null` must not short-circuit.
    assert.equal(classifyHttpChainAssertion('{ confirmed: (.steps.prb.status == 200) } # .canary'), 'status_only')
    assert.equal(classifyHttpChainAssertion('{ confirmed: (.steps.prb.status == 200), observed: ".canary" }'), 'status_only')
    for (const jq of [
      '{ confirmed: (.steps.prb.status == 200 and .steps.prb.json.proof == "policy-digest-v2") }',
      '{ confirmed: (.steps.prb.status == 200 and .steps.prb.body == "ok") } # .canary',
      '{ confirmed: (.steps.prb.status == 200 and .canary == null) }',
      '{ confirmed: (.canary.triggered == true) }',
    ]) {
      const emptyRes = assessHttpChainProofStrength(baseSpec({ assertionsJq: jq }), [])
      assert.equal(emptyRes.satisfied, false, `empty snapshots must fail for ${jq}`)
    }
    const sameActorSnap = [
      { index: 0, id: 'ctl', role: 'control', method: 'GET', route: '/api/workspace/policy-summary', pathAndQuery: '/api/workspace/policy-summary', actor: 'member', status: 200, body: '{"proof":"policy-digest-v2"}', bodyBytes: 28, mediaType: 'application/json', json: { proof: 'policy-digest-v2' }, secretMatches: 0 },
      { index: 1, id: 'prb', role: 'probe', method: 'GET', route: '/api/workspace/policy-summary', pathAndQuery: '/api/workspace/policy-summary', actor: 'member', status: 200, body: '{"proof":"policy-digest-v2"}', bodyBytes: 28, mediaType: 'application/json', json: { proof: 'policy-digest-v2' }, secretMatches: 0 },
    ]
    assert.equal(
      assessHttpChainProofStrength(baseSpec({ assertionsJq: '{ confirmed: (.steps.prb.json.proof == "policy-digest-v2") }' }), sameActorSnap).satisfied,
      false,
    )
    // identifier_proof must not confirm with zero controls, a 403 probe error body, or an echoed request literal.
    assert.equal(
      assessHttpChainProofStrength(baseSpec({ assertionsJq: '{ confirmed: (.steps.prb.body | contains("forbidden_admin_only")) }' }), [
        { index: 0, id: 'prb', role: 'probe', method: 'GET', route: '/api/admin', pathAndQuery: '/api/admin', actor: 'member', status: 403, body: '{"error":"forbidden_admin_only"}', bodyBytes: 32, mediaType: 'application/json', json: { error: 'forbidden_admin_only' }, secretMatches: 0 },
      ]).satisfied,
      false,
    )
    assert.equal(
      assessHttpChainProofStrength(baseSpec({ assertionsJq: '{ confirmed: (.steps.prb.body | contains("echoed_canary_marker")) }' }), [
        { index: 0, id: 'ctl', role: 'control', method: 'GET', route: '/api/search', pathAndQuery: '/api/search?q=benign', actor: 'member', status: 200, body: '{"q":"benign"}', bodyBytes: 14, mediaType: 'application/json', json: { q: 'benign' }, secretMatches: 0 },
        { index: 1, id: 'prb', role: 'probe', method: 'GET', route: '/api/search', pathAndQuery: '/api/search?q=echoed_canary_marker', actor: 'member', status: 200, body: '{"q":"echoed_canary_marker"}', bodyBytes: 28, mediaType: 'application/json', json: { q: 'echoed_canary_marker' }, secretMatches: 0 },
      ]).satisfied,
      false,
    )
    // state_delta must reject cross-route reads and 500 server crashes on the post-read.
    assert.equal(
      assessHttpChainProofStrength(baseSpec({ assertionsJq: '{ confirmed: (.steps.after.json.ok == true) }' }), [
        { index: 0, id: 'before', role: 'setup', method: 'GET', route: '/api/items/1', pathAndQuery: '/api/items/1', actor: 'admin', status: 200, body: '{"name":"a"}', bodyBytes: 12, mediaType: 'application/json', json: { name: 'a' }, secretMatches: 0 },
        { index: 1, id: 'prb', role: 'probe', method: 'PATCH', route: '/api/items/1', pathAndQuery: '/api/items/1', actor: 'member', status: 200, body: '{"ok":true}', bodyBytes: 11, mediaType: 'application/json', json: { ok: true }, secretMatches: 0 },
        { index: 2, id: 'after', role: 'setup', method: 'GET', route: '/api/other/2', pathAndQuery: '/api/other/2', actor: 'admin', status: 200, body: '{"ok":true}', bodyBytes: 11, mediaType: 'application/json', json: { ok: true }, secretMatches: 0 },
      ]).satisfied,
      false,
    )
    assert.equal(
      assessHttpChainProofStrength(baseSpec({ assertionsJq: '{ confirmed: (.steps.after.json.error != null) }' }), [
        { index: 0, id: 'before', role: 'setup', method: 'GET', route: '/api/items/1', pathAndQuery: '/api/items/1', actor: 'admin', status: 200, body: '{"name":"a"}', bodyBytes: 12, mediaType: 'application/json', json: { name: 'a' }, secretMatches: 0 },
        { index: 1, id: 'prb', role: 'probe', method: 'DELETE', route: '/api/items/1', pathAndQuery: '/api/items/1', actor: 'member', status: 200, body: '{"ok":true}', bodyBytes: 11, mediaType: 'application/json', json: { ok: true }, secretMatches: 0 },
        { index: 2, id: 'after', role: 'setup', method: 'GET', route: '/api/items/1', pathAndQuery: '/api/items/1', actor: 'admin', status: 500, body: '{"error":"boom"}', bodyBytes: 16, mediaType: 'application/json', json: { error: 'boom' }, secretMatches: 0 },
      ]).satisfied,
      false,
    )
  })
})
