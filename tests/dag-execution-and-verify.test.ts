/**
 * Execution / exec-verify layer DAG guard (Council 15 Phase 2B).
 *
 * - The `Execution` scheduler (`execution.ts` + its `orchestration/execution-*` class-chain layers) never
 *   imports the confirmation kernel or `lifecycle.ts`. The run-liveness checker lives in
 *   `orchestration/execution-liveness.ts` and the proof-receipt mode resolution in the verify layer.
 * - The inline verifier (`verify/inline/exec-verify*.ts`) never imports `orchestration`. Its exchange
 *   primitives live in `verify/inline/exec-verify-exchange.ts`, which `orchestration/exec-exchange.ts`
 *   re-exports.
 * - Every moved module is re-exported as the SAME binding (one authoritative path).
 *
 * Residual upward edges outside this stream's lease are pinned down-only: new ones fail.
 */
import assert from 'node:assert/strict'
import { readdirSync } from 'node:fs'
import { join, resolve } from 'node:path'
import test, { describe } from 'node:test'
import { fileURLToPath } from 'node:url'
import { DEFAULT_LAYER_MAP, loadLayerMap } from '../scripts/check-extension-footprint.ts'
import { createLayerResolver } from '../scripts/check-layer-boundaries.ts'
import { extractResolvedImports, loadResolverConfig } from '../scripts/lib/ts-imports.ts'
import * as execExchange from '../src/server/orchestration/exec-exchange.ts'
import * as liveness from '../src/server/orchestration/execution-liveness.ts'
import * as lifecycle from '../src/server/lifecycle.ts'
import { Execution } from '../src/server/execution.ts'
import { ExecutionContract } from '../src/server/orchestration/execution-contract.ts'
import { ExecutionGrants } from '../src/server/orchestration/execution-grants.ts'
import { ExecutionLanes } from '../src/server/orchestration/execution-lanes.ts'
import { ExecutionRunLifecycle } from '../src/server/orchestration/execution-run-lifecycle.ts'
import { ExecutionScheduling } from '../src/server/orchestration/execution-scheduling.ts'
import { proofReceiptMode } from '../src/server/proof-receipt.ts'
import * as execVerify from '../src/server/verify/inline/exec-verify.ts'
import * as verifyExchange from '../src/server/verify/inline/exec-verify-exchange.ts'
import { syncVerifyArtifactsToLedger } from '../src/server/verify/inline/exec-verify-ledger-sync.ts'
import { ExecVerifierReplay } from '../src/server/verify/inline/exec-verify-replay.ts'

const root = resolve(fileURLToPath(import.meta.url), '../..')
const map = loadLayerMap(join(root, DEFAULT_LAYER_MAP))
const resolver = createLayerResolver(map)
const config = loadResolverConfig(root)

function siblings(dir: string, prefix: string): string[] {
  return readdirSync(join(root, dir))
    .filter(f => f.startsWith(prefix) && f.endsWith('.ts'))
    .map(f => `${dir}/${f}`)
    .sort()
}

/** Cross-layer edges the layer map forbids (value edges need `allow.value`; type-only may use `allow.typeOnly`). */
function forbiddenEdges(files: readonly string[]): string[] {
  const out: string[] = []
  for (const from of files) {
    const fromLayer = resolver.layerOf(from)
    assert.ok(fromLayer, `${from} has no layer assignment`)
    const allow = map.allow[fromLayer]!
    for (const e of extractResolvedImports(from, config)) {
      if (!e.resolved || !e.isLocal) continue
      const toLayer = resolver.layerOf(e.resolved)
      if (!toLayer || toLayer === fromLayer) continue
      const ok =
        allow.value.includes(toLayer) || (e.kind !== 'value' && allow.typeOnly.includes(toLayer))
      if (!ok) out.push(`${from} -> ${e.resolved}`)
    }
  }
  return out.sort()
}

/**
 * Residual upward edges whose fix is outside this stream's lease (down-only: delete entries as they invert).
 * `new Execution(store)` defaults its runtime through `getAppRuntime()`, and dozens of suites construct it
 * without loading `app-runtime.ts`, so a register-on-load port would silently change their wiring.
 */
const RESIDUAL_UPWARD_EDGES = ['src/server/execution.ts -> src/server/app-runtime.ts']

const EXECUTION_FILES = [
  'src/server/execution.ts',
  ...siblings('src/server/orchestration', 'execution-'),
]
const EXEC_VERIFY_FILES = siblings('src/server/verify/inline', 'exec-verify')

describe('execution / exec-verify layer DAG', () => {
  test('the Execution scheduler and its class-chain layers add no upward edges', () => {
    assert.ok(
      EXECUTION_FILES.length >= 7,
      'execution facade + contract/lifecycle/grants/lanes/scheduling/liveness layers',
    )
    assert.deepEqual(forbiddenEdges(EXECUTION_FILES), RESIDUAL_UPWARD_EDGES)
  })

  test('the inline verifier never imports orchestration', () => {
    assert.ok(EXEC_VERIFY_FILES.includes('src/server/verify/inline/exec-verify-exchange.ts'))
    assert.deepEqual(forbiddenEdges(EXEC_VERIFY_FILES), [])
  })
})

describe('moved modules re-export one authoritative binding', () => {
  test('lifecycle.ts re-exports the orchestration liveness checker', () => {
    assert.equal(lifecycle.checkRunLiveness, liveness.checkRunLiveness)
    assert.equal(lifecycle.emitRunLivenessViolations, liveness.emitRunLivenessViolations)
    assert.equal(lifecycle.clearRunLivenessState, liveness.clearRunLivenessState)
    assert.equal(lifecycle.BOARD_MEMBER_IDLE_GRACE_MS, liveness.BOARD_MEMBER_IDLE_GRACE_MS)
  })

  test('exec-exchange.ts re-exports the verify-layer exchange primitives', () => {
    assert.equal(execExchange.ExecServiceModule, verifyExchange.ExecServiceModule)
    assert.equal(execExchange.recordBrokerExchange, verifyExchange.recordBrokerExchange)
    assert.equal(execExchange.createExchangeRecorder, verifyExchange.createExchangeRecorder)
    assert.equal(
      execExchange.recordReportedFindingCoverage,
      verifyExchange.recordReportedFindingCoverage,
    )
    assert.equal(execExchange.findFindingRow, verifyExchange.findFindingRow)
    assert.equal(typeof execExchange.llmRunHooks, 'function')
  })

  test('exec-verify.ts re-exports the ledger sync and extends the replay layer', () => {
    assert.equal(execVerify.syncVerifyArtifactsToLedger, syncVerifyArtifactsToLedger)
    assert.equal(Object.getPrototypeOf(execVerify.ExecVerifier), ExecVerifierReplay)
    assert.equal(Object.getPrototypeOf(ExecVerifierReplay), verifyExchange.ExecServiceModule)
    for (const m of [
      'runRetestJob',
      'backendSupportsVerifyScript',
      'restoreSupersededDependents',
      'verifyBaselineJob',
    ]) {
      assert.equal(
        typeof (execVerify.ExecVerifier.prototype as unknown as Record<string, unknown>)[m],
        'function',
        m,
      )
    }
  })
})

describe('Execution class chain', () => {
  test('Execution -> Scheduling -> Lanes -> Grants -> RunLifecycle -> Contract', () => {
    const chain: unknown[] = []
    for (let c: unknown = Execution; c && c !== Function.prototype; c = Object.getPrototypeOf(c))
      chain.push(c)
    assert.deepEqual(chain, [
      Execution,
      ExecutionScheduling,
      ExecutionLanes,
      ExecutionGrants,
      ExecutionRunLifecycle,
      ExecutionContract,
    ])
  })

  test('scheduler entry points resolve on the Execution prototype chain', () => {
    const proto = Execution.prototype as unknown as Record<string, unknown>
    for (const m of [
      'start',
      'stop',
      'wake',
      'disposeRun',
      'deleteRun',
      'drainPendingOob',
      'runPatchWorkflow',
      'buildGrant',
      'getRunActor',
    ]) {
      assert.equal(typeof proto[m], 'function', m)
    }
  })
})

describe('effectiveProofReceiptMode (run.effective_config telemetry)', () => {
  /** Reference semantics of the inline resolution it replaced in `Execution.ensureEffectiveConfigRecorded`. */
  function reference(env: Record<string, string | undefined>): string {
    try {
      return proofReceiptMode(env)
    } catch {
      return (env.KOVO_PROOF_RECEIPT ?? 'strict').trim().toLowerCase() || 'strict'
    }
  }

  test('matches the kernel mode, or the normalized raw value when the kernel rejects it', () => {
    const envs: Array<Record<string, string | undefined>> = [
      {},
      { KOVO_PROOF_RECEIPT: 'off' },
      { KOVO_PROOF_RECEIPT: ' Strict ' },
      { KOVO_PROOF_RECEIPT: 'shadow' },
      { KOVO_PROOF_RECEIPT: 'shadow', NODE_ENV: 'test' },
      { KOVO_PROOF_RECEIPT: ' Bogus-Mode ' },
      { KOVO_PROOF_RECEIPT: '   ' },
    ]
    for (const env of envs)
      assert.equal(execVerify.effectiveProofReceiptMode(env), reference(env), JSON.stringify(env))
  })

  test('a rejected shadow request outside NODE_ENV=test records its raw value instead of throwing', () => {
    assert.equal(execVerify.effectiveProofReceiptMode({ KOVO_PROOF_RECEIPT: ' SHADOW ' }), 'shadow')
  })
})
