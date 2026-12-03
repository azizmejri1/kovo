// @isolated: merged slow boundary-auth suite (4.7s seed) with process-global console mutation
/**
 * Architecture platform, store & boundary suite.
 *
 * Consolidates the former per-proposal arch suites for platform lifecycle (execution/lab-runner signal
 * hooks, live exit hooks), the store repository split (thin `Store` facade over projects/runs/findings
 * repos), the boundary layer (scope, egress, custody, browser launch, auth adapters), and the
 * runtime/llm + runtime/sandbox + retry-governor split with worker analyzers.
 * Each former file lives in its own `describe` block with its original cases and assertions unchanged.
 */

import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { EventEmitter } from 'node:events'
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, posix, relative, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import vm from 'node:vm'
import ts from 'typescript'
import {
  inspectReexportShim,
  loadRepoMoveLedger,
  resolveCanonicalPath,
  validateLedgerEntries,
} from '../scripts/lib/path-aliases.ts'
import { newProject, newRun, personaLoginAdapters } from '../src/domain.ts'
import { browserSessionAuthAdapter } from '../src/server/boundary/auth/adapters/browser-session.ts'
import { PersonaAuthError, PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { createAuthAdapterRegistry, defaultAuthAdapterRegistry } from '../src/server/boundary/auth/registry.ts'
import type {
  AuthAdapter,
  AuthAdapterContext,
  AuthStrategyHost,
  BrowserSessionAuthRequest,
  CredentialAuthAdapter,
  CredentialAuthRequest,
} from '../src/server/boundary/auth/spi.ts'
import { installBrowserContextEgressGuards, newHardenedBrowserContext } from '../src/server/boundary/browser/launch.ts'
import type { BrowserGuardRoute, BrowserGuardWebSocketRoute } from '../src/server/boundary/browser/launch.ts'
import * as derived from '../src/server/boundary/custody/derived.ts'
import * as principal from '../src/server/boundary/custody/principal.ts'
import { createCustodyVault, defaultCustodyVault } from '../src/server/boundary/custody/spi.ts'
import * as vault from '../src/server/boundary/custody/vault.ts'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import * as gateway from '../src/server/boundary/egress/gateway.ts'
import { createEgressBoundary, defaultEgressBoundary } from '../src/server/boundary/egress/spi.ts'
import * as policy from '../src/server/core/scope/policy.ts'
import type { ScopePolicy } from '../src/server/core/scope/policy.ts'
import { createScopeEvaluator, defaultScopeEvaluator } from '../src/server/core/scope/spi.ts'
import { execution, Execution } from '../src/server/execution.ts'
import { bindLabSignalHooks, LabRunner } from '../src/server/lab-runner.ts'
import * as resourceHarvest from '../src/server/resource-harvest.ts'
import * as kernelRetryGovernor from '../src/server/retry-governor.ts'
import {
  deriveBooleanRemediationCode,
  deriveImpactRemediationCode,
  isCompositeRejectedOracleCode,
  isPositiveRemediationOracleCode,
  isTypedOracleRemediationCode,
  isUnbuildableReceiptOracleCode,
} from '../src/server/retry-governor.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import {
  clampRateLimitCooldownMs,
  decideProfileCooldown,
  FAILURE_POLICY,
  failureKindPolicy,
  isTransientFailureStatus,
  poolFailureCooldownUntilMs,
  resolveStatusFailureRule,
} from '../src/server/runtime/llm/failure-policy.ts'
import { ModelPool, orderProfiles } from '../src/server/runtime/llm/model-pool.ts'
import type { ModelPoolFailure } from '../src/server/runtime/llm/model-pool.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import {
  classifyProviderFailure,
  ProviderFailureError,
  orderProfiles as providerOrderProfiles,
} from '../src/server/runtime/llm/provider.ts'
import {
  computeProviderRetryBackoffMs,
  consumeLatestProviderFailureForProfile,
  defaultRetryGovernor,
  isProviderFailureCode,
  noteLatestProviderFailureForProfile,
  peekLatestProviderFailureForProfile,
  RetryGovernor,
} from '../src/server/runtime/llm/retry-backoff.ts'
import type { RetryEvaluationInput } from '../src/server/runtime/llm/retry-backoff.ts'
import { dockerSandboxRuntime } from '../src/server/runtime/sandbox/runtimes/docker.ts'
import { SANDBOX_RUNTIMES } from '../src/server/runtime/sandbox/runtimes/index.ts'
import { processSandboxRuntime } from '../src/server/runtime/sandbox/runtimes/process.ts'
import { createSandboxRuntimeRegistry } from '../src/server/runtime/sandbox/spi.ts'
import type { ProcessSandboxDeps } from '../src/server/runtime/sandbox/spi.ts'
import {
  installLiveExitHooks,
  LinuxWorkerBackend,
  sastEngineSchema,
} from '../src/server/runtime/sandbox/worker-backend.ts'
import type { WorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import * as storeFindings from '../src/server/storage/repos/findings.ts'
import * as storeRuns from '../src/server/storage/repos/runs.ts'
import * as tables from '../src/server/storage/schema.ts'
import * as storeProjects from '../src/server/storage/store-projects.ts'
import * as storeSession from '../src/server/storage/store-session.ts'
import * as storeMod from '../src/server/store.ts'
import { store as defaultStore, Store } from '../src/server/store.ts'
import {
  ANALYZER_NAMES,
  ANALYZERS,
  diffResponse,
  isAnalyzerName,
  jwtInspect,
  runAnalyzer,
  secretScan,
  techFingerprint,
} from '../worker/analyzers.ts'
import type { AnalyzerName } from '../worker/analyzers.ts'
import { SAST_ENGINE_IDS, SAST_ENGINES } from '../worker/bridge.ts'
import { withEnv } from './helpers/with-env.ts'

// Consolidated from tests/arch-a2-platform.test.ts.
describe('A2 platform lifecycle and signal hooks', () => {
  const REPO_ROOT = resolve(import.meta.dirname, '..')

  function loadRunDataSseHelpers(): {
    SSE_REFRESH_DEBOUNCE_MS: number
    shouldRefreshRunShell: (eventKind: string) => boolean
    sseStreamSinceCursor: (initialCursor: number) => number
  } {
    const src = readFileSync(join(REPO_ROOT, 'src', 'components', 'run', 'data.tsx'), 'utf8')
    const startIdx = src.indexOf('export const SSE_REFRESH_DEBOUNCE_MS')
    const endIdx = src.indexOf('export function RunDataProvider(')
    assert.ok(startIdx >= 0 && endIdx > startIdx, 'Expected SSE helpers block in src/components/run/data.tsx')
    const helperSrc = src.slice(startIdx, endIdx)
    const { outputText } = ts.transpileModule(helperSrc, {
      compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
    })
    const mod = { exports: {} as Record<string, unknown> }
    vm.runInNewContext(outputText, { exports: mod.exports, module: mod })
    return mod.exports as {
      SSE_REFRESH_DEBOUNCE_MS: number
      shouldRefreshRunShell: (eventKind: string) => boolean
      sseStreamSinceCursor: (initialCursor: number) => number
    }
  }

  function withTempStore(fn: (ctx: { dir: string; store: Store }) => Promise<void> | void) {
    return async () => {
      const dir = mkdtempSync(join(tmpdir(), 'kovo-arch-a2-'))
      const store = new Store(dir, { ftsMode: 'preview' })
      try {
        await fn({ dir, store })
      } finally {
        store.close()
        rmSync(dir, { recursive: true, force: true })
      }
    }
  }

  // `src/actions.ts` is a thin server-function shim; its handler bodies live in the app-layer rpc modules.
  const ACTIONS_RPC_MODULES = ['github', 'lab', 'models', 'personas', 'projects', 'reports', 'run-projection', 'runs', 'scope-ranking']
  function readActionsWithRpcSource(): string {
    return [join('src', 'actions.ts'), ...ACTIONS_RPC_MODULES.map(m => join('src', 'server', 'app', 'rpc', `${m}.ts`))]
      .map(rel => readFileSync(join(REPO_ROOT, rel), 'utf8'))
      .join('\n')
  }

  test('LabRunner split-brain eliminated: actions.ts uses execution().labRunner with zero separate instances', withTempStore(({ store }) => {
    const actionsSrc = readActionsWithRpcSource()
    assert.equal(/\bnew\s+LabRunner\s*\(/.test(actionsSrc), false, 'actions.ts must not instantiate a second LabRunner')
    assert.equal(/\bsharedLabRunner\b/.test(actionsSrc), false, 'sharedLabRunner singleton must be removed from actions.ts')
    assert.equal(/execution\(\)\.labRunner|exec\.labRunner/.test(actionsSrc), true, 'actions.ts must read labRunner from execution()')

    // Execution singleton exposes one stable LabRunner instance across calls
    const execDir = mkdtempSync(join(tmpdir(), 'kovo-arch-a2-exec-'))
    const env = withEnv({ KOVO_DATA_DIR: execDir })
    try {
      const execA = execution()
      const execB = execution()
      assert.strictEqual(execA, execB)
      assert.strictEqual(execA.labRunner, execB.labRunner)
      assert.ok(execA.labRunner instanceof LabRunner)
    } finally {
      try { defaultStore().close() } catch { /* ignore */ }
      env[Symbol.dispose]()
      rmSync(execDir, { recursive: true, force: true })
    }

    // Explicitly injected LabRunner is also preserved identically on Execution
    const injected = new LabRunner()
    const customExec = new Execution(store, { labRunner: injected })
    assert.strictEqual(customExec.labRunner, injected)
  }))

  test('actions.ts eliminates 4x duplicate runData queries and all raw SQL preparation', () => {
    const actionsSrc = readActionsWithRpcSource()
    assert.equal(/\.client\.prepare\(/.test(actionsSrc), false, 'actions.ts must not contain raw SQL client.prepare calls')
    assert.equal(/db\.listEndpoints\(/.test(actionsSrc), false, 'runData must not re-query listEndpoints already returned by runDetail')
    assert.equal(/db\.listEndpointParams\(/.test(actionsSrc), false, 'runData must not re-query listEndpointParams already returned by runDetail')
    assert.equal(/db\.listApiDependencies\(/.test(actionsSrc), false, 'runData must not re-query listApiDependencies already returned by runDetail')
    assert.equal(/db\.listLabTelemetry\(/.test(actionsSrc), false, 'runData must not re-query listLabTelemetry already returned by runDetail')
    assert.equal(/db\.workspaceSummary\(/.test(actionsSrc), true, 'workspaceData must delegate to Store.workspaceSummary()')
    assert.equal(/\.runShellSummary\(/.test(actionsSrc), true, 'runShellData must delegate to Store.runShellSummary()')
  })

  test('Store.workspaceSummary and Store.runShellSummary match expected rollups and exclude superseded findings', withTempStore(({ store }) => {
    const projA = store.createProject({
      requestId: randomUUID(),
      name: 'Alpha App',
      seeds: ['https://alpha.example.com'],
      environment: 'public',
      includeSubdomains: true,
    })
    const projB = store.createProject({
      requestId: randomUUID(),
      name: 'Beta App',
      seeds: ['https://beta.example.com', 'https://api.beta.example.com'],
      environment: 'public',
      includeSubdomains: false,
    })

    const runA1 = store.createRun(newRun.parse({
      requestId: randomUUID(),
      projectId: projA.id,
      goal: 'First alpha sweep',
      capabilityTier: 1,
    }))
    const runA2 = store.createRun(newRun.parse({
      requestId: randomUUID(),
      projectId: projA.id,
      goal: 'Second alpha sweep',
      capabilityTier: 2,
    }))
    const runB1 = store.createRun(newRun.parse({
      requestId: randomUUID(),
      projectId: projB.id,
      goal: 'Beta baseline',
      capabilityTier: 1,
    }))

    // Give deterministic distinct timestamps
    const baseTs = Date.now() - 10_000
    store.client.prepare('UPDATE runs SET created_at = ? WHERE id = ?').run(baseTs, runA1.id)
    store.client.prepare('UPDATE runs SET created_at = ?, status = ?, phase = ? WHERE id = ?').run(baseTs + 1000, 'complete', 'report', runA2.id)
    store.client.prepare('UPDATE runs SET created_at = ? WHERE id = ?').run(baseTs + 2000, runB1.id)

    // Seed an assignment + 2 broker exchanges + 3 extra events on runA2
    const assignmentId = randomUUID()
    store.db.insert(tables.assignments).values({
      id: assignmentId,
      runId: runA2.id,
      phase: 'investigation',
      status: 'complete',
      scopeRevision: 1,
      goalRevision: 1,
      sessionId: `sess-${randomUUID()}`,
      parentFactIds: [],
      sourceOrigins: ['https://alpha.example.com'],
      title: 'Worker',
      objective: 'Check',
      createdAt: baseTs + 1000,
    }).run()
    const exchangeIds: string[] = []
    for (let i = 0; i < 2; i++) {
      const exId = randomUUID()
      exchangeIds.push(exId)
      store.db.insert(tables.brokerExchanges).values({
        id: exId,
        runId: runA2.id,
        assignmentId,
        scopeRevision: 1,
        origin: 'https://alpha.example.com',
        finalOrigin: 'https://alpha.example.com',
        redirectOrigins: [],
        method: 'GET',
        pathAndQuery: `/api/item/${i}`,
        status: 200,
        mediaType: 'application/json',
        reqHeaders: {},
        respHeaders: {},
        bodyPreview: '{}',
        bodySha256: 'abc',
        secretMatches: [],
        durationMs: 5,
        createdAt: baseTs + 1100 + i,
      }).run()
    }

    // Seed findings on runA2: 1 confirmed, 1 static_verified, 1 open, 1 superseded confirmed (must be excluded)
    const insertFinding = (runId: string, origin: string, status: string, supersededBy?: string) => {
      const fid = randomUUID()
      let replaySpecId: string | null = null
      if (status === 'confirmed') {
        replaySpecId = randomUUID()
        store.db.insert(tables.replaySpecs).values({
          id: replaySpecId,
          runId,
          findingId: fid,
          assignmentId,
          scopeRevision: 1,
          goalRevision: 1,
          spec: { version: 1, vulnClass: 'bola', steps: [], assertions: [] } as never,
          specSha256: `sha-${fid}`,
          sourceOrigins: [origin],
          verifiedInline: true,
          lastVerificationDiff: { verdict: 'confirmed' } as never,
          proofKind: 'agent_script',
          proofVerdict: 'confirmed',
          proofReceipt: {
            receipt: {
              vulnClass: 'bola',
              target: { origin },
              exchangeIds: [exchangeIds[0]!],
              oobEventIds: [],
              browserTraceIds: [],
              claimedDelta: 'cross-tenant read',
            },
            verification: {
              confirmed: true,
              vulnClass: 'bola',
              rule: 'bola',
              reason: 'verified',
              observed: '200',
              expected: '403',
            },
          },
          createdAt: baseTs + 1200,
        }).run()
      }
      store.db.insert(tables.findings).values({
        id: fid,
        runId,
        assetId: origin,
        goalRevision: 1,
        checkId: 'chain',
        caseId: fid,
        findingKind: 'multi_step_chain',
        replaySpecId,
        provenance: 'agent_only',
        verificationClass: status === 'confirmed' ? 'runtime_confirmed' : status === 'static_verified' ? 'static_advisory' : 'open_proof_gap',
        sourceOrigins: [origin],
        supersededByFindingId: supersededBy ?? null,
        finding: {
          id: fid,
          title: `Finding ${status}`,
          severity: 'high',
          status,
          summary: 'Summary',
          remediation: 'Fix',
          evidenceIds: [],
        } as never,
      }).run()
      return fid
    }

    const confirmedId = insertFinding(runA2.id, 'https://alpha.example.com', 'confirmed')
    insertFinding(runA2.id, 'https://alpha.example.com', 'static_verified')
    insertFinding(runA2.id, 'https://alpha.example.com', 'open')
    insertFinding(runA2.id, 'https://alpha.example.com', 'confirmed', confirmedId)

    store.event(runA2.id, 'fact.recorded', 'Fact 1')
    store.event(runA2.id, 'fact.recorded', 'Fact 2')

    const ws = store.workspaceSummary()
    assert.equal(ws.workspace.id, store.workspace.id)
    assert.equal(ws.projects.length, 2)

    const summaryA = ws.projects.find(p => p.id === projA.id)!
    assert.equal(summaryA.runCount, 2)
    assert.equal(summaryA.hostCount, 1)
    assert.ok(summaryA.latestRun)
    assert.equal(summaryA.latestRun.id, runA2.id)
    assert.equal(summaryA.latestRun.status, 'complete')
    assert.equal(summaryA.latestRun.phase, 'report')
    assert.equal(summaryA.latestRun.findingCount, 3) // excludes superseded
    assert.equal(summaryA.latestRun.confirmedCount, 1) // runtime_confirmed + confirmed, excludes static_verified, superseded & open

    const summaryB = ws.projects.find(p => p.id === projB.id)!
    assert.equal(summaryB.runCount, 1)
    assert.equal(summaryB.hostCount, 2)
    assert.equal(summaryB.latestRun?.id, runB1.id)
    assert.equal(summaryB.latestRun?.findingCount, 0)
    assert.equal(summaryB.latestRun?.confirmedCount, 0)

    // recentRuns ordered newest first: runB1, runA2, runA1
    assert.deepEqual(ws.recentRuns.map(r => r.id), [runB1.id, runA2.id, runA1.id])
    const recentA2 = ws.recentRuns.find(r => r.id === runA2.id)!
    assert.equal(recentA2.projectName, 'Alpha App')
    assert.equal(recentA2.findings, 3)
    assert.equal(recentA2.confirmedCount, 1)

    // runShellSummary returns all workspace runs newest first + exact exchange & event counts
    const shell = store.runShellSummary(runA2.id)
    assert.deepEqual(shell.runs.map(r => r.id), [runB1.id, runA2.id, runA1.id])
    assert.equal(shell.runs.find(r => r.id === runA2.id)?.findings, 3)
    assert.equal(shell.runs.find(r => r.id === runB1.id)?.projectName, 'Beta App')
    assert.equal(shell.counts.exchanges, 2)
    const expectedEvents = store.client.prepare('SELECT count(*) AS c FROM events WHERE run_id = ?').get(runA2.id) as { c: number }
    assert.equal(shell.counts.events, Number(expectedEvents.c))
    assert.ok(shell.counts.events >= 2)
  }))

  test('SSE stream helpers debounce refreshes, filter runShellData triggers, and resume from initial cursor', () => {
    const { SSE_REFRESH_DEBOUNCE_MS, shouldRefreshRunShell, sseStreamSinceCursor } = loadRunDataSseHelpers()
    assert.equal(SSE_REFRESH_DEBOUNCE_MS, 350)

    assert.equal(sseStreamSinceCursor(0), 0)
    assert.equal(sseStreamSinceCursor(128), 128)
    assert.equal(sseStreamSinceCursor(-1), 0)
    assert.equal(sseStreamSinceCursor(Number.NaN), 0)

    // Run-status / finding-count-changing events refresh runShellData
    for (const kind of [
      'run.paused',
      'run.resumed',
      'run.budget_paused',
      'run.created',
      'finding.updated',
      'finding.verified',
      'report.complete',
      'report.partial',
      'goal.revised',
      'scope.approved',
      'interrupted',
      'agent.script_proof_confirmed',
      'oob.receipt_confirmed',
    ]) {
      assert.equal(shouldRefreshRunShell(kind), true, `Expected ${kind} to refresh runShellData`)
    }

    // High-frequency telemetry / exchange / worker / planner ticks do NOT refresh runShellData
    for (const kind of [
      'broker.allowed',
      'broker.denied',
      'broker.route_circuit',
      'surface.probe',
      'fact.recorded',
      'board.message',
      'board.wakeup',
      'worker.started',
      'worker.complete',
      'planner.round',
      'phase0.discovery',
      'sast.run',
      'graph.compacted',
    ]) {
      assert.equal(shouldRefreshRunShell(kind), false, `Expected ${kind} NOT to refresh runShellData`)
    }

    const dataSrc = readFileSync(join(REPO_ROOT, 'src', 'components', 'run', 'data.tsx'), 'utf8')
    assert.equal(dataSrc.includes('?since=0'), false, 'EventSource must not hardcode ?since=0')
    assert.equal(dataSrc.includes('?since=${startCursor}'), true, 'EventSource must start from initial cursor')
    assert.equal(dataSrc.includes('clearTimeout(refreshTimer)'), true, 'Debounced refresh timer must be cleared on unmount')
  })

  test('worker-backend signal handler cleans containers without preempting sibling shutdown listeners', () => {
    // Case 1: Sibling SIGTERM listener registered BEFORE worker-backend hook (e.g. HTTP server + SQLite WAL)
    {
      const emitter = new EventEmitter()
      const order: string[] = []
      let exitCode: number | null = null

      emitter.once('SIGTERM', () => { order.push('server-sqlite-shutdown') })
      const hooks = installLiveExitHooks({
        target: emitter,
        cleanup: budgetMs => { order.push(`worker-cleanup:${budgetMs}`) },
        exit: code => { exitCode = code },
      })

      emitter.emit('SIGTERM')
      hooks.dispose()

      assert.deepEqual(order, ['worker-cleanup:2000', 'server-sqlite-shutdown'])
      assert.equal(exitCode, null, 'must NOT call process.exit when a sibling SIGTERM handler is registered before it')
    }

    // Case 2: Sibling SIGTERM listener registered AFTER worker-backend hook
    {
      const emitter = new EventEmitter()
      const order: string[] = []
      let exitCode: number | null = null

      const hooks = installLiveExitHooks({
        target: emitter,
        cleanup: budgetMs => { order.push(`worker-cleanup:${budgetMs}`) },
        exit: code => { exitCode = code },
      })
      emitter.once('SIGTERM', () => { order.push('late-sibling-shutdown') })

      emitter.emit('SIGTERM')
      hooks.dispose()

      assert.deepEqual(order, ['worker-cleanup:2000', 'late-sibling-shutdown'])
      assert.equal(exitCode, null, 'must NOT call process.exit when a sibling SIGTERM handler is registered after it')
    }

    // Case 3: Sibling SIGINT listener registered -> cleanup runs, no preemptive exit
    {
      const emitter = new EventEmitter()
      const order: string[] = []
      let exitCode: number | null = null

      emitter.once('SIGINT', () => { order.push('sigint-sibling') })
      const hooks = installLiveExitHooks({
        target: emitter,
        cleanup: () => { order.push('worker-cleanup') },
        exit: code => { exitCode = code },
      })

      emitter.emit('SIGINT')
      hooks.dispose()

      assert.deepEqual(order, ['worker-cleanup', 'sigint-sibling'])
      assert.equal(exitCode, null)
    }

    // Case 4: No sibling listener registered -> cleanup runs and exits cleanly with 143 / 130
    {
      const emitter = new EventEmitter()
      const events: string[] = []
      const exitCodes: number[] = []

      const hooks = installLiveExitHooks({
        target: emitter,
        cleanup: () => { events.push('cleanup') },
        exit: code => { exitCodes.push(code) },
      })
      emitter.emit('SIGTERM')
      hooks.dispose()

      assert.deepEqual(events, ['cleanup'])
      assert.deepEqual(exitCodes, [143])
    }
    {
      const emitter = new EventEmitter()
      const exitCodes: number[] = []

      const hooks = installLiveExitHooks({
        target: emitter,
        cleanup: () => {},
        exit: code => { exitCodes.push(code) },
      })
      emitter.emit('SIGINT')
      hooks.dispose()

      assert.deepEqual(exitCodes, [130])
    }

    // Case 5: LabRunner + worker-backend + HTTP/SQLite shutdown all run together with zero preemption
    {
      const emitter = new EventEmitter()
      const order: string[] = []
      let exitCode: number | null = null
      let reraised: string | null = null

      emitter.once('SIGTERM', () => { order.push('http-and-sqlite-close') })
      const workerHooks = installLiveExitHooks({
        target: emitter,
        cleanup: () => { order.push('worker-containers-reaped') },
        exit: code => { exitCode = code },
      })
      const labHooks = bindLabSignalHooks({
        target: emitter,
        reap: () => { order.push('lab-containers-reaped') },
        reraise: sig => { reraised = sig },
      })

      emitter.emit('SIGTERM')
      workerHooks.dispose()
      labHooks.dispose()

      assert.deepEqual(order, ['lab-containers-reaped', 'worker-containers-reaped', 'http-and-sqlite-close'])
      assert.equal(exitCode, null)
      assert.equal(reraised, null)
    }

    // Case 6: LabRunner + worker-backend with NO sibling listener -> BOTH clean up, then last exits cleanly
    {
      const emitter = new EventEmitter()
      const order: string[] = []
      let exitCode: number | null = null
      let reraised: string | null = null

      const workerHooks = installLiveExitHooks({
        target: emitter,
        cleanup: () => { order.push('worker-containers-reaped') },
        exit: code => { exitCode = code },
      })
      const labHooks = bindLabSignalHooks({
        target: emitter,
        reap: () => { order.push('lab-containers-reaped') },
        reraise: sig => { reraised = sig },
      })

      emitter.emit('SIGTERM')
      workerHooks.dispose()
      labHooks.dispose()

      assert.deepEqual(order, ['lab-containers-reaped', 'worker-containers-reaped'])
      assert.equal(reraised, null, 'lab-runner must not reraise before worker-backend runs')
      assert.equal(exitCode, 143, 'final cleanup listener exits cleanly when no sibling remains')
    }
  })
})

// Consolidated from tests/arch-c3-store-repos.test.ts.
describe('C3 store facade and extracted repositories', () => {
  const SERVER_DIR = resolve(import.meta.dirname, '../src/server')

  function lineCount(fileName: string): number {
    return readFileSync(join(SERVER_DIR, fileName), 'utf8').split('\n').length
  }

  function readSource(fileName: string): string {
    return readFileSync(join(SERVER_DIR, fileName), 'utf8')
  }

  test('arch-c3 store line budgets: store.ts <= 3,500 LOC thin facade and extracted repos populated', () => {
    const storeLines = lineCount('store.ts')
    const sessionLines = lineCount('storage/store-session.ts')
    const projectsLines = lineCount('storage/store-projects.ts')
    const runsLines = lineCount('storage/repos/runs.ts')
    const findingsLines = lineCount('storage/repos/findings.ts')
    const harvestLines = lineCount('resource-harvest.ts')

    assert.ok(storeLines <= 3500, `Expected store.ts <= 3500 LOC, got ${storeLines}`)
    assert.ok(sessionLines > 300, `Expected store-session.ts to hold shared DbSession/helpers, got ${sessionLines}`)
    assert.ok(projectsLines > 200, `Expected store-projects.ts to hold project domain repo, got ${projectsLines}`)
    assert.ok(runsLines > 500, `Expected store-runs.ts to hold runs domain repo, got ${runsLines}`)
    assert.ok(findingsLines > 500, `Expected store-findings.ts to hold findings domain repo, got ${findingsLines}`)
    assert.ok(harvestLines > 100, `Expected resource-harvest.ts to hold pure resource harvesting helpers, got ${harvestLines}`)
  })

  test('arch-c3 store module boundaries: strictly acyclic imports across repositories and leaf helpers', () => {
    const harvestSrc = readSource('resource-harvest.ts')
    const sessionSrc = readSource('storage/store-session.ts')
    const projectsSrc = readSource('storage/store-projects.ts')
    const findingsSrc = readSource('storage/repos/findings.ts')
    const runsSrc = readSource('storage/repos/runs.ts')
    const storeSrc = readSource('store.ts')

    // resource-harvest.ts is a pure leaf module with zero store* imports.
    assert.equal(/from\s+['"]\.\/store(?:-[a-z-]+)?\.ts['"]/.test(harvestSrc), false,
      'resource-harvest.ts must not depend on any store*.ts module')

    // store-session.ts must not import store.ts, any domain repository, or resource-harvest.ts.
    assert.equal(/from\s+['"](?:\.\.?\/)+(?:store|store-projects|store-runs|store-findings|repos\/runs|repos\/findings|resource-harvest)\.ts['"]/.test(sessionSrc), false,
      'store-session.ts must not depend on store.ts or any repository')

    // store-projects.ts must not depend on store.ts, store-runs.ts, store-findings.ts, or resource-harvest.ts.
    assert.equal(/from\s+['"](?:\.\.?\/)+(?:store|store-runs|store-findings|repos\/runs|repos\/findings|resource-harvest)\.ts['"]/.test(projectsSrc), false,
      'store-projects.ts must only depend on store-session.ts')

    // store-findings.ts must not depend on store.ts, store-projects.ts, or store-runs.ts.
    assert.equal(/from\s+['"](?:\.\.?\/)+(?:store|store-projects|store-runs|runs)\.ts['"]/.test(findingsSrc), false,
      'store-findings.ts must only depend on store-session.ts and resource-harvest.ts')

    // store-runs.ts must never import store.ts (and only type-only imports from sibling repos).
    assert.equal(/from\s+['"](?:\.\.?\/)+store\.ts['"]/.test(runsSrc), false,
      'store-runs.ts must not depend on store.ts')
    assert.equal(/^\s*import\s+(?!type\b).*from\s+['"](?:\.\.?\/)+(?:store-projects|store-findings|findings)\.ts['"]/m.test(runsSrc), false,
      'store-runs.ts should only use type-only imports for sibling repositories')

    // store.ts wires all extracted modules.
    assert.match(storeSrc, /from\s+['"]\.\/storage\/store-session\.ts['"]/)
    assert.match(storeSrc, /from\s+['"]\.\/storage\/store-projects\.ts['"]/)
    assert.match(storeSrc, /from\s+['"]\.\/storage\/repos\/runs\.ts['"]/)
    assert.match(storeSrc, /from\s+['"]\.\/storage\/repos\/findings\.ts['"]/)
    assert.match(storeSrc, /from\s+['"]\.\/resource-harvest\.ts['"]/)
  })

  test('arch-c3 store export parity: store.ts preserves 100% of public runtime exports and identity', () => {
    const expectedRuntimeExports = [
      'DEFAULT_EXCHANGE_RETENTION_DAYS',
      'DEFAULT_FTS_MAX_BODY_BYTES',
      'DEFAULT_FTS_MODE',
      'DEFAULT_MAX_FULL_FTS_DB_BYTES',
      'FtsModeRefusedError',
      'InvariantError',
      'MAX_FTS_MAX_BODY_BYTES',
      'MIN_FTS_MAX_BODY_BYTES',
      // Added by the run-delete active-guard fix (ce141b4a): 409 busy error owned by store.ts.
      'RunDeleteBusyError',
      'STORE_SCHEMA_VERSION',
      'Store',
      'TenantIsolationError',
      'assertConfirmedVerificationClass',
      'assessmentAssignments',
      'collectionPathFor',
      'dataDirectory',
      'deleteProjectWithActiveGuard',
      'deleteRunWithActiveGuard',
      'extractResourceRefsFromExchange',
      'ftsModes',
      'isOpaqueResourceId',
      'replayVerdictConfirmsRuntime',
      'resolvePageLimit',
      'resolvePageOffset',
      'store',
      'verificationClassForFinding',
    ].sort()

    const actualRuntimeExports = Object.keys(storeMod).sort()
    assert.deepEqual(actualRuntimeExports, expectedRuntimeExports)

    // Verify exact reference identity for re-exported resource-harvest helpers.
    for (const sym of ['collectionPathFor', 'extractResourceRefsFromExchange', 'isOpaqueResourceId'] as const) {
      assert.strictEqual(storeMod[sym], resourceHarvest[sym], `store.${sym} must re-export resource-harvest.${sym}`)
    }

    // Verify exact reference identity for re-exported store-session helpers/errors/constants.
    for (const sym of [
      'DEFAULT_EXCHANGE_RETENTION_DAYS',
      'DEFAULT_FTS_MAX_BODY_BYTES',
      'DEFAULT_FTS_MODE',
      'DEFAULT_MAX_FULL_FTS_DB_BYTES',
      'FtsModeRefusedError',
      'InvariantError',
      'MAX_FTS_MAX_BODY_BYTES',
      'MIN_FTS_MAX_BODY_BYTES',
      'STORE_SCHEMA_VERSION',
      'TenantIsolationError',
      'assertConfirmedVerificationClass',
      'assessmentAssignments',
      'dataDirectory',
      'ftsModes',
      'replayVerdictConfirmsRuntime',
      'resolvePageLimit',
      'resolvePageOffset',
      'verificationClassForFinding',
    ] as const) {
      assert.strictEqual(storeMod[sym], storeSession[sym], `store.${sym} must re-export store-session.${sym}`)
    }

    // RunDeleteBusyError is defined by the store.ts facade itself (not a re-export).
    const busy = new storeMod.RunDeleteBusyError(['run-a'])
    assert.ok(busy instanceof Error)
    assert.equal(busy.name, 'RunDeleteBusyError')
    assert.equal(busy.status, 409)
    assert.deepEqual(busy.activeRunIds, ['run-a'])

    // Verify repository classes are exported from their respective modules.
    assert.equal(typeof storeSession.StoreSession, 'function')
    assert.equal(typeof storeProjects.ProjectsRepository, 'function')
    assert.equal(typeof storeRuns.RunsRepository, 'function')
    assert.equal(typeof storeFindings.FindingsRepository, 'function')
  })

  test('arch-c3 runtime facade parity: Store delegates through shared DbSession to projectsRepo, runsRepo, findingsRepo', t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-arch-c3-store-'))
    const s = new Store(dir, { ftsMode: 'preview' })
    t.after(() => {
      s.close()
      rmSync(dir, { recursive: true, force: true })
    })

    // Shared session + domain repositories attached and live.
    assert.ok(s.session instanceof storeSession.StoreSession)
    assert.ok(s.projectsRepo instanceof storeProjects.ProjectsRepository)
    assert.ok(s.runsRepo instanceof storeRuns.RunsRepository)
    assert.ok(s.findingsRepo instanceof storeFindings.FindingsRepository)
    assert.equal(s.hasCascadeSchema(), true, 'fresh Store DB must report cascade schema enabled')

    // Projects repo parity: createProject, workspaceSummary, specs, projectDetail.
    const created = s.createProject(newProject.parse({
      requestId: randomUUID(),
      name: 'Facade Parity App',
      environment: 'public',
      seeds: ['https://app.example.test'],
    }))
    assert.equal(s.project(created.id).name, 'Facade Parity App')
    assert.equal(s.projectsRepo.project(created.id).id, created.id)

    const spec = s.upsertProjectSpecRaw(created.id, {
      name: 'openapi.json',
      kind: 'openapi',
      origin: 'https://app.example.test',
      content: '{"openapi":"3.1.0","paths":{}}',
    })
    assert.equal(s.listProjectSpecs(created.id).length, 1)
    assert.equal(s.getProjectSpec(created.id, spec.id).name, 'openapi.json')

    // Runs repo parity: createRun, discover, scope, runShellSummary, runDetail, capabilityLedger.
    const runCreated = s.createRun(newRun.parse({
      requestId: randomUUID(),
      projectId: created.id,
      goal: 'Verify facade delegation parity across repositories',
      capabilityTier: 1,
    }))
    const run = s.run(runCreated.id)
    assert.equal(s.runsRepo.run(run.id).id, run.id)

    s.command({ requestId: randomUUID(), runId: run.id, action: 'discover', consent: true })
    const afterDiscover = s.run(run.id)
    assert.equal(afterDiscover.phase, 'review')
    assert.equal(afterDiscover.candidates.length, 1)

    s.command({
      requestId: randomUUID(),
      runId: run.id,
      action: 'scope',
      assetIds: [afterDiscover.candidates[0]!.id],
      expectedScopeRevision: afterDiscover.scopeRevision,
      consent: true,
      saveProject: true,
      capabilityTier: 1,
    })
    const scopedRun = s.run(run.id)
    assert.equal(scopedRun.scopeRevision, 1)

    // Findings repo parity: worker, fact, exchange, resource harvest, endpoint, replay spec + confirmation invariant.
    const worker = s.makeWorker(scopedRun, 'investigation', scopedRun.candidates[0], 'Check API', 'Inspect endpoints')
    const fact = s.addFact(scopedRun, worker, {
      kind: 'endpoint',
      origin: 'https://app.example.test',
      summary: 'Observed /api/invoices/42',
    })
    assert.equal(s.listFacts(run.id).some(f => f.id === fact.id), true)

    const ex = s.recordExchange({
      runId: run.id,
      assignmentId: worker.id,
      scopeRevision: scopedRun.scopeRevision,
      origin: 'https://app.example.test',
      finalOrigin: 'https://app.example.test',
      redirectOrigins: [],
      method: 'GET',
      pathAndQuery: '/api/invoices/42',
      status: 200,
      mediaType: 'application/json',
      reqHeaders: {},
      respHeaders: {},
      body: '{"invoiceId":"inv_123456"}',
      durationMs: 14,
    })
    const loadedEx = s.getExchange(run.id, ex.id)
    assert.equal(loadedEx.body, '{"invoiceId":"inv_123456"}')

    const harvested = s.trackExchangeResources({
      runId: run.id,
      exchange: {
        origin: 'https://app.example.test',
        method: 'GET',
        pathAndQuery: '/api/invoices/42',
        status: 200,
        mediaType: 'application/json',
        body: '{"invoiceId":"inv_123456"}',
      },
    })
    assert.ok(harvested.some(ref => ref.resourceId === 'inv_123456'))
    assert.ok(s.listResourceSamples(run.id).some(sample => sample.resourceId === 'inv_123456'))

    // Workspace summary & Run shell summary parity.
    const wsSummary = s.workspaceSummary()
    assert.equal(wsSummary.projects.length, 1)
    assert.equal(wsSummary.projects[0]!.runCount, 1)
    assert.equal(wsSummary.recentRuns[0]!.id, run.id)

    const shellSummary = s.runShellSummary(run.id)
    assert.equal(shellSummary.runs[0]!.id, run.id)
    assert.equal(shellSummary.counts.exchanges, 1)
    assert.ok(shellSummary.counts.events >= 1)

    const detail = s.runDetail(run.id, { limit: 10 })
    assert.equal(detail.run.id, run.id)
    assert.equal(detail.exchangesSummary.length, 1)
    assert.equal(detail.paging?.totals?.exchanges, 1)

    // CapabilityLedger shared-handle wiring preserved.
    const ledger = s.capabilityLedger(run.id)
    assert.equal(ledger.db, s.client)

    // Tenant audit log append-only immutability preserved across deleteRun/deleteProject.
    s.setProjectTenant(created.id, 'tenant-alpha')
    assert.equal(s.getProjectTenant(created.id), 'tenant-alpha')
    assert.equal(s.getRunTenant(run.id), 'tenant-alpha')
    const auditEntry = s.appendTenantAuditLog({
      tenantId: 'tenant-alpha',
      runId: run.id,
      actor: 'operator',
      action: 'run.audit',
      resourceKind: 'run',
      resourceId: run.id,
      outcome: 'allowed',
    })
    assert.equal(s.verifyTenantAuditLogChain('tenant-alpha').valid, true)

    // Cascade deleteRun & deleteProject preserve tenant_audit_log.
    const delRun = s.deleteRun(run.id)
    assert.equal(delRun.deleted, true)
    const delProj = s.deleteProject(created.id)
    assert.equal(delProj.deleted, true)
    const auditAfter = s.listTenantAuditLog('tenant-alpha')
    assert.equal(auditAfter.length, 1)
    assert.equal(auditAfter[0]!.id, auditEntry.id)
  })
})

// Consolidated from tests/arch-w1a-boundary-auth.test.ts.
describe('W1-A boundary layer (scope, egress, custody, browser, auth)', () => {
  /**
   * Wave 1 W1-A — boundary layer (`core/scope`, `boundary/egress`, `boundary/custody`,
   * `boundary/browser/launch`, `boundary/auth`) hermetic unit suite.
   *
   *   1. `AuthAdapter` SPI + `AuthAdapterRegistry` (built-ins, custom registration, unknown strategy,
   *      `PersonaAuthManager` dispatch through an injected registry/custody vault).
   *   2. `ScopeEvaluator` SPI parity with `core/scope/policy.ts`.
   *   3. `CustodyVault` SPI parity with custody/vault functions.
   *   4. `EgressBoundary` SPI parity + unified browser-context egress guard + hardened context options.
   *   5. D3=A pure `export *` shim export parity for all 9 moved modules.
   *   6. `scripts/path-moves.json` W1 -> W4-D ledger validation.
   */

  const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
  const LEDGER = loadRepoMoveLedger(REPO_ROOT)

  const W1A_MOVES: Readonly<Record<string, string>> = {
    'src/server/scope-policy.ts': 'src/server/core/scope/policy.ts',
    'src/server/egress-gateway.ts': 'src/server/boundary/egress/gateway.ts',
    'src/server/egress-sanitizer.ts': 'src/server/boundary/egress/sanitizer.ts',
    'src/server/derived-custody.ts': 'src/server/boundary/custody/derived.ts',
    'src/server/principal-custody.ts': 'src/server/boundary/custody/principal.ts',
    'src/server/persona-vault.ts': 'src/server/boundary/custody/vault.ts',
    'src/server/chromium-launch.ts': 'src/server/boundary/browser/launch.ts',
    'src/server/persona-auth.ts': 'src/server/boundary/auth/persona-auth.ts',
    'src/server/browser-session-auth.ts': 'src/server/boundary/auth/browser-session-auth.ts',
  }

  function walkTs(dir: string): string[] {
    const out: string[] = []
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name)
      if (entry.isDirectory()) out.push(...walkTs(full))
      else if (/\.tsx?$/.test(entry.name) && !entry.name.endsWith('.d.ts')) out.push(full)
    }
    return out
  }

  function repoRel(abs: string): string {
    return relative(REPO_ROOT, abs).replace(/\\/g, '/')
  }

  // ---------------------------------------------------------------------------
  // 1. AuthAdapter SPI + AuthAdapterRegistry
  // ---------------------------------------------------------------------------

  test('W1-A auth: default registry covers every explicit persona login adapter plus oidc and browser_session', () => {
    const explicit = personaLoginAdapters.filter(a => a !== 'auto')
    for (const id of explicit) {
      assert.equal(defaultAuthAdapterRegistry.get(id)?.requestKind, 'credential', `missing credential adapter ${id}`)
    }
    assert.equal(defaultAuthAdapterRegistry.get('oidc')?.requestKind, 'credential')
    assert.equal(defaultAuthAdapterRegistry.get('browser_session')?.requestKind, 'browser_session')
    assert.deepEqual(
      [...defaultAuthAdapterRegistry.ids()].sort(),
      [...explicit, 'oidc', 'browser_session'].sort(),
    )
    assert.equal(defaultAuthAdapterRegistry.has('auto'), false, "'auto' is resolved by detection, never registered")
    assert.equal(defaultAuthAdapterRegistry.get('saml'), undefined)
    assert.ok(Object.isFrozen(defaultAuthAdapterRegistry))
    for (const id of defaultAuthAdapterRegistry.ids()) assert.ok(Object.isFrozen(defaultAuthAdapterRegistry.get(id)))
  })

  function fakeHost(calls: string[]): AuthStrategyHost {
    const result = (adapterUsed: 'form' | 'browser_session') => ({ personaId: 'p', handle: 'h', adapterUsed, headerType: 'cookie' as const })
    const credential = (name: string) => async (r: CredentialAuthRequest) => { calls.push(`${name}:${r.targetOrigin}`); return result('form') }
    return {
      authenticateForm: credential('form'),
      authenticateJson: credential('json'),
      authenticateOidc: credential('oidc'),
      authenticateClerk: credential('clerk'),
      authenticateClerkClientCookie: credential('clerk_client'),
      authenticateSupabase: credential('supabase'),
      authenticateBrowserSession: async (_r, targetOrigin) => { calls.push(`browser_session:${targetOrigin}`); return result('browser_session') },
    }
  }

  function fakeContext(calls: string[]): AuthAdapterContext {
    return { host: fakeHost(calls), egress: defaultEgressBoundary, custody: defaultCustodyVault, scope: defaultScopeEvaluator }
  }

  test('W1-A auth: each built-in credential adapter dispatches to exactly its host strategy', async () => {
    const expected: Record<string, string> = { form: 'form', json: 'json', oidc: 'oidc', clerk: 'clerk', clerk_client: 'clerk_client', supabase: 'supabase' }
    for (const [id, hostName] of Object.entries(expected)) {
      const calls: string[] = []
      const adapter = defaultAuthAdapterRegistry.get(id)
      assert.ok(adapter && adapter.requestKind === 'credential')
      await adapter.authenticate({ kind: 'credential', targetOrigin: `https://${id}.example` } as CredentialAuthRequest, fakeContext(calls))
      assert.deepEqual(calls, [`${hostName}:https://${id}.example`])
    }
  })

  test('W1-A auth: browser_session adapter prefers an allowlisted verifyOrigin and otherwise falls back', async () => {
    const adapter = browserSessionAuthAdapter
    const base = {
      kind: 'browser_session',
      persona: { originAllowlist: ['https://app.example', 'https://admin.example:8443'] },
      defaultTargetOrigin: 'https://app.example',
      tenantId: null,
      persist: true,
    }
    const run = async (verifyOrigin: unknown) => {
      const calls: string[] = []
      await adapter.authenticate({ ...base, config: { verifyOrigin } } as unknown as BrowserSessionAuthRequest, fakeContext(calls))
      return calls
    }
    assert.deepEqual(await run('https://admin.example:8443/dashboard'), ['browser_session:https://admin.example:8443'])
    assert.deepEqual(await run('https://evil.example'), ['browser_session:https://app.example'])
    assert.deepEqual(await run('not a url'), ['browser_session:https://app.example'])
    assert.deepEqual(await run('   '), ['browser_session:https://app.example'])
    assert.deepEqual(await run(undefined), ['browser_session:https://app.example'])
  })

  test('W1-A auth: registry rejects duplicate/blank ids, and with() adds custom adapters immutably', () => {
    const custom: CredentialAuthAdapter = {
      id: 'saml',
      description: 'custom',
      requestKind: 'credential',
      authenticate: async () => ({ personaId: 'p', handle: 'h', adapterUsed: 'form', headerType: 'header' }),
    }
    const extended = defaultAuthAdapterRegistry.with(custom)
    assert.equal(extended.get('saml'), custom)
    assert.equal(defaultAuthAdapterRegistry.has('saml'), false, 'with() must not mutate the source registry')
    assert.equal(extended.ids().length, defaultAuthAdapterRegistry.ids().length + 1)
    assert.throws(() => extended.with(custom), /Duplicate auth adapter id "saml"/)
    assert.throws(() => createAuthAdapterRegistry([custom, custom]), /Duplicate/)
    assert.throws(() => createAuthAdapterRegistry([{ ...custom, id: '' }]), /non-empty trimmed/)
    assert.throws(() => createAuthAdapterRegistry([{ ...custom, id: ' saml ' }]), /non-empty trimmed/)
    assert.deepEqual(createAuthAdapterRegistry([]).ids(), [])
  })

  const TARGET_ORIGIN = 'https://app.w1a-boundary.example'

  function seedJsonPersona(t: { after: (fn: () => void) => void }): { storage: Store; projectId: string; personaId: string } {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-w1a-auth-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const storage = new Store(dir)
    t.after(() => storage.close())
    const { id: projectId } = storage.createProject({ requestId: randomUUID(), name: 'W1-A registry', seeds: [TARGET_ORIGIN], environment: 'public' })
    const { id: personaId } = createProjectPersona(storage, {
      requestId: randomUUID(),
      projectId,
      handle: 'w1a_json',
      roleLabel: 'Registry User',
      originAllowlist: [TARGET_ORIGIN],
      authKind: 'login',
      loginConfig: { adapter: 'json', email: 'qa@w1a-boundary.example', loginUrl: `${TARGET_ORIGIN}/api/login` },
      secret: 'W1aBenignPass!1',
      canaryMarkers: [],
    })
    return { storage, projectId, personaId }
  }

  test('W1-A auth: PersonaAuthManager dispatches through an injected registry with the injected boundary SPIs', async t => {
    const { storage, projectId, personaId } = seedJsonPersona(t)
    const seen: Array<{ request: CredentialAuthRequest; context: AuthAdapterContext }> = []
    const spyJson: CredentialAuthAdapter = {
      id: 'json',
      description: 'spy',
      requestKind: 'credential',
      authenticate: async (request, context) => {
        seen.push({ request, context })
        return { personaId: request.persona.id, handle: request.persona.handle, adapterUsed: 'json', headerType: 'bearer' }
      },
    }
    const others = defaultAuthAdapterRegistry.ids().filter(id => id !== 'json').map(id => defaultAuthAdapterRegistry.get(id)!)
    const custody = createCustodyVault({ readLoginCredentials: () => ({ email: 'injected@w1a-boundary.example', password: 'injected-benign', mtimeMs: 0, ino: 0 }) })
    const egress = createEgressBoundary()
    const scope = createScopeEvaluator()
    const manager = new PersonaAuthManager({
      authAdapters: createAuthAdapterRegistry([spyJson, ...others]),
      custodyVault: custody,
      egressBoundary: egress,
      scopeEvaluator: scope,
      fetchImpl: async () => { throw new Error('spy adapter must short-circuit all transport') },
    })
    const res = await manager.authenticatePersona(storage, projectId, personaId, undefined, undefined, { persist: false })
    assert.equal(res.adapterUsed, 'json')
    assert.equal(seen.length, 1)
    const { request, context } = seen[0]!
    assert.equal(request.kind, 'credential')
    assert.equal(request.persona.handle, 'w1a_json')
    assert.equal(request.email, 'injected@w1a-boundary.example', 'credentials must be read through the injected CustodyVault')
    assert.equal(request.password, 'injected-benign')
    assert.equal(request.targetOrigin, TARGET_ORIGIN)
    assert.equal(request.persist, false)
    assert.equal(request.detectedClerkFapiOrigin, null)
    assert.equal(context.custody, custody)
    assert.equal(context.egress, egress)
    assert.equal(context.scope, scope)
    assert.ok(Object.isFrozen(context) && Object.isFrozen(context.host))
  })

  test('W1-A auth: unknown strategy fails closed with UNSUPPORTED_ADAPTER (no transport attempted)', async t => {
    const { storage, projectId, personaId } = seedJsonPersona(t)
    let fetched = 0
    const manager = new PersonaAuthManager({
      authAdapters: createAuthAdapterRegistry(defaultAuthAdapterRegistry.ids().filter(id => id !== 'json').map(id => defaultAuthAdapterRegistry.get(id)!)),
      fetchImpl: async () => { fetched += 1; return new Response('{}') },
    })
    await assert.rejects(
      manager.authenticatePersona(storage, projectId, personaId, undefined, undefined, { persist: false }),
      (err: unknown) => err instanceof PersonaAuthError && err.code === 'UNSUPPORTED_ADAPTER' && err.message.includes('"json"'),
    )
    assert.equal(fetched, 0)
  })

  test('W1-A auth: built-in json adapter runs end-to-end through the default registry and host strategy', async t => {
    const { storage, projectId, personaId } = seedJsonPersona(t)
    const sessionCookie = 'w1a-benign-session-cookie-0123456789'
    const manager = new PersonaAuthManager({
      fetchImpl: async (_url, init) => {
        const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, string>
        assert.equal(body.email, 'qa@w1a-boundary.example')
        return new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: { 'content-type': 'application/json', 'set-cookie': `session=${sessionCookie}; Path=/; HttpOnly; Secure` },
        })
      },
    })
    const res = await manager.authenticatePersona(storage, projectId, personaId, undefined, undefined, { persist: false })
    assert.equal(res.adapterUsed, 'json')
    assert.equal(res.headerType, 'cookie')
  })

  test('W1-A auth seam: registry costs <= 2 lines per adapter and adapters stay small, typed, and layer-clean', () => {
    const registrySrc = readFileSync(join(REPO_ROOT, 'src/server/boundary/auth/registry.ts'), 'utf8')
    const adaptersDir = join(REPO_ROOT, 'src/server/boundary/auth/adapters')
    const files = readdirSync(adaptersDir).filter(f => f.endsWith('.ts')).sort()
    assert.equal(files.length, defaultAuthAdapterRegistry.ids().length, 'one adapter file per registered strategy')
    for (const file of files) {
      const src = readFileSync(join(adaptersDir, file), 'utf8')
      assert.ok(src.split('\n').length <= 800, `${file} exceeds the 800-line cap`)
      const exportName = /export const (\w+AuthAdapter)\b/.exec(src)?.[1]
      assert.ok(exportName, `${file} must export one *AuthAdapter const`)
      const lines = registrySrc.split('\n').filter(line => new RegExp(`\\b${exportName}\\b`).test(line))
      assert.equal(lines.length, 2, `${exportName} must cost exactly one import + one list line in registry.ts`)
      const sf = ts.createSourceFile(file, src, ts.ScriptTarget.Latest, true)
      for (const stmt of sf.statements) {
        if (!ts.isImportDeclaration(stmt) || !ts.isStringLiteral(stmt.moduleSpecifier)) continue
        assert.ok(stmt.importClause?.isTypeOnly, `${file}: adapters import only types (got value import from ${stmt.moduleSpecifier.text})`)
        assert.equal(stmt.moduleSpecifier.text, '../spi.ts', `${file}: adapters import only the auth SPI`)
      }
    }
  })

  // ---------------------------------------------------------------------------
  // 2. ScopeEvaluator SPI
  // ---------------------------------------------------------------------------

  const SCOPE: ScopePolicy = {
    mode: 'staging_isolated',
    targetOrigins: ['https://app.example'],
    authOrigins: ['https://login.example'],
    assetOrigins: ['https://cdn.example'],
    routeDenylist: ['/admin'],
  }

  test('W1-A scope: default evaluator delegates 1:1 to core/scope/policy.ts', () => {
    const e = defaultScopeEvaluator
    assert.ok(Object.isFrozen(e))
    assert.equal(e.normalizeOrigin, policy.normalizeScopeOrigin)
    assert.equal(e.canonicalPathAndQuery, policy.canonicalPathAndQuery)
    assert.equal(e.originRole, policy.originRoleFor)
    assert.equal(e.isRouteDenylisted, policy.isRouteDenylisted)
    assert.equal(e.isReadOnlyMethod, policy.isReadOnlyHttpMethod)
    assert.equal(e.evaluateRequest, policy.evaluateScopeRequest)
    assert.equal(e.evaluateBrowserRequest, policy.evaluateBrowserScopeRequest)
    assert.equal(e.verifyManifest, policy.verifyScopeManifest)
    assert.equal('signManifest' in e || 'evaluateSignedRequest' in e, false, 'signed-scope enforcement stays keep-unwired')
  })

  test('W1-A scope: admitsOrigin is exact role admission over normalized origins', () => {
    const e = defaultScopeEvaluator
    assert.equal(e.admitsOrigin(SCOPE, 'https://app.example'), true)
    assert.equal(e.admitsOrigin(SCOPE, 'https://APP.example:443/'), true)
    assert.equal(e.admitsOrigin(SCOPE, 'https://login.example'), true)
    assert.equal(e.admitsOrigin(SCOPE, 'https://cdn.example'), true)
    assert.equal(e.admitsOrigin(SCOPE, 'https://sub.app.example'), false)
    assert.equal(e.admitsOrigin(SCOPE, 'http://app.example'), false)
    // Origin normalization discards userinfo/path (parity with `originRoleFor`); credentialed URLs are refused by egress, not scope.
    assert.equal(e.admitsOrigin(SCOPE, 'https://user:pw@app.example/x'), policy.originRoleFor(SCOPE, 'https://user:pw@app.example/x') !== null)
    assert.equal(e.admitsOrigin(SCOPE, 'javascript:alert(1)'), false)
    for (const origin of ['https://app.example', 'https://login.example', 'https://cdn.example', 'https://other.example']) {
      assert.equal(e.originRole(SCOPE, origin), policy.originRoleFor(SCOPE, origin))
    }
    assert.equal(e.isRouteDenylisted(SCOPE, '/admin/users'), policy.isRouteDenylisted(SCOPE, '/admin/users'))
    assert.equal(e.isRouteDenylisted(SCOPE, '/admin/users'), true)
    assert.equal(e.isRouteDenylisted(SCOPE, '/home'), false)
  })

  test('W1-A scope: overrides replace members and derived admitsOrigin follows overridden primitives', () => {
    const e = createScopeEvaluator({ originRole: () => 'target' })
    assert.equal(e.admitsOrigin(SCOPE, 'https://anything.example'), true)
    assert.equal(e.admitsOrigin(SCOPE, 'not-an-origin'), false, 'normalization still gates admission')
    const denyAll = createScopeEvaluator({ admitsOrigin: () => false })
    assert.equal(denyAll.admitsOrigin(SCOPE, 'https://app.example'), false)
    assert.equal(denyAll.evaluateRequest, policy.evaluateScopeRequest)
  })

  // ---------------------------------------------------------------------------
  // 3. CustodyVault SPI
  // ---------------------------------------------------------------------------

  test('W1-A custody: default vault members are the canonical custody functions', () => {
    const v = defaultCustodyVault
    assert.ok(Object.isFrozen(v) && Object.isFrozen(v.budget))
    assert.equal(v.resolvePersonas, vault.resolveRunPersonas)
    assert.equal(v.readLoginCredentials, vault.readLoginCredentialFile)
    assert.equal(v.readBrowserSessionCredentials, vault.readBrowserSessionCredentialFile)
    assert.equal(v.personaSecrets, vault.personaSecrets)
    assert.equal(v.buildPersonaSecretNeedles, vault.buildPersonaSecretNeedles)
    assert.equal(v.createSecretNeedleBuilder, vault.createSecretNeedleBuilder)
    assert.equal(v.bundleSecrets, vault.bundleSecrets)
    assert.equal(v.assertOriginsWithinProjectScope, vault.assertOriginsWithinProjectScope)
    assert.equal(v.originMatchesAttachment, vault.originMatchesAttachment)
    assert.equal(v.formatHandle, derived.formatDerivedHandle)
    assert.equal(v.parseHandle, derived.parseDerivedHandle)
    assert.equal(v.isHandle, derived.isDerivedCapabilityHandle)
    assert.equal(v.scrubDerivedSecrets, derived.scrubDerivedSecrets)
    assert.equal(v.principalStore, principal.getPrincipalCustodyStore)
    assert.equal(v.mergeRunSecretsWithCustody, principal.mergeRunSecretsWithCustody)
    assert.equal(v.budget.consumeSeal, derived.consumeRunSealBudget)
    assert.equal(v.budget.consumeCompositeVerify, derived.consumeRunCompositeVerifyBudget)
    assert.equal(v.budget.usage, derived.getRunCustodyBudgetUsage)
    assert.equal(v.budget.has, derived.hasRunCustodyBudget)
    assert.equal(v.budget.reset, derived.resetRunCustodyBudgets)
  })

  test('W1-A custody: handles round-trip, budgets track per run, and overrides stay isolated', () => {
    const v = defaultCustodyVault
    const handle = v.formatHandle('hop-1', 'token')
    assert.equal(v.isHandle(handle), true)
    assert.deepEqual(v.parseHandle(handle), { hopReceiptId: 'hop-1', slot: 'token' })
    assert.equal(v.parseHandle('not-a-handle'), null)
    const runId = `w1a-budget-${randomUUID()}`
    try {
      assert.equal(v.budget.has(runId), false)
      v.budget.consumeSeal(runId, 'GET /a')
      assert.equal(v.budget.has(runId), true)
      assert.equal(v.budget.usage(runId).sealTotal, 1)
    } finally {
      v.budget.reset(runId)
    }
    assert.equal(v.budget.has(runId), false)
    const overridden = createCustodyVault({ parseHandle: () => null, budget: { has: () => true } })
    assert.equal(overridden.parseHandle(handle), null)
    assert.equal(overridden.budget.has(runId), true)
    assert.equal(overridden.budget.usage, derived.getRunCustodyBudgetUsage)
    assert.equal(defaultCustodyVault.parseHandle, derived.parseDerivedHandle)
  })

  // ---------------------------------------------------------------------------
  // 4. EgressBoundary SPI + unified browser egress guard
  // ---------------------------------------------------------------------------

  test('W1-A egress: default boundary members are the canonical gateway functions (zero transport drift)', () => {
    const b = defaultEgressBoundary
    assert.ok(Object.isFrozen(b))
    assert.equal(b.fetch, gateway.egressFetch)
    assert.equal(b.fetchStream, gateway.egressFetchStream)
    assert.equal(b.http2, gateway.egressHttp2)
    assert.equal(b.rawHttp1, gateway.egressRawHttp1)
    assert.equal(b.createLoopbackProxy, gateway.createLoopbackProxy)
    assert.equal(b.classifyAddress, gateway.classifyAddress)
    assert.equal(b.classifyDetailedAddress, gateway.classifyDetailedAddress)
    assert.equal(b.createPinnedLookup, gateway.createPinnedLookup)
    assert.equal(b.resolveAndValidateHost, gateway.resolveAndValidateHost)
    assert.equal(b.resolveHost, gateway.defaultResolveHost)
    assert.equal(b.isLoopbackLiteral, gateway.isLoopbackLiteral)
    assert.equal(b.warnIfEnvProxyEnabled, gateway.warnIfEnvProxyEnabled)
    assert.equal(gateway.EgressGateway.egressFetch, gateway.egressFetch, 'legacy EgressGateway namespace is preserved')
    assert.equal(b.classifyAddress('169.254.169.254'), 'blocked')
    assert.equal(b.classifyAddress('127.0.0.1'), 'loopback')
    const stub = async () => new Response('stub')
    const overridden = createEgressBoundary({ fetch: stub as unknown as typeof gateway.egressFetch })
    assert.equal(overridden.fetch, stub)
    assert.equal(overridden.createLoopbackProxy, gateway.createLoopbackProxy)
  })

  test('W1-A egress: EgressBoundary runtime values are imported only inside boundary/{egress,auth}; auth never touches EgressGateway', () => {
    const allowed = /^src\/server\/boundary\/(?:egress|auth)\//
    const violations: string[] = []
    for (const abs of walkTs(join(REPO_ROOT, 'src'))) {
      const rel = repoRel(abs)
      const src = readFileSync(abs, 'utf8')
      // Sound text prefilter before the (expensive) AST parse: outside boundary/{egress,auth} a relative
      // specifier resolving to boundary/egress/{spi,index}.ts must spell an `egress/` path segment, and
      // the auth rule needs the identifier text. Files with neither cannot produce a violation.
      const mayImportSpi = !allowed.test(rel) && src.includes('egress/')
      const mayReferenceGateway = rel.startsWith('src/server/boundary/auth/') && src.includes('EgressGateway')
      if (!mayImportSpi && !mayReferenceGateway) continue
      const sf = ts.createSourceFile(abs, src, ts.ScriptTarget.Latest, true)
      const visit = (node: ts.Node): void => {
        if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier) && !node.importClause?.isTypeOnly) {
          const target = posix.normalize(posix.join(posix.dirname(rel), node.moduleSpecifier.text))
          const bindings = node.importClause?.namedBindings
          const valueNames = bindings && ts.isNamedImports(bindings)
            ? bindings.elements.filter(el => !el.isTypeOnly).map(el => (el.propertyName ?? el.name).text)
            : bindings ? ['*'] : []
          const spiValue = valueNames.some(n => n === '*' || n === 'defaultEgressBoundary' || n === 'createEgressBoundary')
          if (/^src\/server\/boundary\/egress\/(?:spi|index)\.ts$/.test(target) && spiValue && !allowed.test(rel)) {
            violations.push(`${rel}: value import of EgressBoundary SPI from ${node.moduleSpecifier.text}`)
          }
        }
        if (rel.startsWith('src/server/boundary/auth/') && ts.isIdentifier(node) && node.text === 'EgressGateway') {
          violations.push(`${rel}: references EgressGateway (use the injected EgressBoundary)`)
        }
        ts.forEachChild(node, visit)
      }
      visit(sf)
    }
    assert.deepEqual(violations, [])
  })

  interface FakeContextLog {
    initScripts: string[]
    routeHandler?: (route: BrowserGuardRoute) => Promise<void> | void
    wsHandler?: (ws: BrowserGuardWebSocketRoute) => Promise<void> | void
  }

  function fakeGuardContext(opts: { route?: boolean; routeWebSocket?: boolean; addInitScript?: boolean } = {}) {
    const log: FakeContextLog = { initScripts: [] }
    const context = {
      ...(opts.addInitScript === false ? {} : { addInitScript: async (s: string) => { log.initScripts.push(s) } }),
      ...(opts.route === false ? {} : { route: async (_p: string, h: FakeContextLog['routeHandler']) => { log.routeHandler = h } }),
      ...(opts.routeWebSocket === false ? {} : { routeWebSocket: async (_p: string, h: FakeContextLog['wsHandler']) => { log.wsHandler = h } }),
    }
    return { context, log }
  }

  function fakeWs(url: string, opts: { connect?: boolean; connectThrows?: boolean } = {}) {
    const events: string[] = []
    const ws: BrowserGuardWebSocketRoute = {
      url: () => url,
      close: async o => { events.push(`close:${o?.code}:${o?.reason}`) },
      ...(opts.connect === false ? {} : {
        connectToServer: async () => {
          if (opts.connectThrows) throw new Error('upstream refused')
          events.push('connect')
        },
      }),
    }
    return { ws, events }
  }

  function fakeRoute(url: string, method = 'GET') {
    const events: string[] = []
    const route: BrowserGuardRoute = {
      request: () => ({ url: () => url, method: () => method }),
      continue: async () => { events.push('continue') },
      abort: async code => { events.push(`abort:${code}`) },
    }
    return { route, events }
  }

  test('W1-A browser guard: WebRTC is denied in-page and WebSockets are scope-checked on their HTTP(S) equivalent', async () => {
    const { context, log } = fakeGuardContext()
    const checked: string[] = []
    await installBrowserContextEgressGuards(context, {
      blockedReason: 'Blocked by test scope.',
      allowPlaintextWebSocket: url => url.hostname === '127.0.0.1',
      allowWebSocket: async url => { checked.push(url.href); return url.origin === 'https://app.example' || url.origin === 'http://127.0.0.1:9000' },
    })
    assert.equal(log.initScripts.length, 1)
    assert.ok(log.initScripts[0]!.includes('RTCPeerConnection') && log.initScripts[0]!.includes('WebTransport'))
    assert.equal(log.initScripts[0]!.includes('catch {'), false, 'guard scripts must not contain bare catch blocks')
    assert.equal(log.routeHandler, undefined, 'no requestGate => caller owns context.route')
    const ws = log.wsHandler!
    const cases: Array<[string, { connect?: boolean; connectThrows?: boolean }, string[]]> = [
      ['wss://app.example/socket', {}, ['connect']],
      ['wss://evil.example/socket', {}, ['close:1008:Blocked by test scope.']],
      ['ws://app.example/socket', {}, ['close:1008:Blocked by test scope.']],
      ['ws://127.0.0.1:9000/socket', {}, ['connect']],
      ['ws://127.0.0.1:9001/socket', {}, ['close:1008:Blocked by test scope.']],
      ['https://app.example/', {}, ['close:1008:Blocked by test scope.']],
      ['not a url', {}, ['close:1008:Blocked by test scope.']],
      ['wss://app.example/socket', { connect: false }, ['close:1008:Blocked by test scope.']],
      ['wss://app.example/socket', { connectThrows: true }, ['close:1008:Blocked by test scope.']],
    ]
    for (const [url, opts, expected] of cases) {
      const fake = fakeWs(url, opts)
      await ws(fake.ws)
      assert.deepEqual(fake.events, expected, url)
    }
    assert.ok(checked.includes('https://app.example/socket'), 'wss: is evaluated as https:')
    assert.equal(checked.some(href => href.startsWith('http://app.example')), false, 'plain ws: to a non-loopback host is rejected before scope evaluation')
  })

  test('W1-A browser guard: socket decision errors fail closed', async () => {
    const { context, log } = fakeGuardContext()
    await installBrowserContextEgressGuards(context, {
      blockedReason: 'x',
      allowWebSocket: () => { throw new Error('policy exploded') },
    })
    const fake = fakeWs('wss://app.example/')
    await log.wsHandler!(fake.ws)
    assert.deepEqual(fake.events, ['close:1008:x'])
    const plaintext = fakeWs('ws://127.0.0.1/')
    await log.wsHandler!(plaintext.ws)
    assert.deepEqual(plaintext.events, ['close:1008:x'], 'plain ws: is denied when allowPlaintextWebSocket is omitted')
  })

  test('W1-A browser guard: shared request gate passes through prefixes, aborts unparseable/out-of-scope, continues in-scope', async () => {
    const { context, log } = fakeGuardContext()
    const seen: string[] = []
    await installBrowserContextEgressGuards(context, {
      blockedReason: 'x',
      allowWebSocket: () => false,
      requestGate: {
        passthroughPrefixes: ['about:', 'data:'],
        allow: (parsed, method) => { seen.push(`${method} ${parsed.origin}`); return parsed.origin === 'https://app.example' && method !== 'DELETE' },
      },
    })
    const run = async (url: string, method?: string) => {
      const fake = fakeRoute(url, method)
      await log.routeHandler!(fake.route)
      return fake.events
    }
    assert.deepEqual(await run('about:blank'), ['continue'])
    assert.deepEqual(await run('data:text/plain,hi'), ['continue'])
    assert.deepEqual(await run('blob:https://evil.example/x'), ['abort:blockedbyclient'], 'blob: is not in this gate\'s passthrough list; its origin is scope-checked')
    assert.deepEqual(await run('https://app.example/ok'), ['continue'])
    assert.deepEqual(await run('https://app.example/ok', 'DELETE'), ['abort:blockedbyclient'])
    assert.deepEqual(await run('https://evil.example/'), ['abort:blockedbyclient'])
    assert.deepEqual(await run('::::'), ['abort:blockedbyclient'])
    assert.ok(seen.includes('GET https://app.example'))
  })

  test('W1-A browser guard: without routeWebSocket the socket constructors are denied in-page (fail closed)', async () => {
    const { context, log } = fakeGuardContext({ routeWebSocket: false })
    await installBrowserContextEgressGuards(context, { blockedReason: 'x', allowWebSocket: () => true })
    assert.equal(log.initScripts.length, 2)
    assert.ok(log.initScripts[1]!.includes("'WebSocket'"), 'second init script denies WebSocket constructors')
    const warnings: string[] = []
    const origWarn = console.warn
    console.warn = (msg: unknown) => { warnings.push(String(msg)) }
    try {
      const bare = fakeGuardContext({ routeWebSocket: false, addInitScript: false })
      await installBrowserContextEgressGuards(bare.context, { blockedReason: 'x', allowWebSocket: () => true })
    } finally {
      console.warn = origWarn
    }
    assert.equal(warnings.length, 1)
    assert.ok(warnings[0]!.includes('cannot be intercepted'))
  })

  test('W1-A browser guard: newHardenedBrowserContext enforces TLS, CSP, service-worker blocking and a loopback proxy', async () => {
    const created: Array<Record<string, unknown> | undefined> = []
    const browser = { newContext: async (options?: Record<string, unknown>) => { created.push(options); return { id: created.length } } }
    const good = { ignoreHTTPSErrors: false, javaScriptEnabled: true, serviceWorkers: 'block', proxy: { server: 'http://127.0.0.1:1' }, viewport: { width: 1, height: 1 } } as const
    assert.deepEqual(await newHardenedBrowserContext(browser, good), { id: 1 })
    assert.deepEqual(created[0], { ...good, bypassCSP: false })
    const bad: Array<Record<string, unknown>> = [
      { ...good, serviceWorkers: 'allow' },
      { ...good, ignoreHTTPSErrors: true },
      { ...good, bypassCSP: true },
      { ...good, proxy: undefined },
    ]
    for (const options of bad) {
      await assert.rejects(newHardenedBrowserContext(browser, options as unknown as typeof good), /Refusing to create a browser context/)
    }
    assert.equal(created.length, 1, 'rejected options never reach browser.newContext')
  })

  test('W1-A browser: chromium.launch and the egress-guard scripts live only in boundary/browser/launch.ts', () => {
    const launchRel = resolveCanonicalPath('src/server/chromium-launch.ts', LEDGER)
    assert.equal(launchRel, 'src/server/boundary/browser/launch.ts')
    const launchHits: string[] = []
    const guardScriptHits: string[] = []
    for (const abs of walkTs(join(REPO_ROOT, 'src/server'))) {
      const rel = repoRel(abs)
      const src = readFileSync(abs, 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '')
      if (/\bchromium\.launch\s*\(/.test(src)) launchHits.push(rel)
      if (src.includes("['RTCPeerConnection', 'webkitRTCPeerConnection', 'RTCDataChannel', 'WebTransport']")) guardScriptHits.push(rel)
    }
    assert.deepEqual(launchHits, [launchRel])
    const scopedBrowserRel = resolveCanonicalPath('src/server/scoped-browser.ts', LEDGER)
    assert.deepEqual(guardScriptHits.filter(rel => rel !== scopedBrowserRel), [launchRel])
  })

  // ---------------------------------------------------------------------------
  // 5. D3=A shim retirement (W4-D deleted every flat shim; importers use the canonical module)
  // ---------------------------------------------------------------------------

  test('W1-A shims: every moved flat module shim is retired (W4-D) and its canonical module carries the runtime exports', async () => {
    for (const [from, to] of Object.entries(W1A_MOVES)) {
      assert.equal(existsSync(join(REPO_ROOT, from)), false, `${from}: D3=A shim must be deleted after W4-D`)
      const inspection = inspectReexportShim(join(REPO_ROOT, to))
      assert.equal(inspection.ok, false, `${to} must be the real module, not a re-export shim`)
      const canonicalMod = await import(join(REPO_ROOT, to)) as Record<string, unknown>
      assert.ok(Object.keys(canonicalMod).length > 0, `${to} must export its runtime surface`)
    }
  })

  // ---------------------------------------------------------------------------
  // 6. Move ledger
  // ---------------------------------------------------------------------------

  test('W1-A ledger: path-moves.json records all 9 moves as W1 -> W4-D and validates against the tree', () => {
    for (const [from, to] of Object.entries(W1A_MOVES)) {
      const entries = LEDGER.moves.filter(m => m.from === from)
      assert.equal(entries.length, 1, `${from} must have exactly one ledger entry`)
      const entry = entries[0]!
      assert.deepEqual(
        { to: entry.to, wave: entry.wave, shimExpiresWave: entry.shimExpiresWave, kind: entry.kind },
        { to, wave: 'W1', shimExpiresWave: 'W4-D', kind: 'move' },
      )
      assert.equal(resolveCanonicalPath(from, LEDGER), to)
    }
    // W4-D retired every shim, so the ledger validates past its W4-D expiry. `currentWave` only adds
    // expiry checks on top of the default validation, so one W5 pass covers the default pass too
    // (also asserted by arch-w4d-closeout "validateLedgerEntries passes at W5 with every shim retired").
    const validation = validateLedgerEntries(REPO_ROOT, LEDGER, { currentWave: 'W5' })
    assert.deepEqual(validation.errors, [])
    assert.equal(validation.ok, true)
  })

  test('W1-A layering: new SPI/registry/adapter files import only shared/core/boundary modules', () => {
    const newFiles = [
      'src/server/core/scope/spi.ts',
      'src/server/core/scope/index.ts',
      'src/server/boundary/egress/spi.ts',
      'src/server/boundary/egress/index.ts',
      'src/server/boundary/custody/spi.ts',
      'src/server/boundary/custody/index.ts',
      'src/server/boundary/auth/spi.ts',
      'src/server/boundary/auth/registry.ts',
      ...readdirSync(join(REPO_ROOT, 'src/server/boundary/auth/adapters')).map(f => `src/server/boundary/auth/adapters/${f}`),
    ]
    for (const rel of newFiles) {
      const src = readFileSync(join(REPO_ROOT, rel), 'utf8')
      assert.ok(src.split('\n').length <= 800, `${rel} exceeds fileCaps.default`)
      const sf = ts.createSourceFile(rel, src, ts.ScriptTarget.Latest, true)
      for (const stmt of sf.statements) {
        if (!(ts.isImportDeclaration(stmt) || ts.isExportDeclaration(stmt)) || !stmt.moduleSpecifier || !ts.isStringLiteral(stmt.moduleSpecifier)) continue
        const spec = stmt.moduleSpecifier.text
        assert.ok(spec.startsWith('.'), `${rel}: unexpected bare import ${spec}`)
        const target = posix.normalize(posix.join(posix.dirname(rel), spec))
        const layerOk = rel.startsWith('src/server/core/')
          ? target.startsWith('src/server/core/') || target.startsWith('src/shared/') || target === 'src/domain.ts'
          : /^src\/server\/(?:core|boundary)\//.test(target) || target.startsWith('src/shared/') || target === 'src/domain.ts'
        assert.ok(layerOk, `${rel}: import of ${target} leaves the shared/core/boundary layers`)
      }
    }
  })
})

// Consolidated from tests/arch-w1c-runtime-llm.test.ts.
describe('W1-C runtime/llm, runtime/sandbox and retry-governor split', () => {
  /**
   * W1-C (Wave 1 Stream C) — runtime/llm + runtime/sandbox + retry-governor split + worker ANALYZERS.
   *
   * Fast, hermetic (<2s, no network, no Docker, no real child processes):
   *   1. `FAILURE_POLICY` + `ModelPool` fault-injection attempt sequences (sticky affinity, anti-bounce,
   *      warm short-`Retry-After` retry vs. failover, hard-failure immediate failover).
   *   2. `SandboxRuntime` SPI contract for the `docker` and `process` runtimes.
   *   3. Worker `ANALYZERS` / `SAST_ENGINES` declarative dispatch tables.
   *   4. `retry-governor.ts` kernel remediation parity + purity boundary vs. the extracted
   *      `runtime/llm/retry-backoff.ts`.
   */

  const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

  // ============================================================================
  // 1. FAILURE_POLICY + ModelPool fault injection
  // ============================================================================

  function profile(id: string, priority: number, overrides: Partial<ResolvedModelProfile> = {}): ResolvedModelProfile {
    return {
      id,
      name: `W1C ${id}`,
      endpoint: 'https://models.invalid/v1',
      model: 'w1c-model',
      protocol: 'responses',
      key: `w1c-key-${id}`,
      enabled: true,
      priority,
      contextWindow: 128_000,
      maxTokens: 4_096,
      thinkingLevel: 'off',
      roleAffinity: 'any',
      inputCostPerMtok: 1,
      cachedInputCostPerMtok: 0.25,
      outputCostPerMtok: 4,
      healthState: 'closed',
      cooldownUntil: null,
      lastError: null,
      ...overrides,
    }
  }

  function fakeClock(start = 1_000_000) {
    const clock = { t: start, now: () => clock.t, advance: (ms: number) => { clock.t += ms } }
    return clock
  }

  const rateLimited = (retryAfterMs?: number): ModelPoolFailure => ({ kind: 'rate_limited', hard: false, retryable: true, ...(retryAfterMs !== undefined ? { retryAfterMs } : {}) })
  const authFailure: ModelPoolFailure = { kind: 'auth', hard: true, retryable: false }
  const quotaFailure: ModelPoolFailure = { kind: 'quota', hard: true, retryable: false }
  const serverFailure: ModelPoolFailure = { kind: 'server', hard: false, retryable: true }

  type Outcome = 'ok' | ModelPoolFailure

  /**
   * Minimal deterministic driver mirroring `providerPool`'s per-turn loop over `ModelPool`
   * decisions: returns the attempted candidate ids (and planned waits) for one logical call.
   */
  function driveTurn(pool: ModelPool, script: (candidateId: string, attempt: number) => Outcome, maxTransportRetries = 1, baseMs = 350): { attempts: string[]; waits: number[]; winner: string | null } {
    const ordered = pool.candidates(1_000)
    const attempts: string[] = []
    const waits: number[] = []
    let transientAttempts = 0
    for (let idx = 0; idx < ordered.length; idx++) {
      const candidate = ordered[idx]
      for (let attempt = 0; ; ) {
        attempts.push(candidate.id)
        const outcome = script(candidate.id, attempt)
        if (outcome === 'ok') {
          pool.noteSuccess(candidate.id)
          return { attempts, waits, winner: candidate.id }
        }
        if (!pool.canFailover(outcome)) return { attempts, waits, winner: null }
        pool.noteFailure(candidate.id, outcome)
        const wait = pool.planRetry(outcome, { candidateId: candidate.id, isLastCandidate: idx === ordered.length - 1, attempt, transientAttempts, maxTransportRetries, baseMs })
        if (wait === null) break
        waits.push(wait)
        transientAttempts++
        attempt++
      }
    }
    return { attempts, waits, winner: null }
  }

  test('W1-C FAILURE_POLICY: one frozen table drives status classification, kind defaults, cooldowns and transport caps', () => {
    assert.ok(Object.isFrozen(FAILURE_POLICY))
    assert.ok(Object.isFrozen(FAILURE_POLICY.kinds))
    assert.ok(Object.isFrozen(FAILURE_POLICY.statuses))
    assert.deepEqual(Object.keys(FAILURE_POLICY.kinds).sort(), ['auth', 'context_overflow', 'quota', 'rate_limited', 'server', 'stall', 'stream_drop'])
    for (const kind of Object.keys(FAILURE_POLICY.kinds)) assert.equal(isProviderFailureCode(kind), true, kind)

    // Status table ↔ classifier parity (the classifier is a thin lookup over the table).
    for (const status of [401, 402, 403, 404, 429, 500, 502, 503, 599]) {
      const rule = resolveStatusFailureRule(status)
      assert.ok(rule, `rule for ${status}`)
      const typed = classifyProviderFailure('', { status, retryAfterMs: 1_500 })
      assert.ok(typed instanceof ProviderFailureError, `typed failure for ${status}`)
      assert.equal(typed.kind, rule.kind)
      assert.equal(typed.retryable, rule.retryable)
      assert.equal(typed.hard, rule.hard)
      assert.equal(typed.status, status)
      assert.equal(typed.retryAfterMs, rule.carriesRetryAfter ? 1_500 : undefined)
      assert.equal(typed.message, rule.message ?? `The model provider returned HTTP ${status}.`)
      assert.equal(isTransientFailureStatus(status), rule.retryable && !rule.hard)
    }
    for (const status of [200, 400, 418, 600]) assert.equal(resolveStatusFailureRule(status), null, String(status))
    assert.equal(isTransientFailureStatus(429), true)
    assert.equal(isTransientFailureStatus(503), true)
    assert.equal(isTransientFailureStatus(404), false)

    // Kind defaults feed ProviderFailureError when the producer does not override them.
    for (const kind of ['rate_limited', 'quota', 'auth', 'server', 'stall', 'stream_drop', 'context_overflow'] as const) {
      const err = new ProviderFailureError('x', { kind })
      assert.equal(err.retryable, failureKindPolicy(kind).retryable, kind)
      assert.equal(err.hard, failureKindPolicy(kind).hard, kind)
    }
    assert.equal(failureKindPolicy('context_overflow').failover, false)

    // Rate-limit cooldown clamp (shared by provider-stream burst handoff, ModelPool and the persisted circuit).
    assert.equal(clampRateLimitCooldownMs(undefined), 15_000)
    assert.equal(clampRateLimitCooldownMs(null), 15_000)
    assert.equal(clampRateLimitCooldownMs(10), 1_000)
    assert.equal(clampRateLimitCooldownMs(9_999_999), 300_000)
    assert.equal(clampRateLimitCooldownMs(4_321.9), 4_321)

    // Persisted circuit schedule.
    const now = 5_000_000
    const base = { now, kind: null, burstExhausted: false, retryAfterMs: null, cooldownUntilMs: null } as const
    assert.deepEqual(decideProfileCooldown({ ...base, hard: true, kind: 'auth', streak: 0 }), { healthState: 'open', cooldownUntil: now + 600_000, countsTowardStreak: false })
    assert.deepEqual(decideProfileCooldown({ ...base, hard: false, kind: 'server', streak: 1 }), { healthState: 'half_open', cooldownUntil: now + 15_000, countsTowardStreak: true })
    assert.equal(decideProfileCooldown({ ...base, hard: false, kind: 'server', streak: 2 }).cooldownUntil, now + 30_000)
    assert.equal(decideProfileCooldown({ ...base, hard: false, kind: 'server', streak: 3 }).cooldownUntil, now + 60_000)
    assert.equal(decideProfileCooldown({ ...base, hard: false, kind: 'server', streak: 9 }).cooldownUntil, now + 300_000)
    assert.equal(decideProfileCooldown({ ...base, hard: false, kind: 'rate_limited', streak: 1, retryAfterMs: 7_000 }).cooldownUntil, now + 7_000)
    assert.equal(decideProfileCooldown({ ...base, hard: false, kind: 'rate_limited', streak: 1, cooldownUntilMs: now + 9_000_000 }).cooldownUntil, now + 300_000)
    assert.equal(decideProfileCooldown({ ...base, hard: false, kind: 'stall', burstExhausted: true, streak: 4 }).healthState, 'open')

    // Transport caps are the retry-backoff defaults.
    assert.equal(computeProviderRetryBackoffMs({ retryAfterMs: 60_000, attempt: 1, baseMs: 350 }), FAILURE_POLICY.transport.maxRetryAfterSleepMs)
    assert.equal(computeProviderRetryBackoffMs({ attempt: 9, baseMs: 350 }), FAILURE_POLICY.transport.maxBackoffMs)
    assert.equal(FAILURE_POLICY.transport.maxWarmRetryAfterMs, 8_000)
    assert.equal(poolFailureCooldownUntilMs(serverFailure, now), null)
  })

  test('W1-C ModelPool: sticky session affinity keeps the pinned healthy candidate first across turns', () => {
    const clock = fakeClock()
    const pool = new ModelPool([profile('eq-a', 100), profile('eq-b', 100), profile('low', 10)], { now: clock.now, tick: 0 })
    const first = driveTurn(pool, () => 'ok')
    assert.ok(first.winner)
    for (let turn = 0; turn < 5; turn++) {
      clock.advance(60_000)
      const next = driveTurn(pool, () => 'ok')
      assert.deepEqual(next.attempts, [first.winner], `turn ${turn} stays on the warm candidate`)
    }
    assert.equal(pool.affinity.pinnedId, first.winner)
    // Exported ordering helper stays re-exported from provider.ts (same implementation).
    assert.equal(providerOrderProfiles, orderProfiles)
  })

  test('W1-C ModelPool: failover anti-bounce never thrashes back to a cooling or recovered primary', () => {
    const clock = fakeClock()
    const pool = new ModelPool([profile('primary', 100), profile('secondary', 50)], { now: clock.now, tick: 0 })
    assert.equal(pool.primary().id, 'primary')
    // Turn 1: primary 429s with a long Retry-After (no warm retry: it was never pinned) → fail over.
    const t1 = driveTurn(pool, id => (id === 'primary' ? rateLimited(20_000) : 'ok'))
    assert.deepEqual(t1.attempts, ['primary', 'secondary'])
    assert.equal(t1.winner, 'secondary')
    // Turn 2: primary is cooling down pool-locally → not attempted at all.
    assert.deepEqual(pool.candidates(1_000).map(p => p.id), ['secondary'])
    // Turn 3: cooldown elapsed and primary recovered, but the warm secondary stays first (no bounce).
    clock.advance(25_000)
    assert.deepEqual(pool.candidates(1_000).map(p => p.id), ['secondary', 'primary'])
    assert.deepEqual(driveTurn(pool, () => 'ok').attempts, ['secondary'])
  })

  test('W1-C ModelPool: warm short Retry-After (<= 8s) retries the pinned provider; longer Retry-After fails over', () => {
    const setup = () => {
      const clock = fakeClock()
      const pool = new ModelPool([profile('warm', 100), profile('cold', 50)], { now: clock.now, tick: 0 })
      driveTurn(pool, () => 'ok') // pins `warm`
      assert.equal(pool.affinity.pinnedId, 'warm')
      return pool
    }
    for (const retryAfterMs of [0, 2_500, 8_000]) {
      const pool = setup()
      const t = driveTurn(pool, (id, attempt) => (id === 'warm' && attempt === 0 ? rateLimited(retryAfterMs) : 'ok'))
      assert.deepEqual(t.attempts, ['warm', 'warm'], `retryAfter=${retryAfterMs} stays warm`)
      assert.deepEqual(t.waits, [retryAfterMs])
      assert.equal(t.winner, 'warm')
    }
    for (const retryAfterMs of [8_001, 30_000]) {
      const pool = setup()
      const t = driveTurn(pool, id => (id === 'warm' ? rateLimited(retryAfterMs) : 'ok'))
      assert.deepEqual(t.attempts, ['warm', 'cold'], `retryAfter=${retryAfterMs} fails over`)
      assert.deepEqual(t.waits, [])
      assert.equal(t.winner, 'cold')
    }
    // Only ONE warm retry per candidate: a second 429 on the warm provider fails over.
    const pool = setup()
    const twice = driveTurn(pool, id => (id === 'warm' ? rateLimited(1_000) : 'ok'))
    assert.deepEqual(twice.attempts, ['warm', 'warm', 'cold'])
    // A non-pinned, non-last candidate never gets the warm retry.
    const fresh = new ModelPool([profile('x', 100), profile('y', 50)], { now: fakeClock().now, tick: 0 })
    assert.equal(fresh.planRetry(rateLimited(1_000), { candidateId: 'x', isLastCandidate: false, attempt: 0, transientAttempts: 0, maxTransportRetries: 1, baseMs: 350 }), null)
  })

  test('W1-C ModelPool: hard failures (auth/quota) fail over immediately with a long circuit and no transport retry', () => {
    for (const hard of [authFailure, quotaFailure]) {
      const clock = fakeClock()
      const pool = new ModelPool([profile('a', 100), profile('b', 50)], { now: clock.now, tick: 0 })
      driveTurn(pool, () => 'ok') // pin `a` so even the warm path is offered the chance to retry
      const t = driveTurn(pool, id => (id === 'a' ? hard : 'ok'))
      assert.deepEqual(t.attempts, ['a', 'b'], `${hard.kind}: immediate failover`)
      assert.deepEqual(t.waits, [])
      // Even as the last candidate a hard failure is never transport-retried.
      assert.equal(pool.planRetry(hard, { candidateId: 'b', isLastCandidate: true, attempt: 0, transientAttempts: 0, maxTransportRetries: 5, baseMs: 350 }), null)
      // Circuit opening: the handed-off cooldown is the long hard circuit.
      const noted = pool.noteFailure('a', hard)
      assert.equal(noted.recordedAt, clock.t)
      assert.equal(noted.cooldownUntilMs, clock.t + FAILURE_POLICY.cooldown.hardMs)
    }
    // Transient server errors only retry on the last candidate, bounded by maxTransportRetries.
    const pool = new ModelPool([profile('only', 100)], { now: fakeClock().now, tick: 0 })
    const t = driveTurn(pool, () => serverFailure, 2, 100)
    assert.deepEqual(t.attempts, ['only', 'only', 'only'])
    assert.deepEqual(t.waits, [100, 200])
    // Context overflow never fails over (another candidate would repeat the same prompt).
    const overflow = new ModelPool([profile('p', 100), profile('q', 50)], { now: fakeClock().now, tick: 0 })
    assert.deepEqual(driveTurn(overflow, () => ({ kind: 'context_overflow', hard: false, retryable: false })).attempts, ['p'])
  })

  // ============================================================================
  // 2. SandboxRuntime SPI
  // ============================================================================

  function fakeWorkerBackend(log: string[], extra: Record<string, unknown> = {}): WorkerBackend {
    return {
      run: async () => { log.push('run'); return { exitCode: 0, stdout: '', stderr: '', outputs: {} } as never },
      openSession: async (id: string) => { log.push(`session:${id}`); return {} as never },
      verifyStaticAst: async (id: string) => { log.push(`ast:${id}`); return {} as never },
      closeWarmPool: async () => { log.push('closeWarmPool') },
      ...extra,
    } as WorkerBackend
  }

  test('W1-C SandboxRuntime: registry exposes exactly the docker and process runtimes and fails closed', () => {
    assert.deepEqual([...SANDBOX_RUNTIMES.kinds], ['docker', 'process'])
    assert.equal(SANDBOX_RUNTIMES.get('docker'), dockerSandboxRuntime)
    assert.equal(SANDBOX_RUNTIMES.get('process'), processSandboxRuntime)
    const described = SANDBOX_RUNTIMES.describe()
    assert.deepEqual(described.map(d => [d.kind, d.isolation]), [['docker', 'container'], ['process', 'os_process']])
    assert.ok(described.every(d => d.capabilities.length > 0 && d.description.length > 0))
    assert.ok(dockerSandboxRuntime.capabilities.includes('session'))
    assert.deepEqual([...processSandboxRuntime.capabilities], ['untrusted_compute'])
    assert.throws(() => SANDBOX_RUNTIMES.get('wasm' as never), /unknown sandbox runtime kind/)
    assert.throws(() => SANDBOX_RUNTIMES.get('constructor' as never), /unknown sandbox runtime kind/)
    assert.throws(() => createSandboxRuntimeRegistry({ docker: processSandboxRuntime as never, process: processSandboxRuntime }), /declares kind 'process'/)
    assert.throws(() => createSandboxRuntimeRegistry({ docker: { ...dockerSandboxRuntime, capabilities: [] }, process: processSandboxRuntime }), /no capabilities/)
  })

  test('W1-C SandboxRuntime: docker runtime adapts LinuxWorkerBackend (session-capable) and treats other backends as replay-only', async () => {
    const backend = new LinuxWorkerBackend({ dockerRunner: async () => '', maxConcurrentVerifyContainers: 1 })
    assert.equal(backend.sandboxKind, 'docker')
    const live = backend.sandboxRuntime()
    assert.equal(live.kind, 'docker')
    assert.equal(live.isolation, 'container')
    assert.equal(live.backend, backend)
    assert.deepEqual([...live.capabilities].sort(), ['exec', 'session', 'static_ast', 'warm_pool'])
    assert.deepEqual(live.probe(), { available: true, reason: null })
    await live.dispose()
    await live.dispose()
    assert.equal(live.probe().available, false)

    const log: string[] = []
    const replay = SANDBOX_RUNTIMES.get('docker').create({ backend: fakeWorkerBackend(log) })
    assert.deepEqual([...replay.capabilities], ['static_ast'])
    const probe = replay.probe()
    assert.equal(probe.available, false)
    assert.ok(probe.reason?.includes('--verifier docker'), probe.reason ?? '')
    // Lifecycle delegation is a pure pass-through to the WorkerBackend contract.
    const signal = new AbortController().signal
    await replay.openSession('as-1', signal)
    await replay.exec({ command: 'true', files: [], outputs: [] } as never, signal)
    await replay.verifyStaticAst('as-2', {} as never, signal)
    await replay.dispose()
    await replay.dispose()
    assert.deepEqual(log, ['session:as-1', 'run', 'ast:as-2', 'closeWarmPool'])
  })

  test('W1-C SandboxRuntime: process runtime runs untrusted tasks on a process-isolated pool only', async () => {
    const calls: string[] = []
    let closed = false
    const pool: NonNullable<ProcessSandboxDeps['pool']> = {
      isolation: 'process',
      run: async <T,>(kind: string, payload: unknown) => { calls.push(`${kind}:${JSON.stringify(payload)}`); return { ok: true } as T },
      stats: () => ({ closed }),
      close: async () => { closed = true; calls.push('close') },
    }
    const runtime = SANDBOX_RUNTIMES.get('process').create({ pool })
    assert.equal(runtime.kind, 'process')
    assert.equal(runtime.isolation, 'os_process')
    assert.deepEqual([...runtime.capabilities], ['untrusted_compute'])
    assert.deepEqual(runtime.probe(), { available: true, reason: null })
    assert.deepEqual(await runtime.runTask('parse_json', { text: '{}' }), { ok: true })
    await runtime.dispose()
    assert.equal(runtime.probe().available, false)
    assert.deepEqual(calls, ['parse_json:{"text":"{}"}', 'close'])
    assert.throws(() => processSandboxRuntime.create({ pool: { ...pool, isolation: 'thread' } }), /process-isolated pool/)
  })

  test('W1-C SandboxRuntime: _WorkerProtocolParity type-only check stays inside runtime/sandbox/worker-backend.ts', () => {
    const src = readFileSync(join(REPO_ROOT, 'src/server/runtime/sandbox/worker-backend.ts'), 'utf8')
    assert.ok(src.includes("import type * as WorkerProtocol from '../../../../worker/protocol.ts'"), 'type-only worker/protocol.ts import')
    assert.ok(src.includes('type _WorkerProtocolParity = WorkerProtocol.AssertProtocolParity<['), '_WorkerProtocolParity assertion')
    // W4-D retired the flat `src/server/worker-backend.ts` D3=A shim; the canonical module is the only copy.
    assert.equal(existsSync(join(REPO_ROOT, 'src/server/worker-backend.ts')), false, 'flat worker-backend.ts shim must be deleted after W4-D')
    // Worker SAST engine table mirrors the host schema exactly (host side may import both).
    assert.deepEqual([...SAST_ENGINE_IDS], [...sastEngineSchema.options])
  })

  // ============================================================================
  // 3. Worker ANALYZERS / SAST_ENGINES dispatch tables
  // ============================================================================

  /** Literal mirror of `AnalyzerName` (worker/protocol.ts) — keep in sync by hand, never import src. */
  const W1C_EXPECTED_ANALYZERS: readonly AnalyzerName[] = [
    'js-harvest', 'jwt-inspect', 'graphql-parse', 'openapi-parse', 'diff-response',
    'dns-takeover', 'secret-scan', 'tech-fingerprint', 'call-graph',
  ]
  /** Literal mirror of `sastEngineSchema` in src/server/**\/worker-backend.ts (same order). */
  const W1C_EXPECTED_SAST_ENGINES = ['opengrep', 'ast-grep', 'gitleaks', 'trufflehog', 'trivy-fs', 'bandit'] as const

  function w1cSampleToken(): string {
    const seg = (o: Record<string, unknown>) => Buffer.from(JSON.stringify(o)).toString('base64url')
    return `${seg({ alg: 'HS256', typ: 'JWT' })}.${seg({ sub: 'demo-user', iat: 1 })}.`
  }

  const w1cNoEvidence = (name: string): string => { throw new Error('Staged evidence file not found: ' + name) }

  test('W1-C: ANALYZERS table covers every AnalyzerName exactly once with well-formed specs', () => {
    assert.deepEqual([...ANALYZER_NAMES].sort(), [...W1C_EXPECTED_ANALYZERS].sort())
    assert.deepEqual(Object.keys(ANALYZERS).sort(), [...W1C_EXPECTED_ANALYZERS].sort())
    const ids = Object.values(ANALYZERS).map(spec => spec.id)
    assert.equal(new Set(ids).size, ids.length, 'analyzer ids are unique')
    assert.ok(Object.isFrozen(ANALYZERS))
    assert.ok(Object.isFrozen(ANALYZER_NAMES))
    for (const [key, spec] of Object.entries(ANALYZERS)) {
      assert.equal(spec.id, key, `${key}: id matches its table key`)
      assert.ok(Object.isFrozen(spec), `${key}: spec frozen`)
      assert.ok(spec.description.trim().length > 0, `${key}: has a description`)
      assert.ok(['text', 'json-payload', 'response-pair', 'file-list'].includes(spec.input), `${key}: known input kind`)
      assert.ok(Array.isArray(spec.args) && spec.args.length > 0, `${key}: declares the args it reads`)
      assert.equal(typeof spec.run, 'function')
    }
  })

  test('W1-C: isAnalyzerName accepts table ids only (never inherited Object.prototype keys)', () => {
    for (const name of W1C_EXPECTED_ANALYZERS) assert.equal(isAnalyzerName(name), true, name)
    for (const bad of ['', 'no-such-tool', 'constructor', '__proto__', 'toString', 'hasOwnProperty', 'JS-HARVEST', 42, null, undefined, {}]) {
      assert.equal(isAnalyzerName(bad), false, String(bad))
    }
  })

  test('W1-C: runAnalyzer routes through the table with identical results to the underlying analyzers', () => {
    const token = w1cSampleToken()
    const inline = runAnalyzer('jwt-inspect', { text: token }, w1cNoEvidence)
    assert.deepEqual(inline, jwtInspect(token))
    assert.equal(inline.valid, true)
    assert.equal(inline.hasSignature, false)

    const staged = new Map([['tok.txt', token]])
    const read = (name: string): string => {
      const hit = staged.get(name)
      if (hit === undefined) throw new Error('Staged evidence file not found: ' + name)
      return hit
    }
    assert.deepEqual(runAnalyzer('jwt-inspect', { file: 'tok.txt' }, read), jwtInspect(token))

    // sourceName defaults: args.sourceName -> file -> 'inline'.
    assert.deepEqual(runAnalyzer('secret-scan', { text: 'benign text' }, w1cNoEvidence), secretScan('benign text', 'inline'))
    assert.equal(runAnalyzer('secret-scan', { text: 'benign text', sourceName: 'n.txt' }, w1cNoEvidence).sourceName, 'n.txt')

    const control = { status: 200, body: 'hello world page', mediaType: 'text/html' }
    const variant = { status: 404, body: 'not found page', mediaType: 'text/html' }
    staged.set('ctl.json', JSON.stringify(control))
    staged.set('var.json', JSON.stringify(variant))
    assert.deepEqual(runAnalyzer('diff-response', { controlFile: 'ctl.json', probeFile: 'var.json' }, read), diffResponse(control, variant))
    assert.deepEqual(runAnalyzer('diff-response', { control }, w1cNoEvidence), diffResponse(control, {}))

    const fpArgs = { url: 'http://app.test', headers: { server: 'nginx/1.25.3' } }
    assert.deepEqual(runAnalyzer('tech-fingerprint', fpArgs, w1cNoEvidence), techFingerprint(fpArgs))
    staged.set('fp.json', JSON.stringify(fpArgs))
    assert.deepEqual(runAnalyzer('tech-fingerprint', { file: 'fp.json' }, read), techFingerprint(fpArgs))

    const cg = runAnalyzer('call-graph', {}, w1cNoEvidence)
    assert.deepEqual(Object.keys(cg).sort(), ['edges', 'filesScanned', 'nodes', 'taintPaths'])
  })

  test('W1-C: unknown tools return undefined without throwing, after the eager evidence read', () => {
    for (const tool of ['no-such-tool', 'constructor', '__proto__', 'toString']) {
      assert.equal(runAnalyzer(tool as AnalyzerName, { text: 'x' }, w1cNoEvidence), undefined, tool)
    }
    // `args.file` is read before lookup for every tool (known or unknown), so a missing file throws.
    assert.throws(() => runAnalyzer('no-such-tool' as AnalyzerName, { file: 'missing.txt' }, w1cNoEvidence), {
      message: 'Staged evidence file not found: missing.txt',
    })
    assert.throws(() => runAnalyzer('diff-response', { file: 'missing.txt' }, w1cNoEvidence), {
      message: 'Staged evidence file not found: missing.txt',
    })
  })

  test('W1-C: SAST_ENGINES table covers every sastEngineSchema engine in canonical order', () => {
    assert.deepEqual([...SAST_ENGINE_IDS], [...W1C_EXPECTED_SAST_ENGINES])
    assert.deepEqual(Object.keys(SAST_ENGINES), [...W1C_EXPECTED_SAST_ENGINES])
    const ids = Object.values(SAST_ENGINES).map(spec => spec.id)
    assert.equal(new Set(ids).size, ids.length, 'engine ids are unique')
    assert.ok(Object.isFrozen(SAST_ENGINES))
    assert.ok(Object.isFrozen(SAST_ENGINE_IDS))
    for (const [key, spec] of Object.entries(SAST_ENGINES)) {
      assert.equal(spec.id, key)
      assert.ok(Object.isFrozen(spec))
      assert.ok(spec.description.trim().length > 0)
      assert.equal(typeof spec.run, 'function')
    }
    // Budget policy: only opengrep gets the dedicated weighted slice.
    const dedicated = Object.values(SAST_ENGINES).filter(spec => spec.budget === 'dedicated').map(spec => spec.id)
    assert.deepEqual(dedicated, ['opengrep'])
  })

  // ============================================================================
  // 4. retry-governor.ts kernel remediation parity + purity boundary
  // ============================================================================

  const KERNEL_RETRY_GOVERNOR = 'src/server/retry-governor.ts'
  const RETRY_BACKOFF = 'src/server/runtime/llm/retry-backoff.ts'

  function parseTs(rel: string): ts.SourceFile {
    return ts.createSourceFile(rel, readFileSync(join(REPO_ROOT, rel), 'utf8'), ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  }

  function relativeImportTargets(rel: string): string[] {
    const out: string[] = []
    for (const stmt of parseTs(rel).statements) {
      if ((ts.isImportDeclaration(stmt) || ts.isExportDeclaration(stmt)) && stmt.moduleSpecifier && ts.isStringLiteral(stmt.moduleSpecifier)) {
        const spec = stmt.moduleSpecifier.text
        if (spec.startsWith('.')) out.push(posix.normalize(posix.join(posix.dirname(rel), spec)))
      }
    }
    return out
  }

  test('W1-C retry-governor: kernel oracle remediation helpers are intact and behave identically', () => {
    assert.deepEqual(Object.keys(kernelRetryGovernor).sort(), [
      'deriveBooleanRemediationCode',
      'deriveImpactRemediationCode',
      'isCompositeRejectedOracleCode',
      'isPositiveRemediationOracleCode',
      'isTypedOracleRemediationCode',
      'isUnbuildableReceiptOracleCode',
    ])
    assert.equal(isPositiveRemediationOracleCode('remediation_access_denied'), true)
    assert.equal(isPositiveRemediationOracleCode('oracle_disagreement'), false)
    assert.equal(isPositiveRemediationOracleCode(undefined), false)
    assert.equal(isTypedOracleRemediationCode('boolean_or_timing', 'boolean', 'remediation_boolean_no_delta'), true)
    assert.equal(isTypedOracleRemediationCode('boolean_or_timing', 'timing', 'remediation_boolean_no_delta'), false)
    assert.equal(isTypedOracleRemediationCode('disclosure', 'any', 'remediation_access_denied'), true)
    assert.equal(isTypedOracleRemediationCode('unknown_recipe', 'any', 'remediation_access_denied'), false)
    assert.equal(isCompositeRejectedOracleCode('composite_stage_rejected'), true)
    assert.equal(isUnbuildableReceiptOracleCode('receipt_unbuildable'), true)
    assert.equal(isUnbuildableReceiptOracleCode('composite_stage_rejected'), false)
    const stable = { baselineStable: true, controlStable: true, probeStable: true, trueMatchesBaseline: true }
    assert.equal(deriveBooleanRemediationCode({ ...stable, changedPaths: [] }), 'remediation_boolean_no_delta')
    assert.equal(deriveBooleanRemediationCode({ ...stable, changedPaths: [], echoedOnly: true }), 'oracle_disagreement')
    assert.equal(deriveBooleanRemediationCode(undefined), 'oracle_disagreement')
    const actor = { handle: 'alice', tenant: 't1' }
    assert.equal(deriveImpactRemediationCode('authorization', [
      { arm: 'control', method: 'GET', status: 200, route: '/api/doc/1', actor },
      { arm: 'probe', method: 'GET', status: 403, route: '/api/doc/1', actor },
    ]), 'remediation_access_denied')
    assert.equal(deriveImpactRemediationCode('authorization', [
      { arm: 'control', method: 'GET', status: 200, route: '/api/doc/1', actor },
      { arm: 'probe', method: 'GET', status: 404, route: '/api/doc/1', actor },
    ]), 'oracle_disagreement')
  })

  test('W1-C retry-governor: kernel file is pure and never reaches runtime/** (D5=B demotion boundary)', () => {
    const sf = parseTs(KERNEL_RETRY_GOVERNOR)
    const imports = sf.statements.filter(s => ts.isImportDeclaration(s) || (ts.isExportDeclaration(s) && s.moduleSpecifier))
    const importSpecs = imports.map(s => (ts.isImportDeclaration(s) || ts.isExportDeclaration(s)) && s.moduleSpecifier && ts.isStringLiteral(s.moduleSpecifier) ? s.moduleSpecifier.text : s.getText(sf))
    assert.deepEqual(importSpecs, ['./kernel/fact-graph/predicates.ts'], 'kernel retry-governor.ts only imports pure kernel predicates (never runtime/**)')
    const identifiers = new Set<string>()
    const visit = (node: ts.Node) => {
      if (ts.isIdentifier(node)) identifiers.add(node.text)
      if (ts.isPropertyAccessExpression(node)) identifiers.add(node.getText(sf))
      ts.forEachChild(node, visit)
    }
    visit(sf)
    for (const banned of ['Date.now', 'Math.random', 'registerRunDisposer', 'Map', 'RetryGovernor', 'defaultRetryGovernor', 'latestProfileFailureMeta', 'ProviderFailureCode']) {
      assert.equal(identifiers.has(banned), false, `kernel retry-governor.ts must not reference ${banned}`)
    }
    const manifest = JSON.parse(readFileSync(join(REPO_ROOT, 'scripts/kernel-manifest.json'), 'utf8')) as { files: string[] }
    assert.ok(manifest.files.includes(KERNEL_RETRY_GOVERNOR), 'retry-governor.ts stays a confirmation-kernel file')
    assert.equal(manifest.files.some(f => f.startsWith('src/server/runtime/')), false, 'no runtime/** file is kernel')
    for (const kernelFile of manifest.files) {
      const targets = relativeImportTargets(kernelFile)
      assert.equal(targets.some(t => t === RETRY_BACKOFF || t.startsWith('src/server/runtime/llm/')), false, `${kernelFile} must not import runtime/llm`)
    }
    const purity = JSON.parse(readFileSync(join(REPO_ROOT, 'scripts/kernel-purity-baseline.json'), 'utf8')) as { files: Record<string, unknown> }
    assert.equal(KERNEL_RETRY_GOVERNOR in purity.files, false, 'retry-governor.ts purity debt fully retired')
  })

  test('W1-C retry-backoff: profile failure handoff TTL, RetryGovernor budgets, and run disposer behave identically', () => {
    const id = `w1c-profile-${process.pid}`
    const meta = { kind: 'rate_limited' as const, hard: false, status: 429, recordedAt: 1_000 }
    noteLatestProviderFailureForProfile('', meta)
    assert.equal(peekLatestProviderFailureForProfile(''), null)
    noteLatestProviderFailureForProfile(id, meta)
    assert.deepEqual(peekLatestProviderFailureForProfile(id, 1_000 + 30_000), meta, 'peek within the 30s TTL')
    assert.deepEqual(consumeLatestProviderFailureForProfile(id, 1_000 + 30_000), meta)
    assert.equal(peekLatestProviderFailureForProfile(id, 1_000), null, 'consume clears')
    noteLatestProviderFailureForProfile(id, meta)
    assert.equal(peekLatestProviderFailureForProfile(id, 1_000 + 30_001), null, 'expired past the TTL')
    assert.equal(peekLatestProviderFailureForProfile(id, 1_000), null, 'expired entries are evicted')

    const input = (over: Partial<RetryEvaluationInput> = {}): RetryEvaluationInput => ({
      runId: 'w1c-run', path: 'provider_transient', retryKey: 'k1', retryable: true, stepSkills: [],
      runStatus: 'running', runPhase: 'investigation', budgetExhausted: false, requestBudgetExhausted: false,
      runCreatedAt: 0, maxDurationMs: 10_000, nowMs: 5_000, existingStepCount: 1, effectiveStepCap: 10, ...over,
    })
    const gov = new RetryGovernor()
    assert.equal(gov.evaluate(input()).allowed, true)
    gov.recordRetry('w1c-run', 'k1', 'provider_transient')
    assert.equal(gov.evaluate(input()).reason, 'retry_cap_reached')
    assert.equal(gov.evaluate(input({ retryKey: 'k2', nowMs: 10_000 })).reason, 'wall_clock_exhausted')
    assert.equal(gov.evaluate(input({ retryKey: 'k2', emitted: true, toolCallsExecutedInTurn: 1 })).reason, 'midstream_tool_call_executed')
    assert.deepEqual(gov.getRunStats('w1c-run'), { totalRetries: 1, providerRetries: 1, stallRetries: 0, stepRequeues: 0, keysTracked: 1 })
    gov.clearRun('w1c-run')
    assert.equal(gov.getRunStats('w1c-run'), null)

    // The process-wide governor is still evicted by the run-disposer registry.
    defaultRetryGovernor.recordRetry('w1c-disposed-run', 'k', 'step_requeue')
    assert.ok(defaultRetryGovernor.getRunStats('w1c-disposed-run'))
    const drained = runAllRunDisposers('w1c-disposed-run')
    assert.ok(JSON.stringify(drained).includes('retry-governor') || defaultRetryGovernor.getRunStats('w1c-disposed-run') === null)
    assert.equal(defaultRetryGovernor.getRunStats('w1c-disposed-run'), null)
  })
})
