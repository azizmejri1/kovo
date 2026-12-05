/**
 * Runtime lifecycle / resource-cleanup guards: an aborted Phase 0 is never stamped complete, the verify
 * semaphore permit survives a repo-staging throw, a crashed `--no-llm` sweep closes failed, a stale request can
 * never release or escalate another request's half-open probe, and a session-op timeout drops its abort listener.
 */
import assert from 'node:assert/strict'
import type { ChildProcess } from 'node:child_process'
import { EventEmitter, getEventListeners } from 'node:events'
import { PassThrough } from 'node:stream'
import { describe, test } from 'node:test'
import type { Phase0RunCtx } from '../src/server/discovery/providers/phase0/context.ts'
import { phase0BuildResult } from '../src/server/discovery/providers/phase0/stages/run-finalize.ts'
import {
  HostTimeoutBreaker,
  sendThroughHostBreaker,
} from '../src/server/engine/host-timeout-breaker.ts'
import type { LiveRunSessionClose } from '../src/server/engine/live-adapters.ts'
import type { RunSession } from '../src/server/orchestration/run-session.ts'
import { createNullTurnSource } from '../src/server/orchestration/run-session-turn-sources.ts'
import {
  LinuxWorkerBackend,
  type DockerRunner,
} from '../src/server/runtime/sandbox/worker-backend.ts'
import { withEnv } from './helpers/with-env.ts'

function abortedPhase0Ctx(stamps: number[]): Phase0RunCtx {
  const controller = new AbortController()
  controller.abort()
  const ctx = {
    host: {
      PHASE0_SURFACE_CLASSIFIER: {},
      capResultDynamicParams: (v: string[]) => v,
      capResultDynamicPaths: (v: string[]) => v,
    },
    nextActionLedger: { flush: () => undefined, hints: () => [] },
    storage: {
      event: () => undefined,
      updateRunPhase0Completed: (_runId: string, at: number) => stamps.push(at),
    },
    runId: 'run-aborted-phase0',
    params: { assignmentId: 'asgn-1' },
    noteTruncation: () => undefined,
    dynamicPaths: new Set<string>(),
    dynamicParams: new Set<string>(),
    prepassCeiling: 10,
    prepassBlocked: 0,
    truncations: [],
    perOriginCap: 10,
    frameworksDetected: new Set<string>(),
    techFingerprint: new Set<string>(),
    readPagedMetrics: [],
    skippedDeadHosts: [],
    edgeProtectedOrigins: [],
    signal: controller.signal,
    scopeRevision: 1,
    normalizedOrigins: ['https://app.example'],
    requestTimeoutMs: 1_000,
    paramDiscovery: { endpoints: [] },
    visibleToPersonas: {},
    siblingDerivationSuppressed: false,
    privilegedSurface: [],
    runtimeSpaRoutes: [],
    runtimeGraphqlCatalogs: [],
    runtimeOpenApiOperations: [],
    requestsUsed: 3,
    endpointsDiscovered: 0,
    paramsDiscovered: 0,
    stoppedReason: 'aborted',
    codeSlices: [],
    siblingEndpoints: 0,
    methodHints: [],
  }
  return ctx as unknown as Phase0RunCtx
}

function silentSessionDocker() {
  const runner: DockerRunner = async () => ''
  const spawner = (): ChildProcess => {
    const child = new EventEmitter() as EventEmitter & {
      stdin: PassThrough
      stdout: PassThrough
      stderr: PassThrough
      kill: () => boolean
    }
    child.stdin = new PassThrough()
    child.stdout = new PassThrough()
    child.stderr = new PassThrough()
    let exited = false
    child.kill = () => {
      if (!exited) {
        exited = true
        child.emit('close', 0)
      }
      return true
    }
    // Never answers an op: every request can only settle by timeout or abort.
    child.stdin.resume()
    return child as unknown as ChildProcess
  }
  return { runner, spawner }
}

describe('runtime lifecycle + sandbox resource cleanup', () => {
  test('an aborted Phase 0 leaves phase0CompletedAt unset so resume re-runs it', async () => {
    const stamps: number[] = []
    const result = await phase0BuildResult(abortedPhase0Ctx(stamps))
    assert.equal(result.stoppedReason, 'aborted')
    assert.deepEqual(stamps, [], 'aborted Phase 0 is never stamped complete')
  })

  test('verifyStaticAst releases its verify permit when repo staging throws', async t => {
    using _env = withEnv({ KOVO_WORKER_AUTO_PULL: undefined })
    class StagingThrowsBackend extends LinuxWorkerBackend {
      protected override acquireReposForCall(): never {
        throw new Error('repo staging failed')
      }
    }
    const { runner, spawner } = silentSessionDocker()
    const backend = new StagingThrowsBackend({
      dockerRunner: runner,
      sessionSpawner: spawner,
      maxConcurrentVerifyContainers: 1,
    })
    t.after(() => backend.closeWarmPool())
    const req = {
      repo: 'acme/app',
      file: 'src/a.ts',
      startLine: 1,
      endLine: 2,
      engine: 'ast-grep' as const,
      ruleOrPattern: 'foo($A)',
    }
    for (let i = 0; i < 2; i += 1) {
      await assert.rejects(
        backend.verifyStaticAst('asgn-ast', req, new AbortController().signal),
        /repo staging failed/,
      )
      assert.equal(backend.verifySemaphoreStats.activeCount, 0, 'permit released after throw')
    }
  })

  test('a crashed --no-llm sweep closes the session failed (never complete) and rethrows', async () => {
    const closes: LiveRunSessionClose[] = []
    const session = {
      graph: { storage: { event: () => undefined }, signal: new AbortController().signal },
      run: { id: 'run-no-llm' },
      assignment: { id: 'asgn-no-llm' },
      secrets: [],
      findingSink: { confirmedPersisted: 0 },
      metrics: { probesSent: 0, startedAt: Date.now() },
      deadlineMs: Date.now() + 60_000,
      approvedOrigins: ['https://app.example'],
      get routes(): never {
        throw new Error('route catalog exploded')
      },
      close: (input: LiveRunSessionClose) => closes.push(input),
    }
    await assert.rejects(
      createNullTurnSource().drive(session as unknown as RunSession),
      /route catalog exploded/,
    )
    assert.equal(closes.length, 1)
    assert.equal(closes[0]!.workerStatus, 'failed')
    assert.equal(closes[0]!.runStatus, 'failed')
    assert.match(closes[0]!.workerOutcome, /failed: route catalog exploded/)
  })

  test('a stale pre-quarantine failure cannot release or escalate the active half-open probe', async () => {
    let now = 1_000_000
    const breaker = new HostTimeoutBreaker({
      maxConsecutiveTimeouts: 2,
      quarantineCooldownMs: 1_000,
      now: () => now,
    })
    const origin = 'https://slow.example'
    const hooks = { aborted: () => false, emitQuarantined: () => undefined }
    const timeoutErr = () => Object.assign(new Error('request timed out'), { name: 'TimeoutError' })
    const deferred = () => {
      let reject!: (err: Error) => void
      const promise = new Promise<never>((_resolve, rej) => (reject = rej))
      return { promise, reject }
    }
    // Stale requests admitted BEFORE the quarantine trips.
    const staleTimeout = deferred()
    const staleDenied = deferred()
    const staleA = sendThroughHostBreaker(breaker, origin, hooks, () => staleTimeout.promise)
    const staleB = sendThroughHostBreaker(breaker, origin, hooks, () => staleDenied.promise)
    breaker.recordTimeout(origin)
    assert.equal(breaker.recordTimeout(origin).newlyQuarantined, true)
    now += 1_000
    const probe = deferred()
    const probeSend = sendThroughHostBreaker(breaker, origin, hooks, () => probe.promise)

    staleDenied.reject(new Error('denied'))
    await assert.rejects(staleB, /denied/)
    assert.equal(
      breaker.admit(origin).quarantined,
      true,
      'stale non-timeout cannot release the probe',
    )
    staleTimeout.reject(timeoutErr())
    await assert.rejects(staleA, /timed out/)
    assert.equal(breaker.admit(origin).quarantined, true, 'stale timeout cannot release the probe')

    probe.reject(timeoutErr())
    await assert.rejects(probeSend, /timed out/)
    now += 1_999
    assert.equal(breaker.check(origin).quarantined, true, 'owner failure doubles the cooldown once')
    now += 1
    assert.equal(
      breaker.admit(origin).halfOpenProbe,
      true,
      'cooldown escalated exactly once (2s, not 4s)',
    )
  })

  test('a session-op timeout removes its abort listener from the op signal', async t => {
    using _env = withEnv({ KOVO_WORKER_AUTO_PULL: undefined })
    const { runner, spawner } = silentSessionDocker()
    const backend = new LinuxWorkerBackend({ dockerRunner: runner, sessionSpawner: spawner })
    t.after(() => backend.closeWarmPool())
    const session = await backend.openSession('asgn-timeout', new AbortController().signal)
    const op = new AbortController()
    t.mock.timers.enable({ apis: ['setTimeout'] })
    const pending = session.stage('a.txt', 'x', op.signal)
    const rejected = assert.rejects(pending, /timed out/)
    for (let i = 0; i < 5 && getEventListeners(op.signal, 'abort').length === 0; i += 1)
      await Promise.resolve()
    assert.equal(getEventListeners(op.signal, 'abort').length, 1, 'listener armed while in flight')
    t.mock.timers.tick(15_000)
    await rejected
    assert.equal(
      getEventListeners(op.signal, 'abort').length,
      0,
      'timeout drops the abort listener',
    )
    t.mock.timers.reset()
    await session.close()
  })
})
