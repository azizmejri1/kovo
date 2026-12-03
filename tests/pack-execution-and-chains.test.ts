/**
 * Pack suite: Execution throughput (live SSE activity, stall watchdog, warm pool), typed multi-round chain hops,
 * and the strict-strangler recipe wiring path.
 *
 * Test-Suite v2 Phase 2 consolidation: folds these legacy ticket-named suites (one `describe`
 * block per former file; helpers and hooks stay scoped to their block):
 *   - tests/v7-exec-prep.test.ts
 *   - tests/v7-stall-warmpool.test.ts
 *   - tests/v7-m2-chains.test.ts
 *   - tests/v7-cut3a.test.ts
 */
import assert from 'node:assert/strict'
import { type ChildProcess, spawnSync } from 'node:child_process'
import { EventEmitter, once } from 'node:events'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { PassThrough } from 'node:stream'
import { describe, test } from 'node:test'
import { declarativeReplaySpecSchema } from '../src/replay-spec.ts'
import {
  type BrokerExchangeResult,
  type BrokerHttpRequest,
  type Grant,
  RequestBroker,
} from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { type ProjectSecuritySpec, scoreAndBuildSuspects } from '../src/server/discovery/audit/semantic-audit.ts'
import {
  buildCodeDataflowSlice,
  CODE_DATAFLOW_SLICE_MAX_BYTES,
  deriveCodeToRuntimeHypotheses,
  diffMiddlewarePolicies,
  extractProgramGraph,
  extractStaticSecretsAndIacLeads,
} from '../src/server/discovery/graph/program-graph.ts'
import { Execution, secretGenerationFingerprint } from '../src/server/execution.ts'
import type { EngineHypothesis } from '../src/server/floor-heuristics.ts'
import {
  type ChainHop,
  type CoordinatorEndpoint,
  type CoordinatorFact,
  type CoordinatorFinding,
  extractChainHops,
  formatChainHopsBrief,
} from '../src/server/graph-coordinator.ts'
import {
  ASSIGNMENT_BRIEF_MAX_BYTES_WITH_CODE,
  measureAssignmentBriefBytes,
} from '../src/server/orchestration/assignments/assignment-brief.ts'
import {
  DET_LEAD_CONCURRENT_CAP,
  type DispatchLaneStep,
  isWhiteBoxStep,
  planRoundRobinDispatch,
  prioritizeMountedSourceInitialSteps,
  readChainHopsFromFacts,
  ReinvestigationGuard,
  WHITEBOX_BLACKBOX_CAP_PRIORITY,
} from '../src/server/orchestration/assignments/exec-dispatch.ts'
import { ProbePlanRegistry } from '../src/server/orchestration/frontier/probe-plan.ts'
import { ExecReconPlanner, type ExecReconPlannerHost } from '../src/server/orchestration/planner/exec-recon-planner.ts'
import {
  DEFAULT_NO_TOKEN_WATCHDOG_MS,
  MEDIUM_THINKING_NO_TOKEN_WATCHDOG_MS,
  REASONING_NO_TOKEN_WATCHDOG_MS,
  resolveProfileNoTokenWatchdogMs,
  sanitizeProviderStream,
} from '../src/server/runtime/llm/provider-stream.ts'
import { provider } from '../src/server/runtime/llm/provider.ts'
import {
  type DockerRunner,
  LinuxWorkerBackend,
  MAX_WARM_POOL_CAPACITY,
  warmPoolCapacity,
  WarmWorkerPool,
} from '../src/server/runtime/sandbox/worker-backend.ts'
import type { Store } from '../src/server/store.ts'
import type { DifferentialResult } from '../src/server/surface-engine.ts'
import {
  planFloorRecipe,
  recipeSpecRecord,
  recipeVerificationResult,
  runPlannedRecipe,
} from '../src/server/verify/floor/floor-recipe-engine.ts'
import { wiredRecipeForSpecKind } from '../src/server/verify/floor/floor-recipes.ts'
import {
  assertNotRecipeWiredLegacyCall,
  RecipeWiredLegacyCallError,
} from '../src/server/verify/replay/replay-verifier.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

describe('execution prep: live SSE activity and watchdog thresholds (formerly v7-exec-prep)', () => {
  /**
   * v7 execution-prep — tests for live upstream SSE activity reporting (preventing the 28 s
   * no-token watchdog from killing actively streaming turns) and profile-aware watchdog thresholds.
   */

  test('sanitizeProviderStream fires onActivity in real time per SSE frame while buffering cross-chunk redaction', async () => {
    const secret = 'sk-secret-split-across-chunks'
    const encoder = new TextEncoder()
    const activityTimes: number[] = []
    let outputChunksBeforeDone = 0
    let sentDone = false

    const upstream = new ReadableStream<Uint8Array>({
      async start(controller) {
        const part1 = secret.slice(0, 14)
        const part2 = secret.slice(14)
        controller.enqueue(encoder.encode(`data: ${JSON.stringify({ type: 'response.output_text.delta', output_index: 0, delta: `prefix ${part1}` })}\n\n`))
        await new Promise(r => setTimeout(r, 25))
        controller.enqueue(encoder.encode(`data: ${JSON.stringify({ type: 'response.output_text.delta', output_index: 0, delta: `${part2} suffix` })}\n\n`))
        await new Promise(r => setTimeout(r, 25))
        sentDone = true
        controller.enqueue(encoder.encode(`data: ${JSON.stringify({ type: 'response.completed', response: { status: 'completed' } })}\n\n`))
        controller.close()
      },
    })

    const sanitized = sanitizeProviderStream(upstream, secret, 'responses', {
      onActivity: () => {
        activityTimes.push(Date.now())
      },
    })
    const reader = sanitized.getReader()
    const decoder = new TextDecoder()
    let output = ''
    for (;;) {
      const next = await reader.read()
      if (next.done) break
      if (!sentDone) outputChunksBeforeDone += 1
      output += decoder.decode(next.value, { stream: true })
    }
    output += decoder.decode()

    // Activity fired on all 3 frames in real time (at least 2 before response.completed).
    assert.equal(activityTimes.length, 3, 'every SSE data frame must signal stream activity')
    assert.ok(activityTimes[2]! - activityTimes[0]! >= 35, 'onActivity must fire incrementally before stream completion')
    // Cross-chunk redaction invariant remains intact: buffered until completion and secret scrubbed.
    assert.equal(outputChunksBeforeDone, 0, 'output stays buffered until completion for cross-chunk redaction')
    assert.ok(!output.includes(secret), 'split secret must still be redacted')
    assert.match(output, /\[redacted\]/)
  })

  test('provider resets idle timeout and forwards onStreamActivity during slow multi-chunk SSE streams', async () => {
    const server = createServer((req, res) => {
      req.resume()
      res.writeHead(200, { 'content-type': 'text/event-stream' })
      const chunks = [
        `data: ${JSON.stringify({ type: 'response.created', response: { id: 'resp_1', status: 'in_progress' } })}\n\n`,
        `data: ${JSON.stringify({ type: 'response.output_item.added', output_index: 0, item: { id: 'msg_1', type: 'message', role: 'assistant', status: 'in_progress', content: [] } })}\n\n`,
        `data: ${JSON.stringify({ type: 'response.output_text.delta', output_index: 0, content_index: 0, delta: 'hello ' })}\n\n`,
        `data: ${JSON.stringify({ type: 'response.output_text.delta', output_index: 0, content_index: 0, delta: 'world' })}\n\n`,
        `data: ${JSON.stringify({ type: 'response.completed', response: { id: 'resp_1', status: 'completed', output: [{ id: 'msg_1', type: 'message', role: 'assistant', status: 'completed', content: [{ type: 'output_text', text: 'hello world', annotations: [] }] }] } })}\n\n`,
      ]
      let idx = 0
      const sendNext = () => {
        if (idx >= chunks.length) { res.end(); return }
        res.write(chunks[idx++]!)
        const timer = setTimeout(sendNext, 45)
        timer.unref?.()
      }
      sendNext()
    }).listen(0, '127.0.0.1')
    await once(server, 'listening')
    const addr = server.address()
    assert.ok(addr && typeof addr !== 'string')
    const endpoint = `http://127.0.0.1:${addr.port}/v1`

    // Loopback model endpoints require the explicit local-model opt-in (plaintext HTTP egress
    // to 127.0.0.1 is otherwise refused by the provider egress policy).
    const prevAllowLocalModel = process.env.KOVO_ALLOW_LOCAL_MODEL
    process.env.KOVO_ALLOW_LOCAL_MODEL = '1'
    try {
      let activities = 0
      // idleTimeoutMs (120 ms) is shorter than total stream duration (~225 ms), proving upstream
      // SSE frames reset both the provider idle timer and options.onStreamActivity.
      const built = provider(
        { endpoint, model: 'mock-stream', protocol: 'responses', key: 'sk-test-stream-1234' },
        'worker-investigation',
        {
          idleTimeoutMs: 120,
          onStreamActivity: () => { activities += 1 },
        },
      )
      const stream = built.models.stream(
        built.model,
        { systemPrompt: 'test', messages: [{ role: 'user', content: 'hi', timestamp: Date.now() }] },
      )
      for await (const _ev of stream) { /* consume */ }
      assert.ok(activities >= 5, `expected >= 5 upstream SSE activity pings, got ${activities}`)
    } finally {
      if (prevAllowLocalModel === undefined) delete process.env.KOVO_ALLOW_LOCAL_MODEL
      else process.env.KOVO_ALLOW_LOCAL_MODEL = prevAllowLocalModel
      await new Promise<void>(resolve => { server.closeAllConnections(); server.close(() => resolve()) })
    }
  })

  test('resolveProfileNoTokenWatchdogMs scales cleanly by profile thinking/model and respects env override', () => {
    assert.equal(resolveProfileNoTokenWatchdogMs(undefined, {}), DEFAULT_NO_TOKEN_WATCHDOG_MS)
    assert.equal(resolveProfileNoTokenWatchdogMs({ model: 'gpt-4o-mini', thinkingLevel: 'off', roleAffinity: 'fast' }, {}), DEFAULT_NO_TOKEN_WATCHDOG_MS)
    assert.equal(resolveProfileNoTokenWatchdogMs({ model: 'gpt-4o-mini', thinkingLevel: 'medium', roleAffinity: 'tactical' }, {}), MEDIUM_THINKING_NO_TOKEN_WATCHDOG_MS)
    assert.equal(resolveProfileNoTokenWatchdogMs({ model: 'gpt-4o-mini', thinkingLevel: 'high', roleAffinity: 'tactical' }, {}), REASONING_NO_TOKEN_WATCHDOG_MS)
    assert.equal(resolveProfileNoTokenWatchdogMs({ model: 'deepseek/deepseek-v4.1-flash-1017', thinkingLevel: 'medium', roleAffinity: 'tactical' }, {}), MEDIUM_THINKING_NO_TOKEN_WATCHDOG_MS)
    assert.equal(resolveProfileNoTokenWatchdogMs({ model: 'custom-model', thinkingLevel: 'low', roleAffinity: 'reasoning' }, {}), REASONING_NO_TOKEN_WATCHDOG_MS)
    assert.equal(resolveProfileNoTokenWatchdogMs({ model: 'deepseek/deepseek-v4.1-flash-1017' }, { KOVO_PROVIDER_NO_TOKEN_MS: '90000' }), 90_000)
    assert.equal(resolveProfileNoTokenWatchdogMs(undefined, { KOVO_PROVIDER_NO_TOKEN_MS: '1000' }), 5_000)
    assert.equal(resolveProfileNoTokenWatchdogMs(undefined, { KOVO_PROVIDER_NO_TOKEN_MS: '999999' }), 180_000)
  })
})

describe('stall watchdog and warm-pool throughput (formerly v7-stall-warmpool)', () => {
  /**
   * v7 stall + warm-pool throughput guard.
   *
   *   1. per-turn no-token watchdog threshold resolves from the provider-stream profile resolver;
   *   2. timeout/retry/wall-saved metrics are exposed;
   *   3. warm containers are reused only within one run + tenant + credential generation;
   *   4. a policy change (secret rotation) retires the pool, and a failed cleanup discards the
   *      container instead of returning it to the idle set;
   *   5. throughput metrics expose reused/idle containers and the reuse hit rate.
   *
   * No benchmark app, seed, route or truth file is consulted; fixtures are synthetic and the
   * container backend is a recording docker stub.
   */

  function internals(execution: Execution): Record<string, any> {
    return execution as unknown as Record<string, any>
  }

  function sleep(ms: number): Promise<void> {
    return new Promise(resolve => setTimeout(resolve, ms))
  }

  async function waitFor(check: () => boolean, label: string, timeoutMs = 2_000): Promise<void> {
    const deadline = Date.now() + timeoutMs
    while (Date.now() < deadline) {
      if (check()) return
      await sleep(10)
    }
    throw new Error(`timed out waiting for ${label}`)
  }

  /**
   * Recording docker CLI stub: create/inspect/stop/rm are enough for the warm-pool paths. `exec` fails
   * like `docker-socket-proxy` with `EXEC: "0"` (HTTP 403): warm recycling must never depend on it.
   */
  function dockerStub() {
    const calls: string[][] = []
    const states = new Map<string, string>()
    const created: string[] = []
    const runner: DockerRunner = async args => {
      calls.push([...args])
      const verb = args[0] === 'container' ? args[1] : args[0]
      if (verb === 'create') {
        const name = args[args.indexOf('--name') + 1]!
        states.set(name, 'created')
        created.push(name)
        return ''
      }
      if (verb === 'inspect') {
        const name = args[args.length - 1]!
        return `${states.get(name) ?? 'missing'}\n`
      }
      if (verb === 'stop') {
        states.set(args[args.length - 1]!, 'exited')
        return ''
      }
      if (verb === 'rm') {
        const name = args[args.length - 1]!
        states.delete(name)
        return ''
      }
      if (verb === 'exec') throw new Error('Error response from daemon: 403 Forbidden (EXEC=0)')
      return ''
    }
    return { runner, calls, states, created }
  }

  // ============================================================================
  // 1. Per-turn no-token watchdog
  // ============================================================================

  test('no-token watchdog threshold resolves from the live provider-stream profile resolver', () => {
    assert.equal(DEFAULT_NO_TOKEN_WATCHDOG_MS, 28_000, 'product default is inside the 25–30 s window')
    assert.equal(resolveProfileNoTokenWatchdogMs(undefined, {}), 28_000)
    assert.equal(resolveProfileNoTokenWatchdogMs(undefined, { KOVO_PROVIDER_NO_TOKEN_MS: '30000' }), 30_000)
    assert.equal(resolveProfileNoTokenWatchdogMs(undefined, { KOVO_PROVIDER_NO_TOKEN_MS: '1' }), 5_000, 'lower bound')
    assert.equal(resolveProfileNoTokenWatchdogMs({ thinkingLevel: 'medium' }, {}), MEDIUM_THINKING_NO_TOKEN_WATCHDOG_MS)
    assert.equal(resolveProfileNoTokenWatchdogMs({ thinkingLevel: 'high' }, {}), REASONING_NO_TOKEN_WATCHDOG_MS)
  })

  test('credential-generation fingerprint changes only on rotation', () => {
    const base = secretGenerationFingerprint(['alice:1', 'bob:4'])
    assert.equal(base, secretGenerationFingerprint(['bob:4', 'alice:1']), 'order independent')
    assert.notEqual(base, secretGenerationFingerprint(['alice:2', 'bob:4']), 'rotation changes the epoch')
    assert.notEqual(base, secretGenerationFingerprint(['alice:1']), 'persona set changes the epoch')
  })

  // ============================================================================
  // 2. Warm-pool reuse rules
  // ============================================================================

  test('a clean session returns its container to the pool and is reused', async () => {
    const docker = dockerStub()
    const pool = new WarmWorkerPool({
      cell: 'cell-reuse',
      image: 'kovo-worker:test',
      dockerRunner: docker.runner,
      runLabel: 'run-a',
      capacity: 1,
    })
    const created = await pool.warm()
    assert.ok(created)
    const first = await pool.take(new AbortController().signal)
    assert.equal(first, created)
    assert.equal(await pool.release(first!), true, 'clean stopped container is pooled')
    const second = await pool.take(new AbortController().signal)
    assert.equal(second, first, 'same run reuses the same warm container')
    assert.equal(pool.stats.reused, 1)
    assert.equal(pool.stats.returned, 1)
  })

  test('a failed cleanup discards the container instead of pooling it', async () => {
    const docker = dockerStub()
    const pool = new WarmWorkerPool({
      cell: 'cell-dirty',
      image: 'kovo-worker:test',
      dockerRunner: docker.runner,
      runLabel: 'run-a',
      capacity: 1,
    })
    const created = await pool.warm()
    const taken = await pool.take(new AbortController().signal)
    assert.equal(taken, created)
    // The session died mid-operation: the container is still running.
    docker.states.set(taken!, 'running')
    assert.equal(await pool.release(taken!), false, 'running container is not reusable')
    assert.equal(pool.stats.discarded, 1)
    assert.equal(pool.stats.idle, 0)

    const replacement = await pool.take(new AbortController().signal)
    assert.ok(replacement)
    assert.notEqual(replacement, taken, 'a new container replaces the discarded one')
    assert.equal(pool.stats.reused, 0, 'the dirty container was never reused')
  })

  test('warm pools never merge two tenants in the same cell', async () => {
    const docker = dockerStub()
    const tenantA = new LinuxWorkerBackend({
      workspace: { id: 'tenant-a', directory: '/tmp' },
      cell: 'shared-cell',
      dockerRunner: docker.runner,
    })
    const tenantB = new LinuxWorkerBackend({
      workspace: { id: 'tenant-b', directory: '/tmp' },
      cell: 'shared-cell',
      dockerRunner: docker.runner,
    })
    tenantA.setWarmPoolPolicy('run-x:gen1')
    tenantB.setWarmPoolPolicy('run-x:gen1')
    await waitFor(() => tenantA.warmPoolStats?.idle === 1 && tenantB.warmPoolStats?.idle === 1, 'both pools warm')
    assert.equal(docker.created.length, 2, 'each tenant gets its own warm container')
    assert.notEqual(tenantA.warmPoolStats?.state, undefined)
    assert.notEqual(tenantB.warmPoolStats?.state, undefined)
  })

  test('a credential rotation retires idle containers and rebuilds the pool', async () => {
    const docker = dockerStub()
    const backend = new LinuxWorkerBackend({
      workspace: { id: 'tenant-rotate', directory: '/tmp' },
      cell: 'rotate-cell',
      dockerRunner: docker.runner,
    })
    backend.setWarmPoolPolicy('run-z:gen1')
    await waitFor(() => backend.warmPoolStats?.idle === 1, 'first pool warm')
    const firstContainer = docker.created[0]!

    backend.setWarmPoolPolicy('run-z:gen2')
    await waitFor(() => backend.warmPoolStats?.idle === 1 && docker.created.length >= 2, 'second pool warm')
    assert.ok(
      docker.calls.some(args => args[0] === 'container' && args[1] === 'rm' && args.includes(firstContainer)),
      'the old-generation container is removed',
    )
    assert.notEqual(docker.created.at(-1), firstContainer, 'a fresh container serves the rotated generation')
    assert.ok(backend.containerStats().created >= 2, 'launch metrics survive the pool rollover')
  })

  test('teardown removes idle warm containers from the host', async () => {
    const docker = dockerStub()
    const backend = new LinuxWorkerBackend({
      workspace: { id: 'tenant-teardown', directory: '/tmp' },
      cell: 'teardown-cell',
      dockerRunner: docker.runner,
    })
    backend.setWarmPoolPolicy('run-t:gen1')
    await waitFor(() => backend.warmPoolStats?.idle === 1, 'pool warm')
    const idleName = docker.created[0]!
    await backend.closeWarmPool()
    assert.equal(backend.warmPoolStats, undefined)
    assert.ok(
      docker.calls.some(args => args[0] === 'container' && args[1] === 'rm' && args.includes(idleName)),
      'idle container is removed on teardown',
    )
  })

  test('warm capacity is bounded up to 12 to match dynamic worker concurrency', () => {
    assert.equal(MAX_WARM_POOL_CAPACITY, 12)
    assert.equal(warmPoolCapacity({ KOVO_WARM_SLOTS: '6' }), 6)
    assert.equal(warmPoolCapacity({ KOVO_WARM_SLOTS: '12' }), 12)
    assert.equal(warmPoolCapacity({ KOVO_WARM_SLOTS: '99' }), 12, 'hard ceiling')
    assert.equal(warmPoolCapacity({}), 1, 'platform default before Execution sizes the pool')

    const docker = dockerStub()
    const pool = new WarmWorkerPool({
      cell: 'cell-cap-12',
      image: 'kovo-worker:test',
      dockerRunner: docker.runner,
      runLabel: 'run-cap',
      capacity: 12,
    })
    assert.equal(pool.stats.capacity, 12)
    pool.setCapacity(20)
    assert.equal(pool.stats.capacity, 12, 'setCapacity enforces the hard ceiling of 12')
  })

  test('in-band bridge scratch reset (shutdown{resetScratch}) wipes regular, single-dot and double-dot entries', t => {
    const bridge = join(import.meta.dirname, '..', 'worker', 'bridge.ts')
    const dir = mkdtempSync(join(tmpdir(), 'kovo-warm-reset-'))
    const decoy = mkdtempSync(join(tmpdir(), 'kovo-warm-reset-decoy-'))
    t.after(() => { rmSync(dir, { recursive: true, force: true }); rmSync(decoy, { recursive: true, force: true }) })
    writeFileSync(join(dir, 'scratch.txt'), 'a')
    writeFileSync(join(dir, '.hidden'), 'b')
    writeFileSync(join(dir, '..double'), 'c')
    mkdirSync(join(dir, '.nested-dir'))
    writeFileSync(join(dir, '.nested-dir', 'inside.txt'), 'd')
    mkdirSync(join(dir, '..double-dir'))
    writeFileSync(join(dir, '..double-dir', 'inside.txt'), 'e')
    writeFileSync(join(decoy, 'keep.txt'), 'outside the scratch root')

    const reset = () => spawnSync(process.execPath, [bridge, '--session'], {
      input: JSON.stringify({ id: 'reset-1', op: 'shutdown', resetScratch: true }) + '\n',
      env: { PATH: process.env.PATH, KOVO_SCRATCH_RESET_ROOT: dir },
      encoding: 'utf8',
      timeout: 20_000,
    })
    const firstRun = reset()
    assert.equal(firstRun.status, 0)
    assert.deepEqual(JSON.parse(firstRun.stdout.trim()), { id: 'reset-1', ok: true }, 'reset is acknowledged in-band')
    assert.deepEqual(readdirSync(dir), [], 'all regular, .dot, and ..dot entries are removed')
    assert.deepEqual(readdirSync(decoy), ['keep.txt'], 'nothing outside the scratch root is touched')

    // Idempotent when the scratch directory is already empty.
    const secondRun = reset()
    assert.equal(secondRun.status, 0)
    assert.deepEqual(JSON.parse(secondRun.stdout.trim()), { id: 'reset-1', ok: true })

    // A bridge run directly on a host (not from /opt/kovo-worker, no override) never wipes the host /tmp.
    const marker = join(decoy, 'host-tmp-marker.txt')
    writeFileSync(marker, 'host')
    const hostRun = spawnSync(process.execPath, [bridge, '--session'], {
      input: JSON.stringify({ id: 'reset-host', op: 'shutdown', resetScratch: true }) + '\n',
      env: { PATH: process.env.PATH, TMPDIR: decoy },
      encoding: 'utf8',
      timeout: 20_000,
    })
    assert.equal(hostRun.status, 0)
    assert.deepEqual(JSON.parse(hostRun.stdout.trim()), { id: 'reset-host', ok: true })
    assert.equal(existsSync(marker), true, 'host scratch outside the bridge sandbox survives')
  })

  /** Fake attached `bridge.ts --session`: answers `shutdown{resetScratch}` in-band, then exits. */
  function fakeSessionSpawner(onStop?: Map<string, () => void>, resetReply: { ok: boolean } = { ok: true }) {
    const started: string[] = []
    const shutdowns: Array<{ name: string; msg: Record<string, unknown> }> = []
    const spawner = (name: string): ChildProcess => {
      started.push(name)
      const emitter = new EventEmitter() as EventEmitter & {
        stdin: PassThrough
        stdout: PassThrough
        stderr: PassThrough
        kill: () => boolean
      }
      emitter.stdin = new PassThrough()
      emitter.stdout = new PassThrough()
      emitter.stderr = new PassThrough()
      let closed = false
      const finish = () => {
        if (closed) return
        closed = true
        emitter.emit('close', 0)
      }
      emitter.kill = () => { finish(); return true }
      onStop?.set(name, finish)
      let buf = ''
      emitter.stdin.on('data', (chunk: Buffer) => {
        buf += chunk.toString('utf8')
        for (let nl = buf.indexOf('\n'); nl !== -1; nl = buf.indexOf('\n')) {
          const line = buf.slice(0, nl).trim()
          buf = buf.slice(nl + 1)
          if (!line || closed) continue
          const msg = JSON.parse(line) as Record<string, unknown>
          if (msg.op !== 'shutdown') continue
          shutdowns.push({ name, msg })
          emitter.stdout.write(JSON.stringify(resetReply.ok ? { id: msg.id, ok: true } : { id: msg.id, ok: false, error: 'scratch reset failed' }) + '\n')
          setImmediate(finish)
        }
      })
      return emitter as unknown as ChildProcess
    }
    return { spawner, started, shutdowns }
  }

  test('white-box reposDir reuses warm containers, resets /tmp, bypasses on rpcMountDir, and cleans up staged mounts', async t => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-warm-wb-'))
    t.after(() => rmSync(root, { recursive: true, force: true }))

    // Restrictive host mode (0o700) forces prepareReposMount() to stage a clean container-readable copy.
    const reposDir = join(root, 'repo-src')
    mkdirSync(reposDir, { mode: 0o700 })
    chmodSync(reposDir, 0o700)
    writeFileSync(join(reposDir, 'app.ts'), 'export const ok = true\n', { mode: 0o600 })
    writeFileSync(join(reposDir, '.env'), 'SECRET=should-not-be-mounted\n', { mode: 0o600 })

    const rpcDir = join(root, 'rpc-sock')
    mkdirSync(rpcDir, { mode: 0o755 })

    const stopHooks = new Map<string, () => void>()
    const docker = dockerStub()
    const runner: DockerRunner = async (args, signal, input) => {
      const out = await docker.runner(args, signal, input)
      if (args[0] === 'container' && args[1] === 'stop') {
        const name = args[args.length - 1]!
        stopHooks.get(name)?.()
      }
      return out
    }
    const { spawner, started, shutdowns } = fakeSessionSpawner(stopHooks)

    const backend = new LinuxWorkerBackend({
      workspace: { id: 'tenant-whitebox', directory: root },
      cell: 'wb-cell',
      dockerRunner: runner,
      sessionSpawner: spawner,
    })
    t.after(() => backend.closeWarmPool())

    backend.setWarmPoolPolicy('run-wb:gen1', { reposDir })
    await waitFor(() => backend.warmPoolStats?.idle === 1, 'white-box warm pool ready')

    const createCalls = () => docker.calls.filter(args => args[0] === 'container' && args[1] === 'create')
    assert.equal(createCalls().length, 1, 'prewarms exactly one container with /repos mounted')
    const mountFlag = createCalls()[0]!.find(arg => arg.includes('target=/repos,readonly'))
    assert.ok(mountFlag, 'warm container mounts /repos read-only')
    const stagedDir1 = /^type=bind,source=(.+),target=\/repos,readonly$/.exec(mountFlag!)?.[1]
    assert.ok(stagedDir1 && stagedDir1 !== reposDir && existsSync(stagedDir1), 'staged /repos dir exists once for policy')
    assert.equal(existsSync(join(stagedDir1!, 'app.ts')), true, 'source file staged')
    assert.equal(existsSync(join(stagedDir1!, '.env')), false, 'sensitive .env excluded from staged /repos')

    // First white-box assignment: warm hit (no cold create).
    const s1 = await backend.openSession('asgn-wb-1', new AbortController().signal, { reposDir, warmPoolPolicy: 'run-wb:gen1' })
    assert.equal(backend.containerStats().coldSessions, 0, 'first white-box assignment hits warm pool')
    assert.equal(backend.containerStats().created, 1)
    await s1.close()
    assert.equal(backend.warmPoolStats?.idle, 1, 'clean white-box container returns to idle pool')
    assert.equal(shutdowns.filter(entry => entry.msg.resetScratch === true).length, 1, 'closing a pooled session resets /tmp in-band over the attached stdio')
    assert.equal(docker.calls.some(args => args.includes('exec')), false, 'zero docker exec calls (EXEC=0 proxy)')
    assert.ok(
      docker.calls.some(args => args[0] === 'container' && args[1] === 'stop'),
      'the container is stopped (tmpfs discarded) before it is parked',
    )

    // Second white-box assignment: reuses the exact same warm container without re-staging or re-creating.
    const s2 = await backend.openSession('asgn-wb-2', new AbortController().signal, { reposDir, warmPoolPolicy: 'run-wb:gen1' })
    assert.equal(started[1], started[0], 'second assignment reuses the same container')
    assert.equal(backend.containerStats().reused, 1, 'reuse counter increments on white-box hit')
    assert.equal(backend.containerStats().coldSessions, 0, 'still zero cold creates')
    assert.equal(createCalls().length, 1, 'no second container create')
    await s2.close()
    assert.equal(backend.warmPoolStats?.idle, 1)

    // Layer-1 rpcMountDir session MUST cold-bypass the warm pool even when reposDir matches.
    const sRpc = await backend.openSession('asgn-rpc-1', new AbortController().signal, { reposDir, rpcMountDir: rpcDir, warmPoolPolicy: 'run-wb:gen1' })
    assert.equal(backend.containerStats().coldSessions, 1, 'rpcMountDir forces cold container bypass')
    assert.equal(backend.warmPoolStats?.idle, 1, 'warm container remains untouched in idle pool')
    assert.equal(createCalls().length, 2, 'cold create runs for rpcMountDir session')
    assert.ok(
      createCalls()[1]!.some(arg => arg.includes('target=/kovo-rpc,readonly')),
      'cold rpc session mounts per-call /kovo-rpc',
    )
    await sRpc.close()

    // Policy rotation cleans up previous staged /repos mount and prepares a new one.
    backend.setWarmPoolPolicy('run-wb:gen2', { reposDir })
    await waitFor(() => backend.warmPoolStats?.idle === 1 && createCalls().length >= 3, 'rotated warm pool ready')
    assert.equal(existsSync(stagedDir1!), false, 'previous staged /repos dir cleaned up on policy rotation')
    const mountFlag2 = createCalls()[2]!.find(arg => arg.includes('target=/repos,readonly'))
    const stagedDir2 = /^type=bind,source=(.+),target=\/repos,readonly$/.exec(mountFlag2 ?? '')?.[1]
    assert.ok(stagedDir2 && existsSync(stagedDir2), 'new staged /repos dir created for rotated policy')

    // Teardown cleans up the active staged /repos mount as well.
    await backend.closeWarmPool()
    assert.equal(existsSync(stagedDir2!), false, 'staged /repos dir cleaned up on closeWarmPool()')
    assert.equal(docker.calls.some(args => args.includes('exec')), false, 'zero docker exec calls end to end')
  })

  test('a failed in-band scratch reset discards the warm container instead of parking it', async t => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-warm-reset-fail-'))
    t.after(() => rmSync(root, { recursive: true, force: true }))
    const stopHooks = new Map<string, () => void>()
    const docker = dockerStub()
    const runner: DockerRunner = async (args, signal, input) => {
      const out = await docker.runner(args, signal, input)
      if (args[0] === 'container' && args[1] === 'stop') stopHooks.get(args[args.length - 1]!)?.()
      return out
    }
    const { spawner, shutdowns } = fakeSessionSpawner(stopHooks, { ok: false })
    const backend = new LinuxWorkerBackend({ workspace: { id: 'tenant-reset-fail', directory: root }, cell: 'reset-fail-cell', dockerRunner: runner, sessionSpawner: spawner })
    t.after(() => backend.closeWarmPool())
    backend.setWarmPoolPolicy('run-rf:gen1')
    await waitFor(() => backend.warmPoolStats?.idle === 1, 'warm pool ready')
    const warmName = docker.created[0]!
    const ipcMount = docker.calls.find(args => args[1] === 'create')!.find(arg => arg.includes('target=/kovo-ipc'))
    const ipcHostDir = /^type=bind,source=([^,]+),target=\/kovo-ipc$/.exec(ipcMount ?? '')?.[1]
    assert.ok(ipcHostDir && existsSync(ipcHostDir), 'warm session container mounts a host /kovo-ipc dir')

    const session = await backend.openSession('asgn-rf-1', new AbortController().signal, { warmPoolPolicy: 'run-rf:gen1', runId: 'run-rf' })
    await session.close()
    assert.equal(shutdowns.filter(entry => entry.msg.resetScratch === true).length, 1, 'one in-band reset request')
    assert.ok(
      docker.calls.some(args => args[0] === 'container' && args[1] === 'rm' && args.includes(warmName)),
      'a container whose in-band reset failed is removed, never reused',
    )
    assert.equal(existsSync(ipcHostDir!), false, 'the removed container\'s host /kovo-ipc dir is deleted')
    assert.equal(docker.calls.some(args => args.includes('exec')), false, 'zero docker exec calls')
  })

  // ============================================================================
  // 3. Metrics
  // ============================================================================

  test('throughput metrics expose timeouts, wall saved and container reuse hit rate', async t => {
    const { storage } = makeStore(t, 'kovo-v7-stall-warmpool-db-') as { storage: Store }
    const setup = await setupApprovedRun(storage, { seeds: ['https://stall.warmpool.test'], tier: 3, budgetRequests: 900 })
    storage.updateRun(setup.runId, { phase: 'investigation', status: 'running' })
    const execution = new Execution(storage)
    t.after(() => execution.stop())

    const state = internals(execution)
    state.providerStallTurnsByRun.set(setup.runId, 4)
    state.providerStallRetriesByRun.set(setup.runId, 2)
    state.providerStallTimeoutsByRun.set(setup.runId, 2)
    state.providerStallWallSavedByRun.set(setup.runId, 124_000)
    state.warmPoolPolicyRotationsByRun.set(setup.runId, 1)
    state.recordAssignmentMetrics(setup.runId, 'test')

    const metrics = execution.getAssignmentThroughput(setup.runId)
    assert.ok(metrics)
    assert.equal(metrics!.providerStallTimeouts, 2)
    assert.equal(metrics!.providerStallWallSavedMs, 124_000)
    assert.equal(metrics!.warmPoolPolicyRotations, 1)
    assert.equal(metrics!.containerReuseHitRate, 0, 'no sessions yet')
    assert.equal(typeof metrics!.idleWarmContainers, 'number')
    assert.equal(typeof metrics!.warmCapacity, 'number')

    const event = storage.eventsAfter(setup.runId, 0, 500).find(entry => entry.kind === 'agentic.assignment_metrics')
    assert.ok(event, 'metrics are mirrored into a run event')
    const detail = event!.detail as Record<string, unknown>
    assert.equal(detail.providerStallTimeouts, 2)
    assert.equal(detail.providerStallWallSavedMs, 124_000)
    assert.equal(detail.containerReuseHitRate, 0)
  })
})

describe('white-box-first program analysis and typed chain hops (formerly v7-m2-chains)', () => {
  /**
   * v7 M2 — White-Box-First Program Analysis, Typed Multi-Round ChainHops & Mounted-Source Priority.
   *
   * Pure synthetic fixtures only (zero benchmark app/seed/site/token references):
   *   1. Interprocedural AST/dataflow slices with cross-file import disambiguation & inline route handlers.
   *   2. Middleware / RBAC policy diffing across sibling routes (`auth`, `admin`, `tenant`) + public-route exclusion.
   *   3. Repository-wide value-free secrets & IaC static leads (root/infra + module files, zero literal leakage).
   *   4. Typed multi-round `ChainHop` extraction, persistence, 4+ synthetic multi-step chain scenarios (2-4 hops),
   *      and bounded follow-on brief injection without prompt soup.
   *   5. White-box-first default when `sourceDir` / `mountedRepos` is mounted (black-box-first overrides deleted).
   */

  const SYNTH_SECRET_JWT = 'super-synthetic-jwt-signing-material-do-not-echo-998877'
  const SYNTH_SECRET_KEY = 'sk_live_SyntheticKeyMaterial9876543210'
  const SYNTH_RAW_BEARER = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyXzEiLCJyb2xlIjoiYWRtaW4ifQ.syntheticSignatureValue123456'

  const MULTI_SERVICE_REPO: ReadonlyArray<{ path: string; content: string }> = [
    {
      path: 'services/gateway/src/app.ts',
      content: [
        "import { Router } from 'express'",
        "import { ordersRouter } from '../../orders/src/routes'",
        "import { payoutsRouter } from '../../payouts/src/routes'",
        'export const app = Router()',
        "app.use('/v1', ordersRouter)",
        "app.use('/v1', payoutsRouter)",
      ].join('\n'),
    },
    // Two modules BOTH define `findById` and `executeQuery` to test import-aware cross-file resolution.
    {
      path: 'services/orders/src/routes.ts',
      content: [
        "import { Router } from 'express'",
        "import { requireAuth, requireTenantScope } from './auth'",
        "import { getOrder, listOrders, exportOrder } from './controller'",
        "import { dispatchOrderWebhook } from './webhook-service'",
        'export const ordersRouter = Router()',
        "ordersRouter.get('/orders', requireAuth, requireTenantScope, listOrders)",
        "ordersRouter.get('/orders/:id', requireAuth, requireTenantScope, getOrder)",
        "ordersRouter.get('/orders/:id/export', requireAuth, exportOrder)",
        "ordersRouter.post('/orders/:id/notify', async (req: any, res: any) => {",
        '  const out = await dispatchOrderWebhook(req.params.id, req.body.callbackUrl)',
        '  res.json(out)',
        '})',
        "ordersRouter.get('/orders/healthz', (_req: any, res: any) => { res.json({ ok: true }) })",
      ].join('\n'),
    },
    {
      path: 'services/orders/src/controller.ts',
      content: [
        "import { loadOrder } from './service'",
        'export async function listOrders(_req: any, res: any) { res.json([]) }',
        'export async function getOrder(req: any, res: any) { res.json(await loadOrder(req.params.id)) }',
        'export async function exportOrder(req: any, res: any) { res.json(await loadOrder(req.params.id)) }',
      ].join('\n'),
    },
    {
      path: 'services/orders/src/service.ts',
      content: [
        "import { findById } from './repo'",
        'export async function loadOrder(id: string) { return findById(id) }',
      ].join('\n'),
    },
    {
      path: 'services/orders/src/repo.ts',
      content: [
        'export async function findById(id: string) {',
        "  return db.query('SELECT * FROM orders WHERE id = ' + id)",
        '}',
      ].join('\n'),
    },
    {
      path: 'services/orders/src/webhook-service.ts',
      content: [
        'export async function dispatchOrderWebhook(_id: string, callbackUrl: string) {',
        '  return fetch(callbackUrl)',
        '}',
      ].join('\n'),
    },
    {
      path: 'services/payouts/src/routes.ts',
      content: [
        "import { Router } from 'express'",
        "import { requireAdmin } from './admin-guard'",
        "import { approvePayout, listPayouts } from './controller'",
        'export const payoutsRouter = Router()',
        "payoutsRouter.get('/payouts', requireAdmin, listPayouts)",
        "payoutsRouter.post('/payouts/:id/approve', approvePayout)",
      ].join('\n'),
    },
    {
      path: 'services/payouts/src/controller.ts',
      content: [
        "import { findById } from './repo'",
        'export async function listPayouts(_req: any, res: any) { res.json([]) }',
        'export async function approvePayout(req: any, res: any) { res.json(await findById(req.params.id)) }',
      ].join('\n'),
    },
    {
      path: 'services/payouts/src/repo.ts',
      content: [
        'export async function findById(id: string) {',
        "  return db.execute('UPDATE payouts SET approved = 1 WHERE id = ' + id)",
        '}',
      ].join('\n'),
    },
    // Root/infra files outside any route module directory (secrets & IaC static leads).
    {
      path: 'infra/k8s/worker-deployment.yaml',
      content: [
        'apiVersion: apps/v1',
        'kind: Deployment',
        'spec:',
        '  template:',
        '    spec:',
        '      hostNetwork: true',
        '      containers:',
        '        - name: api',
        '          securityContext:',
        '            privileged: true',
        '            runAsUser: 0',
        '            capabilities:',
        '              add: ["CAP_SYS_ADMIN"]',
      ].join('\n'),
    },
    {
      path: 'infra/iam-policy.tf',
      content: [
        'resource "aws_iam_policy" "broad" {',
        '  policy = jsonencode({ Statement = [{ Effect = "Allow", "Action": "*", "Principal": "*" }] })',
        '}',
      ].join('\n'),
    },
    {
      path: 'config/.env.production',
      content: [
        `JWT_SECRET="${SYNTH_SECRET_JWT}"`,
        `BILLING_API_KEY=${SYNTH_SECRET_KEY}`,
        'NODE_TLS_REJECT_UNAUTHORIZED=0',
      ].join('\n'),
    },
  ]

  describe('v7 M2: interprocedural AST/dataflow slices, RBAC diffing & static secrets/IaC', () => {
    test('import-aware interprocedural resolution disambiguates identically named helpers across services', () => {
      const graph = extractProgramGraph({ files: MULTI_SERVICE_REPO, repo: 'synth-monorepo' })

      const orderSlice = buildCodeDataflowSlice(graph, 'GET /v1/orders/:id/export', { files: MULTI_SERVICE_REPO })
      assert.ok(orderSlice, 'expected dataflow slice for GET /v1/orders/:id/export')
      assert.equal(orderSlice?.sink?.kind, 'db_query')
      assert.ok(orderSlice?.sink?.at.includes('orders/src/repo.ts') || orderSlice?.root?.includes('orders/src/'),
        `order sink must resolve into orders repo, got ${JSON.stringify(orderSlice)}`)
      assert.ok((orderSlice?.hops.length ?? 0) >= 4, `expected >= 4 hops, got ${orderSlice?.hops.length}`)
      assert.ok(Buffer.byteLength(JSON.stringify(orderSlice), 'utf8') <= CODE_DATAFLOW_SLICE_MAX_BYTES)

      const payoutSlice = buildCodeDataflowSlice(graph, 'POST /v1/payouts/:id/approve', { files: MULTI_SERVICE_REPO })
      assert.ok(payoutSlice, 'expected dataflow slice for POST /v1/payouts/:id/approve')
      assert.equal(payoutSlice?.sink?.kind, 'db_query')
      assert.ok(
        `${payoutSlice?.root ?? ''}${payoutSlice?.sink?.at ?? ''}`.includes('payouts/src/repo.ts'),
        `payout sink must resolve into payouts repo (not orders repo), got ${JSON.stringify(payoutSlice)}`,
      )
    })

    test('inline Express route handler joins the interprocedural call graph to outbound_fetch sink', () => {
      const graph = extractProgramGraph({ files: MULTI_SERVICE_REPO, repo: 'synth-monorepo' })
      const notifySlice = buildCodeDataflowSlice(graph, 'POST /v1/orders/:id/notify', { files: MULTI_SERVICE_REPO })
      assert.ok(notifySlice, 'expected dataflow slice for inline handler POST /v1/orders/:id/notify')
      assert.equal(notifySlice?.sink?.kind, 'outbound_fetch')
      assert.ok(
        `${notifySlice?.root ?? ''}${notifySlice?.sink?.at ?? ''}`.includes('webhook-service.ts'),
        `inline handler should trace to webhook-service.ts sink, got ${JSON.stringify(notifySlice)}`,
      )
    })

    test('diffMiddlewarePolicies identifies missing auth, tenant, and admin sibling guards while skipping public health routes', () => {
      const graph = extractProgramGraph({ files: MULTI_SERVICE_REPO, repo: 'synth-monorepo' })
      const diffs = diffMiddlewarePolicies(graph)

      const exportTenantDiff = diffs.find(d => d.path === '/v1/orders/:id/export' && d.missingFamily === 'tenant')
      assert.ok(exportTenantDiff, `expected tenant policy diff on /v1/orders/:id/export, got ${JSON.stringify(diffs)}`)
      assert.equal(exportTenantDiff?.siblingGuard, 'requireTenantScope')
      assert.equal(exportTenantDiff?.guardedSiblings, 2)

      const notifyAuthDiff = diffs.find(d => d.path === '/v1/orders/:id/notify' && d.missingFamily === 'auth')
      assert.ok(notifyAuthDiff, 'expected auth policy diff on unguarded POST /v1/orders/:id/notify')
      assert.equal(notifyAuthDiff?.siblingGuard, 'requireAuth')
      assert.equal(notifyAuthDiff?.guardedSiblings, 3)

      const payoutAdminDiff = diffs.find(d => d.path === '/v1/payouts/:id/approve' && d.missingFamily === 'admin')
      assert.ok(payoutAdminDiff, 'expected admin policy diff on POST /v1/payouts/:id/approve')
      assert.equal(payoutAdminDiff?.siblingGuard, 'requireAdmin')

      const healthAuthDiff = diffs.find(d => d.path === '/v1/orders/healthz' && d.missingFamily === 'auth')
      assert.equal(healthAuthDiff, undefined, 'public healthz route must not trigger auth policy diff')

      const hypotheses = deriveCodeToRuntimeHypotheses(graph)
      assert.ok(hypotheses.some(h => h.kind === 'middleware_policy_diff' && h.path === '/v1/orders/:id/export'))
      assert.ok(hypotheses.some(h => h.kind === 'middleware_policy_diff' && h.path === '/v1/payouts/:id/approve'))
    })

    test('extractStaticSecretsAndIacLeads surfaces root/infra secrets & IaC leads without leaking raw literals', () => {
      const graph = extractProgramGraph({ files: MULTI_SERVICE_REPO, repo: 'synth-monorepo' })
      const leads = extractStaticSecretsAndIacLeads(MULTI_SERVICE_REPO, graph.routes)

      assert.ok(leads.some(l => l.kind === 'secret' && l.file === 'config/.env.production' && /JWT\/signing/i.test(l.note)))
      assert.ok(leads.some(l => l.kind === 'secret' && l.file === 'config/.env.production' && /payment secret/i.test(l.note)))
      assert.ok(leads.some(l => l.kind === 'iac' && l.file === 'infra/k8s/worker-deployment.yaml' && /privileged|host network|root|SYS_ADMIN/i.test(l.note)))
      assert.ok(leads.some(l => l.kind === 'iac' && l.file === 'infra/iam-policy.tf' && /wildcard IAM/i.test(l.note)))
      assert.ok(leads.some(l => l.kind === 'iac' && l.file === 'config/.env.production' && /TLS certificate/i.test(l.note)))

      const serialized = JSON.stringify({ leads, staticLeads: graph.staticLeads, hypotheses: deriveCodeToRuntimeHypotheses(graph) })
      assert.ok(!serialized.includes(SYNTH_SECRET_JWT), 'JWT secret literal must never appear in leads/hypotheses')
      assert.ok(!serialized.includes(SYNTH_SECRET_KEY), 'API key literal must never appear in leads/hypotheses')

      // Wire into semantic-audit.ts scoreAndBuildSuspects
      const emptySpec: ProjectSecuritySpec = {
        repo: 'synth-monorepo',
        languages: ['typescript'],
        frameworks: ['express'],
        ormLibraries: [],
        authLibraries: [],
        sources: [],
        authTenantGuards: [],
        sanitizers: [],
        sinks: [],
        businessInvariants: [],
        generatedAt: Date.now(),
        usedLlm: false,
      }
      const suspects = scoreAndBuildSuspects({
        repo: 'synth-monorepo',
        approvedOrigins: ['https://app.synth.local'],
        spec: emptySpec,
        dynamicFindings: [],
        backwardPaths: [],
        programGraph: graph,
        liveEndpoints: [{ method: 'POST', path: '/v1/payouts/:id/approve' }],
      })
      assert.ok(suspects.some(s => s.routeOrAction === '/v1/payouts/:id/approve' && s.cwe === 'CWE-862'))
      assert.ok(suspects.some(s => s.file === 'config/.env.production' && s.cwe === 'CWE-798'))
      assert.ok(suspects.some(s => s.file === 'infra/k8s/worker-deployment.yaml' && s.cwe === 'CWE-250'))
      assert.ok(!JSON.stringify(suspects).includes(SYNTH_SECRET_JWT))
      assert.ok(!JSON.stringify(suspects).includes(SYNTH_SECRET_KEY))
    })
  })

  /** Test-local projection of a typed `ChainHop` into a persisted `chain_hop` fact payload (workers/SDK shape). */
  function chainHopFactData(hop: ChainHop): { summary: string; data: Record<string, unknown> } {
    return {
      summary: `ChainHop r${hop.roundNo} (${hop.artifactKind}): ${hop.artifactRef}`.slice(0, 220),
      data: {
        kind: 'chain_hop', subkind: 'chain_hop', roundNo: hop.roundNo, hopId: hop.hopId,
        artifactKind: hop.artifactKind, artifactRef: hop.artifactRef, verified: hop.verified,
        hop: {
          hopId: hop.hopId, roundNo: hop.roundNo, hopIndex: hop.hopIndex, artifactKind: hop.artifactKind,
          artifactRef: hop.artifactRef, origin: hop.origin,
          ...(hop.endpoint ? { endpoint: hop.endpoint } : {}), ...(hop.method ? { method: hop.method } : {}),
          ...(hop.persona ? { persona: hop.persona } : {}),
          ...(hop.stateBefore ? { stateBefore: hop.stateBefore } : {}), ...(hop.stateAfter ? { stateAfter: hop.stateAfter } : {}),
          verified: hop.verified, evidenceIds: hop.evidenceIds.slice(0, 8), factIds: hop.factIds.slice(0, 8),
          summary: hop.summary.slice(0, 160),
        },
      },
    }
  }

  describe('v7 M2: typed multi-round ChainHop composition (5 synthetic multi-step scenarios)', () => {
    const ORIGIN_A = 'https://app.chain-synth.local'
    const ORIGIN_B = 'https://admin.chain-synth.local'

    test('Scenario 1 (4-hop same-origin): leaked_id -> workflow_state_handle -> role_transition -> admin_route', () => {
      const facts: CoordinatorFact[] = [
        {
          id: 'fact-id-1',
          origin: ORIGIN_A,
          kind: 'object_ref',
          summary: 'Discovered cross-tenant invoice handle',
          data: { subkind: 'persona_resource', roundNo: 1, resourceId: 'inv-9001', endpoint: '/api/invoices/inv-9001', method: 'GET', persona: 'member_a' },
        },
        {
          id: 'fact-wf-2',
          origin: ORIGIN_A,
          kind: 'note',
          summary: 'Pending payout approval state handle',
          data: { subkind: 'workflow_state_handle', roundNo: 2, workflowHandle: 'appr-442', endpoint: '/api/approvals/appr-442', method: 'POST', stateBefore: 'draft', stateAfter: 'pending_review', persona: 'member_a' },
        },
        {
          id: 'fact-role-3',
          origin: ORIGIN_A,
          kind: 'note',
          summary: 'Stale org-admin role transition persisted',
          data: { subkind: 'role_transition', roundNo: 2, roleBefore: 'viewer', roleAfter: 'approver', endpoint: '/api/memberships/invite', method: 'POST', persona: 'member_a', verified: true },
        },
      ]
      const endpoints: CoordinatorEndpoint[] = [
        { id: 'ep-admin-payout', origin: ORIGIN_A, method: 'POST', pathTemplate: '/api/admin/payouts/:id/release', roleExclusive: true },
      ]
      const hops = extractChainHops({ facts, endpoints, roundNo: 2 })
      assert.ok(hops.some(h => h.artifactKind === 'leaked_id' && h.artifactRef === 'inv-9001'))
      assert.ok(hops.some(h => h.artifactKind === 'workflow_state_handle' && h.stateBefore === 'draft' && h.stateAfter === 'pending_review'))
      assert.ok(hops.some(h => h.artifactKind === 'role_transition' && h.verified === true))
      assert.ok(hops.some(h => h.artifactKind === 'role_transition' && h.endpoint === '/api/admin/payouts/:id/release'))
      assert.ok(hops.length >= 4, `expected >= 4 composable hop artifacts, got ${hops.length}`)

      const briefJson = formatChainHopsBrief(hops, 640)
      assert.ok(Buffer.byteLength(briefJson, 'utf8') <= 640)
      const parsedBrief = JSON.parse(briefJson) as Array<{ hop: number; kind: string; ref: string }>
      assert.ok(parsedBrief.length >= 1)
      assert.deepEqual(parsedBrief.map(entry => entry.hop), parsedBrief.map((_, index) => index + 1))
    })

    test('Scenario 2 (3-hop cross-origin): token_ref + ssrf_redirect_target -> cross-origin admin_route (zero raw secret leak)', () => {
      const facts: CoordinatorFact[] = [
        {
          id: 'fact-secret-1',
          origin: ORIGIN_A,
          kind: 'secret',
          summary: 'Exposed bearer token handle',
          data: { subkind: 'leaked_token', roundNo: 1, token: SYNTH_RAW_BEARER, endpoint: '/api/debug/config', method: 'GET' },
        },
        {
          id: 'fact-ssrf-2',
          origin: ORIGIN_A,
          kind: 'note',
          summary: 'Open redirect / SSRF pivot to internal metadata',
          data: { subkind: 'open_redirect', roundNo: 1, redirectTarget: 'http://169.254.169.254/latest', endpoint: '/api/webhooks/preview', method: 'POST' },
        },
      ]
      const endpoints: CoordinatorEndpoint[] = [
        { id: 'ep-admin-b', origin: ORIGIN_B, method: 'POST', pathTemplate: '/admin/tokens/impersonate', roleExclusive: true },
      ]
      const hops = extractChainHops({ facts, endpoints, roundNo: 2 })
      const tokenHop = hops.find(h => h.artifactKind === 'token_ref')
      assert.ok(tokenHop, 'expected token_ref hop')
      assert.equal(tokenHop?.artifactRef, 'secret:fact-secret-1', 'token_ref must be an opaque secret:<factId> handle')
      assert.ok(hops.some(h => h.artifactKind === 'ssrf_redirect_target' && h.origin === ORIGIN_A))
      assert.ok(hops.some(h => h.artifactKind === 'role_transition' && h.origin === ORIGIN_B), 'cross-origin admin route hop')

      const serialized = JSON.stringify({ hops, brief: formatChainHopsBrief(hops, 640) })
      assert.ok(!serialized.includes(SYNTH_RAW_BEARER), 'raw JWT/bearer credential must NEVER appear in ChainHop or brief text')
    })

    test('Scenario 3 (3-hop persisted round-trip): Round 1 hop persisted as fact feeds Round 2 & Round 3 composition', () => {
      const r1Hops = extractChainHops({
        facts: [{
          id: 'f-r1-stored',
          origin: ORIGIN_A,
          kind: 'note',
          summary: 'Second-order stored write resurfaced in admin console',
          data: { subkind: 'second_order_surface', roundNo: 1, marker: 'canary-77', endpoint: '/api/tickets', method: 'POST', persona: 'member_a' },
        }],
        roundNo: 1,
      })
      assert.equal(r1Hops.length, 1)
      const payload = chainHopFactData(r1Hops[0]!)
      const persistedR1Fact: CoordinatorFact = {
        id: 'fact-hop-r1',
        origin: ORIGIN_A,
        kind: 'note',
        summary: payload.summary,
        data: payload.data,
      }

      // Round 2 discovers a role transition and rehydrates Round 1 hop from persisted fact.
      const r2Facts: CoordinatorFact[] = [
        persistedR1Fact,
        {
          id: 'f-r2-role',
          origin: ORIGIN_A,
          kind: 'note',
          summary: 'Self-approval role transition granted org_admin',
          data: { subkind: 'self_approval', roundNo: 2, roleBefore: 'member', roleAfter: 'org_admin', endpoint: '/api/org/roles', method: 'PATCH', persona: 'member_a' },
        },
        {
          id: 'f-r2-id',
          origin: ORIGIN_A,
          kind: 'object_ref',
          summary: 'Cross-tenant secret ref id',
          data: { subkind: 'persona_resource', roundNo: 2, resourceId: 'sec-tenant-b-12', endpoint: '/api/secrets/sec-tenant-b-12', method: 'GET', persona: 'member_b' },
        },
      ]
      const rehydrated = readChainHopsFromFacts(r2Facts)
      assert.equal(rehydrated.length, 1)
      assert.equal(rehydrated[0]!.artifactKind, 'stored_write_handle')
      assert.equal(rehydrated[0]!.roundNo, 1)

      const allHops = extractChainHops({ facts: r2Facts, roundNo: 2 })
      assert.ok(allHops.some(h => h.artifactKind === 'stored_write_handle' && h.roundNo === 1))
      assert.ok(allHops.some(h => h.artifactKind === 'role_transition' && h.roundNo === 2))
      assert.ok(allHops.some(h => h.artifactKind === 'leaked_id' && h.artifactRef === 'sec-tenant-b-12'))
      assert.ok(allHops[0]!.roundNo <= allHops[allHops.length - 1]!.roundNo, 'hops are ordered by discovery round')
    })

    test('Scenario 4 (confirmed finding escalation): weak_jwt finding + workflow handle + admin route compose deterministically', () => {
      const findings: CoordinatorFinding[] = [
        {
          id: 'find-jwt-1',
          origin: ORIGIN_A,
          title: 'Weak JWT signing secret allows token forgery',
          status: 'confirmed',
          severity: 'high',
          category: 'auth-identity',
          evidenceIds: ['ev-jwt-1'],
        },
      ]
      const facts: CoordinatorFact[] = [
        {
          id: 'f-wf-9',
          origin: ORIGIN_A,
          kind: 'note',
          summary: 'Staged deployment pipeline handle',
          data: { subkind: 'pipeline_run', roundNo: 1, workflowHandle: 'deploy-881', endpoint: '/api/pipelines/deploy-881/promote', method: 'POST', stateBefore: 'staged', stateAfter: 'prod' },
        },
      ]
      const endpoints: CoordinatorEndpoint[] = [
        { id: 'ep-admin-deploy', origin: ORIGIN_A, method: 'POST', pathTemplate: '/admin/deployments/:id/override', roleExclusive: true },
      ]
      const hops = extractChainHops({ facts, findings, endpoints, roundNo: 2 })
      assert.ok(hops.some(h => h.artifactKind === 'token_ref' && h.verified === true))
      assert.ok(hops.some(h => h.artifactKind === 'workflow_state_handle' && h.artifactRef === 'workflow:deploy-881'))
      assert.deepEqual(extractChainHops({ facts, findings, endpoints, roundNo: 2 }), hops, 'multi-round hop extraction must be deterministic')
      assert.ok(hops.length >= 3)
    })

    test('Scenario 5 (Store + ExecReconPlanner integration): persisted ChainHop facts inject typed hops into the follow-on brief', async (t) => {
      const { storage } = makeStore(t, 'kovo-v7-m2-chain-')
      const setup = await setupApprovedRun(storage, { seeds: [ORIGIN_A], tier: 2 })
      const run = storage.run(setup.runId)
      const asset = run.candidates.find(c => c.origin === ORIGIN_A)!
      const worker = storage.makeWorker(run, 'investigation', asset, 'Round 1 worker', 'Initial probe', { sourceOrigins: [ORIGIN_A] })

      const sourceFacts = [
        storage.addFact(run, worker, {
          kind: 'object_ref',
          origin: ORIGIN_A,
          summary: 'Discovered tenant B transfer ID',
          data: { subkind: 'persona_resource', roundNo: 1, resourceId: 'xfer-b-701', endpoint: '/api/transfers/xfer-b-701', method: 'GET', persona: 'member_b' },
        }),
        storage.addFact(run, worker, {
          kind: 'note',
          origin: ORIGIN_A,
          summary: 'Pending transfer approval handle',
          data: { subkind: 'workflow_state_handle', roundNo: 1, workflowHandle: 'wf-701', endpoint: '/api/transfers/xfer-b-701/approve', method: 'POST', stateBefore: 'draft', stateAfter: 'pending', persona: 'member_a' },
        }),
      ]
      const hops = extractChainHops({ facts: sourceFacts, roundNo: 2 })
      assert.ok(hops.length >= 2)
      const hopFacts = hops.map(hop => {
        const payload = chainHopFactData(hop)
        return storage.addFact(run, worker, { kind: 'note', origin: hop.origin, summary: payload.summary, data: payload.data, evidenceIds: hop.evidenceIds })
      })
      const rehydrated = readChainHopsFromFacts(storage.listFacts(run.id, { includeTainted: false, limit: 200 }))
      assert.equal(rehydrated.length, hops.length, 'persisted chain_hop facts rehydrate one typed hop each')

      const chainStep = storage.addChainStep(run, {
        title: 'Chain: transfer handle -> approval workflow',
        hypothesis: `[lane=chain] Compose the discovered transfer handle with the pending approval [chain_hops=${formatChainHopsBrief(hops, 420)}]`,
        category: 'broken-access-control',
        priority: 80,
        targetAssetIds: [asset.id],
        skills: ['chain-primitives'],
        dependsOnFactIds: [...sourceFacts, ...hopFacts].map(f => f.id),
        sourceOrigins: [ORIGIN_A],
      })
      const parentFacts = storage.listFacts(run.id, { includeTainted: false, limit: 200 })
        .filter(f => chainStep.dependsOnFactIds.includes(f.id))
      assert.ok(parentFacts.some(f => f.data?.subkind === 'chain_hop'), 'follow-on step must link persisted chain_hop facts')

      const planner = makePlanner(storage, { mountedRepos: ['synth-repo'] })
      const briefText = planner.assignmentBriefForStep({
        run,
        step: chainStep,
        targetOrigins: [ORIGIN_A],
        personas: [
          { handle: 'member_a', roleLabel: 'member (org-a)' },
          { handle: 'member_b', roleLabel: 'member (org-b)' },
        ],
        parentFacts,
        confirmed: [],
        detLeads: [],
        maxTurns: 20,
      })
      assert.ok(briefText, 'expected rendered follow-on assignment brief')
      assert.ok(measureAssignmentBriefBytes(briefText!) <= ASSIGNMENT_BRIEF_MAX_BYTES_WITH_CODE)
      const brief = JSON.parse(briefText!) as {
        mission: string
        linkedRoutes?: Array<{ path: string }>
        personas?: Array<{ handle: string; harvestedIds?: string[] }>
        proofObligation?: { chain?: string }
      }
      assert.equal(brief.mission, 'chain_step_2')
      assert.ok((brief.linkedRoutes?.length ?? 0) >= 1, 'hop endpoints must flow into linkedRoutes')
      assert.ok(
        brief.personas?.some(p => (p.harvestedIds ?? []).some(id => id.includes('xfer-b-701') || id.includes('wf-701'))),
        `hop handles must flow into personas.harvestedIds, got ${JSON.stringify(brief.personas)}`,
      )
      assert.ok(brief.proofObligation?.chain && brief.proofObligation.chain.includes('artifact') === false, 'compact typed hop JSON should live in proofObligation.chain')
    })
  })

  describe('v7 M2: white-box-first default when sourceDir / mountedRepos is mounted', () => {
    const ORIGIN = 'https://wb.synth.local'

    test('prioritizeMountedSourceInitialSteps removes black-box-first priority overrides when source is mounted', () => {
      const initial = [
        { title: 'Surface & chain investigation · wb.synth.local', hypothesis: 'Generic black-box crawl', priority: 95, skills: ['recon-modern-spa'] },
        { title: 'Source audit verify · /v1/payouts/:id/approve', hypothesis: 'RBAC policy diff missing requireAdmin', priority: 92, skills: ['source-first-audit'] },
        { title: 'Tier-A code lead · authz_matrix POST /v1/orders/:id/notify', hypothesis: 'A white-box dataflow slice proves outbound_fetch sink', priority: 90, skills: ['oob-ssrf-browser-chain'] },
      ]

      const mounted = prioritizeMountedSourceInitialSteps(initial, { sourceMounted: true, hasWhiteBoxSteps: true })
      assert.equal(mounted[0]!.title, 'Source audit verify · /v1/payouts/:id/approve')
      assert.equal(mounted[1]!.title, 'Tier-A code lead · authz_matrix POST /v1/orders/:id/notify')
      assert.equal(mounted[2]!.title, 'Surface & chain investigation · wb.synth.local')
      assert.ok(mounted[2]!.priority <= WHITEBOX_BLACKBOX_CAP_PRIORITY, `black-box step must be capped <= ${WHITEBOX_BLACKBOX_CAP_PRIORITY}, got ${mounted[2]!.priority}`)

      // Black-box mode (no mounted source) keeps original priority intact.
      const blackBox = prioritizeMountedSourceInitialSteps(initial, { sourceMounted: false })
      assert.equal(blackBox[0]!.priority, 95)
    })

    test('planRoundRobinDispatch schedules all white-box AST/RBAC/dataflow steps ahead of black-box steps when sourceMounted=true', () => {
      const mk = (id: string, seq: number, priority: number, title: string, skills: string[] = []): DispatchLaneStep => ({
        id, seq, priority, title, hypothesis: title, skills, sourceOrigins: [ORIGIN],
      })
      const steps: DispatchLaneStep[] = [
        mk('bb-1', 1, 95, 'Surface & chain investigation · wb.synth.local'),
        mk('bb-2', 2, 92, 'Cross-persona BOLA/IDOR matrix · resource:orders'),
        mk('wb-1', 3, 90, 'Tier-A code lead · authz_matrix GET /v1/orders/:id/export'),
        mk('wb-2', 4, 90, 'Tier-A code lead · ssrf_canary POST /v1/orders/:id/notify'),
        mk('wb-3', 5, 92, 'Source audit verify · /v1/payouts/:id/approve', ['source-first-audit']),
        mk('wb-4', 6, 88, 'Semantic audit · /v1/admin/tokens (auth.ts:44)', ['source-first-audit']),
      ]
      assert.ok(steps.filter(s => isWhiteBoxStep(s)).length === 4)

      // Even with 4 white-box steps (> DET_LEAD_CONCURRENT_CAP=2) and higher-priority black-box steps,
      // mounted-source dispatch fills the first 4 slots exclusively with white-box steps.
      const plan = planRoundRobinDispatch(steps, 5, {
        sourceMounted: true,
        leadCap: DET_LEAD_CONCURRENT_CAP,
      })
      assert.equal(plan.ordered.length, 5)
      assert.deepEqual(
        plan.ordered.slice(0, 4).map(s => s.id),
        ['wb-3', 'wb-1', 'wb-2', 'wb-4'],
        'all 4 white-box AST/RBAC/source-audit steps must dispatch strictly before generic black-box steps',
      )
      assert.ok(plan.ordered[4]!.id.startsWith('bb-'))
    })
  })

  function makePlanner(
    storage: ReturnType<typeof makeStore>['storage'],
    opts: { mountedRepos?: string[] } = {},
  ): ExecReconPlanner {
    const tierAStepIds = new Set<string>()
    const tierAFactIds = new Set<string>()
    const host: ExecReconPlannerHost = {
      storage,
      broker: new RequestBroker({ rejectUnauthorized: false }),
      browser: {} as ExecReconPlannerHost['browser'],
      canaryBroker: new CanaryBroker(),
      backend: {} as ExecReconPlannerHost['backend'],
      labRunner: {} as ExecReconPlannerHost['labRunner'],
      maxDurationMs: 0,
      active: new Map(),
      coordinator: new Map(),
      probePlans: new ProbePlanRegistry(),
      startedLabRuns: new Set(),
      startedLabHandles: new Map(),
      prePhase0SeededSteps: new Map(),
      plannerDoneRound: new Map(),
      dispatchFunnels: new Map(),
      detLeadConsumed: new Set(),
      tierAStepIds,
      tierAFactIds,
      approvedOriginsSet: run => new Set(run.candidates.filter(c => run.approved.includes(c.id)).map(c => c.origin)),
      authorize: () => true,
      currentCoordinator: () => true,
      buildGrant: () => ({ grant: { personas: new Map() } as never, secrets: [], currentSecrets: () => [] }),
      projectReposMount: () => ({ mountedRepos: opts.mountedRepos ?? [] }),
      deterministicLaneKey: run => `${run.id}:${run.goalRevision}`,
      notifyCheckpoint: () => undefined,
      seedCodeToRuntimeLeads: () => 0,
      correlateSpecDependencies: async () => undefined,
      baselineFinding: () => undefined,
      saveBaselineFinding: () => undefined,
      completeWorker: () => undefined,
      expandEligibleMultiTrialSteps: () => undefined,
      endpointGraphCatalog: () => ({ endpointParams: [], apiDependencies: [] }),
      noteDryStreak: () => undefined,
      reinvestigationGuardFor: () => new ReinvestigationGuard(),
      highPriorityQueueEmpty: () => false,
      noteCappedReinvestigation: () => undefined,
      recordDispatchFunnel: () => undefined,
      noteStrandedReadySteps: () => undefined,
      tracePlannerDecision: () => undefined,
      codeSliceForAssignment: () => undefined,
      shouldCoordinatorAnswer: () => false,
      resetBoardHops: () => undefined,
    }
    return new ExecReconPlanner(host)
  }
})

describe('strict-strangler recipe wiring (formerly v7-cut3a)', () => {
  /**
   * v7 M0 Cut 3a — strict-strangler wiring tests.
   *
   * These exercise the *production* recipe path end to end: the planner derives recipe arguments from
   * a floor hypothesis + differential probe, the broker adapter issues the exchanges, `verifyReceipt`
   * decides, and the recorded spec/result match the shape the finding pipeline persists.
   */

  const ORIGIN = 'https://app.example.invalid'

  interface FakeReply {
    status: number
    body: string
    mediaType?: string
    durationMs?: number
  }

  class FakeBroker {
    readonly requests: BrokerHttpRequest[] = []
    private index = 0
    readonly exchanges: BrokerExchangeResult[] = []
    private readonly reply: (req: BrokerHttpRequest, index: number) => FakeReply

    constructor(reply: (req: BrokerHttpRequest, index: number) => FakeReply) {
      this.reply = reply
    }

    async executeHttp(req: BrokerHttpRequest): Promise<BrokerExchangeResult> {
      this.requests.push(req)
      const reply = this.reply(req, this.index++)
      const exchange = {
        origin: req.origin,
        finalOrigin: req.origin,
        redirectOrigins: [],
        method: req.method,
        pathAndQuery: req.pathAndQuery,
        personaHandle: req.persona ?? null,
        status: reply.status,
        mediaType: reply.mediaType ?? 'application/json',
        reqHeaders: req.headers ?? {},
        respHeaders: { 'content-type': reply.mediaType ?? 'application/json' },
        setCookies: [],
        bodyPreview: reply.body.slice(0, 256),
        body: reply.body,
        bodySha256: String(this.requests.length),
        bodyBytes: reply.body.length,
        bodyTruncated: false,
        durationMs: reply.durationMs ?? 5,
        observation: {},
      } as unknown as BrokerExchangeResult
      this.exchanges.push(exchange)
      return exchange
    }
  }

  const grant = {} as Grant
  const signal = new AbortController().signal

  function booleanHypothesis(): EngineHypothesis {
    return {
      key: 'sqli:1',
      endpoint: { id: 'ep-1', origin: ORIGIN, method: 'GET', pathTemplate: '/search?q=', params: [] },
      probeClass: 'sqli_boolean',
      intent: 'sqli',
      method: 'GET',
      pathAndQuery: '/search?q=',
      param: { name: 'q', location: 'query' },
      baselineValue: '1',
      risk: 60,
    }
  }

  function booleanProbe(): DifferentialResult {
    return {
      probeClass: 'sqli_boolean',
      origin: ORIGIN,
      pathAndQuery: '/search?q=',
      verdict: 'signal',
      summary: 'boolean differential',
      anomalies: [{ type: 'boolean_differential', style: 'numeric' }],
      details: {},
      requestsSent: 6,
      exchangeIds: [],
      stoppedReason: null,
      notes: [],
      durationMs: 1,
    }
  }

  function raceHypothesis(): EngineHypothesis {
    return {
      key: 'race:1',
      endpoint: { id: 'ep-2', origin: ORIGIN, method: 'POST', pathTemplate: '/api/credit/redeem', params: [] },
      probeClass: 'workflow_invariant',
      intent: 'race',
      method: 'POST',
      pathAndQuery: '/api/credit/redeem',
      ownerPersona: 'acme_owner',
      jsonBody: { amount: 100 },
      raceBurst: true,
      risk: 80,
    }
  }

  function raceProbe(): DifferentialResult {
    return {
      probeClass: 'workflow_invariant',
      origin: ORIGIN,
      pathAndQuery: '/api/credit/redeem',
      verdict: 'signal',
      summary: 'race double spend',
      anomalies: [{
        type: 'race_double_spend',
        raceOrigin: ORIGIN,
        path: '/api/credit/redeem',
        amountField: 'amount',
        balanceField: 'balance',
        transferredField: 'transferred',
        amount: 100,
        burstSize: 3,
        idempotencyKey: 'race-key-1',
      }],
      details: {},
      requestsSent: 5,
      exchangeIds: [],
      stoppedReason: null,
      notes: [],
      durationMs: 1,
    }
  }

  function personas() {
    return [{ handle: 'acme_owner', roleLabel: 'owner (acme)', privilege: 'admin' as const, tenant: 'acme' }]
  }

  // ============================================================================
  // Boolean SQLi: recipe plan → broker → receipt
  // ============================================================================

  function booleanBroker(app: 'vulnerable' | 'hardened'): { broker: FakeBroker } {
    const broker = new FakeBroker(req => {
      const q = new URL(req.pathAndQuery, ORIGIN).searchParams.get('q') ?? ''
      if (app === 'hardened') {
        return { status: 200, body: JSON.stringify({ rows: [{ id: 1 }], message: 'ok' }) }
      }
      const match = /AND\s+(\d+)\s*=\s*(\d+)/.exec(q)
      const rows = match && match[1] !== match[2] ? [] : [{ id: 1 }, { id: 2 }]
      return { status: 200, body: JSON.stringify({ rows, message: 'ok' }) }
    })
    return { broker }
  }

  test('recipe-wired sql_boolean_diff confirms a vulnerable paired differential through the broker', async () => {
    const fake = booleanBroker('vulnerable')
    const plan = planFloorRecipe({
      hypothesis: booleanHypothesis(),
      probe: booleanProbe(),
      specKind: 'sql_boolean_diff',
      vulnClass: 'sqli',
      personas: [],
    })
    assert.ok(plan, 'sql_boolean_diff must be wired')
    assert.equal(plan.recipeId, 'boolean_or_timing')
    assert.equal(plan.skipReason, undefined)

    // R4-C-1: each of the 2 rounds is a host-minted baseline/true/false triangle (3 exchanges).
    const exchangeIds = ['ex-1', 'ex-2', 'ex-3', 'ex-4', 'ex-5', 'ex-6']
    let cursor = 0
    const execution = await runPlannedRecipe({
      plan,
      hypothesis: booleanHypothesis(),
      broker: fake.broker as unknown as RequestBroker,
      grant,
      signal,
      recordExchange: () => exchangeIds[cursor++] ?? `ex-${cursor}`,
    })

    assert.equal(execution.result.confirmed, true, execution.failure?.message ?? 'unexpected rejection')
    assert.equal(execution.result.verification.rule, 'boolean')
    assert.deepEqual(execution.result.exchangeIds, exchangeIds)
    assert.equal(execution.receipt.exchangeIds.length, 6)
    // Same instrumentation as a probe: origin, probe class, JSON accept, and a full triangle per round.
    assert.ok(fake.broker.requests.every(request => request.origin === ORIGIN))
    assert.ok(fake.broker.requests.every(request => request.probeClass === 'sqli_boolean'))
    assert.equal(fake.broker.requests.length, 6)

    const record = recipeSpecRecord(plan, execution)
    const parsed = declarativeReplaySpecSchema.safeParse(record.spec)
    assert.equal(parsed.success, true, parsed.success ? '' : JSON.stringify(parsed.error.issues))

    const result = recipeVerificationResult(plan, execution, execution.result.exchangeIds)
    assert.equal(result.verdict, 'confirmed')
    assert.equal(result.verificationTier, 'runtime_confirmed')
    assert.equal(result.receipt?.mode, 'strict')
    assert.deepEqual(result.exchangeIds, exchangeIds)
    assert.equal(result.outcome.confirmed, true)
    assert.match(String(result.evidenceSha256), /^[0-9a-f]{64}$/)
  })

  test('recipe-wired sql_boolean_diff rejects the hardened fixture with a named missing role', async () => {
    const fake = booleanBroker('hardened')
    const plan = planFloorRecipe({
      hypothesis: booleanHypothesis(),
      probe: booleanProbe(),
      specKind: 'sql_boolean_diff',
      vulnClass: 'sqli',
      personas: [],
    })
    assert.ok(plan)
    const execution = await runPlannedRecipe({
      plan,
      hypothesis: booleanHypothesis(),
      broker: fake.broker as unknown as RequestBroker,
      grant,
      signal,
      recordExchange: (() => { let n = 0; return () => `hx-${++n}` })(),
    })
    assert.equal(execution.result.confirmed, false)
    assert.equal(execution.failure?.code, 'receipt_rejected')
    assert.ok(execution.failure!.missingRoles.includes('structural_delta'), execution.failure!.missingRoles.join(','))
  })

  test('recipe-wired boolean receipts are byte-identical across runs on identical evidence', async () => {
    const runOnce = async () => {
      const fake = booleanBroker('vulnerable')
      const plan = planFloorRecipe({
        hypothesis: booleanHypothesis(),
        probe: booleanProbe(),
        specKind: 'sql_boolean_diff',
        vulnClass: 'sqli',
        personas: [],
      })!
      let cursor = 0
      const execution = await runPlannedRecipe({
        plan,
        hypothesis: booleanHypothesis(),
        broker: fake.broker as unknown as RequestBroker,
        grant,
        signal,
        runId: 'run-v7-cut3a-deterministic',
        recordExchange: () => `ex-${++cursor}`,
      })
      return {
        receipt: execution.receipt,
        transcript: execution.result.transcript,
        verification: execution.result.verification,
        record: recipeSpecRecord(plan, execution).spec,
      }
    }
    const first = await runOnce()
    const second = await runOnce()
    assert.equal(JSON.stringify(first), JSON.stringify(second))
  })

  // ============================================================================
  // No-fallback assertion + explicit legacy path for unmapped kinds
  // ============================================================================

  test('the no-fallback assertion throws for every wired pair and stays quiet for unmapped kinds', () => {
    for (const [kind, vulnClass] of [
      ['sql_boolean_diff', 'sqli'],
      ['sql_time_diff', 'sqli'],
      ['race_burst', 'race_double_spend'],
      ['http_chain', 'bola'],
      ['http_chain', 'bfla'],
      ['http_chain', 'cross_tenant_write'],
      ['http_chain', 'mass_assignment'],
      ['http_chain', 'info_disclosure'],
      ['http_chain', 'xxe'],
      ['browser_chain', 'xss_reflected'],
    ] as const) {
      assert.equal(wiredRecipeForSpecKind(kind, vulnClass) !== null, true, `${kind} must be wired`)
      if (kind !== 'browser_chain') {
        assert.throws(
          () => assertNotRecipeWiredLegacyCall({ kind, category: vulnClass }),
          (error: unknown) => error instanceof RecipeWiredLegacyCallError
            && error.code === 'KOVO_RECIPE_WIRED_LEGACY_CALL'
            && error.specKind === kind,
        )
      }
    }
    for (const [kind, category] of [
      ['http_chain', 'path_traversal'],
      ['http_chain', 'open_redirect'],
      ['http_chain', 'xss_reflected'],
      ['browser_chain', 'cors_client_side'],
      ['rce_proof', 'ssti'],
    ] as const) {
      assert.equal(wiredRecipeForSpecKind(kind, category), null, `${kind}/${category} must stay legacy`)
      assert.doesNotThrow(() => assertNotRecipeWiredLegacyCall({ kind, category }))
    }
  })

  test('unmapped families still synthesize legacy specs and never get a recipe plan', () => {
    const probe = booleanProbe()
    for (const [specKind, vulnClass] of [
      ['http_chain', 'path_traversal'],
      ['http_chain', 'open_redirect'],
      ['rce_proof', 'ssti'],
    ] as const) {
      assert.equal(planFloorRecipe({
        hypothesis: booleanHypothesis(),
        probe,
        specKind,
        vulnClass,
        personas: [],
      }), null, `${specKind}/${vulnClass} must stay on the legacy path`)
    }
  })
})
