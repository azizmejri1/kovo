/**
 * Worker backend split contract (Council 15): `worker-backend.ts` stays the single public facade over the
 * `worker-backend-{types,docker,helpers,exec,session}.ts` mechanism modules.
 *
 *  1. The facade's runtime export surface is exactly the pre-split monolith's (no symbol dropped or added).
 *  2. Facade env-default functions read the live host environment at call time; explicit `env` still wins.
 *  3. The auto-pull gate runs before image-reference validation (opt-out stays a zero-Docker no-op).
 *  4. A cold `LinuxWorkerBackend` session round-trips over the NDJSON stdio channel and is reaped on close.
 */
import assert from 'node:assert/strict'
import type { ChildProcess } from 'node:child_process'
import { EventEmitter } from 'node:events'
import { PassThrough } from 'node:stream'
import { describe, it } from 'node:test'
import * as facade from '../src/server/runtime/sandbox/worker-backend.ts'
import {
  LinuxWorkerBackend,
  WarmWorkerPool,
  dockerHost,
  ensureWorkerImageAvailable,
  warmPoolCapacity,
  warmWorkersEnabled,
  workerAutoPullEnabled,
  type DockerRunner,
} from '../src/server/runtime/sandbox/worker-backend.ts'
import { withEnv } from './helpers/with-env.ts'

const PRE_SPLIT_VALUE_EXPORTS = [
  'BoundedLineDecoder',
  'DEFAULT_FOREIGN_OWNER_TTL_MS',
  'DEFAULT_MAX_STAGE_BYTES',
  'DEFAULT_MAX_STAGE_DEPTH',
  'DEFAULT_MAX_STAGE_FILES',
  'DOCKER_VERIFY_MAX_CEILING',
  'DOCKER_VERIFY_RAM_GB_PER_SLOT',
  'DockerVerifySemaphore',
  'LinuxWorkerBackend',
  'MAX_ACTIVE_WARM_POOLS',
  'MAX_WARM_POOL_CAPACITY',
  'MAX_WORKER_LINE_BYTES',
  'MAX_WORKER_OUTPUT_BYTES',
  'RepoStagingQuotaExceededError',
  'WORKER_OWNER_PID_LABEL',
  'WORKER_OWNER_PID_NS_LABEL',
  'WORKER_OWNER_START_TIME_LABEL',
  'WORKER_POOL_INSTANCE_LABEL',
  'WORKER_SESSION_LABEL',
  'WarmWorkerPool',
  'WorkerOutputStreamError',
  'astVerifyRequestSchema',
  'astVerifyResultSchema',
  'buildWarmPoolPolicy',
  'callGraphRequestSchema',
  'callGraphResultSchema',
  'callGraphSinkKindSchema',
  'cleanupLiveWorkerResources',
  'computeDockerVerifyHardwareCap',
  'currentPidNamespace',
  'dockerCliRunner',
  'dockerEnv',
  'dockerHost',
  'ensureRpcMountReadable',
  'ensureWorkerImageAvailable',
  'formatWorkerFailure',
  'installLiveExitHooks',
  'isOwnerPidAlive',
  'isOwnerProvablyDead',
  'offlineScriptRequestSchema',
  'offlineScriptResultSchema',
  'prepareReposMount',
  'prepareSessionScratchDir',
  'prepareVerifySdkMount',
  'ptcExecRequestSchema',
  'ptcExecResultSchema',
  'readProcStartTicks',
  'readVerifySdkFiles',
  'resolveDoodMountArg',
  'resolveDoodScratchConfig',
  'resolveWorkerSharedGid',
  'sastEngineSchema',
  'sastFindingSchema',
  'sastScanRequestSchema',
  'sastScanResultSchema',
  'sastSeveritySchema',
  'stageReadableReposTree',
  'verifyScriptRequestSchema',
  'verifyScriptResultSchema',
  'warmPoolCapacity',
  'warmWorkersEnabled',
  'workerAutoPullEnabled',
  'workerContainerCreateArgs',
  'workerOptionsSignature',
  'workerProcessSessionId',
]

/** Hermetic Docker CLI + attached-session bridge that answers NDJSON requests like the worker `--session` loop. */
function hermeticSessionDocker() {
  const calls: string[][] = []
  const removed: string[] = []
  const runner: DockerRunner = async args => {
    calls.push(args)
    if (args[0] === 'container' && args[1] === 'rm')
      removed.push(...args.slice(2).filter(a => !a.startsWith('-')))
    return ''
  }
  const started: string[] = []
  const spawner = (name: string): ChildProcess => {
    started.push(name)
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
    const exit = () => {
      if (!exited) {
        exited = true
        child.emit('close', 0)
      }
    }
    child.kill = () => {
      exit()
      return true
    }
    let buffered = ''
    child.stdin.on('data', (chunk: Buffer) => {
      buffered += chunk.toString('utf8')
      for (let nl = buffered.indexOf('\n'); nl !== -1; nl = buffered.indexOf('\n')) {
        const msg = JSON.parse(buffered.slice(0, nl)) as {
          id: string
          op: string
          command?: string
        }
        buffered = buffered.slice(nl + 1)
        if (msg.op === 'shutdown') {
          exit()
          continue
        }
        const result = { exitCode: 0, stdout: `ran:${msg.command}`, stderr: '', outputs: {} }
        child.stdout.write(JSON.stringify({ id: msg.id, ok: true, result }) + '\n')
      }
    })
    return child as unknown as ChildProcess
  }
  return { runner, spawner, calls, started, removed }
}

describe('worker-backend split facade', () => {
  it('re-exports exactly the pre-split runtime surface', () => {
    assert.deepEqual(Object.keys(facade).sort(), [...PRE_SPLIT_VALUE_EXPORTS].sort())
    assert.equal(typeof LinuxWorkerBackend.prototype.openSession, 'function')
    assert.equal(typeof LinuxWorkerBackend.prototype.reclaimInactive, 'function')
    assert.equal(typeof WarmWorkerPool.prototype.take, 'function')
  })

  it('env-default functions read the live host environment; an explicit env still wins', () => {
    {
      using _env = withEnv({
        DOCKER_HOST: 'tcp://localhost:2375',
        KOVO_WARM_WORKERS: '0',
        KOVO_WARM_SLOTS: '5',
        KOVO_WORKER_AUTO_PULL: 'yes',
      })
      assert.equal(dockerHost(), 'tcp://localhost:2375')
      assert.equal(warmWorkersEnabled(), false)
      assert.equal(warmPoolCapacity(), 5)
      assert.equal(workerAutoPullEnabled(), true)
      assert.equal(
        dockerHost({ DOCKER_HOST: 'unix:///run/user/1000/docker.sock' }),
        'unix:///run/user/1000/docker.sock',
      )
      assert.equal(warmPoolCapacity({ KOVO_WARM_SLOTS: '99' }), facade.MAX_WARM_POOL_CAPACITY)
    }
    using _env = withEnv({
      KOVO_WARM_WORKERS: undefined,
      KOVO_WARM_SLOTS: undefined,
      KOVO_WORKER_AUTO_PULL: undefined,
    })
    assert.equal(warmWorkersEnabled(), true)
    assert.equal(warmPoolCapacity(), 1)
    assert.equal(workerAutoPullEnabled(), false)
  })

  it('auto-pull opt-out is a zero-Docker no-op; opt-in validates the image reference first', async () => {
    const docker = hermeticSessionDocker()
    const signal = new AbortController().signal
    await ensureWorkerImageAvailable('-bad image', docker.runner, signal, { env: {} })
    assert.equal(docker.calls.length, 0)
    await assert.rejects(
      ensureWorkerImageAvailable('-bad image', docker.runner, signal, {
        env: { KOVO_WORKER_AUTO_PULL: '1' },
      }),
      /Invalid worker container image reference/,
    )
    assert.equal(docker.calls.length, 0)
  })

  it('a cold session round-trips over the stdio channel and its container is reaped on close', async t => {
    using _env = withEnv({ KOVO_WORKER_AUTO_PULL: undefined })
    const docker = hermeticSessionDocker()
    const backend = new LinuxWorkerBackend({
      dockerRunner: docker.runner,
      sessionSpawner: docker.spawner,
      maxConcurrentVerifyContainers: 1,
    })
    t.after(() => backend.closeWarmPool())
    assert.equal(backend.dockerVerifyHardwareCap, 1)
    const session = await backend.openSession(
      '11111111-1111-4111-8111-111111111111',
      new AbortController().signal,
    )
    const result = await session.exec('echo hi', [], new AbortController().signal)
    assert.equal(result.stdout, 'ran:echo hi')
    assert.equal(docker.started.length, 1)
    const name = docker.started[0]!
    assert.ok(
      docker.calls.some(args => args[1] === 'create' && args.includes(name)),
      'cold create precedes the attach',
    )
    await session.close()
    assert.ok(docker.removed.includes(name), 'the cold session container is removed on close')
    assert.deepEqual(backend.containerStats(), {
      created: 1,
      reused: 0,
      sessions: 1,
      coldSessions: 1,
      idle: 0,
      capacity: 0,
    })
    await assert.rejects(session.exec('true', [], new AbortController().signal), /closed/)
  })
})
