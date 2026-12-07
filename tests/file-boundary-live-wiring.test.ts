/**
 * Live wiring of the lab's out-of-root FS sentinels into `ctx.prove.fileBoundary`: host-only 0600 descriptor
 * hand-off (secret never in env or descriptor JSON), cross-process adoption into the proof seam's run lookup,
 * sentinel mounts on every compose service, and refusal on an origin mismatch.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { createServer, type Server } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { test, type TestContext } from 'node:test'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { type DockerRunner, LabRunner } from '../src/server/lab-runner.ts'
import {
  acquireScanFsSentinel,
  emitLabFsSentinelAvailability,
  LAB_FS_SENTINEL_FILE_ENV,
  loadLabFsSentinelFromEnv,
  readLabFsSentinelDescriptor,
  writeLabFsSentinelDescriptor,
} from '../src/server/runtime/lab/lab-fs-sentinel-handoff.ts'
import { mintLabFsSentinel } from '../src/server/runtime/lab/oss-onboarder.ts'
import { closeSharedUntrustedComputePool } from '../src/server/runtime/sandbox/untrusted-compute-pool.ts'
import type { HostFsSentinelView } from '../src/server/verify/rpc/verify-rpc-types.ts'
import { VerifyRpcServer } from '../src/server/verify/rpc/verify-rpc.ts'
import { withEnv } from './helpers/with-env.ts'

const ORIGIN = 'http://127.0.0.1:41873'
const HANDOFF_MODULE = pathToFileURL(
  join(import.meta.dirname, '..', 'src/server/runtime/lab/lab-fs-sentinel-handoff.ts'),
).href
const LAB_RUNNER_MODULE = pathToFileURL(
  join(import.meta.dirname, '..', 'src/server/lab-runner.ts'),
).href
const sha256 = (value: string) => createHash('sha256').update(value).digest('hex')

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-fsb-wiring-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

test('descriptor round-trip: 0600, secret kept out of env + JSON, env entry consumed', t => {
  const work = scratch(t)
  const mount = mintLabFsSentinel({ baseDir: work })
  const path = join(mount.hostDir, 'handoff.json')
  writeLabFsSentinelDescriptor(path, mount, `${ORIGIN}/`)
  assert.equal(statSync(path).mode & 0o777, 0o600)
  assert.equal(
    readFileSync(path, 'utf8').includes(mount.readSecret),
    false,
    'secret never in descriptor JSON',
  )
  assert.deepEqual(readLabFsSentinelDescriptor(path), {
    origin: ORIGIN,
    hostDir: mount.hostDir,
    readPath: mount.readPath,
    writeDir: mount.writeDir,
  })

  const env: NodeJS.ProcessEnv = { [LAB_FS_SENTINEL_FILE_ENV]: path }
  assert.equal(
    Object.values(env).some(v => v?.includes(mount.readSecret)),
    false,
    'secret never in env',
  )
  const loaded = loadLabFsSentinelFromEnv([ORIGIN], env)
  assert.deepEqual(loaded.mount, mount)
  assert.equal(
    LAB_FS_SENTINEL_FILE_ENV in env,
    false,
    'descriptor env stripped before any worker spawn',
  )

  chmodSync(path, 0o644)
  assert.throws(() => readLabFsSentinelDescriptor(path), /mode 0600/)
})

test('cross-process hand-off: the scan child resolves the run sentinel for the proof seam', async t => {
  const work = scratch(t)
  const mount = mintLabFsSentinel({ baseDir: work })
  const path = join(mount.hostDir, 'handoff.json')
  writeLabFsSentinelDescriptor(path, mount, ORIGIN)
  const child = join(work, 'child.mjs')
  writeFileSync(
    child,
    [
      `import { createHash } from 'node:crypto'`,
      `const m = await import(${JSON.stringify(HANDOFF_MODULE)})`,
      `const lr = await import(${JSON.stringify(LAB_RUNNER_MODULE)})`,
      `const [origin, baseDir] = process.argv.slice(2)`,
      `const runner = lr.getSharedLabRunner()`,
      `const s = m.acquireScanFsSentinel({ bootLab: false, origins: [origin], baseDir, env: process.env, runner })`,
      `s.attach('run-child-scan')`,
      // The exact lookup `agent-script-proof` uses when `params.fsSentinel` is absent.
      `const v = lr.peekSharedLabRunner()?.fsSentinelFor('run-child-scan')`,
      `const sha = v ? createHash('sha256').update(v.readSecret).digest('hex') : null`,
      `const envCleared = !(m.LAB_FS_SENTINEL_FILE_ENV in process.env)`,
      `console.log(JSON.stringify({ sha, readPath: v?.readPath ?? null, envCleared }))`,
      `s.release()`,
    ].join('\n'),
  )
  const res = spawnSync(
    process.execPath,
    ['--disable-warning=ExperimentalWarning', child, ORIGIN, work],
    {
      encoding: 'utf8',
      env: {
        PATH: process.env.PATH,
        KOVO_LAB_STATE_DIR: join(work, 'state'),
        [LAB_FS_SENTINEL_FILE_ENV]: path,
      },
      timeout: 20_000,
    },
  )
  assert.equal(res.status, 0, res.stderr.slice(0, 400))
  const out = JSON.parse(res.stdout.trim().split('\n').at(-1) ?? '{}')
  assert.deepEqual(out, {
    sha: sha256(mount.readSecret),
    readPath: mount.readPath,
    envCleared: true,
  })
  assert.ok(
    existsSync(mount.hostDir),
    'an adopted (not minted) sentinel is never removed by the child',
  )

  // In-process: the adopted view feeds `params.fsSentinel`, so `host.fsSentinel()` is non-null and origin-bound.
  const runner = new LabRunner({ docker: async () => '', stateDir: join(work, 'state'), env: {} })
  const scan = acquireScanFsSentinel({
    bootLab: false,
    origins: [ORIGIN],
    baseDir: work,
    env: { [LAB_FS_SENTINEL_FILE_ENV]: path },
    runner,
  })
  scan.attach('run-proof-seam')
  const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
  emitLabFsSentinelAvailability(
    (kind, _m, detail) => events.push({ kind, detail }),
    runner.fsSentinelFor('run-proof-seam'),
  )
  assert.deepEqual(events, [
    { kind: 'lab.fs_sentinel.available', detail: { available: true, writeEntriesAtStart: 0 } },
  ])
  const grant: Grant = {
    canRead: o => o.startsWith(ORIGIN),
    audit: () => undefined,
    allowLocalLab: true,
    tier: 3,
  }
  const rpc = new VerifyRpcServer({
    broker: new RequestBroker({ transportConfig: { http2: false } }),
    grant,
    runId: 'run-proof-seam',
    assignmentId: 'a-proof-seam',
    targetOrigins: [ORIGIN],
    fsSentinel: runner.fsSentinelFor('run-proof-seam'),
  })
  const host = (
    rpc as unknown as { universalProveHost(): { fsSentinel?(): HostFsSentinelView | undefined } }
  ).universalProveHost()
  const view = host.fsSentinel?.()
  assert.equal(view?.origin, ORIGIN)
  assert.equal(view?.readSecret, mount.readSecret)
  await runner.stopAll()
  scan.release()
  assert.equal(
    runner.fsSentinelFor('run-proof-seam'),
    undefined,
    'stopAll drops the adopted binding',
  )
  assert.ok(existsSync(mount.hostDir), 'release leaves an adopted sentinel to its launcher')
})

function fakeComposeDocker(): {
  docker: DockerRunner
  runs: string[][]
  close: () => Promise<void>
} {
  const runs: string[][] = []
  const live = new Set<string>()
  const servers: Server[] = []
  const docker: DockerRunner = async args => {
    if (args[0] === 'run') {
      const name = args[args.indexOf('--name') + 1] ?? ''
      runs.push(args)
      live.add(name)
      if (name.includes('-proxy-')) {
        const bind = args.find(a => a.startsWith('type=bind,source=')) ?? ''
        const dir = bind.slice('type=bind,source='.length, bind.indexOf(',target='))
        const server = createServer(socket => {
          socket.once('data', () =>
            socket.end('HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok'),
          )
          socket.on('error', () => undefined)
        })
        await new Promise<void>(done => server.listen(join(dir, 'proxy.sock'), done))
        servers.push(server)
      }
      return ''
    }
    if (args[0] === 'inspect') {
      const name = args[args.length - 1] ?? ''
      if (!live.has(name)) throw new Error(`No such container: ${name}`)
      if (args[2] === '{{.Id}}') return 'c0123456789ab'
      return (args[2] ?? '').includes('NetworkSettings') ? '172.18.0.10' : ''
    }
    if (args[0] === 'container' && args[1] === 'rm') for (const n of args.slice(3)) live.delete(n)
    return ''
  }
  return {
    docker,
    runs,
    close: async () => void (await Promise.all(servers.map(s => new Promise(r => s.close(r))))),
  }
}

test('compose stack: every service container receives the run sentinel mounts', async t => {
  const work = scratch(t)
  const repoDir = join(work, 'repo')
  mkdirSync(repoDir)
  writeFileSync(
    join(repoDir, 'docker-compose.yml'),
    [
      'services:',
      '  app:',
      '    image: node:24-bookworm-slim',
      '    command: ["node", "/app/server.js"]',
      '    expose: ["8080"]',
      '  files:',
      '    image: nginx:1.27',
      '    expose: ["80"]',
    ].join('\n') + '\n',
  )
  const mount = mintLabFsSentinel({ baseDir: work })
  const fake = fakeComposeDocker()
  t.after(async () => {
    await fake.close()
    await closeSharedUntrustedComputePool()
  })
  using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const runner = new LabRunner({ docker: fake.docker, stateDir: join(work, 'state'), env: {} })
  await runner.startLabTarget({
    runId: 'run-fsb-compose',
    environment: 'local-lab',
    repoDir,
    labConfig: { enabled: true, dockerComposeFile: 'docker-compose.yml', healthTimeoutMs: 5_000 },
    fsSentinelMount: mount,
    signal: AbortSignal.timeout(15_000),
  })
  try {
    const services = fake.runs.filter(a => !(a[a.indexOf('--name') + 1] ?? '').includes('-proxy-'))
    assert.equal(services.length, 2, 'primary + sidecar launched')
    for (const args of services) {
      assert.ok(
        args.some(a => a.endsWith(`target=${mount.readPath},readonly`)),
        'read sentinel on every service',
      )
      assert.ok(
        args.some(a => a.endsWith(`target=${mount.writeDir}`)),
        'write sentinel on every service',
      )
    }
    assert.equal(runner.fsSentinelFor('run-fsb-compose')?.readSecret, mount.readSecret)
  } finally {
    await runner.stopLabTarget('run-fsb-compose')
  }
})

test('origin mismatch: the descriptor hand-off is refused and nothing attaches', t => {
  const work = scratch(t)
  const mount = mintLabFsSentinel({ baseDir: work })
  const path = join(mount.hostDir, 'handoff.json')
  writeLabFsSentinelDescriptor(path, mount, ORIGIN)
  const env: NodeJS.ProcessEnv = { [LAB_FS_SENTINEL_FILE_ENV]: path }
  const runner = new LabRunner({ docker: async () => '', stateDir: join(work, 'state'), env: {} })
  const origins = ['http://127.0.0.1:41874']
  const scan = acquireScanFsSentinel({ bootLab: false, origins, baseDir: work, env, runner })
  assert.equal(scan.refused, 'origin_mismatch')
  assert.equal(scan.mount, undefined)
  assert.equal(LAB_FS_SENTINEL_FILE_ENV in env, false, 'refused descriptor env is still stripped')
  scan.attach('run-mismatch')
  assert.equal(runner.fsSentinelFor('run-mismatch'), undefined)
  const events: Array<Record<string, unknown>> = []
  emitLabFsSentinelAvailability(
    (_k, _m, detail) => events.push(detail),
    runner.fsSentinelFor('run-mismatch'),
  )
  assert.deepEqual(events, [{ available: false, writeEntriesAtStart: 0 }])
})
