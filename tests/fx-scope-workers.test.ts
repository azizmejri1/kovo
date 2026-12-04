/**
 * fx-1: `RunScope` LIFO teardown for browsers, `repo_bash` pools, and worker sessions + worker-side `ast-grep` / `sg`.
 *
 *  1. `ScopedBrowser[Symbol.asyncDispose]` delegates to `close()` exactly once (concurrent / repeated disposals share one
 *     promise) and tears down a launched (fake) Chromium in LIFO order with other run resources, even when the body throws.
 *  2. The `repo_bash` pool is `RunScope`-backed: `await using` / a parent scope closes every pooled session in LIFO order on
 *     error, an abort of the linked run signal disposes the pool, and close is idempotent across `close()` / dispose.
 *  3. `LinuxWorkerBackend` session handles implement `[Symbol.asyncDispose]` (idempotent `close()`), so `RunScope.use`
 *     reaps the worker container (hermetic fake docker + spawner) when the scope body throws.
 *  4. `worker/bridge.ts` registers read-only `ast-grep` / `sg` just-bash commands confined to `/repos`, mirroring the host
 *     `repo_bash` allowlist and refusing rewrite / interactive flags, write subcommands, and out-of-repo paths.
 */
import assert from 'node:assert/strict'
import { type ChildProcess } from 'node:child_process'
import { EventEmitter } from 'node:events'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { PassThrough } from 'node:stream'
import { describe, it } from 'node:test'
import { RunScope } from '../src/server/core/fx/index.ts'
import { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import type { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { LinuxWorkerBackend, type DockerRunner, type WorkerBackend, type WorkerResult, type WorkerSession } from '../src/server/runtime/sandbox/worker-backend.ts'
import { createWorkerRepoBashHandle, REPO_BASH_READONLY_COMMANDS, repoBashReadOnlyViolation } from '../src/server/engine/repo-bash.ts'
import { astGrepInvocationViolation, createAstGrepCommands, WORKER_AST_GREP_COMMANDS } from '../worker/bridge.ts'

const REPO_ROOT = join(import.meta.dirname, '..')

/** `just-bash` lives in `worker/node_modules` (the worker package); load the same ESM build `worker/bridge.ts` uses. */
interface JustBashModule {
  Bash: new (options: Record<string, unknown>) => { exec(command: string): Promise<{ stdout: string; stderr: string; exitCode: number }> }
  InMemoryFs: new (files: Record<string, string>) => { mkdirSync(path: string): void }
  MountableFs: new (options: { base: unknown; mounts: Array<{ mountPoint: string; filesystem: unknown }> }) => unknown
  OverlayFs: new (options: { root: string; mountPoint: string; readOnly: boolean; allowSymlinks: boolean }) => unknown
}
const loadJustBash = async (): Promise<JustBashModule> =>
  await import(pathToFileURL(join(REPO_ROOT, 'worker/node_modules/just-bash/dist/bundle/index.js')).href) as JustBashModule

describe('fx-1 ScopedBrowser asyncDispose', () => {
  it('disposes once (idempotent) and closes the pooled Chromium LIFO even when the body throws', async () => {
    const order: string[] = []
    let browserCloses = 0
    const fakeChromium = {
      isConnected: () => browserCloses === 0,
      newContext: async () => { throw new Error('not used') },
      close: async () => { browserCloses += 1; order.push('chromium') },
    }
    const browser = new ScopedBrowser({} as unknown as RequestBroker, { launchBrowser: async () => fakeChromium as never })
    // Launch the pooled Chromium through the private lazy launcher (no page visit / proxy needed).
    await (browser as unknown as { ensurePoolBrowser(): Promise<unknown> }).ensurePoolBrowser()
    assert.equal(browser.getPoolStats().launches, 1)

    await assert.rejects(RunScope.run(async scope => {
      scope.defer(() => { order.push('opened-first') })
      scope.use(browser)
      scope.defer(() => { order.push('opened-last') })
      throw new Error('run body failed')
    }), /run body failed/)
    assert.deepEqual(order, ['opened-last', 'chromium', 'opened-first'], 'LIFO teardown around the browser')

    await Promise.all([browser[Symbol.asyncDispose](), browser[Symbol.asyncDispose]()])
    assert.equal(browserCloses, 1, 'repeated / concurrent disposals share one close()')
  })

  it('supports `await using` and a never-launched browser disposes cleanly', async () => {
    let closes = 0
    const browser = new ScopedBrowser({} as unknown as RequestBroker)
    const realClose = browser.close.bind(browser)
    browser.close = async () => { closes += 1; await realClose() }
    {
      await using scoped = browser
      assert.equal(scoped.getPoolStats().launches, 0)
    }
    assert.equal(closes, 1)
  })
})

interface FakePoolState { opens: number; closeOrder: number[]; closesPerSession: Map<number, number> }

function makeFakeRepoBashBackend(openDelayMs = 5) {
  const state: FakePoolState = { opens: 0, closeOrder: [], closesPerSession: new Map() }
  const backend = {
    run: async () => { throw new Error('not used') },
    verifyStaticAst: async () => { throw new Error('not used') },
    openSession: async (): Promise<WorkerSession> => {
      const id = ++state.opens
      await new Promise(resolve => setTimeout(resolve, openDelayMs * id))
      return {
        exec: async (): Promise<WorkerResult> => {
          await new Promise(resolve => setTimeout(resolve, 15))
          return { exitCode: 0, stdout: `s${id}\n`, stderr: '', outputs: {} } as unknown as WorkerResult
        },
        close: async () => {
          state.closesPerSession.set(id, (state.closesPerSession.get(id) ?? 0) + 1)
          state.closeOrder.push(id)
        },
      } as unknown as WorkerSession
    },
  } as unknown as WorkerBackend
  return { backend, state }
}

describe('fx-1 repo_bash RunScope-backed pool', () => {
  it('`await using` closes every pooled session in LIFO order when the body throws (zero leaks)', async () => {
    const { backend, state } = makeFakeRepoBashBackend()
    await assert.rejects((async () => {
      await using handle = createWorkerRepoBashHandle({ backend, reposDir: '/tmp/r', runId: 'run_fx_1', poolSize: 3 })
      const results = await Promise.all([1, 2, 3].map(i => handle.exec({ command: `echo ${i}` })))
      assert.ok(results.every(r => r.ok))
      assert.equal(state.opens, 3, 'three concurrent calls fill the 3-slot pool')
      throw new Error('auditor crashed')
    })(), /auditor crashed/)
    assert.deepEqual(state.closeOrder, [3, 2, 1], 'sessions are reaped LIFO')
    assert.deepEqual([...state.closesPerSession.values()], [1, 1, 1], 'each session closes exactly once')
  })

  it('a parent RunScope adopts the pool, and close() / dispose / parent disposal share one teardown', async () => {
    const { backend, state } = makeFakeRepoBashBackend()
    const order: string[] = []
    let handleRef: ReturnType<typeof createWorkerRepoBashHandle> | undefined
    await assert.rejects(RunScope.run(async scope => {
      scope.defer(() => { order.push('before-pool') })
      const handle = createWorkerRepoBashHandle({ backend, reposDir: '/tmp/r', runId: 'run_fx_2', poolSize: 2, scope })
      handleRef = handle
      scope.defer(() => { order.push(`after-pool:${state.closeOrder.length}`) })
      await Promise.all([handle.exec({ command: 'ls' }), handle.exec({ command: 'ls' })])
      throw new Error('run aborted mid-audit')
    }), /run aborted mid-audit/)
    assert.deepEqual(order, ['after-pool:0', 'before-pool'], 'the pool tears down between its LIFO neighbours')
    assert.deepEqual(state.closeOrder, [2, 1])
    await handleRef!.close()
    await handleRef![Symbol.asyncDispose]()
    assert.equal(state.closeOrder.length, 2, 'later close() / dispose calls are no-ops')
    assert.equal((await handleRef!.exec({ command: 'ls' })).error, 'aborted', 'a disposed parent scope reports aborted')
  })

  it('an abort of the linked run signal disposes the pool without an explicit close()', async () => {
    const { backend, state } = makeFakeRepoBashBackend()
    const run = new AbortController()
    const handle = createWorkerRepoBashHandle({ backend, reposDir: '/tmp/r', runId: 'run_fx_3', poolSize: 2, signal: run.signal })
    await Promise.all([handle.exec({ command: 'ls' }), handle.exec({ command: 'ls' })])
    run.abort(new Error('run cancelled'))
    await handle.close()
    assert.deepEqual(state.closeOrder, [2, 1])
    const late = await handle.exec({ command: 'ls' })
    assert.equal(late.error, 'aborted')
    assert.equal(state.opens, 2, 'an aborted pool never reopens a container')
  })
})

function hermeticDocker() {
  const states = new Map<string, string>()
  const removed: string[] = []
  const runner: DockerRunner = async args => {
    const verb = args[0] === 'container' ? args[1] : args[0]
    if (verb === 'create') { states.set(args[args.indexOf('--name') + 1]!, 'created'); return '' }
    if (verb === 'inspect') return `${states.get(args[args.length - 1]!) ?? 'missing'}\n`
    if (verb === 'rm') { for (const a of args.slice(2)) if (!a.startsWith('-')) { states.delete(a); removed.push(a) } return '' }
    return ''
  }
  const started: string[] = []
  const spawner = (name: string): ChildProcess => {
    started.push(name)
    const child = new EventEmitter() as EventEmitter & { stdin: PassThrough; stdout: PassThrough; stderr: PassThrough; kill: () => boolean }
    child.stdin = new PassThrough(); child.stdout = new PassThrough(); child.stderr = new PassThrough()
    let exited = false
    child.kill = () => { if (!exited) { exited = true; child.emit('close', 0) } return true }
    return child as unknown as ChildProcess
  }
  return { runner, spawner, started, removed }
}

describe('fx-1 worker session handles', () => {
  it('RunScope.use reaps a LinuxWorkerBackend session (container removed) when the body throws; dispose is idempotent', async t => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-fx1-worker-'))
    t.after(() => rmSync(root, { recursive: true, force: true }))
    const docker = hermeticDocker()
    const backend = new LinuxWorkerBackend({ workspace: { id: 'ws-fx1', directory: root }, cell: 'fx1-cell', dockerRunner: docker.runner, sessionSpawner: docker.spawner })
    t.after(() => backend.closeWarmPool())
    let session: WorkerSession | undefined
    await assert.rejects(RunScope.run(async scope => {
      session = await scope.acquire(() => backend.openSession('fx1-assignment', scope.signal), s => s.close())
      assert.equal(typeof session[Symbol.asyncDispose], 'function', 'leased worker sessions are AsyncDisposable')
      throw new Error('specialist failed')
    }), /specialist failed/)
    assert.equal(docker.started.length, 1)
    assert.ok(docker.removed.includes(docker.started[0]!), 'the worker container is removed on scope disposal')
    const removedCount = docker.removed.length
    await session![Symbol.asyncDispose]!()
    await session!.close()
    assert.equal(docker.removed.length, removedCount, 'asyncDispose / close after teardown are no-ops')
    await assert.rejects(session!.exec('true', [], new AbortController().signal), /closed/)
  })

  it('`await using` disposes a LinuxWorkerBackend session directly', async t => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-fx1-worker-'))
    t.after(() => rmSync(root, { recursive: true, force: true }))
    const docker = hermeticDocker()
    const backend = new LinuxWorkerBackend({ workspace: { id: 'ws-fx1b', directory: root }, cell: 'fx1b-cell', dockerRunner: docker.runner, sessionSpawner: docker.spawner })
    t.after(() => backend.closeWarmPool())
    {
      await using session = (await backend.openSession('fx1b-assignment', new AbortController().signal)) as WorkerSession & AsyncDisposable
      assert.ok(session)
    }
    assert.ok(docker.removed.includes(docker.started[0]!))
  })
})

describe('fx-1 worker ast-grep / sg read-only commands', () => {
  it('mirrors the host repo_bash allowlist and refuses rewrite / interactive flags on both sides', () => {
    for (const name of WORKER_AST_GREP_COMMANDS) assert.ok(REPO_BASH_READONLY_COMMANDS.includes(name), `${name} is advertised host-side`)
    for (const flag of ['-U', '--update-all', '-i', '--interactive', '-r', '--rewrite', '--fix', '--rewrite=x']) {
      for (const name of WORKER_AST_GREP_COMMANDS) {
        assert.match(astGrepInvocationViolation(name, ['run', '-p', 'foo($A)', flag], '/repos/app') ?? '', /^readonly_violation/, `${name} ${flag} refused in worker`)
        assert.match(repoBashReadOnlyViolation(`${name} run -p 'foo($A)' ${flag}`) ?? '', /^readonly_violation/, `${name} ${flag} refused on host`)
      }
    }
    assert.match(astGrepInvocationViolation('sg', ['-Ui', '-p', 'x'], '/repos') ?? '', /^readonly_violation: sg -U/, 'clustered short flags are refused')
  })

  it('accepts read-only structural queries confined to /repos and refuses escapes / write subcommands', () => {
    const ok: Array<readonly string[]> = [
      ['run', '--pattern', '$M.findUnique($$$)', '--json=compact', 'src'],
      ['-p', 'foo($A)', '-l', 'ts', '-A3', '.'],
      ['scan', '--inline-rules', 'id: x', '--json'],
      ['scan', '-c', 'sgconfig.yml'],
      ['run', '-p', 'x', '--', '/repos/app/src'],
      ['--version'],
    ]
    for (const args of ok) assert.equal(astGrepInvocationViolation('ast-grep', args, '/repos/app'), undefined, args.join(' '))
    const refused: Array<[readonly string[], string, RegExp]> = [
      [['run', '-p', 'x', '/etc'], '/repos/app', /outside \/repos/],
      [['run', '-p', 'x', '../../etc/passwd'], '/repos/app', /outside \/repos/],
      [['run', '-p', 'x', '--', '/proc/self'], '/repos', /outside \/repos/],
      [['scan', '--config=/etc/sgconfig.yml'], '/repos/app', /--config must name a file inside/],
      [['scan', '-c', '/tmp/x.yml'], '/repos/app', /-c must name a file inside/],
      [['scan', '--rule', '../../../tmp/r.yml'], '/repos/app', /--rule must name a file inside/],
      [['new', 'rule'], '/repos', /subcommand 'new'/],
      [['lsp'], '/repos', /subcommand 'lsp'/],
      [['run', '-p', 'x'], '/work', /runs only inside \/repos/],
      [['run', '-p', 'x'], '/evidence', /runs only inside \/repos/],
    ]
    for (const [args, cwd, re] of refused) assert.match(astGrepInvocationViolation('sg', args, cwd) ?? '', re, `${cwd}: ${args.join(' ')}`)
  })

  it('runs inside the just-bash sandbox with the virtual /repos cwd mapped onto the read-only repos root', async t => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-fx1-sg-'))
    t.after(() => rmSync(root, { recursive: true, force: true }))
    mkdirSync(join(root, 'app', 'src'), { recursive: true })
    writeFileSync(join(root, 'app', 'src', 'a.ts'), 'export const a = 1\n')
    const calls: Array<{ name: string; args: string[]; cwd: string }> = []
    const commands = createAstGrepCommands({
      reposRoot: root,
      run: async (name, args, opts) => {
        calls.push({ name, args, cwd: opts.cwd })
        return { exitCode: args.includes('nomatch') ? 1 : 0, stdout: 'src/a.ts:1:export const a = 1\nsecond\n', stderr: '', durationMs: 1, timedOut: false }
      },
    })
    const { Bash, InMemoryFs, MountableFs, OverlayFs } = await loadJustBash()
    const scratch = new InMemoryFs({})
    scratch.mkdirSync('/work')
    const fs = new MountableFs({ base: scratch, mounts: [{ mountPoint: '/repos', filesystem: new OverlayFs({ root, mountPoint: '/', readOnly: true, allowSymlinks: false }) }] })
    const shell = new Bash({ cwd: '/work', fs, executionLimitProfile: 'hardened', python: false, javascript: false, customCommands: commands })

    const piped = await shell.exec(`cd /repos/app && sg run -p 'export const $A = $B' --json=compact src | head -1`)
    assert.equal(piped.exitCode, 0)
    assert.equal(piped.stdout, 'src/a.ts:1:export const a = 1\n', 'ast-grep output composes with read-only pipelines')
    assert.deepEqual(calls[0], { name: 'sg', args: ['run', '-p', 'export const $A = $B', '--json=compact', 'src'], cwd: join(root, 'app') })

    const noMatch = await shell.exec(`cd /repos && ast-grep run -p nomatch`)
    assert.equal(noMatch.exitCode, 1, 'no-match exit code passes through')
    assert.equal(calls[1]!.cwd, root)

    const rewrite = await shell.exec(`cd /repos/app && sg run -p 'a' -r 'b' -U`)
    assert.equal(rewrite.exitCode, 2)
    assert.match(rewrite.stderr, /^readonly_violation: sg -r/)
    const outside = await shell.exec(`sg run -p a`)
    assert.equal(outside.exitCode, 2, 'cwd /work (scratch) is not the repo')
    assert.equal(calls.length, 2, 'refused invocations never spawn the binary')
  })

  it('every worker sandbox shell registers the ast-grep commands (one-shot and session)', () => {
    const src = readFileSync(join(REPO_ROOT, 'worker/bridge.ts'), 'utf8')
    assert.match(src, /customCommands:\s*createAstGrepCommands\(\)/)
    assert.equal(src.match(/new Bash\(/g)?.length, 1, 'createSandbox is the single shell factory')
    const dockerfile = readFileSync(join(REPO_ROOT, 'worker/Dockerfile'), 'utf8')
    assert.match(dockerfile, /ln -sf "\$\{AST_GREP_BIN\}" \/usr\/local\/bin\/ast-grep/)
    assert.match(dockerfile, /ln -sf "\$\{AST_GREP_BIN\}" \/usr\/local\/bin\/sg/)
  })
})
