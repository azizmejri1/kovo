/**
 * Merge-gate throughput guards (hermetic, < 3s):
 *  1. `scripts/worker-gate.sh` / `scripts/merge-stream.sh` parse (`bash -n`) and print usage.
 *  2. worker-gate resource-aware parallelism: low-CPU / CI job cap for the fast suites, tsc heap sizing
 *     (`--print-parallelism`), and the tsc heap actually reaching the typecheck process.
 *  3. worker-gate parallel phase failure propagation: a failing concurrent phase exits non-zero and is
 *     named in `worker-gate: FAILED_PHASES=` with its log tail, right before the final status line.
 *  4. Degenerate tsc buildinfo stubs never clobber a warm local cache nor get promoted to the host seed.
 *  5. merge-stream speculative pre-gate: lock-free gate, merge lock only for compare + stamp + ff,
 *     base-moved re-merge + re-gate UNDER the carried lock, inherited (ancestor-held) lock, foreign-held
 *     lock timeout, orphaned-lock reclaim, and failing gates reported without ever touching the lock.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawn } from 'node:child_process'
import {
  chmodSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { hostname, tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const WORKER_GATE_SH = join(REPO_ROOT, 'scripts/worker-gate.sh')
const MERGE_STREAM_SH = join(REPO_ROOT, 'scripts/merge-stream.sh')

const GATE_CHECK_STUBS = [
  'check-v8-contamination.ts',
  'check-fixture-contamination.ts',
  'check-direct-db-writes.ts',
  'check-run-scoped-state.ts',
  'check-clones.ts',
  'check-function-growth.ts',
  'check-test-shape.ts',
  'check-security-optional.ts',
  'check-empty-catch.ts',
  'check-exhaustive.ts',
  'check-kernel-purity.ts',
  'check-layer-boundaries.ts',
  'check-boundaries-fast.ts',
  'check-no-prose-regex.ts',
  'check-extension-footprint.ts',
  'check-prod-deps.ts',
  'check-contract-change.ts',
  'check-verdict-flip.ts',
  'check-fix-provenance.ts',
  'check-unwired.ts',
] as const

type TestCtx = { after: (fn: () => void) => void }
interface RunResult {
  status: number | null
  stdout: string
  stderr: string
  out: string
}

function makeTempDir(t: TestCtx, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function gitIn(cwd: string) {
  return (...args: string[]) =>
    execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim()
}

function initRepo(t: TestCtx, prefix: string) {
  const repo = makeTempDir(t, prefix)
  const git = gitIn(repo)
  git('init', '-q', '-b', 'main')
  git('config', 'user.email', 'ops-gate-test@example.invalid')
  git('config', 'user.name', 'Ops Gate Tester')
  git('config', 'commit.gpgsign', 'false')
  return { repo, git }
}

/** Async spawn so `{ concurrency: true }` describes really overlap. */
function run(
  cmd: string,
  args: string[],
  cwd: string,
  env: NodeJS.ProcessEnv,
  timeout = 30_000,
): Promise<RunResult> {
  return new Promise((done, reject) => {
    const child = spawn(cmd, args, { cwd, env, timeout, stdio: ['ignore', 'pipe', 'pipe'] })
    let stdout = ''
    let stderr = ''
    child.stdout.setEncoding('utf8').on('data', (d: string) => {
      stdout += d
    })
    child.stderr.setEncoding('utf8').on('data', (d: string) => {
      stderr += d
    })
    child.on('error', reject)
    child.on('close', status => done({ status, stdout, stderr, out: `${stdout}\n${stderr}` }))
  })
}

function gateEnv(extra: Record<string, string> = {}): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    KOVO_TSC_INCREMENTAL: '0',
    FAST_SLEEP_S: '0',
    ...extra,
  }
  for (const k of [
    'KOVO_GATE_FULL',
    'KOVO_GATE_BASE_REF',
    'KOVO_CONTRACT_BASE',
    'NODE_OPTIONS',
    'CI',
    'KOVO_FAST_TEST_JOBS',
  ]) {
    if (!(k in extra)) delete env[k]
  }
  return env
}

/** Mini repo carrying the REAL worker-gate.sh plus stub checks (`STUB_FAIL=<script>` makes one fail). */
function createGateRepo(t: TestCtx, typecheckBody = 'process.exit(0)') {
  const { repo, git } = initRepo(t, 'ops-gate-')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  mkdirSync(join(repo, 'src/server'), { recursive: true })
  copyFileSync(WORKER_GATE_SH, join(repo, 'scripts/worker-gate.sh'))
  writeFileSync(join(repo, '.gitignore'), '/.kovo/\n/node_modules/\n')
  writeFileSync(join(repo, 'scripts/typecheck-stub.mjs'), `${typecheckBody}\n`)
  writeFileSync(
    join(repo, 'package.json'),
    JSON.stringify({
      name: 'ops-gate',
      private: true,
      type: 'module',
      scripts: { check: 'node scripts/typecheck-stub.mjs' },
    }) + '\n',
  )
  for (const name of GATE_CHECK_STUBS) {
    writeFileSync(
      join(repo, 'scripts', name),
      `const me = ${JSON.stringify(name)}\n` +
        `if (process.env.STUB_FAIL === me) { console.log('STUB_FAILURE: ' + me); console.log('detail line for ' + me); process.exit(1) }\n` +
        `console.log('PASS: ' + me)\n`,
    )
  }
  writeFileSync(
    join(repo, 'scripts/run-fast-tests.sh'),
    '#!/usr/bin/env bash\nsleep "${FAST_SLEEP_S:-0}"\necho "FAST_SUITES_DONE jobs=${KOVO_FAST_TEST_JOBS:-unset}"\n',
  )
  chmodSync(join(repo, 'scripts/run-fast-tests.sh'), 0o755)
  writeFileSync(
    join(repo, 'src/server/execution.ts'),
    'export function evaluateDispatchStop() {}\nexport function planMultiTrialExpansion() {}\n',
  )
  writeFileSync(
    join(repo, 'src/server/store.ts'),
    "export const a = 'invariant.confirmation_evidence'\nexport const b = 'findings_confirmation_evidence_insert'\nexport function enforceConfirmationEvidence() {}\n",
  )
  git('add', '.')
  git('commit', '-q', '-m', 'mini gate repo')
  return { repo, git }
}

const lastLine = (s: string) => s.trimEnd().split('\n').at(-1) ?? ''

describe(
  'worker-gate.sh: syntax, parallelism plan, phase failure propagation',
  { concurrency: true },
  () => {
    test('bash -n parses both scripts; --help prints usage for both', async () => {
      const syntax = await run(
        'bash',
        ['-n', WORKER_GATE_SH, MERGE_STREAM_SH],
        REPO_ROOT,
        process.env,
      )
      assert.equal(syntax.status, 0, syntax.stderr)
      const wg = await run('bash', [WORKER_GATE_SH, '--help'], REPO_ROOT, process.env)
      assert.equal(wg.status, 0)
      assert.match(wg.stdout, /--print-parallelism/)
      assert.match(wg.stdout, /FAILED_PHASES/)
      const ms = await run('bash', [MERGE_STREAM_SH, '--help'], REPO_ROOT, process.env)
      assert.equal(ms.status, 0)
      assert.match(ms.stdout, /--merge-lock <dir\|off>/)
      assert.match(ms.stdout, /speculative pre-gate/)
    })

    test('--print-parallelism: low-CPU / CI guard caps fast-suite jobs; explicit env and NODE_OPTIONS win', async () => {
      const plan = async (extra: Record<string, string>) => {
        const r = await run(
          'bash',
          [WORKER_GATE_SH, '--print-parallelism'],
          REPO_ROOT,
          gateEnv(extra),
        )
        assert.equal(r.status, 0, r.stderr)
        return JSON.parse(r.stdout) as Record<string, unknown>
      }
      const [twoCpu, fourCpu, tinyRam, bigCi, bigHost, envJobs, nodeOpts] = await Promise.all([
        plan({ KOVO_GATE_CPUS: '2', KOVO_GATE_MEM_MB: '7000' }),
        plan({ KOVO_GATE_CPUS: '4', KOVO_GATE_MEM_MB: '16000' }),
        plan({ KOVO_GATE_CPUS: '2', KOVO_GATE_MEM_MB: '2000' }),
        plan({ KOVO_GATE_CPUS: '64', KOVO_GATE_MEM_MB: '262144', CI: 'true' }),
        plan({ KOVO_GATE_CPUS: '32', KOVO_GATE_MEM_MB: '65536' }),
        plan({ KOVO_GATE_CPUS: '2', KOVO_FAST_TEST_JOBS: '6' }),
        plan({ KOVO_GATE_CPUS: '32', NODE_OPTIONS: '--max-old-space-size=12000' }),
      ])
      assert.deepEqual(
        [twoCpu.lowCpu, twoCpu.fastTestJobs, twoCpu.fastTestJobsSource, twoCpu.tscHeapMb],
        [true, 2, 'low-cpu-guard', 4200],
      )
      assert.deepEqual([fourCpu.lowCpu, fourCpu.fastTestJobs, fourCpu.tscHeapMb], [true, 3, 8192])
      assert.deepEqual(
        [tinyRam.fastTestJobs, tinyRam.tscHeapMb],
        [1, 4096],
        'RAM-bound: one job per ~1.5 GiB, heap floor 4096',
      )
      assert.deepEqual(
        [bigCi.ci, bigCi.lowCpu, bigCi.fastTestJobs],
        [true, true, 24],
        'CI never exceeds the 24-job ceiling',
      )
      assert.deepEqual(
        [bigHost.lowCpu, bigHost.fastTestJobs, bigHost.fastTestJobsSource],
        [false, null, 'run-fast-tests-default'],
      )
      assert.deepEqual([envJobs.fastTestJobs, envJobs.fastTestJobsSource], [6, 'env'])
      assert.deepEqual([nodeOpts.tscHeapMb, nodeOpts.tscHeapSource], [null, 'NODE_OPTIONS'])
    })

    test('all-green: per-phase summary rows, tsc heap reaches the typecheck, low-CPU job cap reaches the suites', async t => {
      const { repo } = createGateRepo(
        t,
        "console.log('TSC_NODE_OPTIONS=' + (process.env.NODE_OPTIONS ?? ''))",
      )
      const res = await run(
        'bash',
        ['scripts/worker-gate.sh'],
        repo,
        gateEnv({ KOVO_GATE_CPUS: '2', KOVO_GATE_MEM_MB: '7000', KOVO_TSC_HEAP_MB: '5000' }),
      )
      assert.equal(res.status, 0, res.out)
      assert.match(res.out, /TSC_NODE_OPTIONS=.*--max-old-space-size=5000/)
      assert.match(res.out, /FAST_SUITES_DONE jobs=2/)
      assert.match(
        res.out,
        /parallelism: cpus=2 .*low_cpu=1 fast_jobs=2 \(low-cpu-guard\) tsc_heap=5000MB \(env\)/,
      )
      assert.match(res.out, /== phase summary\n(?:.*\n)*\s+PASS\s+[\d.]+s\s+typecheck\n/)
      assert.match(res.out, /\s+PASS\s+(?:[\d.]+|-)s\s+static checks \(\d+\/\d+\)/)
      assert.match(res.out, /\s+PASS\s+[\d.]+s\s+fast behavioral suites/)
      assert.doesNotMatch(res.out, /FAILED_PHASES/)
      assert.match(lastLine(res.stdout), /^worker-gate: PASS \(\d+s\)$/)
    })

    test('a failing concurrent phase exits non-zero and is named with its log tail before the final line', async t => {
      const { repo } = createGateRepo(t)
      const [unwired, statik] = await Promise.all([
        run(
          'bash',
          ['scripts/worker-gate.sh'],
          repo,
          gateEnv({ STUB_FAIL: 'check-unwired.ts', FAST_SLEEP_S: '5' }),
        ),
        run(
          'bash',
          ['scripts/worker-gate.sh', '--preflight'],
          repo,
          gateEnv({ STUB_FAIL: 'check-clones.ts' }),
        ),
      ])
      assert.notEqual(unwired.status, 0, unwired.out)
      assert.match(
        unwired.out,
        /worker-gate: FAILED_PHASES=unwired-export ratchet; fast behavioral suites \(fail-fast after 'unwired-export ratchet'\)/,
      )
      assert.match(
        unwired.out,
        /-- FAIL unwired-export ratchet \(last 12 log lines\)\n\s+\| STUB_FAILURE: check-unwired\.ts\n\s+\| detail line for check-unwired\.ts/,
      )
      assert.match(unwired.out, /\s+KILLED\s+-s\s+fast behavioral suites/)
      assert.match(lastLine(unwired.stdout), /^worker-gate: FAIL \(\d+s\)$/)

      assert.notEqual(statik.status, 0, statik.out)
      assert.match(
        statik.out,
        /worker-gate: FAILED_PHASES=static: clone & safety-primitive dedup ratchet\n/,
      )
      assert.match(
        statik.out,
        /-- FAIL static: clone & safety-primitive dedup ratchet \(last 12 log lines\)\n\s+\| STUB_FAILURE: check-clones\.ts/,
      )
      assert.doesNotMatch(
        statik.out,
        /\s+PASS\s+\S+\s+static checks \(/,
        'no aggregate static PASS row when one check failed',
      )
      assert.match(lastLine(statik.stdout), /^worker-gate: PREFLIGHT FAIL /)
    })

    test('a degenerate host tsc seed never clobbers a valid local buildinfo', async t => {
      const { repo } = createGateRepo(t)
      const binDir = join(repo, 'node_modules/.bin')
      mkdirSync(binDir, { recursive: true })
      writeFileSync(join(binDir, 'tsc'), '#!/usr/bin/env bash\necho "TSC_STUB_RAN"\n')
      chmodSync(join(binDir, 'tsc'), 0o755)
      const local = join(repo, '.kovo/tsc.tsbuildinfo')
      mkdirSync(join(repo, '.kovo'), { recursive: true })
      const warm = JSON.stringify({ version: '5.9.3', fileNames: ['../src/server/store.ts'] })
      writeFileSync(local, warm)
      const seed = join(makeTempDir(t, 'ops-seed-'), 'main.tsbuildinfo')
      writeFileSync(seed, '{"fileNames":[]}\n')
      const future = new Date(Date.now() + 60_000)
      utimesSync(seed, future, future)
      const res = await run(
        'bash',
        ['scripts/worker-gate.sh', '--preflight'],
        repo,
        gateEnv({ KOVO_TSC_INCREMENTAL: '1', KOVO_TSC_CACHE_FILE: seed }),
      )
      assert.equal(res.status, 0, res.out)
      assert.match(res.out, /TSC_STUB_RAN/)
      assert.equal(
        readFileSync(local, 'utf8'),
        warm,
        'valid local buildinfo survives a degenerate seed',
      )
    })
  },
)

// ================================================================================================
// merge-stream.sh speculative pre-gate
// ================================================================================================

function createMergeRepo(t: TestCtx) {
  const { repo, git } = initRepo(t, 'ops-merge-')
  writeFileSync(join(repo, 'base.txt'), 'base\n')
  git('add', '.')
  git('commit', '-q', '-m', 'initial main')
  const baseSha = git('rev-parse', 'main')
  git('checkout', '-q', '-b', 'feat/x')
  writeFileSync(join(repo, 'x.txt'), 'x\n')
  git('add', '.')
  git('commit', '-q', '-m', 'x: add x.txt')
  git('checkout', '-q', '-b', 'feat/sibling', 'main')
  writeFileSync(join(repo, 'sibling.txt'), 'sibling\n')
  git('add', '.')
  git('commit', '-q', '-m', 'sibling: lands while the gate runs')
  git('checkout', '-q', '--detach', 'main')
  const dir = makeTempDir(t, 'ops-merge-state-')
  const lockDir = join(dir, 'merge.lock')
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    KOVO_GATE_STATE_DIR: dir,
    KOVO_MERGE_WARM_SLOTS: '0',
    KOVO_NO_REMOTE_SYNC: '1',
    KOVO_MERGE_STREAM_VERBOSE: '1',
    KOVO_TSC_CACHE_FILE: join(dir, 'seed.tsbuildinfo'),
    KOVO_MERGE_LOCK_DIR: lockDir,
    GATE_TRACE: join(dir, 'gate-trace'),
  }
  delete env.KOVO_GATE_FULL
  delete env.KOVO_MERGE_LOCK_HELD
  delete env.KOVO_MAIN_GUARD_OVERRIDE
  const trace = () =>
    existsSync(env.GATE_TRACE!) ? readFileSync(env.GATE_TRACE!, 'utf8').trim().split('\n') : []
  // Every gate run records whether the merge lock was held while it ran.
  const traceGate =
    'if [ -d "$KOVO_MERGE_LOCK_DIR" ]; then echo locked >> "$GATE_TRACE"; else echo unlocked >> "$GATE_TRACE"; fi'
  return {
    repo,
    git,
    baseSha,
    env,
    lockDir,
    trace,
    traceGate,
    sibling: git('rev-parse', 'feat/sibling'),
  }
}

const MS_ARGS = ['feat/x', '--base', 'main', '--skip-ci-check', '--skip-kernel-review', '--json']

function holdProcess(t: TestCtx): number {
  const child = spawn('sleep', ['30'], { stdio: 'ignore', detached: true })
  t.after(() => {
    try {
      process.kill(child.pid!, 'SIGKILL')
    } catch {
      /* already gone */
    }
  })
  return child.pid!
}

function writeLock(lockDir: string, pid: number) {
  mkdirSync(lockDir)
  writeFileSync(
    join(lockDir, 'owner.json'),
    JSON.stringify({ pid, host: hostname(), at: new Date().toISOString() }),
  )
}

describe('merge-stream.sh speculative pre-gate + merge lock', { concurrency: true }, () => {
  test('base unchanged: gate runs lock-free, lock only for stamp + fast-forward, then released', async t => {
    const { repo, git, env, lockDir, trace, traceGate } = createMergeRepo(t)
    const res = await run('bash', [MERGE_STREAM_SH, ...MS_ARGS, '--gate-cmd', traceGate], repo, env)
    assert.equal(res.status, 0, res.out)
    const parsed = JSON.parse(lastLine(res.stdout)) as { status: string; newSha: string }
    assert.equal(parsed.status, 'PASS')
    assert.equal(git('rev-parse', 'main'), parsed.newSha)
    assert.deepEqual(trace(), ['unlocked'], 'the speculative gate never holds the merge lock')
    assert.match(
      res.stderr,
      /speculative gate base [0-9a-f]{8} still current \(merge lock: owned, waited 0s\)/,
    )
    assert.match(
      git('notes', '--ref=refs/notes/merge-gate', 'show', parsed.newSha),
      /^merge-gate: PASS [0-9a-f]{64} [0-9a-f]{40}$/,
    )
    assert.equal(existsSync(lockDir), false, 'owned lock released on exit')
  })

  test('base moved: re-merge onto CURR_BASE and re-gate UNDER the carried lock; never lands ungated', async t => {
    const { repo, git, env, lockDir, trace, traceGate, sibling, baseSha } = createMergeRepo(t)
    const mark = join(env.KOVO_GATE_STATE_DIR!, 'raced')
    const gate = `${traceGate}; if [ ! -e "${mark}" ]; then : > "${mark}"; git -C "${repo}" update-ref refs/heads/main ${sibling} ${baseSha}; fi`
    const res = await run('bash', [MERGE_STREAM_SH, ...MS_ARGS, '--gate-cmd', gate], repo, env)
    assert.equal(res.status, 0, res.out)
    assert.match(res.stderr, /BASE_MOVED retry 1\/1/)
    assert.deepEqual(
      trace(),
      ['unlocked', 'locked'],
      'speculative pass lock-free; base-moved re-gate under the lock',
    )
    const parsed = JSON.parse(lastLine(res.stdout)) as {
      status: string
      oldSha: string
      newSha: string
    }
    assert.equal(parsed.status, 'PASS')
    assert.equal(parsed.oldSha, sibling)
    assert.equal(git('rev-parse', 'main'), parsed.newSha)
    assert.equal(git('show', 'main:sibling.txt'), 'sibling')
    assert.equal(git('show', 'main:x.txt'), 'x')
    assert.equal(existsSync(lockDir), false, 'carried lock released after the retry landed')
  })

  test('lock held by an ancestor (caller serializes us) is inherited, never awaited or released', async t => {
    const { repo, git, env, lockDir, traceGate } = createMergeRepo(t)
    writeLock(lockDir, process.pid)
    const res = await run('bash', [MERGE_STREAM_SH, ...MS_ARGS, '--gate-cmd', traceGate], repo, {
      ...env,
      KOVO_MERGE_LOCK_WAIT_SEC: '1',
    })
    assert.equal(res.status, 0, res.out)
    assert.match(res.stderr, /merge lock: inherited/)
    assert.equal(
      git('rev-parse', 'main'),
      (JSON.parse(lastLine(res.stdout)) as { newSha: string }).newSha,
    )
    assert.equal(existsSync(join(lockDir, 'owner.json')), true, "caller's lock left in place")
  })

  test('foreign live holder: speculative PASS then LOCK_TIMEOUT, base untouched; failing gate never waits', async t => {
    const { repo, git, env, lockDir, baseSha } = createMergeRepo(t)
    writeLock(lockDir, holdProcess(t))
    const [timeout, failing] = await Promise.all([
      run('bash', [MERGE_STREAM_SH, ...MS_ARGS, '--gate-cmd', 'true'], repo, {
        ...env,
        KOVO_MERGE_LOCK_WAIT_SEC: '1',
      }),
      run('bash', [MERGE_STREAM_SH, ...MS_ARGS, '--gate-cmd', 'exit 7'], repo, {
        ...env,
        KOVO_MERGE_LOCK_WAIT_SEC: '60',
      }),
    ])
    assert.equal(timeout.status, 1, timeout.out)
    assert.equal(
      (JSON.parse(lastLine(timeout.stdout)) as { status: string }).status,
      'LOCK_TIMEOUT',
    )
    assert.match(timeout.stderr, /speculative gate PASSED; waiting for merge lock/)
    assert.equal(failing.status, 7, failing.out)
    assert.equal((JSON.parse(lastLine(failing.stdout)) as { status: string }).status, 'GATE_FAILED')
    assert.doesNotMatch(failing.stderr, /waiting for merge lock/)
    assert.equal(git('rev-parse', 'main'), baseSha, 'base untouched')
    assert.equal(existsSync(join(lockDir, 'owner.json')), true, "foreign holder's lock untouched")
  })

  test('orphaned lock (dead same-host owner) is reclaimed; --merge-lock off skips the lock entirely', async t => {
    const { repo, git, env, lockDir, traceGate } = createMergeRepo(t)
    const dead = spawn('true')
    await new Promise(r => dead.on('close', r))
    writeLock(lockDir, dead.pid!)
    const res = await run('bash', [MERGE_STREAM_SH, ...MS_ARGS, '--gate-cmd', traceGate], repo, env)
    assert.equal(res.status, 0, res.out)
    assert.match(res.stderr, /reclaiming orphaned merge lock/)
    assert.equal(existsSync(lockDir), false)

    git('checkout', '-q', '-b', 'feat/y', 'feat/x')
    writeFileSync(join(repo, 'y.txt'), 'y\n')
    git('add', '.')
    git('commit', '-q', '-m', 'y')
    git('checkout', '-q', '--detach', 'main')
    const off = await run(
      'bash',
      [MERGE_STREAM_SH, 'feat/y', ...MS_ARGS.slice(1), '--merge-lock', 'off', '--gate-cmd', 'true'],
      repo,
      env,
    )
    assert.equal(off.status, 0, off.out)
    assert.match(off.stderr, /merge lock: disabled/)
  })

  test('a degenerate merged-tree buildinfo is never promoted to the host tsc seed; a real one is', async t => {
    const { repo, git, env } = createMergeRepo(t)
    const seed = env.KOVO_TSC_CACHE_FILE!
    const stub = 'mkdir -p .kovo && echo \'{"fileNames":[]}\' > .kovo/tsc.tsbuildinfo'
    const bad = await run(
      'bash',
      [MERGE_STREAM_SH, ...MS_ARGS, '--dry-run', '--gate-cmd', stub],
      repo,
      env,
    )
    assert.equal(bad.status, 0, bad.out)
    const landed = await run('bash', [MERGE_STREAM_SH, ...MS_ARGS, '--gate-cmd', stub], repo, env)
    assert.equal(landed.status, 0, landed.out)
    assert.equal(existsSync(seed), false, 'degenerate stub never reaches the host seed')

    git('checkout', '-q', '-b', 'feat/z', 'main')
    writeFileSync(join(repo, 'z.txt'), 'z\n')
    git('add', '.')
    git('commit', '-q', '-m', 'z')
    git('checkout', '-q', '--detach', 'main')
    const real = `mkdir -p .kovo && echo '{"version":"5.9.3","fileNames":["a.ts"]}' > .kovo/tsc.tsbuildinfo`
    const good = await run(
      'bash',
      [MERGE_STREAM_SH, 'feat/z', ...MS_ARGS.slice(1), '--gate-cmd', real],
      repo,
      env,
    )
    assert.equal(good.status, 0, good.out)
    assert.deepEqual(JSON.parse(readFileSync(seed, 'utf8')), {
      version: '5.9.3',
      fileNames: ['a.ts'],
    })
  })
})
