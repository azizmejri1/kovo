/**
 * Acceleration 2: host-sized 18G default worker MemoryMax (dispatch-worker.mjs), incremental warm-farm
 * git-bundle sync (scripts/sync-warm-farm.sh), and opt-in post-landing --push / --sync-warm-farm hooks
 * in merge-stream.sh + merge-batch.mjs (run only after a PASS fast-forward; never fatal).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'

type Mod = Record<string, any>
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SYNC_SH = join(REPO_ROOT, 'scripts/sync-warm-farm.sh')
const MERGE_STREAM_SH = join(REPO_ROOT, 'scripts/merge-stream.sh')
const dw: Mod = await import(pathToFileURL(join(REPO_ROOT, 'scripts/dispatch-worker.mjs')).href)
const mb: Mod = await import(pathToFileURL(join(REPO_ROOT, 'scripts/merge-batch.mjs')).href)

const G = 1024 ** 3
const GIT_ENV: NodeJS.ProcessEnv = {
  ...process.env,
  GIT_AUTHOR_NAME: 'accel-test',
  GIT_AUTHOR_EMAIL: 'accel@test.local',
  GIT_COMMITTER_NAME: 'accel-test',
  GIT_COMMITTER_EMAIL: 'accel@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
for (const k of [
  'KOVO_MERGE_AUTO_PUSH',
  'KOVO_MERGE_AUTO_SYNC_FARM',
  'KOVO_SYNC_WARM_FARM_BIN',
  'KOVO_WARM_FARM_HOST',
  'KOVO_REMOTE_REPO_DIR',
])
  delete GIT_ENV[k]

function tempDir(t: TestContext, prefix: string): string {
  const d = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

function gitIn(cwd: string) {
  return (...args: string[]) => {
    const r = spawnSync('git', args, { cwd, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
}

function commitFile(cwd: string, file: string, body: string) {
  const git = gitIn(cwd)
  writeFileSync(join(cwd, file), body)
  git('add', '-A')
  git('commit', '-q', '-m', `add ${file}`)
}

function writeExec(path: string, body: string) {
  writeFileSync(path, body)
  chmodSync(path, 0o755)
}

describe('dispatch-worker: host-sized default MemoryMax', () => {
  test('>= 64 GiB -> 18G, < 64 GiB / unknown -> 12G', () => {
    assert.equal(dw.resolveDefaultWorkerMemMax(92 * 1e9), '18G')
    assert.equal(dw.resolveDefaultWorkerMemMax(64 * G), '18G')
    assert.equal(dw.resolveDefaultWorkerMemMax(64 * G - 1), '12G')
    assert.equal(dw.resolveDefaultWorkerMemMax(32 * G), '12G')
    assert.equal(dw.resolveDefaultWorkerMemMax(undefined), '12G')
    assert.equal(dw.resolveDefaultWorkerMemMax(Number.NaN), '12G')
  })

  test('explicit --mem-max / --mem-tier heavy / KOVO_WORKER_MEM_MAX keep winning over the host default', () => {
    const big = { totalMemBytes: 92 * 1e9 }
    const def = dw.resolveDispatchMemCapConfig({}, {}, big)
    assert.equal(def.memMax, '18G')
    assert.equal(def.memMaxBytes, 18 * G)
    assert.equal(def.source, 'default:host-ram>=64GiB')
    const small = dw.resolveDispatchMemCapConfig({}, {}, { totalMemBytes: 16 * G })
    assert.equal(small.memMax, '12G')
    assert.equal(small.source, 'default')
    const envWins = dw.resolveDispatchMemCapConfig({}, { KOVO_WORKER_MEM_MAX: '12G' }, big)
    assert.equal(envWins.memMaxBytes, 12 * G)
    assert.equal(envWins.source, 'KOVO_WORKER_MEM_MAX')
    assert.equal(dw.resolveDispatchMemCapConfig({ memTier: 'heavy' }, {}, big).memMaxBytes, 32 * G)
    assert.equal(
      dw.resolveDispatchMemCapConfig({ memMax: '4G' }, { KOVO_WORKER_MEM_MAX: '8G' }, big)
        .memMaxBytes,
      4 * G,
    )
  })

  test('hermetic: without an injected RAM size, node --test never probes the host (stays 12G)', () => {
    const c = dw.resolveDispatchMemCapConfig({}, { NODE_TEST_CONTEXT: 'child' })
    assert.equal(c.memMax, '12G')
    assert.equal(c.source, 'default')
  })

  test('runDispatch --dry-run plan carries the host-sized cap', async t => {
    const wt = tempDir(t, 'kovo-accel-dw-')
    const sink = { write: () => true }
    const res = await dw.runDispatch(
      ['--dry-run', '--worktree', wt, '--prompt', 'x', '--no-preamble'],
      {
        env: { ...process.env, KOVO_WORKER_REGISTRY: '0', KOVO_WORKER_MEM_MAX: '' },
        stdout: sink,
        stderr: sink,
        totalMemBytes: 92 * 1e9,
      },
    )
    assert.equal(res.exitCode, 0)
    assert.equal(res.plan.memCap.memMax, '18G')
    assert.equal(res.plan.memCap.memMaxBytes, 18 * G)
  })
})

/** Local "remote": a fake ssh that drops options, rejects host `offline` (exit 255), and runs the command under FAKE_HOME. */
function farm(t: TestContext) {
  const root = tempDir(t, 'kovo-accel-farm-')
  const bin = join(root, 'bin')
  const home = join(root, 'home')
  const local = join(root, 'local')
  const scratch = join(root, 'scratch')
  for (const d of [bin, home, local]) mkdirSync(d, { recursive: true })
  writeExec(
    join(bin, 'ssh'),
    [
      '#!/usr/bin/env bash',
      'while [[ $# -gt 0 && "$1" != "--" ]]; do shift; done; shift; host="$1"; shift',
      '[[ "$host" == offline ]] && exit 255',
      'HOME="$FAKE_HOME" exec bash -c "$1"',
      '',
    ].join('\n'),
  )
  const git = gitIn(local)
  git('init', '-q', '-b', 'main')
  commitFile(local, 'a.txt', 'a\n')
  const remote = join(home, 'guardian-lab', 'repo')
  mkdirSync(dirname(remote), { recursive: true })
  assert.equal(spawnSync('git', ['clone', '-q', local, remote], { env: GIT_ENV }).status, 0)
  const env: NodeJS.ProcessEnv = {
    ...GIT_ENV,
    KOVO_SSH_BIN: join(bin, 'ssh'),
    FAKE_HOME: home,
    KOVO_TMPDIR: scratch,
  }
  const sync = (...args: string[]) =>
    spawnSync('bash', [SYNC_SH, ...args], { cwd: local, env, encoding: 'utf8', timeout: 30_000 })
  return { root, home, local, remote, scratch, git, sync, remoteGit: gitIn(remote) }
}

describe('sync-warm-farm.sh', () => {
  test('--dry-run prints an incremental plan and sends nothing', t => {
    const f = farm(t)
    const before = f.remoteGit('rev-parse', 'HEAD')
    commitFile(f.local, 'b.txt', 'b\n')
    commitFile(f.local, 'c.txt', 'c\n')
    const r = f.sync('--host', 'kovo-worker-1', '--dry-run')
    assert.equal(r.status, 0, r.stderr)
    assert.match(
      r.stdout,
      /^sync-warm-farm: PLAN host=kovo-worker-1 ref=main mode=incremental remote=[0-9a-f]{12} local=[0-9a-f]{12} range=[0-9a-f]{12}\.\.main commits=2 repo=~\/guardian-lab\/repo \(dry-run: nothing sent\)\n$/,
    )
    assert.equal(f.remoteGit('rev-parse', 'HEAD'), before)
  })

  test('incremental round trip, then ALREADY_SYNCED with 0 bytes; scratch stays under KOVO_TMPDIR and is cleaned', t => {
    const f = farm(t)
    for (let i = 0; i < 3; i += 1) commitFile(f.local, `f${i}.txt`, `${i}\n`)
    writeFileSync(join(f.local, 'untracked-secret.txt'), 'never sent\n')
    const r = f.sync('--host', 'kovo-worker-1')
    assert.equal(r.status, 0, r.stderr)
    const m =
      /^sync-warm-farm: SYNCED host=kovo-worker-1 ref=main mode=incremental [0-9a-f]{12}\.\.[0-9a-f]{12} bytes=(\d+)$/m.exec(
        r.stdout,
      )
    assert.ok(m, r.stdout)
    assert.ok(Number(m[1]) < 50_000, `incremental bundle is tiny (${m[1]} B)`)
    assert.equal(f.remoteGit('rev-parse', 'HEAD'), f.git('rev-parse', 'HEAD'))
    assert.equal(f.remoteGit('status', '--porcelain'), '')
    assert.ok(!existsSync(join(f.remote, 'untracked-secret.txt')))
    assert.deepEqual(readdirSync(f.scratch), [], 'bundle scratch removed')
    const again = f.sync('--host', 'kovo-worker-1')
    assert.equal(again.status, 0, again.stderr)
    assert.match(
      again.stdout,
      /^sync-warm-farm: ALREADY_SYNCED host=kovo-worker-1 ref=main sha=[0-9a-f]{12} bytes=0$/m,
    )
  })

  test('full bundle when the remote lacks the ancestor (empty bare repo), incremental afterwards', t => {
    const f = farm(t)
    assert.equal(
      spawnSync('git', ['init', '-q', '--bare', join(f.home, 'mirror.git')], { env: GIT_ENV })
        .status,
      0,
    )
    const full = f.sync('--host', 'h', '--remote-repo', '~/mirror.git')
    assert.equal(full.status, 0, full.stderr)
    assert.match(full.stdout, /SYNCED host=h ref=main mode=full none\.\.[0-9a-f]{12} bytes=\d+/)
    commitFile(f.local, 'd.txt', 'd\n')
    const inc = f.sync('--host', 'h', '--remote-repo', '~/mirror.git')
    assert.equal(inc.status, 0, inc.stderr)
    assert.match(inc.stdout, /mode=incremental/)
    assert.equal(gitIn(join(f.home, 'mirror.git'))('rev-parse', 'HEAD'), f.git('rev-parse', 'HEAD'))
  })

  test('REMOTE_AHEAD never rewinds; offline host exits 75; unsafe args are usage errors', t => {
    const f = farm(t)
    commitFile(f.remote, 'remote-only.txt', 'r\n')
    f.git('fetch', '-q', f.remote, 'main')
    f.git('branch', '-q', 'ahead', 'FETCH_HEAD')
    const remoteHead = f.remoteGit('rev-parse', 'HEAD')
    const ahead = f.sync('--host', 'h')
    assert.equal(ahead.status, 1)
    assert.match(ahead.stdout, /^sync-warm-farm: REMOTE_AHEAD /)
    assert.equal(f.remoteGit('rev-parse', 'HEAD'), remoteHead)
    const off = f.sync('--host', 'offline')
    assert.equal(off.status, 75)
    assert.match(off.stdout, /^sync-warm-farm: UNREACHABLE host=offline/)
    for (const bad of [
      ['--remote-repo', '/x;rm -rf ~'],
      ['--remote-repo', 'relative/path'],
      ['--host', 'a b'],
      ['--ref', 'no such ref'],
      ['--bogus'],
    ]) {
      const r = f.sync(...bad)
      assert.equal(r.status, 2, `${bad.join(' ')}: ${r.stdout}${r.stderr}`)
    }
  })
})

describe('sync-warm-farm.sh fast-forward-only guard', () => {
  test('unrelated remote history -> NON_FAST_FORWARD, remote untouched; --force overwrites', t => {
    const f = farm(t)
    // Replace the remote with an unrelated history (the hermetic temp-repo leak scenario).
    rmSync(f.remote, { recursive: true, force: true })
    mkdirSync(f.remote, { recursive: true })
    const rg = gitIn(f.remote)
    rg('init', '-q', '-b', 'main')
    commitFile(f.remote, 'farm-only.txt', 'precious\n')
    const farmHead = rg('rev-parse', 'HEAD')
    const r = f.sync('--host', 'kovo-worker-1')
    assert.equal(r.status, 1, r.stdout + r.stderr)
    assert.match(
      r.stdout,
      /^sync-warm-farm: NON_FAST_FORWARD host=kovo-worker-1 ref=main mode=full .*reason=non_fast_forward/m,
    )
    assert.equal(rg('rev-parse', 'HEAD'), farmHead, 'remote HEAD untouched')
    assert.ok(existsSync(join(f.remote, 'farm-only.txt')), 'no reset --hard')
    assert.equal(rg('for-each-ref', 'refs/kovo-warm-sync/'), '', 'staging ref cleaned up')
    const forced = f.sync('--host', 'kovo-worker-1', '--force')
    assert.equal(forced.status, 0, forced.stderr)
    assert.match(forced.stdout, /SYNCED host=kovo-worker-1 ref=main mode=full/)
    assert.equal(rg('rev-parse', 'HEAD'), f.git('rev-parse', 'HEAD'))
  })

  test('diverged remote known locally -> NON_FAST_FORWARD before anything is sent (dry-run too)', t => {
    const f = farm(t)
    commitFile(f.remote, 'remote-only.txt', 'r\n')
    f.git('fetch', '-q', f.remote, 'main')
    commitFile(f.local, 'local-only.txt', 'l\n')
    const remoteHead = f.remoteGit('rev-parse', 'HEAD')
    for (const extra of [[], ['--dry-run']]) {
      const r = f.sync('--host', 'h', ...extra)
      assert.equal(r.status, 1, r.stdout + r.stderr)
      assert.match(
        r.stdout,
        /^sync-warm-farm: NON_FAST_FORWARD host=h ref=main .*reason=non_fast_forward/m,
      )
      assert.equal(f.remoteGit('rev-parse', 'HEAD'), remoteHead)
    }
    assert.ok(!existsSync(f.scratch) || readdirSync(f.scratch).length === 0, 'no bundle built')
  })
})

describe('merge hook env opt-ins are scrubbed before any gate subprocess', () => {
  test('consumeMergeHookEnv reads then deletes both keys', () => {
    const env: NodeJS.ProcessEnv = {
      KOVO_MERGE_AUTO_PUSH: '1',
      KOVO_MERGE_AUTO_SYNC_FARM: '1',
      KEEP: 'x',
    }
    assert.deepEqual(mb.consumeMergeHookEnv(env), { push: true, syncWarmFarm: true })
    assert.deepEqual(env, { KEEP: 'x' })
    assert.deepEqual(mb.MERGE_HOOK_ENV_KEYS, ['KOVO_MERGE_AUTO_PUSH', 'KOVO_MERGE_AUTO_SYNC_FARM'])
  })

  test('runMergeBatch: the default gate child env never carries the opt-ins', async t => {
    const repo = tempDir(t, 'kovo-accel-mb-env-')
    const stateDir = tempDir(t, 'kovo-accel-mb-env-state-')
    const dump = join(stateDir, 'gate-env.txt')
    const git = gitIn(repo)
    git('init', '-q', '-b', 'main')
    commitFile(repo, 'base.txt', 'base\n')
    git('checkout', '-q', '-b', 'b1')
    commitFile(repo, 'b1.txt', '1\n')
    git('checkout', '-q', 'main')
    const saved = Object.fromEntries(
      [...mb.MERGE_HOOK_ENV_KEYS, 'KOVO_MERGE_BATCH_GATE_CMD'].map((k: string) => [
        k,
        process.env[k],
      ]),
    )
    t.after(() => {
      for (const [k, v] of Object.entries(saved)) {
        if (v === undefined) delete process.env[k]
        else process.env[k] = v
      }
    })
    process.env.KOVO_MERGE_AUTO_PUSH = '1'
    process.env.KOVO_MERGE_AUTO_SYNC_FARM = '1'
    process.env.KOVO_MERGE_BATCH_GATE_CMD = `env > '${dump}'`
    const hooks: string[] = []
    const s = await mb.runMergeBatch(
      { repo, branches: ['b1'], base: 'main', remoteGate: 'off', stateDir, opusReview: false },
      {
        kernelReview: () => ({ ok: true }),
        skipSync: true,
        runHook: (cmd: string) => {
          hooks.push(cmd)
          return { status: 0 }
        },
      },
    )
    assert.deepEqual(s.merged, ['b1'])
    assert.deepEqual(s.hooks, { push: 'ok', sync: 'ok' }, 'opt-ins still honored by the parent')
    const childEnv = spawnSync('cat', [dump], { encoding: 'utf8' }).stdout
    assert.match(childEnv, /^KOVO_MERGE_BATCH_GATE_CMD=/m, 'gate really ran')
    assert.doesNotMatch(childEnv, /^KOVO_MERGE_AUTO_(PUSH|SYNC_FARM)=/m)
    assert.equal(process.env.KOVO_MERGE_AUTO_SYNC_FARM, undefined)
  })
})

describe('merge-batch.mjs post-landing hooks', () => {
  test('parseArgs: --push and --sync-warm-farm', () => {
    const o = mb.parseArgs(['b1', '--push', '--sync-warm-farm'])
    assert.equal(o.push, true)
    assert.equal(o.syncWarmFarm, true)
    assert.equal(mb.parseArgs(['b1']).syncWarmFarm, undefined)
    assert.match(mb.USAGE, /--sync-warm-farm/)
  })

  test('runPostLandingHooks: push + sync outcomes are reported, failures only warn', () => {
    const calls: string[][] = []
    const warnings: string[] = []
    const statuses: Record<string, number> = { git: 1, bash: 75 }
    const out = mb.runPostLandingHooks(
      { repo: '/r', base: 'main', push: true, syncWarmFarm: true },
      {
        runHook: (cmd: string, args: string[]) => {
          calls.push([cmd, ...args])
          return { status: statuses[cmd], stderr: 'rejected' }
        },
        warn: (m: string) => warnings.push(m),
      },
    )
    assert.deepEqual(out, { push: 'failed', sync: 'offline' })
    assert.deepEqual(calls[0], ['git', 'push', 'origin', 'main'])
    assert.equal(calls[1][0], 'bash')
    assert.match(calls[1][1], /sync-warm-farm\.sh$/)
    assert.deepEqual(calls[1].slice(2), ['--ref', 'main'])
    assert.equal(warnings.length, 2)
    assert.deepEqual(
      mb.runPostLandingHooks(
        { repo: '/r', base: 'main' },
        { runHook: () => assert.fail('no hooks requested') },
      ),
      {},
    )
  })

  test('runMergeBatch: hooks run only after a real landing (not on --dry-run)', async t => {
    const repo = tempDir(t, 'kovo-accel-mb-')
    const stateDir = tempDir(t, 'kovo-accel-mb-state-')
    const git = gitIn(repo)
    git('init', '-q', '-b', 'main')
    commitFile(repo, 'base.txt', 'base\n')
    git('checkout', '-q', '-b', 'b1')
    commitFile(repo, 'b1.txt', '1\n')
    git('checkout', '-q', 'main')
    const calls: string[] = []
    const deps = {
      kernelReview: () => ({ ok: true }),
      opusReview: async () => ({ findings: [] }),
      skipSync: true,
      gate: async () => ({ ok: true, host: 'mock' }),
      runHook: (cmd: string) => {
        calls.push(cmd)
        return { status: 0 }
      },
    }
    const opts = {
      repo,
      branches: ['b1'],
      base: 'main',
      remoteGate: 'off',
      stateDir,
      push: true,
      syncWarmFarm: true,
      opusReview: false,
    }
    const dry = await mb.runMergeBatch({ ...opts, dryRun: true }, deps)
    assert.equal(dry.hooks, undefined)
    assert.deepEqual(calls, [])
    const s = await mb.runMergeBatch(opts, deps)
    assert.deepEqual(s.merged, ['b1'])
    assert.deepEqual(s.hooks, { push: 'ok', sync: 'ok' })
    assert.deepEqual(calls, ['git', 'bash'])
    assert.match(mb.formatTable(s), /merge-batch: post-landing push=ok sync=ok/)
  })
})

describe('merge-stream.sh --push / --sync-warm-farm', () => {
  function setup(t: TestContext) {
    const repo = tempDir(t, 'kovo-accel-ms-')
    const stateDir = tempDir(t, 'kovo-accel-ms-state-')
    const origin = join(tempDir(t, 'kovo-accel-ms-origin-'), 'origin.git')
    const git = gitIn(repo)
    git('init', '-q', '-b', 'main')
    git('config', 'core.hooksPath', '/dev/null')
    commitFile(repo, 'a.txt', 'a\n')
    assert.equal(spawnSync('git', ['init', '-q', '--bare', origin], { env: GIT_ENV }).status, 0)
    git('remote', 'add', 'origin', origin)
    git('push', '-q', 'origin', 'main')
    git('checkout', '-q', '-b', 'feat/x')
    commitFile(repo, 'b.txt', 'b\n')
    git('checkout', '-q', 'main')
    const fakeSync = join(stateDir, 'fake-sync.sh')
    writeExec(
      fakeSync,
      '#!/usr/bin/env bash\necho "fake-sync $*" >>"$FAKE_SYNC_LOG"\nexit "${FAKE_SYNC_RC:-0}"\n',
    )
    const syncLog = join(stateDir, 'sync.log')
    const run = (args: string[], extraEnv: Record<string, string> = {}) => {
      const env: NodeJS.ProcessEnv = {
        ...GIT_ENV,
        KOVO_GATE_STATE_DIR: stateDir,
        KOVO_NO_REMOTE_SYNC: '1',
        KOVO_SYNC_WARM_FARM_BIN: fakeSync,
        FAKE_SYNC_LOG: syncLog,
        ...extraEnv,
      }
      for (const k of [
        'KOVO_STATE_DIR',
        'KOVO_MERGE_LOG_DIR',
        'KOVO_MERGE_STREAM_VERBOSE',
        'KOVO_GATE_FULL',
        'KOVO_MAIN_GUARD_OVERRIDE',
      ])
        delete env[k]
      return spawnSync(
        'bash',
        [
          MERGE_STREAM_SH,
          ...args,
          '--base',
          'main',
          '--skip-ci-check',
          '--skip-kernel-review',
          '--no-warm-slot',
          '--merge-lock',
          'off',
        ],
        { cwd: repo, env, encoding: 'utf8', timeout: 60_000 },
      )
    }
    return { repo, origin, git, run, syncLog, originGit: gitIn(origin) }
  }

  test('PASS + --push --sync-warm-farm: origin/main == merged sha; offline farm only warns', t => {
    const s = setup(t)
    const featSha = s.git('rev-parse', 'feat/x')
    const r = s.run(['feat/x', '--gate-cmd', 'true', '--push', '--sync-warm-farm'], {
      FAKE_SYNC_RC: '75',
    })
    assert.equal(r.status, 0, r.stderr)
    assert.match(
      r.stdout,
      /^merge-stream: PASS \(base=main [0-9a-f]{8}\.\.[0-9a-f]{8}, stream=feat\/x, elapsed=\d+s, push=ok, sync=offline, log=\S+\)$/m,
    )
    assert.match(r.stderr, /warning: --sync-warm-farm: warm-farm host unreachable/)
    assert.equal(s.originGit('rev-parse', 'main'), featSha)
    assert.equal(s.git('rev-parse', 'main'), featSha)
    assert.match(
      spawnSync('cat', [s.syncLog], { encoding: 'utf8' }).stdout,
      /^fake-sync --ref main$/m,
    )
  })

  test('env opt-ins (KOVO_MERGE_AUTO_PUSH / KOVO_MERGE_AUTO_SYNC_FARM) behave like the flags', t => {
    const s = setup(t)
    const r = s.run(['feat/x', '--gate-cmd', 'true'], {
      KOVO_MERGE_AUTO_PUSH: '1',
      KOVO_MERGE_AUTO_SYNC_FARM: '1',
    })
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, /push=ok, sync=ok/)
    assert.equal(s.originGit('rev-parse', 'main'), s.git('rev-parse', 'feat/x'))
  })

  test('gate subprocess never inherits KOVO_MERGE_AUTO_PUSH / KOVO_MERGE_AUTO_SYNC_FARM', t => {
    const s = setup(t)
    const dump = join(tempDir(t, 'kovo-accel-ms-env-'), 'gate-env.txt')
    const r = s.run(['feat/x', '--gate-cmd', `env > '${dump}'`], {
      KOVO_MERGE_AUTO_PUSH: '1',
      KOVO_MERGE_AUTO_SYNC_FARM: '1',
    })
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, /push=ok, sync=ok/, 'opt-ins still honored by merge-stream itself')
    const childEnv = spawnSync('cat', [dump], { encoding: 'utf8' }).stdout
    assert.match(childEnv, /^FAKE_SYNC_LOG=/m, 'gate really ran')
    assert.doesNotMatch(childEnv, /^KOVO_MERGE_AUTO_(PUSH|SYNC_FARM)=/m)
  })

  test('failed gate and --dry-run never push or sync', t => {
    const s = setup(t)
    const originBefore = s.originGit('rev-parse', 'main')
    const failed = s.run(['feat/x', '--gate-cmd', 'exit 3', '--push', '--sync-warm-farm'])
    assert.equal(failed.status, 3)
    const dry = s.run(['feat/x', '--gate-cmd', 'true', '--dry-run', '--push', '--sync-warm-farm'])
    assert.equal(dry.status, 0, dry.stderr)
    assert.doesNotMatch(dry.stdout, /push=|sync=/)
    assert.equal(s.originGit('rev-parse', 'main'), originBefore)
    assert.ok(!existsSync(s.syncLog), 'sync hook never ran')
  })

  test('without the opt-ins the PASS line is unchanged and nothing is pushed', t => {
    const s = setup(t)
    const originBefore = s.originGit('rev-parse', 'main')
    const r = s.run(['feat/x', '--gate-cmd', 'true'])
    assert.equal(r.status, 0, r.stderr)
    assert.match(
      r.stdout,
      /^merge-stream: PASS \(base=main [0-9a-f]{8}\.\.[0-9a-f]{8}, stream=feat\/x, elapsed=\d+s, log=\S+\)$/m,
    )
    assert.equal(s.originGit('rev-parse', 'main'), originBefore)
  })
})
