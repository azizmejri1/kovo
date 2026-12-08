/**
 * scripts/merge-batch.mjs — speculative batch merge train. Hermetic: real temp git repos + mock gate
 * (injected via runMergeBatch deps), no network, no worker-gate.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'merge-batch.mjs')
const mb = await import(pathToFileURL(SCRIPT).href)

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'mb-test', GIT_AUTHOR_EMAIL: 'mb@test.local',
  GIT_COMMITTER_NAME: 'mb-test', GIT_COMMITTER_EMAIL: 'mb@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_NOSYSTEM: '1',
}

function setup(t: TestContext, branches: Record<string, Record<string, string>>) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-mb-repo-'))
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-mb-state-'))
  t.after(() => { rmSync(repo, { recursive: true, force: true }); rmSync(stateDir, { recursive: true, force: true }) })
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (files: Record<string, string>, msg: string) => {
    for (const [f, c] of Object.entries(files)) { mkdirSync(dirname(join(repo, f)), { recursive: true }); writeFileSync(join(repo, f), c) }
    git('add', '-A')
    git('commit', '-q', '-m', msg)
  }
  git('init', '-q', '-b', 'main')
  commit({ 'README.md': 'base\n', 'shared.txt': 'one\ntwo\nthree\n' }, 'base')
  for (const [name, files] of Object.entries(branches)) {
    git('checkout', '-q', '-b', name, 'main')
    commit(files, `work on ${name}`)
  }
  git('checkout', '-q', 'main')
  const hasFile = (sha: string, file: string) => spawnSync('git', ['cat-file', '-e', `${sha}:${file}`], { cwd: repo, env: GIT_ENV }).status === 0
  return { repo, stateDir, git, commit, hasFile }
}

const okKernel = () => ({ ok: true })
const run = (env: ReturnType<typeof setup>, branches: string[], deps: Record<string, unknown>, extra: Record<string, unknown> = {}) =>
  mb.runMergeBatch({ repo: env.repo, branches, base: 'main', remoteGate: 'off', stateDir: env.stateDir, ...extra }, { kernelReview: okKernel, skipSync: true, ...deps })

describe('merge-batch speculative train', () => {
  test('happy path: 4 branches land with exactly ONE gate call', async (t) => {
    const env = setup(t, { b1: { 'b1.txt': '1' }, b2: { 'b2.txt': '2' }, b3: { 'b3.txt': '3' }, b4: { 'b4.txt': '4' } })
    let gateCalls = 0
    const s = await run(env, ['b1', 'b2', 'b3', 'b4'], { gate: async () => { gateCalls += 1; return { ok: true, host: 'mock' } } })
    assert.equal(gateCalls, 1)
    assert.equal(s.gateCalls, 1)
    assert.deepEqual(s.merged, ['b1', 'b2', 'b3', 'b4'])
    const main = env.git('rev-parse', 'main')
    for (const f of ['b1.txt', 'b2.txt', 'b3.txt', 'b4.txt']) assert.ok(env.hasFile(main, f), `${f} on main`)
    for (const r of s.results) assert.equal(r.sha, main)
    // Landed SHA carries the merge-gate PASS note the main-ref guard requires.
    assert.match(env.git('notes', '--ref=refs/notes/merge-gate', 'show', main), /^merge-gate: PASS [0-9a-f]{64} [0-9a-f]{40}$/)
    assert.equal(env.git('status', '--porcelain'), '')
    assert.match(mb.formatTable(s), /BRANCH\s+\| STATUS\s+\| SHA\s+\| ELAPSED\s+\| NOTE/)
  })

  test('bisect: branch #3 guilty -> b1, b2, b4 land, b3 isolated with parallel halves', async (t) => {
    const env = setup(t, { b1: { 'b1.txt': '1' }, b2: { 'b2.txt': '2' }, b3: { 'b3.txt': '3' }, b4: { 'b4.txt': '4' } })
    const hints: string[] = []
    let inFlight = 0
    let maxInFlight = 0
    const gate = async ({ tipSha, hint }: { tipSha: string; hint: string }) => {
      hints.push(hint)
      inFlight += 1
      maxInFlight = Math.max(maxInFlight, inFlight)
      await new Promise((r) => setTimeout(r, 5))
      inFlight -= 1
      return env.hasFile(tipSha, 'b3.txt') ? { ok: false, host: hint, logPath: '/tmp/mock-gate.log' } : { ok: true, host: hint }
    }
    const s = await run(env, ['b1', 'b2', 'b3', 'b4'], { gate })
    assert.deepEqual(s.merged, ['b1', 'b2', 'b4'])
    assert.deepEqual(s.failed, ['b3'])
    const b3 = s.results.find((r: { branch: string }) => r.branch === 'b3')
    assert.equal(b3.status, 'GATE_FAILED')
    assert.match(b3.note, /mock-gate\.log/)
    assert.equal(maxInFlight, 2, 'bisect halves gate in parallel')
    assert.deepEqual(hints.slice(0, 3), ['any', 'remote', 'local'])
    assert.equal(s.gateCalls, 5) // combined + [b1,b2]|[b3,b4] + [b3]|[b4]
    const main = env.git('rev-parse', 'main')
    for (const f of ['b1.txt', 'b2.txt', 'b4.txt']) assert.ok(env.hasFile(main, f))
    assert.ok(!env.hasFile(main, 'b3.txt'))
  })

  test('both halves pass but the combination fails: second half re-gated on the new base', async (t) => {
    const env = setup(t, { b1: { 'a.txt': '1' }, b2: { 'b.txt': '2' } })
    // Semantic (non-textual) conflict: a.txt and b.txt are each fine alone, fatal together.
    const s = await run(env, ['b1', 'b2'], { gate: async ({ tipSha }: { tipSha: string }) => ({ ok: !(env.hasFile(tipSha, 'a.txt') && env.hasFile(tipSha, 'b.txt')) }) })
    assert.deepEqual(s.merged, ['b1'])
    assert.deepEqual(s.failed, ['b2'])
    assert.ok(!env.hasFile(env.git('rev-parse', 'main'), 'b.txt'), 'never lands an ungated combination')
  })

  test('conflict deferral: #2 conflicts with #1 -> #1 and #3 merge in ONE gate', async (t) => {
    const env = setup(t, {
      b1: { 'shared.txt': 'one\nTWO-from-b1\nthree\n' },
      b2: { 'shared.txt': 'one\nTWO-from-b2\nthree\n' },
      b3: { 'b3.txt': '3' },
    })
    let gateCalls = 0
    const s = await run(env, ['b1', 'b2', 'b3'], { gate: async () => { gateCalls += 1; return { ok: true } } })
    assert.equal(gateCalls, 1)
    assert.deepEqual(s.merged, ['b1', 'b3'])
    assert.equal(s.results.find((r: { branch: string }) => r.branch === 'b2').status, 'CONFLICT_DEFERRED')
    assert.match(env.git('show', 'main:shared.txt'), /TWO-from-b1/)
  })

  test('BASE_MOVED: main advances during the gate -> one clean re-merge, re-gate and fast-forward', async (t) => {
    const env = setup(t, { b1: { 'b1.txt': '1' }, b2: { 'b2.txt': '2' } })
    let gateCalls = 0
    const gate = async () => {
      gateCalls += 1
      if (gateCalls === 1) env.commit({ 'hotfix.txt': 'x' }, 'concurrent hotfix on main')
      return { ok: true }
    }
    const hotfixParent = env.git('rev-parse', 'main')
    const s = await run(env, ['b1', 'b2'], { gate })
    assert.deepEqual(s.merged, ['b1', 'b2'])
    assert.equal(gateCalls, 2, 'the re-merged tip is re-gated, never landed ungated')
    const main = env.git('rev-parse', 'main')
    for (const f of ['hotfix.txt', 'b1.txt', 'b2.txt']) assert.ok(env.hasFile(main, f))
    assert.ok(env.git('rev-list', `${hotfixParent}..main`).length > 0)
    assert.equal(env.git('status', '--porcelain'), '')
  })

  test('kernel-review failure partitions the branch out without poisoning the batch', async (t) => {
    const env = setup(t, { b1: { 'b1.txt': '1' }, k2: { 'kernel.txt': 'k' }, b3: { 'b3.txt': '3' } })
    const s = await run(env, ['b1', 'k2', 'b3'], {
      gate: async () => ({ ok: true }),
      kernelReview: ({ branch }: { branch: string }) => (branch === 'k2' ? { ok: false, note: 'Reviewed-by missing' } : { ok: true }),
    })
    assert.deepEqual(s.merged, ['b1', 'b3'])
    assert.equal(s.results.find((r: { branch: string }) => r.branch === 'k2').status, 'BLOCKED_KERNEL_REVIEW')
  })

  test('main-red.lock blocks unless --clear-red-lock, which clears it only after a landing', async (t) => {
    const env = setup(t, { b1: { 'b1.txt': '1' } })
    const lock = join(env.stateDir, 'main-red.lock')
    writeFileSync(lock, 'verify.yml red\n')
    const gate = async () => ({ ok: true })
    const blocked = await run(env, ['b1'], { gate })
    assert.equal(blocked.results[0].status, 'BLOCKED_RED_MAIN')
    assert.equal(blocked.gateCalls, 0)
    const cleared = await run(env, ['b1'], { gate }, { clearRedLock: true })
    assert.deepEqual(cleared.merged, ['b1'])
    assert.ok(!existsSync(lock))
  })

  test('dry-run gates and reports but never moves main', async (t) => {
    const env = setup(t, { b1: { 'b1.txt': '1' }, b2: { 'b2.txt': '2' } })
    const before = env.git('rev-parse', 'main')
    const s = await run(env, ['b1', 'b2'], { gate: async () => ({ ok: true }) }, { dryRun: true })
    assert.deepEqual(s.merged, ['b1', 'b2'])
    assert.ok(s.results.every((r: { status: string }) => r.status === 'WOULD_MERGE'))
    assert.equal(env.git('rev-parse', 'main'), before)
  })

  test('CLI: --help, usage errors, and arg parsing', () => {
    const help = spawnSync(process.execPath, [SCRIPT, '--help'], { encoding: 'utf8' })
    assert.equal(help.status, 0)
    assert.match(help.stdout, /--remote-gate auto\|force\|off/)
    assert.equal(spawnSync(process.execPath, [SCRIPT], { encoding: 'utf8' }).status, 2)
    assert.equal(spawnSync(process.execPath, [SCRIPT, 'b1', '--remote-gate', 'maybe'], { encoding: 'utf8' }).status, 2)
    const o = mb.parseArgs(['b1', 'b2', '--base=dev', '--remote-gate', 'force', '--clear-red-lock', '--push', '--dry-run', '--json'])
    assert.deepEqual(o, { branches: ['b1', 'b2'], base: 'dev', remoteGate: 'force', clearRedLock: true, push: true, dryRun: true, json: true, help: false })
  })
})

describe('merge-batch landing guards (red main, build reuse, pool leases)', () => {
  /** These cases re-gate the same tip on purpose: force fresh runs past the tree-SHA gate cache. */
  function bypassGateCache(t: TestContext) {
    const prev = process.env.KOVO_GATE_CACHE_BYPASS
    process.env.KOVO_GATE_CACHE_BYPASS = '1'
    t.after(() => { if (prev === undefined) delete process.env.KOVO_GATE_CACHE_BYPASS; else process.env.KOVO_GATE_CACHE_BYPASS = prev })
  }

  test('main-red.lock written mid-gate blocks the landing; main and the lock stay put', async (t) => {
    const env = setup(t, { b1: { 'b1.txt': '1' }, b2: { 'b2.txt': '2' } })
    const before = env.git('rev-parse', 'main')
    const lock = join(env.stateDir, 'main-red.lock')
    const gate = async () => { writeFileSync(lock, 'verify.yml red mid-gate\n'); return { ok: true } }
    const s = await run(env, ['b1', 'b2'], { gate })
    assert.equal(s.gateCalls, 1)
    assert.equal(s.landings, 0)
    for (const r of s.results) {
      assert.equal(r.status, 'BLOCKED_RED_MAIN')
      assert.match(r.note, /locked red while the gate ran/)
    }
    assert.equal(env.git('rev-parse', 'main'), before)
    assert.ok(existsSync(lock))
  })

  test('--clear-red-lock waives only the unchanged preflight lock, and clears exactly that lock', async (t) => {
    const env = setup(t, { b1: { 'b1.txt': '1' }, b2: { 'b2.txt': '2' } })
    const lock = join(env.stateDir, 'main-red.lock')
    writeFileSync(lock, 'verify.yml red\n')
    const s = await run(env, ['b1', 'b2'], { gate: async () => ({ ok: true }) }, { clearRedLock: true })
    assert.deepEqual(s.merged, ['b1', 'b2'])
    assert.ok(!existsSync(lock))
  })

  const replacedLockCases: Array<[string, (lock: string) => void]> = [
    ['rewritten in place (same inode, new content)', (lock) => writeFileSync(lock, 'ci-auto-heal red again\n')],
    ['replaced by rename (new inode, same content)', (lock) => {
      writeFileSync(`${lock}.tmp`, 'verify.yml red\n')
      renameSync(`${lock}.tmp`, lock)
    }],
  ]
  for (const [label, replace] of replacedLockCases) {
    test(`--clear-red-lock blocks when the lock is ${label} mid-gate and preserves it`, async (t) => {
      const env = setup(t, { b1: { 'b1.txt': '1' }, b2: { 'b2.txt': '2' } })
      const before = env.git('rev-parse', 'main')
      const lock = join(env.stateDir, 'main-red.lock')
      writeFileSync(lock, 'verify.yml red\n')
      const gate = async () => { replace(lock); return { ok: true } }
      const s = await run(env, ['b1', 'b2'], { gate }, { clearRedLock: true })
      assert.equal(s.landings, 0)
      for (const r of s.results) assert.equal(r.status, 'BLOCKED_RED_MAIN')
      assert.equal(env.git('rev-parse', 'main'), before)
      assert.ok(existsSync(lock))
      assert.ok(!mb.isWaivedRedLock(lock, null))
    })
  }

  test('--clear-red-lock with no preflight lock still blocks on a lock written mid-gate', async (t) => {
    const env = setup(t, { b1: { 'b1.txt': '1' } })
    const before = env.git('rev-parse', 'main')
    const lock = join(env.stateDir, 'main-red.lock')
    const gate = async () => { writeFileSync(lock, 'verify.yml red mid-gate\n'); return { ok: true } }
    const s = await run(env, ['b1'], { gate }, { clearRedLock: true })
    assert.equal(s.results[0].status, 'BLOCKED_RED_MAIN')
    assert.equal(env.git('rev-parse', 'main'), before)
    assert.equal(readFileSync(lock, 'utf8'), 'verify.yml red mid-gate\n')
  })

  test('fastForward under the flock honors only the exact waived lock snapshot', (t) => {
    const env = setup(t, { b1: { 'b1.txt': '1' } })
    const before = env.git('rev-parse', 'main')
    const tip = env.git('rev-parse', 'b1')
    const lock = join(env.stateDir, 'main-red.lock')
    writeFileSync(lock, 'red\n')
    const waived = mb.snapshotRedLock(lock)
    writeFileSync(lock, 'red again\n')
    assert.equal(mb.fastForward(env.repo, 'main', before, tip, 'b1', lock, waived).status, 'BLOCKED_RED_MAIN')
    writeFileSync(lock, 'red\n')
    assert.equal(mb.fastForward(env.repo, 'main', before, tip, 'b1', lock, waived).ok, true)
    assert.equal(env.git('rev-parse', 'main'), tip)
  })

  test('fastForward re-checks the red lock under the ref-update flock', (t) => {
    const env = setup(t, { b1: { 'b1.txt': '1' } })
    const before = env.git('rev-parse', 'main')
    const tip = env.git('rev-parse', 'b1')
    const lock = join(env.stateDir, 'main-red.lock')
    writeFileSync(lock, 'red\n')
    assert.equal(mb.fastForward(env.repo, 'main', before, tip, 'b1', lock).status, 'BLOCKED_RED_MAIN')
    assert.equal(env.git('rev-parse', 'main'), before)
    rmSync(lock)
    assert.equal(mb.fastForward(env.repo, 'main', before, tip, 'b1', lock).ok, true)
    assert.equal(env.git('rev-parse', 'main'), tip)
  })

  /** Run the default local gate and report whether the gate worktree saw build/ as a symlink. */
  async function localGateSawBuildLink(env: ReturnType<typeof setup>, tipSha: string, stamp: string) {
    mkdirSync(join(env.repo, 'build'), { recursive: true })
    writeFileSync(join(env.repo, 'build', '.kovo-build-sha'), `${stamp}\n`)
    let linked: boolean | null = null
    const gate = mb.makeDefaultGate({ repo: env.repo, base: 'main', remoteGate: 'off', stateDir: env.stateDir }, {
      runLogged: async (_cmd: string, _args: string[], { cwd }: { cwd: string }) => {
        linked = existsSync(join(cwd, 'build')) && lstatSync(join(cwd, 'build')).isSymbolicLink()
        return 0
      },
    })
    const r = await gate({ baseSha: env.git('rev-parse', 'main'), tipSha, label: 'lbl', hint: 'local' })
    assert.equal(r.ok, true)
    return linked
  }

  test('local gate shares build/ only when stamped with the base SHA and no UI/SSR input changed', async (t) => {
    bypassGateCache(t)
    const env = setup(t, { srv: { 'scripts/x.mjs': 'x' }, ui: { 'src/components/x.tsx': 'x' } })
    const base = env.git('rev-parse', 'main')
    assert.equal(await localGateSawBuildLink(env, env.git('rev-parse', 'srv'), base), true)
    assert.equal(await localGateSawBuildLink(env, env.git('rev-parse', 'ui'), base), false)
    assert.equal(await localGateSawBuildLink(env, env.git('rev-parse', 'srv'), env.git('rev-parse', 'srv')), false)
    assert.equal(await localGateSawBuildLink(env, env.git('rev-parse', 'srv'), 'not-a-sha'), false)
    assert.equal(mb.buildReusable(env.repo, base, env.git('rev-parse', 'ui')).ok, false)
  })

  /** Fake pool-scheduler pick/release: replies in order (the last repeats); records pick pins + releases. */
  function fakePool(...replies: Record<string, unknown>[]) {
    const released: string[] = []
    const picks: string[][] = []
    const spawnSync = (_bin: string, argv: string[]) => {
      if (argv[1] === 'pick') {
        picks.push(argv.slice(argv.indexOf('--json') + 1))
        const pick = replies.length > 1 ? replies.shift() : replies[0]
        return { status: 0, stdout: `${JSON.stringify(pick)}\n` }
      }
      if (argv[1] === 'release') { released.push(argv[argv.indexOf('--lease-id') + 1]); return { status: 0, stdout: '' } }
      throw new Error(`unexpected pool-scheduler call: ${argv.join(' ')}`)
    }
    return { released, picks, spawnSync }
  }

  test('merge-gate pool lease is released after a remote gate and after a local fallback', async (t) => {
    bypassGateCache(t)
    const env = setup(t, { b1: { 'b1.txt': '1' } })
    const baseSha = env.git('rev-parse', 'main')
    const tipSha = env.git('rev-parse', 'b1')
    const opts = { repo: env.repo, base: 'main', remoteGate: 'auto', stateDir: env.stateDir }
    const prev = process.env.KOVO_MERGE_BATCH_GATE_CMD
    delete process.env.KOVO_MERGE_BATCH_GATE_CMD
    t.after(() => { if (prev !== undefined) process.env.KOVO_MERGE_BATCH_GATE_CMD = prev })

    // Remote placement: gate runs remote, lease released.
    const remote = fakePool({ action: 'place', local: false, host: 'w1', leaseId: 'L1' })
    const calls: string[] = []
    const g1 = mb.makeDefaultGate(opts, { spawnSync: remote.spawnSync, runLogged: async (cmd: string) => { calls.push(cmd); return 0 } })
    const r1 = await g1({ baseSha, tipSha, label: 'lbl', hint: 'any' })
    assert.deepEqual([r1.ok, r1.host], [true, 'w1'])
    assert.deepEqual(remote.released, ['L1'])

    // Remote unreachable (75) -> no sibling placeable -> local fallback; every lease released exactly once.
    const fb = fakePool(
      { action: 'place', local: false, host: 'w2', leaseId: 'L2' },
      { action: 'wait', reason: 'no_eligible_node' },
    )
    const rcs = [mb.REMOTE_UNREACHABLE, 0]
    const g2 = mb.makeDefaultGate(opts, { spawnSync: fb.spawnSync, runLogged: async () => rcs.shift() })
    const r2 = await g2({ baseSha, tipSha, label: 'lbl', hint: 'any' })
    assert.deepEqual([r2.ok, r2.host], [true, 'local'])
    assert.deepEqual(fb.released, ['L2'])
    assert.deepEqual(fb.picks, [[], ['--exclude-node', 'w2']], 'the sibling pick skips the unreachable node')

    // Remote unreachable (75) -> sibling headless node gates it; the dead node's lease goes first.
    const sib = fakePool(
      { action: 'place', local: false, host: 'w1', leaseId: 'L5' },
      { action: 'place', local: false, host: 'w3', leaseId: 'L6' },
    )
    const sibRcs = [mb.REMOTE_UNREACHABLE, 0]
    const hosts: string[] = []
    const gs = mb.makeDefaultGate(opts, {
      spawnSync: sib.spawnSync,
      runLogged: async (_c: string, args: string[]) => (hosts.push(args[args.indexOf('--host') + 1]), sibRcs.shift()),
    })
    const rs = await gs({ baseSha, tipSha, label: 'lbl', hint: 'any' })
    assert.deepEqual([rs.ok, rs.host], [true, 'w3'])
    assert.deepEqual(hosts, ['w1', 'w3'])
    assert.deepEqual(sib.released, ['L5', 'L6'])

    // Bisect pin: a leased pick on the pinned node (never a lease-less blind placement).
    const pin = fakePool({ action: 'place', local: false, host: 'w2', leaseId: 'L7' })
    const gp = mb.makeDefaultGate(opts, { spawnSync: pin.spawnSync, runLogged: async () => 0 })
    const rp = await gp({ baseSha, tipSha, label: 'lbl', hint: 'remote', host: 'w2' })
    assert.deepEqual([rp.ok, rp.host], [true, 'w2'])
    assert.deepEqual(pin.picks, [['--node-name', 'w2']])
    assert.deepEqual(pin.released, ['L7'])

    // A `local` bisect half also holds a merge-gate lease on the local node.
    const lpin = fakePool({ action: 'place', local: true, host: '', node: 'local', leaseId: 'L8' })
    const gl = mb.makeDefaultGate(opts, { spawnSync: lpin.spawnSync, runLogged: async () => 0 })
    const rl = await gl({ baseSha, tipSha, label: 'lbl', hint: 'local' })
    assert.deepEqual([rl.ok, rl.host], [true, 'local'])
    assert.deepEqual(lpin.picks, [['--node-name', 'local']])
    assert.deepEqual(lpin.released, ['L8'])

    // Local placement still records a lease -> released; gate failure releases too.
    const loc = fakePool({ action: 'place', local: true, host: 'local', leaseId: 'L3' })
    const g3 = mb.makeDefaultGate(opts, { spawnSync: loc.spawnSync, runLogged: async () => 1 })
    const r3 = await g3({ baseSha, tipSha, label: 'lbl', hint: 'any' })
    assert.deepEqual([r3.ok, r3.host], [false, 'local'])
    assert.deepEqual(loc.released, ['L3'])
  })
})
