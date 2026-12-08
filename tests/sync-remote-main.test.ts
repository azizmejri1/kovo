/**
 * sync-remote-main.mjs: incremental post-merge sync of refs/heads/main to remote pool nodes.
 * Hermetic: real temp git repos, but `ssh`/`scp` are local shims (KOVO_SSH_BIN / KOVO_SCP_BIN) that run
 * the remote script with `sh -c` against a temp "remote" clone, and `npm` is a recording stub. Zero SSH.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'sync-remote-main.mjs')
const sync = await import(pathToFileURL(SCRIPT).href)

const ROOT = mkdtempSync(join(tmpdir(), 'sync-remote-main-'))
after(() => rmSync(ROOT, { recursive: true, force: true }))
let seq = 0
const fresh = (name: string) => {
  const d = join(ROOT, `${name}-${++seq}`)
  mkdirSync(d, { recursive: true })
  return d
}

const GIT_ENV = { ...process.env, GIT_AUTHOR_NAME: 't', GIT_AUTHOR_EMAIL: 't@example.invalid', GIT_COMMITTER_NAME: 't', GIT_COMMITTER_EMAIL: 't@example.invalid' }
const git = (cwd: string, ...args: string[]) => execFileSync('git', ['-C', cwd, ...args], { env: GIT_ENV, encoding: 'utf8' }).trim()
function commit(repo: string, file: string, body: string) {
  mkdirSync(dirname(join(repo, file)), { recursive: true })
  writeFileSync(join(repo, file), body)
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', `edit ${file}`)
  return git(repo, 'rev-parse', 'HEAD')
}

/** Local repo on main (+ lockfiles), a "remote" clone with main checked out, and ssh/scp/npm shims. */
function fixture() {
  const dir = fresh('fx')
  const local = join(dir, 'local')
  mkdirSync(local)
  git(local, 'init', '-q', '-b', 'main')
  commit(local, 'package-lock.json', '{"v":1}\n')
  const base = commit(local, 'worker/package-lock.json', '{"w":1}\n')
  const remote = join(dir, 'remote')
  execFileSync('git', ['clone', '-q', '-b', 'main', local, remote], { env: GIT_ENV })
  const bin = join(dir, 'bin')
  const home = join(dir, 'home')
  mkdirSync(bin)
  mkdirSync(join(home, '.local', 'bin'), { recursive: true })
  const log = join(dir, 'calls.log')
  // ssh shim: drop `-o X` pairs + `--`, log the host, run the remote script locally.
  writeFileSync(join(bin, 'ssh'), `#!/bin/sh\nwhile [ "$1" = -o ]; do shift 2; done\n[ "$1" = -- ] && shift\necho "ssh $1" >> ${JSON.stringify(log)}\nshift\nexec sh -c "$1"\n`)
  writeFileSync(join(bin, 'scp'), `#!/bin/sh\nshift\nwhile [ "$1" = -o ]; do shift 2; done\n[ "$1" = -- ] && shift\necho "scp" >> ${JSON.stringify(log)}\nexec cp "$1" "\${2#*:}"\n`)
  // npm stub on the remote PATH prefix ($HOME/.local/bin): records cwd, never installs anything.
  writeFileSync(join(home, '.local', 'bin', 'npm'), `#!/bin/sh\necho "npm $* @ $(basename "$PWD")" >> ${JSON.stringify(join(dir, 'npm.log'))}\n`)
  for (const f of ['ssh', 'scp']) chmodSync(join(bin, f), 0o755)
  chmodSync(join(home, '.local', 'bin', 'npm'), 0o755)
  const state = join(dir, 'state')
  const env = { ...GIT_ENV, HOME: home, KOVO_STATE_DIR: state, KOVO_SSH_BIN: join(bin, 'ssh'), KOVO_SCP_BIN: join(bin, 'scp'), KOVO_SYNC_REPO: local }
  delete (env as Record<string, string | undefined>).KOVO_COMPUTE_POOL
  return {
    dir, local, remote, base, env, state, log,
    calls: () => (existsSync(log) ? readFileSync(log, 'utf8').trim().split('\n') : []),
    resetCalls: () => rmSync(log, { force: true }),
    npmLog: () => (existsSync(join(dir, 'npm.log')) ? readFileSync(join(dir, 'npm.log'), 'utf8') : ''),
    opts: (extra: Record<string, unknown> = {}) => ({ ...sync.parseArgs(['--host', 'fakehost', '--remote-repo', remote]), ...extra }),
  }
}

async function waitFor(pred: () => boolean, ms = 3000) {
  const end = Date.now() + ms
  while (!pred()) {
    if (Date.now() > end) return false
    await new Promise((r) => setTimeout(r, 20))
  }
  return true
}

describe('sync-remote-main: pool discovery + CLI parsing', () => {
  it('reads KOVO_COMPUTE_POOL, skips local, honours per-node repoDir and --remote-repo', () => {
    const env = { KOVO_COMPUTE_POOL: JSON.stringify(['local', { name: 'w1', host: 'kovo-worker-1' }, { name: 'w2', repoDir: '/srv/repo' }]), HOME: '/nonexistent' }
    assert.deepEqual(sync.resolveTargets(sync.parseArgs([]), { env }), [
      { name: 'w1', host: 'kovo-worker-1', repoDir: '~/guardian-lab/repo' },
      { name: 'w2', host: 'w2', repoDir: '/srv/repo' },
    ])
    assert.deepEqual(sync.resolveTargets(sync.parseArgs(['--remote-repo', '/x/y']), { env }).map((t: { repoDir: string }) => t.repoDir), ['/x/y', '/x/y'])
  })

  it('reads compute-pool.json from KOVO_STATE_DIR, else defaults to kovo-worker-1..3 at ~/guardian-lab/repo', () => {
    const state = fresh('pool')
    assert.deepEqual(sync.resolveTargets(sync.parseArgs([]), { env: { KOVO_STATE_DIR: state } }), [
      { name: 'kovo-worker-1', host: 'kovo-worker-1', repoDir: '~/guardian-lab/repo' },
      { name: 'kovo-worker-2', host: 'kovo-worker-2', repoDir: '~/guardian-lab/repo' },
      { name: 'kovo-worker-3', host: 'kovo-worker-3', repoDir: '~/guardian-lab/repo' },
    ])
    writeFileSync(join(state, 'compute-pool.json'), JSON.stringify({ nodes: ['local', 'box-a', { name: 'box-b', disabled: true }] }))
    assert.deepEqual(sync.resolveTargets(sync.parseArgs([]), { env: { KOVO_STATE_DIR: state } }).map((t: { host: string }) => t.host), ['box-a'])
    assert.deepEqual(sync.resolveTargets(sync.parseArgs(['--host', 'solo']), { env: { KOVO_STATE_DIR: state } }).map((t: { host: string }) => t.host), ['solo'])
  })

  it('rejects unsafe arguments fail-closed (exit 2) and prints --help', () => {
    for (const bad of [['--sha', 'zz'], ['--host', '-oProxyCommand=x'], ['--remote-repo', 'rel/path'], ['--branch', '../x'], ['--nope'], ['--sha']]) {
      assert.throws(() => sync.parseArgs(bad), sync.PoolConfigError ?? Error, bad.join(' '))
    }
    const bad = spawnSync(process.execPath, [SCRIPT, '--host', 'a;b'], { encoding: 'utf8' })
    assert.equal(bad.status, 2)
    const help = spawnSync(process.execPath, [SCRIPT, '--help'], { encoding: 'utf8' })
    assert.equal(help.status, 0)
    assert.match(help.stdout, /--dry-run/)
  })

  it('query script is a single lightweight read and parses defensively', () => {
    const s = sync.buildQueryScript({ repoDir: '~/guardian-lab/repo', branch: 'main' })
    assert.match(s, /"\$HOME"\/'guardian-lab\/repo'/)
    assert.doesNotMatch(s, /fetch|reset|npm/)
    assert.equal(sync.parseQuery('garbage'), null)
    assert.deepEqual(sync.parseQuery('REPO=missing\n'), { repo: 'missing' })
    const sha = 'a'.repeat(40)
    assert.deepEqual(sync.parseQuery(`REPO=ok\nSHA=${sha}\nCHECKED_OUT=refs/heads/main\nDEPS=x,none\n`), { repo: 'ok', sha, checkedOut: 'refs/heads/main', deps: ['x', 'none'] })
    assert.equal(sync.parseQuery('REPO=ok\nSHA=none\nDEPS=\n').sha, null)
  })
})

describe('sync-remote-main: plan (injected runner)', () => {
  const T = 'b'.repeat(40)
  const R = 'c'.repeat(40)
  const runner = (codes: Record<string, number>, mergeBase = 'd'.repeat(40)) => async (_cmd: string, args: string[]) => {
    const key = args.slice(2).join(' ')
    if (args[2] === 'merge-base' && args[3] !== '--is-ancestor') return { code: 0, stdout: `${mergeBase}\n`, stderr: '' }
    return { code: codes[key] ?? 1, stdout: '', stderr: '' }
  }
  const has = `cat-file -e ${R}^{commit}`
  const anc = `merge-base --is-ancestor ${R} ${T}`
  const rev = `merge-base --is-ancestor ${T} ${R}`

  it('UP_TO_DATE, incremental, full fallbacks, REMOTE_AHEAD, DIVERGED (+ --force)', async () => {
    const plan = (sha: string | null, codes: Record<string, number>, force = false) => sync.planSync({ remote: { sha }, targetSha: T, repoRoot: '/r', run: runner(codes), force })
    assert.deepEqual(await plan(T, {}), { status: 'UP_TO_DATE' })
    assert.deepEqual(await plan(R, { [has]: 0, [anc]: 0 }), { status: 'SYNC', mode: 'incremental', prereq: R })
    assert.deepEqual(await plan(null, {}), { status: 'SYNC', mode: 'full', prereq: null })
    assert.deepEqual(await plan(R, {}), { status: 'SYNC', mode: 'full', prereq: null }, 'remote sha unknown locally')
    assert.deepEqual(await plan(R, { [has]: 0, [rev]: 0 }), { status: 'REMOTE_AHEAD' })
    assert.deepEqual(await plan(R, { [has]: 0 }), { status: 'DIVERGED' })
    assert.deepEqual(await plan(R, { [has]: 0 }, true), { status: 'SYNC', mode: 'incremental', prereq: 'd'.repeat(40) })
  })

  it('lockfile drift only when the target lockfile differs from the recorded hash', () => {
    assert.deepEqual(sync.depsDrift(['a', 'b'], ['a', 'b']), [false, false])
    assert.deepEqual(sync.depsDrift(['a2', 'b'], ['a', 'b']), [true, false])
    assert.deepEqual(sync.depsDrift(['a', 'none'], ['a', 'b']), [false, false], 'no lockfile at target -> no install')
    const apply = (drift: boolean[]) =>
      sync.buildApplyScript({ repoDir: '/r', branch: 'main', remoteBundle: '/tmp/x.bundle', bundleRef: 'refs/kovo-sync/h-1', oldSha: R, targetSha: T, checkedOut: 'refs/heads/main', drift, stamp: ['a', 'b'] })
    assert.doesNotMatch(apply([false, false]), /npm ci/)
    assert.match(apply([false, false]), /reset -q --hard 'refs\/remotes\/local-sync\/main'/)
    assert.match(apply([true, false]), /nohup sh -c .*npm ci --no-audit --no-fund/)
    assert.doesNotMatch(apply([true, false]), /worker/)
    assert.match(apply([false, true]), /\(cd .*worker.* && npm ci/)
  })
})

describe('sync-remote-main: lockfile coalescing', () => {
  it('second caller coalesces into a pending request; dead or stale holders are stolen', () => {
    const dir = fresh('lock')
    const a = sync.acquireHostLock('h1', { dir })
    assert.equal(a.acquired, true)
    const b = sync.acquireHostLock('h1', { dir, sha: 'f'.repeat(40) })
    assert.equal(b.acquired, false)
    assert.equal(sync.takePending(a.path), 'f'.repeat(40))
    assert.equal(sync.takePending(a.path), undefined)
    assert.equal(sync.acquireHostLock('h2', { dir }).acquired, true, 'locks are per host')
    a.release()
    writeFileSync(join(dir, 'sync-remote-h1.lock'), '999999 1\n')
    assert.equal(sync.acquireHostLock('h1', { dir, isAlive: () => false }).acquired, true, 'dead pid')
    writeFileSync(join(dir, 'sync-remote-h1.lock'), `${process.pid} 1\n`)
    assert.equal(sync.acquireHostLock('h1', { dir, now: 1 + sync.STALE_LOCK_MS }).acquired, true, 'stale')
  })

  it('a merge that lands mid-sync re-runs the holder once to the newest sha; concurrent caller is COALESCED', async () => {
    const fx = fixture()
    const c1 = commit(fx.local, 'a.txt', '1')
    let c2 = ''
    let coalesced: { status?: string } = {}
    const run = async (cmd: string, args: string[], o?: object) => {
      const res = await sync.defaultRun(cmd, args, { env: fx.env, ...o })
      if (cmd.endsWith('scp') && !c2) {
        c2 = commit(fx.local, 'b.txt', '2')
        coalesced = (await sync.syncRemoteMain(fx.opts(), { env: fx.env, repoRoot: fx.local, tmpRoot: fx.dir, lockDir: fx.state })).results[0]
      }
      return res
    }
    const res = await sync.syncRemoteMain(fx.opts({ sha: c1 }), { env: fx.env, repoRoot: fx.local, run, tmpRoot: fx.dir, lockDir: fx.state })
    assert.equal(coalesced.status, 'COALESCED')
    assert.equal(res.results[0].status, 'SYNCED')
    assert.equal(res.results[0].rounds, 2)
    assert.equal(git(fx.remote, 'rev-parse', 'main'), c2)
    assert.equal(existsSync(join(fx.state, 'sync-remote-fakehost.lock')), false, 'lock released')
  })
})

describe('sync-remote-main: end-to-end against a shimmed remote', () => {
  it('incremental delta bundle, then UP_TO_DATE in one ssh call; npm ci only on lockfile drift', async () => {
    const fx = fixture()
    const deps = { env: fx.env, repoRoot: fx.local, tmpRoot: fx.dir, lockDir: fx.state }
    const c1 = commit(fx.local, 'src.txt', 'x'.repeat(200))
    let r = (await sync.syncRemoteMain(fx.opts(), deps)).results[0]
    assert.equal(r.status, 'SYNCED', JSON.stringify(r))
    assert.equal(r.mode, 'incremental')
    assert.equal(r.npmCi, 'skipped')
    assert.ok(r.bundleBytes < 4096, `delta bundle is tiny (${r.bundleBytes}B)`)
    assert.equal(git(fx.remote, 'rev-parse', 'main'), c1)
    assert.equal(readFileSync(join(fx.remote, 'src.txt'), 'utf8').length, 200, 'checked-out tree reset')
    assert.equal(git(fx.remote, 'rev-parse', 'refs/remotes/local-sync/main'), c1)
    assert.equal(git(fx.local, 'for-each-ref', 'refs/kovo-sync/'), '', 'temp bundle ref cleaned up')

    fx.resetCalls()
    r = (await sync.syncRemoteMain(fx.opts(), deps)).results[0]
    assert.equal(r.status, 'UP_TO_DATE')
    assert.deepEqual(fx.calls(), ['ssh fakehost'], 'single lightweight ssh call')

    const c2 = commit(fx.local, 'worker/package-lock.json', '{"w":2}\n')
    r = (await sync.syncRemoteMain(fx.opts(), deps)).results[0]
    assert.equal(r.status, 'SYNCED')
    assert.deepEqual(r.depsDrift, { 'package-lock.json': false, 'worker/package-lock.json': true })
    assert.equal(r.npmCi, 'triggered')
    assert.equal(git(fx.remote, 'rev-parse', 'main'), c2)
    const stamp = join(fx.remote, '.git', 'kovo-sync-deps')
    const want = `${git(fx.local, 'rev-parse', `${c2}:package-lock.json`)},${git(fx.local, 'rev-parse', `${c2}:worker/package-lock.json`)}\n`
    assert.ok(await waitFor(() => existsSync(stamp) && readFileSync(stamp, 'utf8') === want), 'stamp re-recorded after background npm ci')
    assert.match(fx.npmLog(), /^npm ci --no-audit --no-fund @ worker\n$/)

    commit(fx.local, 'more.txt', 'm')
    r = (await sync.syncRemoteMain(fx.opts(), deps)).results[0]
    assert.equal(r.npmCi, 'skipped', 'recorded stamp matches -> no reinstall')
    assert.equal(fx.npmLog().split('\n').filter(Boolean).length, 1)
  })

  it('falls back to a full bundle when the remote branch is missing; never rewinds a remote that is ahead', async () => {
    const fx = fixture()
    const deps = { env: fx.env, repoRoot: fx.local, tmpRoot: fx.dir, lockDir: fx.state }
    git(fx.remote, 'checkout', '-q', '--detach')
    git(fx.remote, 'branch', '-q', '-D', 'main')
    const c1 = commit(fx.local, 'f.txt', 'f')
    let r = (await sync.syncRemoteMain(fx.opts(), deps)).results[0]
    assert.equal(r.status, 'SYNCED', JSON.stringify(r))
    assert.equal(r.mode, 'full')
    assert.equal(git(fx.remote, 'rev-parse', 'main'), c1, 'CAS update-ref on a non-checked-out branch')

    r = (await sync.syncRemoteMain(fx.opts({ sha: fx.base }), deps)).results[0]
    assert.equal(r.status, 'REMOTE_AHEAD')
    assert.equal(git(fx.remote, 'rev-parse', 'main'), c1)

    const missing = (await sync.syncRemoteMain(fx.opts({ remoteRepo: join(fx.dir, 'nope') }), deps))
    assert.equal(missing.results[0].error, 'remote_repo_missing')
    assert.equal(missing.exitCode, 1)
  })

  it('CLI --dry-run --json plans an incremental bundle without touching the remote or taking the lock', () => {
    const fx = fixture()
    const c1 = commit(fx.local, 'd.txt', 'd')
    const out = spawnSync(process.execPath, [SCRIPT, '--host', 'fakehost', '--remote-repo', fx.remote, '--dry-run', '--json'], { env: fx.env, encoding: 'utf8' })
    assert.equal(out.status, 0, out.stderr)
    const res = JSON.parse(out.stdout)
    assert.equal(res.ok, true)
    assert.equal(res.dryRun, true)
    assert.equal(res.results[0].status, 'PLANNED')
    assert.equal(res.results[0].mode, 'incremental')
    assert.equal(res.results[0].bundleRange, `^${fx.base} ${c1}`)
    assert.equal(git(fx.remote, 'rev-parse', 'main'), fx.base, 'remote untouched')
    assert.deepEqual(fx.calls(), ['ssh fakehost'])
    assert.equal(existsSync(join(fx.state, 'sync-remote-fakehost.lock')), false)
  })

  it('--async spawns itself detached + unref()ed with output appended to sync-remote.log', () => {
    const state = fresh('async')
    let seen: { cmd?: string; args?: string[]; opts?: { detached?: boolean } } = {}
    let unrefd = false
    const r = sync.spawnAsync(['--async', '--json', '--host', 'h'], {
      env: { KOVO_STATE_DIR: state },
      spawnFn: (cmd: string, args: string[], opts: { detached?: boolean }) => {
        seen = { cmd, args, opts }
        return { pid: 4242, unref: () => (unrefd = true) }
      },
    })
    assert.deepEqual(r, { status: 'SPAWNED', pid: 4242, logPath: join(state, 'sync-remote.log') })
    assert.equal(seen.cmd, process.execPath)
    assert.deepEqual(seen.args, [SCRIPT, '--json', '--host', 'h'])
    assert.equal(seen.opts?.detached, true)
    assert.equal(unrefd, true)
    assert.ok(existsSync(join(state, 'sync-remote.log')))
  })
})
