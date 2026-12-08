/**
 * ops-priorities-sync: hermetic tests for scripts/sync-priorities.mjs and the worker-registry
 * hooks in scripts/dispatch-worker.mjs. Every write goes to a mkdtemp dir; the real
 * ~/.config/kovo/{live-status,priorities,priorities-archive}.md and worker-registry.json are never touched.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SYNC = join(REPO_ROOT, 'scripts', 'sync-priorities.mjs')
const DISPATCH = join(REPO_ROOT, 'scripts', 'dispatch-worker.mjs')
const MERGE_STREAM = join(REPO_ROOT, 'scripts', 'merge-stream.sh')

type Entry = Record<string, unknown> & { status?: string; pid?: number }
type Registry = { version: number; workers: Record<string, Entry> }
interface Quarantine { total: number; kernel: number; earliest: string | null; earliestCount: number; maxTotal: number | null; maxKernel: number | null }
interface SyncModule {
  LIVE_START: string
  LIVE_END: string
  STALE_PRUNE_MS: number
  FINISHED_PRUNE_MS: number
  replaceLiveBlock(existing: string | null, body: string): string
  renderLiveBlock(data: unknown): string
  isActiveStream(row: { reg?: Entry; ahead: number | null; dirty: boolean | null }, now: number): boolean
  archiveCompletedPlans(
    prioritiesPath: string,
    archivePath?: string,
  ): { archive: string; archived: string[]; strippedLive: boolean; wrote: boolean }
  defaultPaths(env?: NodeJS.ProcessEnv): { out: string; registry: string; redLock: string }
  reconcileRegistry(raw: unknown, o?: { now?: number; isAlive?: (pid: unknown) => boolean }): Registry
  summarizeQuarantine(q: unknown, o?: { kernelRe?: RegExp | null; cutoff?: string }): Quarantine
  loadKernelTestRe(repo: string): RegExp | null
  pidAlive(pid: unknown): boolean
  writeFileAtomic(path: string, text: string): void
  parseWorktrees(porcelain: string): Array<{ path: string; branch: string; stream: string }>
  syncPriorities(o: { out: string; repo: string; registry: string; redLock: string; now?: number; isAlive?: (pid: unknown) => boolean }): Promise<{ out: string; wrote: boolean }>
}
interface DispatchModule {
  registryExitStatus(code: number): string
  upsertWorkerRegistry(path: string, key: string, patch: Entry, o?: { now?: number; isAlive?: (pid: unknown) => boolean }): Entry
  registerWorkerStart(info: { worktree: string; opts: Record<string, string> }, deps: { env: NodeJS.ProcessEnv; stderr?: NodeJS.WritableStream; spawnImpl?: unknown }): { path: string; stream: string } | null
  registerWorkerExit(handle: unknown, exitCode: number, deps?: { stderr?: NodeJS.WritableStream }): void
}

const sync = (await import(pathToFileURL(SYNC).href)) as SyncModule
const dispatch = (await import(pathToFileURL(DISPATCH).href)) as DispatchModule

const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})
function tmp(prefix = 'kovo-prio-'): string {
  const d = mkdtempSync(join(tmpdir(), prefix))
  roots.push(d)
  return d
}
const GIT_CFG = ['-c', 'user.name=t', '-c', 'user.email=t@example.invalid', '-c', 'commit.gpgsign=false', '-c', 'core.hooksPath=/dev/null']
function git(cwd: string, ...args: string[]): string {
  const r = spawnSync('git', [...GIT_CFG, '-C', cwd, ...args], { encoding: 'utf8' })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout.trim()
}

const QUARANTINE = {
  version: 2,
  maxQuarantinedCases: 5,
  maxKernelVerdictQuarantinedCases: 2,
  entries: [
    { file: 'tests/a.test.ts', expires: '2026-12-26' },
    { file: 'tests/b.test.ts', expires: '2026-12-05' },
    { file: 'tests/c.test.ts', expires: '2026-12-05' },
    { file: 'tests/d-oracle.test.ts', expires: '2026-12-30' },
    { file: 'tests/e.test.ts', expires: '2026-12-28', isKernel: true },
  ],
}

/** Temp repo: main with one `agents/feat-x` merge, an origin/main ref, a merge-gate note, and a live worktree. */
function makeRepo() {
  const root = tmp()
  const repo = join(root, 'repo')
  mkdirSync(join(repo, 'tests'), { recursive: true })
  mkdirSync(join(repo, 'scripts'))
  git(root, 'init', '-q', '-b', 'main', repo)
  writeFileSync(join(repo, 'README.md'), 'x\n')
  git(repo, 'add', '.')
  git(repo, 'commit', '-qm', 'chore: initial')
  git(repo, 'update-ref', 'refs/remotes/origin/main', 'HEAD')
  git(repo, 'checkout', '-qb', 'agents/feat-x')
  writeFileSync(join(repo, 'x.txt'), 'x\n')
  git(repo, 'add', '.')
  git(repo, 'commit', '-qm', 'feat(x): add the | pipe-y feature')
  git(repo, 'checkout', '-q', 'main')
  git(repo, 'merge', '-q', '--no-ff', '--no-edit', 'agents/feat-x')
  git(repo, 'notes', '--ref=refs/notes/merge-gate', 'add', '-m', 'merge-gate: PASS d t', 'main')
  git(repo, 'branch', 'agents/wip-y')
  const wt = join(root, 'wip-y')
  git(repo, 'worktree', 'add', '-q', wt, 'agents/wip-y')
  writeFileSync(join(wt, 'dirty.txt'), 'wip\n')
  writeFileSync(join(repo, 'tests', 'QUARANTINE.json'), JSON.stringify(QUARANTINE))
  writeFileSync(join(repo, 'scripts', 'test-tiers.ts'), 'export const KERNEL_TEST_RE =\n  /^tests\\/.*(?:oracle|receipt).*\\.test\\.ts$/\n')
  return { root, repo, wt }
}

const STRATEGY = '\n\n---\n\n## Strategy\n\n1. Keep **this** verbatim | including `code` and trailing spaces   \n- [link](file:///x)\n'

describe('sync-priorities: fenced block replacement', () => {
  it('replaces only the AUTO:LIVE block and preserves everything else verbatim', () => {
    const head = '# Kovo Priorities\n\n'
    const before = `${head}${sync.LIVE_START}\nold stale status\n${sync.LIVE_END}${STRATEGY}`
    const next = sync.replaceLiveBlock(before, 'fresh status')
    assert.equal(next, `${head}${sync.LIVE_START}\nfresh status\n${sync.LIVE_END}${STRATEGY}`)
    assert.equal(sync.replaceLiveBlock(next, 'fresh status'), next, 'idempotent')
  })

  it('prepends the block when markers are missing or the file is empty', () => {
    assert.equal(sync.replaceLiveBlock('# Notes\nkeep me\n', 'b'), `${sync.LIVE_START}\nb\n${sync.LIVE_END}\n\n# Notes\nkeep me\n`)
    assert.equal(sync.replaceLiveBlock('', 'b'), `${sync.LIVE_START}\nb\n${sync.LIVE_END}\n`)
    assert.equal(sync.replaceLiveBlock(null, 'b'), `${sync.LIVE_START}\nb\n${sync.LIVE_END}\n`)
    // An END marker before START is not a valid fence: prepend rather than splice.
    const odd = `${sync.LIVE_END}\nx\n${sync.LIVE_START}\n`
    assert.ok(sync.replaceLiveBlock(odd, 'b').endsWith(odd))
  })

  it('ignores merge slots, detached snapshots, non-agents branches, and prunable worktrees', () => {
    const porcelain = [
      'worktree /r\nHEAD a\nbranch refs/heads/main',
      'worktree /w/s1\nHEAD b\nbranch refs/heads/agents/s1',
      'worktree /c/merge-slots/g/slot-1\nHEAD c\nbranch refs/heads/agents/slot',
      'worktree /snap\nHEAD d\ndetached',
      'worktree /gone\nHEAD e\nbranch refs/heads/agents/gone\nprunable gitdir file points to non-existent location',
    ].join('\n\n')
    assert.deepEqual(sync.parseWorktrees(porcelain), [{ path: '/w/s1', branch: 'agents/s1', stream: 's1' }])
  })
})

describe('sync-priorities: worker registry liveness', () => {
  const now = Date.parse('2026-12-02T12:00:00Z')
  const iso = (msAgo: number) => new Date(now - msAgo).toISOString()
  const alive = (pid: unknown) => pid === 111

  it('marks dead running PIDs stale, prunes them after 15 minutes, and prunes finished entries after 2 hours', () => {
    const reg = sync.reconcileRegistry(
      {
        workers: {
          live: { status: 'running', pid: 111, startedAt: iso(10 * 3600_000), updatedAt: iso(10 * 3600_000) },
          dead: { status: 'running', pid: 222, updatedAt: iso(60_000) },
          deadOld: { status: 'running', pid: 333, updatedAt: iso(sync.STALE_PRUNE_MS + 1000) },
          doneFresh: { status: 'done', exitCode: 0, finishedAt: iso(30 * 60_000) },
          doneOld: { status: 'failed', exitCode: 1, finishedAt: iso(sync.FINISHED_PRUNE_MS + 1000) },
          junk: 'not-an-object',
        },
      },
      { now, isAlive: alive },
    )
    assert.deepEqual(Object.keys(reg.workers).sort(), ['dead', 'doneFresh', 'live'])
    assert.equal(reg.workers.live.status, 'running')
    assert.equal(reg.workers.dead.status, 'exited (stale pid)')
    assert.deepEqual(sync.reconcileRegistry(null), { version: 1, workers: {} })
  })

  it('pidAlive detects this process as alive and a reaped child as dead', () => {
    assert.equal(sync.pidAlive(process.pid), true)
    const child = spawnSync(process.execPath, ['-e', 'process.stdout.write(String(process.pid))'], { encoding: 'utf8' })
    assert.equal(sync.pidAlive(Number(child.stdout)), false)
    assert.equal(sync.pidAlive(undefined), false)
    assert.equal(sync.pidAlive(-1), false)
  })
})

describe('sync-priorities: health inputs', () => {
  it('summarizes quarantine totals, kernel cases, and the earliest expiry cliff', () => {
    const kernelRe = /^tests\/.*oracle.*\.test\.ts$/
    assert.deepEqual(sync.summarizeQuarantine(QUARANTINE, { kernelRe }), {
      total: 5, kernel: 4, earliest: '2026-12-05', earliestCount: 2, maxTotal: 5, maxKernel: 2,
    })
    assert.equal(sync.summarizeQuarantine(QUARANTINE).kernel, 3, 'without the kernel-suite regex only expiry + isKernel count')
    assert.deepEqual(sync.summarizeQuarantine(null), { total: 0, kernel: 0, earliest: null, earliestCount: 0, maxTotal: null, maxKernel: null })
  })

  it('reads the canonical KERNEL_TEST_RE from scripts/test-tiers.ts', () => {
    const re = sync.loadKernelTestRe(REPO_ROOT)
    assert.ok(re instanceof RegExp)
    assert.ok(re.test('tests/some-oracle-thing.test.ts'))
    assert.ok(!re.test('tests/unrelated.test.ts'))
    assert.equal(sync.loadKernelTestRe(tmp()), null)
  })
})

describe('sync-priorities: end-to-end sync (temp repo, temp output)', () => {
  it('legacy --out with AUTO:LIVE markers: splices only the block; renders main, merges, streams, quarantine, red-lock', async () => {
    const { root, repo } = makeRepo()
    const out = join(root, 'state', 'priorities.md')
    const registry = join(root, 'state', 'worker-registry.json')
    const redLock = join(root, 'state', 'main-red.lock')
    mkdirSync(dirname(out), { recursive: true })
    writeFileSync(out, `# Kovo Priorities\n\n${sync.LIVE_START}\nhand-written stale table\n${sync.LIVE_END}${STRATEGY}`, { mode: 0o644 })
    writeFileSync(registry, JSON.stringify({ version: 1, workers: {
      'wip-y': { stream: 'wip-y', branch: 'agents/wip-y', status: 'running', pid: 999_999, model: 'claude-opus-5-5', tier: 'standard', mode: 'implement', updatedAt: new Date().toISOString() },
      gone: { stream: 'gone', status: 'handoff', exitCode: 42, headSha: 'abc1234', finishedAt: new Date().toISOString() },
    } }))
    writeFileSync(redLock, 'red\n')

    const res = await sync.syncPriorities({ out, repo, registry, redLock, isAlive: () => false })
    assert.equal(res.wrote, true)
    const text = readFileSync(out, 'utf8')
    assert.ok(text.startsWith(`# Kovo Priorities\n\n${sync.LIVE_START}\n`))
    assert.ok(text.endsWith(`${sync.LIVE_END}${STRATEGY}`), 'strategy preserved verbatim')
    assert.ok(!text.includes('hand-written stale table'))
    const mainSha = git(repo, 'rev-parse', '--short', 'main')
    assert.ok(text.includes(`\`main\` = \`${mainSha}\` (2 commits ahead of \`origin/main\``), text)
    assert.ok(text.includes('merge-gate PASS'))
    assert.match(text, /\| \*\*`feat-x`\*\* \| feat\(x\): add the \\\| pipe-y feature \|/)
    assert.match(text, /\| \*\*`wip-y`\*\* \| claude-opus-5-5 · standard\/implement \| \*\*exited \(stale pid\)\*\* \| \+0 \| dirty \|/)
    assert.match(text, /\| \*\*`gone`\*\* \| .* \| \*\*handoff\*\* \(exit 42 @ `abc1234`\) \| — \| — \| — \|/)
    assert.ok(text.includes('`main-red.lock`: **LOCKED'))
    assert.ok(text.includes('Quarantines: `5` total (`4` kernel, next expiry `2026-12-05` ×2)'))
    assert.equal(statSync(out).mode & 0o777, 0o600)
    assert.deepEqual(readdirSync(dirname(out)).filter((f) => f.includes('.tmp.')), [], 'no temp files left behind')

    rmSync(redLock)
    await sync.syncPriorities({ out, repo, registry, redLock, isAlive: () => false })
    assert.ok(readFileSync(out, 'utf8').includes('`main-red.lock`: **CLEAR**'))
  })

  it('writeFileAtomic creates parent dirs, enforces 0600, and cleans its temp file', () => {
    const p = join(tmp(), 'nested', 'dir', 'f.md')
    sync.writeFileAtomic(p, 'a')
    sync.writeFileAtomic(p, 'b')
    assert.equal(readFileSync(p, 'utf8'), 'b')
    assert.equal(statSync(p).mode & 0o777, 0o600)
    assert.deepEqual(readdirSync(dirname(p)), ['f.md'])
  })

  it('CLI: default paths honor HOME, test-runner guard skips writes, bad args never fail the caller, and it runs fast', () => {
    const { repo } = makeRepo()
    const home = tmp()
    const curated = `# Kovo Priorities\n${STRATEGY}\n## Plan A\n- [ ] Wave 1\n- [ ] Exit Gate\n`
    mkdirSync(join(home, '.config', 'kovo'), { recursive: true })
    writeFileSync(join(home, '.config', 'kovo', 'priorities.md'), curated)
    const base = { ...process.env, HOME: home, KOVO_STATE_DIR: '', KOVO_GATE_STATE_DIR: '', KOVO_PRIORITIES_SYNC: '' }
    const guarded = spawnSync(process.execPath, [SYNC, '--quiet', '--repo', repo], { env: { ...base, NODE_TEST_CONTEXT: 'child' }, encoding: 'utf8' })
    assert.equal(guarded.status, 0)
    assert.equal(existsSync(join(home, '.config', 'kovo', 'live-status.md')), false, 'node:test child must not write default path')

    const env = { ...base, NODE_TEST_CONTEXT: '' }
    const t0 = Date.now()
    const r = spawnSync(process.execPath, [SYNC, '--repo', repo], { env, encoding: 'utf8' })
    const wall = Date.now() - t0
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, /\[sync-priorities\] updated .*\/live-status\.md in \d+ms/)
    const inner = Number(/in (\d+)ms/.exec(r.stdout)?.[1])
    assert.ok(inner < 150, `sync runtime ${inner}ms must stay < 150ms`)
    assert.ok(wall < 2000, `wall ${wall}ms`)
    const live = readFileSync(join(home, '.config', 'kovo', 'live-status.md'), 'utf8')
    assert.ok(live.startsWith('# Kovo Live Status\n\n*Auto-synced '), 'standalone machine-generated document')
    assert.ok(!live.includes(sync.LIVE_START) && !live.includes(sync.LIVE_END), 'no splice markers in a fresh live-status.md')
    assert.equal(readFileSync(join(home, '.config', 'kovo', 'priorities.md'), 'utf8'), curated, 'curated priorities.md never touched')

    const bad = spawnSync(process.execPath, [SYNC, '--bogus'], { env, encoding: 'utf8' })
    assert.equal(bad.status, 0)
    assert.match(bad.stderr, /\[sync-priorities\] skipped: unknown or incomplete argument: --bogus/)
  })
})

describe('dispatch-worker: worker registry hooks', () => {
  it('maps exit codes to registry statuses', () => {
    assert.equal(dispatch.registryExitStatus(0), 'done')
    assert.equal(dispatch.registryExitStatus(42), 'handoff')
    assert.equal(dispatch.registryExitStatus(1), 'failed')
    assert.equal(dispatch.registryExitStatus(130), 'failed')
  })

  it('upserts atomically with mode 0600 and prunes finished entries older than 2 hours', () => {
    const path = join(tmp(), 'worker-registry.json')
    const now = Date.parse('2026-12-02T12:00:00Z')
    writeFileSync(path, JSON.stringify({ version: 1, workers: { old: { status: 'done', finishedAt: new Date(now - 3 * 3600_000).toISOString() } } }))
    dispatch.upsertWorkerRegistry(path, 's1', { stream: 's1', status: 'running', pid: 111 }, { now, isAlive: () => true })
    const reg = JSON.parse(readFileSync(path, 'utf8')) as Registry
    assert.deepEqual(Object.keys(reg.workers), ['s1'])
    assert.equal(reg.workers.s1.updatedAt, new Date(now).toISOString())
    assert.equal(statSync(path).mode & 0o777, 0o600)
  })

  it('start registers a running worker + fires sync; exit records status, exit code, head SHA and refreshes live-status.md', () => {
    const { root, wt } = makeRepo()
    const state = join(root, 'kovo-state')
    const env = { ...process.env, KOVO_STATE_DIR: state, KOVO_WORKER_REGISTRY: '' }
    const spawned: string[][] = []
    const spawnImpl = (cmd: string, args: string[]) => {
      spawned.push([cmd, ...args])
      return { on() {}, unref() {} }
    }
    const opts = { tier: 'standard', mode: 'implement', expectedModel: 'claude-opus-5-5' }
    const handle = dispatch.registerWorkerStart({ worktree: wt, opts }, { env, spawnImpl })
    assert.ok(handle)
    const regPath = join(state, 'worker-registry.json')
    let entry = (JSON.parse(readFileSync(regPath, 'utf8')) as Registry).workers['wip-y']
    assert.equal(entry.status, 'running')
    assert.equal(entry.branch, 'agents/wip-y')
    assert.equal(entry.pid, process.pid)
    assert.equal(entry.model, 'claude-opus-5-5')
    assert.equal(statSync(regPath).mode & 0o777, 0o600)
    assert.equal(spawned.length, 1)
    assert.ok(spawned[0].includes('--quiet') && spawned[0].includes(regPath))

    dispatch.registerWorkerExit(handle, 42)
    entry = (JSON.parse(readFileSync(regPath, 'utf8')) as Registry).workers['wip-y']
    assert.equal(entry.status, 'handoff')
    assert.equal(entry.exitCode, 42)
    assert.equal(entry.headSha, git(wt, 'rev-parse', '--short', 'HEAD'))
    assert.ok(typeof entry.finishedAt === 'string')
    assert.ok(readFileSync(join(state, 'live-status.md'), 'utf8').startsWith('# Kovo Live Status\n'), 'exit hook synced live-status.md')
    assert.equal(existsSync(join(state, 'priorities.md')), false, 'exit hook never creates priorities.md')
  })

  it('skips registration for non-git dirs, the kill switch, and node:test children without KOVO_STATE_DIR', () => {
    const state = tmp()
    const opts = { tier: 'standard', mode: 'implement', expectedModel: 'm' }
    const spawnImpl = () => assert.fail('must not spawn sync')
    assert.equal(dispatch.registerWorkerStart({ worktree: tmp(), opts }, { env: { ...process.env, KOVO_STATE_DIR: state }, spawnImpl }), null)
    const { wt } = makeRepo()
    assert.equal(dispatch.registerWorkerStart({ worktree: wt, opts }, { env: { ...process.env, KOVO_STATE_DIR: state, KOVO_WORKER_REGISTRY: '0' }, spawnImpl }), null)
    assert.equal(dispatch.registerWorkerStart({ worktree: wt, opts }, { env: { HOME: state, NODE_TEST_CONTEXT: 'child' }, spawnImpl }), null)
    assert.deepEqual(readdirSync(state), [])
    dispatch.registerWorkerExit(null, 0) // no-op
  })
})

describe('ops-priorities-sync: script syntax + merge-stream hook placement', () => {
  it('node --check and bash -n pass', () => {
    for (const f of [SYNC, DISPATCH]) {
      const r = spawnSync(process.execPath, ['--check', f], { encoding: 'utf8' })
      assert.equal(r.status, 0, `${f}: ${r.stderr}`)
    }
    const b = spawnSync('bash', ['-n', MERGE_STREAM], { encoding: 'utf8' })
    assert.equal(b.status, 0, b.stderr)
  })

  it('merge-stream.sh syncs priorities after the PASS fast-forward (single + train) and never on dry-run', () => {
    const src = readFileSync(MERGE_STREAM, 'utf8')
    assert.match(src, /node "\$script" --quiet --repo "\$REPO_ROOT" "\$\{out_args\[@\]\}" <\/dev\/null >\/dev\/null \|\| true/)
    assert.ok(src.includes('out_args=(--out "${STATE_DIR}/live-status.md")'), 'sandboxed merges write live-status.md')
    assert.ok(!src.includes('out_args=(--out "${STATE_DIR}/priorities.md")'), 'merge-stream never targets curated priorities.md')
    const ff = src.lastIndexOf('if ! fast_forward_base "$BASE_SHA" "$MERGED_SHA"')
    const call = src.indexOf('\nsync_priorities\n', ff)
    const pass = src.indexOf('emit_result "PASS" "true"', ff)
    assert.ok(ff > 0 && call > ff && call < pass, 'single-branch sync runs between fast-forward and PASS emit')
    assert.ok(src.indexOf('PASS_DRY_RUN') < ff, 'dry-run exits before the sync call')
    assert.match(src, /if \(\( DRY_RUN == 0 && \$\{#TRAIN_LANDINGS\[@\]\} > 0 \)\); then\n\s+sync_priorities\n/)
  })
})

describe('sync-priorities: live-status.md default + stale branch filtering', () => {
  const NOW = Date.parse('2026-12-07T12:00:00Z')
  const ago = (ms: number) => new Date(NOW - ms).toISOString()
  const H = 3600_000

  it('defaults to live-status.md beside the registry, never priorities.md', () => {
    const p = sync.defaultPaths({ HOME: '/h', KOVO_STATE_DIR: '/s' })
    assert.equal(p.out, '/s/live-status.md')
    assert.equal(p.registry, '/s/worker-registry.json')
  })

  it('isActiveStream: running / ahead / dirty / recent handoff+failed stay; +0 clean and old finishes drop', () => {
    const row = (reg: Entry | undefined, ahead: number | null, dirty: boolean | null) => ({ reg, ahead, dirty })
    assert.equal(sync.isActiveStream(row({ status: 'running' }, 0, false), NOW), true)
    assert.equal(sync.isActiveStream(row({ status: 'exited (stale pid)' }, 0, false), NOW), true)
    assert.equal(sync.isActiveStream(row(undefined, 3, false), NOW), true)
    assert.equal(sync.isActiveStream(row(undefined, 0, true), NOW), true)
    assert.equal(sync.isActiveStream(row({ status: 'handoff', finishedAt: ago(2 * H) }, null, null), NOW), true)
    assert.equal(sync.isActiveStream(row({ status: 'failed', finishedAt: ago(23 * H) }, 0, false), NOW), true)
    assert.equal(sync.isActiveStream(row({ status: 'failed', finishedAt: ago(25 * H) }, 0, false), NOW), false)
    assert.equal(sync.isActiveStream(row({ status: 'done', finishedAt: ago(H) }, 0, false), NOW), false)
    assert.equal(sync.isActiveStream(row(undefined, 0, false), NOW), false)
    assert.equal(sync.isActiveStream(row(undefined, null, null), NOW), false)
  })

  it('omits dead +0 | clean merged branches with a one-line count and keeps the table crisp at scale', () => {
    const old = NOW / 1000 - 86400 * 5
    const dead = Array.from({ length: 350 }, (_, i) => ({
      path: `/w/${i}`,
      branch: `agents/old-${i}`,
      stream: `old-${i}`,
      ahead: 0,
      dirty: false,
      ct: old,
    }))
    const live = [
      { path: '/w/a', branch: 'agents/run-a', stream: 'run-a', ahead: 0, dirty: false, ct: NOW / 1000 },
      { path: '/w/b', branch: 'agents/ahead-b', stream: 'ahead-b', ahead: 2, dirty: false, ct: NOW / 1000 },
      { path: '/w/c', branch: 'agents/dirty-c', stream: 'dirty-c', ahead: 0, dirty: true, ct: NOW / 1000 },
    ]
    const text = sync.renderLiveBlock({
      now: NOW,
      main: { sha: 'abc1234', originSha: null, ahead: null, gatePass: true },
      commits: [],
      worktrees: [...dead, ...live],
      registry: { version: 1, workers: { 'run-a': { stream: 'run-a', branch: 'agents/run-a', status: 'running', model: 'm' } } },
      quarantine: { total: 0, kernel: 0, earliest: null, earliestCount: 0, maxTotal: null, maxKernel: null },
      redLocked: false,
    })
    for (const s of ['run-a', 'ahead-b', 'dirty-c']) assert.ok(text.includes(`**\`${s}\`**`), `${s} shown`)
    assert.ok(!/`old-\d+`/.test(text), 'no dead merged branch rows')
    assert.ok(text.includes('_Omitted 350 merged +0/clean branches._'))
    assert.ok(text.includes('(353 `agents/*` worktrees · 1 running · 1 clean + ahead)'))
    assert.ok(text.split('\n').length < 40, `live status stays crisp (${text.split('\n').length} lines)`)
  })
})

describe('sync-priorities: archiveCompletedPlans', () => {
  const ACTIVE = '## Plan Active\n\n- [x] Wave 1 landed\n- [ ] Wave 2\n- [ ] Exit Gate: certify\n'
  const DONE = '## Plan Done\n\n- [x] Wave 1\n  - [x] sub item\n- [x] **Exit Gate**: certified\n'
  const EXIT_ONLY = '## Plan Gate Ticked But Open\n\n- [ ] Wave 9 straggler\n- [x] Exit Gate\n'
  const FENCED = '## Strategy\n\n```md\n## Plan Inside Fence\n- [x] Exit Gate\n```\n'

  function setup(text: string, archive?: string) {
    const dir = tmp()
    const pri = join(dir, 'priorities.md')
    writeFileSync(pri, text)
    if (archive !== undefined) writeFileSync(join(dir, 'priorities-archive.md'), archive)
    return { dir, pri, arc: join(dir, 'priorities-archive.md') }
  }

  it('strips AUTO:LIVE, moves only 100%-[x] plans, and keeps active plans + prose byte-identical', () => {
    const curated = `# Kovo Priorities\n\nKeep **this** | prose.\n\n${FENCED}\n${ACTIVE}\n${DONE}\n${EXIT_ONLY}`
    const { pri, arc } = setup(`${sync.LIVE_START}\n| huge | stale | table |\n${sync.LIVE_END}\n\n${curated}`)
    const r = sync.archiveCompletedPlans(pri)
    assert.deepEqual(r.archived, ['Plan Done'])
    assert.equal(r.strippedLive, true)
    assert.equal(r.wrote, true)
    assert.equal(r.archive, arc, 'default archive sits beside priorities.md')
    const after = readFileSync(pri, 'utf8')
    assert.equal(after, `# Kovo Priorities\n\nKeep **this** | prose.\n\n${FENCED}\n${ACTIVE}\n${EXIT_ONLY}`)
    assert.equal(readFileSync(arc, 'utf8'), `# Kovo Priorities Archive\n\n${DONE}`)
    assert.equal(statSync(arc).mode & 0o777, 0o600)

    const again = sync.archiveCompletedPlans(pri)
    assert.deepEqual(again.archived, [])
    assert.equal(again.wrote, false, 'idempotent on an already-clean file')
    assert.equal(readFileSync(arc, 'utf8'), `# Kovo Priorities Archive\n\n${DONE}`)
  })

  it('appends to an existing archive, drops a trailing --- separator, and honors an explicit archive path', () => {
    const { dir, pri } = setup(`# P\n\n${DONE}\n---\n\n${ACTIVE}`)
    const arc = join(dir, 'custom', 'archive.md')
    mkdirSync(dirname(arc))
    writeFileSync(arc, '# Old Archive\n\n## Plan Older\n- [x] Exit Gate\n\n')
    const r = sync.archiveCompletedPlans(pri, arc)
    assert.deepEqual(r.archived, ['Plan Done'])
    assert.equal(r.strippedLive, false)
    assert.equal(readFileSync(arc, 'utf8'), `# Old Archive\n\n## Plan Older\n- [x] Exit Gate\n\n${DONE}`)
    assert.equal(readFileSync(pri, 'utf8'), `# P\n\n${ACTIVE}`)
  })

  it('CLI --archive-completed / --archive-out wiring; --archive-out alone is rejected without side effects', () => {
    const { dir, pri } = setup(`# P\n\n${ACTIVE}\n${DONE}`)
    const arc = join(dir, 'a.md')
    const env = { ...process.env, KOVO_PRIORITIES_SYNC: '' }
    const r = spawnSync(process.execPath, [SYNC, '--archive-completed', pri, '--archive-out', arc], { env, encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, /\[sync-priorities\] archived 1 completed plan\(s\) to .*\/a\.md/)
    assert.ok(readFileSync(arc, 'utf8').includes('## Plan Done'))
    assert.ok(!readFileSync(pri, 'utf8').includes('## Plan Done'))
    assert.deepEqual(readdirSync(dir).sort(), ['a.md', 'priorities.md'], 'no live-status.md written in archive mode')

    const bad = spawnSync(process.execPath, [SYNC, '--archive-out', arc], { env, encoding: 'utf8' })
    assert.equal(bad.status, 0)
    assert.match(bad.stderr, /--archive-out requires --archive-completed/)
  })
})
