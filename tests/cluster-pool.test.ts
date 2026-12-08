/**
 * Hermetic unit + end-to-end tests for the unified 2-box compute pool:
 *   1. scripts/pool-daemon.mjs — cross-room HTTP lease acquisition, contention, TTL expiry,
 *      heartbeat, release, /status headroom accounting, and direct pool-leases placement when unreachable.
 *   2. scripts/pool-exec.mjs — transparent local + mocked-SSH remote execution (git bundle +
 *      dirty diff patch shipping, live streaming, remote cleanup, exact exit code, lease release).
 *   3. scripts/run-fast-tests.sh --pool — proportional headroom shard splitting, CI/SSH/node_modules
 *      clean local fallback, fail-closed aggregation, and full 2-box sharded execution via fake SSH.
 *
 * Zero live SSH, ephemeral loopback ports only, deterministic under CI=true.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawn } from 'node:child_process'
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

/** Repo-relative paths of `seeds` plus every file reachable via relative static/dynamic imports (`./`, `../`). */
function withRelativeImportClosure(seeds: string[]): string[] {
  const seen = new Set<string>()
  const queue = [...seeds]
  while (queue.length > 0) {
    const rel = queue.shift() as string
    if (seen.has(rel)) continue
    seen.add(rel)
    if (!/\.(mjs|js|ts)$/.test(rel)) continue
    const text = readFileSync(join(REPO_ROOT, rel), 'utf8')
    for (const m of text.matchAll(/(?:\bfrom\s*|\bimport\s*\(\s*)['"](\.\.?\/[^'"]+)['"]/g)) {
      const dep = join(dirname(rel), m[1])
      if (existsSync(join(REPO_ROOT, dep))) queue.push(dep)
    }
  }
  return [...seen]
}
const poolMod = await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'pool-scheduler.mjs')).href)
const daemonMod = await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'pool-daemon.mjs')).href)
const execMod = await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'pool-exec.mjs')).href)

const GB = 1024 * 1024
interface FakeNode {
  name: string
  local: boolean
  interactive: boolean
  host?: string
  online: boolean
  load1: number
  load5: number
  nproc: number
  memTotalKb: number
  memAvailKb: number
  hasClaude: boolean
  hasDocker: boolean
  hasKvm: boolean
}

function makeNode(name: string, overrides: Partial<FakeNode> = {}): FakeNode {
  const local = name === 'local'
  return {
    name,
    local,
    interactive: local,
    ...(local ? {} : { host: name }),
    online: true,
    load1: 0,
    load5: 0,
    nproc: 32,
    memTotalKb: 92 * GB,
    memAvailKb: 80 * GB,
    hasClaude: true,
    hasDocker: true,
    hasKvm: true,
    ...overrides,
  }
}

const tempDirs: string[] = []
const runningDaemons: Array<{ stop: () => Promise<void> }> = []

after(async () => {
  for (const d of runningDaemons) {
    await d.stop().catch(() => {
      // Best-effort server shutdown during test cleanup.
    })
  }
  for (const dir of tempDirs) {
    rmSync(dir, { recursive: true, force: true })
  }
})

function mkTmp(prefix = 'kovo-cluster-pool-'): string {
  const d = mkdtempSync(join(tmpdir(), prefix))
  tempDirs.push(d)
  return d
}

function git(cwd: string, ...args: string[]): string {
  return execFileSync('git', ['-C', cwd, ...args], { encoding: 'utf8' }).trim()
}

function spawnAsync(
  cmd: string,
  args: string[],
  opts: { cwd: string; env: NodeJS.ProcessEnv; timeout?: number },
): Promise<{ status: number | null; stdout: string; stderr: string }> {
  return new Promise((resolveRun, rejectRun) => {
    const child = spawn(cmd, args, { cwd: opts.cwd, env: opts.env, stdio: ['ignore', 'pipe', 'pipe'] })
    let stdout = ''
    let stderr = ''
    let timer: ReturnType<typeof setTimeout> | null = null
    if (opts.timeout) {
      timer = setTimeout(() => {
        child.kill('SIGKILL')
      }, opts.timeout)
      timer.unref?.()
    }
    child.stdout?.on('data', (c) => {
      stdout += String(c)
    })
    child.stderr?.on('data', (c) => {
      stderr += String(c)
    })
    child.on('error', (err) => {
      if (timer) clearTimeout(timer)
      rejectRun(err)
    })
    child.on('close', (code) => {
      if (timer) clearTimeout(timer)
      resolveRun({ status: code, stdout, stderr })
    })
  })
}

function createFakeSshShims(
  remoteHome: string,
  { traceFile = '', mode = 'ok', probeLine = '' }: { traceFile?: string; mode?: 'ok' | 'unreachable'; probeLine?: string } = {},
) {
  const binDir = mkTmp('kovo-fake-ssh-')
  const sshPath = join(binDir, 'ssh')
  const scpPath = join(binDir, 'scp')

  const sshScript = `#!/usr/bin/env bash
set -euo pipefail
REMOTE_HOME=${JSON.stringify(remoteHome)}
TRACE=${JSON.stringify(traceFile)}
MODE=${JSON.stringify(mode)}
PROBE_LINE=${JSON.stringify(probeLine)}
while [[ $# -gt 0 ]]; do
  case "$1" in
    -o) shift 2 ;;
    --) shift; break ;;
    -*) shift ;;
    *) break ;;
  esac
done
HOST="\${1:-}"
SCRIPT="\${2:-}"
if [[ -n "$TRACE" ]]; then printf 'ssh:%s\\n' "$HOST" >> "$TRACE"; fi
if [[ "$MODE" == "unreachable" ]]; then exit 255; fi
if [[ -n "$PROBE_LINE" && "$SCRIPT" == *"KOVO_POOL_PROBE=1"* ]]; then
  printf '%s\\n' "$PROBE_LINE"
  exit 0
fi
HOME="$REMOTE_HOME" /bin/sh -c "$SCRIPT"
`
  const scpScript = `#!/usr/bin/env bash
set -euo pipefail
TRACE=${JSON.stringify(traceFile)}
MODE=${JSON.stringify(mode)}
while [[ $# -gt 0 ]]; do
  case "$1" in
    -o) shift 2 ;;
    -q) shift ;;
    --) shift; break ;;
    -*) shift ;;
    *) break ;;
  esac
done
SRC="$1"
DST="$2"
if [[ -n "$TRACE" ]]; then printf 'scp:%s->%s\\n' "$SRC" "$DST" >> "$TRACE"; fi
if [[ "$MODE" == "unreachable" ]]; then exit 255; fi
SRC_PATH="\${SRC#*:}"
DST_PATH="\${DST#*:}"
cp "$SRC_PATH" "$DST_PATH"
`
  writeFileSync(sshPath, sshScript)
  writeFileSync(scpPath, scpScript)
  chmodSync(sshPath, 0o755)
  chmodSync(scpPath, 0o755)
  return { sshPath, scpPath }
}

function initLocalAndRemoteRepo() {
  const localRepo = mkTmp('kovo-local-repo-')
  const remoteHome = mkTmp('kovo-remote-home-')
  const remoteRepo = join(remoteHome, 'guardian-lab', 'repo')
  mkdirSync(dirname(remoteRepo), { recursive: true })
  git(localRepo, 'init', '-b', 'main')
  git(localRepo, 'config', 'user.email', 'test@example.com')
  git(localRepo, 'config', 'user.name', 'Test')
  git(localRepo, 'config', 'core.hooksPath', '/dev/null')
  writeFileSync(join(localRepo, 'README.md'), 'base\n')
  git(localRepo, 'add', 'README.md')
  git(localRepo, 'commit', '-m', 'init')
  execFileSync('git', ['clone', '--quiet', localRepo, remoteRepo], { encoding: 'utf8' })
  git(remoteRepo, 'config', 'user.email', 'test@example.com')
  git(remoteRepo, 'config', 'user.name', 'Test')
  return { localRepo, remoteHome, remoteRepo }
}

async function startTestDaemon(
  nodes: FakeNode[],
  opts: { now?: () => number; probeCacheMs?: number; sweepIntervalMs?: number } = {},
) {
  const daemon = daemonMod.createPoolDaemonServer({
    port: 0,
    probeCacheMs: opts.probeCacheMs ?? 0,
    sweepIntervalMs: opts.sweepIntervalMs ?? 0,
    now: opts.now,
    loadConfig: () => nodes.map((n) => ({ name: n.name, local: n.local, interactive: n.interactive, host: n.host })),
    probe: async () => ({ probedAt: (opts.now ?? Date.now)(), nodes }),
  })
  const info = await daemon.start()
  runningDaemons.push(daemon)
  return { daemon, info }
}

// ---------------------------------------------------------------------------------------------
// 1. pool-daemon tests
// ---------------------------------------------------------------------------------------------

describe('pool-daemon: cross-room leasing, contention, TTL expiry, heartbeat, and fallback', () => {
  it('acquires leases on highest-headroom node, shifts under cross-room contention, and returns wait when saturated', async () => {
    let clock = 1_700_000_000_000
    const nodes = [
      makeNode('local', { load1: 6 }),         // usable=19.2 (40% interactive reserve), free=13.2 (68.75%)
      makeNode('kovo-worker-1', { load1: 8 }), // usable=27.2, free=19.2 (~70.6%)
    ]
    const { info } = await startTestDaemon(nodes, { now: () => clock })

    // Health + initial status
    const healthRes = await fetch(`${info.baseUrl}/health`)
    assert.equal(healthRes.status, 200)
    const health = await healthRes.json()
    assert.equal(health.ok, true)
    assert.equal(health.port, info.port)

    // First cross-room lease (12 cores) goes to higher-headroom kovo-worker-1
    const r1 = await fetch(`${info.baseUrl}/lease`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ caller: 'room-a', jobKind: 'worker-gate', cores: 12, ramGb: 8, ttlSec: 60 }),
    }).then((r) => r.json())
    assert.equal(r1.ok, true)
    assert.equal(r1.action, 'place')
    assert.equal(r1.node, 'kovo-worker-1')
    assert.ok(r1.leaseId)

    // Second cross-room lease (10 cores, non-gate kind so the 15% headless gate floor does not apply): kovo-worker-1
    // now has 7.2/27.2 (~26%, below the headless-first 30% bar and too small for 10 cores) vs local 13.2/19.2 (~69%)
    // -> picks local!
    const r2 = await fetch(`${info.baseUrl}/lease`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ caller: 'room-b', jobKind: 'generic', cores: 10, ramGb: 8, ttlSec: 60 }),
    }).then((r) => r.json())
    assert.equal(r2.ok, true)
    assert.equal(r2.node, 'local')

    // /status reflects both active leases and reduced headroom
    const status = await fetch(`${info.baseUrl}/status`).then((r) => r.json())
    assert.equal(status.ok, true)
    assert.equal(status.leases.length, 2)
    assert.equal(status.inflightByNode['kovo-worker-1'].cores, 12)
    assert.equal(status.inflightByNode.local.cores, 10)

    // Third lease (6 cores) fits on kovo-worker-1 (7.2 free; local has 3.2) -> placed
    const r3 = await fetch(`${info.baseUrl}/lease`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ caller: 'room-c', jobKind: 'worker-gate', cores: 6, ramGb: 8, ttlSec: 60 }),
    }).then((r) => r.json())
    assert.equal(r3.ok, true)
    assert.equal(r3.node, 'kovo-worker-1')

    // Fourth lease (8 cores): both boxes are now saturated -> admission backpressure { ok: false, action: 'wait' }
    const r4 = await fetch(`${info.baseUrl}/lease`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ caller: 'room-d', jobKind: 'worker-gate', cores: 8, ramGb: 8, ttlSec: 60 }),
    }).then((r) => r.json())
    assert.equal(r4.ok, false)
    assert.equal(r4.action, 'wait')
    assert.equal(r4.reason, 'pool_saturated')

    // Releasing r1 frees 12 cores on kovo-worker-1 so room-d can immediately acquire
    const del1 = await fetch(`${info.baseUrl}/lease/${encodeURIComponent(r1.leaseId)}`, { method: 'DELETE' }).then((r) => r.json())
    assert.equal(del1.ok, true)
    assert.equal(del1.released, true)

    const r5 = await fetch(`${info.baseUrl}/lease`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ caller: 'room-d', jobKind: 'worker-gate', cores: 8, ramGb: 8, ttlSec: 60 }),
    }).then((r) => r.json())
    assert.equal(r5.ok, true)
    assert.equal(r5.node, 'kovo-worker-1')

    // Releasing an unknown lease returns 404
    const delMissing = await fetch(`${info.baseUrl}/lease/nonexistent-lease`, { method: 'DELETE' })
    assert.equal(delMissing.status, 404)
  })

  it('auto-expires leases after TTL (crashed caller never leaks slots) and extends TTL via heartbeat', async () => {
    let clock = 1_700_000_000_000
    const nodes = [makeNode('local', { load1: 9.2 })] // usable=19.2, free=10
    const { daemon, info } = await startTestDaemon(nodes, { now: () => clock })

    const l1 = await daemonMod.acquireLease({
      caller: 'crash-room',
      jobKind: 'worker-gate',
      cores: 9,
      ramGb: 4,
      ttlSec: 10,
      port: info.port,
      autoStart: false,
    })
    assert.equal(l1.ok, true)
    assert.equal(l1.fallback, false)

    // Immediately saturated for another 8-core job
    const blocked = await daemonMod.acquireLease({
      caller: 'other-room',
      jobKind: 'worker-gate',
      cores: 8,
      ramGb: 4,
      ttlSec: 10,
      port: info.port,
      autoStart: false,
    })
    assert.equal(blocked.ok, false)
    assert.equal(blocked.action, 'wait')

    // Advance 6s and heartbeat -> extends expiry to clock + 20s
    clock += 6_000
    const hb = await daemonMod.heartbeatLease(l1.leaseId, { ttlSec: 20, port: info.port })
    assert.equal(hb.ok, true)
    assert.equal(hb.expiresAt, clock + 20_000)

    // Advance 12s (past original 10s TTL, still inside renewed 20s TTL) -> still active
    clock += 12_000
    assert.equal(daemon.getActiveLeases().length, 1)

    // Advance another 9s (past renewed 20s TTL) -> auto-expired, slot immediately available!
    clock += 9_000
    assert.equal(daemon.getActiveLeases().length, 0)

    const hbExpired = await daemonMod.heartbeatLease(l1.leaseId, { port: info.port })
    assert.equal(hbExpired.ok, false)

    const acquired = await daemonMod.acquireLease({
      caller: 'other-room',
      jobKind: 'worker-gate',
      cores: 8,
      ramGb: 4,
      ttlSec: 30,
      port: info.port,
      autoStart: false,
    })
    assert.equal(acquired.ok, true)
    assert.equal(acquired.node, 'local')
  })

  it('places through the pool-leases ledger directly (never lease-less) when the daemon is unavailable', async () => {
    const res = await daemonMod.acquireLease({
      caller: 'fallback-caller',
      jobKind: 'tsc',
      port: 1, // unreachable port with autoStart=false
      autoStart: false,
      fallbackProbe: async () => ({
        probedAt: Date.now(),
        nodes: [
          makeNode('local', { load1: 20 }),
          makeNode('kovo-worker-1', { load1: 1 }),
        ],
      }),
    })
    assert.equal(res.ok, true)
    assert.equal(res.fallback, true)
    assert.equal(res.via, 'ledger')
    assert.match(res.leaseId, /^pl-/)
    assert.equal(res.node, 'kovo-worker-1')
    const released = await daemonMod.releaseLease(res.leaseId, { via: res.via })
    assert.equal(released.released, true)
  })
})

// ---------------------------------------------------------------------------------------------
// 2. pool-exec tests
// ---------------------------------------------------------------------------------------------

describe('pool-exec: transparent local & mocked-SSH remote execution', () => {
  it('parses CLI args and validates job kind, node, and command after --', () => {
    const parsed = execMod.parseCliArgs([
      '--job', 'worker-gate',
      '--repo', REPO_ROOT,
      '--node', 'kovo-worker-1',
      '--ttl-sec', '90',
      '--', 'echo', 'hello world',
    ])
    assert.equal(parsed.job, 'worker-gate')
    assert.equal(parsed.node, 'kovo-worker-1')
    assert.equal(parsed.ttlSec, 90)
    assert.deepEqual(parsed.command, ['echo', 'hello world'])
    assert.throws(() => execMod.parseCliArgs(['--job', 'tsc']), poolMod.PoolConfigError)
    assert.throws(() => execMod.parseCliArgs(['--job', 'unknown-kind', '--', 'true']), poolMod.PoolConfigError)
    assert.throws(() => execMod.parseCliArgs(['--node', '-bad', '--', 'true']), poolMod.PoolConfigError)
  })

  it('executes locally when placed on local, propagates stdout/stderr & exact exit code, and releases lease', async () => {
    const { daemon, info } = await startTestDaemon([makeNode('local', { load1: 1 })])
    const out: string[] = []
    const err: string[] = []

    const okRes = await execMod.runPoolExec(
      {
        job: 'generic',
        repoDir: REPO_ROOT,
        node: 'local',
        daemonPort: info.port,
        stdout: { write: (c: string | Buffer) => out.push(String(c)) },
        stderr: { write: (c: string | Buffer) => err.push(String(c)) },
      },
      ['node -e "process.stdout.write(\'LOCAL_OK:\'+process.env.KOVO_POOL_NODE); process.stderr.write(\'ERR_NOTE\')"'],
    )
    assert.equal(okRes.ok, true)
    assert.equal(okRes.exitCode, 0)
    assert.equal(okRes.node, 'local')
    assert.equal(okRes.remote, false)
    assert.equal(out.join(''), 'LOCAL_OK:local')
    assert.equal(err.join(''), 'ERR_NOTE')
    assert.equal(daemon.getActiveLeases().length, 0, 'lease released after local success')

    const failRes = await execMod.runPoolExec(
      {
        job: 'generic',
        repoDir: REPO_ROOT,
        node: 'local',
        daemonPort: info.port,
        stdout: { write: () => true },
        stderr: { write: () => true },
      },
      ['exit 42'],
    )
    assert.equal(failRes.ok, false)
    assert.equal(failRes.exitCode, 42)
    assert.equal(daemon.getActiveLeases().length, 0, 'lease released after local failure')
  })

  it('ships HEAD bundle + dirty working-tree patch (modified + untracked) over mocked SSH, cleans up, and propagates exact exit code', async () => {
    const { localRepo, remoteHome, remoteRepo } = initLocalAndRemoteRepo()
    // Add a new local commit not yet on remoteRepo
    writeFileSync(join(localRepo, 'committed.txt'), 'from-head-commit\n')
    git(localRepo, 'add', 'committed.txt')
    git(localRepo, 'commit', '-m', 'add committed file')
    // Make dirty tracked edit + untracked file (never committed!)
    writeFileSync(join(localRepo, 'README.md'), 'base\ndirty-tracked-line\n')
    writeFileSync(join(localRepo, 'untracked-new.txt'), 'dirty-untracked-content\n')
    // Ensure remoteRepo has a node_modules sentinel to verify symlink wiring
    mkdirSync(join(remoteRepo, 'node_modules'), { recursive: true })
    writeFileSync(join(remoteRepo, 'node_modules', '.sentinel'), 'ready\n')

    const traceFile = join(mkTmp('kovo-trace-'), 'trace.log')
    const { sshPath, scpPath } = createFakeSshShims(remoteHome, { traceFile })
    const { daemon, info } = await startTestDaemon([
      makeNode('local', { load1: 20 }),
      makeNode('kovo-worker-1', { load1: 1 }),
    ])

    const out: string[] = []
    const err: string[] = []
    const res = await execMod.runPoolExec(
      {
        job: 'tsc',
        repoDir: localRepo,
        remoteRepoDir: '~/guardian-lab/repo',
        node: 'auto',
        daemonPort: info.port,
        env: { ...process.env, CI: '' },
        stdout: { write: (c: string | Buffer) => out.push(String(c)) },
        stderr: { write: (c: string | Buffer) => err.push(String(c)) },
        deps: { sshBin: sshPath, scpBin: scpPath },
      },
      [
        'test "$(cat committed.txt)" = "from-head-commit" && grep -q dirty-tracked-line README.md && test "$(cat untracked-new.txt)" = "dirty-untracked-content" && test -f node_modules/.sentinel && echo "REMOTE_EXEC_OK:$KOVO_POOL_NODE:$KOVO_POOL_REMOTE"',
      ],
    )

    assert.equal(res.ok, true, `stderr=${err.join('')} res=${JSON.stringify(res)}`)
    assert.equal(res.exitCode, 0)
    assert.equal(res.remote, true)
    assert.equal(res.node, 'kovo-worker-1')
    assert.equal(res.dirtyPatch, true)
    assert.equal(res.bundleMode, 'incremental')
    assert.match(out.join(''), /REMOTE_EXEC_OK:kovo-worker-1:1/)
    assert.equal(daemon.getActiveLeases().length, 0, 'lease released after remote run')

    // Remote repo stays clean (no leftover worktrees, no transfer refs)
    const wtLines = git(remoteRepo, 'worktree', 'list', '--porcelain').split('\n').filter((l) => l.startsWith('worktree '))
    assert.equal(wtLines.length, 1, 'isolated remote worktree cleaned up')
    assert.equal(git(remoteRepo, 'for-each-ref', 'refs/kovo-transfer/'), '')
    assert.equal(git(localRepo, 'for-each-ref', 'refs/kovo-transfer/'), '')
    const trace = readFileSync(traceFile, 'utf8')
    assert.match(trace, /scp:.*in\.bundle/)
    assert.match(trace, /scp:.*dirty\.patch/)

    // Exact non-zero remote exit code propagates fail-closed (no local fallback)
    const failRes = await execMod.runPoolExec(
      {
        job: 'tsc',
        repoDir: localRepo,
        remoteRepoDir: '~/guardian-lab/repo',
        node: 'auto',
        daemonPort: info.port,
        env: { ...process.env, CI: '' },
        stdout: { write: () => true },
        stderr: { write: () => true },
        deps: { sshBin: sshPath, scpBin: scpPath },
      },
      ['exit 19'],
    )
    assert.equal(failRes.ok, false)
    assert.equal(failRes.exitCode, 19)
    assert.equal(failRes.remote, true)
    assert.equal(daemon.getActiveLeases().length, 0, 'lease released after remote failure')
  })

  it('falls back to local when --node auto hits unreachable SSH, and returns exit 75 when remote host is explicitly pinned', async () => {
    const { localRepo, remoteHome } = initLocalAndRemoteRepo()
    const { sshPath, scpPath } = createFakeSshShims(remoteHome, { mode: 'unreachable' })
    const { daemon, info } = await startTestDaemon([
      makeNode('local', { load1: 20 }),
      makeNode('kovo-worker-1', { load1: 1 }),
    ])

    const autoOut: string[] = []
    const autoRes = await execMod.runPoolExec(
      {
        job: 'generic',
        repoDir: localRepo,
        node: 'auto',
        daemonPort: info.port,
        env: { ...process.env, CI: '' },
        stdout: { write: (c: string | Buffer) => autoOut.push(String(c)) },
        stderr: { write: () => true },
        deps: { sshBin: sshPath, scpBin: scpPath },
      },
      ['echo FALLBACK_LOCAL_OK'],
    )
    assert.equal(autoRes.ok, true)
    assert.equal(autoRes.exitCode, 0)
    assert.equal(autoRes.fallbackLocal, true)
    assert.match(autoOut.join(''), /FALLBACK_LOCAL_OK/)
    assert.equal(daemon.getActiveLeases().length, 0)

    const pinnedRes = await execMod.runPoolExec(
      {
        job: 'generic',
        repoDir: localRepo,
        node: 'kovo-worker-1',
        daemonPort: info.port,
        env: { ...process.env, CI: '' },
        stdout: { write: () => true },
        stderr: { write: () => true },
        deps: { sshBin: sshPath, scpBin: scpPath },
      },
      ['echo SHOULD_NOT_RUN'],
    )
    assert.equal(pinnedRes.ok, false)
    assert.equal(pinnedRes.exitCode, poolMod.REMOTE_UNREACHABLE_EXIT_CODE)
    assert.equal(daemon.getActiveLeases().length, 0)
  })
})

// ---------------------------------------------------------------------------------------------
// 3. run-fast-tests.sh --pool unit + hermetic 2-box E2E tests
// ---------------------------------------------------------------------------------------------

describe('run-fast-tests.sh --pool: proportional sharding, fallback guards, and fail-closed aggregation', () => {
  it('planPoolShards splits proportionally by live headroom (~35% local / ~65% remote) with zero dropped or duplicated files', () => {
    const files = Array.from({ length: 20 }, (_, i) => `tests/suite-${String(i).padStart(2, '0')}.test.ts`)
    const split = execMod.planPoolShards(files, {
      localHeadroom: { effectiveFreeRatio: 0.583, usableCores: 24 },   // weight ~14.0 -> ~34.8%
      remoteHeadroom: { effectiveFreeRatio: 0.963, usableCores: 27.2 }, // weight ~26.2 -> ~65.2%
    })
    assert.ok(split.localShare >= 0.3 && split.localShare <= 0.4, `expected ~35% localShare, got ${split.localShare}`)
    assert.ok(split.remoteShare >= 0.6 && split.remoteShare <= 0.7, `expected ~65% remoteShare, got ${split.remoteShare}`)
    assert.equal(split.localFiles.length + split.remoteFiles.length, files.length)
    assert.deepEqual([...split.localFiles, ...split.remoteFiles].sort(), [...files].sort())
    assert.ok(split.remoteFiles.length > split.localFiles.length, 'higher-headroom remote gets larger share')
  })

  it('selectFastTestsPoolTarget cleanly falls back on CI=true, higher local headroom, or missing remote node_modules', async () => {
    const ciRes = await execMod.selectFastTestsPoolTarget({ env: { CI: 'true' } })
    assert.deepEqual(ciRes, { usePool: false, reason: 'ci_disabled' })

    const localHigher = await execMod.selectFastTestsPoolTarget({
      env: { CI: '' },
      deps: {
        getDaemonStatus: null,
        loadPoolConfig: () => poolMod.DEFAULT_POOL,
        probePool: async () => ({
          probedAt: Date.now(),
          nodes: [
            makeNode('local', { load1: 1 }),
            makeNode('kovo-worker-1', { load1: 20 }),
          ],
        }),
      },
    })
    assert.equal(localHigher.usePool, false)
    assert.equal(localHigher.reason, 'local_has_higher_or_equal_headroom')

    const { remoteHome } = initLocalAndRemoteRepo()
    // Note: remoteRepo intentionally has NO node_modules directory yet
    const { sshPath } = createFakeSshShims(remoteHome)
    const missingNm = await execMod.selectFastTestsPoolTarget({
      env: { CI: '' },
      remoteRepoDir: '~/guardian-lab/repo',
      deps: {
        getDaemonStatus: null,
        sshBin: sshPath,
        loadPoolConfig: () => poolMod.DEFAULT_POOL,
        probePool: async () => ({
          probedAt: Date.now(),
          nodes: [
            makeNode('local', { load1: 14 }),
            makeNode('kovo-worker-1', { load1: 1 }),
          ],
        }),
      },
    })
    assert.equal(missingNm.usePool, false)
    assert.equal(missingNm.reason, 'remote_node_modules_missing')

    // Create remote node_modules -> now pool activates!
    mkdirSync(join(remoteHome, 'guardian-lab', 'repo', 'node_modules'), { recursive: true })
    const readyRes = await execMod.selectFastTestsPoolTarget({
      env: { CI: '' },
      remoteRepoDir: '~/guardian-lab/repo',
      deps: {
        getDaemonStatus: null,
        sshBin: sshPath,
        loadPoolConfig: () => poolMod.DEFAULT_POOL,
        probePool: async () => ({
          probedAt: Date.now(),
          nodes: [
            makeNode('local', { load1: 14 }),
            makeNode('kovo-worker-1', { load1: 1 }),
          ],
        }),
      },
    })
    assert.equal(readyRes.usePool, true)
    assert.equal(readyRes.remoteNode.name, 'kovo-worker-1')
  })

  it('aggregateFastTestShards merges counts and fails closed on any failing file, bad exit, missing file, or corrupt JSON', () => {
    const mkReport = (ok: boolean, files: string[], failed: string[] = []) =>
      JSON.stringify({
        ok,
        passedFiles: files.length - failed.length,
        failedFiles: failed.map((f) => ({ file: f, fail: 1, quarantinedFail: 0, tests: 2, ms: 10, reason: 'boom' })),
        staleEntries: [],
        ledgerDrift: [],
        flakyQuarantined: [],
        totalTests: files.length * 2,
        totalPass: files.length * 2 - failed.length,
        totalFail: failed.length,
        totalQuarantinedFail: 0,
        totalSkip: 0,
        files: files.map((f) => ({ file: f, ms: 10, tests: 2, pass: failed.includes(f) ? 1 : 2, ok: !failed.includes(f), mode: 'isolated' })),
      })

    const allPass = execMod.aggregateFastTestShards(
      { exitCode: 0, stdout: mkReport(true, ['tests/a.test.ts', 'tests/b.test.ts']) },
      { exitCode: 0, stdout: mkReport(true, ['tests/c.test.ts', 'tests/d.test.ts']) },
      { expectedFiles: ['tests/a.test.ts', 'tests/b.test.ts', 'tests/c.test.ts', 'tests/d.test.ts'] },
    )
    assert.equal(allPass.ok, true)
    assert.equal(allPass.passedFiles, 4)
    assert.equal(allPass.totalTests, 8)
    assert.equal(allPass.totalPass, 8)
    assert.equal(allPass.failedFiles.length, 0)

    const remoteFail = execMod.aggregateFastTestShards(
      { exitCode: 0, stdout: mkReport(true, ['tests/a.test.ts']) },
      { exitCode: 1, stdout: mkReport(false, ['tests/b.test.ts'], ['tests/b.test.ts']) },
      { expectedFiles: ['tests/a.test.ts', 'tests/b.test.ts'] },
    )
    assert.equal(remoteFail.ok, false)
    assert.equal(remoteFail.failedFiles.length, 1)
    assert.equal(remoteFail.failedFiles[0].file, 'tests/b.test.ts')
    assert.equal(remoteFail.failedFiles[0].shard, 'remote')

    const corruptJson = execMod.aggregateFastTestShards(
      { exitCode: 0, stdout: mkReport(true, ['tests/a.test.ts']) },
      { exitCode: 1, stdout: 'not json at all' },
      { expectedFiles: ['tests/a.test.ts', 'tests/b.test.ts'] },
    )
    assert.equal(corruptJson.ok, false)
    assert.ok(corruptJson.shardErrors.length > 0)

    const missingFile = execMod.aggregateFastTestShards(
      { exitCode: 0, stdout: mkReport(true, ['tests/a.test.ts']) },
      { exitCode: 0, stdout: mkReport(true, ['tests/b.test.ts']) },
      { expectedFiles: ['tests/a.test.ts', 'tests/b.test.ts', 'tests/c.test.ts'] },
    )
    assert.equal(missingFile.ok, false)
    assert.deepEqual(missingFile.missingFiles, ['tests/c.test.ts'])
  })

  it('runs scripts/run-fast-tests.sh --suites-only --pool end-to-end across local + mocked SSH remote, fails closed on remote failure, and falls back in CI', async () => {
    const { localRepo, remoteHome, remoteRepo } = initLocalAndRemoteRepo()
    // Populate minimal runnable harness in the synthetic repo (tests-mini/ avoids default-dir EXCLUDE_SPECS check)
    mkdirSync(join(localRepo, 'scripts', 'lib'), { recursive: true })
    mkdirSync(join(localRepo, 'tests-mini'), { recursive: true })
    // Seed entry points + their transitive relative-import closure, so a new scripts/lib/*.mjs helper
    // imported by pool-scheduler (etc.) can never break this fixture with ERR_MODULE_NOT_FOUND.
    for (const rel of withRelativeImportClosure([
      'scripts/run-fast-tests.sh',
      'scripts/pool-scheduler.mjs',
      'scripts/pool-daemon.mjs',
      'scripts/pool-exec.mjs',
      'scripts/test-tiers.ts',
      'scripts/runtime-profile.ts',
      'scripts/lib/fast-test-batches.mjs',
    ])) {
      mkdirSync(dirname(join(localRepo, rel)), { recursive: true })
      copyFileSync(join(REPO_ROOT, rel), join(localRepo, rel))
    }
    chmodSync(join(localRepo, 'scripts/run-fast-tests.sh'), 0o755)
    writeFileSync(join(localRepo, '.gitignore'), 'node_modules/\n')

    for (let i = 1; i <= 6; i++) {
      writeFileSync(
        join(localRepo, 'tests-mini', `p${i}.test.ts`),
        `import { it } from 'node:test'\nimport assert from 'node:assert/strict'\nit('passes ${i}', () => { assert.equal(${i}, ${i}) })\n`,
      )
    }
    git(localRepo, 'add', '.')
    git(localRepo, 'commit', '-m', 'populate mini-repo')
    // Leave remoteRepo at base commit so run-fast-tests.sh --pool exercises real git bundle transfer too!
    if (existsSync(join(REPO_ROOT, 'node_modules'))) {
      symlinkSync(join(REPO_ROOT, 'node_modules'), join(localRepo, 'node_modules'))
      symlinkSync(join(REPO_ROOT, 'node_modules'), join(remoteRepo, 'node_modules'))
    } else {
      mkdirSync(join(localRepo, 'node_modules'), { recursive: true })
      mkdirSync(join(remoteRepo, 'node_modules'), { recursive: true })
    }

    const traceFile = join(mkTmp('kovo-rft-trace-'), 'trace.log')
    const { sshPath, scpPath } = createFakeSshShims(remoteHome, { traceFile })
    const { daemon, info } = await startTestDaemon([
      makeNode('local', { load1: 14 }),        // ~42% headroom
      makeNode('kovo-worker-1', { load1: 1 }), // ~96% headroom -> remote takes ~65%
    ])

    const baseEnv = {
      ...process.env,
      CI: '',
      KOVO_POOL_DAEMON_PORT: String(info.port),
      KOVO_SSH_BIN: sshPath,
      KOVO_SCP_BIN: scpPath,
      KOVO_REMOTE_REPO_DIR: '~/guardian-lab/repo',
      KOVO_FAST_TEST_BATCH_SIZE: '0',
      KOVO_FAST_TEST_TIMINGS: '0',
      KOVO_FAST_TEST_COMPILE_CACHE: '0',
      KOVO_FAST_TEST_JOBS: '2',
    }

    // (A) 2-box sharded PASS
    const passRun = await spawnAsync('bash', ['scripts/run-fast-tests.sh', '--suites-only', '--tests-dir', 'tests-mini', '--pool', '--json'], {
      cwd: localRepo,
      env: baseEnv,
      timeout: 60_000,
    })
    assert.equal(passRun.status, 0, `stdout=${passRun.stdout}\nstderr=${passRun.stderr}`)
    const passJson = JSON.parse(passRun.stdout)
    assert.equal(passJson.ok, true)
    assert.equal(passJson.pool?.enabled, true)
    assert.equal(passJson.pool?.remoteNode, 'kovo-worker-1')
    assert.equal(passJson.passedFiles, 6)
    assert.equal(passJson.failedFiles.length, 0)
    assert.ok(passJson.pool.localFilesCount >= 1 && passJson.pool.remoteFilesCount >= 1)
    assert.equal(passJson.pool.localFilesCount + passJson.pool.remoteFilesCount, 6)
    assert.equal(daemon.getActiveLeases().length, 0, 'all pool leases released after sharded run')

    // (B) Dirty failing test in one suite -> fails closed with exit 1 and reports exact failing file name!
    writeFileSync(
      join(localRepo, 'tests-mini', 'p6.test.ts'),
      `import { it } from 'node:test'\nimport assert from 'node:assert/strict'\nit('fails 6', () => { assert.equal(1, 2) })\n`,
    )
    const failRun = await spawnAsync('bash', ['scripts/run-fast-tests.sh', '--suites-only', '--tests-dir', 'tests-mini', '--pool', '--json'], {
      cwd: localRepo,
      env: baseEnv,
      timeout: 60_000,
    })
    assert.equal(failRun.status, 1, `expected fail-closed exit 1; stdout=${failRun.stdout}\nstderr=${failRun.stderr}`)
    const failJson = JSON.parse(failRun.stdout)
    assert.equal(failJson.ok, false)
    assert.equal(failJson.pool?.enabled, true)
    assert.equal(failJson.failedFiles.length, 1)
    assert.equal(failJson.failedFiles[0].file, 'tests/p6.test.ts')
    assert.equal(daemon.getActiveLeases().length, 0)

    // Restore p6.test.ts and verify CI=true cleanly falls back to local with zero SSH calls
    git(localRepo, 'checkout', '--', 'tests-mini/p6.test.ts')
    writeFileSync(traceFile, '')
    const ciRun = await spawnAsync('bash', ['scripts/run-fast-tests.sh', '--suites-only', '--tests-dir', 'tests-mini', '--pool', '--json'], {
      cwd: localRepo,
      env: { ...baseEnv, CI: 'true' },
      timeout: 60_000,
    })
    assert.equal(ciRun.status, 0, `stdout=${ciRun.stdout}\nstderr=${ciRun.stderr}`)
    const ciJson = JSON.parse(ciRun.stdout)
    assert.equal(ciJson.ok, true)
    assert.equal(ciJson.pool, undefined, 'CI=true falls back cleanly to standard local execution')
    assert.equal(readFileSync(traceFile, 'utf8'), '', 'zero SSH calls under CI=true')
  })
})
