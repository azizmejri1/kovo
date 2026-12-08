/**
 * C29-LATENCY S1: timed-out / failed dispatch runs never lose completed work.
 * - remote SIGTERM rescue: remote-exec forwards SIGTERM to the remote CMD_PID and pulls back a moved HEAD;
 * - timed-out worker-exec checkpoints as `wip(<stream>): timeout-checkpoint` (no ABORT exclusion);
 * - a dirty resume worktree is auto-checkpointed before `localPinReason` placement;
 * - PROGRESS heartbeats stream live through worker-exec;
 * - dispatch-worker records `startHead` and tags exit-42 stops after a commit as `handoff-postcommit`.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { EventEmitter } from 'node:events'
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { PassThrough } from 'node:stream'
import { fileURLToPath, pathToFileURL } from 'node:url'

type Fn = (...args: any[]) => any
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const load = async (rel: string) =>
  (await import(pathToFileURL(join(REPO_ROOT, rel)).href)) as Record<string, any>
const rescueLib = await load('scripts/lib/kovo-dispatch-timeout-rescue.mjs')
const pool = await load('scripts/pool-scheduler.mjs')
const kd = await load('scripts/kovo-dispatch.mjs')
const dw = await load('scripts/dispatch-worker.mjs')

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
function tmp(prefix = 'kovo-rescue-test-'): string {
  const d = realpathSync(mkdtempSync(join(tmpdir(), prefix)))
  roots.push(d)
  return d
}
const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-C', cwd, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
    encoding: 'utf8',
  }).trim()

function initRepo(dir: string): string {
  mkdirSync(dir, { recursive: true })
  git(dir, 'init', '-q', '-b', 'main')
  git(dir, 'config', 'user.name', 't')
  git(dir, 'config', 'user.email', 't@t')
  git(dir, 'config', 'core.hooksPath', '/dev/null')
  mkdirSync(join(dir, 'scripts'), { recursive: true })
  writeFileSync(join(dir, 'scripts', 'kovo-dispatch.mjs'), '// stub\n')
  writeFileSync(join(dir, 'README.md'), 'x\n')
  git(dir, 'add', '-A')
  git(dir, 'commit', '-q', '-m', 'init')
  return git(dir, 'rev-parse', 'HEAD')
}

/** Fake ssh (runs the script locally with HOME=<remoteHome>) + fake scp (`host:path` -> path copy). */
function fakeSshScp(remoteHome: string) {
  const bin = tmp('kovo-rescue-bin-')
  const argLoop =
    'while [ $# -gt 0 ]; do case "$1" in -o) shift 2 ;; --) shift; break ;; -*) shift ;; *) break ;; esac; done'
  const ssh = join(bin, 'ssh')
  const scp = join(bin, 'scp')
  writeFileSync(
    ssh,
    `#!/usr/bin/env bash\n${argLoop}\nshift\nHOME=${JSON.stringify(remoteHome)} exec /bin/sh -c "$*"\n`,
  )
  writeFileSync(scp, `#!/usr/bin/env bash\n${argLoop}\ncp "\${1#*:}" "\${2#*:}"\n`)
  chmodSync(ssh, 0o755)
  chmodSync(scp, 0o755)
  return { sshBin: ssh, scpBin: scp }
}

describe('remote SIGTERM rescue (pool-scheduler remote-exec)', () => {
  it('forwards SIGTERM to the remote CMD_PID and pulls back the bundle because HEAD moved', async () => {
    const root = tmp()
    const local = join(root, 'local')
    initRepo(local)
    const remoteHome = join(root, 'remote-home')
    mkdirSync(join(remoteHome, 'guardian-lab'), { recursive: true })
    execFileSync('git', ['clone', '-q', local, join(remoteHome, 'guardian-lab', 'repo')])
    const signals = new EventEmitter()
    let out = ''
    let err = ''
    // The "worker": commits real work, then on SIGTERM writes + commits a timeout checkpoint and exits non-zero.
    const cmd = [
      'git config user.name t; git config user.email t@t',
      'echo done > a.txt; git add a.txt; git commit -qm "feat: real work"',
      'trap \'echo wip > b.txt; git add b.txt; git commit -qm "wip(s1): timeout-checkpoint"; exit 143\' TERM',
      'echo WORKER_READY',
      'sleep 30 & wait',
    ].join('\n')
    const res = await pool.runRemoteJob({
      host: 'kovo-worker-1',
      cmd,
      repoDir: local,
      remoteRepoDir: '~/guardian-lab/repo',
      branch: 'agents/s1',
      env: { ...process.env, KOVO_TMPDIR: join(remoteHome, 'tmp') },
      stdout: {
        write: (c: string | Buffer) => {
          out += String(c)
          if (out.includes('WORKER_READY') && !signals.listenerCount('fired')) {
            signals.on('fired', () => {})
            setTimeout(() => signals.emit('SIGTERM'), 50)
          }
          return true
        },
      },
      stderr: { write: (c: string | Buffer) => ((err += String(c)), true) },
      deps: { ...fakeSshScp(remoteHome), signalTarget: signals, rescueGraceMs: 20_000 },
    })
    assert.match(err, /REMOTE_RESCUE signal=SIGTERM grace=20s/)
    assert.equal(res.ok, false, JSON.stringify(res))
    assert.equal(res.exitCode, 143, 'a rescued (timed-out) run never reports success')
    assert.equal(res.resultBranch, 'agents/s1')
    assert.equal(
      git(local, 'log', '--format=%s', 'agents/s1'),
      'wip(s1): timeout-checkpoint\nfeat: real work\ninit',
    )
    assert.match(
      err,
      /REMOTE_PULL host=kovo-worker-1 branch=agents\/s1 sha=[0-9a-f]{8} rescued_exit=143/,
    )
    assert.equal(signals.listenerCount('SIGTERM'), 0, 'signal listeners are disposed after the run')
  })

  it('arms the grace timer, kills the stream after it (or on a second signal), and settles cleanly', async () => {
    const timers: Array<{ fn: () => void; ms: number; cleared: boolean }> = []
    const fakeTimers = {
      setTimeout: (fn: () => void, ms: number) => {
        const t = { fn, ms, cleared: false }
        timers.push(t)
        return t
      },
      clearTimeout: (t: { cleared: boolean }) => {
        t.cleared = true
      },
    }
    const killed: number[] = []
    const remoteCalls: string[] = []
    const say: string[] = []
    const r = rescueLib.createRemoteRescue({
      signalRemote: async (tmpDir: string) => (remoteCalls.push(tmpDir), { code: 0 }),
      say: (l: string) => say.push(l),
      deps: { timers: fakeTimers, killGroup: (c: { pid: number }) => killed.push(c.pid) },
    })
    const target = new EventEmitter()
    const unlisten = r.listen(target)
    r.attach({ pid: 4242 }, '/home/u/.cache/kovo/tmp/kovo-remote-abc')
    target.emit('SIGTERM')
    await new Promise(d => setImmediate(d))
    assert.equal(r.signal, 'SIGTERM')
    assert.deepEqual(remoteCalls, ['/home/u/.cache/kovo/tmp/kovo-remote-abc'])
    assert.equal(timers[0].ms, rescueLib.REMOTE_RESCUE_GRACE_MS)
    timers[0].fn()
    assert.deepEqual(killed, [4242], 'grace expiry terminates the ssh stream')
    target.emit('SIGTERM')
    assert.deepEqual(killed, [4242, 4242], 'a second signal kills immediately')
    r.settle()
    unlisten()
    assert.equal(target.listenerCount('SIGTERM'), 0)

    const pre = rescueLib.createRemoteRescue({
      signalRemote: () => assert.fail('nothing launched yet'),
      deps: { timers: fakeTimers },
    })
    pre.listen(target)
    target.emit('SIGINT')
    assert.equal(pre.signal, 'SIGINT')
    assert.equal(rescueLib.remoteJobExitCode(0, 'SIGINT', 75), 130)
    assert.equal(rescueLib.remoteJobExitCode(75, 'SIGTERM', 75), 143)
    assert.equal(rescueLib.remoteJobExitCode(42, null, 75), 42)
    assert.equal(rescueLib.remoteJobExitCode(null, null, 75), 1)
  })

  it('records CMD_PID in the remote job script, bundles on any exit, and validates the signal target', () => {
    const script = pool.buildRemoteJobScript({
      remoteTmp: '/r/tmp/kovo-remote-x',
      runId: 'r1',
      baseSha: 'a'.repeat(40),
      cmd: 'true',
    })
    assert.ok(script.includes(rescueLib.REMOTE_CMD_PID_LINE))
    assert.doesNotMatch(script, /if \[ "\$cmd_rc" -ne 0 \]; then exit/)
    assert.match(script, /exit "\$cmd_rc"$/)
    assert.match(
      rescueLib.buildRemoteCmdSignalScript('/r/tmp/kovo-remote-x'),
      /kill -TERM -- "-\$P"/,
    )
    for (const bad of ['relative', '/a/../b', '/a b', '/a;rm'])
      assert.throws(() => rescueLib.buildRemoteCmdSignalScript(bad), TypeError)
    const grace = (job: object) => rescueLib.timeoutKillGraceMs(job, 3000)
    assert.ok(grace({ remoteBundleDispatch: true }) > rescueLib.REMOTE_RESCUE_GRACE_MS)
    assert.ok(grace({ kind: 'coding-worker' }) > 3000)
    assert.equal(grace({ kind: 'generic' }), 3000)
  })
})

describe('worker-exec timeout checkpoint + live PROGRESS passthrough (kovo-dispatch)', () => {
  const execArgs = (stream: string, mode: string, base: string, wt: string) => [
    '--stream',
    stream,
    '--mode',
    mode,
    '--model',
    'opus',
    '--base',
    base,
    '--local-worktree',
    wt,
    '--prompt-b64',
    Buffer.from('p').toString('base64'),
  ]
  const workerDeps = { registerWorkerStart: () => null, registerWorkerExit: () => {} }

  it('a SIGTERM-aborted (exit 130) remote worker is checkpointed as wip(<stream>): timeout-checkpoint', async () => {
    const repo = join(tmp(), 'repo')
    const head = initRepo(repo)
    writeFileSync(join(repo, 'half.txt'), 'partial\n')
    let out = ''
    const transport = await kd.runWorkerExec(
      execArgs('to1', 'implement', head, join(repo, '..', 'wt')),
      {
        ...workerDeps,
        env: { KOVO_POOL_REMOTE: '1', KOVO_POOL_NODE: 'kovo-worker-1' },
        cwd: repo,
        stdout: { write: (c: string) => ((out += c), true) },
        stderr: { write: () => true },
        runDispatch: async () => ({ exitCode: 130, action: 'aborted', logPath: null }),
      },
    )
    assert.equal(transport, 0, 'transport exit 0 so remote-exec pulls the checkpoint back')
    assert.equal(git(repo, 'log', '-1', '--format=%s'), 'wip(to1): timeout-checkpoint')
    assert.equal(git(repo, 'show', '--name-only', '--format=', 'HEAD'), 'half.txt')
    const markers = kd.parseJobLog(out)
    assert.equal(markers.rescue.exitCode, 130)
    assert.equal(markers.rescue.committed, true)
  })

  it('streams PROGRESS heartbeats live (before the worker exits) and buffers the rest until exit', async () => {
    const repo = join(tmp(), 'repo')
    const head = initRepo(repo)
    let out = ''
    let liveBeforeExit = ''
    await kd.runWorkerExec(execArgs('pg1', 'review', head, repo), {
      ...workerDeps,
      env: { KOVO_POOL_REMOTE: '1' },
      cwd: repo,
      stdout: { write: (c: string) => ((out += c), true) },
      stderr: { write: () => true },
      runDispatch: async (_argv: string[], d: { stdout: { write: Fn } }) => {
        d.stdout.write('[dispatch-worker] PROGRESS elapsed=1m00s head=abc commits=0 dirty=0\n')
        d.stdout.write('[dispatch-worker] DONE status=clean exit=0\n')
        liveBeforeExit = out
        return { exitCode: 0, action: 'claude', logPath: null }
      },
    })
    assert.match(liveBeforeExit, /^\[dispatch-worker\] PROGRESS elapsed=1m00s/)
    assert.doesNotMatch(
      liveBeforeExit,
      /DONE status=clean/,
      'non-progress output is still buffered',
    )
    assert.match(out, /\[dispatch-worker\] DONE status=clean/)
    assert.equal(out.match(/PROGRESS/g)?.length, 1, 'heartbeats are never duplicated at exit')
  })
})

describe('dirty resume worktree auto-checkpoint before localPinReason', () => {
  it('checkpoints the dirty agents/<stream> worktree so the resume becomes remote-eligible', () => {
    const root = tmp()
    const repo = join(root, 'repo')
    initRepo(repo)
    const wt = join(root, 'worktrees', 'rs1')
    git(repo, 'worktree', 'add', '-q', '-b', 'agents/rs1', wt)
    writeFileSync(join(wt, 'edit.txt'), 'uncommitted\n')
    writeFileSync(join(wt, dw.HANDOFF_FILENAME), '{}')
    const job = { stream: 'rs1', mode: 'implement', promptFile: 'x' }
    const ctx = kd.resolveRepoContext(repo)
    assert.match(String(kd.localPinReason(job, ctx, { pool: 'auto' })), /uncommitted changes/)
    const deps = {
      branchPrefix: kd.BRANCH_PREFIX,
      git: (cwd: string, args: string[]) => gitRes(cwd, args),
      excludes: [],
    }
    assert.deepEqual(
      rescueLib.checkpointDirtyResumes({ jobs: [job], pool: 'auto', dryRun: true }, ctx, deps),
      [],
    )
    assert.deepEqual(
      rescueLib.checkpointDirtyResumes({ jobs: [job], pool: 'local' }, ctx, deps),
      [],
    )
    const say: string[] = []
    const done = rescueLib.checkpointDirtyResumes({ jobs: [job], pool: 'auto' }, ctx, {
      ...deps,
      excludes: [dw.HANDOFF_FILENAME],
      say: (l: string) => say.push(l),
    })
    assert.equal(done.length, 1)
    assert.match(say[0], /RESUME_AUTO_CHECKPOINT job=rs1 .* committed=1/)
    assert.match(git(wt, 'log', '-1', '--format=%s'), /^wip\(rs1\): resume-checkpoint/)
    assert.equal(
      git(wt, 'show', '--name-only', '--format=', 'HEAD'),
      'edit.txt',
      'handoff record never committed',
    )
    rmSync(join(wt, dw.HANDOFF_FILENAME))
    assert.equal(kd.localPinReason(job, kd.resolveRepoContext(repo), { pool: 'auto' }), null)
  })

  it('runKovoDispatch checkpoints before planning, so the job is placed remote-eligible', async () => {
    const root = tmp()
    const repo = join(root, 'repo')
    initRepo(repo)
    const wt = join(root, 'wt-rs2')
    git(repo, 'worktree', 'add', '-q', '-b', 'agents/rs2', wt)
    writeFileSync(join(wt, 'edit.txt'), 'uncommitted\n')
    writeFileSync(join(root, 'brief.md'), 'Do the thing.\n')
    const seen: Array<{ jobs: Array<{ remoteBundle?: boolean }> }> = []
    let err = ''
    const code = await kd.runKovoDispatch(
      ['--stream', 'rs2', '--prompt-file', join(root, 'brief.md'), '--pool', 'auto'],
      {
        env: { ...process.env, KOVO_POOL_OFF: '', CI: '' },
        cwd: repo,
        loadPoolConfig: () => ({}),
        runBatch: async (opts: (typeof seen)[number]) => (seen.push(opts), { jobs: [] }),
        stdout: { write: () => true },
        stderr: { write: (c: string) => ((err += c), true) },
      },
    )
    assert.equal(code, 0, err)
    assert.match(err, /RESUME_AUTO_CHECKPOINT job=rs2 .* committed=1/)
    assert.equal(
      seen[0]?.jobs[0].remoteBundle,
      true,
      'no longer pinned local by the dirty worktree',
    )
    assert.match(
      git(repo, 'log', '-1', '--format=%s', 'agents/rs2'),
      /^wip\(rs2\): resume-checkpoint/,
    )
  })
})

function gitRes(cwd: string, args: string[]) {
  try {
    return { code: 0, stdout: git(cwd, ...args), stderr: '' }
  } catch (e) {
    return { code: (e as { status?: number }).status ?? 1, stdout: '', stderr: String(e) }
  }
}

class MockClaude extends EventEmitter {
  pid = 99999
  stdin = new PassThrough()
  stdout = new PassThrough()
  stderr = new PassThrough()
  exitCode: number | null = null
  signalCode: string | null = null
  kill(signal: string) {
    this.finish(null, signal)
    return true
  }
  finish(code: number | null, signal: string | null) {
    if (this.exitCode !== null || this.signalCode !== null) return
    this.exitCode = code
    this.signalCode = signal
    this.stdout.end()
    this.stderr.end()
    setImmediate(() => this.emit('close', code, signal))
  }
}

describe('dispatch-worker startHead + handoff-postcommit (DispatchOutcome v2 preserved)', () => {
  const EXPECTED = dw.DEFAULT_EXPECTED_MODEL
  const frame = (o: object) => `${JSON.stringify(o)}\n`
  /** Mock claude: optionally commit (and/or dirty) the worktree, wait `holdMs`, then end with a safety stop. */
  async function run(worktree: string, { commit = true, dirty = false, holdMs = 0 } = {}) {
    const spawnImpl = () => {
      const child = new MockClaude()
      setImmediate(async () => {
        if (commit) {
          writeFileSync(join(worktree, 'feat.txt'), 'done\n')
          git(worktree, 'add', 'feat.txt')
          git(worktree, 'commit', '-qm', 'feat: done')
        }
        if (dirty) writeFileSync(join(worktree, 'loose.txt'), 'x\n')
        child.stdout.write(
          frame({ type: 'system', subtype: 'init', model: EXPECTED, session_id: 's' }),
        )
        child.stdout.write(
          frame({
            type: 'assistant',
            message: {
              model: EXPECTED,
              role: 'assistant',
              content: [{ type: 'text', text: 'ok' }],
            },
          }),
        )
        await new Promise(d => setTimeout(d, holdMs))
        const usage = { input_tokens: 1, output_tokens: 1, fallback_credit: null }
        const modelUsage = { [EXPECTED]: { inputTokens: 1, outputTokens: 1 } }
        child.stdout.write(
          frame({
            type: 'result',
            subtype: 'success',
            is_error: false,
            safety_stops: 1,
            usage,
            modelUsage,
          }),
        )
        child.finish(0, null)
      })
      return child
    }
    let stdout = ''
    const res = await dw.runDispatch(
      { prompt: 'Implement the stream.', worktree, autoFallback: 'none' },
      {
        spawnImpl,
        claudeBin: 'mock-claude',
        opencodeBin: 'mock-opencode',
        killGraceMs: 50,
        transientRetryDelayMs: 0,
        progressIntervalMs: 10,
        env: {
          PATH: '/usr/bin:/bin',
          KOVO_DISPATCH_LOG_DIR: tmp('kovo-rescue-logs-'),
          KOVO_DISPATCH_AUTO_FALLBACK: 'none',
        },
        stdout: { write: (c: string) => ((stdout += c), true) },
        stderr: { write: () => true },
      },
    )
    return { res, stdout }
  }

  it('tags an exit-42 stop after a commit on a clean tree as handoff-postcommit and records startHead', async () => {
    const wt = join(tmp(), 'wt')
    const start = initRepo(wt)
    const { res, stdout } = await run(wt, { holdMs: 60 })
    assert.equal(res.exitCode, dw.HANDOFF_EXIT_CODE)
    assert.match(stdout, /\[dispatch-worker\] DONE status=handoff-postcommit exit=42 /)
    assert.match(
      stdout,
      /\[dispatch-worker\] PROGRESS elapsed=\d+s head=[0-9a-f]{8} commits=1 dirty=0/,
    )
    const head = git(wt, 'rev-parse', 'HEAD')
    assert.deepEqual(res.postCommit, { startHead: start, head, commits: 1 })
    const record = JSON.parse(readFileSync(join(wt, dw.HANDOFF_FILENAME), 'utf8'))
    assert.deepEqual(record.postCommit, { startHead: start, head, commits: 1 })
    assert.equal(record.schemaVersion, 2)
    assert.equal(record.stopKind, 'safety_stop', 'DispatchOutcome v2 stopKind is unchanged')
  })

  it('keeps plain handoff when nothing was committed or the tree is dirty', async () => {
    for (const opts of [{ commit: false }, { commit: true, dirty: true }]) {
      const wt = join(tmp(), 'wt')
      initRepo(wt)
      const { res, stdout } = await run(wt, opts)
      assert.match(stdout, /\[dispatch-worker\] DONE status=handoff exit=42 /, JSON.stringify(opts))
      assert.equal(res.postCommit, undefined)
      assert.equal(
        JSON.parse(readFileSync(join(wt, dw.HANDOFF_FILENAME), 'utf8')).postCommit,
        undefined,
      )
    }
  })
})
