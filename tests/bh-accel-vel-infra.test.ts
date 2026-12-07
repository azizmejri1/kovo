/**
 * Bug-hunt lens 7 (ACCEL-VEL cluster infra) regression guards — hermetic, < 2s.
 *   BH7-01 blocked-red-main classification + DAG wait-then-remerge; BH7-03 shared inflight ledger;
 *   BH7-04 merge-batch logPath summary + CONFLICT_DEFERRED repairable; BH7-07 missing job-done hook
 *   fails closed; BH7-09 atomic PID lock + state save; BH7-10 DAG cmd timeout; BH7-13 chromium
 *   `--type=` helpers ignored by the remote probe awk.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  rmSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

type Fn = (...args: any[]) => any
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const load = async (rel: string) =>
  (await import(pathToFileURL(join(REPO_ROOT, rel)).href)) as Record<string, any>
const cli = await load('scripts/kovo-dispatch.mjs')
const dag = await load('scripts/lib/kovo-dispatch-dag.mjs')
const results = await load('scripts/lib/kovo-dispatch-results.mjs')
const rb = await load('scripts/run-batch.mjs')
const heal = await load('scripts/ci-auto-heal.mjs')
const pool = await load('scripts/pool-scheduler.mjs')
const daemon = await load('scripts/merge-queue-daemon.mjs')

const roots: string[] = []
after(() => roots.forEach(r => rmSync(r, { recursive: true, force: true })))
const tmp = () => {
  const d = mkdtempSync(join(tmpdir(), 'bh7-test-'))
  roots.push(d)
  return d
}
const sink = () => {
  const o = { text: '' }
  return { o, w: { write: (c: string) => ((o.text += c), true) } }
}

describe('BH7-01 red main: classified distinctly, DAG waits for the lock then re-merges', () => {
  it('mergeFailureDetail -> blocked-red-main only for a red-main block', () => {
    const d = results.mergeFailureDetail as Fn
    assert.equal(
      d({ line: 'merge-stream: BLOCKED_RED_MAIN main is locked red', summary: '' }),
      results.BLOCKED_RED_MAIN,
    )
    assert.equal(d({ line: 'merge-batch: BLOCKED_RED_MAIN agents/a' }), 'blocked-red-main')
    assert.equal(d({ line: 'merge-stream: GATE_FAILED', summary: 'oxfmt' }), 'merge-failed')
  })

  it('waitRedMainThenRemerge waits while main-red.lock exists, then re-merges once it clears', async () => {
    const dir = tmp()
    const lockFile = join(dir, 'main-red.lock')
    writeFileSync(lockFile, 'red: verify.yml failed\n')
    let t = 0
    let polls = 0
    const lines: string[] = []
    const remerged: string[] = []
    const row = { stream: 's', branch: 'agents/s', exit: 1, detail: 'blocked-red-main' }
    const out = await dag.waitRedMainThenRemerge(row, {
      lockFile,
      waitSec: 60,
      pollMs: 1000,
      now: () => t,
      sleep: async (ms: number) => {
        t += ms
        if (++polls === 3) unlinkSync(lockFile)
      },
      remerge: async (b: string) => (remerged.push(b), { exit: 0, line: 'merge-stream: PASS' }),
      say: (l: string) => lines.push(l),
    })
    assert.deepEqual(remerged, ['agents/s'])
    assert.equal(out.exit, 0)
    assert.equal(out.detail, null)
    assert.ok(lines.some(l => /DAG_WAIT_RED_MAIN job=s .*max=60s/.test(l)))
  })

  it('bounded: lock still present after --red-lock-wait-sec -> row stays blocked, never re-merged', async () => {
    const dir = tmp()
    const lockFile = join(dir, 'main-red.lock')
    writeFileSync(lockFile, 'red\n')
    let t = 0
    const row = { stream: 's', branch: 'agents/s', exit: 1, detail: 'blocked-red-main' }
    const out = await dag.waitRedMainThenRemerge(row, {
      lockFile,
      waitSec: 5,
      pollMs: 1000,
      now: () => t,
      sleep: async (ms: number) => void (t += ms),
      remerge: async () => assert.fail('never re-merge under a red lock'),
    })
    assert.equal(out.detail, 'blocked-red-main')
  })

  it('runDagDispatch: blocked-red-main node re-merges after the lock clears and its dependent runs', async () => {
    const dir = tmp()
    const lockFile = join(dir, 'main-red.lock')
    writeFileSync(lockFile, 'red\n')
    const nodes = dag.validateDag([
      {
        id: 'a',
        kind: 'job',
        job: { stream: 'a', mode: 'implement', model: 'opus' },
        dependsOn: [],
      },
      {
        id: 'b',
        kind: 'job',
        job: { stream: 'b', mode: 'implement', model: 'opus' },
        dependsOn: ['a'],
      },
    ])
    const ran: string[] = []
    const executePlan = async (_p: unknown, o: any) => {
      const stream = o.jobs[0].stream
      ran.push(stream)
      const blocked = stream === 'a'
      const row = { stream, mode: 'implement', model: 'opus', branch: `agents/${stream}` }
      return {
        exitCode: blocked ? 1 : 0,
        rows: [{ ...row, exit: blocked ? 1 : 0, detail: blocked ? 'blocked-red-main' : null }],
      }
    }
    const out = sink()
    const err = sink()
    const code = await dag.runDagDispatch(
      { dag: nodes, jobs: nodes.map((n: any) => n.job), autoMerge: true, redLockWaitSec: 30 },
      {
        planFor: () => ({ repoRoot: dir }),
        executePlan,
        poolOk: () => true,
        env: {},
        stdout: out.w,
        stderr: err.w,
        redLockFile: lockFile,
        redLockPollMs: 1,
        sleep: async () => unlinkSync(lockFile),
        remerge: async () => ({ exit: 0, line: 'merge-stream: PASS' }),
        signalTarget: {},
      },
    )
    assert.equal(code, 0, err.o.text)
    assert.deepEqual(ran, ['a', 'b'], 'dependent b runs after a re-merges')
    assert.match(err.o.text, /DAG_WAIT_RED_MAIN job=a/)
    assert.doesNotMatch(err.o.text, /DAG_SKIP/)
  })

  it('--red-lock-wait-sec parses and is bounded', () => {
    const opts = cli.parseDispatchArgs(
      ['--stream', 's', '--prompt-file', '/dev/null', '--red-lock-wait-sec', '60'],
      {
        readFile: () => 'x',
      },
    )
    assert.equal(opts.redLockWaitSec, 60)
    assert.throws(() =>
      cli.parseDispatchArgs(
        ['--stream', 's', '--prompt-file', '/dev/null', '--red-lock-wait-sec', '-1'],
        {
          readFile: () => 'x',
        },
      ),
    )
  })
})

describe('BH7-03 shared inflight ledger: one POOL_FLOOR token across concurrent batches', () => {
  it('a second concurrent batch on a saturated pool waits for the first instead of taking its own floor', async () => {
    const ledger = rb.createInflightLedger()
    const saturated = {
      online: true,
      load1: 8,
      load5: 8,
      nproc: 8,
      memTotalKb: 16 * 1024 * 1024,
      memAvailKb: 16 * 1024 * 1024,
      hasClaude: true,
      hasDocker: false,
      hasKvm: false,
      heavyProcs: null,
    }
    const deps = (err: { write: Fn }) => ({
      env: { ...process.env, CI: '' },
      stdout: { write: () => true },
      stderr: err,
      poolNodes: [{ name: 'local', local: true }],
      probePool: async (nodes: Array<Record<string, unknown>>) => ({
        probedAt: Date.now(),
        nodes: nodes.map(n => ({ ...n, ...saturated })),
      }),
      poolPollMs: 5000,
      inflightLedger: ledger,
    })
    const batch = (name: string) => ({
      jobs: [{ name, cmd: 'sleep 0.15' }],
      maxParallel: Infinity,
      failFast: false,
      keepRunning: false,
      logDir: tmp(),
      pool: 'local',
    })
    const e1 = sink()
    const e2 = sink()
    const [a, b] = await Promise.all([
      rb.runBatch(batch('a'), deps(e1.w)),
      rb.runBatch(batch('b'), deps(e2.w)),
    ])
    const ja = a.jobs[0]
    const jb = b.jobs[0]
    assert.equal(ja.exit, 0)
    assert.equal(jb.exit, 0)
    const floors = (e1.o.text + e2.o.text).match(/POOL_FLOOR/g) ?? []
    assert.equal(floors.length, 2, 'each batch floors only once the whole ledger is idle')
    assert.match(e1.o.text + e2.o.text, /POOL_WAIT/)
    const [first, second] = ja.startedAt <= jb.startedAt ? [ja, jb] : [jb, ja]
    assert.ok(
      second.startedAt >= first.endedAt,
      'second job waited (release wakes it, not the 5s poll)',
    )
    assert.equal(ledger.size, 0)
  })
})

describe('BH7-04 merge-batch rows carry logPath -> summary; deferred conflicts repairable', () => {
  it('parseMergeBatchResult reads the failed row log into a secret-free summary', () => {
    const dir = tmp()
    const logPath = join(dir, 'gate.log')
    writeFileSync(
      logPath,
      'noise\n  | check-unwired: FAIL new unwired export foo\ntoken=abcdef123456\n',
    )
    const stdout = JSON.stringify({
      results: [
        {
          branch: 'agents/a',
          status: 'GATE_FAILED',
          sha: 'a'.repeat(40),
          note: 'gate failed',
          logPath,
        },
        { branch: 'agents/b', status: 'CONFLICT_DEFERRED', sha: 'b'.repeat(40), note: 'conflicts' },
        { branch: 'agents/c', status: 'MERGED', sha: 'c'.repeat(40), note: '' },
      ],
    })
    const r = results.parseMergeBatchResult({ status: 1, stdout, stderr: '' }, [
      'agents/a',
      'agents/b',
      'agents/c',
    ])
    assert.equal(r['agents/a'].logPath, logPath)
    assert.match(r['agents/a'].summary, /check-unwired: FAIL/)
    assert.doesNotMatch(r['agents/a'].summary, /abcdef123456/)
    assert.deepEqual(results.classifyMergeFailure(r['agents/a'].summary), {
      repairable: true,
      reason: 'unwired',
    })
    assert.deepEqual(results.classifyMergeFailure(r['agents/b'].summary), {
      repairable: true,
      reason: 'conflict',
    })
    assert.equal(r['agents/c'].summary, undefined)
  })

  it('BLOCKED_KERNEL_REVIEW / BLOCKED_OPUS_REVIEW are hard stops', () => {
    const c = results.classifyMergeFailure as Fn
    assert.equal(c('merge-batch: BLOCKED_KERNEL_REVIEW agents/k').repairable, false)
    assert.equal(
      c('merge-batch: BLOCKED_OPUS_REVIEW agents/o — opus P0 ... oxfmt').repairable,
      false,
    )
  })
})

describe('BH7-07 a clean job whose job-done hook crashed fails closed', () => {
  it('exit 0 + no hook result + --auto-merge -> exit 1 job-done-hook-failed', async () => {
    const root = tmp()
    const repo = join(root, 'repo')
    mkdirSync(join(repo, 'scripts'), { recursive: true })
    const g = (...a: string[]) => execFileSync('git', ['-C', repo, ...a], { encoding: 'utf8' })
    g('init', '-q', '-b', 'main')
    writeFileSync(join(repo, 'scripts', 'kovo-dispatch.mjs'), '// stub\n')
    g('add', '-A')
    g('-c', 'user.email=t@t', '-c', 'user.name=t', 'commit', '-q', '-m', 'init')
    const brief = join(root, 'brief.md')
    writeFileSync(brief, 'do the thing\n')
    const out = sink()
    const err = sink()
    const code = await cli.runKovoDispatch(
      ['--stream', 'h', '--prompt-file', brief, '--auto-merge', '--pool', 'local'],
      {
        cwd: repo,
        // Isolated state dir: the live ~/.config/kovo/usage-quota.json tier must not gate this hermetic job.
        env: { ...process.env, KOVO_POOL_OFF: '', CI: '', KOVO_STATE_DIR: join(root, 'state') },
        loadPoolConfig: () => [],
        runBatch: async (opts: any) => ({
          jobs: opts.jobs.map((j: any) => ({
            name: j.name,
            exit: 0,
            node: 'local',
            logPath: join(root, 'none.log'),
            endedAt: 1,
          })),
        }),
        stdout: out.w,
        stderr: err.w,
      },
    )
    assert.equal(code, 1, err.o.text)
    assert.match(out.o.text, /h \| implement \| opus \| local \| 1 \| job-done-hook-failed/)
    assert.match(err.o.text, /JOB_DONE_HOOK_FAILED job=h/)
  })
})

describe('BH7-09 ci-auto-heal: atomic PID lock + atomic state save', () => {
  it('wx PID lock: one owner; live foreign (EPERM) holder denies; dead holder reclaimed', () => {
    const stateDir = tmp()
    const paths = { stateDir, pidFile: join(stateDir, 'ci-heal.pid') }
    assert.equal(heal.acquirePidLock(paths, { pid: 111, isAlive: () => true }), true)
    assert.equal(heal.acquirePidLock(paths, { pid: 222, isAlive: () => true }), false)
    assert.equal(
      heal.acquirePidLock(paths, { pid: 222, isAlive: () => false }),
      true,
      'dead holder reclaimed',
    )
    heal.releasePidLock(paths, { pid: 111 })
    assert.ok(existsSync(paths.pidFile), 'a non-owner never releases')
    heal.releasePidLock(paths, { pid: 222 })
    assert.ok(!existsSync(paths.pidFile))
  })

  it('saveState is atomic: no temp files left; round-trips', () => {
    const stateDir = tmp()
    const paths = { stateDir, stateFile: join(stateDir, 'ci-heal-state.json') }
    heal.saveState(paths, {
      version: 1,
      consecutive: 2,
      runs: { r1: { attempts: 1 } },
      lastGreen: null,
    })
    assert.deepEqual(readdirSync(stateDir), ['ci-heal-state.json'])
    assert.equal(heal.loadState(paths).consecutive, 2)
    assert.equal(heal.loadState(paths).runs.r1.attempts, 1)
  })
})

describe('BH7-10 DAG cmd nodes honor --timeout-sec and abort', () => {
  it('a cmd past its timeout is killed with exit 124 cmd-timeout', async () => {
    const err = sink()
    const r = await dag.runDagCmd(
      { id: 'slow', cmd: 'sleep 5' },
      { repoRoot: tmp(), env: process.env, stderr: err.w, timeoutSec: 0.1, killGraceMs: 200 },
    )
    assert.deepEqual(r, { exit: 124, detail: 'cmd-timeout' })
    assert.match(err.o.text, /DAG_CMD_TIMEOUT id=slow/)
  })

  it('an aborted DAG never starts a cmd', async () => {
    const r = await dag.runDagCmd(
      { id: 'x', cmd: 'exit 0' },
      {
        repoRoot: tmp(),
        env: process.env,
        stderr: sink().w,
        abort: { aborted: true, children: new Set() },
      },
    )
    assert.equal(r.detail, 'aborted')
  })
})

describe('BH7-13 remote probe ignores chromium --type= helpers', () => {
  it('awk counts the browser parent, never its renderer/gpu helpers', () => {
    const ps = [
      '/usr/lib/chromium/chromium --headless --remote-debugging-port=0',
      '/usr/lib/chromium/chromium --type=renderer --lang=en',
      '/usr/lib/chromium/chromium --type=gpu-process',
      'node --test a.ts',
      'bash -c KOVO_POOL_PROBE claude',
    ].join('\n')
    const r = spawnSync('awk', [pool.REMOTE_HEAVY_PROC_AWK], { input: `${ps}\n`, encoding: 'utf8' })
    assert.equal(r.stdout.trim(), '2')
    assert.ok(pool.REMOTE_PROBE_SCRIPT.includes(pool.REMOTE_HEAVY_PROC_AWK))
  })
})

describe('BH7-11 / BH7-14 wiring', () => {
  it('build stamp name is shared; daemon forwards a non-default --base', () => {
    assert.equal(pool.BUILD_SHA_STAMP, 'build/.kovo-build-sha')
    assert.deepEqual(daemon.baseArgs({ base: 'release' }), ['--base', 'release'])
    assert.deepEqual(daemon.baseArgs({ base: 'main' }), [])
  })
})
