/**
 * scripts/recall-merge-sweeper.mjs — hermetic: injected execMergeBatch + gitOps, queue files under the
 * gitignored `.kovo/` scratch dir (never the system temp dir), no network, no real merges.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { EventEmitter } from 'node:events'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const sw = await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'recall-merge-sweeper.mjs')).href)
const rf = await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'recall-feeder.mjs')).href)

type Item = Record<string, unknown>
type Call = { branches: string[] }

function setup(t: TestContext, items: Item[] | { version?: number; items: Item[] }) {
  const scratch = join(REPO_ROOT, '.kovo', 'test-scratch')
  mkdirSync(scratch, { recursive: true })
  const dir = mkdtempSync(join(scratch, 'recall-sweeper-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const stateDir = join(dir, 'state')
  mkdirSync(stateDir)
  const queue = join(dir, 'recall-queue.json')
  writeFileSync(queue, JSON.stringify(items))
  const read = () => JSON.parse(readFileSync(queue, 'utf8'))
  return { dir, stateDir, queue, read }
}

/** Every branch exists and is 1 commit ahead unless listed in `merged` / `missing`. */
function fakeGit(opts: { merged?: string[]; missing?: string[] } = {}) {
  return {
    resolve: (_repo: string, ref: string) => (opts.missing?.includes(ref) ? '' : `sha-${ref}`),
    aheadCount: (_repo: string, _base: string, branch: string) =>
      opts.merged?.includes(branch) ? 0 : 1,
  }
}

function fakeBatch(statuses: Record<string, string>, calls: Call[]) {
  return async ({ branches }: Call) => {
    calls.push({ branches })
    return {
      baseSha: 'main-tip',
      gateCalls: 1,
      results: branches.map(b => ({
        branch: b,
        status: statuses[b] ?? 'MERGED',
        sha: statuses[b] === 'MERGED' ? 'main-tip' : `sha-${b}`,
        note: `note for ${b}`,
      })),
    }
  }
}

const ready = (stream: string, extra: Item = {}): Item => ({
  stream,
  status: 'ready_to_merge',
  ...extra,
})
const byStream = (doc: { items: Item[] } | Item[]) => {
  const items = Array.isArray(doc) ? doc : doc.items
  return Object.fromEntries(items.map(i => [i.stream as string, i]))
}

describe('recall-merge-sweeper', () => {
  test('yields with zero mutations while main-red.lock exists', async t => {
    const env = setup(t, { items: [ready('a')] })
    writeFileSync(join(env.stateDir, 'main-red.lock'), 'red\n')
    const before = readFileSync(env.queue, 'utf8')
    const calls: Call[] = []
    const s = await sw.sweepOnce({
      queue: env.queue,
      stateDir: env.stateDir,
      repo: env.dir,
      gitOps: fakeGit(),
      execMergeBatch: fakeBatch({}, calls),
    })
    assert.equal(s.action, 'YIELD_RED_MAIN')
    assert.equal(calls.length, 0)
    assert.equal(readFileSync(env.queue, 'utf8'), before)
  })

  test('caps the batch at maxBatch, ordered by priority DESC then finishedAt ASC', async t => {
    const items = [
      ready('low', { priority: 1, finishedAt: '2026-12-01T00:00:00Z' }),
      ready('hi-late', { priority: 5, finishedAt: '2026-12-03T00:00:00Z' }),
      ready('hi-early', { priority: 5, finishedAt: '2026-12-02T00:00:00Z' }),
      ready('mid', { priority: 3 }),
      { stream: 'busy', status: 'running', priority: 99 },
    ]
    const env = setup(t, { items })
    const calls: Call[] = []
    const s = await sw.sweepOnce({
      queue: env.queue,
      stateDir: env.stateDir,
      repo: env.dir,
      maxBatch: 2,
      gitOps: fakeGit(),
      execMergeBatch: fakeBatch({}, calls),
    })
    assert.deepEqual(calls, [{ branches: ['agents/hi-early', 'agents/hi-late'] }])
    assert.equal(s.action, 'SWEPT')
    const q = byStream(env.read())
    assert.equal(q['hi-early'].status, 'merged')
    assert.equal(q['hi-late'].status, 'merged')
    assert.equal(q.mid.status, 'ready_to_merge')
    assert.equal(q.low.status, 'ready_to_merge')
    assert.equal(q.busy.status, 'running')
    assert.equal(sw.clampBatch(99), 8)
    assert.equal(sw.clampBatch(0), 1)
  })

  test('already-merged branches take the fast path without a gate and do not consume batch slots', async t => {
    const env = setup(t, [
      ready('done', { priority: 9 }),
      ready('gone', { priority: 8 }),
      ready('fresh'),
    ])
    const calls: Call[] = []
    const s = await sw.sweepOnce({
      queue: env.queue,
      stateDir: env.stateDir,
      repo: env.dir,
      maxBatch: 1,
      gitOps: fakeGit({ merged: ['agents/done'], missing: ['agents/gone'] }),
      execMergeBatch: fakeBatch({}, calls),
    })
    assert.deepEqual(calls, [{ branches: ['agents/fresh'] }])
    assert.deepEqual(s.fastMerged, ['agents/done'])
    const doc = env.read()
    assert.ok(Array.isArray(doc), 'array-shaped queues stay arrays')
    const q = byStream(doc)
    assert.equal(q.done.status, 'merged')
    assert.equal(q.done.mergedSha, 'sha-agents/done')
    assert.ok(q.done.mergedAt)
    assert.equal(q.gone.status, 'merge_blocked')
    assert.equal(q.gone.blockReason, 'missing_branch')
    assert.equal(q.fresh.status, 'merged')
  })

  test('partial batch: MERGED, BLOCKED_OPUS_REVIEW, BLOCKED_KERNEL_REVIEW, GATE_FAILED, BLOCKED_RED_MAIN', async t => {
    const env = setup(t, {
      items: ['m', 'opus', 'kern', 'gate', 'red'].map(s => ready(s)),
      meta: { owner: 'feeder' },
    } as never)
    const calls: Call[] = []
    const statuses = {
      'agents/m': 'MERGED',
      'agents/opus': 'BLOCKED_OPUS_REVIEW',
      'agents/kern': 'BLOCKED_KERNEL_REVIEW',
      'agents/gate': 'GATE_FAILED',
      'agents/red': 'BLOCKED_RED_MAIN',
    }
    const s = await sw.sweepOnce({
      queue: env.queue,
      stateDir: env.stateDir,
      repo: env.dir,
      gitOps: fakeGit(),
      execMergeBatch: fakeBatch(statuses, calls),
      now: () => 'T',
    })
    assert.equal(calls.length, 1, 'one merge-batch call for the whole batch')
    assert.equal(calls[0].branches.length, 5)
    assert.equal(s.changed, 5)
    const doc = env.read()
    assert.deepEqual(doc.meta, { owner: 'feeder' }, 'unknown top-level fields survive')
    const q = byStream(doc)
    assert.deepEqual([q.m.status, q.m.mergedSha, q.m.mergedAt], ['merged', 'main-tip', 'T'])
    assert.deepEqual(
      [q.opus.status, q.opus.blockReason, q.opus.note],
      ['merge_blocked', 'opus_review', 'note for agents/opus'],
    )
    assert.deepEqual([q.kern.status, q.kern.blockReason], ['merge_blocked', 'kernel_review'])
    assert.deepEqual([q.gate.status, q.gate.blockReason], ['merge_blocked', 'gate_or_conflict'])
    assert.equal(q.red.status, 'ready_to_merge', 'red-main rows stay ready for retry')
    assert.equal(q.red.lastSweepStatus, 'BLOCKED_RED_MAIN')
  })

  test('items appended while the gate runs are preserved; dry-run and idle never write', async t => {
    const env = setup(t, { items: [ready('a')] })
    const calls: Call[] = []
    const inner = fakeBatch({}, calls)
    await sw.sweepOnce({
      queue: env.queue,
      stateDir: env.stateDir,
      repo: env.dir,
      gitOps: fakeGit(),
      execMergeBatch: async (args: Call) => {
        const cur = JSON.parse(readFileSync(env.queue, 'utf8'))
        cur.items.push(ready('late'))
        writeFileSync(env.queue, JSON.stringify(cur))
        return inner(args)
      },
    })
    const q = byStream(env.read())
    assert.equal(q.a.status, 'merged')
    assert.equal(q.late.status, 'ready_to_merge')
    assert.deepEqual(
      readdirSync(dirname(env.queue)).filter(f => f.endsWith('.tmp')),
      [],
      'no temp files left behind',
    )

    const before = readFileSync(env.queue, 'utf8')
    const dry = await sw.sweepOnce({
      queue: env.queue,
      stateDir: env.stateDir,
      repo: env.dir,
      dryRun: true,
      gitOps: fakeGit(),
      execMergeBatch: inner,
    })
    assert.equal(dry.action, 'DRY_RUN')
    assert.deepEqual(dry.batch, ['agents/late'])
    assert.equal(calls.length, 1)
    assert.equal(readFileSync(env.queue, 'utf8'), before)

    const missing = join(env.dir, 'absent.json')
    const idle = await sw.sweepOnce({
      queue: missing,
      stateDir: env.stateDir,
      repo: env.dir,
      gitOps: fakeGit(),
      execMergeBatch: inner,
    })
    assert.equal(idle.action, 'IDLE')
    assert.equal(existsSync(missing), false)
  })

  test('merge-batch crash leaves items ready and reports ERROR', async t => {
    const env = setup(t, { items: [ready('a')] })
    const s = await sw.sweepOnce({
      queue: env.queue,
      stateDir: env.stateDir,
      repo: env.dir,
      gitOps: fakeGit(),
      execMergeBatch: async () => ({ error: 'boom' }),
    })
    assert.equal(s.action, 'ERROR')
    assert.equal(byStream(env.read()).a.status, 'ready_to_merge')
  })

  test('atomic writer keeps the target dir and queue path override via env', t => {
    const env = setup(t, [])
    assert.equal(sw.resolveQueuePath({}, { KOVO_RECALL_QUEUE_PATH: env.queue }), env.queue)
    sw.writeQueueAtomic(env.queue, { items: [ready('x')] })
    assert.deepEqual(env.read(), { items: [ready('x')] })
  })

  test('run --stop-when-idle drains then stops; lock blocks a second sweeper', async t => {
    const env = setup(t, { items: [ready('a'), ready('b')] })
    const calls: Call[] = []
    const lines: string[] = []
    const r = await sw.runLoop(
      {
        queue: env.queue,
        stateDir: env.stateDir,
        repo: env.dir,
        maxBatch: 1,
        intervalSec: 0.001,
        stopWhenIdle: true,
        gitOps: fakeGit(),
        execMergeBatch: fakeBatch({}, calls),
      },
      { log: (s: string) => lines.push(s), signals: [] },
    )
    assert.equal(r.sweeps, 3)
    assert.equal(calls.length, 2)
    assert.equal(lines.length, 2, 'idle sweep is quiet')
    assert.equal(JSON.parse(lines[0]).action, 'SWEPT')

    const release = sw.acquireSweepLock(env.stateDir)
    assert.ok(release)
    assert.equal(sw.acquireSweepLock(env.stateDir), null)
    release()
    const again = sw.acquireSweepLock(env.stateDir)
    assert.ok(again)
    again()
  })

  test('persistUpdates coordinates through the feeder queue lock without clobbering feeder writes', async t => {
    const env = setup(t, {
      version: 1,
      items: [ready('a'), { stream: 'b', status: 'queued', files: ['src/b.ts'] }],
    })
    const calls: Call[] = []
    const inner = fakeBatch({}, calls)
    const s = await sw.sweepOnce({
      queue: env.queue,
      stateDir: env.stateDir,
      repo: env.dir,
      gitOps: fakeGit(),
      execMergeBatch: async (args: Call) => {
        assert.equal(existsSync(`${env.queue}.lock`), false, 'lock never held across merge-batch')
        // A concurrent feeder tick marks `b` running through the shared lock mid-gate.
        rf.updateQueue(env.queue, (q: { items: Item[] }) => {
          Object.assign(
            q.items.find(i => i.stream === 'b')!,
            { status: 'running', pid: 4242 },
          )
        })
        return inner(args)
      },
    })
    assert.equal(s.action, 'SWEPT')
    const q = byStream(env.read())
    assert.equal(q.a.status, 'merged')
    assert.deepEqual([q.b.status, q.b.pid], ['running', 4242], 'feeder running update survives')
    assert.equal(existsSync(`${env.queue}.lock`), false)
  })

  test('persistUpdates waits on a live feeder lock instead of writing past it', t => {
    const env = setup(t, { version: 1, items: [ready('a', { id: 'a1' })] })
    const live = JSON.stringify({ pid: process.pid, token: 'feeder-tick', acquiredAt: 'x' })
    writeFileSync(`${env.queue}.lock`, live)
    const updates = new Map([['id:a1', { status: 'merged' }]])
    assert.throws(
      () => sw.persistUpdates(env.queue, updates, { waitMs: 150 }),
      (e: { exitCode?: number }) => e.exitCode === 2,
    )
    assert.equal(byStream(env.read()).a.status, 'ready_to_merge')
    assert.equal(readFileSync(`${env.queue}.lock`, 'utf8'), live)
    rmSync(`${env.queue}.lock`)
    assert.equal(sw.persistUpdates(env.queue, updates), 1)
    assert.equal(byStream(env.read()).a.status, 'merged')
  })

  test('parseArgs validates subcommands and flags', () => {
    assert.throws(() => sw.parseArgs([]), /subcommand/)
    assert.throws(() => sw.parseArgs(['once', '--bogus']), /unknown/i)
    const o = sw.parseArgs(['run', '--interval-sec', '5', '--max-batch', '20', '--stop-when-idle'])
    assert.deepEqual([o.cmd, o.intervalSec, o.maxBatch, o.stopWhenIdle], ['run', 5, 8, true])
  })
  test('sweepOnce --base reaches the spawned merge-batch argv (never silently falls back to main)', async t => {
    const env = setup(t, [ready('a')])
    const spawned: string[][] = []
    // Fake child: records argv and emits a merge-batch `--json` summary; no real process or merge.
    const spawnFn = (_bin: string, args: string[]) => {
      spawned.push(args)
      const child = Object.assign(new EventEmitter(), {
        stdout: new EventEmitter(),
        stderr: new EventEmitter(),
      })
      const at = args.indexOf('--base')
      const summary = {
        baseSha: 'tip',
        results: [{ branch: 'agents/a', status: 'MERGED', sha: 'tip' }],
      }
      setImmediate(() => {
        child.stdout.emit(
          'data',
          Buffer.from(`${JSON.stringify({ ...summary, base: args[at + 1] })}\n`),
        )
        child.emit('close', 0)
      })
      return child
    }
    const seenBases: unknown[] = []
    const s = await sw.sweepOnce({
      queue: env.queue,
      stateDir: env.stateDir,
      repo: env.dir,
      base: 'release/test',
      gitOps: fakeGit(),
      execMergeBatch: (a: Call & { base?: string }) => {
        seenBases.push(a.base)
        return sw.defaultExecMergeBatch({ ...a, spawnFn })
      },
    })
    assert.equal(s.action, 'SWEPT')
    assert.deepEqual(seenBases, ['release/test'])
    assert.equal(spawned.length, 1)
    const argv = spawned[0]
    const at = argv.indexOf('--base')
    assert.ok(at > 0, 'merge-batch argv carries --base')
    assert.deepEqual(argv.slice(at, at + 2), ['--base', 'release/test'])
    assert.equal(argv.filter(x => x === '--base').length, 1)
    assert.deepEqual(
      sw.mergeBatchArgv({ branches: ['agents/a'], base: 'release/test' }).slice(-2),
      ['--base', 'release/test'],
    )
  })
})
