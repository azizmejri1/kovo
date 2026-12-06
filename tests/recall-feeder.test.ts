/**
 * Recall feeder: file-lease-disjoint continuous dispatch, headroom admission, reaping, atomic queue store.
 * All pool / process / spawn side effects are injected; queues live in per-test `os.tmpdir()` dirs.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'

type Mod = Record<string, any>
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const FEEDER = join(REPO_ROOT, 'scripts/recall-feeder.mjs')
const rf: Mod = await import(pathToFileURL(FEEDER).href)

const node = (name: string, pct: number, online = true) => ({
  name,
  online,
  headroom: { effectiveFreeRatio: pct / 100 },
})
const POOL3 = { nodes: [node('local', 60), node('kovo-worker-1', 70), node('kovo-worker-2', 80)] }

function tmpQueue(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'recall-feeder-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return join(dir, 'recall-queue.json')
}

let clock = Date.parse('2026-12-01T00:00:00Z')
const tick = () => new Date((clock += 1000))

function seed(queuePath: string, items: Array<Record<string, unknown>>) {
  const q = { version: 1, items: [] as unknown[] }
  for (const it of items) rf.addItem(q, { promptFile: '/p.md', mode: 'implement', ...it }, tick())
  rf.writeQueueAtomic(queuePath, q)
}

function harness(queuePath: string, over: Record<string, unknown> = {}) {
  const spawned: string[] = []
  const exits = new Map<string, { exitCode: number }>()
  let pid = 1000
  const run = (extra: Record<string, unknown> = {}) =>
    rf.runTick({
      queuePath,
      getPoolStatus: () => POOL3,
      isAlive: () => true,
      readExit: (log: string) => exits.get(log) ?? null,
      spawnJob: (item: Mod) => {
        spawned.push(item.stream)
        return { pid: ++pid, log: `log-${item.stream}` }
      },
      redLockExists: () => false,
      now: tick,
      ...over,
      ...extra,
    })
  return { run, spawned, exits }
}

describe('recall-feeder lease conflicts', () => {
  test('exact and directory-prefix overlap; disjoint and sibling-prefix paths do not conflict', () => {
    assert.equal(rf.hasLeaseConflict(['./src/a.ts'], [' src/a.ts ']), true)
    assert.equal(rf.hasLeaseConflict(['src/a/'], ['src/a/b.ts']), true)
    assert.equal(rf.hasLeaseConflict(['src/a/b/c.ts'], ['src/a/']), true)
    assert.equal(rf.hasLeaseConflict(['src/a/'], ['src/ab.ts']), false)
    assert.equal(rf.hasLeaseConflict(['src/a.ts'], ['src/b.ts']), false)
    assert.equal(rf.hasLeaseConflict([], ['src/b.ts']), false)
  })

  test('overlapping 2nd job blocks while disjoint 3rd job dispatches in the same tick', t => {
    const q = tmpQueue(t)
    seed(q, [
      { stream: 'one', files: ['src/server/verify/compiler/'] },
      { stream: 'two', files: ['src/server/verify/compiler/foo.ts'] },
      { stream: 'three', files: ['scripts/other.mjs'] },
    ])
    const h = harness(q)
    const r = h.run()
    assert.deepEqual(h.spawned, ['one', 'three'])
    assert.deepEqual(
      r.blocked.map((b: Mod) => [b.stream, b.reason]),
      [['two', 'lease_conflict']],
    )
    assert.equal(rf.readQueue(q).items.find((i: Mod) => i.stream === 'two').status, 'queued')
  })

  test('research items ignore write leases and dispatch freely', t => {
    const q = tmpQueue(t)
    seed(q, [
      { stream: 'impl', files: ['src/x.ts'] },
      { stream: 'res', mode: 'research', files: ['src/x.ts'] },
    ])
    const h = harness(q)
    h.run()
    assert.deepEqual(h.spawned.sort(), ['impl', 'res'])
  })

  test('higher priority wins a same-file conflict regardless of insertion order', t => {
    const q = tmpQueue(t)
    seed(q, [
      { stream: 'low', files: ['src/x.ts'], priority: 10 },
      { stream: 'high', files: ['src/x.ts'], priority: 90 },
    ])
    const h = harness(q)
    h.run()
    assert.deepEqual(h.spawned, ['high'])
  })
})

describe('recall-feeder admission backpressure', () => {
  test('only nodes at or above minHeadroom provide slots; offline nodes never do', t => {
    const q = tmpQueue(t)
    seed(
      q,
      ['a', 'b', 'c'].map(s => ({ stream: s, files: [`src/${s}.ts`] })),
    )
    const pool = {
      nodes: [node('local', 20), node('kovo-worker-1', 30), node('kovo-worker-2', 90, false)],
    }
    const h = harness(q, { getPoolStatus: () => pool })
    const r = h.run({ minHeadroom: 25 })
    assert.equal(r.slots, 1)
    assert.equal(h.spawned.length, 1)
    assert.equal(r.blocked.filter((b: Mod) => b.reason === 'no_slot').length, 2)
  })

  test('maxConcurrent caps total running jobs', t => {
    const q = tmpQueue(t)
    seed(
      q,
      ['a', 'b', 'c'].map(s => ({ stream: s, files: [`src/${s}.ts`] })),
    )
    const h = harness(q)
    h.run({ maxConcurrent: 2 })
    assert.equal(h.spawned.length, 2)
    h.run({ maxConcurrent: 2 })
    assert.equal(h.spawned.length, 2, 'still saturated while both run')
  })

  test('main-red.lock holds implement items but lets research through', t => {
    const q = tmpQueue(t)
    seed(q, [
      { stream: 'impl', files: ['src/x.ts'] },
      { stream: 'res', mode: 'research', files: [] },
    ])
    const h = harness(q, { redLockExists: () => true })
    const r = h.run()
    assert.deepEqual(h.spawned, ['res'])
    assert.equal(r.yieldRedMain, true)
  })

  test('unavailable pool degrades to zero slots instead of throwing', t => {
    const q = tmpQueue(t)
    seed(q, [{ stream: 'a', files: ['src/a.ts'] }])
    const h = harness(q, { getPoolStatus: () => ({ nodes: [], error: 'offline' }) })
    const r = h.run()
    assert.equal(r.slots, 0)
    assert.equal(r.poolError, 'offline')
    assert.deepEqual(h.spawned, [])
  })
})

describe('recall-feeder reaping', () => {
  test('reaping a finished job releases its lease so the blocked job dispatches on the next tick', t => {
    const q = tmpQueue(t)
    seed(q, [
      { stream: 'first', files: ['src/shared.ts'], priority: 90 },
      { stream: 'second', files: ['src/shared.ts'] },
    ])
    const h = harness(q)
    h.run()
    assert.deepEqual(h.spawned, ['first'])
    h.run()
    assert.deepEqual(h.spawned, ['first'], 'still leased while first runs')
    h.exits.set('log-first', { exitCode: 0 })
    const r = h.run()
    assert.deepEqual(h.spawned, ['first', 'second'])
    assert.equal(r.events[0].event, 'REAP')
    const items = rf.readQueue(q).items
    assert.equal(items.find((i: Mod) => i.stream === 'first').status, 'done')
    assert.equal(items.find((i: Mod) => i.stream === 'second').status, 'running')
  })

  test('exit 42 maps to handoff, other non-zero to failed, dead pid without sidecar to failed/process_lost', t => {
    const q = tmpQueue(t)
    seed(
      q,
      ['h', 'f', 'l'].map(s => ({ stream: s, files: [`src/${s}.ts`] })),
    )
    const h = harness(q, { isAlive: () => false })
    h.run()
    h.exits.set('log-h', { exitCode: 42 })
    h.exits.set('log-f', { exitCode: 3 })
    h.run()
    const by = Object.fromEntries(rf.readQueue(q).items.map((i: Mod) => [i.stream, i]))
    assert.equal(by.h.status, 'handoff')
    assert.equal(by.f.status, 'failed')
    assert.equal(by.l.status, 'failed')
    assert.equal(by.l.note, 'process_lost')
  })

  test('wrapper records the child exit code in the <log>.exit.json sidecar', t => {
    const log = join(dirname(tmpQueue(t)), 'job.log')
    const r = spawnSync(
      process.execPath,
      [FEEDER, '__wrap', log, '--', process.execPath, '-e', 'process.exit(42)'],
      { encoding: 'utf8' },
    )
    assert.equal(r.status, 0)
    assert.equal(rf.readExitSidecar(log).exitCode, 42)
  })

  test('dry-run neither spawns nor writes the queue', t => {
    const q = tmpQueue(t)
    seed(q, [{ stream: 'a', files: ['src/a.ts'] }])
    const h = harness(q)
    const r = h.run({ dryRun: true })
    assert.equal(r.events.length, 1)
    assert.deepEqual(h.spawned, [])
    assert.equal(rf.readQueue(q).items[0].status, 'queued')
  })
})

describe('recall-feeder queue store + CLI', () => {
  test('atomic write leaves no temp files and round-trips; corrupt queue fails with exit 2', t => {
    const q = tmpQueue(t)
    rf.writeQueueAtomic(q, { version: 1, items: [] })
    assert.deepEqual(readdirSync(dirname(q)), ['recall-queue.json'])
    assert.deepEqual(rf.readQueue(q), { version: 1, items: [] })
    writeFileSync(q, '{nope')
    assert.throws(
      () => rf.readQueue(q),
      (e: Mod) => e.exitCode === 2,
    )
  })

  test('dispatch args carry auto-merge/repair only for implement, kernel-review when flagged', () => {
    const base = { stream: 's', promptFile: '/p.md', model: 'opus', timeoutSec: 1800 }
    const impl = rf.dispatchArgs({ ...base, mode: 'implement', kernelReview: true })
    assert.ok(impl.includes('--auto-merge') && impl.includes('--kernel-review'))
    assert.equal(impl[impl.indexOf('--pool') + 1], 'auto')
    assert.equal(impl[impl.indexOf('--auto-repair') + 1], '2')
    const res = rf.dispatchArgs({ ...base, mode: 'research', kernelReview: false })
    assert.ok(!res.includes('--auto-merge') && !res.includes('--kernel-review'))
  })

  test('CLI add rejects a duplicate active stream with exit 2; cancel marks it failed/cancelled', t => {
    const q = tmpQueue(t)
    const prompt = join(dirname(q), 'p.md')
    writeFileSync(prompt, 'x')
    const cli = (...args: string[]) =>
      spawnSync(process.execPath, [FEEDER, ...args, '--queue', q], { encoding: 'utf8' })
    assert.equal(
      cli('add', '--stream', 's1', '--prompt-file', prompt, '--files', './src/a.ts,src/b/').status,
      0,
    )
    assert.equal(
      cli('add', '--stream', 's1', '--prompt-file', prompt, '--files', 'src/c.ts').status,
      2,
    )
    assert.equal(
      cli('add', '--stream', 's2', '--prompt-file', prompt, '--files', '').status,
      1,
      'implement needs a lease',
    )
    assert.deepEqual(rf.readQueue(q).items[0].files, ['src/a.ts', 'src/b/'])
    assert.equal(cli('cancel', '--stream', 's1').status, 0)
    const item = rf.readQueue(q).items[0]
    assert.equal(item.status, 'failed')
    assert.equal(item.note, 'cancelled')
    assert.equal(existsSync(`${q}.lock`), false)
  })
})
