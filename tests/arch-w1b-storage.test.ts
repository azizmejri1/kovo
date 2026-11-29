/**
 * W1-B storage stream: hermetic characterization of the storage primitives.
 *
 *  1. `DbContext` (`src/server/storage/db-context.ts`): BEGIN IMMEDIATE, FIFO post-commit hooks that
 *     run strictly after COMMIT, rollback suppression, nested savepoints, isolated hook failures.
 *  2. `RunEventSink` + shared `RunEventDto` (`v: 1`) mapper / SSE frame serializer, including the
 *     `eventsResponse` route wire format.
 *  3. `OobRelayRepo` CRUD lifecycle and the `OobRelay` service end-to-end through the repo.
 *  4. Move-ledger shims (`scripts/path-moves.json`) re-export identical bindings and validate.
 */
import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import { EventEmitter } from 'node:events'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, test } from 'node:test'
import { drizzle } from 'drizzle-orm/node-sqlite'

import { inspectReexportShim, loadRepoMoveLedger, validateLedgerEntries } from '../scripts/lib/path-aliases.ts'
import { eventsResponse } from '../src/routes/api.runs.$runId.events.ts'
import { DbContext, type DbContextErrorPhase } from '../src/server/storage/db-context.ts'
import { OobRelay } from '../src/server/storage/oob-relay.ts'
import { OobRelayRepo } from '../src/server/storage/repos/oob-relay-repo.ts'
import { RunEventSink } from '../src/server/storage/run-events.ts'
import { Store, store } from '../src/server/store.ts'
import {
  serializeRunEventFrame,
  toRunEventDtoV1,
  type RunEventDto,
  type RunEventWireV1,
} from '../src/shared/run-events.ts'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const tempDirs: string[] = []
const openStores: Store[] = []

function tempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), `kovo-w1b-${prefix}-`))
  tempDirs.push(dir)
  return dir
}

after(() => {
  for (const s of openStores.splice(0)) s.close()
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true })
})

function openFileDb(dir: string, name = 'ctx.sqlite'): DatabaseSync {
  const client = new DatabaseSync(join(dir, name))
  client.exec('PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 0;')
  return client
}

function rowsOf(client: DatabaseSync): number[] {
  return (client.prepare('SELECT v FROM t ORDER BY v').all() as Array<{ v: number }>).map(r => Number(r.v))
}

function makeContext(prefix: string) {
  const dir = tempDir(prefix)
  const client = openFileDb(dir)
  client.exec('CREATE TABLE t (v INTEGER NOT NULL)')
  const observer = openFileDb(dir)
  const reported: Array<{ phase: DbContextErrorPhase; message: string }> = []
  const ctx = new DbContext(client, {
    reportError: (phase, error) => reported.push({ phase, message: error instanceof Error ? error.message : String(error) }),
  })
  return { client, observer, ctx, reported, close: () => { observer.close(); client.close() } }
}

const flushMicrotasks = () => new Promise<void>(resolveTick => setImmediate(resolveTick))

// ---------------------------------------------------------------------------
// 1. DbContext
// ---------------------------------------------------------------------------

describe('W1-B DbContext', () => {
  test('read() sees committed state; write() holds a RESERVED lock from BEGIN IMMEDIATE', () => {
    const { client, observer, ctx, close } = makeContext('immediate')
    try {
      ctx.write(tx => { tx.client.prepare('INSERT INTO t (v) VALUES (1)').run() })
      assert.deepEqual(ctx.read(reader => rowsOf(reader.client)), [1])
      assert.equal(ctx.depth, 0)

      ctx.write(tx => {
        assert.equal(tx.depth, 1)
        assert.equal(client.isTransaction, true)
        // No statement ran yet, but IMMEDIATE already took the write lock: a peer writer is refused.
        assert.throws(() => observer.exec('BEGIN IMMEDIATE'), /locked|busy/i)
        tx.client.prepare('INSERT INTO t (v) VALUES (2)').run()
        // Inside the write, read() sees the uncommitted row on the same connection only.
        assert.deepEqual(ctx.read(reader => rowsOf(reader.client)), [1, 2])
        assert.deepEqual(rowsOf(observer), [1])
      })
      assert.deepEqual(rowsOf(observer), [1, 2])

      ctx.write(() => {
        observer.exec('BEGIN IMMEDIATE')
        observer.exec('ROLLBACK')
      }, { behavior: 'deferred' })
    } finally {
      close()
    }
  })

  test('afterCommit hooks run FIFO strictly after COMMIT and observe committed state', () => {
    const { observer, ctx, close } = makeContext('fifo')
    try {
      const order: string[] = []
      const result = ctx.write(tx => {
        tx.client.prepare('INSERT INTO t (v) VALUES (7)').run()
        tx.afterCommit(() => order.push(`a:${rowsOf(observer).join(',')}`))
        ctx.afterCommit(() => order.push(`b:${rowsOf(observer).join(',')}`))
        tx.afterCommit(() => order.push(`c:depth=${ctx.depth}`))
        order.push('body-end')
        return 'ok'
      })
      assert.equal(result, 'ok')
      // A second connection sees the row inside every hook => the hook ran after COMMIT.
      assert.deepEqual(order, ['body-end', 'a:7', 'b:7', 'c:depth=0'])

      const immediate: string[] = []
      ctx.afterCommit(() => immediate.push('ran'))
      assert.deepEqual(immediate, ['ran'], 'outside a transaction the hook runs immediately')
      assert.throws(() => ctx.afterCommit(() => { throw new Error('inline hook failure') }), /inline hook failure/,
        'outside a transaction there is no post-commit drain, so the error reaches the caller')
    } finally {
      close()
    }
  })

  test('a throwing write rolls back every change and suppresses every afterCommit hook', () => {
    const { observer, ctx, close } = makeContext('rollback')
    try {
      const hooks: string[] = []
      assert.throws(() => ctx.write(tx => {
        tx.client.prepare('INSERT INTO t (v) VALUES (1)').run()
        tx.afterCommit(() => hooks.push('outer'))
        ctx.write(inner => { inner.afterCommit(() => hooks.push('inner')) })
        throw new Error('benign rollback canary')
      }), /benign rollback canary/)
      assert.equal(hooks.length, 0)
      assert.deepEqual(rowsOf(observer), [])
      assert.equal(ctx.depth, 0)

      // The hook queue was cleared: a later successful write runs only its own hooks.
      ctx.write(tx => { tx.afterCommit(() => hooks.push('later')) })
      assert.deepEqual(hooks, ['later'])
    } finally {
      close()
    }
  })

  test('nested write() uses savepoints: inner failure is contained, inner success defers to outer COMMIT', () => {
    const { observer, ctx, close } = makeContext('nested')
    try {
      const hooks: string[] = []
      ctx.write(tx => {
        tx.client.prepare('INSERT INTO t (v) VALUES (1)').run()
        tx.afterCommit(() => hooks.push('outer-1'))
        assert.throws(() => ctx.write(inner => {
          assert.equal(inner.depth, 2)
          inner.client.prepare('INSERT INTO t (v) VALUES (99)').run()
          inner.afterCommit(() => hooks.push('dropped'))
          throw new Error('inner failure')
        }), /inner failure/)
        ctx.write(inner => {
          inner.client.prepare('INSERT INTO t (v) VALUES (2)').run()
          inner.afterCommit(() => hooks.push('inner-ok'))
        })
        assert.equal(hooks.length, 0, 'released savepoint hooks wait for the outermost COMMIT')
        tx.afterCommit(() => hooks.push('outer-2'))
      })
      assert.deepEqual(rowsOf(observer), [1, 2])
      assert.deepEqual(hooks, ['outer-1', 'inner-ok', 'outer-2'])
    } finally {
      close()
    }
  })

  test('a throwing afterCommit hook is isolated: data stays committed and later hooks still run', () => {
    const { observer, ctx, reported, close } = makeContext('hook-error')
    try {
      const hooks: string[] = []
      const result = ctx.write(tx => {
        tx.client.prepare('INSERT INTO t (v) VALUES (5)').run()
        tx.afterCommit(() => { throw new Error('benign hook failure') })
        tx.afterCommit(() => hooks.push('second'))
        return 42
      })
      assert.equal(result, 42)
      assert.deepEqual(hooks, ['second'])
      assert.deepEqual(rowsOf(observer), [5])
      assert.deepEqual(reported, [{ phase: 'afterCommit', message: 'benign hook failure' }])
    } finally {
      close()
    }
  })

  test('beforeOuterBegin runs once per outermost write only', () => {
    const client = new DatabaseSync(':memory:')
    try {
      let calls = 0
      const ctx = new DbContext(client, { beforeOuterBegin: () => { calls += 1 } })
      ctx.write(() => { ctx.write(() => undefined) })
      assert.equal(calls, 1)
    } finally {
      client.close()
    }
  })
})

// ---------------------------------------------------------------------------
// 2. RunEventSink + RunEventDto v1 + SSE frames
// ---------------------------------------------------------------------------

function newTestStore(prefix: string): Store {
  const s = new Store(tempDir(prefix))
  openStores.push(s)
  return s
}

function seedRun(db: Store): string {
  const project = db.createProject({
    requestId: randomUUID(),
    name: 'W1-B storage QA',
    seeds: ['https://app.example.test'],
    environment: 'public',
  })
  return db.createRun({
    requestId: randomUUID(),
    projectId: project.id,
    goal: 'Characterize run-event fan-out (benign QA)',
    sourceMode: 'public',
    capabilityTier: 1,
    approvalPolicy: 'auto_review',
    approvedPersonaIds: [],
    budgetUsd: 1,
    budgetRequests: 0,
    maxRpsPerOrigin: 1,
    workerConcurrency: 1,
    workerMaxTurns: 1,
  }).id
}

describe('W1-B RunEventDto v1 + RunEventSink', () => {
  const row: RunEventWireV1 = {
    id: 9,
    kind: 'finding.confirmed',
    message: 'Control vs. variant differential confirmed.',
    detail: { hops: 2 },
    createdAt: 1_764_000_000_000,
  }

  test('toRunEventDtoV1 adds exactly the v/runId envelope and drops unrelated row columns', () => {
    const dto = toRunEventDtoV1({ ...row, workspaceId: 'ws-1' } as RunEventWireV1, 'run-1')
    assert.deepEqual(dto, { v: 1, ...row, runId: 'run-1' })
    assert.deepEqual(Object.keys(dto).sort(), ['createdAt', 'detail', 'id', 'kind', 'message', 'runId', 'v'])
  })

  test('serializeRunEventFrame emits the exact retry / keepalive / event wire frames', () => {
    assert.equal(serializeRunEventFrame({ type: 'retry', retryMs: 700 }), 'retry: 700\n\n')
    assert.equal(serializeRunEventFrame({ type: 'keepalive' }), ': keepalive\n\n')
    const dto = toRunEventDtoV1(row, 'run-1')
    // Handing the serializer a DTO never leaks `v` / `runId`: the data line is the v1 wire row.
    assert.equal(serializeRunEventFrame({ type: 'event', id: dto.id, data: dto }), `id: 9\ndata: ${JSON.stringify(row)}\n\n`)
  })

  test('sink persists ascending ids and notifies subscribers only after commit with v1 DTOs', async () => {
    const db = newTestStore('sink')
    const runId = seedRun(db)
    const received: RunEventDto[] = []
    const off = db.onRunEvent(runId, event => { received.push(event) })
    try {
      await flushMicrotasks()
      received.length = 0
      const before = db.eventsAfter(runId, 0, 1000).at(-1)?.id ?? 0

      db.transaction(() => {
        db.event(runId, 'w1b.first', 'first')
        db.event(runId, 'w1b.second', 'second')
        assert.equal(received.length, 0, 'no fan-out inside the open transaction')
      })
      assert.equal(received.length, 0, 'fan-out is deferred to a microtask after COMMIT')
      await flushMicrotasks()
      assert.deepEqual(received.map(e => e.kind), ['w1b.first', 'w1b.second'])
      for (const event of received) {
        assert.equal(event.v, 1)
        assert.equal(event.runId, runId)
        assert.deepEqual(Object.keys(event).sort(), ['createdAt', 'detail', 'id', 'kind', 'message', 'runId', 'v'])
      }
      assert.ok(received[0]!.id > before && received[1]!.id > received[0]!.id, 'ids strictly ascend')
      // Subscribers can always re-read the committed rows from the cursor they hold.
      assert.deepEqual(db.eventsAfter(runId, before, 1000).map(e => e.id), received.map(e => e.id))

      received.length = 0
      assert.throws(() => db.transaction(() => {
        db.event(runId, 'w1b.rolled_back', 'never committed')
        throw new Error('benign rollback canary')
      }), /benign rollback canary/)
      await flushMicrotasks()
      assert.deepEqual(received, [], 'rolled-back events are never published')
      assert.equal(db.eventsAfter(runId, before, 1000).some(e => e.kind === 'w1b.rolled_back'), false)
    } finally {
      off()
    }
  })

  test('standalone sink: appendMany + notifyMessage + wake fan out through DbContext.afterCommit', async () => {
    const db = newTestStore('sink-direct')
    const runId = seedRun(db)
    const emitter = new EventEmitter()
    const sink = new RunEventSink({ db: drizzle({ client: db.client }), workspaceId: db.workspace.id, context: db.dbContext, emitter })
    const received: RunEventDto[] = []
    let wakes = 0
    const off = sink.subscribe(runId, event => { received.push(event) })
    const offWake = sink.onWake(() => { wakes += 1 })
    try {
      const inserted = db.dbContext.write(() => sink.appendMany([
        { runId, kind: 'w1b.batch', message: 'a', detail: {}, createdAt: 1 },
        { runId, kind: 'w1b.batch', message: 'b', detail: {}, createdAt: 2 },
      ]))
      sink.notifyMessage(runId, 'thread-1', 'agent')
      sink.wake()
      await flushMicrotasks()
      assert.deepEqual(received.map(e => [e.kind, e.message]), [['w1b.batch', 'a'], ['w1b.batch', 'b'], ['message', '']])
      assert.deepEqual(received.slice(0, 2).map(e => e.id), inserted.map(r => r.id))
      assert.deepEqual(received[2], { v: 1, id: 0, kind: 'message', message: '', detail: { threadId: 'thread-1', role: 'agent' }, createdAt: received[2]!.createdAt, runId })
      assert.equal(wakes, 2, 'one wake per committed batch plus the explicit wake()')
    } finally {
      off()
      offWake()
    }
  })

  test('eventsResponse streams retry + v1 wire frames resuming after Last-Event-ID', async () => {
    const prevDataDir = process.env.KOVO_DATA_DIR
    process.env.KOVO_DATA_DIR = tempDir('sse')
    const db = store()
    openStores.push(db)
    try {
      const runId = seedRun(db)
      const first = db.event(runId, 'w1b.sse_one', 'one', { n: 1 })
      const second = db.event(runId, 'w1b.sse_two', 'two', { n: 2 })
      const ac = new AbortController()
      const response = eventsResponse(new Request(`http://localhost/api/runs/${runId}/events`, {
        headers: { 'last-event-id': String(first.id) },
        signal: ac.signal,
      }), runId)
      assert.equal(response.status, 200)
      assert.equal(response.headers.get('content-type'), 'text/event-stream')
      const reader = response.body!.getReader()
      const decoder = new TextDecoder()
      let text = ''
      while (!text.includes(`id: ${second.id}\n`)) {
        const chunk = await reader.read()
        if (chunk.done) break
        text += decoder.decode(chunk.value, { stream: true })
      }
      ac.abort()
      await reader.cancel().catch(() => undefined)
      assert.ok(text.startsWith('retry: 700\n\n'), text)
      assert.ok(!text.includes(`id: ${first.id}\n`), 'cursor resumes strictly after Last-Event-ID')
      const wire: RunEventWireV1 = { id: second.id, kind: second.kind, message: second.message, detail: second.detail, createdAt: second.createdAt }
      assert.ok(text.includes(serializeRunEventFrame({ type: 'event', id: second.id, data: wire })), text)
      const dataLine = text.split('\n').find(line => line.startsWith('data: '))!
      assert.deepEqual(Object.keys(JSON.parse(dataLine.slice(6))).sort(), ['createdAt', 'detail', 'id', 'kind', 'message'])
    } finally {
      if (prevDataDir === undefined) delete process.env.KOVO_DATA_DIR
      else process.env.KOVO_DATA_DIR = prevDataDir
    }
  })
})

// ---------------------------------------------------------------------------
// 3. OobRelayRepo + OobRelay through the repo
// ---------------------------------------------------------------------------

const canaryToken = () => `kovo-canary-${randomBytes(12).toString('hex')}`

describe('W1-B OobRelayRepo', () => {
  test('binding / subscription / callback / claim / rejection / prune lifecycle', () => {
    const repo = new OobRelayRepo(tempDir('oob-repo'))
    try {
      const runId = randomUUID()
      const token = canaryToken()
      repo.upsertBinding(token, 'canary-1', runId, 'assign-1', 1_000)
      repo.upsertBinding(token, 'canary-1', runId, 'assign-2', 1_001)
      assert.equal(repo.bindingForToken(token)?.assignment_id, 'assign-2')
      assert.equal(repo.bindingForCanary('canary-1')?.token, token)

      const subscriptionId = randomUUID()
      repo.insertSubscription({
        id: subscriptionId, runId, assignmentId: 'assign-2', canaryId: 'canary-1', token, artifact: 'exchange-1',
        protocol: 'http', createdAt: 1_000, immediateMs: 0, windowMs: 60_000, expiresAt: 61_000, allowlist: null,
      })
      assert.equal(repo.subscriptionById(subscriptionId)?.status, 'pending')
      assert.equal(repo.hasPendingSubscription(token), true)
      assert.deepEqual(repo.pendingSubscriptions(runId).map(s => s.id), [subscriptionId])

      const callback = {
        callback_id: 'cb-1', token, protocol: 'http', source_ip: '127.0.0.1', remote_ip: '127.0.0.1', method: 'GET',
        path: '/benign', query: null, artifact: 'exchange-1', run_id: runId, assignment_id: 'assign-2',
        canary_id: 'canary-1', received_at: 2_000, claimed_by: null, detail: null,
      }
      assert.equal(repo.insertCallback(callback), true)
      assert.equal(repo.insertCallback(callback), false, 'idempotent re-delivery is ignored')
      assert.equal(repo.countCallbacksForToken(token), 1)
      assert.equal(repo.countCallbacksForRun(runId), 1)
      assert.deepEqual(repo.unclaimedCallbacksForToken(token, 10).map(c => c.callback_id), ['cb-1'])

      assert.equal(repo.claimCallback(subscriptionId, 'cb-1', 2_500), 'claimed')
      assert.equal(repo.callbackById('cb-1')?.claimed_by, subscriptionId)
      assert.equal(repo.subscriptionById(subscriptionId)?.status, 'promoted')
      assert.equal(repo.claimCallback(subscriptionId, 'cb-1', 2_600), 'subscription_not_pending')

      // A callback claimed elsewhere rolls back the second subscription's promotion atomically.
      const second = randomUUID()
      repo.insertSubscription({
        id: second, runId, assignmentId: 'assign-2', canaryId: 'canary-1', token, artifact: 'exchange-2',
        protocol: 'http', createdAt: 3_000, immediateMs: 0, windowMs: 60_000, expiresAt: 63_000, allowlist: null,
      })
      assert.equal(repo.claimCallback(second, 'cb-1', 3_100), 'callback_already_claimed')
      assert.equal(repo.subscriptionById(second)?.status, 'pending')
      assert.equal(repo.expireSubscription(second), true)
      assert.equal(repo.subscriptionById(second)?.status, 'expired')

      repo.insertRejection({ callbackId: 'cb-x', token: null, reason: 'unknown_token', detail: null, createdAt: 4_000 }, 2)
      repo.insertRejection({ callbackId: 'cb-y', token: null, reason: 'unknown_token', detail: null, createdAt: 4_001 }, 2)
      repo.insertRejection({ callbackId: 'cb-z', token: null, reason: 'unknown_token', detail: null, createdAt: 4_002 }, 2)
      assert.deepEqual(repo.recentRejections(10).map(r => r.callback_id).sort(), ['cb-y', 'cb-z'], 'rejection ring is bounded')

      const counts = repo.statusCounts()
      assert.equal(counts.promoted, 1)
      assert.equal(counts.expired, 1)
      assert.equal(counts.bindings, 1)
      assert.equal(counts.lastCallbackAt, 2_000)

      const pruned = repo.pruneCallbacks({
        now: 10_000_000, protectedCallbackId: null, claimedTtlMs: 1_000, maxClaimed: 100, unclaimedTtlMs: 1_000, maxUnclaimed: 100,
      })
      assert.equal(pruned, 1, 'claimed callback past its TTL is pruned')
      assert.equal(repo.callbackById('cb-1'), undefined)
      assert.equal(repo.expireRunSubscriptions(runId), 0)
      assert.equal(repo.deleteRunBindings(runId), 1)
    } finally {
      repo.close()
    }
  })

  test('OobRelay subscribes, records, promotes late and reports status through the repo', () => {
    let now = 1_000_000
    const relay = new OobRelay({ directory: tempDir('oob-relay'), now: () => now, immediateMs: 0 })
    try {
      const runId = randomUUID()
      const token = canaryToken()
      const subscription = relay.subscribe({ runId, assignmentId: 'assign-1', canaryId: 'canary-1', token, artifact: 'exchange-1' })
      assert.equal(subscription.status, 'pending')
      now += 10
      const recorded = relay.recordCallback({ token, sourceIp: '127.0.0.1', path: '/benign-canary', artifact: 'exchange-1' })
      assert.equal(recorded.accepted, true)
      const promotions = relay.promoteLate({ runId })
      assert.equal(promotions.length, 1)
      assert.equal(promotions[0]!.subscription.id, subscription.id)
      assert.equal(relay.subscription(subscription.id).status, 'promoted')
      const status = relay.status()
      assert.equal(status.mode, 'loopback')
      assert.deepEqual([status.pending, status.promoted, status.expired, status.rejected], [0, 1, 0, 0])
      assert.equal(status.lastCallbackAt, now)
      assert.deepEqual(relay.check({ token }).callbacks.map(c => c.token), [token])
    } finally {
      relay.close()
    }
  })
})

// ---------------------------------------------------------------------------
// 4. Shim parity + move-ledger validation
// ---------------------------------------------------------------------------

describe('W1-B move ledger', () => {
  const ledger = loadRepoMoveLedger(REPO_ROOT)
  const w1StorageMoves = ledger.moves.filter(m => m.wave === 'W1' && m.to.startsWith('src/server/storage/'))

  test('every W1 storage ledger entry validates (targets exist, shims are pure and point at their targets)', () => {
    const result = validateLedgerEntries(REPO_ROOT, ledger)
    assert.deepEqual(result.errors, [])
    assert.ok(w1StorageMoves.length >= 9)
    for (const move of w1StorageMoves) {
      assert.equal(move.shimExpiresWave, 'W4-D')
      assert.ok(move.to.startsWith('src/server/storage/'), move.to)
    }
  })

  test('every moved shim re-exports the identical runtime bindings of its storage target', async () => {
    const primaryTargets = new Map<string, string>()
    for (const move of w1StorageMoves) {
      if (!primaryTargets.has(move.from) || move.to.endsWith(move.from.split('/').at(-1)!)) primaryTargets.set(move.from, move.to)
    }
    assert.equal(primaryTargets.size, 7)
    for (const [from, to] of primaryTargets) {
      const shim = inspectReexportShim(join(REPO_ROOT, from))
      assert.equal(shim.ok, true, `${from}: ${shim.ok ? '' : shim.reason}`)
      const shimModule = await import(join(REPO_ROOT, from)) as Record<string, unknown>
      const targetModule = await import(join(REPO_ROOT, to)) as Record<string, unknown>
      assert.deepEqual(Object.keys(shimModule).sort(), Object.keys(targetModule).sort(), from)
      for (const key of Object.keys(targetModule)) assert.equal(shimModule[key], targetModule[key], `${from}::${key}`)
    }
  })
})
