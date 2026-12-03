/**
 * Storage, repository ports and RPC boundary architecture suite.
 *
 * Consolidates former per-ticket architecture files covering the storage primitives (DbContext, run
 * event sink, OOB relay repo), the dedup SPI + narrow storage repos + RPC delegation, and the
 * kovo_verify SDK pre-flight rejection guard. Each former file lives in its own `describe` block with
 * its original cases and assertions unchanged.
 */

import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import { EventEmitter } from 'node:events'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { IncomingMessage, ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test, { after, describe } from 'node:test'
import type { TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { drizzle } from 'drizzle-orm/node-sqlite'
import { inspectReexportShim, loadRepoMoveLedger, resolveCanonicalPath } from '../scripts/lib/path-aliases.ts'
import { eventsResponse } from '../src/routes/api.runs.$runId.events.ts'
import { actionContext, createActionContext } from '../src/server/app/action-context.ts'
import type { ActionContext } from '../src/server/app/action-context.ts'
import { githubRpc } from '../src/server/app/rpc/github.ts'
import { labRpc } from '../src/server/app/rpc/lab.ts'
import { reportsRpc } from '../src/server/app/rpc/reports.ts'
import { runControlsRpc } from '../src/server/app/rpc/run-controls.ts'
import { triageRpc } from '../src/server/app/rpc/triage.ts'
import { compositeChainOriginsEquivalent } from '../src/server/core/dedup/composite-chain-dedup.ts'
import * as dedupIndex from '../src/server/core/dedup/index.ts'
import { originsEquivalentForAgentProofDedupe } from '../src/server/core/dedup/origin-policy.ts'
import {
  createOriginPolicy,
  DEDUP_RULES,
  dedupe,
  DEFAULT_DEDUP_POLICY,
  DEFAULT_ORIGIN_POLICY,
} from '../src/server/core/dedup/spi.ts'
import type { DedupRule } from '../src/server/core/dedup/spi.ts'
import { execution as executionSingleton } from '../src/server/execution.ts'
import * as githubConnector from '../src/server/remediation/github-connector.ts'
import * as remediationIndex from '../src/server/remediation/index.ts'
import {
  GITHUB_VCS_PROVIDER,
  PATCH_GATE_NAMES,
  PATCH_PIPELINE,
  REVIEWER_GATE_NAMES,
} from '../src/server/remediation/spi.ts'
import type { PatchStage, VcsProvider } from '../src/server/remediation/spi.ts'
import { DbContext } from '../src/server/storage/db-context.ts'
import type { DbContextErrorPhase } from '../src/server/storage/db-context.ts'
import { OobRelay } from '../src/server/storage/oob-relay.ts'
import { findingsRepo } from '../src/server/storage/repos/findings.ts'
import type { FindingsRepository } from '../src/server/storage/repos/findings.ts'
import { OobRelayRepo } from '../src/server/storage/repos/oob-relay-repo.ts'
import { runsRepo } from '../src/server/storage/repos/runs.ts'
import type { RunsRepository } from '../src/server/storage/repos/runs.ts'
import { RunEventSink } from '../src/server/storage/run-events.ts'
import { Store, store, store as storeSingleton } from '../src/server/store.ts'
import {
  originsEquivalentForAgentProofDedupe as execVerifyOriginsEquivalent,
} from '../src/server/verify/inline/exec-verify.ts'
import { serializeRunEventFrame, toRunEventDtoV1 } from '../src/shared/run-events.ts'
import type { RunEventDto, RunEventWireV1 } from '../src/shared/run-events.ts'
import { VerifyContext } from '../worker/kovo_verify/kovo_verify.ts'

// Consolidated from tests/arch-w1b-storage.test.ts.
describe('storage primitives', () => {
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

    test('every W1 storage ledger entry is recorded with its W4-D shim expiry', () => {
      // The full validateLedgerEntries(REPO_ROOT, ledger) pass is asserted (strict superset, W5 mode) by tests/arch-w4d-closeout.test.ts.
      assert.ok(w1StorageMoves.length >= 9)
      for (const move of w1StorageMoves) {
        assert.equal(move.shimExpiresWave, 'W4-D')
        assert.ok(move.to.startsWith('src/server/storage/'), move.to)
      }
    })

    test('every moved D3=A shim is retired (W4-D) and its storage target carries the runtime bindings', async () => {
      const primaryTargets = new Map<string, string>()
      for (const move of w1StorageMoves) {
        if (!primaryTargets.has(move.from) || move.to.endsWith(move.from.split('/').at(-1)!)) primaryTargets.set(move.from, move.to)
      }
      assert.equal(primaryTargets.size, 7)
      for (const [from, to] of primaryTargets) {
        assert.equal(existsSync(join(REPO_ROOT, from)), false, `${from}: D3=A shim must be deleted after W4-D`)
        assert.equal(inspectReexportShim(join(REPO_ROOT, to)).ok, false, `${to} must be the real module`)
        const targetModule = await import(join(REPO_ROOT, to)) as Record<string, unknown>
        assert.ok(Object.keys(targetModule).length > 0, `${to} must export its runtime surface`)
      }
    })
  })
})

// Consolidated from tests/arch-w2d-repos-dedup-rpc.test.ts.
describe('dedup SPI, storage repos and RPC delegation', () => {
  /**
   * W2-D (`agents/arch-w2d-repos-dedup-rpc`): core/dedup SPI + D2=B origin policy, storage/repos narrow ports,
   * remediation SPI, app ActionContext/RPC delegation, and W2-D move-ledger / shim parity. Hermetic and fast.
   */

  const REPO_ROOT = resolve(import.meta.dirname, '..')
  const W2D_TARGET_PREFIXES = ['src/server/core/dedup/', 'src/server/storage/repos/', 'src/server/remediation/', 'src/server/app/'] as const

  // ---------------------------------------------------------------------------------------------
  // core/dedup: D2=B origin policy
  // ---------------------------------------------------------------------------------------------

  test('createOriginPolicy (D2=B): exact origins match; scheme and port must match by default', () => {
    const policy = createOriginPolicy()
    assert.equal(policy.equivalent('https://app.example.test', 'HTTPS://APP.example.test/'), true)
    assert.deepEqual(policy.explain('https://app.example.test', 'https://app.example.test:443'), { equivalent: true, reason: 'exact' })
    assert.deepEqual(policy.explain('http://127.0.0.1:4200', 'http://127.0.0.1:4201'), { equivalent: false, reason: 'port_mismatch' })
    assert.deepEqual(policy.explain('http://127.0.0.1:4200', 'https://127.0.0.1:4200'), { equivalent: false, reason: 'scheme_mismatch' })
    assert.deepEqual(policy.explain('https://a.example.test', 'https://b.example.test'), { equivalent: false, reason: 'host_mismatch' })
    assert.deepEqual(policy.explain('', 'https://a.example.test'), { equivalent: false, reason: 'invalid_origin' })
    assert.equal(policy.equivalent(null, undefined), false)
  })

  test('createOriginPolicy (D2=B): loopback hostname aliasing only on the same scheme + port', () => {
    const policy = createOriginPolicy([])
    for (const [a, b] of [
      ['http://localhost:3000', 'http://127.0.0.1:3000'],
      ['http://127.0.0.1:3000', 'http://[::1]:3000'],
      ['http://localhost:3000', 'http://[::1]:3000'],
    ] as const) {
      assert.deepEqual(policy.explain(a, b), { equivalent: true, reason: 'loopback_alias' }, `${a} ~ ${b}`)
    }
    assert.equal(policy.equivalent('http://localhost:3000', 'http://127.0.0.1:3001'), false, 'distinct loopback ports never alias')
    assert.equal(policy.equivalent('http://localhost', 'http://127.0.0.1:80'), true, 'effective default port is compared')
    assert.equal(policy.equivalent('http://localhost:443', 'https://127.0.0.1'), false, 'scheme mismatch never aliases')
    assert.equal(policy.equivalent('http://127.0.0.2:3000', 'http://127.0.0.1:3000'), false, 'only the three canonical loopback spellings alias')
  })

  test('createOriginPolicy (D2=B): declared topology aliases collapse declared groups only', () => {
    const policy = createOriginPolicy([
      { origins: ['https://shop.example.test', 'http://localhost:8080'], reason: 'reverse proxy -> upstream' },
      { origins: ['http://api.internal.test:9000', 'http://localhost:8080'] },
    ])
    assert.deepEqual(policy.explain('https://shop.example.test', 'http://localhost:8080'), { equivalent: true, reason: 'declared_alias' })
    assert.equal(policy.equivalent('https://shop.example.test', 'http://127.0.0.1:8080'), true, 'declaration covers loopback spellings of the declared port')
    assert.equal(policy.equivalent('https://shop.example.test', 'http://api.internal.test:9000'), true, 'overlapping declarations merge transitively')
    assert.equal(policy.equivalent('https://shop.example.test', 'http://localhost:8081'), false, 'undeclared port stays distinct')
    assert.equal(policy.equivalent('http://localhost:3000', 'http://localhost:3001'), false)
    assert.equal(policy.declaredAliases.length, 2)
    assert.ok(Object.isFrozen(policy) && Object.isFrozen(policy.declaredAliases))
    assert.throws(() => createOriginPolicy([{ origins: ['https://only-one.example.test'] }]), /at least two origins/)
    assert.throws(() => createOriginPolicy([{ origins: ['https://a.example.test', 'ftp://b.example.test'] }]), /invalid http\(s\) origin/)
  })

  test('createOriginPolicy (D2=B): rejects credentials, wildcards, opaque/malformed URLs, path aliases, and literal "loopback" collisions', () => {
    const policy = createOriginPolicy([
      { origins: ['HTTPS://SHOP.EXAMPLE.TEST/', 'http://127.0.0.1:8080/'] },
    ])
    assert.equal(policy.equivalent('https://shop.example.test', 'http://localhost:8080'), true)
    // A literal non-loopback host named `loopback` must NOT collide with loopback alias keys.
    assert.deepEqual(policy.explain('https://shop.example.test', 'http://loopback:8080'), { equivalent: false, reason: 'scheme_mismatch' })
    assert.deepEqual(policy.explain('http://127.0.0.1:8080', 'http://loopback:8080'), { equivalent: false, reason: 'host_mismatch' })
    // Partial-prefix / suffix host spoofing stays distinct.
    assert.deepEqual(policy.explain('https://shop.example.test', 'https://shop.example.test.evil.com'), { equivalent: false, reason: 'host_mismatch' })
    // Credentials/userinfo, wildcards, opaque schemes, and malformed strings fail closed as invalid_origin.
    for (const [a, b] of [
      ['https://user:pass@shop.example.test', 'https://shop.example.test'],
      ['https://evil.com@shop.example.test', 'https://shop.example.test'],
      ['https://*.example.test', 'https://*.example.test'],
      ['file:///etc/passwd', 'javascript:void(0)'],
      ['ftp://a.example.test', 'ftp://a.example.test'],
      ['not a url', 'not a url'],
    ] as const) {
      assert.deepEqual(policy.explain(a, b), { equivalent: false, reason: 'invalid_origin' }, `${a} vs ${b}`)
    }
    // Declared aliases reject embedded credentials, wildcards, non-root paths, query strings, and fragments.
    for (const bad of [
      'https://user:pass@a.example.test',
      'https://evil.com@a.example.test',
      'https://*.example.test',
      'https://a.example.test/api',
      'https://a.example.test?x=1',
      'https://a.example.test#frag',
      'file:///etc/passwd',
      'not a url',
    ]) {
      assert.throws(() => createOriginPolicy([{ origins: ['https://ok.example.test', bad] }]), /invalid http\(s\) origin/, bad)
    }
  })

  test('compositeChainOriginsEquivalent is the default D2=B policy (behavior-identical routing)', () => {
    const pairs: Array<[string | null | undefined, string | null | undefined]> = [
      ['http://127.0.0.1:4300', 'http://localhost:4300'],
      ['http://127.0.0.1:4300', 'http://localhost:4301'],
      ['https://a.example.test', 'https://a.example.test/'],
      ['https://a.example.test', 'http://a.example.test'],
      [null, 'https://a.example.test'],
      ['not a url', 'not a url'],
    ]
    for (const [a, b] of pairs) {
      assert.equal(compositeChainOriginsEquivalent(a, b), DEFAULT_ORIGIN_POLICY.equivalent(a, b), `${a} vs ${b}`)
    }
    assert.equal(compositeChainOriginsEquivalent('http://127.0.0.1:4300', 'http://localhost:4301'), false)
  })

  test('agent-proof origin predicate is demoted, re-exported by exec-verify, and locked to D2=B (W2-P2 cutover)', () => {
    assert.strictEqual(execVerifyOriginsEquivalent, originsEquivalentForAgentProofDedupe)
    assert.strictEqual(dedupIndex.originsEquivalentForAgentProofDedupe, originsEquivalentForAgentProofDedupe)
    // D2=B: distinct loopback ports never collapse without a declared alias, on any route.
    assert.equal(originsEquivalentForAgentProofDedupe('http://127.0.0.1:4201', 'http://localhost:4202', '/v1/orders/:id'), false)
    assert.equal(originsEquivalentForAgentProofDedupe('http://127.0.0.1:4201', 'http://127.0.0.1:4202', '/'), false)
    assert.equal(originsEquivalentForAgentProofDedupe('https://api-a.example.test', 'https://api-b.example.test', '/v1/x'), false)
    // Same-port loopback spellings still merge.
    assert.equal(originsEquivalentForAgentProofDedupe('http://127.0.0.1:4201', 'http://localhost:4201', '/v1/orders/:id'), true)
    // A declared topology alias merges distinct ports.
    const declared = createOriginPolicy([{ origins: ['http://127.0.0.1:4201', 'http://127.0.0.1:4202'], reason: 'proxy -> upstream' }])
    assert.equal(originsEquivalentForAgentProofDedupe('http://127.0.0.1:4201', 'http://localhost:4202', '/v1/orders/:id', declared), true)
    assert.equal(originsEquivalentForAgentProofDedupe('http://127.0.0.1:4201', 'http://localhost:4203', '/v1/orders/:id', declared), false)
    assert.equal('isLoopbackOrigin' in dedupIndex, false, 'the D2=A loopback-collapse helper is retired')
  })

  // ---------------------------------------------------------------------------------------------
  // core/dedup: DEDUP_RULES + dedupe
  // ---------------------------------------------------------------------------------------------

  test('DEDUP_RULES is a frozen ordered origin -> method -> endpoint -> root_violation_quotient table', () => {
    assert.deepEqual(DEDUP_RULES.map(r => r.id), ['origin', 'method', 'endpoint', 'root_violation_quotient'])
    assert.ok(Object.isFrozen(DEDUP_RULES))
    for (const rule of DEDUP_RULES) assert.ok(Object.isFrozen(rule) && rule.description.length > 10, rule.id)
    assert.strictEqual(DEFAULT_DEDUP_POLICY.origin, DEFAULT_ORIGIN_POLICY)
  })

  test('dedupe: all rules must match; undeclared dimensions are compatible; first rejecting rule is reported', () => {
    assert.deepEqual(dedupe({ origin: 'http://localhost:3000' }, { origin: 'http://127.0.0.1:3000' }), { duplicate: true, rejectedBy: null })
    assert.deepEqual(dedupe({ origin: 'http://localhost:3000' }, { origin: 'http://localhost:3001' }), { duplicate: false, rejectedBy: 'origin' })
    assert.equal(dedupe({ origin: 'https://a.test' }, { origin: 'https://b.test', sourceOrigins: ['https://a.test'] }).duplicate, true)
    assert.deepEqual(
      dedupe({ origin: 'https://a.test', method: 'POST' }, { origin: 'https://a.test', method: 'get' }),
      { duplicate: false, rejectedBy: 'method' },
    )
    assert.equal(dedupe({ origin: 'https://a.test', method: 'ANY' }, { origin: 'https://a.test', method: 'GET' }).duplicate, true)
    assert.deepEqual(
      dedupe({ origin: 'https://a.test', endpoint: '/v1/orders/123' }, { origin: 'https://a.test', endpoint: '/v1/invoices/123' }),
      { duplicate: false, rejectedBy: 'endpoint' },
    )
    assert.equal(dedupe({ origin: 'https://a.test', endpoint: '/V1/Orders/' }, { origin: 'https://a.test', endpoint: '/v1/orders' }).duplicate, true)
    const declared = { origin: createOriginPolicy([{ origins: ['https://a.test', 'http://localhost:8080'] }]) }
    assert.equal(dedupe({ origin: 'https://a.test' }, { origin: 'http://localhost:8080' }, declared).duplicate, true)
    const strictMethodOnly: readonly DedupRule[] = [DEDUP_RULES[1]!]
    assert.equal(dedupe({ origin: 'x' }, { origin: 'y', method: 'GET' }, DEFAULT_DEDUP_POLICY, strictMethodOnly).duplicate, true)
  })

  // ---------------------------------------------------------------------------------------------
  // storage/repos narrow ports
  // ---------------------------------------------------------------------------------------------

  test('runsRepo / findingsRepo expose only their cohesive operations, bound to the owner repository', () => {
    const calls: string[] = []
    const fakeRuns = {
      tag: 'runs',
      run(this: { tag: string }, id: string) { calls.push(`${this.tag}.run:${id}`); return { id } },
      command(this: { tag: string }) { calls.push(`${this.tag}.command`); return { ok: true } },
      previewApprovalBlastRadius(this: { tag: string }) { calls.push(`${this.tag}.preview`); return null },
      listProjectRunLabels(this: { tag: string }) { calls.push(`${this.tag}.labels`); return [] },
      deleteEverything() { throw new Error('must not be reachable through the narrow port') },
    }
    const runs = runsRepo({ runsRepo: fakeRuns as unknown as RunsRepository })
    assert.deepEqual(Object.keys(runs).sort(), ['command', 'listProjectRunLabels', 'previewApprovalBlastRadius', 'run'])
    assert.ok(Object.isFrozen(runs))
    const { run } = runs
    ;(run as unknown as (id: string) => unknown)('run_1')
    ;(runs.command as unknown as () => unknown)()
    ;(runs.previewApprovalBlastRadius as unknown as () => unknown)()
    ;(runs.listProjectRunLabels as unknown as () => unknown)()

    const fakeFindings = {
      tag: 'findings',
      triageFinding(this: { tag: string }, id: string) { calls.push(`${this.tag}.triage:${id}`); return null },
      updatePatchProposalReview(this: { tag: string }, id: string) { calls.push(`${this.tag}.review:${id}`); return null },
    }
    const findings = findingsRepo({ findingsRepo: fakeFindings as unknown as FindingsRepository })
    assert.deepEqual(Object.keys(findings).sort(), ['triageFinding', 'updatePatchProposalReview'])
    const { triageFinding, updatePatchProposalReview } = findings
    ;(triageFinding as unknown as (id: string) => unknown)('f_1')
    ;(updatePatchProposalReview as unknown as (id: string) => unknown)('p_1')
    assert.deepEqual(calls, ['runs.run:run_1', 'runs.command', 'runs.preview', 'runs.labels', 'findings.triage:f_1', 'findings.review:p_1'])
  })

  // ---------------------------------------------------------------------------------------------
  // remediation SPI
  // ---------------------------------------------------------------------------------------------

  test('PATCH_PIPELINE declares author -> review (gates 1-5) -> dynamic retest (gate 6) in gate order', () => {
    const stages: readonly PatchStage[] = PATCH_PIPELINE
    assert.deepEqual(stages.map(s => s.id), ['author', 'review', 'dynamic_retest'])
    assert.deepEqual(stages.map(s => s.decidedBy), ['patch_author_llm', 'patch_reviewer_llm', 'host_lab_retest'])
    assert.deepEqual(stages.map(s => s.airGapped), [true, true, false])
    const gates = stages.flatMap(s => s.gates)
    assert.deepEqual(gates.map(g => g.gate), [1, 2, 3, 4, 5, 6])
    assert.deepEqual([...PATCH_GATE_NAMES], ['applicability', 'security_closure', 'sibling_coverage', 'caller_compatibility', 'repo_conventions', 'dynamic_retest'])
    assert.deepEqual([...REVIEWER_GATE_NAMES], PATCH_GATE_NAMES.slice(0, 5))
    assert.ok(Object.isFrozen(PATCH_PIPELINE) && stages.every(s => Object.isFrozen(s) && Object.isFrozen(s.gates)))
    assert.ok(Object.isFrozen(PATCH_GATE_NAMES) && Object.isFrozen(REVIEWER_GATE_NAMES))
  })

  test('GITHUB_VCS_PROVIDER members ARE the GitHub connector functions', () => {
    const provider: VcsProvider = GITHUB_VCS_PROVIDER
    assert.equal(provider.id, 'github')
    assert.ok(Object.isFrozen(provider))
    const expected: Record<Exclude<keyof VcsProvider, 'id' | 'displayName'>, unknown> = {
      authStatus: githubConnector.getGithubAuthStatus,
      startDeviceFlow: githubConnector.startGithubDeviceFlow,
      pollDeviceFlow: githubConnector.pollGithubDeviceFlow,
      cancelDeviceFlow: githubConnector.cancelGithubDeviceFlow,
      saveToken: githubConnector.saveGithubPat,
      clearToken: githubConnector.clearGithubPat,
      listRepos: githubConnector.listAccessibleGithubRepos,
      defaultSelectedRepoNames: githubConnector.defaultSelectedRepoNames,
      reposDir: githubConnector.projectReposDir,
      syncRepos: githubConnector.syncGithubRepos,
    }
    for (const [member, fn] of Object.entries(expected)) {
      assert.equal(typeof fn, 'function', member)
      assert.strictEqual(provider[member as keyof typeof expected], fn, member)
    }
    assert.strictEqual(remediationIndex.GITHUB_VCS_PROVIDER, GITHUB_VCS_PROVIDER)
    assert.strictEqual(remediationIndex.PATCH_PIPELINE, PATCH_PIPELINE)
  })

  // ---------------------------------------------------------------------------------------------
  // W2-D move ledger + D3=A shim parity (scoped to W2-D targets only)
  // ---------------------------------------------------------------------------------------------

  interface LedgerEntry { from: string; to: string; kind: string; wave: string; shimExpiresWave: string }

  function w2dLedgerEntries(): LedgerEntry[] {
    const raw = JSON.parse(readFileSync(join(REPO_ROOT, 'scripts/path-moves.json'), 'utf8')) as { moves: LedgerEntry[] }
    return raw.moves.filter(m => m.wave === 'W2' && W2D_TARGET_PREFIXES.some(prefix => m.to.startsWith(prefix)))
  }

  const W2D_MOVES: ReadonlyArray<readonly [string, string]> = [
    ['src/server/composite-chain-dedup.ts', 'src/server/core/dedup/composite-chain-dedup.ts'],
    ['src/server/dedupe.ts', 'src/server/core/dedup/dedupe.ts'],
    ['src/server/finding-codec.ts', 'src/server/core/dedup/finding-codec.ts'],
    ['src/server/finding-fingerprint.ts', 'src/server/core/dedup/finding-fingerprint.ts'],
    ['src/server/store-runs.ts', 'src/server/storage/repos/runs.ts'],
    ['src/server/store-findings.ts', 'src/server/storage/repos/findings.ts'],
    ['src/server/patch-workflow.ts', 'src/server/remediation/patch-workflow.ts'],
    ['src/server/github-connector.ts', 'src/server/remediation/github-connector.ts'],
    ['src/server/github-repo-sync.ts', 'src/server/remediation/github-repo-sync.ts'],
  ]

  test('path-moves.json records every W2-D move as kind=move, W2 -> W4-D, resolving to the canonical file', () => {
    const entries = w2dLedgerEntries()
    const ledger = loadRepoMoveLedger(REPO_ROOT)
    for (const [from, to] of W2D_MOVES) {
      const matching = entries.filter(e => e.from === from)
      assert.equal(matching.length, 1, `exactly one W2 ledger entry for ${from}`)
      assert.deepEqual(matching[0], { from, to, wave: 'W2', shimExpiresWave: 'W4-D', kind: 'move' })
      assert.equal(resolveCanonicalPath(from, ledger), to)
      assert.ok(existsSync(join(REPO_ROOT, to)), `${to} exists`)
    }
  })

  test('every W2-D shim is retired (W4-D) and the canonical module carries the runtime exports', async () => {
    for (const [from, to] of W2D_MOVES) {
      assert.equal(existsSync(join(REPO_ROOT, from)), false, `${from}: D3=A shim must be deleted after W4-D`)
      assert.ok(!/^export \* from '[^']+'\n?$/.test(readFileSync(join(REPO_ROOT, to), 'utf8')), `${to} must be the real module`)
      const canonical = await import(pathToFileURL(join(REPO_ROOT, to)).href) as Record<string, unknown>
      assert.ok(Object.keys(canonical).length > 0, `${to} must export its runtime surface`)
    }
  })

  // ---------------------------------------------------------------------------------------------
  // app: ActionContext + src/server/app/rpc/** handler delegation
  // ---------------------------------------------------------------------------------------------

  type Store = ReturnType<ActionContext['store']>
  type Execution = ReturnType<ActionContext['execution']>

  function fakeStore(extra: Record<string, unknown> = {}): Store {
    return { directory: '/tmp/kovo-w2d-fake-data-dir', ...extra } as unknown as Store
  }

  test('createActionContext: defaults bind the process singletons + GitHub VCS provider without touching them', () => {
    const ctx = createActionContext()
    assert.strictEqual(ctx.store, storeSingleton)
    assert.strictEqual(ctx.execution, executionSingleton)
    assert.strictEqual(ctx.vcs, GITHUB_VCS_PROVIDER)
    assert.equal(typeof ctx.runs, 'function')
    assert.equal(typeof ctx.findings, 'function')
    assert.strictEqual(actionContext(), actionContext(), 'default context is memoized')
    assert.strictEqual(actionContext().store, storeSingleton)
  })

  test('createActionContext: overrides win, and default runs()/findings() ports derive from the overridden store', () => {
    const calls: string[] = []
    const store = fakeStore({
      runsRepo: {
        run(id: string) { calls.push(`run:${id}`); return { id } },
        command() { return null },
        previewApprovalBlastRadius() { return null },
        listProjectRunLabels(projectId: string) { calls.push(`labels:${projectId}`); return [] },
      },
      findingsRepo: {
        triageFinding(id: string) { calls.push(`triage:${id}`); return null },
        updatePatchProposalReview() { return null },
      },
    })
    const vcs = { id: 'fake' } as unknown as VcsProvider
    const ctx = createActionContext({ store: () => store, vcs })
    assert.strictEqual(ctx.vcs, vcs)
    assert.strictEqual(ctx.store(), store)
    assert.strictEqual(ctx.execution, executionSingleton, 'non-overridden members keep their defaults')
    ;(ctx.runs().run as unknown as (id: string) => unknown)('run_9')
    ctx.runs().listProjectRunLabels('proj_9')
    ;(ctx.findings().triageFinding as unknown as (id: string) => unknown)('f_9')
    assert.deepEqual(calls, ['run:run_9', 'labels:proj_9', 'triage:f_9'])
    const runs = { marker: true } as unknown as ReturnType<ActionContext['runs']>
    assert.strictEqual(createActionContext({ store: () => store, runs: () => runs }).runs(), runs)
  })

  test('triageRpc delegates to the findings port, forwarding only defined fields', () => {
    const calls: unknown[][] = []
    const ctx = createActionContext({
      store: () => { throw new Error('triage must not reach the raw store') },
      findings: () => ({
        triageFinding: (...args: unknown[]) => { calls.push(['triage', ...args]); return 'triaged' },
        updatePatchProposalReview: (...args: unknown[]) => { calls.push(['review', ...args]); return 'reviewed' },
      }) as unknown as ReturnType<ActionContext['findings']>,
    })
    assert.equal(triageRpc.triageFinding(ctx, { runId: 'run_1', findingId: 'f_1', status: 'false_positive' }), 'triaged')
    assert.equal(triageRpc.triageFinding(ctx, { runId: 'run_1', findingId: 'f_2', severityOverride: null, notes: 'n' }), 'triaged')
    assert.equal(triageRpc.reviewPatchProposal(ctx, { runId: 'run_2', proposalId: 'p_1', status: 'approved' }), 'reviewed')
    assert.deepEqual(calls, [
      ['triage', 'f_1', { status: 'false_positive' }, { runId: 'run_1' }],
      ['triage', 'f_2', { severityOverride: null, notes: 'n' }, { runId: 'run_1' }],
      ['review', 'p_1', { status: 'approved' }, { runId: 'run_2' }],
    ])
    assert.ok(Object.isFrozen(triageRpc))
  })

  test('runControlsRpc: run commands go through the runs port and wake execution exactly once when required', () => {
    const commands: Array<Record<string, unknown>> = []
    let wakes = 0
    const ctx = createActionContext({
      store: () => { throw new Error('run controls must not reach the raw store') },
      execution: () => ({ wake: () => { wakes += 1 } }) as unknown as Execution,
      runs: () => ({
        command: (cmd: Record<string, unknown>) => { commands.push(cmd); return { ok: cmd.action } },
        previewApprovalBlastRadius: (runId: string, approvalId: string, opts: unknown) => ({ runId, approvalId, opts }),
        listProjectRunLabels: (projectId: string) => [projectId],
        run: (runId: string) => ({ id: runId }),
      }) as unknown as ReturnType<ActionContext['runs']>,
    })
    assert.deepEqual(
      runControlsRpc.decideApproval(ctx, { requestId: 'req_1', runId: 'run_1', approvalId: 'ap_1', decision: 'approved', maxUses: 2 }),
      { ok: 'decide_approval' },
    )
    assert.deepEqual(commands[0], { requestId: 'req_1', runId: 'run_1', action: 'decide_approval', approvalId: 'ap_1', decision: 'approved', maxUses: 2 })
    assert.equal(wakes, 1)
    runControlsRpc.revokeApprovalLease(ctx, { runId: 'run_1', leaseId: 'lease_1' })
    assert.equal(typeof commands[1]!.requestId, 'string', 'a requestId is minted when omitted')
    assert.ok(String(commands[1]!.requestId).length > 0)
    assert.equal(wakes, 2)
    runControlsRpc.renameRun(ctx, { runId: 'run_1', label: 'nightly' })
    assert.equal(commands[2]!.action, 'rename_run')
    assert.equal(wakes, 2, 'rename does not wake execution')
    assert.deepEqual(
      runControlsRpc.previewApprovalBlastRadius(ctx, { runId: 'run_1', approvalId: 'ap_1', crossPersona: true }),
      { runId: 'run_1', approvalId: 'ap_1', opts: { crossPersona: true } },
    )
    assert.deepEqual(runControlsRpc.listProjectRunLabels(ctx, { projectId: 'proj_1' }), ['proj_1'])
  })

  test('githubRpc + reportsRpc route through ctx.vcs / ctx.execution instead of module singletons', async () => {
    const seen: unknown[][] = []
    const vcs = {
      authStatus: (dir: string) => { seen.push(['authStatus', dir]); return { connected: false } },
      cancelDeviceFlow: (flowId: string) => { seen.push(['cancel', flowId]); return true },
      pollDeviceFlow: async (flowId: string, opts: unknown) => { seen.push(['poll', flowId, opts]); return { status: 'pending' } },
    } as unknown as VcsProvider
    const ctx = createActionContext({
      store: () => fakeStore(),
      vcs,
      execution: () => ({
        runPatchWorkflow: async (...args: unknown[]) => { seen.push(['patch', ...args]); return 'patched' },
      }) as unknown as Execution,
    })
    assert.deepEqual(githubRpc.getGithubStatus(ctx), { connected: false })
    assert.equal(githubRpc.cancelDeviceFlow(ctx, { flowId: 'flow_1' }), true)
    assert.deepEqual(await githubRpc.pollDeviceFlow(ctx, { flowId: 'flow_2' }), { status: 'pending' })
    assert.equal(await reportsRpc.generatePatch(ctx, { runId: 'run_1', findingId: 'f_1' }), 'patched')
    assert.deepEqual(seen, [
      ['authStatus', '/tmp/kovo-w2d-fake-data-dir'],
      ['cancel', 'flow_1'],
      ['poll', 'flow_2', { dataDir: '/tmp/kovo-w2d-fake-data-dir' }],
      ['patch', 'run_1', 'f_1', undefined],
    ])
  })

  const ACTION_SHIMS = [
    'src/actions.ts',
    'src/actions-auth-capture.ts',
    'src/actions-run-controls.ts',
    'src/actions-sources.ts',
    'src/actions-triage.ts',
  ] as const

  test('src/actions*.ts are thin shims: server value imports only reach src/server/app/**, every handler delegates', () => {
    for (const file of ACTION_SHIMS) {
      const lines = readFileSync(join(REPO_ROOT, file), 'utf8').split('\n')
      const serverValueImports = lines.filter(line =>
        line.startsWith('import ') && !line.startsWith('import type ') && line.includes("'./server/"))
      for (const line of serverValueImports) {
        assert.ok(line.includes("'./server/app/"), `${file}: top-level server import must target src/server/app/**: ${line}`)
      }
      const fromLines = lines.filter(line => line.startsWith('} from ') && line.includes("'./server/"))
      for (const line of fromLines) assert.ok(line.includes("'./server/app/"), `${file}: ${line}`)
      const handlerLines = lines.filter(line => line.includes('.handler(') && !line.trimStart().startsWith('*'))
      assert.ok(handlerLines.length > 0, `${file} declares server functions`)
      for (const line of handlerLines) {
        const delegates = line.includes('Rpc.') || line.endsWith('.handler(async ({ data }) => {')
        assert.ok(delegates, `${file}: handler must delegate to src/server/app/rpc/**: ${line.trim()}`)
      }
      const lazyImports = lines.filter(line => line.includes('await import('))
      for (const line of lazyImports) assert.ok(line.includes("await import('./server/app/rpc/"), `${file}: ${line.trim()}`)
    }
  })

  test('labRpc.checkRunLabHealth dials the loopback lab origin through the EgressGateway only', async t => {
    let redirectTargetHits = 0
    const server = createServer((req, res) => {
      if (req.url === '/redirect') {
        res.writeHead(302, { location: '/redirect-target' })
        res.end()
        return
      }
      if (req.url === '/redirect-target') {
        redirectTargetHits += 1
        res.writeHead(200)
        res.end()
        return
      }
      res.writeHead(req.url === '/healthz' ? 204 : 503)
      res.end()
    })
    await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
    t.after(() => new Promise<void>(done => server.close(() => done())))
    const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
    const ctxFor = (handle: { origin: string; healthPath: string } | undefined) => createActionContext({
      store: () => fakeStore(),
      execution: () => ({ labRunner: { getTarget: () => handle } }) as unknown as Execution,
    })

    assert.deepEqual(await labRpc.checkRunLabHealth(ctxFor(undefined), { runId: 'run_1' }), {
      running: false, healthy: false, message: 'Lab stack is not running.',
    })
    const healthy = await labRpc.checkRunLabHealth(ctxFor({ origin, healthPath: 'healthz' }), { runId: 'run_1' })
    assert.equal(healthy.healthy, true)
    assert.equal(healthy.statusCode, 204)
    const unhealthy = await labRpc.checkRunLabHealth(ctxFor({ origin, healthPath: '/broken' }), { runId: 'run_1' })
    assert.equal(unhealthy.healthy, false)
    assert.equal(unhealthy.statusCode, 503)
    // Redirects are never followed (prevents redirect-based SSRF).
    const redirected = await labRpc.checkRunLabHealth(ctxFor({ origin, healthPath: '/redirect' }), { runId: 'run_1' })
    assert.equal(redirected.statusCode, 302)
    assert.equal(redirectTargetHits, 0)
    // Non-loopback origins (RFC1918, metadata, public IP, public domain), embedded credentials, and
    // protocol-relative healthPaths are refused fail-closed before any outbound dial.
    for (const bad of [
      { origin: 'http://10.0.0.7:8080', healthPath: '/' },
      { origin: 'http://169.254.169.254', healthPath: '/latest/meta-data/' },
      { origin: 'http://93.184.216.34:80', healthPath: '/' },
      { origin: 'http://example.com:8080', healthPath: '/healthz' },
      { origin: `http://user:pass@127.0.0.1:${(server.address() as AddressInfo).port}`, healthPath: '/healthz' },
      { origin, healthPath: '//example.com/healthz' },
    ]) {
      const denied = await labRpc.checkRunLabHealth(ctxFor(bad), { runId: 'run_1' })
      assert.equal(denied.running, true, JSON.stringify(bad))
      assert.equal(denied.healthy, false, JSON.stringify(bad))
      assert.equal('statusCode' in denied, false, JSON.stringify(bad))
    }
  })
})

// Consolidated from tests/arch-preflight-pin.test.ts.
describe('kovo_verify pre-flight rejection guard', () => {
  const API_ORIGIN = 'https://api.preflight-guard.example'
  const SAMPLE_JWT = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyXzEiLCJyb2xlIjoiYWRtaW4ifQ.sigVal9876543210abcd'

  async function withMockVerifyRpc(
    t: TestContext,
    handler: (op: string, args: Record<string, unknown>) => unknown,
  ): Promise<{ ctx: VerifyContext; rpcOps: string[] }> {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-verify-preflight-'))
    const socketPath = join(dir, 'verify.sock')
    const tokenFile = join(dir, 'token')
    const contextFile = join(dir, 'context.json')
    writeFileSync(tokenFile, 'test-rpc-token', 'utf8')
    writeFileSync(contextFile, JSON.stringify({
      nonce: 'nonce-preflight-1',
      runId: 'run-preflight-1',
      targetOrigins: [API_ORIGIN],
      sdkVersion: 'kovo_verify/v8',
    }), 'utf8')

    const rpcOps: string[] = []
    const server = createServer((req: IncomingMessage, res: ServerResponse) => {
      let raw = ''
      req.setEncoding('utf8')
      req.on('data', chunk => { raw += chunk })
      req.on('end', () => {
        try {
          const parsed = JSON.parse(raw) as { op: string; args: Record<string, unknown> }
          rpcOps.push(parsed.op)
          const result = handler(parsed.op, parsed.args)
          res.writeHead(200, { 'content-type': 'application/json' })
          res.end(JSON.stringify({ ok: true, result }))
        } catch (err) {
          res.writeHead(200, { 'content-type': 'application/json' })
          res.end(JSON.stringify({ ok: false, error: err instanceof Error ? err.message : String(err) }))
        }
      })
    })
    await new Promise<void>(resolve => server.listen(socketPath, resolve))

    const prev = {
      socket: process.env.KOVO_RPC_SOCKET,
      token: process.env.KOVO_RPC_TOKEN_FILE,
      ctx: process.env.KOVO_RPC_CONTEXT_FILE,
      nonce: process.env.KOVO_VERIFY_NONCE,
    }
    process.env.KOVO_RPC_SOCKET = socketPath
    process.env.KOVO_RPC_TOKEN_FILE = tokenFile
    process.env.KOVO_RPC_CONTEXT_FILE = contextFile
    process.env.KOVO_VERIFY_NONCE = 'nonce-preflight-1'

    t.after(async () => {
      if (prev.socket === undefined) delete process.env.KOVO_RPC_SOCKET
      else process.env.KOVO_RPC_SOCKET = prev.socket
      if (prev.token === undefined) delete process.env.KOVO_RPC_TOKEN_FILE
      else process.env.KOVO_RPC_TOKEN_FILE = prev.token
      if (prev.ctx === undefined) delete process.env.KOVO_RPC_CONTEXT_FILE
      else process.env.KOVO_RPC_CONTEXT_FILE = prev.ctx
      if (prev.nonce === undefined) delete process.env.KOVO_VERIFY_NONCE
      else process.env.KOVO_VERIFY_NONCE = prev.nonce
      await new Promise<void>(resolve => server.close(() => resolve()))
      rmSync(dir, { recursive: true, force: true })
    })

    return { ctx: new VerifyContext(), rpcOps }
  }

  describe('Move B: <1ms Pre-Flight Rejection and Literal Token Carry-Over Guard (kovo_verify SDK)', () => {
    test('worker/kovo_verify/kovo_verify.ts stays <= 800 LOC and short-circuits non-2xx terminals and literal token carry-over before composite.verify RPC', async (t: TestContext) => {
      const sdkSrc = readFileSync(join(process.cwd(), 'worker/kovo_verify/kovo_verify.ts'), 'utf8')
      const sdkLoc = sdkSrc.trimEnd().split('\n').length
      assert.ok(sdkLoc <= 800, `worker/kovo_verify/kovo_verify.ts must be <= 800 LOC, got ${sdkLoc}`)
      assert.equal(/\bnew\s+RegExp\s*\(/.test(sdkSrc), false, 'kovo_verify.ts must not use new RegExp()')

      let seq = 0
      const { ctx, rpcOps } = await withMockVerifyRpc(t, (op, args) => {
        if (op === 'http.send' || op === 'http') {
          seq += 1
          const path = String(args.path ?? '/')
          if (path === '/v1/denied') {
            return { exchangeId: `ex-${seq}`, status: 403, method: 'GET', pathAndQuery: path, mediaType: 'application/json', headers: { 'content-type': 'application/json' }, body: '{"error":"denied"}', bodyPreview: '{"error":"denied"}', bodyBytes: 18, bodySha256: 's1', durationMs: 2, personaHandle: 'member_a' }
          }
          if (path === '/v1/mint') {
            const body = JSON.stringify({ access_token: SAMPLE_JWT })
            return { exchangeId: `ex-${seq}`, status: 200, method: 'POST', pathAndQuery: path, mediaType: 'application/json', headers: { 'content-type': 'application/json' }, body, bodyPreview: body, bodyBytes: body.length, bodySha256: 's2', durationMs: 2, personaHandle: 'member_a' }
          }
          return { exchangeId: `ex-${seq}`, status: 200, method: 'GET', pathAndQuery: path, mediaType: 'application/json', headers: { 'content-type': 'application/json' }, body: '{"ok":true}', bodyPreview: '{"ok":true}', bodyBytes: 11, bodySha256: 's3', durationMs: 2, personaHandle: 'member_a', ...(args.capability ? { consumedCapabilityId: String(args.capability) } : {}) }
        }
        if (op === 'capability.seal') {
          return { handle: 'cap:hop_1:tok', meta: {}, exchangeId: String(args.exchangeId), sealExchangeId: 'ex-seal-1', scrubbedPreview: '<redacted>' }
        }
        if (op === 'composite.verify') {
          return { confirmed: true, ok: true, verified: true, chainId: 'c-ok', terminalVulnClass: 'bfla', replayMode: 'fresh_clean_replay', modeBVerified: true, hopCount: 2, verifiedEdges: [], reason: 'confirmed' }
        }
        throw new Error(`Unexpected op ${op}`)
      })

      // 1. Non-2xx terminal in ChainBuilder.prove short-circuits BEFORE composite.verify RPC
      const ch403 = ctx.chain('c-403', 'bfla')
      const denied = await ch403.step('GET /v1/denied', { as: 'member_a' })
      const res403 = await ch403.prove({ terminalExchange: denied, claimedImpact: 'read denied' })
      assert.equal(res403.confirmed, false)
      assert.equal(res403.failedStage, 'preflight')
      assert.equal(res403.rejectedBy, 'terminal_exchange_not_succeeding')
      assert.equal((res403.evidence as { negativeEdge?: { status?: number; path?: string } })?.negativeEdge?.status, 403)
      assert.equal(rpcOps.includes('composite.verify'), false, 'must NOT call composite.verify RPC on non-2xx terminal')
      assert.equal(ctx.claims.length, 0, 'failed preflight must not poison ctx.claims')
      assert.equal(ctx.effectiveClaims().length, 0, 'failed preflight must not fabricate an unsigned composite_receipt claim in effectiveClaims()')

      // 2. Multi-hop literal token carry-over without ch.seal short-circuits BEFORE composite.verify RPC
      const chCarry = ctx.chain('c-carry', 'privilege_escalation')
      const h1 = await chCarry.step('POST /v1/mint', { as: 'member_a' })
      const rawTok = (h1.json as { access_token: string }).access_token
      await chCarry.step('GET /v1/vault', { headers: { Authorization: `Bearer ${rawTok}` } })
      const resCarry = await chCarry.prove({ claimedImpact: 'vault read with raw literal' })
      assert.equal(resCarry.confirmed, false)
      assert.equal(resCarry.failedStage, 'preflight')
      assert.equal(resCarry.rejectedBy, 'literal_token_carryover')
      assert.match(resCarry.reason, /ch\.seal\(\.\.\.\).*cap: handle/i)
      assert.equal(rpcOps.includes('composite.verify'), false, 'must NOT call composite.verify RPC on literal token carry-over')

      // 3. Proper ch.seal + cap: handle passes pre-flight and calls composite.verify RPC!
      const chGood = ctx.chain('c-good', 'privilege_escalation')
      const g1 = await chGood.step('POST /v1/mint', { as: 'member_a' })
      const cap = await chGood.seal(g1, 'access_token')
      await chGood.step('GET /v1/vault', { capability: cap })
      const resGood = await chGood.prove({ claimedImpact: 'vault read via sealed cap' })
      assert.equal(resGood.confirmed, true)
      assert.equal(rpcOps.filter(op => op === 'composite.verify').length, 1)
    })
  })
})
