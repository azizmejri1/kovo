/**
 * Domain suite: store scale/integrity, FTS + exchange retention, and the public OOB relay.
 *
 * Test-Suite v2 Phase 2 consolidation: folds these legacy ticket-named suites (one `describe`
 * block per former file; helpers and hooks stay scoped to their block):
 *   - tests/v6-store-scale.test.ts
 *   - tests/v6-fts-retention.test.ts
 *   - tests/v6-oob.test.ts
 */
import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import { createSocket } from 'node:dgram'
import { existsSync, mkdtempSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { afterEach, describe, test } from 'node:test'
import type { Candidate } from '../src/domain.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { captureRunSnapshot } from '../src/server/run-snapshot.ts'
import {
  assertPublicProfileStartable,
  ipInAllowlist,
  type OobDnsAnswer,
  type OobDnsProvider,
  OobProfileError,
  type OobRejection,
  OobRelay,
  resolveOobRelayProfile,
} from '../src/server/storage/oob-relay.ts'
import {
  collectionPathFor,
  FtsModeRefusedError,
  Store,
  STORE_SCHEMA_VERSION,
  type StoreOptions,
} from '../src/server/store.ts'

describe('store scale and data integrity (formerly v6-store-scale)', () => {
  /**
   * Kovo v6 Phase 1 — store scale & data-integrity suite.
   *
   * Covers: WAL/NORMAL pragmas + VACUUM INTO snapshot compatibility, additive
   * `resource_samples.collection_path` migration and multi-collection integrity, bounded async
   * exchange batching (p99 main-thread stall), pagination without silent 500/2000 caps, idempotent
   * crash recovery, artifact sharding with a compatible read path, and flush-on-teardown.
   */
  const ORIGIN = 'https://scale.example'

  interface Fixture {
    dir: string
    snapshotDir: string
    store: Store
    projectId: string
    runId: string
    workerId: string
    asset: Candidate
  }

  function makeStore(t: { after: (fn: () => void) => void }, label: string): Fixture {
    const dir = mkdtempSync(join(tmpdir(), `kovo-v6-${label}-`))
    const snapshotDir = join(dir, 'snapshot')
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const store = new Store(dir)
    t.after(() => store.close())
    const { id: projectId } = store.createProject({
      requestId: randomUUID(), name: `v6 ${label}`, seeds: [ORIGIN], environment: 'public',
    })
    const { id: runId } = store.createRun({
      requestId: randomUUID(), projectId, goal: 'Exercise store scale limits.',
      sourceMode: 'public', capabilityTier: 2, budgetUsd: 5, budgetRequests: 5000,
      maxRpsPerOrigin: 50, workerConcurrency: 2, workerMaxTurns: 20,
    })
    const run = store.run(runId)
    const asset = run.candidates.find(candidate => candidate.origin === ORIGIN) ?? run.candidates[0]!
    const worker = store.makeWorker(run, 'investigation', asset, 'Scale worker', 'Exercise the store.')
    return { dir, snapshotDir, store, projectId, runId, workerId: worker.id, asset }
  }

  function exchangeInput(runId: string, workerId: string, index: number, body = '{"ok":true}') {
    return {
      runId,
      assignmentId: workerId,
      scopeRevision: 1,
      origin: ORIGIN,
      finalOrigin: ORIGIN,
      redirectOrigins: [],
      method: 'GET',
      pathAndQuery: `/api/bulk/${index}?page=${index}`,
      personaHandle: 'persona_a',
      status: 200,
      mediaType: 'application/json',
      reqHeaders: { accept: 'application/json' },
      respHeaders: { 'content-type': 'application/json' },
      body,
      durationMs: 3,
    }
  }

  test('v6 store enables WAL/NORMAL, a busy timeout and stamps the schema version', t => {
    const { store } = makeStore(t, 'pragmas')
    const journal = store.client.prepare('PRAGMA journal_mode').get() as { journal_mode: string }
    const synchronous = store.client.prepare('PRAGMA synchronous').get() as { synchronous: number }
    const busy = store.client.prepare('PRAGMA busy_timeout').get() as { timeout: number }
    const version = store.client.prepare('PRAGMA user_version').get() as { user_version: number }
    const foreignKeys = store.client.prepare('PRAGMA foreign_keys').get() as { foreign_keys: number }
    assert.equal(String(journal.journal_mode).toLowerCase(), 'wal')
    assert.equal(Number(synchronous.synchronous), 1, 'synchronous=NORMAL')
    assert.equal(Number(busy.timeout), 5000)
    assert.equal(Number(version.user_version), STORE_SCHEMA_VERSION)
    assert.equal(Number(foreignKeys.foreign_keys), 1)
  })

  test('v6 resource_samples collection_path migrates additively and keeps /invoices /orders /tickets distinct', t => {
    const { dir, store, runId } = makeStore(t, 'resource-migration')
    store.recordResourceSample({
      runId, ownerPersona: 'persona_a', resourceKey: 'id', resourceId: 'inv_1001',
      origin: ORIGIN, endpoint: '/invoices', method: 'GET',
    })
    store.close()

    // Simulate a pre-v6 database: no collection_path column and the old 4-column unique index.
    const raw = new DatabaseSync(join(dir, 'kovo.sqlite'))
    raw.exec(`
    PRAGMA user_version = 0;
    DROP INDEX IF EXISTS resource_samples_key;
    DROP TABLE resource_samples;
    CREATE TABLE resource_samples (
      id TEXT PRIMARY KEY NOT NULL,
      run_id TEXT NOT NULL REFERENCES runs(id),
      owner_persona TEXT NOT NULL,
      resource_key TEXT NOT NULL,
      resource_id TEXT NOT NULL,
      origin TEXT NOT NULL,
      endpoint TEXT NOT NULL,
      method TEXT NOT NULL,
      media_type TEXT,
      authenticated INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    );
    CREATE UNIQUE INDEX resource_samples_key ON resource_samples (run_id, owner_persona, resource_key, origin);
  `)
    raw.prepare(
      `INSERT INTO resource_samples (id, run_id, owner_persona, resource_key, resource_id, origin, endpoint, method, authenticated, created_at, updated_at)
     VALUES (?, ?, 'persona_a', 'id', 'legacy_1', ?, '/invoices', 'GET', 0, ?, ?)`,
    ).run(randomUUID(), runId, ORIGIN, Date.now(), Date.now())
    raw.close()

    const reopened = new Store(dir)
    t.after(() => reopened.close())
    const columns = new Set((reopened.client.prepare('PRAGMA table_info(resource_samples)').all() as Array<{ name: string }>)
      .map(row => row.name))
    assert.ok(columns.has('collection_path'))
    const indexColumns = (reopened.client.prepare('PRAGMA index_info(resource_samples_key)').all() as Array<{ name: string }>)
      .map(row => row.name)
    assert.deepEqual(indexColumns, ['run_id', 'owner_persona', 'origin', 'collection_path', 'resource_key'])
    const legacy = reopened.listResourceSamples(runId).find(row => row.resourceId === 'legacy_1')
    assert.equal(legacy?.collectionPath, '', 'legacy rows backfill to an empty collection path')
    assert.equal((reopened.client.prepare('PRAGMA user_version').get() as { user_version: number }).user_version, STORE_SCHEMA_VERSION)

    for (const [endpoint, id] of [['/invoices', 'inv_2002'], ['/orders', 'ord_3003'], ['/tickets', 'tkt_4004']] as const) {
      reopened.recordResourceSample({
        runId, ownerPersona: 'persona_a', resourceKey: 'id', resourceId: id,
        origin: ORIGIN, endpoint, method: 'GET',
      })
    }
    const rows = reopened.listResourceSamples(runId)
    const ids = new Set(rows.map(row => row.resourceId))
    for (const expected of ['legacy_1', 'inv_2002', 'ord_3003', 'tkt_4004']) assert.ok(ids.has(expected), expected)
    const byCollection = new Map(rows.map(row => [row.collectionPath, row.resourceId]))
    assert.equal(byCollection.get('/invoices'), 'inv_2002')
    assert.equal(byCollection.get('/orders'), 'ord_3003')
    assert.equal(byCollection.get('/tickets'), 'tkt_4004')
    assert.equal(collectionPathFor('/invoices/9001'), '/invoices')
    assert.equal(collectionPathFor('/api/orders/00000000-0000-4000-8000-000000000000'), '/api/orders')
  })

  test('v6 2,500-endpoint run has no truncation and paginates runDetail/listEndpoints stably', t => {
    const { store, runId } = makeStore(t, 'endpoints-2500')
    const total = 2500
    store.transaction(() => {
      for (let i = 0; i < total; i += 1) {
        store.upsertEndpoint({
          runId,
          origin: ORIGIN,
          method: i % 3 === 0 ? 'POST' : 'GET',
          pathTemplate: `/api/v6/resources/${i}/:id`,
          source: 'spa_crawl',
          riskScore: i % 100,
        })
      }
    })

    assert.equal(store.listEndpoints(runId, { limit: total }).length, total, 'explicit limit above 2,000 is honored')

    const firstPage = store.listEndpoints(runId, { limit: 1000, offset: 0 })
    const secondPage = store.listEndpoints(runId, { limit: 1000, offset: 1000 })
    const finalPage = store.listEndpoints(runId, { limit: 1000, offset: 2000 })
    assert.equal(firstPage.length, 1000)
    assert.equal(secondPage.length, 1000)
    assert.equal(finalPage.length, 500)
    const ids = new Set([...firstPage, ...secondPage, ...finalPage].map(endpoint => endpoint.id))
    assert.equal(ids.size, total, 'offset pagination is stable and lossless')

    const repeat = store.listEndpoints(runId, { limit: 5, offset: 0 }).map(endpoint => endpoint.id)
    assert.deepEqual(repeat, firstPage.slice(0, 5).map(endpoint => endpoint.id), 'ordering is deterministic')

    const detail = store.runDetail(runId, { endpoints: { limit: 1000, offset: 0 } })
    assert.equal(detail.endpoints.length, 1000)
    assert.equal(detail.paging?.totals?.endpoints, total)
    const detailTail = store.runDetail(runId, { endpoints: { limit: 1000, offset: 2000 } })
    assert.equal(detailTail.endpoints.length, 500)
    assert.equal(detailTail.paging?.totals?.endpoints, total)
  })

  test('v6 exchange batching keeps p99 main-thread stall well below 50 ms and loses no rows', t => {
    const { store, runId, workerId } = makeStore(t, 'batching')
    const calls = 500
    const samples: number[] = []
    for (let i = 0; i < calls; i += 1) {
      const started = performance.now()
      store.recordExchange(exchangeInput(runId, workerId, i))
      samples.push(performance.now() - started)
    }
    const sorted = [...samples].sort((a, b) => a - b)
    const p99 = sorted[Math.min(sorted.length - 1, Math.ceil(sorted.length * 0.99) - 1)]!
    const max = sorted[sorted.length - 1]!
    // Visible only after an explicit read-after-write boundary.
    store.flushNow()
    const persisted = store.client.prepare('SELECT count(*) AS c FROM broker_exchanges WHERE run_id = ?').get(runId) as { c: number }
    assert.equal(Number(persisted.c), calls)
    const spent = store.run(runId).spentRequests
    assert.equal(spent, calls, 'run request counter increments once per exchange')
    const detail = store.runDetail(runId, { exchanges: { limit: 100, offset: 0 } })
    assert.equal(detail.exchangesSummary.length, 100)
    assert.equal(detail.paging?.totals?.exchanges, calls)
    assert.ok(p99 < 50, `p99 batched write stall ${p99.toFixed(2)} ms must be < 50 ms`)
    assert.ok(max < 250, `worst batched write stall ${max.toFixed(2)} ms must stay bounded`)
    t.diagnostic(`batched exchange writes: p99=${p99.toFixed(2)}ms max=${max.toFixed(2)}ms (${calls} writes)`)
  })

  test('v6 batched exchanges flush on teardown (close without an explicit flush)', t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-v6-teardown-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const store = new Store(dir)
    const { id: projectId } = store.createProject({
      requestId: randomUUID(), name: 'teardown', seeds: [ORIGIN], environment: 'public',
    })
    const { id: runId } = store.createRun({
      requestId: randomUUID(), projectId, goal: 'Flush on teardown.', sourceMode: 'public',
      capabilityTier: 1, budgetUsd: 1, budgetRequests: 50, maxRpsPerOrigin: 10,
      workerConcurrency: 1, workerMaxTurns: 5,
    })
    const run = store.run(runId)
    const worker = store.makeWorker(run, 'investigation', run.candidates[0], 'Teardown worker', 'Flush.')
    store.recordExchange(exchangeInput(runId, worker.id, 1))
    store.close()

    const raw = new DatabaseSync(join(dir, 'kovo.sqlite'), { readOnly: true })
    try {
      const count = raw.prepare('SELECT count(*) AS c FROM broker_exchanges WHERE run_id = ?').get(runId) as { c: number }
      assert.equal(Number(count.c), 1)
    } finally {
      raw.close()
    }
  })

  test('v6 recover pauses runs, resets board/assignments, expires approvals and reclaims containers idempotently', t => {
    const { store, runId, workerId, asset } = makeStore(t, 'recover')
    const run = store.run(runId)
    const failedWorker = store.makeWorker(run, 'verification', asset, 'Permanently failed', 'Fail once.')
    store.updateWorker(failedWorker.id, { status: 'failed', attempt: 3, outcome: 'exhausted retries' })
    const approvalWorker = store.makeWorker(run, 'verification', asset, 'Needs approval', 'Wait for a lease.')
    store.updateWorker(workerId, { status: 'running', lease: randomUUID(), leaseExpiresAt: Date.now() + 60_000 })
    store.updateBoardMemberState(runId, 'coordinator', { state: 'working', activeAssignmentId: workerId })
    const approval = store.createApprovalRequest(run, approvalWorker, {
      origin: ORIGIN, method: 'POST', pathAndQuery: '/api/orders',
      rationale: 'State-changing probe', requestPreview: '{"id":1}', expiresInMs: -1_000,
    })
    store.recordLabContainer({ runId, assignmentId: workerId, containerName: 'kovo-lab-live', imageName: 'lab:1' })
    store.recordLabContainer({ runId, containerName: 'kovo-lab-orphan', status: 'orphaned' })

    // Simulate a process killed mid-run (createRun leaves the run in its pre-execution phase).
    store.updateRun(runId, { status: 'running' })
    const report = store.recover()
    assert.equal(report.pausedRuns, 1)
    assert.ok(report.requeuedAssignments >= 2, 'running + waiting_approval assignments are re-queued')
    assert.equal(report.resetBoardMembers, 1)
    assert.equal(report.expiredApprovals, 1)
    assert.equal(report.reclaimedContainers.length, 2)
    assert.equal(report.changed, true)

    assert.equal(store.run(runId).status, 'paused')
    assert.equal(store.worker(workerId).status, 'queued')
    assert.equal(store.worker(approvalWorker.id).status, 'queued')
    assert.equal(store.worker(failedWorker.id).status, 'failed', 'permanently failed assignments are never re-queued')
    assert.equal(store.boardMember(runId, 'coordinator')?.state, 'waiting')
    assert.equal(store.boardMember(runId, 'coordinator')?.activeAssignmentId, null)
    assert.equal(store.getApprovalRequest(runId, approval.id).status, 'expired')
    assert.equal(store.listLabContainers(runId).length, 0)
    const recoveryNotes = () => Number((store.client.prepare(
      "SELECT count(*) AS c FROM events WHERE kind = 'recovery.completed'",
    ).get() as { c: number }).c)
    assert.ok(recoveryNotes() >= 1, 'recovery emits a workspace-level recovery note')

    const eventsBefore = recoveryNotes()
    const second = store.recover()
    assert.equal(second.changed, false)
    assert.equal(second.pausedRuns, 0)
    assert.equal(second.requeuedAssignments, 0)
    assert.equal(second.expiredApprovals, 0)
    assert.equal(second.reclaimedContainers.length, 0)
    assert.equal(recoveryNotes(), eventsBefore, 'second recovery emits no duplicate notes')
  })

  test('v6 artifact writes shard under artifacts/<runId>/<bucket>/ and keep the legacy read path', t => {
    const { dir, store, runId, workerId } = makeStore(t, 'artifacts')
    const handoff = store.client.prepare(
      "SELECT id FROM evidence WHERE run_id = ? AND kind = 'handoff' LIMIT 1",
    ).get(runId) as { id: string }
    assert.ok(handoff?.id)
    const read = store.artifact(runId, handoff.id)
    assert.ok(read.content.includes('Exercise the store.'))
    assert.ok(!existsSync(join(dir, 'artifacts', `${handoff.id}.txt`)), 'new artifacts are not written flat')
    const runDir = join(dir, 'artifacts', runId)
    const expectedBucket = createHash('sha256').update(handoff.id).digest('hex').slice(0, 2)
    assert.ok(existsSync(join(runDir, expectedBucket, `${handoff.id}.txt`)), 'artifact is sharded by bucket')

    // Compatible read: a pre-v6 flat artifact still resolves through Store.artifact().
    const legacyId = randomUUID()
    store.client.prepare(
      `INSERT INTO evidence (id, run_id, assignment_id, scope_revision, goal_revision, title, kind, created_at)
     VALUES (?, ?, ?, 1, 1, 'Legacy observation', 'observation', ?)`,
    ).run(legacyId, runId, workerId, Date.now())
    writeFileSync(join(dir, 'artifacts', `${legacyId}.txt`), '{"legacy":true}', { mode: 0o600 })
    assert.equal(store.artifact(runId, legacyId).content, '{"legacy":true}')

    // Exchange bodies use the sharded blob group and still round-trip via getExchange().
    const saved = store.recordExchange({ ...exchangeInput(runId, workerId, 7, '{"body":"sharded"}') })
    assert.equal(store.getExchange(runId, saved.id).body, '{"body":"sharded"}')
    const blobBuckets = readdirSync(join(runDir, 'blobs'))
    assert.ok(blobBuckets.length > 0)
  })

  test('v6 captureRunSnapshot flushes batched exchanges before VACUUM INTO under WAL', t => {
    const { store, runId, projectId, snapshotDir } = makeStore(t, 'snapshot')
    store.recordExchange(exchangeInput(runId, store.makeWorker(store.run(runId), 'investigation', store.run(runId).candidates[0], 'Snap', 'Snap.').id, 1))
    const result = captureRunSnapshot({
      storage: store,
      snapshotDir,
      checkpoint: 'manual',
      target: {
        app: 'v6-scale', seed: 42, seedSet: 'dev', mode: 'scan', origin: ORIGIN,
        loginPath: '/login', canaryBaseUrls: [], projectId, runId,
      },
      gitSha: 'test-sha',
    })
    assert.ok(existsSync(result.databasePath))
    assert.equal(result.counts.brokerExchanges, 1, 'pending exchanges are flushed before VACUUM INTO')
    const copy = new DatabaseSync(result.databasePath, { readOnly: true })
    try {
      const count = copy.prepare('SELECT count(*) AS c FROM broker_exchanges WHERE run_id = ?').get(runId) as { c: number }
      assert.equal(Number(count.c), 1)
      const version = copy.prepare('PRAGMA user_version').get() as { user_version: number }
      assert.equal(Number(version.user_version), STORE_SCHEMA_VERSION)
    } finally {
      copy.close()
    }
  })
})

describe('bounded FTS and exchange retention (formerly v6-fts-retention)', () => {
  /**
   * Kovo v6.2 — bounded opt-in FTS + exchange retention GC + footprint guard.
   *
   * Covers: `ftsMode: 'off' | 'preview' | 'full'` write/search semantics with a hard per-exchange
   * body cap; `pruneExchanges()` deleting rows + FTS rows + unreferenced sharded blobs in bounded
   * batches for one run/age window; `keepLatest`; `Store.prune({ retentionDays })` per-run retention;
   * `storeFootprint()` reporting; the `full` mode DB size guard; snapshot capture after pruning; and
   * an orphan-free artifacts directory.
   */
  const ORIGIN = 'https://fts.example'
  const HOUR_MS = 60 * 60_000

  interface Fixture {
    dir: string
    store: Store
    projectId: string
    runId: string
    workerId: string
    asset: Candidate
  }

  function makeStore(t: { after: (fn: () => void) => void }, label: string, options?: StoreOptions): Fixture {
    const dir = mkdtempSync(join(tmpdir(), `kovo-v6-fts-${label}-`))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const store = new Store(dir, options)
    t.after(() => store.close())
    const { id: projectId } = store.createProject({
      requestId: randomUUID(), name: `v6 fts ${label}`, seeds: [ORIGIN], environment: 'public',
    })
    const { id: runId } = store.createRun({
      requestId: randomUUID(), projectId, goal: 'Exercise FTS retention.',
      sourceMode: 'public', capabilityTier: 2, budgetUsd: 5, budgetRequests: 5000,
      maxRpsPerOrigin: 50, workerConcurrency: 2, workerMaxTurns: 20,
    })
    const run = store.run(runId)
    const asset = run.candidates.find(candidate => candidate.origin === ORIGIN) ?? run.candidates[0]!
    const worker = store.makeWorker(run, 'investigation', asset, 'FTS worker', 'Exercise retention.')
    return { dir, store, projectId, runId, workerId: worker.id, asset }
  }

  function createRun(store: Store, projectId: string, goal: string): { runId: string; workerId: string } {
    const { id: runId } = store.createRun({
      requestId: randomUUID(), projectId, goal, sourceMode: 'public', capabilityTier: 1,
      budgetUsd: 1, budgetRequests: 500, maxRpsPerOrigin: 10, workerConcurrency: 1, workerMaxTurns: 10,
    })
    const run = store.run(runId)
    const worker = store.makeWorker(run, 'investigation', run.candidates[0], 'FTS worker 2', 'Exercise retention.')
    return { runId, workerId: worker.id }
  }

  let exchangeSeq = 0
  function exchangeInput(runId: string, workerId: string, body: string, path?: string) {
    exchangeSeq += 1
    return {
      runId,
      assignmentId: workerId,
      scopeRevision: 1,
      origin: ORIGIN,
      finalOrigin: ORIGIN,
      redirectOrigins: [],
      method: 'GET',
      pathAndQuery: path ?? `/api/fts/${exchangeSeq}`,
      personaHandle: 'persona_a',
      status: 200,
      mediaType: 'application/json',
      reqHeaders: { accept: 'application/json' },
      respHeaders: { 'content-type': 'application/json' },
      body,
      durationMs: 2,
    }
  }

  /** Pad `token` beyond the preview window but within the full-body window. */
  function paddedBody(token: string, offset: number, extra = ''): string {
    const head = `${token} `
    return `${head}${'x'.repeat(Math.max(0, offset - head.length))}${extra}`
  }

  function ftsRowCount(store: Store): number {
    return Number((store.client.prepare('SELECT count(*) AS c FROM broker_exchanges_fts').get() as { c: number }).c)
  }

  function ftsBodyLength(store: Store, exchangeId: string): number {
    const row = store.client.prepare(
      'SELECT body_preview AS body FROM broker_exchanges_fts WHERE exchange_id = ?',
    ).get(exchangeId) as { body?: string } | undefined
    return row?.body?.length ?? 0
  }

  function foundIds(store: Store, runId: string, query: string): Set<string> {
    return new Set(store.searchExchanges(runId, query).map(exchange => exchange.id))
  }

  function backdate(store: Store, exchangeIds: readonly string[], createdAt: number): void {
    store.flushNow()
    const update = store.client.prepare('UPDATE broker_exchanges SET created_at = ? WHERE id = ?')
    for (const id of exchangeIds) update.run(createdAt, id)
  }

  function retentionEvents(store: Store, runId?: string): Array<{ kind: string; detail: Record<string, unknown> }> {
    const rows = runId
      ? store.client.prepare("SELECT kind, detail FROM events WHERE kind = 'retention.pruned' AND run_id = ?").all(runId)
      : store.client.prepare("SELECT kind, detail FROM events WHERE kind = 'retention.pruned'").all()
    return (rows as Array<{ kind: string; detail: string }>).map(row => ({
      kind: row.kind, detail: JSON.parse(row.detail) as Record<string, unknown>,
    }))
  }

  function insertFinding(store: Store, runId: string, assetId: string): string {
    const id = randomUUID()
    const run = store.run(runId)
    store.client.prepare(
      `INSERT INTO findings (id, run_id, asset_id, goal_revision, check_id, case_id, finding_kind, source_origins, finding)
     VALUES (?, ?, ?, ?, 'hsts', 'retention-case', 'baseline_check', ?, ?)`,
    ).run(id, runId, assetId, run.goalRevision, JSON.stringify([ORIGIN]), JSON.stringify({
      id, origin: ORIGIN, title: 'Retention keeps findings', status: 'static_verified', severity: 'low',
      reason: 'Store-only fixture.', remediation: 'None.', evidenceIds: [], scopeRevision: run.scopeRevision,
    }))
    return id
  }

  function blobFiles(dir: string, runId: string): string[] {
    const root = join(dir, 'artifacts', runId, 'blobs')
    const out: string[] = []
    let buckets: string[]
    try { buckets = readdirSync(root) } catch { return out }
    for (const bucket of buckets) {
      for (const name of readdirSync(join(root, bucket))) out.push(join(root, bucket, name))
    }
    return out
  }

  test('v6 fts mode off writes no FTS rows and search falls back to LIKE', t => {
    const { store, runId, workerId } = makeStore(t, 'off', { ftsMode: 'off' })
    store.recordExchange(exchangeInput(runId, workerId, '{"marker":"offmodemarker"}'))
    store.flushNow()
    const footprint = store.storeFootprint()
    assert.equal(footprint.ftsMode, 'off')
    assert.equal(footprint.ftsRows, 0)
    assert.equal(footprint.exchangeRows, 1)
    const hits = store.searchExchanges(runId, 'offmodemarker')
    assert.equal(hits.length, 1, 'LIKE fallback still searches the stored preview')
    const settings = store.client.prepare("SELECT value FROM store_settings WHERE key = 'fts_mode'").get() as { value: string }
    assert.equal(settings.value, 'off', 'the active mode is recorded durably')
  })

  test('v6 fts preview indexes the bounded preview only (default mode)', t => {
    const { store, runId, workerId } = makeStore(t, 'preview')
    assert.equal(store.ftsMode, 'preview')
    const body = paddedBody('alphamarker', 40) + `${'y'.repeat(9_000)} omegamarker`
    store.recordExchange(exchangeInput(runId, workerId, body))
    store.flushNow()
    assert.equal(ftsRowCount(store), 1)
    assert.equal((store.client.prepare('SELECT length(body_preview) AS l FROM broker_exchanges').get() as { l: number }).l, 8_192)
    assert.ok(foundIds(store, runId, 'alphamarker').size === 1, 'preview body is searchable')
    assert.equal(foundIds(store, runId, 'omegamarker').size, 0, 'text beyond the preview window is not indexed')
    assert.ok(ftsBodyLength(store, (store.client.prepare('SELECT id FROM broker_exchanges').get() as { id: string }).id) <= 8_192)
  })

  test('v6 fts full indexes more of the body but never beyond the configured cap', t => {
    const { store, runId, workerId } = makeStore(t, 'full-cap', { ftsMode: 'full', ftsMaxBodyBytes: 16_384 })
    const body = paddedBody('alphamarker', 40) + `${'y'.repeat(12_000)} omegamarker ${'z'.repeat(20_000)} lateboundary`
    const saved = store.recordExchange(exchangeInput(runId, workerId, body))
    store.flushNow()
    assert.equal(store.ftsMode, 'full')
    assert.equal(ftsRowCount(store), 1)
    assert.equal(foundIds(store, runId, 'alphamarker').size, 1)
    assert.equal(foundIds(store, runId, 'omegamarker').size, 1, 'full mode indexes past the 8 KiB preview')
    assert.equal(foundIds(store, runId, 'lateboundary').size, 0, 'the 16 KiB cap bounds the FTS body')
    assert.ok(ftsBodyLength(store, saved.id) <= 16_384)
    assert.ok(existsSync(join(store.directory, 'artifacts', runId)), 'full body blob still stored once')
  })

  test('v6 fts full mode is refused above the DB size cap unless forced', t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-v6-fts-guard-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const seed = new Store(dir)
    const { id: projectId } = seed.createProject({
      requestId: randomUUID(), name: 'guard', seeds: [ORIGIN], environment: 'public',
    })
    seed.close()
    const dbBytes = statSync(join(dir, 'kovo.sqlite')).size
    assert.ok(dbBytes > 0)
    const refusedDir = dir
    assert.throws(
      () => new Store(refusedDir, { ftsMode: 'full', maxFullFtsDbBytes: Math.max(1, Math.floor(dbBytes / 4)) }),
      (error: unknown) => {
        assert.ok(error instanceof FtsModeRefusedError)
        assert.equal(error.code, 'FTS_FULL_REFUSED')
        assert.ok(error.dbBytes >= dbBytes)
        return true
      },
    )
    // The refused open released the process lock, so a correctly configured reopen works.
    const forced = new Store(dir, { ftsMode: 'full', forceFullFts: true })
    t.after(() => forced.close())
    assert.equal(forced.ftsMode, 'full')
    assert.equal(forced.storeFootprint().maxFullFtsDbBytes > 0, true)
    assert.ok(projectId)
  })

  test('v6 pruneExchanges removes rows, FTS rows and blobs only for the targeted run and age', t => {
    const { dir, store, projectId, runId, workerId } = makeStore(t, 'prune-scope')
    const other = createRun(store, projectId, 'Keep this run intact.')
    const old = [
      store.recordExchange(exchangeInput(runId, workerId, '{"id":"old-one"}', '/api/old/1')),
      store.recordExchange(exchangeInput(runId, workerId, '{"id":"old-two"}', '/api/old/2')),
    ]
    const keep = store.recordExchange(exchangeInput(runId, workerId, '{"id":"new-one"}', '/api/new/1'))
    const otherOld = store.recordExchange(
      exchangeInput(other.runId, other.workerId, '{"id":"other-old"}', '/api/old/other'),
    )
    backdate(store, [old[0]!.id, old[1]!.id, otherOld.id], Date.now() - 2 * HOUR_MS)

    const run = store.run(runId)
    const fact = store.addFact(run, store.worker(workerId), {
      kind: 'auth', origin: ORIGIN, summary: 'Retention must keep facts.', data: { path: '/api/new/1' },
      exchangeIds: [keep.id],
    })
    const findingId = insertFinding(store, runId, run.candidates[0]?.id ?? 'asset-retention')

    const result = store.pruneExchanges({ runId, olderThanMs: HOUR_MS, batchSize: 1 })
    assert.equal(result.exchanges, 2)
    assert.equal(result.ftsRows, 2)
    assert.equal(result.blobs, 2)
    assert.ok(result.blobBytes > 0)
    assert.equal(result.batches, 2, 'bounded batches of 1 commit once per row')
    assert.equal(result.keepLatest, 0)
    assert.ok(result.cutoff !== null)

    const remaining = store.client.prepare(
      'SELECT id FROM broker_exchanges WHERE run_id = ? ORDER BY created_at DESC',
    ).all(runId) as Array<{ id: string }>
    assert.deepEqual(remaining.map(row => row.id), [keep.id])
    for (const pruned of old) {
      assert.equal((store.client.prepare(
        'SELECT count(*) AS c FROM broker_exchanges_fts WHERE exchange_id = ?',
      ).get(pruned.id) as { c: number }).c, 0, 'FTS row is deleted with the exchange')
    }
    assert.equal(ftsRowCount(store), 2, 'kept exchange + other run stay indexed')
    assert.equal(blobFiles(dir, runId).length, 1, 'only the kept exchange blob remains')
    assert.equal(blobFiles(dir, other.runId).length, 1, 'the other run blob is untouched')
    void otherOld

    const detail = store.runDetail(runId, { exchanges: { limit: 10, offset: 0 } })
    assert.equal(detail.paging?.totals?.exchanges, 1)
    assert.equal(detail.exchangesSummary.length, 1)
    assert.equal(detail.facts.filter(item => item.id === fact.id).length, 1, 'facts survive pruning')
    assert.deepEqual(detail.findings.map(item => item.id), [findingId], 'findings survive pruning')

    const notes = retentionEvents(store, runId)
    assert.equal(notes.length, 1, 'one structured retention.pruned note')
    assert.equal(notes[0]!.detail.exchanges, 2)
    assert.equal(notes[0]!.detail.ftsRows, 2)
    assert.equal(notes[0]!.detail.blobs, 2)
  })

  test('v6 pruneExchanges honours keepLatest regardless of age', t => {
    const { store, runId, workerId } = makeStore(t, 'keep-latest')
    const saved: string[] = []
    for (let i = 0; i < 10; i += 1) {
      saved.push(store.recordExchange(exchangeInput(runId, workerId, `{"i":${i}}`)).id)
    }
    backdate(store, saved, Date.now() - 30 * HOUR_MS)
    const result = store.pruneExchanges({ runId, olderThanMs: HOUR_MS, keepLatest: 4 })
    assert.equal(result.exchanges, 6)
    const remaining = (store.client.prepare(
      'SELECT id FROM broker_exchanges WHERE run_id = ? ORDER BY rowid ASC',
    ).all(runId) as Array<{ id: string }>).map(row => row.id)
    assert.deepEqual(remaining, saved.slice(6), 'the newest four exchanges are preserved')
    assert.equal(store.storeFootprint().ftsRows, 4)
  })

  test('v6 pruneExchanges refuses an unbounded delete without a keepLatest floor', t => {
    const { store, runId, workerId } = makeStore(t, 'unbounded')
    store.recordExchange(exchangeInput(runId, workerId, '{"safe":true}'))
    const result = store.pruneExchanges({ runId })
    assert.equal(result.exchanges, 0)
    assert.equal(store.storeFootprint().exchangeRows, 1)
  })

  test('v6 store.prune applies per-run retentionDays and emits aggregated counts', t => {
    const { store, projectId, runId, workerId } = makeStore(t, 'retention')
    const second = createRun(store, projectId, 'Second retained run.')
    store.updateRun(runId, { status: 'complete' })
    store.updateRun(second.runId, { status: 'complete' })
    const oldA = store.recordExchange(exchangeInput(runId, workerId, '{"run":"a","age":"old"}'))
    const newA = store.recordExchange(exchangeInput(runId, workerId, '{"run":"a","age":"new"}'))
    const oldB = store.recordExchange(exchangeInput(second.runId, second.workerId, '{"run":"b","age":"old"}'))
    const newB = store.recordExchange(exchangeInput(second.runId, second.workerId, '{"run":"b","age":"new"}'))
    backdate(store, [oldA.id, oldB.id], Date.now() - 20 * 24 * HOUR_MS)

    const noop = store.prune({ retentionDays: 0 })
    assert.equal(noop.exchanges, 0)
    assert.equal(retentionEvents(store).length, 0, 'disabled retention writes no note')

    const result = store.prune({ retentionDays: 14, batchSize: 250 })
    assert.equal(result.runs, 2)
    assert.equal(result.exchanges, 2)
    assert.equal(result.ftsRows, 2)
    assert.equal(result.retentionDays, 14)
    assert.equal(result.keepLatest, 0)
    assert.equal(result.perRun.length, 2)
    assert.deepEqual(
      (store.client.prepare('SELECT id FROM broker_exchanges ORDER BY id').all() as Array<{ id: string }>)
        .map(row => row.id).sort(),
      [newA.id, newB.id].sort(),
    )
    const notes = retentionEvents(store)
    assert.equal(notes.length, 1)
    assert.equal(notes[0]!.detail.exchanges, 2)
    assert.equal(notes[0]!.detail.runs, 2)
    assert.equal(notes[0]!.detail.retentionDays, 14)
    assert.equal(Array.isArray(notes[0]!.detail.perRun), true)
    assert.equal((notes[0]!.detail.perRun as unknown[]).length, 2)
  })

  test('v6 store.prune skips actively running runs unless asked to include them', t => {
    const { store, projectId, runId, workerId } = makeStore(t, 'active')
    const idle = createRun(store, projectId, 'Idle run.')
    store.updateRun(idle.runId, { status: 'complete' })
    const active = store.recordExchange(exchangeInput(runId, workerId, '{"active":true}'))
    const idleOld = store.recordExchange(exchangeInput(idle.runId, idle.workerId, '{"idle":true}'))
    backdate(store, [active.id, idleOld.id], Date.now() - 20 * 24 * HOUR_MS)
    store.updateRun(runId, { status: 'running' })
    const skipped = store.prune({ retentionDays: 14 })
    assert.equal(skipped.runs, 1)
    assert.equal(skipped.exchanges, 1)
    assert.equal((store.client.prepare('SELECT count(*) AS c FROM broker_exchanges WHERE id = ?').get(active.id) as { c: number }).c, 1)
    const forced = store.prune({ retentionDays: 14, skipActiveRuns: false })
    assert.equal(forced.exchanges, 1)
  })

  test('v6 storeFootprint reports db/blob bytes and FTS rows before and after pruning', t => {
    const { store, runId, workerId } = makeStore(t, 'footprint')
    const before = store.storeFootprint()
    assert.ok(before.mainDbBytes > 0)
    assert.ok(before.dbBytes >= before.mainDbBytes)
    assert.equal(before.exchangeRows, 0)
    assert.equal(before.ftsRows, 0)
    assert.equal(before.ftsMode, 'preview')
    assert.equal(before.ftsMaxBodyBytes, 8 * 1024)

    const saved = store.recordExchange(exchangeInput(runId, workerId, `{"payload":"${'p'.repeat(4_000)}"}`))
    backdate(store, [saved.id], Date.now() - 60_000)
    const mid = store.storeFootprint()
    assert.equal(mid.exchangeRows, 1)
    assert.equal(mid.ftsRows, 1)
    assert.ok(mid.blobBytes >= 4_000)
    assert.ok(mid.artifactBytes >= mid.blobBytes)

    store.pruneExchanges({ runId, olderThanMs: 1_000 })
    const after = store.storeFootprint()
    assert.equal(after.exchangeRows, 0)
    assert.equal(after.ftsRows, 0)
    assert.equal(after.blobBytes, 0)
    assert.equal(after.artifactBytes < mid.artifactBytes, true)
    void saved.id
  })

  test('v6 pruning leaves no orphan blob files under the run artifacts dir', t => {
    const { dir, store, runId, workerId } = makeStore(t, 'orphans')
    const ids: string[] = []
    for (let i = 0; i < 5; i += 1) {
      ids.push(store.recordExchange(exchangeInput(runId, workerId, `{"unique":"body-${i}-${randomUUID()}"}`)).id)
    }
    backdate(store, ids, Date.now() - 60_000)
    assert.equal(blobFiles(dir, runId).length, 5)
    const result = store.pruneExchanges({ runId, olderThanMs: 1_000 })
    assert.equal(result.exchanges, 5)
    assert.equal(result.blobs, 5)
    assert.deepEqual(blobFiles(dir, runId), [])
    assert.equal(existsSync(join(dir, 'artifacts')), true, 'the artifacts root survives')
  })

  test('v6 captureRunSnapshot after pruning is consistent and keeps FTS rows', t => {
    const { dir, store, runId, workerId } = makeStore(t, 'snapshot-after-prune')
    const old = store.recordExchange(exchangeInput(runId, workerId, '{"marker":"snapshotold"}'))
    const keep = store.recordExchange(exchangeInput(runId, workerId, '{"marker":"snapshotkeep"}'))
    backdate(store, [old.id], Date.now() - 3 * 24 * HOUR_MS)
    store.pruneExchanges({ runId, olderThanMs: 24 * HOUR_MS })

    const snapshotDir = join(dir, 'snap')
    const result = captureRunSnapshot({
      storage: store,
      snapshotDir,
      checkpoint: 'manual',
      target: {
        app: 'v6-fts', seed: 42, seedSet: 'dev', mode: 'scan', origin: ORIGIN, loginPath: '/login',
        canaryBaseUrls: [], projectId: store.run(runId).projectId, runId,
      },
      gitSha: 'test-sha',
    })
    assert.equal(result.counts.brokerExchanges, 1)
    const copy = new DatabaseSync(result.databasePath, { readOnly: true })
    try {
      const exchanges = copy.prepare('SELECT id FROM broker_exchanges WHERE run_id = ?').all(runId) as Array<{ id: string }>
      assert.deepEqual(exchanges.map(row => row.id), [keep.id])
      const fts = copy.prepare('SELECT exchange_id FROM broker_exchanges_fts WHERE run_id = ?').all(runId) as Array<{ exchange_id: string }>
      assert.deepEqual(fts.map(row => row.exchange_id), [keep.id])
      const integrity = copy.prepare('PRAGMA integrity_check').get() as { integrity_check: string }
      assert.equal(integrity.integrity_check, 'ok')
    } finally {
      copy.close()
    }
  })
})

describe('async public OOB relay (formerly v6-oob)', () => {
  /**
   * v6 Phase 3: async public OOB relay.
   *
   * Covers the two-stage correlation contract (3 s immediate check + durable `pending_oob`
   * late promotion), restart resume, idempotent callback accounting, callback integrity
   * (token/source/artifact binding), fail-closed public profiles, and authoritative DNS hooks.
   */
  class FakeClock {
    value = 1_700_000_000_000
    now = (): number => this.value
    advance(ms: number): void {
      this.value += ms
    }
  }

  const tokenA = `kovo-canary-${'a'.repeat(24)}`
  const tokenB = `kovo-canary-${'b'.repeat(24)}`

  const tempDirs: string[] = []
  function tempDir(): string {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-v6-oob-'))
    tempDirs.push(dir)
    return dir
  }
  afterEach(() => {
    for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true })
  })

  function binding(over: Partial<{ runId: string; assignmentId: string; canaryId: string; token: string; artifact: string }> = {}) {
    return {
      runId: 'run-1',
      assignmentId: 'assign-1',
      canaryId: 'canary-1',
      token: tokenA,
      artifact: 'ex-proof-1',
      ...over,
    }
  }

  function fakeSleep(clock: FakeClock) {
    return async (ms: number) => clock.advance(ms)
  }

  // ============================================================================
  // Two-stage async correlation
  // ============================================================================

  describe('v6 OOB: two-stage async correlation', () => {
    test('immediate hit promotes during the short 3 s check', async () => {
      const clock = new FakeClock()
      const relay = new OobRelay({ directory: tempDir(), now: clock.now })
      try {
        relay.registerCanary({ token: tokenA, canaryId: 'canary-1', runId: 'run-1', assignmentId: 'assign-1' })
        const recorded = relay.recordCallback({
          token: tokenA,
          artifact: 'ex-proof-1',
          sourceIp: '203.0.113.9',
          receivedAt: clock.now(),
          method: 'POST',
          path: '/webhook',
        })
        assert.equal(recorded.accepted, true)

        const result = await relay.correlate(binding(), {
          immediateMs: 3_000,
          pollMs: 150,
          sleep: fakeSleep(clock),
        })
        assert.equal(result.matched, true)
        assert.equal(result.stage, 'immediate')
        assert.equal(result.subscription.status, 'promoted')
        assert.equal(result.callback?.callbackId, recorded.accepted ? recorded.callback.callbackId : null)
        // No durable subscription left behind once the immediate stage matched.
        assert.equal(relay.pending().length, 0)
        const status = relay.status()
        assert.equal(status.delivered, 1)
        assert.equal(status.promoted, 1)
        assert.equal(status.pending, 0)
      } finally {
        relay.close()
      }
    })

    test('late callback is promoted after 15 s via pending_oob (fake clock)', async () => {
      const clock = new FakeClock()
      const relay = new OobRelay({ directory: tempDir(), now: clock.now })
      try {
        relay.registerCanary({ token: tokenA, canaryId: 'canary-1', runId: 'run-1', assignmentId: 'assign-1' })

        const immediate = await relay.correlate(binding(), {
          immediateMs: 3_000,
          pollMs: 150,
          sleep: fakeSleep(clock),
        })
        assert.equal(immediate.matched, false)
        assert.equal(immediate.stage, 'pending')
        assert.equal(relay.pending('run-1').length, 1)
        assert.equal(relay.pending()[0].token, tokenA)

        clock.advance(12_000) // 15 s after subscription creation
        const recorded = relay.recordCallback({
          token: tokenA,
          artifact: 'ex-proof-1',
          sourceIp: '198.51.100.7',
          receivedAt: clock.now(),
          method: 'POST',
          path: '/render.pdf',
        })
        assert.equal(recorded.accepted, true)

        const promoted = relay.promoteLate()
        assert.equal(promoted.length, 1)
        assert.equal(promoted[0].stage, 'late')
        assert.equal(promoted[0].latencyMs, 15_000)
        assert.equal(promoted[0].subscription.status, 'promoted')
        assert.equal(promoted[0].subscription.runId, 'run-1')
        assert.equal(promoted[0].callback.token, tokenA)
        assert.equal(relay.pending().length, 0)

        // Promotion is idempotent: a second sweep cannot double-count the same callback.
        assert.equal(relay.promoteLate().length, 0)
        assert.equal(relay.status().promoted, 1)
        assert.equal(relay.status().delivered, 1)
      } finally {
        relay.close()
      }
    })

    test('restart resumes the durable subscription from disk', async () => {
      const clock = new FakeClock()
      const dir = tempDir()
      const first = new OobRelay({ directory: dir, now: clock.now })
      first.registerCanary({ token: tokenA, canaryId: 'canary-1', runId: 'run-1', assignmentId: 'assign-1' })
      const immediate = await first.correlate(binding(), { immediateMs: 0 })
      assert.equal(immediate.stage, 'pending')
      const subscriptionId = immediate.subscription.id
      first.close()

      // Simulate a process restart: a brand-new relay opens the same directory.
      const second = new OobRelay({ directory: dir, now: clock.now })
      try {
        const resumed = second.pending('run-1')
        assert.equal(resumed.length, 1)
        assert.equal(resumed[0].id, subscriptionId)
        assert.equal(resumed[0].artifact, 'ex-proof-1')

        clock.advance(20_000)
        const recorded = second.recordCallback({
          token: tokenA,
          artifact: 'ex-proof-1',
          sourceIp: '192.0.2.44',
          receivedAt: clock.now(),
        })
        assert.equal(recorded.accepted, true)
        const promoted = second.promoteLate({ runId: 'run-1' })
        assert.equal(promoted.length, 1)
        assert.equal(promoted[0].subscription.id, subscriptionId)
        assert.equal(second.pending().length, 0)
      } finally {
        second.close()
      }
    })

    test('duplicate callback delivery is counted once (idempotent callback id)', () => {
      const clock = new FakeClock()
      const relay = new OobRelay({ now: clock.now })
      try {
        relay.registerCanary({ token: tokenA, canaryId: 'canary-1', runId: 'run-1' })
        const input = {
          callbackId: 'cb-dup-1',
          token: tokenA,
          artifact: 'ex-proof-1',
          sourceIp: '198.51.100.10',
          method: 'POST',
          path: '/hook',
        }
        const first = relay.recordCallback(input)
        const second = relay.recordCallback(input)
        assert.equal(first.accepted, true)
        assert.equal(second.accepted, true)
        assert.equal(second.duplicate, true)
        assert.equal(relay.check({ token: tokenA }).callbacks.length, 1)
        assert.equal(relay.status().delivered, 1)
      } finally {
        relay.close()
      }
    })

    test('awaitAny resolves an already-delivered callback', async () => {
      const relay = new OobRelay()
      try {
        relay.registerCanary({ token: tokenA, canaryId: 'canary-1', runId: 'run-1' })
        relay.recordCallback({ token: tokenA, artifact: 'ex-1', sourceIp: '198.51.100.3' })
        const result = await relay.awaitAny({ token: tokenA }, { timeoutMs: 200, pollMs: 25 })
        assert.equal(result.matched, true)
        assert.equal(result.callback?.token, tokenA)
      } finally {
        relay.close()
      }
    })
  })

  // ============================================================================
  // Correlation integrity
  // ============================================================================

  describe('v6 OOB: correlation integrity', () => {
    test('mismatched token is rejected and logged as oob_rejected', () => {
      const relay = new OobRelay()
      try {
        relay.registerCanary({ token: tokenA, canaryId: 'canary-1', runId: 'run-1' })
        const result = relay.recordCallback({
          token: tokenB,
          canaryId: 'canary-1',
          artifact: 'ex-1',
          sourceIp: '198.51.100.20',
        })
        assert.equal(result.accepted, false)
        if (!result.accepted) assert.equal(result.rejection.reason, 'token_mismatch')
        assert.equal(relay.status().delivered, 0)
        assert.equal(relay.status().rejected, 1)
        const logged = relay.rejections()
        assert.equal(logged[0].event, 'oob_rejected')
        assert.equal(logged[0].reason, 'token_mismatch')
      } finally {
        relay.close()
      }
    })

    test('callback from a non-allowlisted source is rejected', () => {
      const clock = new FakeClock()
      const relay = new OobRelay({ now: clock.now })
      try {
        relay.registerCanary({ token: tokenA, canaryId: 'canary-1', runId: 'run-1' })
        relay.subscribe({ ...binding(), allowlist: ['198.51.100.0/24'] })
        const rejected = relay.recordCallback({
          token: tokenA,
          artifact: 'ex-proof-1',
          sourceIp: '203.0.113.50',
        })
        assert.equal(rejected.accepted, false)
        if (!rejected.accepted) assert.equal(rejected.rejection.reason, 'source_not_allowlisted')
        const allowed = relay.recordCallback({
          token: tokenA,
          artifact: 'ex-proof-1',
          sourceIp: '::ffff:198.51.100.7',
        })
        assert.equal(allowed.accepted, true)
        assert.equal(ipInAllowlist('10.1.2.3', ['10.0.0.0/8']), true)
        assert.equal(ipInAllowlist('11.1.2.3', ['10.0.0.0/8']), false)
      } finally {
        relay.close()
      }
    })

    test('callback must carry the causal artifact bound to the subscription', () => {
      const relay = new OobRelay()
      try {
        relay.registerCanary({ token: tokenA, canaryId: 'canary-1', runId: 'run-1' })
        relay.subscribe({ ...binding(), artifact: 'ex-proof-1' })
        const missing = relay.recordCallback({ token: tokenA, sourceIp: '198.51.100.8' })
        assert.equal(missing.accepted, false)
        if (!missing.accepted) assert.equal(missing.rejection.reason, 'artifact_missing')
        const wrong = relay.recordCallback({ token: tokenA, artifact: 'ex-other', sourceIp: '198.51.100.8' })
        assert.equal(wrong.accepted, false)
        if (!wrong.accepted) assert.equal(wrong.rejection.reason, 'artifact_mismatch')
        const good = relay.recordCallback({
          token: tokenA, artifact: 'ex-proof-1', sourceIp: '198.51.100.8', callbackId: 'cb-artifact-ok',
        })
        assert.equal(good.accepted, true)
      } finally {
        relay.close()
      }
    })
  })

  // ============================================================================
  // Relay profiles: loopback default, fail-closed public profile
  // ============================================================================

  describe('v6 OOB: relay profiles', () => {
    test('loopback mode is the default and never opens public listeners', async () => {
      const broker = new CanaryBroker()
      try {
        assert.equal(broker.relayProfile().mode, 'loopback')
        assert.equal(broker.relayProfile().publicEnabled, false)

        const info = await broker.startListener({ host: '127.0.0.1', port: 0 })
        assert.equal(info.running, true)
        assert.equal(info.host, '127.0.0.1')
        assert.ok(info.localBaseUrl?.startsWith('http://127.0.0.1:'))
        assert.equal(info.publicProfileActive, false)
        assert.equal(info.httpsRunning, false)
        assert.equal(info.dnsTcpRunning, false)
        assert.equal(broker.relayProfile().mode, 'loopback')

        const canary = broker.mintCanary('run-local', 'ssrf-probe', 'https://target.example')
        assert.equal(canary.synthetic, false)
        const response = await fetch(`${canary.httpUrl}?probe=ok`, { signal: AbortSignal.timeout(5_000) })
        assert.equal(response.status, 200)
        assert.equal(await response.text(), 'kovo-canary-ok')
        assert.equal(broker.checkCanary(canary.token).hit, true)

        const status = broker.relayStatus()
        assert.equal(status.mode, 'loopback')
        assert.equal(status.delivered, 1)
        assert.equal(status.listener.publicProfileActive, false)
      } finally {
        await broker.stopListener()
        broker.closeOob()
      }
    })

    test('public profile refuses to activate without explicit operator config', async () => {
      const previous = process.env.KOVO_OOB_PUBLIC
      delete process.env.KOVO_OOB_PUBLIC
      const broker = new CanaryBroker()
      try {
        const defaults = resolveOobRelayProfile({}, {})
        assert.equal(defaults.mode, 'loopback')
        assert.equal(defaults.publicEnabled, false)
        assert.throws(() => assertPublicProfileStartable(defaults), OobProfileError)
        await assert.rejects(broker.startPublicProfile(), OobProfileError)

        // Explicitly requested but incomplete: stays in public mode but fails closed.
        const incomplete = resolveOobRelayProfile(
          { enabled: true, publicBaseUrl: 'http://oob.example' },
          {},
        )
        assert.equal(incomplete.mode, 'public')
        assert.equal(incomplete.publicEnabled, false)
        assert.ok(incomplete.problems.some(problem => problem.includes('https')))
        assert.ok(incomplete.problems.some(problem => problem.includes('DNS')))
        assert.throws(() => assertPublicProfileStartable(incomplete), OobProfileError)

        // Complete operator config (ACME hook + authoritative DNS hook) becomes startable.
        const complete = resolveOobRelayProfile({
          enabled: true,
          publicBaseUrl: 'https://oob.example',
          https: { acme: { loadCertificate: async () => ({ cert: 'cert', key: 'key' }) } },
          dns: { domain: 'oob.example', provider: { resolve: () => null } },
        }, {})
        assert.equal(complete.publicEnabled, true)
        assert.equal(complete.https.certificate, 'acme-hook')
        assert.equal(complete.dns.authoritative, true)
        assert.doesNotThrow(() => assertPublicProfileStartable(complete))
      } finally {
        if (previous === undefined) delete process.env.KOVO_OOB_PUBLIC
        else process.env.KOVO_OOB_PUBLIC = previous
        await broker.stopListener()
        broker.closeOob()
      }
    })

    test('setting a public base URL does not auto-open public listeners', async () => {
      const broker = new CanaryBroker()
      try {
        const info = await broker.startListener({ host: '127.0.0.1', port: 0, publicBaseUrl: 'https://oob.example' })
        assert.equal(info.publicProfileActive, false)
        assert.equal(info.httpsRunning, false)
        assert.doesNotMatch(info.localBaseUrl ?? '', /oob\.example/)
      } finally {
        await broker.stopListener()
        broker.closeOob()
      }
    })

    test('explicit operator config activates the public profile and serves the ACME hook', async () => {
      const acmeCalls: string[] = []
      const broker = new CanaryBroker()
      try {
        const info = await broker.startPublicProfile({ https: false, dnsTcp: false }, {
          enabled: true,
          publicBaseUrl: 'https://oob.example',
          http: { host: '127.0.0.1', port: 0 },
          https: {
            port: 0,
            acme: {
              loadCertificate: async () => ({ cert: 'unused', key: 'unused' }),
              answerHttpChallenge: path => {
                acmeCalls.push(path)
                return { body: 'acme-token-value' }
              },
            },
          },
          dns: {
            domain: 'oob.example',
            host: '127.0.0.1',
            udpPort: 0,
            tcpPort: 0,
            provider: { resolve: () => null },
          },
        })
        assert.equal(info.publicProfileActive, true)
        assert.ok(info.localBaseUrl)

        const challenge = await fetch(`${info.localBaseUrl}/.well-known/acme-challenge/token`, {
          signal: AbortSignal.timeout(5_000),
        })
        assert.equal(challenge.status, 200)
        assert.equal(await challenge.text(), 'acme-token-value')
        assert.deepEqual(acmeCalls, ['/.well-known/acme-challenge/token'])

        const canary = broker.mintCanary('run-public', 'oob-probe', 'https://target.example')
        const callback = await fetch(`${info.localBaseUrl}/c/${canary.token}`, { signal: AbortSignal.timeout(5_000) })
        assert.equal(await callback.text(), 'kovo-canary-ok')
        assert.equal(broker.checkCanary(canary.token).hit, true)
        assert.equal(broker.relayStatus().publicEnabled, true)
      } finally {
        await broker.stopListener()
        broker.closeOob()
      }
    })
  })

  // ============================================================================
  // Authoritative DNS hooks (TXT + A), UDP provider interface
  // ============================================================================

  function dnsQuery(id: number, name: string, type: number): Buffer {
    const labels = name.split('.').filter(Boolean)
    const qname = Buffer.concat([
      ...labels.map(label => Buffer.concat([Buffer.from([label.length]), Buffer.from(label, 'ascii')])),
      Buffer.from([0]),
    ])
    const header = Buffer.alloc(12)
    header.writeUInt16BE(id, 0)
    header.writeUInt16BE(0x0100, 2)
    header.writeUInt16BE(1, 4)
    const tail = Buffer.alloc(4)
    tail.writeUInt16BE(type, 0)
    tail.writeUInt16BE(1, 2)
    return Buffer.concat([header, qname, tail])
  }

  function udpQuery(port: number, message: Buffer): Promise<Buffer> {
    return new Promise((resolve, reject) => {
      const socket = createSocket('udp4')
      const timer = setTimeout(() => {
        socket.close()
        reject(new Error('DNS query timed out'))
      }, 3_000)
      socket.on('message', response => {
        clearTimeout(timer)
        socket.close()
        resolve(response)
      })
      socket.on('error', error => {
        clearTimeout(timer)
        socket.close()
        reject(error)
      })
      socket.send(message, port, '127.0.0.1')
    })
  }

  describe('v6 OOB: authoritative DNS hooks', () => {
    test('DNS provider hook is invoked for TXT and A queries', async () => {
      const calls: Array<{ name: string; type: number; typeName: string }> = []
      const provider: OobDnsProvider = {
        name: 'test-authoritative',
        resolve: query => {
          calls.push({ name: query.name, type: query.type, typeName: query.typeName })
          if (query.type === 16) return { type: 'TXT', value: 'kovo-canary-ok' } satisfies OobDnsAnswer
          if (query.type === 1) return { type: 'A', value: '127.0.0.1' } satisfies OobDnsAnswer
          return null
        },
      }

      const relay = new OobRelay({
        profile: { enabled: true, publicBaseUrl: 'https://oob.example', dns: { domain: 'oob.example', provider } },
      })
      try {
        const txt = await relay.resolveDns({ name: 'verify.oob.example', type: 16, typeName: 'TXT' })
        assert.deepEqual(txt, { type: 'TXT', value: 'kovo-canary-ok' })
        const address = await relay.resolveDns({ name: 'verify.oob.example', type: 1, typeName: 'A' })
        assert.deepEqual(address, { type: 'A', value: '127.0.0.1' })
        assert.deepEqual(calls.map(call => call.typeName), ['TXT', 'A'])
      } finally {
        relay.close()
      }

      const broker = new CanaryBroker({ dnsDomain: 'oob.example' })
      try {
        const info = await broker.startListener({
          host: '127.0.0.1',
          port: 0,
          enableDns: true,
          dnsHost: '127.0.0.1',
          dnsPort: 0,
          dnsDomain: 'oob.example',
          dnsProvider: provider,
        })
        assert.ok(info.dnsPort)
        const before = calls.length

        const txtResponse = await udpQuery(info.dnsPort!, dnsQuery(0x1234, 'verify.oob.example', 16))
        assert.equal(txtResponse.readUInt16BE(0), 0x1234)
        assert.equal(txtResponse.readUInt16BE(6), 1) // ANCOUNT
        const aResponse = await udpQuery(info.dnsPort!, dnsQuery(0x5678, 'verify.oob.example', 1))
        assert.equal(aResponse.readUInt16BE(6), 1)

        assert.equal(calls.length - before, 2)
        assert.deepEqual(calls.slice(-2).map(call => call.typeName), ['TXT', 'A'])
      } finally {
        await broker.stopListener()
        broker.closeOob()
      }
    })
  })
})
