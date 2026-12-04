/**
 * C8-S5 — fail-closed StageResult, transactional evidence_pins GC protection, durable canary outbox,
 * and fail-closed redaction keyrings.
 *
 *  1. Injected SQLITE_BUSY (a second connection holding the write lock) during the GC liveness
 *     snapshot aborts the WHOLE maintenance cycle with 0 evidence rows and 0 orphan files deleted;
 *     once the lock clears, the same cycle prunes normally.
 *  2. A non-busy liveness query fault (corrupt reference JSON / thrown query) also deletes nothing.
 *  3. `evidence_pins` protects pinned evidence from TTL purge; active runs are auto-pinned.
 *  4. Crash-safe canary outbox: OOB + second-order sightings whose promotion faulted stay `observed`
 *     and a restarted broker promotes 100% of them.
 *  5. A keyring LOAD fault throws `RedactionUnavailableError` from SARIF export and the worker session
 *     reader; an EMPTY keyring stays a legitimate export.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, rmSync, utimesSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import { createPersona, newProject, newRun } from '../src/domain.ts'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import { CanaryBroker, resetSecondOrderSurfaceTracking, scanSecondOrderMarkers } from '../src/server/boundary/transport/canary-broker.ts'
import {
  attempt,
  degradeTo,
  loadKeyring,
  RedactionUnavailableError,
  reportDegradedStages,
  requireRedactionKeyring,
  buildRunCompletenessReport,
  StageFaultError,
  stageOk,
} from '../src/server/core/result/stage-result.ts'
import { exportReportSarif } from '../src/server/sarif-export.ts'
import { SqliteCanaryOutbox } from '../src/server/storage/repos/canary-outbox.ts'
import { EvidencePinsRepository } from '../src/server/storage/repos/evidence-pins.ts'
import { StorageMaintenanceController } from '../src/server/storage/storage-maintenance.ts'
import { Store } from '../src/server/store.ts'
import { readWorkerSession } from '../src/server/worker-session-reader.ts'

const ORIGIN = 'https://c8-stage.example.test'
const HOUR_MS = 60 * 60_000
const DAY_MS = 24 * HOUR_MS

function makeTempStore(t: test.TestContext): { dir: string; store: Store } {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-c8s5-'))
  const store = new Store(dir)
  t.after(() => {
    try { store.close() } catch (error) { void error }
    rmSync(dir, { recursive: true, force: true })
  })
  return { dir, store }
}

function setupRun(store: Store, name: string, approvedPersonaIds?: string[], projectId?: string) {
  const pid = projectId ?? store.createProject(newProject.parse({
    requestId: randomUUID(),
    name,
    environment: 'public',
    seeds: [ORIGIN],
  })).id
  const created = store.createRun(newRun.parse({ requestId: randomUUID(), projectId: pid, goal: `Assess ${name}`, capabilityTier: 2 }))
  store.command({ requestId: randomUUID(), runId: created.id, action: 'discover', consent: true })
  const discovered = store.run(created.id)
  store.command({
    requestId: randomUUID(),
    runId: created.id,
    action: 'scope',
    assetIds: discovered.candidates.map(c => c.id),
    expectedScopeRevision: discovered.scopeRevision,
    consent: true,
    capabilityTier: 2,
    ...(approvedPersonaIds ? { approvedPersonaIds } : {}),
  })
  const run = store.run(created.id)
  const asset = run.candidates[0]!
  const worker = store.makeWorker(run, 'investigation', asset, 'C8 Worker', 'Verify fail-closed invariants')
  return { projectId: pid, runId: run.id, run, worker }
}

/** Terminal run with one aged evidence row (TTL-eligible) + one aged orphan scratch file. */
function seedGcCandidates(dir: string, store: Store, now: number) {
  const setup = setupRun(store, `GC ${randomUUID().slice(0, 6)}`)
  const art = store.addArtifact(setup.run, setup.worker, 'observation', 'aged artifact', 'aged-content')
  store.flushNow()
  store.updateRun(setup.runId, { status: 'complete' })
  store.client.prepare('UPDATE evidence SET created_at = ? WHERE id = ?').run(now - 3 * DAY_MS, art.id)
  const orphanDir = join(dir, 'scratch', `orphan-${randomUUID().slice(0, 8)}`)
  mkdirSync(orphanDir, { recursive: true })
  const orphanFile = join(orphanDir, 'stale.tmp')
  writeFileSync(orphanFile, 'stale', 'utf8')
  utimesSync(orphanFile, new Date(now - 2 * HOUR_MS), new Date(now - 2 * HOUR_MS))
  store.flushNow()
  return { ...setup, evidenceId: art.id, orphanFile }
}

const evidenceExists = (store: Store, id: string): boolean =>
  Boolean(store.client.prepare('SELECT 1 AS x FROM evidence WHERE id = ?').get(id))

function controller(store: Store, now: number): StorageMaintenanceController {
  return new StorageMaintenanceController({
    store,
    ttlPolicy: { artifactTtlMs: DAY_MS },
    orphanGraceMs: HOUR_MS,
    walCheckpointIntervalMs: 0,
    maintenanceIntervalMs: 0,
    now: () => now,
  })
}

test('C8-S5 GC: injected SQLITE_BUSY during the liveness snapshot deletes 0 rows and 0 files', (t) => {
  const { dir, store } = makeTempStore(t)
  const now = Date.now()
  const seeded = seedGcCandidates(dir, store, now)
  const maint = controller(store, now)

  // Inject SQLITE_BUSY: a second connection holds the write lock; shrink the store's busy timeout.
  const locker = new DatabaseSync(join(dir, 'kovo.sqlite'))
  t.after(() => { try { locker.close() } catch (error) { void error } })
  store.client.exec('PRAGMA busy_timeout = 1')
  locker.exec('PRAGMA busy_timeout = 1')
  locker.exec('BEGIN IMMEDIATE')

  const report = maint.runMaintenanceCycle({ now })
  assert.equal(report.gcAborted, true, 'liveness fault must abort GC')
  assert.equal(report.ttl, null, 'TTL purge must not run without a liveness snapshot')
  assert.equal(report.operations.deleted, 0)
  assert.equal(report.orphans.scratchFilesDeleted + report.orphans.artifactFilesDeleted + report.orphans.sessionFilesDeleted, 0)
  assert.equal(report.completeness.verdict, 'faulted')
  assert.ok(report.completeness.faultedStages.includes('gc.liveness'))
  assert.ok(report.completeness.failures.some(f => f.code === 'sqlite_busy' && f.transient), 'fault is classified as transient SQLITE_BUSY')
  assert.ok(report.errors.some(e => e.startsWith('liveness: sqlite_busy')))
  assert.notEqual(report.checkpoint.mode, 'truncate', 'aborted GC never escalates to TRUNCATE')
  assert.equal(evidenceExists(store, seeded.evidenceId), true, 'evidence row survives an aborted GC')
  assert.equal(existsSync(seeded.orphanFile), true, 'orphan file survives an aborted GC')

  const stage = maint.sweepOrphansStage({ now })
  assert.equal(stage.status, 'fault')
  assert.throws(() => maint.sweepOrphans({ now }), StageFaultError, 'throwing API fails closed too')
  assert.equal(existsSync(seeded.orphanFile), true)

  // Lock released: the identical cycle now prunes normally (the fault was the only blocker).
  locker.exec('ROLLBACK')
  store.client.exec('PRAGMA busy_timeout = 5000')
  const healthy = maint.runMaintenanceCycle({ now })
  assert.equal(healthy.gcAborted, false)
  assert.deepEqual(healthy.errors, [])
  assert.equal(healthy.completeness.verdict, 'complete')
  assert.equal(evidenceExists(store, seeded.evidenceId), false, 'aged terminal evidence pruned once liveness is known')
  assert.equal(existsSync(seeded.orphanFile), false, 'stale orphan swept once liveness is known')
})

test('C8-S5 GC: corrupt reference JSON or a thrown liveness query aborts with 0 deletions', (t) => {
  const { dir, store } = makeTempStore(t)
  const now = Date.now()
  const seeded = seedGcCandidates(dir, store, now)
  const maint = controller(store, now)

  // (a) A query throws a non-busy error (legacy code swallowed it with `catch {}`).
  const client = store.client as DatabaseSync & { prepare: DatabaseSync['prepare'] }
  const realPrepare = client.prepare.bind(client)
  client.prepare = ((sql: string) => {
    if (/FROM board_members/.test(sql)) throw new Error('disk I/O error')
    return realPrepare(sql)
  }) as DatabaseSync['prepare']
  const thrown = maint.runMaintenanceCycle({ now })
  client.prepare = realPrepare
  assert.equal(thrown.gcAborted, true)
  assert.equal(thrown.completeness.failures[0]?.code, 'exception')
  assert.equal(evidenceExists(store, seeded.evidenceId), true)
  assert.equal(existsSync(seeded.orphanFile), true)

  // (b) A corrupt evidence reference could be protecting live evidence: fail closed.
  const retestCols = store.client.prepare('PRAGMA table_info(retest_runs)').all() as Array<{ name: string }>
  assert.ok(retestCols.some(c => c.name === 'evidence_ids'), 'schema exposes retest_runs.evidence_ids')
  const realPrepare2 = client.prepare.bind(client)
  client.prepare = ((sql: string) => {
    if (/SELECT evidence_ids AS raw FROM retest_runs/.test(sql)) {
      return { all: () => [{ raw: '{not json' }] } as unknown as ReturnType<DatabaseSync['prepare']>
    }
    return realPrepare2(sql)
  }) as DatabaseSync['prepare']
  const corrupt = maint.runMaintenanceCycle({ now })
  client.prepare = realPrepare2
  assert.equal(corrupt.gcAborted, true)
  assert.equal(corrupt.completeness.failures[0]?.code, 'corrupt_reference')
  assert.equal(evidenceExists(store, seeded.evidenceId), true)
  assert.equal(existsSync(seeded.orphanFile), true)
})

test('C8-S5 GC: evidence_pins protect pinned evidence from TTL; active runs are auto-pinned', (t) => {
  const { dir, store } = makeTempStore(t)
  const now = Date.now()
  const seeded = seedGcCandidates(dir, store, now)
  const active = setupRun(store, 'Active pinned run')
  const activeArt = store.addArtifact(active.run, active.worker, 'observation', 'active artifact', 'active-content')
  store.flushNow()
  store.updateRun(active.runId, { status: 'running' })
  const pins = new EvidencePinsRepository(store.client)
  pins.pin({ evidenceId: seeded.evidenceId, runId: seeded.runId, reason: 'report_export', now })

  const maint = controller(store, now)
  const first = maint.runMaintenanceCycle({ now })
  assert.deepEqual(first.errors, [])
  assert.equal(evidenceExists(store, seeded.evidenceId), true, 'pinned evidence survives TTL')
  assert.ok(first.pins.pinned >= 1, 'active-run evidence is pinned inside the snapshot transaction')
  assert.ok(pins.listPinnedEvidenceIds(now).has(activeArt.id))

  // Run finishes -> its active_run pins are released on the next snapshot; explicit pin released too.
  store.updateRun(active.runId, { status: 'complete' })
  assert.equal(pins.unpin(seeded.evidenceId, 'report_export'), 1)
  const second = maint.runMaintenanceCycle({ now })
  assert.ok(second.pins.released >= 1)
  assert.equal(pins.listPinnedEvidenceIds(now).has(activeArt.id), false)
  assert.equal(evidenceExists(store, seeded.evidenceId), false, 'unpinned aged evidence is pruned')

  // Expired pins stop protecting and are pruned in the snapshot transaction.
  pins.pin({ evidenceId: 'ev-expired', reason: 'lease', expiresAt: now - 1, now: now - 10 })
  const third = maint.runMaintenanceCycle({ now })
  assert.ok(third.pins.expired >= 1)
})

test('C8-S5 canary outbox: faulted OOB + second-order promotions are 100% promoted after restart', (t) => {
  const { store } = makeTempStore(t)
  const setup = setupRun(store, 'Canary outbox run')
  resetSecondOrderSurfaceTracking()
  t.after(() => resetSecondOrderSurfaceTracking())

  const broker1 = new CanaryBroker({ storage: store, outbox: new SqliteCanaryOutbox(store.client) })
  const minted = Array.from({ length: 4 }, (_, i) => broker1.mintCanary(setup.runId, `oob-${i}`, ORIGIN, { storage: store, assignmentId: setup.worker.id }))
  const so = broker1.mintSecondOrderCanary({
    runId: setup.runId,
    assignmentId: setup.worker.id,
    injectedOrigin: ORIGIN,
    injectedEndpoint: '/profile',
    injectedParam: 'bio',
    injectedPersona: 'alice',
    storage: store,
  })

  // Crash window: the OOB relay is down and second-order status writes hit SQLITE_BUSY.
  broker1.closeOob()
  const busy = Object.assign(new Error('database is locked'), { code: 'SQLITE_BUSY' })
  const realMark = store.markSecondOrderCanarySurfaced.bind(store)
  store.markSecondOrderCanarySurfaced = (() => { throw busy }) as typeof store.markSecondOrderCanarySurfaced
  minted.forEach((m, i) => broker1.recordCallback(m.token, { remoteIp: `198.51.100.${10 + i}`, path: `/c/${m.token}`, timestamp: 1_700_000_000_000 + i }))
  scanSecondOrderMarkers({ text: `<p>${so.marker}</p>`, runId: setup.runId, assignmentId: setup.worker.id, origin: ORIGIN, endpoint: '/admin/users', persona: 'admin', storage: store })
  store.markSecondOrderCanarySurfaced = realMark

  const outbox = new SqliteCanaryOutbox(store.client)
  const before = outbox.counts()
  assert.equal(before.status, 'ok')
  if (before.status !== 'ok') return
  assert.equal(before.value.observed, minted.length + 1, 'every faulted sighting is durably observed, none lost')
  assert.equal(before.value.promoted, 0)
  assert.equal(store.listSecondOrderCanaries(setup.runId)[0]?.status, 'planted')
  assert.ok(broker1.canaryPersistenceTelemetry().faults > 0, 'faults are counted, never silent')

  // Restart: a fresh broker (fresh in-memory state) recovers the outbox on construction.
  resetSecondOrderSurfaceTracking()
  const broker2 = new CanaryBroker({ storage: store, outbox: new SqliteCanaryOutbox(store.client) })
  t.after(() => { try { broker2.closeOob() } catch (error) { void error } })
  const telemetry = broker2.canaryPersistenceTelemetry()
  assert.equal(telemetry.lastRecovery?.status, 'ok')
  assert.equal(telemetry.lastRecovery?.scanned, minted.length + 1)
  assert.equal(telemetry.lastRecovery?.promoted, minted.length + 1, '100% promoted on restart')
  const after = outbox.counts()
  assert.equal(after.status, 'ok')
  if (after.status !== 'ok') return
  assert.deepEqual(after.value, { observed: 0, promoted: minted.length + 1, dead_letter: 0 })

  for (const m of minted) {
    assert.equal(broker2.checkCanary(m.token, { storage: store, runId: setup.runId }).triggered, true)
    assert.equal(broker2.checkOob({ token: m.token }).callbacks.length, 1, 'callback ingested exactly once by the durable relay')
  }
  assert.equal(store.listSecondOrderCanaries(setup.runId)[0]?.status, 'surfaced', 'second-order sighting promoted after restart')

  // Re-recovery is idempotent: nothing left to promote, no double promotion.
  const again = broker2.recoverOutbox()
  assert.equal(again.status, 'ok')
  if (again.status === 'ok') assert.equal(again.value.scanned, 0)
})

test('C8-S5 canary outbox: repeated promotion faults dead-letter instead of looping forever', (t) => {
  const { store } = makeTempStore(t)
  const outbox = new SqliteCanaryOutbox(store.client, { maxPromotionAttempts: 2 })
  const observed = outbox.observe({ kind: 'oob_callback', runId: null, dedupeKey: 'k1', payload: { bogus: true } })
  assert.equal(observed.status, 'ok')
  const dup = outbox.observe({ kind: 'oob_callback', runId: null, dedupeKey: 'k1', payload: { bogus: true } })
  assert.equal(dup.status === 'ok' && observed.status === 'ok' && dup.value.id === observed.value.id, true, 'observe is idempotent')
  const broker = new CanaryBroker({ storage: store, outbox })
  t.after(() => { try { broker.closeOob() } catch (error) { void error } })
  broker.recoverOutbox()
  const counts = outbox.counts()
  assert.equal(counts.status === 'ok' && counts.value.dead_letter, 1, 'malformed payload dead-letters after the attempt cap')
})

test('C8-S5 redaction: keyring load fault throws RedactionUnavailableError; empty keyring exports', (t) => {
  const { dir, store } = makeTempStore(t)
  const project = store.createProject(newProject.parse({ requestId: randomUUID(), name: 'Keyring', environment: 'public', seeds: [ORIGIN] }))
  const persona = createProjectPersona(store, createPersona.parse({
    requestId: randomUUID(),
    projectId: project.id,
    handle: 'keyring_member',
    roleLabel: 'Keyring Member',
    originAllowlist: [ORIGIN],
    authKind: 'bearer',
    secret: 'c8s5-bearer-secret-value-0001',
  }))
  const withPersona = setupRun(store, 'Keyring persona run', [persona.id], project.id)
  const empty = setupRun(store, 'Keyring empty run', undefined, project.id)

  // Healthy + empty keyrings export.
  assert.ok(exportReportSarif(store, withPersona.runId).content.length > 0)
  assert.ok(exportReportSarif(store, empty.runId).content.length > 0)
  assert.ok(readWorkerSession(store, empty.runId, empty.worker.id))

  // Keyring LOAD fault: credential loses owner-only permissions -> vault refuses to read it.
  const row = store.client.prepare('SELECT credential_id AS cid FROM personas WHERE id = ?').get(persona.id) as { cid: string }
  chmodSync(join(dir, 'credentials', row.cid), 0o644)
  assert.throws(() => exportReportSarif(store, withPersona.runId), RedactionUnavailableError)
  assert.throws(() => readWorkerSession(store, withPersona.runId, withPersona.worker.id), (error: unknown) => {
    assert.ok(error instanceof RedactionUnavailableError)
    assert.deepEqual(error.sources, ['keyring.persona_secrets'])
    assert.equal(error.failures[0]?.code, 'keyring_load_error')
    assert.doesNotMatch(error.message, /c8s5-bearer-secret/)
    return true
  })
  // The empty-keyring run is unaffected by another run's broken persona.
  assert.ok(exportReportSarif(store, empty.runId).content.length > 0)
})

test('C8-S5 StageResult algebra: attempt retries bounded SQLITE_BUSY, keyrings, completeness verdict', () => {
  let calls = 0
  const busy = attempt('unit.busy', () => {
    calls += 1
    if (calls < 3) throw Object.assign(new Error('database is locked'), { code: 'SQLITE_BUSY' })
    return 'ok'
  }, { maxAttempts: 5, backoffMs: 0 })
  assert.equal(busy.status, 'ok')
  assert.equal(busy.status === 'ok' && busy.attempts, 3)

  calls = 0
  const exhausted = attempt('unit.busy', () => { calls += 1; throw Object.assign(new Error('locked'), { errcode: 5 }) }, { maxAttempts: 4, backoffMs: 0 })
  assert.equal(exhausted.status, 'fault')
  assert.equal(calls, 4, 'retry is bounded')
  const nonTransient = attempt('unit.hard', () => { calls += 1; throw new TypeError('boom') }, { maxAttempts: 4, backoffMs: 0 })
  assert.equal(nonTransient.status === 'fault' && nonTransient.failure.attempts, 1, 'non-transient faults never retry')

  const degraded = degradeTo(nonTransient, [] as string[])
  assert.equal(degraded.status, 'degraded')
  const verdict = buildRunCompletenessReport([stageOk('a', 1), degraded])
  assert.equal(verdict.verdict, 'degraded')
  assert.equal(verdict.complete, false)
  assert.deepEqual(verdict.degradedStages, ['unit.hard'])

  assert.equal(loadKeyring('none', () => []).kind, 'empty')
  assert.equal(loadKeyring('some', () => ['s']).kind, 'loaded')
  const failed = loadKeyring('broken', () => { throw new Error('EACCES') })
  assert.equal(failed.kind, 'load_error')
  assert.deepEqual(requireRedactionKeyring([loadKeyring('none', () => [] as string[])]), [])
  assert.throws(() => requireRedactionKeyring([failed]), RedactionUnavailableError)

  const events: Array<{ message: string; detail: Record<string, unknown> }> = []
  const reported = reportDegradedStages([stageOk('v9.ok', 1), degraded], (message, detail) => events.push({ message, detail }))
  assert.equal(reported, 1)
  assert.match(events[0]?.message ?? '', /unit\.hard degraded \(exception\)/)
  assert.doesNotMatch(JSON.stringify(events[0]?.detail), /boom/, 'telemetry carries codes, never raw messages')
})

test('C8-S5 maintenance: canary outbox retention prunes only promoted rows and reports the backlog', (t) => {
  const { store } = makeTempStore(t)
  const now = Date.now()
  const maint = controller(store, now)
  const untouched = maint.runMaintenanceCycle({ now })
  assert.deepEqual(untouched.canaryOutbox, { observed: 0, promoted: 0, deadLetter: 0, pruned: 0 })
  assert.equal(
    store.client.prepare("SELECT 1 AS x FROM sqlite_master WHERE type = 'table' AND name = 'canary_outbox'").get(),
    undefined,
    'maintenance never creates the outbox table on a DB without sightings',
  )

  const old = new SqliteCanaryOutbox(store.client, { now: () => now - 30 * DAY_MS })
  const a = old.observe({ kind: 'oob_callback', dedupeKey: 'old-promoted', payload: {} })
  assert.equal(a.status, 'ok')
  if (a.status === 'ok') old.markPromoted(a.value.id)
  old.observe({ kind: 'oob_callback', dedupeKey: 'old-observed', payload: {} })
  const report = maint.runMaintenanceCycle({ now })
  assert.deepEqual(report.canaryOutbox, { observed: 1, promoted: 0, deadLetter: 0, pruned: 1 })
})
