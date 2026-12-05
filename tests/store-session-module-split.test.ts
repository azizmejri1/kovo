/**
 * Store-session module split: `storage/store-session.ts` is a store-owned facade over cohesive
 * `store-session-*.ts` leaves. `StoreSession` is the most-derived class of the base-first chain
 * `StoreSessionCore` -> `StoreSessionArtifacts` -> `StoreSession`; every raw SQLite write path stays
 * on the facade class. These checks pin the chain shape and prove the facade re-exports the leaf
 * bindings unchanged. A real store then dispatches through every layer.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { StoreSessionArtifacts } from '../src/server/storage/store-session-artifacts.ts'
import * as core from '../src/server/storage/store-session-core.ts'
import * as files from '../src/server/storage/store-session-files.ts'
import * as rows from '../src/server/storage/store-session-rows.ts'
import * as tenant from '../src/server/storage/store-session-tenant.ts'
import * as facade from '../src/server/storage/store-session.ts'
import { Store } from '../src/server/store.ts'

type Ctor = abstract new (...args: never[]) => unknown

function chainOf(leaf: Ctor): Ctor[] {
  const out: Ctor[] = []
  for (let c: Ctor | null = leaf; c && c !== Object; c = Object.getPrototypeOf(c) as Ctor | null) {
    if (c === Function.prototype) break
    out.unshift(c)
  }
  return out
}

const ownMethods = (c: Ctor) =>
  Object.getOwnPropertyNames(c.prototype).filter(name => name !== 'constructor')

const CHAIN = [core.StoreSessionCore, StoreSessionArtifacts, facade.StoreSession]

/** Every `DbSession` method; both session implementations must expose all of them. */
const DB_SESSION_METHODS = [
  'transaction',
  'afterCommit',
  'operate',
  'ensureHighConcurrencyPragmas',
  'flushNow',
  'enqueueExchange',
  'tableExists',
  'hasCascadeSchema',
  'countRunRows',
  'effectiveRunTenant',
  'requireProject',
  'requireRun',
  'listProjectPersonas',
  'event',
  'message',
  'onRunEvent',
  'onWake',
  'emitWake',
  'writeArtifactFile',
  'readArtifactFile',
  'writeBlob',
  'readBlob',
  'collectRunCleanupFiles',
  'filterUnreferencedFlatArtifacts',
  'filterUnreferencedTenantBlobs',
  'deleteRunRowsInTx',
  'cleanupRunFilesOnDisk',
] as const

/** Raw SQLite write paths that must stay on the store-owned facade class. */
const FACADE_WRITE_METHODS = [
  'applyExchangeBatch',
  'deleteRunRowsInTx',
  'ensureHighConcurrencyPragmas',
  'message',
  'operate',
]

test('StoreSession is a linear base-first chain with one definition per method', () => {
  assert.deepEqual(chainOf(facade.StoreSession), CHAIN)
  const owner = new Map<string, string>()
  for (const layer of CHAIN) {
    assert.ok(ownMethods(layer).length > 0, `${layer.name} contributes methods`)
    for (const name of ownMethods(layer)) {
      assert.equal(owner.get(name), undefined, `${name} in ${owner.get(name)} and ${layer.name}`)
      owner.set(name, layer.name)
    }
  }
  for (const name of FACADE_WRITE_METHODS) assert.equal(owner.get(name), 'StoreSession', name)
  for (const name of DB_SESSION_METHODS) {
    assert.ok(owner.has(name), `StoreSession implements ${name}`)
    assert.equal(typeof facade.TenantScopedSession.prototype[name], 'function', name)
  }
})

test('facade re-exports every leaf runtime binding by identity', () => {
  const leaves: Record<string, Record<string, unknown>> = { files, rows, tenant }
  leaves.core = { isDeadRunFkError: core.isDeadRunFkError }
  const facadeExports = facade as Record<string, unknown>
  let checked = 0
  for (const [leaf, mod] of Object.entries(leaves)) {
    for (const [name, value] of Object.entries(mod)) {
      assert.ok(Object.hasOwn(facadeExports, name), `facade re-exports ${leaf}.${name}`)
      assert.equal(facadeExports[name], value, `facade.${name} === ${leaf}.${name}`)
      checked += 1
    }
  }
  assert.ok(checked >= 25, `expected the leaf export surface to be re-exported, got ${checked}`)
  assert.equal('StoreSessionCore' in facadeExports, false, 'chain bases stay internal')
  assert.equal('StoreSessionArtifacts' in facadeExports, false, 'chain bases stay internal')
})

test('a real store session dispatches through every chain layer and the tenant wrapper', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-store-session-split-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const store = new Store(dir)
  t.after(() => store.close())
  const { id: projectId } = store.createProject({
    requestId: randomUUID(),
    name: 'store-session split',
    seeds: ['https://session-split.example'],
    environment: 'public',
  })
  const { id: runId } = store.createRun({
    requestId: randomUUID(),
    projectId,
    goal: 'Exercise every store-session layer.',
    sourceMode: 'public',
    capabilityTier: 2,
    budgetUsd: 5,
    budgetRequests: 100,
    maxRpsPerOrigin: 5,
    workerConcurrency: 1,
    workerMaxTurns: 5,
  })
  const session = store.session
  assert.ok(session instanceof facade.StoreSession && session instanceof core.StoreSessionCore)

  // Core layer: lookups, events, queue flush.
  assert.equal(session.requireRun(runId).id, runId)
  assert.equal(session.effectiveRunTenant(runId), 'default')
  assert.equal(session.event(runId, 'note', 'split smoke').runId, runId)
  session.flushNow()

  // Facade write paths: idempotent operation replay and redacted message insert.
  const requestId = randomUUID()
  const first = session.operate({ requestId }, () => ({ id: 'op-1' }))
  assert.deepEqual(
    session.operate({ requestId }, () => ({ id: 'op-2' })),
    first,
  )
  assert.equal(typeof session.message(runId, 'thread-1', 'operator', 'hello'), 'string')
  assert.ok(session.ensureHighConcurrencyPragmas().busyTimeoutMs >= 10_000)

  // Artifacts layer: content-addressed blob round trip through the run-sharded layout.
  const blob = session.writeBlob('split blob body', [], runId)
  assert.match(blob.id, /^blob-[a-f0-9]{64}$/)
  assert.equal(session.readBlob(blob.id, runId), 'split blob body')

  // Tenant wrapper refuses another tenant's run with the facade-exported error class.
  const scoped = new facade.TenantScopedSession(session, 'tenant-b')
  assert.throws(() => scoped.requireRun(runId), facade.TenantIsolationError)

  // Facade deletion + artifacts-layer post-commit cleanup.
  const cleanup = session.transaction(() => session.deleteRunRowsInTx(runId))
  session.cleanupRunFilesOnDisk(
    runId,
    cleanup.sessionIds,
    cleanup.flatArtifactIds,
    cleanup.tenantBlobFiles,
  )
  assert.throws(() => session.requireRun(runId), /Run not found/)
})
