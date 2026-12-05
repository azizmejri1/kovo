/**
 * Store facade split: `src/server/store.ts` re-exports the delete guards, migrations and schema
 * helpers that now live in `src/server/storage/store-facade-*.ts`. Pins binding identity, the
 * ordered v1..v13 migration chain, the injected confirmation-guard hook, and a fresh-open schema.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import * as facade from '../src/server/store.ts'
import * as deleteGuard from '../src/server/storage/store-facade-delete-guard.ts'
import { buildStoreMigrations } from '../src/server/storage/store-facade-migrations.ts'
import type { MigrationContext } from '../src/server/storage/store-session.ts'

const EXPECTED_MIGRATIONS: ReadonlyArray<readonly [number, string]> = [
  [1, 'core_schema'],
  [2, 'v3_sast_surface_patches'],
  [3, 'v4_state_graph_and_telemetry'],
  [4, 'v5_swarm_board_and_resource_samples'],
  [5, 'v6_scale_scope_and_leases'],
  [6, 'v6_findings_provenance_and_guards'],
  [7, 'v7_tenant_isolation_and_audit'],
  [8, 'v8_capability_ledger'],
  [9, 'v9_agent_script_proofs'],
  [10, 'v10_promoted_finding_columns_and_ops_ttl'],
  [11, 'v11_bounded_approval_leases'],
  [12, 'v12_typed_persona_identity'],
  [13, 'v13_run_allow_web_search'],
]

function tempStore(t: { after: (fn: () => void) => void }) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-store-split-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const store = new facade.Store(dir)
  t.after(() => store.close())
  return store
}

/** In-memory migration context: no tables exist, every DDL / column call is a recorded no-op. */
function emptyMigrationContext(): MigrationContext {
  const noop = () => undefined
  const client = { exec: noop, prepare: () => ({ run: noop, all: () => [], get: noop }) }
  return {
    client: client as unknown as MigrationContext['client'],
    tableExists: () => false,
    existingColumns: () => new Set<string>(),
    ensureColumn: () => false,
  }
}

test('store facade re-exports the delete guards as the same bindings', () => {
  assert.equal(facade.RunDeleteBusyError, deleteGuard.RunDeleteBusyError)
  assert.equal(facade.deleteRunWithActiveGuard, deleteGuard.deleteRunWithActiveGuard)
  assert.equal(facade.deleteProjectWithActiveGuard, deleteGuard.deleteProjectWithActiveGuard)
  const busy = new facade.RunDeleteBusyError(['run-a', 'run-b'])
  assert.equal(busy.code, 'RUN_DELETE_BUSY')
  assert.equal(busy.status, 409)
  assert.deepEqual(busy.activeRunIds, ['run-a', 'run-b'])
  assert.match(busy.message, /run-a, run-b/)
})

test('Store.migrations is the ordered contiguous v1..v13 chain assembled by the facade sub-modules', () => {
  const steps = facade.Store.migrations.map(step => [step.version, step.name] as const)
  assert.deepEqual(steps, EXPECTED_MIGRATIONS)
  const rebuilt = buildStoreMigrations({ installConfirmationGuards: () => undefined })
  assert.deepEqual(
    rebuilt.map(step => [step.version, step.name] as const),
    EXPECTED_MIGRATIONS,
  )
})

test('confirmation-guard hook is injected into exactly the v6 and v10 migrations', () => {
  const calls: number[] = []
  let current = 0
  const steps = buildStoreMigrations({ installConfirmationGuards: () => void calls.push(current) })
  const ctx = emptyMigrationContext()
  for (const step of steps) {
    current = step.version
    step.up(ctx)
  }
  assert.deepEqual(calls, [6, 10])
})

test('fresh Store open stamps v13 and passes fail-closed schema verification', t => {
  const store = tempStore(t)
  assert.equal(store.migrationReport.toVersion, 13)
  const version = store.client.prepare('PRAGMA user_version').get() as { user_version: number }
  assert.equal(version.user_version, 13)
  assert.doesNotThrow(() => store.verifySchema())
  const triggers = store.client
    .prepare(
      "SELECT name FROM sqlite_master WHERE type = 'trigger' AND name LIKE 'findings_%' ORDER BY name",
    )
    .all() as Array<{ name: string }>
  assert.deepEqual(
    triggers.map(row => row.name),
    [
      'findings_confirmation_evidence_insert',
      'findings_confirmation_evidence_update',
      'findings_sync_promoted_insert',
      'findings_sync_promoted_update',
    ],
  )
})

test('deleteProjectWithActiveGuard through the facade removes an idle project', async t => {
  const store = tempStore(t)
  const { id: projectId } = store.createProject({
    requestId: randomUUID(),
    name: 'store split delete',
    seeds: ['https://split.example'],
    environment: 'public',
  })
  let wakes = 0
  const exec = { wake: () => void wakes++, getLabTargetHandle: () => null }
  const lab = { getTarget: () => null, stopLabTarget: async () => undefined }
  const result = await facade.deleteProjectWithActiveGuard(store, exec, lab, { projectId })
  assert.deepEqual(result, { deleted: true, projectId, deletedRuns: 0 })
  assert.equal(wakes, 1)
  const missing = await facade.deleteProjectWithActiveGuard(store, exec, lab, { projectId })
  assert.deepEqual(missing, { deleted: false, projectId, deletedRuns: 0 })
})
