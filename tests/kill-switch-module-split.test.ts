/**
 * The global kill switch is a facade over cohesive `core/kill-switch/kill-switch-*.ts` sub-modules.
 * These tests pin the backward-compatible public surface (same runtime keys, identical bindings)
 * and walk the moved snapshot parse/merge/read paths once through both the sub-modules and the
 * facade so the wiring cannot drift.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { describe, test } from 'node:test'
import * as snapshot from '../src/server/core/kill-switch/kill-switch-snapshot.ts'
import * as state from '../src/server/core/kill-switch/kill-switch-state.ts'
import * as facade from '../src/server/kill-switch.ts'
import type { KillSwitchState } from '../src/server/kill-switch.ts'

function entry(overrides: Partial<KillSwitchState> = {}): KillSwitchState {
  return { ...state.emptyState(0), ...overrides }
}

describe('kill-switch facade surface', () => {
  test('exports exactly the pre-split runtime symbols', () => {
    assert.deepEqual(Object.keys(facade).sort(), [
      'GlobalKillSwitch',
      'KillSwitchTrippedError',
      'configureGlobalKillSwitch',
      'globalKillSwitch',
    ])
  })

  test('re-exported error is the sub-module original and keeps its shape', () => {
    assert.strictEqual(facade.KillSwitchTrippedError, state.KillSwitchTrippedError)
    const err = new facade.KillSwitchTrippedError(
      entry({ active: true, reason: 'drill', tenantId: 'acme', trippedAt: 7 }),
    )
    assert.equal(err.code, 'KILL_SWITCH_TRIPPED')
    assert.equal(err.name, 'KillSwitchTrippedError')
    assert.equal(err.message, 'Kill switch active (tenant "acme"): drill')
    assert.equal(err.trippedAt, 7)
  })

  test('globalKillSwitch singleton is shared via the process-wide symbol', () => {
    assert.ok(facade.globalKillSwitch instanceof facade.GlobalKillSwitch)
    assert.strictEqual(
      (globalThis as Record<symbol, unknown>)[Symbol.for('kovo.globalKillSwitch')],
      facade.globalKillSwitch,
    )
  })
})

describe('kill-switch state + snapshot sub-modules', () => {
  test('normalizeTenantId trims and maps blanks to global', () => {
    assert.equal(state.normalizeTenantId('  t1 '), 't1')
    assert.equal(state.normalizeTenantId('   '), null)
    assert.equal(state.normalizeTenantId(undefined), null)
  })

  test('mergeExternalSnapshots: higher generation wins, equal generation fails closed', () => {
    const base = { global: entry({ generation: 3 }), tenants: new Map(), generation: 3 }
    const stale = {
      global: entry({ active: true, generation: 2 }),
      tenants: new Map([['t1', entry({ active: true, tenantId: 't1', generation: 2 })]]),
      generation: 2,
    }
    const merged = snapshot.mergeExternalSnapshots(base, stale)
    assert.equal(merged.global.active, false)
    assert.equal(merged.tenants.get('t1')?.active, true)
    assert.equal(merged.generation, 3)
    const tie = snapshot.mergeExternalSnapshots(base, {
      ...stale,
      global: entry({ active: true, generation: 3 }),
    })
    assert.equal(tie.global.active, true)
  })

  test('parseFileSnapshotPayload: legacy single-slot tenant never overwrites global', () => {
    const legacy = snapshot.parseFileSnapshotPayload({ active: true, tenantId: 'acme' }, 4)
    assert.equal(legacy?.global.active, false)
    assert.equal(legacy?.tenants.get('acme')?.generation, 5)
    assert.equal(snapshot.parseFileSnapshotPayload({ tenants: {} }, 0), null)
    assert.throws(() =>
      snapshot.parseFileSnapshotPayload(null as unknown as snapshot.KillSwitchFilePayload, 0),
    )
  })

  test('readDbSnapshot: null before tables exist, tenant rows after a facade trip', () => {
    const db = new DatabaseSync(':memory:')
    try {
      assert.equal(snapshot.readDbSnapshot(db), null)
      const ks = new facade.GlobalKillSwitch({ db })
      ks.trip({ reason: 'tenant drill', tenantId: 'acme', now: 1 })
      const snap = snapshot.readDbSnapshot(db)
      assert.equal(snap?.global.active, false)
      assert.equal(snap?.tenants.get('acme')?.active, true)
    } finally {
      db.close()
    }
  })

  test('facade adopts an externally written file trip through the moved parser', () => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-ks-split-'))
    try {
      const filePath = join(dir, 'kill-switch.json')
      const ks = new facade.GlobalKillSwitch({ filePath, pollIntervalMs: 0 })
      assert.equal(ks.isActive(), false)
      writeFileSync(
        filePath,
        JSON.stringify({ active: true, reason: 'sibling', tenantId: null, generation: 9 }),
      )
      ks.syncFromExternal(true)
      assert.equal(ks.isActive('anyone'), true)
      assert.throws(() => ks.assertAllowed(), facade.KillSwitchTrippedError)
      assert.equal(ks.signal.aborted, true)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
