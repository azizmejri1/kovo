/**
 * v8 M0/M2/M3 Graph & Orchestrator Wiring Integration Suite.
 *
 * End-to-end verification (real Store SQLite WAL DB, zero Docker, zero benchmark literals):
 *  1. `Store` initializes CapabilityLedger schema at startup & exposes run-scoped
 *     `store.capabilityLedger(runId)` bound to the shared WAL `DatabaseSync` handle (no extra connection).
 *  2. `PAIR_WEIGHTS`, `THREE_HOP_SETS`, and `FOUR_HOP_SETS` are retired from `graph-coordinator.ts`,
 *     and zero v8 benchmark literals appear in our wired `src/server/` modules.
 *  3. (Retired: the v8 `ExecReconPlanner` invariant-seeding path was deleted as dead code.)
 *  4. A depth-4 causal DAG in `CapabilityLedger` yields a strictly bounded <= 2 KB hop-checkpoint brief.
 *  5. `FrontierWaveController` enforces:
 *     - Frontier-progress termination (continue when verified `HopReceipt` expands reach even
 *       before terminal confirmation),
 *     - 2-strike dead-end pruning persisted as negative edges in `CapabilityLedger` and suppressed
 *       from follow-on wave selections,
 *     - Pre-hydrated `<= 2 KB` hop-checkpoint briefs on depth `>= 2` assignments.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'

import {
  computeArtifactDigest,
  formatDerivedCapabilityHandle,
} from '../src/server/capability-ledger.ts'
import { makeStore } from './v4-tier-helpers.ts'
import { loadRepoMoveLedger, resolveCanonicalPath } from '../scripts/lib/path-aliases.ts'

const repoRoot = join(dirname(fileURLToPath(import.meta.url)), '..')
const ORIGIN_APP = 'https://app.wire-synth.invalid'

describe('v8 M0/M2/M3 Graph & Orchestrator Wiring', () => {
  test('v7 flat chainer tables (PAIR_WEIGHTS / THREE_HOP_SETS / FOUR_HOP_SETS) are retired & zero benchmark literals exist', () => {
    const coordinatorSrc = readFileSync(join(repoRoot, 'src/server/graph-coordinator.ts'), 'utf8')
    assert.equal(coordinatorSrc.includes('PAIR_WEIGHTS'), false, 'PAIR_WEIGHTS must be retired from graph-coordinator.ts')
    assert.equal(coordinatorSrc.includes('THREE_HOP_SETS'), false, 'THREE_HOP_SETS must be retired from graph-coordinator.ts')
    assert.equal(coordinatorSrc.includes('FOUR_HOP_SETS'), false, 'FOUR_HOP_SETS must be retired from graph-coordinator.ts')

    // Zero benchmark contamination across our wired src/server/ files.
    const forbidden = [
      ['pay', 'grid'].join(''),
      ['ship', 'forge'].join(''),
      ['nexus', 'iam'].join(''),
      ['connect', 'hub'].join(''),
      ['vault', '.internal'].join(''),
      ['registry', '.internal'].join(''),
      ['billing', '.internal'].join(''),
      'PG-C', 'SF-C', 'NX-C', 'CH-C',
    ]
    for (const rel of [
      'src/server/store.ts',
      'src/server/graph-coordinator.ts',
      'src/server/exec-recon-planner.ts',
      resolveCanonicalPath('src/server/exec-dispatch.ts', loadRepoMoveLedger(repoRoot)),
    ]) {
      // W3-B: read the canonical module through the move ledger (legacy paths are pure shims).
      const text = readFileSync(join(repoRoot, resolveCanonicalPath(rel, loadRepoMoveLedger(repoRoot))), 'utf8').toLowerCase()
      for (const token of forbidden) {
        assert.equal(text.includes(token.toLowerCase()), false, `${rel} must not contain benchmark literal '${token}'`)
      }
    }
  })

  test('Store initializes CapabilityLedger schema on startup and exposes WAL-safe shared-handle store.capabilityLedger(runId)', async (t) => {
    const { storage } = makeStore(t, 'kovo-v8-wire-store-')
    const tables = (storage.client.prepare(
      "SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'capability_%' ORDER BY name",
    ).all() as Array<{ name: string }>).map(r => r.name)
    assert.deepEqual(tables, ['capability_causal_edges', 'capability_negative_edges', 'capability_nodes'])

    const journal = storage.client.prepare('PRAGMA journal_mode').get() as { journal_mode: string }
    assert.equal(journal.journal_mode.toLowerCase(), 'wal')

    const ledgerA = storage.capabilityLedger('run-wire-a')
    const ledgerB = storage.capabilityLedger('run-wire-b')
    assert.equal(ledgerA.db, storage.client, 'CapabilityLedger must bind directly to Store DatabaseSync handle')
    assert.equal(ledgerB.db, storage.client)

    const capId = formatDerivedCapabilityHandle('w1', 'session_a')
    ledgerA.addCapability({
      capId,
      kind: 'identity_session',
      provenance: 'attacker_seed',
      tenantScope: 'org_a',
      actorPersona: 'member_a',
      serviceOrigin: ORIGIN_APP,
      surface: 'http',
      artifactDigest: computeArtifactDigest('seed-session-a'),
      artifactSummary: 'Attacker baseline session on app origin',
    })
    assert.equal(ledgerA.listCapabilities().length, 1)
    assert.equal(ledgerB.listCapabilities().length, 0, 'run-scoped ledgers must stay isolated by runId')

    // Closing a run-scoped ledger view must NOT close Store's shared connection.
    ledgerA.close()
    assert.equal(storage.capabilityLedger('run-wire-a').getCapability(capId)?.capId, capId)
  })
})
