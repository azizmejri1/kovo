/**
 * Storage/core layer DAG guard (Council 15 Phase 1).
 *
 * `core/**` must import only `shared`/`core`; `storage/**` (+ the flat `store.ts` facade) may not
 * grow new upward edges into `app`/`orchestration`/`verify`/`boundary`; `receipt-export.ts` (app)
 * may not import `ui`. The lifecycle transition contract, OOB drain registry, and store primitives
 * now live in `src/server/core/ports/` (SQL co-transitions + crash recovery in
 * `storage/repos/lifecycle-persistence.ts`), and their upper-layer modules re-export the SAME
 * bindings (one authoritative path, no forked registries).
 */
import assert from 'node:assert/strict'
import { readdirSync } from 'node:fs'
import { join, relative, resolve } from 'node:path'
import test, { describe } from 'node:test'
import { fileURLToPath } from 'node:url'
import { DEFAULT_LAYER_MAP, loadLayerMap } from '../scripts/check-extension-footprint.ts'
import { createLayerResolver } from '../scripts/check-layer-boundaries.ts'
import { extractResolvedImports, loadResolverConfig } from '../scripts/lib/ts-imports.ts'
import * as lifecyclePort from '../src/server/core/ports/lifecycle.ts'
import * as oobPort from '../src/server/core/ports/oob-drain.ts'
import * as primitives from '../src/server/core/ports/store-primitives.ts'
import * as lifecycle from '../src/server/lifecycle.ts'
import * as oobDrain from '../src/server/orchestration/assignments/oob-drain.ts'
import * as lifecyclePersistence from '../src/server/storage/repos/lifecycle-persistence.ts'
import * as storeSession from '../src/server/storage/store-session.ts'
import * as sharedCurl from '../src/shared/curl-parser.ts'
import * as uiCurl from '../src/components/curl-parser.ts'

const root = resolve(fileURLToPath(import.meta.url), '../..')
const map = loadLayerMap(join(root, DEFAULT_LAYER_MAP))
const resolver = createLayerResolver(map)
const config = loadResolverConfig(root)

function walk(dirRel: string): string[] {
  return readdirSync(join(root, dirRel), { withFileTypes: true, recursive: true })
    .filter(d => d.isFile() && /\.tsx?$/.test(d.name) && !d.name.endsWith('.d.ts'))
    .map(d => relative(root, join(d.parentPath, d.name)).split('\\').join('/'))
    .sort()
}

interface Edge { from: string; to: string; kind: 'value' | 'typeOnly'; toLayer: string }

function forbiddenEdges(files: readonly string[]): Edge[] {
  const out: Edge[] = []
  for (const from of files) {
    const fromLayer = resolver.layerOf(from)
    assert.ok(fromLayer, `${from} has no layer assignment`)
    const allow = map.allow[fromLayer]!
    for (const e of extractResolvedImports(from, config)) {
      if (!e.resolved || !e.isLocal) continue
      const toLayer = resolver.layerOf(e.resolved)
      if (!toLayer || toLayer === fromLayer) continue
      const kind = e.kind === 'value' ? 'value' : 'typeOnly'
      const ok = allow.value.includes(toLayer) || (kind === 'typeOnly' && allow.typeOnly.includes(toLayer))
      if (!ok) out.push({ from, to: e.resolved, kind, toLayer })
    }
  }
  return out
}

/** Known storage-layer debt whose upper-layer target is outside this stream's lease. Shrink-only. */
const KNOWN_STORAGE_DEBT = new Set([
  'src/server/storage/repos/runs.ts -> src/server/assignment-claim.ts',
  'src/server/storage/repos/runs.ts -> src/server/boundary/transport/approval-judge.ts',
  'src/server/storage/repos/runs.ts -> src/server/report-evidence.ts',
  'src/server/storage/store-projects.ts -> src/server/boundary/custody/vault.ts',
  'src/server/storage/store-session.ts -> src/server/access-policy-checks.ts',
  'src/server/storage/store-session.ts -> src/server/response-checks.ts',
  'src/server/store.ts -> src/server/boundary/custody/vault.ts',
])

describe('storage/core layer DAG', () => {
  test('core/** (including core/ports) imports only shared and core', () => {
    const files = walk('src/server/core')
    assert.ok(files.includes('src/server/core/ports/lifecycle.ts'))
    assert.deepEqual(forbiddenEdges(files), [])
  })

  test('storage/** and the store facade add no upward edges; lifecycle/OOB drain edges stay inverted', () => {
    const edges = forbiddenEdges([...walk('src/server/storage'), 'src/server/store.ts'])
    const unexpected = edges.map(e => `${e.from} -> ${e.to}`).filter(k => !KNOWN_STORAGE_DEBT.has(k))
    assert.deepEqual(unexpected, [])
    assert.ok(!edges.some(e => e.toLayer === 'app' && e.to === 'src/server/lifecycle.ts'))
    assert.ok(!edges.some(e => e.toLayer === 'orchestration' && e.to.endsWith('/oob-drain.ts')))
  })

  test('receipt-export (app) never imports ui', () => {
    assert.deepEqual(forbiddenEdges(['src/server/receipt-export.ts']).filter(e => e.toLayer === 'ui'), [])
  })
})

describe('inverted modules re-export one authoritative binding', () => {
  test('lifecycle facade re-exports the core contract and the storage persistence half', () => {
    assert.equal(lifecycle.validateLifecycleTransition, lifecyclePort.validateLifecycleTransition)
    assert.equal(lifecycle.applyRunStatusCoTransitions, lifecyclePersistence.applyRunStatusCoTransitions)
    assert.equal(lifecycle.reconcilePersistedCrashRecovery, lifecyclePersistence.reconcilePersistedCrashRecovery)
    assert.equal(lifecycle.LIFECYCLE_TRANSITION_TABLES, lifecyclePort.LIFECYCLE_TRANSITION_TABLES)
    const key = {}
    lifecyclePort.recordStoreStartupReclaimedContainers(key, [{ runId: 'run-a', containerName: 'c-1' }])
    assert.equal(lifecycle.isStoreStartupRecovered(key), true)
    assert.deepEqual(lifecycle.consumeStoreStartupReclaimedContainers(key), [{ runId: 'run-a', containerName: 'c-1' }])
  })

  test('storage-facing OOB drain port sees and cancels drains owned by orchestration', async () => {
    assert.equal(oobDrain.isDeletedRunRaceError, oobPort.isDeletedRunRaceError)
    const runId = 'run-oob-registry'
    let polls = 0
    const relay: oobDrain.OobDrainRelay = {
      promoteLate: () => [],
      pending: () => { polls += 1; return [{}] },
    }
    const drained = oobDrain.drainPendingOob(relay, runId, { graceMs: 60_000, pollMs: 5 })
    assert.equal(oobPort.isOobDrainActive(runId), true)
    oobPort.cancelOobDrainForRun(runId)
    const result = await drained
    assert.ok(polls >= 1)
    assert.equal(result.remaining, 1)
    assert.equal(oobPort.isOobDrainActive(runId), false)
  })

  test('store-session and the curl-parser shim re-export the lower-layer primitives', () => {
    assert.equal(storeSession.verificationClassForFinding, primitives.verificationClassForFinding)
    assert.equal(storeSession.safeJsonParse, primitives.safeJsonParse)
    assert.equal(uiCurl.normalizeCurlHttpMethod, sharedCurl.normalizeCurlHttpMethod)
    assert.equal(primitives.verificationClassForFinding({ status: 'open', reason: 'awaiting callback' } as never), 'pending_oob')
    assert.throws(() => primitives.assertConfirmedVerificationClass('confirmed', 'static_advisory'), /runtime_confirmed/)
  })
})
