/**
 * Discovery forbidden-edge elimination guard (Council 15 Phase 2B).
 *
 * `world-graph.ts` reads the dead-end strike limit from `core/ports/discovery-misc.ts` (shared with
 * `frontier-scheduler.ts`, which re-exports the SAME binding), and `deterministic-engine.ts` types
 * persona privileges with the shared `PersonaPrivilege` union instead of the kernel `RoleName`.
 * Neither discovery module may import `kernel`/`orchestration` again.
 */
import assert from 'node:assert/strict'
import { join, resolve } from 'node:path'
import test, { describe } from 'node:test'
import { fileURLToPath } from 'node:url'
import { DEFAULT_LAYER_MAP, loadLayerMap } from '../scripts/check-extension-footprint.ts'
import { createLayerResolver } from '../scripts/check-layer-boundaries.ts'
import { extractResolvedImports, loadResolverConfig } from '../scripts/lib/ts-imports.ts'
import { DEAD_END_STRIKE_LIMIT as coreStrikeLimit } from '../src/server/core/ports/discovery-misc.ts'
import { deriveOpenChainHypotheses } from '../src/server/discovery/graph/world-graph.ts'
import type { WorldGraphFactInput } from '../src/server/discovery/graph/world-graph.ts'
import { DEAD_END_STRIKE_LIMIT as schedulerStrikeLimit } from '../src/server/frontier-scheduler.ts'

const root = resolve(fileURLToPath(import.meta.url), '../..')
const resolver = createLayerResolver(loadLayerMap(join(root, DEFAULT_LAYER_MAP)))
const config = loadResolverConfig(root)

/** Every cross-layer import target layer (value + typeOnly) of `file`. */
function importedLayers(file: string): Set<string> {
  const fromLayer = resolver.layerOf(file)
  assert.ok(fromLayer, `${file} has no layer assignment`)
  const out = new Set<string>()
  for (const e of extractResolvedImports(file, config)) {
    if (!e.resolved || !e.isLocal) continue
    const toLayer = resolver.layerOf(e.resolved)
    if (toLayer && toLayer !== fromLayer) out.add(toLayer)
  }
  return out
}

describe('discovery -> kernel/orchestration edge elimination', () => {
  test('world-graph and deterministic-engine import no kernel/orchestration/engine/app module', () => {
    for (const file of [
      'src/server/discovery/graph/world-graph.ts',
      'src/server/discovery/detectors/deterministic-engine.ts',
    ]) {
      const upward = [...importedLayers(file)].filter(layer =>
        ['kernel', 'orchestration', 'engine', 'app'].includes(layer),
      )
      assert.deepEqual(upward, [], file)
    }
  })

  test('core/ports/discovery-misc.ts imports only shared/core', () => {
    const layers = [...importedLayers('src/server/core/ports/discovery-misc.ts')]
    assert.deepEqual(
      layers.filter(l => l !== 'shared' && l !== 'core'),
      [],
    )
  })

  test('frontier-scheduler re-exports the single core strike limit', () => {
    assert.equal(schedulerStrikeLimit, coreStrikeLimit)
    assert.equal(coreStrikeLimit, 2)
  })

  test('world-graph open-chain hypotheses exhaust at the shared default strike limit', () => {
    const trajectory =
      'Hop 1 (GET /api/v1/alpha, svc/alpha.ts:10, sink) -> Hop 2 (POST /api/v1/beta, svc/beta.ts:11, sink)'
    const suspect: WorldGraphFactInput = {
      id: 'fact-chain-a',
      origin: 'https://app.example.test',
      kind: 'code_audit_suspect',
      summary: `Ownership boundary trajectory: ${trajectory}`,
      data: { subkind: 'code_audit_suspect', hypothesis: trajectory },
    }
    const exhaustedAfter = (terminalSteps: number): boolean[] =>
      deriveOpenChainHypotheses({
        suspects: [suspect],
        verifiedEndpoints: ['/api/v1/alpha'],
        steps: Array.from({ length: terminalSteps }, () => ({
          status: 'blocked',
          dependsOnFactIds: ['fact-chain-a'],
        })),
      }).map(h => h.exhausted)
    assert.deepEqual(exhaustedAfter(coreStrikeLimit - 1), [false])
    assert.deepEqual(exhaustedAfter(coreStrikeLimit), [true])
  })
})
