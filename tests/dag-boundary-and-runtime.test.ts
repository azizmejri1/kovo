/**
 * Boundary/runtime downward-DAG guard (Council 15 Phase 2B).
 *
 * - `boundary/custody/principal.ts` classifies persona privilege through the boundary-owned
 *   `persona-privilege.ts`, never the orchestration `assignment-brief.ts` re-export.
 * - The sandbox runtime mounts the `kovo_verify` RPC root via the wire names hosted in
 *   `core/ports/runtime-and-boundary.ts`; `run-container-pool.ts` imports no kernel/verify value.
 * - The core wire names stay byte-identical to the kernel RPC server's own declarations.
 */
import assert from 'node:assert/strict'
import { join, resolve } from 'node:path'
import test, { describe } from 'node:test'
import { fileURLToPath } from 'node:url'
import { DEFAULT_LAYER_MAP, loadLayerMap } from '../scripts/check-extension-footprint.ts'
import { createLayerResolver } from '../scripts/check-layer-boundaries.ts'
import { extractResolvedImports, loadResolverConfig } from '../scripts/lib/ts-imports.ts'
import * as wire from '../src/server/core/ports/runtime-and-boundary.ts'
import * as verifyRpc from '../src/server/verify/rpc/verify-rpc.ts'

const root = resolve(fileURLToPath(import.meta.url), '../..')
const map = loadLayerMap(join(root, DEFAULT_LAYER_MAP))
const resolver = createLayerResolver(map)
const config = loadResolverConfig(root)

interface CrossLayerEdge {
  to: string
  layer: string
  typeOnly: boolean
}

function crossLayerEdges(file: string): CrossLayerEdge[] {
  const fromLayer = resolver.layerOf(file)
  assert.ok(fromLayer, `${file} has no layer assignment`)
  const out: CrossLayerEdge[] = []
  for (const e of extractResolvedImports(file, config)) {
    if (!e.resolved || !e.isLocal) continue
    const layer = resolver.layerOf(e.resolved)
    if (layer && layer !== fromLayer) {
      out.push({ to: e.resolved, layer, typeOnly: e.kind === 'typeOnly' })
    }
  }
  return out
}

const WIRE_FILE = 'src/server/core/ports/runtime-and-boundary.ts'

const valueEdgesTo = (file: string, layers: readonly string[]) =>
  crossLayerEdges(file).filter(e => !e.typeOnly && layers.includes(e.layer))

describe('boundary/runtime downward DAG', () => {
  test('principal.ts imports no orchestration/engine/app module', () => {
    const upward = crossLayerEdges('src/server/boundary/custody/principal.ts').filter(e =>
      ['runtime', 'orchestration', 'engine', 'app'].includes(e.layer),
    )
    assert.deepEqual(upward, [])
  })

  test('run-container-pool.ts takes no kernel/verify value import', () => {
    assert.deepEqual(
      valueEdgesTo('src/server/runtime/sandbox/run-container-pool.ts', ['kernel', 'verify']),
      [],
    )
  })

  test('sandbox runtime mounts the verify RPC root via the core wire names', () => {
    for (const file of [
      'src/server/runtime/sandbox/run-container-pool.ts',
      'src/server/runtime/sandbox/worker-backend.ts',
    ]) {
      const core = valueEdgesTo(file, ['core']).map(e => e.to)
      assert.ok(core.includes(WIRE_FILE), `${file} must import ${WIRE_FILE}`)
    }
  })

  test('core/ports/runtime-and-boundary.ts imports only shared/core', () => {
    const layers = crossLayerEdges(WIRE_FILE).map(e => e.layer)
    assert.deepEqual(
      layers.filter(l => l !== 'shared' && l !== 'core'),
      [],
    )
  })

  test('core verify RPC wire names match the kernel RPC server byte-for-byte', () => {
    const names = Object.keys(wire).filter(k => k.startsWith('VERIFY_RPC_'))
    assert.equal(names.length, 7)
    for (const name of names) {
      assert.equal(
        (wire as Record<string, unknown>)[name],
        (verifyRpc as Record<string, unknown>)[name],
        `${name} drifted between core/ports and verify-claims.ts`,
      )
    }
  })
})
