/**
 * Remediation -> kernel and verify -> orchestration/worker DAG guard (Council 15 Phase 2B).
 *
 * The patch-retest workflow reaches confirmation-kernel primitives only through the verify-layer
 * `patchRetestKernel` handoff (remediation keeps type-only kernel edges), and the inline verifier declares
 * its board verdict payload in `core/ports/remediation-and-verify.ts` instead of type-importing the
 * orchestration board. Residual verify -> orchestration/worker edges are pinned down-only: new ones fail.
 */
import assert from 'node:assert/strict'
import { readdirSync } from 'node:fs'
import { join, resolve } from 'node:path'
import test, { describe } from 'node:test'
import { fileURLToPath } from 'node:url'
import { DEFAULT_LAYER_MAP, loadLayerMap } from '../scripts/check-extension-footprint.ts'
import { createLayerResolver } from '../scripts/check-layer-boundaries.ts'
import { extractResolvedImports, loadResolverConfig } from '../scripts/lib/ts-imports.ts'
import type { InlineVerificationVerdictPost } from '../src/server/core/ports/remediation-and-verify.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { resolvePersonaIdentity } from '../src/server/oracle-invariants.ts'
import type { ExecBoardManager } from '../src/server/orchestration/frontier/exec-board.ts'
import '../src/server/remediation/patch-workflow.ts'
import { patchWorkflowHost } from '../src/server/remediation/patch-workflow-types.ts'
import { assessRetestHealth } from '../src/server/retest-health.ts'
import { patchRetestKernel } from '../src/server/verify/inline/exec-verify-patch-retest-kernel.ts'

const root = resolve(fileURLToPath(import.meta.url), '../..')
const resolver = createLayerResolver(loadLayerMap(join(root, DEFAULT_LAYER_MAP)))
const config = loadResolverConfig(root)

function crossLayerEdges(file: string): Array<{ to: string; layer: string; kind: string }> {
  const fromLayer = resolver.layerOf(file)
  assert.ok(fromLayer, `${file} has no layer assignment`)
  const out: Array<{ to: string; layer: string; kind: string }> = []
  for (const e of extractResolvedImports(file, config)) {
    if (!e.resolved || !e.isLocal) continue
    const layer = resolver.layerOf(e.resolved)
    if (layer && layer !== fromLayer) out.push({ to: e.resolved, layer, kind: e.kind })
  }
  return out
}

function siblings(dir: string, prefix: string): string[] {
  return readdirSync(join(root, dir))
    .filter(f => f.startsWith(prefix) && f.endsWith('.ts'))
    .map(f => `${dir}/${f}`)
}

/** Known residual edges outside this stream's lease (down-only: remove entries as they are inverted). */
const RESIDUAL_UPWARD_EDGES: ReadonlyMap<string, ReadonlySet<string>> = new Map([
  [
    'src/server/verify/inline/exec-verify.ts',
    new Set(['src/server/orchestration/exec-exchange.ts']),
  ],
  ['src/server/verify/floor/floor-recipe-engine.ts', new Set(['worker/analyzers.ts'])],
])

describe('remediation/verify DAG inversion', () => {
  test('patch-workflow modules keep only type-only kernel edges', () => {
    const files = siblings('src/server/remediation', 'patch-workflow')
    assert.ok(files.length >= 10, 'patch-workflow facade + stages discovered')
    for (const file of files) {
      const kernelValue = crossLayerEdges(file).filter(
        e => e.layer === 'kernel' && e.kind !== 'typeOnly',
      )
      assert.deepEqual(kernelValue, [], file)
    }
  })

  test('exec-verify and floor-recipe-engine modules add no orchestration/worker edge', () => {
    const files = [
      ...siblings('src/server/verify/inline', 'exec-verify'),
      ...siblings('src/server/verify/floor', 'floor-recipe-engine'),
    ]
    for (const file of files) {
      const allowed = RESIDUAL_UPWARD_EDGES.get(file) ?? new Set<string>()
      const upward = crossLayerEdges(file).filter(
        e =>
          ['orchestration', 'worker', 'engine', 'app', 'remediation'].includes(e.layer) &&
          !allowed.has(e.to),
      )
      assert.deepEqual(upward, [], file)
    }
  })

  test('core/ports/remediation-and-verify.ts imports only shared/core', () => {
    const layers = crossLayerEdges('src/server/core/ports/remediation-and-verify.ts').map(
      e => e.layer,
    )
    assert.deepEqual(
      layers.filter(l => l !== 'shared'),
      [],
    )
  })

  test('the facade binds the verify-layer kernel handoff (one authoritative path)', () => {
    const port = patchWorkflowHost()
    for (const key of [
      'sha256Hex',
      'signHostRecord',
      'verifyHostRecordSignature',
      'hasVaultScrubbedToken',
      'compositeProofReceiptSchema',
      'verifyCompositeReceipt',
      'assessRetestHealth',
    ] as const)
      assert.equal(port[key], patchRetestKernel[key], key)
    assert.equal(patchRetestKernel.assessRetestHealth, assessRetestHealth)
    assert.equal(patchRetestKernel.resolvePersonaIdentity, resolvePersonaIdentity)
    assert.ok(Object.isFrozen(patchRetestKernel))
  })

  test('patch actor descriptors resolve persona identity through the kernel resolver', () => {
    const persona = {
      handle: 'acme-admin',
      roleLabel: 'admin@acme',
      tenantRef: 'acme',
      privilege: 'admin',
      authKind: 'cookie',
    }
    const grant = { personas: new Map([[persona.handle, persona]]) } as unknown as Grant
    const identity = resolvePersonaIdentity({
      roleLabel: persona.roleLabel,
      tenantRef: persona.tenantRef,
      privilege: persona.privilege,
      handle: persona.handle,
    })
    const actor = patchWorkflowHost().buildActorDescriptor(grant, persona.handle)
    assert.equal(actor.handle, persona.handle)
    assert.equal(actor.role, identity.privilege)
    assert.equal(actor.tenant, identity.tenant)
    assert.equal(actor.auth, 'cookie')
    assert.deepEqual(patchWorkflowHost().buildActorDescriptor(grant, null), {
      handle: null,
      role: null,
      tenant: null,
      auth: 'unknown',
      sameSite: null,
    })
  })

  test('the board accepts the inline verdict payload structurally', () => {
    const payload: InlineVerificationVerdictPost = {
      replaySpecId: 'spec-1',
      title: 'IDOR',
      status: 'confirmed',
      attempt: 1,
    }
    const forwarded: Parameters<ExecBoardManager['postVerificationVerdict']>[1] = payload // compile-time contract
    assert.equal(forwarded.replaySpecId, 'spec-1')
  })
})
