/**
 * Runtime -> verify inversion + prove-handler / worker-backend split guard (Council 15 Phase 2B Final).
 *
 * - The runtime layer (`runtime/agent/agent-prompts.ts`, `runtime/sandbox/worker-backend*.ts`) never imports the
 *   verify layer: the inline `kovo_verify` script normalizer is ONE core primitive
 *   (`core/ports/runtime-execution-ports.ts`, re-exported by `verify-runner.ts`), and the response-evidence
 *   projection reaches the runtime through the same core port, registered by `response-checks.ts`.
 * - `verify-prove-handlers.ts` (verify layer) keeps every `prove.*` executor export as the SAME binding while the
 *   executors live in `verify/inline/verify-prove-handlers-*.ts`; every module stays <= 750 lines.
 * - `worker-backend.ts` re-exports the owner-PID liveness and RPC-mount helpers from their split modules.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import test, { describe } from 'node:test'
import { fileURLToPath } from 'node:url'
import { DEFAULT_LAYER_MAP, loadLayerMap } from '../scripts/check-extension-footprint.ts'
import { createLayerResolver } from '../scripts/check-layer-boundaries.ts'
import { extractResolvedImports, loadResolverConfig } from '../scripts/lib/ts-imports.ts'
import {
  buildResponseEvidence,
  prepareVerifyScript as corePrepareVerifyScript,
} from '../src/server/core/ports/runtime-execution-ports.ts'
import { responseEvidence } from '../src/server/response-checks.ts'
import * as workerBackend from '../src/server/runtime/sandbox/worker-backend.ts'
import * as workerMounts from '../src/server/runtime/sandbox/worker-backend-mounts.ts'
import * as workerOwner from '../src/server/runtime/sandbox/worker-backend-owner.ts'
import * as proveHandlers from '../src/server/verify-prove-handlers.ts'
import * as proveBoundary from '../src/server/verify/inline/verify-prove-handlers-boundary.ts'
import * as proveOobRace from '../src/server/verify/inline/verify-prove-handlers-oob-race.ts'
import * as proveSignedUrl from '../src/server/verify/inline/verify-prove-handlers-signed-url.ts'
import { prepareVerifyScript as rpcPrepareVerifyScript } from '../src/server/verify/rpc/verify-rpc.ts'
import { prepareVerifyScript as runnerPrepareVerifyScript } from '../src/server/verify/script/verify-runner.ts'

const root = resolve(fileURLToPath(import.meta.url), '../..')
const map = loadLayerMap(join(root, DEFAULT_LAYER_MAP))
const resolver = createLayerResolver(map)
const config = loadResolverConfig(root)

function siblings(dir: string, prefix: string): string[] {
  return readdirSync(join(root, dir))
    .filter(f => f.startsWith(prefix) && f.endsWith('.ts'))
    .map(f => `${dir}/${f}`)
    .sort()
}

/** Cross-layer edges the layer map forbids (value edges need `allow.value`; type-only may use `allow.typeOnly`). */
function forbiddenEdges(files: readonly string[]): string[] {
  const out: string[] = []
  for (const from of files) {
    const fromLayer = resolver.layerOf(from)
    assert.ok(fromLayer, `${from} has no layer assignment`)
    const allow = map.allow[fromLayer]!
    for (const e of extractResolvedImports(from, config)) {
      if (!e.resolved || !e.isLocal) continue
      const toLayer = resolver.layerOf(e.resolved)
      if (!toLayer || toLayer === fromLayer) continue
      const ok =
        allow.value.includes(toLayer) || (e.kind !== 'value' && allow.typeOnly.includes(toLayer))
      if (!ok) out.push(`${from} -> ${e.resolved}`)
    }
  }
  return out.sort()
}

function lineCount(file: string): number {
  return readFileSync(join(root, file), 'utf8').trimEnd().split('\n').length
}

const WORKER_BACKEND_FILES = siblings('src/server/runtime/sandbox', 'worker-backend')
const PROVE_HANDLER_FILES = [
  'src/server/verify-prove-handlers.ts',
  ...siblings('src/server/verify/inline', 'verify-prove-handlers-'),
]

describe('runtime -> verify inversion', () => {
  test('agent prompts and the worker backend import no verify-layer module', () => {
    const files = ['src/server/runtime/agent/agent-prompts.ts', ...WORKER_BACKEND_FILES]
    const toVerify = forbiddenEdges(files).filter(edge => {
      const target = edge.split(' -> ')[1]!
      return resolver.layerOf(target) === 'verify'
    })
    assert.deepEqual(toVerify, [])
  })

  test('one core script normalizer and a registered response-evidence projection', () => {
    assert.equal(runnerPrepareVerifyScript, corePrepareVerifyScript)
    assert.equal(rpcPrepareVerifyScript, corePrepareVerifyScript)
    const observation = {
      origin: 'https://example.invalid',
      finalOrigin: 'https://example.invalid',
      source: 'test',
      status: 200,
      mediaType: 'text/html',
      transportMaxAge: 0,
      includeSubDomains: false,
      contentTypeOptions: 'nosniff',
    } as Parameters<typeof responseEvidence>[0]
    assert.deepEqual(
      buildResponseEvidence(observation, ['hsts', 'nosniff']),
      responseEvidence(observation, ['hsts', 'nosniff']),
    )
  })
})

describe('verify-prove-handlers split', () => {
  test('the facade and its split modules add no upward edges and stay <= 750 lines', () => {
    assert.ok(
      PROVE_HANDLER_FILES.length >= 5,
      'facade + shared/boundary/oob-race/signed-url modules',
    )
    assert.deepEqual(forbiddenEdges(PROVE_HANDLER_FILES), [])
    for (const file of PROVE_HANDLER_FILES) assert.ok(lineCount(file) <= 750, `${file} > 750 lines`)
  })

  test('every prove.* executor is re-exported as the same binding', () => {
    assert.equal(proveHandlers.handleProveAccessBoundary, proveBoundary.handleProveAccessBoundary)
    assert.equal(
      proveHandlers.handleProvePersistedMutation,
      proveBoundary.handleProvePersistedMutation,
    )
    assert.equal(proveHandlers.handleProveOob, proveOobRace.handleProveOob)
    assert.equal(proveHandlers.handleProveRace, proveOobRace.handleProveRace)
    assert.equal(proveHandlers.handleProveSignedUrlMint, proveSignedUrl.handleProveSignedUrlMint)
    assert.equal(typeof proveHandlers.handleProveDifferential, 'function')
    assert.equal(typeof proveHandlers.handleProveInjection, 'function')
  })
})

describe('worker-backend split', () => {
  test('the facade stays <= 750 lines and re-exports the split helpers as the same binding', () => {
    assert.ok(lineCount('src/server/runtime/sandbox/worker-backend.ts') <= 750)
    // `ensureRpcMountReadable` (UID 10001 mode hardening) stays defined in the facade; the mounts module only builds args.
    assert.equal(typeof workerBackend.ensureRpcMountReadable, 'function')
    assert.equal('ensureRpcMountReadable' in workerMounts, false)
    assert.equal(workerBackend.currentPidNamespace, workerOwner.currentPidNamespace)
    assert.equal(workerBackend.readProcStartTicks, workerOwner.readProcStartTicks)
    assert.equal(workerBackend.isOwnerPidAlive, workerOwner.isOwnerPidAlive)
    assert.equal(workerBackend.isOwnerProvablyDead, workerOwner.isOwnerProvablyDead)
  })
})
