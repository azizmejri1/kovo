/**
 * Zero non-kernel `-> storage` / `runtime -> remediation` DAG guard (Council 15 Phase 2B final).
 *
 * Persona custody/auth, the canary broker, coverage-gap reporting, model settings and the worker
 * session reader reach storage only through typed `Store` repositories (`store.boundaryRows`,
 * `store.modelProfileRows`, `store.runTelemetryRows`) and the load-time registration ports in
 * `core/ports/storage-boundary-ports.ts` (OOB relay factory, default store, mounted-repo reader).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, relative, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { DEFAULT_LAYER_MAP, loadLayerMap } from '../scripts/check-extension-footprint.ts'
import { createLayerResolver } from '../scripts/check-layer-boundaries.ts'
import { extractResolvedImports, loadResolverConfig } from '../scripts/lib/ts-imports.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import type { BoundaryStore } from '../src/server/core/ports/boundary-storage.ts'
import {
  mountedRepoReaderPort,
  oobRelayModulePort,
} from '../src/server/core/ports/storage-boundary-ports.ts'
import '../src/server/remediation/github-connector.ts'
import {
  listModelProfiles,
  setModelProfileEnabled,
} from '../src/server/runtime/llm/model-settings.ts'
import { OobProfileError, OobRelay } from '../src/server/storage/oob-relay.ts'
import { Store } from '../src/server/store.ts'
import { resolvePrimaryLabRepoDir } from '../src/server/worker-session-reader.ts'

const root = resolve(fileURLToPath(import.meta.url), '../..')
const resolver = createLayerResolver(loadLayerMap(join(root, DEFAULT_LAYER_MAP)))
const config = loadResolverConfig(root)
const PORT_FILE = 'src/server/core/ports/storage-boundary-ports.ts'

/** The former forbidden-edge owners; none may import `storage/**` by value or `remediation/**`. */
const GUARDED_FILES = [
  'src/server/boundary/auth/persona-auth.ts',
  'src/server/boundary/custody/vault.ts',
  'src/server/boundary/transport/canary-broker.ts',
  'src/server/boundary/transport/canary-broker-relay.ts',
  'src/server/boundary/transport/canary-broker-surfaces.ts',
  'src/server/discovery/audit/coverage-gaps.ts',
  'src/server/runtime/llm/model-settings.ts',
  'src/server/worker-session-reader.ts',
]

// Compile-time contract: the concrete facade satisfies the boundary view, row port included.
const storeSatisfiesPort: (store: Store) => BoundaryStore = store => store
void storeSatisfiesPort

function forbiddenEdges(file: string): string[] {
  const out: string[] = []
  for (const e of extractResolvedImports(file, config)) {
    if (!e.resolved || !e.isLocal) continue
    const layer = resolver.layerOf(e.resolved)
    const storageValue = layer === 'storage' && e.kind !== 'typeOnly'
    if (storageValue || layer === 'remediation') {
      out.push(`${file} -> ${relative(root, join(root, e.resolved))}`)
    }
  }
  return out
}

function withStore(t: { after(fn: () => void): void }): Store {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-dag-zero-storage-'))
  const store = new Store(dir)
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  return store
}

describe('zero non-kernel storage edges', () => {
  test('former edge owners import no storage value module and no remediation module', () => {
    assert.deepEqual(GUARDED_FILES.flatMap(forbiddenEdges), [])
  })

  test('the storage-boundary port imports only shared/core', () => {
    assert.equal(resolver.layerOf(PORT_FILE), 'core')
    for (const e of extractResolvedImports(PORT_FILE, config)) {
      if (!e.resolved || !e.isLocal) continue
      assert.ok(['shared', 'core'].includes(resolver.layerOf(e.resolved) ?? ''), e.resolved)
    }
  })

  test('trimmed facades stay within the 750-line ceiling', () => {
    for (const file of ['src/server/store.ts', 'src/server/boundary/transport/canary-broker.ts']) {
      const lines = readFileSync(join(root, file), 'utf8').split('\n').length
      assert.ok(lines <= 750, `${file}: ${lines} lines`)
    }
  })

  test('storage registers the real OOB relay module exports with the port', () => {
    const port = oobRelayModulePort()
    assert.equal(port.OobRelay, OobRelay)
    assert.equal(port.OobProfileError, OobProfileError)
    assert.equal(port.resolveOobRelayProfile(undefined, {}).mode, 'loopback')
  })

  test('public HTTPS listener start fails closed with the relay profile error', async () => {
    const broker = new CanaryBroker()
    try {
      await assert.rejects(broker.startHttpsListener(), OobProfileError)
    } finally {
      broker.closeOob()
    }
  })

  test('canary rows round-trip through store.boundaryRows (mint, callback backfill, run scoping)', t => {
    const store = withStore(t)
    const project = store.projectsRepo.createProject({
      requestId: randomUUID(),
      name: 'DAG zero storage canaries',
      seeds: ['https://app.example.test'],
      environment: 'public',
    })
    const run = store.createRun({
      requestId: randomUUID(),
      projectId: project.id,
      goal: 'Benign canary verification.',
      sourceMode: 'public',
      capabilityTier: 1,
      budgetUsd: 1,
      budgetRequests: 0,
      maxRpsPerOrigin: 1,
      workerConcurrency: 1,
      workerMaxTurns: 1,
    })
    const broker = new CanaryBroker({ storage: store })
    t.after(() => broker.closeOob())
    const minted = broker.mint(store, run.id, 'assignment', 'benign canary verification')
    assert.equal(store.boundaryRows.findCanary(minted.token, run.id)?.triggered, false)
    assert.equal(store.boundaryRows.findCanary(minted.token, randomUUID()), undefined)
    broker.recordCallback(minted.token, { protocol: 'http', method: 'GET' })
    const checked = broker.check(store, run.id, minted.token)
    assert.equal(checked.found, true)
    assert.equal(checked.triggered, true)
    assert.equal(store.boundaryRows.findCanary(minted.token)?.triggered, true)
    assert.equal(broker.check(store, randomUUID(), minted.token).found, false)
  })

  test('model profiles and run telemetry resolve through typed Store repositories', t => {
    const store = withStore(t)
    assert.deepEqual(listModelProfiles(store), [])
    assert.throws(
      () => setModelProfileEnabled(randomUUID(), true, store),
      /Model profile not found/,
    )
    const telemetry = store.runTelemetryRows.coverageTelemetry(randomUUID())
    assert.deepEqual(
      Object.values(telemetry).map(rows => rows.length),
      [0, 0, 0, 0, 0, 0],
    )
    assert.equal(store.runTelemetryRows.assignment(randomUUID()), undefined)
  })

  test('typed repositories read the live store.db handle (a replaced handle is honoured)', t => {
    const store = withStore(t)
    const realDb = store.db
    const failing = new Proxy(realDb, {
      get(target, prop, receiver) {
        if (prop === 'select') throw new Error('benign injected read fault')
        return Reflect.get(target, prop, receiver)
      },
    })
    Object.defineProperty(store, 'db', { configurable: true, value: failing })
    try {
      assert.throws(
        () => store.boundaryRows.listProjectPersonaRows(randomUUID()),
        /benign injected/,
      )
      assert.throws(() => store.modelProfileRows.list(), /benign injected/)
      assert.throws(() => store.runTelemetryRows.assignment(randomUUID()), /benign injected/)
    } finally {
      Object.defineProperty(store, 'db', { configurable: true, value: realDb })
    }
    assert.deepEqual(store.boundaryRows.listProjectPersonaRows(randomUUID()), [])
  })

  test('lab repo resolution uses the registered mounted-repo reader', t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-dag-zero-repos-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const projectId = randomUUID()
    const base = mountedRepoReaderPort().projectReposDir(dir, projectId)
    assert.equal(resolvePrimaryLabRepoDir(dir, projectId), base)
    mkdirSync(join(base, 'acme', 'web', '.git'), { recursive: true })
    assert.equal(resolvePrimaryLabRepoDir(dir, projectId, 'web'), join(base, 'acme', 'web'))
  })
})
