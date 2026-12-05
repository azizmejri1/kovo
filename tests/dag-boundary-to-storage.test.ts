/**
 * Boundary -> storage DAG guard (Council 15 Phase 2B).
 *
 * Boundary modules (persona custody/auth, the canary broker, broker session isolation, tier-3
 * approval grants) name the storage facade only through the structural `core/ports/boundary-storage.ts`
 * views, never `store.ts`. Persona rows are read and written only by `boundary/custody/vault.ts`, so
 * `browser-session-auth.ts` reaches them through vault. The remaining drizzle-table / OOB-relay value
 * edges are pinned exactly: the list may only shrink.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, readdirSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, relative, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { DEFAULT_LAYER_MAP, loadLayerMap } from '../scripts/check-extension-footprint.ts'
import { createLayerResolver } from '../scripts/check-layer-boundaries.ts'
import { extractResolvedImports, loadResolverConfig } from '../scripts/lib/ts-imports.ts'
import * as vault from '../src/server/boundary/custody/vault.ts'
import type { BoundaryRunRow, BoundaryStore } from '../src/server/core/ports/boundary-storage.ts'
import { Store } from '../src/server/store.ts'
import type { Run } from '../src/server/store.ts'

const root = resolve(fileURLToPath(import.meta.url), '../..')
const map = loadLayerMap(join(root, DEFAULT_LAYER_MAP))
const resolver = createLayerResolver(map)
const config = loadResolverConfig(root)
const PORT_FILE = 'src/server/core/ports/boundary-storage.ts'
const ORIGIN = 'https://app.example.test'

// Compile-time contract: the concrete facade and its run rows satisfy the boundary views as-is.
const storeSatisfiesPort: (store: Store) => BoundaryStore = store => store
const runSatisfiesPort: (run: Run) => BoundaryRunRow = run => run
void storeSatisfiesPort
void runSatisfiesPort

/** Remaining boundary -> storage value edges: tables used for drizzle writes and the OOB relay class. */
const RESIDUAL_VALUE_EDGES = [
  'src/server/boundary/auth/persona-auth.ts -> src/server/storage/schema.ts',
  'src/server/boundary/custody/vault.ts -> src/server/storage/schema.ts',
  'src/server/boundary/transport/canary-broker.ts -> src/server/storage/oob-relay.ts',
  'src/server/boundary/transport/canary-broker.ts -> src/server/storage/schema.ts',
]

function leaseFiles(): string[] {
  const families: ReadonlyArray<readonly [string, RegExp]> = [
    ['src/server/boundary/auth', /^(?:browser-session-auth|persona-auth)[\w-]*\.ts$/],
    ['src/server/boundary/custody', /^vault[\w-]*\.ts$/],
    ['src/server/boundary/transport', /^canary-broker[\w-]*\.ts$/],
  ]
  const files = families.flatMap(([dir, re]) =>
    readdirSync(join(root, dir))
      .filter(name => re.test(name))
      .map(name => `${dir}/${name}`),
  )
  return [...files, 'src/server/broker-session-isolation.ts', 'src/server/tier3-approval.ts'].sort()
}

function storageEdges(file: string): Array<{ edge: string; typeOnly: boolean }> {
  const out: Array<{ edge: string; typeOnly: boolean }> = []
  for (const e of extractResolvedImports(file, config)) {
    if (!e.resolved || !e.isLocal || resolver.layerOf(e.resolved) !== 'storage') continue
    out.push({
      edge: `${file} -> ${relative(root, join(root, e.resolved))}`,
      typeOnly: e.kind === 'typeOnly',
    })
  }
  return out
}

describe('boundary -> storage DAG', () => {
  test('boundary modules carry no type-only storage edge and only the pinned value edges', () => {
    const files = leaseFiles()
    assert.ok(files.length >= 20, `expected the split families, got ${files.length}`)
    const edges = files.flatMap(storageEdges)
    const valueEdges = new Set(edges.filter(e => !e.typeOnly).map(e => e.edge))
    assert.deepEqual(
      edges.filter(e => !valueEdges.has(e.edge)).map(e => e.edge),
      [],
      'a type-only storage import must name the boundary-storage port instead',
    )
    assert.deepEqual([...valueEdges].sort(), RESIDUAL_VALUE_EDGES)
  })

  test('the boundary-storage port imports only shared/core', () => {
    assert.equal(resolver.layerOf(PORT_FILE), 'core')
    for (const e of extractResolvedImports(PORT_FILE, config)) {
      if (!e.resolved || !e.isLocal) continue
      assert.ok(['shared', 'core'].includes(resolver.layerOf(e.resolved) ?? ''), e.resolved)
    }
  })

  test('persona login config reads/writes stay project- and workspace-scoped through vault', t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-dag-boundary-storage-'))
    const store = new Store(dir)
    t.after(() => {
      store.close()
      rmSync(dir, { recursive: true, force: true })
    })
    const project = (name: string) =>
      store.projectsRepo.createProject({
        requestId: randomUUID(),
        name,
        seeds: [ORIGIN],
        environment: 'public',
      }).id
    const projectId = project('DAG boundary persona rows')
    const otherProjectId = project('DAG boundary other project')
    const { id: personaId } = vault.createProjectPersona(store, {
      requestId: randomUUID(),
      projectId,
      handle: 'user_a',
      roleLabel: 'User A',
      originAllowlist: [ORIGIN],
      authKind: 'bearer',
      secret: `benign-canary-${randomUUID()}`,
      canaryMarkers: [],
    })

    assert.deepEqual(vault.readProjectPersonaLoginConfig(store, projectId, personaId), {
      loginConfig: null,
    })
    assert.equal(vault.readProjectPersonaLoginConfig(store, otherProjectId, personaId), undefined)
    assert.equal(vault.readProjectPersonaLoginConfig(store, projectId, randomUUID()), undefined)

    const loginConfig = { adapter: 'form', loginUrl: `${ORIGIN}/login` } as const
    vault.writeProjectPersonaLoginConfig(store, otherProjectId, personaId, loginConfig)
    assert.deepEqual(vault.readProjectPersonaLoginConfig(store, projectId, personaId), {
      loginConfig: null,
    })
    vault.writeProjectPersonaLoginConfig(store, projectId, personaId, loginConfig)
    assert.deepEqual(vault.readProjectPersonaLoginConfig(store, projectId, personaId), {
      loginConfig,
    })

    vault.updateProjectPersona(store, {
      requestId: randomUUID(),
      projectId,
      personaId,
      roleLabel: 'User A (renamed)',
      originAllowlist: [ORIGIN],
      authKind: 'bearer',
      canaryMarkers: [],
    })
    assert.equal(vault.listProjectPersonas(store, projectId)[0]?.roleLabel, 'User A (renamed)')
    assert.throws(
      () =>
        vault.deleteProjectPersona(store, {
          requestId: randomUUID(),
          projectId: otherProjectId,
          personaId,
        }),
      /Persona not found/,
    )
    vault.deleteProjectPersona(store, { requestId: randomUUID(), projectId, personaId })
    assert.deepEqual(vault.listProjectPersonas(store, projectId), [])
  })
})
