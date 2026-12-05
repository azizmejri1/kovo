/**
 * `storage/store-projects.ts` is a facade over the `store-projects-*.ts` class chain
 * (core -> settings -> assets -> inventory -> `ProjectsRepository`) plus the pure asset
 * classification helpers. This suite locks the facade's runtime surface, the chain shape (one
 * definition per method), and smoke-checks project/spec/asset flows across the layer seams so the
 * split stays behavior-preserving.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'

import type { DnsSource } from '../src/domain.ts'

import * as facade from '../src/server/storage/store-projects.ts'
import { ProjectsRepositoryAssets } from '../src/server/storage/store-projects-assets.ts'
import * as classification from '../src/server/storage/store-projects-classification.ts'
import { ProjectsRepositoryCore } from '../src/server/storage/store-projects-core.ts'
import { ProjectsRepositoryInventory } from '../src/server/storage/store-projects-inventory.ts'
import { ProjectsRepositorySettings } from '../src/server/storage/store-projects-settings.ts'
import { Store } from '../src/server/store.ts'

const FACADE_RUNTIME_EXPORTS = [
  'OPERATOR_CLASSIFIED_SOURCE_PREFIX',
  'ProjectsRepository',
  'isDiscoveryClassifiedAsset',
]

const PRE_SPLIT_METHODS = [
  'project',
  'listWorkspace',
  'updateWorkspaceName',
  'workspaceSummary',
  'listProjectSpecs',
  'listProjectSpecsFull',
  'getProjectSpec',
  'importProjectSpec',
  'upsertProjectSpecRaw',
  'purgeProjectSpecsByPrefix',
  'deleteProjectSpec',
  'projectDetail',
  'deleteProject',
  'createProject',
  'updateProject',
  'updateProjectLabConfig',
  'updateProjectSandboxWriteAllowlist',
  'addProjectAsset',
  'updateProjectAssetScope',
  'updateProjectAsset',
  'clearProjectAssetAccessPolicy',
  'deleteProjectAsset',
  'bulkUpdateProjectAssetScope',
  'bulkRemoveProjectAssets',
  'importProjectDns',
  'importProjectAccessPolicy',
  'reconcileAssetClassification',
  'reconcileRunCandidateClassification',
  'saveCandidate',
  'setProjectTenant',
  'getProjectTenant',
  'listProjectsForTenant',
]

const CHAIN = [
  ProjectsRepositoryCore,
  ProjectsRepositorySettings,
  ProjectsRepositoryAssets,
  ProjectsRepositoryInventory,
  facade.ProjectsRepository,
]

const ownMethods = (c: { prototype: object }): string[] =>
  Object.getOwnPropertyNames(c.prototype).filter(name => name !== 'constructor')

function withStore(fn: (store: Store) => void) {
  return () => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-store-projects-split-'))
    const store = new Store(dir)
    try {
      fn(store)
    } finally {
      store.close()
      rmSync(dir, { recursive: true, force: true })
    }
  }
}

describe('store-projects module split', () => {
  test('facade exposes exactly the pre-split runtime surface with shared bindings', () => {
    assert.deepEqual(Object.keys(facade).sort(), [...FACADE_RUNTIME_EXPORTS].sort())
    assert.strictEqual(facade.isDiscoveryClassifiedAsset, classification.isDiscoveryClassifiedAsset)
    assert.strictEqual(
      facade.OPERATOR_CLASSIFIED_SOURCE_PREFIX,
      classification.OPERATOR_CLASSIFIED_SOURCE_PREFIX,
    )
  })

  test('ProjectsRepository is the leaf of a single core -> settings -> assets -> inventory chain', () => {
    for (let i = 1; i < CHAIN.length; i += 1) {
      assert.strictEqual(Object.getPrototypeOf(CHAIN[i]), CHAIN[i - 1])
    }
    const seen = new Map<string, string>()
    for (const layer of CHAIN) {
      for (const name of ownMethods(layer)) {
        assert.ok(!seen.has(name), `${name} defined in both ${seen.get(name)} and ${layer.name}`)
        seen.set(name, layer.name)
      }
    }
    assert.deepEqual([...seen.keys()].sort(), [...PRE_SPLIT_METHODS].sort())
  })

  test('classification helpers keep discovery vs operator-owned provenance', () => {
    const dnsSource: DnsSource = {
      zone: 'acme.example',
      recordTypes: ['CNAME', 'A'],
      externalAliases: [],
    }
    assert.equal(
      classification.isDiscoveryClassifiedAsset({ source: 'subdomain_discovery', dnsSource }),
      true,
    )
    assert.equal(
      classification.isDiscoveryClassifiedAsset({ source: 'subdomain_discovery', dnsSource: null }),
      false,
    )
    assert.equal(
      classification.isDiscoveryClassifiedAsset({ source: 'Project seed', dnsSource }),
      false,
    )
    const pinned = classification.operatorClassifiedSource('DNS export · A')
    assert.ok(pinned.startsWith(classification.OPERATOR_CLASSIFIED_SOURCE_PREFIX))
    assert.equal(classification.operatorClassifiedSource(pinned), pinned)
    assert.equal(
      classification.dnsSourceKey(dnsSource),
      classification.dnsSourceKey({ ...dnsSource, recordTypes: ['A', 'CNAME'] }),
    )
  })

  test(
    'project, spec, and asset flows cross every layer seam',
    withStore(store => {
      const repo = store.projectsRepo
      const { id: projectId } = repo.createProject({
        requestId: randomUUID(),
        name: 'Split smoke',
        seeds: ['https://acme.example'],
        environment: 'public',
      })
      const spec = repo.importProjectSpec({
        requestId: randomUUID(),
        projectId,
        name: 'repo:openapi.json',
        kind: 'openapi',
        content: JSON.stringify({ paths: { '/health': { get: {} } } }),
      })
      assert.deepEqual(
        repo.listProjectSpecs(projectId).map(s => s.id),
        [spec.id],
      )
      const added = repo.addProjectAsset({
        requestId: randomUUID(),
        projectId,
        origin: 'https://api.acme.example',
        source: 'Operator',
        thirdParty: false,
      })
      assert.equal(added.approvedInDefaultScope, true)
      const bulk = repo.bulkUpdateProjectAssetScope({
        requestId: randomUUID(),
        projectId,
        assetIds: [added.id, 'missing-asset'],
        approveInDefaultScope: false,
      })
      assert.deepEqual(bulk.ignoredIds, ['missing-asset'])
      assert.ok(!bulk.defaultScope.includes('https://api.acme.example'))
      assert.equal(repo.purgeProjectSpecsByPrefix(projectId, 'repo:'), 1)
      const detail = repo.projectDetail(projectId)
      assert.equal(detail.assets.length, 2)
      assert.equal(detail.specs.length, 0)
      assert.equal(repo.workspaceSummary().projects.find(p => p.id === projectId)?.hostCount, 2)
      assert.equal(repo.getProjectTenant(projectId), 'default')
      assert.deepEqual(repo.deleteProject(projectId), { deleted: true, projectId, deletedRuns: 0 })
    }),
  )
})
