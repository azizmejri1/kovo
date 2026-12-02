// Behavioral guard: discovery re-classification of already-stored project assets.
// A host stored with a stale `thirdParty` verdict (before a classifier improvement) must be
// refreshed by the next classifier-backed discovery pass, while operator-owned rows never flip.
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { eq } from 'drizzle-orm'
import type { DnsSource } from '../src/domain.ts'
import { parseDnsInventory } from '../src/shared/passive-dns.ts'
import {
  applyDiscoveredSubdomainsToRun,
  isDiscoveredSubdomainSource,
  type DiscoveredSubdomain,
} from '../src/server/discovery/surface/subdomain-discovery.ts'
import * as tables from '../src/server/storage/schema.ts'
import { isDiscoveryClassifiedAsset, OPERATOR_CLASSIFIED_SOURCE_PREFIX } from '../src/server/storage/store-projects.ts'
import { Store } from '../src/server/store.ts'

const APEX = 'acme.example'
const SEED = `https://${APEX}`

function firstPartyDns(): DnsSource {
  return { zone: APEX, recordTypes: ['A'], externalAliases: [] }
}
function thirdPartyDns(alias: string): DnsSource {
  return { zone: APEX, recordTypes: ['A', 'CNAME'], externalAliases: [alias] }
}

function withStore(fn: (store: Store) => void | Promise<void>) {
  return async () => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-asset-reconcile-'))
    const store = new Store(dir)
    try {
      await fn(store)
    } finally {
      store.close()
      rmSync(dir, { recursive: true, force: true })
    }
  }
}

function setup(store: Store, includeSubdomains = false) {
  const proj = store.createProject({
    requestId: randomUUID(), name: 'Reconcile', seeds: [SEED], environment: 'public', includeSubdomains,
  })
  const created = store.createRun({
    requestId: randomUUID(), projectId: proj.id, goal: 'Assess the acme example app', sourceMode: 'public',
    capabilityTier: 1, budgetUsd: 5, budgetRequests: 0, maxRpsPerOrigin: 3, workerConcurrency: 2, workerMaxTurns: 20,
  })
  store.command({ requestId: randomUUID(), runId: created.id, action: 'discover', consent: true })
  return { projectId: proj.id, runId: created.id }
}

function assetRow(store: Store, projectId: string, origin: string) {
  const row = store.projectDetail(projectId).assets.find(a => a.origin === origin)
  assert.ok(row, `expected project asset ${origin}`)
  return row
}

function reclassifiedEvents(store: Store, origin: string) {
  return store.db.select().from(tables.events).where(eq(tables.events.kind, 'asset.reclassified')).all()
    .filter(e => (e.detail as { origin?: string } | null)?.origin === origin)
}

function discovered(host: string, thirdParty: boolean, cnameTarget: string | null): DiscoveredSubdomain {
  return {
    hostname: host,
    origin: `https://${host}`,
    parentOrigin: SEED,
    apexDomain: APEX,
    cnames: cnameTarget ? [cnameTarget] : [],
    addresses: ['192.0.2.10'],
    thirdParty,
    thirdPartyVendor: thirdParty ? 'generic-auth-saas' : null,
    cnameTarget,
  }
}

test('discovery-classified asset flipping false -> true updates the row, clears includeSubdomains, unchecks defaultScope, and patches run.candidates', withStore(store => {
  const { projectId, runId } = setup(store)
  const origin = `https://auth.${APEX}`

  const first = store.suggestCandidateHost(store.run(runId), origin, 'subdomain_discovery', false, firstPartyDns())
  assert.equal(first.added, true)
  const stale = assetRow(store, projectId, origin)
  assert.equal(stale.thirdParty, false)
  // Operator saved the (then first-party) host into the default scope with subdomains.
  store.updateProjectAssetScope({ requestId: randomUUID(), projectId, assetId: stale.id, includeSubdomains: true, approveInDefaultScope: true })
  assert.equal(assetRow(store, projectId, origin).includeSubdomains, true)
  assert.ok(store.project(projectId).defaultScope.includes(origin))

  // Improved classifier now recognizes a third-party auth SaaS CNAME.
  const again = store.suggestCandidateHost(store.run(runId), origin, 'subdomain_discovery', true, thirdPartyDns('tenant.auth-saas.example.net'))
  assert.equal(again.added, false)
  assert.equal(again.reclassified, true)

  const row = assetRow(store, projectId, origin)
  assert.equal(row.thirdParty, true)
  assert.equal(row.includeSubdomains, false)
  assert.deepEqual(row.dnsSource?.externalAliases, ['tenant.auth-saas.example.net'])
  assert.equal(store.project(projectId).defaultScope.includes(origin), false)
  assert.ok(store.project(projectId).defaultScope.includes(SEED), 'seed stays in default scope')

  const cand = store.run(runId).candidates.find(c => c.origin === origin)
  assert.ok(cand)
  assert.equal(cand.thirdParty, true)
  assert.equal(cand.includeSubdomains, false)
  assert.deepEqual(cand.dnsSource?.externalAliases, ['tenant.auth-saas.example.net'])

  const events = reclassifiedEvents(store, origin)
  assert.equal(events.length, 1)
  assert.equal(events[0]!.runId, runId)
  const detail = events[0]!.detail as Record<string, unknown>
  assert.equal(detail.prevThirdParty, false)
  assert.equal(detail.nextThirdParty, true)
  assert.equal(detail.removedFromDefaultScope, true)
}))

test('reconcileAssetClassification reports changed:true with prev/next and is idempotent on a repeat call', withStore(store => {
  const { projectId, runId } = setup(store)
  const origin = `https://login.${APEX}`
  store.suggestCandidateHost(store.run(runId), origin, 'phase0_ct_discovery', false, firstPartyDns())

  const next = { thirdParty: true, thirdPartyReason: 'third_party_cname', dnsSource: thirdPartyDns('idp.auth-saas.example.net'), classifierVersion: 'c2' }
  const res = store.projectsRepo.reconcileAssetClassification(projectId, origin, next)
  assert.equal(res.changed, true)
  assert.ok(res.changed)
  assert.equal(res.prevThirdParty, false)
  assert.equal(res.nextThirdParty, true)

  const repeat = store.projectsRepo.reconcileAssetClassification(projectId, origin, next)
  assert.deepEqual({ changed: repeat.changed, reason: !repeat.changed ? repeat.reason : null }, { changed: false, reason: 'unchanged' })
  // The run-level path is idempotent too and does not re-emit.
  const runRepeat = store.suggestCandidateHost(store.run(runId), origin, 'phase0_ct_discovery', true, thirdPartyDns('idp.auth-saas.example.net'))
  assert.equal(runRepeat.reclassified, undefined)
  assert.equal(reclassifiedEvents(store, origin).length, 1)

  // Missing hosts are a structured no-op.
  const missing = store.projectsRepo.reconcileAssetClassification(projectId, `https://absent.${APEX}`, { thirdParty: true })
  assert.deepEqual(missing, { changed: false, reason: 'not_found' })
}))

test('discovery-classified asset flipping true -> false (mis-flagged hosting proxy) becomes first-party and can be auto-admitted', withStore(store => {
  const { projectId, runId } = setup(store, true)
  const origin = `https://app.${APEX}`
  // Approve the seed so it anchors Phase-0 auto-admission of `*.acme.example`.
  const reviewRun = store.run(runId)
  const seedCand = reviewRun.candidates.find(c => c.origin === SEED)!
  store.command({
    requestId: randomUUID(), runId, action: 'scope', assetIds: [seedCand.id], expectedScopeRevision: reviewRun.scopeRevision,
    consent: true, saveProject: false, capabilityTier: 1, approvalPolicy: 'auto_review', approvedPersonaIds: [],
    budgetUsd: 5, budgetRequests: 0, maxRpsPerOrigin: 3,
  })
  // Stale verdict: an older classifier treated a PaaS hosting CNAME as third-party.
  store.suggestCandidateHost(store.run(runId), origin, 'phase0_ct_discovery', true, thirdPartyDns('cname.vercel-dns-016.com'))
  assert.equal(assetRow(store, projectId, origin).thirdParty, true)
  assert.equal(store.run(runId).candidates.find(c => c.origin === origin)?.thirdParty, true)

  const approvedOrigins = new Set([SEED])
  const applied = applyDiscoveredSubdomainsToRun(store, runId, {
    discovered: [discovered(`app.${APEX}`, false, 'cname.vercel-dns-016.com')],
    queriedApexes: [APEX], skippedOrigins: [], warnings: [],
  }, approvedOrigins)

  const row = assetRow(store, projectId, origin)
  assert.equal(row.thirdParty, false)
  assert.deepEqual(row.dnsSource?.externalAliases, [])
  const cand = store.run(runId).candidates.find(c => c.origin === origin)
  assert.ok(cand)
  assert.equal(cand.thirdParty, false)
  // The stale `thirdParty` no longer blocks the canonical admission gate.
  assert.deepEqual(applied.admittedOrigins, [origin])
  assert.equal(applied.thirdPartyOrigins.length, 0)
  assert.equal(reclassifiedEvents(store, origin).length, 1)
}))

test('a now-third-party approved host is reclassified before anchors are computed, so it cannot anchor sibling auto-admission', withStore(store => {
  const { projectId, runId } = setup(store)
  const origin = `https://portal.${APEX}`
  store.suggestCandidateHost(store.run(runId), origin, 'subdomain_discovery', false, firstPartyDns())
  const assetId = assetRow(store, projectId, origin).id
  store.updateProjectAssetScope({ requestId: randomUUID(), projectId, assetId, includeSubdomains: true })
  const reviewRun = store.run(runId)
  store.command({
    requestId: randomUUID(), runId, action: 'scope', assetIds: reviewRun.candidates.filter(c => c.origin === origin).map(c => c.id), expectedScopeRevision: reviewRun.scopeRevision,
    consent: true, saveProject: false, capabilityTier: 1, approvalPolicy: 'auto_review', approvedPersonaIds: [],
    budgetUsd: 5, budgetRequests: 0, maxRpsPerOrigin: 3,
  })
  // Simulate a run that still carries the stale first-party + includeSubdomains candidate.
  const run = store.run(runId)
  store.runsRepo.updateRun(runId, { candidates: run.candidates.map(c => c.origin === origin ? { ...c, includeSubdomains: true } : c) })

  const approvedOrigins = new Set([origin])
  const applied = applyDiscoveredSubdomainsToRun(store, runId, {
    discovered: [
      discovered(`portal.${APEX}`, true, 'tenant.portal-saas.example.net'),
      discovered(`tenant1.portal.${APEX}`, false, null),
    ],
    queriedApexes: [APEX], skippedOrigins: [], warnings: [],
  }, approvedOrigins)

  assert.equal(assetRow(store, projectId, origin).thirdParty, true)
  assert.equal(store.run(runId).candidates.find(c => c.origin === origin)?.thirdParty, true)
  assert.deepEqual(applied.admittedOrigins, [], 'a third-party host must never anchor auto-admission')
}))

test('operator-owned assets are never flipped by discovery reconciliation', withStore(store => {
  const { projectId, runId } = setup(store)

  // 1. Discovery row the operator explicitly re-classified.
  const pinned = `https://sso.${APEX}`
  store.suggestCandidateHost(store.run(runId), pinned, 'subdomain_discovery', false, firstPartyDns())
  const pinnedId = assetRow(store, projectId, pinned).id
  store.projectsRepo.updateProjectAsset({ requestId: randomUUID(), projectId, assetId: pinnedId, thirdParty: true })
  const pinnedRow = assetRow(store, projectId, pinned)
  assert.ok(pinnedRow.source.startsWith(OPERATOR_CLASSIFIED_SOURCE_PREFIX))
  const res = store.suggestCandidateHost(store.run(runId), pinned, 'subdomain_discovery', false, firstPartyDns())
  assert.equal(res.reclassified, undefined)
  assert.equal(assetRow(store, projectId, pinned).thirdParty, true)
  const direct = store.projectsRepo.reconcileAssetClassification(projectId, pinned, { thirdParty: false, dnsSource: firstPartyDns() })
  assert.equal(direct.changed, false)
  assert.equal(!direct.changed && direct.reason, 'operator_owned')

  // 2. Host the operator added via Inventory → Add host, approved into default scope.
  const manual = `https://admin.${APEX}`
  store.addProjectAsset({ requestId: randomUUID(), projectId, origin: manual, source: 'Operator inventory', thirdParty: false })
  assert.ok(store.project(projectId).defaultScope.includes(manual))
  store.suggestCandidateHost(store.run(runId), manual, 'subdomain_discovery', true, thirdPartyDns('tenant.admin-saas.example.net'))
  assert.equal(assetRow(store, projectId, manual).thirdParty, false)
  assert.ok(store.project(projectId).defaultScope.includes(manual), 'operator approval is preserved')

  // 3. Project seed.
  const seedRes = store.projectsRepo.reconcileAssetClassification(projectId, SEED, { thirdParty: true, dnsSource: thirdPartyDns('edge.saas.example.net') })
  assert.equal(seedRes.changed, false)
  assert.equal(assetRow(store, projectId, SEED).thirdParty, false)

  // 4. A worker suggestion without DNS evidence never reclassifies an existing host.
  const worker = `https://cdn.${APEX}`
  store.suggestCandidateHost(store.run(runId), worker, 'subdomain_discovery', false, firstPartyDns())
  store.suggestCandidateHost(store.run(runId), worker, 'worker guess', true)
  assert.equal(assetRow(store, projectId, worker).thirdParty, false)

  for (const origin of [pinned, manual, SEED, worker]) assert.equal(reclassifiedEvents(store, origin).length, 0)
}))

test('passive DNS re-import reconciles existing discovery rows instead of keeping stale classifications', withStore(store => {
  const { projectId } = setup(store)
  const zoneV1 = [`auth.${APEX}. 300 IN A 192.0.2.20`, `www.${APEX}. 300 IN A 192.0.2.21`].join('\n')
  const first = store.importProjectDns({ requestId: randomUUID(), projectId, zone: SEED, document: zoneV1 })
  assert.equal(first.added, 2)
  assert.equal(assetRow(store, projectId, `https://auth.${APEX}`).thirdParty, false)

  const zoneV2 = [`auth.${APEX}. 300 IN CNAME tenant.auth-saas.example.net.`, `www.${APEX}. 300 IN A 192.0.2.21`].join('\n')
  const second = store.importProjectDns({ requestId: randomUUID(), projectId, zone: SEED, document: zoneV2 })
  assert.equal(second.added, 0)
  assert.equal(second.existing, 2)
  assert.equal(second.reclassified, 1)
  const row = assetRow(store, projectId, `https://auth.${APEX}`)
  assert.equal(row.thirdParty, true)
  assert.deepEqual(row.dnsSource?.externalAliases, ['tenant.auth-saas.example.net'])

  const third = store.importProjectDns({ requestId: randomUUID(), projectId, zone: SEED, document: zoneV2 })
  assert.equal(third.reclassified, 0, 'idempotent re-import')
}))

test('provenance predicate stays in sync with every automated classifier writer', () => {
  for (const source of ['subdomain_discovery', 'phase0_ct_discovery', 'phase0_subdomain_discovery']) {
    assert.equal(isDiscoveredSubdomainSource(source), true)
    assert.equal(isDiscoveryClassifiedAsset({ source, dnsSource: firstPartyDns() }), true)
    assert.equal(isDiscoveryClassifiedAsset({ source, dnsSource: null }), false, 'no DNS evidence => not classifier-backed')
    assert.equal(isDiscoveryClassifiedAsset({ source: `${OPERATOR_CLASSIFIED_SOURCE_PREFIX}${source}`, dnsSource: firstPartyDns() }), false)
  }
  const { candidates } = parseDnsInventory(SEED, `www.${APEX}. 300 IN A 192.0.2.1`)
  assert.equal(isDiscoveryClassifiedAsset(candidates[0]!), true)
  assert.equal(isDiscoveryClassifiedAsset({ source: 'Project seed', dnsSource: firstPartyDns() }), false)
})
