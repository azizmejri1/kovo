/**
 * v8 M2 Grey-Box Discovery & Multi-Hop Guidance Tests.
 *
 * Pure behavioral regression suite covering:
 *  1. Cross-origin `publicOrigins` + sibling routes + sibling `resourceSamples` rendered in
 *     Grey-Box `AssignmentBrief` (`assignment-brief.ts`, `exec-recon-planner.ts`), strictly
 *     within the 4 KB brief cap.
 *  3. Generic (zero v8 contamination) brief/playbook guidance enforcing:
 *     - Push to terminal impact (never stop at intermediate invite/token/metadata/role-write hops)
 *     - Attacker/low-priv persona ONLY for discovery & attack hops (no victim/owner/admin shortcuts)
 *     - Dual-tenant base persona class selection (`dual_tenant_abac`, never unmapped `cross_tenant_data_access`).
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { dirname, resolve } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

import {
  ASSIGNMENT_BRIEF_MAX_BYTES,
  ASSIGNMENT_BRIEF_MAX_BYTES_WITH_CODE,
  buildAssignmentBriefPacket,
  buildMultiHopProofContract,
  type AssignmentBriefRoute,
} from '../src/server/orchestration/assignments/assignment-brief.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { runPhase0Recon } from '../src/server/discovery/providers/phase0-recon.ts'
import { MULTIHOP_CHAINS_SKILL, clearSkillsCache, loadSkill } from '../src/server/runtime/tools/skills.ts'
import { makeLabGrant, makeStore, setupApprovedRun, withEnv } from './v4-tier-helpers.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

test('1a. buildAssignmentBriefPacket serializes publicOrigins and multi-origin routes within budget', () => {
  const originA = 'https://portal.example.test'
  const originB = 'https://idp.example.test'
  const originC = 'https://exports.example.test'

  // Single-origin brief omits publicOrigins and stays <= 1.5 KB.
  const single = buildAssignmentBriefPacket({
    missionKind: 'class_scan',
    origin: originA,
    publicOrigins: [originA],
    routes: [{ method: 'GET', path: '/api/items', riskScore: 60 }],
  })
  assert.ok(single.bytes <= ASSIGNMENT_BRIEF_MAX_BYTES)
  const parsedSingle = JSON.parse(single.text) as { publicOrigins?: string[]; routes: AssignmentBriefRoute[] }
  assert.equal(parsedSingle.publicOrigins, undefined, 'single-origin brief must omit publicOrigins')

  // Multi-origin brief serializes publicOrigins and preserves routes across EVERY approved origin.
  const multiRoutes: AssignmentBriefRoute[] = []
  for (let i = 1; i <= 5; i += 1) {
    multiRoutes.push({ origin: originA, method: 'POST', path: `/api/a/route-${i}`, riskScore: 95 - i })
    multiRoutes.push({ origin: originB, method: 'POST', path: `/api/b/route-${i}`, riskScore: 80 - i })
    multiRoutes.push({ origin: originC, method: 'GET', path: `/api/c/route-${i}`, riskScore: 70 - i })
  }
  const multi = buildAssignmentBriefPacket({
    missionKind: 'class_scan',
    origin: originA,
    publicOrigins: [originA, originB, originC],
    routes: multiRoutes,
  })
  assert.ok(
    multi.bytes <= ASSIGNMENT_BRIEF_MAX_BYTES_WITH_CODE,
    `multi-origin brief exceeded 4 KB cap: ${multi.bytes} B`,
  )
  const parsedMulti = JSON.parse(multi.text) as {
    origin: string
    publicOrigins?: string[]
    routes: AssignmentBriefRoute[]
  }
  assert.deepEqual(parsedMulti.publicOrigins, [originA, originB, originC])
  const representedOrigins = new Set(parsedMulti.routes.map(r => r.origin))
  assert.equal(representedOrigins.has(originA), true, 'must include routes for originA')
  assert.equal(representedOrigins.has(originB), true, 'must include routes for sibling originB')
  assert.equal(representedOrigins.has(originC), true, 'must include routes for sibling originC')
  // Round-robin interleaving places top route of each origin near the front.
  assert.deepEqual(
    parsedMulti.routes.slice(0, 3).map(r => r.origin),
    [originA, originB, originC],
  )
})

test('3. Brief contract and multihop-chains skill enforce terminal impact, attacker-only personas, dual-tenant classes, and zero v8 contamination', () => {
  const full = buildMultiHopProofContract(false, {
    missionKind: 'multihop_chain',
    origin: 'https://svc.example.test',
    routes: [{ method: 'POST', path: '/api/v1/exports', riskScore: 90 }],
  })
  const compact = buildMultiHopProofContract(true, {
    missionKind: 'class_scan',
    origin: 'https://svc.example.test',
    publicOrigins: ['https://svc.example.test', 'https://idp.example.test'],
  })
  clearSkillsCache()
  const skill = loadSkill(MULTIHOP_CHAINS_SKILL)
  assert.ok(skill, 'multihop-chains skill must load')

  const surfaces = [
    { name: 'full contract', text: JSON.stringify(full) },
    { name: 'compact contract', text: JSON.stringify(compact) },
    { name: 'multihop-chains.md', text: skill!.content },
  ]
  for (const surface of surfaces) {
    assert.match(surface.text, /terminalHopId/, `${surface.name} must instruct chaining to terminalHopId`)
    assert.match(surface.text, /privileged|victim\/owner\/admin/i, `${surface.name} must reserve privileged personas for controls`)
    assert.doesNotMatch(surface.text, /cross_tenant_data_access/, `${surface.name} must NOT mention unmapped cross_tenant_data_access`)
    assert.match(surface.text, /arm(?:\\?["'])?\s*:\s*\\?["']control\\?["']/, `${surface.name} must explicitly show { arm: "control" } for negative controls`)
  }
  for (const contractSurface of surfaces.slice(0, 2)) {
    assert.match(contractSurface.text, /dual_tenant_abac/, `${contractSurface.name} must mention dual_tenant_abac for dual-tenant chains`)
    assert.match(contractSurface.text, /own[- ]tenant/i, `${contractSurface.name} must forbid proving own-tenant resource reads`)
  }
  // Real-repo v8 contamination scan: asserted once in tests/v8-contamination.test.ts and by scripts/check-v8-contamination.ts (worker-gate + CI).
})

test('4. Phase-0 discovery prefers low-privilege personas and never escalates to owner/admin on non-root seed/API endpoints', async t => {
  const requestsSeen: Array<{ path: string; auth: string }> = []
  const srv = createServer((req, res) => {
    const urlPath = (req.url ?? '/').split('?')[0] || '/'
    const auth = String(req.headers.authorization ?? '')
    requestsSeen.push({ path: urlPath, auth })
    if (urlPath === '/') {
      res.writeHead(200, { 'content-type': 'text/html' })
      res.end('<html><body><a href="/api/routes">Routes</a></body></html>')
      return
    }
    if (urlPath === '/api/routes' || urlPath === '/config.json' || urlPath === '/openapi.json') {
      if (auth === 'Bearer owner-tok' || auth === 'Bearer admin-tok') {
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ secretAdminRoutes: ['/api/admin/export'] }))
        return
      }
      res.writeHead(403, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ error: 'forbidden' }))
      return
    }
    res.writeHead(404, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ error: 'not found' }))
  }).listen(0, '127.0.0.1')
  t.after(() => new Promise<void>(r => { srv.closeAllConnections(); srv.close(() => r()) }))
  await once(srv, 'listening')
  const origin = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`

  const { storage } = makeStore(t, 'kovo-v8-m2-phase0-priv-')
  const setup = await setupApprovedRun(storage, { seeds: [origin], budgetRequests: 400 })
  const grant = makeLabGrant(origin, { tier: 2 })
  grant.personas = new Map([
    ['owner_a', { id: 'p-owner', handle: 'owner_a', roleLabel: 'owner (org_a)', originAllowlist: [origin], authKind: 'bearer', headerName: null, secret: 'owner-tok', canaryMarkers: [] }],
    ['admin_a', { id: 'p-admin', handle: 'admin_a', roleLabel: 'admin (org_a)', originAllowlist: [origin], authKind: 'bearer', headerName: null, secret: 'admin-tok', canaryMarkers: [] }],
    ['member_b', { id: 'p-member', handle: 'member_b', roleLabel: 'member (org_b)', originAllowlist: [origin], authKind: 'bearer', headerName: null, secret: 'member-tok', canaryMarkers: [] }],
  ])

  await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, () => runPhase0Recon({
    storage,
    runId: setup.runId,
    scopeRevision: setup.run.scopeRevision,
    tier: 2,
    origins: [origin],
    // Intentionally pass high-priv personas first to verify Phase-0 sorts low-priv first internally.
    personas: ['owner_a', 'admin_a', 'member_b'],
    budgetRequests: 400,
    broker: new RequestBroker({ rejectUnauthorized: false }),
    grant,
    signal: AbortSignal.timeout(15_000),
  }))

  const nonRootPrivileged = requestsSeen.filter(
    r => r.path !== '/' && (r.auth === 'Bearer owner-tok' || r.auth === 'Bearer admin-tok'),
  )
  assert.deepEqual(
    nonRootPrivileged,
    [],
    `Phase-0 must never escalate to owner/admin personas on non-root endpoints, saw: ${JSON.stringify(nonRootPrivileged)}`,
  )
  assert.equal(
    requestsSeen.some(r => r.path === '/api/routes' && r.auth === 'Bearer member-tok'),
    true,
    'Phase-0 must probe non-root endpoints using low-privilege persona member_b',
  )
})
