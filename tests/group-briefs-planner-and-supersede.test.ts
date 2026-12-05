/**
 * Group suite: grey-box discovery guidance and planner dedupe.
 *
 * Test-Suite v2 Phase 2 consolidation (wave 5d): folds these legacy ticket-named suites (one
 * `describe` block per former file; helpers and hooks stay scoped to their block):
 *   - tests/v8-m2-gb-discovery.test.ts
 *   - tests/v8-planner-dedupe.test.ts
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test } from 'node:test'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { runPhase0Recon } from '../src/server/discovery/providers/phase0-recon.ts'
import { makeLabGrant, makeStore, setupApprovedRun, withEnv } from './v4-tier-helpers.ts'

describe('grey-box discovery and multi-hop guidance (formerly v8-m2-gb-discovery)', () => {
  /**
   * v8 M2 Grey-Box Discovery: Phase-0 discovery prefers low-privilege personas and never escalates
   * to owner/admin on non-root seed/API endpoints.
   */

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
})

describe('zero-recall-loss planner dedupe (formerly v8-planner-dedupe)', () => {
})
