import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { classifyPersonaPrivilege } from '../src/server/orchestration/assignments/assignment-brief.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import {
  extractSiblingVerbCandidates,
  probeSiblingVerbCandidates,
} from '../src/server/discovery/providers/phase0-sibling-verbs.ts'
import {
  makeLabGrant,
  makeStore,
  setupApprovedRun,
  startHttpFixture,
  withEnv,
} from './v4-tier-helpers.ts'

describe('M2 R7 Fix 1: revoked_stale persona ranking and active low-priv primacy across all persona selectors', () => {
  test('classifyPersonaPrivilege ranks revoked/demoted/stale handles as revoked_stale (rank 3) strictly behind active low (0), standard (1), and multi_tenant (2)', () => {
    for (const [handle, role] of [
      ['revoked_or_demoted', 'revoked member'],
      ['demoted_user', 'demoted'],
      ['disabled_acct', 'disabled user'],
      ['suspended_member', 'suspended'],
      ['former_admin', 'former admin'],
      ['expired_session', 'expired token'],
    ] as const) {
      const cls = classifyPersonaPrivilege(handle, role)
      assert.equal(cls.tier, 'revoked_stale', `${handle} must be revoked_stale`)
      assert.equal(cls.revokedStale, true)
      assert.equal(cls.elevated, false)
      assert.equal(cls.multiTenant, false)
      assert.equal(cls.rank, 3)
    }

    const low = classifyPersonaPrivilege('viewer_a', 'viewer')
    const member = classifyPersonaPrivilege('member_a', 'member')
    const standard = classifyPersonaPrivilege('manager_a', 'manager')
    const multiTenant = classifyPersonaPrivilege('dual_user', 'memberships=admin:org_a,viewer:org_b')
    const revoked = classifyPersonaPrivilege('revoked_or_demoted', 'revoked member')
    const elevatedNonAdmin = classifyPersonaPrivilege('mod_ops', 'moderator')
    const elevatedAdmin = classifyPersonaPrivilege('owner_a', 'owner')

    assert.equal(low.rank, 0)
    // Universal ladder (fix-persona-spine): ordinary `member` is `standard` (rank 1), strictly above lowest-tier viewer/guest/outsider (rank 0).
    assert.equal(member.rank, 1)
    assert.equal(standard.rank, 1)
    assert.equal(multiTenant.rank, 2)
    assert.equal(revoked.rank, 3)
    assert.equal(elevatedNonAdmin.rank, 4)
    assert.equal(elevatedAdmin.rank, 5)
    assert.equal(low.revokedStale, false)
    assert.equal(standard.revokedStale, false)
    assert.equal(multiTenant.revokedStale, false)
    assert.equal(elevatedAdmin.revokedStale, false)
  })

  test('phase0-sibling-verbs skips revoked_or_demoted and admin, selecting active low-priv persona in configured order', async (t: TestContext) => {
    const authHeaders: Array<string | undefined> = []
    const fx = await startHttpFixture(t, (req, _body, res) => {
      authHeaders.push(typeof req.headers.authorization === 'string' ? req.headers.authorization : undefined)
      if (req.url === '/api/payouts/456/rebind' && req.method === 'OPTIONS') {
        res.statusCode = 204
        res.setHeader('Allow', 'PATCH')
        res.end()
        return
      }
      res.statusCode = 404
      res.end()
    })

    const { storage } = makeStore(t, 'kovo-m2-r7-sibling-')
    const { runId, run } = await setupApprovedRun(storage, { seeds: [fx.origin], budgetRequests: 200 })
    const broker = new RequestBroker({ rejectUnauthorized: false })
    const grant: Grant = {
      ...makeLabGrant(fx.origin),
      personas: new Map([
        ['admin_a', {
          id: 'p-admin', handle: 'admin_a', roleLabel: 'admin', privilege: 'admin' as const,
          originAllowlist: [fx.origin], authKind: 'bearer' as const, headerName: null, secret: 'admin-token', canaryMarkers: [],
        }],
        ['revoked_or_demoted', {
          id: 'p-revoked', handle: 'revoked_or_demoted', roleLabel: 'revoked member', privilege: 'member' as const,
          originAllowlist: [fx.origin], authKind: 'bearer' as const, headerName: null, secret: 'revoked-token', canaryMarkers: [],
        }],
        ['viewer_z', {
          id: 'p-viewer-z', handle: 'viewer_z', roleLabel: 'viewer', privilege: 'member' as const,
          originAllowlist: [fx.origin], authKind: 'bearer' as const, headerName: null, secret: 'viewer-z-token', canaryMarkers: [],
        }],
        ['viewer_a', {
          id: 'p-viewer-a', handle: 'viewer_a', roleLabel: 'viewer', privilege: 'member' as const,
          originAllowlist: [fx.origin], authKind: 'bearer' as const, headerName: null, secret: 'viewer-a-token', canaryMarkers: [],
        }],
      ]),
    }

    const candidates = extractSiblingVerbCandidates({
      endpoints: [
        { origin: fx.origin, method: 'PATCH', path: '/api/orders/123/rebind' },
        { origin: fx.origin, method: 'POST', path: '/api/payouts/456/approve' },
      ],
    })

    await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, () => probeSiblingVerbCandidates({
      storage,
      runId,
      scopeRevision: run.scopeRevision,
      broker,
      grant,
      signal: AbortSignal.timeout(10_000),
      candidates,
      personas: ['admin_a', 'revoked_or_demoted', 'viewer_a', 'viewer_z'],
    }))

    assert.ok(authHeaders.length > 0)
    assert.ok(
      authHeaders.every(h => h === 'Bearer viewer-z-token'),
      `expected configured active viewer_z token (never revoked_or_demoted or alphabetical viewer_a), got: ${authHeaders.join(', ')}`,
    )

    // When ONLY revoked_or_demoted + admin exist, fall back to unauthenticated (never use revoked or admin token)
    const revokedOnlyHeaders: Array<string | undefined> = []
    const fx2 = await startHttpFixture(t, (req, _body, res) => {
      revokedOnlyHeaders.push(typeof req.headers.authorization === 'string' ? req.headers.authorization : undefined)
      res.statusCode = 404
      res.end()
    })
    const { runId: runId2, run: run2 } = await setupApprovedRun(storage, { seeds: [fx2.origin], budgetRequests: 200 })
    const grantRevokedOnly: Grant = {
      ...makeLabGrant(fx2.origin),
      personas: new Map([
        ['admin_a', {
          id: 'p-admin2', handle: 'admin_a', roleLabel: 'admin', privilege: 'admin' as const,
          originAllowlist: [fx2.origin], authKind: 'bearer' as const, headerName: null, secret: 'admin-token', canaryMarkers: [],
        }],
        ['revoked_or_demoted', {
          id: 'p-revoked2', handle: 'revoked_or_demoted', roleLabel: 'revoked member', privilege: 'member' as const,
          originAllowlist: [fx2.origin], authKind: 'bearer' as const, headerName: null, secret: 'revoked-token', canaryMarkers: [],
        }],
      ]),
    }
    const cands2 = extractSiblingVerbCandidates({
      endpoints: [
        { origin: fx2.origin, method: 'PATCH', path: '/api/orders/123/rebind' },
        { origin: fx2.origin, method: 'POST', path: '/api/payouts/456/approve' },
      ],
    })
    await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, () => probeSiblingVerbCandidates({
      storage,
      runId: runId2,
      scopeRevision: run2.scopeRevision,
      broker,
      grant: grantRevokedOnly,
      signal: AbortSignal.timeout(10_000),
      candidates: cands2,
      personas: ['admin_a', 'revoked_or_demoted'],
    }))
    assert.ok(revokedOnlyHeaders.length > 0)
    assert.ok(revokedOnlyHeaders.every(h => h === undefined), `revoked/admin token must never be used: ${revokedOnlyHeaders.join(', ')}`)
  })
})
