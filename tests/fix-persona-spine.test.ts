/**
 * fix-persona-spine: universal Lowest-Privilege Persona Ranking Spine.
 *
 *   1. `classifyPersonaMetadata` ladder: lowest tier (anon / outsider / non-member / guest / viewer / external)
 *      rank 0 < standard member/user rank 1 < multi_tenant 2 < revoked_stale 3 < elevated 4-5.
 *   2. `resolveRunPersonas` preserves `approvedPersonaIds` order; `publicPersonasFromGrant` and the PTC exploiter
 *      persona descriptors keep structured `privilege` / `tenantRef` / `configIndex`.
 *   3. Phase-0 / sibling-verb / floor-lane / deterministic-engine persona choice goes through the one spine
 *      (`rankPersonasLowestPrivFirst`): never alphabetical, elevated / revoked / multi-tenant never default.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { createProjectPersona, resolveRunPersonas, type ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { personaPicks, type EnginePersona } from '../src/server/discovery/detectors/deterministic-engine.ts'
import { extractSiblingVerbCandidates, probeSiblingVerbCandidates } from '../src/server/discovery/providers/phase0-sibling-verbs.ts'
import { publicPersonasFromGrant } from '../src/server/orchestration/exec-exchange.ts'
import {
  classifyPersonaMetadata,
  isDefaultLowPrivPersona,
  pickLowestPrivPersona,
  rankPersonasLowestPrivFirst,
  sortPersonasLowestPrivFirst,
} from '../src/server/persona-privilege.ts'
import { ptcPersonaPub } from '../src/server/runtime/tools/ptc-exploiter.ts'
import { makeLabGrant, makeStore, setupApprovedRun, startHttpFixture, withEnv } from './v4-tier-helpers.ts'

describe('classifyPersonaMetadata universal rank ladder', () => {
  test('lowest-tier role labels rank 0, strictly below standard member/user/standard (rank 1)', () => {
    for (const role of ['outsider', 'anon', 'anonymous', 'guest', 'viewer', 'non_member', 'non-member', 'external', 'read-only', 'unauthenticated']) {
      const cls = classifyPersonaMetadata({ handle: `p_${role}`, roleLabel: role })
      assert.equal(cls.rank, 0, `${role} must be rank 0`)
      assert.equal(cls.tier, 'low', `${role} must be tier low`)
      assert.equal(isDefaultLowPrivPersona(cls), true)
    }
    for (const role of ['member', 'user', 'standard', 'customer', 'employee']) {
      const cls = classifyPersonaMetadata({ handle: `p_${role}`, roleLabel: role })
      assert.equal(cls.rank, 1, `${role} must be rank 1`)
      assert.equal(cls.tier, 'standard', `${role} must be tier standard`)
      assert.equal(isDefaultLowPrivPersona(cls), true)
    }
    // Handle-only fallback follows the same ladder (outsider no longer inverted behind member_b).
    assert.equal(classifyPersonaMetadata({ handle: 'outsider' }).rank, 0)
    assert.equal(classifyPersonaMetadata({ handle: 'member_b' }).rank, 1)
  })

  test('explicit privilege: viewer/low -> 0, member -> 1, member + lowest-tier roleLabel -> 0', () => {
    assert.equal(classifyPersonaMetadata({ handle: 'v', privilege: 'viewer', tenantRef: 'org_a' }).rank, 0)
    assert.equal(classifyPersonaMetadata({ handle: 'g', privilege: 'guest' }).rank, 0)
    assert.equal(classifyPersonaMetadata({ handle: 'l', privilege: 'low' }).rank, 0)
    const member = classifyPersonaMetadata({ handle: 'member_b', privilege: 'member', roleLabel: 'member (org_b)', tenantRef: 'org_b' })
    assert.equal(member.rank, 1)
    assert.equal(member.tier, 'standard')
    const outsider = classifyPersonaMetadata({ handle: 'outsider', privilege: 'member', roleLabel: 'outsider (no org membership)' })
    assert.equal(outsider.rank, 0)
    assert.equal(outsider.tier, 'low')
    const nonMember = classifyPersonaMetadata({ handle: 'nm', privilege: 'member', roleLabel: 'non_member' })
    assert.equal(nonMember.rank, 0)
  })

  test('full ladder: low 0 < standard 1 < multi_tenant 2 < revoked_stale 3 < elevated 4-5', () => {
    const ranks = {
      low: classifyPersonaMetadata({ handle: 'x', roleLabel: 'outsider' }),
      standard: classifyPersonaMetadata({ handle: 'x', privilege: 'member', tenantRef: 'org_a' }),
      multi: classifyPersonaMetadata({ handle: 'x', privilege: 'member', tenants: ['org_a', 'org_b'] }),
      revoked: classifyPersonaMetadata({ handle: 'x', privilege: 'member', roleLabel: 'revoked member' }),
      mod: classifyPersonaMetadata({ handle: 'x', roleLabel: 'moderator' }),
      admin: classifyPersonaMetadata({ handle: 'x', privilege: 'admin', tenantRef: 'org_a' }),
    }
    assert.deepEqual(
      Object.values(ranks).map(c => [c.tier, c.rank]),
      [['low', 0], ['standard', 1], ['multi_tenant', 2], ['revoked_stale', 3], ['elevated', 4], ['elevated', 5]],
    )
    // A revoked role label wins over a non-elevated privilege enum (the enum cannot express revocation).
    assert.equal(ranks.revoked.revokedStale, true)
    assert.equal(isDefaultLowPrivPersona(ranks.multi), false)
    assert.equal(isDefaultLowPrivPersona(ranks.revoked), false)
    assert.equal(isDefaultLowPrivPersona(ranks.admin), false)
  })
})

describe('lowest-privilege ordering spine', () => {
  const personas = [
    { handle: 'admin_a', roleLabel: 'admin (org_a)', privilege: 'admin', tenantRef: 'org_a' },
    { handle: 'member_b', roleLabel: 'member (org_b)', privilege: 'member', tenantRef: 'org_b' },
    { handle: 'revoked_x', roleLabel: 'revoked member', privilege: 'member', tenantRef: 'org_a' },
    { handle: 'dual_m', roleLabel: 'member', privilege: 'member', tenants: ['org_a', 'org_b'] },
    { handle: 'outsider', roleLabel: 'outsider (no org membership)', privilege: 'member', tenantRef: null },
    { handle: 'member_a', roleLabel: 'member (org_a)', privilege: 'member', tenantRef: 'org_a' },
  ]

  test('outsider beats member_b (never alphabetical); configured order breaks rank ties', () => {
    assert.ok('member_b' < 'outsider', 'alphabetical order would wrongly put member_b first')
    assert.deepEqual(
      sortPersonasLowestPrivFirst(personas).map(p => p.handle),
      ['outsider', 'member_b', 'member_a', 'dual_m', 'revoked_x', 'admin_a'],
    )
    const withIndex = [{ handle: 'member_a', configIndex: 5 }, { handle: 'member_c', configIndex: 1 }]
    assert.deepEqual(sortPersonasLowestPrivFirst(withIndex).map(p => p.handle), ['member_c', 'member_a'])
  })

  test('elevated / revoked_stale / multi_tenant are excluded from default low-priv origin personas', () => {
    const ranked = rankPersonasLowestPrivFirst(personas.map(p => p.handle), h => personas.find(p => p.handle === h)!)
    const lowPriv = ranked.filter(entry => isDefaultLowPrivPersona(entry.cls)).map(entry => entry.item)
    assert.deepEqual(lowPriv, ['outsider', 'member_b', 'member_a'])
    assert.equal(pickLowestPrivPersona(personas, p => p), personas[4])
    assert.equal(pickLowestPrivPersona([personas[0]!, personas[2]!, personas[3]!], p => p), undefined)
  })
})

describe('approved order and structured metadata survive end-to-end', () => {
  test('resolveRunPersonas preserves approvedPersonaIds order regardless of SQLite row order', (t: TestContext) => {
    const { storage } = makeStore(t, 'kovo-fix-persona-spine-vault-')
    const origin = 'https://app.persona-spine.example'
    const project = storage.createProject({ requestId: randomUUID(), name: 'Persona spine', seeds: [origin], environment: 'local-lab' })
    const make = (handle: string, privilege: 'admin' | 'member', tenantRef: string | null) => createProjectPersona(storage, {
      requestId: randomUUID(), projectId: project.id, handle, roleLabel: handle, privilege, tenantRef,
      originAllowlist: [origin], authKind: 'bearer', secret: `${handle}-secret-value`, canaryMarkers: [],
    })
    const admin = make('admin_a', 'admin', 'org_a')
    const memberB = make('member_b', 'member', 'org_b')
    const outsider = make('outsider', 'member', null)
    const resolved = resolveRunPersonas(storage, project.id, [outsider.id, admin.id, memberB.id])
    assert.deepEqual([...resolved.keys()], ['outsider', 'admin_a', 'member_b'])
    assert.equal(resolved.get('member_b')?.tenantRef, 'org_b')
    assert.equal(resolved.get('admin_a')?.privilege, 'admin')
    const reversed = resolveRunPersonas(storage, project.id, [memberB.id, outsider.id])
    assert.deepEqual([...reversed.keys()], ['member_b', 'outsider'])
  })

  test('publicPersonasFromGrant keeps privilege and tenantRef; ptcPersonaPub keeps full metadata', () => {
    const grant = {
      personas: new Map([
        ['member_b', { handle: 'member_b', roleLabel: 'member (org_b)', originAllowlist: ['https://a.example'], privilege: 'member', tenantRef: 'org_b' }],
        ['outsider', { handle: 'outsider', roleLabel: 'outsider', originAllowlist: ['https://a.example'] }],
      ]),
    }
    const pub = publicPersonasFromGrant(grant)
    assert.deepEqual(pub[0], { handle: 'member_b', roleLabel: 'member (org_b)', originAllowlist: ['https://a.example'], privilege: 'member', tenantRef: 'org_b', configIndex: 0 })
    assert.equal(pub[1]!.privilege, null)
    assert.equal(pub[1]!.tenantRef, null)
    assert.equal(pub[1]!.configIndex, 1)
    const ptc = ptcPersonaPub(pub[0]!)
    assert.equal(ptc.handle, 'member_b')
    assert.equal(ptc.role, 'member (org_b)')
    assert.equal(ptc.privilege, 'member')
    assert.equal(ptc.tenantRef, 'org_b')
    assert.equal(ptc.configIndex, 0)
  })
})

describe('deterministic-engine personaPicks', () => {
  const engine = (handle: string, roleLabel: string, privilege: EnginePersona['privilege'], tenant?: string): EnginePersona =>
    ({ handle, roleLabel, privilege, ...(tenant ? { tenant } : {}) })

  test('lowestPriv is the lowest-rank default persona while owner/crossTenant BOLA pairs stay stable', () => {
    // Low-priv-first input order (as produced by the floor lane): outsider carries privilege=member but no tenant.
    const personas = [
      engine('outsider', 'outsider (no org membership)', 'member'),
      engine('member_a', 'member (org_a)', 'member', 'org_a'),
      engine('member_b', 'member (org_b)', 'member', 'org_b'),
      engine('admin_a', 'admin (org_a)', 'admin', 'org_a'),
    ]
    const picks = personaPicks(personas)
    assert.equal(picks.lowestPriv?.handle, 'outsider')
    assert.equal(picks.owner?.handle, 'member_a', 'a tenant-less outsider never becomes the BOLA owner')
    assert.equal(picks.crossTenant?.handle, 'member_b')
    assert.equal(picks.admin?.handle, 'admin_a')
    // The outsider shares no tenant with the owner, so passive owner-slot reads stay with the owner.
    assert.equal(picks.passiveReader?.handle, 'member_a')
  })

  test('same-tenant lowest-privilege persona becomes the passive reader; elevated never does', () => {
    const personas = [
      engine('viewer_a', 'viewer (org_a)', 'viewer', 'org_a'),
      engine('owner_a', 'owner (org_a)', 'owner', 'org_a'),
      engine('member_b', 'member (org_b)', 'member', 'org_b'),
    ]
    const picks = personaPicks(personas)
    assert.equal(picks.lowestPriv?.handle, 'viewer_a')
    assert.equal(picks.passiveReader?.handle, 'viewer_a')
    assert.equal(picks.owner?.handle, 'owner_a')
    assert.equal(picks.crossTenant?.handle, 'member_b')
    assert.equal(picks.lower?.handle, 'viewer_a')
    const elevatedOnly = personaPicks([engine('admin_a', 'admin', 'admin', 'org_a'), engine('owner_x', 'owner', 'owner', 'org_a')])
    assert.equal(elevatedOnly.lowestPriv, undefined)
    assert.equal(elevatedOnly.passiveReader?.handle, elevatedOnly.owner?.handle)
  })
})

describe('phase0-sibling-verbs low-privilege persona selection', () => {
  test('structured outsider (privilege=member) beats member_b and a preferred member_b persona', async (t: TestContext) => {
    const authHeaders: Array<string | undefined> = []
    const fx = await startHttpFixture(t, (req, _body, res) => {
      authHeaders.push(typeof req.headers.authorization === 'string' ? req.headers.authorization : undefined)
      res.statusCode = 404
      res.end()
    })
    const { storage } = makeStore(t, 'kovo-fix-persona-spine-sv-')
    const { runId, run } = await setupApprovedRun(storage, { seeds: [fx.origin], budgetRequests: 200 })
    const persona = (handle: string, roleLabel: string, privilege: 'admin' | 'member', tenantRef: string | null): [string, ResolvedPersona] => [handle, {
      id: `p-${handle}`, handle, roleLabel, privilege, tenantRef, originAllowlist: [fx.origin],
      authKind: 'bearer', headerName: null, secret: `${handle}-token`, canaryMarkers: [],
    }]
    const grant: Grant = {
      ...makeLabGrant(fx.origin),
      personas: new Map([
        persona('admin_a', 'admin', 'admin', 'org_a'),
        persona('member_b', 'member', 'member', 'org_b'),
        persona('outsider', 'outsider (no org membership)', 'member', null),
      ]),
    }
    const candidates = extractSiblingVerbCandidates({
      endpoints: [
        { origin: fx.origin, method: 'PATCH', path: '/api/orders/123/rebind' },
        { origin: fx.origin, method: 'POST', path: '/api/payouts/456/approve' },
      ],
    })
    assert.ok(candidates.length > 0)
    await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, () => probeSiblingVerbCandidates({
      storage, runId, scopeRevision: run.scopeRevision, broker: new RequestBroker({ rejectUnauthorized: false }), grant,
      signal: AbortSignal.timeout(10_000), candidates, personas: ['admin_a', 'member_b', 'outsider'],
      originStates: new Map([[fx.origin, { requestsUsed: 0, perOriginCap: 50, persona: 'member_b' }]]),
    }))
    assert.ok(authHeaders.length > 0)
    assert.ok(authHeaders.every(h => h === 'Bearer outsider-token'), `expected outsider token only, got: ${authHeaders.join(', ') || '(none)'}`)
  })
})
