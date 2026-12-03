import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { buildAssignmentBriefPacket, classifyPersonaPrivilege } from '../src/server/orchestration/assignments/assignment-brief.ts'

const API_ORIGIN = 'https://api.m2r6-lab.example'

describe('M2 R6 Fix 1: multi-tenant persona classification', () => {
  test('classifyPersonaPrivilege classifies multi-tenant personas as multi_tenant (elevated: false, multiTenant: true) while keeping single-tenant elevated strictly elevated', () => {
    const membershipsMixed = classifyPersonaPrivilege('alice_cross', 'memberships=admin:org_a,viewer:org_b')
    assert.equal(membershipsMixed.tier, 'multi_tenant')
    assert.equal(membershipsMixed.elevated, false)
    assert.equal(membershipsMixed.multiTenant, true)

    const bracketMulti = classifyPersonaPrivilege('bob_shared', 'admin [org_alpha], member [org_beta]')
    assert.equal(bracketMulti.tier, 'multi_tenant')
    assert.equal(bracketMulti.elevated, false)
    assert.equal(bracketMulti.multiTenant, true)

    // Bare "dual" string without structured memberships/multi-tenant metadata is NOT classified as multi_tenant
    const bareDual = classifyPersonaPrivilege('dual_user', 'dual tenant')
    assert.equal(bareDual.tier, 'standard')
    assert.equal(bareDual.elevated, false)
    assert.equal(bareDual.multiTenant, false)

    const explicitMulti = classifyPersonaPrivilege('shared_user', 'multi-tenant')
    assert.equal(explicitMulti.tier, 'multi_tenant')
    assert.equal(explicitMulti.elevated, false)
    assert.equal(explicitMulti.multiTenant, true)

    // Multi-tenant where ALL memberships are admin/owner stays globally elevated
    const allAdminMulti = classifyPersonaPrivilege('global_ops', 'memberships=owner:org_a,admin:org_b')
    assert.equal(allAdminMulti.tier, 'elevated')
    assert.equal(allAdminMulti.elevated, true)
    assert.equal(allAdminMulti.multiTenant, false)

    // Single-tenant elevated roles remain strictly elevated
    for (const [handle, role] of [
      ['owner_a', 'owner'],
      ['admin_a', 'admin'],
      ['root_sys', 'superuser'],
      ['ops_root', 'root'],
      ['ci_bot', 'bot'],
      ['svc_sync', 'service'],
      ['mod_a', 'moderator'],
    ] as const) {
      const cls = classifyPersonaPrivilege(handle, role)
      assert.equal(cls.tier, 'elevated', `${handle}/${role} must stay elevated`)
      assert.equal(cls.elevated, true)
      assert.equal(cls.multiTenant, false)
    }

    // Standard member roles stay non-elevated and non-multiTenant.
    // Universal ladder (fix-persona-spine): ordinary `member` is `standard` (rank 1), strictly above lowest-tier viewer/guest/outsider (rank 0).
    const low = classifyPersonaPrivilege('member_a', 'member')
    assert.equal(low.tier, 'standard')
    assert.equal(low.elevated, false)
    assert.equal(low.multiTenant, false)
  })

  test('assignment-brief preserves long memberships=... role classification before truncating display string', () => {
    const packet = buildAssignmentBriefPacket({
      missionKind: 'multihop_chain',
      origin: API_ORIGIN,
      routes: [{ method: 'GET', path: '/api/v1/cache/items', riskScore: 80 }],
      personas: [
        { handle: 'owner_a', role: 'owner' },
        { handle: 'shared_actor', role: 'memberships=admin:org_alpha_long,viewer:org_beta_long' },
        { handle: 'member_a', role: 'member' },
      ],
    })
    const parsed = JSON.parse(packet.text) as {
      personas: Array<{ handle: string; roleTier: string; multiTenant?: boolean; elevated?: boolean }>
    }
    assert.deepEqual(parsed.personas.map(p => p.handle), ['member_a', 'shared_actor', 'owner_a'])
    assert.equal(parsed.personas[1]!.roleTier, 'multi_tenant')
    assert.equal(parsed.personas[1]!.multiTenant, true)
    assert.equal(parsed.personas[1]!.elevated, undefined)
    assert.equal(parsed.personas[2]!.elevated, true)
  })
})

describe('M2 R6 Fix 2: configured-order primary low-priv tie-breaking and single-actor continuity', () => {
  test('assignment-brief preserves configIndex ASC within same tier over alphabetical or harvestedIds/observation frequency', () => {
    // 1. assignment-brief: member_z configured at index 0 with 0 harvestedIds beats member_a at index 1 with 3 harvestedIds
    const brief = JSON.parse(buildAssignmentBriefPacket({
      missionKind: 'multihop_chain',
      origin: API_ORIGIN,
      routes: [{ method: 'GET', path: '/api/v1/items', riskScore: 80 }],
      personas: [
        { handle: 'owner_a', role: 'owner', harvestedIds: ['o1', 'o2', 'o3', 'o4'] },
        { handle: 'member_z', role: 'member', harvestedIds: [] },
        { handle: 'member_a', role: 'member', harvestedIds: ['i1', 'i2', 'i3'] },
      ],
    }).text) as { personas: Array<{ handle: string }> }
    assert.deepEqual(brief.personas.map(p => p.handle), ['member_z', 'member_a', 'owner_a'])
  })
})
