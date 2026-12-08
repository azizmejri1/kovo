/**
 * Class guard for Plane-1 actor attribution: operator personas configured without `tenantRef` / `privilege` must
 * reach the shared adjudicator carrying the replay-attested identity (else the kernel rejects with
 * `invalid_actor_attribution`), while operator-declared fields always win and unattributed identities never project.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { AutorizeAnomaly } from '../src/server/engine/autorize-diff.ts'
import { attributePlane1Personas } from '../src/server/orchestration/plane1-persona-attribution.ts'

const persona = (handle: string, roleLabel: string, extra: Partial<ResolvedPersona> = {}) =>
  ({
    id: handle,
    handle,
    roleLabel,
    tenantRef: null,
    privilege: null,
    originAllowlist: [],
    authKind: 'bearer',
    headerName: null,
    secret: 'unused',
    canaryMarkers: [],
    ...extra,
  }) as ResolvedPersona

const anomaly = (over: Partial<AutorizeAnomaly> = {}) =>
  ({
    kind: 'ANOMALY_INTRA_TENANT_RBAC',
    ownerPersona: 'p_owner',
    victimTenant: 'tenant-a',
    attackerPersona: 'p_member',
    attackerTenant: 'tenant-a',
    attackerRole: 'member',
    ...over,
  }) as AutorizeAnomaly

test('fills replay-attested tenant + role into unattributed attacker/owner personas without mutating the input', () => {
  const base = new Map([
    ['p_owner', persona('p_owner', 'owner')],
    ['p_member', persona('p_member', 'custom label')],
    ['p_other', persona('p_other', 'owner')],
  ])
  const out = attributePlane1Personas(base, anomaly())
  assert.notEqual(out, base)
  assert.equal(out.get('p_owner')!.tenantRef, 'tenant-a')
  assert.equal(out.get('p_owner')!.privilege, 'owner')
  assert.equal(out.get('p_member')!.tenantRef, 'tenant-a')
  assert.equal(
    out.get('p_member')!.privilege,
    'member',
    'non-enum roleLabel falls back to the replay role',
  )
  assert.equal(out.get('p_other')!.tenantRef, null, 'personas outside the anomaly stay untouched')
  assert.equal(base.get('p_owner')!.tenantRef, null, 'input map is never mutated')
  assert.equal(base.get('p_member')!.privilege, null)
})

test('operator-declared tenantRef / privilege always win (fill-only)', () => {
  const base = new Map([
    ['p_owner', persona('p_owner', 'owner', { tenantRef: 'declared-a', privilege: 'admin' })],
    ['p_member', persona('p_member', 'member', { tenantRef: 'declared-a', privilege: 'viewer' })],
  ])
  const out = attributePlane1Personas(base, anomaly())
  assert.equal(out, base, 'fully attributed personas return the same map')
  assert.equal(out.get('p_member')!.privilege, 'viewer')
})

test('anonymous / unresolved tenants are never projected', () => {
  for (const tenant of ['public', 'unresolved', '']) {
    const base = new Map([['p_member', persona('p_member', 'not-a-role')]])
    const out = attributePlane1Personas(
      base,
      anomaly({ attackerTenant: tenant, attackerRole: 'anon', ownerPersona: '' }),
    )
    assert.equal(out.get('p_member')!.tenantRef, null, `tenant ${JSON.stringify(tenant)}`)
    assert.equal(out.get('p_member')!.privilege, null)
  }
})
