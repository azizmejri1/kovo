/**
 * Witness replay never runs the intra-tenant RBAC `privileged_control` arm under an explicit cross-tenant oracle.
 *
 *   - `tenancy_canary` / `tenancy_secondary_fk` (and the other non-RBAC witness oracles) never select a privileged
 *     persona — not a cited witness, not the run's `privilegedPersona`, not a setup-free back-resolution — and the
 *     replayer's applicability gate refuses the arm, so no unrelated persona replays against the seeded victim object;
 *   - `intra_tenant_rbac_bfla` and the unset same-tenant default still select and require the privileged control
 *     (fail-closed inverted-rank detail intact: 0 FP).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type {
  ReplayTraceInput,
  TraceStep,
} from '../src/server/verify/compiler/trace-witness-plan.ts'
import {
  privilegedControlApplies,
  selectPrivilegedPersona,
} from '../src/server/verify/compiler/trace-witness-priv-persona.ts'
import { WITNESS_KERNEL_ORACLES } from '../src/server/verify/compiler/trace-to-kernel.ts'

const persona = (handle: string, tenantRef: string, privilege: string): ResolvedPersona =>
  ({
    id: `p_${handle}`,
    handle,
    roleLabel: handle,
    tenantRef,
    privilege,
  }) as unknown as ResolvedPersona

const PERSONAS = new Map<string, ResolvedPersona>([
  ['a_owner', persona('a_owner', 'tenant-a', 'owner')],
  ['a_member', persona('a_member', 'tenant-a', 'member')],
  ['b_owner', persona('b_owner', 'tenant-b', 'owner')],
  ['b_member', persona('b_member', 'tenant-b', 'member')],
])

const step = (p: string): TraceStep =>
  ({ persona: p, tpl: { operationKey: 'PATCH /api/items/:id' } }) as unknown as TraceStep

const inputOf = (oracle: string | undefined, privilegedPersona?: string): ReplayTraceInput =>
  ({
    personas: PERSONAS,
    ...(oracle ? { oracle } : {}),
    ...(privilegedPersona ? { privilegedPersona } : {}),
  }) as unknown as ReplayTraceInput

const plan = (victimPersona: string, terminal: string) => ({
  victimPersona,
  terminal: { persona: terminal },
})

const CROSS_TENANT = WITNESS_KERNEL_ORACLES.filter(o => o !== 'intra_tenant_rbac_bfla')

test('explicit cross-tenant oracles never select a privileged persona', () => {
  assert.ok(
    CROSS_TENANT.includes('tenancy_canary') && CROSS_TENANT.includes('tenancy_secondary_fk'),
  )
  for (const oracle of CROSS_TENANT) {
    for (const priv of ['a_owner', 'b_owner']) {
      const input = inputOf(oracle, priv)
      const pick = selectPrivilegedPersona(input, step('b_member'), [step('b_owner')], () => [
        step('b_owner'),
      ])
      assert.equal(pick.persona, null, `${oracle}/${priv}: persona`)
      assert.equal(pick.inverted, null, `${oracle}/${priv}: no inverted fail`)
      assert.equal(pick.setupFree(), null, `${oracle}/${priv}: setup-free`)
      // Defense in depth: even a plan carrying a privileged persona is refused the arm (victim and attacker in
      // different tenants, and in the same tenant alike).
      assert.equal(privilegedControlApplies(input, false, plan('a_member', 'b_member')), false)
      assert.equal(privilegedControlApplies(input, false, plan('b_owner', 'b_member')), false)
    }
  }
})

test('explicit RBAC oracle still selects and requires the privileged control', () => {
  const input = inputOf('intra_tenant_rbac_bfla', 'a_owner')
  const pick = selectPrivilegedPersona(input, step('a_member'), [])
  assert.equal(pick.persona, 'a_owner')
  assert.equal(privilegedControlApplies(input, true, plan('a_owner', 'a_member')), true)
  // Inverted citation (lower-ranked witness, no outranking fallback) still fails closed before any replay.
  const inverted = selectPrivilegedPersona(inputOf('intra_tenant_rbac_bfla'), step('a_owner'), [
    step('a_member'),
  ])
  assert.equal(inverted.persona, null)
  assert.match(inverted.inverted ?? '', /does not outrank/)
})

test('unset oracle: same-tenant victim keeps the privileged control, cross-tenant victim drops it', () => {
  const input = inputOf(undefined, 'a_owner')
  assert.equal(selectPrivilegedPersona(input, step('a_member'), []).persona, 'a_owner')
  assert.equal(privilegedControlApplies(input, false, plan('a_owner', 'a_member')), true)
  assert.equal(privilegedControlApplies(input, false, plan('b_owner', 'a_member')), false)
  // An RBAC plan (setup-free witness mode) always keeps the arm regardless of the requested oracle.
  assert.equal(privilegedControlApplies(input, true, plan('b_owner', 'a_member')), true)
})
