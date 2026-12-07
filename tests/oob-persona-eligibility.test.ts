/**
 * `eligibleOobPersonaHandles`: seeded personas named by `oob_privileged_persona_forbidden` rejections (<1s, pure).
 * Classification comes from `persona-privilege.ts`; fixtures use generic handles only.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { OOB_PERSONA_HINT_BUDGETS } from '../src/server/run-safety-budgets.ts'
import {
  eligibleOobPersonaHandles,
  type OobPersonaMetadata,
} from '../src/server/verify/inline/oob-persona-eligibility.ts'

const personas = (entries: ReadonlyArray<[string, OobPersonaMetadata]>) => new Map(entries)

test('ranks lowest privilege first and excludes elevated, revoked, multi-tenant, cap: and anonymous personas', () => {
  const out = eligibleOobPersonaHandles(
    personas([
      ['p_lead', { roleLabel: 'admin' }],
      ['p_std', { roleLabel: 'member' }],
      ['p_ops', { roleLabel: 'x', privilege: 'owner' }],
      ['p_old', { roleLabel: 'member', privilege: 'revoked' }],
      ['p_span', { roleLabel: 'memberships=t1:member,t2:member' }],
      ['cap:derived', { roleLabel: 'member' }],
      ['anon', { roleLabel: 'member' }],
      ['p_ro', { roleLabel: 'viewer' }],
    ]),
  )
  assert.deepEqual(out, { handles: ['p_ro', 'p_std'], omitted: 0 })
})

test('caps the named handles at the budget and reports the overflow count', () => {
  const max = OOB_PERSONA_HINT_BUDGETS.maxNamedHandles
  const seeded = personas(
    Array.from({ length: max + 2 }, (_, i): [string, OobPersonaMetadata] => [
      `p${i}`,
      { roleLabel: 'member' },
    ]),
  )
  const out = eligibleOobPersonaHandles(seeded)
  assert.equal(out.handles.length, max)
  assert.deepEqual(
    out.handles,
    Array.from({ length: max }, (_, i) => `p${i}`),
  )
  assert.equal(out.omitted, 2)
})

test('empty or missing persona maps yield no handles', () => {
  assert.deepEqual(eligibleOobPersonaHandles(undefined), { handles: [], omitted: 0 })
  assert.deepEqual(eligibleOobPersonaHandles(new Map()), { handles: [], omitted: 0 })
  assert.deepEqual(eligibleOobPersonaHandles(personas([['p_root', { privilege: 'admin' }]])), {
    handles: [],
    omitted: 0,
  })
})
