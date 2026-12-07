/**
 * Owner A / Member A / Owner B persona readiness slots share the Phase-0 crawl's single stratification selector.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type {
  Phase0OriginCtx,
  Phase0RunCtx,
} from '../src/server/discovery/providers/phase0/context.ts'
import {
  phase0OriginReadHelpers,
  stratifiedCrawlPersonasFor,
} from '../src/server/discovery/providers/phase0/stages/origin-setup.ts'
import {
  stratifiedPersonaSlots,
  type PersonaMetadataInput,
  type StratifiedPersonaSlots,
} from '../src/server/persona-privilege.ts'
import { personaSlotRows } from '../src/components/project/persona-slots.ts'

const ORIGIN = 'https://app.example.test'

const persona = (
  handle: string,
  privilege: string,
  tenantRef?: string,
  roleLabel = '',
): PersonaMetadataInput => ({
  handle,
  privilege,
  tenantRef: tenantRef ?? null,
  roleLabel,
})

const TRIPLE: readonly PersonaMetadataInput[] = [
  persona('org_a_member', 'member', 'org-a', 'Member'),
  persona('org_a_owner', 'owner', 'org-a', 'Owner'),
  persona('org_b_owner', 'owner', 'org-b', 'Owner'),
]

/** Crawl-time selection for one origin through the real `phase0OriginReadHelpers` persona spine. */
function crawlSelection(personas: readonly PersonaMetadataInput[]): string[] {
  const grantPersonas = new Map(personas.map(p => [p.handle, { ...p, originAllowlist: [ORIGIN] }]))
  const run = {
    host: { scoreEndpointRisk: () => 0, STATIC_ASSET_RE: /$^/ },
    storage: {},
    runId: 'run-slots',
    readPagedMetrics: [],
    scopeRevision: 0,
    dynamicPaths: new Set<string>(),
    grant: { personas: grantPersonas },
    params: { personas: personas.map(p => p.handle) },
    dynamicParams: new Map(),
  } as unknown as Phase0RunCtx
  const oc = {
    origin: ORIGIN,
    rejectedPersonas: new Set<string>(),
    evidenceFor: () => undefined,
  } as unknown as Phase0OriginCtx
  phase0OriginReadHelpers(run, oc)
  return stratifiedCrawlPersonasFor(oc)
}

const slotHandles = (slots: StratifiedPersonaSlots): string[] =>
  [slots.ownerA.handle, slots.memberA.handle, slots.ownerB.handle].filter(
    (h): h is string => h !== null,
  )

/** Parity: whenever an owner is selected, the filled slots are exactly the crawler's stratified set, in order. */
function assertCrawlParity(personas: readonly PersonaMetadataInput[]): StratifiedPersonaSlots {
  const slots = stratifiedPersonaSlots(personas)
  const crawl = crawlSelection(personas)
  if (slots.ownerA.handle !== null) assert.deepEqual(slotHandles(slots), crawl)
  else for (const handle of slotHandles(slots)) assert.ok(crawl.includes(handle))
  return slots
}

describe('stratified persona readiness slots', () => {
  test('a complete Owner A / Member A / Owner B triple resolves all three slots', () => {
    const slots = assertCrawlParity(TRIPLE)
    assert.deepEqual(slots, {
      ownerA: { handle: 'org_a_owner', roleLabel: 'Owner', tenantRef: 'org-a', missing: null },
      memberA: { handle: 'org_a_member', roleLabel: 'Member', tenantRef: 'org-a', missing: null },
      ownerB: { handle: 'org_b_owner', roleLabel: 'Owner', tenantRef: 'org-b', missing: null },
    })
  })

  test('a member without a known tenant reports a tenant gap', () => {
    const personas = [persona('lone_member', 'member', undefined, 'Member'), TRIPLE[1]!, TRIPLE[2]!]
    const slots = assertCrawlParity(personas)
    assert.equal(slots.memberA.handle, 'lone_member')
    assert.equal(slots.memberA.missing, 'tenant')
    assert.equal(slots.ownerA.missing, null)
  })

  test('a peer owner sharing Owner A tenant never fills Owner B', () => {
    const personas = [TRIPLE[0]!, TRIPLE[1]!, persona('org_a_admin', 'admin', 'org-a', 'Admin')]
    const slots = assertCrawlParity(personas)
    assert.equal(slots.ownerB.handle, null)
    assert.equal(slots.ownerB.missing, 'disjoint_tenant')
  })

  test('revoked and multi-tenant personas are excluded from every slot', () => {
    const personas = [
      ...TRIPLE,
      persona('org_c_owner_revoked', 'revoked', 'org-c'),
      {
        handle: 'dual_member',
        privilege: 'member',
        tenants: ['org-a', 'org-c'],
        roleLabel: 'Member',
      },
    ]
    const slots = assertCrawlParity(personas)
    assert.deepEqual(slotHandles(slots), ['org_a_owner', 'org_a_member', 'org_b_owner'])
    const onlyExcluded = stratifiedPersonaSlots(personas.slice(3))
    assert.deepEqual(slotHandles(onlyExcluded), [])
    assert.equal(onlyExcluded.ownerA.missing, 'missing_persona')
    assert.equal(onlyExcluded.memberA.missing, 'missing_persona')
  })

  test('missing personas and missing privilege are distinguished', () => {
    const none = assertCrawlParity([])
    for (const slot of [none.ownerA, none.memberA, none.ownerB])
      assert.equal(slot.missing, 'missing_persona')
    const membersOnly = assertCrawlParity([TRIPLE[0]!])
    assert.equal(membersOnly.ownerA.missing, 'privilege')
    assert.equal(membersOnly.memberA.handle, 'org_a_member')
    assert.equal(membersOnly.ownerB.missing, 'privilege')
    const ownerOnly = assertCrawlParity([TRIPLE[1]!])
    assert.equal(ownerOnly.ownerA.handle, 'org_a_owner')
    assert.equal(ownerOnly.memberA.missing, 'privilege')
    assert.equal(ownerOnly.ownerB.missing, 'missing_persona')
  })

  test('slots expose only non-secret metadata keys', () => {
    const secretBearing = TRIPLE.map(p => ({
      ...p,
      headerName: 'Authorization',
      credentialId: 'cred-1',
    }))
    const slots = stratifiedPersonaSlots(secretBearing)
    for (const slot of [slots.ownerA, slots.memberA, slots.ownerB]) {
      assert.deepEqual(Object.keys(slot).sort(), ['handle', 'missing', 'roleLabel', 'tenantRef'])
    }
  })
})

describe('persona readiness slots UI row model', () => {
  test('ready slots render handle/role/tenant; gaps render a hint without nullable interpolation', () => {
    const full = personaSlotRows(stratifiedPersonaSlots(TRIPLE))
    assert.deepEqual(
      full.map(r => [r.label, r.ready, r.value]),
      [
        ['Owner A', true, 'org_a_owner · Owner · org-a'],
        ['Member A', true, 'org_a_member · Member · org-a'],
        ['Owner B', true, 'org_b_owner · Owner · org-b'],
      ],
    )
    const gaps = personaSlotRows(stratifiedPersonaSlots([TRIPLE[1]!]))
    assert.equal(gaps[0]!.ready, true)
    for (const row of gaps.slice(1)) {
      assert.equal(row.ready, false)
      assert.ok(row.hint.length > 0 && !/null|undefined/.test(row.value + row.hint))
    }
  })
})
