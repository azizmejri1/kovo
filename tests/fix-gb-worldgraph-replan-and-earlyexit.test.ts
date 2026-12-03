/**
 * Stream A — grey-box world-graph crowding and default persona isolation. Hermetic: in-memory/temp
 * SQLite, synthetic fixtures with no app/route/tenant literals from any benchmark.
 *
 *  1. CapabilityLedger collapses re-sealed `opaque_object_ref` rows onto one canonical node, and the
 *     planner capability ranking keeps every non-opaque capability strictly ahead of opaque refs.
 *  2. Generic grey-box steps in multi-tenant runs never default a peer/secondary-tenant or multi-tenant
 *     persona onto control/variant; explicit cross-tenant steps keep them.
 */
import assert from 'node:assert/strict'
import test from 'node:test'

import { CapabilityLedger, type AddCapabilityInput } from '../src/server/capability-ledger.ts'
import {
  rankCapabilitiesForPlanner,
  type WorldGraphCapability,
} from '../src/server/discovery/graph/world-graph.ts'
import { selectGreyBoxChainPersonas } from '../src/server/orchestration/planner/greybox-multihop.ts'

const ORIGIN_A = 'https://api.service.example.invalid'
const ORIGIN_B = 'https://edge.service.example.invalid'
const digest = (seed: number) => seed.toString(16).padStart(64, '0')

function capInput(overrides: Partial<AddCapabilityInput> & Pick<AddCapabilityInput, 'capId' | 'kind'>): AddCapabilityInput {
  return {
    provenance: 'runtime_discovery', tenantScope: 'tenant_one', actorPersona: 'attacker_low', serviceOrigin: ORIGIN_A,
    surface: 'http', artifactDigest: digest(1), artifactSummary: 'synthetic sealed handle', createdAtMs: 1_000,
    ...overrides,
  }
}

// ---------------------------------------------------------------------------
// Fix 1 — capability_nodes dedup + non-opaque-first world-graph ranking
// ---------------------------------------------------------------------------

test('Fix 1: re-sealed opaque_object_ref collapses onto one canonical node; distinct tuples and non-opaque lineage rows are kept', () => {
  const ledger = new CapabilityLedger(':memory:', { runId: 'run-dedup' })
  try {
    const first = ledger.addCapability(capInput({ capId: 'cap:hop_r1:ref', kind: 'opaque_object_ref', createdAtMs: 1_000 }))
    for (let i = 2; i <= 90; i += 1) {
      const again = ledger.addCapability(capInput({ capId: `cap:hop_r${i}:ref`, kind: 'opaque_object_ref', createdAtMs: 1_000 + i }))
      assert.equal(again.capId, first.capId, 'duplicate canonical tuple returns the canonical node')
    }
    assert.equal(ledger.listCapabilities({ kind: 'opaque_object_ref' }).length, 1, '90 re-seals of one artifact persist exactly one row')
    assert.equal(ledger.getCapability('cap:hop_r2:ref'), null, 'duplicate capId is never inserted')

    // A different tenant / actor / origin / artifact is a different capability.
    ledger.addCapability(capInput({ capId: 'cap:hop_t2:ref', kind: 'opaque_object_ref', tenantScope: 'tenant_two' }))
    ledger.addCapability(capInput({ capId: 'cap:hop_p2:ref', kind: 'opaque_object_ref', actorPersona: 'attacker_other' }))
    ledger.addCapability(capInput({ capId: 'cap:hop_o2:ref', kind: 'opaque_object_ref', serviceOrigin: ORIGIN_B }))
    ledger.addCapability(capInput({ capId: 'cap:hop_d2:ref', kind: 'opaque_object_ref', artifactDigest: digest(2) }))
    assert.equal(ledger.listCapabilities({ kind: 'opaque_object_ref' }).length, 5)

    // Non-opaque kinds keep per-hop rows: their capIds anchor derived/value-binding causal lineage.
    ledger.addCapability(capInput({ capId: 'cap:hop_s1:session', kind: 'identity_session', artifactDigest: digest(9) }))
    ledger.addCapability(capInput({ capId: 'cap:hop_s2:session', kind: 'identity_session', artifactDigest: digest(9), createdAtMs: 2_000 }))
    assert.equal(ledger.listCapabilities({ kind: 'identity_session' }).length, 2)

    // Same capId is still a hard duplicate error (unchanged contract).
    assert.throws(() => ledger.addCapability(capInput({ capId: 'cap:hop_r1:ref', kind: 'opaque_object_ref' })), /already exists/)
  } finally {
    ledger.close()
  }
})

test('Fix 1: rankCapabilitiesForPlanner keeps signing_material / identity_session / scoped_token ahead of heavy opaque volume', () => {
  const opaque: WorldGraphCapability[] = Array.from({ length: 3177 }, (_, i) => ({
    capId: `cap:hop_o${i}:ref`, kind: 'opaque_object_ref', surface: 'http', serviceOrigin: ORIGIN_A, tenantScope: 'tenant_one',
  }))
  const highValue: WorldGraphCapability[] = [
    { capId: 'cap:hop_k:key', kind: 'signing_material', surface: 'http', serviceOrigin: ORIGIN_B, tenantScope: 'tenant_one' },
    { capId: 'cap:hop_s:session', kind: 'identity_session', surface: 'idp', serviceOrigin: ORIGIN_A, tenantScope: 'tenant_one' },
    { capId: 'cap:hop_t:tok', kind: 'scoped_token', surface: 'http', serviceOrigin: ORIGIN_B, tenantScope: 'tenant_one' },
    { capId: 'cap:hop_h:state', kind: 'state_handle', surface: 'async_job', serviceOrigin: ORIGIN_A, tenantScope: 'tenant_one' },
  ]
  const ranked = rankCapabilitiesForPlanner([...opaque.slice(0, 1500), ...highValue, ...opaque.slice(1500)], { limit: 16 })
  assert.deepEqual(ranked.slice(0, 4).map(c => c.kind), ['signing_material', 'identity_session', 'scoped_token', 'state_handle'])
  assert.ok(ranked.filter(c => c.kind === 'opaque_object_ref').length <= 4, 'opaque refs are capped')
  assert.ok(ranked.length <= 16)
  assert.deepEqual(rankCapabilitiesForPlanner(opaque, { opaqueCap: 0 }), [], 'opaqueCap=0 drops all opaque refs')
})

// ---------------------------------------------------------------------------
// Fix 4 — generic grey-box steps never default peer/secondary-tenant personas
// ---------------------------------------------------------------------------

const ROSTER = [
  { handle: 'member_b', roleLabel: 'member', tenantRef: 'org_b', privilege: 'member', configIndex: 0 },
  { handle: 'viewer_b', roleLabel: 'viewer', tenantRef: 'org_b', privilege: 'viewer', configIndex: 1 },
  { handle: 'dual_member', roleLabel: 'member [memberships=org_a:member,org_b:member]', tenantRef: null, privilege: 'member', configIndex: 2 },
  { handle: 'member_a', roleLabel: 'member', tenantRef: 'org_a', privilege: 'member', configIndex: 3 },
  { handle: 'admin_a', roleLabel: 'admin', tenantRef: 'org_a', privilege: 'elevated', configIndex: 4 },
]
const PEER_OR_MULTI = new Set(['member_b', 'viewer_b', 'dual_member'])

test('Fix 4: generic grey-box investigation in a multi-tenant run defaults to attacker-side primary-tenant personas only', () => {
  const generic = {
    title: 'Project listing and search inspection for org_a',
    hypothesis: 'Inspect the org_a project listing and search endpoints for an access boundary gap.',
    category: 'broken-access-control',
  }
  const sel = selectGreyBoxChainPersonas({ personas: ROSTER, step: generic, capabilityTier: 2 })
  assert.equal(sel.controlPersona?.handle, 'member_a')
  assert.ok(!sel.variantPersona || !PEER_OR_MULTI.has(sel.variantPersona.handle), `variant ${sel.variantPersona?.handle} must not be a peer/secondary-tenant persona`)
  assert.notEqual(sel.variantPersona?.handle, 'admin_a', 'variant stays non-elevated')

  // Explicitly-named persona and explicit cross-tenant / BOLA steps keep peer personas.
  const named = selectGreyBoxChainPersonas({ personas: ROSTER, step: { ...generic, hypothesis: `${generic.hypothesis} [acting_persona=viewer_b]` }, capabilityTier: 2 })
  assert.equal(named.variantPersona?.handle, 'viewer_b', 'explicit acting_persona tag is honoured')
  const crossTenant = selectGreyBoxChainPersonas({
    personas: ROSTER, capabilityTier: 2,
    step: { title: 'Cross-tenant BOLA on project items', hypothesis: 'Replay org_a project items as another tenant member to test tenant isolation.', category: 'broken-access-control', skills: ['bola-idor-race'] },
  })
  assert.ok(crossTenant.variantPersona && PEER_OR_MULTI.has(crossTenant.variantPersona.handle), 'explicit cross-tenant step keeps a peer-tenant variant')
})

test('Fix 4: --no-llm / tier 0 and single-tenant runs are unchanged', () => {
  const step = { title: 'Generic listing probe', hypothesis: 'Inspect listing endpoints.', category: 'broken-access-control' }
  const tier0 = selectGreyBoxChainPersonas({ personas: ROSTER, step, capabilityTier: 0 })
  assert.equal(tier0.controlPersona?.handle, 'member_b', 'tier 0 keeps legacy first-configured selection')
  const noLlm = selectGreyBoxChainPersonas({ personas: ROSTER, step, capabilityTier: 2, noLlm: true })
  assert.equal(noLlm.controlPersona?.handle, 'member_b')
  const singleTenant = ROSTER.filter(p => p.tenantRef === 'org_a')
  const single = selectGreyBoxChainPersonas({ personas: singleTenant, step, capabilityTier: 2 })
  assert.equal(single.controlPersona?.handle, 'member_a')
})
