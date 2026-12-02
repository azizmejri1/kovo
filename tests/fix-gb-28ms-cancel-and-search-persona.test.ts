import assert from 'node:assert/strict'
import test from 'node:test'
import { MODE_A_COMPOSITE_PROOF_DIRECTIVE } from '../src/server/orchestration/planner/greybox-coverage.ts'
import { selectGreyBoxChainPersonas } from '../src/server/orchestration/planner/greybox-multihop.ts'
import type { Fact } from '../src/server/store.ts'

const PERSONAS = [
  { handle: 'member_a', roleLabel: 'member (org_a)', tenantRef: 'org_a', privilege: 'member' },
  { handle: 'viewer_a', roleLabel: 'viewer (org_a)', tenantRef: 'org_a', privilege: 'viewer' },
  { handle: 'member_b', roleLabel: 'member (org_b)', tenantRef: 'org_b', privilege: 'member' },
  { handle: 'viewer_b', roleLabel: 'viewer (org_b)', tenantRef: 'org_b', privilege: 'viewer' },
  { handle: 'dual_member', roleLabel: 'memberships=org_a:member,org_b:viewer', tenantRef: null, privilege: null },
]
const ATTACKER_SIDE = new Set(['member_a', 'viewer_a'])
const LEAKY = new Set(['member_b', 'viewer_b', 'dual_member'])
const SEARCH_TERMINAL = 'The terminal is cross-tenant webhook delivery leakage of delivery secrets for a project owned by member_b.'

function chainFact(endpoint: string): Fact {
  return { id: 'fact-chain', kind: 'note', summary: 'Chain hypothesis', data: { subkind: 'chain_hypothesis', chainHops: [{ hop: 1, method: 'GET', endpoint }, { hop: 2, method: 'GET', endpoint: '/v1/projects/:id/webhooks/deliveries' }] } } as unknown as Fact
}

function assertAttackerSide(sel: { controlPersona?: { handle: string }; variantPersona?: { handle: string } }, label: string, allowUndefinedVariant = true) {
  assert.ok(sel.controlPersona && ATTACKER_SIDE.has(sel.controlPersona.handle), `${label}: control attacker-side (got ${sel.controlPersona?.handle})`)
  if (sel.variantPersona) assert.ok(ATTACKER_SIDE.has(sel.variantPersona.handle), `${label}: variant attacker-side (got ${sel.variantPersona.handle})`)
  else assert.ok(allowUndefinedVariant, `${label}: variant expected`)
  for (const p of [sel.controlPersona, sel.variantPersona]) assert.equal(Boolean(p && LEAKY.has(p.handle)), false, `${label}: never peer/multi-tenant`)
}

test('Fix 2a: search/index Hop 1 cross-tenant chains stay on attacker-side primary-tenant personas (no member_b/viewer_b/dual_member leak)', () => {
  const cases = [
    { label: 'search slash', title: 'Search-index project harvest to webhook delivery secret exposure', hypothesis: `A primary standard member uses Hop 1 (GET /v1/search/projects) to harvest project IDs -> Hop 2 (GET /v1/projects/:id/webhooks/deliveries). ${SEARCH_TERMINAL} ${MODE_A_COMPOSITE_PROOF_DIRECTIVE}` },
    { label: 'index slash', title: 'Project index harvest to webhook delivery exposure', hypothesis: `Hop 1 (GET /v1/index/projects) -> Hop 2 (GET /v1/projects/:id/webhooks/deliveries). ${SEARCH_TERMINAL}` },
    { label: 'search-index prose', title: 'Search-index project harvest to webhook delivery secret exposure', hypothesis: `A primary standard member uses project search as the first hop to harvest project IDs and webhook templates. ${SEARCH_TERMINAL}` },
  ]
  for (const c of cases) {
    for (const variantHints of [undefined, ['member_b', 'dual_member'], ['viewer_b']]) {
      const sel = selectGreyBoxChainPersonas({ personas: PERSONAS, step: { title: c.title, hypothesis: c.hypothesis, category: 'broken-access-control', skills: ['multihop-chains'] }, variantHints, capabilityTier: 2 })
      assertAttackerSide(sel, `${c.label} hints=${variantHints?.join(',') ?? 'none'}`, false)
    }
  }
  // Structured chainHops[0].endpoint via the parent chain_hypothesis fact.
  const factSel = selectGreyBoxChainPersonas({
    personas: PERSONAS,
    step: { title: 'Project harvest to webhook delivery exposure', hypothesis: `Harvest project IDs then read deliveries. ${SEARCH_TERMINAL}`, category: 'broken-access-control', skills: ['multihop-chains', 'bola-idor-race'] },
    parentFacts: [chainFact('/v1/search/projects')], variantHints: ['member_b'], capabilityTier: 2,
  })
  assertAttackerSide(factSel, 'chainHops fact', false)
})

test('Fix 2b: search Hop 1 with only one primary-tenant persona returns an undefined variant instead of a peer-tenant/multi-tenant leak', () => {
  // org_a (member_a + dual_member) ties org_b (member_b + dual_member); first-configured org_a stays primary.
  const personas = PERSONAS.filter(p => p.handle !== 'viewer_a' && p.handle !== 'viewer_b')
  const sel = selectGreyBoxChainPersonas({
    personas,
    step: { title: 'Search-index project harvest to webhook delivery secret exposure', hypothesis: `Hop 1 (GET /v1/search/projects) -> Hop 2 (GET /v1/projects/:id/webhooks/deliveries). ${SEARCH_TERMINAL}`, category: 'broken-access-control', skills: ['multihop-chains'] },
    variantHints: ['member_b', 'dual_member'], capabilityTier: 2,
  })
  assert.equal(sel.controlPersona?.handle, 'member_a')
  assert.equal(sel.variantPersona, undefined)
})

test('Fix 2c: explicit [acting_persona=member_b] pin on a search Hop 1 is still honored', () => {
  const sel = selectGreyBoxChainPersonas({
    personas: PERSONAS,
    step: { title: 'Search harvest [acting_persona=member_b]', hypothesis: `Hop 1 (GET /v1/search/projects) -> Hop 2 (GET /v1/projects/:id/webhooks/deliveries). ${SEARCH_TERMINAL}`, category: 'broken-access-control', skills: ['multihop-chains'] },
    capabilityTier: 2,
  })
  assert.ok([sel.controlPersona?.handle, sel.variantPersona?.handle].includes('member_b'), 'explicit pin preserved')
  assert.equal([sel.controlPersona?.handle, sel.variantPersona?.handle].some(h => h === 'viewer_b' || h === 'dual_member'), false)
})

test('Fix 2d: non-search cross-tenant Hop 1 chains still select cross-tenant peers', () => {
  const redeem = selectGreyBoxChainPersonas({
    personas: PERSONAS,
    step: { title: 'Invite-redeem secondary tenant entry', hypothesis: 'Cross-tenant invite-redeem: Hop 1 (POST /v1/invites/redeem) -> Hop 2 (GET /v1/projects/:id/secrets).', category: 'broken-access-control', skills: ['multihop-chains'] },
    capabilityTier: 2,
  })
  assert.equal(redeem.controlPersona?.handle, 'member_b', 'secondary-tenant entry control stays member_b')
  const secrets = selectGreyBoxChainPersonas({
    personas: PERSONAS,
    step: { title: 'Project secrets cross-tenant check', hypothesis: 'Cross-tenant: Hop 1 (GET /v1/projects/:id/secrets) -> Hop 2 (POST /v1/projects/:id/deploy).', category: 'broken-access-control', skills: ['multihop-chains'] },
    capabilityTier: 2,
  })
  assert.equal(secrets.controlPersona?.handle, 'member_a')
  assert.equal(secrets.variantPersona?.handle, 'member_b', 'non-search cross-tenant peer stays member_b')
})

test('Fix 2e: persona selection has strictly 0% effect under --no-llm and tier 0', () => {
  const step = { title: 'Search-index project harvest to webhook delivery secret exposure', hypothesis: `Hop 1 (GET /v1/search/projects) -> Hop 2 (GET /v1/projects/:id/webhooks/deliveries). ${SEARCH_TERMINAL}`, category: 'broken-access-control', skills: ['multihop-chains'] }
  for (const gate of [{ noLlm: true, capabilityTier: 2 }, { capabilityTier: 0 }]) {
    const sel = selectGreyBoxChainPersonas({ personas: PERSONAS, step, variantHints: ['member_b'], ...gate })
    assert.equal(sel.controlPersona?.handle, 'member_a', 'default first persona')
    assert.equal(sel.variantPersona?.handle, 'member_b', 'default hinted variant unchanged')
  }
})
