import assert from 'node:assert/strict'
import test, { type TestContext } from 'node:test'
import {
  MODE_A_COMPOSITE_PROOF_DIRECTIVE,
  capGreyBoxHrcStubFlood,
  capGreyBoxRevokedStaleSteps,
  isRevokedStaleStep,
  isSingleRouteHrcStub,
  maintainGreyBoxDispatchQueue,
} from '../src/server/orchestration/planner/greybox-coverage.ts'
import { selectGreyBoxChainPersonas } from '../src/server/orchestration/planner/greybox-multihop.ts'
import type { Fact } from '../src/server/store.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN_API = 'https://api.example.invalid'
const ORIGIN_HOOK = 'https://hooks.example.invalid'

/** Simulates `normalizeLlmMultiHopStep` / persistence: directive appended, optionally `.slice(0, 1200)`-truncated. */
function withDirective(base: string, truncateAt?: number): string {
  const full = `${base} ${MODE_A_COMPOSITE_PROOF_DIRECTIVE}`
  return truncateAt === undefined ? full : full.slice(0, truncateAt)
}

const BENIGN_MULTIHOP_CHAINS = [
  {
    title: 'Settlement webhook signature replay to payout release',
    base: 'Hop 1 (GET /v1/config/public) leaks the settlement signing material -> Hop 2 (POST /v1/webhooks/settlement on hooks) replays a signed settlement event -> Hop 3 (POST /v1/payouts/:id/release) finalizes the payout.',
  },
  {
    title: 'Edge delegation key replay to admin export',
    base: 'Hop 1 (POST /v1/edge/delegations) mints a delegation key as member_a -> Hop 2 (GET /v1/edge/keys/:id) observes key replay acceptance -> Hop 3 (GET /v1/admin/exports/:id) reads the export.',
  },
  {
    title: 'Cross-origin export chain',
    base: 'Hop 1 (POST /v1/exports) creates an export job -> Hop 2 (GET /v1/exports/:id/download on cdn) fetches the archive from another origin.',
  },
  {
    title: 'Dual-tenant permission-cache confusion',
    base: 'A stale permission cache keyed only by user id lets Hop 1 (GET /v1/orgs/:orgId/permissions) warm a cache entry -> Hop 2 (PATCH /v1/orgs/:orgId/settings) mutates settings in the other org.',
  },
  {
    title: 'Webhook inventory authorization inversion',
    base: 'A stale webhook inventory listing plus a disabled guard on the update path: Hop 1 (GET /v1/webhooks) -> Hop 2 (PUT /v1/webhooks/:id) with an expired link check; Hop 3 (POST /invites/:id/revoke) is only setup.',
  },
]

test('Fix 1a: Mode-A directive (full or 1200-char truncated) and passing stale/disabled/expired/revoke mentions never classify as revoked/stale', () => {
  for (const chain of BENIGN_MULTIHOP_CHAINS) {
    assert.equal(isRevokedStaleStep({ title: chain.title, hypothesis: chain.base }), false, `bare: ${chain.title}`)
    assert.equal(isRevokedStaleStep({ title: chain.title, hypothesis: withDirective(chain.base) }), false, `full directive: ${chain.title}`)
    assert.equal(isRevokedStaleStep({ title: chain.title, hypothesis: withDirective(chain.base, 1200) }), false, `1200 truncation: ${chain.title}`)
    // Every possible truncation point through the directive (includes cuts landing mid-"revoked/stale").
    const full = withDirective(chain.base)
    for (let cut = chain.base.length; cut <= full.length; cut += 1) {
      assert.equal(isRevokedStaleStep({ title: chain.title, hypothesis: full.slice(0, cut) }), false, `cut=${cut}: ${chain.title}`)
    }
  }
  // Padded base so the 1200-char truncation lands right after the directive's revoked/stale clause.
  const clauseEnd = MODE_A_COMPOSITE_PROOF_DIRECTIVE.indexOf('revoked/stale') + 'revoked/stale'.length
  const padded = `Hop 1 (GET /v1/catalog) -> Hop 2 (POST /v1/orders/:id/approve) ${'x'.repeat(1200 - clauseEnd - 70)}`
  const hyp = withDirective(padded, padded.length + 1 + clauseEnd)
  assert.ok(hyp.endsWith('revoked/stale') && hyp.length <= 1200)
  assert.equal(isRevokedStaleStep({ title: 'Catalog -> order approval', hypothesis: hyp }), false)
  // Truncation inside the directive's leading marker leaves no revoked/stale text either.
  const directiveOnly = MODE_A_COMPOSITE_PROOF_DIRECTIVE.slice(0, 20)
  assert.equal(isRevokedStaleStep({ title: 'chain', hypothesis: `Hop 1 (GET /v1/a) -> Hop 2 (POST /v1/b). ${directiveOnly}` }), false)
})

test('Fix 1b: genuine revoked/stale credential, session, and persona hypotheses still classify (with or without the directive)', () => {
  const genuine = [
    { title: 'Revoked stale credential check', hypothesis: 'Reuse a token after it was revoked.' },
    { title: 'Post-revocation session acceptance', hypothesis: 'Verify the API rejects the session after logout.' },
    { title: 'Token reuse probe', hypothesis: 'revoked_or_demoted token reuse on GET /v1/items.' },
    { title: 'Anomaly follow-up', hypothesis: 'Dossier flagged revoked_persona_2xx on GET /v1/events/stream.' },
    { title: 'Demoted member access', hypothesis: 'A demoted member keeps write access to project settings.' },
    { title: 'Key lifecycle', hypothesis: 'Check whether the API key still valid after rotation; key revocation is not enforced.' },
    { title: 'Former member', hypothesis: 'A former member account reads the org audit log.' },
    { title: 'Expired session', hypothesis: 'Expired session cookies are still accepted on exports.' },
    { title: 'Revoked handle', hypothesis: 'Act as revoked_a on GET /v1/projects.' },
  ]
  for (const step of genuine) {
    assert.equal(isRevokedStaleStep(step), true, `bare: ${step.title}`)
    assert.equal(isRevokedStaleStep({ ...step, hypothesis: withDirective(step.hypothesis) }), true, `with directive: ${step.title}`)
    assert.equal(isRevokedStaleStep({ ...step, hypothesis: withDirective(step.hypothesis, 1200) }), true, `truncated directive: ${step.title}`)
  }
  assert.equal(isRevokedStaleStep({ title: 'Revoked stale credential check', hypothesis: 'x', skills: ['minted-capability-escalation'] }), false)
})

async function seedQueue(t: TestContext) {
  const { storage } = makeStore(t)
  const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN_API, ORIGIN_HOOK], tier: 2 })
  const assetIds = run.approved
  const add = (title: string, hypothesis: string, priority = 80) => storage.addChainStep(run, {
    title, hypothesis, category: 'broken-access-control', priority, targetAssetIds: [assetIds[0]!], skills: ['multihop-chains', 'chain-primitives'], sourceOrigins: [ORIGIN_API],
  })
  // 3 genuine revoked/stale steps already committed (running/complete) -> keepQueueable = 0 for revoked/stale.
  const committed = [0, 1, 2].map(i => add(`Revoked stale credential check committed #${i}`, `Test revoked_a stale token reuse on GET /v1/committed/${i}.`, 70))
  storage.updateChainStep(committed[0]!.id, { status: 'running' })
  storage.updateChainStep(committed[1]!.id, { status: 'complete' })
  storage.updateChainStep(committed[2]!.id, { status: 'running' })
  const multiHopIds = BENIGN_MULTIHOP_CHAINS.flatMap((c, i) => [
    add(c.title, withDirective(c.base), 90 - i).id,
    add(`${c.title} (variant)`, withDirective(`${c.base} ${'detail '.repeat(40)}`, 1200), 85 - i).id,
  ])
  const genuineQueued = Array.from({ length: 12 }, (_, i) => add(`Revoked stale credential check #${i}`, withDirective(`Test revoked_a stale token reuse on GET /v1/items/${i} (revoked_persona_2xx).`), 60 + (i % 5)).id)
  const hrcIds = Array.from({ length: 20 }, (_, i) => add(`High-risk route coverage · GET /v1/r${i}`, `Probe GET /v1/r${i}.`, 40).id)
  return { storage, run, committed, multiHopIds, genuineQueued, hrcIds }
}

test('Fix 1c: multi-hop chain steps survive maintainGreyBoxDispatchQueue with 0 premature cancellations while genuine revoked/stale + HRC floods still cap', async (t: TestContext) => {
  const { storage, run, multiHopIds, genuineQueued } = await seedQueue(t)
  maintainGreyBoxDispatchQueue(storage, run, { concurrency: 6, activeAssignments: 3, sourceMounted: false, hasLlmProfile: true })
  const all = storage.listChainSteps(run.id, run.goalRevision)
  for (const id of multiHopIds) {
    const step = all.find(s => s.id === id)!
    assert.notEqual(step.status, 'canceled', `multi-hop chain must not be canceled: ${step.title}`)
    assert.equal(isRevokedStaleStep(step), false, `multi-hop chain is not revoked/stale: ${step.title}`)
  }
  const activeRevoked = all.filter(s => s.status !== 'canceled' && isRevokedStaleStep(s))
  assert.ok(activeRevoked.length <= 3, `revoked/stale capped to <=3 (got ${activeRevoked.length})`)
  assert.equal(genuineQueued.every(id => all.find(s => s.id === id)?.status === 'canceled'), true, 'queued genuine revoked/stale beyond committed cap are canceled')
  const activeHrc = all.filter(s => s.status !== 'canceled' && isSingleRouteHrcStub(s))
  assert.ok(activeHrc.length <= 14, `HRC stubs capped to <=14 (got ${activeHrc.length})`)
  const capEvents = storage.eventsAfter(run.id, 0, 1000).filter(e => e.kind === 'greybox.revoked_stale_capped')
  for (const ev of capEvents) {
    const ids = ((ev.detail ?? {}) as { canceledStepIds?: string[] }).canceledStepIds ?? []
    assert.equal(ids.some(id => multiHopIds.includes(id)), false, 'revoked_stale_capped event never lists a multi-hop chain step')
  }
})

test('Fix 1d: revoked/stale + HRC caps have strictly 0% effect under --no-llm, tier 0, and white-box', async (t: TestContext) => {
  const { storage, run } = await seedQueue(t)
  for (const opts of [{ noLlm: true }, { capabilityTier: 0 }, { sourceMounted: true }]) {
    assert.equal(capGreyBoxRevokedStaleSteps(storage, run, { ...opts, hasLlmProfile: true }).canceledStepIds.length, 0)
    assert.equal(capGreyBoxHrcStubFlood(storage, run, { ...opts, hasLlmProfile: true }).canceledStepIds.length, 0)
    assert.deepEqual(maintainGreyBoxDispatchQueue(storage, run, { ...opts, hasLlmProfile: true, concurrency: 6, activeAssignments: 0 }), [])
  }
  assert.equal(storage.listChainSteps(run.id, run.goalRevision).some(s => s.status === 'canceled'), false)
})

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
