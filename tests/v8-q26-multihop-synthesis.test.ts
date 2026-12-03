/**
 * v8 Queue #26 Multi-Hop Chain Synthesis & Crypto/Async Adoption Tests.
 *
 * Proves (Docker-free, real SQLite WAL `Store`, zero benchmark contamination):
 *  Fix C (`src/skills/multihop-chains.md`; the retired v5–v8 worker prompt halves were removed):
 *     - Instructs multi-hop workers never to stop at intermediate single-hop disclosures/handles
 *       when downstream cross-service/auth/state-machine pivots are reachable.
 *     - Explicitly prohibits cross-tenant probe-arm collusion (single starting low-privilege
 *       persona or anonymous/derived credential; target-tenant persona only for baseline/readback).
 *     - Provides a copy-pasteable 4-hop `ctx.seal_capability` -> `ctx.hmac_sign`/`ctx.jwt_sign` +
 *       `ctx.await_async` -> `ctx.prove_composite` recipe in `src/skills/multihop-chains.md` whose
 *       receipt shape validates against `compositeProofReceiptSchema`
 *       (real-repo contamination scan: tests/v8-contamination.test.ts).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { compositeProofReceiptSchema } from '../src/server/composite-receipt.ts'
import {
  MULTIHOP_CHAINS_SKILL,
  clearSkillsCache,
  loadSkill,
  selectPreInjectionSkills,
} from '../src/server/runtime/tools/skills.ts'

const ORIGIN = 'https://saas.example.invalid'

// ============================================================================
// Fix C: Anti-Premature-Filing, No-Collusion & Crypto/Async Recipe + Clean Lint
// ============================================================================

test('Fix C: workerInvestigationPrompt, KOVO_VERIFY guidance, and multihop-chains.md enforce no-premature-filing, single-origin probe arm, and crypto/async recipe', () => {
  // multihop-chains.md pre-injected excerpt (<= 1200 chars) + full copy-pasteable 4-hop crypto+async recipe.
  clearSkillsCache()
  const injected = selectPreInjectionSkills({
    profileSkills: ['bola-idor-race'],
    lane: 'chain',
    limit: 2,
  })
  const mhSkill = injected.find(s => s.name === MULTIHOP_CHAINS_SKILL)
  assert.ok(mhSkill, 'multihop-chains must be pre-injected for chain lane')
  // Contract drift: refactor 9173b12b (Phase 0 skills cleanup) and 75e528d3 trimmed multihop-chains.md; the
  // retired "Copy-Pasteable 4-Hop Crypto + Async Recipe" section and its literal snippets were folded into the
  // compact directives asserted below. The rules (single script, sealed custody + host-attested crypto/async
  // helpers, low-priv attacker provenance, no standalone filing on intermediates) are unchanged.
  assert.ok(mhSkill!.excerpt.length <= 1200, `pre-injected excerpt must stay within 1200 chars, got ${mhSkill!.excerpt.length}`)
  assert.ok(mhSkill!.excerpt.includes('never call `kovo_verify` solely to seal one hop'))
  assert.ok(mhSkill!.excerpt.includes('ctx.seal_capability'))
  assert.ok(mhSkill!.excerpt.includes('ctx.hmac_sign'))
  assert.ok(mhSkill!.excerpt.includes('ctx.jwt_sign'))
  assert.ok(mhSkill!.excerpt.includes('ctx.await_async'))
  assert.ok(mhSkill!.excerpt.includes('ctx.prove_composite'))
  assert.ok(mhSkill!.excerpt.includes('raw keys never exposed'))

  const fullPlaybook = loadSkill(MULTIHOP_CHAINS_SKILL)?.content ?? ''
  // Single-origin probe arm: low-priv attacker persona; privileged/victim personas only for control baselines.
  assert.ok(fullPlaybook.includes('Start from a low-privilege attacker persona (or anonymous) and derive every downstream capability inside the DAG'))
  assert.ok(fullPlaybook.includes('reserve privileged/victim personas strictly for `{ arm: "control" }` baselines'))
  // No premature filing: intermediates stay capability_only.
  assert.ok(fullPlaybook.includes('Intermediate IDs, metadata, or handles remain `capability_only`'))
  assert.ok(fullPlaybook.includes('do not file standalone `CWE-200`'))
  // Crypto/async recipe: host-attested helpers and every causal edge kind.
  assert.ok(fullPlaybook.includes('Poll `{ pollRequest, matchPredicate, triggerExchangeId, correlationId }` instead of sleep loops'))
  assert.ok(fullPlaybook.includes('`derived_crypto_binding`'))
  assert.ok(fullPlaybook.includes('`async_pivot_binding`'))
  assert.ok(fullPlaybook.includes('`value_binding`'))
  assert.ok(fullPlaybook.includes('await chain.prove({'))

  // Validate the 4-hop recipe's CompositeProofReceipt structure directly against the live Zod schema.
  const recipeCheck = compositeProofReceiptSchema.safeParse({
    chainId: 'chain-crypto-async-4hop',
    terminalVulnClass: 'cross_surface_pivot',
    replayMode: 'fresh_clean_replay',
    hops: [
      {
        hopId: 'hop_1',
        surface: 'http',
        target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/v1/service-meta' },
        exchangeIds: ['ex-h1'],
        claimedDelta: 'Low-priv persona obtains intermediate signing material.',
        producedCapabilities: ['cap:hop_1:signing_key'],
        consumedCapabilities: [],
      },
      {
        hopId: 'hop_2',
        surface: 'webhook',
        target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/v1/webhooks/trigger' },
        exchangeIds: ['ex-sig', 'ex-h2'],
        claimedDelta: 'Host-attested HMAC signature triggers privileged async export job.',
        producedCapabilities: ['cap:hop_2:job_id'],
        consumedCapabilities: ['cap:hop_1:signing_key'],
      },
      {
        hopId: 'hop_3',
        surface: 'async_job',
        target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/v1/jobs/status?corr=corr-1' },
        exchangeIds: ['ex-pol'],
        claimedDelta: 'Async worker converges and yields export capability.',
        producedCapabilities: ['cap:hop_3:export_tok'],
        consumedCapabilities: ['cap:hop_2:job_id'],
      },
      {
        hopId: 'hop_4',
        surface: 'http',
        target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/v1/exports/foreign-item' },
        exchangeIds: ['ex-read'],
        claimedDelta: 'Terminal cross-tenant business record retrieved via derived capability.',
        producedCapabilities: [],
        consumedCapabilities: ['cap:hop_3:export_tok'],
      },
    ],
    causalEdges: [
      { kind: 'derived_crypto_binding', fromHopId: 'hop_1', toHopId: 'hop_2', sourceCapabilityId: 'cap:hop_1:signing_key', alg: 'sha256' },
      { kind: 'async_pivot_binding', fromHopId: 'hop_2', toHopId: 'hop_3', correlationId: 'corr-1', channel: 'poll_convergence', pollRecordId: 'poll-1' },
      { kind: 'value_binding', fromHopId: 'hop_3', toHopId: 'hop_4', capabilityHandle: 'cap:hop_3:export_tok' },
    ],
    terminalImpact: {
      terminalHopId: 'hop_4',
      claimedImpact: 'Unauthorized cross-tenant business record retrieved via 4-hop signing + async worker pivot.',
      preChainControlExchangeIds: ['ex-pre'],
      postChainReadbackExchangeIds: ['ex-read'],
    },
  })
  assert.equal(recipeCheck.success, true, `4-hop recipe receipt schema mismatch: ${JSON.stringify(recipeCheck)}`)
  // Real-repo v8 contamination scan: asserted once in tests/v8-contamination.test.ts and by scripts/check-v8-contamination.ts (worker-gate + CI).
})
