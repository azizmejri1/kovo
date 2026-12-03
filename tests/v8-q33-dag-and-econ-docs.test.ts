/**
 * v8 Queue #33 Multi-Hop Proof Ergonomics Regression Tests
 * (`economic_conservation` receipt shape, `dag_topology` connected-DAG rule,
 * and derived session token injection without `as`/`persona`).
 *
 * Verifies (Docker-free, zero benchmark contamination):
 *  1. The documented `economic_conservation` receipt shape (host-hydrated
 *     `terminalImpact.oracleInput`) validates cleanly against `compositeProofReceiptSchema`.
 *  2. `dag_topology` connected-DAG rule (no unused/orphan exploratory hops) is documented in
 *     `src/skills/multihop-chains.md`.
 *  3. Derived session token injection rule (`kind: 'bearer_token'`, `target: 'bearer'`, omit `as`)
 *     is taught in the playbook.
 *  4. Pre-injected `multihop-chains` excerpt invariants, stale-symbol bans, and zero v8 benchmark
 *     contamination pass cleanly.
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

const ORIGIN = 'https://q33-docs.example.invalid'

test('Q33.1: documented economic_conservation receipt schema validates', () => {
  // Documented economic_conservation receipt shape validates against live compositeProofReceiptSchema.
  const parsed = compositeProofReceiptSchema.safeParse({
    chainId: 'chain-econ-conservation-1',
    terminalVulnClass: 'economic_conservation',
    replayMode: 'fresh_clean_replay',
    hops: [
      {
        hopId: 'hop_1',
        surface: 'http',
        target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/v1/ledger/credit' },
        exchangeIds: ['ex-act-1'],
        claimedDelta: 'Unconserved credit/payout executed.',
        producedCapabilities: [],
        consumedCapabilities: [],
      },
    ],
    causalEdges: [],
    terminalImpact: {
      terminalHopId: 'hop_1',
      claimedImpact: 'Final balance exceeds baseline + authorizedDeposits.',
      preChainControlExchangeIds: ['ex-base'],
      postChainReadbackExchangeIds: ['ex-after'],
      oracleInput: {
        equation: 'balance_minting',
        balancesBefore: { acct: 100 },
        balancesAfter: { acct: 200 },
        authorizedDeposits: 0,
        baselineReadbackExchangeId: 'ex-base',
        finalReadbackExchangeId: 'ex-after',
        actionExchangeIds: ['ex-act-1'],
      },
    },
  })
  assert.equal(parsed.success, true, `documented economic_conservation receipt must pass schema: ${JSON.stringify(parsed)}`)
})

test('Q33.2: dag_topology connected-DAG rule forbids unused/orphan exploratory hops in hops[]', () => {
  clearSkillsCache()
  const playbook = loadSkill(MULTIHOP_CHAINS_SKILL)?.content ?? ''
  assert.match(playbook, /causalEdges\[\]/i)
  assert.match(playbook, /no orphan exploratory hops/i)
})

test('Q33.3: derived session token injection rule teaches kind="bearer_token", target="bearer", and omitting as', () => {
  clearSkillsCache()
  const playbook = loadSkill(MULTIHOP_CHAINS_SKILL)?.content ?? ''
  assert.match(playbook, /kind:\s*'bearer_token'/)
  assert.match(playbook, /target:\s*'bearer'/)
  assert.match(playbook, /omit `as`/i)
})

test('Q33.4: pre-injection excerpt invariants and zero v8 contamination hold', () => {
  // Pre-injected excerpt stays compact and has no stale SDK field names.
  clearSkillsCache()
  const mhSkill = selectPreInjectionSkills({ profileSkills: ['bola-idor-race'], lane: 'chain', limit: 2 })
    .find(s => s.name === MULTIHOP_CHAINS_SKILL)
  assert.ok(mhSkill)
  assert.ok(mhSkill!.excerpt.length <= 1200, `excerpt length ${mhSkill!.excerpt.length} > 1200`)
  assert.ok(mhSkill!.excerpt.includes('ctx.seal_capability'), 'excerpt must preserve ctx.seal_capability')
  assert.ok(mhSkill!.excerpt.includes('CompositeProofReceipt'), 'excerpt must preserve CompositeProofReceipt')

  const playbook = loadSkill(MULTIHOP_CHAINS_SKILL)?.content ?? ''
  for (const banned of ['fromExchangeId', 'rawValue', 'ctx.race(']) {
    assert.equal(playbook.includes(banned), false, `multihop-chains.md must not include ${banned}`)
  }

  // Zero v8 benchmark literals across src/server/** and src/skills/**.
  // Real-repo v8 contamination scan: asserted once in tests/v8-contamination.test.ts and by scripts/check-v8-contamination.ts (worker-gate + CI).
})
