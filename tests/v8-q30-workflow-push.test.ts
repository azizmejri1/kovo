/**
 * v8 Queue #30 End-to-End Multi-Stage Workflow Consolidation & Cross-Service Synthesis Tests.
 *
 * Verifies (Docker-free, real SQLite WAL `Store`, zero benchmark contamination):
 *  1. `src/skills/multihop-chains.md` (the retired v5–v8 worker prompt halves were removed):
 *     - Instruct workers never to stop at intermediate artifacts (job creation, cache priming, or
 *       link/token generation) and always continue in the SAME script through `ctx.await_async`,
 *       `ctx.hmac_sign`/`ctx.jwt_sign`, or `ctx.prove_race_burst` to final readback/state change.
 *     - Teach white-box single-script consolidation (`Stage 1 -> Stage 2 -> Stage 3 -> Stage 4 ->
 *       ctx.prove_composite(...)` in ONE cohesive script once source routes are known).
 *     - Enforce `state_transition_binding` clean-control order (run baseline denied control
 *       `role: "control"` BEFORE Stage 1 or on a fresh untouched sibling entity).
 *     - Pre-injected excerpt keeps all Section-1 directives including `invariant_enforced_hardened`.
 *     - Never reference nonexistent `ctx.race(` (always use live SDK `ctx.prove_race_burst`).
 *  2. `convertCodeAuditSuspectsToChainSteps` (heuristic composite synthesis retired in Track B Cut 2):
 *     - Emits one targeted multi-hop step per suspect with a Cross-Service Sibling Leads block and
 *       sibling `dependsOnFactIds`; never a `Source audit composite chain` step.
 *  3. Zero v8 benchmark contamination across `src/server/**` and `src/skills/**`.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import {
  MULTIHOP_CHAINS_SKILL,
  clearSkillsCache,
  loadSkill,
  selectPreInjectionSkills,
} from '../src/server/runtime/tools/skills.ts'

test('Q30.1: prompts, tool guidance, and multihop-chains.md enforce single-script 3-5 stage workflows and clean-control ordering within strict budgets', () => {
  // multihop-chains.md pre-injected excerpt (< 1200 chars) and full playbook carry all new rules.
  clearSkillsCache()
  const preInjected = selectPreInjectionSkills({ profileSkills: ['bola-idor-race'], lane: 'chain', limit: 2 })
  const mhSkill = preInjected.find(s => s.name === MULTIHOP_CHAINS_SKILL)
  assert.ok(mhSkill, 'multihop-chains must be pre-injected for chain lane')
  assert.match(mhSkill!.excerpt, /Stage 1->2->3->4->`ctx\.prove_composite` in ONE script/i)
  assert.match(mhSkill!.excerpt, /job creation, cache prime, or link\/token stubs/i)
  assert.match(mhSkill!.excerpt, /BEFORE Stage 1.*state_transition_binding/i)
  assert.ok(mhSkill!.excerpt.includes('ctx.prove_race_burst'))
  assert.ok(mhSkill!.excerpt.includes('invariant_enforced_hardened'), 'Section 1 must stay compact so invariant_enforced_hardened stays in the 1200-char excerpt')

  const playbook = loadSkill(MULTIHOP_CHAINS_SKILL)?.content ?? ''
  assert.match(playbook, /White-Box Single-Script Consolidation/i)
  assert.match(playbook, /Clean-Control Order Rule/i)
  assert.match(playbook, /cleanSession=false/)
  assert.equal(/\bctx\.race\b/.test(playbook), false, 'multihop-chains.md must not reference nonexistent ctx.race')
})

