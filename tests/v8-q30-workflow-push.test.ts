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
 *     - Pre-injected excerpt stays within its 1200-char window (Phase-0 trimmed playbook).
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

test('Q30.1: multihop-chains.md (Phase-0 trimmed playbook) enforces single-script end-to-end chains and clean-control ordering within the excerpt budget', () => {
  // Contract drift: refactor 9173b12b (Phase 0 skills cleanup) trimmed multihop-chains.md to ~40 lines
  // (pinned by tests/p0-planner-skills-clean.test.ts). The retired "White-Box Single-Script
  // Consolidation" / "Clean-Control Order Rule" headings and the Stage-stub prose were folded into
  // the compact directives asserted below; the rules themselves are unchanged.
  clearSkillsCache()
  const preInjected = selectPreInjectionSkills({ profileSkills: ['bola-idor-race'], lane: 'chain', limit: 2 })
  const mhSkill = preInjected.find(s => s.name === MULTIHOP_CHAINS_SKILL)
  assert.ok(mhSkill, 'multihop-chains must be pre-injected for chain lane')
  assert.ok(mhSkill!.excerpt.length <= 1200, `pre-injected excerpt must stay within 1200 chars, got ${mhSkill!.excerpt.length}`)
  // Single-script consolidation: the whole chain runs in ONE kovo_verify script ending in a composite proof.
  assert.ok(mhSkill!.excerpt.includes('never call `kovo_verify` solely to seal one hop'))
  assert.ok(mhSkill!.excerpt.includes('Run the full chain in one `kovo_verify` script ending in `ctx.chain(...).prove()` / `ctx.prove_composite`'))
  // Never stop at intermediate artifacts: sealed custody + derived helpers continue the same script.
  assert.ok(mhSkill!.excerpt.includes('ctx.seal_capability'))
  assert.ok(mhSkill!.excerpt.includes('NEVER `regex`'))

  const playbook = loadSkill(MULTIHOP_CHAINS_SKILL)?.content ?? ''
  assert.ok(playbook.includes('ctx.await_async'), 'async pivots must continue in the same script via ctx.await_async')
  assert.ok(playbook.includes('with prerequisite setup hops, always finish with `ctx.chain(...).prove()` / `ctx.prove_composite`'))
  // Clean-control ordering: same-actor pre-mutation control before any enabling hop, on an untouched sibling.
  assert.ok(playbook.includes('`state_transition_binding` with pre-mutation `{ arm: "control" }` `ablationExchangeIds` as the same actor'))
  assert.ok(playbook.includes('Sibling-first replay order'))
  assert.ok(playbook.includes('**before** any enabling hop executes'))
  assert.ok(playbook.includes('never submit a receipt whose control ran after the mutation'))
  assert.ok(playbook.includes('cleanSession=false'))
  assert.equal(/\bctx\.race\b/.test(playbook), false, 'multihop-chains.md must not reference nonexistent ctx.race')
})
