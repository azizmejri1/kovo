/**
 * v8 Queue #36 Two-Side Confirmation Playbook Closure & Residual v7-Compat Pruning Tests.
 *
 * Verifies (Docker-free, 100% generic, zero benchmark contamination):
 *  1. Rule 1 (no standalone terminal helper after setup hops): `src/skills/multihop-chains.md`
 *     instructs workers to ALWAYS finalize with `ctx.prove_composite` rather than standalone
 *     single-hop helpers whenever a script executes prerequisite setup hops.
 *  2. Rule 2 (complete causal hop declaration): the playbook instructs workers to declare EVERY
 *     executed causal hop from Hop 1 through the terminal hop connected with `causalEdges[]`.
 *  3. Residual v7-compat cleanup: zero-caller `deterministicLaneMaxWallClockMs` /
 *     `deterministicLaneWallClockShare` aliases are removed from `src/server/exec-dispatch.ts`.
 *  4. Pre-injected excerpt budgets and zero v8 contamination pass.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import * as execDispatch from '../src/server/orchestration/assignments/exec-dispatch.ts'
import {
  MULTIHOP_CHAINS_SKILL,
  clearSkillsCache,
  loadSkill,
  selectPreInjectionSkills,
} from '../src/server/runtime/tools/skills.ts'

test('Q36.1: Rule 1 enforces ctx.prove_composite (never standalone terminal helpers) whenever prerequisite setup hops execute', () => {
  clearSkillsCache()
  const playbook = loadSkill(MULTIHOP_CHAINS_SKILL)?.content ?? ''
  assert.match(playbook, /prerequisite setup hops/i)
  assert.match(playbook, /ctx\.prove_composite/i)
  assert.match(playbook, /rather than standalone single-hop helpers/i)
})

test('Q36.2: Rule 2 enforces declaring EVERY executed causal hop from Hop 1 through terminal in prove_composite.hops[] + causalEdges[]', () => {
  clearSkillsCache()
  const playbook = loadSkill(MULTIHOP_CHAINS_SKILL)?.content ?? ''
  assert.match(playbook, /Declare every causal hop from Hop 1 through `terminalHopId`/i)
  assert.match(playbook, /causalEdges\[\]/i)
})

test('Q36.3: residual v7-compat cleanup removes dead lane aliases from exec-dispatch', () => {
  assert.equal('deterministicLaneMaxWallClockMs' in execDispatch, false, 'dead alias deterministicLaneMaxWallClockMs must be removed')
  assert.equal('deterministicLaneWallClockShare' in execDispatch, false, 'dead alias deterministicLaneWallClockShare must be removed')
  assert.equal(typeof execDispatch.deterministicFloorMaxWallClockMs, 'number')
  assert.equal(typeof execDispatch.deterministicFloorWallClockShare, 'number')
})

test('Q36.4: pre-injected excerpt budget and zero v8 contamination hold', () => {
  clearSkillsCache()
  const mhSkill = selectPreInjectionSkills({ profileSkills: ['bola-idor-race'], lane: 'chain', limit: 2 })
    .find(s => s.name === MULTIHOP_CHAINS_SKILL)
  assert.ok(mhSkill)
  assert.ok(mhSkill!.excerpt.length <= 1200, `excerpt length ${mhSkill!.excerpt.length} > 1200`)
  assert.ok(mhSkill!.excerpt.includes('CompositeProofReceipt'), 'excerpt must preserve CompositeProofReceipt')
  // Real-repo v8 contamination scan: asserted once in tests/v8-contamination.test.ts and by scripts/check-v8-contamination.ts (worker-gate + CI).
})
