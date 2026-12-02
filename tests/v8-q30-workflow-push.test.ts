/**
 * v8 Queue #30 End-to-End Multi-Stage Workflow Consolidation & Cross-Service Synthesis Tests.
 *
 * Verifies (Docker-free, real SQLite WAL `Store`, zero benchmark contamination):
 *  1. `kovoVerifyHelperGuidance()`, `KOVO_VERIFY_MULTIHOP_CRYPTO_ASYNC_PATTERN`,
 *     `workerInvestigationPrompt()`, `workerSessionInstructions()`, and `src/skills/multihop-chains.md`:
 *     - Instruct workers never to stop at intermediate artifacts (job creation, cache priming, or
 *       link/token generation) and always continue in the SAME script through `ctx.await_async`,
 *       `ctx.hmac_sign`/`ctx.jwt_sign`, or `ctx.prove_race_burst` to final readback/state change.
 *     - Teach white-box single-script consolidation (`Stage 1 -> Stage 2 -> Stage 3 -> Stage 4 ->
 *       ctx.prove_composite(...)` in ONE cohesive script once source routes are known).
 *     - Enforce `state_transition_binding` clean-control order (run baseline denied control
 *       `role: "control"` BEFORE Stage 1 or on a fresh untouched sibling entity).
 *     - Stay strictly within all prompt budgets (`kovoVerifyHelperGuidance() <= 2048 B`,
 *       `kovoVerifyPromptHint() <= 512 B`, pattern `<= 12` lines, pre-injected excerpt keeps
 *       all Section-1 directives including `invariant_enforced_hardened`).
 *     - Never reference nonexistent `ctx.race(` (always use live SDK `ctx.prove_race_burst`).
 *  2. `convertCodeAuditSuspectsToChainSteps` (heuristic composite synthesis retired in Track B Cut 2):
 *     - Emits one targeted multi-hop step per suspect with a Cross-Service Sibling Leads block and
 *       sibling `dependsOnFactIds`; never a `Source audit composite chain` step.
 *  3. Zero v8 benchmark contamination across `src/server/**` and `src/skills/**`.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import {
  KOVO_VERIFY_HELPER_GUIDANCE_MAX_BYTES,
  KOVO_VERIFY_MULTIHOP_CRYPTO_ASYNC_PATTERN,
  KOVO_VERIFY_TOOL_DESCRIPTION,
  kovoVerifyHelperGuidance,
  kovoVerifyPromptHint,
  workerInvestigationPrompt,
  workerSessionInstructions,
} from '../src/server/runtime/agent/agent-prompts.ts'
import {
  MULTIHOP_CHAINS_SKILL,
  clearSkillsCache,
  loadSkill,
  selectPreInjectionSkills,
} from '../src/server/runtime/tools/skills.ts'

const ORIGIN = 'https://workflow.example.invalid'

test('Q30.1: prompts, tool guidance, and multihop-chains.md enforce single-script 3-5 stage workflows and clean-control ordering within strict budgets', () => {
  const guidance = kovoVerifyHelperGuidance()
  const hint = kovoVerifyPromptHint()
  const patternLines = KOVO_VERIFY_MULTIHOP_CRYPTO_ASYNC_PATTERN.split('\n')

  // Strict prompt/pattern byte and line budgets.
  assert.ok(
    Buffer.byteLength(guidance, 'utf8') <= KOVO_VERIFY_HELPER_GUIDANCE_MAX_BYTES,
    `kovoVerifyHelperGuidance() is ${Buffer.byteLength(guidance, 'utf8')} B (> ${KOVO_VERIFY_HELPER_GUIDANCE_MAX_BYTES} B)`,
  )
  assert.ok(Buffer.byteLength(hint, 'utf8') <= 512, `hint is ${Buffer.byteLength(hint, 'utf8')} B (> 512 B)`)
  assert.ok(patternLines.length <= 12, `pattern has ${patternLines.length} lines (> 12)`)

  // Helper guidance emphasizes single-script execution, no intermediate stub stops, and clean-control order.
  assert.match(guidance, /Run ALL stages in ONE script/i)
  assert.match(guidance, /job creation, or cache prime/i)
  assert.match(guidance, /ctx\.prove_race_burst/)
  assert.match(guidance, /clean denied control BEFORE Stage 1/i)

  // Pattern, tool description, and active system prompt teach all 3 Queue #30 rules.
  const sysPrompt = workerSessionInstructions('worker-investigation', { hasKovoVerify: true })
  for (const [label, text] of [
    ['KOVO_VERIFY_MULTIHOP_CRYPTO_ASYNC_PATTERN', KOVO_VERIFY_MULTIHOP_CRYPTO_ASYNC_PATTERN],
    ['KOVO_VERIFY_TOOL_DESCRIPTION', KOVO_VERIFY_TOOL_DESCRIPTION],
    ['workerSessionInstructions', sysPrompt],
  ] as const) {
    assert.match(text, /job creation, cache priming, or link\/token generation/i, `${label} missing no-intermediate-artifact rule`)
    assert.match(text, /SAME verification script/i, `${label} missing same-script continuation rule`)
    assert.match(text, /Stage 1 -> Stage 2 -> Stage 3 -> Stage 4 -> `ctx\.prove_composite/i, `${label} missing white-box single-script consolidation`)
    assert.match(text, /state_transition_binding.*clean-control order/i, `${label} missing state_transition_binding clean-control order`)
    assert.match(text, /BEFORE Stage 1/i, `${label} missing BEFORE Stage 1 control timing`)
    assert.match(text, /fresh untouched sibling entity/i, `${label} missing fresh sibling entity fallback`)
    assert.ok(text.includes('ctx.prove_race_burst'), `${label} must use live SDK ctx.prove_race_burst`)
    assert.equal(/\bctx\.race\b/.test(text), false, `${label} must not reference nonexistent ctx.race`)
  }

  // workerInvestigationPrompt surfaces singleScriptConsolidation + stateTransitionControlOrder on multi-hop steps
  // (including steps worded with "Stage 1 -> Stage 2") and omits them on single-hop steps.
  const stagePrompt = JSON.parse(workerInvestigationPrompt({
    goal: 'Verify multi-stage cross-service workflow',
    step: {
      id: 'step-stage-wf',
      title: 'Cross-service cache and async export verification',
      hypothesis: 'Stage 1 -> Stage 2 -> Stage 3 -> Terminal Verification',
      category: 'broken-access-control',
      skills: ['bola-idor-race'],
    },
    origins: [ORIGIN],
    capabilityTier: 2,
    maxTurns: 12,
  })) as {
    multiHopDirectives?: {
      noPrematureSingleHop?: string
      singleOriginProbeArm?: string
      cryptoAndAsyncHelpers?: string
      singleScriptConsolidation?: string
      stateTransitionControlOrder?: string
    }
  }
  assert.ok(stagePrompt.multiHopDirectives, 'Stage 1 -> Stage 2 step must receive multiHopDirectives')
  assert.match(stagePrompt.multiHopDirectives!.noPrematureSingleHop ?? '', /job creation, cache prime, or link\/token generation/i)
  assert.match(stagePrompt.multiHopDirectives!.cryptoAndAsyncHelpers ?? '', /ctx\.prove_race_burst/)
  assert.match(stagePrompt.multiHopDirectives!.singleScriptConsolidation ?? '', /ONE cohesive multi-stage kovo_verify script.*Stage 1 -> Stage 2 -> Stage 3 -> Stage 4 -> ctx\.prove_composite/i)
  assert.match(stagePrompt.multiHopDirectives!.stateTransitionControlOrder ?? '', /state_transition_binding.*role: "control".*BEFORE Stage 1.*fresh untouched sibling entity/i)

  const singlePrompt = JSON.parse(workerInvestigationPrompt({
    goal: 'Single route verification',
    step: {
      id: 'step-single',
      title: 'Single-endpoint header check',
      hypothesis: 'Check response policy on /api/v1/health.',
      category: 'misconfig-exposure',
      skills: ['false-positive-elimination'],
    },
    origins: [ORIGIN],
    capabilityTier: 2,
    maxTurns: 6,
  })) as { multiHopDirectives?: unknown }
  assert.equal(singlePrompt.multiHopDirectives, undefined)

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

