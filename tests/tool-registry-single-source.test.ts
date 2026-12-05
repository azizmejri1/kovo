/**
 * Single declarative Option 7 tool registry (`src/server/engine/tools/registry.ts`):
 *   1. every provider schema in `OPTION7_PI_TOOLS` is a registry declaration, and every registry surface names only
 *      declared tools;
 *   2. ONE verdict set: the coordinator, the VerdictGate alias, hunters and branch compaction share the registry
 *      `VERDICT_TOOLS` (incl. `submit_verify_script` + `prove_hypothesis`, the old compaction drift);
 *   3. the derived investigator / hunter surfaces and tool-mix counters keep their legacy shape and order;
 *   4. `toolOutcomeOf` reads verdicts from the structured top-level summary (never a nested substring).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { extractVerdictCitedExchangeIds } from '../src/server/engine/branch-compaction.ts'
import { OPTION7_PI_TOOLS } from '../src/server/engine/live-turn-driver.ts'
import {
  HUNTER_LIVE_TOOL_NAMES,
  HUNTER_SOURCE_TOOL_NAMES,
  resolveHunterToolNames,
} from '../src/server/engine/multi-lens-hunters.ts'
import { VERDICT_TOOL_NAMES } from '../src/server/engine/option7-c12-runtime.ts'
import { VERDICT_TOOLS as COORDINATOR_VERDICT_TOOLS } from '../src/server/engine/option7-coordinator.ts'
import { OPTION7_VERIFY_TOOL_RULES } from '../src/server/engine/prompt-views.ts'
import {
  bumpToolCount,
  initialToolCounts,
  investigatorToolNames,
  toolNamesFor,
  toolOutcomeOf,
  toolPromptRules,
  VERDICT_TOOLS,
} from '../src/server/engine/tools/index.ts'

const DECLARED = OPTION7_PI_TOOLS.map(t => t.name)
const AUDIENCES = [
  'investigator',
  'hunter_source',
  'hunter_live',
  'hunter_control',
  'one_shot',
  'auditor',
] as const
const ALL_GATES = { source: true, repo_bash: true, oracle_host: true, code_graph: true }
const NO_GATES = { source: false, repo_bash: false, oracle_host: false, code_graph: false }

test('every provider schema is declared once and every registry surface names only declared tools', () => {
  assert.equal(new Set(DECLARED).size, DECLARED.length, 'no duplicate provider schema names')
  const offered = new Set(AUDIENCES.flatMap(a => toolNamesFor(a)))
  assert.deepEqual(
    [...offered].sort(),
    [...DECLARED].sort(),
    'each declared tool belongs to >=1 audience and vice versa',
  )
  for (const name of [...VERDICT_TOOLS, ...investigatorToolNames(ALL_GATES)])
    assert.ok(DECLARED.includes(name), `${name} declared`)
})

test('ONE verdict set feeds the coordinator, the VerdictGate alias, hunters and branch compaction', () => {
  assert.equal(COORDINATOR_VERDICT_TOOLS, VERDICT_TOOLS)
  assert.equal(VERDICT_TOOL_NAMES, VERDICT_TOOLS)
  assert.deepEqual([...VERDICT_TOOLS].sort(), [
    'prove_boundary',
    'prove_hypothesis',
    'run_experiment',
    'submit_verify_script',
    'verify_chain',
    'verify_claim',
    'verify_corroborated',
  ])
  for (const tool of ['prove_hypothesis', 'submit_verify_script', 'verify_claim']) {
    const call = {
      role: 'assistant' as const,
      content: JSON.stringify({ tool, arguments: { seedExchangeId: 'ex_7' } }),
    }
    assert.deepEqual(
      extractVerdictCitedExchangeIds([call]),
      ['ex_7'],
      `${tool} citations are pinned across compaction`,
    )
  }
  const probe = {
    role: 'assistant' as const,
    content: JSON.stringify({ tool: 'http_send', arguments: { seedExchangeId: 'ex_8' } }),
  }
  assert.deepEqual(
    extractVerdictCitedExchangeIds([probe]),
    [],
    'non-verdict calls are never verdict citations',
  )
})

test('derived investigator surfaces keep the legacy base / white-box / oracle order', () => {
  const base = [
    'http_send',
    'hmac_sign',
    'race_burst',
    'fork_branch',
    'verify_chain',
    'verify_corroborated',
    'complete',
  ]
  const oracle = ['mint_canary', 'check_canary', 'browser_verify', 'submit_verify_script']
  assert.deepEqual(investigatorToolNames(NO_GATES), base)
  assert.deepEqual(investigatorToolNames({ ...NO_GATES, source: true }), [
    ...base,
    'read_source',
    'grep_source',
  ])
  assert.deepEqual(investigatorToolNames({ ...NO_GATES, oracle_host: true }), [...base, ...oracle])
  assert.deepEqual(investigatorToolNames(ALL_GATES), [
    ...base,
    'read_source',
    'grep_source',
    'repo_bash',
    ...oracle,
    'code_graph',
  ])
})

test('hunter surfaces derive from the registry audiences', () => {
  assert.deepEqual(HUNTER_SOURCE_TOOL_NAMES, [
    'read_source',
    'grep_source',
    'repo_bash',
    'code_graph',
  ])
  assert.deepEqual([...HUNTER_LIVE_TOOL_NAMES].sort(), [
    'browser_verify',
    'check_canary',
    'http_send',
    'inspect_exchange',
    'mint_canary',
    'prove_boundary',
    'prove_hypothesis',
    'race_burst',
    'run_experiment',
    'verify_chain',
    'verify_claim',
  ])
  const noop = async (): Promise<string> => '{}'
  assert.deepEqual(
    resolveHunterToolNames({ executeSourceTool: noop, sourceToolNames: ['read_source'] }),
    ['read_source', 'submit_specialist_leads', 'complete'],
  )
  assert.deepEqual(toolNamesFor('one_shot'), [
    'submit_specialist_leads',
    'submit_whitebox_hypotheses',
  ])
})

test('tool-mix counters: core / eager slots start at zero, lazy verdict slots appear on first use', () => {
  const counts = initialToolCounts()
  assert.deepEqual(counts, {
    http_send: 0,
    hmac_sign: 0,
    race_burst: 0,
    fork_branch: 0,
    verify_chain: 0,
    verify_corroborated: 0,
    read_source: 0,
    grep_source: 0,
    repo_bash: 0,
    mint_canary: 0,
    check_canary: 0,
    browser_verify: 0,
    submit_verify_script: 0,
    code_graph: 0,
  })
  for (const tool of [
    'http_send',
    'prove_hypothesis',
    'prove_hypothesis',
    'inspect_exchange',
    'complete',
    'not_a_tool',
  ])
    bumpToolCount(counts, tool)
  assert.equal(counts.http_send, 1)
  assert.equal(counts.prove_hypothesis, 2)
  assert.ok(
    !('inspect_exchange' in counts) && !('complete' in counts) && !('not_a_tool' in counts),
    'uncounted tools never add slots',
  )
})

test('toolOutcomeOf reads the structured top-level verdict, never a nested substring', () => {
  assert.equal(
    toolOutcomeOf('verify_claim', JSON.stringify({ verified: true })).verdict,
    'confirmed',
  )
  assert.equal(
    toolOutcomeOf('verify_chain', JSON.stringify({ verified: true, alreadyConfirmed: true }))
      .verdict,
    'confirmed',
  )
  assert.equal(
    toolOutcomeOf('prove_hypothesis', JSON.stringify({ ok: true, verified: false })).verdict,
    'rejected',
  )
  const nested = JSON.stringify({ verified: false, kernel: { verified: true, confirmed: true } })
  assert.equal(
    toolOutcomeOf('prove_boundary', nested).verdict,
    'rejected',
    'a nested kernel field never confirms a rejected proof',
  )
  assert.equal(
    toolOutcomeOf('http_send', JSON.stringify({ verified: true })).verdict,
    'none',
    'probe tools carry no verdict',
  )
  assert.equal(
    toolOutcomeOf('verify_chain', 'Policy denied: origin not approved').verdict,
    'none',
    'prose host refusals are not verdicts',
  )
  const outcome = toolOutcomeOf(
    'run_experiment',
    JSON.stringify({ verified: true, oracle: 'flow_canary' }),
  )
  assert.equal(outcome.kind, 'verdict')
  assert.equal(outcome.payload?.oracle, 'flow_canary')
})

test('registry prompt rules render first in the verify-tool operating rules', () => {
  const rules = toolPromptRules()
  assert.equal(rules.length, 3)
  assert.deepEqual(OPTION7_VERIFY_TOOL_RULES.slice(0, rules.length), rules)
  for (const [i, tool] of ['inspect_exchange', 'verify_claim', 'run_experiment'].entries())
    assert.ok(rules[i]!.includes(`${tool}(`), `${tool} rule`)
})
