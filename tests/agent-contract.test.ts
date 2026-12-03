/**
 * Wave 2 Item #6 (`agent-contract-single-source`) contract suite (live subset).
 *
 * Guarantees that the wall-clock settlement threshold and the host-side `kovo_verify`
 * alias-usage counters derive from ONE authoritative source of truth:
 *   1. Single-source wall-clock settlement parity -> `resolveWorkerSettlementMs` (dispatch)
 *      equals `wallClockSettlementMs` (prompts) for `single_step`, `multi_step`, and
 *      `multi_hop_chain` budgets.
 *   2. Host-side `kovo_verify` script/SDK alias-usage telemetry counters.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import test from 'node:test'

import { wallClockSettlementMs } from '../src/server/runtime/agent/agent-prompts.ts'
import {
  resolveAssignmentBudget,
  resolveWorkerSettlementMs,
  type AssignmentBudget,
} from '../src/server/orchestration/assignments/exec-dispatch.ts'
import {
  KovoVerifyAliasCounter,
  detectKovoVerifyScriptAliases,
  getKovoVerifyAliasUsage,
  recordKovoVerifyAliasUsage,
  resetKovoVerifyAliasUsage,
} from '../src/server/verify/script/verify-runner.ts'

// ============================================================================
// 1. Single-Source AssignmentBudget Wall-Clock Settlement
// ============================================================================

test('wall-clock settlement formula is single-sourced across dispatch and prompts for every budget class', () => {
  const cases: Array<{ label: string; budget: AssignmentBudget }> = [
    {
      label: 'single_step',
      budget: resolveAssignmentBudget(
        { title: 'Check single route', routes: ['/api/v1/items'] },
        { baseMaxTurns: 24, baseWallClockMs: 120_000 },
      ),
    },
    {
      label: 'multi_step',
      budget: resolveAssignmentBudget(
        { title: 'BOLA cross-persona check', multiStep: true, routes: ['/api/v1/orders/:id'] },
        { baseMaxTurns: 24, baseWallClockMs: 150_000 },
      ),
    },
    {
      label: 'multi_hop_chain',
      budget: resolveAssignmentBudget(
        { title: 'Clean-session chain: key -> jwt -> export', multiHopChain: true, dependsOnFactIds: ['f1', 'f2'] },
        { baseMaxTurns: 30, baseWallClockMs: 240_000, runDurationMs: 900_000 },
      ),
    },
  ]

  for (const { label, budget } of cases) {
    const isMultiHop = budget.budgetClass === 'multi_hop_chain'
    assert.equal(
      resolveWorkerSettlementMs(budget.wallClockMs, isMultiHop),
      wallClockSettlementMs(budget.wallClockMs, isMultiHop),
      `${label}: single wall-clock settlement formula`,
    )
  }
})

// ============================================================================
// 2. Host-Side kovo_verify Alias-Usage Telemetry Counters
// ============================================================================

test('host-side kovo_verify alias counters track tool-arg and script/SDK aliases cleanly', async t => {
  const runId = `run-alias-test-${randomUUID().slice(0, 8)}`
  t.after(() => resetKovoVerifyAliasUsage(runId))

  // Clean canonical script triggers zero script alias hits.
  const canonicalScript = `await ctx.prove_access_boundary({ controlPersona: 'user_b', probePersona: 'user_a', route: '/api/items/1' }); return ctx.result({ title: 'BOLA' })`
  assert.deepEqual(detectKovoVerifyScriptAliases(canonicalScript), [])

  // Script using multiple aliases is accurately classified.
  const aliasedScript = [
    '```ts',
    "import { defineVerification } from './kovo_verify'",
    'export default defineVerification(async (ctx) => {',
    "  const r = await ctx.http_send({ endpoint: '/api/items/1', persona: 'user_a' })",
    "  await ctx.prove_injection_differential({ control: '/api/a', variant: '/api/b' })",
    '  await ctx.prove_composite({ hops: [], edges: [{ ablationExchange: r }] })',
    '  return ctx.result({ title: "aliased" })',
    '})',
    '```',
  ].join('\n')
  const detected = detectKovoVerifyScriptAliases(aliasedScript)
  for (const expected of [
    'script:code_fence',
    'script:bare_sdk_import',
    'script:define_verification',
    'script:export_default',
    'sdk_arg:persona',
    'sdk_arg:variant',
    'sdk_arg:edges',
    'sdk_arg:ablationExchange',
    'sdk_arg:endpoint_target',
  ] as const) {
    assert.ok(detected.includes(expected), `expected alias hit ${expected}, got ${detected.join(', ')}`)
  }

  // Counter class and run-scoped store aggregate deterministically.
  const counter = new KovoVerifyAliasCounter()
  counter.recordScript(canonicalScript)
  counter.recordScript(aliasedScript, ['tool_arg:code'])
  const localSnap = counter.snapshot()
  assert.equal(localSnap.totalCalls, 2)
  assert.equal(localSnap.byAlias['tool_arg:code'], 1)
  assert.equal(localSnap.byAlias['sdk_arg:persona'], 1)

  recordKovoVerifyAliasUsage(runId, ['tool_arg:source', 'sdk_arg:variant'])
  recordKovoVerifyAliasUsage(runId, [])
  const runSnap = getKovoVerifyAliasUsage(runId)
  assert.equal(runSnap.totalCalls, 2)
  assert.equal(runSnap.totalAliasHits, 2)
  assert.deepEqual(runSnap.byAlias, { 'sdk_arg:variant': 1, 'tool_arg:source': 1 })
})
