/**
 * `run-safety-budgets.ts` module split contract.
 *
 * The facade keeps every budget table (defaults, hard ceilings, env keys, count caps) and its full public surface; the
 * resolver logic in `src/server/core/budgets/run-safety-budgets-*.ts` reads only the tables it is handed and the live
 * process env (when the caller passes no `env`). These tests pin all three properties behaviorally.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { RunAsyncPollBudgetLedgerBase } from '../src/server/core/budgets/run-safety-budgets-async-poll.ts'
import {
  DEFAULT_MAX_TUNNEL_LIFETIME_MS as boundsTunnelLifetimeMs,
  resolveBoundedBudgetCap as resolveCapPrimitive,
} from '../src/server/core/budgets/run-safety-budgets-bounds.ts'
import { resolveBranchEconomyBudgetsWith } from '../src/server/core/budgets/run-safety-budgets-branch-economy.ts'
import { resolveRunSafetyBudgetsWith } from '../src/server/core/budgets/run-safety-budgets-run-scale.ts'
import { resolvePolicyModelScanBudgetWith } from '../src/server/core/budgets/run-safety-budgets-whitebox.ts'
import { resolveVerifyScriptSubmissionCapWith } from '../src/server/core/budgets/run-safety-budgets-workload.ts'
import * as policyGrammarBudgets from '../src/server/core/budgets/run-safety-budgets-policy-grammar.ts'
import * as nonAuthzBudgets from '../src/server/core/budgets/run-safety-budgets-nonauthz.ts'
import * as swarmBudgets from '../src/server/core/budgets/run-safety-budgets-swarm.ts'
import * as witnessBudgets from '../src/server/core/budgets/run-safety-budgets-witness.ts'
import * as budgets from '../src/server/run-safety-budgets.ts'
import { withEnv } from './helpers/with-env.ts'

const FACADE_RUNTIME_EXPORTS = [
  'OOB_PERSONA_HINT_BUDGETS',
  'ASSISTANT_TURN_TEXT_MAX_CHARS',
  'AUDITOR_DRY_STREAK_NUDGE_TURNS',
  'AUDITOR_NUDGE_SEED_LIMIT',
  'AUDITOR_REFUSAL_TARGET_LIMIT',
  'AUDITOR_UNAUDITED_FAMILY_REMINDER_MAX',
  'AUDITOR_UNAUDITED_FAMILY_TRIGGER_EMITS',
  'AUDITOR_UNAUDITED_GUARDED_SEEDS_PER_FAMILY',
  'ASSISTANT_TURN_THINKING_MAX_CHARS',
  'BRANCH_COMPACTION_BUDGET',
  'BRANCH_ECONOMY_DEFAULTS',
  'BRANCH_ECONOMY_ENV_KEYS',
  'BRANCH_ECONOMY_HARD_CEILINGS',
  'DATA_ACCESS_OBLIGATION_SCAN_DEFAULTS',
  'DATA_ACCESS_OBLIGATION_SCAN_ENV_KEYS',
  'DATA_ACCESS_OBLIGATION_SCAN_HARD_CEILINGS',
  'DISCOVERY_PARSE_CEILINGS',
  'FIELD_AUTHORITY_SCAN_BUDGETS',
  'DEFAULT_MAX_ASYNC_POLL_ATTEMPTS_PER_RUN',
  'DEFAULT_MAX_ASYNC_POLL_CALLS_PER_RUN',
  'DEFAULT_MAX_COMPOSITE_VERIFIES_PER_RUN',
  'DEFAULT_MAX_SEALS_PER_ENDPOINT',
  'DEFAULT_MAX_SEALS_PER_RUN',
  'DEFAULT_MAX_SEAL_ATTEMPTS',
  'DEFAULT_MAX_TUNNEL_LIFETIME_MS',
  'DEFAULT_MAX_VAULT_ENTRIES',
  'HARD_MAX_ASYNC_POLL_ATTEMPTS_PER_RUN',
  'HARD_MAX_ASYNC_POLL_CALLS_PER_RUN',
  'HARD_MAX_COMPOSITE_VERIFIES_PER_RUN',
  'HARD_MAX_SEALS_PER_ENDPOINT',
  'HARD_MAX_SEALS_PER_RUN',
  'HARD_MAX_SEAL_ATTEMPTS',
  'HARD_MAX_VAULT_ENTRIES',
  'MATRIX_SWEEP_CONFIRM_GRACE_DEFAULTS',
  'MATRIX_SWEEP_CONFIRM_RESERVE_STOP_REASON',
  'MATRIX_SWEEP_UNBOUND_FALLBACK_DEFAULTS',
  'LLM_TURN_TIMEOUT_BOUNDS',
  'MAX_ECHO_LEAVES',
  'MAX_FK_DEPTH',
  'MAX_IDENTICAL_REJECTS_PER_BRANCH',
  'MAX_PLAN_EXCHANGES',
  'MAX_PROOF_MINTS_PER_RUN',
  'MAX_TOTAL_REJECTS_PER_BRANCH',
  'OPTION7_BRANCH_STALL_TURNS',
  'OPTION7_REJECT_PREVIEW_CHARS',
  'ORIGIN_DOWN_HTTP_STATUSES',
  'POLICY_MODEL_SCAN_DEFAULTS',
  'POLICY_MODEL_SCAN_ENV_KEYS',
  'POLICY_MODEL_SCAN_HARD_CEILINGS',
  'POLICY_ROLE_KEY_SCAN_BUDGETS',
  'PREPASS_REQUEST_CEILING_STOP_REASON',
  'PREPASS_REQUEST_SHARE_DEFAULTS',
  'PROBE_INDUCED_EXEMPT_HTTP_STATUSES',
  'REPO_BASH_POOL_DEFAULTS',
  'REPO_BASH_POOL_ENV_KEYS',
  'REPO_BASH_POOL_HARD_CEILINGS',
  'REVIEW_LEAD_RUN_BUDGET_DEFAULTS',
  'REVIEW_LEAD_RUN_BUDGET_ENV_KEYS',
  'REVIEW_LEAD_RUN_BUDGET_HARD_CEILINGS',
  'RUN_SAFETY_BUDGET_DEFAULTS',
  'RUN_SAFETY_BUDGET_ENV_KEYS',
  'RUN_SAFETY_BUDGET_HARD_CEILINGS',
  'RUN_WALL_CLOCK_BUDGET_DEFAULTS',
  'RUN_WALL_CLOCK_BUDGET_ENV_KEYS',
  'RUN_WALL_CLOCK_BUDGET_HARD_CEILINGS',
  'RUN_WORKER_CONCURRENCY_DEFAULTS',
  'RUN_WORKER_CONCURRENCY_ENV_KEYS',
  'RUN_WORKER_CONCURRENCY_HARD_CEILINGS',
  'RunAsyncPollBudgetLedger',
  'STARTUP_CONCURRENCY_DEFAULTS',
  'STARTUP_CONCURRENCY_ENV_KEYS',
  'STARTUP_CONCURRENCY_HARD_CEILINGS',
  'SWARM_BLUEPRINT_REQUEST_SHAPE_MAX_CHARS',
  'SWARM_FAIR_SCHEDULING_BUDGETS',
  'SWARM_HUNTER_FOCUS_LEADS_RENDER_MAX',
  'SWARM_MAX_BLUEPRINT_UNITS',
  'SWARM_MAX_OPS_PER_PROTOCOL_UNIT',
  'SWARM_MAX_RESOURCE_SHARD_DEPTH',
  'SWARM_ZERO_ACTION_STALL_CIRCUIT_WORKERS',
  'TARGET_LOAD_POLICY_DEFAULTS',
  'TARGET_LOAD_POLICY_ENV_KEYS',
  'TARGET_LOAD_POLICY_HARD_CEILINGS',
  'THROTTLED_HTTP_STATUSES',
  'TURN_ERROR_REASON_MAX_CHARS',
  'TOOL_ARGUMENTS_ERROR_MAX_CHARS',
  'V9_GLOBAL_TURN_BUDGET_DEFAULTS',
  'V9_GLOBAL_TURN_BUDGET_HARD_CEILINGS',
  'VERIFY_PAYLOAD_MAX_LEAF_DEPTH',
  'VERIFY_SCRIPT_CAP_DEFAULTS',
  'VERIFY_SCRIPT_CAP_ENV_KEYS',
  'VERIFY_SCRIPT_CAP_HARD_CEILINGS',
  'VERIFY_NON_PROGRESS_PIVOT_THRESHOLD',
  'VERIFY_NON_PROGRESS_STOP_THRESHOLD',
  'WITNESS_RESPONSE_MAX_JSON_LEAVES',
  'WITNESS_FLIGHT_MAX_STRUCTURAL_NODES',
  'SECONDARY_FK_SCAN_BUDGETS',
  'RSC_FLIGHT_PROJECTION_BUDGETS',
  'WITNESS_REPLAY_RECOVERY_BUDGETS',
  'WITNESS_CAPTURED_READBACK_MAX_CANDIDATES',
  'WORKING_SET_MEMO_BUDGET',
  'classifyTargetClass',
  'classifyTargetLoadStatus',
  'isLoopbackOrigin',
  'normalizeIpBucketKey',
  'parseBoundedBudgetEnv',
  'resolveAssignmentLeaseBudget',
  'resolveBoundedBudgetCap',
  'resolveBranchEconomyBudgets',
  'resolveBranchMaxTurns',
  'resolveBrokerPerOriginConcurrencyCap',
  'resolveBrokerPerOriginRpsCap',
  'resolveCodeAuditorSinkScanBudgets',
  'resolveDataAccessObligationScanBudgets',
  'resolveExternalApexBucketKey',
  'resolveExternalApexRpsCap',
  'resolveExternalIpConcurrencyCap',
  'resolveExternalIpRpsCap',
  'resolveLlmTurnTimeoutBudgets',
  'resolveMatrixSweepConfirmReserveMs',
  'resolveMatrixSweepUnboundFallbackCap',
  // C21 sink-compiler / knowledge physical ceilings
  'NEXT_ACTIONS_PER_CHUNK_MAX',
  'NEXT_ACTIONS_PER_ORIGIN_MAX',
  'NEXT_SERVER_REFERENCE_MANIFEST_CEILINGS',
  'NEXT_POST_HARVEST_PAGE_LANE',
  'MAX_SINK_CALL_DEPTH',
  'MAX_SERVER_ACTION_BIND_DEPTH',
  'SINK_REACH_FANOUT_MAX',
  'TEMPLATE_SINK_SCAN_BUDGETS',
  'TEMPLATE_SLICE_HEADER_BUDGETS',
  'APP_KNOWLEDGE_BRIEFING_MAX_CHARS',
  'OPENAPI_DECLARED_OPERATIONS_MAX',
  // C24 Autorize: Plane-1 vault & harvest navigation ceilings
  'CAPTURED_WIRE_VAULT_MAX_BYTES',
  'AUTORIZE_HARVEST_NAV_BUDGET',
  // C21 W1-A session SCA x config pass ceilings
  'SESSION_SCA_APPS_MAX',
  'SESSION_SCA_CONCURRENCY',
  'resolveNextPostHarvestPageLaneRequests',
  'resolvePolicyModelScanBudget',
  'resolvePrepassRequestCeiling',
  'resolveRepoBashPoolSize',
  'resolveReviewLeadRunBudget',
  'resolveRunSafetyBudgets',
  'resolveRunWallClockBudget',
  'resolveRunWorkerConcurrency',
  'resolveStartupConcurrency',
  'resolveSwarmTurnWindow',
  'resolveTargetLoadPolicy',
  'resolveV9GlobalTurnBudget',
  'resolveVerifyScriptSubmissionCap',
  'runBoundedParallel',
  'runKeyedExclusive',
  'settledValuesOrThrow',
  'withPrepassRequestCeiling',
]

function withLiveEnv<T>(vars: Record<string, string>, fn: () => T): T {
  using _env = withEnv(vars)
  return fn()
}

test('facade keeps the exact pre-split runtime export surface', () => {
  assert.deepEqual(Object.keys(budgets).sort(), [...FACADE_RUNTIME_EXPORTS].sort())
})

test('facade re-exports the egress tunnel lifetime ceiling as a finite DoS bound', () => {
  assert.equal(budgets.DEFAULT_MAX_TUNNEL_LIFETIME_MS, boundsTunnelLifetimeMs)
  assert.ok(Number.isSafeInteger(budgets.DEFAULT_MAX_TUNNEL_LIFETIME_MS))
  assert.ok(budgets.DEFAULT_MAX_TUNNEL_LIFETIME_MS > 0)
})

test('moved resolvers read only the tables they are handed', () => {
  const env = {}
  const runScale = resolveRunSafetyBudgetsWith(
    {
      RUN_SAFETY_BUDGET_DEFAULTS: budgets.RUN_SAFETY_BUDGET_DEFAULTS,
      RUN_SAFETY_BUDGET_HARD_CEILINGS: budgets.RUN_SAFETY_BUDGET_HARD_CEILINGS,
      RUN_SAFETY_BUDGET_ENV_KEYS: budgets.RUN_SAFETY_BUDGET_ENV_KEYS,
      DEFAULT_MAX_COMPOSITE_VERIFIES_PER_RUN: 7,
      DEFAULT_MAX_SEALS_PER_RUN: budgets.DEFAULT_MAX_SEALS_PER_RUN,
      DEFAULT_MAX_SEALS_PER_ENDPOINT: budgets.DEFAULT_MAX_SEALS_PER_ENDPOINT,
      DEFAULT_MAX_VAULT_ENTRIES: budgets.DEFAULT_MAX_VAULT_ENTRIES,
      DEFAULT_MAX_SEAL_ATTEMPTS: budgets.DEFAULT_MAX_SEAL_ATTEMPTS,
      HARD_MAX_COMPOSITE_VERIFIES_PER_RUN: 5,
      HARD_MAX_SEALS_PER_RUN: budgets.HARD_MAX_SEALS_PER_RUN,
      HARD_MAX_SEALS_PER_ENDPOINT: budgets.HARD_MAX_SEALS_PER_ENDPOINT,
      HARD_MAX_VAULT_ENTRIES: budgets.HARD_MAX_VAULT_ENTRIES,
      HARD_MAX_SEAL_ATTEMPTS: budgets.HARD_MAX_SEAL_ATTEMPTS,
    } as unknown as Parameters<typeof resolveRunSafetyBudgetsWith>[0],
    { env },
  )
  assert.equal(
    runScale.maxCompositeVerifiesPerRun,
    5,
    'injected default is clamped by the injected hard ceiling',
  )
  assert.equal(runScale.maxSealsPerRun, budgets.resolveRunSafetyBudgets({ env }).maxSealsPerRun)

  const branch = resolveBranchEconomyBudgetsWith(
    {
      BRANCH_ECONOMY_DEFAULTS: budgets.BRANCH_ECONOMY_DEFAULTS,
      BRANCH_ECONOMY_HARD_CEILINGS: budgets.BRANCH_ECONOMY_HARD_CEILINGS,
      BRANCH_ECONOMY_ENV_KEYS: budgets.BRANCH_ECONOMY_ENV_KEYS,
      MAX_IDENTICAL_REJECTS_PER_BRANCH: 3,
      MAX_TOTAL_REJECTS_PER_BRANCH: budgets.MAX_TOTAL_REJECTS_PER_BRANCH,
      MAX_PLAN_EXCHANGES: budgets.MAX_PLAN_EXCHANGES,
      MAX_ECHO_LEAVES: budgets.MAX_ECHO_LEAVES,
      MAX_FK_DEPTH: budgets.MAX_FK_DEPTH,
      MAX_PROOF_MINTS_PER_RUN: budgets.MAX_PROOF_MINTS_PER_RUN,
    } as unknown as Parameters<typeof resolveBranchEconomyBudgetsWith>[0],
    { env },
  )
  assert.deepEqual(branch, {
    ...budgets.resolveBranchEconomyBudgets({ env }),
    maxIdenticalRejects: 3,
  })

  const whiteBoxTables = {
    DATA_ACCESS_OBLIGATION_SCAN_DEFAULTS: budgets.DATA_ACCESS_OBLIGATION_SCAN_DEFAULTS,
    DATA_ACCESS_OBLIGATION_SCAN_HARD_CEILINGS: budgets.DATA_ACCESS_OBLIGATION_SCAN_HARD_CEILINGS,
    DATA_ACCESS_OBLIGATION_SCAN_ENV_KEYS: budgets.DATA_ACCESS_OBLIGATION_SCAN_ENV_KEYS,
    POLICY_MODEL_SCAN_DEFAULTS: { ...budgets.POLICY_MODEL_SCAN_DEFAULTS, maxRules: 12 },
    POLICY_MODEL_SCAN_HARD_CEILINGS: budgets.POLICY_MODEL_SCAN_HARD_CEILINGS,
    POLICY_MODEL_SCAN_ENV_KEYS: budgets.POLICY_MODEL_SCAN_ENV_KEYS,
  } as unknown as Parameters<typeof resolvePolicyModelScanBudgetWith>[0]
  assert.equal(resolvePolicyModelScanBudgetWith(whiteBoxTables, { env }).maxRules, 12)
  assert.equal(
    budgets.resolvePolicyModelScanBudget({ env }).maxRules,
    budgets.POLICY_MODEL_SCAN_DEFAULTS.maxRules,
  )
})

test('moved resolvers default to the live process env when no env is passed', () => {
  const sealsKey = budgets.RUN_SAFETY_BUDGET_ENV_KEYS.maxSealsPerRun
  const verifyKey = budgets.VERIFY_SCRIPT_CAP_ENV_KEYS.maxSubmissions
  const turnsKey = budgets.BRANCH_ECONOMY_ENV_KEYS.maxTurns
  withLiveEnv({ [sealsKey]: '77', [verifyKey]: '9', [turnsKey]: '11' }, () => {
    assert.equal(budgets.resolveRunSafetyBudgets().maxSealsPerRun, 77)
    assert.equal(resolveCapPrimitive(undefined, sealsKey, 1, 1_000), 77)
    assert.deepEqual(
      {
        cap: budgets.resolveVerifyScriptSubmissionCap().cap,
        source: budgets.resolveVerifyScriptSubmissionCap().source,
      },
      { cap: 9, source: 'env' },
    )
    assert.equal(budgets.resolveBranchMaxTurns(), 11)
    assert.equal(budgets.resolveBranchEconomyBudgets().maxTurns, 11)
    assert.equal(
      budgets.resolveRunSafetyBudgets({ env: {} }).maxSealsPerRun,
      budgets.DEFAULT_MAX_SEALS_PER_RUN,
    )
  })
  assert.equal(budgets.resolveVerifyScriptSubmissionCap().source, 'default')
  assert.equal(
    resolveVerifyScriptSubmissionCapWith(
      {
        VERIFY_SCRIPT_CAP_DEFAULTS: budgets.VERIFY_SCRIPT_CAP_DEFAULTS,
        VERIFY_SCRIPT_CAP_HARD_CEILINGS: budgets.VERIFY_SCRIPT_CAP_HARD_CEILINGS,
        VERIFY_SCRIPT_CAP_ENV_KEYS: { maxSubmissions: 'KOVO_TEST_SPLIT_VERIFY_CAP' },
      } as unknown as Parameters<typeof resolveVerifyScriptSubmissionCapWith>[0],
      { env: { KOVO_TEST_SPLIT_VERIFY_CAP: '20' } },
    ).cap,
    20,
  )
})

test('RunAsyncPollBudgetLedger binds the facade ceilings and the live env', () => {
  const ledger = new budgets.RunAsyncPollBudgetLedger({ maxTrackedRuns: 1 })
  assert.ok(ledger instanceof RunAsyncPollBudgetLedgerBase)
  assert.equal(ledger.consumeCall('run-a'), 1)
  assert.throws(
    () => ledger.consumeCall('run-b'),
    /tracked-run safety budget capacity reached \(max 1 active runs; denials=1\)/,
  )
  assert.throws(() => ledger.consumeCall('  '), /requires an explicit non-empty runId/)
  assert.deepEqual(ledger.getCapacityStats(), { trackedRuns: 1, capacityDenials: 1 })

  withLiveEnv({ KOVO_MAX_ASYNC_POLL_CALLS_PER_RUN: '2' }, () => {
    const live = new budgets.RunAsyncPollBudgetLedger()
    live.consumeCall('run-c')
    live.consumeCall('run-c')
    assert.throws(
      () => live.consumeCall('run-c'),
      /run call budget exceeded \(max 2 per run; denied=1\)/,
    )
  })
  const injected = new budgets.RunAsyncPollBudgetLedger({ env: {} })
  for (let i = 0; i < budgets.DEFAULT_MAX_ASYNC_POLL_CALLS_PER_RUN; i += 1)
    injected.consumeCall('run-d')
  assert.throws(
    () => injected.consumeCall('run-d'),
    new RegExp(`max ${budgets.DEFAULT_MAX_ASYNC_POLL_CALLS_PER_RUN} per run`),
  )
})

test('review-lead escrow budget scales with workload, honors explicit/env overrides, and stays finite', () => {
  const d = budgets.REVIEW_LEAD_RUN_BUDGET_DEFAULTS,
    h = budgets.REVIEW_LEAD_RUN_BUDGET_HARD_CEILINGS
  const key = budgets.REVIEW_LEAD_RUN_BUDGET_ENV_KEYS.maxLeads
  assert.equal(budgets.resolveReviewLeadRunBudget({}, {}).maxLeads, d.maxLeads)
  assert.equal(
    budgets.resolveReviewLeadRunBudget({ runWorkload: 20 }, {}).maxLeads,
    20 * d.perWorkload,
  )
  assert.equal(budgets.resolveReviewLeadRunBudget({ runWorkload: 1e9 }, {}).maxLeads, h.maxLeads)
  assert.equal(
    budgets.resolveReviewLeadRunBudget({ runWorkload: Number.NaN }, {}).maxLeads,
    d.maxLeads,
  )
  assert.equal(budgets.resolveReviewLeadRunBudget({}, { [key]: '5' }).maxLeads, 5)
  assert.equal(budgets.resolveReviewLeadRunBudget({ explicit: 3 }, { [key]: '5' }).maxLeads, 3)
  assert.equal(budgets.resolveReviewLeadRunBudget({ explicit: 1e9 }, {}).maxLeads, h.maxLeads)
  const top = budgets.resolveReviewLeadRunBudget({ explicit: h.maxLeads }, {})
  assert.ok(top.maxObserved <= h.maxObserved && top.maxObserved >= d.maxObserved)
  assert.equal(
    withLiveEnv({ [key]: '7' }, () => budgets.resolveReviewLeadRunBudget().maxLeads),
    7,
  )
})

test('auditor dry-streak nudge cadence is a positive integer checkpoint registered on the facade', () => {
  assert.equal(budgets.AUDITOR_DRY_STREAK_NUDGE_TURNS, 10)
  assert.ok(Number.isSafeInteger(budgets.AUDITOR_DRY_STREAK_NUDGE_TURNS))
})

test('auditor emission-steering seed display caps live in the swarm budgets module and ride the facade', () => {
  assert.equal(budgets.AUDITOR_NUDGE_SEED_LIMIT, 3)
  assert.equal(budgets.AUDITOR_REFUSAL_TARGET_LIMIT, 5)
  assert.equal(budgets.AUDITOR_NUDGE_SEED_LIMIT, swarmBudgets.AUDITOR_NUDGE_SEED_LIMIT)
  assert.equal(budgets.AUDITOR_REFUSAL_TARGET_LIMIT, swarmBudgets.AUDITOR_REFUSAL_TARGET_LIMIT)
})

test('swarm family-steering, blueprint shape, and captured-readback ceilings ride the facade unchanged', () => {
  for (const key of [
    'AUDITOR_UNAUDITED_FAMILY_REMINDER_MAX',
    'AUDITOR_UNAUDITED_FAMILY_TRIGGER_EMITS',
    'AUDITOR_UNAUDITED_GUARDED_SEEDS_PER_FAMILY',
    'SWARM_BLUEPRINT_REQUEST_SHAPE_MAX_CHARS',
    'WITNESS_CAPTURED_READBACK_MAX_CANDIDATES',
  ] as const) {
    assert.equal(budgets[key], swarmBudgets[key], key)
    assert.ok(Number.isSafeInteger(budgets[key]) && budgets[key] > 0, key)
  }
  assert.equal(budgets.WITNESS_CAPTURED_READBACK_MAX_CANDIDATES, 128)
  assert.equal(budgets.TEMPLATE_SINK_SCAN_BUDGETS.maxLiveRoutesPerTemplate, 8)
  assert.equal(budgets.TEMPLATE_SLICE_HEADER_BUDGETS, swarmBudgets.TEMPLATE_SLICE_HEADER_BUDGETS)
  assert.deepEqual(budgets.TEMPLATE_SLICE_HEADER_BUDGETS, {
    prolog: 6,
    prologLead: 2,
    plainProlog: 4,
    opener: 1,
    entry: 3,
  })
})

test('swarm fair blueprint/hypothesis scheduling thresholds live in the swarm budgets module and ride the facade', () => {
  assert.equal(budgets.SWARM_FAIR_SCHEDULING_BUDGETS, swarmBudgets.SWARM_FAIR_SCHEDULING_BUDGETS)
  assert.ok(Object.isFrozen(budgets.SWARM_FAIR_SCHEDULING_BUDGETS))
  assert.deepEqual(budgets.SWARM_FAIR_SCHEDULING_BUDGETS, {
    maxConsecutiveBlueprintPreempts: 1,
    highPriorityHypMinSpt: 14,
    liveBoundHypMinSpt: 8,
  })
  for (const v of Object.values(budgets.SWARM_FAIR_SCHEDULING_BUDGETS))
    assert.ok(Number.isSafeInteger(v) && v > 0)
})

test('witness replay recovery + RSC Flight projection ceilings live in the witness budgets module and ride the facade', () => {
  assert.equal(
    budgets.WITNESS_REPLAY_RECOVERY_BUDGETS,
    witnessBudgets.WITNESS_REPLAY_RECOVERY_BUDGETS,
  )
  assert.equal(budgets.RSC_FLIGHT_PROJECTION_BUDGETS, witnessBudgets.RSC_FLIGHT_PROJECTION_BUDGETS)
  for (const table of [
    budgets.WITNESS_REPLAY_RECOVERY_BUDGETS,
    budgets.RSC_FLIGHT_PROJECTION_BUDGETS,
  ])
    for (const v of Object.values(table)) assert.ok(Number.isSafeInteger(v) && v > 0)
})

test('OOB persona hint ceiling lives in the non-AuthZ budgets module and rides the facade', () => {
  assert.equal(budgets.OOB_PERSONA_HINT_BUDGETS, nonAuthzBudgets.OOB_PERSONA_HINT_BUDGETS)
  assert.ok(Object.isFrozen(budgets.OOB_PERSONA_HINT_BUDGETS))
  const { maxNamedHandles } = budgets.OOB_PERSONA_HINT_BUDGETS
  assert.ok(Number.isSafeInteger(maxNamedHandles) && maxNamedHandles > 0)
})

test('policy role-key call-opener lookback lives in the policy-grammar budgets module and rides the facade', () => {
  assert.equal(
    budgets.POLICY_ROLE_KEY_SCAN_BUDGETS,
    policyGrammarBudgets.POLICY_ROLE_KEY_SCAN_BUDGETS,
  )
  const n = budgets.POLICY_ROLE_KEY_SCAN_BUDGETS.maxCallOpenerLookbackLines
  assert.ok(
    Number.isInteger(n) && n > 2 && n <= 256,
    'finite bound beyond the 2-line default lead-in',
  )
  assert.ok(Object.isFrozen(budgets.POLICY_ROLE_KEY_SCAN_BUDGETS))
})

test('restricted-field scan ceilings live in the policy-grammar budgets module and ride the facade', () => {
  assert.equal(
    budgets.FIELD_AUTHORITY_SCAN_BUDGETS,
    policyGrammarBudgets.FIELD_AUTHORITY_SCAN_BUDGETS,
  )
  assert.ok(Object.isFrozen(budgets.FIELD_AUTHORITY_SCAN_BUDGETS))
  for (const [cap, n] of Object.entries(budgets.FIELD_AUTHORITY_SCAN_BUDGETS)) {
    assert.ok(Number.isSafeInteger(n) && n > 0, `${cap} is a finite positive ceiling`)
  }
})
