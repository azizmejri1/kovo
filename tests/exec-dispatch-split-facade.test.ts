/**
 * `exec-dispatch.ts` facade contract: the module was split into `exec-dispatch-{types,plan,helpers,runner}.ts`.
 * The facade must keep exactly the pre-split runtime export surface, and every re-exported value must be the
 * sub-module's own binding (one authoritative definition, no copies). Hermetic, no store or network.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import * as facade from '../src/server/orchestration/assignments/exec-dispatch.ts'
import * as helpers from '../src/server/orchestration/assignments/exec-dispatch-helpers.ts'
import * as plan from '../src/server/orchestration/assignments/exec-dispatch-plan.ts'
import * as runner from '../src/server/orchestration/assignments/exec-dispatch-runner.ts'
import * as types from '../src/server/orchestration/assignments/exec-dispatch-types.ts'

const FACADE_RUNTIME_EXPORTS = [
  'DEFAULT_AGENT_REQUEST_BUDGET',
  'DEFAULT_FLOOR_REQUEST_BUDGET',
  'DISPATCH_FUNNEL_COUNT_KEYS',
  'FrontierWaveController',
  'MAX_CODE_AUDIT_SIBLING_LEADS',
  'PROVIDER_STALL_TURN_MS',
  'REINVESTIGATION_CAP',
  'RETRYABLE_CHAIN_STEP_STATUSES',
  'ReinvestigationGuard',
  'RunOrchestrationStateStore',
  'STRANDED_READY_STOP_REASONS',
  'TERMINAL_CHAIN_STEP_STATUSES',
  'circuitBreakAction',
  'classifyWorkerErrorToStepStatus',
  'collectAllPages',
  'compactText',
  'computeDynamicStepBudget',
  'computeMultiTrialFanout',
  'confirmedCategoryFamily',
  'countConsecutiveDrySteps',
  'createRunOrchestrationState',
  'dedupePromotableCodeAuditFacts',
  'deferredCodeAuditSuspectPool',
  'derivedResult',
  'detectQuarantinedOrigins',
  'deterministicFloorMaxWallClockMs',
  'deterministicFloorWallClockShare',
  'diminishingReturnsDryThreshold',
  'dispatchableReadySteps',
  'emptyDispatchFunnel',
  'evaluateDispatchStop',
  'hardChainStepsCeiling',
  'hasAuthenticatedPersonaForOrigin',
  'isDetLeadDispatchStep',
  'isLiveNon401HttpStatus',
  'isPromotableCodeAuditFact',
  'isStepOriginUnavailable',
  'isTerminalChainStepStatus',
  'multiTrialSurplusSlots',
  'normalizeDispatchStopReason',
  'openChainHoldForRun',
  'parseEnvPhaseBConcurrencyOverride',
  'percentile',
  'permanentlyBlockedStepIds',
  'planDeferredCodeAuditSuspects',
  'planMultiTrialExpansion',
  'reconcileUnavailableOriginSteps',
  'resolvePhaseRequestBudgets',
  'secretGenerationFingerprint',
  'structuredCoverageKey',
  'structuredCoverageRouteMethodKey',
  'summarizeTurnLatencies',
  'templatesMentionedInText',
] as const

/** Sub-module helpers the facade consumes internally but never re-exports. */
const FACADE_PRIVATE_HELPERS = [
  'extractPrefixedRunId',
  'inferServiceScopeFromSuspect',
  'inferSinkKindFromFactText',
  'makeBackedMap',
  'makeBackedSet',
  'sinkCategoryAndSkills',
] as const

describe('exec-dispatch facade split', () => {
  test('facade runtime export surface is unchanged', () => {
    assert.deepEqual(Object.keys(facade).sort(), [...FACADE_RUNTIME_EXPORTS].sort())
  })

  test('types module carries no runtime bindings', () => {
    assert.deepEqual(Object.keys(types), [])
  })

  test('every re-exported value is the sub-module binding itself', () => {
    const subModules: Array<[string, Record<string, unknown>]> = [
      ['plan', plan],
      ['helpers', helpers],
      ['runner', runner],
    ]
    const owners = new Map<string, string>()
    for (const [name, mod] of subModules) {
      for (const key of Object.keys(mod)) {
        assert.equal(
          owners.has(key),
          false,
          `${key} is defined in both ${owners.get(key)} and ${name}`,
        )
        owners.set(key, name)
        if ((FACADE_PRIVATE_HELPERS as readonly string[]).includes(key)) {
          assert.equal(key in facade, false, `${key} must stay private to the facade`)
          continue
        }
        assert.equal(
          (facade as Record<string, unknown>)[key],
          mod[key],
          `${name}.${key} re-export identity`,
        )
      }
    }
    for (const key of FACADE_PRIVATE_HELPERS)
      assert.ok(owners.has(key), `${key} must live in a sub-module`)
  })

  test('persona origin allowlist: malformed schemed entries never grant, exact origins do', () => {
    const personas = [
      { handle: 'p', originAllowlist: ['https://', 'https://app.example.test:8443'] },
    ]
    assert.equal(
      facade.hasAuthenticatedPersonaForOrigin('https://app.example.test:8443', personas),
      true,
    )
    assert.equal(
      facade.hasAuthenticatedPersonaForOrigin('https://app.example.test', personas),
      false,
    )
    assert.equal(
      facade.hasAuthenticatedPersonaForOrigin('https://other.example.test', [
        { originAllowlist: ['https://'] },
      ]),
      false,
    )
  })

  test('RunOrchestrationStateStore projections still drive the split state primitives', () => {
    const store = new facade.RunOrchestrationStateStore()
    const lab = store.setView('startedLabRun')
    lab.add('run-a')
    assert.equal(store.get('run-a')?.startedLabRun, true)
    const seeded = store.prefixedSetView('tierAStepKeys', ':')
    seeded.add('run-a:k1')
    seeded.add('run-b:k2')
    assert.deepEqual([...seeded].sort(), ['run-a:k1', 'run-b:k2'])
    const dry = store.mapView('dryStreakObserved')
    dry.set('run-b', 3)
    assert.deepEqual([...dry.entries()], [['run-b', 3]])
    assert.equal(store.disposeRun('run-a'), true)
    assert.equal(seeded.has('run-a:k1'), false)
    assert.ok(facade.createRunOrchestrationState('run-c').tierAStepKeys instanceof Set)
  })
})
