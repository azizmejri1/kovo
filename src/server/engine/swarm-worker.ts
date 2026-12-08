/**
 * C17 "Discoverer Proves Hot" swarm worker loop (Move 5, seams C17-E11 / C17-E12).
 *
 * One worker = one hot conversation: the same context goes from multi-file source reading to a live
 * sandbox script to `verify_finding`, never handing a discovery to a cold verifier. The loop:
 *
 *   - keeps full `{ text, toolCalls }` assistant memory (tool calls are serialized next to the prose);
 *   - meters its context with ONE closed-loop `ContextCompactor` (provider-reported usage calibrates the gauge): the
 *     history is strictly append-only below the high-water mark (every turn reuses the whole previous prompt as a
 *     KV-cached prefix) and folds in one stride to the low-water mark, or on a `context_overflow` (emergency fold +
 *     retry of the same turn);
 *   - sees the T=0 Architecture Map + route catalog in its stable system prompt, the run-wide Turn-1
 *     Action/World Briefing (Server Actions, tRPC, GraphQL mounts, tenant headers, role premises) at the
 *     head of its kickoff, and the live
 *     `SwarmBlackboard` digest as a trailing (never memorized) message each turn;
 *   - handles the host swarm tools itself (`spawn_worker` — non-blocking, `claim_work`, `repo_search`,
 *     `record_recipe`, `complete`) and delegates every other tool to the injected executor;
 *   - relays (never decides) kernel verdicts: an executor outcome carrying `confirmedFinding` is recorded
 *     on the blackboard, which fans it out to Sibling-Sweep spawning (C17-E12);
 *   - emits exactly one durable `Option7TurnRecord` per served or failed turn, so
 *     `turnsUsed > 0 => durableTranscriptTurns > 0` holds for every swarm worker.
 */
import { OPTION7_BRANCH_STALL_TURNS } from '../run-safety-budgets.ts'
import {
  resolveCompactionTokens,
  resolvePromptPrefixChars,
  resolveToolOutputMaxBytes,
} from '../core/budgets/run-safety-budgets-llm.ts'
import { DEFAULT_PROVIDER } from '../../domain.ts'
import { resolveProviderRuntimePolicy, type ContextBudget } from '../provider-runtime-policy.ts'
import {
  createContextCompactor,
  workerCompactorSeams,
  type ContextTurnUsage,
  type LosslessAnchorLedger,
} from './context-compactor.ts'
import {
  classifyContinuationOutcome,
  continuationSkipResult,
  CONTINUATION_OUTCOME_RECORDED_EVENT,
  CONTINUATION_PAIR_SKIPPED_EVENT,
  scanContinuationLedgerFor,
  type ScanContinuationLedger,
} from './scan-continuation-ledger.ts'
import { fitPagedToolResult, resolveToolResultBytes } from './source-tools.ts'
import type { ContextMessage } from './context-fork.ts'
import { repoBashPromptRule } from './repo-bash.ts'
import { toolPromptRules } from './tools/index.ts'
import {
  failedTurnEntry,
  toTurnEntry,
  unwoundCallEntry,
  type Option7TurnEntry,
  type Option7TurnRecord,
} from './live-transcript-writer.ts'
import { buildUnitSinkDossier, type UnitSinkDossier } from './app-knowledge-unit-dossier.ts'
import {
  queryAppKnowledgeIndex,
  renderKnowledgeMatches,
  type AppKnowledgeIndex,
  type AppKnowledgeKind,
} from './app-knowledge-index.ts'
import {
  isHypothesisUnitModule,
  isProtocolUnitModule,
  SWARM_BLUEPRINT_UNIT_PREFIX,
  swarmErrorText,
  type SwarmBlackboard,
  type SwarmConfirmedFinding,
  type SwarmObservation,
} from './swarm-blackboard.ts'
import { VERIFY_FINDING_PROMPT_RULE } from './tools/verify-finding.ts'
import {
  createUnverifiedAnomalyGuard,
  type GuardPersona,
  type UnverifiedAnomalyGuard,
} from './swarm-unverified-guard.ts'
import { splitTextOnlyTurn, SWARM_IDLE_TURN_NUDGE } from './swarm-text-only-turn.ts'
import { createVerifyNonProgressTracker } from './swarm-verify-non-progress.ts'
import type { TurnLeaseYieldReason, WorkClassLease } from './swarm-turn-leases.ts'
import {
  createWorkerLeaseGate,
  workerLeaseKickoffLine,
  type WorkerLeaseTurnGate,
} from './swarm-worker-lease.ts'
import {
  EXPRESSION_EVAL_HYPOTHESIS_KICKOFF_RULE,
  isExpressionEvalHypothesisUnit,
  isMissingAuthHypothesisUnit,
  isQueryInjectionHypothesisUnit,
  MISSING_AUTH_HYPOTHESIS_KICKOFF_RULE,
  QUERY_INJECTION_HYPOTHESIS_KICKOFF_RULE,
  renderModuleFocusLeads,
} from './swarm-module-signals.ts'
import {
  blueprintRefutationSeed,
  hunterRefutationEvidence,
  launchBlueprintRepair,
  renderTurn0RepairKickoff,
  settleBlueprintSummary,
  type BlueprintRefutationEvidence,
  type BlueprintTurn0Diagnostic,
  type BlueprintTurn0Unit,
} from './swarm-blueprint-settlement.ts'

export { renderModuleFocusLeads, swarmModuleSignals } from './swarm-module-signals.ts'
export { swarmProtocolClusters } from './swarm-protocol-clusters.ts'

export type SwarmWorkerRole = 'scout' | 'hunter' | 'sibling_sweep'

export interface SwarmWorkerFocus {
  readonly origin: string
  readonly module: string
  readonly claimKey?: string
  /** `bp/*` blueprint unit: its endpoint's route module (selects the compiled sink dossier). */
  readonly routeModule?: string
  /** `bp/*` unit: structured Turn-0 recipe failure receipt (launches a repair hunter). */
  readonly turn0Diagnostic?: BlueprintTurn0Diagnostic
}

/** Hunter focus of a claimed work unit (forwards a `bp/*` unit's route module + Turn-0 receipt to its hunter). */
export const swarmUnitFocus = (unit: BlueprintTurn0Unit, claimKey: string): SwarmWorkerFocus => ({
  origin: unit.origin,
  module: unit.module,
  claimKey,
  ...(unit.routeModule ? { routeModule: unit.routeModule } : {}),
  ...(unit.turn0Diagnostic ? { turn0Diagnostic: unit.turn0Diagnostic } : {}),
})

export interface SwarmWorkerSpec {
  readonly workerId: string
  readonly role: SwarmWorkerRole
  readonly brief: string
  readonly focus?: SwarmWorkerFocus
  /** Hard turn ceiling of the loop (the finite lease's `maxTurns`, or an explicit override; runaway-backstop clamped). */
  readonly maxTurns: number
  /** C29 finite work-class turn lease (coordinator-stamped): renewal, verify breaker and wind-down preemption. */
  readonly lease?: WorkClassLease
  /** Launched before the swarm wound down: receives the active-hunter wind-down preemption signal. */
  readonly windDownPreemptible?: boolean
  readonly parentId?: string
}

export interface SwarmWorkerAction {
  readonly tool: string
  readonly callId?: string
  readonly [arg: string]: unknown
}

export interface SwarmWorkerTurnRequest {
  readonly workerId: string
  readonly role: SwarmWorkerRole
  readonly turn: number
  readonly system: string
  readonly messages: readonly ContextMessage[]
  readonly signal?: AbortSignal
}

/** Why the driver served no turn: a run stop (budget / deadline / abort), or a request-scoped (stage) abort. */
export type TurnTerminationReason = 'budget_exhausted' | 'timed_out' | 'aborted' | 'request_aborted'

export interface SwarmWorkerTurnResult {
  readonly actions: readonly SwarmWorkerAction[]
  readonly text?: string
  readonly thinking?: string
  /** Set when the driver served no turn because the run (or this request) stopped: deadline / abort / budget. */
  readonly terminated?: TurnTerminationReason
  /** Provider-reported usage of the served request (calibrates the worker's `ContextCompactor`). */
  readonly usage?: ContextTurnUsage
}

export type SwarmWorkerTurnDriver = (req: SwarmWorkerTurnRequest) => Promise<SwarmWorkerTurnResult>

/** Structured executor outcome; host-attested facts ride beside the model-visible `result`. */
export interface SwarmToolOutcome {
  readonly result: string
  readonly confirmedFinding?: Omit<SwarmConfirmedFinding, 'workerId'>
  readonly attestedTenantIds?: readonly string[]
  readonly observations?: readonly SwarmObservation[]
}

export type SwarmToolExecutor = (
  workerId: string,
  action: SwarmWorkerAction,
) => Promise<string | SwarmToolOutcome>

export interface SwarmSpawnRequest {
  readonly role: SwarmWorkerRole
  readonly brief: string
  readonly focus?: SwarmWorkerFocus
  readonly parentId: string
}

export interface SwarmSpawnResult {
  readonly accepted: boolean
  readonly workerId?: string
  readonly reason?: string
}

export interface SwarmWorkerHost {
  readonly blackboard: SwarmBlackboard
  readonly knowledge: AppKnowledgeIndex
  readonly routeCatalog: string
  /** Optional persona / origin / capability header injected into the shared KV prefix. */
  readonly environmentContext?: string
  /** Structured persona roles (run principals) for the verify-before-complete guard; handles are never parsed. */
  readonly personas?: readonly GuardPersona[]
  /** Optional seam-event observer (e.g. C22 `swarm.compactor.turns_metered`). */
  readonly onSeamEvent?: (kind: string, detail: Readonly<Record<string, unknown>>) => void
  /** Per-tool-result size observer (run token telemetry `topToolResultDrivers`); tool name + serialized result. */
  readonly onToolResult?: (tool: string, result: string) => void
  /** MUST return synchronously (enqueue only); the spawning worker never waits on its child. */
  spawnWorker(req: SwarmSpawnRequest): SwarmSpawnResult
  isOriginQuarantined(origin: string): boolean
  /** True once the run's shared LLM-turn budget is spent (the worker stops before its next turn). */
  turnBudgetExhausted(): boolean
  /** Run-elapsed fraction for the lease wind-down preemption (`hunterWindDownFraction`); `null` without run budgets. */
  runWindDownFraction?(): number | null
  /** B3: run-stop errors (budget / abort / deadline) unwind the turn instead of being folded into `TOOL_FAILED`. */
  isRunStop?(err: unknown): boolean
  readonly signal?: AbortSignal
}

export type SwarmWorkerStopReason =
  | 'complete'
  | 'max_turns'
  | 'aborted'
  | 'stalled'
  | 'driver_error'
  | 'quarantined'
  | 'turn_budget'
  /** The turn driver terminated the turn (run deadline / abort / budget): the whole swarm stops. */
  | 'terminated'
  /** Preempted by the run wind-down after its wrap-up turn (finite lease `wind_down` yield). */
  | 'wind_down'

export interface SwarmWorkerSummary {
  readonly workerId: string
  readonly role: SwarmWorkerRole
  readonly turnsUsed: number
  readonly actionsExecuted: number
  readonly confirmedFindings: number
  readonly spawned: number
  readonly stopReason: SwarmWorkerStopReason
  /** Set iff `stopReason === 'terminated'`: the driver's concrete reason (the coordinator stops on run stops only). */
  readonly terminationReason?: TurnTerminationReason
  /** Set when the finite work-class lease ended the worker (exhausted, verify breaker, or wind-down). */
  readonly leaseYield?: TurnLeaseYieldReason
  /** `bp/*` hunter: the first genuine target-behavior denial (Turn-0 receipt or hunter verify); settles `refuted`. */
  readonly blueprintRefutation?: BlueprintRefutationEvidence
}

/**
 * Per-run LLM context budget shared by every worker conversation and tool executor, resolved ONCE from the pool's
 * `ProviderRuntimePolicy.contextBudget` (pool-minimum window, so failover never overflows the smallest candidate).
 */
export interface SwarmContextBudget {
  readonly effectiveContextWindow: number
  readonly maxOutputTokens: number
  /** `ContextCompactor` high-water mark (whole prompt tokens). */
  readonly compactTriggerTokens: number
  /** `ContextCompactor` low-water mark a fold drives the prompt down to. */
  readonly compactTargetTokens: number
  /** Per-tool-result serialized byte budget (`read_source` / `grep_source` / `repo_bash` / `code_graph` / `repo_search`). */
  readonly toolResultBytes: number
  /** Frozen prefix (architecture map + Turn-1 briefing) char budget. */
  readonly promptPrefixChars: number
}

/** Resolve the swarm context budget from one policy context budget (env overrides clamp inside the LLM budgets). */
export function resolveSwarmContextBudget(
  budget: Pick<ContextBudget, 'effectiveContextWindow' | 'maxOutputTokens'>,
): SwarmContextBudget {
  const window = budget.effectiveContextWindow
  const compaction = resolveCompactionTokens(window, budget.maxOutputTokens)
  return Object.freeze({
    effectiveContextWindow: window,
    maxOutputTokens: budget.maxOutputTokens,
    compactTriggerTokens: compaction.compactTrigger,
    compactTargetTokens: compaction.compactTarget,
    toolResultBytes: resolveToolOutputMaxBytes(window),
    promptPrefixChars: resolvePromptPrefixChars(window),
  })
}

/** Budget for callers without a resolved pool (tests / embedders): the built-in default provider profile. */
export const defaultSwarmContextBudget = (): SwarmContextBudget =>
  resolveSwarmContextBudget(
    resolveProviderRuntimePolicy({ model: DEFAULT_PROVIDER.model }).contextBudget,
  )

const TURN_USAGE = new WeakMap<readonly object[], ContextTurnUsage>()

/** Driver -> worker channel: the provider-reported usage of the request that produced `actions`. */
export function attachTurnUsage<T extends readonly object[]>(
  actions: T,
  usage: ContextTurnUsage,
): T {
  if (usage.actualInputTokens > 0) TURN_USAGE.set(actions, usage)
  return actions
}

export const turnUsageOf = (actions: readonly object[]): ContextTurnUsage | undefined =>
  TURN_USAGE.get(actions)

/** A turn the provider rejected because the prompt exceeded the model window (`ProviderFailureError.kind`). */
const isContextOverflow = (err: unknown): boolean =>
  typeof err === 'object' && err !== null && (err as { kind?: unknown }).kind === 'context_overflow'

const str = (v: unknown): string | undefined => (typeof v === 'string' && v.trim() ? v : undefined)
const ok = (data: Record<string, unknown>): string => JSON.stringify({ ok: true, ...data })
const fail = (error: string, detail?: string): string =>
  JSON.stringify({ ok: false, error, ...(detail ? { detail } : {}) })

/** Shared (run-wide, byte-identical) prefix first so every worker reuses one KV-cached prefix. */
function renderSystemPrompt(host: SwarmWorkerHost): string {
  return [
    'You are an autonomous worker in a defensive security QA verification swarm.',
    'Discover and verify BOTH AuthZ (IDOR/BOLA, BFLA, cross-tenant isolation, RBAC) AND Non-AuthZ (SSTI, SQLi, SSRF, XSS, CMDi, CSRF, Race Condition, Mass Assignment, Prototype Pollution, JWT/OAuth, blind timing) in this SAME hot conversation.',
    'Sharp primitives: read_source (800L/48KB), grep_source (regex:true), repo_bash, code_graph, repo_search (AppKnowledgeIndex),',
    '  run_sandbox_script (pooled --network none TS REPL returning scriptRunId + verbatim hostExchangeIds),',
    '  http_send, inspect_exchange, race_burst, mint_canary, check_canary, browser_verify, verify_finding.',
    repoBashPromptRule(),
    ...toolPromptRules(),
    'Swarm tools: spawn_worker {role,brief,origin,module} (async non-blocking), claim_work {origin,module}, record_recipe {entity,origin,method,pathTemplate,producedIdField}, complete {reason}.',
    'Never complete() with an unverified anomaly: every observed cross-tenant read/write, missing role check, mass-assigned field, or cross-origin state change goes to verify_finding first (exchangeIds or scriptRunId).',
    'Credentialed CORS / open-redirect leaks, post-logout token reuse and double-spend windows also go to verify_finding as a Mode D ctx.prove.* script.',
    VERIFY_FINDING_PROMPT_RULE,
    host.environmentContext ?? '',
    host.knowledge.architectureMap,
    `Route catalog:\n${host.routeCatalog}`,
  ]
    .filter(Boolean)
    .join('\n')
}

export interface SwarmHunterPrompt {
  readonly kickoff: ContextMessage
  /** Sink dossier injected for the worker's unit (`null` when the worker has no focus). */
  readonly dossier: UnitSinkDossier | null
}

/**
 * Immutable per-worker kickoff user message (messages[1] — built once per worker, never mutated across turns). The
 * run-wide Turn-1 Action/World Briefing leads it, so the byte-identical shared prefix extends through the briefing for
 * EVERY worker before the per-worker header diverges (provider prefix-cache friendly). A focused worker then gets its
 * unit's full sink dossier (`buildUnitSinkDossier`): every route-bound hypothesis bound to its `hyp/*` group,
 * `proto/*` transport, or route module.
 */
export function buildSwarmHunterPrompt(
  spec: SwarmWorkerSpec,
  knowledge: AppKnowledgeIndex,
): SwarmHunterPrompt {
  const focus = spec.focus ? `Focus: ${spec.focus.module} on ${spec.focus.origin}.` : ''
  const hypothesisUnit = spec.focus !== undefined && isHypothesisUnitModule(spec.focus.module)
  const protocolUnit = spec.focus !== undefined && isProtocolUnitModule(spec.focus.module)
  const blueprintUnit = spec.focus?.module.startsWith(SWARM_BLUEPRINT_UNIT_PREFIX) === true
  const leadModule = blueprintUnit ? spec.focus?.routeModule : spec.focus?.module
  const leads =
    spec.focus && leadModule && !hypothesisUnit && !protocolUnit
      ? renderModuleFocusLeads(knowledge, { origin: spec.focus.origin, module: leadModule })
      : ''
  const dossier = spec.focus ? buildUnitSinkDossier(knowledge, spec.focus) : null
  const rule = hypothesisUnit
    ? isMissingAuthHypothesisUnit(spec.focus!.module)
      ? MISSING_AUTH_HYPOTHESIS_KICKOFF_RULE
      : isExpressionEvalHypothesisUnit(spec.focus!.module)
        ? EXPRESSION_EVAL_HYPOTHESIS_KICKOFF_RULE
        : isQueryInjectionHypothesisUnit(spec.focus!.module)
          ? QUERY_INJECTION_HYPOTHESIS_KICKOFF_RULE
          : HYPOTHESIS_UNIT_KICKOFF_RULE
    : protocolUnit
      ? PROTOCOL_UNIT_KICKOFF_RULE
      : spec.focus
        ? FOCUS_VERIFY_BEFORE_COMPLETE_RULE
        : ''
  const header = `--- Worker ${spec.workerId} (${spec.role}) ---`
  return {
    kickoff: {
      role: 'user',
      content: [
        knowledge.turnOneBriefing,
        header,
        focus,
        leads,
        dossier?.text,
        renderTurn0RepairKickoff(spec.focus),
        rule,
        spec.brief,
        workerLeaseKickoffLine(spec.lease, spec.brief),
      ]
        .filter(Boolean)
        .join('\n'),
    },
    dossier,
  }
}

/** Focused hunters verify every observed anomaly in their module before giving the unit back. */
const FOCUS_VERIFY_BEFORE_COMPLETE_RULE =
  'Work this module before complete(): exercise its mutations and by-id reads across personas. Whenever you observe a ' +
  'cross-tenant read/write, a missing role check, a mass-assigned field, or a cross-origin state change, call ' +
  'verify_finding IMMEDIATELY citing the exact recorded exchangeIds (victim setup first, attacker probe last), or ' +
  'record victim setup + attacker probe + readback in ONE run_sandbox_script and pass its scriptRunId. Call ' +
  'complete() only after every such observation has a verify_finding verdict.'

/** Tier-0 `hyp/*` units: confirm each dossier hypothesis in source, prove it live, verify before complete. */
const HYPOTHESIS_UNIT_KICKOFF_RULE =
  'Sink-hypothesis unit (white-box): the dossier above lists route-bound hypotheses the host compiled from source. For ' +
  'each one, read its entrypoint and sink with read_source / grep_source to confirm the missing check, then build a ' +
  '3-request run_sandbox_script proof (victim setup, attacker probe, readback) against the live origin. The moment you ' +
  'observe ANY live anomaly, call verify_finding IMMEDIATELY with its scriptRunId (or the exact exchangeIds); on ' +
  'reject, follow its nextHint and retry. NEVER call complete() after observing a live anomaly without a ' +
  'verify_finding attempt.'

/** Tier-1 `proto/*` units: enumerate the transport's operations through the REPL catalog and exercise each mutation. */
const PROTOCOL_UNIT_KICKOFF_RULE =
  'Protocol cluster unit: list this transport with ctx.actions() in run_sandbox_script, then call its mutations ' +
  '(ctx.nextAction / ctx.trpc / ctx.gql / ctx.http) as each persona, swapping object ids from ctx.ids(). Whenever you ' +
  'observe a cross-tenant read/write, a missing role check, or a mass-assigned field, call verify_finding IMMEDIATELY ' +
  'with the scriptRunId. Call complete() only after every such observation has a verify_finding verdict.'

interface LoopState {
  spawned: number
  confirmed: number
  completed: boolean
  /** Verify-before-complete guard: rejects the first `complete()` that leaves an observed anomaly unverified. */
  readonly guard: UnverifiedAnomalyGuard
  /** Per-unit `verify_finding` non-progress budget (pivot directive, then exhausted pairs answered unexecuted). */
  readonly nonProgress: ReturnType<typeof createVerifyNonProgressTracker>
  /** `SwarmContextBudget.toolResultBytes`: the host-served `repo_search` result budget. */
  readonly toolResultBytes: number
  /** Pinned compactor anchors (resolves a verify call's cited handles to its operation key). */
  readonly anchors: LosslessAnchorLedger
  /** Run continuation ledger: exhausted `(operationKey, oracle)` pairs are answered without executing. */
  readonly continuation: ScanContinuationLedger
  readonly seam: (kind: string, detail: Readonly<Record<string, unknown>>) => void
  /** `bp/*` unit only (`undefined` elsewhere): first genuine target-behavior denial; `null` until one is recorded. */
  refutation: BlueprintRefutationEvidence | null | undefined
}

const VERIFY_FINDING_TOOL = 'verify_finding'

/** Pre-dispatch: a verify pair an earlier pass proved exhausted is refused without executing (`null` = execute). */
function continuationPrecheck(action: SwarmWorkerAction, state: LoopState): string | null {
  if (action.tool !== VERIFY_FINDING_TOOL) return null
  const { tool: _t, callId: _c, ...args } = action
  const operationKey = state.anchors.opKeyOf(args)
  const oracle = str(action.oracle)?.toLowerCase() ?? 'auto'
  if (!state.continuation.shouldSkip(operationKey, oracle)) return null
  state.seam(CONTINUATION_PAIR_SKIPPED_EVENT, { operationKey, oracle })
  return continuationSkipResult(operationKey, oracle)
}

/**
 * Post-dispatch: persist the verify outcome class of `(operationKey, oracle)`. Takes the non-progress-annotated result
 * (its `nonProgress` stop block is what marks the pair `exhausted_structural`), never the raw kernel verdict.
 */
function recordContinuationOutcome(
  action: SwarmWorkerAction,
  result: string,
  state: LoopState,
): void {
  if (action.tool !== VERIFY_FINDING_TOOL) return
  const classified = classifyContinuationOutcome(result)
  if (!classified) return
  const { tool: _t, callId: _c, ...args } = action
  const parsed = JSON.parse(result) as Record<string, unknown>
  const operationKey = state.anchors.opKeyOf(args, parsed)
  const oracle = str(action.oracle)?.toLowerCase() ?? 'auto'
  const res = state.continuation.record({ operationKey, oracle, outcome: classified.outcome })
  state.seam(CONTINUATION_OUTCOME_RECORDED_EVENT, {
    operationKey,
    oracle,
    outcome: res.outcome,
    reasonCode: classified.reasonCode,
    stored: res.stored,
    upgraded: res.upgraded,
  })
}

function handleHostTool(
  spec: SwarmWorkerSpec,
  host: SwarmWorkerHost,
  action: SwarmWorkerAction,
  state: LoopState,
): string | null {
  switch (action.tool) {
    case 'spawn_worker': {
      const role = action.role === 'sibling_sweep' ? 'sibling_sweep' : 'hunter'
      const brief = str(action.brief)
      if (!brief) return fail('INVALID_ARGS', 'spawn_worker needs a brief')
      const origin = str(action.origin),
        module = str(action.module)
      const focus = origin && module ? { origin, module } : undefined
      const res = host.spawnWorker({ role, brief, focus, parentId: spec.workerId })
      if (res.accepted) state.spawned += 1
      return res.accepted
        ? ok({ workerId: res.workerId, queued: true })
        : fail('SPAWN_REJECTED', res.reason)
    }
    case 'claim_work': {
      const origin = str(action.origin),
        module = str(action.module)
      if (!origin || !module) return fail('INVALID_ARGS', 'claim_work needs origin and module')
      if (host.isOriginQuarantined(origin)) return fail('HOST_QUARANTINED', origin)
      const claim = host.blackboard.tryClaim({ origin, module, workerId: spec.workerId })
      return claim ? ok({ claimed: claim.key }) : fail('ALREADY_CLAIMED', `${origin}::${module}`)
    }
    case 'repo_search': {
      const kinds = Array.isArray(action.kinds)
        ? (action.kinds.filter(k => typeof k === 'string') as AppKnowledgeKind[])
        : undefined
      const query = {
        text: str(action.text),
        kinds,
        origin: str(action.origin),
        method: str(action.method),
        pathPrefix: str(action.pathPrefix),
        file: str(action.file),
        limit: typeof action.limit === 'number' ? action.limit : undefined,
      }
      const matches = queryAppKnowledgeIndex(host.knowledge, query)
      // Byte-fit to the run's tool-result budget; held-back matches are counted (`total` / `truncated`), never silent.
      return JSON.stringify(
        fitPagedToolResult(matches, state.toolResultBytes, (shown, meta) => ({
          ...(JSON.parse(renderKnowledgeMatches(shown)) as Record<string, unknown>),
          ...(meta ? { ...meta, total: matches.length } : {}),
        })).result,
      )
    }
    case 'record_recipe': {
      const [entity, origin, method, pathTemplate] = [
        action.entity,
        action.origin,
        action.method,
        action.pathTemplate,
      ].map(str)
      if (!entity || !origin || !method || !pathTemplate)
        return fail('INVALID_ARGS', 'record_recipe needs entity, origin, method, pathTemplate')
      const producedIdField = str(action.producedIdField)
      const recipe = {
        entity,
        origin,
        method,
        pathTemplate,
        discoveredBy: spec.workerId,
        ...(producedIdField ? { producedIdField } : {}),
      }
      return ok({ recorded: host.blackboard.recordRecipe(recipe) })
    }
    case 'complete': {
      const nudge = state.guard.checkComplete()
      if (nudge !== null) return nudge
      state.completed = true
      return ok({ completed: true })
    }
    default:
      return state.nonProgress.precheck(action)
  }
}

async function executeAction(
  spec: SwarmWorkerSpec,
  host: SwarmWorkerHost,
  executeTool: SwarmToolExecutor,
  action: SwarmWorkerAction,
  state: LoopState,
): Promise<string> {
  const hosted = handleHostTool(spec, host, action, state) ?? continuationPrecheck(action, state)
  if (hosted !== null) return hosted
  let outcome: string | SwarmToolOutcome
  try {
    outcome = await executeTool(spec.workerId, action)
  } catch (err) {
    if (host.isRunStop?.(err)) throw err
    return fail('TOOL_FAILED', swarmErrorText(err))
  }
  const raw = typeof outcome === 'string' ? outcome : outcome.result
  if (state.refutation === null) state.refutation = hunterRefutationEvidence(action.tool, raw)
  state.guard.observe(action, raw)
  const result = state.nonProgress.observe(action, raw)
  recordContinuationOutcome(action, result, state)
  if (typeof outcome === 'string') return result
  for (const id of outcome.attestedTenantIds ?? []) host.blackboard.attestTenant(id)
  for (const o of outcome.observations ?? []) host.blackboard.ingestObservation(o)
  if (outcome.confirmedFinding) {
    const finding = { ...outcome.confirmedFinding, workerId: spec.workerId }
    if (host.blackboard.recordConfirmedFinding(finding)) state.confirmed += 1
  }
  return result
}

export interface RunSwarmWorkerOptions {
  readonly spec: SwarmWorkerSpec
  readonly driver: SwarmWorkerTurnDriver
  readonly executeTool: SwarmToolExecutor
  readonly host: SwarmWorkerHost
  readonly onTurn: (record: Option7TurnRecord) => void
  /** Model-driver outcome per turn (`ok: false` = failed, e.g. every profile failed); the coordinator fails the run
   * when no driver call succeeded all run. */
  readonly onDriverOutcome?: (
    outcome: { readonly ok: true } | { readonly ok: false; readonly err: unknown },
  ) => void
  /** Per-run context budget (default: the built-in provider profile's budget). */
  readonly contextBudget?: SwarmContextBudget
  readonly stallTurns?: number
}

/**
 * Run one worker to completion. Driver failures end the loop with a durable record; a run stop (or host fault)
 * unwinding mid-turn rethrows only after the turn is flushed with every unexecuted call as `TURN_UNWOUND` (B3).
 */
export async function runSwarmWorkerLoop(opts: RunSwarmWorkerOptions): Promise<SwarmWorkerSummary> {
  const { spec, host } = opts
  const budget = opts.contextBudget ?? defaultSwarmContextBudget()
  const seam = (kind: string, detail: Readonly<Record<string, unknown>>): void =>
    host.onSeamEvent?.(kind, { workerId: spec.workerId, ...detail })
  const compactor = createContextCompactor({
    triggerTokens: budget.compactTriggerTokens,
    targetTokens: budget.compactTargetTokens,
    ...workerCompactorSeams(seam, 'swarm.compactor'),
  })
  let calibratedTurns = 0
  const system = renderSystemPrompt(host)
  const { kickoff, dossier } = buildSwarmHunterPrompt(spec, host.knowledge)
  if (dossier && dossier.listed > 0) {
    host.onSeamEvent?.('swarm.hunter.dossier_ops_injected', {
      workerId: spec.workerId,
      module: spec.focus?.module ?? null,
      hypotheses: dossier.listed,
      total: dossier.total,
      truncated: dossier.truncated,
      coLocated: dossier.coLocatedListed,
      coLocatedTruncated: dossier.coLocatedTruncated,
      coLocatedFamilies: dossier.coLocatedFamilies,
      chars: dossier.text.length,
    })
  }
  const stallLimit = Math.max(1, opts.stallTurns ?? OPTION7_BRANCH_STALL_TURNS)
  const preempt = spec.windDownPreemptible === true
  const lease = spec.lease
    ? createWorkerLeaseGate({
        lease: spec.lease,
        windDownFraction: () => (preempt ? (host.runWindDownFraction?.() ?? null) : null),
        seam,
      })
    : null
  const state: LoopState = {
    spawned: 0,
    confirmed: 0,
    completed: false,
    guard: createUnverifiedAnomalyGuard(host.knowledge.surface.rolePremises, host.personas),
    nonProgress: createVerifyNonProgressTracker(seam, undefined, lease?.noteVerdict),
    toolResultBytes: resolveToolResultBytes(budget.toolResultBytes, budget.toolResultBytes),
    anchors: compactor.anchors(),
    continuation: scanContinuationLedgerFor(host.blackboard),
    seam,
    refutation: blueprintRefutationSeed(spec.focus),
  }
  const maxTurns = launchBlueprintRepair(spec.focus, spec.maxTurns, seam)
  let turnsUsed = 0,
    actionsExecuted = 0,
    idle = 0,
    callSeq = 0
  const nextCallId = (): string => `${spec.workerId}_${++callSeq}`
  const summary = (
    stopReason: SwarmWorkerStopReason,
    terminationReason?: TurnTerminationReason,
    leaseYield?: TurnLeaseYieldReason,
  ): SwarmWorkerSummary =>
    settleBlueprintSummary(
      {
        workerId: spec.workerId,
        role: spec.role,
        turnsUsed,
        actionsExecuted,
        confirmedFindings: state.confirmed,
        spawned: state.spawned,
        stopReason,
        ...(terminationReason !== undefined ? { terminationReason } : {}),
        ...(leaseYield !== undefined ? { leaseYield } : {}),
        ...(state.refutation ? { blueprintRefutation: state.refutation } : {}),
      },
      spec.focus?.module,
      seam,
    )
  const emit = (turn: number, entries: Option7TurnEntry[], text?: string, thinking?: string) => {
    const record = {
      assetId: `swarm:${spec.role}`,
      branchId: spec.workerId,
      turn,
      turnsExecuted: turnsUsed,
      entries,
    }
    try {
      opts.onTurn({
        ...record,
        ...(text?.trim() ? { text } : {}),
        ...(thinking?.trim() ? { thinking } : {}),
      })
    } catch {
      /* transcript observers must never break the worker loop */
    }
  }
  for (let turn = 1; turn <= maxTurns; turn += 1) {
    if (host.signal?.aborted) return summary('aborted')
    if (host.turnBudgetExhausted()) return summary('turn_budget')
    if (spec.focus && host.isOriginQuarantined(spec.focus.origin)) return summary('quarantined')
    const gate: WorkerLeaseTurnGate = lease?.beforeTurn() ?? { stop: false }
    if (gate.stop) return summary(gate.stopReason, undefined, gate.leaseYield)
    const nudge = [idle > 0 ? SWARM_IDLE_TURN_NUDGE : '', gate.notice ?? ''].filter(Boolean)
    const live: ContextMessage = {
      role: 'user',
      content: [`Live blackboard (turn ${turn}):`, host.blackboard.renderDigest(), ...nudge].join(
        '\n',
      ),
    }
    let res: SwarmWorkerTurnResult | undefined
    while (res === undefined) {
      try {
        res = await opts.driver({
          workerId: spec.workerId,
          role: spec.role,
          turn,
          system,
          messages: [kickoff, ...compactor.messages(), live],
          signal: host.signal,
        })
      } catch (err) {
        // Context overflow: fold the oldest turns (one emergency stride) and re-send the SAME turn. Bounded: every
        // fold removes >= 1 verbatim turn and `compactEmergency()` returns false once nothing is foldable.
        if (isContextOverflow(err) && !host.signal?.aborted && compactor.compactEmergency()) {
          seam('swarm.compactor.overflow_recovered', { turn, ...compactor.stats() })
          continue
        }
        turnsUsed += 1
        emit(turn, [failedTurnEntry(`${spec.workerId}_${++callSeq}`, err)])
        if (!host.signal?.aborted) opts.onDriverOutcome?.({ ok: false, err })
        return summary(host.signal?.aborted ? 'aborted' : 'driver_error')
      }
    }
    // A terminated turn was never served: not an idle turn, not a driver success, never a stall.
    if (res.terminated !== undefined) return summary('terminated', res.terminated)
    if (res.usage) {
      compactor.observeTurnUsage(res.usage)
      calibratedTurns += 1
    }
    opts.onDriverOutcome?.({ ok: true })
    turnsUsed += 1
    lease?.noteTurn()
    // A text-only turn (synthetic settle) is idle, never a completion: durable nudge row, zero executed actions.
    const { textOnly, actions, entries } = splitTextOnlyTurn(res.actions, nextCallId)
    // B3: a stop / budget / abort unwinding mid-turn still flushes this durable turn (unexecuted calls recorded)
    let unwound: { readonly err: unknown } | null = null
    try {
      for (const action of actions) {
        if (host.signal?.aborted) throw new Error('Run aborted.')
        const { tool, callId, ...args } = action
        const result = await executeAction(spec, host, opts.executeTool, action, state)
        actionsExecuted += 1
        host.onToolResult?.(tool, result)
        entries.push(toTurnEntry(callId ?? `${spec.workerId}_${++callSeq}`, tool, args, result))
      }
    } catch (err) {
      unwound = { err }
      throw err
    } finally {
      for (let k = entries.length; unwound && k < actions.length; k += 1) {
        const action = actions[k]!
        entries.push(
          unwoundCallEntry(action.callId ?? `${spec.workerId}_${++callSeq}`, action, unwound.err),
        )
      }
      emit(
        turn,
        entries,
        res.text ?? (entries.length ? undefined : '[host] turn returned no tool calls.'),
        res.thinking,
      )
    }
    compactor.push(turn, res.text, entries)
    seam('swarm.compactor.turns_metered', {
      turn,
      closedLoopCalibrated: calibratedTurns,
      triggerTokens: budget.compactTriggerTokens,
      ...compactor.stats(),
    })
    if (state.completed) return summary('complete')
    idle = textOnly || entries.length === 0 ? idle + 1 : 0
    if (idle >= stallLimit) return summary('stalled')
    if (textOnly) seam('swarm.worker.idle_nudge', { turn, idle })
  }
  return summary('max_turns')
}
