/**
 * C30 read-only Code Auditor: Code-Auditor Mission Queue (CAM) mission workers (white-box strategy).
 *
 * When a white-box repository is attached, the auditor runs concurrently with the Flash swarm as an elastic pool of
 * ephemeral mission workers (`code-auditor-cam.ts`: `planCodeAuditorMissions` + `ElasticMissionScheduler`). Each
 * worker gets ONE bounded mission (Tier A trust files, Tier B sinks / authorization + advisory leads, Tier C
 * sub-module cohorts, Tier D live-minted variant sweeps) behind the frozen shared system prefix
 * (`CODE_AUDITOR_MISSION_SYSTEM_PREFIX` + relation lenses), inspects only source (`read_source` / `grep_source` /
 * `read_call_chain` / `repo_search` / `code_graph` — zero HTTP, zero sandbox; independent reads of one turn run
 * concurrently, `runTurnActionsOrdered`), and streams Exploit Blueprints through `emit_blueprint`
 * (`code-auditor-emit.ts`: Gate A + Gate B admission, on-demand Next-Action pairing). Each admitted blueprint is a
 * `bp/*` unit a live hunter proves or refutes with `verify_finding`: blueprints are leads, never findings.
 *
 * A mission ends on `complete()`, an idle stall (`OPTION7_BRANCH_STALL_TURNS`), its turn budget
 * (`CODE_AUDITOR_SCHEDULER_BOUNDS.missionMaxTurns`), the run's shared turn budget, or a driver-surfaced run stop.
 * A first `complete()` below the Coverage Gate (`missionCoverageMet`) is refused once with the unchecked targets.
 * Every served or failed turn reaches the durable transcript sink; a text-only turn keeps its durable row and is
 * answered with a nudge back onto the tools.
 */
import { OPTION7_BRANCH_STALL_TURNS } from '../run-safety-budgets.ts'
import type { CodeAuditorBackendRuntime } from './code-auditor-backend.ts'
import { admitBridgeGuardContracts } from './code-auditor-bridge-mission.ts'
import {
  queryAppKnowledgeIndex,
  renderKnowledgeMatches,
  type AppKnowledgeIndex,
  type AppKnowledgeKind,
} from './app-knowledge-index.ts'
import {
  activeCamRun,
  claimCamRun,
  codeAuditorRuntimeOf,
  missionCoverage,
  renderCamKickoff,
  runCamScheduler,
  type CamMissionRunOutcome,
  type CamRunState,
} from './code-auditor-cam.ts'
import {
  AUTH_STATE_MACHINE_LANE,
  BLUEPRINT_PROOF_PATHS,
  EMIT_BLUEPRINT_TOOL,
  EXPRESSION_EVAL_ORACLE,
  fail,
  ok,
  proofRef,
  serveEmitBlueprint,
  TEMPLATE_EVAL_ORACLE,
  text,
  type EmitMissionScope,
} from './code-auditor-emit.ts'
import { READ_CALL_CHAIN_TOOL } from './code-auditor-callchain-pack.ts'
import {
  CODE_AUDITOR_MISSION_SYSTEM_PREFIX,
  posixRepoPath,
  type CodeAuditorMission,
} from './code-auditor-missions.ts'
import { CODE_AUDITOR_SCHEDULER_BOUNDS, missionCoverageMet } from './code-auditor-scheduler.ts'
import { createContextCompactor, workerCompactorSeams } from './context-compactor.ts'
import type { ContextMessage } from './context-fork.ts'
import {
  failedTurnEntry,
  toTurnEntry,
  unwoundCallEntry,
  type Option7TurnEntry,
  type Option7TurnRecord,
} from './live-transcript-writer.ts'
import { fitPagedToolResult, resolveToolResultBytes } from './source-tools.ts'
import {
  CODE_GRAPH_TOOL,
  COMPLETE_TOOL,
  GREP_SOURCE_TOOL,
  READ_SOURCE_TOOL,
  PARALLEL_SAFE_READ_TOOLS,
  REPO_SEARCH_TOOL,
  runTurnActionsOrdered,
} from './tools/registry.ts'
import { swarmErrorText, type SwarmBlackboard } from './swarm-blackboard.ts'
import type {
  SwarmContextBudget,
  SwarmToolExecutor,
  SwarmWorkerAction,
  SwarmWorkerStopReason,
  SwarmWorkerTurnResult,
  TurnTerminationReason,
} from './swarm-worker.ts'

/** Run capabilities that widen the auditor's read-only surface (`code_graph` only when the run has a code graph). */
export interface CodeAuditorToolGates {
  readonly code_graph: boolean
}

/**
 * THE single Code Auditor tool-surface resolver (read-only source inspection + blueprint streaming + complete).
 * `emit_blueprint` is unconditional: no app type, surface, language or monorepo size can drop it (the auditor's only
 * output channel). `code_graph` joins whenever the white-box run has a code graph.
 */
export function codeAuditorToolNames(gates: CodeAuditorToolGates): readonly string[] {
  return Object.freeze([
    READ_SOURCE_TOOL.name,
    GREP_SOURCE_TOOL.name,
    READ_CALL_CHAIN_TOOL.name,
    REPO_SEARCH_TOOL.name,
    ...(gates.code_graph ? [CODE_GRAPH_TOOL.name] : []),
    EMIT_BLUEPRINT_TOOL.name,
    COMPLETE_TOOL.name,
  ])
}

/** The minimal auditor surface (no code graph); every resolved surface is a superset of it. */
export const CODE_AUDITOR_TOOL_NAMES: readonly string[] = codeAuditorToolNames({
  code_graph: false,
})

/**
 * Fail fast (never a silent tool drop) unless `toolNames` carries every minimal auditor tool (`emit_blueprint` first of
 * all). Provider-schema coverage (`OPTION7_PI_TOOLS`) is a static contract: the seam guard + contract test pin it.
 */
export function assertCodeAuditorToolSurface(toolNames: readonly string[]): readonly string[] {
  const missing = CODE_AUDITOR_TOOL_NAMES.filter(t => !toolNames.includes(t))
  if (missing.length > 0)
    throw new TypeError(
      `Code Auditor tool surface is missing ${missing.join(', ')} (no silent tool drop).`,
    )
  return toolNames
}

/** `a, b and c` / `a, b, or c` prose list of a tool surface (byte-stable per surface). */
const proseList = (names: readonly string[], joiner: string): string =>
  names.length <= 1
    ? names.join('')
    : `${names.slice(0, -1).join(', ')}${joiner}${names[names.length - 1]}`

export const CODE_AUDITOR_ROLE = 'code_auditor'

export interface CodeAuditorTurnRequest {
  readonly workerId: string
  readonly turn: number
  readonly system: string
  readonly messages: readonly ContextMessage[]
  readonly signal?: AbortSignal
  readonly shardOps?: number // mission / shard size: scales the reasoning-pool turn cap
}

/** Routed by the engine to the `reasoning` pool (the live driver falls back to the tactical pool when it is empty). */
export type CodeAuditorTurnDriver = (req: CodeAuditorTurnRequest) => Promise<SwarmWorkerTurnResult>

export interface CodeAuditorHost {
  readonly blackboard: SwarmBlackboard
  readonly knowledge: AppKnowledgeIndex
  /** In-scope origins; a blueprint without an origin binds to the first. */
  readonly origins: readonly string[]
  readonly signal: AbortSignal
  turnBudgetExhausted(): boolean
  isRunStop(err: unknown): boolean
  /** Run wind-down notice once the run's budget share crosses the threshold (the CAM stops leasing missions). */
  windDownNotice?(): string | null
  /** Blueprint units queued for a hunter slot (the CAM stays open for their verdicts' Tier-D sweeps). */
  blueprintsQueued?(): number
  onEvent(kind: string, detail: Readonly<Record<string, unknown>>): void
}

export interface CodeAuditorSummary {
  readonly workerId: string
  readonly turnsUsed: number
  readonly blueprintsEmitted: number
  readonly stopReason: SwarmWorkerStopReason
  readonly terminationReason?: TurnTerminationReason
  /** The audit ended on the run wind-down (no new missions leased after it). */
  readonly woundDown?: true
}

export interface RunCodeAuditorOptions {
  readonly workerId: string
  readonly driver: CodeAuditorTurnDriver
  /** Run source executor; only the delegated read-only source tools ever reach it. */
  readonly executeSource: SwarmToolExecutor
  readonly host: CodeAuditorHost
  readonly onTurn: (record: Option7TurnRecord) => void
  readonly onDriverOutcome: (
    outcome: { readonly ok: true } | { readonly ok: false; readonly err: unknown },
  ) => void
  readonly contextBudget: SwarmContextBudget
  /** The surface `driver` offers (`codeAuditorToolNames`); defaults to the minimal surface. */
  readonly toolNames?: readonly string[]
}

/**
 * Track 2 template / expression evaluation lane: a traced renderer / evaluator sink becomes a `compute_expr` blueprint
 * immediately (the host mints the bounded arithmetic canaries), never a stream of ad-hoc reflection reads.
 */
const templateEvalLane =
  'Template / expression evaluation (compute_expr): when a user-controlled parameter reaches a server-side template ' +
  'renderer, macro or expression evaluator (Velocity, FreeMarker, Twig, Jinja, Pebble, Thymeleaf, SpEL, OGNL, ERB, ' +
  'Handlebars, EJS, or a page / document source the app evaluates as a template), including unauthenticated GET / POST ' +
  'query or path endpoints that render wiki, search, feed or document templates, emit_blueprint right away: vulnClass ' +
  `and oracleId ${TEMPLATE_EVAL_ORACLE} (${EXPRESSION_EVAL_ORACLE} for expression languages), the exact method and ` +
  'route, requestShape naming the parameter and where it travels (query / path / body field), sinkFile + sinkLine ' +
  `at the template or handler line that evaluates it, and proofPath ${proofRef('injection')}. The live hunter ` +
  'verifies it with the host compute_expr bounded arithmetic canary evaluation (2 host-minted challenges + a benign ' +
  'literal control); reading the template or reasoning about reflection is not a verification, so never stop there. ' +
  'Carry every k=v dispatch guard, every listed alternate route and the declared template syntax / dialect of the ' +
  'document header into requestShape / rationale.\n'

/** Byte-stable auditor operating rules (appended to the frozen CAM mission prefix, rendered per tool surface). */
const codeAuditorRules = (toolNames: readonly string[]): string =>
  'You are the read-only Code Auditor of a defensive security QA verification swarm on an authorized white-box app. ' +
  `You never send traffic: your tools are ${proseList(toolNames, ' and ')}.\n` +
  'Audit your mission targets on THREE tracks, interleaved, and finish via complete() once every target is checked.\n' +
  'Track 1 (AuthZ: BOLA / BFLA / missing authentication, CWE-306): open each target router, controller, resolver and ' +
  'server-action file and diff the authentication, tenant-scoping and role middleware across its sibling handlers. A ' +
  'handler that omits a check its siblings enforce is a blueprint: name the sibling guard it lacks in authGap, pass the ' +
  'paired Next-Action id from the mission kickoff as actionId (Server Actions are POST to their page path) or the tRPC ' +
  'procedure / GraphQL field as operation, give the exact JSON request body in requestShape, and set proofPath ' +
  `${proofRef('isolation')} (REST / RPC reads) or ${proofRef('mutation')} (REST / RPC tenant / role writes). A Server ` +
  'Action tenant / role blueprint (reads and destructive writes) passes actionId and may omit proofPath: its hunter ' +
  'runs run_sandbox_script (ctx.nextAction(...) + victim setup + readback) and submits verify_finding({ scriptRunId }), ' +
  'which the host settles by 2x witness replay (tenancy_canary / intra_tenant_rbac_bfla, auto delete mode, JSON-array ' +
  'argument rebinding). A handler that skips the ' +
  `authentication its siblings enforce gets vulnClass missing_authentication with proofPath ${proofRef('isolation')}: ` +
  'authGap names the guarded sibling verb + route, requestShape gives the body and content-type (multipart included). ' +
  "For a form / file-upload handler (sValidator('form', ...), zValidator('form', ...), multer), requestShape names " +
  'multipart/form-data, the exact form field name(s) and the file MIME type, plus an Origin header set to the ' +
  'in-scope origin when CSRF middleware is mounted. ' +
  'GraphQL resolvers: method "POST", endpoint the GraphQL mount path (e.g. /graphql), operation the ' +
  `query / mutation field name, sinkFile + sinkLine at the resolver method, proofPath ${proofRef('mutation')} (writes) ` +
  `or ${proofRef('isolation')} (reads); a confirmed sibling guard omission or weak_or_missing_role_guard hypothesis is ` +
  'already a complete Track 1 blueprint, so emit it immediately rather than proving it statically. ' +
  'Start from the mission targets.\n' +
  'Track 2 (non-AuthZ, high severity): trace user-controlled input (path / query / body / headers / action and RPC ' +
  `arguments) into raw SQL or interpolated ORM where clauses (proofPath ${proofRef('booleanDiff')}, or ` +
  `${proofRef('timingDiff')} when blind), template / macro evaluation (${proofRef('injection')}), outbound URL fetchers ` +
  `(${proofRef('oob')}), and file-path / command sinks (${proofRef('injection')}, or ${proofRef('oob')} when the effect ` +
  'is blind). Emit only when the input reaches the sink with no sanitizer or parameterization on the traced path.\n' +
  templateEvalLane +
  AUTH_STATE_MACHINE_LANE +
  'The moment a trace closes, call emit_blueprint {vulnClass, method, endpoint, sinkFile, sinkLine, authGap, actionId, ' +
  'exportName, page, operation, requestShape, proofPath, oracleId, traceChain, guardChain, helperSymbol, rationale} ' +
  '(actionId for a paired Server Action, exportName + page for a source-only one): live hunters verify it while you ' +
  'keep auditing. Emit highest-risk first; never wait to batch. ' +
  'read_call_chain returns a handler with its guard bodies, callees / callers and sibling guards in one call: prefer ' +
  'it over chains of read_source. Issue independent reads in the same turn (they run concurrently). Keep calling ' +
  'tools every turn: a reply without a tool call is not a completion.\n' +
  `Valid proofPath values: ${BLUEPRINT_PROOF_PATHS.map(proofRef).join(', ')}.`

function renderMissionSystem(host: CodeAuditorHost, toolNames: readonly string[]): string {
  const origins = `In-scope origins: ${host.origins.join(', ') || '(none)'}`
  return [CODE_AUDITOR_MISSION_SYSTEM_PREFIX, codeAuditorRules(toolNames), origins].join('\n')
}

function serveRepoSearch(
  knowledge: AppKnowledgeIndex,
  action: SwarmWorkerAction,
  maxBytes: number,
): string {
  const kinds = Array.isArray(action.kinds)
    ? (action.kinds.filter(k => typeof k === 'string') as AppKnowledgeKind[])
    : undefined
  const matches = queryAppKnowledgeIndex(knowledge, {
    text: text(action.text),
    kinds,
    origin: text(action.origin),
    method: text(action.method),
    pathPrefix: text(action.pathPrefix),
    file: text(action.file),
    limit: typeof action.limit === 'number' ? action.limit : undefined,
  })
  return JSON.stringify(
    fitPagedToolResult(matches, maxBytes, (shown, meta) => ({
      ...(JSON.parse(renderKnowledgeMatches(shown)) as Record<string, unknown>),
      ...(meta ? { ...meta, total: matches.length } : {}),
    })).result,
  )
}

interface MissionLoopState {
  readonly scope: EmitMissionScope
  readonly mission: CodeAuditorMission
  readonly run: CamRunState
  /** Repo files this mission inspected (`read_source` / `read_call_chain` / `repo_search`): its Coverage Gate. */
  readonly reads: Set<string>
  completed: boolean
  prematureCompleteRefused: boolean
  turnsUsed: number
  /** USD this mission's own served turns cost (provider-reported per turn; uncosted / bridge turns add 0). */
  costUsd: number
  readonly toolResultBytes: number
}

/**
 * Record every repo file a read inspected, on the mission and the run-wide Gate A read anchor, and count a
 * `read_call_chain` pack its bounds cut (`packTruncated`) on `swarm.code_auditor.callchain_truncated`.
 */
function recordReads(
  opts: RunCodeAuditorOptions,
  state: MissionLoopState,
  action: SwarmWorkerAction,
  result: string,
): void {
  const files: string[] = []
  const path = text(action.path) ?? text(action.file)
  if (path && (action.tool === READ_SOURCE_TOOL.name || action.tool === REPO_SEARCH_TOOL.name))
    files.push(path)
  if (action.tool === READ_CALL_CHAIN_TOOL.name || action.tool === READ_SOURCE_TOOL.name) {
    try {
      const out = JSON.parse(result) as {
        filesRead?: unknown
        path?: unknown
        totalLines?: unknown
        packTruncated?: unknown
      }
      if (Array.isArray(out.filesRead))
        files.push(...out.filesRead.filter(f => typeof f === 'string'))
      // Gate A bounds a blueprint's `sinkLine` by the line count the auditor's own read reported.
      if (typeof out.path === 'string' && Number.isInteger(out.totalLines))
        state.run.admission.fileLineCounts.set(posixRepoPath(out.path), out.totalLines as number)
      if (out.packTruncated && typeof out.packTruncated === 'object')
        opts.host.onEvent('swarm.code_auditor.callchain_truncated', {
          workerId: opts.workerId,
          ...(out.packTruncated as Record<string, unknown>),
        })
    } catch {
      /* a non-JSON / malformed result carries no read anchors or line counts */
    }
  }
  for (const f of files) {
    state.reads.add(posixRepoPath(f))
    state.run.admission.readFiles.add(posixRepoPath(f))
  }
}

/** Coverage, turns and the mission's OWN LLM spend (the CAM scheduler meters `costUsd` against its USD share). */
const missionOutcome = (state: MissionLoopState): CamMissionRunOutcome => ({
  assignedTargets: state.mission.targets.length,
  checkedTargets: missionCoverage(state.mission, state.reads),
  turnsUsed: state.turnsUsed,
  costUsd: state.costUsd,
})

async function executeMissionAction(
  opts: RunCodeAuditorOptions,
  action: SwarmWorkerAction,
  state: MissionLoopState,
): Promise<string> {
  const { host, workerId } = opts
  if (action.tool === EMIT_BLUEPRINT_TOOL.name)
    return serveEmitBlueprint(host, state.run.admission, state.scope, action)
  if (action.tool === REPO_SEARCH_TOOL.name) {
    const result = serveRepoSearch(host.knowledge, action, state.toolResultBytes)
    recordReads(opts, state, action, result)
    return result
  }
  if (action.tool === COMPLETE_TOOL.name) {
    const outcome = missionOutcome(state)
    if (!missionCoverageMet(outcome) && !state.prematureCompleteRefused) {
      state.prematureCompleteRefused = true
      const unchecked = state.mission.targets.filter(
        t => t.file && !state.reads.has(posixRepoPath(t.file)),
      )
      host.onEvent('swarm.code_auditor.premature_complete_refused', {
        workerId: state.scope.workerId,
        mission: state.mission.id,
        checked: outcome.checkedTargets,
        assigned: outcome.assignedTargets,
      })
      const files = [...new Set(unchecked.map(t => t.file!))]
      return fail('PREMATURE_COMPLETE', `mission targets not checked yet: ${files.join(', ')}`)
    }
    state.completed = true
    return ok({
      completed: true,
      mission: state.mission.id,
      blueprintsEmitted: state.scope.emitted,
    })
  }
  const surface = opts.toolNames ?? CODE_AUDITOR_TOOL_NAMES
  // Registry source reads reach the run's source executor (everything else is host-served or refused).
  if (!PARALLEL_SAFE_READ_TOOLS.has(action.tool) || !surface.includes(action.tool))
    return fail(
      'READ_ONLY_AUDITOR',
      `${action.tool} is not available to the Code Auditor (${surface.join(', ')})`,
    )
  try {
    // The auditor's own id reaches the executor (one audited-file ledger identity across every mission worker).
    const outcome = await opts.executeSource(workerId, action)
    const result = typeof outcome === 'string' ? outcome : outcome.result
    recordReads(opts, state, action, result)
    return result
  } catch (err) {
    if (host.isRunStop(err)) throw err
    return fail('TOOL_FAILED', swarmErrorText(err))
  }
}

/** Host nudge after a text-only (zero tool call) turn (names the offered surface, minus complete). */
const idleTurnNudge = (toolNames: readonly string[]): string =>
  `Continue your mission using ${proseList(
    toolNames.filter(t => t !== COMPLETE_TOOL.name),
    ', or ',
  )}; ` + 'call complete() only after checking every mission target.'

/**
 * The live driver maps a text-only assistant turn to a synthetic `complete` (no provider call id, `summary` only).
 * Model-issued tool calls always carry a provider call id, so this never swallows a real `complete()`.
 */
function isSyntheticSettle(actions: readonly SwarmWorkerAction[]): boolean {
  if (actions.length !== 1) return false
  const { tool, callId, ...args } = actions[0]!
  const keys = Object.keys(args).filter(k => args[k] !== undefined)
  return (
    tool === COMPLETE_TOOL.name &&
    callId === undefined &&
    keys.length === 1 &&
    typeof args.summary === 'string'
  )
}

const isContextOverflow = (err: unknown): boolean =>
  typeof err === 'object' && err !== null && (err as { kind?: unknown }).kind === 'context_overflow'

type MissionEnd =
  | { readonly kind: 'done'; readonly stopReason: SwarmWorkerStopReason }
  | { readonly kind: 'terminated'; readonly reason: TurnTerminationReason }

interface CamTally {
  turnsUsed: number
  blueprintsEmitted: number
  missions: number
  terminated?: TurnTerminationReason
  /** Consecutive driver errors (reset by any served turn): `OPTION7_BRANCH_STALL_TURNS` in a row stop leasing. */
  driverErrors: number
  budgetStop: boolean
  /** The run wind-down ended a mission's flush or stopped leasing new missions. */
  woundDown: boolean
  runStop?: { readonly err: unknown }
}

const readSucceeded = (result: string | undefined): boolean => {
  try {
    return (JSON.parse(result ?? '') as { ok?: unknown }).ok === true
  } catch {
    return false // a non-JSON read result is no successful read
  }
}

/**
 * A `cli_bridge` frontier mission: ONE read-only CLI session whose JSON output replays as one ordered host turn
 * (`read_source` sink anchors, then `emit_blueprint` through the shared Gate A + Gate B admission). `null` => the
 * bridge fell back (telemetry emitted) and the caller runs the mission on the primary driver.
 */
async function serveBridgeMission(
  opts: RunCodeAuditorOptions,
  state: MissionLoopState,
  backend: CodeAuditorBackendRuntime,
  kickoff: string,
  record: (turn: number, entries: Option7TurnEntry[]) => void,
  tally: CamTally,
): Promise<MissionEnd | null> {
  const { host } = opts
  const { mission, run, scope } = state
  const out = await backend.runBridgeMission!({
    mission,
    kickoff,
    origins: host.origins,
    signal: host.signal,
    ...(run.runtime.deadlineAt !== undefined ? { deadlineAt: run.runtime.deadlineAt } : {}),
  })
  if (host.signal.aborted) return { kind: 'done', stopReason: 'aborted' }
  if (!out.ok) {
    backend.fallback(mission.id, out.reason)
    return null
  }
  state.turnsUsed += 1
  const results: string[] = []
  let unwound: { readonly err: unknown } | null = null
  try {
    await runTurnActionsOrdered(out.actions, a => executeMissionAction(opts, a, state), results)
  } catch (err) {
    unwound = { err }
  }
  record(
    1,
    out.actions.map((action, k) => {
      const { tool, callId: _c, ...args } = action
      const id = `${scope.workerId}_bridge_${k + 1}`
      const result = results[k]
      return result !== undefined
        ? toTurnEntry(id, tool, args, result)
        : unwoundCallEntry(id, action, unwound?.err)
    }),
  )
  if (unwound) {
    tally.runStop ??= unwound
    return { kind: 'done', stopReason: 'aborted' }
  }
  // The CLI audited the mission targets in its read-only sandbox (mission coverage; Gate A anchors stay host reads).
  for (const t of mission.targets) if (t.file) state.reads.add(posixRepoPath(t.file))
  // A bridge guard contract is admitted only on a mission file or a file the host just read successfully.
  const anchored = new Set(mission.files.map(posixRepoPath))
  out.actions.forEach((a, k) => {
    if (a.tool === READ_SOURCE_TOOL.name && typeof a.path === 'string' && readSucceeded(results[k]))
      anchored.add(posixRepoPath(a.path))
  })
  const contracts = admitBridgeGuardContracts(run.guardContracts, out.guardContracts, f =>
    anchored.has(f),
  )
  host.onEvent('swarm.code_auditor.bridge_mission_served', {
    workerId: scope.workerId,
    mission: mission.id,
    actions: out.actions.length,
    blueprintsEmitted: scope.emitted,
    guardContracts: contracts,
    guardContractsOffered: out.guardContracts.length,
    truncatedBlueprints: out.truncated,
  })
  state.completed = true
  return { kind: 'done', stopReason: 'complete' }
}

/** Run one CAM mission worker until it completes, stalls, exhausts its turn budget, or the run stops it. */
async function runCodeAuditorMission(
  opts: RunCodeAuditorOptions,
  run: CamRunState,
  mission: CodeAuditorMission,
  attempt: number,
  tally: CamTally,
): Promise<CamMissionRunOutcome> {
  const { host, contextBudget: budget } = opts
  const workerId = `${opts.workerId}:m${++tally.missions}`
  const backend = run.runtime.backend
  const lane = backend?.laneFor(mission.tier) ?? 'primary'
  // A frontier `profile` mission falls back to the primary driver (once) on a frontier driver error.
  let fallbackDriver: CodeAuditorTurnDriver | undefined = run.runtime.driver ?? opts.driver
  let driver = fallbackDriver
  if (lane === 'frontier' && backend?.frontierDriver) driver = backend.frontierDriver
  else fallbackDriver = undefined
  const compactor = createContextCompactor({
    triggerTokens: budget.compactTriggerTokens,
    targetTokens: budget.compactTargetTokens,
    ...workerCompactorSeams(
      (k, d) => host.onEvent(k, { workerId, ...d }),
      'swarm.code_auditor.compactor',
    ),
  })
  const toolNames = opts.toolNames ?? CODE_AUDITOR_TOOL_NAMES
  const idleNudge = idleTurnNudge(toolNames)
  const system = renderMissionSystem(host, toolNames)
  const kick = renderCamKickoff(run, mission, host.knowledge)
  host.onEvent('swarm.code_auditor.mission_started', {
    workerId,
    mission: mission.id,
    tier: mission.tier,
    lane,
    attempt,
    targets: mission.targets.length,
    kickoffBytes: kick.bytes,
    kickoffOmitted: kick.omitted,
    actionsOmitted: kick.actionsOmitted,
  })
  const kickoff: ContextMessage = {
    role: 'user',
    content: [kick.kickoff, `--- Worker ${workerId} (${CODE_AUDITOR_ROLE}) ---`].join('\n'),
  }
  const state: MissionLoopState = {
    scope: { workerId, tier: mission.tier, emitted: 0 },
    mission,
    run,
    reads: new Set<string>(),
    completed: false,
    prematureCompleteRefused: false,
    turnsUsed: 0,
    costUsd: 0,
    toolResultBytes: resolveToolResultBytes(budget.toolResultBytes, budget.toolResultBytes),
  }
  let idle = 0,
    callSeq = 0,
    nudge: string | null = null,
    flushFrom: number | null = null
  const record = (turn: number, entries: Option7TurnEntry[], res?: SwarmWorkerTurnResult): void => {
    try {
      opts.onTurn({
        assetId: `swarm:${CODE_AUDITOR_ROLE}`,
        branchId: workerId,
        turn,
        turnsExecuted: state.turnsUsed,
        entries,
        ...(res?.text?.trim() ? { text: res.text } : {}),
        ...(res?.thinking?.trim() ? { thinking: res.thinking } : {}),
      })
    } catch {
      /* transcript observers must never break the auditor loop */
    }
  }
  const end = await (async (): Promise<MissionEnd> => {
    if (lane === 'frontier' && backend?.runBridgeMission) {
      const served = await serveBridgeMission(opts, state, backend, kick.kickoff, record, tally)
      if (served) return served
    }
    for (let turn = 1; ; turn += 1) {
      if (host.signal.aborted) return { kind: 'done', stopReason: 'aborted' }
      if (host.turnBudgetExhausted()) return { kind: 'done', stopReason: 'turn_budget' }
      if (turn > CODE_AUDITOR_SCHEDULER_BOUNDS.missionMaxTurns)
        return { kind: 'done', stopReason: 'max_turns' }
      // Wind-down flush: each wind-down turn must stream a new blueprint; the first one that does not ends the mission.
      const windDown = host.windDownNotice?.() ?? null
      if (windDown !== null && flushFrom !== null && state.scope.emitted === flushFrom) {
        host.onEvent('swarm.code_auditor.wound_down', {
          workerId,
          turn,
          emitted: state.scope.emitted,
        })
        tally.woundDown = true
        return { kind: 'done', stopReason: 'complete' }
      }
      if (windDown !== null) flushFrom = state.scope.emitted
      const live: ContextMessage = {
        role: 'user',
        content: [
          `Mission turn ${turn}: ${state.scope.emitted} blueprint(s) streamed; ` +
            `${missionCoverage(mission, state.reads)}/${mission.targets.length} target(s) checked.`,
          windDown,
          nudge,
          host.blackboard.renderDigest(),
        ]
          .filter(Boolean)
          .join('\n'),
      }
      let res: SwarmWorkerTurnResult | undefined
      while (res === undefined) {
        try {
          res = await driver({
            workerId,
            turn,
            system,
            messages: [kickoff, ...compactor.messages(), live],
            signal: host.signal,
            shardOps: mission.targets.length,
          })
        } catch (err) {
          if (isContextOverflow(err) && !host.signal.aborted && compactor.compactEmergency())
            continue
          state.turnsUsed += 1
          record(turn, [failedTurnEntry(`${workerId}_${++callSeq}`, err)])
          if (host.signal.aborted) return { kind: 'done', stopReason: 'aborted' }
          if (fallbackDriver && !host.isRunStop(err)) {
            backend?.fallback(mission.id, 'frontier_driver_error')
            ;[driver, fallbackDriver] = [fallbackDriver, undefined]
            continue
          }
          opts.onDriverOutcome({ ok: false, err })
          tally.driverErrors += 1
          return { kind: 'done', stopReason: 'driver_error' }
        }
      }
      if (res.terminated !== undefined) return { kind: 'terminated', reason: res.terminated }
      if (res.usage) compactor.observeTurnUsage(res.usage)
      const turnCost = res.usage?.costUsd ?? 0
      if (Number.isFinite(turnCost) && turnCost > 0) state.costUsd += turnCost
      opts.onDriverOutcome({ ok: true })
      tally.driverErrors = 0
      state.turnsUsed += 1
      const entries: Option7TurnEntry[] = []
      // A text-only turn keeps its durable row (turnsUsed => durable transcript) but is answered with the nudge.
      const textOnly = isSyntheticSettle(res.actions)
      const actions = textOnly ? [] : res.actions
      if (textOnly) {
        const { tool, callId: _c, ...args } = res.actions[0]!
        entries.push(
          toTurnEntry(`${workerId}_${++callSeq}`, tool, args, fail('TEXT_ONLY_TURN', idleNudge)),
        )
      }
      const results: string[] = []
      let unwound: { readonly err: unknown } | null = null
      try {
        if (host.signal.aborted && actions.length > 0) throw new Error('Run aborted.')
        await runTurnActionsOrdered(actions, a => executeMissionAction(opts, a, state), results)
      } catch (err) {
        unwound = { err }
      } finally {
        actions.forEach((action, k) => {
          const { tool, callId, ...args } = action
          const id = callId ?? `${workerId}_${++callSeq}`
          const result = results[k]
          entries.push(
            result !== undefined
              ? toTurnEntry(id, tool, args, result)
              : unwoundCallEntry(id, action, unwound?.err),
          )
        })
        record(turn, entries, res)
      }
      // A run stop unwinds the whole CAM run (the coordinator stops the swarm); the mission ends here.
      if (unwound) {
        tally.runStop ??= unwound
        return { kind: 'done', stopReason: 'aborted' }
      }
      compactor.push(turn, res.text, entries)
      if (state.completed) return { kind: 'done', stopReason: 'complete' }
      idle = textOnly || entries.length === 0 ? idle + 1 : 0
      if (idle >= OPTION7_BRANCH_STALL_TURNS) return { kind: 'done', stopReason: 'stalled' }
      nudge = idle > 0 ? idleNudge : null
      if (idle > 0) host.onEvent('swarm.code_auditor.idle_nudge', { workerId, turn, idle })
    }
  })()
  tally.turnsUsed += state.turnsUsed
  tally.blueprintsEmitted += state.scope.emitted
  if (end.kind === 'terminated') tally.terminated ??= end.reason
  if (end.kind === 'done' && end.stopReason === 'turn_budget') tally.budgetStop = true
  host.onEvent('swarm.code_auditor.mission_finished', {
    workerId,
    mission: mission.id,
    stopReason: end.kind === 'done' ? end.stopReason : 'terminated',
    turnsUsed: state.turnsUsed,
    blueprintsEmitted: state.scope.emitted,
    checked: missionCoverage(mission, state.reads),
  })
  return missionOutcome(state)
}

/**
 * Run the run's Code Auditor: THE single CAM path (mission planning, elastic leasing, Tier-D variant sweeps). A second
 * launch on the same blackboard joins the in-flight CAM run (reporting zero turns of its own) instead of re-auditing.
 */
export async function runCodeAuditorLoop(opts: RunCodeAuditorOptions): Promise<CodeAuditorSummary> {
  const { host, workerId } = opts
  const inflight = activeCamRun(host.blackboard)
  if (inflight) {
    host.onEvent('swarm.code_auditor.cam_joined', { workerId })
    // A run stop the owning launch rethrows reaches this launch too (same outcome on both paths, never erased).
    const joined = (await inflight) as CodeAuditorSummary
    const { stopReason, terminationReason } = joined
    const base = { workerId, turnsUsed: 0, blueprintsEmitted: 0, stopReason }
    return terminationReason !== undefined ? { ...base, terminationReason } : base
  }
  return claimCamRun(host.blackboard, runCam(opts))
}

async function runCam(opts: RunCodeAuditorOptions): Promise<CodeAuditorSummary> {
  const { host, workerId } = opts
  const tally: CamTally = {
    ...{ turnsUsed: 0, blueprintsEmitted: 0, missions: 0, driverErrors: 0 },
    ...{ budgetStop: false, woundDown: false },
  }
  const shouldStop = (): boolean => {
    if (tally.terminated !== undefined || tally.runStop || host.turnBudgetExhausted()) return true
    if (tally.driverErrors >= OPTION7_BRANCH_STALL_TURNS) return true
    tally.woundDown ||= (host.windDownNotice?.() ?? null) !== null
    return tally.woundDown
  }
  const result = await runCamScheduler({
    knowledge: host.knowledge,
    blackboard: host.blackboard,
    signal: host.signal,
    runtime: codeAuditorRuntimeOf(host.knowledge),
    shouldStop,
    blueprintsQueued: () => host.blueprintsQueued?.() ?? 0,
    runMission: (run, mission, attempt) =>
      runCodeAuditorMission(opts, run, mission, attempt, tally),
    onEvent: (kind, detail) => host.onEvent(kind, { workerId, ...detail }),
  })
  if (tally.runStop) throw tally.runStop.err
  const base = { workerId, turnsUsed: tally.turnsUsed, blueprintsEmitted: tally.blueprintsEmitted }
  host.onEvent('swarm.code_auditor.missions_finished', {
    ...base,
    missions: result.missions,
    completed: result.completed.length,
    incomplete: result.incomplete.length,
    maxConcurrent: result.maxConcurrent,
    spentUsd: result.spentUsd,
    stoppedBy: result.stoppedBy ?? null,
  })
  if (tally.terminated !== undefined)
    return { ...base, stopReason: 'terminated', terminationReason: tally.terminated }
  if (host.signal.aborted) return { ...base, stopReason: 'aborted' }
  if (tally.budgetStop) return { ...base, stopReason: 'turn_budget' }
  if (tally.driverErrors >= OPTION7_BRANCH_STALL_TURNS)
    return { ...base, stopReason: 'driver_error' }
  return {
    ...base,
    stopReason: 'complete',
    ...(tally.woundDown ? { woundDown: true as const } : {}),
  }
}
