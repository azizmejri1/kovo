/**
 * C25 streaming read-only Code Auditor (white-box strategy flip).
 *
 * When a white-box repository is attached, ONE Code Auditor conversation runs concurrently with the Flash swarm. It
 * only inspects source (`read_source` / `grep_source` / `repo_search` — zero HTTP, zero sandbox) and streams
 * prioritized Exploit Blueprints through `emit_blueprint`: each validated blueprint is enqueued on the
 * `SwarmBlackboard` as a `bp/*` work unit that idle hunters claim ahead of planned crawl modules, so Blueprint #1 is
 * verified live while the auditor keeps auditing #2..N. Blueprints are leads, never findings: confirmation stays with
 * `verify_finding` and the kernel.
 *
 * No turn cap: the loop ends on `complete()`, an idle stall (`OPTION7_BRANCH_STALL_TURNS` turns without a tool
 * call), the run's shared workload-scaled turn budget, or a driver-surfaced run stop (abort / deadline / USD budget).
 * Every served or failed turn reaches the durable transcript sink. A text-only turn (the live driver's synthetic
 * `complete` settle) is an idle turn, never a completion: it keeps its durable row, is answered with a nudge back onto
 * the tools, and only the idle stall ends it. A first `complete()` with zero blueprints and no repo sweep (or no read of any
 * host sink hypothesis) is refused once with a reminder; every `AUDITOR_DRY_STREAK_NUDGE_TURNS` turns without a new
 * blueprint the host injects an emission checkpoint naming unread seeds (`code-auditor-nudges.ts`).
 * After blueprints stream, untouched live-bound sink families are named on every live turn and refuse one `complete()`.
 *
 * Two audit tracks run interleaved: Track 1 diffs auth / tenant / role middleware across sibling handlers (AuthZ,
 * BOLA / BFLA, CWE-306) and Track 2 traces user input into SQL / template / outbound-fetch / file / command sinks. The
 * kickoff carries a compact entrypoint index built from the host-known protocol surface (paired Server Action export
 * -> Next-Action id, tRPC / GraphQL operations, unpremised role / guard / missing-authentication anomalies, mutating
 * static HTTP routes, lead-targeted first; `code-auditor-entrypoint-lanes.ts`), absent when the surface is empty.
 * `emit_blueprint` validates `actionId` against that pairing and `proofPath` against the staged `ctx.prove.*` SDK.
 */
import type { Tool } from '@earendil-works/pi-ai'
import { num, obj, opt, str as strSchema } from '@earendil-works/pi-schema'
import { OPTION7_BRANCH_STALL_TURNS } from '../run-safety-budgets.ts'
import { isMissingAuthClass } from '../verify/compiler/missing-auth-hints.ts'
import { NON_AUTHZ_ORACLE_FAMILY } from '../verify/compiler/non-authz-trace-verify.ts'
import {
  NON_AUTHZ_PROVE_SDK_METHODS,
  UNIVERSAL_PROVE_SDK_METHODS,
} from '../verify/script/plain-reproducer-shim.ts'
import {
  queryAppKnowledgeIndex,
  renderKnowledgeMatches,
  type AppKnowledgeIndex,
  type AppKnowledgeKind,
} from './app-knowledge-index.ts'
import { pseudoModuleEndpointHint } from './blueprint-endpoint-guard.ts'
import { entrypointIndexLanes } from './code-auditor-entrypoint-lanes.ts'
import {
  AUTH_STATE_MACHINE_LANE,
  coLocatedHypothesesForBlueprint,
  dryStreakNudge,
  emittedSinkFamiliesForBlueprint,
  emittedTargetsOf,
  FAMILY_COVERAGE_NUDGE_EVENT,
  familyCoverageReminder,
  foldEndpointQuery,
  isDryStreakCheckpoint,
  recordAuditorReadFile,
  recordEmittedTargets,
  unauditedFamilyRefusal,
  unauditedHypothesisTargets,
  type EmittedFamilyTargets,
} from './code-auditor-nudges.ts'
import { createContextCompactor, workerCompactorSeams } from './context-compactor.ts'
import type { ContextMessage } from './context-fork.ts'
import {
  failedTurnEntry,
  toTurnEntry,
  unwoundCallEntry,
  type Option7TurnEntry,
  type Option7TurnRecord,
} from './live-transcript-writer.ts'
import {
  allocatePromptBudget,
  PROMPT_BUDGET_ALLOCATED_EVENT,
  promptLineChars,
} from './prompt-budget.ts'
import { fitPagedToolResult, resolveToolResultBytes } from './source-tools.ts'
import {
  CODE_GRAPH_TOOL,
  COMPLETE_TOOL,
  GREP_SOURCE_TOOL,
  READ_SOURCE_TOOL,
  REPO_SEARCH_TOOL,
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

/**
 * Bind an auditor-facing oracle id to the runtime oracle table: it must route to the host `compute_expr` custody family
 * (fail fast at load, so guidance can never name an oracle the verifier does not settle).
 */
function computeExprOracle(id: string): string {
  if (NON_AUTHZ_ORACLE_FAMILY[id] !== 'compute_expr')
    throw new Error(`code auditor guidance names ${id}, which is not a compute_expr oracle`)
  return id
}
const TEMPLATE_EVAL_ORACLE = computeExprOracle('ssti')
const EXPRESSION_EVAL_ORACLE = computeExprOracle('code_eval')

export const EMIT_BLUEPRINT_TOOL = {
  name: 'emit_blueprint' as const,
  description:
    'Code Auditor only: stream one Exploit Blueprint (a source-traced sink reachable from a live entrypoint) onto the ' +
    'shared SwarmBlackboard. A live hunter claims it immediately and proves or refutes it with verify_finding; keep ' +
    'auditing and emit the next one. Highest-risk first. Deduped by (method, endpoint, vulnClass, sinkFile). ' +
    'actionId must be a paired Next-Action id from the entrypoint index; operation names a tRPC procedure or GraphQL ' +
    'field; proofPath names the ctx.prove.* method that verifies it. Template / expression evaluation (user input ' +
    `reaching a template renderer, macro or expression evaluator): vulnClass and oracleId ${TEMPLATE_EVAL_ORACLE} ` +
    `(${EXPRESSION_EVAL_ORACLE} for expression languages), proofPath ctx.prove.injection (host compute_expr bounded ` +
    'arithmetic canary evaluation), requestShape naming the exact parameter and where it travels.',
  parameters: obj({
    vulnClass: strSchema(),
    method: strSchema(),
    endpoint: strSchema(),
    sinkFile: strSchema(),
    sinkLine: opt(num()),
    origin: opt(strSchema()),
    authGap: opt(strSchema()),
    actionId: opt(strSchema()),
    operation: opt(strSchema()),
    requestShape: opt(strSchema()),
    proofPath: opt(strSchema()),
    oracleId: opt(strSchema()),
    rationale: opt(strSchema()),
  }),
} satisfies Tool

/** Run capabilities that widen the auditor's read-only surface (`code_graph` only when the run has a code graph). */
export interface CodeAuditorToolGates {
  readonly code_graph: boolean
}

/**
 * THE single Code Auditor tool-surface resolver (read-only source inspection + blueprint streaming + complete).
 * `emit_blueprint` is unconditional: no app type, surface, language, monorepo size or sink-index truncation can drop
 * it (the auditor's only output channel). `code_graph` joins whenever the white-box run has a code graph.
 */
export function codeAuditorToolNames(gates: CodeAuditorToolGates): readonly string[] {
  return Object.freeze([
    READ_SOURCE_TOOL.name,
    GREP_SOURCE_TOOL.name,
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

/** Registry tools the auditor delegates to the run's source executor (everything else is host-served or refused). */
const delegatedToSourceExecutor = (tool: string): boolean =>
  tool === READ_SOURCE_TOOL.name || tool === GREP_SOURCE_TOOL.name || tool === CODE_GRAPH_TOOL.name

/** `a, b and c` / `a, b, or c` prose list of a tool surface (byte-stable per surface). */
const proseList = (names: readonly string[], joiner: string): string =>
  names.length <= 1
    ? names.join('')
    : `${names.slice(0, -1).join(', ')}${joiner}${names[names.length - 1]}`

export const CODE_AUDITOR_BLUEPRINTS_EMITTED = 'swarm.code_auditor.blueprints_emitted'
export const CODE_AUDITOR_ROLE = 'code_auditor'

export interface CodeAuditorTurnRequest {
  readonly workerId: string
  readonly turn: number
  readonly system: string
  readonly messages: readonly ContextMessage[]
  readonly signal?: AbortSignal
  readonly shardOps?: number // shard size (`SwarmAuditorShard.ops`): scales the reasoning-pool turn cap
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
  /** Run wind-down notice (flush pending blueprints, then hand off) once the run's budget share crosses the threshold. */
  windDownNotice?(): string | null
  onEvent(kind: string, detail: Readonly<Record<string, unknown>>): void
}

export interface CodeAuditorSummary {
  readonly workerId: string
  readonly turnsUsed: number
  readonly blueprintsEmitted: number
  readonly stopReason: SwarmWorkerStopReason
  readonly terminationReason?: TurnTerminationReason
  /** The audit ended on the run wind-down flush (a wind-down turn emitted no new blueprint). */
  readonly woundDown?: true
}

export interface RunCodeAuditorOptions {
  readonly workerId: string
  readonly driver: CodeAuditorTurnDriver
  /** Run source executor; only `read_source` / `grep_source` ever reach it. */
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

const text = (v: unknown): string | undefined =>
  typeof v === 'string' && v.trim() ? v.trim() : undefined
const ok = (data: Record<string, unknown>): string => JSON.stringify({ ok: true, ...data })
const fail = (error: string, detail: string): string => JSON.stringify({ ok: false, error, detail })

/** Staged `ctx.prove.*` SDK methods a blueprint may name as its verification path (AuthZ universal + non-AuthZ). */
const BLUEPRINT_PROOF_PATHS: readonly string[] = Object.freeze([
  ...UNIVERSAL_PROVE_SDK_METHODS,
  ...NON_AUTHZ_PROVE_SDK_METHODS,
])
const proofRef = (method: string): string => `ctx.prove.${method}`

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

/** Byte-stable auditor operating rules (one prose block in the shared system prefix, rendered per tool surface). */
const codeAuditorRules = (toolNames: readonly string[]): string =>
  'You are the read-only Code Auditor of a defensive security QA verification swarm on an authorized white-box app. ' +
  `You never send traffic: your tools are ${proseList(toolNames, ' and ')}.\n` +
  'Audit THREE tracks, interleaved, until all are exhausted (there is no fixed turn count; finish only via complete()).\n' +
  'Track 1 (AuthZ: BOLA / BFLA / missing authentication, CWE-306): open each router, controller, resolver and ' +
  'server-action file and diff the authentication, tenant-scoping and role middleware across its sibling handlers. A ' +
  'handler that omits a check its siblings enforce is a blueprint: name the sibling guard it lacks in authGap, pass the ' +
  'paired Next-Action id from the entrypoint index as actionId (Server Actions are POST to their page path) or the tRPC ' +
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
  'Start from the unpremised anomalies and sink hypotheses in the index.\n' +
  'Track 2 (non-AuthZ, high severity): trace user-controlled input (path / query / body / headers / action and RPC ' +
  `arguments) into raw SQL or interpolated ORM where clauses (proofPath ${proofRef('booleanDiff')}, or ` +
  `${proofRef('timingDiff')} when blind), template / macro evaluation (${proofRef('injection')}), outbound URL fetchers ` +
  `(${proofRef('oob')}), and file-path / command sinks (${proofRef('injection')}, or ${proofRef('oob')} when the effect ` +
  'is blind). Emit only when the input reaches the sink with no sanitizer or parameterization on the traced path.\n' +
  templateEvalLane +
  AUTH_STATE_MACHINE_LANE +
  'The moment a trace closes, call emit_blueprint {vulnClass, method, endpoint, sinkFile, sinkLine, authGap, actionId, ' +
  'operation, requestShape, proofPath, oracleId, rationale}: live hunters verify it while you keep auditing. Emit ' +
  'highest-risk first; never wait to batch. Call complete() once every track is exhausted.\n' +
  'The entrypoint index and Phase-0 leads are only a starting list, never the whole audit. Always run open-ended ' +
  'repo_search / grep_source sweeps beyond them: (a) Server Actions, RPC routers, GraphQL resolvers and REST ' +
  'controllers whose tenant or role guard is missing compared to sibling handlers; (b) non-AuthZ sinks (SQL ' +
  'interpolation, template / macro / expression eval, outbound URL fetch, file / path). Keep calling tools every ' +
  'turn: a reply without a tool call is not a completion.\n' +
  `Valid proofPath values: ${BLUEPRINT_PROOF_PATHS.map(proofRef).join(', ')}.`

function renderAuditorSystem(host: CodeAuditorHost, toolNames: readonly string[]): string {
  const origins = `In-scope origins: ${host.origins.join(', ') || '(none)'}`
  return [codeAuditorRules(toolNames), origins, host.knowledge.architectureMap]
    .filter(Boolean)
    .join('\n')
}

const ENTRYPOINT_INDEX_TITLE =
  '# Code Auditor entrypoint index (pass actionId / operation verbatim in emit_blueprint)'

/**
 * Compact entrypoint index for the auditor kickoff, bounded by the run's frozen-prefix char budget through the shared
 * prompt allocator (trimmed rows are counted and stay reachable via repo_search). Empty when the surface has no rows.
 */
function renderEntrypointIndex(host: CodeAuditorHost, maxChars: number): string {
  const lanes = entrypointIndexLanes(host.knowledge)
  if (lanes.every(l => l.items.length === 0)) return ''
  const body = allocatePromptBudget(
    Math.max(0, maxChars - promptLineChars(ENTRYPOINT_INDEX_TITLE)),
    lanes.filter(l => l.items.length > 0),
    {
      surface: 'code_auditor_entrypoint_index',
      cost: promptLineChars,
      onAllocated: event => host.onEvent(PROMPT_BUDGET_ALLOCATED_EVENT, { ...event }),
    },
  ).text
  return body ? `${ENTRYPOINT_INDEX_TITLE}\n${body}` : ''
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

/** Default suggestion for a paired Server Action AuthZ blueprint with no proofPath (host 2x witness replay). */
const SERVER_ACTION_WITNESS_SUGGESTION =
  'tenancy_canary / intra_tenant_rbac_bfla witness replay via run_sandbox_script ctx.nextAction + ' +
  'verify_finding({ scriptRunId })'

/**
 * Bind the optional entrypoint fields: `actionId` must be a paired live Next-Action id (exact case restored from the
 * surface), `proofPath` a staged `ctx.prove.*` method. Both fold into the blueprint's request shape / oracle text so the
 * hunter's brief carries the exact header, operation, and verification path.
 */
function resolveEntrypointPairing(
  host: CodeAuditorHost,
  action: SwarmWorkerAction,
  vulnClass: string,
): { readonly requestShape?: string; readonly oracleId?: string } | { readonly error: string } {
  const rawId = text(action.actionId)?.toLowerCase()
  const paired = rawId
    ? host.knowledge.surface.serverActions.find(
        a => a.actionId && a.actionId.toLowerCase() === rawId,
      )
    : undefined
  if (rawId && !paired)
    return {
      error: fail(
        'UNKNOWN_ACTION_ID',
        'actionId must be a paired Next-Action id from the entrypoint index; for a source-only export omit actionId ' +
          'and name the export in requestShape',
      ),
    }
  const rawProof = text(action.proofPath)?.replace(/^(ctx\.)?prove\./, '')
  if (rawProof !== undefined && !BLUEPRINT_PROOF_PATHS.includes(rawProof))
    return {
      error: fail(
        'INVALID_ARGS',
        `proofPath must be one of: ${BLUEPRINT_PROOF_PATHS.map(proofRef).join(', ')}`,
      ),
    }
  const operation = text(action.operation)
  const requestShape = [
    paired ? `header Next-Action: ${paired.actionId}` : '',
    operation ? `operation ${operation}` : '',
    text(action.requestShape) ?? '',
  ]
    .filter(Boolean)
    .join('; ')
  const oracle = text(action.oracleId)
  const proof = rawProof !== undefined ? proofRef(rawProof) : undefined
  // A paired Server Action AuthZ blueprint without a proof path defaults to the host witness replay (never forced
  // onto ctx.prove.mutation); CWE-306 keeps its own Mode D recipe in the brief.
  const witness =
    paired && !oracle && !proof && !isMissingAuthClass(vulnClass)
      ? SERVER_ACTION_WITNESS_SUGGESTION
      : undefined
  const oracleId = oracle && proof ? `${oracle} via ${proof}` : (oracle ?? proof ?? witness)
  return { ...(requestShape ? { requestShape } : {}), ...(oracleId ? { oracleId } : {}) }
}

/** Validate + enqueue one `emit_blueprint` call (structured error for every malformed / out-of-scope field). */
function serveEmitBlueprint(
  workerId: string,
  host: CodeAuditorHost,
  action: SwarmWorkerAction,
  counter: AuditorLoopState,
): string {
  const vulnClass = text(action.vulnClass)
    ?.toLowerCase()
    .replace(/[^a-z0-9]+/g, '_')
  const method = text(action.method)?.toUpperCase()
  const rawEndpoint = text(action.endpoint)
  const endpoint = foldEndpointQuery(rawEndpoint, undefined).endpoint
  const sinkFile = text(action.sinkFile)
  if (!vulnClass || !method || !/^[A-Z]+$/.test(method) || !endpoint?.startsWith('/') || !sinkFile)
    return fail(
      'INVALID_ARGS',
      'emit_blueprint needs vulnClass, an HTTP method, an endpoint path starting with /, and sinkFile',
    )
  const pseudo = pseudoModuleEndpointHint(endpoint, host.knowledge)
  if (pseudo) {
    host.onEvent('swarm.code_auditor.pseudo_endpoint_refused', { workerId, vulnClass, method })
    return fail('PSEUDO_MODULE_ENDPOINT', pseudo)
  }
  const origin = text(action.origin)?.toLowerCase() ?? host.origins[0]
  if (!origin || !host.origins.includes(origin))
    return fail('OUT_OF_SCOPE', `origin must be one of: ${host.origins.join(', ') || '(none)'}`)
  const pairing = resolveEntrypointPairing(host, action, vulnClass)
  if ('error' in pairing) return pairing.error
  const line = action.sinkLine
  const shape = foldEndpointQuery(rawEndpoint, pairing.requestShape).requestShape
  const optional = {
    ...(typeof line === 'number' && Number.isInteger(line) && line > 0 ? { sinkLine: line } : {}),
    ...(text(action.authGap) ? { authGap: text(action.authGap) } : {}),
    ...(shape ? { requestShape: shape } : {}),
    ...(pairing.oracleId ? { oracleId: pairing.oracleId } : {}),
    ...(text(action.rationale) ? { rationale: text(action.rationale) } : {}),
  }
  const outcome = host.blackboard.enqueueBlueprintUnit({
    vulnClass,
    origin,
    method,
    endpoint,
    sinkFile,
    ...optional,
    emittedBy: workerId,
  })
  if (!outcome.enqueued) {
    if (outcome.reason === 'duplicate') return ok({ enqueued: false, reason: 'duplicate' })
    host.onEvent('swarm.code_auditor.blueprint_ceiling', { workerId, limit: outcome.limit })
    return fail(
      'BLUEPRINT_CEILING',
      `the run's Exploit Blueprint ceiling (${outcome.limit}) is reached; stop emitting and call complete()`,
    )
  }
  const { unit } = outcome
  counter.emitted += 1
  const proofPath = text(action.proofPath)
  const covered = { vulnClass, oracleId: pairing.oracleId, proofPath, endpoint, sinkFile, method }
  const families = emittedSinkFamiliesForBlueprint(host.knowledge, covered)
  for (const f of families) counter.emittedFamilies.add(f)
  recordEmittedTargets(counter, { sinkFile, method, endpoint, families }, host.knowledge)
  const coLocated = coLocatedHypothesesForBlueprint(
    host.knowledge,
    covered,
    emittedTargetsOf(counter),
    families,
  )
  host.onEvent(CODE_AUDITOR_BLUEPRINTS_EMITTED, {
    workerId,
    emitted: counter.emitted,
    vulnClass,
    module: unit.module,
  })
  return ok({
    enqueued: true,
    unit: unit.module,
    emitted: counter.emitted,
    ...(coLocated.items.length > 0 ? { coLocatedHypotheses: coLocated.items } : {}),
    ...(coLocated.overflow > 0 ? { coLocatedOverflow: coLocated.overflow } : {}),
  })
}

interface AuditorLoopState {
  emitted: number
  completed: boolean
  repoSearches: number
  greps: number
  prematureCompleteRefused: boolean
  /** Repo files inspected through `read_source` / `repo_search` (premature-complete + dry-streak seed filter). */
  readonly readFiles: Set<string>
  /** Sink families covered by accepted blueprints / already reported as untouched (per-family coverage steering). */
  readonly emittedFamilies: Set<string>
  readonly surfacedFamilies: Set<string>
  /** Accepted blueprints' sink files / `METHOD /path` routes (residual dispatch-guarded sink coverage). */
  readonly emittedFiles: Set<string>
  readonly emittedRoutes: Set<string>
  /** Family-scoped emitted targets + co-located files read only around another family's emit. */
  readonly emittedByFamily: Map<string, EmittedFamilyTargets>
  readonly pendingSiblingReads: Set<string>
  readonly toolResultBytes: number
}

async function executeAuditorAction(
  opts: RunCodeAuditorOptions,
  action: SwarmWorkerAction,
  state: AuditorLoopState,
): Promise<string> {
  const { host, workerId } = opts
  if (action.tool === EMIT_BLUEPRINT_TOOL.name)
    return serveEmitBlueprint(workerId, host, action, state)
  if (action.tool === READ_SOURCE_TOOL.name || action.tool === REPO_SEARCH_TOOL.name)
    recordAuditorReadFile(state.readFiles, action, state.pendingSiblingReads)
  if (action.tool === REPO_SEARCH_TOOL.name) {
    state.repoSearches += 1
    return serveRepoSearch(host.knowledge, action, state.toolResultBytes)
  }
  if (action.tool === GREP_SOURCE_TOOL.name) state.greps += 1
  if (action.tool === COMPLETE_TOOL.name) {
    const unsearched = state.repoSearches === 0 && state.greps < AUDITOR_SWEEP_FLOOR_GREPS
    const unaudited = unauditedHypothesisTargets(host.knowledge, state.readFiles)
    const zeroEmit = state.emitted === 0 && (unsearched || unaudited.total > 0)
    // After >= 1 blueprint: one refusal while a live-bound sink family stays untouched (second complete() accepted).
    const families = state.prematureCompleteRefused
      ? null
      : unauditedFamilyRefusal(host.knowledge, state)
    if ((zeroEmit || families) && !state.prematureCompleteRefused) {
      state.prematureCompleteRefused = true
      host.onEvent('swarm.code_auditor.premature_complete_refused', {
        workerId,
        repoSearches: state.repoSearches,
        greps: state.greps,
        unauditedHypotheses: unaudited.total,
        unauditedHypothesesOverflow: unaudited.overflow,
        ...(families
          ? { unauditedFamilies: families.total, unauditedFamiliesOverflow: families.overflow }
          : {}),
      })
      if (!zeroEmit && families) return fail('PREMATURE_COMPLETE', families.reason)
      return fail(
        'PREMATURE_COMPLETE',
        [
          unsearched
            ? 'zero blueprints and no repo sweep yet: run repo_search / grep_source across routers, controllers, ' +
              'resolvers and Server Actions (missing tenant / role guards vs siblings) and across SQL / template / ' +
              'outbound-fetch / file sinks before calling complete() again'
            : '',
          unaudited.reason,
        ]
          .filter(Boolean)
          .join('; '),
      )
    }
    state.completed = true
    return ok({ completed: true, blueprintsEmitted: state.emitted })
  }
  const surface = opts.toolNames ?? CODE_AUDITOR_TOOL_NAMES
  if (!delegatedToSourceExecutor(action.tool) || !surface.includes(action.tool))
    return fail(
      'READ_ONLY_AUDITOR',
      `${action.tool} is not available to the Code Auditor (${surface.join(', ')})`,
    )
  try {
    const outcome = await opts.executeSource(workerId, action)
    return typeof outcome === 'string' ? outcome : outcome.result
  } catch (err) {
    if (host.isRunStop(err)) throw err
    return fail('TOOL_FAILED', swarmErrorText(err))
  }
}

/** Host nudge after a text-only (zero tool call) turn (names the offered surface, minus complete). */
const idleTurnNudge = (toolNames: readonly string[]): string =>
  `Continue your audit using ${proseList(
    toolNames.filter(t => t !== COMPLETE_TOOL.name),
    ', or ',
  )}; ` + 'call complete() only after finishing both AuthZ and non-AuthZ sink sweeps.'

/**
 * grep_source sweeps below which a zero-blueprint, zero-repo_search `complete()` counts as "never searched the repo"
 * (one sweep per Track 1 handler family plus the Track 2 sink families named in the rules).
 */
const AUDITOR_SWEEP_FLOOR_GREPS = 5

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

/** Run the streaming Code Auditor until it completes, stalls, or the run's budget / signal stops it. */
export async function runCodeAuditorLoop(opts: RunCodeAuditorOptions): Promise<CodeAuditorSummary> {
  const { host, workerId, contextBudget: budget } = opts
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
  const system = renderAuditorSystem(host, toolNames)
  const kickoff: ContextMessage = {
    role: 'user',
    content: [
      host.knowledge.turnOneBriefing,
      renderEntrypointIndex(host, budget.promptPrefixChars),
      `--- Worker ${workerId} (${CODE_AUDITOR_ROLE}) ---`,
    ]
      .filter(Boolean)
      .join('\n'),
  }
  const state: AuditorLoopState = {
    emitted: 0,
    completed: false,
    repoSearches: 0,
    greps: 0,
    prematureCompleteRefused: false,
    readFiles: new Set<string>(),
    emittedFamilies: new Set<string>(),
    surfacedFamilies: new Set<string>(),
    emittedFiles: new Set<string>(),
    emittedRoutes: new Set<string>(),
    emittedByFamily: new Map(),
    pendingSiblingReads: new Set<string>(),
    toolResultBytes: resolveToolResultBytes(budget.toolResultBytes, budget.toolResultBytes),
  }
  let turnsUsed = 0,
    turnsSinceEmit = 0,
    idle = 0,
    callSeq = 0,
    nudge: string | null = null,
    flushFrom: number | null = null
  const summary = (
    stopReason: SwarmWorkerStopReason,
    terminationReason?: TurnTerminationReason,
  ): CodeAuditorSummary => ({
    workerId,
    turnsUsed,
    blueprintsEmitted: state.emitted,
    stopReason,
    ...(terminationReason !== undefined ? { terminationReason } : {}),
    ...(flushFrom !== null && stopReason === 'complete' ? { woundDown: true as const } : {}),
  })
  const record = (turn: number, entries: Option7TurnEntry[], res?: SwarmWorkerTurnResult): void => {
    try {
      opts.onTurn({
        assetId: `swarm:${CODE_AUDITOR_ROLE}`,
        branchId: workerId,
        turn,
        turnsExecuted: turnsUsed,
        entries,
        ...(res?.text?.trim() ? { text: res.text } : {}),
        ...(res?.thinking?.trim() ? { thinking: res.thinking } : {}),
      })
    } catch {
      /* transcript observers must never break the auditor loop */
    }
  }
  for (let turn = 1; ; turn += 1) {
    if (host.signal.aborted) return summary('aborted')
    if (host.turnBudgetExhausted()) return summary('turn_budget')
    // Wind-down flush: each wind-down turn must stream a new blueprint; the first one that does not ends the audit.
    const windDown = host.windDownNotice?.() ?? null
    if (windDown !== null && flushFrom !== null && state.emitted === flushFrom) {
      host.onEvent('swarm.code_auditor.wound_down', { workerId, turn, emitted: state.emitted })
      return summary('complete')
    }
    if (windDown !== null) flushFrom = state.emitted
    const coverage = familyCoverageReminder(host.knowledge, state)
    if (coverage?.event)
      host.onEvent(FAMILY_COVERAGE_NUDGE_EVENT, {
        workerId,
        turn,
        emitted: state.emitted,
        ...coverage.event,
      })
    const live: ContextMessage = {
      role: 'user',
      content: [
        `Audit turn ${turn}: ${state.emitted} blueprint(s) streamed.`,
        coverage?.text,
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
        res = await opts.driver({
          workerId,
          turn,
          system,
          messages: [kickoff, ...compactor.messages(), live],
          signal: host.signal,
        })
      } catch (err) {
        if (isContextOverflow(err) && !host.signal.aborted && compactor.compactEmergency()) continue
        turnsUsed += 1
        record(turn, [failedTurnEntry(`${workerId}_${++callSeq}`, err)])
        if (!host.signal.aborted) opts.onDriverOutcome({ ok: false, err })
        return summary(host.signal.aborted ? 'aborted' : 'driver_error')
      }
    }
    if (res.terminated !== undefined) return summary('terminated', res.terminated)
    if (res.usage) compactor.observeTurnUsage(res.usage)
    opts.onDriverOutcome({ ok: true })
    turnsUsed += 1
    const entries: Option7TurnEntry[] = []
    const emittedBefore = state.emitted
    // A text-only turn keeps its durable row (turnsUsed => durable transcript) but is answered with the nudge.
    const textOnly = isSyntheticSettle(res.actions)
    const actions = textOnly ? [] : res.actions
    if (textOnly) {
      const { tool, callId: _c, ...args } = res.actions[0]!
      entries.push(
        toTurnEntry(`${workerId}_${++callSeq}`, tool, args, fail('TEXT_ONLY_TURN', idleNudge)),
      )
    }
    let unwound: { readonly err: unknown } | null = null
    try {
      for (const action of actions) {
        if (host.signal.aborted) throw new Error('Run aborted.')
        const { tool, callId, ...args } = action
        const result = await executeAuditorAction(opts, action, state)
        entries.push(toTurnEntry(callId ?? `${workerId}_${++callSeq}`, tool, args, result))
      }
    } catch (err) {
      unwound = { err }
      throw err
    } finally {
      for (let k = entries.length - (textOnly ? 1 : 0); unwound && k < actions.length; k += 1) {
        const action = actions[k]!
        entries.push(
          unwoundCallEntry(action.callId ?? `${workerId}_${++callSeq}`, action, unwound.err),
        )
      }
      record(turn, entries, res)
    }
    compactor.push(turn, res.text, entries)
    if (state.completed) return summary('complete')
    idle = textOnly || entries.length === 0 ? idle + 1 : 0
    if (idle >= OPTION7_BRANCH_STALL_TURNS) return summary('stalled')
    nudge = idle > 0 ? idleNudge : null
    if (idle > 0) host.onEvent('swarm.code_auditor.idle_nudge', { workerId, turn, idle })
    turnsSinceEmit = state.emitted > emittedBefore ? 0 : turnsSinceEmit + 1
    if (windDown === null && idle === 0 && isDryStreakCheckpoint(turnsSinceEmit)) {
      const checkpoint = dryStreakNudge(
        host.knowledge,
        state.readFiles,
        turnsSinceEmit,
        state.emitted,
        state.emittedFamilies,
        emittedTargetsOf(state),
      )
      nudge = checkpoint.text
      host.onEvent('swarm.code_auditor.emission_nudge', {
        workerId,
        turn,
        turnsSinceEmit,
        emitted: state.emitted,
        totalUnreadSeeds: checkpoint.totalUnreadSeeds,
        truncated: checkpoint.truncated,
      })
    }
  }
}
