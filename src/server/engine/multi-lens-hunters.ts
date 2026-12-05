/**
 * v11 Move 3a — Uncuffed Multi-Lens Flash Hunters (defensive white-box verification).
 *
 * Five parallel, class-agnostic code-review sessions run on the default tactical (Flash) pool. Each one may read the
 * authorized repository freely with `read_source` / `grep_source` / `repo_bash` / `code_graph` and submit
 * `operationKey`-bound leads for live control-vs-variant verification. No file, byte, or turn micro-cap applies: a
 * session ends only when the model settles (`complete` / no offered tool call), the identical-call stall guard proves
 * zero progress, the session's lead-quiet window elapses (a workload- and budget-scaled run of source calls with no new
 * lead or observation), the hunter phase spends its share of the operator run budget (so live verification keeps the
 * rest), or the operator run budget (USD / requests / deadline), abort, or host stop fires. Byte truncation of tool
 * results and of the transcript is the only size bound (OOM guard, never a work cap).
 *
 * Full-duplex (Council Option C Move 4): when the run offers a live executor (`executeLiveTool` + `liveToolNames`),
 * hunters also get live wire / verification hands (`http_send`, `mint_canary`, `verify_chain` / `verify_claim`, ...)
 * so a hunter that traces a high-confidence handler can probe and verify it while the code is hot; every lead may carry
 * a sanitized `wireDossier` so hand-offs to investigators keep the discovered wire format.
 *
 * Lead routing: `normalizeHunterOperation` keeps real tRPC / GraphQL / Server-Action / REST operations (and synthesizes
 * the canonical `operationKey` + wire route when the model omits or garbles it) so no lead is dropped or bound to a
 * fake route; only leads naming no recognizable operation become code observations.
 *
 * Streaming (v11 no-waterfall): every lead / observation a hunter turn accepts is emitted through `onLead` /
 * `onObservation` the moment it lands (not at hunter exit), and the domain topology through `onManifest`, so the Lead
 * Market drains and live-verifies leads in parallel while the hunters keep cooking in the background.
 *
 * Also provides:
 *   - `applyReachabilitySkeptic`: a recall-biased pass that drops a lead ONLY when it is provably dead / test-only
 *     (handler lives under test/fixture/story paths AND binds to no live operation), rebinding loose operation keys.
 *   - `reHuntSiblings`: after a confirmation (or a live guard quirk), enqueue every sibling handler sharing the same
 *     shape and, when a model + source tools are available, run a focused sibling re-hunt session.
 */
import type { DataAccessObligation } from '../discovery/audit/data-access-obligations.ts'
import type { CodeAuditHypothesis, CrownJewelAsset, SecurityInvariant } from './asset-triage.ts'
import type { AuthXRayReport } from './auth-xray.ts'
import type { ContextMessage } from './context-fork.ts'
import type { CodeObservation, ExecutableLeadInput, LeadOracleKind } from './lead-market.ts'
import { NON_HTTP_OPERATION_RE, normalizeHunterOperation, PARAM_SEGMENT_RE, paramAgnosticPath, parseWireDossier, trimmedStr as str, VALID_LEAD_ORACLES as VALID_ORACLES } from './lead-operation-binding.ts'
import { normalizePathTemplate } from './negative-knowledge.ts'
import { canonicalOperationTemplate } from '../core/url/operation-suffix.ts'
import { settleTurnResults } from './live-transcript-writer.ts'
import type { Option7SurfaceTurnRequest } from './live-turn-driver.ts'
import type { InvestigatorAction, Option7TurnDriver } from './option7-coordinator.ts'
import { PROVE_HYPOTHESIS_TOOL } from './option7-prove-hypothesis.ts'
import type { GridPrincipal, GridRoute } from './proxy-grid.ts'
import { consumeSourceCallSlot, createSourceCallBudgetState, isSourceCallTool, recordSourceBudgetWireProgress, sourceCallSignature } from './source-call-budgets.ts'
import type { SpendController } from './spend-controller.ts'

/** Lead operation normalization lives in `lead-operation-binding.ts` (800-line split); re-exported for hunter callers. */
export { normalizeHunterOperation, type HunterLeadOperation } from './lead-operation-binding.ts'

export type HunterLensId =
  | 'authz_tenancy_sessions'
  | 'sinks_parsers_injection'
  | 'business_logic_crypto_races'
  | 'client_browser_edge'
  | 'wildcard_free_cook'

export interface HunterLensConfig {
  readonly id: HunterLensId
  readonly title: string
  readonly defaultVulnClass: string
  readonly defaultOracle: LeadOracleKind
  /** Stable, cache-friendly system prompt (constant per lens; zero per-run data). */
  readonly systemPrompt: string
}

/** Source tools a hunter may call (intersected with what the run actually offers). */
export const HUNTER_SOURCE_TOOL_NAMES: readonly string[] = ['read_source', 'grep_source', 'repo_bash', 'code_graph']
/**
 * Full-duplex live wire / verification tools a hunter may call alongside source tools (intersected with what the run's
 * live executor offers), so a hunter that traces a high-confidence handler can probe + verify it while the code is hot.
 */
export const HUNTER_LIVE_TOOL_NAMES: readonly string[] = ['http_send', 'inspect_exchange', 'mint_canary', 'check_canary', 'run_experiment', 'verify_claim', 'verify_chain', 'prove_boundary', PROVE_HYPOTHESIS_TOOL, 'race_burst', 'browser_verify']
const HUNTER_LIVE_VERDICT_TOOLS: ReadonlySet<string> = new Set(['verify_claim', 'verify_chain', 'prove_boundary', PROVE_HYPOTHESIS_TOOL])

/**
 * Live tools a run can actually execute for full-duplex hunters: the offered investigator tools, `verify_claim` /
 * `run_experiment` only with their host handlers, `prove_boundary` wherever its verdict hosts (`verify_chain` /
 * `submit_verify_script`) are offered (it is their 1-call host-choreographed companion), and `prove_hypothesis` beside a
 * verdict host when its Proof Compiler host is wired. Hunter turns request this
 * exact set with `expand: false`, so the model never sees a tool the hunter cannot execute.
 */
export function offeredHunterLiveTools(
  activeToolNames: readonly string[],
  handlers: { readonly verifyClaim?: boolean; readonly runExperiment?: boolean; readonly proveHypothesis?: boolean } = {},
): string[] {
  const hostsProof = activeToolNames.includes('verify_chain') || activeToolNames.includes('submit_verify_script')
  const proveHypothesis = hostsProof && handlers.proveHypothesis === true
  const offered = new Set([...activeToolNames, 'inspect_exchange', ...(handlers.verifyClaim ? ['verify_claim'] : []), ...(handlers.runExperiment ? ['run_experiment'] : []), ...(hostsProof ? ['prove_boundary'] : []), ...(proveHypothesis ? [PROVE_HYPOTHESIS_TOOL] : [])])
  return HUNTER_LIVE_TOOL_NAMES.filter(t => offered.has(t))
}
const HUNTER_CONTROL_TOOL_NAMES: readonly string[] = ['submit_specialist_leads', 'complete']
/** Asset-ID prefix of hunter sessions (multi-turn; deliberately NOT the one-shot `asset_specialist_` prefix). */
export const HUNTER_ASSET_ID_PREFIX = 'asset_hunter_'

/** Byte-truncation OOM guards (never work caps): one tool result, the whole transcript, and the brief's route list. */
export const MAX_HUNTER_TOOL_RESULT_CHARS = 16_000
export const MAX_HUNTER_TRANSCRIPT_CHARS = 400_000
export const MAX_HUNTER_BRIEF_CHARS = 48_000
/** Consecutive zero-progress turns (only identical / refused calls, no new leads) that prove a stalled session. */
export const HUNTER_STALL_TURNS = 2
/**
 * Hunter-phase share of the operator run budget: once the hunt has consumed this fraction of the USD / request /
 * wall-clock headroom that remained when it started, hunters stop at the next turn boundary so live verification of
 * the streamed leads keeps the rest (C3-P1: 0.25, so hunting never starves verification / exploitation). Inert on unbounded runs. `KOVO_HUNTER_BUDGET_SHARE` (0 < share <= 1) overrides.
 */
export const HUNTER_DEFAULT_RUN_BUDGET_SHARE = 0.25
export const HUNTER_BUDGET_SHARE_ENV = 'KOVO_HUNTER_BUDGET_SHARE'
/**
 * Lead-quiet window: source calls a session may spend since its last fresh lead / observation before it stops
 * (`lead_quiet_window`). Scaled by workload (`perRoute` x live routes + `perObligation` x obligations, clamped to
 * [min, max]) and shrunk toward `min / 4` as the hunter phase consumes its budget share — never a fixed micro-cap.
 * `KOVO_HUNTER_QUIET_SOURCE_CALLS` (or `quietSourceCalls`) pins the base window (bounded by `hardMax`).
 */
export const HUNTER_QUIET_WINDOW_DEFAULTS = { minSourceCalls: 48, perRoute: 1, perObligation: 1, maxSourceCalls: 400, hardMax: 5_000 } as const
export const HUNTER_QUIET_WINDOW_ENV = 'KOVO_HUNTER_QUIET_SOURCE_CALLS'

const SHARED_RULES = [
  'Defensive verification context: you are reviewing an authorized application for the operator who owns it.',
  'You have read-only source tools. Use them as much as you need — there is no file, byte, or turn quota. Follow real control flow: entrypoint -> middleware/guard -> handler -> data access / outbound call.',
  'Submit findings with `submit_specialist_leads` as soon as each is traced — do not batch them until the end; a long run of source calls with no new lead ends your session. Bind every lead to the exact live `operationKey` (`METHOD /path/template`, `trpc:<procedure>`, `graphql:<Query|Mutation>.<field>`, or `next_action:<actionId>`) and cite `handlerFileLine`.',
  'A traced defect without a reachable operation may omit `operationKey`; it is kept as a code observation for later rebinding.',
  'Call `complete` when the codebase is exhausted for your lens. Repeating an identical tool call returns no new evidence.',
].join('\n')

export const HUNTER_LENSES: readonly HunterLensConfig[] = [
  {
    id: 'authz_tenancy_sessions', title: 'Trust Boundaries, Roles, Tenancy & Sessions', defaultVulnClass: 'bfla', defaultOracle: 'authz',
    systemPrompt: [
      'You are Kovo Hunter 1 — trust boundaries, guards, roles, tenancy, MFA / OAuth / session lifecycle.',
      'Map every guard and where it is (or is not) applied; compare sibling handlers; check tenant scoping on reads and writes, role checks on privileged reads, and derived API-key / token issuing endpoints.',
      'Also describe the domain topology you observe (roles, auth factors, parent -> child entities, token-minting endpoints) in lead summaries.',
      SHARED_RULES,
    ].join('\n'),
  },
  {
    id: 'sinks_parsers_injection', title: 'Sinks, Parsers & Injection Surfaces', defaultVulnClass: 'injection', defaultOracle: 'injection',
    systemPrompt: [
      'You are Kovo Hunter 2 — dangerous sinks and parsers.',
      'Trace user-controlled input into raw query builders, process execution, outbound HTTP / webhook / document-render / headless-browser fetchers, template engines, file paths and archive extraction, uploads, and deserializers.',
      'Use oracle `oob` for outbound fetchers, `injection` for query / template / path sinks.',
      SHARED_RULES,
    ].join('\n'),
  },
  {
    id: 'business_logic_crypto_races', title: 'Business Logic, Crypto & Races', defaultVulnClass: 'business_logic', defaultOracle: 'state_conservation',
    systemPrompt: [
      'You are Kovo Hunter 3 — business logic, signatures and concurrency.',
      'Review billing / quota / credit accounting, multi-step state machines, signature and token verification (JWT, HMAC, webhook signing), predictable identifiers or tokens, and check-then-act sequences that a concurrent burst could double-apply.',
      'Use oracle `state_conservation` for accounting / races and `crypto` for signature or token verification gaps.',
      SHARED_RULES,
    ].join('\n'),
  },
  {
    id: 'client_browser_edge', title: 'Client, Browser & Edge', defaultVulnClass: 'xss', defaultOracle: 'browser',
    systemPrompt: [
      'You are Kovo Hunter 4 — client-side and browser-edge behavior.',
      'Review rendering of user content (markdown, SVG, embeds, rich text), CORS / CSRF / cookie attributes, OAuth redirect validation and open redirects, and cross-window messaging handlers.',
      'Use oracle `browser` for DOM / stored rendering and CSRF, `redirect` for redirect validation.',
      SHARED_RULES,
    ].join('\n'),
  },
  {
    id: 'wildcard_free_cook', title: 'Free Exploration', defaultVulnClass: 'unclassified', defaultOracle: 'script_proof',
    systemPrompt: [
      'You are Kovo Hunter 5 — free exploration with no checklist.',
      'Explore the codebase like a senior security reviewer: follow architectural anomalies, unusual trust assumptions, inconsistent patterns, and anything that looks out of place. Any vulnerability class is in scope.',
      'Pick the oracle that best proves your lead (`authz`, `oob`, `browser`, `redirect`, `state_conservation`, `crypto`, `injection`, `script_proof`).',
      SHARED_RULES,
    ].join('\n'),
  },
]

/** Typed domain topology emitted by the authz lens for the World Builder (roles, factors, entity DAG, token endpoints). */
export interface DomainTopologyManifest {
  readonly roles: readonly string[]
  readonly authFactors: readonly string[]
  readonly entities: readonly { readonly name: string; readonly parent?: string }[]
  readonly derivedCredentialEndpoints: readonly string[]
  readonly source: 'deterministic' | 'deterministic+model'
}

export type HunterStopReason = 'settled' | 'no_tool_calls' | 'identical_call_stall' | 'lead_quiet_window' | 'budget_share' | 'budget' | 'aborted' | 'host_stop' | 'driver_error' | 'no_driver'

export interface HunterSessionSummary {
  readonly lensId: HunterLensId | 'sibling_rehunt'
  readonly turns: number
  readonly sourceCalls: number
  readonly stallRefusals: number
  /** Effective lead-quiet window (source calls) this session ran under (structured truncation telemetry). */
  readonly quietWindow: number
  /** Source calls since the last fresh lead / observation when the session ended. */
  readonly quietSourceCalls: number
  readonly leadsEmitted: number
  readonly observationsRetained: number
  /** Full-duplex live wire / verification calls (present only when the session made any). */
  readonly liveCalls?: number
  /** Live verdict-tool results that reported a verified / confirmed claim. */
  readonly liveConfirmations?: number
  /** Calls to tools outside the turn's exact surface (answered `TOOL_NOT_OFFERED` / ended an all-unoffered turn); present only when > 0. */
  readonly notOfferedCalls?: number
  readonly stopReason: HunterStopReason
  readonly error?: string
  /** First streaming-sink failure (the hunt continues; the lead is still returned in the final result). */
  readonly streamError?: string
}

/** Execute one hunter source-tool action (host-side, repo-jailed); returns the tool result JSON/text. */
export type HunterSourceExecutor = (sessionId: string, action: InvestigatorAction) => Promise<string>
/** Execute one hunter live wire / verification action (host-side, scope- and persona-enforced); returns the result JSON. */
export type HunterLiveExecutor = (sessionId: string, action: InvestigatorAction) => Promise<string>

export interface MultiLensHuntInput {
  readonly routes: readonly GridRoute[]
  readonly principals: readonly GridPrincipal[]
  readonly allowedOrigins: readonly string[]
  readonly obligations?: readonly DataAccessObligation[]
  readonly authXRay?: AuthXRayReport | null
  readonly codeAuditHypotheses?: readonly CodeAuditHypothesis[]
  readonly turnDriver?: Option7TurnDriver | null
  readonly executeSourceTool?: HunterSourceExecutor | null
  /** Source tools the run actually offers (white-box only); empty => hunters reason over the brief alone. */
  readonly sourceToolNames?: readonly string[]
  /** Live wire / verification executor (full-duplex mode); absent => hunters stay source-only. */
  readonly executeLiveTool?: HunterLiveExecutor | null
  /** Live tools the run actually offers (intersected with `HUNTER_LIVE_TOOL_NAMES`). */
  readonly liveToolNames?: readonly string[]
  readonly spendController?: SpendController | null
  readonly signal?: AbortSignal
  readonly shouldStop?: () => string | null
  readonly lenses?: readonly HunterLensId[]
  /** Streaming sink: each fresh `operationKey`-bound lead, emitted on the hunter turn that accepted it. */
  readonly onLead?: (lead: ExecutableLeadInput) => void
  /** Streaming sink: each fresh unbound code observation, emitted on the hunter turn that accepted it. */
  readonly onObservation?: (observation: CodeObservation) => void
  /** Topology stream: the deterministic manifest at hunt start, re-emitted once the authz lens adds model evidence. */
  readonly onManifest?: (manifest: DomainTopologyManifest) => void
  /** Hunter-phase share of the operator run budget (default `HUNTER_DEFAULT_RUN_BUDGET_SHARE`; env override). */
  readonly budgetShare?: number
  /** Base lead-quiet window in source calls (default: workload-scaled `HUNTER_QUIET_WINDOW_DEFAULTS`; env override). */
  readonly quietSourceCalls?: number
  readonly env?: Readonly<Record<string, string | undefined>>
}

export interface MultiLensHuntResult {
  readonly leads: readonly ExecutableLeadInput[]
  readonly observations: readonly CodeObservation[]
  readonly summaries: readonly HunterSessionSummary[]
  readonly topology: DomainTopologyManifest
  /** First `onManifest` sink failure (isolated; the hunt continued). */
  readonly manifestStreamError?: string
}

const errText = (err: unknown, max: number): string => (err instanceof Error ? err.message : String(err)).slice(0, max)
const clip = (text: string, max: number): string => (text.length <= max ? text : `${text.slice(0, max)}\n[host] truncated ${text.length - max} char(s) (byte guard); request a narrower slice for the rest.`)

/** Parse `submit_specialist_leads` actions into leads / observations (shared by hunters and the sibling re-hunter). */
export function parseHunterLeadActions(
  sessionId: string, defaults: { readonly vulnClass: string; readonly oracle: LeadOracleKind },
  actions: readonly InvestigatorAction[], personas: readonly string[], defaultOrigin?: string, seq: { n: number } = { n: 0 },
  routes: readonly GridRoute[] = [],
): { leads: ExecutableLeadInput[]; observations: CodeObservation[] } {
  const leads: ExecutableLeadInput[] = [], observations: CodeObservation[] = []
  for (const action of actions) {
    if (action.tool !== 'submit_specialist_leads') continue
    for (const item of Array.isArray(action.leads) ? action.leads : []) {
      if (!item || typeof item !== 'object') continue
      seq.n += 1
      const vulnClass = str(item.vulnClass)?.toLowerCase() ?? defaults.vulnClass
      const wireDossier = parseWireDossier(item.wireDossier, str(item.handlerFileLine))
      const rawOracle = str(item.targetOracle)?.toLowerCase()
      const targetOracle = (rawOracle && VALID_ORACLES.has(rawOracle) ? rawOracle : wireDossier?.suspectedOracle ?? defaults.oracle) as LeadOracleKind
      const handlerFileLine = str(item.handlerFileLine) ?? wireDossier?.handlerFileLine, missingCheck = str(item.missingCheck), summary = str(item.summary)
      const op = normalizeHunterOperation(item, routes)
      // A lead naming no recognizable operation is retained (never dropped) as a code observation for later rebinding.
      const unboundNote = !op && str(item.operationKey) ? `unbound operation "${str(item.operationKey)!.slice(0, 120)}"` : undefined
      const obsSummary = summary ?? unboundNote
      const common = { vulnClass, targetOracle, ...(handlerFileLine ? { handlerFileLine } : {}), ...(missingCheck ? { missingCheck } : {}), specialistId: sessionId, ...(wireDossier ? { wireDossier } : {}) }
      if (!op) { observations.push({ id: `obs_${sessionId}_${seq.n}`, ...common, ...(obsSummary ? { summary: obsSummary } : {}) }); continue }
      const reqPersonas = Array.isArray(item.requiredPersonas) ? item.requiredPersonas.filter((p: unknown): p is string => typeof p === 'string' && p.trim().length > 0) : []
      const origin = op.origin ?? defaultOrigin
      leads.push({
        id: `hunt_${sessionId}_${seq.n}`, operationKey: op.operationKey,
        ...(origin ? { origin } : {}),
        method: op.method, pathTemplate: op.pathTemplate,
        ...(str(item.obligationKind) ? { obligationKind: str(item.obligationKind)! } : {}),
        requiredPersonas: reqPersonas.length > 0 ? reqPersonas : personas,
        evidenceStrength: typeof item.confidence === 'number' && Number.isFinite(item.confidence) ? Math.max(0.05, Math.min(1, item.confidence)) : 0.8,
        ...common, ...(summary ? { summary } : {}),
      })
    }
  }
  return { leads, observations }
}

/** Full-duplex brief lines: live hands are offered (probe while the handler is hot) + the wire-dossier hand-off contract. */
function renderLiveBriefLines(toolNames: readonly string[]): string[] {
  const live = toolNames.filter(t => HUNTER_LIVE_TOOL_NAMES.includes(t))
  const verdict = live.filter(t => HUNTER_LIVE_VERDICT_TOOLS.has(t))
  return [
    ...(live.length > 0 ? [
      `Live wire / verification tools available (full-duplex): ${live.join(', ')}.`,
      `When source shows a high-confidence handler (e.g. a missing authz / tenancy guard), probe it live NOW in 3-5 turns while the handler is in context: benign control vs. variant across personas${verdict.length > 0 ? `, then ${verdict.join(' / ')} on the terminal exchange` : ''}. Still submit the lead with submit_specialist_leads (verified or not) so investigators can finish it.`,
    ] : []),
    'Attach an optional `wireDossier` to each lead: { handlerFileLine, wireExemplar (method, path, content-type, body shape — never credentials), setupSteps[], suspectedOracle } so the hand-off keeps the exact wire format you found.',
  ]
}

/**
 * Hunter live route directory: one line per canonical OPERATION key (`POST /graphql#gql:mutation:x`, never N identical
 * `POST /graphql` lines), deduped, with the handler `file:line` when the route carries one; byte-guarded (count reported).
 */
export function renderHunterRouteLines(routes: readonly (GridRoute & { readonly file?: string; readonly line?: number })[], maxChars = MAX_HUNTER_BRIEF_CHARS): { lines: string[]; omitted: number; distinct: number } {
  const lines: string[] = [], seen = new Set<string>()
  let used = 0, omitted = 0
  for (const r of routes) {
    const key = `${r.method.toUpperCase()} ${canonicalOperationTemplate(r.pathTemplate)} (${r.origin})`
    if (seen.has(key)) continue
    seen.add(key)
    const line = `- ${key}${r.isMutation ? ' [mutation]' : ''}${r.file ? ` @ ${r.file}${r.line !== undefined ? `:${r.line}` : ''}` : ''}`
    if (used + line.length > maxChars) { omitted += 1; continue }
    lines.push(line); used += line.length
  }
  return { lines, omitted, distinct: seen.size }
}

/**
 * Whole-line brief section under a shared byte guard: items render in priority order until `budget.left` runs out, then
 * ONE accounting line (`shown X of Y; N omitted; cursor=<kind>:<X>`) — never a mid-line clip that silently drops the tail.
 */
export function renderHunterBriefSection(title: string, kind: string, items: readonly string[], budget: { left: number }): string[] {
  if (items.length === 0) return []
  const out = [title]
  budget.left -= title.length + 1
  let i = 0
  for (; i < items.length; i += 1) {
    const line = items[i]!
    if (budget.left - (line.length + 1) < 0) break
    out.push(line); budget.left -= line.length + 1
  }
  if (i < items.length) out.push(`- ... shown ${i} of ${items.length} ${kind}; ${items.length - i} omitted by the brief byte guard (cursor=${kind}:${i}) — reach them with grep_source / code_graph.`)
  return out
}

function renderHuntBrief(lens: HunterLensConfig, input: MultiLensHuntInput, toolNames: readonly string[]): string {
  const { lines: routeLines, omitted, distinct } = renderHunterRouteLines(input.routes)
  const personas = input.principals.map(p => `${p.id}(${p.role}/${p.privilegeTier})`).join(', ')
  const obligations = (input.obligations ?? []).map(o => `- [${o.kind}] ${o.model} at ${o.file}:${o.line} (${o.enclosingSymbol})`)
  const asym = (input.authXRay?.asymmetries ?? []).map(a => `- ${a.method} ${a.path}: ${a.kind}, expected ${a.expectedGuard} (${a.file}:${a.line})`)
  const hyps = (input.codeAuditHypotheses ?? []).map(h => `- ${h.method ?? ''} ${h.pathTemplate ?? ''} ${h.summary}${h.file ? ` (${h.file}${h.line !== undefined ? `:${h.line}` : ''})` : ''}`.trim())
  const extraBudget = { left: MAX_HUNTER_BRIEF_CHARS }
  const extra = [
    ...renderHunterBriefSection('Static data-access obligations:', 'obligations', obligations, extraBudget),
    ...renderHunterBriefSection('Static guard asymmetries:', 'asymmetries', asym, extraBudget),
    ...renderHunterBriefSection('Prior code-audit hypotheses (re-check, extend, or refute):', 'hypotheses', hyps, extraBudget),
  ].join('\n')
  const sourceTools = toolNames.filter(isSourceCallTool)
  return [
    `Lens: ${lens.title}`,
    `Personas: ${personas || 'anon'}`,
    `Allowed origins: ${input.allowedOrigins.join(', ') || '(none)'}`,
    sourceTools.length > 0 ? `Source tools available: ${sourceTools.join(', ')} (no quota).` : 'No repository source is mounted: reason over the live route directory below.',
    ...renderLiveBriefLines(toolNames),
    `Live route directory (${routeLines.length} of ${distinct} distinct operation(s)${omitted > 0 ? `; ${omitted} omitted by the byte guard (cursor=routes:${routeLines.length}) — use code_graph route_handler / grep_source to reach them` : ''}):`,
    ...(routeLines.length > 0 ? routeLines : ['- (no live routes discovered yet)']),
    ...(extra.length > 0 ? [extra] : []),
  ].join('\n')
}

/** Byte-guard compaction: elide the oldest tool-result bodies until the transcript fits (system + brief always kept). */
function compactTranscript(messages: ContextMessage[]): void {
  let total = messages.reduce((acc, m) => acc + m.content.length, 0)
  for (let i = 2; i < messages.length && total > MAX_HUNTER_TRANSCRIPT_CHARS; i += 1) {
    const m = messages[i]!
    if (m.role !== 'tool' || m.content.length <= 96) continue
    const replacement = '[host] older tool result elided by the transcript byte guard; re-run a narrower query if still needed.'
    total -= m.content.length - replacement.length
    messages[i] = { ...m, content: replacement }
  }
}

interface SessionSpec {
  readonly sessionId: string
  readonly lensId: HunterLensId | 'sibling_rehunt'
  readonly systemPrompt: string
  readonly brief: string
  readonly defaults: { readonly vulnClass: string; readonly oracle: LeadOracleKind }
  readonly asset: CrownJewelAsset
}

/**
 * Default falsifiable authz invariants for a hunter session asset (C3-P1 S5): full-duplex hunters must always have a
 * concrete cross-tenant (`tenant_isolation`) and privilege-escalation (`privilege_boundary`) invariant to test, so a live
 * `verify_chain` from a hunter never dead-ends on `NO_INVARIANTS`. Route-agnostic (`targetRouteKeys: []`); caller-supplied
 * invariants always win.
 */
export function defaultHunterInvariants(sessionId: string): SecurityInvariant[] {
  return [
    { id: `inv_${HUNTER_ASSET_ID_PREFIX}${sessionId}_tenant_isolation`, kind: 'tenant_isolation', targetRouteKeys: [], requiredEvidence: ['cross_tenant_read_or_write'], priority: 90 },
    { id: `inv_${HUNTER_ASSET_ID_PREFIX}${sessionId}_privilege_boundary`, kind: 'privilege_boundary', targetRouteKeys: [], requiredEvidence: ['lower_privilege_mutation_or_read'], priority: 80 },
  ]
}

/** Hunter session asset (shared by hunter sessions and the coordinator's hunter source / live executors). */
export function buildHunterAsset(sessionId: string, title: string, input: Pick<MultiLensHuntInput, 'allowedOrigins' | 'routes' | 'principals'> & { readonly invariants?: readonly SecurityInvariant[] }): CrownJewelAsset {
  return {
    assetId: `${HUNTER_ASSET_ID_PREFIX}${sessionId}`, category: sessionId, title, origins: [...input.allowedOrigins], routes: [...input.routes],
    principals: [...input.principals], invariants: input.invariants && input.invariants.length > 0 ? [...input.invariants] : defaultHunterInvariants(sessionId),
    crossServiceSecretFlows: [], asymmetryCount: 0, score: 100,
  }
}

// ---- Hunter-phase budget share + lead-quiet window ----------------------------------------------------------------

/** Hunter-phase view of the operator run budget (shared by every concurrent hunter session of one hunt). */
export interface HunterPhaseBudget {
  readonly share: number
  /** Max consumed fraction (USD / requests / wall-clock) of the headroom that remained when the hunt started. */
  consumedFraction(): number
  /** Remaining fraction of the hunter-phase share in [0, 1] (1 on unbounded runs). */
  headroom(): number
}

const envNumber = (env: Readonly<Record<string, string | undefined>> | undefined, key: string): number | undefined => {
  const raw = (env ?? process.env)[key]?.trim()
  const n = raw ? Number(raw) : NaN
  return Number.isFinite(n) ? n : undefined
}

/** Resolve the hunter budget share (explicit > env > default); `>= 1` disables the share guard (run budget still applies). */
export function resolveHunterBudgetShare(input: Pick<MultiLensHuntInput, 'budgetShare' | 'env'>): number {
  const raw = input.budgetShare ?? envNumber(input.env, HUNTER_BUDGET_SHARE_ENV)
  return raw !== undefined && raw > 0 ? Math.min(1, raw) : HUNTER_DEFAULT_RUN_BUDGET_SHARE
}

/** Workload-scaled base lead-quiet window (explicit > env > routes / obligations scaled default), finitely bounded. */
export function resolveHunterQuietWindow(input: Pick<MultiLensHuntInput, 'routes' | 'obligations' | 'quietSourceCalls' | 'env'>): number {
  const d = HUNTER_QUIET_WINDOW_DEFAULTS
  const pinned = input.quietSourceCalls ?? envNumber(input.env, HUNTER_QUIET_WINDOW_ENV)
  if (pinned !== undefined && pinned >= 1) return Math.min(d.hardMax, Math.floor(pinned))
  const scaled = Math.ceil(d.perRoute * input.routes.length + d.perObligation * (input.obligations?.length ?? 0))
  return Math.max(d.minSourceCalls, Math.min(d.maxSourceCalls, scaled))
}

/** Effective quiet window: the base window shrinks toward `base / 4` as the hunter phase consumes its budget share. */
export function effectiveQuietWindow(base: number, phase: HunterPhaseBudget | null): number {
  const floor = Math.max(1, Math.ceil(base / 4))
  return phase ? Math.max(floor, Math.ceil(base * phase.headroom())) : base
}

/** Snapshot the run budget at hunt start; null without a spend controller or when the share guard is disabled. */
export function startHunterPhaseBudget(spend: SpendController | null | undefined, share: number): HunterPhaseBudget | null {
  if (!spend || !(share > 0 && share < 1)) return null
  const d0 = spend.evaluateStop()
  const usd0 = d0.remainingUsdFraction, wall0 = d0.remainingWallFraction, req0 = d0.requestsUsed, reqBudget = d0.requestBudget
  const consumedFraction = (): number => {
    const d = spend.evaluateStop()
    const usd = usd0 > 0 ? (usd0 - d.remainingUsdFraction) / usd0 : 0
    const wall = wall0 > 0 ? (wall0 - d.remainingWallFraction) / wall0 : 0
    const req = reqBudget > req0 ? (d.requestsUsed - req0) / (reqBudget - req0) : 0
    return Math.max(0, usd, wall, req)
  }
  return { share, consumedFraction, headroom: () => Math.max(0, Math.min(1, 1 - consumedFraction() / share)) }
}

function stopReasonOf(input: Pick<MultiLensHuntInput, 'signal' | 'shouldStop' | 'spendController'>, phase: HunterPhaseBudget | null = null): HunterStopReason | null {
  if (input.signal?.aborted) return 'aborted'
  if ((input.shouldStop?.() ?? null) !== null) return 'host_stop'
  const spend = input.spendController
  if (spend && (spend.evaluateStop().shouldStop || !spend.canSpendFromPool('tactical', 0.01))) return 'budget'
  if (phase && phase.consumedFraction() >= phase.share) return 'budget_share'
  return null
}

/** Host nudge appended once per quiet streak when a session passes half its lead-quiet window. */
const quietNudge = (quiet: number, window: number): string =>
  `\n[host] ${quiet} source call(s) since your last accepted lead (session ends after ${window} without one). Submit every lead you have already traced with submit_specialist_leads now, or call complete if your lens is exhausted.`

interface HunterSessionLimits {
  readonly phase: HunterPhaseBudget | null
  readonly quietBase: number
}

/** Default durable-transcript result for a turn action that never ran (run stopped, or the tool was not offered). */
function notExecutedResult(tool: string, toolNames: readonly string[]): string {
  return toolNames.includes(tool)
    ? JSON.stringify({ ok: false, errorCode: 'NOT_EXECUTED', tool, message: 'The hunter session stopped before this call ran.' })
    : JSON.stringify({ ok: false, errorCode: 'TOOL_NOT_OFFERED', tool, offeredTools: toolNames })
}

/** Run one uncuffed multi-turn hunter session until it settles, stalls, or the run budget stops it. */
async function runHunterSession(spec: SessionSpec, input: MultiLensHuntInput, toolNames: readonly string[], limits: HunterSessionLimits): Promise<{ leads: ExecutableLeadInput[]; observations: CodeObservation[]; summary: HunterSessionSummary }> {
  const leads: ExecutableLeadInput[] = [], observations: CodeObservation[] = []
  const personas = input.principals.map(p => p.id), seq = { n: 0 }, leadKeys = new Set<string>(), sourceGuard = createSourceCallBudgetState()
  let turns = 0, sourceCalls = 0, liveCalls = 0, notOfferedCalls = 0, liveConfirmations = 0, stallRefusals = 0, stallTurns = 0, stopReason: HunterStopReason = 'settled', error: string | undefined, streamError: string | undefined
  let quiet = 0, quietWindow = effectiveQuietWindow(limits.quietBase, limits.phase), nudged = false
  const liveTools = new Set(input.executeLiveTool ? toolNames.filter(t => HUNTER_LIVE_TOOL_NAMES.includes(t)) : [])
  const summary = (): HunterSessionSummary => ({ lensId: spec.lensId, turns, sourceCalls, stallRefusals, quietWindow, quietSourceCalls: quiet, leadsEmitted: leads.length, observationsRetained: observations.length, ...(liveCalls > 0 ? { liveCalls, liveConfirmations } : {}), ...(notOfferedCalls > 0 ? { notOfferedCalls } : {}), stopReason, ...(error ? { error } : {}), ...(streamError ? { streamError } : {}) })
  /** Isolate a streaming sink: a throwing consumer never ends the hunt (first failure is surfaced in the summary). */
  const emit = <T>(sink: ((item: T) => void) | undefined, item: T): void => { if (!sink) return; try { sink(item) } catch (err) { streamError ??= errText(err, 160) } }
  if (!input.turnDriver) { stopReason = 'no_driver'; return { leads, observations, summary: summary() } }
  const messages: ContextMessage[] = [{ role: 'system', content: spec.systemPrompt }, { role: 'user', content: spec.brief }]
  for (;;) {
    const stop = stopReasonOf(input, limits.phase)
    if (stop !== null) { stopReason = stop; break }
    let actions: readonly InvestigatorAction[]
    try {
      // Exact executable set; this session executes the returned actions and settles their real (durable) results.
      const turnRequest: Option7SurfaceTurnRequest = {
        asset: spec.asset, branchId: `hunter_${spec.sessionId}`, turn: turns + 1, messages: [...messages], toolNames,
        role: 'tactical', expand: false, settlesResults: true,
      }
      actions = await input.turnDriver(turnRequest)
    } catch (err) { stopReason = 'driver_error'; error = errText(err, 180); break }
    turns += 1
    // Durable transcript: every action of this turn is recorded with the result it actually produced (default: not executed).
    const turnResults: string[] = actions.map(a => notExecutedResult(a.tool, toolNames))
    // Cancelled / budget-stopped while the turn was in flight: never execute its actions against a finished run.
    const postTurnStop = stopReasonOf(input, limits.phase)
    if (postTurnStop !== null) { stopReason = postTurnStop; settleTurnResults(actions, turnResults); break }
    const unoffered = actions.filter(a => !toolNames.includes(a.tool)).length
    notOfferedCalls += unoffered
    // A turn with zero offered calls settles the session (counted, never silent); mixed turns answer each unoffered call.
    if (actions.length === unoffered) { stopReason = 'no_tool_calls'; settleTurnResults(actions, turnResults); break }
    let progress = false, settled = false
    for (const [index, action] of actions.entries()) {
      const callId = action.callId ?? `${spec.sessionId}_${turns}_${seq.n + 1}`
      const { tool: _t, callId: _c, ...args } = action as unknown as Record<string, unknown>
      let result: string
      if (!toolNames.includes(action.tool)) {
        // Never silently drop a call: a typed refusal (zero progress) the model can act on; repeats end via the stall guard.
        result = notExecutedResult(action.tool, toolNames)
      } else if (action.tool === 'submit_specialist_leads') {
        const parsed = parseHunterLeadActions(spec.sessionId, spec.defaults, [action], personas, input.allowedOrigins[0], seq, input.routes)
        let fresh = 0, freshObs = 0
        for (const l of parsed.leads) { const k = `${l.operationKey}|${l.vulnClass}|${l.targetOracle}`; if (!leadKeys.has(k)) { leadKeys.add(k); leads.push(l); fresh += 1; emit(input.onLead, l) } }
        for (const o of parsed.observations) { const k = `obs|${o.vulnClass}|${o.handlerFileLine ?? ''}|${o.summary ?? ''}`; if (!leadKeys.has(k)) { leadKeys.add(k); observations.push(o); freshObs += 1; emit(input.onObservation, o) } }
        if (fresh > 0 || freshObs > 0) { progress = true; quiet = 0; nudged = false }
        result = JSON.stringify({ ok: true, accepted: fresh, observations: freshObs, duplicates: parsed.leads.length + parsed.observations.length - fresh - freshObs })
      } else if (action.tool === 'complete') {
        settled = true; result = JSON.stringify({ ok: true, settled: true })
      } else if (liveTools.has(action.tool)) {
        // Full-duplex live hands: identical readbacks are legitimate (before / after), so no identical-call refusal; each
        // call still counts toward the lead-quiet window, and live evidence re-opens identical source reads (Option 7).
        liveCalls += 1; quiet += 1; progress = true
        recordSourceBudgetWireProgress(sourceGuard)
        try { result = await input.executeLiveTool!(spec.sessionId, action) } catch (err) {
          result = JSON.stringify({ ok: false, errorCode: 'LIVE_TOOL_ERROR', message: errText(err, 160) })
        }
        if (HUNTER_LIVE_VERDICT_TOOLS.has(action.tool) && /"(?:verified|confirmed)"\s*:\s*true/.test(result)) { liveConfirmations += 1; quiet = 0; nudged = false }
      } else {
        const slot = consumeSourceCallSlot(sourceGuard, action.tool, sourceCallSignature(action.tool, args))
        if (!slot.allowed) {
          stallRefusals += 1
          result = JSON.stringify({ ok: false, errorCode: 'SOURCE_CALL_IDENTICAL_REPEAT', message: 'Identical call already answered; its result is in context.' })
        } else {
          sourceCalls += 1; quiet += 1; progress ||= slot.repeatCount === 1
          try { result = input.executeSourceTool ? await input.executeSourceTool(spec.sessionId, action) : JSON.stringify({ ok: false, errorCode: 'SOURCE_TOOLS_UNAVAILABLE' }) } catch (err) {
            result = JSON.stringify({ ok: false, errorCode: 'SOURCE_TOOL_ERROR', message: errText(err, 160) })
          }
        }
      }
      let content = clip(result, MAX_HUNTER_TOOL_RESULT_CHARS)
      if (!nudged && (isSourceCallTool(action.tool) || liveTools.has(action.tool)) && quiet * 2 >= quietWindow) { nudged = true; content += quietNudge(quiet, quietWindow) }
      messages.push({ role: 'assistant', name: callId, content: JSON.stringify({ tool: action.tool, arguments: args }) })
      messages.push({ role: 'tool', name: callId, content })
      turnResults[index] = result
    }
    settleTurnResults(actions, turnResults)
    if (settled) { stopReason = 'settled'; break }
    stallTurns = progress ? 0 : stallTurns + 1
    if (stallTurns >= HUNTER_STALL_TURNS) { stopReason = 'identical_call_stall'; break }
    // Lead-quiet window: repeated distinct source calls with no new lead / observation (re-scaled to budget headroom).
    quietWindow = effectiveQuietWindow(limits.quietBase, limits.phase)
    if (quiet >= quietWindow) { stopReason = 'lead_quiet_window'; break }
    compactTranscript(messages)
  }
  return { leads, observations, summary: summary() }
}

/**
 * Hunter tool allowlist: offered source tools (with a source executor) + offered live wire / verification tools (with
 * a live executor: full-duplex mode) + `submit_specialist_leads` / `complete` (leads still hand off to investigators).
 */
export function resolveHunterToolNames(input: Pick<MultiLensHuntInput, 'executeSourceTool' | 'sourceToolNames' | 'executeLiveTool' | 'liveToolNames'>): string[] {
  const source = input.executeSourceTool ? (input.sourceToolNames ?? []).filter(t => HUNTER_SOURCE_TOOL_NAMES.includes(t)) : []
  const live = input.executeLiveTool ? (input.liveToolNames ?? []).filter(t => HUNTER_LIVE_TOOL_NAMES.includes(t)) : []
  return [...new Set([...source, ...live, ...HUNTER_CONTROL_TOOL_NAMES])]
}

/**
 * Run the 5 class-agnostic Flash hunters in parallel (deterministic topology manifest always produced). Leads stream
 * through `onLead` as each hunter turn accepts them; the returned result is the complete, de-duplicated record.
 */
export async function runMultiLensHunters(input: MultiLensHuntInput): Promise<MultiLensHuntResult> {
  const toolNames = resolveHunterToolNames(input)
  const lenses = HUNTER_LENSES.filter(l => !input.lenses || input.lenses.includes(l.id))
  const manifestOf = (authzLeads: readonly ExecutableLeadInput[]): DomainTopologyManifest => buildDomainTopologyManifest({ routes: input.routes, principals: input.principals, authzLeads })
  let manifestStreamError: string | undefined
  const emitManifest = (m: DomainTopologyManifest): void => { if (!input.onManifest) return; try { input.onManifest(m) } catch (err) { manifestStreamError ??= errText(err, 160) } }
  emitManifest(manifestOf([]))
  let authzModelTouched = false
  const authzInput: MultiLensHuntInput = {
    ...input,
    onLead: lead => {
      input.onLead?.(lead)
      // The manifest only changes when the authz lens first contributes model evidence (source flips to deterministic+model).
      if (!authzModelTouched) { authzModelTouched = true; emitManifest(manifestOf([lead])) }
    },
  }
  const limits: HunterSessionLimits = { phase: startHunterPhaseBudget(input.spendController, resolveHunterBudgetShare(input)), quietBase: resolveHunterQuietWindow(input) }
  const perLens = await Promise.all(lenses.map(lens => runHunterSession({
    sessionId: lens.id, lensId: lens.id, systemPrompt: lens.systemPrompt, brief: renderHuntBrief(lens, input, toolNames),
    defaults: { vulnClass: lens.defaultVulnClass, oracle: lens.defaultOracle }, asset: buildHunterAsset(lens.id, lens.title, input),
  }, lens.id === 'authz_tenancy_sessions' ? authzInput : input, toolNames, limits)))
  const leads = perLens.flatMap(r => r.leads)
  return {
    leads, observations: perLens.flatMap(r => r.observations), summaries: perLens.map(r => r.summary), ...(manifestStreamError ? { manifestStreamError } : {}),
    topology: manifestOf(perLens[lenses.findIndex(l => l.id === 'authz_tenancy_sessions')]?.leads ?? []),
  }
}

// ---- Domain topology (authz lens -> World Builder) -----------------------------------------------------------------

const CREDENTIAL_PATH_RE = /(?:api[-_]?keys?|tokens?|credentials?|secrets?|personal[-_]access|service[-_]accounts?)(?:\/|$)/i
const AUTH_FACTOR_PATTERNS: ReadonlyArray<readonly [string, RegExp]> = [
  ['password', /\/(?:login|signin|sign-in|password)/i], ['totp_2fa', /\/(?:2fa|mfa|totp|otp)/i], ['oauth', /\/(?:oauth|oidc|sso)/i],
  ['magic_link', /\/(?:magic|email-link|verify-email)/i], ['webauthn', /\/(?:webauthn|passkey)/i], ['api_key', /\/api[-_]?keys?/i],
]

/** Deterministic domain topology: persona roles, auth factors, parent -> child entity DAG, credential-minting endpoints. */
export function buildDomainTopologyManifest(input: { readonly routes: readonly GridRoute[]; readonly principals: readonly GridPrincipal[]; readonly authzLeads?: readonly ExecutableLeadInput[] }): DomainTopologyManifest {
  const roles = [...new Set(input.principals.map(p => p.role).filter(Boolean))].sort()
  const factors = new Set<string>(), entities = new Map<string, string | undefined>(), credentialEndpoints = new Set<string>()
  for (const r of input.routes) {
    const path = normalizePathTemplate(r.pathTemplate)
    for (const [factor, re] of AUTH_FACTOR_PATTERNS) if (re.test(path)) factors.add(factor)
    if (r.isMutation && CREDENTIAL_PATH_RE.test(path)) credentialEndpoints.add(`${r.method.toUpperCase()} ${path}`)
    const segs = path.split('/').filter(Boolean)
    let parent: string | undefined
    for (let i = 0; i < segs.length - 1; i += 1) {
      if (PARAM_SEGMENT_RE.test(segs[i]!) || !PARAM_SEGMENT_RE.test(segs[i + 1]!)) continue
      const name = segs[i]!.toLowerCase()
      if (!entities.has(name) || (entities.get(name) === undefined && parent !== undefined)) entities.set(name, parent)
      parent = name
    }
  }
  const modelTouched = (input.authzLeads ?? []).length > 0
  return {
    roles, authFactors: [...factors].sort(),
    entities: [...entities].map(([name, parent]) => ({ name, ...(parent ? { parent } : {}) })),
    derivedCredentialEndpoints: [...credentialEndpoints].sort(),
    source: modelTouched ? 'deterministic+model' : 'deterministic',
  }
}

// ---- Reachability skeptic ------------------------------------------------------------------------------------------

const TEST_ONLY_PATH_RE = /(?:^|\/)(?:__tests__|__mocks__|tests?|spec|specs|fixtures?|e2e|cypress|playwright|stories|storybook)\//i
const TEST_ONLY_FILE_RE = /\.(?:test|spec|stories)\.[cm]?[jt]sx?(?::\d+)?$/i

export interface ReachabilitySkepticResult {
  readonly kept: readonly ExecutableLeadInput[]
  readonly dropped: readonly { readonly id?: string; readonly reason: 'test_only_unreachable' }[]
  readonly rebound: number
}


/** True when the cited handler lives only in test / fixture / story code. */
export function isTestOnlyHandler(handlerFileLine: string | undefined): boolean {
  if (!handlerFileLine) return false
  return TEST_ONLY_PATH_RE.test(handlerFileLine) || TEST_ONLY_FILE_RE.test(handlerFileLine)
}

/**
 * Recall-biased reachability skeptic (runs before any live probe turn is spent). A lead is rebound to the live route
 * that matches its normalized path (method-insensitive fallback), and dropped ONLY when it is provably dead: its
 * handler is test-only code AND it binds to no live route or non-HTTP operation. Everything else is kept.
 */
export function applyReachabilitySkeptic(leads: readonly ExecutableLeadInput[], routes: readonly GridRoute[]): ReachabilitySkepticResult {
  const byKey = new Map<string, GridRoute>(), byPath = new Map<string, GridRoute>()
  for (const r of routes) {
    const p = paramAgnosticPath(r.pathTemplate)
    byKey.set(`${r.method.toUpperCase()} ${p}`, r)
    if (!byPath.has(p)) byPath.set(p, r)
  }
  const kept: ExecutableLeadInput[] = [], dropped: { id?: string; reason: 'test_only_unreachable' }[] = []
  let rebound = 0
  for (const lead of leads) {
    const op = (lead.operationKey ?? '').trim()
    const path = lead.pathTemplate ? paramAgnosticPath(lead.pathTemplate) : ''
    const exact = lead.method && path ? byKey.get(`${lead.method.toUpperCase()} ${path}`) : undefined
    const loose = !exact && path ? byPath.get(path) : undefined
    const live = Boolean(exact || loose || NON_HTTP_OPERATION_RE.test(op))
    if (!live && isTestOnlyHandler(lead.handlerFileLine)) { dropped.push({ ...(lead.id ? { id: lead.id } : {}), reason: 'test_only_unreachable' }); continue }
    if (!lead.origin && (exact ?? loose)) { kept.push({ ...lead, origin: (exact ?? loose)!.origin }); rebound += 1; continue }
    kept.push(lead)
  }
  return { kept, dropped, rebound }
}

// ---- Live-feedback sibling re-hunter -------------------------------------------------------------------------------

export interface SiblingReHuntTrigger {
  readonly kind: 'confirmed' | 'guard_quirk'
  readonly operationKey: string
  readonly method?: string
  readonly pathTemplate?: string
  readonly vulnClass: string
  readonly targetOracle: LeadOracleKind
  readonly handlerFileLine?: string
  readonly antipattern?: string
}

export interface SiblingReHuntInput extends Omit<MultiLensHuntInput, 'lenses' | 'codeAuditHypotheses' | 'obligations' | 'authXRay'> {
  readonly trigger: SiblingReHuntTrigger
  /** Operation keys already confirmed or queued (never re-enqueued). */
  readonly knownOperationKeys?: ReadonlySet<string>
}

const shapeOf = (path: string): string => path.split('/').filter(Boolean).map(s => (PARAM_SEGMENT_RE.test(s) ? '{}' : '*')).join('/')

/**
 * Sibling re-hunter: deterministic same-shape siblings (same method + path shape, different resource) are enqueued
 * immediately; when a model and source tools are available, a focused session searches the repo for every handler
 * sharing the confirmed antipattern and submits them as leads.
 */
export async function reHuntSiblings(input: SiblingReHuntInput): Promise<{ readonly leads: readonly ExecutableLeadInput[]; readonly summary?: HunterSessionSummary }> {
  const t = input.trigger, known = input.knownOperationKeys ?? new Set<string>(), personas = input.principals.map(p => p.id)
  const method = (t.method ?? t.operationKey.split(/\s+/)[0] ?? '').toUpperCase()
  const path = t.pathTemplate ? normalizePathTemplate(t.pathTemplate) : ''
  const leads: ExecutableLeadInput[] = [], seen = new Set<string>([t.operationKey, ...known])
  if (path) {
    const shape = shapeOf(path)
    for (const r of input.routes) {
      const p = normalizePathTemplate(r.pathTemplate), key = `${r.method.toUpperCase()} ${p}`
      if (seen.has(key) || r.method.toUpperCase() !== method || p === path || shapeOf(p) !== shape) continue
      seen.add(key)
      leads.push({
        id: `sibling_${leads.length + 1}_${key}`, operationKey: key, origin: r.origin, method: r.method.toUpperCase(), pathTemplate: p,
        vulnClass: t.vulnClass, targetOracle: t.targetOracle, requiredPersonas: personas, evidenceStrength: 0.75, specialistId: 'sibling_rehunt',
        summary: `Sibling of ${t.kind} ${t.operationKey} (same method + path shape)${t.antipattern ? `: ${t.antipattern}` : ''}`,
      })
    }
  }
  const toolNames = resolveHunterToolNames(input)
  if (!input.turnDriver || !toolNames.some(isSourceCallTool)) return { leads }
  const brief = [
    `A ${t.kind === 'confirmed' ? 'confirmed finding' : 'live guard quirk'} was observed on ${t.operationKey} (${t.vulnClass}${t.handlerFileLine ? ` at ${t.handlerFileLine}` : ''}).`,
    t.antipattern ? `Antipattern: ${t.antipattern}` : 'Identify the code antipattern responsible first.',
    'Search the repository for EVERY other handler sharing the same antipattern (same helper, same missing guard, same unsafe call) and submit each one bound to its live operationKey.',
    `Already known (skip): ${[...seen].slice(0, 200).join(', ') || '(none)'}`,
  ].join('\n')
  const session = await runHunterSession({
    sessionId: 'sibling_rehunt', lensId: 'sibling_rehunt', systemPrompt: HUNTER_LENSES.find(l => l.id === 'wildcard_free_cook')!.systemPrompt, brief,
    defaults: { vulnClass: t.vulnClass, oracle: t.targetOracle }, asset: buildHunterAsset('sibling_rehunt', 'Sibling Re-Hunt', input),
  }, input, toolNames, { phase: startHunterPhaseBudget(input.spendController, resolveHunterBudgetShare(input)), quietBase: resolveHunterQuietWindow(input) })
  for (const l of session.leads) if (l.operationKey && !seen.has(l.operationKey)) { seen.add(l.operationKey); leads.push(l) }
  return { leads, summary: session.summary }
}
