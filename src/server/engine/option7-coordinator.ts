/** V9-B Option 7 Coordinator — Crown-Jewel / v10 Lead Market engine over ProxyGrid, ContextForkManager, EvidenceBus & confirmation kernel. */
import { createHash } from 'node:crypto'
import { countNextActionsByOrigin, normalizeEdgeProtectedOrigins, rankWave2Candidates } from './wave2-priority.ts'
import { triageCrownJewelAssets, type CodeAuditHypothesis, type CrownJewelAsset, type SecurityInvariant, type SecurityInvariantKind } from './asset-triage.ts'
import { analyzeRepoAuthXRay, renderAuthXRayBrief, type AuthXRayReport } from './auth-xray.ts'
import { buildBrowserDiscoverySessionOptions, createProxyWiredBrowserSession, type BrowserAuthCookie, type BrowserCaptureSnapshot } from './browser-proxy-bridge.ts'
import { computeBudgetGovernedTurnCap, isPolicyOnlySummary, V9_MAX_POLICY_ONLY_TURN_CREDIT, V9BrokerPolicyRejection } from './broker-policy.ts'
import type { DataAccessObligation, GraphqlSdlOperation } from '../discovery/audit/data-access-obligations.ts'
import type { MissingRoleGuardLead } from '../discovery/audit/policy-model-extractor.ts'
import { isV10MatrixSweepEnabled, type MatrixSweepResult } from './matrix-sweep.ts'
import { resolveMatrixSweepActors, runOption7MatrixSweepPipeline } from './matrix-sweep-confirm.ts'
import { renderOriginRouteDirectory, type ExecutableLeadInput, type LeadMarketSnapshot } from './lead-market.ts'
import { applyLiveWorldStateAndDigest, ConfirmedEndpointLedger, countUnconfirmedMutationKeys, renderConfirmedStatusDigest, wrapConfirmedSubmitVerifyScript } from './confirmed-endpoint-ledger.ts'
import { executeOracleToolAction, isOracleToolAction, type Option7OracleHandlers } from './oracle-tool-handlers.ts'
import { executeLeadMarketSweep } from './specialist-auditors.ts'
import { isV10LeadMarketEnabled, type SpendControllerTelemetry } from './spend-controller.ts'
import { isAuthInfraRoute, type BrokerSendFn, type CapabilityUnlockEvent } from './capability-matrix-prober.ts'
import { CausalChainAutoCompiler, type BrokerExchangeRecord, type CapabilityNodeRecord, type CausalAutoCompilerOptions, type CausalChainCompileInput, type CompiledReplayDraft, type DerivedCryptoBindingRecord } from './causal-autocompiler.ts'
import type { NamedSecret } from '../redact.ts'
import { ContextForkManager, type ContextMessage } from './context-fork.ts'
import { compactBranchDeltaMessages } from './branch-compaction.ts'
import { assistantOutputOf, createTurnEmitter, toTurnEntry, type Option7TurnEntry, type Option7TurnRecord } from './live-transcript-writer.ts'
import { EvidenceBus, type EvidenceBusStats } from './evidence-bus.ts'
import { NegativeKnowledgeCache, normalizePathTemplate } from './negative-knowledge.ts'
import { createBranchSecondPersonaTracker } from './idor-prompt-helpers.ts'
import { createVerifyDedupLedger, extractNextActionResponseCapture, isAssetFullyConfirmedForWave2, renderVerifyCorroboratedReminder, type RuntimeServerAction } from './probing-helpers.ts'
import { ProxyGrid, type GridPrincipal, type GridRoute, type PrincipalScopePolicy } from './proxy-grid.ts'
import { createResponsesModelClient } from './option7-model-client.ts'
import { correlateServiceOrigins, renderAssetOwnerSystemPrompt, renderEvidenceBusDigest } from './prompt-views.ts'
import { ProviderCircuitBreakerRouter, type ProviderCircuitRouterSnapshot } from './provider-circuit-breaker.ts'
import { ResourceIsolationLedger } from './resource-isolation.ts'
import { extractAuthXRayCodeSlices } from './source-tools.ts'
import { consumeSourceCallSlot, createSourceCallBudgetState, isSourceCallBudgetBlocked, MAX_SOURCE_CALLS_PER_ASSET, recordSourceBudgetWireProgress, renderSourceCapNudge, setSourceCallBudgetLimit, SOURCE_CALL_TOOLS, type SourceCallBudgetState } from './source-call-budgets.ts'
import { bindingForTransport, extractMintedCandidates, selectAutoVerifyCandidates, type GridCapabilityTransport } from './option7-helpers.ts'
import { executeInvestigatorAction, isRunStopError, type AuthXRayState, type Option7ToolContext, type Option7ToolCounts } from './option7-tools.ts'

export interface EngineHttpRequest {
  readonly origin: string; readonly method: string; readonly path: string
  readonly headers: Readonly<Record<string, string>>; readonly query?: Readonly<Record<string, string>>
  readonly body?: string; readonly principalId?: string; readonly capabilityId?: string
}
export interface EngineHttpResponse {
  readonly status: number; readonly exchangeId: string; readonly headers?: Readonly<Record<string, string>>
  readonly bodyText?: string; readonly stateMutated?: boolean; readonly crossTenantData?: boolean; readonly durationMs?: number
}
export type Option7HttpTransport = (req: EngineHttpRequest) => Promise<EngineHttpResponse>
export interface EngineRaceBurstRequest extends EngineHttpRequest { readonly count: number; readonly timeoutMs?: number }
/** Scoped synchronized-burst seam (live: broker `executeRaceBurst`); returns one response per request actually sent. */
export type Option7RaceTransport = (req: EngineRaceBurstRequest) => Promise<readonly EngineHttpResponse[]>
export type RawResponseCapture = { readonly body: string; readonly headers: Readonly<Record<string, string>>; readonly secrets?: readonly NamedSecret[] }
/** Host-private pre-redaction captures (capability minting only); a WeakMap is never serialized or model-visible. */
const RAW_CAPTURES = new WeakMap<EngineHttpResponse, RawResponseCapture>()
export function attachRawCapture(res: EngineHttpResponse, raw: RawResponseCapture | null): EngineHttpResponse { if (raw) RAW_CAPTURES.set(res, raw); return res }

export type InvestigatorAction =
  | ({ readonly tool: 'http_send'; readonly callId?: string } & HttpSendArgs)
  | ({ readonly tool: 'hmac_sign'; readonly callId?: string } & HmacSignArgs)
  | ({ readonly tool: 'race_burst'; readonly callId?: string } & RaceBurstArgs)
  | { readonly tool: 'fork_branch'; readonly callId?: string; readonly reason: string; readonly directive?: string }
  | { readonly tool: 'verify_chain'; readonly callId?: string; readonly terminalExchangeId?: string; readonly invariant?: string; readonly hypothesis?: string }
  | { readonly tool: 'verify_corroborated'; readonly callId?: string; readonly kind: 'sca_corroborated_cve' | 'signed_url_upload_policy' | 'xff_ratelimit_bypass'; readonly advisoryId?: string; readonly packageName?: string; readonly expectedRoutePattern?: string; readonly handlerFile?: string; readonly handlerSymbol?: string; readonly liveExchangeId?: string; readonly negativeControlExchangeId?: string; readonly baselineExchangeIds?: readonly string[]; readonly spoofedExchangeId?: string; readonly spoofedFollowUpExchangeId?: string; readonly postSpoofControlExchangeId?: string }
  | { readonly tool: 'read_source'; readonly callId?: string; readonly path: string; readonly startLine?: number; readonly endLine?: number }
  | { readonly tool: 'grep_source'; readonly callId?: string; readonly query: string; readonly pathPrefix?: string; readonly maxMatches?: number }
  | { readonly tool: 'repo_bash'; readonly callId?: string; readonly command: string; readonly cwd?: string; readonly timeoutMs?: number }
  | { readonly tool: 'mint_canary'; readonly callId?: string; readonly label?: string; readonly purpose?: string; readonly origin?: string }
  | { readonly tool: 'check_canary'; readonly callId?: string; readonly token: string }
  | { readonly tool: 'browser_verify'; readonly callId?: string; readonly url?: string; readonly origin?: string; readonly path?: string; readonly principalId?: string; readonly waitForSelector?: string; readonly expectedSentinel?: string; readonly timeoutMs?: number }
  | { readonly tool: 'submit_verify_script'; readonly callId?: string; readonly script: string; readonly title?: string; readonly vulnClass?: string; readonly leadId?: string; readonly timeoutMs?: number }
  | { readonly tool: 'submit_specialist_leads'; readonly callId?: string; readonly leads: ReadonlyArray<Readonly<Record<string, unknown>>> }
  | { readonly tool: 'complete'; readonly callId?: string; readonly summary?: string }

interface HttpSendArgs {
  readonly principalId: string; readonly origin: string; readonly method: string; readonly path: string
  readonly headers?: Readonly<Record<string, string>>; readonly query?: Readonly<Record<string, string>>
  readonly body?: string; readonly duplicateKeyEntries?: ReadonlyArray<readonly [string, unknown]>; readonly capabilityId?: string
}
interface HmacSignArgs {
  readonly capabilityId: string; readonly message: string
  readonly algorithm?: 'sha256' | 'sha512'; readonly encoding?: 'hex' | 'base64'
}
interface RaceBurstArgs {
  readonly principalId: string; readonly url: string; readonly method?: string
  readonly headers?: Readonly<Record<string, string>>; readonly body?: string; readonly capabilityId?: string
  readonly count?: number; readonly duplicateKeyEntries?: ReadonlyArray<readonly [string, unknown]>
}
export interface Option7FactRecord {
  readonly kind: 'auth' | 'endpoint' | 'note' | 'policy_gap'; readonly origin: string; readonly summary: string; readonly data?: Record<string, unknown>
}
export interface Option7TurnRequest {
  readonly asset: CrownJewelAsset; readonly branchId: string; readonly turn: number
  readonly messages: readonly ContextMessage[]; readonly toolNames: readonly string[]; readonly role?: 'tactical' | 'reasoning'
}
export type Option7TurnDriver = (request: Option7TurnRequest) => Promise<readonly InvestigatorAction[]>
export interface Option7VerifyRequest { readonly draft: CompiledReplayDraft; readonly asset: CrownJewelAsset; readonly invariant: SecurityInvariant; readonly replay: Option7HttpTransport }
export interface Option7VerifyVerdict { readonly verified: boolean; readonly reason: string; readonly evidence?: Readonly<Record<string, string | number | boolean>> }
export type Option7Verifier = (request: Option7VerifyRequest) => Promise<Option7VerifyVerdict>
export interface Option7ModelClient { requestTurn(input: { system: string; messages: readonly ContextMessage[] }): Promise<readonly InvestigatorAction[]> }
export interface Option7BrowserLaunch {
  readonly allowedOrigins: readonly string[]; readonly entryUrls: readonly string[]; readonly extraHTTPHeaders?: Readonly<Record<string, string>>
  readonly cookies?: readonly BrowserAuthCookie[]; readonly initScript?: string; readonly personaLabel?: string; readonly secrets?: readonly NamedSecret[]
}

export interface Option7EngineDeps {
  readonly runId: string; readonly routes: readonly GridRoute[]; readonly principals: readonly GridPrincipal[]
  readonly transport: Option7HttpTransport; readonly verifier: Option7Verifier; readonly corroboratedVerifier?: import('./corroborated-verify.ts').Option7CorroboratedVerifier | null; readonly allowedOrigins?: readonly string[]
  readonly turnDriver?: Option7TurnDriver | null; readonly modelEndpoint?: string | null; readonly modelName?: string
  readonly modelTransport?: Option7HttpTransport | null; readonly modelProviderIds?: readonly string[]
  readonly repoDir?: string | null; readonly repoBash?: import('./repo-bash.ts').RepoBashExecutor | null; readonly browser?: Option7BrowserLaunch | null
  readonly precomputedAuthXRay?: AuthXRayReport | null
  readonly codeAuditHypotheses?: readonly CodeAuditHypothesis[]; readonly runtimeServerActions?: readonly RuntimeServerAction[]
  readonly negativeCache?: NegativeKnowledgeCache | null; readonly principalScopePolicy?: PrincipalScopePolicy | readonly string[]
  readonly maxAssets?: number; readonly assetConcurrency?: number; readonly maxTurnsPerBranch?: number
  readonly maxConcurrentBranches?: number; readonly maxForkDepth?: number; readonly compileMaxDepth?: number
  readonly draftCompiler?: (input: CausalChainCompileInput, options?: CausalAutoCompilerOptions) => CompiledReplayDraft
  readonly raceBurstCount?: number; readonly raceTimeoutMs?: number; readonly raceTransport?: Option7RaceTransport | null
  readonly signal?: AbortSignal; readonly shouldStop?: () => string | null; readonly now?: () => number
  readonly onFact?: (fact: Option7FactRecord) => void; readonly onTurn?: (record: Option7TurnRecord) => void; readonly onEvent?: (kind: string, message: string, detail: Record<string, unknown>) => void
  readonly deadlineMs?: number; readonly runStartedAtMs?: number; readonly budgetUsd?: number; readonly spentUsd?: () => number; readonly maxTotalTurns?: number
  readonly edgeProtectedOrigins?: readonly string[]; readonly oracleHandlers?: Option7OracleHandlers | null
  readonly dataAccessObligations?: readonly DataAccessObligation[]; readonly policyLeads?: readonly MissingRoleGuardLead[]; readonly sdlOperations?: readonly GraphqlSdlOperation[]; readonly leadMarketEnabled?: boolean; readonly hasReasoningPool?: boolean; readonly requestBudget?: number
  /** V10-P2 (default-OFF `KOVO_V10_MATRIX_SWEEP`) deterministic path/ID matrix inputs; absent keeps the engine byte-identical. */
  readonly wireCatalog?: import('./wire-template-catalog.ts').WireTemplateCatalog | null; readonly personaLedger?: import('./persona-object-ledger.ts').PersonaObjectLedger | null; readonly workflowPlans?: readonly import('./workflow-synthesizer.ts').WorkflowPlan[]; readonly matrixSweepEnabled?: boolean; readonly onMatrixConfirmed?: (outcome: import('../verify/inline/matrix-tenancy-corroborator.ts').MatrixTenancyCorroborationOutcome) => { readonly findingId: string; readonly created: boolean } | void
  readonly initialWorldState?: string; readonly renderWorldState?: (() => string) | null // live Persona World State, re-read every turn
}

export interface Option7Wave2Stats { readonly rounds: number; readonly slices: number; readonly turns: number; readonly turnCap: number | null; readonly skippedReason?: string; readonly policyOnlyTurns?: number }

export interface Option7ConfirmedFinding {
  readonly findingId: string; readonly assetId: string; readonly invariantKind: SecurityInvariantKind
  readonly principalId: string; readonly draftId: string; readonly summary: string
  readonly terminal: { readonly origin: string; readonly method: string; readonly path: string; readonly impactTier: string }
  readonly verifierReason: string
}

export interface Option7ToolMixCounts {
  readonly http_send: number; readonly hmac_sign: number; readonly read_source: number; readonly grep_source: number; readonly repo_bash: number; readonly verify_chain: number; readonly fork_branch: number; readonly race_burst: number
  readonly code_graph?: number; readonly mint_canary?: number; readonly check_canary?: number; readonly browser_verify?: number; readonly submit_verify_script?: number; readonly verify_corroborated?: number
}

export interface Option7RunResult {
  readonly runId: string; readonly assets: readonly CrownJewelAsset[]
  readonly forksCreated: number; readonly prefixCachePreservedCount: number; readonly negativeCacheHits: number
  readonly capabilityUnlocks: number; readonly raceBurstsExecuted: number; readonly autoCompiledDrafts: number
  readonly confirmedFindings: readonly Option7ConfirmedFinding[]; readonly policyDenials: number
  readonly toolCounts: Option7ToolMixCounts
  readonly authXRaySummary: {
    readonly filesScanned: number; readonly totalRoutes: number; readonly asymmetryCount: number
    readonly highSeverityAsymmetryCount: number; readonly crossServiceEdgeCount: number
    readonly guardConsistencyRatio: number; readonly briefChars: number; readonly error?: string
  } | null
  readonly browserEndpointsDiscovered: number; readonly circuitBreakerSnapshot: ProviderCircuitRouterSnapshot
  readonly busStats: EvidenceBusStats; readonly turnsExecuted: number; readonly notes: readonly string[]; readonly wave2?: Option7Wave2Stats
  readonly leadMarket?: LeadMarketSnapshot; readonly spendController?: SpendControllerTelemetry; readonly matrixSweep?: MatrixSweepResult
}

const BASE_TOOL_NAMES: readonly string[] = ['http_send', 'hmac_sign', 'race_burst', 'fork_branch', 'verify_chain', 'verify_corroborated', 'complete']
const ORACLE_TOOL_NAMES: readonly string[] = ['mint_canary', 'check_canary', 'browser_verify', 'submit_verify_script', 'code_graph']
const WHITEBOX_TOOL_NAMES: readonly string[] = [...BASE_TOOL_NAMES, 'read_source', 'grep_source'], REPO_BASH_TOOL_NAMES: readonly string[] = [...WHITEBOX_TOOL_NAMES, 'repo_bash']
const DEFAULT_ASSET_CONCURRENCY = 4, DEFAULT_TURNS_PER_BRANCH = 8, MAX_TRACE_BYTES = 16 * 1024, DELTA_COMPACT_THRESHOLD = 16
const WAVE2_MIN_WALL_FRACTION = 0.25, WAVE2_MIN_USD_FRACTION = 0.2, WAVE2_MAX_BRANCHES = 4, WAVE2_MAX_SLICE_TURNS = 20, WAVE2_MAX_ROUNDS = 3
const WAVE2_MIN_TURNS_PER_BRANCH = 12, WORLD_STATE_HEADER = '## Persona World State', EMPTY_TURN_NOTE = { text: '[host] model turn returned no tool calls.' }, LEAD_MARKET_TURN_RESULT = '{"ok":true,"handledBy":"lead_market"}'
/** Tools outside a lead-market turn's offered vocabulary are never executed; the durable transcript must say so, never a fabricated success. */
const leadMarketNotOfferedResult = (tool: string): string => JSON.stringify({ ok: false, error: 'TOOL_NOT_OFFERED', handledBy: 'lead_market', detail: `${tool.slice(0, 64)} is not offered on this lead-market turn; it was ignored and not executed` })
type AssetActivity = { sourceBudget: SourceCallBudgetState; mutations: number; verifyCalls: number; nudged: boolean; verifyRejects: string[]
  mutation2xx: Set<string>; minted: Set<string>; origins: Set<string>; raceAnomalies: number; recent: string[]; wave2Slices: number; scoreAtLastSlice: number; authBoundary: Set<string> }
const finiteNum = (v: unknown): number | undefined => (typeof v === 'number' && Number.isFinite(v) ? v : undefined)
const pushBounded = (list: string[], item: string, max: number): void => { list.push(item); if (list.length > max) list.splice(0, list.length - max) }
const splitOrigin = (raw: string): { origin: string; path: string } => { try { const u = new URL(raw.trim()); return { origin: u.origin.toLowerCase(), path: u.pathname } } catch { return { origin: '', path: '' } } }
const MUTATION_VERBS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])
const valueDigest = (value: string): string => `sha256:${createHash('sha256').update(value, 'utf8').digest('hex').slice(0, 12)}`

function normalizeApprovedOrigins(deps: Option7EngineDeps): readonly string[] {
  const raw = deps.allowedOrigins && deps.allowedOrigins.length > 0 ? deps.allowedOrigins : [...deps.routes.map(r => r.origin), ...(deps.browser?.allowedOrigins ?? [])]
  const out = new Set<string>()
  for (const item of raw) {
    if (typeof item !== 'string') continue
    const t = item.trim()
    if (!t.startsWith('http://') && !t.startsWith('https://')) continue
    try { out.add(new URL(t).origin.toLowerCase()) } catch { /* ignore */ }
  }
  return [...out]
}

/** Run the complete Option 7 v9 engine for one authorized scan run. */
export const runOption7V9Engine = (deps: Option7EngineDeps): Promise<Option7RunResult> => new Option7Engine(deps).run()

class Option7Engine implements Option7ToolContext {
  readonly deps: Option7EngineDeps; readonly now: () => number; readonly bus: EvidenceBus; readonly grid: ProxyGrid
  readonly ledger = new ResourceIsolationLedger(); readonly forks: ContextForkManager; readonly circuit: ProviderCircuitBreakerRouter
  readonly compiler: CausalChainAutoCompiler; readonly allowedOrigins: readonly string[]
  readonly vault = new Map<string, { value: string; transport: GridCapabilityTransport }>()
  readonly exchanges: BrokerExchangeRecord[] = []; readonly capabilityNodes: CapabilityNodeRecord[] = []
  readonly confirmed: Option7ConfirmedFinding[] = []; readonly notes: string[] = []
  /** C10-A: one `verify_chain` dedup ledger & v10 confirmed-endpoint ledger per run (never per wave/branch). */
  readonly verifyDedup = createVerifyDedupLedger(); readonly confirmedEndpoints = new ConfirmedEndpointLedger()
  readonly counts: Option7ToolCounts = {
    forksCreated: 0, prefixCachePreservedCount: 0, negativeCacheHits: 0, capabilityUnlocks: 0,
    raceBurstsExecuted: 0, autoCompiledDrafts: 0, policyDenials: 0, turnsExecuted: 0,
  }
  private readonly toolCounts = { http_send: 0, hmac_sign: 0, read_source: 0, grep_source: 0, repo_bash: 0, verify_chain: 0, fork_branch: 0, race_burst: 0, code_graph: 0, mint_canary: 0, check_canary: 0, browser_verify: 0, submit_verify_script: 0, verify_corroborated: 0 }
  private readonly modelClient: Option7ModelClient | null; private readonly hasSourceTools: boolean
  private readonly activeToolNames: readonly string[]; private readonly pendingBranchHints = new Map<string, string[]>()
  private readonly assetActivity = new Map<string, AssetActivity>(); private readonly policyBlockedCaps = new Set<string>()
  private readonly assetPrefixes = new Map<string, readonly ContextMessage[]>(); private readonly branchDigestVersion = new Map<string, number>()
  private liveRoutes: readonly GridRoute[] = []; private matrixRemainingLeads: readonly ExecutableLeadInput[] = []; private startedAtMs = 0; private turnCeiling = Number.POSITIVE_INFINITY; private policyOnlyTurns = 0
  private wave2: { rounds: number; slices: number; turns: number; turnCap: number | null; skippedReason?: string } = { rounds: 0, slices: 0, turns: 0, turnCap: null }
  private leadMarketResult?: LeadMarketSnapshot; private spendResult?: SpendControllerTelemetry; private matrixSweepResult?: MatrixSweepResult
  private readonly succeededGets = new Map<string, Map<string, { status: number; exchangeId: string }>>()
  private readonly verifiedExchangeIds = new Set<string>(); private readonly hostExchangeIds = new Map<string, string>()
  private readonly mintedValues = new Set<string>(); private serviceOriginMap: Record<string, readonly string[]> = {}
  private authXRayState: AuthXRayState = { report: null, brief: '', error: undefined }
  private browserEndpointCount = 0; private exchangeSeq = 0; private capabilitySeq = 0; private callSeq = 0; private worldStateFailed = false
  private readonly emitTurn = createTurnEmitter(() => this.deps.onTurn, note => this.notes.push(note))

  constructor(deps: Option7EngineDeps) {
    this.deps = deps
    this.now = deps.now ?? (() => Date.now())
    if (deps.negativeCache !== undefined && deps.negativeCache !== null && !(deps.negativeCache instanceof NegativeKnowledgeCache)) {
      throw new TypeError('Option 7 deps.negativeCache must be a NegativeKnowledgeCache instance (fail-closed).')
    }
    this.allowedOrigins = normalizeApprovedOrigins(deps)
    this.hasSourceTools = typeof deps.repoDir === 'string' && deps.repoDir.trim().length > 0
    const baseTools = !this.hasSourceTools ? BASE_TOOL_NAMES : deps.repoBash ? REPO_BASH_TOOL_NAMES : WHITEBOX_TOOL_NAMES
    this.activeToolNames = deps.oracleHandlers ? [...baseTools, ...ORACLE_TOOL_NAMES.filter(n => n !== 'code_graph' || (this.hasSourceTools && deps.oracleHandlers?.codeGraph))] : baseTools
    this.bus = new EvidenceBus({ runId: deps.runId })
    this.grid = new ProxyGrid({ runId: deps.runId })
    this.forks = new ContextForkManager({
      runId: deps.runId, maxConcurrentBranches: deps.maxConcurrentBranches ?? Math.max(6, this.assetConcurrency() * 2),
      ...(deps.maxForkDepth !== undefined ? { maxForkDepth: deps.maxForkDepth } : {}), now: this.now,
    })
    this.circuit = new ProviderCircuitBreakerRouter({ now: this.now })
    this.compiler = new CausalChainAutoCompiler(deps.compileMaxDepth !== undefined ? { maxDepth: deps.compileMaxDepth } : {})
    if (!deps.turnDriver && !deps.modelEndpoint) {
      throw new TypeError('runOption7V9Engine requires a turnDriver or a modelEndpoint (no silent fallback).')
    }
    this.modelClient = deps.turnDriver ? null : createResponsesModelClient({
      endpoint: deps.modelEndpoint!, modelName: deps.modelName ?? 'kovo-v9-option7',
      transport: deps.modelTransport ?? deps.transport,
      toolDeclarations: this.activeToolNames.map(name => ({ type: 'function', name, description: `Option 7 investigator tool ${name}` })),
      select: () => {
        const ids = this.deps.modelProviderIds ?? ['v9-primary']
        const decision = this.circuit.orderCandidates(ids.map(id => ({ id })), { investigatorId: 'v9-option7' })
        const providerId = decision.ordered[0]?.id ?? ids[0]!
        return { providerId, probe: decision.probeProviderId === providerId }
      },
      recordSuccess: providerId => this.circuit.recordSuccess(providerId, { investigatorId: 'v9-option7' }),
      recordFailure: (providerId, input) => this.circuit.recordFailure(providerId, input),
    })
  }

  async run(): Promise<Option7RunResult> {
    try {
      this.startedAtMs = this.now()
      this.seedGrid()
      this.authXRayState = this.runAuthXRay()
      const browserSnapshot = await this.runBrowserDiscovery()
      this.browserEndpointCount = browserSnapshot?.endpoints.length ?? 0
      const browserRoutes: GridRoute[] = (browserSnapshot?.endpoints ?? []).map(ep => ({
        routeKey: `${ep.origin.toLowerCase()} ${ep.method.toUpperCase()} ${ep.pathTemplate}`, origin: ep.origin.toLowerCase(),
        method: ep.method.toUpperCase(), pathTemplate: ep.pathTemplate, authSchemes: [],
        isMutation: ['POST', 'PUT', 'PATCH', 'DELETE'].includes(ep.method.toUpperCase()), isAuthInfra: false, authoritative: true,
      }))
      this.liveRoutes = [...this.deps.routes, ...browserRoutes]; this.confirmedEndpoints.setKnownRoutes(this.liveRoutes)
      this.serviceOriginMap = correlateServiceOrigins({ allowedOrigins: this.allowedOrigins, liveRoutes: this.liveRoutes, authXRay: this.authXRayState.report })
      const matrixLeads = await this.runMatrixSweep()
      const assets = triageCrownJewelAssets({
        routes: this.deps.routes, authXRay: this.authXRayState.report, browserSnapshot,
        ...(this.deps.codeAuditHypotheses?.length ? { codeAuditHypotheses: this.deps.codeAuditHypotheses } : {}),
        principals: this.deps.principals, ...(this.deps.maxAssets !== undefined ? { maxAssets: this.deps.maxAssets } : {}),
        ...(this.deps.edgeProtectedOrigins?.length ? { edgeProtectedOrigins: this.deps.edgeProtectedOrigins } : {}), ...(this.deps.runtimeServerActions?.length ? { runtimeServerActions: this.deps.runtimeServerActions } : {}),
      })
      if (this.deps.leadMarketEnabled ?? isV10LeadMarketEnabled()) {
        const sweep = await executeLeadMarketSweep({
          routes: this.liveRoutes, principals: this.deps.principals, allowedOrigins: this.allowedOrigins, authXRay: this.authXRayState.report,
          ...(this.deps.dataAccessObligations ? { obligations: this.deps.dataAccessObligations } : {}), ...(this.deps.codeAuditHypotheses ? { codeAuditHypotheses: this.deps.codeAuditHypotheses } : {}), ...(this.deps.workflowPlans?.length ? { workflowPlans: this.deps.workflowPlans } : {}), ...(matrixLeads.length > 0 ? { seedLeads: matrixLeads } : {}),
          ...(this.deps.turnDriver ? { turnDriver: this.recordedLeadMarketDriver(this.deps.turnDriver) } : {}), ...(this.deps.budgetUsd !== undefined ? { budgetUsd: this.deps.budgetUsd } : {}),
          ...(this.deps.spentUsd ? { spentUsd: this.deps.spentUsd } : {}), ...(this.deps.deadlineMs !== undefined ? { deadlineMs: this.deps.deadlineMs } : {}),
          startedAtMs: finiteNum(this.deps.runStartedAtMs) ?? this.startedAtMs, now: this.now, ...(this.deps.requestBudget !== undefined ? { requestBudget: this.deps.requestBudget } : {}),
          ...(this.deps.hasReasoningPool !== undefined ? { hasReasoningPool: this.deps.hasReasoningPool } : {}), ...(this.deps.signal ? { signal: this.deps.signal } : {}),
          ...(this.deps.shouldStop ? { shouldStop: this.deps.shouldStop } : {}), ...(this.deps.oracleHandlers?.submitVerifyScript ? { submitVerifyScript: wrapConfirmedSubmitVerifyScript(this.deps.oracleHandlers.submitVerifyScript, this.confirmedEndpoints, () => `v10_script_${this.confirmed.length + 1}`) } : {}),
          onNote: n => this.notes.push(n),
          runFocusedAsset: async focusedAsset => {
            const cBefore = this.confirmed.length, exBefore = this.exchanges.length; await this.runAssetOwner(focusedAsset)
            const act = this.assetActivity.get(focusedAsset.assetId)
            return { confirmedDelta: this.confirmed.length - cBefore, kernelRejectReasons: [...(act?.verifyRejects ?? [])], failedTrace: this.exchanges.slice(exBefore).map(ex => ({ exchangeId: ex.exchangeId, method: ex.method, origin: ex.origin, path: ex.path, status: ex.status, ...(ex.personaId ? { principalId: ex.personaId } : {}) })) }
          },
        })
        this.leadMarketResult = sweep.market; this.spendResult = sweep.spend
        return this.buildResult(sweep.assets.length > 0 ? sweep.assets : assets, browserSnapshot)
      }
      let assetsSucceeded = 0, nextIdx = 0
      const assetErrors: Array<{ assetId: string; error: unknown }> = []
      const worker = async (): Promise<void> => {
        while (nextIdx < assets.length) {
          if (this.checkStopReason() !== null) return
          const asset = assets[nextIdx++]!
          try {
            await this.runAssetOwner(asset)
            assetsSucceeded += 1
            this.emitFact({
              kind: 'note', origin: this.preferredOriginForAsset(asset),
              summary: `Asset '${asset.assetId}' (${asset.category}) sweep completed (${this.confirmed.length} confirmed finding(s) run-wide).`,
              data: { assetId: asset.assetId, category: asset.category, turnsExecuted: this.counts.turnsExecuted },
            })
          } catch (err) {
            if (isRunStopError(this, err)) return
            const msg = (err instanceof Error ? err.message : String(err)).slice(0, 220)
            this.notes.push(`asset '${asset.assetId}' isolated error: ${msg}`)
            assetErrors.push({ assetId: asset.assetId, error: err })
          }
        }
      }
      await Promise.all(Array.from({ length: Math.min(assets.length, this.assetConcurrency()) }, () => worker()))
      if (this.checkStopReason() === null) await this.runWave2(assets)
      if (assetsSucceeded === 0 && this.counts.turnsExecuted === 0 && assetErrors.length > 0 && this.checkStopReason() === null) throw assetErrors[0]!.error
      return this.buildResult(assets, browserSnapshot)
    } finally {
      this.ledger.dispose(); this.forks.dispose(); this.bus.dispose(); this.grid.dispose(); this.deps.oracleHandlers?.codeGraph?.dispose()
      this.vault.clear(); this.mintedValues.clear(); this.pendingBranchHints.clear(); this.assetActivity.clear(); this.assetPrefixes.clear(); this.branchDigestVersion.clear(); this.confirmedEndpoints.clear(); this.matrixRemainingLeads = []; this.succeededGets.clear(); this.verifiedExchangeIds.clear()
      this.exchanges.length = 0; this.capabilityNodes.length = 0
    }
  }

  private seedGrid(): void {
    for (const principal of this.deps.principals) this.grid.registerPrincipal(principal)
    const coveredOrigins = new Set<string>()
    for (const route of this.deps.routes) {
      const origin = route.origin.trim().toLowerCase(); coveredOrigins.add(origin)
      const candidate: GridRoute = { routeKey: route.routeKey, origin, method: route.method, pathTemplate: route.pathTemplate, authSchemes: route.authSchemes, isMutation: route.isMutation, isAuthInfra: route.isAuthInfra || isAuthInfraRoute(route), authoritative: route.authoritative }
      this.grid.upsertRoute(candidate)
    }
    for (const origin of this.allowedOrigins) if (!coveredOrigins.has(origin)) this.grid.upsertRoute({ routeKey: `${origin} GET /`, origin, method: 'GET', pathTemplate: '/', authSchemes: [], isMutation: false, isAuthInfra: false, authoritative: true })
  }

  private runAuthXRay(): AuthXRayState {
    if (!this.hasSourceTools) return { report: null, brief: '', error: undefined }
    try {
      const knownLivePaths = this.deps.routes.map(r => r.pathTemplate)
      const report = this.deps.precomputedAuthXRay ?? analyzeRepoAuthXRay(this.deps.repoDir!, knownLivePaths.length > 0 ? { knownLivePaths } : {})
      const brief = renderAuthXRayBrief(report)
      for (const f of report.asymmetries.slice(0, 24)) this.bus.publish({ kind: 'auth_asymmetry', assetId: `asset_service_${f.service.toLowerCase()}`, service: f.service, method: f.method, path: f.path, asymmetryKind: f.kind, missingGuards: [f.expectedGuard], severity: f.severity })
      if (report.summary.totalRoutes > 0) this.emitFact({ kind: 'auth', origin: this.allowedOrigins[0] ?? 'http://127.0.0.1', summary: `Auth X-Ray scanned ${report.summary.filesScanned} file(s): ${report.summary.totalRoutes} route(s), ${report.summary.asymmetryCount} asymmetry(ies), ${report.summary.crossServiceEdgeCount} cross-service edge(s).`, data: { filesScanned: report.summary.filesScanned, totalRoutes: report.summary.totalRoutes, asymmetryCount: report.summary.asymmetryCount, crossServiceEdgeCount: report.summary.crossServiceEdgeCount } })
      return { report, brief, error: undefined }
    } catch (err) {
      const error = err instanceof Error ? err.message : String(err); this.notes.push(`auth-xray failed: ${error}`); return { report: null, brief: '', error }
    }
  }

  private async runBrowserDiscovery(): Promise<BrowserCaptureSnapshot | null> {
    if (this.deps.browser === null || this.deps.browser === undefined) return null
    let session: Awaited<ReturnType<typeof createProxyWiredBrowserSession>> | null = null
    try {
      const b = this.deps.browser
      session = await createProxyWiredBrowserSession(buildBrowserDiscoverySessionOptions({
        ...b, runId: this.deps.runId, wireCatalog: this.deps.wireCatalog,
        fallbackVictimOwnerId: resolveMatrixSweepActors(this.deps.principals).victimOwner?.id ?? null,
      }))
      for (const entryUrl of b.entryUrls) await session.navigate(entryUrl)
      const snapshot = session.snapshot()
      if (snapshot.wireExemplars.length > 0) this.deps.personaLedger?.hydrateFromWireExemplars(snapshot.wireExemplars, b.secrets)
      for (const ep of snapshot.endpoints.slice(0, 64)) {
        this.bus.publish({ kind: 'browser_endpoint', assetId: 'asset_origin_browser', origin: ep.origin, method: ep.method, pathTemplate: ep.pathTemplate, source: 'browser_network' })
      }
      return snapshot
    } catch (err) { this.notes.push(`browser discovery failed: ${err instanceof Error ? err.message : String(err)}`); return null }
    finally { await session?.close().catch(err => this.notes.push(`browser close failed: ${err instanceof Error ? err.message : String(err)}`)) }
  }

  private async runAssetOwner(asset: CrownJewelAsset): Promise<void> {
    const policy = this.principalPolicy()
    const allowedPrincipalIds = 'allowedPrincipalIds' in policy ? policy.allowedPrincipalIds : policy
    const preInlinedCodeSlices = this.hasSourceTools && this.authXRayState.report
      ? extractAuthXRayCodeSlices(this.deps.repoDir!, asset, this.authXRayState.report) : undefined
    const systemPrompt = renderAssetOwnerSystemPrompt({
      asset, principals: this.deps.principals, allowedPrincipalIds, allowedOrigins: this.allowedOrigins,
      serviceOriginMap: this.serviceOriginMap, hasSourceTools: this.hasSourceTools, hasRepoBash: this.activeToolNames.includes('repo_bash'),
      authXRayBrief: this.authXRayState.brief,
      ...(asset.codeAuditHypotheses?.length ? { codeAuditHypotheses: asset.codeAuditHypotheses } : {}),
      ...(this.deps.runtimeServerActions?.length ? { runtimeServerActions: this.deps.runtimeServerActions } : {}),
      preInlinedCodeSlices, browserEndpointsCount: this.browserEndpointCount,
    })
    const act = this.activityFor(asset.assetId)
    const whiteboxPrimed = this.hasSourceTools && ((asset.codeAuditHypotheses?.length ?? 0) > 0 || (preInlinedCodeSlices?.length ?? 0) > 0)
    setSourceCallBudgetLimit(act.sourceBudget, { whiteboxPrimed, assetId: asset.assetId })
    const kickoffLines = [`Begin the defensive verification sweep for asset '${asset.assetId}'. Falsify or refute each listed invariant with differential probes, then settle.`]
    if (whiteboxPrimed) kickoffLines.push(`Source-read budget: ${act.sourceBudget.limit} combined ${this.activeToolNames.includes('repo_bash') ? 'read_source/grep_source/repo_bash' : 'read_source/grep_source'} call(s) for this asset — the white-box hypotheses and code slices above are already inlined, so spend turns on live http_send / hmac_sign / race_burst / verify_chain.`)
    if (this.activeToolNames.includes('code_graph')) kickoffLines.push('code_graph answers definitions / callers / route_handler / middleware_chain / stats in one bounded call — use it before multi-turn grep_source or repo_bash scans.')
    const directory = this.renderRouteDirectory(asset); if (directory.length > 0) kickoffLines.push(directory)
    const statusDigest = this.renderConfirmedDigest(asset); if (statusDigest.length > 0) kickoffLines.push(statusDigest)
    const prefix: ContextMessage[] = [{ role: 'system', content: systemPrompt }, { role: 'user', content: kickoffLines.join('\n') }]
    this.assetPrefixes.set(asset.assetId, prefix)
    const root = this.forks.createRootBranch(asset.assetId, prefix); this.branchDigestVersion.set(root.branchId, this.confirmedEndpoints.version)
    try { await this.runBranchLoop(root.branchId, asset, this.maxTurns()) } finally {
      this.pendingBranchHints.delete(root.branchId); this.branchDigestVersion.delete(root.branchId)
      const cur = this.forks.getBranch(root.branchId)
      if (cur && cur.status === 'active') this.forks.pruneBranch(root.branchId, 'asset owner loop ended')
    }
  }

  private activityFor(assetId: string): AssetActivity {
    let act = this.assetActivity.get(assetId)
    if (!act) this.assetActivity.set(assetId, act = { sourceBudget: createSourceCallBudgetState(MAX_SOURCE_CALLS_PER_ASSET), mutations: 0, verifyCalls: 0, nudged: false,
      verifyRejects: [], mutation2xx: new Set(), minted: new Set(), origins: new Set(), raceAnomalies: 0, recent: [], wave2Slices: 0, scoreAtLastSlice: 0, authBoundary: new Set() })
    return act
  }

  consumeSourceReadBudget(assetId: string): { allowed: boolean; used: number; limit: number } {
    const res = consumeSourceCallSlot(this.activityFor(assetId).sourceBudget)
    return { allowed: res.allowed, used: res.used, limit: res.limit }
  }

  /** Attribute structured (JSON) tool outcomes to the asset so Wave 2 can rank high-signal, unconfirmed branches. */
  private recordSignal(act: AssetActivity, action: InvestigatorAction, summary: string): void {
    if (action.tool !== 'http_send' && action.tool !== 'race_burst' && action.tool !== 'verify_chain') return
    let out: Record<string, unknown>
    try { const parsed: unknown = JSON.parse(summary); if (!parsed || typeof parsed !== 'object') return; out = parsed as Record<string, unknown> } catch { return }
    if (action.tool === 'verify_chain') {
      if (out.alreadyConfirmed === true) { act.verifyCalls = Math.max(0, act.verifyCalls - 1); return }
      if (out.compiled === true && out.verified === false) pushBounded(act.verifyRejects, String(out.reason ?? 'rejected').slice(0, 160), 4)
      return
    }
    if (out.wireSent !== true) return
    recordSourceBudgetWireProgress(act.sourceBudget)
    const target = action.tool === 'http_send' ? { origin: splitOrigin(String(action.origin ?? '')).origin, path: String(action.path ?? '') } : splitOrigin(String(action.url ?? ''))
    if (target.origin) act.origins.add(target.origin)
    const method = String(action.method ?? (action.tool === 'race_burst' ? 'POST' : 'GET')).trim().toUpperCase()
    const status = finiteNum(out.status) ?? 0
    const ok2xx = action.tool === 'http_send' ? status >= 200 && status < 300 : (finiteNum(out.successCount) ?? 0) > 0
    if (MUTATION_VERBS.has(method) && ok2xx) act.mutation2xx.add(`${method} ${target.origin}${normalizePathTemplate(target.path)}`)
    if (action.tool === 'http_send' && (status === 401 || status === 201) && act.authBoundary.size < 32) act.authBoundary.add(`${status} ${method} ${target.origin}${normalizePathTemplate(target.path)}`)
    if (out.anomalyDetected === true) act.raceAnomalies += 1
    if (Array.isArray(out.mintedCapabilities)) for (const id of out.mintedCapabilities) if (typeof id === 'string') act.minted.add(id)
    const exchangeId = typeof out.exchangeId === 'string' ? out.exchangeId : Array.isArray(out.exchangeIds) && typeof out.exchangeIds[0] === 'string' ? out.exchangeIds[0] : ''
    if (exchangeId) pushBounded(act.recent, `${method} ${target.origin}${target.path} -> ${action.tool === 'race_burst' ? `race ${finiteNum(out.successCount) ?? 0}x2xx` : status} (${exchangeId})`, 8)
  }

  private signalScore(act: AssetActivity): number {
    return act.verifyRejects.length * 3 + act.raceAnomalies * 3 + countUnconfirmedMutationKeys(this.confirmedEndpoints, act.mutation2xx) * 2 + act.minted.size * 2 + Math.max(0, act.origins.size - 1) * 2 + (act.verifyCalls > 0 ? 1 : 0)
  }

  async runBranchLoop(branchId: string, asset: CrownJewelAsset, maxTurns: number): Promise<void> {
    const act = this.activityFor(asset.assetId), confirmedBefore = this.confirmed.length, branchStartIndex = this.exchanges.length
    const secondPersonaNudge = createBranchSecondPersonaTracker({ principals: this.deps.principals, allowedPrincipalIds: this.allowedPrincipalIds() })
    let settled = false
    for (let turn = 1; turn <= maxTurns; turn += 1) {
      if (this.checkStopReason() !== null) return
      if (this.chargedTurns() >= this.turnCeiling) break
      const unread = this.bus.drainForAsset(asset.assetId)
      if (unread.length > 0) { const digest = renderEvidenceBusDigest(unread); if (digest.length > 0) this.forks.appendDelta(branchId, { role: 'user', content: digest }) }
      const branch = this.forks.getBranch(branchId)
      if (!branch || branch.status !== 'active') return
      const messages = this.withLiveWorldState(this.forks.materializeMessages(branchId), 'system', branchId, asset)
      const actions = this.deps.turnDriver
        ? await this.deps.turnDriver({ asset, branchId, turn, messages, toolNames: this.activeToolNames })
        : await this.modelTurn(systemOf(messages), messages)
      this.counts.turnsExecuted += 1
      const assistant = assistantOutputOf(actions), entries: Option7TurnEntry[] = [], base = { assetId: asset.assetId, branchId, turn, turnsExecuted: this.counts.turnsExecuted, entries }
      if (actions.length === 0) { this.emitTurn(base, assistant ?? EMPTY_TURN_NOTE); break }
      for (const action of actions) {
        const callId = action.callId ?? `call_${++this.callSeq}`
        if (action.tool in this.toolCounts) this.toolCounts[action.tool as keyof Option7ToolMixCounts] += 1
        if ((action.tool === 'http_send' && MUTATION_VERBS.has(String(action.method ?? '').trim().toUpperCase())) || (action.tool === 'race_burst' && MUTATION_VERBS.has(String(action.method ?? 'POST').trim().toUpperCase()))) act.mutations += 1
        if (action.tool === 'verify_chain' || action.tool === 'verify_corroborated') act.verifyCalls += 1
        const sourceCapped = this.hasSourceTools && SOURCE_CALL_TOOLS.has(action.tool) && isSourceCallBudgetBlocked(act.sourceBudget)
        const summary = sourceCapped
          ? renderSourceCapNudge(action.tool, act.sourceBudget)
          : isOracleToolAction(action)
            ? await executeOracleToolAction({ allowedOrigins: this.allowedOrigins, oracleHandlers: this.deps.oracleHandlers, confirmed: this.confirmed, confirmedEndpoints: this.confirmedEndpoints, notes: this.notes, onWireProgress: () => { recordSourceBudgetWireProgress(act.sourceBudget) } }, asset, action)
            : await executeInvestigatorAction(this, branchId, asset, action)
        this.recordSignal(act, action, summary); secondPersonaNudge.observe(action, summary, turn)
        const { tool: _t, callId: _c, ...cleanArgs } = action as Record<string, unknown>
        this.forks.appendDelta(branchId, { role: 'assistant', name: callId, content: JSON.stringify({ tool: action.tool, arguments: cleanArgs }) })
        this.forks.appendDelta(branchId, { role: 'tool', name: callId, content: summary })
        entries.push(toTurnEntry(callId, action.tool, cleanArgs, summary))
        if (action.tool === 'complete') settled = true
      }
      if (entries.every(e => isPolicyOnlySummary(e.result)) && this.policyOnlyTurns < V9_MAX_POLICY_ONLY_TURN_CREDIT) this.policyOnlyTurns += 1
      this.emitTurn(base, assistant)
      const queuedHints = this.pendingBranchHints.get(branchId)
      if (queuedHints && queuedHints.length > 0) {
        this.pendingBranchHints.delete(branchId)
        for (const hint of queuedHints) this.forks.appendDelta(branchId, { role: 'user', content: hint })
      }
      if (!settled && turn >= 10 && act.mutations === 0 && act.verifyCalls === 0 && !act.nudged) {
        act.nudged = true
        this.forks.appendDelta(branchId, { role: 'user', content: ['Action nudge: turn 10 reached with 0 state-changing requests and 0 verify_chain/verify_corroborated calls. Execute your concrete multi-step live chain (POST/PATCH/PUT/DELETE via http_send or race_burst) and call verify_chain({"terminalExchangeId":"..."}), or call complete.', renderVerifyCorroboratedReminder(asset.codeAuditHypotheses)].filter(Boolean).join(' ') })
      }
      const crossAcctNudge = !settled && this.confirmed.length === confirmedBefore ? secondPersonaNudge.consumeNudge(turn) : undefined
      if (crossAcctNudge) this.forks.appendDelta(branchId, { role: 'user', content: crossAcctNudge })
      if (settled) break
      const current = this.forks.getBranch(branchId)
      // Delta-only compaction (prefix never passed in) that keeps a bounded recorded-exchangeId index for later verify_* citations.
      if (current && current.deltaMessages.length > DELTA_COMPACT_THRESHOLD) current.deltaMessages = compactBranchDeltaMessages(branchId, current.deltaMessages, 8)
    }
    // Bounded end-of-branch deterministic auto-verify safety net (max 2 automatic verify_chain calls per branch).
    if (this.checkStopReason() === null && this.confirmed.length === confirmedBefore && asset.invariants.length > 0) {
      const candidates = selectAutoVerifyCandidates({
        allExchanges: this.exchanges, branchStartIndex, alreadyVerifiedIds: this.verifiedExchangeIds,
        normalizePathTemplate, maxCandidates: 2,
      })
      for (const cand of candidates) {
        if (this.checkStopReason() !== null || this.confirmed.length > confirmedBefore) break
        this.verifiedExchangeIds.add(cand.exchangeId)
        this.toolCounts.verify_chain += 1
        act.verifyCalls += 1
        try {
          const autoAction: InvestigatorAction = { tool: 'verify_chain', terminalExchangeId: cand.exchangeId, ...(cand.invariant ? { invariant: cand.invariant } : {}) }
          this.recordSignal(act, autoAction, await executeInvestigatorAction(this, branchId, asset, autoAction))
          this.notes.push(`auto-verify safety net checked ${cand.exchangeId} (${cand.reason})`)
        } catch (err) {
          if (isRunStopError(this, err)) throw err
          this.notes.push(`auto-verify safety net error on ${cand.exchangeId}: ${(err instanceof Error ? err.message : String(err)).slice(0, 140)}`)
        }
      }
    }
    if (settled) this.forks.completeBranch(branchId, 'investigator settled the asset sweep')
  }

  enqueueBranchHint(branchId: string, content: string): void {
    if (!content) return
    const list = this.pendingBranchHints.get(branchId)
    if (list) list.push(content)
    else this.pendingBranchHints.set(branchId, [content])
  }

  /** Remaining wall-clock fraction in [0, 1]; `null` when no deadline is configured (Wave 2 then stays disarmed). */
  private remainingWallFraction(): number | null {
    const deadline = finiteNum(this.deps.deadlineMs)
    if (deadline === undefined) return null
    const total = deadline - (finiteNum(this.deps.runStartedAtMs) ?? this.startedAtMs)
    return total <= 0 ? 0 : Math.max(0, Math.min(1, (deadline - this.now()) / total))
  }
  /** Remaining USD fraction in [0, 1]; 1 when the run carries no positive USD ceiling. */
  private remainingUsdFraction(): number {
    const budget = finiteNum(this.deps.budgetUsd)
    if (budget === undefined || budget <= 0 || !this.deps.spentUsd) return 1
    try { return Math.max(0, Math.min(1, (budget - (finiteNum(this.deps.spentUsd()) ?? 0)) / budget)) } catch (err) { this.notes.push(`spentUsd probe failed: ${err instanceof Error ? err.message : String(err)}`); return 0 }
  }
  private totalTurnCap(): number | null {
    const explicit = finiteNum(this.deps.maxTotalTurns), deadline = finiteNum(this.deps.deadlineMs)
    if (explicit !== undefined && explicit > 0) return Math.floor(explicit)
    return deadline === undefined ? null : computeBudgetGovernedTurnCap({ minutes: (deadline - (finiteNum(this.deps.runStartedAtMs) ?? this.startedAtMs)) / 60_000, originCount: this.allowedOrigins.length, ...(this.deps.budgetUsd !== undefined ? { budgetUsd: this.deps.budgetUsd } : {}), leadMarketEnabled: this.deps.leadMarketEnabled ?? isV10LeadMarketEnabled() })
  }
  /** Turns charged against the global cap: pure policy-rejection turns are credited back (bounded by `V9_MAX_POLICY_ONLY_TURN_CREDIT`). */
  private chargedTurns(): number { return this.counts.turnsExecuted - this.policyOnlyTurns }
  private wave2Gate(cap: number): string | null {
    const wall = this.remainingWallFraction()
    if (wall === null || wall <= 0) return wall === null ? 'no wall-clock deadline configured' : 'no wall-clock time remaining'
    if (wall < WAVE2_MIN_WALL_FRACTION) return `remaining wall-clock ${Math.round(wall * 100)}% < ${WAVE2_MIN_WALL_FRACTION * 100}%`
    const usd = this.remainingUsdFraction(); if (usd < WAVE2_MIN_USD_FRACTION) return `remaining USD budget ${Math.round(usd * 100)}% < ${WAVE2_MIN_USD_FRACTION * 100}%`
    if (this.chargedTurns() >= cap) return `global turn cap ${cap} reached`
    return null
  }

  /** Wave-2 deep-dive: with >= 25% wall-clock and >= 20% USD left, re-enter the top min(4, assets) high-signal unconfirmed assets for
   *  min(20, maxTurnsPerBranch) more turns; repeat (<= 3 rounds) only for assets that gained new signal, under the global turn ceiling (C11-A: `rankWave2Candidates`). */
  private async runWave2(assets: readonly CrownJewelAsset[]): Promise<void> {
    const skip = (reason: string): void => { this.wave2.skippedReason = reason; this.notes.push(`wave-2 continuation skipped: ${reason}`) }
    if (assets.length === 0) return skip('no assets triaged')
    if (this.maxTurns() < WAVE2_MIN_TURNS_PER_BRANCH) return skip(`maxTurnsPerBranch ${this.maxTurns()} < ${WAVE2_MIN_TURNS_PER_BRANCH}`)
    const cap = this.totalTurnCap()
    this.wave2.turnCap = cap
    if (cap === null) return skip('no wall-clock deadline configured')
    const sliceTurns = Math.min(WAVE2_MAX_SLICE_TURNS, this.maxTurns()), wave1Turns = this.counts.turnsExecuted
    try {
      for (let round = 1; round <= WAVE2_MAX_ROUNDS; round += 1) {
        const gate = this.checkStopReason() ?? this.wave2Gate(cap)
        if (gate !== null) { if (round === 1) skip(gate); else this.notes.push(`wave-2 ended after ${round - 1} round(s): ${gate}`); return }
        const candidates = assets.map((asset, idx) => ({ asset, idx, act: this.assetActivity.get(asset.assetId) })).filter((c): c is { asset: CrownJewelAsset; idx: number; act: AssetActivity } => c.act !== undefined && this.assetPrefixes.has(c.asset.assetId) && !isAssetFullyConfirmedForWave2(c.asset, this.confirmed))
          .map(c => ({ ...c, score: this.signalScore(c.act), wave2Slices: c.act.wave2Slices, scoreAtLastSlice: c.act.scoreAtLastSlice, touchedOrigins: c.act.origins, authBoundaryResponses: c.act.authBoundary.size }))
        const picks = rankWave2Candidates(candidates, { edgeProtected: normalizeEdgeProtectedOrigins(this.deps.edgeProtectedOrigins), nextActionsByOrigin: countNextActionsByOrigin(this.deps.runtimeServerActions), maxPicks: Math.min(WAVE2_MAX_BRANCHES, assets.length) })
        if (picks.length === 0) { if (round === 1) skip('no high-signal unconfirmed branches'); return }
        this.turnCeiling = cap
        this.wave2.rounds += 1
        this.notes.push(`wave-2 round ${round}: continuing ${picks.map(p => `${p.asset.assetId}(signal ${p.score}${p.boost > 0 ? ` +wb ${p.boost}` : ''}${p.edgeShare > 0 ? ` edge ${Math.round(p.edgeShare * 100)}%` : ''})`).join(', ')} for <= ${sliceTurns} turn(s) each (turn cap ${cap})`)
        let next = 0
        const worker = async (): Promise<void> => {
          while (next < picks.length) {
            if (this.checkStopReason() !== null || this.chargedTurns() >= cap) return
            const pick = picks[next++]!
            try { await this.runContinuation(pick.asset, pick.act, pick.score, sliceTurns, round) } catch (err) {
              if (isRunStopError(this, err)) return; this.notes.push(`wave-2 '${pick.asset.assetId}' isolated error: ${(err instanceof Error ? err.message : String(err)).slice(0, 200)}`) }
          }
        }
        await Promise.all(Array.from({ length: Math.min(picks.length, this.assetConcurrency()) }, () => worker()))
      }
    } finally { this.wave2.turns = this.counts.turnsExecuted - wave1Turns }
  }

  private async runContinuation(asset: CrownJewelAsset, act: AssetActivity, score: number, turns: number, round: number): Promise<void> {
    const prefix = this.assetPrefixes.get(asset.assetId)!
    act.wave2Slices += 1; act.scoreAtLastSlice = score; this.wave2.slices += 1
    const branch = this.forks.createRootBranch(asset.assetId, prefix)
    this.forks.appendDelta(branch.branchId, { role: 'user', content: this.renderContinuationPrompt(asset, act, turns, round) })
    try { await this.runBranchLoop(branch.branchId, asset, turns) } finally {
      this.pendingBranchHints.delete(branch.branchId)
      if (this.forks.getBranch(branch.branchId)?.status === 'active') this.forks.pruneBranch(branch.branchId, 'wave-2 continuation slice ended')
    }
  }

  private renderContinuationPrompt(asset: CrownJewelAsset, act: AssetActivity, turns: number, round: number): string {
    const wall = this.remainingWallFraction()
    const lines = [`Wave-2 deep-dive continuation (round ${round}) for asset '${asset.assetId}': ${turns} extra turn(s) granted because Wave 1 produced high-signal evidence without a confirmed finding${wall !== null ? ` (~${Math.round(wall * 100)}% of the wall-clock budget left)` : ''}.`,
      'Do NOT restart discovery or re-read source. Resume the most promising multi-hop chain from the evidence below, execute the missing hop(s), then call verify_chain on the terminal exchange (or complete if refuted).']
    if (act.verifyRejects.length > 0) lines.push('Prior verify_chain rejects (add the missing differential/hop; do not resubmit unchanged):', ...act.verifyRejects.map(r => `- ${r}`))
    if (act.minted.size > 0) lines.push(`Minted capabilities still usable via capabilityId: ${[...act.minted].slice(0, 8).join(', ')}`)
    if (act.raceAnomalies > 0) lines.push(`Race anomalies observed: ${act.raceAnomalies} — verify_chain the duplicate-success exchange with invariant state_conservation.`)
    if (act.recent.length > 0) lines.push('Recent live exchanges:', ...act.recent.map(r => `- ${r}`))
    const unprobed = this.allowedOrigins.filter(o => !act.origins.has(o))
    if (unprobed.length > 0) lines.push(`Approved origins this asset has NOT probed yet (cross-service hops likely live here): ${unprobed.join(', ')}`)
    const directory = this.renderRouteDirectory(asset); if (directory.length > 0) lines.push(directory)
    return lines.join('\n')
  }

  private renderRouteDirectory(asset: CrownJewelAsset): string {
    return renderOriginRouteDirectory({ asset, allowedOrigins: this.allowedOrigins, liveRoutes: this.liveRoutes, authXRay: this.authXRayState.report, serviceOriginMap: this.serviceOriginMap })
  }

  private async modelTurn(system: string, messages: readonly ContextMessage[]): Promise<readonly InvestigatorAction[]> {
    try { return await this.modelClient!.requestTurn({ system, messages: messages.filter(m => m.role !== 'system') }) }
    catch (err) { this.notes.push(`model turn failed: ${err instanceof Error ? err.message : String(err)}`); return [] }
  }

  principalPolicy(): PrincipalScopePolicy | readonly string[] {
    return this.deps.principalScopePolicy !== undefined ? this.deps.principalScopePolicy : this.deps.principals.map(p => p.id)
  }
  allowedPrincipalIds(): readonly string[] {
    const policy = this.principalPolicy()
    return 'allowedPrincipalIds' in policy ? policy.allowedPrincipalIds : policy
  }

  checkDuplicateGet(origin: string, dedupKey: string): { status: number; exchangeId: string } | undefined { return this.succeededGets.get(origin)?.get(dedupKey) }
  recordSucceededGet(origin: string, dedupKey: string, entry: { status: number; exchangeId: string }): void {
    let byKey = this.succeededGets.get(origin)
    if (!byKey) { byKey = new Map(); this.succeededGets.set(origin, byKey) }
    byKey.set(dedupKey, entry)
  }
  invalidateOriginGets(origin: string): void { this.succeededGets.delete(origin) }
  capabilityHeaders(capabilityId: string | undefined): Record<string, string> {
    if (capabilityId === undefined) return {}
    const record = this.vault.get(capabilityId)
    if (!record) return {}
    if (record.transport.kind === 'bearer') return { authorization: `Bearer ${record.value}` }
    if (record.transport.kind === 'cookie') return { cookie: record.value }
    if (record.transport.kind === 'signing_key') return {}
    return { [record.transport.headerName ?? 'x-api-key']: record.value }
  }
  rawCapture(response: EngineHttpResponse): RawResponseCapture | undefined {
    return RAW_CAPTURES.get(response)
  }
  markExchangeVerified(exchangeId: string): void {
    if (exchangeId) this.verifiedExchangeIds.add(exchangeId)
  }
  recordExchange(input: {
    origin: string; method: string; path: string; status: number; query?: Record<string, string>; headers?: Record<string, string>
    body?: string; principalId?: string; consumedCapabilities?: string[]; mintedCapabilities?: string[]
    derivedCryptoBindings?: readonly DerivedCryptoBindingRecord[]; responseJson?: unknown; isRaceBurst?: boolean; hostExchangeId?: string; responseHeaders?: Record<string, string>; responseBody?: string
  }): string {
    const exchangeId = `ex_${++this.exchangeSeq}`
    if (input.hostExchangeId) this.hostExchangeIds.set(exchangeId, input.hostExchangeId)
    this.exchanges.push({
      exchangeId, seq: this.exchangeSeq, timestamp: this.now(), origin: input.origin, method: input.method.toUpperCase(), path: input.path, status: input.status,
      ...(input.query !== undefined ? { query: { ...input.query } } : {}), ...(input.headers !== undefined ? { headers: { ...input.headers } } : {}),
      ...(input.body !== undefined ? { body: input.body.slice(0, MAX_TRACE_BYTES) } : {}), ...(input.principalId !== undefined ? { personaId: input.principalId } : {}),
      ...(input.consumedCapabilities && input.consumedCapabilities.length > 0 ? { consumedCapabilities: [...input.consumedCapabilities] } : {}),
      ...(input.mintedCapabilities && input.mintedCapabilities.length > 0 ? { mintedCapabilities: [...input.mintedCapabilities] } : {}),
      ...(input.derivedCryptoBindings && input.derivedCryptoBindings.length > 0 ? { derivedCryptoBindings: [...input.derivedCryptoBindings] } : {}),
      ...(input.responseJson !== undefined ? { responseJson: input.responseJson } : {}), ...(input.isRaceBurst === true ? { isRaceBurst: true } : {}),
      ...(input.responseHeaders !== undefined ? { responseHeaders: { ...input.responseHeaders } } : {}), ...(input.responseBody !== undefined ? { responseBody: input.responseBody } : {}),
    })
    return exchangeId
  }
  resolveHostExchangeId(exchangeId: string): string { return this.hostExchangeIds.get(exchangeId) ?? exchangeId }

  detectMintedCapabilities(response: EngineHttpResponse, origin: string, principalId: string, exchangeId: string): string[] {
    if (response.status < 200 || response.status >= 600) return []
    const minted: string[] = [], raw = RAW_CAPTURES.get(response)
    for (const c of extractMintedCandidates(raw ? { status: response.status, bodyText: raw.body, headers: raw.headers } : response)) {
      if (c.value.length < 8 || c.value.length > 512 || minted.length >= 6 || this.mintedValues.has(c.value)) continue
      this.mintedValues.add(c.value)
      const capabilityId = `cap${++this.capabilitySeq}`
      this.vault.set(capabilityId, { value: c.value, transport: c.transport })
      this.grid.recordCapability({
        id: capabilityId, kind: c.kind, transport: c.transport, mintedOrigin: origin, mintedByExchangeId: exchangeId,
        parentExchangeIds: [], ...(principalId ? { ownerPrincipalId: principalId } : {}), valueDigest: valueDigest(c.value),
      }, c.value)
      this.capabilityNodes.push({ capabilityId, handle: `cap:${capabilityId}`, mintedByExchangeId: exchangeId, bindingLocation: bindingForTransport(c.transport),
        ...(c.source !== undefined ? { sourceSelector: c.source } : {}), secretValueForRedaction: c.value })
      minted.push(capabilityId)
    }
    if (minted.length > 0) {
      const ex = this.exchanges.find(e => e.exchangeId === exchangeId)
      if (ex) ex.mintedCapabilities = [...(ex.mintedCapabilities ?? []), ...minted.map(id => `cap:${id}`)]
    }
    return minted
  }

  brokerSendFn(asset: CrownJewelAsset, principalId: string | undefined, capabilityId: string): BrokerSendFn {
    return async probeReq => {
      if (this.policyBlockedCaps.has(capabilityId)) return { status: 0, exchangeId: '' } // broker-owned transport (e.g. Cookie): never re-send per route
      const headers = { ...probeReq.headers, ...this.capabilityHeaders(capabilityId) }
      try {
        const response = await this.deps.transport({
          origin: probeReq.origin, method: probeReq.method, path: probeReq.path, headers,
          query: probeReq.query, ...(principalId !== undefined ? { principalId } : {}), capabilityId,
        })
        const raw = RAW_CAPTURES.get(response), nextCapture = extractNextActionResponseCapture(headers, response.headers ?? raw?.headers, raw?.body ?? response.bodyText, () => [...(raw?.secrets ?? []), ...[...this.vault].map(([id, r]) => ({ value: r.value, placeholder: `cap:${id}` }))])
        this.recordExchange({ origin: probeReq.origin, method: probeReq.method, path: probeReq.path, status: response.status, headers: { ...headers }, principalId, consumedCapabilities: [`cap:${capabilityId}`], ...nextCapture })
        return { status: response.status, exchangeId: response.exchangeId, ...(response.stateMutated === true ? { stateMutated: true } : {}), ...(response.crossTenantData === true ? { crossTenantData: true } : {}) }
      } catch (err) {
        if (isRunStopError(this, err)) throw err; if (err instanceof V9BrokerPolicyRejection) this.policyBlockedCaps.add(capabilityId)
        this.notes.push(`matrix probe skipped on ${asset.assetId} ${probeReq.method} ${probeReq.path}: ${(err instanceof Error ? err.message : String(err)).slice(0, 140)}`)
        return { status: 0, exchangeId: '' }
      }
    }
  }

  publishUnlocks(asset: CrownJewelAsset, capabilityId: string, principalId: string | undefined, unlocks: readonly CapabilityUnlockEvent[]): void {
    for (const u of unlocks) {
      this.counts.capabilityUnlocks += 1
      this.bus.publish({
        kind: 'access_unlocked', assetId: asset.assetId, principalId: principalId ?? 'unknown', capabilityId,
        origin: u.origin, method: u.method, pathTemplate: u.pathTemplate, fromStatus: u.previousStatus, toStatus: u.unlockedStatus,
        ...(u.exchangeId !== '' ? { exchangeId: u.exchangeId } : {}),
      })
    }
    if (unlocks.length > 0) {
      const f = unlocks[0]!
      this.emitFact({
        kind: 'auth', origin: f.origin,
        summary: `Capability ${capabilityId} (${principalId ?? 'unknown'}) unlocked ${unlocks.length} route(s), e.g. ${f.method} ${f.pathTemplate} (${f.previousStatus ?? 'none'} -> ${f.unlockedStatus}).`,
        data: { capabilityId, principalId: principalId ?? 'unknown', unlockCount: unlocks.length, sampleRoute: `${f.method} ${f.pathTemplate}` },
      })
    }
  }

  maxTurns(): number { return typeof this.deps.maxTurnsPerBranch === 'number' && Number.isFinite(this.deps.maxTurnsPerBranch) ? Math.max(1, Math.floor(this.deps.maxTurnsPerBranch)) : DEFAULT_TURNS_PER_BRANCH }
  private assetConcurrency(): number { const raw = this.deps.assetConcurrency; return typeof raw === 'number' && Number.isFinite(raw) ? Math.min(8, Math.max(1, Math.floor(raw))) : DEFAULT_ASSET_CONCURRENCY }
  private preferredOriginForAsset(asset: CrownJewelAsset): string { return asset.origins.find(o => o.startsWith('http://') || o.startsWith('https://')) ?? this.allowedOrigins[0] ?? 'http://127.0.0.1' }
  private emitFact(fact: Option7FactRecord): void { try { this.deps.onFact?.(fact) } catch { /* ignore */ } }
  private async runMatrixSweep() {
    if (!(this.deps.matrixSweepEnabled ?? isV10MatrixSweepEnabled())) return []
    const out = await runOption7MatrixSweepPipeline({
      allowedOrigins: this.allowedOrigins, routes: this.liveRoutes, principals: this.deps.principals, transport: this.deps.transport, wireCatalog: this.deps.wireCatalog, personaLedger: this.deps.personaLedger,
      ...(this.deps.dataAccessObligations ? { obligations: this.deps.dataAccessObligations } : {}), ...(this.deps.policyLeads ? { policyLeads: this.deps.policyLeads } : {}),
      ...(this.deps.sdlOperations ? { sdlOperations: this.deps.sdlOperations } : {}), ...(this.deps.runtimeServerActions ? { runtimeServerActions: this.deps.runtimeServerActions } : {}),
      ...(this.authXRayState.report ? { precomputedAuthXRay: this.authXRayState.report } : this.deps.precomputedAuthXRay ? { precomputedAuthXRay: this.deps.precomputedAuthXRay } : {}),
      ...(this.deps.repoDir ? { repoDir: this.deps.repoDir } : {}), ...(this.deps.signal ? { signal: this.deps.signal } : {}), ...(this.deps.shouldStop ? { shouldStop: this.deps.shouldStop } : {}), now: this.now,
      ...(this.deps.onEvent ? { onEvent: this.deps.onEvent } : {}),
      onConfirmed: outcome => { const persisted = this.deps.onMatrixConfirmed?.(outcome); const fid = persisted?.findingId ?? `mxs_${this.confirmed.length + 1}`; const inv: SecurityInvariantKind = outcome.oracleId === 'tenancy_canary' ? 'tenant_isolation' : 'privilege_boundary'; this.confirmedEndpoints.record({ findingId: fid, origin: outcome.origin, method: outcome.method, path: outcome.path, ...(outcome.verdict?.operationKey ? { operationKey: outcome.verdict.operationKey } : {}), oracleId: outcome.oracleId, vulnClass: outcome.vulnClass, invariantKind: inv, source: 'matrix_sweep' }); if (!this.confirmed.some(f => f.findingId === fid)) { this.confirmed.push({ findingId: fid, assetId: 'asset_matrix_sweep', invariantKind: inv, principalId: 'host_verified', draftId: `matrix_${outcome.oracleId}`, summary: outcome.title, terminal: { origin: outcome.origin, method: outcome.method, path: outcome.path, impactTier: 'matrix_kernel_confirmed' }, verifierReason: outcome.reason }); this.bus.publish({ kind: 'invariant_falsified', assetId: 'asset_matrix_sweep', invariantKind: inv, principalId: 'host_verified', findingId: fid, draftId: `matrix_${outcome.oracleId}`, summary: outcome.reason }) } return persisted },
    })
    this.matrixSweepResult = out.result; this.matrixRemainingLeads = out.remainingLeads; this.notes.push(out.telemetry.note); this.emitFact(out.telemetry.fact); return out.remainingLeads
  }
  private renderConfirmedDigest(asset?: CrownJewelAsset): string {
    return renderConfirmedStatusDigest({ ledger: this.confirmedEndpoints, matrixRemainingLeads: this.matrixRemainingLeads, ...(this.deps.policyLeads?.length ? { policyLeads: this.deps.policyLeads } : {}), ...(asset?.codeAuditHypotheses?.length ? { codeAuditHypotheses: asset.codeAuditHypotheses } : this.deps.codeAuditHypotheses?.length ? { codeAuditHypotheses: this.deps.codeAuditHypotheses } : {}), ...(asset?.routes.length ? { assetRoutes: asset.routes } : {}) })
  }
  /** World state + confirmed digest: stable system prefix + changed live render as one trailing ephemeral user message. */
  private withLiveWorldState(messages: readonly ContextMessage[], into: 'system' | 'user', branchId?: string, asset?: CrownJewelAsset): readonly ContextMessage[] {
    const initialWorldState = this.deps.initialWorldState ?? ''; let liveWorldState = initialWorldState; try { if (this.deps.renderWorldState) liveWorldState = this.deps.renderWorldState() } catch (err) { if (!this.worldStateFailed) { this.worldStateFailed = true; this.notes.push(`world state render failed (using initial snapshot): ${(err instanceof Error ? err.message : String(err)).slice(0, 160)}`) } }
    const confirmedDigest = into === 'user' || branchId === undefined || this.branchDigestVersion.get(branchId) !== this.confirmedEndpoints.version ? this.renderConfirmedDigest(asset) : ''
    return applyLiveWorldStateAndDigest({ messages, into, initialWorldState, liveWorldState, worldStateHeader: WORLD_STATE_HEADER, confirmedDigest })
  }
  /** Lead-market specialist + proof-synthesizer LLM turns count in `turnsExecuted` and reach `onTurn`, so turnsUsed > 0 => durable transcript turns > 0. */
  private recordedLeadMarketDriver(driver: Option7TurnDriver): Option7TurnDriver {
    return async req => {
      const actions = await driver({ ...req, messages: this.withLiveWorldState(req.messages, 'user', req.branchId, req.asset) }), turnsExecuted = ++this.counts.turnsExecuted, entries = actions.map(a => { const { tool, callId, ...args } = a as { tool: string; callId?: string } & Record<string, unknown>; return toTurnEntry(callId ?? `call_${++this.callSeq}`, tool, args, req.toolNames.includes(tool) ? LEAD_MARKET_TURN_RESULT : leadMarketNotOfferedResult(tool)) })
      this.emitTurn({ assetId: req.asset.assetId, branchId: req.branchId, turn: req.turn, turnsExecuted, entries }, assistantOutputOf(actions) ?? EMPTY_TURN_NOTE); return actions
    }
  }
  private checkStopReason(): string | null {
    if (this.deps.signal?.aborted) { this.notes.push('aborted via signal'); return 'aborted' }
    const reason = this.deps.shouldStop?.() ?? null; if (reason !== null) this.notes.push(`stopped: ${reason}`); return reason
  }

  private buildResult(assets: readonly CrownJewelAsset[], browserSnapshot: BrowserCaptureSnapshot | null): Option7RunResult {
    const s = this.authXRayState.report?.summary
    const authXRaySummary = s === undefined
      ? (this.authXRayState.error !== undefined ? { filesScanned: 0, totalRoutes: 0, asymmetryCount: 0, highSeverityAsymmetryCount: 0, crossServiceEdgeCount: 0, guardConsistencyRatio: 1, briefChars: 0, error: this.authXRayState.error } : null)
      : { filesScanned: s.filesScanned, totalRoutes: s.totalRoutes, asymmetryCount: s.asymmetryCount, highSeverityAsymmetryCount: s.highSeverityAsymmetryCount, crossServiceEdgeCount: s.crossServiceEdgeCount, guardConsistencyRatio: s.guardConsistencyRatio, briefChars: this.authXRayState.brief.length }
    return {
      runId: this.deps.runId, assets, forksCreated: this.counts.forksCreated,
      prefixCachePreservedCount: this.counts.prefixCachePreservedCount, negativeCacheHits: this.counts.negativeCacheHits,
      capabilityUnlocks: this.counts.capabilityUnlocks, raceBurstsExecuted: this.counts.raceBurstsExecuted,
      autoCompiledDrafts: this.counts.autoCompiledDrafts, confirmedFindings: [...this.confirmed],
      policyDenials: this.counts.policyDenials, toolCounts: { ...this.toolCounts }, authXRaySummary,
      browserEndpointsDiscovered: browserSnapshot?.endpoints.length ?? 0,
      circuitBreakerSnapshot: this.circuit.getSnapshot(), busStats: this.bus.getStats(),
      turnsExecuted: this.counts.turnsExecuted, notes: [...this.notes], wave2: { ...this.wave2, policyOnlyTurns: this.policyOnlyTurns },
      ...(this.leadMarketResult ? { leadMarket: this.leadMarketResult } : {}), ...(this.spendResult ? { spendController: this.spendResult } : {}), ...(this.matrixSweepResult ? { matrixSweep: this.matrixSweepResult } : {}),
    }
  }
}

const systemOf = (messages: readonly ContextMessage[]): string => messages.find(m => m.role === 'system')?.content ?? ''
