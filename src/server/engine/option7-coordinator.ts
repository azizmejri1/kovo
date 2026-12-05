/** V9-B Option 7 Coordinator — Crown-Jewel / v10 Lead Market engine over ProxyGrid, ContextForkManager, EvidenceBus & confirmation kernel. */
import { createHash } from 'node:crypto'
import { triageCrownJewelAssetsDetailed, type AssetTriageResult, type CodeAuditHypothesis, type CrownJewelAsset, type SecurityInvariant, type SecurityInvariantKind } from './asset-triage.ts'
import { analyzeRepoAuthXRay, renderAuthXRayBrief, type AuthXRayReport } from './auth-xray.ts'
import { buildBrowserDiscoverySessionOptions, createProxyWiredBrowserSession, type BrowserAuthCookie, type BrowserCaptureSnapshot } from './browser-proxy-bridge.ts'
import { isPolicyOnlySummary, V9_MAX_POLICY_ONLY_TURN_CREDIT, V9BrokerPolicyRejection } from './broker-policy.ts'
import type { DataAccessObligation, GraphqlSdlOperation } from '../discovery/audit/data-access-obligations.ts'
import type { MissingRoleGuardLead } from '../discovery/audit/policy-model-extractor.ts'; import { isParallelStaticAuditorEnabled, runStaticAuditPipeline, staticAuditTextOf } from '../discovery/audit/parallel-static-auditor.ts'
import { isV10MatrixSweepEnabled, type MatrixSweepResult } from './matrix-sweep.ts'
import { resolveMatrixSweepActors, runOption7MatrixSweepPipeline } from './matrix-sweep-confirm.ts'
import { renderOriginRouteDirectory, type ExecutableLead, type ExecutableLeadInput, type LeadMarketSnapshot } from './lead-market.ts'
import { applyLiveWorldStateAndDigest, ConfirmedEndpointLedger, renderConfirmedStatusDigest, wrapConfirmedSubmitVerifyScript } from './confirmed-endpoint-ledger.ts'
import { executeOracleToolAction, isOracleToolAction, type Option7OracleHandlers } from './oracle-tool-handlers.ts'
import { executeLeadMarketSweep } from './specialist-auditors.ts'
import { runAssetFrontierPhase, type AssetFrontierSnapshot, type AssetFrontierStoreOptions } from './option7-frontier-wiring.ts'
import { isV10LeadMarketEnabled, type SpendControllerTelemetry } from './spend-controller.ts'
import { isAuthInfraRoute, type BrokerSendFn, type CapabilityUnlockEvent } from './capability-matrix-prober.ts'
import { CausalChainAutoCompiler, type BrokerExchangeRecord, type CapabilityNodeRecord, type CausalAutoCompilerOptions, type CausalChainCompileInput, type CompiledReplayDraft, type DerivedCryptoBindingRecord } from './causal-autocompiler.ts'
import type { NamedSecret } from '../redact.ts'
import { ContextForkManager, type ContextMessage } from './context-fork.ts'
import { compactBranchDeltaMessages } from './branch-compaction.ts'
import { assistantOutputOf, createTurnEmitter, failedTurnEntry, toTurnEntry, type Option7TurnEntry, type Option7TurnRecord } from './live-transcript-writer.ts'
import { EvidenceBus, type EvidenceBusStats } from './evidence-bus.ts'
import { NegativeKnowledgeCache, normalizePathTemplate } from './negative-knowledge.ts'
import { createBranchSecondPersonaTracker } from './idor-prompt-helpers.ts'
import { createVerifyDedupLedger, extractNextActionResponseCapture, renderVerifyCorroboratedReminder, type RuntimeServerAction } from './probing-helpers.ts'
import { ProxyGrid, type GridPrincipal, type GridRoute, type PrincipalScopePolicy } from './proxy-grid.ts'
import { createResponsesModelClient } from './option7-model-client.ts'
import { correlateServiceOrigins, renderAssetOwnerSystemPrompt, renderEvidenceBusDigest } from './prompt-views.ts'
import { ProviderCircuitBreakerRouter, type ProviderCircuitRouterSnapshot } from './provider-circuit-breaker.ts'
import { ResourceIsolationLedger } from './resource-isolation.ts'
import { extractAuthXRayCodeSlices, readJailedSourceWindow } from './source-tools.ts'
import { consumeSourceCallSlot, createSourceCallBudgetState, IDENTICAL_SOURCE_CALL_REPEAT_LIMIT, recordSourceBudgetWireProgress, renderSourceCapNudge, SOURCE_CALL_TOOLS, sourceCallSignature, type SourceCallBudgetState } from './source-call-budgets.ts'
import { OPTION7_BRANCH_STALL_TURNS } from '../run-safety-budgets.ts'; import { codeMemoLensOf, isVerdictRedirect, Option7C12Runtime, parseToolSummary, VERDICT_TOOL_NAMES, withTrailingLiveContext, type Option7TurnEconomicsSnapshot } from './option7-c12-runtime.ts'
import { buildDomainTopologyManifest, buildHunterAsset, isFullDuplexHuntersEnabled, offeredHunterLiveTools, type DomainTopologyManifest, type HunterSessionSummary } from './multi-lens-hunters.ts'
import { backfillAttestedAppTenants, type AppTenantPersonaGrant } from './flash-world-seeder.ts'
import { CredentialProvenanceStore } from '../core/auth/credential-provenance.ts'
import { isV11WorldBuilderEnabled, materializeDomainState, renderMaterializedWorldDigest, type MaterializedWorld, type WorldCredentialSecret } from './domain-state-materializer.ts'
import { bindingForTransport, extractMintedCandidates, selectAutoVerifyCandidates, type GridCapabilityTransport } from './option7-helpers.ts'
import { executeInvestigatorAction, isRunStopError, type AuthXRayState, type Option7ToolContext, type Option7ToolCounts } from './option7-tools.ts'

export interface EngineHttpRequest {
  readonly origin: string; readonly method: string; readonly path: string
  readonly headers: Readonly<Record<string, string>>; readonly query?: Readonly<Record<string, string>>
  readonly body?: string; readonly principalId?: string; readonly capabilityId?: string
  /** Non-probe arm (World Builder / agent `setup`, baseline `control`): provenance-only, never violation evidence (absent => probe traffic). */
  readonly arm?: NonProbeArm
}
export type NonProbeArm = 'setup' | 'control'
/** Live scope policy: `armOnlyPrincipalIds` (high-privilege personas) are admitted ONLY for `http_send` `arm: 'setup' | 'control'`. */
export type ArmScopedPrincipalPolicy = PrincipalScopePolicy & { readonly armOnlyPrincipalIds?: readonly string[] }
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
  readonly body?: string; readonly duplicateKeyEntries?: ReadonlyArray<readonly [string, unknown]>; readonly capabilityId?: string; readonly arm?: NonProbeArm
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
  readonly messages: readonly ContextMessage[]; readonly toolNames: readonly string[]; readonly role?: 'tactical' | 'reasoning'; /** Stage-scoped abort (e.g. Stage 0.5 wall-clock cap): drivers cancel the in-flight call and resolve `[]`. */ readonly signal?: AbortSignal
}
export type Option7TurnDriver = (request: Option7TurnRequest) => Promise<readonly InvestigatorAction[]>
export interface Option7VerifyRequest { readonly draft: CompiledReplayDraft; readonly asset: CrownJewelAsset; readonly invariant: SecurityInvariant; readonly replay: Option7HttpTransport }
export interface Option7VerifyVerdict { readonly verified: boolean; readonly reason: string; readonly evidence?: Readonly<Record<string, string | number | boolean>> }
export type Option7Verifier = ((request: Option7VerifyRequest) => Promise<Option7VerifyVerdict>) & { readonly credentialProvenance?: CredentialProvenanceStore | null } // live seam attaches its run store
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
  readonly maxAssets?: number; readonly frontierV2?: boolean; readonly frontierStore?: AssetFrontierStoreOptions; /* C7: drain the omitted triage tail (default KOVO_FRONTIER_V2, OFF) / durable backing */ readonly assetConcurrency?: number; readonly maxTurnsPerBranch?: number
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
  /** v11 Stage 0.5 World Builder (default-ON; `KOVO_V11_WORLD_BUILDER=0` opts out); `credentialProvenance` receives derived-credential lineage (run-scoped store when absent). */
  readonly worldBuilderEnabled?: boolean; readonly credentialProvenance?: CredentialProvenanceStore | null; readonly personaGrants?: ReadonlyMap<string, AppTenantPersonaGrant> | null; readonly fullDuplexHunters?: boolean; readonly staticAuditorEnabled?: boolean // staticAuditorEnabled: default `KOVO_V11_STATIC_AUDITOR` (OFF); fullDuplexHunters: default `KOVO_V11_FULL_DUPLEX_HUNTERS` (OFF); personaGrants: live `grant.personas` (or ride on `verifier.personaGrants`): attested app tenants backfill missing `tenantRef`s
}

/** Retired Wave-2 continuation stats (kept for result-shape compatibility; Lead Market owns continuation). */
export interface Option7Wave2Stats { readonly rounds: number; readonly slices: number; readonly turns: number; readonly turnCap: number | null; readonly skippedReason?: string; readonly policyOnlyTurns?: number }

export interface Option7ConfirmedFinding {
  readonly findingId: string; readonly assetId: string; readonly invariantKind: SecurityInvariantKind
  readonly principalId: string; readonly draftId: string; readonly summary: string
  readonly terminal: { readonly origin: string; readonly method: string; readonly path: string; readonly impactTier: string }
  readonly verifierReason: string
}

export interface Option7ToolMixCounts {
  readonly http_send: number; readonly hmac_sign: number; readonly read_source: number; readonly grep_source: number; readonly repo_bash: number; readonly verify_chain: number; readonly fork_branch: number; readonly race_burst: number
  readonly code_graph?: number; readonly mint_canary?: number; readonly check_canary?: number; readonly browser_verify?: number; readonly submit_verify_script?: number; readonly verify_corroborated?: number; readonly verify_claim?: number; readonly run_experiment?: number; readonly prove_boundary?: number; readonly prove_hypothesis?: number
}

export interface Option7RunResult {
  readonly runId: string; readonly assets: readonly CrownJewelAsset[]
  readonly forksCreated: number; readonly prefixCachePreservedCount: number; readonly negativeCacheHits: number
  readonly capabilityUnlocks: number; readonly raceBurstsExecuted: number; readonly autoCompiledDrafts: number
  readonly confirmedFindings: readonly Option7ConfirmedFinding[]; readonly policyDenials: number
  readonly toolCounts: Option7ToolMixCounts
  readonly authXRaySummary: { readonly filesScanned: number; readonly totalRoutes: number; readonly asymmetryCount: number; readonly highSeverityAsymmetryCount: number
    readonly crossServiceEdgeCount: number; readonly guardConsistencyRatio: number; readonly briefChars: number; readonly error?: string } | null
  readonly browserEndpointsDiscovered: number; readonly circuitBreakerSnapshot: ProviderCircuitRouterSnapshot
  readonly busStats: EvidenceBusStats; readonly turnsExecuted: number; readonly notes: readonly string[]; readonly wave2?: Option7Wave2Stats
  readonly leadMarket?: LeadMarketSnapshot; readonly spendController?: SpendControllerTelemetry; readonly matrixSweep?: MatrixSweepResult
  readonly hunters?: { readonly summaries: readonly HunterSessionSummary[]; readonly topology: DomainTopologyManifest; readonly skepticDropped: number; readonly siblingLeadsEnqueued: number; readonly closedLoopPasses: number; readonly leadsStreamed: number; readonly firstLeadMs?: number }
  readonly world?: MaterializedWorld; readonly assetFrontier?: AssetFrontierSnapshot; readonly turnEconomics?: Option7TurnEconomicsSnapshot // C12: VerdictGate trips, CodeMemo, WorldEscrow, startup lanes // C7 conservation-asserted asset + operation coverage (asset-owner path)
}

const BASE_TOOL_NAMES: readonly string[] = ['http_send', 'hmac_sign', 'race_burst', 'fork_branch', 'verify_chain', 'verify_corroborated', 'complete']
const ORACLE_TOOL_NAMES: readonly string[] = ['mint_canary', 'check_canary', 'browser_verify', 'submit_verify_script', 'code_graph']
const WHITEBOX_TOOL_NAMES: readonly string[] = [...BASE_TOOL_NAMES, 'read_source', 'grep_source'], REPO_BASH_TOOL_NAMES: readonly string[] = [...WHITEBOX_TOOL_NAMES, 'repo_bash']
const DEFAULT_ASSET_CONCURRENCY = 4, MAX_TRACE_BYTES = 16 * 1024, DELTA_COMPACT_THRESHOLD = 48 // 48 deltas (~24 turns) before folding: 16 caused source-read amnesia within ~4 reads
const WAVE2_RETIRED_REASON = 'retired: Lead Market closed loop owns continuation', WORLD_STATE_HEADER = '## Persona World State', EMPTY_TURN_NOTE = { text: '[host] model turn returned no tool calls.' }
/** Tools outside a host-handled (lead-market / world-seeder) turn's offered vocabulary are never executed; the durable transcript must say so, never a fabricated success. */
const notOfferedResult = (tool: string, handledBy: HostTurnOwner): string => JSON.stringify({ ok: false, error: 'TOOL_NOT_OFFERED', handledBy, detail: `${tool.slice(0, 64)} is not offered on this ${handledBy.replace('_', '-')} turn; it was ignored and not executed` }); type HostTurnOwner = 'lead_market' | 'world_seeder' | 'static_auditor'
/** Per-asset live activity; `origins` = canonical HTTP origins any of the asset's branches recorded an exchange on (origin-coverage frontier). */
type AssetActivity = { sourceBudget: SourceCallBudgetState; mutations: number; verifyCalls: number; nudged: boolean; verifyRejects: string[]; missingFacts: string[]; origins: Set<string> }
const canonicalOrigin = (raw: unknown): string | null => { if (typeof raw !== 'string') return null; try { const o = new URL(raw.trim()).origin.toLowerCase(); return o.startsWith('http://') || o.startsWith('https://') ? o : null } catch { return null } }
const finiteNum = (v: unknown): number | undefined => (typeof v === 'number' && Number.isFinite(v) ? v : undefined)
const pushBounded = (list: string[], item: string, max: number): void => { list.push(item); if (list.length > max) list.splice(0, list.length - max) }
const MUTATION_VERBS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])
/** Verdict-bearing tools whose `verified: false` outcomes are kernel rejects (compiled drafts, direct oracles, `prove_hypothesis`): THE VerdictGate set. */
export const VERDICT_TOOLS: ReadonlySet<string> = VERDICT_TOOL_NAMES, MAX_RECORDED_REJECTS = 8
const valueDigest = (value: string): string => `sha256:${createHash('sha256').update(value, 'utf8').digest('hex').slice(0, 12)}`

function normalizeApprovedOrigins(deps: Option7EngineDeps): readonly string[] {
  const raw = deps.allowedOrigins && deps.allowedOrigins.length > 0 ? deps.allowedOrigins : [...deps.routes.map(r => r.origin), ...(deps.browser?.allowedOrigins ?? [])]
  const out = new Set<string>()
  for (const item of raw) { const t = typeof item === 'string' ? item.trim() : ''; if (t.startsWith('http://') || t.startsWith('https://')) try { out.add(new URL(t).origin.toLowerCase()) } catch { /* ignore */ } }
  return [...out]
}

/** Run the complete Option 7 v9 engine for one authorized scan run. */
export const runOption7V9Engine = (deps: Option7EngineDeps): Promise<Option7RunResult> => new Option7Engine(deps).run()

class Option7Engine implements Option7ToolContext {
  deps: Option7EngineDeps; readonly now: () => number; readonly bus: EvidenceBus; readonly grid: ProxyGrid
  readonly ledger = new ResourceIsolationLedger(); readonly forks: ContextForkManager; readonly circuit: ProviderCircuitBreakerRouter
  readonly compiler: CausalChainAutoCompiler; readonly allowedOrigins: readonly string[]
  readonly vault = new Map<string, { value: string; transport: GridCapabilityTransport }>()
  readonly exchanges: BrokerExchangeRecord[] = []; readonly capabilityNodes: CapabilityNodeRecord[] = []
  readonly confirmed: Option7ConfirmedFinding[] = []; readonly notes: string[] = []
  /** C10-A: one `verify_chain` dedup ledger & v10 confirmed-endpoint ledger per run (never per wave/branch). */
  readonly verifyDedup = createVerifyDedupLedger(); readonly confirmedEndpoints = new ConfirmedEndpointLedger()
  readonly counts: Option7ToolCounts = { forksCreated: 0, prefixCachePreservedCount: 0, negativeCacheHits: 0, capabilityUnlocks: 0, raceBurstsExecuted: 0, autoCompiledDrafts: 0, policyDenials: 0, turnsExecuted: 0 }
  private readonly toolCounts = { http_send: 0, hmac_sign: 0, read_source: 0, grep_source: 0, repo_bash: 0, verify_chain: 0, fork_branch: 0, race_burst: 0, code_graph: 0, mint_canary: 0, check_canary: 0, browser_verify: 0, submit_verify_script: 0, verify_corroborated: 0 } as { -readonly [K in keyof Option7ToolMixCounts]-?: number } & Pick<Option7ToolMixCounts, 'verify_claim' | 'run_experiment' | 'prove_boundary' | 'prove_hypothesis'> // companion verdict tools counted lazily (result shape unchanged when unused)
  private readonly modelClient: Option7ModelClient | null; private readonly hasSourceTools: boolean
  private readonly activeToolNames: readonly string[]; private readonly pendingBranchHints = new Map<string, string[]>()
  private readonly assetActivity = new Map<string, AssetActivity>(); private readonly policyBlockedCaps = new Set<string>()
  private readonly assetPrefixes = new Map<string, readonly ContextMessage[]>(); private readonly branchDigestVersion = new Map<string, number>()
  private liveRoutes: readonly GridRoute[] = []; private matrixRemainingLeads: readonly ExecutableLeadInput[] = []; private startedAtMs = 0; private policyOnlyTurns = 0
  private leadMarketResult?: LeadMarketSnapshot; private spendResult?: SpendControllerTelemetry; private matrixSweepResult?: MatrixSweepResult; private huntersResult?: Option7RunResult['hunters']; private assetFrontierResult?: AssetFrontierSnapshot
  private readonly succeededGets = new Map<string, Map<string, { status: number; exchangeId: string }>>()
  private readonly verifiedExchangeIds = new Set<string>(); private readonly hostExchangeIds = new Map<string, string>()
  private readonly mintedValues = new Set<string>(); private readonly hunterAssets = new Map<string, CrownJewelAsset>(); private readonly leadAssetIds = new Map<string, string>(); private serviceOriginMap: Record<string, readonly string[]> = {}
  private authXRayState: AuthXRayState = { report: null, brief: '', error: undefined }
  readonly credentialProvenance: CredentialProvenanceStore; private worldResult?: MaterializedWorld; private worldDigest = ''
  private readonly c12: Option7C12Runtime // C12 run-scoped turn economics: VerdictGate, finite branch turns, 2-lane startup + WorldEscrow, CodeMemo
  private browserEndpointCount = 0; private exchangeSeq = 0; private capabilitySeq = 0; private callSeq = 0; private failedTurns = 0; private worldStateFailed = false
  private emitSeq = 0; private readonly emitTurn: ReturnType<typeof createTurnEmitter> = (emit => (base, assistant) => emit({ ...base, turnsExecuted: ++this.emitSeq }, assistant))(createTurnEmitter(() => this.deps.onTurn, note => this.notes.push(note))) // `turnsExecuted` stamped at EMIT time: branch turns (numbered before their awaited tools) and concurrent full-duplex hunter turns never emit out of order

  constructor(deps: Option7EngineDeps) {
    this.deps = deps; this.now = deps.now ?? (() => Date.now())
    if (deps.negativeCache !== undefined && deps.negativeCache !== null && !(deps.negativeCache instanceof NegativeKnowledgeCache)) throw new TypeError('Option 7 deps.negativeCache must be a NegativeKnowledgeCache instance (fail-closed).')
    this.allowedOrigins = normalizeApprovedOrigins(deps); this.credentialProvenance = deps.credentialProvenance ?? deps.verifier?.credentialProvenance ?? new CredentialProvenanceStore() // share the verifier/adjudicator store
    this.hasSourceTools = typeof deps.repoDir === 'string' && deps.repoDir.trim().length > 0
    const baseTools = !this.hasSourceTools ? BASE_TOOL_NAMES : deps.repoBash ? REPO_BASH_TOOL_NAMES : WHITEBOX_TOOL_NAMES
    this.activeToolNames = deps.oracleHandlers ? [...baseTools, ...ORACLE_TOOL_NAMES.filter(n => n !== 'code_graph' || (this.hasSourceTools && deps.oracleHandlers?.codeGraph))] : baseTools
    this.bus = new EvidenceBus({ runId: deps.runId }); this.grid = new ProxyGrid({ runId: deps.runId })
    this.forks = new ContextForkManager({
      runId: deps.runId, maxConcurrentBranches: deps.maxConcurrentBranches ?? Math.max(16, this.assetConcurrency() * 2), // >= 8-12 concurrent Flash workers
      ...(deps.maxForkDepth !== undefined ? { maxForkDepth: deps.maxForkDepth } : {}), now: this.now,
    })
    this.circuit = new ProviderCircuitBreakerRouter({ now: this.now }); this.compiler = new CausalChainAutoCompiler(deps.compileMaxDepth !== undefined ? { maxDepth: deps.compileMaxDepth } : {})
    if (!deps.turnDriver && !deps.modelEndpoint) throw new TypeError('runOption7V9Engine requires a turnDriver or a modelEndpoint (no silent fallback).')
    this.modelClient = deps.turnDriver ? null : createResponsesModelClient({
      endpoint: deps.modelEndpoint!, modelName: deps.modelName ?? 'kovo-v9-option7',
      transport: deps.modelTransport ?? deps.transport,
      toolDeclarations: this.activeToolNames.map(name => ({ type: 'function', name, description: `Option 7 investigator tool ${name}` })),
      select: () => {
        const ids = this.deps.modelProviderIds ?? ['v9-primary'], decision = this.circuit.orderCandidates(ids.map(id => ({ id })), { investigatorId: 'v9-option7' }), providerId = decision.ordered[0]?.id ?? ids[0]!
        return { providerId, probe: decision.probeProviderId === providerId }
      },
      recordSuccess: providerId => this.circuit.recordSuccess(providerId, { investigatorId: 'v9-option7' }),
      recordFailure: (providerId, input) => this.circuit.recordFailure(providerId, input),
    })
    this.c12 = new Option7C12Runtime({ runId: deps.runId, onNote: note => this.notes.push(note), resolveExchangeOp: id => { const ex = this.exchanges.findLast(e => e.exchangeId === id); return ex ? `${ex.method} ${ex.path}` : undefined } })
  }

  async run(): Promise<Option7RunResult> {
    try {
      this.startedAtMs = this.now()
      this.seedGrid()
      this.authXRayState = this.runAuthXRay(); const staticAudit = this.runStaticAudit() // B1: overlaps browser discovery / World Builder / matrix sweep
      const browserSnapshot = await this.runBrowserDiscovery()
      this.browserEndpointCount = browserSnapshot?.endpoints.length ?? 0
      const browserRoutes: GridRoute[] = (browserSnapshot?.endpoints ?? []).map(ep => ({
        routeKey: `${ep.origin.toLowerCase()} ${ep.method.toUpperCase()} ${ep.pathTemplate}`, origin: ep.origin.toLowerCase(),
        method: ep.method.toUpperCase(), pathTemplate: ep.pathTemplate, authSchemes: [],
        isMutation: ['POST', 'PUT', 'PATCH', 'DELETE'].includes(ep.method.toUpperCase()), isAuthInfra: false, authoritative: true,
      }))
      this.liveRoutes = [...this.deps.routes, ...browserRoutes]; this.confirmedEndpoints.setKnownRoutes(this.liveRoutes)
      this.serviceOriginMap = correlateServiceOrigins({ allowedOrigins: this.allowedOrigins, liveRoutes: this.liveRoutes, authXRay: this.authXRayState.report })
      await this.c12.startup({ ...(this.deps.signal ? { signal: this.deps.signal } : {}), readiness: { origins: this.allowedOrigins.length, principals: this.deps.principals.length, seedOps: this.liveRoutes.length }, laneB: () => this.runWorldBuilder().then(() => this.worldResult) }) // Lane A host-known readiness || Lane B World Builder (awaited unless KOVO_V12_TWO_LANE_STARTUP)
      const matrixLeads = await this.runMatrixSweep(); await staticAudit // Top-10 static-audit leads land in codeAuditHypotheses before triage + Lead Market seeding (Turn 1)
      const triage = triageCrownJewelAssetsDetailed({
        routes: this.deps.routes, authXRay: this.authXRayState.report, browserSnapshot,
        ...(this.deps.codeAuditHypotheses?.length ? { codeAuditHypotheses: this.deps.codeAuditHypotheses } : {}),
        principals: this.deps.principals, ...(this.deps.maxAssets !== undefined ? { maxAssets: this.deps.maxAssets } : {}),
        ...(this.deps.edgeProtectedOrigins?.length ? { edgeProtectedOrigins: this.deps.edgeProtectedOrigins } : {}), ...(this.deps.runtimeServerActions?.length ? { runtimeServerActions: this.deps.runtimeServerActions } : {}),
      }), assets = triage.assets
      if (this.deps.leadMarketEnabled ?? isV10LeadMarketEnabled()) {
        const sweep = await executeLeadMarketSweep({
          routes: this.liveRoutes, principals: this.deps.principals, allowedOrigins: this.allowedOrigins, authXRay: this.authXRayState.report,
          ...(this.deps.dataAccessObligations ? { obligations: this.deps.dataAccessObligations } : {}), ...(this.deps.codeAuditHypotheses ? { codeAuditHypotheses: this.deps.codeAuditHypotheses } : {}), ...(this.deps.workflowPlans?.length ? { workflowPlans: this.deps.workflowPlans } : {}), ...(matrixLeads.length > 0 ? { seedLeads: matrixLeads } : {}),
          ...(this.deps.turnDriver ? { turnDriver: this.recordedLeadMarketDriver(this.deps.turnDriver) } : {}), ...(this.deps.budgetUsd !== undefined ? { budgetUsd: this.deps.budgetUsd } : {}),
          ...(this.deps.spentUsd ? { spentUsd: this.deps.spentUsd } : {}), ...(this.deps.deadlineMs !== undefined ? { deadlineMs: this.deps.deadlineMs } : {}),
          startedAtMs: finiteNum(this.deps.runStartedAtMs) ?? this.startedAtMs, now: this.now, ...(this.deps.requestBudget !== undefined ? { requestBudget: this.deps.requestBudget } : {}),
          ...(this.deps.hasReasoningPool !== undefined ? { hasReasoningPool: this.deps.hasReasoningPool } : {}), ...(this.deps.signal ? { signal: this.deps.signal } : {}),
          ...(this.deps.shouldStop ? { shouldStop: this.deps.shouldStop } : {}), ...(this.deps.oracleHandlers?.submitVerifyScript ? { submitVerifyScript: wrapConfirmedSubmitVerifyScript(this.deps.oracleHandlers.submitVerifyScript, this.confirmedEndpoints, () => `v10_script_${this.confirmed.length + 1}`) } : {}),
          onNote: n => this.notes.push(n), ...(this.hasSourceTools ? { executeSourceTool: (sessionId: string, action: InvestigatorAction) => this.executeHunterTool(sessionId, action), sourceToolNames: this.activeToolNames.filter(t => SOURCE_CALL_TOOLS.has(t)) } : {}), ...((this.deps.fullDuplexHunters ?? isFullDuplexHuntersEnabled()) ? { executeLiveTool: (sessionId: string, action: InvestigatorAction) => this.executeHunterTool(sessionId, action, true), liveToolNames: this.hunterLiveToolNames() } : {}),
          resolveHandlerSlice: lead => this.handlerSliceFor(lead, this.leadAssetIds.get(lead.id)), proveHypothesis: this.tier2ProveHost(), ...(this.deps.frontierStore ? { frontierStore: this.deps.frontierStore } : {}), // C11 Tier-2 hand-off + C7 durable lead frontier (same run SQLite handle, `lead` lane)
          runFocusedAsset: async (focusedAsset, lead) => {
            const cBefore = this.confirmed.length, exBefore = this.exchanges.length; this.leadAssetIds.set(lead.id, focusedAsset.assetId); await this.runAssetOwner(focusedAsset)
            const act = this.assetActivity.get(focusedAsset.assetId)
            return { confirmedDelta: this.confirmed.length - cBefore, kernelRejectReasons: [...(act?.verifyRejects ?? [])], failedTrace: this.exchanges.slice(exBefore).map(ex => ({ exchangeId: ex.exchangeId, method: ex.method, origin: ex.origin, path: ex.path, status: ex.status, ...(ex.personaId ? { principalId: ex.personaId } : {}) })) }
          },
        })
        this.leadMarketResult = sweep.market; this.spendResult = sweep.spend
        this.huntersResult = { summaries: sweep.hunterSummaries, topology: sweep.topology, skepticDropped: sweep.skepticDropped, siblingLeadsEnqueued: sweep.siblingLeadsEnqueued, closedLoopPasses: sweep.closedLoopPasses, leadsStreamed: sweep.hunterLeadsStreamed, ...(sweep.firstHunterLeadMs !== undefined ? { firstLeadMs: sweep.firstHunterLeadMs } : {}) }
        return this.buildResult([...(sweep.assets.length > 0 ? sweep.assets : assets), ...await this.drainAssetFrontier(triage, true)], browserSnapshot) // C7: the omitted triage tail stays ledger-visible under the Lead Market (drained under KOVO_FRONTIER_V2)
      }
      return this.buildResult(await this.drainAssetFrontier(triage, false), browserSnapshot)
    } finally {
      await this.c12.dispose(); this.ledger.dispose(); this.forks.dispose(); this.bus.dispose(); this.grid.dispose(); this.deps.oracleHandlers?.codeGraph?.dispose()
      this.vault.clear(); this.mintedValues.clear(); this.pendingBranchHints.clear(); this.assetActivity.clear(); this.leadAssetIds.clear(); this.assetPrefixes.clear(); this.branchDigestVersion.clear(); this.confirmedEndpoints.clear(); this.matrixRemainingLeads = []; this.succeededGets.clear(); this.verifiedExchangeIds.clear()
      this.exchanges.length = 0; this.capabilityNodes.length = 0
    }
  }

  /** C7 asset frontier (durable `frontierStore` when wired; emits `v9.option7.asset_frontier`): the triage wave best-first (+ omitted tail under KOVO_FRONTIER_V2), or only the tail when the Lead Market owns the wave. */
  private async drainAssetFrontier(triage: AssetTriageResult, leadMarketOwnsWave: boolean): Promise<readonly CrownJewelAsset[]> {
    let assetsSucceeded = 0; const assetErrors: unknown[] = []
    const phase = await runAssetFrontierPhase({ triage, leadMarketOwnsWave, ...(this.deps.frontierV2 !== undefined ? { frontierV2: this.deps.frontierV2 } : {}), ...(this.deps.frontierStore ? { store: this.deps.frontierStore } : {}), ...(this.deps.onEvent ? { onEvent: this.deps.onEvent } : {}), concurrency: this.assetConcurrency(), stopReason: () => this.checkStopReason(), runAsset: async ({ asset }) => {
      try {
        await this.runAssetOwner(asset); await this.runOriginCoverage(asset); assetsSucceeded += 1
        this.emitFact({ kind: 'note', origin: this.preferredOriginForAsset(asset), summary: `Asset '${asset.assetId}' (${asset.category}) sweep completed (${this.confirmed.length} confirmed finding(s) run-wide).`, data: { assetId: asset.assetId, category: asset.category, turnsExecuted: this.counts.turnsExecuted } })
      } catch (err) {
        if (isRunStopError(this, err)) return { confirmed: false, halt: true }
        this.notes.push(`asset '${asset.assetId}' isolated error: ${(err instanceof Error ? err.message : String(err)).slice(0, 220)}`); assetErrors.push(err)
      }
      return { confirmed: this.confirmed.some(f => f.assetId === asset.assetId) }
    } })
    this.assetFrontierResult = phase.snapshot; if (assetsSucceeded === 0 && this.counts.turnsExecuted === 0 && assetErrors.length > 0 && this.checkStopReason() === null) throw assetErrors[0]
    return phase.assets
  }

  private seedGrid(): void {
    for (const principal of this.deps.principals) this.grid.registerPrincipal(principal); const coveredOrigins = new Set<string>()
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
      session = await createProxyWiredBrowserSession(buildBrowserDiscoverySessionOptions({ ...b, runId: this.deps.runId, wireCatalog: this.deps.wireCatalog,
        fallbackVictimOwnerId: resolveMatrixSweepActors(this.deps.principals).victimOwner?.id ?? null }))
      for (const entryUrl of b.entryUrls) await session.navigate(entryUrl)
      const snapshot = session.snapshot()
      if (snapshot.wireExemplars.length > 0) this.deps.personaLedger?.hydrateFromWireExemplars(snapshot.wireExemplars, b.secrets)
      for (const ep of snapshot.endpoints.slice(0, 64)) this.bus.publish({ kind: 'browser_endpoint', assetId: 'asset_origin_browser', origin: ep.origin, method: ep.method, pathTemplate: ep.pathTemplate, source: 'browser_network' })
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
    const kickoffLines = [`Begin the defensive verification sweep for asset '${asset.assetId}'. Falsify or refute each listed invariant with differential probes, then settle.`]
    if (this.hasSourceTools) kickoffLines.push(`Source tools (${this.activeToolNames.filter(t => SOURCE_CALL_TOOLS.has(t)).join('/')}) have no per-asset quota: interleave them freely with live http_send / race_burst / browser_verify probes. Only an identical call repeated ${IDENTICAL_SOURCE_CALL_REPEAT_LIMIT}x with no new evidence is refused.`)
    if (this.activeToolNames.includes('code_graph')) kickoffLines.push('code_graph answers definitions / callers / route_handler / middleware_chain / stats in one bounded call — use it before multi-turn grep_source or repo_bash scans.')
    const directory = this.renderRouteDirectory(asset); if (directory.length > 0) kickoffLines.push(directory)
    const statusDigest = this.renderConfirmedDigest(asset); if (statusDigest.length > 0) kickoffLines.push(statusDigest)
    const initialWorldState = this.initialWorldState(), prefix: ContextMessage[] = [{ role: 'system', content: initialWorldState && !systemPrompt.includes(WORLD_STATE_HEADER) ? `${systemPrompt}\n${initialWorldState}` : systemPrompt }, { role: 'user', content: kickoffLines.join('\n') }] // world state baked ONCE into the cached prefix (never rewritten per turn)
    this.assetPrefixes.set(asset.assetId, prefix)
    const root = this.forks.createRootBranch(asset.assetId, prefix); this.branchDigestVersion.set(root.branchId, this.confirmedEndpoints.version)
    try { await this.runBranchLoop(root.branchId, asset, this.maxTurns(asset)) } finally {
      this.pendingBranchHints.delete(root.branchId); this.c12.releaseBranch(root.branchId); this.branchDigestVersion.delete(root.branchId)
      const cur = this.forks.getBranch(root.branchId)
      if (cur && cur.status === 'active') this.forks.pruneBranch(root.branchId, 'asset owner loop ended')
    }
  }

  /** Origin-coverage frontier exhaustion (classic investigator path): an asset owner runs ONE root branch, so a multi-origin asset (e.g. sibling vhosts) can settle after probing one origin. Once engaged (>= 1 recorded exchange), the first approved HTTP origin of the asset none of its branches touched gets a focused continuation over the same cached prefix, repeated while that frontier remains. A continuation probing no new origin exhausts its target, so the frontier strictly shrinks (bounded by the asset's own origins, no turn/round micro-cap); operator budgets, `shouldStop` and the identical-action stall guard still govern every branch. */
  private async runOriginCoverage(asset: CrownJewelAsset): Promise<void> {
    const prefix = this.assetPrefixes.get(asset.assetId), act = this.assetActivity.get(asset.assetId)
    const origins = [...new Set(asset.origins.map(canonicalOrigin).filter((o): o is string => o !== null && this.allowedOrigins.includes(o)))]
    if (!prefix || !act || act.origins.size === 0 || origins.length < 2) return
    const exhausted = new Set<string>(), next = (): string | undefined => origins.find(o => !act.origins.has(o) && !exhausted.has(o))
    for (let origin = next(); origin !== undefined; origin = next()) {
      if (this.checkStopReason() !== null || this.totalTurnBudgetReached()) return
      const probedBefore = act.origins.size
      this.notes.push(`origin coverage: '${asset.assetId}' continuation on unprobed origin ${origin} (${act.origins.size}/${origins.length} probed)`)
      const branch = this.forks.createRootBranch(asset.assetId, prefix)
      this.branchDigestVersion.set(branch.branchId, this.confirmedEndpoints.version)
      const directory = this.renderRouteDirectory(asset)
      this.forks.appendDelta(branch.branchId, { role: 'user', content: [
        `Origin-coverage continuation for asset '${asset.assetId}': approved origin ${origin} belongs to this asset but no branch has probed it yet (already probed: ${[...act.origins].join(', ')}).`,
        `Run the same differential verification against ${origin} (controls first, then the cross-principal variant) and call verify_chain on the terminal exchange, or call complete if the invariant holds there.`,
        ...(directory.length > 0 ? [directory] : []),
      ].join('\n') })
      try { await this.runBranchLoop(branch.branchId, asset, this.maxTurns(asset)) } finally {
        this.pendingBranchHints.delete(branch.branchId); this.c12.releaseBranch(branch.branchId); this.branchDigestVersion.delete(branch.branchId)
        if (this.forks.getBranch(branch.branchId)?.status === 'active') this.forks.pruneBranch(branch.branchId, 'origin-coverage continuation ended')
      }
      if (act.origins.size === probedBefore) exhausted.add(origin)
    }
  }

  private activityFor(assetId: string): AssetActivity {
    let act = this.assetActivity.get(assetId)
    if (!act) this.assetActivity.set(assetId, act = { sourceBudget: createSourceCallBudgetState(), mutations: 0, verifyCalls: 0, nudged: false, verifyRejects: [], missingFacts: [], origins: new Set() })
    return act
  }

  /** Source tools carry no per-asset quota: the identical-call stall guard runs before dispatch (`runBranchLoop` / hunters). */
  consumeSourceReadBudget(assetId: string): { allowed: boolean; used: number; limit: number } { return { allowed: true, used: this.activityFor(assetId).sourceBudget.totalCalls, limit: Number.MAX_SAFE_INTEGER } }

  private hunterLiveToolNames(): string[] { const h = this.deps.oracleHandlers; return offeredHunterLiveTools(this.activeToolNames, { verifyClaim: !!h?.submitVerifyScript?.verifyClaim, runExperiment: !!h?.runExperimentPlan, proveHypothesis: Boolean(h?.proveHypothesis) }) } // C3-P1 S5 full-duplex hunter live tools this run can execute (verify_claim / run_experiment / prove_hypothesis only with their host handlers; prove_boundary with its verdict hosts)
  /** Dispatch one hunter call host-side: repo-jailed source tools under the identical-call stall guard, or (`live`) wire / verdict tools with the same executors, tool-mix + verdict accounting as an investigator branch. */
  private async executeHunterTool(sessionId: string, action: InvestigatorAction, live = false): Promise<string> {
    if (!(live ? this.hunterLiveToolNames().includes(action.tool) : SOURCE_CALL_TOOLS.has(action.tool) && this.activeToolNames.includes(action.tool))) return JSON.stringify({ ok: false, errorCode: 'TOOL_NOT_OFFERED', tool: action.tool })
    const asset = this.hunterAssets.get(sessionId) ?? this.hunterAssets.set(sessionId, buildHunterAsset(sessionId, `Hunter ${sessionId}`, { allowedOrigins: this.allowedOrigins, routes: [], principals: this.deps.principals })).get(sessionId)!
    const act = this.activityFor(asset.assetId), { tool: _t, callId: _c, ...args } = action as unknown as Record<string, unknown>, signature = sourceCallSignature(action.tool, args)
    if (!live && !consumeSourceCallSlot(act.sourceBudget, action.tool, signature).allowed) return renderSourceCapNudge(action.tool, act.sourceBudget, signature)
    this.bumpTool(action.tool); if (live && VERDICT_TOOLS.has(action.tool)) act.verifyCalls += 1
    const summary: string = isOracleToolAction(action) ? await executeOracleToolAction({ allowedOrigins: this.allowedOrigins, oracleHandlers: this.deps.oracleHandlers, confirmed: this.confirmed, confirmedEndpoints: this.confirmedEndpoints, notes: this.notes }, asset, action) : await executeInvestigatorAction(this.dispatchCtx(action, codeMemoLensOf(sessionId)), `hunter_${sessionId}`, asset, action)
    if (!live) return summary; const gated = this.c12.economy(`hunter_${sessionId}`).observe({ tool: action.tool, args, summary }).summary // C12 VerdictGate: hunter verdicts strike like branch verdicts
    this.recordSignal(act, action, gated); return gated
  }
  memoSourceTool(tool: string, args: Readonly<Record<string, unknown>>, read: () => string): string { return this.c12.sourceToolResult(tool, args, read) } /* C12 CodeMemo: identical read_source / grep_source across branches + hunters reuse one jailed read */
  mintWatermark(): number { return this.toolCounts.mint_canary } /* direct-oracle verify-cap evidence watermark (C3-P1 S4) */ private bumpTool(tool: string): void { const c = this.toolCounts as Record<string, number>; if (tool in c || VERDICT_TOOLS.has(tool)) c[tool] = (c[tool] ?? 0) + 1 }

  /** Attribute structured (JSON) tool outcomes to the asset: EVERY `verified: false` verdict (compiled-draft AND direct-oracle `compiled: false`) is a kernel reject eligible for repair / Tier-2 escalation; live wire sends reset the source-call stall window. */
  private recordSignal(act: AssetActivity, action: InvestigatorAction, summary: string): void {
    const verdictTool = VERDICT_TOOLS.has(action.tool)
    if (!verdictTool && action.tool !== 'http_send' && action.tool !== 'race_burst') return
    const out = parseToolSummary(summary); if (!out) return
    if (verdictTool) {
      if (out.alreadyConfirmed === true) { act.verifyCalls = Math.max(0, act.verifyCalls - 1); return }
      if (out.verified === false && !isVerdictRedirect(out)) { // a typed `use_prove_hypothesis` redirect is routing, not a kernel reject
        const oracle = typeof out.directOracle === 'string' ? `${out.directOracle}: ` : out.compiled === true ? 'compiled: ' : ''
        pushBounded(act.verifyRejects, `${oracle}${String(out.reason ?? out.reasonCode ?? out.errorCode ?? 'rejected')}`.slice(0, 160), MAX_RECORDED_REJECTS)
        for (const f of Array.isArray(out.missingFacts) ? out.missingFacts : []) if (typeof f === 'string' && !act.missingFacts.includes(f)) pushBounded(act.missingFacts, f.slice(0, 64), MAX_RECORDED_REJECTS)
      }
      return
    }
    if (out.wireSent === true) recordSourceBudgetWireProgress(act.sourceBudget)
    const ids = [out.exchangeId, ...(Array.isArray(out.exchangeIds) ? out.exchangeIds : [])].filter((id): id is string => typeof id === 'string')
    for (const id of ids) { const origin = canonicalOrigin(this.exchanges.findLast(ex => ex.exchangeId === id)?.origin); if (origin) act.origins.add(origin) }
  }

  async runBranchLoop(branchId: string, asset: CrownJewelAsset, maxTurns: number): Promise<void> {
    const act = this.activityFor(asset.assetId), confirmedBefore = this.confirmed.length, branchStartIndex = this.exchanges.length
    const secondPersonaNudge = createBranchSecondPersonaTracker({ principals: this.deps.principals, allowedPrincipalIds: this.allowedPrincipalIds() })
    let settled = false, stallTurns = 0
    const seenActions = new Set<string>(), turnCap = Math.min(maxTurns, this.maxTurns(asset)) // finite even if a caller passes Infinity
    const econ = await this.c12.openBranch(branchId, this.deps.signal) // C12: 2-lane escrow park + VerdictGate strikes keyed per evidence epoch (new exchange / mint = repair)
    for (let turn = 1; turn <= turnCap; turn += 1) {
      if (this.checkStopReason() !== null) return
      if (this.totalTurnBudgetReached()) { this.notes.push(`explicit maxTotalTurns budget ${this.deps.maxTotalTurns} reached`); break }
      const unread = this.bus.drainForAsset(asset.assetId)
      if (unread.length > 0) { const digest = renderEvidenceBusDigest(unread); if (digest.length > 0) this.forks.appendDelta(branchId, { role: 'user', content: digest }) }
      const branch = this.forks.getBranch(branchId)
      if (!branch || branch.status !== 'active') return
      const messages = this.withLiveWorldState(this.forks.materializeMessages(branchId), 'trailing', branchId, asset)
      const actions = await this.durableTurn({ assetId: asset.assetId, branchId, turn }, () => this.deps.turnDriver
        ? this.deps.turnDriver({ asset, branchId, turn, messages, toolNames: this.activeToolNames }) : this.modelTurn(systemOf(messages), messages))
      this.counts.turnsExecuted += 1
      const assistant = assistantOutputOf(actions), entries: Option7TurnEntry[] = [], base = { assetId: asset.assetId, branchId, turn, turnsExecuted: this.counts.turnsExecuted + this.failedTurns, entries }
      if (actions.length === 0) { this.emitTurn(base, assistant ?? EMPTY_TURN_NOTE); break }
      let progress = false
      for (const action of actions) {
        const callId = action.callId ?? `call_${++this.callSeq}`
        this.bumpTool(action.tool)
        if ((action.tool === 'http_send' && MUTATION_VERBS.has(String(action.method ?? '').trim().toUpperCase())) || (action.tool === 'race_burst' && MUTATION_VERBS.has(String(action.method ?? 'POST').trim().toUpperCase()))) act.mutations += 1
        if (VERDICT_TOOLS.has(action.tool)) act.verifyCalls += 1
        const { tool: _t, callId: _c, ...cleanArgs } = action as Record<string, unknown>
        const signature = sourceCallSignature(action.tool, cleanArgs)
        if (!seenActions.has(signature)) { seenActions.add(signature); progress = true }
        const sourceCapped = this.hasSourceTools && SOURCE_CALL_TOOLS.has(action.tool) && !consumeSourceCallSlot(act.sourceBudget, action.tool, signature).allowed
        const rawSummary = sourceCapped
          ? renderSourceCapNudge(action.tool, act.sourceBudget, signature)
          : isOracleToolAction(action)
            ? await executeOracleToolAction({ allowedOrigins: this.allowedOrigins, oracleHandlers: this.deps.oracleHandlers, confirmed: this.confirmed, confirmedEndpoints: this.confirmedEndpoints, notes: this.notes, onWireProgress: () => { recordSourceBudgetWireProgress(act.sourceBudget) } }, asset, action)
            : await executeInvestigatorAction(this.dispatchCtx(action), branchId, asset, action)
        const { summary, tripped } = econ.observe({ tool: action.tool, args: cleanArgs, summary: rawSummary }) // C12 VerdictGate: identical strike #2 trips
        this.recordSignal(act, action, summary); secondPersonaNudge.observe(action, summary, turn)
        if (!progress && !tripped && (VERDICT_TOOLS.has(action.tool) || parseToolSummary(summary)?.wireSent === true)) progress = true // live evidence is progress even when repeated; a tripped verdict (even one reporting wireSent) never is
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
      if (settled || econ.halted) break // econ.halted only under KOVO_V12_VERDICT_GATE_HALT
      // Identical-action stall guard: consecutive turns that only repeat already-answered calls make zero progress.
      stallTurns = progress ? 0 : stallTurns + 1
      if (stallTurns >= OPTION7_BRANCH_STALL_TURNS) { this.notes.push(`branch ${branchId} ended: ${stallTurns} consecutive identical-action turn(s) (stall guard)`); break }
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

  /** Explicit operator turn budget (`maxTotalTurns`); pure policy-rejection turns are credited back (bounded). */
  private totalTurnBudgetReached(): boolean {
    const cap = finiteNum(this.deps.maxTotalTurns)
    return cap !== undefined && cap > 0 && this.counts.turnsExecuted - this.policyOnlyTurns >= Math.floor(cap)
  }

  enqueueBranchHint(branchId: string, content: string): void {
    if (!content) return
    const list = this.pendingBranchHints.get(branchId)
    if (list) list.push(content)
    else this.pendingBranchHints.set(branchId, [content])
  }

  private renderRouteDirectory(asset: CrownJewelAsset): string {
    return renderOriginRouteDirectory({ asset, allowedOrigins: this.allowedOrigins, liveRoutes: this.liveRoutes, authXRay: this.authXRayState.report, serviceOriginMap: this.serviceOriginMap })
  }

  private async modelTurn(system: string, messages: readonly ContextMessage[]): Promise<readonly InvestigatorAction[]> {
    try { return await this.modelClient!.requestTurn({ system, messages: messages.filter(m => m.role !== 'system') }) }
    catch (err) { this.notes.push(`model turn failed: ${err instanceof Error ? err.message : String(err)}`); return [] }
  }

  /** C11 Tier-2 `use_prove_hypothesis` host for the Lead Market: the run's compiler (persisting via the verify_chain seam) whose kernel confirmations also land on this run's finding / confirmed-endpoint / evidence-bus ledgers, as a model `prove_hypothesis` does through `onConfirmed`. */
  private tier2ProveHost(): Option7OracleHandlers['proveHypothesis'] {
    const host = this.deps.oracleHandlers?.proveHypothesis, run = host?.run
    return !host || !run ? host : { ...host, run: async (spec, env) => {
      const res = await run(spec, env), cls = spec.hypothesisClass, { origin, path } = spec.target, method = spec.target.method.toUpperCase(), { assetId, invariants } = env.asset, principalId = spec.attackerPersona
      if (res.status !== 'confirmed' || res.planId !== env.planId || res.hypothesisClass !== cls) return res // the adapter discards a plan-mismatched verdict too
      const kind: SecurityInvariantKind = /^(tenancy_|secondary_fk|field_scope)/.test(cls) ? 'tenant_isolation' : 'privilege_boundary', invariantKind = (invariants.find(i => i.kind === kind) ?? invariants[0])?.kind ?? kind
      const findingId = res.findingId ?? `v9_finding_${this.confirmed.length + 1}`, draftId = `tier2_hypothesis_${cls}`, summary = `prove_hypothesis ${cls}: ${res.reasonCode}`
      this.confirmed.push({ findingId, assetId, invariantKind, principalId, draftId, summary, terminal: { origin, method, path, impactTier: MUTATION_VERBS.has(method) ? 'privileged_state_mutation' : 'read_disclosure' }, verifierReason: summary })
      this.confirmedEndpoints.record({ findingId, origin, method, path, invariantKind, source: 'verify_chain' }); this.bus.publish({ kind: 'invariant_falsified', assetId, invariantKind, principalId, findingId, draftId, summary }); return res
    } }
  }
  /** C2-P1: `http_send` `arm: 'setup' | 'control'` runs through a per-call view admitting arm-only (high-privilege) personas and tagging the transport request as a non-probe arm (live seam: never a verify terminal). */
  private dispatchCtx(action: InvestigatorAction, memoLens?: ReturnType<typeof codeMemoLensOf>): Option7ToolContext { // `memoLens`: a hunter session's lens, recorded as the CodeMemo producer of its source reads
    const arm = action.tool === 'http_send' && (action.arm === 'setup' || action.arm === 'control') ? action.arm : undefined, base = this.principalPolicy()
    if (!arm && !memoLens) return this
    const scoped = 'allowedPrincipalIds' in base ? base as ArmScopedPrincipalPolicy : null, policy = scoped ? { ...scoped, allowedPrincipalIds: [...new Set([...scoped.allowedPrincipalIds, ...(scoped.armOnlyPrincipalIds ?? [])])] } : base
    const deps: Option7EngineDeps = { ...this.deps, transport: req => this.deps.transport({ ...req, arm }) }, memo = (tool: string, args: Readonly<Record<string, unknown>>, read: () => string): string => this.c12.sourceToolResult(tool, args, read, memoLens)
    return new Proxy(this, { get: (t, k) => (arm && k === 'principalPolicy' ? () => policy : arm && k === 'deps' ? deps : memoLens && k === 'memoSourceTool' ? memo : (v => (typeof v === 'function' ? v.bind(t) : v))(Reflect.get(t, k, t))) })
  }
  /** C2-P1 `resolveHandlerSlice`: typed `missingFacts` + up to ±60 repo-jailed handler lines centred on the lead's `file:line` (within the 4 KB Tier-2 slice budget); `undefined` without readable source. */
  private handlerSliceFor(lead: ExecutableLead, assetId?: string): string | undefined {
    const loc = lead.handlerFileLine?.trim() ?? '', m = /^(.+?):(\d+)(?::\d+)?$/.exec(loc), file = m?.[1] ?? loc, line = Math.max(1, Number(m?.[2] ?? 1))
    const read = this.hasSourceTools && file ? this.c12.sourceWindow(file, line, () => { const r = readJailedSourceWindow(this.deps.repoDir!, file, { startLine: Math.max(1, line - 60), endLine: line + 60, maxLines: 121 }); return r.ok ? r : null }) : null // C12 CodeMemo: one jailed read per handler window per run
    if (!read) return undefined
    const facts = [...new Set([...(assetId ? this.assetActivity.get(assetId)?.missingFacts ?? [] : []), ...(lead.missingCheck ? [lead.missingCheck] : [])])], head = `${facts.length ? `missingFacts: ${facts.join(', ')}\n` : ''}// ${read.relPath}:${read.startLine}-${read.endLine}\n`
    const rows = read.content.split('\n'), at = Math.max(0, line - read.startLine)
    return head + ([60, 40, 25, 12, 0].map(r => rows.slice(Math.max(0, at - r), at + r + 1).join('\n')).find(t => head.length + t.length <= 3800) ?? '')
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
  markExchangeVerified(exchangeId: string): void { if (exchangeId) this.verifiedExchangeIds.add(exchangeId) }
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
      ...(input.responseJson !== undefined ? { responseJson: input.responseJson } : {}), ...(input.isRaceBurst === true ? { isRaceBurst: true } : {}), ...(input.hostExchangeId ? { hostExchangeId: input.hostExchangeId } : {}),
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

  /** C12 finite per-branch turn ceiling (never `Infinity`): operator `maxTurnsPerBranch` when set, else scaled by the asset's operations (run's live operations when no asset is given; `runBranchLoop` re-clamps to the asset). */
  maxTurns(asset?: CrownJewelAsset): number { return this.c12.branchMaxTurns({ ...(this.deps.maxTurnsPerBranch !== undefined ? { explicit: this.deps.maxTurnsPerBranch } : {}), workload: asset ? asset.routes.length : this.liveRoutes.length }) }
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
  /** World state + confirmed digest. `'trailing'` (branch turns): the cached prefix is never rewritten; live state + digest ride in ONE trailing ephemeral user message (zero self-inflicted KV drift). */
  private withLiveWorldState(messages: readonly ContextMessage[], into: 'trailing' | 'user', branchId?: string, asset?: CrownJewelAsset): readonly ContextMessage[] {
    const initialWorldState = this.initialWorldState(); let liveWorldState = initialWorldState; try { if (this.deps.renderWorldState) liveWorldState = this.withWorldDigest(this.deps.renderWorldState()) } catch (err) { if (!this.worldStateFailed) { this.worldStateFailed = true; this.notes.push(`world state render failed (using initial snapshot): ${(err instanceof Error ? err.message : String(err)).slice(0, 160)}`) } }
    const confirmedDigest = into === 'user' || branchId === undefined || this.branchDigestVersion.get(branchId) !== this.confirmedEndpoints.version ? this.renderConfirmedDigest(asset) : ''
    return into === 'trailing' ? withTrailingLiveContext(messages, { liveWorldState, confirmedDigest, worldStateHeader: WORLD_STATE_HEADER }) : applyLiveWorldStateAndDigest({ messages, into, initialWorldState, liveWorldState, worldStateHeader: WORLD_STATE_HEADER, confirmedDigest })
  }
  private initialWorldState(): string { return this.withWorldDigest(this.deps.initialWorldState ?? '') }
  /** A driver throw (every provider failed) may already be billed: persist a `turn_error` row, then rethrow (turnsUsed > 0 => durable turns > 0). */
  private async durableTurn(at: { assetId: string; branchId: string; turn: number }, run: () => Promise<readonly InvestigatorAction[]>): Promise<readonly InvestigatorAction[]> { try { return await run() } catch (err) { this.emitTurn({ ...at, turnsExecuted: this.counts.turnsExecuted + ++this.failedTurns, entries: [failedTurnEntry(`call_${++this.callSeq}`, err)] }, undefined); throw err } }
  /** Lead-market hunter / specialist / proof-synthesizer and Stage 0.5 Flash world-seeder LLM turns count in `turnsExecuted` and reach `onTurn`, so turnsUsed > 0 => durable transcript turns > 0. */
  private recordedLeadMarketDriver(driver: Option7TurnDriver, handledBy: HostTurnOwner = 'lead_market'): Option7TurnDriver {
    return async req => {
      const actions = await this.durableTurn({ assetId: req.asset.assetId, branchId: req.branchId, turn: req.turn }, () => driver({ ...req, messages: handledBy === 'static_auditor' ? req.messages : this.withLiveWorldState(req.messages, 'user', req.branchId, req.asset) })), turnsExecuted = ++this.counts.turnsExecuted + this.failedTurns, entries = actions.map(a => { const { tool, callId, ...args } = a as { tool: string; callId?: string } & Record<string, unknown>; return toTurnEntry(callId ?? `call_${++this.callSeq}`, tool, args, req.toolNames.includes(tool) ? JSON.stringify({ ok: true, handledBy }) : notOfferedResult(tool, handledBy)) })
      this.emitTurn({ assetId: req.asset.assetId, branchId: req.branchId, turn: req.turn, turnsExecuted, entries }, assistantOutputOf(actions) ?? EMPTY_TURN_NOTE); return actions
    }
  }
  /** B1 (default-OFF `KOVO_V11_STATIC_AUDITOR`): parallel map-reduce static audit — Stage A guard / authz-helper bodies first, then every AST route (Program Graph `#gql:` / tRPC / Next.js / REST handlers + Auth X-Ray, live-matched first; never gated on Auth X-Ray finding routes). White-box + LLM only (`--no-llm` never runs this engine, `--seed-surface-only` settles hunter-prefixed turns without an LLM call); guard leads (priority 99) then Top-10 route leads are prepended as Turn-1 hypotheses; emits `v9.option7.parallel_static_audit`. Never throws. */
  private async runStaticAudit(): Promise<void> {
    if (!(this.deps.staticAuditorEnabled ?? isParallelStaticAuditorEnabled())) return // live routes = seeded `deps.routes` (browser routes carry no source and land later; reading them here would be order-dependent)
    const base = this.deps.turnDriver ?? ((req: Option7TurnRequest) => this.modelTurn(systemOf(req.messages), req.messages)), driver = this.recordedLeadMarketDriver(req => base({ ...req, toolNames: [] }), 'static_auditor'), asset = buildHunterAsset('static_auditor', 'Parallel static guard-anomaly audit', { allowedOrigins: this.allowedOrigins, routes: [], principals: [] }) // toolNames [] => one-shot text turn per batch (own session key); recorded as `complete`
    try { const out = await runStaticAuditPipeline({ repoDir: this.hasSourceTools ? this.deps.repoDir! : null, liveRoutes: this.deps.routes, authXRayRoutes: this.authXRayState.report?.routes ?? null, llmCall: async c => staticAuditTextOf(await driver({ asset, branchId: `static_audit_b${c.batchIndex + 1}`, turn: c.batchIndex + 1, messages: [{ role: 'system', content: c.system }, { role: 'user', content: c.user }], toolNames: ['complete'], role: 'tactical' })), ...(this.deps.signal ? { signal: this.deps.signal } : {}), ...(this.deps.onEvent ? { onEvent: this.deps.onEvent } : {}) })
      this.notes.push(out.note); if (out.hypotheses.length > 0) this.deps = { ...this.deps, codeAuditHypotheses: [...out.hypotheses, ...(this.deps.codeAuditHypotheses ?? [])] } } catch (err) { this.notes.push(`static auditor failed closed: ${(err instanceof Error ? err.message : String(err)).slice(0, 160)}`) }
  }
  /** Stage 0.5 World Builder: materialize personas / canary child DAGs / derived credentials from the domain topology (white-box only). */
  private async runWorldBuilder(): Promise<void> {
    if (!(this.deps.worldBuilderEnabled ?? isV11WorldBuilderEnabled())) return
    const manifest = this.hasSourceTools ? buildDomainTopologyManifest({ routes: this.liveRoutes, principals: this.deps.principals }) : null, adopted: string[] = []
    try {
      this.worldResult = await materializeDomainState({
        manifest, canaryRunId: this.deps.runId, routes: this.liveRoutes, principals: this.deps.principals, testPrincipalIds: this.allowedPrincipalIds(), allowedOrigins: this.allowedOrigins,
        provenance: this.credentialProvenance, ...(finiteNum(this.deps.deadlineMs) !== undefined ? { remainingRunMs: this.deps.deadlineMs! - this.now() } : {}), ...(this.deps.signal ? { signal: this.deps.signal } : {}), shouldStop: () => this.checkStopReason(), ...(this.deps.personaLedger ? { personaLedger: this.deps.personaLedger } : {}), // Rail 2 (Flash seeder, white-box like Stage 0.5 itself): the run's own driver, durably recorded, + the repo for read_source/grep_source
        ...(this.hasSourceTools ? { flashSeeder: { turnDriver: this.recordedLeadMarketDriver(this.deps.turnDriver ?? (req => this.modelTurn(systemOf(req.messages), req.messages)), 'world_seeder'), repoDir: this.deps.repoDir! } } : {}),
        onCredential: s => { const cap = this.adoptWorldCredential(s); if (cap) adopted.push(`- capability cap:${cap} -> persona ${s.personaId} (owner ${s.ownerPrincipalId}, tenant ${s.tenantId})`); return cap }, // materializer binds `cap:<id>` on the provenance entry
        transport: async req => { // setup-arm traffic: host-private raw capture, never recorded as evidence exchanges
          const res = await this.deps.transport({ ...req }), raw = RAW_CAPTURES.get(res), body = raw?.body ?? res.bodyText, headers = raw?.headers ?? res.headers
          return { status: res.status, exchangeId: res.exchangeId, ...(body !== undefined ? { bodyText: body } : {}), ...(headers ? { headers } : {}) }
        } })
    } catch (err) { if (isRunStopError(this, err)) throw err; this.notes.push(`world builder failed: ${(err instanceof Error ? err.message : String(err)).slice(0, 160)}`); return }
    const w = this.worldResult, digest = renderMaterializedWorldDigest(w); this.worldDigest = digest && adopted.length > 0 ? `${digest}\n${adopted.join('\n')}` : digest
    const tenantFill = backfillAttestedAppTenants(w.appTenants, this.deps.personaGrants ?? (this.deps.verifier as { personaGrants?: ReadonlyMap<string, AppTenantPersonaGrant> }).personaGrants, this.deps.principals); if (tenantFill.backfilled.size + tenantFill.skipped.length > 0) this.notes.push(`world builder app-tenant backfill: ${tenantFill.backfilled.size} persona tenantRef(s) set${tenantFill.skipped.length ? `; skipped ${tenantFill.skipped.map(x => `${x.principalId}:${x.reason}`).join(', ')}` : ''}`)
    const detail = { personas: w.personas.length, canaryNodes: w.canaryDag.length, derivedCredentials: w.derivedCredentials.length, appTenants: w.appTenants.length, appTenantsBackfilled: tenantFill.backfilled.size, unsynthesizable: w.diagnostics.length, setupRequests: w.setupExchanges.length, ...(w.skippedReason ? { skippedReason: w.skippedReason } : {}), ...(w.stopReason ? { stopReason: w.stopReason } : {}), ...(w.flashSeeder ? { flashSeederStatus: w.flashSeeder.status, flashSeederTurns: w.flashSeeder.turnsUsed, ...(w.flashSeeder.fault ? { flashSeederFault: w.flashSeeder.fault.reasonCode } : {}), ...(w.flashSeeder.stopReason ? { flashSeederStopReason: w.flashSeeder.stopReason } : {}), ...(w.flashSeeder.turnTimeouts ? { flashSeederTurnTimeouts: w.flashSeeder.turnTimeouts } : {}) } : {}), ...(w.wallClock ? { wallClockCapMs: w.wallClock.capMs, elapsedMs: w.wallClock.elapsedMs } : {}) }
    this.notes.push(`world builder: ${Object.entries(detail).map(([k, v]) => `${k}=${v}`).join(' ')}`); this.deps.onEvent?.('world_builder', 'Stage 0.5 World Builder materialized setup state', detail)
  }
  private adoptWorldCredential(s: WorldCredentialSecret): string | null {
    if (this.mintedValues.has(s.value)) return null; this.mintedValues.add(s.value); const capabilityId = `cap${++this.capabilitySeq}`; this.vault.set(capabilityId, { value: s.value, transport: s.transport })
    this.grid.recordCapability({ id: capabilityId, kind: s.kind, transport: s.transport, mintedOrigin: s.origin, mintedByExchangeId: s.mintedExchangeId, parentExchangeIds: [], ownerPrincipalId: s.ownerPrincipalId, ownerTenant: s.tenantId, valueDigest: valueDigest(s.value) }, s.value); return capabilityId
  }
  private withWorldDigest(state: string): string { return !this.worldDigest ? state : state.includes(WORLD_STATE_HEADER) ? `${state}\n${this.worldDigest}` : `${WORLD_STATE_HEADER}\n${state ? `${state}\n` : ''}${this.worldDigest}` }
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
      turnsExecuted: this.counts.turnsExecuted, notes: [...this.notes], wave2: { rounds: 0, slices: 0, turns: 0, turnCap: null, skippedReason: WAVE2_RETIRED_REASON, policyOnlyTurns: this.policyOnlyTurns },
      ...(this.leadMarketResult ? { leadMarket: this.leadMarketResult } : {}), ...(this.spendResult ? { spendController: this.spendResult } : {}), ...(this.matrixSweepResult ? { matrixSweep: this.matrixSweepResult } : {}),
      ...(this.huntersResult ? { hunters: this.huntersResult } : {}), ...(this.worldResult ? { world: this.worldResult } : {}), turnEconomics: this.c12.snapshot(), ...(this.assetFrontierResult ? { assetFrontier: this.assetFrontierResult } : {}),
    }
  }
}

const systemOf = (messages: readonly ContextMessage[]): string => messages.find(m => m.role === 'system')?.content ?? ''
