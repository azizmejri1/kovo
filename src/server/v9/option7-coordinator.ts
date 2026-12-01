/**
 * V9-B Option 7 Coordinator — bounded-concurrency Crown-Jewel Asset Owners over run-scoped
 * `ProxyGrid` / `ResourceIsolationLedger` / `EvidenceBus` / `ContextForkManager` /
 * `CausalChainAutoCompiler` / `ProviderCircuitBreakerRouter`, with white-box Auth X-Ray,
 * jailed source tools, approved-origin service mapping, and clean tool-call turn ordering.
 */
import { createHash } from 'node:crypto'
import { triageCrownJewelAssets, type CodeAuditHypothesis, type CrownJewelAsset, type SecurityInvariant, type SecurityInvariantKind } from './asset-triage.ts'
import { analyzeRepoAuthXRay, renderAuthXRayBrief, type AuthXRayReport } from './auth-xray.ts'
import { createProxyWiredBrowserSession, type BrowserCaptureSnapshot } from './browser-proxy-bridge.ts'
import { isAuthInfraRoute, type BrokerSendFn, type CapabilityUnlockEvent } from './capability-matrix-prober.ts'
import { CausalChainAutoCompiler, type BrokerExchangeRecord, type CapabilityNodeRecord, type CausalAutoCompilerOptions, type CausalChainCompileInput, type CompiledReplayDraft, type DerivedCryptoBindingRecord } from './causal-autocompiler.ts'
import type { NamedSecret } from '../redact.ts'
import { ContextForkManager, hashContextPrefix, type ContextMessage } from './context-fork.ts'
import { EvidenceBus, type EvidenceBusStats } from './evidence-bus.ts'
import { NegativeKnowledgeCache, normalizePathTemplate } from './negative-knowledge.ts'
import { ProxyGrid, type GridPrincipal, type GridRoute, type PrincipalScopePolicy } from './proxy-grid.ts'
import { createResponsesModelClient } from './option7-model-client.ts'
import { correlateServiceOrigins, renderAssetOwnerSystemPrompt, renderEvidenceBusDigest } from './prompt-views.ts'
import { ProviderCircuitBreakerRouter, type ProviderCircuitRouterSnapshot } from './provider-circuit-breaker.ts'
import { ResourceIsolationLedger } from './resource-isolation.ts'
import { extractAuthXRayCodeSlices } from './source-tools.ts'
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
  | { readonly tool: 'read_source'; readonly callId?: string; readonly path: string; readonly startLine?: number; readonly endLine?: number }
  | { readonly tool: 'grep_source'; readonly callId?: string; readonly query: string; readonly pathPrefix?: string; readonly maxMatches?: number }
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
  readonly messages: readonly ContextMessage[]; readonly toolNames: readonly string[]
}
export type Option7TurnDriver = (request: Option7TurnRequest) => Promise<readonly InvestigatorAction[]>
export interface Option7VerifyRequest { readonly draft: CompiledReplayDraft; readonly asset: CrownJewelAsset; readonly invariant: SecurityInvariant; readonly replay: Option7HttpTransport }
export interface Option7VerifyVerdict { readonly verified: boolean; readonly reason: string; readonly evidence?: Readonly<Record<string, string | number | boolean>> }
export type Option7Verifier = (request: Option7VerifyRequest) => Promise<Option7VerifyVerdict>
export interface Option7ModelClient { requestTurn(input: { system: string; messages: readonly ContextMessage[] }): Promise<readonly InvestigatorAction[]> }
export interface Option7BrowserLaunch { readonly allowedOrigins: readonly string[]; readonly entryUrls: readonly string[]; readonly extraHTTPHeaders?: Readonly<Record<string, string>> }

export interface Option7EngineDeps {
  readonly runId: string; readonly routes: readonly GridRoute[]; readonly principals: readonly GridPrincipal[]
  readonly transport: Option7HttpTransport; readonly verifier: Option7Verifier; readonly allowedOrigins?: readonly string[]
  readonly turnDriver?: Option7TurnDriver | null; readonly modelEndpoint?: string | null; readonly modelName?: string
  readonly modelTransport?: Option7HttpTransport | null; readonly modelProviderIds?: readonly string[]
  readonly repoDir?: string | null; readonly browser?: Option7BrowserLaunch | null
  readonly precomputedAuthXRay?: AuthXRayReport | null
  readonly codeAuditHypotheses?: readonly CodeAuditHypothesis[]
  readonly negativeCache?: NegativeKnowledgeCache | null; readonly principalScopePolicy?: PrincipalScopePolicy | readonly string[]
  readonly maxAssets?: number; readonly assetConcurrency?: number; readonly maxTurnsPerBranch?: number
  readonly maxConcurrentBranches?: number; readonly maxForkDepth?: number; readonly compileMaxDepth?: number
  readonly draftCompiler?: (input: CausalChainCompileInput, options?: CausalAutoCompilerOptions) => CompiledReplayDraft
  readonly raceBurstCount?: number; readonly raceTimeoutMs?: number; readonly raceTransport?: Option7RaceTransport | null
  readonly signal?: AbortSignal; readonly shouldStop?: () => string | null; readonly now?: () => number
  readonly onFact?: (fact: Option7FactRecord) => void
}

export interface Option7ConfirmedFinding {
  readonly findingId: string; readonly assetId: string; readonly invariantKind: SecurityInvariantKind
  readonly principalId: string; readonly draftId: string; readonly summary: string
  readonly terminal: { readonly origin: string; readonly method: string; readonly path: string; readonly impactTier: string }
  readonly verifierReason: string
}

export interface Option7ToolMixCounts {
  readonly http_send: number; readonly hmac_sign: number; readonly read_source: number; readonly grep_source: number
  readonly verify_chain: number; readonly fork_branch: number; readonly race_burst: number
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
  readonly busStats: EvidenceBusStats; readonly turnsExecuted: number; readonly notes: readonly string[]
}

const BASE_TOOL_NAMES: readonly string[] = ['http_send', 'hmac_sign', 'race_burst', 'fork_branch', 'verify_chain', 'complete']
const WHITEBOX_TOOL_NAMES: readonly string[] = [...BASE_TOOL_NAMES, 'read_source', 'grep_source']
const DEFAULT_ASSET_CONCURRENCY = 4, DEFAULT_TURNS_PER_BRANCH = 8, MAX_TRACE_BYTES = 16 * 1024, DELTA_COMPACT_THRESHOLD = 16, MAX_SOURCE_CALLS_PER_ASSET = 8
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

/**
 * Env gate for the production cutover hook. The Option 7 v9 engine is ON by default;
 * `KOVO_V9_ENGINE=0` is the explicit rollback / opt-out switch back to the v8 threat-model path.
 * `--no-llm` (`deterministicOnly`) runs bypass v9 regardless of this gate (see `execution.ts`).
 */
export const shouldUseV9Option7Engine = (): boolean => process.env.KOVO_V9_ENGINE !== '0'

/** Run the complete Option 7 v9 engine for one authorized scan run. */
export const runOption7V9Engine = (deps: Option7EngineDeps): Promise<Option7RunResult> => new Option7Engine(deps).run()

class Option7Engine implements Option7ToolContext {
  readonly deps: Option7EngineDeps; readonly now: () => number; readonly bus: EvidenceBus; readonly grid: ProxyGrid
  readonly ledger = new ResourceIsolationLedger(); readonly forks: ContextForkManager; readonly circuit: ProviderCircuitBreakerRouter
  readonly compiler: CausalChainAutoCompiler; readonly allowedOrigins: readonly string[]
  readonly vault = new Map<string, { value: string; transport: GridCapabilityTransport }>()
  readonly exchanges: BrokerExchangeRecord[] = []; readonly capabilityNodes: CapabilityNodeRecord[] = []
  readonly confirmed: Option7ConfirmedFinding[] = []; readonly notes: string[] = []
  readonly counts: Option7ToolCounts = {
    forksCreated: 0, prefixCachePreservedCount: 0, negativeCacheHits: 0, capabilityUnlocks: 0,
    raceBurstsExecuted: 0, autoCompiledDrafts: 0, policyDenials: 0, turnsExecuted: 0,
  }
  private readonly toolCounts = { http_send: 0, hmac_sign: 0, read_source: 0, grep_source: 0, verify_chain: 0, fork_branch: 0, race_burst: 0 }
  private readonly modelClient: Option7ModelClient | null; private readonly hasSourceTools: boolean
  private readonly activeToolNames: readonly string[]; private readonly pendingBranchHints = new Map<string, string[]>()
  private readonly assetActivity = new Map<string, { sourceCalls: number; mutations: number; verifyCalls: number; nudged: boolean }>()
  private readonly succeededGets = new Map<string, Map<string, { status: number; exchangeId: string }>>()
  private readonly verifiedExchangeIds = new Set<string>()
  private readonly mintedValues = new Set<string>(); private serviceOriginMap: Record<string, readonly string[]> = {}
  private authXRayState: AuthXRayState = { report: null, brief: '', error: undefined }
  private browserEndpointCount = 0; private exchangeSeq = 0; private capabilitySeq = 0; private callSeq = 0

  constructor(deps: Option7EngineDeps) {
    this.deps = deps
    this.now = deps.now ?? (() => Date.now())
    if (deps.negativeCache !== undefined && deps.negativeCache !== null && !(deps.negativeCache instanceof NegativeKnowledgeCache)) {
      throw new TypeError('Option 7 deps.negativeCache must be a NegativeKnowledgeCache instance (fail-closed).')
    }
    this.allowedOrigins = normalizeApprovedOrigins(deps)
    this.hasSourceTools = typeof deps.repoDir === 'string' && deps.repoDir.trim().length > 0
    this.activeToolNames = this.hasSourceTools ? WHITEBOX_TOOL_NAMES : BASE_TOOL_NAMES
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
      this.seedGrid()
      this.authXRayState = this.runAuthXRay()
      const browserSnapshot = await this.runBrowserDiscovery()
      this.browserEndpointCount = browserSnapshot?.endpoints.length ?? 0
      const browserRoutes: GridRoute[] = (browserSnapshot?.endpoints ?? []).map(ep => ({
        routeKey: `${ep.origin.toLowerCase()} ${ep.method.toUpperCase()} ${ep.pathTemplate}`, origin: ep.origin.toLowerCase(),
        method: ep.method.toUpperCase(), pathTemplate: ep.pathTemplate, authSchemes: [],
        isMutation: ['POST', 'PUT', 'PATCH', 'DELETE'].includes(ep.method.toUpperCase()), isAuthInfra: false, authoritative: true,
      }))
      this.serviceOriginMap = correlateServiceOrigins({
        allowedOrigins: this.allowedOrigins, liveRoutes: [...this.deps.routes, ...browserRoutes], authXRay: this.authXRayState.report,
      })
      const assets = triageCrownJewelAssets({
        routes: this.deps.routes, authXRay: this.authXRayState.report, browserSnapshot,
        ...(this.deps.codeAuditHypotheses?.length ? { codeAuditHypotheses: this.deps.codeAuditHypotheses } : {}),
        principals: this.deps.principals, ...(this.deps.maxAssets !== undefined ? { maxAssets: this.deps.maxAssets } : {}),
      })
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
      if (assetsSucceeded === 0 && this.counts.turnsExecuted === 0 && assetErrors.length > 0 && this.checkStopReason() === null) throw assetErrors[0]!.error
      return this.buildResult(assets, browserSnapshot)
    } finally {
      this.ledger.dispose(); this.forks.dispose(); this.bus.dispose(); this.grid.dispose()
      this.vault.clear(); this.mintedValues.clear(); this.pendingBranchHints.clear(); this.assetActivity.clear(); this.succeededGets.clear(); this.verifiedExchangeIds.clear()
      this.exchanges.length = 0; this.capabilityNodes.length = 0
    }
  }

  private seedGrid(): void {
    for (const principal of this.deps.principals) this.grid.registerPrincipal(principal)
    const coveredOrigins = new Set<string>()
    for (const route of this.deps.routes) {
      const origin = route.origin.trim().toLowerCase()
      coveredOrigins.add(origin)
      const candidate: GridRoute = {
        routeKey: route.routeKey, origin, method: route.method, pathTemplate: route.pathTemplate,
        authSchemes: route.authSchemes, isMutation: route.isMutation, isAuthInfra: route.isAuthInfra, authoritative: route.authoritative,
      }
      if (!candidate.isAuthInfra) candidate.isAuthInfra = isAuthInfraRoute(candidate)
      this.grid.upsertRoute(candidate)
    }
    for (const origin of this.allowedOrigins) {
      if (!coveredOrigins.has(origin)) this.grid.upsertRoute({ routeKey: `${origin} GET /`, origin, method: 'GET', pathTemplate: '/', authSchemes: [], isMutation: false, isAuthInfra: false, authoritative: true })
    }
  }

  private runAuthXRay(): AuthXRayState {
    if (!this.hasSourceTools) return { report: null, brief: '', error: undefined }
    try {
      const knownLivePaths = this.deps.routes.map(r => r.pathTemplate)
      const report = this.deps.precomputedAuthXRay ?? analyzeRepoAuthXRay(this.deps.repoDir!, knownLivePaths.length > 0 ? { knownLivePaths } : {})
      const brief = renderAuthXRayBrief(report)
      for (const f of report.asymmetries.slice(0, 24)) {
        this.bus.publish({
          kind: 'auth_asymmetry', assetId: `asset_service_${f.service.toLowerCase()}`, service: f.service,
          method: f.method, path: f.path, asymmetryKind: f.kind, missingGuards: [f.expectedGuard], severity: f.severity,
        })
      }
      if (report.summary.totalRoutes > 0) {
        this.emitFact({
          kind: 'auth', origin: this.allowedOrigins[0] ?? 'http://127.0.0.1',
          summary: `Auth X-Ray scanned ${report.summary.filesScanned} file(s): ${report.summary.totalRoutes} route(s), ${report.summary.asymmetryCount} asymmetry(ies), ${report.summary.crossServiceEdgeCount} cross-service edge(s).`,
          data: { filesScanned: report.summary.filesScanned, totalRoutes: report.summary.totalRoutes, asymmetryCount: report.summary.asymmetryCount, crossServiceEdgeCount: report.summary.crossServiceEdgeCount },
        })
      }
      return { report, brief, error: undefined }
    } catch (err) {
      const error = err instanceof Error ? err.message : String(err)
      this.notes.push(`auth-xray failed: ${error}`)
      return { report: null, brief: '', error }
    }
  }

  private async runBrowserDiscovery(): Promise<BrowserCaptureSnapshot | null> {
    if (this.deps.browser === null || this.deps.browser === undefined) return null
    let session: Awaited<ReturnType<typeof createProxyWiredBrowserSession>> | null = null
    try {
      session = await createProxyWiredBrowserSession({
        allowedOrigins: this.deps.browser.allowedOrigins, runId: this.deps.runId,
        ...(this.deps.browser.extraHTTPHeaders !== undefined ? { extraHTTPHeaders: this.deps.browser.extraHTTPHeaders } : {}),
      })
      for (const entryUrl of this.deps.browser.entryUrls) await session.navigate(entryUrl)
      const snapshot = session.snapshot()
      for (const ep of snapshot.endpoints.slice(0, 64)) {
        this.bus.publish({ kind: 'browser_endpoint', assetId: 'asset_origin_browser', origin: ep.origin, method: ep.method, pathTemplate: ep.pathTemplate, source: 'browser_network' })
      }
      return snapshot
    } catch (err) {
      this.notes.push(`browser discovery failed: ${err instanceof Error ? err.message : String(err)}`)
      return null
    } finally {
      await session?.close().catch(err => this.notes.push(`browser close failed: ${err instanceof Error ? err.message : String(err)}`))
    }
  }

  private async runAssetOwner(asset: CrownJewelAsset): Promise<void> {
    const policy = this.principalPolicy()
    const allowedPrincipalIds = 'allowedPrincipalIds' in policy ? policy.allowedPrincipalIds : policy
    const preInlinedCodeSlices = this.hasSourceTools && this.authXRayState.report
      ? extractAuthXRayCodeSlices(this.deps.repoDir!, asset, this.authXRayState.report) : undefined
    const systemPrompt = renderAssetOwnerSystemPrompt({
      asset, principals: this.deps.principals, allowedPrincipalIds, allowedOrigins: this.allowedOrigins,
      serviceOriginMap: this.serviceOriginMap, hasSourceTools: this.hasSourceTools,
      authXRayBrief: this.authXRayState.brief,
      ...(asset.codeAuditHypotheses?.length ? { codeAuditHypotheses: asset.codeAuditHypotheses } : {}),
      preInlinedCodeSlices, browserEndpointsCount: this.browserEndpointCount,
    })
    const kickoff: ContextMessage = { role: 'user', content: `Begin the defensive verification sweep for asset '${asset.assetId}'. Falsify or refute each listed invariant with differential probes, then settle.` }
    const root = this.forks.createRootBranch(asset.assetId, [{ role: 'system', content: systemPrompt }, kickoff])
    try { await this.runBranchLoop(root.branchId, asset, this.maxTurns()) } finally {
      this.pendingBranchHints.delete(root.branchId)
      const cur = this.forks.getBranch(root.branchId)
      if (cur && cur.status === 'active') this.forks.pruneBranch(root.branchId, 'asset owner loop ended')
    }
  }

  private activityFor(assetId: string) {
    let act = this.assetActivity.get(assetId)
    if (!act) { act = { sourceCalls: 0, mutations: 0, verifyCalls: 0, nudged: false }; this.assetActivity.set(assetId, act) }
    return act
  }

  consumeSourceReadBudget(assetId: string): { allowed: boolean; used: number; limit: number } {
    const act = this.activityFor(assetId)
    if (act.sourceCalls >= MAX_SOURCE_CALLS_PER_ASSET) return { allowed: false, used: act.sourceCalls, limit: MAX_SOURCE_CALLS_PER_ASSET }
    act.sourceCalls += 1
    return { allowed: true, used: act.sourceCalls, limit: MAX_SOURCE_CALLS_PER_ASSET }
  }

  async runBranchLoop(branchId: string, asset: CrownJewelAsset, maxTurns: number): Promise<void> {
    const act = this.activityFor(asset.assetId)
    const confirmedBefore = this.confirmed.length
    const branchStartIndex = this.exchanges.length
    let settled = false
    for (let turn = 1; turn <= maxTurns; turn += 1) {
      if (this.checkStopReason() !== null) return
      const unread = this.bus.drainForAsset(asset.assetId)
      if (unread.length > 0) { const digest = renderEvidenceBusDigest(unread); if (digest.length > 0) this.forks.appendDelta(branchId, { role: 'user', content: digest }) }
      const branch = this.forks.getBranch(branchId)
      if (!branch || branch.status !== 'active') return
      const messages = this.forks.materializeMessages(branchId)
      const actions = this.deps.turnDriver
        ? await this.deps.turnDriver({ asset, branchId, turn, messages, toolNames: this.activeToolNames })
        : await this.modelTurn(systemOf(messages), messages)
      this.counts.turnsExecuted += 1
      if (actions.length === 0) break
      for (const action of actions) {
        const callId = action.callId ?? `call_${++this.callSeq}`
        if (action.tool in this.toolCounts) this.toolCounts[action.tool as keyof Option7ToolMixCounts] += 1
        if ((action.tool === 'http_send' && MUTATION_VERBS.has(String(action.method ?? '').trim().toUpperCase())) || (action.tool === 'race_burst' && MUTATION_VERBS.has(String(action.method ?? 'POST').trim().toUpperCase()))) act.mutations += 1
        if (action.tool === 'verify_chain') act.verifyCalls += 1
        const summary = await executeInvestigatorAction(this, branchId, asset, action)
        const { tool: _t, callId: _c, ...cleanArgs } = action as Record<string, unknown>
        this.forks.appendDelta(branchId, { role: 'assistant', name: callId, content: JSON.stringify({ tool: action.tool, arguments: cleanArgs }) })
        this.forks.appendDelta(branchId, { role: 'tool', name: callId, content: summary })
        if (action.tool === 'complete') settled = true
      }
      const queuedHints = this.pendingBranchHints.get(branchId)
      if (queuedHints && queuedHints.length > 0) {
        this.pendingBranchHints.delete(branchId)
        for (const hint of queuedHints) this.forks.appendDelta(branchId, { role: 'user', content: hint })
      }
      if (!settled && turn >= 10 && act.mutations === 0 && act.verifyCalls === 0 && !act.nudged) {
        act.nudged = true
        this.forks.appendDelta(branchId, { role: 'user', content: 'Action nudge: turn 10 reached with 0 state-changing requests and 0 verify_chain calls. Execute your concrete multi-step live chain (POST/PATCH/PUT/DELETE via http_send or race_burst) and call verify_chain({"terminalExchangeId":"..."}), or call complete.' })
      }
      if (settled) break
      const current = this.forks.getBranch(branchId)
      if (current && current.deltaMessages.length > DELTA_COMPACT_THRESHOLD) {
        this.forks.compactBranchTail(branchId, 8)
        if (hashContextPrefix(current.prefixMessages) !== current.prefixHash) this.notes.push(`prefix hash drifted on ${branchId} after tail compaction`)
      }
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
          await executeInvestigatorAction(this, branchId, asset, {
            tool: 'verify_chain', terminalExchangeId: cand.exchangeId,
            ...(cand.invariant ? { invariant: cand.invariant } : {}),
          })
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

  checkDuplicateGet(origin: string, dedupKey: string): { status: number; exchangeId: string } | undefined {
    return this.succeededGets.get(origin)?.get(dedupKey)
  }

  recordSucceededGet(origin: string, dedupKey: string, entry: { status: number; exchangeId: string }): void {
    let byKey = this.succeededGets.get(origin)
    if (!byKey) { byKey = new Map(); this.succeededGets.set(origin, byKey) }
    byKey.set(dedupKey, entry)
  }

  invalidateOriginGets(origin: string): void {
    this.succeededGets.delete(origin)
  }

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
    derivedCryptoBindings?: readonly DerivedCryptoBindingRecord[]; responseJson?: unknown; isRaceBurst?: boolean
  }): string {
    const exchangeId = `ex_${++this.exchangeSeq}`
    this.exchanges.push({
      exchangeId, seq: this.exchangeSeq, timestamp: this.now(), origin: input.origin, method: input.method.toUpperCase(),
      path: input.path, status: input.status,
      ...(input.query !== undefined ? { query: { ...input.query } } : {}),
      ...(input.headers !== undefined ? { headers: { ...input.headers } } : {}),
      ...(input.body !== undefined ? { body: input.body.slice(0, MAX_TRACE_BYTES) } : {}),
      ...(input.principalId !== undefined ? { personaId: input.principalId } : {}),
      ...(input.consumedCapabilities && input.consumedCapabilities.length > 0 ? { consumedCapabilities: [...input.consumedCapabilities] } : {}),
      ...(input.mintedCapabilities && input.mintedCapabilities.length > 0 ? { mintedCapabilities: [...input.mintedCapabilities] } : {}),
      ...(input.derivedCryptoBindings && input.derivedCryptoBindings.length > 0 ? { derivedCryptoBindings: [...input.derivedCryptoBindings] } : {}),
      ...(input.responseJson !== undefined ? { responseJson: input.responseJson } : {}),
      ...(input.isRaceBurst === true ? { isRaceBurst: true } : {}),
    })
    return exchangeId
  }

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
      const headers = { ...probeReq.headers, ...this.capabilityHeaders(capabilityId) }
      try {
        const response = await this.deps.transport({
          origin: probeReq.origin, method: probeReq.method, path: probeReq.path, headers,
          query: probeReq.query, ...(principalId !== undefined ? { principalId } : {}), capabilityId,
        })
        this.recordExchange({ origin: probeReq.origin, method: probeReq.method, path: probeReq.path, status: response.status, headers: { ...headers }, principalId, consumedCapabilities: [`cap:${capabilityId}`] })
        return { status: response.status, exchangeId: response.exchangeId, ...(response.stateMutated === true ? { stateMutated: true } : {}), ...(response.crossTenantData === true ? { crossTenantData: true } : {}) }
      } catch (err) {
        if (isRunStopError(this, err)) throw err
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
  private checkStopReason(): string | null {
    if (this.deps.signal?.aborted) { this.notes.push('aborted via signal'); return 'aborted' }
    const reason = this.deps.shouldStop?.() ?? null
    if (reason !== null) this.notes.push(`stopped: ${reason}`)
    return reason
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
      turnsExecuted: this.counts.turnsExecuted, notes: [...this.notes],
    }
  }
}

const systemOf = (messages: readonly ContextMessage[]): string => messages.find(m => m.role === 'system')?.content ?? ''
