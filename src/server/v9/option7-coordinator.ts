/**
 * V9-B Option 7 Coordinator — the complete Option 7 v9 runtime orchestrator.
 *
 * Startup: white-box `analyzeRepoAuthXRay` (+ compact brief), optional proxy-wired browser
 * discovery, and run-scoped `ProxyGrid` / `ResourceIsolationLedger` / `EvidenceBus` /
 * `ContextForkManager` / `CausalChainAutoCompiler` / `ProviderCircuitBreakerRouter` init (all
 * disposed deterministically). Triage: `triageCrownJewelAssets` builds dynamic crown-jewel assets
 * with falsifiable invariants; focused Asset Owners run inside the fork manager with immutable
 * system prefixes. Live loop: `http_send` (fail-closed `assertPrincipalAllowed`, negative-cache
 * short-circuit, capability minting + `$0` grid re-probe), `race_burst` (isolated lease,
 * duplicate-key JSON bodies, synchronized last-byte release), `fork_branch` (byte-identical
 * prefix inheritance), `verify_chain` (autocompiled `ReplaySpec` -> injected differential
 * verifier; only `verified === true` becomes a confirmed finding published as
 * `invariant_falsified`). LLM turns route through the circuit-breaker router. Zero regexes,
 * zero benchmark literals, fail-fast on misconfiguration (no silent fallbacks).
 */
import { createHash } from 'node:crypto'
import { triageCrownJewelAssets } from './asset-triage.ts'
import type { CrownJewelAsset, SecurityInvariant, SecurityInvariantKind } from './asset-triage.ts'
import { analyzeRepoAuthXRay, renderAuthXRayBrief } from './auth-xray.ts'
import type { AuthXRayReport } from './auth-xray.ts'
import { createProxyWiredBrowserSession } from './browser-proxy-bridge.ts'
import type { BrowserCaptureSnapshot } from './browser-proxy-bridge.ts'
import { isAuthInfraRoute } from './capability-matrix-prober.ts'
import { CausalChainAutoCompiler } from './causal-autocompiler.ts'
import type { BrokerExchangeRecord, CapabilityNodeRecord, CausalAutoCompilerOptions, CausalChainCompileInput, CompiledReplayDraft } from './causal-autocompiler.ts'
import { ContextForkManager, hashContextPrefix } from './context-fork.ts'
import type { ContextMessage } from './context-fork.ts'
import { EvidenceBus } from './evidence-bus.ts'
import type { EvidenceBusStats } from './evidence-bus.ts'
import { NegativeKnowledgeCache } from './negative-knowledge.ts'
import { ProxyGrid } from './proxy-grid.ts'
import type { GridPrincipal, GridRoute, PrincipalScopePolicy } from './proxy-grid.ts'
import { createResponsesModelClient } from './option7-model-client.ts'
import { renderAssetOwnerSystemPrompt, renderEvidenceBusDigest } from './prompt-views.ts'
import { ProviderCircuitBreakerRouter } from './provider-circuit-breaker.ts'
import type { ProviderCircuitRouterSnapshot } from './provider-circuit-breaker.ts'
import { ResourceIsolationLedger } from './resource-isolation.ts'
import type {
  AuthXRayState, GridCapabilityTransport, MintedCapabilityKind, Option7ToolContext, Option7ToolCounts,
} from './option7-tools.ts'
import { executeInvestigatorAction, isRunStopError } from './option7-tools.ts'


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

export type InvestigatorAction =
  | ({ readonly tool: 'http_send'; readonly callId?: string } & HttpSendArgs)
  | ({ readonly tool: 'race_burst'; readonly callId?: string } & RaceBurstArgs)
  | { readonly tool: 'fork_branch'; readonly callId?: string; readonly reason: string; readonly directive?: string }
  | { readonly tool: 'verify_chain'; readonly callId?: string; readonly terminalExchangeId?: string }
  | { readonly tool: 'complete'; readonly callId?: string; readonly summary?: string }

interface HttpSendArgs {
  readonly principalId: string; readonly origin: string; readonly method: string; readonly path: string
  readonly headers?: Readonly<Record<string, string>>; readonly query?: Readonly<Record<string, string>>
  readonly body?: string; readonly capabilityId?: string
}

interface RaceBurstArgs {
  readonly principalId: string; readonly url: string; readonly method?: string
  readonly headers?: Readonly<Record<string, string>>; readonly body?: string
  readonly count?: number; readonly duplicateKeyEntries?: ReadonlyArray<readonly [string, unknown]>
}

export interface Option7TurnRequest {
  readonly asset: CrownJewelAsset; readonly branchId: string; readonly turn: number
  readonly messages: readonly ContextMessage[]; readonly toolNames: readonly string[]
}

export type Option7TurnDriver = (request: Option7TurnRequest) => Promise<readonly InvestigatorAction[]>

export interface Option7VerifyRequest {
  readonly draft: CompiledReplayDraft; readonly asset: CrownJewelAsset; readonly invariant: SecurityInvariant
  /** Capability-stripped re-send seam for differential control replays. */
  readonly replay: Option7HttpTransport
}

export interface Option7VerifyVerdict {
  readonly verified: boolean; readonly reason: string; readonly evidence?: Readonly<Record<string, string | number | boolean>>
}

export type Option7Verifier = (request: Option7VerifyRequest) => Promise<Option7VerifyVerdict>

export interface Option7ModelClient {
  requestTurn(input: { system: string; messages: readonly ContextMessage[] }): Promise<readonly InvestigatorAction[]>
}

export interface Option7BrowserLaunch {
  readonly allowedOrigins: readonly string[]; readonly entryUrls: readonly string[]; readonly extraHTTPHeaders?: Readonly<Record<string, string>>
}

export interface Option7EngineDeps {
  readonly runId: string
  readonly routes: readonly GridRoute[]
  readonly principals: readonly GridPrincipal[]
  readonly transport: Option7HttpTransport
  readonly verifier: Option7Verifier
  readonly turnDriver?: Option7TurnDriver | null
  readonly modelEndpoint?: string | null
  readonly modelName?: string
  readonly modelTransport?: Option7HttpTransport | null
  readonly modelProviderIds?: readonly string[]
  readonly repoDir?: string | null
  readonly browser?: Option7BrowserLaunch | null
  readonly negativeCache?: NegativeKnowledgeCache | null
  readonly principalScopePolicy?: PrincipalScopePolicy | readonly string[]
  readonly maxAssets?: number
  readonly maxTurnsPerBranch?: number
  readonly maxConcurrentBranches?: number
  readonly maxForkDepth?: number
  readonly compileMaxDepth?: number
  /** Injectable draft-compiler seam; defaults to the `compileCausalReplayDraft` convenience form. */
  readonly draftCompiler?: (input: CausalChainCompileInput, options?: CausalAutoCompilerOptions) => CompiledReplayDraft
  readonly raceBurstCount?: number
  readonly raceTimeoutMs?: number
  readonly signal?: AbortSignal
  readonly shouldStop?: () => string | null
  readonly now?: () => number
}

export interface Option7ConfirmedFinding {
  readonly findingId: string
  readonly assetId: string
  readonly invariantKind: SecurityInvariantKind
  readonly principalId: string
  readonly draftId: string
  readonly summary: string
  readonly terminal: { readonly origin: string; readonly method: string; readonly path: string; readonly impactTier: string }
  readonly verifierReason: string
}

export interface Option7RunResult {
  readonly runId: string
  readonly assets: readonly CrownJewelAsset[]
  readonly forksCreated: number
  readonly prefixCachePreservedCount: number
  readonly negativeCacheHits: number
  readonly capabilityUnlocks: number
  readonly raceBurstsExecuted: number
  readonly autoCompiledDrafts: number
  readonly confirmedFindings: readonly Option7ConfirmedFinding[]
  readonly policyDenials: number
  readonly authXRaySummary: {
    readonly filesScanned: number; readonly totalRoutes: number; readonly asymmetryCount: number
    readonly highSeverityAsymmetryCount: number; readonly crossServiceEdgeCount: number
    readonly guardConsistencyRatio: number; readonly briefChars: number; readonly error?: string
  } | null
  readonly browserEndpointsDiscovered: number
  readonly circuitBreakerSnapshot: ProviderCircuitRouterSnapshot
  readonly busStats: EvidenceBusStats
  readonly turnsExecuted: number
  readonly notes: readonly string[]
}

const TOOL_NAMES: readonly string[] = ['http_send', 'race_burst', 'fork_branch', 'verify_chain', 'complete']
const DEFAULT_TURNS_PER_BRANCH = 8
const MAX_TRACE_BYTES = 16 * 1024
const DELTA_COMPACT_THRESHOLD = 16

function valueDigest(value: string): string {
  return `sha256:${createHash('sha256').update(value, 'utf8').digest('hex').slice(0, 12)}`
}

/** Fail-closed env gate for the production cutover hook. */
export function shouldUseV9Option7Engine(): boolean {
  return process.env.KOVO_V9_ENGINE === '1'
}

/** Run the complete Option 7 v9 engine for one authorized scan run. */
export async function runOption7V9Engine(deps: Option7EngineDeps): Promise<Option7RunResult> {
  return new Option7Engine(deps).run()
}

class Option7Engine implements Option7ToolContext {
  readonly deps: Option7EngineDeps
  readonly now: () => number
  readonly bus: EvidenceBus
  readonly grid: ProxyGrid
  readonly ledger = new ResourceIsolationLedger()
  readonly forks: ContextForkManager
  readonly circuit: ProviderCircuitBreakerRouter
  readonly compiler: CausalChainAutoCompiler
  readonly vault = new Map<string, { value: string; transport: GridCapabilityTransport }>()
  readonly exchanges: import('./causal-autocompiler.ts').BrokerExchangeRecord[] = []
  readonly capabilityNodes: import('./causal-autocompiler.ts').CapabilityNodeRecord[] = []
  readonly confirmed: Option7ConfirmedFinding[] = []
  readonly notes: string[] = []
  readonly counts: Option7ToolCounts = {
    forksCreated: 0, prefixCachePreservedCount: 0, negativeCacheHits: 0, capabilityUnlocks: 0,
    raceBurstsExecuted: 0, autoCompiledDrafts: 0, policyDenials: 0, turnsExecuted: 0,
  }
  private readonly modelClient: Option7ModelClient | null
  private authXRayState: AuthXRayState = { report: null, brief: '', error: undefined }
  private browserEndpointCount = 0
  private exchangeSeq = 0
  private capabilitySeq = 0

  constructor(deps: Option7EngineDeps) {
    this.deps = deps
    this.now = deps.now ?? (() => Date.now())
    if (deps.negativeCache !== undefined && deps.negativeCache !== null && !(deps.negativeCache instanceof NegativeKnowledgeCache)) {
      throw new TypeError('Option 7 deps.negativeCache must be a NegativeKnowledgeCache instance (fail-closed).')
    }
    this.bus = new EvidenceBus({ runId: deps.runId })
    this.grid = new ProxyGrid({ runId: deps.runId })
    this.forks = new ContextForkManager({
      runId: deps.runId,
      ...(deps.maxConcurrentBranches !== undefined ? { maxConcurrentBranches: deps.maxConcurrentBranches } : {}),
      ...(deps.maxForkDepth !== undefined ? { maxForkDepth: deps.maxForkDepth } : {}),
      now: this.now,
    })
    this.circuit = new ProviderCircuitBreakerRouter({ now: this.now })
    this.compiler = new CausalChainAutoCompiler(deps.compileMaxDepth !== undefined ? { maxDepth: deps.compileMaxDepth } : {})
    if (!deps.turnDriver && !deps.modelEndpoint) {
      throw new TypeError('runOption7V9Engine requires a turnDriver or a modelEndpoint (no silent fallback).')
    }
    this.modelClient = deps.turnDriver
      ? null
      : createResponsesModelClient({
        endpoint: deps.modelEndpoint!,
        modelName: deps.modelName ?? 'kovo-v9-option7',
        transport: deps.modelTransport ?? deps.transport,
        toolDeclarations: TOOL_NAMES.map(name => ({ type: 'function', name, description: `Option 7 investigator tool ${name}` })),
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
      const assets = triageCrownJewelAssets({
        routes: this.deps.routes, authXRay: this.authXRayState.report, browserSnapshot,
        principals: this.deps.principals, ...(this.deps.maxAssets !== undefined ? { maxAssets: this.deps.maxAssets } : {}),
      })
      let assetsSucceeded = 0
      const assetErrors: Array<{ assetId: string; error: unknown }> = []
      for (const asset of assets) {
        if (this.checkStopReason() !== null) break
        try {
          await this.runAssetOwner(asset)
          assetsSucceeded += 1
        } catch (err) {
          if (isRunStopError(this, err)) break
          const msg = (err instanceof Error ? err.message : String(err)).slice(0, 220)
          this.notes.push(`asset '${asset.assetId}' isolated error: ${msg}`)
          assetErrors.push({ assetId: asset.assetId, error: err })
        }
      }
      if (assetsSucceeded === 0 && this.counts.turnsExecuted === 0 && assetErrors.length > 0 && this.checkStopReason() === null) {
        throw assetErrors[0]!.error
      }
      return this.buildResult(assets, browserSnapshot)
    } finally {
      this.ledger.dispose()
      this.forks.dispose()
      this.bus.dispose()
      this.grid.dispose()
      this.vault.clear()
      this.exchanges.length = 0
      this.capabilityNodes.length = 0
    }
  }

  private seedGrid(): void {
    for (const principal of this.deps.principals) this.grid.registerPrincipal(principal)
    for (const route of this.deps.routes) {
      const candidate: GridRoute = {
        routeKey: route.routeKey, origin: route.origin, method: route.method, pathTemplate: route.pathTemplate,
        authSchemes: route.authSchemes, isMutation: route.isMutation, isAuthInfra: route.isAuthInfra,
        authoritative: route.authoritative,
      }
      if (!candidate.isAuthInfra) candidate.isAuthInfra = isAuthInfraRoute(candidate)
      this.grid.upsertRoute(candidate)
    }
  }

  private runAuthXRay(): AuthXRayState {
    if (typeof this.deps.repoDir !== 'string' || this.deps.repoDir.trim().length === 0) {
      return { report: null, brief: '', error: undefined }
    }
    try {
      const report = analyzeRepoAuthXRay(this.deps.repoDir)
      const brief = renderAuthXRayBrief(report)
      for (const finding of report.asymmetries.slice(0, 24)) {
        this.bus.publish({
          kind: 'auth_asymmetry', assetId: `asset_service_${finding.service.toLowerCase()}`, service: finding.service,
          method: finding.method, path: finding.path, asymmetryKind: finding.kind,
          missingGuards: [finding.expectedGuard], severity: finding.severity,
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
        allowedOrigins: this.deps.browser.allowedOrigins,
        ...(this.deps.browser.extraHTTPHeaders !== undefined ? { extraHTTPHeaders: this.deps.browser.extraHTTPHeaders } : {}),
        runId: this.deps.runId,
      })
      for (const entryUrl of this.deps.browser.entryUrls) await session.navigate(entryUrl)
      const snapshot = session.snapshot()
      for (const endpoint of snapshot.endpoints.slice(0, 64)) {
        this.bus.publish({
          kind: 'browser_endpoint', assetId: `asset_origin_browser`, origin: endpoint.origin,
          method: endpoint.method, pathTemplate: endpoint.pathTemplate, source: 'browser_network',
        })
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
    const systemPrompt = renderAssetOwnerSystemPrompt({
      asset, principals: this.deps.principals, authXRayBrief: this.authXRayState.brief,
      browserEndpointsCount: this.browserEndpointCount,
    })
    const kickoff: ContextMessage = {
      role: 'user',
      content: `Begin the defensive verification sweep for asset '${asset.assetId}'. Falsify or refute each listed invariant with differential probes, then settle.`,
    }
    const root = this.forks.createRootBranch(asset.assetId, [{ role: 'system', content: systemPrompt }, kickoff])
    try {
      await this.runBranchLoop(root.branchId, asset, this.maxTurns())
    } finally {
      const cur = this.forks.getBranch(root.branchId)
      if (cur && cur.status === 'active') this.forks.pruneBranch(root.branchId, 'asset owner loop ended')
    }
  }

  async runBranchLoop(branchId: string, asset: CrownJewelAsset, maxTurns: number): Promise<void> {
    for (let turn = 1; turn <= maxTurns; turn += 1) {
      if (this.checkStopReason() !== null) return
      const unread = this.bus.drainForAsset(asset.assetId)
      if (unread.length > 0) {
        const digest = renderEvidenceBusDigest(unread)
        if (digest.length > 0) this.forks.appendDelta(branchId, { role: 'user', content: digest })
      }
      const branch = this.forks.getBranch(branchId)
      if (!branch || branch.status !== 'active') return
      const messages = this.forks.materializeMessages(branchId)
      const actions = this.deps.turnDriver
        ? await this.deps.turnDriver({ asset, branchId, turn, messages, toolNames: TOOL_NAMES })
        : await this.modelTurn(systemOf(messages), messages)
      this.counts.turnsExecuted += 1
      if (actions.length === 0) break
      let settled = false
      for (const action of actions) {
        const callId = action.callId ?? `call_${this.exchangeSeq + 1}`
        this.forks.appendDelta(branchId, { role: 'assistant', name: callId, content: JSON.stringify({ tool: action.tool, arguments: action }) })
        const summary = await executeInvestigatorAction(this, branchId, asset, action)
        this.forks.appendDelta(branchId, { role: 'tool', name: callId, content: summary })
        if (action.tool === 'complete') settled = true
      }
      if (settled) {
        this.forks.completeBranch(branchId, 'investigator settled the asset sweep')
        return
      }
      const current = this.forks.getBranch(branchId)
      if (current && current.deltaMessages.length > DELTA_COMPACT_THRESHOLD) {
        this.forks.compactBranchTail(branchId, 8)
        if (hashContextPrefix(current.prefixMessages) !== current.prefixHash) {
          this.notes.push(`prefix hash drifted on ${branchId} after tail compaction`)
        }
      }
    }
  }

  private async modelTurn(system: string, messages: readonly ContextMessage[]): Promise<readonly InvestigatorAction[]> {
    try {
      return await this.modelClient!.requestTurn({ system, messages: messages.filter(m => m.role !== 'system') })
    } catch (err) {
      this.notes.push(`model turn failed: ${err instanceof Error ? err.message : String(err)}`)
      return []
    }
  }

  principalPolicy(): PrincipalScopePolicy | readonly string[] {
    if (this.deps.principalScopePolicy !== undefined) return this.deps.principalScopePolicy
    return this.deps.principals.map(principal => principal.id)
  }

  capabilityHeaders(capabilityId: string | undefined): Record<string, string> {
    if (capabilityId === undefined) return {}
    const record = this.vault.get(capabilityId)
    if (!record) return {}
    const transport = record.transport
    if (transport.kind === 'bearer') return { authorization: `Bearer ${record.value}` }
    if (transport.kind === 'cookie') return { cookie: record.value }
    return { [transport.headerName ?? 'x-api-key']: record.value }
  }

  recordExchange(input: {
    origin: string; method: string; path: string; status: number; headers?: Record<string, string>
    body?: string; principalId?: string; consumedCapabilities?: string[]; mintedCapabilities?: string[]
  }): string {
    this.exchangeSeq += 1
    const exchangeId = `ex_${this.exchangeSeq}`
    this.exchanges.push({
      exchangeId, seq: this.exchangeSeq, timestamp: this.now(), origin: input.origin, method: input.method.toUpperCase(),
      path: input.path, status: input.status,
      ...(input.headers !== undefined ? { headers: { ...input.headers } } : {}),
      ...(input.body !== undefined ? { body: input.body.slice(0, MAX_TRACE_BYTES) } : {}),
      ...(input.principalId !== undefined ? { personaId: input.principalId } : {}),
      ...(input.consumedCapabilities !== undefined && input.consumedCapabilities.length > 0 ? { consumedCapabilities: [...input.consumedCapabilities] } : {}),
      ...(input.mintedCapabilities !== undefined && input.mintedCapabilities.length > 0 ? { mintedCapabilities: [...input.mintedCapabilities] } : {}),
    })
    return exchangeId
  }

  detectMintedCapabilities(response: EngineHttpResponse, origin: string, principalId: string, exchangeId: string): string[] {
    let parsed: Record<string, unknown> | null = null
    if (typeof response.bodyText === 'string' && response.bodyText.length > 0) {
      try {
        parsed = JSON.parse(response.bodyText.slice(0, MAX_TRACE_BYTES)) as Record<string, unknown>
      } catch {
        parsed = null
      }
    }
    const minted: string[] = []
    const record = (value: string, kind: MintedCapabilityKind): void => {
      if (value.length < 8 || value.length > 512 || minted.length >= 4) return
      this.capabilitySeq += 1
      const capabilityId = `cap${this.capabilitySeq}`
      const transport: GridCapabilityTransport = kind === 'api_key' ? { kind: 'header', headerName: 'x-api-key' } : kind === 'signing_key' ? { kind: 'header', headerName: 'x-signing-key' } : { kind: 'bearer' }
      this.vault.set(capabilityId, { value, transport })
      this.grid.recordCapability({
        id: capabilityId, kind, transport, mintedOrigin: origin, mintedByExchangeId: exchangeId,
        parentExchangeIds: [], ...(principalId ? { ownerPrincipalId: principalId } : {}), valueDigest: valueDigest(value),
      })
      this.capabilityNodes.push({
        capabilityId, handle: `cap:${capabilityId}`, mintedByExchangeId: exchangeId,
        bindingLocation: 'Authorization', secretValueForRedaction: value,
      })
      minted.push(capabilityId)
    }
    if (parsed !== null) {
      for (const [field, kind] of TOKEN_FIELD_KINDS) {
        const value = parsed[field]
        if (typeof value === 'string' && value.length > 0) record(value, kind)
      }
    }
    const setCookie = response.headers?.['set-cookie'] ?? response.headers?.['Set-Cookie']
    if (typeof setCookie === 'string' && setCookie.length > 0) record((setCookie.split(';')[0] ?? '').trim(), 'session')
    return minted
  }

  brokerSendFn(asset: CrownJewelAsset, principalId: string | undefined, capabilityId: string): import('./capability-matrix-prober.ts').BrokerSendFn {
    return async probeReq => {
      const headers = { ...probeReq.headers, ...this.capabilityHeaders(capabilityId) }
      try {
        const response = await this.deps.transport({
          origin: probeReq.origin, method: probeReq.method, path: probeReq.path, headers,
          query: probeReq.query, ...(principalId !== undefined ? { principalId } : {}), capabilityId,
        })
        this.recordExchange({
          origin: probeReq.origin, method: probeReq.method, path: probeReq.path, status: response.status,
          headers: { ...headers }, principalId, consumedCapabilities: [`cap:${capabilityId}`],
        })
        return {
          status: response.status, exchangeId: response.exchangeId,
          ...(response.stateMutated === true ? { stateMutated: true } : {}),
          ...(response.crossTenantData === true ? { crossTenantData: true } : {}),
        }
      } catch (err) {
        if (isRunStopError(this, err)) throw err
        this.notes.push(`matrix probe skipped on ${asset.assetId} ${probeReq.method} ${probeReq.path}: ${(err instanceof Error ? err.message : String(err)).slice(0, 140)}`)
        return { status: 0, exchangeId: '' }
      }
    }
  }

  publishUnlocks(asset: CrownJewelAsset, capabilityId: string, principalId: string | undefined, unlocks: readonly import('./capability-matrix-prober.ts').CapabilityUnlockEvent[]): void {
    for (const unlock of unlocks) {
      this.counts.capabilityUnlocks += 1
      this.bus.publish({
        kind: 'access_unlocked', assetId: asset.assetId, principalId: principalId ?? 'unknown',
        capabilityId, origin: unlock.origin, method: unlock.method, pathTemplate: unlock.pathTemplate,
        fromStatus: unlock.previousStatus, toStatus: unlock.unlockedStatus, ...(unlock.exchangeId !== '' ? { exchangeId: unlock.exchangeId } : {}),
      })
    }
  }

  maxTurns(): number {
    return typeof this.deps.maxTurnsPerBranch === 'number' && Number.isFinite(this.deps.maxTurnsPerBranch)
      ? Math.max(1, Math.floor(this.deps.maxTurnsPerBranch))
      : DEFAULT_TURNS_PER_BRANCH
  }

  private checkStopReason(): string | null {
    if (this.deps.signal?.aborted) {
      this.notes.push('aborted via signal')
      return 'aborted'
    }
    const reason = this.deps.shouldStop?.() ?? null
    if (reason !== null) this.notes.push(`stopped: ${reason}`)
    return reason
  }

  private buildResult(assets: readonly CrownJewelAsset[], browserSnapshot: BrowserCaptureSnapshot | null): Option7RunResult {
    const summary = this.authXRayState.report?.summary
    const authXRaySummary = summary === undefined
      ? (this.authXRayState.error !== undefined
        ? {
          filesScanned: 0, totalRoutes: 0, asymmetryCount: 0, highSeverityAsymmetryCount: 0, crossServiceEdgeCount: 0,
          guardConsistencyRatio: 1, briefChars: 0, error: this.authXRayState.error,
        }
        : null)
      : {
        filesScanned: summary.filesScanned, totalRoutes: summary.totalRoutes, asymmetryCount: summary.asymmetryCount,
        highSeverityAsymmetryCount: summary.highSeverityAsymmetryCount, crossServiceEdgeCount: summary.crossServiceEdgeCount,
        guardConsistencyRatio: summary.guardConsistencyRatio, briefChars: this.authXRayState.brief.length,
      }
    return {
      runId: this.deps.runId,
      assets,
      forksCreated: this.counts.forksCreated,
      prefixCachePreservedCount: this.counts.prefixCachePreservedCount,
      negativeCacheHits: this.counts.negativeCacheHits,
      capabilityUnlocks: this.counts.capabilityUnlocks,
      raceBurstsExecuted: this.counts.raceBurstsExecuted,
      autoCompiledDrafts: this.counts.autoCompiledDrafts,
      confirmedFindings: [...this.confirmed],
      policyDenials: this.counts.policyDenials,
      authXRaySummary,
      browserEndpointsDiscovered: browserSnapshot?.endpoints.length ?? 0,
      circuitBreakerSnapshot: this.circuit.getSnapshot(),
      busStats: this.bus.getStats(),
      turnsExecuted: this.counts.turnsExecuted,
      notes: [...this.notes],
    }
  }
}

const systemOf = (messages: readonly ContextMessage[]): string =>
  messages.find(message => message.role === 'system')?.content ?? ''

/** Generic token-field names whose response values become freshly minted capabilities. */
const TOKEN_FIELD_KINDS: ReadonlyArray<readonly [string, MintedCapabilityKind]> = [
  ['token', 'session'], ['session_token', 'session'], ['sessionid', 'session'], ['session_id', 'session'],
  ['access_token', 'scoped_token'], ['id_token', 'scoped_token'], ['refresh_token', 'scoped_token'],
  ['authtoken', 'session'], ['auth_token', 'session'], ['secret', 'signing_key'], ['secret_token', 'signing_key'],
  ['signing_key', 'signing_key'], ['api_key', 'api_key'], ['apikey', 'api_key'], ['pat', 'scoped_token'],
]
