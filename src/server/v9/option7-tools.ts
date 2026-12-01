/**
 * V9-B Option 7 investigator tool executors — the four structured actions the live loop serves:
 * `http_send` (broker-boundary + negative-cache + capability minting/probing), `race_burst`
 * (isolated lease + duplicate-key JSON + synchronized last-byte release), `fork_branch`
 * (cache-preserving fork + dead-end pruning) and `verify_chain` (autocompiled ReplaySpec ->
 * injected differential verifier). Pure orchestration over the shared `Option7ToolContext`;
 * every outcome is a structured one-way summary string, never parsed back.
 */
import type { CrownJewelAsset, SecurityInvariant } from './asset-triage.ts'
import type { AuthXRayReport } from './auth-xray.ts'
import { isAuthInfraRoute, probeNewCapabilityAgainstGrid } from './capability-matrix-prober.ts'
import type { BrokerSendFn, CapabilityProbeOptions, CapabilityUnlockEvent } from './capability-matrix-prober.ts'
import { CausalAutoCompileError, compileCausalReplayDraft } from './causal-autocompiler.ts'
import type { BrokerExchangeRecord, CapabilityNodeRecord, CausalAutoCompilerOptions, CausalChainCompileInput, CompiledReplayDraft } from './causal-autocompiler.ts'
import type { ContextForkManager } from './context-fork.ts'
import type { EvidenceBus } from './evidence-bus.ts'
import { normalizePathTemplate } from './negative-knowledge.ts'
import { assertPrincipalAllowed, PrincipalScopeDeniedError } from './proxy-grid.ts'
import type { GridRoute, PrincipalScopePolicy } from './proxy-grid.ts'
import { renderCompiledDraftHint, renderForkDirective } from './prompt-views.ts'
import type { ProviderCircuitBreakerRouter } from './provider-circuit-breaker.ts'
import type { ResourceIsolationLedger } from './resource-isolation.ts'
import { buildDuplicateKeyJsonBody, executeSynchronizedRaceBurst } from './tcp-race-barrier.ts'
import type { EngineHttpResponse, InvestigatorAction, Option7ConfirmedFinding, Option7EngineDeps } from './option7-coordinator.ts'

export type MintedCapabilityKind = 'session' | 'scoped_token' | 'api_key' | 'signing_key'

export type GridCapabilityTransport =
  | { readonly kind: 'bearer' }
  | { readonly kind: 'cookie' }
  | { readonly kind: 'header'; readonly headerName?: string }

export interface AuthXRayState {
  readonly report: AuthXRayReport | null
  readonly brief: string
  readonly error?: string
}

export interface Option7ToolCounts {
  forksCreated: number
  prefixCachePreservedCount: number
  negativeCacheHits: number
  capabilityUnlocks: number
  raceBurstsExecuted: number
  autoCompiledDrafts: number
  policyDenials: number
  turnsExecuted: number
}

/** Internal seam between the coordinator engine and the tool executors. */
export interface Option7ToolContext {
  readonly deps: Option7EngineDeps
  readonly now: () => number
  readonly bus: EvidenceBus
  readonly grid: import('./proxy-grid.ts').ProxyGrid
  readonly ledger: ResourceIsolationLedger
  readonly forks: ContextForkManager
  readonly compiler: import('./causal-autocompiler.ts').CausalChainAutoCompiler
  readonly circuit: ProviderCircuitBreakerRouter
  readonly vault: Map<string, { value: string; transport: GridCapabilityTransport }>
  readonly exchanges: BrokerExchangeRecord[]
  readonly capabilityNodes: CapabilityNodeRecord[]
  readonly confirmed: Option7ConfirmedFinding[]
  readonly notes: string[]
  readonly counts: Option7ToolCounts
  principalPolicy(): PrincipalScopePolicy | readonly string[]
  capabilityHeaders(capabilityId: string | undefined): Record<string, string>
  recordExchange(input: {
    origin: string; method: string; path: string; status: number; headers?: Record<string, string>
    body?: string; principalId?: string; consumedCapabilities?: string[]; mintedCapabilities?: string[]
  }): string
  detectMintedCapabilities(response: EngineHttpResponse, origin: string, principalId: string, exchangeId: string): string[]
  brokerSendFn(asset: CrownJewelAsset, principalId: string | undefined, capabilityId: string): BrokerSendFn
  publishUnlocks(asset: CrownJewelAsset, capabilityId: string, principalId: string | undefined, unlocks: readonly CapabilityUnlockEvent[]): void
  runBranchLoop(branchId: string, asset: CrownJewelAsset, maxTurns: number): Promise<void>
  maxTurns(): number
}

const MUTATING_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])
const AUTO_PROBE_OPTIONS: CapabilityProbeOptions = { includeMutations: true, maxProbes: 8, concurrency: 2 }
const BODY_PREVIEW_CHARS = 600
const LEASE_TTL_MS = 30_000

function outcomeSummary(fields: Readonly<Record<string, unknown>>): string {
  return JSON.stringify(fields)
}

function redactForPreview(bodyText: string | undefined, minted: readonly string[], ctx: Option7ToolContext): string {
  let out = typeof bodyText === 'string' ? bodyText.slice(0, BODY_PREVIEW_CHARS) : ''
  for (const capabilityId of minted) {
    const record = ctx.vault.get(capabilityId)
    if (record && out.includes(record.value)) out = out.split(record.value).join(`cap:${capabilityId}`)
  }
  return out
}

/** Dispatch one structured investigator action to its executor. */
export async function executeInvestigatorAction(
  ctx: Option7ToolContext,
  branchId: string,
  asset: CrownJewelAsset,
  action: InvestigatorAction,
): Promise<string> {
  switch (action.tool) {
    case 'http_send': return executeHttpSend(ctx, branchId, asset, action)
    case 'race_burst': return executeRaceBurst(ctx, branchId, asset, action)
    case 'fork_branch': return executeForkBranch(ctx, branchId, asset, action)
    case 'verify_chain': return executeVerifyChain(ctx, branchId, asset, action)
    case 'complete': return outcomeSummary({ tool: 'complete', settled: true, note: action.summary ?? 'settled' })
    default: return outcomeSummary({ error: `unknown tool '${String((action as { tool: string }).tool)}'` })
  }
}

async function executeHttpSend(
  ctx: Option7ToolContext,
  branchId: string,
  asset: CrownJewelAsset,
  action: Extract<InvestigatorAction, { tool: 'http_send' }>,
): Promise<string> {
  void branchId
  const principalId = typeof action.principalId === 'string' ? action.principalId.trim() : ''
  if (principalId.length === 0) return outcomeSummary({ error: 'http_send requires a non-empty principalId' })
  const origin = action.origin.trim().toLowerCase()
  const method = (action.method ?? 'GET').trim().toUpperCase()
  const pathTemplate = normalizePathTemplate(action.path)
  const routeKey = `${origin} ${method} ${pathTemplate}`
  try {
    assertPrincipalAllowed(principalId, ctx.principalPolicy(), { origin, routeKey })
  } catch (err) {
    if (err instanceof PrincipalScopeDeniedError) {
      ctx.counts.policyDenials += 1
      ctx.notes.push(`policy denial for principal '${err.principalId}' at ${origin}${pathTemplate}`)
      return outcomeSummary({
        denied: 'PRINCIPAL_SCOPE_DENIED', principalId: err.principalId, allowedPrincipalIds: err.allowedPrincipalIds,
        ...(err.policyName !== undefined ? { policyName: err.policyName } : {}), origin, method, pathTemplate, wireSent: false,
      })
    }
    throw err
  }
  const capabilityId = typeof action.capabilityId === 'string' && action.capabilityId.trim().length > 0 ? action.capabilityId.trim() : undefined
  if (capabilityId !== undefined && !ctx.vault.has(capabilityId)) {
    return outcomeSummary({ error: `unknown capabilityId '${capabilityId}'` })
  }
  const credentialKey = capabilityId !== undefined ? `cap:${capabilityId}` : principalId
  const negation = ctx.grid.negativeCache.checkNegativeCache(
    { origin, method, pathTemplate, credentialKey }, ctx.grid.getStateEpoch(),
  )
  if (negation.hit) {
    ctx.counts.negativeCacheHits += 1
    return outcomeSummary({
      negativeCacheHit: true, cachedStatus: negation.cachedStatus, epoch: negation.epoch,
      hitCount: negation.hitCount, firstExchangeId: negation.firstExchangeId, hint: negation.hint,
      origin, method, pathTemplate, credentialKey, durationMs: 0, wireSent: false,
    })
  }
  const headers = { ...(action.headers ?? {}), ...ctx.capabilityHeaders(capabilityId) }
  const response = await ctx.deps.transport({
    origin: action.origin.trim(), method, path: action.path, headers, query: action.query,
    ...(action.body !== undefined ? { body: action.body } : {}), principalId,
    ...(capabilityId !== undefined ? { capabilityId } : {}),
  })
  const exchangeId = ctx.recordExchange({
    origin, method, path: action.path, status: response.status, headers: { ...headers },
    ...(action.body !== undefined ? { body: action.body } : {}), principalId,
    ...(capabilityId !== undefined ? { consumedCapabilities: [`cap:${capabilityId}`] } : {}),
  })
  if (!ctx.grid.getRoute(routeKey)) {
    const candidate: GridRoute = {
      routeKey, origin, method, pathTemplate, authSchemes: [], isMutation: MUTATING_METHODS.has(method),
      isAuthInfra: false, authoritative: true,
    }
    candidate.isAuthInfra = isAuthInfraRoute(candidate)
    ctx.grid.upsertRoute(candidate)
  }
  ctx.grid.recordObservation({
    routeKey, credentialKey, status: response.status, stateEpoch: ctx.grid.getStateEpoch(),
    exchangeId, observedAt: ctx.now(),
  })
  const minted = ctx.detectMintedCapabilities(response, origin, principalId, exchangeId)
  let unlockCount = 0
  for (const mintedId of minted) {
    ctx.bus.publish({
      kind: 'capability_minted', assetId: asset.assetId, principalId, capabilityId: mintedId,
      sourceExchangeId: exchangeId, origin, pathTemplate,
    })
    const capability = ctx.grid.getCapability(mintedId)
    const vaultRecord = ctx.vault.get(mintedId)
    if (!capability || !vaultRecord) continue
    const sendFn = ctx.brokerSendFn(asset, principalId, mintedId)
    const unlocks = await probeNewCapabilityAgainstGrid(
      ctx.grid, { kind: 'capability', capability, transportValue: vaultRecord.value }, sendFn, AUTO_PROBE_OPTIONS,
    )
    ctx.publishUnlocks(asset, mintedId, principalId, unlocks)
    unlockCount += unlocks.length
  }
  return outcomeSummary({
    status: response.status, exchangeId, wireSent: true,
    ...(minted.length > 0 ? { mintedCapabilities: minted } : {}),
    ...(unlockCount > 0 ? { capabilityUnlocks: unlockCount } : {}),
    bodyPreview: redactForPreview(response.bodyText, minted, ctx),
  })
}

async function executeRaceBurst(
  ctx: Option7ToolContext,
  branchId: string,
  asset: CrownJewelAsset,
  action: Extract<InvestigatorAction, { tool: 'race_burst' }>,
): Promise<string> {
  const principalId = typeof action.principalId === 'string' ? action.principalId.trim() : ''
  if (principalId.length === 0) return outcomeSummary({ error: 'race_burst requires a non-empty principalId' })
  let target: URL
  try {
    target = new URL(action.url)
  } catch {
    return outcomeSummary({ error: `race_burst url is not parseable: ${summarizeText(action.url)}` })
  }
  const origin = target.origin.toLowerCase()
  const method = (action.method ?? 'POST').trim().toUpperCase()
  const pathTemplate = normalizePathTemplate(target.pathname)
  const resourceId = `race:${origin} ${method} ${pathTemplate}`
  try {
    assertPrincipalAllowed(principalId, ctx.principalPolicy(), { origin, routeKey: resourceId })
  } catch (err) {
    if (err instanceof PrincipalScopeDeniedError) {
      ctx.counts.policyDenials += 1
      return outcomeSummary({ denied: 'PRINCIPAL_SCOPE_DENIED', principalId: err.principalId, wireSent: false })
    }
    throw err
  }
  const lease = ctx.ledger.acquireResourceLease(branchId, resourceId, { ttlMs: LEASE_TTL_MS, nowMs: ctx.now() })
  if (!lease.acquired) {
    return outcomeSummary({
      denied: 'RESOURCE_LEASE_HELD', resourceId, ...(lease.holderInvestigatorId !== null ? { holder: lease.holderInvestigatorId } : {}),
      reason: lease.reason,
    })
  }
  ctx.ledger.registerResource({ investigatorId: branchId, resourceType: 'race_burst_target', resourceId, origin, createdAt: ctx.now() })
  try {
    const body = action.duplicateKeyEntries !== undefined ? buildDuplicateKeyJsonBody(action.duplicateKeyEntries) : action.body
    const requestedCount = action.count ?? ctx.deps.raceBurstCount ?? 4
    const count = Math.min(20, Math.max(2, Math.floor(Number.isFinite(requestedCount) ? requestedCount : 4)))
    const result = await executeSynchronizedRaceBurst(
      { url: action.url, method, headers: { ...(action.headers ?? {}) }, ...(body !== undefined ? { body } : {}) },
      { count, timeoutMs: ctx.deps.raceTimeoutMs ?? 4000, expectSingleSuccess: MUTATING_METHODS.has(method) },
    )
    ctx.counts.raceBurstsExecuted += 1
    if (result.anomalyDetected) {
      ctx.bus.publish({
        kind: 'race_anomaly', assetId: asset.assetId, origin, method, pathTemplate,
        successCount: result.successCount, totalSockets: result.count,
        duplicateKeyUsed: action.duplicateKeyEntries !== undefined,
      })
    }
    if (result.successCount >= 2 && MUTATING_METHODS.has(method)) {
      ctx.recordExchange({ origin, method, path: target.pathname, status: 200, principalId })
    }
    return outcomeSummary({
      raceBurst: true, count: result.count, successCount: result.successCount,
      duplicateSuccessCount: result.duplicateSuccessCount, anomalyDetected: result.anomalyDetected,
      spreadMs: Math.round(result.spreadMs * 1000) / 1000, statusCounts: result.statusCounts, wireSent: true,
    })
  } finally {
    ctx.ledger.releaseResourceLease(branchId, resourceId)
    ctx.ledger.unregisterResource(branchId, resourceId)
  }
}

async function executeForkBranch(
  ctx: Option7ToolContext,
  branchId: string,
  asset: CrownJewelAsset,
  action: Extract<InvestigatorAction, { tool: 'fork_branch' }>,
): Promise<string> {
  const reason = typeof action.reason === 'string' ? action.reason.trim() : ''
  if (reason.length === 0) return outcomeSummary({ error: 'fork_branch requires a non-empty reason' })
  const fork = ctx.forks.forkBranch(branchId, { reason, directive: action.directive ?? '' })
  if (!fork.ok) return outcomeSummary({ forked: false, code: fork.code, message: fork.message })
  const child = fork.branch
  ctx.counts.forksCreated += 1
  let identityOk = false
  try {
    identityOk = ctx.forks.verifyPrefixIdentity(branchId, child.branchId)
  } catch (err) {
    ctx.notes.push(`prefix identity check threw for ${child.branchId}: ${err instanceof Error ? err.message : String(err)}`)
  }
  if (identityOk) ctx.counts.prefixCachePreservedCount += 1
  else ctx.notes.push(`prefix identity check FAILED for child ${child.branchId} of ${branchId}`)
  ctx.forks.appendDelta(child.branchId, {
    role: 'user',
    content: renderForkDirective({
      branchId: child.branchId, parentBranchId: branchId, assetId: asset.assetId, depth: child.depth,
      reason, focusRoutes: asset.routes.slice(0, 4), invariants: asset.invariants.map(invariant => invariant.kind),
    }),
  })
  const confirmedBefore = ctx.confirmed.length
  await ctx.runBranchLoop(child.branchId, asset, Math.min(ctx.maxTurns(), 6))
  const producedFinding = ctx.confirmed.length > confirmedBefore
  if (producedFinding) ctx.forks.completeBranch(child.branchId, 'fork produced a confirmed finding')
  else ctx.forks.pruneBranch(child.branchId, 'dead end: no confirmed finding on this branch')
  return outcomeSummary({
    forked: true, childBranchId: child.branchId, depth: child.depth, prefixCachePreserved: identityOk,
    pruned: !producedFinding,
  })
}

function pickInvariantForDraft(asset: CrownJewelAsset, draft: CompiledReplayDraft): SecurityInvariant {
  const terminalKey = `${draft.terminal.origin.toLowerCase()} ${draft.terminal.method} ${normalizePathTemplate(draft.terminal.path)}`
  const targeted = asset.invariants.filter(invariant => invariant.targetRouteKeys.includes(terminalKey))
  if (targeted.length > 0) return targeted[0]!
  const mutating = draft.terminal.impactTier === 'privileged_state_mutation' || draft.terminal.impactTier === 'resource_mutation'
  if (mutating) {
    const boundary = asset.invariants.find(invariant => invariant.kind === 'privilege_boundary')
    if (boundary !== undefined) return boundary
  }
  return asset.invariants[0]!
}

async function executeVerifyChain(
  ctx: Option7ToolContext,
  branchId: string,
  asset: CrownJewelAsset,
  action: Extract<InvestigatorAction, { tool: 'verify_chain' }>,
): Promise<string> {
  if (ctx.exchanges.length === 0) return outcomeSummary({ error: 'verify_chain: no recorded exchanges to compile yet' })
  if (asset.invariants.length === 0) return outcomeSummary({ error: 'verify_chain: asset has no falsifiable invariants' })
  const input: CausalChainCompileInput = {
    brokerExchanges: [...ctx.exchanges], capabilityNodes: [...ctx.capabilityNodes],
    ...(typeof action.terminalExchangeId === 'string' && action.terminalExchangeId.length > 0 ? { terminalExchangeId: action.terminalExchangeId } : {}),
  }
  const options: CausalAutoCompilerOptions = { maxDepth: ctx.compiler.maxDepth }
  const compileDraft = ctx.deps.draftCompiler ?? ((draftInput: CausalChainCompileInput, draftOptions?: CausalAutoCompilerOptions) => compileCausalReplayDraft(draftInput, draftOptions ?? options))
  let draft: CompiledReplayDraft
  try {
    draft = compileDraft(input, options)
  } catch (err) {
    if (err instanceof CausalAutoCompileError) {
      return outcomeSummary({ compiled: false, code: err.code, message: err.message })
    }
    throw err
  }
  ctx.counts.autoCompiledDrafts += 1
  const draftId = `draft_${ctx.counts.autoCompiledDrafts}`
  ctx.forks.appendDelta(branchId, { role: 'user', content: renderCompiledDraftHint(draft) })
  const invariant = pickInvariantForDraft(asset, draft)
  const verdict = await ctx.deps.verifier({ draft, asset, invariant, replay: ctx.deps.transport })
  const terminalExchange = ctx.exchanges.find(exchange => exchange.exchangeId === draft.terminal.exchangeId)
  const principalId = terminalExchange?.personaId ?? 'unknown'
  if (!verdict.verified) {
    return outcomeSummary({ compiled: true, draftId, verified: false, reason: verdict.reason })
  }
  const finding: Option7ConfirmedFinding = {
    findingId: `v9_finding_${ctx.confirmed.length + 1}`, assetId: asset.assetId, invariantKind: invariant.kind,
    principalId, draftId, summary: verdict.reason,
    terminal: {
      origin: draft.terminal.origin, method: draft.terminal.method, path: draft.terminal.path,
      impactTier: draft.terminal.impactTier,
    },
    verifierReason: verdict.reason,
  }
  ctx.confirmed.push(finding)
  ctx.bus.publish({
    kind: 'invariant_falsified', assetId: asset.assetId, invariantKind: invariant.kind, principalId,
    findingId: finding.findingId, draftId, summary: verdict.reason,
  })
  return outcomeSummary({ compiled: true, draftId, verified: true, findingId: finding.findingId, reason: verdict.reason })
}

function summarizeText(value: string): string {
  return value.length <= 80 ? value : `${value.slice(0, 80)}...`
}
