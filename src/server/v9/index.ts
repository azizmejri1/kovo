/**
 * V9-B public barrel + production cutover hook for the Option 7 v9 engine.
 *
 * `runOption7V9Engine` is the full engine entry point (tests, harness runners, and any caller
 * with an injected turn driver / transport / verifier). `shouldUseV9Option7Engine` is the
 * fail-closed `KOVO_V9_ENGINE === '1'` env gate, and `maybeRunV9Option7Engine` is the thin
 * execution adapter used by `src/server/execution.ts`: when the flag is OFF (or the run has no
 * v9 driver/transport/verifier configured yet) it emits a structured deferred/telemetry event
 * and returns `null` so the v8 threat-model path continues byte-for-byte. All seam types are
 * structural — no orchestration-layer imports (layer map: `orchestration` may import `v9`,
 * never the reverse).
 */
import type { CodeAuditHypothesis } from './asset-triage.ts'
import { shouldUseV9Option7Engine, runOption7V9Engine } from './option7-coordinator.ts'
import type {
  EngineHttpRequest, EngineHttpResponse, EngineRaceBurstRequest,
  InvestigatorAction, Option7BrowserLaunch, Option7ConfirmedFinding, Option7EngineDeps, Option7FactRecord, Option7HttpTransport,
  Option7ModelClient, Option7RaceTransport, Option7RunResult, Option7ToolMixCounts, Option7TurnDriver, Option7TurnRequest, Option7VerifyRequest,
  Option7Verifier, Option7VerifyVerdict,
} from './option7-coordinator.ts'

export { runOption7V9Engine, shouldUseV9Option7Engine }
export type {
  EngineHttpRequest, EngineHttpResponse, EngineRaceBurstRequest,
  InvestigatorAction, Option7BrowserLaunch, Option7ConfirmedFinding, Option7EngineDeps, Option7FactRecord, Option7HttpTransport,
  Option7ModelClient, Option7RaceTransport, Option7RunResult, Option7ToolMixCounts, Option7TurnDriver, Option7TurnRequest, Option7VerifyRequest,
  Option7Verifier, Option7VerifyVerdict,
}
export { triageCrownJewelAssets } from './asset-triage.ts'
export type { AssetTriageInput, CodeAuditHypothesis, CrownJewelAsset, SecurityInvariant, SecurityInvariantKind } from './asset-triage.ts'
export { EvidenceBus } from './evidence-bus.ts'
export type { EvidenceBusEvent, EvidenceBusStats } from './evidence-bus.ts'
export { ContextForkManager, hashContextPrefix } from './context-fork.ts'
export type { ContextMessage, ContextMessageRole, ForkBranch, ForkBranchResult } from './context-fork.ts'
export { buildV9LiveSeam, bootstrapV9Routes, computeV9DeadlineMs, resolveV9RepoDir } from './live-adapters.ts'
export type { V9LiveMetrics, V9LiveSeamHost, V9TerminationReason } from './live-adapters.ts'
export { executeGrepSource, executeReadSource } from './source-tools.ts'
export type { GrepSourceArgs, ReadSourceArgs } from './source-tools.ts'
export { correlateServiceOrigins } from './prompt-views.ts'

/** Minimal structural run reference satisfied by the orchestration layer's `Run` rows. */
export interface V9Option7RunRef {
  readonly id: string
}

/** Structural storage seam satisfied by the existing `Store` (no orchestration imports). */
export interface V9Option7StorageSeam {
  event(runId: string | null, kind: string, message: string, detail?: Record<string, unknown>): unknown
  listEndpoints(runId: string, filter?: { limit?: number }): ReadonlyArray<{ origin: string; method: string; pathTemplate: string }>
  run(runId: string): { id: string; approvedPersonaIds: readonly string[]; goalRevision?: number }
  listFacts?(runId: string, filter?: { includeTainted?: boolean; kind?: string; limit?: number }): ReadonlyArray<{
    id: string; kind: string; origin?: string | null; summary: string; data?: Record<string, unknown> | null; tainted?: boolean
  }>
  listChainSteps?(runId: string, goalRevision?: number): ReadonlyArray<{
    id: string; title: string; hypothesis: string; priority?: number; category?: string | null
    sourceOrigins?: readonly string[] | null; status?: string; dependsOnFactIds?: readonly string[] | null
  }>
}

/** Structural execution seam satisfied by `Execution` plus optional v9 execution callbacks. */
export interface V9Option7ExecutionSeam {
  readonly storage: V9Option7StorageSeam
  readonly v9TurnDriver?: Option7TurnDriver | null
  readonly v9Transport?: Option7HttpTransport | null
  /** Broker-mediated synchronized race seam (absent: race_burst fans out through `v9Transport`, never raw sockets). */
  readonly v9RaceTransport?: Option7RaceTransport | null
  readonly v9Verifier?: Option7Verifier | null
  readonly v9RepoDir?: string | null
  /** Optional white-box code-audit pre-pass executed before Crown-Jewel Asset triage (capped <= 120s). */
  readonly v9RunCodeAudit?: ((signal: AbortSignal) => Promise<unknown>) | null
  readonly v9CodeAuditTimeoutMs?: number
  readonly codeAuditHypotheses?: readonly CodeAuditHypothesis[]
  readonly routes?: Option7EngineDeps['routes']
  readonly allowedOrigins?: Option7EngineDeps['allowedOrigins']
  readonly assetConcurrency?: Option7EngineDeps['assetConcurrency']
  readonly maxTurnsPerBranch?: Option7EngineDeps['maxTurnsPerBranch']
  readonly principals?: Option7EngineDeps['principals']
  readonly principalScopePolicy?: Option7EngineDeps['principalScopePolicy']
  readonly signal?: AbortSignal
  readonly shouldStop?: () => string | null
  readonly onFact?: Option7EngineDeps['onFact']
  readonly getMetrics?: () => {
    readonly probesSent: number
    readonly costUsd: number
    readonly tokens: number
    readonly confirmedPersisted: number
    readonly elapsedMs: number
    readonly terminationReason: string
  }
  readonly onComplete?: (result: Option7RunResult) => void
  readonly onError?: (err: unknown) => void
}

const DEFAULT_V9_CODE_AUDIT_CAP_MS = 120_000

const nonEmptyStr = (v: unknown): string | undefined => (typeof v === 'string' && v.trim().length > 0 ? v.trim() : undefined)

/** Read structured white-box code-audit suspects & chain hypotheses from storage without prose regexes. */
export function loadCodeAuditHypothesesFromStorage(storage: V9Option7StorageSeam, runId: string): CodeAuditHypothesis[] {
  const out: CodeAuditHypothesis[] = []
  const seenFactIds = new Set<string>()
  try {
    const explicitFacts = storage.listFacts?.(runId, { includeTainted: false, kind: 'code_audit_suspect', limit: 200 }) ?? []
    const generalFacts = storage.listFacts?.(runId, { includeTainted: false, limit: 200 }) ?? []
    for (const fact of [...explicitFacts, ...generalFacts]) {
      if (fact.tainted || seenFactIds.has(fact.id)) continue
      const data = fact.data && typeof fact.data === 'object' ? fact.data : {}
      const isSuspect = fact.kind === 'code_audit_suspect' || data.subkind === 'code_audit_suspect'
      if (!isSuspect) continue
      seenFactIds.add(fact.id)
      const tier = typeof data.recommendedTier === 'number' && Number.isFinite(data.recommendedTier) ? data.recommendedTier : 2
      const priority = typeof data.priority === 'number' && Number.isFinite(data.priority)
        ? data.priority : (tier >= 3 ? 95 : tier === 2 ? 85 : 80)
      const origin = nonEmptyStr(fact.origin)
      const method = nonEmptyStr(data.method)
      const pathTemplate = nonEmptyStr(data.pathTemplate) ?? nonEmptyStr(data.path)
      const routeOrAction = nonEmptyStr(data.routeOrAction) ?? nonEmptyStr(data.endpoint)
      const file = nonEmptyStr(data.file)
      const line = typeof data.line === 'number' && Number.isFinite(data.line) ? data.line : undefined
      const sinkKind = nonEmptyStr(data.sinkKind)
      const authCheck = nonEmptyStr(data.authCheck)
      const ownershipCheck = nonEmptyStr(data.ownershipCheck)
      const category = nonEmptyStr(data.category)
      const detail = nonEmptyStr(data.hypothesis)
      out.push({
        id: fact.id,
        ...(origin ? { origin } : {}), ...(method ? { method } : {}), ...(pathTemplate ? { pathTemplate } : {}),
        ...(routeOrAction ? { routeOrAction } : {}), ...(file ? { file } : {}), ...(line !== undefined ? { line } : {}),
        ...(sinkKind ? { sinkKind } : {}), ...(authCheck ? { authCheck } : {}), ...(ownershipCheck ? { ownershipCheck } : {}),
        ...(category ? { category } : {}), priority, summary: fact.summary, ...(detail ? { detail } : {}),
      })
    }
  } catch { /* storage facts are additive */ }
  try {
    const goalRev = storage.run(runId)?.goalRevision
    const steps = storage.listChainSteps?.(runId, goalRev) ?? []
    for (const step of steps) {
      if (step.status === 'canceled') continue
      const deps = step.dependsOnFactIds ?? []
      if (deps.length > 0 && deps.some(id => seenFactIds.has(id))) continue
      const origin = nonEmptyStr(step.sourceOrigins?.[0])
      const category = nonEmptyStr(step.category)
      const detail = nonEmptyStr(step.hypothesis)
      out.push({
        id: `step:${step.id}`,
        ...(origin ? { origin } : {}),
        ...(category ? { category } : {}),
        priority: typeof step.priority === 'number' && Number.isFinite(step.priority) ? step.priority : 85,
        summary: step.title,
        ...(detail ? { detail } : {}),
      })
    }
  } catch { /* chain steps are additive */ }
  return out
}

async function runCappedV9CodeAudit(seam: V9Option7ExecutionSeam, runId: string): Promise<void> {
  if (!seam.v9RepoDir || !seam.v9RunCodeAudit || seam.signal?.aborted) return
  const capMs = Math.min(DEFAULT_V9_CODE_AUDIT_CAP_MS, Math.max(2_000, Math.floor(seam.v9CodeAuditTimeoutMs ?? DEFAULT_V9_CODE_AUDIT_CAP_MS)))
  const controller = new AbortController()
  const onParentAbort = () => controller.abort(seam.signal?.reason)
  seam.signal?.addEventListener('abort', onParentAbort, { once: true })
  const timer = setTimeout(() => controller.abort(new Error(`v9 white-box code audit time cap (${capMs}ms) reached`)), capMs)
  timer.unref?.()
  try {
    await seam.v9RunCodeAudit(controller.signal)
  } catch (err) {
    if (seam.signal?.aborted) return
    const msg = (err instanceof Error ? err.message : String(err)).slice(0, 240)
    try {
      seam.storage.event(runId, 'v9.option7.code_audit_skipped', `Option 7 white-box code audit skipped cleanly: ${msg}`, { error: msg, capMs })
    } catch { /* ignore */ }
  } finally {
    clearTimeout(timer)
    seam.signal?.removeEventListener('abort', onParentAbort)
  }
}

function routesFromEndpoints(
  endpoints: ReadonlyArray<{ origin: string; method: string; pathTemplate: string }>,
): Option7EngineDeps['routes'] {
  return endpoints.map(endpoint => ({
    routeKey: `${endpoint.origin.toLowerCase()} ${endpoint.method.toUpperCase()} ${endpoint.pathTemplate}`,
    origin: endpoint.origin,
    method: endpoint.method,
    pathTemplate: endpoint.pathTemplate,
    authSchemes: [],
    isMutation: ['POST', 'PUT', 'PATCH', 'DELETE'].includes(endpoint.method.toUpperCase()),
    isAuthInfra: false,
    authoritative: true,
  }))
}

function principalsFromApproved(approved: readonly string[]): Option7EngineDeps['principals'] {
  return approved.map(id => ({
    id, tenantId: 'unresolved', role: 'unknown', privilegeTier: 'low' as const,
    authState: 'active' as const, multiTenant: false,
  }))
}

/**
 * Production cutover hook. Returns `null` (v8 threat modeling continues unchanged) unless the
 * `KOVO_V9_ENGINE=1` flag is armed AND this Execution provides the v9 execution callbacks; in
 * that case it launches the full Option 7 engine and resolves `true`.
 */
export function maybeRunV9Option7Engine(seam: V9Option7ExecutionSeam, runRef: V9Option7RunRef): Promise<boolean> | null {
  if (!shouldUseV9Option7Engine()) return null
  const hasFullCallbacks = seam.v9TurnDriver !== undefined && seam.v9TurnDriver !== null
    && seam.v9Transport !== undefined && seam.v9Transport !== null
    && seam.v9Verifier !== undefined && seam.v9Verifier !== null
  if (!hasFullCallbacks) {
    try {
      const endpoints = seam.storage.listEndpoints(runRef.id, { limit: 200 })
      const current = seam.storage.run(runRef.id)
      seam.storage.event(
        runRef.id,
        'v9.option7.deferred',
        `Option 7 v9 engine armed for this run (${endpoints.length} seeded route(s), ${(current.approvedPersonaIds ?? []).length} approved persona(s)) but no v9 turn driver/transport/verifier is configured; continuing on the v8 path.`,
        { seededRoutes: endpoints.length, approvedPersonas: (current.approvedPersonaIds ?? []).length },
      )
    } catch (err) {
      seam.storage.event(
        runRef.id,
        'v9.option7.hook_error',
        `Option 7 v9 cutover hook failed to inventory the run: ${err instanceof Error ? err.message : String(err)}`,
      )
    }
    return null
  }
  const startedAt = Date.now()
  const execution = (async () => {
    await runCappedV9CodeAudit(seam, runRef.id)
    const codeAuditHypotheses = seam.codeAuditHypotheses ?? loadCodeAuditHypothesesFromStorage(seam.storage, runRef.id)
    const result = await runOption7V9Engine({
      runId: runRef.id,
      routes: seam.routes ?? routesFromEndpoints(seam.storage.listEndpoints(runRef.id, { limit: 400 })),
      ...(seam.allowedOrigins !== undefined ? { allowedOrigins: seam.allowedOrigins } : {}),
      ...(seam.assetConcurrency !== undefined ? { assetConcurrency: seam.assetConcurrency } : {}),
      ...(seam.maxTurnsPerBranch !== undefined ? { maxTurnsPerBranch: seam.maxTurnsPerBranch } : {}),
      principals: seam.principals ?? principalsFromApproved(seam.storage.run(runRef.id).approvedPersonaIds ?? []),
      ...(seam.principalScopePolicy !== undefined ? { principalScopePolicy: seam.principalScopePolicy } : {}),
      ...(codeAuditHypotheses.length > 0 ? { codeAuditHypotheses } : {}),
      transport: seam.v9Transport!,
      ...(seam.v9RaceTransport ? { raceTransport: seam.v9RaceTransport } : {}),
      verifier: seam.v9Verifier!,
      turnDriver: seam.v9TurnDriver!,
      ...(seam.v9RepoDir !== undefined && seam.v9RepoDir !== null ? { repoDir: seam.v9RepoDir } : {}),
      ...(seam.signal !== undefined ? { signal: seam.signal } : {}),
      ...(seam.shouldStop !== undefined ? { shouldStop: seam.shouldStop } : {}),
      ...(seam.onFact !== undefined ? { onFact: seam.onFact } : {}),
    })
    return { result, codeAuditHypothesesCount: codeAuditHypotheses.length }
  })()
  return execution
    .then(({ result, codeAuditHypothesesCount }) => {
      const m = seam.getMetrics?.()
      const elapsedMs = m?.elapsedMs ?? (Date.now() - startedAt)
      const confirmedCount = m?.confirmedPersisted ?? result.confirmedFindings.length
      const costUsd = Math.round((m?.costUsd ?? 0) * 1_000_000) / 1_000_000
      seam.storage.event(
        runRef.id,
        'v9.option7.completed',
        `Option 7 v9 engine completed: ${confirmedCount} confirmed finding(s) across ${result.assets.length} crown-jewel asset(s).`,
        {
          assets: result.assets.length, forks: result.forksCreated, forksCreated: result.forksCreated,
          probes: m?.probesSent ?? 0, negCacheHits: result.negativeCacheHits, negativeCacheHits: result.negativeCacheHits,
          confirmedCount, confirmedFindings: result.confirmedFindings.length,
          costUsd, tokens: m?.tokens ?? 0, elapsedMs, terminationReason: m?.terminationReason ?? 'completed',
          turnsExecuted: result.turnsExecuted, repoDirResolved: Boolean(seam.v9RepoDir),
          codeAuditHypotheses: codeAuditHypothesesCount,
          authXRayRoutes: result.authXRaySummary?.totalRoutes ?? 0,
          authXRayAsymmetries: result.authXRaySummary?.asymmetryCount ?? 0,
          prefixCachePreservedCount: result.prefixCachePreservedCount, capabilityUnlocks: result.capabilityUnlocks,
          raceBurstsExecuted: result.raceBurstsExecuted, autoCompiledDrafts: result.autoCompiledDrafts,
          policyDenials: result.policyDenials, toolCounts: result.toolCounts,
        },
      )
      seam.onComplete?.(result)
      return true
    })
    .catch((err: unknown) => {
      const m = seam.getMetrics?.()
      const elapsedMs = m?.elapsedMs ?? (Date.now() - startedAt)
      const message = (err instanceof Error ? err.message : String(err)).slice(0, 400)
      seam.storage.event(
        runRef.id,
        'v9.option7.failed',
        `Option 7 v9 engine failed: ${message}`,
        {
          errorName: err instanceof Error ? err.name : typeof err,
          error: message,
          elapsedMs,
          probes: m?.probesSent ?? 0,
          costUsd: Math.round((m?.costUsd ?? 0) * 1_000_000) / 1_000_000,
          tokens: m?.tokens ?? 0,
          confirmedCount: m?.confirmedPersisted ?? 0,
          repoDirResolved: Boolean(seam.v9RepoDir),
          terminationReason: m?.terminationReason ?? 'failed',
        },
      )
      seam.onError?.(err)
      return false
    })
}
