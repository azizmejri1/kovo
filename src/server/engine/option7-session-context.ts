/**
 * Swarm engine session context (split out of `option7-coordinator.ts`): approved-origin normalization, the repo
 * Auth X-Ray state, the shared KV-prefix environment header (frozen AFTER the pre-swarm `$0` Autorize stage, so it
 * carries the observed tenant headers and `autorize_anomalies`), and host-attested REPL observations.
 * Pure functions over the engine deps; the coordinator owns every mutable run-session field.
 */
import type { HostFactLog } from '../host-fact-log.ts'
import { analyzeRepoAuthXRay, renderAuthXRayBrief, type AuthXRayReport } from './auth-xray.ts'
import type { ExploreProtocolFrame } from '../verify/rpc/explore-rpc-protocol.ts'
import type { LiveWireAnomaly } from './app-knowledge-briefing.ts'
import type { AuthXRayState } from './option7-tools.ts'
import type { Option7EngineDeps, Option7RunResult } from './option7-types.ts'
import { correlateServiceOrigins, renderPersonaWorldState } from './prompt-views.ts'
import type { GridRoute } from './proxy-grid.ts'
import type { SwarmObservation } from './swarm-blackboard.ts'

// kovo-cap: render:environment-context service-map rows (the full map stays in the architecture map / repo_search)
const ENVIRONMENT_SERVICE_ROWS = 8

/** Approved `http(s)` origins (explicit allow-list, else route origins), lower-cased and de-duplicated. */
export function normalizeApprovedOrigins(deps: Option7EngineDeps): readonly string[] {
  const raw =
    deps.allowedOrigins && deps.allowedOrigins.length > 0
      ? deps.allowedOrigins
      : deps.routes.map(r => r.origin)
  const out = new Set<string>()
  for (const item of raw) {
    const t = typeof item === 'string' ? item.trim() : ''
    if (t.startsWith('http://') || t.startsWith('https://')) {
      try {
        out.add(new URL(t).origin.toLowerCase())
      } catch {
        /* ignore */
      }
    }
  }
  return [...out]
}

/** Repo Auth X-Ray: the precomputed report when the seam supplied one, else one white-box analysis (never throws). */
export function resolveAuthXRayState(deps: Option7EngineDeps): AuthXRayState {
  if (deps.precomputedAuthXRay) {
    return {
      report: deps.precomputedAuthXRay,
      brief: renderAuthXRayBrief(deps.precomputedAuthXRay),
    }
  }
  const repoDir = typeof deps.repoDir === 'string' ? deps.repoDir.trim() : ''
  if (!repoDir) return { report: null, brief: '' }
  try {
    const report = analyzeRepoAuthXRay(repoDir, {
      knownLivePaths: deps.routes.map(r => r.pathTemplate),
    })
    return { report, brief: renderAuthXRayBrief(report) }
  } catch (err) {
    return { report: null, brief: '', error: err instanceof Error ? err.message : String(err) }
  }
}

export function summarizeAuthXRay(state: AuthXRayState): Option7RunResult['authXRaySummary'] {
  const r = state.report
  if (!r) return null
  return {
    filesScanned: r.summary.filesScanned,
    totalRoutes: r.summary.totalRoutes,
    asymmetryCount: r.summary.asymmetryCount,
    highSeverityAsymmetryCount: r.summary.highSeverityAsymmetryCount,
    crossServiceEdgeCount: r.summary.crossServiceEdgeCount,
    guardConsistencyRatio: r.summary.guardConsistencyRatio,
    briefChars: state.brief.length,
    ...(state.error ? { error: state.error } : {}),
  }
}

export interface SwarmEnvironmentContextInput {
  readonly allowedOrigins: readonly string[]
  readonly liveRoutes: readonly GridRoute[]
  readonly authXRay: AuthXRayReport | null
  readonly principals: Option7EngineDeps['principals']
  readonly allowedPrincipalIds: readonly string[]
  readonly personaLedger: Option7EngineDeps['personaLedger']
  readonly wireCatalog: Option7EngineDeps['wireCatalog']
  /** Unconfirmed pre-swarm Autorize dossiers as `autorize_anomalies` rows (`ctx.replay(captureId, { persona })`). */
  readonly capturedAnomalies?: readonly LiveWireAnomaly[]
  /** Plane-1 captured tRPC frames: the Live Wire Contract's transformer when no Plane-2 template carries one. */
  readonly capturedTrpcFrames?: readonly ExploreProtocolFrame[]
}

/** Shared (run-wide, byte-identical) environment header in every worker's KV prefix. */
export function renderSwarmEnvironmentContext(input: SwarmEnvironmentContextInput): string {
  const lines: string[] = []
  if (input.allowedOrigins.length > 0) {
    lines.push(`Allowed Live Origins: ${input.allowedOrigins.join(', ')}`)
  }
  const serviceMap = correlateServiceOrigins({
    allowedOrigins: input.allowedOrigins,
    liveRoutes: input.liveRoutes,
    authXRay: input.authXRay,
  })
  for (const [svc, origins] of Object.entries(serviceMap).slice(0, ENVIRONMENT_SERVICE_ROWS)) {
    lines.push(`Service ${svc} -> ${origins.join(', ')}`)
  }
  if (input.principals.length > 0) {
    const allowed = new Set(input.allowedPrincipalIds)
    lines.push('Available principals:')
    for (const p of input.principals) {
      const tag = allowed.has(p.id)
        ? '[PROBE]'
        : '[SETUP_CONTROL_ONLY — pass arm:"setup" or arm:"control"]'
      lines.push(`- ${p.id}: role=${p.role} tenant=${p.tenantId} tier=${p.privilegeTier} ${tag}`)
    }
  }
  const world = renderPersonaWorldState({
    personaLedger: input.personaLedger,
    wireCatalog: input.wireCatalog,
    allowedOrigins: input.allowedOrigins,
    ...(input.capturedAnomalies?.length ? { capturedAnomalies: input.capturedAnomalies } : {}),
    ...(input.capturedTrpcFrames?.length ? { capturedTrpcFrames: input.capturedTrpcFrames } : {}),
  })
  if (world) lines.push(world)
  return lines.join('\n')
}

/** Host-attested REPL observations: the broker exchanges a `run_sandbox_script` run recorded (never model claims). */
export function replObservations(
  factLog: HostFactLog,
  exchangeIds: readonly string[],
): SwarmObservation[] {
  return factLog.orderedExchanges(exchangeIds).map(ex => ({
    source: 'repl' as const,
    origin: ex.origin.toLowerCase(),
    method: ex.method.toUpperCase(),
    pathTemplate: ex.pathAndQuery.split('?')[0] || '/',
    ...(typeof ex.status === 'number' ? { status: ex.status } : {}),
    ...(ex.op ? { note: ex.op } : {}),
  }))
}
