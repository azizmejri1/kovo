/**
 * `DISCOVERY_PROVIDERS` registry + `SurfaceDelta` merge + the Phase-0 SPI pass (W2-B).
 *
 * Phase-0 (`phase0-recon.ts`) builds one `DiscoveryEnv` per run through `createDiscoveryEnv`
 * (broker-backed `ScopedHttpClient`, leased run browser, `GraphView` over the extracted program
 * graph), runs every registered provider whose requirements are met in stage order, merges their
 * deltas, and plans detector hypotheses over the merged surface. The pass reports structured
 * counts only: it persists nothing and the registered providers issue no network traffic, so the
 * legacy Phase-0 discovery behavior (requests, endpoints, budgets) is unchanged.
 */
import type { Grant, RequestBroker } from '../../boundary/transport/broker.ts'
import type { BrowserHandle } from '../../boundary/browser/port.ts'
import type { ProgramGraph } from '../graph/program-graph.ts'
import { planDetectorHypotheses } from '../detectors/index.ts'
import type {
  ApiSchemaRef,
  DiscoveredParamCandidate,
  DiscoveryEnv,
  DiscoveryProvider,
  DiscoveryRequirement,
  DiscoveryStage,
  DiscoveryTarget,
  EndpointObservation,
  Phase0TruncationRecord,
  ProgramGraphPatch,
  SurfaceDelta,
} from '../spi.ts'
import { codeRoutesProviders } from './code-routes.ts'
import { canonicalHttpOrigin, createDiscoveryEnv } from './env.ts'
import { programGraphProvider } from './program-graph.ts'

/** Registered discovery providers (extension seam: add a `providers/*.ts` module + one line here). */
export const DISCOVERY_PROVIDERS: readonly DiscoveryProvider[] = Object.freeze([
  programGraphProvider,
])

const STAGE_ORDER: Readonly<Record<DiscoveryStage, number>> = { static: 0, passive: 1, active: 2, crawl: 3 }

function cmp(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0
}

function mergeGraphPatches(patches: readonly ProgramGraphPatch[]): ProgramGraphPatch | null {
  if (patches.length === 0) return null
  const union = <T>(lists: ReadonlyArray<readonly T[]>, keyOf: (item: T) => string): T[] => {
    const out = new Map<string, T>()
    for (const list of lists) for (const item of list) if (!out.has(keyOf(item))) out.set(keyOf(item), item)
    return [...out.values()]
  }
  return {
    routes: union(patches.map(p => p.routes), r => r.id),
    nodes: union(patches.map(p => p.nodes), n => n.id),
    edges: union(patches.map(p => p.edges), e => `${e.fromId}>${e.toId}@${e.file}:${e.line}:${e.kind ?? ''}`),
    warnings: [...new Set(patches.flatMap(p => p.warnings))],
  }
}

/**
 * Merge provider deltas deterministically: endpoints dedupe on `(origin, METHOD, routeTemplate)`
 * (first observation wins, later ones only fill missing optional fields), params dedupe on
 * `(origin, METHOD, routeTemplate, location, name)` keeping the highest confidence, schemas and
 * origins are unioned, graph patches merge by node/route id (edges by endpoints + location), and truncation telemetry is concatenated.
 */
export function mergeSurfaceDeltas(deltas: readonly SurfaceDelta[]): SurfaceDelta {
  const endpoints = new Map<string, EndpointObservation>()
  const params = new Map<string, DiscoveredParamCandidate>()
  const schemas = new Map<string, ApiSchemaRef>()
  const origins = new Set<string>()
  const truncations: Phase0TruncationRecord[] = []
  for (const delta of deltas) {
    for (const ep of delta.endpoints) {
      const key = `${ep.origin} ${ep.method.toUpperCase()} ${ep.routeTemplate}`
      const prior = endpoints.get(key)
      endpoints.set(key, prior
        ? {
            ...prior,
            ...(prior.status === undefined && ep.status !== undefined ? { status: ep.status } : {}),
            ...(prior.contentType === undefined && ep.contentType !== undefined ? { contentType: ep.contentType } : {}),
            ...(prior.soft404 === undefined && ep.soft404 !== undefined ? { soft404: ep.soft404 } : {}),
            ...(prior.code === undefined && ep.code !== undefined ? { code: ep.code } : {}),
          }
        : ep)
    }
    for (const p of delta.params) {
      const key = `${p.origin} ${p.method.toUpperCase()} ${p.routeTemplate} ${p.location}:${p.name}`
      const prior = params.get(key)
      if (!prior || p.confidence > prior.confidence) params.set(key, p)
    }
    for (const s of delta.schemas) {
      const key = `${s.kind} ${s.origin} ${s.path ?? ''} ${s.artifactId ?? ''}`
      if (!schemas.has(key)) schemas.set(key, s)
    }
    for (const raw of delta.origins) {
      const origin = canonicalHttpOrigin(raw)
      if (origin) origins.add(origin)
    }
    truncations.push(...delta.truncations)
  }
  const sortedValues = <T>(map: ReadonlyMap<string, T>): T[] => [...map.entries()].sort((a, b) => cmp(a[0], b[0])).map(([, v]) => v)
  return {
    providerId: [...new Set(deltas.map(d => d.providerId))].join('+'),
    endpoints: sortedValues(endpoints),
    params: sortedValues(params),
    schemas: sortedValues(schemas),
    origins: [...origins].sort(cmp),
    graphPatch: mergeGraphPatches(deltas.map(d => d.graphPatch).filter((p): p is ProgramGraphPatch => p !== null)),
    truncations,
  }
}

function missingRequirements(provider: DiscoveryProvider, target: DiscoveryTarget, env: DiscoveryEnv): DiscoveryRequirement[] {
  return provider.requires.filter(req => {
    if (req === 'repo') return target.repoSnapshotId === undefined && env.graph.graph.filesScanned === 0 && env.graph.graph.routes.length === 0
    if (req === 'browser') return env.browser === undefined
    return (target.personaIds?.length ?? 0) === 0
  })
}

export interface DiscoveryProviderRun {
  readonly delta: SurfaceDelta
  readonly ran: readonly string[]
  readonly skipped: ReadonlyArray<{ readonly providerId: string; readonly missing: readonly DiscoveryRequirement[] }>
  /** Providers that threw (non-abort); the error is reported, never swallowed. */
  readonly failed: ReadonlyArray<{ readonly providerId: string; readonly error: string }>
}

/** Run every eligible provider in stage order (sequential, abort-aware) and merge their deltas. */
export async function runDiscoveryProviders(
  target: DiscoveryTarget,
  env: DiscoveryEnv,
  providers: readonly DiscoveryProvider[] = DISCOVERY_PROVIDERS,
): Promise<DiscoveryProviderRun> {
  const ordered = [...providers].sort((a, b) => STAGE_ORDER[a.stage] - STAGE_ORDER[b.stage] || cmp(a.id, b.id))
  const deltas: SurfaceDelta[] = []
  const ran: string[] = []
  const skipped: Array<{ providerId: string; missing: DiscoveryRequirement[] }> = []
  const failed: Array<{ providerId: string; error: string }> = []
  for (const provider of ordered) {
    if (env.signal.aborted) throw env.signal.reason ?? new DOMException('discovery aborted', 'AbortError')
    const missing = missingRequirements(provider, target, env)
    if (missing.length > 0) {
      skipped.push({ providerId: provider.id, missing })
      continue
    }
    try {
      deltas.push(await provider.discover(target, env))
      ran.push(provider.id)
    } catch (err) {
      if (env.signal.aborted) throw err
      failed.push({ providerId: provider.id, error: err instanceof Error ? `${err.name}: ${err.message}`.slice(0, 240) : 'non-Error throw' })
    }
  }
  return { delta: mergeSurfaceDeltas(deltas), ran, skipped, failed }
}

export interface Phase0DiscoverySpiInput {
  readonly runId: string
  readonly origins: readonly string[]
  readonly broker: RequestBroker
  readonly grant: Grant
  readonly signal: AbortSignal
  /** Remaining Phase-0 request budget handed to provider HTTP (finite, >= 0). */
  readonly maxRequests: number
  readonly graph?: ProgramGraph | null
  readonly browser?: BrowserHandle | null
  readonly personas?: readonly string[]
  readonly assignmentId?: string
  readonly requestTimeoutMs?: number
  /** Repository root + in-memory sources for the route IR (`code-routes`, only when `KOVO_ROUTE_IR_V2=1`). */
  readonly repoRoot?: string
  readonly sourceFiles?: ReadonlyMap<string, string>
}

/** Bounded, value-free summary of the Phase-0 discovery SPI pass. */
export interface Phase0DiscoverySpiSummary {
  readonly providers: Omit<DiscoveryProviderRun, 'delta'>
  readonly surface: { readonly endpoints: number; readonly params: number; readonly schemas: number; readonly origins: number }
  readonly hypotheses: { readonly total: number; readonly byProbeClass: Readonly<Record<string, number>> }
  readonly truncations: readonly Phase0TruncationRecord[]
}

/** Phase-0 entry: build the run's `DiscoveryEnv`, run `DISCOVERY_PROVIDERS`, plan `DETECTORS`. */
export async function runPhase0DiscoverySpi(input: Phase0DiscoverySpiInput): Promise<Phase0DiscoverySpiSummary> {
  const origins = [...new Set(input.origins.map(canonicalHttpOrigin).filter((o): o is string => o !== null))]
  const env = createDiscoveryEnv({
    broker: input.broker,
    grant: input.grant,
    origins,
    maxRequests: Math.max(0, Math.floor(input.maxRequests)),
    signal: input.signal,
    runId: input.runId,
    ...(input.graph ? { graph: input.graph } : {}),
    ...(input.browser ? { browser: input.browser } : {}),
    ...(input.assignmentId ? { assignmentId: input.assignmentId } : {}),
    ...(input.requestTimeoutMs !== undefined ? { requestTimeoutMs: input.requestTimeoutMs } : {}),
  })
  const target: DiscoveryTarget = {
    runId: input.runId,
    origins,
    ...(input.personas?.length ? { personaIds: input.personas } : {}),
  }
  const registered = [...DISCOVERY_PROVIDERS, ...codeRoutesProviders({ ...(input.repoRoot ? { root: input.repoRoot } : {}), ...(input.sourceFiles ? { files: input.sourceFiles } : {}) })]
  const { delta, ...providers } = await runDiscoveryProviders(target, env, registered)
  const plan = planDetectorHypotheses(env.graph, delta)
  return {
    providers,
    surface: { endpoints: delta.endpoints.length, params: delta.params.length, schemas: delta.schemas.length, origins: delta.origins.length },
    hypotheses: { total: plan.hypotheses.length, byProbeClass: { ...plan.byProbeClass } },
    truncations: [...delta.truncations, ...plan.truncations],
  }
}
