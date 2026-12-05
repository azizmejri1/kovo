/**
 * `DISCOVERY_PROVIDERS` registry + `SurfaceDelta` merge + the Phase-0 SPI pass (W2-B).
 *
 * Phase-0 (`phase0-recon.ts`) builds one `DiscoveryEnv` per run through `createDiscoveryEnv`
 * (broker-backed `ScopedHttpClient`, leased run browser, `GraphView` over the extracted program
 * graph), runs every registered provider whose requirements are met in stage order, merges their
 * deltas, and plans detector hypotheses over the merged surface. The registered providers issue no
 * network traffic. `finalizePhase0DiscoverySurface` is the Phase-0 tail that runs BEFORE
 * `updateRunPhase0Completed`: it folds the run's `OperationLedger` (WireTap-observed / policy-denied
 * operations, keyed by true origin) and the merged SPI delta (`code-routes` RouteGuardIR records) into
 * `endpoints` / `endpoint_params`, so every downstream consumer (Option7, MatrixSweep) sees them.
 */
import type { EndpointSource, ParamLocation } from '../../../domain.ts'
import { operationLedgerForRun } from '../../boundary/ledger/operation-ledger.ts'
import type { Grant, RequestBroker } from '../../boundary/transport/broker.ts'
import type { BrowserHandle } from '../../boundary/browser/port.ts'
import type { OperationLedgerRow } from '../../core/discovery/operation-ledger-types.ts'
import { normalizeRouteTemplate } from '../../core/url/route-template.ts'
import type { Store } from '../../store.ts'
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
import { codeRoutesProviders, repoRelativeCodeLocation } from './code-routes.ts'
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
  /** Repository root + in-memory sources for the route IR (`code-routes`, only when `KOVO_ROUTE_IR_V2` is on); either satisfies `repo`. */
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

/** Phase-0 entry: build the run's `DiscoveryEnv`, run `DISCOVERY_PROVIDERS`, plan `DETECTORS`; returns the merged `delta` too. */
export async function runPhase0DiscoverySpi(input: Phase0DiscoverySpiInput): Promise<Phase0DiscoverySpiSummary & { readonly delta: SurfaceDelta }> {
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
    // An attached repository source (in-memory snapshot or repo root) satisfies `repo` even when the program graph is empty.
    ...((input.sourceFiles?.size ?? 0) > 0 || input.repoRoot ? { repoSnapshotId: `${input.runId}:static-workspace` } : {}),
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
    delta,
  }
}

/** Phase-0 classifiers injected by the caller (risk score + CSRF / object-id / usefulness param predicates). */
export interface Phase0SurfaceClassifier {
  readonly riskOf: (method: string, pathTemplate: string) => number
  readonly isCsrf: (name: string) => boolean
  readonly isObjectId: (name: string) => boolean
  readonly isUseful: (name: string, location: ParamLocation) => boolean
}

type Phase0SurfaceStore = Pick<Store, 'upsertEndpoint' | 'upsertEndpointParam' | 'event'>

export interface Phase0SurfaceFinalizeInput extends Phase0DiscoverySpiInput {
  readonly storage: Phase0SurfaceStore
  readonly scopeRevision?: number
  /** Mounted repos (`owner/repo`) used to make `codeLocation.file` repo-relative. */
  readonly mountedRepos?: readonly string[]
  readonly classify: Phase0SurfaceClassifier
}

/** Value-free counts of what the Phase-0 tail folded into `endpoints` / `endpoint_params`. */
export interface Phase0SurfacePersisted {
  readonly ledger: { readonly rows: number; readonly endpoints: number; readonly params: number; readonly truncated: boolean }
  readonly spi: { readonly endpoints: number; readonly params: number }
}

/** Providers whose surface Phase-0 already persists losslessly elsewhere (`program-graph` == the `repo_ast` route path). */
const SPI_PERSISTED_ELSEWHERE: ReadonlySet<string> = new Set(['program-graph'])
const LEDGER_FOLD_DISPOSITIONS: ReadonlySet<OperationLedgerRow['disposition']> = new Set(['sent', 'denied_policy'])

function ledgerParamLocation(row: OperationLedgerRow, slot: OperationLedgerRow['bodyShape'][number]): ParamLocation | null {
  if (slot.location === 'query') return 'query'
  if (slot.location !== 'body') return null // path slots are positional (`path[2]`; the template already carries `:id`); headers are names only
  const ct = row.contentType ?? ''
  return ct.includes('xml') ? 'xml' : ct.startsWith('multipart/') || ct === 'application/x-www-form-urlencoded' ? 'form' : 'json'
}

function upsertSurfaceParam(input: Phase0SurfaceFinalizeInput, endpointId: string, name: string, location: ParamLocation, source: string): boolean {
  if (!name || !input.classify.isUseful(name, location)) return false
  input.storage.upsertEndpointParam({ runId: input.runId, endpointId, name, location, isCsrf: input.classify.isCsrf(name), isObjectId: input.classify.isObjectId(name), source })
  return true
}

function upsertSurfaceEndpoint(input: Phase0SurfaceFinalizeInput, origin: string, method: string, rawTemplate: string, source: EndpointSource, code?: { readonly file: string; readonly line: number }): string | null {
  const pathTemplate = normalizeRouteTemplate(rawTemplate)
  if (!input.grant.canRead(origin) || !pathTemplate.startsWith('/')) return null
  const codeLocation = code ? { ...repoRelativeCodeLocation(code.file, input.mountedRepos ?? []), startLine: Math.max(1, code.line), endLine: Math.max(1, code.line) + 3 } : null
  const upper = method.toUpperCase()
  return input.storage.upsertEndpoint({ runId: input.runId, scopeRevision: input.scopeRevision, origin, method: upper, pathTemplate, source, riskScore: input.classify.riskOf(upper, pathTemplate), ...(codeLocation ? { codeLocation } : {}) }).id
}

/**
 * Fold the run's `OperationLedger` snapshot (WireTap-observed `sent` + `denied_policy` rows; zero raw values) into
 * `endpoints` / `endpoint_params` keyed by each row's TRUE origin. Only REST rows contribute argument slots
 * (GraphQL / tRPC / RPC args are operation variables, never top-level params). Bounded by the ledger's byte budget.
 */
export function foldOperationLedgerIntoSurface(input: Phase0SurfaceFinalizeInput): Phase0SurfacePersisted['ledger'] {
  const snapshot = operationLedgerForRun(input.runId).snapshot()
  const endpointIds = new Map<string, string | null>()
  let endpoints = 0, params = 0
  for (const row of snapshot.rows) {
    if (!LEDGER_FOLD_DISPOSITIONS.has(row.disposition)) continue
    const key = `${row.origin} ${row.method} ${row.routeTemplate}`
    if (!endpointIds.has(key)) {
      const id = upsertSurfaceEndpoint(input, row.origin, row.method, row.routeTemplate, 'spa_crawl')
      endpointIds.set(key, id)
      if (id) endpoints += 1
    }
    const endpointId = endpointIds.get(key)
    if (!endpointId || row.transport !== 'rest') continue
    for (const slot of row.bodyShape) {
      const location = ledgerParamLocation(row, slot)
      if (location && upsertSurfaceParam(input, endpointId, slot.name, location, 'operation_ledger')) params += 1
    }
  }
  return { rows: snapshot.rows.length, endpoints, params, truncated: snapshot.truncation !== null }
}

/** Upsert the merged SPI delta (minus providers already persisted elsewhere) into `endpoints` / `endpoint_params`. */
function persistSurfaceDelta(input: Phase0SurfaceFinalizeInput, delta: SurfaceDelta): Phase0SurfacePersisted['spi'] {
  const endpointIds = new Map<string, string>()
  for (const ep of delta.endpoints) {
    if (SPI_PERSISTED_ELSEWHERE.has(ep.source)) continue
    const id = upsertSurfaceEndpoint(input, ep.origin, ep.method, ep.routeTemplate, ep.code ? 'repo_ast' : 'surface_probe', ep.code)
    if (id) endpointIds.set(`${ep.origin} ${ep.method.toUpperCase()} ${normalizeRouteTemplate(ep.routeTemplate)}`, id)
  }
  let params = 0
  for (const p of delta.params) {
    const endpointId = SPI_PERSISTED_ELSEWHERE.has(p.source) ? undefined : endpointIds.get(`${p.origin} ${p.method.toUpperCase()} ${normalizeRouteTemplate(p.routeTemplate)}`)
    if (endpointId && upsertSurfaceParam(input, endpointId, p.name, p.location, p.source)) params += 1
  }
  return { endpoints: endpointIds.size, params }
}

/** Value-free `phase0.surface_fold` truncation telemetry: one row per (provider, budget, reason), so the row count is bounded by the registered providers' budgets (never an ad-hoc cap). */
export interface Phase0SurfaceTruncationSummary {
  /** Raw truncation records (RouteGuardIR origin-attribution drops, extraction ceilings, detector budgets). */
  readonly truncationCount: number
  readonly truncations: ReadonlyArray<Phase0TruncationRecord & { readonly records: number }>
}

export function summarizeSurfaceTruncations(truncations: readonly Phase0TruncationRecord[]): Phase0SurfaceTruncationSummary {
  const groups = new Map<string, Phase0TruncationRecord & { readonly records: number }>()
  for (const t of truncations) {
    const key = JSON.stringify([t.providerId, t.budget, t.reason ?? null]), prev = groups.get(key)
    groups.set(key, prev
      ? { ...prev, limit: Math.max(prev.limit, t.limit), dropped: prev.dropped + t.dropped, records: prev.records + 1 }
      : { providerId: t.providerId, budget: t.budget, limit: t.limit, dropped: t.dropped, ...(t.reason ? { reason: t.reason } : {}), records: 1 })
  }
  return { truncationCount: truncations.length, truncations: [...groups.values()] }
}

/**
 * Phase-0 tail (call BEFORE `updateRunPhase0Completed`): fold the operation ledger, run the discovery SPI, and persist
 * its surface so RouteGuardIR / ledger operations are in `endpoints` when Phase-0 is marked complete.
 */
export async function finalizePhase0DiscoverySurface(input: Phase0SurfaceFinalizeInput): Promise<Phase0DiscoverySpiSummary & { readonly persisted: Phase0SurfacePersisted }> {
  const ledger = foldOperationLedgerIntoSurface(input)
  const { delta, ...summary } = await runPhase0DiscoverySpi(input)
  const persisted: Phase0SurfacePersisted = { ledger, spi: persistSurfaceDelta(input, delta) }
  input.storage.event(input.runId, 'phase0.surface_fold', 'Phase-0 folded operation-ledger + discovery SPI surface into endpoints.', { ...persisted, ...summarizeSurfaceTruncations(summary.truncations) })
  return { ...summary, persisted }
}
