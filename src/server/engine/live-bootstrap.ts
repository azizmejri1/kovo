/**
 * C17 Live Bootstrap Helpers — Phase-0 route/catalog/SDL merging, principal scope projection,
 * and shared `LiveRunGraph` / `LiveRunSession` contracts (split from `live-adapters.ts` to keep every module <= 500L).
 */
import type { HttpMethod } from '../../domain.ts'
import type { PersonaAuthManager } from '../boundary/auth/persona-auth.ts'
import type { ResolvedPersona } from '../boundary/custody/vault.ts'
import type { Grant, RequestBroker } from '../boundary/transport/broker.ts'
import type { CanaryBroker } from '../boundary/transport/canary-broker.ts'
import type { CredentialProvenanceStore } from '../core/auth/credential-provenance.ts'
import type { RunGraph } from '../core/ports/run-graph.ts'
import type {
  DataAccessObligation,
  GraphqlSdlOperation,
} from '../discovery/audit/data-access-obligations.ts'
import type { MissingRoleGuardLead } from '../discovery/audit/policy-model-extractor.ts'
import { normalizeAuthScheme } from '../boundary/transport/route-binding.ts'
import { classifyPersonaMetadata } from '../persona-privilege.ts'
import type { NamedSecret } from '../redact.ts'
import type { ResolvedModelProfile } from '../runtime/llm/model-settings.ts'
import type { WorkerBackend } from '../runtime/sandbox/worker-backend.ts'
import type { Assignment, Run, Store } from '../store.ts'
import type { RecordedRequestExchange } from '../trace-proof-compiler.ts'
import type { recordWireExchange } from '../verify/exchange-recorder.ts'
import type { createFindingSink, FindingSink } from '../verify/finding-sink.ts'
import type { IntraTenantRolePremise } from '../verify/inline/live-tenancy-verifier.ts'
import type { TenantCustodyLease } from '../verify/inline/tenant-custody-lease.ts'
import type { ReviewLeadEscrow } from '../verify/leads/lead-escrow.ts'
import type { AssetFrontierStoreOptions, CrownJewelAsset } from './engine-types.ts'
import type { RunCanaryRegistry } from './entity-factory.ts'
import type { HostTimeoutBreaker } from './host-timeout-breaker.ts'
import {
  v9PersonaOriginScope,
  type V9CoverageLedger,
  type V9CoverageRecorder,
  type V9PriorQuarantine,
} from './live-seam-helpers.ts'
import type { V9TurnTimeoutOverrides } from './live-turn-driver.ts'
import { resolveMatrixSweepActors } from './matrix-sweep-confirm.ts'
import type { ArmScopedPrincipalPolicy } from './option7-coordinator.ts'
import type { PersonaObjectLedger } from './persona-object-ledger.ts'
import type { RuntimeServerAction } from './probing-helpers.ts'
import { armOnlyPrincipalIdsOf } from './prompt-views.ts'
import type { GridPersonaPrincipal, GridPrincipal, GridRoute } from './proxy-grid.ts'
import type { WireTemplateCatalog } from './wire-template-catalog.ts'

export type V9TerminationReason = 'completed' | 'budget_exhausted' | 'timed_out' | 'aborted'

export interface V9LiveMetrics {
  probesSent: number
  costUsd: number
  tokens: number
  confirmedPersisted: number
  startedAt: number
  terminationReason: V9TerminationReason
}

export interface LiveRunConfig {
  readonly maxDurationMs: number
  readonly turnTimeouts: V9TurnTimeoutOverrides
  readonly browserDiscovery: boolean
}
export interface RunFindingSinkSlot {
  bind(deps: Omit<Parameters<typeof createFindingSink>[0], 'storage' | 'run'>): FindingSink
  readonly bound: FindingSink | null
}
export interface RunExchangeRecorder {
  record(input: Omit<Parameters<typeof recordWireExchange>[1], 'run'>): { readonly id: string }
}
export type LiveRunGraph = RunGraph<{
  readonly config: LiveRunConfig
  readonly storage: Store
  readonly broker: RequestBroker
  readonly personaAuth: PersonaAuthManager
  readonly canaryBroker: CanaryBroker
  readonly backend: WorkerBackend | null
  readonly profiles: readonly ResolvedModelProfile[]
  readonly run: Run
  readonly assignment: Assignment
  readonly quarantine: V9PriorQuarantine
  readonly coverageRecorder: V9CoverageRecorder
  readonly canaryRegistry: RunCanaryRegistry
  readonly credentialProvenance: CredentialProvenanceStore
  readonly originBudgetBreaker: HostTimeoutBreaker
  readonly personaLedger: PersonaObjectLedger
  readonly frontierStore: AssetFrontierStoreOptions
  readonly findingSink: RunFindingSinkSlot
  readonly exchangeRecorder: RunExchangeRecorder
  readonly tenantCustodyLease: TenantCustodyLease
}>
export interface LiveRunSessionClose {
  readonly workerStatus: 'complete' | 'failed'
  readonly workerOutcome: string
  readonly turnsUsed: number
  readonly partialReport: boolean
  readonly runStatus: 'complete' | 'failed' | 'budget_paused' | null
  readonly threatModel: {
    readonly assets: readonly CrownJewelAsset[]
    readonly confirmedOrigins: ReadonlySet<string>
  } | null
  readonly sweep: {
    readonly exchanges: readonly RecordedRequestExchange[]
    readonly completed: boolean
    readonly terminationReason: string
  } | null
}
export interface LiveRunSession {
  readonly graph: LiveRunGraph
  readonly run: Run
  readonly assignment: Assignment
  readonly metrics: V9LiveMetrics
  readonly deadlineMs: number
  readonly maxDurationMs: number
  readonly personas: ReadonlyMap<string, ResolvedPersona>
  readonly principals: GridPrincipal[]
  readonly scopePolicy: ArmScopedPrincipalPolicy
  readonly secrets: NamedSecret[]
  readonly grant: Grant
  readonly personaLedger: PersonaObjectLedger
  readonly wireCatalog: WireTemplateCatalog
  readonly coverage: V9CoverageLedger
  readonly findingSink: FindingSink
  readonly approvedOrigins: readonly string[]
  readonly approvedCandidateOrigins: readonly string[]
  readonly primaryOrigin: string
  readonly edgeProtectedOrigins: readonly string[]
  readonly routes: GridRoute[]
  readonly repoDir: string | null
  readonly runtimeServerActions: readonly RuntimeServerAction[]
  readonly obligations: readonly DataAccessObligation[]
  readonly sdlOperations: readonly GraphqlSdlOperation[]
  readonly policyLeads: readonly MissingRoleGuardLead[]
  readonly hostRolePremises: readonly IntraTenantRolePremise[]
  readonly reviewLeadEscrow: ReviewLeadEscrow // C19 W1: silent lead escrow
  close(input: LiveRunSessionClose): void
}

export interface Phase0RuntimeOpenApiOp {
  readonly method: string
  readonly path: string
  readonly serviceOrigin?: string
  readonly operationId?: string
}
export interface Phase0RuntimeApiDep {
  readonly producer: string
  readonly consumer: string
  readonly resourceKey: string
  readonly producerOrigin?: string
  readonly consumerOrigin?: string
}
export interface Phase0RuntimeCatalogs {
  readonly sdlOperations: readonly GraphqlSdlOperation[]
  readonly openApiOperations: readonly Phase0RuntimeOpenApiOp[]
  readonly apiDependencies: readonly Phase0RuntimeApiDep[]
  readonly graphqlEndpoints: ReadonlyArray<{ readonly origin: string; readonly endpoint: string }>
  /** API calls the Phase-0 SPA crawl observed per page (`runtime_spa_routes` facts), as live route candidates. */
  readonly spaApiCalls?: ReadonlyArray<{
    readonly origin: string
    readonly method: string
    readonly path: string
  }>
}

/** Bootstrap route carrying the persisted Phase-0 static metadata (a structural `GridRoute` superset). */
export type V9BootstrapRoute = GridRoute & {
  readonly ownershipGuard?: string
  readonly sinkKinds?: readonly string[]
  readonly codeLocation?: { readonly file: string; readonly line: number }
}

const VALID_METHODS: ReadonlySet<string> = new Set([
  'GET',
  'HEAD',
  'OPTIONS',
  'POST',
  'PUT',
  'PATCH',
  'DELETE',
])
const MUTATION_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])
const GQL_KIND_TO_SDL_TYPE: Readonly<Record<string, GraphqlSdlOperation['type']>> = {
  query: 'Query',
  mutation: 'Mutation',
  subscription: 'Subscription',
}
const V9_ROUTE_PAGE = 500
const MAX_V9_BOOTSTRAP_ENDPOINTS = 5000

const strTrim = (v: unknown): string => (typeof v === 'string' ? v.trim() : '')
export const tryJson = (raw?: string): unknown => {
  const t = raw?.trim()
  if (!t || (t[0] !== '{' && t[0] !== '[')) return undefined
  try {
    return JSON.parse(t)
  } catch {
    return undefined
  }
}

export const effectiveV9DurationMs = (run: Run, fallbackMaxMs: number): number => {
  const cap = Number((run as { maxDurationMs?: number }).maxDurationMs)
  return Number.isFinite(cap) && cap > 0
    ? cap
    : Number.isFinite(fallbackMaxMs) && fallbackMaxMs > 0
      ? fallbackMaxMs
      : 30 * 60_000
}
export const computeV9MaxTurnsPerBranch = (
  run: Pick<Run, 'workerMaxTurns'>,
): number | undefined => {
  const raw = Number(
    (run as { config?: { workerMaxTurns?: number } }).config?.workerMaxTurns ?? run.workerMaxTurns,
  )
  return Number.isFinite(raw) && raw > 0 ? Math.floor(raw) : undefined
}
export const computeV9DeadlineMs = (startedAt: number, maxDurationMs: number): number => {
  const effective =
    Number.isFinite(maxDurationMs) && maxDurationMs > 0 ? maxDurationMs : 30 * 60_000
  return startedAt + (effective >= 30_000 ? Math.max(10_000, effective - 15_000) : effective)
}

function extractOpenApiSpecRoutes(
  storage: Store,
  run: Run,
  approvedOrigins: readonly string[],
): GridRoute[] {
  const out: GridRoute[] = []
  let specs: ReturnType<Store['listProjectSpecsFull']> = []
  try {
    specs = storage.listProjectSpecsFull(run.projectId)
  } catch {
    return out
  }
  for (const spec of specs) {
    const parsed = tryJson(spec.content)
    const paths =
      parsed && typeof parsed === 'object' && !Array.isArray(parsed)
        ? (parsed as { paths?: unknown }).paths
        : null
    const origin = (
      spec.origin && approvedOrigins.includes(spec.origin) ? spec.origin : approvedOrigins[0]
    )?.toLowerCase()
    if (!origin || !paths || typeof paths !== 'object' || Array.isArray(paths)) continue
    for (const [pathTemplate, ops] of Object.entries(paths as Record<string, unknown>)) {
      if (!pathTemplate.startsWith('/') || !ops || typeof ops !== 'object' || Array.isArray(ops))
        continue
      for (const verb of Object.keys(ops as Record<string, unknown>)) {
        const method = verb.toUpperCase()
        if (VALID_METHODS.has(method)) {
          out.push({
            routeKey: `${origin} ${method} ${pathTemplate}`,
            origin,
            method,
            pathTemplate,
            authSchemes: [],
            isMutation: MUTATION_METHODS.has(method),
            isAuthInfra: false,
            authoritative: true,
          })
        }
      }
    }
  }
  return out
}

export function mergeGraphqlSdlOperations(
  primary: readonly GraphqlSdlOperation[],
  secondary: readonly GraphqlSdlOperation[],
): GraphqlSdlOperation[] {
  const out: GraphqlSdlOperation[] = [],
    seen = new Set<string>()
  for (const op of [...primary, ...secondary]) {
    const field = op.field.trim(),
      key = `${op.type}:${field}`
    if (!field || seen.has(key)) continue
    seen.add(key)
    out.push(field === op.field ? op : { ...op, field })
  }
  return out
}

export function loadPhase0RuntimeCatalogsFromStorage(
  storage: {
    listFacts?: (
      runId: string,
      filter?: { includeTainted?: boolean; kind?: string; limit?: number },
    ) => ReadonlyArray<{
      id: string
      kind: string
      origin?: string | null
      data?: Record<string, unknown> | null
      tainted?: boolean
    }>
  },
  runId: string,
): Phase0RuntimeCatalogs {
  const sdlOperations: GraphqlSdlOperation[] = [],
    openApiOperations: Phase0RuntimeOpenApiOp[] = []
  const apiDependencies: Phase0RuntimeApiDep[] = [],
    graphqlEndpoints: Array<{ readonly origin: string; readonly endpoint: string }> = []
  const spaApiCalls: Array<{
    readonly origin: string
    readonly method: string
    readonly path: string
  }> = []
  const seenSdl = new Set<string>(),
    seenEp = new Set<string>(),
    seenOa = new Set<string>(),
    seenDep = new Set<string>(),
    seenSpa = new Set<string>()
  try {
    for (const fact of storage.listFacts?.(runId, {
      includeTainted: false,
      kind: 'note',
      limit: 500,
    }) ?? []) {
      const data = !fact.tainted && fact.data && typeof fact.data === 'object' ? fact.data : null
      if (!data || typeof data.subkind !== 'string') continue
      const fbOrigin = (strTrim(data.origin) || strTrim(fact.origin)).toLowerCase()
      if (
        data.subkind === 'runtime_graphql_catalog' &&
        data.graphqlCatalog &&
        typeof data.graphqlCatalog === 'object'
      ) {
        const cat = data.graphqlCatalog as Record<string, unknown>
        const ep = strTrim(cat.endpoint).startsWith('/') ? strTrim(cat.endpoint) : '/graphql'
        const origin = (strTrim(cat.serviceOrigin) || fbOrigin).toLowerCase()
        if (origin && !seenEp.has(`${origin}|${ep}`)) {
          seenEp.add(`${origin}|${ep}`)
          graphqlEndpoints.push({ origin, endpoint: ep })
        }
        for (const raw of Array.isArray(cat.fields) ? cat.fields : []) {
          if (!raw || typeof raw !== 'object') continue
          const f = raw as Record<string, unknown>,
            field = strTrim(f.name),
            type = GQL_KIND_TO_SDL_TYPE[strTrim(f.kind).toLowerCase()]
          if (field && type && !seenSdl.has(`${type}:${field}`)) {
            seenSdl.add(`${type}:${field}`)
            sdlOperations.push({ type, field, file: `runtime:${ep}`, line: 0 })
          }
        }
      } else if (
        data.subkind === 'runtime_openapi_catalog' &&
        Array.isArray(data.openApiOperations)
      ) {
        for (const raw of data.openApiOperations) {
          if (!raw || typeof raw !== 'object') continue
          const op = raw as Record<string, unknown>,
            method = strTrim(op.method).toUpperCase(),
            path = strTrim(op.path)
          const serviceOrigin = (strTrim(op.serviceOrigin) || fbOrigin).toLowerCase(),
            operationId = strTrim(op.operationId) || undefined
          if (
            VALID_METHODS.has(method) &&
            path.startsWith('/') &&
            !seenOa.has(`${serviceOrigin}|${method}|${path}`)
          ) {
            seenOa.add(`${serviceOrigin}|${method}|${path}`)
            openApiOperations.push({
              method,
              path,
              ...(serviceOrigin ? { serviceOrigin } : {}),
              ...(operationId ? { operationId } : {}),
            })
          }
        }
      } else if (data.subkind === 'runtime_spa_routes' && Array.isArray(data.spaRoutes)) {
        for (const rawRoute of data.spaRoutes) {
          if (!rawRoute || typeof rawRoute !== 'object') continue
          const route = rawRoute as Record<string, unknown>
          const routeOrigin = strTrim(route.serviceOrigin).toLowerCase() || fbOrigin
          for (const rawCall of Array.isArray(route.apiCalls) ? route.apiCalls : []) {
            if (!rawCall || typeof rawCall !== 'object') continue
            const call = rawCall as Record<string, unknown>,
              method = strTrim(call.method).toUpperCase(),
              path = strTrim(call.path)
            const origin = strTrim(call.serviceOrigin).toLowerCase() || routeOrigin
            const k = `${origin}|${method}|${path}`
            if (origin && VALID_METHODS.has(method) && path.startsWith('/') && !seenSpa.has(k)) {
              seenSpa.add(k)
              spaApiCalls.push({ origin, method, path })
            }
          }
        }
      } else if (
        data.subkind === 'runtime_api_dependencies' &&
        Array.isArray(data.apiDependencies)
      ) {
        for (const raw of data.apiDependencies) {
          if (!raw || typeof raw !== 'object') continue
          const d = raw as Record<string, unknown>,
            producer = strTrim(d.producer),
            consumer = strTrim(d.consumer),
            resourceKey = strTrim(d.resourceKey)
          const producerOrigin = (strTrim(d.producerOrigin) || fbOrigin).toLowerCase(),
            consumerOrigin = (strTrim(d.consumerOrigin) || fbOrigin).toLowerCase()
          const k = `${producerOrigin}|${producer}|${consumerOrigin}|${consumer}|${resourceKey}`
          if (producer && consumer && resourceKey && !seenDep.has(k)) {
            seenDep.add(k)
            apiDependencies.push({
              producer,
              consumer,
              resourceKey,
              ...(producerOrigin ? { producerOrigin } : {}),
              ...(consumerOrigin ? { consumerOrigin } : {}),
            })
          }
        }
      }
    }
  } catch {
    /* additive */
  }
  return { sdlOperations, openApiOperations, apiDependencies, graphqlEndpoints, spaApiCalls }
}

export function mergePhase0CatalogRoutes(
  baseRoutes: readonly GridRoute[],
  catalogs: Phase0RuntimeCatalogs,
  approvedOrigins: readonly string[],
): GridRoute[] {
  const approvedSet = new Set(approvedOrigins.map(o => o.trim().toLowerCase()).filter(Boolean))
  const seen = new Set(baseRoutes.map(r => r.routeKey)),
    out: GridRoute[] = [...baseRoutes]
  const addOp = (originRaw: string | undefined, methodRaw: string, pathRaw: string): void => {
    const origin = originRaw?.trim().toLowerCase() ?? '',
      method = methodRaw.trim().toUpperCase(),
      pathTemplate = pathRaw.trim()
    const routeKey = `${origin} ${method} ${pathTemplate}`
    if (
      !origin ||
      !approvedSet.has(origin) ||
      !VALID_METHODS.has(method) ||
      !pathTemplate.startsWith('/') ||
      seen.has(routeKey)
    )
      return
    seen.add(routeKey)
    out.push({
      routeKey,
      origin,
      method,
      pathTemplate,
      authSchemes: [],
      isMutation: MUTATION_METHODS.has(method),
      isAuthInfra: false,
      authoritative: true,
    })
  }
  for (const ep of catalogs.graphqlEndpoints) addOp(ep.origin, 'POST', ep.endpoint)
  for (const op of catalogs.openApiOperations) addOp(op.serviceOrigin, op.method, op.path)
  for (const call of catalogs.spaApiCalls ?? []) addOp(call.origin, call.method, call.path)
  for (const dep of catalogs.apiDependencies) {
    for (const [spec, origin] of [
      [dep.producer, dep.producerOrigin],
      [dep.consumer, dep.consumerOrigin],
    ] as const) {
      const m = /^([A-Za-z]+)\s+(\/\S*)$/.exec(spec)
      if (m) addOp(origin, m[1]!, m[2]!)
    }
  }
  return out
}

/** Persisted endpoint row -> bootstrap route: Phase-0 auth requirement, ownership guard, sinks, and code location. */
function endpointRouteMetadata(ep: {
  readonly authRequirement: string | null
  readonly ownershipGuard: string | null
  readonly sinkKinds: readonly string[] | null
  readonly codeLocation: { readonly file: string; readonly startLine: number } | null
}): Pick<V9BootstrapRoute, 'authSchemes' | 'ownershipGuard' | 'sinkKinds' | 'codeLocation'> {
  const authSchemes = normalizeAuthScheme(ep.authRequirement)?.split('|') ?? []
  const ownershipGuard = ep.ownershipGuard?.trim()
  const sinkKinds = (Array.isArray(ep.sinkKinds) ? ep.sinkKinds : []).filter(
    (k): k is string => typeof k === 'string' && k.trim().length > 0,
  )
  const loc = ep.codeLocation
  const codeLocation =
    loc && typeof loc.file === 'string' && loc.file.trim() && Number.isFinite(loc.startLine)
      ? { file: loc.file, line: loc.startLine }
      : undefined
  return {
    authSchemes,
    ...(ownershipGuard ? { ownershipGuard } : {}),
    ...(sinkKinds.length > 0 ? { sinkKinds } : {}),
    ...(codeLocation ? { codeLocation } : {}),
  }
}

export function bootstrapV9Routes(storage: Store, run: Run): V9BootstrapRoute[] {
  const approvedOrigins = run.candidates.filter(c => run.approved.includes(c.id)).map(c => c.origin)
  const seen = new Set<string>(),
    routes: V9BootstrapRoute[] = []
  const add = (r: V9BootstrapRoute): void => {
    if (!seen.has(r.routeKey)) {
      seen.add(r.routeKey)
      routes.push(r)
    }
  }
  for (
    let offset = 0, page = storage.listEndpoints(run.id, { limit: V9_ROUTE_PAGE, offset });
    page.length > 0 && offset < MAX_V9_BOOTSTRAP_ENDPOINTS;
    offset += V9_ROUTE_PAGE,
      page =
        page.length < V9_ROUTE_PAGE
          ? []
          : storage.listEndpoints(run.id, { limit: V9_ROUTE_PAGE, offset })
  ) {
    for (const ep of page) {
      const origin = ep.origin.toLowerCase(),
        method = ep.method.toUpperCase()
      add({
        routeKey: `${origin} ${method} ${ep.pathTemplate}`,
        origin,
        method,
        pathTemplate: ep.pathTemplate,
        ...endpointRouteMetadata(ep),
        isMutation: MUTATION_METHODS.has(method),
        isAuthInfra: false,
        authoritative: true,
        ...(ep.pathTemplate.includes('#') ? { operationKey: `${method} ${ep.pathTemplate}` } : {}),
      })
    }
  }
  for (const r of extractOpenApiSpecRoutes(storage, run, approvedOrigins)) add(r)
  const covered = new Set(routes.map(r => r.origin))
  for (const rawOrigin of approvedOrigins) {
    const origin = rawOrigin.toLowerCase()
    if (!covered.has(origin))
      add({
        routeKey: `${origin} GET /`,
        origin,
        method: 'GET',
        pathTemplate: '/',
        authSchemes: [],
        isMutation: false,
        isAuthInfra: false,
        authoritative: true,
      })
  }
  return routes
}

function mapPrivilegeTier(
  p: ResolvedPersona,
  elevated: boolean,
  multiTenant: boolean,
): GridPrincipal['privilegeTier'] {
  const handle = p.handle.trim().toLowerCase()
  if (handle === 'anon' || handle === 'anonymous') return 'anon'
  if (multiTenant && !elevated) return 'low'
  return p.privilege === 'admin' || p.privilege === 'owner' || elevated ? 'high' : 'low'
}

export function splitV9PrincipalScope(authPrincipals: readonly GridPersonaPrincipal[]): {
  readonly allowedPrincipalIds: string[]
  readonly armOnlyPrincipalIds: string[]
} {
  const named = (t: string | undefined): string => {
    const n = (t ?? '').trim().toLowerCase().replace(/_/g, '-')
    return n === 'unresolved' || n === 'public' ? '' : n
  }
  const victimId = resolveMatrixSweepActors(authPrincipals).victimOwner?.id
  const homeTenant = named(authPrincipals.find(p => p.id === victimId)?.tenantId)
  const isCrossTenant = (p: GridPrincipal): boolean =>
    Boolean(homeTenant && named(p.tenantId) && named(p.tenantId) !== homeTenant)
  const probeIds = authPrincipals
    .filter(
      p =>
        p.authState === 'revoked' ||
        p.multiTenant ||
        p.privilegeTier !== 'high' ||
        isCrossTenant(p),
    )
    .map(p => p.id)
  const allowedPrincipalIds = [
    ...new Set([
      'anon',
      'anonymous',
      ...(probeIds.length > 0 ? probeIds : authPrincipals.map(p => p.id)),
    ]),
  ]
  return {
    allowedPrincipalIds,
    armOnlyPrincipalIds: armOnlyPrincipalIdsOf(authPrincipals, allowedPrincipalIds),
  }
}

export function projectV9Principals(personas: ReadonlyMap<string, ResolvedPersona>): {
  readonly principals: GridPrincipal[]
  readonly scopePolicy: ArmScopedPrincipalPolicy
} {
  const authPrincipals: GridPersonaPrincipal[] = [...personas.values()].map(p => {
    const cls = classifyPersonaMetadata({
      handle: p.handle,
      roleLabel: p.roleLabel,
      privilege: p.privilege,
      tenantRef: p.tenantRef,
    })
    return {
      id: p.handle,
      tenantId: p.tenantRef?.trim() || cls.tenants[0] || 'unresolved',
      role: p.privilege || p.roleLabel?.trim() || (cls.elevated ? 'owner' : 'member'),
      privilegeTier: mapPrivilegeTier(p, cls.elevated, cls.multiTenant),
      authState: cls.revokedStale ? 'revoked' : 'active',
      multiTenant: cls.multiTenant,
      ...v9PersonaOriginScope(p),
    }
  })
  const hasAnon = authPrincipals.some(p => {
    const id = p.id.toLowerCase()
    return id === 'anon' || id === 'anonymous'
  })
  const principals: GridPrincipal[] = hasAnon
    ? authPrincipals
    : [
        {
          id: 'anon',
          tenantId: 'public',
          role: 'unauthenticated',
          privilegeTier: 'anon',
          authState: 'active',
          multiTenant: false,
        },
        ...authPrincipals,
      ]
  const { allowedPrincipalIds, armOnlyPrincipalIds } = splitV9PrincipalScope(authPrincipals)
  return {
    principals,
    scopePolicy: {
      allowedPrincipalIds,
      ...(armOnlyPrincipalIds.length > 0 ? { armOnlyPrincipalIds } : {}),
      policyName: 'v9-live-run-scope',
      stage: 'option7',
    },
  }
}

export const normalizeHttpMethod = (raw?: string): HttpMethod => {
  const u = (raw ?? 'GET').trim().toUpperCase()
  return (VALID_METHODS.has(u) ? u : 'GET') as HttpMethod
}
