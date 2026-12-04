/**
 * V9-A1 Capability-Matrix Prober — zero-LLM deterministic sweep of one freshly minted capability
 * (or an explicitly revoked principal's stale credential) across every authoritative route of a
 * proxy grid, on every origin.
 *
 * Route selection is shape-driven and benchmark-agnostic: authoritative routes only, no 404-only
 * ghosts, no auth/health/infra segments (generic single-segment + segment-pair token sets — never
 * hardcoded multi-segment routes), read routes prioritized ahead of mutations. Deterministic
 * priority: previously-denied routes first (highest boost, extra for anon/low-tier controls),
 * transport-affine auth schemes next, then sibling origins to catch cross-origin token reuse, with
 * routeKey tie-breaking. Proven denials short-circuit through the grid's negative cache; a bounded
 * worker pool (<= 4 in-flight) keeps the wire footprint small, and every executed exchange is
 * recorded back into the grid (which also feeds the negative cache).
 *
 * This module imports ONLY TYPES from `./proxy-grid.ts` / `./negative-knowledge.ts`
 * (`import type`), so `ProxyGrid -> capability-matrix-prober` stays a one-way runtime edge with
 * zero import cycles; `ProxyGridProbeHost` is the minimal structural host contract that
 * `ProxyGrid` satisfies.
 */
import type { GridCapability, GridObservation, GridPrincipal, GridRoute, PrincipalScopePolicy } from './proxy-grid.ts'
import type { NegativeKnowledgeCache } from './negative-knowledge.ts'

export interface BrokerProbeRequest {
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly routeKey: string
  readonly credentialKey: string
  readonly capabilityId?: string
  readonly principalId?: string
  readonly headers: Record<string, string>
  readonly query: Record<string, string>
}

export interface BrokerProbeResponse {
  readonly status: number
  readonly exchangeId: string
  readonly observedAt?: number
  readonly diffFromControl?: GridObservation['diffFromControl']
  readonly crossTenantData?: boolean
  /** Broker advisory that this exchange mutated target state; folded into the `state_mutated` differential. */
  readonly stateChanged?: boolean
  readonly stateMutated?: boolean
}

export type BrokerSendFn = (req: BrokerProbeRequest) => Promise<BrokerProbeResponse>

export interface CapabilityUnlockEvent {
  readonly routeKey: string
  readonly origin: string
  readonly method: string
  readonly pathTemplate: string
  readonly credentialKey: string
  readonly capabilityId?: string
  readonly principalId?: string
  readonly previousStatus: number | null
  readonly previousCredentialKey: string | null
  readonly unlockedStatus: number
  readonly exchangeId: string
  readonly stateEpoch: number
  readonly crossOrigin: boolean
  readonly diffFromControl: NonNullable<GridObservation['diffFromControl']>
}

export interface CapabilityProbeStats {
  readonly candidatesConsidered: number
  readonly probesExecuted: number
  readonly skippedByNegativeCache: number
  readonly skippedAuthInfra: number
  readonly skippedUnauthoritative: number
  readonly unlocksFound: number
}

export type CapabilityProbeTarget =
  | { readonly kind: 'capability'; readonly capability: GridCapability; readonly transportValue?: string }
  | { readonly kind: 'revoked_principal'; readonly principal: GridPrincipal; readonly credentialKey?: string }

export interface CapabilityProbeOptions {
  /** Max in-flight probes, clamped to [1, 4] (default 4). */
  readonly concurrency?: number
  /** Max executed probes, clamped to [1, 12] (default 12). */
  readonly maxProbes?: number
  /** Include mutation routes in the sweep; read routes are always prioritized ahead of them. */
  readonly includeMutations?: boolean
  /** Fail-closed broker-boundary principal allowlist, enforced before any probe is sent. */
  readonly principalScopePolicy?: PrincipalScopePolicy
  /** Final stats snapshot callback (also fires for skipped/empty sweeps). */
  readonly onStats?: (stats: CapabilityProbeStats) => void
}

/** Minimal structural host contract implemented by `ProxyGrid`; keeps this module runtime-cycle-free. */
export interface ProxyGridProbeHost {
  readonly negativeCache: NegativeKnowledgeCache
  getRoutes(): readonly GridRoute[]
  getObservations(routeKey?: string): readonly GridObservation[]
  getPrincipal(id: string): GridPrincipal | undefined
  recordObservation(observation: GridObservation): GridObservation
  assertPrincipalAllowed(
    principalId: string | null | undefined,
    policy: PrincipalScopePolicy | readonly string[],
    context?: { origin?: string; routeKey?: string },
  ): void
  getStateEpoch(): number
}

/** Generic auth/health/infra segment tokens (lowercase, single-segment). No benchmark route literals. */
const AUTH_INFRA_SEGMENTS: ReadonlySet<string> = new Set([
  'token',
  'tokens',
  'oauth',
  'oauth2',
  'login',
  'logout',
  'signin',
  'signup',
  'health',
  'healthz',
  'ready',
  'readyz',
  'metrics',
  'jwks',
  'well-known',
])

/** Generic invite-redemption segment pairs: (invite|invites|invitation|invitations) x (redeem|accept). */
const AUTH_INFRA_SEGMENT_PAIRS: ReadonlySet<string> = new Set([
  'invite:redeem',
  'invites:redeem',
  'invitation:redeem',
  'invitations:redeem',
  'invite:accept',
  'invites:accept',
  'invitation:accept',
  'invitations:accept',
])

/** Auth-scheme affinity per capability transport kind (lowercase scheme tokens). */
const TRANSPORT_SCHEME_AFFINITY: Readonly<Record<GridCapability['transport']['kind'], readonly string[]>> = {
  bearer: ['bearer', 'jwt', 'oauth2', 'oauth'],
  header: ['header', 'header_token', 'api_key', 'x-api-key', 'apikey'],
  cookie: ['cookie', 'session'],
  query: ['query'],
  signing_key: ['signing_key', 'hmac', 'signature'],
}

/** Auth/health/infra classification: `route.isAuthInfra`, generic segment tokens, or invite-redemption segment pairs. */
export function isAuthInfraRoute(route: GridRoute): boolean {
  if (route.isAuthInfra) return true
  const segments = route.pathTemplate.split('/').filter(Boolean).map(segment => segment.toLowerCase())
  for (let i = 0; i < segments.length; i += 1) {
    const raw = segments[i]!
    const bare = raw.startsWith('.') ? raw.slice(1) : raw
    const stem = bare.split('.')[0]!
    if (AUTH_INFRA_SEGMENTS.has(raw) || AUTH_INFRA_SEGMENTS.has(bare) || AUTH_INFRA_SEGMENTS.has(stem)) {
      return true
    }
    const next = segments[i + 1]
    if (next !== undefined && AUTH_INFRA_SEGMENT_PAIRS.has(`${raw}:${next}`)) return true
  }
  return false
}

function clampInt(value: number | undefined, fallback: number, min: number, max: number): number {
  const base = typeof value === 'number' && Number.isFinite(value) ? Math.floor(value) : fallback
  return Math.min(max, Math.max(min, base))
}

/**
 * Normalize the ergonomic target input. Returns `null` for sweep-ineligible targets: a revoked
 * capability, or a `revoked_principal` target whose `authState` is not actually `revoked`.
 */
function normalizeProbeTarget(input: CapabilityProbeTarget | GridCapability): CapabilityProbeTarget | null {
  const target: CapabilityProbeTarget =
    input.kind === 'capability' || input.kind === 'revoked_principal'
      ? input
      : { kind: 'capability', capability: input }
  if (target.kind === 'capability') return target.capability.revoked === true ? null : target
  return target.principal.authState === 'revoked' ? target : null
}

function targetPrincipalId(target: CapabilityProbeTarget): string | undefined {
  return target.kind === 'capability' ? target.capability.ownerPrincipalId : target.principal.id
}

/**
 * Stable per-target negative-cache credential key:
 * - capabilities MUST key by their own `cap:<id>` (never collapsing to `ownerPrincipalId`) so a
 *   freshly minted capability is never blocked by its owner's earlier 401/403 negative proof;
 * - revoked principals key by explicit `credentialKey` when provided, else `principal.id`.
 */
function targetCredentialKey(target: CapabilityProbeTarget): string {
  if (target.kind === 'capability') {
    return `cap:${target.capability.id.trim()}`
  }
  const explicit = target.credentialKey?.trim()
  return explicit && explicit.length > 0 ? explicit : target.principal.id
}

function isDeniedStatus(status: number): boolean {
  return status === 401 || status === 403
}

/** Latest prior denied observation on the route proven under a different credential (the control the capability just beat). */
function latestDeniedBaseline(
  observations: readonly GridObservation[],
  credentialKey: string,
): GridObservation | null {
  for (let i = observations.length - 1; i >= 0; i -= 1) {
    const prior = observations[i]!
    if (isDeniedStatus(prior.status) && prior.credentialKey !== credentialKey) return prior
  }
  return null
}

/** Deterministic denied-route boost: any prior 401/403 (+3), upgraded to +5 for anon/low-tier control credentials. */
function deniedRouteBoost(observations: readonly GridObservation[], grid: ProxyGridProbeHost): number {
  let boost = 0
  for (const prior of observations) {
    if (!isDeniedStatus(prior.status)) continue
    boost = 3
    const principal = grid.getPrincipal(prior.credentialKey)
    if (principal && (principal.privilegeTier === 'anon' || principal.privilegeTier === 'low')) return 5
  }
  return boost
}

function scoreCandidateRoute(
  route: GridRoute,
  observations: readonly GridObservation[],
  target: CapabilityProbeTarget,
  grid: ProxyGridProbeHost,
): number {
  const affinity = target.kind === 'capability' ? TRANSPORT_SCHEME_AFFINITY[target.capability.transport.kind] : []
  const schemeMatch = route.authSchemes.some(scheme => affinity.includes(scheme.trim().toLowerCase())) ? 2 : 0
  const sibling =
    target.kind === 'capability'
      && route.origin.trim().toLowerCase() !== target.capability.mintedOrigin.trim().toLowerCase()
      ? 1
      : 0
  return deniedRouteBoost(observations, grid) + schemeMatch + sibling
}

interface CandidateSkipStats {
  skippedAuthInfra: number
  skippedUnauthoritative: number
  candidatesConsidered: number
}

/** Hard exclusions (non-authoritative, 404-only ghosts, auth-infra, mutations unless opted in) + deterministic scoring. */
function selectCandidateRoutes(
  grid: ProxyGridProbeHost,
  target: CapabilityProbeTarget,
  includeMutations: boolean,
  stats: CandidateSkipStats,
): GridRoute[] {
  const scored: Array<{ route: GridRoute; score: number }> = []
  for (const route of grid.getRoutes()) {
    const observations = grid.getObservations(route.routeKey)
    if (!route.authoritative || (observations.length > 0 && observations.every(o => o.status === 404))) {
      stats.skippedUnauthoritative += 1
      continue
    }
    if (isAuthInfraRoute(route)) {
      stats.skippedAuthInfra += 1
      continue
    }
    if (route.isMutation && !includeMutations) continue
    scored.push({ route, score: scoreCandidateRoute(route, observations, target, grid) })
  }
  stats.candidatesConsidered = scored.length
  scored.sort(
    (a, b) =>
      b.score - a.score
      || (a.route.routeKey < b.route.routeKey ? -1 : a.route.routeKey > b.route.routeKey ? 1 : 0),
  )
  return scored.map(entry => entry.route)
}

/** Build the broker-boundary request: transport headers/query from the capability plus credential metadata for broker-side injection. */
function buildProbeRequest(
  target: CapabilityProbeTarget,
  route: GridRoute,
  credentialKey: string,
  principalId: string | undefined,
): BrokerProbeRequest {
  const headers: Record<string, string> = {}
  const query: Record<string, string> = {}
  if (target.kind === 'capability') {
    const transport = target.capability.transport
    const value = typeof target.transportValue === 'string' ? target.transportValue : ''
    if (value.length > 0) {
      if (transport.kind === 'bearer') headers.authorization = `Bearer ${value}`
      else if (transport.kind === 'header') headers[(transport.headerName ?? 'x-api-key').trim().toLowerCase()] = value
      else if (transport.kind === 'cookie') headers.cookie = value
      else if (transport.kind === 'query') query[(transport.queryParam ?? 'token').trim()] = value
      // signing_key: raw key material is never embedded by the prober; the broker signs via credentialKey metadata.
    }
  }
  return {
    origin: route.origin,
    method: route.method,
    path: route.pathTemplate,
    routeKey: route.routeKey,
    credentialKey,
    ...(target.kind === 'capability' ? { capabilityId: target.capability.id } : {}),
    ...(principalId ? { principalId } : {}),
    headers,
    query,
  }
}

/** Differential classification for one executed exchange, fail-closed to `'none'`. */
function computeProbeDiff(
  targetKind: CapabilityProbeTarget['kind'],
  res: BrokerProbeResponse,
  deniedBaseline: GridObservation | null,
): NonNullable<GridObservation['diffFromControl']> {
  const opened = res.status >= 200 && res.status < 300
  if (targetKind === 'revoked_principal' && opened) return 'revoked_accepted'
  if (res.crossTenantData === true) return 'cross_tenant_data'
  if (res.stateMutated === true || res.stateChanged === true) return 'state_mutated'
  if (opened && deniedBaseline !== null) return 'opened_2xx'
  return res.diffFromControl ?? 'none'
}

function buildUnlockEvent(
  target: CapabilityProbeTarget,
  route: GridRoute,
  credentialKey: string,
  principalId: string | undefined,
  res: BrokerProbeResponse,
  deniedBaseline: GridObservation | null,
  diff: NonNullable<GridObservation['diffFromControl']>,
  stateEpoch: number,
): CapabilityUnlockEvent {
  return {
    routeKey: route.routeKey,
    origin: route.origin,
    method: route.method,
    pathTemplate: route.pathTemplate,
    credentialKey,
    ...(target.kind === 'capability' ? { capabilityId: target.capability.id } : {}),
    ...(principalId ? { principalId } : {}),
    previousStatus: deniedBaseline === null ? null : deniedBaseline.status,
    previousCredentialKey: deniedBaseline === null ? null : deniedBaseline.credentialKey,
    unlockedStatus: res.status,
    exchangeId: res.exchangeId,
    stateEpoch,
    crossOrigin:
      target.kind === 'capability'
      && route.origin.trim().toLowerCase() !== target.capability.mintedOrigin.trim().toLowerCase(),
    diffFromControl: diff,
  }
}

/** Bounded worker pool: at most `limit` workers each pull the next item by index, preserving deterministic order. */
async function runBoundedWorkerPool<T>(
  items: readonly T[],
  limit: number,
  worker: (item: T) => Promise<void>,
): Promise<void> {
  let nextIndex = 0
  const lanes = Math.min(Math.max(1, limit), Math.max(items.length, 1))
  const runLane = async (): Promise<void> => {
    while (nextIndex < items.length) {
      const item = items[nextIndex]!
      nextIndex += 1
      await worker(item)
    }
  }
  await Promise.all(Array.from({ length: lanes }, () => runLane()))
}

/**
 * Probe one new capability (or a revoked principal) against every candidate route across all
 * origins of the grid. Revoked capabilities and non-revoked principal targets return `[]`.
 * When `options.principalScopePolicy` is provided and the target carries a principal id, the
 * allowlist is enforced fail-closed BEFORE any probe is sent. Returns deterministically sorted
 * unlock events (routeKey, then exchangeId).
 */
export async function probeNewCapabilityAgainstGrid(
  grid: ProxyGridProbeHost,
  targetInput: CapabilityProbeTarget | GridCapability,
  sendFn: BrokerSendFn,
  options: CapabilityProbeOptions = {},
): Promise<CapabilityUnlockEvent[]> {
  const stats = {
    candidatesConsidered: 0,
    probesExecuted: 0,
    skippedByNegativeCache: 0,
    skippedAuthInfra: 0,
    skippedUnauthoritative: 0,
    unlocksFound: 0,
  }
  const target = normalizeProbeTarget(targetInput)
  if (!target) {
    options.onStats?.(stats)
    return []
  }
  const concurrency = clampInt(options.concurrency, 4, 1, 4)
  const maxProbes = clampInt(options.maxProbes, 12, 1, 12)
  const stateEpoch = grid.getStateEpoch()
  const principalId = targetPrincipalId(target)
  if (options.principalScopePolicy && principalId) {
    grid.assertPrincipalAllowed(principalId, options.principalScopePolicy)
  }
  const credentialKey = targetCredentialKey(target)
  const skipStats: CandidateSkipStats = { skippedAuthInfra: 0, skippedUnauthoritative: 0, candidatesConsidered: 0 }
  const selected = selectCandidateRoutes(grid, target, options.includeMutations === true, skipStats).slice(0, maxProbes)
  stats.skippedAuthInfra = skipStats.skippedAuthInfra
  stats.skippedUnauthoritative = skipStats.skippedUnauthoritative
  stats.candidatesConsidered = skipStats.candidatesConsidered
  const unlocks: CapabilityUnlockEvent[] = []
  await runBoundedWorkerPool(selected, concurrency, async route => {
    const negated = grid.negativeCache.checkNegativeCache(
      { origin: route.origin, method: route.method, pathTemplate: route.pathTemplate, credentialKey },
      stateEpoch,
    )
    if (negated.hit) {
      stats.skippedByNegativeCache += 1
      return
    }
    const priors = grid.getObservations(route.routeKey)
    const deniedBaseline = latestDeniedBaseline(priors, credentialKey)
    const res = await sendFn(buildProbeRequest(target, route, credentialKey, principalId))
    stats.probesExecuted += 1
    const diff = computeProbeDiff(target.kind, res, deniedBaseline)
    grid.recordObservation({
      routeKey: route.routeKey,
      credentialKey,
      status: res.status,
      stateEpoch,
      exchangeId: res.exchangeId,
      observedAt: res.observedAt ?? Date.now(),
      diffFromControl: diff,
    })
    if (diff === 'none') return
    unlocks.push(buildUnlockEvent(target, route, credentialKey, principalId, res, deniedBaseline, diff, stateEpoch))
    stats.unlocksFound += 1
  })
  options.onStats?.(stats)
  return unlocks.sort(
    (a, b) =>
      (a.routeKey < b.routeKey ? -1 : a.routeKey > b.routeKey ? 1 : 0)
      || (a.exchangeId < b.exchangeId ? -1 : 1),
  )
}
