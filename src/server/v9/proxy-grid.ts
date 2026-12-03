/**
 * V9-A1 Proxy Grid — per-run cross-origin authorization state lattice: routes, principals,
 * minted capabilities, recorded observations, unlocked transitions, state epochs, and the
 * negative-knowledge cache. `ProxyGrid` registers itself in a module-level run-keyed map drained
 * by `runAllRunDisposers(runId)` (R2-08 run-scoped disposal), disposes every internal collection
 * deterministically, and never accepts unwired state.
 *
 * Broker-boundary enforcement is STRICT fail-closed: `assertPrincipalAllowed` throws
 * `PrincipalScopeDeniedError` on any denial, empty allowlist, or missing/blank principal id — it
 * never returns a boolean fail-open. `renderCompactSummary` is a strictly one-way, pure read-only
 * formatter (deterministic regardless of insertion order; capability `valueDigest` shown as a
 * prefix only — raw secret material never renders).
 *
 * V10-P1: routes and observations carry the Operation IR's canonical `operationKey` and decoded
 * `semanticOutcome`, so per-operation (not per-URL) dedup, negative caching, and unlock inference hold on
 * multiplexed endpoints, and a `2xx` that decoded as `denied` is a denial, never an `opened_2xx` unlock.
 */
import { createHash } from 'node:crypto'
import { registerRunDisposer } from '../run-disposers.ts'
import type { SemanticOutcome } from '../protocol/index.ts'
import { NegativeKnowledgeCache, normalizePathTemplate, type NegativeCacheKeyInput, type NegativeCacheLookupResult } from './negative-knowledge.ts'
import { probeNewCapabilityAgainstGrid } from './capability-matrix-prober.ts'
import type { BrokerSendFn, CapabilityProbeOptions, CapabilityProbeTarget, CapabilityUnlockEvent } from './capability-matrix-prober.ts'

export interface GridRoute {
  routeKey: string
  origin: string
  method: string
  pathTemplate: string
  authSchemes: string[]
  isMutation: boolean
  isAuthInfra: boolean
  authoritative: boolean
  /** V10-P1 canonical Operation IR key (`formatOperationKey`); absent on legacy REST-only routes. */
  operationKey?: string
}

export interface GridPrincipal {
  id: string
  tenantId: string
  role: string
  privilegeTier: 'anon' | 'low' | 'mid' | 'high' | 'service'
  authState: 'active' | 'revoked' | 'unverified'
  multiTenant: boolean
  /** Persona `originAllowlist` (normalized origins); the broker injects this persona's credentials ONLY on these origins. */
  originAllowlist?: string[]
}

/**
 * Persona-backed principal: `originAllowlist` is REQUIRED. An absent list means "valid on every origin" to the v9
 * pre-broker persona check (`personaAllowsOrigin`), so a live adapter that dropped it would silently re-open the
 * broker `origin_not_in_persona_allowlist` denial loop. Only the synthetic `anon` principal may omit it.
 */
export type GridPersonaPrincipal = GridPrincipal & { originAllowlist: string[] }

export interface GridCapability {
  id: string; kind: 'session' | 'scoped_token' | 'api_key' | 'signing_key' | 'header_token'
  transport: { kind: 'bearer' | 'header' | 'cookie' | 'query' | 'signing_key'; headerName?: string; queryParam?: string }
  mintedOrigin: string; mintedByExchangeId: string; parentExchangeIds: string[]
  ownerTenant?: string; ownerPrincipalId?: string; valueDigest: string; revoked?: boolean
}

export interface CapabilityUsageEdge {
  readonly capabilityId: string; readonly handle: string; readonly exchangeId: string
  readonly location: 'header' | 'path' | 'query' | 'body' | 'crypto_hmac' | 'transport'; readonly usedAt: number
}

export interface CryptoAttestation {
  readonly attestationId: string; readonly kind: 'hmac'; readonly capabilityId: string; readonly handle: string
  readonly algorithm: 'sha256' | 'sha512'; readonly encoding: 'hex' | 'base64'
  readonly messageDigest: string; readonly signatureDigest: string; readonly derivedHandle: string; readonly createdAt: number
}

export interface GridObservation {
  routeKey: string; credentialKey: string; status: number; stateEpoch: number; exchangeId: string; observedAt: number
  diffFromControl?: 'opened_2xx' | 'cross_tenant_data' | 'state_mutated' | 'revoked_accepted' | 'none'
  /** V10-P1 canonical operation key (defaults to the route's) and decoded semantic outcome of this exchange. */
  operationKey?: string; semanticOutcome?: SemanticOutcome; denialReason?: string
}

/** A proven denial: HTTP `401`/`403`, or a `2xx` whose protocol envelope decoded as `denied`. */
export function isDeniedObservation(o: Pick<GridObservation, 'status' | 'semanticOutcome'>): boolean {
  return o.status === 401 || o.status === 403 || (o.status >= 200 && o.status < 300 && o.semanticOutcome === 'denied')
}

/** A genuinely succeeding exchange: `2xx` and not decoded as a semantic denial / validation / error envelope. */
export function isSucceedingObservation(o: Pick<GridObservation, 'status' | 'semanticOutcome'>): boolean {
  return o.status >= 200 && o.status < 300 && (o.semanticOutcome === undefined || o.semanticOutcome === 'ok')
}

export interface PrincipalScopePolicy { readonly allowedPrincipalIds: readonly string[]; readonly policyName?: string; readonly stage?: string }

export interface UnlockedTransition {
  readonly routeKey: string; readonly origin: string; readonly method: string; readonly pathTemplate: string
  readonly credentialKey: string; readonly fromStatus: number | null; readonly fromCredentialKey: string | null
  readonly toStatus: number; readonly stateEpoch: number; readonly exchangeId: string
  readonly diffFromControl: Exclude<NonNullable<GridObservation['diffFromControl']>, 'none'>
}

export interface StateEpochChange {
  readonly epoch: number; readonly reason: string; readonly invalidatedNegativeEntries: number; readonly bumpedAt: number
}

export interface ProxyGridOptions { readonly runId?: string | null }

/** Structured fail-closed denial carrying the exact allowlist plus enforcement context. */
export class PrincipalScopeDeniedError extends Error {
  readonly code = 'PRINCIPAL_SCOPE_DENIED'
  readonly principalId: string; readonly allowedPrincipalIds: readonly string[]
  readonly origin?: string; readonly routeKey?: string; readonly policyName?: string; readonly stage?: string

  constructor(
    message: string,
    details: { principalId: string; allowedPrincipalIds: readonly string[]; origin?: string; routeKey?: string; policyName?: string; stage?: string },
  ) {
    super(message)
    this.name = 'PrincipalScopeDeniedError'
    this.principalId = details.principalId
    this.allowedPrincipalIds = [...details.allowedPrincipalIds]
    if (details.origin !== undefined) this.origin = details.origin
    if (details.routeKey !== undefined) this.routeKey = details.routeKey
    if (details.policyName !== undefined) this.policyName = details.policyName
    if (details.stage !== undefined) this.stage = details.stage
  }
}

const CAP_HANDLE_TOKEN_RE = /cap:(cap\d+)/g
const isPrincipalScopePolicy = (policy: PrincipalScopePolicy | readonly string[]): policy is PrincipalScopePolicy => !Array.isArray(policy)
const normalizeAllowlist = (ids: readonly string[]): string[] => ids.filter((id): id is string => typeof id === 'string').map(id => id.trim()).filter(id => id.length > 0)

function buildDenialMessage(
  principalId: string,
  allowed: readonly string[],
  policyName: string | undefined,
  stage: string | undefined,
  context: { origin?: string; routeKey?: string; principal?: GridPrincipal },
): string {
  const parts = [
    `principal '${principalId.length > 0 ? principalId : '(none)'}' is not in the broker-boundary allowlist`,
    `allowlist (${allowed.length}): ${allowed.join(', ')}`,
    policyName !== undefined && policyName.length > 0 ? `policy '${policyName}'` : '',
    stage !== undefined && stage.length > 0 ? `stage '${stage}'` : '',
    context.origin !== undefined && context.origin.length > 0 ? `origin '${context.origin}'` : '',
    context.routeKey !== undefined && context.routeKey.length > 0 ? `route '${context.routeKey}'` : '',
    context.principal !== undefined
      ? `principal role '${context.principal.role}' tier '${context.principal.privilegeTier}' authState '${context.principal.authState}'`
      : '',
  ]
  return `Principal scope denied: ${parts.filter(part => part.length > 0).join('; ')}.`
}

/**
 * STRICT fail-closed principal allowlist gate. An empty (or all-blank) allowlist, a missing/blank
 * principal id, or any id outside the trimmed allowlist throws `PrincipalScopeDeniedError` with
 * structured metadata — never a boolean fail-open return.
 */
export function assertPrincipalAllowed(
  principalId: string | null | undefined,
  policy: PrincipalScopePolicy | readonly string[],
  context: { origin?: string; routeKey?: string; principal?: GridPrincipal } = {},
): void {
  const policyObject: PrincipalScopePolicy | undefined = isPrincipalScopePolicy(policy) ? policy : undefined
  const policyName = policyObject?.policyName
  const stage = policyObject?.stage
  const allowed = normalizeAllowlist(isPrincipalScopePolicy(policy) ? policy.allowedPrincipalIds : policy)
  const trimmedId = typeof principalId === 'string' ? principalId.trim() : ''
  const deny = (): never => {
    throw new PrincipalScopeDeniedError(
      buildDenialMessage(trimmedId, allowed, policyName, stage, context),
      {
        principalId: trimmedId,
        allowedPrincipalIds: allowed,
        origin: context.origin,
        routeKey: context.routeKey,
        policyName,
        stage,
      },
    )
  }
  if (allowed.length === 0) deny()
  const allowSet = new Set(allowed)
  if (trimmedId.length === 0) deny()
  if (!allowSet.has(trimmedId)) deny()
}

/** Module-level per-run grid registry, drained by `Execution.cleanupRunState(runId)` via run disposers. */
const proxyGridsByRun = new Map<string, ProxyGrid>()

registerRunDisposer('v9:proxy-grid', (runId: string): void => {
  const grid = proxyGridsByRun.get(runId)
  if (grid) {
    proxyGridsByRun.delete(runId)
    grid.dispose()
  }
})

function requireNonEmpty(value: string, field: string): string {
  const trimmed = value.trim()
  if (!trimmed) throw new Error(`ProxyGrid requires a non-empty ${field}.`)
  return trimmed
}

/**
 * Caller-set request headers that select a distinct server-side code path, so a denial proven without them (or with a
 * different value) never proves the variant: the client-IP key a rate limiter may trust, and webhook signature schemes.
 */
export const NEGATIVE_CACHE_VARIANT_HEADERS: readonly string[] = [
  'x-forwarded-for', 'stripe-signature', 'x-hub-signature-256', 'x-hub-signature', 'svix-signature', 'x-webhook-signature', 'x-signature',
]
/** Response headers proving a rate limiter answered: that route's 401/403/404 is budget state, never a stable denial. */
export const RATE_LIMIT_RESPONSE_HEADERS: readonly string[] = [
  'ratelimit', 'ratelimit-limit', 'ratelimit-remaining', 'ratelimit-reset', 'ratelimit-policy',
  'x-ratelimit-limit', 'x-ratelimit-remaining', 'x-ratelimit-reset', 'retry-after',
]
export type GridHeaderBag = Readonly<Record<string, string | readonly string[] | undefined>>
/** Optional per-exchange header context for {@link ProxyGrid.recordObservation} (used for cache keying only; never stored). */
export interface GridObservationHeaders { readonly requestHeaders?: GridHeaderBag; readonly responseHeaders?: GridHeaderBag }

function headerValue(headers: GridHeaderBag | undefined, name: string): string | undefined {
  if (!headers) return undefined
  for (const [k, v] of Object.entries(headers)) {
    if (k.trim().toLowerCase() !== name || v === undefined) continue
    return typeof v === 'string' ? v : v.join(',')
  }
  return undefined
}

/**
 * Negative-cache credential-key suffix for the caller's variant headers: `|hv:<name>=<sha256-16>;...` in fixed header order
 * (`''` when none is present). `x-forwarded-for` is normalized (hop list trimmed + lowercased) before digesting; header
 * values never enter the key in clear, so signature material is not retained.
 */
export function negativeCacheVariantTag(headers?: GridHeaderBag): string {
  const parts: string[] = []
  for (const name of NEGATIVE_CACHE_VARIANT_HEADERS) {
    const raw = headerValue(headers, name)
    if (raw === undefined) continue
    const norm = name === 'x-forwarded-for' ? raw.split(',').map(p => p.trim().toLowerCase()).filter(Boolean).join(',') : raw.trim()
    parts.push(`${name}=${createHash('sha256').update(norm).digest('hex').slice(0, 16)}`)
  }
  return parts.length > 0 ? `|hv:${parts.join(';')}` : ''
}

/** True when any rate-limit / `Retry-After` response header is present (case-insensitive). */
export function hasRateLimitResponseHeaders(headers?: GridHeaderBag): boolean {
  return !!headers && Object.keys(headers).some(k => RATE_LIMIT_RESPONSE_HEADERS.includes(k.trim().toLowerCase()) && headers[k] !== undefined)
}

function routeShapeKey(r: { readonly origin: string; readonly method: string; readonly pathTemplate: string }): string {
  let origin = r.origin.trim().toLowerCase()
  while (origin.length > 1 && origin.endsWith('/')) origin = origin.slice(0, -1)
  return `${origin}\u241f${r.method.trim().toUpperCase()}\u241f${normalizePathTemplate(r.pathTemplate)}`
}

/**
 * Grid negative cache: a lookup's optional `requestHeaders` variant tag ({@link negativeCacheVariantTag}) joins the
 * credential key, so an `X-Forwarded-For` / signature-header variant never short-circuits on the plain control's denial;
 * a route that ever answered with rate-limit headers never short-circuits at all.
 */
export class GridNegativeCache extends NegativeKnowledgeCache {
  private readonly rateLimitedRoutes = new Set<string>()

  override checkNegativeCache(req: NegativeCacheKeyInput & { readonly requestHeaders?: GridHeaderBag }, stateEpoch: number): NegativeCacheLookupResult {
    if (this.rateLimitedRoutes.has(routeShapeKey(req))) return { hit: false }
    return super.checkNegativeCache({ ...req, credentialKey: `${req.credentialKey}${negativeCacheVariantTag(req.requestHeaders)}` }, stateEpoch)
  }

  markRateLimited(route: { readonly origin: string; readonly method: string; readonly pathTemplate: string }): void { this.rateLimitedRoutes.add(routeShapeKey(route)) }

  isRateLimited(route: { readonly origin: string; readonly method: string; readonly pathTemplate: string }): boolean { return this.rateLimitedRoutes.has(routeShapeKey(route)) }

  override clear(): void { this.rateLimitedRoutes.clear(); super.clear() }
}

function observationPairKey(routeKey: string, credentialKey: string): string {
  return `${routeKey}\u241f${credentialKey}`
}

function isMeaningfulDiff(
  diff: GridObservation['diffFromControl'],
): diff is Exclude<NonNullable<GridObservation['diffFromControl']>, 'none'> {
  return diff !== undefined && diff !== 'none'
}

function latestUnderOtherCredential(observations: readonly GridObservation[], credentialKey: string): GridObservation | null {
  for (let i = observations.length - 1; i >= 0; i -= 1) {
    const prior = observations[i]!
    if (prior.credentialKey !== credentialKey) return prior
  }
  return null
}

function latestDeniedUnderOtherCredential(
  observations: readonly GridObservation[],
  credentialKey: string,
): GridObservation | null {
  for (let i = observations.length - 1; i >= 0; i -= 1) {
    const prior = observations[i]!
    if (isDeniedObservation(prior) && prior.credentialKey !== credentialKey) return prior
  }
  return null
}

function fitLinesToCharBudget(lines: readonly string[], budget: number): string {
  const out: string[] = []
  let used = 0
  for (const line of lines) {
    const cost = out.length === 0 ? line.length : line.length + 1
    if (used + cost > budget) {
      if (out.length === 0) return line.slice(0, budget)
      break
    }
    out.push(line)
    used += cost
  }
  return out.join('\n')
}

export class ProxyGrid {
  readonly negativeCache: GridNegativeCache
  private readonly runId: string | null
  private readonly routes = new Map<string, GridRoute>()
  private readonly principals = new Map<string, GridPrincipal>()
  private readonly capabilities = new Map<string, GridCapability>()
  private readonly capabilitySecrets = new Map<string, string>()
  private readonly capabilityUsages: CapabilityUsageEdge[] = []
  private readonly cryptoAttestations: CryptoAttestation[] = []
  private readonly attestationBySignature = new Map<string, CryptoAttestation>()
  private readonly observationsByRoute = new Map<string, GridObservation[]>()
  private readonly latestByCredential = new Map<string, GridObservation>()
  private readonly observationLog: GridObservation[] = []
  private readonly unlockedTransitions: UnlockedTransition[] = []
  private readonly epochChanges: StateEpochChange[] = []
  private stateEpochValue = 0
  private disposed = false

  constructor(options: ProxyGridOptions = {}) {
    this.negativeCache = new GridNegativeCache()
    const runId = typeof options.runId === 'string' ? options.runId.trim() : ''
    this.runId = runId.length > 0 ? runId : null
    if (this.runId) {
      const prior = proxyGridsByRun.get(this.runId)
      if (prior) prior.dispose()
      proxyGridsByRun.set(this.runId, this)
    }
  }

  upsertRoute(route: GridRoute): GridRoute {
    this.ensureLive()
    const stored: GridRoute = {
      routeKey: requireNonEmpty(route.routeKey, 'routeKey'),
      origin: requireNonEmpty(route.origin, 'route origin'),
      method: requireNonEmpty(route.method, 'route method').toUpperCase(),
      pathTemplate: normalizePathTemplate(route.pathTemplate),
      authSchemes: route.authSchemes.map(scheme => scheme.trim()),
      isMutation: route.isMutation === true,
      isAuthInfra: route.isAuthInfra === true,
      authoritative: route.authoritative === true,
      ...(typeof route.operationKey === 'string' && route.operationKey.trim() ? { operationKey: route.operationKey.trim() } : {}),
    }
    this.routes.set(stored.routeKey, stored)
    return stored
  }

  registerPrincipal(principal: GridPrincipal): GridPrincipal {
    this.ensureLive()
    const stored: GridPrincipal = {
      id: requireNonEmpty(principal.id, 'principal id'),
      tenantId: principal.tenantId.trim(),
      role: principal.role.trim(),
      privilegeTier: principal.privilegeTier,
      authState: principal.authState,
      multiTenant: principal.multiTenant === true,
      ...(Array.isArray(principal.originAllowlist) ? { originAllowlist: [...principal.originAllowlist] } : {}),
    }
    this.principals.set(stored.id, stored)
    return stored
  }

  recordCapability(capability: GridCapability, secretValue?: string): GridCapability {
    this.ensureLive()
    const stored: GridCapability = {
      id: requireNonEmpty(capability.id, 'capability id'),
      kind: capability.kind,
      transport: { ...capability.transport },
      mintedOrigin: requireNonEmpty(capability.mintedOrigin, 'capability mintedOrigin'),
      mintedByExchangeId: capability.mintedByExchangeId.trim(),
      parentExchangeIds: [...capability.parentExchangeIds],
      ...(capability.ownerTenant !== undefined ? { ownerTenant: capability.ownerTenant } : {}),
      ...(capability.ownerPrincipalId !== undefined ? { ownerPrincipalId: capability.ownerPrincipalId } : {}),
      valueDigest: requireNonEmpty(capability.valueDigest, 'capability valueDigest'),
      ...(capability.revoked !== undefined ? { revoked: capability.revoked } : {}),
    }
    this.capabilities.set(stored.id, stored)
    if (typeof secretValue === 'string' && secretValue.length > 0) this.capabilitySecrets.set(stored.id, secretValue)
    return stored
  }

  /** Host-only secret resolution for vaulted capability handles (`cap1` or `cap:cap1`). Never renders in summaries. */
  resolveCapabilitySecret(handleOrId: string): { capabilityId: string; value: string } | undefined {
    this.ensureLive()
    const trimmed = handleOrId.trim()
    const capId = trimmed.startsWith('cap:') ? trimmed.slice(4) : trimmed
    const value = this.capabilitySecrets.get(capId)
    return value !== undefined ? { capabilityId: capId, value } : undefined
  }

  /** Replace every `cap:cap<N>` handle in `input` with its host-private secret; unknown handles are reported fail-closed. */
  substituteCapabilityHandles(input: string): { resolved: string; usedCapabilityIds: string[]; unknownHandles: string[] } {
    this.ensureLive()
    if (!input.includes('cap:cap')) return { resolved: input, usedCapabilityIds: [], unknownHandles: [] }
    const used = new Set<string>()
    const unknown = new Set<string>()
    const resolved = input.replace(CAP_HANDLE_TOKEN_RE, (full, capId: string) => {
      const secret = this.capabilitySecrets.get(capId)
      if (secret === undefined) { unknown.add(full); return full }
      used.add(capId)
      return secret
    })
    return { resolved, usedCapabilityIds: [...used], unknownHandles: [...unknown] }
  }

  /** Replace every vaulted host-private secret in `input` (longest first) with its opaque `cap:cap<N>` handle. */
  sealSecretsWithHandles(input: string): string {
    this.ensureLive()
    if (!input || this.capabilitySecrets.size === 0) return input
    let out = input
    const entries = [...this.capabilitySecrets.entries()].filter(([, v]) => v.length >= 6).sort((a, b) => b[1].length - a[1].length)
    for (const [capId, secret] of entries) {
      if (out.includes(secret)) out = out.split(secret).join(`cap:${capId}`)
    }
    return out
  }

  recordCapabilityUsage(edge: CapabilityUsageEdge): CapabilityUsageEdge {
    this.ensureLive()
    const stored: CapabilityUsageEdge = { ...edge }
    this.capabilityUsages.push(stored)
    return stored
  }

  getCapabilityUsages(capabilityId?: string): CapabilityUsageEdge[] {
    if (capabilityId === undefined) return [...this.capabilityUsages]
    return this.capabilityUsages.filter(u => u.capabilityId === capabilityId)
  }

  recordCryptoAttestation(attestation: CryptoAttestation, signatureValue?: string): CryptoAttestation {
    this.ensureLive()
    const stored: CryptoAttestation = { ...attestation }
    this.cryptoAttestations.push(stored)
    if (typeof signatureValue === 'string' && signatureValue.length >= 16) this.attestationBySignature.set(signatureValue, stored)
    return stored
  }

  getCryptoAttestations(capabilityId?: string): CryptoAttestation[] {
    if (capabilityId === undefined) return [...this.cryptoAttestations]
    return this.cryptoAttestations.filter(a => a.capabilityId === capabilityId)
  }

  /** Host-only lookup: find recorded HMAC attestations whose signature appears inside `text`. */
  matchSignatureAttestations(text: string): CryptoAttestation[] {
    if (!text || this.attestationBySignature.size === 0) return []
    const hits: CryptoAttestation[] = []
    for (const [sig, att] of this.attestationBySignature) if (text.includes(sig)) hits.push(att)
    return hits
  }

  /**
   * Record one observed exchange. Infers `diffFromControl` when omitted (2xx after a prior
   * 401/403 under a different credential -> `opened_2xx`; 2xx under a revoked principal or
   * revoked capability credential -> `revoked_accepted`), stores per-(routeKey, credentialKey)
   * history + latest views, captures meaningful transitions, and feeds state-stable denials
   * into the negative cache (`401`/`403` always; `404` only on authoritative routes; never for
   * `state_mutated` differentials, never with rate-limit response headers). Optional `requestHeaders` key the negative entry
   * by the caller's variant headers ({@link negativeCacheVariantTag}); neither header bag is stored.
   */
  recordObservation(observation: GridObservation & GridObservationHeaders): GridObservation {
    this.ensureLive()
    const routeKey = requireNonEmpty(observation.routeKey, 'observation routeKey')
    const credentialKey = requireNonEmpty(observation.credentialKey, 'observation credentialKey')
    const priors = this.observationsByRoute.get(routeKey) ?? []
    const diff = observation.diffFromControl ?? this.inferDiffFromControl(observation, priors)
    const operationKey = observation.operationKey?.trim() || this.routes.get(routeKey)?.operationKey
    const stored: GridObservation = {
      routeKey,
      credentialKey,
      status: observation.status,
      stateEpoch: observation.stateEpoch,
      exchangeId: observation.exchangeId,
      observedAt: observation.observedAt,
      ...(diff !== undefined ? { diffFromControl: diff } : {}),
      ...(operationKey ? { operationKey } : {}),
      ...(observation.semanticOutcome !== undefined ? { semanticOutcome: observation.semanticOutcome } : {}),
      ...(observation.denialReason ? { denialReason: observation.denialReason } : {}),
    }
    this.observationLog.push(stored)
    const history = this.observationsByRoute.get(routeKey)
    if (history) history.push(stored)
    else this.observationsByRoute.set(routeKey, [stored])
    this.latestByCredential.set(observationPairKey(routeKey, credentialKey), stored)
    if (isMeaningfulDiff(diff)) this.recordTransition(routeKey, credentialKey, stored, priors, diff)
    const route = this.routes.get(routeKey)
    if (route) this.recordNegativeFromObservation(route, stored, observation)
    return stored
  }

  /** Advance the state epoch: drop every negative proof proven before it and record the change. */
  bumpStateEpoch(reason: string): number {
    this.ensureLive()
    const trimmed = requireNonEmpty(reason, 'epoch bump reason')
    this.stateEpochValue += 1
    const invalidated = this.negativeCache.invalidateBeforeEpoch(this.stateEpochValue)
    this.epochChanges.push({
      epoch: this.stateEpochValue,
      reason: trimmed,
      invalidatedNegativeEntries: invalidated,
      bumpedAt: Date.now(),
    })
    return this.stateEpochValue
  }

  getStateEpoch(): number { return this.stateEpochValue }
  getEpochHistory(): readonly StateEpochChange[] { return [...this.epochChanges] }
  getRoute(routeKey: string): GridRoute | undefined { return this.routes.get(routeKey) }
  getRoutes(): GridRoute[] { return [...this.routes.values()] }
  getPrincipal(id: string): GridPrincipal | undefined { return this.principals.get(id) }
  getPrincipals(): GridPrincipal[] { return [...this.principals.values()] }
  getCapability(id: string): GridCapability | undefined { return this.capabilities.get(id) }
  getCapabilities(): GridCapability[] { return [...this.capabilities.values()] }
  getObservations(routeKey?: string): GridObservation[] { return routeKey === undefined ? [...this.observationLog] : this.observationLog.filter(o => o.routeKey === routeKey) }
  getUnlockedTransitions(): UnlockedTransition[] {
    return [...this.unlockedTransitions].sort((a, b) => (a.routeKey < b.routeKey ? -1 : a.routeKey > b.routeKey ? 1 : 0) || (a.exchangeId < b.exchangeId ? -1 : 1))
  }
  assertPrincipalAllowed(principalId: string | null | undefined, policy: PrincipalScopePolicy | readonly string[], context: { origin?: string; routeKey?: string } = {}): void {
    const trimmed = typeof principalId === 'string' ? principalId.trim() : ''
    assertPrincipalAllowed(principalId, policy, { ...context, ...(trimmed ? { principal: this.principals.get(trimmed) } : {}) })
  }
  probeCapability(target: CapabilityProbeTarget | GridCapability, sendFn: BrokerSendFn, options?: CapabilityProbeOptions): Promise<CapabilityUnlockEvent[]> {
    this.ensureLive()
    return probeNewCapabilityAgainstGrid(this, target, sendFn, options)
  }

  /**
   * Strictly one-way, pure read-only compact summary. Deterministic regardless of insertion
   * order (origins, principals, capabilities, and transitions all sort lexicographically) and
   * strictly bounded to `Math.max(0, Math.floor(maxChars))` characters. Capability digests
   * render as a 12-char prefix only — raw secret material never renders.
   */
  renderCompactSummary(maxChars: number): string {
    const budget = Math.max(0, Math.floor(maxChars))
    const lines: string[] = []
    const routes = [...this.routes.values()]
    const routesPerOrigin = new Map<string, number>()
    for (const route of routes) {
      routesPerOrigin.set(route.origin, (routesPerOrigin.get(route.origin) ?? 0) + 1)
    }
    lines.push(
      `v9-proxy-grid epoch=${this.stateEpochValue} origins=${routesPerOrigin.size} routes=${routes.length}`
      + ` principals=${this.principals.size} capabilities=${this.capabilities.size}`,
    )
    for (const origin of [...routesPerOrigin.keys()].sort()) {
      lines.push(`origin ${origin} routes=${routesPerOrigin.get(origin)}`)
    }
    for (const principal of [...this.principals.values()].sort((a, b) => (a.id < b.id ? -1 : 1))) {
      lines.push(
        `principal ${principal.id} tenant=${principal.tenantId} role=${principal.role}`
        + ` tier=${principal.privilegeTier} auth=${principal.authState} multiTenant=${principal.multiTenant}`,
      )
    }
    for (const capability of [...this.capabilities.values()].sort((a, b) => (a.id < b.id ? -1 : 1))) {
      lines.push(
        `capability ${capability.id} kind=${capability.kind} transport=${capability.transport.kind}`
        + ` minted=${capability.mintedOrigin} digest=${capability.valueDigest.slice(0, 12)}`,
      )
    }
    for (const transition of this.getUnlockedTransitions()) {
      const fromStatus = transition.fromStatus === null ? 'none' : String(transition.fromStatus)
      lines.push(`unlock ${transition.routeKey} ${fromStatus}->${transition.toStatus} ${transition.diffFromControl}`)
    }
    lines.push(`negative-cache entries=${this.negativeCache.size()}`)
    return fitLinesToCharBudget(lines, budget)
  }

  dispose(): void {
    if (this.disposed) return
    this.disposed = true
    if (this.runId && proxyGridsByRun.get(this.runId) === this) proxyGridsByRun.delete(this.runId)
    this.routes.clear()
    this.principals.clear()
    this.capabilities.clear()
    this.capabilitySecrets.clear()
    this.capabilityUsages.length = 0
    this.cryptoAttestations.length = 0
    this.attestationBySignature.clear()
    this.observationsByRoute.clear()
    this.latestByCredential.clear()
    this.observationLog.length = 0
    this.unlockedTransitions.length = 0
    this.epochChanges.length = 0
    this.negativeCache.clear()
  }

  isDisposed(): boolean {
    return this.disposed
  }

  private ensureLive(): void {
    if (this.disposed) throw new Error('ProxyGrid is disposed; create a new grid for this run.')
  }

  private inferDiffFromControl(
    observation: GridObservation,
    priors: readonly GridObservation[],
  ): NonNullable<GridObservation['diffFromControl']> {
    if (!isSucceedingObservation(observation)) return 'none'
    if (this.credentialIsRevoked(observation.credentialKey)) return 'revoked_accepted'
    if (priors.some(prior => isDeniedObservation(prior) && prior.credentialKey !== observation.credentialKey)) return 'opened_2xx'
    return 'none'
  }

  /** The credential key names a revoked principal, a revoked capability, or a capability owned by a revoked principal. */
  private credentialIsRevoked(credentialKey: string): boolean {
    const principal = this.principals.get(credentialKey)
    if (principal?.authState === 'revoked') return true
    const capId = credentialKey.startsWith('cap:') ? credentialKey.slice(4) : credentialKey
    const capability = this.capabilities.get(capId)
    if (capability?.revoked === true) return true
    if (capability?.ownerPrincipalId) {
      const owner = this.principals.get(capability.ownerPrincipalId)
      if (owner?.authState === 'revoked') return true
    }
    return false
  }

  private recordTransition(
    routeKey: string,
    credentialKey: string,
    stored: GridObservation,
    priors: readonly GridObservation[],
    diff: Exclude<NonNullable<GridObservation['diffFromControl']>, 'none'>,
  ): void {
    const route = this.routes.get(routeKey)
    const baseline =
      diff === 'opened_2xx'
        ? latestDeniedUnderOtherCredential(priors, credentialKey)
        : latestUnderOtherCredential(priors, credentialKey)
    this.unlockedTransitions.push({
      routeKey,
      origin: route?.origin ?? '',
      method: route?.method ?? '',
      pathTemplate: route?.pathTemplate ?? '',
      credentialKey,
      fromStatus: baseline === null ? null : baseline.status,
      fromCredentialKey: baseline === null ? null : baseline.credentialKey,
      toStatus: stored.status,
      stateEpoch: stored.stateEpoch,
      exchangeId: stored.exchangeId,
      diffFromControl: diff,
    })
  }

  private recordNegativeFromObservation(route: GridRoute, stored: GridObservation, headers: GridObservationHeaders): void {
    if (stored.diffFromControl === 'state_mutated') return
    if (hasRateLimitResponseHeaders(headers.responseHeaders)) { this.negativeCache.markRateLimited(route); return }
    const status = stored.status
    const semantic2xx = status >= 200 && status < 300 && (stored.semanticOutcome === 'denied' || stored.semanticOutcome === 'not_found')
    if (status !== 401 && status !== 403 && !(status === 404 && route.authoritative) && !semantic2xx) return
    if (this.negativeCache.isRateLimited(route)) return
    this.negativeCache.recordNegative({
      origin: route.origin,
      method: route.method,
      pathTemplate: route.pathTemplate,
      ...(route.operationKey !== undefined ? { operationKey: route.operationKey } : {}),
      ...(stored.semanticOutcome !== undefined ? { semanticOutcome: stored.semanticOutcome } : {}),
      credentialKey: `${stored.credentialKey}${negativeCacheVariantTag(headers.requestHeaders)}`,
      status,
      stateEpoch: stored.stateEpoch,
      exchangeId: stored.exchangeId,
      reason: semantic2xx ? `semantic_${stored.semanticOutcome}:${stored.denialReason ?? 'envelope'}@http_${status}` : `http_${status}`,
      confirmedRoute: route.authoritative,
      stateChanged: false,
      observedAt: stored.observedAt,
    })
  }
}
