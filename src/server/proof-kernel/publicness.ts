/**
 * Proof Kernel — Unified Budgeted Publicness (`must_be_non_public`) Stage (`R3-17`).
 *
 * Single concept-owned publicness oracle executed for EVERY confidentiality / authentication
 * boundary `OracleSpec` (`spec.publicnessPolicy === 'non_public_required'`):
 *   - `impact:authorization`
 *   - `impact:bfla`
 *   - `impact:disclosure`
 *   - `impact:signed_url_mint`
 *   - `auth_bypass`
 *   - `v8:dual_tenant_abac`
 *   - `v8:temporal_revocation`
 *   - `v8:cryptographic_scope_replay`
 *   - `v8:cross_surface_pivot`
 *
 * Also owns the bounded publicness replay policy (`PublicnessReplayBudgetLedger`) backed by
 * `src/server/run-safety-budgets.ts` with strict `prod_readonly` enforcement (zero mutating
 * or unauthorized probes; read-only GET/HEAD checks strictly bounded with truncation telemetry).
 */

import type { OracleSpec } from '../oracle-spec.ts'
import {
  AUTH_OR_BYPASS_HEADER_RE,
  flattenJson,
  hasTraversalOrSeparatorDifferential,
  normalizeRequestCarrier,
} from './reflection.ts'
import {
  decodeProtocolRequest,
  decodeProtocolResponse,
  isProtocolReadOperation,
  isSemanticDenial,
  isSemanticSuccess,
  protocolOperationsOverlapForPublicVeto,
  type DecodedRequest,
  type DecodedResponse,
  type ProtocolRequestInput,
  type ProtocolResponseInput,
} from '../protocol/operation-ir.ts'
import type { ActorIdentity, ImpactStep, RegisteredCanaryMarker } from '../oracle-invariants.ts'

export type PublicnessReplayEnvironmentMode = 'prod_readonly' | 'staging_isolated' | 'ephemeral_lab'

export interface PublicnessAssessment {
  public: boolean
  reason: string
  referenceId?: string
}

export interface PublicnessReplayTelemetry {
  readonly allowed: boolean
  readonly skippedReason:
    | 'budget_exhausted_run'
    | 'budget_exhausted_route'
    | 'prod_readonly_non_read_method'
    | 'non_read_method'
    | 'missing_run_id'
    | 'not_applicable'
    | null
  readonly truncated: boolean
  readonly runCount: number
  readonly runCap: number
  readonly routeCount: number
  readonly routeCap: number
  readonly environmentMode: PublicnessReplayEnvironmentMode
}

export interface PublicnessStageInput {
  readonly spec: OracleSpec
  readonly steps: readonly ImpactStep[]
  readonly probe?: ImpactStep | null
  readonly canaryMarkers?: ReadonlyArray<string | RegisteredCanaryMarker> | null
  /** Optional runtime canary matcher injected from `oracle-invariants.ts` to check global registered canaries. */
  readonly matchCanary?: (value: string, extra?: ReadonlyArray<string | RegisteredCanaryMarker> | null) => unknown
  /** Optional role differential flag (preserves existing role-differential exemption for BFLA). */
  readonly roleDifferential?: boolean
  /** Optional active replay budget ledger + environment mode for bounded GET/HEAD publicness checks. */
  readonly replayBudget?: PublicnessReplayBudgetLedger
  readonly runId?: string
  readonly environmentMode?: PublicnessReplayEnvironmentMode
  /**
   * Optional active unauthenticated replay probe executor invoked ONLY when `replayBudget.admit()`
   * returns `allowed: true` (`R3-17` B2b). Never invoked under `prod_readonly` for non-read methods
   * or after budget exhaustion.
   */
  readonly replayProbe?: (target: { method: string; route: string }) => ImpactStep | null
  /**
   * When `true` (default whenever `replayProbe` is supplied), denying an active replay via
   * `replayBudget.admit()` (`allowed: false`) fails closed (`passed: false`) instead of proceeding
   * with transcript-only evidence. Pass `false` explicitly to allow transcript-only pass on denial.
   */
  readonly failClosedOnReplayDenied?: boolean
}

export interface PublicnessStageResult {
  readonly required: boolean
  readonly executed: boolean
  readonly passed: boolean
  readonly public: boolean
  readonly specId: string
  readonly reason: string
  readonly referenceId?: string
  readonly replayExecuted?: boolean
  readonly replaySkipped?: boolean
  readonly replayTelemetry?: PublicnessReplayTelemetry
}

const SAFE_PUBLICNESS_REPLAY_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD'])
/** Ownership ids bind a principal; `author`/`subject` are display attribution unless email-, canary- or reference-bound. */
const PRINCIPAL_IDENTITY_FIELD_RE = /^(?:[a-z0-9]+[_-])*(?:owner(?:_?id)?|tenant(?:_?id)?|user(?:_?id)?|email|username|created_?by)$/i
const ATTRIBUTION_FIELD_RE = /^(?:[a-z0-9]+[_-])*(?:author|subject)$/i
const EMAIL_VALUE_RE = /^[^\s@]{1,64}@[^\s@]{1,128}\.[a-z]{2,24}$/i

function isSuccessStatus(status: number | null | undefined): boolean {
  return typeof status === 'number' && status >= 200 && status < 300
}

function toStepReqInput(step: ImpactStep): ProtocolRequestInput {
  return {
    origin: step.origin,
    method: step.method,
    path: step.pathAndQuery ?? step.route ?? '/',
    headers: step.requestHeaders ?? undefined,
    body: step.requestJson !== undefined ? step.requestJson : step.requestBody,
  }
}

function toStepResInput(step: ImpactStep): ProtocolResponseInput {
  return {
    status: step.status ?? 0,
    headers: step.responseHeaders ?? undefined,
    body: typeof step.body === 'string' ? step.body : undefined,
    json: step.json,
  }
}

function decodeStepRequest(step: ImpactStep): DecodedRequest {
  return decodeProtocolRequest(toStepReqInput(step))
}

function decodeStepResponse(step: ImpactStep, dReq?: DecodedRequest): DecodedResponse {
  return decodeProtocolResponse(dReq ?? decodeStepRequest(step), toStepResInput(step))
}

function isStepReadOp(step: ImpactStep, dReq?: DecodedRequest): boolean {
  return isProtocolReadOperation(dReq ?? decodeStepRequest(step))
}

function isStepSemanticSuccess(step: ImpactStep, dReq?: DecodedRequest): boolean {
  if (!isSuccessStatus(step.status)) return false
  const req = dReq ?? decodeStepRequest(step)
  const res = decodeStepResponse(step, req)
  return req.transport === 'rest' ? !isSemanticDenial(res) : isSemanticSuccess(res)
}

function isAnonPublicCandidateSuccess(step: ImpactStep, dReq?: DecodedRequest): boolean {
  if (!isSuccessStatus(step.status)) return false
  const req = dReq ?? decodeStepRequest(step)
  const res = decodeStepResponse(step, req)
  if (req.transport === 'rest') return !isSemanticDenial(res)
  if (req.transport === 'graphql' || req.transport === 'trpc' || req.transport === 'jsonrpc') {
    return isSemanticSuccess(res) || res.hasSubstantiveData
  }
  return isSemanticSuccess(res)
}

function normRoute(step: Pick<ImpactStep, 'route' | 'pathAndQuery'>): string {
  const raw = step.route ?? step.pathAndQuery ?? ''
  return raw.split('?')[0]!.split('#')[0]!.replace(/\/+$/, '').toLowerCase()
}

function sameRouteSteps(a: ImpactStep, b: ImpactStep): boolean {
  const ar = normRoute(a)
  const br = normRoute(b)
  return ar !== '' && ar === br
}

/** Logical operation parity: multiplexed protocols scope owner-reference comparisons strictly to `operationKey`. */
function sameOperationSteps(a: ImpactStep, b: ImpactStep, aReq?: DecodedRequest, bReq?: DecodedRequest): boolean {
  const da = aReq ?? decodeStepRequest(a)
  const db = bReq ?? decodeStepRequest(b)
  if (da.transport !== 'rest' || db.transport !== 'rest') {
    return da.transport === db.transport && da.operationKey === db.operationKey
  }
  return sameRouteSteps(a, b)
}

/** B4: Anonymous public-route overlap check — splits batches, resolves GraphQL fragment spreads, and checks root-field overlap against probe data-bearing fields. */
function anonOverlapsProbeOperation(anonStep: ImpactStep, probe: ImpactStep, anonReq?: DecodedRequest, probeReq?: DecodedRequest): boolean {
  const da = anonReq ?? decodeStepRequest(anonStep)
  const db = probeReq ?? decodeStepRequest(probe)
  if (da.transport !== 'rest' || db.transport !== 'rest') {
    return protocolOperationsOverlapForPublicVeto(toStepReqInput(anonStep), toStepResInput(anonStep), toStepReqInput(probe), toStepResInput(probe))
  }
  return sameRouteSteps(anonStep, probe)
}

function stepActorTenants(actor: Pick<ActorIdentity, 'tenant' | 'tenants'>): Set<string> {
  const out = new Set<string>()
  if (actor.tenant) out.add(actor.tenant.toLowerCase())
  for (const t of actor.tenants ?? []) if (t) out.add(t.toLowerCase())
  return out
}

function stepActorsShareTenant(a: Pick<ActorIdentity, 'tenant' | 'tenants'>, b: Pick<ActorIdentity, 'tenant' | 'tenants'>): boolean {
  const left = stepActorTenants(a)
  if (left.size === 0) return false
  const right = stepActorTenants(b)
  for (const t of left) if (right.has(t)) return true
  return false
}

function deRedactIdentityValue(value: string): string {
  return value.replace(/\[persona:([a-z0-9_.-]+):secret\]/gi, '$1').toLowerCase()
}

function matchesLocalCanary(value: string, extra?: ReadonlyArray<string | RegisteredCanaryMarker> | null): boolean {
  if (!value || !extra || extra.length === 0) return false
  for (const raw of extra) {
    const needle = typeof raw === 'string' ? raw.trim() : raw.value.trim()
    if (needle && value.includes(needle)) return true
  }
  return false
}

export function isOwnerBoundIdentityLocal(
  leaf: string,
  value: string,
  reference: ImpactStep | null | undefined,
  canaryMarkers: ReadonlyArray<string | RegisteredCanaryMarker> | null | undefined,
  matchCanary?: (value: string, extra?: ReadonlyArray<string | RegisteredCanaryMarker> | null) => unknown,
): boolean {
  if (matchCanary ? matchCanary(value, canaryMarkers) !== null : matchesLocalCanary(value, canaryMarkers)) return true
  if (reference && reference.actor.handle === null) return false
  if (PRINCIPAL_IDENTITY_FIELD_RE.test(leaf)) return true
  if (ATTRIBUTION_FIELD_RE.test(leaf)) {
    const normalized = deRedactIdentityValue(value.trim())
    if (EMAIL_VALUE_RE.test(normalized)) return true
    if (reference) {
      const refHandle = reference.actor.handle?.toLowerCase() ?? null
      const refTenant = reference.actor.tenant?.toLowerCase() ?? null
      if ((refHandle !== null && normalized === refHandle) || (refTenant !== null && normalized === refTenant)) return true
    }
  }
  return false
}

function payloadKey(step: ImpactStep): string | null {
  if (step.json !== undefined && step.json !== null && typeof step.json === 'object') {
    const flat = flattenJson(step.json)
    if (flat.size === 0) return null
    return `json:${[...flat.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([k, v]) => `${k}=${v}`).join('\u0000')}`
  }
  if (typeof step.body === 'string' && step.body.trim().length > 0) return `body:${step.body.trim()}`
  return null
}

function listingLeaves(steps: readonly ImpactStep[]): Set<string> {
  const leaves = new Set<string>()
  for (const step of steps) {
    const dReq = decodeStepRequest(step)
    if (!isStepReadOp(step, dReq) || !isStepSemanticSuccess(step, dReq) || step.json === undefined) continue
    const flat = flattenJson(step.json)
    if (![...flat.keys()].some(path => path.includes('['))) continue
    for (const path of flat.keys()) {
      const leaf = (path.replace(/\[\d+\]/g, '').split('.').pop() ?? '').toLowerCase()
      if (leaf) leaves.add(leaf)
    }
  }
  return leaves
}

function hasPayload(step: ImpactStep): boolean {
  if (step.json !== undefined && step.json !== null) return true
  return typeof step.body === 'string' && step.body.trim().length > 0
}

const leafOf = (path: string): string => path.replace(/\[\d+\]/g, '').split('.').pop() ?? ''
const OWNER_LEAF_RE = /^(?:[a-z0-9]+[_-])*(?:owner|user|created_?by|author|email|username)(?:_?id)?$/i
const ID_OR_SCOPE_LEAF_RE = /^(?:[a-z0-9]+[_-])*(?:slug|tenant|org|__typename)$|(?:id|uuid)$/i
const DENIAL_PHRASE_RE = /\b(?:not found|forbidden|denied|unauthori[sz]ed|not (?:allowed|permitted)|no access)\b/i

/** RT-authz #6: every owner/user/author leaf of the served record names the probe actor (an owner self-read). */
export function probeOwnsServedRecord(probe: Pick<ImpactStep, 'json' | 'actor'>): boolean {
  const me = isAnonymousActor(probe.actor) ? '' : (probe.actor.handle ?? '').toLowerCase()
  const owners = probe.json && typeof probe.json === 'object' ? [...flattenJson(probe.json)].filter(([p, v]) =>
    /^(?:[a-z0-9]+[_-])*(?:owner|user|created_?by|author)(?:_?id)?$/i.test(leafOf(p)) && !/^(?:|null)$/.test(v.trim())) : []
  return me !== '' && owners.length > 0 && owners.every(([, v]) => deRedactIdentityValue(v.trim()) === me)
}

/** R3-05 review: a 2xx denial/error envelope (`ok:false`, `errors[]` without data) or null `data`/`result` serves no record. */
export function stepServesRecord(step: ImpactStep): boolean {
  const j = (step.json ?? {}) as { data?: unknown; result?: unknown }, out = decodeStepResponse(step).outcome
  return isSuccessStatus(step.status) && j.data !== null && j.result !== null && (out === 'ok' || (out === 'error' &&
    [j.data, j.result].some(v => !!v && typeof v === 'object' && Object.values(v).some(x => x !== null))))
}

/**
 * RT-authz #2: a cross-tenant 2xx discloses a record only as a semantic success carrying >= 1 content value (another
 * principal's identity counts; ids / tenant scope, denial phrases, the probe's own identity and request echoes do not).
 */
export function crossTenantReadBindsVictimRecord(probe: ImpactStep): { bound: boolean; reason: string } {
  if (!stepServesRecord(probe)) return { bound: false, reason: 'the probe 2xx is a semantic denial/error envelope, not a served record' }
  const echo = normalizeRequestCarrier({ pathAndQuery: probe.pathAndQuery ?? probe.route ?? null, requestJson: probe.requestJson,
    requestBody: probe.requestBody ?? null }, { strictJson: false }).combinedDecoded.toLowerCase()
  const own = new Set([probe.actor.handle, ...stepActorTenants(probe.actor)].map(v => (v ?? '').toLowerCase()))
  const served = probe.json && typeof probe.json === 'object' ? [...flattenJson(probe.json)].some(([path, raw]) => {
    const v = raw.trim().toLowerCase()
    return (OWNER_LEAF_RE.test(leafOf(path)) || !ID_OR_SCOPE_LEAF_RE.test(leafOf(path))) && !/^(?:0|null|true|false|undefined)?$/.test(v) &&
      !own.has(v) && !echo.includes(v) && !DENIAL_PHRASE_RE.test(v)
  }) : !/^\s*$/.test(probe.body ?? '') && !DENIAL_PHRASE_RE.test(probe.body ?? '')
  return { bound: served, reason: 'the probe 2xx carries no record content (only ids, attribution, a denial phrase or request echoes)' }
}

export function isAnonymousActor(actor: ActorIdentity): boolean {
  const handle = (actor.handle ?? '').trim().toLowerCase()
  const hasHandle = handle.length > 0 && !/^(?:anonymous|anon|unauthenticated|none|public)$/.test(handle)
  return !hasHandle && (actor.tenant ?? null) === null
}

/** True when an `OracleSpec` declares `publicnessPolicy: 'non_public_required'`. */
export function specRequiresNonPublic(spec: OracleSpec): boolean {
  return spec.publicnessPolicy === 'non_public_required'
}

/**
 * Core evidence-based publicness assessor (`assessPublicness`, moved from `oracle-invariants.ts` into `proof-kernel/publicness.ts`).
 * A surface readable without authentication, or one where a non-owner receives a payload identical
 * to the owner reference (without binding an owner-scoped identity or canary), is publicly readable.
 */
export function assessPublicness(args: {
  steps: readonly ImpactStep[]
  probe: ImpactStep
  canaryMarkers?: ReadonlyArray<string | RegisteredCanaryMarker> | null
  matchCanary?: (value: string, extra?: ReadonlyArray<string | RegisteredCanaryMarker> | null) => unknown
}): PublicnessAssessment {
  const { steps, probe, canaryMarkers, matchCanary } = args
  const probeReq = decodeStepRequest(probe)
  if (!isStepReadOp(probe, probeReq) || !isStepSemanticSuccess(probe, probeReq)) return { public: false, reason: '' }
  const sameRouteReads = steps.filter(step => {
    if (step === probe || step.json === undefined || step.json === null) return false
    const stepReq = decodeStepRequest(step)
    return isStepReadOp(step, stepReq) && isStepSemanticSuccess(step, stepReq) && sameOperationSteps(step, probe, stepReq, probeReq)
  })
  const anonymousRead = [probe, ...steps.filter(step => {
    if (step === probe || step.json === undefined || step.json === null) return false
    const stepReq = decodeStepRequest(step)
    return isStepReadOp(step, stepReq) && isAnonPublicCandidateSuccess(step, stepReq) && anonOverlapsProbeOperation(step, probe, stepReq, probeReq)
  })].find(step => isAnonymousActor(step.actor) && step.json !== undefined && step.json !== null)
  if (anonymousRead) {
    return {
      public: true,
      referenceId: anonymousRead.id,
      reason: `an unauthenticated caller was served a payload on the same ${probeReq.transport !== 'rest' ? `operation (${probeReq.operationKey})` : 'route'} (${anonymousRead.id}), so the surface is publicly readable`,
    }
  }
  const probeKey = payloadKey(probe)
  if (!probeKey && probe.json === undefined) return { public: false, reason: '' }
  const references = sameRouteReads.filter(step =>
    step.arm === 'control' &&
    step.actor.handle !== probe.actor.handle &&
    (step.json !== undefined || typeof step.body === 'string') &&
    (step.pathAndQuery === undefined || probe.pathAndQuery === undefined || step.pathAndQuery === probe.pathAndQuery))
  if (references.length === 0) return { public: false, reason: '' }
  const controlFlats = sameRouteReads
    .filter(step => step.arm === 'control' && step.json !== undefined && step.json !== null && typeof step.json === 'object')
    .map(step => flattenJson(step.json))
  const listing = listingLeaves(steps)
  const probeFlat = probe.json !== undefined && probe.json !== null && typeof probe.json === 'object' ? flattenJson(probe.json) : null
  for (const reference of references) {
    if (stepActorsShareTenant(probe.actor, reference.actor)) continue
    const same = payloadKey(reference) === probeKey
    let differingOnlyPublic = false
    if (!same) {
      if (!probeFlat) continue
      const referenceFlat = reference.json !== undefined && reference.json !== null && typeof reference.json === 'object'
        ? flattenJson(reference.json)
        : null
      if (!referenceFlat) continue
      const differing = new Set<string>()
      for (const [path, value] of probeFlat) if (referenceFlat.get(path) !== value) differing.add(path)
      for (const path of referenceFlat.keys()) if (!probeFlat.has(path)) differing.add(path)
      const leaves = [...differing].map(path => (path.replace(/\[\d+\]/g, '').split('.').pop() ?? '').toLowerCase())
      differingOnlyPublic = differing.size > 0 && leaves.every(leaf => listing.has(leaf)) && !leaves.some(leaf => PRINCIPAL_IDENTITY_FIELD_RE.test(leaf))
      if (!differingOnlyPublic) continue
    }
    const ownerBound = probeFlat
      ? [...probeFlat.entries()].some(([path, value]) => {
        if (!value || value === 'null') return false
        if (!controlFlats.some(flat => flat.get(path) === value)) return false
        const leaf = (path.replace(/\[\d+\]/g, '').split('.').pop() ?? '').toLowerCase()
        return isOwnerBoundIdentityLocal(leaf, value, reference, canaryMarkers, matchCanary)
      })
      : false
    if (ownerBound) continue
    return {
      public: true,
      referenceId: reference.id,
      reason: differingOnlyPublic
        ? `the ${probe.actor.handle ? 'non-owner' : 'anonymous'} response matches the owner reference ${reference.id} on the same route except for fields the public listing already exposes, so the resource is publicly readable (publicness), not an access-control crossing`
        : `the ${probe.actor.handle ? 'non-owner' : 'anonymous'} response is identical to the owner reference ${reference.id} on the same route, so the resource is publicly readable (publicness), not an access-control crossing`,
    }
  }
  return { public: false, reason: '' }
}

const PUBLICNESS_RUN_CAP_DEFAULT = 64
const PUBLICNESS_RUN_CAP_CEILING = 512
const PUBLICNESS_ROUTE_CAP_DEFAULT = 2
const PUBLICNESS_ROUTE_CAP_CEILING = 8
const PUBLICNESS_RUN_CAP_ENV_KEY = 'KOVO_MAX_PUBLICNESS_REPLAYS_PER_RUN'
const PUBLICNESS_ROUTE_CAP_ENV_KEY = 'KOVO_MAX_PUBLICNESS_REPLAYS_PER_ROUTE'

function resolvePureBoundedCap(
  override: number | undefined,
  envKey: string,
  defaultVal: number,
  ceiling: number,
  env?: Readonly<Record<string, string | undefined>>,
): number {
  const fromOverride = typeof override === 'number' && Number.isFinite(override) ? Math.floor(override) : undefined
  const rawEnv = env?.[envKey]
  const fromEnv = rawEnv !== undefined && /^\d+$/.test(rawEnv.trim()) ? Number(rawEnv.trim()) : undefined
  const chosen = fromOverride ?? fromEnv ?? defaultVal
  return Math.max(0, Math.min(ceiling, chosen))
}

/**
 * Per-run, per-route finite budget ledger for active publicness replay probes (`R3-17`).
 * Pure kernel implementation (Cut C2: zero module-level mutable state, zero disposer I/O imports);
 * strictly respects `prod_readonly` (zero mutating/non-read publicness probes; bounded GET/HEAD
 * probes with structured truncation telemetry).
 */
export class PublicnessReplayBudgetLedger {
  private readonly runCounts = new Map<string, number>()
  private readonly routeCounts = new Map<string, number>()
  private readonly env?: Readonly<Record<string, string | undefined>>
  private readonly maxPerRunOverride?: number
  private readonly maxPerRouteOverride?: number

  constructor(options: {
    maxPerRun?: number
    maxPerRoute?: number
    env?: Readonly<Record<string, string | undefined>>
  } = {}) {
    this.maxPerRunOverride = options.maxPerRun
    this.maxPerRouteOverride = options.maxPerRoute
    this.env = options.env
  }

  private resolveCaps(): { runCap: number; routeCap: number } {
    return {
      runCap: resolvePureBoundedCap(
        this.maxPerRunOverride,
        PUBLICNESS_RUN_CAP_ENV_KEY,
        PUBLICNESS_RUN_CAP_DEFAULT,
        PUBLICNESS_RUN_CAP_CEILING,
        this.env,
      ),
      routeCap: resolvePureBoundedCap(
        this.maxPerRouteOverride,
        PUBLICNESS_ROUTE_CAP_ENV_KEY,
        PUBLICNESS_ROUTE_CAP_DEFAULT,
        PUBLICNESS_ROUTE_CAP_CEILING,
        this.env,
      ),
    }
  }

  /** Attempt to admit a single publicness replay request for `(runId, method, route, environmentMode)`. */
  admit(input: {
    runId: string
    method: string
    route: string
    environmentMode?: PublicnessReplayEnvironmentMode
  }): PublicnessReplayTelemetry {
    const environmentMode: PublicnessReplayEnvironmentMode = input.environmentMode ?? 'prod_readonly'
    const { runCap, routeCap } = this.resolveCaps()
    const runKey = input.runId.trim()
    if (!runKey) {
      return {
        allowed: false,
        skippedReason: 'missing_run_id',
        truncated: false,
        runCount: 0,
        runCap,
        routeCount: 0,
        routeCap,
        environmentMode,
      }
    }
    const routeKey = `${runKey}::${input.route.split('?')[0]!.replace(/\/+$/, '').toLowerCase() || '/'}`
    const runCount = this.runCounts.get(runKey) ?? 0
    const routeCount = this.routeCounts.get(routeKey) ?? 0
    const upperMethod = input.method.trim().toUpperCase()

    if (!SAFE_PUBLICNESS_REPLAY_METHODS.has(upperMethod)) {
      return {
        allowed: false,
        skippedReason: environmentMode === 'prod_readonly' ? 'prod_readonly_non_read_method' : 'non_read_method',
        truncated: false,
        runCount,
        runCap,
        routeCount,
        routeCap,
        environmentMode,
      }
    }
    if (runCount >= runCap) {
      return {
        allowed: false,
        skippedReason: 'budget_exhausted_run',
        truncated: true,
        runCount,
        runCap,
        routeCount,
        routeCap,
        environmentMode,
      }
    }
    if (routeCount >= routeCap) {
      return {
        allowed: false,
        skippedReason: 'budget_exhausted_route',
        truncated: true,
        runCount,
        runCap,
        routeCount,
        routeCap,
        environmentMode,
      }
    }
    this.runCounts.set(runKey, runCount + 1)
    this.routeCounts.set(routeKey, routeCount + 1)
    return {
      allowed: true,
      skippedReason: null,
      truncated: false,
      runCount: runCount + 1,
      runCap,
      routeCount: routeCount + 1,
      routeCap,
      environmentMode,
    }
  }

  getRunUsage(runId: string): number {
    const key = runId.trim()
    return key ? (this.runCounts.get(key) ?? 0) : 0
  }

  delete(runId?: string): void {
    if (runId === undefined) {
      this.runCounts.clear()
      this.routeCounts.clear()
      return
    }
    const key = runId.trim()
    if (!key) return
    this.runCounts.delete(key)
    for (const rk of [...this.routeCounts.keys()]) {
      if (rk.startsWith(`${key}::`)) this.routeCounts.delete(rk)
    }
  }
}

const SIGNED_OR_BYPASS_QUERY_RE = /[?&](?:sig|signature|hmac|mac|token|jwt|auth|access_token|id_token|api_key|apikey|x-amz-signature|x-goog-signature|bypass|impersonate|as_user)=/i

function stepCarriesAuthOrSignatureArtifact(step: ImpactStep): boolean {
  if (!isAnonymousActor(step.actor)) return true
  if (['cookie', 'bearer', 'header'].includes(step.actor.auth)) return true
  for (const [k, v] of Object.entries(step.requestHeaders ?? {})) {
    if (AUTH_OR_BYPASS_HEADER_RE.test(k.trim()) && v.trim().length > 0) return true
  }
  if (step.pathAndQuery && SIGNED_OR_BYPASS_QUERY_RE.test(step.pathAndQuery)) return true
  return false
}

function hasAnonymousSameRoutePublicAccess(
  spec: OracleSpec,
  steps: readonly ImpactStep[],
  probe: ImpactStep,
): { public: boolean; referenceId?: string; reason: string } {
  const probeRoute = normRoute(probe)
  const probeReq = decodeStepRequest(probe)
  if (!probeRoute || !isStepSemanticSuccess(probe, probeReq)) return { public: false, reason: '' }
  const probeOpLabel = probeReq.transport !== 'rest' ? probeReq.operationKey : probeRoute
  const probeKey = payloadKey(probe)
  const isUnauthBypassSurface =
    spec.id === 'impact:signed_url_mint' ||
    spec.id === 'auth_bypass' ||
    spec.id === 'v8:cryptographic_scope_replay'
  const isV8OrSignedOrDisclosure =
    spec.kind === 'v8_family' ||
    isUnauthBypassSurface ||
    spec.id === 'impact:disclosure'
  if (!isV8OrSignedOrDisclosure) return { public: false, reason: '' }

  const probeCarrier = spec.id === 'impact:signed_url_mint'
    ? normalizeRequestCarrier({
        pathAndQuery: probe.pathAndQuery ?? probe.route ?? null,
        requestJson: probe.requestJson,
        requestHeaders: probe.requestHeaders ?? null,
      })
    : null

  for (const step of steps) {
    if (step === probe || step.id === probe.id) continue
    const stepReq = decodeStepRequest(step)
    if (!isAnonPublicCandidateSuccess(step, stepReq)) continue
    if (!anonOverlapsProbeOperation(step, probe, stepReq, probeReq)) continue
    if (stepCarriesAuthOrSignatureArtifact(step)) continue
    if (!hasPayload(step)) continue
    const sameVerb = step.method.toUpperCase() === probe.method.toUpperCase()
    const readAccess = isStepReadOp(step, stepReq)
    if (!sameVerb && !readAccess) continue
    // On `impact:signed_url_mint` key-traversal proofs, the benign baseline may be an unauthenticated
    // upload-URL mint when the probe explicitly introduces a path traversal / separator differential
    // over that baseline. Any non-traversal bare-anonymous 2xx mint still proves publicness (`R3-17` B2c).
    if (spec.id === 'impact:signed_url_mint' && probeCarrier) {
      const stepCarrier = normalizeRequestCarrier({
        pathAndQuery: step.pathAndQuery ?? step.route ?? null,
        requestJson: step.requestJson,
        requestHeaders: step.requestHeaders ?? null,
      })
      if (hasTraversalOrSeparatorDifferential(stepCarrier, probeCarrier, 'single_param')) continue
    }
    const anonKey = payloadKey(step)
    const bodyMatches = Boolean(probeKey && anonKey && probeKey === anonKey)
    // R3-17 B2c: For signed-URL minting, auth_bypass, and cryptographic_scope_replay, any bare-anonymous
    // same-operation same-verb 2xx with a non-empty payload proves public access even when each minted token/URL differs.
    if (readAccess || bodyMatches || (isUnauthBypassSurface && sameVerb)) {
      return {
        public: true,
        referenceId: step.id,
        reason: `${spec.id} dismissed (publicness): bare unauthenticated ${step.method.toUpperCase()} exchange ${step.id} succeeded with ${step.status} on ${probeOpLabel}, proving the surface is publicly accessible.`,
      }
    }
  }
  return { public: false, reason: '' }
}

function checkRecordedStepsPublicness(
  input: PublicnessStageInput,
  steps: readonly ImpactStep[],
  probe: ImpactStep,
): { public: boolean; reason: string; referenceId?: string } {
  const probeMayBeUnauthenticatedBypass =
    input.spec.id === 'auth_bypass' ||
    input.spec.id === 'v8:cryptographic_scope_replay' ||
    input.spec.id === 'impact:signed_url_mint'
  if (!probeMayBeUnauthenticatedBypass) {
    const core = assessPublicness({
      steps,
      probe,
      canaryMarkers: input.canaryMarkers,
      matchCanary: input.matchCanary,
    })
    if (core.public) {
      return {
        public: true,
        reason: `${input.spec.id} dismissed (publicness): ${core.reason}.`,
        ...(core.referenceId ? { referenceId: core.referenceId } : {}),
      }
    }
  }
  return hasAnonymousSameRoutePublicAccess(input.spec, steps, probe)
}

/**
 * Single `must_be_non_public` kernel stage (`R3-17`).
 * Executes for EVERY boundary spec declaring `publicnessPolicy: 'non_public_required'`
 * (`authorization`, `bfla`, `disclosure`, `signed_url_mint`, `auth_bypass`, `v8:dual_tenant_abac`,
 * `v8:temporal_revocation`, `v8:cryptographic_scope_replay`, `v8:cross_surface_pivot`).
 * Fails closed whenever no 2xx probe can be resolved or when active replay is required and denied.
 */
export function evaluateMustBeNonPublicStage(input: PublicnessStageInput): PublicnessStageResult {
  if (!specRequiresNonPublic(input.spec)) {
    return {
      required: false,
      executed: true,
      passed: true,
      public: false,
      specId: input.spec.id,
      reason: 'Spec does not require non-publicness.',
    }
  }

  const probe = input.probe ?? input.steps.find(s => s.arm === 'probe' && isStepSemanticSuccess(s)) ?? null
  if (!probe) {
    return {
      required: true,
      executed: true,
      passed: false,
      public: false,
      specId: input.spec.id,
      reason: `${input.spec.id} rejected (must_be_non_public): no 2xx probe step available for required non-publicness check (fail-closed).`,
    }
  }

  let replayTelemetry: PublicnessReplayTelemetry | undefined
  let replayExecuted = false
  let replaySkipped = false
  let evaluatedSteps: readonly ImpactStep[] = input.steps

  if (input.replayBudget && (input.replayProbe || input.runId)) {
    replayTelemetry = input.replayBudget.admit({
      runId: input.runId ?? '',
      method: probe.method,
      route: probe.route ?? probe.pathAndQuery ?? '/',
      environmentMode: input.environmentMode ?? 'prod_readonly',
    })
    if (!replayTelemetry.allowed) {
      replaySkipped = true
      const failClosedOnDenied = input.failClosedOnReplayDenied ?? Boolean(input.replayProbe)
      if (failClosedOnDenied) {
        return {
          required: true,
          executed: true,
          passed: false,
          public: false,
          specId: input.spec.id,
          reason: `${input.spec.id} rejected (must_be_non_public): active publicness replay denied (${replayTelemetry.skippedReason ?? 'budget_denied'}).`,
          replayExecuted: false,
          replaySkipped: true,
          replayTelemetry,
        }
      }
    } else if (input.replayProbe) {
      const replayedStep = input.replayProbe({
        method: probe.method,
        route: probe.route ?? probe.pathAndQuery ?? '/',
      })
      replayExecuted = true
      if (replayedStep) {
        evaluatedSteps = [...input.steps, replayedStep]
      }
    }
  }

  if (!input.roleDifferential) {
    const verdict = checkRecordedStepsPublicness(input, evaluatedSteps, probe)
    if (verdict.public) {
      return {
        required: true,
        executed: true,
        passed: false,
        public: true,
        specId: input.spec.id,
        reason: verdict.reason,
        ...(verdict.referenceId ? { referenceId: verdict.referenceId } : {}),
        ...(replayTelemetry ? { replayExecuted, replaySkipped, replayTelemetry } : {}),
      }
    }
  }

  return {
    required: true,
    executed: true,
    passed: true,
    public: false,
    specId: input.spec.id,
    reason: replaySkipped
      ? `Non-publicness stage passed on recorded transcript (active replay skipped: ${replayTelemetry?.skippedReason ?? 'denied'}).`
      : 'Non-publicness stage passed.',
    ...(replayTelemetry ? { replayExecuted, replaySkipped, replayTelemetry } : {}),
  }
}
