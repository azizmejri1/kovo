/**
 * Proof Kernel — budgeted publicness (`must_be_non_public`) stage (`R3-17`) for every `non_public_required` spec,
 * plus its run-safety-budgeted replay ledger (`prod_readonly`: bounded GET/HEAD only).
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
import { hasSubstantiveJson, isSubstantiveMetaKey } from '../kernel/fact-graph/predicates.ts'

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
  /** Global registered-canary matcher (injected by `oracle-invariants.ts`). */
  readonly matchCanary?: (value: string, extra?: ReadonlyArray<string | RegisteredCanaryMarker> | null) => unknown
  /** Keeps the BFLA role-differential exemption. */
  readonly roleDifferential?: boolean
  /** Replay budget + environment mode for bounded GET/HEAD checks. */
  readonly replayBudget?: PublicnessReplayBudgetLedger
  readonly runId?: string
  readonly environmentMode?: PublicnessReplayEnvironmentMode
  /** Unauthenticated replay executor, invoked ONLY when `replayBudget.admit()` allows it (`R3-17` B2b). */
  readonly replayProbe?: (target: { method: string; route: string }) => ImpactStep | null
  /** Default `true` with `replayProbe`: a denied replay admit fails closed; `false` allows a transcript-only pass. */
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

/** B4: anonymous public-route overlap (batches split, fragments resolved, root fields vs probe data fields). */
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
  reference: Pick<ImpactStep, 'actor'> | null | undefined,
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

const leafOf = (path: string): string => path.replace(/\[\d*\]/g, '').split('.').pop() ?? ''
const TRIVIAL_VALUES: ReadonlySet<string> = new Set(['', '0', 'null', 'true', 'false', 'undefined'])
/** Not trivial and not a bare denial token (whitespace-insensitive). */
const isContentValue = (v: string): boolean => !TRIVIAL_VALUES.has(v) && hasSubstantiveJson(v.replace(/\s+/g, ''))
const normVal = (v: string | null | undefined): string => deRedactIdentityValue((v ?? '').trim())
/** De-redacted scalar leaf values of a JSON payload (`[[indexFreePath, value]]`). */
const leaves = (json: unknown): [string, string][] => json && typeof json === 'object'
  ? [...flattenJson(json)].map(([p, v]) => [p.replace(/\[\d+\]/g, '[]'), normVal(v)]) : []
const served = (st: ImpactStep): string[] => (isSuccessStatus(st.status) ? leaves(st.json).map(([, v]) => v) : [])
const tenantsOf = (steps: readonly ImpactStep[]): string[] => steps.flatMap(st => [...stepActorTenants(st.actor)])
const requestEcho = (st: ImpactStep): string => normalizeRequestCarrier({ pathAndQuery: st.pathAndQuery ?? st.route ?? null,
  requestJson: st.requestJson, requestBody: st.requestBody ?? null }, { strictJson: false }).combinedDecoded.toLowerCase()

/**
 * Value-grounded victim set (no field names): victim handles + values served to a victim that no probe-principal or
 * anonymous control also got, minus own handle, topology tenants and echoes. `addressed`: the probe's path/body targets one.
 */
function victimValues(probe: ImpactStep, steps: readonly ImpactStep[], isVictim: (a: ActorIdentity) => boolean) {
  const own = new Set([normVal(probe.actor.handle), ...tenantsOf(steps)]), seen = new Set<string>(), out = new Set<string>()
  for (const st of steps.filter(x => x !== probe)) {
    const text = st.json === undefined && isSuccessStatus(st.status) ? [normVal(st.body)] : []
    if (isVictim(st.actor)) for (const v of [normVal(st.actor.handle), ...served(st), ...text]) out.add(v)
    else if (st.arm === 'control') for (const v of served(st)) seen.add(v)
  }
  const only = [...out].filter(v => isContentValue(v) && !own.has(v) && !seen.has(v)), echo = requestEcho(probe)
  const tokens = new Set([...(probe.pathAndQuery ?? probe.route ?? '').split(/[/?&=#;]/), ...leaves(probe.requestJson).map(([, v]) => v)].map(normVal))
  return { values: new Set(only.filter(v => !echo.includes(v))), addressed: only.some(v => tokens.has(v)) }
}

/** RT-authz #6 (self-read): the record carries the probe persona's own handle value and no value bound to another persona. */
export function probeOwnsServedRecord(probe: ImpactStep, steps: readonly ImpactStep[]): boolean {
  const me = isAnonymousActor(probe.actor) ? '' : normVal(probe.actor.handle), got = leaves(probe.json).map(([, v]) => v)
  const victim = victimValues(probe, steps, a => !isAnonymousActor(a) && normVal(a.handle) !== me).values
  return me !== '' && got.includes(me) && !got.some(v => victim.has(v))
}

/** RT-authz #4: the record carries the probe's own tenant value and no other tenant (topology or own-tenant column) value. */
export function responseScopedToOwnTenant(probe: ImpactStep, steps: readonly ImpactStep[], resourceTenant?: string | null): boolean {
  const own = stepActorTenants(probe.actor), got = leaves(probe.json).map(([, v]) => v), all = new Set([normVal(resourceTenant), ...tenantsOf(steps)])
  return got.some(v => own.has(v)) && !got.some(v => all.has(v) && !own.has(v)) && [...tenantColumnValues(probe.json, own)].every(v => own.has(v))
}

/** RT-authz #7: tenant-wide (non-principal) values: topology tenants, request echoes, values a peer/anonymous control got. */
export function isTenantWideValue(probe: ImpactStep, steps: readonly ImpactStep[], resourceTenant?: string | null): (value: string) => boolean {
  const echo = requestEcho(probe), wide = new Set([normVal(resourceTenant), ...tenantsOf(steps), ...steps.flatMap(st => st !== probe &&
    st.arm === 'control' && (isAnonymousActor(st.actor) || stepActorsShareTenant(st.actor, probe.actor)) ? served(st) : [])])
  return value => wide.has(normVal(value)) || echo.includes(normVal(value))
}

/** Values at every index-free position holding one of `anchors` (a collection's tenant column, located by value). */
export function tenantColumnValues(json: unknown, anchors: ReadonlySet<string>): Set<string> {
  const flat = leaves(json), cols = new Set(flat.filter(([p, v]) => p.includes('[]') && anchors.has(v)).map(([p]) => p))
  return new Set(flat.filter(([p, v]) => cols.has(p) && !TRIVIAL_VALUES.has(v)).map(([, v]) => v))
}

/** R3-05 review: a 2xx denial/error envelope (`ok:false`, `errors[]` without data) or null `data`/`result` serves no record. */
export function stepServesRecord(step: ImpactStep): boolean {
  const j = (step.json ?? {}) as { data?: unknown; result?: unknown }, out = decodeStepResponse(step).outcome
  return isSuccessStatus(step.status) && j.data !== null && j.result !== null && (out === 'ok' || (out === 'error' &&
    [j.data, j.result].some(v => !!v && typeof v === 'object' && Object.values(v).some(x => x !== null))))
}

/**
 * RT-authz #2: a served cross-tenant record binds the victim only via a non-envelope content value that is victim-bound
 * (handle, victim-tenant canary, victim-control-only value) or, when the probe addressed a victim-only id, any non-echo,
 * non-tenant-wide content value. Envelope keys and GraphQL reserved `__` fields are protocol structure, not content.
 */
export function crossTenantReadBindsVictimRecord(probe: ImpactStep, ctx: {
  steps: readonly ImpactStep[]
  canaryMarkers?: ReadonlyArray<string | RegisteredCanaryMarker> | null
  matchCanary?: (value: string, extra?: ReadonlyArray<string | RegisteredCanaryMarker> | null) => RegisteredCanaryMarker | null
}): { bound: boolean; reason: string } {
  if (!stepServesRecord(probe)) return { bound: false, reason: 'the probe 2xx is a semantic denial/error envelope, not a served record' }
  const own = stepActorTenants(probe.actor), echo = requestEcho(probe), wide = isTenantWideValue(probe, ctx.steps), body = normVal(probe.body)
  const { values, addressed } = victimValues(probe, ctx.steps, a =>
    !isAnonymousActor(a) && a.handle !== probe.actor.handle && !stepActorsShareTenant(a, probe.actor))
  const canary = (v: string): boolean => { const t = normVal(ctx.matchCanary?.(v, ctx.canaryMarkers)?.tenant); return t !== '' && !own.has(t) }
  const binds = (v: string): boolean => isContentValue(v) && !echo.includes(v) && (values.has(v) || canary(v) || (addressed && !wide(v)))
  const bound = probe.json && typeof probe.json === 'object'
    ? leaves(probe.json).some(([p, v]) => { const k = leafOf(p); return !k.startsWith('__') && !isSubstantiveMetaKey(k) && binds(v) })
    : binds(body) || [...values].some(v => v.length >= 4 && body.includes(v))
  return { bound, reason: 'the probe 2xx carries no record content bound to the victim (only metadata, own identity, denial tokens or echoes)' }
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
 * Evidence-based publicness: a surface readable without authentication, or one where a non-owner receives the owner
 * reference's payload (without binding an owner-scoped identity or canary), is publicly readable.
 */
export function assessPublicness(args: {
  steps: readonly ImpactStep[]
  probe: ImpactStep
  canaryMarkers?: ReadonlyArray<string | RegisteredCanaryMarker> | null | undefined
  matchCanary?: ((value: string, extra?: ReadonlyArray<string | RegisteredCanaryMarker> | null) => unknown) | undefined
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

/** Per-run, per-route finite publicness replay budget (`R3-17`; pure, Cut C2; `prod_readonly`: bounded GET/HEAD only). */
export class PublicnessReplayBudgetLedger {
  private readonly runCounts = new Map<string, number>()
  private readonly routeCounts = new Map<string, number>()
  private readonly env?: Readonly<Record<string, string | undefined>> | undefined
  private readonly maxPerRunOverride?: number | undefined
  private readonly maxPerRouteOverride?: number | undefined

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
    // signed_url_mint: an anonymous baseline mint is benign only under a probe traversal/separator differential (B2c).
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
    // B2c: on unauth-bypass surfaces a same-verb anonymous 2xx payload proves public access even if minted tokens differ.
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
 * `must_be_non_public` stage (`R3-17`) for every `non_public_required` spec (authorization, bfla, disclosure,
 * signed_url_mint, auth_bypass, v8 tenancy/revocation/scope-replay/pivot). Fails closed without a 2xx probe or on denied replay.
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
