/**
 * In-product deterministic closed loop.
 *
 * The benchmark pipeline proved that risk-ranked differential probing plus declarative replay
 * verification can find real vulnerabilities without a model. This module moves that loop into the
 * product engine: it risk-ranks the discovered surface, enumerates generic hypotheses from route
 * and parameter shapes, harvests identifiers/fields from the target's own responses, runs the
 * benign differential probes from `surface-engine.ts`, synthesizes identifier-bound
 * `DeclarativeReplaySpec`s, and lets the normal `verifyReplaySpec` decide. Only
 * ReplayVerifier-confirmed findings are handed to the persistence callback; signals that do not
 * replay are emitted as leads (facts), never as findings.
 *
 * Everything is bounded by a request cap, a wall-clock cap (inside the run budget), the run's
 * capability tier, assignment scope and the broker's RPS/destructive guards.
 */
import type { BrokerExchangeResult, Grant, RequestBroker } from '../../boundary/transport/broker.ts'
import type { CanaryBroker } from '../../boundary/transport/canary-broker.ts'
import { declarativeReplaySpecSchema } from '../../../replay-spec.ts'
import type { DeclarativeReplaySpec } from '../../../replay-spec.ts'
import { probeDifferential, responseSimilarity } from '../../surface-engine.ts'
import type { DifferentialProbeClass, DifferentialResult, ProbeDifferentialRequest, SurfaceParamLocation } from '../../surface-engine.ts'
import { assertNotRecipeWiredLegacyCall } from '../../verify/replay/replay-verifier.ts'
import type { ReplayVerificationResult, verifyReplaySpec } from '../../verify/replay/replay-verifier.ts'
import type { ScopedBrowser } from '../../boundary/browser/scoped-browser.ts'
import { normalizeEndpointTemplate } from '../../core/dedup/dedupe.ts'
import type { Store } from '../../store.ts'
import type { WorkerBackend } from '../../runtime/sandbox/worker-backend.ts'
import type { EngineEndpoint, EngineHypothesis, EngineParam, SynthesizedEngineSpec } from '../../floor-heuristics.ts'
import { TYPED_RECIPE_ASSERTION, planFloorCandidates, recipeSpecRecord, recipeVerificationResult, runPlannedRecipe, runTypedFloorSpec } from '../../verify/floor/floor-recipe-engine.ts'
import {
  CONSERVED_AMOUNT_FIELD_RE,
  CONSERVED_BALANCE_FIELD_RE,
  CONSERVED_ECHO_FIELD_RE,
  DYNAMIC_ID_SEGMENT_RE,
  hasDynamicIdSegment,
  IDENTITY_ASSUMPTION_ROUTE_RE,
  isIdentityAssignmentField,
  isSafeFieldName,
  isSafeResourceId,
  pathHasCommandHint,
  pathHasFileHint,
  pathHasNounSegment,
  pathHasPrivilegedHint,
  pathHasRedirectHint,
  pathHasSearchHint,
  pathHasTemplateHint,
  pathHasUrlHint,
  pathHasXmlHint,
  PLACEHOLDER_SEGMENT_RE,
  rolePrivilegeRank,
  SAFE_FIELD_NAME_RE,
  SAFE_RESOURCE_ID_RE,
  SENSITIVE_READ_ROUTE_RE,
  withoutIdentityFields,
} from '../../floor-heuristics.ts'
import { resolvePersonaIdentity, type RoleName } from '../../oracle-invariants.ts'
import { isDefaultLowPrivPersona, rankPersonasLowestPrivFirst } from '../../persona-privilege.ts'

export type { EngineEndpoint, EngineHypothesis, EngineParam } from '../../floor-heuristics.ts'
export {
  hasDynamicIdSegment,
  IDENTITY_ASSUMPTION_ROUTE_RE,
  isIdentityAssignmentField,
  pathHasCommandHint,
  pathHasFileHint,
  pathHasPrivilegedHint,
  pathHasRedirectHint,
  pathHasSearchHint,
  pathHasTemplateHint,
  pathHasUrlHint,
  pathHasXmlHint,
  withoutIdentityFields,
}

export const defaultEngineMaxRequests = 1800
export const defaultEngineMaxDurationMs = 240_000
export const defaultEngineMaxEndpoints = 120
export const defaultEngineMaxHypotheses = 120
export const defaultEnginePerProbeRequests = 28
/** Wall-clock safety margin over `maxDurationMs` for `--no-llm` runs (request-count driven). */
export const deterministicWallMarginMs = 120_000
/** Tight wall-clock safety margin for agentic Phase-A floor runs (never inflates 75s -> 195s). */
export const agenticFloorWallMarginMs = 15_000
/** Per-GET harvest timeout (ms) and max share of floor duration reserved for surface harvesting. */
export const harvestRequestTimeoutMs = 2_500
export const harvestDurationShare = 0.4

/** Compute floor hard-deadline margin: full 120s for `--no-llm`, <= 15s for bounded/agentic passes. */
export function resolveFloorWallMarginMs(maxDurationMs: number, explicitWallMarginMs?: number): number {
  if (typeof explicitWallMarginMs === 'number' && Number.isFinite(explicitWallMarginMs)) return Math.max(0, Math.floor(explicitWallMarginMs))
  return maxDurationMs < defaultEngineMaxDurationMs
    ? Math.min(agenticFloorWallMarginMs, Math.max(200, Math.floor(maxDurationMs * 0.2)))
    : deterministicWallMarginMs
}

export const engineDisableEnv = 'KOVO_DETERMINISTIC_ENGINE'
/** Conventional wordlist routes default OFF unless `KOVO_CONVENTIONAL_WORDLIST=1|true|on|yes`. */
export const conventionalWordlistEnv = 'KOVO_CONVENTIONAL_WORDLIST'

export function conventionalWordlistEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  const raw = env[conventionalWordlistEnv]
  if (raw === undefined) return false
  const value = raw.trim().toLowerCase()
  if (value === '') return false
  return value === '1' || value === 'true' || value === 'on' || value === 'yes'
}

/** Endpoints the deterministic engine may triage, honouring the conventional-wordlist switch. */
export function engineWordlistSurface(
  endpoints: readonly EngineEndpoint[],
  enabled: boolean,
): EngineEndpoint[] {
  return enabled ? [...endpoints] : endpoints.filter(endpoint => endpoint.source !== 'conventional')
}

/** The engine is on by default; `KOVO_DETERMINISTIC_ENGINE=0|false|off` disables it. */
export function deterministicEngineEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  const raw = env[engineDisableEnv]
  return !(raw === '0' || raw === 'false' || raw === 'off' || raw === 'no')
}

export interface EnginePersona {
  handle: string
  roleLabel: string
  privilege: RoleName | null
  tenant?: string
}

export interface EndpointHarvest {
  ownerIds: string[]
  otherIds: string[]
  fields: string[]
  values: Record<string, string[]>
  otherValues: Record<string, string[]>
  seedValues: string[]
  /** Query parameter names whose benign value demonstrably changed the response. */
  activeQueryParams: string[]
  /** Identifiers observed on the lower-privileged (viewer) persona's own identity route. */
  viewerIds?: string[]
  /** Scalar field values observed on the viewer persona's own identity route. */
  viewerValues?: Record<string, string[]>
  /** Runtime value shape per field (url/path/xml/jwt/uuid/number/email/text). */
  shapes?: Record<string, ParamValueShape>
  /** `scalar value -> record identifier` correlation from collection rows (own-row addressing). */
  rowIds?: Record<string, string>
  /** Structural response evidence: wire format and value shape, never a route-name assumption. */
  evidence?: HarvestEvidence
  /**
   * Status of the owner/member read of the route itself. A 401/403 on a GET is the universal
   * signature of a Bearer/JWT-only API endpoint in front of a cookie-authenticated app, so it is
   * selection evidence (never proof).
   */
  ownerReadStatus?: number
}

export interface HarvestEvidence {
  /** `Content-Disposition: attachment[; filename=...]` on a response. */
  contentDisposition?: boolean
  /** Response `Location` header (redirect or created resource). */
  location?: string
  /** Response `Content-Type` carries XML. */
  xml?: boolean
  /** Observed string values that are absolute URLs. */
  urlValues?: string[]
  /** Observed values that are three-segment base64url JWT-shaped tokens. */
  jwtValues?: string[]
  /** Field names whose values look like credentials (pre-redaction secret fingerprints). */
  sensitiveFields?: string[]
  /** Response header names (signature/HMAC/cache/set-cookie evidence). */
  headerNames?: string[]
}

export interface EngineConfirmed {
  hypothesis: EngineHypothesis
  spec: DeclarativeReplaySpec
  specRecord: SynthesizedEngineSpec
  vulnClass: string
  endpoint: string
  result: ReplayVerificationResult
  exchangeIds: string[]
}

export type LeadEvidenceKind = 'denied_control' | 'data_delta' | 'near_miss'

/**
 * Evidence that justifies promoting an unconfirmed observation into a `det_lead`.
 *
 * A bare anomaly ("a non-owner received a 2xx") is not enough: on idempotent routes every caller and
 * every nonexistent id receives the same acknowledgement, so the "signal" carries no contrast and a
 * dispatched upgrade assignment can only burn budget re-proving it false. Promotion therefore needs
 * at least one of:
 *  - `denied_control`: an actor/identifier differential observed on the same route (401/403 for one
 *    actor while the owner/another actor is served) — the app does enforce a boundary;
 *  - `data_delta`: an observed body/state delta that only spec synthesis/verification failed to bind
 *    (owner-equivalent cross-actor read, boolean/time differential, state mutation read-back, ...);
 *  - `near_miss`: a verifier rejection with a concrete, actionable missing-evidence code (not a
 *    failed/absent control, which is evidence *against* the lead).
 */
export interface LeadEvidence {
  kind: LeadEvidenceKind
  /**
   * Concrete verifier-side reason the replay was rejected, or null when no spec reached the
   * verifier. Bounded probe/verifier wording only — never a raw HTTP body.
   */
  verifyFailureReason: string | null
  /** Concrete missing-evidence code derived from the verifier reason (null when none applies). */
  verifyFailureCode: string | null
  /**
   * What the control leg observed on the same route: `actor_denied_401`, `bogus_id_denied_404`,
   * `owner_equivalent_2xx`, `state_delta`, `anomaly_boolean_differential`, ...
   */
  controlOutcome: string
  /** Bounded exchange ids holding the differential and control evidence. */
  evidenceExchangeIds: string[]
  /** Probe class the dispatcher should prioritize for the upgrade (the lead's own class). */
  candidateProbeClass: string
  /** Short machine-readable justification. Never contains payloads or response bodies. */
  detail: string
}

export interface EngineLead {
  hypothesis: EngineHypothesis
  probe: DifferentialResult
  summary: string
  /** Promotion evidence. Always present on engine-emitted leads; optional for direct callers. */
  evidence?: LeadEvidence
}

/** One rejected replay attempt, retained so a failed hypothesis can still carry actionable evidence. */
export interface RejectedSpecEvidence {
  kind: string
  verdict: string
  controlPassed: boolean
  observed: string
  reason: string | null
  exchangeIds: string[]
}

export interface DeterministicEngineInput {
  runId: string
  assignmentId: string
  signal: AbortSignal
  endpoints: readonly EngineEndpoint[]
  personas: readonly EnginePersona[]
  broker: RequestBroker
  grant: Grant
  backend: WorkerBackend
  canaryBroker?: CanaryBroker
  browser?: ScopedBrowser
  storage?: Store
  reposDir?: string
  tier: number
  maxRequests?: number
  maxDurationMs?: number
  /** Optional explicit wall-clock safety margin over `maxDurationMs` (agentic Phase A caps <= 15s). */
  wallMarginMs?: number
  maxEndpoints?: number
  maxHypotheses?: number
  /** Evidence-gated `det_lead` emission cap for this pass (default 6, severity-ranked). */
  maxLeads?: number
  /** v6 Phase A deep per-class policy; breadth-first caps are opt-in only for tight budgets. */
  breadthFirst?: boolean
  /** v6: environment contract. `prod_readonly` generates no mutating hypotheses at all. */
  environmentMode?: 'prod_readonly' | 'staging_isolated' | 'ephemeral_lab'
  /** v6: mandatory run-scoped tag applied to benign entity values the floor creates. */
  entityTag?: string
  /**
   * v6 staging: full declared-surface rows used only to discover the run-scoped cleanup hook.
   * Probe selection may deliberately exclude a low-risk cleanup route from the probed subset.
   */
  cleanupEndpoints?: readonly StagingCleanupEndpoint[]
  classes?: ReadonlySet<string>
  /** Injection points for tests; production uses the surface-engine probe and ReplayVerifier. */
  probe?: typeof probeDifferential
  verify?: typeof verifyReplaySpec
  recordExchange?: (exchange: BrokerExchangeResult) => string | void
  /** Persist a verified finding. Must create the finding as confirmed; never call for a lead. */
  onConfirmed: (input: EngineConfirmed) => Promise<string | null> | string | null
  onLead?: (lead: EngineLead) => void
  log?: (kind: string, message: string, data?: Record<string, unknown>) => void
}

export interface EngineClassStats {
  hypotheses: number
  signals: number
  specs: number
  confirmed: number
  rejected: number
  requests: number
}

export interface CappedOutRecord {
  cap: number
  stage: 'formation_quota' | 'intent_cap' | 'deadline' | 'budget' | 'aborted'
  class: string
  kept: number
  dropped: number
}

export interface UnprobedHypothesisLead {
  origin: string
  method: string
  endpoint: string
  intent: string
  probeClass: string
  param: string | null
  risk: number
  stage: 'intent_cap' | 'deadline' | 'budget' | 'aborted'
  reason: string
}

/**
 * Canonical floor intent priority ordering.
 * SQLi is deliberately last (`10`): error-based probes legitimately return 5xx and can trip the
 * broker's defensive circuit, so every non-5xx class gets its pass first.
 */
export const FLOOR_INTENT_PRIORITY: Readonly<Record<string, number>> = {
  authz: 100,
  secret_disclosure: 98,
  graphql: 95,
  ssti: 94,
  command_injection: 93,
  workflow: 92,
  xxe: 90,
  ssrf: 88,
  traversal: 85,
  redirect: 75,
  xss: 65,
  mass_assignment: 60,
  stored_xss: 55,
  cache: 50,
  csrf: 45,
  webhook: 40,
  auth_protocol: 35,
  race: 30,
  sqli: 10,
}

/**
 * Single unified per-class floor quota table (replaces the drifting `baseQuotas` + `intentCaps`
 * split). Both hypothesis formation and runtime probe execution derive their per-class limits
 * from this one table so formed hypotheses never silently drop under a second lower cap.
 */
export const UNIFIED_FLOOR_CLASS_QUOTAS: Readonly<Record<string, number>> = {
  authz: 26,
  secret_disclosure: 5,
  graphql: 2,
  xxe: 5,
  ssrf: 7,
  traversal: 6,
  redirect: 6,
  xss: 6,
  mass_assignment: 6,
  csrf: 4,
  cache: 2,
  stored_xss: 2,
  workflow: 3,
  webhook: 2,
  auth_protocol: 3,
  ssti: 3,
  command_injection: 3,
  sqli: 10,
  race: 8,
}

/** Breadth-first tightening caps applied only when remaining request budget cannot fund a deep pass. */
export const BREADTH_FIRST_FLOOR_CLASS_CAPS: Readonly<Record<string, number>> = {
  authz: 14,
  secret_disclosure: 3,
  sqli: 8,
}

/** Compute scaled per-class quotas from the single unified table. */
export function computeFloorClassQuotas(input: {
  maxRequests: number
  maxHypotheses?: number
  breadthFirst?: boolean
}): { slots: number; scale: number; quotas: Record<string, number> } {
  const baseMax = input.maxHypotheses ?? defaultEngineMaxHypotheses
  const slots = Math.min(150, Math.max(baseMax, Math.floor(input.maxRequests / 11)))
  const scale = Math.max(1, slots / baseMax)
  const quotas: Record<string, number> = {}
  for (const [intent, base] of Object.entries(UNIFIED_FLOOR_CLASS_QUOTAS)) {
    const scaled = Math.max(base, Math.ceil(base * scale))
    const bfCap = input.breadthFirst ? BREADTH_FIRST_FLOOR_CLASS_CAPS[intent] : undefined
    quotas[intent] = bfCap !== undefined ? Math.min(scaled, bfCap) : scaled
  }
  return { slots, scale, quotas }
}

export interface DeterministicEngineReport {
  requestsUsed: number
  durationMs: number
  endpointsConsidered: number
  endpointsHarvested: number
  hypothesesFormed: number
  hypothesesRun: number
  signals: number
  specsSubmitted: number
  confirmed: number
  rejectedSpecs: number
  leads: number
  /** Signals rejected by the evidence gate (bare anomaly / 2xx-only / non-selective control). */
  leadsSuppressed: number
  stoppedReason: 'budget' | 'time' | 'aborted' | 'complete' | 'disabled'
  byClass: Record<string, EngineClassStats>
  /** Per-class count of formed hypotheses that were not probed (intent cap, deadline, budget, abort). */
  byClassUnprobed: Record<string, number>
  /** Structured capped-out accounting records per (stage, class). */
  cappedOut: CappedOutRecord[]
  /** Structured unprobed tail hypotheses for `det_lead` persistence into Phase B. */
  unprobedTail: UnprobedHypothesisLead[]
  confirmedPairs: Array<{ endpoint: string; vulnClass: string }>
  /** Normalized `<endpoint>|<family>` keys for every hypothesis the engine formed. */
  touchedPairs: string[]
  /** Reporting for the conventional-noun wordlist switch (expansion is ON unless disabled). */
  conventionalWordlist: boolean
  /** v6 staging: mutating hypotheses that carried the run tag (per-probe count). */
  stagingTaggedMutations: number
  /** v6 staging: mutating hypotheses refused locally because they cannot be tagged safely. */
  stagingUntaggedSkipped: number
  /** v6 staging: run-tagged entities removed by the fixture run-scoped cleanup hook. */
  stagingCleaned: number
  /** v6 staging: entity ids observed in tagged 2xx create responses (cleanup audit trail). */
  stagingCreatedEntityIds: string[]
  notes: string[]
}

// ---------------------------------------------------------------------------------------------
// Deterministic lead promotion
// ---------------------------------------------------------------------------------------------

/** Per-run lead emission cap. Six severity-ranked leads are enough for one dispatch window. */
export const defaultEngineLeadCap = 6
const maxLeadEvidenceExchanges = 6
const maxLeadEvidenceText = 200

/**
 * Anomaly types that already carry an observed delta (body/state/timing/callback), so a rejected
 * synthesis is the only thing standing between the observation and a proof. Bare status anomalies
 * (`unauthorized_access`) are handled by the stricter authz rules below.
 */
const leadDataDeltaAnomalyTypes = new Set([
  'boolean_differential',
  'sql_time_differential',
  'db_error_fingerprint',
  'canary_callback',
  'xxe_entity_resolved_inband',
  'xxe_canary_callback',
  'command_executed',
  'expression_evaluated',
  'path_traversal_escape',
  'path_normalization_differential',
  'ssrf_inband_differential',
  'open_redirect_differential',
  'oauth_redirect_differential',
  'web_cache_deception',
  'cache_poisoning',
  'webhook_signature_bypass',
  'csrf_state_change',
  'mass_assignment',
  'workflow_step_skip',
  'workflow_repeat_accepted',
  'workflow_quantity_invariant',
  'invariant_violation',
  'xss_context',
  'graphql_nested_bola',
  'graphql_cross_persona_access',
  'graphql_mutation_accessible',
  'secret_disclosed',
  'jwt_auth_mutation_bypass',
  'pkce_downgrade',
  'introspection_enabled',
  'field_suggestion_leak',
  'operator_type_divergence',
  'alias_batching_allowed',
  'write_path_bola',
])

/** Verifier reasons that name a concrete next evidence step (and therefore justify a lead). */
const promotableNearMissCodes = new Set([
  'missing_identifier_binding',
  'missing_state_delta',
  'missing_probe_binding',
])

/**
 * Classify a verifier rejection reason into a concrete missing-evidence code.
 * `status_only`, `missing_control_differential` and `control_failed` are negatives: they say the
 * observation never had a contrast to begin with, so they must not promote a lead.
 */
export function missingEvidenceCode(reason: string | null | undefined): string | null {
  const text = (reason ?? '').trim()
  if (!text) return null
  if (/status-only|status only|status equality|2xx status/i.test(text)) return 'status_only'
  if (/no genuine control-vs-probe differential|no genuine control versus probe differential/i.test(text)) {
    return 'missing_control_differential'
  }
  if (/different-body observation without identifier binding|without identifier binding/i.test(text)) {
    return 'missing_identifier_binding'
  }
  if (/state delta|persisted state|persisted mutation/i.test(text)) return 'missing_state_delta'
  if (/no executed probe|bind the finding endpoint|no bound exchange/i.test(text)) return 'missing_probe_binding'
  return null
}

/** Read the bogus/nonexistent-identifier control status out of a replay `observed` string. */
export function bogusIdControlOutcome(observed: string | null | undefined): { status: number; accepted: boolean } | null {
  const match = /bogus status=(\d{3})/.exec(observed ?? '')
  if (!match) return null
  const status = Number(match[1])
  if (!Number.isFinite(status) || status <= 0) return null
  return { status, accepted: status >= 200 && status < 300 }
}

interface LeadMatrixRow {
  resourceId: string
  actor: string
  status: number | null
  accessible: boolean | null
  similarityToOwner: number | null
  bodyBytes: number | null
  bodySha256: string | null
}

function leadMatrix(probe: DifferentialResult): LeadMatrixRow[] {
  const raw = probe.details?.matrix
  if (!Array.isArray(raw)) return []
  const rows: LeadMatrixRow[] = []
  for (const entry of raw) {
    if (!entry || typeof entry !== 'object') continue
    const row = entry as Record<string, unknown>
    rows.push({
      resourceId: typeof row.resourceId === 'string' ? row.resourceId : '',
      actor: typeof row.actor === 'string' ? row.actor : '',
      status: typeof row.status === 'number' ? row.status : null,
      accessible: typeof row.accessible === 'boolean' ? row.accessible : null,
      similarityToOwner: typeof row.similarityToOwner === 'number' ? row.similarityToOwner : null,
      bodyBytes: typeof row.bodyBytes === 'number' ? row.bodyBytes : null,
      bodySha256: typeof row.bodySha256 === 'string' ? row.bodySha256 : null,
    })
  }
  return rows
}

function isSuccessStatus(status: unknown): boolean {
  return typeof status === 'number' && status >= 200 && status < 300
}

function isDeniedStatus(status: number | null): boolean {
  return status === 401 || status === 403
}

function isCrossActorHit(anomaly: Record<string, unknown>): boolean {
  const type = String(anomaly.type ?? '')
  if (type !== 'unauthorized_access' && type !== 'graphql_nested_bola' && type !== 'graphql_cross_persona_access') {
    return false
  }
  if (anomaly.actor === 'owner') return false
  return isSuccessStatus(anomaly.status)
}

function uniqueExchangeIds(values: Iterable<string>): string[] {
  const out: string[] = []
  for (const value of values) {
    if (typeof value !== 'string' || !value) continue
    if (!out.includes(value)) out.push(value)
  }
  return out.slice(0, maxLeadEvidenceExchanges)
}

function leadFailureReason(rejections: readonly RejectedSpecEvidence[]): string | null {
  // Prefer a rejection that names a concrete next step; fall back to the first verifier wording.
  const scored = rejections
    .map((rejection, index) => {
      const text = (rejection.reason ?? rejection.observed ?? '').trim()
      const code = missingEvidenceCode(rejection.reason)
      const weight = code && promotableNearMissCodes.has(code) ? 2 : code ? 1 : 0
      return { text, weight, index }
    })
    .filter(entry => entry.text.length > 0)
    .sort((a, b) => b.weight - a.weight || a.index - b.index)
  const chosen = scored[0]
  return chosen ? chosen.text.slice(0, maxLeadEvidenceText) : null
}

export interface LeadEvidenceInput {
  hypothesis: EngineHypothesis
  probe: DifferentialResult
  rejections?: readonly RejectedSpecEvidence[]
}

/**
 * Decide whether an unconfirmed observation has enough evidence to become a lead.
 * Returns null when the observation is a bare anomaly/2xx-only signal that must not be promoted.
 */
export function deriveLeadEvidence(input: LeadEvidenceInput): LeadEvidence | null {
  const { hypothesis: hyp, probe } = input
  const rejections = input.rejections ?? []
  if (probe.verdict !== 'signal') return null
  const anomalies = probe.anomalies.filter(
    (anomaly): anomaly is Record<string, unknown> => Boolean(anomaly) && typeof anomaly === 'object',
  )
  if (anomalies.length === 0) return null

  const verifyFailureReason = leadFailureReason(rejections)
  const verifyFailureCode = missingEvidenceCode(verifyFailureReason)
  const evidenceExchangeIds = uniqueExchangeIds([
    ...probe.exchangeIds,
    ...rejections.flatMap(rejection => rejection.exchangeIds),
  ])
  const base = {
    verifyFailureReason,
    verifyFailureCode,
    evidenceExchangeIds,
    candidateProbeClass: hyp.probeClass,
  }
  const scope = `${hyp.endpoint.origin} ${hyp.method} ${hyp.endpoint.pathTemplate}`
  const method = (hyp.method ?? 'GET').toUpperCase()
  const mutating = method !== 'GET' && method !== 'HEAD'
  const authz = hyp.intent === 'authz' || hyp.intent === 'graphql' ||
    probe.probeClass === 'authz_matrix' || probe.probeClass === 'graphql_audit'

  if (authz) {
    const hits = anomalies.filter(isCrossActorHit)
    if (hits.length === 0) return null
    const matrix = leadMatrix(probe)
    const ownerAccessible = matrix.some(row => row.actor === 'owner' && (row.accessible === true || isSuccessStatus(row.status)))
    const deniedRows = matrix.filter(row => isDeniedStatus(row.status))
    const hitIds = new Set(hits.map(hit => String(hit.resourceId ?? '')).filter(Boolean))
    const deniedForHit = deniedRows.filter(row => hitIds.size === 0 || hitIds.has(row.resourceId))

    if (mutating) {
      // A mutating 2xx is only meaningful when the route discriminates. The replay's bogus-id
      // control is the decisive observation: if a nonexistent identifier is also accepted, every
      // caller sees the same acknowledgement and the "signal" is a false lead.
      for (const rejection of rejections) {
        const bogus = bogusIdControlOutcome(rejection.observed)
        if (bogus?.accepted) {
          return null
        }
      }
      for (const rejection of rejections) {
        const bogus = bogusIdControlOutcome(rejection.observed)
        if (bogus && !bogus.accepted && /probe status=2\d\d/.test(rejection.observed)) {
          return {
            ...base,
            kind: 'near_miss',
            controlOutcome: `bogus_id_denied_${bogus.status}`,
            detail: `mutating 2xx with a denied bogus-id control on ${scope}`,
          }
        }
      }
      const hitActors = new Set(hits.map(hit => String(hit.actor ?? '')).filter(Boolean))
      const sameActorDenied = deniedForHit.some(row => ownerAccessible && hitActors.has(row.actor))
      if (sameActorDenied) {
        const status = deniedForHit.find(row => hitActors.has(row.actor))?.status ?? 0
        return {
          ...base,
          kind: 'denied_control',
          controlOutcome: `actor_denied_${status}`,
          detail: `mutating 2xx with a same-actor denial on ${scope}`,
        }
      }
      const stateDelta = anomalies.find(anomaly =>
        anomaly.type === 'write_path_bola' || anomaly.stateDelta === true || anomaly.persisted === true)
      if (stateDelta) {
        return {
          ...base,
          kind: 'data_delta',
          controlOutcome: 'state_delta',
          detail: `mutating 2xx with an owner-read-back state delta on ${scope}`,
        }
      }
      return null
    }

    const deniedForRoute = deniedForHit.length > 0 || (hitIds.size === 0 && deniedRows.length > 0)
    if (deniedForRoute && ownerAccessible) {
      const status = (deniedForHit[0] ?? deniedRows[0])?.status ?? 0
      return {
        ...base,
        kind: 'denied_control',
        controlOutcome: `actor_denied_${status}`,
        detail: `cross-actor 2xx with a denied actor control on ${scope}`,
      }
    }
    const ownerEquivalent = hits.some(hit => Number(hit.similarityToOwner ?? 0) >= 0.7) ||
      matrix.some((row, index) => row.bodySha256 !== null &&
        matrix.some((other, otherIndex) => otherIndex !== index && other.actor === 'owner' &&
          other.bodySha256 === row.bodySha256))
    if (ownerEquivalent) {
      return {
        ...base,
        kind: 'data_delta',
        controlOutcome: 'owner_equivalent_2xx',
        detail: `cross-actor read returned owner-equivalent content on ${scope}`,
      }
    }
    const code = missingEvidenceCode(verifyFailureReason)
    if (code && promotableNearMissCodes.has(code)) {
      return {
        ...base,
        kind: 'near_miss',
        controlOutcome: `verifier_${code}`,
        detail: `cross-actor read rejected for ${code} on ${scope}`,
      }
    }
    return null
  }

  const delta = anomalies.find(anomaly => leadDataDeltaAnomalyTypes.has(String(anomaly.type ?? '')))
  if (delta) {
    return {
      ...base,
      kind: 'data_delta',
      controlOutcome: `anomaly_${String(delta.type)}`,
      detail: `observed ${String(delta.type)} delta on ${scope}`,
    }
  }
  const code = missingEvidenceCode(verifyFailureReason)
  if (code && promotableNearMissCodes.has(code)) {
    return {
      ...base,
      kind: 'near_miss',
      controlOutcome: `verifier_${code}`,
      detail: `verifier rejected the spec for ${code} on ${scope}`,
    }
  }
  return null
}

export interface EngineLeadCandidate {
  lead: EngineLead
  key: string
  score: number
}

const leadEvidenceSeverity: Record<LeadEvidenceKind, number> = {
  near_miss: 3,
  denied_control: 2,
  data_delta: 1,
}

/** Dedupe key required by the lead lane: origin, endpoint, method, mutated input, class. */
export function leadCandidateKey(hyp: EngineHypothesis): string {
  const param = hyp.param?.name ?? hyp.idParamName ?? ''
  const location = hyp.param?.location ?? hyp.location ?? ''
  const mutatedInput = param ? `${param}@${location}` : '-'
  return [
    hyp.endpoint.origin,
    normalizeEndpointTemplate(hyp.endpoint.pathTemplate),
    (hyp.method ?? 'GET').toUpperCase(),
    mutatedInput,
    hyp.probeClass,
  ].join('|')
}

/** Severity rank: evidence kind first, then the hypothesis risk score, then a total identity order. */
export function leadCandidateScore(hyp: EngineHypothesis, evidence: LeadEvidence): number {
  const risk = Number.isFinite(hyp.risk) ? Math.max(0, Math.min(100, hyp.risk)) : 0
  return leadEvidenceSeverity[evidence.kind] * 1_000 + risk
}

/**
 * Deduplicate by the lane key and keep the `cap` highest-severity leads.
 * Total order: score desc, then key, then first exchange id (stable on permuted input).
 */
export function selectEngineLeads(
  candidates: readonly EngineLeadCandidate[],
  cap: number = defaultEngineLeadCap,
): EngineLeadCandidate[] {
  const byKey = new Map<string, EngineLeadCandidate>()
  for (const candidate of candidates) {
    const current = byKey.get(candidate.key)
    if (!current) {
      byKey.set(candidate.key, candidate)
      continue
    }
    const candidateExchange = candidate.lead.evidence?.evidenceExchangeIds[0] ?? ''
    const currentExchange = current.lead.evidence?.evidenceExchangeIds[0] ?? ''
    if (candidate.score > current.score ||
        (candidate.score === current.score && candidateExchange < currentExchange)) {
      byKey.set(candidate.key, candidate)
    }
  }
  const limit = Math.max(0, Math.floor(cap))
  return [...byKey.values()]
    .sort((a, b) =>
      b.score - a.score ||
      a.key.localeCompare(b.key) ||
      (a.lead.evidence?.evidenceExchangeIds[0] ?? '').localeCompare(b.lead.evidence?.evidenceExchangeIds[0] ?? ''))
    .slice(0, limit)
}

// ---------------------------------------------------------------------------------------------
// Risk ranking
// ---------------------------------------------------------------------------------------------

const staticAssetPath = /\.(?:js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|avif|bmp|woff2?|ttf|eot|otf|mp4|webm|mp3|wav|pdf|zip|gz|tgz|tar|rar|7z|wasm|txt)$/i
const baselinePath = /^(?:\/|)\/?(?:health|healthz|readyz|livez|app-config\.json|robots\.txt|sitemap\.xml|favicon\.ico|manifest\.json|\.well-known\/.*)$/i

export function isStaticOrBaselinePath(path: string): boolean {
  const bare = path.split('?')[0] || '/'
  if (bare === '/' || bare === '') return true
  if (staticAssetPath.test(bare)) return true
  if (baselinePath.test(bare)) return true
  return /(?:^|\/)(?:logout|signout)(?:\/|$)/i.test(bare)
}

/** A ranking score for triage priority. Pure and stable; no network access. */
export function endpointRiskScore(endpoint: EngineEndpoint): number {
  const bare = endpoint.pathTemplate.split('?')[0] || '/'
  if (isStaticOrBaselinePath(bare)) return -100
  let score = typeof endpoint.riskScore === 'number' ? endpoint.riskScore : 30
  const method = endpoint.method.toUpperCase()
  const params = endpoint.params ?? []
  if (params.length > 0) score += Math.min(15, params.length * 5)
  if (hasDynamicIdSegment(bare)) score += 18
  if (method === 'POST') score += 12
  else if (method === 'PATCH' || method === 'PUT') score += 10
  if (pathHasSearchHint(bare)) score += 18
  if (pathHasFileHint(bare)) score += 16
  if (pathHasUrlHint(bare)) score += 16
  if (pathHasXmlHint(bare)) score += 20
  if (/graphql/i.test(bare)) score += 25
  if (pathHasTemplateHint(bare)) score += 14
  if (pathHasPrivilegedHint(bare)) score += 14
  if (pathHasRedirectHint(bare)) score += 10
  if (/(?:token|tokens|key|keys|secret|secrets|activity|audit|config|settings)/i.test(bare)) score += 10
  if (/(?:^|\/)(?:login|auth|token|sso|whoami|session)(?:\/|$)/i.test(bare)) score += 6
  // Reporting / integration reads are machine-to-machine surfaces that typically authenticate with
  // a bearer token rather than the browser session, so they are a real signed-token boundary. The
  // engine's 120-route prefix is otherwise filled by generated `/vN` noise, which is how a
  // reporting endpoint was excluded before any hypothesis could form.
  if (/(?:^|\/)(?:reports?|analytics|metrics|statistics|stats|dashboards?|sales|revenue|ledger|integrations?|partners?)(?:\/|$)/i.test(bare)) score += 22
  if (endpoint.source === 'conventional') score -= 15
  if ((endpoint.sinkKinds ?? []).length > 0) score += 10
  const depth = bare.split('/').filter(Boolean).length
  if (depth > 5) score -= 5
  return score
}

/** Collapse `<collection>/:id`, `<collection>/{id}` and renamed-placeholder variants of one route. */
export function collapseRouteVariants(endpoints: readonly EngineEndpoint[]): EngineEndpoint[] {
  const shapeOf = (pathTemplate: string): string => (pathTemplate.split('?')[0] || '/')
    .replace(/\/(?::[A-Za-z0-9_]+|\{[^}]+\}|\[[^\]]+\])/g, '/:id')
  const byShape = new Map<string, EngineEndpoint>()
  // Canonical iteration order: the store returns risk-ordered rows whose ties are broken by random
  // row ids, so variant merging must not depend on arrival order. Every key is a total order over
  // the fields a route is identified by.
  const ordered = [...endpoints].sort(compareEngineEndpoints)
  for (const endpoint of ordered) {
    const key = `${endpoint.origin}|${endpoint.method.toUpperCase()}|${shapeOf(endpoint.pathTemplate)}`
    const prior = byShape.get(key)
    if (!prior) {
      byShape.set(key, endpoint)
      continue
    }
    const preferCurrent = endpoint.params.length > prior.params.length ||
      (endpoint.params.length === prior.params.length && (endpoint.riskScore ?? 0) > (prior.riskScore ?? 0)) ||
      (endpoint.params.length === prior.params.length && (endpoint.riskScore ?? 0) === (prior.riskScore ?? 0) &&
        endpoint.pathTemplate < prior.pathTemplate)
    const keep = preferCurrent ? endpoint : prior
    const other = preferCurrent ? prior : endpoint
    const mergedParams = [...keep.params]
    for (const param of other.params) {
      if (!mergedParams.some(existing => existing.name === param.name && existing.location === param.location)) {
        mergedParams.push(param)
      }
    }
    byShape.set(key, { ...keep, params: mergedParams })
  }
  return [...byShape.values()]
}

/** Stable total order for engine endpoints: origin, method, path template, then id as last resort. */
function compareEngineEndpoints(a: EngineEndpoint, b: EngineEndpoint): number {
  return a.origin.localeCompare(b.origin) ||
    a.method.toUpperCase().localeCompare(b.method.toUpperCase()) ||
    a.pathTemplate.localeCompare(b.pathTemplate) ||
    String(a.id).localeCompare(String(b.id))
}

/** Rank-risk the surface: static assets/soft baselines sink, injectable/id-bearing routes rise. */
export function rankEndpoints(endpoints: readonly EngineEndpoint[]): EngineEndpoint[] {
  return endpoints
    .map(endpoint => ({ endpoint, score: endpointRiskScore(endpoint) }))
    .filter(item => item.score > -50)
    .sort((a, b) => b.score - a.score ||
      a.endpoint.pathTemplate.length - b.endpoint.pathTemplate.length ||
      a.endpoint.pathTemplate.localeCompare(b.endpoint.pathTemplate) ||
      a.endpoint.origin.localeCompare(b.endpoint.origin) ||
      a.endpoint.method.toUpperCase().localeCompare(b.endpoint.method.toUpperCase()) ||
      String(a.endpoint.id).localeCompare(String(b.endpoint.id)))
    .map(item => item.endpoint)
}

// ---------------------------------------------------------------------------------------------
// Generic parameter inference (route semantics only; every candidate is still probe-verified)
// ---------------------------------------------------------------------------------------------

const protocolParam = /^(?:client[_-]?id|client[_-]?secret|redirect[_-]?uri|response[_-]?type|grant[_-]?type|scope|state|nonce|code|code[_-]challenge|code[_-]challenge[_-]method|audience|prompt|login[_-]hint|access[_-]token|refresh[_-]token|id[_-]token|assertion|signature|sig|continue|return_to)$/i

export function searchParamNames(path: string): string[] {
  if (/(?:logs?|journals?|audit)/i.test(path)) return ['filter', 'q', 'query']
  if (/(?:graphql)/i.test(path)) return []
  return ['q', 'query', 'term', 'keyword']
}

/** A declared parameter that plausibly carries free text (not an identifier, paging or sort key). */
export function isTextualParam(name: string): boolean {
  if (!/^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/.test(name)) return false
  return !/(?:^|_)(?:id|uuid|uid|key|token|secret|password|page|limit|offset|cursor|count|size|amount|price|qty|quantity|num|number|index|sort|order|dir|direction|since|until|from|to|date|time|timestamp|at|version)$/i.test(name)
}

// ---------------------------------------------------------------------------------------------
// Explicit parameter / risk ranking (v6 Phase 1)
// ---------------------------------------------------------------------------------------------
//
// Name heuristics are *scores*, never eligibility gates. The structural inputs are the declared
// schema type, the value shape the target itself returned, the parameter family (identifier,
// number, URL, path, XML, JWT), the HTTP method semantics and whether the route requires auth.

export type ParamValueShape = 'url' | 'path' | 'xml' | 'jwt' | 'uuid' | 'number' | 'email' | 'text' | 'unknown'

/** Classify a value the target returned. Pure and bounded (no network). */
export function classifyValueShape(value: string): ParamValueShape {
  const raw = value.trim()
  if (!raw) return 'unknown'
  if (/^https?:\/\/[^\s]{1,300}$/i.test(raw)) return 'url'
  if (/^(?:\.{0,2}\/|[A-Za-z]:\\|[^\s]{1,200}\.(?:pdf|txt|log|csv|json|xml|zip))$/i.test(raw) && /[/\\.]/.test(raw)) return 'path'
  if (/^<\??[\s\S]{1,400}>/.test(raw)) return 'xml'
  if (/^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*$/.test(raw)) return 'jwt'
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(raw)) return 'uuid'
  if (/^-?\d{1,18}$/.test(raw)) return 'number'
  if (/^[^@\s]{1,64}@[^@\s]{1,190}\.[A-Za-z]{2,}$/.test(raw)) return 'email'
  return 'text'
}

/** Name-shape family: id/number/url/path/xml/jwt. Used as one score input, never a gate. */
export function paramNameShape(name: string): ParamValueShape | 'id' {
  const lower = name.toLowerCase()
  const camelEnd = (suffixes: readonly string[]) => suffixes.some(suffix =>
    name.endsWith(suffix) || name.endsWith(suffix[0].toUpperCase() + suffix.slice(1)))
  if (/(?:^|[_-])(?:id|uuid|uid|ref|key|slug)$/.test(lower) || /^(?:id|uuid|uid|ref)$/.test(lower) || camelEnd(['id', 'uuid', 'uid', 'ref', 'key'])) return 'id'
  if (/(?:url|uri|href|callback|webhook|redirect|avatar|image|photo|logo|src|destination|return_to|returnto|next)$/.test(lower)) return 'url'
  if (/(?:path|file|filename|filepath|document|attachment|log|journal)$/.test(lower)) return 'path'
  if (/(?:xml|soap)/i.test(name) || /(?:payload|body|markup)$/.test(lower)) return 'xml'
  if (/(?:jwt|token|assertion|bearer|auth)$/.test(lower)) return 'jwt'
  if (/(?:page|limit|offset|cursor|count|size|qty|quantity|amount|price|total|num|number|index|since|until)$/.test(lower)) return 'number'
  return 'text'
}

export interface ParamRiskInput {
  /** HTTP method of the route the parameter belongs to. */
  method?: string
  /** Route is known to require authentication/privilege (from the surface graph). */
  authRequired?: boolean
  /** Route-level semantic hint. A soft +boost only, never an eligibility gate. */
  routeHint?: boolean
}

export interface RankedEngineParam {
  param: EngineParam
  score: number
  reasons: string[]
}

/**
 * Score one parameter as a probe target. Deterministic and inspectable:
 *  - declared type (schema) and observed value shape carry the most weight;
 *  - id/number/url/path/xml/jwt families are recognized structurally;
 *  - method semantics and auth requirement adjust priority;
 *  - English route/param hints are a small tie-breaker.
 */
export function scoreEngineParam(param: EngineParam, input: ParamRiskInput = {}): RankedEngineParam {
  const reasons: string[] = []
  let score = 0
  const bump = (value: number, reason: string) => { score += value; if (value !== 0) reasons.push(reason) }
  const declared = (param.declaredType ?? '').toLowerCase()
  if (declared) {
    if (['integer', 'number'].includes(declared)) bump(9, `declared:${declared}`)
    else if (declared === 'string') bump(6, 'declared:string')
    else if (declared === 'array' || declared === 'object') bump(4, `declared:${declared}`)
    else bump(3, `declared:${declared}`)
  }
  const shape = (param.observedShape ?? 'unknown') as ParamValueShape
  const shapeWeight: Record<string, number> = { url: 28, path: 24, xml: 26, jwt: 18, uuid: 14, email: 12, number: 10, text: 6, unknown: 0 }
  bump(shapeWeight[shape] ?? 0, `shape:${shape}`)
  const family = paramNameShape(param.name)
  const familyWeight: Record<string, number> = { id: 12, url: 16, path: 14, xml: 16, jwt: 10, number: 8, text: 4 }
  bump(familyWeight[family] ?? 0, `family:${family}`)
  bump(param.location === 'json' || param.location === 'form' ? 8 : param.location === 'query' ? 6 : 4, `location:${param.location}`)
  if (param.isObjectId || family === 'id' || shape === 'uuid') bump(6, 'identifier-shaped')
  const method = (input.method ?? '').toUpperCase()
  if (method === 'POST' || method === 'PUT' || method === 'PATCH' || method === 'DELETE') bump(8, `method:${method}`)
  else if (method === 'GET') bump(4, 'method:GET')
  if (input.authRequired) bump(6, 'auth-required')
  if (input.routeHint) bump(5, 'route-hint')
  if (param.isCsrf) bump(-40, 'csrf-token')
  if (/(?:^|_)(?:csrf|xsrf|nonce|authenticity)/i.test(param.name)) bump(-40, 'csrf-token')
  return { param, score, reasons }
}

/** Rank parameters for probe priority (highest first, stable on name/location/declared type). */
export function rankEngineParams(params: readonly EngineParam[], input: ParamRiskInput = {}): RankedEngineParam[] {
  return params
    .map(param => scoreEngineParam(param, input))
    .sort((a, b) => b.score - a.score ||
      a.param.name.localeCompare(b.param.name) ||
      a.param.location.localeCompare(b.param.location) ||
      (a.param.declaredType ?? '').localeCompare(b.param.declaredType ?? '') ||
      (a.param.observedShape ?? '').localeCompare(b.param.observedShape ?? ''))
}

export function fileParamNames(path: string): string[] {
  if (/(?:logs?|journals?|audit|stream|view)/i.test(path)) return ['file', 'logFile', 'name', 'path']
  if (/(?:receipt|invoice|statement|label|manifest|export|report)/i.test(path)) return ['file', 'document', 'name', 'path']
  return ['file', 'path', 'name']
}

export function urlParamNames(path: string): string[] {
  if (/(?:avatar|image|photo|logo|picture|thumbnail|media)/i.test(path)) return ['src', 'avatarUrl', 'imageUrl', 'pictureUrl', 'source']
  if (/(?:webhook|hook|callback)/i.test(path)) return ['callbackUrl', 'url', 'endpoint']
  if (/(?:integration|connector|fetch|proxy|remote|link)/i.test(path)) return ['url', 'endpoint', 'target']
  return ['url', 'target', 'endpoint']
}

export function redirectParamNames(path: string): string[] {
  if (/(?:sso|oauth|authorize|openid|login)/i.test(path)) return ['next', 'returnTo', 'returnUrl', 'redirect', 'redirect_uri']
  if (/(?:checkout|return)/i.test(path)) return ['next', 'returnUrl', 'returnTo', 'redirect']
  if (/(?:download|export)/i.test(path)) return ['url', 'next', 'returnTo', 'redirect']
  return ['url', 'next', 'redirect', 'returnTo']
}

/** Body fields a render/evaluate route plausibly reads (route semantics, not a route wordlist). */
export function templateParamNames(path: string): string[] {
  if (/(?:email|mail|message)/i.test(path)) return ['body', 'content', 'template', 'text', 'source']
  if (/(?:snippet|page|docs?|report|preview|render|layout|template)/i.test(path)) {
    return ['template', 'templateSrc', 'content', 'layout', 'source', 'body', 'text']
  }
  return ['content', 'body', 'text', 'source']
}

/** Body fields a host/command diagnostic route plausibly reads. */
export function commandParamNames(path: string): string[] {
  if (/(?:ping|nslookup|lookup|resolve|whois|diag|diagnostics?)/i.test(path)) {
    return ['host', 'hostname', 'endpointHost', 'target', 'address', 'ip', 'domain', 'command']
  }
  return ['command', 'cmd', 'host', 'target', 'input', 'query', 'script']
}

function inferredParam(name: string, location: SurfaceParamLocation): EngineParam {
  return { name, location, isObjectId: /(?:^|[_-])(?:id|uuid|uid|ref|key)$/i.test(name) }
}

/** Fill in the parameter names the surface never exposed, from route semantics. */
export function inferEndpointParams(endpoint: EngineEndpoint): EngineParam[] {
  const out: EngineParam[] = []
  const seen = new Set<string>()
  const push = (param: EngineParam) => {
    const key = `${param.name}|${param.location}`
    if (seen.has(key)) return
    if (protocolParam.test(param.name)) return
    if (!/^[A-Za-z0-9_.\-[\]]{1,64}$/.test(param.name)) return
    seen.add(key)
    out.push(param)
  }
  for (const param of endpoint.params ?? []) push(param)
  const bare = endpoint.pathTemplate.split('?')[0] || '/'
  const method = endpoint.method.toUpperCase()
  if (method === 'GET') {
    if (pathHasSearchHint(bare)) for (const name of searchParamNames(bare)) push(inferredParam(name, 'query'))
    if (pathHasFileHint(bare)) for (const name of fileParamNames(bare)) push(inferredParam(name, 'query'))
    if (pathHasUrlHint(bare)) for (const name of urlParamNames(bare)) push(inferredParam(name, 'query'))
    if (pathHasRedirectHint(bare)) for (const name of redirectParamNames(bare)) push(inferredParam(name, 'query'))
    for (const match of endpoint.pathTemplate.matchAll(/[?&]([A-Za-z0-9_.\-[\]]{1,64})=/g)) push(inferredParam(match[1], 'query'))
  } else if (method !== 'DELETE') {
    if (pathHasSearchHint(bare)) for (const name of searchParamNames(bare)) push(inferredParam(name, 'json'))
    if (pathHasUrlHint(bare)) for (const name of urlParamNames(bare)) push(inferredParam(name, 'json'))
  }
  return out
}

/**
 * Bounded identifier-form enumeration for a declared object route.
 *
 * Staging/lab fixtures frequently expose `PATCH /v1/invoices/:id` without a collection read, so the
 * object id is never harvested. A real tester enumerates the *form* the target's identifiers take
 * (resource stem + tenant label + short sequence) and confirms each candidate with the owner's own
 * read. This is a bounded, GET-only discovery step; every candidate is verified before use, and the
 * caller caps how many are tried.
 */
export function identifierFormsForRoute(pathTemplate: string, tenants: readonly string[]): string[] {
  const segs = (pathTemplate.split('?')[0] || '/').split('/').filter(Boolean)
  const placeholder = segs.findIndex(seg => /^:[A-Za-z0-9_]+$|^\{[^}]+\}$|^\[[^\]]+\]$/.test(seg))
  if (placeholder <= 0) return []
  const noun = segs[placeholder - 1]!.toLowerCase()
  if (!/^[a-z][a-z0-9_-]{1,30}$/.test(noun)) return []
  const singular = noun.replace(/ies$/, 'y').replace(/s$/, '')
  const stems = [...new Set([
    noun.slice(0, 3), singular.slice(0, 3),
    noun.slice(0, 4), singular.slice(0, 4),
    singular, noun,
  ])].filter(stem => stem.length >= 2 && /^[a-z0-9]+$/.test(stem))
  const tenantShorts = [...new Set(tenants
    .map(tenant => tenant.replace(/^(?:tenant|org|team|company|account|workspace)[-_]?/i, '').toLowerCase())
    .filter(tenant => /^[a-z0-9]{2,24}$/.test(tenant)))]
  const out: string[] = []
  for (const stem of stems.slice(0, 3)) {
    for (const tenant of tenantShorts.slice(0, 2)) {
      for (const n of [1, 2]) out.push(`${stem}-${tenant}-${n}`)
    }
  }
  for (const tenant of tenantShorts.slice(0, 2)) {
    for (const n of [1, 2]) out.push(`${tenant}-${n}`)
  }
  for (const stem of stems.slice(0, 2)) {
    for (const n of [1, 2]) out.push(`${stem}-${n}`)
  }
  return [...new Set(out)].slice(0, 12)
}

function collectionPathOf(pathTemplate: string): string | null {
  const bare = pathTemplate.split('?')[0] || '/'
  const segs = bare.split('/').filter(Boolean)
  const idx = segs.findIndex(seg => PLACEHOLDER_SEGMENT_RE.test(seg))
  if (idx > 0) return `/${segs.slice(0, idx).join('/')}`
  if (idx < 0 && !hasDynamicIdSegment(bare)) return bare
  return null
}

// ---------------------------------------------------------------------------------------------
// Authz readback inference
//
// A mutating authorization proof only proves impact when a *separate* GET shows the state change;
// the mutation's own acknowledgement is an echo (see the persisted_mutation floor recipe). The engine
// owns the harvest and the discovered route map, so it names that reading route here. Everything is
// derived from routes and identifiers the target itself exposed: no app or route literals.
// ---------------------------------------------------------------------------------------------

/** A discovered GET route that can read state back, normalized to a single `{{id}}` placeholder. */
interface ReadRoute {
  /** Path with every dynamic segment collapsed to `{{id}}` (at most one placeholder per route). */
  path: string
  segments: string[]
  /** Index of the `{{id}}` segment; -1 for a collection (no identifier) read. */
  placeholderIndex: number
  paramName?: string
}

/** Routes whose name marks the caller's own identity, read back with the mutating actor's persona. */
const identityReadRe = /(?:^|\/)(?:profile|me|whoami|session|account|self)(?:\/|$)/i

function readRouteParamName(segment: string): string | undefined {
  return segment.match(/^:([A-Za-z0-9_]+)$/)?.[1] ?? segment.match(/^\{([A-Za-z0-9_]+)\}$/)?.[1]
}

/**
 * Index every discovered GET route by origin. Built from the full surface (including baseline-ish
 * routes, which can still be the only readable detail for an object) and independent of iteration
 * order, so hypothesis output stays deterministic.
 */
function buildReadRouteIndex(endpoints: readonly EngineEndpoint[]): Map<string, ReadRoute[]> {
  const index = new Map<string, ReadRoute[]>()
  for (const endpoint of endpoints) {
    if (endpoint.method.toUpperCase() !== 'GET') continue
    const bare = endpoint.pathTemplate.split('?')[0] || '/'
    if (bare === '' || bare === '/') continue
    const raw = bare.split('/').filter(Boolean)
    const placeholders = raw.filter(segment => PLACEHOLDER_SEGMENT_RE.test(segment))
    // A readback the synthesizer cannot fill (`fillId` resolves `{{id}}` only) is not a readback.
    if (placeholders.length > 1) continue
    if (raw.length === 0) continue
    const placeholderIndex = raw.findIndex(segment => PLACEHOLDER_SEGMENT_RE.test(segment))
    const segments = raw.map(segment => (PLACEHOLDER_SEGMENT_RE.test(segment) ? '{{id}}' : segment))
    const path = `/${segments.join('/')}`
    const list = index.get(endpoint.origin) ?? []
    const paramName = placeholderIndex >= 0 ? readRouteParamName(raw[placeholderIndex]!) : undefined
    const existing = list.find(route => route.path === path)
    if (existing) {
      // Same shape discovered with different identifier spellings (`:id` / `:invoiceId`): keep a
      // canonical name so the index does not depend on arrival order.
      if (paramName && (!existing.paramName || paramName.localeCompare(existing.paramName) < 0)) existing.paramName = paramName
      continue
    }
    list.push({ path, segments, placeholderIndex, ...(paramName ? { paramName } : {}) })
    index.set(endpoint.origin, list)
  }
  for (const list of index.values()) list.sort((a, b) => a.path.localeCompare(b.path))
  return index
}

/** Specificity of a GET route as the readback of one mutated object (0 = not a reader). */
function scoreObjectReadback(
  mutation: { segments: string[]; placeholderIndex: number },
  route: ReadRoute,
  idParamName: string | undefined,
): number {
  const mutationPathLength = mutation.placeholderIndex + 1
  // Same REST shape: `PATCH /api/invoices/{{id}}` -> `GET /api/invoices/{{id}}`.
  if (route.placeholderIndex === mutation.placeholderIndex && route.segments.length === mutation.segments.length) {
    const same = route.segments.every((segment, i) => i === mutation.placeholderIndex || segment === mutation.segments[i])
    if (same) return 100
  }
  // Detail of the same object with a trailing action verb dropped: `/members/{{id}}/avatar`.
  if (route.placeholderIndex === mutation.placeholderIndex && route.segments.length === mutationPathLength) {
    const same = route.segments.every((segment, i) => segment === mutation.segments[i])
    if (same) return 90
  }
  if (route.placeholderIndex >= 0 && route.placeholderIndex === route.segments.length - 1 && route.segments.length > 1) {
    const routeNoun = route.segments[route.placeholderIndex - 1]!.toLowerCase()
    const mutationNoun = mutation.segments[mutation.placeholderIndex - 1]?.toLowerCase()
    // A sibling listing of the same record family: `DELETE /api/<collection>/{{id}}` -> `GET /api/<collection>/{{id}}`.
    if (routeNoun && routeNoun === mutationNoun) return 70
    // Same identifier contract on a different prefix (`/api/v1/...` legacy aliases).
    if (idParamName && route.paramName && route.paramName.toLowerCase() === idParamName.toLowerCase()) return 60
  }
  // A collection that contains the object: proves a delete by disappearance.
  if (route.placeholderIndex < 0 && route.segments.length === mutation.placeholderIndex) {
    const same = route.segments.every((segment, i) => segment === mutation.segments[i])
    if (same) return 50
  }
  return 0
}

interface AuthzReadbackHint {
  path: string
  persona?: string
}

/**
 * Pick the GET route that can observe a mutating authz hypothesis:
 *  - object routes prefer the object's own detail readback (dropping action verbs), then a sibling
 *    detail of the same record family, then the containing collection;
 *  - function routes prefer a discovered observable GET (status route or sibling collection sharing
 *    the action's noun) and never reuse a path whose only response is the mutation echo;
 *  - the mutating actor's own identity route is the last resort for self-service account mutations.
 */
function inferAuthzReadback(input: {
  bare: string
  method: string
  functionLevel: boolean
  idParamName?: string
  queryIdParam?: string
  readRoutes: readonly ReadRoute[]
  selfIds: readonly string[]
  probePersona?: string
}): AuthzReadbackHint | null {
  if (input.functionLevel) {
    const segments = input.bare.split('/').filter(Boolean)
    if (segments.length === 0) return null
    const samePath = input.readRoutes.find(route => route.placeholderIndex < 0 && route.segments.length === segments.length &&
      route.segments.every((segment, i) => segment === segments[i]))
    if (samePath) return { path: samePath.path }
    // Action noun -> the collection/detail the function's state shows up in
    // (`/api/admin/feature-flags` -> `GET /api/feature-flags`).
    const tokens = new Set(segments[segments.length - 1]!
      .split(/[-_.]+/)
      .flatMap(token => token.split(/(?=[A-Z])/))
      .map(token => token.toLowerCase())
      .filter(token => token.length >= 3))
    if (tokens.size === 0) return null
    const scored = input.readRoutes
      .filter(route => route.placeholderIndex < 0 && route.path !== input.bare)
      .map(route => {
        const routeTokens = new Set(route.segments.flatMap(segment => segment
          .split(/[-_.]+/)
          .flatMap(token => token.split(/(?=[A-Z])/))
          .map(token => token.toLowerCase())))
        let score = 0
        for (const routeToken of routeTokens) {
          const singular = routeToken.replace(/s$/, '')
          for (const token of tokens) if (token === routeToken || token.replace(/s$/, '') === singular) score += 1
        }
        return { route, score }
      })
      .filter(item => item.score > 0)
      .sort((a, b) => b.score - a.score || a.route.segments.length - b.route.segments.length ||
        a.route.path.length - b.route.path.length || a.route.path.localeCompare(b.route.path))
    return scored[0] ? { path: scored[0].route.path } : null
  }
  if (input.method === 'GET') return null

  const rawSegments = input.bare.split('/').filter(Boolean)
  // Query-string object references keep their identifier in the read too.
  if (input.queryIdParam) {
    const collection = input.readRoutes.find(route => route.placeholderIndex < 0 &&
      route.segments.length === rawSegments.length && route.segments.every((segment, i) => segment === rawSegments[i]))
    if (collection) return { path: `${collection.path}?${encodeURIComponent(input.queryIdParam)}={{id}}` }
  }
  const placeholderIndex = rawSegments.findIndex(segment => PLACEHOLDER_SEGMENT_RE.test(segment))
  if (placeholderIndex <= 0) return null
  // Normalize the mutation's own placeholder so it compares against the read index (`{{id}}`).
  const segments = rawSegments.map(segment => (PLACEHOLDER_SEGMENT_RE.test(segment) ? '{{id}}' : segment))
  const mutation = { segments, placeholderIndex }
  const ranked = input.readRoutes
    .map(route => ({ route, score: scoreObjectReadback(mutation, route, input.idParamName) }))
    .filter(item => item.score > 0)
    .sort((a, b) => b.score - a.score || a.route.segments.length - b.route.segments.length ||
      a.route.path.length - b.route.path.length || a.route.path.localeCompare(b.route.path))
  // A same-family read (detail of the same record family, the containing collection, or the exact
  // detail shape) is a genuine readback of the mutated object.
  const sameFamily = ranked.find(item => item.score !== 60)
  const ownDetail = placeholderIndex === segments.length - 1 ? `/${segments.join('/')}` : null
  // A privileged function surface persists the addressed *record*; a directory read as the admin
  // cannot attribute a sibling's change to this mutation, so the object's own detail read wins.
  if (ownDetail && pathHasPrivilegedHint(input.bare) && (!sameFamily || sameFamily.score < 70)) {
    return { path: ownDetail }
  }
  if (sameFamily) return { path: sameFamily.route.path }
  // The object's own detail read is the canonical readback. A route from a *different* resource
  // family that merely shares the identifier's parameter name (`GET /v2/billing/invoices/:id` for
  // `PATCH /v3/admin/users/:id`) is not a read of the mutated object: borrow it and the "delta" is
  // an unrelated document. The engine's endpoint view is a bounded prefix, so the own-shape GET may
  // simply be absent; reading it anyway either observes the change or fails cleanly (404), never
  // confirms against another resource.
  if (ownDetail) return { path: ownDetail }
  if (ranked[0]) return { path: ranked[0].route.path }
  // Self-service: the mutating actor's own identity route is the only observable state.
  if (input.selfIds.length > 0 && input.probePersona) {
    const identity = input.readRoutes.find(route => route.placeholderIndex < 0 && identityReadRe.test(route.path))
    if (identity) return { path: identity.path, persona: input.probePersona }
  }
  return null
}

/**
 * Role a privileged function needs, when the route shape is role-exclusive and the control persona
 * outranks the probe persona. This is what makes a function-level mutation a vertical (BFLA) claim:
 * the replay has no bogus-id negative control, so the role differential has to be declared.
 */
function authzRequiredRoleFor(
  privileged: boolean,
  control?: EnginePersona,
  probe?: EnginePersona,
): 'viewer' | 'member' | 'admin' | 'owner' | undefined {
  if (!privileged || !control || !probe || control.handle === probe.handle) return undefined
  const controlRank = rolePrivilegeRank(control.privilege)
  const probeRank = rolePrivilegeRank(probe.privilege)
  if (controlRank === null || probeRank === null || controlRank <= probeRank) return undefined
  return control.privilege ?? undefined
}

export interface EnumerateOptions {
  tier: number
  personas: readonly EnginePersona[]
  maxHypotheses?: number
  /** Request budget the probe loop may spend; used to size class quotas fairly. */
  maxRequests?: number
  classes?: ReadonlySet<string>
  /** Actor identity routes per origin (self-service observable state for privileged mutations). */
  identityProfiles?: ReadonlyMap<string, IdentityProfile>
  /** Environment contract: multi-step price/race conversion probes run in staging or an ephemeral lab, never in prod_readonly. */
  environmentMode?: 'prod_readonly' | 'staging_isolated' | 'ephemeral_lab'
  /** Structured quota-reservation decisions, one per class holding verified reading-param evidence. */
  onQuotaReservation?: (event: QuotaReservationEvent) => void
}

/**
 * One evidence-based quota decision. `released` means no slot was held back: every verified
 * reading-param candidate either already ranked inside its class quota or the global cap could not
 * fund the reservation, so the slot went back to the normal ranking.
 */
export interface QuotaReservationEvent {
  /** Intent/class the quota belongs to (e.g. `sqli`). */
  class: string
  /** Hypothesis key the decision is about (`probeClass|endpoint|param`). */
  reservedFor: string
  released: boolean
  /** 1-based rank within the class ranking at decision time; `> quota` means it would be dropped. */
  rankBefore: number
  /** 1-based position in the final selected plan, or null when it was not selected. */
  rankAfter: number | null
  /** Class quota in force; a reservation takes one slot inside it (never a class-wide bump). */
  quota: number
}

/**
 * The actor's own observable state: a GET identity route plus the scalar fields whose values differ
 * between two personas (role/tenant/acting scope). A privileged mutation that widens or elevates the
 * caller is provable only through this read, never through the mutation's own acknowledgement.
 */
export interface IdentityProfile {
  path: string
  /**
   * `value` is the other persona's value (the mutation target); `own` is the probe actor's current
   * value, used to re-establish a clean baseline before the proof. Both come from the harvest.
   */
  bindings: Array<{ field: string; value: string; own?: string }>
}

const IDENTITY_ROUTE_RE = /(?:^|\/)(?:me|session|whoami|profile|account)(?:\/|$)/i
const IDENTITY_SCOPE_FIELD_RE = /(?:role|roles|tenant|tenant_id|team|team_id|org|org_id|account|store|workspace|space|company|plan|tier|admin|level)/i
const IDENTITY_CREDENTIAL_FIELD_RE = /(?:token|secret|csrf|xsrf|password|nonce|otp|session|auth)/i
const IDENTITY_CALLER_FIELD_RE = /^(?:actor|persona|user|username|email|name|logged_?in|authenticated)$/i

/**
 * Build per-origin identity profiles from the harvest. Only fields the target itself echoed for
 * *both* personas are bound, and only where the values differ: the profile is evidence, not a guess.
 */
export function buildIdentityProfiles(
  endpoints: readonly EngineEndpoint[],
  harvests: ReadonlyMap<string, EndpointHarvest>,
): Map<string, IdentityProfile> {
  const profiles = new Map<string, IdentityProfile>()
  for (const endpoint of endpoints) {
    if (endpoint.method.toUpperCase() !== 'GET') continue
    const bare = endpoint.pathTemplate.split('?')[0] || '/'
    if (!IDENTITY_ROUTE_RE.test(bare)) continue
    const harvest = harvests.get(endpoint.id)
    if (!harvest) continue
    const bindings: Array<{ field: string; value: string; own?: string }> = []
    for (const [field, values] of Object.entries(harvest.otherValues ?? {})) {
      if (!SAFE_FIELD_NAME_RE.test(field)) continue
      if (IDENTITY_CREDENTIAL_FIELD_RE.test(field) || IDENTITY_CALLER_FIELD_RE.test(field)) continue
      const value = values[0]
      if (!value || value.length > 64 || !/^[A-Za-z0-9_.:@-]+$/.test(value)) continue
      const ownValues = harvest.viewerValues ?? harvest.values
      const own = ownValues[field]?.[0]
      if (own === value) continue
      bindings.push({
        field,
        value,
        ...(own && own.length <= 64 && /^[A-Za-z0-9_.:@-]+$/.test(own) ? { own } : {}),
      })
    }
    if (bindings.length === 0) continue
    bindings.sort((a, b) => {
      const rank = (field: string): number => IDENTITY_SCOPE_FIELD_RE.test(field) ? 0 : 1
      return rank(a.field) - rank(b.field) || a.field.localeCompare(b.field)
    })
    if (!profiles.has(endpoint.origin)) profiles.set(endpoint.origin, { path: bare, bindings: bindings.slice(0, 4) })
  }
  return profiles
}

function personaTenantsOf(persona: EnginePersona): string[] {
  const identity = resolvePersonaIdentity({
    roleLabel: persona.roleLabel,
    tenantRef: persona.tenant ?? null,
    privilege: persona.privilege,
    handle: persona.handle,
  })
  return [...identity.tenants]
}

function primaryTenantOf(persona: EnginePersona | undefined): string | undefined {
  if (!persona) return undefined
  const identity = resolvePersonaIdentity({
    roleLabel: persona.roleLabel,
    tenantRef: persona.tenant ?? null,
    privilege: persona.privilege,
    handle: persona.handle,
  })
  return identity.tenant ?? undefined
}

function personasShareTenant(a: EnginePersona, b: EnginePersona): boolean {
  const left = personaTenantsOf(a)
  if (left.length === 0) return false
  const right = new Set(personaTenantsOf(b))
  return left.some(tenant => right.has(tenant))
}

function personasAreDisjointTenants(a: EnginePersona, b: EnginePersona): boolean {
  const left = personaTenantsOf(a)
  const right = personaTenantsOf(b)
  if (left.length === 0 || right.length === 0) return false
  const rightSet = new Set(right)
  return !left.some(tenant => rightSet.has(tenant))
}

export function personaPicks(personas: readonly EnginePersona[]): {
  owner?: EnginePersona; crossTenant?: EnginePersona; lower?: EnginePersona; admin?: EnginePersona
  /** `lowestPriv`: lowest-rank default persona (`classifyPersonaMetadata`, input order breaks ties). `passiveReader`: `lowestPriv` if it is
   *  the owner or shares its tenant (reads stay owner-tenant ids for BOLA pairs), else the owner — actor for passive GET harvests/probes. */
  lowestPriv?: EnginePersona; passiveReader?: EnginePersona
} {
  const ranked = rankPersonasLowestPrivFirst(personas, p => ({ handle: p.handle, roleLabel: p.roleLabel, privilege: p.privilege, tenant: p.tenant }))
  // Lowest-tier personas (outsider / guest / no-org) own no tenant resources: never the BOLA owner or tenant-less
  // cross pair while a standard persona exists, so low-priv-first input order keeps owner/crossTenant stable.
  const standing = (p: EnginePersona): boolean => ranked.find(entry => entry.item === p)?.cls.tier !== 'low'
  const ownerLike = (p: EnginePersona): boolean => p.privilege === 'member' || p.privilege === 'owner', members = personas.filter(p => p.privilege !== 'admin')
  const owner = members.find(p => ownerLike(p) && standing(p)) ?? members.find(ownerLike) ?? members.find(standing) ?? members[0] ?? personas[0]
  const ownerTenants = owner ? personaTenantsOf(owner) : []
  const disjoint = (p: EnginePersona): boolean => Boolean(owner) && p.handle !== owner!.handle && personasAreDisjointTenants(owner!, p)
  const disjointCrossTenant = personas.find(p => disjoint(p) && p.privilege !== 'admin' && standing(p))
    ?? personas.find(p => disjoint(p) && p.privilege !== 'admin')
    ?? personas.find(disjoint)
  // Only fall back to an arbitrary second persona when the app carries no tenant metadata at all (single-tenant
  // user-vs-user apps). When personas carry tenant memberships, never pair two same-tenant personas as a BOLA pair.
  const tenantlessPair = (p: EnginePersona): boolean => Boolean(owner) && p.handle !== owner!.handle && !personasShareTenant(owner!, p)
  const crossTenant = disjointCrossTenant ??
    (owner && ownerTenants.length === 0 ? personas.find(p => tenantlessPair(p) && standing(p)) ?? personas.find(tenantlessPair) : undefined)
  const lower = owner ? personas.find(p => p.handle !== owner.handle && p.privilege === 'viewer' &&
    (ownerTenants.length > 0 ? personasShareTenant(owner, p) : personaTenantsOf(p).length === 0)) : undefined
  const admin = personas.find(p => p.privilege === 'admin')
  const lowestPriv = ranked.find(entry => isDefaultLowPrivPersona(entry.cls))?.item
  const passiveReader = lowestPriv && (!owner || lowestPriv.handle === owner.handle || personasShareTenant(owner, lowestPriv)) ? lowestPriv : owner
  return { owner, crossTenant, lower, admin, lowestPriv, passiveReader }
}

function semanticValue(name: string, observed?: string): string | number | boolean {
  if (observed !== undefined && observed !== '') return observed
  const lower = name.toLowerCase()
  if (/(?:^|_)(?:is|has)_|enabled|active|verified|admin|paid|approved|marketing|optin|boolean|visibility/.test(lower)) return true
  if (/(qty|quantity|count|limit|amount|price|total|number|num|page|size|offset|age)/.test(lower)) return 1
  if (/email/.test(lower)) return 'kovo@example.test'
  if (/(url|uri|link|callback|webhook|redirect|avatar|image|src)/.test(lower)) return 'http://kovo-control.invalid/'
  if (/(date|time|timestamp|at)$/.test(lower)) return '2026-01-01T00:00:00Z'
  if (/(id|ref|key|code|token)$/.test(lower)) return '1'
  return 'kovo'
}

function siblingBody(fields: readonly string[], values: Record<string, string[]>, exclude?: string, coerceNumeric = false): Record<string, unknown> {
  const body: Record<string, unknown> = {}
  for (const field of fields.slice(0, 8)) {
    if (field === exclude) continue
    if (!/^[A-Za-z0-9_.\-[\]]{1,64}$/.test(field)) continue
    const observed = values[field]?.[0]
    const value = semanticValue(field, observed)
    // Targets commonly publish numbers as JSON numbers but harvests carry them as strings. Keep the
    // observed numeric type so a write probe is not rejected as a type error (a 400 would hide the
    // authorization differential behind schema validation).
    const numericField = /(?:^|[_-])(?:amount|amount_cents|total|price|price_cents|value|cents|balance|qty|quantity|count|seats?|credits?|limit)$|(?:Count|Amount|Total|Price|Qty|Balance|Credits?|Limit)$/i.test(field)
    body[field] = coerceNumeric && typeof value === 'string' && numericField && /^-?\d+(?:\.\d+)?$/.test(value)
      ? Number(value)
      : value
  }
  return body
}

function isObjectIdParam(param: EngineParam): boolean {
  return param.isObjectId === true || /(?:^|[_-])(?:id|uuid|uid|ref|key)$/i.test(param.name)
}

/**
 * Enumerate generic, bounded hypotheses for the ranked surface. Pure: callers pass the harvesting
 * profile observed on the target; nothing here is app-specific and nothing is submitted directly.
 */
export function enumerateHypotheses(
  endpoints: readonly EngineEndpoint[],
  harvests: ReadonlyMap<string, EndpointHarvest>,
  options: EnumerateOptions,
): EngineHypothesis[] {
  const all = new Map<string, EngineHypothesis>()
  const picks = personaPicks(options.personas)
  // Staging fixtures commonly enforce JSON number types on money fields; keep the observed type
  // there. Wide floors keep the historical string body so probe semantics do not drift.
  const coerceNumericBodies = options.environmentMode === 'staging_isolated'
  const add = (hyp: EngineHypothesis) => {
    if (options.classes && !options.classes.has(hyp.intent)) return
    if (all.has(hyp.key)) return
    all.set(hyp.key, hyp)
  }
  // A route's own collection is authoritative, but object parameters often point at a sibling
  // resource (assets?projectId -> /api/spaces). Keep a bounded per-origin pool as a fallback.
  const originIdPool = new Map<string, string[]>()
  const readRoutesByOrigin = buildReadRouteIndex(endpoints)
  // Destructive authz proofs must leave at least one live object for the replay: the probe matrix
  // exercises identifiers, so a probe that deletes the very id the replay needs produces a
  // "control read 404" rejection. Reserve one record-family identifier up front and keep it out of
  // every destructive matrix (see `reservedVictimId`).
  const reservedDestructiveIds = new Set<string>()
  for (const endpoint of endpoints) {
    const harvest = harvests.get(endpoint.id)
    const pool = originIdPool.get(endpoint.origin) ?? []
    for (const id of [...(harvest?.ownerIds ?? []), ...(harvest?.otherIds ?? [])]) {
      if (SAFE_RESOURCE_ID_RE.test(id) && !pool.includes(id)) pool.push(id)
    }
    originIdPool.set(endpoint.origin, pool.slice(0, 24))
  }
  const globalIds = (harvest: EndpointHarvest | undefined, origin: string): string[] => {
    const ids = [
      ...(harvest?.ownerIds ?? []),
      ...(harvest?.otherIds ?? []),
      ...(originIdPool.get(origin) ?? []),
    ].filter(isSafeResourceId)
    return [...new Set(ids)].slice(0, 5)
  }
  // Field names observed anywhere on the origin (route maps and config documents publish the real
  // body-field spelling as a scalar value). Bounded and evidence-derived: it never invents a name
  // the target did not itself expose; the route-semantic fallbacks stay last.
  const originSchemaPool = new Map<string, string[]>()
  const originViewerIds = new Map<string, string[]>()
  for (const endpoint of endpoints) {
    const harvest = harvests.get(endpoint.id)
    if (!harvest) continue
    if (harvest.viewerIds?.length) {
      const ids = originViewerIds.get(endpoint.origin) ?? []
      for (const id of harvest.viewerIds) if (!ids.includes(id)) ids.push(id)
      originViewerIds.set(endpoint.origin, ids.slice(0, 4))
    }
    const pool = originSchemaPool.get(endpoint.origin) ?? []
    for (const value of [...harvest.fields, ...Object.values(harvest.values).flat(), ...harvest.seedValues]) {
      if (value.length < 2 || value.length > 40) continue
      if (!/^[A-Za-z][A-Za-z0-9_-]*$/.test(value)) continue
      if (!pool.includes(value)) pool.push(value)
    }
    originSchemaPool.set(endpoint.origin, pool.slice(0, 120))
  }

  // Collection-level evidence: a detail PATCH often exposes its writable schema only on the
  // collection/detail GET. Key by (origin, collection) — never by a route noun.
  const collectionEvidence = new Map<string, { fields: string[]; values: Record<string, string[]>; evidence: HarvestEvidence }>()
  for (const endpoint of endpoints) {
    const harvest = harvests.get(endpoint.id)
    if (!harvest) continue
    const bare = endpoint.pathTemplate.split('?')[0] || '/'
    const collection = collectionPathOf(bare) ?? (hasDynamicIdSegment(bare) ? null : bare)
    if (!collection || collection === '/') continue
    const key = `${endpoint.origin}|${collection}`
    const entry = collectionEvidence.get(key) ?? { fields: [], values: {}, evidence: {} }
    for (const field of [...harvest.fields, ...Object.keys(harvest.values)]) {
      if (!entry.fields.includes(field)) entry.fields.push(field)
    }
    for (const [field, values] of Object.entries(harvest.values)) {
      const bucket = entry.values[field] ?? []
      for (const value of values) if (!bucket.includes(value)) bucket.push(value)
      entry.values[field] = bucket.slice(0, 4)
    }
    const evidence = entry.evidence
    evidence.contentDisposition = evidence.contentDisposition || harvest.evidence?.contentDisposition
    evidence.xml = evidence.xml || harvest.evidence?.xml
    if (harvest.evidence?.location && !evidence.location) evidence.location = harvest.evidence.location
    for (const evidenceKey of ['urlValues', 'jwtValues', 'sensitiveFields', 'headerNames'] as const) {
      const incoming = harvest.evidence?.[evidenceKey]
      if (!incoming?.length) continue
      const bucket = evidence[evidenceKey] ?? []
      for (const value of incoming) if (bucket.length < 8 && !bucket.includes(value)) bucket.push(value)
      evidence[evidenceKey] = bucket
    }
    collectionEvidence.set(key, entry)
  }

  for (const endpoint of endpoints) {
    const bare = endpoint.pathTemplate.split('?')[0] || '/'
    if (isStaticOrBaselinePath(bare)) continue
    const method = endpoint.method.toUpperCase() as EngineHypothesis['method']
    const harvest = harvests.get(endpoint.id)
    const inferred = inferEndpointParams(endpoint)
    const hasIdPath = hasDynamicIdSegment(bare)
    const objectIdParam = inferred.find(p => p.location === 'query' && isObjectIdParam(p))
    const privileged = pathHasPrivilegedHint(bare)
    // An identity-assumption endpoint (impersonation, act-as, tenant switch) persists the acting
    // scope on the caller's own session. A probe body must therefore never carry a foreign
    // identity/scope value there: the server would apply it and every later read by that persona
    // would silently become another tenant's read.
    const identityAssumption = IDENTITY_ASSUMPTION_ROUTE_RE.test(bare)
    const siblingEvidence = collectionEvidence.get(
      `${endpoint.origin}|${collectionPathOf(bare) ?? (hasIdPath ? '' : bare)}`,
    )
    const observedFields = [...new Set([...(harvest?.fields ?? []), ...(siblingEvidence?.fields ?? [])])]
    const observedValues: Record<string, string[]> = {
      ...(siblingEvidence?.values ?? {}),
      ...(harvest?.values ?? {}),
    }
    const observedEvidence: HarvestEvidence = {
      ...(siblingEvidence?.evidence ?? {}),
      ...(harvest?.evidence ?? {}),
    }
    // Explicit, inspectable parameter/risk ranking. Declared schema type, observed value shape,
    // parameter family, method semantics and auth requirement drive priority; route nouns only
    // add a small tie-break boost.
    const shapeOf = (name: string): ParamValueShape =>
      harvest?.shapes?.[name] ?? (observedValues[name]?.[0] ? classifyValueShape(observedValues[name][0]) : 'unknown')
    const rankedParams = rankEngineParams(
      inferred.map(param => ({ ...param, observedShape: param.observedShape ?? shapeOf(param.name) })),
      {
        method,
        authRequired: privileged,
        routeHint: pathHasSearchHint(bare) || pathHasUrlHint(bare) || pathHasXmlHint(bare) ||
          pathHasFileHint(bare) || pathHasTemplateHint(bare) || pathHasCommandHint(bare) ||
          pathHasRedirectHint(bare) || pathHasPrivilegedHint(bare),
      },
    )
    const rankedFor = (predicate: (param: EngineParam) => boolean, bonus = 0): RankedEngineParam[] =>
      rankedParams
        .filter(item => predicate(item.param))
        .map(item => ({ ...item, score: item.score + bonus }))
        .sort((a, b) => b.score - a.score || a.param.name.localeCompare(b.param.name))
    const pathSegments = bare.split('/').filter(Boolean)
    const lastSegment = pathSegments[pathSegments.length - 1] ?? ''
    const idIsLast = hasIdPath && PLACEHOLDER_SEGMENT_RE.test(lastSegment)
    const mutating = method === 'POST' || method === 'PUT' || method === 'PATCH'
    const sensitiveRead = SENSITIVE_READ_ROUTE_RE.test(bare)
    const activeQuery = new Set(harvest?.activeQueryParams ?? [])
    const ownerId = harvest?.ownerIds[0] ?? harvest?.otherIds[0] ?? '1'
    /** Concrete path for non-authz probes: resolve a dynamic segment with a harvested owner id. */
    const resolvedPath = hasIdPath
      ? bare.replace(DYNAMIC_ID_SEGMENT_RE, `/${encodeURIComponent(ownerId)}`)
      : bare

    // --- Authorization / BOLA / IDOR / BFLA ------------------------------------------------
    if (options.tier >= 2 && picks.owner && (picks.crossTenant || (privileged && picks.lower)) &&
        (options.tier >= 3 || method === 'GET' || method === 'POST' || method === 'DELETE')) {
      const authzOwner = privileged ? (picks.admin ?? picks.owner) : picks.owner
      const authzOther = privileged
        ? (sensitiveRead && !mutating ? (picks.crossTenant ?? picks.lower) : (picks.lower ?? picks.owner ?? picks.crossTenant))
        : picks.crossTenant
      let ids = globalIds(harvest, endpoint.origin)
      const functionLevel = !hasIdPath && !objectIdParam
      // A destructive matrix consumes the objects it addresses. Exclude ids already reserved by a
      // sibling destructive hypothesis, then reserve one live record-family victim for this chain.
      if (method === 'DELETE') ids = ids.filter(id => !reservedDestructiveIds.has(id))
      let reservedVictimId: string | undefined
      if (method === 'DELETE' && privileged && idIsLast) {
        const placeholderIdx = pathSegments.findIndex(segment => PLACEHOLDER_SEGMENT_RE.test(segment))
        const noun = placeholderIdx > 0 ? pathSegments[placeholderIdx - 1] : undefined
        const family: string[] = []
        if (noun) {
          const singular = noun.replace(/s$/i, '')
          for (const candidate of endpoints) {
            if (candidate.origin !== endpoint.origin || candidate.method.toUpperCase() !== 'GET') continue
            const candidatePath = candidate.pathTemplate.split('?')[0] || '/'
            if (hasDynamicIdSegment(candidatePath)) continue
            const candidateSegments = candidatePath.split('/').filter(Boolean)
            const last = (candidateSegments[candidateSegments.length - 1] ?? '').replace(/s$/i, '')
            if (last !== singular) continue
            for (const id of harvests.get(candidate.id)?.ownerIds ?? []) {
              if (SAFE_RESOURCE_ID_RE.test(id) && !family.includes(id)) family.push(id)
            }
          }
        }
        const viewerOwned = originViewerIds.get(endpoint.origin) ?? []
        const pool = family.filter(id => !viewerOwned.includes(id))
        // Skip the first record (usually the tenant principal, which a role-scoped delete refuses)
        // and any id the lower actor owns, so the reserved victim is a genuinely deletable colleague.
        const pick = pool[1] ?? pool[0] ?? family[1] ?? family[0]
        // Keep at least one other id so the matrix can still establish the route signal.
        if (pick && ids.length > 1) {
          reservedVictimId = pick
          reservedDestructiveIds.add(pick)
          ids = ids.filter(id => id !== pick)
        }
      }
      // Object-authorization on a stable resource route: the identifier must be the last path
      // segment, a query filter, or (for a mutating privileged action) an id followed by a
      // role/grant verb. Rendered "view/card/public" subroutes are shared surfaces, and running a
      // cross-actor matrix there produces genuine-but-unreported noise.
      const objectRunnable = !functionLevel && ids.length > 0 && (
        idIsLast || Boolean(objectIdParam) || (mutating && privileged)
      )
      // Function-level authorization: mutating privileged actions (BFLA), or a read of a
      // token/secret/audit surface (the disclosure targets). A generic admin listing read is
      // deliberately left to the agentic pass.
      // Function-level authorization: mutating privileged actions (BFLA). Read-only privileged
      // collections are handled by the credential-exposure intent, which requires unmasked-value
      // evidence; a viewer merely reading a feed is not a confirmed impact on its own.
      const functionRunnable = functionLevel && mutating && privileged
      const runnable = objectRunnable || functionRunnable
      if (runnable && authzOwner && authzOther && authzOwner.handle !== authzOther.handle) {
        let pathAndQuery = endpoint.pathTemplate.split('?')[0]
        if (hasIdPath) pathAndQuery = bare.replace(DYNAMIC_ID_SEGMENT_RE, '/{{id}}')
        else if (objectIdParam) {
          pathAndQuery = `${bare}?${encodeURIComponent(objectIdParam.name)}={{id}}`
        }
        const idParamName = objectIdParam?.name ?? (hasIdPath ? bare.match(/:([A-Za-z0-9_]+)/)?.[1] : undefined)
        // Mutating authz proofs need a separate read of the mutated state; name it from the route
        // map the harvest already produced, and declare the role a privileged function requires.
        const readback = method === 'GET' ? null : inferAuthzReadback({
          bare,
          method,
          functionLevel,
          ...(idParamName ? { idParamName } : {}),
          ...(objectIdParam ? { queryIdParam: objectIdParam.name } : {}),
          readRoutes: readRoutesByOrigin.get(endpoint.origin) ?? [],
          selfIds: harvest?.otherIds ?? [],
          ...(authzOther ? { probePersona: authzOther.handle } : {}),
        })
        const requiredRole = method === 'GET' ? undefined : authzRequiredRoleFor(privileged, authzOwner, authzOther)
        const score = endpointRiskScore(endpoint) + (hasIdPath || objectIdParam ? 20 : 0) + (privileged ? 15 : 0)
        const rawBaseBody = mutating && /(?:role|grant|permission|privilege|promote|assign)(?:\/|$)/i.test(bare)
          ? { ...siblingBody(observedFields, observedValues, undefined, coerceNumericBodies), role: 'admin', grant: 'admin', level: 'admin' }
          // Body evidence comes from the route's own harvest *and* its sibling collection read, so
          // a write proof carries a real field the target publishes rather than an empty object
          // (an empty PATCH is an acknowledged no-op and can never show a state delta).
          : siblingBody(observedFields, observedValues, undefined, coerceNumericBodies)
        // Identity-assumption routes accept a scope selector, and the server persists it on the
        // caller's session. Strip it here so an access probe can never re-scope the instrument.
        const baseBody = identityAssumption ? withoutIdentityFields(rawBaseBody) : rawBaseBody
        add({
          key: `authz|${endpoint.id}|${objectIdParam?.name ?? (hasIdPath ? 'path' : 'fn')}`,
          endpoint,
          probeClass: 'authz_matrix',
          intent: 'authz',
          method: method === 'POST' || method === 'DELETE' ? method : (method === 'PUT' || method === 'PATCH' ? method : 'GET'),
          pathAndQuery,
          ownerPersona: authzOwner.handle,
          otherPersona: authzOther.handle,
          resourceIds: ids,
          functionLevel,
          idParamName,
          ...(readback ? { readbackPath: readback.path } : {}),
          ...(readback?.persona ? { readbackPersona: readback.persona } : {}),
          ...(requiredRole ? { authzRequiredRole: requiredRole } : {}),
          ...(reservedVictimId ? { reservedVictimId } : {}),
          jsonBody: baseBody,
          ...(sensitiveRead && !mutating
            ? { secretScan: true, viewerPersona: picks.lower?.handle ?? authzOther.handle }
            : {}),
          ...(mutating ? { csrfBind: true } : {}),
          risk: score + (sensitiveRead ? 25 : 0),
        })
        // A privileged mutation may act on the *caller's own* identity (impersonation, role grant)
        // instead of the addressed object. The observable state is then the actor's identity read,
        // and the mutation body carries the identity scope field the target itself echoed for the
        // other persona. Only add this variant when no separate object readback exists: otherwise
        // the primary proof covers the route and a second probe would only spend budget.
        const sameSurfaceReadback = !readback || (readback.path.split('?')[0] || '/') === bare
        const identity = mutating && privileged && Boolean(requiredRole) && sameSurfaceReadback
          ? options.identityProfiles?.get(endpoint.origin)
          : undefined
        if (identity) {
          const ownBody: Record<string, unknown> = { ...baseBody }
          const targetBody: Record<string, unknown> = { ...baseBody }
          const reset: Array<{ field: string; value: string }> = []
          for (const binding of identity.bindings) {
            if (binding.own !== undefined) ownBody[binding.field] = binding.own
            targetBody[binding.field] = binding.value
            if (binding.own !== undefined && binding.own !== binding.value) reset.push({ field: binding.field, value: binding.own })
          }
          const bindings = identity.bindings
            .map(binding => ({ field: binding.field, value: targetBody[binding.field] }))
            .filter((binding): binding is { field: string; value: string } =>
              typeof binding.value === 'string' && binding.value.length > 0 && binding.value.length <= 64)
          if (bindings.length > 0) {
            add({
              key: `authz-self|${endpoint.id}|${objectIdParam?.name ?? (hasIdPath ? 'path' : 'fn')}`,
              endpoint,
              probeClass: 'authz_matrix',
              intent: 'authz',
              method: method === 'POST' || method === 'DELETE' ? method : (method === 'PUT' || method === 'PATCH' ? method : 'GET'),
              pathAndQuery,
              ownerPersona: authzOwner.handle,
              otherPersona: authzOther.handle,
              resourceIds: ids,
              functionLevel,
              idParamName,
              readbackPath: identity.path,
              readbackPersona: authzOther.handle,
              // The probe itself writes the actor's *own* identity value (no state change); the
              // replay re-establishes that baseline and then applies the target value. On a route
              // that persists the acting scope on the caller's session, even the "own" value would
              // rewrite it (and an unreliable own binding could re-scope the instrument), so the
              // live probe carries benign content only.
              functionState: { bindings, ...(reset.length > 0 ? { reset } : {}), body: targetBody },
              ...(requiredRole ? { authzRequiredRole: requiredRole } : {}),
              jsonBody: identityAssumption ? withoutIdentityFields(ownBody) : ownBody,
              ...(mutating ? { csrfBind: true } : {}),
              risk: score,
            })
          }
        }
      }
    }

    // Query-parameter object references (`/api/assets?projectId=`): the surface rarely exposes the
    // filter name, but the collection's own records carry the owning id field. Try the observed
    // snake_case/camelCase spellings with the values that field took in the owner's response.
    if (options.tier >= 2 && method === 'GET' && !hasIdPath && picks.owner && picks.crossTenant && harvest && /(?:file|asset|document|attachment|list|archive|links?)/i.test(bare)) {
      const idFields = harvest.fields
        .filter(field => /(?:^|[_-])(?:project|owner|tenant|team|org|account|user|parent|customer|space|invoice|order|file|asset|ticket|issue|report|job|group|member)_?id$|^iid$/i.test(field))
        .filter(field => !/^(?:id|uuid|uid)$/i.test(field))
        .slice(0, 2)
      const conventionalIdFields = /(?:^|\/)(?:links?|integrations?)(?:\/|$)/i.test(bare)
        ? ['iid']
        : /(?:^|\/)(?:assets?|files?|documents?)(?:\/|$)/i.test(bare) ? ['projectId', 'project_id'] : []
      for (const field of [...new Set([...idFields, ...conventionalIdFields])]) {
        const snake = field.replace(/Id$/, '_id')
        const camel = snake.replace(/_([a-z])/g, (_m, ch: string) => ch.toUpperCase())
        const names = [...new Set([field, snake, camel])].slice(0, 2)
        const fieldValues = (harvest.values[field] ?? []).filter(value => SAFE_RESOURCE_ID_RE.test(value))
        const resourceIds = [...new Set([...fieldValues, ...globalIds(harvest, endpoint.origin)])].slice(0, 4)
        if (resourceIds.length === 0) continue
        for (const name of names) {
          add({
            key: `authz|${endpoint.id}|${name}`,
            endpoint,
            probeClass: 'authz_matrix',
            intent: 'authz',
            method: 'GET',
            pathAndQuery: `${bare}?${encodeURIComponent(name)}={{id}}`,
            ownerPersona: picks.owner.handle,
            otherPersona: picks.crossTenant.handle,
            resourceIds,
            functionLevel: false,
            idParamName: name,
            risk: endpointRiskScore(endpoint) + 12 + (/(?:tokens?|keys?|secrets?|audit|activity|logs?|links?|integrations?)/i.test(bare) ? 25 : 0),
          })
        }
      }
    }

    // --- SQL injection ----------------------------------------------------------------------
    // Eligibility is structural: a declared or observed query/body parameter the target reads.
    // Textual/identifier/number families rank first; route search hints only boost priority.
    if (method === 'GET' || method === 'POST') {
      const sqlCandidates = rankedFor(param =>
        ((param.location === 'query' && method === 'GET') || (param.location === 'json' && method !== 'GET')) &&
        !param.isCsrf &&
        !['url', 'path', 'xml', 'jwt'].includes(paramNameShape(param.name)) &&
        param.observedShape !== 'url' && param.observedShape !== 'xml',
      )
        .map(item => ({
          ...item,
          score: item.score +
            (['text', 'id', 'number'].includes(paramNameShape(item.param.name)) ? 10 : 0) +
            (activeQuery.has(item.param.name) ? 8 : 0) +
            (method === 'GET' && pathHasSearchHint(bare) ? 6 : 0),
        }))
        .sort((a, b) => b.score - a.score || a.param.name.localeCompare(b.param.name))
      const params = sqlCandidates.slice(0, 2).map(item => item.param)
      for (const param of params) {
        const numeric = /^(?:id|page|limit|offset|qty|quantity|amount|price|count|num|index)$/i.test(param.name)
        const observed = harvest?.values[param.name]?.[0] ?? harvest?.seedValues.find(v => v.length >= 3 && v.length <= 40)
        const baselineValue = numeric ? '1' : (observed && !/[<>{}\\]/.test(observed) ? observed.slice(0, 48) : 'kovo')
        add({
          key: `sqli_boolean|${endpoint.id}|${param.name}`,
          endpoint,
          probeClass: 'sqli_boolean',
          intent: 'sqli',
          method: method === 'GET' ? 'GET' : 'POST',
          pathAndQuery: resolvedPath,
          param,
          location: param.location,
          ownerPersona: method === 'GET' ? picks.passiveReader?.handle : picks.owner?.handle,
          jsonBody: method === 'GET' ? undefined : siblingBody(harvest?.fields ?? [], harvest?.values ?? {}, param.name, coerceNumericBodies),
          baselineValue,
          risk: endpointRiskScore(endpoint) + 12 + (pathHasSearchHint(bare) ? 12 : 0),
        })
      }
    }

    // --- Path traversal ---------------------------------------------------------------------
    // Structural evidence: a file-shaped declared parameter, an attachment response, or a route
    // that already published a filename value. Route nouns are only a priority tie-breaker.
    const fileishParams = rankedFor(param => param.location === 'query' &&
      (paramNameShape(param.name) === 'path' || param.observedShape === 'path' ||
        /^(?:file|filepath|filename|path|name|document|doc|attachment|download|src|source|template)$/i.test(param.name)))
    const fileEvidence = pathHasFileHint(bare) ||
      fileishParams.length > 0 ||
      observedEvidence.contentDisposition === true ||
      (observedValues.filename?.length ?? 0) > 0 ||
      Object.values(observedValues).some(values => values.some(value => classifyValueShape(value) === 'path'))
    if (method === 'GET' && fileEvidence) {
      // Preserve the surface's own parameter order among file-shaped candidates: the declared name
      // (`logFile`) beats a generic inferred fallback (`file`) when both are plausible.
      const params = inferred
        .filter(param => param.location === 'query')
        .filter(param => paramNameShape(param.name) === 'path' || param.observedShape === 'path' ||
          /^(?:file|filepath|filename|path|name|document|doc|attachment|download|logfile|src|source|template)$/i.test(param.name))
        .filter(param => activeQuery.size === 0 || activeQuery.has(param.name))
        .slice(0, 1)
      for (const param of params) {
        const observed = harvest?.values[param.name]?.find(v => v.length >= 2 && v.length <= 60 && !/[<>{}\\]/.test(v))
        add({
          key: `path_traversal_benign|${endpoint.id}|${param.name}`,
          endpoint,
          probeClass: 'path_traversal_benign',
          intent: 'traversal',
          method: 'GET',
          pathAndQuery: resolvedPath,
          param,
          location: 'query',
          ownerPersona: picks.passiveReader?.handle,
          baselineValue: observed,
          risk: endpointRiskScore(endpoint) + (/(?:^|\/)(?:download|downloads|file|files|export|exports)(?:\/|$)/i.test(bare) ? 44 : pathHasFileHint(bare) ? 26 : 12) + (/^(?:filepath|path|document|file|name)$/i.test(param.name) ? 8 : 0),
        })
      }
    }

    // --- SSRF -------------------------------------------------------------------------------
    // A URL-consuming *write* is the SSRF source. Eligibility is structural: a declared body
    // parameter whose family or observed value is URL-shaped, a URL-shaped query value on a
    // mutating route, or a collection response that already publishes URL values (the target
    // itself fetches them). Trigger routes are paired as the second-order fetch step, never probed
    // as if they accepted a URL body.
    const triggerShaped = hasDynamicIdSegment(bare) && /(?:ping|test|trigger|fetch|replay|send|deliver|run|execute|verify)$/i.test(lastSegment)
    const urlShapedParams = rankedFor(param =>
      (param.location === 'json' || param.location === 'form' || param.location === 'query') &&
      (paramNameShape(param.name) === 'url' || param.observedShape === 'url'))
    const urlBodyParams = urlShapedParams.filter(item => item.param.location !== 'query')
    const collectionPublishesUrls = (observedEvidence.urlValues?.length ?? 0) > 0
    if ((method === 'POST' || method === 'PUT') && !triggerShaped &&
        (urlShapedParams.length > 0 || collectionPublishesUrls)) {
      const declared = urlShapedParams.slice(0, 3).map(item => item.param)
      const params = declared.length > 0
        ? declared
        : [inferredParam(urlParamNames(bare)[0] ?? 'url', 'json')]
      // Second-order: a sibling trigger route for the same resource collection, or the write route
      // itself when its own last segment is a fetch verb (the write is the trigger). Route nouns
      // only shape the parameter vocabulary; a webhook/receiver family is selected from the
      // route-family hint, not from an app-specific path literal.
      const trigger = endpoints.find(candidate => {
        const candidateBare = candidate.pathTemplate.split('?')[0] || '/'
        if (candidate.method.toUpperCase() !== 'POST') return false
        const parts = candidateBare.split('/').filter(Boolean)
        const parent = `/${parts.slice(0, -1).join('/')}`
        return parts.length >= 2 && /(?:ping|test|trigger|fetch|replay|send|deliver|run)/i.test(parts[parts.length - 1] ?? '') &&
          (parent === bare || parent.startsWith(`${bare}/`) || bare.startsWith(`${parent}/`))
      })
      // A write whose own last segment is a fetch verb runs the fetch as part of the write: the
      // write exchange *is* the trigger, so pairing it buys no second call.
      const selfTrigger = /(?:ping|test|trigger|fetch|replay|send|deliver|run|execute|verify)$/i.test(lastSegment)
      for (const param of params) {
        add({
          key: `ssrf_canary|${endpoint.id}|${param.name}`,
          endpoint,
          probeClass: 'ssrf_canary',
          intent: 'ssrf',
          method: method === 'PUT' ? 'PUT' : 'POST',
          pathAndQuery: resolvedPath,
          param,
          location: param.location,
          ownerPersona: picks.owner?.handle,
          jsonBody: siblingBody(harvest?.fields ?? [], harvest?.values ?? {}, param.name, coerceNumericBodies),
          ssrfParams: [param.name],
          ...((trigger || selfTrigger) && method === 'POST'
            ? { triggerPath: (trigger?.pathTemplate.split('?')[0] || bare).replace(DYNAMIC_ID_SEGMENT_RE, '/{{id}}') }
            : {}),
          risk: endpointRiskScore(endpoint) + 12,
        })
      }
    }

    // --- XXE --------------------------------------------------------------------------------
    // Eligibility is wire-format evidence: the route serves XML, or a declared/observed body value
    // is XML-shaped. The route's own name is a *format* hint only (a legacy import/feed/SSO route
    // consumes a document even when the declared surface never ships a sample); the canary probe is
    // non-destructive and the oracle still has to prove entity resolution, so this never decides a
    // finding by itself.
    const xmlBodyEvidence = Object.values(observedValues)
      .some(values => values.some(value => classifyValueShape(value) === 'xml'))
    const declaredXmlParam = inferred.some(param =>
      (param.location === 'json' || param.location === 'form') &&
      (paramNameShape(param.name) === 'xml' || param.observedShape === 'xml'))
    const documentFormatHint = pathHasXmlHint(bare) && !pathHasUrlHint(bare) && !pathHasSearchHint(bare)
    if (method === 'POST' && (observedEvidence.xml === true || xmlBodyEvidence || declaredXmlParam || documentFormatHint)) {
      add({
        key: `xxe_canary|${endpoint.id}`,
        endpoint,
        probeClass: 'xxe_canary',
        intent: 'xxe',
        method: 'POST',
        pathAndQuery: resolvedPath,
        ownerPersona: picks.owner?.handle,
        risk: endpointRiskScore(endpoint) + 15,
      })
    }

    // --- Template evaluation and shell-command sinks -----------------------------------------
    // Both families only make sense on a route whose own shape consumes renderable text or an
    // operator-supplied host/command. Candidate field names come from what the target published
    // (route map/config document) first, then the route's semantic vocabulary. URL/file-consuming
    // routes are excluded structurally (a declared URL/path body field), not by route noun.
    const hasUrlOrFilePathBody = urlBodyParams.length > 0 || fileishParams.length > 0
    if (mutating && !hasUrlOrFilePathBody) {
      const declaredBody = inferred.filter(p => p.location === 'json' || p.location === 'form')
      const published = originSchemaPool.get(endpoint.origin) ?? []
      const candidatesFor = (pattern: RegExp, fallbacks: string[]): EngineParam[] => {
        const names = [...new Set([
          ...declaredBody.map(p => p.name),
          ...published.filter(value => pattern.test(value)),
          ...fallbacks,
        ])].slice(0, 3)
        return names
          .map(name => declaredBody.find(p => p.name === name) ?? inferredParam(name, 'json'))
          // A template/command payload only makes sense in a free-text carrier. Identifiers,
          // paging and money/number fields cannot hold a rendered expression and their validators
          // answer with a 5xx, so probing them is noise (and risks an availability trip).
          .filter(param => isTextualParam(param.name) && paramNameShape(param.name) === 'text' &&
            param.observedShape !== 'number' && param.observedShape !== 'uuid')
      }
      const templateShaped = Object.values(observedValues).some(values =>
        values.some(value => /\{\{|\$\{|<%|\{%/.test(value)))
      if (pathHasTemplateHint(bare) || templateShaped) {
        for (const param of candidatesFor(/template|layout|markup|content|snippet|source|body|text|render/i, templateParamNames(bare)).slice(0, 2)) {
          add({
            key: `ssti_math|${endpoint.id}|${param.name}`,
            endpoint,
            probeClass: 'ssti_math',
            intent: 'ssti',
            method,
            pathAndQuery: resolvedPath,
            param,
            location: 'json',
            ownerPersona: picks.owner?.handle,
            baselineValue: 'kovo',
            jsonBody: siblingBody(harvest?.fields ?? [], harvest?.values ?? {}, param.name, coerceNumericBodies),
            risk: endpointRiskScore(endpoint) + 14,
          })
        }
      }
      if (pathHasCommandHint(bare)) {
        for (const param of candidatesFor(/host|hostname|target|address|domain|command|cmd|script|input|endpoint/i, commandParamNames(bare)).slice(0, 2)) {
          add({
            key: `command_injection|${endpoint.id}|${param.name}`,
            endpoint,
            probeClass: 'command_injection',
            intent: 'command_injection',
            method,
            pathAndQuery: resolvedPath,
            param,
            location: 'json',
            ownerPersona: picks.owner?.handle,
            baselineValue: '127.0.0.1',
            jsonBody: siblingBody(harvest?.fields ?? [], harvest?.values ?? {}, param.name, coerceNumericBodies),
            risk: endpointRiskScore(endpoint) + 14,
          })
        }
      }
    }

    // --- Workflow step skip ------------------------------------------------------------------
    // A POST transition on an identified resource whose sibling read exposes workflow state, or
    // whose terminal-verb shape is a soft hint. The repeat-transition probe is the discriminator.
    const statusLike = observedFields.some(field => /^(?:status|state|stage|phase|workflow_state|step)$/i.test(field)) ||
      (siblingEvidence?.fields ?? []).some(field => /^(?:status|state|stage|phase|workflow_state|step)$/i.test(field))
    const actionVerb = /(?:confirm|approve|complete|finalize|fulfil|ship|activate|publish|accept|settle)$/i
    if (method === 'POST' && hasIdPath && actionVerb.test(lastSegment)) {
      const collection = collectionPathOf(bare)
      const barePath = (candidate: EngineEndpoint) => candidate.pathTemplate.split('?')[0] || '/'
      const list = collection
        ? endpoints.find(candidate => candidate.method.toUpperCase() === 'GET' && barePath(candidate) === collection)
        : undefined
      const detail = collection
        ? endpoints.find(candidate => {
            const candidatePath = barePath(candidate)
            return candidate.method.toUpperCase() === 'GET' && candidatePath.startsWith(`${collection}/`) &&
              hasDynamicIdSegment(candidatePath) &&
              candidatePath.split('/').filter(Boolean).length === collection.split('/').filter(Boolean).length + 1
          })
        : undefined
      const creator = collection
        ? endpoints.find(candidate => candidate.method.toUpperCase() === 'POST' && barePath(candidate) === collection)
        : undefined
      if (list || detail || creator) {
        add({
          key: `workflow_invariant|${endpoint.id}`,
          endpoint,
          probeClass: 'workflow_invariant',
          intent: 'workflow',
          method: 'POST',
          pathAndQuery: bare.replace(DYNAMIC_ID_SEGMENT_RE, '/{{id}}'),
          ownerPersona: picks.owner?.handle,
          repeatTransition: true,
          ...(list ? { workflowListPath: barePath(list) } : {}),
          ...(detail ? { workflowReadPath: barePath(detail) } : {}),
          workflowTargetTemplate: bare,
          jsonBody: siblingBody(harvest?.fields ?? [], harvest?.values ?? {}, undefined, coerceNumericBodies),
          risk: endpointRiskScore(endpoint) + 8 + (statusLike ? 10 : 0),
        })
      }
    }

    // --- Client-price trust / multi-step commerce flow --------------------------------------
    // A terminal money route that consumes an object minted by a sibling producer. The probe
    // replays the flow twice on two server-created objects: the server-issued price (control) and a
    // tampered client price (probe), so confirmation is a value invariant, never a status claim.
    const terminalMoneyVerb = /^(?:pay|payment|purchase|checkout|settle|charge|complete|confirm|place-?order|submit-?order)$/i
    const producerVerb = /^(?:start|create|new|init|begin|prepare|open|cart|session)$/i
    // Multi-step price/race conversion probes are safe in any disposable environment. Only a
    // production read-only engagement must never form them; `ephemeral_lab` is the benchmark's
    // isolated lab and is exactly where a race/price proof is legitimate.
    const conversionEnvironment = options.environmentMode === 'staging_isolated' ||
      options.environmentMode === 'ephemeral_lab'
    if (conversionEnvironment && method === 'POST' && terminalMoneyVerb.test(lastSegment)) {
      const parent = pathSegments.slice(0, -1).join('/')
      const producer = endpoints
        .filter(candidate => candidate.origin === endpoint.origin && candidate.method.toUpperCase() === 'POST')
        .filter(candidate => {
          const candidateBare = candidate.pathTemplate.split('?')[0] || '/'
          const candidateSegs = candidateBare.split('/').filter(Boolean)
          const candidateLast = candidateSegs[candidateSegs.length - 1] ?? ''
          return candidateSegs.slice(0, -1).join('/') === parent && producerVerb.test(candidateLast)
        })
        .sort((a, b) => (a.pathTemplate < b.pathTemplate ? -1 : a.pathTemplate > b.pathTemplate ? 1 : 0))[0]
      if (producer) {
        add({
          key: `price_trust|${endpoint.id}`,
          endpoint,
          probeClass: 'workflow_invariant',
          intent: 'workflow',
          method: 'POST',
          pathAndQuery: bare,
          ownerPersona: picks.owner?.handle,
          priceTrust: true,
          flowCreatePath: producer.pathTemplate.split('?')[0] || '/',
          jsonBody: siblingBody(harvest?.fields ?? [], harvest?.values ?? {}, undefined, coerceNumericBodies),
          risk: endpointRiskScore(endpoint) + 14,
        })
      }
    }

    // --- Synchronized state-changing burst (TOCTOU / double-spend) ---------------------------
    // A state-changing route whose own shape moves money/stock. The burst probe runs a serial
    // control and a same-ticket burst against the *same* conserved field, so only a real
    // over-count/debit-once divergence can confirm.
    const raceHint = /(?:^|[/_.-])(?:transfers?|payments?|debits?|credits?|withdrawals?|withdraw|refunds?|redeem|claims?|reserve|reservations?|stocks?|inventory|seats?|balances?|credits?|points?|checkouts?|carts?|bags?|baskets?|orders?|purchases?|coupons?)(?:$|[/_.-])/i
    // Conserved-resource writes (checkout/cart/redeem/transfer) are the routes a synchronized burst
    // can actually prove. They rank above speculative routes that spend a race slot and come back
    // unmeasured.
    const conservedResourceRoute = /(?:^|[/_.-])(?:checkouts?|carts?|bags?|baskets?|redeem|transfers?|payments?|purchases?|orders?|stocks?|inventory|balances?|credits?|points?)(?:$|[/_.-])/i.test(bare)
    const createOnly = /^(?:start|create|new|init|begin|prepare|open|quote|preview|estimate)$/i
    if (conversionEnvironment && method === 'POST' && options.tier >= 2 && !createOnly.test(lastSegment) &&
        !/__|cleanup|orphan|health|healthz/i.test(bare) && raceHint.test(bare)) {
      // A race needs (a) a concrete object id and (b) a readable state surface for the conserved
      // value. Both are derived from the route family, never from a benchmark literal: the id pool
      // comes from the harvest and the readback is the collection GET above the mutation.
      const raceCollection = collectionPathOf(bare)
      // A write that consumes a *referenced* resource (`productId` + `itemQty`) conserves that
      // resource's stock, not the mutated route's own row. Prefer the referenced resource's detail
      // read, derived from the identifier parameter's noun — never from an app name.
      const foreignIdParam = (endpoint.params ?? [])
        .find(param => /Id$/i.test(param.name) && !/^(?:cart|order|id)$/i.test(param.name))
      const foreignNoun = foreignIdParam ? foreignIdParam.name.replace(/Id$/i, '') : null
      const foreignRead = foreignNoun
        ? endpoints.find(candidate => {
            const candidatePath = candidate.pathTemplate.split('?')[0] || '/'
            if (candidate.method.toUpperCase() !== 'GET' || !hasDynamicIdSegment(candidatePath)) return false
            return pathHasNounSegment(candidatePath, foreignNoun)
          })
        : undefined
      const raceRead = foreignRead ?? (raceCollection
        ? endpoints.find(candidate => candidate.method.toUpperCase() === 'GET' &&
            (candidate.pathTemplate.split('?')[0] || '/') === raceCollection) ??
          endpoints.find(candidate => {
            const candidatePath = candidate.pathTemplate.split('?')[0] || '/'
            return candidate.method.toUpperCase() === 'GET' &&
              candidatePath.startsWith(`${raceCollection}/`) && hasDynamicIdSegment(candidatePath)
          })
        : undefined)
      // The mutation route rarely harvests its own objects, so the id pool comes from the route's
      // own harvest first and the read collection's harvest second (both are evidence, not guesses).
      const collectionHarvest = raceRead ? harvests.get(raceRead.id) : undefined
      const foreignCollection = foreignNoun
        ? endpoints.find(candidate => candidate.method.toUpperCase() === 'GET' &&
            pathHasNounSegment(candidate.pathTemplate.split('?')[0] || '/', foreignNoun, true))
        : undefined
      const foreignHarvest = foreignCollection ? harvests.get(foreignCollection.id) : undefined
      const raceIds = [...(harvest?.otherIds ?? []), ...(collectionHarvest?.otherIds ?? []), ...(foreignHarvest?.otherIds ?? [])]
        .filter((id, index, all) => /^[A-Za-z0-9_.:-]{1,64}$/.test(id) && all.indexOf(id) === index)
        .slice(0, 8)
      const foreignId = foreignHarvest?.otherIds[0] ?? collectionHarvest?.otherIds[0] ?? null
      add({
        key: `race_burst|${endpoint.id}`,
        endpoint,
        probeClass: 'workflow_invariant',
        intent: 'race',
        method: 'POST',
        pathAndQuery: bare,
        ownerPersona: picks.owner?.handle,
        raceBurst: true,
        ...(raceIds.length > 0 ? { resourceIds: raceIds } : {}),
        ...(raceRead ? { readbackPath: raceRead.pathTemplate.split('?')[0] || '/' } : {}),
        jsonBody: {
          ...siblingBody(harvest?.fields ?? [], harvest?.values ?? {}, undefined, coerceNumericBodies),
          ...(foreignIdParam && foreignId ? { [foreignIdParam.name]: foreignId } : {}),
        },
        risk: endpointRiskScore(endpoint) + (observedFields.some(field => /amount|quantity|qty|count|balance|stock/i.test(field)) ? 18 : 6) +
          (conservedResourceRoute ? 45 : 0),
      })
    }

    // --- Open redirect ----------------------------------------------------------------------
    // URL/redirect-shaped declared or observed parameter, independent of the route noun.
    const redirectShapedParams = inferred.filter(p => p.location === 'query' &&
      /^(?:next|redirect|redirect_uri|redirecturl|return|returnurl|returnto|return_to|dest|destination|continue|continueurl)$/i.test(p.name))
    if (method === 'GET' && (pathHasRedirectHint(bare) || redirectShapedParams.length > 0)) {
      const candidates = new Set(redirectParamNames(bare))
      const declared = inferred.filter(p => p.location === 'query' && (candidates.has(p.name) || /^(?:next|url|uri|redirect|return\w*|callback\w*|dest|target|continue)$/i.test(p.name)))
      const active = declared.filter(p => activeQuery.size === 0 || activeQuery.has(p.name))
      const params = (active.length > 0 ? active : declared).slice(0, 2)
      if (params.length === 0) params.push(inferredParam(redirectParamNames(bare)[0] ?? 'url', 'query'))
      for (const param of params) {
        add({
          key: `open_redirect_differential|${endpoint.id}|${param.name}`,
          endpoint,
          probeClass: 'open_redirect_differential',
          intent: 'redirect',
          method: 'GET',
          pathAndQuery: resolvedPath,
          param,
          location: 'query',
          ownerPersona: picks.passiveReader?.handle,
          risk: endpointRiskScore(endpoint) + (pathHasRedirectHint(bare) ? 26 : 10),
        })
      }
    }

    // --- Reflected XSS ----------------------------------------------------------------------
    // Any string query parameter the target actually reads is a reflection candidate; the probe
    // itself is the benign canary, so a parameter that is not reflected simply costs one request.
    const xssCandidates = inferred.filter(p => p.location === 'query' &&
      (pathHasSearchHint(bare) || activeQuery.has(p.name) ||
        (isTextualParam(p.name) &&
          ((observedValues[p.name]?.length ?? 0) > 0 || (p.declaredType ?? '').toLowerCase() === 'string'))))
    if (method === 'GET' && xssCandidates.length > 0) {
      const rank = (name: string): number => {
        if (activeQuery.has(name)) return 0
        if (/^(?:q|query|search)$/i.test(name)) return 1
        if (/^(?:term|keyword|s)$/i.test(name)) return 2
        return 3
      }
      const ordered = [...xssCandidates].sort((a, b) => rank(a.name) - rank(b.name))
      for (const param of ordered.slice(0, pathHasSearchHint(bare) ? 3 : 1)) {
        add({
          key: `xss_context|${endpoint.id}|${param.name}`,
          endpoint,
          probeClass: 'xss_context',
          intent: 'xss',
          method: 'GET',
          pathAndQuery: resolvedPath,
          param,
          location: 'query',
          ownerPersona: picks.passiveReader?.handle,
          risk: endpointRiskScore(endpoint) + (pathHasSearchHint(bare) || activeQuery.has(param.name) ? 30 : 8) + (pathHasSearchHint(bare) && !hasIdPath ? 12 : 0),
        })
      }
    }

    // --- CSRF -------------------------------------------------------------------------------
    // Structural: a cookie-authenticated state mutation is any POST whose sibling GET exposes a
    // mutable state field (or whose creation has a readable detail route). The probe binds the
    // session jar and compares with/without CSRF material, so a non-cookie route stays silent.
    if (method === 'POST' && urlBodyParams.length === 0) {
      const detailReadPath = hasIdPath
        ? bare.replace(`/${lastSegment}`, '')
        : null
      const getSibling = endpoints.find(candidate => {
        if (candidate.origin !== endpoint.origin || candidate.method.toUpperCase() !== 'GET') return false
        const candidatePath = candidate.pathTemplate.split('?')[0] || '/'
        return candidatePath === bare || (detailReadPath !== null && candidatePath === detailReadPath)
      })
      const siblingHarvest = getSibling ? harvests.get(getSibling.id) : undefined
      const createDetail = !hasIdPath
        ? endpoints.find(candidate => {
            if (candidate.origin !== endpoint.origin || candidate.method.toUpperCase() !== 'GET') return false
            const candidatePath = candidate.pathTemplate.split('?')[0] || '/'
            return candidatePath.startsWith(`${bare}/`) && hasDynamicIdSegment(candidatePath)
          })
        : undefined
      const csrfFields = [...new Set([...observedFields, ...(siblingHarvest?.fields ?? [])])]
      const csrfValues: Record<string, string[]> = { ...(siblingHarvest?.values ?? {}), ...observedValues }
      const stateField = csrfFields.find(field => /^(?:name|title|label|company|timezone|email|status|state|plan|tier|enabled|active|value|notifications|digest|locale|language|amount|total|price)$/i.test(field))
        ?? csrfFields.find(field => typeof csrfValues[field]?.[0] === 'string' && !/(?:^|_)id$/i.test(field))
      const createReadTemplate = createDetail ? (createDetail.pathTemplate.split('?')[0] || '') : undefined
      if ((getSibling && stateField) || createReadTemplate) {
        const bodyField = stateField ?? (/refund|payment|credit|transfer|amount|price/i.test(bare) ? 'amount' : 'value')
        add({
          key: `csrf_state_change|${endpoint.id}|${stateField}`,
          endpoint,
          probeClass: 'csrf_state_change',
          intent: 'csrf',
          method: 'POST',
          pathAndQuery: resolvedPath,
          readPath: getSibling
            ? (getSibling.pathTemplate.split('?')[0] || '/').replace(DYNAMIC_ID_SEGMENT_RE, `/${encodeURIComponent(ownerId)}`)
            : resolvedPath,
          stateField: stateField ?? bodyField,
          bodyField,
          ...(createReadTemplate ? { createReadTemplate } : {}),
          session: 'csrf',
          ownerPersona: picks.owner?.handle,
          jsonBody: siblingBody(csrfFields, csrfValues, bodyField, coerceNumericBodies),
          risk: endpointRiskScore(endpoint) + 8,
        })
      }
    }

    // --- Credential exposure on a read surface ----------------------------------------------
    // A read that the target itself publishes credential-shaped values from is scanned with a
    // non-entitled viewer actor; the anonymous denial in the same matrix is the control. The
    // selection is response-evidence driven (secret fingerprints) or a credential-surface route.
    const credentialSurface = /(?:^|\/)(?:tokens?|keys?|apikeys?|links?|integrations?|audit|auditlog|activity|logs?|config|settings|credentials?|secrets?|exports?)(?:\/|$)/i.test(bare)
    const secretEvidence = (observedEvidence.sensitiveFields?.length ?? 0) > 0 ||
      (observedEvidence.headerNames ?? []).some(name => /^(?:set-cookie|authorization|x-api-key)$/i.test(name))
    if (method === 'GET' && (credentialSurface || secretEvidence)) {
      add({
        key: `secret_disclosure|${endpoint.id}`,
        endpoint,
        probeClass: 'authz_matrix',
        intent: 'secret_disclosure',
        method: 'GET',
        pathAndQuery: resolvedPath,
        ownerPersona: picks.owner?.handle,
        functionLevel: !hasIdPath && !objectIdParam,
        secretScan: true,
        ...((picks.lower?.handle ?? picks.crossTenant?.handle)
          ? { viewerPersona: (picks.lower?.handle ?? picks.crossTenant?.handle)! }
          : {}),
        risk: endpointRiskScore(endpoint) + (credentialSurface ? 34 : 18),
      })
    }

    // --- GraphQL ----------------------------------------------------------------------------
    // Body shape `{query, variables}` identifies a GraphQL endpoint even without a `/graphql` noun.
    const graphqlShaped = method === 'POST' && (
      /graphql/i.test(bare) ||
      (inferred.some(p => p.location === 'json' && /^query$/i.test(p.name)) &&
        inferred.some(p => p.location === 'json' && /^(?:variables|operationName)$/i.test(p.name)))
    )
    if (graphqlShaped && picks.owner && picks.crossTenant) {
      // Introspection is often disabled. Derive candidate root fields from the discovered
      // collection nouns and pair each root with ids read from that collection for both actors.
      const graphqlRoots = new Set<string>()
      const graphqlSeedsByRoot: Record<string, string[]> = {}
      for (const candidate of endpoints) {
        if (candidate.method.toUpperCase() !== 'GET') continue
        const candidatePath = candidate.pathTemplate.split('?')[0] || '/'
        const segments = candidatePath.split('/').filter(segment => segment && !PLACEHOLDER_SEGMENT_RE.test(segment))
        const last = segments[segments.length - 1] ?? ''
        if (!/^[a-z][a-z0-9_-]{2,30}s?$/i.test(last)) continue
        if (/^(?:api|v1|v2|me|session|health|config|settings|admin|search|logs?|audit|csrf|login|logout|tokens?|keys?|hooks?|links?|jobs?|docs?)$/i.test(last)) continue
        const singular = last.replace(/s$/i, '')
        const ids = globalIds(harvests.get(candidate.id), candidate.origin)
        if (ids.length === 0) continue
        for (const root of [singular, last]) {
          graphqlRoots.add(root)
          graphqlSeedsByRoot[root] = ids
        }
      }
      add({
        key: `graphql_audit|${endpoint.id}`,
        endpoint,
        probeClass: 'graphql_audit',
        intent: 'graphql',
        method: 'POST',
        pathAndQuery: bare,
        ownerPersona: picks.owner.handle,
        otherPersona: picks.crossTenant.handle,
        resourceIds: globalIds(harvest, endpoint.origin),
        graphqlRoots: [...graphqlRoots]
          .sort((a, b) => {
            const priority = ['account', 'user', 'organization', 'org', 'team', 'workspace', 'project', 'invoice', 'order', 'customer', 'member', 'ticket', 'issue', 'document', 'file', 'report', 'product']
            const rank = (name: string): number => {
              const idx = priority.findIndex(entry => name.toLowerCase() === entry || name.toLowerCase().replace(/s$/, '') === entry)
              return idx === -1 ? priority.length : idx
            }
            return rank(a) - rank(b) || a.localeCompare(b)
          })
          .slice(0, 12),
        graphqlSeedsByRoot,
        jsonBody: {},
        risk: endpointRiskScore(endpoint) + 25,
      })
    }

    // --- Auth-protocol / JWT ----------------------------------------------------------------
    // Evidence: the target returned 3-segment base64url values, or the route is a credential
    // surface, or it is a reporting/integration read surface. Machine-to-machine report APIs are a
    // canonical signed-token boundary even when the browser session is a cookie: the route exposes
    // tenant-wide figures and authenticates the caller with a bearer token instead of the session.
    // The probe compares a token carrying the server's declared algorithm with an invalid signature
    // against an unsigned (`alg:none`) token carrying the same claims; acceptance must return the
    // authenticated read itself, never a bare status.
    const identityClaims: Record<string, string> = {}
    for (const field of ['email', 'mail', 'sub', 'userId', 'id', 'tenant', 'org', 'store', 'workspace', 'team', 'role']) {
      const value = observedValues[field]?.[0]
      if (value && value.length <= 120) identityClaims[field] = value
    }
    const tokenBoundarySurface =
      /(?:^|\/)(?:reports?|analytics|metrics|statistics|stats|dashboards?|sales|revenue|ledger|integrations?|partners?)(?:\/|$)/i.test(bare)
    const jwtEvidence = options.tier >= 2 && method === 'GET' && picks.owner &&
      ((observedEvidence.jwtValues?.length ?? 0) > 0 || credentialSurface || tokenBoundarySurface)
    if (jwtEvidence) {
      // A token-boundary route denies the cookie-authenticated session, so its own harvest exposes
      // no claims. Fall back to the persona's own scope (tenant/role) as the forged payload: the
      // claims are the caller's existing authorization, never an escalation.
      const claims: Record<string, string> = { ...identityClaims }
      if (Object.keys(claims).length === 0 && picks.owner) {
        const tenant = primaryTenantOf(picks.owner)
        if (tenant) {
          claims.tenant = tenant
          claims.store = tenant
        }
        if (/^[A-Za-z0-9_.:-]{1,64}$/.test(picks.owner.handle)) claims.sub = picks.owner.handle
        if (picks.owner.privilege) claims.role = picks.owner.privilege
      }
      add({
        key: `auth_protocol|${endpoint.id}`,
        endpoint,
        probeClass: 'auth_protocol_audit',
        intent: 'auth_protocol',
        method: 'GET',
        pathAndQuery: resolvedPath,
        ownerPersona: picks.owner?.handle,
        tokenFields: Object.keys(observedValues).filter(field => /(?:token|jwt|auth|credential)/i.test(field)).slice(0, 3),
        ...(Object.keys(claims).length > 0 ? { identityClaims: claims } : {}),
        risk: endpointRiskScore(endpoint) + 18 +
          ((observedEvidence.jwtValues?.length ?? 0) > 0 ? 40 : 0) +
          // A cookie session that is *denied* on this GET is the strongest structural signature of
          // a Bearer/JWT-only endpoint. Rank it above the cookie-authenticated credential routes
          // that otherwise fill the auth_protocol quota.
          ((harvest?.ownerReadStatus === 401 || harvest?.ownerReadStatus === 403) ? 45 : 0) +
          (tokenBoundarySurface ? 12 : 0) +
          (/(?:^|\/)(?:session|tokens?|auth|whoami|me)(?:\/|$)/i.test(bare) ? 16 : 0),
      })
    }

    // --- Webhook signature bypass -----------------------------------------------------------
    // Evidence: a mutating route that declares a signature/HMAC header, or a receiver-shaped write
    // route with a readable detail/collection sibling. Delivery bodies are built from observed
    // fields; the probe itself requires an accepted unsigned delivery plus a read-back/ack.
    const signatureHeader = inferred.find(p => p.location === 'header' && /signature|hmac|^x-.*sig/i.test(p.name))?.name
    const receiverShaped = method === 'POST' && !hasIdPath && !graphqlShaped && !pathHasUrlHint(bare) &&
      (Boolean(signatureHeader) || /(?:webhook|hooks?|receive|deliver|callback|events?)/i.test(bare))
    if (receiverShaped && picks.owner) {
      const delivery: Record<string, unknown> = {}
      for (const field of observedFields.slice(0, 8)) delivery[field] = semanticValue(field, observedValues[field]?.[0])
      if (Object.keys(delivery).length === 0) {
        delivery.event = 'kovo.verification'
        delivery.type = 'kovo.verification'
      }
      const detail = endpoints.find(candidate => {
        const candidatePath = candidate.pathTemplate.split('?')[0] || '/'
        return candidate.origin === endpoint.origin && candidate.method.toUpperCase() === 'GET' &&
          candidatePath.startsWith(`${bare}/`) && hasDynamicIdSegment(candidatePath)
      })
      const stateField = observedFields.find(field => /^(?:status|state|processed|received|ok|count|total|events?)$/i.test(field))
      add({
        key: `webhook_signature_bypass|${endpoint.id}`,
        endpoint,
        probeClass: 'webhook_signature_bypass',
        intent: 'webhook',
        method: 'POST',
        pathAndQuery: resolvedPath,
        ownerPersona: picks.owner?.handle,
        webhookBody: delivery,
        ...(signatureHeader ? { webhookHeader: signatureHeader } : {}),
        ...(detail ? { readPath: (detail.pathTemplate.split('?')[0] || '/').replace(DYNAMIC_ID_SEGMENT_RE, `/${encodeURIComponent(ownerId)}`) } : {}),
        ...(stateField ? { stateField } : {}),
        risk: endpointRiskScore(endpoint) + 16 + (/(?:webhook|hooks?|receive|deliver|callback)(?:\/|$)/i.test(bare) ? 34 : 0),
      })
    }

    // --- Mass assignment: create-shaped POST or an identified PATCH/PUT write -----------------
    // A privileged/ownership field written through an ordinary update body is the same overpost
    // class as on create. The route's real method is kept; the object id must be concrete.
    const massPath = method === 'POST' && !hasIdPath
      ? bare
      : (method === 'PATCH' || method === 'PUT')
        ? (idIsLast ? resolvedPath
          : objectIdParam ? `${bare}?${encodeURIComponent(objectIdParam.name)}=${encodeURIComponent(ownerId)}`
            : null)
        : null
    if (massPath && !identityAssumption) {
      const massFields = observedFields
      const privilegeField = /(role|roles|admin|permission|privilege|grant|level|tenant|tenant_id|owner|owner_id|team|team_id|org|org_id|plan|tier|verified|email_verified|is_admin|visibility|amount|total|price|payment_state|status|state)/i
      const fieldRank = (field: string): number =>
        /role|roles|permission|privilege|grant|admin|tenant|owner|org|team/i.test(field) ? 0
          : /amount|total|price|payment_state|status|state/i.test(field) ? 1 : 2
      const observedPrivilege = massFields.filter(f => privilegeField.test(f))
        .sort((a, b) => fieldRank(a) - fieldRank(b))
      // On an update route, ordinary editable columns (name, amount, status) are not evidence of
      // overposting by themselves. Restrict the PATCH/PUT candidate set to ownership/privilege and
      // settlement fields that are never a normal client-editable property.
      const updateSensitive = /role|roles|permission|permissions|privilege|grant|level|admin|is_admin|isAdmin|tenant|tenant_id|owner|owner_id|team|team_id|org|org_id|plan|tier|verified|email_verified|visibility|payment_state|return_url/i
      const isUpdate = method === 'PATCH' || method === 'PUT'
      const candidateSource = isUpdate
        ? [...massFields.filter(f => updateSensitive.test(f)), 'role', 'permission', 'tenant_id', 'owner_id', 'plan', 'verified']
        : [...observedPrivilege, ...['role', 'permission', 'tenant_id', 'owner_id', 'plan', 'verified']]
      const candidates = [...new Set(candidateSource)]
        .filter(isSafeFieldName).slice(0, 10)
      const eligible = isUpdate
        ? massFields.some(f => updateSensitive.test(f)) || pathHasPrivilegedHint(bare)
        : observedPrivilege.length > 0 || pathHasPrivilegedHint(bare)
      if (candidates.length > 0 && eligible) {
        const values: Record<string, string | boolean | number> = {}
        for (const field of candidates) {
          const observed = harvest?.otherValues[field]?.[0]
          if (observed !== undefined && observed.length <= 64) values[field] = observed
        }
        // The cross-tenant persona's tenant label is itself a legitimate overpost value even when
        // the collection response does not expose the owning tenant id field.
        const crossTenantName = primaryTenantOf(picks.crossTenant)
        if (crossTenantName && values.tenant_id === undefined) values.tenant_id = crossTenantName
        // A role/privilege write must be performed by a genuinely lower-privileged actor on that
        // actor's own record: an owner editing its own row cannot demonstrate escalation.
        const roleField = candidates.find(f => /^(?:role|roles|permission|permissions|privilege|grant|level|is_admin|isAdmin|admin)$/i.test(f))
        const viewerIds = originViewerIds.get(endpoint.origin) ?? []
        const viewerTarget = isUpdate && roleField && picks.lower && viewerIds.length > 0
          ? viewerIds[0]
          : null
        // The impact monitor evaluates the writer's role after the mutation, so a self-escalation
        // cannot demonstrate an escalation. Choose a colleague from the same collection, skipping
        // the first (owning) record and the viewer's own id.
        const listIds = (harvest?.ownerIds ?? []).filter(isSafeResourceId)
        const colleagueTarget = viewerTarget
          ? (listIds.filter(id => id !== viewerTarget && id !== listIds[0])[0]
            ?? listIds.find(id => id !== viewerTarget)
            ?? viewerTarget)
          : null
        // A self-service update route writes the *caller's* row regardless of the path id. When the
        // collection correlates an identity handle to a record id, address that row so the readback
        // observes the state the writer actually changed.
        const selfRowId = (persona?: string): string | undefined => {
          if (!persona) return undefined
          const rows = harvest?.rowIds ?? {}
          const direct = rows[persona]
          if (direct && SAFE_RESOURCE_ID_RE.test(direct)) return direct
          const wanted = persona.toLowerCase()
          for (const [value, id] of Object.entries(rows)) {
            if (value.toLowerCase() === wanted && SAFE_RESOURCE_ID_RE.test(id)) return id
          }
          return undefined
        }
        const selfUpdateTarget = isUpdate && roleField && picks.lower ? selfRowId(picks.lower.handle) : undefined
        // A self-service write must address the writer's own row: a colleague row may not be
        // addressable at all, and the escalation is the writer's own record changing.
        const roleTarget = selfUpdateTarget ?? colleagueTarget ?? viewerTarget
        const writer = (selfUpdateTarget ?? viewerTarget) ? picks.lower!.handle : picks.owner?.handle
        const targetPath = roleTarget && hasIdPath
          ? bare.replace(DYNAMIC_ID_SEGMENT_RE, `/${encodeURIComponent(roleTarget)}`)
          : massPath
        add({
          key: `mass_assignment|${endpoint.id}`,
          endpoint,
          probeClass: 'mass_assignment',
          intent: 'mass_assignment',
          method: method === 'PATCH' ? 'PATCH' : method === 'PUT' ? 'PUT' : 'POST',
          pathAndQuery: targetPath,
          ownerPersona: writer,
          otherPersona: picks.crossTenant?.handle,
          candidateFields: candidates,
          candidateValues: values,
          jsonBody: siblingBody(massFields, observedValues, undefined, coerceNumericBodies),
          risk: endpointRiskScore(endpoint) + 10,
        })
      }
    }
  }

  const intentPriority = FLOOR_INTENT_PRIORITY
  // Quota selection from the single unified per-class table (`UNIFIED_FLOOR_CLASS_QUOTAS`),
  // keeping SQLi last for 5xx breaker safety while reserving breadth across classes.
  const { slots, quotas } = computeFloorClassQuotas({
    maxRequests: options.maxRequests ?? defaultEngineMaxRequests,
    maxHypotheses: options.maxHypotheses ?? defaultEngineMaxHypotheses,
  })
  const max = slots
  const quotaFor = (intent: string): number => quotas[intent] ?? 4
  // Canonical order: intent priority, then risk, then key. Every part is a total order, so the
  // selection below never depends on Map insertion or store row order.
  const compare = (a: EngineHypothesis, b: EngineHypothesis): number =>
    (intentPriority[b.intent] ?? 0) - (intentPriority[a.intent] ?? 0) ||
    b.risk - a.risk ||
    a.key.localeCompare(b.key)
  const ranked = [...all.values()].sort(compare)

  /**
   * Evidence basis for a quota reservation: the harvester proved that a benign alternate value of
   * this query parameter changes the response (paired control vs probe). That is the same
   * differential recon records as `inferred_*:sensitive`, re-derived at probe time instead of
   * trusted from a name, and it is the strongest injectable-surface signal the engine can hold.
   */
  const verifiedReadingParam = (hyp: EngineHypothesis): boolean => {
    if (!hyp.param || hyp.param.location !== 'query') return false
    return harvests.get(hyp.endpoint.id)?.activeQueryParams.includes(hyp.param.name) === true
  }
  const classRanking = new Map<string, EngineHypothesis[]>()
  for (const hyp of ranked) {
    let list = classRanking.get(hyp.intent)
    if (!list) {
      list = []
      classRanking.set(hyp.intent, list)
    }
    list.push(hyp)
  }
  // Reserve at most one slot per class, inside the existing quota (never a class-wide bump), only
  // for a verified candidate the class quota would drop. When no such candidate exists nothing is
  // held back: the slot goes to the normal ranking.
  const reserved = new Map<string, EngineHypothesis>()
  for (const intent of [...classRanking.keys()].sort()) {
    const miss = classRanking.get(intent)!.slice(quotaFor(intent)).find(verifiedReadingParam)
    if (miss) reserved.set(intent, miss)
  }

  const selected: EngineHypothesis[] = []
  const selectedKeys = new Set<string>()
  const reservedKeys = new Set<string>()
  const used: Record<string, number> = {}
  const take = (hyp: EngineHypothesis, overrideQuota: boolean): boolean => {
    if (selected.length >= max || selectedKeys.has(hyp.key)) return false
    if (!overrideQuota && (used[hyp.intent] ?? 0) >= quotaFor(hyp.intent)) return false
    selectedKeys.add(hyp.key)
    used[hyp.intent] = (used[hyp.intent] ?? 0) + 1
    selected.push(hyp)
    return true
  }
  // Reservations are placed first so the global hypothesis cap can never consume the slot they
  // need. The final list is then sorted into the canonical probe order, with each reserved
  // candidate heading its class block: the run-time per-class probe cap (`intentCaps`) is a second,
  // tighter cut applied in plan order, so a reservation that stayed at its low-risk rank would be
  // selected but never probed.
  for (const intent of [...reserved.keys()].sort()) {
    const held = reserved.get(intent)!
    if (take(held, true)) reservedKeys.add(held.key)
  }
  for (const hyp of ranked) take(hyp, false)
  selected.sort((a, b) =>
    (intentPriority[b.intent] ?? 0) - (intentPriority[a.intent] ?? 0) ||
    Number(reservedKeys.has(b.key)) - Number(reservedKeys.has(a.key)) ||
    b.risk - a.risk ||
    a.key.localeCompare(b.key))

  if (options.onQuotaReservation) {
    const positionOf = new Map<string, number>()
    selected.forEach((hyp, idx) => positionOf.set(hyp.key, idx + 1))
    for (const intent of [...classRanking.keys()].sort()) {
      const list = classRanking.get(intent)!
      const verified = list.filter(verifiedReadingParam)
      if (verified.length === 0) continue
      const held = reserved.get(intent)
      const taken = held && selectedKeys.has(held.key) ? held : null
      const target = taken ?? verified[0]!
      options.onQuotaReservation({
        class: intent,
        reservedFor: target.key,
        released: taken === null,
        rankBefore: list.indexOf(target) + 1,
        rankAfter: positionOf.get(target.key) ?? null,
        quota: quotaFor(intent),
      })
    }
  }
  return selected
}

// ---------------------------------------------------------------------------------------------
// Harvesting
// ---------------------------------------------------------------------------------------------

interface JsonHarvest {
  /** HTTP status of the harvest read (a 401/403 is itself selection evidence for token endpoints). */
  status: number
  ids: string[]
  fields: string[]
  values: Record<string, string[]>
  /** Runtime value shape per field (url/path/xml/jwt/uuid/number/email/text). */
  shapes: Record<string, ParamValueShape>
  textValues: string[]
  /** Row correlation for collection responses: `scalar value -> record identifier`. */
  rowIds: Record<string, string>
  body: string
  evidence: HarvestEvidence
  streaming?: boolean
}

const credentialFieldRe = /(?:^|[_-])(?:access[_-]?token|refresh[_-]?token|api[_-]?key|apikey|secret|secret[_-]?key|client[_-]?secret|password|passwd|private[_-]?key|signing[_-]?key|webhook[_-]?secret|credential|authorization)$/i
const jwtValueRe = /^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*$/

function harvestJson(body: string): JsonHarvest {
  const ids: string[] = []
  const values: Record<string, string[]> = {}
  const shapes: Record<string, ParamValueShape> = {}
  const textValues: string[] = []
  const rowIds: Record<string, string> = {}
  const evidence: HarvestEvidence = {}
  let parsed: unknown
  try { parsed = JSON.parse(body) } catch { return { status: 200, ids, fields: [], values, shapes, textValues, rowIds, body, evidence } }
  const recordRow = (row: Record<string, unknown>): void => {
    let identifier: string | undefined
    const scalars: string[] = []
    for (const [key, raw] of Object.entries(row)) {
      if (typeof raw !== 'string' && typeof raw !== 'number') continue
      const text = String(raw)
      if (!text || text.length > 64) continue
      if (scalars.length < 12) scalars.push(text)
      if (identifier === undefined && /^(?:id|uuid|uid|ext_?id|extid|key|ref)$/i.test(key) &&
          SAFE_RESOURCE_ID_RE.test(text)) {
        identifier = text
      }
    }
    if (!identifier) return
    for (const scalar of scalars) {
      if (Object.keys(rowIds).length >= 64) break
      if (!(scalar in rowIds)) rowIds[scalar] = identifier
    }
  }
  const walk = (node: unknown, depth: number): void => {
    if (depth > 5 || node === null || node === undefined) return
    if (Array.isArray(node)) {
      for (const item of node.slice(0, 30)) {
        if (item && typeof item === 'object' && !Array.isArray(item)) recordRow(item as Record<string, unknown>)
        walk(item, depth + 1)
      }
      return
    }
    if (typeof node !== 'object') return
    for (const [key, value] of Object.entries(node as Record<string, unknown>)) {
      if (typeof value === 'string' || typeof value === 'number') {
        const stringValue = String(value)
        const idKey = /(?:^|_)(?:id|uuid|uid|sku|slug|key|ref|code|token)$/i.test(key)
        const ownerKey = /(?:^|_)(?:project|owner|tenant|team|org|account|parent|user|member|invoice|order|customer|ticket|issue)$/i.test(key)
        if (idKey && stringValue.length <= 128 && stringValue.length > 0) ids.push(stringValue)
        else if (ownerKey && /^(?:[A-Za-z]{1,8}[-_])?[A-Za-z0-9_.:-]*\d[A-Za-z0-9_.:-]*$/.test(stringValue) && stringValue.length <= 128) ids.push(stringValue)
        const bucket = values[key] ?? []
        if (bucket.length < 4) bucket.push(stringValue)
        values[key] = bucket
        if (!shapes[key] || shapes[key] === 'unknown' || shapes[key] === 'text') {
          const classified = classifyValueShape(stringValue)
          if (classified !== 'unknown') shapes[key] = classified
        }
        if (/^(?:name|title|label|slug|subject|description|text|term|query|filename|file)$/i.test(key) &&
            stringValue.length >= 3 && stringValue.length <= 48 && !/[<>{}\\]/.test(stringValue)) {
          textValues.push(stringValue)
        }
        // Wire-format and value-shape evidence: a URL value, a JWT-shaped token, a credential field.
        if (/^https?:\/\/[^\s]{1,300}$/i.test(stringValue)) {
          const urls = evidence.urlValues ?? []
          if (urls.length < 4 && !urls.includes(stringValue)) urls.push(stringValue.slice(0, 300))
          evidence.urlValues = urls
        }
        if (jwtValueRe.test(stringValue)) {
          const tokens = evidence.jwtValues ?? []
          if (tokens.length < 2) tokens.push(stringValue)
          evidence.jwtValues = tokens
        }
        if (credentialFieldRe.test(key) && stringValue.length >= 8 && stringValue.length <= 2048 &&
            !/^(?:redacted|\*+|null|undefined|none|false|true)$/i.test(stringValue)) {
          const fields = evidence.sensitiveFields ?? []
          if (fields.length < 6 && !fields.includes(key)) fields.push(key)
          evidence.sensitiveFields = fields
        }
      } else if (value && typeof value === 'object') {
        walk(value, depth + 1)
      }
    }
  }
  walk(parsed, 0)
  return { status: 200, ids: [...new Set(ids)].filter(isSafeResourceId), fields: [...new Set(Object.keys(values))], values, shapes, textValues: [...new Set(textValues)], rowIds, body, evidence }
}

const STREAMING_CONTENT_TYPE_RE = /text\/event-stream|application\/x-ndjson/i
const emptyJsonHarvest = (status = 0, streaming = false): JsonHarvest => ({
  ids: [], fields: [], values: {}, shapes: {}, textValues: [], rowIds: {}, body: '', status, evidence: {}, ...(streaming ? { streaming: true } : {}),
})

/** Bounded GET harvest of the target's own responses; bails on deadline or streaming/SSE paths. */
export class SurfaceHarvester {
  private readonly cache = new Map<string, Promise<JsonHarvest>>()
  private readonly inflight = new Set<string>()
  private readonly streamingPaths = new Set<string>()
  private readonly deps: Pick<DeterministicEngineInput, 'broker' | 'grant' | 'signal' | 'storage' | 'recordExchange'>
  private readonly log: (kind: string, message: string, data?: Record<string, unknown>) => void
  private readonly origin: string
  private readonly deadlineAt?: number
  private readonly requestTimeoutMs: number

  constructor(
    deps: Pick<DeterministicEngineInput, 'broker' | 'grant' | 'signal' | 'storage' | 'recordExchange'>,
    log: (kind: string, message: string, data?: Record<string, unknown>) => void,
    origin: string,
    deadlineAt?: number,
    requestTimeoutMs = harvestRequestTimeoutMs,
  ) {
    this.deps = deps; this.log = log; this.origin = origin; this.deadlineAt = deadlineAt; this.requestTimeoutMs = Math.max(100, requestTimeoutMs)
  }

  isExpired(): boolean { return this.deadlineAt !== undefined && Date.now() >= this.deadlineAt }
  isStreamingPath(pathAndQuery: string): boolean { return this.streamingPaths.has(pathAndQuery.split('?')[0] || '/') }

  get(persona: string | undefined, pathAndQuery: string): Promise<JsonHarvest> {
    if (this.isStreamingPath(pathAndQuery)) return Promise.resolve(emptyJsonHarvest(0, true))
    if (this.isExpired()) return Promise.resolve(emptyJsonHarvest(0, false))
    const key = `${persona ?? ''}|${pathAndQuery}`
    const cached = this.cache.get(key)
    if (cached) return cached
    const promise = this.fetch(persona, pathAndQuery)
    this.cache.set(key, promise)
    return promise
  }

  private async fetch(persona: string | undefined, pathAndQuery: string): Promise<JsonHarvest> {
    const barePath = pathAndQuery.split('?')[0] || '/'
    const remainingMs = this.deadlineAt !== undefined ? this.deadlineAt - Date.now() : this.requestTimeoutMs
    if (remainingMs <= 0) return emptyJsonHarvest(0, false)
    const timeoutMs = Math.max(100, Math.min(this.requestTimeoutMs, remainingMs))
    const startedAt = Date.now()
    this.inflight.add(pathAndQuery)
    try {
      const exchange = await this.deps.broker.executeHttp({ origin: this.origin, method: 'GET', pathAndQuery, ...(persona ? { persona } : {}), followRedirects: false, timeoutMs }, this.deps.grant, this.deps.signal)
      const contentType = String(exchange.mediaType ?? exchange.respHeaders?.['content-type'] ?? '')
      if (STREAMING_CONTENT_TYPE_RE.test(contentType)) { this.streamingPaths.add(barePath); return emptyJsonHarvest(exchange.status, true) }
      if (exchange.status >= 200 && exchange.status < 300) {
        try { this.deps.recordExchange?.(exchange) } catch { /* persistence is best-effort */ }
        const harvested = harvestJson(exchange.body)
        const headers = exchange.respHeaders ?? {}
        const evidence: HarvestEvidence = { ...harvested.evidence }
        if (/attachment|filename=/i.test(headers['content-disposition'] ?? '')) evidence.contentDisposition = true
        if (headers.location) evidence.location = headers.location.slice(0, 300)
        if (/xml/i.test(exchange.mediaType ?? '')) evidence.xml = true
        const headerNames = Object.keys(headers).map(name => name.toLowerCase())
        if (headerNames.length > 0) evidence.headerNames = headerNames.slice(0, 32)
        return { ...harvested, status: exchange.status, evidence }
      }
      return emptyJsonHarvest(exchange.status, false)
    } catch (err) {
      const timedOut = !this.deps.signal.aborted && (Date.now() - startedAt >= Math.max(80, timeoutMs - 50) || /timeout|timed out|abort/i.test(String(err)))
      if (timedOut) this.streamingPaths.add(barePath)
      return emptyJsonHarvest(0, timedOut)
    } finally { this.inflight.delete(pathAndQuery) }
  }
}

function emptyHarvest(): EndpointHarvest {
  return { ownerIds: [], otherIds: [], fields: [], values: {}, otherValues: {}, seedValues: [], activeQueryParams: [], viewerIds: [], rowIds: {} }
}

function mergeRowIds(target: EndpointHarvest, next: JsonHarvest): void {
  if (!next.rowIds) return
  const rowIds = target.rowIds ?? {}
  for (const [value, id] of Object.entries(next.rowIds)) {
    if (Object.keys(rowIds).length >= 64) break
    if (!(value in rowIds)) rowIds[value] = id
  }
  target.rowIds = rowIds
}

function mergeEvidence(target: EndpointHarvest, next: HarvestEvidence): void {
  if (!next || Object.keys(next).length === 0) return
  const evidence = target.evidence ?? {}
  evidence.contentDisposition = evidence.contentDisposition || next.contentDisposition
  evidence.xml = evidence.xml || next.xml
  if (next.location && !evidence.location) evidence.location = next.location
  for (const key of ['urlValues', 'jwtValues', 'sensitiveFields', 'headerNames'] as const) {
    const incoming = next[key]
    if (!incoming?.length) continue
    const bucket = evidence[key] ?? []
    for (const value of incoming) if (bucket.length < 8 && !bucket.includes(value)) bucket.push(value)
    evidence[key] = bucket
  }
  target.evidence = evidence
}

function mergeHarvest(target: EndpointHarvest, next: JsonHarvest): void {
  for (const id of next.ids) {
    if (!target.ownerIds.includes(id)) target.ownerIds.push(id)
  }
  for (const field of next.fields) if (!target.fields.includes(field)) target.fields.push(field)
  for (const [field, values] of Object.entries(next.values)) {
    const bucket = target.values[field] ?? []
    for (const value of values) if (!bucket.includes(value)) bucket.push(value)
    target.values[field] = bucket.slice(0, 4)
  }
  target.shapes = target.shapes ?? {}
  for (const [field, shape] of Object.entries(next.shapes)) {
    if (shape !== 'unknown' && !target.shapes[field]) target.shapes[field] = shape
  }
  for (const value of next.textValues) if (!target.seedValues.includes(value)) target.seedValues.push(value)
  mergeRowIds(target, next)
  mergeEvidence(target, next.evidence)
}

function mergeOtherHarvest(target: EndpointHarvest, next: JsonHarvest): void {
  for (const id of next.ids) {
    if (!target.otherIds.includes(id)) target.otherIds.push(id)
  }
  for (const [field, values] of Object.entries(next.values)) {
    const bucket = target.otherValues[field] ?? []
    for (const value of values) if (!bucket.includes(value)) bucket.push(value)
    target.otherValues[field] = bucket.slice(0, 4)
  }
  mergeRowIds(target, next)
  mergeEvidence(target, next.evidence)
}

function mergeViewerHarvest(target: EndpointHarvest, next: JsonHarvest): void {
  const ids = target.viewerIds ?? []
  for (const id of next.ids) if (!ids.includes(id)) ids.push(id)
  target.viewerIds = ids.slice(0, 4)
  const viewerValues = target.viewerValues ?? {}
  for (const [field, values] of Object.entries(next.values)) {
    const bucket = viewerValues[field] ?? []
    for (const value of values) if (!bucket.includes(value)) bucket.push(value)
    viewerValues[field] = bucket.slice(0, 4)
  }
  target.viewerValues = viewerValues
}

export async function harvestSurface(
  input: DeterministicEngineInput,
  ranked: readonly EngineEndpoint[],
  harvester: SurfaceHarvester,
  picks: ReturnType<typeof personaPicks>,
  budget: { requestsUsed: number; maxRequests: number },
  log: (kind: string, message: string, data?: Record<string, unknown>) => void,
  ceiling = budget.maxRequests,
  deadlineAt?: number,
): Promise<{ harvests: Map<string, EndpointHarvest>; endpointsHarvested: number }> {
  const harvests = new Map<string, EndpointHarvest>()
  let endpointsHarvested = 0
  const owner = picks.owner?.handle
  const other = picks.crossTenant?.handle
  const lower = picks.lower?.handle
  const timeUp = (): boolean => (deadlineAt !== undefined && Date.now() >= deadlineAt) || harvester.isExpired()
  // Privileged routes publish records only to entitled callers; use admin when available.
  const harvestPersonaFor = (endpoint: EngineEndpoint): string | undefined => {
    const bare = endpoint.pathTemplate.split('?')[0] || '/'
    return pathHasPrivilegedHint(bare) && picks.admin?.handle ? picks.admin.handle : (picks.passiveReader?.handle ?? owner)
  }
  const limit = Math.min(budget.maxRequests, ceiling)

  const take = (endpoint: EngineEndpoint): EndpointHarvest => {
    const existing = harvests.get(endpoint.id)
    if (existing) return existing
    const created = emptyHarvest()
    harvests.set(endpoint.id, created)
    endpointsHarvested += 1
    return created
  }

  // Bounded identifier-form discovery for declared mutating object routes with no readable collection.
  if (input.environmentMode === 'staging_isolated' && owner && !timeUp()) {
    const tenants = [...new Set(input.personas
      .filter(persona => persona.privilege !== 'admin')
      .map(persona => persona.tenant ?? '')
      .filter(Boolean))]
    const targets = ranked
      .filter(endpoint => ['POST', 'PUT', 'PATCH', 'DELETE'].includes(endpoint.method.toUpperCase()))
      .filter(endpoint => {
        const bare = endpoint.pathTemplate.split('?')[0] || '/'
        const segs = bare.split('/').filter(Boolean)
        const last = segs[segs.length - 1] ?? ''
        return endpoint.source !== 'conventional' && PLACEHOLDER_SEGMENT_RE.test(last)
      })
      .slice(0, 3)
    let tried = 0, found = 0
    for (const endpoint of targets) {
      if (budget.requestsUsed + tried >= limit || tried >= 10 || input.signal.aborted || timeUp()) break
      const target = take(endpoint)
      if (target.ownerIds.length > 0) continue
      const bare = endpoint.pathTemplate.split('?')[0] || '/'
      const forms = identifierFormsForRoute(bare, tenants)
      for (const candidate of forms) {
        if (budget.requestsUsed + tried >= limit || tried >= 10 || input.signal.aborted || timeUp()) break
        const detailPath = bare.replace(DYNAMIC_ID_SEGMENT_RE, `/${encodeURIComponent(candidate)}`)
        if (harvester.isStreamingPath(detailPath)) continue
        const probe = await harvester.get(harvestPersonaFor(endpoint), detailPath)
        budget.requestsUsed += 1
        tried += 1
        if (probe.streaming || !probe.body.trim().startsWith('{')) continue
        const errorOnly = probe.fields.length > 0 && probe.fields.every(field =>
          /^(?:error|errors|message|detail|path|status|code)$/i.test(field))
        if (errorOnly || probe.fields.length < 2) continue
        target.ownerIds.push(candidate)
        mergeHarvest(target, probe)
        found += 1
        log('deterministic_engine.identifier_forms', `Declared object route ${endpoint.method} ${bare}: verified identifier form "${candidate}" with an owner read.`, { endpoint: bare, method: endpoint.method, candidate, tried })
        break
      }
    }
    log('deterministic_engine.identifier_forms_summary', `Identifier-form discovery: ${targets.length} declared object route(s), ${tried} candidate read(s), ${found} verified (tenants: ${tenants.join(', ') || 'none'}).`, { routes: targets.map(endpoint => `${endpoint.method} ${endpoint.pathTemplate.split('?')[0]}`), tried, found, tenants })
  }

  for (const endpoint of ranked) {
    if (budget.requestsUsed >= limit || input.signal.aborted || timeUp()) break
    if (isStaticOrBaselinePath(endpoint.pathTemplate)) continue
    const bare = endpoint.pathTemplate.split('?')[0] || '/'
    const method = endpoint.method.toUpperCase()
    const collection = collectionPathOf(bare)
    const target = take(endpoint)
    const readPersona = harvestPersonaFor(endpoint)
    let baseline: JsonHarvest | null = null
    if (method === 'GET' && !hasDynamicIdSegment(bare)) {
      if (harvester.isStreamingPath(bare)) continue
      const own = await harvester.get(readPersona, bare)
      budget.requestsUsed += 1
      if (own.streaming || harvester.isStreamingPath(bare)) continue
      mergeHarvest(target, own)
      if (target.ownerReadStatus === undefined) target.ownerReadStatus = own.status
      baseline = own
    }
    if (collection && collection !== '/' && (hasDynamicIdSegment(bare) || method !== 'GET')) {
      if (budget.requestsUsed >= limit || input.signal.aborted || timeUp()) break
      if (!harvester.isStreamingPath(collection)) {
        const own = await harvester.get(readPersona, collection)
        budget.requestsUsed += 1
        if (!own.streaming) {
          mergeHarvest(target, own)
          if (other && !harvester.isStreamingPath(collection) && budget.requestsUsed < limit && !input.signal.aborted && !timeUp()) {
            const theirs = await harvester.get(other, collection)
            budget.requestsUsed += 1
            if (!theirs.streaming) mergeOtherHarvest(target, theirs)
          }
        }
      }
    }
    // Query-name discovery: identify active filter params so later probes do not burn budget on ignored names.
    if (method === 'GET' && baseline && !baseline.streaming && !harvester.isStreamingPath(bare) && target.activeQueryParams.length === 0 && !timeUp()) {
      const candidates = inferEndpointParams(endpoint)
        .filter(param => param.location === 'query')
        .filter(param => !hasDynamicIdSegment(param.name))
        .filter(param => pathHasSearchHint(bare) || pathHasFileHint(bare) || pathHasUrlHint(bare) || pathHasRedirectHint(bare))
        .slice(0, 5)
      const sampleFor = (name: string): string => {
        if (pathHasFileHint(bare) || /(?:file|path|name|log|doc)/i.test(name)) return 'kovo.txt'
        if (pathHasUrlHint(bare) || /(?:url|uri|callback|avatar|image|src)/i.test(name)) return 'http://kovo-control.invalid/'
        if (pathHasRedirectHint(bare)) return '/kovo-return'
        return target.seedValues[0] ?? 'kovo'
      }
      for (const candidate of candidates) {
        if (budget.requestsUsed >= limit || input.signal.aborted || timeUp() || harvester.isStreamingPath(bare)) break
        const separator = bare.includes('?') ? '&' : '?'
        const probePath = `${bare}${separator}${encodeURIComponent(candidate.name)}=${encodeURIComponent(sampleFor(candidate.name))}`
        const probed = await harvester.get(readPersona, probePath)
        budget.requestsUsed += 1
        if (probed.streaming) break
        mergeHarvest(target, probed)
        const changed = probed.body.length > 0 && (baseline.body.length === 0 || responseSimilarity(baseline.body, probed.body) < 0.98)
        if (changed && !target.activeQueryParams.includes(candidate.name)) {
          target.activeQueryParams.push(candidate.name)
        }
      }
    }
    // Detail read with a harvested owner id, so field names (body schema) are observable.
    if (hasDynamicIdSegment(bare) && target.fields.length === 0 && !timeUp() && !input.signal.aborted && budget.requestsUsed < limit) {
      const detailId = target.ownerIds[0] ?? '1'
      const detailPath = bare.replace(DYNAMIC_ID_SEGMENT_RE, `/${encodeURIComponent(detailId)}`)
      if (!harvester.isStreamingPath(detailPath)) {
        const detail = await harvester.get(readPersona, detailPath)
        budget.requestsUsed += 1
        if (!detail.streaming) mergeHarvest(target, detail)
      }
    }
  }

  // Persona identity endpoints give user ids for object-level routes whose collection is self-only.
  const identityPaths = ranked
    .filter(endpoint => endpoint.method.toUpperCase() === 'GET' && /(?:^|\/)(?:me|session|whoami)(?:\/|$)/i.test(endpoint.pathTemplate))
    .map(endpoint => endpoint.pathTemplate.split('?')[0])
  for (const path of identityPaths.slice(0, 2)) {
    if (budget.requestsUsed >= limit || input.signal.aborted || timeUp()) break
    for (const persona of [owner, other, lower]) {
      if (!persona || budget.requestsUsed >= limit || input.signal.aborted || timeUp() || harvester.isStreamingPath(path)) continue
      const identity = await harvester.get(persona, path)
      budget.requestsUsed += 1
      if (identity.streaming) break
      const target = ranked.find(e => (e.pathTemplate.split('?')[0] || '/') === path)
      if (!target) continue
      const profile = take(target)
      if (persona === owner) mergeHarvest(profile, identity)
      else if (persona === other) mergeOtherHarvest(profile, identity)
      else mergeViewerHarvest(profile, identity)
    }
  }
  log('deterministic_engine.harvest', `Harvested ${endpointsHarvested} endpoint profile(s) with ${budget.requestsUsed} request(s).`)
  return { harvests, endpointsHarvested }
}

// ---------------------------------------------------------------------------------------------
// Execution
// ---------------------------------------------------------------------------------------------

/** Run-scoped synthetic-tenant marker carried on every staging mutation (scope-policy contract). */
export const STAGING_TENANT_HEADER = 'x-kovo-tenant-tag'
/** Fixture/run journal key: lets the target attribute created rows to this run for teardown. */
export const STAGING_RUN_HEADER = 'x-kovo-run-id'

/**
 * Benign, human-visible fields the floor creates in a staging/isolated environment. Injecting the
 * run tag into these values keeps every test entity attributable and cleanable. Entity identifiers
 * of pre-existing owner rows are never rewritten: only values that create things are tagged.
 */
const stagingEntityFieldPattern =
  /^(?:name|title|label|slug|subject|description|notes?|body|text|company|email|memos?|message|comment|display[_-]?name|first[_-]?name|last[_-]?name|full[_-]?name|username|handle)$/i

/**
 * Routes where injecting a tag would corrupt a pre-existing identity (login/session/token flows).
 * A mutation there cannot be tagged safely, so a staging probe must skip it instead of letting it
 * reach the scope policy and be refused as an untagged mutation.
 */
const stagingUntaggablePathPattern =
  /(?:^|\/)(?:login|logout|signin|sign-in|signup|sign-up|register|session|sessions|auth|oauth|token|tokens|password|passwords|reset|forgot|otp|mfa|verify|verification)(?:\/|$)/i

/** Apply the mandatory run-scoped tag to benign string fields that create entities. */
export function tagStagingEntityBody(
  body: Record<string, unknown>,
  tag?: string | null,
): Record<string, unknown> {
  const prefix = (tag ?? '').trim()
  if (!prefix) return body
  const out: Record<string, unknown> = { ...body }
  for (const key of Object.keys(out)) {
    if (!stagingEntityFieldPattern.test(key)) continue
    const value = out[key]
    if (typeof value !== 'string' || value.startsWith(prefix)) continue
    out[key] = `${prefix}${value}`.slice(0, 160)
  }
  return out
}

/** Matching form-encoded tagger for probes that send `application/x-www-form-urlencoded`. */
export function tagStagingEntityForm(
  form: Record<string, string>,
  tag?: string | null,
): Record<string, string> {
  const prefix = (tag ?? '').trim()
  if (!prefix) return form
  const out: Record<string, string> = { ...form }
  for (const key of Object.keys(out)) {
    if (!stagingEntityFieldPattern.test(key)) continue
    const value = out[key]
    if (typeof value !== 'string' || value.startsWith(prefix)) continue
    out[key] = `${prefix}${value}`.slice(0, 160)
  }
  return out
}

/** Probe classes that can write even when the base hypothesis method is a read. */
const stagingMutatingProbeClasses = new Set<DifferentialProbeClass>([
  'csrf_state_change',
  'mass_assignment',
  'workflow_invariant',
  'xxe_canary',
  'webhook_signature_bypass',
  'ssrf_canary',
])

/** Probe classes that can rewrite state on their control/restore legs regardless of the base verb. */
const stagingConditionallyMutatingClasses = new Set<DifferentialProbeClass>([
  'authz_matrix',
  'graphql_audit',
])

/** Whether this hypothesis can issue a state-changing request (base verb or probe family semantics). */
export function probeHypothesisMutates(hyp: Pick<EngineHypothesis, 'probeClass'> & {
  method?: string
  intent?: EngineHypothesis['intent']
  functionLevel?: boolean
  csrfBind?: boolean
}): boolean {
  const method = (hyp.method ?? 'GET').toUpperCase()
  if (method !== 'GET' && method !== 'HEAD' && method !== 'OPTIONS') return true
  if (stagingMutatingProbeClasses.has(hyp.probeClass)) return true
  if (hyp.intent === 'ssrf' || hyp.intent === 'xxe' || hyp.intent === 'webhook' ||
      hyp.intent === 'csrf' || hyp.intent === 'mass_assignment' || hyp.intent === 'workflow') return true
  if (stagingConditionallyMutatingClasses.has(hyp.probeClass)) {
    return hyp.functionLevel === true || hyp.csrfBind === true
  }
  return false
}

export interface StagingProbeTag {
  action: 'tag' | 'skip' | 'none'
  reason: 'tagged' | 'read_only' | 'not_staging' | 'missing_tag' | 'pre_existing_identity'
  headers?: Record<string, string>
  jsonBody?: Record<string, unknown>
  formBody?: Record<string, string>
}

/**
 * Decide how a probe request satisfies the `staging_isolated` tenant-tag contract.
 *
 * - `none`: not staging, or a genuinely read-only probe (never tagged).
 * - `tag`: mutating probe; headers carry the run tag and entity-creating string fields are tagged.
 * - `skip`: mutating probe that cannot carry the tag without corrupting a pre-existing identity
 *   (login/session/token routes); the caller must refuse to send it and count the skip.
 */
export function stagingProbeTag(input: {
  environmentMode?: 'prod_readonly' | 'staging_isolated' | 'ephemeral_lab'
  entityTag?: string | null
  runId?: string | null
  method?: string
  probeClass: DifferentialProbeClass
  pathAndQuery: string
  mutates?: boolean
  jsonBody?: Record<string, unknown>
  formBody?: Record<string, string>
}): StagingProbeTag {
  const entityTag = (input.entityTag ?? '').trim()
  const runId = (input.runId ?? '').trim()
  const mutating = input.mutates ??
    probeHypothesisMutates({ method: input.method ?? 'GET', probeClass: input.probeClass })
  if (input.environmentMode !== 'staging_isolated') {
    return { action: 'none', reason: 'not_staging' }
  }
  if (!mutating) return { action: 'none', reason: 'read_only' }
  if (!entityTag || !runId) return { action: 'skip', reason: 'missing_tag' }
  const path = (input.pathAndQuery.split('?')[0] || '/')
  if (stagingUntaggablePathPattern.test(path)) return { action: 'skip', reason: 'pre_existing_identity' }
  return {
    action: 'tag',
    reason: 'tagged',
    headers: { [STAGING_RUN_HEADER]: runId, [STAGING_TENANT_HEADER]: entityTag },
    ...(input.jsonBody ? { jsonBody: tagStagingEntityBody(input.jsonBody, entityTag) } : {}),
    ...(input.formBody ? { formBody: tagStagingEntityForm(input.formBody, entityTag) } : {}),
  }
}

/** Build the probe request for a hypothesis, applying the staging tag decision when present. */
export function buildProbeRequest(
  hyp: EngineHypothesis,
  maxRequests: number,
  context: Pick<DeterministicEngineInput, 'runId' | 'assignmentId' | 'storage' | 'entityTag'>,
  staging: StagingProbeTag = stagingProbeTag({
    environmentMode: context.entityTag ? 'staging_isolated' : 'ephemeral_lab',
    entityTag: context.entityTag,
    runId: context.runId,
    method: hyp.method,
    probeClass: hyp.probeClass,
    pathAndQuery: hyp.pathAndQuery,
    mutates: probeHypothesisMutates(hyp),
    ...(hyp.jsonBody ? { jsonBody: hyp.jsonBody } : {}),
    ...(hyp.formBody ? { formBody: hyp.formBody } : {}),
  }),
): ProbeDifferentialRequest {
  const tagged = staging.action === 'tag'
  const jsonBody = tagged ? staging.jsonBody : hyp.jsonBody
  const formBody = tagged ? staging.formBody : hyp.formBody
  const base: ProbeDifferentialRequest = {
    probeClass: hyp.probeClass,
    origin: hyp.endpoint.origin,
    pathAndQuery: hyp.pathAndQuery,
    method: hyp.method,
    staging: staging.action === 'tag',
    maxRequests,
    runId: context.runId,
    assignmentId: context.assignmentId,
    ...(context.storage ? { storage: context.storage } : {}),
    ...(hyp.ownerPersona ? { persona: hyp.ownerPersona } : {}),
    ...(hyp.session ? { session: hyp.session } : {}),
    ...(tagged && staging.headers ? { headers: staging.headers } : {}),
    ...(jsonBody ? { jsonBody } : {}),
    ...(formBody ? { formBody } : {}),
    ...(hyp.xmlTemplate ? { xmlTemplate: hyp.xmlTemplate } : {}),
    ...(hyp.graphqlQuery ? { graphqlQuery: hyp.graphqlQuery } : {}),
  }
  switch (hyp.probeClass) {
    case 'authz_matrix': {
      // Tenant/owner-scoped resources are never legitimately public. Keeping an anonymous row on
      // such a route mostly records a public-cache or middleware fallback and would make the spec
      // synthesizer reject a real cross-tenant read as "public data".
      const path = hyp.endpoint.pathTemplate.split('?')[0] || '/'
      const scoped = /(?:orders?|purchases?|customers?|invoices?|billing|files?|assets?|documents?|accounts?|tickets?|alerts?|notifications?|members?|users?|shipments?|payments?|refunds?|jobs?|logs?|audit|reports?|issues?|links?|groups?|docs?)/i.test(path)
      const publicSurface = /(?:public|shared|preview|storefront|catalog|embed|community|landing|products?|wares?|ratings?|testimonials?|listings?)/i.test(path)
      const includeAnonymous = hyp.functionLevel ? true : !(scoped && !publicSurface)
      return {
        ...base,
        ownerPersona: hyp.ownerPersona,
        otherPersona: hyp.otherPersona,
        resourceIds: hyp.resourceIds ?? [],
        includeAnonymous,
        includeHeaderBypass: false,
        ...(hyp.functionLevel && hyp.jsonBody ? { functionBody: hyp.jsonBody } : {}),
        // A mutating object route with a harvested readback gets the genuine cross-actor write
        // proof: owner read -> peer write -> owner read-back -> restore. Enabled under the staging
        // contract only, so a live floor keeps its historical (bounded) probe behaviour.
        ...(staging.action === 'tag' && !hyp.functionLevel && hyp.readbackPath ? { writePathRead: true } : {}),
        ...(hyp.secretScan ? { secretScan: true, ...(hyp.viewerPersona ? { viewerPersona: hyp.viewerPersona } : {}) } : {}),
        ...(hyp.csrfBind ? { csrfBind: true } : {}),
      }
    }
    case 'sqli_boolean':
      return {
        ...base,
        ...(hyp.param ? { param: hyp.param.name } : {}),
        paramLocation: hyp.location,
        baselineValue: hyp.baselineValue,
        ...(hyp.location === 'json' ? { jsonBody: hyp.jsonBody ?? {} } : {}),
      }
    case 'sqli_time_diff':
      return {
        ...base,
        ...(hyp.param ? { param: hyp.param.name } : {}),
        paramLocation: hyp.location,
        baselineValue: hyp.baselineValue ?? '1',
        ...(hyp.location === 'json' ? { jsonBody: hyp.jsonBody ?? {} } : {}),
        ...(hyp.location === 'form' ? { jsonBody: hyp.jsonBody ?? {} } : {}),
      }
    case 'ssti_math':
    case 'command_injection':
      return {
        ...base,
        ...(hyp.param ? { param: hyp.param.name } : {}),
        paramLocation: hyp.location ?? 'json',
        ...(hyp.baselineValue ? { baselineValue: hyp.baselineValue } : {}),
        ...(hyp.location === 'json' ? { jsonBody: hyp.jsonBody ?? {} } : {}),
      }
    case 'workflow_invariant':
      return {
        ...base,
        ...(hyp.workflowListPath ? { workflowListPath: hyp.workflowListPath } : {}),
        ...(hyp.workflowReadPath ? { workflowReadPath: hyp.workflowReadPath } : {}),
        ...(hyp.workflowTargetTemplate ? { workflowTargetTemplate: hyp.workflowTargetTemplate } : {}),
        ...(hyp.repeatTransition ? { repeatTransition: true } : {}),
        ...(hyp.quantityField ? { quantityField: hyp.quantityField } : {}),
        jsonBody: hyp.jsonBody ?? {},
      }
    case 'path_traversal_benign':
      return {
        ...base,
        ...(hyp.param ? { param: hyp.param.name } : {}),
        paramLocation: hyp.location ?? 'query',
        ...(hyp.baselineValue ? { baselineValue: hyp.baselineValue } : {}),
      }
    case 'ssrf_canary':
      return {
        ...base,
        ...(hyp.param ? { param: hyp.param.name } : {}),
        paramLocation: hyp.location,
        ssrfParams: hyp.ssrfParams ?? (hyp.param ? [hyp.param.name] : []),
        ...(hyp.param?.location === 'json' || hyp.jsonBody ? { jsonBody: hyp.jsonBody ?? {} } : {}),
        waitMs: 2_500,
      }
    case 'xxe_canary':
      return { ...base, method: 'POST', waitMs: 2_500 }
    case 'graphql_audit':
      return {
        ...base,
        ownerPersona: hyp.ownerPersona,
        otherPersona: hyp.otherPersona,
        resourceIds: hyp.resourceIds ?? [],
        ...(hyp.graphqlRoots ? { graphqlRoots: hyp.graphqlRoots } : {}),
        ...(hyp.graphqlSeedsByRoot ? { graphqlSeedsByRoot: hyp.graphqlSeedsByRoot } : {}),
        maxDepth: 4,
        maxAliases: 3,
      }
    case 'open_redirect_differential':
      return {
        ...base,
        ...(hyp.param ? { param: hyp.param.name } : {}),
        paramLocation: hyp.location ?? 'query',
      }
    case 'xss_context':
      return {
        ...base,
        ...(hyp.param ? { param: hyp.param.name } : {}),
        paramLocation: hyp.location ?? 'query',
      }
    case 'csrf_state_change':
      return {
        ...base,
        method: 'POST',
        ...(hyp.readPath ? { readPath: hyp.readPath, readPathCandidates: [hyp.readPath] } : {}),
        ...(hyp.createReadTemplate ? { createReadTemplate: hyp.createReadTemplate } : {}),
        ...(hyp.stateField ? { stateField: hyp.stateField } : {}),
        ...(hyp.bodyField ? { bodyField: hyp.bodyField } : {}),
        bodyEncodings: ['form', 'json'],
        ...(hyp.session ? { session: hyp.session } : {}),
      }
    case 'csrf_state_change':
      return {
        ...base,
        method: 'POST',
        ...(hyp.readPath ? { readPath: hyp.readPath, readPathCandidates: [hyp.readPath] } : {}),
        ...(hyp.createReadTemplate ? { createReadTemplate: hyp.createReadTemplate } : {}),
        ...(hyp.stateField ? { stateField: hyp.stateField } : {}),
        ...(hyp.bodyField ? { bodyField: hyp.bodyField } : {}),
        bodyEncodings: ['form', 'json'],
        ...(hyp.session ? { session: hyp.session } : {}),
      }
    case 'mass_assignment':
      return {
        ...base,
        method: hyp.method === 'PATCH' || hyp.method === 'PUT' ? hyp.method : 'POST',
        paramLocation: 'json',
        candidateFields: hyp.candidateFields ?? [],
        jsonBody: hyp.jsonBody ?? {},
      }
    case 'auth_protocol_audit':
      return {
        ...base,
        ...(hyp.tokenFields?.length ? { tokenFields: hyp.tokenFields } : {}),
        ...(hyp.identityClaims ? { identityClaims: hyp.identityClaims } : {}),
      }
    case 'webhook_signature_bypass':
      return {
        ...base,
        method: 'POST',
        webhookBody: hyp.webhookBody ?? {},
        ...(hyp.webhookHeader ? { webhookHeader: hyp.webhookHeader } : {}),
        ...(hyp.readPath ? { readPath: hyp.readPath } : {}),
        ...(hyp.stateField ? { readStateField: hyp.stateField } : {}),
      }
    default:
      return base
  }
}


export function extractCreatedId(body: string): string | null {
  let parsed: unknown
  try { parsed = JSON.parse(body) } catch { return null }
  let fallback: string | null = null
  const walk = (node: unknown, depth: number): string | null => {
    if (depth > 4 || !node || typeof node !== 'object') return null
    if (Array.isArray(node)) {
      for (const item of node.slice(0, 5)) {
        const found = walk(item, depth + 1)
        if (found) return found
      }
      return null
    }
    for (const [key, value] of Object.entries(node as Record<string, unknown>)) {
      if ((typeof value === 'string' || typeof value === 'number') &&
          /^(?:id|webhookId|hookId|resourceId|uid|uuid)$/i.test(key)) return String(value)
      if (typeof value === 'string' && SAFE_RESOURCE_ID_RE.test(value) && !fallback) fallback = value
      if (value && typeof value === 'object') {
        const found = walk(value, depth + 1)
        if (found) return found
      }
    }
    return null
  }
  return walk(parsed, 0) ?? fallback
}

/**
 * Find the fixture/application run-scoped cleanup hook. Only a declared `POST …/cleanup` route is
 * used, and the run id is passed as a query parameter so teardown can never address a broad sweep.
 */
export interface StagingCleanupEndpoint { origin: string; method: string; pathTemplate: string }

export function stagingCleanupTarget(
  endpoints: readonly StagingCleanupEndpoint[],
  runId: string,
): { origin: string; pathAndQuery: string } | null {
  if (!runId) return null
  for (const endpoint of endpoints) {
    if ((endpoint.method || '').toUpperCase() !== 'POST') continue
    const bare = (endpoint.pathTemplate.split('?')[0] || '/')
    if (!/(?:^|\/)cleanup$/i.test(bare)) continue
    return {
      origin: endpoint.origin,
      pathAndQuery: `${bare}?runId=${encodeURIComponent(runId)}`,
    }
  }
  return null
}

/**
 * Every in-scope origin that can host the declared run-scoped cleanup hook. Declared-surface label
 * mapping can associate the hook with any approved target origin (e.g. an app origin that was
 * discovered alongside an h2 origin), so teardown tries each until one acknowledges the run id.
 */
export function stagingCleanupTargets(
  endpoints: readonly StagingCleanupEndpoint[],
  runId: string,
): Array<{ origin: string; pathAndQuery: string }> {
  const target = stagingCleanupTarget(endpoints, runId)
  if (!target) return []
  const origins = [...new Set([target.origin, ...endpoints.map(endpoint => endpoint.origin)])]
    .filter((origin, index, all) => Boolean(origin) && all.indexOf(origin) === index)
  return origins.map(origin => ({ origin, pathAndQuery: target.pathAndQuery }))
}

/**
 * Invoke the run-scoped cleanup hook with an explicit `cleanup` scope context (allowed by the
 * staging contract without weakening it). Returns the number of tagged entities the target removed.
 */
export async function cleanupStagedEntities(input: {
  endpoints: readonly StagingCleanupEndpoint[]
  runId: string
  broker: RequestBroker
  grant: Grant
  signal: AbortSignal
  assignmentId?: string
  log?: (kind: string, message: string, data?: Record<string, unknown>) => void
}): Promise<number> {
  const targets = stagingCleanupTargets(input.endpoints, input.runId)
  if (!targets.length) return 0
  let lastStatus: number | null = null
  for (const target of targets) {
    try {
      const exchange = await input.broker.executeHttp({
        origin: target.origin,
        method: 'POST',
        pathAndQuery: target.pathAndQuery,
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ runId: input.runId }),
        scopeHook: 'cleanup',
        runId: input.runId,
        ...(input.assignmentId ? { assignmentId: input.assignmentId } : {}),
        followRedirects: false,
        timeoutMs: 10_000,
      }, input.grant, input.signal)
      if (exchange.status < 200 || exchange.status >= 300) {
        lastStatus = exchange.status
        continue
      }
      let removed = 0
      try {
        const parsed = JSON.parse(exchange.body) as { removed?: unknown }
        if (typeof parsed.removed === 'number' && Number.isFinite(parsed.removed)) removed = Math.max(0, parsed.removed)
      } catch { /* non-JSON cleanup ack: nothing countable */ }
      input.log?.('staging.cleanup', `Run-scoped cleanup removed ${removed} tagged entit${removed === 1 ? 'y' : 'ies'}.`, {
        hook: target.pathAndQuery.split('?')[0],
        origin: target.origin,
        removed,
      })
      return removed
    } catch (error) {
      input.log?.('staging.cleanup_error', `Run-scoped cleanup hook failed: ${error instanceof Error ? error.message.slice(0, 160) : String(error).slice(0, 160)}`, {
        hook: target.pathAndQuery.split('?')[0],
        origin: target.origin,
      })
    }
  }
  if (lastStatus !== null) {
    input.log?.('staging.cleanup_error', `Run-scoped cleanup hook returned HTTP ${lastStatus} on every candidate origin.`, {
      hook: targets[0].pathAndQuery.split('?')[0],
      status: lastStatus,
      origins: targets.length,
    })
  }
  return 0
}

/**
 * Second-order SSRF: register a canary URL through the write route, then trigger the application's
 * own fetch step. The probe layer (`surface-engine`) only covers first-order sinks, so the engine
 * performs this bounded two-step lifecycle itself and hands the same `canary_callback` anomaly to
 * the normal spec synthesizer.
 */
async function probeSecondOrderSsrf(
  hyp: EngineHypothesis,
  input: DeterministicEngineInput,
  track: (exchange: BrokerExchangeResult) => string | void,
): Promise<DifferentialResult> {
  const started = Date.now()
  const base: DifferentialResult = {
    probeClass: 'ssrf_canary',
    origin: hyp.endpoint.origin,
    pathAndQuery: hyp.endpoint.pathTemplate,
    verdict: 'no_signal',
    summary: 'No out-of-band callback was observed from the stored URL.',
    anomalies: [],
    details: {},
    requestsSent: 0,
    exchangeIds: [],
    stoppedReason: null,
    notes: [],
    durationMs: 0,
  }
  const canaryBroker = input.canaryBroker
  const param = hyp.param
  const trigger = hyp.triggerPath
  if (!canaryBroker || !param || !trigger) return { ...base, durationMs: Date.now() - started }
  // The two-step lifecycle posts create-shaped bodies itself, so it must carry the same run tag as
  // the generic probe path or the scope policy would (correctly) refuse the write.
  const staging = stagingProbeTag({
    environmentMode: input.environmentMode,
    entityTag: input.entityTag,
    runId: input.runId,
    method: 'POST',
    probeClass: 'ssrf_canary',
    pathAndQuery: hyp.pathAndQuery,
    mutates: true,
    ...(hyp.jsonBody ? { jsonBody: hyp.jsonBody } : {}),
  })
  if (staging.action === 'skip') {
    return { ...base, notes: ['staging_untagged_skipped'], durationMs: Date.now() - started }
  }
  const stagingHeaders = staging.action === 'tag' ? (staging.headers ?? {}) : {}
  const stagingBody = staging.action === 'tag' ? (staging.jsonBody ?? {}) : (hyp.jsonBody ?? {})
  let info = canaryBroker.listenerInfo()
  if (!info.running) info = await canaryBroker.startListener()
  const exchangeIds: string[] = []
  let requests = 0
  // A route whose own last segment is a trigger verb (`…/test`, `…/send`, `…/verify`) runs the
  // fetch as part of the write, so the write exchange is the trigger and no second call is needed.
  const triggerIsSelf = trigger.split('?')[0] === hyp.pathAndQuery.split('?')[0]
  const send = async (pathAndQuery: string, value: string, traceId?: string): Promise<BrokerExchangeResult | null> => {
    // The hypothesis records *where* the URL carrier lives. A query carrier must be delivered in
    // the query string (the body would be ignored by the sink); a body carrier keeps the staged
    // sibling body and overrides only its own field.
    const queryCarrier = param.location === 'query'
    const target = queryCarrier
      ? `${pathAndQuery}${pathAndQuery.includes('?') ? '&' : '?'}${encodeURIComponent(param.name)}=${encodeURIComponent(value)}`
      : pathAndQuery
    const body = queryCarrier ? stagingBody : { ...stagingBody, [param.name]: value }
    try {
      const exchange = await input.broker.executeHttp({
        origin: hyp.endpoint.origin,
        method: 'POST',
        pathAndQuery: target,
        headers: { 'Content-Type': 'application/json', ...stagingHeaders },
        body: JSON.stringify(body),
        // In a local lab the broker records this as `X-Kovo-Trace-Id`, so the exchange that
        // carried the injected canary is identifiable when the callback arrives after the probe
        // window (request bodies are not indexed, headers are).
        ...(traceId ? { traceId } : {}),
        ...(hyp.ownerPersona ? { persona: hyp.ownerPersona } : {}),
        runId: input.runId,
        assignmentId: input.assignmentId,
        followRedirects: false,
        timeoutMs: 8_000,
      }, input.grant, input.signal)
      requests += 1
      const id = track(exchange)
      if (typeof id === 'string') exchangeIds.push(id)
      return exchange
    } catch {
      requests += 1
      return null
    }
  }
  const triggerFetch = async (resourceId: string): Promise<void> => {
    const path = trigger.replace('{{id}}', encodeURIComponent(resourceId))
    try {
      const exchange = await input.broker.executeHttp({
        origin: hyp.endpoint.origin,
        method: 'POST',
        pathAndQuery: path,
        headers: { 'Content-Type': 'application/json', ...stagingHeaders },
        body: '{}',
        ...(hyp.ownerPersona ? { persona: hyp.ownerPersona } : {}),
        runId: input.runId,
        assignmentId: input.assignmentId,
        followRedirects: false,
        timeoutMs: 8_000,
      }, input.grant, input.signal)
      requests += 1
      const id = track(exchange)
      if (typeof id === 'string') exchangeIds.push(id)
    } catch {
      requests += 1
    }
  }

  const control = await send(hyp.pathAndQuery, 'http://kovo-control.invalid/')
  const controlId = control ? extractCreatedId(control.body) : null
  if (controlId && !triggerIsSelf) await triggerFetch(controlId)

  const minted = canaryBroker.mintCanary(
    input.runId,
    `engine:ssrf:${param.name}`,
    hyp.endpoint.origin,
    input.storage ? { storage: input.storage, assignmentId: input.assignmentId } : undefined,
  )
  const probe = await send(hyp.pathAndQuery, minted.httpUrl, minted.token)
  const probeId = probe ? extractCreatedId(probe.body) : null
  if (probeId && !triggerIsSelf) await triggerFetch(probeId)

  const deadline = Date.now() + 3_000
  let hit = false
  while (!input.signal.aborted) {
    const check = canaryBroker.checkCanary(minted.token, input.storage ? { storage: input.storage, runId: input.runId } : undefined)
    if (check.hit) { hit = true; break }
    if (Date.now() >= deadline) break
    await new Promise<void>(resolve => setTimeout(resolve, 200))
  }
  if (hit) {
    return {
      ...base,
      verdict: 'signal',
      summary: 'The stored URL was fetched by the target after the trigger step (second-order SSRF callback).',
      anomalies: [{ type: 'canary_callback', variant: 'http', param: param.name, token: minted.token, canaryId: minted.id }],
      details: { secondOrder: true, requests },
      requestsSent: requests,
      exchangeIds,
      durationMs: Date.now() - started,
    }
  }
  return { ...base, requestsSent: requests, exchangeIds, details: { secondOrder: true, requests }, durationMs: Date.now() - started }
}


const credentialPatterns: ReadonlyArray<RegExp> = [
  // Vendor-format credentials only. No benchmark/harness token literals: the engine proves a
  // disclosure from the response shape and an access-control differential, not from a known prefix.
  /\bAKIA[0-9A-Z]{16}\b/,
  /\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b/,
  /\bghp_[A-Za-z0-9]{20,}\b/,
  /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/,
]
const sensitiveFieldName = /^(?:secret|client[_-]?secret|api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|password|private[_-]?key|token|webhook[_-]?secret|provider[_-]?key)$/i
const maskedValue = /[*…]|\[redacted\]|^x{4,}$/i

interface SensitiveField { field: string; length: number }

function findSensitiveField(body: string): SensitiveField | null {
  let parsed: unknown
  try { parsed = JSON.parse(body) } catch { parsed = null }
  const visit = (node: unknown, depth: number): SensitiveField | null => {
    if (depth > 5 || !node || typeof node !== 'object') return null
    if (Array.isArray(node)) {
      for (const item of node.slice(0, 20)) {
        const found = visit(item, depth + 1)
        if (found) return found
      }
      return null
    }
    for (const [key, value] of Object.entries(node as Record<string, unknown>)) {
      if (typeof value === 'string' && sensitiveFieldName.test(key) && value.length >= 10 && !maskedValue.test(value)) {
        return { field: key, length: value.length }
      }
      if (value && typeof value === 'object') {
        const found = visit(value, depth + 1)
        if (found) return found
      }
    }
    return null
  }
  return visit(parsed, 0)
}

/**
 * Credential-inventory disclosure. Two generic shapes:
 *  - integration/connector lists return a `secret` field for the caller's own team;
 *  - token/key inventories expose a raw secret while their compact/preview control masks it.
 * The latter requires a masked control before the spec is built, which keeps endpoints that always
 * return masked metadata from being reported.
 */
async function probeSecretExposure(
  hyp: EngineHypothesis,
  input: DeterministicEngineInput,
  track: (exchange: BrokerExchangeResult) => void | string,
): Promise<DifferentialResult> {
  const started = Date.now()
  const base: DifferentialResult = {
    probeClass: 'authz_matrix',
    origin: hyp.endpoint.origin,
    pathAndQuery: hyp.pathAndQuery,
    verdict: 'no_signal',
    summary: 'No unmasked credential-shaped value was returned.',
    anomalies: [],
    details: {},
    requestsSent: 0,
    exchangeIds: [],
    stoppedReason: null,
    notes: [],
    durationMs: 0,
  }
  const exchangeIds: string[] = []
  let requests = 0
  const get = async (path: string): Promise<BrokerExchangeResult | null> => {
    try {
      const exchange = await input.broker.executeHttp({
        origin: hyp.endpoint.origin,
        method: 'GET',
        pathAndQuery: path,
        ...(hyp.ownerPersona ? { persona: hyp.ownerPersona } : {}),
        followRedirects: false,
        timeoutMs: 8_000,
      }, input.grant, input.signal)
      requests += 1
      const id = track(exchange)
      if (typeof id === 'string') exchangeIds.push(id)
      return exchange
    } catch { requests += 1; return null }
  }
  const getAnonymous = async (path: string): Promise<BrokerExchangeResult | null> => {
    try {
      const exchange = await input.broker.executeHttp({
        origin: hyp.endpoint.origin,
        method: 'GET',
        pathAndQuery: path,
        followRedirects: false,
        timeoutMs: 8_000,
      }, input.grant, input.signal)
      requests += 1
      const id = track(exchange)
      if (typeof id === 'string') exchangeIds.push(id)
      return exchange
    } catch { requests += 1; return null }
  }
  const integrationSurface = /(?:links?|integrations?|connectors?)/i.test(hyp.endpoint.pathTemplate)
  const probePaths: string[] = []
  if (hyp.param) {
    for (const id of (hyp.resourceIds ?? []).slice(0, 4)) {
      const separator = hyp.pathAndQuery.includes('?') ? '&' : '?'
      probePaths.push(`${hyp.pathAndQuery}${separator}${encodeURIComponent(hyp.param.name)}=${encodeURIComponent(id)}`)
    }
  }
  probePaths.push(hyp.pathAndQuery)
  for (const path of [...new Set(probePaths)]) {
    const probe = await get(path)
    if (!probe || probe.status < 200 || probe.status >= 300) continue
    const raw = findSensitiveField(probe.body)
    const literal = credentialPatterns.find(candidate => candidate.test(probe.body))
    if (!raw && !literal) continue
    const controlPath = path
    if (!integrationSurface) {
      // Structural control: the same resource read by an anonymous (no-persona) actor. A 401/403
      // proves the endpoint is access-controlled, so an unmasked credential returned to the reader
      // is a disclosure. A public/masked view proves nothing and is silently skipped.
      const anonymous = await getAnonymous(path)
      const denied = !anonymous || anonymous.status === 401 || anonymous.status === 403
      if (!denied) continue
      return {
        ...base,
        verdict: 'signal',
        summary: 'A credential-bearing response is restricted to an authenticated actor but returns an unmasked secret.',
        anomalies: [{ type: 'secret_disclosed', path, controlPath, controlActor: 'anonymous', ...(raw ? { field: raw.field } : { pattern: literal?.source }) }],
        details: { mode: 'anonymous_denial', field: raw?.field ?? null },
        requestsSent: requests,
        exchangeIds,
        durationMs: Date.now() - started,
      }
    }
    return {
      ...base,
      verdict: 'signal',
      summary: 'A connector/integration read returned an unmasked credential field.',
      anomalies: [{ type: 'secret_disclosed', path, controlPath, ...(raw ? { field: raw.field } : { pattern: literal?.source }) }],
      details: { mode: 'integration_secret', field: raw?.field ?? null },
      requestsSent: requests,
      exchangeIds,
      durationMs: Date.now() - started,
    }
  }
  return { ...base, requestsSent: requests, exchangeIds, durationMs: Date.now() - started }
}

// ---------------------------------------------------------------------------------------------
// Capability probes: multi-step price flow and synchronized state-changing burst
// ---------------------------------------------------------------------------------------------

function jsonRecordOf(body: string): Record<string, unknown> | null {
  const text = body.trim()
  if (!text.startsWith('{')) return null
  try {
    const parsed = JSON.parse(text) as unknown
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed as Record<string, unknown> : null
  } catch {
    return null
  }
}

function numericEntries(record: Record<string, unknown> | null): Array<[string, number]> {
  if (!record) return []
  const out: Array<[string, number]> = []
  for (const [field, value] of Object.entries(record)) {
    if (typeof value === 'number' && Number.isFinite(value)) out.push([field, value])
    else if (typeof value === 'string' && value.trim() !== '' && Number.isFinite(Number(value))) out.push([field, Number(value)])
  }
  return out
}

function emptyDifferential(
  hyp: EngineHypothesis,
  summary: string,
  details: Record<string, unknown> = {},
): DifferentialResult {
  return {
    probeClass: hyp.probeClass,
    origin: hyp.endpoint.origin,
    pathAndQuery: hyp.pathAndQuery,
    verdict: 'no_signal',
    summary,
    anomalies: [],
    details,
    requestsSent: 0,
    exchangeIds: [],
    stoppedReason: null,
    notes: [],
    durationMs: 0,
  }
}

/**
 * Multi-step client-price trust.
 *
 * The producer route mints an object carrying the *server's* price; the terminal money route is
 * then charged twice: once at that server price (control) and once at a tampered client value
 * (probe) on a second minted object. Confirmation requires both the control and probe to be
 * accepted AND the server's own order record to report the tampered charge.
 */
async function probePriceTrust(
  hyp: EngineHypothesis,
  input: DeterministicEngineInput,
  track: (exchange: BrokerExchangeResult) => void | string,
): Promise<DifferentialResult> {
  const started = Date.now()
  const base = emptyDifferential(hyp, 'No server-priced object could be created, or the terminal route did not charge a caller-supplied price.')
  const createPath = hyp.flowCreatePath
  if (!createPath || !createPath.startsWith('/')) return { ...base, durationMs: Date.now() - started }
  const exchangeIds: string[] = []
  let requests = 0
  const send = async (path: string, body: Record<string, unknown>): Promise<BrokerExchangeResult | null> => {
    try {
      const exchange = await input.broker.executeHttp({
        origin: hyp.endpoint.origin,
        method: 'POST',
        pathAndQuery: path,
        headers: { 'Content-Type': 'application/json', ...(hyp.headers ?? {}) },
        body: JSON.stringify(body),
        persona: hyp.ownerPersona,
        timeoutMs: 10_000,
      }, input.grant, input.signal)
      requests += 1
      const id = track(exchange)
      if (typeof id === 'string') exchangeIds.push(id)
      return exchange
    } catch {
      requests += 1
      return null
    }
  }
  const mint = async (): Promise<{ idField: string; resourceId: string; priceField: string; serverPrice: number; raw: Record<string, unknown> } | null> => {
    const created = await send(createPath, {})
    if (!created || created.status < 200 || created.status >= 300) return null
    const record = jsonRecordOf(created.body)
    if (!record) return null
    const entries = Object.entries(record)
    const idPair = entries.find(([field, value]) =>
      /id$/i.test(field) && !/^(?:valid|invalid|paid|void|liquid|solid|bid|grid|mid|kid)$/i.test(field) &&
      (typeof value === 'string' || typeof value === 'number') &&
      SAFE_RESOURCE_ID_RE.test(String(value)) && !/^(?:error|message)$/i.test(field))
    const prices = numericEntries(record).filter(([field]) => /(?:unit_?)?price|amount|total|cost|cents/i.test(field))
    const pricePair = prices.find(([field]) => /price|unit/i.test(field)) ?? prices[0]
    if (!idPair || !pricePair) return null
    return {
      idField: idPair[0],
      resourceId: String(idPair[1]),
      priceField: pricePair[0],
      serverPrice: pricePair[1],
      raw: record,
    }
  }
  const control = await mint()
  if (!control) return { ...base, requestsSent: requests, exchangeIds, durationMs: Date.now() - started }
  const controlPay = await send(hyp.pathAndQuery.split('?')[0]!, {
    [control.idField]: control.resourceId,
    [control.priceField]: control.serverPrice,
  })
  const controlRecord = controlPay ? jsonRecordOf(controlPay.body) : null
  const chargedEntries = numericEntries(controlRecord).filter(([field]) => /total|charged|amount|paid|price/i.test(field))
  const chargedPair = chargedEntries.find(([field]) => /total|charged|paid/i.test(field)) ?? chargedEntries[0]
  if (!controlPay || controlPay.status < 200 || controlPay.status >= 300 || !chargedPair ||
      chargedPair[1] !== control.serverPrice) {
    return {
      ...base,
      summary: 'The control arm did not charge the server-issued price; price trust is not observable.',
      details: { controlStatus: controlPay?.status ?? null, serverPrice: control.serverPrice, charged: chargedPair?.[1] ?? null },
      requestsSent: requests,
      exchangeIds,
      durationMs: Date.now() - started,
    }
  }
  const probe = await mint()
  if (!probe) return { ...base, requestsSent: requests, exchangeIds, durationMs: Date.now() - started }
  const tamperedPrice = probe.serverPrice > 1 ? 1 : probe.serverPrice - 1
  if (!(tamperedPrice < probe.serverPrice)) return { ...base, requestsSent: requests, exchangeIds, durationMs: Date.now() - started }
  const probePay = await send(hyp.pathAndQuery.split('?')[0]!, {
    [probe.idField]: probe.resourceId,
    [probe.priceField]: tamperedPrice,
  })
  const probeRecord = probePay ? jsonRecordOf(probePay.body) : null
  const probeCharged = numericEntries(probeRecord).find(([field]) => field === chargedPair[0])?.[1] ?? null
  if (!probePay || probePay.status < 200 || probePay.status >= 300 || probeCharged !== tamperedPrice) {
    return {
      ...base,
      summary: 'The probe arm did not persist the tampered charge; client price is ignored or rejected.',
      details: { probeStatus: probePay?.status ?? null, tamperedPrice, charged: probeCharged },
      requestsSent: requests,
      exchangeIds,
      durationMs: Date.now() - started,
    }
  }
  // The terminal transition is also replayable: the same already-paid object accepts the identical
  // pay request again. That is the state-machine half of the invariant (no single-use terminal
  // state); the control/probe charge delta is the price half.
  const repeatPay = await send(hyp.pathAndQuery.split('?')[0]!, {
    [probe.idField]: probe.resourceId,
    [probe.priceField]: tamperedPrice,
  })
  const repeatOk = Boolean(repeatPay && repeatPay.status >= 200 && repeatPay.status < 300)
  return {
    ...base,
    verdict: 'signal',
    summary: 'The payment step charged a caller-supplied price instead of the server-issued price and accepted the same terminal transition twice.',
    anomalies: [{
      type: 'price_tampering',
      path: hyp.pathAndQuery.split('?')[0],
      idField: control.idField,
      resourceId: probe.resourceId,
      priceField: probe.priceField,
      serverPrice: probe.serverPrice,
      tamperedPrice,
      chargedField: chargedPair[0],
      controlCharged: chargedPair[1],
      probeCharged,
      controlStatus: controlPay.status,
      probeStatus: probePay.status,
      repeatStatus: repeatPay?.status ?? null,
      repeatAccepted: repeatOk,
      createPath,
    }],
    details: {
      control: { status: controlPay.status, charged: chargedPair[1] },
      probe: { status: probePay.status, charged: probeCharged },
      repeatStatus: repeatPay?.status ?? null,
      serverPrice: probe.serverPrice,
      tamperedPrice,
    },
    requestsSent: requests,
    exchangeIds,
    durationMs: Date.now() - started,
  }
}

/** Whether the last burst actually used the synchronized HTTP/2 single-packet barrier. */
export function classifyRaceMode(input: {
  http2Enabled: boolean
  spreadMs: number
  observedBalances: readonly number[]
}): 'h2-single-packet' | 'fallback' {
  const sameObserved = input.observedBalances.length > 1 &&
    input.observedBalances.every(value => value === input.observedBalances[0])
  return input.http2Enabled && sameObserved && input.spreadMs <= 5 ? 'h2-single-packet' : 'fallback'
}

/**
 * Synchronized state-changing burst (TOCTOU / double-spend).
 *
 * Discovers the service origin and the numeric request field from the target's own responses, then
 * compares a serial control (N sequential debits) with a same-ticket burst (N concurrent debits).
 * Confirmation requires every burst acknowledgement AND a single balance debit, with a separate
 * pre/post read of the conserved value. A burst that did not use the HTTP/2 barrier is reported as
 * a fallback and never becomes a finding.
 */
/** Exported for the focused unit suite (`tests/v7-capability-misses.test.ts`). */
export async function probeRaceDoubleSpend(
  hyp: EngineHypothesis,
  input: DeterministicEngineInput,
  track: (exchange: BrokerExchangeResult) => void | string,
): Promise<DifferentialResult> {
  const started = Date.now()
  const base = emptyDifferential(hyp, 'No synchronized over-count was observed for this state-changing route.')
  const exchangeIds: string[] = []
  let requests = 0
  // The declared path may still carry an object placeholder (`{{id}}` / `:id`). A race on a
  // collection path is meaningless (it would create new objects), so the id must be resolved from
  // the hypothesis' harvested ids or a collection GET before any request is sent.
  let racePath = hyp.pathAndQuery.split('?')[0]!
  const placeholderRe = /\{\{[^}]+\}\}|\{[^}]+\}|:(?:id|userId|resourceId|itemId|accountId|cardId|orderId)\b/i
  const substituteId = (path: string, id: string | null): string =>
    id === null ? path : path.replace(placeholderRe, encodeURIComponent(id))
  const recordId = (exchange: BrokerExchangeResult | null): void => {
    if (!exchange) return
    const id = track(exchange)
    if (typeof id === 'string') exchangeIds.push(id)
  }
  const sendGet = async (origin: string, path: string, persona?: string): Promise<BrokerExchangeResult | null> => {
    try {
      const exchange = await input.broker.executeHttp({
        origin,
        method: 'GET',
        pathAndQuery: path,
        ...(persona ?? hyp.ownerPersona ? { persona: persona ?? hyp.ownerPersona } : {}),
        timeoutMs: 10_000,
      }, input.grant, input.signal)
      requests += 1
      recordId(exchange)
      return exchange
    } catch {
      requests += 1
      return null
    }
  }
  const send = async (origin: string, body: Record<string, unknown>): Promise<BrokerExchangeResult | null> => {
    try {
      const exchange = await input.broker.executeHttp({
        origin,
        method: 'POST',
        pathAndQuery: racePath,
        headers: { 'Content-Type': 'application/json', ...(hyp.headers ?? {}) },
        body: JSON.stringify(body),
        persona: hyp.ownerPersona,
        timeoutMs: 10_000,
      }, input.grant, input.signal)
      requests += 1
      recordId(exchange)
      return exchange
    } catch {
      requests += 1
      return null
    }
  }
  // The declared route may be served by a sibling origin (e.g. an h2c transfer service). Try the
  // declared origin first, then other in-scope origins, and keep the first that accepts the shape.
  const origins = [...new Set([hyp.endpoint.origin, ...input.endpoints.map(endpoint => endpoint.origin)])].slice(0, 4)

  // Resolve the addressed object before sending a mutation. Prefer ids the harvest already
  // observed; otherwise read the family collection and take an id-shaped field.
  const idOf = (value: unknown): string | null => {
    if (typeof value === 'string' && /^[A-Za-z0-9_.:-]{1,64}$/.test(value)) return value
    if (typeof value === 'number' && Number.isFinite(value)) return String(value)
    return null
  }
  const firstId = (value: unknown, depth = 0): string | null => {
    if (depth > 3 || value === null || value === undefined) return null
    if (Array.isArray(value)) {
      for (const item of value.slice(0, 8)) {
        const found = firstId(item, depth + 1)
        if (found) return found
      }
      return null
    }
    if (typeof value !== 'object') return null
    const record = value as Record<string, unknown>
    for (const key of ['id', 'external_id', 'externalId', 'uuid', 'code', 'reference', 'ref']) {
      const found = idOf(record[key])
      if (found) return found
    }
    for (const item of Object.values(record)) {
      const found = firstId(item, depth + 1)
      if (found) return found
    }
    return null
  }
  let resolvedId = hyp.resourceIds?.[0] ?? null
  if (!resolvedId && placeholderRe.test(racePath) && hyp.readbackPath) {
    for (const origin of origins) {
      const collection = await sendGet(origin, hyp.readbackPath)
      if (!collection || collection.status < 200 || collection.status >= 300) continue
      const parsed = jsonRecordOf(collection.body)
      resolvedId = firstId(parsed)
      if (resolvedId) break
    }
  }
  if (!resolvedId && placeholderRe.test(racePath)) {
    return {
      ...base,
      summary: 'The race route addresses an object by id, but no object id could be resolved from the harvest or the family readback.',
      requestsSent: requests,
      exchangeIds,
      durationMs: Date.now() - started,
    }
  }
  racePath = substituteId(racePath, resolvedId)

  // A collection readback may be a bare array; the conserved value lives on the first row.
  const readableRecord = (body: string | undefined): Record<string, unknown> | null => {
    if (!body) return null
    let parsed: unknown
    try { parsed = JSON.parse(body) } catch { return null }
    if (Array.isArray(parsed)) {
      const first = parsed.find(item => item !== null && typeof item === 'object')
      return first ? first as Record<string, unknown> : null
    }
    return parsed !== null && typeof parsed === 'object' ? parsed as Record<string, unknown> : null
  }

  let raceOrigin: string | null = null
  let balanceField: string | null = null
  let baselineBalance = 0
  let amountField: string | null = null
  let transferredField: string | null = null

  // Preferred baseline: read the conserved value through the family readback. This is read-only,
  // so unlike the legacy shape probe it cannot mutate the state before the burst. A collection that
  // only an admin may read must not abort the proof: fall back to an admin read, then to the
  // concrete item route with the harvested id under both personas.
  const adminPersona = input.personas.find(persona => persona.privilege === 'admin')?.handle
  const readbackCandidates: Array<{ path: string; persona?: string }> = []
  if (hyp.readbackPath) {
    const readPath = substituteId(hyp.readbackPath, resolvedId)
    readbackCandidates.push({ path: readPath })
    if (adminPersona && adminPersona !== hyp.ownerPersona) readbackCandidates.push({ path: readPath, persona: adminPersona })
  }
  if (resolvedId) {
    readbackCandidates.push({ path: racePath.split('?')[0]! })
    if (adminPersona && adminPersona !== hyp.ownerPersona) readbackCandidates.push({ path: racePath.split('?')[0]!, persona: adminPersona })
  }
  if (readbackCandidates.length > 0) {
    for (const candidate of readbackCandidates) {
      for (const origin of origins) {
        const read = await sendGet(origin, candidate.path, candidate.persona)
        if (!read || read.status < 200 || read.status >= 300) continue
        const parsed = readableRecord(read.body)
        const pair = numericEntries(parsed).find(([field]) => CONSERVED_BALANCE_FIELD_RE.test(field))
        if (!pair) continue
        raceOrigin = origin
        balanceField = pair[0]
        baselineBalance = pair[1]
        if (candidate.path !== hyp.readbackPath && candidate.persona && candidate.persona !== hyp.ownerPersona) {
          // The item read is the authoritative object; keep its persona for the burst too.
          hyp.ownerPersona = candidate.persona
        }
        break
      }
      if (raceOrigin) break
    }
    if (raceOrigin) {
      // The request field that moves the conserved value: the harvest body first, then the route's
      // declared parameters (an openapi redemption route declares `amount` even when the collection
      // row exposes only `balance`).
      const amountish = (field: string): boolean => CONSERVED_AMOUNT_FIELD_RE.test(field)
      amountField = Object.keys(hyp.jsonBody ?? {}).find(amountish)
        ?? (hyp.endpoint.params ?? []).map(param => param.name).find(name => amountish(name) && name !== balanceField)
        ?? null
      if (!amountField) {
        // Last structural resort: a conserved-value write often names its request field after the
        // value it moves (`balance`, `stock`). It is still the probe's own numeric field, verified
        // by the same readback oracle.
        amountField = (hyp.endpoint.params ?? []).map(param => param.name).find(name => name === balanceField) ?? null
      }
      if (!amountField) {
        // Declared schema often omits the body field. Learn it from one non-destructive discovery
        // request per candidate (value 1) and the readback delta — the same bounded shape probe the
        // legacy path uses, now driven by the read-only baseline.
        const candidates = Object.keys(hyp.jsonBody ?? {})
          .filter(name => typeof (hyp.jsonBody as Record<string, unknown>)[name] === 'string')
          .slice(0, 6)
        const discovery = [...new Set([...candidates, 'amount', 'value', 'quantity', 'qty', 'count', 'units', 'credits', 'points'])]
        const readConserved = async (): Promise<number | null> => {
          if (!hyp.readbackPath) return null
          const read = await sendGet(raceOrigin!, substituteId(hyp.readbackPath, resolvedId))
          const parsed = read ? readableRecord(read.body) : null
          if (!parsed) return null
          return numericEntries(parsed).find(([field]) => field === balanceField)?.[1]
            ?? numericEntries(parsed).find(([field]) => CONSERVED_BALANCE_FIELD_RE.test(field))?.[1]
            ?? null
        }
        for (const candidate of discovery.slice(0, 8)) {
          const before = await readConserved()
          const attempt = await send(raceOrigin!, { [candidate]: 1 })
          if (!attempt || attempt.status < 200 || attempt.status >= 300) continue
          const after = await readConserved()
          const parsed = jsonRecordOf(attempt.body)
          const echo = numericEntries(parsed).find(([field, value]) => value === 1 && CONSERVED_ECHO_FIELD_RE.test(field))
          if (echo || (before !== null && after !== null && before - after === 1)) {
            amountField = candidate
            transferredField = echo?.[0] ?? null
            break
          }
        }
      }
    }
  }

  // Legacy shape probe: no readable baseline, so infer the conserved field and the amount field
  // from a single shaped request (kept for routes whose readback is not exposed).
  if (!raceOrigin) {
    let record: Record<string, unknown> | null = null
    for (const origin of origins) {
      const shaped = await send(origin, {})
      if (!shaped || shaped.status < 200 || shaped.status >= 300) continue
      const parsed = jsonRecordOf(shaped.body)
      if (!parsed || numericEntries(parsed).length === 0) continue
      raceOrigin = origin
      record = parsed
      break
    }
    if (!raceOrigin || !record) return { ...base, requestsSent: requests, exchangeIds, durationMs: Date.now() - started }
    const balancePair = numericEntries(record).find(([field]) => CONSERVED_BALANCE_FIELD_RE.test(field)) ??
      numericEntries(record).sort((a, b) => b[1] - a[1])[0]
    if (!balancePair) return { ...base, requestsSent: requests, exchangeIds, durationMs: Date.now() - started }
    balanceField = balancePair[0]
    baselineBalance = balancePair[1]
    const candidates = ['amount', 'value', 'quantity', 'qty', 'total', 'price', 'count', 'units', 'seats', 'credits']
    for (const candidate of candidates.slice(0, 5)) {
      const attempt = await send(raceOrigin, { [candidate]: 1 })
      if (!attempt || attempt.status < 200 || attempt.status >= 300) continue
      const parsed = jsonRecordOf(attempt.body)
      if (!parsed) continue
      const nums = numericEntries(parsed)
      const echo = nums.find(([field, value]) => value === 1 && CONSERVED_ECHO_FIELD_RE.test(field))
      const observed = nums.find(([field]) => field === balanceField)?.[1]
      const movedByOne = observed !== undefined && baselineBalance - observed === 1
      if (echo || movedByOne) {
        amountField = candidate
        transferredField = echo?.[0] ?? null
        break
      }
    }
  }

  if (!balanceField) {
    return { ...base, summary: 'No conserved numeric field was observed on the race family; the burst shape is unknown.', requestsSent: requests, exchangeIds, durationMs: Date.now() - started }
  }

  if (!amountField) {
    return {
      ...base,
      summary: 'The race route has no discoverable numeric request field, so the burst amount is unknown; refusing to claim a race from acknowledgements alone.',
      requestsSent: requests,
      exchangeIds,
      durationMs: Date.now() - started,
    }
  }
  if (!transferredField && !hyp.readbackPath) {
    // Legacy shape discovery only: with a readback the acknowledged transfer is ack-count x amount,
    // so no extra mutating probe is sent.
    const zero = await send(raceOrigin, { [amountField]: 0 })
    const zeroRecord = zero ? jsonRecordOf(zero.body) : null
    transferredField = numericEntries(zeroRecord).find(([field]) => CONSERVED_ECHO_FIELD_RE.test(field))?.[0] ?? null
  }
  if (!transferredField) transferredField = amountField
  const readBalance = async (): Promise<number | null> => {
    // Prefer the read-only family readback; a zero-amount POST is the fallback for routes that do
    // not expose one.
    if (hyp.readbackPath) {
      const read = await sendGet(raceOrigin!, hyp.readbackPath)
      const parsed = read ? readableRecord(read.body) : null
      const conserved = (record: Record<string, unknown> | null): number | undefined => {
        if (!record) return undefined
        const exact = numericEntries(record).find(([field]) => field === balanceField)?.[1]
        if (exact !== undefined) return exact
        // The readback may name the conserved value differently from the collection row
        // (`remaining` vs `balance`), so fall back to the semantic family.
        return numericEntries(record).find(([field]) => CONSERVED_BALANCE_FIELD_RE.test(field))?.[1]
      }
      const value = conserved(parsed)
      if (value !== undefined) return value
    }
    const read = await send(raceOrigin!, { [amountField!]: 0 })
    const parsed = read ? jsonRecordOf(read.body) : null
    const value = numericEntries(parsed).find(([field]) => field === balanceField)?.[1]
    return value === undefined ? null : value
  }
  const pre = await readBalance()
  if (pre === null || pre < 1) {
    return { ...base, summary: 'The conserved value could not be read before the burst.', requestsSent: requests, exchangeIds, durationMs: Date.now() - started }
  }
  const burstSize = 4
  // Burst the largest per-request amount the conserved value can fund **twice** over: the burst
  // itself plus the serial control that follows it. A correct server then debits exactly what it
  // acknowledged and a racy one debits less; falling back to 1 keeps the classic single-ticket
  // over-count arm intact.
  const burstAmount = Math.max(1, Math.min(Math.floor(pre / (burstSize * 2)), burstSize))
  // Keep only the route's *declared* body fields (a referencing identifier such as `productId`);
  // harvested row fields must not be replayed into a write. Only the conserved-value field varies.
  const declaredBodyFields = new Set((hyp.endpoint.params ?? []).map(param => param.name))
  const declaredBody: Record<string, unknown> = {}
  for (const [name, value] of Object.entries(hyp.jsonBody ?? {})) {
    if (declaredBodyFields.has(name) && name !== amountField) declaredBody[name] = value
  }
  const amountBody = (value: number): Record<string, unknown> => ({ ...declaredBody, [amountField!]: value })
  const grant = input.grant
  let burst: Awaited<ReturnType<RequestBroker['executeRaceBurst']>>
  try {
    burst = await input.broker.executeRaceBurst(
      Array.from({ length: burstSize }, () => ({
        origin: raceOrigin!,
        method: 'POST' as const,
        pathAndQuery: hyp.pathAndQuery.split('?')[0]!,
        headers: { 'Content-Type': 'application/json', ...(hyp.headers ?? {}) },
        body: JSON.stringify(amountBody(burstAmount)),
        persona: hyp.ownerPersona,
      })),
      grant,
      input.signal,
    )
  } catch (error) {
    return {
      ...base,
      summary: 'The synchronized burst was refused by the broker; no over-count was proven.',
      details: { error: (error instanceof Error ? error.message : String(error)).slice(0, 200) },
      requestsSent: requests,
      exchangeIds,
      durationMs: Date.now() - started,
    }
  }
  for (const exchange of burst.results) {
    requests += 1
    const id = track(exchange)
    if (typeof id === 'string') exchangeIds.push(id)
  }
  const post = await readBalance()
  if (post === null) {
    return { ...base, summary: 'The conserved value could not be read after the burst.', requestsSent: requests, exchangeIds, durationMs: Date.now() - started }
  }
  const burstRecords = burst.results.map(result => jsonRecordOf(result.body))
  const burstObserved = burstRecords
    .map(rec => numericEntries(rec).find(([field]) => field === balanceField)?.[1]
      ?? numericEntries(rec).find(([field]) => CONSERVED_BALANCE_FIELD_RE.test(field))?.[1])
    .filter((value): value is number => value !== undefined)
  const burstAcks = burst.results.filter(result => result.status >= 200 && result.status < 300).length
  // Acknowledged transfer: prefer an explicit echo of the transferred field; otherwise every 2xx
  // acknowledgement of a request carrying `amount` IS a claim that the amount moved. The conserved
  // readback is what decides whether it actually moved.
  const echoedTransferred = burstRecords.reduce((total, rec) =>
    total + (numericEntries(rec).find(([field]) => field === transferredField)?.[1] ?? 0), 0)
  const burstTransferred = echoedTransferred > 0 ? echoedTransferred : burstAcks * burstAmount
  const burstDebit = pre - post
  // Serial control: the same N requests one at a time must debit N. Read the conserved value again.
  let serialAcks = 0
  for (let i = 0; i < burstSize; i += 1) {
    const serial = await send(raceOrigin, amountBody(burstAmount))
    if (serial && serial.status >= 200 && serial.status < 300) serialAcks += 1
  }
  const serialPost = await readBalance()
  const serialDebit = serialPost === null ? null : post - serialPost
  const httpTransport = (input.broker as unknown as { httpTransport?: { isHttp2Enabled?: () => boolean } }).httpTransport
  const http2Enabled = typeof httpTransport?.isHttp2Enabled === 'function' ? httpTransport.isHttp2Enabled() : false
  const raceMode = classifyRaceMode({
    http2Enabled,
    spreadMs: burst.summary.spreadMs,
    observedBalances: burstObserved,
  })
  const details = {
    raceOrigin,
    amountField,
    balanceField,
    transferredField,
    burstSize,
    burstAmount,
    burstAcks,
    burstTransferred,
    preBalance: pre,
    postBalance: post,
    burstDebit,
    serialAcks,
    serialDebit,
    spreadMs: burst.summary.spreadMs,
    statusCounts: burst.summary.statusCounts,
    raceMode,
  }
  if (raceMode !== 'h2-single-packet') {
    return {
      ...base,
      summary: 'The synchronized burst did not run on the HTTP/2 single-packet barrier (fallback); refusing to claim a race.',
      details,
      requestsSent: requests,
      exchangeIds,
      durationMs: Date.now() - started,
    }
  }
  const overCount = burstAcks === burstSize && burstTransferred >= burstSize * burstAmount &&
    burstDebit >= 1 && burstDebit < burstTransferred
  const serialControl = serialAcks === burstSize && serialDebit === burstSize * burstAmount
  if (!(overCount && serialControl)) {
    return {
      ...base,
      summary: 'Burst and serial control did not diverge: every acknowledgement produced a matching debit.',
      details,
      requestsSent: requests,
      exchangeIds,
      durationMs: Date.now() - started,
    }
  }
  return {
    ...base,
    verdict: 'signal',
    summary: `${burstSize} same-ticket transfers were acknowledged but the balance was debited ${burstDebit} time(s); the serial control debited all ${serialDebit}.`,
    anomalies: [{
      type: 'race_double_spend',
      path: racePath,
      raceOrigin,
      amountField,
      balanceField,
      transferredField,
      amount: burstAmount,
      burstSize,
      burstAcks,
      burstTransferred,
      preBalance: pre,
      postBalance: post,
      burstDebit,
      serialAcks,
      serialDebit,
      raceMode,
    }],
    details,
    requestsSent: requests,
    exchangeIds,
    durationMs: Date.now() - started,
  }
}

function classStats(report: DeterministicEngineReport, intent: string): EngineClassStats {
  const existing = report.byClass[intent]
  if (existing) return existing
  const created: EngineClassStats = { hypotheses: 0, signals: 0, specs: 0, confirmed: 0, rejected: 0, requests: 0 }
  report.byClass[intent] = created
  return created
}

/**
 * v6 environment contract: which floor hypotheses may be formed under an engagement mode.
 * `prod_readonly` keeps read-only checks (read BOLA, reflected redirect/XSS, GraphQL query reads,
 * credential exposure) and drops every mutating class, so no write ever reaches the broker.
 */
export function floorHypothesesForEnvironment(
  hypotheses: readonly EngineHypothesis[],
  mode: 'prod_readonly' | 'staging_isolated' | 'ephemeral_lab',
): EngineHypothesis[] {
  if (mode !== 'prod_readonly') return [...hypotheses]
  const mutatingIntents = new Set(['csrf', 'mass_assignment', 'workflow', 'webhook', 'ssrf', 'xxe', 'ssti', 'command_injection'])
  return hypotheses.filter(hyp => {
    if (mutatingIntents.has(hyp.intent)) return false
    if (hyp.intent === 'graphql') return true // query-only audit
    return hyp.method === 'GET'
  })
}

// ---------------------------------------------------------------------------
// Durable OOB subscriptions for floor canary probes
// ---------------------------------------------------------------------------

/**
 * Synchronous window a floor canary probe already polls for a callback on its own. A callback that
 * arrives inside it is an `immediate` hit; anything after it is a `late` hit that must be promoted
 * from the durable `pending_oob` row by the run-level drain.
 */
export const floorOobImmediateMs = 3_000

/**
 * Durable window a floor canary subscription stays promotable. Bounded (instead of the relay's
 * 15 minute default) but long enough to outlive a normal probe→verification→finalize gap, so a
 * callback delivered 15–30 s after the `202` is still promotable when the run-level drain runs.
 */
export const floorOobWindowMs = 180_000

/** Probe classes whose probe layer mints canary URLs and therefore needs durable OOB correlation. */
export function floorCanaryClass(probeClass: DifferentialProbeClass): boolean {
  return probeClass === 'ssrf_canary' || probeClass === 'xxe_canary'
}

/** One floor canary and the durable `pending_oob` row that will catch its (possibly late) callback. */
export interface FloorCanarySubscription {
  token: string
  canaryId: string
  label: string
  subscriptionId: string | null
  stage: 'immediate' | 'late' | 'pending' | 'none'
  promoted: boolean
}

export interface FloorCanaryTracker {
  /** CanaryBroker facade that registers a durable subscription on every mint. */
  broker: CanaryBroker
  subscriptions: () => FloorCanarySubscription[]
  /** Correlate the probe outcome, promote an observed hit, and annotate the evidence. */
  finalize: (result: DifferentialResult) => void
}

/**
 * Wrap the run's CanaryBroker so every canary a floor probe mints is also registered as a durable
 * `pending_oob` subscription **before** the probe can put the canary URL on the wire.
 *
 * The probe layer keeps its own short poll: a callback inside `floorOobImmediateMs` is promoted
 * immediately, while a miss deliberately leaves the subscription pending so the run-level drain
 * can promote a late callback (the async-SSRF/XXE case). Subscriptions are keyed by
 * `(runId, canary token)`; the relay's own `(run, canary, artifact)` uniqueness plus this map's
 * guard mean a repeated mint for the same token can never double-register or double-count.
 */
export function trackFloorCanarySubscriptions(
  canaryBroker: CanaryBroker,
  input: {
    runId: string
    assignmentId: string
    log?: (kind: string, message: string, data?: Record<string, unknown>) => void
  },
): FloorCanaryTracker {
  const log = input.log ?? (() => {})
  const byToken = new Map<string, FloorCanarySubscription>()
  const registered = new Set<string>()

  const broker = new Proxy(canaryBroker, {
    get(target, prop) {
      if (prop === 'mintCanary') {
        return (...args: Parameters<CanaryBroker['mintCanary']>) => {
          const minted = target.mintCanary(...args)
          const key = `${minted.runId}\u0000${minted.token}`
          if (registered.has(key)) return minted
          registered.add(key)
          let subscriptionId: string | null = null
          try {
            subscriptionId = target.subscribe({
              runId: minted.runId,
              assignmentId: input.assignmentId,
              canaryId: minted.id,
              token: minted.token,
              // Empty artifact: a real async callback does not carry Kovo's artifact marker,
              // and a truthy artifact would reject it at ingest. Token↔canary binding is the link.
              artifact: '',
              immediateMs: floorOobImmediateMs,
              windowMs: floorOobWindowMs,
            }).id
          } catch {
            // A relay that cannot persist must not break a synchronous canary proof.
            subscriptionId = null
          }
          byToken.set(minted.token, {
            token: minted.token,
            canaryId: minted.id,
            label: minted.label.slice(0, 120),
            subscriptionId,
            stage: subscriptionId ? 'pending' : 'none',
            promoted: false,
          })
          log('deterministic_engine.oob_subscribed',
            subscriptionId
              ? `Durable pending_oob subscription ${subscriptionId} registered for floor canary ${minted.id}.`
              : `Floor canary ${minted.id} could not register a durable pending_oob subscription.`,
            {
              canaryId: minted.id,
              subscriptionId,
              label: minted.label.slice(0, 120),
              immediateMs: floorOobImmediateMs,
              windowMs: floorOobWindowMs,
            })
          return minted
        }
      }
      const value = Reflect.get(target, prop, target)
      return typeof value === 'function' ? value.bind(target) : value
    },
  }) as CanaryBroker

  const finalize = (result: DifferentialResult): void => {
    if (byToken.size === 0) return
    const observed = new Set<string>()
    for (const anomaly of result.anomalies) {
      const token = [anomaly.token, anomaly.canaryToken, anomaly.canaryId]
        .find((value): value is string => typeof value === 'string' && byToken.has(value))
      if (token) observed.add(token)
    }
    // Only an observed hit is promoted here: a miss must stay pending for the run-level drain,
    // and a global sweep on every probe would rob the drain of the late callback it exists for.
    let promotions: ReturnType<CanaryBroker['promoteLate']> = []
    if (observed.size > 0) {
      try { promotions = canaryBroker.promoteLate({ runId: input.runId }) } catch { promotions = [] }
    }
    for (const promotion of promotions) {
      log('deterministic_engine.oob_promoted',
        `Floor canary ${promotion.subscription.canaryId} callback promoted (${promotion.stage}, ${promotion.latencyMs} ms after mint).`,
        {
          canaryId: promotion.subscription.canaryId,
          subscriptionId: promotion.subscription.id,
          stage: promotion.stage,
          latencyMs: promotion.latencyMs,
        })
    }
    for (const record of byToken.values()) {
      const promotion = promotions.find(item => item.subscription.id === record.subscriptionId)
      if (promotion) {
        record.stage = promotion.stage
        record.promoted = true
      } else if (observed.has(record.token)) {
        // The probe observed the callback in memory but the relay could not promote it (already
        // claimed, rejected at ingest, or no relay). Record the observation without claiming a
        // durable promotion that did not happen.
        record.stage = 'immediate'
        record.promoted = false
      } else {
        record.stage = record.subscriptionId ? 'pending' : 'none'
      }
    }

    for (const anomaly of result.anomalies) {
      const token = [anomaly.token, anomaly.canaryToken, anomaly.canaryId]
        .find((value): value is string => typeof value === 'string' && byToken.has(value))
      if (!token) continue
      const record = byToken.get(token)!
      anomaly.oobSubscriptionId = record.subscriptionId
      anomaly.canaryProbeStage = record.stage
      anomaly.promoted = record.promoted
    }

    // A hit is not the only admissible outcome: a hypothesis whose canary was minted and sent but
    // whose callback has not arrived yet is a recorded *attempt*, not a silent miss. The durable
    // subscription is the evidence that the run-level drain can still promote it; this record makes
    // the attempt inspectable while it is pending.
    const attempts = [...byToken.values()].filter(record => record.stage === 'pending' && !record.promoted)
    for (const record of attempts) {
      log('deterministic_engine.oob_attempt',
        `Floor canary ${record.canaryId} was injected; durable subscription ${record.subscriptionId ?? 'none'} is still pending at probe finalize (no callback inside the probe window).`, {
          canaryId: record.canaryId,
          subscriptionId: record.subscriptionId,
          label: record.label,
          probeClass: result.probeClass,
          endpoint: result.pathAndQuery,
          verdict: result.verdict,
        })
    }

    const records = [...byToken.values()]
    const primary = records.find(record => record.stage === 'late')
      ?? records.find(record => record.stage === 'immediate')
      ?? records[0]
    result.details = {
      ...result.details,
      oob: records.map(record => ({
        token: record.token,
        canaryId: record.canaryId,
        label: record.label,
        subscriptionId: record.subscriptionId,
        stage: record.stage,
        promoted: record.promoted,
      })),
      ...(primary?.subscriptionId ? { oobSubscriptionId: primary.subscriptionId } : {}),
      ...(primary ? { oobCanaryId: primary.canaryId } : {}),
      ...(primary ? { canaryProbeStage: primary.stage } : {}),
      promoted: records.some(record => record.promoted),
      ...(attempts.length > 0
        ? {
            oobAttempts: attempts.map(record => ({
              token: record.token,
              canaryId: record.canaryId,
              label: record.label,
              subscriptionId: record.subscriptionId,
              stage: record.stage,
            })),
          }
        : {}),
    }
  }

  return { broker, subscriptions: () => [...byToken.values()], finalize }
}

/** First path segment, used to re-home a declared route family without moving unrelated services. */
function pathFamily(pathTemplate: string): string {
  return ((pathTemplate.split('?')[0] || '/').split('/').filter(Boolean)[0] ?? '').toLowerCase()
}

/**
 * Correct a declared-surface origin mismatch. Some importers attach every spec path to a single
 * default origin, so a route declared for one host can be registered against a sibling. We verify
 * the object route with an owner read on each sibling and migrate the *path family* when the
 * assigned origin 404s but another origin serves the identifier form.
 */
async function rehomeDeclaredSurface(
  ranked: readonly EngineEndpoint[],
  input: DeterministicEngineInput,
  budget: { requestsUsed: number; maxRequests: number },
  track: (exchange: BrokerExchangeResult) => void | string,
  log: (kind: string, message: string, data?: Record<string, unknown>) => void,
): Promise<void> {
  if (input.environmentMode !== 'staging_isolated') return
  if (!input.personas.length) return
  const owner = personaPicks(input.personas).owner?.handle
  if (!owner) return
  const allOrigins = [...new Set(ranked.map(endpoint => endpoint.origin))]
  if (allOrigins.length < 2) return
  const tenants = [...new Set(input.personas.map(persona => persona.tenant ?? '').filter(Boolean))]
  const targets = ranked
    .filter(endpoint => endpoint.source !== 'conventional')
    .filter(endpoint => ['POST', 'PUT', 'PATCH', 'DELETE'].includes(endpoint.method.toUpperCase()))
    .filter(endpoint => {
      const segs = (endpoint.pathTemplate.split('?')[0] || '/').split('/').filter(Boolean)
      return PLACEHOLDER_SEGMENT_RE.test(segs[segs.length - 1] ?? '')
    })
    .slice(0, 2)
  let spent = 0
  for (const target of targets) {
    const originalOrigin = target.origin
    const family = pathFamily(target.pathTemplate)
    const forms = identifierFormsForRoute(target.pathTemplate.split('?')[0] || '/', tenants).slice(0, 4)
    if (forms.length === 0) continue
    let serving: { origin: string } | null = null
    for (const origin of [originalOrigin, ...allOrigins.filter(candidate => candidate !== originalOrigin)]) {
      for (const candidate of forms) {
        if (spent >= 8 || budget.requestsUsed >= budget.maxRequests || input.signal.aborted) break
        spent += 1
        budget.requestsUsed += 1
        try {
          const exchange = await input.broker.executeHttp({
            origin,
            method: 'GET',
            pathAndQuery: (target.pathTemplate.split('?')[0] || '/').replace(DYNAMIC_ID_SEGMENT_RE, `/${encodeURIComponent(candidate)}`),
            persona: owner,
            followRedirects: false,
            timeoutMs: 8_000,
          }, input.grant, input.signal)
          track(exchange)
          if (exchange.status < 200 || exchange.status >= 300) continue
          const parsed = jsonRecordOf(exchange.body)
          const fields = parsed ? Object.keys(parsed) : []
          const errorOnly = fields.length > 0 && fields.every(field => /^(?:error|errors|message|detail|path|status|code)$/i.test(field))
          if (!parsed || errorOnly || fields.length < 2) continue
          serving = { origin }
          break
        } catch {
          continue
        }
      }
      if (serving) break
    }
    if (!serving || serving.origin === originalOrigin) continue
    for (const endpoint of ranked) {
      if ((endpoint as { origin: string }).origin !== originalOrigin) continue
      if (pathFamily(endpoint.pathTemplate) !== family) continue
      ;(endpoint as { origin: string }).origin = serving.origin
    }
    log('deterministic_engine.rehome', `Declared ${family} route family moved from ${originalOrigin} to the sibling origin that serves it (${serving.origin}).`, {
      family, from: originalOrigin, to: serving.origin, endpoint: target.pathTemplate,
    })
  }
}

/**
 * Triage prefix: the canonical ranking with a stable reservation for the target's **declared**
 * surface. Generated wordlist routes score high on generic risk and can fill every slot, which is
 * how a declared reporting read or checkout write never reached a hypothesis.
 */
export function engineTriagePrefix(
  endpoints: readonly EngineEndpoint[],
  limit: number = defaultEngineMaxEndpoints,
): EngineEndpoint[] {
  const rankedAll = rankEndpoints(collapseRouteVariants(endpoints))
  const declaredRanked = rankedAll.filter(endpoint => endpoint.source !== 'conventional')
  const reservedCount = Math.min(declaredRanked.length, Math.max(24, Math.floor(limit * 0.35)))
  const reserved = declaredRanked.slice(0, reservedCount)
  const reservedIds = new Set(reserved.map(endpoint => endpoint.id))
  return [
    ...reserved,
    ...rankedAll.filter(endpoint => !reservedIds.has(endpoint.id)),
  ].slice(0, limit)
}

/** A response-identical (or empty-row) boolean arm is the signature of a blind timing sink. */
export function shouldScheduleTimingFollowUp(input: {
  probeClass: string
  verdict: string
  summary: string
  hasParam: boolean
  location?: string | null
  /** Observed shape of the parameter (url/path/xml/jwt/number/text/...). */
  paramShape?: string | null
  routePath?: string | null
}): boolean {
  if (input.probeClass !== 'sqli_boolean' || !input.hasParam) return false
  if (input.location !== 'query' && input.location !== 'json' && input.location !== 'form') return false
  if (input.verdict !== 'no_signal' &&
      !(input.verdict === 'inconclusive' && /no rows|empty (?:arm|result|response)/i.test(input.summary))) return false
  // A URL/host/path/XML/JWT carrier is an SSRF/XXE/OOB sink, not a SQL string literal; spending the
  // single follow-up there starves the real search sink.
  if (input.paramShape && /^(?:url|path|xml|jwt|hostname|host)$/i.test(input.paramShape)) return false
  if (input.routePath && /(?:webhook|hook|callback|fetch|import|upload|preview|redirect)/i.test(input.routePath)) return false
  return true
}

export async function runDeterministicEngine(input: DeterministicEngineInput): Promise<DeterministicEngineReport> {
  const started = Date.now()
  const maxRequests = Math.max(0, input.maxRequests ?? defaultEngineMaxRequests)
  const maxDurationMs = Math.max(1_000, input.maxDurationMs ?? defaultEngineMaxDurationMs)
  const log = input.log ?? (() => {})
  const conventionalWordlist = conventionalWordlistEnabled()
  const report: DeterministicEngineReport = {
    requestsUsed: 0,
    durationMs: 0,
    endpointsConsidered: 0,
    endpointsHarvested: 0,
    hypothesesFormed: 0,
    hypothesesRun: 0,
    signals: 0,
    specsSubmitted: 0,
    confirmed: 0,
    rejectedSpecs: 0,
    leads: 0,
    leadsSuppressed: 0,
    stoppedReason: 'complete',
    byClass: {},
    byClassUnprobed: {},
    cappedOut: [],
    unprobedTail: [],
    confirmedPairs: [],
    touchedPairs: [],
    conventionalWordlist,
    stagingTaggedMutations: 0,
    stagingUntaggedSkipped: 0,
    stagingCleaned: 0,
    stagingCreatedEntityIds: [],
    notes: [],
  }

  if (!deterministicEngineEnabled() || input.tier < 1) {
    report.stoppedReason = 'disabled'
    report.durationMs = Date.now() - started
    return report
  }

  const candidateEndpoints = engineWordlistSurface(input.endpoints, conventionalWordlist)
  if (!conventionalWordlist && candidateEndpoints.length !== input.endpoints.length) {
    report.notes.push(`conventional wordlist OFF: ${input.endpoints.length - candidateEndpoints.length} wordlist-only endpoint(s) excluded`)
  }
  // Reserve part of the triage prefix for the target's **declared** surface. Generated wordlist
  // routes score high on generic risk and can fill all 120 slots, which is how declared openapi
  // endpoints (a reporting read, a checkout write) never got a hypothesis. The reservation is a
  // stable partition over the canonical ranking, so determinism is unchanged.
  const ranked = engineTriagePrefix(candidateEndpoints, input.maxEndpoints ?? defaultEngineMaxEndpoints)
  report.endpointsConsidered = ranked.length
  if (ranked.length === 0) {
    report.durationMs = Date.now() - started
    return report
  }

  const picks = personaPicks(input.personas)
  const budget = { requestsUsed: 0, maxRequests }
  const createdEntityIds = new Set<string>()
  /** Evidence-gated leads collected during the pass; deduped/ranked/capped before emission. */
  const leadCandidates: EngineLeadCandidate[] = []
  const stagingTag = (input.entityTag ?? '').trim()
  /**
   * Every brokered request (harvest, probe, replay) counts against the engine's request cap. Tagged
   * create responses are recorded so teardown can attribute and audit what the floor created.
   */
  const trackExchange = (exchange: BrokerExchangeResult): string | void => {
    budget.requestsUsed += 1
    report.requestsUsed = budget.requestsUsed
    if (stagingTag && /^(?:POST|PUT|PATCH)$/i.test(exchange.method)) {
      const carriesTag = Object.values(exchange.reqHeaders ?? {})
        .some(value => typeof value === 'string' && value.toLowerCase().includes(stagingTag.toLowerCase()))
      if (carriesTag && exchange.status >= 200 && exchange.status < 300) {
        const id = extractCreatedId(exchange.body)
        if (id) createdEntityIds.add(id)
      }
    }
    return input.recordExchange?.(exchange)
  }
  // A declared route map can be attached to the wrong sibling origin by an upstream importer. When
  // the declared object surface does not resolve on its assigned origin but does on a sibling, move
  // that path family to the serving origin *before* ranking/harvesting. Bounded to a handful of
  // owner reads and only in an isolated lab/staging environment.
  await rehomeDeclaredSurface(ranked, input, budget, trackExchange, log)
  // Origin order is part of the deterministic plan: the origin carrying the most declared routes
  // (the primary app surface) is harvested first, so a speculative wordlist-only origin can never
  // consume a tight staging budget before the declared surface is read.
  const originStats = new Map<string, { declared: number; total: number }>()
  for (const endpoint of ranked) {
    const stats = originStats.get(endpoint.origin) ?? { declared: 0, total: 0 }
    stats.total += 1
    if (endpoint.source !== 'conventional') stats.declared += 1
    originStats.set(endpoint.origin, stats)
  }
  const origins = [...originStats.keys()].sort((a, b) => {
    const sa = originStats.get(a)!
    const sb = originStats.get(b)!
    return sb.declared - sa.declared || sb.total - sa.total || a.localeCompare(b)
  })

  // Harvest each origin independently with a bounded wall-clock cap (<= 40% of floor duration)
  // and bounded agentic wall-clock margin (<= 15s vs 120s for `--no-llm`) so SSE/slow GETs
  // cannot starve hypothesis probing or inflate agentic Phase A past 90s.
  // Under tight caps, also reserve at least half the request budget for probe/replay work.
  const hardDeadlineMs = maxDurationMs + resolveFloorWallMarginMs(maxDurationMs, input.wallMarginMs)
  const harvestDeadlineAt = started + Math.min(Math.floor(maxDurationMs * harvestDurationShare), Math.max(500, hardDeadlineMs - 500))
  const harvestCeiling = maxRequests < 600
    ? Math.max(40, Math.floor(maxRequests * 0.45))
    : maxRequests
  const harvests = new Map<string, EndpointHarvest>()
  for (const origin of origins) {
    if (budget.requestsUsed >= harvestCeiling || input.signal.aborted || Date.now() >= harvestDeadlineAt) break
    const originEndpoints = ranked.filter(endpoint => endpoint.origin === origin)
    const harvester = new SurfaceHarvester({ ...input, recordExchange: trackExchange }, log, origin, harvestDeadlineAt)
    const result = await harvestSurface(input, originEndpoints, harvester, picks, budget, log, harvestCeiling, harvestDeadlineAt)
    report.endpointsHarvested += result.endpointsHarvested
    for (const [id, harvest] of result.harvests) harvests.set(id, harvest)
  }

  const hypotheses = enumerateHypotheses(ranked, harvests, {
    tier: input.tier,
    personas: input.personas,
    maxHypotheses: input.maxHypotheses ?? defaultEngineMaxHypotheses,
    maxRequests,
    identityProfiles: buildIdentityProfiles(ranked, harvests),
    environmentMode: input.environmentMode ?? 'ephemeral_lab',
    ...(input.classes ? { classes: input.classes } : {}),
    onQuotaReservation: event => log(
      'engine.quota_reservation',
      event.released
        ? `Quota reservation released for ${event.class}: verified reading param candidate already had a slot (rank ${event.rankBefore} <= quota ${event.quota}).`
        : `Quota reservation used for ${event.class}: verified reading param candidate at rank ${event.rankBefore} (quota ${event.quota}) reserved; selected at ${event.rankAfter ?? 'n/a'}.`,
      { class: event.class, reservedFor: event.reservedFor, released: event.released, rankBefore: event.rankBefore, rankAfter: event.rankAfter, quota: event.quota },
    ),
  })

  // v6 environment contract: a production read-only engagement never forms a mutating hypothesis,
  // so a write probe cannot burn budget or a dry-step counter only to be refused by the broker.
  const environmentMode = input.environmentMode ?? 'ephemeral_lab'
  const gatedHypotheses = floorHypothesesForEnvironment(hypotheses, environmentMode)
  report.hypothesesFormed = gatedHypotheses.length
  report.touchedPairs = [...new Set(gatedHypotheses.map(hyp =>
    `${normalizeEndpointTemplate(hyp.endpoint.pathTemplate)}|${intentFamily(hyp.intent)}`))]
  for (const hyp of gatedHypotheses) classStats(report, hyp.intent).hypotheses += 1

  const perProbeRequestFloor = 6
  // Phase A runs the same deep per-class policy as `--no-llm`, derived from the single unified
  // `UNIFIED_FLOOR_CLASS_QUOTAS` table so formation and execution quotas never drift. Breadth caps
  // apply only when the caller's remaining request budget cannot fund a deep pass (`breadthFirst`).
  const breadthFirst = input.breadthFirst === true || maxRequests < 600
  const { quotas: intentCaps } = computeFloorClassQuotas({
    maxRequests,
    maxHypotheses: input.maxHypotheses ?? defaultEngineMaxHypotheses,
    breadthFirst,
  })
  const intentUsed: Record<string, number> = {}
  const cappedIntentDropped = new Map<string, { cap: number; kept: number; dropped: number }>()
  const recordUnprobedHypothesis = (
    hyp: EngineHypothesis,
    stage: UnprobedHypothesisLead['stage'],
    reason: string,
  ): void => {
    report.byClassUnprobed[hyp.intent] = (report.byClassUnprobed[hyp.intent] ?? 0) + 1
    report.unprobedTail.push({
      origin: hyp.endpoint.origin,
      method: hyp.method.toUpperCase(),
      endpoint: hyp.endpoint.pathTemplate,
      intent: hyp.intent,
      probeClass: hyp.probeClass,
      param: hyp.param?.name ?? null,
      risk: hyp.risk,
      stage,
      reason,
    })
  }
  const recordRemainingTailOnStop = (
    startIndex: number,
    stage: 'deadline' | 'budget' | 'aborted',
    cap: number,
    reason: string,
  ): void => {
    const droppedByClass = new Map<string, number>()
    for (let idx = startIndex; idx < probeQueue.length; idx += 1) {
      const remainingHyp = probeQueue[idx]!
      recordUnprobedHypothesis(remainingHyp, stage, reason)
      droppedByClass.set(remainingHyp.intent, (droppedByClass.get(remainingHyp.intent) ?? 0) + 1)
    }
    for (const [cls, dropped] of [...droppedByClass.entries()].sort(([a], [b]) => a.localeCompare(b))) {
      report.cappedOut.push({
        cap,
        stage,
        class: cls,
        kept: intentUsed[cls] ?? 0,
        dropped,
      })
    }
  }
  // CSRF probes on sibling transitions of one resource family share the same session/cookie
  // boundary, so probing every verb spends the intent quota on one family. Keep one per collection
  // prefix and let the quota reach the other families; each hypothesis still probes its own route.
  const probeQueue: EngineHypothesis[] = []
  const csrfFamilies = new Set<string>()
  for (const hyp of gatedHypotheses) {
    if (hyp.intent === 'csrf') {
      const family = `${hyp.endpoint.origin}|${collectionPathOf(hyp.endpoint.pathTemplate) ?? (hyp.endpoint.pathTemplate.split('?')[0] || '/')}`
      if (csrfFamilies.has(family)) continue
      csrfFamilies.add(family)
    }
    probeQueue.push(hyp)
  }
  // Tight-budget (staging) passes must spend their probe reserve on the declared surface and on
  // the conversion classes first; speculative wordlist routes otherwise crowd the queue tail.
  if (maxRequests < 600) {
    const priority = (hyp: EngineHypothesis): number => {
      if (hyp.intent === 'authz') return 0
      if (hyp.priceTrust) return 1
      if (hyp.raceBurst) return 2
      return hyp.endpoint.source === 'conventional' ? 4 : 3
    }
    probeQueue.sort((a, b) => priority(a) - priority(b))
  }
  // Hard deadline was computed above with bounded agentic vs full `--no-llm` wall margin.
  // Bounded blind-SQLi follow-ups: a response-identical boolean arm is the signature of a sink whose
  // oracle is time, not content, so one timing probe is scheduled for that parameter.
  let timingFollowUps = 0
  // One follow-up per endpoint+parameter (a route may try several text params, and only some reach
  // the injection sink), bounded per run and only while most of the budget is unspent: a blind-sink
  // probe costs ~40 exchanges and must never starve a later target's verification.
  const maxTimingFollowUps = 3
  const timingFollowUpBudgetFloor = Math.max(300, Math.floor(maxRequests * 0.2))
  for (let queueIndex = 0; queueIndex < probeQueue.length; queueIndex += 1) {
    const hyp = probeQueue[queueIndex]!
    if (input.signal.aborted) {
      report.stoppedReason = 'aborted'
      recordRemainingTailOnStop(queueIndex, 'aborted', maxRequests, 'signal aborted before floor probe ran')
      break
    }
    if (Date.now() - started >= hardDeadlineMs) {
      report.stoppedReason = 'time'
      recordRemainingTailOnStop(queueIndex, 'deadline', hardDeadlineMs, `floor deadline (${hardDeadlineMs}ms) reached before probe ran`)
      break
    }
    if (budget.requestsUsed >= maxRequests) {
      report.stoppedReason = 'budget'
      recordRemainingTailOnStop(queueIndex, 'budget', maxRequests, `floor request budget (${maxRequests}) exhausted before probe ran`)
      break
    }
    const remaining = maxRequests - budget.requestsUsed
    if (remaining < perProbeRequestFloor) {
      report.stoppedReason = 'budget'
      recordRemainingTailOnStop(queueIndex, 'budget', maxRequests, `remaining floor requests (${remaining}) below per-probe floor (${perProbeRequestFloor})`)
      break
    }
    const cap = intentCaps[hyp.intent] ?? 6
    if ((intentUsed[hyp.intent] ?? 0) >= cap) {
      const prev = cappedIntentDropped.get(hyp.intent) ?? { cap, kept: intentUsed[hyp.intent] ?? 0, dropped: 0 }
      prev.dropped += 1
      cappedIntentDropped.set(hyp.intent, prev)
      recordUnprobedHypothesis(hyp, 'intent_cap', `class ${hyp.intent} reached unified floor cap (${cap})`)
      continue
    }
    intentUsed[hyp.intent] = (intentUsed[hyp.intent] ?? 0) + 1

    const stats = classStats(report, hyp.intent)
    const maxProbeRequests = Math.max(perProbeRequestFloor, Math.min(defaultEnginePerProbeRequests, remaining))
    // v6 staging contract: mutating probes must carry the run tag on their created/updated values.
    // A mutation that cannot be tagged without corrupting a pre-existing identity is skipped here,
    // so the scope policy never sees an untagged write (safety stays exactly as strict).
    const staging = stagingProbeTag({
      environmentMode,
      entityTag: input.entityTag,
      runId: input.runId,
      method: hyp.method,
      probeClass: hyp.probeClass,
      pathAndQuery: hyp.pathAndQuery,
      mutates: probeHypothesisMutates(hyp),
      ...(hyp.jsonBody ? { jsonBody: hyp.jsonBody } : {}),
      ...(hyp.formBody ? { formBody: hyp.formBody } : {}),
    })
    if (staging.action === 'skip') {
      report.stagingUntaggedSkipped += 1
      log('staging.untagged_skipped', `${hyp.probeClass} ${hyp.method} ${hyp.endpoint.pathTemplate}: ${staging.reason}`, {
        intent: hyp.intent,
        probeClass: hyp.probeClass,
        endpoint: hyp.endpoint.pathTemplate,
        method: hyp.method,
        reason: staging.reason,
      })
      continue
    }
    if (staging.action === 'tag') {
      report.stagingTaggedMutations += 1
      // Custom capability probes construct their own requests, so carry the run-scoped tag on the
      // hypothesis itself; every synthesized replay step then inherits the same headers.
      if (staging.headers) hyp.headers = staging.headers
    }
    // Layer-2 floor canaries register a durable `pending_oob` subscription before the probe sends
    // the canary URL, so a callback that arrives after the probe's short poll is promoted by the
    // run-level drain instead of being lost.
    const canaryTracker = input.canaryBroker && floorCanaryClass(hyp.probeClass)
      ? trackFloorCanarySubscriptions(input.canaryBroker, { runId: input.runId, assignmentId: input.assignmentId, log })
      : null
    const probeCanaryBroker = canaryTracker?.broker ?? input.canaryBroker
    let probe: DifferentialResult
    try {
      probe = hyp.priceTrust && !input.probe
        ? await probePriceTrust(hyp, input, trackExchange)
        : hyp.raceBurst && !input.probe
          ? await probeRaceDoubleSpend(hyp, input, trackExchange)
          : hyp.intent === 'secret_disclosure' && !hyp.secretScan && !input.probe
            ? await probeSecretExposure(hyp, input, trackExchange)
            : hyp.probeClass === 'ssrf_canary' && hyp.triggerPath && probeCanaryBroker && !input.probe
              ? await probeSecondOrderSsrf(hyp, { ...input, canaryBroker: probeCanaryBroker }, trackExchange)
              : await (input.probe ?? probeDifferential)(
                  { ...buildProbeRequest(hyp, maxProbeRequests, input, staging), onExchange: trackExchange },
                  input.broker, input.grant, probeCanaryBroker, input.signal,
                )
    } catch (error) {
      const message = error instanceof Error ? error.message.slice(0, 200) : String(error).slice(0, 200)
      report.notes.push(`${hyp.probeClass} ${hyp.endpoint.pathTemplate}: ${message}`)
      log('deterministic_engine.probe_error', `${hyp.probeClass} ${hyp.method} ${hyp.endpoint.pathTemplate}: ${message}`, {
        intent: hyp.intent, endpoint: hyp.endpoint.pathTemplate, method: hyp.method,
      })
      if (/outside the current assignment scope|run is paused|circuit is open/i.test(message)) {
        report.stoppedReason = 'aborted'
        break
      }
      continue
    }
    canaryTracker?.finalize(probe)
    const oobAttempts = Array.isArray(probe.details.oobAttempts) ? probe.details.oobAttempts.length : 0
    if (oobAttempts > 0 && probe.verdict !== 'signal') {
      report.notes.push(`${hyp.probeClass} ${hyp.method} ${hyp.endpoint.pathTemplate}: ${oobAttempts} canary attempt(s) injected, durable OOB subscription pending (no callback inside the probe window).`)
    }
    if (hyp.raceBurst) {
      const mode = typeof probe.details.raceMode === 'string' ? probe.details.raceMode : 'unmeasured'
      // Loud, structured transport note: a raced route that fell back to HTTP/1.1 must never look
      // like a capability miss caused by the target; it is a harness/transport condition.
      log(mode === 'h2-single-packet' ? 'deterministic_engine.race_mode' : 'deterministic_engine.race_fallback',
        `${hyp.method} ${hyp.endpoint.pathTemplate}: raceMode=${mode} spread=${String(probe.details.spreadMs ?? 'n/a')}ms acks=${String(probe.details.burstAcks ?? 'n/a')} debit=${String(probe.details.burstDebit ?? 'n/a')}`,
        { intent: hyp.intent, endpoint: hyp.endpoint.pathTemplate, raceMode: mode })
      if (mode === 'fallback') {
        report.notes.push(`race burst on ${hyp.endpoint.pathTemplate} did not use the HTTP/2 barrier (raceMode=fallback)`)
      }
    }
    report.hypothesesRun += 1
    stats.requests += probe.requestsSent
    log('deterministic_engine.probe', `${hyp.probeClass} ${hyp.method} ${hyp.endpoint.pathTemplate}${hyp.param ? ` param=${hyp.param.name}` : ''} -> ${probe.verdict}`, {
      intent: hyp.intent,
      probeClass: hyp.probeClass,
      endpoint: hyp.endpoint.pathTemplate,
      method: hyp.method,
      param: hyp.param?.name ?? null,
      verdict: probe.verdict,
      requests: probe.requestsSent,
      anomalies: probe.anomalies.map(anomaly => String(anomaly.type)).slice(0, 6),
      stoppedReason: probe.stoppedReason,
      summary: probe.summary.slice(0, 200),
    })
    if (probe.verdict !== 'signal') {
      if (!input.probe &&
          shouldScheduleTimingFollowUp({
            probeClass: hyp.probeClass,
            verdict: probe.verdict,
            summary: probe.summary,
            hasParam: Boolean(hyp.param),
            location: hyp.location ?? null,
            paramShape: hyp.param ? (harvests.get(hyp.endpoint.id)?.shapes?.[hyp.param.name] ?? null) : null,
            routePath: hyp.endpoint.pathTemplate,
          }) &&
          hyp.param &&
          timingFollowUps < maxTimingFollowUps &&
          maxRequests - budget.requestsUsed >= timingFollowUpBudgetFloor) {
        const followKey = `sqli_time_diff|${hyp.endpoint.id}|${hyp.param.name}`
        if (!probeQueue.some(item => item.key === followKey)) {
          timingFollowUps += 1
          // Run it immediately: a blind sink must be measured before unrelated probes spend the
          // remaining budget (this is what kept the follow-up from ever running on a tight cell).
          probeQueue.splice(queueIndex + 1, 0, { ...hyp, key: followKey, probeClass: 'sqli_time_diff', intent: 'sqli' })
          log('deterministic_engine.sqli_time_followup',
            `sqli_boolean returned no_signal on ${hyp.method} ${hyp.endpoint.pathTemplate} param=${hyp.param.name}; scheduling one time-based follow-up.`,
            { endpoint: hyp.endpoint.pathTemplate, method: hyp.method, param: hyp.param.name, scheduled: timingFollowUps })
        }
      }
      continue
    }
    report.signals += 1
    stats.signals += 1

    const candidates = planFloorCandidates({
      hypothesis: hyp,
      probe,
      personas: input.personas,
      ...(staging.headers ? { headers: staging.headers } : {}),
    }).slice(0, 3)
    if (candidates.length === 0) {
      log('deterministic_engine.spec_skipped', `${hyp.probeClass} ${hyp.endpoint.pathTemplate}: signal had no typed floor recipe or zero-jq runner shape (${probe.anomalies.map(a => String(a.type)).join(',') || 'no anomaly'})`, {
        intent: hyp.intent,
        endpoint: hyp.endpoint.pathTemplate,
      })
    }
    let confirmedThisHypothesis = false
    const rejections: RejectedSpecEvidence[] = []
    for (const candidate of candidates) {
      if (input.signal.aborted || budget.requestsUsed >= maxRequests) break
      report.specsSubmitted += 1
      stats.specs += 1
      if (candidate.mode === 'recipe') {
        const recipePlan = candidate.plan
        if (recipePlan.skipReason) {
          report.rejectedSpecs += 1; stats.rejected += 1
          rejections.push({ kind: recipePlan.specKind, verdict: 'inconclusive', controlPassed: false, observed: `recipe ${recipePlan.recipeId} not expressible`, reason: recipePlan.skipReason, exchangeIds: [] })
          log('deterministic_engine.recipe_skipped', `${recipePlan.recipeId} ${hyp.endpoint.pathTemplate}: ${recipePlan.skipReason}`, { intent: hyp.intent, endpoint: hyp.endpoint.pathTemplate, recipe: recipePlan.recipeId })
          continue
        }
        let execution: Awaited<ReturnType<typeof runPlannedRecipe>>
        try {
          execution = await runPlannedRecipe({
            plan: recipePlan, hypothesis: hyp, broker: input.broker, grant: input.grant, signal: input.signal,
            ...(input.browser ? { browser: input.browser } : {}), ...(input.canaryBroker ? { canaryBroker: input.canaryBroker } : {}),
            ...(input.storage ? { storage: input.storage } : {}), ...(input.runId ? { runId: input.runId } : {}), ...(input.assignmentId ? { assignmentId: input.assignmentId } : {}),
            recordExchange: trackExchange,
          })
        } catch (error) {
          const message = error instanceof Error ? error.message.slice(0, 200) : String(error).slice(0, 200)
          report.notes.push(`recipe ${recipePlan.recipeId} ${hyp.endpoint.pathTemplate}: ${message}`)
          log('deterministic_engine.recipe_error', `${recipePlan.recipeId} ${hyp.method} ${hyp.endpoint.pathTemplate}: ${message}`, { intent: hyp.intent, endpoint: hyp.endpoint.pathTemplate, recipe: recipePlan.recipeId })
          if (/outside the current assignment scope|run is paused|circuit is open/i.test(message)) { report.stoppedReason = 'aborted'; break }
          continue
        }
        if (!execution.result.confirmed) {
          const failure = execution.failure
          report.rejectedSpecs += 1; stats.rejected += 1
          rejections.push({ kind: recipePlan.specKind, verdict: 'inconclusive', controlPassed: failure?.code !== 'precondition_unsatisfied', observed: `recipe ${execution.result.recipeId}: ${failure?.code ?? 'rejected'}`, reason: failure?.message ?? execution.result.verification.reason, exchangeIds: [...execution.result.exchangeIds] })
          log('deterministic_engine.recipe_rejected', `${execution.result.recipeId} ${hyp.endpoint.pathTemplate} -> ${failure?.code ?? 'rejected'}: ${(failure?.message ?? execution.result.verification.reason).slice(0, 200)}`, { intent: hyp.intent, endpoint: hyp.endpoint.pathTemplate, recipe: execution.result.recipeId, missingRoles: failure?.missingRoles ?? [] })
          continue
        }
        const record = recipeSpecRecord(recipePlan, execution), recordParsed = declarativeReplaySpecSchema.safeParse(record.spec)
        if (!recordParsed.success) {
          report.notes.push(`recipe record ${recipePlan.recipeId} ${hyp.endpoint.pathTemplate}: ${recordParsed.error.issues[0]?.message ?? 'schema mismatch'}`)
          log('deterministic_engine.recipe_record_invalid', `${recipePlan.recipeId} ${hyp.endpoint.pathTemplate}: ${recordParsed.error.issues[0]?.path.join('.') ?? 'schema'} ${recordParsed.error.issues[0]?.message ?? ''}`.slice(0, 300), { intent: hyp.intent, endpoint: hyp.endpoint.pathTemplate, recipe: recipePlan.recipeId })
          continue
        }
        const result = recipeVerificationResult(recipePlan, execution, [...execution.result.exchangeIds])
        let recipePersistedId: string | null = null
        try {
          recipePersistedId = await input.onConfirmed({ hypothesis: hyp, spec: recordParsed.data as unknown as DeclarativeReplaySpec, specRecord: record, vulnClass: recipePlan.vulnClass, endpoint: hyp.endpoint.pathTemplate, result, exchangeIds: [...new Set([...probe.exchangeIds, ...execution.result.exchangeIds])] })
        } catch (error) {
          report.notes.push(`persist recipe ${recipePlan.recipeId} ${hyp.endpoint.pathTemplate}: ${error instanceof Error ? error.message.slice(0, 160) : String(error).slice(0, 160)}`)
          continue
        }
        confirmedThisHypothesis = true
        log('deterministic_engine.recipe_confirmed', `${recipePlan.recipeId} ${hyp.method} ${hyp.endpoint.pathTemplate} -> ${execution.result.verification.rule}`, { intent: hyp.intent, endpoint: hyp.endpoint.pathTemplate, recipe: recipePlan.recipeId, vulnClass: recipePlan.vulnClass, exchanges: execution.result.exchangeIds.length })
        if (!recipePersistedId) continue
        report.confirmed += 1; stats.confirmed += 1
        report.confirmedPairs.push({ endpoint: hyp.endpoint.pathTemplate, vulnClass: recipePlan.vulnClass })
        break
      }
      const parsed = declarativeReplaySpecSchema.safeParse(candidate.specRecord.spec)
      if (!parsed.success) {
        log('deterministic_engine.spec_invalid', `${hyp.probeClass} ${hyp.endpoint.pathTemplate}: ${parsed.error.issues[0]?.path.join('.') ?? 'schema'} ${parsed.error.issues[0]?.message ?? ''}`.slice(0, 300), {
          intent: hyp.intent, endpoint: hyp.endpoint.pathTemplate,
        })
        continue
      }
      // Hard no-fallback assertion: wired pairs run above; non-recipe Cut-3e kinds run zero-jq Tier-1 runners.
      assertNotRecipeWiredLegacyCall(parsed.data)
      const runnerCtx = { broker: input.broker, ...(input.canaryBroker ? { canaryBroker: input.canaryBroker } : {}), backend: input.backend, ...(input.reposDir ? { reposDir: input.reposDir } : {}), grant: input.grant, signal: input.signal, ...(input.storage ? { storage: input.storage } : {}), runId: input.runId, assignmentId: input.assignmentId, onExchange: trackExchange }
      let replay: ReplayVerificationResult | null = null
      try {
        replay = await runTypedFloorSpec(parsed.data, runnerCtx)
        if (!replay && input.verify) replay = await input.verify({ ...runnerCtx, spec: parsed.data, ...(input.browser ? { browser: input.browser } : {}) })
      } catch (error) {
        report.notes.push(`verify ${candidate.specRecord.kind} ${hyp.endpoint.pathTemplate}: ${error instanceof Error ? error.message.slice(0, 160) : String(error).slice(0, 160)}`)
        continue
      }
      if (!replay) {
        report.rejectedSpecs += 1; stats.rejected += 1
        rejections.push({ kind: candidate.specRecord.kind, verdict: 'inconclusive', controlPassed: false, observed: `unplanned_floor_recipe:${candidate.specRecord.kind}/${candidate.specRecord.vulnClass}`, reason: 'No typed Tier-1 floor recipe exists for this candidate; legacy jq fallback is retired.', exchangeIds: [] })
        continue
      }
      if (replay.verdict !== 'confirmed') {
        log('deterministic_engine.spec_rejected', `${candidate.specRecord.kind} ${hyp.endpoint.pathTemplate} -> ${replay.verdict}: ${(replay.outcome.reason ?? replay.outcome.observed).slice(0, 200)}`, { intent: hyp.intent, endpoint: hyp.endpoint.pathTemplate, kind: candidate.specRecord.kind, verdict: replay.verdict, controlPassed: replay.outcome.controlPassed })
        report.rejectedSpecs += 1; stats.rejected += 1
        rejections.push({ kind: candidate.specRecord.kind, verdict: replay.verdict, controlPassed: replay.outcome.controlPassed === true, observed: replay.outcome.observed, reason: replay.outcome.reason ?? null, exchangeIds: replay.exchangeIds })
        continue
      }
      const vulnClass = candidate.specRecord.vulnClass
      const unifiedSpec = { ...parsed.data, assertionsJq: TYPED_RECIPE_ASSERTION } as DeclarativeReplaySpec
      let persistedId: string | null = null
      try {
        persistedId = await input.onConfirmed({ hypothesis: hyp, spec: unifiedSpec, specRecord: { ...candidate.specRecord, spec: { ...candidate.specRecord.spec, assertionsJq: TYPED_RECIPE_ASSERTION } }, vulnClass, endpoint: hyp.endpoint.pathTemplate, result: replay, exchangeIds: [...new Set([...probe.exchangeIds, ...replay.exchangeIds])] })
      } catch (error) {
        report.notes.push(`persist ${candidate.specRecord.kind} ${hyp.endpoint.pathTemplate}: ${error instanceof Error ? error.message.slice(0, 160) : String(error).slice(0, 160)}`)
        continue
      }
      // A null return means the persistence layer recognized a structural duplicate; do not count
      // it as a new confirmation (and stop trying lower-priority specs for this hypothesis).
      confirmedThisHypothesis = true
      if (!persistedId) continue
      report.confirmed += 1
      stats.confirmed += 1
      report.confirmedPairs.push({ endpoint: hyp.endpoint.pathTemplate, vulnClass })
      break
    }
    if (!confirmedThisHypothesis) {
      const evidence = deriveLeadEvidence({ hypothesis: hyp, probe, rejections })
      if (!evidence) {
        report.leadsSuppressed += 1
        log('deterministic_engine.lead_suppressed', `${hyp.probeClass} ${hyp.method} ${hyp.endpoint.pathTemplate}: observation lacks failed-control/near-miss evidence`, {
          intent: hyp.intent,
          probeClass: hyp.probeClass,
          endpoint: hyp.endpoint.pathTemplate,
          method: hyp.method,
          anomalies: probe.anomalies.map(anomaly => String(anomaly.type)).slice(0, 6),
          rejected: rejections.length,
          controlPassed: rejections.map(rejection => rejection.controlPassed),
        })
      } else {
        leadCandidates.push({
          lead: {
            hypothesis: hyp,
            probe,
            summary: probe.summary.slice(0, 240),
            evidence,
          },
          key: leadCandidateKey(hyp),
          score: leadCandidateScore(hyp, evidence),
        })
      }
    }
  }

  // Flush per-class intent-cap drops into `report.cappedOut` in deterministic class order.
  for (const [cls, entry] of [...cappedIntentDropped.entries()].sort(([a], [b]) => a.localeCompare(b))) {
    if (entry.dropped > 0) {
      report.cappedOut.push({
        cap: entry.cap,
        stage: 'intent_cap',
        class: cls,
        kept: entry.kept,
        dropped: entry.dropped,
      })
    }
  }

  // Emit the deduplicated, severity-ranked, capped lead set only after the whole pass: a later
  // hypothesis on the same (origin, route, method, input, class) may carry stronger evidence.
  const emittedLeads = selectEngineLeads(leadCandidates, input.maxLeads ?? defaultEngineLeadCap)
  for (const candidate of emittedLeads) {
    report.leads += 1
    try {
      input.onLead?.(candidate.lead)
    } catch { /* lead emission is best-effort */ }
  }

  if (report.stoppedReason === 'complete' && (Date.now() - started >= hardDeadlineMs)) report.stoppedReason = 'time'
  report.stagingCreatedEntityIds = [...createdEntityIds]
  // v6 staging teardown: hand the run tag back to the target's declared cleanup hook so tagged
  // entities never outlive the floor pass. Best-effort and only when this pass actually wrote.
  if (environmentMode === 'staging_isolated' && stagingTag && report.stagingTaggedMutations > 0) {
    let cleanupEndpoints: readonly StagingCleanupEndpoint[] = input.cleanupEndpoints ?? input.endpoints
    if (!stagingCleanupTarget(cleanupEndpoints, input.runId)) {
      cleanupEndpoints = [...cleanupEndpoints, ...input.endpoints]
    }
    if (!stagingCleanupTarget(cleanupEndpoints, input.runId) && input.storage) {
      try { cleanupEndpoints = [...cleanupEndpoints, ...input.storage.listEndpoints(input.runId)] } catch { /* keep probe slice */ }
    }
    report.stagingCleaned = await cleanupStagedEntities({
      endpoints: cleanupEndpoints,
      runId: input.runId,
      broker: input.broker,
      grant: input.grant,
      signal: input.signal,
      ...(input.assignmentId ? { assignmentId: input.assignmentId } : {}),
      log,
    })
  }
  report.durationMs = Date.now() - started
  return report
}

// ---------------------------------------------------------------------------------------------
// Hide-confirmed helpers (shared with the Execution specialist queue)
// ---------------------------------------------------------------------------------------------

export function endpointClassPairKey(endpoint: string, vulnClass: string): string {
  return `${endpoint}|${vulnClass}`
}

/** Class -> wording that specialist queue entries use. */
export function engineClassKeywords(vulnClass: string): string[] {
  switch (vulnClass) {
    case 'bola': case 'idor': case 'bfla': case 'authz':
      return ['access-control', 'authorization', 'authorisation', 'idor', 'bola', 'bfla', 'tenant', 'object-level', 'privilege escalation']
    case 'sqli': return ['sql', 'injection-input']
    case 'xxe': return ['xxe', 'xml external', 'xml entity']
    case 'ssrf': return ['ssrf', 'server-side request']
    case 'path_traversal': return ['traversal', 'path traversal', 'directory']
    case 'open_redirect': return ['redirect', 'open-redirect']
    case 'xss_reflected': case 'xss_stored': return ['xss', 'cross-site scripting', 'script injection']
    case 'graphql_bola': return ['graphql', 'resolver']
    case 'mass_assignment': return ['mass assignment', 'mass-assignment', 'overpost']
    case 'ssti': return ['ssti', 'template injection', 'template']
    case 'command_injection': return ['command injection', 'os command', 'rce', 'shell']
    case 'workflow_bypass': return ['workflow', 'step skip', 'business logic']
    case 'cache_poisoning': case 'cache_deception': return ['cache']
    case 'csrf': return ['csrf', 'state change']
    default: return [vulnClass]
  }
}

/** Normalise a path template to the static prefix a queue entry would mention. */
export function stableEndpointKey(endpoint: string): string {
  return endpoint.split('?')[0]
    .replace(/\/:[^/]+/g, '')
    .replace(/\/\{[^}]+\}/g, '')
    .toLowerCase()
}

/** True when a specialist step's text already covers a deterministic (endpoint, class) confirmation. */
export function stepCoveredByConfirmedPairs(stepText: string, pairs: Iterable<string>): boolean {
  const text = stepText.toLowerCase()
  for (const pair of pairs) {
    const idx = pair.lastIndexOf('|')
    if (idx <= 0) continue
    const endpoint = pair.slice(0, idx)
    const vulnClass = pair.slice(idx + 1)
    const endpointKey = stableEndpointKey(endpoint)
    if (!endpointKey || endpointKey === '/') continue
    if (!text.includes(endpointKey)) continue
    if (engineClassKeywords(vulnClass).some(keyword => text.includes(keyword))) return true
  }
  return false
}

// ---------------------------------------------------------------------------------------------
// Class-family helpers shared with the agentic scope guard
// ---------------------------------------------------------------------------------------------

export function intentFamily(intent: string): string {
  switch (intent) {
    case 'authz': case 'graphql': return 'authz'
    case 'sqli': return 'sqli'
    case 'xxe': return 'xxe'
    case 'ssrf': return 'ssrf'
    case 'traversal': return 'traversal'
    case 'redirect': return 'redirect'
    case 'xss': case 'stored_xss': return 'xss'
    case 'mass_assignment': return 'mass_assign'
    case 'csrf': return 'csrf'
    case 'cache': return 'cache'
    case 'secret_disclosure': return 'disclosure'
    case 'workflow': return 'logic'
    case 'race': return 'race'
    case 'ssti': return 'ssti'
    case 'command_injection': return 'cmdi'
    case 'webhook': return 'webhook'
    case 'auth_protocol': return 'auth'
    default: return intent
  }
}
