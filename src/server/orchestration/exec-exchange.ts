import { and, eq } from 'drizzle-orm'
import type { AccessPolicySnapshot } from '../../access-policy.ts'
import type { Finding, InlineVerifyFeedback } from '../../domain.ts'
import type { DeclarativeReplaySpec } from '../../replay-spec.ts'
import type { BrokerExchangeResult, PublicObservation, RequestBroker } from '../boundary/transport/broker.ts'
import type { CanaryBroker } from '../boundary/transport/canary-broker.ts'
import { categoryToOwaspCoverageCategory } from '../coverage-category.ts'
import { extractSpecDedupeFields, type ExistingFindingRef } from '../core/dedup/dedupe.ts'
import type { EvidenceReview } from '../evidence-checks.ts'
import { recordProfileFailure, recordProfileSuccess } from '../runtime/llm/model-settings.ts'
import type { NamedSecret, SecretMatch } from '../redact.ts'
import { computeArtifactDigest, formatDerivedCapabilityHandle, type CapabilityLedger } from '../capability-ledger.ts'
import { normalizeRouteTemplate } from '../core/url/route-template.ts'
import { findings } from '../storage/schema.ts'
import type { ScopedBrowser } from '../boundary/browser/scoped-browser.ts'
import type { Assignment, Run, Store } from '../store.ts'
import type { WorkerBackend } from '../runtime/sandbox/worker-backend.ts'

export interface ExecCoreServices {
  storage: Store
  broker: RequestBroker
  browser: ScopedBrowser
  canaryBroker: CanaryBroker
  backend: WorkerBackend
}

export class ExecServiceModule<THost extends ExecCoreServices> {
  protected readonly host: THost
  constructor(host: THost) { this.host = host }
  protected get storage() { return this.host.storage }
  protected get broker() { return this.host.broker }
  protected get browser() { return this.host.browser }
  protected get canaryBroker() { return this.host.canaryBroker }
  protected get backend() { return this.host.backend }
}

/** Public (secret-free) persona descriptor; keeps structured `privilege` / `tenantRef` for privilege ranking. */
export interface PublicGrantPersona {
  handle: string
  roleLabel: string
  originAllowlist: string[]
  privilege: string | null
  tenantRef: string | null
  configIndex: number
}

export function publicPersonasFromGrant(
  grant: { personas?: ReadonlyMap<string, { handle: string; roleLabel: string; originAllowlist: string[]; privilege?: string | null; tenantRef?: string | null }> },
): PublicGrantPersona[] {
  return [...grant.personas?.values() ?? []].map((p, configIndex) => ({
    handle: p.handle, roleLabel: p.roleLabel, originAllowlist: p.originAllowlist,
    privilege: p.privilege ?? null, tenantRef: p.tenantRef ?? null, configIndex,
  }))
}

export type ExecActiveJob = {
  assignment: Assignment
  origins: Set<string>
  controller: AbortController
  /** Set when the provider-stream watchdog aborted this assignment (retry once). */
  stallAbort?: boolean
}

export type ExecCapture = { observation: PublicObservation | null; note: string }
export type ExecReviewInput = { artifactId?: string; reviews: EvidenceReview[]; policy?: AccessPolicySnapshot }
export type ExecCoordinatorTask = { controller: AbortController; goalRevision: number; scopeRevision?: number }

export interface ExecTier3ApprovalInput {
  origin: string
  method: string
  pathAndQuery: string
  personaHandle?: string | null
  rationale: string
  requestPreview: string
  bodyPreview?: string | null
  bodyHash?: string | null
  headers?: Record<string, string>
  hasMultipart?: boolean
  isRceProof?: boolean
  isRaceBurst?: boolean
  approvalInstances?: number
  additionalApprovalTargets?: Array<{
    origin: string
    method: string
    pathAndQuery: string
    personaHandle?: string | null
    bodyHash?: string | null
    bodyPreview?: string | null
    headers?: Record<string, string>
    hasMultipart?: boolean
    isRaceBurst?: boolean
    isRceProof?: boolean
    instances?: number
  }>
  secrets: readonly NamedSecret[]
}

export interface RecordBrokerExchangeOptions {
  trackResources?: boolean
  markCoverage?: (run: Run, origin: string, method: string, pathAndQuery: string) => void
  onSaved?: (run: Run, ex: BrokerExchangeResult, exchangeId: string) => void
}

/**
 * Persist a brokered HTTP/WebSocket exchange with consistent redaction, optional resource
 * harvesting, endpoint coverage tracking, and caller-provided post-save hooks.
 */
export function recordBrokerExchange(
  storage: Store,
  run: Run,
  assignmentId: string,
  ex: BrokerExchangeResult,
  secrets: readonly NamedSecret[],
  options: RecordBrokerExchangeOptions = {},
): { id: string } {
  const saved = storage.recordExchange({
    runId: run.id,
    assignmentId,
    scopeRevision: run.scopeRevision,
    origin: ex.origin,
    finalOrigin: ex.finalOrigin,
    redirectOrigins: ex.redirectOrigins,
    method: ex.method,
    pathAndQuery: ex.pathAndQuery,
    personaHandle: ex.personaHandle,
    status: ex.status,
    mediaType: ex.mediaType,
    reqHeaders: ex.reqHeaders,
    respHeaders: ex.respHeaders,
    body: ex.body,
    durationMs: ex.durationMs,
    secretMatches: ex.secretMatches,
    secrets,
  })
  if (options.trackResources) {
    storage.trackExchangeResources({
      runId: run.id,
      scopeRevision: run.scopeRevision,
      exchange: ex,
      source: 'surface_probe',
    })
  }
  options.markCoverage?.(run, ex.origin, ex.method, ex.pathAndQuery)
  options.onSaved?.(run, ex, saved.id)
  return saved
}

/** Build an `onExchange` callback bound to a dynamic run/secrets supplier. */
export function createExchangeRecorder(
  storage: Store,
  resolveRun: () => Run,
  assignmentId: string,
  resolveSecrets: () => readonly NamedSecret[],
  options: RecordBrokerExchangeOptions = {},
): (ex: BrokerExchangeResult) => string {
  return (ex: BrokerExchangeResult) =>
    recordBrokerExchange(storage, resolveRun(), assignmentId, ex, resolveSecrets(), options).id
}

export type ExchangeSecretCapabilityKind = 'signing_material' | 'scoped_token'

/** Signing / HMAC / webhook secret / salt / secret-or-private-or-MAC key tokens in a preserved field/header name or route. */
const SIGNING_SECRET_FIELD_RE = /(?:sign|hmac|webhook|salt|secret|private.?key|mac.?key)/i
const SAFE_SECRET_FIELD_SEG_RE = /^[a-zA-Z0-9_.\-$]{1,64}$/
const GENERIC_SECRET_FIELD_RE = /^(?:body|headers?)?$/i

function parseSecretFieldLocation(fieldPath: string | undefined): { field: string; fieldName?: string; headerName?: string } {
  const raw = (fieldPath ?? '').trim()
  if (!raw || GENERIC_SECRET_FIELD_RE.test(raw)) return { field: raw.toLowerCase().startsWith('header') ? 'headers' : 'body' }
  const hdrMatch = /^headers?\.(.+)$/i.exec(raw)
  if (hdrMatch) {
    const seg = hdrMatch[1]!.trim()
    if (SAFE_SECRET_FIELD_SEG_RE.test(seg)) return { field: `header.${seg.toLowerCase()}`, headerName: seg.toLowerCase() }
    return { field: 'headers' }
  }
  const bodyMatch = /^body\.(.+)$/i.exec(raw)
  const candidate = (bodyMatch ? bodyMatch[1]! : raw).trim()
  const segments = candidate.split('.').filter(Boolean)
  if (segments.length > 0 && candidate.length <= 128 && segments.every(seg => SAFE_SECRET_FIELD_SEG_RE.test(seg))) {
    const cleanField = bodyMatch ? `body.${candidate}` : candidate
    return { field: cleanField, fieldName: segments[segments.length - 1] }
  }
  return { field: 'body' }
}

/**
 * Classify a redacted `SecretMatch` into a capability kind from its metadata only (never the raw value):
 * signing/HMAC/webhook/salt/secret/private-key/mac-key material -> `signing_material`; any other
 * PAT / bearer / API key / token / delegation key -> `scoped_token`. A generic `body` / `headers`
 * field path falls back to the route's own tokens (e.g. a webhook-settings route).
 */
export function classifySecretMatchCapabilityKind(match: Pick<SecretMatch, 'kind' | 'fieldPath'>, route = ''): ExchangeSecretCapabilityKind {
  if (match.kind === 'private_key') return 'signing_material'
  const loc = parseSecretFieldLocation(match.fieldPath)
  const target = loc.headerName ?? loc.fieldName ?? ''
  const context = target ? target : route
  return SIGNING_SECRET_FIELD_RE.test(context) ? 'signing_material' : 'scoped_token'
}

export interface ExchangeSecretPromotionInput {
  runId: string; origin: string; method: string; pathAndQuery: string; status: number
  personaHandle?: string | null; secretMatches?: readonly SecretMatch[] | null; exchangeId?: string
}

/**
 * Promote a 2xx worker exchange's redacted `secretMatches` into quarantined `capability_only`
 * CapabilityLedger nodes (`signing_material` / `scoped_token`) so the World Graph evidence watermark
 * advances and EVIDENCE WAKE re-plans the downstream hop. Stores only redacted metadata (sha256 prefix,
 * sanitized field/header name, kind, origin, route, actor) — never raw secret text — and never emits
 * a finding. Deduplicated on `(runId, kind, sha256Prefix, route, actor)`. Operator-configured
 * `named_secret` echoes and the actor's own `Set-Cookie` session issuance are skipped.
 */
export function promoteExchangeSecretCapabilities(ledger: CapabilityLedger, ex: ExchangeSecretPromotionInput): { promoted: string[]; rejected: number } {
  const promoted: string[] = []
  let rejected = 0
  if (ex.status < 200 || ex.status >= 300 || !ex.secretMatches?.length) return { promoted, rejected }
  const route = normalizeRouteTemplate(ex.pathAndQuery, { preserveCase: false })
  const actor = (ex.personaHandle ?? '').trim() || 'anonymous'
  const method = ex.method.trim().toUpperCase()
  for (const match of ex.secretMatches) {
    if (match.kind === 'named_secret' || /^headers?\.set-cookie\b/i.test((match.fieldPath ?? '').trim())) continue
    const sha256Prefix = match.sha256Prefix.trim().toLowerCase()
    if (!/^[a-f0-9]{6,64}$/.test(sha256Prefix)) continue
    const kind = classifySecretMatchCapabilityKind(match, route)
    const loc = parseSecretFieldLocation(match.fieldPath)
    const dedupKey = [ex.runId, kind, sha256Prefix, route, actor].join('|')
    const digest = computeArtifactDigest(`exchange_secret_match|${dedupKey}`)
    const capId = formatDerivedCapabilityHandle(`xsec_${digest.slice(0, 24)}`, kind)
    if (ledger.getCapability(capId)) continue
    const locationTag = loc.headerName ? `, header=${loc.headerName}` : loc.fieldName ? `, field=${loc.fieldName}` : ''
    try {
      ledger.addCapability({
        capId, kind, promotionStatus: 'capability_only', terminalImpactOracleVerified: false, provenance: 'runtime_discovery',
        tenantScope: 'unscoped_hypothesis', actorPersona: actor, serviceOrigin: ex.origin, surface: 'http', artifactDigest: digest,
        artifactSummary: `Observed ${kind} (${match.kind}${locationTag}) in 2xx ${method} ${route} response (sha256:${sha256Prefix})`,
        metadata: {
          source: 'exchange_secret_match', sha256Prefix, field: loc.field, secretMatchKind: match.kind,
          ...(loc.fieldName ? { fieldName: loc.fieldName } : {}),
          ...(loc.headerName ? { headerName: loc.headerName } : {}),
          origin: ex.origin, endpoint: route, method, actor, ...(ex.exchangeId ? { exchangeId: ex.exchangeId } : {}),
        },
      })
      promoted.push(capId)
    } catch { rejected += 1 }
  }
  return { promoted, rejected }
}

export function buildExistingFindingRefs(
  storage: Store,
  runId: string,
  goalRevision: number,
  options: { chainOnly?: boolean; includeDescriptions?: boolean } = {},
) {
  const rows = storage.db.select().from(findings).where(and(
    eq(findings.runId, runId),
    eq(findings.goalRevision, goalRevision),
    ...(options.chainOnly ? [eq(findings.findingKind, 'multi_step_chain')] : []),
  )).all()
  const specMap = options.chainOnly ? new Map(storage.listReplaySpecs(runId).map(s => [s.id, s])) : null
  const refs: ExistingFindingRef[] = rows.map(row => {
    const existingSpec = row.replaySpecId
      ? (specMap ? specMap.get(row.replaySpecId)?.spec : storage.getReplaySpec(runId, row.replaySpecId)?.spec)
      : undefined
    const existingFields = existingSpec ? extractSpecDedupeFields(existingSpec) : undefined
    return {
      id: row.id,
      origin: row.finding.origin,
      title: row.finding.title,
      status: row.finding.status,
      cwe: row.finding.cwe,
      category: row.finding.category,
      severity: row.finding.severity,
      endpoint: existingFields?.endpoint ?? null,
      authState: existingFields?.authState ?? null,
      specKind: existingFields?.specKind ?? null,
      method: existingFields?.method ?? null,
      param: existingFields?.param ?? null,
      graphqlField: existingFields?.graphqlField ?? null,
      mutated: existingFields?.mutated ?? null,
      ...(options.includeDescriptions
        ? {
            reason: row.finding.reason,
            impact: row.finding.impact,
            remediation: row.finding.remediation,
            sourceOrigins: row.sourceOrigins,
            fingerprintHash: row.fingerprintHash ?? row.finding.fingerprintHash ?? null,
          }
        : { fingerprintHash: row.fingerprintHash ?? null }),
    }
  })
  return { rows, refs }
}

export function retryLimitExceededFeedback(maxAttempts: number, reason: string): InlineVerifyFeedback {
  return {
    verdict: 'inconclusive',
    controlPassed: false,
    assertionSummary: { observed: 'retry_limit_exceeded', expected: `<= ${maxAttempts} verification attempts`, reason },
    stepStatuses: [],
    retriesRemaining: 0,
  }
}

export function recordReportedFindingCoverage(
  storage: Store,
  run: Run,
  assignmentId: string,
  origin: string,
  category: string,
  summary: string,
  linkedFindingId: string,
  permitted: (run: Run, origin: string) => boolean,
  options?: {
    route?: string | null
    branchKey?: string | null
    exchangeIds?: readonly string[]
  },
): void {
  const coverageCategory = categoryToOwaspCoverageCategory(category)
  if (coverageCategory && permitted(run, origin)) {
    storage.upsertCoverageEntry(run, assignmentId, {
      origin,
      category: coverageCategory,
      status: 'reported',
      summary,
      linkedFindingId,
      ...(options?.route ? { route: options.route } : {}),
      ...(options?.branchKey ? { branchKey: options.branchKey } : {}),
      ...(options?.exchangeIds?.length ? { exchangeIds: options.exchangeIds } : {}),
    })
  }
}

export function findFindingRow(storage: Store, runId: string, findingId: string) {
  return storage.db.select().from(findings).where(and(eq(findings.runId, runId), eq(findings.id, findingId))).get()
}

export function llmRunHooks(storage: Store, runId: string) {
  return {
    runId,
    onUsage: (u: { costUsd: number; inputTokens: number; outputTokens: number }) =>
      storage.recordLlmSpend(runId, { usd: u.costUsd, tokens: u.inputTokens + u.outputTokens }),
    onProfileSuccess: (id: string) => recordProfileSuccess(id, storage),
    onProfileFailure: (id: string, err: string | Error, hard: boolean) => recordProfileFailure(id, err, hard, storage),
  }
}

export function buildChainFindingBase(
  spec: DeclarativeReplaySpec,
  findingId: string,
  specRowId: string,
  scopeRevision: number,
  extra: Partial<Finding> & Pick<Finding, 'status' | 'confidence' | 'verification' | 'chainFactIds' | 'exchangeIds' | 'evidenceIds'>,
): Finding {
  return {
    id: findingId,
    origin: spec.origin,
    title: spec.title,
    severity: spec.severity,
    reason: spec.severityRationale,
    remediation: spec.remediation,
    impact: spec.impact,
    recheck: spec.recheckInstructions,
    category: spec.category,
    cwe: spec.cwe,
    findingKind: 'multi_step_chain',
    replaySpecId: specRowId,
    scopeRevision,
    ...extra,
  }
}
