import { and, eq } from 'drizzle-orm'
import type { AccessPolicySnapshot } from '../../access-policy.ts'
import type { BrokerExchangeResult, PublicObservation, RequestBroker } from '../boundary/transport/broker.ts'
import type { CanaryBroker } from '../boundary/transport/canary-broker.ts'
import { categoryToOwaspCoverageCategory } from '../coverage-category.ts'
import type { EvidenceReview } from '../evidence-checks.ts'
import { recordProfileFailure, recordProfileSuccess } from '../runtime/llm/model-settings.ts'
import type { NamedSecret, SecretMatch } from '../redact.ts'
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

export interface ExchangeSecretPromotionInput {
  runId: string; origin: string; method: string; pathAndQuery: string; status: number
  personaHandle?: string | null; secretMatches?: readonly SecretMatch[] | null; exchangeId?: string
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
