/**
 * Verify-layer exchange/evidence recording primitives shared by `ExecVerifier` and the `Execution`
 * scheduler: the `ExecServiceModule` host base, active-job/review/tier-3 shapes, brokered-exchange
 * persistence, reported-finding coverage, and finding-row lookup. `orchestration/exec-exchange.ts`
 * re-exports these bindings so the verify layer never imports orchestration.
 */
import { and, eq } from 'drizzle-orm'
import type { AccessPolicySnapshot } from '../../../access-policy.ts'
import type {
  BrokerExchangeResult,
  PublicObservation,
  RequestBroker,
} from '../../boundary/transport/broker.ts'
import type { CanaryBroker } from '../../boundary/transport/canary-broker.ts'
import { categoryToOwaspCoverageCategory } from '../../coverage-category.ts'
import type { EvidenceReview } from '../../evidence-checks.ts'
import type { NamedSecret } from '../../redact.ts'
import { findings } from '../../storage/schema.ts'
import type { ScopedBrowser } from '../../boundary/browser/scoped-browser.ts'
import type { Assignment, Run, Store } from '../../store.ts'
import { recordWireExchange } from '../exchange-recorder.ts'
import type { WorkerBackend } from '../../runtime/sandbox/worker-backend.ts'

export interface ExecCoreServices {
  storage: Store
  broker: RequestBroker
  browser: ScopedBrowser
  canaryBroker: CanaryBroker
  backend: WorkerBackend
}

export class ExecServiceModule<THost extends ExecCoreServices> {
  protected readonly host: THost
  constructor(host: THost) {
    this.host = host
  }
  protected get storage() {
    return this.host.storage
  }
  protected get broker() {
    return this.host.broker
  }
  protected get browser() {
    return this.host.browser
  }
  protected get canaryBroker() {
    return this.host.canaryBroker
  }
  protected get backend() {
    return this.host.backend
  }
}

export type ExecActiveJob = {
  assignment: Assignment
  origins: Set<string>
  controller: AbortController
  /** Set when the provider-stream watchdog aborted this assignment (retry once). */
  stallAbort?: boolean
}

export type ExecCapture = { observation: PublicObservation | null; note: string }
export type ExecReviewInput = {
  artifactId?: string | undefined
  reviews: EvidenceReview[]
  policy?: AccessPolicySnapshot | undefined
}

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
  const saved = recordWireExchange(storage, { run, assignmentId, exchange: ex, secrets })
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
  return storage.db
    .select()
    .from(findings)
    .where(and(eq(findings.runId, runId), eq(findings.id, findingId)))
    .get()
}

/**
 * BH1-12: the finding a verified-patch run may target — exists, is not a superseded duplicate, and
 * is not operator-suppressed (`false_positive` / `accepted_risk`). Throws an actionable error otherwise.
 */
export function findPatchableFindingRow(storage: Store, runId: string, findingId: string) {
  const row = findFindingRow(storage, runId, findingId)
  if (!row) throw new Error('Finding not found.')
  if (row.supersededByFindingId)
    throw new Error('Verified patch generation requires a non-superseded finding.')
  if (row.triageStatus === 'false_positive' || row.triageStatus === 'accepted_risk') {
    throw new Error(
      `Verified patch generation is disabled for findings triaged as ${row.triageStatus}.`,
    )
  }
  return row
}
