/**
 * Tenant isolation primitives: the typed isolation error, tenant-id normalization, the
 * hash-chained audit-log digest, and the tenant-scoped `DbSession` wrapper.
 */
import { createHash } from 'node:crypto'
import type { PublicPersona } from '../../domain.ts'
import type { RunEventDto } from '../../shared/run-events.ts'
import type { NamedSecret } from '../redact.ts'
import type * as tables from './schema.ts'
import type { DbSession, PendingExchangeWrite, Project, Run } from './store-session-types.ts'

export class TenantIsolationError extends Error {
  readonly code = 'TENANT_ISOLATION_DENIED'
  readonly requestedTenant: string
  readonly resourceTenant: string
  readonly resourceId: string

  constructor(requestedTenant: string, resourceTenant: string, resourceId: string) {
    super(`Tenant "${requestedTenant}" is not authorized to access resource "${resourceId}".`)
    this.name = 'TenantIsolationError'
    this.requestedTenant = requestedTenant
    this.resourceTenant = resourceTenant
    this.resourceId = resourceId
  }
}

export function computeTenantAuditHash(fields: {
  id: string
  tenantId: string
  runId: string | null
  actor: string
  action: string
  resourceKind: string
  resourceId: string | null
  outcome: string
  detailJson: string
  prevHash: string
  createdAt: number
}): string {
  return createHash('sha256')
    .update(
      [
        'kovo.tenant-audit.v1',
        fields.prevHash,
        fields.id,
        fields.tenantId,
        fields.runId ?? '',
        fields.actor,
        fields.action,
        fields.resourceKind,
        fields.resourceId ?? '',
        fields.outcome,
        fields.detailJson,
        String(fields.createdAt),
      ].join('\0'),
      'utf8',
    )
    .digest('hex')
}

export function normalizeTenantId(tenantId: string): string {
  const trimmed = tenantId.trim()
  if (!trimmed || trimmed.length > 128 || /[\r\n\0]/.test(trimmed)) {
    throw new Error('Invalid tenantId: must be a non-empty identifier <= 128 characters.')
  }
  return trimmed
}

/**
 * Tenant-scoped `DbSession` wrapper enforcing strict tenant isolation across every
 * project, run, child-entity, and blob access while delegating transactions, exchange
 * batching, and events to the backing `StoreSession`.
 */
export class TenantScopedSession implements DbSession {
  private readonly inner: DbSession
  readonly tenantId: string

  constructor(inner: DbSession, tenantId: string) {
    this.inner = inner
    this.tenantId = normalizeTenantId(tenantId)
  }

  get db() {
    return this.inner.db
  }
  get client() {
    return this.inner.client
  }
  get workspace() {
    return this.inner.workspace
  }
  get directory() {
    return this.inner.directory
  }
  get ftsMode() {
    return this.inner.ftsMode
  }
  get ftsMaxBodyBytes() {
    return this.inner.ftsMaxBodyBytes
  }
  get maxFullFtsDbBytes() {
    return this.inner.maxFullFtsDbBytes
  }
  get ftsAvailable() {
    return this.inner.ftsAvailable
  }
  get ftsTableExists() {
    return this.inner.ftsTableExists
  }
  get txDepth() {
    return this.inner.txDepth
  }
  get isFlushing() {
    return this.inner.isFlushing
  }
  get dbContext() {
    return this.inner.dbContext
  }

  transaction<T>(fn: () => T, options?: { behavior?: 'deferred' | 'immediate' | 'exclusive' }): T {
    return this.inner.transaction(fn, options)
  }
  afterCommit(fn: () => void): void {
    this.inner.afterCommit(fn)
  }
  operate<Result extends { id: string }>(
    input: { requestId: string },
    apply: () => Result,
  ): Result {
    return this.inner.operate(input, apply)
  }
  ensureHighConcurrencyPragmas(minBusyTimeoutMs?: number) {
    return this.inner.ensureHighConcurrencyPragmas(minBusyTimeoutMs)
  }
  flushNow() {
    return this.inner.flushNow()
  }
  enqueueExchange(item: PendingExchangeWrite) {
    return this.inner.enqueueExchange(item)
  }
  tableExists(table: string) {
    return this.inner.tableExists(table)
  }
  hasCascadeSchema() {
    return this.inner.hasCascadeSchema()
  }
  countRunRows(table: string, runId: string) {
    this.requireRun(runId)
    return this.inner.countRunRows(table, runId)
  }

  effectiveRunTenant(runId: string): string | null {
    return this.inner.effectiveRunTenant(runId)
  }

  requireProject(projectId: string): Project {
    const project = this.inner.requireProject(projectId)
    const owner = project.tenantId || 'default'
    if (owner !== this.tenantId) {
      throw new TenantIsolationError(this.tenantId, owner, projectId)
    }
    return project
  }

  requireRun(runId: string): Run {
    const run = this.inner.requireRun(runId)
    const owner = this.inner.effectiveRunTenant(runId) ?? 'default'
    if (owner !== this.tenantId) {
      throw new TenantIsolationError(this.tenantId, owner, runId)
    }
    return run
  }

  listProjectPersonas(projectId: string): PublicPersona[] {
    this.requireProject(projectId)
    return this.inner.listProjectPersonas(projectId)
  }

  event(runId: string | null, kind: string, message: string, detail?: Record<string, unknown>) {
    return this.inner.event(runId, kind, message, detail)
  }

  message(
    runId: string,
    threadId: string,
    role: typeof tables.messages.$inferSelect.role,
    content: string,
    replyTo?: string,
    evidenceIds?: string[],
    secrets?: readonly NamedSecret[],
  ): string {
    return this.inner.message(runId, threadId, role, content, replyTo, evidenceIds, secrets)
  }

  onRunEvent(runId: string, fn: (event: RunEventDto) => void) {
    this.requireRun(runId)
    return this.inner.onRunEvent(runId, fn)
  }
  onWake(fn: () => void) {
    return this.inner.onWake(fn)
  }
  emitWake() {
    return this.inner.emitWake()
  }

  writeArtifactFile(
    runId: string,
    id: string,
    content: string,
    group?: string,
    durable?: boolean,
  ): void {
    this.requireRun(runId)
    this.inner.writeArtifactFile(runId, id, content, group, durable)
  }

  readArtifactFile(runId: string, id: string, group?: string): string | null {
    this.requireRun(runId)
    return this.inner.readArtifactFile(runId, id, group)
  }

  writeBlob(
    content: string,
    secrets: readonly NamedSecret[] = [],
    runId?: string,
    durable = true,
    tenantId?: string,
  ): { id: string; sha256: string } {
    if (tenantId !== undefined && normalizeTenantId(tenantId) !== this.tenantId) {
      throw new TenantIsolationError(this.tenantId, normalizeTenantId(tenantId), 'blob')
    }
    if (runId) this.requireRun(runId)
    return this.inner.writeBlob(content, secrets, runId, durable, this.tenantId)
  }

  readBlob(blobId: string, runId?: string, tenantId?: string): string {
    if (tenantId !== undefined && normalizeTenantId(tenantId) !== this.tenantId) {
      throw new TenantIsolationError(this.tenantId, normalizeTenantId(tenantId), blobId)
    }
    if (runId) this.requireRun(runId)
    return this.inner.readBlob(blobId, runId, this.tenantId)
  }

  collectRunCleanupFiles(runId: string) {
    this.requireRun(runId)
    return this.inner.collectRunCleanupFiles(runId)
  }
  filterUnreferencedFlatArtifacts(artifactIds: ReadonlySet<string>) {
    return this.inner.filterUnreferencedFlatArtifacts(artifactIds)
  }
  filterUnreferencedTenantBlobs(tenantId: string, artifactIds: ReadonlySet<string>) {
    return this.inner.filterUnreferencedTenantBlobs(tenantId, artifactIds)
  }
  deleteRunRowsInTx(runId: string, cascade?: boolean) {
    this.requireRun(runId)
    return this.inner.deleteRunRowsInTx(runId, cascade)
  }
  cleanupRunFilesOnDisk(
    runId: string,
    sessionIds: readonly string[],
    flatArtifactIds: readonly string[],
    tenantBlobFiles?: readonly string[],
  ) {
    this.inner.cleanupRunFilesOnDisk(runId, sessionIds, flatArtifactIds, tenantBlobFiles)
  }
}
