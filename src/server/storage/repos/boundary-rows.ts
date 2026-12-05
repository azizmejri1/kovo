/**
 * Boundary-layer row access (`core/ports/storage-boundary-ports.ts` `BoundaryRowsPort`), exposed on
 * the `Store` facade as `store.boundaryRows`. Persona custody (`boundary/custody/vault.ts`), persona
 * auth scope resolution (`boundary/auth/persona-auth.ts`) and the canary broker
 * (`boundary/transport/canary-broker.ts`) read and write these tables only through this repository.
 */
import { and, desc, eq, inArray, notInArray } from 'drizzle-orm'
import type {
  BoundaryRowsPort,
  CanaryRow,
  PersonaRow,
  PersonaRowInsert,
  RunWriteExchangeColumns,
} from '../../core/ports/storage-boundary-ports.ts'
import { brokerExchanges, canaries, personas, projectAssets, runs } from '../schema.ts'
import type { StoreDb } from '../store-session-types.ts'

const TERMINAL_RUN_STATUSES = ['complete', 'stopped', 'failed'] as const
const SAFE_METHODS = ['GET', 'HEAD', 'OPTIONS', 'TRACE', 'get', 'head', 'options', 'trace']

export class BoundaryRowsRepository implements BoundaryRowsPort {
  /** The owning facade; `db` is read per query so a replaced `store.db` handle is always honoured. */
  private readonly source: { readonly db: StoreDb }
  private readonly workspaceId: string

  constructor(source: { readonly db: StoreDb }, workspaceId: string) {
    this.source = source
    this.workspaceId = workspaceId
  }

  private get db(): StoreDb {
    return this.source.db
  }

  private projectPersona(projectId: string, personaId: string) {
    return and(
      eq(personas.id, personaId),
      eq(personas.projectId, projectId),
      eq(personas.workspaceId, this.workspaceId),
    )
  }

  insertPersona(values: PersonaRowInsert): void {
    this.db
      .insert(personas)
      .values({ ...values, workspaceId: this.workspaceId })
      .run()
  }

  findProjectPersona(projectId: string, personaId: string): PersonaRow | undefined {
    return this.db.select().from(personas).where(this.projectPersona(projectId, personaId)).get()
  }

  updateProjectPersona(
    projectId: string,
    personaId: string,
    patch: Partial<PersonaRowInsert>,
  ): void {
    this.db.update(personas).set(patch).where(this.projectPersona(projectId, personaId)).run()
  }

  deletePersona(personaId: string): void {
    this.db.delete(personas).where(eq(personas.id, personaId)).run()
  }

  listProjectPersonaRows(projectId: string): PersonaRow[] {
    return this.db
      .select()
      .from(personas)
      .where(and(eq(personas.projectId, projectId), eq(personas.workspaceId, this.workspaceId)))
      .all()
  }

  projectAssetOrigins(projectId: string): Array<{ origin: string; thirdParty: boolean }> {
    return this.db
      .select({ origin: projectAssets.origin, thirdParty: projectAssets.thirdParty })
      .from(projectAssets)
      .where(eq(projectAssets.projectId, projectId))
      .all()
  }

  projectRunId(projectId: string, runId: string): string | null {
    const match = this.db
      .select({ id: runs.id })
      .from(runs)
      .where(
        and(
          eq(runs.id, runId),
          eq(runs.projectId, projectId),
          eq(runs.workspaceId, this.workspaceId),
        ),
      )
      .limit(1)
      .get()
    return match?.id ?? null
  }

  nonTerminalProjectRunIds(projectId: string): string[] {
    return this.db
      .select({ id: runs.id })
      .from(runs)
      .where(
        and(
          eq(runs.projectId, projectId),
          eq(runs.workspaceId, this.workspaceId),
          notInArray(runs.status, [...TERMINAL_RUN_STATUSES]),
        ),
      )
      .orderBy(desc(runs.createdAt))
      .all()
      .map(row => row.id)
  }

  runWriteExchanges(runIds: readonly string[]): RunWriteExchangeColumns[] {
    if (runIds.length === 0) return []
    return this.db
      .select({
        origin: brokerExchanges.origin,
        method: brokerExchanges.method,
        pathAndQuery: brokerExchanges.pathAndQuery,
        status: brokerExchanges.status,
        mediaType: brokerExchanges.mediaType,
        reqHeaders: brokerExchanges.reqHeaders,
      })
      .from(brokerExchanges)
      .where(
        and(
          inArray(brokerExchanges.runId, [...runIds]),
          notInArray(brokerExchanges.method, SAFE_METHODS),
        ),
      )
      .all()
  }

  insertCanary(
    values: Pick<CanaryRow, 'id' | 'runId' | 'assignmentId' | 'token' | 'purpose' | 'createdAt'>,
  ): void {
    this.db
      .insert(canaries)
      .values({ ...values, triggered: false })
      .run()
  }

  findCanary(token: string, runId?: string): CanaryRow | undefined {
    const where = runId
      ? and(eq(canaries.runId, runId), eq(canaries.token, token))
      : eq(canaries.token, token)
    return this.db.select().from(canaries).where(where).get()
  }

  markCanaryTriggered(
    canaryId: string,
    triggerDetail: Record<string, unknown>,
    triggeredAt: number,
  ): void {
    this.db
      .update(canaries)
      .set({ triggered: true, triggerDetail, triggeredAt })
      .where(eq(canaries.id, canaryId))
      .run()
  }
}
