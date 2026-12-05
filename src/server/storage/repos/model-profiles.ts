/**
 * Workspace model-profile rows, exposed on the `Store` facade as `store.modelProfileRows`.
 * `runtime/llm/model-settings.ts` owns the profile policy (credentials, pins, health) and reaches
 * the `model_profiles` table only through this repository.
 */
import { and, desc, eq } from 'drizzle-orm'
import { modelProfiles } from '../schema.ts'
import type { StoreDb } from '../store-session-types.ts'

export type ModelProfileRow = typeof modelProfiles.$inferSelect
type ModelProfileValues = Omit<typeof modelProfiles.$inferInsert, 'id' | 'workspaceId'>
type ModelProfileHealth = Pick<ModelProfileRow, 'healthState' | 'cooldownUntil'> &
  Partial<Pick<ModelProfileRow, 'lastError'>>

export class ModelProfilesRepository {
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

  /** Workspace profiles by descending priority, then most recently updated. */
  list(options: { enabledOnly?: boolean } = {}): ModelProfileRow[] {
    const inWorkspace = eq(modelProfiles.workspaceId, this.workspaceId)
    return this.db
      .select()
      .from(modelProfiles)
      .where(options.enabledOnly ? and(inWorkspace, eq(modelProfiles.enabled, true)) : inWorkspace)
      .orderBy(desc(modelProfiles.priority), desc(modelProfiles.updatedAt))
      .all()
  }

  /** `(id, name)` for every workspace profile. */
  listNames(): Array<{ id: string; name: string }> {
    return this.db
      .select({ id: modelProfiles.id, name: modelProfiles.name })
      .from(modelProfiles)
      .where(eq(modelProfiles.workspaceId, this.workspaceId))
      .all()
  }

  find(profileId: string): ModelProfileRow | undefined {
    return this.db
      .select()
      .from(modelProfiles)
      .where(and(eq(modelProfiles.id, profileId), eq(modelProfiles.workspaceId, this.workspaceId)))
      .get()
  }

  /** Workspace-scoped health transition (cooldown open/half-open/closed). */
  setHealth(profileId: string, health: ModelProfileHealth): void {
    this.db
      .update(modelProfiles)
      .set(health)
      .where(and(eq(modelProfiles.id, profileId), eq(modelProfiles.workspaceId, this.workspaceId)))
      .run()
  }

  insert(profileId: string, values: ModelProfileValues): void {
    this.db
      .insert(modelProfiles)
      .values({ ...values, id: profileId, workspaceId: this.workspaceId })
      .run()
  }

  /** Update a row already resolved through {@link find}. */
  update(profileId: string, values: Partial<ModelProfileValues>): void {
    this.db.update(modelProfiles).set(values).where(eq(modelProfiles.id, profileId)).run()
  }

  /** Delete a row already resolved through {@link find}. */
  delete(profileId: string): void {
    this.db.delete(modelProfiles).where(eq(modelProfiles.id, profileId)).run()
  }
}
