/** RPC handlers for the model-profile failover pool (`src/actions.ts` model server functions). */
import { and, eq } from 'drizzle-orm'
import type { z } from 'zod'
import type { providerSettings } from '../../../domain.ts'
import { failoverPriorities } from '../../../model-pool-presets.ts'
import {
  checkModelConnection,
  deleteModelProfile,
  listModelProfiles,
  publicModelSettings,
  saveModelProfile,
  setModelProfileEnabled,
} from '../../runtime/llm/model-settings.ts'
import * as tables from '../../storage/schema.ts'
import { recordModelConfiguredTelemetry } from '../../orchestration/telemetry/telemetry-hooks.ts'
import type { Store } from '../../store.ts'
import type { ActionContext } from '../action-context.ts'

type ProviderSettingsInput = z.output<typeof providerSettings>

function modelData() {
  return publicModelSettings()
}

function listModels() {
  return listModelProfiles()
}

async function testModel({ execution }: ActionContext, data: ProviderSettingsInput) {
  const result = await checkModelConnection(data)
  if (data.id) execution().wake()
  return result
}

async function saveModel({ store, execution }: ActionContext, data: ProviderSettingsInput) {
  const result = await saveModelProfile(data)
  if (data.enabled) recordModelConfiguredTelemetry(store(), data)
  execution().wake()
  return result
}

function toggleModelProfile({ execution }: ActionContext, data: { profileId: string; enabled: boolean }) {
  const result = setModelProfileEnabled(data.profileId, data.enabled)
  execution().wake()
  return result
}

function removeModelProfile(data: { profileId: string }) {
  return deleteModelProfile(data.profileId)
}

/**
 * Persist an explicit failover order. Priorities are rewritten in steps of 10 and
 * descending (the pool tries the highest priority first): rank 1 (Primary) of N
 * gets N×10, the last fallback gets 10. The order must name every profile in the
 * workspace exactly once, so a stale tab can never silently drop a profile.
 */
/** Query deps are injected so callers (and tests) supply the drizzle table + operators explicitly. */
export interface ModelProfileOrderDeps {
  modelProfiles: typeof tables.modelProfiles
  and: typeof and
  eq: typeof eq
}

export function setModelProfilePrioritiesInStore(order: readonly string[], storage: Store, deps: ModelProfileOrderDeps) {
  const { modelProfiles } = deps
  const rows = storage.db.select({ id: modelProfiles.id }).from(modelProfiles)
    .where(deps.eq(modelProfiles.workspaceId, storage.workspace.id)).all()
  const known = new Set(rows.map(row => row.id))
  if (order.length !== known.size || order.some(profileId => !known.has(profileId))) {
    throw new Error('The model pool changed since this page loaded. Reload settings and try again.')
  }
  const priorities = failoverPriorities(order.length)
  const now = Date.now()
  storage.transaction(() => {
    order.forEach((profileId, index) => {
      storage.db.update(modelProfiles)
        .set({ priority: priorities[index]!, updatedAt: now })
        .where(deps.and(deps.eq(modelProfiles.id, profileId), deps.eq(modelProfiles.workspaceId, storage.workspace.id)))
        .run()
    })
  })
  return { ok: true as const, priorities: order.map((profileId, index) => ({ id: profileId, priority: priorities[index]! })) }
}

function setModelProfilePriorities({ store, execution }: ActionContext, data: { order: string[] }) {
  const result = setModelProfilePrioritiesInStore(data.order, store(), { modelProfiles: tables.modelProfiles, and, eq })
  execution().wake()
  return result
}

/** Handler table backing the server functions; each entry is `(ctx: ActionContext, data)` (or a subset). */
export const modelsRpc = Object.freeze({
  modelData,
  listModels,
  testModel,
  saveModel,
  toggleModelProfile,
  removeModelProfile,
  setModelProfilePriorities,
})
