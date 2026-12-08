/** RPC handlers for the model-profile failover pool (`src/actions.ts` model server functions). */
import { and, eq } from 'drizzle-orm'
import type { z } from 'zod'
import {
  CODE_AUDITOR_CLI_PROVIDERS,
  codeAuditorBackendSettings,
  DEFAULT_CODE_AUDITOR_BACKEND_SETTINGS,
  type CodeAuditorBackendSettings,
  type CodeAuditorBackendState,
  type CodeAuditorBridgeHealth,
  type CodeAuditorCliProvider,
} from '../../../shared/code-auditor-settings.ts'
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
import {
  createCliBridgeClient,
  parseCliBridgeAddr,
  readCliBridgeToken,
  type CliBridgeProviderName,
} from '../../runtime/llm/cli-bridge-client.ts'
import { runtimeConfigEnv } from '../../core/config/index.ts'
import { readStoreSetting, writeStoreSetting } from '../../storage/repos/telemetry-settings.ts'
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

// --- Dual-Role Code Auditor backend (Settings → Code Auditor backend) ---

const CODE_AUDITOR_BACKEND_SETTING = 'code_auditor_backend'

/** The stored backend; an unreadable / stale value surfaces as an error instead of silently becoming the default. */
function readCodeAuditorBackend(storage: Store): CodeAuditorBackendSettings {
  const raw = readStoreSetting(storage, CODE_AUDITOR_BACKEND_SETTING)
  if (raw === null) return DEFAULT_CODE_AUDITOR_BACKEND_SETTINGS
  let parsed: ReturnType<typeof codeAuditorBackendSettings.safeParse> | null = null
  try {
    parsed = codeAuditorBackendSettings.safeParse(JSON.parse(raw))
  } catch {
    parsed = null // corrupt JSON: reported below with the same actionable message as a schema mismatch.
  }
  if (!parsed?.success) throw new Error('The saved Code Auditor backend is invalid. Choose a backend and save again.')
  return parsed.data
}

/** Whether the server env holds a usable bridge token (the token itself never leaves the server). */
function bridgeTokenConfigured(): boolean {
  try {
    return readCliBridgeToken(undefined, runtimeConfigEnv()).length > 0
  } catch {
    return false // `readCliBridgeToken` throws exactly when the token is missing or too short.
  }
}

function codeAuditorBackendState({ store }: Pick<ActionContext, 'store'>): CodeAuditorBackendState {
  return { settings: readCodeAuditorBackend(store()), bridgeTokenConfigured: bridgeTokenConfigured() }
}

function saveCodeAuditorBackend({ store }: ActionContext, data: CodeAuditorBackendSettings): CodeAuditorBackendState {
  if (data.kind === 'profile' && !listModelProfiles(store()).some(profile => profile.id === data.profileId)) {
    throw new Error('That model profile no longer exists. Reload settings and pick another profile.')
  }
  // Loopback-only: throws a fixed, address-free message for anything but a Unix socket or 127.0.0.1:<port>.
  if (data.kind === 'cli_bridge') parseCliBridgeAddr(data.bridgeAddr)
  writeStoreSetting(store(), CODE_AUDITOR_BACKEND_SETTING, JSON.stringify(data))
  return codeAuditorBackendState({ store })
}

const BRIDGE_PROVIDERS: readonly CliBridgeProviderName[] = CODE_AUDITOR_CLI_PROVIDERS
const noProviders = (): Record<CodeAuditorCliProvider, boolean> =>
  Object.fromEntries(BRIDGE_PROVIDERS.map(p => [p, false])) as Record<CodeAuditorCliProvider, boolean>

/** Live `GET /v1/health` against the host bridge: fixed reason codes only (no address, socket path or token). */
async function testCliBridgeHealth(data: { bridgeAddr: string; provider: CodeAuditorCliProvider }): Promise<CodeAuditorBridgeHealth> {
  const unavailable = (reason: CodeAuditorBridgeHealth['reason']): CodeAuditorBridgeHealth =>
    ({ status: 'unavailable', reason, providers: noProviders() })
  try {
    parseCliBridgeAddr(data.bridgeAddr)
  } catch {
    return unavailable('invalid_address')
  }
  if (!bridgeTokenConfigured()) return unavailable('token_missing')
  const health = await createCliBridgeClient({ addr: data.bridgeAddr, env: runtimeConfigEnv() }).health()
  const providers = { ...noProviders(), ...health.providers }
  if (!health.ok) return { status: 'unavailable', reason: 'bridge_unreachable', providers }
  if (!providers[data.provider]) return { status: 'unavailable', reason: 'provider_unavailable', providers }
  return { status: 'ok', reason: 'ok', providers }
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
  codeAuditorBackendState,
  saveCodeAuditorBackend,
  testCliBridgeHealth,
})
