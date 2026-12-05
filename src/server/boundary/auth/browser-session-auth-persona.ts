/**
 * Browser-session persona persistence (split from `browser-session-auth.ts`): register/update a
 * `browser_session` persona from an operator action (redeeming the single-use capture escrow token) and
 * persist its login metadata (`verifyOrigin`, `verifyPath`, approved `idpOrigins`). Every origin is validated
 * for the project environment and admitted through the project scope before it is stored. The facade keeps
 * the bounded IdP-origin intake and binds it here once at load through {@link bindBrowserSessionPersonaHost}.
 */
import { assetOriginForEnvironment } from '../../../domain.ts'
import type { PersonaLoginConfig, PersonaPrivilege } from '../../../domain.ts'
import type { BoundaryStore as Store } from '../../core/ports/boundary-storage.ts'
import {
  createBrowserSessionPersona,
  readProjectPersonaLoginConfig,
  updateBrowserSessionPersona,
  writeProjectPersonaLoginConfig,
} from '../custody/vault.ts'
import type { BrowserSessionLoginConfig } from '../custody/vault.ts'
import { defaultCustodyVault as custodyVault } from '../custody/spi.ts'
import { getCaptureEscrowStore } from './browser-session-auth-escrow.ts'
import type { CaptureEscrowStore } from './browser-session-auth-escrow.ts'
import { normalizeVerifyPath } from './session-liveness.ts'

/** Facade-owned bounds applied to operator-supplied persona metadata. */
export interface BrowserSessionPersonaHost {
  /** Bounded intake of non-empty operator-approved IdP origin entries. */
  readonly boundIdpOriginEntries: (origins: readonly string[]) => string[]
}

let boundBrowserSessionPersonaHost: BrowserSessionPersonaHost | undefined

/** Bound exactly once by the `browser-session-auth.ts` facade at module load. */
export function bindBrowserSessionPersonaHost(host: BrowserSessionPersonaHost): void {
  boundBrowserSessionPersonaHost = host
}

function browserSessionPersonaHost(): BrowserSessionPersonaHost {
  if (!boundBrowserSessionPersonaHost) {
    throw new Error(
      'Browser session persona host is not bound; import it through boundary/auth/browser-session-auth.ts.',
    )
  }
  return boundBrowserSessionPersonaHost
}

function validateBrowserPersonaOrigins(
  environment: 'public' | 'local-lab',
  origins: readonly string[],
): string[] {
  const validator = assetOriginForEnvironment(environment)
  return origins.map(origin => {
    const parsed = validator.safeParse(origin)
    if (!parsed.success) {
      throw new Error(
        parsed.error.issues[0]?.message ??
          `Origin "${origin}" is not allowed for this ${environment} project.`,
      )
    }
    return parsed.data
  })
}

function readExistingBrowserSessionMeta(
  db: Store,
  projectId: string,
  personaId: string,
): { verifyOrigin?: string; idpOrigins?: string[] } {
  const row = readProjectPersonaLoginConfig(db, projectId, personaId)
  const cfg = row?.loginConfig as BrowserSessionLoginConfig | null | undefined
  if (!cfg || cfg.adapter !== 'browser_session') return {}
  return {
    ...(typeof cfg.verifyOrigin === 'string' && cfg.verifyOrigin.trim()
      ? { verifyOrigin: cfg.verifyOrigin.trim() }
      : {}),
    ...(Array.isArray(cfg.idpOrigins) && cfg.idpOrigins.length > 0
      ? { idpOrigins: [...cfg.idpOrigins] }
      : {}),
  }
}

function persistBrowserSessionLoginMeta(
  db: Store,
  projectId: string,
  personaId: string,
  meta: {
    verifyOrigin?: string | null
    verifyPath?: string | null
    idpOrigins?: readonly string[] | null
  },
): void {
  const { boundIdpOriginEntries } = browserSessionPersonaHost()
  const project = db.project(projectId)
  const row = readProjectPersonaLoginConfig(db, projectId, personaId)
  if (!row) throw new Error('Persona not found.')
  const currentCfg = (row.loginConfig ?? {}) as BrowserSessionLoginConfig
  if (currentCfg.adapter !== 'browser_session') return

  const validator = assetOriginForEnvironment(project.environment)
  const nextCfg: Record<string, unknown> = {
    ...currentCfg,
    adapter: 'browser_session',
  }

  if (meta.verifyOrigin !== undefined) {
    if (meta.verifyOrigin === null || !meta.verifyOrigin.trim()) {
      delete nextCfg.verifyOrigin
    } else {
      const parsed = validator.safeParse(meta.verifyOrigin.trim())
      if (!parsed.success) {
        throw new Error(
          parsed.error.issues[0]?.message ??
            `verifyOrigin "${meta.verifyOrigin}" is not allowed for this ${project.environment} project.`,
        )
      }
      nextCfg.verifyOrigin = parsed.data
    }
  }

  if (meta.verifyPath !== undefined) {
    if (meta.verifyPath === null || !meta.verifyPath.trim()) {
      delete nextCfg.verifyPath
    } else {
      nextCfg.verifyPath = normalizeVerifyPath(meta.verifyPath)
    }
  }

  if (meta.idpOrigins !== undefined) {
    if (meta.idpOrigins === null) {
      delete nextCfg.idpOrigins
    } else {
      const validated = [
        ...new Set(
          validateBrowserPersonaOrigins(
            project.environment,
            boundIdpOriginEntries(
              meta.idpOrigins.filter(o => typeof o === 'string' && o.trim().length > 0),
            ),
          ),
        ),
      ]
      if (validated.length > 0) {
        nextCfg.idpOrigins = validated
      } else {
        delete nextCfg.idpOrigins
      }
    }
  }

  writeProjectPersonaLoginConfig(db, projectId, personaId, nextCfg as unknown as PersonaLoginConfig)
}

export function updateBrowserSessionPersonaMeta(
  db: Store,
  input: {
    projectId: string
    personaId: string
    verifyOrigin?: string | null
    verifyPath?: string | null
    idpOrigins?: readonly string[] | null
  },
): { ok: true } {
  persistBrowserSessionLoginMeta(db, input.projectId, input.personaId, input)
  return { ok: true }
}

export function registerBrowserSessionPersonaFromAction(
  db: Store,
  data: {
    requestId: string
    projectId: string
    handle: string
    roleLabel: string
    tenantRef?: string | null
    privilege?: PersonaPrivilege | null
    originAllowlist: string[]
    captureToken?: string
    storageState?: unknown
    observedHeaders?: Record<string, string>
    verifyOrigin?: string
    verifyPath?: string
    idpOrigins?: string[]
    refreshIntervalSec?: number
    canaryMarkers?: string[]
  },
  escrow: CaptureEscrowStore = getCaptureEscrowStore(),
): { id: string; handle: string } {
  const project = db.project(data.projectId)
  const originAllowlist = custodyVault.assertOriginsWithinProjectScope(
    db,
    data.projectId,
    validateBrowserPersonaOrigins(project.environment, data.originAllowlist),
  )
  const redeemed = data.captureToken
    ? escrow.redeemWithMetadata(data.captureToken, data.projectId)
    : null
  const resolvedStorageState = redeemed ? redeemed.bundle : data.storageState
  if (resolvedStorageState === undefined) {
    throw new Error('Provide either a captured session token or a storageState.json payload.')
  }
  const effectiveVerifyPath = data.verifyPath ?? redeemed?.metadata.verifyPath
  const created = createBrowserSessionPersona(db, {
    requestId: data.requestId,
    projectId: data.projectId,
    handle: data.handle,
    roleLabel: data.roleLabel,
    ...(data.tenantRef !== undefined ? { tenantRef: data.tenantRef } : {}),
    ...(data.privilege !== undefined ? { privilege: data.privilege } : {}),
    originAllowlist,
    storageState: resolvedStorageState,
    observedHeaders: data.observedHeaders,
    verifyPath: effectiveVerifyPath,
    refreshIntervalSec: data.refreshIntervalSec,
    canaryMarkers: data.canaryMarkers,
  })
  const effectiveVerifyOrigin =
    data.verifyOrigin ??
    (redeemed?.metadata.verifyOrigin && originAllowlist.includes(redeemed.metadata.verifyOrigin)
      ? redeemed.metadata.verifyOrigin
      : undefined)
  const effectiveIdpOrigins = data.idpOrigins ?? redeemed?.metadata.capturedIdpOrigins
  if (effectiveVerifyOrigin || (effectiveIdpOrigins && effectiveIdpOrigins.length > 0)) {
    persistBrowserSessionLoginMeta(db, data.projectId, created.id, {
      ...(effectiveVerifyOrigin ? { verifyOrigin: effectiveVerifyOrigin } : {}),
      ...(effectiveIdpOrigins && effectiveIdpOrigins.length > 0
        ? { idpOrigins: effectiveIdpOrigins }
        : {}),
    })
  }
  return created
}

export function updateBrowserSessionPersonaFromAction(
  db: Store,
  data: {
    requestId: string
    projectId: string
    personaId: string
    roleLabel: string
    tenantRef?: string | null
    privilege?: PersonaPrivilege | null
    originAllowlist: string[]
    captureToken?: string
    storageState?: unknown
    observedHeaders?: Record<string, string>
    verifyOrigin?: string | null
    verifyPath?: string
    idpOrigins?: string[] | null
    refreshIntervalSec?: number
    canaryMarkers?: string[]
  },
  escrow: CaptureEscrowStore = getCaptureEscrowStore(),
): { id: string; handle: string } {
  const project = db.project(data.projectId)
  const originAllowlist = custodyVault.assertOriginsWithinProjectScope(
    db,
    data.projectId,
    validateBrowserPersonaOrigins(project.environment, data.originAllowlist),
  )
  const priorMeta = readExistingBrowserSessionMeta(db, data.projectId, data.personaId)
  const redeemed = data.captureToken
    ? escrow.redeemWithMetadata(data.captureToken, data.projectId)
    : null
  const resolvedStorageState = redeemed ? redeemed.bundle : data.storageState
  const effectiveVerifyPath = data.verifyPath ?? redeemed?.metadata.verifyPath
  const updated = updateBrowserSessionPersona(db, {
    requestId: data.requestId,
    projectId: data.projectId,
    personaId: data.personaId,
    roleLabel: data.roleLabel,
    ...(data.tenantRef !== undefined ? { tenantRef: data.tenantRef } : {}),
    ...(data.privilege !== undefined ? { privilege: data.privilege } : {}),
    originAllowlist,
    ...(resolvedStorageState !== undefined ? { storageState: resolvedStorageState } : {}),
    observedHeaders: data.observedHeaders,
    verifyPath: effectiveVerifyPath,
    refreshIntervalSec: data.refreshIntervalSec,
    canaryMarkers: data.canaryMarkers,
  })
  const effectiveVerifyOrigin =
    data.verifyOrigin !== undefined
      ? data.verifyOrigin
      : redeemed?.metadata.verifyOrigin && originAllowlist.includes(redeemed.metadata.verifyOrigin)
        ? redeemed.metadata.verifyOrigin
        : priorMeta.verifyOrigin
  const effectiveIdpOrigins =
    data.idpOrigins !== undefined
      ? data.idpOrigins
      : redeemed
        ? redeemed.metadata.capturedIdpOrigins
        : priorMeta.idpOrigins
  if (effectiveVerifyOrigin !== undefined || effectiveIdpOrigins !== undefined) {
    persistBrowserSessionLoginMeta(db, data.projectId, updated.id, {
      ...(effectiveVerifyOrigin !== undefined ? { verifyOrigin: effectiveVerifyOrigin } : {}),
      ...(effectiveIdpOrigins !== undefined ? { idpOrigins: effectiveIdpOrigins } : {}),
    })
  }
  return updated
}
