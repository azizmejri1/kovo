/**
 * Persona credential vault facade: project persona CRUD (the only `personas` DB writer here), run-scoped
 * persona resolution, scope admission and the authoritative secret-needle entry point. Pure helpers live in
 * `vault-types.ts`, `vault-bundle.ts`, `vault-credential-files.ts`, `vault-secret-needles.ts` and
 * `vault-browser-session.ts`; every symbol is re-exported here so importers keep using this module.
 */
import { randomUUID } from 'node:crypto'
import { chmodSync, mkdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { and, eq } from 'drizzle-orm'
import type { z } from 'zod'
import type {
  PersonaLoginConfig, PersonaPrivilege, PublicPersona, createPersona, deletePersona, updatePersona,
} from '../../../domain.ts'
import type { NamedSecret } from '../../redact.ts'
import {
  isIpLiteralHost, isMultiTenantPublicSuffix, normalizeHostname, registrableApex,
} from '../../public-suffix.ts'
import { personas, projectAssets } from '../../storage/schema.ts'
import {
  readPersonaExtraHeadersFile, writePersonaExtraHeadersFile,
} from './persona-extra-headers.ts'
import { normalizeScopeOrigin } from '../../core/scope/policy.ts'
import { registerRunDisposer } from '../../run-disposers.ts'
import type { BoundaryStore as Store } from '../../core/ports/boundary-storage.ts'
import {
  type BrowserSessionLoginConfig, type BrowserStorageBundle, isBrowserSessionConfig,
  type LoginCredentialFilePayload, type ResolvedPersona,
} from './vault-types.ts'
import {
  normalizeClerkClientCookie, readLoginCredentialFile, readVerifiedSecretFile,
  readVerifiedSessionFile,
} from './vault-credential-files.ts'
import { bundleSecrets, createSecretNeedleBuilder } from './vault-secret-needles.ts'
import {
  buildSessionFromBrowserBundle, extractBrowserBundleSecrets, normalizeBrowserStorageBundle,
  readBrowserSessionCredentialFile, writePersonaSessionFile,
} from './vault-browser-session.ts'
export type {
  LoginCredentialFilePayload, PlaywrightStorageCookie, PlaywrightStorageOrigin,
  PlaywrightStorageState, BrowserStorageBundle, BrowserSessionLoginConfig, ResolvedPersona,
} from './vault-types.ts'
export { isBrowserSessionConfig } from './vault-types.ts'
export type {
  PersonaCookieRecord, PersonaOriginAttachment, PersonaStorageSnapshot, PersonaCredentialBundle,
  PersonaCredentialFrame, MintedPersonaSession,
} from './vault-bundle.ts'
export {
  isSessionExpired, normalizePersonaBundle, originMatchesAttachment, frameForSessionOrigin,
  storageHydrationScript,
} from './vault-bundle.ts'
export type { PersonaBrowserAttachment } from './vault-credential-files.ts'
export {
  normalizeClerkClientCookie, readLoginCredentialFile, refreshPersonaSecret, refreshPersonaSession,
  buildPersonaHeader, buildPersonaBrowserAttachment,
} from './vault-credential-files.ts'
export { deletePersonaCredentialFiles } from '../../core/ports/storage-upward.ts'
export type { SecretNeedleProvenance, SecretNeedleBuilder } from './vault-secret-needles.ts'
export {
  MIN_PERSONA_SECRET_NEEDLE_LENGTH, MIN_PRIMARY_SECRET_NEEDLE_LENGTH,
  MIN_GENERIC_COOKIE_NEEDLE_LENGTH, isAuthRelevantCookieName, isHighEntropySecretValue,
  isAcceptablePrimarySecretNeedle, isAcceptableSecretNeedle, isScrubbableCookieNeedle,
  createSecretNeedleBuilder, extractScrubbableCookieMapNeedles, bundleSecrets,
} from './vault-secret-needles.ts'
export {
  normalizePlaywrightStorageState, normalizeBrowserStorageBundle, extractBrowserBundleSecrets,
  readBrowserSessionCredentialFile, writeBrowserSessionCredentialFile,
  buildSessionFromBrowserBundle, writePersonaSessionFile,
} from './vault-browser-session.ts'

// Monotonic per-(runId, persona) revocation epochs (only revoked personas get entries; dropped at run cleanup):
// `revokePersona` bumps synchronously (O(1), no I/O), so every holder of an older epoch fails closed.
const personaRevocationEpochs = new Map<string, Map<string, number>>()
registerRunDisposer('custody:persona-revocation-epochs', runId => { personaRevocationEpochs.delete(runId) })
export const personaRevocationEpoch = (runId: string, persona: string): number => personaRevocationEpochs.get(runId)?.get(persona) ?? 0
export function revokePersona(runId: string, persona: string): number {
  const epochs = personaRevocationEpochs.get(runId) ?? personaRevocationEpochs.set(runId, new Map()).get(runId)!
  return epochs.set(persona, (epochs.get(persona) ?? 0) + 1).get(persona)!
}
export const isPersonaRevoked = (runId: string, persona: string, epoch: number): boolean => personaRevocationEpoch(runId, persona) !== epoch

/** Storage-owned projection (`storage/store-facade-personas.ts`) reached via the store session. */
export function listProjectPersonas(storage: Store, projectId: string): PublicPersona[] {
  return storage.session.listProjectPersonas(projectId)
}

export function createProjectPersona(storage: Store, input: z.output<typeof createPersona>, extraHeaders?: Record<string, string>): { id: string; handle: string } {
  return storage.operate(input, () => {
    const project = storage.project(input.projectId)
    const dir = join(storage.directory, 'credentials')
    mkdirSync(dir, { recursive: true, mode: 0o700 })
    chmodSync(dir, 0o700)
    const credentialId = 'persona-' + randomUUID()
    const path = join(dir, credentialId)

    const canaryMarkers = [...input.canaryMarkers]
    let fileBody: string
    let storedLoginConfig: PersonaLoginConfig | null = null
    let initialBrowserBundle: BrowserStorageBundle | null = null

    if (input.authKind === 'login') {
      const isBrowserSession = isBrowserSessionConfig(input.loginConfig as { adapter?: string } | undefined)
      const isClerkClient = input.loginConfig?.adapter === 'clerk_client'
      if (isBrowserSession) {
        const targetOrigin = input.originAllowlist[0]
        initialBrowserBundle = normalizeBrowserStorageBundle(input.secret, targetOrigin)
        const rawCfg = input.loginConfig as unknown as BrowserSessionLoginConfig
        storedLoginConfig = {
          adapter: 'browser_session' as unknown as PersonaLoginConfig['adapter'],
          ...(rawCfg.verifyPath ? { verifyPath: rawCfg.verifyPath } : {}),
          ...(rawCfg.loginUrl ? { loginUrl: rawCfg.loginUrl } : {}),
          ...(rawCfg.refreshIntervalSec ? { refreshIntervalSec: rawCfg.refreshIntervalSec } : {}),
        } as PersonaLoginConfig
        fileBody = JSON.stringify(initialBrowserBundle)
      } else {
        if (!input.loginConfig || (!isClerkClient && !input.loginConfig.email)) {
          throw new Error('Email and login configuration are required for Email + Password personas.')
        }
        const email = input.loginConfig.email?.trim() ?? ''
        let password = input.secret
        if (isClerkClient) {
          const normalized = normalizeClerkClientCookie(input.secret)
          if (!normalized) {
            throw new Error('Paste a valid Clerk __client cookie value (raw token, __client=<value>, or Cookie header containing __client=…).')
          }
          password = normalized
        }
        const { email: _omitEmail, ...restLoginConfig } = input.loginConfig
        storedLoginConfig = {
          ...restLoginConfig,
          ...(email ? { email } : {}),
        }
        if (email && !canaryMarkers.some(m => m.toLowerCase() === email.toLowerCase()) && canaryMarkers.length < 16) {
          canaryMarkers.push(email)
        }
        const payload: LoginCredentialFilePayload = {
          v: 1,
          email,
          password,
        }
        fileBody = JSON.stringify(payload)
      }
    } else {
      fileBody = input.secret.trim()
    }

    writeFileSync(path, fileBody, { mode: 0o600, flag: 'wx' })
    chmodSync(path, 0o600)
    if (input.authKind !== 'login') writePersonaExtraHeadersFile(path, extraHeaders)
    const dedupedAllowlist = [...new Set(input.originAllowlist)]
    if (initialBrowserBundle) {
      try {
        const initialSession = buildSessionFromBrowserBundle(initialBrowserBundle, dedupedAllowlist)
        writePersonaSessionFile(`${path}.session`, initialSession)
      } catch {
        // Initial session projection is best-effort; refreshBrowserSession will populate it on first run.
      }
    }
    const personaId = randomUUID()
    try {
      storage.db.insert(personas).values({
        id: personaId,
        projectId: project.id,
        workspaceId: storage.workspace.id,
        handle: input.handle,
        roleLabel: input.roleLabel,
        tenantRef: input.tenantRef ?? null,
        privilege: input.privilege ?? null,
        originAllowlist: dedupedAllowlist,
        authKind: input.authKind,
        headerName: input.authKind === 'header' ? (input.headerName ?? 'X-Api-Key') : null,
        loginConfig: storedLoginConfig,
        credentialId,
        canaryMarkers,
        createdAt: Date.now(),
      }).run()
    } catch (error) {
      for (const p of [path, `${path}.session`, `${path}.headers`]) { try { unlinkSync(p) } catch { /* ignore */ } }
      throw error
    }
    storage.event(null, 'persona.created', `Registered persona ${input.handle}.`, {
      projectId: project.id,
      personaId,
      handle: input.handle,
      authKind: input.authKind,
      adapter: storedLoginConfig?.adapter ?? null,
      origins: input.originAllowlist,
    })
    return { id: personaId, handle: input.handle }
  })
}

/** Workspace- and project-scoped `personas` row lookup (custody owns every persona row read/write). */
function findProjectPersonaRow(storage: Store, projectId: string, personaId: string): typeof personas.$inferSelect | undefined {
  return storage.db.select().from(personas).where(and(
    eq(personas.id, personaId), eq(personas.projectId, projectId), eq(personas.workspaceId, storage.workspace.id),
  )).get()
}

/** The single persona-row UPDATE path, scoped to the owning project and workspace. */
function updateProjectPersonaRow(
  storage: Store, projectId: string, personaId: string, patch: Partial<typeof personas.$inferInsert>,
): void {
  storage.db.update(personas).set(patch).where(and(
    eq(personas.id, personaId), eq(personas.projectId, projectId), eq(personas.workspaceId, storage.workspace.id),
  )).run()
}

/** Read one persona's stored login config; `undefined` when the persona does not exist in this project. */
export function readProjectPersonaLoginConfig(
  storage: Store, projectId: string, personaId: string,
): { loginConfig: PersonaLoginConfig | null } | undefined {
  const row = findProjectPersonaRow(storage, projectId, personaId)
  return row ? { loginConfig: row.loginConfig } : undefined
}

/** Replace one persona's stored login config (browser-session verify/IdP metadata edits). */
export function writeProjectPersonaLoginConfig(
  storage: Store, projectId: string, personaId: string, loginConfig: PersonaLoginConfig,
): void {
  updateProjectPersonaRow(storage, projectId, personaId, { loginConfig })
}

export function updateProjectPersona(storage: Store, input: z.output<typeof updatePersona>): { id: string; handle: string } {
  return storage.operate(input, () => {
    storage.project(input.projectId)
    const existing = findProjectPersonaRow(storage, input.projectId, input.personaId)
    if (!existing) throw new Error('Persona not found.')

    const dir = join(storage.directory, 'credentials')
    mkdirSync(dir, { recursive: true, mode: 0o700 })
    chmodSync(dir, 0o700)

    const existingIsClerkClient = existing.authKind === 'login' && existing.loginConfig?.adapter === 'clerk_client'
    const nextIsClerkClient = input.authKind === 'login' && input.loginConfig?.adapter === 'clerk_client'
    const existingIsBrowserSession = existing.authKind === 'login' && isBrowserSessionConfig(existing.loginConfig as { adapter?: string } | null)
    const nextIsBrowserSession = input.authKind === 'login' && isBrowserSessionConfig(input.loginConfig as { adapter?: string } | undefined)
    const sameAuthKind =
      existing.authKind === input.authKind &&
      existingIsClerkClient === nextIsClerkClient &&
      existingIsBrowserSession === nextIsBrowserSession

    const rawSecret = input.secret ?? ''
    const hasNewSecret = rawSecret.trim().length > 0
    if (!sameAuthKind && !hasNewSecret) {
      throw new Error(
        nextIsBrowserSession
          ? 'A captured or imported browser session (storageState) is required when switching to Browser Session.'
          : nextIsClerkClient
            ? 'Clerk __client cookie value is required when switching sign-in method.'
            : 'Credential secret is required when switching sign-in method.',
      )
    }

    const canaryMarkers = [...(input.canaryMarkers ?? existing.canaryMarkers)]
    let storedLoginConfig: PersonaLoginConfig | null = null
    let newFileBody: string | null = null
    let nextBrowserBundle: BrowserStorageBundle | null = null

    if (input.authKind === 'login') {
      if (nextIsBrowserSession) {
        const rawCfg = input.loginConfig as unknown as BrowserSessionLoginConfig
        storedLoginConfig = {
          adapter: 'browser_session' as unknown as PersonaLoginConfig['adapter'],
          ...(rawCfg.verifyPath ? { verifyPath: rawCfg.verifyPath } : {}),
          ...(rawCfg.loginUrl ? { loginUrl: rawCfg.loginUrl } : {}),
          ...(rawCfg.refreshIntervalSec ? { refreshIntervalSec: rawCfg.refreshIntervalSec } : {}),
        } as PersonaLoginConfig
        if (hasNewSecret) {
          nextBrowserBundle = normalizeBrowserStorageBundle(rawSecret, input.originAllowlist[0])
          newFileBody = JSON.stringify(nextBrowserBundle)
        }
      } else {
        if (!input.loginConfig || (!nextIsClerkClient && !input.loginConfig.email)) {
          throw new Error('Email and login configuration are required for Email + Password personas.')
        }
        const email = input.loginConfig.email?.trim() ?? ''
        const { email: _omitEmail, ...restLoginConfig } = input.loginConfig
        storedLoginConfig = {
          ...restLoginConfig,
          ...(email ? { email } : {}),
        }
        if (email && !canaryMarkers.some(m => m.toLowerCase() === email.toLowerCase()) && canaryMarkers.length < 16) {
          canaryMarkers.push(email)
        }
        if (hasNewSecret) {
          let password = rawSecret
          if (nextIsClerkClient) {
            const normalized = normalizeClerkClientCookie(rawSecret)
            if (!normalized) {
              throw new Error('Paste a valid Clerk __client cookie value (raw token, __client=<value>, or Cookie header containing __client=…).')
            }
            password = normalized
          }
          const payload: LoginCredentialFilePayload = { v: 1, email, password }
          newFileBody = JSON.stringify(payload)
        } else if (!nextIsClerkClient) {
          // Preserve existing password while keeping stored login email in sync.
          const oldPath = join(dir, existing.credentialId)
          try {
            const parsed = JSON.parse(readFileSync(oldPath, 'utf8')) as Partial<LoginCredentialFilePayload>
            if (parsed && typeof parsed.password === 'string' && parsed.email !== email) {
              const payload: LoginCredentialFilePayload = { v: 1, email, password: parsed.password }
              newFileBody = JSON.stringify(payload)
            }
          } catch {
            throw new Error('Existing credential could not be read; enter a new password.')
          }
        }
      }
    } else if (hasNewSecret) {
      newFileBody = rawSecret.trim()
    }

    const oldBasePath = join(dir, existing.credentialId)
    let nextCredentialId = existing.credentialId
    let rotatedPath: string | null = null

    if (newFileBody !== null) {
      nextCredentialId = 'persona-' + randomUUID()
      rotatedPath = join(dir, nextCredentialId)
      writeFileSync(rotatedPath, newFileBody, { mode: 0o600, flag: 'wx' })
      chmodSync(rotatedPath, 0o600)
    }

    const dedupedAllowlist = [...new Set(input.originAllowlist)]
    try {
      updateProjectPersonaRow(storage, input.projectId, existing.id, {
        roleLabel: input.roleLabel,
        tenantRef: input.tenantRef !== undefined ? (input.tenantRef ?? null) : existing.tenantRef,
        privilege: input.privilege !== undefined ? (input.privilege ?? null) : existing.privilege,
        originAllowlist: dedupedAllowlist,
        authKind: input.authKind,
        headerName: input.authKind === 'header' ? (input.headerName ?? 'X-Api-Key') : null,
        loginConfig: storedLoginConfig,
        credentialId: nextCredentialId,
        canaryMarkers,
      })
    } catch (error) {
      if (rotatedPath) {
        try { unlinkSync(rotatedPath) } catch { /* ignore */ }
      }
      throw error
    }

    if (rotatedPath) {
      try { unlinkSync(oldBasePath) } catch { /* ignore */ }
      try { renameSync(oldBasePath + '.headers', rotatedPath + '.headers') } catch { /* no sidecar */ }
    }
    // Invalidate any cached minted session when credentials or login config are updated.
    try { unlinkSync(oldBasePath + '.session') } catch { /* ignore */ }

    // Seed initial .session immediately when updating a browser_session bundle.
    if (nextBrowserBundle && rotatedPath) {
      try {
        const seeded = buildSessionFromBrowserBundle(nextBrowserBundle, dedupedAllowlist)
        writePersonaSessionFile(`${rotatedPath}.session`, seeded)
      } catch {
        // Best-effort initial projection.
      }
    }

    storage.event(null, 'persona.updated', `Updated persona ${existing.handle}.`, {
      projectId: input.projectId,
      personaId: existing.id,
      handle: existing.handle,
      authKind: input.authKind,
      adapter: storedLoginConfig?.adapter ?? null,
      origins: input.originAllowlist,
      credentialRotated: Boolean(rotatedPath),
    })
    return { id: existing.id, handle: existing.handle }
  })
}

export interface CreateBrowserSessionPersonaInput {
  requestId: string
  projectId: string
  handle: string
  roleLabel: string
  tenantRef?: string | null
  privilege?: PersonaPrivilege | null
  originAllowlist: string[]
  /** Either a raw Playwright storageState object/JSON string or a wrapped BrowserStorageBundle. */
  storageState: unknown
  observedHeaders?: Record<string, string>
  verifyPath?: string
  refreshIntervalSec?: number
  canaryMarkers?: string[]
}

function collectProjectScopeAnchorOrigins(storage: Store, projectId: string): Set<string> {
  const project = storage.project(projectId)
  const anchors = new Set<string>()
  const add = (raw: string | undefined) => {
    if (!raw) return
    const norm = normalizeScopeOrigin(raw)
    if (norm) anchors.add(norm)
  }
  for (const seed of project.seeds ?? []) add(seed)
  for (const origin of project.defaultScope ?? []) add(origin)
  const assets = storage.db
    .select({ origin: projectAssets.origin, thirdParty: projectAssets.thirdParty })
    .from(projectAssets)
    .where(eq(projectAssets.projectId, project.id))
    .all()
  for (const asset of assets) {
    if (!asset.thirdParty) add(asset.origin)
  }
  return anchors
}

function originMatchesScopeAnchors(candidateOrigin: string, anchors: ReadonlySet<string>): boolean {
  const normalized = normalizeScopeOrigin(candidateOrigin)
  if (!normalized) return false
  if (anchors.size === 0) return true
  if (anchors.has(normalized)) return true
  let candidateUrl: URL
  try {
    candidateUrl = new URL(normalized)
  } catch {
    return false
  }
  const candHost = normalizeHostname(candidateUrl.hostname)
  if (!candHost || candHost === 'localhost' || isIpLiteralHost(candHost) || isMultiTenantPublicSuffix(candHost)) {
    return false
  }
  const candApex = registrableApex(candHost)
  if (!candApex) return false
  const candPort = candidateUrl.port || (candidateUrl.protocol === 'https:' ? '443' : '80')
  for (const anchor of anchors) {
    try {
      const anchorUrl = new URL(anchor)
      if (anchorUrl.protocol !== candidateUrl.protocol) continue
      const anchorPort = anchorUrl.port || (anchorUrl.protocol === 'https:' ? '443' : '80')
      if (anchorPort !== candPort) continue
      const anchorHost = normalizeHostname(anchorUrl.hostname)
      if (!anchorHost || anchorHost === 'localhost' || isIpLiteralHost(anchorHost) || isMultiTenantPublicSuffix(anchorHost)) {
        continue
      }
      const anchorApex = registrableApex(anchorHost)
      if (anchorApex && anchorApex === candApex) return true
    } catch {
      continue
    }
  }
  return false
}

/**
 * R4-H-3: Validates that every `browser_session` persona `originAllowlist` entry falls within
 * the project's configured scope (seeds, defaultScope, non-third-party project assets, or
 * first-party same-apex sibling on non-multi-tenant hosts).
 */
export function assertOriginsWithinProjectScope(
  storage: Store,
  projectId: string,
  origins: readonly string[],
): string[] {
  const anchors = collectProjectScopeAnchorOrigins(storage, projectId)
  const validated: string[] = []
  for (const raw of origins) {
    const normalized = normalizeScopeOrigin(raw)
    if (!normalized) {
      throw new Error(`Origin "${raw}" is not a valid HTTP(S) origin.`)
    }
    if (!originMatchesScopeAnchors(normalized, anchors)) {
      throw new Error(`Origin "${normalized}" is outside the project scope.`)
    }
    validated.push(normalized)
  }
  return validated
}

export function createBrowserSessionPersona(
  storage: Store,
  input: CreateBrowserSessionPersonaInput,
): { id: string; handle: string } {
  const scopedAllowlist = assertOriginsWithinProjectScope(storage, input.projectId, input.originAllowlist)
  const targetOrigin = scopedAllowlist[0]
  const normalizedBundle = normalizeBrowserStorageBundle(
    input.storageState,
    targetOrigin,
    input.observedHeaders,
  )
  return createProjectPersona(storage, {
    requestId: input.requestId,
    projectId: input.projectId,
    handle: input.handle,
    roleLabel: input.roleLabel,
    ...(input.tenantRef !== undefined ? { tenantRef: input.tenantRef } : {}),
    ...(input.privilege !== undefined ? { privilege: input.privilege } : {}),
    originAllowlist: scopedAllowlist,
    authKind: 'login',
    loginConfig: {
      adapter: 'browser_session' as unknown as PersonaLoginConfig['adapter'],
      ...(input.verifyPath ? { verifyPath: input.verifyPath } : {}),
      ...(input.refreshIntervalSec ? { refreshIntervalSec: input.refreshIntervalSec } : {}),
    } as PersonaLoginConfig,
    secret: JSON.stringify(normalizedBundle),
    canaryMarkers: input.canaryMarkers ?? [],
  })
}

export interface UpdateBrowserSessionPersonaInput {
  requestId: string
  projectId: string
  personaId: string
  roleLabel: string
  tenantRef?: string | null
  privilege?: PersonaPrivilege | null
  originAllowlist: string[]
  /** Optional replacement Playwright storageState or BrowserStorageBundle; omit to keep existing. */
  storageState?: unknown
  observedHeaders?: Record<string, string>
  verifyPath?: string
  refreshIntervalSec?: number
  canaryMarkers?: string[]
}

export function updateBrowserSessionPersona(
  storage: Store,
  input: UpdateBrowserSessionPersonaInput,
): { id: string; handle: string } {
  const scopedAllowlist = assertOriginsWithinProjectScope(storage, input.projectId, input.originAllowlist)
  const hasReplacement = input.storageState !== undefined && input.storageState !== null && input.storageState !== ''
  const secret = hasReplacement
    ? JSON.stringify(normalizeBrowserStorageBundle(input.storageState, scopedAllowlist[0], input.observedHeaders))
    : undefined
  return updateProjectPersona(storage, {
    requestId: input.requestId,
    projectId: input.projectId,
    personaId: input.personaId,
    roleLabel: input.roleLabel,
    ...(input.tenantRef !== undefined ? { tenantRef: input.tenantRef } : {}),
    ...(input.privilege !== undefined ? { privilege: input.privilege } : {}),
    originAllowlist: scopedAllowlist,
    authKind: 'login',
    loginConfig: {
      adapter: 'browser_session' as unknown as PersonaLoginConfig['adapter'],
      ...(input.verifyPath ? { verifyPath: input.verifyPath } : {}),
      ...(input.refreshIntervalSec ? { refreshIntervalSec: input.refreshIntervalSec } : {}),
    } as PersonaLoginConfig,
    ...(secret !== undefined ? { secret } : {}),
    ...(input.canaryMarkers ? { canaryMarkers: input.canaryMarkers } : {}),
  })
}

export function deleteProjectPersona(storage: Store, input: z.output<typeof deletePersona>): { id: string } {
  return storage.operate(input, () => {
    storage.project(input.projectId)
    const existing = findProjectPersonaRow(storage, input.projectId, input.personaId)
    if (!existing) throw new Error('Persona not found.')
    storage.db.delete(personas).where(eq(personas.id, existing.id)).run()
    const basePath = join(storage.directory, 'credentials', existing.credentialId)
    for (const p of [basePath, basePath + '.session', basePath + '.headers']) { try { unlinkSync(p) } catch { /* ignore */ } }
    storage.event(null, 'persona.deleted', `Removed persona ${existing.handle}.`, { projectId: input.projectId, personaId: existing.id })
    return { id: existing.id }
  })
}

export function resolveRunPersonas(storage: Store, projectId: string, approvedPersonaIds: readonly string[]): Map<string, ResolvedPersona> {
  const allowed = new Set(approvedPersonaIds)
  const map = new Map<string, ResolvedPersona>()
  if (!allowed.size) return map
  const rows = storage.db.select().from(personas)
    .where(and(eq(personas.projectId, projectId), eq(personas.workspaceId, storage.workspace.id)))
    .all().sort((a, b) => approvedPersonaIds.indexOf(a.id) - approvedPersonaIds.indexOf(b.id)) // approved order, never SQLite row order
  for (const row of rows) {
    if (!allowed.has(row.id)) continue
    const path = join(storage.directory, 'credentials', row.credentialId)

    if (row.authKind === 'login') {
      const sessionPath = path + '.session'
      const sessionRead = readVerifiedSessionFile(sessionPath)
      if (isBrowserSessionConfig(row.loginConfig as { adapter?: string } | null)) {
        const { bundle, mtimeMs, ino } = readBrowserSessionCredentialFile(path)
        const history: string[] = [...extractBrowserBundleSecrets(bundle)]
        if (sessionRead) {
          if (sessionRead.session.value && !history.includes(sessionRead.session.value)) {
            history.push(sessionRead.session.value)
          }
          for (const tok of sessionRead.session.scrubTokens ?? []) {
            if (tok && !history.includes(tok)) history.push(tok)
          }
          for (const tok of bundleSecrets(sessionRead.session.bundle)) {
            if (tok && !history.includes(tok)) history.push(tok)
          }
        }
        map.set(row.handle, {
          id: row.id,
          handle: row.handle,
          roleLabel: row.roleLabel,
          tenantRef: row.tenantRef ?? null,
          privilege: row.privilege ?? null,
          originAllowlist: row.originAllowlist,
          authKind: row.authKind,
          headerName: row.headerName,
          loginConfig: row.loginConfig ?? null,
          credentialId: row.credentialId,
          secret: sessionRead?.session.value ?? history[0] ?? 'browser_session',
          canaryMarkers: row.canaryMarkers,
          secretPath: path,
          secretMtimeMs: mtimeMs,
          secretIno: ino,
          secretHistory: history,
          sessionPath,
          sessionMtimeMs: sessionRead?.mtimeMs,
          sessionIno: sessionRead?.ino,
          session: sessionRead?.session ?? null,
        })
        continue
      }

      const allowEmptyEmail = row.loginConfig?.adapter === 'clerk_client'
      const { password, mtimeMs, ino } = readLoginCredentialFile(path, { allowEmptyEmail })
      const history: string[] = [password]
      if (sessionRead) {
        if (sessionRead.session.value && !history.includes(sessionRead.session.value)) {
          history.push(sessionRead.session.value)
        }
        for (const tok of sessionRead.session.scrubTokens ?? []) {
          if (tok && !history.includes(tok)) history.push(tok)
        }
        for (const tok of bundleSecrets(sessionRead.session.bundle)) {
          if (tok && !history.includes(tok)) history.push(tok)
        }
      }
      map.set(row.handle, {
        id: row.id,
        handle: row.handle,
        roleLabel: row.roleLabel,
        tenantRef: row.tenantRef ?? null,
        privilege: row.privilege ?? null,
        originAllowlist: row.originAllowlist,
        authKind: row.authKind,
        headerName: row.headerName,
        loginConfig: row.loginConfig ?? null,
        credentialId: row.credentialId,
        secret: password,
        canaryMarkers: row.canaryMarkers,
        secretPath: path,
        secretMtimeMs: mtimeMs,
        secretIno: ino,
        secretHistory: history,
        sessionPath,
        sessionMtimeMs: sessionRead?.mtimeMs,
        sessionIno: sessionRead?.ino,
        session: sessionRead?.session ?? null,
      })
      continue
    }

    const { secret, mtimeMs, ino } = readVerifiedSecretFile(path)
    const extraHeaders = readPersonaExtraHeadersFile(path)
    map.set(row.handle, {
      id: row.id,
      handle: row.handle,
      roleLabel: row.roleLabel,
      tenantRef: row.tenantRef ?? null,
      privilege: row.privilege ?? null,
      originAllowlist: row.originAllowlist,
      authKind: row.authKind,
      headerName: row.headerName,
      loginConfig: row.loginConfig ?? null,
      credentialId: row.credentialId,
      secret,
      canaryMarkers: row.canaryMarkers,
      secretPath: path,
      secretMtimeMs: mtimeMs,
      secretIno: ino,
      secretHistory: [secret],
      ...(extraHeaders ? { extraHeaders } : {}),
    })
  }
  return map
}

/**
 * Builds provenance-tiered exact-scrub secret needles for a resolved persona map (R4-H-2).
 * Shared authoritative entry point for both `personaSecrets` and WS-3 (`getKernelSecrets`).
 */
export function buildPersonaSecretNeedles(
  resolved: ReadonlyMap<string, ResolvedPersona>,
  options: {
    placeholderFor?: (persona: ResolvedPersona) => string
    refreshFromDisk?: boolean
  } = {},
): NamedSecret[] {
  const builder = createSecretNeedleBuilder()
  for (const persona of resolved.values()) {
    builder.addPersona(persona, {
      ...(options.placeholderFor ? { placeholder: options.placeholderFor(persona) } : {}),
      refreshFromDisk: options.refreshFromDisk,
    })
  }
  return builder.build()
}

export function personaSecrets(resolved: ReadonlyMap<string, ResolvedPersona>): NamedSecret[] {
  return buildPersonaSecretNeedles(resolved)
}
