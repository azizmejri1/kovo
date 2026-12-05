import { randomBytes } from 'node:crypto'
import { existsSync, readFileSync, renameSync, unlinkSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { isProviderFailureCode, type PersistedProviderFailureMeta } from './retry-backoff.ts'

/** Structural slice of the workspace store used for per-workspace profile failure metadata. */
export interface ProfileFailureStorage {
  readonly directory: string
  readonly workspace: { readonly id: string }
}

export interface PersistedProfileFailureRecord extends PersistedProviderFailureMeta {
  readonly retryAfterMs?: number | null
  readonly cooldownUntilMs?: number | null
}

const PROFILE_FAILURE_META_FILENAME = '.model-profile-failures.json'
const profileFailureCache = new Map<string, Record<string, PersistedProfileFailureRecord>>()

function profileFailureCacheKey(storage: ProfileFailureStorage): string {
  return `${storage.directory}\0${storage.workspace.id}`
}

function profileFailureMetaPath(storage: ProfileFailureStorage): string {
  return join(storage.directory, PROFILE_FAILURE_META_FILENAME)
}

export function readWorkspaceProfileFailureMap(
  storage: ProfileFailureStorage,
): Record<string, PersistedProfileFailureRecord> {
  const cacheKey = profileFailureCacheKey(storage)
  const filePath = profileFailureMetaPath(storage)
  if (existsSync(filePath)) {
    try {
      const parsed = JSON.parse(readFileSync(filePath, 'utf8')) as Record<
        string,
        Record<string, unknown>
      >
      const wsMap = parsed?.[storage.workspace.id]
      if (wsMap && typeof wsMap === 'object' && !Array.isArray(wsMap)) {
        const clean: Record<string, PersistedProfileFailureRecord> = {}
        for (const [id, raw] of Object.entries(wsMap)) {
          if (!raw || typeof raw !== 'object') continue
          const rec = raw as {
            kind?: unknown
            hard?: unknown
            status?: unknown
            retryAfterMs?: unknown
            cooldownUntilMs?: unknown
            recordedAt?: unknown
          }
          if (!isProviderFailureCode(rec.kind)) continue
          clean[id] = {
            kind: rec.kind,
            hard: Boolean(rec.hard),
            status:
              typeof rec.status === 'number' && Number.isFinite(rec.status) ? rec.status : null,
            retryAfterMs:
              typeof rec.retryAfterMs === 'number' && Number.isFinite(rec.retryAfterMs)
                ? rec.retryAfterMs
                : null,
            cooldownUntilMs:
              typeof rec.cooldownUntilMs === 'number' && Number.isFinite(rec.cooldownUntilMs)
                ? rec.cooldownUntilMs
                : null,
            recordedAt:
              typeof rec.recordedAt === 'number' && Number.isFinite(rec.recordedAt)
                ? rec.recordedAt
                : 0,
          }
        }
        profileFailureCache.set(cacheKey, clean)
        return clean
      }
    } catch {
      return profileFailureCache.get(cacheKey) ?? {}
    }
  }
  return profileFailureCache.get(cacheKey) ?? {}
}

export function persistWorkspaceProfileFailureMeta(
  storage: ProfileFailureStorage,
  profileId: string,
  meta: PersistedProfileFailureRecord | null,
): void {
  const cacheKey = profileFailureCacheKey(storage)
  const current = { ...readWorkspaceProfileFailureMap(storage) }
  if (meta) current[profileId] = meta
  else delete current[profileId]
  profileFailureCache.set(cacheKey, current)
  if (!storage.directory || !existsSync(storage.directory)) return
  const filePath = profileFailureMetaPath(storage)
  let rootDoc: Record<string, Record<string, PersistedProfileFailureRecord>> = {}
  if (existsSync(filePath)) {
    try {
      const existing = JSON.parse(readFileSync(filePath, 'utf8')) as unknown
      if (existing && typeof existing === 'object' && !Array.isArray(existing)) {
        rootDoc = existing as Record<string, Record<string, PersistedProfileFailureRecord>>
      }
    } catch {
      rootDoc = {}
    }
  }
  rootDoc[storage.workspace.id] = current
  const tmpPath = `${filePath}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`
  try {
    writeFileSync(tmpPath, JSON.stringify(rootDoc), { mode: 0o600 })
    renameSync(tmpPath, filePath)
  } catch {
    if (existsSync(tmpPath)) {
      try {
        unlinkSync(tmpPath)
      } catch {
        /* ignore temp cleanup failure */
      }
    }
  }
}
