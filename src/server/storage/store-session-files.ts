/**
 * On-disk artifact layout: run-sharded artifact files, tenant-partitioned content-addressed
 * blobs, bounded footprint accounting, and post-commit run file cleanup.
 */
import { createHash } from 'node:crypto'
import {
  existsSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  rmSync,
  rmdirSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join } from 'node:path'
import { mintScopedArtifactPath } from '../core/fs/scoped-path.ts'
import { parseArtifactId, parseRunId } from '../core/ids/custody-ids.ts'
import { normalizeTenantId } from './store-session-tenant.ts'

/** Best-effort file size (0 when absent). */
export function safeFileSize(path: string): number {
  try {
    const info = lstatSync(path)
    return info.isFile() ? info.size : 0
  } catch {
    return 0
  }
}

/** Cap a string at `maxBytes` of UTF-8 without splitting a code point mid-sequence. */
export function capUtf8Bytes(text: string, maxBytes: number): string {
  if (text.length === 0) return text
  if (Buffer.byteLength(text, 'utf8') <= maxBytes) return text
  return Buffer.from(text, 'utf8').subarray(0, Math.max(0, maxBytes)).toString('utf8')
}

/** Safe single filesystem segment for a tenant's partitioned blob namespace. */
export function tenantBlobSegment(tenantId: string): string {
  const normalized = normalizeTenantId(tenantId)
  if (/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(normalized) && !normalized.includes('..')) {
    return normalized
  }
  return `t_${createHash('sha256').update(normalized, 'utf8').digest('hex').slice(0, 32)}`
}

/** Partitioned content-addressed blob path: `artifacts/<tenantId>/blobs/<bucket>/<blobId>.txt`. */
export function tenantBlobFile(directory: string, tenantId: string, blobId: string): string {
  return join(
    directory,
    'artifacts',
    tenantBlobSegment(tenantId),
    'blobs',
    artifactBucket(blobId),
    blobId + '.txt',
  )
}

/** True when a single path segment contains no traversal or separator characters. */
export function isSafePathSegment(segment: string): boolean {
  return Boolean(segment) && !segment.includes('..') && !/[\\/\0]/.test(segment)
}

/** Deterministic 2-hex shard for artifact paths: `artifacts/<runId>/<bucket>/<id>.txt`. */
export function artifactBucket(id: string): string {
  return createHash('sha256').update(id).digest('hex').slice(0, 2)
}

export function artifactShardFile(
  directory: string,
  runId: string,
  id: string,
  group?: string,
): string {
  const parts = [directory, 'artifacts', runId]
  if (group) parts.push(group)
  parts.push(artifactBucket(id), id + '.txt')
  return join(...parts)
}

export function writeArtifactFileOnDisk(
  directory: string,
  runId: string,
  id: string,
  content: string,
  group?: string,
  durable = true,
): void {
  const runRef = parseRunId(runId)
  const idRef = parseArtifactId(id)
  if (runRef === null || idRef === null || (group ? parseArtifactId(group) === null : false)) {
    throw new Error('Refusing artifact write: run, artifact, or group id is not a custody token.')
  }
  // Every artifact-store write is jailed under `artifacts/` (no symlink component, no traversal) before mkdir.
  const artifactsRoot = join(directory, 'artifacts')
  mkdirSync(artifactsRoot, { recursive: true, mode: 0o700 })
  const parts = group
    ? [runRef, group, artifactBucket(idRef), `${idRef}.txt`]
    : [runRef, artifactBucket(idRef), `${idRef}.txt`]
  const file = mintScopedArtifactPath(artifactsRoot, parts.join('/'))
  if (file === null)
    throw new Error('Refusing artifact write: target escapes the artifact store root.')
  mkdirSync(dirname(file), { recursive: true, mode: 0o700 })
  try {
    writeFileSync(file, content, { flag: 'wx', mode: 0o600, flush: durable })
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error
  }
}

/** Read a sharded artifact, falling back to the legacy flat `artifacts/<id>.txt` layout. */
export function readArtifactFileOnDisk(
  directory: string,
  runId: string,
  id: string,
  group?: string,
): string | null {
  const flat = join(directory, 'artifacts', id + '.txt')
  if (existsSync(flat)) return readFileSync(flat, 'utf8')
  const direct = artifactShardFile(directory, runId, id, group)
  if (existsSync(direct)) return readFileSync(direct, 'utf8')
  const runDir = join(directory, 'artifacts', runId)
  const buckets = [artifactBucket(id)]
  try {
    for (const entry of readdirSync(runDir, { withFileTypes: true })) {
      if (entry.isDirectory() && entry.name !== buckets[0]) buckets.push(entry.name)
    }
  } catch {
    /* no sharded artifacts yet */
  }
  for (const bucket of buckets) {
    for (const prefix of group ? [group] : []) {
      const candidate = join(runDir, prefix, bucket, id + '.txt')
      if (existsSync(candidate)) return readFileSync(candidate, 'utf8')
    }
    const candidate = join(runDir, bucket, id + '.txt')
    if (existsSync(candidate)) return readFileSync(candidate, 'utf8')
  }
  return null
}

/** Bounded recursive size of `artifacts/`, split into all files vs content-addressed blobs. */
export function boundedArtifactSize(root: string): { total: number; blobs: number } {
  const maxEntries = 50_000
  let total = 0
  let blobs = 0
  let seen = 0
  const stack: Array<{ path: string; relative: string }> = [{ path: root, relative: '' }]
  while (stack.length > 0 && seen < maxEntries) {
    const current = stack.pop()!
    let entries
    try {
      entries = readdirSync(current.path, { withFileTypes: true })
    } catch {
      continue
    }
    for (const entry of entries) {
      seen += 1
      if (seen >= maxEntries) break
      const full = join(current.path, entry.name)
      const relative = current.relative ? `${current.relative}/${entry.name}` : entry.name
      try {
        const info = lstatSync(full)
        if (info.isSymbolicLink()) continue
        if (info.isDirectory()) {
          stack.push({ path: full, relative })
        } else if (info.isFile()) {
          total += info.size
          if (relative.includes('/blobs/') || entry.name.startsWith('blob-')) blobs += info.size
        }
      } catch {
        // Best-effort accounting.
      }
    }
  }
  return { total, blobs }
}

export function cleanupRunFilesOnDisk(
  directory: string,
  runId: string,
  sessionIds: readonly string[],
  flatArtifactIds: readonly string[],
  tenantBlobFiles: readonly string[] = [],
): void {
  if (isSafePathSegment(runId)) {
    for (const dir of [
      join(directory, 'artifacts', runId),
      join(directory, 'runs', runId),
      join(directory, 'agent-sessions', runId),
    ]) {
      try {
        rmSync(dir, { recursive: true, force: true })
      } catch {
        /* ignore */
      }
    }
    const safeVaultRunId = /^[A-Za-z0-9._-]{1,128}$/.test(runId)
      ? runId
      : runId.replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 128) || 'run'
    for (const vaultFile of new Set([`${runId}.json`, `${safeVaultRunId}.json`])) {
      if (!isSafePathSegment(vaultFile)) continue
      try {
        unlinkSync(join(directory, 'capability-vaults', vaultFile))
      } catch {
        /* ignore */
      }
    }
  }
  for (const sessionId of sessionIds) {
    if (!isSafePathSegment(sessionId)) continue
    const base = join(directory, 'agent-sessions', `${sessionId}.sqlite`)
    for (const file of [base, `${base}-wal`, `${base}-shm`]) {
      try {
        unlinkSync(file)
      } catch {
        /* ignore */
      }
    }
  }
  for (const artifactId of flatArtifactIds) {
    if (!isSafePathSegment(artifactId)) continue
    try {
      unlinkSync(join(directory, 'artifacts', `${artifactId}.txt`))
    } catch {
      /* ignore */
    }
  }
  for (const blobPath of tenantBlobFiles) {
    try {
      unlinkSync(blobPath)
      try {
        rmdirSync(dirname(blobPath))
      } catch {
        /* non-empty */
      }
    } catch {
      /* missing or already removed */
    }
  }
}
