/**
 * Durable crash-recovery state record files for lab runs (path derivation, atomic owner-only
 * writes, idempotent removal). Re-exported unchanged from `container-supervisor.ts`.
 */
import { createHash, randomUUID } from 'node:crypto'
import {
  chmodSync,
  closeSync,
  constants as fsConstants,
  fstatSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs'
import type { Stats } from 'node:fs'
import { basename, join } from 'node:path'
import { validateLabRunId } from '../../lab-proxy.ts'
import type { LabRunRecord } from './container-supervisor-contract.ts'

function labRunRecordFileName(runId: string): string {
  const slug = runId.replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 96)
  const digest = createHash('sha256').update(runId).digest('hex').slice(0, 8)
  return `${slug}-${digest}.json`
}

export function labRunRecordPath(stateDir: string, runId: string): string {
  validateLabRunId(runId)
  return join(stateDir, labRunRecordFileName(runId))
}

export function writeLabRunRecord(stateDir: string, record: LabRunRecord): void {
  validateLabRunId(record.runId)
  mkdirSync(stateDir, { recursive: true, mode: 0o700 })
  chmodSync(stateDir, 0o700)
  const target = labRunRecordPath(stateDir, record.runId)
  const tmpPath = join(stateDir, `.${basename(target)}.${randomUUID()}.tmp`)
  writeFileSync(
    tmpPath,
    `${JSON.stringify({ ...record, version: 1, updatedAt: Date.now() }, null, 2)}\n`,
    {
      encoding: 'utf8',
      mode: 0o600,
    },
  )
  try {
    renameSync(tmpPath, target)
  } catch (err) {
    try {
      unlinkSync(tmpPath)
    } catch {
      /* ignore */
    }
    throw err
  }
}

export function removeLabRunRecord(stateDir: string, runId: string): void {
  try {
    unlinkSync(labRunRecordPath(stateDir, runId))
  } catch {
    // Idempotent: no record is a success.
  }
}

// kovo-cap: physical:LAB_STATE_RECORD_OOM_GUARD — max bytes read from one crash-recovery record.
const MAX_LAB_RUN_RECORD_BYTES = 256 * 1024

export type LabStateTrustReason =
  | 'missing'
  | 'symlink'
  | 'not_directory'
  | 'not_regular_file'
  | 'foreign_owner'
  | 'world_writable'
  | 'too_large'
  | 'unreadable'

/**
 * Fail-closed trust check for lab state paths: owned by the current UID (when `process.getuid`
 * exists) and never world-writable. A record planted by another local user must not steer
 * `recoverAll()` into reaping or `rm -rf`-ing arbitrary containers/dirs.
 */
export function labStatePathTrustReason(
  st: Stats,
  expect: 'directory' | 'file',
): LabStateTrustReason | null {
  if (st.isSymbolicLink()) return 'symlink'
  if (expect === 'directory' && !st.isDirectory()) return 'not_directory'
  if (expect === 'file' && !st.isFile()) return 'not_regular_file'
  const uid = typeof process.getuid === 'function' ? process.getuid() : null
  if (uid !== null && st.uid !== uid) return 'foreign_owner'
  if ((st.mode & 0o002) !== 0) return 'world_writable'
  return null
}

/** Read one record file via `O_NOFOLLOW` + `fstat`, refusing untrusted or oversize files. */
export function readTrustedLabRunRecordText(
  path: string,
): { ok: true; text: string } | { ok: false; reason: LabStateTrustReason } {
  let fd: number | undefined
  try {
    fd = openSync(path, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW | fsConstants.O_NONBLOCK)
    const st = fstatSync(fd)
    const reason = labStatePathTrustReason(st, 'file')
    if (reason) return { ok: false, reason }
    if (st.size > MAX_LAB_RUN_RECORD_BYTES) return { ok: false, reason: 'too_large' }
    const buf = Buffer.alloc(st.size)
    let read = 0
    while (read < buf.length) {
      const n = readSync(fd, buf, read, buf.length - read, read)
      if (n <= 0) break
      read += n
    }
    return { ok: true, text: buf.subarray(0, read).toString('utf8') }
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code
    if (code === 'ENOENT') return { ok: false, reason: 'missing' }
    if (code === 'ELOOP') return { ok: false, reason: 'symlink' }
    return { ok: false, reason: 'unreadable' }
  } finally {
    if (fd !== undefined) closeSync(fd)
  }
}

export interface TrustedLabRunRecordScan {
  /** Trusted record bodies (`*.json` only), in directory order. */
  records: Array<{ entry: string; text: string }>
  /** Refused paths with a structured reason (directory-level refusal uses `entry: '.'`). */
  refused: Array<{ entry: string; reason: LabStateTrustReason }>
}

/**
 * List crash-recovery records from `stateDir`, refusing the whole directory when it is a symlink,
 * foreign-owned, or world-writable, and refusing any individual untrusted record fail-closed.
 */
export function scanTrustedLabRunRecords(stateDir: string): TrustedLabRunRecordScan {
  const out: TrustedLabRunRecordScan = { records: [], refused: [] }
  let dirStat: Stats
  try {
    dirStat = lstatSync(stateDir)
  } catch {
    return out
  }
  const dirReason = labStatePathTrustReason(dirStat, 'directory')
  if (dirReason) {
    out.refused.push({ entry: '.', reason: dirReason })
    return out
  }
  let entries: string[]
  try {
    entries = readdirSync(stateDir)
  } catch {
    out.refused.push({ entry: '.', reason: 'unreadable' })
    return out
  }
  for (const entry of entries) {
    if (!entry.endsWith('.json')) continue
    const result = readTrustedLabRunRecordText(join(stateDir, entry))
    if (result.ok) out.records.push({ entry, text: result.text })
    else if (result.reason !== 'missing') out.refused.push({ entry, reason: result.reason })
  }
  return out
}
