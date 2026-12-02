/**
 * Zero-`docker exec` worker IPC (spilled NDJSON payloads).
 *
 * A worker response above the bridge's 48 KiB spill threshold is written to `KOVO_IPC_DIR` and the
 * host receives a `{ path, bytes, sha256 }` pointer. Every worker container (one-shot, cold and warm
 * `--session`, and the per-run verify container) bind-mounts a per-container host directory at
 * `/kovo-ipc`, so the host reads the spilled file straight from disk. `docker exec` is never used:
 * `docker compose`'s least-privilege socket proxy runs with `EXEC: "0"` and answers it with 403.
 *
 * Security invariants (identical for every caller):
 *   - the pointer path must be `/kovo-ipc/<uuid>.json` and resolves only to `<ipcDir>/<uuid>.json`;
 *   - the file is opened `O_NOFOLLOW | O_NONBLOCK` and must be a regular file (no symlink escape
 *     to host files, no FIFO that would hang the host);
 *   - byte size is capped and must equal the pointer, and the SHA-256 must match;
 *   - the spilled file is unlinked after it is read.
 */
import { createHash } from 'node:crypto'
import { closeSync, constants as fsConstants, fstatSync, openSync, readdirSync, readSync, rmSync, unlinkSync } from 'node:fs'
import { basename, join } from 'node:path'
import { z } from 'zod'

/** Container mount point of the per-container host IPC directory. */
export const WORKER_IPC_CONTAINER_DIR = '/kovo-ipc'
/** Cap for a spilled (file-pointer) worker payload; larger refs are rejected as hostile. */
const MAX_WORKER_REF_BYTES = 8 * 1024 * 1024

const refFields = {
  bytes: z.number().int().positive().max(MAX_WORKER_REF_BYTES),
  sha256: z.string().regex(/^[a-f0-9]{64}$/),
}
const mountedRefSchema = z.object({ path: z.string().regex(/^\/kovo-ipc\/[a-f0-9-]{36}\.json$/), ...refFields })
/** Legacy images without `KOVO_IPC_DIR` spill into the container tmpfs. */
const legacyRefSchema = z.object({ path: z.string().regex(/^\/tmp\/kovo-ipc\/[a-f0-9-]{36}\.json$/), ...refFields })

function parseRefPayload(file: Buffer, ref: { bytes: number; sha256: string }): Record<string, unknown> {
  if (file.length !== ref.bytes) throw new Error('Worker result pointer size mismatch.')
  const digest = createHash('sha256').update(file).digest('hex')
  if (digest !== ref.sha256) throw new Error('Worker result pointer checksum mismatch.')
  const parsed = JSON.parse(file.toString('utf8')) as unknown
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('Worker result pointer payload is invalid.')
  return parsed as Record<string, unknown>
}

/** Read, validate and unlink a spilled payload from the host directory mounted at `/kovo-ipc`. */
export function readMountedIpcRef(ipcDir: string, rawRef: unknown): Record<string, unknown> {
  const ref = mountedRefSchema.parse(rawRef)
  const path = join(ipcDir, basename(ref.path))
  let fd: number | undefined
  try {
    fd = openSync(path, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW | fsConstants.O_NONBLOCK)
    const st = fstatSync(fd)
    if (!st.isFile()) throw new Error('Worker result pointer is not a regular file.')
    if (st.size !== ref.bytes) throw new Error('Worker result pointer size mismatch.')
    const file = Buffer.alloc(ref.bytes)
    let read = 0
    while (read < file.length) {
      const n = readSync(fd, file, read, file.length - read, read)
      if (n <= 0) break
      read += n
    }
    return parseRefPayload(file.subarray(0, read), ref)
  } finally {
    if (fd !== undefined) closeSync(fd)
    try { unlinkSync(path) } catch { /* already gone */ }
  }
}

/** Return the first regular-file body of a `docker cp ... -` tar stream (PAX headers skipped). */
function extractTarFile(tar: Buffer): Buffer {
  for (let off = 0; off + 512 <= tar.length;) {
    const header = tar.subarray(off, off + 512)
    if (header.every(b => b === 0)) break
    const size = Number.parseInt(header.subarray(124, 136).toString('ascii').replace(/\0[\s\S]*$/, '').trim() || '0', 8)
    if (!Number.isSafeInteger(size) || size < 0 || off + 512 + size > tar.length) throw new Error('Worker result pointer archive is invalid.')
    const type = header[156]
    if (type === 0x30 || type === 0) return tar.subarray(off + 512, off + 512 + size)
    if (type !== 0x78 && type !== 0x67) throw new Error('Worker result pointer is not a regular file.')
    off += 512 + Math.ceil(size / 512) * 512
  }
  throw new Error('Worker result pointer archive is empty.')
}

/**
 * Fallback for a container that has no host IPC mount (legacy/custom image spilling into its
 * tmpfs): `docker container cp` uses `GET /containers/{id}/archive`, which a socket proxy with
 * `EXEC: "0"` still allows. Same size/SHA-256 invariants as the mounted path.
 */
export async function readArchivedIpcRef(
  container: string,
  rawRef: unknown,
  signal: AbortSignal,
  run: (args: string[], signal: AbortSignal) => Promise<string>,
): Promise<Record<string, unknown>> {
  const ref = legacyRefSchema.parse(rawRef)
  const tar = Buffer.from(await run(['container', 'cp', `${container}:${ref.path}`, '-'], signal), 'utf8')
  return parseRefPayload(extractTarFile(tar), ref)
}

/** Remove every leftover entry from a host IPC directory (warm-container recycle). */
export function emptyIpcDir(ipcDir: string | undefined): void {
  if (!ipcDir) return
  let entries: string[]
  try { entries = readdirSync(ipcDir) } catch { return }
  for (const entry of entries) {
    try { rmSync(join(ipcDir, entry), { recursive: true, force: true }) } catch { /* best effort */ }
  }
}
