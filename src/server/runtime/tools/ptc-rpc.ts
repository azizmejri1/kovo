/**
 * Programmatic Tool Calling (PTC) container contract: the `/kovo-ptc` mount point, the exec
 * request/result schemas, owner-only host-dir preparation, and the bundled client SDK source that
 * `worker-backend.ts` stages into the `--network none` worker container.
 *
 * The host-side Exploiter RPC server was retired with the v5–v8 Exploiter loop
 * (KILL-DEAD-ENGINE Tier A).
 */
import {
  chmodSync,
  chownSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  statSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { z } from 'zod'
import { resolveAppAsset } from '../app-paths.ts'

export const PTC_CONTAINER_DIR = '/kovo-ptc'

export const ptcExecRequestSchema = z.object({
  code: z.string().min(1).max(256 * 1024),
  timeoutMs: z.number().int().min(1_000).max(120_000).optional(),
  maxOutputBytes: z.number().int().min(1_024).max(256 * 1024).optional(),
})

export const ptcExecResultSchema = z.object({
  ok: z.boolean(),
  result: z.unknown(),
  stdout: z.string().max(256 * 1024),
  stderr: z.string().max(256 * 1024),
  exitCode: z.number().int(),
  durationMs: z.number().int().min(0),
  timedOut: z.boolean().optional(),
  error: z.string().optional(),
})

export type PtcExecRequest = z.input<typeof ptcExecRequestSchema>
export type PtcExecResult = z.output<typeof ptcExecResultSchema>

function resolvePtcModes() {
  const hostUid = typeof process.getuid === 'function' ? process.getuid() : -1
  const ownerOnly = hostUid === 10001 || hostUid === 0
  return {
    hostUid,
    dirMode: ownerOnly ? 0o700 : 0o750,
    fileMode: ownerOnly ? 0o600 : 0o640,
    sockMode: ownerOnly ? 0o600 : 0o660,
  }
}

function applyPtcOwnerAndMode(targetPath: string, mode: number, hostUid: number): void {
  chmodSync(targetPath, mode)
  if (hostUid === 0) {
    try { chownSync(targetPath, 10001, 10001) } catch { /* non-fatal */ }
  }
}

/** Create or harden a per-container PTC host directory for non-root container UID 10001. */
export function preparePtcHostDir(existingDir?: string): string {
  const { hostUid, dirMode } = resolvePtcModes()
  let targetDir: string
  if (existingDir) {
    if (/[\0,\r\n]/.test(existingDir)) throw new Error('Invalid PTC mount directory path.')
    mkdirSync(existingDir, { recursive: true, mode: dirMode })
    targetDir = realpathSync(existingDir)
  } else {
    const base = existsSync('/dev/shm') ? '/dev/shm' : tmpdir()
    let raw: string
    try { raw = mkdtempSync(join(base, 'kovo-ptc-')) } catch { raw = mkdtempSync(join(tmpdir(), 'kovo-ptc-')) }
    targetDir = realpathSync(raw)
  }
  applyPtcOwnerAndMode(targetDir, dirMode, hostUid)
  return targetDir
}

/** Read `worker/ptc_client.ts` from disk so SDK updates require no container image rebuild. */
export function readPtcClientSource(clientPath?: string): string {
  const resolved = clientPath
    ?? process.env.KOVO_PTC_CLIENT_PATH
    ?? resolveAppAsset('worker/ptc_client.ts', import.meta.url)
  if (!existsSync(resolved)) throw new Error('PTC client SDK file is unavailable on this host.')
  if (statSync(resolved).size > 256 * 1024) throw new Error('PTC client SDK file exceeds 256 KiB limit.')
  return readFileSync(resolved, 'utf8')
}
