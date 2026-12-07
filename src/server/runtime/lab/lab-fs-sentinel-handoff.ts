/**
 * Host-only hand-off of a lab's out-of-root FS sentinels to the scan probing it (`ctx.prove.fileBoundary`). The proof
 * seam resolves sentinels through the shared LabRunner (`fsSentinelFor(runId)`); labs it did not launch under the scan's
 * run id are adopted into it (`LabRunner.adoptFsSentinel`):
 *   - CLI: boots the lab under its own boot id, then adopts the mount for the run (`acquireScanFsSentinel`);
 *   - OSS factory: scans in a CHILD process via a 0600 descriptor (`KOVO_LAB_FS_SENTINEL_FILE`:
 *     `{ origin, hostDir, readPath, writeDir }`, NEVER the secret) adopted only when the primary origin matches;
 *   - warm-farm / pre-started lab: a `readOnly: true` descriptor whose secret was planted into the running container
 *     (`<hostDir>/read` only, no host-visible write dir) enables `out_of_root_read` proofs; write modes fail closed.
 */
import { lstatSync, readFileSync, writeFileSync } from 'node:fs'
import { isAbsolute, join } from 'node:path'
import type { LabFsSentinelHostView, LabFsSentinelMount } from './lab-runner-types.ts'
import {
  mintLabFsSentinel,
  removeLabFsSentinel,
  validateLabFsSentinelSpec,
} from './oss-onboarder.ts'

export const LAB_FS_SENTINEL_FILE_ENV = 'KOVO_LAB_FS_SENTINEL_FILE'

/** On-disk descriptor: locates the sentinels; the read secret stays in `<hostDir>/read` and never enters env or JSON. */
export interface LabFsSentinelDescriptor {
  readonly origin: string
  readonly hostDir: string
  readonly readPath: string
  readonly writeDir: string
  /** Read sentinel only (no `<hostDir>/write/`); `writeDir` may then be empty. */
  readonly readOnly?: boolean
}

function normalizeOrigin(raw: string): string | undefined {
  const url = URL.parse(raw)
  return url && (url.protocol === 'http:' || url.protocol === 'https:') ? url.origin : undefined
}

/** Write the host-only 0600 descriptor for `mount` bound to the lab `origin` into `path`. */
export function writeLabFsSentinelDescriptor(
  path: string,
  mount: LabFsSentinelMount,
  origin: string,
): void {
  const normalized = normalizeOrigin(origin)
  if (!normalized) throw new Error('FS sentinel descriptor needs an http(s) lab origin.')
  const { hostDir, readPath, writeDir } = mount // never `readSecret`
  const descriptor: LabFsSentinelDescriptor = {
    origin: normalized,
    hostDir,
    readPath,
    writeDir,
    ...(mount.readOnly === true ? { readOnly: true } : {}),
  }
  writeFileSync(path, `${JSON.stringify(descriptor)}\n`, { mode: 0o600, flag: 'wx' })
}

/** Read + validate a descriptor: regular owner-only 0600 file, string fields, minted sentinel host dir. */
export function readLabFsSentinelDescriptor(path: string): LabFsSentinelDescriptor {
  const stat = lstatSync(path)
  if (!stat.isFile()) throw new Error('FS sentinel descriptor must be a regular file.')
  if ((stat.mode & 0o777) !== 0o600) throw new Error('FS sentinel descriptor must be mode 0600.')
  if (typeof process.getuid === 'function' && stat.uid !== process.getuid()) {
    throw new Error('FS sentinel descriptor must be owned by the scanning user.')
  }
  const rec: Partial<Record<string, unknown>> = JSON.parse(readFileSync(path, 'utf8')) ?? {}
  const { origin, hostDir, readPath, readOnly } = rec
  if (readOnly !== undefined && typeof readOnly !== 'boolean')
    throw new Error('FS sentinel descriptor readOnly must be a boolean.')
  const writeDir = readOnly === true ? (rec.writeDir ?? '') : rec.writeDir
  if (typeof origin !== 'string' || typeof readPath !== 'string' || typeof writeDir !== 'string') {
    throw new Error('FS sentinel descriptor needs string origin, readPath and writeDir.')
  }
  const minted =
    typeof hostDir === 'string' && isAbsolute(hostDir) && hostDir.includes('kovo-lab-sentinel-')
  if (!minted)
    throw new Error('FS sentinel descriptor hostDir is not a minted lab sentinel directory.')
  return { origin, hostDir, readPath, writeDir, ...(readOnly === true ? { readOnly } : {}) }
}

/**
 * Rebuild the mount from `env[KOVO_LAB_FS_SENTINEL_FILE]` only when the descriptor origin equals the scan's primary
 * origin (`origins[0]`, the origin the proof seam binds the sentinel to). The env entry is ALWAYS consumed (deleted)
 * so no worker sandbox or grandchild inherits it. A mismatched origin refuses the hand-off (`origin_mismatch`).
 */
export function loadLabFsSentinelFromEnv(
  origins: readonly string[],
  env: NodeJS.ProcessEnv,
): Pick<ScanFsSentinel, 'mount' | 'refused'> {
  const path = env[LAB_FS_SENTINEL_FILE_ENV]?.trim()
  delete env[LAB_FS_SENTINEL_FILE_ENV]
  if (!path) return {}
  const descriptor = readLabFsSentinelDescriptor(path)
  const primary = origins[0] ? normalizeOrigin(origins[0]) : undefined
  if (!primary || primary !== normalizeOrigin(descriptor.origin))
    return { refused: 'origin_mismatch' }
  const { hostDir, readPath, writeDir, readOnly } = descriptor
  const readSecret = readFileSync(join(hostDir, 'read'), 'utf8').trim()
  const mount: LabFsSentinelMount = { readPath, readSecret, writeDir, hostDir }
  if (readOnly === true) mount.readOnly = true
  validateLabFsSentinelSpec(mount) // out-of-root paths, 256-bit secret, read file (+ write dir unless read-only)
  return { mount }
}

/** A scan process's sentinel: minted for a lab it boots itself (owned) or adopted from a descriptor hand-off. */
export interface ScanFsSentinel {
  readonly mount?: LabFsSentinelMount
  readonly refused?: 'origin_mismatch'
  /** Adopt the mount into `runner` for the scan's run id (no-op without a mount; cleared by runner stop/stopAll). */
  attach(runId: string): void
  /** Remove the sentinel dir when this process minted it (an adopted hand-off stays with its launcher). */
  release(): void
}

/** Sentinel-adopting runner seam (`LabRunner.adoptFsSentinel`). */
export interface FsSentinelAdopter {
  adoptFsSentinel(runId: string, mount: LabFsSentinelMount): void
}

export function acquireScanFsSentinel(input: {
  bootLab: boolean
  origins: readonly string[]
  baseDir: string
  env: NodeJS.ProcessEnv
  runner: FsSentinelAdopter
}): ScanFsSentinel {
  const loaded = loadLabFsSentinelFromEnv(input.origins, input.env)
  const owned = input.bootLab
  const mount = owned ? mintLabFsSentinel({ baseDir: input.baseDir }) : loaded.mount
  return {
    ...(mount ? { mount } : {}),
    ...(!owned && loaded.refused ? { refused: loaded.refused } : {}),
    attach: runId => {
      if (mount) input.runner.adoptFsSentinel(runId, mount)
    },
    release: () => {
      if (owned && mount) removeLabFsSentinel(mount)
    },
  }
}

/** Secret-free run-start `lab.fs_sentinel.available` event (availability + write-dir entry count only). */
export function emitLabFsSentinelAvailability(
  emit: (kind: string, message: string, detail: Record<string, unknown>) => void,
  view: LabFsSentinelHostView | undefined,
): void {
  const writeEntriesAtStart = view?.snapshotWriteDir().length ?? 0
  const message = `Out-of-root FS sentinels ${view ? 'available' : 'unavailable'} for this run`
  emit('lab.fs_sentinel.available', message, { available: Boolean(view), writeEntriesAtStart })
}
