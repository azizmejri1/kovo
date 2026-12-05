/**
 * Worker container owner-PID liveness (H-31), split from the `worker-backend.ts` host-policy facade: PID-namespace
 * and `/proc/<pid>/stat` start-tick probes plus the namespace-safe "is the owner provably dead" decision the stale
 * container reaper applies to `kovo.owner_pid*` labels. The facade re-exports the public probes unchanged, and the lab
 * `ContainerSupervisor` reuses the same probes (one definition).
 */
import { readFileSync, readlinkSync } from 'node:fs'

/** Read current process PID namespace (`pid:[...]`), or `null` when `/proc` is unavailable. */
export function currentPidNamespace(): string | null {
  try {
    const link = readlinkSync('/proc/self/ns/pid').trim()
    return link || null
  } catch {
    return null
  }
}

/** Read process start ticks (field 22 of `/proc/<pid>/stat`), or `null` when unavailable. */
export function readProcStartTicks(pid: number | 'self' = 'self'): string | null {
  try {
    const raw = readFileSync(`/proc/${pid}/stat`, 'utf8')
    const closeParen = raw.lastIndexOf(')')
    if (closeParen < 0) return null
    const rest = raw
      .slice(closeParen + 1)
      .trim()
      .split(/\s+/)
    const startTicks = rest[19]
    return startTicks && /^\d+$/.test(startTicks) ? startTicks : null
  } catch {
    return null
  }
}

export function normalizeDockerLabel(raw: string | undefined): string | null {
  if (!raw) return null
  const trimmed = raw.trim()
  if (!trimmed || trimmed === '<no value>') return null
  return trimmed
}

/**
 * Return `true` if host `pid` is still alive, `false` when definitely dead (`ESRCH`).
 * `EPERM` means the process exists under another UID, so we fail safe and treat it as alive.
 */
export function isOwnerPidAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false
  try {
    process.kill(pid, 0)
    return true
  } catch (error) {
    const code = (error as NodeJS.ErrnoException | undefined)?.code
    if (code === 'ESRCH') return false
    return true
  }
}

/**
 * Namespace-safe owner liveness check (H-31):
 * - Returns `true` when the owner is provably dead in the **same** PID namespace
 *   (`ESRCH` or recycled PID whose `/proc/<pid>/stat` start time changed).
 * - Returns `false` when the owner is alive in the **same** PID namespace.
 * - Returns `null` when the container belongs to a **foreign** PID namespace (e.g. host CLI vs
 *   DooD container) so callers fall back to a foreign TTL instead of misreading `ESRCH`.
 */
export function isOwnerProvablyDead(
  owner: { pid: number; pidNs?: string | null; startTime?: string | null },
  options: {
    currentPidNs?: string | null
    isPidAlive?: (pid: number) => boolean
    readPidStartTime?: (pid: number) => string | null
  } = {},
): boolean | null {
  const pidNs = normalizeDockerLabel(owner.pidNs ?? undefined)
  const currentNs =
    options.currentPidNs !== undefined ? options.currentPidNs : currentPidNamespace()
  if (pidNs !== null && (!currentNs || pidNs !== currentNs)) {
    return null
  }
  const checkAlive = options.isPidAlive ?? isOwnerPidAlive
  if (!checkAlive(owner.pid)) return true
  const expectedStart = normalizeDockerLabel(owner.startTime ?? undefined)
  if (expectedStart !== null) {
    const readStart = options.readPidStartTime ?? readProcStartTicks
    const liveStart = readStart(owner.pid)
    if (liveStart !== null && liveStart !== expectedStart) return true
  }
  return false
}

export function parseOwnerPid(raw: string | undefined): number | null {
  if (!raw) return null
  const trimmed = raw.trim()
  if (!/^\d+$/.test(trimmed)) return null
  const pid = Number(trimmed)
  return Number.isSafeInteger(pid) && pid > 0 ? pid : null
}
