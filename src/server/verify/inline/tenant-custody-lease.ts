/**
 * C20 W0: per-tenant custody lease. An async FIFO mutual-exclusion lease keyed by tenant, so a host-choreographed
 * `seed -> probe -> anon` custody window is never interleaved with a concurrent worker acting as the same victim
 * (or attacker) tenant (the kernel would otherwise veto with `anon_window_tainted`).
 *
 * Multi-key acquisition is deadlock-free: keys are de-duplicated and acquired in canonical (sorted) order, so two
 * holders can never wait on each other in a cycle. Waiters are granted strictly in arrival order per key. An aborted
 * waiter leaves its queue and releases any keys it already holds. Pure in-process primitive, no I/O.
 */

export type ReleaseTenantCustody = () => void

export interface TenantCustodyLease {
  /** Resolves once every key is held (FIFO per key); the returned release is idempotent. */
  acquire(tenantKeys: readonly string[], signal?: AbortSignal): Promise<ReleaseTenantCustody>
  /** Keys currently held (diagnostics / tests). */
  heldKeys(): readonly string[]
}

interface KeySlot {
  readonly waiters: Array<() => void>
}

const abortError = (signal: AbortSignal | undefined): unknown =>
  signal?.reason ?? new DOMException('tenant custody lease acquisition aborted', 'AbortError')

/** Canonical lease keys: trimmed, non-empty, de-duplicated, sorted (the global acquisition order). */
export function canonicalTenantCustodyKeys(tenantKeys: readonly string[]): string[] {
  const keys = tenantKeys
    .map(k => (typeof k === 'string' ? k.trim() : ''))
    .filter(k => k.length > 0)
  return [...new Set(keys)].sort()
}

export function createTenantCustodyLease(): TenantCustodyLease {
  // A key is held iff it has a slot; ownership is handed directly to the next FIFO waiter on release.
  const slots = new Map<string, KeySlot>()

  const lockOne = (key: string, signal: AbortSignal | undefined): Promise<void> => {
    if (signal?.aborted) return Promise.reject(abortError(signal))
    const slot = slots.get(key)
    if (!slot) {
      slots.set(key, { waiters: [] })
      return Promise.resolve()
    }
    return new Promise<void>((resolve, reject) => {
      const onAbort = (): void => {
        const i = slot.waiters.indexOf(grant)
        if (i >= 0) slot.waiters.splice(i, 1)
        reject(abortError(signal))
      }
      const grant = (): void => {
        signal?.removeEventListener('abort', onAbort)
        resolve()
      }
      slot.waiters.push(grant)
      signal?.addEventListener('abort', onAbort, { once: true })
    })
  }

  const unlockOne = (key: string): void => {
    const slot = slots.get(key)
    if (!slot) return
    const next = slot.waiters.shift()
    if (next) next()
    else slots.delete(key)
  }

  return {
    async acquire(tenantKeys, signal) {
      if (signal?.aborted) throw abortError(signal)
      const held: string[] = []
      try {
        for (const key of canonicalTenantCustodyKeys(tenantKeys)) {
          await lockOne(key, signal)
          held.push(key)
        }
      } catch (err) {
        for (const key of held.reverse()) unlockOne(key)
        throw err
      }
      let released = false
      return () => {
        if (released) return
        released = true
        for (const key of [...held].reverse()) unlockOne(key)
      }
    },
    heldKeys: () => [...slots.keys()].sort(),
  }
}

/** Run `fn` while holding the tenant custody lease; the lease is released on success, throw, or abort. */
export async function withTenantCustodyLease<T>(
  lease: TenantCustodyLease,
  tenantKeys: readonly string[],
  fn: () => Promise<T>,
  signal?: AbortSignal,
): Promise<T> {
  const release = await lease.acquire(tenantKeys, signal)
  try {
    return await fn()
  } finally {
    release()
  }
}
