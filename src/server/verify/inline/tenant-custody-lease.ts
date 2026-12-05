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

/** One actor in a custody window: the origin it acts on and its persona id/handle (`null` / unknown persona = no custody). */
export interface TenantCustodyActor {
  readonly origin: string
  readonly principalId: string | null | undefined
}

/** Persona facts the lease keys on (structural subset of `ResolvedPersona`). */
export interface TenantCustodyPersona {
  readonly id?: string
  readonly handle: string
  readonly tenantRef?: string | null
}

const normKey = (v: string | null | undefined): string => (v ?? '').trim().toLowerCase()

function findCustodyPersona(
  personas: ReadonlyMap<string, TenantCustodyPersona>,
  principal: string,
): TenantCustodyPersona | undefined {
  const direct = personas.get(principal)
  if (direct) return direct
  for (const p of personas.values()) {
    if (normKey(p.id) === principal || normKey(p.handle) === principal) return p
  }
  return undefined
}

/**
 * Lease keys for the actors of one custody window: each approved persona's tenant (persona handle when untenanted),
 * scoped by origin. Custody is structural: an actor holds custody only when its principal resolves to a persona in
 * the run's approved `personas` map with a concrete id/handle. Empty principals and principals that are not approved
 * personas (anonymous / unauthenticated actors) hold no custody.
 */
export function tenantCustodyKeysForActors(
  actors: readonly TenantCustodyActor[],
  personas: ReadonlyMap<string, TenantCustodyPersona>,
): string[] {
  const keys = actors.flatMap(({ origin, principalId }) => {
    const principal = normKey(principalId)
    if (!principal) return []
    const p = findCustodyPersona(personas, principal)
    const personaKey = normKey(p?.handle) || normKey(p?.id)
    if (!p || !personaKey) return []
    const tenant = normKey(p.tenantRef)
    const scope = normKey(origin)
    return [tenant ? `${scope}|tenant:${tenant}` : `${scope}|persona:${personaKey}`]
  })
  return canonicalTenantCustodyKeys(keys)
}

/** Structural custody arm (an `ExperimentArm` / host exchange subset): who acts on which origin. */
export interface TenantCustodyArm {
  readonly origin: string
  readonly principalId?: string | null
  readonly derivedCredentialId?: string
}

/** Resolves a derived credential to its root persona (structural `CredentialProvenanceStore` subset). */
export interface TenantCustodyLineage {
  resolveLineage(id: string): { readonly rootPersona: string } | null
}

/** Lease keys for a window's arm groups: explicit principal, else the derived credential's root persona. */
export function tenantCustodyKeysForArms(
  armGroups: ReadonlyArray<readonly TenantCustodyArm[] | undefined>,
  personas: ReadonlyMap<string, TenantCustodyPersona>,
  lineage?: TenantCustodyLineage | null,
): string[] {
  return tenantCustodyKeysForActors(
    armGroups
      .flatMap(arms => arms ?? [])
      .map(arm => ({
        origin: arm.origin,
        principalId:
          arm.principalId ??
          (arm.derivedCredentialId
            ? lineage?.resolveLineage(arm.derivedCredentialId)?.rootPersona
            : null),
      })),
    personas,
  )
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

/**
 * Run `fn` under the run's custody lease when one is wired (keys derived lazily, only when leased); a window with no
 * lease (offline adjudication, pure re-adjudication that sends nothing) runs directly.
 */
export function withOptionalTenantCustody<T>(
  lease: TenantCustodyLease | null | undefined,
  tenantKeys: () => readonly string[],
  fn: () => Promise<T>,
  signal?: AbortSignal,
): Promise<T> {
  return lease ? withTenantCustodyLease(lease, tenantKeys(), fn, signal) : fn()
}
