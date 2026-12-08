/**
 * C20 W0: per-tenant custody lease. An async FIFO lease keyed by tenant, so a host-choreographed
 * `seed -> probe -> anon` custody window is never interleaved with a concurrent worker acting as the same victim
 * (or attacker) tenant (the kernel would otherwise veto with `anon_window_tainted`).
 *
 * C26 W0: every key is a FIFO reader/writer slot. `exclusive` keys admit one holder; `shared` keys admit any number
 * of shared holders but never alongside an exclusive one. A Tier-1 (`entity_op`) verify holds its tenants SHARED plus
 * its own `::op::<operationKey>::entity::<id>` sub-keys EXCLUSIVE, so distinct ops / entities of one tenant verify in
 * parallel while a Tier-2 (`origin_tenant_global`) verify, or any legacy exclusive tenant holder, still excludes them.
 *
 * Multi-key acquisition is deadlock-free: keys are de-duplicated and acquired in canonical (sorted) order, so two
 * holders can never wait on each other in a cycle. Waiters are granted strictly in arrival order per key (a queued
 * exclusive waiter blocks later shared arrivals: no writer starvation). An aborted waiter leaves its queue and
 * releases any keys it already holds. Pure in-process primitive, no I/O.
 */

import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'

export type ReleaseTenantCustody = () => void

export interface TenantCustodyLeaseOptions {
  /** Keys held SHARED (a key also listed as exclusive is held exclusive). */
  readonly shared?: readonly string[]
}

export interface TenantCustodyLease {
  /** Resolves once every key is held (FIFO per key); `tenantKeys` are exclusive. The returned release is idempotent. */
  acquire(
    tenantKeys: readonly string[],
    signal?: AbortSignal,
    options?: TenantCustodyLeaseOptions,
  ): Promise<ReleaseTenantCustody>
}

type LockMode = 'exclusive' | 'shared'

interface KeyWaiter {
  readonly mode: LockMode
  readonly grant: () => void
}

interface KeySlot {
  exclusive: boolean
  shared: number
  readonly waiters: KeyWaiter[]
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
  // A key is held iff it has a slot; ownership is handed directly to the next FIFO waiter(s) on release.
  const slots = new Map<string, KeySlot>()

  const compatible = (slot: KeySlot, mode: LockMode): boolean =>
    mode === 'shared' ? !slot.exclusive : !slot.exclusive && slot.shared === 0

  const take = (slot: KeySlot, mode: LockMode): void => {
    if (mode === 'shared') slot.shared++
    else slot.exclusive = true
  }

  const lockOne = (key: string, mode: LockMode, signal: AbortSignal | undefined): Promise<void> => {
    if (signal?.aborted) return Promise.reject(abortError(signal))
    const slot = slots.get(key)
    if (!slot) {
      slots.set(key, {
        exclusive: mode === 'exclusive',
        shared: mode === 'shared' ? 1 : 0,
        waiters: [],
      })
      return Promise.resolve()
    }
    if (slot.waiters.length === 0 && compatible(slot, mode)) {
      take(slot, mode)
      return Promise.resolve()
    }
    return new Promise<void>((resolve, reject) => {
      const onAbort = (): void => {
        const i = slot.waiters.indexOf(waiter)
        if (i >= 0) slot.waiters.splice(i, 1)
        reject(abortError(signal))
        promote(key, slot) // a removed exclusive head may unblock queued shared waiters
      }
      const waiter: KeyWaiter = {
        mode,
        grant: () => {
          signal?.removeEventListener('abort', onAbort)
          resolve()
        },
      }
      slot.waiters.push(waiter)
      signal?.addEventListener('abort', onAbort, { once: true })
    })
  }

  // Grant FIFO-compatible waiters at the queue head; drop the slot once it is idle.
  const promote = (key: string, slot: KeySlot): void => {
    while (slot.waiters.length > 0 && compatible(slot, slot.waiters[0]!.mode)) {
      const next = slot.waiters.shift()!
      take(slot, next.mode)
      next.grant()
    }
    if (!slot.exclusive && slot.shared === 0 && slot.waiters.length === 0) slots.delete(key)
  }

  const unlockOne = (key: string, mode: LockMode): void => {
    const slot = slots.get(key)
    if (!slot) return
    if (mode === 'shared') slot.shared = Math.max(0, slot.shared - 1)
    else slot.exclusive = false
    promote(key, slot)
  }

  return {
    async acquire(tenantKeys, signal, options) {
      if (signal?.aborted) throw abortError(signal)
      const exclusive = new Set(canonicalTenantCustodyKeys(tenantKeys))
      const plan = canonicalTenantCustodyKeys([...exclusive, ...(options?.shared ?? [])]).map(
        key => ({ key, mode: (exclusive.has(key) ? 'exclusive' : 'shared') as LockMode }),
      )
      const held: Array<{ key: string; mode: LockMode }> = []
      try {
        for (const step of plan) {
          await lockOne(step.key, step.mode, signal)
          held.push(step)
        }
      } catch (err) {
        for (const step of held.reverse()) unlockOne(step.key, step.mode)
        throw err
      }
      let released = false
      return () => {
        if (released) return
        released = true
        for (const step of [...held].reverse()) unlockOne(step.key, step.mode)
      }
    },
  }
}

/** C26 W0 verify custody tier: `none` lock-free, `entity_op` fine-grained parallel, `origin_tenant_global` exclusive. */
export type VerifyCustodyTier = 'none' | 'entity_op' | 'origin_tenant_global'

/**
 * Structural lease class of a verify oracle (resolved by the caller from the oracle registries):
 *   - `stateless`: differential / injection / sink oracles with host-minted, per-call canaries (no shared custody window);
 *   - `entity_scoped`: AuthZ / tenancy / protocol-state oracles whose custody window is one operation on one entity;
 *   - `tenant_window`: oracles whose kernel reads a tenant-wide window (any victim write taints it) — always global.
 */
export type VerifyCustodyOracleClass = 'stateless' | 'entity_scoped' | 'tenant_window'

/** The terminal (attacker-probe) operation a verify settles, when the cited trace names one. */
export interface VerifyCustodyTerminal {
  readonly origin: string
  /** Canonical operation key (`METHOD /path/:id[#opId]`, never concrete ids). */
  readonly operationKey: string
  /** Concrete entity id the operation targets (path id segment or decoded id-shaped argument), else `null`. */
  readonly entityId: string | null
}

/** Raw request shape of a cited terminal (host exchange fact or reproducer step). */
export interface VerifyCustodyTerminalRequest {
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly headers?: Readonly<Record<string, string>>
  readonly body?: string
}

// An id-shaped scalar is one the route-shape normalizer folds to `:id` (UUID / numeric / long hex token).
const isIdShaped = (v: unknown): v is string | number =>
  (typeof v === 'string' || (typeof v === 'number' && Number.isInteger(v))) &&
  String(v).length > 0 &&
  !String(v).includes('/') &&
  normalizePathTemplate(`/${String(v)}`) === '/:id'

// Body-carried ids must be opaque tokens (UUID / long hex): a bare number in a body is as often a quantity as an id,
// and misreading a singleton mutation's numeric field as an entity would wrongly downgrade it from Tier 2.
const isOpaqueIdArg = (v: unknown): v is string =>
  typeof v === 'string' && !/^[0-9]+$/.test(v) && isIdShaped(v)

// First opaque id-shaped string in decoded args (top level, then one nested object level, e.g. GraphQL `input`).
function idShapedArg(args: Readonly<Record<string, unknown>>): string | null {
  const values = Object.values(args)
  for (const v of values) if (isOpaqueIdArg(v)) return v
  for (const v of values) {
    if (!v || typeof v !== 'object' || Array.isArray(v)) continue
    for (const inner of Object.values(v as Record<string, unknown>))
      if (isOpaqueIdArg(inner)) return inner
  }
  return null
}

/** Decode a cited terminal request into its canonical operation key and bound entity id (path id first, then args). */
export function verifyCustodyTerminalOf(req: VerifyCustodyTerminalRequest): VerifyCustodyTerminal {
  const decoded = decodeProtocolRequest({
    origin: req.origin,
    method: req.method,
    path: req.path,
    ...(req.headers ? { headers: req.headers } : {}),
    ...(req.body !== undefined ? { body: req.body } : {}),
  })
  const segments = (req.path.split('?')[0] ?? '').split('/').filter(Boolean)
  const pathId = [...segments].reverse().find(seg => isIdShaped(seg)) ?? null
  return {
    origin: req.origin,
    operationKey: decoded.operationKey,
    entityId: pathId ?? idShapedArg(decoded.args),
  }
}

export interface VerifyCustodyLeasePlan {
  readonly tier: VerifyCustodyTier
  readonly exclusiveKeys: readonly string[]
  readonly sharedKeys: readonly string[]
}

/**
 * Three-tier `verify_finding` custody plan over the participating `(origin, tenant)` keys:
 *   - Tier 0 `none`: stateless oracles take no lease (lock-free parallel).
 *   - Tier 1 `entity_op`: an entity-scoped oracle whose terminal binds a concrete entity holds every participating
 *     tenant SHARED and `tenant::<tenantKey>::op::<operationKey>::entity::<id>` EXCLUSIVE.
 *   - Tier 2 `origin_tenant_global`: everything else (unbound collection deletes / singleton mutations / list diffs,
 *     script-only traces with no terminal, tenant-window oracles) holds every participating tenant EXCLUSIVE.
 */
export function resolveVerifyCustodyLeaseKeys(input: {
  readonly oracleClass: VerifyCustodyOracleClass
  readonly terminal: VerifyCustodyTerminal | null
  readonly tenantKeys: readonly string[]
}): VerifyCustodyLeasePlan {
  const tenantKeys = canonicalTenantCustodyKeys(input.tenantKeys)
  if (input.oracleClass === 'stateless') return { tier: 'none', exclusiveKeys: [], sharedKeys: [] }
  const terminal = input.terminal
  const entityId = terminal?.entityId?.trim() ?? ''
  const op = normKey(terminal?.operationKey)
  if (input.oracleClass === 'entity_scoped' && terminal && op && entityId) {
    const origin = normKey(terminal.origin)
    const onOrigin = tenantKeys.filter(k => k.startsWith(`${origin}|`))
    // A terminal origin with no participating tenant still pins its own op/entity sub-key.
    const scopes = onOrigin.length > 0 ? onOrigin : [`${origin}|anonymous`]
    return {
      tier: 'entity_op',
      exclusiveKeys: canonicalTenantCustodyKeys(
        scopes.map(k => `tenant::${k}::op::${op}::entity::${entityId}`),
      ),
      sharedKeys: tenantKeys,
    }
  }
  return { tier: 'origin_tenant_global', exclusiveKeys: tenantKeys, sharedKeys: [] }
}

/** Run `fn` while holding the tenant custody lease; the lease is released on success, throw, or abort. */
export async function withTenantCustodyLease<T>(
  lease: TenantCustodyLease,
  tenantKeys: readonly string[],
  fn: () => Promise<T>,
  signal?: AbortSignal,
  options?: TenantCustodyLeaseOptions,
): Promise<T> {
  const release = await lease.acquire(tenantKeys, signal, options)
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
