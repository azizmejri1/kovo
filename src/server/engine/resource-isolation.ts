/**
 * Per-Investigator Ephemeral Resource Isolation & Exclusive-Write Lease Ledger (V9-A3).
 *
 * Run-scoped, disposable tracker that records ephemeral resources created by
 * parallel investigators and enforces exclusive-write leases so concurrent workers
 * never collide (409) when mutating the same resource simultaneously.
 */

export interface EphemeralResourceRecord {
  readonly investigatorId: string
  readonly resourceType: string
  readonly resourceId: string
  readonly origin: string
  readonly createdAt: number
  readonly cleanupEndpoint?: string
  readonly metadata?: Readonly<Record<string, string | number | boolean>>
}

export interface RegisterResourceInput {
  readonly investigatorId: string
  readonly resourceType: string
  readonly resourceId: string
  readonly origin: string
  readonly createdAt?: number
  readonly cleanupEndpoint?: string
  readonly metadata?: Readonly<Record<string, string | number | boolean>>
}

export interface ResourceLeaseRecord {
  readonly resourceId: string
  readonly investigatorId: string
  readonly acquiredAt: number
  readonly expiresAt?: number
}

export interface AcquireLeaseOptions {
  readonly ttlMs?: number
  readonly nowMs?: number
}

export type ResourceLeaseResult =
  | {
      readonly acquired: true
      readonly lease: ResourceLeaseRecord
    }
  | {
      readonly acquired: false
      readonly resourceId: string
      readonly holderInvestigatorId: string | null
      readonly reason: 'held_by_other' | 'disposed'
    }

function requireNonEmpty(value: string, fieldName: string): string {
  const trimmed = value.trim()
  if (trimmed.length === 0) {
    throw new RangeError(`${fieldName} must be a non-empty string`)
  }
  return trimmed
}

function cloneResource(record: EphemeralResourceRecord): EphemeralResourceRecord {
  return {
    investigatorId: record.investigatorId,
    resourceType: record.resourceType,
    resourceId: record.resourceId,
    origin: record.origin,
    createdAt: record.createdAt,
    ...(record.cleanupEndpoint !== undefined ? { cleanupEndpoint: record.cleanupEndpoint } : {}),
    ...(record.metadata !== undefined ? { metadata: { ...record.metadata } } : {}),
  }
}

function cloneLease(record: ResourceLeaseRecord): ResourceLeaseRecord {
  return {
    resourceId: record.resourceId,
    investigatorId: record.investigatorId,
    acquiredAt: record.acquiredAt,
    ...(record.expiresAt !== undefined ? { expiresAt: record.expiresAt } : {}),
  }
}

function compareResources(a: EphemeralResourceRecord, b: EphemeralResourceRecord): number {
  if (a.createdAt !== b.createdAt) return a.createdAt - b.createdAt
  return a.resourceId.localeCompare(b.resourceId)
}

export class ResourceIsolationLedger {
  readonly #resources = new Map<string, EphemeralResourceRecord>()
  readonly #leases = new Map<string, ResourceLeaseRecord>()
  #disposed = false

  get isDisposed(): boolean {
    return this.#disposed
  }

  registerResource(input: RegisterResourceInput): EphemeralResourceRecord {
    if (this.#disposed) {
      throw new Error('Cannot register resource on a disposed ResourceIsolationLedger')
    }
    const investigatorId = requireNonEmpty(input.investigatorId, 'investigatorId')
    const resourceType = requireNonEmpty(input.resourceType, 'resourceType')
    const resourceId = requireNonEmpty(input.resourceId, 'resourceId')
    const origin = requireNonEmpty(input.origin, 'origin')
    const createdAt = input.createdAt ?? Date.now()
    if (!Number.isFinite(createdAt)) {
      throw new RangeError('createdAt must be a finite timestamp')
    }
    const cleanupEndpoint = input.cleanupEndpoint?.trim()
    const record: EphemeralResourceRecord = {
      investigatorId,
      resourceType,
      resourceId,
      origin,
      createdAt,
      ...(cleanupEndpoint ? { cleanupEndpoint } : {}),
      ...(input.metadata !== undefined ? { metadata: { ...input.metadata } } : {}),
    }
    this.#resources.set(resourceId, record)
    return cloneResource(record)
  }

  unregisterResource(investigatorId: string, resourceId: string): boolean {
    if (this.#disposed) return false
    const owner = requireNonEmpty(investigatorId, 'investigatorId')
    const id = requireNonEmpty(resourceId, 'resourceId')
    const existing = this.#resources.get(id)
    if (!existing || existing.investigatorId !== owner) {
      return false
    }
    this.#resources.delete(id)
    const lease = this.#leases.get(id)
    if (lease && lease.investigatorId === owner) {
      this.#leases.delete(id)
    }
    return true
  }

  listOwnedResources(investigatorId: string): EphemeralResourceRecord[] {
    if (this.#disposed) return []
    const owner = requireNonEmpty(investigatorId, 'investigatorId')
    const owned: EphemeralResourceRecord[] = []
    for (const record of this.#resources.values()) {
      if (record.investigatorId === owner) {
        owned.push(cloneResource(record))
      }
    }
    owned.sort(compareResources)
    return owned
  }

  listAllResources(): EphemeralResourceRecord[] {
    if (this.#disposed) return []
    const all: EphemeralResourceRecord[] = []
    for (const record of this.#resources.values()) {
      all.push(cloneResource(record))
    }
    all.sort(compareResources)
    return all
  }

  acquireResourceLease(
    investigatorId: string,
    resourceId: string,
    opts?: AcquireLeaseOptions,
  ): ResourceLeaseResult {
    const owner = requireNonEmpty(investigatorId, 'investigatorId')
    const id = requireNonEmpty(resourceId, 'resourceId')
    if (this.#disposed) {
      return {
        acquired: false,
        resourceId: id,
        holderInvestigatorId: null,
        reason: 'disposed',
      }
    }
    const now = opts?.nowMs ?? Date.now()
    if (!Number.isFinite(now)) {
      throw new RangeError('nowMs must be a finite timestamp')
    }
    if (opts?.ttlMs !== undefined && (!Number.isFinite(opts.ttlMs) || opts.ttlMs <= 0)) {
      throw new RangeError('ttlMs must be a positive finite number')
    }

    const existing = this.#leases.get(id)
    if (existing) {
      if (existing.expiresAt !== undefined && now >= existing.expiresAt) {
        this.#leases.delete(id)
      } else if (existing.investigatorId !== owner) {
        return {
          acquired: false,
          resourceId: id,
          holderInvestigatorId: existing.investigatorId,
          reason: 'held_by_other',
        }
      }
    }

    const lease: ResourceLeaseRecord = {
      resourceId: id,
      investigatorId: owner,
      acquiredAt: now,
      ...(opts?.ttlMs !== undefined ? { expiresAt: now + opts.ttlMs } : {}),
    }
    this.#leases.set(id, lease)
    return {
      acquired: true,
      lease: cloneLease(lease),
    }
  }

  releaseResourceLease(investigatorId: string, resourceId: string): boolean {
    if (this.#disposed) return false
    const owner = requireNonEmpty(investigatorId, 'investigatorId')
    const id = requireNonEmpty(resourceId, 'resourceId')
    const existing = this.#leases.get(id)
    if (!existing || existing.investigatorId !== owner) {
      return false
    }
    this.#leases.delete(id)
    return true
  }

  releaseAllLeases(investigatorId: string): number {
    if (this.#disposed) return 0
    const owner = requireNonEmpty(investigatorId, 'investigatorId')
    let released = 0
    for (const [resourceId, lease] of this.#leases) {
      if (lease.investigatorId === owner) {
        this.#leases.delete(resourceId)
        released += 1
      }
    }
    return released
  }

  getLeaseHolder(resourceId: string, nowMs?: number): string | null {
    if (this.#disposed) return null
    const id = requireNonEmpty(resourceId, 'resourceId')
    const existing = this.#leases.get(id)
    if (!existing) return null
    const now = nowMs ?? Date.now()
    if (existing.expiresAt !== undefined && now >= existing.expiresAt) {
      this.#leases.delete(id)
      return null
    }
    return existing.investigatorId
  }

  dispose(): void {
    this.#resources.clear()
    this.#leases.clear()
    this.#disposed = true
  }
}
