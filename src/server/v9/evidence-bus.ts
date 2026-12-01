/**
 * V9-B Evidence Bus — run-scoped, disposable typed pub/sub spine of the Option 7 runtime.
 *
 * Every discovery an Asset Owner makes (capability mint, authorization unlock, auth-guard
 * asymmetry, browser endpoint, race anomaly, falsified invariant) is published as a typed
 * discriminated-union event. Other owners receive it either push-style via per-asset
 * subscriptions or pull-style via `drainForAsset(assetId)` unread digests, so cross-owner
 * knowledge flows through typed records only — never prose parsing of prompt/summary text.
 *
 * Hard invariants: bounded FIFO history (never unbounded memory), zero regexes, zero secret
 * values (digests and ids only), fail-closed validation of every published event, and
 * run-scoped disposal via `registerRunDisposer` when constructed with a `runId`.
 */
import { registerRunDisposer } from '../run-disposers.ts'

export type EvidenceEventKind =
  | 'capability_minted'
  | 'access_unlocked'
  | 'auth_asymmetry'
  | 'browser_endpoint'
  | 'race_anomaly'
  | 'invariant_falsified'

export type EvidenceBusEvent =
  | {
    readonly kind: 'capability_minted'
    readonly assetId: string
    readonly principalId: string
    readonly capabilityId: string
    readonly sourceExchangeId: string
    readonly origin: string
    readonly pathTemplate: string
    readonly metadata?: Readonly<Record<string, string | number | boolean>>
  }
  | {
    readonly kind: 'access_unlocked'
    readonly assetId: string
    readonly principalId: string
    readonly capabilityId: string
    readonly origin: string
    readonly method: string
    readonly pathTemplate: string
    readonly fromStatus: number | null
    readonly toStatus: number
    readonly exchangeId?: string
  }
  | {
    readonly kind: 'auth_asymmetry'
    readonly assetId: string
    readonly service: string
    readonly method: string
    readonly path: string
    readonly asymmetryKind: string
    readonly missingGuards: readonly string[]
    readonly severity: 'high' | 'medium'
  }
  | {
    readonly kind: 'browser_endpoint'
    readonly assetId: string
    readonly origin: string
    readonly method: string
    readonly pathTemplate: string
    readonly source: string
  }
  | {
    readonly kind: 'race_anomaly'
    readonly assetId: string
    readonly origin: string
    readonly method: string
    readonly pathTemplate: string
    readonly successCount: number
    readonly totalSockets: number
    readonly duplicateKeyUsed: boolean
  }
  | {
    readonly kind: 'invariant_falsified'
    readonly assetId: string
    readonly invariantKind: string
    readonly principalId: string
    readonly findingId?: string
    readonly draftId?: string
    readonly summary: string
  }

export type EvidenceBusHandler = (event: EvidenceBusEvent) => void

export interface EvidenceBusStats {
  readonly published: number
  readonly historySize: number
  readonly maxHistory: number
  readonly trackedAssets: number
  readonly assetSubscribers: number
  readonly globalSubscribers: number
  readonly drainedReads: number
  readonly byKind: Readonly<Record<EvidenceEventKind, number>>
}

export interface EvidenceBusOptions {
  /** Owning scan run; auto-registers the bus for `runAllRunDisposers(runId)` disposal. */
  readonly runId?: string | null
  /** Bounded FIFO history capacity (default 512). */
  readonly maxHistory?: number
}

interface SealedEvidenceEvent {
  readonly seq: number
  readonly event: EvidenceBusEvent
}

const DEFAULT_MAX_HISTORY = 512
const EVENT_KINDS: readonly EvidenceEventKind[] = [
  'capability_minted', 'access_unlocked', 'auth_asymmetry', 'browser_endpoint', 'race_anomaly', 'invariant_falsified',
]
/** Event kinds that propagate cross-asset so discoveries by Owner A immediately notify Owner B. */
const CROSS_ASSET_BROADCAST_KINDS: ReadonlySet<EvidenceEventKind> = new Set([
  'capability_minted', 'access_unlocked', 'auth_asymmetry', 'browser_endpoint',
])

const busesByRun = new Map<string, EvidenceBus>()

registerRunDisposer('v9:evidence-bus', (runId: string): void => {
  const bus = busesByRun.get(runId)
  if (bus) {
    busesByRun.delete(runId)
    bus.dispose()
  }
})

function emptyByKind(): Record<EvidenceEventKind, number> {
  const out = {} as Record<EvidenceEventKind, number>
  for (const kind of EVENT_KINDS) out[kind] = 0
  return out
}

const isPlainRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v)

function requiredText(event: Record<string, unknown>, field: string, kind: EvidenceEventKind): string {
  const raw = event[field]
  if (typeof raw !== 'string' || raw.trim().length === 0) throw new TypeError(`EvidenceBus ${kind} event requires a non-empty string field '${field}'.`)
  return raw
}

const optionalText = (event: Record<string, unknown>, field: string): string | undefined => {
  const raw = event[field]
  return typeof raw === 'string' && raw.length > 0 ? raw : undefined
}

function validateEvent(event: EvidenceBusEvent): EvidenceBusEvent {
  if (!isPlainRecord(event) || typeof event.kind !== 'string') {
    throw new TypeError('EvidenceBus event must be a typed discriminated-union record.')
  }
  switch (event.kind) {
    case 'capability_minted': {
      const base = {
        kind: event.kind, assetId: requiredText(event, 'assetId', event.kind), principalId: requiredText(event, 'principalId', event.kind),
        capabilityId: requiredText(event, 'capabilityId', event.kind), sourceExchangeId: requiredText(event, 'sourceExchangeId', event.kind),
        origin: requiredText(event, 'origin', event.kind), pathTemplate: requiredText(event, 'pathTemplate', event.kind),
      }
      return isPlainRecord(event.metadata) ? { ...base, metadata: { ...event.metadata } } : base
    }
    case 'access_unlocked': {
      if (event.fromStatus !== null && typeof event.fromStatus !== 'number') throw new TypeError('EvidenceBus access_unlocked requires fromStatus number|null.')
      if (typeof event.toStatus !== 'number') throw new TypeError('EvidenceBus access_unlocked requires a numeric toStatus.')
      const exId = optionalText(event, 'exchangeId')
      return {
        kind: event.kind, assetId: requiredText(event, 'assetId', event.kind), principalId: requiredText(event, 'principalId', event.kind),
        capabilityId: requiredText(event, 'capabilityId', event.kind), origin: requiredText(event, 'origin', event.kind),
        method: requiredText(event, 'method', event.kind), pathTemplate: requiredText(event, 'pathTemplate', event.kind),
        fromStatus: event.fromStatus, toStatus: event.toStatus, ...(exId !== undefined ? { exchangeId: exId } : {}),
      }
    }
    case 'auth_asymmetry': {
      if (event.severity !== 'high' && event.severity !== 'medium') throw new TypeError('EvidenceBus auth_asymmetry requires severity high|medium.')
      if (!Array.isArray(event.missingGuards) || event.missingGuards.some(g => typeof g !== 'string')) {
        throw new TypeError('EvidenceBus auth_asymmetry requires a string[] missingGuards list.')
      }
      return {
        kind: event.kind, assetId: requiredText(event, 'assetId', event.kind), service: requiredText(event, 'service', event.kind),
        method: requiredText(event, 'method', event.kind), path: requiredText(event, 'path', event.kind),
        asymmetryKind: requiredText(event, 'asymmetryKind', event.kind), missingGuards: [...event.missingGuards], severity: event.severity,
      }
    }
    case 'browser_endpoint':
      return {
        kind: event.kind, assetId: requiredText(event, 'assetId', event.kind), origin: requiredText(event, 'origin', event.kind),
        method: requiredText(event, 'method', event.kind), pathTemplate: requiredText(event, 'pathTemplate', event.kind),
        source: requiredText(event, 'source', event.kind),
      }
    case 'race_anomaly': {
      if (typeof event.successCount !== 'number' || typeof event.totalSockets !== 'number') {
        throw new TypeError('EvidenceBus race_anomaly requires numeric successCount and totalSockets.')
      }
      return {
        kind: event.kind, assetId: requiredText(event, 'assetId', event.kind), origin: requiredText(event, 'origin', event.kind),
        method: requiredText(event, 'method', event.kind), pathTemplate: requiredText(event, 'pathTemplate', event.kind),
        successCount: event.successCount, totalSockets: event.totalSockets, duplicateKeyUsed: event.duplicateKeyUsed === true,
      }
    }
    case 'invariant_falsified': {
      const findingId = optionalText(event, 'findingId')
      const draftId = optionalText(event, 'draftId')
      return {
        kind: event.kind, assetId: requiredText(event, 'assetId', event.kind), invariantKind: requiredText(event, 'invariantKind', event.kind),
        principalId: requiredText(event, 'principalId', event.kind),
        ...(findingId !== undefined ? { findingId } : {}), ...(draftId !== undefined ? { draftId } : {}),
        summary: requiredText(event, 'summary', event.kind),
      }
    }
    default:
      throw new TypeError(`EvidenceBus received an unknown event kind '${String((event as { kind: string }).kind)}'.`)
  }
}

/**
 * Run-scoped typed evidence bus. Publishing appends to the bounded history, fans out to
 * per-asset + global subscribers, and tracks a per-asset read cursor so any owner can later
 * `drainForAsset` exactly the events it has not yet observed.
 */
export class EvidenceBus {
  private readonly runId: string | null
  private readonly maxHistory: number
  private readonly history: SealedEvidenceEvent[] = []
  private readonly handlersByAsset = new Map<string, Set<EvidenceBusHandler>>()
  private readonly globalHandlers = new Set<EvidenceBusHandler>()
  private readonly readCursorsByAsset = new Map<string, number>()
  private readonly publishedByKind = emptyByKind()
  private publishedTotal = 0
  private drainedReads = 0
  private seqCounter = 0
  private disposed = false

  constructor(options: EvidenceBusOptions = {}) {
    const runId = typeof options.runId === 'string' ? options.runId.trim() : ''
    this.runId = runId.length > 0 ? runId : null
    const requested = options.maxHistory
    this.maxHistory = typeof requested === 'number' && Number.isFinite(requested) ? Math.max(16, Math.floor(requested)) : DEFAULT_MAX_HISTORY
    if (this.runId) {
      const prior = busesByRun.get(this.runId)
      if (prior) prior.dispose()
      busesByRun.set(this.runId, this)
    }
  }

  publish(event: EvidenceBusEvent): EvidenceBusEvent {
    this.ensureLive()
    const sealed = validateEvent(event)
    this.seqCounter += 1
    const wrapped: SealedEvidenceEvent = { seq: this.seqCounter, event: sealed }
    this.history.push(wrapped)
    while (this.history.length > this.maxHistory) this.history.shift()
    this.publishedTotal += 1
    this.publishedByKind[sealed.kind] += 1
    for (const handler of this.globalHandlers) handler(sealed)
    const assetHandlers = this.handlersByAsset.get(sealed.assetId)
    if (assetHandlers) for (const handler of assetHandlers) handler(sealed)
    return sealed
  }

  /** Push subscription scoped to one asset; returns an idempotent unsubscribe handle. */
  subscribeAsset(assetId: string, handler: EvidenceBusHandler): () => void {
    this.ensureLive()
    const key = assetId.trim()
    if (key.length === 0) throw new TypeError('subscribeAsset requires a non-empty assetId.')
    if (typeof handler !== 'function') throw new TypeError('subscribeAsset requires a handler function.')
    let set = this.handlersByAsset.get(key)
    if (!set) {
      set = new Set<EvidenceBusHandler>()
      this.handlersByAsset.set(key, set)
    }
    set.add(handler)
    return () => {
      const current = this.handlersByAsset.get(key)
      if (current) {
        current.delete(handler)
        if (current.size === 0) this.handlersByAsset.delete(key)
      }
    }
  }

  /** Wildcard subscription receiving every published event regardless of asset. */
  subscribeGlobal(handler: EvidenceBusHandler): () => void {
    this.ensureLive()
    if (typeof handler !== 'function') throw new TypeError('subscribeGlobal requires a handler function.')
    this.globalHandlers.add(handler)
    return () => {
      this.globalHandlers.delete(handler)
    }
  }

  /** Pull-based unread digest: asset-local events plus cross-asset capability/unlock/surface broadcasts since last drain. */
  drainForAsset(assetId: string): EvidenceBusEvent[] {
    this.ensureLive()
    const key = assetId.trim()
    if (key.length === 0) throw new TypeError('drainForAsset requires a non-empty assetId.')
    const cursor = this.readCursorsByAsset.get(key) ?? 0
    const unread: EvidenceBusEvent[] = []
    for (const sealed of this.history) {
      if (sealed.seq <= cursor) continue
      if (sealed.event.assetId === key || CROSS_ASSET_BROADCAST_KINDS.has(sealed.event.kind)) {
        unread.push(sealed.event)
      }
    }
    const maxSeq = this.history.length > 0 ? this.history[this.history.length - 1]!.seq : cursor
    this.readCursorsByAsset.set(key, Math.max(cursor, maxSeq))
    this.drainedReads += unread.length
    return unread
  }

  listHistory(assetId?: string): EvidenceBusEvent[] {
    if (assetId === undefined) return this.history.map(sealed => sealed.event)
    const key = assetId.trim()
    return this.history.filter(sealed => sealed.event.assetId === key).map(sealed => sealed.event)
  }

  getStats(): EvidenceBusStats {
    let assetSubscribers = 0
    for (const set of this.handlersByAsset.values()) assetSubscribers += set.size
    return {
      published: this.publishedTotal,
      historySize: this.history.length,
      maxHistory: this.maxHistory,
      trackedAssets: this.handlersByAsset.size,
      assetSubscribers,
      globalSubscribers: this.globalHandlers.size,
      drainedReads: this.drainedReads,
      byKind: { ...this.publishedByKind },
    }
  }

  isDisposed(): boolean {
    return this.disposed
  }

  /** Idempotent disposal: drop handlers, cursors, and the bounded history. */
  dispose(): void {
    if (this.disposed) return
    this.disposed = true
    if (this.runId && busesByRun.get(this.runId) === this) busesByRun.delete(this.runId)
    this.history.length = 0
    this.handlersByAsset.clear()
    this.globalHandlers.clear()
    this.readCursorsByAsset.clear()
  }

  private ensureLive(): void {
    if (this.disposed) throw new Error('EvidenceBus is disposed; create a new bus for this run.')
  }
}
