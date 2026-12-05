/**
 * Second-order canary surface tracking: the bounded in-memory `(origin, endpoint, persona, mediaType)`
 * sighting index per canary (deduping repeat surfaces) and the marker scan that promotes new
 * sightings. `canary-broker.ts` owns the run-keyed index (so per-run eviction stays on its
 * `unsubscribeRun` path) and wraps the public helpers.
 */
import { secondOrderGlobalPattern } from './canary-broker-callback.ts'
import {
  normalizeSurfaceEndpoint,
  promoteSecondOrderScan,
  secondOrderOutboxes,
  surfaceKey,
} from './canary-broker-second-order.ts'
import type { SecondOrderSurfaceTracker } from './canary-broker-second-order.ts'
import type {
  ScanSecondOrderInput,
  SecondOrderCanaryRecord,
  SecondOrderSurface,
} from './canary-broker-types.ts'

const maxTrackedSecondOrderSurfaces = 5_000
const maxSurfacesPerCanary = 20

/** The surface index promotion runs through, plus the facade's eviction/diagnostic helpers. */
interface SecondOrderSurfaceIndex extends SecondOrderSurfaceTracker {
  reset(): void
  count(runId?: string): number
  evictRun(runId: string): number
  scan(input: ScanSecondOrderInput): SecondOrderCanaryRecord[]
}

/**
 * Bounded second-order surface index. `byRun` (secondary runId -> canaryIds) is owned by the caller
 * so `unsubscribeRun(runId)` evicts a run's observed surfaces cleanly.
 */
export function createSecondOrderSurfaceIndex(
  byRun: Map<string, Set<string>>,
): SecondOrderSurfaceIndex {
  /** Distinct surfaces already observed per canary id, keyed `(origin, endpoint, persona, mediaType)`. */
  const surfaces = new Map<string, Map<string, SecondOrderSurface>>()
  const record = (
    canaryId: string,
    input: ScanSecondOrderInput,
  ): { isNew: boolean; surfaces: SecondOrderSurface[] } => {
    let byKey = surfaces.get(canaryId)
    if (!byKey) {
      if (surfaces.size >= maxTrackedSecondOrderSurfaces) {
        const oldest = surfaces.keys().next().value
        if (oldest !== undefined) surfaces.delete(oldest)
      }
      byKey = new Map<string, SecondOrderSurface>()
      surfaces.set(canaryId, byKey)
    }
    if (input.runId) {
      let runCanaries = byRun.get(input.runId)
      if (!runCanaries) {
        runCanaries = new Set<string>()
        byRun.set(input.runId, runCanaries)
      }
      runCanaries.add(canaryId)
    }
    const key = surfaceKey(input)
    const isNew = !byKey.has(key)
    if (isNew) {
      if (byKey.size >= maxSurfacesPerCanary) {
        const oldest = byKey.keys().next().value
        if (oldest !== undefined) byKey.delete(oldest)
      }
      byKey.set(key, {
        origin: input.origin,
        endpoint: normalizeSurfaceEndpoint(input.endpoint),
        persona: input.persona?.trim() || null,
        mediaType: input.mediaType?.trim().toLowerCase() || null,
        exchangeId: input.exchangeId ?? null,
        observedAt: Date.now(),
      })
    }
    return { isNew, surfaces: [...byKey.values()] }
  }
  const index: SecondOrderSurfaceIndex = {
    record,
    // Undo `record` for a sighting whose promotion failed, so a retry is not deduped away.
    forget: (canaryId, input) => {
      surfaces.get(canaryId)?.delete(surfaceKey(input))
    },
    reset: () => {
      surfaces.clear()
      byRun.clear()
    },
    count: runId => (runId !== undefined ? (byRun.get(runId)?.size ?? 0) : surfaces.size),
    evictRun: runId => {
      const ids = byRun.get(runId)
      if (!ids) return 0
      let removed = 0
      for (const canaryId of ids) {
        if (surfaces.delete(canaryId)) removed += 1
      }
      byRun.delete(runId)
      return removed
    },
    scan: input => {
      if (!input.runId || !input.storage || !input.text || !input.text.includes('gn2o_')) {
        return []
      }
      const matches = input.text.match(secondOrderGlobalPattern)
      if (!matches || matches.length === 0) return []
      const found = [...new Set(matches.map(m => m.toLowerCase()))].sort()
      const outbox = secondOrderOutboxes.get(input.storage) ?? null
      return promoteSecondOrderScan(input, found, outbox, index).records
    },
  }
  return index
}
