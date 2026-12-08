/**
 * Second-order canary promotion and the canary stage-degradation counters. The in-memory
 * distinct-surface tracking (run-scoped state) stays in `canary-broker.ts` and is injected as a
 * `SecondOrderSurfaceTracker`.
 */
import {
  attempt,
  reportDegradedStages,
  stageFailureTelemetry,
  stageFault,
  stageOk,
} from '../../core/result/stage-result.ts'
import type { StageResult } from '../../core/result/stage-result.ts'
import { secondOrderPattern } from './canary-broker-callback.ts'
import type {
  CanaryOutboxPort,
  CanaryStore,
  ScanSecondOrderInput,
  SecondOrderCanaryRecord,
  SecondOrderStore,
  SecondOrderSurface,
} from './canary-broker-types.ts'

/** Bounded SQLITE_BUSY retry for every canary persistence step (replaces `catch { return [] }`). */
export const CANARY_BUSY_RETRY = { maxAttempts: 3, backoffMs: 5 } as const
/** Storage object -> bound durable outbox (set by `CanaryBroker` for its default storage). */
export const secondOrderOutboxes = new WeakMap<object, CanaryOutboxPort>()
/** Process-wide, secret-free degradation counters for canary promotion stages. */
export const canaryDegradation = {
  faults: 0,
  outboxUnavailable: 0,
  byCode: new Map<string, number>(),
}

/** Count a canary stage failure and emit a structured `canary.stage_degraded` event. Never silent. */
export function reportCanaryStageFailure(
  storage: CanaryStore | SecondOrderStore | undefined,
  runId: string | null,
  result: StageResult<unknown>,
): void {
  canaryDegradation.faults += 1
  for (const f of stageFailureTelemetry(result).failures)
    canaryDegradation.byCode.set(f.code, (canaryDegradation.byCode.get(f.code) ?? 0) + 1)
  reportDegradedStages([result], (message, detail) => {
    if (!storage?.event) throw new Error('no canary event sink')
    return storage.event(runId, 'canary.stage_degraded', message, { ...detail })
  })
}

/** Distinct-surface dedupe for second-order sightings (implemented by the facade's tracking maps). */
export interface SecondOrderSurfaceTracker {
  /** Record a sighting; `isNew` is false when this `(origin, endpoint, persona, mediaType)` was seen. */
  record(
    canaryId: string,
    input: ScanSecondOrderInput,
  ): { isNew: boolean; surfaces: SecondOrderSurface[] }
  /** Undo `record` for a sighting whose promotion failed, so a retry is not deduped away. */
  forget(canaryId: string, input: ScanSecondOrderInput): void
}

function recordSecondOrderSurfaceFact(
  storage: SecondOrderStore,
  runId: string,
  assignmentId: string | undefined,
  canary: SecondOrderCanaryRecord,
  surfacedOrigin: string,
  surfacedEndpoint: string,
  surfacedPersona: string | null,
  exchangeId: string | null,
  extra?: { mediaType?: string | null; surfaces?: SecondOrderSurface[] },
): StageResult<'recorded' | 'skipped'> {
  if (!storage.runDetail || !storage.addFact) return stageOk('canary.second_order_fact', 'skipped')
  const runDetail = storage.runDetail
  return attempt(
    'canary.second_order_fact',
    (): 'recorded' | 'skipped' => {
      const detail = runDetail.call(storage, runId)
      const assignment =
        (assignmentId ? detail.assignments.find(a => a.id === assignmentId) : undefined) ??
        detail.assignments[0]
      // A run without assignments legitimately has nowhere to record the fact (not a fault).
      if (!detail?.run || !assignment) return 'skipped'
      const addFactFn = storage.addFact as unknown as (
        run: unknown,
        assignment: unknown,
        input: {
          kind: string
          origin: string
          summary: string
          data?: Record<string, unknown>
          evidenceIds?: string[]
          exchangeIds?: string[]
          sourceOrigins?: string[]
        },
      ) => unknown
      addFactFn.call(storage, detail.run, assignment, {
        kind: 'second_order_surface',
        origin: surfacedOrigin,
        summary: `High-priority second-order canary ${canary.marker} surfaced on ${surfacedOrigin}${surfacedEndpoint} (injected via ${canary.injectedOrigin}${canary.injectedEndpoint} param=${canary.injectedParam}).`,
        data: {
          subkind: 'second_order_surface',
          priority: 'high',
          canaryId: canary.id,
          marker: canary.marker,
          injectedOrigin: canary.injectedOrigin,
          injectedEndpoint: canary.injectedEndpoint,
          injectedParam: canary.injectedParam,
          injectedPersona: canary.injectedPersona,
          surfacedOrigin,
          surfacedEndpoint,
          surfacedPersona,
          surfacedExchangeId: exchangeId,
          surfacedMediaType: extra?.mediaType ?? null,
          crossPersona: (canary.injectedPersona ?? null) !== (surfacedPersona ?? null),
          surfaces: (extra?.surfaces ?? []).slice(-20),
        },
        ...(exchangeId ? { exchangeIds: [exchangeId] } : {}),
        sourceOrigins: [canary.injectedOrigin, surfacedOrigin],
      })
      return 'recorded'
    },
    CANARY_BUSY_RETRY,
  )
}

export function normalizeSurfaceEndpoint(endpoint: string): string {
  const [beforeQuery = ''] = endpoint.split('?')
  const [beforeFragment = ''] = beforeQuery.split('#')
  const pathOnly = beforeFragment.trim()
  if (!pathOnly) return '/'
  const withSlash = pathOnly.startsWith('/') ? pathOnly : `/${pathOnly}`
  const collapsed = withSlash.replace(/\/{2,}/g, '/')
  return collapsed.length > 1
    ? collapsed.replace(/\/+$/, '').toLowerCase()
    : collapsed.toLowerCase()
}

export function surfaceKey(input: ScanSecondOrderInput): string {
  const endpoint = normalizeSurfaceEndpoint(input.endpoint)
  const mediaType = input.mediaType?.trim().toLowerCase() || null
  const persona = input.persona?.trim() || null
  return `${input.origin}|${endpoint}|${persona ?? ''}|${mediaType ?? ''}`
}

function secondOrderScanPayload(
  input: ScanSecondOrderInput,
  markers: readonly string[],
): Record<string, unknown> {
  const {
    runId = null,
    assignmentId = null,
    origin,
    endpoint,
    persona = null,
    mediaType = null,
    exchangeId = null,
  } = input
  return {
    runId,
    assignmentId,
    markers: [...markers],
    origin,
    endpoint,
    persona,
    mediaType,
    exchangeId,
  }
}

/** Rebuild a second-order scan from its outbox payload (restart recovery); `null` when malformed. */
export function secondOrderScanFromPayload(
  p: Record<string, unknown>,
  storage: SecondOrderStore,
): { input: ScanSecondOrderInput; markers: string[] } | null {
  const str = (v: unknown): string | null => (typeof v === 'string' && v ? v : null)
  const [runId, origin, endpoint, assignmentId] = [
    str(p.runId),
    str(p.origin),
    str(p.endpoint),
    str(p.assignmentId),
  ]
  const markers = Array.isArray(p.markers)
    ? p.markers
        .filter((m): m is string => typeof m === 'string' && secondOrderPattern.test(m))
        .map(m => m.toLowerCase())
    : []
  if (!runId || !origin || !endpoint || markers.length === 0) return null
  const input: ScanSecondOrderInput = {
    text: markers.join(' '),
    runId,
    origin,
    endpoint,
    persona: str(p.persona),
    mediaType: str(p.mediaType),
    exchangeId: str(p.exchangeId),
    storage,
  }
  return { markers, input: assignmentId ? { ...input, assignmentId } : input }
}

/**
 * Promote one second-order sighting. With an outbox, the sighting is durably `observed` before any
 * promotion write and only marked `promoted` once every candidate's surfaced-mark + fact succeeded.
 * Restart recovery replays an existing entry with `outbox = null` (the drain owns its status).
 */
export function promoteSecondOrderScan(
  input: ScanSecondOrderInput,
  markers: readonly string[],
  outbox: CanaryOutboxPort | null,
  tracker: SecondOrderSurfaceTracker,
): { records: SecondOrderCanaryRecord[]; result: StageResult<number> } {
  const storage = input.storage!
  const runId = input.runId!
  const found = new Set(markers)
  const dedupeKey = `so:${runId}:${markers.join(',')}:${surfaceKey(input)}`
  /** Durably observe the sighting; `skip` when an identical sighting was already promoted/dead-lettered. */
  const observe = (): { id: string | null; skip: boolean } => {
    if (!outbox) return { id: null, skip: false }
    const observed = outbox.observe({
      kind: 'second_order_scan',
      runId,
      dedupeKey,
      payload: secondOrderScanPayload(input, markers),
    })
    if (observed.status === 'fault') {
      // Outbox unavailable: still promote inline (never drop the sighting), but surface the fault.
      canaryDegradation.outboxUnavailable += 1
      reportCanaryStageFailure(storage, runId, observed)
      return { id: null, skip: false }
    }
    return { id: observed.value.id, skip: observed.value.status !== 'observed' }
  }

  // Track every canary for the run, not only `planted`: a single early benign JSON echo used to
  // move the row to `surfaced`, permanently blinding cross-persona/admin renders afterwards.
  const listed = attempt(
    'canary.second_order_list',
    () => storage.listSecondOrderCanaries(runId),
    CANARY_BUSY_RETRY,
  )
  if (listed.status === 'fault') {
    // Fail closed: keep the raw sighting durable so restart recovery can re-promote it.
    const entry = observe()
    if (entry.id && !entry.skip && outbox) outbox.recordFailure(entry.id, listed.failure)
    reportCanaryStageFailure(storage, runId, listed)
    return { records: [], result: listed }
  }
  const known = listed.value
  if (known.length === 0) return { records: [], result: stageOk('canary.second_order_scan', 0) }

  const bareEndpoint = input.endpoint.split('?')[0]
  const candidates: Array<{ canary: SecondOrderCanaryRecord; surfaces: SecondOrderSurface[] }> = []
  for (const canary of known) {
    if (!found.has(canary.marker.toLowerCase())) continue
    if (canary.status === 'retired') continue
    const sameOrigin = canary.injectedOrigin === input.origin
    const sameEndpoint =
      canary.injectedEndpoint === input.endpoint || canary.injectedEndpoint === bareEndpoint
    const samePersona = (canary.injectedPersona ?? null) === (input.persona ?? null)
    if (sameOrigin && sameEndpoint && samePersona) {
      // Benign self-echo (injecting persona viewing its own value) is not evidence of a surface.
      continue
    }
    const { isNew, surfaces } = tracker.record(canary.id, input)
    if (!isNew) continue
    candidates.push({ canary, surfaces })
  }
  if (candidates.length === 0)
    return { records: [], result: stageOk('canary.second_order_scan', 0) }

  const entry = observe()
  if (entry.skip) return { records: [], result: stageOk('canary.second_order_scan', 0) }
  const entryId = entry.id
  const surfacedRecords: SecondOrderCanaryRecord[] = []
  let firstFault: StageResult<number> | null = null
  for (const { canary, surfaces } of candidates) {
    let record: SecondOrderCanaryRecord = canary
    let failed: StageResult<unknown> | null = null
    if (canary.status === 'planted') {
      const marked = attempt(
        'canary.second_order_mark',
        () =>
          storage.markSecondOrderCanarySurfaced(canary.id, {
            surfacedOrigin: input.origin,
            surfacedEndpoint: input.endpoint,
            surfacedPersona: input.persona ?? null,
            surfacedExchangeId: input.exchangeId ?? null,
            status: 'surfaced',
          }),
        CANARY_BUSY_RETRY,
      )
      if (marked.status === 'fault') failed = marked
      else record = marked.value
    }
    // Still record the surface fact even when the status mark failed (evidence first), then retry.
    const fact = recordSecondOrderSurfaceFact(
      storage,
      runId,
      input.assignmentId ?? canary.assignmentId,
      record,
      input.origin,
      input.endpoint,
      input.persona ?? null,
      input.exchangeId ?? null,
      { mediaType: input.mediaType ?? null, surfaces },
    )
    if (fact.status === 'fault' && !failed) failed = fact
    if (failed && failed.status === 'fault') {
      tracker.forget(canary.id, input)
      firstFault ??= stageFault('canary.second_order_scan', failed.failure)
    }
    surfacedRecords.push(record)
  }

  if (firstFault && firstFault.status === 'fault') {
    if (entryId && outbox) outbox.recordFailure(entryId, firstFault.failure)
    reportCanaryStageFailure(storage, runId, firstFault)
    return { records: surfacedRecords, result: firstFault }
  }
  if (entryId && outbox) {
    const marked = outbox.markPromoted(entryId)
    if (marked.status === 'fault') reportCanaryStageFailure(storage, runId, marked)
  }
  return {
    records: surfacedRecords,
    result: stageOk('canary.second_order_scan', surfacedRecords.length),
  }
}

export function toCorruptPayloadError(): Error & { stageCode: string } {
  return Object.assign(new Error('Canary outbox payload is malformed.'), {
    stageCode: 'corrupt_reference',
  })
}
