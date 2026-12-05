/**
 * `capped_out` coverage-gap classification (structured floor/planner cap events keyed per
 * `(origin, method, route, class, stage)`, enriched with persisted unprobed-tail facts), plus the
 * scrub / route-normalization primitives every `coverage-gaps.ts` classifier shares.
 */
import { routePatternForPath } from '../../core/scope/policy.ts'
import { redact, redactZdr } from '../../redact.ts'
import type { NamedSecret } from '../../redact.ts'
import type { RunCoverageTelemetry } from '../../storage/repos/run-telemetry-rows.ts'
import type { CoverageGapEntry } from './coverage-gaps.ts'

export function scrub(text: string, secrets: readonly NamedSecret[], zdr: boolean): string {
  return zdr ? redactZdr(text, secrets) : redact(text, secrets)
}

export function normalizeMethodAndRoute(
  rawMethod: unknown,
  rawRoute: unknown,
): { method: string; route: string; normalizedPath: string } {
  let method =
    typeof rawMethod === 'string' && rawMethod.trim() ? rawMethod.trim().toUpperCase() : 'ANY'
  let route = typeof rawRoute === 'string' && rawRoute.trim() ? rawRoute.trim() : '*'
  const embedded = /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|ANY)\s+(.+)$/i.exec(route)
  if (embedded) {
    if (method === 'ANY') method = embedded[1]!.toUpperCase()
    route = embedded[2]!.trim()
  }
  const normalizedPath = route === '*' ? '*' : routePatternForPath(route)
  return { method, route, normalizedPath }
}

export function formatRouteLabel(method: string, route: string): string {
  if (route === '*') return method === 'ANY' ? '*' : `${method} *`
  return `${method} ${route}`
}

interface CappedBucket {
  origin: string
  method: string
  route: string
  vulnClass: string
  stage: string
  count: number
  eventIds: number[]
  reasons: Set<string>
}

interface CappedNote {
  origin: string
  method: string
  route: string
  normalizedPath: string
  vulnClass: string
  stage: string
  count: number
  eventId?: number
  reason?: string
}

interface CappedOutInput {
  runEvents: RunCoverageTelemetry['events']
  runFacts: RunCoverageTelemetry['facts']
  inScope: (origin: string | null | undefined) => boolean
  defaultOrigin: string
  secrets: readonly NamedSecret[]
  zdr: boolean
}

function noteCappedEvent(
  ev: RunCoverageTelemetry['events'][number],
  unprobedTailFacts: RunCoverageTelemetry['facts'],
  input: CappedOutInput,
  noteCapped: (entry: CappedNote) => void,
): void {
  const { inScope, defaultOrigin } = input
  if (
    ev.kind !== 'deterministic_engine.capped_out' &&
    ev.kind !== 'coverage.capped_out' &&
    !ev.kind.endsWith('.capped_out')
  ) {
    return
  }
  const detail = ev.detail ?? {}
  const eventOrigin =
    typeof detail.origin === 'string' && detail.origin.trim() ? detail.origin.trim() : defaultOrigin
  const rawRecords = Array.isArray(detail.cappedOut) ? detail.cappedOut : []
  const matchedTailIds = new Set<string>()

  for (const raw of rawRecords) {
    if (!raw || typeof raw !== 'object') continue
    const rec = raw as Record<string, unknown>
    const dropped = typeof rec.dropped === 'number' ? Math.floor(rec.dropped) : 0
    if (dropped <= 0) continue
    const vulnClass =
      typeof rec.class === 'string' && rec.class.trim()
        ? rec.class.trim()
        : typeof rec.vulnClass === 'string' && rec.vulnClass.trim()
          ? rec.vulnClass.trim()
          : 'general'
    const stage = typeof rec.stage === 'string' && rec.stage.trim() ? rec.stage.trim() : 'capped'
    const recOrigin =
      typeof rec.origin === 'string' && rec.origin.trim() ? rec.origin.trim() : eventOrigin

    if (typeof rec.route === 'string' && rec.route.trim()) {
      if (!inScope(recOrigin === 'run' ? null : recOrigin)) continue
      const norm = normalizeMethodAndRoute(rec.method, rec.route)
      noteCapped({
        origin: recOrigin,
        method: norm.method,
        route: norm.route,
        normalizedPath: norm.normalizedPath,
        vulnClass,
        stage,
        count: dropped,
        eventId: ev.id,
        reason:
          typeof rec.reason === 'string'
            ? rec.reason
            : `stage=${stage}, cap=${String(rec.cap ?? '?')}, dropped=${dropped}`,
      })
      continue
    }

    // Enrich class-level cappedOut records with persisted per-route unprobed tail facts when present.
    const matchingTail = unprobedTailFacts.filter(f => {
      const intent = typeof f.data?.intent === 'string' ? f.data.intent : ''
      const probeClass = typeof f.data?.probeClass === 'string' ? f.data.probeClass : ''
      const factStage = typeof f.data?.cappedOutStage === 'string' ? f.data.cappedOutStage : ''
      return (
        (intent === vulnClass || probeClass === vulnClass) && (!factStage || factStage === stage)
      )
    })
    if (matchingTail.length > 0) {
      for (const f of matchingTail) {
        matchedTailIds.add(f.id)
        if (!inScope(f.origin)) continue
        const norm = normalizeMethodAndRoute(f.data?.method, f.data?.endpoint)
        const factClass =
          typeof f.data?.probeClass === 'string' && f.data.probeClass.trim()
            ? f.data.probeClass.trim()
            : vulnClass
        noteCapped({
          origin: f.origin,
          method: norm.method,
          route: norm.route,
          normalizedPath: norm.normalizedPath,
          vulnClass: factClass,
          stage,
          count: 1,
          eventId: ev.id,
          reason: typeof f.data?.reason === 'string' ? f.data.reason : `stage=${stage}`,
        })
      }
    } else {
      if (!inScope(recOrigin === 'run' ? null : recOrigin)) continue
      const norm = normalizeMethodAndRoute(detail.method, detail.route)
      noteCapped({
        origin: recOrigin,
        method: norm.method,
        route: norm.route,
        normalizedPath: norm.normalizedPath,
        vulnClass,
        stage,
        count: dropped,
        eventId: ev.id,
        reason: `stage=${stage}, cap=${String(rec.cap ?? '?')}, kept=${String(rec.kept ?? 0)}, dropped=${dropped}`,
      })
    }
  }

  // Support direct single-record coverage.capped_out events without a `cappedOut` array.
  if (rawRecords.length === 0) {
    if (inScope(eventOrigin === 'run' ? null : eventOrigin)) {
      const vulnClass =
        typeof detail.vulnClass === 'string' && detail.vulnClass.trim()
          ? detail.vulnClass.trim()
          : typeof detail.class === 'string' && detail.class.trim()
            ? detail.class.trim()
            : 'general'
      const stage =
        typeof detail.stage === 'string' && detail.stage.trim() ? detail.stage.trim() : 'capped'
      const dropped =
        typeof detail.dropped === 'number' && detail.dropped > 0 ? Math.floor(detail.dropped) : 1
      const norm = normalizeMethodAndRoute(detail.method, detail.route)
      noteCapped({
        origin: eventOrigin,
        method: norm.method,
        route: norm.route,
        normalizedPath: norm.normalizedPath,
        vulnClass,
        stage,
        count: dropped,
        eventId: ev.id,
        reason: ev.message,
      })
    }
  }

  // Any remaining unprobed tail facts not yet matched by a class record are still surfaced.
  for (const f of unprobedTailFacts) {
    if (matchedTailIds.has(f.id) || !inScope(f.origin)) continue
    const norm = normalizeMethodAndRoute(f.data?.method, f.data?.endpoint)
    const factClass =
      typeof f.data?.probeClass === 'string' && f.data.probeClass.trim()
        ? f.data.probeClass.trim()
        : typeof f.data?.intent === 'string' && f.data.intent.trim()
          ? f.data.intent.trim()
          : 'general'
    const stage =
      typeof f.data?.cappedOutStage === 'string' && f.data.cappedOutStage.trim()
        ? f.data.cappedOutStage.trim()
        : 'capped'
    noteCapped({
      origin: f.origin,
      method: norm.method,
      route: norm.route,
      normalizedPath: norm.normalizedPath,
      vulnClass: factClass,
      stage,
      count: 1,
      eventId: ev.id,
      reason: typeof f.data?.reason === 'string' ? f.data.reason : f.summary,
    })
  }
}

/** `capped_out` gaps for one run's events/facts, one entry per capped `(origin, method, route, class, stage)`. */
export function collectCappedOutGaps(input: CappedOutInput): CoverageGapEntry[] {
  const { secrets, zdr } = input
  const gaps: CoverageGapEntry[] = []
  const unprobedTailFacts = input.runFacts.filter(
    f => f.data?.subkind === 'deterministic_engine_unprobed_tail',
  )
  const cappedByKey = new Map<string, CappedBucket>()
  const noteCapped = (entry: CappedNote) => {
    const key = `${entry.origin}\0${entry.method}\0${entry.normalizedPath}\0${entry.vulnClass}\0${entry.stage}`
    let bucket = cappedByKey.get(key)
    if (!bucket) {
      bucket = {
        origin: entry.origin,
        method: entry.method,
        route: formatRouteLabel(entry.method, entry.route),
        vulnClass: entry.vulnClass,
        stage: entry.stage,
        count: 0,
        eventIds: [],
        reasons: new Set(),
      }
      cappedByKey.set(key, bucket)
    }
    bucket.count += Math.max(1, entry.count)
    if (entry.eventId !== undefined) bucket.eventIds.push(entry.eventId)
    if (entry.reason) bucket.reasons.add(scrub(entry.reason, secrets, zdr).slice(0, 180))
  }
  for (const ev of input.runEvents) noteCappedEvent(ev, unprobedTailFacts, input, noteCapped)
  for (const b of cappedByKey.values()) {
    // kovo-cap: render:gap-summary-reasons
    const extra = [...b.reasons].slice(0, 2).join('; ')
    gaps.push({
      kind: 'capped_out',
      origin: b.origin,
      method: b.method,
      route: b.route,
      vulnClass: b.vulnClass,
      stage: b.stage,
      count: b.count,
      summary: scrub(
        `Capped out (${b.stage}) dropped ${b.count} ${b.vulnClass} hypothesis(es) on ${b.route}${extra ? `: ${extra}` : ''}.`,
        secrets,
        zdr,
      ),
      exchangeIds: [],
      // kovo-cap: render:gap-event-id-citations
      eventIds: [...new Set(b.eventIds)].slice(0, 25),
    })
  }
  return gaps
}
