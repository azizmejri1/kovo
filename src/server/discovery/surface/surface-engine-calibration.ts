import { randomUUID } from 'node:crypto'
import type { BrokerExchangeResult } from '../../boundary/transport/broker.ts'
import { responseSimilarity, sha8 } from '../../probes/context.ts'
import type { ProbeRunner } from './surface-engine-runner.ts'
import type { Classification, SurfaceCalibration } from './surface-engine-types.ts'

const calibrationBodyKeep = 32 * 1024

// SPA catch-all / baseline calibration

const emptyCalibration: SurfaceCalibration = {
  ok: false,
  statuses: [],
  minBytes: 0,
  maxBytes: 0,
  shas: [],
  bodies: [],
  redirectPattern: null,
  spaCatchall: false,
  signature: 'uncalibrated',
  paths: [],
}

function normalizeLocation(location: string | undefined, probePath: string): string | null {
  if (!location) return null
  const bare = probePath.split('?')[0]
  return location
    .split(bare)
    .join('{p}')
    .split(encodeURIComponent(bare))
    .join('{p}')
    .replace(/^https?:\/\/[^/]+/i, '')
}

export async function calibrateOrigin(
  runner: ProbeRunner,
  origin: string,
): Promise<SurfaceCalibration> {
  const paths = [`/.kovo-cal-${randomUUID()}`, `/.kovo-cal-${randomUUID()}`]
  const exchanges: BrokerExchangeResult[] = []
  for (const path of paths) {
    const res = await runner.send({ origin, method: 'GET', pathAndQuery: path })
    if (res.ok) {
      exchanges.push(res.ex)
      runner.stage(res.ex)
    }
  }
  if (exchanges.length === 0) return { ...emptyCalibration, paths }
  const statuses = [...new Set(exchanges.map(e => e.status))]
  const sizes = exchanges.map(e => e.bodyBytes)
  const redirectPattern = exchanges.some(e => e.status >= 300 && e.status < 400)
    ? normalizeLocation(exchanges[0].respHeaders.location, paths[0])
    : null
  const spaCatchall = exchanges.every(e => e.status === 200 && /html/i.test(e.mediaType))
  const min = Math.min(...sizes)
  const max = Math.max(...sizes)
  return {
    ok: true,
    statuses,
    minBytes: min,
    maxBytes: max,
    shas: exchanges.map(e => e.bodySha256),
    bodies: exchanges.map(e => e.body.slice(0, calibrationBodyKeep)),
    redirectPattern,
    spaCatchall,
    signature: `${statuses.join('/')}:${min}-${max}:${sha8(exchanges[0].body)}${spaCatchall ? ':spa' : ''}`,
    paths,
  }
}

export function matchesBaseline(
  cal: SurfaceCalibration,
  ex: BrokerExchangeResult,
  probePath: string,
): boolean {
  if (!cal.ok || !cal.statuses.includes(ex.status)) return false
  if (ex.status >= 300 && ex.status < 400 && cal.redirectPattern !== null) {
    return normalizeLocation(ex.respHeaders.location, probePath) === cal.redirectPattern
  }
  if (cal.shas.includes(ex.bodySha256)) return true
  const lo = cal.minBytes * 0.9 - 64
  const hi = cal.maxBytes * 1.1 + 64
  if (ex.bodyBytes < lo || ex.bodyBytes > hi) return false
  const body = ex.body.slice(0, calibrationBodyKeep)
  return cal.bodies.some(b => responseSimilarity(b, body) >= 0.85)
}

export function classify(status: number): Classification {
  if (status >= 500) return 'server_error'
  if (status === 401 || status === 403) return 'protected'
  if (status === 405) return 'method_not_allowed'
  if (status >= 300 && status < 400) return 'redirect'
  if (status >= 400) return 'client_error'
  return 'exists'
}

export function previewOf(ex: BrokerExchangeResult): string {
  // kovo-cap: render:anomaly-body-preview
  return ex.bodyPreview.slice(0, 300)
}
