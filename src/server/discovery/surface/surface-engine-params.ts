import type { BrokerExchangeResult, BrokerHttpRequest } from '../../boundary/transport/broker.ts'
import { BrokerDenied } from '../../boundary/transport/broker.ts'
import type { HttpMethod } from '../../../domain.ts'
import {
  escapeXmlText,
  forbiddenParamHeaders,
  hasForbiddenProtoSegment,
  randToken,
  responseSimilarity,
  setQueryParam,
  sha8,
} from '../../probes/context.ts'
import type { SurfaceParamLocation } from '../../probes/context.ts'
import { previewOf } from './surface-engine-calibration.ts'
import { safeProbePath, StopProbe } from './surface-engine-runner.ts'
import type { ProbeSurfaceRequest, SurfaceModeContext } from './surface-engine-types.ts'

export const maxParamCandidates = 500

interface ParamProbeShape {
  req: ProbeSurfaceRequest
  origin: string
  method: HttpMethod
  basePath: string
  location: SurfaceParamLocation
  values: Map<string, string>
}

/** Builds one params-mode request carrying `subset` names (with their probe values) at `location`. */
function buildParamProbeRequest(
  shape: ParamProbeShape,
  subset: readonly string[],
): BrokerHttpRequest {
  const { req, origin, method, basePath, location, values } = shape
  const sessionExtras = req.session ? { session: req.session } : {}
  if (location === 'json') {
    const body = Object.create(null) as Record<string, unknown>
    for (const n of subset) {
      Object.defineProperty(body, n, {
        value: values.get(n),
        writable: true,
        enumerable: true,
        configurable: true,
      })
    }
    return {
      origin,
      method,
      pathAndQuery: basePath,
      body: JSON.stringify(body),
      headers: { 'Content-Type': 'application/json' },
      ...sessionExtras,
    }
  }
  if (location === 'form') {
    const sp = new URLSearchParams()
    for (const n of subset) sp.set(n, values.get(n)!)
    return {
      origin,
      method,
      pathAndQuery: basePath,
      body: sp.toString(),
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      ...sessionExtras,
    }
  }
  if (location === 'header') {
    const headers: Record<string, string> = {}
    for (const n of subset) {
      if (!forbiddenParamHeaders.test(n) && !/[\r\n\0]/.test(n) && !hasForbiddenProtoSegment(n)) {
        Object.defineProperty(headers, n, {
          value: values.get(n)!,
          writable: true,
          enumerable: true,
          configurable: true,
        })
      }
    }
    return { origin, method, pathAndQuery: basePath, headers, ...sessionExtras }
  }
  if (location === 'xml') {
    const inner = subset
      .map(n => {
        const safeTag = n.replace(/[^A-Za-z0-9_:-]/g, '') || 'param'
        return `<${safeTag}>${escapeXmlText(values.get(n)!)}</${safeTag}>`
      })
      .join('')
    return {
      origin,
      method,
      pathAndQuery: basePath,
      body: `<?xml version="1.0" encoding="UTF-8"?><request>${inner}</request>`,
      headers: { 'Content-Type': 'application/xml' },
      ...sessionExtras,
    }
  }
  if (location === 'graphql_var') {
    const variables = Object.create(null) as Record<string, unknown>
    for (const n of subset) {
      Object.defineProperty(variables, n, {
        value: values.get(n),
        writable: true,
        enumerable: true,
        configurable: true,
      })
    }
    return {
      origin,
      method,
      pathAndQuery: basePath,
      body: JSON.stringify({ query: 'query{__typename}', variables }),
      headers: { 'Content-Type': 'application/json' },
      ...sessionExtras,
    }
  }
  if (location === 'path') {
    const seg = subset.map(n => encodeURIComponent(values.get(n)!)).join('/')
    const qIdx = basePath.indexOf('?')
    const rawP = qIdx >= 0 ? basePath.slice(0, qIdx) : basePath
    const qs = qIdx >= 0 ? basePath.slice(qIdx) : ''
    const nextP = rawP.includes('{{val}}')
      ? rawP.replaceAll('{{val}}', seg || 'baseline')
      : seg
        ? `${rawP.replace(/\/+$/, '')}/${seg}`
        : rawP
    return { origin, method, pathAndQuery: `${nextP}${qs}`, ...sessionExtras }
  }
  let pq = basePath
  for (const n of subset) pq = setQueryParam(pq, n, values.get(n)!)
  return { origin, method, pathAndQuery: pq, ...sessionExtras }
}

/** probe_surface `params` mode: batched hidden-parameter discovery with bisection on divergence. */
export async function probeSurfaceParams(
  ctx: SurfaceModeContext,
  commonParamWordlist: readonly string[],
): Promise<void> {
  const { req, origin, runner, anomalies, notes, recordTruncation, tally } = ctx
  const basePath = req.basePath ?? '/'
  if (!safeProbePath(basePath.split('?')[0].replace(/\{\{[a-zA-Z0-9_]+\}\}/g, 'x')))
    throw new BrokerDenied('basePath is invalid.')
  const location: SurfaceParamLocation = req.paramLocation ?? 'query'
  const validNames = [
    ...new Set(
      (req.params?.length ? req.params : commonParamWordlist).filter(
        n => /^[A-Za-z0-9_.\-[\]]{1,64}$/.test(n) && !hasForbiddenProtoSegment(n),
      ),
    ),
  ]
  recordTruncation('param_candidates', maxParamCandidates, validNames.length)
  const names = validNames.slice(0, maxParamCandidates)
  tally.candidates = names.length
  const batchSize = Math.max(10, Math.min(req.batchSize ?? 25, 25))
  const method: HttpMethod =
    location === 'json' || location === 'form' || location === 'xml' || location === 'graphql_var'
      ? 'POST'
      : 'GET'

  const values = new Map<string, string>(names.map(n => [n, `gv${randToken(8)}`]))
  const shape: ParamProbeShape = { req, origin, method, basePath, location, values }
  const build = (subset: readonly string[]): BrokerHttpRequest =>
    buildParamProbeRequest(shape, subset)

  const baseA = await runner.send(build([]))
  if (!baseA.ok)
    throw new StopProbe(
      (runner.stopReason ??= baseA.kind === 'approval' ? 'approval_required' : 'denied'),
    )
  const baseB = await runner.send(build([]))
  const controlName = `gcal${randToken(6)}`
  values.set(controlName, `gv${randToken(8)}`)
  const unknownControl = await runner.send(build([controlName]))
  if (!baseB.ok || !unknownControl.ok) throw new BrokerDenied('Baseline requests failed.')
  runner.stage(baseA.ex)
  const deterministic = baseA.ex.bodySha256 === baseB.ex.bodySha256
  const noise = deterministic ? 1 : responseSimilarity(baseA.ex.body, baseB.ex.body)
  const echoesQuery =
    unknownControl.ex.status !== baseA.ex.status ||
    (unknownControl.ex.bodySha256 !== baseA.ex.bodySha256 &&
      responseSimilarity(baseA.ex.body, unknownControl.ex.body) < Math.min(noise, 0.995))
  if (echoesQuery)
    notes.push(
      'Endpoint response changes for unknown parameters (query echo); body-diff signals suppressed, status changes still count.',
    )
  const reference = echoesQuery ? baseA.ex : unknownControl.ex
  tally.baselineSignature = `${reference.status}:${reference.bodyBytes}:${sha8(reference.body)}${deterministic ? '' : ':dynamic'}`

  const changed = (ex: BrokerExchangeResult): boolean => {
    if (ex.status !== reference.status) return true
    if (echoesQuery) return false
    if (ex.bodySha256 === reference.bodySha256) return false
    if (deterministic) return true
    return responseSimilarity(reference.body, ex.body) < Math.max(0, noise - 0.02)
  }

  const resolveChunk = async (subset: string[]): Promise<void> => {
    const res = await runner.send(build(subset))
    if (!res.ok) {
      if (res.kind === 'approval') runner.stop('approval_required')
      return
    }
    const ex = res.ex
    if (!echoesQuery) {
      for (const n of subset) {
        if (ex.body.includes(values.get(n)!)) {
          anomalies.push({
            kind: 'param',
            path: basePath,
            method,
            status: ex.status,
            classification: 'reflected_param',
            param: n,
            reasons: ['probe value reflected in response'],
            exchangeId: runner.stage(ex),
          })
        }
      }
    }
    if (!changed(ex)) return
    if (subset.length === 1) {
      if (!anomalies.some(a => a.param === subset[0] && a.classification === 'param_effect')) {
        anomalies.push({
          kind: 'param',
          path: basePath,
          method,
          status: ex.status,
          classification: 'param_effect',
          param: subset[0],
          mediaType: ex.mediaType,
          bodyBytes: ex.bodyBytes,
          reasons: [`response diverged from baseline when "${subset[0]}" was supplied`],
          bodyPreview: previewOf(ex),
          exchangeId: runner.stage(ex),
        })
      }
      return
    }
    const mid = Math.ceil(subset.length / 2)
    await resolveChunk(subset.slice(0, mid))
    await resolveChunk(subset.slice(mid))
  }

  const chunks: string[][] = []
  for (let i = 0; i < names.length; i += batchSize) chunks.push(names.slice(i, i + batchSize))
  await runner.pool(chunks, resolveChunk)
}
