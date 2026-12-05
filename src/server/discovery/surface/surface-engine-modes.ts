import type { HttpMethod } from '../../../domain.ts'
import {
  classify,
  calibrateOrigin,
  matchesBaseline,
  previewOf,
} from './surface-engine-calibration.ts'
import { safeProbePath } from './surface-engine-runner.ts'
import type { SurfaceModeContext, SurfaceWordlistName } from './surface-engine-types.ts'

export const maxWorkerPaths = 500

/** probe_surface `paths` mode: worker paths + named wordlists, filtered against SPA catch-all calibration. */
export async function probeSurfacePaths(
  ctx: SurfaceModeContext,
  surfaceWordlists: Readonly<Record<SurfaceWordlistName, readonly string[]>>,
): Promise<void> {
  const { req, origin, max, runner, anomalies, notes, recordTruncation, tally } = ctx
  const wordlists = req.wordlists?.length
    ? req.wordlists
    : (Object.keys(surfaceWordlists) as SurfaceWordlistName[])
  const rawPaths = req.paths ?? []
  const supplied = rawPaths.slice(0, maxWorkerPaths).filter(safeProbePath)
  if (rawPaths.length > maxWorkerPaths) {
    notes.push(`Only the first ${maxWorkerPaths} worker paths were used.`)
    recordTruncation('worker_paths', maxWorkerPaths, rawPaths.length)
  }
  const merged: string[] = [...supplied]
  for (const name of wordlists) {
    const list = surfaceWordlists[name]
    if (list) merged.push(...list)
  }
  const uniqueCandidates = [...new Set(merged)].filter(p => (p.split('?')[0] || '/') !== '/')
  const candidateCap = Math.max(0, max - 2)
  recordTruncation('path_candidates', candidateCap, uniqueCandidates.length)
  const candidateList = uniqueCandidates.slice(0, candidateCap)
  tally.candidates = candidateList.length

  const cal = await calibrateOrigin(runner, origin)
  tally.calibration = cal
  tally.baselineSignature = cal.signature
  if (!cal.ok) notes.push('Calibration failed; only status-based suppression is active.')

  await runner.pool(candidateList, async path => {
    const res = await runner.send({ origin, method: 'GET', pathAndQuery: path })
    if (!res.ok) return
    const ex = res.ex
    if (matchesBaseline(cal, ex, path)) {
      tally.suppressedAsBaseline += 1
      return
    }
    if (ex.status === 404 || ex.status === 410) {
      tally.suppressedNotFound += 1
      return
    }
    anomalies.push({
      kind: 'path',
      path,
      method: 'GET',
      status: ex.status,
      classification: classify(ex.status),
      mediaType: ex.mediaType,
      bodyBytes: ex.bodyBytes,
      reasons: [`status ${ex.status} differs from calibrated catch-all (${cal.signature})`],
      bodyPreview: previewOf(ex),
      exchangeId: runner.stage(ex),
    })
  })
}

/** probe_surface `methods` mode over pre-bounded endpoints: GET baseline vs. each requested verb. */
export async function probeSurfaceMethods(
  ctx: SurfaceModeContext,
  endpoints: readonly string[],
): Promise<void> {
  const { req, origin, runner, anomalies, tally } = ctx
  const methods = [
    ...new Set<HttpMethod>(req.methods?.length ? req.methods : ['GET', 'HEAD', 'OPTIONS']),
  ]
  tally.candidates = endpoints.length * methods.length
  await runner.pool(endpoints, async path => {
    const baseline = await runner.send({ origin, method: 'GET', pathAndQuery: path })
    const baseStatus = baseline.ok ? baseline.ex.status : null
    if (baseline.ok) runner.stage(baseline.ex)
    for (const method of methods) {
      if (method === 'GET') continue
      const res = await runner.send({ origin, method, pathAndQuery: path })
      if (!res.ok) {
        if (res.kind === 'approval') {
          anomalies.push({
            kind: 'method',
            path,
            method,
            status: 0,
            classification: 'method_accepted',
            approvalRequired: true,
            reasons: [`${method} requires Tier 3 operator approval before it can be tested`],
          })
        }
        continue
      }
      const ex = res.ex
      const allow = ex.respHeaders.allow
      if (method === 'OPTIONS' && allow && /\b(?:PUT|DELETE|PATCH|TRACE|CONNECT)\b/i.test(allow)) {
        anomalies.push({
          kind: 'method',
          path,
          method,
          status: ex.status,
          classification: 'allow_header',
          allow,
          reasons: [`Allow header advertises unsafe methods: ${allow}`],
          exchangeId: runner.stage(ex),
        })
      }
      const readOnly = method === 'HEAD' || method === 'OPTIONS'
      if (!readOnly && ex.status < 400) {
        anomalies.push({
          kind: 'method',
          path,
          method,
          status: ex.status,
          classification: 'method_accepted',
          reasons: [`${method} returned ${ex.status} (GET baseline ${baseStatus ?? 'n/a'})`],
          bodyPreview: previewOf(ex),
          exchangeId: runner.stage(ex),
        })
      } else if (
        method === 'HEAD' &&
        baseStatus !== null &&
        ex.status !== baseStatus &&
        ex.status !== 405 &&
        ex.status !== 404
      ) {
        anomalies.push({
          kind: 'method',
          path,
          method,
          status: ex.status,
          classification: classify(ex.status),
          reasons: [`HEAD status ${ex.status} differs from GET status ${baseStatus}`],
          exchangeId: runner.stage(ex),
        })
      }
    }
  })
}
