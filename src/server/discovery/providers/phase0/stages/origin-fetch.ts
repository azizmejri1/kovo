import {
  BrokerCircuitOpen,
  BrokerDenied,
  type BrokerExchangeResult,
} from '../../../../boundary/transport/broker.ts'
import {
  PHASE0_DEAD_HOST_THRESHOLD,
  PHASE0_EDGE_WALL_THRESHOLD,
  PHASE0_INNER_CONCURRENCY,
  PHASE0_ORIGIN_DOWN_STATUSES,
  isHtmlLikeResponse,
} from '../origin-runtime.ts'
import type { Phase0OriginCtx, Phase0RequestLane, Phase0RunCtx } from '../context.ts'
import { enqueuePrioritizedJsChunk } from '../../../nextjs-server-actions.ts'
import { noteRouteParamBody } from '../../../next-route-param-bodies.ts'
import { RESOURCE_STATIC_ASSET_RE } from '../../../../resource-harvest.ts'
import { extractAssetReferences, normalizeDiscoveryTemplate } from '../js-harvest.ts'
import {
  bodyStructuralSignature,
  isSoftNotFound,
  type SoftNotFoundCalibration,
} from '../param-provenance.ts'
import type { EdgeProtectedOriginRecord } from '../types.ts'
import { buildSoft404ProbePaths } from '../../../../boundary/browser/scoped-browser.ts'
import { runBoundedPool } from '../../phase0-concurrency.ts'
import { isLogoutPath } from '../../../../boundary/transport/session-destructive-path.ts'

const isStaticAssetExchange = (pathAndQuery: string): boolean =>
  pathAndQuery.startsWith('/_next/static/') || RESOURCE_STATIC_ASSET_RE.test(pathAndQuery)

export function phase0OriginSafeGet(run: Phase0RunCtx, oc: Phase0OriginCtx): void {
  const { classifyEdgeProtectionWallResponse } = run.host
  const {
    signal,
    perOriginCap,
    navOverflow,
    prepassCeiling,
    grant,
    broker,
    runId,
    params,
    requestTimeoutMs,
    storage,
    scopeRevision,
  } = run
  const {
    origin,
    probedPaths,
    edgeWallDistinctPaths,
    noteDiscoveryResponse,
    isPersonaWideAuthInvalidation,
    rejectedPersonas,
    nextUsablePersona,
  } = oc
  const safeGet = async (
    pathAndQuery: string,
    opts?: {
      method?: 'GET' | 'POST'
      body?: string
      headers?: Record<string, string>
      persona?: string
      anonymous?: boolean
      followRedirects?: boolean
      /** Navigation seeds may use a small bounded overflow lane so earlier discovery probes
       *  cannot starve link-only HTML routes. */
      exceedCap?: boolean
      /** Dedicated stage lane: its own request ceiling replaces the per-origin cap (still counted in `originUsed`). */
      lane?: Phase0RequestLane
    },
  ): Promise<BrokerExchangeResult | null> => {
    if (oc.originHalted || signal.aborted) return null
    const effectiveCap = opts?.exceedCap ? perOriginCap + navOverflow : perOriginCap
    if (opts?.lane ? opts.lane.used >= opts.lane.ceiling : oc.originUsed >= effectiveCap)
      return null
    if (run.requestsUsed >= prepassCeiling) {
      run.prepassBlocked += 1
      return null
    }
    if (!grant.canRead(origin)) {
      oc.originHalted = true
      run.stoppedReason = 'scope_revoked'
      return null
    }
    const method = opts?.method ?? 'GET'
    const persona = opts?.anonymous ? undefined : (opts?.persona ?? oc.discoveryPersona)
    // Never self-revoke a discovery persona: an authenticated logout kills its session for the whole scan.
    if (persona && isLogoutPath(pathAndQuery)) return null
    const dedupeKey = `${method} ${persona ?? ''} ${pathAndQuery}`
    if (probedPaths.has(dedupeKey)) return null
    probedPaths.add(dedupeKey)
    if (opts?.lane) opts.lane.used += 1
    oc.originUsed += 1
    run.requestsUsed += 1
    try {
      const ex = await broker.executeHttp(
        {
          origin,
          method,
          pathAndQuery,
          headers: opts?.headers,
          body: opts?.body,
          ...(persona ? { persona } : {}),
          followRedirects: opts?.followRedirects ?? method === 'GET',
          runId,
          assignmentId: params.assignmentId,
          timeoutMs: requestTimeoutMs,
        },
        grant,
        signal,
      )
      if (persona) run.authRequests += 1
      const edgeWall = classifyEdgeProtectionWallResponse(ex)
      if (edgeWall && oc.nonEdgeWallResponses === 0) {
        const bareProbePath = (pathAndQuery.split('?')[0] || '/').replace(/\/+$/, '') || '/'
        edgeWallDistinctPaths.add(bareProbePath)
        oc.edgeWallMatch ??= { ...edgeWall, status: ex.status }
        if (edgeWallDistinctPaths.size >= PHASE0_EDGE_WALL_THRESHOLD) {
          oc.originHalted = true
          oc.edgeProtectedRecord ??= {
            origin,
            vendor: oc.edgeWallMatch.vendor,
            reason: oc.edgeWallMatch.reason,
            status: oc.edgeWallMatch.status,
            probesObserved: edgeWallDistinctPaths.size,
            requestsUsed: oc.originUsed,
            evidence: oc.edgeWallMatch.evidence,
          }
        }
      } else if (!edgeWall) {
        oc.nonEdgeWallResponses += 1
      }
      if (ex.status < 500) {
        oc.healthyResponses += 1
        oc.consecutiveDeadResponses = 0
        if (!edgeWall && isHtmlLikeResponse(ex.status, ex.mediaType, ex.body)) {
          oc.htmlResponsesObserved += 1
        }
      } else if (PHASE0_ORIGIN_DOWN_STATUSES.has(ex.status)) {
        oc.consecutiveDeadResponses += 1
        if (
          oc.healthyResponses === 0 &&
          oc.consecutiveDeadResponses >= PHASE0_DEAD_HOST_THRESHOLD
        ) {
          oc.originHalted = true
          oc.deadHostReason ??= `origin_down_http_${ex.status}`
        }
      }
      noteDiscoveryResponse(ex)
      // Structural App Router `[param]` candidates (RSC flight / JSON / href ids) for post-harvest page seeding.
      // Static bundles / sourcemaps (`.js.map` is served as JSON) carry i18n dictionaries, never session ids.
      if (
        ex.status >= 200 &&
        ex.status < 300 &&
        /html|json|x-component/i.test(ex.mediaType) &&
        !isStaticAssetExchange(ex.finalPathAndQuery ?? ex.pathAndQuery)
      )
        noteRouteParamBody(oc, ex.body)
      params.onExchange?.(ex)
      // Cross-persona object-ID harvesting runs for Phase-0 HTTP (authenticated and unauth alike).
      storage.trackExchangeResources({
        runId,
        scopeRevision,
        exchange: ex,
        source: 'surface_probe',
      })
      return ex
    } catch (err) {
      if (err instanceof BrokerCircuitOpen) {
        if (err.scope === 'route') return null // route breaker: skip only this (method, route[, action]); origin continues
        oc.originHalted = true
        if (!run.stoppedReason) run.stoppedReason = 'circuit_open'
        return null
      }
      if (err instanceof BrokerDenied) {
        if (!grant.canRead(origin)) {
          oc.originHalted = true
          run.stoppedReason = 'scope_revoked'
          return null
        }
        if (persona) {
          // Only retire a persona for the origin on genuine persona-wide auth invalidation
          // (revoked/expired/not-registered/disallowed-for-origin). On any single-request denial
          // (e.g., route policy or single-endpoint session restriction), keep `discoveryPersona`
          // intact for subsequent requests and fall back to anonymous ONLY for this request.
          if (isPersonaWideAuthInvalidation(err.message)) {
            rejectedPersonas.add(persona)
            if (oc.discoveryPersona === persona) {
              oc.discoveryPersona = nextUsablePersona()
            }
          }
          return safeGet(pathAndQuery, { ...opts, anonymous: true })
        }
        return null
      }
      if (!signal.aborted) {
        oc.consecutiveDeadResponses += 1
        if (
          oc.healthyResponses === 0 &&
          oc.consecutiveDeadResponses >= PHASE0_DEAD_HOST_THRESHOLD
        ) {
          oc.originHalted = true
          const errMsg = err instanceof Error ? err.message : String(err)
          oc.deadHostReason ??= /timeout|abort/i.test(errMsg)
            ? 'transport_timeout'
            : 'transport_error'
        }
      }
      return null
    }
  }
  oc.safeGet = safeGet
}

export function phase0OriginQueues(run: Phase0RunCtx, oc: Phase0OriginCtx): void {
  const { sanitizePathCandidate, STATIC_ASSET_RE } = run.host
  const {
    perOriginCap,
    edgeProtectedOrigins,
    storage,
    runId,
    emitPhase0Stage,
    hostsTotal,
    skippedDeadHosts,
  } = run
  const {
    origin,
    discoveredTemplates,
    MAX_DISCOVERED_TEMPLATES,
    discoveredCandidatePaths,
    MAX_CANDIDATE_PATHS,
    jsQueue,
    jsCursor,
    MAX_JS_QUEUE,
    jsPageByScript,
    queueJsonDoc,
  } = oc
  // Queue a read-only route harvested from a route map, OpenAPI document, JS bundle or navigation
  // payload for a bounded confirmation probe. Templated routes are kept apart so they are probed
  // with concrete ids harvested from their collection, never with a placeholder literal.
  const queueDiscoveredRoute = (method: string, rawPath: string): void => {
    const verb = method.toUpperCase()
    if (verb !== 'GET' && verb !== 'HEAD') return
    const bare = rawPath.trim()
    const clean =
      bare.startsWith('/') && !bare.startsWith('//') && !/[\r\n\0\\]/.test(bare)
        ? bare.split('?')[0] || '/'
        : sanitizePathCandidate(rawPath, origin)
    if (!clean || STATIC_ASSET_RE.test(clean)) return
    if (/[:{}[\]]/.test(clean.split('?')[0] ?? '')) {
      const template = normalizeDiscoveryTemplate(clean)
      if (!discoveredTemplates.includes(template)) {
        oc.templatesObserved += 1
        if (discoveredTemplates.length < MAX_DISCOVERED_TEMPLATES) {
          discoveredTemplates.push(template)
          // The collection that produces ids for the detail route is worth probing on its own.
          const base = template.replace(/\/:[A-Za-z_][A-Za-z0-9_-]*.*$/, '')
          if (base && base !== template && !/[:{}[\]]/.test(base)) queueDiscoveredRoute('GET', base)
        }
      }
      return
    }
    if (discoveredCandidatePaths.includes(clean)) return
    oc.candidatePathsObserved += 1
    if (discoveredCandidatePaths.length >= MAX_CANDIDATE_PATHS) return
    discoveredCandidatePaths.push(clean)
  }
  oc.queueDiscoveredRoute = queueDiscoveredRoute

  const queueJsChunk = (specifier: string, fromPath = '/') => {
    const clean = sanitizePathCandidate(specifier, `${origin}${fromPath}`)
    if (!clean || STATIC_ASSET_RE.test(clean)) return
    if (!/\.(?:m?js|jsx|ts|tsx)(?:\?|$)/i.test(clean)) return
    if (jsQueue.includes(clean)) return
    oc.jsQueueObserved += 1
    enqueuePrioritizedJsChunk(jsQueue, clean, jsCursor.i, MAX_JS_QUEUE)
  }
  oc.queueJsChunk = queueJsChunk
  /** Queue a page's scripts + JS assets attributed to `page` (first page wins for shared chunks). */
  const queuePageAssets = (scripts: readonly string[], body: string, page: string) => {
    for (const sc of scripts) {
      queueJsChunk(sc, page)
      if (!jsPageByScript.has(sc)) jsPageByScript.set(sc, page)
    }
    for (const asset of extractAssetReferences(body))
      if (/\.json(?:$|[?#])/i.test(asset)) queueJsonDoc(asset)
      else queueJsChunk(asset, page)
  }
  oc.queuePageAssets = queuePageAssets

  const softNotFoundResponse = (ex: BrokerExchangeResult): boolean =>
    ex.status >= 200 &&
    ex.status < 300 &&
    Boolean(oc.softCalibration && isSoftNotFound(oc.softCalibration, ex))
  oc.softNotFoundResponse = softNotFoundResponse

  // 2a. Standard seed probes. Reserve a small slice of the per-origin cap for JS chunk
  // harvesting, otherwise a long seed list can starve the bundles that carry XHR/route evidence.
  const jsReserve = perOriginCap > 4 ? Math.min(4, Math.floor(perOriginCap / 3)) : 0
  oc.jsReserve = jsReserve
  const seedBudget = Math.max(1, perOriginCap - jsReserve)
  oc.seedBudget = seedBudget

  const shortCircuitIfDeadHost = (): boolean => {
    if (!oc.originHalted) return false
    if (oc.edgeProtectedRecord) {
      const record: EdgeProtectedOriginRecord = {
        ...oc.edgeProtectedRecord,
        requestsUsed: oc.originUsed,
      }
      edgeProtectedOrigins.push(record)
      storage.event(
        runId,
        'phase0.edge_protected',
        `Origin ${origin} returned uniform edge-protection wall (${record.vendor}; HTTP ${record.status} across ${record.probesObserved} distinct paths); quarantined.`,
        { ...record },
      )
      run.hostsDone += 1
      emitPhase0Stage(
        'host_fingerprint',
        `Quarantined edge-protected host ${origin} (${record.vendor}; ${oc.originUsed} reqs) (${run.hostsDone}/${hostsTotal}).`,
        {
          origin,
          hostsDone: run.hostsDone,
          hostsTotal,
          force: true,
        },
      )
      return true
    }
    if (!oc.deadHostReason) return false
    skippedDeadHosts.push({ origin, reason: oc.deadHostReason, requestsUsed: oc.originUsed })
    run.hostsDone += 1
    emitPhase0Stage(
      'host_fingerprint',
      `Skipped dead/unreachable host ${origin} (${oc.deadHostReason}; ${oc.originUsed} reqs) (${run.hostsDone}/${hostsTotal}).`,
      {
        origin,
        hostsDone: run.hostsDone,
        hostsTotal,
        force: true,
        skippedDeadHost: true,
        deadHostReason: oc.deadHostReason,
      },
    )
    return true
  }
  oc.shortCircuitIfDeadHost = shortCircuitIfDeadHost
}

export async function phase0OriginSeedRoot(
  run: Phase0RunCtx,
  oc: Phase0OriginCtx,
): Promise<boolean | void> {
  const { perOriginCap, signal, storage, runId } = run
  const {
    seedBudget,
    origin,
    probedPaths,
    processRootSurface,
    safeGet,
    orderedOriginPersonas,
    personaForOrigin,
    shortCircuitIfDeadHost,
  } = oc
  // 2a-root. Fetch or recover site root `GET /` first so dead/525 hosts are detected alongside
  // soft-404 calibration in <= 3 requests before spending seed, JS, template, or browser budget.
  if (!oc.originHalted && oc.originUsed < perOriginCap && !signal.aborted && seedBudget >= 1) {
    let recoveredRoot = false
    try {
      // On crash recovery, reuse any already-recorded GET / for this (runId, origin) so the
      // baseline is never duplicated across SIGKILL + resume. Scope revisions can advance while
      // paused, so the revision is intentionally not part of the reuse key; the live grant still
      // gates whether the origin may be read.
      const prior = storage.client
        .prepare(
          `SELECT status, media_type AS mediaType, resp_headers AS respHeadersJson, body_preview AS bodyPreview
         FROM broker_exchanges
         WHERE run_id = ? AND origin = ? AND method = 'GET' AND path_and_query = '/'
         ORDER BY created_at ASC LIMIT 1`,
        )
        .get(runId, origin) as
        | {
            status: number
            mediaType: string
            respHeadersJson: string
            bodyPreview: string
          }
        | undefined
      if (prior) {
        // Match safeGet's dedupe key (`METHOD persona path`) so the navigation pass does not
        // re-fetch the recovered baseline route on resume. Keep the legacy key too.
        probedPaths.add(`GET ${oc.discoveryPersona ?? ''} /`)
        probedPaths.add('GET /')
        let headersObj: Record<string, string> = {}
        try {
          headersObj = JSON.parse(prior.respHeadersJson) as Record<string, string>
        } catch {
          /* ignore */
        }
        await processRootSurface(
          prior.status,
          prior.mediaType ?? '',
          headersObj,
          prior.bodyPreview ?? '',
          true,
        )
        recoveredRoot = true
      }
    } catch {
      /* fall through to live GET / */
    }
    if (!recoveredRoot) {
      let rootEx = await safeGet('/')
      if (
        rootEx &&
        (rootEx.status === 401 || rootEx.status === 403) &&
        orderedOriginPersonas.length
      ) {
        for (const handle of orderedOriginPersonas) {
          if (!personaForOrigin(handle)) continue
          if (oc.originHalted || oc.originUsed >= perOriginCap) break
          rootEx = await safeGet('/', { persona: handle })
          if (rootEx && rootEx.status < 400) break
        }
      }
      if (rootEx && !(oc.edgeWallMatch && oc.nonEdgeWallResponses === 0)) {
        await processRootSurface(
          rootEx.status,
          rootEx.mediaType,
          rootEx.respHeaders,
          rootEx.body,
          false,
        )
      }
    }
  }

  // 2a-cal. Per-origin soft-404 / SPA catch-all calibration with several unmatched paths at
  // different depths (root-only calibration misses nested API catch-alls). When the root already
  // answered healthily, run calibration probes concurrently; when root failed/timed out/525'd,
  // probe sequentially so dead hosts halt at exactly PHASE0_DEAD_HOST_THRESHOLD (3) requests.
  if (!oc.originHalted && !signal.aborted && oc.originUsed + 1 < perOriginCap) {
    const cal: SoftNotFoundCalibration = {
      statuses: [],
      mediaTypes: [],
      lengths: [],
      signatures: [],
    }
    const probeCount = Math.min(3, Math.max(1, perOriginCap - oc.originUsed - 1))
    const calPaths = buildSoft404ProbePaths(probeCount)
    const calConcurrency =
      oc.healthyResponses > 0 && !(oc.edgeWallMatch && oc.nonEdgeWallResponses === 0)
        ? Math.min(PHASE0_INNER_CONCURRENCY, calPaths.length)
        : 1
    await runBoundedPool(
      calPaths,
      calConcurrency,
      async probePath => {
        if (oc.originHalted || signal.aborted || oc.originUsed >= perOriginCap) return
        const ex = await safeGet(probePath)
        if (!ex) return
        cal.statuses.push(ex.status)
        cal.mediaTypes.push(ex.mediaType)
        cal.lengths.push(ex.body.length)
        cal.signatures.push(bodyStructuralSignature(ex.body))
      },
      () => oc.originHalted || signal.aborted || oc.originUsed >= perOriginCap,
    )
    if (cal.statuses.length > 0) oc.softCalibration = cal
  }

  if (shortCircuitIfDeadHost()) return true
}
