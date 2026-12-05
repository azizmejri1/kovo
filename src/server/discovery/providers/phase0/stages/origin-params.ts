/**
 * Per-origin parameter discovery stage (bounded read-only sensitivity differential).
 */
import { probeSurface } from '../../../../surface-engine.ts'
import type { Phase0OriginCtx, Phase0RunCtx } from '../context.ts'
import { CSRF_PARAM_RE, OBJECT_ID_PARAM_RE, normalizeDiscoveryTemplate } from '../js-harvest.ts'
import {
  deriveResponseFieldParams,
  orderDiscoveredParams,
  paramCandidatesFromRedirect,
} from '../param-discovery.ts'
import { paramProvenanceOfSource, paramSourceSensitivityPassed } from '../param-provenance.ts'

export async function phase0OriginParamDiscovery(
  run: Phase0RunCtx,
  oc: Phase0OriginCtx,
): Promise<void> {
  const {
    PARAM_DISCOVERY_ACTIVE_CAP,
    STATIC_ASSET_RE,
    capParamProbeNames,
    deleteDeadInferredParam,
  } = run.host
  const {
    signal,
    storage,
    runId,
    perOriginCap,
    grant,
    params,
    broker,
    paramSensitivity,
    dynamicParams,
    scopeRevision,
  } = run
  const { readPaged, paramEvidence, origin, noteDiscoveryResponse } = oc
  // 2f-bis. Parameter discovery from crawl evidence. A held-out surface can randomize the search
  // parameter name so it never appears verbatim in a link or a declaration. Recon attaches the
  // names its own evidence supports (response field echo, same-origin redirect query, bundle/AST
  // literal, route vocabulary) with an explicit provenance tag, then runs a bounded paired
  // control-vs-probe sensitivity check on inferred names. A name the target demonstrably reads is
  // kept as `inferred_*:sensitive` (never `observed`, never a confirmation); a dead literal is
  // dropped so it cannot inflate probe queues.
  const PARAM_DISCOVERY_RISK_BONUS = 15
  let activeParamProbes = 0
  for (const ep of readPaged(
    'param_discovery',
    rows =>
      rows.filter(
        row =>
          row.method.toUpperCase() === 'GET' &&
          !/[:{}[\]]/.test(row.pathTemplate.split('?')[0] ?? '/'),
      ).length,
  )) {
    if (oc.originHalted || signal.aborted) break
    if (ep.method.toUpperCase() !== 'GET') continue
    const bare = ep.pathTemplate.split('?')[0] || '/'
    if (
      !bare.startsWith('/') ||
      bare === '/' ||
      /[:{}[\]]/.test(bare) ||
      STATIC_ASSET_RE.test(bare)
    )
      continue
    const evidence =
      paramEvidence.get(ep.pathTemplate) ?? paramEvidence.get(normalizeDiscoveryTemplate(bare))
    const existingParams = storage.listEndpointParams(runId, ep.id)
    const existing = new Set(existingParams.map(param => `${param.name}|${param.location}`))
    const candidates = orderDiscoveredParams([
      ...(evidence ? deriveResponseFieldParams(bare, evidence.fields, 'GET') : []),
      ...(evidence ? paramCandidatesFromRedirect(evidence.redirectQuery) : []),
    ]).filter(candidate => !existing.has(`${candidate.name}|${candidate.location}`))
    const inferredExisting = existingParams.filter(
      param => paramProvenanceOfSource(param.source) !== 'observed' && param.location === 'query',
    )
    if (candidates.length === 0 && inferredExisting.length === 0) continue

    // Sensitivity check: one bounded paired differential decides which inferred names the target
    // actually reads. Limited to a handful of routes per origin and never a mutating request.
    const probeNames = capParamProbeNames([
      ...new Set([
        ...candidates
          .filter(candidate => candidate.location === 'query')
          .map(candidate => candidate.name),
        ...inferredExisting.map(param => param.name),
      ]),
    ])
    let checked = false
    let verified = new Set<string>()
    if (
      probeNames.length > 0 &&
      activeParamProbes < PARAM_DISCOVERY_ACTIVE_CAP &&
      oc.originUsed + 6 < perOriginCap &&
      grant.canRead(origin)
    ) {
      activeParamProbes += 1
      checked = true
      try {
        const discovery = await probeSurface(
          {
            origin,
            mode: 'params',
            basePath: bare,
            params: probeNames,
            paramLocation: 'query',
            methods: ['GET'],
            ...(oc.discoveryPersona ? { persona: oc.discoveryPersona } : {}),
            maxRequests: Math.max(4, Math.min(12, perOriginCap - oc.originUsed - 1)),
            onExchange: ex => {
              oc.originUsed += 1
              run.requestsUsed += 1
              noteDiscoveryResponse(ex)
              return params.onExchange?.(ex)
            },
          },
          broker,
          grant,
          signal,
        )
        verified = new Set(
          discovery.anomalies
            .filter(anomaly => anomaly.kind === 'param' && typeof anomaly.param === 'string')
            .map(anomaly => String(anomaly.param)),
        )
      } catch {
        /* differential discovery is best-effort */
      }
    }
    if (checked) {
      paramSensitivity.checked += probeNames.length
      paramSensitivity.passed += probeNames.filter(name => verified.has(name)).length
      paramSensitivity.dropped += probeNames.filter(name => !verified.has(name)).length
    }

    let attached = 0
    for (const candidate of candidates) {
      const provenance = paramProvenanceOfSource(candidate.source)
      // Wire-observed redirect query parameters (`observed:redirect_query`) are always retained;
      // sensitivity checking only prunes unverified inferred candidates.
      if (checked && provenance !== 'observed' && !verified.has(candidate.name)) continue // dead literal: do not queue it
      const source =
        verified.has(candidate.name) && checked ? `${provenance}:sensitive` : candidate.source
      storage.upsertEndpointParam({
        runId,
        endpointId: ep.id,
        name: candidate.name,
        location: candidate.location,
        inferredType: candidate.location === 'query' ? 'string' : null,
        isCsrf: CSRF_PARAM_RE.test(candidate.name),
        isObjectId: OBJECT_ID_PARAM_RE.test(candidate.name),
        source,
      })
      dynamicParams.add(candidate.name)
      run.paramsDiscovered += 1
      attached += 1
    }
    for (const param of inferredExisting) {
      if (checked && !verified.has(param.name)) {
        // Dead inferred literal from the crawl: remove it rather than inflate the probe queue.
        deleteDeadInferredParam(storage, runId, ep.id, param)
        continue
      }
      if (checked && verified.has(param.name) && !paramSourceSensitivityPassed(param.source)) {
        const provenance = paramProvenanceOfSource(param.source)
        storage.upsertEndpointParam({
          runId,
          endpointId: ep.id,
          name: param.name,
          location: param.location,
          inferredType: param.inferredType,
          isCsrf: param.isCsrf,
          isObjectId: param.isObjectId,
          source: `${provenance}:sensitive`,
        })
        attached += 1
      }
    }
    const hasSensitive = checked
      ? verified.size > 0
      : existingParams.some(param => paramSourceSensitivityPassed(param.source))
    if (hasSensitive) {
      // A sensitivity-checked reading parameter is the strongest injectable-surface signal recon
      // can produce; rank the route accordingly (upsert keeps the maximum risk score). This is
      // still only a hypothesis seed: the floor's differential and verifyReceipt must confirm.
      storage.upsertEndpoint({
        runId,
        scopeRevision,
        origin,
        method: ep.method,
        pathTemplate: ep.pathTemplate,
        source: ep.source,
        riskScore: Math.min(100, ep.riskScore + PARAM_DISCOVERY_RISK_BONUS),
      })
    }
  }
}
