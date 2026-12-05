/**
 * Per-origin stateful probes and runtime API dependency stages.
 */
import { createHash } from 'node:crypto'
import { mergeTechTags, techTagsFromResponse } from '../../../../../templates/tech-tags.ts'
import { normalizeRouteTemplate } from '../../../../core/url/route-template.ts'
import { classifySurface } from '../../../../invariant-synthesizer.ts'
import {
  classifyStructuralFieldEdgeKind,
  type ResponseSignalEdgeKind,
} from '../../../../resource-harvest.ts'
import { parseGraphqlIntrospection } from '../../../../surface-engine.ts'
import type { Phase0OriginCtx, Phase0RunCtx } from '../context.ts'
import { safeExtractHtmlInWorker } from '../declared-surface.ts'
import {
  CSRF_PARAM_RE,
  OBJECT_ID_PARAM_RE,
  hasPrototypePollutionSegment,
  normalizeDiscoveryTemplate,
} from '../js-harvest.ts'
import { extractXmlHintTags } from '../js-params.ts'
import { buildRuntimeGraphqlCatalogFromSchema } from '../runtime-catalogs.ts'

export async function phase0OriginStatefulProbes(
  run: Phase0RunCtx,
  oc: Phase0OriginCtx,
): Promise<void> {
  const { XMLISH_PATH_RE, capGraphqlRootArgs, capStatefulHtmlLinks, capXmlCandidates } = run.host
  const {
    signal,
    grant,
    perOriginCap,
    storage,
    runId,
    dynamicParams,
    mergeRuntimeGraphqlCatalog,
    techFingerprint,
    dynamicPaths,
  } = run
  const {
    origin,
    readPaged,
    safeGet,
    recordEndpoint,
    orderedOriginPersonas,
    personaForOrigin,
    tagVisibility,
    queuePageAssets,
    discoveredCandidatePaths,
    navSeeds,
  } = oc
  // 2d-ter. XML-accepting surface discovery: xml-ish routes frequently only reveal their element
  // schema in a parse-error response. Send a benign probe document and learn the expected element.
  const xmlish = XMLISH_PATH_RE
  if (!oc.originHalted && !signal.aborted && grant.canRead(origin)) {
    const known = readPaged(
      'xml_surface',
      rows =>
        rows.filter(e => xmlish.test(e.pathTemplate) && !/\{|\/:|\[/.test(e.pathTemplate)).length,
    )
    const xmlCandidates = capXmlCandidates(
      [...new Set(known.map(e => e.pathTemplate))].filter(
        p => xmlish.test(p) && !/\{|\/:|\[/.test(p),
      ),
    )
    for (const xmlPath of xmlCandidates) {
      if (oc.originUsed >= perOriginCap - 2) break
      const xmlEx = await safeGet(xmlPath, {
        method: 'POST',
        headers: { 'Content-Type': 'application/xml' },
        body: '<?xml version="1.0" encoding="UTF-8"?><kovo><probe>kovo-shape</probe></kovo>',
      })
      if (
        !xmlEx ||
        xmlEx.status === 404 ||
        xmlEx.status === 405 ||
        xmlEx.status === 415 ||
        xmlEx.status === 501
      )
        continue
      const xmlEp = recordEndpoint('POST', xmlPath, 'surface_probe')
      if (xmlEx.status >= 400) {
        const tags = extractXmlHintTags(xmlEx.body)
        const learned = tags[tags.length - 1]
        if (learned) {
          storage.upsertEndpointParam({
            runId,
            endpointId: xmlEp.id,
            name: learned,
            location: 'xml',
            isCsrf: CSRF_PARAM_RE.test(learned),
            isObjectId: OBJECT_ID_PARAM_RE.test(learned),
            source: 'phase0_xml',
          })
          dynamicParams.add(learned)
          run.paramsDiscovered += 1
        }
      }
    }
  }

  // 2d-ter. GraphQL argument discovery from live introspection so variable-level injection probes
  // can be formed for root fields that accept user arguments.
  if (
    !oc.originHalted &&
    !signal.aborted &&
    grant.canRead(origin) &&
    oc.originUsed < perOriginCap - 1
  ) {
    // Paged read: a GraphQL root can be recorded far past the default 500-row page, and the
    // introspection argument pass must still find it.
    const gqlEps = readPaged(
      'graphql_args',
      rows => rows.filter(e => /graphql/i.test(e.pathTemplate)).length,
    ).filter(e => /graphql/i.test(e.pathTemplate))
    if (gqlEps.length > 0) {
      const gqlPath = (gqlEps.find(e => e.method === 'POST') ?? gqlEps[0]).pathTemplate
      const introEx = await safeGet(gqlPath, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          query:
            '{__schema{queryType{name} mutationType{name} types{name kind fields{name args{name type{kind name ofType{kind name}}}}}}}',
        }),
      })
      if (introEx && introEx.status < 400) {
        let schemaObj: Record<string, unknown> | undefined
        try {
          const parsed = JSON.parse(introEx.body) as {
            data?: { __schema?: Record<string, unknown> }
          }
          schemaObj = parsed.data?.__schema
        } catch {
          /* not JSON */
        }
        if (schemaObj && Array.isArray((schemaObj as { types?: unknown[] }).types)) {
          const gqlEp = recordEndpoint('POST', gqlPath, 'graphql', {
            framework: 'graphql',
            riskScore: 85,
          })
          const schema = parseGraphqlIntrospection(schemaObj)
          const gqlCatalog = buildRuntimeGraphqlCatalogFromSchema(schema, gqlPath, origin)
          if (gqlCatalog.fields.length > 0) mergeRuntimeGraphqlCatalog(gqlCatalog)
          const roots = [schema.queryType, schema.mutationType].filter((t): t is string =>
            Boolean(t),
          )
          const args = new Set<string>()
          for (const rootType of roots) {
            for (const field of schema.types[rootType] ?? []) {
              for (const arg of field.args) args.add(arg.name)
            }
          }
          for (const arg of capGraphqlRootArgs([...args])) {
            if (
              !arg ||
              !/^[A-Za-z_][A-Za-z0-9_]{0,63}$/.test(arg) ||
              hasPrototypePollutionSegment(arg)
            )
              continue
            storage.upsertEndpointParam({
              runId,
              endpointId: gqlEp.id,
              name: arg,
              location: 'graphql_var',
              isCsrf: CSRF_PARAM_RE.test(arg),
              isObjectId: OBJECT_ID_PARAM_RE.test(arg),
              source: 'graphql',
            })
            dynamicParams.add(arg)
            run.paramsDiscovered += 1
          }
        }
      }
    }
  }

  // 2d-ter. Multi-persona shell pass: every approved role persona gets its own root shell so
  // role-gated navigation (admin console) enters discovery instead of only persona[0]'s view.
  if (
    !oc.originHalted &&
    !signal.aborted &&
    orderedOriginPersonas.length > 0 &&
    oc.originUsed < perOriginCap
  ) {
    const handles = orderedOriginPersonas
    const personaCap = Math.min(handles.length, Math.max(1, Math.floor(perOriginCap * 0.12)))
    let personaFetches = 0
    for (const handle of handles) {
      if (
        personaFetches >= personaCap ||
        oc.originHalted ||
        signal.aborted ||
        oc.originUsed >= perOriginCap
      )
        break
      if (!personaForOrigin(handle)) continue
      const ex = await safeGet('/', { persona: handle })
      if (!ex) continue
      personaFetches += 1
      tagVisibility('GET', '/', handle)
      if (ex.status >= 400) continue
      for (const t of mergeTechTags(techTagsFromResponse(ex.respHeaders, ex.body)))
        techFingerprint.add(t)
      const html = await safeExtractHtmlInWorker(ex.body, origin, signal)
      queuePageAssets(html.scripts, ex.body, '/')
      // Role-gated links are queued (soft-404 calibrated) rather than trusted blindly.
      for (const link of capStatefulHtmlLinks(html.links)) {
        dynamicPaths.add(normalizeRouteTemplate(link))
        if (discoveredCandidatePaths.length < 40 && !discoveredCandidatePaths.includes(link)) {
          discoveredCandidatePaths.push(link)
        }
        if (!/\.json(?:\?|$)/i.test(link)) navSeeds.push({ path: link, depth: 0 })
      }
    }
  }
}

export function phase0OriginApiDependencies(run: Phase0RunCtx, oc: Phase0OriginCtx): void {
  const {
    ASYNC_JOB_PATH_RE,
    capAsyncConsumers,
    capLifecycleSubs,
    capStorageConsumers,
    capWebhookConsumers,
  } = run.host
  const { storage, runId, params, runtimeOpenApiMap } = run
  const { readPaged, origin, producerResponseSignals, paramEvidence } = oc
  // 2f. Infer producer-consumer api_dependencies edges from discovered collection -> item endpoints
  try {
    const originEndpoints = readPaged('api_dependencies')
    const byBase = new Map<string, typeof originEndpoints>()
    for (const ep of originEndpoints) {
      const clean = ep.pathTemplate.replace(/\/+$/, '') || '/'
      const parts = clean.split('/').filter(Boolean)
      if (parts.length === 0) continue
      const last = parts[parts.length - 1]
      const paramMatch = /^(?::([a-zA-Z0-9_-]+)|\{([a-zA-Z0-9_-]+)\})$/.exec(last)
      if (!paramMatch) {
        const list = byBase.get(clean) ?? []
        list.push(ep)
        byBase.set(clean, list)
      }
    }
    for (const ep of originEndpoints) {
      const clean = ep.pathTemplate.replace(/\/+$/, '') || '/'
      const parts = clean.split('/').filter(Boolean)
      if (parts.length < 2) continue
      // Look for any parameter segment in the path and check if its prefix is a known collection producer
      for (let idx = parts.length - 1; idx >= 1; idx -= 1) {
        const paramMatch = /^(?::([a-zA-Z0-9_-]+)|\{([a-zA-Z0-9_-]+)\})$/.exec(parts[idx])
        if (!paramMatch) continue
        const resourceKey = paramMatch[1] ?? paramMatch[2] ?? 'id'
        const prefix = '/' + parts.slice(0, idx).join('/')
        const producers = byBase.get(prefix)
        if (!producers || producers.length === 0) continue
        const producer =
          producers.find(p => p.method === 'POST') ??
          producers.find(p => p.method === 'GET') ??
          producers[0]
        if (!producer || producer.id === ep.id) continue
        const sampleHash = `sha256:${createHash('sha256').update(`${origin}:${prefix}:${resourceKey}`).digest('hex').slice(0, 16)}`
        storage.recordApiDependency({
          runId,
          producerEndpointId: producer.id,
          consumerEndpointId: ep.id,
          resourceKey,
          sampleResourceIdHash: sampleHash,
          personaHandle: params.personas?.[0] ?? null,
        })
        break
      }
    }
    // Cross-route produces -> consumes synthesis from harvested structural JSON/header/202 signals
    // matched against consumer endpoint_params + OpenAPI schemas (even without shared /collection prefix).
    const canonTok = (s: string): string =>
      s
        .toLowerCase()
        .replace(/^x-/, '')
        .replace(/[^a-z0-9]/g, '')
    const consumerByTok = new Map<
      string,
      Array<{ ep: (typeof originEndpoints)[number]; param: string }>
    >()
    const asyncConsumers: typeof originEndpoints = [],
      webhookConsumers: typeof originEndpoints = [],
      storageConsumers: typeof originEndpoints = []
    for (const ep of originEndpoints) {
      const clean = ep.pathTemplate.replace(/\/+$/, '') || '/',
        surf = classifySurface(clean, ep.method)
      if (surf === 'async_job' || ASYNC_JOB_PATH_RE.test(clean)) asyncConsumers.push(ep)
      if (surf === 'webhook' || /\/(?:webhooks?|callbacks?|hooks?)(?:\/|$)/i.test(clean))
        webhookConsumers.push(ep)
      if (
        surf === 'storage' ||
        /\/(?:downloads?|files?|artifacts?|signed-url)(?:\/|$)/i.test(clean)
      )
        storageConsumers.push(ep)
      const oaOp = runtimeOpenApiMap.get(`${origin}|${ep.method.toUpperCase()}|${ep.pathTemplate}`)
      const pNames = new Set<string>([
        ...storage.listEndpointParams(runId, ep.id).map(p => p.name),
        ...(oaOp?.parameters ?? []),
        ...(oaOp?.requestBodyKeys ?? []),
      ])
      for (const m of clean.matchAll(/(?::([a-zA-Z0-9_-]+)|\{([a-zA-Z0-9_-]+)\})/g))
        pNames.add(m[1] ?? m[2] ?? '')
      for (const pn of pNames) {
        const tok = canonTok(pn)
        if (tok.length < 3 || tok === 'id') continue
        const list = consumerByTok.get(tok) ?? []
        list.push({ ep, param: pn })
        consumerByTok.set(tok, list)
      }
    }
    let crossRouteEdges = 0
    const seenCross = new Set<string>()
    const emitCross = (
      prod: (typeof originEndpoints)[number],
      cons: (typeof originEndpoints)[number],
      rk: string,
      kind: string,
    ) => {
      if (crossRouteEdges >= 48 || prod.id === cons.id) return
      const k = `${prod.id}|${cons.id}|${rk}`
      if (seenCross.has(k)) return
      seenCross.add(k)
      crossRouteEdges += 1
      storage.recordApiDependency({
        runId,
        producerEndpointId: prod.id,
        consumerEndpointId: cons.id,
        resourceKey: rk,
        sampleResourceIdHash: `sha256:${createHash('sha256').update(`${origin}:${prod.pathTemplate}:${cons.pathTemplate}:${rk}`).digest('hex').slice(0, 16)}`,
        personaHandle: params.personas?.[0] ?? null,
        observedTransitions: [`edge_kind:${kind}`],
      })
    }
    for (const ep of originEndpoints) {
      const clean = ep.pathTemplate.replace(/\/+$/, '') || '/'
      const normTmpl = normalizeDiscoveryTemplate(clean)
      const sigMap = new Map<string, ResponseSignalEdgeKind>(
        producerResponseSignals.get(`${ep.method.toUpperCase()} ${normTmpl}`)?.signals ??
          producerResponseSignals.get(`${ep.method.toUpperCase()} ${clean}`)?.signals ??
          [],
      )
      const ev = paramEvidence.get(ep.pathTemplate) ?? paramEvidence.get(normTmpl)
      for (const f of ev?.fields ?? []) {
        const k = classifyStructuralFieldEdgeKind(f, 'json')
        if (k && !sigMap.has(f)) sigMap.set(f, k)
      }
      for (const [field, kind] of sigMap) {
        const tok = canonTok(field)
        for (const hit of consumerByTok.get(tok) ?? []) emitCross(ep, hit.ep, field, kind)
        if (kind === 'await_async')
          for (const c of capAsyncConsumers(asyncConsumers)) emitCross(ep, c, field, 'await_async')
        if (kind === 'hmac_sign')
          for (const c of capWebhookConsumers(webhookConsumers))
            emitCross(ep, c, field, 'hmac_sign')
        if (kind === 'signed_url')
          for (const c of capStorageConsumers(storageConsumers))
            emitCross(ep, c, field, 'signed_url')
      }
    }
    // Synthesize structural collection -> member -> sub-route mutation chains on shared entities.
    const mutByEntity = new Map<
      string,
      {
        root?: (typeof originEndpoints)[number]
        member?: (typeof originEndpoints)[number]
        subs: typeof originEndpoints
      }
    >()
    for (const ep of originEndpoints) {
      const m = ep.method.toUpperCase()
      if (!/^(?:POST|PUT|PATCH|DELETE)$/.test(m)) continue
      const parts = ep.pathTemplate
        .split('/')
        .filter(Boolean)
        .filter((s, i) => !(i < 2 && /^(?:api|v\d+)$/i.test(s)))
      const entitySeg = parts.find(s => !/^[:{]/.test(s))?.toLowerCase()
      if (!entitySeg) continue
      const b = mutByEntity.get(entitySeg) ?? { subs: [] },
        paramIdx = parts.findIndex(s => /^[:{]/.test(s))
      if (paramIdx < 0 && parts.length === 1) {
        if (!b.root || m === 'POST') b.root = ep
      } else if (paramIdx === parts.length - 1) {
        if (!b.member) b.member = ep
      } else if (!b.subs.some(s => s.id === ep.id)) b.subs.push(ep)
      mutByEntity.set(entitySeg, b)
    }
    for (const [entitySeg, b] of mutByEntity) {
      const seq = [b.root, b.member, ...capLifecycleSubs(b.subs)].filter(
        (e): e is (typeof originEndpoints)[number] => Boolean(e),
      )
      for (let i = 0; i + 1 < seq.length; i += 1)
        emitCross(seq[i]!, seq[i + 1]!, `${entitySeg}Id`, 'lifecycle_chain')
    }
  } catch {
    /* best-effort static edge inference */
  }
}
