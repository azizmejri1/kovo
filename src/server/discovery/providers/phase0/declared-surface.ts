/**
 * Lossless ingestion of the project's declared API references (OpenAPI, GraphQL SDL,
 * route maps) into the endpoint store, parsed inside the untrusted-compute worker.
 */
import { UntrustedComputeAbortedError } from '../../../core/ports/runtime-discovery.ts'
import type { Store } from '../../../store.ts'
import { parseGraphqlSdl } from '../../../surface-engine.ts'
import { phase0Host } from './host.ts'
import { originOrRaw } from './origin-runtime.ts'
import { CSRF_PARAM_RE, OBJECT_ID_PARAM_RE, hasUnexpandedJsTemplateArtifact } from './js-harvest.ts'
import {
  countTolerantOpenApiOperations,
  harvestTolerantOpenApiOperations,
  parseOpenApiDoc,
} from './openapi-doc.ts'
import { buildRuntimeGraphqlCatalogFromSchema } from './runtime-catalogs.ts'
import { listEndpointsPaged } from './surface-catalog.ts'
import type { ExtractedHtmlSurface } from './surface-parsers.ts'
import type { DeclaredSurfaceSummary } from './types.ts'
import {
  extractHtmlLinksAndScriptsInWorker,
  jsHarvestInWorker,
  parseJsonOrYamlInWorker,
} from './untrusted-tasks.ts'

/**
 * Offline ingestion of the grey-box API reference (OpenAPI/Swagger) that the harness imported for
 * this project. Every declared operation is kept with its declared method — including DELETE,
 * PATCH and body-only POST routes — without requiring an id segment or a known body field.
 * Deduped by (origin, METHOD, pathTemplate). No network request is made here.
 */
export async function safeParseJsonOrYamlInWorker(
  rawBody: string,
  signal?: AbortSignal,
): Promise<unknown> {
  try {
    return await parseJsonOrYamlInWorker(rawBody, { signal })
  } catch (err) {
    if (signal?.aborted || err instanceof UntrustedComputeAbortedError) throw err
    return null
  }
}

export async function safeExtractHtmlInWorker(
  html: string,
  origin: string,
  signal?: AbortSignal,
): Promise<ExtractedHtmlSurface> {
  try {
    return await extractHtmlLinksAndScriptsInWorker(html, origin, { signal })
  } catch (err) {
    if (signal?.aborted || err instanceof UntrustedComputeAbortedError) throw err
    return { links: [], scripts: [], forms: [], inputs: [] }
  }
}

export async function safeJsHarvestInWorker(
  content: string,
  sourceName: string,
  options?: Record<string, unknown>,
  signal?: AbortSignal,
): Promise<Record<string, unknown>> {
  try {
    return await jsHarvestInWorker(content, sourceName, options, { signal })
  } catch (err) {
    if (signal?.aborted || err instanceof UntrustedComputeAbortedError) throw err
    return {}
  }
}

export function ingestDeclaredApiSurfaceWithDocs(
  input: {
    storage: Store
    runId: string
    scopeRevision: number
    origin: string
    dynamicPaths?: Set<string>
    dynamicParams?: Set<string>
  },
  preParsedDocs?: ReadonlyMap<number, unknown>,
): DeclaredSurfaceSummary {
  const { MAX_DECLARED_SPECS, scoreEndpointRisk } = phase0Host()
  const result: DeclaredSurfaceSummary = {
    specs: 0,
    endpoints: 0,
    params: 0,
    methods: {},
    declaredOpsSeen: 0,
    declaredOpsMatched: 0,
    declaredTolerantCapped: 0,
  }
  const { storage, runId, scopeRevision, origin } = input
  let specs: Array<{ kind: string; content: string }> = []
  try {
    const run = storage.run(runId)
    const wanted = originOrRaw(origin)
    // A project reference can describe several origins (SPA shell, API, IdP, CDN). Parse only the
    // documents declared for this origin; otherwise every origin would claim every route.
    specs = storage.listProjectSpecsFull(run.projectId).filter(spec => {
      if (!spec.origin) return true
      try {
        return new URL(spec.origin).origin === wanted
      } catch {
        return false
      }
    })
  } catch {
    return result
  }
  // Full paged view: the dedupe baseline must include every stored row, not just the first page.
  const known = new Set<string>()
  try {
    for (const endpoint of listEndpointsPaged(storage, runId, { origin })) {
      known.add(`${origin}|${endpoint.method.toUpperCase()}|${endpoint.pathTemplate}`)
    }
  } catch {
    /* empty run: no known endpoints */
  }
  const dynamicPaths = input.dynamicPaths ?? new Set<string>()
  const dynamicParams = input.dynamicParams ?? new Set<string>()
  const seen = new Set<string>()
  const noteDeclared = (method: string, pathTemplate: string) => {
    const normalized = method.trim().toUpperCase()
    const key = `${origin}|${normalized}|${pathTemplate}`
    seen.add(key)
    if (known.has(key)) return
    known.add(key)
    result.endpoints += 1
    result.methods[normalized] = (result.methods[normalized] ?? 0) + 1
  }

  if (specs.length > MAX_DECLARED_SPECS) {
    result.specsTruncated = specs.length - MAX_DECLARED_SPECS
    try {
      storage.event(
        runId,
        'phase0.truncation',
        `Declared API specs capped at ${MAX_DECLARED_SPECS} of ${specs.length} for ${origin}.`,
        {
          category: 'declared_specs',
          cap: MAX_DECLARED_SPECS,
          observed: specs.length,
          dropped: specs.length - MAX_DECLARED_SPECS,
          origin,
        },
      )
    } catch {
      /* metrics only */
    }
  }
  for (const [specIndex, spec] of specs.slice(0, MAX_DECLARED_SPECS).entries()) {
    const head = spec.content.slice(0, 400)
    if (
      spec.kind === 'graphql' ||
      /\btype\s+(?:Query|Mutation|Subscription)\s*\{/.test(spec.content)
    ) {
      try {
        const schema = parseGraphqlSdl(spec.content)
        const catalog = buildRuntimeGraphqlCatalogFromSchema(schema, '/graphql', origin)
        if (catalog.fields.length > 0) {
          result.graphqlCatalogs = [...(result.graphqlCatalogs ?? []), catalog]
          storage.upsertEndpoint({
            runId,
            scopeRevision,
            origin,
            method: 'POST',
            pathTemplate: '/graphql',
            source: 'graphql',
            framework: 'graphql',
            riskScore: 85,
          })
          noteDeclared('POST', '/graphql')
        }
      } catch {
        /* ignore malformed SDL */
      }
      if (spec.kind === 'graphql') continue
    }
    const looksOpenApi =
      /openapi|swagger/i.test(spec.kind) ||
      /"(?:openapi|swagger)"\s*:/.test(head) ||
      /^\s*openapi\s*:/m.test(head)
    if (!looksOpenApi) continue
    result.specs += 1
    const parsed =
      preParsedDocs && preParsedDocs.has(specIndex)
        ? parseOpenApiDoc(
            spec.content,
            origin,
            storage,
            runId,
            scopeRevision,
            dynamicPaths,
            dynamicParams,
            {
              parsedDoc: preParsedDocs.get(specIndex),
            },
          )
        : parseOpenApiDoc(
            spec.content,
            origin,
            storage,
            runId,
            scopeRevision,
            dynamicPaths,
            dynamicParams,
          )
    result.params += parsed.params
    if (parsed.endpoints > 0) {
      // Lossless path: no operation cap. Enumerate exactly what the parser persisted.
      const collected = result.openApiOperations ?? []
      for (const op of parsed.operations) {
        noteDeclared(op.method, op.pathTemplate)
        collected.push({
          method: op.method,
          path: op.pathTemplate,
          serviceOrigin: origin,
          ...(op.operationId ? { operationId: op.operationId } : {}),
          ...(op.security !== undefined ? { security: op.security } : {}),
          ...(op.authRequirement !== undefined ? { authRequirement: op.authRequirement } : {}),
          ...(op.parameters ? { parameters: op.parameters } : {}),
          ...(op.requestBodyKeys ? { requestBodyKeys: op.requestBodyKeys } : {}),
          ...(op.tags ? { tags: op.tags } : {}),
        })
      }
      result.openApiOperations = collected
      continue
    }
    // Stored references can be truncated or carry a redaction placeholder, so JSON/YAML parsing
    // fails. Fall back to the tolerant textual scan used by the route-derivation port; it keeps
    // every declared operation with its declared method, bounded by a safety cap that is logged.
    const tolerantOps = harvestTolerantOpenApiOperations(spec.content)
    const declaredTolerantOps = countTolerantOpenApiOperations(spec.content)
    if (declaredTolerantOps > tolerantOps.length) {
      result.declaredTolerantCapped += 1
      try {
        storage.event(
          runId,
          'phase0.declared_surface_capped',
          `Tolerant API-reference scan truncated at ${tolerantOps.length} of ${declaredTolerantOps} declared operation(s) (malformed/redacted reference).`,
          { specIndex, cap: tolerantOps.length, declaredTolerantOps, origin },
        )
      } catch {
        /* metrics only */
      }
    }
    for (const op of tolerantOps) {
      if (hasUnexpandedJsTemplateArtifact(op.pathTemplate)) continue
      const ep = storage.upsertEndpoint({
        runId,
        scopeRevision,
        origin,
        method: op.method,
        pathTemplate: op.pathTemplate,
        source: 'openapi',
        riskScore: scoreEndpointRisk(op.method, op.pathTemplate),
      })
      dynamicPaths.add(op.pathTemplate)
      for (const p of op.params) {
        storage.upsertEndpointParam({
          runId,
          endpointId: ep.id,
          name: p.name,
          location: p.location,
          isCsrf: CSRF_PARAM_RE.test(p.name),
          isObjectId: p.location === 'path' || OBJECT_ID_PARAM_RE.test(p.name),
          source: 'openapi',
        })
        dynamicParams.add(p.name)
        result.params += 1
      }
      noteDeclared(op.method, op.pathTemplate)
    }
  }

  // Integrity read: `seen` must be fully visible through the same paged ingestion view.
  // `endpoints` above stays incremental (idempotent re-ingestion reports 0), while these two
  // metrics describe the declared surface itself.
  result.declaredOpsSeen = seen.size
  if (seen.size > 0) {
    try {
      const persisted = new Set(
        listEndpointsPaged(storage, runId, { origin }).map(
          endpoint => `${origin}|${endpoint.method.toUpperCase()}|${endpoint.pathTemplate}`,
        ),
      )
      let matched = 0
      for (const key of seen) if (persisted.has(key)) matched += 1
      result.declaredOpsMatched = matched
    } catch {
      /* metrics only */
    }
  }
  return result
}

/** Worker-isolated async variant of `ingestDeclaredApiSurface` parsing OpenAPI docs inside `UntrustedComputePool`. */
export async function ingestDeclaredApiSurfaceAsync(input: {
  storage: Store
  runId: string
  scopeRevision: number
  origin: string
  dynamicPaths?: Set<string>
  dynamicParams?: Set<string>
  signal?: AbortSignal
}): Promise<DeclaredSurfaceSummary> {
  const { MAX_DECLARED_SPECS } = phase0Host()
  const preParsedDocs = new Map<number, unknown>()
  try {
    const run = input.storage.run(input.runId)
    const wanted = (() => {
      try {
        return new URL(input.origin).origin
      } catch {
        return input.origin
      }
    })()
    const specs = input.storage.listProjectSpecsFull(run.projectId).filter(spec => {
      if (!spec.origin) return true
      try {
        return new URL(spec.origin).origin === wanted
      } catch {
        return false
      }
    })
    for (const [specIndex, spec] of specs.slice(0, MAX_DECLARED_SPECS).entries()) {
      if (spec.kind === 'graphql') continue
      const head = spec.content.slice(0, 400)
      const looksOpenApi =
        /openapi|swagger/i.test(spec.kind) ||
        /"(?:openapi|swagger)"\s*:/.test(head) ||
        /^\s*openapi\s*:/m.test(head)
      if (!looksOpenApi) continue
      preParsedDocs.set(specIndex, await safeParseJsonOrYamlInWorker(spec.content, input.signal))
    }
  } catch (err) {
    if (input.signal?.aborted || err instanceof UntrustedComputeAbortedError) throw err
  }
  return ingestDeclaredApiSurfaceWithDocs(input, preParsedDocs)
}
