import { randomUUID } from 'node:crypto'
import type { Candidate, Finding } from '../../../domain.ts'
import { declarativeReplaySpecSchema, replaySpecOrigins, type DeclarativeReplaySpec } from '../../../replay-spec.ts'
import { BrokerDenied, type BrokerExchangeResult, type Grant } from '../../boundary/transport/broker.ts'
import { checkStructuralDuplicate, extractSpecDedupeFields } from '../../core/dedup/dedupe.ts'
import {
  agenticFloorWallMarginMs,
  runDeterministicEngine,
  type EngineConfirmed,
  type EngineEndpoint,
  type EngineLead,
  type EnginePersona,
} from '../../discovery/detectors/deterministic-engine.ts'
import {
  CODE_LEAD_PRIORITY_RISK,
  DETERMINISTIC_PROBE_CAP,
  ENGINE_PROBE_CAP,
  buildBolaTestQueue,
  deriveCodeLeadIdentifierTargets,
  prioritizeCodeLeadTargets,
  probeSelectionMetrics,
  selectProbeCandidates,
  tenantLabelsFromRoleLabels,
} from './exec-dispatch.ts'
import {
  ExecServiceModule,
  buildChainFindingBase,
  buildExistingFindingRefs,
  createExchangeRecorder,
  recordReportedFindingCoverage,
  type ExecActiveJob,
  type ExecCoreServices,
} from '../exec-exchange.ts'
import { graphLeadTargets } from '../../graph-leads.ts'
import { bogusIdFor } from '../../floor-heuristics.ts'
import { TYPED_RECIPE_ASSERTION, floorActorFor } from '../../verify/floor/floor-recipe-engine.ts'
import { resolvePersonaIdentity } from '../../oracle-invariants.ts'
import { resolveRunPersonas } from '../../boundary/custody/vault.ts'
import { sortPersonasLowestPrivFirst } from '../../persona-privilege.ts'
import { listEndpointsPaged } from '../../discovery/providers/phase0-recon.ts'
import type { ProbePlanRegistry } from '../frontier/probe-plan.ts'
import { BudgetExceededError } from '../../runtime/llm/provider.ts'
import { redact, type NamedSecret } from '../../redact.ts'
import { tenantTagForRun } from '../../core/scope/policy.ts'
import type { Assignment, ReplaySpecRow, Run, Store } from '../../store.ts'
import { probeDifferential, probeSurface } from '../../surface-engine.ts'

type Active = ExecActiveJob

export interface ExecFloorLaneHost extends ExecCoreServices {
  probePlans: ProbePlanRegistry
  stagingTaggedMutations: Map<string, number>
  stagingUntaggedSkipped: Map<string, number>
  stagingCleaned: Map<string, number>
  stagingCreatedEntities: Map<string, Set<string>>
  approvedOriginsSet: (run: Run) => Set<string>
  permitted: (run: Run, origin: string) => boolean
  buildGrant: (job: Active, run: Run, permittedAtAdmission: ReadonlySet<string>) => { grant: Grant; secrets: NamedSecret[]; currentSecrets: () => NamedSecret[] }
  beginFloorRequestPhase: (run: Run) => unknown
  phaseRequestRemaining: (run: Run) => number | null
  markEndpointCoverage: (run: Run, origin: string, method: string, pathAndQuery: string, probeClass: string) => void
  scanSecondOrderExchange: (run: Run, assignmentId: string, ex: BrokerExchangeResult, exchangeId: string) => void
  createConfirmedReplaySpec: (
    run: Run,
    assignment: Assignment,
    findingId: string,
    spec: DeclarativeReplaySpec,
    origins: string[],
    result: EngineConfirmed["result"],
    secrets: readonly NamedSecret[],
  ) => ReplaySpecRow
}

function indexEndpointParams(storage: Store, runId: string) {
  const allParams = storage.listEndpointParams(runId)
  const byEndpoint = new Map<string, typeof allParams>()
  for (const param of allParams) {
    const list = byEndpoint.get(param.endpointId) ?? []
    list.push(param)
    byEndpoint.set(param.endpointId, list)
  }
  return byEndpoint
}

// --- Deterministic (zero-LLM) investigation fallback helpers ---

/** Parameter names worth a differential SQL probe (generic, engine-level — not app-specific). */
export const DETERMINISTIC_PARAM_HINT_RE = /^(?:id|uuid|q|query|search|s|filter|sort|order|orderby|where|name|email|slug|path|file|url|uri|host|cmd|exec|template|view|lang|category|type|limit|offset|page|next|redirect|return)$/i

const DETERMINISTIC_ID_SEGMENT_RE = /(?:\/:[a-z_][a-z0-9_]*|\{\{id\}\}|\/[a-z_][a-z0-9_]*\}|\/\[[^\]]+\]|\/\d{2,16}(?=\/|$)|\/[0-9a-f]{8}-[0-9a-f]{4}-)/i

const DETERMINISTIC_PATH_PARAM_RE = /\/:[a-z_][a-z0-9_]*|\/\{\{id\}\}|\/\{[a-z_][a-z0-9_]*\}|\/\[[^\]]+\]/gi

function deterministicIdPath(pathTemplate: string): string | null {
  if (!DETERMINISTIC_ID_SEGMENT_RE.test(pathTemplate)) return null
  const replaced = pathTemplate.replace(DETERMINISTIC_PATH_PARAM_RE, '/{{id}}').replace(/\/\d{2,16}(?=\/|$)/, '/{{id}}')
  return replaced.includes('{{id}}') ? replaced : null
}

const DETERMINISTIC_WRITE_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])

/**
 * Route admission for briefing/OpenAPI references. A read route still needs an injectable
 * parameter or a resource id to be worth a differential probe, but a write route is a real
 * endpoint even when the reference leaks no body fields (body-only create/action routes such as
 * `POST /api/<collection>/<action>`). Keep those with their declared method instead of dropping them.
 */
function deterministicRouteIsTestable(method: string, pathTemplate: string, hasInjectable: boolean): boolean {
  if (hasInjectable) return true
  if (deterministicIdPath(pathTemplate)) return true
  return DETERMINISTIC_WRITE_METHODS.has(method.toUpperCase())
}

type DerivedRouteParam = { name: string; location: 'query' | 'json' | 'form' | 'path' | 'header' | 'xml' | 'graphql_var' }
type DerivedRouteTarget = {
  origin: string
  method: string
  pathTemplate: string
  riskScore: number
  source?: string
  params: DerivedRouteParam[]
}

/** Tolerant OpenAPI extraction for specs whose stored text is redacted or truncated. */
function parseTolerantOpenApiTargets(
  content: string,
  defaultOrigin: string,
  approvedOrigins: ReadonlySet<string>,
): DerivedRouteTarget[] {
  const pathKeyRe = /"(\/[A-Za-z0-9_\-{}\/.:$\[\]]{0,200})"\s*:\s*\{/g
  const matches = [...content.matchAll(pathKeyRe)]
  if (!matches.length) return []
  const out: DerivedRouteTarget[] = []
  for (let idx = 0; idx < matches.length; idx += 1) {
    const match = matches[idx]
    const pathTemplate = match[1]
    if (!pathTemplate.startsWith('/')) continue
    const start = (match.index ?? 0) + match[0].length
    const end = idx + 1 < matches.length ? (matches[idx + 1].index ?? content.length) : content.length
    const block = content.slice(start, end)
    const methods = [...block.matchAll(/"(get|post|put|patch|delete)"\s*:\s*\{/g)].map(m => m[1].toUpperCase())
    if (!methods.length) continue
    const params: DerivedRouteParam[] = []
    const paramRe = /"name"\s*:\s*"([A-Za-z0-9_.\-\[\]]{1,64})"[\s\S]{0,200}?"in"\s*:\s*"(query|path|header|formData|body)"/g
    for (const param of block.matchAll(paramRe)) {
      const location = param[2] === 'formData' ? 'form' : param[2] === 'body' ? 'json' : param[2] as 'query' | 'path' | 'header'
      if (!params.some(p => p.name === param[1])) params.push({ name: param[1], location })
    }
    for (const matchPath of pathTemplate.matchAll(/\{([A-Za-z0-9_]+)\}/g)) {
      if (!params.some(p => p.name === matchPath[1])) params.push({ name: matchPath[1], location: 'path' })
    }
    for (const method of methods) {
      const hasInjectable = params.some(p => p.location === 'query' || p.location === 'json' || p.location === 'form')
      if (!deterministicRouteIsTestable(method, pathTemplate, hasInjectable)) continue
      out.push({
        origin: approvedOrigins.has(defaultOrigin) ? defaultOrigin : [...approvedOrigins][0],
        method,
        pathTemplate,
        riskScore: hasInjectable ? 65 : 55,
        params,
      })
    }
  }
  return out.slice(0, 60)
}

export class ExecFloorLane extends ExecServiceModule<ExecFloorLaneHost> {

  private createFloorExchangeRecorder(currentId: string, claimedId: string, currentSecrets: () => NamedSecret[]) {
    return createExchangeRecorder(this.storage, () => this.storage.run(currentId), claimedId, currentSecrets, {
      trackResources: true,
      markCoverage: (latest, origin, method, pathAndQuery) =>
        this.host.markEndpointCoverage(latest, origin, method, pathAndQuery, 'http_exchange'),
      onSaved: (latest, ex, id) => this.host.scanSecondOrderExchange(latest, claimedId, ex, id),
    })
  }

  private checkSpecDuplicate(run: Run, spec: DeclarativeReplaySpec, verifiedEndpoint?: string | null) {
    const fields = extractSpecDedupeFields(spec)
    const { refs } = buildExistingFindingRefs(this.storage, run.id, run.goalRevision)
    return checkStructuralDuplicate({
      origin: spec.origin, title: spec.title, cwe: spec.cwe, category: spec.category, severity: spec.severity,
      endpoint: fields.endpoint, authState: fields.authState, specKind: fields.specKind,
      method: fields.method, param: fields.param, graphqlField: fields.graphqlField,
      mutated: fields.mutated ?? null,
      ...(verifiedEndpoint ? { verifiedEndpoint } : {}),
    }, refs)
  }

  /** Verified handler/endpoint reported by the replay verifier's endpoint binding, if any. */
  verifiedEndpointOf(result: { evidencePayload?: Record<string, unknown> }): string | null {
    const binding = result.evidencePayload?.endpointBinding as
      | { verifiedEndpoint?: { origin?: unknown; method?: unknown; pathAndQuery?: unknown } | null }
      | undefined
    const ve = binding?.verifiedEndpoint
    if (!ve || typeof ve.method !== 'string' || typeof ve.origin !== 'string' || typeof ve.pathAndQuery !== 'string') return null
    return `${ve.method.toUpperCase()} ${ve.origin}${ve.pathAndQuery}`.slice(0, 320)
  }

  /**
   * Extract entry routes from JSON route maps/config docs already fetched during recon (a
   * discovered `routes`/`config`/`openapi` document). Bounded and generic: any object with a
   * `path`/`pathTemplate` string or an array of absolute API path strings qualifies. Documents are
   * never fetched speculatively from a hardcoded path list — only the observed surface is parsed.
   */
  async deriveRuntimeRouteMapTargets(
    run: Run,
    approvedOrigins: ReadonlySet<string>,
    grant: Grant,
    assignment: Assignment,
    signal: AbortSignal,
    recordExchange: (exchange: BrokerExchangeResult) => string,
  ): Promise<DerivedRouteTarget[]> {
    const out: DerivedRouteTarget[] = []
    let summaries: Array<{ id: string; origin: string; method: string; pathAndQuery: string; status: number; mediaType: string }> = []
    try {
      summaries = [...this.storage.runDetail(run.id).exchangesSummary].sort((a, b) =>
        a.origin.localeCompare(b.origin) ||
        a.pathAndQuery.localeCompare(b.pathAndQuery) ||
        a.method.localeCompare(b.method) ||
        a.id.localeCompare(b.id))
    } catch {
      return []
    }
    const configPathRe = /(?:app-config|config|routes|manifest|openapi|swagger|api-docs)(?:\.[a-z]+)?(?:\?|$)/i
    const configExchanges = summaries
      .filter(ex => ex.method === 'GET' && ex.status >= 200 && ex.status < 300 && /json/i.test(ex.mediaType))
      .filter(ex => configPathRe.test(ex.pathAndQuery))
      .slice(0, 4)

    const normalizeTemplate = (value: string) =>
      value.replace(/\{([a-z][a-z0-9_]*):([a-z][a-z0-9_-]*)\}/gi, '$2').slice(0, 300)

    const pushTarget = (origin: string, method: string, rawPath: string) => {
      if (!approvedOrigins.has(origin)) return
      if (!rawPath.startsWith('/') || rawPath.length > 300) return
      const pathTemplate = normalizeTemplate(rawPath)
      if (!/^\/[A-Za-z0-9_\-{}\/.:]*$/.test(pathTemplate)) return
      if (out.some(t => t.origin === origin && t.method === method && t.pathTemplate === pathTemplate)) return
      if (out.length >= 60) return
      const params: Array<{ name: string; location: 'query' | 'json' | 'form' | 'path' | 'header' | 'xml' | 'graphql_var' }> = []
      for (const match of pathTemplate.matchAll(/\{([A-Za-z0-9_]+)\}/g)) params.push({ name: match[1], location: 'path' })
      out.push({ origin, method, pathTemplate, riskScore: 70, params })
    }

    const visit = (node: unknown, origin: string, depth: number) => {
      if (depth > 5 || out.length >= 60) return
      if (Array.isArray(node)) {
        for (const item of node.slice(0, 200)) visit(item, origin, depth + 1)
        return
      }
      if (!node || typeof node !== 'object') return
      const obj = node as Record<string, unknown>
      const methodRaw = typeof obj.method === 'string' ? obj.method : typeof obj.verb === 'string' ? obj.verb : null
      const pathRaw = typeof obj.path === 'string' ? obj.path
        : typeof obj.pathTemplate === 'string' ? obj.pathTemplate
          : typeof obj.route === 'string' ? obj.route : null
      if (pathRaw && pathRaw.startsWith('/')) {
        const method = (methodRaw ?? 'GET').toUpperCase()
        // Only read methods are probed deterministically without a declared body schema.
        if (method === 'GET' || method === 'HEAD') pushTarget(origin, method, pathRaw)
      }
      for (const [key, value] of Object.entries(obj).slice(0, 200)) {
        if (typeof value === 'string' && value.startsWith('/api/') && value.length <= 200) {
          pushTarget(origin, 'GET', value)
        } else if (key === 'paths' && value && typeof value === 'object') {
          for (const [pathKey, pathValue] of Object.entries(value as Record<string, unknown>).slice(0, 120)) {
            if (!pathKey.startsWith('/')) continue
            const methods = pathValue && typeof pathValue === 'object'
              ? Object.keys(pathValue as Record<string, unknown>).filter(k => ['get', 'post', 'put', 'patch'].includes(k.toLowerCase()))
              : []
            for (const method of methods.length ? methods : ['get']) pushTarget(origin, method.toUpperCase(), pathKey)
          }
        } else if (value && typeof value === 'object') {
          visit(value, origin, depth + 1)
        }
      }
    }

    for (const summary of configExchanges) {
      let body = ''
      try {
        body = this.storage.getExchange(run.id, summary.id).body
      } catch {
        continue
      }
      if (!body || body.length > 512 * 1024) continue
      let doc: unknown
      try {
        doc = JSON.parse(body)
      } catch {
        continue
      }
      visit(doc, summary.origin, 0)
    }
    return out
  }

  /**
   * Parse imported OpenAPI/route-map project specs into bounded deterministic probe targets.
   * Generic engine behavior: no app, route, or parameter hardcoding.
   */
  deriveDeterministicRouteTargets(
    run: Run,
    approvedOrigins: ReadonlySet<string>,
    existing: ReadonlyArray<{ origin: string; method: string; pathTemplate: string }>,
  ): DerivedRouteTarget[] {
    let specs: Array<{ name: string; kind: string; content: string }> = []
    try {
      specs = [...this.storage.listProjectSpecsFull(run.projectId)].sort((a, b) =>
        a.kind.localeCompare(b.kind) || a.name.localeCompare(b.name))
    } catch {
      return []
    }
    const seen = new Set(existing.map(ep => `${ep.origin}|${ep.method.toUpperCase()}|${ep.pathTemplate}`))
    const out: DerivedRouteTarget[] = []
    const defaultOrigin = [...approvedOrigins].sort()[0]
    const mapLocation = (value: unknown): 'query' | 'json' | 'form' | 'path' | 'header' | null => {
      const raw = typeof value === 'string' ? value.toLowerCase() : ''
      if (raw === 'query' || raw === 'path' || raw === 'header') return raw
      if (raw === 'formdata' || raw === 'form') return 'form'
      if (raw === 'body') return 'json'
      return null
    }

    for (const spec of specs.slice(0, 6)) {
      const head = spec.content.slice(0, 400)
      if (!/openapi|swagger/i.test(spec.kind) && !/"(?:openapi|swagger)"\s*:/.test(head) && !/^\s*openapi\s*:/m.test(head)) continue
      let doc: Record<string, unknown> | undefined
      try {
        doc = JSON.parse(spec.content) as Record<string, unknown>
      } catch {
        doc = undefined
      }
      const paths = (doc as { paths?: Record<string, unknown> } | undefined)?.paths
      if (!paths || typeof paths !== 'object') {
        // Tolerant fallback: imported specs can be redacted/truncated before storage, so the JSON
        // may not parse. Extract path keys + methods + parameters textually instead of giving up.
        for (const target of parseTolerantOpenApiTargets(spec.content, defaultOrigin, approvedOrigins)) {
          const key = `${target.origin}|${target.method}|${target.pathTemplate}`
          if (seen.has(key)) continue
          seen.add(key)
          out.push(target)
        }
        continue
      }

      let origin = defaultOrigin
      const servers = (doc as { servers?: Array<{ url?: unknown }> } | undefined)?.servers
      if (Array.isArray(servers) && typeof servers[0]?.url === 'string') {
        try {
          const serverOrigin = new URL(servers[0].url, defaultOrigin).origin
          if (approvedOrigins.has(serverOrigin)) origin = serverOrigin
        } catch { /* keep default */ }
      }

      for (const [rawPath, rawItem] of Object.entries(paths).slice(0, 80)) {
        if (typeof rawPath !== 'string' || !rawPath.startsWith('/') || rawPath.length > 300) continue
        const item = rawItem as Record<string, unknown> | null
        if (!item || typeof item !== 'object') continue
        const sharedParams = Array.isArray(item.parameters) ? item.parameters as Array<Record<string, unknown>> : []
        for (const method of ['get', 'post', 'put', 'patch', 'delete'] as const) {
          const op = item[method] as Record<string, unknown> | undefined
          if (!op || typeof op !== 'object') continue
          const key = `${origin}|${method.toUpperCase()}|${rawPath}`
          if (seen.has(key)) continue
          const params: Array<{ name: string; location: 'query' | 'json' | 'form' | 'path' | 'header' | 'xml' | 'graphql_var' }> = []
          const pushParam = (name: unknown, location: unknown) => {
            const mapped = mapLocation(location)
            if (typeof name !== 'string' || !name || !/^[A-Za-z0-9_.\-[\]]{1,64}$/.test(name)) return
            if (!mapped) return
            if (params.some(p => p.name === name)) return
            params.push({ name, location: mapped })
          }
          for (const param of [...sharedParams, ...(Array.isArray(op.parameters) ? op.parameters as Array<Record<string, unknown>> : [])]) {
            pushParam(param?.name, param?.in)
          }
          const jsonSchema = (op.requestBody as { content?: Record<string, { schema?: { properties?: Record<string, unknown> } }> } | undefined)
            ?.content?.['application/json']?.schema
          if (jsonSchema?.properties && typeof jsonSchema.properties === 'object') {
            for (const name of Object.keys(jsonSchema.properties).slice(0, 12)) pushParam(name, 'body')
          }
          for (const match of rawPath.matchAll(/\{([A-Za-z0-9_]+)\}/g)) pushParam(match[1], 'path')
          seen.add(key)
          const hasInjectable = params.some(p => p.location === 'query' || p.location === 'json' || p.location === 'form')
          if (!deterministicRouteIsTestable(method, rawPath, hasInjectable)) continue
          out.push({
            origin,
            method: method.toUpperCase(),
            pathTemplate: rawPath,
            riskScore: hasInjectable ? 65 : 55,
            params,
          })
        }
      }
    }
    return out.slice(0, 60)
  }

  private claimFloorWorker(
    current: Run,
    asset: Candidate,
    title: string,
    objective: string,
    leaseMs: number,
    extra: { sourceOrigins: string[]; parentFactIds?: string[] },
  ): Assignment {
    const worker = this.storage.makeWorker(current, 'investigation', asset, title, objective, extra)
    return this.storage.updateWorker(worker.id, {
      status: 'running', lease: randomUUID(), leaseExpiresAt: Date.now() + leaseMs,
    }) ?? worker
  }

  private emitProbeSelectionTelemetry(
    runId: string,
    kind: string,
    selection: ReturnType<typeof selectProbeCandidates>,
    suffix = '',
  ): void {
    try {
      this.storage.event(
        runId,
        kind,
        `Probe selection ranked ${selection.considered} candidate route(s) from ${selection.storedRows} stored row(s); probing ${selection.selected} (cap ${selection.cap}${suffix}).`,
        probeSelectionMetrics(selection),
      )
    } catch { /* metrics only */ }
  }

  private completeFloorWorker(assignmentId: string, outcome: string): void {
    try {
      this.storage.updateWorker(assignmentId, { status: 'complete', outcome, lease: null, leaseExpiresAt: null })
    } catch { /* run may have been deleted */ }
  }

  private emitPreconditionUnmet(
    runId: string,
    input: {
      origin: string
      precondition: 'tier' | 'persona_count' | 'browser' | 'canary'
      vulnClass: string
      required: string
      observed: string
      method?: string
      route?: string
      skippedCount?: number
      source: string
    },
  ): void {
    const method = (input.method ?? 'ANY').toUpperCase()
    const route = input.route?.trim() || '*'
    const skippedCount = Math.max(1, Math.floor(input.skippedCount ?? 1))
    try {
      this.storage.event(
        runId,
        'coverage.precondition_unmet',
        `Precondition unmet (${input.precondition}: need ${input.required}, got ${input.observed}) skipped ${input.vulnClass} on ${method} ${route}.`,
        {
          origin: input.origin,
          precondition: input.precondition,
          vulnClass: input.vulnClass,
          class: input.vulnClass,
          method,
          route,
          required: input.required,
          observed: input.observed,
          skippedCount,
          source: input.source,
        },
      )
    } catch { /* observational telemetry is best-effort */ }
  }

  /**
   * Explicit `--no-llm` deterministic closed loop. Risk-ranks the discovered surface, harvests
   * identifiers/fields from the target's own responses, runs the benign differential probes, turns
   * strong signals into identifier-bound DeclarativeReplaySpecs and lets the normal ReplayVerifier
   * decide. Only replay-confirmed runtime findings are persisted; unproven signals become det_lead
   * facts. No specialist steps are cancelled or hidden in this slice.
   */
  async runEngineInvestigation(run: Run, laneOptions: {
    signal?: AbortSignal
    maxDurationMs?: number
    onAssignment?: (assignmentId: string) => void
    allowThreatModelPhase?: boolean
  } = {}): Promise<void> {
    const current = this.storage.run(run.id)
    if (
      current.status !== 'running'
      || (current.phase !== 'investigation' && !(laneOptions.allowThreatModelPhase && current.phase === 'threat_model'))
    ) return
    const approvedOrigins = this.host.approvedOriginsSet(current)
    if (current.capabilityTier < 1 || approvedOrigins.size === 0) return
    if (laneOptions.signal?.aborted) return

    // DELETE routes are part of the write surface: keep them so the engine can build the
    // function-level authorization hypothesis for them (the engine owns the tier gate).
    // Graphwire: read the full store (lossless), probe only the Phase-0 ranked subset when one
    // exists; otherwise use the risk-ranked cap. The store is never trimmed or rewritten.
    const allEndpoints = listEndpointsPaged(this.storage, current.id, { orderBy: 'risk' })
    const probeSelection = selectProbeCandidates({
      endpoints: allEndpoints,
      probePlan: this.host.probePlans.get(this.storage, current.id),
      cap: ENGINE_PROBE_CAP,
      approvedOrigins,
    })
    const storedEndpoints = probeSelection.targets
    this.emitProbeSelectionTelemetry(current.id, 'deterministic_engine.probe_selection', probeSelection, '; full store retained')
    if (probeSelection.usedPlan) {
      try {
        this.storage.event(
          current.id, 'deterministic_engine.probe_plan_applied',
          `Engine probing ${probeSelection.selected} of ${probeSelection.selected + probeSelection.skippedStored} candidate routes from the ranked plan (full store retained).`,
          { usedPlan: true, probed: probeSelection.selected, skippedStored: probeSelection.skippedStored },
        )
      } catch { /* run may be gone */ }
    }
    const paramsByEndpoint = indexEndpointParams(this.storage, current.id)
    const asset = current.candidates.find(c => approvedOrigins.has(c.origin) && current.approved.includes(c.id))
    if (!asset) return

    const leadFacts = this.storage.listFacts(current.id, { includeTainted: false, limit: 200 })
    const codeLeadFactIds = leadFacts
      .filter(fact => fact.data?.kind === 'det_lead' && fact.data.source === 'program_graph')
      .map(fact => fact.id).slice(0, 8)
    const codeLeadTargets = prioritizeCodeLeadTargets(graphLeadTargets(leadFacts))
    const codeLeadKeys = new Set(codeLeadTargets.map(target => `${target.method.toUpperCase()}|${target.pathTemplate}`))

    const codeLeadObjective = codeLeadTargets.length
      ? `Deterministic closed loop over Tier-A code leads (${[...new Set(codeLeadTargets.map(t => `${t.method.toUpperCase()} ${t.pathTemplate}`))].slice(0, 6).join(', ')}): risk-ranked triage, differential probes and Zero-LLM replay verification.`
      : 'Deterministic closed loop: risk-ranked triage, differential probes and Zero-LLM replay verification.'
    const claimed = this.claimFloorWorker(
      current, asset, 'Deterministic differential engine', codeLeadObjective.slice(0, 400),
      15 * 60_000, { sourceOrigins: [...approvedOrigins].sort(), ...(codeLeadFactIds.length ? { parentFactIds: codeLeadFactIds } : {}) },
    )
    if (laneOptions.onAssignment) {
      try { laneOptions.onAssignment(claimed.id) } catch { /* bookkeeping only */ }
    }
    const controller = new AbortController()
    if (laneOptions.signal) {
      if (laneOptions.signal.aborted) controller.abort(laneOptions.signal.reason)
      else laneOptions.signal.addEventListener('abort', () => controller.abort(laneOptions.signal?.reason), { once: true })
    }
    const job: Active = { assignment: claimed, origins: new Set(approvedOrigins), controller }
    const { grant, currentSecrets } = this.host.buildGrant(job, current, approvedOrigins)
    const signal = controller.signal
    const recordExchange = this.createFloorExchangeRecorder(current.id, claimed.id, currentSecrets)

    let leadCount = 0
    try {
      let derivedTargets: Array<Omit<DerivedRouteTarget, 'params'> & { source?: string; params: Array<{ name: string; location: string }> }> = []
      try {
        const specTargets = this.deriveDeterministicRouteTargets(current, approvedOrigins, storedEndpoints)
        // Graphwire: Program-Graph code→runtime hypotheses are probed first by the floor. Their
        // concrete identifier-form reads seed the authz matrix when the sink route has no
        // collection of its own.
        const tenantLabels = tenantLabelsFromRoleLabels(
          [...resolveRunPersonas(this.storage, current.projectId, current.approvedPersonaIds).values()]
            .map(persona => persona.roleLabel),
        )
        const codeLeadIdentifierTargets = deriveCodeLeadIdentifierTargets({
          targets: codeLeadTargets,
          tenants: tenantLabels,
          existing: [...storedEndpoints, ...specTargets],
        })
        derivedTargets = [
          ...specTargets,
          ...await this.deriveRuntimeRouteMapTargets(current, approvedOrigins, grant, claimed, signal, recordExchange),
          ...codeLeadIdentifierTargets,
          ...codeLeadTargets,
        ].filter((target, idx, all) =>
          all.findIndex(other => other.origin === target.origin && other.method === target.method && other.pathTemplate === target.pathTemplate) === idx,
        )
      } catch (error) {
        this.storage.event(
          current.id,
          'deterministic_engine.derived_failed',
          `Derived route expansion failed: ${error instanceof Error ? error.message.slice(0, 200) : String(error).slice(0, 200)}`,
        )
      }

      const paramLocation = (value: string): EngineEndpoint['params'][number]['location'] | null => {
        return ['query', 'json', 'form', 'path', 'header', 'xml', 'graphql_var'].includes(value)
          ? value as EngineEndpoint['params'][number]['location']
          : null
      }

      const endpoints: EngineEndpoint[] = []
      const seenEndpoints = new Set<string>()
      const pushEndpoint = (endpoint: EngineEndpoint) => {
        const key = `${endpoint.origin}|${endpoint.method.toUpperCase()}|${endpoint.pathTemplate}`
        if (seenEndpoints.has(key)) return
        seenEndpoints.add(key)
        endpoints.push(endpoint)
      }
      for (const endpoint of storedEndpoints) {
        pushEndpoint({
          id: endpoint.id,
          origin: endpoint.origin,
          method: endpoint.method,
          pathTemplate: endpoint.pathTemplate,
          params: (paramsByEndpoint.get(endpoint.id) ?? []).flatMap(param => {
            const location = paramLocation(param.location)
            return location ? [{ name: param.name, location, isObjectId: param.isObjectId, isCsrf: param.isCsrf }] : []
          }),
          riskScore: codeLeadKeys.has(`${endpoint.method.toUpperCase()}|${endpoint.pathTemplate}`)
            ? Math.max(endpoint.riskScore, CODE_LEAD_PRIORITY_RISK)
            : endpoint.riskScore,
          sinkKinds: endpoint.sinkKinds,
          source: endpoint.source,
        })
      }
      for (const [idx, target] of derivedTargets.entries()) {
        pushEndpoint({
          id: `derived:${idx}:${target.method}:${target.pathTemplate}`,
          origin: target.origin,
          method: target.method,
          pathTemplate: target.pathTemplate,
          params: target.params.flatMap(param => {
            const location = paramLocation(param.location)
            return location ? [{ name: param.name, location }] : []
          }),
          riskScore: target.riskScore,
          source: target.source ?? 'openapi',
        })
      }
      if (!endpoints.length) return

      const personas: EnginePersona[] = sortPersonasLowestPrivFirst(resolveRunPersonas(this.storage, current.projectId, current.approvedPersonaIds).values())
        .filter(persona => persona.originAllowlist.some(origin => approvedOrigins.has(origin)))
        .map(persona => {
          const identity = resolvePersonaIdentity({
            roleLabel: persona.roleLabel,
            tenantRef: persona.tenantRef ?? null,
            privilege: persona.privilege ?? null,
            handle: persona.handle,
          })
          return {
            handle: persona.handle,
            roleLabel: persona.roleLabel,
            privilege: identity.privilege,
            tenant: identity.tenant ?? undefined,
          }
        })

      // Phase A has its own allowance in split mode (`floorRequestBudget`), so the floor can never
      // spend the agents' requests. Legacy mode keeps the shared remainder as the only cap. The
      // deep policy is unchanged: the floor is still never halved just because agents will run.
      this.host.beginFloorRequestPhase(current)
      const remainingRequests = this.host.phaseRequestRemaining(current) ?? 700
      const requestCap = Math.max(0, Math.min(1800, remainingRequests))
      const durationCap = laneOptions.maxDurationMs ?? 240_000
      // v6 environment contract: shared staging gets a short, tightly capped floor pass so it can
      // never dominate the engagement budget, and every created entity carries the run tag.
      const environmentMode = this.storage.scopePolicy(current).mode
      const entityTag = environmentMode === 'staging_isolated' ? tenantTagForRun(current.id) : undefined
      const stagingCap = environmentMode === 'staging_isolated'
        ? Math.max(50, Math.floor((current.budgetRequests > 0 ? current.budgetRequests : requestCap) * 0.2))
        : requestCap
      const maxRequests = Math.min(requestCap, stagingCap)
      const maxDurationMs = environmentMode === 'staging_isolated' ? Math.min(durationCap, 90_000) : durationCap
      const wallMarginMs = laneOptions.maxDurationMs !== undefined
        ? Math.min(agenticFloorWallMarginMs, Math.max(200, Math.floor(maxDurationMs * 0.2)))
        : undefined
      const maxHypotheses = 90

      this.storage.event(
        current.id,
        'deterministic_engine.started',
        `Deterministic engine triaging ${endpoints.length} endpoint(s) (request cap ${maxRequests}, ${Math.round(maxDurationMs / 1000)}s).`,
        {
          endpoints: endpoints.length,
          stored: storedEndpoints.length,
          derived: derivedTargets.length,
          personas: personas.length,
          maxRequests,
          maxDurationMs,
        },
      )

      // Observational precondition telemetry (never alters engine guard semantics).
      const engineOrigins = [...new Set(endpoints.map(ep => ep.origin))]
      const canaryReady = (() => {
        try {
          if (!this.canaryBroker) return false
          const oobStatus = this.canaryBroker.oob.status()
          return (oobStatus.bindings > 0 || oobStatus.publicEnabled) && oobStatus.problems.length === 0
        } catch {
          return false
        }
      })()
      for (const origin of engineOrigins) {
        if (current.capabilityTier < 2) {
          this.emitPreconditionUnmet(current.id, {
            origin,
            precondition: 'tier',
            vulnClass: 'bola',
            required: 'tier>=2',
            observed: `tier=${current.capabilityTier}`,
            method: 'ANY',
            route: '*',
            skippedCount: 1,
            source: 'floor.deterministic_engine_tier',
          })
        } else if (personas.length < 2) {
          this.emitPreconditionUnmet(current.id, {
            origin,
            precondition: 'persona_count',
            vulnClass: 'bola',
            required: 'personas>=2',
            observed: `personas=${personas.length}`,
            method: 'ANY',
            route: '*',
            skippedCount: 1,
            source: 'floor.deterministic_engine_personas',
          })
        }
        if (!this.browser) {
          this.emitPreconditionUnmet(current.id, {
            origin,
            precondition: 'browser',
            vulnClass: 'dom-xss',
            required: 'browser_available',
            observed: 'browser=unavailable',
            method: 'GET',
            route: '*',
            skippedCount: 1,
            source: 'floor.deterministic_engine_browser',
          })
        }
        if (!canaryReady) {
          this.emitPreconditionUnmet(current.id, {
            origin,
            precondition: 'canary',
            vulnClass: 'oob-ssrf',
            required: 'canary_listener_ready',
            observed: 'canary=unavailable',
            method: 'ANY',
            route: '*',
            skippedCount: 1,
            source: 'floor.deterministic_engine_canary',
          })
        }
      }

      const report = await runDeterministicEngine({
        runId: current.id,
        assignmentId: claimed.id,
        signal,
        endpoints,
        personas,
        broker: this.broker,
        grant,
        backend: this.backend,
        canaryBroker: this.canaryBroker,
        browser: this.browser,
        storage: this.storage,
        tier: current.capabilityTier,
        maxRequests, maxDurationMs, maxHypotheses,
        ...(wallMarginMs !== undefined ? { wallMarginMs } : {}),
        environmentMode,
        ...(entityTag ? { entityTag } : {}),
        ...(entityTag ? { cleanupEndpoints: allEndpoints } : {}),
        recordExchange,
        log: (kind, message, data) => {
          try { this.storage.event(current.id, kind, message, data ?? {}) } catch { /* run may be gone */ }
        },
        onConfirmed: input => this.persistDeterministicConfirmed({
          run: this.storage.run(current.id),
          assignment: claimed,
          asset,
          confirmed: input,
          secrets: currentSecrets(),
        }),
        onLead: lead => {
          if (leadCount >= 16) return
          leadCount += 1
          const leadRun = this.storage.run(current.id)
          this.persistDeterministicLead({
            run: leadRun,
            assignment: claimed,
            lead,
            secrets: currentSecrets(),
          })
        },
      })

      const byClass = Object.entries(report.byClass)
        .map(([intent, stats]) => `${intent}:${stats.confirmed}/${stats.hypotheses}`)
        .join(' ')
      const addCounter = (map: Map<string, number>, delta: number) => map.set(current.id, (map.get(current.id) ?? 0) + delta)
      if (report.stagingTaggedMutations > 0 || report.stagingUntaggedSkipped > 0 || report.stagingCleaned > 0) {
        addCounter(this.host.stagingTaggedMutations, report.stagingTaggedMutations)
        addCounter(this.host.stagingUntaggedSkipped, report.stagingUntaggedSkipped)
        addCounter(this.host.stagingCleaned, report.stagingCleaned)
        if (report.stagingCreatedEntityIds.length > 0) {
          const set = this.host.stagingCreatedEntities.get(current.id) ?? new Set<string>()
          for (const id of report.stagingCreatedEntityIds) set.add(id)
          this.host.stagingCreatedEntities.set(current.id, set)
        }
        this.storage.event(
          current.id, 'staging.mutations',
          `Staging pass tagged ${report.stagingTaggedMutations} mutation(s), skipped ${report.stagingUntaggedSkipped} untaggable, cleaned ${report.stagingCleaned}.`,
          {
            stagingTaggedMutations: report.stagingTaggedMutations,
            stagingUntaggedSkipped: report.stagingUntaggedSkipped,
            stagingCleaned: report.stagingCleaned,
            createdEntityIds: report.stagingCreatedEntityIds.slice(0, 50),
          },
        )
      }
      const unprobedPersisted = this.persistUnprobedTailLeads({
        run: this.storage.run(current.id),
        assignment: claimed,
        unprobedTail: report.unprobedTail,
        secrets: currentSecrets(),
      })
      if (report.cappedOut.length > 0) {
        this.storage.event(
          current.id,
          'deterministic_engine.capped_out',
          `Deterministic engine capped/unprobed ${report.unprobedTail.length} hypothesis(es) across ${Object.keys(report.byClassUnprobed).length} class(es); persisted ${unprobedPersisted} det_lead fact(s).`,
          {
            stoppedReason: report.stoppedReason,
            cappedOut: report.cappedOut,
            byClassUnprobed: report.byClassUnprobed,
            unprobedTailCount: report.unprobedTail.length,
            unprobedPersisted,
          },
        )
      }
      this.storage.event(
        current.id, 'deterministic_engine.summary',
        `Deterministic engine used ${report.requestsUsed} request(s), confirmed ${report.confirmed}, rejected ${report.rejectedSpecs}, leads ${report.leads}.`,
        {
          requestsUsed: report.requestsUsed, endpointsConsidered: report.endpointsConsidered,
          endpointsHarvested: report.endpointsHarvested, hypothesesFormed: report.hypothesesFormed,
          hypothesesRun: report.hypothesesRun, signals: report.signals, specsSubmitted: report.specsSubmitted,
          confirmed: report.confirmed, rejectedSpecs: report.rejectedSpecs, leads: report.leads,
          stoppedReason: report.stoppedReason, durationMs: report.durationMs, byClass,
          byClassUnprobed: report.byClassUnprobed,
          cappedOut: report.cappedOut,
          unprobedTailCount: report.unprobedTail.length,
          unprobedPersisted,
          stagingTaggedMutations: report.stagingTaggedMutations,
          stagingUntaggedSkipped: report.stagingUntaggedSkipped,
          stagingCleaned: report.stagingCleaned,
        },
      )
      this.storage.message(
        current.id,
        current.coordinatorId,
        'kovo',
        `Deterministic engine finished: ${report.confirmed} confirmed finding(s) from ${report.hypothesesFormed} hypothesis(es), ${report.specsSubmitted} replay spec(s), ${report.requestsUsed} request(s) (${report.stoppedReason}).${byClass ? ` Classes ${byClass}.` : ''}`,
      )
    } finally {
      this.completeFloorWorker(claimed.id, 'Deterministic engine complete.')
    }
  }

  /** Persist a replay-confirmed runtime finding. Never called for an unverified signal. */
  persistDeterministicConfirmed(input: {
    run: Run
    assignment: Assignment
    asset: Candidate
    confirmed: EngineConfirmed
    secrets: readonly NamedSecret[]
  }): string | null {
    const { run, assignment, asset, confirmed, secrets } = input
    const spec = confirmed.spec
    if (spec.kind === 'static_ast_proof') return null
    if (confirmed.result.verdict !== 'confirmed') return null
    const duplicate = this.checkSpecDuplicate(run, spec, this.verifiedEndpointOf(confirmed.result))
    if (duplicate.isDuplicate) return null

    const origins = [...new Set(replaySpecOrigins(spec))].filter(origin => this.host.permitted(run, origin))
    const fact = this.storage.addFact(run, assignment, {
      kind: 'note',
      origin: spec.origin,
      summary: `Replay-verified deterministic finding: ${spec.title}`,
      data: {
        subkind: 'deterministic_engine_confirmed',
        source: 'deterministic_engine',
        attribution: 'deterministic',
        vulnClass: confirmed.vulnClass,
        endpoint: confirmed.endpoint,
        probeClass: confirmed.hypothesis.probeClass,
        specKind: spec.kind,
        verdict: confirmed.result.verdict,
        verificationTier: confirmed.result.verificationTier ?? 'runtime_confirmed',
        controlPassed: confirmed.result.outcome.controlPassed,
        observed: confirmed.result.outcome.observed.slice(0, 400),
      },
      exchangeIds: confirmed.exchangeIds.slice(0, 5),
      sourceOrigins: origins,
      secrets,
    })

    const findingId = randomUUID()
    const specRow = this.host.createConfirmedReplaySpec(run, assignment, findingId, spec, origins, confirmed.result, secrets)
    const artifact = this.storage.addArtifact(
      run,
      assignment,
      'replay',
      `Deterministic verified · ${spec.title}`,
      JSON.stringify({
        replaySpecId: specRow.id,
        specSha256: specRow.specSha256,
        kind: spec.kind,
        verdict: confirmed.result.verdict,
        verificationTier: confirmed.result.verificationTier ?? 'runtime_confirmed',
        outcome: confirmed.result.outcome,
        exchangeIds: confirmed.result.exchangeIds,
        evidenceSha256: confirmed.result.evidenceSha256,
        evidencePayload: confirmed.result.evidencePayload,
      }, null, 2),
      `replay:${specRow.id}`,
      secrets,
    )
    const uniqueTitle = `${spec.title.slice(0, 150)} · ${confirmed.hypothesis.method} ${confirmed.endpoint}`.slice(0, 200)
    const finding = buildChainFindingBase(spec, findingId, specRow.id, run.scopeRevision, {
      title: uniqueTitle,
      status: 'confirmed',
      verificationTier: 'runtime_confirmed',
      reason: redact(confirmed.result.outcome.reason || spec.severityRationale, secrets),
      confidence: 'high',
      verification: `Deterministic Zero-LLM ${spec.kind} replay confirmed (controlPassed=${confirmed.result.outcome.controlPassed}), verified by the engine's own differential pass.`,
      fingerprintHash: duplicate.fingerprint.hash,
      chainFactIds: [fact.id],
      exchangeIds: [...new Set(confirmed.exchangeIds)].slice(0, 6),
      evidenceIds: [artifact.id],
    })
    const saved = this.storage.upsertChainFinding(
      run, asset.id, finding, specRow.id, origins,
      { provenance: 'floor', verificationClass: 'runtime_confirmed' },
    )
    this.storage.addGraphEdge(run.id, { fromKind: 'fact', fromId: fact.id, toKind: 'finding', toId: saved.id, edgeKind: 'proves' })
    recordReportedFindingCoverage(
      this.storage,
      run,
      assignment.id,
      spec.origin,
      spec.category,
      `Deterministic verified: ${spec.title}`,
      saved.id,
      (r, o) => this.host.permitted(r, o),
      {
        route: `${confirmed.hypothesis.method.toUpperCase()} ${confirmed.endpoint}`,
        exchangeIds: confirmed.exchangeIds,
      },
    )
    this.storage.event(
      run.id,
      'deterministic_engine.confirmed',
      `Deterministic engine confirmed ${confirmed.vulnClass} on ${confirmed.endpoint} (${spec.kind}, attribution=deterministic).`,
      {
        attribution: 'deterministic',
        endpoint: confirmed.endpoint,
        vulnClass: confirmed.vulnClass,
        probeClass: confirmed.hypothesis.probeClass,
        specKind: spec.kind,
        findingId: saved.id,
        exchangeCount: confirmed.exchangeIds.length,
      },
    )
    return saved.id
  }

  /** Persist floor-capped / deadline-dropped unprobed tail hypotheses as `det_lead` facts. */
  persistUnprobedTailLeads(input: {
    run: Run
    assignment: Assignment
    unprobedTail: ReadonlyArray<{
      origin: string
      method: string
      endpoint: string
      intent: string
      probeClass: string
      param: string | null
      risk: number
      stage: string
      reason: string
    }>
    secrets: readonly NamedSecret[]
    maxFacts?: number
  }): number {
    const { run, assignment, unprobedTail, secrets } = input
    const limit = Math.max(0, Math.floor(input.maxFacts ?? 24))
    if (!unprobedTail.length || limit === 0) return 0
    const seen = new Set<string>()
    let persisted = 0
    for (const item of unprobedTail) {
      if (persisted >= limit) break
      if (!this.host.permitted(run, item.origin)) continue
      const key = `${item.origin}|${item.method.toUpperCase()}|${item.endpoint}|${item.probeClass}`
      if (seen.has(key)) continue
      seen.add(key)
      try {
        this.storage.addFact(run, assignment, {
          kind: 'note',
          origin: item.origin,
          summary: `Unprobed floor tail (${item.stage}, ${item.probeClass}) on ${item.method.toUpperCase()} ${item.endpoint}: ${item.reason}`,
          data: {
            subkind: 'deterministic_engine_unprobed_tail',
            source: 'deterministic_engine',
            kind: 'det_lead',
            attribution: 'deterministic',
            probeClass: item.probeClass,
            intent: item.intent,
            endpoint: item.endpoint,
            method: item.method.toUpperCase(),
            param: item.param,
            risk: item.risk,
            cappedOutStage: item.stage,
            reason: item.reason,
          },
          exchangeIds: [],
          sourceOrigins: [item.origin],
          secrets,
        })
        persisted += 1
      } catch (err) {
        try {
          this.storage.event(
            run.id,
            'deterministic_engine.tail_persist_warning',
            `Failed to persist unprobed tail det_lead for ${item.method} ${item.endpoint}: ${err instanceof Error ? err.message.slice(0, 160) : String(err).slice(0, 160)}`,
            { endpoint: item.endpoint, probeClass: item.probeClass, stage: item.stage },
          )
        } catch { /* run may have been deleted */ }
      }
    }
    return persisted
  }

  /** Persist an unproven deterministic observation as a det_lead fact (never as a finding). */
  persistDeterministicLead(input: {
    run: Run
    assignment: Assignment
    lead: EngineLead
    secrets: readonly NamedSecret[]
  }): void {
    const { run, assignment, lead, secrets } = input
    const hyp = lead.hypothesis
    if (!this.host.permitted(run, hyp.endpoint.origin)) return
    const canaryId = lead.probe.anomalies
      .map(anomaly => anomaly.canaryId ?? anomaly.token ?? anomaly.canaryToken)
      .find((value): value is string => typeof value === 'string' && value.length > 0)
    try {
      this.storage.addFact(run, assignment, {
        kind: 'note',
        origin: hyp.endpoint.origin,
        summary: `Unverified deterministic lead (${hyp.probeClass}) on ${hyp.method} ${hyp.endpoint.pathTemplate}: ${lead.summary}`,
        data: {
          subkind: 'deterministic_engine_lead',
          source: 'deterministic_engine',
          kind: 'det_lead',
          attribution: 'deterministic',
          probeClass: hyp.probeClass,
          intent: hyp.intent,
          endpoint: hyp.endpoint.pathTemplate,
          method: hyp.method,
          param: hyp.param?.name ?? null,
          exchangeId: lead.probe.exchangeIds[0] ?? null,
          ...(canaryId ? { canaryId } : {}),
          reason: lead.summary,
          verdict: lead.probe.verdict,
          anomalies: lead.probe.anomalies.slice(0, 4),
        },
        exchangeIds: lead.probe.exchangeIds.slice(0, 5),
        sourceOrigins: [hyp.endpoint.origin],
        secrets,
      })
      this.storage.event(
        run.id,
        'deterministic_engine.lead',
        `Unverified deterministic lead: ${hyp.probeClass} ${hyp.method} ${hyp.endpoint.pathTemplate}.`,
        { attribution: 'deterministic', endpoint: hyp.endpoint.pathTemplate, probeClass: hyp.probeClass },
      )
    } catch { /* lead persistence is best-effort */ }
  }

}
