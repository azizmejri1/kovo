import { BrokerDenied } from './boundary/transport/broker.ts'
import type { BrokerExchangeResult, Grant, RequestBroker } from './boundary/transport/broker.ts'
import type { CanaryBroker } from './boundary/transport/canary-broker.ts'
import { loadSafeTemplates, selectSafeTemplates, selectTemplateIdsForCves } from '../templates/loader.ts'
import type { SafeTemplate, TemplateMatcher } from '../templates/loader.ts'
import type { Store } from './store.ts'
// Probe families live in ./probes and are dispatched through the static registry.
import { assertSafeParamName, clampMaxRequests, isPrivateOrLoopbackHost, randToken } from './probes/context.ts'
import type { DiffContext, DiffOutcome, DifferentialResult, InjectedRequest, ProbeDifferentialRequest, StopReason } from './probes/context.ts'
import { probeModuleFor } from './probes/registry.ts'
import { validateXxeCustomPayload } from './probes/xxe.ts'
import { resolveGraphqlArgQuery } from './probes/graphql.ts'
import { calibrateOrigin, matchesBaseline } from './discovery/surface/surface-engine-calibration.ts'
import { probeSurfaceMethods, probeSurfacePaths } from './discovery/surface/surface-engine-modes.ts'
import { probeSurfaceParams } from './discovery/surface/surface-engine-params.ts'
import { clampProbeTimeoutMs, preflight, ProbeRunner, safeProbePath, StopProbe, surfaceProbeTimeoutMs } from './discovery/surface/surface-engine-runner.ts'
import { matcherPartText, pathResolves, snippetAround, substitute, templateNeedsDiscoveredPath } from './discovery/surface/surface-engine-template-match.ts'
import type { ProbeSurfaceRequest, ProbeSurfaceResult, SurfaceAnomaly, SurfaceCalibration, SurfaceModeTally, SurfaceTruncationRecord, SurfaceWordlistName } from './discovery/surface/surface-engine-types.ts'

export { FORBIDDEN_PROTO_KEYS, appendCacheBuster, assertSafeParamName, clampMaxRequests, dbErrorDialect, defaultSurfaceMaxRequests, escapeXmlAttr, escapeXmlText, hasForbiddenProtoSegment, injectUniversalParam, isForbiddenProtoSegment, normalizeEphemeralNoise, responseSimilarity, setJsonPath, surfaceMaxRequestsCeiling, surfaceParamLocations, toSafeJsonContainer } from './probes/context.ts'
export type { DifferentialProbeClass, DifferentialResult, ProbeDifferentialRequest, StopReason, SurfaceParamLocation, UniversalInjectInput } from './probes/context.ts'
export { analyzeXssReflection } from './probes/xss.ts'
export type { ReflectionAnalysis, ReflectionContext } from './probes/xss.ts'
export { parseGraphqlIntrospection, parseGraphqlSdl } from './probes/graphql.ts'
export type { GraphqlFieldArg, GraphqlFieldDef, GraphqlParsedSchema } from './probes/graphql.ts'
export { redirectHostOf, redirectTargetOf } from './probes/open-redirect.ts'
// probe_surface / run_safe_templates building blocks live in ./discovery/surface/surface-engine-*.ts.
export { maxWorkerPaths } from './discovery/surface/surface-engine-modes.ts'
export { maxParamCandidates } from './discovery/surface/surface-engine-params.ts'
export { surfaceMaxConcurrency, surfaceProbeTimeoutMs } from './discovery/surface/surface-engine-runner.ts'
export type { ProbeSurfaceRequest, ProbeSurfaceResult, SurfaceAnomaly, SurfaceCalibration, SurfaceTruncationRecord, SurfaceWordlistName } from './discovery/surface/surface-engine-types.ts'

export const surfaceWordlists: Record<SurfaceWordlistName, readonly string[]> = {
  'api-routes': [
    '/api', '/api/v1', '/api/v2', '/api/users', '/api/user', '/api/me', '/api/profile', '/api/account',
    '/api/accounts', '/api/admin', '/api/config', '/api/settings', '/api/health', '/api/status', '/api/version',
    '/api/projects', '/api/orgs', '/api/organizations', '/api/teams', '/api/invoices', '/api/orders',
    '/api/files', '/api/upload', '/api/search', '/api/export', '/api/webhooks', '/api/keys', '/api/tokens',
    '/api/auth/session', '/api/auth/me', '/v1', '/v2', '/rest', '/trpc', '/internal', '/admin',
  ],
  'nextjs-routes': [
    '/_next/data', '/_next/image', '/_next/static/chunks/main.js.map', '/_next/static/chunks/pages/_app.js',
    '/api/auth/providers', '/api/auth/csrf', '/api/auth/session', '/api/trpc', '/_next/webpack-hmr',
    '/__nextjs_original-stack-frame', '/api/revalidate', '/api/preview', '/api/draft', '/api/og',
    '/sitemap.xml', '/robots.txt', '/manifest.json', '/_vercel/insights/script.js',
  ],
  'graphql-endpoints': [
    '/graphql', '/api/graphql', '/graphql/v1', '/v1/graphql', '/query', '/gql', '/graphiql', '/playground',
    '/altair', '/graphql/console', '/api/gql', '/subscriptions',
  ],
  'swagger-openapi': [
    '/swagger.json', '/swagger.yaml', '/swagger-ui.html', '/swagger-ui/index.html', '/swagger/index.html',
    '/openapi.json', '/openapi.yaml', '/openapi', '/v2/api-docs', '/v3/api-docs', '/api-docs', '/api/docs',
    '/api/swagger.json', '/docs', '/redoc', '/api-json', '/api/openapi.json', '/documentation/json',
    '/.well-known/openapi',
  ],
  'well-known': [
    '/.well-known/security.txt', '/.well-known/openid-configuration', '/.well-known/oauth-authorization-server',
    '/.well-known/jwks.json', '/.well-known/assetlinks.json', '/.well-known/apple-app-site-association',
    '/.well-known/change-password', '/.well-known/host-meta', '/.well-known/webfinger', '/.well-known/mta-sts.txt',
    '/robots.txt', '/sitemap.xml', '/humans.txt', '/crossdomain.xml', '/clientaccesspolicy.xml',
  ],
  'debug-actuator': [
    '/actuator', '/actuator/health', '/actuator/env', '/actuator/mappings', '/actuator/beans', '/actuator/metrics',
    '/actuator/loggers', '/actuator/configprops', '/actuator/info', '/metrics', '/health', '/healthz', '/status',
    '/debug', '/debug/vars', '/debug/pprof/', '/server-status', '/server-info', '/nginx_status', '/_debug',
    '/__debug__/', '/console', '/phpinfo.php', '/info', '/trace', '/elmah.axd', '/telescope', '/horizon',
    '/_profiler', '/admin/health',
  ],
  'backup-config': [
    '/.env', '/.env.local', '/.env.production', '/.git/config', '/.git/HEAD', '/.gitignore', '/.svn/entries',
    '/.DS_Store', '/config.json', '/config.js', '/config.yml', '/config.yaml', '/appsettings.json', '/web.config',
    '/wp-config.php.bak', '/backup.zip', '/backup.sql', '/db.sql', '/dump.sql', '/database.sqlite',
    '/docker-compose.yml', '/Dockerfile', '/package.json', '/composer.json', '/.npmrc', '/.htaccess',
  ],
}

const commonParamWordlist: readonly string[] = [
  'id', 'user', 'user_id', 'uid', 'account', 'org', 'org_id', 'tenant', 'debug', 'test', 'admin', 'role', 'token',
  'key', 'api_key', 'redirect', 'redirect_uri', 'return', 'returnUrl', 'next', 'url', 'uri', 'callback', 'file',
  'path', 'page', 'limit', 'offset', 'sort', 'order', 'q', 'query', 'search', 'filter', 'format', 'lang', 'locale',
  'view', 'template', 'include', 'fields', 'expand', 'cursor', 'type', 'status', 'name', 'email', 'from', 'to',
  'host', 'domain', 'ref', 'source', 'mode', 'preview', 'draft', 'version', 'verbose', 'trace',
]

// probe_surface

export async function probeSurface(
  req: ProbeSurfaceRequest,
  broker: RequestBroker,
  grant: Grant,
  signal: AbortSignal,
): Promise<ProbeSurfaceResult> {
  const started = Date.now()
  const origin = preflight(req.origin, grant)
  const max = clampMaxRequests(req.maxRequests)
  const runner = new ProbeRunner(broker, grant, signal, max, req.persona, req.onExchange, clampProbeTimeoutMs(req.timeoutMs))
  const anomalies: SurfaceAnomaly[] = []
  const notes: string[] = []
  const truncations: SurfaceTruncationRecord[] = []
  const recordTruncation = (category: string, cap: number, observed: number) => {
    if (observed > cap) {
      truncations.push({ category, cap, observed, dropped: observed - cap })
    }
  }
  const tally: SurfaceModeTally = {
    candidates: 0, suppressedAsBaseline: 0, suppressedNotFound: 0, calibration: null, baselineSignature: 'n/a',
  }

  // The baseline root is never a parameter-discovery target; probing it duplicates the recorded
  // baseline request (and breaks crash-recovery no-duplication).
  if (req.mode === 'params' && ((req.basePath ?? '/').split('?')[0] || '/') === '/') {
    return {
      mode: req.mode, origin, requestsSent: 0, maxRequests: max, candidates: 0,
      suppressedAsBaseline: 0, suppressedNotFound: 0, deniedRequests: 0,
      anomalies: [], calibration: null, baselineSignature: 'n/a', stoppedReason: null,
      exchangeIds: [], notes: ['Skipped parameter probing of the baseline site root.'],
      durationMs: Date.now() - started,
    }
  }

  const ctx = { req, origin, max, runner, anomalies, notes, recordTruncation, tally }
  try {
    if (req.mode === 'paths') {
      await probeSurfacePaths(ctx, surfaceWordlists)
    } else if (req.mode === 'params') {
      await probeSurfaceParams(ctx, commonParamWordlist)
    } else {
      const endpoints = [...new Set([...(req.paths ?? []), ...(req.basePath ? [req.basePath] : [])])]
        .filter(p => safeProbePath(p.split('?')[0])).slice(0, 20)
      if (endpoints.length === 0) throw new BrokerDenied('methods mode requires basePath or paths.')
      await probeSurfaceMethods(ctx, endpoints)
    }
  } catch (err) {
    if (err instanceof StopProbe) {
      // stopReason already recorded on the runner
    } else if (err instanceof BrokerDenied) {
      runner.stopReason ??= 'denied'
      notes.push(err.message)
    } else {
      throw err
    }
  }

  return {
    mode: req.mode,
    origin,
    requestsSent: runner.sent,
    maxRequests: max,
    candidates: tally.candidates,
    suppressedAsBaseline: tally.suppressedAsBaseline,
    suppressedNotFound: tally.suppressedNotFound,
    deniedRequests: runner.denied,
    anomalies,
    calibration: tally.calibration,
    baselineSignature: tally.baselineSignature,
    stoppedReason: runner.stopReason,
    exchangeIds: runner.exchangeIds,
    notes,
    ...(truncations.length > 0 ? { truncations } : {}),
    durationMs: Date.now() - started,
  }
}

export async function probeDifferential(
  req: ProbeDifferentialRequest,
  broker: RequestBroker,
  grant: Grant,
  canaryBroker: CanaryBroker | undefined,
  signal: AbortSignal,
): Promise<DifferentialResult> {
  const started = Date.now()
  const origin = preflight(req.origin, grant)
  const probePathname = req.pathAndQuery.split('?')[0] || '/'
  // The site root is the approved baseline page, not a differential probe target. Re-probing it
  // duplicates the baseline request (and, after crash recovery, violates the no-duplicate invariant).
  if (probePathname === '/') {
    return {
      probeClass: req.probeClass,
      origin,
      pathAndQuery: req.pathAndQuery,
      verdict: 'inconclusive',
      summary: 'Baseline route is not differential-probed.',
      anomalies: [],
      details: { skipped: 'baseline_root' },
      requestsSent: 0,
      exchangeIds: [],
      stoppedReason: null,
      notes: ['Skipped differential probing of the baseline site root.'],
      durationMs: Date.now() - started,
    }
  }
  const max = clampMaxRequests(req.maxRequests ?? 60)
  const runner = new ProbeRunner(broker, grant, signal, max, req.persona, req.onExchange, surfaceProbeTimeoutMs)
  const notes: string[] = []
  const anomalies: Array<Record<string, unknown>> = []
  let outcome: DiffOutcome = { verdict: 'inconclusive', summary: 'Probe did not run.', details: {} }

  if (!safeProbePath(req.pathAndQuery.split('?')[0].replace(/\{\{[a-zA-Z0-9_]+\}\}/g, 'x'))) {
    throw new BrokerDenied('pathAndQuery is invalid or blocked by the destructive-payload denylist.')
  }
  // R2-C-2 ingress guard: reject prototype accessor segments on all parameter/field names before
  // building any request object or dispatching to probe modules.
  if (req.param !== undefined) assertSafeParamName(req.param, 'param')
  if (req.bodyField !== undefined) assertSafeParamName(req.bodyField, 'bodyField')
  if (req.stateField !== undefined) assertSafeParamName(req.stateField, 'stateField')
  if (req.quantityField !== undefined) assertSafeParamName(req.quantityField, 'quantityField')
  if (req.readStateField !== undefined) assertSafeParamName(req.readStateField, 'readStateField')
  if (req.candidateFields !== undefined) {
    for (const field of req.candidateFields) assertSafeParamName(field, 'candidateFields entry')
  }
  if (req.ssrfParams !== undefined) {
    for (const p of req.ssrfParams) assertSafeParamName(p, 'ssrfParams entry')
  }
  if (req.tokenFields !== undefined) {
    for (const f of req.tokenFields) assertSafeParamName(f, 'tokenFields entry')
  }
  if (req.probeClass === 'xxe_canary' && req.customPayload !== undefined) {
    validateXxeCustomPayload(req.customPayload)
  }

  const send = async (r: InjectedRequest & { persona?: string }): Promise<BrokerExchangeResult | null> => {
    const res = await runner.send({
      origin,
      ...(req.session ? { session: req.session } : {}),
      ...(req.csrfBind !== undefined ? { csrfBind: req.csrfBind } : {}),
      ...(req.runId ? { runId: req.runId } : {}),
      ...(req.assignmentId ? { assignmentId: req.assignmentId } : {}),
      ...r,
      // Carry the differential class into the brokered request. A 5xx provoked by an
      // injection/parser payload is target evidence, so the broker must count it separately from
      // real target unavailability (it exempts that class from the availability circuit). The
      // class used to be dropped here, so a single payload-induced 5xx storm could open the origin
      // circuit and pause a healthy run.
      probeClass: r.probeClass ?? req.probeClass,
    })
    if (!res.ok) {
      // kovo-cap: render:probe-note-excerpt
      notes.push(`${r.method} ${r.pathAndQuery.slice(0, 80)} -> ${res.kind}: ${res.message.slice(0, 120)}`)
      if (res.kind === 'approval') runner.stop('approval_required')
      return null
    }
    runner.stage(res.ex)
    return res.ex
  }
  const ctx: DiffContext = { req, origin, runner, notes, anomalies, send }

  // GraphQL variable probes need a real operation that binds the argument under test.
  if (req.paramLocation === 'graphql_var' && !req.graphqlQuery) {
    try {
      await resolveGraphqlArgQuery(req, send)
    } catch (err) {
      if (err instanceof StopProbe) throw err
      // kovo-cap: render:probe-note-excerpt
      notes.push(`graphql operation resolution failed: ${err instanceof Error ? err.message.slice(0, 120) : String(err)}`)
    }
  }

  try {
    // One module per vulnerability family; the registry owns exclusive class dispatch.
    const mod = probeModuleFor(req.probeClass)
    if (!mod) {
      outcome = { verdict: 'inconclusive', summary: `No probe module owns ${req.probeClass}.`, details: {} }
    } else {
      outcome = await mod.run(ctx, { grant, canaryBroker, signal })
    }
  } catch (err) {
    if (err instanceof StopProbe) {
      outcome = { verdict: anomalies.length > 0 ? 'signal' : 'inconclusive', summary: `Probe stopped early (${err.reason}).`, details: outcome.details }
    } else if (err instanceof BrokerDenied) {
      runner.stopReason ??= 'denied'
      outcome = { verdict: 'inconclusive', summary: err.message, details: {} }
    } else {
      throw err
    }
  }

  return {
    probeClass: req.probeClass,
    origin,
    pathAndQuery: req.pathAndQuery,
    verdict: outcome.verdict,
    summary: outcome.summary,
    anomalies,
    details: outcome.details,
    requestsSent: runner.sent,
    exchangeIds: runner.exchangeIds,
    stoppedReason: runner.stopReason,
    notes,
    durationMs: Date.now() - started,
  }
}

// run_safe_templates: vetted declarative templates executed natively through RequestBroker

export interface RunSafeTemplatesRequest {
  origin: string
  /** tech_fingerprint tags + /repos dependency tags used to auto-filter templates */
  techFingerprint?: string[]
  templateIds?: string[]
  /** CVE ids from lockfile/trivy/curated advisories; auto-selects matching templates. */
  cveIds?: string[]
  /** Discovery-derived paths used to resolve {{discovered_protected_path}} / {{discovered_api_path}}. */
  discoveredPaths?: {
    protectedPaths?: string[]
    apiPaths?: string[]
  }
  maxTemplates?: number
  maxRequests?: number
  timeoutMs?: number
  persona?: string
  runId?: string
  assignmentId?: string
  storage?: Store
  templatesDir?: string
  onExchange?: (exchange: BrokerExchangeResult) => string | void
}

export interface TemplateMatch {
  templateId: string
  name: string
  severity: SafeTemplate['severity']
  factKind: 'cve_hypothesis' | 'candidate_lead'
  cve?: string
  cwe?: string
  tech: string[]
  method: string
  path: string
  status: number
  evidence: string[]
  controlStatus: number | null
  exchangeId?: string
  note: string
}

export interface RunSafeTemplatesResult {
  origin: string
  templatesAvailable: number
  templatesSelected: number
  templatesRun: number
  requestsSent: number
  maxRequests: number
  matches: TemplateMatch[]
  suppressed: Array<{ templateId: string; reason: 'spa_catchall' | 'control_matched' | 'no_match' }>
  skipped: Array<{ id: string; reason: string }>
  loadErrors: Array<{ file: string; error: string }>
  calibration: SurfaceCalibration | null
  baselineSignature: string
  stoppedReason: StopReason | null
  exchangeIds: string[]
  durationMs: number
}

export const defaultTemplateLimit = 60
export const templateLimitCeiling = 250

function evaluateMatchers(
  template: SafeTemplate,
  ex: BrokerExchangeResult,
  canaryHit: { hit: boolean; protocol?: string } | null,
): { matched: boolean; evidence: string[] } {
  const evidence: string[] = []
  const results = template.matchers.map((m: TemplateMatcher) => {
    if (m.type === 'status') {
      const ok = m.status.includes(ex.status)
      if (ok) evidence.push(`status ${ex.status}`)
      return ok
    }
    if (m.type === 'canary') {
      const ok = Boolean(canaryHit?.hit) && (m.protocol === 'any' || canaryHit?.protocol === m.protocol)
      if (ok) evidence.push(`canary callback (${canaryHit?.protocol ?? 'unknown'})`)
      return ok
    }
    const text = matcherPartText(m.part, ex)
    let found: boolean
    let hitText = ''
    if (m.type === 'word') {
      const hits = m.words.filter(w => text.toLowerCase().includes(w.toLowerCase()))
      found = m.condition === 'and' ? hits.length === m.words.length : hits.length > 0
      hitText = hits[0] ? snippetAround(text, hits[0]) : ''
    } else {
      const hits = m.regex.filter(r => new RegExp(r, 'im').test(text))
      found = m.condition === 'and' ? hits.length === m.regex.length : hits.length > 0
      const first = hits[0] ? new RegExp(hits[0], 'im').exec(text) : null
      hitText = first ? first[0].slice(0, 160) : ''
    }
    const ok = m.negative ? !found : found
    if (ok && !m.negative && hitText) evidence.push(hitText)
    return ok
  })
  const matched = template.matchersCondition === 'and' ? results.every(Boolean) : results.some(Boolean)
  return { matched, evidence: matched ? evidence.slice(0, 5) : [] }
}

export async function runSafeTemplates(
  req: RunSafeTemplatesRequest,
  broker: RequestBroker,
  grant: Grant,
  canaryBroker: CanaryBroker | undefined,
  signal: AbortSignal,
): Promise<RunSafeTemplatesResult> {
  const started = Date.now()
  const origin = preflight(req.origin, grant)
  const tier = grant.tier ?? 1
  const max = clampMaxRequests(req.maxRequests)
  const runner = new ProbeRunner(broker, grant, signal, max, req.persona, req.onExchange, clampProbeTimeoutMs(req.timeoutMs))
  const loaded = loadSafeTemplates({ dir: req.templatesDir })
  const limit = Math.max(1, Math.min(req.maxTemplates ?? defaultTemplateLimit, templateLimitCeiling))
  const cveTemplateIds = req.cveIds?.length
    ? selectTemplateIdsForCves(loaded.templates, req.cveIds)
    : []
  const templateIds = [...new Set([...(req.templateIds ?? []), ...cveTemplateIds])]
  const selection = selectSafeTemplates(loaded.templates, {
    techTags: req.techFingerprint,
    ...(templateIds.length ? { templateIds } : {}),
    ...(req.cveIds?.length ? { cveIds: req.cveIds } : {}),
    tier,
    maxTemplates: limit,
  })
  const matches: TemplateMatch[] = []
  const suppressed: RunSafeTemplatesResult['suppressed'] = []
  const skipped = [...selection.skipped]
  const protectedPaths = (req.discoveredPaths?.protectedPaths ?? []).filter(p => p.startsWith('/')).slice(0, 24)
  const apiPaths = (req.discoveredPaths?.apiPaths ?? []).filter(p => p.startsWith('/')).slice(0, 24)
  const dynamicVars: Record<string, string> = {
    ...(protectedPaths[0] ? { discovered_protected_path: protectedPaths[0] } : {}),
    ...(apiPaths[0] ? { discovered_api_path: apiPaths[0] } : {}),
  }
  let templatesRun = 0
  let calibration: SurfaceCalibration | null = null

  try {
    const cal = await calibrateOrigin(runner, origin)
    calibration = cal
    const runId = req.runId ?? 'surface-engine'
    const assignment = req.storage && req.assignmentId ? req.storage.worker(req.assignmentId) : undefined
    const run = req.storage && req.runId ? req.storage.run(req.runId) : undefined

    await runner.pool(selection.selected, async template => {
      const vars: Record<string, string> = {
        rand: randToken(8),
        kovo_canary_http: '',
        kovo_canary_dns: '',
        ...dynamicVars,
      }
      if (templateNeedsDiscoveredPath(template) && !pathResolves(template, vars)) {
        skipped.push({ id: template.id, reason: 'no discovered path for dynamic placeholder' })
        return
      }
      let canaryToken: string | null = null
      if (template.matchers.some(m => m.type === 'canary')) {
        if (!canaryBroker) { skipped.push({ id: template.id, reason: 'canary unavailable' }); return }
        let info = canaryBroker.listenerInfo()
        if (!info.running) info = await canaryBroker.startListener()
        let host = ''
        try { host = info.effectiveBaseUrl ? new URL(info.effectiveBaseUrl).hostname : '' } catch { /* ignored */ }
        const localLab = Boolean(grant.allowLocalLab && process.env.KOVO_ALLOW_LOCAL_LAB === '1')
        if (!host || (isPrivateOrLoopbackHost(host) && !localLab)) {
          skipped.push({ id: template.id, reason: 'canary base URL is private' })
          return
        }
        const minted = canaryBroker.mintCanary(runId, `template:${template.id}`, origin, req.storage ? { storage: req.storage, assignmentId: req.assignmentId } : undefined)
        canaryToken = minted.token
        vars.kovo_canary_http = minted.httpUrl
        vars.kovo_canary_dns = minted.dnsHost
      }

      const path = substitute(template.request.path, vars, true)
      const headers: Record<string, string> = {}
      for (const [k, v] of Object.entries(template.request.headers)) headers[k] = substitute(v, vars, false)
      const body = template.request.body !== undefined ? substitute(template.request.body, vars, false) : undefined
      templatesRun += 1
      const res = await runner.send({ origin, method: template.request.method, pathAndQuery: path, headers, body })
      // kovo-cap: render:skip-reason-excerpt
      if (!res.ok) { skipped.push({ id: template.id, reason: `${res.kind}: ${res.message.slice(0, 80)}` }); return }
      const ex = res.ex

      let canaryHit: { hit: boolean; protocol?: string } | null = null
      if (canaryToken && canaryBroker) {
        const deadline = Date.now() + 1500
        for (;;) {
          const check = canaryBroker.checkCanary(canaryToken, req.storage ? { storage: req.storage, runId } : undefined)
          if (check.hit || Date.now() >= deadline || signal.aborted) {
            canaryHit = { hit: check.hit, protocol: check.hits[0]?.protocol }
            break
          }
          await new Promise<void>(resolve => setTimeout(resolve, 200))
        }
      }

      const evaluation = evaluateMatchers(template, ex, canaryHit)
      if (!evaluation.matched) { suppressed.push({ templateId: template.id, reason: 'no_match' }); return }
      const onlyCanary = template.matchers.every(m => m.type === 'canary' || m.type === 'status')
      if (!onlyCanary && matchesBaseline(cal, ex, path)) {
        suppressed.push({ templateId: template.id, reason: 'spa_catchall' })
        return
      }

      let controlStatus: number | null = null
      if (template.control) {
        const controlHeaders: Record<string, string> = {}
        for (const [k, v] of Object.entries(template.control.headers ?? {})) controlHeaders[k] = substitute(v, vars, false)
        const controlPath = substitute(template.control.path ?? template.request.path, vars, true)
        const controlRes = await runner.send({
          origin,
          method: template.control.method ?? template.request.method,
          pathAndQuery: controlPath,
          headers: controlHeaders,
          body: template.control.body !== undefined ? substitute(template.control.body, vars, false) : undefined,
        })
        if (controlRes.ok) {
          controlStatus = controlRes.ex.status
          const controlEval = evaluateMatchers(template, controlRes.ex, null)
          if (controlEval.matched && !template.matchers.some(m => m.type === 'canary')) {
            suppressed.push({ templateId: template.id, reason: 'control_matched' })
            return
          }
        }
      }

      const exchangeId = runner.stage(ex)
      const match: TemplateMatch = {
        templateId: template.id,
        name: template.name,
        severity: template.severity,
        factKind: template.cve ? 'cve_hypothesis' : 'candidate_lead',
        ...(template.cve ? { cve: template.cve } : {}),
        ...(template.cwe ? { cwe: template.cwe } : {}),
        tech: template.tech,
        method: template.request.method,
        path: path.length > 200 ? `${path.slice(0, 200)}…` : path,
        status: ex.status,
        evidence: evaluation.evidence,
        controlStatus,
        exchangeId,
        note: 'Template match is a lead only; confirm via a Declarative Replay Spec (never auto-confirmed).',
      }
      matches.push(match)
      if (req.storage && assignment && run) {
        const summary = template.cve
          ? `${template.cve}: ${template.name} matched on ${template.request.method} ${path} (HTTP ${ex.status}).`
          : `${template.name} lead matched on ${template.request.method} ${path} (HTTP ${ex.status}).`
        try {
          req.storage.addFact(run, assignment, {
            kind: match.factKind === 'cve_hypothesis' ? 'cve_hypothesis' : 'note',
            origin,
            summary,
            data: {
              templateId: template.id,
              ...(template.cve ? { cveId: template.cve } : {}),
              ...(template.cwe ? { cwe: template.cwe } : {}),
              endpoint: path,
              method: template.request.method,
              status: ex.status,
              evidence: evaluation.evidence.slice(0, 3),
              confidence: 'low',
            },
            ...(exchangeId ? { exchangeIds: [exchangeId] } : {}),
            sourceOrigins: [origin],
          })
        } catch {
          // Fact persistence is best-effort; a match is still returned to the caller.
        }
      }
    })
  } catch (err) {
    if (!(err instanceof StopProbe) && !(err instanceof BrokerDenied)) throw err
    if (err instanceof BrokerDenied) runner.stopReason ??= 'denied'
  }

  return {
    origin,
    templatesAvailable: loaded.templates.length,
    templatesSelected: selection.selected.length,
    templatesRun,
    requestsSent: runner.sent,
    maxRequests: max,
    matches,
    suppressed,
    skipped,
    loadErrors: loaded.errors,
    calibration,
    baselineSignature: calibration?.signature ?? 'n/a',
    stoppedReason: runner.stopReason,
    exchangeIds: runner.exchangeIds,
    durationMs: Date.now() - started,
  }
}
