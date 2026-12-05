/**
 * Program Graph — derived analyses: security-relevant commit-diff mining, code→runtime hypotheses, and
 * bounded code dataflow slices (build, render, expand, attach to hypotheses).
 */
import { guardLabelEnforces, type GuardVerdictIndex } from '../audit/guard-body-liveness.ts'
import {
  ADMIN_GUARD_RE,
  AUTH_GUARD_RE,
  TENANT_GUARD_RE,
  detectSinks,
  routeParamNames,
} from './program-graph-helpers.ts'
import type {
  CodeSliceHint,
  CodeToRuntimeHypothesis,
  ProgramGraph,
  ProgramRoute,
  ProgramSinkKind,
  ReversePathOptions,
  RouteSinkPath,
  SiblingGuardIndex,
} from './program-graph-types.ts'
import {
  PUBLIC_AUTH_EXEMPT_ROUTE_RE,
  buildSiblingGuardIndex,
  collectModuleCodeHints,
  diffMiddlewarePolicies,
  guardsByFamily,
  iterateRouteSinkPaths,
  programGraphIndex,
  resolveRouteForLocation,
  resolveRouteSinkPaths,
  routeModuleKey,
} from './program-graph-query.ts'

// ----------------------------------------------------------------------------
// Commit-diff mining (pure parser over pre-fetched `git show` output)
// ----------------------------------------------------------------------------

export interface CommitDiffLine {
  line: number
  change: 'added' | 'removed'
  snippet: string
  sinkKinds: ProgramSinkKind[]
}

export interface CommitDiffSignal {
  sha: string
  subject: string
  committedAt?: string
  file: string
  change: 'added' | 'removed' | 'modified'
  sinkKinds: ProgramSinkKind[]
  routeTouched: boolean
  authMiddlewareTouched: boolean
  securityRelevant: boolean
  reasons: string[]
  lines: CommitDiffLine[]
}

export interface CommitDiffInput {
  sha: string
  subject: string
  committedAt?: string
  diff: string
}

const ROUTE_DIFF_RE =
  /(?:\.\s*(?:get|post|put|patch|delete|route|use)\s*\(|@(?:Get|Post|Put|Patch|Delete|Request)Mapping|@(?:Router|app)\.(?:get|post|route)|\b(?:path|re_path)\s*\(|\bresources\s+:|(?:GET|POST|PUT|PATCH|DELETE)\s+["'`]\/)/i

export function mineSecurityRelevantCommitDiffs(
  commits: readonly CommitDiffInput[],
  options: { maxSignals?: number; maxLinesPerFile?: number } = {},
): CommitDiffSignal[] {
  const maxSignals = Math.max(1, Math.min(options.maxSignals ?? 200, 2000))
  const maxLines = Math.max(1, Math.min(options.maxLinesPerFile ?? 20, 200))
  const out: CommitDiffSignal[] = []
  const seen = new Set<string>()

  for (const commit of commits) {
    let currentFile: string | null = null
    let newLine = 0
    let removedLine = 0
    let signal: CommitDiffSignal | null = null
    const flush = () => {
      if (!signal) return
      const key = `${signal.sha}:${signal.file}`
      if (!seen.has(key)) {
        seen.add(key)
        out.push(signal)
      }
      signal = null
    }
    for (const raw of commit.diff.split('\n')) {
      if (raw.startsWith('diff --git ')) {
        flush()
        currentFile = null
        continue
      }
      if (raw.startsWith('+++ b/')) {
        currentFile = raw.slice(6).trim()
        continue
      }
      if (raw.startsWith('--- a/')) continue
      const hunk = /^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@/.exec(raw)
      if (hunk) {
        removedLine = Number(hunk[1])
        newLine = Number(hunk[2])
        continue
      }
      if (!currentFile) continue
      if (raw.startsWith('+') && !raw.startsWith('+++')) {
        if (!signal) {
          signal = {
            sha: commit.sha,
            subject: commit.subject,
            ...(commit.committedAt ? { committedAt: commit.committedAt } : {}),
            file: currentFile,
            change: 'added',
            sinkKinds: [],
            routeTouched: false,
            authMiddlewareTouched: false,
            securityRelevant: false,
            reasons: [],
            lines: [],
          }
        }
        const body = raw.slice(1)
        const sinks = detectSinks(body).map(hit => hit.kind)
        if (sinks.length && signal.lines.length < maxLines) {
          signal.lines.push({
            line: newLine,
            change: 'added',
            snippet: body.trim().slice(0, 240),
            sinkKinds: sinks,
          })
        }
        for (const kind of sinks) if (!signal.sinkKinds.includes(kind)) signal.sinkKinds.push(kind)
        if (ROUTE_DIFF_RE.test(body)) signal.routeTouched = true
        if (AUTH_GUARD_RE.test(body) || ADMIN_GUARD_RE.test(body) || TENANT_GUARD_RE.test(body))
          signal.authMiddlewareTouched = true
        newLine += 1
        continue
      }
      if (raw.startsWith('-') && !raw.startsWith('---')) {
        if (!signal) {
          signal = {
            sha: commit.sha,
            subject: commit.subject,
            ...(commit.committedAt ? { committedAt: commit.committedAt } : {}),
            file: currentFile,
            change: 'removed',
            sinkKinds: [],
            routeTouched: false,
            authMiddlewareTouched: false,
            securityRelevant: false,
            reasons: [],
            lines: [],
          }
        }
        const body = raw.slice(1)
        const sinks = detectSinks(body).map(hit => hit.kind)
        if (sinks.length && signal.lines.length < maxLines) {
          signal.lines.push({
            line: removedLine,
            change: 'removed',
            snippet: body.trim().slice(0, 240),
            sinkKinds: sinks,
          })
        }
        for (const kind of sinks) if (!signal.sinkKinds.includes(kind)) signal.sinkKinds.push(kind)
        if (ROUTE_DIFF_RE.test(body)) signal.routeTouched = true
        if (AUTH_GUARD_RE.test(body) || ADMIN_GUARD_RE.test(body) || TENANT_GUARD_RE.test(body))
          signal.authMiddlewareTouched = true
        removedLine += 1
        continue
      }
      if (raw.startsWith(' ')) {
        newLine += 1
        removedLine += 1
      }
    }
    flush()
    if (out.length >= maxSignals) break
  }

  for (const signal of out) {
    const reasons: string[] = []
    if (signal.sinkKinds.length) reasons.push(`touches sink(s): ${signal.sinkKinds.join(', ')}`)
    if (signal.routeTouched) reasons.push('touches route declaration')
    if (signal.authMiddlewareTouched) reasons.push('touches auth/RBAC/tenant guard')
    signal.reasons = reasons
    signal.securityRelevant =
      reasons.length > 0 && (signal.sinkKinds.length > 0 || signal.authMiddlewareTouched)
    if (
      signal.lines.some(line => line.change === 'removed') &&
      signal.lines.every(line => line.change === 'removed')
    )
      signal.change = 'removed'
    else if (
      signal.lines.some(line => line.change === 'added') &&
      signal.lines.some(line => line.change === 'removed')
    )
      signal.change = 'modified'
  }
  return out.filter(signal => signal.securityRelevant)
}

export function deriveCodeToRuntimeHypotheses(
  graph: ProgramGraph,
  options: ReversePathOptions & {
    recentDiffSignals?: readonly CommitDiffSignal[]
    /** body-inspected guard verdict index (`collectVacuousGuardNames`) */ vacuousGuards?: GuardVerdictIndex
  } = {},
): CodeToRuntimeHypothesis[] {
  const maxDepth = options.maxDepth ?? 7
  const hypotheses: CodeToRuntimeHypothesis[] = []
  const seen = new Set<string>()
  const push = (hypothesis: CodeToRuntimeHypothesis) => {
    if (seen.has(hypothesis.id)) return
    seen.add(hypothesis.id)
    hypotheses.push(hypothesis)
  }
  const guardIndex = buildSiblingGuardIndex(graph)

  for (const route of graph.routes) {
    const adminPath =
      /\/(?:admin|internal|manage|management|backoffice|staff|console|superuser)(?:\/|$)/i.test(
        route.path,
      )
    const adminHandler = /(?:admin|backoffice|superuser|staff)/i.test(route.handler)
    const adminNamed = route.guards.some(guard => ADMIN_GUARD_RE.test(guard)),
      hasAdminGuard = route.guards.some(guard =>
        guardLabelEnforces(guard, options.vacuousGuards, 'admin'),
      ) // C6-P1: only a proven body suppresses; a name only ranks
    const guardDiffEvidence = guardDiffsForRoute(route, guardIndex).map(
      diff => `missing_guard=${diff.guard} ${diff.symbol}@${diff.at} (sibling ${diff.sibling})`,
    )
    if ((adminPath || adminHandler) && !hasAdminGuard) {
      push({
        id: `hyp:admin:${route.id}`,
        kind: 'admin_route_missing_admin_guard',
        severity: 'high',
        confidence: adminPath ? (adminNamed ? 0.6 : 0.82) : adminNamed ? 0.48 : 0.68,
        framework: route.framework,
        method: route.method,
        path: route.path,
        file: route.file,
        line: route.line,
        routeId: route.id,
        rationale: `Privileged route ${route.method} ${route.path} has no admin/RBAC middleware in its mounted chain.`,
        evidence: [
          `guards=[${route.guards.join(', ')}]`,
          `middleware=[${route.middleware.join(', ')}]`,
          ...guardDiffEvidence,
        ],
        probeClass: 'auth_bypass',
      })
    }
    const tenantParam = route.input.params.some(name => /^(?:id|pk|.*_id|.*Id)$/.test(name))
    const mutating = ['POST', 'PUT', 'PATCH', 'DELETE'].includes(route.method)
    const tenantNamed = route.guards.some(guard => TENANT_GUARD_RE.test(guard)),
      hasTenantGuard = route.guards.some(guard =>
        guardLabelEnforces(guard, options.vacuousGuards, 'tenant'),
      ) // C6-P1: name = rank hint only
    if (tenantParam && mutating && !hasTenantGuard) {
      push({
        id: `hyp:tenant:${route.id}`,
        kind: 'tenant_param_without_scope',
        severity: 'high',
        confidence: tenantNamed ? 0.5 : 0.7,
        framework: route.framework,
        method: route.method,
        path: route.path,
        file: route.file,
        line: route.line,
        routeId: route.id,
        rationale: `Mutating ${route.method} ${route.path} reads an object identifier (${route.input.params.join(', ')}) without a tenant/ownership guard.`,
        evidence: [
          `params=[${route.input.params.join(', ')}]`,
          `guards=[${route.guards.join(', ')}]`,
          ...guardDiffEvidence,
        ],
        probeClass: 'bola_bfla',
      })
    }
  }

  for (const path of resolveRouteSinkPaths(graph, { maxDepth, maxPaths: options.maxPaths })) {
    const noAuth = path.dominatingGuards.length === 0
    if (!noAuth) continue
    const severity =
      path.sinkKind === 'db_query' || path.sinkKind === 'command'
        ? 'critical'
        : path.sinkKind === 'outbound_fetch' ||
            path.sinkKind === 'template' ||
            path.sinkKind === 'file'
          ? 'high'
          : 'medium'
    push({
      id: `hyp:sink:${path.routeId}:${path.sinkId}`,
      kind: 'unauthenticated_sink',
      severity,
      confidence: 0.62,
      framework: path.route.framework,
      method: path.route.method,
      path: path.route.path,
      file: path.sinkFile,
      line: path.sinkLine,
      sinkKind: path.sinkKind,
      routeId: path.routeId,
      rationale: `${path.sinkKind} sink at ${path.sinkFile}:${path.sinkLine} is reachable from ${path.route.method} ${path.route.path} (${path.hops} hops) with no dominating auth guard.`,
      evidence: path.chain.map(hop => `${hop.symbol} @ ${hop.file}:${hop.line}`),
      probeClass:
        path.sinkKind === 'db_query' || path.sinkKind === 'command'
          ? 'injection'
          : path.sinkKind === 'outbound_fetch'
            ? 'ssrf'
            : 'code_review',
    })
  }

  for (const signal of options.recentDiffSignals ?? []) {
    if (!signal.securityRelevant) continue
    const resolved = resolveRouteForLocation(
      graph,
      { file: signal.file, line: signal.lines[0]?.line ?? 1 },
      { maxDepth },
    )
    const sinkKind = signal.sinkKinds[0]
    push({
      id: `hyp:diff:${signal.sha}:${signal.file}`,
      kind: 'recent_diff_touches_sink',
      severity: sinkKind === 'db_query' || sinkKind === 'command' ? 'high' : 'medium',
      confidence: 0.58,
      framework: resolved?.route.framework ?? 'unknown',
      ...(resolved
        ? { method: resolved.route.method, path: resolved.route.path, routeId: resolved.route.id }
        : {}),
      file: signal.file,
      line: signal.lines[0]?.line ?? 1,
      ...(sinkKind ? { sinkKind } : {}),
      rationale: `Recent commit ${signal.sha.slice(0, 12)} (${signal.subject}) ${signal.change} ${signal.file} touching ${signal.reasons.join('; ')}.`,
      evidence: signal.lines
        .slice(0, 5)
        .map(line => `${line.change} ${line.line}: ${line.snippet}`),
      probeClass:
        sinkKind === 'db_query' || sinkKind === 'command'
          ? 'injection'
          : sinkKind === 'outbound_fetch'
            ? 'ssrf'
            : 'auth_bypass',
    })
  }

  // v7 M2: Middleware / RBAC policy diffs across sibling routes in the same module.
  for (const diff of diffMiddlewarePolicies(graph)) {
    if (diff.missingFamily === 'admin' && seen.has(`hyp:admin:${diff.routeId}`)) continue
    if (diff.missingFamily === 'tenant' && seen.has(`hyp:tenant:${diff.routeId}`)) continue
    const route = graph.routes.find(candidate => candidate.id === diff.routeId)
    if (!route) continue
    push({
      id: `hyp:policy:${diff.missingFamily}:${diff.routeId}`,
      kind: 'middleware_policy_diff',
      severity: diff.severity,
      confidence: diff.guardedSiblings >= 2 ? 0.84 : 0.72,
      framework: route.framework,
      method: route.method,
      path: route.path,
      file: route.file,
      line: route.line,
      routeId: route.id,
      rationale: `Middleware/RBAC policy diff on ${route.method} ${route.path}: missing ${diff.missingFamily} guard (${diff.siblingGuard}) enforced on ${diff.guardedSiblings}/${diff.totalSiblings} sibling route(s) in module "${diff.module}".`,
      evidence: [
        `missing_guard=${diff.missingFamily} ${diff.siblingGuard}@${diff.siblingAt} (sibling ${diff.siblingRoute})`,
        `sibling_coverage=${diff.guardedSiblings}/${diff.totalSiblings}`,
        `guards=[${route.guards.join(', ')}]`,
      ],
      probeClass: diff.missingFamily === 'tenant' ? 'bola_bfla' : 'auth_bypass',
    })
  }

  // v7 M2: Value-free static secrets & IaC exposure leads.
  for (const lead of (graph.staticLeads ?? []).slice(0, 20)) {
    const route = lead.routeId
      ? graph.routes.find(candidate => candidate.id === lead.routeId)
      : undefined
    push({
      id: `hyp:static:${lead.kind}:${lead.file}:${lead.line}`,
      kind: 'static_secret_or_iac',
      severity: lead.severity,
      confidence: lead.kind === 'secret' ? 0.78 : 0.72,
      framework: route?.framework ?? 'unknown',
      ...(route ? { method: route.method, path: route.path, routeId: route.id } : {}),
      file: lead.file,
      line: lead.line,
      rationale: `Static ${lead.kind} exposure at ${lead.at}: ${lead.note} (value withheld).`,
      evidence: [
        `kind=${lead.kind}`,
        `at=${lead.at}`,
        `note=${lead.note}`,
        ...(lead.module ? [`module=${lead.module}`] : []),
      ],
      probeClass: /jwt|signing|token|auth/i.test(lead.note) ? 'auth_bypass' : 'code_review',
    })
  }
  return hypotheses
}

// ============================================================================
// White-box dataflow slices (v7 M1/M2): bounded code evidence for briefs
// ============================================================================

/** Hard cap for a single rendered dataflow slice (bytes of compact JSON). */
export const CODE_DATAFLOW_SLICE_MAX_BYTES = 600

export interface CodeSliceHop {
  /** Exact `file:line`, relative to {@link CodeDataflowSlice.root} when present. */
  at: string
  /** Omitted means `function` (kept implicit to fit the byte cap). */
  kind?: 'route' | 'function' | 'middleware' | 'sink'
  /** Guard identifiers that dominate this hop (function-level checks included). */
  guards?: string[]
}

export interface CodeSliceGuardDiff {
  kind: 'missing_guard'
  /** Guard family the target route lacks (`admin` / `tenant`). */
  guard: string
  /** Concrete sibling guard identifier, e.g. `requireAdmin`. */
  symbol: string
  /** `METHOD /path` of the sibling route that carries the guard. */
  sibling: string
  /** Sibling `file:line` where the guard is applied/declared. */
  at: string
}

export interface CodeDataflowSlice {
  /** `METHOD /mounted/:path`. */
  route: string
  mounts: string[]
  methods: string[]
  input?: { params?: string[]; query?: string[]; body?: string[]; schemas?: string[] }
  /** `guarded` when the mounted chain carries auth/RBAC/tenant middleware. */
  auth: 'guarded' | 'unguarded'
  guards: string[]
  /** Shared directory prefix for hop/sink `at` paths (kept explicit to save bytes). */
  root?: string
  /** route -> controller -> ... -> sink, 1..8 hops with exact file:line. */
  hops: CodeSliceHop[]
  sink?: { at: string; kind: ProgramSinkKind }
  guardDiff?: CodeSliceGuardDiff[]
  hints?: CodeSliceHint[]
  /** Set when the byte ladder dropped hops/fields; the graph retains the full chain. */
  truncated?: boolean
}

export interface CodeSliceBuildOptions {
  maxBytes?: number
  /** Hop budget for the sink path (default 8, clamped 1..8). */
  maxHops?: number
  /** Repository sources used for secrets/IaC hints (read-only). */
  files?: ReadonlyArray<{ path: string; content: string }>
  /** Reuse a precomputed sink-path set (avoids re-walking a large graph). */
  sinkPaths?: readonly RouteSinkPath[]
}

export interface RenderedCodeDataflowSlice {
  slice: CodeDataflowSlice
  text: string
  bytes: number
  truncated: boolean
}

export function guardDiffsForRoute(
  route: ProgramRoute,
  index: SiblingGuardIndex,
  options: { limit?: number; excludeRouteId?: string; includeAuthFamily?: boolean } = {},
): CodeSliceGuardDiff[] {
  const module = routeModuleKey(route.path)
  if (!module) return []
  const siblings = index.byModule.get(module)
  if (!siblings) return []
  const owned = guardsByFamily(route.guards)
  const out: CodeSliceGuardDiff[] = []
  const reportedSymbols = new Set<string>()
  const limit = Math.max(1, Math.min(options.limit ?? 2, 4))
  const families: Array<'admin' | 'tenant' | 'auth'> =
    options.includeAuthFamily === false ? ['admin', 'tenant'] : ['admin', 'tenant', 'auth']
  for (const family of families) {
    if (out.length >= limit) break
    if (owned.has(family)) continue
    if (family === 'auth' && PUBLIC_AUTH_EXEMPT_ROUTE_RE.test(route.path)) continue
    const entry = siblings.get(family)
    if (!entry || entry.route.id === route.id || entry.route.id === options.excludeRouteId) continue
    // Avoid emitting a duplicate `auth` diff when the exact same sibling guard symbol (e.g.
    // `requireAdmin`) was already reported under `admin` or `tenant`.
    if (family === 'auth' && reportedSymbols.has(entry.guard)) continue
    reportedSymbols.add(entry.guard)
    out.push({
      kind: 'missing_guard',
      guard: family,
      symbol: entry.guard.slice(0, 48),
      sibling: `${entry.route.method} ${entry.route.path}`.slice(0, 120),
      at: `${entry.route.file}:${entry.route.line}`.slice(0, 160),
    })
  }
  return out
}

function sinkKindRank(kind: ProgramSinkKind): number {
  if (kind === 'db_query' || kind === 'command') return 3
  if (kind === 'outbound_fetch' || kind === 'template' || kind === 'file') return 2
  if (kind === 'redirect') return 1
  return 0
}

function boundedStringList(values: readonly string[] | undefined, max: number): string[] {
  return [...new Set((values ?? []).map(value => value.trim()).filter(Boolean))].slice(0, max)
}

/** Longest shared directory prefix across hop/sink files (min 1 segment, trailing slash). */
function commonDirPrefix(files: readonly string[]): string {
  const split = files.filter(Boolean).map(file => file.split('/').slice(0, -1))
  if (!split.length || !split[0].length) return ''
  const first = split[0]
  let length = first.length
  for (const segments of split.slice(1)) {
    let i = 0
    while (i < length && i < segments.length && segments[i] === first[i]) i += 1
    length = i
  }
  return length ? `${first.slice(0, length).join('/')}/` : ''
}

function relativeAt(file: string, line: number, root: string): string {
  const relative = root && file.startsWith(root) ? file.slice(root.length) : file
  return `${relative}:${line}`.slice(0, 160)
}

function buildSliceFromRoute(
  graph: ProgramGraph,
  route: ProgramRoute,
  sinkPath: RouteSinkPath | null,
  options: CodeSliceBuildOptions,
): CodeDataflowSlice {
  const maxHops = Math.max(1, Math.min(options.maxHops ?? 8, 8))
  const { nodeById } = programGraphIndex(graph)
  const rawHops: Array<{
    file: string
    line: number
    kind: CodeSliceHop['kind']
    guards: string[]
  }> = []
  if (sinkPath) {
    for (const hop of sinkPath.chain.slice(0, maxHops + 1)) {
      const nodeGuards =
        hop.kind === 'sink' ? [] : boundedStringList(nodeById.get(hop.id)?.guards, 3)
      rawHops.push({
        file: hop.file,
        line: hop.line,
        kind:
          hop.kind === 'route' || hop.kind === 'sink' || hop.kind === 'middleware'
            ? hop.kind
            : 'function',
        guards: nodeGuards,
      })
    }
  } else {
    rawHops.push({ file: route.file, line: route.line, kind: 'route', guards: [] })
    const handlerNode = graph.nodes.find(
      node =>
        node.kind === 'function' &&
        node.symbol === route.handler &&
        node.file === (route.handlerFile ?? route.file),
    )
    if (handlerNode)
      rawHops.push({ file: handlerNode.file, line: handlerNode.line, kind: 'function', guards: [] })
  }

  const root = commonDirPrefix([
    ...rawHops.map(hop => hop.file),
    ...(sinkPath ? [sinkPath.sinkFile] : []),
  ])
  const hops: CodeSliceHop[] = rawHops.map(hop => ({
    at: relativeAt(hop.file, hop.line, root),
    ...(hop.kind !== 'function' ? { kind: hop.kind } : {}),
    ...(hop.guards.length ? { guards: hop.guards } : {}),
  }))

  const input = route.input
  const pathParams = new Set(routeParamNames(route.path))
  const params = boundedStringList(input.params, 4).filter(name => !pathParams.has(name))
  const query = boundedStringList(input.query, 4)
  const body = boundedStringList(input.body, 3)
  const schemas = boundedStringList(input.schemas, 3)

  const index = buildSiblingGuardIndex(graph)
  const guardDiff = guardDiffsForRoute(route, index)
  const module = routeModuleKey(route.path)
  const hints = options.files?.length
    ? collectModuleCodeHints(options.files, module, { limit: 2 })
    : (graph.codeHints?.[module] ?? []).slice(0, 2)

  return {
    route: `${route.method} ${route.path}`.slice(0, 180),
    mounts: boundedStringList(route.mountedFrom, 4).map(mount => mount.slice(0, 40)),
    methods: [route.method],
    ...(params.length || query.length || body.length || schemas.length
      ? {
          input: {
            ...(params.length ? { params } : {}),
            ...(query.length ? { query } : {}),
            ...(body.length ? { body } : {}),
            ...(schemas.length ? { schemas } : {}),
          },
        }
      : {}),
    auth: route.guards.length ? 'guarded' : 'unguarded',
    guards: boundedStringList(route.guards, 6).map(guard => guard.slice(0, 48)),
    ...(root ? { root: root.slice(0, 120) } : {}),
    hops,
    ...(sinkPath
      ? {
          sink: {
            at: relativeAt(sinkPath.sinkFile, sinkPath.sinkLine, root),
            kind: sinkPath.sinkKind,
          },
        }
      : {}),
    ...(guardDiff.length ? { guardDiff } : {}),
    ...(hints.length ? { hints } : {}),
  }
}

/** Pick the strongest sink path per route (db/command > network/template/file > rest, then depth). */
function bestSinkPath(paths: readonly RouteSinkPath[]): RouteSinkPath | null {
  if (!paths.length) return null
  return [...paths].sort(
    (a, b) =>
      sinkKindRank(b.sinkKind) - sinkKindRank(a.sinkKind) ||
      b.hops - a.hops ||
      a.sinkId.localeCompare(b.sinkId) ||
      a.routeId.localeCompare(b.routeId),
  )[0]
}

/**
 * Build a compact, deterministic dataflow slice for one hypothesis route.
 *
 * Accepts a route id (`PROGRAM_ROUTE` id), a `METHOD /path` string, a `ProgramRoute`, or a
 * code-to-runtime hypothesis carrying `routeId`/`method`/`path`. Returns `null` when the route is
 * not in the graph. The returned slice is always <= `maxBytes` (default 600).
 */
export function buildCodeDataflowSlice(
  graph: ProgramGraph,
  routeRef:
    | string
    | Pick<ProgramRoute, 'id' | 'method' | 'path'>
    | { routeId?: string; method?: string; path?: string },
  options: CodeSliceBuildOptions = {},
): CodeDataflowSlice | null {
  const route = resolveSliceRoute(graph, routeRef)
  if (!route) return null
  const maxHops = Math.max(1, Math.min(options.maxHops ?? 8, 8))
  // Lazy per-route walk unless the caller shares a precomputed set: no global path budget can starve late routes.
  const path = bestSinkPath(
    options.sinkPaths?.filter(candidate => candidate.routeId === route.id) ?? [
      ...iterateRouteSinkPaths(graph, route.id, { maxDepth: maxHops }),
    ],
  )
  const slice = buildSliceFromRoute(graph, route, path, options)
  return renderCodeDataflowSlice(slice, options.maxBytes ?? CODE_DATAFLOW_SLICE_MAX_BYTES).slice
}

function resolveSliceRoute(
  graph: ProgramGraph,
  routeRef:
    | string
    | Pick<ProgramRoute, 'id' | 'method' | 'path'>
    | { routeId?: string; method?: string; path?: string },
): ProgramRoute | null {
  const candidate = (typeof routeRef === 'string' ? { id: routeRef } : routeRef) as {
    id?: string
    routeId?: string
    method?: string
    path?: string
  }
  const id = candidate.id ?? candidate.routeId
  const byId = id ? programGraphIndex(graph).routeById.get(id) : undefined
  if (byId) return byId
  let method = candidate.method?.toUpperCase(),
    path = candidate.path
  if (typeof routeRef === 'string') {
    const methodMatch = /^([A-Za-z]+)\s+(.+)$/.exec(routeRef.trim())
    method = methodMatch?.[1].toUpperCase()
    path = (methodMatch ? methodMatch[2] : routeRef.trim()).trim()
  }
  if (path === undefined || (!path && typeof routeRef !== 'string')) return null
  return (
    graph.routes.find(
      route => route.path === path && (!method || route.method.toUpperCase() === method),
    ) ?? null
  )
}

/**
 * Reduce a slice to a byte budget with a fixed ladder: hints → guard diffs → input detail →
 * middle hops (keeping the route and sink) → mounts. Deterministic and pure.
 */
export function renderCodeDataflowSlice(
  input: CodeDataflowSlice,
  maxBytes = CODE_DATAFLOW_SLICE_MAX_BYTES,
): RenderedCodeDataflowSlice {
  const cap = Math.max(64, Math.floor(maxBytes))
  let slice: CodeDataflowSlice = cloneSlice(input)
  let truncated = Boolean(input.truncated)
  const render = () => {
    const candidate: CodeDataflowSlice = truncated ? { ...slice, truncated: true } : slice
    const text = JSON.stringify(candidate)
    return { candidate, text, bytes: Buffer.byteLength(text, 'utf8') }
  }
  const finish = (rendered: { candidate: CodeDataflowSlice; text: string; bytes: number }) => ({
    slice: rendered.candidate,
    text: rendered.text,
    bytes: rendered.bytes,
    truncated,
  })

  for (let guard = 0; guard < 200; guard += 1) {
    const rendered = render()
    if (rendered.bytes <= cap) return finish(rendered)
    truncated = true
    if (slice.hints?.length) {
      const hints = slice.hints.slice(0, -1)
      slice = hints.length ? { ...slice, hints } : omit(slice, 'hints')
      continue
    }
    if (slice.guardDiff?.length) {
      const guardDiff = slice.guardDiff.slice(0, -1)
      slice = guardDiff.length ? { ...slice, guardDiff } : omit(slice, 'guardDiff')
      continue
    }
    if (
      slice.input &&
      (slice.input.query?.length || slice.input.body?.length || slice.input.schemas?.length)
    ) {
      slice = {
        ...slice,
        input: slice.input.params?.length ? { params: slice.input.params } : undefined,
      }
      if (!slice.input) slice = omit(slice, 'input')
      continue
    }
    if (slice.hops.length > 2) {
      const hops = [...slice.hops]
      hops.splice(1, 1)
      slice = { ...slice, hops }
      continue
    }
    if (slice.hops.some(hop => hop.guards?.length)) {
      slice = {
        ...slice,
        hops: slice.hops.map(hop => (hop.guards ? { at: hop.at, kind: hop.kind } : hop)),
      }
      continue
    }
    if (slice.input) {
      slice = omit(slice, 'input')
      continue
    }
    if (slice.mounts?.length) {
      const mounts = slice.mounts.slice(0, -1)
      slice = mounts.length ? { ...slice, mounts } : omit(slice, 'mounts')
      continue
    }
    if (slice.guards?.length) {
      slice = { ...slice, guards: [] }
      continue
    }
    // Guaranteed-under-cap fallback: route + sink only.
    slice = {
      route: slice.route.slice(0, 120),
      mounts: [],
      methods: slice.methods.slice(0, 2),
      auth: slice.auth,
      guards: [],
      ...(slice.root ? { root: slice.root } : {}),
      hops: slice.hops.slice(0, 2),
      ...(slice.sink ? { sink: slice.sink } : {}),
      truncated: true,
    }
    const fallback = render()
    if (fallback.bytes <= cap) return finish(fallback)
    slice = {
      route: slice.route.slice(0, 80),
      mounts: [],
      methods: slice.methods.slice(0, 1),
      auth: slice.auth,
      guards: [],
      hops: [],
      truncated: true,
    }
    return finish(render())
  }

  slice = {
    route: input.route.slice(0, 80),
    mounts: [],
    methods: input.methods.slice(0, 1),
    auth: input.auth,
    guards: [],
    hops: [],
    truncated: true,
  }
  truncated = true
  return finish(render())
}

function cloneSlice(slice: CodeDataflowSlice): CodeDataflowSlice {
  return {
    ...slice,
    mounts: [...slice.mounts],
    methods: [...slice.methods],
    guards: [...slice.guards],
    hops: slice.hops.map(hop => ({ ...hop, ...(hop.guards ? { guards: [...hop.guards] } : {}) })),
    ...(slice.input
      ? {
          input: {
            ...(slice.input.params ? { params: [...slice.input.params] } : {}),
            ...(slice.input.query ? { query: [...slice.input.query] } : {}),
            ...(slice.input.body ? { body: [...slice.input.body] } : {}),
            ...(slice.input.schemas ? { schemas: [...slice.input.schemas] } : {}),
          },
        }
      : {}),
    ...(slice.sink ? { sink: { ...slice.sink } } : {}),
    ...(slice.guardDiff ? { guardDiff: slice.guardDiff.map(diff => ({ ...diff })) } : {}),
    ...(slice.hints ? { hints: slice.hints.map(hint => ({ ...hint })) } : {}),
  }
}

function omit<K extends keyof CodeDataflowSlice>(
  slice: CodeDataflowSlice,
  key: K,
): CodeDataflowSlice {
  const next = { ...slice }
  delete next[key]
  return next
}
