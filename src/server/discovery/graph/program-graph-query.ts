/**
 * Program Graph — read-side queries over an extracted graph: cached adjacency index, reverse route→sink
 * path search, file:line → route resolution, sibling middleware-policy diffs, and static secret/IaC
 * and per-module code hints.
 */
import { ADMIN_GUARD_RE, AUTH_GUARD_RE, TENANT_GUARD_RE } from './program-graph-helpers.ts'
import type {
  CodeSliceHint,
  MiddlewarePolicyDiff,
  ProgramEdge,
  ProgramGraph,
  ProgramGraphIndex,
  ProgramNode,
  ProgramRoute,
  ResolvedRouteLocation,
  ReversePathOptions,
  RouteSinkPath,
  SiblingGuardIndex,
  StaticCodeLead,
} from './program-graph-types.ts'

// Memo lifetime == graph lifetime (WeakMap), so retained bytes are bounded by the graph itself, never an edge count.
const GRAPH_INDEX = new WeakMap<ProgramGraph, { sizeKey: string; index: ProgramGraphIndex }>()

export function programGraphIndex(graph: ProgramGraph): ProgramGraphIndex {
  const sizeKey = `${graph.nodes.length}:${graph.edges.length}:${graph.routes.length}`
  const cached = GRAPH_INDEX.get(graph)
  if (cached?.sizeKey === sizeKey) return cached.index
  const adjacency = (key: 'fromId' | 'toId') => {
    const map = new Map<string, ProgramEdge[]>()
    for (const edge of graph.edges) {
      const list = map.get(edge[key])
      if (list) list.push(edge)
      else map.set(edge[key], [edge])
    }
    return map
  }
  let incoming: Map<string, ProgramEdge[]> | undefined,
    outgoing: Map<string, ProgramEdge[]> | undefined
  const index: ProgramGraphIndex = {
    nodeById: new Map(graph.nodes.map(n => [n.id, n])),
    routeById: new Map([...graph.routes].reverse().map(r => [r.id, r])), // first route wins on duplicate ids
    callersOf: id => (incoming ??= adjacency('toId')).get(id) ?? [],
    calleesOf: id => (outgoing ??= adjacency('fromId')).get(id) ?? [],
  }
  GRAPH_INDEX.set(graph, { sizeKey, index })
  return index
}

/**
 * Shortest-first (BFS) lazy route -> sink path generator with a visited-set cycle guard. Yields one
 * shortest chain per reachable (route, sink) pair; callers pull only what fits their budget. Route nodes
 * are entered only across `client_call`/`async_dispatch` edges, so upstream entry routes chain into
 * downstream service sinks. Omit `routeId` to walk every route in graph order.
 */
export function* iterateRouteSinkPaths(
  graph: ProgramGraph,
  routeId?: string | null,
  options: Pick<ReversePathOptions, 'maxDepth'> = {},
): Generator<RouteSinkPath> {
  const maxHops = Math.max(1, Math.min(options.maxDepth ?? 7, 16)) + 1
  const index = programGraphIndex(graph)
  for (const route of routeId == null
    ? graph.routes
    : [index.routeById.get(routeId)].filter(r => r !== undefined)) {
    const start = index.nodeById.get(route.id)
    if (!start) continue
    const parent = new Map<string, ProgramNode | null>([[start.id, null]])
    let frontier: ProgramNode[] = [start]
    for (let depth = 1; depth <= maxHops && frontier.length; depth += 1) {
      const next: ProgramNode[] = []
      for (const node of frontier) {
        for (const edge of index.calleesOf(node.id)) {
          const callee = index.nodeById.get(edge.toId)
          if (!callee || parent.has(callee.id)) continue
          if (
            callee.kind === 'route' &&
            edge.kind !== 'client_call' &&
            edge.kind !== 'async_dispatch'
          )
            continue
          parent.set(callee.id, node)
          if (callee.kind !== 'sink') {
            next.push(callee)
            continue
          }
          const chain: ProgramNode[] = []
          for (let hop: ProgramNode | null | undefined = callee; hop; hop = parent.get(hop.id))
            chain.unshift(hop)
          yield {
            routeId: route.id,
            route,
            sinkId: callee.id,
            sinkKind: callee.sinkKind ?? 'other',
            sinkFile: callee.file,
            sinkLine: callee.line,
            chain: chain.map(n => ({
              id: n.id,
              kind: n.kind,
              symbol: n.symbol,
              file: n.file,
              line: n.line,
            })),
            hops: chain.length - 1,
            dominatingGuards: route.guards,
          }
        }
      }
      frontier = next
    }
  }
}

/** Eager compatibility wrapper over `iterateRouteSinkPaths` (every route/sink pair unless the caller passes `maxPaths`). */
export function resolveRouteSinkPaths(
  graph: ProgramGraph,
  options: ReversePathOptions = {},
): RouteSinkPath[] {
  const maxPaths =
    options.maxPaths === undefined ? Number.POSITIVE_INFINITY : Math.max(1, options.maxPaths)
  const results: RouteSinkPath[] = []
  for (const path of iterateRouteSinkPaths(graph, null, options)) {
    if (results.length >= maxPaths) break
    results.push(path)
  }
  return results
}

/** Map a `file:line` sink/function location back to its HTTP route through up to maxDepth hops. */
export function resolveRouteForLocation(
  graph: ProgramGraph,
  location: { file: string; line: number },
  options: ReversePathOptions = {},
): ResolvedRouteLocation | null {
  const maxDepth = Math.max(1, Math.min(options.maxDepth ?? 7, 16))
  const candidates = graph.nodes.filter(
    node =>
      node.file === location.file &&
      node.kind !== 'route' &&
      location.line >= node.line &&
      location.line <= (node.endLine ?? node.line),
  )
  const start =
    candidates.sort(
      (a, b) => (a.kind === 'sink' ? -1 : 1) - (b.kind === 'sink' ? -1 : 1) || b.line - a.line,
    )[0] ??
    graph.nodes
      .filter(node => node.file === location.file && node.line <= location.line)
      .sort((a, b) => b.line - a.line)[0]
  if (!start) return null
  const { nodeById, routeById, callersOf } = programGraphIndex(graph)
  let best: ResolvedRouteLocation | null = null
  const walk = (current: ProgramNode, chain: ProgramNode[], visited: Set<string>) => {
    if (best && chain.length >= best.depth) return
    if (current.kind === 'route') {
      const route = routeById.get(current.id)
      if (!route) return
      const ordered = [...chain, current].reverse()
      best = {
        route,
        chain: ordered.map(node => ({ symbol: node.symbol, file: node.file, line: node.line })),
        depth: Math.max(0, chain.length - 1),
        matchedBy: start.kind === 'route' ? 'range' : 'reverse',
      }
      return
    }
    if (chain.length > maxDepth) return
    for (const edge of callersOf(current.id)) {
      const caller = nodeById.get(edge.fromId)
      if (!caller || visited.has(caller.id)) continue
      visited.add(caller.id)
      walk(caller, [...chain, caller], visited)
      visited.delete(caller.id)
    }
  }
  walk(start, [start], new Set([start.id]))
  if (best) return best
  // Nearest preceding route in the same file is the documented fallback.
  const sameFile = graph.routes
    .filter(r => r.file === location.file && r.line <= location.line)
    .sort((a, b) => b.line - a.line)
  return sameFile[0]
    ? {
        route: sameFile[0],
        chain: [{ symbol: sameFile[0].handler, file: sameFile[0].file, line: sameFile[0].line }],
        depth: 0,
        matchedBy: 'nearest',
      }
    : null
}

const VERSION_SEGMENT_RE = /^(?:api|rest|internal|public|v\d+)$/i

/**
 * Module key used for sibling guard diffs and module-scoped hints. Enterprise monorepos mount
 * services under versioned prefixes (`/v2`, `/v3`, `/v4`), so the first non-version static
 * segment is the service/module identity (`/v2/billing/...` and `/v4/billing/...` both → billing).
 */
export function routeModuleKey(routePath: string): string {
  const segments = routePath
    .split('/')
    .map(segment => segment.trim())
    .filter(segment => segment && !/^[:{<]/.test(segment))
  for (const segment of segments) {
    if (VERSION_SEGMENT_RE.test(segment)) continue
    const clean = segment.toLowerCase().replace(/[^a-z0-9_-]/g, '')
    if (clean) return clean
  }
  return ''
}

export const PUBLIC_AUTH_EXEMPT_ROUTE_RE =
  /\/(?:login|signin|sign-in|register|signup|sign-up|logout|health|healthz|ready|readyz|livez|metrics|public|status|ping|jwks|openid-configuration)(?:\/|$)/i

export function guardsByFamily(
  guards: readonly string[],
): Map<'admin' | 'tenant' | 'auth', string> {
  const found = new Map<'admin' | 'tenant' | 'auth', string>()
  for (const guard of guards) {
    if (!found.has('admin') && ADMIN_GUARD_RE.test(guard)) found.set('admin', guard)
    if (!found.has('tenant') && TENANT_GUARD_RE.test(guard)) found.set('tenant', guard)
    if (!found.has('auth') && AUTH_GUARD_RE.test(guard)) found.set('auth', guard)
  }
  return found
}

const SIBLING_GUARD_INDEX_CACHE = new WeakMap<ProgramGraph, SiblingGuardIndex>()

/** Precompute sibling guard coverage per (module, guard family) once per graph pass. */
export function buildSiblingGuardIndex(graph: ProgramGraph): SiblingGuardIndex {
  const cached = SIBLING_GUARD_INDEX_CACHE.get(graph)
  if (cached) return cached
  const byModule = new Map<
    string,
    Map<'admin' | 'tenant' | 'auth', { route: ProgramRoute; guard: string; guardedCount: number }>
  >()
  const moduleRouteCount = new Map<string, number>()
  const routes = [...graph.routes].sort(
    (a, b) =>
      a.path.localeCompare(b.path) ||
      a.method.localeCompare(b.method) ||
      a.file.localeCompare(b.file) ||
      a.line - b.line,
  )
  for (const route of routes) {
    const module = routeModuleKey(route.path)
    if (!module) continue
    moduleRouteCount.set(module, (moduleRouteCount.get(module) ?? 0) + 1)
    const families = guardsByFamily(route.guards)
    if (!families.size) continue
    const perModule =
      byModule.get(module) ??
      new Map<
        'admin' | 'tenant' | 'auth',
        { route: ProgramRoute; guard: string; guardedCount: number }
      >()
    for (const [family, guard] of families) {
      const existing = perModule.get(family)
      if (!existing) perModule.set(family, { route, guard, guardedCount: 1 })
      else existing.guardedCount += 1
    }
    byModule.set(module, perModule)
  }
  const index = { byModule, moduleRouteCount }
  SIBLING_GUARD_INDEX_CACHE.set(graph, index)
  return index
}

/**
 * Compare middleware/RBAC enforcement across sibling routes in every module and return
 * deterministic `MiddlewarePolicyDiff` entries for routes missing a guard enforced by siblings.
 */
export function diffMiddlewarePolicies(graph: ProgramGraph): MiddlewarePolicyDiff[] {
  const index = buildSiblingGuardIndex(graph)
  const diffs: MiddlewarePolicyDiff[] = []
  const orderedRoutes = [...graph.routes].sort(
    (a, b) =>
      a.path.localeCompare(b.path) ||
      a.method.localeCompare(b.method) ||
      a.file.localeCompare(b.file) ||
      a.line - b.line,
  )
  for (const route of orderedRoutes) {
    const module = routeModuleKey(route.path)
    if (!module) continue
    const siblings = index.byModule.get(module)
    if (!siblings) continue
    const totalSiblings = index.moduleRouteCount.get(module) ?? 1
    if (totalSiblings < 2) continue
    const owned = guardsByFamily(route.guards)
    const reportedSymbols = new Set<string>()
    for (const family of ['admin', 'tenant', 'auth'] as const) {
      if (owned.has(family)) continue
      if (family === 'auth' && PUBLIC_AUTH_EXEMPT_ROUTE_RE.test(route.path)) continue
      const entry = siblings.get(family)
      if (!entry || entry.route.id === route.id) continue
      if (family === 'auth' && reportedSymbols.has(entry.guard)) continue
      reportedSymbols.add(entry.guard)
      const mutating = ['POST', 'PUT', 'PATCH', 'DELETE'].includes(route.method.toUpperCase())
      const severity: 'high' | 'medium' =
        family === 'admin' || family === 'tenant' || mutating || entry.guardedCount >= 2
          ? 'high'
          : 'medium'
      diffs.push({
        routeId: route.id,
        method: route.method,
        path: route.path,
        file: route.file,
        line: route.line,
        module,
        missingFamily: family,
        siblingGuard: entry.guard.slice(0, 48),
        siblingRoute: `${entry.route.method} ${entry.route.path}`.slice(0, 120),
        siblingAt: `${entry.route.file}:${entry.route.line}`.slice(0, 160),
        guardedSiblings: entry.guardedCount,
        totalSiblings,
        severity,
      })
    }
  }
  return diffs.sort(
    (a, b) =>
      (a.severity === b.severity ? 0 : a.severity === 'high' ? -1 : 1) ||
      b.guardedSiblings - a.guardedSiblings ||
      a.path.localeCompare(b.path) ||
      a.method.localeCompare(b.method) ||
      a.missingFamily.localeCompare(b.missingFamily),
  )
}

const SECRET_HINT_PATTERNS: ReadonlyArray<{ re: RegExp; note: string }> = [
  { re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/, note: 'cloud access key' },
  { re: /\bsk_(?:live|test)_[A-Za-z0-9]{8,}\b/, note: 'payment secret key' },
  { re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/, note: 'private key block' },
  {
    re: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^\s'"`:@/]{0,128}:[^\s'"`@]{1,256}@/i,
    note: 'credentialed conn-string',
  },
  {
    re: /\b(?:jwt[_-]?secret|signing[_-]?secret|webhook[_-]?secret|hmac[_-]?secret)\b\s*[:=]\s*['"][^'"\n]{6,}['"]/i,
    note: 'hardcoded JWT/signing secret',
  },
  {
    re: /\b(?:api[_-]?key|client[_-]?secret|access[_-]?token|refresh[_-]?token|password|passwd|private[_-]?key)\b\s*[:=]\s*['"][^'"\n]{8,}['"]/i,
    note: 'secret-shaped assignment',
  },
  { re: /\bgh[pousr]_[A-Za-z0-9]{20,}\b/, note: 'forge access token' },
  { re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/, note: 'chat app token' },
]

const IAC_FILE_RE =
  /(?:^|\/)(?:\.?env(?:\.[\w.-]+)?|infra|deploy(?:ment)?s?|k8s|kubernetes|helm|terraform|ops|docker-compose[\w.-]*\.ya?ml|Dockerfile[\w.-]*|[\w.-]+\.tf|[\w.-]+\.ya?ml)$/i
const IAC_HINT_PATTERNS: ReadonlyArray<{ re: RegExp; note: string }> = [
  { re: /\b0\.0\.0\.0\/0\b|\b::\/0\b/, note: 'open ingress CIDR' },
  { re: /\bprivileged\s*:\s*true\b/, note: 'privileged container' },
  { re: /\bhostNetwork\s*:\s*true\b/, note: 'host network namespace' },
  { re: /\brunAsUser\s*:\s*0\b/, note: 'container runs as root' },
  {
    re: /\b(?:allow_privilege_escalation|allowPrivilegeEscalation)\s*:\s*true\b/,
    note: 'privilege escalation allowed',
  },
  { re: /\b(?:CAP_)?SYS_ADMIN\b/, note: 'dangerous SYS_ADMIN Linux capability' },
  {
    re: /"(?:Action|Principal)"\s*:\s*"\*"|(?:\bactions?\s*=\s*\[\s*"\*"|\bprincipals?\s*=\s*\[\s*"\*")/i,
    note: 'wildcard IAM policy',
  },
  {
    re: /\bNODE_TLS_REJECT_UNAUTHORIZED\s*[:=]\s*['"]?0['"]?/,
    note: 'TLS certificate verification disabled',
  },
]

function fileInModule(file: string, module: string): boolean {
  if (!module) return false
  const normalized = file.replaceAll('\\', '/').toLowerCase()
  return normalized.split('/').includes(module) || normalized.startsWith(`${module}/`)
}

/** Single fast prefilter so a repository-wide hint pass stays cheap on generated trees. */
const HINT_PREFILTER_RE =
  /(?:AKIA|ASIA)[0-9A-Z]{16}|sk_(?:live|test)_[A-Za-z0-9]{8,}|-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----|:\/\/[^\s'"`:@/]{0,128}:[^\s'"`@]{1,256}@|(?:jwt[_-]?secret|signing[_-]?secret|webhook[_-]?secret|hmac[_-]?secret|api[_-]?key|client[_-]?secret|access[_-]?token|refresh[_-]?token|password|passwd|private[_-]?key)[ \t]{0,32}[:=][ \t]{0,32}['"]|gh[pousr]_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|0\.0\.0\.0\/0|::\/0|privileged[ \t]{0,32}:[ \t]{0,32}true|hostNetwork[ \t]{0,32}:[ \t]{0,32}true|runAsUser[ \t]{0,32}:[ \t]{0,32}0|allow[_]?[Pp]rivilege[_]?[Ee]scalation[ \t]{0,32}:[ \t]{0,32}true|(?:CAP_)?SYS_ADMIN|"(?:Action|Principal)"[ \t]{0,32}:[ \t]{0,32}"\*"|NODE_TLS_REJECT_UNAUTHORIZED[ \t]{0,32}[:=][ \t]{0,32}['"]?0/i

/**
 * Scan repository sources (including root/infra/k8s/terraform/docker/.env files outside route
 * directories) for value-free secret and IaC static leads. Matched text is never copied.
 */
export function extractStaticSecretsAndIacLeads(
  files: ReadonlyArray<{ path: string; content: string }>,
  routes: readonly ProgramRoute[] = [],
  options: { limit?: number; maxFileBytes?: number } = {},
): StaticCodeLead[] {
  const limit = Math.max(1, Math.min(options.limit ?? 40, 200))
  const maxFileBytes = Math.max(4096, options.maxFileBytes ?? 512 * 1024)
  const routeByModule = new Map<string, ProgramRoute>()
  for (const route of [...routes].sort(
    (a, b) => a.path.localeCompare(b.path) || a.method.localeCompare(b.method),
  )) {
    const mod = routeModuleKey(route.path)
    if (mod && !routeByModule.has(mod)) routeByModule.set(mod, route)
  }
  const modules = [...routeByModule.keys()].sort()
  const ordered = [...files]
    .filter(file => file.content.length <= maxFileBytes && HINT_PREFILTER_RE.test(file.content))
    .sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0))

  const leads: StaticCodeLead[] = []
  const seen = new Set<string>()
  for (const file of ordered) {
    if (leads.length >= limit) break
    const matchedModule = modules.find(mod => fileInModule(file.path, mod))
    const relatedRoute = matchedModule ? routeByModule.get(matchedModule) : undefined
    const looksIac =
      IAC_FILE_RE.test(file.path) ||
      /\b(?:resource|module)\s+["']/.test(file.content.slice(0, 2048)) ||
      /\b(?:apiVersion|kind\s*:\s*(?:Deployment|Pod|DaemonSet|StatefulSet|Role|ClusterRole)|services\s*:)\b/.test(
        file.content.slice(0, 2048),
      )
    const lines = file.content.split('\n')
    for (let i = 0; i < lines.length; i += 1) {
      if (leads.length >= limit) break
      const line = lines[i]
      if (!line || line.length > 4096) continue
      const trimmed = line.trim()
      if (trimmed.startsWith('//') || (trimmed.startsWith('#') && !/\.env/i.test(file.path)))
        continue
      for (const pattern of SECRET_HINT_PATTERNS) {
        if (!pattern.re.test(line)) continue
        const at = `${file.path}:${i + 1}`.slice(0, 160)
        const key = `secret|${at}|${pattern.note}`
        if (!seen.has(key)) {
          seen.add(key)
          leads.push({
            id: `static:secret:${file.path}:${i + 1}`,
            kind: 'secret',
            file: file.path,
            line: i + 1,
            at,
            note: pattern.note,
            severity: 'high',
            ...(matchedModule ? { module: matchedModule } : {}),
            ...(relatedRoute
              ? { routeId: relatedRoute.id, method: relatedRoute.method, path: relatedRoute.path }
              : {}),
          })
        }
        break
      }
      if (!looksIac || leads.length >= limit) continue
      for (const pattern of IAC_HINT_PATTERNS) {
        if (!pattern.re.test(line)) continue
        const at = `${file.path}:${i + 1}`.slice(0, 160)
        const key = `iac|${at}|${pattern.note}`
        if (!seen.has(key)) {
          seen.add(key)
          leads.push({
            id: `static:iac:${file.path}:${i + 1}`,
            kind: 'iac',
            file: file.path,
            line: i + 1,
            at,
            note: pattern.note,
            severity: /privileged|root|wildcard|SYS_ADMIN|TLS/i.test(pattern.note)
              ? 'high'
              : 'medium',
            ...(matchedModule ? { module: matchedModule } : {}),
            ...(relatedRoute
              ? { routeId: relatedRoute.id, method: relatedRoute.method, path: relatedRoute.path }
              : {}),
          })
        }
        break
      }
    }
  }
  return leads
}

/**
 * Build per-module hint blocks once per extraction. Files are prefilted, so generated route
 * trees (thousands of files) cost one regex per file and no line scan unless a hint is present.
 * Hints contain only `file:line` and a fixed note; matched text is never copied.
 */
export function deriveGraphCodeHints(
  files: ReadonlyArray<{ path: string; content: string }>,
  routes: readonly ProgramRoute[],
  options: { maxModules?: number; maxHintsPerModule?: number } = {},
): Record<string, CodeSliceHint[]> {
  const modules = [...new Set(routes.map(route => routeModuleKey(route.path)).filter(Boolean))]
    .sort()
    .slice(0, Math.max(1, Math.min(options.maxModules ?? 200, 2000)))
  if (!modules.length) return {}
  const moduleSet = new Set(modules)
  const byModule = new Map<string, Array<{ path: string; content: string }>>()
  for (const file of files) {
    const normalized = file.path.replaceAll('\\', '/').toLowerCase()
    const segments = normalized.split('/')
    for (const module of moduleSet) {
      if (segments.includes(module) || normalized.startsWith(`${module}/`)) {
        const list = byModule.get(module) ?? []
        list.push(file)
        byModule.set(module, list)
      }
    }
  }
  const out: Record<string, CodeSliceHint[]> = {}
  const maxHints = Math.max(1, Math.min(options.maxHintsPerModule ?? 3, 8))
  for (const module of modules) {
    const candidates = byModule.get(module)
    if (!candidates) continue
    const scoped = candidates.filter(
      file => file.content.length <= 512 * 1024 && HINT_PREFILTER_RE.test(file.content),
    )
    if (!scoped.length) continue
    const hints = collectModuleCodeHints(scoped, module, { limit: maxHints })
    if (hints.length) out[module] = hints
  }
  return out
}

/**
 * Scan module sources for secret-shaped literals and IaC exposures on the route's module.
 * The returned hints carry a file:line and a value-free note: the matched text is never copied.
 */
export function collectModuleCodeHints(
  files: ReadonlyArray<{ path: string; content: string }>,
  module: string,
  options: { limit?: number; maxFileBytes?: number } = {},
): CodeSliceHint[] {
  const limit = Math.max(1, Math.min(options.limit ?? 3, 8))
  const maxFileBytes = Math.max(4096, options.maxFileBytes ?? 512 * 1024)
  const hints: CodeSliceHint[] = []
  const ordered = [...files]
    .filter(file => file.content.length <= maxFileBytes)
    .sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0))
  for (const file of ordered) {
    if (hints.length >= limit) break
    if (module && !fileInModule(file.path, module)) continue
    const lines = file.content.split('\n')
    const looksIac =
      IAC_FILE_RE.test(file.path) ||
      /\b(?:resource|module)\s+["']/.test(file.content.slice(0, 2048))
    for (let i = 0; i < lines.length; i += 1) {
      if (hints.length >= limit) break
      const line = lines[i]
      if (!line || line.length > 4096) continue
      for (const pattern of SECRET_HINT_PATTERNS) {
        if (!pattern.re.test(line)) continue
        hints.push({
          kind: 'secret',
          at: `${file.path}:${i + 1}`.slice(0, 160),
          note: pattern.note,
        })
        break
      }
      if (!looksIac || hints.length >= limit) continue
      for (const pattern of IAC_HINT_PATTERNS) {
        if (!pattern.re.test(line)) continue
        hints.push({ kind: 'iac', at: `${file.path}:${i + 1}`.slice(0, 160), note: pattern.note })
        break
      }
    }
  }
  return hints
}
