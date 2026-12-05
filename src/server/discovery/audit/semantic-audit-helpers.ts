/**
 * Semantic-audit pure helpers: delimiter-aware source scanning, route-template reconciliation, Program Graph
 * entrypoint evidence, suspect fingerprinting and dedupe. Split from `semantic-audit.ts`, which re-exports every
 * public symbol unchanged.
 */
import { createHash } from 'node:crypto'
import { type SpecialistProfile } from '../../../domain.ts'
import { type NamedSecret, redact } from '../../redact.ts'
import { isNextAppRouterUrlLessSegment } from '../../core/url/next-app-route.ts'
import { resolveRouteSinkPaths } from '../graph/program-graph.ts'
import type {
  ProgramGraph,
  ProgramRoute,
  ProgramSinkKind,
  RouteSinkPath,
} from '../graph/program-graph.ts'
import type {
  AuditSinkKind,
  CallGraphEdge,
  CallGraphIndex,
  CallGraphNode,
  ResolvedEntrypointHop,
} from './semantic-audit-types.ts'

export function formatAuditError(err: unknown, secrets: readonly NamedSecret[] = []): string {
  const raw = err instanceof Error ? err.message : String(err ?? 'unknown error')
  return redact(raw.replace(/\s+/g, ' ').trim().slice(0, 240), secrets) || 'unknown error'
}

export function detectRepoStackFromSnippets(
  snippets: ReadonlyArray<{ file: string; excerpt: string }>,
): {
  frameworks: string[]
  ormLibraries: string[]
  authLibraries: string[]
} {
  const combined = snippets.map(s => `${s.file}\n${s.excerpt}`).join('\n')
  const frameworks: string[] = []
  const ormLibraries: string[] = []
  const authLibraries: string[] = []
  if (/next\/server|NextResponse|__NEXT_DATA__|next\.config/i.test(combined))
    frameworks.push('nextjs')
  if (/\bexpress\b|app\.(?:get|post|put|delete)\(/i.test(combined)) frameworks.push('express')
  if (/\bfastify\b/i.test(combined)) frameworks.push('fastify')
  if (/@Controller|@Injectable|NestFactory/i.test(combined)) frameworks.push('nestjs')
  if (/\bFastAPI\b|APIRouter/i.test(combined)) frameworks.push('fastapi')
  if (/\bFlask\b|render_template_string/i.test(combined)) frameworks.push('flask')
  if (/\bdjango\b/i.test(combined)) frameworks.push('django')
  if (/prisma|\$queryRawUnsafe/i.test(combined)) ormLibraries.push('prisma')
  if (/drizzle-orm/i.test(combined)) ormLibraries.push('drizzle')
  if (/\bsequelize\b/i.test(combined)) ormLibraries.push('sequelize')
  if (/\btypeorm\b/i.test(combined)) ormLibraries.push('typeorm')
  if (/sqlalchemy/i.test(combined)) ormLibraries.push('sqlalchemy')
  if (/next-auth|NextAuth/i.test(combined)) authLibraries.push('nextauth')
  if (/@clerk/i.test(combined)) authLibraries.push('clerk')
  if (/jsonwebtoken|PyJWT|jwt\.verify/i.test(combined)) authLibraries.push('jwt')
  if (/passport/i.test(combined)) authLibraries.push('passport')
  return { frameworks, ormLibraries, authLibraries }
}

export const EXT_TO_LANG: Record<string, string> = {
  '.ts': 'typescript',
  '.tsx': 'typescript',
  '.js': 'javascript',
  '.jsx': 'javascript',
  '.mjs': 'javascript',
  '.cjs': 'javascript',
  '.py': 'python',
  '.go': 'go',
  '.java': 'java',
  '.php': 'php',
  '.rb': 'ruby',
}
export const SAFE_TAGGED_SQL_RE = /(?:\$queryRaw|\$executeRaw|\bsql)[ \t]*`/
export const UNSAFE_RAW_SQL_RE =
  /(?:\$queryRawUnsafe|\$executeRawUnsafe|sql\.raw|whereRaw|havingRaw|orderByRaw|unsafeExec|rawExec|execSql)\s*\(/i
const DYNAMIC_STRING_OP_RE =
  /\$\{|\.format\s*\(|fmt\.Sprintf\s*\(|String\.format\s*\(|#\{|^[rfRF]{1,2}["'][\s\S]*\{/
const CONSTANT_PATH_JOIN_RE = /^(?:path\.)?(?:join|resolve)\s*\(([\s\S]*)\)$/
const CONSTANT_DIR_TOKEN_RE = /^(?:__dirname|__filename|import\.meta\.dirname|process\.cwd\(\))$/

/** Single-pass delimiter-aware scanner supporting balanced parens, top-level arg splitting, and operator checks. */
function scanOutsideQuotes(
  text: string,
  from: number,
  onChar: (ch: string, idx: number, depth: number) => boolean | void,
): void {
  let depth = 0
  let quote: string | null = null
  for (let i = from; i < text.length; i += 1) {
    const ch = text[i]!
    if (quote) {
      if (ch === '\\') {
        i += 1
        continue
      }
      if (ch === quote) quote = null
      continue
    }
    if (ch === '"' || ch === "'" || ch === '`') {
      quote = ch
      continue
    }
    if (ch === '(' || ch === '[' || ch === '{') depth += 1
    else if (ch === ')' || ch === ']' || ch === '}') depth = Math.max(0, depth - 1)
    if (onChar(ch, i, depth) === true) return
  }
}

export function extractBalancedParen(text: string, openIndex: number): string | null {
  let result: string | null = null
  scanOutsideQuotes(text, openIndex, (ch, i, depth) => {
    if (ch === ')' && depth === 0) {
      result = text.slice(openIndex + 1, i)
      return true
    }
  })
  return result
}

export function splitTopLevelArgs(argList: string): string[] {
  const args: string[] = []
  let start = 0
  scanOutsideQuotes(argList, 0, (ch, i, depth) => {
    if (ch === ',' && depth === 0) {
      args.push(argList.slice(start, i).trim())
      start = i + 1
    }
  })
  const tail = argList.slice(start).trim()
  if (tail) args.push(tail)
  return args
}

export function hasDynamicConcat(expr: string): boolean {
  if (DYNAMIC_STRING_OP_RE.test(expr)) return true
  let found = false
  scanOutsideQuotes(expr, 0, ch => {
    if (ch === '+' || ch === '%') {
      found = true
      return true
    }
  })
  return found
}

export function isStringLiteral(expr: string): boolean {
  const s = expr.trim()
  if (s.length < 2) return false
  if (s[0] === 'r' && (s[1] === '"' || s[1] === "'")) return isStringLiteral(s.slice(1))
  const q = s[0]
  if ((q !== '"' && q !== "'" && q !== '`') || s[s.length - 1] !== q) return false
  for (let i = 1; i < s.length - 1; i += 1) {
    if (s[i] === '\\') {
      i += 1
      continue
    }
    if (s[i] === q || (q === '`' && s[i] === '$' && s[i + 1] === '{')) return false
  }
  return true
}

export function isConstantExpr(expr: string): boolean {
  const s = expr.trim()
  if (!s || isStringLiteral(s) || /^(?:true|false|null|undefined|\d+(?:\.\d+)?)$/.test(s))
    return true
  const pathJoin = s.match(CONSTANT_PATH_JOIN_RE)
  if (!pathJoin) return false
  const parts = splitTopLevelArgs(pathJoin[1]!)
  return (
    parts.length > 0 && parts.every(p => isStringLiteral(p) || CONSTANT_DIR_TOKEN_RE.test(p.trim()))
  )
}

export function lookupSource(
  sourceByPath: ReadonlyMap<string, string> | undefined,
  file: string,
  repo?: string,
): string | undefined {
  return sourceByPath?.get(file) ?? (repo ? sourceByPath?.get(`${repo}/${file}`) : undefined)
}

export interface SinkQualification {
  qualified: boolean
  reason?: string
  sanitizers: string[]
  directInput: boolean
  referencedParam?: string
}

const ROUTE_PARAM_RE = /(?::([A-Za-z_][A-Za-z0-9_]*)|[{<]([A-Za-z_][A-Za-z0-9_]*)[}>])/g

/** Extract parameter names from any common route-template syntax. */
export function routeTemplateParamNames(routePath: string): string[] {
  const names: string[] = []
  for (const match of routePath.matchAll(ROUTE_PARAM_RE)) {
    const name = match[1] ?? match[2]
    if (name && !names.includes(name)) names.push(name)
  }
  return names
}

/** Normalize Next.js app-router paths and route-template syntax for reconciliation. */
export function normalizeReconRoute(routePath: string): string {
  let path = routePath.trim().replace(/^[a-z]+:\/\/[^/]+/i, '')
  const appRel = path.replace(/^(?:\.?\/)?(?:src\/)?app\//, '/'),
    isAppRouterPath = appRel !== path
  path = appRel
    .split('/')
    .filter(
      seg => !/^\(.*\)$/.test(seg) && !(isAppRouterPath && isNextAppRouterUrlLessSegment(seg)),
    )
    .join('/')
  path = path.replace(/\[\[?(?:\.\.\.)?([^\]]+)\]\]?/g, ':$1')
  path = path.replace(/[{<]([A-Za-z_][A-Za-z0-9_]*)[}>]/g, ':$1')
  path = path.replace(/\/+/g, '/')
  if (!path.startsWith('/')) path = `/${path}`
  return path.length > 1 ? path.replace(/\/$/, '') : '/'
}

function routeSegmentsMatch(left: string, right: string): boolean {
  const a = left.split('/')
  const b = right.split('/')
  if (a.length !== b.length) return false
  return a.every((seg, i) => {
    const other = b[i]
    if (seg === other) return true
    return seg.startsWith(':') && other.startsWith(':')
  })
}

/** Reconcile a code-derived route template with live Phase-0 endpoints. */
export function reconcileSuspectWithEndpoints(
  httpMethod: string | undefined,
  routePath: string,
  endpoints: ReadonlyArray<{ method: string; path: string }> | undefined,
): string | undefined {
  if (!endpoints?.length) return undefined
  const target = normalizeReconRoute(routePath)
  const method = httpMethod?.toUpperCase()
  for (const endpoint of endpoints) {
    if (
      method &&
      endpoint.method.toUpperCase() !== method &&
      endpoint.method.toUpperCase() !== 'ANY'
    )
      continue
    const candidate = normalizeReconRoute(endpoint.path)
    if (candidate === target || routeSegmentsMatch(candidate, target))
      return `${endpoint.method.toUpperCase()} ${endpoint.path}`
  }
  return undefined
}

export const PROGRAM_SINK_KIND_MAP: Record<ProgramSinkKind, AuditSinkKind> = {
  db_query: 'db_query',
  outbound_fetch: 'outbound_fetch',
  template: 'other',
  file: 'upload_storage',
  command: 'other',
  redirect: 'redirect',
  other: 'other',
}

/** Union two call graphs, keeping the primary analyzer provenance and deduping nodes/edges by id. */
export function combineCallGraphs(
  primary: CallGraphIndex | undefined,
  supplement: CallGraphIndex | undefined,
): CallGraphIndex | undefined {
  if (!primary) return supplement
  if (!supplement) return primary
  const nodes = new Map<string, CallGraphNode>()
  for (const node of [...supplement.nodes, ...primary.nodes]) nodes.set(node.id, node)
  const edges = new Map<string, CallGraphEdge>()
  for (const edge of [...supplement.edges, ...primary.edges])
    edges.set(`${edge.fromId}|${edge.toId}|${edge.file}|${edge.line}`, edge)
  const combinedWarnings = [...(primary.warnings ?? []), ...(supplement.warnings ?? [])]
  return {
    repo: primary.repo || supplement.repo,
    filesScanned: primary.filesScanned + supplement.filesScanned,
    nodes: [...nodes.values()],
    edges: [...edges.values()],
    analyzerSource: primary.nodes.length > 0 ? primary.analyzerSource : supplement.analyzerSource,
    ...(combinedWarnings.length > 0 ? { warnings: combinedWarnings } : {}),
  }
}

const PROGRAM_SINK_PATH_CACHE = new WeakMap<ProgramGraph, Map<string, RouteSinkPath[]>>()
const PROGRAM_SINK_RANK: Record<ProgramSinkKind, number> = {
  db_query: 3,
  command: 3,
  outbound_fetch: 2,
  template: 2,
  file: 2,
  redirect: 1,
  other: 0,
}

function sinkPathsByRoute(graph: ProgramGraph): Map<string, RouteSinkPath[]> {
  const cached = PROGRAM_SINK_PATH_CACHE.get(graph)
  if (cached) return cached
  const byRoute = new Map<string, RouteSinkPath[]>()
  for (const path of resolveRouteSinkPaths(graph, { maxDepth: 16, maxPaths: 5000 })) {
    const list = byRoute.get(path.routeId) ?? []
    list.push(path)
    byRoute.set(path.routeId, list)
  }
  PROGRAM_SINK_PATH_CACHE.set(graph, byRoute)
  return byRoute
}

export const dedupeGuards = (values: readonly string[], limit = 8): string[] =>
  [...new Set(values.map(v => v.trim()).filter(Boolean))].slice(0, limit)

const hopKind = (kind: CallGraphNode['kind']): ResolvedEntrypointHop['kind'] =>
  kind === 'entrypoint'
    ? 'route'
    : kind === 'sink'
      ? 'sink'
      : kind === 'middleware' || kind === 'guard'
        ? 'middleware'
        : 'function'

interface EntrypointEvidence {
  chain: ResolvedEntrypointHop[]
  guards: string[]
  depth: number
  sink?: { kind: AuditSinkKind; at: string }
}

export function evidenceForProgramRoute(
  graph: ProgramGraph,
  route: ProgramRoute,
  maxHops: number,
): EntrypointEvidence {
  const sinkPath = [...(sinkPathsByRoute(graph).get(route.id) ?? [])]
    .filter(p => p.hops <= maxHops)
    .sort(
      (a, b) =>
        PROGRAM_SINK_RANK[b.sinkKind] - PROGRAM_SINK_RANK[a.sinkKind] ||
        b.hops - a.hops ||
        a.sinkId.localeCompare(b.sinkId),
    )[0]
  if (!sinkPath)
    return {
      chain: [{ symbol: route.handler, file: route.file, line: route.line, kind: 'route' }],
      guards: dedupeGuards(route.guards),
      depth: 0,
    }
  const nodeGuardsById = new Map(graph.nodes.map(node => [node.id, node.guards]))
  const chain: ResolvedEntrypointHop[] = sinkPath.chain.slice(0, maxHops + 1).map(h => ({
    symbol: h.symbol,
    file: h.file,
    line: h.line,
    kind: h.kind === 'route' || h.kind === 'sink' || h.kind === 'middleware' ? h.kind : 'function',
  }))
  return {
    chain,
    guards: dedupeGuards([
      ...route.guards,
      ...sinkPath.chain.flatMap(h => nodeGuardsById.get(h.id) ?? []),
    ]),
    depth: Math.max(0, chain.length - 1),
    sink: {
      kind: PROGRAM_SINK_KIND_MAP[sinkPath.sinkKind] ?? 'other',
      at: `${sinkPath.sinkFile}:${sinkPath.sinkLine}`,
    },
  }
}

export function evidenceForCallGraphChain(nodes: readonly CallGraphNode[]): EntrypointEvidence {
  const chain = nodes.map(n => ({
    symbol: n.symbol,
    file: n.file,
    line: n.line,
    kind: hopKind(n.kind),
  }))
  const terminal = nodes[nodes.length - 1]
  return {
    chain,
    guards: dedupeGuards(nodes.flatMap(n => n.guards)),
    depth: Math.max(0, chain.length - 1),
    ...(terminal?.kind === 'sink' && terminal.sinkKind
      ? { sink: { kind: terminal.sinkKind, at: `${terminal.file}:${terminal.line}` } }
      : {}),
  }
}

export function mapSinkToSpecialist(sinkKind: AuditSinkKind, cwe?: string): SpecialistProfile {
  if (sinkKind === 'postmessage_iframe') return 'client-browser-dom-specialist'
  if (
    sinkKind === 'webhook' ||
    sinkKind === 'auth_config' ||
    cwe === 'CWE-287' ||
    cwe === 'CWE-347'
  ) {
    return 'auth-session-oauth-specialist'
  }
  if (
    sinkKind === 'api_route' ||
    sinkKind === 'server_action' ||
    cwe === 'CWE-862' ||
    cwe === 'CWE-639'
  ) {
    return 'bola-bfla-specialist'
  }
  if (
    sinkKind === 'db_query' ||
    sinkKind === 'outbound_fetch' ||
    sinkKind === 'upload_storage' ||
    sinkKind === 'redirect'
  ) {
    return 'injection-parser-specialist'
  }
  return 'injection-parser-specialist'
}

export function makeSuspectFingerprint(
  origin: string,
  repo: string,
  file: string,
  line: number,
  sinkKind: string,
  routeOrAction: string,
): string {
  return createHash('sha256')
    .update(`${origin}|${repo}|${file}|${line}|${sinkKind}|${routeOrAction}`)
    .digest('hex')
    .slice(0, 24)
}

export function pickApprovedOrigin(
  approvedOrigins: readonly string[],
  hint: string,
): string | null {
  if (approvedOrigins.length === 0) return null
  const lower = hint.toLowerCase()
  const match = approvedOrigins.find(o => {
    try {
      const host = new URL(o).hostname.toLowerCase()
      return lower.includes(host)
    } catch {
      return false
    }
  })
  return match ?? approvedOrigins[0]
}

/**
 * Stable identity for a code-audit suspect: the same (repo, file, line, sinkKind)
 * location must not be queued twice, even when it is produced by multiple
 * semantic-audit stages or repeated worker passes.
 */
export function codeAuditSuspectLocationKey(input: {
  id?: string
  repo?: unknown
  file?: unknown
  line?: unknown
  sinkKind?: unknown
}): string {
  const repo = typeof input.repo === 'string' ? input.repo : ''
  const file = typeof input.file === 'string' ? input.file : ''
  if (!file) return `id:${input.id ?? ''}`
  const line = typeof input.line === 'number' && Number.isFinite(input.line) ? input.line : 0
  const sinkKind = typeof input.sinkKind === 'string' ? input.sinkKind : ''
  return `${repo}|${file}|${line}|${sinkKind}`
}

export function dedupeCodeAuditSuspects<T extends { id: string; data: unknown }>(
  suspects: readonly T[],
): T[] {
  const seen = new Set<string>()
  const out: T[] = []
  for (const suspect of suspects) {
    const data = (suspect.data && typeof suspect.data === 'object' ? suspect.data : {}) as Record<
      string,
      unknown
    >
    const key = codeAuditSuspectLocationKey({ ...data, id: suspect.id })
    if (seen.has(key)) continue
    seen.add(key)
    out.push(suspect)
  }
  return out
}
