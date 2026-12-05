/**
 * Call-graph public types, guard/sanitizer/sink taxonomies, import/tsconfig-path resolution, and
 * route/decorator/guard-name helpers shared by the call-graph builder.
 *
 * Sub-module of `worker/analyzers.ts` (public facade); keep every import a relative `.ts` path so the
 * worker image boots under Node type stripping.
 */
import { getCallArgs, getCalleeParts, isAstNode, resolveStringValue } from './ast-utils.ts'
import type { AstNode } from './ast-utils.ts'

// ============================================================================
// Offline Symbol & Call-Graph / Interprocedural Data-Flow Indexer
// ============================================================================

export type CallGraphSinkKind =
  | 'api_route'
  | 'server_action'
  | 'webhook'
  | 'db_query'
  | 'outbound_fetch'
  | 'redirect'
  | 'postmessage_iframe'
  | 'upload_storage'
  | 'auth_config'
  | 'other'

export interface CallGraphFileInput {
  file: string
  content: string
}

export interface CallGraphBuildOptions {
  maxDepth?: number
  customGuardPatterns?: readonly string[]
  customSanitizerPatterns?: readonly string[]
  customSinkPatterns?: ReadonlyArray<{ pattern: string; sinkKind: CallGraphSinkKind }>
}

export interface CallGraphNodeOut {
  id: string
  file: string
  line: number
  endLine?: number
  symbol: string
  kind: 'entrypoint' | 'function' | 'middleware' | 'sink' | 'guard' | 'sanitizer'
  httpMethod?: string
  routePath?: string
  sinkKind?: CallGraphSinkKind
  guards: string[]
  sanitizers: string[]
  calls: string[]
}

export interface CallGraphEdgeOut {
  fromId: string
  toId: string
  file: string
  line: number
}

export interface CallGraphTaintPathOut {
  entrypointId: string
  entrypointSymbol: string
  entrypointFile: string
  entrypointLine: number
  routeOrAction: string
  httpMethod?: string
  sinkId: string
  sinkSymbol: string
  sinkFile: string
  sinkLine: number
  sinkKind: CallGraphSinkKind
  callChain: Array<{
    file: string
    line: number
    symbol: string
    role: 'entrypoint' | 'intermediate' | 'guard' | 'sanitizer' | 'sink'
  }>
  dominatingGuards: string[]
  partialGuards: string[]
  dominatingSanitizers: string[]
  /** Missing authorization/tenant guard on an auth-sensitive route. */
  isAuthUnguarded: boolean
  /** Missing input sanitizer on an injection-capable sink. */
  isInjectionUnsanitized: boolean
  /** Either of the two independent findings above (backwards-compatible aggregate). */
  isUnguardedPath: boolean
  /** Data-layer sink lacks a tenant/org/user ownership predicate (cross-tenant exposure candidate). */
  missingTenantScope?: boolean
  authCheck: string
  ownershipCheck: string
  severity: 'critical' | 'high' | 'medium' | 'low'
  maskedSnippet: string
}

export interface CallGraphBuildResult {
  filesScanned: number
  nodes: CallGraphNodeOut[]
  edges: CallGraphEdgeOut[]
  taintPaths: CallGraphTaintPathOut[]
}

const DEFAULT_GUARD_ALTERNATIVES: readonly string[] = [
  String.raw`require(?:Auth|Session|User|Admin|Role|Tenant|Org|OrgMembership|Permission|Ownership|Csrf)`,
  String.raw`verify(?:Token|Jwt|Session|Signature|Webhook)`,
  String.raw`check(?:Auth|Ownership|Permission|Tenant)`,
  String.raw`assert(?:Authorized|Tenant|Owner)`,
  'isAuthenticated|authenticate|authorize|withAuth|authMiddleware',
]
export const DEFAULT_GUARD_RE = new RegExp(
  String.raw`\b(?:${DEFAULT_GUARD_ALTERNATIVES.join('|')})\b`,
)
export const DEFAULT_OWNERSHIP_GUARD_RE =
  /\b(?:require(?:Tenant|Org|OrgMembership|Ownership)|checkOwnership|assert(?:Tenant|Owner)|orgId|tenantId|userId\s*===|ownerId\s*===)\b/
export const DEFAULT_SANITIZER_RE =
  /\b(?:parseInt|Number|Boolean|DOMPurify\.sanitize|escapeHtml|sanitizeHtml|path\.basename|encodeURIComponent|zod|safeParse|parameterize)\b/

export const BUILTIN_SINK_PATTERNS: Array<{
  re: RegExp
  sinkKind: CallGraphSinkKind
  label: string
}> = [
  {
    re: /\b(?:db|pool|client|knex|prisma|sql|sequelize|conn|cursor|stmt|repository|repo|manager)\s*\.\s*(?:query|execute|raw|\$queryRawUnsafe|\$executeRawUnsafe|\$queryRaw|\$executeRaw|executeQuery|executeUpdate|whereRaw|havingRaw|createQueryBuilder)\b/i,
    sinkKind: 'db_query',
    label: 'sql_query',
  },
  // SQLAlchemy `text(...)` / `from_statement(...)` and Drizzle `sql.raw(...)` templates.
  {
    re: /\b(?:sql\s*\.\s*raw|text|from_statement)\s*\(/,
    sinkKind: 'db_query',
    label: 'sql_text_raw',
  },
  {
    re: /\b(?:exec|execSync|spawn|spawnSync|os\.system|subprocess\.(?:run|Popen|call|check_output))\b/,
    sinkKind: 'other',
    label: 'cmd_exec',
  },
  {
    re: /\b(?:fetch|axios\.(?:get|post|put|patch|delete)|requests\.(?:get|post)|http\.(?:Get|NewRequest)|got)\s*\(/,
    sinkKind: 'outbound_fetch',
    label: 'outbound_fetch',
  },
  {
    re: /\b(?:res\.redirect|NextResponse\.redirect|redirect)\s*\(/,
    sinkKind: 'redirect',
    label: 'http_redirect',
  },
  {
    re: /\b(?:fs\.readFile(?:Sync)?|fs\.writeFile(?:Sync)?|res\.sendFile|send_from_directory|readFile|writeFile)\s*\(/,
    sinkKind: 'upload_storage',
    label: 'fs_path',
  },
  {
    re: /\b(?:render_template_string|ejs\.render|pug\.render|nunjucks\.renderString|innerHTML|dangerouslySetInnerHTML)\b/,
    sinkKind: 'postmessage_iframe',
    label: 'template_or_dom',
  },
]

/** Sink kinds where a missing tenant/org/user predicate indicates cross-tenant data exposure. */
export const TENANT_SCOPE_RE =
  /\b(?:tenantId|tenant_id|orgId|org_id|organizationId|accountId|account_id|ownerId|owner_id|userId|user_id|workspaceId|workspace_id|membership)\b/i

function resolveRelativeImportPath(
  fromFile: string,
  spec: string,
  allFiles: Set<string>,
): string | null {
  if (!spec.startsWith('.')) return null
  const dirParts = fromFile.split('/').slice(0, -1)
  for (const seg of spec.split('/')) {
    if (!seg || seg === '.') continue
    if (seg === '..') dirParts.pop()
    else dirParts.push(seg)
  }
  const base = dirParts.join('/')
  // TypeScript ESM convention: source imports use `./x.js` but the file on disk is `x.ts`.
  const stem = base.replace(/\.(?:jsx?|mjs|cjs)$/i, '')
  const candidates = [
    base,
    `${base}.ts`,
    `${base}.tsx`,
    `${base}.js`,
    `${base}.jsx`,
    `${base}.mjs`,
    `${base}.cjs`,
    `${stem}.ts`,
    `${stem}.tsx`,
    `${stem}.js`,
    `${stem}.jsx`,
    `${stem}.mjs`,
    `${stem}.cjs`,
    `${base}/index.ts`,
    `${base}/index.tsx`,
    `${base}/index.js`,
    `${base}/index.jsx`,
    `${stem}/index.ts`,
    `${stem}/index.tsx`,
    `${stem}/index.js`,
  ]
  for (const c of candidates) {
    if (allFiles.has(c)) return c
  }
  return null
}

interface TsPathConfig {
  baseUrl: string
  aliases: Array<{ prefix: string; suffix: string; targets: string[] }>
}

export function parseTsconfigPaths(files: ReadonlyArray<CallGraphFileInput>): TsPathConfig {
  const config = files.find(f => /(?:^|\/)tsconfig(?:\.[a-z]+)?\.json$/i.test(f.file))
  if (!config) return { baseUrl: '', aliases: [] }
  let json: { compilerOptions?: { baseUrl?: string; paths?: Record<string, string[]> } } = {}
  try {
    const stripped = config.content.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '')
    json = JSON.parse(stripped) as typeof json
  } catch {
    return { baseUrl: '', aliases: [] }
  }
  const baseUrl = (json.compilerOptions?.baseUrl ?? '.').replace(/^\.\/?/, '').replace(/\/$/, '')
  const aliases = Object.entries(json.compilerOptions?.paths ?? {})
    .filter(([pattern]) => pattern.includes('*'))
    .map(([pattern, targets]) => {
      const [prefix, suffix] = pattern.split('*')
      return { prefix, suffix: suffix ?? '', targets: targets.map(t => t.replace('*', '')) }
    })
  return { baseUrl, aliases }
}

export function resolveImportSpec(
  fromFile: string,
  spec: string,
  allFiles: Set<string>,
  tsPaths: TsPathConfig,
): string | null {
  if (spec.startsWith('.')) return resolveRelativeImportPath(fromFile, spec, allFiles)
  for (const alias of tsPaths.aliases) {
    if (!spec.startsWith(alias.prefix) || !spec.endsWith(alias.suffix)) continue
    const middle = spec.slice(alias.prefix.length, spec.length - alias.suffix.length)
    for (const target of alias.targets) {
      const raw = [tsPaths.baseUrl, `${target}${middle}`]
        .filter(Boolean)
        .join('/')
        .replace(/\/+/g, '/')
      const base = raw.replace(/^\.?\//, '')
      const candidates = [
        base,
        `${base}.ts`,
        `${base}.tsx`,
        `${base}.js`,
        `${base}.jsx`,
        `${base}.mjs`,
        `${base}.cjs`,
        `${base}/index.ts`,
        `${base}/index.tsx`,
        `${base}/index.js`,
        `${base}/index.jsx`,
      ]
      for (const candidate of candidates) {
        if (allFiles.has(candidate)) return candidate
      }
    }
  }
  return null
}

export function joinRoutePath(prefix: string, routePath: string): string {
  const left = prefix.trim() === '/' ? '' : prefix.trim().replace(/\/+$/, '')
  const right = routePath.trim()
  if (!right || right === '/') return left || '/'
  const joined = `${left}/${right.replace(/^\/+/, '')}`
  return joined.startsWith('/') ? joined : `/${joined}`
}

const GUARD_NAME_ALTERNATIVES: readonly string[] = [
  'auth(?:oriz|entic)?|guard|middleware|session|permission|ownership|csrf|xsrf|jwt|oauth|rbac|acl|passport|protected|depends',
  'isAdmin|isAuthed',
  '^(?:require|verify|check|assert)[A-Z_]',
  '(?:require|verify|check|assert)(?:Auth|User|Admin|Role|Tenant|Org|Permission|Owner|Session|Csrf|Jwt|Signature|Token|Login)',
]
const GUARD_NAME_RE = new RegExp(`(?:${GUARD_NAME_ALTERNATIVES.join('|')})`, 'i')

export function isGuardLikeName(name: string): boolean {
  return GUARD_NAME_RE.test(name) || DEFAULT_GUARD_RE.test(name)
}

export function collectRouteGuardNames(args: ReadonlyArray<unknown>): string[] {
  const guards: string[] = []
  const visit = (node: unknown, depth = 0): void => {
    if (depth > 6) return
    if (Array.isArray(node)) {
      for (const item of node) visit(item, depth + 1)
      return
    }
    if (!isAstNode(node)) return
    if (node.type === 'Identifier' || node.type === 'MemberExpression') {
      const parts = getCalleeParts(node)
      const last = parts[parts.length - 1] ?? ''
      if (last && isGuardLikeName(last) && !guards.includes(last)) guards.push(last)
      return
    }
    if (node.type === 'CallExpression') {
      const parts = getCalleeParts(node.callee)
      const name = parts[parts.length - 1] ?? ''
      if (name && (isGuardLikeName(name) || /^with[A-Z]/.test(name)) && !guards.includes(name))
        guards.push(name)
      for (const arg of getCallArgs(node)) visit(arg, depth + 1)
      return
    }
    for (const [key, value] of Object.entries(node)) {
      if (key === 'loc' || key === 'span' || key === 'start' || key === 'end') continue
      visit(value, depth + 1)
    }
  }
  for (const arg of args) visit(arg)
  return guards.slice(0, 12)
}

function decoratorNodes(node: AstNode): AstNode[] {
  const direct = Array.isArray(node.decorators) ? (node.decorators as unknown[]) : []
  const fn =
    node.function && typeof node.function === 'object'
      ? (node.function as Record<string, unknown>)
      : null
  const fnDecorators = fn && Array.isArray(fn.decorators) ? (fn.decorators as unknown[]) : []
  return [...direct, ...fnDecorators].filter(isAstNode)
}

export function decoratorInfo(
  node: AstNode,
): Array<{ name: string; args: unknown[]; argStrings: string[] }> {
  const out: Array<{ name: string; args: unknown[]; argStrings: string[] }> = []
  for (const dec of decoratorNodes(node)) {
    const expr = dec.expression ?? dec.callee ?? dec
    if (!isAstNode(expr)) continue
    if (expr.type === 'CallExpression') {
      const parts = getCalleeParts(expr.callee)
      const args = getCallArgs(expr)
      const argStrings = args.map(a => resolveStringValue(a)).filter((s): s is string => Boolean(s))
      out.push({ name: parts[parts.length - 1] ?? '', args, argStrings })
    } else {
      const parts = getCalleeParts(expr)
      out.push({ name: parts[parts.length - 1] ?? '', args: [], argStrings: [] })
    }
  }
  return out
}

export const NEST_ROUTE_DECORATORS: Record<string, string> = {
  Get: 'GET',
  Post: 'POST',
  Put: 'PUT',
  Patch: 'PATCH',
  Delete: 'DELETE',
  Options: 'OPTIONS',
  Head: 'HEAD',
  All: 'ALL',
  RequestMapping: 'GET',
}

export function nextRoutePathFromFile(
  file: string,
): { routePath: string; kind: 'app' | 'pages' } | null {
  const normalized = file.replaceAll('\\', '/')
  const appIdx = normalized.search(/(?:^|\/)app\//)
  if (appIdx >= 0 && /\/(?:route|page)\.[jt]sx?$/i.test(normalized)) {
    const rel = normalized.slice(appIdx).replace(/^\/?app\//, '')
    const withoutFile = rel.replace(/\/(?:route|page)\.[jt]sx?$/i, '')
    const cleaned = withoutFile
      .split('/')
      .filter(seg => seg && !/^\(.*\)$/.test(seg))
      .map(seg => seg.replace(/^\[\[?(?:\.\.\.)?([^\]]+)\]\]?$/, ':$1'))
      .join('/')
    return { routePath: cleaned ? `/${cleaned}` : '/', kind: 'app' }
  }
  const pagesIdx = normalized.search(/(?:^|\/)pages\//)
  if (pagesIdx >= 0) {
    const rel = normalized
      .slice(pagesIdx)
      .replace(/^\/?pages\//, '')
      .replace(/\.[jt]sx?$/i, '')
    if (!rel.startsWith('api/')) return null
    const routePath =
      '/' +
      rel
        .split('/')
        .map(seg => seg.replace(/^\[\[?(?:\.\.\.)?([^\]]+)\]\]?$/, ':$1'))
        .join('/')
    return { routePath, kind: 'pages' }
  }
  return null
}

export interface ExtractedRoute {
  file: string
  line: number
  endLine?: number
  text: string
  method?: string
  routePath: string
  symbol: string
  kind: 'entrypoint' | 'function' | 'sink' | 'middleware'
  guards: string[]
  sinks: Array<{ label: string; sinkKind: CallGraphSinkKind }>
  calls: string[]
  paramNames?: string[]
  owner?: string
}
