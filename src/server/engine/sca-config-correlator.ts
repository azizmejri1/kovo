/**
 * WB-2 SCA lockfile CVE × app-config correlator (white-box-first pure v9).
 *
 * Takes the dependency facts from `sca-lockfile-scanner.ts` and inspects the app's own configuration —
 * collection/model definitions, access rules, route mounts, `next.config.*` `basePath`, middleware,
 * and SQL/ORM migrations — to decide whether each vulnerable dependency's surface is actually enabled:
 *
 *   - `confirmed_config_match`  vulnerable version AND every surface the advisory needs is enabled by config;
 *   - `plausible_surface_match` vulnerable web-facing framework package, surface not (fully) proven by config;
 *   - `dependency_only`         dev/build-only, non-web-facing, not declared by this app, low-severity, or
 *                               subpath-unreachable (inventory-only: suppressed from live probing).
 *
 * V10: every lead carries a {@link ScaReachabilityTier}; an advisory naming a vulnerable subpath that no production source
 * imports is `not_applicable`. Generic HTTP-framework profiles bind only config-proven surfaces (no any-route fallback).
 *
 * Leads carry repo-relative config evidence, framework-default candidate routes (respecting `basePath`),
 * the auth state needed to reach the surface, and a defensive control-vs-variant verification plan.
 * Framework-agnostic: framework knowledge lives in the data-driven `FRAMEWORK_PROFILES` table only.
 */
import { lstatSync, readdirSync, readFileSync, realpathSync } from 'node:fs'
import { basename, extname, join, relative, sep } from 'node:path'
import { scanAppDependencies } from './sca-lockfile-scanner.ts'
import { applyBasePath, normalizeBasePath } from './probing-helpers.ts'
import { stripNextAppRouterUrlLessSegments } from '../core/url/next-app-route.ts'
import type {
  PinnedDependency, ScaEcosystem, ScaScanOptions, ScaScanResult, ScaSeverity, ScaSurfaceKind, ScaVulnClass, ScaVulnerabilityRecord,
} from './sca-lockfile-scanner.ts'

export type {
  PinnedDependency, ScaAdvisoryEntry, ScaAdvisoryRange, ScaEcosystem, ScaRecordSource, ScaScanOptions, ScaScanResult, ScaSeverity,
  ScaSurfaceKind, ScaVulnClass, ScaVulnerabilityRecord, TrivyRunner, TrivyRunOutcome, TrivyRunReport, TrivyStatus,
} from './sca-lockfile-scanner.ts'

export type ScaMatchStrength = 'confirmed_config_match' | 'plausible_surface_match' | 'dependency_only'
export type ScaRequiredAuthState = 'anon' | 'self_register' | 'authenticated'
export type ScaHttpMethod = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE' | 'ANY'
/**
 * Import reachability of the vulnerable package in production source (tests, fixtures, vendored deps excluded):
 *   - `imported_subpath` the advisory's vulnerable subpath / submodule is imported;
 *   - `imported_root`    the package is imported (the advisory names no narrower entry point);
 *   - `declared_only`    pinned but no production import found (framework may still be config/CLI-loaded);
 *   - `not_applicable`   the advisory names a vulnerable subpath and production code has zero imports of it.
 */
export type ScaReachabilityTier = 'declared_only' | 'imported_root' | 'imported_subpath' | 'not_applicable'

export interface ScaConfigEvidence { readonly file: string; readonly line: number; readonly detail: string }
export interface ScaCandidateRoute { readonly method: ScaHttpMethod; readonly path: string; readonly purpose: string }

export interface ScaCorrelatedLead {
  readonly id: string
  readonly advisoryId: string
  readonly cveIds: readonly string[]
  readonly ecosystem: ScaEcosystem
  readonly packageName: string
  readonly installedVersion: string
  readonly fixedVersion?: string
  readonly severity: ScaSeverity
  readonly vulnClass: ScaVulnClass
  readonly advisoryTitle: string
  readonly source: ScaVulnerabilityRecord['source']
  readonly matchStrength: ScaMatchStrength
  readonly requiredSurfaces: readonly ScaSurfaceKind[]
  readonly missingSurfaces: readonly ScaSurfaceKind[]
  readonly configEvidence: readonly ScaConfigEvidence[]
  readonly candidateRoutes: readonly ScaCandidateRoute[]
  readonly requiredAuthState: ScaRequiredAuthState
  readonly verificationHint: string
  /** Import reachability tier of the advisory's vulnerable entry point in production source. */
  readonly reachability?: ScaReachabilityTier
  /** Vulnerable entry-point subpaths / submodules named by the advisory metadata (empty = whole package). */
  readonly vulnerableSubpaths?: readonly string[]
  /** Higher = verify first (match strength dominates, then severity). */
  readonly priority: number
}

export interface ScaSurfaceFinding { readonly kind: ScaSurfaceKind; readonly evidence: readonly ScaConfigEvidence[] }

export interface ScaCorrelationResult {
  readonly appRelPath: string
  readonly basePath: string
  readonly scan: ScaScanResult
  readonly surfaces: readonly ScaSurfaceFinding[]
  readonly leads: readonly ScaCorrelatedLead[]
  readonly counts: { readonly confirmed: number; readonly plausible: number; readonly dependencyOnly: number }
  readonly filesInspected: number
  readonly truncated: boolean
}

export type ScaCorrelateOptions = ScaScanOptions & { readonly basePath?: string }

// ---------------------------------------------------------------------------------------------------------
// Framework profiles (data only): default API surfaces and which surfaces each vuln class needs.
// Placeholders: {authCollection} {collection} {middlewarePath} {actionPage} {pagePath} {redirectRoute}
// ---------------------------------------------------------------------------------------------------------
type RouteSurface = ScaSurfaceKind | 'default'
interface RouteTemplate { readonly surface: RouteSurface; readonly method: ScaHttpMethod; readonly path: string; readonly purpose: string }
interface FrameworkProfile {
  readonly id: string
  readonly ecosystem: ScaEcosystem
  readonly packages: readonly string[]
  /** Generic HTTP framework: promoted only when every advisory-required surface is proven by config (no fallback). */
  readonly generic?: boolean
  readonly authImpliesPasswordRecovery?: boolean
  /** Surfaces every install of the framework exposes (built-in endpoints), unless disabled in config. */
  readonly implicitSurfaces?: readonly ScaSurfaceKind[]
  readonly classSurfaces: Partial<Readonly<Record<ScaVulnClass, readonly ScaSurfaceKind[]>>>
  readonly routes: readonly RouteTemplate[]
}

const CMS_CLASS_SURFACES: FrameworkProfile['classSurfaces'] = {
  password_recovery: ['password_recovery'], sqli: ['json_where_filter'], access_control: ['auth_collection'],
  auth_bypass: ['auth_collection'], info_disclosure: ['public_read'],
}

const FRAMEWORK_PROFILES: readonly FrameworkProfile[] = [
  {
    id: 'payload-cms', ecosystem: 'npm', authImpliesPasswordRecovery: true, implicitSurfaces: ['graphql'],
    packages: ['payload', '@payloadcms/next', '@payloadcms/db-postgres', '@payloadcms/drizzle', '@payloadcms/graphql', '@payloadcms/db-mongodb'],
    classSurfaces: CMS_CLASS_SURFACES,
    routes: [
      { surface: 'password_recovery', method: 'POST', path: '/api/{authCollection}/forgot-password', purpose: 'password-recovery request' },
      { surface: 'password_recovery', method: 'POST', path: '/api/{authCollection}/reset-password', purpose: 'password-reset completion' },
      { surface: 'self_registration', method: 'POST', path: '/api/{authCollection}', purpose: 'public self-registration (canary account)' },
      { surface: 'auth_collection', method: 'POST', path: '/api/{authCollection}/login', purpose: 'auth-collection login' },
      { surface: 'json_where_filter', method: 'GET', path: '/api/{collection}', purpose: 'REST collection where-filter query' },
      { surface: 'json_where_filter', method: 'POST', path: '/api/graphql', purpose: 'GraphQL collection where-filter query' },
      { surface: 'public_read', method: 'GET', path: '/api/{collection}', purpose: 'public collection read' },
      { surface: 'graphql', method: 'POST', path: '/api/graphql', purpose: 'GraphQL endpoint' },
    ],
  },
  {
    id: 'strapi', ecosystem: 'npm', packages: ['@strapi/strapi', '@strapi/core', '@strapi/plugin-users-permissions', '@strapi/plugin-graphql'],
    classSurfaces: CMS_CLASS_SURFACES,
    routes: [
      { surface: 'password_recovery', method: 'POST', path: '/api/auth/forgot-password', purpose: 'password-recovery request' },
      { surface: 'password_recovery', method: 'POST', path: '/api/auth/reset-password', purpose: 'password-reset completion' },
      { surface: 'self_registration', method: 'POST', path: '/api/auth/local/register', purpose: 'public self-registration (canary account)' },
      { surface: 'json_where_filter', method: 'GET', path: '/api/{collection}', purpose: 'REST filters query' },
      { surface: 'graphql', method: 'POST', path: '/graphql', purpose: 'GraphQL endpoint' },
      { surface: 'default', method: 'GET', path: '/api/{collection}', purpose: 'REST content API' },
    ],
  },
  {
    id: 'directus', ecosystem: 'npm', packages: ['directus', '@directus/api'], implicitSurfaces: ['password_recovery', 'auth_collection', 'graphql'],
    classSurfaces: CMS_CLASS_SURFACES,
    routes: [
      { surface: 'password_recovery', method: 'POST', path: '/auth/password/request', purpose: 'password-recovery request' },
      { surface: 'self_registration', method: 'POST', path: '/users/register', purpose: 'public self-registration (canary account)' },
      { surface: 'json_where_filter', method: 'GET', path: '/items/{collection}', purpose: 'REST filter query' },
      { surface: 'graphql', method: 'POST', path: '/graphql', purpose: 'GraphQL endpoint' },
      { surface: 'default', method: 'GET', path: '/server/info', purpose: 'server info / version fingerprint' },
    ],
  },
  {
    id: 'keystone', ecosystem: 'npm', packages: ['@keystone-6/core'], implicitSurfaces: ['graphql'], classSurfaces: CMS_CLASS_SURFACES,
    routes: [{ surface: 'graphql', method: 'POST', path: '/api/graphql', purpose: 'GraphQL endpoint' }, { surface: 'json_where_filter', method: 'POST', path: '/api/graphql', purpose: 'GraphQL where-filter query' }],
  },
  {
    id: 'nextjs', ecosystem: 'npm', packages: ['next'],
    classSurfaces: { auth_bypass: ['middleware'], access_control: ['middleware'], ssrf: ['server_actions'], cache_poisoning: ['pages_router'] },
    routes: [
      { surface: 'middleware', method: 'GET', path: '{middlewarePath}', purpose: 'middleware-protected path' },
      { surface: 'server_actions', method: 'POST', path: '{actionPage}', purpose: 'Server Action host page' },
      { surface: 'pages_router', method: 'GET', path: '{pagePath}', purpose: 'pages-router SSR page' },
    ],
  },
  {
    id: 'authjs', ecosystem: 'npm', packages: ['next-auth', '@auth/core', '@auth/nextjs', '@auth/express', '@auth/sveltekit'], classSurfaces: {},
    routes: [
      { surface: 'default', method: 'GET', path: '/api/auth/session', purpose: 'session endpoint' },
      { surface: 'default', method: 'GET', path: '/api/auth/providers', purpose: 'provider listing' },
      { surface: 'default', method: 'POST', path: '/api/auth/callback/credentials', purpose: 'credentials callback' },
    ],
  },
  {
    id: 'node-http', ecosystem: 'npm', generic: true, packages: ['express', 'fastify', 'koa', 'hono', '@hapi/hapi', '@nestjs/core', 'jsonwebtoken'],
    classSurfaces: { open_redirect: ['redirect'], xss: ['redirect'] },
    routes: [{ surface: 'redirect', method: 'GET', path: '{redirectRoute}', purpose: 'route issuing a redirect' }],
  },
  {
    id: 'python-http', ecosystem: 'pypi', generic: true, packages: ['django', 'flask', 'fastapi', 'starlette', 'werkzeug', 'pyjwt'],
    classSurfaces: { open_redirect: ['redirect'] },
    routes: [{ surface: 'redirect', method: 'GET', path: '{redirectRoute}', purpose: 'route issuing a redirect' }],
  },
  {
    id: 'go-http', ecosystem: 'go', generic: true,
    packages: ['github.com/gin-gonic/gin', 'github.com/labstack/echo/v4', 'github.com/gofiber/fiber/v2', 'github.com/go-chi/chi/v5', 'github.com/golang-jwt/jwt/v5', 'github.com/golang-jwt/jwt/v4'],
    classSurfaces: { open_redirect: ['redirect'] },
    routes: [{ surface: 'redirect', method: 'GET', path: '{redirectRoute}', purpose: 'route issuing a redirect' }],
  },
]

const PROFILE_BY_PACKAGE: ReadonlyMap<string, FrameworkProfile> = new Map(
  FRAMEWORK_PROFILES.flatMap(p => p.packages.map(pkg => [`${p.ecosystem}\u0000${pkg}`, p] as const)),
)

const POSTGRES_DEPENDENCIES: ReadonlySet<string> = new Set([
  'pg', 'postgres', '@vercel/postgres', '@neondatabase/serverless', '@payloadcms/db-postgres', '@payloadcms/db-vercel-postgres',
  'psycopg2', 'psycopg2-binary', 'psycopg', 'asyncpg', 'github.com/lib/pq', 'github.com/jackc/pgx/v5', 'github.com/jackc/pgx/v4',
])
const GRAPHQL_DEPENDENCIES: ReadonlySet<string> = new Set([
  '@payloadcms/graphql', '@strapi/plugin-graphql', 'graphql-yoga', '@apollo/server', 'apollo-server', 'apollo-server-express',
  'mercurius', 'graphene', 'strawberry-graphql', 'ariadne', 'github.com/99designs/gqlgen', 'github.com/graphql-go/graphql',
])
const USER_PLUGIN_DEPENDENCIES: ReadonlySet<string> = new Set(['@strapi/plugin-users-permissions'])

// ---------------------------------------------------------------------------------------------------------
// App-config surface inspection (static regex literals over source/config/migration lines only)
// ---------------------------------------------------------------------------------------------------------
const MAX_INSPECT_FILES = 4000
const MAX_INSPECT_BYTES = 256 * 1024
const MAX_EVIDENCE_PER_SURFACE = 4
const MAX_ROUTES_PER_LEAD = 12
const MAX_PLACEHOLDER_VALUES = 4
const EXCLUDED_DIRS: ReadonlySet<string> = new Set([
  'node_modules', '.git', 'dist', 'build', '.next', 'out', 'coverage', '.cache', 'vendor', '__pycache__', '.venv', 'venv', 'target',
  'tests', 'test', '__tests__', 'spec', 'specs', 'fixtures', 'e2e', 'cypress', 'playwright', 'docs', '.turbo', '.vercel', '.output',
  '__mocks__', '__fixtures__', 'mocks', 'testdata',
])
const INSPECT_EXTENSIONS: ReadonlySet<string> = new Set(['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.sql', '.prisma', '.py', '.go'])
const SKIP_SUFFIXES: readonly string[] = ['.d.ts', '.min.js', '.test.ts', '.test.tsx', '.test.js', '.spec.ts', '.spec.tsx', '.spec.js', '_test.go', '_test.py', '_spec.rb', '.stories.tsx']
const isTestFileName = (lower: string): boolean => SKIP_SUFFIXES.some(s => lower.endsWith(s)) || /^test_.*\.py$/.test(lower) || lower === 'conftest.py'

const RE_SLUG = /\bslug\s*:\s*['"`]([A-Za-z0-9_-]+)['"`]/
const RE_AUTH_ENABLED = /\bauth\s*:\s*(?:true\b|\{)/
const RE_FORGOT_PASSWORD = /\bforgotPassword\b/
const RE_FORGOT_PASSWORD_OFF = /\bforgotPassword\s*:\s*false\b/
const RE_RECOVERY_ROUTE = /['"`][^'"`\s]*\/(?:forgot-password|forgot_password|reset-password|password-reset|password\/request)['"`]/
const RE_PUBLIC_CREATE = /\bcreate\s*:\s*(?:true\b|(?:async\s*)?\(\s*\)\s*=>\s*true\b)/
const RE_PUBLIC_READ = /\bread\s*:\s*(?:true\b|(?:async\s*)?\(\s*\)\s*=>\s*true\b)/
const RE_REGISTRATION_FLAG = /\b(?:allowRegister|allowRegistration|allow_register|allowSignup|allowSignUp|enableSignup|enableSignUp|signupEnabled|publicRegistration|public_registration|PUBLIC_REGISTRATION)\b['"]?\s*[:=]\s*['"]?true\b/
const RE_REGISTRATION_ROUTE = /['"`][^'"`\s]*\/(?:register|signup|sign-up)['"`]/
const RE_POSTGRES_CONFIG = /\bpostgresAdapter\b|@payloadcms\/db-postgres|drizzle-orm\/(?:pg-core|node-postgres|postgres-js)|\bprovider\s*=\s*["']postgres(?:ql)?["']|\bdialect\s*:\s*['"]postgres(?:ql)?['"]|\bclient\s*:\s*['"](?:pg|postgres)['"]|django\.db\.backends\.postgresql/
const RE_JSONB_SQL = /\bjsonb\b/i
const RE_JSON_FIELD = /\btype\s*:\s*['"`]json['"`]|\bjsonb\s*\(/
const RE_PRISMA_JSON = /^\s*\w+\s+Json\b/
const RE_GRAPHQL_KEY = /\bgraphQL\s*:/
const RE_DISABLE_TRUE = /\bdisable\s*:\s*true\b/
const RE_REDIRECT_CALL = /\b(?:res|reply|response|ctx|c)\.(?:redirect|location)\s*\(|\bredirect\s*\(\s*request\.|\bHttpResponseRedirect\s*\(/
const RE_JS_ROUTE = /\b(?:app|router|server|api|fastify|r)\.(get|post|put|patch|delete|all|use|route)\s*\(\s*['"`](\/[^'"`]*)['"`]/
const RE_PY_ROUTE = /@\w+\.(get|post|put|patch|delete|route|api_route)\(\s*['"](\/[^'"]*)['"]/
const RE_GO_ROUTE = /\.(GET|POST|PUT|PATCH|DELETE|Get|Post|Put|Patch|Delete|HandleFunc|Handle|Any)\(\s*"(\/[^"]*)"/
const RE_BASEPATH = /\bbasePath\s*:\s*['"`](\/[A-Za-z0-9._~/-]*)['"`]/
const RE_MATCHER = /\bmatcher\s*:/
const RE_PATH_LITERAL = /['"`](\/[^'"`\s]*)['"`]/g
const RE_USE_SERVER = /^['"]use server['"];?$/
const RE_MIDDLEWARE_FILE = /^(?:src\/)?middleware\.(?:ts|js|mjs)$/
const RE_PAGES_FILE = /^(?:src\/)?pages\/(.+)\.(?:tsx|jsx|ts|js)$/
const RE_APP_DIR_FILE = /^(?:src\/)?app\/(.*)$/

interface MountedRoute { readonly method: ScaHttpMethod; readonly path: string; readonly file: string }
interface SlugMark { readonly line: number; readonly slug: string }
interface PendingCollectionSignal { readonly file: string; readonly line: number; readonly kind: 'auth' | 'create' | 'read' | 'json' }

interface AppSurfaceReport {
  basePath: string
  basePathEvidence: ScaConfigEvidence | null
  surfaces: Map<ScaSurfaceKind, ScaConfigEvidence[]>
  postgres: ScaConfigEvidence[]
  jsonColumns: ScaConfigEvidence[]
  graphqlDisabled: ScaConfigEvidence | null
  authCollections: string[]
  collections: string[]
  jsonCollections: string[]
  middlewarePaths: string[]
  actionPages: string[]
  pagesRoutes: string[]
  routeMounts: MountedRoute[]
  redirectFiles: Set<string>
  filesInspected: number
  truncated: boolean
}

const toPosix = (p: string): string => (sep === '/' ? p : p.split(sep).join('/'))
const relTo = (root: string, full: string): string => toPosix(relative(root, full)) || '.'
const pushUnique = (list: string[], value: string): void => { if (!list.includes(value)) list.push(value) }

function addEvidence(report: AppSurfaceReport, kind: ScaSurfaceKind, ev: ScaConfigEvidence): void {
  const list = report.surfaces.get(kind) ?? []
  if (list.length < MAX_EVIDENCE_PER_SURFACE && !list.some(e => e.file === ev.file && e.line === ev.line)) list.push(ev)
  report.surfaces.set(kind, list)
}

function listInspectableFiles(appAbs: string, extensions: ReadonlySet<string> = INSPECT_EXTENSIONS): { files: string[]; truncated: boolean } {
  const files: string[] = []
  const queue: string[] = [appAbs]
  let truncated = false
  while (queue.length > 0) {
    const dir = queue.shift()!
    let entries: string[]
    try { entries = readdirSync(dir).sort() } catch { continue }
    for (const name of entries) {
      const full = join(dir, name)
      let st
      try { st = lstatSync(full) } catch { continue }
      if (st.isSymbolicLink()) continue
      if (st.isDirectory()) { if (!EXCLUDED_DIRS.has(name) && !name.startsWith('.')) queue.push(full); continue }
      if (!st.isFile() || st.size > MAX_INSPECT_BYTES) continue
      const lower = name.toLowerCase()
      if (!extensions.has(extname(lower)) || isTestFileName(lower)) continue
      if (files.length >= MAX_INSPECT_FILES) { truncated = true; return { files, truncated } }
      files.push(full)
    }
  }
  return { files, truncated }
}

function routeFromSegments(segments: readonly string[]): string {
  const kept = stripNextAppRouterUrlLessSegments(segments.filter(s => s.length > 0))
  return `/${kept.join('/')}`
}

function nearestSlug(marks: readonly SlugMark[], line: number): string | null {
  let best: SlugMark | null = null
  for (const m of marks) {
    if (!best) { best = m; continue }
    const dBest = Math.abs(best.line - line) + (best.line > line ? 0.5 : 0)
    const dM = Math.abs(m.line - line) + (m.line > line ? 0.5 : 0)
    if (dM < dBest) best = m
  }
  return best ? best.slug : null
}

function inspectAppSurface(appAbs: string, repoRoot: string): AppSurfaceReport {
  const report: AppSurfaceReport = {
    basePath: '', basePathEvidence: null, surfaces: new Map(), postgres: [], jsonColumns: [], graphqlDisabled: null, authCollections: [], collections: [],
    jsonCollections: [], middlewarePaths: [], actionPages: [], pagesRoutes: [], routeMounts: [], redirectFiles: new Set(),
    filesInspected: 0, truncated: false,
  }
  const { files, truncated } = listInspectableFiles(appAbs)
  report.truncated = truncated
  const pending: PendingCollectionSignal[] = []
  const slugsByFile = new Map<string, SlugMark[]>()
  for (const full of files) {
    let text: string
    try { text = readFileSync(full, 'utf8') } catch { continue }
    report.filesInspected += 1
    const file = relTo(repoRoot, full)
    const appRel = relTo(appAbs, full)
    const ext = extname(full).toLowerCase()
    const base = basename(full)
    const lines = text.split('\n')
    const marks: SlugMark[] = []
    const isMiddleware = RE_MIDDLEWARE_FILE.test(appRel)
    const isNextConfig = base.startsWith('next.config.')
    if (isMiddleware) addEvidence(report, 'middleware', { file, line: 1, detail: 'request middleware module present' })
    const pagesMatch = RE_PAGES_FILE.exec(appRel)
    if (pagesMatch && !pagesMatch[1].startsWith('api/') && !basename(pagesMatch[1]).startsWith('_')) {
      const segs = pagesMatch[1].split('/')
      if (segs[segs.length - 1] === 'index') segs.pop()
      addEvidence(report, 'pages_router', { file, line: 1, detail: 'pages-router page module' })
      if (report.pagesRoutes.length < MAX_PLACEHOLDER_VALUES) pushUnique(report.pagesRoutes, routeFromSegments(segs))
    }
    if (ext === '.sql') {
      for (let i = 0; i < lines.length; i += 1) {
        if (RE_JSONB_SQL.test(lines[i])) {
          report.jsonColumns.push({ file, line: i + 1, detail: 'migration declares a jsonb column' })
          break
        }
      }
      continue
    }
    if (ext === '.prisma') {
      for (let i = 0; i < lines.length; i += 1) {
        if (RE_POSTGRES_CONFIG.test(lines[i])) report.postgres.push({ file, line: i + 1, detail: 'ORM schema datasource uses PostgreSQL' })
        if (RE_PRISMA_JSON.test(lines[i]) && report.jsonColumns.length < 8) report.jsonColumns.push({ file, line: i + 1, detail: 'ORM model declares a Json column' })
      }
      continue
    }
    let matcherOpen = 0, matcherBracket = false
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i]
      const lineNo = i + 1
      const trimmed = line.trim()
      if (!trimmed) continue
      const slug = RE_SLUG.exec(line)
      if (slug) { marks.push({ line: lineNo, slug: slug[1] }); pushUnique(report.collections, slug[1]) }
      if (RE_AUTH_ENABLED.test(line)) pending.push({ file, line: lineNo, kind: 'auth' })
      if (RE_FORGOT_PASSWORD.test(line) && !RE_FORGOT_PASSWORD_OFF.test(line)) {
        addEvidence(report, 'password_recovery', { file, line: lineNo, detail: 'forgotPassword configured on an auth collection' })
      }
      if (RE_RECOVERY_ROUTE.test(line)) addEvidence(report, 'password_recovery', { file, line: lineNo, detail: 'password-recovery route referenced' })
      if (RE_PUBLIC_CREATE.test(line)) pending.push({ file, line: lineNo, kind: 'create' })
      if (RE_PUBLIC_READ.test(line)) pending.push({ file, line: lineNo, kind: 'read' })
      if (RE_REGISTRATION_FLAG.test(line)) addEvidence(report, 'self_registration', { file, line: lineNo, detail: 'public registration flag enabled' })
      if (RE_REGISTRATION_ROUTE.test(line)) addEvidence(report, 'self_registration', { file, line: lineNo, detail: 'registration route referenced' })
      if (RE_POSTGRES_CONFIG.test(line) && report.postgres.length < 8) report.postgres.push({ file, line: lineNo, detail: 'database adapter configured for PostgreSQL' })
      if (RE_JSON_FIELD.test(line)) {
        pending.push({ file, line: lineNo, kind: 'json' })
        if (report.jsonColumns.length < 8) report.jsonColumns.push({ file, line: lineNo, detail: 'model/collection declares a JSON field' })
      }
      if (RE_GRAPHQL_KEY.test(line)) {
        const window = lines.slice(i, i + 4).join(' ')
        if (RE_DISABLE_TRUE.test(window)) report.graphqlDisabled = { file, line: lineNo, detail: 'GraphQL endpoint disabled in config' }
      }
      if (RE_REDIRECT_CALL.test(line)) {
        report.redirectFiles.add(file)
        addEvidence(report, 'redirect', { file, line: lineNo, detail: 'handler issues an HTTP redirect' })
      }
      const route = RE_JS_ROUTE.exec(line) ?? RE_PY_ROUTE.exec(line) ?? RE_GO_ROUTE.exec(line)
      if (route && report.routeMounts.length < 200) {
        const verb = route[1].toUpperCase()
        const method: ScaHttpMethod = verb === 'GET' || verb === 'POST' || verb === 'PUT' || verb === 'PATCH' || verb === 'DELETE' ? verb : 'ANY'
        report.routeMounts.push({ method, path: route[2], file })
        if (route[2].endsWith('/graphql')) addEvidence(report, 'graphql', { file, line: lineNo, detail: 'GraphQL route mounted' })
      }
      if (RE_USE_SERVER.test(trimmed)) {
        addEvidence(report, 'server_actions', { file, line: lineNo, detail: 'Server Actions module/directive' })
        const appDirMatch = RE_APP_DIR_FILE.exec(appRel)
        const page = appDirMatch ? routeFromSegments(appDirMatch[1].split('/').slice(0, -1)) : '/'
        if (report.actionPages.length < MAX_PLACEHOLDER_VALUES) pushUnique(report.actionPages, page)
      }
      if (isNextConfig) {
        const bp = RE_BASEPATH.exec(line)
        if (bp && bp[1] !== '/') {
          report.basePath = bp[1].endsWith('/') ? bp[1].slice(0, -1) : bp[1]
          report.basePathEvidence = { file, line: lineNo, detail: `app served under basePath ${report.basePath}` }
        }
      }
      if (isMiddleware) {
        if (RE_MATCHER.test(line)) { matcherOpen = 30; matcherBracket = line.includes('[') }
        if (matcherOpen > 0) {
          for (const m of line.matchAll(RE_PATH_LITERAL)) {
            const p = m[1]
            const cut = Math.min(...[p.indexOf(':'), p.indexOf('('), p.indexOf('*')].filter(n => n >= 0), p.length)
            const concrete = p.slice(0, cut).replace(/\/+$/, '') || '/'
            if (report.middlewarePaths.length < MAX_PLACEHOLDER_VALUES * 2) pushUnique(report.middlewarePaths, concrete)
          }
          matcherOpen -= 1
          if ((matcherBracket && line.includes(']')) || (!matcherBracket && report.middlewarePaths.length > 0)) matcherOpen = 0
        }
      }
    }
    if (marks.length > 0) slugsByFile.set(file, marks)
  }
  // Resolve collection-scoped signals against the nearest collection slug in the same file.
  const authSlugs = new Set<string>()
  for (const s of pending) {
    if (s.kind !== 'auth') continue
    const slug = nearestSlug(slugsByFile.get(s.file) ?? [], s.line)
    if (slug) authSlugs.add(slug)
    addEvidence(report, 'auth_collection', { file: s.file, line: s.line, detail: `collection ${slug ?? '(unnamed)'} enables built-in authentication` })
  }
  report.authCollections = [...authSlugs]
  for (const s of pending) {
    const slug = nearestSlug(slugsByFile.get(s.file) ?? [], s.line)
    if (s.kind === 'create') {
      if (slug && authSlugs.has(slug)) {
        addEvidence(report, 'self_registration', { file: s.file, line: s.line, detail: `auth collection ${slug} allows public create (self-registration)` })
      } else {
        addEvidence(report, 'public_create', { file: s.file, line: s.line, detail: `collection ${slug ?? '(unnamed)'} allows public create` })
      }
    } else if (s.kind === 'read') {
      addEvidence(report, 'public_read', { file: s.file, line: s.line, detail: `collection ${slug ?? '(unnamed)'} allows public read` })
    } else if (s.kind === 'json' && slug) {
      pushUnique(report.jsonCollections, slug)
    }
  }
  return report
}

// ---------------------------------------------------------------------------------------------------------
// V10 polyglot import reachability (production source across the whole repo; data-driven per ecosystem)
// ---------------------------------------------------------------------------------------------------------
interface ImportSite { readonly file: string; readonly line: number }
interface ImportIndex { readonly specs: ReadonlyMap<string, ImportSite>; readonly truncated: boolean }
interface ReachRule { readonly sep: string; readonly roots: (pkg: string) => readonly string[] }
/** PyPI distribution -> import module where they differ (default: lower-case, `-`/`.` -> `_`). */
const PY_MODULE_ALIASES: Readonly<Record<string, string>> = {
  pyjwt: 'jwt', pillow: 'PIL', pyyaml: 'yaml', beautifulsoup4: 'bs4', 'python-jose': 'jose', 'python-multipart': 'multipart', djangorestframework: 'rest_framework',
}
/** Keyed by ecosystem string so the Ruby / Maven / Cargo rules apply as soon as the lockfile scanner emits them. */
const REACH_RULES: Readonly<Record<string, ReachRule>> = {
  npm: { sep: '/', roots: p => [p] },
  go: { sep: '/', roots: p => [p] },
  pypi: { sep: '.', roots: p => [PY_MODULE_ALIASES[p.toLowerCase()] ?? p.toLowerCase().replace(/[-.]/g, '_')] },
  rubygems: { sep: '/', roots: p => [...new Set([p, p.replace(/-/g, '/')])] },
  maven: { sep: '.', roots: p => [p.split(':')[0] ?? p] },
  cargo: { sep: '::', roots: p => [p.replace(/-/g, '_')] },
}
const IMPORT_EXTENSIONS: ReadonlySet<string> = new Set(['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.mts', '.cts', '.vue', '.svelte', '.astro', '.py', '.go', '.rb', '.java', '.kt', '.rs'])
/** Internal source-tree segments: reachable through the package root, never a distinct import entry point. */
const INTERNAL_SEGMENTS: ReadonlySet<string> = new Set(['lib', 'src', 'dist', 'build', 'internal', 'cjs', 'esm', 'es', 'umd', 'node_modules', 'test', 'tests'])
/** Hostname / file-extension tails that make a dotted token prose (`<mod>.io`, `<pkg>.md`), not a module path. */
const NON_MODULE_SEGMENTS: ReadonlySet<string> = new Set(['io', 'com', 'org', 'net', 'dev', 'html', 'md', 'js', 'ts', 'json', 'py', 'go', 'rb', 'txt', 'yml', 'yaml'])
const RE_JS_IMPORT = /(?:\bfrom\s*|\bimport\s*\(\s*|\bimport\s+|\brequire\s*\(\s*)(['"`])([^'"`\s]+)\1/g
const RE_PY_FROM = /^\s*from\s+([A-Za-z_][\w.]*)\s+import\s+\(?\s*([^#]*)/
const RE_PY_IMPORT = /^\s*import\s+([A-Za-z_][\w.]*(?:\s+as\s+\w+)?(?:\s*,\s*[A-Za-z_][\w.]*(?:\s+as\s+\w+)?)*)/
const RE_PY_DOTTED_STRING = /['"]([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+)['"]/g
const RE_GO_IMPORT_LINE = /^\s*(?:import\s+)?(?:[\w.]+\s+)?"([^"\s]+)"/
const RE_JVM_IMPORT = /^\s*import\s+(?:static\s+)?([\w.]+)/
/** One-import-per-line languages: Ruby `require`, Java/Kotlin `import`, Rust `use` / `extern crate`. */
const LINE_IMPORT_RES: Readonly<Record<string, RegExp>> = {
  '.rb': /^\s*require\s*\(?\s*['"]([^'"]+)['"]/, '.java': RE_JVM_IMPORT, '.kt': RE_JVM_IMPORT,
  '.rs': /^\s*(?:pub\s+)?(?:use\s+(?:::)?([\w:]+)|extern\s+crate\s+(\w+))/,
}
const RE_MODULE_SEGMENT = /^[A-Za-z_][\w-]*/, RE_TOKEN_CHAR = /[\w@/.:-]/

/** Module specifiers imported by one production source file (static regex over lines; no evaluation). */
function importSpecifiersOf(ext: string, lines: readonly string[]): Array<{ spec: string; line: number }> {
  const out: Array<{ spec: string; line: number }> = []
  let goBlock = false
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i]!, lineNo = i + 1
    if (ext === '.py') {
      const from = RE_PY_FROM.exec(line)
      if (from) out.push({ spec: from[1]!, line: lineNo })
      for (const name of from ? from[2]!.split(',') : []) { const n = name.trim().split(/\s+/)[0]?.replace(/[()]/g, ''); if (n && /^\w+$/.test(n)) out.push({ spec: `${from![1]}.${n}`, line: lineNo }) }
      const imp = RE_PY_IMPORT.exec(line)
      if (imp) for (const part of imp[1]!.split(',')) out.push({ spec: part.trim().split(/\s+/)[0]!, line: lineNo })
      for (const m of line.matchAll(RE_PY_DOTTED_STRING)) out.push({ spec: m[1]!, line: lineNo }) // e.g. settings app registries
    } else if (ext === '.go') {
      const trimmed = line.trim()
      if (/^import\s*\($/.test(trimmed)) { goBlock = true; continue }
      if (goBlock && trimmed.startsWith(')')) { goBlock = false; continue }
      if (goBlock || trimmed.startsWith('import ')) { const m = RE_GO_IMPORT_LINE.exec(line); if (m) out.push({ spec: m[1]!, line: lineNo }) }
    } else if (LINE_IMPORT_RES[ext]) {
      const m = LINE_IMPORT_RES[ext]!.exec(line); if (m) out.push({ spec: (m[1] ?? m[2])!, line: lineNo })
    } else {
      for (const m of line.matchAll(RE_JS_IMPORT)) out.push({ spec: m[2]!, line: lineNo })
    }
  }
  return out
}

/** One pass over the repo's production source: every imported module specifier -> first import site. */
function buildImportIndex(repoAbs: string): ImportIndex {
  const { files, truncated } = listInspectableFiles(repoAbs, IMPORT_EXTENSIONS)
  const specs = new Map<string, ImportSite>()
  for (const full of files) {
    let lines: string[]
    try { lines = readFileSync(full, 'utf8').split('\n') } catch { continue }
    for (const { spec, line } of importSpecifiersOf(extname(full).toLowerCase(), lines)) if (!specs.has(spec)) specs.set(spec, { file: relTo(repoAbs, full), line })
  }
  return { specs, truncated }
}

/**
 * Vulnerable entry-point subpaths / submodules named by the advisory title + description (`<pkg>/<sub>`,
 * `<module>.<sub>`, `<crate>::<sub>`). Callable symbols (`<mod>.<fn>(`), internal source-tree paths, and hostname /
 * file-name prose are ignored: those stay reachable through the package root.
 */
export function extractVulnerableSubpaths(ecosystem: string, packageName: string, text: string): string[] {
  const rule = REACH_RULES[ecosystem]
  if (!rule || !text) return []
  const out = new Set<string>()
  for (const root of rule.roots(packageName)) {
    for (let at = text.indexOf(root); at >= 0; at = text.indexOf(root, at + 1)) {
      if (at > 0 && RE_TOKEN_CHAR.test(text[at - 1]!)) continue // mid-token (URL, scoped name, longer identifier)
      const segs: string[] = []
      let pos = at + root.length
      for (let seg: string | undefined; text.startsWith(rule.sep, pos); pos += rule.sep.length + seg.length) {
        seg = RE_MODULE_SEGMENT.exec(text.slice(pos + rule.sep.length, pos + rule.sep.length + 128))?.[0]
        if (!seg) break
        segs.push(seg)
      }
      if (segs.length === 0 || text[pos] === '(') continue
      if (ecosystem === 'rubygems' && segs[0] === 'lib' && segs.length > 1) out.add(segs.slice(1).join('/'))
      else if (!INTERNAL_SEGMENTS.has(segs[0]!) && !segs.some(seg => NON_MODULE_SEGMENTS.has(seg.toLowerCase()))) out.add([root, ...segs.slice(0, 4)].join(rule.sep))
      if (out.size >= 6) return [...out]
    }
  }
  return [...out]
}

function findImport(index: ImportIndex, target: string, sep: string): { spec: string; site: ImportSite } | null {
  const exact = index.specs.get(target)
  const prefixed = exact ? undefined : [...index.specs].find(([spec]) => spec.startsWith(`${target}${sep}`))
  return exact ? { spec: target, site: exact } : prefixed ? { spec: prefixed[0], site: prefixed[1] } : null
}

interface ScaReachabilityResult { readonly tier: ScaReachabilityTier; readonly subpaths: readonly string[]; readonly evidence: ScaConfigEvidence | null }

/** Classify one advisory's import reachability; an incomplete (truncated) index never yields `not_applicable`. */
export function classifyScaReachability(
  rec: Pick<ScaVulnerabilityRecord, 'ecosystem' | 'packageName' | 'title' | 'description'>, index: ImportIndex,
): ScaReachabilityResult {
  const rule = REACH_RULES[rec.ecosystem]
  if (!rule) return { tier: 'declared_only', subpaths: [], evidence: null }
  const subpaths = extractVulnerableSubpaths(rec.ecosystem, rec.packageName, `${rec.title} ${rec.description ?? ''}`)
  const subHit = subpaths.map(sub => findImport(index, sub, rule.sep)).find(h => h !== null)
  if (subHit) return { tier: 'imported_subpath', subpaths, evidence: { ...subHit.site, detail: `production source imports vulnerable entry point ${subHit.spec}` } }
  if (subpaths.length > 0 && !index.truncated) return { tier: 'not_applicable', subpaths, evidence: null }
  const hit = rule.roots(rec.packageName).map(root => findImport(index, root, rule.sep)).find(h => h !== null)
  return hit ? { tier: 'imported_root', subpaths, evidence: { ...hit.site, detail: `production source imports ${hit.spec}` } } : { tier: 'declared_only', subpaths, evidence: null }
}

// ---------------------------------------------------------------------------------------------------------
// Per-lead correlation
// ---------------------------------------------------------------------------------------------------------
const SEVERITY_RANK: Readonly<Record<ScaSeverity, number>> = { critical: 4, high: 3, medium: 2, low: 1, unknown: 0 }
const STRENGTH_RANK: Readonly<Record<ScaMatchStrength, number>> = { confirmed_config_match: 3, plausible_surface_match: 2, dependency_only: 1 }
const ANON_CLASSES: ReadonlySet<ScaVulnClass> = new Set([
  'password_recovery', 'auth_bypass', 'open_redirect', 'ssrf', 'xss', 'cache_poisoning', 'request_smuggling', 'path_traversal',
])

const VERIFICATION_HINTS: Readonly<Partial<Record<ScaVulnClass, string>>> = {
  password_recovery: 'Differential probe on the password-recovery flow: compare control (unknown account) vs. variant (self-registered benign canary account) responses and token issuance; confirm only on a token/state-handling anomaly bound to the canary account.',
  sqli: 'Control vs. variant differential on the collection query/filter surface (REST where-filter and GraphQL): compare a benign well-formed filter against a type-confused filter on the JSON column; confirm only on a deterministic, repeatable response-shape or row-count divergence, never on an error alone.',
  auth_bypass: 'Fetch each protected path as anon (control) and again with the advisory bypass condition applied as a benign variant; confirm only when the variant returns protected content the control was denied.',
  access_control: 'Two-principal differential (owner canary vs. second canary or anon) on the affected resources; confirm only on cross-principal data access or mutation.',
  ssrf: 'Point the affected redirect/fetch surface at an operator-controlled benign canary listener; confirm only on an out-of-band callback originating from the target.',
  open_redirect: 'Compare Location headers for a same-origin control vs. an operator-owned canary destination; confirm only when the response redirects off-origin.',
  xss: 'Reflect a unique inert canary marker through the affected sink and check for unescaped placement in the response context; never execute script.',
  cache_poisoning: 'Request the affected page with a unique cache-buster plus a benign variant header, then re-fetch without it; confirm only if the variant response is served to the clean control request.',
  info_disclosure: 'Compare anon vs. authenticated canary responses for private-field exposure; confirm only when fields the control principal must not see are returned.',
}
const DEFAULT_HINT = 'Fingerprint the served version first (asset hash or version banner), then run the class-appropriate control-vs-variant differential; dependency presence alone is not a finding.'

function joinBasePath(basePath: string, path: string): string {
  return applyBasePath(basePath, path)
}

function placeholderValues(report: AppSurfaceReport, name: string): string[] {
  switch (name) {
    case 'authCollection': return report.authCollections.slice(0, MAX_PLACEHOLDER_VALUES)
    case 'collection': return (report.jsonCollections.length > 0 ? report.jsonCollections : report.collections).slice(0, MAX_PLACEHOLDER_VALUES)
    case 'middlewarePath': return report.middlewarePaths.slice(0, MAX_PLACEHOLDER_VALUES)
    case 'actionPage': return report.actionPages.slice(0, MAX_PLACEHOLDER_VALUES)
    case 'pagePath': return report.pagesRoutes.slice(0, MAX_PLACEHOLDER_VALUES)
    // Only routes mounted in redirect-issuing handlers; never every mounted route (unrelated-route binding FP class).
    case 'redirectRoute': return [...new Set(report.routeMounts.filter(r => report.redirectFiles.has(r.file)).map(r => r.path))].slice(0, MAX_PLACEHOLDER_VALUES)
    default: return []
  }
}

function expandTemplate(report: AppSurfaceReport, template: RouteTemplate): ScaCandidateRoute[] {
  const open = template.path.indexOf('{'), close = template.path.indexOf('}')
  if (open < 0 || close < open) return [{ method: template.method, path: joinBasePath(report.basePath, template.path), purpose: template.purpose }]
  const name = template.path.slice(open + 1, close)
  const values = placeholderValues(report, name)
  const fill = (v: string): string => `${template.path.slice(0, open)}${v}${template.path.slice(close + 1)}`
  if (values.length === 0) {
    const literal = fill(`{${name}}`)
    return [{ method: template.method, path: literal.startsWith('{') ? literal : joinBasePath(report.basePath, literal), purpose: `${template.purpose} (fill ${name})` }]
  }
  return values.map(v => ({ method: template.method, path: joinBasePath(report.basePath, fill(v)), purpose: template.purpose }))
}

function effectiveSurfaces(
  report: AppSurfaceReport, profile: FrameworkProfile | null, scan: ScaScanResult, depSignals: DependencySignals,
): Map<ScaSurfaceKind, ScaConfigEvidence[]> {
  const out = new Map<ScaSurfaceKind, ScaConfigEvidence[]>()
  for (const [k, v] of report.surfaces) out.set(k, [...v])
  const add = (k: ScaSurfaceKind, ev: ScaConfigEvidence): void => { const l = out.get(k) ?? []; l.push(ev); out.set(k, l) }
  for (const [k, evs] of depSignals.surfaces) for (const ev of evs) add(k, ev)
  if (profile) {
    const anchor = profileAnchor(profile, scan)
    for (const k of profile.implicitSurfaces ?? []) {
      if (k === 'graphql' && report.graphqlDisabled) continue
      if (!out.has(k)) add(k, { ...anchor, detail: `${profile.id} exposes a built-in ${k.split('_').join(' ')} endpoint by default` })
    }
    if (profile.authImpliesPasswordRecovery && out.has('auth_collection') && !out.has('password_recovery')) {
      add('password_recovery', { ...out.get('auth_collection')![0], detail: 'auth-enabled collection exposes the built-in password-recovery endpoint' })
    }
  }
  if (report.graphqlDisabled) out.delete('graphql')
  const postgres = [...report.postgres, ...depSignals.postgres]
  const queryable = report.collections.length > 0 || out.has('graphql') || report.routeMounts.length > 0
  if (postgres.length > 0 && report.jsonColumns.length > 0 && queryable) {
    const isSchemaFile = (e: ScaConfigEvidence): boolean => e.file.endsWith('.sql') || e.file.endsWith('.prisma')
    const schema = report.jsonColumns.find(isSchemaFile)
    const field = report.jsonColumns.find(e => !isSchemaFile(e))
    out.set('json_where_filter', [postgres[0], ...[schema, field].filter((e): e is ScaConfigEvidence => e !== undefined)])
  }
  return out
}

function profileAnchor(profile: FrameworkProfile, scan: ScaScanResult): { file: string; line: number } {
  const dep = scan.dependencies.find(d => d.ecosystem === profile.ecosystem && profile.packages.includes(d.name) && d.direct)
    ?? scan.dependencies.find(d => d.ecosystem === profile.ecosystem && profile.packages.includes(d.name))
  return { file: dep?.lockfile ?? scan.appManifests[0] ?? scan.lockfiles[0] ?? '.', line: dep?.line ?? 1 }
}

interface DependencySignals { postgres: ScaConfigEvidence[]; surfaces: Map<ScaSurfaceKind, ScaConfigEvidence[]> }

function dependencySignals(scan: ScaScanResult): DependencySignals {
  const out: DependencySignals = { postgres: [], surfaces: new Map() }
  const appLocal = (d: PinnedDependency): boolean => {
    const dir = d.lockfile.includes('/') ? d.lockfile.slice(0, d.lockfile.lastIndexOf('/')) : '.'
    return dir === scan.appRelPath
  }
  for (const d of scan.dependencies) {
    if (d.dev || !(d.direct || appLocal(d))) continue
    const ev = { file: d.lockfile, line: d.line ?? 1 }
    if (POSTGRES_DEPENDENCIES.has(d.name)) out.postgres.push({ ...ev, detail: `PostgreSQL driver/adapter ${d.name} pinned` })
    if (GRAPHQL_DEPENDENCIES.has(d.name)) out.surfaces.set('graphql', [...(out.surfaces.get('graphql') ?? []), { ...ev, detail: `GraphQL server package ${d.name} pinned` }])
    if (USER_PLUGIN_DEPENDENCIES.has(d.name)) {
      for (const k of ['password_recovery', 'auth_collection'] as const) {
        out.surfaces.set(k, [...(out.surfaces.get(k) ?? []), { ...ev, detail: `user/auth plugin ${d.name} exposes built-in account endpoints` }])
      }
    }
  }
  return out
}

function requiredAuthStateFor(vulnClass: ScaVulnClass, required: readonly ScaSurfaceKind[], surfaces: ReadonlyMap<ScaSurfaceKind, unknown>): ScaRequiredAuthState {
  if (required.includes('self_registration')) return 'self_register'
  if (ANON_CLASSES.has(vulnClass)) return 'anon'
  if (surfaces.has('public_read') || required.includes('public_read')) return 'anon'
  if (surfaces.has('self_registration')) return 'self_register'
  return 'authenticated'
}

function correlateRecord(
  rec: ScaVulnerabilityRecord, scan: ScaScanResult, report: AppSurfaceReport, depSignals: DependencySignals, reach: ScaReachabilityResult,
): ScaCorrelatedLead {
  const profile = PROFILE_BY_PACKAGE.get(`${rec.ecosystem}\u0000${rec.packageName}`) ?? null
  const surfaces = effectiveSurfaces(report, profile, scan, depSignals)
  const required = rec.requiredSurfaces && rec.requiredSurfaces.length > 0 ? [...rec.requiredSurfaces] : [...(profile?.classSurfaces[rec.vulnClass] ?? [])]
  const missing = required.filter(s => !surfaces.has(s))
  const lockEvidence: ScaConfigEvidence = {
    file: rec.lockfile, line: rec.line ?? 1,
    detail: [`pins ${rec.packageName}@${rec.installedVersion} inside the advisory range`, rec.fixedVersion ? `fixed in ${rec.fixedVersion}` : '']
      .filter(Boolean).join(', '),
  }
  const evidence: ScaConfigEvidence[] = [lockEvidence]
  const profileDeclaredByApp = profile !== null && scan.dependencies.some(d => d.ecosystem === profile.ecosystem && profile.packages.includes(d.name) && d.direct)
  const upgrade = `track the upgrade${rec.fixedVersion ? ` to ${rec.fixedVersion}` : ''}`
  let strength: ScaMatchStrength
  let hint: string
  // Inventory-only tiers: never promoted to live verification, never bound to candidate routes.
  const inventoryReason = rec.dev ? 'Dependency-only (build/dev-time package): not promoted to live verification'
    : reach.tier === 'not_applicable' ? `Not applicable: the advisory's vulnerable entry point (${reach.subpaths.join(', ')}) is never imported by production source`
    : rec.severity === 'low' ? 'Inventory-only (low-severity advisory): not promoted to live verification'
    : !profile ? `Dependency-only (no web-facing framework surface mapped for ${rec.packageName}): not promoted to live verification`
    : scan.appManifests.length > 0 && !profileDeclaredByApp ? 'Dependency-only (framework pinned in a shared workspace lockfile but not declared by this app): verify on the owning app instead'
    : profile.generic && (required.length === 0 || missing.length > 0) ? `Dependency-only (generic ${profile.id} advisory with no config-proven ${missing.join('/') || 'advisory-specific'} surface): never bound to unrelated routes`
    : null
  if (inventoryReason) {
    strength = 'dependency_only'
    hint = `${inventoryReason}; ${upgrade}.`
  } else {
    strength = required.length > 0 && missing.length === 0 ? 'confirmed_config_match' : 'plausible_surface_match'
    hint = VERIFICATION_HINTS[rec.vulnClass] ?? DEFAULT_HINT
    for (const s of required) for (const ev of (surfaces.get(s) ?? []).slice(0, 3)) evidence.push(ev)
    if (reach.evidence) evidence.push(reach.evidence)
  }
  const authState = requiredAuthStateFor(rec.vulnClass, required, surfaces)
  if (strength !== 'dependency_only' && authState === 'self_register') {
    for (const ev of (surfaces.get('self_registration') ?? []).slice(0, 1)) evidence.push(ev)
  }
  const bp = report.basePathEvidence
  if (bp && strength !== 'dependency_only') evidence.push(bp)

  const routes: ScaCandidateRoute[] = []
  if (profile && strength !== 'dependency_only') {
    const wanted = new Set<RouteSurface>(['default', ...required])
    if (authState === 'self_register') wanted.add('self_registration')
    for (const t of profile.routes) {
      if (!wanted.has(t.surface)) continue
      if (report.graphqlDisabled && t.path.endsWith('/graphql')) continue
      for (const r of expandTemplate(report, t)) {
        if (routes.length >= MAX_ROUTES_PER_LEAD) break
        if (!routes.some(x => x.method === r.method && x.path === r.path)) routes.push(r)
      }
    }
  }
  const dedupedEvidence = evidence.filter((e, i) => evidence.findIndex(x => x.file === e.file && x.line === e.line && x.detail === e.detail) === i)
  const advisoryKey = rec.cveIds[0] ?? rec.advisoryId
  const fixedHint = rec.fixedVersion ? ` Remediation: upgrade ${rec.packageName} to ${rec.fixedVersion} or later.` : ''
  return {
    id: `sca:${rec.ecosystem}:${rec.packageName}@${rec.installedVersion}:${advisoryKey}`,
    advisoryId: rec.advisoryId, cveIds: rec.cveIds, ecosystem: rec.ecosystem, packageName: rec.packageName,
    installedVersion: rec.installedVersion, fixedVersion: rec.fixedVersion, severity: rec.severity, vulnClass: rec.vulnClass,
    advisoryTitle: rec.title, source: rec.source, matchStrength: strength, requiredSurfaces: required, missingSurfaces: missing,
    configEvidence: dedupedEvidence, candidateRoutes: routes, requiredAuthState: authState, verificationHint: `${hint}${fixedHint}`,
    reachability: reach.tier, vulnerableSubpaths: reach.subpaths,
    priority: STRENGTH_RANK[strength] * 10 + SEVERITY_RANK[rec.severity],
  }
}

/**
 * Single entry point: scan `appDir`'s pinned dependencies (nearest lockfiles, monorepo fallback, Trivy +
 * advisory catalog) and correlate every vulnerable dependency against the app's actual configuration.
 */
export async function scanAndCorrelateAppSca(appDir: string, opts: ScaCorrelateOptions = {}): Promise<ScaCorrelationResult> {
  const scan = await scanAppDependencies(appDir, opts)
  const appAbs = realpathSync(appDir)
  const report = inspectAppSurface(appAbs, scan.repoRoot)
  if (!report.basePath && opts.basePath) report.basePath = normalizeBasePath(opts.basePath)
  const depSignals = dependencySignals(scan)
  const importIndex = scan.vulnerabilities.length > 0 ? buildImportIndex(scan.repoRoot) : { specs: new Map<string, ImportSite>(), truncated: false }
  const leads = scan.vulnerabilities
    .map(rec => correlateRecord(rec, scan, report, depSignals, classifyScaReachability(rec, importIndex)))
    .sort((a, b) => b.priority - a.priority || (a.packageName < b.packageName ? -1 : a.packageName > b.packageName ? 1 : 0) || (a.id < b.id ? -1 : 1))
  const globalSurfaces = effectiveSurfaces(report, null, scan, depSignals)
  return {
    appRelPath: scan.appRelPath, basePath: report.basePath, scan,
    surfaces: [...globalSurfaces].map(([kind, evidence]) => ({ kind, evidence })).sort((a, b) => (a.kind < b.kind ? -1 : 1)),
    leads,
    counts: {
      confirmed: leads.filter(l => l.matchStrength === 'confirmed_config_match').length,
      plausible: leads.filter(l => l.matchStrength === 'plausible_surface_match').length,
      dependencyOnly: leads.filter(l => l.matchStrength === 'dependency_only').length,
    },
    filesInspected: report.filesInspected, truncated: report.truncated,
  }
}
