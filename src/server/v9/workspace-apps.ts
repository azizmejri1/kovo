/**
 * Monorepo workspace splitter + app -> origin mapper (WB-1). Given one repo directory, detects workspace
 * boundaries (`pnpm-workspace.yaml`, `package.json#workspaces`, `lerna.json`, `turbo.json` / `nx.json` with
 * conventional `apps/*`, `services/*`, `packages/*`, `workers/*` dirs) and splits a multi-app monorepo into
 * independent {@link WorkspaceAppUnit} descriptors, each carrying its detected frameworks, a web-surface
 * classification, and best-effort origin / hostname / basePath hints parsed deterministically from deploy
 * config (`vercel.json`, `wrangler.*`, `fly.toml`, `next.config.*`, `package.json`, `Dockerfile`,
 * `.env.example`). Never reads secrets: only placeholder example env files are consulted, only http(s) values
 * under URL/ORIGIN/HOST/DOMAIN keys are kept, and only the origin portion (no userinfo/path/query) survives.
 * Zero hardcoded app or domain names; no network; no code execution.
 */
import { existsSync, lstatSync, readdirSync, realpathSync } from 'node:fs'
import { basename, join } from 'node:path'
import { readBoundedText } from '../discovery/bounded-read.ts'
import ts from 'typescript'

export type WorkspaceSurfaceKind = 'web_api' | 'web_fullstack' | 'worker_service' | 'desktop_or_cli' | 'library'

export type WorkspaceFramework =
  | 'nextjs-app' | 'nextjs-pages' | 'express' | 'hono' | 'fastify' | 'koa' | 'nestjs' | 'cloudflare-worker'
  | 'payload-cms' | 'strapi' | 'prisma' | 'drizzle' | 'trpc' | 'graphql' | 'remix' | 'sveltekit' | 'nuxt' | 'astro' | 'tanstack-start'
  | 'vite-spa' | 'electron' | 'node-cli' | 'queue-worker' | 'python-fastapi' | 'python-flask' | 'python-django'
  | 'go-net-http' | 'go-gin' | 'go-chi' | 'go-echo' | 'go-fiber'

export type WorkspaceTool = 'pnpm' | 'npm_workspaces' | 'lerna' | 'turbo' | 'nx' | 'conventional' | 'none'

export interface WorkspaceOriginHint {
  /** `https://host` origin, bare hostname, `/basePath`, or `:port`. */
  readonly value: string
  readonly kind: 'origin' | 'hostname' | 'base_path' | 'port'
  /** App-relative config file the hint was parsed from. */
  readonly source: string
}

export interface WorkspaceAppUnit {
  /** `<repoName>/<appName>` for monorepo members, `<repoName>` for single-app repos. */
  readonly appId: string
  readonly repoName: string
  /** Posix path relative to the repo root (`''` for the repo root itself). */
  readonly relRoot: string
  readonly absRoot: string
  readonly surfaceKind: WorkspaceSurfaceKind
  /** Deduplicated origin / hostname / basePath / port hints (see {@link originHints} for provenance). */
  readonly inferredOrigins: readonly string[]
  readonly originHints: readonly WorkspaceOriginHint[]
  readonly frameworks: readonly WorkspaceFramework[]
  readonly packageName?: string
  /** v10: `appId`s of OTHER units in this detection that this unit depends on (package.json / pyproject / go.mod path deps). */
  readonly workspaceDeps?: readonly string[]
  /** v10: security-relevant symbols in a `library` unit (auth, routers, tRPC, GraphQL resolvers, ORM repositories). */
  readonly securitySymbols?: readonly WorkspaceSecuritySymbol[]
}

/** Security-relevant symbol families that make a shared workspace package auditable (never an inert library). */
export type WorkspaceSecuritySymbol = 'auth' | 'router' | 'trpc' | 'graphql_resolver' | 'orm_repository'

export interface WorkspaceDetection {
  readonly repoName: string
  readonly absRoot: string
  readonly isMonorepo: boolean
  readonly tool: WorkspaceTool
  readonly workspaceGlobs: readonly string[]
  readonly apps: readonly WorkspaceAppUnit[]
  /** Workspace globs expanded past {@link MAX_WORKSPACE_UNITS} (structured truncation telemetry). */
  readonly truncated: boolean
}

// Bounded for OOM / wall-clock on hostile repos (deep globs, thousands of packages).
const MAX_WORKSPACE_UNITS = 200, MAX_GLOB_DEPTH = 4, MAX_CONFIG_BYTES = 128 * 1024, MAX_ORIGIN_HINTS = 24

const UNIT_MARKERS: readonly string[] = [
  'package.json', 'go.mod', 'pyproject.toml', 'requirements.txt', 'setup.py', 'Pipfile', 'Cargo.toml', 'Gemfile', 'composer.json',
  'deno.json', 'deno.jsonc', 'wrangler.toml', 'wrangler.json', 'wrangler.jsonc',
]
const CONVENTIONAL_DIRS: readonly string[] = ['apps', 'services', 'packages', 'workers', 'functions', 'libs', 'tools']
const LIBRARY_DIRS: ReadonlySet<string> = new Set(['packages', 'libs', 'tools'])
const WALK_SKIP: ReadonlySet<string> = new Set(['node_modules', '.git', 'dist', 'build', '.next', 'out', 'coverage', '.turbo', 'vendor', '__pycache__', 'venv', '.venv', 'target'])
const SIGNAL_SKIP_DIRS: ReadonlySet<string> = new Set([...WALK_SKIP, 'test', 'tests', '__tests__', 'docs', 'examples', 'fixtures', 'migrations', 'scripts'])

/** npm dependency name -> framework tag (exact package names; scoped prefixes handled in {@link frameworksFromDeps}). */
const DEP_FRAMEWORKS: ReadonlyArray<readonly [string, WorkspaceFramework]> = [
  ['express', 'express'], ['hono', 'hono'], ['fastify', 'fastify'], ['koa', 'koa'], ['@koa/router', 'koa'], ['koa-router', 'koa'],
  ['@nestjs/core', 'nestjs'], ['payload', 'payload-cms'], ['@payloadcms/next', 'payload-cms'], ['@strapi/strapi', 'strapi'],
  ['prisma', 'prisma'], ['@prisma/client', 'prisma'], ['drizzle-orm', 'drizzle'], ['@trpc/server', 'trpc'],
  ['graphql', 'graphql'], ['@apollo/server', 'graphql'], ['apollo-server', 'graphql'], ['apollo-server-express', 'graphql'], ['graphql-yoga', 'graphql'],
  ['@remix-run/node', 'remix'], ['@remix-run/server-runtime', 'remix'], ['@react-router/node', 'remix'], ['@react-router/serve', 'remix'],
  ['@tanstack/react-start', 'tanstack-start'], ['@tanstack/start', 'tanstack-start'], ['@tanstack/solid-start', 'tanstack-start'], ['@sveltejs/kit', 'sveltekit'], ['nuxt', 'nuxt'], ['astro', 'astro'],
  ['electron', 'electron'], ['wrangler', 'cloudflare-worker'], ['@cloudflare/workers-types', 'cloudflare-worker'],
  ['bullmq', 'queue-worker'], ['bull', 'queue-worker'], ['@temporalio/worker', 'queue-worker'], ['bee-queue', 'queue-worker'],
  ['commander', 'node-cli'], ['yargs', 'node-cli'], ['oclif', 'node-cli'], ['@oclif/core', 'node-cli'], ['cac', 'node-cli'],
]
const SPA_DEPS: readonly string[] = ['vite', 'react-scripts', '@vitejs/plugin-react', 'react-dom']
const FULLSTACK: ReadonlySet<WorkspaceFramework> = new Set(['nextjs-app', 'nextjs-pages', 'remix', 'sveltekit', 'nuxt', 'astro', 'tanstack-start', 'payload-cms', 'vite-spa'])
const API: ReadonlySet<WorkspaceFramework> = new Set([
  'express', 'hono', 'fastify', 'koa', 'nestjs', 'strapi', 'trpc', 'graphql', 'python-fastapi', 'python-flask', 'python-django',
  'go-net-http', 'go-gin', 'go-chi', 'go-echo', 'go-fiber',
])
const GO_FRAMEWORKS: ReadonlyArray<readonly [string, WorkspaceFramework]> = [
  ['github.com/gin-gonic/gin', 'go-gin'], ['github.com/go-chi/chi', 'go-chi'], ['github.com/labstack/echo', 'go-echo'], ['github.com/gofiber/fiber', 'go-fiber'],
]
const PY_FRAMEWORKS: ReadonlyArray<readonly [string, WorkspaceFramework]> = [
  ['fastapi', 'python-fastapi'], ['flask', 'python-flask'], ['django', 'python-django'],
]
const ENV_EXAMPLE_FILES: readonly string[] = ['.env.example', '.env.sample', '.env.template', '.env.defaults']
const ENV_ORIGIN_KEY_TOKENS: readonly string[] = ['URL', 'ORIGIN', 'HOST', 'DOMAIN']
const ENV_SECRET_KEY_TOKENS: readonly string[] = ['SECRET', 'KEY', 'TOKEN', 'PASSWORD', 'PASS', 'CREDENTIAL', 'DSN', 'DATABASE', 'REDIS', 'PRIVATE']
const LOCAL_HOSTS: ReadonlySet<string> = new Set(['localhost', '127.0.0.1', '0.0.0.0', '::1', '[::1]', 'example.com', 'example.org'])
// Server-signal source probe for units with no manifest-declared framework (bounded: OOM / wall-clock on hostile repos).
const MAX_SIGNAL_FILES = 160, MAX_SIGNAL_DEPTH = 3, MAX_SIGNAL_FILE_BYTES = 64 * 1024
const SIGNAL_SOURCE_EXT: readonly string[] = ['.ts', '.mts', '.cts', '.js', '.mjs', '.cjs', '.py', '.go']
/** Deploy config that exposes an HTTP listener (service, not a library). */
const HTTP_DEPLOY_FILES: readonly string[] = ['vercel.json', 'fly.toml', 'app.yaml', 'render.yaml', 'netlify.toml', 'railway.json', 'railway.toml']
/** Deploy config for a long-running / scheduled process (worker unless it also exposes HTTP). */
const PROCESS_DEPLOY_FILES: readonly string[] = ['Dockerfile', 'Procfile', 'serverless.yml', 'serverless.yaml', 'docker-compose.yml', 'docker-compose.yaml', 'compose.yaml']
const PY_IMPORT_FRAMEWORKS: ReadonlyArray<readonly [string, WorkspaceFramework]> = [
  ['fastapi', 'python-fastapi'], ['starlette', 'python-fastapi'], ['flask', 'python-flask'], ['django', 'python-django'],
]
const GO_HTTP_SERVE_CALLS: readonly string[] = ['ListenAndServe', 'HandleFunc(', 'http.Handle(', 'http.NewServeMux(']
/** Library security-symbol probe ceilings (per unit / per detection) so 200-package monorepos stay bounded. */
const SYMBOL_SCAN_FILES_PER_UNIT = 80, SYMBOL_SCAN_FILES_PER_DETECTION = 1_600
const SYMBOL_SOURCE_EXT: readonly string[] = [...SIGNAL_SOURCE_EXT, '.tsx', '.jsx', '.rb', '.java', '.kt', '.prisma']
/** Plain substring markers per security symbol family (bounded scan of library units only). */
const SECURITY_SYMBOL_MARKERS: ReadonlyArray<readonly [WorkspaceSecuritySymbol, readonly string[]]> = [
  ['trpc', ['initTRPC', '@trpc/server', 'createTRPCRouter', '.procedure', 'publicProcedure', 'protectedProcedure']],
  ['graphql_resolver', ['@Resolver(', '@Query(', '@Mutation(', 'makeExecutableSchema', 'type Query', 'graphene.ObjectType', 'strawberry.type']],
  ['router', ['Router(', 'APIRouter(', 'Blueprint(', 'urlpatterns', '@Controller(', '@RestController', 'Rails.application.routes', 'mux.NewRouter', 'gin.New', 'gin.Default']],
  ['auth', ['getServerSession', 'jwt.verify', 'jwtVerify', 'passport', '@UseGuards(', 'CanActivate', 'requireAuth', 'login_required', 'authenticate(', 'before_action :authenticate', '@PreAuthorize', 'next-auth', 'authOptions']],
  ['orm_repository', ['@prisma/client', 'PrismaClient', 'prisma.', '@Entity(', 'Repository<', 'drizzle-orm', 'models.Model', 'declarative_base', 'DeclarativeBase', 'gorm.', 'JpaRepository', 'ApplicationRecord', 'ActiveRecord::Base', '@relation(', 'datasource db']],
]

const posixJoin = (a: string, b: string): string => (a ? (b ? `${a}/${b}` : a) : b)
const lowerCmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)

const readText = (path: string, maxBytes = MAX_CONFIG_BYTES): string | undefined => readBoundedText(path, maxBytes)

function readJson(path: string): Record<string, unknown> | undefined {
  const text = readText(path)
  if (text === undefined) return undefined
  try {
    const v: unknown = JSON.parse(stripJsonComments(text))
    return v && typeof v === 'object' && !Array.isArray(v) ? v as Record<string, unknown> : undefined
  } catch { return undefined }
}

/** Strip `//` and `/* *\/` comments + trailing commas outside string literals (JSONC -> JSON). */
function stripJsonComments(text: string): string {
  let out = '', inStr = false
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i]!, next = text[i + 1]
    if (inStr) {
      out += ch
      if (ch === '\\') { out += next ?? ''; i += 1 } else if (ch === '"') inStr = false
      continue
    }
    if (ch === '"') { inStr = true; out += ch; continue }
    if (ch === '/' && next === '/') { while (i < text.length && text[i] !== '\n') i += 1; out += '\n'; continue }
    if (ch === '/' && next === '*') { i += 2; while (i < text.length && !(text[i] === '*' && text[i + 1] === '/')) i += 1; i += 1; continue }
    if (ch === ',') {
      let j = i + 1
      while (j < text.length && (text[j] === ' ' || text[j] === '\n' || text[j] === '\r' || text[j] === '\t')) j += 1
      if (text[j] === '}' || text[j] === ']') continue
    }
    out += ch
  }
  return out
}

const asStringArray = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : [])

function childDirs(dir: string): string[] {
  let names: string[]
  try { names = readdirSync(dir).sort(lowerCmp) } catch { return [] }
  return names.filter(name => {
    if (name.startsWith('.') || WALK_SKIP.has(name)) return false
    const st = lstatSync(join(dir, name), { throwIfNoEntry: false })
    return !!st && st.isDirectory() && !st.isSymbolicLink()
  })
}

const hasUnitMarker = (dir: string): boolean => UNIT_MARKERS.some(m => existsSync(join(dir, m)))

/** Workspace globs declared by the repo, plus the tool that declared them. */
function declaredWorkspaceGlobs(root: string): { tool: WorkspaceTool; globs: string[] } {
  const globs: string[] = []
  let tool: WorkspaceTool = 'none'
  const pnpm = readText(join(root, 'pnpm-workspace.yaml')) ?? readText(join(root, 'pnpm-workspace.yml'))
  if (pnpm !== undefined) {
    tool = 'pnpm'
    let inPackages = false
    for (const raw of pnpm.split('\n')) {
      const line = raw.replace(/#.*$/, '').trimEnd()
      if (!line.trim()) continue
      if (!raw.startsWith(' ') && !raw.startsWith('-')) { inPackages = line.trim().startsWith('packages:'); continue }
      const t = line.trim()
      if (inPackages && t.startsWith('-')) globs.push(unquote(t.slice(1).trim()))
    }
  }
  const pkg = readJson(join(root, 'package.json'))
  const ws = pkg?.['workspaces']
  const pkgGlobs = Array.isArray(ws) ? asStringArray(ws) : ws && typeof ws === 'object' ? asStringArray((ws as Record<string, unknown>)['packages']) : []
  if (pkgGlobs.length > 0) { globs.push(...pkgGlobs); if (tool === 'none') tool = 'npm_workspaces' }
  const lerna = readJson(join(root, 'lerna.json'))
  const lernaGlobs = asStringArray(lerna?.['packages'])
  if (lernaGlobs.length > 0) { globs.push(...lernaGlobs); if (tool === 'none') tool = 'lerna' }
  if (tool === 'none' && existsSync(join(root, 'turbo.json'))) tool = 'turbo'
  if (tool === 'none' && existsSync(join(root, 'nx.json'))) tool = 'nx'
  return { tool, globs: [...new Set(globs.filter(Boolean))] }
}

function unquote(s: string): string {
  const t = s.trim()
  return (t.startsWith('"') && t.endsWith('"')) || (t.startsWith("'") && t.endsWith("'")) ? t.slice(1, -1) : t
}

/** Expand one workspace glob (`apps/*`, `packages/**`, `services/api`) to repo-relative unit dirs. */
function expandGlob(root: string, glob: string, out: Set<string>, limit: number): void {
  const segs = glob.replace(/^\.\//, '').split('/').filter(s => s && s !== '.')
  const visit = (rel: string, i: number, depth: number): void => {
    if (out.size >= limit || depth > MAX_GLOB_DEPTH + segs.length) return
    if (i >= segs.length) { if (rel && hasUnitMarker(join(root, rel))) out.add(rel); return }
    const seg = segs[i]!
    if (seg === '**') {
      visit(rel, i + 1, depth)
      if (depth < MAX_GLOB_DEPTH) for (const c of childDirs(join(root, rel))) visit(posixJoin(rel, c), i, depth + 1)
      return
    }
    if (seg.includes('*')) {
      const star = seg.indexOf('*'), pre = seg.slice(0, star), post = seg.slice(seg.lastIndexOf('*') + 1)
      for (const c of childDirs(join(root, rel))) if (c.startsWith(pre) && c.endsWith(post) && c.length >= pre.length + post.length) visit(posixJoin(rel, c), i + 1, depth + 1)
      return
    }
    const next = posixJoin(rel, seg)
    const st = lstatSync(join(root, next), { throwIfNoEntry: false })
    if (st && st.isDirectory() && !st.isSymbolicLink()) visit(next, i + 1, depth + 1)
  }
  visit('', 0, 0)
}

function unitDirs(root: string, declared: string[]): { dirs: string[]; truncated: boolean; conventional: boolean } {
  const found = new Set<string>()
  const positive = declared.filter(g => !g.startsWith('!')), negative = declared.filter(g => g.startsWith('!')).map(g => g.slice(1))
  for (const g of positive) expandGlob(root, g, found, MAX_WORKSPACE_UNITS + 1)
  let conventional = false
  if (positive.length === 0) {
    for (const d of CONVENTIONAL_DIRS) {
      const abs = join(root, d)
      if (!existsSync(abs)) continue
      for (const c of childDirs(abs)) if (hasUnitMarker(join(abs, c)) && found.size <= MAX_WORKSPACE_UNITS) { found.add(`${d}/${c}`); conventional = true }
    }
  }
  if (negative.length > 0) {
    const excluded = new Set<string>()
    for (const g of negative) expandGlob(root, g, excluded, MAX_WORKSPACE_UNITS * 4)
    for (const e of excluded) found.delete(e)
  }
  const dirs = [...found].sort(lowerCmp)
  return { dirs: dirs.slice(0, MAX_WORKSPACE_UNITS), truncated: dirs.length > MAX_WORKSPACE_UNITS, conventional }
}

function depNames(pkg: Record<string, unknown> | undefined): Set<string> {
  const out = new Set<string>()
  for (const field of ['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies']) {
    const v = pkg?.[field]
    if (v && typeof v === 'object') for (const k of Object.keys(v)) out.add(k)
  }
  return out
}

function frameworksFromDeps(deps: Set<string>, absRoot: string, out: Set<WorkspaceFramework>): void {
  for (const [dep, fw] of DEP_FRAMEWORKS) if (deps.has(dep)) out.add(fw)
  for (const d of deps) if (d.startsWith('@payloadcms/')) out.add('payload-cms')
  if (deps.has('next')) {
    const appDir = existsSync(join(absRoot, 'app')) || existsSync(join(absRoot, 'src', 'app'))
    const pagesDir = existsSync(join(absRoot, 'pages')) || existsSync(join(absRoot, 'src', 'pages'))
    if (appDir || !pagesDir) out.add('nextjs-app')
    if (pagesDir) out.add('nextjs-pages')
  }
  const hasFullstack = [...out].some(f => FULLSTACK.has(f))
  const hasEntryHtml = existsSync(join(absRoot, 'index.html')) || existsSync(join(absRoot, 'public', 'index.html'))
  if (!hasFullstack && !deps.has('next') && SPA_DEPS.some(d => deps.has(d)) && hasEntryHtml && ![...out].some(f => API.has(f))) out.add('vite-spa')
}

function detectFrameworks(absRoot: string, pkg: Record<string, unknown> | undefined): WorkspaceFramework[] {
  const out = new Set<WorkspaceFramework>()
  frameworksFromDeps(depNames(pkg), absRoot, out)
  if (['wrangler.toml', 'wrangler.json', 'wrangler.jsonc'].some(f => existsSync(join(absRoot, f)))) out.add('cloudflare-worker')
  if (existsSync(join(absRoot, 'prisma', 'schema.prisma')) || existsSync(join(absRoot, 'schema.prisma'))) out.add('prisma')
  if (['payload.config.ts', 'payload.config.js', 'src/payload.config.ts'].some(f => existsSync(join(absRoot, f)))) out.add('payload-cms')
  const pyText = ['requirements.txt', 'pyproject.toml', 'Pipfile', 'setup.py'].map(f => readText(join(absRoot, f)) ?? '').join('\n').toLowerCase()
  for (const [tok, fw] of PY_FRAMEWORKS) if (pyText.includes(tok)) out.add(fw)
  const goMod = readText(join(absRoot, 'go.mod'))
  if (goMod !== undefined) {
    let matched = false
    for (const [tok, fw] of GO_FRAMEWORKS) if (goMod.includes(tok)) { out.add(fw); matched = true }
    if (!matched) out.add('go-net-http')
  }
  return [...out].sort(lowerCmp)
}

function classifySurface(frameworks: readonly WorkspaceFramework[], pkg: Record<string, unknown> | undefined, relRoot: string): WorkspaceSurfaceKind {
  const fw = new Set(frameworks)
  if (fw.has('electron')) return 'desktop_or_cli'
  if ([...fw].some(f => FULLSTACK.has(f))) return 'web_fullstack'
  if ([...fw].some(f => API.has(f))) return 'web_api'
  if (fw.has('cloudflare-worker') || fw.has('queue-worker')) return 'worker_service'
  if (fw.has('node-cli') || (pkg && pkg['bin'] !== undefined)) return 'desktop_or_cli'
  const top = relRoot.split('/')[0] ?? ''
  if (top === 'workers' || top === 'functions') return 'worker_service'
  return 'library'
}

/** Framework tags implied by one source file's import specifiers / server bootstrap calls (no eval, no regex). */
function sourceFileFrameworks(name: string, text: string, out: Set<WorkspaceFramework>): void {
  const isPy = name.endsWith('.py'), isGo = name.endsWith('.go')
  let goNetHttp = false, goServes = false
  for (const raw of text.split('\n')) {
    const line = raw.trim()
    if (isPy) {
      if (!line.startsWith('from ') && !line.startsWith('import ')) continue
      const mod = (line.split(/\s+/)[1] ?? '').split('.')[0]!.split(',')[0]!.toLowerCase()
      for (const [tok, fw] of PY_IMPORT_FRAMEWORKS) if (mod === tok) out.add(fw)
      continue
    }
    if (isGo) {
      for (const v of quotedValues(line)) {
        if (v === 'net/http') goNetHttp = true
        for (const [tok, fw] of GO_FRAMEWORKS) if (v === tok || v.startsWith(`${tok}/`)) out.add(fw)
      }
      if (GO_HTTP_SERVE_CALLS.some(c => line.includes(c))) goServes = true
      continue
    }
    if (!line.includes('import') && !line.includes('require(') && !line.includes(' from ')) continue
    for (const v of quotedValues(line)) for (const [dep, fw] of DEP_FRAMEWORKS) if (v === dep && (API.has(fw) || fw === 'queue-worker')) out.add(fw)
  }
  if (isGo && goNetHttp && goServes) out.add('go-net-http')
}

/**
 * Server signals for a unit whose manifests declare no framework (e.g. a service repo with no root manifest, nested
 * requirements, or a non-standard layout): server framework imports in a bounded shallow source walk, plus deploy
 * config that exposes a listener (`http`) or runs a long-lived process (`process`).
 */
/** Bounded, symlink-free shallow source walk (stops when `onFile` returns `false` or the file ceiling is hit). */
function walkSignalSources(absRoot: string, skipAbs: ReadonlySet<string>, exts: readonly string[], onFile: (lowerName: string, text: string) => boolean | void, maxDepth = MAX_SIGNAL_DEPTH, maxFiles = MAX_SIGNAL_FILES): number {
  let filesRead = 0, stop = false
  const visit = (dir: string, depth: number): void => {
    let names: string[]
    try { names = readdirSync(dir).sort(lowerCmp) } catch { return }
    for (const name of names) {
      if (stop || filesRead >= maxFiles) return
      if (name.startsWith('.')) continue
      const abs = join(dir, name), st = lstatSync(abs, { throwIfNoEntry: false })
      if (!st || st.isSymbolicLink()) continue
      if (st.isDirectory()) { if (depth < maxDepth && !SIGNAL_SKIP_DIRS.has(name) && !skipAbs.has(abs)) visit(abs, depth + 1); continue }
      const lower = name.toLowerCase()
      if (!st.isFile() || !exts.some(e => lower.endsWith(e)) || lower.endsWith('.d.ts') || lower.includes('.test.') || lower.includes('.spec.')) continue
      const text = readText(abs, MAX_SIGNAL_FILE_BYTES)
      filesRead += 1
      if (text !== undefined && onFile(lower, text) === false) stop = true
    }
  }
  visit(absRoot, 0)
  return filesRead
}

function serverSignals(absRoot: string, skipAbs: ReadonlySet<string>): { frameworks: WorkspaceFramework[]; deploy: 'http' | 'process' | null } {
  const found = new Set<WorkspaceFramework>()
  walkSignalSources(absRoot, skipAbs, SIGNAL_SOURCE_EXT, (lower, text) => { sourceFileFrameworks(lower, text, found) })
  const docker = readText(join(absRoot, 'Dockerfile'))
  const exposes = docker !== undefined && docker.split('\n').some(l => (l.trim().split(/\s+/)[0] ?? '').toUpperCase() === 'EXPOSE')
  const procfileWeb = (readText(join(absRoot, 'Procfile')) ?? '').split('\n').some(l => l.trim().startsWith('web:'))
  const deploy = exposes || procfileWeb || HTTP_DEPLOY_FILES.some(f => existsSync(join(absRoot, f))) ? 'http'
    : PROCESS_DEPLOY_FILES.some(f => existsSync(join(absRoot, f))) ? 'process' : null
  return { frameworks: [...found].sort(lowerCmp), deploy }
}

// ---- origin hints -------------------------------------------------------------------------------------------

function originOf(raw: string): string | undefined {
  try {
    const u = new URL(raw.trim())
    if ((u.protocol !== 'https:' && u.protocol !== 'http:') || u.username || u.password) return undefined
    if (LOCAL_HOSTS.has(u.hostname.toLowerCase()) || !u.hostname.includes('.')) return undefined
    return u.origin.toLowerCase()
  } catch { return undefined }
}

/** Bare hostname from a route pattern / domain value (`api.example.test/*`, `*.example.test`, `example.test`). */
function hostnameOf(raw: string): string | undefined {
  let s = raw.trim().toLowerCase()
  if (s.startsWith('http://') || s.startsWith('https://')) { const o = originOf(s); return o ? new URL(o).hostname : undefined }
  while (s.startsWith('*.') || s.startsWith('*')) s = s.slice(s.startsWith('*.') ? 2 : 1)
  const slash = s.indexOf('/'); if (slash >= 0) s = s.slice(0, slash)
  const colon = s.indexOf(':'); if (colon >= 0) s = s.slice(0, colon)
  if (!s.includes('.') || LOCAL_HOSTS.has(s)) return undefined
  for (const ch of s) if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch === '.' || ch === '-')) return undefined
  return s
}

/** Every double/single-quoted literal on one TOML / Dockerfile line. */
function quotedValues(line: string): string[] {
  const out: string[] = []
  for (let i = 0; i < line.length; i += 1) {
    const q = line[i]
    if (q !== '"' && q !== "'") continue
    const end = line.indexOf(q, i + 1)
    if (end < 0) break
    out.push(line.slice(i + 1, end)); i = end
  }
  return out
}

function tomlKey(line: string): string {
  const eq = line.indexOf('=')
  return eq > 0 ? line.slice(0, eq).trim().toLowerCase() : ''
}

function wranglerTomlHints(text: string, push: (h: Omit<WorkspaceOriginHint, 'source'>) => void): void {
  let inRouteArray = false
  for (const raw of text.split('\n')) {
    const line = raw.replace(/#.*$/, '').trim()
    if (!line) continue
    const key = tomlKey(line)
    if (inRouteArray || key === 'route' || key === 'routes' || key === 'pattern' || key === 'zone_name') {
      for (const v of quotedValues(line)) { const h = hostnameOf(v); if (h) push({ kind: 'hostname', value: h }) }
      if (key === 'routes' && line.includes('[') && !line.includes(']')) inRouteArray = true
      else if (inRouteArray && line.includes(']')) inRouteArray = false
    }
  }
}

function wranglerJsonHints(obj: Record<string, unknown>, push: (h: Omit<WorkspaceOriginHint, 'source'>) => void): void {
  const routes: unknown[] = [obj['route'], ...(Array.isArray(obj['routes']) ? obj['routes'] : [])]
  for (const r of routes) {
    const vals = typeof r === 'string' ? [r] : r && typeof r === 'object'
      ? ['pattern', 'zone_name'].map(k => (r as Record<string, unknown>)[k]).filter((x): x is string => typeof x === 'string') : []
    for (const v of vals) { const h = hostnameOf(v); if (h) push({ kind: 'hostname', value: h }) }
  }
}

function vercelHints(obj: Record<string, unknown>, push: (h: Omit<WorkspaceOriginHint, 'source'>) => void): void {
  for (const a of asStringArray(obj['alias'])) { const h = hostnameOf(a); if (h) push({ kind: 'hostname', value: h }) }
  for (const field of ['rewrites', 'redirects']) {
    const list = obj[field]
    if (!Array.isArray(list)) continue
    for (const r of list) {
      const dest = r && typeof r === 'object' ? (r as Record<string, unknown>)['destination'] : undefined
      if (typeof dest === 'string') { const o = originOf(dest); if (o) push({ kind: 'origin', value: o }) }
    }
  }
}

/** `basePath` / `assetPrefix` string-literal properties of a `next.config.*` object literal (TS AST, no eval). */
function nextConfigHints(text: string, file: string, push: (h: Omit<WorkspaceOriginHint, 'source'>) => void): void {
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, false, file.endsWith('x') ? ts.ScriptKind.TSX : ts.ScriptKind.TS)
  const visit = (node: ts.Node): void => {
    if (ts.isPropertyAssignment(node) && (ts.isIdentifier(node.name) || ts.isStringLiteral(node.name))) {
      const name = node.name.text, init = node.initializer
      if (ts.isStringLiteral(init) || ts.isNoSubstitutionTemplateLiteral(init)) {
        if (name === 'basePath' && init.text.startsWith('/') && init.text.length > 1) push({ kind: 'base_path', value: init.text })
        if (name === 'assetPrefix') { const o = originOf(init.text); if (o) push({ kind: 'origin', value: o }) }
      }
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
}

function envExampleHints(text: string, push: (h: Omit<WorkspaceOriginHint, 'source'>) => void): void {
  for (const raw of text.split('\n')) {
    const line = raw.trim()
    if (!line || line.startsWith('#')) continue
    const eq = line.indexOf('=')
    if (eq <= 0) continue
    const key = line.slice(0, eq).replace(/^export\s+/, '').trim().toUpperCase()
    if (!ENV_ORIGIN_KEY_TOKENS.some(t => key.includes(t)) || ENV_SECRET_KEY_TOKENS.some(t => key.includes(t))) continue
    const value = unquote(line.slice(eq + 1).replace(/\s#.*$/, ''))
    const o = originOf(value)
    if (o) { push({ kind: 'origin', value: o }); continue }
    if (!value.includes('://') && !value.includes('@')) { const h = hostnameOf(value); if (h) push({ kind: 'hostname', value: h }) }
  }
}

function dockerfileHints(text: string, push: (h: Omit<WorkspaceOriginHint, 'source'>) => void): void {
  for (const raw of text.split('\n')) {
    const parts = raw.trim().split(/\s+/)
    if ((parts[0] ?? '').toUpperCase() !== 'EXPOSE') continue
    for (const p of parts.slice(1)) {
      const port = Number.parseInt(p.split('/')[0] ?? '', 10)
      if (Number.isInteger(port) && port > 0 && port < 65_536) push({ kind: 'port', value: `:${port}` })
    }
  }
}

function collectOriginHints(absRoot: string, pkg: Record<string, unknown> | undefined): WorkspaceOriginHint[] {
  const hints: WorkspaceOriginHint[] = []
  const seen = new Set<string>()
  const pusher = (source: string) => (h: Omit<WorkspaceOriginHint, 'source'>): void => {
    const key = `${h.kind}:${h.value}`
    if (seen.has(key) || hints.length >= MAX_ORIGIN_HINTS) return
    seen.add(key); hints.push({ ...h, source })
  }
  const vercel = readJson(join(absRoot, 'vercel.json'))
  if (vercel) vercelHints(vercel, pusher('vercel.json'))
  const wt = readText(join(absRoot, 'wrangler.toml'))
  if (wt !== undefined) wranglerTomlHints(wt, pusher('wrangler.toml'))
  for (const f of ['wrangler.json', 'wrangler.jsonc']) { const o = readJson(join(absRoot, f)); if (o) wranglerJsonHints(o, pusher(f)) }
  const fly = readText(join(absRoot, 'fly.toml'))
  if (fly !== undefined) {
    for (const raw of fly.split('\n')) {
      const line = raw.replace(/#.*$/, '').trim()
      if (tomlKey(line) === 'app') { const name = quotedValues(line)[0]; if (name && hostnameOf(`${name}.fly.dev`)) pusher('fly.toml')({ kind: 'hostname', value: `${name.toLowerCase()}.fly.dev` }) }
    }
  }
  for (const f of ['next.config.js', 'next.config.mjs', 'next.config.ts', 'next.config.cjs']) {
    const t = readText(join(absRoot, f))
    if (t !== undefined) nextConfigHints(t, f, pusher(f))
  }
  if (typeof pkg?.['homepage'] === 'string') { const o = originOf(pkg['homepage']); if (o) pusher('package.json')({ kind: 'origin', value: o }) }
  const docker = readText(join(absRoot, 'Dockerfile'))
  if (docker !== undefined) dockerfileHints(docker, pusher('Dockerfile'))
  for (const f of ENV_EXAMPLE_FILES) { const t = readText(join(absRoot, f)); if (t !== undefined) envExampleHints(t, pusher(f)) }
  return hints
}

function buildUnit(repoName: string, repoAbs: string, relRoot: string, monorepo: boolean, skipAbs: ReadonlySet<string> = new Set()): WorkspaceAppUnit {
  const absRoot = relRoot ? join(repoAbs, relRoot) : repoAbs
  const pkg = readJson(join(absRoot, 'package.json'))
  let frameworks = detectFrameworks(absRoot, pkg)
  let surfaceKind = classifySurface(frameworks, pkg, relRoot)
  if (surfaceKind === 'library' && !LIBRARY_DIRS.has(relRoot.split('/')[0] ?? '')) {
    // Never classify a deployable service as a library just because its manifest sits elsewhere / declares nothing.
    const signals = serverSignals(absRoot, skipAbs)
    if (signals.frameworks.length > 0) { frameworks = [...new Set([...frameworks, ...signals.frameworks])].sort(lowerCmp); surfaceKind = classifySurface(frameworks, pkg, relRoot) }
    if (surfaceKind === 'library' && signals.deploy) surfaceKind = signals.deploy === 'http' ? 'web_api' : 'worker_service'
  }
  const serves = frameworks.some(f => API.has(f) || f === 'cloudflare-worker' || (FULLSTACK.has(f) && f !== 'vite-spa'))
  if (surfaceKind !== 'library' && LIBRARY_DIRS.has(relRoot.split('/')[0] ?? '') && !serves) surfaceKind = 'library'
  const originHints = collectOriginHints(absRoot, pkg)
  const appName = relRoot ? relRoot.split('/').slice(1).join('/') || relRoot : ''
  return {
    appId: monorepo && appName ? `${repoName}/${appName}` : repoName, repoName, relRoot, absRoot, surfaceKind,
    inferredOrigins: [...new Set(originHints.map(h => h.value))], originHints, frameworks,
    ...(typeof pkg?.['name'] === 'string' ? { packageName: pkg['name'] } : {}),
  }
}

/**
 * Security symbol families present in a shared package (bounded scan). A package carrying auth, routers, tRPC,
 * GraphQL resolvers, or ORM repositories is part of its consumers' attack surface and is never an inert library.
 */
function detectSecuritySymbols(absRoot: string, skipAbs: ReadonlySet<string>, maxFiles: number): { symbols: WorkspaceSecuritySymbol[]; filesRead: number } {
  const found = new Set<WorkspaceSecuritySymbol>()
  const filesRead = maxFiles <= 0 ? 0 : walkSignalSources(absRoot, skipAbs, SYMBOL_SOURCE_EXT, (_lower, text) => {
    for (const [sym, markers] of SECURITY_SYMBOL_MARKERS) if (!found.has(sym) && markers.some(m => text.includes(m))) found.add(sym)
    return found.size < SECURITY_SYMBOL_MARKERS.length
  }, MAX_SIGNAL_DEPTH + 2, maxFiles)
  return { symbols: SECURITY_SYMBOL_MARKERS.map(([sym]) => sym).filter(sym => found.has(sym)), filesRead }
}

/** Local path dependencies declared by Python (`path = "../x"`, `-e ../x`) and Go (`replace ... => ../x`) manifests. */
function pathDependencyDirs(absRoot: string): string[] {
  const out: string[] = []
  const add = (raw: string): void => { const v = unquote(raw.trim()); if (v.startsWith('.')) out.push(join(absRoot, v)) }
  for (const m of (readText(join(absRoot, 'pyproject.toml')) ?? '').matchAll(/\bpath\s*=\s*["']([^"'\n]{1,200})["']/g)) add(m[1]!)
  for (const line of (readText(join(absRoot, 'requirements.txt')) ?? '').split('\n')) {
    const t = line.trim()
    if (t.startsWith('-e ')) add(t.slice(3)); else if (t.startsWith('.')) add(t.split(/\s/)[0] ?? '')
  }
  for (const line of (readText(join(absRoot, 'go.mod')) ?? '').split('\n')) { const arrow = line.indexOf('=>'); if (arrow >= 0) add(line.slice(arrow + 2).trim().split(/\s+/)[0] ?? '') }
  return out
}

/** Attach intra-workspace dependency edges (`workspaceDeps`, as appIds) + library security symbols to every unit. */
function linkWorkspaceClosure(units: readonly WorkspaceAppUnit[]): WorkspaceAppUnit[] {
  const byName = new Map(units.filter(u => u.packageName).map(u => [u.packageName!, u.appId] as const))
  const byAbs = new Map(units.map(u => [u.absRoot, u.appId] as const))
  const nestedOf = (u: WorkspaceAppUnit): Set<string> => new Set(units.filter(o => o !== u && o.absRoot.startsWith(`${u.absRoot}/`)).map(o => o.absRoot))
  let symbolBudget = SYMBOL_SCAN_FILES_PER_DETECTION
  return units.map(u => {
    const deps = new Set<string>()
    for (const dep of depNames(readJson(join(u.absRoot, 'package.json')))) { const id = byName.get(dep); if (id && id !== u.appId) deps.add(id) }
    for (const dir of pathDependencyDirs(u.absRoot)) { const id = byAbs.get(dir.replace(/\/+$/, '')); if (id && id !== u.appId) deps.add(id) }
    let symbols: WorkspaceSecuritySymbol[] = []
    if (u.surfaceKind === 'library') {
      const probe = detectSecuritySymbols(u.absRoot, nestedOf(u), Math.min(SYMBOL_SCAN_FILES_PER_UNIT, symbolBudget))
      symbolBudget -= probe.filesRead; symbols = probe.symbols
    }
    return { ...u, ...(deps.size > 0 ? { workspaceDeps: [...deps].sort(lowerCmp) } : {}), ...(symbols.length > 0 ? { securitySymbols: symbols } : {}) }
  })
}

/**
 * Transitive workspace dependency closure (appIds) of `unit`, bounded by the unit count (cycle-safe).
 */
export function workspaceDependencyClosure(units: readonly WorkspaceAppUnit[], unit: WorkspaceAppUnit): string[] {
  const byId = new Map(units.map(u => [u.appId, u] as const)), seen = new Set<string>(), queue = [...(unit.workspaceDeps ?? [])]
  while (queue.length > 0 && seen.size < units.length) {
    const id = queue.shift()!
    if (seen.has(id) || id === unit.appId) continue
    seen.add(id)
    queue.push(...(byId.get(id)?.workspaceDeps ?? []))
  }
  return [...seen].sort(lowerCmp)
}

/** True when the repo root itself hosts application source (not only workspace manifests / tooling). */
function rootHasOwnApp(repoAbs: string, unitTops: ReadonlySet<string>): boolean {
  return ['src', 'app', 'pages', 'api', 'server', 'routes', 'collections'].some(d => !unitTops.has(d) && existsSync(join(repoAbs, d)))
}

/**
 * Split one repo into workspace app units. Single-app repos return exactly one unit rooted at the repo
 * (`appId === repoName`); monorepos return one unit per workspace member (plus the root when it carries
 * its own application source). Web/API/worker units sort before desktop/CLI and libraries.
 */
export function detectWorkspaceApps(repoDir: string, repoName?: string): WorkspaceDetection {
  let repoAbs: string
  try { repoAbs = realpathSync(repoDir) } catch { repoAbs = repoDir }
  const name = (repoName ?? basename(repoAbs)) || 'repo'
  const { tool, globs } = declaredWorkspaceGlobs(repoAbs)
  const { dirs, truncated, conventional } = unitDirs(repoAbs, globs)
  const effectiveTool: WorkspaceTool = tool === 'none' && conventional ? 'conventional' : tool
  if (dirs.length === 0) {
    return { repoName: name, absRoot: repoAbs, isMonorepo: false, tool: effectiveTool, workspaceGlobs: globs, apps: [buildUnit(name, repoAbs, '', false)], truncated }
  }
  const built = dirs.map(rel => buildUnit(name, repoAbs, rel, true))
  const idCounts = new Map<string, number>()
  for (const u of built) idCounts.set(u.appId, (idCounts.get(u.appId) ?? 0) + 1)
  const named = built.map(u => (idCounts.get(u.appId)! > 1 ? { ...u, appId: `${name}/${u.relRoot}` } : u))
  if (rootHasOwnApp(repoAbs, new Set(dirs.map(d => d.split('/')[0]!)))) named.unshift({ ...buildUnit(name, repoAbs, '', false, new Set(built.map(u => u.absRoot))), appId: `${name}/(root)` })
  const units = linkWorkspaceClosure(named)
  const rank: Record<WorkspaceSurfaceKind, number> = { web_api: 0, web_fullstack: 0, worker_service: 1, desktop_or_cli: 2, library: 3 }
  units.sort((a, b) => rank[a.surfaceKind] - rank[b.surfaceKind] || lowerCmp(a.relRoot, b.relRoot))
  return { repoName: name, absRoot: repoAbs, isMonorepo: true, tool: effectiveTool, workspaceGlobs: globs, apps: units, truncated }
}
