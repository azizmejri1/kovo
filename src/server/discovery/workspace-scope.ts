/**
 * Deployed-app workspace scope (C21 W0a): a single live origin serves ONE deployed monorepo app plus the workspace
 * packages it imports, never every sibling `apps/*` unit. Web units are scored by generic deploy evidence (unit deploy
 * config, repo-root Docker / compose / platform config naming the unit, origin hints, live route overlap, live framework
 * markers); the deployed unit(s) + transitive `workspaceDeps` closure become `allowedRelRoots`. Fails open (`null`)
 * whenever evidence does not discriminate (single-app repos / clean twins keep full parity). No network, no app names.
 */
import { existsSync, readdirSync, type Dirent } from 'node:fs'
import { join } from 'node:path'
import * as workspaceApps from '../engine/workspace-apps.ts'
import { readBoundedText } from './bounded-read.ts'

type Unit = workspaceApps.WorkspaceAppUnit
export interface WorkspaceScopeInput {
  readonly repoDir: string
  readonly allowedOrigins: readonly string[]
  /** Live (or previously discovered) route paths for the target origin. */
  readonly liveRoutes?: ReadonlyArray<string | { readonly pathTemplate: string }>
  /** Runtime-observed Next.js server action ids (presence is a Next.js app-router signal). */
  readonly runtimeServerActions?: readonly unknown[]
  /** Live tech fingerprint tags (`nextjs`, `remix`, `express`, ...). */
  readonly frameworkHints?: readonly string[]
}

/** `scoped`, or why the resolver failed open. */
export type WorkspaceScopeReason =
  | 'scoped'
  | 'multi_origin'
  | 'not_monorepo'
  | 'detection_truncated'
  | 'single_web_unit'
  | 'no_discriminating_signal'
  | 'root_app_deployed'
  | 'ambiguous_server_frontend'
export interface DeployedWorkspaceApp {
  readonly appId: string
  readonly relRoot: string
  readonly score: number
  readonly signals: readonly string[]
}
export interface WorkspaceScopeCounts {
  readonly deployedApps: number
  readonly quarantinedApps: number
  readonly allowedRelRoots: number
}
export interface DeployedWorkspaceScope {
  /** Repo-relative posix roots in scope, or `null` (fail open: every path stays in scope). */
  readonly allowedRelRoots: readonly string[] | null
  readonly deployed: readonly DeployedWorkspaceApp[]
  readonly counts: WorkspaceScopeCounts
  readonly reason: WorkspaceScopeReason
}

const words = (list: string): string[] => list.split(/\s+/).filter(Boolean)
const WEB_KINDS: ReadonlySet<string> = new Set(['web_api', 'web_fullstack'])
const UNIT_DEPLOY_FILES = words(`Dockerfile fly.toml vercel.json wrangler.toml wrangler.json
  wrangler.jsonc render.yaml railway.json railway.toml Procfile app.yaml netlify.toml`)
const ROOT_DEPLOY_FILES = [
  ...UNIT_DEPLOY_FILES,
  ...words('docker-compose.yml docker-compose.yaml compose.yml compose.yaml'),
]
const ROUTE_DIRS = words('app src/app pages src/pages app/routes src/routes routes src/api api')
/** Generic path segments that never discriminate one app from another. */
const GENERIC_SEGMENTS = new Set(['', ...words('api v1 v2 v3 trpc graphql _next index route page')])
/** Framework runtime markers in live paths (`marker=family+family`) -> unit framework families. */
const RUNTIME_MARKERS = words(`/_next/=nextjs-app+nextjs-pages __NEXT_DATA__=nextjs-pages+nextjs-app
  self.__next_f=nextjs-app /api/trpc=trpc /graphql=graphql __remixContext=remix __remixManifest=remix
  /__manifest=remix __reactRouterContext=remix /_nuxt/=nuxt __NUXT__=nuxt __sveltekit=sveltekit
  /_app/immutable/=sveltekit astro-island=astro /_astro/=astro`).map(entry => {
  const [marker, families] = entry.split('=') as [string, string]
  return { marker, families: families.split('+') }
})
/** Server-runtime frameworks: a unit carrying one is a backend server (never quarantined on frontend-only evidence). */
const SERVER_RUNTIMES: ReadonlySet<string> = new Set(
  words(`express hono fastify koa nestjs strapi python-fastapi python-flask python-django
    go-net-http go-gin go-chi go-echo go-fiber`),
)
/** API protocol frameworks that only mark a server when paired with an ORM (a bare `graphql` dep may be a client). */
const API_PROTOCOLS = words('graphql trpc')
const ORMS = words('prisma drizzle')
/** Live path markers of a backend API surface (GraphQL / metadata / REST endpoints). */
const LIVE_API_MARKERS = words('/graphql /metadata /api/ /rest/ /trpc/')
/** Signals that tie a unit to the deployed origin by deploy configuration (vs. weak route / framework overlap). */
const DEPLOY_EVIDENCE = words('origin-hint: deploy-config: root-deploy-ref:')
const REPO_MARKERS = words('.git package.json pnpm-workspace.yaml go.mod pyproject.toml Cargo.toml')
const MIN_DEPLOY_SCORE = 2
// Physical readdir/stat ceiling per unit for the route-token walk (hostile/vendored trees); tokens only score a unit,
// so exhausting it never drops a unit from scope.
// kovo-cap: physical:WORKSPACE_SCOPE_READDIR_GUARD
const MAX_ROUTE_DIR_ENTRIES = 2_000
/** `app/<group>/<segment>`: deeper levels are params / leaf files that never discriminate one unit from another. */
const MAX_ROUTE_TOKEN_DEPTH = 2
// kovo-cap: physical:WORKSPACE_SCOPE_DEPLOY_CONFIG_READ_GUARD
const MAX_DEPLOY_CONFIG_BYTES = 256 * 1024

const posixJoin = (a: string, b: string): string => (a ? (b ? `${a}/${b}` : a) : b)
const isWordChar = (c: string | undefined): boolean => c !== undefined && /[\w-]/.test(c)
const parseUrl = (raw: string): URL | null => (URL.canParse(raw) ? new URL(raw) : null)

/** Sorted directory entries; an unreadable directory has none (absence, not an error). */
function listDir(abs: string): Dirent[] {
  if (!existsSync(abs)) return []
  try {
    return readdirSync(abs, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1))
  } catch {
    return []
  }
}
function singleOrigin(origins: readonly string[]): URL | null {
  const parsed = new Map<string, URL>()
  for (const u of origins.map(o => parseUrl(o.trim()))) {
    if (u && (u.protocol === 'http:' || u.protocol === 'https:'))
      parsed.set(u.origin.toLowerCase(), u)
  }
  return parsed.size === 1 ? [...parsed.values()][0]! : null
}
/** True when `text` names `token` as a whole path / package token (never a prefix of a longer name). */
function mentionsToken(text: string, token: string): boolean {
  if (token.length < 3) return false
  for (let i = text.indexOf(token); i >= 0; i = text.indexOf(token, i + 1)) {
    if (!isWordChar(text[i - 1]) && !isWordChar(text[i + token.length])) return true
  }
  return false
}

/** Route-bearing directory / file stems of one unit (`users.$id.tsx` -> `users`), bounded. */
function unitRouteTokens(absRoot: string): Set<string> {
  const tokens = new Set<string>()
  let budget = MAX_ROUTE_DIR_ENTRIES
  const visit = (dir: string, depth: number): void => {
    for (const entry of listDir(dir)) {
      // kovo-cap: physical:WORKSPACE_SCOPE_READDIR_GUARD
      if (--budget < 0) return
      if (entry.name.startsWith('.') || entry.name === 'node_modules') continue
      const stem = entry.name
        .split('.')[0]!
        .replace(/^[[$_@(]+|[\])]+$/g, '')
        .toLowerCase()
      if (!GENERIC_SEGMENTS.has(stem)) tokens.add(stem)
      if (depth < MAX_ROUTE_TOKEN_DEPTH && entry.isDirectory())
        visit(join(dir, entry.name), depth + 1)
    }
  }
  for (const rel of ROUTE_DIRS) visit(join(absRoot, rel), 0)
  return tokens
}

const isServerUnit = (unit: Unit): boolean =>
  unit.frameworks.some(f => SERVER_RUNTIMES.has(f)) ||
  (unit.frameworks.some(f => API_PROTOCOLS.includes(f)) &&
    unit.frameworks.some(f => ORMS.includes(f)))

interface ScoreCtx {
  readonly host: string
  /** Live probing observed a backend API surface (GraphQL / REST / tRPC endpoint or protocol marker). */
  readonly liveApi: boolean
  readonly port: string
  readonly rootDeployTexts: ReadonlyArray<{ readonly file: string; readonly text: string }>
  readonly liveSegments: ReadonlyArray<readonly string[]>
  readonly runtimeFamilies: ReadonlySet<string>
  readonly frameworkHints: readonly string[]
  readonly serverActions: boolean
}
function originHintSignal(unit: Unit, ctx: ScoreCtx): [number, string] | null {
  for (const h of unit.originHints) {
    const hintHost =
      h.kind === 'origin' ? parseUrl(h.value)?.hostname : h.kind === 'hostname' ? h.value : ''
    if (hintHost && hintHost.toLowerCase() === ctx.host) return [6, `origin-hint:${h.source}`]
    if (h.kind === 'port' && ctx.port && h.value.replace(/^:/, '') === ctx.port) {
      return [2, `port-hint:${h.source}`]
    }
  }
  return null
}

function scoreUnit(unit: Unit, units: readonly Unit[], ctx: ScoreCtx) {
  const signals: Array<[number, string]> = []
  const hint = originHintSignal(unit, ctx)
  if (hint) signals.push(hint)
  const ownDeploy = UNIT_DEPLOY_FILES.find(f => existsSync(join(unit.absRoot, f)))
  if (ownDeploy) signals.push([3, `deploy-config:${ownDeploy}`])
  const names = [unit.relRoot, unit.packageName ?? ''].filter(Boolean)
  const rootRef = ctx.rootDeployTexts.find(t => names.some(n => mentionsToken(t.text, n)))
  if (rootRef) signals.push([4, `root-deploy-ref:${rootRef.file}`])
  if (ctx.liveSegments.length > 0) {
    const tokens = unitRouteTokens(unit.absRoot)
    const overlap = ctx.liveSegments.filter(segs => segs.some(s => tokens.has(s))).length
    if (overlap > 0) signals.push([Math.min(6, overlap * 2), `route-overlap:${overlap}`])
  }
  const closure = new Set(workspaceApps.workspaceDependencyClosure(units, unit))
  const deps = units.filter(u => closure.has(u.appId))
  const families = [unit, ...deps].flatMap(u => [...u.frameworks, ...(u.securitySymbols ?? [])])
  const marked = [...new Set(families.filter(f => ctx.runtimeFamilies.has(f)))].sort()
  if (marked.length > 0) signals.push([3, `runtime-marker:${marked.join('+')}`])
  const fw = unit.frameworks
  const hinted = ctx.frameworkHints.filter(h => fw.some(f => f.startsWith(h) || h.startsWith(f)))
  if (hinted.length > 0) signals.push([1, `framework-hint:${hinted.length}`])
  if (ctx.serverActions && fw.includes('nextjs-app')) signals.push([2, 'server-actions'])
  const serverHinted = fw.filter(
    f => SERVER_RUNTIMES.has(f) && ctx.frameworkHints.some(h => f.startsWith(h)),
  )
  if (isServerUnit(unit) && (ctx.liveApi || serverHinted.length > 0)) {
    signals.push([4, `live-backend:${ctx.liveApi ? 'api' : serverHinted.join('+')}`])
  }
  const score = signals.reduce((sum, [n]) => sum + n, 0)
  return { appId: unit.appId, relRoot: unit.relRoot, score, signals: signals.map(([, s]) => s) }
}

function buildScoreCtx(input: WorkspaceScopeInput, origin: URL, repoAbs: string): ScoreCtx {
  const paths = (input.liveRoutes ?? []).map(r => (typeof r === 'string' ? r : r.pathTemplate))
  const segmentsOf = (p: string): string[] =>
    words(p.split('?')[0]!.toLowerCase().replaceAll('/', ' ')).filter(
      s => !GENERIC_SEGMENTS.has(s) && !/^[:{[]/.test(s),
    )
  const markers = RUNTIME_MARKERS.filter(m => paths.some(t => t.includes(m.marker)))
  const rootDeployTexts = ROOT_DEPLOY_FILES.flatMap(file => {
    const text = readBoundedText(join(repoAbs, file), MAX_DEPLOY_CONFIG_BYTES)
    return text === undefined ? [] : [{ file, text }]
  })
  const hints = (input.frameworkHints ?? []).map(h => h.toLowerCase().replace(/[^a-z0-9]/g, ''))
  const runtimeFamilies = new Set(markers.flatMap(m => m.families))
  const lowerPaths = paths.map(p => p.split('?')[0]!.toLowerCase())
  const liveApi =
    API_PROTOCOLS.some(f => runtimeFamilies.has(f)) ||
    lowerPaths.some(p => LIVE_API_MARKERS.some(m => p.includes(m) || `${p}/`.endsWith(m)))
  return {
    host: origin.hostname.toLowerCase(),
    liveApi,
    port: origin.port,
    rootDeployTexts,
    liveSegments: paths.map(segmentsOf).filter(segs => segs.length > 0),
    runtimeFamilies,
    frameworkHints: [...new Set(hints.filter(h => h.length >= 3))],
    serverActions: (input.runtimeServerActions?.length ?? 0) > 0,
  }
}

const countsOf = (deployedApps: number, quarantinedApps: number, allowedRelRoots: number) =>
  ({ deployedApps, quarantinedApps, allowedRelRoots }) satisfies WorkspaceScopeCounts
const openScope = (reason: WorkspaceScopeReason): DeployedWorkspaceScope => ({
  allowedRelRoots: null,
  deployed: [],
  counts: countsOf(0, 0, 0),
  reason,
})

/**
 * Resolve the deployed app unit(s) of one repo for a single-origin target. `allowedRelRoots` lists the deployed unit roots
 * plus their transitive workspace dependency closure; sibling app units are quarantined. Fails open (`null`) when the target
 * is multi-origin, the repo is not a monorepo, there is at most one web unit, or no unit is discriminated by deploy evidence.
 */
export function resolveDeployedWorkspaceScope(input: WorkspaceScopeInput): DeployedWorkspaceScope {
  const origin = singleOrigin(input.allowedOrigins)
  if (!origin) return openScope('multi_origin')
  const detection = workspaceApps.detectWorkspaceApps(input.repoDir)
  if (!detection.isMonorepo) return openScope('not_monorepo')
  if (detection.truncated) return openScope('detection_truncated')
  const units = detection.apps
  const candidates = units.filter(u => WEB_KINDS.has(u.surfaceKind))
  if (candidates.length < 2) return openScope('single_web_unit')
  const ctx = buildScoreCtx(input, origin, detection.absRoot)
  const scored = candidates.map(u => ({ unit: u, app: scoreUnit(u, units, ctx) }))
  const top = Math.max(...scored.map(s => s.app.score))
  const selected = scored.filter(s => s.app.score >= MIN_DEPLOY_SCORE && s.app.score * 2 >= top)
  const deployed = retainBackendServers(scored, selected)
  if (deployed === null) return openScope('ambiguous_server_frontend')
  if (deployed.length === 0 || deployed.length === candidates.length) {
    return openScope('no_discriminating_signal')
  }
  if (deployed.some(s => s.unit.relRoot === '')) return openScope('root_app_deployed')
  const inScope = new Set<string>(deployed.map(s => s.unit.appId))
  for (const s of deployed) {
    for (const id of workspaceApps.workspaceDependencyClosure(units, s.unit)) inScope.add(id)
  }
  const rootsOf = (keep: (u: Unit) => boolean): string[] =>
    [...new Set(units.filter(u => u.relRoot && keep(u)).map(u => u.relRoot))].sort()
  const allowedRelRoots = rootsOf(u => inScope.has(u.appId))
  const quarantined = rootsOf(u => !inScope.has(u.appId) && u.surfaceKind !== 'library')
  return {
    allowedRelRoots,
    deployed: deployed.map(s => s.app),
    counts: countsOf(deployed.length, quarantined.length, allowedRelRoots.length),
    reason: 'scoped',
  }
}

type ScoredUnit = { readonly unit: Unit; readonly app: DeployedWorkspaceApp }
const hasDeployEvidence = (s: ScoredUnit): boolean =>
  s.app.signals.some(sig => DEPLOY_EVIDENCE.some(p => sig.startsWith(p)))

/**
 * Never quarantine a backend server unit solely because a frontend / docs / marketing sibling out-scored it. When the
 * selected set holds no server: servers with live backend evidence are added next to the matched web unit(s); with no
 * live evidence, the server stays excluded only when exactly one unit carries deploy evidence and it is a selected
 * non-server unit. Anything else is ambiguous across a server + frontend monorepo and fails open (`null`).
 */
function retainBackendServers(
  scored: readonly ScoredUnit[],
  selected: readonly ScoredUnit[],
): ScoredUnit[] | null {
  const servers = scored.filter(s => isServerUnit(s.unit))
  if (selected.length === 0 || servers.length === 0 || selected.some(s => isServerUnit(s.unit))) {
    return [...selected]
  }
  const live = servers.filter(s => s.app.signals.some(sig => sig.startsWith('live-backend:')))
  if (live.length > 0) {
    const retained = live.map(s => ({
      ...s,
      app: { ...s.app, signals: [...s.app.signals, 'backend-retained'] },
    }))
    return [...selected, ...retained]
  }
  const withDeploy = scored.filter(hasDeployEvidence)
  const unambiguous = withDeploy.length === 1 && selected.includes(withDeploy[0]!)
  return unambiguous ? [...selected] : null
}

export interface WorkspaceRootScope {
  /** Roots relative to the walked root (`owner/repo/apps/web` under a repos dir), or `null` (fail open). */
  readonly allowedRelRoots: readonly string[] | null
  readonly counts: WorkspaceScopeCounts
  readonly reasons: readonly WorkspaceScopeReason[]
}
const hasRepoMarker = (abs: string): boolean => REPO_MARKERS.some(m => existsSync(join(abs, m)))

/** `<owner>/<repo>` mounts under a repos dir (empty when `root` is itself a repo). */
function mountedRepoDirs(root: string): string[] {
  if (hasRepoMarker(root)) return []
  const dirs = (abs: string): string[] =>
    listDir(abs)
      .filter(e => e.isDirectory() && !e.name.startsWith('.'))
      .map(e => e.name)
  return dirs(root).flatMap(owner =>
    dirs(join(root, owner))
      .filter(repo => hasRepoMarker(join(root, owner, repo)))
      .map(repo => `${owner}/${repo}`),
  )
}

/**
 * Workspace-root scope: resolves every `<owner>/<repo>` mount under a repos dir (or `root` itself when it is a repo) and
 * re-roots each repo's `allowedRelRoots` under its mount. A repo that fails open contributes its whole mount.
 */
export function resolveWorkspaceRootScope(
  input: Omit<WorkspaceScopeInput, 'repoDir'> & { readonly root: string },
): WorkspaceRootScope {
  const { root, ...rest } = input
  const mounts = mountedRepoDirs(root)
  const scopes = (mounts.length > 0 ? mounts : ['']).map(mount => ({
    mount,
    scope: resolveDeployedWorkspaceScope({ ...rest, repoDir: mount ? join(root, mount) : root }),
  }))
  const scoped = scopes.some(s => s.scope.allowedRelRoots !== null)
  const roots = scopes.flatMap(({ mount, scope }) =>
    scope.allowedRelRoots ? scope.allowedRelRoots.map(r => posixJoin(mount, r)) : [mount],
  )
  const allowedRelRoots = scoped ? [...new Set(roots)].sort() : null
  const sum = (key: 'deployedApps' | 'quarantinedApps'): number =>
    scopes.reduce((n, s) => n + s.scope.counts[key], 0)
  return {
    allowedRelRoots,
    counts: countsOf(sum('deployedApps'), sum('quarantinedApps'), allowedRelRoots?.length ?? 0),
    reasons: scopes.map(s => s.scope.reason),
  }
}
