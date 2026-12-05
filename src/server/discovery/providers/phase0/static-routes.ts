/**
 * Deterministic 11-framework static route & sink extraction over mounted `/repos` (or a prebuilt
 * static workspace snapshot). Facade-pinned helpers (sink/guard word lists, risk scoring, the
 * Server Action page-route index) are reached through the `phase0-recon.ts` host port.
 */
import { existsSync, realpathSync } from 'node:fs'
import { extname, relative, sep } from 'node:path'
import { normalizeRouteTemplate } from '../../../core/url/route-template.ts'
import {
  SNAPSHOT_STATIC_ROUTE_EXTS,
  type StaticWorkspaceSnapshot,
} from '../../../static-workspace-snapshot.ts'
import type { Phase0Host } from '../phase0-recon.ts'
import { phase0Host } from './host.ts'
import { extractDynamicPathParams } from './js-harvest.ts'
import { lineNumberAt, readRepoRegularFile, walkRepoFiles } from './repo-files.ts'
import { routeKey } from './route-ranking.ts'
import { extractServerActionDeclarations } from '../../route-ir/index.ts'
import type { StaticExtractedRoute, StaticServerActionHint } from './types.ts'

/** JS/TS sources the route-IR AST extractor parses for `'use server'` declarations. */
const JS_TS_EXTS: ReadonlySet<string> = new Set([
  '.ts',
  '.tsx',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.mts',
  '.cts',
])

/** Identifier, dotted and hyphenated tokens of one source file (plus extension-less stems and sub-identifiers). */
export function indexPageTokens(code: string): Set<string> {
  const tokens = new Set<string>()
  const len = code.length
  let i = 0
  while (i < len) {
    const c = code.charCodeAt(i)
    const isTok =
      (c >= 65 && c <= 90) ||
      (c >= 97 && c <= 122) ||
      (c >= 48 && c <= 57) ||
      c === 95 ||
      c === 45 ||
      c === 46
    if (!isTok) {
      i += 1
      continue
    }
    const start = i
    let hasPunct = false
    while (i < len) {
      const ch = code.charCodeAt(i)
      if (
        (ch >= 65 && ch <= 90) ||
        (ch >= 97 && ch <= 122) ||
        (ch >= 48 && ch <= 57) ||
        ch === 95
      ) {
        i += 1
      } else if (ch === 45 || ch === 46) {
        hasPunct = true
        i += 1
      } else {
        break
      }
    }
    const raw = code.slice(start, i)
    const trimmed = raw.replace(/^\.+|\.+$/g, '')
    if (!trimmed || trimmed.length > 128) continue
    tokens.add(trimmed)
    if (hasPunct) {
      const stem = trimmed.replace(/\.(?:ts|tsx|js|jsx|mjs|cjs)$/i, '')
      if (stem && stem !== trimmed) tokens.add(stem)
      // Also index identifier sub-tokens so `actions.createOrder` or `order-actions` matches both
      // identifier action names and hyphen/dot-delimited file stems.
      let subStart = -1
      for (let k = 0; k <= trimmed.length; k += 1) {
        const sc = k < trimmed.length ? trimmed.charCodeAt(k) : 0
        const isIdent =
          (sc >= 65 && sc <= 90) || (sc >= 97 && sc <= 122) || (sc >= 48 && sc <= 57) || sc === 95
        if (isIdent) {
          if (subStart === -1) subStart = k
        } else if (subStart !== -1) {
          const sub = trimmed.slice(subStart, k)
          if (sub.length >= 2) tokens.add(sub)
          subStart = -1
        }
      }
    }
  }
  return tokens
}

/** Per-source-file state shared by the framework-specific route matchers. */
interface StaticRouteFileContext {
  rel: string
  code: string
  repoName: string
  ext: string
  meta: ReturnType<Phase0Host['detectSinksAndGuards']>
  pushRoute: (r: StaticExtractedRoute) => void
  frameworks: Set<string>
  serverActions: StaticServerActionHint[]
  seenServerActions: Set<string>
  inferServerActionPageRoute: ReturnType<Phase0Host['buildServerActionPageRouteInferer']>
}

/** Source entries from the static snapshot, or a disk walk of `reposDir`; null when unreadable. */
function collectStaticSourceEntries(
  reposDir: string,
  staticSnapshot?: StaticWorkspaceSnapshot,
): Array<{ rel: string; code: string }> | null {
  const sourceEntries: Array<{ rel: string; code: string }> = []
  if (staticSnapshot) {
    for (const [rel, code] of staticSnapshot.sourceByPath.entries()) {
      const ext = extname(rel).toLowerCase()
      if (!SNAPSHOT_STATIC_ROUTE_EXTS.has(ext)) continue
      sourceEntries.push({ rel, code })
    }
  } else {
    if (!reposDir || !existsSync(reposDir)) return null
    const files = walkRepoFiles(reposDir)
    let rootReal: string
    try {
      rootReal = realpathSync(reposDir)
    } catch {
      return null
    }
    for (const fullPath of files) {
      const code = readRepoRegularFile(fullPath)
      if (code === null) continue
      sourceEntries.push({ rel: relative(rootReal, fullPath).split(sep).join('/'), code })
    }
  }
  return sourceEntries
}

/** Next.js App Router, Pages API Router and "use server" Server Action hints for one file. */
function extractNextjsFileRoutes(ctx: StaticRouteFileContext): void {
  const {
    rel,
    code,
    repoName,
    meta,
    pushRoute,
    frameworks,
    serverActions,
    seenServerActions,
    inferServerActionPageRoute,
  } = ctx
  const { scoreEndpointRisk } = phase0Host()
  // 1. Next.js App Router: .../app/<route>/route.{ts,tsx,js,jsx}
  const appRouteMatch = /(?:^|\/)app(\/[^?#]*)\/route\.(?:ts|tsx|js|jsx|mjs)$/i.exec(rel)
  if (appRouteMatch) {
    const rawRoute = appRouteMatch[1].replace(/\/\([^)]+\)/g, '') || '/'
    const pathTemplate = normalizeRouteTemplate(rawRoute)
    const methods = [
      ...code.matchAll(
        /export\s+(?:async\s+)?(?:function|const|let)\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b/g,
      ),
    ].map(m => m[1])
    for (const method of methods.length ? methods : ['GET']) {
      pushRoute({
        method,
        pathTemplate,
        framework: 'nextjs',
        ...meta,
        riskScore: scoreEndpointRisk(method, pathTemplate, meta.sinkKinds, meta.authRequirement),
        params: extractDynamicPathParams(pathTemplate),
        codeLocation: {
          repo: repoName,
          file: rel,
          startLine: 1,
          endLine: Math.min(40, code.split('\n').length),
        },
      })
    }
  }

  // 1b. Next.js Pages API Router: .../pages/api/<route>.{ts,js}
  const pagesApiMatch = /(?:^|\/)pages(\/api\/.+)\.(?:ts|tsx|js|jsx)$/i.exec(rel)
  if (pagesApiMatch) {
    const rawRoute = pagesApiMatch[1].replace(/\/index$/, '') || '/api'
    const pathTemplate = normalizeRouteTemplate(rawRoute)
    pushRoute({
      method: 'POST',
      pathTemplate,
      framework: 'nextjs',
      ...meta,
      riskScore: scoreEndpointRisk('POST', pathTemplate, meta.sinkKinds, meta.authRequirement),
      params: extractDynamicPathParams(pathTemplate),
      codeLocation: {
        repo: repoName,
        file: rel,
        startLine: 1,
        endLine: Math.min(40, code.split('\n').length),
      },
    })
  }

  // 1c. Next.js "use server" Server Actions: NOT served at POST /_actions/<fn> (they invoke the
  // importing page route with a `Next-Action: <hash>` header). Record cleanly as metadata hints
  // instead of minting synthetic /_actions/* HTTP routes that only produce 404 probe spam. The
  // declarations come from the route-IR AST extractor (file-level exports + inline actions).
  if (!JS_TS_EXTS.has(ctx.ext) || !code.includes('use server')) return
  for (const action of extractServerActionDeclarations(rel, code)) {
    const actionName = action.name
    const actionKey = `${rel}:${actionName}`
    if (seenServerActions.has(actionKey)) continue
    seenServerActions.add(actionKey)
    const pageRoute = inferServerActionPageRoute(rel, actionName)
    frameworks.add('nextjs')
    serverActions.push({
      actionName,
      framework: 'nextjs',
      ...(pageRoute ? { pageRoute } : {}),
      headerHint: 'Next-Action',
      ...meta,
      sinkKinds: [...new Set([...meta.sinkKinds, 'server_action'])],
      codeLocation: { repo: repoName, file: rel, startLine: action.line, endLine: action.line + 5 },
    })
  }
}

/** Express / Fastify / Hono, NestJS decorator and Node http pathname routes for one JS/TS file. */
function extractJsServerFileRoutes(ctx: StaticRouteFileContext): void {
  const { rel, code, repoName, ext, meta, pushRoute } = ctx
  const { isPathLikeRouteLiteral, scoreEndpointRisk } = phase0Host()
  // 2 & 3. Express / Fastify / Hono JS/TS routes
  if (['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'].includes(ext)) {
    const isFastify = /\bfastify\b/i.test(code)
    for (const m of code.matchAll(
      /\b(?:app|router|fastify|server|api)\.(get|post|put|patch|delete|options|head|all)\s*\(\s*['"`]([^'"`\r\n]+)['"`]/gi,
    )) {
      if (!isPathLikeRouteLiteral(m[2])) continue
      const method = m[1].toUpperCase() === 'ALL' ? 'GET' : m[1].toUpperCase()
      const pathTemplate = normalizeRouteTemplate(m[2])
      const line = lineNumberAt(code, m.index ?? 0)
      pushRoute({
        method,
        pathTemplate,
        framework: isFastify ? 'fastify' : 'express',
        ...meta,
        riskScore: scoreEndpointRisk(method, pathTemplate, meta.sinkKinds, meta.authRequirement),
        params: extractDynamicPathParams(pathTemplate),
        codeLocation: { repo: repoName, file: rel, startLine: line, endLine: line + 3 },
      })
    }

    // 4. NestJS decorators (@Controller + @Get/@Post/...)
    const ctrlMatch = /@Controller\s*\(\s*['"`]([^'"`]*)['"`]\s*\)/.exec(code)
    if (ctrlMatch || /@(?:Get|Post|Put|Patch|Delete)\s*\(/.test(code)) {
      const base = ctrlMatch ? `/${ctrlMatch[1].replace(/^\/|\/$/g, '')}` : ''
      for (const m of code.matchAll(
        /@(Get|Post|Put|Patch|Delete)\s*\(\s*(?:['"`]([^'"`]*)['"`])?\s*\)/g,
      )) {
        const method = m[1].toUpperCase()
        const sub = m[2] ? `/${m[2].replace(/^\//, '')}` : ''
        const pathTemplate = normalizeRouteTemplate(`${base}${sub}` || '/')
        const line = lineNumberAt(code, m.index ?? 0)
        pushRoute({
          method,
          pathTemplate,
          framework: 'nestjs',
          ...meta,
          riskScore: scoreEndpointRisk(method, pathTemplate, meta.sinkKinds, meta.authRequirement),
          params: extractDynamicPathParams(pathTemplate),
          codeLocation: { repo: repoName, file: rel, startLine: line, endLine: line + 3 },
        })
      }
    }

    // Generic Node http.createServer pathname checks (e.g. lab fixtures)
    for (const m of code.matchAll(/pathname\s*===?\s*['"`](\/[a-zA-Z0-9_/:.-]+)['"`]/g)) {
      const pathTemplate = normalizeRouteTemplate(m[1])
      const line = lineNumberAt(code, m.index ?? 0)
      pushRoute({
        method: 'GET',
        pathTemplate,
        framework: 'express',
        ...meta,
        riskScore: scoreEndpointRisk('GET', pathTemplate, meta.sinkKinds, meta.authRequirement),
        params: extractDynamicPathParams(pathTemplate),
        codeLocation: { repo: repoName, file: rel, startLine: line, endLine: line + 3 },
      })
    }
  }
}

/** FastAPI, Flask and Django/DRF routes for one Python file. */
function extractPythonFileRoutes(ctx: StaticRouteFileContext): void {
  const { rel, code, repoName, ext, meta, pushRoute } = ctx
  const { scoreEndpointRisk } = phase0Host()
  // 5, 6, 7. Python: FastAPI, Flask, Django/DRF
  if (ext === '.py') {
    // FastAPI / Flask method decorators: @app.get("/items/{item_id}")
    for (const m of code.matchAll(
      /@[a-zA-Z0-9_]+\.(get|post|put|patch|delete|options|head)\s*\(\s*[rf]?['"]([^'"\r\n]+)['"]/gi,
    )) {
      const method = m[1].toUpperCase()
      const pathTemplate = normalizeRouteTemplate(m[2])
      const line = lineNumberAt(code, m.index ?? 0)
      const fw = /\bflask\b/i.test(code) ? 'flask' : 'fastapi'
      pushRoute({
        method,
        pathTemplate,
        framework: fw,
        ...meta,
        riskScore: scoreEndpointRisk(method, pathTemplate, meta.sinkKinds, meta.authRequirement),
        params: extractDynamicPathParams(pathTemplate),
        codeLocation: { repo: repoName, file: rel, startLine: line, endLine: line + 3 },
      })
    }
    // Flask @app.route('/path', methods=['GET', 'POST'])
    for (const m of code.matchAll(/@[a-zA-Z0-9_]+\.route\s*\(\s*['"]([^'"\r\n]+)['"]([^)]*)\)/g)) {
      const pathTemplate = normalizeRouteTemplate(m[1])
      const line = lineNumberAt(code, m.index ?? 0)
      const methodsMatch = /methods\s*=\s*\[([^\]]+)\]/.exec(m[2])
      const methods = methodsMatch
        ? [...methodsMatch[1].matchAll(/['"]([A-Za-z]+)['"]/g)].map(x => x[1].toUpperCase())
        : ['GET']
      for (const method of methods) {
        pushRoute({
          method,
          pathTemplate,
          framework: 'flask',
          ...meta,
          riskScore: scoreEndpointRisk(method, pathTemplate, meta.sinkKinds, meta.authRequirement),
          params: extractDynamicPathParams(pathTemplate),
          codeLocation: { repo: repoName, file: rel, startLine: line, endLine: line + 3 },
        })
      }
    }
    // Django / DRF: path('api/orders/<int:id>/', view) / re_path / url
    for (const m of code.matchAll(/\b(?:re_path|path|url)\s*\(\s*r?['"]([^'"\r\n]+)['"]/g)) {
      const raw = m[1].replace(/^\^/, '').replace(/\$$/, '')
      if (!raw || raw.startsWith('http')) continue
      const pathTemplate = normalizeRouteTemplate(raw.startsWith('/') ? raw : `/${raw}`)
      const line = lineNumberAt(code, m.index ?? 0)
      pushRoute({
        method: 'GET',
        pathTemplate,
        framework: 'django',
        ...meta,
        riskScore: scoreEndpointRisk('GET', pathTemplate, meta.sinkKinds, meta.authRequirement),
        params: extractDynamicPathParams(pathTemplate),
        codeLocation: { repo: repoName, file: rel, startLine: line, endLine: line + 2 },
      })
    }
  }
}

/** Spring Boot mapping-annotation routes for one Java/Kotlin file. */
function extractSpringFileRoutes(ctx: StaticRouteFileContext): void {
  const { rel, code, repoName, ext, meta, pushRoute } = ctx
  const { scoreEndpointRisk } = phase0Host()
  // 8. Spring Boot (Java / Kotlin)
  if (ext === '.java' || ext === '.kt') {
    const classReqMatch = /@RequestMapping\s*\(\s*(?:value\s*=\s*)?["']([^"']+)["']/.exec(code)
    const base = classReqMatch ? `/${classReqMatch[1].replace(/^\/|\/$/g, '')}` : ''
    for (const m of code.matchAll(
      /@(Get|Post|Put|Patch|Delete|Request)Mapping\s*\(\s*(?:(?:value|path)\s*=\s*)?["']([^"']+)["']/g,
    )) {
      const method = m[1] === 'Request' ? 'GET' : m[1].toUpperCase()
      const sub = m[2].startsWith('/') ? m[2] : `/${m[2]}`
      const pathTemplate = normalizeRouteTemplate(
        base && !sub.startsWith(base) ? `${base}${sub}` : sub,
      )
      const line = lineNumberAt(code, m.index ?? 0)
      pushRoute({
        method,
        pathTemplate,
        framework: 'spring',
        ...meta,
        riskScore: scoreEndpointRisk(method, pathTemplate, meta.sinkKinds, meta.authRequirement),
        params: extractDynamicPathParams(pathTemplate),
        codeLocation: { repo: repoName, file: rel, startLine: line, endLine: line + 3 },
      })
    }
  }
}

/** Ruby on Rails verb and `resources` routes for one Ruby file. */
function extractRailsFileRoutes(ctx: StaticRouteFileContext): void {
  const { rel, code, repoName, ext, meta, pushRoute } = ctx
  const { scoreEndpointRisk } = phase0Host()
  // 9. Ruby on Rails (config/routes.rb & controllers)
  if (ext === '.rb') {
    for (const m of code.matchAll(/^\s*(get|post|put|patch|delete)\s+['"]([^'"\r\n]+)['"]/gim)) {
      const method = m[1].toUpperCase()
      const pathTemplate = normalizeRouteTemplate(m[2].startsWith('/') ? m[2] : `/${m[2]}`)
      const line = lineNumberAt(code, m.index ?? 0)
      pushRoute({
        method,
        pathTemplate,
        framework: 'rails',
        ...meta,
        riskScore: scoreEndpointRisk(method, pathTemplate, meta.sinkKinds, meta.authRequirement),
        params: extractDynamicPathParams(pathTemplate),
        codeLocation: { repo: repoName, file: rel, startLine: line, endLine: line + 2 },
      })
    }
    for (const m of code.matchAll(/^\s*resources?\s+:([a-zA-Z0-9_]+)/gm)) {
      const res = m[1]
      const line = lineNumberAt(code, m.index ?? 0)
      for (const [method, path] of [
        ['GET', `/${res}`],
        ['POST', `/${res}`],
        ['GET', `/${res}/:id`],
      ] as const) {
        pushRoute({
          method,
          pathTemplate: path,
          framework: 'rails',
          ...meta,
          riskScore: scoreEndpointRisk(method, path, meta.sinkKinds, meta.authRequirement),
          params: extractDynamicPathParams(path),
          codeLocation: { repo: repoName, file: rel, startLine: line, endLine: line + 1 },
        })
      }
    }
  }
}

/** Go (net/http, gin, echo, chi) routes for one Go file. */
function extractGoFileRoutes(ctx: StaticRouteFileContext): void {
  const { rel, code, repoName, ext, meta, pushRoute } = ctx
  const { scoreEndpointRisk } = phase0Host()
  // 10. Go (net/http, gin, echo, chi)
  if (ext === '.go') {
    for (const m of code.matchAll(
      /\.\s*(GET|POST|PUT|PATCH|DELETE|Get|Post|Put|Patch|Delete|HandleFunc|Handle)\s*\(\s*"([^"\r\n]+)"/g,
    )) {
      const rawMethod = m[1].toUpperCase()
      const method = rawMethod === 'HANDLEFUNC' || rawMethod === 'HANDLE' ? 'GET' : rawMethod
      const pathTemplate = normalizeRouteTemplate(m[2])
      const line = lineNumberAt(code, m.index ?? 0)
      pushRoute({
        method,
        pathTemplate,
        framework: 'go',
        ...meta,
        riskScore: scoreEndpointRisk(method, pathTemplate, meta.sinkKinds, meta.authRequirement),
        params: extractDynamicPathParams(pathTemplate),
        codeLocation: { repo: repoName, file: rel, startLine: line, endLine: line + 3 },
      })
    }
  }
}

const SDL_ROOT_TYPE_RE = /\b(?:extend\s+)?type\s+(Query|Mutation)\b[^{]{0,256}\{/g
const SDL_FIELD_RE = /^\s*([A-Za-z_][A-Za-z0-9_]{0,127})\s*[(:]/

/**
 * Canonical operation templates (`<endpoint>#gql:<query|mutation>:<field>`) for every root field of a GraphQL SDL
 * document. Descriptions, comments and multi-line argument lists are skipped (only depth-0 field heads count).
 */
export function sdlRootOperationTemplates(sdl: string, endpoint: string): string[] {
  const clean = sdl
    .replace(/"""[\s\S]*?"""/g, '')
    .replace(/"(?:[^"\\\n]|\\.)*"/g, '""')
    .replace(/#[^\n]*/g, '')
  const out = new Set<string>()
  for (const m of clean.matchAll(SDL_ROOT_TYPE_RE)) {
    const kind = m[1] === 'Mutation' ? 'mutation' : 'query'
    let depth = 0
    let line = ''
    for (let i = m.index + m[0].length; i < clean.length; i += 1) {
      const ch = clean[i]!
      if (ch === '}' && depth === 0) break
      if (ch === '(') depth += 1
      else if (ch === ')') depth = Math.max(0, depth - 1)
      if (ch === '\n' || ch === ',') line = ''
      else if (depth === 0 || ch === '(') {
        line += ch
        const field = ch === '(' || ch === ':' ? SDL_FIELD_RE.exec(line)?.[1] : undefined
        if (field) {
          out.add(`${endpoint}#gql:${kind}:${field}`)
          line = '\u0000'
        }
      }
    }
  }
  return [...out]
}

/**
 * Deterministic 11-framework static route & sink extractor over mounted `/repos`.
 * Covers: Next.js (App/Pages/Server Actions), Express, Fastify, NestJS, Django/DRF,
 * FastAPI, Flask, Spring Boot, Rails, Go (net/http, gin, echo, chi), and GraphQL SDL.
 */
export function extractStaticFrameworkRoutes(
  reposDir: string,
  staticSnapshot?: StaticWorkspaceSnapshot,
): {
  routes: StaticExtractedRoute[]
  frameworks: string[]
  serverActions: StaticServerActionHint[]
} {
  const { buildServerActionPageRouteInferer, detectSinksAndGuards } = phase0Host()
  const sourceEntries = collectStaticSourceEntries(reposDir, staticSnapshot)
  if (!sourceEntries) return { routes: [], frameworks: [], serverActions: [] }
  const routes: StaticExtractedRoute[] = []
  const serverActions: StaticServerActionHint[] = []
  const frameworks = new Set<string>()
  const seen = new Set<string>()
  const seenServerActions = new Set<string>()

  const inferServerActionPageRoute = buildServerActionPageRouteInferer(sourceEntries)

  const pushRoute = (r: StaticExtractedRoute) => {
    const key = routeKey(r)
    if (seen.has(key)) return
    seen.add(key)
    frameworks.add(r.framework)
    routes.push({ ...r, extraction: r.extraction ?? 'regex' })
  }

  for (const { rel, code } of sourceEntries) {
    const repoName = rel.split('/')[0] || 'repo'
    const ext = extname(rel).toLowerCase()
    const meta = detectSinksAndGuards(code)
    const ctx: StaticRouteFileContext = {
      rel,
      code,
      repoName,
      ext,
      meta,
      pushRoute,
      frameworks,
      serverActions,
      seenServerActions,
      inferServerActionPageRoute,
    }

    extractNextjsFileRoutes(ctx)
    extractJsServerFileRoutes(ctx)
    extractPythonFileRoutes(ctx)
    extractSpringFileRoutes(ctx)
    extractRailsFileRoutes(ctx)
    extractGoFileRoutes(ctx)

    // 11. GraphQL SDL files: the transport route plus one canonical operation route per root field
    // (`POST /graphql#gql:mutation:x`) so distinct operations never collapse into one `POST /graphql`.
    if (ext === '.graphql' || ext === '.gql') {
      const codeLocation = {
        repo: repoName,
        file: rel,
        startLine: 1,
        endLine: Math.min(40, code.split('\n').length),
      }
      for (const pathTemplate of ['/graphql', ...sdlRootOperationTemplates(code, '/graphql')]) {
        pushRoute({
          method: 'POST',
          pathTemplate,
          framework: 'graphql',
          ...meta,
          riskScore: 85,
          params: [],
          codeLocation,
        })
      }
    }
  }

  return { routes, frameworks: [...frameworks], serverActions }
}
