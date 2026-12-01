/**
 * V9-B6 Auth X-Ray router mount-prefix resolution and discovered live-path correlation.
 *
 * Resolves standard framework sub-router mounts within the same service directory:
 * - TypeScript/JavaScript: `app.use('/v1', router)`, `router.use('/api/v1', ...)`,
 *   `app.route('/v1', router)`, `app.register(router, { prefix: '/v1' })` (same-file & imported).
 * - Python: `APIRouter(prefix='/v1')`, `Blueprint(..., url_prefix='/v1')`,
 *   `app.include_router(router, prefix='/v1')`, `app.register_blueprint(bp, url_prefix='/v1')`.
 * - Go: `v1 := r.Group("/v1")`, `v1 := r.PathPrefix("/v1")`.
 *
 * Also correlates parsed relative paths against discovered OpenAPI/live paths when unambiguous
 * (e.g., `/payouts` -> `/v1/payouts`), and classifies public read-only metadata routes so they
 * are not inflated as high-severity auth-guard asymmetries.
 *
 * Leaf helper: imports only `typescript` + `auth-xray-parsers.ts`; zero dynamic `RegExp`, zero `fetch()`.
 */
import ts from 'typescript'
import { makeGuard, normalizePath } from './auth-xray-parsers.ts'
import type { ExtractedGuard, ExtractedRoute, FileParseResult } from './auth-xray-parsers.ts'

interface MountEdge {
  readonly fromFile: string
  readonly fromRecv: string
  readonly targetFile: string
  readonly targetRecv: string // receiver identifier, or '*' for default/file-level mount
  readonly prefix: string
  readonly guards: readonly ExtractedGuard[]
}

const TS_EXTS: readonly string[] = ['.ts', '.tsx', '.mts', '.cts', '.js', '.jsx', '.mjs', '.cjs']
const GENERIC_ROOT_DIRS: ReadonlySet<string> = new Set([
  'src', 'app', 'apps', 'lib', 'internal', 'cmd', 'pkg', 'services', 'service', 'server', 'servers', 'routes', 'api',
])
const READONLY_METADATA_LEAVES: ReadonlySet<string> = new Set([
  'scopes', 'keys', 'tenants', 'jwks', 'jwks.json', 'directory', 'openapi', 'openapi.json', 'openapi.yaml',
  'swagger', 'swagger.json', 'discovery', 'metadata', '.well-known',
])

const dirOf = (rel: string): string => { const idx = rel.lastIndexOf('/'); return idx >= 0 ? rel.slice(0, idx) : '' }

/** True when two repo-relative files belong to the same service directory tree. */
function sameServiceDir(fromFile: string, targetFile: string): boolean {
  const a = dirOf(fromFile), b = dirOf(targetFile)
  if (a === b || a === '' || b === '' || b.startsWith(`${a}/`) || a.startsWith(`${b}/`)) return true
  const segA = a.split('/'), segB = b.split('/')
  let shared = 0
  while (shared < segA.length && shared < segB.length && segA[shared] === segB[shared]) shared += 1
  if (shared === 0) return false
  return segA.slice(0, shared).some(seg => !GENERIC_ROOT_DIRS.has(seg.toLowerCase()))
}

function resolvePosixPath(baseDir: string, spec: string): string | undefined {
  const parts = (baseDir ? `${baseDir}/${spec}` : spec).split('/')
  const out: string[] = []
  for (const part of parts) {
    if (!part || part === '.') continue
    if (part === '..') { if (out.length === 0) return undefined; out.pop() }
    else out.push(part)
  }
  return out.join('/')
}

function resolveTsTarget(fromFile: string, spec: string, knownFiles: ReadonlySet<string>): string | undefined {
  if (!spec.startsWith('./') && !spec.startsWith('../')) return undefined
  const raw = resolvePosixPath(dirOf(fromFile), spec)
  if (!raw) return undefined
  const stripped = raw.replace(/\.(?:[cm]?[jt]sx?)$/, '')
  const candidates = [raw, ...TS_EXTS.map(ext => `${stripped}${ext}`), ...TS_EXTS.map(ext => `${stripped}/index${ext}`)]
  return candidates.find(c => knownFiles.has(c) && sameServiceDir(fromFile, c))
}

function resolvePyTarget(fromFile: string, modSpec: string, knownFiles: ReadonlySet<string>): string | undefined {
  const leading = /^\.+/.exec(modSpec)?.[0] ?? ''
  const rest = modSpec.slice(leading.length)
  let base = dirOf(fromFile)
  if (leading.length > 1) {
    const parts = base ? base.split('/') : []
    for (let i = 1; i < leading.length; i += 1) parts.pop()
    base = parts.join('/')
  }
  const relMod = rest.replaceAll('.', '/')
  const roots = leading.length > 0 ? [base] : [base, '']
  for (const root of roots) {
    const joined = relMod ? (root ? `${root}/${relMod}` : relMod) : root
    if (!joined) continue
    for (const cand of [`${joined}.py`, `${joined}/__init__.py`]) {
      if (knownFiles.has(cand) && sameServiceDir(fromFile, cand)) return cand
    }
  }
  return undefined
}

export function joinMountPrefix(prefix: string, path: string): string {
  const pfx = normalizePath(prefix)
  const p = normalizePath(path)
  if (!pfx || pfx === '/') return p
  if (p === '/') return pfx
  if (p === pfx || p.startsWith(`${pfx}/`)) return p
  return normalizePath(`${pfx}${p}`)
}

/** True when a route is an unguarded read-only public metadata endpoint (not a high-severity asymmetry). */
export function isReadOnlyPublicMetadataRoute(route: ExtractedRoute): boolean {
  if (route.methodFamily !== 'read' || route.guards.length > 0 || route.skippedGuards.length > 0) return false
  const segs = route.path.toLowerCase().split('/').filter(Boolean)
  if (segs.length === 0 || segs.some(s => s.startsWith(':'))) return false
  return READONLY_METADATA_LEAVES.has(segs[segs.length - 1]!)
}

const strLit = (n: ts.Node | undefined): string | undefined =>
  n && (ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n)) ? n.text : undefined

const callIdent = (e: ts.Expression): string | undefined =>
  ts.isIdentifier(e) ? e.text : ts.isPropertyAccessExpression(e) ? e.name.text : undefined

function rootIdent(e: ts.Expression): string | undefined {
  if (ts.isIdentifier(e)) return e.text
  if (ts.isPropertyAccessExpression(e)) return rootIdent(e.expression)
  if (ts.isCallExpression(e)) return rootIdent(e.expression)
  return undefined
}

function collectTsMounts(rel: string, content: string, knownFiles: ReadonlySet<string>, edges: MountEdge[]): void {
  const kind = rel.endsWith('x') ? (rel.endsWith('tsx') ? ts.ScriptKind.TSX : ts.ScriptKind.JSX)
    : /\.[cm]?ts$/.test(rel) ? ts.ScriptKind.TS : ts.ScriptKind.JS
  const sf = ts.createSourceFile(rel, content, ts.ScriptTarget.Latest, true, kind)
  const imports = new Map<string, { targetFile: string; exportName: string }>()
  const lineOf = (n: ts.Node): number => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1

  const visitImports = (n: ts.Node): void => {
    if (ts.isImportDeclaration(n) && ts.isStringLiteral(n.moduleSpecifier) && n.importClause) {
      const targetFile = resolveTsTarget(rel, n.moduleSpecifier.text, knownFiles)
      if (targetFile) {
        if (n.importClause.name) imports.set(n.importClause.name.text, { targetFile, exportName: '*' })
        const nb = n.importClause.namedBindings
        if (nb && ts.isNamespaceImport(nb)) imports.set(nb.name.text, { targetFile, exportName: '*' })
        if (nb && ts.isNamedImports(nb)) {
          for (const el of nb.elements) imports.set(el.name.text, { targetFile, exportName: (el.propertyName ?? el.name).text })
        }
      }
    } else if (ts.isVariableDeclaration(n) && n.initializer && ts.isCallExpression(n.initializer)
      && ts.isIdentifier(n.initializer.expression) && n.initializer.expression.text === 'require') {
      const spec = strLit(n.initializer.arguments[0])
      const targetFile = spec ? resolveTsTarget(rel, spec, knownFiles) : undefined
      if (targetFile) {
        if (ts.isIdentifier(n.name)) imports.set(n.name.text, { targetFile, exportName: '*' })
        else if (ts.isObjectBindingPattern(n.name)) {
          for (const el of n.name.elements) {
            if (ts.isIdentifier(el.name)) {
              const exp = el.propertyName && ts.isIdentifier(el.propertyName) ? el.propertyName.text : el.name.text
              imports.set(el.name.text, { targetFile, exportName: exp })
            }
          }
        }
      }
    }
    ts.forEachChild(n, visitImports)
  }
  visitImports(sf)

  const addMount = (fromRecv: string, rawPrefix: string, targetExpr: ts.Expression, guards: readonly ExtractedGuard[]): void => {
    const prefix = normalizePath(rawPrefix)
    if (!prefix.startsWith('/') || prefix === '/') return
    const id = rootIdent(targetExpr)
    if (!id) return
    const imp = imports.get(id)
    if (imp) {
      edges.push({ fromFile: rel, fromRecv, targetFile: imp.targetFile, targetRecv: imp.exportName, prefix, guards })
    } else if (ts.isIdentifier(targetExpr) || ts.isPropertyAccessExpression(targetExpr)) {
      edges.push({ fromFile: rel, fromRecv, targetFile: rel, targetRecv: id, prefix, guards })
    }
  }

  const visitCalls = (n: ts.Node): void => {
    if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression)) {
      const fn = n.expression.name.text.toLowerCase()
      const fromRecv = n.expression.expression.getText(sf)
      const args = n.arguments
      if ((fn === 'use' || fn === 'route') && args.length >= 2) {
        const first = strLit(args[0])
        if (first && first.startsWith('/')) {
          const guards: ExtractedGuard[] = []
          const targets: ts.Expression[] = []
          for (const arg of args.slice(1)) {
            const name = ts.isCallExpression(arg) ? callIdent(arg.expression) : callIdent(arg)
            const g = name ? makeGuard(name, lineOf(arg), 'middleware') : undefined
            if (g) guards.push(g)
            else if (!ts.isArrowFunction(arg) && !ts.isFunctionExpression(arg)) targets.push(arg)
          }
          for (const t of targets) addMount(fromRecv, first, t, guards)
        }
      } else if (fn === 'register' && args.length >= 2 && ts.isObjectLiteralExpression(args[1]!)) {
        for (const prop of args[1]!.properties) {
          if (ts.isPropertyAssignment(prop) && (ts.isIdentifier(prop.name) || ts.isStringLiteral(prop.name))
            && prop.name.text.toLowerCase() === 'prefix') {
            const pfx = strLit(prop.initializer)
            if (pfx && pfx.startsWith('/')) addMount(fromRecv, pfx, args[0]!, [])
          }
        }
      }
    }
    ts.forEachChild(n, visitCalls)
  }
  visitCalls(sf)
}

const PY_FROM_IMPORT_RE = /^\s*from\s+(\.*[\w.]*)\s+import\s+(.+)$/
const PY_ROUTER_DEF_RE = /^\s*([A-Za-z_]\w*)\s*=\s*(?:[\w.]*\.)?(?:APIRouter|Blueprint)\s*\(([^)]*)\)/
const PY_PREFIX_KW_RE = /\b(?:url_)?prefix\s*=\s*(['"])(\/[^'"]*)\1/
const PY_INCLUDE_RE = /^\s*([A-Za-z_]\w*)\.(?:include_router|register_blueprint)\s*\(\s*([A-Za-z_][\w.]*)([^)]*)\)/
const PY_DEP_RE = /(?:Depends|Security)\s*\(\s*([\w.]+)/g
const GO_GROUP_RE = /^\s*([A-Za-z_]\w*)\s*:?=\s*([A-Za-z_]\w*)\.(?:Group|PathPrefix)\s*\(\s*"(\/[^"]*)"/

function collectPyMounts(rel: string, content: string, knownFiles: ReadonlySet<string>, edges: MountEdge[]): void {
  const lines = content.split('\n').map(l => l.replace(/\r$/, ''))
  const imports = new Map<string, { targetFile: string; exportName: string }>()
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i]!
    const imp = PY_FROM_IMPORT_RE.exec(line)
    if (imp) {
      const modSpec = imp[1]!
      const items = imp[2]!.split(',')
      for (const rawItem of items) {
        const m = /^\s*([A-Za-z_]\w*)(?:\s+as\s+([A-Za-z_]\w*))?/.exec(rawItem)
        if (!m) continue
        const orig = m[1]!, alias = m[2] ?? orig
        const modTarget = resolvePyTarget(rel, modSpec, knownFiles)
          ?? resolvePyTarget(rel, modSpec.endsWith('.') ? `${modSpec}${orig}` : `${modSpec}.${orig}`, knownFiles)
        if (modTarget) imports.set(alias, { targetFile: modTarget, exportName: modTarget.endsWith(`${orig}.py`) ? '*' : orig })
      }
      continue
    }
    let joined = line
    for (let j = i + 1; j < lines.length && j <= i + 4 && (joined.match(/\(/g)?.length ?? 0) > (joined.match(/\)/g)?.length ?? 0); j += 1) {
      joined += ` ${lines[j]!.trim()}`
    }
    const rdef = PY_ROUTER_DEF_RE.exec(joined)
    if (rdef) {
      const pfx = PY_PREFIX_KW_RE.exec(rdef[2]!)?.[2]
      const guards: ExtractedGuard[] = []
      for (const dep of rdef[2]!.matchAll(PY_DEP_RE)) {
        const g = makeGuard(dep[1]!.split('.').pop()!, i + 1, 'decorator')
        if (g) guards.push(g)
      }
      if (pfx && pfx !== '/') {
        edges.push({ fromFile: rel, fromRecv: `__self__:${rdef[1]!}`, targetFile: rel, targetRecv: rdef[1]!, prefix: normalizePath(pfx), guards })
      }
      continue
    }
    const inc = PY_INCLUDE_RE.exec(joined)
    if (inc) {
      const fromRecv = inc[1]!, rawTarget = inc[2]!, rest = inc[3] ?? ''
      const pfx = PY_PREFIX_KW_RE.exec(rest)?.[2]
      if (!pfx || pfx === '/') continue
      const guards: ExtractedGuard[] = []
      for (const dep of rest.matchAll(PY_DEP_RE)) {
        const g = makeGuard(dep[1]!.split('.').pop()!, i + 1, 'decorator')
        if (g) guards.push(g)
      }
      const root = rawTarget.split('.')[0]!
      const sub = rawTarget.includes('.') ? rawTarget.split('.').slice(1).join('.') : undefined
      const impHit = imports.get(root)
      if (impHit) {
        edges.push({ fromFile: rel, fromRecv, targetFile: impHit.targetFile, targetRecv: sub ?? impHit.exportName, prefix: normalizePath(pfx), guards })
      } else {
        edges.push({ fromFile: rel, fromRecv, targetFile: rel, targetRecv: rawTarget, prefix: normalizePath(pfx), guards })
      }
    }
  }
}

function collectGoMounts(rel: string, content: string, edges: MountEdge[]): void {
  for (const line of content.split('\n')) {
    const m = GO_GROUP_RE.exec(line)
    if (!m) continue
    const pfx = normalizePath(m[3]!)
    if (pfx.startsWith('/') && pfx !== '/') {
      edges.push({ fromFile: rel, fromRecv: m[2]!, targetFile: rel, targetRecv: m[1]!, prefix: pfx, guards: [] })
    }
  }
}

const canonSeg = (seg: string): string => (seg.startsWith(':') ? ':param' : seg.toLowerCase())

function correlateWithLivePaths(results: readonly FileParseResult[], knownLivePaths: readonly string[]): void {
  const liveParsed = knownLivePaths
    .map(p => normalizePath(p))
    .filter(p => p.startsWith('/') && p.length > 1)
    .map(p => {
      const segs = p.split('/').filter(Boolean)
      return { segs, canon: segs.map(canonSeg) }
    })
  if (liveParsed.length === 0) return
  const liveCanonSet = new Set(liveParsed.map(lp => `/${lp.canon.join('/')}`))

  for (const res of results) {
    for (const route of res.routes) {
      const rSegs = route.path.split('/').filter(Boolean)
      if (rSegs.length === 0) continue
      const rCanon = rSegs.map(canonSeg)
      if (liveCanonSet.has(`/${rCanon.join('/')}`)) continue
      const candidatePrefixes = new Set<string>()
      for (const lp of liveParsed) {
        const diff = lp.segs.length - rSegs.length
        if (diff < 1 || diff > 3) continue
        let match = true
        for (let k = 0; k < rSegs.length; k += 1) {
          if (lp.canon[diff + k] !== rCanon[k]) { match = false; break }
        }
        if (!match) continue
        const prefixSegs = lp.segs.slice(0, diff)
        if (prefixSegs.some(s => s.startsWith(':'))) continue
        candidatePrefixes.add(`/${prefixSegs.join('/')}`)
      }
      if (candidatePrefixes.size === 1) {
        const prefix = [...candidatePrefixes][0]!
        route.path = joinMountPrefix(prefix, route.path)
        route.id = `${route.service}:${route.file}:${route.line}:${route.method}:${route.path}`
      }
    }
  }
}

/** Resolve same-file & same-service-directory sub-router mounts and correlate with discovered live paths. */
export function resolveMountPrefixesAndLivePaths(input: {
  readonly files: readonly { rel: string; content: string }[]
  readonly results: readonly FileParseResult[]
  readonly routeReceivers: ReadonlyMap<string, string>
  readonly knownLivePaths?: readonly string[]
}): void {
  const knownFiles = new Set(input.files.map(f => f.rel))
  const edges: MountEdge[] = []
  const langByFile = new Map(input.results.map(r => [r.file, r.language]))
  for (const f of input.files) {
    const lang = langByFile.get(f.rel)
    if (lang === 'typescript' || lang === 'javascript') collectTsMounts(f.rel, f.content, knownFiles, edges)
    else if (lang === 'python') collectPyMounts(f.rel, f.content, knownFiles, edges)
    else if (lang === 'go') collectGoMounts(f.rel, f.content, edges)
  }

  if (edges.length > 0) {
    for (const res of input.results) {
      for (const route of res.routes) {
        const prefixes: string[] = []
        const extraGuards: ExtractedGuard[] = []
        let curFile = route.file
        let curRecv = input.routeReceivers.get(route.id) ?? ''
        const visited = new Set<string>()
        for (let depth = 0; depth < 4; depth += 1) {
          const ok = (e: MountEdge): boolean => !visited.has(`${e.fromFile}:${e.fromRecv}:${e.prefix}`)
          const edge = (curRecv ? edges.find(e => e.targetFile === curFile && e.targetRecv === curRecv && e.fromFile === curFile && e.fromRecv.startsWith('__self__:') && ok(e)) : undefined)
            ?? (curRecv ? edges.find(e => e.targetFile === curFile && e.targetRecv === curRecv && e.fromFile === curFile && ok(e)) : undefined)
            ?? (curRecv ? edges.find(e => e.targetFile === curFile && e.targetRecv === curRecv && ok(e)) : undefined)
            ?? edges.find(e => e.targetFile === curFile && e.fromFile !== curFile && ok(e))
          if (!edge) break
          visited.add(`${edge.fromFile}:${edge.fromRecv}:${edge.prefix}`)
          prefixes.unshift(edge.prefix)
          extraGuards.push(...edge.guards)
          if (edge.fromRecv.startsWith('__self__:')) {
            // Self-prefix (e.g. APIRouter(prefix=...)); keep curFile/curRecv to pick up any outer include_router mount.
            curRecv = edge.fromRecv.slice('__self__:'.length)
          } else {
            curFile = edge.fromFile
            curRecv = edge.fromRecv
          }
        }
        if (prefixes.length > 0) {
          let mountedPath = route.path
          for (let i = prefixes.length - 1; i >= 0; i -= 1) mountedPath = joinMountPrefix(prefixes[i]!, mountedPath)
          route.path = mountedPath
          route.id = `${route.service}:${route.file}:${route.line}:${route.method}:${route.path}`
        }
        if (extraGuards.length > 0) {
          const seen = new Set(route.guards.map(g => g.normalizedName))
          for (const g of extraGuards) if (!seen.has(g.normalizedName)) { seen.add(g.normalizedName); route.guards.push(g) }
        }
      }
    }
  }

  if (input.knownLivePaths && input.knownLivePaths.length > 0) {
    correlateWithLivePaths(input.results, input.knownLivePaths)
  }
}
