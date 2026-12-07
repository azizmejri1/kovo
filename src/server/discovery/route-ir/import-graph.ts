/**
 * Lexical TS/JS `ImportGraph` + cross-file HTTP mount-chain linker (Council 9, Wave 2A).
 *
 * Syntax-only: every input is a `ts.SourceFile` from `ts.createSourceFile` (never `ts.createProgram` or a type
 * checker), so a 10k-file monorepo costs one parse per file. The graph resolves
 *   - relative specifiers (`./x`, `../x`, ESM `./x.js` -> `./x.ts`, directory `index.*`),
 *   - `tsconfig.json` / `jsconfig.json` `baseUrl` + `paths` aliases (nearest config wins, relative `extends`),
 *   - barrel re-exports (`export { x } from './y'`, `export { x as y }`, `export * from './y'`),
 *   - CommonJS (`const x = require('./y')`, `module.exports = x`),
 *   - monorepo workspace packages (`@scope/pkg` -> the in-repo `package.json` entry; `workspace-package-resolver.ts`),
 * and binds a local identifier to its declaring `(file, name)`. `linkHttpMounts` uses those bindings to walk
 * Express / Fastify / Hono mount edges (`app.use('/api', mw, router)`, `app.route(...)`, `app.register(...)`)
 * across files and emit fully mounted routes with their outermost-first middleware chain.
 */
import ts from 'typescript'
import type { RouteIRFramework, RouteIRGuardOrigin, RouteIRParamSlot, RouteIRSourceFile } from './types.ts'
import { buildWorkspacePackageIndex, resolveWorkspacePackageSpec } from './workspace-package-resolver.ts'

const MAX_IMPORT_RESOLVE_DEPTH = 16
/** Nested mount levels followed per HTTP mount chain (cycle-safe; deeper chains are reported, not walked). */
export const MAX_MOUNT_DEPTH = 32
const RESOLVE_EXTS: readonly string[] = ['.ts', '.tsx', '.mts', '.cts', '.js', '.jsx', '.mjs', '.cjs']

export interface ParsedSource { readonly path: string; readonly sf: ts.SourceFile }
export interface BindingTarget { readonly file: string; readonly name: string }
/** A local import binding: the module specifier and the imported name (`default`, `*`, or the exported name). */
export interface ImportRef { readonly spec: string; readonly imported: string }
export interface ImportGraphOptions {
  /** In-repo `package.json` manifests: bare specifiers naming a workspace package resolve to its entry file. */
  readonly packageManifests?: readonly RouteIRSourceFile[]
  /** Further walked files a specifier may resolve to (module existence only; never parsed, so exports do not bind). */
  readonly moduleFiles?: Iterable<string>
}

interface ModuleShape {
  readonly imports: Map<string, ImportRef>
  readonly exports: Map<string, { readonly local?: string; readonly from?: ImportRef }>
  readonly stars: string[]
  readonly specs: string[]
}
interface AliasConfig { readonly dir: string; readonly baseUrl: string | null; readonly paths: ReadonlyArray<readonly [string, readonly string[]]> }

const dirOf = (p: string): string => { const i = p.lastIndexOf('/'); return i >= 0 ? p.slice(0, i) : '' }

function normalizePosix(path: string): string | null {
  const out: string[] = []
  for (const seg of path.split('/')) {
    if (!seg || seg === '.') continue
    if (seg === '..') { if (out.length === 0) return null; out.pop() } else out.push(seg)
  }
  return out.join('/')
}

const nameText = (n: ts.ModuleExportName | ts.PropertyName): string => (ts.isIdentifier(n) || ts.isStringLiteral(n) ? n.text : n.getText())

function requireSpec(e: ts.Expression | undefined): string | null {
  if (!e || !ts.isCallExpression(e) || !ts.isIdentifier(e.expression) || e.expression.text !== 'require') return null
  const arg = e.arguments[0]
  return arg && ts.isStringLiteralLike(arg) ? arg.text : null
}

function collectVarShape(stmt: ts.VariableStatement, shape: ModuleShape, exported: boolean): void {
  for (const decl of stmt.declarationList.declarations) {
    const spec = requireSpec(decl.initializer)
    if (spec !== null) {
      shape.specs.push(spec)
      if (ts.isIdentifier(decl.name)) shape.imports.set(decl.name.text, { spec, imported: 'default' })
      else if (ts.isObjectBindingPattern(decl.name)) {
        for (const el of decl.name.elements) {
          if (ts.isIdentifier(el.name)) shape.imports.set(el.name.text, { spec, imported: el.propertyName ? nameText(el.propertyName) : el.name.text })
        }
      }
    }
    if (exported && ts.isIdentifier(decl.name)) shape.exports.set(decl.name.text, { local: decl.name.text })
  }
}

function collectImportDecl(stmt: ts.ImportDeclaration, shape: ModuleShape): void {
  if (!ts.isStringLiteral(stmt.moduleSpecifier)) return
  const spec = stmt.moduleSpecifier.text
  shape.specs.push(spec)
  const clause = stmt.importClause
  if (!clause) return
  if (clause.name) shape.imports.set(clause.name.text, { spec, imported: 'default' })
  const nb = clause.namedBindings
  if (nb && ts.isNamespaceImport(nb)) shape.imports.set(nb.name.text, { spec, imported: '*' })
  else if (nb) for (const el of nb.elements) shape.imports.set(el.name.text, { spec, imported: el.propertyName ? nameText(el.propertyName) : el.name.text })
}

function collectExportDecl(stmt: ts.ExportDeclaration, shape: ModuleShape): void {
  const spec = stmt.moduleSpecifier && ts.isStringLiteral(stmt.moduleSpecifier) ? stmt.moduleSpecifier.text : null
  if (spec !== null) shape.specs.push(spec)
  const clause = stmt.exportClause
  if (!clause) { if (spec !== null) shape.stars.push(spec); return }
  if (ts.isNamespaceExport(clause)) { if (spec !== null) shape.exports.set(nameText(clause.name), { from: { spec, imported: '*' } }); return }
  for (const el of clause.elements) {
    const local = el.propertyName ? nameText(el.propertyName) : nameText(el.name)
    shape.exports.set(nameText(el.name), spec !== null ? { from: { spec, imported: local } } : { local })
  }
}

function moduleShape(sf: ts.SourceFile): ModuleShape {
  const shape: ModuleShape = { imports: new Map(), exports: new Map(), stars: [], specs: [] }
  for (const stmt of sf.statements) {
    const exported = ts.canHaveModifiers(stmt) && (ts.getModifiers(stmt) ?? []).some(m => m.kind === ts.SyntaxKind.ExportKeyword)
    const isDefault = exported && (ts.getModifiers(stmt as ts.HasModifiers) ?? []).some(m => m.kind === ts.SyntaxKind.DefaultKeyword)
    if (ts.isImportDeclaration(stmt)) collectImportDecl(stmt, shape)
    else if (ts.isExportDeclaration(stmt)) collectExportDecl(stmt, shape)
    else if (ts.isVariableStatement(stmt)) collectVarShape(stmt, shape, exported)
    else if (ts.isExportAssignment(stmt)) shape.exports.set('default', { local: ts.isIdentifier(stmt.expression) ? stmt.expression.text : 'default' })
    else if ((ts.isFunctionDeclaration(stmt) || ts.isClassDeclaration(stmt)) && exported && (stmt.name || isDefault)) {
      shape.exports.set(isDefault ? 'default' : stmt.name!.text, { local: stmt.name?.text ?? 'default' })
    } else if (ts.isExpressionStatement(stmt) && ts.isBinaryExpression(stmt.expression) && stmt.expression.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
      const { left, right } = stmt.expression
      if (ts.isPropertyAccessExpression(left) && left.getText(sf) === 'module.exports' && ts.isIdentifier(right)) shape.exports.set('default', { local: right.text })
    }
  }
  return shape
}

function parseAliasConfig(file: RouteIRSourceFile, byPath: ReadonlyMap<string, RouteIRSourceFile>, depth = 0): Omit<AliasConfig, 'dir'> {
  const parsed = ts.parseConfigFileTextToJson(file.path, file.content).config as { extends?: unknown; compilerOptions?: { baseUrl?: unknown; paths?: unknown } } | undefined
  const dir = dirOf(file.path)
  let inherited: Omit<AliasConfig, 'dir'> = { baseUrl: null, paths: [] }
  if (typeof parsed?.extends === 'string' && parsed.extends.startsWith('.') && depth < MAX_IMPORT_RESOLVE_DEPTH) {
    const target = normalizePosix(`${dir}/${parsed.extends}`)
    const parent = target !== null ? byPath.get(target) ?? byPath.get(`${target}.json`) : undefined
    if (parent) inherited = parseAliasConfig(parent, byPath, depth + 1)
  }
  const opts = parsed?.compilerOptions
  const baseUrl = typeof opts?.baseUrl === 'string' ? normalizePosix(`${dir}/${opts.baseUrl}`) : inherited.baseUrl
  const rawPaths = opts?.paths && typeof opts.paths === 'object' ? Object.entries(opts.paths as Record<string, unknown>) : null
  const paths = rawPaths
    ? rawPaths.filter((e): e is [string, string[]] => Array.isArray(e[1])).map(([k, v]) => [k, v.filter(t => typeof t === 'string')] as const)
    : inherited.paths
  return { baseUrl, paths: [...paths].sort((a, b) => b[0].length - a[0].length) }
}

export interface ImportGraph {
  resolveModule(fromFile: string, spec: string): string | null
  /** Follow `name` exported by `file` through barrels to its declaring `(file, local name)`. */
  resolveExport(file: string, name: string): BindingTarget | null
  /** Bind a local identifier in `fromFile` to its declaring `(file, name)` (itself when not imported). */
  resolveBinding(fromFile: string, local: string): BindingTarget | null
  /** Resolved in-repo files `file` imports or re-exports (deterministic order). */
  importsOf(file: string): readonly string[]
  /** The import binding of local identifier `local` in `fromFile` (`null` when it is not imported there). */
  importOf(fromFile: string, local: string): ImportRef | null
}

export function buildImportGraph(
  sources: readonly ParsedSource[], configs: readonly RouteIRSourceFile[], opts: ImportGraphOptions = {},
): ImportGraph {
  const files = new Set(sources.map(s => s.path))
  for (const f of opts.moduleFiles ?? []) files.add(f)
  const workspace = buildWorkspacePackageIndex(opts.packageManifests ?? [])
  const shapes = new Map(sources.map(s => [s.path, moduleShape(s.sf)] as const))
  const configByPath = new Map(configs.map(c => [c.path, c] as const))
  const aliasConfigs: AliasConfig[] = configs.map(c => ({ dir: dirOf(c.path), ...parseAliasConfig(c, configByPath) }))
  aliasConfigs.sort((a, b) => b.dir.length - a.dir.length)
  const probe = (base: string | null): string | null => {
    if (base === null) return null
    if (files.has(base)) return base
    const stem = base.replace(/\.(?:[cm]?js|jsx)$/, '')
    for (const ext of RESOLVE_EXTS) if (files.has(`${stem}${ext}`)) return `${stem}${ext}`
    for (const ext of RESOLVE_EXTS) if (files.has(`${base}/index${ext}`)) return `${base}/index${ext}`
    return null
  }
  const resolveModule = (fromFile: string, spec: string): string | null => {
    if (spec.startsWith('.')) return probe(normalizePosix(`${dirOf(fromFile)}/${spec}`))
    return resolveAlias(fromFile, spec) ?? resolveWorkspacePackageSpec(workspace, spec, probe)
  }
  const resolveAlias = (fromFile: string, spec: string): string | null => {
    const cfg = aliasConfigs.find(c => c.dir === '' || fromFile.startsWith(`${c.dir}/`))
    if (!cfg) return null
    const root = cfg.baseUrl ?? cfg.dir
    for (const [pattern, targets] of cfg.paths) {
      const star = pattern.indexOf('*')
      const head = star >= 0 ? pattern.slice(0, star) : pattern
      const tail = star >= 0 ? pattern.slice(star + 1) : ''
      if (star < 0 ? spec !== pattern : !(spec.startsWith(head) && spec.endsWith(tail) && spec.length >= head.length + tail.length)) continue
      const hole = star >= 0 ? spec.slice(head.length, spec.length - tail.length) : ''
      for (const t of targets) {
        const hit = probe(normalizePosix(`${root}/${t.replace('*', hole)}`))
        if (hit) return hit
      }
    }
    return cfg.baseUrl !== null ? probe(normalizePosix(`${cfg.baseUrl}/${spec}`)) : null
  }
  const resolveExport = (file: string, name: string, depth = 0, seen = new Set<string>()): BindingTarget | null => {
    const key = `${file}#${name}`
    if (depth > MAX_IMPORT_RESOLVE_DEPTH || seen.has(key)) return null
    seen.add(key)
    const shape = shapes.get(file)
    if (!shape) return null
    const hit = shape.exports.get(name)
    if (hit?.local !== undefined) {
      const imp = shape.imports.get(hit.local)
      if (!imp) return { file, name: hit.local }
      const target = resolveModule(file, imp.spec)
      return target === null ? null : imp.imported === '*' ? { file: target, name: '*' } : resolveExport(target, imp.imported, depth + 1, seen)
    }
    if (hit?.from) {
      const target = resolveModule(file, hit.from.spec)
      return target === null ? null : hit.from.imported === '*' ? { file: target, name: '*' } : resolveExport(target, hit.from.imported, depth + 1, seen)
    }
    for (const spec of shape.stars) {
      const target = resolveModule(file, spec)
      const found = target !== null ? resolveExport(target, name, depth + 1, seen) : null
      if (found) return found
    }
    return null
  }
  const resolveBinding = (fromFile: string, local: string): BindingTarget | null => {
    const imp = shapes.get(fromFile)?.imports.get(local)
    if (!imp) return files.has(fromFile) ? { file: fromFile, name: local } : null
    const target = resolveModule(fromFile, imp.spec)
    if (target === null) return null
    return imp.imported === '*' ? { file: target, name: '*' } : resolveExport(target, imp.imported)
  }
  const importsCache = new Map<string, string[]>()
  const importsOf = (file: string): readonly string[] => {
    let out = importsCache.get(file)
    if (!out) {
      out = [...new Set((shapes.get(file)?.specs ?? []).map(s => resolveModule(file, s)).filter((t): t is string => t !== null))].sort()
      importsCache.set(file, out)
    }
    return out
  }
  const importOf = (fromFile: string, local: string): ImportRef | null => shapes.get(fromFile)?.imports.get(local) ?? null
  return { resolveModule, resolveExport: (f, n) => resolveExport(f, n), resolveBinding, importsOf, importOf }
}

// ---------------------------------------------------------------------------------------------
// Cross-file HTTP mount chains (Express / Fastify / Hono)
// ---------------------------------------------------------------------------------------------

export interface PathPiece { readonly text: string; readonly proven: boolean }
export type HttpUnitKind = 'app' | 'router' | 'plugin'
export type HttpFramework = Extract<RouteIRFramework, 'express' | 'fastify' | 'hono'>
/** Where a middleware argument was written (line) and whether an inline function body is a syntactic passthrough. */
export interface GuardSite { readonly line: number; readonly inlinePassthrough?: boolean }
/** One `use` / `route` / `register` argument: display name + an optional reference to a mountable unit. */
export interface MountArg extends Partial<GuardSite> {
  readonly name: string; readonly ref?: { readonly ident: string } | { readonly spec: string }
}
export interface HttpUnitFact { readonly key: string; readonly kind: HttpUnitKind; readonly framework: HttpFramework; readonly basePrefix?: PathPiece }
export interface HttpRouteFact {
  readonly unit: string; readonly framework: HttpFramework; readonly method: string; readonly path: PathPiece
  readonly middleware: readonly string[]; readonly slots: readonly RouteIRParamSlot[]; readonly pos: number; readonly line: number
  /** Declaration site of each `middleware` label (same order). */
  readonly middlewareSites?: readonly GuardSite[]
  /** Handler is an inline function (or an `x.route(p).<verb>()` chain): a route even on an unrecognised receiver. */
  readonly strong: boolean
}
/** `use(prefix?, ...args)`: args resolving to a unit are child mounts, the rest are middleware. `pos < 0` = applies to every route. */
export interface HttpUseFact { readonly unit: string; readonly prefix: PathPiece | null; readonly args: readonly MountArg[]; readonly pos: number; readonly mountOnly: boolean }
export interface HttpFileFacts { readonly file: string; readonly units: readonly HttpUnitFact[]; readonly routes: readonly HttpRouteFact[]; readonly uses: readonly HttpUseFact[] }

export interface LinkedHttpRoute {
  readonly file: string; readonly line: number; readonly framework: HttpFramework; readonly method: string; readonly path: string
  readonly mountChain: readonly string[]; readonly guardChain: readonly string[]; readonly slots: readonly RouteIRParamSlot[]; readonly proven: boolean
  /** Declaration site of each `guardChain` label (same order and length). */
  readonly guardOrigins: readonly RouteIRGuardOrigin[]
}

const originOf = (label: string, file: string, site: Partial<GuardSite> | undefined, fallbackLine: number): RouteIRGuardOrigin => ({
  label, file, line: site?.line ?? fallbackLine, ...(site?.inlinePassthrough ? { inlinePassthrough: true } : {}),
})

/** Join two path pieces (`/api` + `/users/:id`); a trailing `/*` wildcard on the prefix is dropped. */
export function joinRoutePath(prefix: string, path: string): string {
  const segs = [...prefix.replace(/\/\*$/, '').split('/'), ...path.split('/')].filter(s => s.length > 0)
  return `/${segs.join('/')}`
}

function covers(prefix: PathPiece | null, path: string): boolean {
  if (!prefix) return true
  const p = prefix.text.replace(/\/?\*$/, '').replace(/\/$/, '')
  return p === '' || path === p || path.startsWith(`${p}/`)
}

interface UnitNode { info?: HttpUnitFact; routes: Array<{ fact: HttpRouteFact; file: string }>; uses: Array<{ fact: HttpUseFact; file: string }> }

/** Link per-file HTTP facts into fully mounted routes. Unresolvable mount-only args are counted, never guessed. */
export function linkHttpMounts(facts: readonly HttpFileFacts[], graph: ImportGraph): { routes: LinkedHttpRoute[]; unresolvedMounts: number; depthDropped: number } {
  const units = new Map<string, UnitNode>()
  const canon = (file: string, key: string): string => {
    if (key.startsWith('fn:')) return `${file}::${key}`
    const b = graph.resolveBinding(file, key)
    return b ? `${b.file}::${b.name}` : `${file}::${key}`
  }
  const node = (id: string): UnitNode => {
    let n = units.get(id)
    if (!n) { n = { routes: [], uses: [] }; units.set(id, n) }
    return n
  }
  for (const f of facts) {
    for (const u of f.units) node(`${f.file}::${u.key}`).info = u
    for (const r of f.routes) node(canon(f.file, r.unit)).routes.push({ fact: r, file: f.file })
    for (const u of f.uses) node(canon(f.file, u.unit)).uses.push({ fact: u, file: f.file })
  }
  const childOf = (file: string, arg: MountArg): string | null => {
    if (!arg.ref) return null
    let target: { file: string; name: string } | null
    if ('spec' in arg.ref) { const m = graph.resolveModule(file, arg.ref.spec); target = m ? graph.resolveExport(m, 'default') : null } else target = graph.resolveBinding(file, arg.ref.ident)
    if (!target) return null
    for (const id of [`${target.file}::${target.name}`, `${target.file}::fn:${target.name}`]) if (units.get(id)?.routes.length || units.get(id)?.uses.length) return id
    return null
  }
  let unresolvedMounts = 0
  const edges = new Map<string, Array<{ use: HttpUseFact; children: string[]; middleware: RouteIRGuardOrigin[] }>>()
  const isChild = new Set<string>()
  for (const [id, n] of units) {
    const httpParent = !!n.info || n.routes.length > 0
    const list = n.uses.map(({ fact: use, file }) => {
      const children: string[] = []
      const middleware: RouteIRGuardOrigin[] = []
      for (const arg of use.args) {
        const child = childOf(file, arg)
        if (child && child !== id) { children.push(child); isChild.add(child) }
        else if (!use.mountOnly) middleware.push(originOf(arg.name, file, arg, 0))
        else if (httpParent) unresolvedMounts++
      }
      return { use, children, middleware }
    })
    edges.set(id, list)
  }
  const out: LinkedHttpRoute[] = []
  let depthDropped = 0
  type Guards = RouteIRGuardOrigin[]
  const walk = (id: string, prefix: string, chain: string[], guards: Guards, proven: boolean, stack: ReadonlySet<string>): void => {
    if (stack.has(id)) return
    if (stack.size >= MAX_MOUNT_DEPTH) { depthDropped++; return }
    const n = units.get(id)!
    const base = n.info?.basePrefix
    const here = base ? joinRoutePath(prefix, base.text) : prefix
    const myChain = base ? [...chain, base.text] : chain
    const okHere = proven && (base?.proven ?? true)
    const list = edges.get(id) ?? []
    const before = (pos: number, path: string): Guards =>
      list.filter(e => e.children.length === 0 && e.use.pos < pos && covers(e.use.prefix, path)).flatMap(e => e.middleware)
    const httpish = !!n.info || isChild.has(id) || list.some(e => e.children.length > 0)
    for (const { fact: r, file } of n.routes) {
      if (!httpish && !r.strong) continue
      const own = r.middleware.map((label, i) => originOf(label, file, r.middlewareSites?.[i], r.line))
      const guardOrigins = [...guards, ...before(r.pos, r.path.text), ...own]
      out.push({
        file, line: r.line, framework: n.info?.framework ?? r.framework, method: r.method,
        path: joinRoutePath(here, r.path.text), mountChain: myChain,
        guardChain: guardOrigins.map(o => o.label), guardOrigins, slots: r.slots, proven: okHere && r.path.proven,
      })
    }
    const next = new Set(stack).add(id)
    for (const e of list) {
      if (e.children.length === 0) continue
      const p = e.use.prefix
      const childGuards = [...guards, ...before(e.use.pos, p?.text ?? '/'), ...e.middleware]
      for (const child of e.children) walk(child, p ? joinRoutePath(here, p.text) : here, p ? [...myChain, p.text] : myChain, childGuards, okHere && (p?.proven ?? true), next)
    }
  }
  for (const [id, n] of [...units.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1))) {
    if (isChild.has(id)) continue
    walk(id, '', [], [], n.info?.kind === 'app', new Set())
  }
  return { routes: out, unresolvedMounts, depthDropped }
}
