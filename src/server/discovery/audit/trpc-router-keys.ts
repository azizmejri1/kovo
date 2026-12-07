/**
 * Split-file tRPC router key resolution for the policy model.
 *
 * Split-file tRPC routers mount an imported procedure under a router key that need not match the procedure's
 * exported name (`envelopeRouter = router({ get: getEnvelopeRoute })` serves `envelope.get`, not
 * `envelope.getEnvelope`). This pass reads the router object literals (TypeScript AST only, no app identifiers) and
 * maps each mounted procedure identifier to its full dotted procedure path, composing nested routers (`appRouter =
 * router({ envelope: envelopeRouter })`). Identifiers mounted at two different paths are ambiguous and left unmapped.
 * Also composed: `export default router({..})` (bound through each relative default import), `mergeRouters(a, b)` (children
 * keep the parent's prefix), aliased imports (`import { teamRouter as team }`), and barrel re-exports (`export { default as
 * teamRouter } from './team'`); an alias naming two different routers stays unresolved.
 */
import ts from 'typescript'

interface RouterEdge {
  readonly router: string
  readonly key: string
  readonly ident: string
  /** `mergeRouters(a, b)`: the child's procedures sit at the parent's own prefix (no key segment). */
  readonly merge?: boolean
}

const ROUTER_CALLEE_RE = /(?:^|\.)(?:router|createTRPCRouter|createRouter)$/
const MERGE_CALLEE_RE = /(?:^|\.)mergeRouters$/
const ROUTER_TEXT_RE = /\b(?:router|createTRPCRouter|createRouter|mergeRouters)\s*\(/
const TS_EXT_RE = /\.(?:[cm]?[jt]sx?)$/
const MODULE_EXTS = [
  '',
  '.ts',
  '.tsx',
  '.js',
  '.mts',
  '/index.ts',
  '/index.tsx',
  '/index.js',
] as const
/** `export { a as b, default as c } from '<spec>'` re-export clauses (group 1 specifiers, group 2 module). */
const REEXPORT_RE = /\bexport\s*\{([^}]*)\}\s*from\s*['"]([^'"]+)['"]/g

/** Router const name without its `Router` / `-router` suffix (`envelopeRouter` -> `envelope`). */
export const trpcRouterStem = (raw: string): string =>
  raw.replace(/Router$/, '').replace(/[-_](?:router|routes?)$/i, '')

/** Canonical name of a file's default-exported router (`team.router.ts` -> `team-router#<rel>`), stem-compatible. */
const defaultRouterName = (rel: string): string =>
  `${(rel.split('/').pop() ?? rel).replace(/\.[^.]+$/, '').replace(/\./g, '-')}#${rel}`
const stemOf = (router: string): string => trpcRouterStem(router.replace(/#.*$/, ''))

/** Repo-relative module a relative import specifier names (extension / `index` probing), else `undefined`. */
function resolveModule(
  fromRel: string,
  spec: string,
  rels: ReadonlySet<string>,
): string | undefined {
  if (!spec.startsWith('.')) return undefined
  const parts = fromRel.split('/').slice(0, -1)
  for (const seg of spec.split('/')) {
    if (seg === '..') parts.pop()
    else if (seg !== '.' && seg) parts.push(seg)
  }
  const base = parts.join('/').replace(/\.[cm]?js$/, '')
  return MODULE_EXTS.map(e => `${base}${e}`).find(c => rels.has(c))
}

function keyText(name: ts.PropertyName): string | undefined {
  if (ts.isIdentifier(name) || ts.isStringLiteral(name) || ts.isNumericLiteral(name))
    return name.text
  return undefined
}

function collectEntries(
  obj: ts.ObjectLiteralExpression,
  router: string,
  prefix: string,
  out: RouterEdge[],
): void {
  for (const p of obj.properties) {
    if (ts.isShorthandPropertyAssignment(p)) {
      out.push({ router, key: `${prefix}${p.name.text}`, ident: p.name.text })
      continue
    }
    if (!ts.isPropertyAssignment(p)) continue
    const key = keyText(p.name)
    if (key === undefined) continue
    const v = p.initializer
    if (ts.isIdentifier(v)) out.push({ router, key: `${prefix}${key}`, ident: v.text })
    else if (ts.isObjectLiteralExpression(v)) collectEntries(v, router, `${prefix}${key}.`, out)
  }
}

interface FileRouters {
  readonly edges: RouterEdge[]
  /** Local binding -> imported binding (`import { a as b }`) or a default-import module (`import b from './m'`). */
  readonly imports: Map<string, { readonly name: string } | { readonly module: string }>
  defaultRouter?: string
  /** `export default teamRouter`: the default export is an existing router binding. */
  defaultIdent?: string
}

/** Router declarations (`const x = router({..})`, `mergeRouters(..)`, `export default ..`) and import bindings of one file. */
function routerFileOf(
  rel: string,
  text: string,
  routers: Set<string>,
  rels: ReadonlySet<string>,
): FileRouters {
  const sf = ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, false)
  const file: FileRouters = { edges: [], imports: new Map() }
  const declare = (name: string, init: ts.Expression): boolean => {
    if (!ts.isCallExpression(init)) return false
    const callee = init.expression.getText(sf),
      arg = init.arguments[0]
    if (ROUTER_CALLEE_RE.test(callee) && arg && ts.isObjectLiteralExpression(arg)) {
      routers.add(name)
      collectEntries(arg, name, '', file.edges)
      return true
    }
    if (!MERGE_CALLEE_RE.test(callee)) return false
    routers.add(name)
    for (const a of init.arguments)
      if (ts.isIdentifier(a)) file.edges.push({ router: name, key: '', ident: a.text, merge: true })
    return true
  }
  for (const st of sf.statements) {
    if (ts.isImportDeclaration(st) && ts.isStringLiteral(st.moduleSpecifier) && st.importClause) {
      const module = resolveModule(rel, st.moduleSpecifier.text, rels),
        clause = st.importClause
      if (clause.name && module) file.imports.set(clause.name.text, { module })
      const named = clause.namedBindings
      if (named && ts.isNamedImports(named))
        for (const el of named.elements)
          if (el.propertyName) file.imports.set(el.name.text, { name: el.propertyName.text })
    } else if (ts.isExportAssignment(st) && !st.isExportEquals) {
      if (ts.isIdentifier(st.expression)) file.defaultIdent = st.expression.text
      else if (declare(defaultRouterName(rel), st.expression))
        file.defaultRouter = defaultRouterName(rel)
    }
  }
  const visit = (n: ts.Node): void => {
    if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer)
      declare(n.name.text, n.initializer)
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return file
}

/**
 * Map every split-file mounted tRPC procedure identifier to its dotted procedure path. A router mounted by no other
 * router is a root when it mounts routers itself (paths start at its keys), else it is prefixed by its stem.
 */
export function collectTrpcRouterKeys(
  files: readonly { readonly rel: string; readonly text: string }[],
): ReadonlyMap<string, string> {
  const routers = new Set<string>()
  const rels = new Set(files.map(f => f.rel))
  const parsed = new Map<string, FileRouters>()
  for (const f of files) {
    if (TS_EXT_RE.test(f.rel) && ROUTER_TEXT_RE.test(f.text))
      parsed.set(f.rel, routerFileOf(f.rel, f.text, routers, rels))
  }
  // Barrel re-exports (`export { teamRouter as team }`, `export { default as teamRouter } from './team'`): one global alias each.
  const reexports = new Map<string, Set<string>>()
  const addAlias = (alias: string, target: string): void => {
    if (alias !== target) reexports.set(alias, (reexports.get(alias) ?? new Set()).add(target))
  }
  const defaultOf = (module: string): string | undefined => {
    const f = parsed.get(module)
    return f?.defaultRouter ?? f?.defaultIdent
  }
  for (const f of files) {
    if (!TS_EXT_RE.test(f.rel) || !f.text.includes('export')) continue
    for (const m of f.text.matchAll(REEXPORT_RE)) {
      const module = resolveModule(f.rel, m[2]!, rels)
      for (const spec of m[1]!.split(',')) {
        const [orig, alias] = spec
          .trim()
          .split(/\s+as\s+/)
          .map(x => x.trim())
        if (!orig || !alias) continue
        const target = orig === 'default' ? (module ? defaultOf(module) : undefined) : orig
        if (target) addAlias(alias, target)
      }
    }
  }
  const resolveIdent = (file: FileRouters, ident: string): string => {
    const imp = file.imports.get(ident)
    let name = imp ? ('name' in imp ? imp.name : (defaultOf(imp.module) ?? ident)) : ident
    const alias = reexports.get(name)
    if (!routers.has(name) && alias?.size === 1) name = [...alias][0]!
    return name
  }
  const edges = [...parsed.values()].flatMap(f =>
    f.edges.map(e => ({ ...e, ident: resolveIdent(f, e.ident) })),
  )
  const parentsOf = new Map<string, RouterEdge[]>()
  for (const e of edges) parentsOf.set(e.ident, [...(parentsOf.get(e.ident) ?? []), e])
  const mountsRouter = new Set(edges.filter(e => routers.has(e.ident)).map(e => e.router))
  const prefixMemo = new Map<string, readonly string[]>()
  const prefixesOf = (router: string, seen: ReadonlySet<string>): readonly string[] => {
    const hit = prefixMemo.get(router)
    if (hit) return hit
    if (seen.has(router)) return []
    const parents = (parentsOf.get(router) ?? []).filter(e => routers.has(e.router))
    const next = new Set([...seen, router])
    const res =
      parents.length > 0
        ? parents.flatMap(e => prefixesOf(e.router, next).map(p => (e.merge ? p : `${p}${e.key}.`)))
        : [mountsRouter.has(router) ? '' : `${stemOf(router)}.`]
    prefixMemo.set(router, res)
    return res
  }
  const paths = new Map<string, Set<string>>()
  for (const e of edges) {
    if (routers.has(e.ident) || e.merge) continue
    for (const p of prefixesOf(e.router, new Set())) {
      paths.set(e.ident, (paths.get(e.ident) ?? new Set()).add(`${p}${e.key}`))
    }
  }
  const out = new Map<string, string>()
  for (const [ident, set] of paths) if (set.size === 1) out.set(ident, [...set][0]!)
  return out
}
