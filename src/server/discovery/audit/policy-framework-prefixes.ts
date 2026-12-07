/**
 * Framework mount prefixes for NestJS controller route keys: `app.setGlobalPrefix('rest', { exclude })` and
 * `RouterModule.register([{ path, module, children }])` over `@Module({ controllers: [..] })`, so `@Controller('a/b')`
 * + `@Patch(':id')` binds the concrete wire key `PATCH /<prefix>/a/b/:id`. A global prefix binds the app whose root (the
 * declaring file's directory, a trailing `src` dropped) is the longest ancestor of the controller file. Fail-closed: two
 * prefixes for one app, a dynamic prefix / exclude list, or two module paths for one controller yield `undefined` (the caller
 * emits no route key). Grammar only, zero app identifiers; parsing reuses `policy-nest-permission-flags.ts`.
 */
import ts from 'typescript'
import { jsClose, objectProp, topLevelItems } from './policy-nest-permission-flags.ts'

type PrefixSource = { readonly rel: string; readonly text: string }
type PrefixOf = (rel: string, controller: string, path: string) => string | undefined
/** Mount prefix (`'rest/admin'`, `''` when none) of one controller class route, or `undefined` when ambiguous / dynamic. */
export type MountPrefixResolver = PrefixOf & {
  /** Every static mount prefix the repo declares (global, module, and global + module), for probe-key normalization. */
  readonly prefixes: readonly string[]
}

const GLOBAL_PREFIX_RE = /\.setGlobalPrefix\s*\(/g
const ROUTER_REGISTER_RE = /\bRouterModule\s*\.\s*register\s*\(/g
const STATIC_STR_RE = /^(['"`])([^'"`$\\]*)\1$/
const IDENT_LIST_RE = /^[A-Za-z_$][\w$]*$/

const trimSlashes = (s: string): string => s.replace(/^\/+|\/+$/g, '')
const joinPath = (...parts: readonly string[]): string =>
  parts.map(trimSlashes).filter(Boolean).join('/')
const staticStr = (v: string | undefined): string | undefined =>
  STATIC_STR_RE.exec((v ?? '').trim())?.[2]
/** Argument text of the call whose `(` ends the match at `m`, or `undefined` when unbalanced. */
const callArgs = (text: string, m: RegExpMatchArray): string | undefined => {
  const open = m.index! + m[0].length - 1,
    close = jsClose(text, open)
  return close < 0 ? undefined : text.slice(open + 1, close)
}
const appRootOf = (rel: string): string => {
  const dir = rel.split('/').slice(0, -1)
  if (dir.at(-1) === 'src') dir.pop()
  return dir.join('/')
}

/** `prefix` undefined: a dynamic prefix / exclude list (fail closed for every controller of that app). */
type GlobalPrefix = {
  readonly root: string
  readonly prefix: string | undefined
  readonly exclude: readonly string[]
}

function globalPrefixesOf(f: PrefixSource): GlobalPrefix[] {
  const out: GlobalPrefix[] = []
  for (const m of f.text.matchAll(GLOBAL_PREFIX_RE)) {
    const args = topLevelItems(callArgs(f.text, m) ?? '')
    const prefix = staticStr(args[0])
    const excludeRaw = args[1] ? objectProp(args[1], 'exclude') : undefined
    const items = excludeRaw?.startsWith('[') ? topLevelItems(excludeRaw.slice(1, -1)) : []
    const exclude = items.map(i => staticStr(i) ?? staticStr(objectProp(i, 'path')))
    const dynamic =
      args.length > 2 || (args[1] !== undefined && (!excludeRaw || !excludeRaw.startsWith('[')))
    const ok = prefix !== undefined && !dynamic && exclude.every(e => e !== undefined)
    out.push({
      root: appRootOf(f.rel),
      prefix: ok ? prefix : undefined,
      exclude: ok ? (exclude as string[]) : [],
    })
  }
  return out
}

/** `RouterModule.register([{ path, module, children }])` -> module class -> composed static path (`undefined` if dynamic). */
function routerModulePrefixes(text: string, out: Map<string, Set<string | undefined>>): void {
  const walk = (list: string, base: string): void => {
    for (const item of topLevelItems(list)) {
      if (!item.startsWith('{')) continue
      const path = objectProp(item, 'path'),
        mod = objectProp(item, 'module'),
        children = objectProp(item, 'children')
      const seg = staticStr(path)
      const full = seg === undefined ? undefined : joinPath(base, seg)
      if (mod && IDENT_LIST_RE.test(mod)) out.set(mod, (out.get(mod) ?? new Set()).add(full))
      if (children?.startsWith('[') && full !== undefined) walk(children.slice(1, -1), full)
    }
  }
  for (const m of text.matchAll(ROUTER_REGISTER_RE)) {
    const arg = (callArgs(text, m) ?? '').trim()
    if (arg.startsWith('[')) walk(arg.slice(1, -1), '')
  }
}

/** Callee name of a decorator call (`@Module(..)` / `@common.Module(..)` -> `Module`), else undefined. */
const decoratorCallee = (d: ts.Decorator): string | undefined => {
  const e = d.expression
  if (!ts.isCallExpression(e)) return undefined
  const callee = e.expression
  if (ts.isIdentifier(callee)) return callee.text
  return ts.isPropertyAccessExpression(callee) ? callee.name.text : undefined
}
/**
 * `controllers: [A, B]` of a `@Module({ .. })` argument (`[]` when the key is absent): identifiers only, `undefined` for a
 * non-literal argument, a spread, a computed / shorthand key, or any dynamic entry.
 */
function moduleControllers(arg: ts.Expression | undefined): string[] | undefined {
  if (!arg) return [] // `@Module()` declares no controllers
  if (!ts.isObjectLiteralExpression(arg)) return undefined
  if (arg.properties.some(p => !p.name || ts.isComputedPropertyName(p.name))) return undefined
  const props = arg.properties.filter(
    p =>
      p.name &&
      (ts.isIdentifier(p.name) || ts.isStringLiteral(p.name)) &&
      p.name.text === 'controllers',
  )
  if (props.length === 0) return []
  const prop = props.length === 1 ? props[0] : undefined
  if (!prop || !ts.isPropertyAssignment(prop)) return undefined
  const list = prop.initializer
  if (!ts.isArrayLiteralExpression(list)) return undefined
  const names = list.elements.flatMap(e => (ts.isIdentifier(e) ? [e.text] : []))
  return names.length === list.elements.length ? names : undefined
}
/**
 * Controller class -> its declaring `@Module({ controllers: [..] })` classes, from the TypeScript AST: any decorator stack
 * or comment run between `@Module(..)` and the class keyword binds structurally. A `@Module` whose controller list is not
 * static marks every controller it might declare unknown (`ambiguous`), so no controller resolves a mount through it.
 */
function controllerModules(
  f: PrefixSource,
  out: Map<string, Set<string>>,
  ambiguous: { dynamic: boolean },
): void {
  const sf = ts.createSourceFile(f.rel, f.text, ts.ScriptTarget.Latest, false)
  const visit = (node: ts.Node): void => {
    if (ts.isClassDeclaration(node) || ts.isClassExpression(node)) {
      for (const d of ts.getDecorators(node) ?? []) {
        if (decoratorCallee(d) !== 'Module') continue
        const call = d.expression as ts.CallExpression,
          ctrls = moduleControllers(call.arguments[0])
        if (!ctrls) {
          ambiguous.dynamic = true // a dynamic module definition hides which controllers it mounts: fail closed
          continue
        }
        const name = node.name?.text
        for (const c of ctrls) out.set(c, (out.get(c) ?? new Set()).add(name ?? ''))
      }
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
}

/** One resolver over the whole source index (global prefixes per app root, RouterModule module paths). */
export function buildMountPrefixResolver(files: readonly PrefixSource[]): MountPrefixResolver {
  const globals: GlobalPrefix[] = [],
    modulePaths = new Map<string, Set<string | undefined>>(),
    ctrlModules = new Map<string, Set<string>>(),
    ambiguous = { dynamic: false }
  for (const f of files) {
    if (f.text.includes('setGlobalPrefix')) globals.push(...globalPrefixesOf(f))
    if (f.text.includes('RouterModule')) routerModulePrefixes(f.text, modulePaths)
    if (f.text.includes('@Module') || /\bModule\s*\(/.test(f.text))
      controllerModules(f, ctrlModules, ambiguous)
  }
  const mods = [''].concat(...[...modulePaths.values()].map(v => [...v].map(p => p ?? '')))
  const prefixes = ['', ...globals.map(g => g.prefix ?? '')].flatMap(g =>
    mods.map(m => joinPath(g, m)),
  )
  const resolve: PrefixOf = (rel, controller, path) => {
    const owning = globals.filter(g => !g.root || rel === g.root || rel.startsWith(`${g.root}/`))
    const longest = Math.max(-1, ...owning.map(g => g.root.length))
    const app = owning.filter(g => g.root.length === longest)
    if (app.some(g => g.prefix === undefined) || new Set(app.map(g => g.prefix)).size > 1)
      return undefined
    const route = trimSlashes(path)
    const excluded = app[0]?.exclude.some(e => {
      const exact = trimSlashes(e),
        head = trimSlashes(exact.replace(/[(*:].*$/, '')) // `auth/(.*)` / `auth/*` exclude a whole subtree
      return route === exact || (head !== exact && (route === head || route.startsWith(`${head}/`)))
    })
    const global = app[0] && !excluded ? app[0].prefix! : ''
    // Every declaring module must agree on one mount (an unregistered module mounts at `''`); an anonymous module class,
    // a dynamic `@Module(..)` list while module paths exist, or two different mounts is ambiguous (fail closed).
    const declaring = [...(ctrlModules.get(controller) ?? [])]
    if (modulePaths.size > 0 && (ambiguous.dynamic || declaring.includes(''))) return undefined
    const own = declaring.flatMap(m => [...(modulePaths.get(m) ?? [''])])
    if (own.some(m => m === undefined) || new Set(own).size > 1) return undefined
    return joinPath(global, own[0] ?? '')
  }
  return Object.assign(resolve, { prefixes: [...new Set(prefixes.filter(Boolean))] })
}
