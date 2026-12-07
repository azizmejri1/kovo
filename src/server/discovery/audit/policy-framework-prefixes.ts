/**
 * Framework mount prefixes for NestJS controller route keys: `app.setGlobalPrefix('rest', { exclude })` and
 * `RouterModule.register([{ path, module, children }])` over `@Module({ controllers: [..] })`, so `@Controller('metadata/views')`
 * + `@Patch(':id')` binds the concrete wire key `PATCH /rest/metadata/views/:id`. A global prefix binds the app whose root (the
 * declaring file's directory, a trailing `src` dropped) is the longest ancestor of the controller file. Fail-closed: two
 * prefixes for one app, a dynamic prefix / exclude list, or two module paths for one controller yield `undefined` (the caller
 * emits no route key). Grammar only, zero app identifiers; parsing reuses `policy-nest-permission-flags.ts`.
 */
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
const MODULE_DECO_RE = /@Module\s*\(/g
const CLASS_AFTER_RE = /^[\s\S]{0,400}?\bclass\s+([A-Za-z_$][\w$]*)/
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

/** Controller class -> its declaring `@Module({ controllers: [..] })` classes. */
function controllerModules(text: string, out: Map<string, Set<string>>): void {
  for (const m of text.matchAll(MODULE_DECO_RE)) {
    const args = callArgs(text, m)
    const cls =
      args === undefined
        ? undefined
        : CLASS_AFTER_RE.exec(text.slice(m.index! + m[0].length + args.length))
    const list = args?.trim().startsWith('{') ? objectProp(args.trim(), 'controllers') : undefined
    if (!cls || !list?.startsWith('[')) continue
    for (const c of topLevelItems(list.slice(1, -1)))
      if (IDENT_LIST_RE.test(c)) out.set(c, (out.get(c) ?? new Set()).add(cls[1]!))
  }
}

/** One resolver over the whole source index (global prefixes per app root, RouterModule module paths). */
export function buildMountPrefixResolver(files: readonly PrefixSource[]): MountPrefixResolver {
  const globals: GlobalPrefix[] = [],
    modulePaths = new Map<string, Set<string | undefined>>(),
    ctrlModules = new Map<string, Set<string>>()
  for (const f of files) {
    if (f.text.includes('setGlobalPrefix')) globals.push(...globalPrefixesOf(f))
    if (f.text.includes('RouterModule')) routerModulePrefixes(f.text, modulePaths)
    if (f.text.includes('@Module')) controllerModules(f.text, ctrlModules)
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
    const own = [...(ctrlModules.get(controller) ?? [])].flatMap(m => [
      ...(modulePaths.get(m) ?? []),
    ])
    if (own.some(m => m === undefined) || new Set(own).size > 1) return undefined
    return joinPath(global, own[0] ?? '')
  }
  return Object.assign(resolve, { prefixes: [...new Set(prefixes.filter(Boolean))] })
}
