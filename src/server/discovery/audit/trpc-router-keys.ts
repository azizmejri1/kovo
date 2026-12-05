/**
 * Split-file tRPC router key resolution for the policy model.
 *
 * Split-file tRPC routers mount an imported procedure under a router key that need not match the procedure's
 * exported name (`envelopeRouter = router({ get: getEnvelopeRoute })` serves `envelope.get`, not
 * `envelope.getEnvelope`). This pass reads the router object literals (TypeScript AST only, no app identifiers) and
 * maps each mounted procedure identifier to its full dotted procedure path, composing nested routers (`appRouter =
 * router({ envelope: envelopeRouter })`). Identifiers mounted at two different paths are ambiguous and left unmapped.
 */
import ts from 'typescript'

interface RouterEdge {
  readonly router: string
  readonly key: string
  readonly ident: string
}

const ROUTER_CALLEE_RE = /(?:^|\.)(?:router|createTRPCRouter|createRouter)$/
const ROUTER_TEXT_RE = /\b(?:router|createTRPCRouter|createRouter)\s*\(\s*\{/
const TS_EXT_RE = /\.(?:[cm]?[jt]sx?)$/

/** Router const name without its `Router` / `-router` suffix (`envelopeRouter` -> `envelope`). */
export const trpcRouterStem = (raw: string): string =>
  raw.replace(/Router$/, '').replace(/[-_](?:router|routes?)$/i, '')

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

function routerEdgesOf(rel: string, text: string, routers: Set<string>, out: RouterEdge[]): void {
  const sf = ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, false)
  const visit = (n: ts.Node): void => {
    if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer) {
      const init = n.initializer
      if (ts.isCallExpression(init) && ROUTER_CALLEE_RE.test(init.expression.getText(sf))) {
        const arg = init.arguments[0]
        if (arg && ts.isObjectLiteralExpression(arg)) {
          routers.add(n.name.text)
          collectEntries(arg, n.name.text, '', out)
        }
      }
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
}

/**
 * Map every split-file mounted tRPC procedure identifier to its dotted procedure path. A router mounted by no other
 * router is a root when it mounts routers itself (paths start at its keys), else it is prefixed by its stem.
 */
export function collectTrpcRouterKeys(
  files: readonly { readonly rel: string; readonly text: string }[],
): ReadonlyMap<string, string> {
  const edges: RouterEdge[] = []
  const routers = new Set<string>()
  for (const f of files) {
    if (TS_EXT_RE.test(f.rel) && ROUTER_TEXT_RE.test(f.text))
      routerEdgesOf(f.rel, f.text, routers, edges)
  }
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
        ? parents.flatMap(e => prefixesOf(e.router, next).map(p => `${p}${e.key}.`))
        : [mountsRouter.has(router) ? '' : `${trpcRouterStem(router)}.`]
    prefixMemo.set(router, res)
    return res
  }
  const paths = new Map<string, Set<string>>()
  for (const e of edges) {
    if (routers.has(e.ident)) continue
    for (const p of prefixesOf(e.router, new Set())) {
      paths.set(e.ident, (paths.get(e.ident) ?? new Set()).add(`${p}${e.key}`))
    }
  }
  const out = new Map<string, string>()
  for (const [ident, set] of paths) if (set.size === 1) out.set(ident, [...set][0]!)
  return out
}
