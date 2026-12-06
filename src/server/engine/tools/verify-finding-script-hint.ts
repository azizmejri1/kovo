/**
 * Mode-D `verify_finding({ script })` oracle routing hint. An explicit `oracle` arg is always mapped faithfully by
 * the caller; when it is omitted, the script's own `<ctx>.prove.<method>({ vulnClass: '<literal>' })` (or `<ctx>.prove_access_boundary(...)`) declaration
 * (e.g. `ctx.prove.isolation({ vulnClass: 'bfla' })` -> `intra_tenant_rbac_bfla` with host role premises, or a
 * `csrf` proof -> the csrf oracle) routes the script-proof adjudication instead of the blanket cross-tenant
 * `tenancy_canary` default. Parser-only AST scan (no typechecker, no regex); routing only — the kernel still
 * decides every verdict and fails closed without its premises.
 */
import ts from 'typescript'

/** Legacy single-call boundary proofs (`ctx.prove_access_boundary` / `ctx.proveAccessBoundary`) declare a vulnClass too. */
const ACCESS_BOUNDARY_METHODS: ReadonlySet<string> = new Set([
  'prove_access_boundary',
  'proveAccessBoundary',
])

/** Mode D: the string `vulnClass` a script passes to `<ctx>.prove.<method>({ vulnClass })` (first call wins). */
export function scriptProveVulnClass(script: string): string | undefined {
  const find = (node: ts.Node): string | undefined => {
    if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression)) {
      const target = node.expression.expression,
        arg = node.arguments[0]
      const isProve =
        (ts.isPropertyAccessExpression(target) && target.name.text === 'prove') ||
        ACCESS_BOUNDARY_METHODS.has(node.expression.name.text)
      for (const p of isProve && arg && ts.isObjectLiteralExpression(arg) ? arg.properties : []) {
        if (!ts.isPropertyAssignment(p) || !ts.isStringLiteralLike(p.initializer)) continue
        const key = ts.isIdentifier(p.name) || ts.isStringLiteral(p.name) ? p.name.text : ''
        if (key === 'vulnClass' && p.initializer.text.trim()) return p.initializer.text.trim()
      }
    }
    return ts.forEachChild(node, find)
  }
  return find(ts.createSourceFile('verify-script.ts', script, ts.ScriptTarget.Latest, false))
}
