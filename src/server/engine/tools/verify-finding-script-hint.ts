/**
 * Mode-D `verify_finding({ script })` oracle routing hint. An explicit `oracle` arg is always mapped faithfully by
 * the caller; when it is omitted, the script's own `<ctx>.prove.<method>({ vulnClass: '<literal>' })` (or
 * `<ctx>.prove_access_boundary(...)`) declaration (e.g. `ctx.prove.isolation({ vulnClass: 'bfla' })` ->
 * `intra_tenant_rbac_bfla` with host role premises, or a `csrf` proof -> the csrf oracle) routes the script-proof
 * adjudication instead of the blanket cross-tenant `tenancy_canary` default; a vulnClass-less
 * `ctx.prove.injection(...)` routes to its `compute_expr` oracle, a vulnClass-less `ctx.prove.booleanDiff(...)` to
 * `sqli_boolean` and a vulnClass-less `ctx.prove.timingDiff(...)` (or `booleanDiff({ mode: 'timing' })`) to
 * `blind_time_sqli`. Parser-only AST scan (no typechecker, no regex); routing only — the kernel still decides every
 * verdict and fails closed without its premises.
 */
import ts from 'typescript'

/** Legacy single-call boundary proofs (`ctx.prove_access_boundary` / `ctx.proveAccessBoundary`) declare a vulnClass too. */
const ACCESS_BOUNDARY_METHODS: ReadonlySet<string> = new Set([
  'prove_access_boundary',
  'proveAccessBoundary',
])

/** `expressionFamily` literal of a vulnClass-less `ctx.prove.injection` call -> its `compute_expr` oracle id. */
const INJECTION_FAMILY_ORACLE: Readonly<Record<string, string>> = Object.freeze({
  ssti: 'ssti',
  cmdi: 'cmdi',
  command_injection: 'cmdi',
  expression: 'code_eval',
  code_eval: 'code_eval',
})

/** vulnClass-less host-minted differential proofs -> the oracle whose custody kernel settles them. */
const DIFFERENTIAL_METHOD_ORACLE: Readonly<Record<string, string>> = Object.freeze({
  booleanDiff: 'sqli_boolean',
  timingDiff: 'blind_time_sqli',
})

/**
 * Mode D: the string `vulnClass` a script passes to `<ctx>.prove.<method>({ vulnClass })` (first call wins). A
 * `<ctx>.prove.injection(...)` call without one is a host-minted compute-expression proof, so it routes to the
 * `compute_expr` oracle its `expressionFamily` names (`ssti` by default, the host handler's own default family); a
 * vulnClass-less `booleanDiff` / `timingDiff` call routes to its query_differential / timing_dose oracle.
 */
export function scriptProveVulnClass(script: string): string | undefined {
  let injectionOracle: string | undefined // first vulnClass-less host-minted proof's oracle
  const find = (node: ts.Node): string | undefined => {
    if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression)) {
      const target = node.expression.expression,
        arg = node.arguments[0]
      const method = node.expression.name.text
      const isProve =
        (ts.isPropertyAccessExpression(target) && target.name.text === 'prove') ||
        ACCESS_BOUNDARY_METHODS.has(method)
      const literals = new Map<string, string>()
      for (const p of isProve && arg && ts.isObjectLiteralExpression(arg) ? arg.properties : []) {
        if (!ts.isPropertyAssignment(p) || !ts.isStringLiteralLike(p.initializer)) continue
        const key = ts.isIdentifier(p.name) || ts.isStringLiteral(p.name) ? p.name.text : ''
        if (key && p.initializer.text.trim()) literals.set(key, p.initializer.text.trim())
      }
      const declared = literals.get('vulnClass')
      if (declared) return declared
      if (
        isProve &&
        injectionOracle === undefined &&
        Object.hasOwn(DIFFERENTIAL_METHOD_ORACLE, method)
      )
        injectionOracle =
          DIFFERENTIAL_METHOD_ORACLE[
            literals.get('mode')?.toLowerCase() === 'timing' ? 'timingDiff' : method
          ]!
      if (isProve && method === 'injection' && injectionOracle === undefined) {
        const family = (literals.get('expressionFamily') ?? '').toLowerCase()
        injectionOracle = Object.hasOwn(INJECTION_FAMILY_ORACLE, family)
          ? INJECTION_FAMILY_ORACLE[family]!
          : 'ssti'
      }
    }
    return ts.forEachChild(node, find)
  }
  return (
    find(ts.createSourceFile('verify-script.ts', script, ts.ScriptTarget.Latest, false)) ??
    injectionOracle
  )
}
