#!/usr/bin/env node
/**
 * C8-S6 principal-topology AST guard (hermetic, read-only, <100ms).
 *
 * The matrix sweep resolves victim / intra-tenant / cross-tenant actors ONLY through the N-tenant x M-role
 * `PrincipalTopologyGraph` (`src/server/engine/principal-topology.ts`). This guard fails closed when the
 * hardcoded 2-tenant singleton resolver class creeps back into the guarded files:
 *
 *   R1 tenant-label literal    — a synthetic tenant handle literal (`org-a`, `tenant_b`, `team-1`, ...) anywhere in a
 *                                guarded file; the only allowance is the `SYNTHETIC_FALLBACK_PERSONAS` data table in
 *                                `principal-topology.ts` (hermetic planning without principals; never a preference).
 *   R2 tenant literal compare  — `<x>.tenant ==/!= '<literal>'` (or `victimTenant`/`attackerTenant`) against anything but
 *                                the normalization sentinels (`''`, `public`, `unresolved`, `anon`, `anonymous`).
 *   R3 role literal preference — `<x>.role ==/!= '<literal>'` against anything but `anon` (roles are opaque; order comes
 *                                only from the injected ranker).
 *   R4 local victim resolver   — a function/const named `select|resolve|pick|choose` + `VictimTenant` outside the graph.
 *   R5 wiring                  — `matrix-sweep.ts` and `matrix-sweep-confirm.ts` must route through
 *                                `buildMatrixSweepTopology` / `buildPrincipalTopologyGraph`.
 *
 * Exit 0 clean, 1 on any violation.   node scripts/check-principal-topology.ts [--json]
 */
import { existsSync, readFileSync } from 'node:fs'
import { relative, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ts from 'typescript'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))

export const TOPOLOGY_MODULE = 'src/server/engine/principal-topology.ts'
export const GUARDED_FILES: readonly string[] = Object.freeze([
  TOPOLOGY_MODULE,
  'src/server/engine/autorize-replay.ts',
  'src/server/engine/autorize-confirm.ts',
])
/** Files that must consume the graph (R5) and the call names that count as wiring. */
const WIRING_REQUIRED: Readonly<Record<string, readonly string[]>> = Object.freeze({
  'src/server/engine/autorize-replay.ts': ['resolveMatrixSweepActors', 'buildPrincipalTopologyGraph', 'buildMatrixSweepTopology'],
  'src/server/engine/autorize-confirm.ts': ['resolveMatrixSweepActors', 'buildMatrixSweepTopology', 'buildPrincipalTopologyGraph'],
})
const FIXTURE_ALLOWANCE = 'SYNTHETIC_FALLBACK_PERSONAS'
const TENANT_LABEL_RE = /^(?:org|organization|tenant|team|workspace|company|account)[-_ ]?(?:[a-z]|\d{1,2})$/i
const TENANT_SENTINELS: ReadonlySet<string> = new Set(['', 'public', 'unresolved', 'anon', 'anonymous'])
const ROLE_SENTINELS: ReadonlySet<string> = new Set(['anon'])
const TENANT_PROPS: ReadonlySet<string> = new Set(['tenant', 'victimTenant', 'attackerTenant'])
const LOCAL_RESOLVER_RE = /^(?:select|resolve|pick|choose)VictimTenant$/
const EQUALITY_OPS: ReadonlySet<ts.SyntaxKind> = new Set([ts.SyntaxKind.EqualsEqualsEqualsToken, ts.SyntaxKind.ExclamationEqualsEqualsToken, ts.SyntaxKind.EqualsEqualsToken, ts.SyntaxKind.ExclamationEqualsToken])

export type PrincipalTopologyRule = 'tenant_label_literal' | 'tenant_literal_compare' | 'role_literal_preference' | 'local_victim_resolver' | 'unwired_topology'
export interface PrincipalTopologyViolation { readonly file: string; readonly line: number; readonly rule: PrincipalTopologyRule; readonly detail: string }

const stringValue = (n: ts.Node): string | null => (ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n) ? n.text : null)
const accessedName = (n: ts.Node): string | null => {
  if (ts.isPropertyAccessExpression(n)) return n.name.text
  if (ts.isElementAccessExpression(n)) return stringValue(n.argumentExpression)
  if (ts.isIdentifier(n)) return n.text
  return null
}

function insideFixtureAllowance(node: ts.Node): boolean {
  for (let cur: ts.Node | undefined = node.parent; cur; cur = cur.parent) if (ts.isVariableDeclaration(cur) && ts.isIdentifier(cur.name) && cur.name.text === FIXTURE_ALLOWANCE) return true
  return false
}

/** Pure scan of one source text. `file` is repo-relative (selects the fixture allowance + wiring requirement). */
export function scanPrincipalTopologySource(file: string, source: string): PrincipalTopologyViolation[] {
  const sf = ts.createSourceFile(file, source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  const out: PrincipalTopologyViolation[] = [], calls = new Set<string>(), isTopology = file === TOPOLOGY_MODULE
  const lineOf = (n: ts.Node): number => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
  const push = (n: ts.Node, rule: PrincipalTopologyRule, detail: string): void => { out.push({ file, line: lineOf(n), rule, detail }) }
  const visit = (node: ts.Node): void => {
    const lit = stringValue(node)
    if (lit !== null && TENANT_LABEL_RE.test(lit.trim()) && !(isTopology && insideFixtureAllowance(node))) push(node, 'tenant_label_literal', `synthetic tenant handle literal '${lit}'`)
    if (ts.isBinaryExpression(node) && EQUALITY_OPS.has(node.operatorToken.kind)) {
      for (const [side, other] of [[node.left, node.right], [node.right, node.left]] as const) {
        const prop = accessedName(side), value = stringValue(other)
        if (prop === null || value === null) continue
        if (TENANT_PROPS.has(prop) && !TENANT_SENTINELS.has(value.trim().toLowerCase())) push(node, 'tenant_literal_compare', `${prop} compared to literal '${value}'`)
        if (prop === 'role' && !ROLE_SENTINELS.has(value.trim().toLowerCase())) push(node, 'role_literal_preference', `role compared to literal '${value}' (roles are opaque; rank via the injected ranker)`)
      }
    }
    if (!isTopology && (ts.isFunctionDeclaration(node) || ts.isVariableDeclaration(node)) && node.name && ts.isIdentifier(node.name) && LOCAL_RESOLVER_RE.test(node.name.text)) push(node, 'local_victim_resolver', `local victim-tenant resolver '${node.name.text}' (use PrincipalTopologyGraph)`)
    if (ts.isCallExpression(node)) { const callee = accessedName(node.expression); if (callee) calls.add(callee) }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  const wiring = WIRING_REQUIRED[file]
  if (wiring && !wiring.some(name => calls.has(name))) out.push({ file, line: 1, rule: 'unwired_topology', detail: `must resolve actors through ${wiring.join(' / ')}` })
  return out
}

export function checkPrincipalTopology(root: string = REPO_ROOT, files: readonly string[] = GUARDED_FILES): { ok: boolean; violations: PrincipalTopologyViolation[]; scanned: number } {
  const violations: PrincipalTopologyViolation[] = []
  let scanned = 0
  for (const rel of files) {
    const abs = resolve(root, rel)
    if (!existsSync(abs)) { violations.push({ file: rel, line: 0, rule: 'unwired_topology', detail: 'guarded file missing' }); continue }
    scanned += 1
    violations.push(...scanPrincipalTopologySource(relative(root, abs).split('\\').join('/'), readFileSync(abs, 'utf8')))
  }
  return { ok: violations.length === 0, violations, scanned }
}

/** CLI entry; exported so `scripts/run-static-checks.ts` runs it in-process (returns the exit code, never exits). */
export function main(argv: string[] = process.argv.slice(2)): number {
  const report = checkPrincipalTopology()
  if (argv.includes('--json')) console.log(JSON.stringify(report, null, 2))
  else if (report.ok) console.log(`check-principal-topology: PASS (${report.scanned} files; matrix sweep actors resolve only through PrincipalTopologyGraph)`)
  else {
    console.error(`check-principal-topology: FAIL — ${report.violations.length} violation(s)`)
    for (const v of report.violations) console.error(`  ${v.file}:${v.line} [${v.rule}] ${v.detail}`)
  }
  return report.ok ? 0 : 1
}

const isMain = process.argv[1] !== undefined && import.meta.url === pathToFileURL(resolve(process.argv[1])).href
if (isMain) process.exitCode = main()
