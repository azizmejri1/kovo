#!/usr/bin/env node
/**
 * C29-LATENCY S6 single-source turn-budget AST check (parser-only `ts.createSourceFile`, <100ms) over
 * `src/server/engine/**` (minus tests). The swarm's global turn ceiling has ONE resolver, `resolveSwarmGlobalTurnCeiling`
 * in `option7-coordinator.ts`, shared by the v9 turn driver and the coordinator's CAM pool share. Fails closed on:
 *   1. `primitive-call-outside-resolver`: a window/turn primitive (PRIMITIVES) called outside that resolver's body;
 *   2. `opaque-option-bag` / `missing-required-key` / `divergent-option-bag`: a resolver call whose option bag is not an
 *      object literal, omits REQUIRED_KEYS (`maxDurationMs`, ...), or differs in keys from another call site;
 *   3. `adhoc-turn-budget`: a `maxGlobalTurns` / `maxTotalTurns` binding whose value is not the resolver, a pass-through,
 *      or a registered budget table (imported from `run-safety-budgets` / `core/budgets/`), clamped only by literals.
 * Usage: node scripts/check-budget-single-source.ts [--json] [--root <dir>]
 * Exit: 0 clean, 1 violations (one `file:line:col [rule] detail` per line), 2 unreadable tree.
 */
import { readdirSync, readFileSync } from 'node:fs'
import { join, relative, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ts from 'typescript'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
export const SCAN_DIR = 'src/server/engine'
export const CANONICAL_FILE = 'src/server/engine/option7-coordinator.ts'
export const CANONICAL_FN = 'resolveSwarmGlobalTurnCeiling'
const PRIMITIVES = new Set([
  'resolveSwarmTurnWindow',
  'resolveSwarmTurnWindowWith',
  'resolveV9GlobalTurnBudget',
])
for (const name of [
  'resolveV9GlobalTurnBudgetWith',
  'resolveRunTurnBudget',
  'resolveMaxGlobalTurns',
])
  PRIMITIVES.add(name)
const BUDGET_NAMES = new Set(['maxGlobalTurns', 'maxTotalTurns'])
export const REQUIRED_KEYS = ['maxDurationMs', 'deadlineMs', 'nowMs'] as const
const BUDGET_MODULE_RE = /(?:^|\/)(?:run-safety-budgets(?:\.ts)?|core\/budgets\/[\w.-]+)$/
const TEST_FILE_RE = /\.test\.tsx?$/
const SOURCE_RE = /\.tsx?$/

interface Located {
  readonly file: string
  readonly line: number
  readonly col: number
}
export interface BudgetViolation extends Located {
  readonly rule: string
  readonly detail: string
}
type BagSite = Located & { readonly keys: ReadonlySet<string> }

const listSources = (dir: string): string[] =>
  readdirSync(dir, { recursive: true, encoding: 'utf8' })
    .filter(name => SOURCE_RE.test(name) && !TEST_FILE_RE.test(name))
    .map(name => join(dir, name))
    .sort()

const WRAPPERS = [
  ts.isParenthesizedExpression,
  ts.isAsExpression,
  ts.isNonNullExpression,
  ts.isSatisfiesExpression,
]
const unwrap = (e: ts.Expression): ts.Expression =>
  WRAPPERS.some(is => is(e)) ? unwrap((e as ts.AsExpression).expression) : e

const calleeName = (call: ts.CallExpression): string | undefined => {
  const callee = unwrap(call.expression)
  if (ts.isIdentifier(callee)) return callee.text
  return ts.isPropertyAccessExpression(callee) ? callee.name.text : undefined
}

const propName = (name: ts.PropertyName | ts.BindingName | undefined): string | undefined =>
  name && (ts.isIdentifier(name) || ts.isStringLiteral(name)) ? name.text : undefined

/** Keys an option-bag literal declares, following `...(cond ? { k } : {})` spreads; `null` when not statically known. */
function bagKeys(expr: ts.Expression): Set<string> | null {
  const e = unwrap(expr)
  const parts = ts.isConditionalExpression(e)
    ? [bagKeys(e.whenTrue), bagKeys(e.whenFalse)]
    : ts.isObjectLiteralExpression(e)
      ? e.properties.map(p =>
          ts.isSpreadAssignment(p) ? bagKeys(p.expression) : new Set([propName(p.name) ?? '']),
        )
      : [null]
  const keys = new Set<string>()
  for (const part of parts) {
    if (part === null || part.has('')) return null
    for (const k of part) keys.add(k)
  }
  return keys
}

/** Root identifier of `A.b.c` / `A['b']`. */
function rootIdentifier(e: ts.Expression): ts.Identifier | undefined {
  let cur = unwrap(e)
  while (ts.isPropertyAccessExpression(cur) || ts.isElementAccessExpression(cur))
    cur = unwrap(cur.expression)
  return ts.isIdentifier(cur) ? cur : undefined
}

/** True when `expr` derives a turn budget from the canonical resolver, a pass-through, or a registered budget table. */
function isSourced(expr: ts.Expression, budgetImports: ReadonlySet<string>): boolean {
  const e = unwrap(expr)
  if (ts.isCallExpression(e)) {
    const name = calleeName(e)
    if (name === CANONICAL_FN) return true
    if (name === 'max' || name === 'min') {
      const sourced = e.arguments.filter(a => isSourced(a, budgetImports))
      const literals = e.arguments.filter(a => ts.isNumericLiteral(unwrap(a)))
      return sourced.length > 0 && sourced.length + literals.length === e.arguments.length
    }
    return false
  }
  if (ts.isIdentifier(e)) return BUDGET_NAMES.has(e.text)
  if (ts.isPropertyAccessExpression(e)) {
    if (BUDGET_NAMES.has(e.name.text)) return true
    if (e.name.text === 'maxTurns' && ts.isCallExpression(unwrap(e.expression))) {
      return isSourced(e.expression, budgetImports)
    }
    const root = rootIdentifier(e)
    return root !== undefined && budgetImports.has(root.text)
  }
  const fallbackOps = [ts.SyntaxKind.QuestionQuestionToken, ts.SyntaxKind.BarBarToken]
  if (ts.isBinaryExpression(e) && fallbackOps.includes(e.operatorToken.kind)) {
    return isSourced(e.left, budgetImports) && isSourced(e.right, budgetImports)
  }
  if (ts.isConditionalExpression(e))
    return isSourced(e.whenTrue, budgetImports) && isSourced(e.whenFalse, budgetImports)
  return false
}

/** Name + bound value of a budget-named variable / parameter / property / assignment (value `undefined` = none). */
function budgetBinding(node: ts.Node): readonly [string, ts.Expression | undefined] | undefined {
  let name: string | undefined
  let value: ts.Expression | undefined
  if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
    const left = unwrap(node.left)
    name = ts.isPropertyAccessExpression(left)
      ? left.name.text
      : ts.isIdentifier(left)
        ? left.text
        : undefined
    value = node.right
  } else if (
    ts.isVariableDeclaration(node) ||
    ts.isParameter(node) ||
    ts.isPropertyAssignment(node) ||
    ts.isPropertyDeclaration(node)
  ) {
    name = propName(node.name)
    value = node.initializer
  }
  return name !== undefined && BUDGET_NAMES.has(name) ? [name, value] : undefined
}

function budgetImportsOf(sf: ts.SourceFile): Set<string> {
  const names = new Set<string>()
  for (const st of sf.statements) {
    if (!ts.isImportDeclaration(st) || !ts.isStringLiteral(st.moduleSpecifier)) continue
    if (!BUDGET_MODULE_RE.test(st.moduleSpecifier.text)) continue
    const bindings = st.importClause?.namedBindings
    if (bindings && ts.isNamedImports(bindings))
      for (const el of bindings.elements) names.add(el.name.text)
  }
  return names
}

function scanFile(rel: string, text: string, out: BudgetViolation[], sites: BagSite[]): boolean {
  const sf = ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  const budgetImports = budgetImportsOf(sf)
  let canonicalDefined = false
  const loc = (node: ts.Node): Located => {
    const pos = sf.getLineAndCharacterOfPosition(node.getStart(sf))
    return { file: rel, line: pos.line + 1, col: pos.character + 1 }
  }
  const at = (node: ts.Node, rule: string, detail: string): number =>
    out.push({ ...loc(node), rule, detail })
  const checkValue = (node: ts.Node, name: string, value: ts.Expression | undefined): void => {
    if (value !== undefined && !isSourced(value, budgetImports)) {
      at(
        node,
        'adhoc-turn-budget',
        `\`${name}\` is recomputed locally; derive it from ${CANONICAL_FN}() or pass it through`,
      )
    }
  }
  const visit = (node: ts.Node, inCanonical: boolean): void => {
    let inside = inCanonical
    const isCanonicalDecl =
      (ts.isFunctionDeclaration(node) && node.name?.text === CANONICAL_FN) ||
      (ts.isVariableDeclaration(node) &&
        propName(node.name) === CANONICAL_FN &&
        node.initializer !== undefined)
    if (isCanonicalDecl) {
      if (rel === CANONICAL_FILE) {
        canonicalDefined = true
        inside = true
      } else
        at(node, 'duplicate-resolver', `${CANONICAL_FN} may only be defined in ${CANONICAL_FILE}`)
    }
    if (ts.isCallExpression(node)) {
      const name = calleeName(node)
      if (name !== undefined && PRIMITIVES.has(name) && !inside) {
        at(
          node,
          'primitive-call-outside-resolver',
          `${name}() must only be called inside ${CANONICAL_FN}()`,
        )
      }
      if (name === CANONICAL_FN) {
        const arg = node.arguments[0]
        const keys = arg === undefined ? null : bagKeys(arg)
        if (keys === null)
          at(node, 'opaque-option-bag', `${CANONICAL_FN}() needs an object-literal option bag`)
        else {
          const missing = REQUIRED_KEYS.filter(k => !keys.has(k))
          if (missing.length > 0)
            at(
              node,
              'missing-required-key',
              `${CANONICAL_FN}() option bag omits ${missing.join(', ')}`,
            )
          sites.push({ ...loc(node), keys })
        }
      }
    }
    const binding = budgetBinding(node)
    if (binding) checkValue(node, binding[0], binding[1])
    if (
      ts.isBindingElement(node) &&
      ts.isIdentifier(node.name) &&
      BUDGET_NAMES.has(node.name.text)
    ) {
      const fromBudgetKey = BUDGET_NAMES.has(propName(node.propertyName) ?? node.name.text)
      if (node.initializer !== undefined) checkValue(node, node.name.text, node.initializer)
      else if (!fromBudgetKey)
        checkValue(
          node,
          node.name.text,
          ts.walkUpBindingElementsAndPatterns(node).initializer ?? node.name,
        )
    }
    ts.forEachChild(node, child => visit(child, inside))
  }
  visit(sf, false)
  return canonicalDefined
}

/** Scan `<root>/src/server/engine/**`; returns every violation in deterministic `file:line` order. */
export function checkBudgetSingleSource(root: string): {
  violations: BudgetViolation[]
  scanned: number
  parsed: number
} {
  const files = listSources(join(root, SCAN_DIR))
  const [violations, sites]: [BudgetViolation[], BagSite[]] = [[], []]
  let [parsed, canonicalDefined] = [0, false]
  const needle = new RegExp(`${[...PRIMITIVES, ...BUDGET_NAMES, CANONICAL_FN].join('|')}`)
  for (const abs of files) {
    const rel = relative(root, abs).split('\\').join('/')
    const text = readFileSync(abs, 'utf8')
    if (rel !== CANONICAL_FILE && !needle.test(text)) continue
    parsed += 1
    if (scanFile(rel, text, violations, sites)) canonicalDefined = true
  }
  if (!canonicalDefined) {
    const detail = `${CANONICAL_FN} not defined`
    violations.push({
      file: CANONICAL_FILE,
      line: 1,
      col: 1,
      rule: 'canonical-resolver-missing',
      detail,
    })
  }
  const union = new Set(sites.flatMap(s => [...s.keys]))
  for (const s of sites) {
    const missing = [...union].filter(k => !s.keys.has(k)).sort()
    const detail = `option bag lacks ${missing.join(', ')} passed by other call sites`
    if (missing.length > 0)
      violations.push({
        file: s.file,
        line: s.line,
        col: s.col,
        rule: 'divergent-option-bag',
        detail,
      })
  }
  violations.sort(
    (a, b) =>
      a.file.localeCompare(b.file) ||
      a.line - b.line ||
      a.col - b.col ||
      (a.rule < b.rule ? -1 : 1),
  )
  return { violations, scanned: files.length, parsed }
}

/** CLI entry; exported so `scripts/run-static-checks.ts` runs it in-process (returns the exit code). */
export function main(argv: string[] = process.argv.slice(2)): number {
  const rootIdx = argv.indexOf('--root')
  const root =
    rootIdx >= 0 && argv[rootIdx + 1] !== undefined ? resolve(argv[rootIdx + 1]!) : REPO_ROOT
  const t0 = performance.now()
  try {
    const report = checkBudgetSingleSource(root)
    const ms = Math.round(performance.now() - t0)
    if (argv.includes('--json')) console.log(JSON.stringify({ ...report, ms }, null, 2))
    for (const v of report.violations)
      console.error(`  ${v.file}:${v.line}:${v.col} [${v.rule}] ${v.detail}`)
    const summary = `${report.scanned} files, ${report.parsed} parsed, ${ms}ms`
    if (report.violations.length > 0) {
      console.error(
        `check-budget-single-source: FAIL — ${report.violations.length} violation(s) (${summary})`,
      )
      return 1
    }
    console.log(`check-budget-single-source: PASS (${summary})`)
    return 0
  } catch (err) {
    console.error(
      `check-budget-single-source: FAIL — ${err instanceof Error ? err.message : String(err)}`,
    )
    return 2
  }
}

const isMain =
  process.argv[1] !== undefined && import.meta.url === pathToFileURL(resolve(process.argv[1])).href
if (isMain) process.exitCode = main()
