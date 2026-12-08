#!/usr/bin/env node
/**
 * No-Arbitrary-Caps AST Guard + Monotone Ratchet (Council 7, zero-arbitrary-caps).
 *
 * Fast (<2s), parser-only (`ts.createSourceFile`, no typechecker) scan over `src/server/**\/*.ts`, excluding the
 * confirmation kernel (`src/server/kernel/**`) and tests (`*.test.ts`, `*.spec.ts`, `*.d.ts`, `__tests__/`).
 * Frontier work must be bounded by PHYSICAL guards (bytes / ms / USD / requests / rps / depth / concurrency) that
 * spill and account for the tail (`boundedTake` + `FrontierLedger` in `src/server/engine/frontier-ledger.ts`),
 * never by an arbitrary item count that silently drops it. Four rules:
 *
 *   - `ARBITRARY-SLICE` (a) — `.slice(0, <numeric literal>)` or a single-argument `.splice(<numeric literal>)` on a
 *     receiver not provably a string (string literals / templates, `String(..)`, `JSON.stringify(..)`, string-method
 *     chains, and same-file `string`-typed / string-initialized bindings, params, properties and functions are
 *     recognized as strings and skipped).
 *   - `COUNT-CAP-CONST` (b) — a `const` named `MAX_*` / `DEFAULT_*` / `*_CAP` / `TOP_N*` / `topN*` initialized with a
 *     numeric literal outside `src/server/run-safety-budgets.ts`. Names carrying a physical unit token
 *     (`_BYTES`, `_MS`, `_USD`, `_REQUESTS`, `_RPS`, `_DEPTH`, `_CONCURRENCY`) are allowed.
 *   - `UNPAGED-STORE-READ` (c) — `resolvePageLimit(_, <numeric literal>)`, or a `listEndpoints` / `listFacts` /
 *     `searchExchanges` call whose options are not an object literal carrying `offset`, outside the route layer
 *     (`src/server/routes/**`, and its current home `src/server/app/rpc/**`). Pure `...args` forwarders are skipped.
 *   - `WORDLIST-REGEX` (d) — in `src/server/engine/**` and `src/server/discovery/**`, a regex literal or
 *     `RegExp('..')` with a single alternation holding > 6 bare words.
 *
 * `scripts/**\/*.{ts,mjs}` (minus this checker and tests) is a second ratcheted scope holding rule (b) only, with the
 * name set widened to `*_LIMIT` and TTL names (`*_TTL_*`, never physical): briefs and tooling must not invent count /
 * TTL / LOC hard caps either (`NO-ARBITRARY-CAPS-PROPOSALS`, AGENTS.md); prefer structural invariants + telemetry.
 *
 * Exemptions for (a)-(c): a `// kovo-cap: physical:<GUARD_ID>` or `// kovo-cap: render:<reason>` comment on the hit's
 * line(s) or in the contiguous comment block directly above it. Calls to `boundedTake(..)` never match (a).
 *
 * Ratchet (`scripts/arbitrary-caps-baseline.json`): per-file, per-rule counts move DOWN only. A new hit in a file
 * absent from the baseline, or any per-rule count above its baseline, fails (exit 1); decreases pass and are
 * reported as lowerable. `--update-baseline` rewrites the baseline downward and refuses increases unless
 * `--force-init` (initial bootstrap only). The baseline's `scopes` lists the ratcheted scan roots (absent = `src/server`);
 * files under a scope the base baseline does not list yet are bootstrapped once, then move down only.
 *
 * Render-exemption blind-spot audit (`--audit-render-exemptions`, diagnostic; `--strict-render` makes hits fail).
 * Inventories what the ratchet cannot see, without changing the default gate verdict:
 *   - `RENDER-NOT-LANE`    — a `// kovo-cap: render:<reason>` not of the form `render:lane=<id>`;
 *   - `EVASIVE-CAP-CONST`  — a numeric `*_PER_*` / `*_MAX` / `*_MAX_*` const the `MAX_*`/`DEFAULT_*` prefix rule misses;
 *   - `INLINE-MIN-CLAMP`   — `Math.min(<literal >= 2>, ..)` concurrency / render clamps in `src/server/engine/**`.
 * Only `physical:<GUARD_ID>` or `render:lane=<id>` annotations exempt EVASIVE-CAP-CONST / INLINE-MIN-CLAMP hits.
 *
 * Usage:
 *   node scripts/check-no-arbitrary-caps.ts [--root <repo>] [--baseline <file>] [--json] [--verbose]
 *   node scripts/check-no-arbitrary-caps.ts --update-baseline [--force-init]
 *   node scripts/check-no-arbitrary-caps.ts --audit-render-exemptions [--strict-render] [--json]
 *
 * Exit codes: 0 = PASS, 1 = violations / refused update, 2 = usage/IO error.
 */
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { dirname, join, relative, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import ts from 'typescript'

export type ArbitraryCapRule = 'ARBITRARY-SLICE' | 'COUNT-CAP-CONST' | 'UNPAGED-STORE-READ' | 'WORDLIST-REGEX'
export const ARBITRARY_CAP_RULES: readonly ArbitraryCapRule[] = ['ARBITRARY-SLICE', 'COUNT-CAP-CONST', 'UNPAGED-STORE-READ', 'WORDLIST-REGEX']

export const DEFAULT_BASELINE_REL = 'scripts/arbitrary-caps-baseline.json'
export const SCAN_ROOT_REL = 'src/server'
/** Second scan root: rule (b) only, widened names (`SCRIPT_CAP_NAME_RES`); this checker itself is not scanned. */
export const SCRIPTS_SCAN_ROOT_REL = 'scripts'
export type ScanScope = typeof SCAN_ROOT_REL | typeof SCRIPTS_SCAN_ROOT_REL
export const ARBITRARY_CAP_SCOPES: readonly ScanScope[] = [SCAN_ROOT_REL, SCRIPTS_SCAN_ROOT_REL]
const SCRIPTS_EXCLUDED: readonly string[] = ['check-no-arbitrary-caps.ts']
/** `src/server`-relative prefixes never scanned. */
export const EXCLUDED_PREFIXES: readonly string[] = ['kernel/']
/** `src/server`-relative files where count constants are the point (`COUNT-CAP-CONST` exempt). */
export const BUDGET_FILES: ReadonlySet<string> = new Set(['run-safety-budgets.ts'])
/** `src/server`-relative route-layer prefixes (`UNPAGED-STORE-READ` exempt). */
export const ROUTE_LAYER_PREFIXES: readonly string[] = ['routes/', 'app/rpc/']
/** `src/server`-relative prefixes where `WORDLIST-REGEX` applies. */
export const WORDLIST_REGEX_PREFIXES: readonly string[] = ['engine/', 'discovery/']
export const PHYSICAL_UNIT_TOKENS: ReadonlySet<string> = new Set(['BYTES', 'MS', 'USD', 'REQUESTS', 'RPS', 'DEPTH', 'CONCURRENCY'])
export const STORE_READ_OPTIONS_INDEX: ReadonlyMap<string, number> = new Map([['listEndpoints', 1], ['listFacts', 1], ['searchExchanges', 2]])
/** A single alternation with MORE than this many bare words is a word list. */
export const WORDLIST_MAX_BARE_WORDS = 6

const COUNT_CAP_NAME_RES: readonly RegExp[] = [/^MAX_[A-Z0-9_]+$/, /^DEFAULT_[A-Z0-9_]+$/, /^[A-Z][A-Z0-9_]*_CAP$/, /^TOP_?N(?:_[A-Z0-9_]+)?$/, /^topN(?:[A-Z]\w*)?$/]
/** `scripts/` only: `*_LIMIT` counts and TTL hard-fails (a TTL is a cap even in `_MS`, so it never gets the unit pass). */
const SCRIPT_CAP_NAME_RES: readonly RegExp[] = [/^[A-Z][A-Z0-9_]*_LIMIT$/]
const TTL_NAME_RE = /^(?:[A-Z][A-Z0-9_]*_)?TTL(?:_[A-Z0-9_]+)?$/
const ANNOTATION_RE = /kovo-cap:\s*(physical|render):(\S*)/
const GUARD_ID_RE = /^[A-Za-z][A-Za-z0-9_.:-]*$/
const BARE_WORD_RE = /^[A-Za-z][A-Za-z_-]{2,}$/
/** RFC 9110 / 5789 method tokens are wire grammar, not domain vocabulary: never counted toward a word list. */
const HTTP_METHOD_TOKENS: ReadonlySet<string> = new Set(['get', 'head', 'post', 'put', 'delete', 'connect', 'options', 'trace', 'patch'])
const SKIP_FILE_RE = /(?:\.test|\.spec)\.[^./\\]+$|\.d\.ts$/i
const scopeExts = (scope: ScanScope): RegExp => (scope === SCAN_ROOT_REL ? /\.ts$/ : /\.(?:ts|mjs)$/)

/** Methods whose result is a string regardless of receiver (or whose receiver must already be a string). */
const STRING_RESULT_METHODS: ReadonlySet<string> = new Set([
  'trim', 'trimStart', 'trimEnd', 'toLowerCase', 'toUpperCase', 'toLocaleLowerCase', 'toLocaleUpperCase', 'replace', 'replaceAll',
  'padStart', 'padEnd', 'normalize', 'toString', 'toFixed', 'toPrecision', 'toExponential', 'join', 'substring', 'substr', 'repeat',
  'charAt', 'toISOString', 'toUTCString', 'toDateString', 'toLocaleString', 'stringify', 'digest', 'readFileSync', 'encodeURIComponent',
])
const STRING_RESULT_FUNCTIONS: ReadonlySet<string> = new Set(['String', 'encodeURIComponent', 'decodeURIComponent', 'encodeURI', 'escape', 'randomUUID'])
/** Receiver-preserving methods: string in, string out. */
const STRING_PRESERVING_METHODS: ReadonlySet<string> = new Set(['slice', 'at'])

export interface ArbitraryCapHit {
  readonly rule: ArbitraryCapRule
  /** Repo-relative POSIX path. */
  readonly file: string
  readonly line: number
  readonly excerpt: string
}

export interface ArbitraryCapExemption {
  readonly rule: ArbitraryCapRule
  readonly file: string
  readonly line: number
  readonly kind: 'physical' | 'render'
  readonly detail: string
}

export interface ArbitraryCapBaseline {
  readonly version: 1
  readonly description?: string
  /** Ratcheted scan roots (absent = `[SCAN_ROOT_REL]`, the pre-`scripts/` baseline). */
  readonly scopes?: readonly string[]
  /** Repo-relative POSIX path -> per-rule count (only non-zero rules / files listed). */
  readonly files: Readonly<Record<string, Readonly<Partial<Record<ArbitraryCapRule, number>>>>>
}

export interface ArbitraryCapViolation {
  readonly rule: ArbitraryCapRule | 'MONOTONE-RATCHET' | 'BAD-ANNOTATION'
  readonly file: string
  readonly line: number
  readonly reason: string
}

export interface ArbitraryCapReport {
  readonly ok: boolean
  readonly root: string
  readonly filesScanned: number
  readonly hits: readonly ArbitraryCapHit[]
  readonly exemptions: readonly ArbitraryCapExemption[]
  readonly violations: readonly ArbitraryCapViolation[]
  readonly counts: Readonly<Record<string, Partial<Record<ArbitraryCapRule, number>>>>
  readonly totals: Readonly<Record<ArbitraryCapRule, number>>
  /** Files whose current count is below the baseline (lower it with `--update-baseline`). */
  readonly lowerable: readonly string[]
  readonly durationMs: number
}

// ---------------------------------------------------------------------------------------------------------------
// Per-file scan
// ---------------------------------------------------------------------------------------------------------------

interface FileFacts {
  /** Names with a same-file string type annotation / string initializer / string-returning declaration. */
  readonly stringNames: Set<string>
  /** Names with a same-file array type annotation / array initializer (overrides string inference). */
  readonly arrayNames: Set<string>
}

function unwrap(expr: ts.Expression): ts.Expression {
  let e = expr
  while (ts.isParenthesizedExpression(e) || ts.isNonNullExpression(e) || ts.isSatisfiesExpression(e) || (ts.isAsExpression(e) && e.type.kind !== ts.SyntaxKind.StringKeyword)) e = e.expression
  return e
}

/** Value of a numeric-literal-only expression (`500`, `8 * 1024`, `-1`), else undefined. */
export function numericValue(expr: ts.Expression): number | undefined {
  const e = unwrap(expr)
  if (ts.isNumericLiteral(e)) return Number(e.text)
  if (ts.isPrefixUnaryExpression(e) && (e.operator === ts.SyntaxKind.MinusToken || e.operator === ts.SyntaxKind.PlusToken)) {
    const v = numericValue(e.operand)
    return v === undefined ? undefined : e.operator === ts.SyntaxKind.MinusToken ? -v : v
  }
  if (ts.isBinaryExpression(e)) {
    const l = numericValue(e.left)
    const r = numericValue(e.right)
    if (l === undefined || r === undefined) return undefined
    switch (e.operatorToken.kind) {
      case ts.SyntaxKind.PlusToken: return l + r
      case ts.SyntaxKind.MinusToken: return l - r
      case ts.SyntaxKind.AsteriskToken: return l * r
      case ts.SyntaxKind.SlashToken: return l / r
      case ts.SyntaxKind.AsteriskAsteriskToken: return l ** r
      default: return undefined
    }
  }
  return undefined
}

export const isNumericExpression = (expr: ts.Expression): boolean => numericValue(expr) !== undefined
/** A positive literal count (`.slice(0, -1)` / `.splice(0)` are structural, not caps). */
const isPositiveCount = (expr: ts.Expression): boolean => (numericValue(expr) ?? 0) > 0

function typeNodeIs(type: ts.TypeNode | undefined, kind: 'string' | 'array'): boolean {
  if (!type) return false
  if (ts.isParenthesizedTypeNode(type)) return typeNodeIs(type.type, kind)
  if (ts.isUnionTypeNode(type)) {
    const meaningful = type.types.filter(t => t.kind !== ts.SyntaxKind.UndefinedKeyword && !(ts.isLiteralTypeNode(t) && t.literal.kind === ts.SyntaxKind.NullKeyword))
    return meaningful.length > 0 && meaningful.every(t => typeNodeIs(t, kind))
  }
  if (kind === 'string') return type.kind === ts.SyntaxKind.StringKeyword || (ts.isLiteralTypeNode(type) && ts.isStringLiteral(type.literal)) || ts.isTemplateLiteralTypeNode(type)
  if (ts.isArrayTypeNode(type) || ts.isTupleTypeNode(type)) return true
  if (ts.isTypeOperatorNode(type)) return typeNodeIs(type.type, kind)
  return ts.isTypeReferenceNode(type) && ts.isIdentifier(type.typeName) && (type.typeName.text === 'Array' || type.typeName.text === 'ReadonlyArray')
}

function nameOf(node: ts.Node): string | undefined {
  const name = (node as { name?: ts.Node }).name
  return name && (ts.isIdentifier(name) || ts.isStringLiteral(name)) ? name.text : undefined
}

/** Exported top-level functions (declarations or `const f = (..): string =>`) whose declared return type is `string`. */
export function collectGlobalStringFunctions(sourceFiles: Iterable<ts.SourceFile>): Set<string> {
  const out = new Set<string>()
  for (const sf of sourceFiles) {
    for (const st of sf.statements) {
      const exported = ts.canHaveModifiers(st) && (ts.getModifiers(st) ?? []).some(m => m.kind === ts.SyntaxKind.ExportKeyword)
      if (!exported) continue
      if (ts.isFunctionDeclaration(st) && st.name && typeNodeIs(st.type, 'string')) out.add(st.name.text)
      if (ts.isVariableStatement(st)) {
        for (const d of st.declarationList.declarations) {
          const init = d.initializer && unwrap(d.initializer)
          if (ts.isIdentifier(d.name) && init && (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) && typeNodeIs(init.type, 'string')) out.add(d.name.text)
        }
      }
    }
  }
  return out
}

function collectFileFacts(sf: ts.SourceFile): FileFacts {
  const stringNames = new Set<string>()
  const arrayNames = new Set<string>()
  const pendingInits: Array<[string, ts.Expression]> = []
  const visit = (node: ts.Node): void => {
    if (ts.isVariableDeclaration(node) || ts.isParameter(node) || ts.isPropertySignature(node) || ts.isPropertyDeclaration(node)) {
      const name = nameOf(node)
      if (name) {
        if (typeNodeIs(node.type, 'string')) stringNames.add(name)
        else if (typeNodeIs(node.type, 'array')) arrayNames.add(name)
        else if (!node.type && 'initializer' in node && node.initializer) pendingInits.push([name, node.initializer])
      }
    } else if (ts.isFunctionDeclaration(node) || ts.isMethodDeclaration(node) || ts.isMethodSignature(node)) {
      const name = nameOf(node)
      if (name && typeNodeIs(node.type, 'string')) stringNames.add(name)
    }
    if ((ts.isVariableDeclaration(node)) && node.initializer && ts.isIdentifier(node.name)) {
      const init = unwrap(node.initializer)
      if ((ts.isArrowFunction(init) || ts.isFunctionExpression(init)) && typeNodeIs(init.type, 'string')) stringNames.add(node.name.text)
      if (ts.isArrayLiteralExpression(init)) arrayNames.add(node.name.text)
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  // Initializer inference to a fixed point (bounded: each pass must add a name).
  const facts: FileFacts = { stringNames, arrayNames }
  for (let changed = true; changed;) {
    changed = false
    for (const [name, init] of pendingInits) {
      if (stringNames.has(name) || arrayNames.has(name)) continue
      if (isStringExpression(init, facts)) {
        stringNames.add(name)
        changed = true
      }
    }
  }
  return facts
}

/** Parser-only string inference; anything not provably a string is treated as a (domain) array. */
export function isStringExpression(expr: ts.Expression, facts: FileFacts): boolean {
  const e = unwrap(expr)
  if (ts.isAsExpression(e)) return true // `as string` (unwrap keeps only that case)
  if (ts.isStringLiteral(e) || ts.isNoSubstitutionTemplateLiteral(e) || ts.isTemplateExpression(e)) return true
  if (ts.isIdentifier(e)) return facts.stringNames.has(e.text) && !facts.arrayNames.has(e.text)
  if (ts.isPropertyAccessExpression(e)) {
    const prop = e.name.text
    if (ts.isPropertyAccessExpression(e.expression) && ts.isIdentifier(e.expression.expression) && e.expression.expression.text === 'process' && e.expression.name.text === 'env') return true
    return facts.stringNames.has(prop) && !facts.arrayNames.has(prop)
  }
  if (ts.isBinaryExpression(e)) {
    const op = e.operatorToken.kind
    if (op === ts.SyntaxKind.PlusToken) return isStringExpression(e.left, facts) || isStringExpression(e.right, facts)
    if (op === ts.SyntaxKind.QuestionQuestionToken || op === ts.SyntaxKind.BarBarToken) return isStringExpression(e.left, facts) || isStringExpression(e.right, facts)
    return false
  }
  if (ts.isConditionalExpression(e)) return isStringExpression(e.whenTrue, facts) && isStringExpression(e.whenFalse, facts)
  if (ts.isCallExpression(e)) {
    const callee = unwrap(e.expression)
    if (ts.isIdentifier(callee)) return STRING_RESULT_FUNCTIONS.has(callee.text) || (facts.stringNames.has(callee.text) && !facts.arrayNames.has(callee.text))
    if (ts.isPropertyAccessExpression(callee)) {
      const m = callee.name.text
      if (STRING_RESULT_METHODS.has(m)) return true
      if (STRING_PRESERVING_METHODS.has(m)) return isStringExpression(callee.expression, facts)
      return facts.stringNames.has(m) && !facts.arrayNames.has(m)
    }
  }
  return false
}

interface Annotation {
  readonly kind: 'physical' | 'render'
  readonly detail: string
  readonly valid: boolean
  readonly line: number
}

function lineAnnotations(lines: readonly string[]): Map<number, Annotation> {
  const out = new Map<number, Annotation>()
  lines.forEach((text, i) => {
    const m = ANNOTATION_RE.exec(text)
    if (!m) return
    const kind = m[1] as 'physical' | 'render'
    const detail = m[2] ?? ''
    out.set(i, { kind, detail, valid: kind === 'physical' ? GUARD_ID_RE.test(detail) : detail.length > 0, line: i + 1 })
  })
  return out
}

const COMMENT_ONLY_LINE_RE = /^\s*(?:\/\/|\/\*|\*)/

/** Annotation governing a node: on any of its lines, or in the contiguous comment block above its first line / its statement. */
function findAnnotation(sf: ts.SourceFile, node: ts.Node, ancestors: readonly ts.Node[], lines: readonly string[], ann: Map<number, Annotation>): Annotation | undefined {
  if (ann.size === 0) return undefined
  const start = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line
  const end = sf.getLineAndCharacterOfPosition(node.getEnd()).line
  for (let l = start; l <= end; l++) if (ann.has(l)) return ann.get(l)
  let anchor: ts.Node = node
  for (let i = ancestors.length - 1; i >= 0; i--) {
    const parent = ancestors[i]!
    if (ts.isSourceFile(parent) || ts.isBlock(parent) || ts.isStatement(anchor)) break
    anchor = parent
  }
  const tops = new Set([start, sf.getLineAndCharacterOfPosition(anchor.getStart(sf)).line])
  for (const top of tops) {
    for (let l = top - 1; l >= 0 && COMMENT_ONLY_LINE_RE.test(lines[l]!); l--) if (ann.has(l)) return ann.get(l)
  }
  return undefined
}

// --- Rule (d): regex alternation word lists --------------------------------------------------------------------

/** Max bare-word count of any single alternation in a regex source (groups parsed; classes / escapes opaque). */
export function maxAlternationBareWords(source: string): number {
  const stack: string[][] = [['']]
  let best = 0
  const close = (branches: string[]): void => {
    let n = 0
    for (const raw of branches) {
      const word = raw.replace(/^(?:\^|\\b)+/, '').replace(/(?:\$|\\b)+$/, '')
      if (BARE_WORD_RE.test(word) && !HTTP_METHOD_TOKENS.has(word.toLowerCase())) n++
    }
    best = Math.max(best, n)
  }
  const append = (s: string): void => {
    const g = stack[stack.length - 1]!
    g[g.length - 1] += s
  }
  for (let i = 0; i < source.length; i++) {
    const ch = source[i]!
    if (ch === '\\') {
      append(source.slice(i, i + 2))
      i++
    } else if (ch === '[') {
      let j = i + 1
      while (j < source.length && source[j] !== ']') j += source[j] === '\\' ? 2 : 1
      append('\u0001')
      i = j
    } else if (ch === '(') {
      const prefix = /^\(\?(?:[:=!]|<[=!]|<[A-Za-z_]\w*>)?/.exec(source.slice(i))
      if (prefix) i += prefix[0].length - 1
      stack.push([''])
    } else if (ch === ')' && stack.length > 1) {
      close(stack.pop()!)
      append('\u0002')
    } else if (ch === '|') {
      stack[stack.length - 1]!.push('')
    } else {
      append(ch)
    }
  }
  while (stack.length > 0) close(stack.pop()!)
  return best
}

function regexSourceOf(node: ts.Node): string | undefined {
  if (node.kind === ts.SyntaxKind.RegularExpressionLiteral) {
    const text = (node as ts.LiteralExpression).text
    return text.slice(1, text.lastIndexOf('/'))
  }
  if ((ts.isCallExpression(node) || ts.isNewExpression(node)) && ts.isIdentifier(node.expression) && node.expression.text === 'RegExp') {
    const arg = node.arguments?.[0]
    if (arg && (ts.isStringLiteral(arg) || ts.isNoSubstitutionTemplateLiteral(arg))) return arg.text
  }
  return undefined
}

// --- Scan ------------------------------------------------------------------------------------------------------

export interface ScanOptions {
  /** Scan-root-relative POSIX path (drives the per-directory rule scopes). */
  readonly serverRel: string
  /** Scan root (default `src/server`); `scripts` applies rule (b) only, with `SCRIPT_CAP_NAME_RES` / TTL names. */
  readonly scope?: ScanScope
  /** Cross-file `string`-returning function names (see `collectGlobalStringFunctions`); improves string inference. */
  readonly globalStringNames?: ReadonlySet<string>
}

export interface ScanResult {
  readonly hits: ArbitraryCapHit[]
  readonly exemptions: ArbitraryCapExemption[]
  readonly badAnnotations: ArbitraryCapViolation[]
}

const calleeName = (expr: ts.Expression): string | undefined => {
  const e = unwrap(expr)
  if (ts.isIdentifier(e)) return e.text
  if (ts.isPropertyAccessExpression(e)) return e.name.text
  return undefined
}

function isCountCapName(name: string, scripts: boolean): boolean {
  if (scripts && TTL_NAME_RE.test(name)) return true
  if (!COUNT_CAP_NAME_RES.some(re => re.test(name)) && !(scripts && SCRIPT_CAP_NAME_RES.some(re => re.test(name)))) return false
  return !name.split('_').some(tok => PHYSICAL_UNIT_TOKENS.has(tok))
}

function hasOffsetProperty(obj: ts.ObjectLiteralExpression): boolean {
  return obj.properties.some(p => (ts.isPropertyAssignment(p) || ts.isShorthandPropertyAssignment(p)) && nameOf(p) === 'offset')
}

const parse = (serverRel: string, source: string, scope: ScanScope = SCAN_ROOT_REL): ts.SourceFile => { // parent links unused
  const kind = serverRel.endsWith('.mjs') ? ts.ScriptKind.JS : ts.ScriptKind.TS
  return ts.createSourceFile(`${scope}/${serverRel}`, source, ts.ScriptTarget.Latest, false, kind)
}

export function scanArbitraryCapsSource(source: string, opts: ScanOptions): ScanResult {
  return scanSourceFile(parse(opts.serverRel, source, opts.scope), opts)
}

function scanSourceFile(sf: ts.SourceFile, opts: ScanOptions): ScanResult {
  const scripts = opts.scope === SCRIPTS_SCAN_ROOT_REL
  const rel = `${opts.scope ?? SCAN_ROOT_REL}/${opts.serverRel}`
  const source = sf.text
  const lines = source.split('\n')
  const ann = lineAnnotations(lines)
  const facts = collectFileFacts(sf)
  for (const n of opts.globalStringNames ?? []) if (!facts.arrayNames.has(n)) facts.stringNames.add(n)
  const hits: ArbitraryCapHit[] = []
  const exemptions: ArbitraryCapExemption[] = []
  const badAnnotations: ArbitraryCapViolation[] = []
  const budgetFile = !scripts && BUDGET_FILES.has(opts.serverRel)
  const routeLayer = scripts || ROUTE_LAYER_PREFIXES.some(p => opts.serverRel.startsWith(p))
  const wordlistScope = !scripts && WORDLIST_REGEX_PREFIXES.some(p => opts.serverRel.startsWith(p))

  const record = (rule: ArbitraryCapRule, node: ts.Node, exemptable: boolean): void => {
    const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
    const excerpt = (lines[line - 1] ?? '').trim().slice(0, 160)
    const a = exemptable ? findAnnotation(sf, node, ancestors, lines, ann) : undefined
    if (a?.valid) {
      exemptions.push({ rule, file: rel, line, kind: a.kind, detail: a.detail })
      return
    }
    if (a && !a.valid) {
      const why = a.kind === 'physical' ? `physical guard ID ${JSON.stringify(a.detail)} must match ${GUARD_ID_RE}` : 'render reason must be non-empty'
      badAnnotations.push({ rule: 'BAD-ANNOTATION', file: rel, line: a.line, reason: `malformed kovo-cap annotation: ${why}` })
    }
    hits.push({ rule, file: rel, line, excerpt })
  }

  const ancestors: ts.Node[] = []
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node) && !scripts) {
      const callee = unwrap(node.expression)
      const args = node.arguments
      // (a) .slice(0, N) / .splice(N)
      if (ts.isPropertyAccessExpression(callee)) {
        const m = callee.name.text
        const literalSlice = m === 'slice' && args.length === 2 && numericValue(args[0]!) === 0 && isPositiveCount(args[1]!)
        const literalSplice = m === 'splice' && args.length === 1 && isPositiveCount(args[0]!)
        if ((literalSlice || literalSplice) && !isStringExpression(callee.expression, facts)) record('ARBITRARY-SLICE', node, true)
      }
      // (c) resolvePageLimit(_, N) / unpaged store reads
      const name = calleeName(node.expression)
      if (name && !routeLayer) {
        if (name === 'resolvePageLimit' && args.length >= 2 && isNumericExpression(args[1]!)) record('UNPAGED-STORE-READ', node, true)
        const optIdx = STORE_READ_OPTIONS_INDEX.get(name)
        if (optIdx !== undefined && args.length > 0 && !args.some(ts.isSpreadElement)) {
          const opt = args[optIdx] ? unwrap(args[optIdx]!) : undefined
          if (!(opt && ts.isObjectLiteralExpression(opt) && hasOffsetProperty(opt))) record('UNPAGED-STORE-READ', node, true)
        }
      }
    }
    // (b) count-cap constants
    if (!budgetFile && ts.isVariableDeclarationList(node) && (node.flags & ts.NodeFlags.Const) !== 0) {
      ancestors.push(node)
      for (const d of node.declarations) {
        const capName = ts.isIdentifier(d.name) && isCountCapName(d.name.text, scripts)
        if (capName && d.initializer && isNumericExpression(d.initializer)) record('COUNT-CAP-CONST', d, true)
      }
      ancestors.pop()
    }
    // (d) word-list regexes
    if (wordlistScope) {
      const src = regexSourceOf(node)
      if (src !== undefined && maxAlternationBareWords(src) > WORDLIST_MAX_BARE_WORDS) record('WORDLIST-REGEX', node, false)
    }
    ancestors.push(node)
    ts.forEachChild(node, visit)
    ancestors.pop()
  }
  visit(sf)
  return { hits, exemptions, badAnnotations }
}

// ---------------------------------------------------------------------------------------------------------------
// Render-exemption blind-spot audit (diagnostic; C22-W1 flips `--strict-render` on once the render caps are gone)
// ---------------------------------------------------------------------------------------------------------------

export type RenderBlindSpotRule = 'RENDER-NOT-LANE' | 'EVASIVE-CAP-CONST' | 'INLINE-MIN-CLAMP'
export const RENDER_BLIND_SPOT_RULES: readonly RenderBlindSpotRule[] = ['RENDER-NOT-LANE', 'EVASIVE-CAP-CONST', 'INLINE-MIN-CLAMP']
export interface RenderBlindSpotHit {
  readonly rule: RenderBlindSpotRule
  readonly file: string
  readonly line: number
  readonly excerpt: string
}
const LANE_RE = /^lane=[A-Za-z][A-Za-z0-9_.:-]*$/
const EVASIVE_CAP_NAME_RES: readonly RegExp[] = [/^[A-Z][A-Z0-9_]*_PER_[A-Z0-9_]+$/, /^[A-Z][A-Z0-9_]*_MAX(?:_[A-Z0-9_]+)?$/]
/** `src/server`-relative prefixes where `INLINE-MIN-CLAMP` applies. */
export const INLINE_CLAMP_PREFIXES: readonly string[] = ['engine/']
/** `Math.min(1, x)` / `Math.min(0, x)` are ratio / sign normalizations, not caps. */
const MIN_CLAMP_LITERAL = 2

const laneOrPhysical = (a: Annotation | undefined): boolean =>
  a !== undefined && a.valid && (a.kind === 'physical' || LANE_RE.test(a.detail))

export function scanRenderBlindSpotsSource(source: string, serverRel: string): RenderBlindSpotHit[] {
  return scanRenderBlindSpots(parse(serverRel, source), serverRel)
}

function scanRenderBlindSpots(sf: ts.SourceFile, serverRel: string): RenderBlindSpotHit[] {
  const rel = `${SCAN_ROOT_REL}/${serverRel}`
  const lines = sf.text.split('\n')
  const ann = lineAnnotations(lines)
  const hits: RenderBlindSpotHit[] = []
  const push = (rule: RenderBlindSpotRule, line: number): void =>
    void hits.push({ rule, file: rel, line, excerpt: (lines[line - 1] ?? '').trim().slice(0, 160) })
  for (const a of ann.values()) if (a.kind === 'render' && !LANE_RE.test(a.detail)) push('RENDER-NOT-LANE', a.line)
  const clampScope = INLINE_CLAMP_PREFIXES.some(p => serverRel.startsWith(p))
  const budgetFile = BUDGET_FILES.has(serverRel)
  const ancestors: ts.Node[] = []
  const lineOf = (node: ts.Node): number => sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
  const visit = (node: ts.Node): void => {
    const numericConst = ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer !== undefined
    if (!budgetFile && numericConst && isNumericExpression(node.initializer!)) {
      const name = (node.name as ts.Identifier).text
      const physicalUnit = name.split('_').some(tok => PHYSICAL_UNIT_TOKENS.has(tok))
      const evasive = EVASIVE_CAP_NAME_RES.some(re => re.test(name)) && !isCountCapName(name, false) && !physicalUnit
      if (evasive && !laneOrPhysical(findAnnotation(sf, node, ancestors, lines, ann))) push('EVASIVE-CAP-CONST', lineOf(node))
    }
    if (clampScope && ts.isCallExpression(node)) {
      const callee = unwrap(node.expression)
      const isMathMin = ts.isPropertyAccessExpression(callee) && callee.name.text === 'min'
        && ts.isIdentifier(callee.expression) && callee.expression.text === 'Math'
      const literalClamp = isMathMin && node.arguments.some(a => (numericValue(a) ?? 0) >= MIN_CLAMP_LITERAL)
      if (literalClamp && !laneOrPhysical(findAnnotation(sf, node, ancestors, lines, ann))) push('INLINE-MIN-CLAMP', lineOf(node))
    }
    ancestors.push(node)
    ts.forEachChild(node, visit)
    ancestors.pop()
  }
  visit(sf)
  return hits.sort((a, b) => a.line - b.line || a.rule.localeCompare(b.rule))
}

export interface RenderAuditReport {
  readonly mode: 'audit-render-exemptions'
  readonly strict: boolean
  /** Default ratchet verdict (unchanged by the audit). */
  readonly ratchetOk: boolean
  /** `ratchetOk && (!strict || hits.length === 0)`. */
  readonly ok: boolean
  readonly filesScanned: number
  readonly totals: Readonly<Record<RenderBlindSpotRule, number>>
  readonly hits: readonly RenderBlindSpotHit[]
  readonly durationMs: number
}

export function runRenderAudit(root: string, baseline: ArbitraryCapBaseline, strict: boolean): RenderAuditReport {
  const started = Date.now()
  const ratchet = runArbitraryCapsCheck(root, baseline)
  const serverDir = join(resolve(root), SCAN_ROOT_REL)
  const files: string[] = []
  collectTsFiles(serverDir, '', files)
  const hits = files.flatMap(rel => scanRenderBlindSpots(parse(rel, readFileSync(join(serverDir, rel), 'utf8')), rel))
  const totals = Object.fromEntries(RENDER_BLIND_SPOT_RULES.map(r => [r, hits.filter(h => h.rule === r).length]))
  const ok = ratchet.ok && (!strict || hits.length === 0)
  return {
    mode: 'audit-render-exemptions', strict, ratchetOk: ratchet.ok, ok, filesScanned: files.length,
    totals: totals as Record<RenderBlindSpotRule, number>, hits, durationMs: Date.now() - started,
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Tree walk + ratchet
// ---------------------------------------------------------------------------------------------------------------

function collectTsFiles(dirPath: string, relPrefix: string, out: string[], scope: ScanScope = SCAN_ROOT_REL): void {
  const excluded = scope === SCAN_ROOT_REL ? EXCLUDED_PREFIXES : SCRIPTS_EXCLUDED
  let entries
  try {
    entries = readdirSync(dirPath, { withFileTypes: true })
  } catch (err) {
    throw new Error(`cannot read ${dirPath}: ${err instanceof Error ? err.message : String(err)}`)
  }
  entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
  for (const entry of entries) {
    if (entry.isSymbolicLink()) continue
    const rel = `${relPrefix}${entry.name}`
    if (entry.isDirectory()) {
      if (entry.name === 'node_modules' || entry.name === '__tests__') continue
      if (excluded.some(p => `${rel}/`.startsWith(p))) continue
      collectTsFiles(join(dirPath, entry.name), `${rel}/`, out, scope)
    } else if (entry.isFile() && scopeExts(scope).test(entry.name) && !SKIP_FILE_RE.test(entry.name)
      && !excluded.includes(rel)) {
      out.push(rel)
    }
  }
}

export const EMPTY_BASELINE: ArbitraryCapBaseline = Object.freeze({ version: 1, files: {} })

export function loadBaseline(path: string): ArbitraryCapBaseline | null {
  if (!existsSync(path)) return null
  return parseBaseline(readFileSync(path, 'utf8'), path)
}

export function parseBaseline(raw: string, label: string): ArbitraryCapBaseline {
  const parsed = JSON.parse(raw) as Partial<ArbitraryCapBaseline>
  if (parsed.version !== 1 || typeof parsed.files !== 'object' || parsed.files === null) {
    throw new Error(`malformed arbitrary-caps baseline: ${label}`)
  }
  for (const [file, perRule] of Object.entries(parsed.files)) {
    for (const [rule, n] of Object.entries(perRule ?? {})) {
      if (!ARBITRARY_CAP_RULES.includes(rule as ArbitraryCapRule) || !Number.isSafeInteger(n) || (n as number) < 0) {
        throw new Error(`malformed arbitrary-caps baseline entry ${file} ${rule}=${String(n)}: ${label}`)
      }
    }
  }
  const { scopes } = parsed
  const knownScope = (s: unknown): boolean => ARBITRARY_CAP_SCOPES.some(k => k === s)
  if (scopes !== undefined && !(Array.isArray(scopes) && scopes.every(knownScope))) {
    throw new Error(`malformed arbitrary-caps baseline scopes ${JSON.stringify(scopes)}: ${label}`)
  }
  return { version: 1, description: parsed.description, ...(scopes ? { scopes } : {}), files: parsed.files }
}

/**
 * Base-relative ratchet: the candidate's committed baseline may never exceed the base ref's baseline (otherwise a
 * branch could raise its own allowance in the same diff that adds the hits). Returns one reason per raised count.
 */
export function compareBaselineToBase(base: ArbitraryCapBaseline, candidate: ArbitraryCapBaseline): string[] {
  const raised = ratchetedScopes(base).filter(s => !ratchetedScopes(candidate).includes(s)).map(s => `scope ${s} dropped`)
  for (const file of Object.keys(candidate.files).sort()) {
    for (const rule of ARBITRARY_CAP_RULES) {
      const cur = candidate.files[file]?.[rule] ?? 0
      const allowed = base.files[file]?.[rule] ?? 0
      if (cur > allowed && !isBootstrapFile(base, file)) raised.push(`${file} ${rule} ${allowed} -> ${cur}`)
    }
  }
  return raised
}

/** Scan roots a baseline already ratchets (a baseline without `scopes` predates `scripts/` and covers `src/server`). */
const ratchetedScopes = (b: ArbitraryCapBaseline): readonly string[] => b.scopes ?? [SCAN_ROOT_REL]
/** A file under a scope the baseline does not ratchet yet: its first counts are a one-time bootstrap, then down-only. */
const isBootstrapFile = (b: ArbitraryCapBaseline, file: string): boolean =>
  !ratchetedScopes(b).some(s => file.startsWith(`${s}/`))

export type BaseBaselineLoad =
  | { kind: 'ok'; baseline: ArbitraryCapBaseline }
  | { kind: 'absent' }
  | { kind: 'error'; message: string }

/** Read `<baseRef>:<baselineRel>` from git (`absent` when the base predates the baseline; `error` fails closed). */
export function loadBaseBaseline(root: string, baseRef: string, baselineRel: string): BaseBaselineLoad {
  const git = (...gitArgs: string[]) => spawnSync('git', ['-C', root, ...gitArgs], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 })
  const ref = git('rev-parse', '--verify', '--quiet', `${baseRef}^{commit}`)
  if (ref.status !== 0) return { kind: 'error', message: `KOVO_GATE_BASE_REF ${baseRef} does not resolve to a commit` }
  const spec = `${ref.stdout.trim()}:./${baselineRel.split('\\').join('/')}`
  if (git('cat-file', '-e', spec).status !== 0) return { kind: 'absent' }
  const shown = git('show', spec)
  if (shown.status !== 0) return { kind: 'error', message: `git show ${spec} failed` }
  try {
    return { kind: 'ok', baseline: parseBaseline(shown.stdout, `${baseRef}:${baselineRel}`) }
  } catch (err) {
    return { kind: 'error', message: err instanceof Error ? err.message : String(err) }
  }
}

export function runArbitraryCapsCheck(root: string, baseline: ArbitraryCapBaseline): ArbitraryCapReport {
  const started = Date.now()
  const serverDir = join(resolve(root), SCAN_ROOT_REL)
  const files: string[] = []
  collectTsFiles(serverDir, '', files)
  const scriptsDir = join(resolve(root), SCRIPTS_SCAN_ROOT_REL)
  const scriptFiles: string[] = []
  if (existsSync(scriptsDir)) collectTsFiles(scriptsDir, '', scriptFiles, SCRIPTS_SCAN_ROOT_REL)
  const hits: ArbitraryCapHit[] = []
  const exemptions: ArbitraryCapExemption[] = []
  const violations: ArbitraryCapViolation[] = []
  const counts: Record<string, Partial<Record<ArbitraryCapRule, number>>> = {}
  const totals = Object.fromEntries(ARBITRARY_CAP_RULES.map(r => [r, 0])) as Record<ArbitraryCapRule, number>
  const parsed = new Map(files.map(serverRel => [serverRel, parse(serverRel, readFileSync(join(serverDir, serverRel), 'utf8'))]))
  const globalStringNames = collectGlobalStringFunctions(parsed.values())
  const readScript = (rel: string) => parse(rel, readFileSync(join(scriptsDir, rel), 'utf8'), SCRIPTS_SCAN_ROOT_REL)
  const scanned: Array<{ serverRel: string; scope: ScanScope; sf: ts.SourceFile }> = [
    ...files.map(serverRel => ({ serverRel, scope: SCAN_ROOT_REL as ScanScope, sf: parsed.get(serverRel)! })),
    ...scriptFiles.map(serverRel => ({ serverRel, scope: SCRIPTS_SCAN_ROOT_REL as ScanScope, sf: readScript(serverRel) })),
  ]
  for (const { serverRel, scope, sf } of scanned) {
    const res = scanSourceFile(sf, { serverRel, globalStringNames, scope })
    exemptions.push(...res.exemptions)
    violations.push(...res.badAnnotations)
    if (res.hits.length === 0) continue
    hits.push(...res.hits)
    const perRule: Partial<Record<ArbitraryCapRule, number>> = {}
    for (const h of res.hits) {
      perRule[h.rule] = (perRule[h.rule] ?? 0) + 1
      totals[h.rule] += 1
    }
    counts[`${scope}/${serverRel}`] = perRule
  }
  for (const [file, perRule] of Object.entries(counts)) {
    const base = baseline.files[file]
    for (const rule of ARBITRARY_CAP_RULES) {
      const cur = perRule[rule] ?? 0
      const allowed = base?.[rule] ?? 0
      if (cur <= allowed) continue
      const fileHits = hits.filter(h => h.file === file && h.rule === rule)
      violations.push({
        rule: 'MONOTONE-RATCHET',
        file,
        line: fileHits[0]?.line ?? 1,
        reason: base === undefined
          ? `new file has ${cur} ${rule} hit(s); files absent from the baseline must have 0`
          : `${rule} count rose ${allowed} -> ${cur}; the baseline only moves down`,
      })
      for (const h of fileHits) violations.push({ rule, file, line: h.line, reason: h.excerpt })
    }
  }
  const lowerable = Object.entries(baseline.files)
    .filter(([file, base]) => ARBITRARY_CAP_RULES.some(rule => (counts[file]?.[rule] ?? 0) < (base[rule] ?? 0)))
    .map(([file]) => file)
    .sort()
  const [ok, filesScanned, durationMs] = [violations.length === 0, scanned.length, Date.now() - started]
  return { ok, root: resolve(root), filesScanned, hits, exemptions, violations, counts, totals, lowerable, durationMs }
}

/** Next baseline from current counts: decreases / deletions always apply; increases are refused unless `forceInit`. */
export function nextBaseline(prev: ArbitraryCapBaseline, counts: ArbitraryCapReport['counts'], forceInit: boolean): { baseline: ArbitraryCapBaseline; refused: string[] } {
  const refused: string[] = []
  const files: Record<string, Partial<Record<ArbitraryCapRule, number>>> = {}
  for (const file of Object.keys(counts).sort()) {
    const base = prev.files[file]
    const entry: Partial<Record<ArbitraryCapRule, number>> = {}
    for (const rule of ARBITRARY_CAP_RULES) {
      const cur = counts[file]![rule] ?? 0
      const allowed = base?.[rule] ?? 0
      if (cur > allowed && !forceInit && !isBootstrapFile(prev, file)) {
        refused.push(`${file} ${rule} ${allowed} -> ${cur}`)
        if (allowed > 0) entry[rule] = allowed
        continue
      }
      if (cur > 0) entry[rule] = cur
    }
    if (Object.keys(entry).length > 0) files[file] = entry
  }
  return {
    baseline: {
      version: 1,
      description: prev.description ?? 'Generated by scripts/check-no-arbitrary-caps.ts --update-baseline. Per-file, per-rule counts only move down.',
      scopes: ARBITRARY_CAP_SCOPES,
      files,
    },
    refused,
  }
}

/** Stable JSON, one line per file (small, reviewable diffs as the baseline moves down). */
export function serializeBaseline(baseline: ArbitraryCapBaseline): string {
  const entries = Object.keys(baseline.files).sort().map(file => {
    const perRule = baseline.files[file]!
    const body = ARBITRARY_CAP_RULES.filter(r => perRule[r] !== undefined).map(r => `${JSON.stringify(r)}: ${perRule[r]}`).join(', ')
    return `    ${JSON.stringify(file)}: { ${body} }`
  })
  const files = entries.length === 0 ? '{}' : `{\n${entries.join(',\n')}\n  }`
  const scopes = baseline.scopes ? `\n  "scopes": ${JSON.stringify(baseline.scopes)},` : ''
  return `{\n  "version": 1,\n  "description": ${JSON.stringify(baseline.description ?? '')},${scopes}\n  "files": ${files}\n}\n`
}

// ---------------------------------------------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------------------------------------------

const TAG = 'check-no-arbitrary-caps'

export function main(argv: readonly string[] = process.argv.slice(2)): number {
  const args = [...argv]
  if (args.includes('-h') || args.includes('--help')) {
    console.log(`usage: node scripts/${TAG}.ts [--root <repo>] [--baseline <file>] [--json] [--verbose] [--update-baseline [--force-init]]`)
    console.log(`       node scripts/${TAG}.ts --audit-render-exemptions [--strict-render] [--json]`)
    return 0
  }
  const valueOf = (flag: string): string | undefined => {
    const i = args.indexOf(flag)
    return i >= 0 ? args[i + 1] : undefined
  }
  const root = resolve(valueOf('--root') ?? process.cwd())
  const baselinePath = resolve(root, valueOf('--baseline') ?? DEFAULT_BASELINE_REL)
  const update = args.includes('--update-baseline')
  const forceInit = args.includes('--force-init')
  const serverDir = join(root, SCAN_ROOT_REL)
  if (!existsSync(serverDir) || !statSync(serverDir).isDirectory()) {
    console.error(`${TAG}: ${SCAN_ROOT_REL} not found under ${root}`)
    return 2
  }
  let baseline: ArbitraryCapBaseline | null
  try {
    baseline = loadBaseline(baselinePath)
  } catch (err) {
    console.error(`${TAG}: ${err instanceof Error ? err.message : String(err)}`)
    return 2
  }
  const baseRef = (process.env.KOVO_GATE_BASE_REF ?? '').trim()
  if (baseRef && !update) {
    const baselineRel = relative(root, baselinePath)
    const base = loadBaseBaseline(root, baseRef, baselineRel)
    if (base.kind === 'error') {
      console.error(`${TAG}: ${base.message}`)
      return 2
    }
    if (base.kind === 'ok') {
      if (baseline === null) {
        console.error(`${TAG}: baseline ${baselineRel} exists at ${baseRef} but was deleted on this branch; the ratchet cannot be removed`)
        return 2
      }
      const raised = compareBaselineToBase(base.baseline, baseline)
      if (raised.length > 0) {
        for (const r of raised) console.error(`${TAG}: baseline raised above ${baseRef}: ${r}`)
        console.error(`${TAG}: FAIL (the baseline only moves down relative to the base ref; fix the new hits, do not raise the allowance)`)
        return 1
      }
    }
  }
  if (baseline === null && !(update && forceInit)) {
    console.error(`${TAG}: baseline ${baselinePath} missing (bootstrap with --update-baseline --force-init)`)
    return 2
  }
  const strictRender = args.includes('--strict-render')
  if ((args.includes('--audit-render-exemptions') || strictRender) && !update) {
    const audit = runRenderAudit(root, baseline ?? EMPTY_BASELINE, strictRender)
    if (args.includes('--json')) console.log(JSON.stringify(audit, null, 2))
    else {
      for (const h of audit.hits) console.log(`${h.file}:${h.line} [${h.rule}] ${h.excerpt}`)
      const totals = RENDER_BLIND_SPOT_RULES.map(r => `${r}=${audit.totals[r]}`).join(' ')
      const verdict = audit.ok ? 'PASS' : 'FAIL'
      const ratchet = audit.ratchetOk ? 'green' : 'RED'
      console.log(`${TAG}: render audit ${verdict} (${audit.filesScanned} files, ${audit.hits.length} blind-spot hit(s) [${totals}], `
        + `ratchet ${ratchet}, strict=${strictRender}, ${audit.durationMs}ms)`)
    }
    return audit.ok ? 0 : 1
  }
  const report = runArbitraryCapsCheck(root, baseline ?? EMPTY_BASELINE)

  if (update) {
    const { baseline: next, refused } = nextBaseline(baseline ?? EMPTY_BASELINE, report.counts, forceInit)
    if (refused.length > 0) {
      for (const r of refused) console.error(`${TAG}: refusing to raise ${r}`)
      console.error(`${TAG}: the baseline only moves down (--force-init is for the initial bootstrap only); fix the new hits or annotate physical/render bounds`)
      return 1
    }
    mkdirSync(dirname(baselinePath), { recursive: true })
    writeFileSync(baselinePath, serializeBaseline(next))
    const bad = report.violations.filter(v => v.rule === 'BAD-ANNOTATION')
    for (const v of bad) console.error(`${v.file}:${v.line} [${v.rule}] ${v.reason}`)
    console.log(`${TAG}: baseline written (${Object.keys(next.files).length} files, ${report.hits.length} hits) -> ${baselinePath}`)
    return bad.length > 0 ? 1 : 0
  }

  if (args.includes('--json')) {
    console.log(JSON.stringify(report, null, 2))
    return report.ok ? 0 : 1
  }
  const totals = ARBITRARY_CAP_RULES.map(r => `${r}=${report.totals[r]}`).join(' ')
  if (report.ok) {
    const lower = report.lowerable.length > 0 ? `; ${report.lowerable.length} file(s) below baseline — lower it with --update-baseline` : ''
    console.log(`${TAG}: PASS (${report.filesScanned} files, ${report.hits.length} ratcheted hits [${totals}], ${report.exemptions.length} annotated exemptions, ${report.durationMs}ms${lower})`)
    if (args.includes('--verbose')) for (const f of report.lowerable) console.log(`  lowerable: ${f}`)
    return 0
  }
  for (const v of report.violations) console.error(`${v.file}:${v.line} [${v.rule}] ${v.reason}`)
  console.error(`${TAG}: FAIL (${report.filesScanned} files, ${report.violations.length} violation line(s), ${report.durationMs}ms)`)
  console.error(`${TAG}: bound frontier draws physically (boundedTake + FrontierLedger), move budgets into src/server/run-safety-budgets.ts, page store reads, or annotate // kovo-cap: physical:<GUARD_ID> | render:<reason>`)
  return 1
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  process.exitCode = main()
}
