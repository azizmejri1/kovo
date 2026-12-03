#!/usr/bin/env node
/**
 * Test-Shape Ratchet Lint (`R3-06`, plans/claude_quality_3.md §6).
 *
 * Fast (<1s), parser-only TypeScript AST (`ts.createSourceFile`) check over `tests/**\/*.test.ts`
 * that flags tests reading production source files (`readFileSync(src/**)` / `readFile(src/**)`)
 * as raw text and asserting implementation internals with regex (`assert.match` / `assert.doesNotMatch`)
 * instead of exercising behavioral entry points.
 *
 * Strictly non-increasing monotone ratchet:
 *   - Fails (exit 1) if ANY unlisted test file introduces `readFileSync(src/**)` + `assert.match`/`assert.doesNotMatch`.
 *   - Fails (exit 1) if ANY baselined test file increases its source-text regex assertion count above baseline.
 *   - Fails (exit 1) if total source-text regex assertions or affected file count exceed baseline.
 *   - Passes (exit 0) at or below baseline, reporting any reduced counts so the baseline can be ratcheted down.
 *
 * Source-text probe ratchet (Test-Suite v2 Phase 0c, `t2-p1-ast-and-batch`): the same anti-pattern
 * evaded via raw string probes instead of `assert.match` — `src.includes('x')`, `src.indexOf(..)`,
 * `src.match(..)`, `/re/.test(src)`, ... on text obtained from `readFileSync(src/**)` (directly, via a
 * local reader helper, or via a variable derived from either). Same per-file / total / file-count
 * monotone ceiling as above (`BASELINE_SOURCE_TEXT_PROBES`); any NEW file with a probe fails.
 *
 * Ticket-prefixed filename ratchet: test files named after a sprint ticket (`v8-*`, `r3-*`, `m2-*`,
 * i.e. `<letters><digits>-*`) are changelog sprawl, not contracts. Per-prefix counts may only
 * decrease (`BASELINE_TICKET_PREFIX_FILES`); a new file under a capped prefix or a brand-new ticket
 * prefix fails. `ACTIVE_WAVE_TICKET_PREFIXES` (the in-flight test-suite v2 wave) is exempt.
 *
 * LOC-pin ceiling: `src.split('\n').length` line-count pins over `src/**` text in test files are
 * capped by the monotone total `BASELINE_TOTAL_LOC_PINS` (may only decrease).
 *
 * Usage:
 *   node scripts/check-test-shape.ts [--root <dir>] [--dir tests] [--json] [--print-baseline] [-h|--help]
 */
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { join, posix, relative, resolve, sep } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ts from 'typescript'

export interface TestShapeRegexHit {
  file: string
  line: number
  method: 'match' | 'doesNotMatch'
  excerpt: string
}

export type SourceTextProbeMethod =
  | 'includes' | 'indexOf' | 'lastIndexOf' | 'match' | 'matchAll' | 'search' | 'startsWith' | 'endsWith'
  | 'test' | 'exec'

export interface SourceTextProbeHit {
  file: string
  line: number
  method: SourceTextProbeMethod
  excerpt: string
}

export interface TestFileShapeReport {
  file: string
  srcTextReadLines: number[]
  sourceRegexAssertCount: number
  sourceRegexHits: TestShapeRegexHit[]
  locPinCount: number
  /** `.includes()` / `.indexOf()` / `/re/.test()` ... probes on raw `src/**` source text. */
  sourceTextProbeCount: number
  sourceTextProbeHits: SourceTextProbeHit[]
}

export interface TestShapeRegression {
  file: string
  kind:
    | 'new_file' | 'count_increased' | 'total_exceeded' | 'file_count_exceeded'
    | 'probe_new_file' | 'probe_count_increased' | 'probe_total_exceeded' | 'probe_file_count_exceeded'
    | 'ticket_prefix_new' | 'ticket_prefix_increased'
    | 'loc_pins_exceeded'
  baseline: number
  actual: number
  detail: string
}

export interface SourceTextProbeSummary {
  total: number
  files: number
  baselineTotal: number
  baselineFiles: number
  countsByFile: Record<string, number>
  reductions: TestShapeReduction[]
}

export interface TicketPrefixSummary {
  total: number
  countsByPrefix: Record<string, number>
  baselineTotal: number
  exemptPrefixes: string[]
  reductions: Array<{ prefix: string; baseline: number; actual: number }>
}

export interface TestShapeReduction {
  file: string
  baseline: number
  actual: number
}

export interface TestShapeScanOptions {
  rootDir?: string
  dir?: string
  baselineByFile?: Readonly<Record<string, number>>
  baselineTotal?: number
  baselineFiles?: number
  probeBaselineByFile?: Readonly<Record<string, number>>
  ticketPrefixBaseline?: Readonly<Record<string, number>>
  exemptTicketPrefixes?: readonly string[]
  locPinBaseline?: number
}

export interface TestShapeScanResult {
  ok: boolean
  rootDir: string
  dir: string
  filesScanned: number
  filesReadingSrcText: number
  filesWithSourceRegexAsserts: number
  totalSourceRegexAsserts: number
  totalLocPins: number
  locPinBaseline: number
  baselineFiles: number
  baselineTotal: number
  countsByFile: Record<string, number>
  flaggedFiles: TestFileShapeReport[]
  regressions: TestShapeRegression[]
  reductions: TestShapeReduction[]
  sourceTextProbes: SourceTextProbeSummary
  ticketPrefixes: TicketPrefixSummary
  durationMs: number
}

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const EXCLUDED_DIRS = new Set(['node_modules', '.git', 'dist', '.output', 'coverage'])
const SRC_PATH_LITERAL_RE = /(?:^|[/\\])src(?:[/\\]|$)/
const TESTS_PATH_LITERAL_RE = /(?:^|[/\\])tests(?:[/\\]|$)/

/**
 * Monotone per-file baseline of `assert.match` / `assert.doesNotMatch` calls in test files that
 * read `src/**` source text (`readFileSync`/`readFile`). Counts may ONLY decrease over time.
 */
export const BASELINE_SOURCE_TEXT_REGEX_ASSERTS: Readonly<Record<string, number>> = Object.freeze({
  'tests/arch-a1-engine.test.ts': 2,
  'tests/arch-c3-store-repos.test.ts': 5,
  'tests/arch-p2-patch-gate6.test.ts': 8,
  'tests/arch-u2-control-plane.test.ts': 26,
  'tests/audit-compute-lab-fixes.test.ts': 2,
  'tests/audit-proof-a.test.ts': 7,
  'tests/dedupe-veto.test.ts': 4,
  'tests/findings-view-conformance.test.ts': 2,
  'tests/fix-m2-budgets-seal.test.ts': 2,
  'tests/fix-m2-edge-binding.test.ts': 5,
  'tests/fix-m2-prompt-skills.test.ts': 5,
  'tests/fix-run-header-qa.test.ts': 4,
  'tests/fix-signed-url-oracle.test.ts': 2,
  'tests/movea-oracle-invar.test.ts': 1,
  'tests/movea-waveb-v8.test.ts': 3,
  'tests/path-parity.test.ts': 3,
  'tests/r2-22-dedup-perms.test.ts': 3,
  'tests/r2-ws15-verify-ux.test.ts': 4,
  'tests/r2-ws18-dood-worker.test.ts': 1,
  'tests/r3-browser-session.test.ts': 5,
  'tests/r3-chromium-sandbox.test.ts': 6,
  'tests/r3-graph-host.test.ts': 2,
  'tests/r3-node-hardening.test.ts': 15,
  'tests/r3-scope-ranking.test.ts': 4,
  'tests/r3-ui-curl.test.ts': 2,
  'tests/r4-gate6-retest.test.ts': 4,
  'tests/r4-host-compute.test.ts': 3,
  'tests/r4-orchestration-lifecycle.test.ts': 3,
  'tests/r4-repo-isolation.test.ts': 2,
  'tests/step-status-agreement.test.ts': 2,
  'tests/sys-contract-canary.test.ts': 6,
  'tests/sys-q2-repo-tools.test.ts': 6,
  'tests/sys-q7-ui-reports.test.ts': 21,
  'tests/sys-q8-patch-retest.test.ts': 3,
  'tests/t1-killswitch-nav.test.ts': 8,
  'tests/t2-composite-hydrate.test.ts': 2,
  'tests/tw4-foundation.test.ts': 30,
  'tests/universal-browser-auth.test.ts': 10,
  'tests/ux-consent-sticky.test.ts': 4,
  'tests/ux-edit-sources-repos.test.ts': 11,
  'tests/ux-round0-stepper.test.ts': 17,
  'tests/ux-run-leases-rename.test.ts': 19,
  'tests/ux-wave-run-controls.test.ts': 17,
  'tests/ux-wave-settings-auth.test.ts': 11,
  'tests/ux-zero-persona-warn.test.ts': 2,
  'tests/v4-e2e-tiers.test.ts': 41,
  'tests/v4-m3-worker-sast-templates.test.ts': 8,
  'tests/v5-m1-wiring-correctness.test.ts': 15,
  'tests/v5-security-lab2.test.ts': 3,
  'tests/v5-security-repo.test.ts': 6,
  'tests/v6-coordinator.test.ts': 1,
  'tests/v6-floor.test.ts': 4,
  'tests/v7-confirm-consistency.test.ts': 3,
  'tests/v7-proofreceipt.test.ts': 9,
  'tests/v8-composite-receipt.test.ts': 2,
  'tests/v8-invariant-synthesizer.test.ts': 1,
  'tests/v8-m2-soundness-fixes.test.ts': 3,
  'tests/v8-patch-retest.test.ts': 9,
  'tests/v8-q26-provenance-soundness.test.ts': 6,
  'tests/v8-q27-fix-binding.test.ts': 13,
  'tests/v8-q27-fix-sdk-ergo.test.ts': 3,
  'tests/v8-q34-verify-binding.test.ts': 9,
  'tests/v8-sdk-adoption.test.ts': 3,
  'tests/v8-sdk-strict-camel.test.ts': 4,
  'tests/v8-wire-graph.test.ts': 1,
  'tests/wavea-route-template.test.ts': 3,
})

export const BASELINE_TOTAL_SOURCE_TEXT_REGEX_ASSERTS: number = Object.values(
  BASELINE_SOURCE_TEXT_REGEX_ASSERTS,
).reduce((sum, n) => sum + n, 0)

export const BASELINE_FILES_WITH_SOURCE_TEXT_REGEX_ASSERTS: number = Object.keys(
  BASELINE_SOURCE_TEXT_REGEX_ASSERTS,
).length

/**
 * Monotone per-file baseline of raw string/regex probes (`.includes()`, `.indexOf()`, `.match()`,
 * `/re/.test()`, ...) on `src/**` source text read by test files. Counts may ONLY decrease over time.
 * Regenerate (only ever downward) with `node scripts/check-test-shape.ts --print-baseline`.
 */
export const BASELINE_SOURCE_TEXT_PROBES: Readonly<Record<string, number>> = Object.freeze({
  'tests/arch-a1-engine.test.ts': 6,
  'tests/arch-a2-platform.test.ts': 5,
  'tests/arch-b2-exec-cleanup.test.ts': 6,
  'tests/arch-c1-verify-kernel.test.ts': 3,
  'tests/arch-c2-thin-sdk.test.ts': 1,
  'tests/arch-c3-store-repos.test.ts': 6,
  'tests/arch-o1o2-prompt-sdk.test.ts': 1,
  'tests/arch-u1u4-ui-scale.test.ts': 10,
  'tests/arch-u2-control-plane.test.ts': 2,
  'tests/arch-w0b-kernel-gov.test.ts': 4,
  'tests/arch-w1a-boundary-auth.test.ts': 5,
  'tests/arch-w1c-runtime-llm.test.ts': 2,
  'tests/arch-w2a-broker-pipeline.test.ts': 1,
  'tests/arch-w2c-agent-runtime.test.ts': 1,
  'tests/arch-w3c-assignments.test.ts': 1,
  'tests/arch-w4a1-floor-replay-demotion.test.ts': 1,
  'tests/arch-w4d0-shim-codemod.test.ts': 2,
  'tests/bughunt-batch-01.test.ts': 1,
  'tests/contract-wiring.test.ts': 14,
  'tests/findings-view-conformance.test.ts': 2,
  'tests/fix-m2-budgets-seal.test.ts': 1,
  'tests/fix-m2-edge-binding.test.ts': 2,
  'tests/fix-m2-prompt-skills.test.ts': 4,
  'tests/fix-run-header-qa.test.ts': 1,
  'tests/movea-oracle-invar.test.ts': 2,
  'tests/movea-waveb-v8.test.ts': 3,
  'tests/path-parity.test.ts': 1,
  'tests/r2-17-persona-typed.test.ts': 1,
  'tests/r2-21-prov-policy.test.ts': 2,
  'tests/r2-22-dedup-perms.test.ts': 7,
  'tests/r2-ws15-verify-ux.test.ts': 6,
  'tests/r2-ws18-dood-worker.test.ts': 2,
  'tests/r3-09-reach-gate.test.ts': 1,
  'tests/r3-browser-session.test.ts': 2,
  'tests/r3-graph-host.test.ts': 3,
  'tests/r3-oracle-invariants.test.ts': 2,
  'tests/r3-scope-ranking.test.ts': 2,
  'tests/r3-ui-curl.test.ts': 5,
  'tests/r4-gate6-retest.test.ts': 2,
  'tests/r4-host-compute.test.ts': 3,
  'tests/r4-oracle-invariants.test.ts': 1,
  'tests/sys-q2-repo-tools.test.ts': 1,
  'tests/sys-q7-ui-reports.test.ts': 3,
  'tests/sys-q8-patch-retest.test.ts': 4,
  'tests/t1-killswitch-nav.test.ts': 2,
  'tests/taxonomy-exhaustiveness.test.ts': 3,
  'tests/ux-consent-sticky.test.ts': 4,
  'tests/ux-persona-error-row.test.ts': 1,
  'tests/ux-rail-opt1.test.ts': 5,
  'tests/ux-run-leases-rename.test.ts': 1,
  'tests/ux-wave-project-forms.test.ts': 3,
  'tests/ux-wave-run-stream.test.ts': 29,
  'tests/ux-wave-settings-auth.test.ts': 1,
  'tests/ux-zero-persona-warn.test.ts': 2,
  'tests/v4-e2e-tiers.test.ts': 1,
  'tests/v5-m1-wiring-correctness.test.ts': 12,
  'tests/v6-coordinator-wire.test.ts': 6,
  'tests/v6-coordinator.test.ts': 5,
  'tests/v6-floor.test.ts': 2,
  'tests/v7-confirm-consistency.test.ts': 1,
  'tests/v7-proofreceipt.test.ts': 11,
  'tests/v7-subdomain-discovery.test.ts': 1,
  'tests/v8-capability-ledger.test.ts': 1,
  'tests/v8-composite-receipt.test.ts': 1,
  'tests/v8-derived-custody.test.ts': 2,
  'tests/v8-frontier-scheduler.test.ts': 1,
  'tests/v8-invariant-synthesizer.test.ts': 1,
  'tests/v8-multihop-skills.test.ts': 2,
  'tests/v8-patch-retest.test.ts': 1,
  'tests/v8-q27-fix-sdk-ergo.test.ts': 5,
  'tests/v8-sdk-adoption.test.ts': 1,
  'tests/v8-sdk-strict-camel.test.ts': 7,
  'tests/v8-wire-graph.test.ts': 3,
  'tests/v9-shared-worker-rpc.test.ts': 1,
  'tests/wavea-route-template.test.ts': 8,
  'tests/wavea-skills-kovo.test.ts': 9,
})

/**
 * Monotone per-prefix ceiling of sprint-ticket-prefixed test filenames (`<letters><digits>-*`).
 * Counts may ONLY decrease (consolidate ticket suites into domain suites); a prefix absent here is 0.
 */
export const BASELINE_TICKET_PREFIX_FILES: Readonly<Record<string, number>> = Object.freeze({
  'a2': 1,
  'a3': 1,
  'c1': 1,
  'd1': 1,
  'd2': 1,
  'e1': 1,
  'm2': 11,
  'move2': 1,
  'move3': 1,
  'p0': 3,
  'p1': 1,
  'r10': 2,
  'r2': 22,
  'r3': 39,
  'r4': 14,
  'r9': 2,
  't1': 6,
  't3': 2,
  'tw4': 1,
  'v2': 1,
  'v3': 2,
  'v4': 10,
  'v5': 27,
  'v6': 21,
  'v7': 35,
  'v8': 57,
  'v9': 31,
})

/**
 * In-flight wave prefixes exempt from the ticket-prefix ceiling: the Test-Suite v2 wave (`t2-*`) and
 * the live v10 feature wave (`v10-*`) still land suites under these prefixes until the consolidation
 * wave renames them. Remove an entry once its wave merges; its files then fall under
 * `BASELINE_TICKET_PREFIX_FILES` (regenerate with `--print-baseline`).
 */
export const ACTIVE_WAVE_TICKET_PREFIXES: readonly string[] = Object.freeze(['t2', 'v10'])

/**
 * Monotone ceiling on total LOC pins (`src.split('\n').length` over `src/**` text) across test files.
 * May ONLY decrease; regenerate with `--print-baseline`.
 */
export const BASELINE_TOTAL_LOC_PINS: number = 47

const TICKET_PREFIX_RE = /^([a-z]{1,4}\d+[a-z]?)-/
/** `<letters><digits>` stems that are vocabulary, not tickets. */
const NON_TICKET_PREFIXES = new Set(['e2e'])

/** Sprint-ticket prefix of a test file basename (`tests/v8-foo.test.ts` -> `v8`), or null. */
export function ticketPrefixOf(file: string): string | null {
  const base = file.split(/[/\\]/).pop() ?? file
  const m = TICKET_PREFIX_RE.exec(base)
  if (!m || NON_TICKET_PREFIXES.has(m[1]!)) return null
  return m[1]!
}

function toPosix(p: string): string {
  return sep === '/' ? p : p.split(sep).join(posix.sep)
}

function collectTestFiles(rootDir: string, relDir: string): string[] {
  const startAbs = join(rootDir, relDir)
  if (!existsSync(startAbs)) return []
  const out: string[] = []
  const walk = (dirAbs: string) => {
    const entries = readdirSync(dirAbs, { withFileTypes: true })
    entries.sort((a, b) => a.name.localeCompare(b.name))
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue
      const full = join(dirAbs, entry.name)
      if (entry.isDirectory()) {
        if (EXCLUDED_DIRS.has(entry.name)) continue
        walk(full)
      } else if (entry.isFile() && entry.name.endsWith('.test.ts')) {
        out.push(toPosix(relative(rootDir, full)))
      }
    }
  }
  walk(startAbs)
  return out
}

function exprReferencesSrcPath(node: ts.Node, sf: ts.SourceFile): boolean {
  let sawSrc = false
  let sawOnlyTests = false
  const visit = (n: ts.Node) => {
    if (sawSrc) return
    if (ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n)) {
      const text = n.text.replace(/\\/g, '/')
      if (text === 'src' || SRC_PATH_LITERAL_RE.test(text)) {
        if (!TESTS_PATH_LITERAL_RE.test(text) || text.includes('/src/')) {
          sawSrc = true
          return
        }
      } else if (TESTS_PATH_LITERAL_RE.test(text)) {
        sawOnlyTests = true
      }
    } else if (ts.isTemplateExpression(n)) {
      const head = n.head.text.replace(/\\/g, '/')
      if (SRC_PATH_LITERAL_RE.test(head)) {
        sawSrc = true
        return
      }
      for (const span of n.templateSpans) {
        const lit = span.literal.text.replace(/\\/g, '/')
        if (SRC_PATH_LITERAL_RE.test(lit)) {
          sawSrc = true
          return
        }
        visit(span.expression)
      }
      return
    }
    ts.forEachChild(n, visit)
  }
  visit(node)
  if (sawSrc) return true
  if (sawOnlyTests) return false
  const raw = node.getText(sf)
  return /\b(?:SRC_DIR|SERVER_DIR|SRC_ROOT|SERVER_ROOT|SOURCE_PATH)\b/.test(raw)
}

function isReadFileCall(expr: ts.Expression): boolean {
  if (ts.isIdentifier(expr)) {
    return expr.text === 'readFileSync' || expr.text === 'readFile'
  }
  if (ts.isPropertyAccessExpression(expr)) {
    return expr.name.text === 'readFileSync' || expr.name.text === 'readFile'
  }
  return false
}

function getAssertRegexMethod(expr: ts.Expression): 'match' | 'doesNotMatch' | null {
  if (ts.isPropertyAccessExpression(expr) && ts.isIdentifier(expr.expression)) {
    if (expr.expression.text === 'assert' && (expr.name.text === 'match' || expr.name.text === 'doesNotMatch')) {
      return expr.name.text
    }
  }
  return null
}

function isLineSplitLengthExpr(node: ts.PropertyAccessExpression, sf: ts.SourceFile): boolean {
  if (node.name.text !== 'length') return false
  if (!ts.isCallExpression(node.expression)) return false
  const callee = node.expression.expression
  if (!ts.isPropertyAccessExpression(callee) || callee.name.text !== 'split') return false
  const firstArg = node.expression.arguments[0]
  if (!firstArg) return false
  const argText = firstArg.getText(sf)
  return argText === "'\\n'" || argText === '"\\n"' || /\\n/.test(argText)
}

/** String methods whose receiver is the probed text (`src.includes('x')`). */
const PROBE_RECEIVER_METHODS: ReadonlySet<string> = new Set([
  'includes', 'indexOf', 'lastIndexOf', 'match', 'matchAll', 'search', 'startsWith', 'endsWith',
])
/** RegExp methods whose first argument is the probed text (`/re/.test(src)`). */
const PROBE_ARGUMENT_METHODS: ReadonlySet<string> = new Set(['test', 'exec'])
/** Text-preserving transforms: `readFileSync(src).toString().slice(..)` is still source text. */
const TEXT_TRANSFORM_METHODS: ReadonlySet<string> = new Set([
  'toString', 'slice', 'substring', 'substr', 'replace', 'replaceAll', 'trim', 'trimStart', 'trimEnd',
  'toLowerCase', 'toUpperCase', 'normalize', 'concat',
])

function functionLikeBody(node: ts.Node): ts.Node | undefined {
  if (ts.isFunctionDeclaration(node) || ts.isFunctionExpression(node) || ts.isArrowFunction(node)) return node.body
  return undefined
}

/**
 * Analyze a single TypeScript test file using parser-only AST (`ts.createSourceFile`).
 */
export function analyzeTestFileShape(sourceText: string, fileLabel: string): TestFileShapeReport {
  const sf = ts.createSourceFile(fileLabel, sourceText, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  const srcPathVars = new Set<string>()
  const srcTextReadLines: number[] = []
  const regexCalls: TestShapeRegexHit[] = []
  let locPinCount = 0

  // Pass 1: collect local variables initialized with a `src/` path expression.
  const collectPathVars = (node: ts.Node) => {
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
      if (exprReferencesSrcPath(node.initializer, sf)) {
        srcPathVars.add(node.name.text)
      }
    }
    ts.forEachChild(node, collectPathVars)
  }
  collectPathVars(sf)

  const referencesSrcArg = (arg: ts.Expression): boolean => {
    if (exprReferencesSrcPath(arg, sf)) return true
    let found = false
    const checkIds = (n: ts.Node) => {
      if (found) return
      if (ts.isIdentifier(n) && srcPathVars.has(n.text)) {
        found = true
        return
      }
      ts.forEachChild(n, checkIds)
    }
    checkIds(arg)
    return found
  }

  const isSrcReadCall = (call: ts.CallExpression): boolean =>
    isReadFileCall(call.expression) && call.arguments.length > 0 && referencesSrcArg(call.arguments[0]!)
  // Source-text probes need a file read; skip the taint passes for the (majority of) files without one.
  const mayReadFiles = sourceText.includes('readFile')

  // Pass 1b: local reader helpers (one walk, tracking enclosing named functions). `srcReaderFns`
  // always return src text; `fileReaderFns` return file text, which is src text when called with a
  // src/** path argument.
  const srcReaderFns = new Set<string>()
  const fileReaderFns = new Set<string>()
  if (mayReadFiles) {
    const enclosing: string[] = []
    const collectReaders = (node: ts.Node) => {
      let name: string | undefined
      if (ts.isFunctionDeclaration(node) && node.name) name = node.name.text
      else if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer && functionLikeBody(node.initializer)) {
        name = node.name.text
      }
      if (ts.isCallExpression(node) && isReadFileCall(node.expression)) {
        const readsSrc = isSrcReadCall(node)
        for (const fn of enclosing) (readsSrc ? srcReaderFns : fileReaderFns).add(fn)
      }
      if (name) enclosing.push(name)
      ts.forEachChild(node, collectReaders)
      if (name) enclosing.pop()
    }
    collectReaders(sf)
    for (const fn of srcReaderFns) fileReaderFns.delete(fn)
  }

  // Pass 1c: variables holding src/** text (to a fixpoint, so `const a = read(..); const b = a.trim()` taints both).
  const srcTextVars = new Set<string>()
  const isSrcTextExpr = (expr: ts.Expression): boolean => {
    let cur: ts.Expression = expr
    for (;;) {
      if (
        ts.isParenthesizedExpression(cur) || ts.isAsExpression(cur) || ts.isNonNullExpression(cur)
        || ts.isAwaitExpression(cur) || ts.isTypeAssertionExpression(cur) || ts.isSatisfiesExpression(cur)
      ) {
        cur = cur.expression
        continue
      }
      if (ts.isIdentifier(cur)) return srcTextVars.has(cur.text)
      if (!ts.isCallExpression(cur)) return false
      if (isSrcReadCall(cur)) return true
      const callee = cur.expression
      if (ts.isIdentifier(callee)) {
        if (srcReaderFns.has(callee.text)) return true
        return fileReaderFns.has(callee.text) && cur.arguments.some(a => referencesSrcArg(a))
      }
      if (ts.isPropertyAccessExpression(callee) && TEXT_TRANSFORM_METHODS.has(callee.name.text)) {
        cur = callee.expression
        continue
      }
      return false
    }
  }
  for (let pass = 0; mayReadFiles && pass < 4; pass += 1) {
    const before = srcTextVars.size
    const collectTextVars = (node: ts.Node) => {
      if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer && isSrcTextExpr(node.initializer)) {
        srcTextVars.add(node.name.text)
      } else if (
        ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsToken
        && ts.isIdentifier(node.left) && isSrcTextExpr(node.right)
      ) {
        srcTextVars.add(node.left.text)
      }
      ts.forEachChild(node, collectTextVars)
    }
    collectTextVars(sf)
    if (srcTextVars.size === before) break
  }
  const probeHits: SourceTextProbeHit[] = []
  const probeMethodOf = (call: ts.CallExpression): SourceTextProbeMethod | null => {
    if (!mayReadFiles) return null
    const callee = call.expression
    if (!ts.isPropertyAccessExpression(callee)) return null
    const name = callee.name.text
    if (PROBE_RECEIVER_METHODS.has(name) && isSrcTextExpr(callee.expression)) return name as SourceTextProbeMethod
    const arg0 = call.arguments[0]
    if (PROBE_ARGUMENT_METHODS.has(name) && arg0 && isSrcTextExpr(arg0)) return name as SourceTextProbeMethod
    return null
  }

  // Pass 2: collect readFileSync(src/**), assert.match / assert.doesNotMatch, source-text probes, and LOC pins.
  const visit = (node: ts.Node) => {
    if (ts.isCallExpression(node)) {
      const probe = probeMethodOf(node)
      if (probe) {
        const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
        const excerpt = node.getText(sf).replace(/\s+/g, ' ').trim().slice(0, 120)
        probeHits.push({ file: fileLabel, line, method: probe, excerpt })
      }
      if (isReadFileCall(node.expression) && node.arguments.length > 0 && referencesSrcArg(node.arguments[0]!)) {
        const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
        srcTextReadLines.push(line)
      } else {
        const method = getAssertRegexMethod(node.expression)
        if (method) {
          const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
          const excerpt = node.getText(sf).replace(/\s+/g, ' ').trim().slice(0, 120)
          regexCalls.push({ file: fileLabel, line, method, excerpt })
        }
      }
    } else if (ts.isPropertyAccessExpression(node) && isLineSplitLengthExpr(node, sf)) {
      locPinCount += 1
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)

  const readsSrcText = srcTextReadLines.length > 0
  return {
    file: fileLabel,
    srcTextReadLines,
    sourceRegexAssertCount: readsSrcText ? regexCalls.length : 0,
    sourceRegexHits: readsSrcText ? regexCalls : [],
    locPinCount: readsSrcText ? locPinCount : 0,
    sourceTextProbeCount: probeHits.length,
    sourceTextProbeHits: probeHits,
  }
}

function ratchetCounts(
  counts: Readonly<Record<string, number>>,
  baseline: Readonly<Record<string, number>>,
): { grew: Array<{ key: string; baseline: number; actual: number }>; reduced: Array<{ key: string; baseline: number; actual: number }> } {
  const grew: Array<{ key: string; baseline: number; actual: number }> = []
  const reduced: Array<{ key: string; baseline: number; actual: number }> = []
  for (const key of [...new Set([...Object.keys(baseline), ...Object.keys(counts)])].sort()) {
    const expected = baseline[key] ?? 0
    const actual = counts[key] ?? 0
    if (actual > expected) grew.push({ key, baseline: expected, actual })
    else if (actual < expected) reduced.push({ key, baseline: expected, actual })
  }
  return { grew, reduced }
}

const sumValues = (r: Readonly<Record<string, number>>): number => Object.values(r).reduce((n, v) => n + v, 0)

export function scanTestShape(options: TestShapeScanOptions = {}): TestShapeScanResult {
  const t0 = Date.now()
  const rootDir = resolve(options.rootDir ?? REPO_ROOT)
  const dir = options.dir ?? 'tests'
  const baselineByFile = options.baselineByFile ?? BASELINE_SOURCE_TEXT_REGEX_ASSERTS
  const baselineTotal =
    options.baselineTotal ?? Object.values(baselineByFile).reduce((sum, n) => sum + n, 0)
  const baselineFiles = options.baselineFiles ?? Object.keys(baselineByFile).length

  const probeBaselineByFile = options.probeBaselineByFile ?? BASELINE_SOURCE_TEXT_PROBES
  const ticketPrefixBaseline = options.ticketPrefixBaseline ?? BASELINE_TICKET_PREFIX_FILES
  const exemptTicketPrefixes = [...(options.exemptTicketPrefixes ?? ACTIVE_WAVE_TICKET_PREFIXES)]
  const locPinBaseline = options.locPinBaseline ?? BASELINE_TOTAL_LOC_PINS

  const files = collectTestFiles(rootDir, dir)
  const probeCountsByFile: Record<string, number> = {}
  const ticketCountsByPrefix: Record<string, number> = {}
  const countsByFile: Record<string, number> = {}
  const flaggedFiles: TestFileShapeReport[] = []
  let filesReadingSrcText = 0
  let totalSourceRegexAsserts = 0
  let totalLocPins = 0

  for (const rel of files) {
    const abs = join(rootDir, rel)
    const sourceText = readFileSync(abs, 'utf8')
    const report = analyzeTestFileShape(sourceText, rel)
    if (report.sourceTextProbeCount > 0) probeCountsByFile[rel] = report.sourceTextProbeCount
    const prefix = ticketPrefixOf(rel)
    if (prefix && !exemptTicketPrefixes.includes(prefix)) ticketCountsByPrefix[prefix] = (ticketCountsByPrefix[prefix] ?? 0) + 1
    if (report.srcTextReadLines.length > 0) {
      filesReadingSrcText += 1
      totalLocPins += report.locPinCount
    }
    if (report.sourceRegexAssertCount > 0) {
      countsByFile[rel] = report.sourceRegexAssertCount
      flaggedFiles.push(report)
      totalSourceRegexAsserts += report.sourceRegexAssertCount
    }
  }

  const regressions: TestShapeRegression[] = []
  const reductions: TestShapeReduction[] = []

  const allFiles = new Set([...Object.keys(baselineByFile), ...Object.keys(countsByFile)])
  for (const file of [...allFiles].sort()) {
    const expected = baselineByFile[file] ?? 0
    const actual = countsByFile[file] ?? 0
    if (expected === 0 && actual > 0) {
      regressions.push({
        file,
        kind: 'new_file',
        baseline: 0,
        actual,
        detail: `${file}: introduced ${actual} source-text regex assertion(s) over src/**; test behavioral entry points instead`,
      })
    } else if (actual > expected) {
      regressions.push({
        file,
        kind: 'count_increased',
        baseline: expected,
        actual,
        detail: `${file}: source-text regex assertions grew (${actual} > baseline ${expected})`,
      })
    } else if (actual < expected) {
      reductions.push({ file, baseline: expected, actual })
    }
  }

  if (totalSourceRegexAsserts > baselineTotal) {
    regressions.push({
      file: '<total>',
      kind: 'total_exceeded',
      baseline: baselineTotal,
      actual: totalSourceRegexAsserts,
      detail: `total source-text regex assertions grew (${totalSourceRegexAsserts} > baseline ${baselineTotal})`,
    })
  }
  if (flaggedFiles.length > baselineFiles) {
    regressions.push({
      file: '<files>',
      kind: 'file_count_exceeded',
      baseline: baselineFiles,
      actual: flaggedFiles.length,
      detail: `files with source-text regex assertions grew (${flaggedFiles.length} > baseline ${baselineFiles})`,
    })
  }

  // Source-text probe ratchet (`.includes()` / `.indexOf()` / `/re/.test()` on src/** text).
  const probeTotal = sumValues(probeCountsByFile)
  const probeFiles = Object.keys(probeCountsByFile).length
  const probeBaselineTotal = sumValues(probeBaselineByFile)
  const probeBaselineFiles = Object.keys(probeBaselineByFile).length
  const probeRatchet = ratchetCounts(probeCountsByFile, probeBaselineByFile)
  for (const g of probeRatchet.grew) {
    regressions.push(
      g.baseline === 0
        ? {
            file: g.key,
            kind: 'probe_new_file',
            baseline: 0,
            actual: g.actual,
            detail: `${g.key}: introduced ${g.actual} source-text probe(s) (.includes()/.indexOf()/regex) over src/** text; test behavioral entry points instead`,
          }
        : {
            file: g.key,
            kind: 'probe_count_increased',
            baseline: g.baseline,
            actual: g.actual,
            detail: `${g.key}: source-text probes grew (${g.actual} > baseline ${g.baseline})`,
          },
    )
  }
  if (probeTotal > probeBaselineTotal) {
    regressions.push({
      file: '<total>',
      kind: 'probe_total_exceeded',
      baseline: probeBaselineTotal,
      actual: probeTotal,
      detail: `total source-text probes grew (${probeTotal} > baseline ${probeBaselineTotal})`,
    })
  }
  if (probeFiles > probeBaselineFiles) {
    regressions.push({
      file: '<files>',
      kind: 'probe_file_count_exceeded',
      baseline: probeBaselineFiles,
      actual: probeFiles,
      detail: `files with source-text probes grew (${probeFiles} > baseline ${probeBaselineFiles})`,
    })
  }

  if (totalLocPins > locPinBaseline) {
    regressions.push({
      file: '<total>',
      kind: 'loc_pins_exceeded',
      baseline: locPinBaseline,
      actual: totalLocPins,
      detail: `LOC pins on src/** text grew (${totalLocPins} > baseline ${locPinBaseline}); test behavior, not file length`,
    })
  }

  // Ticket-prefixed filename ratchet.
  const ticketRatchet = ratchetCounts(ticketCountsByPrefix, ticketPrefixBaseline)
  for (const g of ticketRatchet.grew) {
    const offenders = files.filter(f => ticketPrefixOf(f) === g.key).slice(-3).join(', ')
    regressions.push({
      file: `<prefix:${g.key}>`,
      kind: g.baseline === 0 ? 'ticket_prefix_new' : 'ticket_prefix_increased',
      baseline: g.baseline,
      actual: g.actual,
      detail:
        g.baseline === 0
          ? `new sprint-ticket test prefix '${g.key}-' (${g.actual} file(s): ${offenders}); name suites after the contract/domain they test, not the ticket`
          : `sprint-ticket test files with prefix '${g.key}-' grew (${g.actual} > baseline ${g.baseline}; e.g. ${offenders}); add cases to a domain suite instead of a new ticket-named file`,
    })
  }

  return {
    ok: regressions.length === 0,
    rootDir,
    dir,
    filesScanned: files.length,
    filesReadingSrcText,
    filesWithSourceRegexAsserts: flaggedFiles.length,
    totalSourceRegexAsserts,
    totalLocPins,
    locPinBaseline,
    baselineFiles,
    baselineTotal,
    countsByFile,
    flaggedFiles,
    regressions,
    reductions,
    sourceTextProbes: {
      total: probeTotal,
      files: probeFiles,
      baselineTotal: probeBaselineTotal,
      baselineFiles: probeBaselineFiles,
      countsByFile: probeCountsByFile,
      reductions: probeRatchet.reduced.map(r => ({ file: r.key, baseline: r.baseline, actual: r.actual })),
    },
    ticketPrefixes: {
      total: sumValues(ticketCountsByPrefix),
      countsByPrefix: ticketCountsByPrefix,
      baselineTotal: sumValues(ticketPrefixBaseline),
      exemptPrefixes: exemptTicketPrefixes,
      reductions: ticketRatchet.reduced.map(r => ({ prefix: r.key, baseline: r.baseline, actual: r.actual })),
    },
    durationMs: Date.now() - t0,
  }
}

function formatBaselineConstant(name: string, counts: Record<string, number>): string {
  const keys = Object.keys(counts).sort()
  const lines = [`export const ${name}: Readonly<Record<string, number>> = Object.freeze({`]
  for (const k of keys) {
    lines.push(`  '${k}': ${counts[k]},`)
  }
  lines.push('})')
  return lines.join('\n')
}

export function main(): void {
  const args = process.argv.slice(2)
  let rootDir = REPO_ROOT
  let dir = 'tests'
  let jsonOut = false
  let printBaseline = false

  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i]!
    if (arg === '--root' && args[i + 1]) {
      rootDir = resolve(args[++i]!)
    } else if (arg === '--dir' && args[i + 1]) {
      dir = args[++i]!
    } else if (arg === '--json') {
      jsonOut = true
    } else if (arg === '--print-baseline') {
      printBaseline = true
    } else if (arg === '-h' || arg === '--help') {
      console.log(
        'Usage: node scripts/check-test-shape.ts [--root <dir>] [--dir tests] [--json] [--print-baseline]  (prints all baseline constants)',
      )
      process.exit(0)
    } else {
      console.error(`Unknown option: ${arg}`)
      process.exit(2)
    }
  }

  const res = scanTestShape({ rootDir, dir })
  if (printBaseline) {
    console.log(formatBaselineConstant('BASELINE_SOURCE_TEXT_REGEX_ASSERTS', res.countsByFile))
    console.log(formatBaselineConstant('BASELINE_SOURCE_TEXT_PROBES', res.sourceTextProbes.countsByFile))
    console.log(formatBaselineConstant('BASELINE_TICKET_PREFIX_FILES', res.ticketPrefixes.countsByPrefix))
    console.log(`export const BASELINE_TOTAL_LOC_PINS: number = ${res.totalLocPins}`)
    process.exit(0)
  }
  if (jsonOut) {
    console.log(JSON.stringify(res, null, 2))
  } else if (res.ok) {
    const improved = res.reductions.length + res.sourceTextProbes.reductions.length + res.ticketPrefixes.reductions.length +
      (res.totalLocPins < res.locPinBaseline ? 1 : 0)
    const redNote = improved > 0
      ? ` (${improved} entr${improved === 1 ? 'y' : 'ies'} improved below baseline — run --print-baseline to tighten)`
      : ''
    const probes = res.sourceTextProbes
    const tickets = res.ticketPrefixes
    console.log(
      `check-test-shape: PASS (scanned=${res.filesScanned}, srcTextFiles=${res.filesReadingSrcText}, flaggedFiles=${res.filesWithSourceRegexAsserts}/${res.baselineFiles}, regexAsserts=${res.totalSourceRegexAsserts}/${res.baselineTotal}, ` +
        `probeFiles=${probes.files}/${probes.baselineFiles}, probes=${probes.total}/${probes.baselineTotal}, ticketFiles=${tickets.total}/${tickets.baselineTotal} (exempt: ${tickets.exemptPrefixes.join(',') || 'none'}), locPins=${res.totalLocPins}/${res.locPinBaseline}, ${res.durationMs}ms)${redNote}`,
    )
  } else {
    console.error(
      `check-test-shape: FAIL (flaggedFiles=${res.filesWithSourceRegexAsserts}/${res.baselineFiles}, regexAsserts=${res.totalSourceRegexAsserts}/${res.baselineTotal}, probes=${res.sourceTextProbes.total}/${res.sourceTextProbes.baselineTotal}, ticketFiles=${res.ticketPrefixes.total}/${res.ticketPrefixes.baselineTotal}, locPins=${res.totalLocPins}/${res.locPinBaseline}, regressions=${res.regressions.length}, ${res.durationMs}ms):`,
    )
    for (const r of res.regressions) {
      console.error(`  - ${r.detail}`)
    }
  }
  process.exit(res.ok ? 0 : 1)
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main()
}
