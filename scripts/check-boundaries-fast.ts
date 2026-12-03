#!/usr/bin/env node
/**
 * Fast Static AST Boundary Gate (stream S0, Pillar 0).
 *
 * Standalone (<2s), parser-only (`ts.createSourceFile`, no typechecker) port of the pure-AST
 * invariants in `tests/boundaries.test.ts` §11 (WS-20 CI AST lints) so every `scripts/worker-gate.sh`
 * run catches them without the Docker-gated `tests/boundaries.test.ts` suite:
 *
 *   - `WS-20-REGEXP`        — zero unallowlisted non-literal `new RegExp(x)` / `RegExp(x)` calls in
 *                             `src/server/**` (per-file conserved-mass count ratchet, core regex
 *                             modules exempt).
 *   - `WS-20-EGRESS`        — direct `EgressGateway.egress*` transport calls (property/element
 *                             access, destructuring, or named `egress*` imports from `egress-gateway`)
 *                             stay confined to the broker/gateway/provider/auth allowlist.
 *   - `WS-20-LOOPBACK-PROXY`— `EgressGateway.createLoopbackProxy` usage stays confined to its allowlist.
 *
 * Allowlist paths resolve through the W0-A move ledger (`scripts/path-moves.json`) exactly like
 * `tests/boundaries.test.ts`. `tests/sim/harness-smoke.test.ts` pins the allowlist constants below
 * against the literals in `tests/boundaries.test.ts` so the two copies can never drift silently.
 *
 * Usage:
 *   node scripts/check-boundaries-fast.ts [--root <dir>] [--json] [-h|--help]
 *
 * Exit codes: 0 = PASS, 1 = violations (each printed as `file:line [INVARIANT] reason`), 2 = usage/IO error.
 */
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import ts from 'typescript'
import {
  aliasMatches,
  evaluateAliasedCountBaseline,
  expandPathAliases,
  isKovoRepoRoot,
  KOVO_REPO_ROOT,
  loadMoveLedger,
} from './lib/path-aliases.ts'
import type { PathMoveLedger } from './lib/path-aliases.ts'

export type BoundaryInvariantId = 'WS-20-REGEXP' | 'WS-20-EGRESS' | 'WS-20-LOOPBACK-PROXY'

export interface BoundaryViolation {
  readonly invariant: BoundaryInvariantId
  /** Repo-relative POSIX path. */
  readonly file: string
  /** 1-based line number. */
  readonly line: number
  readonly reason: string
}

export interface SourceHit {
  readonly file: string
  readonly line: number
  readonly detail: string
}

export interface BoundaryCheckSummary {
  readonly id: BoundaryInvariantId
  readonly hits: number
  readonly violations: number
}

export interface FastBoundaryReport {
  readonly ok: boolean
  readonly root: string
  readonly filesScanned: number
  readonly filesParsed: number
  readonly checks: readonly BoundaryCheckSummary[]
  readonly violations: readonly BoundaryViolation[]
  readonly elapsedMs: number
}

// ---------------------------------------------------------------------------------------------
// Allowlists (mirrors tests/boundaries.test.ts §11; parity pinned by tests/sim/harness-smoke.test.ts)
// ---------------------------------------------------------------------------------------------

/** Core regex/redaction/escaped-literal modules allowed to construct RegExp instances. */
export const CORE_REGEXP_ALLOWLIST: readonly string[] = Object.freeze([
  'src/server/safe-regex.ts',
  'src/server/redact.ts',
  'src/server/approval-pattern.ts',
])

/** Shrinking per-file caps for escaped-literal / static-`.source` / numeric-template builders. */
export const PER_FILE_MAX_NON_LITERAL_REGEXP: Readonly<Record<string, number>> = Object.freeze({
  'src/server/broker.ts': 1,
  'src/server/composite-receipt.ts': 3,
  'src/server/deterministic-engine.ts': 2,
  'src/server/floor-recipe-engine.ts': 3,
  'src/server/lab-telemetry.ts': 1,
  'src/server/oracle-invariants.ts': 4,
  'src/server/patch-workflow.ts': 1,
  'src/server/phase0-recon.ts': 1,
  'src/server/probes/mass-assignment.ts': 1,
  'src/server/proof-receipt.ts': 2,
  'src/server/replay-verifier.ts': 1,
  'src/server/semantic-audit.ts': 2,
  'src/server/surface-engine.ts': 2,
  'src/server/v8-oracle-hydrate.ts': 1,
  'src/server/verify-rpc.ts': 9,
})

/** Direct `EgressGateway.egress*` call allowance per module (unlisted = 0). */
export const EGRESS_CALL_ALLOWLIST: Readonly<Record<string, number>> = Object.freeze({
  'src/server/egress-gateway.ts': Number.POSITIVE_INFINITY,
  'src/server/broker.ts': Number.POSITIVE_INFINITY,
  'src/server/runtime/llm/provider.ts': Number.POSITIVE_INFINITY,
  'src/server/persona-auth.ts': Number.POSITIVE_INFINITY,
  'src/server/web-search-tool.ts': 1,
  'src/server/verify-rpc.ts': 0,
})

/** Modules allowed to call `EgressGateway.createLoopbackProxy`. */
export const LOOPBACK_PROXY_ALLOWLIST: readonly string[] = Object.freeze([
  'src/server/egress-gateway.ts',
  'src/server/persona-auth.ts',
  'src/server/browser-session-auth.ts',
  'src/server/scoped-browser.ts',
])

const EGRESS_MODULE_SPECIFIER_RE = /(?:^|\/)egress-gateway(?:\.ts)?$/

// ---------------------------------------------------------------------------------------------
// Pure per-source scanners
// ---------------------------------------------------------------------------------------------

function toPosix(p: string): string {
  return p.replace(/\\/g, '/')
}

function parseSource(sourceText: string, filePath: string): ts.SourceFile {
  const kind = filePath.endsWith('.tsx') ? ts.ScriptKind.TSX : ts.ScriptKind.TS
  return ts.createSourceFile(filePath, sourceText, ts.ScriptTarget.Latest, true, kind)
}

function lineOf(sf: ts.SourceFile, node: ts.Node): number {
  return sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
}

/** Cheap textual pre-filter: a file without these tokens cannot produce a hit. */
function mayContainRegExpCall(sourceText: string): boolean {
  return sourceText.includes('RegExp')
}

function mayContainEgressUsage(sourceText: string): boolean {
  return sourceText.includes('EgressGateway') || sourceText.includes('egress-gateway')
}

function collectDynamicRegExpCalls(sf: ts.SourceFile, file: string, out: SourceHit[]): void {
  const visit = (node: ts.Node): void => {
    if (
      (ts.isNewExpression(node) || ts.isCallExpression(node)) &&
      ts.isIdentifier(node.expression) &&
      node.expression.text === 'RegExp'
    ) {
      const arg0 = node.arguments?.[0]
      const isStaticLiteral = arg0 !== undefined && (ts.isStringLiteral(arg0) || ts.isNoSubstitutionTemplateLiteral(arg0))
      if (!isStaticLiteral) {
        out.push({ file, line: lineOf(sf, node), detail: node.getText(sf).replace(/\s+/g, ' ').slice(0, 100) })
      }
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
}

interface EgressScan {
  readonly egress: SourceHit[]
  readonly loopbackProxy: SourceHit[]
}

function collectEgressUsages(sf: ts.SourceFile, file: string, out: EgressScan): void {
  const recordMember = (memberName: string, node: ts.Node): void => {
    if (memberName.startsWith('egress')) {
      out.egress.push({ file, line: lineOf(sf, node), detail: `EgressGateway.${memberName}` })
    } else if (memberName === 'createLoopbackProxy') {
      out.loopbackProxy.push({ file, line: lineOf(sf, node), detail: 'EgressGateway.createLoopbackProxy' })
    }
  }
  const visit = (node: ts.Node): void => {
    if (
      ts.isImportDeclaration(node) &&
      ts.isStringLiteral(node.moduleSpecifier) &&
      EGRESS_MODULE_SPECIFIER_RE.test(node.moduleSpecifier.text) &&
      node.importClause?.namedBindings &&
      ts.isNamedImports(node.importClause.namedBindings)
    ) {
      for (const el of node.importClause.namedBindings.elements) {
        if (el.isTypeOnly) continue
        const importedName = (el.propertyName ?? el.name).text
        if (importedName.startsWith('egress') || importedName === 'createLoopbackProxy') recordMember(importedName, el)
      }
    } else if (ts.isPropertyAccessExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === 'EgressGateway') {
      recordMember(node.name.text, node)
    } else if (
      ts.isElementAccessExpression(node) &&
      ts.isIdentifier(node.expression) &&
      node.expression.text === 'EgressGateway' &&
      ts.isStringLiteral(node.argumentExpression)
    ) {
      recordMember(node.argumentExpression.text, node)
    } else if (
      ts.isVariableDeclaration(node) &&
      ts.isObjectBindingPattern(node.name) &&
      node.initializer &&
      ts.isIdentifier(node.initializer) &&
      node.initializer.text === 'EgressGateway'
    ) {
      for (const el of node.name.elements) {
        const propName = el.propertyName
          ? (ts.isIdentifier(el.propertyName) ? el.propertyName.text : '')
          : (ts.isIdentifier(el.name) ? el.name.text : '')
        if (propName) recordMember(propName, el)
      }
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
}

/** Every non-literal `RegExp(...)` construction in one source text (no allowlist applied). */
export function findDynamicRegExpCalls(sourceText: string, filePath: string): SourceHit[] {
  const file = toPosix(filePath)
  const out: SourceHit[] = []
  if (!mayContainRegExpCall(sourceText)) return out
  collectDynamicRegExpCalls(parseSource(sourceText, file), file, out)
  return out
}

/**
 * Strict single-source WS-20 check with NO allowlist: every non-literal `RegExp(...)` construction is a
 * violation. Used for authoring-time checks of new modules and the synthetic smoke case.
 */
export function checkSourceTextForDynamicRegExp(sourceText: string, filePath: string): BoundaryViolation[] {
  return findDynamicRegExpCalls(sourceText, filePath).map(hit => ({
    invariant: 'WS-20-REGEXP' as const,
    file: hit.file,
    line: hit.line,
    reason: `non-literal RegExp construction (allowed <= 0): ${hit.detail}`,
  }))
}

// ---------------------------------------------------------------------------------------------
// Repository scan
// ---------------------------------------------------------------------------------------------

function walkTsFiles(dir: string, out: string[] = []): string[] {
  if (!existsSync(dir)) return out
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name)
    if (entry.isDirectory()) walkTsFiles(full, out)
    else if (entry.isFile() && (entry.name.endsWith('.ts') || entry.name.endsWith('.tsx'))) out.push(full)
  }
  return out
}

function countByFile(hits: readonly SourceHit[]): Record<string, number> {
  const counts: Record<string, number> = {}
  for (const hit of hits) counts[hit.file] = (counts[hit.file] ?? 0) + 1
  return counts
}

function overBudgetViolations(
  invariant: BoundaryInvariantId,
  hits: readonly SourceHit[],
  allowance: Readonly<Record<string, number>>,
  ledger: PathMoveLedger,
  label: string,
): BoundaryViolation[] {
  const byFile = new Map<string, SourceHit[]>()
  for (const hit of hits) byFile.set(hit.file, [...(byFile.get(hit.file) ?? []), hit])
  const out: BoundaryViolation[] = []
  for (const v of evaluateAliasedCountBaseline(countByFile(hits), allowance, ledger)) {
    for (const rel of v.group) {
      for (const hit of byFile.get(rel) ?? []) {
        out.push({
          invariant,
          file: hit.file,
          line: hit.line,
          reason: `${label} (group ${v.group.join(' + ')} has ${v.actual}, allowed <= ${v.allowed}): ${hit.detail}`,
        })
      }
    }
  }
  return out
}

export interface FastBoundaryOptions {
  /** Repository root to scan (defaults to the Kovo repo owning this script). */
  readonly root?: string
  /** Explicit move ledger (defaults to `<root>/scripts/path-moves.json`; missing tolerated only outside the Kovo repo). */
  readonly moveLedger?: PathMoveLedger
}

export function runFastBoundaryChecks(options: FastBoundaryOptions = {}): FastBoundaryReport {
  const t0 = performance.now()
  const root = resolve(options.root ?? KOVO_REPO_ROOT)
  const ledger = options.moveLedger
    ?? (isKovoRepoRoot(root) ? loadMoveLedger(root) : loadMoveLedger(root, undefined, { allowMissing: true }))
  const files = walkTsFiles(join(root, 'src', 'server')).sort()

  const regexpHits: SourceHit[] = []
  const egressScan: EgressScan = { egress: [], loopbackProxy: [] }
  const coreAllow = new Set(CORE_REGEXP_ALLOWLIST)
  let filesParsed = 0
  for (const full of files) {
    const rel = toPosix(full.slice(root.length + 1))
    const text = readFileSync(full, 'utf8')
    const wantRegExp = mayContainRegExpCall(text) && !aliasMatches(rel, ledger, alias => coreAllow.has(alias))
    const wantEgress = mayContainEgressUsage(text)
    if (!wantRegExp && !wantEgress) continue
    const sf = parseSource(text, rel)
    filesParsed += 1
    if (wantRegExp) collectDynamicRegExpCalls(sf, rel, regexpHits)
    if (wantEgress) collectEgressUsages(sf, rel, egressScan)
  }

  const regexpViolations = overBudgetViolations('WS-20-REGEXP', regexpHits, PER_FILE_MAX_NON_LITERAL_REGEXP, ledger, 'non-literal RegExp call over allowlist')
  const egressViolations = overBudgetViolations('WS-20-EGRESS', egressScan.egress, EGRESS_CALL_ALLOWLIST, ledger, 'direct EgressGateway.egress* call over allowlist')
  const loopbackAllow = new Set(LOOPBACK_PROXY_ALLOWLIST.flatMap(p => expandPathAliases(p, ledger)))
  const loopbackViolations: BoundaryViolation[] = egressScan.loopbackProxy
    .filter(hit => !loopbackAllow.has(hit.file))
    .map(hit => ({ invariant: 'WS-20-LOOPBACK-PROXY' as const, file: hit.file, line: hit.line, reason: 'unallowlisted EgressGateway.createLoopbackProxy usage' }))

  const violations = [...regexpViolations, ...egressViolations, ...loopbackViolations]
    .sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line || a.invariant.localeCompare(b.invariant))
  return {
    ok: violations.length === 0,
    root,
    filesScanned: files.length,
    filesParsed,
    checks: [
      { id: 'WS-20-REGEXP', hits: regexpHits.length, violations: regexpViolations.length },
      { id: 'WS-20-EGRESS', hits: egressScan.egress.length, violations: egressViolations.length },
      { id: 'WS-20-LOOPBACK-PROXY', hits: egressScan.loopbackProxy.length, violations: loopbackViolations.length },
    ],
    violations,
    elapsedMs: Math.round(performance.now() - t0),
  }
}

export function formatViolation(v: BoundaryViolation): string {
  return `${v.file}:${v.line} [${v.invariant}] ${v.reason}`
}

// ---------------------------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------------------------

function usage(): string {
  return 'Usage: node scripts/check-boundaries-fast.ts [--root <dir>] [--json] [-h|--help]'
}

export function main(argv: readonly string[]): number {
  let root: string | undefined
  let json = false
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!
    if (arg === '--json') json = true
    else if (arg === '--root') {
      const next = argv[i + 1]
      if (!next) { console.error(`--root requires a directory\n${usage()}`); return 2 }
      root = next
      i += 1
    } else if (arg.startsWith('--root=')) root = arg.slice('--root='.length)
    else if (arg === '-h' || arg === '--help') { console.log(usage()); return 0 }
    else { console.error(`unknown option: ${arg}\n${usage()}`); return 2 }
  }

  let report: FastBoundaryReport
  try {
    report = runFastBoundaryChecks(root ? { root } : {})
  } catch (err) {
    console.error(`check-boundaries-fast: ERROR ${err instanceof Error ? err.message : String(err)}`)
    return 2
  }

  if (json) {
    console.log(JSON.stringify(report, (_k, v: unknown) => (v === Number.POSITIVE_INFINITY ? 'Infinity' : v), 2))
    return report.ok ? 0 : 1
  }
  const summary = report.checks.map(c => `${c.id}=${c.violations === 0 ? 'ok' : `${c.violations} violation(s)`} (${c.hits} hits)`).join(', ')
  if (report.ok) {
    console.log(`PASS: fast boundary checks — ${report.checks.length} invariants, ${report.filesScanned} files scanned (${report.filesParsed} parsed) in ${report.elapsedMs}ms [${summary}]`)
    return 0
  }
  for (const v of report.violations) console.error(formatViolation(v))
  console.error(`FAIL: fast boundary checks — ${report.violations.length} violation(s) in ${report.elapsedMs}ms [${summary}]`)
  return 1
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  process.exitCode = main(process.argv.slice(2))
}
