#!/usr/bin/env node
/**
 * AST Empty-Catch Ratchet Lint for Lifecycle & Orchestration Files (`R3-07`).
 *
 * Fast (<1s), parser-only (`ts.createSourceFile`, no typechecker) scanner over:
 *   - `src/server/execution.ts`
 *   - `src/server/run-actor.ts`
 *   - `src/server/exec-*.ts`
 *   - `src/server/assignment-claim.ts`
 *   - `src/server/run-disposers.ts`
 *
 * Flags every TypeScript `CatchClause` whose block has zero statements (`catch {}`,
 * `catch { /* comment *\/ }`, `catch (e) {}`), which silently swallows lifecycle
 * settlement/requeue/eviction failures instead of routing through `settleOrReport(...)`.
 *
 * Strictly monotone (removal-only) baseline:
 *   - Fails (exit 1) if ANY watched file exceeds its per-file baseline count.
 *   - Fails (exit 1) if ANY newly added watched file introduces an empty catch (`0` allowed).
 *   - Fails (exit 1) if `src/server/assignment-claim.ts` or `src/server/run-disposers.ts` has >0.
 *   - Exits 0 at or below baseline, printing retired counts so the baseline can tighten downward.
 *
 * Move ledger (W0-A2, `scripts/path-moves.json` via `scripts/lib/path-aliases.ts`):
 *   - A ledger-recorded move/split destination of a watched lifecycle file (e.g. a file moved under
 *     `src/server/lifecycle/`) is watched too (lineage via `expandPathAliases`), so moving a file never
 *     silently drops it from the scan.
 *   - Per-file budgets are CONSERVED across each ledger-linked group (`evaluateAliasedCountBaseline`):
 *     a moved/split file keeps exactly its source budget, never a multiplied one.
 *   - Ledger-recorded `from` paths that are still pure re-export shims are skipped (never double-counted);
 *     a watched file that is a pure re-export shim WITHOUT a ledger entry fails closed (an unrecorded
 *     move would otherwise hide the destination from the scan).
 *   - A baselined lifecycle file with NO lineage alias in the tree fails closed in the owning checkout
 *     (unrecorded move or deletion: record the move in the ledger, or drop the baseline entry).
 *
 * Usage:
 *   node scripts/check-empty-catch.ts [--root <dir>] [--json] [--help]
 */
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { join, posix, relative, resolve, sep } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ts from 'typescript'
import { aliasMatches, evaluateAliasedCountBaseline, expandPathAliases, isKovoRepoRoot, isPureReexportShim, ledgerLinkedGroup, loadRepoMoveLedger, resolveCanonicalPath } from './lib/path-aliases.ts'
import type { PathMoveLedger } from './lib/path-aliases.ts'

/** Total empty catches across watched lifecycle files before R3-07 (`3a552f1` / pre-R3-07 HEAD). */
export const PRE_R3_07_EMPTY_CATCH_TOTAL = 188

/**
 * Strictly non-increasing per-file baseline of legacy empty `catch {}` blocks.
 * Counts may ONLY go down as remaining legacy blocks migrate to `settleOrReport(...)`.
 * New settlement/claim modules (`assignment-claim.ts`, `run-disposers.ts`) are pinned at 0.
 */
export const BASELINE_EMPTY_CATCH_BY_FILE: Readonly<Record<string, number>> = Object.freeze({
  'src/server/assignment-claim.ts': 0,
  'src/server/boundary/transport/exec-brokered-transport.ts': 2,
  'src/server/execution.ts': 63,
  'src/server/orchestration/assignments/exec-dispatch.ts': 10,
  'src/server/orchestration/assignments/exec-floor-lane.ts': 10,
  'src/server/orchestration/assignments/exec-worker-runner.ts': 2,
  'src/server/orchestration/exec-exchange.ts': 0,
  'src/server/orchestration/frontier/exec-board.ts': 11,
  'src/server/orchestration/planner/exec-recon-planner.ts': 48,
  'src/server/run-actor.ts': 23,
  'src/server/run-disposers.ts': 0,
  'src/server/verify/inline/exec-verify.ts': 9,
})

export const BASELINE_EMPTY_CATCH_TOTAL = Object.values(BASELINE_EMPTY_CATCH_BY_FILE).reduce((sum, n) => sum + n, 0)

export interface EmptyCatchHit {
  file: string
  line: number
  excerpt: string
}

export interface EmptyCatchAuditOptions {
  rootDir?: string
  baselineByFile?: Readonly<Record<string, number>>
  /** Move-ledger override (default: `loadRepoMoveLedger(rootDir)`; fails closed when malformed). */
  moveLedger?: PathMoveLedger
  /**
   * Fail when a baselined lifecycle file has no lineage alias in the tree (unrecorded move/deletion).
   * Default: the owning Kovo checkout only (hermetic fixture roots carry partial trees).
   */
  requireBaselinedFiles?: boolean
}

export interface EmptyCatchAuditResult {
  ok: boolean
  rootDir: string
  filesScanned: number
  totalEmptyCatches: number
  baselineTotal: number
  preR307Total: number
  countsByFile: Record<string, number>
  hits: EmptyCatchHit[]
  regressions: string[]
  retiredByFile: Record<string, number>
  /** Ledger-recorded `from` paths still present as pure re-export shims (skipped, never counted). */
  ledgerShims: string[]
  /** Baselined lifecycle files with no lineage alias present in the tree (fail closed). */
  missingBaselinedFiles: string[]
  durationMs: number
}

const WATCHED_LIFECYCLE_FILE_RE = /^(?:execution|run-actor|assignment-claim|run-disposers|exec-[a-z0-9-]+)\.ts$/i

function toPosix(p: string): string {
  return sep === '/' ? p : p.split(sep).join(posix.sep)
}

/** Watched-path predicate on a repo-relative path (top-level lifecycle name or explicit baseline key). */
function isWatchedLifecyclePath(relPath: string, baselineByFile: Readonly<Record<string, number>>): boolean {
  if (Object.hasOwn(baselineByFile, relPath)) return true
  const m = /^src\/server\/([^/]+)$/.exec(relPath)
  return Boolean(m && WATCHED_LIFECYCLE_FILE_RE.test(m[1]!) && !m[1]!.endsWith('.d.ts'))
}

function isExistingFile(abs: string): boolean {
  try {
    return statSync(abs).isFile()
  } catch {
    return false
  }
}

/**
 * Watched lifecycle files: top-level `src/server/` matches plus every ledger-recorded path (source or
 * destination) whose lineage includes a watched path. Ledger `from` paths that are pure re-export shims
 * are reported separately and never scanned.
 */
function collectWatchedLifecycleFiles(
  rootDir: string,
  baselineByFile: Readonly<Record<string, number>>,
  ledger: PathMoveLedger,
): { files: string[]; ledgerShims: string[] } {
  const serverDir = join(rootDir, 'src', 'server')
  const candidates = new Set<string>()
  if (existsSync(serverDir)) {
    for (const entry of readdirSync(serverDir, { withFileTypes: true })) {
      if (entry.isFile() && WATCHED_LIFECYCLE_FILE_RE.test(entry.name) && !entry.name.endsWith('.d.ts')) {
        candidates.add(toPosix(relative(rootDir, join(serverDir, entry.name))))
      }
    }
  }
  for (const move of ledger.moves) {
    for (const p of [move.from, move.to]) {
      if (isExistingFile(join(rootDir, p)) && aliasMatches(p, ledger, a => isWatchedLifecyclePath(a, baselineByFile))) candidates.add(p)
    }
  }
  const shimSources = new Set(ledger.moves.map(m => m.from))
  const files: string[] = []
  const ledgerShims: string[] = []
  for (const rel of [...candidates].sort()) {
    if (shimSources.has(rel) && isPureReexportShim(join(rootDir, rel))) ledgerShims.push(rel)
    else files.push(rel)
  }
  return { files, ledgerShims }
}

/** Cheap shape test on an already-parsed file: only directive prologues + `export ... from '...'`. */
function looksLikeReexportShim(sf: ts.SourceFile): boolean {
  const stmts = sf.statements.filter(st => !(ts.isExpressionStatement(st) && ts.isStringLiteral(st.expression)))
  return stmts.length > 0 && stmts.every(st => ts.isExportDeclaration(st) && st.moduleSpecifier !== undefined)
}

function scanFileForEmptyCatches(source: string, relFile: string): { hits: EmptyCatchHit[]; isShim: boolean } {
  const sf = ts.createSourceFile(relFile, source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  const lines = source.split(/\r?\n/)
  const hits: EmptyCatchHit[] = []

  const visit = (node: ts.Node): void => {
    if (ts.isCatchClause(node) && node.block.statements.length === 0) {
      const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
      hits.push({
        file: relFile,
        line,
        excerpt: (lines[line - 1] ?? '').trim().slice(0, 140),
      })
    }
    ts.forEachChild(node, visit)
  }

  visit(sf)
  return { hits, isShim: looksLikeReexportShim(sf) }
}

export function runEmptyCatchCheck(options: EmptyCatchAuditOptions = {}): EmptyCatchAuditResult {
  const t0 = Date.now()
  const rootDir = resolve(options.rootDir ?? join(fileURLToPath(import.meta.url), '../..'))
  const baselineByFile = options.baselineByFile ?? BASELINE_EMPTY_CATCH_BY_FILE
  const baselineTotal = Object.values(baselineByFile).reduce((sum, n) => sum + n, 0)
  const ledger = options.moveLedger ?? loadRepoMoveLedger(rootDir)

  const { files, ledgerShims } = collectWatchedLifecycleFiles(rootDir, baselineByFile, ledger)
  const ledgerSources = new Set(ledger.moves.map(m => m.from))
  const unrecordedShims: string[] = []
  const countsByFile: Record<string, number> = {}
  const hits: EmptyCatchHit[] = []
  const regressions: string[] = []
  const retiredByFile: Record<string, number> = {}
  let totalEmptyCatches = 0

  for (const relFile of files) {
    const source = readFileSync(join(rootDir, relFile), 'utf8')
    const { hits: fileHits, isShim } = scanFileForEmptyCatches(source, relFile)
    if (isShim && !ledgerSources.has(relFile)) unrecordedShims.push(relFile)
    countsByFile[relFile] = fileHits.length
    totalEmptyCatches += fileHits.length
    for (const h of fileHits) hits.push(h)
  }

  // Conserved-mass per-group ratchet (identical to the classic per-file rule with an empty ledger).
  for (const v of evaluateAliasedCountBaseline(countsByFile, baselineByFile, ledger)) {
    const label = v.group.length === 1 ? v.group[0]! : `ledger group [${v.group.join(', ')}]`
    const sampleLines = hits.filter(h => v.group.includes(h.file)).slice(0, 6).map(h => `${v.group.length === 1 ? '' : `${h.file}:`}L${h.line}`).join(', ')
    regressions.push(`${label}: ${v.actual} empty catch(es) exceeds monotone baseline ${v.allowed} (sample: ${sampleLines})`)
  }
  const seenGroups = new Set<string>()
  for (const relFile of files) {
    const group = ledgerLinkedGroup(relFile, ledger)
    const gk = group.join(' + ')
    if (seenGroups.has(gk)) continue
    seenGroups.add(gk)
    const actual = group.reduce((sum, f) => sum + (countsByFile[f] ?? 0), 0)
    const allowed = group.reduce((sum, f) => sum + (baselineByFile[f] ?? 0), 0)
    if (actual < allowed) retiredByFile[group.length === 1 ? relFile : gk] = allowed - actual
  }

  // Fail closed when a baselined lifecycle file vanished without a ledger-recorded destination.
  const scanned = new Set([...files, ...ledgerShims])
  const requireBaselinedFiles = options.requireBaselinedFiles ?? isKovoRepoRoot(rootDir)
  const missingBaselinedFiles = requireBaselinedFiles
    ? Object.keys(baselineByFile).filter(f => !expandPathAliases(f, ledger).some(a => scanned.has(a))).sort()
    : []
  for (const f of missingBaselinedFiles) {
    regressions.push(
      `${f}: baselined lifecycle file not found and no ledger-recorded destination exists `
      + `(record the move in scripts/path-moves.json, or remove the retired baseline entry)`,
    )
  }

  for (const f of unrecordedShims) {
    regressions.push(
      `${f}: watched lifecycle file is a pure re-export shim with no scripts/path-moves.json entry `
      + `(record the move so its destination stays under the empty-catch ratchet)`,
    )
  }

  return {
    ok: regressions.length === 0 && totalEmptyCatches <= baselineTotal,
    rootDir,
    filesScanned: files.length,
    totalEmptyCatches,
    baselineTotal,
    preR307Total: PRE_R3_07_EMPTY_CATCH_TOTAL,
    countsByFile,
    hits,
    regressions,
    retiredByFile,
    ledgerShims,
    missingBaselinedFiles,
    durationMs: Date.now() - t0,
  }
}

export interface ClaimDisciplineViolation {
  file: string
  line: number
  kind: 'raw_running_write' | 'hardcoded_lease_literal'
  excerpt: string
}

export interface ClaimDisciplineResult {
  ok: boolean
  filesScanned: number
  violations: ClaimDisciplineViolation[]
}

/**
 * AST guard (`R3-07`): verifies that migrated claim-owner files (`execution.ts`, `store-runs.ts`)
 * never write assignment `status: 'running'` directly via `updateWorker(...)` outside
 * `claimAssignment()` and never hard-code 10/15-minute `leaseExpiresAt` literals outside
 * `run-safety-budgets.ts`.
 */
export function runClaimDisciplineCheck(
  rootDir = resolve(join(fileURLToPath(import.meta.url), '../..')),
  files: readonly string[] = ['src/server/execution.ts', 'src/server/storage/repos/runs.ts'],
): ClaimDisciplineResult {
  const violations: ClaimDisciplineViolation[] = []
  // W2-D: follow the move ledger so a D3=A `export *` shim never turns this guard vacuous.
  const moveLedger = loadRepoMoveLedger(rootDir)
  for (const rel of files) {
    const abs = join(rootDir, resolveCanonicalPath(rel, moveLedger))
    if (!existsSync(abs)) continue
    const source = readFileSync(abs, 'utf8')
    const lines = source.split(/\r?\n/)
    const sf = ts.createSourceFile(rel, source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
    const visit = (node: ts.Node): void => {
      if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression) && node.expression.name.text === 'updateWorker') {
        const arg = node.arguments[1]
        if (arg && ts.isObjectLiteralExpression(arg)) {
          for (const prop of arg.properties) {
            if (!ts.isPropertyAssignment(prop)) continue
            const propName = ts.isIdentifier(prop.name) || ts.isStringLiteral(prop.name) ? prop.name.text : ''
            if (propName === 'status' && ts.isStringLiteral(prop.initializer) && prop.initializer.text === 'running') {
              const line = sf.getLineAndCharacterOfPosition(prop.getStart(sf)).line + 1
              violations.push({ file: rel, line, kind: 'raw_running_write', excerpt: (lines[line - 1] ?? '').trim().slice(0, 140) })
            }
          }
        }
      } else if (ts.isPropertyAssignment(node)) {
        const propName = ts.isIdentifier(node.name) || ts.isStringLiteral(node.name) ? node.name.text : ''
        if (propName === 'leaseExpiresAt' && /\b(?:10|15)\s*\*\s*60_?000\b/.test(node.initializer.getText(sf))) {
          const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
          violations.push({ file: rel, line, kind: 'hardcoded_lease_literal', excerpt: (lines[line - 1] ?? '').trim().slice(0, 140) })
        }
      }
      ts.forEachChild(node, visit)
    }
    visit(sf)
  }
  return { ok: violations.length === 0, filesScanned: files.length, violations }
}

function parseArgs(argv: string[]): { rootDir?: string; json: boolean; help: boolean } {
  const out: { rootDir?: string; json: boolean; help: boolean } = { json: false, help: false }
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!
    if (arg === '--json') out.json = true
    else if (arg === '--help' || arg === '-h') out.help = true
    else if (arg === '--root' && argv[i + 1]) out.rootDir = argv[++i]!
  }
  return out
}

export function main(): void {
  const args = parseArgs(process.argv.slice(2))
  if (args.help) {
    console.log('Usage: node scripts/check-empty-catch.ts [--root <dir>] [--json]')
    process.exit(0)
  }
  const result = runEmptyCatchCheck({ ...(args.rootDir ? { rootDir: args.rootDir } : {}) })
  if (args.json) {
    console.log(JSON.stringify(result, null, 2))
  } else {
    const retiredTotal = Object.values(result.retiredByFile).reduce((sum, n) => sum + n, 0)
    const status = result.ok ? 'PASS' : 'FAIL'
    console.log(
      `check-empty-catch ${status} (${result.durationMs}ms): scanned ${result.filesScanned} lifecycle files — ` +
      `total=${result.totalEmptyCatches}/${result.baselineTotal} (pre-R3-07=${result.preR307Total}, retiredBelowBaseline=${retiredTotal})`,
    )
    if (result.regressions.length > 0) {
      for (const r of result.regressions) console.error(`  FAIL  ${r}`)
    }
  }
  process.exit(result.ok ? 0 : 1)
}

const isMain = process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url
if (isMain) {
  main()
}
