#!/usr/bin/env node
/**
 * Monotone Function-Length & File-Growth Ratchet (`R2-22`, PR-22c; upgraded in `R3-10`).
 *
 * Fast (<2s), AST-accurate (parser-only `ts.createSourceFile`, no typechecker) analyzer over
 * `src/server/**` that supports:
 *   - Default warn-only mode (backward-compatible, exit 0)
 *   - `--strict`: fail (exit 1) if any file > 2000L or function > 300L
 *   - `--baseline`: monotone shrink-only ratchet against `scripts/size-baseline.json`:
 *       * Fails on any NEW over-limit file/function or line-count growth above baseline,
 *         UNLESS the commit range carries a `Split-ticket: <id>` trailer.
 *       * Fails (`prune-fail`) if any baselined file/function shrunk or dropped below limit
 *         without pruning the baseline via `--write-baseline`.
 *   - `--write-baseline`: strictly removal/shrink-only update of `scripts/size-baseline.json`
 *     (bootstraps when absent; refuses to add entries or raise counts when baseline exists, unless the
 *     same growth would pass `--baseline`: a `Split-ticket:` trailer in the commit range, or a
 *     ledger-conserved move/split below).
 *   - `--tighten-baseline`: auto-tightening, never-raising rewrite of `scripts/size-baseline.json`: every
 *     entry becomes `min(current, baseline)` (entries no longer over the limit are dropped); grown entries keep
 *     their baseline value (still failing `--baseline`), ledger-linked entries stay untouched (their
 *     conserved-mass allowance belongs to the whole move/split group). Reports the reclaimed headroom.
 *   - Move ledger (`scripts/path-moves.json`, W0-A): baseline entries are re-keyed through
 *     `scripts/lib/path-aliases.ts` with a CONSERVED-MASS rule. For every ledger-linked group
 *     (source + all move/split targets), over-limit growth/shrink inside the group is accepted iff the
 *     group's total over-limit mass (Σ max(0, lines − limit)) does not exceed the group's baseline
 *     allowance. Moving a baselined >limit function to an UNLISTED file, or growing total mass, still
 *     fails. `--baseline` also validates the ledger against the tree (`validateLedgerEntries`).
 *
 * Usage:
 *   node scripts/check-function-growth.ts                     # warn-only (exit 0)
 *   node scripts/check-function-growth.ts --strict            # fail if any limit exceeded
 *   node scripts/check-function-growth.ts --baseline          # enforce monotone size ratchet
 *   node scripts/check-function-growth.ts --baseline --base HEAD~1
 *   node scripts/check-function-growth.ts --write-baseline    # shrink-only baseline prune
 *   node scripts/check-function-growth.ts --tighten-baseline  # min(current, baseline) per entry, never raises
 *   node scripts/check-function-growth.ts --json              # machine-readable JSON output
 *   node scripts/check-function-growth.ts --baseline --current-wave W2   # also fail expired shims
 *   node scripts/check-function-growth.ts --suggest --json    # advisory headroom + extractable functions
 *   node scripts/check-function-growth.ts --suggest --files src/server/execution.ts --json
 *
 * `--suggest` (VELOCITY: c) is advisory-only (exit 0 unless it cannot run): for each file modified vs
 * `merge-base(--base, HEAD)` (default base `main`; working-tree + untracked included) under `--dir` —
 * or the explicit `--files` list, or every baselined/oversized file when nothing is modified — it
 * reports `currentLines`, `allowance` (baseline entry, else `maxFileLines`), `headroom`, the ledger
 * conserved-mass group headroom when the file is ledger-linked, and the largest named functions
 * (extraction candidates) with their own function-ratchet headroom. It never changes any verdict.
 */
import { execFileSync } from 'node:child_process'
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { join, relative, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ts from 'typescript'
import { ledgerLinkedGroup, loadRepoMoveLedger, validateLedgerEntries } from './lib/path-aliases.ts'
import type { PathMoveLedger } from './lib/path-aliases.ts'

export interface FunctionSpan {
  file: string
  name: string
  qualifiedName: string
  /** Canonical line-number-independent key used in `scripts/size-baseline.json`. */
  key: string
  startLine: number
  endLine: number
  lines: number
}

export interface FileSizeRecord {
  file: string
  lines: number
}

export interface SizeBaseline {
  version: 1
  dir: string
  maxFileLines: number
  maxFnLines: number
  filesOver4000Lines: number
  files: Record<string, number>
  functions: Record<string, number>
}

export interface SizeDeltaRecord {
  key: string
  baselineLines: number | null
  actualLines: number
  delta: number
}

/** Conserved-mass evaluation of one ledger-linked group (only groups with ledger edges + deltas). */
export interface LedgerMassGroupEval {
  /** `file` (>maxFileLines) or `function` (>maxFnLines) dimension. */
  dimension: 'file' | 'function'
  /** Sorted ledger-linked paths (source + move/split targets). */
  group: string[]
  /** Σ max(0, baselineLines − limit) over baselined entries in the group. */
  allowanceMass: number
  /** Σ max(0, actualLines − limit) over current over-limit entries in the group. */
  actualMass: number
  conserved: boolean
  /** Growth/shrink delta keys absorbed by the conserved-mass rule (empty when not conserved). */
  absorbedKeys: string[]
}

export interface SizeBaselineEval {
  baselinePath: string
  baselineExists: boolean
  splitTickets: string[]
  allowedBySplitTicket: boolean
  grownFiles: SizeDeltaRecord[]
  grownFunctions: SizeDeltaRecord[]
  shrunkFiles: SizeDeltaRecord[]
  shrunkFunctions: SizeDeltaRecord[]
  unticketedGrowthCount: number
  unprunedShrinkCount: number
  /** Ledger-linked groups evaluated under the conserved-mass move/split rule (W0-A). */
  ledgerGroups?: LedgerMassGroupEval[]
  /** Move-ledger validation errors (`validateLedgerEntries`); any entry fails `--baseline`. */
  ledgerErrors?: string[]
}

export interface FunctionGrowthOptions {
  dir?: string
  rootDir?: string
  maxFileLines?: number
  maxFnLines?: number
  top?: number
  strict?: boolean
  baseline?: boolean
  baselineFile?: string
  writeBaseline?: boolean
  /** Rewrite each baseline entry to `min(current, baseline)` (never raises, never adds). */
  tightenBaseline?: boolean
  baseRef?: string | null
  /** Programmatic override for commit messages (used in hermetic tests). */
  commitMessages?: string[]
  /** Programmatic move-ledger override (default: `loadRepoMoveLedger(rootDir)`). */
  moveLedger?: PathMoveLedger
  /** Current architecture wave (`W0`..`W4-D`); expired compatibility shims fail `--baseline`. */
  currentWave?: string
}

export interface FunctionGrowthReport {
  ok: boolean
  strict: boolean
  baselineMode: boolean
  dir: string
  filesScanned: number
  functionsScanned: number
  maxFileLines: number
  maxFnLines: number
  filesOver4000Lines: number
  oversizedFiles: FileSizeRecord[]
  oversizedFunctions: FunctionSpan[]
  topFiles: FileSizeRecord[]
  topFunctions: FunctionSpan[]
  baselineEval?: SizeBaselineEval
  wroteBaselinePath?: string
  tighten?: SizeTightenResult
  error?: string
  durationMs: number
}

export interface SizeTightenRecord {
  dimension: 'file' | 'function'
  key: string
  baselineLines: number
  /** New allowance; null when the entry was dropped (no longer over the limit or gone). */
  tightenedLines: number | null
  /** Allowance reclaimed: `baselineLines − (tightenedLines ?? limit)`. */
  headroomReclaimed: number
}

export interface SizeTightenResult {
  baseline: SizeBaseline
  tightened: SizeTightenRecord[]
  /** Entries left untouched because their file is ledger-linked (conserved-mass group allowance). */
  keptLedgerLinked: string[]
  headroomReclaimed: number
}

export const DEFAULT_MAX_FILE_LINES = 2000
export const DEFAULT_MAX_FN_LINES = 300
export const DEFAULT_TOP_N = 15
export const DEFAULT_BASELINE_FILE = 'scripts/size-baseline.json'
export const SPLIT_TICKET_TRAILER_RE = /^\s*Split-ticket:\s*([A-Za-z0-9][A-Za-z0-9._:/-]{1,80})(?:\s+.*)?$/gim

function resolveFunctionName(node: ts.FunctionLikeDeclarationBase): string {
  if ('name' in node && node.name) {
    if (ts.isIdentifier(node.name) || ts.isStringLiteral(node.name) || ts.isNumericLiteral(node.name)) {
      return node.name.text
    }
    if (ts.isPrivateIdentifier(node.name)) {
      return node.name.text
    }
  }
  if (ts.isConstructorDeclaration(node)) return 'constructor'
  const parent = node.parent
  if (parent) {
    if (ts.isVariableDeclaration(parent) && ts.isIdentifier(parent.name)) {
      return parent.name.text
    }
    if (ts.isPropertyAssignment(parent) && (ts.isIdentifier(parent.name) || ts.isStringLiteral(parent.name))) {
      return parent.name.text
    }
    if (ts.isPropertyDeclaration(parent) && (ts.isIdentifier(parent.name) || ts.isStringLiteral(parent.name))) {
      return parent.name.text
    }
    if (ts.isBinaryExpression(parent) && parent.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
      return parent.left.getText()
    }
  }
  return '<anonymous>'
}

function resolveQualifiedName(node: ts.FunctionLikeDeclarationBase): string {
  const parts: string[] = [resolveFunctionName(node)]
  let cur: ts.Node | undefined = node.parent
  while (cur) {
    if (ts.isClassDeclaration(cur) || ts.isClassExpression(cur)) {
      if (cur.name && ts.isIdentifier(cur.name)) parts.unshift(cur.name.text)
    } else if (
      ts.isFunctionDeclaration(cur) ||
      ts.isMethodDeclaration(cur) ||
      ts.isConstructorDeclaration(cur) ||
      ts.isGetAccessorDeclaration(cur) ||
      ts.isSetAccessorDeclaration(cur)
    ) {
      parts.unshift(resolveFunctionName(cur))
    } else if (ts.isArrowFunction(cur) || ts.isFunctionExpression(cur)) {
      const parentName = resolveFunctionName(cur)
      if (parentName !== '<anonymous>') parts.unshift(parentName)
    }
    cur = cur.parent
  }
  return parts.join('.')
}

/**
 * Assign deterministic, order-preserving baseline keys to a list of functions.
 * Duplicate `(file, qualifiedName)` spans are ordered by descending line count (`name`, `name#2`, ...)
 * so shrinking or removing any instance never causes a false growth against the baseline.
 */
export function assignFunctionBaselineKeys(functions: FunctionSpan[]): void {
  const byGroup = new Map<string, FunctionSpan[]>()
  for (const fn of functions) {
    const baseKey = `${fn.file}::${fn.qualifiedName}`
    const list = byGroup.get(baseKey) ?? []
    list.push(fn)
    byGroup.set(baseKey, list)
  }
  for (const [baseKey, list] of byGroup) {
    list.sort((a, b) => b.lines - a.lines || a.startLine - b.startLine)
    for (let i = 0; i < list.length; i += 1) {
      list[i]!.key = i === 0 ? baseKey : `${baseKey}#${i + 1}`
    }
  }
}

/** Analyze a single TypeScript source file using parser-only `ts.createSourceFile`. */
export function analyzeSource(source: string, fileLabel: string): { lines: number; functions: FunctionSpan[] } {
  const sf = ts.createSourceFile(fileLabel, source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  const totalLines = source.length === 0 ? 0 : sf.getLineAndCharacterOfPosition(source.length).line + 1
  const functions: FunctionSpan[] = []

  const visit = (node: ts.Node) => {
    if (
      (ts.isFunctionDeclaration(node) ||
        ts.isMethodDeclaration(node) ||
        ts.isConstructorDeclaration(node) ||
        ts.isGetAccessorDeclaration(node) ||
        ts.isSetAccessorDeclaration(node) ||
        ts.isArrowFunction(node) ||
        ts.isFunctionExpression(node)) &&
      node.body
    ) {
      const startLine = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
      const endLine = sf.getLineAndCharacterOfPosition(node.getEnd()).line + 1
      const lines = endLine - startLine + 1
      const name = resolveFunctionName(node)
      const qualifiedName = resolveQualifiedName(node)
      functions.push({
        file: fileLabel,
        name,
        qualifiedName,
        key: `${fileLabel}::${qualifiedName}`,
        startLine,
        endLine,
        lines,
      })
    }
    ts.forEachChild(node, visit)
  }

  visit(sf)
  return { lines: totalLines, functions }
}

function collectTsFiles(dir: string): string[] {
  const results: string[] = []
  const visit = (current: string) => {
    for (const entry of readdirSync(current, { withFileTypes: true })) {
      const full = join(current, entry.name)
      if (entry.isDirectory()) {
        if (entry.name === 'node_modules' || entry.name === 'dist' || entry.name === '.git') continue
        visit(full)
      } else if (entry.isFile() && entry.name.endsWith('.ts') && !entry.name.endsWith('.d.ts')) {
        results.push(full)
      }
    }
  }
  visit(dir)
  results.sort()
  return results
}

/** Extract all valid `Split-ticket: <id>` trailer values from commit message bodies. */
export function extractSplitTickets(commitMessages: readonly string[]): string[] {
  const tickets: string[] = []
  const seen = new Set<string>()
  for (const msg of commitMessages) {
    SPLIT_TICKET_TRAILER_RE.lastIndex = 0
    for (const match of msg.matchAll(SPLIT_TICKET_TRAILER_RE)) {
      const id = match[1]?.trim()
      if (id && !seen.has(id)) {
        seen.add(id)
        tickets.push(id)
      }
    }
  }
  return tickets
}

function readGitCommitMessages(rootDir: string, baseRef?: string | null): string[] {
  try {
    const args = baseRef
      ? ['-C', rootDir, 'log', '--format=%B%x00', `${baseRef}..HEAD`]
      : ['-C', rootDir, 'log', '-1', '--format=%B%x00']
    const raw = execFileSync('git', args, {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    })
    return raw
      .split('\0')
      .map(s => s.trim())
      .filter(Boolean)
  } catch {
    return []
  }
}

export function loadSizeBaseline(baselinePath: string): SizeBaseline | null {
  if (!existsSync(baselinePath)) return null
  const parsed = JSON.parse(readFileSync(baselinePath, 'utf8')) as SizeBaseline
  return {
    version: 1,
    dir: parsed.dir ?? 'src/server',
    maxFileLines: parsed.maxFileLines ?? DEFAULT_MAX_FILE_LINES,
    maxFnLines: parsed.maxFnLines ?? DEFAULT_MAX_FN_LINES,
    filesOver4000Lines: parsed.filesOver4000Lines ?? 0,
    files: parsed.files ?? {},
    functions: parsed.functions ?? {},
  }
}

function sortedRecord(entries: Iterable<[string, number]>): Record<string, number> {
  const out: Record<string, number> = {}
  for (const [k, v] of [...entries].sort((a, b) => a[0].localeCompare(b[0]))) {
    out[k] = v
  }
  return out
}

export function buildSizeBaseline(input: {
  dir: string
  maxFileLines: number
  maxFnLines: number
  oversizedFiles: readonly FileSizeRecord[]
  oversizedFunctions: readonly FunctionSpan[]
}): SizeBaseline {
  const files = sortedRecord(input.oversizedFiles.map(f => [f.file, f.lines] as [string, number]))
  const functions = sortedRecord(input.oversizedFunctions.map(fn => [fn.key, fn.lines] as [string, number]))
  return {
    version: 1,
    dir: input.dir,
    maxFileLines: input.maxFileLines,
    maxFnLines: input.maxFnLines,
    filesOver4000Lines: input.oversizedFiles.filter(f => f.lines > 4000).length,
    files,
    functions,
  }
}

function fileOfSizeKey(key: string): string {
  const sep = key.indexOf('::')
  return sep < 0 ? key : key.slice(0, sep)
}

/**
 * Auto-tighten a size baseline: each entry becomes `min(currentOversized, baseline)`; entries no longer over the
 * limit are dropped. Never raises or adds an entry. Ledger-linked entries are kept verbatim because the
 * conserved-mass rule spends their allowance across the whole move/split group.
 */
export function tightenSizeBaseline(input: {
  baseline: SizeBaseline
  currentOversizedFiles: ReadonlyMap<string, number>
  currentOversizedFunctions: ReadonlyMap<string, number>
  ledger: PathMoveLedger
}): SizeTightenResult {
  const { baseline, ledger } = input
  const tightened: SizeTightenRecord[] = []
  const keptLedgerLinked: string[] = []
  const tightenDim = (
    dimension: 'file' | 'function',
    entries: Readonly<Record<string, number>>,
    current: ReadonlyMap<string, number>,
    limit: number,
  ): Record<string, number> => {
    const out: [string, number][] = []
    for (const [key, base] of Object.entries(entries)) {
      if (ledger.moves.length > 0 && ledgerLinkedGroup(fileOfSizeKey(key), ledger).length > 1) {
        keptLedgerLinked.push(key)
        out.push([key, base])
        continue
      }
      const actual = current.get(key)
      const next = actual === undefined ? null : Math.min(actual, base)
      if (next !== null) out.push([key, next])
      if (next === base) continue
      tightened.push({ dimension, key, baselineLines: base, tightenedLines: next, headroomReclaimed: base - (next ?? limit) })
    }
    return sortedRecord(out)
  }
  const files = tightenDim('file', baseline.files, input.currentOversizedFiles, baseline.maxFileLines)
  const functions = tightenDim('function', baseline.functions, input.currentOversizedFunctions, baseline.maxFnLines)
  return {
    baseline: { ...baseline, files, functions, filesOver4000Lines: Object.values(files).filter(n => n > 4000).length },
    tightened,
    keptLedgerLinked: keptLedgerLinked.sort(),
    headroomReclaimed: tightened.reduce((sum, t) => sum + t.headroomReclaimed, 0),
  }
}

/**
 * Conserved-mass move/split rule (W0-A). For each ledger-linked group (≥2 paths) touched by a
 * growth/shrink delta, accept every delta inside the group iff the group's current over-limit mass does
 * not exceed its baseline over-limit allowance. Mutates `grown`/`shrunk` in place (absorbed deltas removed).
 * With an empty ledger every group is a singleton and nothing changes.
 */
export function applyConservedMassRule(input: {
  dimension: 'file' | 'function'
  limit: number
  baselineEntries: Readonly<Record<string, number>>
  currentOversized: ReadonlyMap<string, number>
  grown: SizeDeltaRecord[]
  shrunk: SizeDeltaRecord[]
  ledger: PathMoveLedger
}): LedgerMassGroupEval[] {
  const { dimension, limit, baselineEntries, currentOversized, grown, shrunk, ledger } = input
  if (ledger.moves.length === 0) return []
  const groups = new Map<string, string[]>()
  for (const d of [...grown, ...shrunk]) {
    const group = ledgerLinkedGroup(fileOfSizeKey(d.key), ledger)
    if (group.length > 1) groups.set(group.join('\u0000'), group)
  }
  const evals: LedgerMassGroupEval[] = []
  for (const group of [...groups.values()].sort((a, b) => a.join(',').localeCompare(b.join(',')))) {
    const members = new Set(group)
    const inGroup = (key: string) => members.has(fileOfSizeKey(key))
    let allowanceMass = 0
    for (const [key, lines] of Object.entries(baselineEntries)) {
      if (inGroup(key)) allowanceMass += Math.max(0, lines - limit)
    }
    let actualMass = 0
    for (const [key, lines] of currentOversized) {
      if (inGroup(key)) actualMass += Math.max(0, lines - limit)
    }
    const conserved = actualMass <= allowanceMass
    const absorbedKeys: string[] = []
    if (conserved) {
      for (const list of [grown, shrunk]) {
        for (let i = list.length - 1; i >= 0; i -= 1) {
          if (inGroup(list[i]!.key)) {
            absorbedKeys.push(list[i]!.key)
            list.splice(i, 1)
          }
        }
      }
      absorbedKeys.sort()
    }
    evals.push({ dimension, group, allowanceMass, actualMass, conserved, absorbedKeys })
  }
  return evals
}

function compareAgainstBaseline(
  baseline: SizeBaseline,
  baselinePath: string,
  oversizedFiles: readonly FileSizeRecord[],
  oversizedFunctions: readonly FunctionSpan[],
  allFileLineMap: ReadonlyMap<string, number>,
  allFnLineMap: ReadonlyMap<string, number>,
  splitTickets: string[],
  ledger: PathMoveLedger,
): SizeBaselineEval {
  const grownFiles: SizeDeltaRecord[] = []
  const shrunkFiles: SizeDeltaRecord[] = []
  const grownFunctions: SizeDeltaRecord[] = []
  const shrunkFunctions: SizeDeltaRecord[] = []

  const currentOversizedFileMap = new Map<string, number>()
  for (const f of oversizedFiles) {
    currentOversizedFileMap.set(f.file, f.lines)
    const baseLines = baseline.files[f.file]
    if (baseLines === undefined) {
      grownFiles.push({ key: f.file, baselineLines: null, actualLines: f.lines, delta: f.lines - baseline.maxFileLines })
    } else if (f.lines > baseLines) {
      grownFiles.push({ key: f.file, baselineLines: baseLines, actualLines: f.lines, delta: f.lines - baseLines })
    }
  }
  for (const [file, baseLines] of Object.entries(baseline.files)) {
    const actualOversized = currentOversizedFileMap.get(file)
    if (actualOversized === undefined) {
      const actualLines = allFileLineMap.get(file) ?? 0
      shrunkFiles.push({ key: file, baselineLines: baseLines, actualLines, delta: actualLines - baseLines })
    } else if (actualOversized < baseLines) {
      shrunkFiles.push({ key: file, baselineLines: baseLines, actualLines: actualOversized, delta: actualOversized - baseLines })
    }
  }

  const currentOversizedFnMap = new Map<string, number>()
  for (const fn of oversizedFunctions) {
    currentOversizedFnMap.set(fn.key, fn.lines)
    const baseLines = baseline.functions[fn.key]
    if (baseLines === undefined) {
      grownFunctions.push({ key: fn.key, baselineLines: null, actualLines: fn.lines, delta: fn.lines - baseline.maxFnLines })
    } else if (fn.lines > baseLines) {
      grownFunctions.push({ key: fn.key, baselineLines: baseLines, actualLines: fn.lines, delta: fn.lines - baseLines })
    }
  }
  for (const [fnKey, baseLines] of Object.entries(baseline.functions)) {
    const actualOversized = currentOversizedFnMap.get(fnKey)
    if (actualOversized === undefined) {
      const actualLines = allFnLineMap.get(fnKey) ?? 0
      shrunkFunctions.push({ key: fnKey, baselineLines: baseLines, actualLines, delta: actualLines - baseLines })
    } else if (actualOversized < baseLines) {
      shrunkFunctions.push({ key: fnKey, baselineLines: baseLines, actualLines: actualOversized, delta: actualOversized - baseLines })
    }
  }

  const ledgerGroups = [
    ...applyConservedMassRule({
      dimension: 'file',
      limit: baseline.maxFileLines,
      baselineEntries: baseline.files,
      currentOversized: currentOversizedFileMap,
      grown: grownFiles,
      shrunk: shrunkFiles,
      ledger,
    }),
    ...applyConservedMassRule({
      dimension: 'function',
      limit: baseline.maxFnLines,
      baselineEntries: baseline.functions,
      currentOversized: currentOversizedFnMap,
      grown: grownFunctions,
      shrunk: shrunkFunctions,
      ledger,
    }),
  ]

  grownFiles.sort((a, b) => b.delta - a.delta || a.key.localeCompare(b.key))
  grownFunctions.sort((a, b) => b.delta - a.delta || a.key.localeCompare(b.key))
  shrunkFiles.sort((a, b) => a.key.localeCompare(b.key))
  shrunkFunctions.sort((a, b) => a.key.localeCompare(b.key))

  const totalGrowth = grownFiles.length + grownFunctions.length
  const allowedBySplitTicket = totalGrowth > 0 && splitTickets.length > 0
  const unticketedGrowthCount = allowedBySplitTicket ? 0 : totalGrowth
  const unprunedShrinkCount = shrunkFiles.length + shrunkFunctions.length

  return {
    baselinePath,
    baselineExists: true,
    splitTickets,
    allowedBySplitTicket,
    grownFiles,
    grownFunctions,
    shrunkFiles,
    shrunkFunctions,
    unticketedGrowthCount,
    unprunedShrinkCount,
    ...(ledgerGroups.length > 0 ? { ledgerGroups } : {}),
  }
}

function resolveMoveLedger(options: FunctionGrowthOptions, rootDir: string): { ledger: PathMoveLedger | null; errors: string[] } {
  let ledger: PathMoveLedger
  try {
    ledger = options.moveLedger ?? loadRepoMoveLedger(rootDir)
  } catch (err) {
    return { ledger: null, errors: [`move ledger invalid: ${(err as Error).message}`] }
  }
  return { ledger, errors: validateLedgerEntries(rootDir, ledger, { currentWave: options.currentWave }).errors }
}

function scanSourceTree(
  rootDir: string,
  targetDir: string,
): { fileRecords: FileSizeRecord[]; allFunctions: FunctionSpan[]; allFileLineMap: Map<string, number> } {
  const fileRecords: FileSizeRecord[] = []
  const allFunctions: FunctionSpan[] = []
  const allFileLineMap = new Map<string, number>()
  for (const absPath of collectTsFiles(targetDir)) {
    if (!statSync(absPath).isFile()) continue
    const rel = relative(rootDir, absPath).replace(/\\/g, '/')
    const { lines, functions } = analyzeSource(readFileSync(absPath, 'utf8'), rel)
    fileRecords.push({ file: rel, lines })
    allFileLineMap.set(rel, lines)
    for (const fn of functions) allFunctions.push(fn)
  }
  return { fileRecords, allFunctions, allFileLineMap }
}

/** Run the warn-only, `--strict`, `--baseline`, or `--write-baseline` function-length and file-growth ratchet. */
export function runFunctionGrowthCheck(options: FunctionGrowthOptions = {}): FunctionGrowthReport {
  const t0 = Date.now()
  const rootDir = resolve(options.rootDir ?? join(fileURLToPath(import.meta.url), '../..'))
  const targetDir = resolve(rootDir, options.dir ?? 'src/server')
  const relDir = relative(rootDir, targetDir).replace(/\\/g, '/') || '.'
  const maxFileLines = options.maxFileLines ?? DEFAULT_MAX_FILE_LINES
  const maxFnLines = options.maxFnLines ?? DEFAULT_MAX_FN_LINES
  const top = Math.max(1, options.top ?? DEFAULT_TOP_N)
  const strict = Boolean(options.strict)
  const baselineMode = Boolean(options.baseline || options.writeBaseline || options.tightenBaseline)
  const baselinePath = resolve(rootDir, options.baselineFile ?? DEFAULT_BASELINE_FILE)

  const { fileRecords, allFunctions, allFileLineMap } = scanSourceTree(rootDir, targetDir)

  fileRecords.sort((a, b) => b.lines - a.lines || a.file.localeCompare(b.file))
  const oversizedFiles = fileRecords.filter(f => f.lines > maxFileLines)
  const oversizedFunctions = allFunctions.filter(fn => fn.lines > maxFnLines)
  assignFunctionBaselineKeys(oversizedFunctions)
  oversizedFunctions.sort((a, b) => b.lines - a.lines || a.file.localeCompare(b.file) || a.startLine - b.startLine)
  allFunctions.sort((a, b) => b.lines - a.lines || a.file.localeCompare(b.file) || a.startLine - b.startLine)

  const allFnLineMap = new Map<string, number>()
  for (const fn of allFunctions) {
    const prev = allFnLineMap.get(fn.key) ?? 0
    if (fn.lines > prev) allFnLineMap.set(fn.key, fn.lines)
  }

  const filesOver4000Lines = oversizedFiles.filter(f => f.lines > 4000).length
  const scanReport = {
    strict,
    dir: relDir,
    filesScanned: fileRecords.length,
    functionsScanned: allFunctions.length,
    maxFileLines,
    maxFnLines,
    filesOver4000Lines,
    oversizedFiles,
    oversizedFunctions,
    topFiles: fileRecords.slice(0, top),
    topFunctions: allFunctions.slice(0, top),
  }
  const relBase = relative(rootDir, baselinePath).replace(/\\/g, '/')

  if (options.writeBaseline || options.baseline || options.tightenBaseline) {
    const { ledger, errors: ledgerErrors } = resolveMoveLedger(options, rootDir)
    const existing = loadSizeBaseline(baselinePath)
    const emptyEval = (): SizeBaselineEval => ({
      baselinePath: relBase,
      baselineExists: existing !== null,
      splitTickets: [],
      allowedBySplitTicket: false,
      grownFiles: [],
      grownFunctions: [],
      shrunkFiles: [],
      shrunkFunctions: [],
      unticketedGrowthCount: 0,
      unprunedShrinkCount: 0,
      ledgerErrors,
    })
    if (!ledger || ledgerErrors.length > 0) {
      return {
        ...scanReport,
        ok: false,
        baselineMode: true,
        baselineEval: emptyEval(),
        error: `Move ledger validation failed (${ledgerErrors.length}): ${ledgerErrors.join('; ')}`,
        durationMs: Date.now() - t0,
      }
    }

    if (options.tightenBaseline && !options.writeBaseline) {
      if (!existing) {
        return { ...scanReport, ok: false, baselineMode: true, error: `Size baseline not found at ${relBase}. Run --write-baseline to initialize.`, durationMs: Date.now() - t0 }
      }
      const tighten = tightenSizeBaseline({
        baseline: existing,
        currentOversizedFiles: new Map(oversizedFiles.map(f => [f.file, f.lines] as const)),
        currentOversizedFunctions: new Map(oversizedFunctions.map(fn => [fn.key, fn.lines] as const)),
        ledger,
      })
      if (tighten.tightened.length > 0) writeFileSync(baselinePath, `${JSON.stringify(tighten.baseline, null, 2)}\n`, 'utf8')
      return {
        ...scanReport,
        ok: true,
        baselineMode: true,
        tighten,
        ...(tighten.tightened.length > 0 ? { wroteBaselinePath: relBase } : {}),
        durationMs: Date.now() - t0,
      }
    }

    if (options.writeBaseline) {
      const nextBaseline = buildSizeBaseline({
        dir: relDir,
        maxFileLines,
        maxFnLines,
        oversizedFiles,
        oversizedFunctions,
      })
      if (existing) {
        // Honor the same allowances as `--baseline`: Split-ticket trailers in the commit range and
        // ledger-conserved moves/splits; any other growth is refused (shrink/removal-only).
        const commitMessages = options.commitMessages ?? readGitCommitMessages(rootDir, options.baseRef)
        const evalRes = compareAgainstBaseline(
          existing,
          relBase,
          oversizedFiles,
          oversizedFunctions,
          allFileLineMap,
          allFnLineMap,
          extractSplitTickets(commitMessages),
          ledger,
        )
        if (evalRes.unticketedGrowthCount > 0) {
          return {
            ...scanReport,
            ok: false,
            baselineMode: true,
            baselineEval: evalRes,
            error:
              `Refusing --write-baseline: baseline is strictly shrink/removal-only, but ` +
              `${evalRes.grownFiles.length} file(s) and ${evalRes.grownFunctions.length} function(s) grew above baseline ` +
              `(no Split-ticket: trailer in the commit range and not a ledger-conserved move/split).`,
            durationMs: Date.now() - t0,
          }
        }
      }
      writeFileSync(baselinePath, `${JSON.stringify(nextBaseline, null, 2)}\n`, 'utf8')
      return {
        ...scanReport,
        ok: true,
        baselineMode: true,
        wroteBaselinePath: relBase,
        durationMs: Date.now() - t0,
      }
    }

    if (!existing) {
      return {
        ...scanReport,
        ok: false,
        baselineMode: true,
        baselineEval: { ...emptyEval(), baselineExists: false },
        error: `Size baseline not found at ${relBase}. Run --write-baseline to initialize.`,
        durationMs: Date.now() - t0,
      }
    }
    const commitMessages = options.commitMessages ?? readGitCommitMessages(rootDir, options.baseRef)
    const splitTickets = extractSplitTickets(commitMessages)
    const baselineEval = compareAgainstBaseline(
      existing,
      relBase,
      oversizedFiles,
      oversizedFunctions,
      allFileLineMap,
      allFnLineMap,
      splitTickets,
      ledger,
    )
    const ok = baselineEval.unticketedGrowthCount === 0 && baselineEval.unprunedShrinkCount === 0
    return {
      ...scanReport,
      ok,
      baselineMode: true,
      baselineEval,
      durationMs: Date.now() - t0,
    }
  }

  const ok = strict ? oversizedFiles.length === 0 && oversizedFunctions.length === 0 : true
  return { ...scanReport, ok, baselineMode, durationMs: Date.now() - t0 }
}

// ---------------------------------------------------------------------------------------------
// `--suggest`: advisory headroom + extraction candidates (VELOCITY: c)
// ---------------------------------------------------------------------------------------------

export const DEFAULT_SUGGEST_TOP_N = 5
export const DEFAULT_SUGGEST_BASE_REF = 'main'

export interface HeadroomFunctionCandidate {
  name: string
  qualifiedName: string
  key: string
  startLine: number
  endLine: number
  lineCount: number
  /** Baselined function allowance (`size-baseline.json` `functions`), null when not baselined. */
  baselineAllowance: number | null
  /** `(baselineAllowance ?? maxFnLines) − lineCount`. */
  headroom: number
}

export interface HeadroomFileSuggestion {
  file: string
  currentLines: number
  /** Baseline entry when baselined, else `maxFileLines`. */
  allowance: number
  headroom: number
  baselined: boolean
  overLimit: boolean
  /** Conserved-mass headroom of the file-dimension ledger group (only for ledger-linked files). */
  ledgerGroup?: { group: string[]; allowanceMass: number; actualMass: number; headroom: number }
  /** Largest named functions (extraction candidates), largest first. */
  functions: HeadroomFunctionCandidate[]
}

export interface HeadroomSuggestOptions {
  rootDir?: string
  dir?: string
  baselineFile?: string
  baseRef?: string | null
  /** Explicit repo-relative files (overrides modified-file detection). */
  files?: string[]
  /** Programmatic modified-file list (bypasses git in hermetic tests). */
  changedFiles?: string[]
  top?: number
  moveLedger?: PathMoveLedger
}

export interface HeadroomSuggestReport {
  ok: boolean
  mode: 'suggest'
  dir: string
  baseRef: string | null
  selection: 'files' | 'modified' | 'oversized'
  maxFileLines: number
  maxFnLines: number
  files: HeadroomFileSuggestion[]
  /** Requested files that do not exist under `dir` (e.g. not yet created). */
  missing: string[]
  error?: string
  durationMs: number
}

function gitLines(rootDir: string, args: string[]): string[] {
  const raw = execFileSync('git', ['-C', rootDir, ...args], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] })
  return raw.split(/\r?\n/).map(s => s.trim()).filter(Boolean)
}

/** Files changed vs `merge-base(baseRef, HEAD)` incl. working-tree edits and untracked files; null when git cannot answer. */
export function listChangedFiles(rootDir: string, baseRef: string): string[] | null {
  try {
    const mergeBase = gitLines(rootDir, ['merge-base', baseRef, 'HEAD'])[0]
    if (!mergeBase) return null
    const changed = new Set([
      ...gitLines(rootDir, ['diff', '--name-only', mergeBase]),
      ...gitLines(rootDir, ['ls-files', '--others', '--exclude-standard']),
    ])
    return [...changed].sort()
  } catch {
    return null
  }
}

/** Advisory per-file size-ratchet headroom and extractable-function candidates (never fails a gate). */
export function buildHeadroomSuggestions(options: HeadroomSuggestOptions = {}): HeadroomSuggestReport {
  const t0 = Date.now()
  const rootDir = resolve(options.rootDir ?? join(fileURLToPath(import.meta.url), '../..'))
  const targetDir = resolve(rootDir, options.dir ?? 'src/server')
  const relDir = relative(rootDir, targetDir).replace(/\\/g, '/') || '.'
  const baseline = loadSizeBaseline(resolve(rootDir, options.baselineFile ?? DEFAULT_BASELINE_FILE))
  const maxFileLines = baseline?.maxFileLines ?? DEFAULT_MAX_FILE_LINES
  const maxFnLines = baseline?.maxFnLines ?? DEFAULT_MAX_FN_LINES
  const top = Math.max(1, options.top ?? DEFAULT_SUGGEST_TOP_N)
  const baseRef = options.baseRef ?? DEFAULT_SUGGEST_BASE_REF
  const base = {
    mode: 'suggest' as const,
    dir: relDir,
    baseRef,
    maxFileLines,
    maxFnLines,
  }
  let ledger: PathMoveLedger
  try {
    ledger = options.moveLedger ?? loadRepoMoveLedger(rootDir)
  } catch (err) {
    return { ...base, ok: false, selection: 'files', files: [], missing: [], error: `move ledger invalid: ${(err as Error).message}`, durationMs: Date.now() - t0 }
  }

  const { fileRecords, allFunctions, allFileLineMap } = scanSourceTree(rootDir, targetDir)
  const inDir = (f: string) => relDir === '.' || f.startsWith(`${relDir}/`)
  const isTs = (f: string) => f.endsWith('.ts') && !f.endsWith('.d.ts')
  const norm = (f: string) => f.trim().replace(/\\/g, '/').replace(/^\.\//, '')

  let selection: HeadroomSuggestReport['selection']
  let wanted: string[]
  if (options.files && options.files.length > 0) {
    selection = 'files'
    wanted = options.files.map(norm)
  } else {
    const changed = (options.changedFiles ?? listChangedFiles(rootDir, baseRef) ?? []).map(norm).filter(f => inDir(f) && isTs(f))
    if (changed.length > 0) {
      selection = 'modified'
      wanted = changed
    } else {
      selection = 'oversized'
      wanted = [
        ...new Set([
          ...Object.keys(baseline?.files ?? {}),
          ...fileRecords.filter(f => f.lines > maxFileLines).map(f => f.file),
        ]),
      ]
    }
  }

  const fnsByFile = new Map<string, FunctionSpan[]>()
  for (const fn of allFunctions) {
    const list = fnsByFile.get(fn.file) ?? []
    list.push(fn)
    fnsByFile.set(fn.file, list)
  }
  const currentOverMass = (f: string) => Math.max(0, (allFileLineMap.get(f) ?? 0) - maxFileLines)

  const files: HeadroomFileSuggestion[] = []
  const missing: string[] = []
  for (const file of [...new Set(wanted)].sort()) {
    const currentLines = allFileLineMap.get(file)
    if (currentLines === undefined) {
      missing.push(file)
      continue
    }
    const baselinedLines = baseline?.files[file]
    const allowance = baselinedLines ?? maxFileLines
    const fns = (fnsByFile.get(file) ?? []).map(fn => ({ ...fn }))
    assignFunctionBaselineKeys(fns)
    const candidates = fns
      .filter(fn => fn.name !== '<anonymous>')
      .sort((a, b) => b.lines - a.lines || a.startLine - b.startLine)
      .slice(0, top)
      .map((fn): HeadroomFunctionCandidate => {
        const fnAllowance = baseline?.functions[fn.key] ?? null
        return {
          name: fn.name,
          qualifiedName: fn.qualifiedName,
          key: fn.key,
          startLine: fn.startLine,
          endLine: fn.endLine,
          lineCount: fn.lines,
          baselineAllowance: fnAllowance,
          headroom: (fnAllowance ?? maxFnLines) - fn.lines,
        }
      })
    const suggestion: HeadroomFileSuggestion = {
      file,
      currentLines,
      allowance,
      headroom: allowance - currentLines,
      baselined: baselinedLines !== undefined,
      overLimit: currentLines > maxFileLines,
      functions: candidates,
    }
    const group = ledgerLinkedGroup(file, ledger)
    if (group.length > 1) {
      let allowanceMass = 0
      let actualMass = 0
      for (const member of group) {
        const b = baseline?.files[member]
        if (b !== undefined) allowanceMass += Math.max(0, b - maxFileLines)
        actualMass += currentOverMass(member)
      }
      suggestion.ledgerGroup = { group, allowanceMass, actualMass, headroom: allowanceMass - actualMass }
    }
    files.push(suggestion)
  }
  files.sort((a, b) => a.headroom - b.headroom || a.file.localeCompare(b.file))
  return { ...base, ok: true, selection, files, missing, durationMs: Date.now() - t0 }
}

function printSuggestReport(report: HeadroomSuggestReport): void {
  console.log(
    `check-function-growth [SUGGEST] ${report.ok ? 'OK' : 'ERROR'} (${report.durationMs}ms): ${report.files.length} file(s) ` +
      `(selection=${report.selection}, base=${report.baseRef ?? '-'}, limits ${report.maxFileLines}L/file ${report.maxFnLines}L/fn)`,
  )
  if (report.error) console.error(`  ERROR: ${report.error}`)
  for (const f of report.files) {
    const tag = f.headroom < 0 ? 'OVER' : f.headroom < 50 ? 'TIGHT' : 'OK'
    const group = f.ledgerGroup ? ` [ledger group mass ${f.ledgerGroup.actualMass}/${f.ledgerGroup.allowanceMass}]` : ''
    console.log(`  ${tag.padEnd(5)} ${f.file}: ${f.currentLines} / ${f.allowance}L (${f.headroom}L headroom${f.baselined ? '' : ', not baselined'})${group}`)
    for (const fn of f.functions) {
      console.log(`          ${String(fn.lineCount).padStart(4)}L  ${fn.qualifiedName} @${fn.startLine}-${fn.endLine} (fn headroom ${fn.headroom}L)`)
    }
  }
  for (const m of report.missing) console.log(`  NEW   ${m} (not on disk yet)`)
}

function parseArgs(argv: string[]): FunctionGrowthOptions & { json: boolean; suggest: boolean; files?: string[] } {
  const opts: FunctionGrowthOptions & { json: boolean; suggest: boolean; files?: string[] } = { json: false, suggest: false }
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!
    if (arg === '--strict') opts.strict = true
    else if (arg === '--baseline') {
      opts.baseline = true
      const next = argv[i + 1]
      if (next && !next.startsWith('--') && next.endsWith('.json')) {
        opts.baselineFile = argv[++i]!
      }
    } else if (arg === '--baseline-file' && argv[i + 1]) {
      opts.baseline = true
      opts.baselineFile = argv[++i]!
    } else if (arg === '--write-baseline') {
      opts.writeBaseline = true
      const next = argv[i + 1]
      if (next && !next.startsWith('--') && next.endsWith('.json')) {
        opts.baselineFile = argv[++i]!
      }
    } else if (arg === '--tighten-baseline') {
      opts.tightenBaseline = true
      const next = argv[i + 1]
      if (next && !next.startsWith('--') && next.endsWith('.json')) {
        opts.baselineFile = argv[++i]!
      }
    } else if (arg === '--base' && argv[i + 1]) opts.baseRef = argv[++i]!
    else if (arg === '--root' && argv[i + 1]) opts.rootDir = argv[++i]!
    else if (arg === '--json') opts.json = true
    else if (arg === '--suggest') opts.suggest = true
    else if (arg === '--files' && argv[i + 1]) opts.files = argv[++i]!.split(',').map(s => s.trim()).filter(Boolean)
    else if (arg === '--dir' && argv[i + 1]) opts.dir = argv[++i]!
    else if (arg === '--max-file-lines' && argv[i + 1]) opts.maxFileLines = Number(argv[++i]!)
    else if (arg === '--max-fn-lines' && argv[i + 1]) opts.maxFnLines = Number(argv[++i]!)
    else if (arg === '--top' && argv[i + 1]) opts.top = Number(argv[++i]!)
    else if (arg === '--current-wave' && argv[i + 1]) opts.currentWave = argv[++i]!
  }
  if (opts.currentWave === undefined && process.env.KOVO_CURRENT_WAVE?.trim()) {
    opts.currentWave = process.env.KOVO_CURRENT_WAVE.trim()
  }
  return opts
}

export function main(): void {
  const opts = parseArgs(process.argv.slice(2))
  if (opts.suggest) {
    const suggest = buildHeadroomSuggestions({
      rootDir: opts.rootDir,
      dir: opts.dir,
      baselineFile: opts.baselineFile,
      baseRef: opts.baseRef,
      files: opts.files,
      top: opts.top,
    })
    if (opts.json) console.log(JSON.stringify(suggest, null, 2))
    else printSuggestReport(suggest)
    if (!suggest.ok) process.exit(1)
    return
  }
  const report = runFunctionGrowthCheck(opts)
  if (opts.json) {
    console.log(JSON.stringify(report, null, 2))
  } else if (report.tighten) {
    const tg = report.tighten
    console.log(
      `check-function-growth [TIGHTEN-BASELINE] PASS (${report.durationMs}ms): ${tg.tightened.length} entr${tg.tightened.length === 1 ? 'y' : 'ies'} ` +
        `tightened, ${tg.headroomReclaimed}L headroom reclaimed, ${tg.keptLedgerLinked.length} ledger-linked kept` +
        `${report.wroteBaselinePath ? `; wrote ${report.wroteBaselinePath}` : '; baseline already tight'}`,
    )
    for (const t of tg.tightened) {
      console.log(`  TIGHTEN  ${t.dimension} ${t.key}: ${t.baselineLines} -> ${t.tightenedLines ?? 'dropped'} (-${t.headroomReclaimed}L)`)
    }
  } else if (report.wroteBaselinePath) {
    console.log(
      `check-function-growth [WRITE-BASELINE] PASS (${report.durationMs}ms): ` +
        `wrote ${report.wroteBaselinePath} (oversizedFiles=${report.oversizedFiles.length}, ` +
        `filesOver4000=${report.filesOver4000Lines}, oversizedFunctions=${report.oversizedFunctions.length})`,
    )
  } else if (report.baselineMode && report.baselineEval) {
    const ev = report.baselineEval
    const status = report.ok ? 'PASS' : 'FAIL'
    console.log(
      `check-function-growth [BASELINE] ${status} (${report.durationMs}ms): ` +
        `scanned ${report.filesScanned} files, ${report.functionsScanned} functions in ${report.dir} ` +
        `(oversizedFiles=${report.oversizedFiles.length}, filesOver4000=${report.filesOver4000Lines}, ` +
        `oversizedFunctions=${report.oversizedFunctions.length}, ` +
        `unticketedGrowth=${ev.unticketedGrowthCount}, unprunedShrink=${ev.unprunedShrinkCount}` +
        `${ev.allowedBySplitTicket ? `, splitTickets=[${ev.splitTickets.join(',')}]` : ''})`,
    )
    if (report.error) console.error(`  ERROR: ${report.error}`)
    for (const e of ev.ledgerErrors ?? []) console.error(`  LEDGER-FAIL  ${e}`)
    for (const g of ev.ledgerGroups ?? []) {
      const tag = g.conserved ? 'LEDGER-CONSERVED' : 'LEDGER-MASS-GROWTH'
      console.log(
        `  ${tag}  ${g.dimension} group [${g.group.join(', ')}]: over-limit mass ${g.actualMass} vs allowance ${g.allowanceMass}` +
          `${g.absorbedKeys.length > 0 ? ` (absorbed ${g.absorbedKeys.length} delta(s))` : ''}`,
      )
    }
    if (ev.grownFiles.length > 0) {
      const tag = ev.allowedBySplitTicket ? 'TICKETED-GROWTH' : 'FAIL-GROWTH'
      console.log(`\nOver-limit file growth (${ev.grownFiles.length}):`)
      for (const d of ev.grownFiles) {
        const base = d.baselineLines === null ? `NEW(>${report.maxFileLines})` : String(d.baselineLines)
        console.log(`  ${tag}  ${d.key}: ${base} -> ${d.actualLines} (+${d.delta}L)`)
      }
    }
    if (ev.grownFunctions.length > 0) {
      const tag = ev.allowedBySplitTicket ? 'TICKETED-GROWTH' : 'FAIL-GROWTH'
      console.log(`\nOver-limit function growth (${ev.grownFunctions.length}):`)
      for (const d of ev.grownFunctions) {
        const base = d.baselineLines === null ? `NEW(>${report.maxFnLines})` : String(d.baselineLines)
        console.log(`  ${tag}  ${d.key}: ${base} -> ${d.actualLines} (+${d.delta}L)`)
      }
    }
    if (ev.shrunkFiles.length > 0 || ev.shrunkFunctions.length > 0) {
      console.log(
        `\nBaselined items shrunk without pruning (run \`node scripts/check-function-growth.ts --write-baseline\`):`,
      )
      for (const d of ev.shrunkFiles) {
        console.log(`  PRUNE-FAIL  file ${d.key}: ${d.baselineLines} -> ${d.actualLines} (${d.delta}L)`)
      }
      for (const d of ev.shrunkFunctions) {
        console.log(`  PRUNE-FAIL  fn ${d.key}: ${d.baselineLines} -> ${d.actualLines} (${d.delta}L)`)
      }
    }
  } else {
    const modeLabel = report.strict ? 'STRICT' : 'WARN-ONLY'
    const status = report.ok ? 'PASS' : 'FAIL'
    console.log(
      `check-function-growth [${modeLabel}] ${status} (${report.durationMs}ms): ` +
        `scanned ${report.filesScanned} files, ${report.functionsScanned} functions in ${report.dir} ` +
        `(oversized files >${report.maxFileLines}L: ${report.oversizedFiles.length}, ` +
        `oversized functions >${report.maxFnLines}L: ${report.oversizedFunctions.length})`,
    )
    if (report.oversizedFiles.length > 0) {
      console.log(`\nTop oversized files (>${report.maxFileLines} lines):`)
      for (const f of report.oversizedFiles.slice(0, opts.top ?? DEFAULT_TOP_N)) {
        console.log(`  WARN  ${String(f.lines).padStart(5)} lines  ${f.file}`)
      }
    }
    if (report.oversizedFunctions.length > 0) {
      console.log(`\nTop oversized functions (>${report.maxFnLines} lines):`)
      for (const fn of report.oversizedFunctions.slice(0, opts.top ?? DEFAULT_TOP_N)) {
        console.log(`  WARN  ${String(fn.lines).padStart(5)} lines  ${fn.file}:${fn.startLine}-${fn.endLine}  ${fn.name}()`)
      }
    }
  }
  if (!report.ok) process.exit(1)
}

const isMain = process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url
if (isMain) {
  main()
}
