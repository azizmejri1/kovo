#!/usr/bin/env node
/**
 * Ratchet Move Ledger & Path-Alias Resolver (Wave 0 stream W0-A; decisions D3 = A, D4 = A).
 *
 * `scripts/path-moves.json` is the single append-only ledger of file moves/splits performed by the
 * architecture waves. Every path-keyed ratchet (`check-function-growth.ts`, `check-unwired.ts`,
 * `check-direct-db-writes.ts`, `check-run-scoped-state.ts`, the WS-20 boundary lint) resolves its
 * baselines/allowlists through this module so a ledger-recorded move never silently drops or
 * duplicates a baseline entry, and an unrecorded move still fails closed.
 *
 * Path relations exposed here:
 *   - `resolveCanonicalPath`  : follow 1:1 `move` edges (and single-target splits) to today's path.
 *   - `resolveSplitTargets`   : all transitive leaf destinations of a path (1:N splits).
 *   - `expandPathAliases`     : the path's lineage — itself + every transitive ancestor (historical
 *                               source) + every transitive descendant (moved/split target). Sibling
 *                               split targets are deliberately NOT aliases of each other, so an
 *                               allowlist membership never leaks sideways across a split.
 *   - `ledgerLinkedGroup`     : the undirected connected component (source + all targets, siblings
 *                               included). Used for conserved-mass COUNT/SIZE accounting only.
 *
 * Compatibility shims (D3 = A): a ledger `from` path that still exists must be a pure re-export shim
 * (`export * from`, `export { a } from`, `export type ... from`, `export * as ns from`) re-exporting its
 * ledger target, and is deleted by `shimExpiresWave` (Wave 4-D).
 *
 * CLI:
 *   node scripts/lib/path-aliases.ts --validate [--current-wave W2] [--root <dir>]
 *   node scripts/lib/path-aliases.ts --fingerprint <repo-rel-file> [--symbols a,b] [--root <dir>]
 */
import { createHash } from 'node:crypto'
import { existsSync, readFileSync, realpathSync, statSync } from 'node:fs'
import { dirname, join, posix, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ts from 'typescript'

export interface PathMoveEntry {
  readonly from: string
  readonly to: string
  readonly wave: string
  readonly shimExpiresWave: string
  readonly kind: 'move' | 'split'
  readonly symbols?: readonly string[]
  readonly astFingerprint?: string
}

export interface PathMoveLedger {
  readonly version: 1
  readonly moves: readonly PathMoveEntry[]
}

export interface LoadMoveLedgerOptions {
  /**
   * Explicit opt-in: treat a MISSING ledger file as an empty ledger. A present-but-malformed ledger
   * always fails closed. Default `false` (missing ledger throws).
   */
  readonly allowMissing?: boolean
}

export interface ReexportShimInspection {
  readonly ok: boolean
  /** Human-readable rejection reason (null when `ok`). */
  readonly reason: string | null
  /** Module specifiers re-exported by the shim (in source order). */
  readonly specifiers: readonly string[]
}

export interface LedgerValidationResult {
  readonly ok: boolean
  readonly errors: string[]
}

export interface AliasedCountViolation {
  /** Sorted ledger-linked group of repo-relative paths. */
  readonly group: readonly string[]
  readonly actual: number
  readonly allowed: number
  /** Non-zero actual counts per file inside the group. */
  readonly files: Readonly<Record<string, number>>
}

export const DEFAULT_MOVE_LEDGER_PATH = 'scripts/path-moves.json'
export const EMPTY_MOVE_LEDGER: PathMoveLedger = Object.freeze({ version: 1, moves: Object.freeze([]) }) as PathMoveLedger

/** Repository root that owns this script (the only root where a missing ledger is never tolerated). */
export const KOVO_REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..')

const ENTRY_KEYS = new Set(['from', 'to', 'wave', 'shimExpiresWave', 'kind', 'symbols', 'astFingerprint'])
const LEDGER_KEYS = new Set(['version', 'moves'])
const WAVE_RE = /^W(\d+)(?:-([A-Z][A-Z0-9]*))?$/
const FINGERPRINT_RE = /^[0-9a-f]{64}$/

// ---------------------------------------------------------------------------------------------
// Path normalization
// ---------------------------------------------------------------------------------------------

/** Strict repo-relative POSIX normalization for ledger paths; throws on absolute paths / traversal. */
export function normalizeLedgerPath(raw: string, label = 'path'): string {
  if (typeof raw !== 'string' || raw.trim() === '') throw new Error(`${label} must be a non-empty string`)
  const slashed = raw.replace(/\\/g, '/')
  if (slashed.startsWith('/') || /^[A-Za-z]:/.test(slashed)) {
    throw new Error(`${label} '${raw}' must be repo-relative (absolute paths are forbidden)`)
  }
  const segments = slashed.split('/').filter(s => s !== '' && s !== '.')
  if (segments.some(s => s === '..')) throw new Error(`${label} '${raw}' must not contain '..' path traversal`)
  if (segments.length === 0) throw new Error(`${label} '${raw}' normalizes to an empty path`)
  return segments.join('/')
}

/** Lenient normalization for scanner-produced paths (never throws; unknown shapes simply never match). */
function toLedgerKey(filePath: string): string {
  let p = filePath.replace(/\\/g, '/')
  while (p.startsWith('./')) p = p.slice(2)
  return p
}

// ---------------------------------------------------------------------------------------------
// Wave identifiers
// ---------------------------------------------------------------------------------------------

function parseWave(id: string): { num: number; suffix: string } | null {
  const m = WAVE_RE.exec(id)
  if (!m) return null
  return { num: Number(m[1]), suffix: m[2] ?? '' }
}

/** Compare wave ids (`W0` < `W1` < `W4` < `W4-A` < `W4-D` < `W5`). Throws on malformed ids. */
export function compareWaves(a: string, b: string): number {
  const pa = parseWave(a)
  const pb = parseWave(b)
  if (!pa) throw new Error(`invalid wave identifier '${a}' (expected W<n> or W<n>-<LETTER>)`)
  if (!pb) throw new Error(`invalid wave identifier '${b}' (expected W<n> or W<n>-<LETTER>)`)
  if (pa.num !== pb.num) return pa.num - pb.num
  if (pa.suffix === pb.suffix) return 0
  if (pa.suffix === '') return -1
  if (pb.suffix === '') return 1
  if (pa.suffix.length !== pb.suffix.length) return pa.suffix.length - pb.suffix.length
  return pa.suffix < pb.suffix ? -1 : 1
}

// ---------------------------------------------------------------------------------------------
// Ledger parsing / validation
// ---------------------------------------------------------------------------------------------

function requireString(obj: Record<string, unknown>, key: string, where: string): string {
  const v = obj[key]
  if (typeof v !== 'string' || v.trim() === '') throw new Error(`${where}: '${key}' must be a non-empty string`)
  return v.trim()
}

/** Strictly validate an already-parsed ledger document. Throws a descriptive Error on any defect. */
export function parseMoveLedger(raw: unknown, sourceLabel = DEFAULT_MOVE_LEDGER_PATH): PathMoveLedger {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    throw new Error(`${sourceLabel}: ledger must be a JSON object`)
  }
  const doc = raw as Record<string, unknown>
  for (const k of Object.keys(doc)) {
    if (!LEDGER_KEYS.has(k)) throw new Error(`${sourceLabel}: unknown top-level key '${k}'`)
  }
  if (doc.version !== 1) throw new Error(`${sourceLabel}: 'version' must be 1 (got ${JSON.stringify(doc.version)})`)
  if (!Array.isArray(doc.moves)) throw new Error(`${sourceLabel}: 'moves' must be an array`)

  const moves: PathMoveEntry[] = []
  const pairs = new Set<string>()
  const kindsByFrom = new Map<string, Array<'move' | 'split'>>()
  doc.moves.forEach((rawEntry, idx) => {
    const where = `${sourceLabel}: moves[${idx}]`
    if (typeof rawEntry !== 'object' || rawEntry === null || Array.isArray(rawEntry)) {
      throw new Error(`${where} must be an object`)
    }
    const e = rawEntry as Record<string, unknown>
    for (const k of Object.keys(e)) {
      if (!ENTRY_KEYS.has(k)) throw new Error(`${where}: unknown key '${k}'`)
    }
    const from = normalizeLedgerPath(requireString(e, 'from', where), `${where}.from`)
    const to = normalizeLedgerPath(requireString(e, 'to', where), `${where}.to`)
    const wave = requireString(e, 'wave', where)
    const shimExpiresWave = requireString(e, 'shimExpiresWave', where)
    const kind = e.kind
    if (kind !== 'move' && kind !== 'split') throw new Error(`${where}: 'kind' must be 'move' or 'split' (got ${JSON.stringify(kind)})`)
    if (from === to) throw new Error(`${where}: 'from' and 'to' must differ (${from})`)
    if (!parseWave(wave)) throw new Error(`${where}: invalid 'wave' '${wave}' (expected W<n> or W<n>-<LETTER>)`)
    if (!parseWave(shimExpiresWave)) {
      throw new Error(`${where}: invalid 'shimExpiresWave' '${shimExpiresWave}' (expected W<n> or W<n>-<LETTER>)`)
    }
    if (compareWaves(shimExpiresWave, wave) < 0) {
      throw new Error(`${where}: 'shimExpiresWave' ${shimExpiresWave} precedes 'wave' ${wave}`)
    }
    const pairKey = `${from}\u0000${to}`
    if (pairs.has(pairKey)) throw new Error(`${where}: duplicate (from, to) pair ${from} -> ${to}`)
    pairs.add(pairKey)
    const kinds = kindsByFrom.get(from) ?? []
    kinds.push(kind)
    kindsByFrom.set(from, kinds)

    const entry: { -readonly [K in keyof PathMoveEntry]: PathMoveEntry[K] } = { from, to, wave, shimExpiresWave, kind }
    if (e.symbols !== undefined) {
      if (!Array.isArray(e.symbols) || e.symbols.length === 0 || e.symbols.some(s => typeof s !== 'string' || s.trim() === '')) {
        throw new Error(`${where}: 'symbols' must be a non-empty array of non-empty strings`)
      }
      const symbols = (e.symbols as string[]).map(s => s.trim())
      if (new Set(symbols).size !== symbols.length) throw new Error(`${where}: 'symbols' contains duplicates`)
      entry.symbols = Object.freeze(symbols)
    }
    if (e.astFingerprint !== undefined) {
      if (typeof e.astFingerprint !== 'string' || !FINGERPRINT_RE.test(e.astFingerprint)) {
        throw new Error(`${where}: 'astFingerprint' must be a 64-char lowercase SHA-256 hex digest`)
      }
      entry.astFingerprint = e.astFingerprint
    }
    moves.push(Object.freeze(entry))
  })

  for (const [from, kinds] of kindsByFrom) {
    if (kinds.includes('move') && kinds.length > 1) {
      throw new Error(`${sourceLabel}: '${from}' has a 'move' entry plus other entries; a moved path has exactly one destination (use 'split' for 1:N)`)
    }
  }

  // Directed cycle detection across all move/split edges (direct and transitive).
  const adj = new Map<string, string[]>()
  for (const m of moves) {
    const list = adj.get(m.from) ?? []
    list.push(m.to)
    adj.set(m.from, list)
  }
  const state = new Map<string, 1 | 2>()
  const stack: string[] = []
  const dfs = (node: string): void => {
    state.set(node, 1)
    stack.push(node)
    for (const next of adj.get(node) ?? []) {
      const s = state.get(next)
      if (s === 1) {
        const cyc = [...stack.slice(stack.indexOf(next)), next]
        throw new Error(`${sourceLabel}: path move cycle detected: ${cyc.join(' -> ')}`)
      }
      if (s === undefined) dfs(next)
    }
    stack.pop()
    state.set(node, 2)
  }
  for (const node of [...adj.keys()].sort()) {
    if (!state.has(node)) dfs(node)
  }

  return Object.freeze({ version: 1, moves: Object.freeze(moves) }) as PathMoveLedger
}

/** Load + strictly validate the move ledger. Fails closed on missing (unless opted in) or malformed ledgers. */
export function loadMoveLedger(
  repoRoot: string,
  ledgerRelPath: string = DEFAULT_MOVE_LEDGER_PATH,
  options: LoadMoveLedgerOptions = {},
): PathMoveLedger {
  const abs = resolve(repoRoot, ledgerRelPath)
  if (!existsSync(abs)) {
    if (options.allowMissing) return EMPTY_MOVE_LEDGER
    throw new Error(`move ledger not found at ${ledgerRelPath} (under ${repoRoot}); it is required by path-keyed ratchets`)
  }
  let parsed: unknown
  try {
    parsed = JSON.parse(readFileSync(abs, 'utf8'))
  } catch (err) {
    throw new Error(`${ledgerRelPath}: invalid JSON (${(err as Error).message})`)
  }
  return parseMoveLedger(parsed, ledgerRelPath)
}

function sameRoot(a: string, b: string): boolean {
  const canon = (p: string): string => {
    const r = resolve(p)
    return existsSync(r) ? realpathSync(r) : r
  }
  return canon(a) === canon(b)
}

/**
 * Ledger loader for ratchet scripts. The owning Kovo checkout ALWAYS fails closed on a missing ledger;
 * foreign roots (hermetic test fixtures) explicitly opt into treating a missing ledger as empty.
 * A present ledger is always strictly validated.
 */
export function loadRepoMoveLedger(rootDir: string): PathMoveLedger {
  return loadMoveLedger(rootDir, DEFAULT_MOVE_LEDGER_PATH, { allowMissing: !isKovoRepoRoot(rootDir) })
}

/** True when `rootDir` is the Kovo checkout that owns this script (fail-closed strictness applies). */
export function isKovoRepoRoot(rootDir: string): boolean {
  return sameRoot(rootDir, KOVO_REPO_ROOT)
}

// ---------------------------------------------------------------------------------------------
// Alias graph
// ---------------------------------------------------------------------------------------------

interface LedgerIndex {
  readonly out: Map<string, PathMoveEntry[]>
  readonly inc: Map<string, PathMoveEntry[]>
}

const INDEX_CACHE = new WeakMap<PathMoveLedger, LedgerIndex>()

function indexOf(ledger: PathMoveLedger): LedgerIndex {
  const cached = INDEX_CACHE.get(ledger)
  if (cached) return cached
  const out = new Map<string, PathMoveEntry[]>()
  const inc = new Map<string, PathMoveEntry[]>()
  for (const m of ledger.moves) {
    const o = out.get(m.from) ?? []
    o.push(m)
    out.set(m.from, o)
    const i = inc.get(m.to) ?? []
    i.push(m)
    inc.set(m.to, i)
  }
  const idx = { out, inc }
  INDEX_CACHE.set(ledger, idx)
  return idx
}

function closure(start: string, step: (p: string) => readonly string[]): Set<string> {
  const seen = new Set<string>()
  const queue = [start]
  while (queue.length > 0) {
    const cur = queue.shift()!
    for (const next of step(cur)) {
      if (next === start || seen.has(next)) continue
      seen.add(next)
      queue.push(next)
    }
  }
  return seen
}

/** True when the ledger records any move/split touching `filePath` (as source or destination). */
export function isLedgerTracked(filePath: string, ledger: PathMoveLedger): boolean {
  const p = toLedgerKey(filePath)
  const idx = indexOf(ledger)
  return idx.out.has(p) || idx.inc.has(p)
}

/**
 * Map a (possibly historical) path to its canonical current path by following 1:1 `move` edges and
 * single-target `split` edges transitively. A path split into ≥2 targets is ambiguous and returns
 * itself (use `resolveSplitTargets` for the 1:N destinations).
 */
export function resolveCanonicalPath(filePath: string, ledger: PathMoveLedger): string {
  const idx = indexOf(ledger)
  let cur = toLedgerKey(filePath)
  const seen = new Set<string>([cur])
  for (;;) {
    const outs = idx.out.get(cur)
    if (!outs || outs.length !== 1) return cur
    const next = outs[0]!.to
    if (seen.has(next)) return cur
    seen.add(next)
    cur = next
  }
}

/** All transitive leaf destinations of `filePath` (sorted). Returns `[filePath]` for an untracked path. */
export function resolveSplitTargets(filePath: string, ledger: PathMoveLedger): string[] {
  const idx = indexOf(ledger)
  const start = toLedgerKey(filePath)
  const descendants = closure(start, p => (idx.out.get(p) ?? []).map(m => m.to))
  if (descendants.size === 0) return [start]
  return [...descendants].filter(p => !idx.out.has(p)).sort()
}

/** Every transitive historical source of `filePath` (sorted, excluding the path itself). */
export function resolveHistoricalSources(filePath: string, ledger: PathMoveLedger): string[] {
  const idx = indexOf(ledger)
  return [...closure(toLedgerKey(filePath), p => (idx.inc.get(p) ?? []).map(m => m.from))].sort()
}

/**
 * Lineage aliases of `filePath`: the path itself, every transitive descendant (moved/split target) and
 * every transitive ancestor (historical source). Works from either an old `from` or a new `to` path.
 * Deduplicated; the input path is always first, the rest sorted.
 */
export function expandPathAliases(filePath: string, ledger: PathMoveLedger): string[] {
  const p = toLedgerKey(filePath)
  if (ledger.moves.length === 0) return [p]
  const idx = indexOf(ledger)
  const related = new Set<string>([
    ...closure(p, q => (idx.out.get(q) ?? []).map(m => m.to)),
    ...closure(p, q => (idx.inc.get(q) ?? []).map(m => m.from)),
  ])
  related.delete(p)
  return [p, ...[...related].sort()]
}

/**
 * Undirected ledger-linked group (connected component) containing `filePath`: source + all split
 * targets + siblings, transitively. Used for conserved-mass accounting. Sorted.
 */
export function ledgerLinkedGroup(filePath: string, ledger: PathMoveLedger): string[] {
  const p = toLedgerKey(filePath)
  if (ledger.moves.length === 0) return [p]
  const idx = indexOf(ledger)
  const group = closure(p, q => [
    ...(idx.out.get(q) ?? []).map(m => m.to),
    ...(idx.inc.get(q) ?? []).map(m => m.from),
  ])
  group.add(p)
  return [...group].sort()
}

/** True when `filePath` or any lineage alias satisfies `predicate` (alias-aware allowlist membership). */
export function aliasMatches(filePath: string, ledger: PathMoveLedger, predicate: (aliasPath: string) => boolean): boolean {
  return expandPathAliases(filePath, ledger).some(predicate)
}

/**
 * Lineage key variants for a `<file>::<symbol>` baseline key (the file part expanded through
 * `expandPathAliases`). Keys without `::` are treated as bare file paths.
 */
export function expandKeyAliases(key: string, ledger: PathMoveLedger): string[] {
  const sep = key.indexOf('::')
  if (sep < 0) return expandPathAliases(key, ledger)
  const file = key.slice(0, sep)
  const rest = key.slice(sep)
  return expandPathAliases(file, ledger).map(f => `${f}${rest}`)
}

/**
 * Conserved-mass per-file count ratchet. Groups files by `ledgerLinkedGroup` and fails a group when the
 * summed actual count exceeds the summed baseline allowance. With an empty ledger every group is a
 * singleton, i.e. exactly the classic per-file `count > baseline[file] ?? 0` rule.
 */
export function evaluateAliasedCountBaseline(
  actual: Readonly<Record<string, number>>,
  baseline: Readonly<Record<string, number>>,
  ledger: PathMoveLedger,
): AliasedCountViolation[] {
  const violations: AliasedCountViolation[] = []
  const seenGroups = new Set<string>()
  for (const file of Object.keys(actual).sort()) {
    if (!(actual[file]! > 0)) continue
    const group = ledgerLinkedGroup(file, ledger)
    const gk = group.join('\u0000')
    if (seenGroups.has(gk)) continue
    seenGroups.add(gk)
    let actualSum = 0
    let allowedSum = 0
    const files: Record<string, number> = {}
    for (const member of group) {
      const a = actual[member] ?? 0
      if (a > 0) files[member] = a
      actualSum += a
      allowedSum += baseline[member] ?? 0
    }
    if (actualSum > allowedSum) violations.push({ group, actual: actualSum, allowed: allowedSum, files })
  }
  return violations
}

// ---------------------------------------------------------------------------------------------
// Pure re-export shim detection
// ---------------------------------------------------------------------------------------------

function parseTs(filePath: string, text: string): ts.SourceFile {
  const kind = /\.tsx$/i.test(filePath) ? ts.ScriptKind.TSX : ts.ScriptKind.TS
  return ts.createSourceFile(filePath, text, ts.ScriptTarget.Latest, true, kind)
}

function parseDiagnosticsOf(sf: ts.SourceFile): readonly ts.Diagnostic[] {
  return (sf as unknown as { parseDiagnostics?: readonly ts.Diagnostic[] }).parseDiagnostics ?? []
}

/** Detailed pure re-export shim inspection (fail closed on any non-re-export content). */
export function inspectReexportShim(filePath: string): ReexportShimInspection {
  const reject = (reason: string): ReexportShimInspection => ({ ok: false, reason, specifiers: [] })
  if (!existsSync(filePath)) return reject('file does not exist')
  let text: string
  try {
    if (!statSync(filePath).isFile()) return reject('not a regular file')
    text = readFileSync(filePath, 'utf8')
  } catch (err) {
    return reject(`unreadable: ${(err as Error).message}`)
  }
  const sf = parseTs(filePath, text)
  const diags = parseDiagnosticsOf(sf)
  if (diags.length > 0) {
    return reject(`syntax error: ${ts.flattenDiagnosticMessageText(diags[0]!.messageText, ' ')}`)
  }
  const specifiers: string[] = []
  let inPrologue = true
  for (const stmt of sf.statements) {
    const line = sf.getLineAndCharacterOfPosition(stmt.getStart(sf)).line + 1
    if (inPrologue && ts.isExpressionStatement(stmt) && ts.isStringLiteral(stmt.expression)) continue
    inPrologue = false
    if (!ts.isExportDeclaration(stmt)) {
      return reject(`line ${line}: non-re-export statement (${ts.SyntaxKind[stmt.kind]})`)
    }
    if (!stmt.moduleSpecifier || !ts.isStringLiteral(stmt.moduleSpecifier)) {
      return reject(`line ${line}: local export without a string-literal 'from' module specifier`)
    }
    if (stmt.attributes) return reject(`line ${line}: import attributes are not allowed in a shim`)
    specifiers.push(stmt.moduleSpecifier.text)
  }
  if (specifiers.length === 0) return reject('no re-export statements (empty shim)')
  return { ok: true, reason: null, specifiers }
}

/** True only for an existing, cleanly-parsing file made solely of directive prologues + `export ... from '...'`. */
export function isPureReexportShim(filePath: string): boolean {
  return inspectReexportShim(filePath).ok
}

// ---------------------------------------------------------------------------------------------
// Declaration AST fingerprint
// ---------------------------------------------------------------------------------------------

function declaredNamesOf(stmt: ts.Statement): string[] {
  const names: string[] = []
  const addBinding = (name: ts.BindingName): void => {
    if (ts.isIdentifier(name)) names.push(name.text)
    else for (const el of name.elements) if (ts.isBindingElement(el)) addBinding(el.name)
  }
  if (
    (ts.isFunctionDeclaration(stmt) || ts.isClassDeclaration(stmt) || ts.isInterfaceDeclaration(stmt)
      || ts.isTypeAliasDeclaration(stmt) || ts.isEnumDeclaration(stmt))
    && stmt.name
  ) {
    names.push(stmt.name.text)
  } else if (ts.isModuleDeclaration(stmt) && ts.isIdentifier(stmt.name)) {
    names.push(stmt.name.text)
  } else if (ts.isVariableStatement(stmt)) {
    for (const d of stmt.declarationList.declarations) addBinding(d.name)
  }
  return names
}

function isDynamicImportCall(node: ts.Node): node is ts.CallExpression {
  return ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword
}

/** Comment/whitespace/export-modifier/module-specifier-insensitive structural serialization. */
function serializeNode(node: ts.Node, out: string[]): void {
  if (node.kind === ts.SyntaxKind.ExportKeyword) return
  out.push(`(${ts.SyntaxKind[node.kind]}`)
  if (ts.isIdentifier(node) || ts.isPrivateIdentifier(node)) {
    out.push(`:${node.text}`)
  } else if (ts.isLiteralExpression(node) || ts.isTemplateLiteralToken(node)) {
    out.push(`:${JSON.stringify(node.text)}`)
  } else if (ts.isVariableDeclarationList(node)) {
    out.push(`:flags=${node.flags & ts.NodeFlags.BlockScoped}`)
  } else if (ts.isPrefixUnaryExpression(node) || ts.isPostfixUnaryExpression(node)) {
    out.push(`:op=${ts.SyntaxKind[node.operator]}`)
  } else if (ts.isTypeOperatorNode(node)) {
    out.push(`:op=${ts.SyntaxKind[node.operator]}`)
  } else if (ts.isHeritageClause(node)) {
    out.push(`:tok=${ts.SyntaxKind[node.token]}`)
  } else if (ts.isMetaProperty(node)) {
    out.push(`:kw=${ts.SyntaxKind[node.keywordToken]}`)
  }
  if (isDynamicImportCall(node)) {
    // Module specifier strings change on a move; normalize them out of the fingerprint.
    out.push('(ImportCall')
    for (const arg of node.arguments) {
      if (ts.isStringLiteralLike(arg)) out.push('(ModuleSpecifier)')
      else serializeNode(arg, out)
    }
    out.push(')')
  } else {
    ts.forEachChild(node, child => serializeNode(child, out))
  }
  out.push(')')
}

/**
 * Deterministic SHA-256 over the normalized top-level declaration ASTs of `filePath` (imports and
 * `export ... from` / `export { ... }` lists excluded; comments, whitespace, `export` modifiers and module
 * specifier strings stripped; declaration order-insensitive). With `symbols`, only declarations binding
 * one of those names are included and a missing symbol throws (fail closed).
 */
export function computeDeclarationsAstFingerprint(filePath: string, symbols?: readonly string[]): string {
  if (!existsSync(filePath)) throw new Error(`cannot fingerprint missing file ${filePath}`)
  const text = readFileSync(filePath, 'utf8')
  const sf = parseTs(filePath, text)
  const diags = parseDiagnosticsOf(sf)
  if (diags.length > 0) {
    throw new Error(`cannot fingerprint ${filePath}: syntax error (${ts.flattenDiagnosticMessageText(diags[0]!.messageText, ' ')})`)
  }
  const wanted = symbols ? new Set(symbols) : null
  const found = new Set<string>()
  const parts: string[] = []
  for (const stmt of sf.statements) {
    if (ts.isImportDeclaration(stmt) || ts.isImportEqualsDeclaration(stmt) || ts.isExportDeclaration(stmt)) continue
    if (wanted) {
      const names = declaredNamesOf(stmt).filter(n => wanted.has(n))
      if (names.length === 0) continue
      for (const n of names) found.add(n)
    }
    const out: string[] = []
    serializeNode(stmt, out)
    parts.push(out.join(''))
  }
  if (wanted) {
    const missing = [...wanted].filter(s => !found.has(s)).sort()
    if (missing.length > 0) throw new Error(`cannot fingerprint ${filePath}: missing symbol(s) ${missing.join(', ')}`)
  }
  parts.sort()
  const hash = createHash('sha256')
  hash.update(`kovo-decl-fp-v1\n${wanted ? [...wanted].sort().join(',') : '*'}\n`)
  for (const p of parts) hash.update(`${p}\n`)
  return hash.digest('hex')
}

// ---------------------------------------------------------------------------------------------
// On-disk ledger validation
// ---------------------------------------------------------------------------------------------

function resolveShimSpecifier(repoRoot: string, fromRel: string, spec: string): string | null {
  if (!spec.startsWith('.')) return null
  const base = posix.normalize(posix.join(posix.dirname(fromRel), spec))
  const stem = /\.(?:js|jsx|mjs|cjs)$/.test(base) ? base.replace(/\.(?:js|jsx|mjs|cjs)$/, '') : null
  const candidates = [
    base,
    ...(stem ? [`${stem}.ts`, `${stem}.tsx`] : []),
    `${base}.ts`,
    `${base}.tsx`,
    `${base}/index.ts`,
    `${base}/index.tsx`,
  ]
  for (const cand of candidates) {
    const abs = join(repoRoot, cand)
    if (existsSync(abs) && statSync(abs).isFile()) return cand
  }
  return null
}

/** Validate ledger entries against the working tree (targets exist, shims pure + unexpired, fingerprints match). */
export function validateLedgerEntries(
  repoRoot: string,
  ledger: PathMoveLedger,
  options: { currentWave?: string } = {},
): LedgerValidationResult {
  const errors: string[] = []
  const idx = indexOf(ledger)
  if (options.currentWave !== undefined && !parseWave(options.currentWave)) {
    errors.push(`invalid currentWave '${options.currentWave}' (expected W<n> or W<n>-<LETTER>)`)
  }
  const currentWave = options.currentWave !== undefined && parseWave(options.currentWave) ? options.currentWave : undefined

  for (const entry of ledger.moves) {
    const label = `${entry.kind} ${entry.from} -> ${entry.to} (${entry.wave})`
    const toAbs = join(repoRoot, entry.to)
    const toExists = existsSync(toAbs) && statSync(toAbs).isFile()
    const toSuperseded = idx.out.has(entry.to)
    if (!toExists && !toSuperseded) errors.push(`${label}: target '${entry.to}' does not exist`)

    const fromAbs = join(repoRoot, entry.from)
    if (existsSync(fromAbs)) {
      const shim = inspectReexportShim(fromAbs)
      if (!shim.ok) {
        errors.push(`${label}: source '${entry.from}' still exists but is not a pure re-export shim (${shim.reason})`)
      } else {
        const lineage = new Set(expandPathAliases(entry.from, ledger))
        const resolvedTargets = shim.specifiers.map(s => resolveShimSpecifier(repoRoot, entry.from, s))
        if (!resolvedTargets.some(t => t !== null && t !== entry.from && lineage.has(t))) {
          errors.push(`${label}: shim '${entry.from}' does not re-export from its ledger target(s)`)
        }
      }
      if (currentWave && compareWaves(currentWave, entry.shimExpiresWave) > 0) {
        errors.push(`${label}: compatibility shim '${entry.from}' expired at ${entry.shimExpiresWave} (current wave ${currentWave}); delete it`)
      }
    }

    const fp = checkEntryFingerprint(repoRoot, entry, idx)
    if (fp.status === 'superseded') {
      errors.push(`${label}: cannot verify astFingerprint because target '${entry.to}' was moved again; carry the fingerprint on the newest entry`)
    } else if (fp.status === 'stale') {
      errors.push(`${label}: astFingerprint mismatch (ledger ${entry.astFingerprint!.slice(0, 12)}…, actual ${fp.actual!.slice(0, 12)}…)`)
    } else if (fp.status === 'error') {
      errors.push(`${label}: ${fp.error}`)
    }
  }
  return { ok: errors.length === 0, errors }
}

/** Fingerprint status of one ledger entry against the working tree (shared by validation + refresh). */
export type FingerprintStatus = 'none' | 'match' | 'stale' | 'superseded' | 'missing-target' | 'error'

export interface FingerprintDrift {
  /** Index of the entry in `ledger.moves` (stable key for in-place rewrites). */
  readonly index: number
  readonly entry: PathMoveEntry
  readonly status: FingerprintStatus
  /** Freshly computed fingerprint (only for `match` / `stale`). */
  readonly actual: string | null
  readonly error: string | null
}

function checkEntryFingerprint(
  repoRoot: string,
  entry: PathMoveEntry,
  idx: LedgerIndex,
): { status: FingerprintStatus; actual: string | null; error: string | null } {
  if (entry.astFingerprint === undefined) return { status: 'none', actual: null, error: null }
  const toAbs = join(repoRoot, entry.to)
  const toExists = existsSync(toAbs) && statSync(toAbs).isFile()
  if (!toExists) {
    // A missing, never-superseded target is already reported as "does not exist" by validation.
    return { status: idx.out.has(entry.to) ? 'superseded' : 'missing-target', actual: null, error: null }
  }
  try {
    const actual = computeDeclarationsAstFingerprint(toAbs, entry.symbols)
    return { status: actual === entry.astFingerprint ? 'match' : 'stale', actual, error: null }
  } catch (err) {
    return { status: 'error', actual: null, error: (err as Error).message }
  }
}

/**
 * Per-entry `astFingerprint` drift report for every fingerprinted ledger entry (entries without a
 * fingerprint are omitted). This is the single comparison path used by `validateLedgerEntries` and
 * `scripts/refresh-ledger-fingerprints.ts`.
 */
export function computeFingerprintDrift(repoRoot: string, ledger: PathMoveLedger): FingerprintDrift[] {
  const idx = indexOf(ledger)
  const out: FingerprintDrift[] = []
  ledger.moves.forEach((entry, index) => {
    if (entry.astFingerprint === undefined) return
    out.push({ index, entry, ...checkEntryFingerprint(repoRoot, entry, idx) })
  })
  return out
}

/** Return a new validated ledger with `astFingerprint` replaced on the given entry indexes. */
export function withRefreshedFingerprints(ledger: PathMoveLedger, updates: ReadonlyMap<number, string>): PathMoveLedger {
  const moves = ledger.moves.map((m, i) => {
    const fp = updates.get(i)
    return fp === undefined ? { ...m } : { ...m, astFingerprint: fp }
  })
  return parseMoveLedger({ version: 1, moves }, '(refreshed ledger)')
}

// ---------------------------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------------------------

function main(argv: string[]): number {
  let root = KOVO_REPO_ROOT
  let mode: 'validate' | 'fingerprint' | null = null
  let currentWave: string | undefined
  let fpFile = ''
  let symbols: string[] | undefined
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!
    if (arg === '--validate') mode = 'validate'
    else if (arg === '--fingerprint' && argv[i + 1]) { mode = 'fingerprint'; fpFile = argv[++i]! }
    else if (arg === '--symbols' && argv[i + 1]) symbols = argv[++i]!.split(',').map(s => s.trim()).filter(Boolean)
    else if (arg === '--current-wave' && argv[i + 1]) currentWave = argv[++i]!
    else if (arg === '--root' && argv[i + 1]) root = resolve(argv[++i]!)
    else {
      process.stderr.write(`path-aliases: unknown or incomplete argument '${arg}'\n`)
      return 2
    }
  }
  if (mode === 'fingerprint') {
    process.stdout.write(`${computeDeclarationsAstFingerprint(join(root, normalizeLedgerPath(fpFile, '--fingerprint')), symbols)}\n`)
    return 0
  }
  if (mode !== 'validate') {
    process.stderr.write('usage: path-aliases.ts --validate [--current-wave W<n>] | --fingerprint <file> [--symbols a,b]\n')
    return 2
  }
  const ledger = loadMoveLedger(root)
  const res = validateLedgerEntries(root, ledger, { currentWave })
  if (res.ok) {
    process.stdout.write(`path-moves: PASS (${ledger.moves.length} ledger entr${ledger.moves.length === 1 ? 'y' : 'ies'})\n`)
    return 0
  }
  process.stderr.write(`path-moves: FAIL (${res.errors.length} error(s)):\n${res.errors.map(e => `  - ${e}`).join('\n')}\n`)
  return 1
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  process.exit(main(process.argv.slice(2)))
}
