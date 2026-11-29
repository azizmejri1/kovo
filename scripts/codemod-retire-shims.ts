#!/usr/bin/env node
/**
 * Stream W4-D0: deterministic AST import codemod that retires the compatibility shims recorded in
 * `scripts/path-moves.json` (D3 = A, `shimExpiresWave: W4-D`).
 *
 * For every relative module specifier (static/type/side-effect imports, `export ... from`, dynamic
 * `import()`, `require()`, `import x = require()`, `typeof import()`) that resolves to a ledger `from`
 * path, the specifier string literal is rewritten in place to the final canonical target (transitive
 * move chains followed), preserving quote style and extension style. 1:N `split` sources are rewritten
 * only when the on-disk shim is a pure single-specifier re-export of one verified split target;
 * otherwise references are left untouched and reported as `ambiguous-split`.
 *
 * CLI:
 *   node scripts/codemod-retire-shims.ts [--dry-run]                 # default: JSON summary, zero writes
 *   node scripts/codemod-retire-shims.ts --write [--delete-shims]    # rewrite imports (+ delete verified pure shims)
 *   node scripts/codemod-retire-shims.ts --include-source-strings    # also report literal ledger paths (never rewritten)
 *   options: --root <dir>  --ledger <path>
 */
import { existsSync, readdirSync, readFileSync, statSync, unlinkSync, writeFileSync } from 'node:fs'
import { dirname, join, posix, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ts from 'typescript'
import {
  DEFAULT_MOVE_LEDGER_PATH, inspectReexportShim, loadMoveLedger, resolveCanonicalPath, resolveSplitTargets, type PathMoveLedger,
} from './lib/path-aliases.ts'

export type SpecifierKind = 'import' | 'export' | 'dynamic-import' | 'require' | 'import-equals' | 'import-type'
export type RemainingReason = 'ambiguous-split' | 'non-shim-source' | 'retained-shim-reference'
interface SpecifierRef { readonly file: string; readonly line: number; readonly kind: SpecifierKind; readonly specifier: string; readonly shim: string }
/** `shim` = ledger `from` path the original specifier resolved to; `target` = final canonical repo-relative path. */
export interface SpecifierEdit extends SpecifierRef { readonly replacement: string; readonly target: string }
export interface RemainingShimReference extends SpecifierRef { readonly reason: RemainingReason }
export interface RewriteContext {
  readonly ledger: PathMoveLedger
  /** Split `from` -> verified canonical target of its single-specifier on-disk shim. */
  readonly splitResolutions?: ReadonlyMap<string, string>
  /** Ledger `from` paths whose on-disk file is real code (not a pure shim): references stay untouched. */
  readonly nonShimSources?: ReadonlySet<string>
  /** Optional repo-relative existence probe: an existing non-ledger candidate shadows later candidates. */
  readonly exists?: (repoRel: string) => boolean
}
export interface RewriteResult { readonly text: string; readonly edits: SpecifierEdit[]; readonly remaining: RemainingShimReference[]; readonly parseError: string | null }
export interface FileRewritePlan { readonly file: string; readonly edits: SpecifierEdit[] }
export interface NonShimFile { readonly path: string; readonly reason: string }
export interface ParseErrorRecord { readonly file: string; readonly message: string }
export interface SourceStringReference { readonly file: string; readonly line: number; readonly shim: string }
export interface ShimRetirementOptions { readonly root?: string; readonly ledgerPath?: string; readonly includeSourceStrings?: boolean }
export interface ShimRetirementPlan {
  readonly root: string
  readonly ledgerPath: string
  readonly scannedFiles: number
  readonly parseErrors: ParseErrorRecord[]
  readonly filesToRewrite: FileRewritePlan[]
  readonly totalSpecifiersToRewrite: number
  readonly shimsEligibleForDeletion: string[]
  readonly nonShimFiles: NonShimFile[]
  /** Ledger `from` paths with no file on disk (already retired). */
  readonly absentShims: string[]
  readonly remainingShimReferences: RemainingShimReference[]
  readonly sourceStringReferences: SourceStringReference[]
}
export interface CodemodOptions extends ShimRetirementOptions { readonly write?: boolean; readonly deleteShims?: boolean }
export interface CodemodResult extends ShimRetirementPlan {
  readonly mode: 'dry-run' | 'write'
  readonly written: string[]
  readonly deleted: string[]
  readonly deleteRefused: NonShimFile[]
}

export const DEFAULT_CODEMOD_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
export const SKIP_DIRS: ReadonlySet<string> = new Set(['node_modules', '.git', 'dist', 'build', 'coverage', '.next',
  'agent-sessions', 'local-lab', 'public', 'drizzle', '.opencode', '.agents'])
const SCAN_EXTS = new Set(['.ts', '.tsx', '.mts', '.cts', '.js', '.jsx', '.mjs', '.cjs'])
const JS_TO_TS: Readonly<Record<string, readonly string[]>> = { '.js': ['.ts', '.tsx', '.js'], '.jsx': ['.tsx', '.jsx'],
  '.mjs': ['.mts', '.mjs'], '.cjs': ['.cts', '.cjs'] }
const TS_EXTS = new Set(['.ts', '.tsx', '.mts', '.cts'])
const TS_TO_JS: Readonly<Record<string, string>> = { '.ts': '.js', '.tsx': '.js', '.mts': '.mjs', '.cts': '.cjs' }
const BARE_EXTS = ['.ts', '.tsx', '.mts', '.cts']
const INDEX_EXTS = ['.ts', '.tsx']

type SpecStyle = 'as-is' | 'js' | 'bare' | 'bare-index'
interface ModuleRef { readonly lit: ts.StringLiteral; readonly kind: SpecifierKind }

function parseSource(file: string, text: string): ts.SourceFile {
  const kind = /\.[jt]sx$/.test(file) ? ts.ScriptKind.TSX : ts.ScriptKind.TS
  return ts.createSourceFile(file, text, ts.ScriptTarget.Latest, false, kind)
}

function parseErrorOf(sf: ts.SourceFile): string | null {
  const diags = (sf as unknown as { parseDiagnostics?: readonly ts.Diagnostic[] }).parseDiagnostics ?? []
  if (diags.length === 0) return null
  const line = diags[0]!.start === undefined ? 0 : sf.getLineAndCharacterOfPosition(diags[0]!.start).line + 1
  return `line ${line}: ${ts.flattenDiagnosticMessageText(diags[0]!.messageText, ' ')}`
}

/** Every module-specifier string literal in `sf` (AST-only; never regex). */
export function collectModuleSpecifiers(sf: ts.SourceFile): ModuleRef[] {
  const out: ModuleRef[] = []
  const visit = (node: ts.Node): void => {
    if ((ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) && node.moduleSpecifier
      && ts.isStringLiteral(node.moduleSpecifier)) {
      out.push({ lit: node.moduleSpecifier, kind: ts.isImportDeclaration(node) ? 'import' : 'export' })
    } else if (ts.isCallExpression(node) && node.arguments.length > 0 && ts.isStringLiteral(node.arguments[0]!)) {
      const lit = node.arguments[0] as ts.StringLiteral
      if (node.expression.kind === ts.SyntaxKind.ImportKeyword) out.push({ lit, kind: 'dynamic-import' })
      else if (ts.isIdentifier(node.expression) && node.expression.text === 'require') out.push({ lit, kind: 'require' })
    } else if (ts.isExternalModuleReference(node) && ts.isStringLiteral(node.expression)) {
      out.push({ lit: node.expression, kind: 'import-equals' })
    } else if (ts.isImportTypeNode(node) && ts.isLiteralTypeNode(node.argument) && ts.isStringLiteral(node.argument.literal)) {
      out.push({ lit: node.argument.literal, kind: 'import-type' })
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return out
}

function specifierCandidates(fileRel: string, spec: string): Array<{ path: string; style: SpecStyle }> {
  const base = posix.normalize(posix.join(posix.dirname(fileRel), spec))
  if (base === '..' || base.startsWith('../') || base === '.') return []
  const ext = posix.extname(base)
  const jsAlts = JS_TO_TS[ext]
  if (jsAlts) return jsAlts.map(e => ({ path: base.slice(0, -ext.length) + e, style: e === ext ? 'as-is' : 'js' }))
  if (TS_EXTS.has(ext)) return [{ path: base, style: 'as-is' }]
  return [...BARE_EXTS.map(e => ({ path: base + e, style: 'bare' as const })),
    ...INDEX_EXTS.map(e => ({ path: `${base}/index${e}`, style: 'bare-index' as const }))]
}

/** Resolve a relative specifier to a repo-relative path among `candidates` (`.js`->`.ts`, extensionless, index). */
function matchCandidate(fileRel: string, spec: string, isMatch: (p: string) => boolean, exists?: (p: string) => boolean) {
  for (const c of specifierCandidates(fileRel, spec)) {
    if (isMatch(c.path)) return c
    if (exists?.(c.path)) return null
  }
  return null
}

const outCount = (ledger: PathMoveLedger, p: string): number => ledger.moves.filter(m => m.from === p).length

/** Follow move chains (and verified split shims) from a ledger `from` path to its final canonical target. */
export function resolveRetirementTarget(shim: string, ctx: RewriteContext):
  { target: string; reason: null } | { target: null; reason: RemainingReason } {
  if (ctx.nonShimSources?.has(shim)) return { target: null, reason: 'non-shim-source' }
  let cur = resolveCanonicalPath(shim, ctx.ledger)
  const seen = new Set([cur])
  for (;;) {
    if (outCount(ctx.ledger, cur) < 2) return { target: cur, reason: null }
    const via = ctx.splitResolutions?.get(cur)
    const next = via === undefined ? null : resolveCanonicalPath(via, ctx.ledger)
    if (next === null || seen.has(next)) return { target: null, reason: 'ambiguous-split' }
    seen.add((cur = next))
  }
}

function formatSpecifier(fileRel: string, target: string, style: SpecStyle, origExt: string): string {
  let out = posix.relative(posix.dirname(fileRel), target)
  const ext = posix.extname(out)
  if (style === 'js' && TS_TO_JS[ext]) {
    out = out.slice(0, -ext.length) + (ext === '.tsx' && origExt === '.jsx' ? '.jsx' : TS_TO_JS[ext])
  } else if ((style === 'bare' || style === 'bare-index') && (ext === '.ts' || ext === '.tsx')) {
    out = out.slice(0, -ext.length)
    if (style === 'bare-index' && posix.basename(out) === 'index') out = posix.dirname(out)
  }
  if (out === '' || out === '.') return '.'
  return out === '..' || out.startsWith('./') || out.startsWith('../') ? out : `./${out}`
}

/** Rewrite every relative specifier of `text` (repo-relative `fileRel`) that resolves to a ledger `from` path. */
export function rewriteSourceImports(text: string, fileRel: string, ctx: RewriteContext): RewriteResult {
  const sf = parseSource(fileRel, text)
  const parseError = parseErrorOf(sf)
  if (parseError) return { text, edits: [], remaining: [], parseError }
  const froms = new Set(ctx.ledger.moves.map(m => m.from))
  const edits: SpecifierEdit[] = []
  const remaining: RemainingShimReference[] = []
  const spans: Array<{ start: number; end: number; value: string }> = []
  for (const { lit, kind } of collectModuleSpecifiers(sf)) {
    const specifier = lit.text
    if (!specifier.startsWith('./') && !specifier.startsWith('../')) continue
    const hit = matchCandidate(fileRel, specifier, p => froms.has(p), ctx.exists)
    if (!hit) continue
    const start = lit.getStart(sf)
    const line = sf.getLineAndCharacterOfPosition(start).line + 1
    const res = resolveRetirementTarget(hit.path, ctx)
    if (res.target === null) { remaining.push({ file: fileRel, line, kind, specifier, shim: hit.path, reason: res.reason }); continue }
    const replacement = formatSpecifier(fileRel, res.target, hit.style, posix.extname(specifier))
    if (replacement === specifier) continue
    const quote = text[start]!
    spans.push({ start, end: lit.getEnd(), value: `${quote}${replacement}${quote}` })
    edits.push({ file: fileRel, line, kind, specifier, replacement, shim: hit.path, target: res.target })
  }
  let out = text
  for (const s of spans.sort((a, b) => b.start - a.start)) out = out.slice(0, s.start) + s.value + out.slice(s.end)
  return { text: out, edits, remaining, parseError: null }
}

/** Report-only: string literals (outside module specifiers) that embed a ledger `from` path. */
export function findSourceStringReferences(text: string, fileRel: string, froms: readonly string[]): SourceStringReference[] {
  const sf = parseSource(fileRel, text)
  const specs = new Set<ts.Node>(collectModuleSpecifiers(sf).map(r => r.lit))
  const seen = new Set<string>()
  const out: SourceStringReference[] = []
  const isWord = (ch: string | undefined): boolean => ch !== undefined && /[\w.-]/.test(ch)
  const visit = (node: ts.Node): void => {
    if ((ts.isStringLiteral(node) || ts.isTemplateLiteralToken(node)) && !specs.has(node)) {
      const value = node.text
      for (const from of froms) {
        for (let i = value.indexOf(from); i >= 0; i = value.indexOf(from, i + 1)) {
          if (isWord(value[i - 1]) || isWord(value[i + from.length])) continue
          const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
          const key = `${line}\u0000${from}`
          if (!seen.has(key)) { seen.add(key); out.push({ file: fileRel, line, shim: from }) }
          break
        }
      }
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return out
}

/** Deterministic sorted recursive walk of parseable source files (repo-relative POSIX paths). */
export function listSourceFiles(root: string): string[] {
  const out: string[] = []
  const walk = (rel: string): void => {
    const entries = readdirSync(rel ? join(root, rel) : root, { withFileTypes: true })
      .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
    for (const e of entries) {
      const p = rel ? `${rel}/${e.name}` : e.name
      if (e.isDirectory()) { if (!SKIP_DIRS.has(e.name)) walk(p) }
      else if (e.isFile() && SCAN_EXTS.has(posix.extname(e.name)) && !/\.d\.[mc]?ts$/.test(e.name)) out.push(p)
    }
  }
  walk('')
  return out
}

const isFileAt = (root: string, rel: string): boolean => existsSync(join(root, rel)) && statSync(join(root, rel)).isFile()

/** Verify a split shim's single re-export specifier resolves to one of the ledger's split targets. */
function resolveSplitShim(root: string, from: string, specifiers: readonly string[], ledger: PathMoveLedger): string | null {
  if (specifiers.length !== 1 || !specifiers[0]!.startsWith('.')) return null
  const hit = matchCandidate(from, specifiers[0]!, p => isFileAt(root, p))
  if (!hit) return null
  const targets = resolveSplitTargets(from, ledger)
  if (targets.includes(hit.path)) return hit.path
  const canonical = resolveCanonicalPath(hit.path, ledger)
  return targets.includes(canonical) ? canonical : null
}

interface ShimClassification { shims: Set<string>; ambiguous: Set<string>; nonShimFiles: NonShimFile[]; absentShims: string[]
  splitResolutions: Map<string, string> }

function classifyShims(root: string, ledger: PathMoveLedger, froms: readonly string[]): ShimClassification {
  const c: ShimClassification = { shims: new Set(), ambiguous: new Set(), nonShimFiles: [], absentShims: [], splitResolutions: new Map() }
  for (const from of froms) {
    const insp = inspectReexportShim(join(root, from))
    if (!insp.ok) {
      if (!existsSync(join(root, from))) c.absentShims.push(from)
      else c.nonShimFiles.push({ path: from, reason: insp.reason ?? 'not a pure re-export shim' })
      continue
    }
    c.shims.add(from)
    if (outCount(ledger, from) < 2) continue
    const target = resolveSplitShim(root, from, insp.specifiers, ledger)
    if (target) c.splitResolutions.set(from, target); else c.ambiguous.add(from)
  }
  return c
}

interface BuiltPlan { readonly plan: ShimRetirementPlan; readonly rewrites: ReadonlyMap<string, string> }

function buildPlan(options: ShimRetirementOptions): BuiltPlan {
  const root = resolve(options.root ?? DEFAULT_CODEMOD_ROOT)
  const ledgerPath = options.ledgerPath ?? DEFAULT_MOVE_LEDGER_PATH
  const ledger = loadMoveLedger(root, ledgerPath)
  const froms = [...new Set(ledger.moves.map(m => m.from))].sort()
  const cls = classifyShims(root, ledger, froms)
  const ctx: RewriteContext = { ledger, splitResolutions: cls.splitResolutions,
    nonShimSources: new Set(cls.nonShimFiles.map(n => n.path)), exists: p => isFileAt(root, p) }
  const files = listSourceFiles(root)
  const parseErrors: ParseErrorRecord[] = []
  const filesToRewrite: FileRewritePlan[] = []
  const remaining: RemainingShimReference[] = []
  const sourceStringReferences: SourceStringReference[] = []
  const shimRefs = new Map<string, RemainingShimReference[]>()
  const rewrites = new Map<string, string>()
  for (const file of files) {
    const text = readFileSync(join(root, file), 'utf8')
    const r = rewriteSourceImports(text, file, ctx)
    if (r.parseError) { parseErrors.push({ file, message: r.parseError }); continue }
    if (cls.shims.has(file)) {
      shimRefs.set(file, [...r.edits.map(e => ({ ...e, reason: 'retained-shim-reference' as const })), ...r.remaining])
      continue
    }
    remaining.push(...r.remaining)
    if (r.edits.length > 0) { filesToRewrite.push({ file, edits: r.edits }); rewrites.set(file, r.text) }
    if (options.includeSourceStrings) sourceStringReferences.push(...findSourceStringReferences(text, file, froms))
  }
  // Retained shims (ambiguous or still referenced) keep every shim they re-export alive (fixpoint).
  const retained = new Set<string>([...cls.ambiguous, ...remaining.map(r => r.shim)])
  for (let changed = true; changed;) {
    changed = false
    for (const [shim, refs] of shimRefs) {
      if (!retained.has(shim)) continue
      for (const ref of refs) {
        if (!cls.shims.has(ref.shim) || retained.has(ref.shim)) continue
        remaining.push({ ...ref, reason: 'retained-shim-reference' })
        retained.add(ref.shim)
        changed = true
      }
    }
  }
  const plan: ShimRetirementPlan = { root, ledgerPath, scannedFiles: files.length, parseErrors, filesToRewrite,
    totalSpecifiersToRewrite: filesToRewrite.reduce((n, f) => n + f.edits.length, 0),
    shimsEligibleForDeletion: [...cls.shims].filter(s => !retained.has(s)).sort(),
    nonShimFiles: cls.nonShimFiles, absentShims: cls.absentShims, remainingShimReferences: remaining, sourceStringReferences }
  return { plan, rewrites }
}

/** Read-only plan (never writes). */
export function planShimRetirement(options: ShimRetirementOptions = {}): ShimRetirementPlan {
  return buildPlan(options).plan
}

/** Plan + optionally apply (`write`) + optionally delete verified pure shims (`deleteShims`, requires `write`). */
export function runCodemod(options: CodemodOptions = {}): CodemodResult {
  if (options.deleteShims && !options.write) throw new Error('--delete-shims requires --write')
  const { plan, rewrites } = buildPlan(options)
  const written: string[] = []
  const deleted: string[] = []
  const deleteRefused: NonShimFile[] = []
  if (options.write) for (const [file, text] of rewrites) { writeFileSync(join(plan.root, file), text); written.push(file) }
  const referenced = new Set(plan.remainingShimReferences.map(r => r.shim))
  for (const shim of options.write && options.deleteShims ? plan.shimsEligibleForDeletion : []) {
    // Fail closed: an unparsed file may still import the shim, so parse errors block every deletion.
    const insp = inspectReexportShim(join(plan.root, shim))
    const reason = !insp.ok ? insp.reason ?? 'not a pure re-export shim' : referenced.has(shim) ? 'still referenced'
      : plan.parseErrors.length > 0 ? `${plan.parseErrors.length} scanned file(s) failed to parse` : null
    if (reason) { deleteRefused.push({ path: shim, reason }); continue }
    unlinkSync(join(plan.root, shim))
    deleted.push(shim)
  }
  return { ...plan, mode: options.write ? 'write' : 'dry-run', written, deleted, deleteRefused }
}

function parseArgs(argv: readonly string[]): CodemodOptions {
  const opts: { -readonly [K in keyof CodemodOptions]: CodemodOptions[K] } = {}
  let dryRun = false
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!
    const value = (v = argv[++i]): string => {
      if (v === undefined || v.startsWith('--')) throw new Error(`${a} requires a value`)
      return v
    }
    if (a === '--root') opts.root = value()
    else if (a === '--ledger') opts.ledgerPath = value()
    else if (a === '--dry-run') dryRun = true
    else if (a === '--write') opts.write = true
    else if (a === '--delete-shims') opts.deleteShims = true
    else if (a === '--include-source-strings') opts.includeSourceStrings = true
    else throw new Error(`unknown argument: ${a}`)
  }
  if (dryRun && opts.write) throw new Error('--dry-run and --write are mutually exclusive')
  if (opts.deleteShims && !opts.write) throw new Error('--delete-shims requires --write')
  return opts
}

/** CLI JSON summary (per-file edit counts instead of the full edit list). */
export function summarize(r: CodemodResult, includeSourceStrings = false): Record<string, unknown> {
  const { filesToRewrite, sourceStringReferences, written, ...rest } = r
  return {
    ...rest,
    filesToRewrite: filesToRewrite.length,
    files: filesToRewrite.map(f => ({ file: f.file, specifiers: f.edits.length })),
    ...(includeSourceStrings ? { sourceStringReferences } : {}),
    written: written.length,
  }
}

function main(argv: readonly string[]): number {
  let opts: CodemodOptions
  try { opts = parseArgs(argv) } catch (err) {
    console.error(`codemod-retire-shims: ${(err as Error).message}`)
    return 2
  }
  const result = runCodemod(opts)
  console.log(JSON.stringify(summarize(result, opts.includeSourceStrings), null, 2))
  return result.parseErrors.length > 0 && opts.write ? 1 : 0
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  process.exitCode = main(process.argv.slice(2))
}
