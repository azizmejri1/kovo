#!/usr/bin/env node
/**
 * Council #31 anti-cast AST gate for the nominal brands in `src/shared/brands.ts`.
 *
 * Parser-only (`ts.createSourceFile`, served from the shared parse cache when run in-process by
 * `scripts/run-static-checks.ts`). Scans `src/**` and `scripts/**` (never `tests/type-contracts/**`) and fails
 * closed on every brand-forging escape outside the brand's single `ownerFile` (`scripts/brand-registry.json`):
 *   1. `as Brand` assertions, incl. nested (`as Brand[]`, `as Readonly<Brand>`), double (`as unknown as Brand`,
 *      `as any as Brand`), renamed imports, namespace-qualified names and local type aliases;
 *   2. angle-bracket assertions `<Brand>expr`;
 *   3. user type predicates `x is Brand` / `asserts x is Brand`;
 *   4. explicit brand type arguments on generic calls `fn<Brand>(...)`;
 *   5. exported bare-cast minters inside the owner file (`return param as Brand` with no validation);
 *   6. re-declared brand names / brand tag `unique symbol`s outside the brands file, and any reference to a
 *      registered kernel-only minter outside its manifest (`allowedCallersManifest`);
 *   7. the ts-ignore / ts-nocheck comment directives in `src/server/**`, the ts-expect-error directive
 *      anywhere scanned, plus a down-only per-file ratchet on `as any` / `as unknown as` escape casts
 *      (`scripts/brand-casts-baseline.json`).
 * Budget: one latin1 text pass per file; only files naming a brand / minter / tag / directive, or whose
 * trivia-tolerant textual escape-cast count differs from the baseline, are parsed (the per-file visitor lives
 * in `scripts/lib/brand-cast-ast.ts`).
 *
 * Usage: node scripts/check-brand-casts.ts [--json] [--root <dir>] [--update-baseline] [--init-baseline]
 *   --update-baseline lowers per-file escape-cast counts only (down-only); --init-baseline runs once when no
 *   baseline exists. A missing baseline otherwise fails closed (exit 2).
 */
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join, relative, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ts from 'typescript'

import { isExported, scanSourceFile } from './lib/brand-cast-ast.ts'
import type { BrandCastViolation, BrandRegistry, ScanContext } from './lib/brand-cast-ast.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
export const REGISTRY_FILE = 'scripts/brand-registry.json'
export const BASELINE_FILE = 'scripts/brand-casts-baseline.json'
const SCAN_ROOTS = ['src', 'scripts']
const SOURCE_EXT_RE = /\.(?:ts|tsx|mts|cts)$/
/** Whitespace / comment trivia the TS scanner skips between two tokens. */
const TRIVIA = String.raw`(?:\s|\/\*[\s\S]*?\*\/|\/\/[^\n]*)+`
/** Upper bound of the AST escape-cast count: every `as any` / `as unknown as` assertion matches it. */
const ESCAPE_TEXT_RE = new RegExp(String.raw`\bas${TRIVIA}(?:any|unknown${TRIVIA}as)\b|<any>`, 'g')
const IDENT_RE = /^[A-Za-z_$][\w$]*$/
const BRAND_TAG_RE = /\[\s*[A-Za-z]+Tag\s*\]/

export interface BrandCastBaseline {
  readonly version: 1
  readonly escapeCasts: Readonly<Record<string, number>>
  readonly legacyRedeclarations: readonly string[]
}
export interface BrandCastReport {
  readonly violations: BrandCastViolation[]
  readonly escapeCasts: Record<string, number>
  readonly notes: string[]
  readonly scanned: number
  readonly parsed: number
}

const readJson = (path: string): unknown => JSON.parse(readFileSync(path, 'utf8'))

function listSources(root: string): string[] {
  const out: string[] = []
  const walk = (dir: string): void => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (entry.name === 'node_modules' || entry.name.startsWith('.')) continue
      const abs = join(dir, entry.name)
      if (entry.isDirectory()) walk(abs)
      else if (entry.isFile() && SOURCE_EXT_RE.test(entry.name)) out.push(abs)
    }
  }
  for (const scanRoot of SCAN_ROOTS)
    if (existsSync(join(root, scanRoot))) walk(join(root, scanRoot))
  return out.sort()
}

/** Validates the registry against the brands file and builds the shared scan context (fails closed). */
export function loadScanContext(root: string, baseline: BrandCastBaseline): ScanContext {
  const registry = readJson(join(root, REGISTRY_FILE)) as BrandRegistry
  const brandsPath = join(root, registry.brandsFile)
  const sf = ts.createSourceFile(
    brandsPath,
    readFileSync(brandsPath, 'utf8'),
    ts.ScriptTarget.Latest,
    false,
  )
  const tagNames = new Set<string>()
  const declared = new Set<string>()
  for (const st of sf.statements) {
    if (ts.isVariableStatement(st)) {
      for (const d of st.declarationList.declarations)
        if (ts.isIdentifier(d.name)) tagNames.add(d.name.text)
    } else if (ts.isTypeAliasDeclaration(st) && isExported(st)) {
      declared.add(st.name.text)
      const isBrand = BRAND_TAG_RE.test(st.type.getText(sf))
      if (isBrand && !registry.brands[st.name.text])
        throw new Error(`brand ${st.name.text} missing from ${REGISTRY_FILE}`)
    }
  }
  const minterAllowed = new Map<string, ReadonlySet<string>>()
  for (const [name, entry] of Object.entries(registry.brands)) {
    const where = `${REGISTRY_FILE} brand ${JSON.stringify(name)}`
    if (!IDENT_RE.test(name) || !declared.has(name))
      throw new Error(`${where} is not exported by ${registry.brandsFile}`)
    if (!existsSync(join(root, entry.ownerFile)))
      throw new Error(`${where} ownerFile missing: ${entry.ownerFile}`)
    if (entry.minter === undefined) continue
    if (!IDENT_RE.test(entry.minter) || entry.allowedCallersManifest === undefined) {
      throw new Error(`${where} minter needs an identifier name and an allowedCallersManifest`)
    }
    const manifest = readJson(join(root, entry.allowedCallersManifest)) as { files?: unknown }
    if (!Array.isArray(manifest.files))
      throw new Error(`${entry.allowedCallersManifest} has no files[] list`)
    minterAllowed.set(entry.minter, new Set([entry.ownerFile, ...manifest.files.map(String)]))
  }
  return {
    registry,
    tagNames,
    minterAllowed,
    legacyRedeclarations: new Set(baseline.legacyRedeclarations),
  }
}

/** Runs the gate over `root` (all 7 vectors + escape-cast ratchet; `exact` parses every escape-cast file). */
export function checkBrandCasts(
  root: string,
  baseline: BrandCastBaseline,
  exact = false,
): BrandCastReport {
  const ctx = loadScanContext(root, baseline)
  const words = [...Object.keys(ctx.registry.brands), ...ctx.minterAllowed.keys()].join('|')
  const astFilter = new RegExp(String.raw`\b(?:${words}|unique${TRIVIA}symbol)\b|@ts-`)
  const violations: BrandCastViolation[] = []
  const escapeCasts: Record<string, number> = {}
  const files = listSources(root)
  let parsed = 0
  for (const abs of files) {
    const buf = readFileSync(abs)
    const latin = buf.toString('latin1')
    const rel = relative(root, abs).split('\\').join('/')
    const textual = latin.match(ESCAPE_TEXT_RE)?.length ?? 0
    const allowed = baseline.escapeCasts[rel] ?? 0
    const needsAst = astFilter.test(latin)
    // textual >= exact, so textual === allowed proves the ratchet without a parse.
    if (!needsAst && (textual === 0 || (textual === allowed && !exact))) {
      if (textual > 0) escapeCasts[rel] = textual
      continue
    }
    const kind = abs.endsWith('x') ? ts.ScriptKind.TSX : ts.ScriptKind.TS
    const sf = ts.createSourceFile(abs, buf.toString('utf8'), ts.ScriptTarget.Latest, false, kind)
    const scan = scanSourceFile(rel, sf, ctx)
    parsed += 1
    if (needsAst) violations.push(...scan.violations)
    if (scan.escapeCasts > 0) escapeCasts[rel] = scan.escapeCasts
  }
  const notes: string[] = []
  for (const [file, count] of Object.entries(escapeCasts)) {
    const allowed = baseline.escapeCasts[file] ?? 0
    const detail = `${count} as-any/as-unknown-as escape casts > baseline ${allowed}`
    if (count > allowed) violations.push({ file, line: 0, vector: 'escape-cast-ratchet', detail })
  }
  for (const [file, allowed] of Object.entries(baseline.escapeCasts)) {
    const now = escapeCasts[file] ?? 0
    if (now < allowed)
      notes.push(
        `${file}: escape casts ${now} < baseline ${allowed} (prune with --update-baseline)`,
      )
  }
  return { violations, escapeCasts, notes, scanned: files.length, parsed }
}

function loadBaseline(path: string): BrandCastBaseline | null {
  if (!existsSync(path)) return null
  const raw = readJson(path) as Partial<BrandCastBaseline>
  if (
    raw.version !== 1 ||
    typeof raw.escapeCasts !== 'object' ||
    !Array.isArray(raw.legacyRedeclarations)
  ) {
    throw new Error(`${BASELINE_FILE} is malformed`)
  }
  return raw as BrandCastBaseline
}

/** Down-only: existing per-file allowances can only fall; an initial write records the exact counts. */
function nextBaseline(
  existing: BrandCastBaseline | null,
  report: BrandCastReport,
): BrandCastBaseline {
  const counts =
    existing === null ? Object.entries(report.escapeCasts) : Object.entries(existing.escapeCasts)
  const lowered = counts
    .map(([file, n]) => [file, Math.min(n, report.escapeCasts[file] ?? 0)] as const)
    .filter(([, n]) => n > 0)
    .sort(([a], [b]) => a.localeCompare(b))
  return {
    version: 1,
    escapeCasts: Object.fromEntries(lowered),
    legacyRedeclarations: existing?.legacyRedeclarations ?? [],
  }
}

/** CLI entry; exported so `scripts/run-static-checks.ts` runs it in-process (returns the exit code). */
export function main(argv: string[] = process.argv.slice(2)): number {
  const rootIdx = argv.indexOf('--root')
  const root =
    rootIdx >= 0 && argv[rootIdx + 1] !== undefined ? resolve(argv[rootIdx + 1]!) : REPO_ROOT
  const baselinePath = join(root, BASELINE_FILE)
  const t0 = performance.now()
  try {
    const existing = loadBaseline(baselinePath)
    const init = existing === null && argv.includes('--init-baseline')
    if (existing === null && !init) {
      console.error(
        `check-brand-casts: FAIL — ${BASELINE_FILE} missing (fail closed; --init-baseline creates it)`,
      )
      return 2
    }
    const writing = init || argv.includes('--update-baseline')
    const baseline = existing ?? { version: 1 as const, escapeCasts: {}, legacyRedeclarations: [] }
    const report = checkBrandCasts(root, baseline, writing)
    if (writing) {
      writeFileSync(baselinePath, `${JSON.stringify(nextBaseline(existing, report), null, 2)}\n`)
      console.log(`check-brand-casts: wrote ${BASELINE_FILE} (${init ? 'initial' : 'down-only'})`)
    }
    const failures = report.violations.filter(v => !(init && v.vector === 'escape-cast-ratchet'))
    const ms = Math.round(performance.now() - t0)
    if (argv.includes('--json')) console.log(JSON.stringify({ ...report, ms }, null, 2))
    for (const note of report.notes) console.log(`NOTE: ${note}`)
    for (const v of failures) console.error(`  [${v.vector}] ${v.file}:${v.line} ${v.detail}`)
    const summary = `${report.scanned} files, ${report.parsed} parsed, ${ms}ms`
    if (failures.length > 0) {
      console.error(
        `check-brand-casts: FAIL — ${failures.length} brand-cast violation(s) (${summary})`,
      )
      return 1
    }
    console.log(`check-brand-casts: PASS (${summary})`)
    return 0
  } catch (err) {
    console.error(`check-brand-casts: FAIL — ${err instanceof Error ? err.message : String(err)}`)
    return 2
  }
}

const isMain =
  process.argv[1] !== undefined && import.meta.url === pathToFileURL(resolve(process.argv[1])).href
if (isMain) process.exitCode = main()
