#!/usr/bin/env node
/**
 * Production-dependency reachability guard (class-level fix for the v0.0.3 container boot crash
 * `ERR_MODULE_NOT_FOUND: Cannot find package 'typescript' imported from /app/build/server/server.js`).
 *
 * The runtime image installs packages with `npm ci --omit=dev` and runs `scripts/serve.ts`, which
 * loads `src/**` TypeScript directly and then imports the bundled `build/server/server.js`. Any bare
 * package that runtime code statically imports must therefore survive `--omit=dev`.
 *
 * Scan set (parser-only AST via `scripts/lib/ts-imports.ts` -> `ts.createSourceFile`, never regex):
 *   1. `scripts/serve.ts` plus every local file it statically (value) imports, transitively;
 *   2. every non-test source file under `src/server/**` (tests, `test-*` / `*.test.*` / `__tests__`
 *      excluded) — catches the bug class 100% of the time even without a build;
 *   3. every `.js` / `.mjs` / `.cjs` file under `build/server/**` whenever that directory exists —
 *      catches bundler externals (skip with `--no-build`).
 *
 * Checked edges: static value `import ... from 'pkg'`, side-effect `import 'pkg'`,
 * `export ... from 'pkg'`, `export * from 'pkg'`, and `import x = require('pkg')`. `import type` /
 * all-type-only bindings, `node:*` + Node `builtinModules`, relative / tsconfig-alias / absolute
 * paths, and `#subpath` imports are ignored. Dynamic `import()` / `require()` with literal specifiers
 * are guarded-optional by convention and only reported informationally (`--verbose`, source files
 * only). Bundled `build/server/**` JS is parsed with `ts.createSourceFile` but only its top-level
 * statements are visited (ESM static imports are always top-level), keeping the guard fast.
 *
 * A bare package `pkg` (scoped `@s/n` or `n`, sub-paths stripped) passes only when the
 * `package-lock.json` entry `packages["node_modules/<pkg>"]` exists and is NOT `dev: true` /
 * `devOptional: true` / `optional: true` (fail closed), AND it is either a direct `package.json`
 * `dependencies` entry or a transitive production dependency (non-dev lock entry). Direct
 * `devDependencies`-only packages always fail, regardless of lock drift.
 *
 * Usage: node scripts/check-prod-deps.ts [--root <dir>] [--no-build] [--json] [--verbose]
 * Exit:  0 clean, 1 violations, 2 misconfiguration (missing package.json / package-lock.json).
 */
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'
import { extractImports, isNodeBuiltinSpecifier, loadResolverConfig, resolveSpecifier, toPosix } from './lib/ts-imports.ts'
import type { ImportEdge, ResolverConfig } from './lib/ts-imports.ts'

export interface PackageJsonLike {
  readonly name?: string
  readonly dependencies?: Readonly<Record<string, string>>
  readonly devDependencies?: Readonly<Record<string, string>>
  readonly optionalDependencies?: Readonly<Record<string, string>>
  readonly peerDependencies?: Readonly<Record<string, string>>
}

export interface LockEntryLike {
  readonly version?: string
  readonly dev?: boolean
  readonly devOptional?: boolean
  readonly optional?: boolean
}

export interface PackageLockLike {
  readonly packages?: Readonly<Record<string, LockEntryLike>>
}

export interface SourceInput {
  /** Repo-relative POSIX path (used for script-kind detection and reporting). */
  readonly rel: string
  readonly text: string
  /** Pre-extracted module edges (avoids re-parsing files already parsed for the serve.ts closure). */
  readonly edges?: readonly ImportEdge[]
}

export interface ProdImport {
  readonly pkg: string
  readonly specifier: string
  readonly file: string
  readonly line: number
}

export type ProdDepViolationReason =
  | 'dev-dependency'
  | 'lock-dev-only'
  | 'lock-optional'
  | 'missing-from-lock'

export interface ProdDepViolation extends ProdImport {
  readonly reason: ProdDepViolationReason
  readonly detail: string
}

export interface ProdDepReport {
  readonly scannedFiles: number
  readonly packages: readonly string[]
  readonly transitivePackages: readonly string[]
  readonly violations: readonly ProdDepViolation[]
  readonly optionalDynamic: readonly ProdImport[]
}

const STATIC_SYNTAXES: ReadonlySet<ImportEdge['syntax']> = new Set(['import', 'export-from', 'export-star', 'import-equals'])
const SOURCE_RE = /\.(?:ts|tsx|mts|cts)$/
const BUILD_RE = /\.(?:js|mjs|cjs)$/
const TEST_PATH_RE = /(?:^|\/)(?:__tests__|tests?|fixtures?)\/|(?:^|\/)test[-_.][^/]*$|\.(?:test|spec)\.[cm]?[jt]sx?$/

/** Bare package name of a specifier, or null for builtins / local / alias / protocol / `#` imports. */
export function packageNameOf(specifier: string, edge?: Pick<ImportEdge, 'isNodeBuiltin'>): string | null {
  if (edge?.isNodeBuiltin || specifier.startsWith('node:')) return null
  if (specifier === '' || specifier.startsWith('.') || specifier.startsWith('/') || specifier.startsWith('#')) return null
  if (specifier.startsWith('~/') || specifier.startsWith('@/')) return null // tsconfig-style aliases
  if (/^[a-z][a-z0-9+.-]*:/i.test(specifier)) return null // virtual:/data:/file: protocol specifiers
  const parts = specifier.split('/')
  if (specifier.startsWith('@')) return parts.length >= 2 && parts[1] ? `${parts[0]}/${parts[1]}` : null
  return parts[0] || null
}

/**
 * Static module edges of a bundled JS file (`build/server/**`). ESM `import`/`export ... from` can only
 * appear as top-level statements, so only `sourceFile.statements` are visited — the full recursive
 * walk over a multi-MB bundle is skipped (bundles carry no type-only syntax; every edge is a value edge).
 */
export function extractBundleStaticImports(sourceText: string, filePath: string): ImportEdge[] {
  const sf = ts.createSourceFile(filePath, sourceText, ts.ScriptTarget.Latest, false, ts.ScriptKind.JS)
  const edges: ImportEdge[] = []
  for (const stmt of sf.statements) {
    let specifier: ts.Expression | undefined
    let syntax: ImportEdge['syntax'] = 'import'
    if (ts.isImportDeclaration(stmt)) {
      specifier = stmt.moduleSpecifier
    } else if (ts.isExportDeclaration(stmt) && stmt.moduleSpecifier) {
      specifier = stmt.moduleSpecifier
      syntax = !stmt.exportClause || ts.isNamespaceExport(stmt.exportClause) ? 'export-star' : 'export-from'
    }
    if (!specifier || !ts.isStringLiteral(specifier)) continue
    const line = sf.getLineAndCharacterOfPosition(stmt.getStart(sf)).line + 1
    edges.push({ specifier: specifier.text, kind: 'value', syntax, line, isNodeBuiltin: isNodeBuiltinSpecifier(specifier.text) })
  }
  return edges
}

function edgesOf(source: SourceInput): readonly ImportEdge[] {
  if (source.edges) return source.edges
  return BUILD_RE.test(source.rel) ? extractBundleStaticImports(source.text, source.rel) : extractImports(source.text, source.rel)
}

/** Static (module-evaluation-time) value imports of bare packages from one file's source text. */
export function collectProdImports(source: SourceInput): { readonly staticImports: ProdImport[]; readonly dynamicImports: ProdImport[] } {
  const staticImports: ProdImport[] = []
  const dynamicImports: ProdImport[] = []
  for (const edge of edgesOf(source)) {
    if (edge.kind !== 'value') continue
    const pkg = packageNameOf(edge.specifier, edge)
    if (!pkg) continue
    const hit = { pkg, specifier: edge.specifier, file: source.rel, line: edge.line }
    if (STATIC_SYNTAXES.has(edge.syntax)) staticImports.push(hit)
    else dynamicImports.push(hit)
  }
  return { staticImports, dynamicImports }
}

/** Classify a bare package against `package.json` + `package-lock.json`; null when prod-reachable. */
export function classifyPackage(
  pkg: string,
  packageJson: PackageJsonLike,
  lock: PackageLockLike,
): { readonly reason: ProdDepViolationReason; readonly detail: string } | { readonly reason: null; readonly direct: boolean } {
  if (packageJson.name && pkg === packageJson.name) return { reason: null, direct: true }
  const direct = Object.hasOwn(packageJson.dependencies ?? {}, pkg)
  if (!direct && Object.hasOwn(packageJson.devDependencies ?? {}, pkg)) {
    return { reason: 'dev-dependency', detail: `"${pkg}" is only in package.json devDependencies; \`npm ci --omit=dev\` omits it — move it to "dependencies"` }
  }
  const entry = lock.packages?.[`node_modules/${pkg}`]
  if (!entry) {
    return { reason: 'missing-from-lock', detail: `"${pkg}" has no package-lock.json packages["node_modules/${pkg}"] entry; add it to package.json "dependencies" and re-lock` }
  }
  if (entry.dev === true || entry.devOptional === true) {
    return { reason: 'lock-dev-only', detail: `package-lock.json marks "node_modules/${pkg}" as ${entry.dev ? 'dev' : 'devOptional'}; \`npm ci --omit=dev\` omits it — declare it in "dependencies" and re-lock` }
  }
  if (entry.optional === true) {
    return { reason: 'lock-optional', detail: `package-lock.json marks "node_modules/${pkg}" optional; a static import of an optional package crashes when it fails to install` }
  }
  return { reason: null, direct }
}

/** Pure core: check pre-loaded sources against manifest + lockfile. */
export function checkProdDeps(input: {
  readonly sources: readonly SourceInput[]
  readonly packageJson: PackageJsonLike
  readonly lock: PackageLockLike
}): ProdDepReport {
  const violations: ProdDepViolation[] = []
  const optionalDynamic: ProdImport[] = []
  const packages = new Set<string>()
  const transitive = new Set<string>()
  const verdicts = new Map<string, ReturnType<typeof classifyPackage>>()
  for (const source of input.sources) {
    const { staticImports, dynamicImports } = collectProdImports(source)
    optionalDynamic.push(...dynamicImports)
    for (const imp of staticImports) {
      packages.add(imp.pkg)
      let verdict = verdicts.get(imp.pkg)
      if (!verdict) {
        verdict = classifyPackage(imp.pkg, input.packageJson, input.lock)
        verdicts.set(imp.pkg, verdict)
      }
      if (verdict.reason === null) {
        if (!verdict.direct) transitive.add(imp.pkg)
        continue
      }
      violations.push({ ...imp, reason: verdict.reason, detail: verdict.detail })
    }
  }
  violations.sort((a, b) => a.pkg.localeCompare(b.pkg) || a.file.localeCompare(b.file) || a.line - b.line)
  return {
    scannedFiles: input.sources.length,
    packages: [...packages].sort(),
    transitivePackages: [...transitive].sort(),
    violations,
    optionalDynamic,
  }
}

function walkFiles(rootDir: string, relDir: string, accept: (rel: string) => boolean): string[] {
  const out: string[] = []
  const absDir = join(rootDir, relDir)
  if (!existsSync(absDir)) return out
  for (const name of readdirSync(absDir).sort()) {
    if (name === 'node_modules' || name.startsWith('.')) continue
    const rel = `${relDir}/${name}`
    const st = statSync(join(rootDir, rel))
    if (st.isDirectory()) out.push(...walkFiles(rootDir, rel, accept))
    else if (st.isFile() && accept(rel)) out.push(rel)
  }
  return out
}

function readSource(root: string, rel: string): SourceInput {
  const abs = join(root, rel)
  if (!existsSync(abs)) throw new Error(`prod-deps: entry/local import not found: ${rel}`)
  return { rel: toPosix(rel), text: readFileSync(abs, 'utf8') }
}

/**
 * `scripts/serve.ts` + its transitive static local (value) import closure, parsed exactly once each
 * (edges are carried on the returned sources so `checkProdDeps` never re-parses them).
 */
export function serveEntryClosure(config: ResolverConfig, entry = 'scripts/serve.ts'): SourceInput[] {
  const seen = new Map<string, SourceInput>()
  const queue = [entry]
  while (queue.length > 0) {
    const rel = queue.pop()!
    if (seen.has(rel)) continue
    const source = readSource(config.rootDir, rel)
    const edges = extractImports(source.text, rel)
    seen.set(rel, { ...source, edges })
    for (const edge of edges) {
      if (edge.isNodeBuiltin || edge.kind !== 'value' || !STATIC_SYNTAXES.has(edge.syntax)) continue
      const { resolved, isLocal } = resolveSpecifier(edge.specifier, rel, config)
      if (!isLocal || !resolved) continue
      if (SOURCE_RE.test(resolved) || BUILD_RE.test(resolved)) queue.push(resolved)
    }
  }
  return [...seen.values()].sort((a, b) => a.rel.localeCompare(b.rel))
}

/** Resolve and load the on-disk scan set for a repo root. */
export function collectScanSources(rootDir: string, options: { readonly includeBuild?: boolean } = {}): { readonly sources: SourceInput[]; readonly buildScanned: boolean } {
  const root = resolve(rootDir)
  const config = loadResolverConfig(root)
  const sources = new Map<string, SourceInput>(serveEntryClosure(config).map(s => [s.rel, s]))
  const add = (rel: string): void => {
    if (!sources.has(rel)) sources.set(rel, readSource(root, rel))
  }
  for (const rel of walkFiles(root, 'src/server', r => SOURCE_RE.test(r) && !r.endsWith('.d.ts') && !TEST_PATH_RE.test(r.slice('src/server/'.length)))) {
    add(rel)
  }
  const buildDir = join(root, 'build', 'server')
  const buildScanned = options.includeBuild !== false && existsSync(buildDir) && statSync(buildDir).isDirectory()
  if (buildScanned) {
    for (const rel of walkFiles(root, 'build/server', r => BUILD_RE.test(r))) add(rel)
  }
  return { sources: [...sources.values()].sort((a, b) => a.rel.localeCompare(b.rel)), buildScanned }
}

function readJson<T>(path: string): T {
  if (!existsSync(path)) {
    process.stderr.write(`check-prod-deps: FAIL (misconfiguration) — missing ${path}\n`)
    process.exit(2)
  }
  return JSON.parse(readFileSync(path, 'utf8')) as T
}

function main(argv: readonly string[]): void {
  let root = process.cwd()
  let includeBuild = true
  let json = false
  let verbose = false
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]
    if (arg === '--root') root = resolve(argv[++i] ?? '.')
    else if (arg === '--no-build') includeBuild = false
    else if (arg === '--json') json = true
    else if (arg === '--verbose') verbose = true
    else {
      process.stderr.write(`check-prod-deps: unknown option ${arg}\n`)
      process.exit(2)
    }
  }
  const t0 = performance.now()
  const packageJson = readJson<PackageJsonLike>(join(root, 'package.json'))
  const lock = readJson<PackageLockLike>(join(root, 'package-lock.json'))
  const { sources, buildScanned } = collectScanSources(root, { includeBuild })
  const report = checkProdDeps({ sources, packageJson, lock })
  const ms = Math.round(performance.now() - t0)

  if (json) {
    process.stdout.write(`${JSON.stringify({ ...report, buildScanned, ms }, null, 2)}\n`)
  } else {
    const scope = buildScanned ? 'serve.ts closure + src/server/** + build/server/**' : 'serve.ts closure + src/server/** (build/server absent or --no-build)'
    process.stdout.write(`check-prod-deps: scanned ${report.scannedFiles} files (${scope}) in ${ms}ms; ${report.packages.length} runtime packages\n`)
    if (report.transitivePackages.length > 0) {
      process.stdout.write(`  note: relying on transitive prod deps (prefer direct "dependencies"): ${report.transitivePackages.join(', ')}\n`)
    }
    if (verbose) {
      for (const d of report.optionalDynamic) process.stdout.write(`  info: optional dynamic import '${d.pkg}' at ${d.file}:${d.line}\n`)
    }
    for (const v of report.violations) {
      process.stdout.write(`  FAIL ${v.file}:${v.line} imports '${v.specifier}' [${v.reason}] — ${v.detail}\n`)
    }
    process.stdout.write(report.violations.length === 0 ? 'check-prod-deps: PASS\n' : `check-prod-deps: FAIL (${report.violations.length} unreachable production import(s))\n`)
  }
  process.exitCode = report.violations.length === 0 ? 0 : 1
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2))
}
