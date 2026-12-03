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
 *   1. the runtime image entry points `scripts/serve.ts` (container CMD) and `scripts/cli.ts`, plus
 *      every non-test source file under `src/server/**` (tests, `test-*` / `*.test.*` / `__tests__`
 *      excluded) — catches the bug class 100% of the time even without a build;
 *   2. the transitive static local (value) import closure of all of the above (e.g. `src/domain.ts`,
 *      `worker/analyzers.ts`);
 *   3. every `.js` / `.mjs` / `.cjs` file under `build/server/**` whenever that directory exists —
 *      catches bundler externals (skip with `--no-build`).
 *
 * Checked edges: static value `import ... from 'pkg'`, side-effect `import 'pkg'`,
 * `export ... from 'pkg'`, `export * from 'pkg'`, and `import x = require('pkg')`. Statement-level
 * `import type` / `export type`, `node:*` + Node `builtinModules`, relative / tsconfig-alias / absolute
 * paths, and `#subpath` imports are ignored. NOTE: an `import { type A } from 'm'` / `export { type A }
 * from 'm'` whose bindings are ALL inline type-only is NOT erased by Node's type stripping — it still
 * evaluates `m` (verbatimModuleSyntax semantics: `import {} from 'm'`), so it counts as a runtime edge. Dynamic `import()` / `require()` with literal specifiers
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
 * Dockerfile COPY coverage (class-level fix for the `ERR_MODULE_NOT_FOUND: /app/worker/analyzers.ts`
 * crash caught by the production-image smoke): the runtime stage of `Dockerfile` does not copy the
 * whole repo, only selected paths (`COPY --from=builder /app/<src> <dest>`). The guard parses the
 * Dockerfile (stages, WORKDIR, COPY/ADD incl. `--from=<stage>` chains) plus `.dockerignore`, models
 * where each repo file lands in every stage, and fails closed when any repo-local file in the runtime
 * closure above (excluding generated `build/**`) is not present at `<runtime WORKDIR>/<repo path>` in
 * the `runtime` stage (or the final stage when none is named `runtime`). Literal local dynamic
 * `import()` / `require()` targets are checked too: a missing repo file is a packaging bug, never an
 * optional dependency. Unmodelled sources (globs, `${VAR}`, `--exclude`, heredocs) cover nothing.
 * Skipped (with a note) only when the root has no `Dockerfile` or `--no-dockerfile` is passed.
 *
 * Usage: node scripts/check-prod-deps.ts [--root <dir>] [--no-build] [--no-dockerfile] [--json] [--verbose]
 * Exit:  0 clean, 1 violations, 2 misconfiguration (missing package.json / package-lock.json).
 */
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { join, posix, resolve } from 'node:path'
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

const RETAINABLE_TYPE_ONLY_SYNTAXES: ReadonlySet<ImportEdge['syntax']> = new Set(['import', 'export-from'])
/**
 * Cheap conservative gate for the extra AST pass (never used to classify edges): an inline type-only
 * specifier `type A` / `type A as B` is always followed by `,` or `}`. Statement-level `import type {`
 * never matches, so most files skip the re-parse; a spurious match only costs one extra parse.
 */
const INLINE_TYPE_SPECIFIER_HINT_RE = /\btype\s+[A-Za-z_$][\w$]*\s*(?:as\s+[A-Za-z_$][\w$]*\s*)?[,}]/

/**
 * Node's type stripping erases statement-level `import type` / `export type`, but keeps
 * `import { type A } from 'm'` / `export { type A } from 'm'` as an (empty-binding) module load.
 * Returns `line:specifier` keys of declarations that are type-only per `extractImports` yet still
 * evaluate their module at runtime.
 */
function nodeRetainedTypeOnlyKeys(sourceText: string, filePath: string): Set<string> {
  const sf = ts.createSourceFile(filePath, sourceText, ts.ScriptTarget.Latest, false, filePath.endsWith('.tsx') ? ts.ScriptKind.TSX : ts.ScriptKind.TS)
  const keys = new Set<string>()
  for (const stmt of sf.statements) {
    let specifier: ts.Expression | undefined
    if (ts.isImportDeclaration(stmt) && stmt.importClause && !stmt.importClause.isTypeOnly) specifier = stmt.moduleSpecifier
    else if (ts.isExportDeclaration(stmt) && !stmt.isTypeOnly) specifier = stmt.moduleSpecifier
    if (!specifier || !ts.isStringLiteral(specifier)) continue
    keys.add(`${sf.getLineAndCharacterOfPosition(stmt.getStart(sf)).line + 1}:${specifier.text}`)
  }
  return keys
}

/**
 * Module edges as Node evaluates them: `extractImports` edges, with inline-only `{ type A }`
 * import/export-from clauses promoted back to `value` (they still load the module). The extra AST
 * pass only runs for files that actually contain a type-only import/export-from edge.
 */
export function extractRuntimeImports(sourceText: string, filePath: string): ImportEdge[] {
  const edges = extractImports(sourceText, filePath)
  if (!edges.some(e => e.kind !== 'value' && RETAINABLE_TYPE_ONLY_SYNTAXES.has(e.syntax))) return edges
  if (!INLINE_TYPE_SPECIFIER_HINT_RE.test(sourceText)) return edges
  const retained = nodeRetainedTypeOnlyKeys(sourceText, filePath)
  return edges.map(e =>
    e.kind !== 'value' && RETAINABLE_TYPE_ONLY_SYNTAXES.has(e.syntax) && retained.has(`${e.line}:${e.specifier}`) ? { ...e, kind: 'value' } : e,
  )
}

function edgesOf(source: SourceInput): readonly ImportEdge[] {
  if (source.edges) return source.edges
  return BUILD_RE.test(source.rel) ? extractBundleStaticImports(source.text, source.rel) : extractRuntimeImports(source.text, source.rel)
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

/** Runtime image entry points: the container CMD (`scripts/serve.ts`) and the operator CLI. */
export const RUNTIME_ENTRIES: readonly string[] = ['scripts/serve.ts', 'scripts/cli.ts']

/** A resolved repo-local module edge (`from:line` loads `target`). */
export interface LocalImport {
  readonly target: string
  readonly from: string
  readonly line: number
  readonly specifier: string
  readonly syntax: ImportEdge['syntax']
}

function isStaticRuntimeEdge(edge: ImportEdge): boolean {
  return !edge.isNodeBuiltin && edge.kind === 'value' && STATIC_SYNTAXES.has(edge.syntax)
}

/**
 * Transitive static local (value) import closure of `roots`, each file parsed exactly once (edges are
 * carried on the returned sources so `checkProdDeps` never re-parses them). `localImports` lists every
 * resolved repo-local edge out of the closure — static ones (which define the closure) and literal
 * dynamic `import()` / `require()` targets (which must exist in the runtime image too).
 */
export function runtimeClosure(
  config: ResolverConfig,
  roots: readonly string[],
): { readonly sources: SourceInput[]; readonly localImports: LocalImport[] } {
  const seen = new Map<string, SourceInput>()
  const localImports: LocalImport[] = []
  const queue = [...roots].reverse()
  while (queue.length > 0) {
    const rel = queue.pop()!
    if (seen.has(rel)) continue
    const source = readSource(config.rootDir, rel)
    const edges = BUILD_RE.test(rel) ? extractBundleStaticImports(source.text, rel) : extractRuntimeImports(source.text, rel)
    seen.set(rel, { ...source, edges })
    for (const edge of edges) {
      if (edge.isNodeBuiltin || edge.kind !== 'value') continue
      const { resolved, isLocal } = resolveSpecifier(edge.specifier, rel, config)
      if (!isLocal || !resolved) continue
      localImports.push({ target: resolved, from: rel, line: edge.line, specifier: edge.specifier, syntax: edge.syntax })
      if (isStaticRuntimeEdge(edge) && (SOURCE_RE.test(resolved) || BUILD_RE.test(resolved))) queue.push(resolved)
    }
  }
  return { sources: [...seen.values()].sort((a, b) => a.rel.localeCompare(b.rel)), localImports }
}

/** `scripts/serve.ts` (or `entry`) + its transitive static local (value) import closure. */
export function serveEntryClosure(config: ResolverConfig, entry = 'scripts/serve.ts'): SourceInput[] {
  return runtimeClosure(config, [entry]).sources
}

/** Resolve and load the on-disk scan set for a repo root. */
export function collectScanSources(
  rootDir: string,
  options: { readonly includeBuild?: boolean } = {},
): { readonly sources: SourceInput[]; readonly buildScanned: boolean; readonly localImports: LocalImport[] } {
  const root = resolve(rootDir)
  const config = loadResolverConfig(root)
  const serverRoots = walkFiles(root, 'src/server', r => SOURCE_RE.test(r) && !r.endsWith('.d.ts') && !TEST_PATH_RE.test(r.slice('src/server/'.length)))
  const entries = RUNTIME_ENTRIES.filter(rel => rel === 'scripts/serve.ts' || existsSync(join(root, rel)))
  const closure = runtimeClosure(config, [...entries, ...serverRoots])
  const sources = new Map<string, SourceInput>(closure.sources.map(s => [s.rel, s]))
  const buildDir = join(root, 'build', 'server')
  const buildScanned = options.includeBuild !== false && existsSync(buildDir) && statSync(buildDir).isDirectory()
  if (buildScanned) {
    for (const rel of walkFiles(root, 'build/server', r => BUILD_RE.test(r))) {
      if (!sources.has(rel)) sources.set(rel, readSource(root, rel))
    }
  } else {
    for (const rel of sources.keys()) if (rel.startsWith('build/')) sources.delete(rel)
  }
  return { sources: [...sources.values()].sort((a, b) => a.rel.localeCompare(b.rel)), buildScanned, localImports: closure.localImports }
}

// ---------------------------------------------------------------------------------------------
// Dockerfile runtime-stage COPY coverage
// ---------------------------------------------------------------------------------------------

/** Where a repo path lives inside an image stage (`dir`: `repoPath/**` lives under `imagePath/**`). */
export interface ImageMapping {
  /** Repo-relative POSIX path; `''` is the build-context root. */
  readonly repoPath: string
  /** Absolute POSIX path inside the stage filesystem. */
  readonly imagePath: string
  readonly dir: boolean
  /** Dockerfile line of the COPY/ADD that produced this mapping (for reporting). */
  readonly line: number
}

export interface DockerStage {
  readonly name: string | null
  readonly index: number
  readonly line: number
  readonly base: string
  /** Final WORKDIR of the stage. */
  readonly workdir: string
  readonly mappings: readonly ImageMapping[]
  /** COPY/ADD sources the model could not represent (they cover nothing — fail closed). */
  readonly unmodelled: readonly { readonly line: number; readonly source: string; readonly reason: string }[]
}

interface DockerInstruction {
  readonly keyword: string
  readonly args: string
  readonly line: number
}

function dockerInstructions(text: string): DockerInstruction[] {
  const lines = text.split(/\r?\n/)
  let escape = '\\'
  for (const raw of lines) {
    const directive = /^#\s*([a-z]+)\s*=\s*(\S+)\s*$/i.exec(raw.trim())
    if (!directive) break
    if (directive[1].toLowerCase() === 'escape' && (directive[2] === '`' || directive[2] === '\\')) escape = directive[2]
  }
  const out: DockerInstruction[] = []
  let buf = ''
  let startLine = 0
  for (let i = 0; i < lines.length; i += 1) {
    const trimmed = lines[i].trim()
    if (buf === '' && (trimmed === '' || trimmed.startsWith('#'))) continue
    if (buf !== '' && trimmed.startsWith('#')) continue // comment lines inside a continuation
    if (buf === '') startLine = i + 1
    const body = lines[i].replace(/\s+$/, '')
    if (body.endsWith(escape)) {
      buf += `${body.slice(0, -1)} `
      continue
    }
    buf += body
    const m = /^\s*([A-Za-z]+)\s*(.*)$/s.exec(buf)
    if (m) out.push({ keyword: m[1].toUpperCase(), args: m[2].trim(), line: startLine })
    buf = ''
  }
  return out
}

function unquote(token: string): string {
  return token.length >= 2 && (token[0] === '"' || token[0] === "'") && token.at(-1) === token[0] ? token.slice(1, -1) : token
}

function parseCopyArgs(args: string): { readonly flags: Map<string, string>; readonly sources: string[]; readonly dest: string } | null {
  const tokens = args.split(/\s+/).filter(Boolean)
  const flags = new Map<string, string>()
  while (tokens.length > 0 && tokens[0].startsWith('--')) {
    const flag = tokens.shift()!
    const eq = flag.indexOf('=')
    flags.set(eq === -1 ? flag.slice(2) : flag.slice(2, eq), eq === -1 ? 'true' : unquote(flag.slice(eq + 1)))
  }
  let paths: string[]
  const rest = tokens.join(' ')
  if (rest.startsWith('[')) {
    try {
      const parsed = JSON.parse(rest) as unknown
      if (!Array.isArray(parsed) || !parsed.every(p => typeof p === 'string')) return null
      paths = parsed as string[]
    } catch {
      return null
    }
  } else {
    paths = tokens.map(unquote)
  }
  if (paths.length < 2) return null
  return { flags, sources: paths.slice(0, -1), dest: paths.at(-1)! }
}

const UNMODELLED_SOURCE_RE = /[*?[\]$]|^<</

function under(path: string, dir: string): boolean {
  return dir === '/' ? path.startsWith('/') : path === dir || path.startsWith(`${dir}/`)
}

function relUnder(path: string, dir: string): string {
  return dir === '/' ? path.slice(1) : path.slice(dir.length + 1)
}

/**
 * Parse a Dockerfile into stages, modelling where build-context (repo) paths land in each stage.
 * `isDirectory(repoRel)` reports whether a repo path is a directory (decides COPY dir-vs-file semantics).
 */
export function parseDockerfileStages(text: string, isDirectory: (repoRel: string) => boolean): DockerStage[] {
  const stages: Array<{ name: string | null; index: number; line: number; base: string; workdir: string; mappings: ImageMapping[]; unmodelled: DockerStage['unmodelled'][number][] }> = []
  const findStage = (ref: string): (typeof stages)[number] | undefined =>
    /^\d+$/.test(ref) ? stages[Number(ref)] : stages.find(st => st.name !== null && st.name === ref.toLowerCase())
  for (const ins of dockerInstructions(text)) {
    if (ins.keyword === 'FROM') {
      const tokens = ins.args.split(/\s+/).filter(t => t && !t.startsWith('--'))
      const base = tokens[0] ?? ''
      const asIdx = tokens.findIndex(t => t.toLowerCase() === 'as')
      const name = asIdx !== -1 && tokens[asIdx + 1] ? tokens[asIdx + 1].toLowerCase() : null
      const parent = findStage(base)
      stages.push({
        name,
        index: stages.length,
        line: ins.line,
        base,
        workdir: parent?.workdir ?? '/',
        mappings: parent ? [...parent.mappings] : [],
        unmodelled: parent ? [...parent.unmodelled] : [],
      })
      continue
    }
    const stage = stages.at(-1)
    if (!stage) continue
    if (ins.keyword === 'WORKDIR') {
      stage.workdir = posix.resolve(stage.workdir, unquote(ins.args))
      continue
    }
    if (ins.keyword !== 'COPY' && ins.keyword !== 'ADD') continue
    const parsed = parseCopyArgs(ins.args)
    if (!parsed) {
      stage.unmodelled.push({ line: ins.line, source: ins.args.slice(0, 80), reason: 'unparseable COPY/ADD arguments' })
      continue
    }
    const destAbs = posix.resolve(stage.workdir, parsed.dest)
    const destIsDirHint = parsed.sources.length > 1 || parsed.dest.endsWith('/') || parsed.dest === '.' || parsed.dest.endsWith('/.') || destAbs === stage.workdir
    const fileDest = (srcPath: string): string => (destIsDirHint ? posix.join(destAbs, posix.basename(srcPath)) : destAbs)
    if (parsed.flags.has('exclude') || parsed.flags.has('parents')) {
      for (const src of parsed.sources) stage.unmodelled.push({ line: ins.line, source: src, reason: '--exclude/--parents COPY flags are not modelled' })
      continue
    }
    const from = parsed.flags.get('from')
    for (const src of parsed.sources) {
      if (UNMODELLED_SOURCE_RE.test(src) || (ins.keyword === 'ADD' && /^[a-z]+:\/\/|^git@/i.test(src))) {
        stage.unmodelled.push({ line: ins.line, source: src, reason: 'glob / variable / heredoc / remote source is not modelled' })
        continue
      }
      if (from === undefined) {
        const repoPath = posix.normalize(src).replace(/^(?:\.?\/)+/, '').replace(/\/+$/, '')
        const repo = repoPath === '.' ? '' : repoPath
        if (repo.startsWith('..')) {
          stage.unmodelled.push({ line: ins.line, source: src, reason: 'source escapes the build context' })
          continue
        }
        if (repo === '' || isDirectory(repo)) stage.mappings.push({ repoPath: repo, imagePath: destAbs, dir: true, line: ins.line })
        else stage.mappings.push({ repoPath: repo, imagePath: fileDest(repo), dir: false, line: ins.line })
        continue
      }
      const source = findStage(from)
      if (!source) continue // external image (e.g. docker:27-cli): carries no repo files
      const srcAbs = posix.resolve('/', src)
      for (const m of source.mappings) {
        if (m.dir && under(srcAbs, m.imagePath)) {
          const sub = srcAbs === m.imagePath ? '' : relUnder(srcAbs, m.imagePath)
          const repo = [m.repoPath, sub].filter(Boolean).join('/')
          if (sub === '' || isDirectory(repo)) stage.mappings.push({ repoPath: repo, imagePath: destAbs, dir: true, line: ins.line })
          else stage.mappings.push({ repoPath: repo, imagePath: fileDest(srcAbs), dir: false, line: ins.line })
        } else if (m.imagePath !== srcAbs && under(m.imagePath, srcAbs)) {
          stage.mappings.push({ repoPath: m.repoPath, imagePath: posix.join(destAbs, relUnder(m.imagePath, srcAbs)), dir: m.dir, line: ins.line })
        } else if (!m.dir && m.imagePath === srcAbs) {
          stage.mappings.push({ repoPath: m.repoPath, imagePath: fileDest(srcAbs), dir: false, line: ins.line })
        }
      }
    }
  }
  return stages
}

/** Image paths at which repo file `repoRel` exists in `stage`. */
export function imagePathsOf(stage: Pick<DockerStage, 'mappings'>, repoRel: string): string[] {
  const out: string[] = []
  for (const m of stage.mappings) {
    if (!m.dir) {
      if (m.repoPath === repoRel) out.push(m.imagePath)
    } else if (m.repoPath === '') {
      out.push(posix.join(m.imagePath, repoRel))
    } else if (repoRel.startsWith(`${m.repoPath}/`)) {
      out.push(posix.join(m.imagePath, repoRel.slice(m.repoPath.length + 1)))
    }
  }
  return out
}

function dockerGlobToRegExp(pattern: string): RegExp {
  let re = ''
  for (let i = 0; i < pattern.length; i += 1) {
    const c = pattern[i]
    if (c === '*') {
      if (pattern[i + 1] === '*') {
        i += 1
        if (pattern[i + 1] === '/') {
          i += 1
          re += '(?:.*/)?'
        } else {
          re += '.*'
        }
      } else {
        re += '[^/]*'
      }
    } else if (c === '?') {
      re += '[^/]'
    } else if (c === '[') {
      const close = pattern.indexOf(']', i + 1)
      if (close === -1) re += '\\['
      else {
        re += `[${pattern.slice(i + 1, close).replace(/^!/, '^').replace(/\\/g, '\\\\')}]`
        i = close
      }
    } else if (c === '\\' && i + 1 < pattern.length) {
      i += 1
      re += pattern[i].replace(/[.*+?^${}()|[\]\\/]/g, '\\$&')
    } else {
      re += c.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&')
    }
  }
  return new RegExp(`^${re}$`)
}

/**
 * `.dockerignore` matcher with Docker (moby patternmatcher) semantics: patterns are anchored at the
 * context root, `*`/`?`/`[...]` never cross `/`, `**` spans directories, a pattern excluding a
 * directory excludes everything beneath it, `!` re-includes, and the last matching rule wins.
 * Returns the excluding pattern, or null when the path is sent to the builder.
 */
export function dockerignoreMatcher(text: string): (repoRel: string) => string | null {
  const rules: Array<{ readonly pattern: string; readonly negate: boolean; readonly re: RegExp }> = []
  for (const raw of text.split(/\r?\n/)) {
    let line = raw.trim()
    if (line === '' || line.startsWith('#')) continue
    const negate = line.startsWith('!')
    if (negate) line = line.slice(1).trim()
    const cleaned = posix.normalize(line).replace(/^\/+/, '').replace(/\/+$/, '')
    if (cleaned === '' || cleaned === '.') continue
    rules.push({ pattern: raw.trim(), negate, re: dockerGlobToRegExp(cleaned) })
  }
  return (repoRel: string): string | null => {
    const parts = repoRel.split('/')
    const prefixes = parts.map((_, i) => parts.slice(0, i + 1).join('/'))
    let excludedBy: string | null = null
    for (const rule of rules) {
      if (prefixes.some(p => rule.re.test(p))) excludedBy = rule.negate ? null : rule.pattern
    }
    return excludedBy
  }
}

export interface DockerCopyViolation {
  /** Repo-relative file the runtime needs. */
  readonly file: string
  /** First importer (`null` for an entry point / root). */
  readonly importedBy: string | null
  readonly line: number | null
  readonly expectedPath: string
  readonly reason: 'not-copied' | 'dockerignored'
  readonly detail: string
}

export interface DockerCopyReport {
  readonly stage: string
  readonly appRoot: string
  readonly checkedFiles: number
  readonly violations: readonly DockerCopyViolation[]
  readonly unmodelled: DockerStage['unmodelled']
}

/** Generated outputs (built inside the builder stage, never repo files) are out of scope. */
const GENERATED_PREFIXES: readonly string[] = ['build/']

/**
 * Pure core: every repo-local runtime file (`roots` + `localImports` targets) must exist at
 * `<runtime WORKDIR>/<repo path>` in the runtime stage of the Dockerfile (fail closed).
 */
export function checkDockerfileCopies(input: {
  readonly dockerfile: string
  readonly dockerignore?: string
  readonly roots: readonly string[]
  readonly localImports: readonly LocalImport[]
  readonly isDirectory: (repoRel: string) => boolean
  readonly targetStage?: string
}): DockerCopyReport {
  const stages = parseDockerfileStages(input.dockerfile, input.isDirectory)
  const target = (input.targetStage ?? 'runtime').toLowerCase()
  const stage = stages.find(st => st.name === target) ?? stages.at(-1)
  const ignored = dockerignoreMatcher(input.dockerignore ?? '')
  const required = new Map<string, { importedBy: string | null; line: number | null }>()
  const dynamicRank = (imp: LocalImport): number => (STATIC_SYNTAXES.has(imp.syntax) ? 0 : 1)
  const sortedImports = [...input.localImports].sort((a, b) => dynamicRank(a) - dynamicRank(b) || a.from.localeCompare(b.from) || a.line - b.line)
  for (const imp of sortedImports) {
    if (!required.has(imp.target)) required.set(imp.target, { importedBy: imp.from, line: imp.line })
  }
  for (const root of input.roots) if (!required.has(root)) required.set(root, { importedBy: null, line: null })
  for (const rel of [...required.keys()]) if (GENERATED_PREFIXES.some(p => rel.startsWith(p))) required.delete(rel)
  if (!stage) {
    return {
      stage: '(none)',
      appRoot: '(none)',
      checkedFiles: required.size,
      violations: [{ file: 'Dockerfile', importedBy: null, line: null, expectedPath: '(none)', reason: 'not-copied', detail: 'Dockerfile has no FROM stage; cannot verify the runtime image contents' }],
      unmodelled: [],
    }
  }
  const appRoot = stage.workdir
  const violations: DockerCopyViolation[] = []
  for (const [file, origin] of [...required.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    const expectedPath = posix.join(appRoot, file)
    const via = origin.importedBy ? ` (imported by ${origin.importedBy}:${origin.line})` : ' (runtime entry point)'
    const excludedBy = ignored(file)
    if (excludedBy) {
      violations.push({ file, ...origin, expectedPath, reason: 'dockerignored', detail: `${file}${via} is excluded from the build context by .dockerignore pattern "${excludedBy}"; un-ignore it or stop importing it from runtime code` })
      continue
    }
    if (imagePathsOf(stage, file).includes(expectedPath)) continue
    violations.push({
      file,
      ...origin,
      expectedPath,
      reason: 'not-copied',
      detail: `${file}${via} is not copied into the "${stage.name ?? `#${stage.index}`}" stage at ${expectedPath}; add \`COPY --from=builder ${posix.join('/app', file)} ./${file}\` (or copy its directory)`,
    })
  }
  return { stage: stage.name ?? `#${stage.index}`, appRoot, checkedFiles: required.size, violations, unmodelled: stage.unmodelled }
}

/** On-disk wrapper: reads `Dockerfile` + `.dockerignore` from `rootDir`; null when no Dockerfile. */
export function checkRepoDockerfileCopies(
  rootDir: string,
  scan: { readonly sources: readonly SourceInput[]; readonly localImports: readonly LocalImport[] },
): DockerCopyReport | null {
  const root = resolve(rootDir)
  const dockerfilePath = join(root, 'Dockerfile')
  if (!existsSync(dockerfilePath)) return null
  const ignorePath = join(root, '.dockerignore')
  return checkDockerfileCopies({
    dockerfile: readFileSync(dockerfilePath, 'utf8'),
    dockerignore: existsSync(ignorePath) ? readFileSync(ignorePath, 'utf8') : '',
    roots: scan.sources.map(s => s.rel).filter(rel => !GENERATED_PREFIXES.some(p => rel.startsWith(p))),
    localImports: scan.localImports,
    isDirectory: rel => {
      try {
        return statSync(join(root, rel)).isDirectory()
      } catch {
        return false
      }
    },
  })
}

function readJson<T>(path: string): T {
  if (!existsSync(path)) {
    process.stderr.write(`check-prod-deps: FAIL (misconfiguration) — missing ${path}\n`)
    process.exit(2)
  }
  return JSON.parse(readFileSync(path, 'utf8')) as T
}

export function main(argv: readonly string[]): void {
  let root = process.cwd()
  let includeBuild = true
  let json = false
  let verbose = false
  let includeDockerfile = true
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]
    if (arg === '--root') root = resolve(argv[++i] ?? '.')
    else if (arg === '--no-build') includeBuild = false
    else if (arg === '--no-dockerfile') includeDockerfile = false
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
  const scan = collectScanSources(root, { includeBuild })
  const { sources, buildScanned } = scan
  const report = checkProdDeps({ sources, packageJson, lock })
  const dockerfile = includeDockerfile ? checkRepoDockerfileCopies(root, scan) : null
  const failures = report.violations.length + (dockerfile?.violations.length ?? 0)
  const ms = Math.round(performance.now() - t0)

  if (json) {
    process.stdout.write(`${JSON.stringify({ ...report, buildScanned, dockerfile, ms }, null, 2)}\n`)
  } else {
    const scope = buildScanned
      ? 'serve.ts + cli.ts + src/server/** closure + build/server/**'
      : 'serve.ts + cli.ts + src/server/** closure (build/server absent or --no-build)'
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
    if (dockerfile) {
      process.stdout.write(`  dockerfile: ${dockerfile.checkedFiles} repo-local runtime files checked against stage "${dockerfile.stage}" (WORKDIR ${dockerfile.appRoot})\n`)
      if (verbose) {
        for (const u of dockerfile.unmodelled) process.stdout.write(`  info: Dockerfile:${u.line} unmodelled source '${u.source}' (${u.reason}) covers nothing\n`)
      }
      for (const v of dockerfile.violations) process.stdout.write(`  FAIL Dockerfile [${v.reason}] ${v.detail}\n`)
    } else {
      process.stdout.write(`  dockerfile: skipped (${includeDockerfile ? 'no Dockerfile at root' : '--no-dockerfile'})\n`)
    }
    const parts = [
      report.violations.length > 0 ? `${report.violations.length} unreachable production import(s)` : '',
      dockerfile && dockerfile.violations.length > 0 ? `${dockerfile.violations.length} runtime file(s) missing from the Dockerfile runtime stage` : '',
    ].filter(Boolean)
    process.stdout.write(failures === 0 ? 'check-prod-deps: PASS\n' : `check-prod-deps: FAIL (${parts.join('; ')})\n`)
  }
  process.exitCode = failures === 0 ? 0 : 1
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2))
}
