/**
 * check-strict-scope — scoped strict typecheck + down-only diagnostic ratchet (Council #31 Wave 0).
 *
 * Runs an incremental TypeScript program over `tsconfig.strict.json` (`noUncheckedIndexedAccess` +
 * `exactOptionalPropertyTypes`, scoped to the protocol / kernel / proof-kernel / verify / boundary /
 * storage trees) and enforces two invariants:
 *
 *   1. Zero leak (fail-closed): no `worker/analyzers.ts` or `worker/analyzers/**` file may appear in
 *      `program.getSourceFiles()`. The worker analyzers are an isolated image payload; a host import
 *      edge into them drags their (unratcheted) diagnostics into the strict scope.
 *   2. Down-only ratchet: per-file diagnostic counts must not exceed `scripts/strict-scope-baseline.json`;
 *      a file with errors that is absent from the baseline fails. `--update-baseline` rewrites the
 *      baseline to the current counts but refuses (exit 1) while any file is above its baseline, so it
 *      can only lower counts (or bootstrap a missing baseline).
 *
 * The incremental build info lives at `.kovo/tsc-strict.tsbuildinfo` (from the config), so warm runs
 * only re-check changed files.
 *
 *   node scripts/check-strict-scope.ts [--json] [--update-baseline] [--root <repo>] [--config <p>] [--baseline <p>]
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, isAbsolute, join, relative, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ts from 'typescript'

const TAG = 'check-strict-scope'
const DEFAULT_CONFIG = 'tsconfig.strict.json'
const DEFAULT_BASELINE = 'scripts/strict-scope-baseline.json'
/** Diagnostics with no source file (options / global) are ratcheted under this key. */
export const GLOBAL_DIAGNOSTIC_KEY = '<global>'
const WORKER_ANALYZERS_RE = /^worker\/analyzers(?:\.ts$|\/)/

export interface StrictScopeBaseline {
  version: 1
  generator: string
  description: string
  files: Record<string, number>
}

export interface StrictScopeRegression {
  file: string
  baseline: number
  current: number
}

export interface StrictScopeEvaluation {
  ok: boolean
  leakedFiles: string[]
  regressions: StrictScopeRegression[]
  /** Baselined files whose count dropped (lower them with `--update-baseline`). */
  improved: StrictScopeRegression[]
  rootsDiags: number
  transitiveDiags: number
}

export interface StrictScopeReport extends StrictScopeEvaluation {
  files: number
  roots: number
  elapsedMs: number
  counts: Record<string, number>
  wroteBaseline?: string
}

/** True for any repo-relative path inside the isolated worker analyzer payload. */
export function isWorkerAnalyzersPath(repoRelative: string): boolean {
  return WORKER_ANALYZERS_RE.test(repoRelative.replaceAll('\\', '/'))
}

/** Pure ratchet evaluation (unit-tested without building a program). */
export function evaluateStrictScope(input: {
  sourceFiles: readonly string[]
  rootFiles: ReadonlySet<string>
  counts: Readonly<Record<string, number>>
  baseline: Readonly<Record<string, number>>
}): StrictScopeEvaluation {
  const leakedFiles = input.sourceFiles.filter(isWorkerAnalyzersPath).sort()
  const regressions: StrictScopeRegression[] = []
  const improved: StrictScopeRegression[] = []
  let rootsDiags = 0
  let transitiveDiags = 0
  for (const [file, current] of Object.entries(input.counts)) {
    if (input.rootFiles.has(file)) rootsDiags += current
    else transitiveDiags += current
    const baseline = input.baseline[file] ?? 0
    if (current > baseline) regressions.push({ file, baseline, current })
  }
  for (const [file, baseline] of Object.entries(input.baseline)) {
    const current = input.counts[file] ?? 0
    if (current < baseline) improved.push({ file, baseline, current })
  }
  regressions.sort((a, b) => a.file.localeCompare(b.file))
  improved.sort((a, b) => a.file.localeCompare(b.file))
  return {
    ok: leakedFiles.length === 0 && regressions.length === 0,
    leakedFiles,
    regressions,
    improved,
    rootsDiags,
    transitiveDiags,
  }
}

/** Serialize a baseline from current counts (zero-count files omitted, keys sorted). */
export function buildStrictScopeBaseline(
  counts: Readonly<Record<string, number>>,
): StrictScopeBaseline {
  const files: Record<string, number> = {}
  for (const file of Object.keys(counts).sort()) {
    const count = counts[file] ?? 0
    if (count > 0) files[file] = count
  }
  return {
    version: 1,
    generator: `node scripts/${TAG}.ts --update-baseline`,
    description:
      'Per-file diagnostic counts under tsconfig.strict.json. Down-only ratchet: counts may only fall.',
    files,
  }
}

function loadBaseline(path: string): Record<string, number> | undefined {
  if (!existsSync(path)) return undefined
  const parsed = JSON.parse(readFileSync(path, 'utf8')) as Partial<StrictScopeBaseline>
  if (parsed.version !== 1 || typeof parsed.files !== 'object' || parsed.files === null) {
    throw new Error(`${path}: expected { version: 1, files: { [path]: count } }`)
  }
  for (const [file, count] of Object.entries(parsed.files)) {
    if (!Number.isInteger(count) || count < 0) throw new Error(`${path}: invalid count for ${file}`)
  }
  return parsed.files
}

function formatDiagnostic(diagnostic: ts.Diagnostic): string {
  return ts.flattenDiagnosticMessageText(diagnostic.messageText, '\n')
}

function parseStrictConfig(configPath: string): ts.ParsedCommandLine {
  const configErrors: ts.Diagnostic[] = []
  const parsed = ts.getParsedCommandLineOfConfigFile(
    configPath,
    {},
    {
      ...ts.sys,
      onUnRecoverableConfigFileDiagnostic: diagnostic => configErrors.push(diagnostic),
    },
  )
  if (!parsed || configErrors.length > 0) {
    throw new Error(
      `cannot parse ${configPath}: ${configErrors.map(formatDiagnostic).join('; ') || 'unknown error'}`,
    )
  }
  if (parsed.errors.length > 0)
    throw new Error(`${configPath}: ${parsed.errors.map(formatDiagnostic).join('; ')}`)
  if (parsed.fileNames.length === 0)
    throw new Error(`${configPath}: include matched zero root files`)
  return parsed
}

export function runStrictScope(
  options: {
    rootDir?: string
    configPath?: string
    baselinePath?: string
    updateBaseline?: boolean
  } = {},
): StrictScopeReport {
  const started = Date.now()
  const rootDir = resolve(options.rootDir ?? join(fileURLToPath(import.meta.url), '../..'))
  const configPath = resolve(rootDir, options.configPath ?? DEFAULT_CONFIG)
  const baselinePath = resolve(rootDir, options.baselinePath ?? DEFAULT_BASELINE)
  const toRepo = (file: string) =>
    relative(rootDir, isAbsolute(file) ? file : resolve(rootDir, file)).replaceAll('\\', '/')

  const parsed = parseStrictConfig(configPath)
  const buildInfo = parsed.options.tsBuildInfoFile
  if (buildInfo) mkdirSync(dirname(resolve(rootDir, buildInfo)), { recursive: true })
  const host = ts.createIncrementalCompilerHost(parsed.options)
  const program = ts.createIncrementalProgram({
    rootNames: parsed.fileNames,
    options: parsed.options,
    projectReferences: parsed.projectReferences,
    configFileParsingDiagnostics: ts.getConfigFileParsingDiagnostics(parsed),
    host,
  })

  const sourceFiles = program
    .getSourceFiles()
    .map(sf => toRepo(sf.fileName))
    .filter(f => !f.includes('node_modules/'))
  const rootFiles = new Set(parsed.fileNames.map(toRepo))
  const counts: Record<string, number> = {}
  const diagnostics = [
    ...program.getConfigFileParsingDiagnostics(),
    ...program.getOptionsDiagnostics(),
    ...program.getGlobalDiagnostics(),
    ...program.getSyntacticDiagnostics(),
    ...program.getSemanticDiagnostics(),
  ]
  for (const diagnostic of diagnostics) {
    if (diagnostic.category !== ts.DiagnosticCategory.Error) continue
    const key = diagnostic.file ? toRepo(diagnostic.file.fileName) : GLOBAL_DIAGNOSTIC_KEY
    counts[key] = (counts[key] ?? 0) + 1
  }
  // Persist the incremental build info (noEmit: only `.tsbuildinfo` is written).
  program.emit()

  const existingBaseline = loadBaseline(baselinePath)
  const evaluation = evaluateStrictScope({
    sourceFiles,
    rootFiles,
    counts,
    baseline: existingBaseline ?? {},
  })
  const report: StrictScopeReport = {
    ...evaluation,
    files: sourceFiles.length,
    roots: rootFiles.size,
    elapsedMs: Date.now() - started,
    counts,
  }
  if (options.updateBaseline && evaluation.leakedFiles.length === 0) {
    const bootstrap = existingBaseline === undefined
    if (bootstrap || evaluation.regressions.length === 0) {
      writeFileSync(baselinePath, `${JSON.stringify(buildStrictScopeBaseline(counts), null, 2)}\n`)
      report.wroteBaseline = toRepo(baselinePath)
      report.regressions = []
      report.ok = true
    }
  }
  return report
}

function parseArgs(argv: readonly string[]): {
  json: boolean
  updateBaseline: boolean
  help: boolean
  rootDir?: string
  configPath?: string
  baselinePath?: string
} {
  const out: ReturnType<typeof parseArgs> = { json: false, updateBaseline: false, help: false }
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]
    const value = () => {
      const next = argv[i + 1]
      if (next === undefined || next.startsWith('--')) throw new Error(`${arg} requires a value`)
      i += 1
      return next
    }
    if (arg === '--json') out.json = true
    else if (arg === '--update-baseline') out.updateBaseline = true
    else if (arg === '--help' || arg === '-h') out.help = true
    else if (arg === '--root') out.rootDir = value()
    else if (arg === '--config') out.configPath = value()
    else if (arg === '--baseline') out.baselinePath = value()
    else throw new Error(`unknown argument: ${arg}`)
  }
  return out
}

function printReport(r: StrictScopeReport): void {
  for (const file of r.leakedFiles)
    console.log(`FAIL [leak] ${file}: worker/analyzers/** must not enter the strict scope`)
  for (const reg of r.regressions) {
    console.log(
      `FAIL [ratchet] ${reg.file}: ${reg.current} strict diagnostic(s) > baseline ${reg.baseline}`,
    )
  }
  if (r.improved.length > 0 && !r.wroteBaseline) {
    console.log(
      `NOTE: ${r.improved.length} file(s) below baseline — lower via: node scripts/${TAG}.ts --update-baseline`,
    )
  }
  if (r.wroteBaseline) console.log(`wrote ${r.wroteBaseline}`)
  const status = r.ok ? 'PASS' : 'FAIL'
  console.log(
    `strict-scope: ${status} (files=${r.files}, roots=${r.roots}, rootsDiags=${r.rootsDiags}, ` +
      `transitiveDiags=${r.transitiveDiags}, leaked=${r.leakedFiles.length}, regressions=${r.regressions.length}, ` +
      `elapsed=${r.elapsedMs}ms)`,
  )
}

export function main(): void {
  let opts: ReturnType<typeof parseArgs>
  try {
    opts = parseArgs(process.argv.slice(2))
  } catch (err) {
    console.error(`${TAG}: ${(err as Error).message}`)
    process.exit(2)
  }
  if (opts.help) {
    console.log(
      `Usage: node scripts/${TAG}.ts [--json] [--update-baseline] [--root <dir>] [--config <p>] [--baseline <p>]`,
    )
    return
  }
  try {
    const report = runStrictScope(opts)
    if (opts.json) console.log(JSON.stringify(report, null, 2))
    else printReport(report)
    process.exit(report.ok ? 0 : 1)
  } catch (err) {
    console.error(`FAIL [config] ${TAG}: ${(err as Error).message}`)
    process.exit(1)
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) main()
