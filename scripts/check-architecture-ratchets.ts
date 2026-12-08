#!/usr/bin/env node
/**
 * Unified architecture anti-entropy ratchets (Council 15 C15-1E; hermetic, read-only, <1.5s).
 *
 * One pass over every non-test `src/server/**` source file feeds five monotone DOWNWARD-only ratchets, each a
 * per-key count compared against `scripts/architecture-ratchets-baseline.json` (a key missing from the baseline
 * has allowance 0), plus informational file-size telemetry that never fails (`FILE-SIZE-CAP: b`):
 *
 *   G2 compositionRoot — per file outside `src/server/app/`: `new <RootService>(` constructions of run-scoped
 *                        composition-root services (`ROOT_SERVICES`), `registerRunDisposer(` calls, and
 *                        `canaryRunId ?? ''` empty-id fallbacks. Wiring belongs in the composition root.
 *   G3 optionalDeps    — per tracked DI-bag interface (`TRACKED_DEP_INTERFACES`, parser-only AST): optional `?`
 *                        members. A tracked interface that disappears fails closed (rename it here too).
 *   G4 toolNameSets    — per file outside `src/server/engine/tools/`: declarations of `VERDICT_TOOLS` /
 *                        `GATED_VERDICT_TOOLS` / `HUNTER_LIVE_VERDICT_TOOLS` or any `*TOOLS` / `*TOOL_NAMES`
 *                        constant initialised with `new Set(` or a string-literal array (one tool registry).
 *   G5 envReads        — per file (minus `src/server/{app,core}/config/**`): `process.env` tokens.
 *      envDefaults     — the subset `= process.env` capturing the whole env (default params / aliases).
 *
 *   Telemetry (report `telemetry`, informational only — never a violation, never in the baseline):
 *      packedLines     — per file: physical lines >= `PACKED_LINE_CHARS` chars.
 *      effectiveLines  — per file: `max(lines, ceil(bytes / EFFECTIVE_BYTES_PER_LINE))`, recorded only above
 *                        `EFFECTIVE_LINE_CAP` (a reporting threshold, not a cap).
 *
 * Text metrics skip whole-line comments (`//`, `/*`, ` *`); telemetry counts raw physical lines. Counts below baseline
 * are reported as lowerable (PASS); `--update-baseline` rewrites the baseline to the current counts and refuses
 * (exit 1) while any count exceeds its allowance. A missing baseline is only bootstrapped by `--update-baseline`.
 *
 *   node scripts/check-architecture-ratchets.ts [--json] [--root <repo>] [--baseline <file>] [--update-baseline]
 */
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ts from 'typescript'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const TAG = 'check-architecture-ratchets'

export const BASELINE_REL = 'scripts/architecture-ratchets-baseline.json'
export const SCAN_ROOT = 'src/server'
export const COMPOSITION_ROOT_PREFIX = 'src/server/app/'
export const TOOL_REGISTRY_PREFIX = 'src/server/engine/tools/'
export const ENV_CONFIG_PREFIXES: readonly string[] = Object.freeze(['src/server/app/config/', 'src/server/core/config/'])
export const PACKED_LINE_CHARS = 300
export const EFFECTIVE_BYTES_PER_LINE = 100
/** Informational reporting threshold (mirrors `scripts/layer-map.json#fileCaps.default`); never fails CI. */
export const EFFECTIVE_LINE_CAP = 2000
export const ROOT_SERVICES: readonly string[] = Object.freeze([
  'RequestBroker', 'CanaryBroker', 'OobRelay', 'HostTimeoutBreaker', 'CredentialProvenanceStore', 'PersonaObjectLedger',
  'WireTemplateCatalog', 'Option7C12Runtime', 'AssetFrontier', 'EvidenceBus', 'ProxyGrid',
])
export const TRACKED_DEP_INTERFACES: readonly string[] = Object.freeze(['Option7EngineDeps', 'V9Option7ExecutionSeam', 'RunGraph'])

export const METRICS = ['compositionRoot', 'optionalDeps', 'toolNameSets', 'envReads', 'envDefaults'] as const
export type Metric = (typeof METRICS)[number]
export type RatchetCounts = Record<Metric, Record<string, number>>
/** Informational file-size telemetry metrics: computed and reported, never compared against a baseline. */
export const TELEMETRY_METRICS = ['packedLines', 'effectiveLines'] as const
export type TelemetryMetric = (typeof TELEMETRY_METRICS)[number]
export type FileSizeTelemetry = Record<TelemetryMetric, Record<string, number>>
const GUARD_OF: Readonly<Record<Metric, string>> = {
  compositionRoot: 'G2', optionalDeps: 'G3', toolNameSets: 'G4', envReads: 'G5', envDefaults: 'G5',
}
const HINT_OF: Readonly<Record<Metric, string>> = {
  compositionRoot: 'construct run-scoped services / register disposers in the composition root (src/server/app/)',
  optionalDeps: 'make the dependency required or move it behind a typed port; do not add optional DI-bag fields',
  toolNameSets: 'import the single tool registry instead of re-declaring a tool-name set',
  envReads: 'read configuration through src/server/{app,core}/config and pass it in',
  envDefaults: 'inject the env/config explicitly instead of defaulting to process.env',
}

const SOURCE_FILE_RE = /\.(?:ts|tsx|mts|cts)$/
const SKIP_FILE_RE = /\.(?:test|spec)\.[cm]?[jt]sx?$|\.d\.[cm]?ts$/
const COMMENT_LINE_RE = /^\s*(?:\/\/|\/\*|\*)/
const ROOT_NEW_RE = new RegExp(`\\bnew\\s+(?:${ROOT_SERVICES.join('|')})\\s*\\(`, 'g')
const RUN_DISPOSER_RE = /(?<!\bfunction\s+)\bregisterRunDisposer\s*\(/g
const CANARY_FALLBACK_RE = /\bcanaryRunId\s*\?\?\s*''/g
const VERDICT_SET_DECL_RE = /^\s*(?:export\s+)?(?:const|let|var)\s+(?:VERDICT_TOOLS|GATED_VERDICT_TOOLS|HUNTER_LIVE_VERDICT_TOOLS)\b/
const TOOL_SET_DECL_RE = /^\s*(?:export\s+)?(?:const|let|var)\s+[A-Z0-9_]*TOOL(?:S|_NAMES)\s*(?::[^=]+)?=\s*(?:Object\.freeze\(\s*)?(?:new\s+Set\b|\[\s*['"`])/
const ENV_TOKEN_RE = /\bprocess\.env\b/g
const ENV_DEFAULT_RE = /=\s*process\.env\b(?!\s*(?:\.|\?\.|\[))/g

export interface RatchetViolation {
  readonly guard: string
  readonly metric: Metric
  readonly key: string
  readonly baseline: number
  readonly current: number
  /** First offending line (1-based) for per-file text metrics. */
  readonly line?: number
  readonly detail: string
}

export interface RatchetReport {
  readonly ok: boolean
  readonly filesScanned: number
  readonly current: RatchetCounts
  readonly totals: Record<Metric, number>
  readonly violations: RatchetViolation[]
  /** Informational file-size telemetry (`packedLines`, `effectiveLines > EFFECTIVE_LINE_CAP`); never fails. */
  readonly telemetry: FileSizeTelemetry
  /** Keys whose baseline allowance exceeds the current count (run --update-baseline). */
  readonly lowerable: { metric: Metric; key: string; baseline: number; current: number }[]
  readonly durationMs: number
}

export interface RatchetBaseline extends RatchetCounts {
  readonly version: 1
}

function emptyCounts(): RatchetCounts {
  return Object.fromEntries(METRICS.map(m => [m, {}])) as RatchetCounts
}

function collectFiles(root: string): string[] {
  const out: string[] = []
  const walk = (rel: string): void => {
    const abs = join(root, rel)
    if (!existsSync(abs)) return
    for (const ent of readdirSync(abs, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const childRel = `${rel}/${ent.name}`
      if (ent.isDirectory()) { if (ent.name !== 'node_modules') walk(childRel) }
      else if (ent.isFile() && SOURCE_FILE_RE.test(ent.name) && !SKIP_FILE_RE.test(ent.name)) out.push(childRel)
    }
  }
  walk(SCAN_ROOT)
  return out
}

function countMatches(re: RegExp, line: string): number {
  re.lastIndex = 0
  let n = 0
  while (re.exec(line) !== null) n += 1
  return n
}

/** Optional (`?`) members of each tracked interface / object type alias declared in `text`. */
export function optionalMemberCounts(file: string, text: string, names: ReadonlySet<string>): Map<string, number> {
  const out = new Map<string, number>()
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, false)
  const visit = (node: ts.Node): void => {
    let members: ts.NodeArray<ts.TypeElement> | undefined
    let name: string | undefined
    if (ts.isInterfaceDeclaration(node)) { name = node.name.text; members = node.members }
    else if (ts.isTypeAliasDeclaration(node) && ts.isTypeLiteralNode(node.type)) { name = node.name.text; members = node.type.members }
    if (name !== undefined && members && names.has(name)) {
      out.set(name, (out.get(name) ?? 0) + members.filter(m => m.questionToken !== undefined).length)
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return out
}

interface ScanResult {
  readonly filesScanned: number
  readonly counts: RatchetCounts
  readonly telemetry: FileSizeTelemetry
  readonly firstLine: Map<string, number>
  readonly missingInterfaces: string[]
}

/** Scan `<root>/src/server/**` and compute every ratchet metric. */
export function scanArchitecture(root: string): ScanResult {
  const counts = emptyCounts()
  const telemetry: FileSizeTelemetry = { packedLines: {}, effectiveLines: {} }
  const firstLine = new Map<string, number>()
  const files = collectFiles(root)
  const tracked = new Set(TRACKED_DEP_INTERFACES)
  const ifaceRe = new RegExp(`\\b(?:interface|type)\\s+(?:${TRACKED_DEP_INTERFACES.join('|')})\\b`)
  const bump = (metric: Metric, file: string, n: number, line: number): void => {
    if (n <= 0) return
    counts[metric][file] = (counts[metric][file] ?? 0) + n
    if (!firstLine.has(`${metric}\u0000${file}`)) firstLine.set(`${metric}\u0000${file}`, line)
  }
  for (const file of files) {
    const text = readFileSync(join(root, file), 'utf8')
    const lines = text.split('\n')
    const physicalLines = lines.length - (text.endsWith('\n') ? 1 : 0)
    const inRoot = file.startsWith(COMPOSITION_ROOT_PREFIX)
    const wantRoot = !inRoot && (text.includes('new ') || text.includes('registerRunDisposer') || text.includes('canaryRunId'))
    const wantTools = !file.startsWith(TOOL_REGISTRY_PREFIX) && text.includes('TOOL')
    const wantEnv = !ENV_CONFIG_PREFIXES.some(p => file.startsWith(p)) && text.includes('process.env')
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i]!
      if (line.length >= PACKED_LINE_CHARS) telemetry.packedLines[file] = (telemetry.packedLines[file] ?? 0) + 1
      if (!(wantRoot || wantTools || wantEnv) || COMMENT_LINE_RE.test(line)) continue
      if (wantRoot) {
        bump('compositionRoot', file, countMatches(ROOT_NEW_RE, line) + countMatches(RUN_DISPOSER_RE, line) + countMatches(CANARY_FALLBACK_RE, line), i + 1)
      }
      if (wantTools && (VERDICT_SET_DECL_RE.test(line) || TOOL_SET_DECL_RE.test(line))) bump('toolNameSets', file, 1, i + 1)
      if (wantEnv) {
        bump('envReads', file, countMatches(ENV_TOKEN_RE, line), i + 1)
        bump('envDefaults', file, countMatches(ENV_DEFAULT_RE, line), i + 1)
      }
    }
    const effective = Math.max(physicalLines, Math.ceil(Buffer.byteLength(text, 'utf8') / EFFECTIVE_BYTES_PER_LINE))
    if (effective > EFFECTIVE_LINE_CAP) telemetry.effectiveLines[file] = effective
    if (ifaceRe.test(text)) {
      for (const [name, n] of optionalMemberCounts(file, text, tracked)) counts.optionalDeps[name] = (counts.optionalDeps[name] ?? 0) + n
    }
  }
  const missingInterfaces = TRACKED_DEP_INTERFACES.filter(n => counts.optionalDeps[n] === undefined)
  return { filesScanned: files.length, counts, telemetry, firstLine, missingInterfaces }
}

function allowanceOf(metric: Metric, baseline: RatchetCounts, key: string): number {
  return baseline[metric][key] ?? 0
}

/** Compare a scan against the baseline: any count above its allowance is a violation. */
export function checkArchitectureRatchets(root: string, baseline: RatchetCounts): RatchetReport {
  const t0 = Date.now()
  const scan = scanArchitecture(root)
  const violations: RatchetViolation[] = []
  const lowerable: RatchetReport['lowerable'] = []
  for (const name of scan.missingInterfaces) {
    violations.push({
      guard: 'G3', metric: 'optionalDeps', key: name, baseline: baseline.optionalDeps[name] ?? 0, current: 0,
      detail: `tracked DI-bag interface '${name}' not found under ${SCAN_ROOT} (renamed? update TRACKED_DEP_INTERFACES)`,
    })
  }
  for (const metric of METRICS) {
    const cur = scan.counts[metric]
    for (const key of Object.keys(cur).sort()) {
      const allowance = allowanceOf(metric, baseline, key)
      if (cur[key]! <= allowance) continue
      violations.push({
        guard: GUARD_OF[metric], metric, key, baseline: allowance, current: cur[key]!,
        line: scan.firstLine.get(`${metric}\u0000${key}`),
        detail: `${metric} ${cur[key]} > baseline ${allowance}: ${HINT_OF[metric]}`,
      })
    }
    for (const key of Object.keys(baseline[metric]).sort()) {
      const base = baseline[metric][key]!
      const current = cur[key] ?? 0
      if (current < base && !scan.missingInterfaces.includes(key)) lowerable.push({ metric, key, baseline: base, current })
    }
  }
  const total = (m: Metric): number => Object.values(scan.counts[m]).reduce((x, y) => x + y, 0)
  const totals = Object.fromEntries(METRICS.map(m => [m, total(m)])) as Record<Metric, number>
  return {
    ok: violations.length === 0, filesScanned: scan.filesScanned, current: scan.counts, totals, violations,
    telemetry: scan.telemetry, lowerable, durationMs: Date.now() - t0,
  }
}

export function readBaseline(path: string): RatchetCounts {
  const raw = JSON.parse(readFileSync(path, 'utf8')) as Partial<RatchetBaseline>
  if (raw.version !== 1) throw new Error(`${path}: expected version 1`)
  const out = emptyCounts()
  for (const metric of METRICS) {
    const rec = raw[metric]
    if (rec === undefined || rec === null || typeof rec !== 'object' || Array.isArray(rec)) throw new Error(`${path}: missing object '${metric}'`)
    for (const [k, v] of Object.entries(rec)) {
      if (!Number.isInteger(v) || (v as number) < 0) throw new Error(`${path}: ${metric}.${k} must be a non-negative integer`)
      out[metric][k] = v as number
    }
  }
  return out
}

export function renderBaseline(counts: RatchetCounts): string {
  const body: Record<string, unknown> = {
    version: 1,
    description:
      `Generated by scripts/${TAG}.ts --update-baseline. Monotone DOWNWARD ratchet (G2 composition root, G3 optional DI-bag ` +
      'fields, G4 duplicate tool-name sets, G5 process.env reads): counts may only fall; any key above its allowance ' +
      'fails CI (missing keys allow 0). File size (packed / effective lines) is informational telemetry only.',
  }
  for (const metric of METRICS) {
    // Per-file maps drop zero rows; tracked DI-bag interfaces keep explicit zeros (their allowance stays visible).
    const rows = Object.entries(counts[metric]).filter(([, v]) => v > 0 || metric === 'optionalDeps')
    body[metric] = Object.fromEntries(rows.sort(([a], [b]) => a.localeCompare(b)))
  }
  return `${JSON.stringify(body, null, 2)}\n`
}

function argValue(argv: readonly string[], flag: string): string | undefined {
  const i = argv.indexOf(flag)
  if (i < 0) return undefined
  const v = argv[i + 1]
  if (!v || v.startsWith('--')) throw new Error(`${flag} requires a value`)
  return v
}

/** Informational only: files above the effective-line reporting threshold. Never affects the exit code. */
function printTelemetry(t: FileSizeTelemetry): void {
  for (const [file, lines] of Object.entries(t.effectiveLines).sort(([a], [b]) => a.localeCompare(b))) {
    console.log(`  INFO [file-size] ${file}: ${lines} effective lines > ${EFFECTIVE_LINE_CAP} (informational; consider splitting)`)
  }
}

function printViolations(violations: readonly RatchetViolation[]): void {
  for (const v of violations) console.error(`  ${v.key}${v.line ? `:${v.line}` : ''} [${v.guard} ${v.metric}] ${v.detail}`)
}

export function main(argv: string[] = process.argv.slice(2)): number {
  if (argv.includes('--help')) { console.log(`usage: node scripts/${TAG}.ts [--json] [--root <repo>] [--baseline <file>] [--update-baseline]`); return 0 }
  let root: string
  let baselinePath: string
  try {
    root = resolve(argValue(argv, '--root') ?? REPO_ROOT)
    baselinePath = resolve(root, argValue(argv, '--baseline') ?? BASELINE_REL)
  } catch (err) {
    console.error(`${TAG}: ${(err as Error).message}`)
    return 2
  }
  const update = argv.includes('--update-baseline')
  if (!existsSync(baselinePath) && !update) { console.error(`${TAG}: FAIL — baseline ${baselinePath} missing (bootstrap with --update-baseline)`); return 1 }
  let baseline: RatchetCounts
  try {
    baseline = existsSync(baselinePath) ? readBaseline(baselinePath) : emptyCounts()
  } catch (err) {
    console.error(`${TAG}: FAIL — invalid baseline: ${(err as Error).message}`)
    return 1
  }
  const bootstrap = !existsSync(baselinePath)
  const report = checkArchitectureRatchets(root, bootstrap ? scanArchitecture(root).counts : baseline)
  if (update) {
    if (!report.ok) {
      console.error(`${TAG}: REFUSED — --update-baseline only lowers the baseline; ${report.violations.length} count(s) exceed their allowance:`)
      printViolations(report.violations)
      return 1
    }
    writeFileSync(baselinePath, renderBaseline(report.current))
    console.log(`${TAG}: ${bootstrap ? 'bootstrapped' : `lowered ${report.lowerable.length} entr${report.lowerable.length === 1 ? 'y' : 'ies'} in`} ${baselinePath}`)
    return 0
  }
  if (argv.includes('--json')) console.log(JSON.stringify(report, null, 2))
  else if (report.ok) {
    const totals = METRICS.map(m => `${m}=${report.totals[m]}`).join(' ')
    const lower = report.lowerable.length > 0 ? `; ${report.lowerable.length} baseline entr${report.lowerable.length === 1 ? 'y' : 'ies'} lowerable (run --update-baseline)` : ''
    const sized = `packedLines=${Object.keys(report.telemetry.packedLines).length} files, ` +
      `effectiveLines>${EFFECTIVE_LINE_CAP}=${Object.keys(report.telemetry.effectiveLines).length} files`
    console.log(`${TAG}: PASS (${report.durationMs}ms; ${report.filesScanned} files; ${totals}; telemetry: ${sized})${lower}`)
    printTelemetry(report.telemetry)
  } else {
    console.error(`${TAG}: FAIL — ${report.violations.length} ratchet violation(s) (baseline ${BASELINE_REL} only moves down)`)
    printViolations(report.violations)
  }
  return report.ok ? 0 : 1
}

const isMain = process.argv[1] !== undefined && import.meta.url === pathToFileURL(resolve(process.argv[1])).href
if (isMain) process.exitCode = main()
