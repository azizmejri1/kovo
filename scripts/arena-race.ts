#!/usr/bin/env node
/**
 * arena-race: head-to-head engine arena over the warm-farm cluster (EXPERIMENT-HARNESS-ARCH b).
 *
 *   node scripts/arena-race.ts --engines <e1,e2,...> --apps <a1,a2,...> [--twins <t1,t2,...>]
 *        [--budget 4] [--target-urls <app=url,...>] [--repo <dir> | --repo-dir <dir>]
 *        [--personas-json <path>] [--templates-json <path>] [--data-dir <dir>]
 *        [--profile-filter OpenRouter] [--no-llm] [--skip-smoke] [--dry-run] [--local] [--out <json>]
 *
 * Engines: `default` (the production engine via `kovo-bench`) plus quarantined experiments, each resolved by a
 * single slug through `src/server/experiments/registry.ts` (experiments never compose). Every experiment dir is
 * validated by `scripts/check-experiments.ts` first and its inventory (count / ageDays / loc) is printed.
 * Placement: every app / twin runs on its topology home node (`scripts/lib/warm-farm-topology.mjs`); `--local`
 * runs on this host instead. `--budget` is the USD cap per (engine, target) cell.
 * Live experiment cells run in-process: `createKovoScanRuntime` (`src/server/app/kovo-scan-runtime-adapter.ts`) binds the
 * host runtime ports (broker, kernel, vault, browser, repo, personas, OpenRouter LLM) against the target's
 * `--target-urls` base URL, then `engine.run(rt, cfg)` executes. Per-target errors are caught and reported without
 * aborting the remaining cells in the race.
 *
 * Scorecard: `ENGINE | CONFIRMED | NON_AUTHZ | TWIN_FP | 2XX% | OPS | TURNS | $/FINDING | WALL_S` with a strict
 * clean-twin veto — any engine with >= 1 confirmed finding on a clean twin is disqualified, whatever its recall.
 * `--dry-run` prints the full JSON race plan (placement matrix, resolved engines, budget, smoke preflight) and
 * runs nothing.
 * First-Contact Liveness preflight (FIX-SPIKE-QUALITY a): before a live race burns the matrix, every experiment
 * engine runs the 60s `scripts/experiment-smoke.ts` micro-run (`runLiveSmoke` + `evaluateSmokeLiveness`) on the
 * first app. A failing engine stops with `SMOKE_PREFLIGHT_FAIL` and none of its cells run; other engines proceed.
 * `--skip-smoke` disables the preflight for debugging only.
 */
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import type {
  ExperimentManifest,
  KovoEngine,
  KovoEngineResult,
  RuntimeWireTemplate,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { createKovoScanRuntime } from '../src/server/app/kovo-scan-runtime-adapter.ts'
import type { RuntimePersonaWire } from '../src/server/app/kovo-scan-runtime-adapter.ts'
import '../src/server/experiments/lead-coordinator/index.ts'
import {
  listExperimentEngines,
  registerExperimentEngine,
  resolveExperimentEngine,
} from '../src/server/experiments/registry.ts'
import { formatExperimentsReport, validateExperimentsDir } from './check-experiments.ts'
import { evaluateSmokeLiveness, parseSmokeArgs, runLiveSmoke } from './experiment-smoke.ts'

/** Typed view of the zero-dependency `scripts/lib/warm-farm-topology.mjs` exports this runner uses. */
interface WarmFarmTopologyLib {
  loadWarmFarmTopology(): { source: 'file' | 'fallback' }
  homeNodeFor(topology: unknown, target: string): string | null
}

export const DEFAULT_ENGINE_ID = 'default'
const DEFAULT_BUDGET_USD = 4
const ROOT = resolve(fileURLToPath(import.meta.url), '../..')

export interface ArenaOptions {
  engines: string[]
  apps: string[]
  twins: string[]
  budgetUsd: number
  /** Base URL per arena target for in-process experiment cells (`app=url`). */
  targetUrls: Record<string, string>
  repoDir: string | null
  personasJson: string | null
  templatesJson: string | null
  dataDir: string | null
  profileFilter: string
  noLlm: boolean
  /** Debug-only: skip the First-Contact Liveness preflight before live experiment cells. */
  skipSmoke: boolean
  dryRun: boolean
  local: boolean
  out: string | null
}

export interface ArenaScoreRow {
  engineId: string
  confirmed: number
  nonAuthz: number
  twinFp: number
  twoXxRate: number
  distinct2xxOps: number
  turns: number
  spendUsd: number
  wallSec: number
}

export interface ArenaStep {
  engineId: string
  target: string
  role: 'app' | 'twin'
  node: string | null
  budgetUsd: number
  benchCmd: string[] | null
}

export interface ArenaCellError {
  readonly engineId: string
  readonly target: string
  readonly error: string
}

/** Outcome of one engine's First-Contact Liveness preflight on the first app. */
export interface SmokePreflightRecord {
  readonly engineId: string
  readonly target: string
  readonly ok: boolean
  readonly failedChecks: readonly string[]
  readonly errors: readonly string[]
}

/** Dry-run view of the preflight: which experiment engines it gates and on which first target. */
export interface SmokePreflightPlan {
  readonly enabled: boolean
  readonly firstTarget: string | null
  readonly engines: readonly string[]
}

class ArenaUsageError extends Error {}

const csv = (v: string | undefined): string[] =>
  (v ?? '')
    .split(',')
    .map(s => s.trim())
    .filter(Boolean)

export function parseArenaArgs(argv: readonly string[]): ArenaOptions {
  const opts: ArenaOptions = {
    engines: [],
    apps: [],
    twins: [],
    budgetUsd: DEFAULT_BUDGET_USD,
    targetUrls: {},
    repoDir: null,
    personasJson: null,
    templatesJson: null,
    dataDir: null,
    profileFilter: 'OpenRouter',
    noLlm: false,
    skipSmoke: false,
    dryRun: false,
    local: false,
    out: null,
  }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!
    const val = (): string => {
      const v = argv[++i]
      if (v === undefined || v.startsWith('--')) throw new ArenaUsageError(`${a} needs a value`)
      return v
    }
    if (a === '--engines') opts.engines = csv(val())
    else if (a === '--apps') opts.apps = csv(val())
    else if (a === '--twins') opts.twins = csv(val())
    else if (a === '--budget') opts.budgetUsd = Number(val())
    else if (a === '--out') opts.out = val()
    else if (a === '--repo-dir' || a === '--repo') opts.repoDir = val()
    else if (a === '--personas-json') opts.personasJson = val()
    else if (a === '--templates-json') opts.templatesJson = val()
    else if (a === '--data-dir') opts.dataDir = val()
    else if (a === '--profile-filter') opts.profileFilter = val()
    else if (a === '--no-llm') opts.noLlm = true
    else if (a === '--skip-smoke') opts.skipSmoke = true
    else if (a === '--target-urls') {
      for (const pair of csv(val())) {
        const eq = pair.indexOf('=')
        if (eq <= 0) throw new ArenaUsageError(`--target-urls entry '${pair}' must be <app>=<url>`)
        opts.targetUrls[pair.slice(0, eq)] = pair.slice(eq + 1)
      }
    } else if (a === '--dry-run') opts.dryRun = true
    else if (a === '--local') opts.local = true
    else throw new ArenaUsageError(`unknown argument ${a}`)
  }
  if (opts.engines.length === 0) throw new ArenaUsageError('--engines is required')
  if (opts.apps.length === 0) throw new ArenaUsageError('--apps is required')
  if (!Number.isFinite(opts.budgetUsd) || opts.budgetUsd <= 0)
    throw new ArenaUsageError('--budget must be a positive USD amount')
  if (new Set(opts.engines).size !== opts.engines.length)
    throw new ArenaUsageError('duplicate --engines entry')
  return opts
}

function isPersonaWireObject(v: unknown): v is Record<string, unknown> {
  if (!v || typeof v !== 'object' || Array.isArray(v)) return false
  const rec = v as Record<string, unknown>
  return (
    'headers' in rec ||
    'cookies' in rec ||
    'tenant' in rec ||
    'role' in rec ||
    'cookie' in rec ||
    'authorization' in rec
  )
}

function toStringRecord(raw: unknown): Record<string, string> | undefined {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return undefined
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
    if (typeof v === 'string') out[k] = v
  }
  return Object.keys(out).length > 0 ? out : undefined
}

function parsePersonaMap(raw: unknown): Record<string, RuntimePersonaWire> {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return {}
  const out: Record<string, RuntimePersonaWire> = {}
  for (const [id, entry] of Object.entries(raw as Record<string, unknown>)) {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) continue
    const rec = entry as Record<string, unknown>
    const headers: Record<string, string> = { ...(toStringRecord(rec.headers) ?? {}) }
    if (typeof rec.authorization === 'string' && !headers.authorization) {
      headers.authorization = rec.authorization
    }
    const cookies: Record<string, string> = { ...(toStringRecord(rec.cookies) ?? {}) }
    if (typeof rec.cookie === 'string' && rec.cookie.trim()) {
      for (const part of rec.cookie.split(';')) {
        const eq = part.indexOf('=')
        if (eq > 0) cookies[part.slice(0, eq).trim()] = part.slice(eq + 1).trim()
      }
    }
    out[id] = {
      ...(Object.keys(headers).length > 0 ? { headers } : {}),
      ...(Object.keys(cookies).length > 0 ? { cookies } : {}),
      ...(typeof rec.tenant === 'string' ? { tenant: rec.tenant } : {}),
      ...(typeof rec.role === 'string' ? { role: rec.role } : {}),
    }
  }
  return out
}

/** Load persona wire map for `target` from `--personas-json` (supports flat map, `{ personas }`, or per-target map). */
export function loadPersonasForTarget(
  opts: ArenaOptions,
  target: string,
): Record<string, RuntimePersonaWire> {
  const candidates: string[] = []
  if (opts.personasJson) candidates.push(resolve(opts.personasJson))
  const metaDir = process.env.KOVO_WARM_FARM_META_DIR
  if (metaDir) candidates.push(resolve(metaDir, `${target}.json`))

  for (const filePath of candidates) {
    if (!existsSync(filePath)) {
      if (opts.personasJson && filePath === resolve(opts.personasJson)) {
        throw new ArenaUsageError(`--personas-json not found: ${opts.personasJson}`)
      }
      continue
    }
    const parsed = JSON.parse(readFileSync(filePath, 'utf8')) as Record<string, unknown>
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) continue
    if (parsed.personas && typeof parsed.personas === 'object') {
      return parsePersonaMap(parsed.personas)
    }
    const targetSlice = parsed[target]
    if (
      targetSlice &&
      typeof targetSlice === 'object' &&
      !Array.isArray(targetSlice) &&
      !isPersonaWireObject(targetSlice)
    ) {
      const inner = targetSlice as Record<string, unknown>
      return parsePersonaMap(inner.personas ?? inner)
    }
    return parsePersonaMap(parsed)
  }
  return {}
}

function normalizeTemplates(raw: unknown): RuntimeWireTemplate[] {
  if (!Array.isArray(raw)) return []
  const out: RuntimeWireTemplate[] = []
  for (const item of raw) {
    if (!item || typeof item !== 'object') continue
    const rec = item as Record<string, unknown>
    const method = typeof rec.method === 'string' ? rec.method.toUpperCase() : 'GET'
    const pathTemplate =
      typeof rec.pathTemplate === 'string'
        ? rec.pathTemplate
        : typeof rec.path === 'string'
          ? rec.path
          : null
    if (!pathTemplate) continue
    out.push({
      method,
      pathTemplate,
      ...(typeof rec.opId === 'string' ? { opId: rec.opId } : {}),
    })
  }
  return out
}

/** Load optional wire template seeds for `target` from `--templates-json`. */
export function loadTemplatesForTarget(opts: ArenaOptions, target: string): RuntimeWireTemplate[] {
  if (!opts.templatesJson) return []
  const filePath = resolve(opts.templatesJson)
  if (!existsSync(filePath)) {
    throw new ArenaUsageError(`--templates-json not found: ${opts.templatesJson}`)
  }
  const parsed: unknown = JSON.parse(readFileSync(filePath, 'utf8'))
  if (Array.isArray(parsed)) return normalizeTemplates(parsed)
  if (parsed && typeof parsed === 'object') {
    const rec = parsed as Record<string, unknown>
    if (Array.isArray(rec[target])) return normalizeTemplates(rec[target])
    if (Array.isArray(rec.templates)) return normalizeTemplates(rec.templates)
  }
  return []
}

function resolveDataDirForRun(opts: ArenaOptions): string | null {
  if (opts.noLlm) return null
  if (opts.dataDir) return resolve(opts.dataDir)
  // Keep `node --test` hermetic unless `--data-dir` is explicitly passed.
  if (process.env.NODE_TEST_CONTEXT) return null
  const envDir = process.env.KOVO_DATA_DIR?.trim()
  if (envDir) return resolve(envDir)
  const defaultDir = join(homedir(), 'guardian-data')
  return existsSync(join(defaultDir, 'kovo.sqlite')) ? defaultDir : null
}

/** Validate the quarantine, print its inventory, and register every experiment that ships an `engine.ts`. */
export async function loadExperimentEngines(root: string = ROOT): Promise<void> {
  const srcDir = join(root, 'src', 'server')
  const experimentsDir = join(srcDir, 'experiments')
  const report = validateExperimentsDir({ experimentsDir, srcDir, nowMs: Date.now() })
  console.error(formatExperimentsReport(report))
  if (!report.ok)
    throw new ArenaUsageError('experiment quarantine has structural violations (see above)')
  for (const row of report.inventory) {
    const entry = join(experimentsDir, row.id, 'engine.ts')
    if (!existsSync(entry)) continue
    const manifest = JSON.parse(
      readFileSync(join(experimentsDir, row.id, 'EXPERIMENT.json'), 'utf8'),
    ) as ExperimentManifest
    const mod = (await import(pathToFileURL(entry).href)) as {
      engine?: KovoEngine
      default?: KovoEngine
    }
    const engine = mod.engine ?? mod.default
    if (!engine)
      throw new ArenaUsageError(
        `${row.id}/engine.ts must export \`engine\` (or default) KovoEngine`,
      )
    registerExperimentEngine(manifest, engine)
  }
}

/** Engine-major race plan: every engine runs every app and twin on that target's home node. */
export function buildArenaPlan(
  opts: ArenaOptions,
  topo: WarmFarmTopologyLib,
  topology: unknown,
): ArenaStep[] {
  const experimental = new Set(
    opts.engines
      .filter(e => e !== DEFAULT_ENGINE_ID)
      .map(e => resolveExperimentEngine(e).manifest.id),
  )
  const targets = [
    ...opts.apps.map(t => ({ t, role: 'app' as const })),
    ...opts.twins.map(t => ({ t, role: 'twin' as const })),
  ]
  return opts.engines.flatMap(engineId =>
    targets.map(({ t, role }) => ({
      engineId,
      target: t,
      role,
      node: opts.local ? null : topo.homeNodeFor(topology, t),
      budgetUsd: opts.budgetUsd,
      benchCmd: experimental.has(engineId)
        ? null
        : [
            'kovo-bench',
            'run',
            '--suite',
            'mechanism-kit',
            '--target',
            t,
            '--mode',
            'agentic',
            '--profile-filter',
            opts.profileFilter,
          ],
    })),
  )
}

/** Fold per-cell engine results into one row per engine; confirmations on twins count only as TWIN_FP. */
export function buildScoreRows(
  results: readonly KovoEngineResult[],
  twins: readonly string[],
): ArenaScoreRow[] {
  const twinSet = new Set(twins)
  const rows = new Map<string, ArenaScoreRow & { rateSum: number; cells: number }>()
  for (const r of results) {
    const row = rows.get(r.engineId) ?? {
      engineId: r.engineId,
      confirmed: 0,
      nonAuthz: 0,
      twinFp: 0,
      twoXxRate: 0,
      distinct2xxOps: 0,
      turns: 0,
      spendUsd: 0,
      wallSec: 0,
      rateSum: 0,
      cells: 0,
    }
    if (twinSet.has(r.target)) row.twinFp += r.confirmedCount
    else {
      row.confirmed += r.confirmedCount
      row.nonAuthz += r.nonAuthzConfirmedCount
      row.distinct2xxOps += r.distinct2xxOps
      row.rateSum += r.twoXxRate
      row.cells += 1
    }
    row.turns += r.turnsUsed
    row.spendUsd += r.spendUsd
    row.wallSec += r.elapsedSec
    rows.set(r.engineId, row)
  }
  return [...rows.values()].map(({ rateSum, cells, ...row }) => ({
    ...row,
    twoXxRate: cells > 0 ? rateSum / cells : 0,
  }))
}

/** Markdown scorecard + strict 0 clean-twin FP veto (a vetoed engine can never win). */
export function formatArenaScorecard(rows: readonly ArenaScoreRow[]): string {
  const head =
    '| ENGINE | CONFIRMED | NON_AUTHZ | TWIN_FP | 2XX% | OPS | TURNS | $/FINDING | WALL_S |'
  const lines = [head, '|---|---:|---:|---:|---:|---:|---:|---:|---:|']
  for (const r of rows) {
    const perFinding = r.confirmed > 0 ? (r.spendUsd / r.confirmed).toFixed(2) : '—'
    const fp = r.twinFp > 0 ? `${r.twinFp} VETO` : '0'
    lines.push(
      `| ${r.engineId} | ${r.confirmed} | ${r.nonAuthz} | ${fp} | ${(r.twoXxRate * 100).toFixed(1)} | ${r.distinct2xxOps} | ` +
        `${r.turns} | ${perFinding} | ${Math.round(r.wallSec)} |`,
    )
  }
  const eligible = rows.filter(r => r.twinFp === 0)
  const winner = [...eligible].sort(
    (a, b) => b.confirmed - a.confirmed || a.spendUsd - b.spendUsd,
  )[0]
  const vetoed = rows.filter(r => r.twinFp > 0).map(r => r.engineId)
  lines.push('')
  if (vetoed.length > 0) lines.push(`veto (clean-twin FP > 0): ${vetoed.join(', ')}`)
  lines.push(
    winner ? `winner: ${winner.engineId} (0 twin FP)` : 'winner: none (every engine vetoed)',
  )
  return lines.join('\n')
}

const RESULT_FIELDS = [
  'confirmedCount',
  'nonAuthzConfirmedCount',
  'distinct2xxOps',
  'twoXxRate',
  'turnsUsed',
  'spendUsd',
  'elapsedSec',
] as const

/** Parse one bench `--out` JSON into a KovoEngineResult; any missing metric fails closed (no silent zeros). */
export function resultFromBenchJson(step: ArenaStep, json: unknown): KovoEngineResult {
  const j = (json ?? {}) as Record<string, unknown>
  const src = { ...(j.summary as object), ...(j.scorecard as object), ...j } as Record<
    string,
    unknown
  >
  const missing = RESULT_FIELDS.filter(k => typeof src[k] !== 'number' || !Number.isFinite(src[k]))
  if (missing.length > 0)
    throw new Error(
      `${step.engineId}@${step.target}: bench result lacks numeric ${missing.join(', ')}`,
    )
  const n = (k: (typeof RESULT_FIELDS)[number]): number => src[k] as number
  const byOracle = (src.confirmedByOracle ?? {}) as Record<string, number>
  return {
    engineId: step.engineId,
    target: step.target,
    confirmedCount: n('confirmedCount'),
    nonAuthzConfirmedCount: n('nonAuthzConfirmedCount'),
    confirmedByOracle: byOracle,
    distinct2xxOps: n('distinct2xxOps'),
    twoXxRate: n('twoXxRate'),
    turnsUsed: n('turnsUsed'),
    spendUsd: n('spendUsd'),
    elapsedSec: n('elapsedSec'),
  }
}

/** Base URL of an in-process experiment cell: an explicit `--target-urls` mapping, else the target itself if a URL. */
export function experimentTargetUrl(opts: ArenaOptions, target: string): string {
  const url = opts.targetUrls[target] ?? (/^https?:\/\//.test(target) ? target : null)
  if (url === null)
    throw new ArenaUsageError(
      `experiment cell '${target}' needs --target-urls ${target}=<base url>`,
    )
  return url
}

/** Live experiment cell: bind the host runtime and run the resolved engine in-process (always disposed). */
export async function runExperimentStep(
  step: ArenaStep,
  opts: ArenaOptions,
): Promise<KovoEngineResult> {
  const url = experimentTargetUrl(opts, step.target)
  const { engine } = resolveExperimentEngine(step.engineId)
  const personas = loadPersonasForTarget(opts, step.target)
  const seedTemplates = loadTemplatesForTarget(opts, step.target)
  const dataDir = resolveDataDirForRun(opts)
  const rt = createKovoScanRuntime({
    target: url,
    repoDir: opts.repoDir,
    personas,
    seedTemplates,
    budgetUsd: step.budgetUsd,
    dataDir,
    profileFilter: opts.profileFilter,
  })
  try {
    const result = await engine.run(rt, { target: url, budgetUsd: step.budgetUsd })
    console.error(
      `${step.engineId}@${step.target}: llm=${rt.llm?.model ?? 'none'} personas=${rt.personas.length} runtime=${JSON.stringify(rt.counters())}`,
    )
    return { ...result, engineId: step.engineId, target: step.target }
  } finally {
    rt.dispose()
  }
}

/** Preflight plan: experiment engines only (the `default` engine is smoked via kovo-bench + --telemetry-json). */
export function buildSmokePreflightPlan(
  opts: ArenaOptions,
  plan: readonly ArenaStep[],
): SmokePreflightPlan {
  const engines = [...new Set(plan.filter(s => s.benchCmd === null).map(s => s.engineId))]
  return { enabled: !opts.skipSmoke, firstTarget: opts.apps[0] ?? null, engines }
}

/**
 * First-Contact Liveness preflight for one experiment engine on the first app: the experiment-smoke micro-run
 * inside its 60s window, evaluated by `evaluateSmokeLiveness`. The arena persona map for that target is handed
 * to the smoke runner as a normalized temp file (owner-only, always removed).
 */
export async function runSmokePreflight(
  engineId: string,
  opts: ArenaOptions,
): Promise<SmokePreflightRecord> {
  const target = opts.apps[0]!
  const url = experimentTargetUrl(opts, target)
  const dir = mkdtempSync(join(tmpdir(), 'kovo-arena-smoke-'))
  try {
    const personasPath = join(dir, 'personas.json')
    writeFileSync(personasPath, JSON.stringify(loadPersonasForTarget(opts, target)), {
      mode: 0o600,
    })
    // The smoke micro-run binds no LLM port (its runtime has no data dir), so the multi-turn LLM check can only be
    // evaluated vacuously here; the remaining five plumbing invariants are enforced.
    const smokeOpts = parseSmokeArgs([
      '--engine',
      engineId,
      '--target',
      url,
      '--personas-json',
      personasPath,
      '--no-llm',
    ])
    const { telemetry, errors } = await runLiveSmoke(smokeOpts)
    const report = evaluateSmokeLiveness(telemetry, { requiresLlm: smokeOpts.requiresLlm })
    return { engineId, target, ok: report.ok, failedChecks: report.failedChecks, errors }
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

function runStep(step: ArenaStep): KovoEngineResult {
  const outPath = `/tmp/kovo-arena-${process.pid}-${step.engineId}-${step.target}.json`
  const cmd = [...step.benchCmd!, '--out', outPath]
  const via = (argv: string[]): string[] => (step.node ? ['ssh', step.node, '--', ...argv] : argv)
  const [bin, ...args] = via(cmd)
  const run = spawnSync(bin!, args, { stdio: ['ignore', 'inherit', 'inherit'] })
  if (run.status !== 0)
    throw new Error(`${step.engineId}@${step.target}: bench exited ${run.status ?? run.signal}`)
  const [catBin, ...catArgs] = via(['cat', outPath])
  const read = spawnSync(catBin!, catArgs, { encoding: 'utf8' })
  if (read.status !== 0)
    throw new Error(`${step.engineId}@${step.target}: cannot read bench result`)
  return resultFromBenchJson(step, JSON.parse(read.stdout))
}

function failedCellResult(step: ArenaStep, elapsedSec: number): KovoEngineResult {
  return {
    engineId: step.engineId,
    target: step.target,
    confirmedCount: 0,
    nonAuthzConfirmedCount: 0,
    confirmedByOracle: {},
    distinct2xxOps: 0,
    twoXxRate: 0,
    turnsUsed: 0,
    spendUsd: 0,
    elapsedSec,
  }
}

export async function main(argv: readonly string[] = process.argv.slice(2)): Promise<number> {
  try {
    const opts = parseArenaArgs(argv)
    await loadExperimentEngines()
    const topo = (await import(
      pathToFileURL(join(ROOT, 'scripts/lib/warm-farm-topology.mjs')).href
    )) as WarmFarmTopologyLib
    const topology = topo.loadWarmFarmTopology()
    const plan = buildArenaPlan(opts, topo, topology)
    const experiments = listExperimentEngines().map(e => ({
      id: e.manifest.id,
      status: e.manifest.status ?? 'active',
    }))
    if (opts.dryRun) {
      const doc = {
        schema: 'kovo-arena-plan/v1',
        engines: opts.engines,
        experiments,
        budgetUsdPerCell: opts.budgetUsd,
        topology: topology.source,
        smokePreflight: buildSmokePreflightPlan(opts, plan),
        steps: plan,
      }
      console.log(JSON.stringify(doc, null, 2))
      if (opts.out) writeFileSync(opts.out, `${JSON.stringify(doc, null, 2)}\n`)
      return 0
    }
    for (const s of plan) if (s.benchCmd === null) experimentTargetUrl(opts, s.target)
    const results: KovoEngineResult[] = []
    const errors: ArenaCellError[] = []
    const preflight = new Map<string, SmokePreflightRecord>()
    for (const s of plan) {
      const started = Date.now()
      if (s.benchCmd === null && !opts.skipSmoke) {
        let gate = preflight.get(s.engineId)
        if (!gate) {
          gate = await runSmokePreflight(s.engineId, opts)
          preflight.set(s.engineId, gate)
          if (!gate.ok)
            console.error(
              `[arena-race] SMOKE_PREFLIGHT_FAIL engine=${s.engineId} target=${gate.target} ` +
                `failedChecks=${gate.failedChecks.join(',')}${gate.errors.length > 0 ? ` errors=${gate.errors.join('; ')}` : ''}`,
            )
        }
        if (!gate.ok) {
          const msg = `SMOKE_PREFLIGHT_FAIL failedChecks=${gate.failedChecks.join(',')}`
          errors.push({ engineId: s.engineId, target: s.target, error: msg })
          results.push(failedCellResult(s, 0))
          continue
        }
      }
      try {
        results.push(s.benchCmd === null ? await runExperimentStep(s, opts) : runStep(s))
      } catch (err) {
        if (err instanceof ArenaUsageError) throw err
        const msg = err instanceof Error ? err.message : String(err)
        console.error(`${s.engineId}@${s.target}: cell failed cleanly (${msg}); continuing race`)
        errors.push({ engineId: s.engineId, target: s.target, error: msg })
        results.push(failedCellResult(s, (Date.now() - started) / 1000))
      }
    }
    const rows = buildScoreRows(results, opts.twins)
    console.log(formatArenaScorecard(rows))
    if (opts.out)
      writeFileSync(
        opts.out,
        `${JSON.stringify(
          {
            schema: 'kovo-arena-result/v1',
            results,
            rows,
            errors,
            smokePreflight: [...preflight.values()],
          },
          null,
          2,
        )}\n`,
      )
    return rows.some(r => r.twinFp > 0) ? 1 : 0
  } catch (err) {
    console.error(`arena-race: ${(err as Error).message}`)
    return err instanceof ArenaUsageError ? 2 : 1
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href)
  process.exitCode = await main()
