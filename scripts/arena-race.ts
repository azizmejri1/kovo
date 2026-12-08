#!/usr/bin/env node
/**
 * arena-race: head-to-head engine arena over the warm-farm cluster (EXPERIMENT-HARNESS-ARCH b).
 *
 *   node scripts/arena-race.ts --engines <e1,e2,...> --apps <a1,a2,...> [--twins <t1,t2,...>]
 *        [--budget 4] [--dry-run] [--local] [--out <json>]
 *
 * Engines: `default` (the production engine via `kovo-bench`) plus quarantined experiments, each resolved by a
 * single slug through `src/server/experiments/registry.ts` (experiments never compose). Every experiment dir is
 * validated by `scripts/check-experiments.ts` first and its inventory (count / ageDays / loc) is printed.
 * Placement: every app / twin runs on its topology home node (`scripts/lib/warm-farm-topology.mjs`); `--local`
 * runs on this host instead. `--budget` is the USD cap per (engine, target) cell.
 *
 * Scorecard: `ENGINE | CONFIRMED | NON_AUTHZ | TWIN_FP | 2XX% | OPS | TURNS | $/FINDING | WALL_S` with a strict
 * clean-twin veto — any engine with >= 1 confirmed finding on a clean twin is disqualified, whatever its recall.
 * `--dry-run` prints the full JSON race plan (placement matrix, resolved engines, budget) and runs nothing.
 */
import { spawnSync } from 'node:child_process'
import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import type {
  ExperimentManifest,
  KovoEngine,
  KovoEngineResult,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  listExperimentEngines,
  registerExperimentEngine,
  resolveExperimentEngine,
} from '../src/server/experiments/registry.ts'
import { formatExperimentsReport, validateExperimentsDir } from './check-experiments.ts'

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
    else if (a === '--dry-run') opts.dryRun = true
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
            'OpenRouter',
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
        steps: plan,
      }
      console.log(JSON.stringify(doc, null, 2))
      if (opts.out) writeFileSync(opts.out, `${JSON.stringify(doc, null, 2)}\n`)
      return 0
    }
    const unbound = [...new Set(plan.filter(s => s.benchCmd === null).map(s => s.engineId))]
    if (unbound.length > 0) {
      throw new ArenaUsageError(
        `experiment engine(s) ${unbound.join(', ')} have no live KovoScanRuntime host binding yet; use --dry-run`,
      )
    }
    const results = plan.map(runStep)
    const rows = buildScoreRows(results, opts.twins)
    console.log(formatArenaScorecard(rows))
    if (opts.out)
      writeFileSync(
        opts.out,
        `${JSON.stringify({ schema: 'kovo-arena-result/v1', results, rows }, null, 2)}\n`,
      )
    return rows.some(r => r.twinFp > 0) ? 1 : 0
  } catch (err) {
    console.error(`arena-race: ${(err as Error).message}`)
    return err instanceof ArenaUsageError ? 2 : 1
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href)
  process.exitCode = await main()
