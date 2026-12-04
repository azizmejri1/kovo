#!/usr/bin/env node
/**
 * Recall v11 ledger status — stage-bitmask ceiling vs realized kernel confirmations, at $0 LLM in < 200ms.
 *
 *   node scripts/v11-ledger-status.ts [--json]      (or `npx tsx scripts/v11-ledger-status.ts` where tsx is installed)
 *
 * Replays every golden transcript fixture (`tests/parity/golden-oss-transcripts/fixtures/`) through the real
 * synchronous kernel and prints, per ledger family, the archetype count, kernel-ready (`existing`) count, phase
 * targets, TP fixtures and how many of them the kernel confirms today; then a per-phase breakdown (Phase 1 / 2 / 3 +
 * overall: realized archetypes vs phase ceiling, TP fixtures confirmed, clean-twin FP confirmed) with Phase 2 split by
 * required primitive (`K2a` field-scope RLS, `K3` capability lattice). Exit 1 when the ledger/fixtures are invalid or
 * any clean-twin fp fixture confirms; TP drift (a Move unlocked a fixture) is printed as a promotion prompt.
 */
import { resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { createKernel } from '../src/server/kernel/index.ts'
import {
  PRIMITIVES, loadFixtures, loadLedger, replayFixture, summarizeLedger, validateFixtures, validateLedger,
  type GoldenFixture, type GoldenVerdict, type RequiredPrimitive, type StageBitmaskLedger, type TargetPhase,
} from './lib/golden-kernel-corpus.ts'

/** Ceiling vs realized counters for one slice of the ledger (a phase, a primitive within a phase, or overall). */
export interface PhaseSliceStatus {
  /** Ledger archetypes in this slice (the slice's recall ceiling). */
  readonly ceiling: number
  /** Archetypes carrying at least one TP fixture. */
  readonly covered: number
  /** Archetypes with at least one TP fixture the kernel confirms today. */
  readonly realized: number
  readonly tpFixtures: number
  readonly tpConfirmed: number
  /** TP fixtures that wait on an unmerged primitive (`expectedCurrentConfirm: false`). */
  readonly tpAwaitingUnlock: number
  readonly fpFixtures: number
  readonly fpConfirmed: number
}

export interface PhaseStatus extends PhaseSliceStatus {
  readonly phase: TargetPhase
  readonly byPrimitive: Readonly<Partial<Record<RequiredPrimitive, PhaseSliceStatus>>>
}

export interface PhaseBreakdown {
  readonly phases: readonly PhaseStatus[]
  readonly overall: PhaseSliceStatus
}

const PHASES: readonly TargetPhase[] = [1, 2, 3]

/** Per-phase (and per-primitive within each phase) ceiling vs realized summary; the ledger is the phase authority. */
export function summarizePhases(
  ledger: StageBitmaskLedger, fixtures: readonly GoldenFixture[], verdicts: readonly GoldenVerdict[],
): PhaseBreakdown {
  const confirmed = new Set(verdicts.filter(v => v.confirmed).map(v => v.id))
  const slice = (keep: (phase: TargetPhase, primitive: RequiredPrimitive) => boolean): PhaseSliceStatus => {
    const entries = ledger.entries.filter(e => keep(e.targetPhase, e.requiredPrimitive))
    const ids = new Set(entries.map(e => e.id))
    const fs = fixtures.filter(f => ids.has(f.archetype))
    const tps = fs.filter(f => f.side === 'tp')
    const fps = fs.filter(f => f.side === 'fp')
    return {
      ceiling: entries.length,
      covered: new Set(tps.map(f => f.archetype)).size,
      realized: new Set(tps.filter(f => confirmed.has(f.id)).map(f => f.archetype)).size,
      tpFixtures: tps.length,
      tpConfirmed: tps.filter(f => confirmed.has(f.id)).length,
      tpAwaitingUnlock: tps.filter(f => !f.expectedCurrentConfirm).length,
      fpFixtures: fps.length,
      fpConfirmed: fps.filter(f => confirmed.has(f.id)).length,
    }
  }
  const phases = PHASES.map(phase => {
    const primitives = PRIMITIVES.filter(p => ledger.entries.some(e => e.targetPhase === phase && e.requiredPrimitive === p))
    return {
      phase, ...slice(ph => ph === phase),
      byPrimitive: Object.fromEntries(primitives.map(p => [p, slice((ph, pr) => ph === phase && pr === p)])),
    }
  })
  return { phases, overall: slice(() => true) }
}

const pct = (n: number, d: number): string => (d === 0 ? '-' : `${Math.round((100 * n) / d)}%`)

export function formatPhaseBreakdown(b: PhaseBreakdown): string[] {
  const header = ['phase', 'ceiling', 'covered', 'realized', 'realization', 'tp_confirmed', 'tp_awaiting_unlock', 'fp_confirmed']
  const row = (label: string, s: PhaseSliceStatus): string[] => [
    label, String(s.ceiling), String(s.covered), `${s.realized}/${s.ceiling}`, pct(s.realized, s.ceiling),
    `${s.tpConfirmed}/${s.tpFixtures}`, String(s.tpAwaitingUnlock), `${s.fpConfirmed}/${s.fpFixtures}`,
  ]
  const rows: string[][] = []
  for (const p of b.phases) {
    rows.push(row(`phase${p.phase}`, p))
    for (const [prim, s] of Object.entries(p.byPrimitive)) rows.push(row(`  ${prim}`, s))
  }
  rows.push(row('OVERALL', b.overall))
  const widths = header.map((h, i) => Math.max(h.length, ...rows.map(r => r[i]!.length)))
  const line = (cells: readonly string[]) => cells.map((c, i) => (i === 0 ? c.padEnd(widths[i]!) : c.padStart(widths[i]!))).join('  ')
  return [line(header), ...rows.map(line)]
}

function main(): void {
  const started = performance.now()
  const ledger = loadLedger()
  const fixtures = loadFixtures()
  const problems = [...validateLedger(ledger), ...validateFixtures(fixtures, ledger)]
  const kernel = createKernel()
  const verdicts = fixtures.map(f => replayFixture(f, kernel))
  const status = summarizeLedger(ledger, fixtures, verdicts)
  const breakdown = summarizePhases(ledger, fixtures, verdicts)
  const elapsedMs = Math.round(performance.now() - started)

  if (process.argv.includes('--json')) {
    console.log(JSON.stringify({ ...status, ...breakdown, problems, elapsedMs }))
  } else {
    const header = ['family', 'entries', 'kernel_ready', 'phase1', 'phase2', 'phase3', 'tp_fixtures', 'tp_confirmed']
    const rows = status.rows.map(r => [r.family, r.entries, r.existing, r.phase1, r.phase2, r.phase3, r.fixtures, r.realized].map(String))
    const total = (k: 'entries' | 'existing' | 'phase1' | 'phase2' | 'phase3' | 'fixtures' | 'realized') => String(status.rows.reduce((n, r) => n + r[k], 0))
    rows.push(['TOTAL', total('entries'), total('existing'), total('phase1'), total('phase2'), total('phase3'), total('fixtures'), total('realized')])
    const widths = header.map((h, i) => Math.max(h.length, ...rows.map(r => r[i]!.length)))
    const line = (cells: readonly string[]) => cells.map((c, i) => (i === 0 ? c.padEnd(widths[i]!) : c.padStart(widths[i]!))).join('  ')
    console.log(line(header))
    for (const r of rows) console.log(line(r))
    const c = status.ceilings
    console.log(`\nceilings (cumulative archetypes): kernel_ready=${c.kernelReady} phase1=${c.phase1} phase2=${c.phase2} phase3=${c.phase3} / ${ledger.entries.length}`)
    console.log('\nper-phase ceiling realization (archetypes realized / phase ceiling; fixtures confirmed / fixtures):')
    for (const l of formatPhaseBreakdown(breakdown)) console.log(l)
    console.log(`\nrealized: tp_confirmed=${status.tpRealized}/${status.tpFixtures} fp_confirmed=${status.fpConfirmed}/${status.fpFixtures} (${elapsedMs}ms, $0 LLM)`)
    for (const d of status.drift) console.log(`PROMOTE ${d.id}: expectedCurrentConfirm=${d.expected} but kernel confirmed=${d.actual}`)
    for (const p of problems) console.log(`INVALID ${p}`)
  }
  process.exitCode = problems.length > 0 || status.fpConfirmed > 0 ? 1 : 0
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main()
