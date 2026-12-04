#!/usr/bin/env node
/**
 * Recall v11 ledger status — stage-bitmask ceiling vs realized kernel confirmations, at $0 LLM in < 2s.
 *
 *   node scripts/v11-ledger-status.ts [--json]      (or `npx tsx scripts/v11-ledger-status.ts` where tsx is installed)
 *
 * Replays every golden transcript fixture (`tests/parity/golden-oss-transcripts/fixtures/`) through the real
 * synchronous kernel and prints, per ledger family, the archetype count, kernel-ready (`existing`) count, phase
 * targets, TP fixtures and how many of them the kernel confirms today. Exit 1 when the ledger/fixtures are invalid
 * or any clean-twin fp fixture confirms; TP drift (a Move unlocked a fixture) is printed as a promotion prompt.
 */
import { createKernel } from '../src/server/kernel/index.ts'
import {
  loadFixtures, loadLedger, replayFixture, summarizeLedger, validateFixtures, validateLedger,
} from './lib/golden-kernel-corpus.ts'

const started = performance.now()
const ledger = loadLedger()
const fixtures = loadFixtures()
const problems = [...validateLedger(ledger), ...validateFixtures(fixtures, ledger)]
const kernel = createKernel()
const status = summarizeLedger(ledger, fixtures, fixtures.map(f => replayFixture(f, kernel)))
const elapsedMs = Math.round(performance.now() - started)

if (process.argv.includes('--json')) {
  console.log(JSON.stringify({ ...status, problems, elapsedMs }))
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
  console.log(`realized: tp_confirmed=${status.tpRealized}/${status.tpFixtures} fp_confirmed=${status.fpConfirmed}/${status.fpFixtures} (${elapsedMs}ms, $0 LLM)`)
  for (const d of status.drift) console.log(`PROMOTE ${d.id}: expectedCurrentConfirm=${d.expected} but kernel confirmed=${d.actual}`)
  for (const p of problems) console.log(`INVALID ${p}`)
}
process.exitCode = problems.length > 0 || status.fpConfirmed > 0 ? 1 : 0
