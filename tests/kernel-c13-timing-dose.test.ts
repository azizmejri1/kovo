// @kernel
/**
 * Kernel zero-FP fortress for the pure multi-dose `timing_dose` custody oracle: interleaved randomized dose
 * trials, Mann-Whitney U per dose vs baseline, and an OLS dose-response fit. Runs every
 * `tests/parity/corpus/c13-fp-timing-*.json` `c13TimingPins` entry (rejecting FP variants + confirming
 * clean twins) against the real oracle, plus inline TP / FP / malformed-input guards.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  evaluateTimingDose,
  type TimingDoseInput,
  type TimingDoseTrial,
} from '../src/server/kernel/oracles/timing-dose.ts'

const ORACLE_FILE = 'src/server/kernel/oracles/timing-dose.ts'
const CORPUS_DIR = join(
  resolve(dirname(fileURLToPath(import.meta.url)), '..'),
  'tests',
  'parity',
  'corpus',
)

interface TimingPin {
  id: string
  side: 'fp' | 'tp'
  oracle: 'timing_dose'
  input: TimingDoseInput
  expected: { confirmed: boolean; reasonCode: string }
}
interface C13Case {
  id: string
  side: string
  expected: { confirmed: boolean }
  covers: { files: string[] }
  paths: Record<string, boolean>
  c13TimingPins: TimingPin[]
}

const cases: C13Case[] = readdirSync(CORPUS_DIR)
  .filter(f => f.startsWith('c13-fp-timing-') && f.endsWith('.json'))
  .sort()
  .map(f => JSON.parse(readFileSync(join(CORPUS_DIR, f), 'utf8')) as C13Case)

const PERMS = [
  [0, 2, 4],
  [4, 0, 2],
  [2, 4, 0],
  [0, 4, 2],
  [2, 0, 4],
  [4, 2, 0],
]
const JITTER = [3, 17, 9, 24, 6, 13, 21, 1, 15, 11, 19, 4, 8, 23, 2, 16, 10, 14]
type Latency = (dose: number, pos: number, occurrence: number) => number
function build(rounds: number, lat: Latency, perms: number[][] = PERMS): TimingDoseTrial[] {
  const out: TimingDoseTrial[] = []
  const occ = new Map<number, number>()
  for (let r = 0; r < rounds; r += 1) {
    for (const d of perms[r % perms.length]!) {
      const pos = out.length
      const k = occ.get(d) ?? 0
      occ.set(d, k + 1)
      out.push({ seq: pos + 1, doseSeconds: d, latencyMs: Math.round(lat(d, pos, k)) })
    }
  }
  return out
}
const linear =
  (slope = 0.97): Latency =>
  (d, p) =>
    38 + d * 1000 * slope + JITTER[p % 18]!
const bySamples = (s: Record<number, number[]>) => build(6, (d, _p, k) => s[d]![k]!)
const sleep = (trials: TimingDoseTrial[], mechanism = 'pg_sleep'): TimingDoseInput => ({
  mechanism,
  trials,
})
const code = (input: unknown) => evaluateTimingDose(input as TimingDoseInput).reasonCode

describe('c13 timing-dose corpus pins (@kernel)', () => {
  it('ships >= 4 rejecting FP corpus cases, each with FP variants and a confirming clean twin', () => {
    assert.ok(cases.length >= 4, `expected >= 4 c13-fp-timing cases, found ${cases.length}`)
    for (const c of cases) {
      assert.equal(c.side, 'fp', c.id)
      assert.equal(c.expected.confirmed, false, c.id)
      assert.ok(c.covers.files.includes(ORACLE_FILE), c.id)
      assert.ok(Object.values(c.paths).filter(Boolean).length >= 2, `${c.id}: >= 2 entry points`)
      assert.ok(
        c.c13TimingPins.some(p => p.side === 'fp' && !p.expected.confirmed),
        `${c.id}: FP pin`,
      )
      assert.ok(
        c.c13TimingPins.some(p => p.side === 'tp' && p.expected.confirmed),
        `${c.id}: twin`,
      )
    }
    const ids = cases.flatMap(c => c.c13TimingPins.map(p => p.id))
    assert.equal(new Set(ids).size, ids.length, 'pin ids are unique')
  })

  for (const c of cases) {
    for (const p of c.c13TimingPins) {
      it(`${c.id} :: ${p.side.toUpperCase()} ${p.id}`, () => {
        const v = evaluateTimingDose(p.input)
        assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.reasonCode} (${v.reason})`)
        assert.equal(v.reasonCode, p.expected.reasonCode, p.id)
        assert.ok(Object.isFrozen(v) && Object.isFrozen(v.evidence) && Object.isFrozen(v.needs))
      })
    }
  }
})

describe('timing-dose oracle (@kernel)', () => {
  it('confirms clean interleaved linear sleep trials with exact MWU and a near-unit slope', () => {
    const v = evaluateTimingDose(sleep(build(6, linear())))
    assert.equal(v.confirmed, true, v.reason)
    assert.equal(v.reasonCode, 'timing_dose_confirmed')
    assert.deepEqual(v.needs, [])
    const ev = v.evidence as { slope: number; r2: number; pValues: number[]; mwuMethods: string[] }
    assert.ok(ev.slope > 0.9 && ev.slope < 1.05, `slope ${ev.slope}`)
    assert.ok(ev.r2 > 0.99)
    assert.ok(ev.pValues.every(p => p < 0.01))
    assert.deepEqual(ev.mwuMethods, ['exact', 'exact'])
  })

  it('is order-of-array independent (sorts by host seq) and deterministic', () => {
    const trials = build(6, linear())
    const a = evaluateTimingDose(sleep(trials))
    const b = evaluateTimingDose(sleep([...trials].reverse()))
    assert.deepEqual(a, b)
  })

  it('confirms with 4 doses and more samples (normal approximation path with ties)', () => {
    const perms = [
      [0, 1, 2, 3],
      [3, 0, 2, 1],
      [2, 3, 1, 0],
      [1, 2, 0, 3],
    ]
    const v = evaluateTimingDose(sleep(build(24, (d, p) => 40 + d * 1000 + (p % 5) * 10, perms)))
    assert.equal(v.reasonCode, 'timing_dose_confirmed', v.reason)
  })

  it('rejects tarpit wall-clock drift even when a real dose effect rides on top', () => {
    assert.equal(code(sleep(build(6, (_d, p) => 40 + p * 380))), 'timing_dose_baseline_drift')
    const both = build(6, (d, p) => 40 + d * 950 + p * 120)
    assert.equal(code(sleep(both)), 'timing_dose_baseline_drift')
  })

  it('tolerates a tiny monotonic baseline creep below the drift floor', () => {
    assert.equal(code(sleep(build(6, (d, p) => 40 + d * 970 + p))), 'timing_dose_confirmed')
  })

  it('rejects bimodal GC-pause spikes that bend the dose-response (R² < 0.85)', () => {
    const v = evaluateTimingDose(
      sleep(
        bySamples({
          0: [52, 38, 45, 60, 41, 45],
          2: [3650, 2030, 3760, 3700, 2060, 3820],
          4: [3990, 4010, 3970, 4060, 3940, 4020],
        }),
      ),
    )
    assert.equal(v.reasonCode, 'timing_dose_poor_linear_fit')
    assert.ok((v.evidence as { r2: number }).r2 < 0.85)
  })

  it('rejects non-monotonic noisy medians', () => {
    const s = { 0: [44, 47, 39, 51, 42, 46], 2: [2480, 2710, 2550, 2650, 2590, 2620] }
    const v = sleep(bySamples({ ...s, 4: [2210, 2390, 2280, 2330, 2260, 2350] }))
    assert.equal(code(v), 'timing_dose_non_monotonic_medians')
  })

  it('bans sqlite_randomblob and other CPU-bound busy-wait mechanisms; unknown mechanisms fail closed', () => {
    const trials = build(6, linear())
    assert.equal(code(sleep(trials, 'sqlite_randomblob')), 'timing_dose_mechanism_banned')
    assert.equal(code(sleep(trials, ' SQLITE_RANDOMBLOB ')), 'timing_dose_mechanism_banned')
    assert.equal(code(sleep(trials, 'mysql_benchmark')), 'timing_dose_mechanism_banned')
    assert.equal(code(sleep(trials, 'mystery_delay')), 'timing_dose_mechanism_unknown')
    assert.equal(code({ trials }), 'timing_dose_mechanism_unknown')
  })

  it('rejects single-shot and under-sampled trials', () => {
    assert.equal(code(sleep(build(1, linear()))), 'timing_dose_insufficient_samples')
    assert.equal(code(sleep(build(5, linear()))), 'timing_dose_insufficient_samples')
  })

  it('rejects fewer than 3 doses and a missing zero-dose baseline', () => {
    const two = build(6, linear(), [
      [0, 4],
      [4, 0],
    ])
    assert.equal(code(sleep(two)), 'timing_dose_insufficient_doses')
    const noZero = build(6, linear()).map(t => ({ ...t, doseSeconds: t.doseSeconds + 1 }))
    assert.equal(code(sleep(noZero)), 'timing_dose_missing_zero_baseline')
  })

  it('rejects sequential dose blocks and front-loaded dose halves', () => {
    const blocks = build(6, linear())
      .sort((a, b) => a.doseSeconds - b.doseSeconds || a.seq - b.seq)
      .map((t, i) => ({ ...t, seq: i + 1 }))
    assert.equal(code(sleep(blocks)), 'timing_dose_non_interleaved_order')
    // Runs <= 2 and 6 samples per dose, but the 4s dose lives almost entirely in the first half.
    const skew = [[4, 0, 4, 2, 4, 0, 4, 2, 4, 0, 2, 0, 2, 4, 0, 2, 0, 2]]
    const ft = build(1, linear(), skew)
    assert.equal(code(sleep(ft)), 'timing_dose_non_interleaved_order')
  })

  it('R3-05 FP: a strictly periodic schedule aliased onto round-robin backends never confirms', () => {
    // 3 backends (fast / medium / slow) in round-robin; dose order cycles with period 3 -> perfect aliasing.
    const backend = (p: number) => 38 + (p % 3) * 52 + JITTER[p % 18]! / 6
    for (const perm of [[0, 0.05, 0.1]]) {
      const v = evaluateTimingDose(sleep(build(6, (_d, p) => backend(p), [perm])))
      assert.equal(v.reasonCode, 'timing_dose_non_interleaved_order', v.reason)
      assert.equal(v.evidence.period, 3)
    }
    // Same aliasing at period 6 (two-cycle pattern over 6 backends).
    const six = build(6, (_d, p) => 38 + (p % 6) * 26, [[0, 0.05, 0.1, 0.05, 0.1, 0]])
    assert.equal(code(sleep(six)), 'timing_dose_non_interleaved_order')
  })

  it('rejects overlapping distributions with p >= 0.01', () => {
    const v = evaluateTimingDose(
      sleep(
        bySamples({
          0: [900, 30, 2600, 60, 2500, 1100],
          2: [100, 200, 2900, 3100, 3300, 3400],
          4: [150, 300, 4900, 5100, 5300, 5400],
        }),
      ),
    )
    assert.equal(v.reasonCode, 'timing_dose_not_significant')
  })

  it('rejects slopes outside the realistic band (too shallow / amplified)', () => {
    assert.equal(code(sleep(build(6, linear(0.3)))), 'timing_dose_slope_out_of_bounds')
    assert.equal(code(sleep(build(6, linear(3)))), 'timing_dose_slope_out_of_bounds')
  })

  it('fails closed on malformed input and enforces physical bounds', () => {
    const ok = build(6, linear())
    assert.equal(code(null), 'timing_dose_malformed_input')
    assert.equal(code({ mechanism: 'pg_sleep', trials: 'x' }), 'timing_dose_malformed_input')
    const dup = ok.map((t, i) => (i === 1 ? { ...t, seq: ok[0]!.seq } : t))
    assert.equal(code(sleep(dup)), 'timing_dose_malformed_input')
    const nan = ok.map((t, i) => (i === 2 ? { ...t, latencyMs: Number.NaN } : t))
    assert.equal(code(sleep(nan)), 'timing_dose_malformed_input')
    const neg = ok.map((t, i) => (i === 3 ? { ...t, doseSeconds: -2 } : t))
    assert.equal(code(sleep(neg)), 'timing_dose_malformed_input')
    const frac = ok.map((t, i) => (i === 4 ? { ...t, seq: 1.5 } : t))
    assert.equal(code(sleep(frac)), 'timing_dose_malformed_input')
    const huge = Array.from({ length: 257 }, (_, i) => ({ seq: i, doseSeconds: 0, latencyMs: 1 }))
    assert.equal(code(sleep(huge)), 'timing_dose_sample_cap_exceeded')
  })

  it('statistics match closed-form values (exact MWU 1/C(12,6), OLS slope and R² over medians)', () => {
    const tp = evaluateTimingDose(sleep(build(6, linear()))).evidence as { pValues: number[] }
    for (const p of tp.pValues) assert.ok(Math.abs(p - 1 / 924) < 1e-12, `exact p ${p}`)
    const gc = evaluateTimingDose(
      sleep(
        bySamples({
          0: [52, 38, 45, 60, 41, 45],
          2: [3650, 2030, 3760, 3700, 2060, 3820],
          4: [3990, 4010, 3970, 4060, 3940, 4020],
        }),
      ),
    ).evidence as { mediansMs: number[]; slope: number; r2: number }
    assert.deepEqual(gc.mediansMs, [45, 3675, 4000])
    assert.ok(Math.abs(gc.slope - (4000 - 45) / 4000) < 1e-12)
    // Three equally spaced points: SSres = curvature² / 6.
    const [y0, y1, y2] = gc.mediansMs as [number, number, number]
    const mean = (y0 + y1 + y2) / 3
    const ssTot = (y0 - mean) ** 2 + (y1 - mean) ** 2 + (y2 - mean) ** 2
    assert.ok(Math.abs(gc.r2 - (1 - (y0 - 2 * y1 + y2) ** 2 / 6 / ssTot)) < 1e-9)
  })
})
