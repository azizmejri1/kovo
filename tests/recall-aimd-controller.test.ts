/**
 * Unit tests for scripts/lib/recall-aimd-controller.mjs: Linux PSI parsing, per-node pressure
 * isolation (one hot node blocks only itself), AIMD multiplicative decrease on rate-limit /
 * `<synthetic>` handoff bursts, cooldown hold, and additive ramp-up capped at the hard cap.
 */
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const aimd = await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'recall-aimd-controller.mjs')).href
)

const T0 = 1_800_000_000_000
const MIN = 60_000

const healthy = (name: string, extra: Record<string, unknown> = {}) => ({
  name,
  freeRamGB: 64,
  psiMemSomeAvg10: 0.5,
  psiCpuSomeAvg10: 5,
  load1: 4,
  cores: 16,
  recentOomKills: 0,
  activeGate: false,
  ...extra,
})

describe('recall-aimd: parseLinuxPsi', () => {
  it('parses the some avg10 float from memory and cpu pressure files', () => {
    const mem =
      'some avg10=12.34 avg60=8.00 avg300=2.10 total=123456\nfull avg10=1.00 avg60=0.50 avg300=0.10 total=999\n'
    assert.equal(aimd.parseLinuxPsi(mem), 12.34)
    assert.equal(aimd.parseLinuxPsi('some avg10=0.00 avg60=0.00 avg300=0.00 total=0'), 0)
    assert.equal(
      aimd.parseLinuxPsi(
        'full avg10=3.00 avg60=0 avg300=0 total=1\nsome avg10=7 avg60=0 avg300=0 total=1',
      ),
      7,
    )
  })

  it('returns null for missing or malformed input', () => {
    for (const bad of [
      undefined,
      null,
      '',
      42,
      'full avg10=1.00 avg60=0 avg300=0 total=1',
      'some avg10=abc avg60=1',
      'garbage',
    ]) {
      assert.equal(aimd.parseLinuxPsi(bad), null, `input ${String(bad)}`)
    }
  })
})

describe('recall-aimd: evaluateNodeHealth', () => {
  it('marks a calm node eligible', () => {
    assert.deepEqual(aimd.evaluateNodeHealth(healthy('local')), { eligible: true, reasons: [] })
  })

  it('reports each physical pressure signal with its reason code', () => {
    const cases: Array<[Record<string, unknown>, string]> = [
      [{ freeRamGB: 9.9 }, 'low_ram'],
      [{ psiMemSomeAvg10: 15 }, 'mem_psi'],
      [{ psiCpuSomeAvg10: 60 }, 'cpu_psi'],
      [{ load1: 20, cores: 16 }, 'high_load'],
      [{ recentOomKills: 1 }, 'oom_kill'],
      [{ activeGate: true }, 'gate_shield'],
    ]
    for (const [extra, reason] of cases) {
      assert.deepEqual(
        aimd.evaluateNodeHealth(healthy('n', extra)),
        { eligible: false, reasons: [reason] },
        reason,
      )
    }
  })

  it('honors threshold overrides and accumulates multiple reasons', () => {
    const node = healthy('n', { freeRamGB: 12, load1: 18 })
    assert.equal(aimd.evaluateNodeHealth(node).eligible, true)
    assert.deepEqual(
      aimd.evaluateNodeHealth(node, { minFreeRamGB: 16, maxLoadFactor: 1 }).reasons,
      ['low_ram', 'high_load'],
    )
  })

  it('skips unknown PSI metrics but fails closed on missing or unreachable nodes', () => {
    assert.equal(
      aimd.evaluateNodeHealth(healthy('mac', { psiMemSomeAvg10: null, psiCpuSomeAvg10: undefined }))
        .eligible,
      true,
    )
    assert.deepEqual(aimd.evaluateNodeHealth(null), { eligible: false, reasons: ['no_metrics'] })
    assert.deepEqual(aimd.evaluateNodeHealth(healthy('w', { reachable: false })).reasons, [
      'unreachable',
    ])
  })
})

describe('recall-aimd: computeDynamicSlotBudget node isolation', () => {
  it('one hot node blocks only itself while the other nodes stay eligible', () => {
    const state = aimd.createInitialAimdState(T0)
    for (const [extra, reason] of [
      [{ freeRamGB: 2 }, 'low_ram'],
      [{ psiMemSomeAvg10: 40 }, 'mem_psi'],
      [{ psiCpuSomeAvg10: 90 }, 'cpu_psi'],
      [{ load1: 64 }, 'high_load'],
      [{ recentOomKills: 3 }, 'oom_kill'],
      [{ activeGate: true }, 'gate_shield'],
    ] as Array<[Record<string, unknown>, string]>) {
      const budget = aimd.computeDynamicSlotBudget({
        nodes: [healthy('local'), healthy('kovo-worker-1', extra), healthy('kovo-worker-2')],
        runningCount: 10,
        aimdState: state,
        nowMs: T0,
      })
      assert.deepEqual(budget.eligibleNodes, ['local', 'kovo-worker-2'], reason)
      assert.deepEqual(budget.blockedNodes, [{ name: 'kovo-worker-1', reasons: [reason] }], reason)
      assert.equal(budget.allowedNewSpawns, 22, reason)
      assert.equal(budget.effectiveLimit, 32)
      assert.equal(budget.backoffActive, false)
      assert.equal(budget.reason, 'ok')
    }
  })

  it('allows zero spawns when every node is blocked, and reports at_capacity at the limit', () => {
    const state = aimd.createInitialAimdState(T0)
    const blocked = aimd.computeDynamicSlotBudget({
      nodes: [healthy('local', { activeGate: true }), healthy('kovo-worker-1', { freeRamGB: 1 })],
      runningCount: 0,
      aimdState: state,
      nowMs: T0,
    })
    assert.equal(blocked.allowedNewSpawns, 0)
    assert.equal(blocked.reason, 'no_eligible_nodes')
    const full = aimd.computeDynamicSlotBudget({
      nodes: [healthy('local')],
      runningCount: 40,
      aimdState: state,
      nowMs: T0,
    })
    assert.equal(full.allowedNewSpawns, 0)
    assert.equal(full.reason, 'at_capacity')
  })

  it('never exceeds the hard cap even with a larger cwnd', () => {
    const budget = aimd.computeDynamicSlotBudget({
      nodes: [healthy('local')],
      runningCount: 0,
      aimdState: { ...aimd.createInitialAimdState(T0), cwnd: 500 },
      nowMs: T0,
    })
    assert.equal(budget.effectiveLimit, aimd.HARD_MAX_CONCURRENT)
    assert.equal(aimd.HARD_MAX_CONCURRENT, 32)
    const tighter = aimd.computeDynamicSlotBudget({
      nodes: [healthy('local')],
      runningCount: 3,
      aimdState: aimd.createInitialAimdState(T0),
      nowMs: T0,
      opts: { hardCap: 8 },
    })
    assert.equal(tighter.effectiveLimit, 8)
    assert.equal(tighter.allowedNewSpawns, 5)
  })
})

describe('recall-aimd: updateAimdState', () => {
  it('starts at the documented initial state', () => {
    assert.deepEqual(aimd.updateAimdState(null, [], T0), {
      cwnd: 32,
      hardCap: 32,
      cooldownUntilMs: 0,
      lastCleanIncreaseMs: T0,
      recentRateLimits: [],
    })
  })

  it('classifies 429 / 529 / <synthetic> handoffs as congestion and ignores other events', () => {
    assert.equal(aimd.isRateLimitEvent(429), true)
    assert.equal(aimd.isRateLimitEvent('529'), true)
    assert.equal(aimd.isRateLimitEvent('model-mismatch:assistant:<synthetic>'), true)
    assert.equal(aimd.isRateLimitEvent({ status: 429, atMs: T0 }), true)
    assert.equal(aimd.isRateLimitEvent(500), false)
    assert.equal(aimd.isRateLimitEvent('4290'), false)
    assert.equal(aimd.isRateLimitEvent(null), false)
  })

  it('does not decrease on a single rate-limit event', () => {
    const s = aimd.updateAimdState(null, [429], T0)
    assert.equal(s.cwnd, 32)
    assert.equal(s.cooldownUntilMs, 0)
    assert.deepEqual(s.recentRateLimits, [T0])
  })

  it('halves 32 -> 16 -> 8 on >= 2 events inside the 5-minute window, holding during cooldown', () => {
    let s = aimd.updateAimdState(null, [{ status: 429, atMs: T0 - 4 * MIN }], T0)
    assert.equal(s.cwnd, 32)
    s = aimd.updateAimdState(s, ['model-mismatch:assistant:<synthetic>'], T0)
    assert.equal(s.cwnd, 16)
    assert.equal(s.cooldownUntilMs, T0 + MIN)
    assert.deepEqual(s.recentRateLimits, [])

    // Cooldown active: more congestion is recorded but neither decreases nor increases.
    s = aimd.updateAimdState(s, [529, 429], T0 + 30_000)
    assert.equal(s.cwnd, 16)
    assert.equal(s.cooldownUntilMs, T0 + MIN)
    assert.equal(s.recentRateLimits.length, 2)
    const held = aimd.computeDynamicSlotBudget({
      nodes: [healthy('local')],
      runningCount: 0,
      aimdState: s,
      nowMs: T0 + 30_000,
    })
    assert.equal(held.allowedNewSpawns, 0)
    assert.equal(held.backoffActive, true)
    assert.equal(held.reason, 'aimd_cooldown')

    // Cooldown expires with the burst still inside the window -> next halving.
    s = aimd.updateAimdState(s, [], T0 + MIN)
    assert.equal(s.cwnd, 8)
    assert.equal(s.cooldownUntilMs, T0 + 2 * MIN)
  })

  it('ignores events older than the 5-minute sliding window', () => {
    const s = aimd.updateAimdState(
      null,
      [
        { status: 429, atMs: T0 - 6 * MIN },
        { status: 429, atMs: T0 },
      ],
      T0,
    )
    assert.equal(s.cwnd, 32)
    assert.deepEqual(s.recentRateLimits, [T0])
  })

  it('never decreases below 2', () => {
    let s = { ...aimd.createInitialAimdState(T0), cwnd: 3 }
    s = aimd.updateAimdState(s, [429, 429], T0)
    assert.equal(s.cwnd, 2)
    s = aimd.updateAimdState(s, [429, 429], T0 + 2 * MIN)
    assert.equal(s.cwnd, 2)
  })

  it('ramps up +2 per clean 60s after cooldown, capped at the hard cap', () => {
    let s = aimd.updateAimdState(null, [429, 429], T0)
    assert.equal(s.cwnd, 16)
    s = aimd.updateAimdState(s, [], T0 + 59_999)
    assert.equal(s.cwnd, 16)
    s = aimd.updateAimdState(s, [], T0 + MIN)
    assert.equal(s.cwnd, 18)
    s = aimd.updateAimdState(s, [], T0 + MIN + 30_000)
    assert.equal(s.cwnd, 18, 'no increase before another clean 60s')
    let now = T0 + MIN
    for (let i = 0; i < 20; i++) {
      now += MIN
      s = aimd.updateAimdState(s, [], now)
    }
    assert.equal(s.cwnd, 32)
    const budget = aimd.computeDynamicSlotBudget({
      nodes: [healthy('local')],
      runningCount: 0,
      aimdState: s,
      nowMs: now,
    })
    assert.equal(budget.allowedNewSpawns, 32)
  })

  it('withholds the increase when a rate-limit event landed in the last 60s', () => {
    let s = aimd.updateAimdState(null, [429, 429], T0)
    s = aimd.updateAimdState(s, [{ status: 429, atMs: T0 + MIN + 10_000 }], T0 + MIN + 20_000)
    assert.equal(s.cwnd, 16)
    s = aimd.updateAimdState(s, [], T0 + 2 * MIN + 20_000)
    assert.equal(s.cwnd, 18)
  })

  it('fails fast on invalid hard caps and non-finite clocks', () => {
    assert.throws(() => aimd.updateAimdState(null, [], T0, { hardCap: 0 }), RangeError)
    assert.throws(() => aimd.updateAimdState(null, [], Number.NaN), RangeError)
    assert.throws(
      () =>
        aimd.computeDynamicSlotBudget({ nodes: [], runningCount: 0, aimdState: null, nowMs: T0 }),
      TypeError,
    )
  })
})
