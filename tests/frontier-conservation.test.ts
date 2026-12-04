/**
 * FrontierLedger conservation law (`src/server/engine/frontier-ledger.ts`): a synthetic 2,000-op multi-protocol
 * surface proves exact mass balance (discovered === queued + inFlight + resolved + physicallyTruncated +
 * droppedByArbitraryCap, per cell and in aggregate), permutation invariance across event interleavings, and
 * coverage monotonicity under forward transitions. Runs well under 5s.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import {
  boundedTake,
  FrontierConservationError,
  FrontierLedger,
  type FrontierItemKey,
} from '../src/server/engine/frontier-ledger.ts'

const OPS = 2_000
const LANES = ['authz', 'injection', 'ssrf', 'recon'] as const
const PROTOCOLS = ['rest', 'graphql', 'trpc', 'grpc', 'next-action'] as const
const SOURCES = ['openapi', 'crawl', 'static', 'har'] as const
const DRAW_GUARD = 'FRONTIER_DRAW_BYTES'
const LEGACY_CAP = 'legacy.endpoint_page'

type Event =
  | { op: 'discover'; id: string; key: FrontierItemKey }
  | { op: 'dispatch' | 'requeue' | 'probe' | 'truncate' | 'drop'; id: string }
  | { op: 'verdict'; id: string; confirmed: boolean }

type Fate = 'queued' | 'inFlight' | 'probed' | 'verdicted' | 'confirmed' | 'requeued-probed' | 'truncated' | 'dropped'

function mulberry32(seed: number): () => number {
  let a = seed >>> 0
  return () => {
    a = (a + 0x6d2b79f5) >>> 0
    let t = a
    t = Math.imul(t ^ (t >>> 15), t | 1)
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
    return ((t ^ (t >>> 14)) >>> 0) / 4_294_967_296
  }
}

interface Surface {
  readonly scripts: ReadonlyMap<string, readonly Event[]>
  readonly fates: ReadonlyMap<string, Fate>
  readonly keys: ReadonlyMap<string, FrontierItemKey>
}

/** Deterministic 2,000-op surface; truncation is decided by one physical `boundedTake` draw per protocol. */
function buildSurface(seed = 7): Surface {
  const rnd = mulberry32(seed)
  const keys = new Map<string, FrontierItemKey>()
  const sizes = new Map<string, number>()
  for (let i = 0; i < OPS; i++) {
    const id = `op-${i.toString().padStart(4, '0')}`
    keys.set(id, { lane: LANES[i % LANES.length]!, protocol: PROTOCOLS[Math.floor(rnd() * PROTOCOLS.length)]!, source: SOURCES[Math.floor(rnd() * SOURCES.length)]! })
    sizes.set(id, 50 + Math.floor(rnd() * 450))
  }
  const fates = new Map<string, Fate>()
  for (const protocol of PROTOCOLS) {
    const ids = [...keys].filter(([, k]) => k.protocol === protocol).map(([id]) => id)
    const budget = Math.floor(ids.reduce((s, id) => s + sizes.get(id)!, 0) * 0.85)
    const taken = boundedTake(ids, {
      guardId: DRAW_GUARD,
      maxBytes: budget,
      sizeOf: id => sizes.get(id)!,
      spill: tail => { for (const id of tail) fates.set(id, 'truncated') },
    })
    for (const id of taken) {
      const r = rnd()
      fates.set(id, r < 0.08 ? 'queued' : r < 0.14 ? 'inFlight' : r < 0.3 ? 'probed' : r < 0.6 ? 'verdicted' : r < 0.78 ? 'confirmed' : r < 0.92 ? 'requeued-probed' : 'dropped')
    }
  }
  const scripts = new Map<string, Event[]>()
  for (const [id, key] of keys) {
    const fate = fates.get(id)!
    const ev: Event[] = [{ op: 'discover', id, key }]
    if (fate === 'truncated') ev.push({ op: 'truncate', id })
    else if (fate === 'dropped') ev.push({ op: 'drop', id })
    else if (fate !== 'queued') {
      ev.push({ op: 'dispatch', id })
      if (fate === 'requeued-probed') ev.push({ op: 'requeue', id }, { op: 'dispatch', id }, { op: 'probe', id })
      if (fate === 'probed') ev.push({ op: 'probe', id })
      if (fate === 'verdicted') ev.push({ op: 'probe', id }, { op: 'verdict', id, confirmed: false })
      if (fate === 'confirmed') ev.push({ op: 'verdict', id, confirmed: true })
    }
    scripts.set(id, ev)
  }
  return { scripts, fates, keys }
}

/** Random interleaving that preserves each op's own event order (and shuffles discovery order). */
function interleave(scripts: ReadonlyMap<string, readonly Event[]>, seed: number): Event[] {
  const rnd = mulberry32(seed)
  const cursors = [...scripts.values()].map(s => ({ s, i: 0 }))
  const out: Event[] = []
  while (cursors.length > 0) {
    const j = Math.floor(rnd() * cursors.length)
    const c = cursors[j]!
    out.push(c.s[c.i++]!)
    if (c.i === c.s.length) {
      cursors[j] = cursors[cursors.length - 1]!
      cursors.pop()
    }
  }
  return out
}

function apply(ledger: FrontierLedger, e: Event): void {
  switch (e.op) {
    case 'discover': ledger.discover(e.id, e.key); break
    case 'dispatch': ledger.dispatch(e.id); break
    case 'requeue': ledger.requeue(e.id); break
    case 'probe': ledger.recordProbe(e.id); break
    case 'verdict': ledger.recordVerdict(e.id, { confirmed: e.confirmed }); break
    case 'truncate': ledger.truncate(e.id, DRAW_GUARD); break
    case 'drop': ledger.dropByArbitraryCap(e.id, LEGACY_CAP); break
  }
}

const SURFACE = buildSurface()

test('2,000-op multi-protocol surface: exact mass balance per cell, per protocol, and in aggregate', () => {
  const started = performance.now()
  const ledger = new FrontierLedger()
  const events = interleave(SURFACE.scripts, 1)
  events.forEach((e, i) => {
    apply(ledger, e)
    if (i % 97 === 0) ledger.assertConservation()
  })
  ledger.assertConservation()

  const tally = (...f: Fate[]): number => [...SURFACE.fates.values()].filter(x => f.includes(x)).length
  const snap = ledger.getCoverageSnapshot()
  assert.equal(snap.discoveredTotal, OPS)
  assert.deepEqual(snap.totals, {
    discovered: OPS,
    queued: tally('queued'),
    inFlight: tally('inFlight'),
    probed: tally('probed', 'verdicted', 'confirmed', 'requeued-probed'),
    verdicted: tally('verdicted', 'confirmed'),
    confirmed: tally('confirmed'),
    physicallyTruncated: tally('truncated'),
    droppedByArbitraryCap: tally('dropped'),
  })
  const t = snap.totals
  assert.equal(t.discovered, t.queued + t.inFlight + t.probed + t.physicallyTruncated + t.droppedByArbitraryCap, 'conservation law')
  assert.ok(t.physicallyTruncated > 0 && t.droppedByArbitraryCap > 0 && t.confirmed > 0, 'every bucket is exercised')
  assert.deepEqual(snap.physicallyTruncatedByGuard, { [DRAW_GUARD]: t.physicallyTruncated })
  assert.deepEqual(snap.droppedByArbitraryCapById, { [LEGACY_CAP]: t.droppedByArbitraryCap })
  assert.equal(snap.droppedByArbitraryCap, t.droppedByArbitraryCap)

  // Protocol and cell projections both sum back to the totals (no mass created or lost by grouping).
  assert.deepEqual(Object.keys(snap.byProtocol), [...PROTOCOLS].sort())
  const sum = (rows: Array<Record<string, number>>, k: string): number => rows.reduce((s, r) => s + r[k]!, 0)
  const cells = ledger.getCells()
  for (const k of Object.keys(t)) {
    assert.equal(sum(Object.values(snap.byProtocol) as unknown as Array<Record<string, number>>, k), t[k as keyof typeof t], `byProtocol ${k}`)
    assert.equal(sum(cells as unknown as Array<Record<string, number>>, k), t[k as keyof typeof t], `cells ${k}`)
  }
  for (const c of cells) assert.equal(c.discovered, c.queued + c.inFlight + c.probed + c.physicallyTruncated + c.droppedByArbitraryCap)

  assert.equal(snap.auditedPct, Math.round(((t.inFlight + t.probed) / OPS) * 10_000) / 100)
  assert.equal(snap.probedPct, Math.round((t.probed / OPS) * 10_000) / 100)
  assert.equal(snap.verifiedPct, Math.round((t.verdicted / OPS) * 10_000) / 100)
  assert.equal(snap.stopReason, null, 'items still queued / in flight: run not exhausted')
  assert.ok(snap.topUnreached.length > 0 && snap.topUnreached.length <= 10)
  for (let i = 1; i < snap.topUnreached.length; i++) assert.ok(snap.topUnreached[i - 1]!.unreached >= snap.topUnreached[i]!.unreached)
  assert.ok(performance.now() - started < 5_000, 'conservation stress stays under 5s')
})

test('permutation invariance: every interleaving of the same per-op scripts yields an identical snapshot', () => {
  const run = (seed: number): { snap: unknown; cells: unknown } => {
    const ledger = new FrontierLedger()
    for (const e of interleave(SURFACE.scripts, seed)) apply(ledger, e)
    ledger.assertConservation()
    return { snap: ledger.getCoverageSnapshot({ topUnreachedLimit: 50 }), cells: ledger.getCells() }
  }
  const reference = run(11)
  for (const seed of [12, 13, 14, 15]) assert.deepEqual(run(seed), reference, `interleaving seed ${seed}`)
  // Re-discovering an already-known id is an idempotent no-op (duplicate discovery from two sources).
  const ledger = new FrontierLedger()
  for (const e of interleave(SURFACE.scripts, 11)) {
    apply(ledger, e)
    if (e.op === 'discover') assert.equal(ledger.discover(e.id, e.key), false)
  }
  assert.deepEqual({ snap: ledger.getCoverageSnapshot({ topUnreachedLimit: 50 }), cells: ledger.getCells() }, reference)
})

test('coverage monotonicity: resolution coverage never decreases under forward transitions', () => {
  const ledger = new FrontierLedger()
  const events = interleave(SURFACE.scripts, 21)
  // Discovery first (fixed denominator), then the remaining work in interleaved order.
  for (const e of events) if (e.op === 'discover') apply(ledger, e)
  let prev = ledger.getCoverageSnapshot()
  assert.equal(prev.discoveredTotal, OPS)
  assert.equal(prev.probedPct, 0)
  for (const e of events) {
    if (e.op === 'discover') continue
    apply(ledger, e)
    const cur = ledger.getCoverageSnapshot({ topUnreachedLimit: 0 })
    assert.equal(cur.discoveredTotal, OPS)
    assert.ok(cur.probedPct >= prev.probedPct && cur.verifiedPct >= prev.verifiedPct, `${e.op} lowered resolution coverage`)
    assert.ok(cur.totals.confirmed >= prev.totals.confirmed && cur.totals.verdicted >= prev.totals.verdicted && cur.totals.probed >= prev.totals.probed)
    assert.ok(cur.totals.physicallyTruncated >= prev.totals.physicallyTruncated)
    // auditedPct only regresses on an explicit requeue (lost worker), by exactly one item.
    if (e.op === 'requeue') assert.equal(cur.totals.inFlight + cur.totals.probed, prev.totals.inFlight + prev.totals.probed - 1)
    else assert.ok(cur.auditedPct >= prev.auditedPct, `${e.op} lowered audited coverage`)
    prev = cur
  }
  ledger.assertConservation()
})

test('stop reason: running -> frontier_exhausted when nothing is queued or in flight; explicit stop wins', () => {
  const ledger = new FrontierLedger()
  assert.equal(ledger.getCoverageSnapshot().stopReason, null)
  ledger.discover('a', { lane: 'authz', protocol: 'rest', source: 'openapi' })
  ledger.discover('b', { lane: 'authz', protocol: 'rest', source: 'openapi' })
  assert.equal(ledger.getCoverageSnapshot().stopReason, null)
  ledger.dispatch('a')
  ledger.recordVerdict('a', { confirmed: true })
  ledger.truncate('b', DRAW_GUARD)
  const snap = ledger.getCoverageSnapshot()
  assert.equal(snap.stopReason, 'frontier_exhausted')
  assert.deepEqual(snap.topUnreached, [{ lane: 'authz', protocol: 'rest', source: 'openapi', unreached: 1 }])
  ledger.stop('budget_exhausted')
  assert.equal(ledger.getCoverageSnapshot().stopReason, 'budget_exhausted')
})

test('illegal transitions and malformed keys fail fast instead of silently losing mass', () => {
  const ledger = new FrontierLedger()
  const key = { lane: 'authz', protocol: 'rest', source: 'crawl' }
  assert.throws(() => ledger.dispatch('ghost'), FrontierConservationError)
  ledger.discover('x', key)
  assert.throws(() => ledger.discover('x', { ...key, protocol: 'graphql' }), /different lane\/protocol\/source/)
  assert.throws(() => ledger.recordProbe('x'), /illegal frontier transition.*queued -> probed/)
  assert.throws(() => ledger.truncate('x', 'bad guard id'), FrontierConservationError)
  assert.throws(() => ledger.discover('y', { ...key, lane: '' }), FrontierConservationError)
  ledger.dispatch('x')
  assert.throws(() => ledger.truncate('x', DRAW_GUARD), /inFlight -> truncated/, 'in-flight work cannot be truncated away')
  ledger.recordProbe('x')
  assert.throws(() => ledger.requeue('x'), FrontierConservationError)
  ledger.recordVerdict('x', { confirmed: false })
  assert.throws(() => ledger.recordVerdict('x', { confirmed: true }), FrontierConservationError, 'verdicts are final')
  ledger.assertConservation()
  assert.equal(ledger.stateOf('x'), 'verdicted')

  // Counter drift (a bookkeeping bug) is caught by the item recount.
  const cells = (ledger as unknown as { cells: Map<string, { queued: number }> }).cells
  for (const c of cells.values()) c.queued += 1
  assert.throws(() => ledger.assertConservation(), /frontier conservation violated[\s\S]*discovered 1 !== queued 1/)
})

test('boundedTake: strict physical byte bound, in-order prefix, tail spilled (never dropped)', () => {
  const items = ['aaaa', 'bbbb', 'cccc', 'dd']
  const spilled: string[][] = []
  const spill = (tail: readonly string[]): void => { spilled.push([...tail]) }
  assert.deepEqual(boundedTake(items, { guardId: DRAW_GUARD, maxBytes: 9, spill }), ['aaaa', 'bbbb'])
  assert.deepEqual(spilled, [['cccc', 'dd']], 'tail keeps order and includes items that would still fit after the cut')
  assert.deepEqual(boundedTake(items, { guardId: DRAW_GUARD, maxBytes: 14, spill }), items)
  assert.equal(spilled.length, 1, 'no spill call for an empty tail')
  assert.deepEqual(boundedTake(items, { guardId: DRAW_GUARD, spill }), items, 'no maxBytes = unbounded')
  assert.deepEqual(boundedTake(['é'], { guardId: DRAW_GUARD, maxBytes: 1, spill }), [], 'UTF-8 bytes, not UTF-16 units')
  assert.deepEqual(boundedTake([{ big: 'x'.repeat(100) }], { guardId: DRAW_GUARD, maxBytes: 10, spill: () => {} }), [], 'an oversize head item is spilled, not admitted')
  assert.throws(() => boundedTake(items, { guardId: DRAW_GUARD, maxBytes: Number.NaN, spill }), FrontierConservationError)
  assert.throws(() => boundedTake(items, { guardId: '', maxBytes: 1, spill }), FrontierConservationError)

  const ledger = new FrontierLedger()
  for (const id of items) ledger.discover(id, { lane: 'recon', protocol: 'rest', source: 'har' })
  const taken = boundedTake(items, { guardId: DRAW_GUARD, maxBytes: 8, spill: ledger.spillTo(DRAW_GUARD, (s: string) => s) })
  for (const id of taken) ledger.dispatch(id)
  ledger.assertConservation()
  assert.deepEqual(ledger.getCoverageSnapshot().physicallyTruncatedByGuard, { [DRAW_GUARD]: 2 })
})
