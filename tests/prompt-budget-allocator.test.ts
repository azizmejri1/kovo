/**
 * Priority-ranked prompt budget allocator (`allocatePromptBudget`): a seeded 1,000-profile property sweep over random
 * lane mixes, budgets, and cost models (Σ allocated <= budget, P0 lanes never trimmed, zero silent drops, one
 * structured telemetry event per allocation), plus the two production consumers — the T=0 Architecture Map built by
 * `buildAppKnowledgeIndex` and the live `SwarmBlackboard.renderDigest`. Hermetic, < 1s.
 */
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { buildAppKnowledgeIndex } from '../src/server/engine/app-knowledge-index.ts'
import {
  allocatePromptBudget,
  estimatePromptTokens,
  P0_PROMPT_LANES,
  PROMPT_BUDGET_ALLOCATED_EVENT,
  PromptBudgetOverflowError,
  promptLanePriority,
  promptLineChars,
  type PromptBudgetAllocatedEvent,
  type PromptLane,
} from '../src/server/engine/prompt-budget.ts'
import type { GridRoute } from '../src/server/engine/proxy-grid.ts'
import {
  SwarmBlackboard,
  type SwarmBlackboardEvent,
} from '../src/server/engine/swarm-blackboard.ts'

/** Deterministic PRNG (mulberry32) so every profile is reproducible from its seed. */
function rng(seed: number): () => number {
  let a = seed >>> 0
  return () => {
    a = (a + 0x6d2b79f5) >>> 0
    let t = a
    t = Math.imul(t ^ (t >>> 15), t | 1)
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
    return ((t ^ (t >>> 14)) >>> 0) / 4_294_967_296
  }
}

const ALPHABET = 'abcdefghijklmnopqrstuvwxyz0123456789 /:_-'

function randomProfile(seed: number): { budget: number; lanes: PromptLane[]; chars: boolean } {
  const r = rng(seed)
  const int = (lo: number, hi: number): number => lo + Math.floor(r() * (hi - lo + 1))
  const text = (len: number): string =>
    Array.from({ length: len }, () => ALPHABET[int(0, ALPHABET.length - 1)]).join('')
  const lanes: PromptLane[] = []
  for (const id of P0_PROMPT_LANES) {
    if (r() < 0.45)
      lanes.push({ id, items: Array.from({ length: int(0, 3) }, () => text(int(1, 60))) })
  }
  const lower = int(0, 7)
  for (let i = 0; i < lower; i += 1) {
    const items = Array.from({ length: int(0, 40) }, () => text(int(1, 220)))
    lanes.push({
      id: `lane_${i}`,
      priority: ([1, 2, 3] as const)[int(0, 2)],
      ...(r() < 0.6 ? { header: `## lane ${i} (${items.length})` } : {}),
      ...(r() < 0.4 ? { reach: `repo_search kinds [lane_${i}]` } : {}),
      items,
    })
  }
  // Shuffle so P0 lanes are not always first in render order.
  for (let i = lanes.length - 1; i > 0; i -= 1) {
    const j = int(0, i)
    ;[lanes[i], lanes[j]] = [lanes[j]!, lanes[i]!]
  }
  const chars = r() < 0.5
  const scale = chars ? 1 : 0.25
  const budget = Math.floor(
    [int(0, 200), int(200, 1_500), int(1_500, 8_000), int(8_000, 60_000)][int(0, 3)]! * scale,
  )
  return { budget, lanes, chars }
}

describe('allocatePromptBudget property sweep (1,000 seeded profiles)', () => {
  it('keeps Σ allocated <= budget, never trims P0, and accounts for every dropped item', () => {
    let allocations = 0
    let overflows = 0
    let trimmedLanes = 0
    let omittedLanes = 0
    for (let seed = 1; seed <= 1_000; seed += 1) {
      const { budget, lanes, chars } = randomProfile(seed)
      const cost = chars ? promptLineChars : estimatePromptTokens
      const events: PromptBudgetAllocatedEvent[] = []
      const sum = (lines: readonly string[]): number => lines.reduce((n, l) => n + cost(l), 0)
      const p0Requested = lanes
        .filter(l => promptLanePriority(l) === 0 && l.items.length > 0)
        .reduce((n, l) => n + sum([...(l.header ? [l.header] : []), ...l.items]), 0)
      let allocation
      try {
        allocation = allocatePromptBudget(budget, lanes, {
          surface: 'property',
          cost,
          onAllocated: e => events.push(e),
        })
      } catch (err) {
        assert.ok(err instanceof PromptBudgetOverflowError, `seed ${seed}: typed overflow only`)
        assert.ok(
          err.required > budget && err.required >= p0Requested,
          `seed ${seed}: overflow is real`,
        )
        assert.equal(events.length, 0, `seed ${seed}: no telemetry for a refused allocation`)
        overflows += 1
        continue
      }
      allocations += 1
      const ctx = `seed ${seed} (budget ${budget}, ${chars ? 'chars' : 'tokens'})`
      // Σ lanes <= budget: per-lane accounting, the rendered text, and (char cost) the exact string length.
      assert.ok(allocation.allocated <= budget, ctx)
      const textLines = allocation.text === '' ? [] : allocation.text.split('\n')
      assert.equal(sum(textLines), allocation.allocated, ctx)
      if (chars) assert.ok(allocation.text.length <= budget, ctx)
      assert.equal(allocation.lanes.length, lanes.length, ctx)
      let omittedItems = 0
      for (const [i, lane] of allocation.lanes.entries()) {
        const input = lanes[i]!
        assert.equal(lane.id, input.id, ctx)
        assert.equal(lane.keptItems + lane.omittedItems, input.items.length, ctx)
        // Kept items are always a ranked prefix of the lane, rendered after its header.
        const body = lane.lines.filter(l => l !== input.header && l !== lane.notice)
        assert.deepEqual(body, input.items.slice(0, lane.keptItems), ctx)
        if (lane.priority === 0) {
          assert.equal(lane.status, 'full', `${ctx}: P0 ${lane.id} never trimmed`)
          assert.equal(lane.omittedItems, 0, ctx)
        }
        if (lane.status === 'trimmed') {
          trimmedLanes += 1
          assert.ok(lane.keptItems > 0 && lane.notice !== undefined, ctx)
          assert.equal(lane.lines.at(-1), lane.notice, ctx)
          assert.ok(lane.notice.includes(`+${lane.omittedItems} of ${input.items.length}`), ctx)
        }
        if (lane.status === 'omitted') {
          omittedLanes += 1
          assert.deepEqual(lane.lines, [], ctx)
          assert.ok(allocation.omissionNotice?.includes(`${lane.id}(${input.items.length})`), ctx)
        }
        if (lane.status === 'full') assert.equal(lane.omittedItems, 0, ctx)
        omittedItems += lane.omittedItems
      }
      // Zero silent drops: every omitted item is either behind a lane notice or in the closing omission notice.
      const wholeOmitted = allocation.lanes.filter(l => l.status === 'omitted')
      assert.equal(allocation.omissionNotice !== undefined, wholeOmitted.length > 0, ctx)
      if (allocation.omissionNotice) {
        const n = wholeOmitted.reduce((acc, l) => acc + l.totalItems, 0)
        assert.ok(allocation.omissionNotice.includes(`+${n} item(s)`), ctx)
        assert.equal(textLines.at(-1), allocation.omissionNotice, ctx)
      }
      // Exactly one structured telemetry event, mirroring the allocation (counts only).
      assert.equal(events.length, 1, ctx)
      const [event] = events
      assert.equal(event, allocation.event, ctx)
      assert.equal(event!.type, PROMPT_BUDGET_ALLOCATED_EVENT, ctx)
      assert.equal(event!.surface, 'property', ctx)
      assert.equal(event!.allocated, allocation.allocated, ctx)
      assert.equal(event!.omittedItems, omittedItems, ctx)
      assert.deepEqual(
        event!.trimmedLanes,
        allocation.lanes.filter(l => l.status === 'trimmed').map(l => l.id),
        ctx,
      )
      assert.deepEqual(
        event!.omittedLanes,
        wholeOmitted.map(l => l.id),
        ctx,
      )
      if (event!.requested <= budget)
        assert.equal(omittedItems, 0, `${ctx}: nothing dropped when it all fits`)
    }
    // The sweep must exercise every regime, not just the roomy one.
    assert.ok(allocations > 700, `allocations ${allocations}`)
    assert.ok(overflows > 10, `overflows ${overflows}`)
    assert.ok(trimmedLanes > 200, `trimmed lanes ${trimmedLanes}`)
    assert.ok(omittedLanes > 50, `omitted lanes ${omittedLanes}`)
  })

  it('pins P0 by lane id, fills tiers in priority order, and rejects malformed budgets', () => {
    assert.equal(promptLanePriority({ id: 'sink_dossier', priority: 3 }), 0)
    assert.equal(promptLanePriority({ id: 'notes' }), 2)
    const row = (i: number): string => `row ${String(i).padStart(3, '0')} ${'x'.repeat(40)}`
    const rows = Array.from({ length: 20 }, (_, i) => row(i))
    const allocation = allocatePromptBudget(
      700,
      [
        { id: 'active_exchanges', priority: 3, items: rows.slice(0, 8) },
        { id: 'tail', priority: 3, items: rows },
        { id: 'lead', priority: 1, items: rows.slice(0, 4) },
      ],
      { cost: promptLineChars },
    )
    const [p0, tail, lead] = allocation.lanes
    assert.equal(p0!.status, 'full')
    assert.equal(p0!.keptItems, 8)
    assert.equal(lead!.status, 'full', 'the P1 lane is served before the P3 lane')
    assert.notEqual(tail!.status, 'full')
    assert.throws(() => allocatePromptBudget(Number.NaN, []), RangeError)
    assert.throws(() => allocatePromptBudget(-1, []), RangeError)
    assert.throws(
      () =>
        allocatePromptBudget(100, [
          { id: 'a', items: [] },
          { id: 'a', items: [] },
        ]),
      RangeError,
    )
    assert.throws(
      () =>
        allocatePromptBudget(10, [{ id: 'system', items: [row(1)] }], { cost: promptLineChars }),
      PromptBudgetOverflowError,
    )
  })
})

function route(origin: string, method: string, pathTemplate: string): GridRoute {
  return {
    routeKey: `${method} ${origin}${pathTemplate}`,
    origin,
    method,
    pathTemplate,
    authSchemes: [],
    isMutation: method !== 'GET',
    isAuthInfra: false,
    authoritative: true,
  }
}

describe('production consumers', () => {
  const routes = Array.from({ length: 30 }, (_, i) => [
    route(`https://svc${String(i).padStart(2, '0')}.test`, 'GET', `/api/items${i}/{id}`),
    route(`https://svc${String(i).padStart(2, '0')}.test`, 'POST', `/api/items${i}`),
  ]).flat()

  it('buildAppKnowledgeIndex fits the architecture map to its page with counted lane notices', () => {
    const events: PromptBudgetAllocatedEvent[] = []
    const input = {
      routes,
      sdlOperations: [
        { type: 'Mutation' as const, field: 'updateItem', file: 'schema.graphql', line: 3 },
      ],
      codeGraph: {
        stats: {
          filesIndexed: 12,
          symbolsIndexed: 340,
          languages: ['typescript' as const],
          truncated: false,
        },
      },
      onPromptBudget: (e: PromptBudgetAllocatedEvent) => void events.push(e),
    }
    const roomy = buildAppKnowledgeIndex(input)
    assert.equal(events.length, 1)
    assert.equal(events[0]!.surface, 'architecture_map')
    assert.equal(events[0]!.omittedItems, 0)
    assert.equal(roomy.architectureMap.split('\n').filter(l => l.startsWith('origin ')).length, 30)
    for (const maxMapChars of [
      400,
      Math.floor(roomy.architectureMap.length / 2),
      roomy.architectureMap.length - 60,
    ]) {
      events.length = 0
      const tight = buildAppKnowledgeIndex({ ...input, maxMapChars })
      const map = tight.architectureMap
      const [event] = events
      assert.ok(map.length <= maxMapChars, `map ${map.length} > ${maxMapChars}`)
      assert.ok(
        event && event.allocated <= maxMapChars && event.type === PROMPT_BUDGET_ALLOCATED_EVENT,
      )
      // P0 header + usage line always lead the map, whole.
      const [head, usage] = map.split('\n')
      assert.ok(head!.startsWith(`# T=0 Architecture Map (${tight.entries.length} entries;`))
      assert.ok(usage!.startsWith('Use repo_search for details'))
      const origins = event.lanes.find(l => l.id === 'origin_modules')!
      assert.ok(origins.omitted > 0, `budget ${maxMapChars}`)
      assert.equal(origins.kept + origins.omitted, 30)
      assert.ok(
        map.includes(`origin_modules: +${origins.omitted} of 30 omitted`) ||
          map.includes('origin_modules(30)'),
        `budget ${maxMapChars}: the dropped origins are counted in the map text`,
      )
    }
  })

  it('SwarmBlackboard.renderDigest ranks confirmed findings over antipatterns and emits budget telemetry', () => {
    const bb = new SwarmBlackboard()
    const seen: SwarmBlackboardEvent[] = []
    bb.onEvent(e => seen.push(e))
    for (let i = 0; i < 6; i += 1) {
      bb.recordConfirmedFinding({
        findingId: `f${i}`,
        origin: 'https://a.test',
        method: 'GET',
        pathTemplate: `/orders/${i}`,
        oracle: 'tenancy',
        summary: 'cross-tenant read',
        workerId: 'w1',
      })
    }
    for (let i = 0; i < 40; i += 1)
      bb.recordAntipattern(`retry-${i}`, `structural reject ${'r'.repeat(60)}`)
    const digest = bb.renderDigest(900)
    assert.ok(digest.length <= 900)
    assert.ok(digest.startsWith('tenants attested: 0; recipes: 0; confirmed: 6; active claims: 0'))
    assert.equal(digest.split('\n').filter(l => l.startsWith('confirmed tenancy GET')).length, 6)
    const budgetEvents = seen.flatMap(e =>
      e.kind === 'prompt_budget_allocated' ? [e.allocation] : [],
    )
    assert.equal(budgetEvents.length, 1)
    const [event] = budgetEvents
    assert.equal(event!.surface, 'blackboard_digest')
    const anti = event!.lanes.find(l => l.id === 'antipatterns')!
    assert.ok(anti.omitted > 0 && anti.kept + anti.omitted === 40)
    assert.ok(
      digest.includes(`antipatterns: +${anti.omitted} of 40 omitted`) ||
        digest.includes('antipatterns(40)'),
    )
    // The default digest page still renders everything a small board holds, without notices.
    const small = new SwarmBlackboard()
    small.recordAntipattern('k', 'once')
    assert.equal(
      small.renderDigest(),
      'tenants attested: 0; recipes: 0; confirmed: 0; active claims: 0\navoid (1x) k: once',
    )
    assert.throws(() => small.renderDigest(10), PromptBudgetOverflowError)
  })
})
