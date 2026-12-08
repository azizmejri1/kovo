/**
 * pool-scheduler.mjs placement balance: probed heavy processes (workers from other rooms / batches that
 * the caller does not track in flight) must reduce a node's headroom even when they sit idle at load ~0,
 * and a batch placed through inflightLoad() accounting must spread across healthy nodes.
 * Deterministic: injected pool state, no SSH, no real load.
 */
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const pool = await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'pool-scheduler.mjs')).href)

const GB = 1024 * 1024
const TOTAL_GB = 94

interface NodeOpts {
  ramFree?: number
  heavy?: number
  load1?: number
}

function node(name: string, { ramFree = 0.9, heavy = 0, load1 = 0.03 }: NodeOpts = {}) {
  const local = name === 'local'
  return {
    name,
    local,
    interactive: local,
    ...(local ? {} : { host: name }),
    online: true,
    load1,
    load5: load1,
    nproc: 32,
    memTotalKb: TOTAL_GB * GB,
    memAvailKb: Math.round(TOTAL_GB * ramFree * GB),
    hasClaude: true,
    hasDocker: true,
    hasKvm: false,
    heavyProcs: { total: heavy },
  }
}

/** Place `count` jobs one by one, accounting each placement in flight (the run-batch.mjs loop). */
function placeBatch(
  nodes: ReturnType<typeof node>[],
  kind: string,
  count: number,
  now = 1_000_000,
) {
  const live: { node: string; kind: string; startedAt: number }[] = []
  for (let i = 0; i < count; i++) {
    const d = pool.selectNode(nodes, kind, pool.inflightLoad(live, { now }), {})
    assert.equal(d.action, 'place', JSON.stringify(d))
    live.push({ node: d.node, kind, startedAt: now })
  }
  const perNode: Record<string, number> = {}
  for (const j of live) perNode[j.node] = (perNode[j.node] ?? 0) + 1
  return perNode
}

describe('pool-scheduler balance: active heavy slots reduce headroom', () => {
  it('prefers an idle worker over one with more raw free RAM but 20 active heavy processes', () => {
    const w1 = node('kovo-worker-1', { ramFree: 0.67, heavy: 0 })
    const w2 = node('kovo-worker-2', { ramFree: 0.73, heavy: 20 })
    const d = pool.selectNode([w2, w1], 'coding-worker')
    assert.equal(d.action, 'place')
    assert.equal(d.node, 'kovo-worker-1')
    const busy = pool.computeHeadroom(w2)
    const idle = pool.computeHeadroom(w1)
    assert.equal(busy.heavyBurstCores, 20 * pool.HEAVY_PROC_BURST_CORES)
    assert.equal(busy.activeSlots, 20)
    assert.ok(
      idle.effectiveFreeRatio - busy.effectiveFreeRatio > 0.25,
      `${idle.effectiveFreeRatio} vs ${busy.effectiveFreeRatio}`,
    )
    // The burst reserve replaces (never adds to) a live load1 that already reflects those processes.
    assert.equal(pool.computeHeadroom({ ...w2, load1: 45 }).freeCores, round2(32 * 0.85 - 45))
    assert.equal(busy.freeCores, round2(32 * 0.85 - 20 * pool.HEAVY_PROC_BURST_CORES))
  })

  it('heavy processes already tracked as in-flight jobs are not double counted', () => {
    const w = node('kovo-worker-1', { heavy: 2 })
    const now = 5_000_000
    const tracked = pool.inflightLoad(
      [
        {
          node: 'kovo-worker-1',
          kind: 'coding-worker',
          startedAt: now - 10 * pool.INFLIGHT_RAMP_MS,
        },
        {
          node: 'kovo-worker-1',
          kind: 'coding-worker',
          startedAt: now - 10 * pool.INFLIGHT_RAMP_MS,
        },
      ],
      { now },
    )
    const h = pool.computeHeadroom(w, tracked['kovo-worker-1'])
    assert.equal(h.heavyBurstCores, 0)
    assert.equal(h.activeSlots, 2)
    // A settled coding worker is I/O-bound (claude tokens): billed IO_BOUND_JOB_COST, not the burst reserve.
    assert.equal(h.inflightCores, 2 * pool.IO_BOUND_JOB_COST.cores * pool.INFLIGHT_RESIDUAL)
  })

  it('equal headroom ties break toward the node with fewer active slots', () => {
    // Both idle by load; 4 heavy procs on a 32-core box fit under the load1 they already cause.
    const a = node('kovo-worker-1', { heavy: 4, load1: 8 })
    const b = node('kovo-worker-2', { heavy: 0, load1: 8 })
    assert.equal(pool.selectNode([a, b], 'coding-worker').node, 'kovo-worker-2')
  })
})

describe('pool-scheduler balance: batch spreading', () => {
  it('spreads 6 coding workers across the healthy headless workers, keeping the interactive desktop free', () => {
    const perNode = placeBatch(
      [node('local'), node('kovo-worker-1'), node('kovo-worker-2')],
      'coding-worker',
      6,
    )
    // Headless-first: both workers keep >= 30% headroom, so local (interactive) is never picked.
    assert.deepEqual(perNode, { 'kovo-worker-1': 3, 'kovo-worker-2': 3 })
  })

  it('splits a batch evenly across two idle headless workers while local keeps its interactive reserve', () => {
    const local = node('local', { ramFree: 0.62, heavy: 2 })
    const perNode = placeBatch(
      [local, node('kovo-worker-1'), node('kovo-worker-2')],
      'coding-worker',
      8,
    )
    assert.ok(
      Math.abs((perNode['kovo-worker-1'] ?? 0) - (perNode['kovo-worker-2'] ?? 0)) <= 1,
      JSON.stringify(perNode),
    )
    assert.ok((perNode.local ?? 0) < (perNode['kovo-worker-1'] ?? 0), JSON.stringify(perNode))
  })

  it('a batch steers away from a worker already carrying 20 active heavy processes', () => {
    const nodes = [
      node('local', { ramFree: 0.62, heavy: 2 }),
      node('kovo-worker-1', { ramFree: 0.67 }),
      node('kovo-worker-2', { ramFree: 0.73, heavy: 20 }),
    ]
    const perNode = placeBatch(nodes, 'coding-worker', 6)
    assert.ok((perNode['kovo-worker-2'] ?? 0) <= 1, JSON.stringify(perNode))
    assert.ok((perNode['kovo-worker-1'] ?? 0) >= 3, JSON.stringify(perNode))
  })
})

function round2(v: number) {
  return Math.round(v * 100) / 100
}
