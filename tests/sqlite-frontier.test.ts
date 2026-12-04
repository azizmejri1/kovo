/**
 * C7 Unified Frontier: SQLite-backed `LeadMarket` (zero eviction, byte-bounded hot window spill, stratified structural
 * priority, crash-safe reopen) and lossless static-audit producers (every guard rank, every mapped route).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { describe, test } from 'node:test'

import {
  runStaticAuditPipeline, type StaticAuditLlmRequest, type StaticAuditSourceRoute,
} from '../src/server/discovery/audit/parallel-static-auditor.ts'
import {
  blastRadiusFactor, frontierClassSig, FrontierStore, MemoryFrontier, stratificationFactor,
} from '../src/server/storage/repos/frontier-store.ts'
import { LeadMarket, type ExecutableLeadInput } from '../src/server/engine/lead-market.ts'
import type { GridPrincipal } from '../src/server/engine/proxy-grid.ts'

const ORIGINS = ['http://127.0.0.1:47101', 'http://127.0.0.1:47102'] as const
const GUARD_SIGS = ['g-session', 'g-session+role'] as const

/** Protocol-shaped operation keys (structural only): REST verbs, multiplexed GraphQL / Server Action fragments, tRPC procedures. */
const PROTOCOLS = [
  { name: 'graphql', count: 2_000, evidence: 0.9, opKey: (i: number) => `POST /graphql#gql:op${i}` },
  { name: 'rest', count: 300, evidence: 0.6, opKey: (i: number) => `PATCH /api/v1/items${i}/:id` },
  { name: 'trpc', count: 150, evidence: 0.55, opKey: (i: number) => `trpc:router${i}.update` },
  { name: 'next_action', count: 50, evidence: 0.5, opKey: (i: number) => `POST /page${i}#next-action:${i.toString(16).padStart(40, '0')}` },
] as const

function syntheticLeads(): ExecutableLeadInput[] {
  const out: ExecutableLeadInput[] = []
  for (const p of PROTOCOLS) {
    for (let i = 0; i < p.count; i += 1) {
      out.push({
        id: `${p.name}_${i}`, operationKey: p.opKey(i), origin: ORIGINS[i % 2], vulnClass: 'broken_access_control', targetOracle: 'authz',
        evidenceStrength: p.evidence, guardChainSig: GUARD_SIGS[Math.floor(i / 2) % 2], summary: `synthetic ${p.name} lead ${i} `.padEnd(200, '.'),
      })
    }
  }
  return out
}
const TOTAL_LEADS = PROTOCOLS.reduce((n, p) => n + p.count, 0)
const CLASS_COUNT = ORIGINS.length * PROTOCOLS.length * GUARD_SIGS.length

function withTempDir(fn: (dir: string) => void | Promise<void>): () => Promise<void> {
  return async () => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-c7-frontier-'))
    try { await fn(dir) } finally { rmSync(dir, { recursive: true, force: true }) }
  }
}

describe('C7 SQLite unified frontier (LeadMarket promoted)', () => {
  test('structural factors: stratification decays per attempted class, blast radius grows with guard fan-in, classes are protocol-shaped', () => {
    assert.equal(stratificationFactor(0), 1)
    assert.ok(Math.abs(stratificationFactor(3) - 0.5) < 1e-9)
    assert.equal(blastRadiusFactor(0), 1)
    assert.ok(Math.abs(blastRadiusFactor(35) - (1 + 0.2 * Math.log2(36))) < 1e-9)
    const sig = (operationKey: string) => frontierClassSig({ origin: ORIGINS[0], operationKey })
    assert.notEqual(sig('POST /graphql#gql:a'), sig('POST /api/a'), 'GraphQL and REST never share a class')
    assert.notEqual(sig('GET /api/a'), sig('POST /api/a'), 'read and mutate effects never share a class')
    assert.equal(sig('POST /graphql#gql:a'), sig('POST /graphql#gql:b'), 'operations behind the same transport/guard/effect share a class')
    const market = new LeadMarket()
    const lone = market.enqueue({ operationKey: 'POST /api/a', vulnClass: 'bfla', targetOracle: 'authz', evidenceStrength: 0.6 }).lead!
    const shared = market.enqueue({ operationKey: 'POST /api/b', vulnClass: 'bfla', targetOracle: 'authz', evidenceStrength: 0.6, guardFanIn: 35 }).lead!
    assert.ok(shared.priorityScore > lone.priorityScore, 'a broken guard shared by 35 routes outranks an isolated one')
    const enriched = market.enqueue({ operationKey: 'POST /api/a', vulnClass: 'bfla', targetOracle: 'authz', evidenceStrength: 0.6, guardFanIn: 35 })
    assert.equal(enriched.deduplicated, true)
    assert.equal(market.getLead(lone.id)!.guardFanIn, 35, 'a duplicate enriches the queued lead in place')
    assert.equal(market.getLead(lone.id)!.priorityScore, shared.priorityScore)
  })

  test('2,500 leads into a SQLite-backed LeadMarket with a small hot window: 0 dropped, stratified pulls cover every class, survives close/reopen', withTempDir(dir => {
    const dbPath = join(dir, 'kovo.sqlite'), runId = 'run_c7_frontier'
    const hotWindowBytes = 32 * 1024
    assert.throws(() => new LeadMarket({ store: { db: dbPath, runId: ' ' } }), /requires a non-empty runId/)
    let market = new LeadMarket({ store: { db: dbPath, runId, hotWindowBytes } })
    for (const lead of syntheticLeads()) {
      const res = market.enqueue(lead)
      assert.equal(res.accepted, true)
      assert.equal(res.evictedId, undefined)
    }
    assert.equal(market.size(), TOTAL_LEADS, '0 leads dropped (no 250 / 1000 eviction)')
    assert.equal(market.frontierState().queuedLeads, TOTAL_LEADS)
    const stats = market.frontierStats()
    assert.equal(stats.backing, 'sqlite'); assert.equal(stats.dropped, 0)
    assert.ok(stats.spilled > 0, 'the hot window overflowed and spilled to SQLite')
    assert.ok(stats.hotWindowBytes <= hotWindowBytes, `hot window stays byte-bounded (${stats.hotWindowBytes})`)

    // Stratified pull order: GraphQL leads carry the strongest evidence (an unstratified queue would pull 16 GraphQL ops first),
    // yet the first CLASS_COUNT pulls hit every (origin, protocol, guardChainSig, effect) class exactly once.
    const first = Array.from({ length: CLASS_COUNT }, () => market.popNext()!)
    assert.ok(first.every(Boolean))
    assert.equal(new Set(first.map(l => frontierClassSig(l))).size, CLASS_COUNT, 'top-K covers every equivalence class')
    assert.deepEqual([...new Set(first.map(l => l.id.slice(0, l.id.lastIndexOf('_'))))].sort(), ['graphql', 'next_action', 'rest', 'trpc'])
    assert.ok(market.frontierStats().hotWindowBytes <= hotWindowBytes)

    // Resolve a few, leave the rest in flight, then "crash" (close without finishing) and reopen from disk.
    market.recordConfirm(first[0]!.id); market.recordConfirm(first[1]!.id); market.recordConfirm(first[2]!.id)
    market.recordRefute(first[3]!.id); market.recordRefute(first[4]!.id)
    const alphaBefore = market.getPosterior('broken_access_control').alpha
    const scoreProbe = market.listQueued()[0]!
    market = new LeadMarket({ frontier: new FrontierStore({ db: dbPath, runId, hotWindowBytes }) })
    assert.equal(market.size(), TOTAL_LEADS, 'every lead survives close/reopen')
    const snap = market.snapshot()
    assert.equal(snap.totalConfirmed, 3); assert.equal(snap.totalRefuted, 2)
    assert.equal(snap.totalInFlight, 0, 'leads orphaned in flight by the crash return to the queue')
    assert.equal(snap.totalQueued, TOTAL_LEADS - 5)
    assert.equal(snap.truncatedCount, 0)
    assert.equal(market.getPosterior('broken_access_control').alpha, alphaBefore, 'Beta posterior is durable')
    assert.equal(market.getLead(first[5]!.id)!.attempts, 0, 'orphaned in-flight leads are returned uncharged')
    assert.equal(market.listQueued()[0]!.priorityScore >= scoreProbe.priorityScore * 0.5, true)
    const dup = market.enqueue(syntheticLeads()[0]!)
    assert.equal(dup.deduplicated, true, 'dedup index is rebuilt on reopen')

    // Drain the whole frontier: every unresolved lead is pulled exactly once, none twice, none lost (hot window refills by keyset).
    const resolved = new Set(first.slice(0, 5).map(l => l.id)), pulled = new Set<string>()
    for (let lead = market.popNext(); lead; lead = market.popNext()) {
      assert.ok(!pulled.has(lead.id) && !resolved.has(lead.id), `pulled once: ${lead.id}`)
      pulled.add(lead.id)
    }
    assert.equal(pulled.size, TOTAL_LEADS - 5)
    assert.equal(market.frontierState().queuedLeads, 0)
    assert.equal(market.frontierState().inFlightLeads, TOTAL_LEADS - 5)
    assert.ok(market.frontierStats().refills > 1, 'the drained hot window was refilled from SQLite by keyset pages')

    // Durable rows, one per lead, keyed UNIQUE(run_id, item_key) with the pull index present.
    const db = new DatabaseSync(dbPath)
    try {
      const rows = db.prepare("SELECT COUNT(*) AS n FROM frontier_items WHERE run_id = ? AND lane = 'lead'").get(runId) as { n: number }
      assert.equal(Number(rows.n), TOTAL_LEADS)
      const idx = db.prepare("SELECT name FROM sqlite_master WHERE type = 'index' AND name = 'frontier_items_pull'").get() as { name?: string } | undefined
      assert.equal(idx?.name, 'frontier_items_pull')
    } finally { db.close() }
  }))

  test('in-memory fallback (no DB handle) spills unbounded and matches the SQLite pull order', withTempDir(dir => {
    const mem = new LeadMarket()
    const sql = new LeadMarket({ frontier: new FrontierStore({ db: new DatabaseSync(join(dir, 'f.sqlite')), runId: 'r', hotWindowBytes: 8 * 1024 }) })
    for (const lead of syntheticLeads().slice(1_900, 2_500)) { mem.enqueue(lead); sql.enqueue(lead) }
    assert.equal(mem.size(), 600); assert.equal(sql.size(), 600)
    assert.equal(mem.frontierStats().backing, 'memory')
    const order = (m: LeadMarket): string[] => Array.from({ length: 64 }, () => m.popNext()!.id)
    assert.deepEqual(order(sql), order(mem), 'one ordering contract across backings (deterministic for $0 cassette playback)')
    assert.ok(new MemoryFrontier().stats().dropped === 0)
  }))
})

// ---- Lossless static-audit producer -----------------------------------------------------------------------------------

const GUARD_COUNT = 16, ROUTE_COUNT = 20, SHARED_GUARD_ROUTES = 10

/** Synthetic repo: 16 vacuous guard classes (one shared by 10 routes) and 20 route handlers. */
function guardRepo(dir: string): StaticAuditSourceRoute[] {
  const write = (rel: string, body: string): void => { mkdirSync(join(dir, rel, '..'), { recursive: true }); writeFileSync(join(dir, rel), body) }
  for (let g = 0; g < GUARD_COUNT; g += 1) {
    const name = g === 0 ? 'SharedAccessGuard' : `Area${String(g).padStart(2, '0')}AccessGuard`
    write(`apps/server/src/guards/area-${String(g).padStart(2, '0')}.guard.ts`, `export class ${name} {\n  canActivate(ctx) {\n    return true\n  }\n}\n`)
  }
  const routes: StaticAuditSourceRoute[] = []
  for (let r = 0; r < ROUTE_COUNT; r += 1) {
    const file = `apps/server/src/routes/r${String(r).padStart(2, '0')}.ts`
    write(file, `export async function handler${r}(req, res) {\n  const row = await db.item.update({ where: { id: req.params.id }, data: req.body })\n  return res.json(row)\n}\n`)
    routes.push({ id: `op_${r}`, method: 'PATCH', path: `/api/items${String(r).padStart(2, '0')}/:id`, file, line: 1, guards: r < SHARED_GUARD_ROUTES ? [{ name: 'SharedAccessGuard' }] : [] })
  }
  return routes
}

/** Deterministic reviewer: every guard body is vacuous and every route handler lacks an ownership predicate. */
function flagEverything(req: StaticAuditLlmRequest): string {
  const anomalies: Array<Record<string, unknown>> = []
  for (const block of req.user.split('### ').slice(1)) {
    const guard = /^ref=(g\d+) file=\S+ symbols=\[([A-Za-z0-9]+)/.exec(block), route = /^ref=(r\d+) /.exec(block)
    const firstLine = Number(/\n(\d+)\| /.exec(block)?.[1] ?? 0)
    if (guard) anomalies.push({ ref: guard[1], symbol: guard[2], defect: 'vacuous', vulnClass: 'bfla', confidence: 'high', citedLine: firstLine, reason: 'guard always allows' })
    else if (route) anomalies.push({ ref: route[1], vulnClass: 'bola', confidence: 'high', citedLine: firstLine, reason: 'no ownership predicate' })
  }
  return JSON.stringify({ anomalies })
}

describe('C7 lossless ParallelStaticAuditor producer', () => {
  test('emits guard rank #15, route #8 of a shared defective guard, and route anomaly #15 without truncation; all reach the frontier', withTempDir(async dir => {
    const sourceRoutes = guardRepo(dir)
    const out = await runStaticAuditPipeline({ repoDir: dir, liveRoutes: [], llmCall: async req => flagEverything(req), loadProgramRoutes: async () => sourceRoutes })
    assert.equal(out.status, 'completed')
    const result = out.result!
    assert.equal(result.guardLeads.length, GUARD_COUNT, 'every defective guard is a lead (no Top-10 cut)')
    assert.equal(result.anomalies.length, ROUTE_COUNT, 'every validated route anomaly is kept')
    const shared = result.guardLeads[0]!
    assert.equal(shared.symbol, 'SharedAccessGuard', 'guard fan-in breaks score ties: the shared guard ranks #1')
    assert.equal(shared.mappedRoutes.length, SHARED_GUARD_ROUTES, 'every mapped route of the shared guard (no 3-route cut)')

    const guardHyps = out.hypotheses.filter(h => h.id.startsWith('static_guard_'))
    const rank15 = guardHyps.find(h => h.id.startsWith('static_guard_15_'))
    assert.ok(rank15, 'guard lead rank #15 is emitted')
    assert.equal(rank15.file, result.guardLeads[14]!.file)
    const sharedRoute8 = guardHyps.find(h => h.id.startsWith('static_guard_1_8_'))
    assert.ok(sharedRoute8, 'route #8 of the shared defective guard is emitted')
    assert.equal(sharedRoute8.pathTemplate, shared.mappedRoutes[7]!.path)
    assert.equal(guardHyps.length, SHARED_GUARD_ROUTES + (GUARD_COUNT - 1), 'one hypothesis per (guard, mapped route), unmapped guards keep a file:line lead')
    assert.ok(out.hypotheses.some(h => h.id.startsWith('static_audit_15_')), 'route anomaly rank #15 is emitted')

    // Every hypothesis reaches the frontier: no capacity, no eviction.
    const principals: GridPrincipal[] = [{ id: 'member_a', tenantId: 't1', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: true }]
    const market = new LeadMarket()
    const seeded = market.seedFromDiscovery({ routes: [], principals, codeAuditHypotheses: out.hypotheses })
    const routeHyps = out.hypotheses.filter(h => h.pathTemplate)
    const uniqueKeys = new Set(routeHyps.map(h => `${h.method} ${h.pathTemplate}|${h.category}`))
    assert.equal(seeded.seededFromSource, uniqueKeys.size)
    assert.equal(market.size(), uniqueKeys.size)
    assert.equal(market.listObservations().length, out.hypotheses.length - routeHyps.length, 'unmapped guard leads are retained as observations')
  }))

  test('the run stop rule (SpendController shouldStop) governs dispatch and emits structured truncation telemetry', withTempDir(async dir => {
    const sourceRoutes = guardRepo(dir)
    let calls = 0
    const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
    const out = await runStaticAuditPipeline({
      repoDir: dir, liveRoutes: [], loadProgramRoutes: async () => sourceRoutes,
      llmCall: async req => { calls += 1; return flagEverything(req) }, shouldStop: () => (calls >= 1 ? 'budget_exhausted' : null),
      onEvent: (kind, _m, detail) => events.push({ kind, detail }),
    })
    assert.equal(out.status, 'truncated')
    assert.equal(calls, 1)
    const trunc = events.find(e => e.kind === 'v11.static_auditor.truncated')
    assert.ok(trunc && trunc.detail.stopReason === 'budget_exhausted' && Number(trunc.detail.batchesUnreached) > 0)
  }))
})
