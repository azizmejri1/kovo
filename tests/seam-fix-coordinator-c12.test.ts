/**
 * Option 7 coordinator <-> C12 runtime seam guards (hermetic: scripted turn drivers + fake transports; no network, no LLM).
 *
 *   1. ONE verdict tool set (`VERDICT_TOOL_NAMES`, incl. `prove_hypothesis`) feeds both the coordinator's `VERDICT_TOOLS`
 *      accounting and the VerdictGate; typed `use_prove_hypothesis` redirects are never strikes; a tripped verdict that
 *      reports `"wireSent":true` is never branch progress (the identical loop ends at the stall guard).
 *   2. The asset frontier runs under the Lead Market too (omitted triage tail ledger-visible, drained under
 *      `KOVO_FRONTIER_V2`), on a durable SQLite `FrontierStore`, and emits `v9.option7.asset_frontier`.
 *   3. Stage 0.5 world seeds land in the run canary registry (`canaryRunId`), so `worldSeedRefs` resolve.
 *   4. `read_source` / `grep_source` go through the run CodeMemo (identical reads across branches hit the memo).
 *   5. Full-duplex hunter verdicts are gated like branch verdicts; re-sending the rejected operation is no new evidence.
 *   6. Zero self-inflicted KV prefix drift: every branch turn's context (minus its trailing live block) is a byte prefix
 *      of the next turn's.
 *   7. Audit-corroborated seams: the Lead Market sweep receives the durable `frontierStore` and the Tier-2
 *      `prove_hypothesis` host (confirmations land on the run's finding + confirmed-endpoint ledgers); full-duplex hunters
 *      are offered `prove_hypothesis`; wire evidence / memo admission read structured JSON (never substrings) and CodeMemo
 *      records the caller's lens; `phase0.surface_fold` carries the SPI truncation summary.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { describe, it } from 'node:test'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { finalizePhase0DiscoverySurface, summarizeSurfaceTruncations } from '../src/server/discovery/providers/index.ts'
import { getRunCanaryRegistry } from '../src/server/engine/entity-factory.ts'
import { maybeRunV9Option7Engine } from '../src/server/engine/index.ts'
import { codeMemoLensOf, Option7C12Runtime, parseToolSummary, VERDICT_TOOL_NAMES, verdictRejectSignal } from '../src/server/engine/option7-c12-runtime.ts'
import { runOption7V9Engine, VERDICT_TOOLS, type InvestigatorAction, type Option7EngineDeps, type Option7TurnRequest } from '../src/server/engine/option7-coordinator.ts'
import { ASSET_FRONTIER_EVENT, ASSET_FRONTIER_LANE } from '../src/server/engine/option7-frontier-wiring.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
import { FRONTIER_ITEMS_TABLE } from '../src/server/storage/schema.ts'

const ORIGIN = 'http://app.c12-seam.test'
const EMPTY_ENV: Readonly<Record<string, string | undefined>> = {}
const act = (a: Record<string, unknown>): InvestigatorAction => a as unknown as InvestigatorAction
const principal = (id: string, tenantId: string): GridPrincipal => ({ id, tenantId, role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false })
const PRINCIPALS: readonly GridPrincipal[] = [principal('alice', 'org-a'), principal('bob', 'org-b')]
const route = (method: string, pathTemplate: string): GridRoute => ({
  routeKey: `${ORIGIN} ${method} ${pathTemplate}`, origin: ORIGIN, method, pathTemplate, authSchemes: ['bearer'], isMutation: method !== 'GET', isAuthInfra: false, authoritative: true,
})
/** Three opaque resource domains: with `maxAssets: 1` the triage wave leaves an omitted tail. */
const MULTI_DOMAIN_ROUTES: readonly GridRoute[] = ['alpha', 'bravo', 'charlie'].flatMap(d => [route('GET', `/api/${d}/items/{id}`), route('PUT', `/api/${d}/items/{id}`)])
const baseDeps = (runId: string, over: Partial<Option7EngineDeps> = {}): Option7EngineDeps => ({
  runId, leadMarketEnabled: false, matrixSweepEnabled: false, worldBuilderEnabled: false, maxAssets: 1, assetConcurrency: 1,
  routes: [route('GET', '/api/items/{id}')], principals: PRINCIPALS, allowedOrigins: [ORIGIN],
  transport: async () => ({ status: 200, exchangeId: 'h1', bodyText: '{}' }), verifier: async () => ({ verified: false, reason: 'not reproduced' }),
  turnDriver: async () => [act({ tool: 'complete', summary: 'done' })], ...over,
})
async function withEnv<T>(vars: Readonly<Record<string, string | undefined>>, run: () => Promise<T>): Promise<T> {
  const saved = Object.fromEntries(Object.keys(vars).map(k => [k, process.env[k]]))
  for (const [k, v] of Object.entries(vars)) { if (v === undefined) delete process.env[k]; else process.env[k] = v }
  try { return await run() } finally {
    for (const [k, v] of Object.entries(saved)) { if (v === undefined) delete process.env[k]; else process.env[k] = v }
  }
}
const REJECT = (op: string): string => JSON.stringify({ verified: false, compiled: false, directOracle: 'tenancy_canary', reason: `victim_anchor_public_or_shared: ${op}` })
const REDIRECT = JSON.stringify({ ok: false, tool: 'verify_chain', errorCode: 'USE_PROVE_HYPOTHESIS', reasonCode: 'use_prove_hypothesis', compiled: false, verified: false, wireSent: false })

describe('1 + 5: one verdict tool set, redirects are not strikes, evidence epochs are op-aware', () => {
  it('the coordinator accounting set IS the VerdictGate set and includes prove_hypothesis (target op keyed)', () => {
    assert.equal(VERDICT_TOOLS, VERDICT_TOOL_NAMES)
    assert.ok(VERDICT_TOOL_NAMES.has('prove_hypothesis'))
    const summary = JSON.stringify({ ok: true, tool: 'prove_hypothesis', status: 'refuted', reasonCode: 'variant_denied', verified: false, oracle: 'tenancy_canary', wireSent: true })
    const signal = verdictRejectSignal({ tool: 'prove_hypothesis', args: { hypothesisClass: 'tenancy_read', target: { origin: ORIGIN, method: 'GET', path: '/api/items/7' } }, summary })
    assert.deepEqual(signal, { opKey: 'GET /api/items/7', oracleClass: 'tenancy_canary', reasonCode: 'variant_denied', failedStage: 'verify' })
  })

  it('a typed use_prove_hypothesis redirect never counts as a strike (repeated redirects never trip)', () => {
    const rt = new Option7C12Runtime({ runId: 'run_c12_seam_redirect', env: EMPTY_ENV, haltOnTrip: true })
    assert.equal(verdictRejectSignal({ tool: 'verify_chain', args: { oracle: 'tenancy_canary' }, summary: REDIRECT }), null)
    const econ = rt.economy('b1')
    for (let i = 0; i < 4; i += 1) assert.equal(econ.observe({ tool: 'verify_chain', args: { oracle: 'tenancy_canary' }, summary: REDIRECT }).tripped, false)
    assert.equal(econ.halted, false)
    assert.equal(rt.snapshot().verdictGate.countedRejects, 0)
  })

  it('re-sending the rejected operation is no new evidence (trips); a different operation is a repair (no trip)', () => {
    const ops: Record<string, string> = { ex_1: 'GET /api/items/1', ex_2: 'GET /api/items/2', ex_3: 'POST /api/items' }
    const rt = new Option7C12Runtime({ runId: 'run_c12_seam_epoch', env: EMPTY_ENV, resolveExchangeOp: id => ops[id] })
    const verify = (econ: ReturnType<Option7C12Runtime['economy']>, ex: string) => econ.observe({ tool: 'verify_chain', args: { terminalExchangeId: ex }, summary: REJECT(ex) })
    const same = rt.economy('same_op')
    assert.equal(verify(same, 'ex_1').tripped, false)
    same.observe({ tool: 'http_send', args: { method: 'GET', path: '/api/items/2' }, summary: JSON.stringify({ status: 200, exchangeId: 'ex_2', wireSent: true }) })
    assert.equal(verify(same, 'ex_2').tripped, true, 'interleaving one http_send on the rejected operation cannot defeat identical-reject detection')
    const other = rt.economy('other_op')
    assert.equal(verify(other, 'ex_1').tripped, false)
    other.observe({ tool: 'http_send', args: { method: 'POST', path: '/api/items' }, summary: JSON.stringify({ status: 201, exchangeId: 'ex_3', wireSent: true }) })
    assert.equal(verify(other, 'ex_1').tripped, false, 'evidence on a different operation opens a fresh epoch (repair)')
    assert.equal(rt.economy('same_op'), same, 'economies are stable per branch until released')
    rt.releaseBranch('same_op')
    assert.notEqual(rt.economy('same_op'), same)
  })

  it('a tripped prove_hypothesis reporting wireSent:true is never progress: the identical loop ends at the stall guard', async () => {
    const requests: Option7TurnRequest[] = []
    const result = await withEnv({ KOVO_PROVE_HYPOTHESIS_V1: '1', KOVO_V12_VERDICT_GATE_HALT: undefined }, () => runOption7V9Engine(baseDeps('run_c12_seam_wire_trip', {
      maxTurnsPerBranch: 20,
      oracleHandlers: { proveHypothesis: { run: async (spec: { readonly hypothesisClass: string }, ctx: { readonly planId: string }) => ({ planId: ctx.planId, hypothesisClass: spec.hypothesisClass, status: 'refuted', reasonCode: 'variant_denied', steps: [{ stepId: `${ctx.planId}:variant`, kind: 'variant', persona: 'bob', refs: [], exchangeId: 'w1' }], ledger: { planId: ctx.planId, handles: [], baselines: [], referencedWorldSeeds: [] } }) } } as unknown as Option7EngineDeps['oracleHandlers'],
      turnDriver: async req => { requests.push(req); return [act({ tool: 'prove_hypothesis', hypothesisClass: 'tenancy_read', attackerPersona: 'bob', victimPersona: 'alice', target: { origin: ORIGIN, method: 'GET', path: '/api/items/7' } })] },
    })))
    assert.equal(requests.length, 4, 'reject #1 (progress), #2 trips, then 2 more zero-progress turns hit the 3-turn stall guard (was: all 20 turns)')
    assert.equal(result.toolCounts.prove_hypothesis, 4, 'prove_hypothesis is counted as a verdict tool')
    assert.equal(result.turnEconomics?.verdictGate.trips[0]?.reasonCode, 'variant_denied')
  })
})

describe('2 + 5: Lead Market keeps the asset frontier and gates hunter verdicts', () => {
  const leadMarketRun = (runId: string, frontierV2: boolean, db: DatabaseSync, events: Array<{ kind: string; detail: Record<string, unknown> }>, hunterReqs: Option7TurnRequest[]) =>
    runOption7V9Engine(baseDeps(runId, {
      leadMarketEnabled: true, fullDuplexHunters: true, frontierV2, routes: MULTI_DOMAIN_ROUTES, frontierStore: { db, runId },
      onEvent: (kind, _message, detail) => { events.push({ kind, detail }) },
      turnDriver: async req => {
        if (!req.branchId.startsWith('hunter_')) return [act({ tool: 'complete', summary: 'done' })]
        hunterReqs.push(req)
        if (req.turn === 1) return [act({ tool: 'http_send', principalId: 'bob', origin: ORIGIN, method: 'GET', path: '/api/alpha/items/1' })]
        return req.turn <= 4 ? [act({ tool: 'verify_chain', terminalExchangeId: 'ex_never_recorded' })] : [act({ tool: 'complete', summary: 'done' })]
      },
    }))

  it('flag off: the omitted tail is ledger-visible (dropped by cap, not skipped) on the durable store; hunter identical rejects trip', async () => {
    const db = new DatabaseSync(':memory:'), events: Array<{ kind: string; detail: Record<string, unknown> }> = [], hunterReqs: Option7TurnRequest[] = []
    try {
      const result = await leadMarketRun('run_c12_seam_lm_off', false, db, events, hunterReqs)
      const frontier = result.assetFrontier
      assert.ok(frontier, 'the Lead Market return no longer skips the asset frontier')
      assert.ok(frontier.assets.totals.droppedByArbitraryCap >= 1 && frontier.assets.totals.probed === 0, 'tail dropped visibly at the wave cap')
      const event = events.find(e => e.kind === ASSET_FRONTIER_EVENT)
      assert.equal(event?.detail.owner, 'lead_market')
      assert.deepEqual((event?.detail.assets as { droppedByArbitraryCap: number }).droppedByArbitraryCap, frontier.assets.totals.droppedByArbitraryCap)
      const rows = db.prepare(`SELECT count(*) AS n FROM ${FRONTIER_ITEMS_TABLE} WHERE run_id = ? AND lane = ?`).get('run_c12_seam_lm_off', ASSET_FRONTIER_LANE) as { n: number }
      assert.equal(rows.n, frontier.assets.discoveredTotal, 'every tail asset row lives in the run DB (durable FrontierStore; the Lead Market shares it on its own `lead` lane)')
      assert.ok(hunterReqs.length > 0, 'full-duplex hunters ran')
      const hunterTrips = result.turnEconomics?.verdictGate.trips.filter(t => t.branchId.startsWith('hunter_')) ?? []
      assert.ok(hunterTrips.length >= 1, 'identical hunter verify rejects strike + trip like branch verdicts')
      const annotated = hunterReqs.filter(r => r.turn === 3).flatMap(r => r.messages.filter(m => m.role === 'tool').map(m => m.content)).find(c => c.includes('"verdictGate"'))
      assert.ok(annotated, 'hunter verdict tool results carry the structured verdictGate diagnostic')
    } finally { db.close() }
  })

  it('KOVO_FRONTIER_V2: the Lead Market run drains the omitted tail through the asset-owner loop', async () => {
    const db = new DatabaseSync(':memory:'), events: Array<{ kind: string; detail: Record<string, unknown> }> = []
    try {
      const result = await leadMarketRun('run_c12_seam_lm_v2', true, db, events, [])
      const t = result.assetFrontier!.assets.totals
      assert.ok(t.probed >= 1, 'tail assets probed')
      assert.equal(t.droppedByArbitraryCap, 0)
      assert.equal(t.queued + t.inFlight, 0)
      assert.equal(events.find(e => e.kind === ASSET_FRONTIER_EVENT)?.detail.frontierV2, true)
    } finally { db.close() }
  })

  it('maybeRunV9Option7Engine backs the frontier with the Store client (classic path, durable rows + event)', async () => {
    const db = new DatabaseSync(':memory:'), events: string[] = []
    try {
      const ok = await maybeRunV9Option7Engine({
        leadMarketEnabled: false, matrixSweepEnabled: false, worldBuilderEnabled: false,
        storage: { client: db, event: (_runId, kind) => { events.push(kind) }, listEndpoints: () => [], run: () => ({ id: 'run-c12-seam-store', approvedPersonaIds: ['alice', 'bob'] }) },
        routes: [...MULTI_DOMAIN_ROUTES], principals: [...PRINCIPALS], allowedOrigins: [ORIGIN], assetConcurrency: 1, maxTurnsPerBranch: 1,
        v9Transport: async () => ({ status: 200, exchangeId: 'h1', headers: {}, bodyText: '{}' }), v9Verifier: async () => ({ verified: false, reason: 'none' }),
        v9TurnDriver: async () => [act({ tool: 'complete', summary: 'done' })],
      }, { id: 'run-c12-seam-store' })
      assert.equal(ok, true)
      assert.ok(events.includes(ASSET_FRONTIER_EVENT))
      const rows = db.prepare(`SELECT count(*) AS n FROM ${FRONTIER_ITEMS_TABLE} WHERE run_id = ?`).get('run-c12-seam-store') as { n: number }
      assert.ok(rows.n >= 1)
    } finally { db.close() }
  })
})

describe('3: Stage 0.5 world seeds reach the run canary registry', () => {
  it('materialized canary-DAG nodes resolve as world seeds for the run (canaryRunId)', async () => {
    const repoDir = mkdtempSync(join(tmpdir(), 'c12-seam-wb-')), store = new Map<string, string>()
    let seq = 0
    try {
      const result = await runOption7V9Engine(baseDeps('run_c12_seam_world', {
        worldBuilderEnabled: true, repoDir, maxTurnsPerBranch: 1,
        routes: [route('GET', '/api/me'), route('POST', '/api/projects'), route('GET', '/api/projects/{projectId}')],
        transport: async req => {
          seq += 1
          if (req.path === '/api/me') return { status: 200, exchangeId: `w${seq}`, bodyText: JSON.stringify({ id: req.principalId, role: 'member' }) }
          if (req.method === 'POST') { const body = JSON.stringify({ id: `p_${seq}`, ...(JSON.parse(req.body ?? '{}') as object) }); store.set(`p_${seq}`, body); return { status: 201, exchangeId: `w${seq}`, bodyText: body } }
          return { status: 200, exchangeId: `w${seq}`, bodyText: store.get(req.path.split('/').pop() ?? '') ?? '{}' }
        },
      }))
      const seeds = result.world?.canaryDag ?? []
      assert.ok(seeds.length >= 1, 'Stage 0.5 materialized canary nodes')
      const registry = getRunCanaryRegistry('run_c12_seam_world')
      for (const n of seeds) assert.equal(registry.referenceWorldSeed('plan_c12_seam', n.tenancyCanary), true, `${n.entity} seed resolves in the run registry`)
    } finally { rmSync(repoDir, { recursive: true, force: true }); getRunCanaryRegistry('run_c12_seam_world').dispose() }
  })
})

describe('4: read_source / grep_source go through the run CodeMemo', () => {
  it('an identical read_source on a second branch is served from the memo', async () => {
    const repoDir = mkdtempSync(join(tmpdir(), 'c12-seam-src-'))
    mkdirSync(join(repoDir, 'src'))
    writeFileSync(join(repoDir, 'src', 'items.ts'), 'export function getItem(id: string) {\n  return db.items.find(id)\n}\n')
    const reads: string[] = []
    try {
      const result = await runOption7V9Engine(baseDeps('run_c12_seam_memo', {
        repoDir, maxTurnsPerBranch: 2, routes: [...MULTI_DOMAIN_ROUTES], maxAssets: 2,
        turnDriver: async req => {
          const tool = req.messages.findLast(m => m.role === 'tool')
          if (tool) { reads.push(tool.content); return [act({ tool: 'complete', summary: 'done' })] }
          return [act({ tool: 'read_source', path: 'src/items.ts' }), act({ tool: 'grep_source', query: 'getItem' })]
        },
      }))
      const memo = result.turnEconomics!.codeMemo
      assert.ok(memo.hits >= 2, `second asset's read_source + grep_source hit the memo (hits=${memo.hits})`)
      assert.ok(memo.stores >= 2)
      assert.equal(result.toolCounts.read_source, 2, 'both branches still issued (and were credited for) the call')
    } finally { rmSync(repoDir, { recursive: true, force: true }) }
  })
})

describe('6: zero self-inflicted KV prefix drift', () => {
  it('each branch turn (minus its trailing live block) is a byte prefix of the next turn, through confirmations and world-state changes', async () => {
    const INITIAL = '## Persona World State\n- initial'
    let version = 0
    const seen: Option7TurnRequest[] = []
    const result = await runOption7V9Engine(baseDeps('run_c12_seam_kv', {
      maxTurnsPerBranch: 7,
      initialWorldState: INITIAL,
      // Unchanged world state until turn 5: the post-confirmation digest alone used to be upserted into a HISTORICAL user message.
      renderWorldState: () => (version >= 5 ? `## Persona World State\n- live ${version}` : INITIAL),
      oracleHandlers: { submitVerifyScript: async () => ({ confirmed: true, reason: 'host oracle confirmed', findingId: 'finding_c12_kv' }) } as unknown as Option7EngineDeps['oracleHandlers'],
      turnDriver: async req => {
        seen.push(req); version += 1
        if (req.turn === 1) return [act({ tool: 'http_send', principalId: 'alice', origin: ORIGIN, method: 'GET', path: '/api/items/1' })]
        if (req.turn === 2) return [act({ tool: 'http_send', principalId: 'bob', origin: ORIGIN, method: 'GET', path: '/api/items/1' })]
        if (req.turn === 3) return [act({ tool: 'submit_verify_script', vulnClass: 'idor', script: 'export default async function (ctx) { return ctx.result({ title: "t" }) }' })]
        if (req.turn <= 6) return [act({ tool: 'http_send', principalId: 'alice', origin: ORIGIN, method: 'GET', path: `/api/items/${req.turn}` })]
        return [act({ tool: 'complete', summary: 'done' })]
      },
    }))
    assert.ok(result.confirmedFindings.length >= 1, 'the scripted differential confirms (confirmed digest goes live)')
    const live = (c: string): boolean => c.startsWith('[host] Live ')
    const branch = seen.filter(r => r.branchId === seen[0]!.branchId)
    assert.ok(branch.length >= 6)
    for (let i = 1; i < branch.length; i += 1) {
      const prev = branch[i - 1]!.messages, cur = branch[i]!.messages
      const stable = live(prev.at(-1)?.content ?? '') ? prev.slice(0, -1) : prev
      assert.deepEqual(cur.slice(0, stable.length), [...stable], `turn ${i + 1} rewrote cached context of turn ${i}`)
      assert.equal(cur[0]!.content, branch[0]!.messages[0]!.content, 'system prompt is byte-identical')
    }
    const tails = branch.map(r => r.messages.at(-1)!.content)
    assert.ok(tails.slice(3).every(t => live(t) && t.includes('## Confirmed & Remaining Status')), 'post-confirmation digest rides in the trailing ephemeral block')
    assert.ok(tails.slice(5).every(t => t.includes('- live ')), 'a changed live world state rides in the same trailing block')
    assert.ok(tails.slice(0, 3).every(t => !live(t)), 'nothing trails while the world state is unchanged and nothing is confirmed')
    assert.ok(branch[0]!.messages[0]!.content.includes('- initial'), 'the initial world state is baked into the cached system prefix once')
  })
})

describe('7: audit-corroborated coordinator / C12 / discovery seams', () => {
  const HTTPS_ORIGIN = 'https://app.c12-seam.test'
  const httpsRoute = (method: string, pathTemplate: string): GridRoute => ({ ...route(method, pathTemplate), routeKey: `${HTTPS_ORIGIN} ${method} ${pathTemplate}`, origin: HTTPS_ORIGIN })
  const OBLIGATION = { id: 'ob1', language: 'typescript', kind: 'unscoped_entity_lookup', model: 'Item', file: 'src/items.ts', line: 3, enclosingSymbol: 'getItem', missingPredicates: ['organizationId'], secondaryFkFields: [], severityHint: 'high', summary: 'item lookup lacks a tenant predicate' }
  const proveHost = (status: 'confirmed' | 'refuted', specs: Array<{ readonly hypothesisClass: string }>) => ({
    run: async (spec: { readonly hypothesisClass: string }, env: { readonly planId: string }) => {
      specs.push(spec)
      return { planId: env.planId, hypothesisClass: spec.hypothesisClass, status, reasonCode: status === 'confirmed' ? 'kernel_confirmed' : 'attacker_denied', steps: [], ledger: { planId: env.planId, handles: [], baselines: [], referencedWorldSeeds: [] }, ...(status === 'confirmed' ? { findingId: 'f_tier2_seam' } : {}) }
    },
  })
  /** One authz lead (data-access obligation) whose Tier-1 branch ends in a kernel reject, so the sweep escalates it to the Tier-2 prove_hypothesis hand-off. */
  const stuckLeadRun = (runId: string, db: DatabaseSync, status: 'confirmed' | 'refuted', specs: Array<{ readonly hypothesisClass: string }>, toolResults: string[]) =>
    withEnv({ KOVO_PROVE_HYPOTHESIS_V1: '1' }, () => runOption7V9Engine(baseDeps(runId, {
      leadMarketEnabled: true, frontierStore: { db, runId }, allowedOrigins: [HTTPS_ORIGIN], routes: [httpsRoute('GET', '/api/items/{id}')],
      dataAccessObligations: [OBLIGATION] as unknown as Option7EngineDeps['dataAccessObligations'],
      oracleHandlers: { submitVerifyScript: async () => ({ confirmed: false, reason: 'unused' }), proveHypothesis: proveHost(status, specs) } as unknown as Option7EngineDeps['oracleHandlers'],
      turnDriver: async req => {
        if (req.branchId.startsWith('hunter_')) return []
        toolResults.push(...req.messages.filter(m => m.role === 'tool').map(m => m.content))
        if (req.turn === 1) return [act({ tool: 'http_send', principalId: 'bob', origin: HTTPS_ORIGIN, method: 'GET', path: '/api/items/1' })]
        return req.turn === 2 ? [act({ tool: 'verify_chain', terminalExchangeId: 'ex_1' })] : [act({ tool: 'complete', summary: 'done' })]
      },
    })))

  it('item 1: Tier-2 prove_hypothesis reaches the Lead Market and its confirmation lands on the run ledgers; leads persist in the durable frontier', async () => {
    const db = new DatabaseSync(':memory:'), specs: Array<{ readonly hypothesisClass: string }> = [], toolResults: string[] = []
    try {
      const result = await stuckLeadRun('run_c12_seam_tier2', db, 'confirmed', specs, toolResults)
      assert.ok(specs.length >= 1, 'the stuck authz lead was handed to the run compiler (was: compiler_unavailable, never proven)')
      const finding = result.confirmedFindings.find(f => f.findingId === 'f_tier2_seam')
      assert.ok(finding, 'the Tier-2 confirmation is a run finding')
      assert.equal(finding.draftId, 'hypothesis_tenancy_canary', 'recorded by the same recorder as a model prove_hypothesis call')
      assert.equal(finding.invariantKind, 'tenant_isolation')
      assert.deepEqual(finding.terminal, { origin: HTTPS_ORIGIN, method: 'GET', path: '/api/items/{id}', impactTier: 'read_disclosure' })
      assert.ok(toolResults.some(c => parseToolSummary(c)?.alreadyConfirmed === true), 'a later branch is told the endpoint is already confirmed (confirmed-endpoint ledger)')
      const lanes = db.prepare(`SELECT lane, count(*) AS n FROM ${FRONTIER_ITEMS_TABLE} WHERE run_id = ? GROUP BY lane`).all('run_c12_seam_tier2') as Array<{ lane: string; n: number }>
      assert.ok((lanes.find(l => l.lane === 'lead')?.n ?? 0) >= 1, `Lead Market leads live in the run DB (lanes=${JSON.stringify(lanes)})`)
    } finally { db.close() }
    const refutedDb = new DatabaseSync(':memory:'), refutedSpecs: Array<{ readonly hypothesisClass: string }> = []
    try {
      const refuted = await stuckLeadRun('run_c12_seam_tier2_refuted', refutedDb, 'refuted', refutedSpecs, [])
      assert.ok(refutedSpecs.length >= 1)
      assert.equal(refuted.confirmedFindings.length, 0, 'a refuted proof never becomes a finding')
    } finally { refutedDb.close() }
  })

  it('item 2: full-duplex hunters are offered prove_hypothesis only when the run wires its compiler', async () => {
    const hunterTools = async (runId: string, withHost: boolean): Promise<readonly string[]> => {
      const seen = new Set<string>()
      await withEnv({ KOVO_PROVE_HYPOTHESIS_V1: '1' }, () => runOption7V9Engine(baseDeps(runId, {
        leadMarketEnabled: true, fullDuplexHunters: true,
        ...(withHost ? { oracleHandlers: { proveHypothesis: proveHost('refuted', []) } as unknown as Option7EngineDeps['oracleHandlers'] } : {}),
        turnDriver: async req => { if (req.branchId.startsWith('hunter_')) for (const t of req.toolNames) seen.add(t); return [act({ tool: 'complete', summary: 'done' })] },
      })))
      return [...seen]
    }
    assert.ok((await hunterTools('run_c12_seam_hunter_ph', true)).includes('prove_hypothesis'))
    assert.ok(!(await hunterTools('run_c12_seam_hunter_noph', false)).includes('prove_hypothesis'))
  })

  it('item 3: wire evidence and memo admission read structured JSON, never substrings', () => {
    const ops: Record<string, string> = { ex_1: 'GET /api/items/1', ex_3: 'POST /api/items' }
    const rt = new Option7C12Runtime({ runId: 'run_c12_seam_structured', env: EMPTY_ENV, resolveExchangeOp: id => ops[id] })
    const verify = (econ: ReturnType<Option7C12Runtime['economy']>) => econ.observe({ tool: 'verify_chain', args: { terminalExchangeId: 'ex_1' }, summary: REJECT('ex_1') })
    const pretty = rt.economy('pretty')
    assert.equal(verify(pretty).tripped, false)
    pretty.observe({ tool: 'http_send', args: { method: 'POST', path: '/api/items' }, summary: JSON.stringify({ status: 201, exchangeId: 'ex_3', wireSent: true }, null, 2) })
    assert.equal(verify(pretty).tripped, false, 'pretty-printed wire evidence on another operation opens a fresh epoch')
    const prose = rt.economy('prose')
    assert.equal(verify(prose).tripped, false)
    prose.observe({ tool: 'http_send', args: { method: 'POST', path: '/api/items' }, summary: 'policy refused before send; a prior result said "wireSent":true' })
    assert.equal(verify(prose).tripped, true, 'a prose summary quoting "wireSent":true is not wire evidence')

    let reads = 0
    const read = (out: string) => () => { reads += 1; return out }
    assert.equal(parseToolSummary('{"ok":true'), null)
    rt.sourceToolResult('read_source', { path: 'src/a.ts' }, read('{"ok":true, "truncated'), codeMemoLensOf(undefined))
    rt.sourceToolResult('read_source', { path: 'src/a.ts' }, read('{"ok":true}'), codeMemoLensOf(undefined))
    assert.equal(reads, 2, 'a malformed summary that merely starts with {"ok":true is never memoized')
    rt.sourceToolResult('read_source', { path: 'src/b.ts' }, read(JSON.stringify({ ok: true, content: 'x' }, null, 2)), codeMemoLensOf('sinks_parsers_injection'))
    const before = rt.snapshot().codeMemo.crossLensHits
    rt.sourceToolResult('read_source', { path: 'src/b.ts' }, read('unused'), codeMemoLensOf('authz_tenancy_sessions'))
    assert.equal(reads, 3, 'pretty-printed ok:true results are memoized')
    assert.equal(rt.snapshot().codeMemo.crossLensHits, before + 1, 'the producer lens is the caller lens (cross-lens reuse is attributed)')
    const win = () => { reads += 1; return { relPath: 'src/h.ts', startLine: 1, endLine: 9, content: 'handler' } }
    rt.sourceWindow('src/h.ts', 5, win, codeMemoLensOf('sinks_parsers_injection'))
    rt.sourceWindow('src/h.ts', 5, win, codeMemoLensOf('wildcard_free_cook'))
    assert.equal(reads, 4, 'the Tier-2 handler window is read once per run')
    assert.equal(rt.snapshot().codeMemo.crossLensHits, before + 2, 'a handler window records the lead producer lens, so cross-lens reuse is attributed')
    assert.deepEqual(['authz_tenancy_sessions', 'business_logic_crypto_races', 'sinks_parsers_injection', 'client_browser_edge', 'wildcard_free_cook', undefined].map(codeMemoLensOf),
      ['authz-tenancy', 'authz-tenancy', 'non-authz-sinks', 'non-authz-sinks', 'authz-tenancy', 'authz-tenancy'])
  })

  it('item 3: hunter source reads record their own lens in the run CodeMemo', async () => {
    const repoDir = mkdtempSync(join(tmpdir(), 'c12-seam-lens-'))
    mkdirSync(join(repoDir, 'src'))
    writeFileSync(join(repoDir, 'src', 'items.ts'), 'export function getItem(id: string) {\n  return db.items.find(id)\n}\n')
    try {
      const result = await runOption7V9Engine(baseDeps('run_c12_seam_hunter_lens', {
        repoDir, leadMarketEnabled: true,
        turnDriver: async req => (req.branchId.startsWith('hunter_') && req.turn === 1 ? [act({ tool: 'read_source', path: 'src/items.ts' })] : [act({ tool: 'complete', summary: 'done' })]),
      }))
      assert.ok(result.turnEconomics!.codeMemo.crossLensHits >= 1, `authz + sinks hunters share one read across lenses (was: every reader stamped authz-tenancy, crossLensHits=0): ${JSON.stringify(result.turnEconomics!.codeMemo)}`)
    } finally { rmSync(repoDir, { recursive: true, force: true }) }
  })

  it('item 4: phase0.surface_fold carries a bounded truncation summary (RouteGuardIR origin-attribution drops)', async () => {
    const grouped = summarizeSurfaceTruncations([
      { providerId: 'code-routes', budget: 'originAttribution', limit: 0, dropped: 2, reason: 'no approved origin' },
      { providerId: 'code-routes', budget: 'originAttribution', limit: 0, dropped: 3, reason: 'no approved origin' },
      { providerId: 'detector:x', budget: 'maxHypothesesPerDetector', limit: 50, dropped: 1 },
    ])
    assert.deepEqual(grouped, { truncationCount: 3, truncations: [
      { providerId: 'code-routes', budget: 'originAttribution', limit: 0, dropped: 5, reason: 'no approved origin', records: 2 },
      { providerId: 'detector:x', budget: 'maxHypothesesPerDetector', limit: 50, dropped: 1, records: 1 },
    ] })
    assert.deepEqual(summarizeSurfaceTruncations([]), { truncationCount: 0, truncations: [] })

    const events: Array<{ kind: string; detail: Record<string, unknown> }> = [], origins = ['http://a.c12-seam.test', 'http://b.c12-seam.test'], allowed = new Set(origins)
    const grant = { runId: 'run_c12_seam_fold', scopeRevision: 1, tier: 1, allowLocalLab: true, origin: origins[0], maxRpsPerOrigin: 1000, canRead: (o: string) => allowed.has(o), canWrite: () => false, canUseAuth: () => false, audit: () => undefined } as unknown as Grant
    const storage = { upsertEndpoint: () => ({ id: 'ep' }), upsertEndpointParam: () => undefined, event: (_runId: string, kind: string, _message: string, detail: Record<string, unknown>) => { events.push({ kind, detail }) } } as unknown as Parameters<typeof finalizePhase0DiscoverySurface>[0]['storage']
    const out = await withEnv({ KOVO_ROUTE_IR_V2: '1' }, () => finalizePhase0DiscoverySurface({
      storage, runId: 'run_c12_seam_fold', origins, broker: new RequestBroker({ resolve: async () => [] }), grant, signal: new AbortController().signal, maxRequests: 0,
      sourceFiles: new Map([['local/seam/app.ts', "import express from 'express'\nconst app = express()\napp.get('/api/items/:id', (req, res) => res.json({}))\n"]]),
      classify: { riskOf: () => 50, isCsrf: () => false, isObjectId: n => /id$/i.test(n), isUseful: n => n.length > 0 },
    }))
    const fold = events.find(e => e.kind === 'phase0.surface_fold')
    assert.ok(fold && out.truncations.length >= 1, 'a multi-origin target without per-route origin mapping truncates')
    assert.equal(fold.detail.truncationCount, out.truncations.length)
    assert.deepEqual(fold.detail.truncations, summarizeSurfaceTruncations(out.truncations).truncations)
    assert.ok((fold.detail.truncations as ReadonlyArray<{ readonly reason?: string }>).some(t => t.reason === 'multi-origin target without a per-route origin mapping'))
  })
})
