/**
 * v11 no pre-pass waterfall — zero blocking multi-turn LLM white-box planner ahead of `matrix_sweep` / the Lead Market.
 *
 * Root cause this locks (3-wide KVM OSS run, documenso + formbricks): `runV9EngineBody` awaited the sharded white-box LLM
 * planner (`wb_mode=sharded_app`, ~170-195 planner turns) BEFORE the engine started, so the whole 25-minute window went to
 * the pre-pass: `matrix_sweep` aborted with 0 slots, `http_send=0`. With the Lead Market on, the 5 multi-lens hunters are
 * the single LLM white-box path (streaming leads beside live verification), so the pre-pass is now $0-LLM: static route
 * matrix + data-access obligations + policy model (seconds), and Trivy-backed SCA runs in the background.
 *
 * C17: the hunters are replaced by ONE zero-waterfall `SwarmCoordinator` (scout + elastic hunter pool sharing asset
 * `asset_swarm`, branchId = workerId) that launches beside the `$0`-LLM matrix-sweep fiber at T=0. Static knowledge
 * (AuthXRay routes + guard asymmetries, obligations, policyLeads, sdlOperations) is never auto-promoted into work: it
 * reaches every worker through the read-only `AppKnowledgeIndex` (T=0 Architecture Map + `repo_search`).
 *
 * Hermetic: synthetic workspace fixture, scripted turn drivers, in-memory transports, temp SQLite transcripts.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import { collectDataAccessObligations } from '../src/server/discovery/audit/data-access-obligations.ts'
import type { MissingRoleGuardLead } from '../src/server/discovery/audit/policy-model-extractor.ts'
import { POLYGLOT_ORM_ADAPTERS } from '../src/server/discovery/audit/orm-adapters/polyglot-ruby-go-java.ts'
import { pythonDjangoSqlaAdapter } from '../src/server/discovery/audit/orm-adapters/python-django-sqla.ts'
import { tsPrismaTypeormAdapter } from '../src/server/discovery/audit/orm-adapters/ts-prisma-typeorm.ts'
import { buildAppKnowledgeIndex } from '../src/server/engine/app-knowledge-index.ts'
import { analyzeRepoAuthXRay } from '../src/server/engine/auth-xray.ts'
import { maybeRunV9Option7Engine, type V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import { enrichMatrixSweepRoutes } from '../src/server/engine/matrix-sweep-confirm.ts'
import type { InvestigatorAction, Option7RunResult, Option7TurnRequest } from '../src/server/engine/option7-coordinator.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
import type { TrivyRunner } from '../src/server/engine/sca-lockfile-scanner.ts'
import { diffOrmQueryScoping } from '../src/server/engine/sibling-guard-diff.ts'
import { runWhiteBoxPipeline, WB_STATIC_MATRIX_EVENT } from '../src/server/engine/whitebox-pipeline.ts'

const ORIGIN = 'http://127.0.0.1:4732'
const PRINCIPALS: readonly GridPrincipal[] = [
  { id: 'org_a_owner', tenantId: 'org-a', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: false },
  { id: 'org_a_member', tenantId: 'org-a', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false },
  { id: 'org_b_owner', tenantId: 'org-b', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: false },
]
const route = (method: string, pathTemplate: string): GridRoute => ({
  routeKey: `${ORIGIN} ${method} ${pathTemplate}`, origin: ORIGIN, method, pathTemplate, authSchemes: ['bearer'],
  isMutation: method !== 'GET', isAuthInfra: false, authoritative: true,
})
const act = (a: Record<string, unknown>): InvestigatorAction => a as unknown as InvestigatorAction
/** C17 swarm turns: shared `asset_swarm` + the byte-stable swarm system-prompt marker (never retired planner/hunter text). */
const SWARM_SYSTEM_MARKER = 'You are an autonomous worker in a defensive security QA verification swarm.'
const isSwarmTurn = (req: Option7TurnRequest): boolean =>
  req.asset.assetId === 'asset_swarm' && String(req.messages[0]?.content ?? '').includes(SWARM_SYSTEM_MARKER)
/** Worker kickoff (`--- Worker <id> (<role>) ---`) is the first user message; the LAST message is the live blackboard. */
const kickoffOf = (req: Option7TurnRequest): string => String(req.messages.find(m => m.role === 'user')?.content ?? '')
const isHunterWorker = (req: Option7TurnRequest): boolean => isSwarmTurn(req) && kickoffOf(req).includes('(hunter) ---')

const put = (root: string, rel: string, content: string): void => {
  mkdirSync(dirname(join(root, rel)), { recursive: true })
  writeFileSync(join(root, rel), content, 'utf8')
}
const json = (v: unknown): string => `${JSON.stringify(v, null, 2)}\n`

/** Workspace monorepo (sharded-auditor shape): an Express API whose export route lost its auth middleware + Prisma obligations. */
function buildWorkspace(): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-v11-noprepass-'))
  mkdirSync(join(root, '.git'))
  put(root, 'package.json', json({ name: 'platform', private: true, workspaces: ['apps/*'] }))
  put(root, 'package-lock.json', json({ name: 'platform', lockfileVersion: 3, packages: { '': { name: 'platform', workspaces: ['apps/*'] }, 'node_modules/express': { version: '4.21.2' } } }))
  put(root, 'apps/api/package.json', json({ name: '@platform/api', dependencies: { express: '4.21.2' } }))
  put(root, 'apps/api/src/requireAuth.ts', 'export function requireAuth(req: any, res: any, next: any) { if (!req.headers.authorization) return res.status(401).end(); next() }\n')
  put(root, 'apps/api/src/db.ts', "import { PrismaClient } from '@prisma/client'\nexport const db = new PrismaClient()\nexport const prisma = db\n")
  put(root, 'apps/api/prisma/schema.prisma', [
    'model Org {', '  id String @id', '}',
    'model Invoice {', '  id     String @id', '  amount Int', '  orgId  String', '  org    Org @relation(fields: [orgId], references: [id])', '}',
  ].join('\n') + '\n')
  put(root, 'apps/api/src/invoices.ts', "import { prisma } from './db'\nexport async function getInvoice(invoiceId: string) {\n  return prisma.invoice.findUnique({ where: { id: invoiceId } })\n}\n")
  put(root, 'apps/api/src/server.ts', [
    "import express from 'express'",
    "import { requireAuth } from './requireAuth'",
    "import { db } from './db'",
    'const app = express()',
    'const router = express.Router()',
    "router.get('/invoices', requireAuth, async (req: any, res: any) => res.json(await db.invoice.findMany({ where: { owner: req.user.id } })))",
    "router.post('/invoices', requireAuth, async (req: any, res: any) => res.json(await db.invoice.create({ data: req.body })))",
    "router.delete('/invoices/:id', requireAuth, async (req: any, res: any) => res.json(await db.invoice.delete({ where: { id: req.params.id } })))",
    "router.get('/invoices/export', async (_req: any, res: any) => res.json(await db.invoice.findMany()))",
    "app.use('/api', router)",
    'app.listen(3000)',
  ].join('\n') + '\n')
  return root
}

/** Gated `trivy fs` runner (argv-only mock): it never answers until released, modelling a slow vulnerability-DB scan. */
function gatedTrivy(): { runner: TrivyRunner; calls: () => number; release: () => void } {
  let calls = 0, release!: () => void
  const gate = new Promise<void>(resolve => { release = resolve })
  const runner: TrivyRunner = async () => { calls += 1; await gate; return { ok: true, stdout: JSON.stringify({ SchemaVersion: 2, Results: [] }) } }
  return { runner, calls: () => calls, release }
}

test('1: the $0-LLM white-box pre-pass never blocks on Trivy; its sibling-diff evidence reaches the swarm read-only', async () => {
  const root = buildWorkspace()
  const trivy = gatedTrivy()
  try {
    const started = Date.now()
    const res = await Promise.race([
      runWhiteBoxPipeline({
        repoDir: root, allowedOrigins: [ORIGIN], allowedPersonas: PRINCIPALS.map(p => p.id), trivyRunner: trivy.runner,
        env: { ...process.env, KOVO_SCA_TRIVY: '1' },
      }),
      new Promise<never>((_, reject) => setTimeout(() => reject(new Error('pre-pass blocked on the gated Trivy scan')), 2_500).unref()),
    ])
    assert.ok(Date.now() - started < 2_500, 'the pre-pass returns in seconds')
    assert.equal(res.matrixStats.mode, 'hunters_stream')
    assert.equal(res.planStats.auditMode, 'hunters_stream')
    assert.equal(res.planStats.filesPacked, 0, 'no source packed for an LLM planner (the input has no turn driver at all)')
    // C17: the $0-LLM pre-pass still promotes deterministic dossiers (sibling diff / SCA / obligations); the engine
    // consumes only its obligations, so they never become swarm work (static knowledge stays read-only in the index).
    assert.equal(res.planStats.hypothesesCount, res.hypotheses.length)
    assert.ok(res.hypotheses.length > 0, 'deterministic dossiers are promoted with zero LLM calls')
    assert.equal(res.matrixStats.deterministicAppended, res.hypotheses.length)
    assert.ok(res.hypotheses.some(h => h.anomalyKind === 'missing_auth_vs_siblings'
      && (h as { routeOrAction?: string }).routeOrAction === 'GET /api/invoices/export'), 'sibling-diff dossier promoted')
    assert.ok(res.matrixStats.siblingAnomalies >= 1, 'the sibling-diff anomaly (export route lost requireAuth) is found at T=0')
    assert.ok((res.obligations?.length ?? 0) > 0, 'data-access obligations ready for the matrix sweep + AppKnowledgeIndex')
    // The same evidence reaches every swarm worker through the engine's AuthXRay -> read-only AppKnowledgeIndex seam.
    const index = buildAppKnowledgeIndex({ routes: [], authXRay: analyzeRepoAuthXRay(root), obligations: res.obligations })
    const asym = index.entries.filter(e => e.kind === 'guard_asymmetry')
    assert.ok(asym.some(e => e.method === 'GET' && (e.pathTemplate ?? '').endsWith('/invoices/export')), 'sibling-diff evidence indexed')
    assert.equal(index.stats.byKind.orm_obligation, res.obligations?.length, 'every pre-pass obligation is indexed')
    assert.ok(index.architectureMap.includes('## guard_asymmetry') && index.architectureMap.includes('/invoices/export'))
    assert.ok(res.deferredScaResults, 'Trivy-backed SCA is deferred to the background')
    trivy.release()
    const deferred = await res.deferredScaResults!
    assert.ok(trivy.calls() >= 1 && deferred.length >= 1, 'the background pass runs Trivy and resolves with app results')
  } finally { trivy.release(); rmSync(root, { recursive: true, force: true }) }
})

const POLICY_LEADS: readonly MissingRoleGuardLead[] = [{
  id: 'pl_members', language: 'typescript', resource: 'membership', file: 'apps/api/src/server.ts', line: 9,
  enclosingSymbol: 'patchMember', operationHint: 'PATCH /api/members/{id}', routeHint: 'PATCH /api/members/{id}',
  requiredRoles: ['owner'], guardedSiblings: [], confidence: 'high', reason: 'role_defining_mutation',
  rolePremise: { kind: 'whitebox_guard_premise', resource: 'membership', operationHint: 'PATCH /api/members/{id}', requiredRoles: ['owner'], file: 'apps/api/src/server.ts', line: 9, evidenceSummary: 'role write without owner check' },
} as MissingRoleGuardLead]
const SDL_OPERATIONS = [{ type: 'Mutation' as const, field: 'renameProject', file: 'apps/api/schema.graphql', line: 3 }]
const BASE_ROUTES = [route('GET', '/api/projects/{id}')]

interface EngineHarness {
  readonly events: Array<{ kind: string; detail?: Record<string, unknown> }>
  /** Swarm / matrix-sweep seam events (`seam.onEvent`: `swarm.knowledge_index.built`, `swarm.matrix_parallel.completed`, ...). */
  readonly swarmEvents: Array<{ kind: string; detail?: Record<string, unknown> }>
  readonly timeline: string[]
  readonly firstTransportMs: () => number | null
  readonly result: () => Option7RunResult | null
  readonly seam: (over: Partial<V9Option7ExecutionSeam>) => V9Option7ExecutionSeam
}

/** `transportGate` lets a test hold live traffic until a condition holds (concurrency proof without wall-clock races). */
function harness(repoDir: string, transportGate?: () => Promise<void>): EngineHarness {
  const events: EngineHarness['events'] = [], swarmEvents: EngineHarness['swarmEvents'] = [], timeline: string[] = []
  const startedAt = Date.now()
  let firstTransportAt: number | null = null, result: Option7RunResult | null = null
  return {
    events, swarmEvents, timeline, firstTransportMs: () => firstTransportAt, result: () => result,
    seam: over => ({
      hostRolePremises: [],
      storage: {
        event: (_runId, kind, _message, detail) => { events.push({ kind, ...(detail ? { detail } : {}) }) },
        listEndpoints: () => [],
        run: id => ({ id, approvedPersonaIds: PRINCIPALS.map(p => p.id) }),
      },
      v9RepoDir: repoDir,
      routes: BASE_ROUTES,
      principals: PRINCIPALS,
      allowedOrigins: [ORIGIN],
      matrixSweepEnabled: true,
      maxTurnsPerBranch: 2,
      onEvent: (kind, _message, detail) => { swarmEvents.push({ kind, ...(detail ? { detail } : {}) }) },
      onComplete: r => { result = r },
      v9Transport: async req => {
        firstTransportAt ??= Date.now() - startedAt
        timeline.push(`transport ${req.method} ${req.path}`)
        await transportGate?.()
        return { status: 200, exchangeId: `ex_${timeline.length}`, bodyText: '{"ok":true}' }
      },
      v9Verifier: async () => ({ verified: false, reason: 'not reproduced' }),
      ...over,
    }),
  }
}

const knowledgeByKind = (h: EngineHarness): Record<string, number> =>
  (h.swarmEvents.find(e => e.kind === 'swarm.knowledge_index.built')?.detail?.byKind ?? {}) as Record<string, number>
const enrichedRoutesOf = (h: EngineHarness): number => h.result()?.matrixSweep?.enrichedRoutesCount ?? -1

test('2: runV9EngineBody launches matrix_sweep + the swarm together at T≈0 with zero planner turns; seam parity '
  + '(policyLeads, sdlOperations, static routes, obligations) reaches both the sweep and the swarm', async () => {
  const root = buildWorkspace()
  // Mutual gate: sweep traffic is held until a swarm turn starts, and every worker's first turn is held until sweep traffic
  // hits the wire. Any waterfall (swarm after sweep, or sweep after an LLM turn) deadlocks until the fallback fires.
  let markSwarmTurn!: () => void, markSweepTraffic!: () => void, starved = false
  const swarmTurnSeen = new Promise<void>(resolve => { markSwarmTurn = resolve })
  const sweepTrafficSeen = new Promise<void>(resolve => { markSweepTraffic = resolve })
  const fallback = setTimeout(() => { starved = true; markSwarmTurn(); markSweepTraffic() }, 4_000)
  const h = harness(root, async () => { markSweepTraffic(); await swarmTurnSeen })
  let nonSwarmTurns = 0, firstSwarmTurnMs: number | null = null, repoSearchResult = ''
  const startedAt = Date.now()
  const systemPrompts = new Map<string, string>()
  try {
    const ok = await maybeRunV9Option7Engine(h.seam({
      policyLeads: POLICY_LEADS,
      sdlOperations: SDL_OPERATIONS,
      v9TurnDriver: async req => {
        if (!isSwarmTurn(req)) { nonSwarmTurns += 1; return [act({ tool: 'complete', summary: 'n/a' })] }
        firstSwarmTurnMs ??= Date.now() - startedAt
        h.timeline.push(`swarm_turn ${req.branchId} t${req.turn}`)
        systemPrompts.set(req.branchId, String(req.messages[0]?.content ?? ''))
        markSwarmTurn()
        if (req.turn === 1) await sweepTrafficSeen
        const scout = kickoffOf(req).includes('(scout) ---')
        if (scout && req.turn === 1) {
          return [act({ tool: 'repo_search', kinds: ['role_premise', 'sdl_operation', 'orm_obligation', 'guard_asymmetry'], limit: 50 })]
        }
        if (scout && req.turn === 2) repoSearchResult = String(req.messages.findLast(m => m.role === 'tool')?.content ?? '')
        return [act({ tool: 'complete', summary: 'lens exhausted' })]
      },
    }), { id: 'run_v11_no_prepass' })
    assert.equal(ok, true)
    assert.equal(starved, false, `matrix_sweep and the swarm must launch concurrently (timeline: ${h.timeline.slice(0, 8).join(' | ')})`)
    assert.equal(nonSwarmTurns, 0, 'zero white-box planner (or any non-swarm) LLM turns ahead of matrix_sweep')
    const firstTransport = h.firstTransportMs()
    assert.ok(firstTransport !== null && firstTransport < 5_000,
      `live traffic starts at T≈0 (first transport at ${String(firstTransport)}ms)`)
    assert.ok(firstSwarmTurnMs !== null && firstSwarmTurnMs < 5_000, `the swarm starts at T≈0 (${String(firstSwarmTurnMs)}ms)`)
    assert.ok(systemPrompts.has('scout-1') && [...systemPrompts.keys()].some(id => id.startsWith('hunter-')), 'scout + hunter pool at T=0')
    const kinds = h.swarmEvents.map(e => e.kind)
    assert.ok(kinds.indexOf('swarm_started') >= 0 && kinds.indexOf('swarm_started') < kinds.indexOf('swarm.matrix_parallel.completed'))

    // Seam parity (agentic >= --no-llm): the agentic matrix sweep is enriched by at least the --no-llm inputs
    // (repo static routes + obligation route hints + policyLeads + sdlOperations), computed with the --no-llm primitive.
    const noLlmObligations = collectDataAccessObligations(root, {
      adapters: [tsPrismaTypeormAdapter, pythonDjangoSqlaAdapter, ...POLYGLOT_ORM_ADAPTERS],
      scopingDiff: diffOrmQueryScoping, env: process.env,
    }).obligations
    const noLlmRoutes = enrichMatrixSweepRoutes({
      baseRoutes: BASE_ROUTES, primaryOrigin: ORIGIN, repoDir: root, obligations: noLlmObligations,
      policyLeads: POLICY_LEADS, sdlOperations: SDL_OPERATIONS,
    })
    assert.ok(noLlmRoutes.some(r => r.method === 'PATCH' && r.pathTemplate.startsWith('/api/members/')))
    assert.ok(noLlmRoutes.some(r => r.pathTemplate === '/graphql'))
    assert.ok(enrichedRoutesOf(h) >= noLlmRoutes.length, `agentic matrix routes ${enrichedRoutesOf(h)} >= --no-llm ${noLlmRoutes.length}`)
    assert.ok(h.timeline.some(e => /^transport GET \/(?:api\/)?invoices/.test(e)),
      'static repo routes reached the matrix sweep on the wire')
    const sweep = h.events.find(e => e.kind === 'v9.option7.completed')?.detail?.matrixSweep as Record<string, unknown> | undefined
    assert.ok(sweep && sweep.aborted === false && Number(sweep.slotsExecuted) > 0, `matrix sweep executed slots: ${JSON.stringify(sweep)}`)
    const matrixStats = h.events.find(e => e.kind === WB_STATIC_MATRIX_EVENT)?.detail
    assert.equal(matrixStats?.mode, 'hunters_stream')
    assert.ok(Number(matrixStats?.dataAccessObligations ?? 0) > 0, 'obligations collected at T=0 ($0-LLM)')

    // ... and the same static knowledge reaches the swarm through the read-only AppKnowledgeIndex (C17-E9).
    const byKind = knowledgeByKind(h)
    assert.ok((byKind.orm_obligation ?? 0) >= noLlmObligations.length && noLlmObligations.length > 0, JSON.stringify(byKind))
    assert.ok((byKind.role_premise ?? 0) >= 1 && (byKind.sdl_operation ?? 0) >= 1,
      `policyLeads + sdlOperations indexed: ${JSON.stringify(byKind)}`)
    assert.ok((byKind.static_route ?? 0) >= 4 && (byKind.guard_asymmetry ?? 0) >= 1,
      `static routes + sibling diff: ${JSON.stringify(byKind)}`)
    assert.ok(systemPrompts.size >= 2)
    for (const [workerId, system] of systemPrompts) {
      const map = system.slice(system.indexOf('# T=0 Architecture Map'))
      assert.ok(system.includes('# T=0 Architecture Map'), `${workerId}: Architecture Map in the stable prefix`)
      const markers = ['## orm_obligation', '## role_premise', 'PATCH /api/members/{id}', '## guard_asymmetry', '/api/invoices/export']
      for (const marker of markers) {
        assert.ok(map.includes(marker), `${workerId}: Architecture Map carries ${marker}`)
      }
      assert.ok(map.includes('graphql operations: '), `${workerId}: SDL operations summarized`)
    }
    for (const id of ['policy:pl_members', 'sdl:Mutation:renameProject', '"kind":"orm_obligation"', '"kind":"guard_asymmetry"']) {
      assert.ok(repoSearchResult.includes(id), `repo_search serves ${id} to the worker`)
    }

    const swarm = h.result()?.swarm
    assert.ok(swarm && swarm.turnsUsed > 0 && swarm.transcriptInvariantOk, JSON.stringify(swarm && { turns: swarm.turnsUsed }))
    // Dropping the seam's policyLeads + sdlOperations shrinks the agentic matrix AND the swarm index (wired, not incidental).
    const bare = harness(root)
    assert.equal(await maybeRunV9Option7Engine(bare.seam({ v9TurnDriver: async () => [act({ tool: 'complete', summary: 'n/a' })] }),
      { id: 'run_v11_no_prepass_bare' }), true)
    assert.ok(enrichedRoutesOf(h) - enrichedRoutesOf(bare) >= 2,
      `policy + SDL routes (${enrichedRoutesOf(h)} vs ${enrichedRoutesOf(bare)})`)
    assert.equal(knowledgeByKind(bare).role_premise ?? 0, 0)
    assert.equal(knowledgeByKind(bare).sdl_operation ?? 0, 0)
  } finally { clearTimeout(fallback); markSwarmTurn(); markSweepTraffic(); rmSync(root, { recursive: true, force: true }) }
})

test('3: aborted mid-hunt — turnsUsed > 0 => durableTranscriptTurns > 0 (no turns_without_durable_transcript)', async () => {
  const root = buildWorkspace()
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v11-noprepass-transcript-'))
  const h = harness(root)
  const ac = new AbortController()
  let maxTurnsUsed = 0, turnsAfterAbort = 0, thrownBy = ''
  try {
    const ok = await maybeRunV9Option7Engine(h.seam({
      signal: ac.signal,
      matrixSweepEnabled: false,
      transcript: { directory: dataDir, sessionId: 'sess_v11_noprepass' },
      onTurn: rec => { maxTurnsUsed = Math.max(maxTurnsUsed, rec.turnsExecuted) },
      v9TurnDriver: async req => {
        if (ac.signal.aborted) turnsAfterAbort += 1
        if (!isSwarmTurn(req)) return [act({ tool: 'complete', summary: 'n/a' })]
        // The first swarm hunter's provider stream dies with the run abort (keyed by branchId, never by the shared asset).
        if (isHunterWorker(req) && !thrownBy) {
          thrownBy = req.branchId
          ac.abort()
          throw new Error('provider stream aborted mid-turn (run aborted)')
        }
        return [act({ tool: 'grep_source', pattern: 'invoice', path: 'apps' })]
      },
    }), { id: 'run_v11_noprepass_abort' })
    assert.equal(typeof ok, 'boolean')
    assert.ok(thrownBy.startsWith('hunter-'), 'a swarm hunter turn threw mid-hunt')
    assert.equal(turnsAfterAbort, 0, 'no turn starts after the abort')
    assert.ok(maxTurnsUsed > 0, 'LLM turns were billed before the abort')
    const db = new DatabaseSync(join(dataDir, 'agent-sessions', 'sess_v11_noprepass.sqlite'), { readOnly: true })
    let durable = 0, turnErrors = 0, thrownRows = 0
    try {
      const rows = (db.prepare('SELECT record FROM entries').all() as Array<{ record: string }>).map(r => String(r.record))
      const turnRows = rows.filter(r => r.includes('"kind":"v9.option7.turn"'))
      durable = turnRows.length
      turnErrors = turnRows.filter(r => r.includes('TURN_FAILED')).length
      thrownRows = turnRows.filter(r => r.includes('TURN_FAILED') && r.includes(`"${thrownBy}_`)).length
    } finally { db.close() }
    assert.ok(durable > 0, 'turnsUsed > 0 => durableTranscriptTurns > 0')
    assert.ok(durable >= maxTurnsUsed, `every billed turn is a durable row (${durable} rows, ${maxTurnsUsed} turns)`)
    assert.equal(turnErrors, 1, 'the thrown (aborted) hunter turn is a durable row, not a silent gap')
    assert.equal(thrownRows, 1, 'the TURN_FAILED row belongs to the hunter whose turn threw')
    assert.equal(h.events.filter(e => e.kind === 'v9.option7.transcript_error').length, 0)
    const swarm = h.result()?.swarm
    assert.ok(swarm && swarm.turnsUsed > 0 && swarm.durableTranscriptTurns > 0 && swarm.transcriptInvariantOk,
      'swarm-level invariant holds')
  } finally { rmSync(root, { recursive: true, force: true }); rmSync(dataDir, { recursive: true, force: true }) }
})
