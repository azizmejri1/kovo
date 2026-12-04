/**
 * v11 no pre-pass waterfall — zero blocking multi-turn LLM white-box planner ahead of `matrix_sweep` / the Lead Market.
 *
 * Root cause this locks (3-wide KVM OSS run, documenso + formbricks): `runV9EngineBody` awaited the sharded white-box LLM
 * planner (`wb_mode=sharded_app`, ~170-195 planner turns) BEFORE the engine started, so the whole 25-minute window went to
 * the pre-pass: `matrix_sweep` aborted with 0 slots, `http_send=0`. With the Lead Market on, the 5 multi-lens hunters are
 * the single LLM white-box path (streaming leads beside live verification), so the pre-pass is now $0-LLM: static route
 * matrix + data-access obligations + policy model + deterministic promotion (seconds), and Trivy-backed SCA runs in the
 * background and late-injects into `verify_corroborated`.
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
import { maybeRunV9Option7Engine, type V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import { enrichMatrixSweepRoutes } from '../src/server/engine/matrix-sweep-confirm.ts'
import type { InvestigatorAction, Option7TurnRequest } from '../src/server/engine/option7-coordinator.ts'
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
const isHunter = (req: Option7TurnRequest): boolean => req.asset.assetId.startsWith('asset_hunter_')
const isWhiteBoxPlanner = (req: Option7TurnRequest): boolean => req.asset.assetId.startsWith('asset_whitebox')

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

test('1: hunters mode — the white-box pre-pass makes zero LLM calls, keeps every deterministic dossier, and never blocks on Trivy', async () => {
  const root = buildWorkspace()
  const trivy = gatedTrivy()
  try {
    let driverCalls = 0
    const turnDriver = async (): Promise<InvestigatorAction[]> => { driverCalls += 1; return [] }
    const started = Date.now()
    const res = await Promise.race([
      runWhiteBoxPipeline({ repoDir: root, allowedOrigins: [ORIGIN], allowedPersonas: PRINCIPALS.map(p => p.id), turnDriver, llmAudit: 'hunters', trivyRunner: trivy.runner, env: { ...process.env, KOVO_SCA_TRIVY: '1' } }),
      new Promise<never>((_, reject) => setTimeout(() => reject(new Error('pre-pass blocked on the gated Trivy scan')), 2_500).unref()),
    ])
    assert.equal(driverCalls, 0, 'zero LLM turns in the pre-pass')
    assert.ok(Date.now() - started < 2_500, 'the pre-pass returns in seconds')
    assert.equal(res.matrixStats.mode, 'hunters_stream')
    assert.equal(res.planStats.auditMode, 'hunters_stream')
    assert.equal(res.planStats.hypothesesCount, res.hypotheses.length, 'wb_plan counts the promoted deterministic hypotheses (never 0 when dossiers exist)')
    assert.ok(res.hypotheses.some(h => h.evidenceSource === 'sibling_diff' && /\/invoices\/export$/.test(h.pathTemplate ?? '')), 'sibling-diff dossier promoted at T=0')
    assert.ok((res.obligations?.length ?? 0) > 0, 'data-access obligations ready for the matrix sweep + Lead Market seeds')
    assert.ok(res.deferredScaResults, 'Trivy-backed SCA is deferred to the background')
    trivy.release()
    const deferred = await res.deferredScaResults!
    assert.ok(trivy.calls() >= 1 && deferred.length >= 1, 'the background pass runs Trivy and resolves with app results')

    // Contrast: the classic inline mode (Lead Market OFF) still drives the LLM planner — the switch is what removed it.
    let inlineCalls = 0
    await runWhiteBoxPipeline({ repoDir: root, allowedOrigins: [ORIGIN], allowedPersonas: ['org_a_member'], trivy: 'off', turnDriver: async () => { inlineCalls += 1; return [] } })
    assert.ok(inlineCalls >= 1, 'inline mode keeps the planner')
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
const enrichedRoutesOf = (events: EngineHarness['events']): number =>
  Number((events.find(e => e.kind === 'v9.option7.completed')?.detail?.matrixSweep as Record<string, unknown> | undefined)?.enrichedRoutesCount ?? -1)

interface EngineHarness {
  readonly events: Array<{ kind: string; detail?: Record<string, unknown> }>
  readonly timeline: string[]
  readonly firstTransportMs: () => number | null
  readonly seam: (over: Partial<V9Option7ExecutionSeam>) => V9Option7ExecutionSeam
}

function harness(repoDir: string): EngineHarness {
  const events: EngineHarness['events'] = [], timeline: string[] = [], startedAt = Date.now()
  let firstTransportAt: number | null = null
  return {
    events, timeline, firstTransportMs: () => firstTransportAt,
    seam: over => ({
      storage: {
        event: (_runId, kind, _message, detail) => { events.push({ kind, ...(detail ? { detail } : {}) }) },
        listEndpoints: () => [],
        run: id => ({ id, approvedPersonaIds: PRINCIPALS.map(p => p.id) }),
      },
      v9RepoDir: repoDir,
      routes: BASE_ROUTES,
      principals: PRINCIPALS,
      allowedOrigins: [ORIGIN],
      leadMarketEnabled: true,
      matrixSweepEnabled: true,
      maxTurnsPerBranch: 2,
      v9Transport: async req => {
        firstTransportAt ??= Date.now() - startedAt
        timeline.push(`transport ${req.method} ${req.path}`)
        return { status: 200, exchangeId: `ex_${timeline.length}`, bodyText: '{"ok":true}' }
      },
      v9Verifier: async () => ({ verified: false, reason: 'not reproduced' }),
      ...over,
    }),
  }
}

test('2: runV9EngineBody starts matrix_sweep + live probing at T≈0 with zero planner turns; seam parity (policyLeads, sdlOperations, static routes, obligations) intact', async () => {
  const root = buildWorkspace()
  const h = harness(root)
  // Under the old waterfall the planner turn blocks until live traffic exists — which can never start before it returns.
  let releasePlanner!: () => void, starved = false, plannerTurns = 0, hunterBriefHasObligations = false
  const plannerGate = new Promise<void>(resolve => { releasePlanner = resolve })
  const fallback = setTimeout(() => { starved = true; releasePlanner() }, 4_000)
  try {
    const ok = await maybeRunV9Option7Engine(h.seam({
      policyLeads: POLICY_LEADS,
      sdlOperations: SDL_OPERATIONS,
      v9TurnDriver: async req => {
        if (isWhiteBoxPlanner(req)) { plannerTurns += 1; await plannerGate; return [] }
        if (isHunter(req)) {
          h.timeline.push(`hunter_turn ${req.asset.assetId}`)
          if (JSON.stringify(req.messages).includes('Static data-access obligations')) hunterBriefHasObligations = true
          if (req.asset.assetId === 'asset_hunter_authz_tenancy_sessions' && req.turn === 1) {
            return [act({ tool: 'submit_specialist_leads', leads: [{ operationKey: 'GET /api/projects/{id}', vulnClass: 'bola', targetOracle: 'authz', confidence: 0.9, requiredPersonas: ['org_a_member'], handlerFileLine: 'apps/api/src/server.ts:6', summary: 'Project read lacks a tenant scope' }] })]
          }
          return [act({ tool: 'complete', summary: 'lens exhausted' })]
        }
        return [act({ tool: 'complete', summary: 'n/a' })]
      },
    }), { id: 'run_v11_no_prepass' })
    assert.equal(ok, true)
    assert.equal(starved, false, `matrix_sweep / live traffic must not wait on a white-box planner (timeline: ${h.timeline.slice(0, 8).join(' | ')})`)
    assert.equal(plannerTurns, 0, 'zero blocking multi-turn LLM planner turns ahead of matrix_sweep')
    const firstTransport = h.firstTransportMs()
    assert.ok(firstTransport !== null && firstTransport < 5_000, `live traffic starts at T≈0 (first transport at ${String(firstTransport)}ms)`)
    const firstHunter = h.timeline.findIndex(e => e.startsWith('hunter_turn'))
    assert.ok(firstHunter > 0 && h.timeline.slice(0, firstHunter).some(e => e.startsWith('transport')), 'matrix sweep traffic precedes the hunt')

    // Seam parity (agentic >= --no-llm): the agentic matrix sweep is enriched by at least the --no-llm inputs
    // (repo static routes + obligation route hints + policyLeads + sdlOperations), computed with the --no-llm primitive.
    const noLlmObligations = collectDataAccessObligations(root, { adapters: [tsPrismaTypeormAdapter, pythonDjangoSqlaAdapter, ...POLYGLOT_ORM_ADAPTERS], scopingDiff: diffOrmQueryScoping, env: process.env }).obligations
    const noLlmRoutes = enrichMatrixSweepRoutes({ baseRoutes: BASE_ROUTES, primaryOrigin: ORIGIN, repoDir: root, obligations: noLlmObligations, policyLeads: POLICY_LEADS, sdlOperations: SDL_OPERATIONS })
    assert.ok(noLlmRoutes.some(r => r.method === 'PATCH' && r.pathTemplate.startsWith('/api/members/')) && noLlmRoutes.some(r => r.pathTemplate === '/graphql'))
    assert.ok(enrichedRoutesOf(h.events) >= noLlmRoutes.length, `agentic matrix routes ${enrichedRoutesOf(h.events)} >= --no-llm ${noLlmRoutes.length}`)
    assert.ok(h.timeline.some(e => /^transport GET \/(?:api\/)?invoices/.test(e)), 'static repo routes reached the matrix sweep on the wire')
    assert.ok(hunterBriefHasObligations, 'pre-pass obligations reach the streaming hunters')

    const wbPlan = h.events.find(e => e.kind === 'v9.option7.wb_plan')?.detail
    assert.equal(wbPlan?.auditMode, 'hunters_stream')
    assert.equal(wbPlan?.filesPacked, 0, 'no source packed for an LLM planner')
    const matrixStats = h.events.find(e => e.kind === WB_STATIC_MATRIX_EVENT)?.detail
    assert.equal(matrixStats?.mode, 'hunters_stream')
    assert.ok(Number(matrixStats?.dataAccessObligations ?? 0) > 0, 'obligations collected at T=0')
    const sweep = h.events.find(e => e.kind === 'v9.option7.completed')?.detail?.matrixSweep as Record<string, unknown> | undefined
    assert.ok(sweep && sweep.aborted === false && Number(sweep.slotsExecuted) > 0, `matrix sweep executed slots: ${JSON.stringify(sweep)}`)

    // wb_hypotheses_count: pre-pass dossiers + streamed hunter leads (never 0 when the hunters produced leads).
    const completed = h.events.find(e => e.kind === 'v9.option7.completed')!.detail!
    const hunters = completed.hunters as Record<string, number>
    assert.ok(hunters.leadsEmitted >= 1, JSON.stringify(hunters))
    assert.equal(completed.codeAuditHypotheses, Number(completed.codeAuditHypothesesPrePass) + hunters.leadsEmitted)
    assert.ok(Number(completed.codeAuditHypothesesPrePass) >= Number(wbPlan?.hypothesesCount ?? 0) && Number(wbPlan?.hypothesesCount) > 0)
    // Dropping the seam's policyLeads + sdlOperations shrinks the agentic matrix (they are wired, not incidental).
    const bare = harness(root)
    assert.equal(await maybeRunV9Option7Engine(bare.seam({ v9TurnDriver: async () => [act({ tool: 'complete', summary: 'n/a' })] }), { id: 'run_v11_no_prepass_bare' }), true)
    assert.ok(enrichedRoutesOf(h.events) - enrichedRoutesOf(bare.events) >= 2, `policy + SDL routes (${enrichedRoutesOf(h.events)} vs ${enrichedRoutesOf(bare.events)})`)
  } finally { clearTimeout(fallback); releasePlanner(); rmSync(root, { recursive: true, force: true }) }
})

test('3: aborted mid-hunt — turnsUsed > 0 => durableTranscriptTurns > 0 (no turns_without_durable_transcript)', async () => {
  const root = buildWorkspace()
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v11-noprepass-transcript-'))
  const h = harness(root)
  const ac = new AbortController()
  let maxTurnsUsed = 0, turnsAfterAbort = 0
  try {
    const ok = await maybeRunV9Option7Engine(h.seam({
      signal: ac.signal,
      matrixSweepEnabled: false,
      transcript: { directory: dataDir, sessionId: 'sess_v11_noprepass' },
      onTurn: rec => { maxTurnsUsed = Math.max(maxTurnsUsed, rec.turnsExecuted) },
      v9TurnDriver: async req => {
        if (ac.signal.aborted) turnsAfterAbort += 1
        if (!isHunter(req)) return [act({ tool: 'complete', summary: 'n/a' })]
        if (req.asset.assetId === 'asset_hunter_sinks_parsers_injection') { ac.abort(); throw new Error('provider stream aborted mid-turn (run aborted)') }
        return [act({ tool: 'grep_source', pattern: 'invoice', path: 'apps' })]
      },
    }), { id: 'run_v11_noprepass_abort' })
    assert.equal(typeof ok, 'boolean')
    assert.equal(turnsAfterAbort, 0, 'no turn starts after the abort')
    assert.ok(maxTurnsUsed > 0, 'LLM turns were billed before the abort')
    const db = new DatabaseSync(join(dataDir, 'agent-sessions', 'sess_v11_noprepass.sqlite'), { readOnly: true })
    let durable = 0, turnErrors = 0
    try {
      const rows = db.prepare('SELECT record FROM entries').all() as Array<{ record: string }>
      durable = rows.length; turnErrors = rows.filter(r => String(r.record).includes('TURN_FAILED')).length
    } finally { db.close() }
    assert.ok(durable > 0, 'turnsUsed > 0 => durableTranscriptTurns > 0')
    assert.equal(turnErrors, 1, 'the thrown (aborted) hunter turn is a durable row, not a silent gap')
    assert.equal(h.events.filter(e => e.kind === 'v9.option7.transcript_error').length, 0)
  } finally { rmSync(root, { recursive: true, force: true }); rmSync(dataDir, { recursive: true, force: true }) }
})
