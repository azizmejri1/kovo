/**
 * v11 no pre-pass waterfall — zero blocking multi-turn LLM white-box planner ahead of `matrix_sweep` / the Lead Market.
 *
 * Root cause this locks (3-wide KVM OSS run, documenso + formbricks): `runV9EngineBody` awaited the sharded white-box LLM
 * planner (`wb_mode=sharded_app`, ~170-195 planner turns) BEFORE the engine started, so the whole 25-minute window went to
 * the pre-pass: `matrix_sweep` aborted with 0 slots, `http_send=0`. With the Lead Market on, the 5 multi-lens hunters are
 * the single LLM white-box path (streaming leads beside live verification), so the pre-pass is now $0-LLM: static route
 * matrix + data-access obligations + policy model (seconds). C21 W1-A: that pass is the run session's ONE
 * `SessionStaticSurface`; the engine consumes its obligations and never re-walks the workspace.
 *
 * C17: the hunters are replaced by ONE zero-waterfall `SwarmCoordinator` (scout + elastic hunter pool sharing asset
 * `asset_swarm`, branchId = workerId). C24: the `$0`-LLM matrix sweep runs ONCE in the `RunSession` pre-swarm stage
 * (seconds, zero LLM turns) and hands its result to the engine (`seam.preSwarm`); the swarm launches at engine T=0. Static knowledge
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
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { confirmAutorizeAnomalies } from '../src/server/engine/autorize-confirm.ts'
import {
  executeAutorizeReplay,
  type AutorizeReplayTransport,
} from '../src/server/engine/autorize-replay.ts'
import { CapturedWireVault } from '../src/server/engine/captured-wire-vault.ts'
import { getRunCanaryRegistry } from '../src/server/engine/entity-factory.ts'
import { CODE_AUDITOR_ROLE } from '../src/server/engine/code-auditor-worker.ts'
import { maybeRunV9Option7Engine, type V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import type {
  InvestigatorAction,
  Option7RunResult,
  Option7TurnRequest,
} from '../src/server/engine/option7-coordinator.ts'
import { PersonaObjectLedger } from '../src/server/engine/persona-object-ledger.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
import { diffOrmQueryScoping } from '../src/server/engine/sibling-guard-diff.ts'
import {
  enrichMatrixSweepRoutes,
  runStaticObligationSweep,
} from '../src/server/engine/static-obligation-sweep.ts'
import { WireTemplateCatalog } from '../src/server/engine/wire-template-catalog.ts'

const ORIGIN = 'http://127.0.0.1:4732'
const PRINCIPALS: readonly GridPrincipal[] = [
  {
    id: 'org_a_owner',
    tenantId: 'org-a',
    role: 'owner',
    privilegeTier: 'high',
    authState: 'active',
    multiTenant: false,
  },
  {
    id: 'org_a_member',
    tenantId: 'org-a',
    role: 'member',
    privilegeTier: 'low',
    authState: 'active',
    multiTenant: false,
  },
  {
    id: 'org_b_owner',
    tenantId: 'org-b',
    role: 'owner',
    privilegeTier: 'high',
    authState: 'active',
    multiTenant: false,
  },
]
const route = (method: string, pathTemplate: string): GridRoute => ({
  routeKey: `${ORIGIN} ${method} ${pathTemplate}`,
  origin: ORIGIN,
  method,
  pathTemplate,
  authSchemes: ['bearer'],
  isMutation: method !== 'GET',
  isAuthInfra: false,
  authoritative: true,
})
const act = (a: Record<string, unknown>): InvestigatorAction => a as unknown as InvestigatorAction
/** C17 swarm turns: shared `asset_swarm` + the byte-stable swarm system-prompt marker (never retired planner/hunter text). */
const SWARM_SYSTEM_MARKER =
  'You are an autonomous worker in a defensive security QA verification swarm.'
const isSwarmTurn = (req: Option7TurnRequest): boolean =>
  req.asset.assetId === 'asset_swarm' &&
  String(req.messages[0]?.content ?? '').includes(SWARM_SYSTEM_MARKER)
/** Worker kickoff (`--- Worker <id> (<role>) ---`) is the first user message; the LAST message is the live blackboard. */
const kickoffOf = (req: Option7TurnRequest): string =>
  String(req.messages.find(m => m.role === 'user')?.content ?? '')
/** The read-only white-box Code Auditor is a swarm worker (own system prompt, kickoff `(code_auditor) ---`), never a planner. */
const isCodeAuditorTurn = (req: Option7TurnRequest): boolean =>
  req.asset.assetId === 'asset_swarm' && kickoffOf(req).includes(`(${CODE_AUDITOR_ROLE}) ---`)
const isHunterWorker = (req: Option7TurnRequest): boolean =>
  isSwarmTurn(req) && kickoffOf(req).includes('(hunter) ---')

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
  put(
    root,
    'package-lock.json',
    json({
      name: 'platform',
      lockfileVersion: 3,
      packages: {
        '': { name: 'platform', workspaces: ['apps/*'] },
        'node_modules/express': { version: '4.21.2' },
      },
    }),
  )
  put(
    root,
    'apps/api/package.json',
    json({ name: '@platform/api', dependencies: { express: '4.21.2' } }),
  )
  put(
    root,
    'apps/api/src/requireAuth.ts',
    'export function requireAuth(req: any, res: any, next: any) { if (!req.headers.authorization) return res.status(401).end(); next() }\n',
  )
  put(
    root,
    'apps/api/src/db.ts',
    "import { PrismaClient } from '@prisma/client'\nexport const db = new PrismaClient()\nexport const prisma = db\n",
  )
  put(
    root,
    'apps/api/prisma/schema.prisma',
    [
      'model Org {',
      '  id String @id',
      '}',
      'model Invoice {',
      '  id     String @id',
      '  amount Int',
      '  orgId  String',
      '  org    Org @relation(fields: [orgId], references: [id])',
      '}',
    ].join('\n') + '\n',
  )
  put(
    root,
    'apps/api/src/invoices.ts',
    "import { prisma } from './db'\nexport async function getInvoice(invoiceId: string) {\n  return prisma.invoice.findUnique({ where: { id: invoiceId } })\n}\n",
  )
  put(
    root,
    'apps/api/src/server.ts',
    [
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
    ].join('\n') + '\n',
  )
  return root
}

/** The run session's ORM obligation pass (`session-static-surface.ts`): the same adapters + scoping diff in every mode. */
const sessionObligations = (root: string) =>
  collectDataAccessObligations(root, {
    adapters: [tsPrismaTypeormAdapter, pythonDjangoSqlaAdapter, ...POLYGLOT_ORM_ADAPTERS],
    scopingDiff: diffOrmQueryScoping,
    env: process.env,
  }).obligations

test('1: the $0-LLM session static pass returns in seconds; its sibling-diff evidence reaches the swarm read-only', () => {
  const root = buildWorkspace()
  try {
    const started = Date.now()
    const obligations = sessionObligations(root)
    const authXRay = analyzeRepoAuthXRay(root)
    assert.ok(
      Date.now() - started < 2_500,
      'the static pass returns in seconds (no Trivy, no LLM planner)',
    )
    assert.ok(
      obligations.length > 0,
      'data-access obligations ready for the matrix sweep + AppKnowledgeIndex',
    )
    // Static knowledge is never promoted into swarm work: it reaches every worker through the read-only index.
    const index = buildAppKnowledgeIndex({ routes: [], authXRay, obligations })
    const asym = index.entries.filter(e => e.kind === 'guard_asymmetry')
    assert.ok(
      asym.some(e => e.method === 'GET' && (e.pathTemplate ?? '').endsWith('/invoices/export')),
      'sibling-diff evidence indexed',
    )
    assert.equal(
      index.stats.byKind.orm_obligation,
      obligations.length,
      'every session obligation is indexed',
    )
    assert.ok(
      index.architectureMap.includes('## guard_asymmetry') &&
        index.architectureMap.includes('/invoices/export'),
    )
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

const POLICY_LEADS: readonly MissingRoleGuardLead[] = [
  {
    id: 'pl_members',
    language: 'typescript',
    resource: 'membership',
    file: 'apps/api/src/server.ts',
    line: 9,
    enclosingSymbol: 'patchMember',
    operationHint: 'PATCH /api/members/{id}',
    routeHint: 'PATCH /api/members/{id}',
    requiredRoles: ['owner'],
    guardedSiblings: [],
    confidence: 'high',
    reason: 'role_defining_mutation',
    rolePremise: {
      kind: 'whitebox_guard_premise',
      resource: 'membership',
      operationHint: 'PATCH /api/members/{id}',
      requiredRoles: ['owner'],
      file: 'apps/api/src/server.ts',
      line: 9,
      evidenceSummary: 'role write without owner check',
    },
  } as MissingRoleGuardLead,
]
const SDL_OPERATIONS = [
  { type: 'Mutation' as const, field: 'renameProject', file: 'apps/api/schema.graphql', line: 3 },
]
const BASE_ROUTES = [route('GET', '/api/projects/{id}')]

interface EngineHarness {
  readonly events: Array<{ kind: string; detail?: Record<string, unknown> }>
  /** Swarm seam events (`seam.onEvent`: `swarm.knowledge_index.built`, `swarm_started`, ...). */
  readonly swarmEvents: Array<{ kind: string; detail?: Record<string, unknown> }>
  readonly timeline: string[]
  readonly firstTransportMs: () => number | null
  readonly result: () => Option7RunResult | null
  readonly seam: (over: Partial<V9Option7ExecutionSeam>) => V9Option7ExecutionSeam
}

/** `transportGate` lets a test hold live traffic until a condition holds (concurrency proof without wall-clock races). */
function harness(repoDir: string, transportGate?: () => Promise<void>): EngineHarness {
  const events: EngineHarness['events'] = [],
    swarmEvents: EngineHarness['swarmEvents'] = [],
    timeline: string[] = []
  const startedAt = Date.now()
  let firstTransportAt: number | null = null,
    result: Option7RunResult | null = null
  return {
    events,
    swarmEvents,
    timeline,
    firstTransportMs: () => firstTransportAt,
    result: () => result,
    seam: over => ({
      hostRolePremises: [],
      storage: {
        event: (_runId, kind, _message, detail) => {
          events.push({ kind, ...(detail ? { detail } : {}) })
        },
        listEndpoints: () => [],
        run: id => ({ id, approvedPersonaIds: PRINCIPALS.map(p => p.id) }),
      },
      v9RepoDir: repoDir,
      routes: BASE_ROUTES,
      principals: PRINCIPALS,
      allowedOrigins: [ORIGIN],
      maxTurnsPerBranch: 2,
      onEvent: (kind, _message, detail) => {
        swarmEvents.push({ kind, ...(detail ? { detail } : {}) })
      },
      onComplete: r => {
        result = r
      },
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
  (h.swarmEvents.find(e => e.kind === 'swarm.knowledge_index.built')?.detail?.byKind ??
    {}) as Record<string, number>
const enrichedRoutesOf = (h: EngineHarness): number =>
  h.result()?.matrixSweep?.enrichedRoutesCount ?? -1

/** The `RunSession` pre-swarm Plane-1 Autorize stage over the seam's inputs (ONE pipeline for both modes). */
async function preSwarmHandoff(
  seam: V9Option7ExecutionSeam,
): Promise<NonNullable<V9Option7ExecutionSeam['preSwarm']>> {
  const allowedOrigins = seam.allowedOrigins ?? []
  const principals = seam.principals ?? []
  const routes = enrichMatrixSweepRoutes({
    baseRoutes: seam.routes ?? [],
    primaryOrigin: allowedOrigins[0] ?? ORIGIN,
    repoDir: seam.v9RepoDir ?? null,
    ...(seam.dataAccessObligations ? { obligations: seam.dataAccessObligations } : {}),
    ...(seam.policyLeads ? { policyLeads: seam.policyLeads } : {}),
    ...(seam.sdlOperations ? { sdlOperations: seam.sdlOperations } : {}),
  })
  const vault = new CapturedWireVault()
  const ledger = seam.personaLedger ?? new PersonaObjectLedger({ principals })
  const transport: AutorizeReplayTransport = async req => {
    const r = await seam.v9Transport!({
      origin: req.origin,
      method: req.method,
      path: req.pathAndQuery,
      headers: req.headers,
      ...(req.body !== undefined ? { body: req.body } : {}),
      ...(req.persona ? { principalId: req.persona } : {}),
    })
    return {
      status: r.status,
      responseHeaders: r.headers ?? { 'content-type': 'application/json' },
      responseBody: r.bodyText ?? '',
      hostExchangeId: r.exchangeId,
    }
  }
  const fallback = await runStaticObligationSweep({
    vault,
    personaLedger: ledger,
    principals,
    routes,
    allowedOrigins,
    transport,
    ...(seam.sdlOperations ? { sdlOperations: seam.sdlOperations } : {}),
  })
  const personas = new Map<string, ResolvedPersona>(
    principals.map(p => [
      p.id,
      {
        id: p.id,
        handle: p.id,
        tenantRef: p.tenantId,
        originAllowlist: allowedOrigins,
      } as unknown as ResolvedPersona,
    ]),
  )
  const replay = await executeAutorizeReplay({
    vault,
    personaLedger: ledger,
    principals,
    personas,
    allowedOrigins,
    transport,
  })
  const canaryRunId = 'run-v11-preswarm-test'
  const entityFactory = getRunCanaryRegistry(canaryRunId).createFactory({
    ledger,
    allowedOrigins,
    transport: async () => ({ status: 0, exchangeId: '', headers: {}, bodyText: '' }),
  })
  const confirm = await confirmAutorizeAnomalies({
    anomalies: replay.anomalies,
    vault,
    principals,
    transport,
    entityFactory,
    hostRolePremises: seam.hostRolePremises,
    canaryRunId,
  })
  return {
    matrixSweep: {
      sweepId: 'autorize_v11_test',
      slotsPlanned: fallback.requestsSent + replay.framesConsidered,
      slotsExecuted: fallback.requestsSent + replay.armsSent,
      anomaliesFound: replay.anomalies.length,
      confirmedCount: confirm.confirmed.length,
      leadsProduced: [],
      aborted: replay.aborted,
      elapsedMs: fallback.elapsedMs + replay.elapsedMs + confirm.elapsedMs,
      enrichedRoutesCount: routes.length,
    },
    confirmed: confirm.confirmed.map(outcome => ({ outcome, findingId: null })),
    autorizeDossiers: confirm.dossiers,
  }
}

/** Run the pre-swarm stage, then the engine over its handoff (the agentic `TurnSource.drive()` order). */
async function runAgentic(seam: V9Option7ExecutionSeam, runId: string): Promise<boolean | null> {
  return maybeRunV9Option7Engine({ ...seam, preSwarm: await preSwarmHandoff(seam) }, { id: runId })
}

test(
  '2: the $0 pre-swarm sweep completes BEFORE the swarm, which launches with zero planner turns; seam parity ' +
    '(policyLeads, sdlOperations, static routes, obligations) reaches both the sweep and the swarm',
  async () => {
    const root = buildWorkspace()
    const h = harness(root)
    let nonSwarmTurns = 0,
      firstSwarmTurnMs: number | null = null,
      repoSearchResult = ''
    const startedAt = Date.now()
    const systemPrompts = new Map<string, string>()
    // The run session's static surface hands the engine its obligations (the engine never re-walks the workspace).
    const noLlmObligations = sessionObligations(root)
    try {
      const ok = await runAgentic(
        h.seam({
          policyLeads: POLICY_LEADS,
          sdlOperations: SDL_OPERATIONS,
          dataAccessObligations: noLlmObligations,
          v9TurnDriver: async req => {
            if (isCodeAuditorTurn(req))
              return [act({ tool: 'complete', summary: 'audit exhausted' })]
            if (!isSwarmTurn(req)) {
              nonSwarmTurns += 1
              return [act({ tool: 'complete', summary: 'n/a' })]
            }
            firstSwarmTurnMs ??= Date.now() - startedAt
            h.timeline.push(`swarm_turn ${req.branchId} t${req.turn}`)
            systemPrompts.set(req.branchId, String(req.messages[0]?.content ?? ''))
            const scout = kickoffOf(req).includes('(scout) ---')
            if (scout && req.turn === 1) {
              return [
                act({
                  tool: 'repo_search',
                  kinds: ['role_premise', 'sdl_operation', 'orm_obligation', 'guard_asymmetry'],
                  limit: 50,
                }),
              ]
            }
            if (scout && req.turn === 2)
              repoSearchResult = String(
                req.messages.findLast(m => m.role === 'tool')?.content ?? '',
              )
            return [act({ tool: 'complete', summary: 'lens exhausted' })]
          },
        }),
        'run_v11_no_prepass',
      )
      assert.equal(ok, true)
      assert.equal(
        nonSwarmTurns,
        0,
        'zero white-box planner (or any non-swarm) LLM turns ahead of matrix_sweep',
      )
      const firstSwarm = h.timeline.findIndex(e => e.startsWith('swarm_turn'))
      assert.ok(
        firstSwarm > 0 && h.timeline.slice(0, firstSwarm).some(e => e.startsWith('transport')),
        `the $0 sweep's traffic precedes the first swarm turn (timeline: ${h.timeline.slice(0, 8).join(' | ')})`,
      )
      const firstTransport = h.firstTransportMs()
      assert.ok(
        firstTransport !== null && firstTransport < 5_000,
        `live traffic starts at T≈0 (first transport at ${String(firstTransport)}ms)`,
      )
      assert.ok(
        firstSwarmTurnMs !== null && firstSwarmTurnMs < 5_000,
        `the swarm starts at T≈0 (${String(firstSwarmTurnMs)}ms)`,
      )
      assert.ok(
        systemPrompts.has('scout-1') &&
          [...systemPrompts.keys()].some(id => id.startsWith('hunter-')),
        'scout + hunter pool at T=0',
      )
      assert.ok(h.swarmEvents.some(e => e.kind === 'swarm_started'))

      // Seam parity (agentic >= --no-llm): the agentic matrix sweep is enriched by at least the --no-llm inputs
      // (repo static routes + obligation route hints + policyLeads + sdlOperations), computed with the --no-llm primitive.
      const noLlmRoutes = enrichMatrixSweepRoutes({
        baseRoutes: BASE_ROUTES,
        primaryOrigin: ORIGIN,
        repoDir: root,
        obligations: noLlmObligations,
        policyLeads: POLICY_LEADS,
        sdlOperations: SDL_OPERATIONS,
      })
      assert.ok(
        noLlmRoutes.some(r => r.method === 'PATCH' && r.pathTemplate.startsWith('/api/members/')),
      )
      assert.ok(noLlmRoutes.some(r => r.pathTemplate === '/graphql'))
      assert.ok(
        enrichedRoutesOf(h) >= noLlmRoutes.length,
        `agentic matrix routes ${enrichedRoutesOf(h)} >= --no-llm ${noLlmRoutes.length}`,
      )
      assert.ok(
        h.timeline.some(e => /^transport GET \/(?:api\/)?invoices/.test(e)),
        `static repo routes reached the matrix sweep on the wire: ${h.timeline.filter(e => e.startsWith('transport')).join(' | ')} enriched=${enrichedRoutesOf(h)}`,
      )
      const sweep = h.events.find(e => e.kind === 'v9.option7.completed')?.detail?.matrixSweep as
        | Record<string, unknown>
        | undefined
      assert.ok(
        sweep && sweep.aborted === false && Number(sweep.slotsExecuted) > 0,
        `matrix sweep executed slots: ${JSON.stringify(sweep)}`,
      )
      assert.ok(
        !h.events.some(e => e.kind === 'v9.option7.wb_static_matrix'),
        'no engine-side white-box re-walk',
      )

      // ... and the same static knowledge reaches the swarm through the read-only AppKnowledgeIndex (C17-E9).
      const byKind = knowledgeByKind(h)
      assert.ok(
        (byKind.orm_obligation ?? 0) >= noLlmObligations.length && noLlmObligations.length > 0,
        JSON.stringify(byKind),
      )
      assert.ok(
        (byKind.role_premise ?? 0) >= 1 && (byKind.sdl_operation ?? 0) >= 1,
        `policyLeads + sdlOperations indexed: ${JSON.stringify(byKind)}`,
      )
      assert.ok(
        (byKind.static_route ?? 0) >= 4 && (byKind.guard_asymmetry ?? 0) >= 1,
        `static routes + sibling diff: ${JSON.stringify(byKind)}`,
      )
      assert.ok(systemPrompts.size >= 2)
      for (const [workerId, system] of systemPrompts) {
        const map = system.slice(system.indexOf('# T=0 Architecture Map'))
        assert.ok(
          system.includes('# T=0 Architecture Map'),
          `${workerId}: Architecture Map in the stable prefix`,
        )
        const markers = [
          '## orm_obligation',
          '## role_premise',
          'PATCH /api/members/{id}',
          '## guard_asymmetry',
          '/api/invoices/export',
        ]
        for (const marker of markers) {
          assert.ok(map.includes(marker), `${workerId}: Architecture Map carries ${marker}`)
        }
        assert.ok(map.includes('graphql operations: '), `${workerId}: SDL operations summarized`)
      }
      for (const id of [
        'policy:pl_members',
        'sdl:Mutation:renameProject',
        '"kind":"orm_obligation"',
        '"kind":"guard_asymmetry"',
      ]) {
        assert.ok(repoSearchResult.includes(id), `repo_search serves ${id} to the worker`)
      }

      const swarm = h.result()?.swarm
      assert.ok(
        swarm && swarm.turnsUsed > 0 && swarm.transcriptInvariantOk,
        JSON.stringify(swarm && { turns: swarm.turnsUsed }),
      )
      // Dropping the seam's policyLeads + sdlOperations shrinks the agentic matrix AND the swarm index (wired, not incidental).
      const bare = harness(root)
      assert.equal(
        await runAgentic(
          bare.seam({ v9TurnDriver: async () => [act({ tool: 'complete', summary: 'n/a' })] }),
          'run_v11_no_prepass_bare',
        ),
        true,
      )
      assert.ok(
        enrichedRoutesOf(h) - enrichedRoutesOf(bare) >= 2,
        `policy + SDL routes (${enrichedRoutesOf(h)} vs ${enrichedRoutesOf(bare)})`,
      )
      assert.equal(knowledgeByKind(bare).role_premise ?? 0, 0)
      assert.equal(knowledgeByKind(bare).sdl_operation ?? 0, 0)
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  },
)

test('3: aborted mid-hunt — turnsUsed > 0 => durableTranscriptTurns > 0 (no turns_without_durable_transcript)', async () => {
  const root = buildWorkspace()
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v11-noprepass-transcript-'))
  const h = harness(root)
  const ac = new AbortController()
  let maxTurnsUsed = 0,
    turnsAfterAbort = 0,
    thrownBy = ''
  try {
    const ok = await maybeRunV9Option7Engine(
      h.seam({
        signal: ac.signal,
        transcript: { directory: dataDir, sessionId: 'sess_v11_noprepass' },
        onTurn: rec => {
          maxTurnsUsed = Math.max(maxTurnsUsed, rec.turnsExecuted)
        },
        v9TurnDriver: async req => {
          if (ac.signal.aborted) turnsAfterAbort += 1
          if (isCodeAuditorTurn(req)) return [act({ tool: 'complete', summary: 'audit exhausted' })]
          if (!isSwarmTurn(req)) return [act({ tool: 'complete', summary: 'n/a' })]
          // The first swarm hunter's provider stream dies with the run abort (keyed by branchId, never by the shared asset).
          if (isHunterWorker(req) && !thrownBy) {
            thrownBy = req.branchId
            ac.abort()
            throw new Error('provider stream aborted mid-turn (run aborted)')
          }
          return [act({ tool: 'grep_source', pattern: 'invoice', path: 'apps' })]
        },
      }),
      { id: 'run_v11_noprepass_abort' },
    )
    assert.equal(typeof ok, 'boolean')
    assert.ok(thrownBy.startsWith('hunter-'), 'a swarm hunter turn threw mid-hunt')
    assert.equal(turnsAfterAbort, 0, 'no turn starts after the abort')
    assert.ok(maxTurnsUsed > 0, 'LLM turns were billed before the abort')
    const db = new DatabaseSync(join(dataDir, 'agent-sessions', 'sess_v11_noprepass.sqlite'), {
      readOnly: true,
    })
    let durable = 0,
      turnErrors = 0,
      thrownRows = 0
    try {
      const rows = (
        db.prepare('SELECT record FROM entries').all() as Array<{ record: string }>
      ).map(r => String(r.record))
      const turnRows = rows.filter(r => r.includes('"kind":"v9.option7.turn"'))
      durable = turnRows.length
      turnErrors = turnRows.filter(r => r.includes('TURN_FAILED')).length
      thrownRows = turnRows.filter(
        r => r.includes('TURN_FAILED') && r.includes(`"${thrownBy}_`),
      ).length
    } finally {
      db.close()
    }
    assert.ok(durable > 0, 'turnsUsed > 0 => durableTranscriptTurns > 0')
    assert.ok(
      durable >= maxTurnsUsed,
      `every billed turn is a durable row (${durable} rows, ${maxTurnsUsed} turns)`,
    )
    assert.equal(
      turnErrors,
      1,
      'the thrown (aborted) hunter turn is a durable row, not a silent gap',
    )
    assert.equal(thrownRows, 1, 'the TURN_FAILED row belongs to the hunter whose turn threw')
    assert.equal(h.events.filter(e => e.kind === 'v9.option7.transcript_error').length, 0)
    const swarm = h.result()?.swarm
    assert.ok(
      swarm &&
        swarm.turnsUsed > 0 &&
        swarm.durableTranscriptTurns > 0 &&
        swarm.transcriptInvariantOk,
      'swarm-level invariant holds',
    )
  } finally {
    rmSync(root, { recursive: true, force: true })
    rmSync(dataDir, { recursive: true, force: true })
  }
})
