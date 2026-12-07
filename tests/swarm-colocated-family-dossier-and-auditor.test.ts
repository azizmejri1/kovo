/**
 * Co-located sibling-family sink dossiers + Code Auditor family-scoped coverage (hermetic, < 2s).
 *
 * - A `hyp/<family>/*` hunter dossier attaches every other-family hypothesis on the same route key (primary route or
 *   a compiled alternate route) AFTER its primary blocks, each sibling family with its single-source Mode D recipe,
 *   bounded by `maxChars` with explicit co-located truncation counts (never an orphan section header).
 * - The `swarm.hunter.dossier_ops_injected` seam event carries the co-located counts.
 * - The auditor sink map keeps one lead per (file, sink class); a blueprint credits only the family its
 *   vulnClass / oracleId / proofPath names; a co-located file read around another family's emit stays pending until
 *   re-read; untouched families surface up to `AUDITOR_UNAUDITED_GUARDED_SEEDS_PER_FAMILY` guarded seeds.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { AUDITOR_UNAUDITED_GUARDED_SEEDS_PER_FAMILY } from '../src/server/core/budgets/run-safety-budgets-swarm.ts'
import type { CompiledSinkHypothesis } from '../src/server/discovery/audit/sink-hypothesis-compiler.ts'
import {
  buildAppKnowledgeIndex,
  type AppKnowledgeIndex,
} from '../src/server/engine/app-knowledge-index.ts'
import { buildUnitSinkDossier } from '../src/server/engine/app-knowledge-unit-dossier.ts'
import {
  emittedSinkFamiliesForBlueprint,
  FAMILY_COVERAGE_NUDGE_EVENT,
  hypothesisRouteKeys,
  unauditedFamilyTargets,
} from '../src/server/engine/code-auditor-nudges.ts'
import { renderCodeAuditorSinkIndex } from '../src/server/engine/code-auditor-sinks.ts'
import {
  runCodeAuditorLoop,
  type CodeAuditorHost,
  type CodeAuditorTurnDriver,
  type CodeAuditorTurnRequest,
} from '../src/server/engine/code-auditor-worker.ts'
import type { GridRoute } from '../src/server/engine/proxy-grid.ts'
import { hypothesisUnitModuleOf, SwarmBlackboard } from '../src/server/engine/swarm-blackboard.ts'
import { runSwarm, type SwarmTranscriptSink } from '../src/server/engine/swarm-coordinator.ts'
import {
  computeExprProveRecipe,
  queryDiffProveRecipe,
} from '../src/server/engine/swarm-unit-planning.ts'
import {
  buildSwarmHunterPrompt,
  defaultSwarmContextBudget,
  type SwarmWorkerTurnDriver,
} from '../src/server/engine/swarm-worker.ts'

const A = 'https://a.test'
const VIEW = '/app/view/SpaceA/DocEntry'
const ALT = '/app/get/SpaceA/DocEntry'
const SHARED = 'templates/SpaceA/DocEntry.xml'
const SHAPE = `GET query params: fmt=feed, q=<expr>; alternate routes: ${ALT}`

const ROUTES: GridRoute[] = [VIEW, ALT, '/api/other'].map(p => ({
  routeKey: `GET ${A}${p}`,
  origin: A,
  method: 'GET',
  pathTemplate: p,
  authSchemes: [],
  isMutation: false,
  isAuthInfra: false,
  authoritative: true,
}))

const hyp = (
  h: Pick<CompiledSinkHypothesis, 'id' | 'family' | 'kind' | 'file' | 'operationKey'> &
    Partial<CompiledSinkHypothesis>,
): CompiledSinkHypothesis => ({
  line: 10,
  entrypointFile: h.file,
  entrypointLine: 10,
  entrypointKind: 'http',
  hops: 0,
  unboundParams: [],
  codeSlice: '',
  suggestedOracle: 'lead',
  summary: 'caller-controlled input reaches the sink',
  ...h,
})

const SQL = hyp({
  id: 'h_sql',
  family: 'query_injection',
  kind: 'dynamic_sql_query',
  file: SHARED,
  line: 4,
  operationKey: `http:GET ${VIEW}`,
  unboundParams: ['sort'],
  codeSlice: 'select_rows(request.sort)',
  suggestedOracle: 'sqli_boolean',
})
const EXPR = hyp({
  id: 'h_expr',
  family: 'expression_eval',
  kind: 'template_expression_eval',
  file: SHARED,
  line: 20,
  entrypointFile: 'src/app/ViewAction.java',
  entrypointLine: 42,
  operationKey: `http:GET ${VIEW}`,
  requestShapeHint: SHAPE,
  unboundParams: ['q'],
  codeSlice: 'render(request.q)',
  suggestedOracle: 'compute_expr',
  routeMatchTier: 3,
})
const OTHER = hyp({
  id: 'h_other',
  family: 'expression_eval',
  kind: 'template_expression_eval',
  file: 'templates/Other.xml',
  operationKey: 'http:GET /api/other',
  codeSlice: 'render(request.other)',
})

const knowledgeOf = (hs: readonly CompiledSinkHypothesis[]): AppKnowledgeIndex =>
  buildAppKnowledgeIndex({
    routes: ROUTES,
    staticSurface: { routeIr: [], sinkHypotheses: hs, serverActions: { sourceOnly: [] } },
  })

describe('co-located sibling-family sink dossier', () => {
  it('a hyp/query_injection unit attaches the same-route expression_eval sibling with its Mode D recipe', () => {
    const k = knowledgeOf([SQL, EXPR, OTHER])
    const d = buildUnitSinkDossier(k, { module: hypothesisUnitModuleOf(SQL), origin: A })
    assert.deepEqual(
      [d.total, d.listed, d.truncated, d.coLocatedListed, d.coLocatedTruncated],
      [2, 2, 0, 1, 0],
    )
    assert.deepEqual(d.coLocatedFamilies, ['expression_eval'])
    for (const needle of [
      SQL.codeSlice,
      EXPR.codeSlice,
      `alternate routes: ${ALT}`,
      'template syntax check:',
      `prove recipe: ${computeExprProveRecipe('ssti')}`,
      '[co-located sibling family]',
    ])
      assert.ok(d.text.includes(needle), needle)
    assert.ok(d.text.indexOf(SQL.codeSlice) < d.text.indexOf('## Co-located'), 'primary first')
    assert.ok(!d.text.includes(OTHER.codeSlice), 'an unrelated route is never attached')
    assert.ok(
      !d.text.includes(queryDiffProveRecipe('sqli_boolean')),
      'the primary rule teaches its own',
    )
    const prompt = buildSwarmHunterPrompt(
      {
        workerId: 'h1',
        role: 'hunter',
        brief: '',
        focus: { module: hypothesisUnitModuleOf(SQL), origin: A },
        maxTurns: 5,
      },
      k,
    )
    assert.ok(String(prompt.kickoff.content).includes(computeExprProveRecipe('ssti')))
  })

  it('symmetric direction + alternate-route co-location; unrelated routes stay empty', () => {
    const altSql = { ...SQL, id: 'h_alt_sql', file: 'src/db/q.ts', operationKey: `http:GET ${ALT}` }
    const d = buildUnitSinkDossier(knowledgeOf([EXPR, altSql]), {
      module: hypothesisUnitModuleOf(EXPR),
    })
    assert.deepEqual(d.coLocatedFamilies, ['query_injection'])
    assert.ok(d.text.includes(`prove recipe: ${queryDiffProveRecipe('sqli_boolean')}`))
    assert.deepEqual(hypothesisRouteKeys(EXPR), [`GET ${VIEW}`, `GET ${ALT}`])
    const lone = buildUnitSinkDossier(knowledgeOf([SQL, EXPR, OTHER]), {
      module: hypothesisUnitModuleOf(OTHER),
    })
    assert.deepEqual([lone.coLocatedListed, lone.coLocatedFamilies], [0, []])
  })

  it('maxChars fitting only the primary omits the sibling with explicit counts and no orphan header', () => {
    const k = knowledgeOf([SQL, EXPR])
    const full = buildUnitSinkDossier(k, { module: hypothesisUnitModuleOf(SQL) })
    const primaryOnly = buildUnitSinkDossier(
      k,
      { module: hypothesisUnitModuleOf(SQL) },
      full.text.indexOf('## Co-located') + 8,
    )
    assert.ok(!primaryOnly.text.includes('## Co-located'))
    assert.ok(primaryOnly.text.includes(SQL.codeSlice))
    assert.deepEqual(
      [
        primaryOnly.listed,
        primaryOnly.truncated,
        primaryOnly.coLocatedListed,
        primaryOnly.coLocatedTruncated,
      ],
      [1, 1, 0, 1],
    )
    assert.equal(primaryOnly.listed + primaryOnly.truncated, primaryOnly.total)
    assert.ok(primaryOnly.text.endsWith('…+1 more (repo_search kinds [sink_hypothesis])'))
  })

  it('the hunter seam event carries the co-located counts and families', async () => {
    const events: Array<{ kind: string; detail: Readonly<Record<string, unknown>> }> = []
    const driver: SwarmWorkerTurnDriver = async () => ({ actions: [{ tool: 'complete' }] })
    const transcript: SwarmTranscriptSink = {
      recordTurn: () => undefined,
      flush: async () => undefined,
      turnsWritten: () => 0,
    }
    await runSwarm({
      runId: 'r-colocated',
      origins: [A],
      routes: ROUTES,
      knowledge: knowledgeOf([SQL, EXPR]),
      driver,
      executeTool: async () => 'ok',
      transcript,
      hunterPoolMin: 1,
      hunterPoolMax: 1,
      onEvent: (kind, detail) => events.push({ kind, detail }),
    })
    const injected = events.filter(
      e =>
        e.kind === 'swarm.hunter.dossier_ops_injected' &&
        e.detail.module === hypothesisUnitModuleOf(SQL),
    )
    assert.equal(injected.length, 1)
    const { coLocated, coLocatedTruncated, coLocatedFamilies } = injected[0]!.detail
    assert.deepEqual(
      [coLocated, coLocatedTruncated, coLocatedFamilies],
      [1, 0, ['expression_eval']],
    )
  })
})

describe('Code Auditor co-located family coverage', () => {
  it('the sink map keeps one lead per (file, sink class), still deduping a repeated class', () => {
    const second = { ...EXPR, id: 'h_expr2', line: 30 }
    const text = renderCodeAuditorSinkIndex(
      {
        sinks: [{ file: 'lib/a.ts', line: 1, sinkClass: 'outbound_fetch' }],
        guardAsymmetries: [],
        filesScanned: 2,
        truncated: false,
      },
      [SQL, EXPR, second],
    )
    assert.ok(text.includes(`- ${SHARED}:4 sql_interpolation`), text)
    assert.ok(text.includes(`- ${SHARED}:20 template_eval`), text)
    assert.ok(!text.includes(`${SHARED}:30`), text)
  })

  it('a blueprint credits only its own family; an AuthZ proof path never credits non-AuthZ families', () => {
    const k = knowledgeOf([SQL, EXPR])
    const fam = (b: Parameters<typeof emittedSinkFamiliesForBlueprint>[1]) =>
      [...emittedSinkFamiliesForBlueprint(k, b)].sort()
    const base = { endpoint: VIEW, method: 'GET', sinkFile: SHARED }
    assert.deepEqual(fam({ ...base, vulnClass: 'sqli', proofPath: 'ctx.prove.booleanDiff' }), [
      'query_injection',
    ])
    assert.deepEqual(fam({ ...base, vulnClass: 'x', oracleId: 'x via ctx.prove.injection' }), [
      'expression_eval',
    ])
    assert.deepEqual(fam({ ...base, vulnClass: 'bfla', proofPath: 'ctx.prove.mutation' }), [])
    assert.deepEqual(fam({ ...base, vulnClass: 'x' }), ['expression_eval', 'query_injection'])
  })

  it('untouched families surface up to the per-family guarded seed cap with explicit overflow', () => {
    const guarded = (i: number) => ({
      ...EXPR,
      id: `h_g${i}`,
      file: `templates/G${i}.xml`,
      entrypointFile: `templates/G${i}.xml`,
      operationKey: `http:GET /app/view/SpaceA/G${i}`,
      requestShapeHint: 'GET query params: fmt=feed, q=<expr>',
    })
    const many = Array.from({ length: AUDITOR_UNAUDITED_GUARDED_SEEDS_PER_FAMILY + 1 }, (_, i) =>
      guarded(i),
    )
    const t = unauditedFamilyTargets(knowledgeOf(many), new Set(), new Set(), 3)
    assert.equal(t.seeds.length, AUDITOR_UNAUDITED_GUARDED_SEEDS_PER_FAMILY)
    assert.deepEqual([t.overflow, t.truncated], [1, true])
    const free = { ...guarded(9), requestShapeHint: 'GET query params: q=<expr>' }
    const pair = unauditedFamilyTargets(knowledgeOf([guarded(0), free]), new Set(), new Set(), 3)
    assert.deepEqual([pair.seeds.length, pair.overflow], [1, 0])
  })

  type Events = Array<{ kind: string; detail: Readonly<Record<string, unknown>> }>
  async function runAuditor(knowledge: AppKnowledgeIndex, turns: CodeAuditorTurnDriver) {
    const blackboard = new SwarmBlackboard()
    const enqueued: string[] = []
    const enqueue = blackboard.enqueueBlueprintUnit.bind(blackboard)
    blackboard.enqueueBlueprintUnit = bp => (enqueued.push(bp.vulnClass), enqueue(bp))
    const events: Events = []
    const host: CodeAuditorHost = {
      blackboard,
      knowledge,
      origins: [A],
      signal: new AbortController().signal,
      turnBudgetExhausted: () => false,
      isRunStop: () => false,
      onEvent: (kind, detail) => void events.push({ kind, detail }),
    }
    const requests: CodeAuditorTurnRequest[] = []
    const results: string[] = []
    const summary = await runCodeAuditorLoop({
      workerId: 'auditor-1',
      driver: async req => (requests.push(req), turns(req)),
      executeSource: async () => '{"ok":true}',
      host,
      onTurn: rec => {
        for (const e of rec.entries) results.push(String((e as { result?: unknown }).result ?? ''))
      },
      onDriverOutcome: () => undefined,
      contextBudget: defaultSwarmContextBudget(),
    })
    return { summary, requests, results, events, enqueued }
  }
  const live = (req: CodeAuditorTurnRequest): string => String(req.messages.at(-1)?.content)
  const emit = (
    vulnClass: string,
    endpoint: string,
    sinkFile: string,
    proofPath: string,
    n: number,
  ) => ({
    tool: 'emit_blueprint',
    callId: `b${n}`,
    vulnClass,
    method: 'GET',
    endpoint,
    sinkFile,
    sinkLine: 12,
    proofPath,
  })
  const read = (path: string, n: number) => ({ tool: 'read_source', callId: `r${n}`, path })
  const SECOND_SQL = hyp({
    id: 'h_sql2',
    family: 'query_injection',
    kind: 'dynamic_sql_query',
    file: 'src/db/second.ts',
    operationKey: 'http:GET /api/other',
  })

  it('vulnerable loop: a co-located sqli emit keeps the expression_eval sibling surfaced until ssti is emitted', async () => {
    const k = knowledgeOf([SQL, EXPR, SECOND_SQL])
    const { requests, results, events, summary } = await runAuditor(k, async req => {
      switch (req.turn) {
        case 1:
          return {
            actions: [read(SHARED, 1), emit('sqli', VIEW, SHARED, 'ctx.prove.booleanDiff', 1)],
          }
        case 2:
          return {
            actions: [emit('sqli', '/api/other', 'src/db/second.ts', 'ctx.prove.booleanDiff', 2)],
          }
        case 3:
          return { actions: [emit('ssti', VIEW, SHARED, 'ctx.prove.injection', 3)] }
        default:
          return { actions: [{ tool: 'complete', callId: `c${req.turn}`, reason: 'done' }] }
      }
    })
    const reply = JSON.parse(results.find(r => r.includes('coLocatedHypotheses'))!) as {
      coLocatedHypotheses: Array<{ family: string; requestShape?: string }>
    }
    assert.deepEqual(
      reply.coLocatedHypotheses.map(h => [h.family, h.requestShape]),
      [['expression_eval', SHAPE]],
    )
    const reminder = live(requests[2]!)
    assert.ok(reminder.includes('Unaudited live-bound sink families: expression_eval ('), reminder)
    assert.ok(reminder.includes('src/app/ViewAction.java:42'), reminder)
    assert.ok(!live(requests[3]!).includes('Unaudited live-bound'), 'the ssti emit clears it')
    assert.equal(summary.stopReason, 'complete')
    assert.equal(events.filter(e => e.kind === FAMILY_COVERAGE_NUDGE_EVENT).length, 1)
  })

  it('clean twin: re-reading the shared file clears the pending sibling with zero forced ssti blueprints', async () => {
    const k = knowledgeOf([SQL, EXPR, SECOND_SQL])
    const { requests, summary, enqueued } = await runAuditor(k, async req => {
      switch (req.turn) {
        case 1:
          return {
            actions: [read(SHARED, 1), emit('sqli', VIEW, SHARED, 'ctx.prove.booleanDiff', 1)],
          }
        case 2:
          return {
            actions: [emit('sqli', '/api/other', 'src/db/second.ts', 'ctx.prove.booleanDiff', 2)],
          }
        case 3:
          return { actions: [read(SHARED, 3)] }
        default:
          return { actions: [{ tool: 'complete', callId: `c${req.turn}`, reason: 'done' }] }
      }
    })
    assert.ok(live(requests[2]!).includes('expression_eval ('))
    assert.ok(
      !live(requests[3]!).includes('Unaudited live-bound'),
      'the re-read clears the reminder',
    )
    assert.equal(summary.stopReason, 'complete')
    assert.equal(summary.turnsUsed, 4, 'complete() is accepted without a refusal')
    assert.deepEqual(enqueued, ['sqli', 'sqli'])
  })
})
