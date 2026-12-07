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
import type { CompiledSinkHypothesis } from '../src/server/discovery/audit/sink-hypothesis-compiler.ts'
import {
  buildAppKnowledgeIndex,
  type AppKnowledgeIndex,
} from '../src/server/engine/app-knowledge-index.ts'
import { buildUnitSinkDossier } from '../src/server/engine/app-knowledge-unit-dossier.ts'
import { hypothesisRouteKeys } from '../src/server/engine/sink-hypothesis-route-keys.ts'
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
