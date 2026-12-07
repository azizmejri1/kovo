/**
 * Code Auditor sink-family coverage + compute_expr steering: compiled request shapes (dispatch guards, alternate
 * routes) and distinct entrypoints reach every auditor surface (architecture map, Turn-1 briefing, repo_search, the
 * sink-hypothesis lane); static inventories never crowd the sink-hypothesis lane out; the lexical sink walk ranks
 * routed compiled hypotheses first; a prolific auditor is steered onto untouched live-bound sink families (live-turn
 * reminder, dry-streak checkpoint, one-shot per-family complete() refusal); and an endpoint query string folds into
 * the blueprint request shape instead of being dropped. Hermetic (fake drivers, no repo walk), < 2s.
 */
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import {
  SWARM_BLUEPRINT_REQUEST_SHAPE_MAX_CHARS,
} from '../src/server/core/budgets/run-safety-budgets-swarm.ts'
import type { CompiledSinkHypothesis } from '../src/server/discovery/audit/sink-hypothesis-compiler.ts'
import {
  buildAppKnowledgeIndex,
  queryAppKnowledgeIndex,
  renderKnowledgeMatches,
  type AppKnowledgeEntry,
  type AppKnowledgeIndex,
} from '../src/server/engine/app-knowledge-index.ts'
import {
  runCodeAuditorLoop,
  type CodeAuditorHost,
  type CodeAuditorTurnDriver,
  type CodeAuditorTurnRequest,
} from '../src/server/engine/code-auditor-worker.ts'
import type { GridRoute } from '../src/server/engine/proxy-grid.ts'
import {
  SwarmBlackboard,
  type SwarmExploitBlueprint,
} from '../src/server/engine/swarm-blackboard.ts'
import { SWARM_HUNTER_FOCUS_LEADS_RENDER_MAX } from '../src/server/run-safety-budgets.ts'
import { planSwarmWorkUnits, routeModuleOf } from '../src/server/engine/swarm-blackboard.ts'
import {
  EXPRESSION_EVAL_HYPOTHESIS_KICKOFF_RULE,
  MISSING_AUTH_HYPOTHESIS_KICKOFF_RULE,
} from '../src/server/engine/swarm-module-signals.ts'
import {
  blueprintBrief,
  computeExprOracleOf,
  computeExprProveRecipe,
} from '../src/server/engine/swarm-unit-planning.ts'
import {
  buildSwarmHunterPrompt,
  defaultSwarmContextBudget,
  swarmModuleSignals,
  swarmUnitFocus,
} from '../src/server/engine/swarm-worker.ts'
import { INJECTION_SCRIPT_EXAMPLE } from '../src/server/verify/inline/differential-arg-shaping.ts'

const A = 'https://a.test'
const ROUTES: GridRoute[] = [
  {
    routeKey: `GET ${A}/app/view/SpaceA/DocEntry`,
    origin: A,
    method: 'GET',
    pathTemplate: '/app/view/SpaceA/DocEntry',
    authSchemes: [],
    isMutation: false,
    isAuthInfra: false,
    authoritative: true,
  },
]

const SHAPE = 'GET query params: fmt=feed, q=<expr>; alternate routes: /app/get/SpaceA/DocEntry'
const TEMPLATE_FILE = 'templates/SpaceA/DocEntry.xml'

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

const AUTH = hyp({
  id: 'h_auth',
  family: 'authentication',
  kind: 'missing_authentication',
  file: 'src/api/upload.ts',
  operationKey: 'http:POST /api/upload',
  guardedSibling: 'POST /api/files',
  suggestedOracle: 'missing_authentication',
})
const SQL = hyp({
  id: 'h_sql',
  family: 'query_injection',
  kind: 'dynamic_sql_query',
  file: 'src/db/report-query.ts',
  entrypointFile: 'src/api/reports.ts',
  operationKey: 'http:GET /api/reports',
  unboundParams: ['sort'],
  suggestedOracle: 'sqli_boolean',
})
const TEMPLATE = hyp({
  id: 'h_tpl',
  family: 'expression_eval',
  kind: 'template_expression_eval',
  file: TEMPLATE_FILE,
  line: 7,
  entrypointFile: 'src/app/ViewAction.java',
  entrypointLine: 42,
  operationKey: 'http:GET /app/view/SpaceA/DocEntry',
  requestShapeHint: SHAPE,
  unboundParams: ['q'],
  suggestedOracle: 'compute_expr',
})

const knowledgeOf = (
  sinkHypotheses: readonly CompiledSinkHypothesis[],
  extraEntries: readonly AppKnowledgeEntry[] = [],
): AppKnowledgeIndex => {
  const k = buildAppKnowledgeIndex({
    routes: ROUTES,
    staticSurface: { routeIr: [], sinkHypotheses, serverActions: { sourceOnly: [] } },
  })
  return extraEntries.length > 0 ? { ...k, entries: [...k.entries, ...extraEntries] } : k
}

const containsShape = (text: string, label: string): void => {
  for (const needle of ['fmt=feed', 'q=<expr>', '/app/get/SpaceA/DocEntry', 'DocEntry.xml'])
    assert.ok(text.includes(needle), `${label} carries ${needle}`)
}

type Events = Array<{ kind: string; detail: Readonly<Record<string, unknown>> }>

async function runAuditor(
  knowledge: AppKnowledgeIndex,
  turns: CodeAuditorTurnDriver,
  promptPrefixChars?: number,
) {
  const blackboard = new SwarmBlackboard()
  const enqueued: SwarmExploitBlueprint[] = []
  const enqueue = blackboard.enqueueBlueprintUnit.bind(blackboard)
  blackboard.enqueueBlueprintUnit = bp => (enqueued.push(bp), enqueue(bp))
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
  const budget = defaultSwarmContextBudget()
  const summary = await runCodeAuditorLoop({
    workerId: 'auditor-1',
    driver: async req => (requests.push(req), turns(req)),
    executeSource: async () => '{"ok":true}',
    host,
    onTurn: rec => {
      for (const e of rec.entries) results.push(String((e as { result?: unknown }).result ?? ''))
    },
    onDriverOutcome: () => undefined,
    contextBudget: promptPrefixChars ? { ...budget, promptPrefixChars } : budget,
  })
  return { summary, requests, results, events, enqueued }
}

const live = (req: CodeAuditorTurnRequest): string => String(req.messages.at(-1)?.content)
const bp = (vulnClass: string, method: string, endpoint: string, sinkFile: string, n: number) => ({
  tool: 'emit_blueprint',
  callId: `b${n}`,
  vulnClass,
  method,
  endpoint,
  sinkFile,
  sinkLine: 12,
})

describe('compiled request shape + entrypoint reach every auditor surface', () => {
  it('architecture map, Turn-1 briefing and repo_search carry the dispatch guards', () => {
    const k = knowledgeOf([AUTH, SQL, TEMPLATE])
    containsShape(k.architectureMap, 'architectureMap')
    containsShape(k.turnOneBriefing, 'turnOneBriefing')
    const matches = queryAppKnowledgeIndex(k, { kinds: ['sink_hypothesis'] })
    containsShape(renderKnowledgeMatches(matches), 'repo_search')
    assert.ok(
      k.turnOneBriefing.includes('src/app/ViewAction.java:42 -> templates/SpaceA/DocEntry.xml:7'),
    )
    const tpl = matches.find(m => m.entry.id === 'sink:h_tpl')
    assert.ok(tpl?.entry.summary.includes(' entry=src/app/ViewAction.java:42 '))
    const auth = matches.find(m => m.entry.id === 'sink:h_auth')
    assert.ok(auth?.entry.summary.includes('[guarded sibling: POST /api/files]'))
    assert.ok(!auth?.entry.summary.includes(' entry='), 'a co-located entrypoint is not repeated')
  })

})

// ---- hunter compute_expr Mode D parity ----
/**
 * compute_expr hunter proof path (template / expression evaluation leads): a `bp/*` Exploit Blueprint unit for an
 * `ssti` / `code_eval` sink and a `hyp/expression_eval/*` sink-hypothesis unit must teach ONE Mode D
 * `verify_finding({ oracle, script })` calling `ctx.prove.injection` (the only path that mints the host-custody
 * arithmetic challenges), never a sandbox scriptRunId or the AuthZ 3-request proof. The blueprint brief keeps the full
 * request shape (dispatch guards + alternate routes) up to the registered ceiling, and a `bp/*` hunter gets the
 * compiled sink dossier of its endpoint's route module. Hermetic (in-memory blackboard + synthetic index), < 1s.
 */
describe('hunter compute_expr Mode D proof path and bp/* sink dossier', () => {
  const ORIGIN = 'http://127.0.0.1:9'
  const VIEW_ROUTE = '/app/view/SpaceA/DocEntry'
  const ALT_ROUTE = '/app/get/SpaceA/DocEntry'
  const SHAPE = `GET query params: fmt=feed, q=<expr>; alternate routes: ${ALT_ROUTE}`
  const AUTHZ_PROOF = /3-request run_sandbox_script/
  const SCRIPT_RUN_SUBMIT = /submit the scriptRunId/

  const blueprint = (over: Partial<SwarmExploitBlueprint> = {}): SwarmExploitBlueprint => ({
    vulnClass: 'ssti',
    origin: ORIGIN,
    method: 'GET',
    endpoint: VIEW_ROUTE,
    sinkFile: 'templates/DocEntry.tpl',
    sinkLine: 7,
    requestShape: SHAPE,
    oracleId: 'ssti via ctx.prove.injection',
    emittedBy: 'code_auditor',
    ...over,
  })

  const exprHypothesis: CompiledSinkHypothesis = {
    id: 'sink_expr',
    family: 'expression_eval',
    kind: 'template_expression_eval',
    file: 'templates/DocEntry.tpl',
    line: 7,
    entrypointFile: 'templates/DocEntry.tpl',
    entrypointLine: 1,
    entrypointKind: 'http',
    operationKey: `http:GET ${VIEW_ROUTE}`,
    hops: 0,
    unboundParams: ['q'],
    requestShapeHint: SHAPE,
    codeSlice: 'render(request.q)',
    suggestedOracle: 'compute_expr',
    summary: 'caller query text reaches the template evaluator',
  }

  const knowledge = () =>
    buildAppKnowledgeIndex({
      routes: [],
      staticSurface: {
        routeIr: [],
        sinkHypotheses: [exprHypothesis],
        serverActions: { sourceOnly: [] },
      },
    })

  describe('compute_expr hunter Mode D proof path', () => {
    it('maps blueprint labels to compute_expr oracles through the runtime tables only', () => {
      assert.equal(computeExprOracleOf('ssti'), 'ssti')
      assert.equal(computeExprOracleOf('code_eval'), 'code_eval')
      assert.equal(computeExprOracleOf('cmdi'), 'cmdi')
      assert.equal(computeExprOracleOf('template_injection'), 'ssti')
      assert.equal(
        computeExprOracleOf('injection', 'code_eval via ctx.prove.injection'),
        'code_eval',
      )
      assert.equal(computeExprOracleOf('compute_expr'), 'ssti')
      for (const authz of [
        'idor',
        'missing_authentication',
        'tenancy-visibility',
        'sqli_boolean',
        'blind_time_cmdi',
      ])
        assert.equal(computeExprOracleOf(authz, authz), null, authz)
      assert.equal(computeExprOracleOf(), null)
    })

    it('a bp/*/ssti unit brief teaches Mode D ctx.prove.injection, never a sandbox scriptRunId', () => {
      const board = new SwarmBlackboard()
      const res = board.enqueueBlueprintUnit(blueprint())
      assert.ok(res.enqueued)
      const unit = res.unit
      assert.match(unit.module, /^bp\/1\/ssti$/)
      assert.equal(unit.routeModule, routeModuleOf(VIEW_ROUTE))
      const brief = unit.brief ?? ''
      assert.ok(
        brief.includes(INJECTION_SCRIPT_EXAMPLE),
        'carries the single-source injection example',
      )
      assert.ok(brief.includes('verify_finding({ oracle: "ssti", script })'))
      assert.ok(brief.includes(computeExprProveRecipe('ssti')))
      assert.doesNotMatch(brief, SCRIPT_RUN_SUBMIT)
      assert.match(brief, /Suggested oracle: ssti via ctx\.prove\.injection/)
      assert.ok(
        brief.includes(`Request shape: ${SHAPE}`),
        'dispatch guard and alternate route survive',
      )
      const evalBrief = blueprintBrief(blueprint({ vulnClass: 'code_eval', oracleId: 'code_eval' }))
      assert.ok(evalBrief.includes('verify_finding({ oracle: "code_eval", script })'))
      const authz = blueprintBrief(blueprint({ vulnClass: 'idor', oracleId: 'tenancy-visibility' }))
      assert.match(
        authz,
        SCRIPT_RUN_SUBMIT,
        'non-compute_expr blueprints keep the sandbox proof path',
      )
    })

    it('clips the request shape only past the registered ceiling, with an explicit truncation marker', () => {
      const max = SWARM_BLUEPRINT_REQUEST_SHAPE_MAX_CHARS
      const exact = `${SHAPE}, ${'x'.repeat(max - SHAPE.length - 2)}`
      assert.equal(exact.length, max)
      const fits = blueprintBrief(blueprint({ requestShape: exact }))
      assert.ok(fits.includes(`Request shape: ${exact}\n`))
      assert.doesNotMatch(fits, /\[truncated\]/)
      const over = blueprintBrief(blueprint({ requestShape: `${exact}y` }))
      assert.ok(over.includes(`Request shape: ${exact}…[truncated]`))
      assert.ok(!over.includes(`${exact}y`))
    })

    it('a bp/* hunter gets the compiled sink dossier of its endpoint route module', () => {
      const board = new SwarmBlackboard()
      const res = board.enqueueBlueprintUnit(blueprint())
      assert.ok(res.enqueued)
      const focus = swarmUnitFocus(res.unit, res.unit.claimKey)
      assert.equal(focus.routeModule, routeModuleOf(VIEW_ROUTE))
      const prompt = buildSwarmHunterPrompt(
        { workerId: 'h1', role: 'hunter', brief: res.unit.brief ?? '', focus, maxTurns: 10 },
        knowledge(),
      )
      assert.ok(prompt.dossier && prompt.dossier.total === 1, 'dossier bound through routeModule')
      const text = prompt.dossier.text
      assert.match(text, /Sink dossier for bp\/1\/ssti/)
      assert.match(text, /fmt=feed/)
      assert.ok(text.includes(ALT_ROUTE), 'alternate route rendered')
      assert.ok(text.includes('templates/DocEntry.tpl:1'), 'entrypoint file rendered')
      assert.ok(String(prompt.kickoff.content).includes(text))
      assert.doesNotMatch(String(prompt.kickoff.content), /High-signal leads in bp\//)
      const unbound = buildSwarmHunterPrompt(
        {
          workerId: 'h2',
          role: 'hunter',
          brief: '',
          focus: { origin: ORIGIN, module: 'bp/9/ssti' },
          maxTurns: 10,
        },
        knowledge(),
      )
      assert.equal(unbound.dossier?.total, 0, 'a bp/* unit without a route module binds nothing')
    })

    it('a hyp/expression_eval/* unit carries the Mode D kickoff rule, not the AuthZ 3-request proof', () => {
      const index = knowledge()
      const units = planSwarmWorkUnits([ORIGIN], [], swarmModuleSignals(index), {
        hypotheses: index.surface.sinkHypotheses,
      })
      const unit = units.find(u => u.module.startsWith('hyp/expression_eval/'))
      assert.ok(unit, 'expression_eval hypothesis unit planned')
      assert.ok((unit.brief ?? '').includes(computeExprProveRecipe('ssti')))
      const prompt = buildSwarmHunterPrompt(
        {
          workerId: 'h3',
          role: 'hunter',
          brief: unit.brief ?? '',
          focus: swarmUnitFocus(unit, unit.claimKey),
          maxTurns: 10,
        },
        index,
      )
      const content = String(prompt.kickoff.content)
      assert.ok(content.includes(EXPRESSION_EVAL_HYPOTHESIS_KICKOFF_RULE))
      assert.match(EXPRESSION_EVAL_HYPOTHESIS_KICKOFF_RULE, /ctx\.prove\.injection/)
      assert.match(
        EXPRESSION_EVAL_HYPOTHESIS_KICKOFF_RULE,
        /Mode D verify_finding\(\{ oracle, script \}\)/,
      )
      assert.doesNotMatch(content, AUTHZ_PROOF)
      assert.ok(!content.includes(MISSING_AUTH_HYPOTHESIS_KICKOFF_RULE))
      assert.equal(prompt.dossier?.total, 1)
    })
  })
})
