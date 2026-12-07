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
  AUDITOR_UNAUDITED_FAMILY_REMINDER_MAX,
  AUDITOR_UNAUDITED_FAMILY_TRIGGER_EMITS,
  AUDITOR_UNAUDITED_GUARDED_SEEDS_PER_FAMILY,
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
  emittedSinkFamiliesForBlueprint,
  FAMILY_COVERAGE_NUDGE_EVENT,
  foldEndpointQuery,
  sinkHypothesisLane,
  unauditedFamilyTargets,
} from '../src/server/engine/code-auditor-nudges.ts'
import {
  renderCodeAuditorSinkIndex,
  type CodeAuditorSinkIndex,
} from '../src/server/engine/code-auditor-sinks.ts'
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
  it('architecture map, Turn-1 briefing, repo_search and the sink-hypothesis lane carry the dispatch guards', () => {
    const k = knowledgeOf([AUTH, SQL, TEMPLATE])
    containsShape(k.architectureMap, 'architectureMap')
    containsShape(k.turnOneBriefing, 'turnOneBriefing')
    const matches = queryAppKnowledgeIndex(k, { kinds: ['sink_hypothesis'] })
    containsShape(renderKnowledgeMatches(matches), 'repo_search')
    containsShape(sinkHypothesisLane(k).items.join('\n'), 'sinkHypothesisLane')
    assert.ok(
      k.turnOneBriefing.includes('src/app/ViewAction.java:42 -> templates/SpaceA/DocEntry.xml:7'),
    )
    const tpl = matches.find(m => m.entry.id === 'sink:h_tpl')
    assert.ok(tpl?.entry.summary.includes(' entry=src/app/ViewAction.java:42 '))
    const auth = matches.find(m => m.entry.id === 'sink:h_auth')
    assert.ok(auth?.entry.summary.includes('[guarded sibling: POST /api/files]'))
    assert.ok(!auth?.entry.summary.includes(' entry='), 'a co-located entrypoint is not repeated')
  })

  it('static POST inventory is trimmed before the sink-hypothesis lane under a tight prompt prefix', async () => {
    const statics: AppKnowledgeEntry[] = Array.from({ length: 300 }, (_, i) => ({
      id: `ir:src/routes/r${i}.ts:1`,
      kind: 'static_route',
      method: 'POST',
      pathTemplate: `/api/items${i}/update`,
      file: `src/routes/r${i}.ts`,
      line: 1,
      summary: `express POST /api/items${i}/update guards=none`,
      tokens: [],
    }))
    const templates = Array.from({ length: 20 }, (_, i) =>
      hyp({ ...TEMPLATE, id: `h_tpl${i}`, operationKey: `http:GET /app/view/SpaceA/Doc${i}` }),
    )
    const { requests } = await runAuditor(
      knowledgeOf([AUTH, SQL, ...templates], statics),
      async () => ({ actions: [{ tool: 'complete', callId: 'c', reason: 'done' }] }),
      8_000,
    )
    const kickoff = String(requests[0]!.messages[0]?.content)
    for (let i = 0; i < templates.length; i += 1)
      assert.ok(
        kickoff.includes(
          `sink-hypothesis template_expression_eval http:GET /app/view/SpaceA/Doc${i} @`,
        ),
        `tier-1 template_expression_eval row ${i} is kept`,
      )
    assert.ok(kickoff.includes(`[request shape: ${SHAPE}]`))
    const staticRows = kickoff
      .split('\n')
      .filter(l => l.startsWith('- express POST') || l.startsWith('express POST'))
    assert.ok(staticRows.length < statics.length, 'the tier-2 HTTP mutation inventory is trimmed')
  })
})

describe('ranked Code Auditor sink index', () => {
  it('a routed compiled template hypothesis leads lex-early unrouted template walk sites', () => {
    const late = 'zz/views/SpaceA/DocEntry.xml'
    const index: CodeAuditorSinkIndex = {
      sinks: [
        ...Array.from({ length: 30 }, (_, i) => ({
          file: `aa/templates/t${String(i).padStart(2, '0')}.xml`,
          line: 3,
          sinkClass: 'template_eval' as const,
        })),
        { file: late, line: 7, sinkClass: 'template_eval' as const },
      ],
      guardAsymmetries: [],
      filesScanned: 31,
      truncated: false,
    }
    const top = (rendered: string) =>
      rendered
        .split('\n')
        .filter(l => l.startsWith('- ') && !l.startsWith('- …'))
        .slice(0, SWARM_HUNTER_FOCUS_LEADS_RENDER_MAX)
    assert.ok(
      !top(renderCodeAuditorSinkIndex(index)).some(l => l.includes(late)),
      'lex order buries it',
    )
    const ranked = top(
      renderCodeAuditorSinkIndex(index, [
        { kind: 'template_expression_eval', file: late, line: 7 },
      ]),
    )
    assert.equal(ranked[0], `- ${late}:7 template_eval`)
    assert.equal(ranked.filter(l => l.includes(late)).length, 1, 'the walk duplicate is deduped')
  })
})

describe('per-family coverage steering', () => {
  it('a prolific AuthZ / SQL auditor is reminded of the untouched expression_eval family until it reads it', async () => {
    const k = knowledgeOf([AUTH, SQL, TEMPLATE])
    const { requests, events, summary } = await runAuditor(k, async req => {
      switch (req.turn) {
        case 1:
          return {
            actions: [bp('missing_authentication', 'POST', '/api/upload', 'src/api/upload.ts', 1)],
          }
        case 2:
          return {
            actions: [bp('sqli_boolean', 'GET', '/api/reports', 'src/db/report-query.ts', 2)],
          }
        case 3:
          return {
            actions: [
              bp('missing_authentication', 'POST', '/api/upload2', 'src/api/upload2.ts', 3),
            ],
          }
        case 4:
          return {
            actions: [bp('sqli_boolean', 'GET', '/api/reports2', 'src/db/other-query.ts', 4)],
          }
        case 5:
          return { actions: [{ tool: 'read_source', callId: 'r', path: TEMPLATE_FILE }] }
        default:
          return { actions: [{ tool: 'complete', callId: 'c', reason: 'done' }] }
      }
    })
    assert.equal(summary.stopReason, 'complete')
    assert.equal(summary.turnsUsed, 6, 'complete() is accepted once every family was touched')
    assert.ok(
      !live(requests[AUDITOR_UNAUDITED_FAMILY_TRIGGER_EMITS - 1]!).includes('Unaudited live-bound'),
    )
    for (const turn of [3, 4, 5]) {
      const text = live(requests[turn - 1]!)
      assert.ok(
        text.includes('Unaudited live-bound sink families: expression_eval ('),
        `turn ${turn} reminder`,
      )
      assert.ok(text.includes(`[request shape: ${SHAPE}]`))
      assert.ok(!text.includes('query_injection ('), 'covered families are not cited')
    }
    assert.ok(
      !live(requests[5]!).includes('Unaudited live-bound'),
      'the reminder clears after the read',
    )
    const nudges = events.filter(e => e.kind === FAMILY_COVERAGE_NUDGE_EVENT)
    assert.deepEqual(
      nudges.map(e => e.detail),
      [
        {
          workerId: 'auditor-1',
          turn: 3,
          emitted: 2,
          untouchedFamilies: 1,
          shownFamilies: 1,
          overflow: 0,
          truncated: false,
        },
      ],
    )
  })

  it('refuses one complete() after blueprints while a live-bound family is untouched, then accepts', async () => {
    const k = knowledgeOf([SQL, TEMPLATE])
    const { results, events, summary } = await runAuditor(k, async req =>
      req.turn === 1
        ? {
            actions: [
              bp('sqli_boolean', 'GET', '/api/reports', 'src/db/report-query.ts', 1),
              bp('sqli_boolean', 'GET', '/api/reports2', 'src/db/other-query.ts', 2),
            ],
          }
        : { actions: [{ tool: 'complete', callId: `c${req.turn}`, reason: 'done' }] },
    )
    const refusal = results.find(r => r.includes('PREMATURE_COMPLETE'))
    assert.ok(
      refusal?.includes(
        'template_expression_eval http:GET /app/view/SpaceA/DocEntry @ src/app/ViewAction.java:42',
      ),
    )
    assert.ok(refusal?.includes('fmt=feed'))
    assert.equal(summary.stopReason, 'complete')
    assert.equal(summary.turnsUsed, 3, 'the second complete() is accepted')
    const refused = events.filter(e => e.kind === 'swarm.code_auditor.premature_complete_refused')
    assert.deepEqual(
      refused.map(e => [e.detail.unauditedFamilies, e.detail.unauditedFamiliesOverflow]),
      [[1, 0]],
    )
  })

  it('folds an endpoint query string into the blueprint request shape and normalizes the endpoint', async () => {
    const { enqueued } = await runAuditor(knowledgeOf([TEMPLATE]), async req =>
      req.turn === 1
        ? {
            actions: [
              bp(
                'ssti',
                'GET',
                '/app/view/SpaceA/DocEntry?fmt=feed&q=test',
                'src/app/ViewAction.java',
                1,
              ),
            ],
          }
        : { actions: [{ tool: 'complete', callId: 'c', reason: 'done' }] },
    )
    assert.equal(enqueued[0]?.endpoint, '/app/view/SpaceA/DocEntry')
    assert.ok(enqueued[0]?.requestShape?.includes('query fmt=feed&q=test'))
    assert.deepEqual(foldEndpointQuery('/a?x=1', 'query x=1'), {
      endpoint: '/a',
      requestShape: 'query x=1',
    })
    assert.deepEqual(foldEndpointQuery('/a', undefined), {
      endpoint: '/a',
      requestShape: undefined,
    })
  })
})

describe('sink family coverage primitives', () => {
  it('emittedSinkFamiliesForBlueprint matches by sink file, route and runtime oracle tables', () => {
    const k = knowledgeOf([AUTH, SQL, TEMPLATE])
    const fam = (b: Parameters<typeof emittedSinkFamiliesForBlueprint>[1]) =>
      [...emittedSinkFamiliesForBlueprint(k, b)].sort()
    assert.deepEqual(
      fam({ vulnClass: 'x', endpoint: '/z', sinkFile: './src/db/report-query.ts' }),
      ['query_injection'],
    )
    assert.deepEqual(fam({ vulnClass: 'x', endpoint: '/z', sinkFile: 'src/app/ViewAction.java' }), [
      'expression_eval',
    ])
    assert.deepEqual(
      fam({
        vulnClass: 'x',
        method: 'get',
        endpoint: '/app/view/SpaceA/DocEntry',
        sinkFile: 'other.ts',
      }),
      ['expression_eval'],
    )
    assert.deepEqual(fam({ vulnClass: 'template_injection', endpoint: '/z', sinkFile: 'o.ts' }), [
      'expression_eval',
    ])
    assert.deepEqual(
      fam({ vulnClass: 'x', oracleId: 'code_eval', endpoint: '/z', sinkFile: 'o.ts' }),
      ['expression_eval'],
    )
    assert.deepEqual(fam({ vulnClass: 'blind_time_sqli', endpoint: '/z', sinkFile: 'o.ts' }), [
      'query_injection',
    ])
    assert.deepEqual(fam({ vulnClass: 'ssrf', endpoint: '/z', sinkFile: 'o.ts' }), [
      'outbound_ssrf',
    ])
    assert.deepEqual(
      fam({ vulnClass: 'missing_authentication', endpoint: '/z', sinkFile: 'o.ts' }),
      ['authentication'],
    )
    assert.deepEqual(fam({ vulnClass: 'bola', endpoint: '/z', sinkFile: 'o.ts' }), [])
  })

  it('unauditedFamilyTargets picks the riskiest and the dispatch-guarded representative, bounded with overflow', () => {
    const free = hyp({
      id: 'h_free',
      family: 'expression_eval',
      kind: 'template_expression_eval',
      file: 'templates/SpaceA/Free.xml',
      operationKey: 'http:GET /app/view/SpaceA/Free',
      requestShapeHint: 'GET query params: q=<expr>',
      unboundParams: ['q', 'r', 's'],
    })
    // A crawled same-space route with a concrete dispatch guard outranks the exact free-hint route.
    const guarded: CompiledSinkHypothesis = { ...TEMPLATE, routeMatchTier: 2 }
    const unrouted = hyp({
      id: 'h_unrouted',
      family: 'outbound_ssrf',
      kind: 'outbound_ssrf_sink',
      file: 'src/fetcher.ts',
      operationKey: 'template:src/fetcher.ts',
    })
    const k = knowledgeOf([free, guarded, SQL, unrouted])
    const t = unauditedFamilyTargets(k, new Set(), new Set(), AUDITOR_UNAUDITED_FAMILY_REMINDER_MAX)
    assert.deepEqual(
      [...t.families].sort(),
      ['expression_eval', 'query_injection'],
      'unrouted families excluded',
    )
    const tpl = t.seeds.filter(s => s.family === 'expression_eval')
    assert.deepEqual(
      tpl.map(s => s.operationKey),
      ['http:GET /app/view/SpaceA/DocEntry'],
      'the dispatch-guarded hypothesis is the riskiest (one seed, deduped)',
    )
    assert.equal(tpl[0]?.requestShapeHint, SHAPE)
    const one = unauditedFamilyTargets(k, new Set(), new Set(), 1)
    assert.deepEqual([one.shown, one.totalFamilies, one.overflow, one.truncated], [1, 2, 1, true])
    const touched = unauditedFamilyTargets(
      k,
      new Set(['src/api/reports.ts']),
      new Set(['expression_eval']),
      3,
    )
    assert.deepEqual(
      [touched.families, touched.keys],
      [['expression_eval'], ['expression_eval:guarded']],
      'an emitted family still surfaces its unread dispatch-guarded sink',
    )
    const read = unauditedFamilyTargets(
      k,
      new Set(['src/api/reports.ts', TEMPLATE_FILE]),
      new Set(['expression_eval']),
      3,
    )
    assert.equal(read.totalFamilies, 0, 'a read entrypoint / guarded sink and an emitted family')
  })
})

describe('residual dispatch-guarded sink coverage (one unguarded blueprint never satisfies the family)', () => {
  const FREE_FILE = 'templates/SpaceA/Free.xml'
  const free = hyp({
    id: 'h_free',
    family: 'expression_eval',
    kind: 'template_expression_eval',
    file: FREE_FILE,
    operationKey: 'http:GET /app/view/SpaceA/Free',
    requestShapeHint: 'GET query params: q=<expr>',
    unboundParams: ['q'],
    routeMatchTier: 3,
  })
  const guarded: CompiledSinkHypothesis = { ...TEMPLATE, routeMatchTier: 2 }
  const fam = new Set(['expression_eval'])
  const residual = (
    hs: readonly CompiledSinkHypothesis[],
    readFiles: readonly string[],
    emitted: { files?: readonly string[]; routes?: readonly string[] } = {},
  ) =>
    unauditedFamilyTargets(knowledgeOf(hs), new Set(readFiles), fam, 3, {
      files: new Set(emitted.files ?? []),
      routes: new Set(emitted.routes ?? []),
    })

  it('surfaces the unread guarded sink, not the already-audited unguarded one', () => {
    const t = residual([free, guarded], [FREE_FILE], { files: [FREE_FILE] })
    assert.deepEqual(t.keys, ['expression_eval:guarded'])
    assert.deepEqual(
      t.seeds.map(s => s.operationKey),
      ['http:GET /app/view/SpaceA/DocEntry'],
    )
  })

  it('clears on a read of either file, an emitted sink / entry file, the primary or an alternate route', () => {
    const cleared: [string, ReturnType<typeof residual>][] = [
      ['read entry', residual([free, guarded], ['src/app/ViewAction.java'])],
      ['read sink', residual([free, guarded], [`./${TEMPLATE_FILE}`])],
      ['emit sink file', residual([free, guarded], [], { files: [TEMPLATE_FILE] })],
      ['emit entry file', residual([free, guarded], [], { files: ['src/app/ViewAction.java'] })],
      [
        'primary route',
        residual([free, guarded], [], { routes: ['GET /app/view/SpaceA/DocEntry'] }),
      ],
      [
        'alternate route',
        residual([free, guarded], [], { routes: ['GET /app/get/SpaceA/DocEntry'] }),
      ],
    ]
    for (const [label, t] of cleared) assert.equal(t.totalFamilies, 0, label)
    assert.equal(
      residual([free, guarded], [], { routes: ['POST /app/get/SpaceA/DocEntry'] }).totalFamilies,
      1,
      'a different method is not the listed alternate route',
    )
  })

  it('speculative (projected) and offline guarded sinks never raise a residual reminder', () => {
    const projected: CompiledSinkHypothesis = { ...TEMPLATE, id: 'h_p', routeMatchTier: 1 }
    const offline: CompiledSinkHypothesis = {
      ...TEMPLATE,
      id: 'h_o',
      operationKey: `template:${TEMPLATE_FILE}`,
      routeMatchTier: 0,
    }
    assert.equal(residual([free, projected, offline], [FREE_FILE]).totalFamilies, 0)
  })

  it('caps guarded seeds per family with explicit overflow / truncated (never silent)', () => {
    const many = Array.from({ length: AUDITOR_UNAUDITED_GUARDED_SEEDS_PER_FAMILY + 2 }, (_, i) => ({
      ...guarded,
      id: `h_g${i}`,
      file: `templates/SpaceA/G${i}.xml`,
      entrypointFile: `templates/SpaceA/G${i}.xml`,
      operationKey: `http:GET /app/view/SpaceA/G${i}`,
      requestShapeHint: 'GET query params: fmt=feed, q=<expr>',
    }))
    const t = residual([free, ...many], [FREE_FILE])
    assert.equal(t.seeds.length, AUDITOR_UNAUDITED_GUARDED_SEEDS_PER_FAMILY)
    assert.deepEqual([t.totalFamilies, t.overflow, t.truncated], [1, 2, true])
  })

  it('live loop: reminder + one refusal name the guarded sink; a clean-twin read clears both', async () => {
    const k = knowledgeOf([AUTH, free, guarded])
    const { requests, results, events, summary, enqueued } = await runAuditor(k, async req => {
      switch (req.turn) {
        case 1:
          return {
            actions: [bp('missing_authentication', 'POST', '/api/upload', 'src/api/upload.ts', 1)],
          }
        case 2:
          return { actions: [bp('ssti', 'GET', '/app/view/SpaceA/Free', FREE_FILE, 2)] }
        case 3:
          return { actions: [{ tool: 'complete', callId: 'c3', reason: 'done' }] }
        case 4:
          return { actions: [{ tool: 'read_source', callId: 'r', path: TEMPLATE_FILE }] }
        default:
          return { actions: [{ tool: 'complete', callId: `c${req.turn}`, reason: 'done' }] }
      }
    })
    const reminder = live(requests[2]!)
    assert.ok(reminder.includes('expression_eval [unread dispatch-guarded] ('), reminder)
    assert.ok(reminder.includes(`[request shape: ${SHAPE}]`))
    assert.ok(!reminder.includes('SpaceA/Free @'), 'the audited unguarded sink is not cited')
    const refusal = results.find(r => r.includes('PREMATURE_COMPLETE'))
    assert.ok(refusal?.includes('http:GET /app/view/SpaceA/DocEntry'), refusal ?? '')
    assert.ok(!live(requests[4]!).includes('Unaudited live-bound'), 'the read clears the reminder')
    assert.equal(summary.stopReason, 'complete')
    assert.equal(summary.turnsUsed, 5)
    assert.equal(enqueued.length, 2, 'no blueprint is forced for a refuted clean twin')
    const nudges = events.filter(e => e.kind === FAMILY_COVERAGE_NUDGE_EVENT)
    assert.equal(nudges.length, 1, 'the guarded surface key is reported once')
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
