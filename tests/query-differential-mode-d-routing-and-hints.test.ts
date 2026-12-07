/**
 * query_differential (SQLi / NoSQLi boolean pair) hunters are steered onto the single Mode D
 * `verify_finding({ oracle, script })` path that mints the host boolean-pair stamp. The `hyp/query_injection/*`
 * kickoff rule, the planned unit brief, the `bp/*` blueprint brief, the verify_finding prompt / tool description and
 * the Mode D guide all teach `ctx.prove.booleanDiff` (1-template `{{bool}}` + 3-arm form) and tell the hunter to omit
 * exchangeIds / scriptRunId / reproducer; a vulnClass-less `ctx.prove.booleanDiff` / `timingDiff` script routes to
 * its custody oracle. Hermetic (pure functions, no network), < 1s.
 */
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import type { CompiledSinkHypothesis } from '../src/server/discovery/audit/sink-hypothesis-compiler.ts'
import { buildAppKnowledgeIndex } from '../src/server/engine/app-knowledge-index.ts'
import {
  planSwarmWorkUnits,
  type SwarmExploitBlueprint,
} from '../src/server/engine/swarm-blackboard.ts'
import {
  EXPRESSION_EVAL_HYPOTHESIS_KICKOFF_RULE,
  isQueryInjectionHypothesisUnit,
  QUERY_INJECTION_HYPOTHESIS_KICKOFF_RULE,
} from '../src/server/engine/swarm-module-signals.ts'
import {
  blueprintBrief,
  queryDiffOracleOf,
  queryDiffProveRecipe,
} from '../src/server/engine/swarm-unit-planning.ts'
import {
  buildSwarmHunterPrompt,
  swarmModuleSignals,
  swarmUnitFocus,
} from '../src/server/engine/swarm-worker.ts'
import { scriptProveVulnClass } from '../src/server/engine/tools/verify-finding-script-hint.ts'
import {
  VERIFY_FINDING_PI_TOOL,
  VERIFY_FINDING_PROMPT_RULE,
} from '../src/server/engine/tools/verify-finding.ts'
import { BOOLEAN_DIFF_SCRIPT_EXAMPLE } from '../src/server/verify/inline/differential-arg-shaping.ts'
import { VERIFY_FINDING_MODE_D_PROVE_GUIDE } from '../src/server/verify/script/plain-reproducer-shim.ts'

const ORIGIN = 'http://127.0.0.1:9'
const FILTER_ROUTE = '/api/v1/records/filter'
const AUTHZ_PROOF = /3-request run_sandbox_script proof \(victim setup/
const SCRIPT_RUN_SUBMIT = /submit the scriptRunId/
const OMIT_HANDLES = /omit exchangeIds, scriptRunId and reproducer/

const sqlHypothesis: CompiledSinkHypothesis = {
  id: 'sink_sql',
  family: 'query_injection',
  kind: 'dynamic_sql_query',
  file: 'app/services/records_filter.rb',
  line: 12,
  entrypointFile: 'app/controllers/records_controller.rb',
  entrypointLine: 4,
  entrypointKind: 'http',
  operationKey: `http:POST ${FILTER_ROUTE}`,
  hops: 1,
  unboundParams: ['payload'],
  codeSlice: 'where(build_condition(params))',
  suggestedOracle: 'sqli_boolean',
  summary: 'caller filter values reach a dynamically built query',
}

const knowledge = () =>
  buildAppKnowledgeIndex({
    routes: [],
    staticSurface: {
      routeIr: [],
      sinkHypotheses: [sqlHypothesis],
      serverActions: { sourceOnly: [] },
    },
  })

const blueprint = (over: Partial<SwarmExploitBlueprint> = {}): SwarmExploitBlueprint => ({
  vulnClass: 'sqli_boolean',
  origin: ORIGIN,
  method: 'POST',
  endpoint: FILTER_ROUTE,
  sinkFile: 'app/services/records_filter.rb',
  sinkLine: 12,
  emittedBy: 'code_auditor',
  ...over,
})

describe('query_differential Mode D recipe', () => {
  it('teaches the 1-template {{bool}} and 3-arm booleanDiff forms and forbids other trace handles', () => {
    const recipe = queryDiffProveRecipe()
    assert.ok(recipe.includes('verify_finding({ oracle: "sqli_boolean", script }) ONLY'))
    assert.ok(
      queryDiffProveRecipe('nosqli').includes('verify_finding({ oracle: "nosqli", script })'),
    )
    assert.match(recipe, OMIT_HANDLES)
    assert.ok(recipe.includes("'{{bool}}'"), '1-template placeholder')
    assert.ok(recipe.includes("booleanBase: '<valid>'"))
    assert.ok(recipe.includes("persona: '<non-owner>'"))
    assert.ok(recipe.includes(BOOLEAN_DIFF_SCRIPT_EXAMPLE), 'single-source 3-arm example verbatim')
    assert.doesNotMatch(recipe, SCRIPT_RUN_SUBMIT)
  })

  it('maps blueprint labels to query_differential oracles through the runtime family table and alias map only', () => {
    assert.equal(queryDiffOracleOf('sqli_boolean'), 'sqli_boolean')
    assert.equal(
      queryDiffOracleOf('SQLi_Error'),
      'sqli_boolean',
      'error-only probes settle as a boolean pair',
    )
    assert.equal(queryDiffOracleOf('nosqli'), 'nosqli')
    assert.equal(
      queryDiffOracleOf('injection', 'sqli_boolean via ctx.prove.booleanDiff'),
      'sqli_boolean',
    )
    for (const alias of ['sqli', 'sql_injection', 'query_differential'])
      assert.equal(queryDiffOracleOf(alias), 'sqli_boolean', alias)
    assert.equal(queryDiffOracleOf('nosql_injection'), 'nosqli')
    for (const other of ['ssti', 'blind_time_sqli', 'idor', ''])
      assert.equal(queryDiffOracleOf(other, other), null, other)
  })
})

describe('query_differential hunter briefs', () => {
  it('a bp/* sqli blueprint brief routes to Mode D booleanDiff, never a sandbox scriptRunId', () => {
    for (const [vulnClass, oracle] of [
      ['sqli_boolean', 'sqli_boolean'],
      ['sqli_error', 'sqli_boolean'],
      ['nosqli', 'nosqli'],
    ] as const) {
      const brief = blueprintBrief(blueprint({ vulnClass }))
      assert.ok(brief.includes(`verify_finding({ oracle: "${oracle}", script })`), vulnClass)
      assert.ok(brief.includes(queryDiffProveRecipe(oracle)), vulnClass)
      assert.doesNotMatch(brief, SCRIPT_RUN_SUBMIT, vulnClass)
    }
    const ssti = blueprintBrief(blueprint({ vulnClass: 'ssti', oracleId: 'ssti' }))
    assert.ok(!ssti.includes('ctx.prove.booleanDiff'), 'compute_expr keeps its own recipe')
    const authz = blueprintBrief(blueprint({ vulnClass: 'idor', oracleId: 'tenancy-visibility' }))
    assert.match(authz, SCRIPT_RUN_SUBMIT, 'AuthZ blueprints keep the sandbox proof path')
  })

  it('a hyp/query_injection/* unit carries the Mode D booleanDiff brief and kickoff rule', () => {
    const index = knowledge()
    const units = planSwarmWorkUnits([ORIGIN], [], swarmModuleSignals(index), {
      hypotheses: index.surface.sinkHypotheses,
    })
    const unit = units.find(u => u.module.startsWith('hyp/query_injection/'))
    assert.ok(unit, 'query_injection hypothesis unit planned')
    assert.ok(isQueryInjectionHypothesisUnit(unit.module))
    assert.ok((unit.brief ?? '').includes(queryDiffProveRecipe('sqli_boolean')))
    const prompt = buildSwarmHunterPrompt(
      {
        workerId: 'h1',
        role: 'hunter',
        brief: unit.brief ?? '',
        focus: swarmUnitFocus(unit, unit.claimKey),
        maxTurns: 10,
      },
      index,
    )
    const content = String(prompt.kickoff.content)
    assert.ok(content.includes(QUERY_INJECTION_HYPOTHESIS_KICKOFF_RULE))
    assert.match(QUERY_INJECTION_HYPOTHESIS_KICKOFF_RULE, /ctx\.prove\.booleanDiff/)
    assert.match(QUERY_INJECTION_HYPOTHESIS_KICKOFF_RULE, OMIT_HANDLES)
    assert.doesNotMatch(content, AUTHZ_PROOF, 'never the AuthZ 3-request sandbox proof')
    assert.ok(!content.includes(EXPRESSION_EVAL_HYPOTHESIS_KICKOFF_RULE))
    assert.equal(isQueryInjectionHypothesisUnit('hyp/expression_eval/app'), false)
  })
})

describe('verify_finding Mode D surface for host-minted non-AuthZ oracles', () => {
  it('the prompt rule and tool description mark them script only and name the handles to omit', () => {
    for (const [label, text] of [
      ['prompt', VERIFY_FINDING_PROMPT_RULE],
      ['tool', VERIFY_FINDING_PI_TOOL.description],
    ] as const) {
      assert.ok(text.includes('Mode D script only via ctx.prove.booleanDiff'), label)
      assert.ok(text.includes('omit exchangeIds/scriptRunId/reproducer'), label)
    }
  })

  it('the Mode D guide keeps 6 lines and teaches the booleanDiff 1-template form', () => {
    assert.equal(VERIFY_FINDING_MODE_D_PROVE_GUIDE.split('\n').length, 6)
    const line = VERIFY_FINDING_MODE_D_PROVE_GUIDE.split('\n').find(l =>
      l.includes('ctx.prove.booleanDiff('),
    )
    assert.ok(line, 'booleanDiff guide entry rendered')
    assert.ok(line.includes("booleanBase: '<valid>'"))
    assert.ok(line.includes("'{{bool}}'"))
    assert.ok(line.includes('{{boolBase}}/{{boolTrue}}/{{boolFalse}}'))
  })

  it('routes vulnClass-less booleanDiff / timingDiff scripts to their custody oracle', () => {
    const wrap = (body: string): string => `export default async function (ctx) { ${body} }`
    assert.equal(
      scriptProveVulnClass(wrap("await ctx.prove.booleanDiff({ method: 'POST', path: '/x' })")),
      'sqli_boolean',
    )
    assert.equal(
      scriptProveVulnClass(wrap("await ctx.prove.timingDiff({ control: '/a', variant: '/b' })")),
      'blind_time_sqli',
    )
    assert.equal(
      scriptProveVulnClass(
        wrap("await ctx.prove.booleanDiff({ control: '/a', variant: '/b', mode: 'timing' })"),
      ),
      'blind_time_sqli',
    )
    assert.equal(
      scriptProveVulnClass(
        wrap("await ctx.prove.booleanDiff({ vulnClass: 'nosqli', path: '/x' })"),
      ),
      'nosqli',
      'an explicit vulnClass still wins',
    )
    assert.equal(scriptProveVulnClass(wrap("await ctx.prove.injection({ path: '/x' })")), 'ssti')
    assert.equal(scriptProveVulnClass(wrap("await ctx.http.get('/x')")), undefined)
  })
})
