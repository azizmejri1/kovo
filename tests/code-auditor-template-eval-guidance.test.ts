/**
 * Code Auditor template / expression evaluation guidance contract (Wave #3 regression class: an auditor that traced a
 * user-controlled parameter into a template renderer yet emitted zero `compute_expr` blueprints).
 *
 * - The rendered auditor system prompt and the `emit_blueprint` tool description carry a template / expression
 *   evaluation lane naming a `compute_expr` oracle, the `ctx.prove.injection` proof path, and the binding fields
 *   (method, route, parameter, sinkFile:sinkLine).
 * - Zero drift: every oracle id the guidance names routes to `compute_expr` in the runtime oracle table, every
 *   `ctx.prove.*` it names is a staged SDK method, and every `emit_blueprint {...}` field it lists is a schema property.
 * - A blueprint emitted exactly as guided is accepted and the hunter brief carries the suggested oracle + proof path.
 * - Defensive framing only: no template delimiters (no raw test strings) in the guidance.
 * Hermetic (fake driver, in-memory blackboard), < 1s.
 */
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { buildAppKnowledgeIndex } from '../src/server/engine/app-knowledge-index.ts'
import { EMIT_BLUEPRINT_TOOL } from '../src/server/engine/code-auditor-emit.ts'
import {
  CODE_AUDITOR_TOOL_NAMES,
  runCodeAuditorLoop,
  type CodeAuditorTurnRequest,
} from '../src/server/engine/code-auditor-worker.ts'
import { SwarmBlackboard, type SwarmWorkUnit } from '../src/server/engine/swarm-blackboard.ts'
import {
  defaultSwarmContextBudget,
  type SwarmWorkerAction,
} from '../src/server/engine/swarm-worker.ts'
import { NON_AUTHZ_ORACLE_FAMILY } from '../src/server/verify/compiler/non-authz-trace-verify.ts'
import {
  NON_AUTHZ_PROVE_SDK_METHODS,
  UNIVERSAL_PROVE_SDK_METHODS,
} from '../src/server/verify/script/plain-reproducer-shim.ts'
import { emitRecipe } from './helpers/cam-recipe-draft.ts'

const STAGED_PROVE_METHODS = new Set<string>([
  ...UNIVERSAL_PROVE_SDK_METHODS,
  ...NON_AUTHZ_PROVE_SDK_METHODS,
])

interface AuditorRun {
  readonly system: string
  readonly results: readonly string[]
  readonly units: readonly SwarmWorkUnit[]
}

async function runAuditor(firstTurn: readonly SwarmWorkerAction[]): Promise<AuditorRun> {
  const requests: CodeAuditorTurnRequest[] = []
  const results: string[] = []
  const units: SwarmWorkUnit[] = []
  const blackboard = new SwarmBlackboard()
  blackboard.onBlueprintUnit(unit => units.push(unit))
  await runCodeAuditorLoop({
    workerId: 'auditor-template-eval',
    toolNames: CODE_AUDITOR_TOOL_NAMES,
    driver: async req => {
      requests.push(req)
      return req.turn === 1
        ? { actions: firstTurn }
        : { actions: [{ tool: 'complete', summary: 'done' }] }
    },
    executeSource: async () => '{"ok":true}',
    host: {
      blackboard,
      knowledge: buildAppKnowledgeIndex({ routes: [] }),
      origins: ['https://a.test'],
      signal: new AbortController().signal,
      turnBudgetExhausted: () => false,
      isRunStop: () => false,
      onEvent: () => undefined,
    },
    onTurn: rec => {
      for (const e of rec.entries) results.push(String((e as { result?: unknown }).result ?? ''))
    },
    onDriverOutcome: () => undefined,
    contextBudget: defaultSwarmContextBudget(),
  })
  return { system: requests[0]!.system, results, units }
}

/** Oracle ids the guidance names after "defect.oracle" (e.g. `defect.oracle ssti (code_eval for ...)`). */
function namedOracleIds(text: string): string[] {
  const ids = new Set<string>()
  for (const m of text.matchAll(
    /defect\.oracle ([a-z_]+) \(([a-z_]+) for expression languages\)/g,
  )) {
    ids.add(m[1]!)
    ids.add(m[2]!)
  }
  return [...ids]
}

describe('code auditor template / expression evaluation guidance', () => {
  it('the system prompt carries a compute_expr lane bound to runtime oracles and staged proof paths', async () => {
    const { system } = await runAuditor([])
    assert.match(system, /Template \/ expression evaluation \(compute_expr\)/)
    for (const engine of ['Velocity', 'FreeMarker', 'Jinja', 'Thymeleaf', 'SpEL', 'OGNL'])
      assert.ok(system.includes(engine), `template engine ${engine} missing from guidance`)
    assert.match(system, /unauthenticated GET \/ POST/)
    assert.match(system, /requestTemplate carrying the parameter/)
    assert.match(system, /guardAnchor\.sinkFile \+ sinkLine/)
    assert.match(system, /bounded arithmetic canary evaluation/)
    assert.match(system, /proveMethod ctx\.prove\.injection/)

    const oracles = namedOracleIds(system)
    assert.ok(oracles.length >= 2, `expected template + expression oracle ids, got ${oracles}`)
    for (const id of oracles)
      assert.equal(NON_AUTHZ_ORACLE_FAMILY[id], 'compute_expr', `${id} must route to compute_expr`)
    for (const m of system.matchAll(/ctx\.prove\.([A-Za-z]+)/g))
      assert.ok(STAGED_PROVE_METHODS.has(m[1]!), `ctx.prove.${m[1]} is not a staged SDK method`)
  })

  it('every emit_blueprint field the prompt lists is a schema property', async () => {
    const { system } = await runAuditor([])
    const listed = /emit_blueprint \{([^}]+)\} \(([^)]+)\)/.exec(system)
    assert.ok(listed, 'prompt lists the emit_blueprint fields')
    type Node = { properties?: Record<string, Node> }
    const props = (EMIT_BLUEPRINT_TOOL.parameters as Node).properties ?? {}
    for (const field of listed[1]!.split(',').map(f => f.trim()))
      assert.ok(field in props, `prompt field ${field} missing from emit_blueprint schema`)
    // Nested `key: a, b` groups name only properties of that sub-schema (prompt <-> schema zero drift).
    for (const group of listed[2]!.split(';')) {
      const [key, fields] = group.split(':').map(s => s.trim())
      const sub = props[key!]?.properties ?? {}
      for (const field of fields!.split(',').map(f => f.trim()))
        assert.ok(field in sub, `prompt field ${key}.${field} missing from emit_blueprint schema`)
    }
  })

  it('the emit_blueprint description names the compute_expr oracle and proof path', () => {
    const d = EMIT_BLUEPRINT_TOOL.description
    assert.match(d, /Template \/ expression evaluation/)
    assert.match(d, /compute_expr/)
    assert.match(d, /proveMethod ctx\.prove\.injection/)
    const oracles = namedOracleIds(d)
    assert.ok(oracles.length >= 2)
    for (const id of oracles) assert.equal(NON_AUTHZ_ORACLE_FAMILY[id], 'compute_expr')
  })

  it('a blueprint emitted as guided is accepted and briefs the hunter with the compute_expr proof path', async () => {
    const run = await runAuditor([
      // Gate A read anchor: a blueprint cites a sink file the auditor read this run.
      { tool: 'read_source', callId: 'r1', path: 'src/render/SearchHandler.java' },
      emitRecipe({
        vulnClass: 'ssti',
        method: 'GET',
        endpoint: '/render/search',
        sinkFile: 'src/render/SearchHandler.java',
        sinkLine: 42,
        oracle: 'ssti',
        proveMethod: 'ctx.prove.injection',
        attackerRole: 'anonymous',
        guardGapKind: 'unsanitized_sink',
        dominatingPredicateKind: 'output_encoding',
      }),
    ])
    assert.ok(
      run.results.some(r => r.includes('"enqueued":true')),
      'blueprint enqueued',
    )
    assert.equal(run.units.length, 1)
    const brief = run.units[0]!.brief ?? ''
    assert.match(brief, /oracle ssti via mode_d_prove \(prove\.injection\)/)
    assert.match(brief, /GET \/render\/search/)
    assert.match(brief, /src\/render\/SearchHandler\.java:42/)
  })

  it('guidance stays defensive: no template delimiters or raw test strings', async () => {
    const { system } = await runAuditor([])
    for (const text of [system, EMIT_BLUEPRINT_TOOL.description])
      assert.doesNotMatch(text, /\{\{|\$\{|#\{|<%|\*\{|#set\b|#eval\b/)
  })
})
