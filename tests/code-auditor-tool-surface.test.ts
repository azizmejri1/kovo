/**
 * Code Auditor tool surface + sink-index walk ceilings (Wave #3 Twenty regression class).
 *
 * - `codeAuditorToolNames` is THE single auditor surface resolver: `emit_blueprint` is offered on every gate
 *   combination, `code_graph` joins whenever the run has a code graph, and every name survives the live driver's
 *   `OPTION7_PI_TOOLS` filter (no silent tool drop). The loop renders its prompt from the offered surface and delegates
 *   `code_graph` to the run executor only when it is on that surface.
 * - The `$0` sink index skips generated / story trees BEFORE they count against `maxFiles`, runs on its own
 *   `run-safety-budgets.ts` ceiling (above the 20k DAO default), and reports which ceiling truncated it.
 * Hermetic (fake drivers, temp repos), < 2s.
 */
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { buildAppKnowledgeIndex } from '../src/server/engine/app-knowledge-index.ts'
import {
  assertCodeAuditorToolSurface,
  CODE_AUDITOR_TOOL_NAMES,
  codeAuditorToolNames,
  runCodeAuditorLoop,
  type CodeAuditorTurnRequest,
} from '../src/server/engine/code-auditor-worker.ts'
import { OPTION7_PI_TOOLS, option7ActiveTools } from '../src/server/engine/live-turn-driver.ts'
import { SwarmBlackboard } from '../src/server/engine/swarm-blackboard.ts'
import { defaultSwarmContextBudget } from '../src/server/engine/swarm-worker.ts'
import {
  DATA_ACCESS_OBLIGATION_SCAN_DEFAULTS,
  DATA_ACCESS_OBLIGATION_SCAN_HARD_CEILINGS,
  resolveCodeAuditorSinkScanBudgets,
  resolveDataAccessObligationScanBudgets,
} from '../src/server/run-safety-budgets.ts'

const GATE_COMBOS = [{ code_graph: false }, { code_graph: true }] as const

describe('code auditor tool surface', () => {
  it('offers emit_blueprint on every gate combination, and code_graph exactly when the run has a code graph', () => {
    for (const gates of GATE_COMBOS) {
      const names = codeAuditorToolNames(gates)
      assert.ok(
        names.includes('emit_blueprint'),
        `emit_blueprint missing for ${JSON.stringify(gates)}`,
      )
      assert.equal(names.includes('code_graph'), gates.code_graph)
      for (const t of CODE_AUDITOR_TOOL_NAMES) assert.ok(names.includes(t), `${t} missing`)
      assert.ok(
        !names.some(t => t === 'http_send' || t === 'run_sandbox_script'),
        'auditor stays read-only',
      )
    }
  })

  it('every resolved name survives the live driver provider filter (OPTION7_PI_TOOLS), so none is dropped', () => {
    const declared = new Set(OPTION7_PI_TOOLS.map(t => t.name))
    for (const gates of GATE_COMBOS) {
      const names = codeAuditorToolNames(gates)
      for (const t of names) assert.ok(declared.has(t), `${t} has no provider schema`)
      assert.deepEqual(
        option7ActiveTools(names)
          .map(t => t.name)
          .sort(),
        [...names].sort(),
        'provider-offered tools equal the resolved surface',
      )
    }
  })

  it('assertCodeAuditorToolSurface fails fast on a surface missing emit_blueprint', () => {
    const full = codeAuditorToolNames({ code_graph: true })
    assert.equal(assertCodeAuditorToolSurface(full), full)
    assert.throws(
      () => assertCodeAuditorToolSurface(full.filter(t => t !== 'emit_blueprint')),
      /missing emit_blueprint/,
    )
  })

  it('renders the offered surface into the prompt and delegates code_graph only when offered', async () => {
    const runWith = async (toolNames: readonly string[]) => {
      const delegated: string[] = []
      const results: string[] = []
      const requests: CodeAuditorTurnRequest[] = []
      await runCodeAuditorLoop({
        workerId: 'auditor-surface',
        toolNames,
        driver: async req => {
          requests.push(req)
          return req.turn === 1
            ? { actions: [{ tool: 'code_graph', action: 'stats' }] }
            : { actions: [{ tool: 'complete', summary: 'done' }] }
        },
        executeSource: async (_w, action) => {
          delegated.push(action.tool)
          return '{"ok":true,"tool":"code_graph"}'
        },
        host: {
          blackboard: new SwarmBlackboard(),
          knowledge: buildAppKnowledgeIndex({ routes: [] }),
          origins: ['https://a.test'],
          signal: new AbortController().signal,
          turnBudgetExhausted: () => false,
          isRunStop: () => false,
          onEvent: () => undefined,
        },
        onTurn: rec => {
          for (const e of rec.entries)
            results.push(String((e as { result?: unknown }).result ?? ''))
        },
        onDriverOutcome: () => undefined,
        contextBudget: defaultSwarmContextBudget(),
      })
      return { delegated, results, system: requests[0]!.system }
    }
    const withGraph = await runWith(codeAuditorToolNames({ code_graph: true }))
    assert.deepEqual(withGraph.delegated, ['code_graph'])
    assert.ok(withGraph.system.includes('repo_search, code_graph, emit_blueprint and complete'))
    const minimal = await runWith(CODE_AUDITOR_TOOL_NAMES)
    assert.deepEqual(minimal.delegated, [], 'code_graph is refused when not offered')
    assert.ok(minimal.results.some(r => r.includes('READ_ONLY_AUDITOR')))
    assert.ok(minimal.system.includes('repo_search, emit_blueprint and complete'))
  })
})

function withRepo(files: Record<string, string>, fn: (dir: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-auditor-walk-'))
  try {
    for (const [rel, text] of Object.entries(files)) {
      mkdirSync(dirname(join(dir, rel)), { recursive: true })
      writeFileSync(join(dir, rel), text)
    }
    fn(dir)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

const SQL_SINK =
  'export const list = (org: string) => db.query(`SELECT * FROM t WHERE org = ${org}`)\n'
const filler = (prefix: string, n: number): Record<string, string> =>
  Object.fromEntries(
    Array.from({ length: n }, (_, i) => [`${prefix}/f${i}.ts`, `export const v${i} = ${i}\n`]),
  )
