/**
 * C30 Code-Auditor Mission Queue (CAM) cutover: the white-box auditor is THE mission path end to end.
 *   - the static surface (route IR guard origins, sink hypotheses, authorization entries, advisory policy leads) plans
 *     Tier A/B/C missions; advisory leads reach missions but never the kernel's host role premises;
 *   - every mission worker runs behind the frozen shared prefix with a bounded kickoff and a Coverage Gate;
 *   - `emit_blueprint` admission: Gate A read anchor, Gate B skeptic on high-value missions, on-demand Next-Action
 *     pairing of a source-only export;
 *   - a live confirmation of a CAM blueprint mints a Tier-D variant sweep;
 *   - `read_call_chain` is registered + dispatched, `grep_source` dispatch is off-loop, and a turn's independent reads
 *     run concurrently with deterministic result order.
 * Hermetic (fake drivers, temp repo), < 2s.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import type { RouteGuardIRRecord } from '../src/server/discovery/route-ir/types.ts'
import {
  buildAppKnowledgeIndex,
  type AppKnowledgeIndex,
} from '../src/server/engine/app-knowledge-index.ts'
import {
  attachCodeAuditorRuntime,
  type CodeAuditorRuntime,
} from '../src/server/engine/code-auditor-cam.ts'
import { READ_CALL_CHAIN_TOOL } from '../src/server/engine/code-auditor-callchain-pack.ts'
import { CODE_AUDITOR_MISSION_SYSTEM_PREFIX } from '../src/server/engine/code-auditor-missions.ts'
import {
  codeAuditorToolNames,
  runCodeAuditorLoop,
  type CodeAuditorSummary,
  type CodeAuditorTurnRequest,
} from '../src/server/engine/code-auditor-worker.ts'
import { OPTION7_PI_TOOLS } from '../src/server/engine/live-turn-driver.ts'
import { executeInvestigatorAction } from '../src/server/engine/option7-tools.ts'
import { SwarmBlackboard, type SwarmWorkUnit } from '../src/server/engine/swarm-blackboard.ts'
import {
  defaultSwarmContextBudget,
  type SwarmWorkerAction,
} from '../src/server/engine/swarm-worker.ts'
import {
  investigatorToolNames,
  PARALLEL_SAFE_READ_TOOLS,
  runTurnActionsOrdered,
} from '../src/server/engine/tools/registry.ts'
import { emitRecipe } from './helpers/cam-recipe-draft.ts'

const ORIGIN = 'https://app.test'
const REPO = mkdtempSync(join(tmpdir(), 'kovo-cam-cutover-'))
after(() => rmSync(REPO, { recursive: true, force: true }))
const FILES: Record<string, string> = {
  'src/mw/auth.ts': [
    'export function requireAuth(req, res, next) {',
    '  const user = req.session?.user',
    '  if (!user) return res.status(401).end()',
    '  req.user = user',
    '  next()',
    '}',
  ].join('\n'),
  'src/routes/orders.ts': [
    "import { requireAuth } from '../mw/auth'",
    "router.post('/api/orders', requireAuth, createOrder)",
    "router.get('/api/orders/:id', requireAuth, loadOrder)",
    'export function loadOrder(req, res) {',
    '  return db.orders.find(req.params.id)',
    '}',
  ].join('\n'),
  'src/routes/admin.ts':
    'export function deleteUser(req, res) {\n  return db.users.delete(req.body.id)\n}\n',
  'src/settings/actions.ts':
    "'use server'\nexport async function saveSettings(input) {\n  return db.settings.save(input)\n}\n",
}
for (const [rel, text] of Object.entries(FILES)) {
  mkdirSync(dirname(join(REPO, rel)), { recursive: true })
  writeFileSync(join(REPO, rel), `${text}\n`)
}

const guard = { label: 'requireAuth', file: 'src/mw/auth.ts', line: 1 }
const record = (method: string, pathTemplate: string, line: number): RouteGuardIRRecord => ({
  opKey: `http:${method} ${pathTemplate}`,
  protocol: 'http',
  framework: 'express',
  method,
  pathTemplate,
  sourceFile: 'src/routes/orders.ts',
  line,
  mountChain: [],
  guardChain: ['requireAuth'],
  guardOrigins: [guard],
  paramSlots: [],
  provenance: 'proven',
  confidence: 1,
})
const ROUTE_IR = [record('POST', '/api/orders', 2), record('GET', '/api/orders/:id', 3)]

function knowledgeOf(withSurface: boolean): AppKnowledgeIndex {
  return buildAppKnowledgeIndex({
    routes: [],
    staticSurface: withSurface
      ? {
          routeIr: ROUTE_IR,
          sinkHypotheses: [],
          serverActions: { sourceOnly: [] },
          advisoryPolicyLeads: [
            {
              id: 'gl_admin',
              kind: 'guard_level',
              file: 'src/routes/admin.ts',
              line: 1,
              operationHint: 'deleteUser',
            },
          ],
        }
      : null,
  })
}

const missionOf = (req: CodeAuditorTurnRequest): string =>
  /^Mission (\S+) /.exec(String(req.messages[0]?.content ?? ''))?.[1] ?? '?'
/** `@ file:line` target files named in a mission kickoff. */
const kickoffFiles = (req: CodeAuditorTurnRequest): string[] => [
  ...new Set(
    [...String(req.messages[0]?.content ?? '').matchAll(/@ ([^\s:]+):\d+/g)].map(m => m[1]!),
  ),
]
const read = (path: string): SwarmWorkerAction => ({
  tool: 'read_source',
  callId: `r_${path}`,
  path,
})
const done: SwarmWorkerAction = { tool: 'complete', callId: 'done', summary: 'checked' }

interface CamRun {
  readonly summary: CodeAuditorSummary
  readonly requests: CodeAuditorTurnRequest[]
  readonly results: Map<string, string[]>
  readonly events: Array<{ kind: string; detail: Readonly<Record<string, unknown>> }>
  readonly units: SwarmWorkUnit[]
}

async function runCam(
  knowledge: AppKnowledgeIndex,
  script: (req: CodeAuditorTurnRequest, board: SwarmBlackboard) => readonly SwarmWorkerAction[],
  runtime: Omit<CodeAuditorRuntime, 'repoDir'> = {},
  onBoard: (board: SwarmBlackboard) => void = () => undefined,
  /** `read_source` `totalLines` the fake executor reports (omitted by default). */
  totalLines?: number,
): Promise<CamRun> {
  const requests: CodeAuditorTurnRequest[] = []
  const results = new Map<string, string[]>()
  const events: CamRun['events'] = []
  const units: SwarmWorkUnit[] = []
  const blackboard = new SwarmBlackboard()
  blackboard.onBlueprintUnit(unit => units.push(unit))
  onBoard(blackboard)
  attachCodeAuditorRuntime(knowledge, { repoDir: REPO, ...runtime })
  const sourceRead = async (_w: string, action: SwarmWorkerAction) =>
    JSON.stringify({ ok: true, path: action.path, lines: ['1: export {}'], totalLines })
  const summary = await runCodeAuditorLoop({
    workerId: 'code_auditor-1',
    toolNames: codeAuditorToolNames({ code_graph: false }),
    driver: async req => {
      requests.push(req)
      return { actions: script(req, blackboard) }
    },
    executeSource: sourceRead,
    host: {
      blackboard,
      knowledge,
      origins: [ORIGIN],
      signal: new AbortController().signal,
      turnBudgetExhausted: () => false,
      isRunStop: () => false,
      onEvent: (kind, detail) => void events.push({ kind, detail }),
    },
    onTurn: rec => {
      const list = results.get(rec.branchId) ?? []
      for (const e of rec.entries) list.push(String((e as { result?: unknown }).result ?? ''))
      results.set(rec.branchId, list)
    },
    onDriverOutcome: () => undefined,
    contextBudget: defaultSwarmContextBudget(),
  })
  return { summary, requests, results, events, units }
}

describe('CAM mission planning + Coverage Gate', () => {
  it('plans Tier A/B/C missions behind the frozen prefix; advisory leads reach Tier B, never role premises', async () => {
    const knowledge = knowledgeOf(true)
    assert.deepEqual(
      knowledge.advisoryPolicyLeads?.map(l => l.id),
      ['gl_admin'],
    )
    assert.ok(
      !knowledge.surface.rolePremises.some(p => p.leadId === 'gl_admin'),
      'advisory lead is no premise',
    )
    const refused = new Set<string>()
    const run = await runCam(knowledge, req => {
      // First turn: a premature complete() (refused once by the Coverage Gate); then read the targets and finish.
      if (req.turn === 1) return [done]
      if (req.turn === 2) return kickoffFiles(req).map(read)
      return [done]
    })
    const planned = run.events.find(e => e.kind === 'swarm.code_auditor.missions_planned')?.detail
    const byTier = planned?.byTier as Record<string, number>
    assert.ok(byTier.A >= 1 && byTier.B >= 1 && byTier.C >= 1, JSON.stringify(byTier))
    assert.equal(planned?.advisoryLeads, 1)
    for (const req of run.requests)
      assert.ok(req.system.startsWith(CODE_AUDITOR_MISSION_SYSTEM_PREFIX))
    const missions = new Set(run.requests.map(missionOf))
    assert.ok(
      [...missions].some(m => m.startsWith('A/')) && [...missions].some(m => m.startsWith('C/')),
    )
    for (const [branch, results] of run.results)
      if (results[0]?.includes('PREMATURE_COMPLETE')) refused.add(branch)
    assert.ok(
      refused.size >= 1,
      'a mission with unchecked targets has its first complete() refused',
    )
    assert.equal(run.summary.stopReason, 'complete')
    const finished = run.events.filter(e => e.kind === 'swarm.code_auditor.mission_finished')
    assert.equal(
      run.summary.turnsUsed,
      finished.reduce((n, e) => n + Number(e.detail.turnsUsed), 0),
    )
    const all = run.events.find(e => e.kind === 'swarm.code_auditor.missions_finished')?.detail
    assert.equal(all?.incomplete, 0)
  })
})

describe('CAM blueprint admission (Gate A, Gate B, on-demand pairing)', () => {
  it('Gate A refuses an unread sink file; Gate B refutes a Tier-A blueprint citing a dominating check', async () => {
    const skepticCalls: string[] = []
    const run = await runCam(
      knowledgeOf(true),
      req => {
        const mission = missionOf(req)
        // A missing-authentication lead: its clean twin is an auth middleware, the invariant Gate B must cite.
        const bp = (sinkFile: string, traceChain?: readonly string[]): SwarmWorkerAction =>
          emitRecipe(
            {
              vulnClass: 'missing_authentication',
              method: 'GET',
              endpoint: '/api/orders/:id',
              sinkFile,
              sinkLine: 5,
              oracle: 'missing_authentication',
              attackerRole: 'anonymous',
              guardGapKind: 'missing_authentication',
              dominatingPredicateKind: 'auth_middleware',
              ...(traceChain ? { traceChain } : {}),
            },
            `bp_${req.turn}`,
          )
        if (mission.startsWith('A/')) {
          if (req.turn === 1) return [bp('src/mw/auth.ts')]
          if (req.turn === 2)
            return [read('src/mw/auth.ts'), bp('src/mw/auth.ts', ['src/mw/auth.ts:2'])]
          return [done]
        }
        if (mission.startsWith('C/') && req.turn === 1)
          return [...kickoffFiles(req).map(read), bp('src/routes/orders.ts')]
        if (req.turn === 1) return kickoffFiles(req).map(read)
        return [done]
      },
      {
        skeptic: {
          complete: async q => {
            skepticCalls.push(q.user)
            return {
              text: JSON.stringify({
                decision: 'refute',
                counterLine: 'src/mw/auth.ts:3',
                predicateKind: 'auth_middleware',
                reason: 'session check dominates',
              }),
            }
          },
        },
      },
    )
    const tierA = [...run.results].find(([b]) =>
      run.requests.some(r => r.workerId === b && missionOf(r).startsWith('A/')),
    )
    assert.ok(tierA, 'a Tier-A mission ran')
    assert.ok(tierA[1].some(r => r.includes('UNREAD_SINK_FILE')))
    assert.ok(tierA[1].some(r => r.includes('SKEPTIC_REFUTED')))
    assert.equal(skepticCalls.length, 1, 'only the high-value Tier-A candidate faced the skeptic')
    assert.ok(
      skepticCalls[0]!.includes('src/mw/auth.ts lines'),
      'the skeptic saw jailed slices only',
    )
    assert.equal(run.units.length, 1, 'the Tier-C blueprint on a read file enqueued (no skeptic)')
    assert.match(run.units[0]!.brief ?? '', /src\/routes\/orders\.ts:5/)
  })

  it("Gate A bounds sinkLine by the line count the auditor's own read_source reported", async () => {
    const emit = (sinkLine: number): SwarmWorkerAction =>
      emitRecipe(
        {
          vulnClass: 'idor',
          method: 'GET',
          endpoint: `/api/orders/${sinkLine}`,
          sinkFile: 'src/routes/orders.ts',
          sinkLine,
        },
        `bp_${sinkLine}`,
      )
    const run = await runCam(
      knowledgeOf(false),
      req => (req.turn === 1 ? [read('src/routes/orders.ts'), emit(40), emit(5)] : [done]),
      {},
      () => undefined,
      6,
    )
    const results = [...run.results.values()].flat()
    assert.ok(
      results.some(r => r.includes('SINK_LINE_OUT_OF_BOUNDS')),
      results.join('\n'),
    )
    assert.equal(run.units.length, 1, 'only the in-bounds blueprint was enqueued')
  })

  it('pairs a source-only Server Action export with its live Next-Action id before enqueue', async () => {
    const id = 'a'.repeat(40)
    const fetched: string[] = []
    const run = await runCam(
      knowledgeOf(false),
      req =>
        req.turn === 1
          ? [
              read('src/settings/actions.ts'),
              // A source-only export name on its page endpoint: the host pairs it on demand.
              emitRecipe(
                {
                  vulnClass: 'bfla',
                  method: 'POST',
                  endpoint: '/settings',
                  sinkFile: 'src/settings/actions.ts',
                  sinkLine: 2,
                  transport: 'next_action',
                  operation: 'saveSettings',
                },
                'bp',
              ),
            ]
          : [done],
      {
        fetchText: async url => {
          fetched.push(url)
          return url.endsWith('/settings')
            ? {
                status: 200,
                text: '<html><script src="/_next/static/chunks/app/settings/page-1.js"></script></html>',
              }
            : {
                status: 200,
                text: `(0,a.createServerReference)("${id}",a.callServer,void 0,a.findSourceMapURL,"saveSettings")`,
              }
        },
      },
    )
    assert.deepEqual(fetched, [
      `${ORIGIN}/settings`,
      `${ORIGIN}/_next/static/chunks/app/settings/page-1.js`,
    ])
    assert.equal(run.units.length, 1)
    assert.equal(run.units[0]!.recipe?.wireTarget.operation, id, 'the recipe carries the paired id')
    assert.ok(run.units[0]!.brief?.includes(`op ${id}`))
    assert.ok(
      run.events.some(
        e => e.kind === 'swarm.code_auditor.next_action_paired' && e.detail.paired === true,
      ),
    )
  })
})

describe('CAM Tier-D variant sweeps', () => {
  const emitOrderBlueprint: SwarmWorkerAction = emitRecipe(
    {
      vulnClass: 'idor',
      method: 'GET',
      endpoint: '/api/orders/:id',
      sinkFile: 'src/routes/orders.ts',
      sinkLine: 5,
      handlerSymbol: 'loadOrder',
    },
    'bp',
  )
  const orderFinding = {
    findingId: 'f1',
    origin: ORIGIN,
    method: 'GET',
    pathTemplate: '/api/orders/:id',
    oracle: 'tenancy_canary',
    summary: 'confirmed',
    workerId: 'hunter-1',
  }
  const callSite = (file: string, line: number, caller: string, callee: string) => ({
    ...{ file, line, caller, callee },
    language: 'typescript',
  })
  const loadOrderCallers = () =>
    ({
      findCallers: (symbol: string) =>
        symbol === 'loadOrder'
          ? [
              callSite('src/routes/admin.ts', 2, 'deleteUser', symbol),
              callSite('src/routes/orders.ts', 5, 'route', symbol),
            ]
          : [],
    }) as never

  it('a live confirmation of a CAM blueprint mints a variant mission over the helper call sites', async () => {
    const run = await runCam(
      knowledgeOf(false),
      (req, board) => {
        const mission = missionOf(req)
        if (mission.startsWith('D/')) return req.turn === 1 ? kickoffFiles(req).map(read) : [done]
        if (req.turn === 1) return [read('src/routes/orders.ts'), emitOrderBlueprint]
        // The live hunter confirmed the blueprint while the sweep mission is still auditing.
        board.recordConfirmedFinding(orderFinding)
        return [done]
      },
      { codeGraph: loadOrderCallers },
    )
    const minted = run.events.find(
      e => e.kind === 'swarm.code_auditor.variant_minted' && e.detail.minted === true,
    )
    assert.ok(minted, 'a Tier-D variant mission was minted')
    const variant = run.requests.find(r => missionOf(r).startsWith('D/variant/'))
    assert.ok(variant, 'the variant mission was leased')
    assert.match(String(variant.messages[0]?.content), /calls loadOrder from deleteUser/)
    assert.equal(run.summary.stopReason, 'complete')
  })

  it('stays open while a hunter verifies its blueprint: a confirmation after the last mission still mints', async () => {
    const run = await runCam(
      knowledgeOf(false),
      req => {
        if (missionOf(req).startsWith('D/'))
          return req.turn === 1 ? kickoffFiles(req).map(read) : [done]
        return req.turn === 1 ? [read('src/routes/orders.ts'), emitOrderBlueprint] : [done]
      },
      { codeGraph: loadOrderCallers },
      board =>
        void board.onBlueprintUnit(unit => {
          assert.ok(
            board.tryClaim({ origin: unit.origin, module: unit.module, workerId: 'hunter-1' }),
          )
          // The live hunter settles only after the auditor's last planned mission has finished.
          setTimeout(() => {
            board.recordConfirmedFinding(orderFinding)
            board.releaseClaim(unit.claimKey, 'hunter-1', 'complete')
          }, 40)
        }),
    )
    const kinds = run.events.map(e => e.kind)
    const sweepDone = kinds.indexOf('swarm.code_auditor.mission_finished')
    const minted = run.events.findIndex(
      e => e.kind === 'swarm.code_auditor.variant_minted' && e.detail.minted === true,
    )
    assert.ok(
      sweepDone >= 0 && minted > sweepDone,
      'the confirmation landed after the sweep mission',
    )
    assert.ok(
      run.requests.some(r => missionOf(r).startsWith('D/variant/')),
      'the late sweep leased',
    )
    assert.equal(run.summary.stopReason, 'complete')
  })
})

describe('auditor tool surface: read_call_chain, off-loop grep, parallel reads', () => {
  it('read_call_chain is schema-registered for the auditor only; reads are the parallel-safe set', () => {
    assert.ok(OPTION7_PI_TOOLS.some(t => t.name === READ_CALL_CHAIN_TOOL.name))
    assert.ok(codeAuditorToolNames({ code_graph: false }).includes('read_call_chain'))
    const hunters = investigatorToolNames({
      source: true,
      repo_bash: false,
      oracle_host: false,
      code_graph: true,
      sandbox_repl: false,
    })
    assert.ok(!hunters.includes('read_call_chain'), 'hunter surfaces are unchanged')
    assert.deepEqual([...PARALLEL_SAFE_READ_TOOLS].sort(), [
      'code_graph',
      'grep_source',
      'read_call_chain',
      'read_source',
    ])
  })

  it('consecutive reads run concurrently; other calls stay ordered; results keep call order', async () => {
    const log: string[] = []
    let releaseSlow: () => void = () => undefined
    const slow = new Promise<void>(resolve => (releaseSlow = resolve))
    const actions = [
      { tool: 'read_source', id: 'slow' },
      { tool: 'grep_source', id: 'fast' },
      { tool: 'emit_blueprint', id: 'emit' },
      { tool: 'read_call_chain', id: 'chain' },
    ]
    const results = await runTurnActionsOrdered(actions, async a => {
      log.push(`start:${a.id}`)
      if (a.id === 'slow') await slow
      if (a.id === 'fast') releaseSlow()
      log.push(`end:${a.id}`)
      return a.id
    })
    assert.deepEqual(results, ['slow', 'fast', 'emit', 'chain'])
    assert.ok(log.indexOf('start:fast') < log.indexOf('end:slow'), 'the two reads overlapped')
    assert.ok(
      log.indexOf('start:emit') > log.indexOf('end:slow'),
      'the emit waited for the read batch',
    )
    const settled: string[] = []
    await assert.rejects(
      runTurnActionsOrdered(
        [{ tool: 'read_source' }, { tool: 'complete' }],
        async a => {
          if (a.tool === 'complete') throw new Error('stop')
          return 'ok'
        },
        settled,
      ),
    )
    assert.deepEqual(
      settled,
      ['ok'],
      'results before the failing call are kept for unwound accounting',
    )
  })

  it('executeInvestigatorAction dispatches read_call_chain and the off-loop grep_source', async () => {
    const ctx = { deps: { repoDir: REPO }, notes: [], routeGuards: ROUTE_IR } as never
    const asset = { assetId: 'asset_swarm' } as never
    const chain = JSON.parse(
      await executeInvestigatorAction(ctx, 'code_auditor-1', asset, {
        tool: 'read_call_chain',
        file: 'src/routes/orders.ts',
        symbol: 'loadOrder',
      } as never),
    ) as { ok: boolean; tool: string; filesRead: string[] }
    assert.equal(chain.ok, true)
    assert.equal(chain.tool, 'read_call_chain')
    assert.ok(chain.filesRead.includes('src/routes/orders.ts'))
    const grep = JSON.parse(
      await executeInvestigatorAction(ctx, 'code_auditor-1', asset, {
        tool: 'grep_source',
        query: 'loadOrder',
      } as never),
    ) as { ok: boolean; matches: Array<{ file?: string; path?: string }> }
    assert.equal(grep.ok, true)
    assert.ok(grep.matches.length >= 2)
  })
})
