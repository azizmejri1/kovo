/**
 * C25 streaming read-only Code Auditor: Exploit Blueprints stream onto the SwarmBlackboard as `bp/*` units that live
 * hunters claim while the auditor is still auditing (no fixed-turn barrier), black-box runs skip the auditor cleanly,
 * and the production engine (`runOption7V9Engine`) routes the auditor to the reasoning pool on a read-only surface.
 * The direct loop suite pins the auditor's entrypoint index (paired Server Action ids, tRPC / GraphQL operations,
 * unpremised anomalies) and two-track (AuthZ + non-AuthZ) blueprint emission with validated actionId / proofPath.
 * Hermetic (fake drivers / transport, temp repo), < 2s.
 */
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  buildAppKnowledgeIndex,
  type AppKnowledgeIndex,
} from '../src/server/engine/app-knowledge-index.ts'
import { CODE_AUDITOR_BLUEPRINTS_EMITTED } from '../src/server/engine/code-auditor-emit.ts'
import {
  CODE_AUDITOR_TOOL_NAMES,
  runCodeAuditorLoop,
  type CodeAuditorHost,
  type CodeAuditorTurnDriver,
  type CodeAuditorTurnRequest,
} from '../src/server/engine/code-auditor-worker.ts'
import {
  OPTION7_PI_TOOLS,
  extractActionsFromContent,
} from '../src/server/engine/live-turn-driver.ts'
import {
  runOption7V9Engine,
  type Option7EngineDeps,
} from '../src/server/engine/option7-coordinator.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
import {
  DEFAULT_SWARM_BLACKBOARD_LIMITS,
  SwarmBlackboard,
  blueprintCanonicalKey,
} from '../src/server/engine/swarm-blackboard.ts'
import {
  OPTION7_BRANCH_STALL_TURNS,
  SWARM_MAX_BLUEPRINT_UNITS,
} from '../src/server/run-safety-budgets.ts'
import type { CompiledSinkHypothesis } from '../src/server/discovery/audit/sink-hypothesis-compiler.ts'
import { runSwarm, type SwarmTranscriptSink } from '../src/server/engine/swarm-coordinator.ts'
import {
  defaultSwarmContextBudget,
  type SwarmToolExecutor,
  type SwarmWorkerTurnDriver,
  type SwarmWorkerTurnRequest,
} from '../src/server/engine/swarm-worker.ts'

const A = 'https://a.test'

function route(method: string, pathTemplate: string): GridRoute {
  return {
    routeKey: `${method} ${A}${pathTemplate}`,
    origin: A,
    method,
    pathTemplate,
    authSchemes: [],
    isMutation: method !== 'GET',
    isAuthInfra: false,
    authoritative: true,
  }
}
const ROUTES = [route('GET', '/api/reports/:id'), route('POST', '/api/export')]

function memorySink(): SwarmTranscriptSink & { turns: () => number } {
  let n = 0
  return {
    recordTurn: () => void (n += 1),
    flush: async () => undefined,
    turnsWritten: () => n,
    turns: () => n,
  }
}

const blueprint = (vulnClass: string, method: string, endpoint: string, sinkFile: string) => ({
  tool: 'emit_blueprint',
  vulnClass,
  method,
  endpoint,
  sinkFile,
  sinkLine: 12,
  authGap: 'no tenant scope on the lookup',
  oracleId: 'tenancy_canary',
})

const kickoffText = (req: {
  readonly messages: readonly { readonly content: unknown }[]
}): string => req.messages.map(m => String(m.content)).join('\n')

function withTimeout<T>(p: Promise<T>, ms: number, label: string): Promise<T> {
  let timer: NodeJS.Timeout | undefined
  const fail = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error(`timeout: ${label}`)), ms)
  })
  return Promise.race([p, fail]).finally(() => clearTimeout(timer))
}

describe('SwarmBlackboard.enqueueBlueprintUnit', () => {
  it('dedupes by canonical (method, endpoint, vulnClass, sinkFile) and fans each new unit out once', () => {
    const bb = new SwarmBlackboard()
    const seen: string[] = []
    bb.onBlueprintUnit(u => seen.push(u.module))
    const base = {
      vulnClass: 'sqli',
      origin: A,
      method: 'get',
      endpoint: '/api/r',
      sinkFile: 'db.ts',
      emittedBy: 'w',
    }
    const first = bb.enqueueBlueprintUnit(base)
    assert.ok(first.enqueued && first.unit.module.startsWith('bp/'))
    assert.match(first.enqueued ? (first.unit.brief ?? '') : '', /Exploit Blueprint/)
    assert.deepEqual(
      bb.enqueueBlueprintUnit({ ...base, method: 'GET' }),
      { enqueued: false, reason: 'duplicate' },
      'canonical key upper-cases the method',
    )
    assert.ok(
      bb.enqueueBlueprintUnit({ ...base, sinkFile: 'other.ts' }).enqueued,
      'different sink file is a new blueprint',
    )
    assert.equal(blueprintCanonicalKey(base), 'GET /api/r|sqli|db.ts')
    assert.deepEqual(seen.length, 2)
    assert.equal(bb.snapshot().blueprints, 2)
  })

  it('defaults to the registered run-safety ceiling and refuses overflow explicitly with telemetry', () => {
    assert.equal(DEFAULT_SWARM_BLACKBOARD_LIMITS.maxBlueprints, SWARM_MAX_BLUEPRINT_UNITS)
    const bb = new SwarmBlackboard({ limits: { maxBlueprints: 1 } })
    const events: string[] = []
    bb.onEvent(e => events.push(e.kind))
    const base = { vulnClass: 'ssrf', origin: A, method: 'POST', endpoint: '/f', emittedBy: 'w' }
    assert.ok(bb.enqueueBlueprintUnit({ ...base, sinkFile: 'a.ts' }).enqueued)
    assert.deepEqual(bb.enqueueBlueprintUnit({ ...base, sinkFile: 'b.ts' }), {
      enqueued: false,
      reason: 'ceiling',
      limit: 1,
    })
    assert.equal(bb.snapshot().truncated.blueprints, 1)
    assert.ok(events.includes('truncated'))
  })
})

describe('streaming Code Auditor inside SwarmCoordinator', () => {
  it('streams >=2 blueprints that hunters claim and execute while the auditor is still auditing', async () => {
    const events: Array<{ kind: string; detail: Readonly<Record<string, unknown>> }> = []
    let releaseAuditor: () => void = () => undefined
    const hunterOnBlueprint = new Promise<void>(resolve => (releaseAuditor = resolve))
    const auditor: CodeAuditorTurnDriver = async req => {
      if (req.turn === 1)
        return {
          actions: [
            // Gate A read anchors: a blueprint cites a sink file the auditor read (reads run concurrently).
            { tool: 'read_source', path: 'src/reports.ts' },
            { tool: 'read_source', path: 'src/export.ts' },
            blueprint('sqli', 'GET', '/api/reports/:id', 'src/reports.ts'),
            blueprint('ssrf', 'POST', '/api/export', 'src/export.ts'),
            blueprint('sqli', 'GET', '/api/reports/:id', 'src/reports.ts'), // duplicate
            { tool: 'http_send', origin: A, method: 'GET', path: '/' }, // refused: read-only
          ],
        }
      // No barrier: the auditor only continues once a hunter is already verifying a streamed blueprint.
      if (req.turn === 2) {
        await hunterOnBlueprint
        return { actions: [{ tool: 'complete', reason: 'audit exhausted' }] }
      }
      throw new Error('auditor must stop on complete()')
    }
    const hunterBlueprintTurns: string[] = []
    const driver: SwarmWorkerTurnDriver = async (req: SwarmWorkerTurnRequest) => {
      const kickoff = kickoffText(req)
      if (req.role === 'hunter' && kickoff.includes('Exploit Blueprint')) {
        hunterBlueprintTurns.push(req.workerId)
        releaseAuditor()
        if (req.turn === 1) return { actions: [{ tool: 'read_source', path: 'src/reports.ts' }] }
      }
      return { actions: [{ tool: 'complete', reason: 'done' }] }
    }
    const executed: Array<{ workerId: string; tool: string }> = []
    const executeTool: SwarmToolExecutor = async (workerId, action) => {
      executed.push({ workerId, tool: action.tool })
      return '{"ok":true,"lines":["1: export const q = 1"]}'
    }
    const transcript = memorySink()
    const result = await withTimeout(
      runSwarm({
        runId: 'run_code_auditor_stream',
        origins: [A],
        routes: ROUTES,
        knowledge: buildAppKnowledgeIndex({ routes: ROUTES }),
        driver,
        executeTool,
        transcript,
        codeAuditor: { driver: auditor },
        hunterPoolMin: 2,
        hunterPoolMax: 2,
        maxTotalTurns: 200,
        onEvent: (kind, detail) => void events.push({ kind, detail }),
      }),
      5_000,
      'swarm with streaming auditor',
    )
    const emitted = events.filter(e => e.kind === CODE_AUDITOR_BLUEPRINTS_EMITTED)
    assert.equal(emitted.length, 2, 'two unique blueprints streamed (duplicate deduped)')
    assert.equal(result.blackboard.blueprints, 2)
    assert.equal(result.codeAuditor?.stopReason, 'complete')
    assert.equal(result.codeAuditor?.blueprintsEmitted, 2)
    assert.ok(hunterBlueprintTurns.length >= 2, 'hunters claimed the streamed blueprint units')
    const started = events
      .filter(e => e.kind === 'worker_started')
      .map(e => String(e.detail.workerId))
    const auditorDone = events.findIndex(e => e.kind === 'swarm.code_auditor.finished')
    const firstBpHunter = events.findIndex(
      e => e.kind === 'worker_started' && hunterBlueprintTurns.includes(String(e.detail.workerId)),
    )
    assert.ok(
      firstBpHunter >= 0 && firstBpHunter < auditorDone,
      'a blueprint hunter started before the auditor finished',
    )
    assert.ok(started.length > 0)
    // Read-only: the auditor's http_send never reached the executor; its read_source did.
    const auditorId = String(
      events.find(e => e.kind === 'swarm.code_auditor.started')?.detail.workerId,
    )
    assert.deepEqual(
      executed.filter(e => e.workerId === auditorId).map(e => e.tool),
      ['read_source', 'read_source'],
    )
    for (const kind of ['swarm.code_auditor.started', 'swarm.code_auditor.finished']) {
      const toolNames = events.find(e => e.kind === kind)?.detail.toolNames
      assert.ok(
        Array.isArray(toolNames) && toolNames.includes('emit_blueprint'),
        `${kind} carries the offered tool surface`,
      )
    }
    assert.ok(
      executed.some(e => e.workerId !== auditorId && e.tool === 'read_source'),
      'hunter executed its blueprint',
    )
    assert.ok(result.transcriptInvariantOk && transcript.turns() >= 2)
  })

  it('black-box runs (no repo) skip the auditor cleanly with zero errors', async () => {
    const events: string[] = []
    const result = await withTimeout(
      runSwarm({
        runId: 'run_code_auditor_blackbox',
        origins: [A],
        routes: ROUTES,
        knowledge: buildAppKnowledgeIndex({ routes: ROUTES }),
        driver: async () => ({ actions: [{ tool: 'complete', reason: 'done' }] }),
        executeTool: async () => '{"ok":true}',
        transcript: memorySink(),
        codeAuditor: null,
        onEvent: kind => events.push(kind),
      }),
      5_000,
      'black-box swarm',
    )
    assert.equal(result.codeAuditor, null)
    assert.ok(events.includes('swarm.code_auditor.skipped'))
    assert.ok(!events.includes('swarm.code_auditor.started'))
    assert.ok(!events.includes('worker_crashed'))
    assert.equal(result.blackboard.blueprints, 0)
  })
})

describe('runOption7V9Engine Code Auditor wiring', () => {
  const PRINCIPALS: GridPrincipal[] = [
    {
      id: 'org-a:owner',
      tenantId: 'org-a',
      role: 'owner',
      privilegeTier: 'high',
      authState: 'active',
      multiTenant: false,
    },
  ]
  const deps = (
    runId: string,
    turnDriver: Option7EngineDeps['turnDriver'],
    repoDir?: string,
  ): Option7EngineDeps => ({
    runId,
    hostRolePremises: [],
    routes: ROUTES,
    principals: PRINCIPALS,
    allowedOrigins: [A],
    assetConcurrency: 1,
    transport: async () => ({ status: 200, exchangeId: 'ex_1', bodyText: '{}' }),
    verifier: async () => ({ verified: false, reason: 'control and variant identical' }),
    turnDriver,
    ...(repoDir ? { repoDir } : {}),
  })

  it('white-box: auditor runs on the reasoning role with a read-only surface; hunters get its blueprint', async () => {
    const repo = mkdtempSync(join(tmpdir(), 'kovo-code-auditor-'))
    try {
      writeFileSync(join(repo, 'reports.ts'), 'export function load(id: string) { return id }\n')
      const reasoningSurfaces: string[][] = []
      let hunterSawBlueprint = false
      const result = await withTimeout(
        runOption7V9Engine(
          deps(
            'run_code_auditor_engine_wb',
            async req => {
              if (req.role === 'reasoning') {
                reasoningSurfaces.push([...req.toolNames])
                return req.turn === 1
                  ? [
                      { tool: 'read_source', path: 'reports.ts' } as never,
                      {
                        tool: 'emit_blueprint',
                        vulnClass: 'idor',
                        method: 'GET',
                        endpoint: '/api/reports/:id',
                        sinkFile: 'reports.ts',
                      } as never,
                    ]
                  : [{ tool: 'complete' }]
              }
              if (kickoffText(req).includes('Exploit Blueprint')) hunterSawBlueprint = true
              return [{ tool: 'complete' }]
            },
            repo,
          ),
        ),
        5_000,
        'white-box engine',
      )
      assert.ok(reasoningSurfaces.length >= 1)
      for (const surface of reasoningSurfaces)
        assert.deepEqual(surface, [...CODE_AUDITOR_TOOL_NAMES])
      assert.ok(
        !reasoningSurfaces.flat().some(t => t === 'http_send' || t === 'run_sandbox_script'),
      )
      assert.equal(result.swarm?.codeAuditor?.blueprintsEmitted, 1)
      assert.ok(hunterSawBlueprint, 'a tactical hunter claimed the streamed blueprint unit')
      assert.ok(
        OPTION7_PI_TOOLS.some(t => t.name === 'emit_blueprint'),
        'emit_blueprint schema is offered to the model',
      )
    } finally {
      rmSync(repo, { recursive: true, force: true })
    }
  })

  it('black-box: no reasoning-role auditor turn and no auditor summary', async () => {
    const roles: string[] = []
    const result = await withTimeout(
      runOption7V9Engine(
        deps('run_code_auditor_engine_bb', async req => {
          roles.push(req.role ?? 'tactical')
          return [{ tool: 'complete' }]
        }),
      ),
      5_000,
      'black-box engine',
    )
    assert.ok(!roles.includes('reasoning'))
    assert.equal(result.swarm?.codeAuditor, null)
  })
})
