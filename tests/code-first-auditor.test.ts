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
import {
  CODE_AUDITOR_BLUEPRINTS_EMITTED,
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
  AUDITOR_DRY_STREAK_NUDGE_TURNS,
  AUDITOR_NUDGE_SEED_LIMIT,
  AUDITOR_REFUSAL_TARGET_LIMIT,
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
            // Gate A read-anchor: every blueprint's sink file is read before it is emitted.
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

describe('Code Auditor entrypoint index + two-track blueprints', () => {
  const PAIRED_ID = 'a1b2c3d4e5f60718293a4b5c6d7e8f9012345678ab' // 42 hex chars
  const base = buildAppKnowledgeIndex({ routes: ROUTES })
  const whiteBoxKnowledge: AppKnowledgeIndex = {
    ...base,
    entries: [
      ...base.entries,
      {
        id: 'asym:a1',
        kind: 'guard_asymmetry',
        method: 'DELETE',
        pathTemplate: '/api/projects/:id',
        file: 'src/projects/router.ts',
        line: 41,
        summary:
          'high missing_tenant_check: DELETE /api/projects/:id lacks requireTenant (3/4 peers)',
        tokens: [],
      },
    ],
    surface: {
      ...base.surface,
      serverActions: [
        {
          actionId: PAIRED_ID,
          origin: A,
          exportName: 'archiveProject',
          page: '/projects',
          policyBound: true,
        },
        {
          actionId: '',
          origin: A,
          exportName: 'renameProject',
          policyBound: false,
          sourceOnly: true,
        },
      ],
      trpcProcedures: [
        {
          procedure: 'billing.refund',
          kind: 'mutation',
          origin: A,
          method: 'POST',
          path: '/api/trpc/billing.refund',
        },
      ],
      graphqlOperations: [{ type: 'Mutation', field: 'deleteMember', mount: '/graphql' }],
      rolePremises: [
        {
          source: 'policy_lead',
          leadId: 'lead:1',
          operationKey: 'POST /api/members/invite',
          requiredRoles: ['admin'],
          reason: 'privileged_sibling_divergence',
          confidence: 'high',
          hostVerified: false,
          file: 'src/members/actions.ts',
          line: 7,
        },
        {
          source: 'policy_lead',
          leadId: 'lead:2',
          operationKey: 'POST /api/members/remove',
          requiredRoles: ['owner'],
          reason: 'role_defining_mutation',
          confidence: 'high',
          hostVerified: true,
          file: 'src/members/actions.ts',
          line: 19,
        },
      ],
    },
  }

  function auditorHost(
    knowledge: AppKnowledgeIndex,
    blackboard: SwarmBlackboard,
  ): CodeAuditorHost & {
    events: Array<{ kind: string; detail: Readonly<Record<string, unknown>> }>
  } {
    const events: Array<{ kind: string; detail: Readonly<Record<string, unknown>> }> = []
    return {
      blackboard,
      knowledge,
      origins: [A],
      signal: new AbortController().signal,
      turnBudgetExhausted: () => false,
      isRunStop: () => false,
      onEvent: (kind, detail) => void events.push({ kind, detail }),
      events,
    }
  }

  async function runAuditor(knowledge: AppKnowledgeIndex, turns: CodeAuditorTurnDriver) {
    const blackboard = new SwarmBlackboard()
    const briefs: string[] = []
    blackboard.onBlueprintUnit(u => briefs.push(u.brief ?? ''))
    const host = auditorHost(knowledge, blackboard)
    const requests: CodeAuditorTurnRequest[] = []
    const results: string[] = []
    const summary = await withTimeout(
      runCodeAuditorLoop({
        workerId: 'auditor-1',
        driver: async req => {
          requests.push(req)
          return turns(req)
        },
        executeSource: async () => '{"ok":true}',
        host,
        onTurn: rec => {
          for (const e of rec.entries)
            results.push(String((e as { result?: unknown }).result ?? ''))
        },
        onDriverOutcome: () => undefined,
        contextBudget: defaultSwarmContextBudget(),
      }),
      5_000,
      'direct auditor loop',
    )
    return { summary, requests, briefs, results, events: host.events }
  }

  it('injects paired Server Action ids, RPC operations and unpremised anomalies; system prompt carries both tracks', async () => {
    const { requests, events } = await runAuditor(whiteBoxKnowledge, async () => ({
      actions: [{ tool: 'complete', reason: 'done' }],
    }))
    const req = requests[0]!
    const kickoff = kickoffText(req)
    assert.match(kickoff, /Code Auditor entrypoint index/)
    assert.ok(
      kickoff.includes(`archiveProject -> ${PAIRED_ID} (POST /projects @ ${A}) [role-guard lead]`),
    )
    assert.ok(kickoff.includes('renameProject -> (no live id paired; source only)'))
    assert.ok(kickoff.includes('trpc mutation billing.refund -> POST /api/trpc/billing.refund'))
    assert.ok(kickoff.includes('graphql mutation deleteMember @ /graphql'))
    assert.ok(
      kickoff.includes('role-premise POST /api/members/invite requires admin'),
      'unverified premise is a seed',
    )
    assert.ok(
      !kickoff.includes('role-premise POST /api/members/remove'),
      'host-verified premises are not anomalies',
    )
    assert.ok(
      kickoff.includes('guard-asymmetry high missing_tenant_check') &&
        kickoff.includes('router.ts:41'),
    )
    assert.ok(
      kickoff.indexOf(`archiveProject -> ${PAIRED_ID}`) < kickoff.indexOf('renameProject ->'),
      'paired ids rank ahead of source-only exports',
    )
    assert.match(req.system, /Track 1 \(AuthZ/)
    assert.match(req.system, /Track 2 \(non-AuthZ/)
    for (const m of ['booleanDiff', 'injection', 'oob', 'isolation', 'mutation'])
      assert.ok(req.system.includes(`ctx.prove.${m}`), `system names ctx.prove.${m}`)
    assert.ok(
      !/turn cap|at most \d+ turns/i.test(req.system),
      'no hardcoded turn cap in the auditor prompt',
    )
    assert.ok(
      events.some(
        e =>
          e.kind === 'swarm.prompt_budget.allocated' &&
          e.detail.surface === 'code_auditor_entrypoint_index',
      ),
      'index allocation emits prompt-budget telemetry',
    )
  })

  it('emits an AuthZ blueprint bound to the paired Next-Action id and a non-AuthZ blueprint with its ctx.prove path', async () => {
    const { summary, briefs, results } = await runAuditor(whiteBoxKnowledge, async req =>
      req.turn === 1
        ? {
            actions: [
              {
                tool: 'emit_blueprint',
                vulnClass: 'bfla',
                method: 'POST',
                endpoint: '/projects',
                sinkFile: 'src/projects/actions.ts',
                sinkLine: 33,
                authGap: 'archiveProject omits requireRole present on sibling actions',
                actionId: PAIRED_ID.toUpperCase(),
                requestShape: '[{"projectId":"<victim project id>"}]',
                proofPath: 'ctx.prove.mutation',
              },
              {
                tool: 'emit_blueprint',
                vulnClass: 'sqli',
                method: 'GET',
                endpoint: '/api/reports/:id',
                sinkFile: 'src/reports/repo.ts',
                sinkLine: 12,
                operation: 'reports.search',
                requestShape: '{"sort":"<column>"}',
                oracleId: 'sqli_boolean',
                proofPath: 'booleanDiff',
              },
              {
                tool: 'emit_blueprint',
                vulnClass: 'bola',
                method: 'POST',
                endpoint: '/projects',
                sinkFile: 'src/projects/other.ts',
                actionId: 'f'.repeat(42),
              },
              {
                tool: 'emit_blueprint',
                vulnClass: 'ssrf',
                method: 'POST',
                endpoint: '/api/export',
                sinkFile: 'src/export.ts',
                proofPath: 'ctx.prove.notAMethod',
              },
            ],
          }
        : { actions: [{ tool: 'complete', reason: 'both tracks exhausted' }] },
    )
    assert.equal(summary.stopReason, 'complete')
    assert.equal(summary.blueprintsEmitted, 2)
    assert.equal(briefs.length, 2)
    const [authz, sqli] = briefs as [string, string]
    assert.ok(
      authz.includes(`header Next-Action: ${PAIRED_ID}`),
      'exact-case paired id restored from the surface',
    )
    assert.ok(authz.includes('[{"projectId":"<victim project id>"}]'))
    assert.ok(authz.includes('Suggested oracle: ctx.prove.mutation'))
    assert.match(authz, /Auth gap: archiveProject omits requireRole/)
    assert.ok(sqli.includes('operation reports.search'))
    assert.ok(sqli.includes('Suggested oracle: sqli_boolean via ctx.prove.booleanDiff'))
    assert.ok(
      results.some(r => r.includes('UNKNOWN_ACTION_ID')),
      'an unpaired actionId is refused',
    )
    assert.ok(
      results.some(r => r.includes('INVALID_ARGS') && r.includes('proofPath')),
      'unknown proof path refused',
    )
  })

  it('refuses a dotted module pseudo-path endpoint with a trace-back hint and enqueues the real route', async () => {
    const ssrf = (endpoint: string) => ({
      tool: 'emit_blueprint',
      vulnClass: 'ssrf',
      method: 'POST',
      endpoint,
      sinkFile: 'data_import/uploader.py',
      sinkLine: 7,
    })
    const { summary, results, events } = await runAuditor(whiteBoxKnowledge, async req =>
      req.turn === 1
        ? {
            actions: [
              ssrf('/data_import.uploader.validate_upload_url'),
              ssrf('/api/projects/:pk/import'),
            ],
          }
        : { actions: [{ tool: 'complete', reason: 'done' }] },
    )
    assert.equal(summary.blueprintsEmitted, 1, 'only the real route is enqueued')
    const refused = results.find(r => r.includes('PSEUDO_MODULE_ENDPOINT'))
    assert.ok(refused && refused.includes('urls.py'), 'the refusal names where to find the route')
    assert.ok(events.some(e => e.kind === 'swarm.code_auditor.pseudo_endpoint_refused'))
  })

  it('omits the entrypoint index cleanly when the surface is empty', async () => {
    const { requests, summary } = await runAuditor(base, async () => ({
      actions: [{ tool: 'complete', reason: 'done' }],
    }))
    assert.equal(summary.stopReason, 'complete')
    assert.ok(!kickoffText(requests[0]!).includes('Code Auditor entrypoint index'))
  })

  it('a tRPC-heavy surface never crowds out an unguarded static upload route or a missing-auth hypothesis', async () => {
    const staticRoute = (method: string, path: string, guards: string, line: number) => ({
      id: `ir:src/routes/files.ts:${line}`,
      kind: 'static_route' as const,
      method,
      pathTemplate: path,
      file: 'src/routes/files.ts',
      line,
      summary: `hono ${method} ${path} guards=${guards}`,
      tokens: [],
    })
    const missingAuth = {
      id: 'h_upload',
      family: 'route_auth',
      kind: 'missing_authentication',
      file: 'src/routes/files.ts',
      line: 30,
      entrypointFile: 'src/routes/files.ts',
      entrypointLine: 28,
      entrypointKind: 'http',
      operationKey: 'http:POST /api/uploads/pdf',
      hops: 0,
      unboundParams: [],
      codeSlice: '',
      suggestedOracle: 'missing_authentication',
      summary: 'handler omits the authentication middleware its siblings mount',
      guardedSibling: 'POST /api/files',
      requestShapeHint: 'multipart/form-data field file (application/pdf)',
    }
    const trpcHeavy: AppKnowledgeIndex = {
      ...base,
      entries: [
        ...base.entries,
        staticRoute('POST', '/api/files', 'authMw', 12),
        staticRoute('POST', '/api/auth/login', 'none', 8),
        staticRoute('GET', '/api/files/:id', 'none', 20),
        staticRoute('POST', '/api/uploads/pdf', 'none', 28),
      ],
      surface: {
        ...base.surface,
        sinkHypotheses: [missingAuth as unknown as CompiledSinkHypothesis],
        trpcProcedures: Array.from({ length: 2_000 }, (_, i) => ({
          procedure: `router${i}.procedureWithAVeryDescriptiveName${i}`,
          kind: 'mutation' as const,
          origin: A,
          method: 'POST',
          path: `/api/trpc/router${i}.procedureWithAVeryDescriptiveName${i}`,
        })),
      },
    }
    const { requests, events } = await runAuditor(trpcHeavy, async () => ({
      actions: [{ tool: 'complete', reason: 'done' }],
    }))
    const kickoff = kickoffText(requests[0]!)
    const allocated = events.find(
      e =>
        e.kind === 'swarm.prompt_budget.allocated' &&
        e.detail.surface === 'code_auditor_entrypoint_index',
    )
    assert.ok(allocated, 'index allocation emits prompt-budget telemetry')
    assert.ok(
      kickoff.includes('trpc mutation router0.') && !kickoff.includes('router1999.'),
      'the tRPC lane is trimmed to the budget',
    )
    assert.ok(
      kickoff.includes(
        'missing-authentication http:POST /api/uploads/pdf @ src/routes/files.ts:28 (oracle missing_authentication): ' +
          'handler omits the authentication middleware its siblings mount [guarded sibling: POST /api/files] ' +
          '[request shape: multipart/form-data field file (application/pdf)]',
      ),
      'the missing-auth hypothesis leads the AuthZ anomalies lane with its hints',
    )
    assert.match(kickoff, /## Mutating HTTP routes, lead-targeted first/)
    const upload = kickoff.indexOf(
      'hono POST /api/uploads/pdf guards=none @ src/routes/files.ts:28',
    )
    const guarded = kickoff.indexOf('hono POST /api/files guards=authMw @ src/routes/files.ts:12')
    assert.ok(
      upload >= 0 && guarded > upload,
      'the hypothesis-targeted upload route ranks ahead of its guarded sibling',
    )
    assert.ok(!kickoff.includes('POST /api/auth/login guards='), 'auth-infra routes are excluded')
    assert.ok(!kickoff.includes('GET /api/files/:id guards='), 'reads are not mutation seeds')
    assert.match(requests[0]!.system, /form \/ file-upload handler .*multipart\/form-data/)
  })

  /** Exactly what the live driver hands the auditor for a text-only (zero tool call) assistant turn. */
  const textOnlyTurn = (text: string) => ({
    actions: extractActionsFromContent([{ type: 'text', text }]),
    text,
  })

  it('a mid-audit text-only turn is an idle turn: the auditor is nudged and keeps auditing', async () => {
    const { summary, requests, briefs, events, results } = await runAuditor(
      whiteBoxKnowledge,
      async req => {
        if (req.turn === 1)
          return { actions: [{ tool: 'grep_source', callId: 'c1', pattern: 'fetch' }] }
        if (req.turn === 2)
          return textOnlyTurn('Continuing audit. Let me trace outbound fetch sinks next.')
        if (req.turn === 3)
          return {
            actions: [
              { ...blueprint('ssrf', 'POST', '/api/export', 'src/export.ts'), callId: 'c2' },
              { tool: 'repo_search', callId: 'c3', query: 'export' },
            ],
          }
        return { actions: [{ tool: 'complete', callId: 'c4', reason: 'both tracks exhausted' }] }
      },
    )
    assert.equal(summary.stopReason, 'complete', 'the text-only turn did not end the audit')
    assert.equal(summary.turnsUsed, 4)
    assert.equal(summary.blueprintsEmitted, 1)
    assert.equal(briefs.length, 1)
    const nudged = (n: number) => String(requests[n]!.messages.at(-1)?.content)
    assert.match(nudged(2), /Continue your audit using read_source, grep_source, repo_search/)
    assert.ok(!/Continue your audit/.test(nudged(3)), 'the nudge clears once tools resume')
    assert.ok(events.some(e => e.kind === 'swarm.code_auditor.idle_nudge'))
    assert.ok(
      results.some(r => r.includes('TEXT_ONLY_TURN')),
      'the text-only turn keeps a durable row answered with the nudge',
    )
  })

  it('consecutive text-only turns stall through the shared idle counter (no new turn cap)', async () => {
    const { summary } = await runAuditor(whiteBoxKnowledge, async () => textOnlyTurn('Thinking.'))
    assert.equal(summary.stopReason, 'stalled')
    assert.equal(summary.turnsUsed, OPTION7_BRANCH_STALL_TURNS)
  })

  it('refuses a zero-blueprint complete() once until the repo is searched', async () => {
    const { summary, results, events } = await runAuditor(whiteBoxKnowledge, async req =>
      req.turn === 2
        ? { actions: [{ tool: 'repo_search', callId: 'r1', query: 'action' }] }
        : { actions: [{ tool: 'complete', callId: `c${req.turn}`, reason: 'leads checked' }] },
    )
    assert.ok(results[0]!.includes('PREMATURE_COMPLETE'), 'first premature complete() is refused')
    assert.equal(summary.stopReason, 'complete')
    assert.equal(summary.turnsUsed, 3)
    assert.equal(
      events.filter(e => e.kind === 'swarm.code_auditor.premature_complete_refused').length,
      1,
    )
  })

  it('refuses the premature complete() only once, and never after a blueprint', async () => {
    const stubborn = await runAuditor(whiteBoxKnowledge, async () => ({
      actions: [{ tool: 'complete', reason: 'nothing found' }],
    }))
    assert.equal(stubborn.summary.stopReason, 'complete')
    assert.equal(stubborn.summary.turnsUsed, 2)
    const emitted = await runAuditor(whiteBoxKnowledge, async () => ({
      actions: [
        blueprint('bola', 'GET', '/api/reports/:id', 'src/reports.ts'),
        { tool: 'complete', reason: 'done' },
      ],
    }))
    assert.equal(emitted.summary.turnsUsed, 1)
    assert.ok(!emitted.results.some(r => r.includes('PREMATURE_COMPLETE')))
  })

  const hypothesis = (
    id: string,
    operationKey: string,
    entrypointFile: string,
    sinkFile: string,
  ): CompiledSinkHypothesis => ({
    id,
    family: 'role_guard_tier',
    kind: 'weak_or_missing_role_guard',
    file: sinkFile,
    line: 40,
    entrypointFile,
    entrypointLine: 20,
    entrypointKind: 'graphql',
    operationKey,
    hops: 1,
    unboundParams: [],
    codeSlice: '',
    suggestedOracle: 'intra_tenant_rbac_bfla',
    summary: 'sibling mutations carry a role guard this one lacks',
  })
  const hypothesisKnowledge: AppKnowledgeIndex = {
    ...whiteBoxKnowledge,
    surface: {
      ...whiteBoxKnowledge.surface,
      sinkHypotheses: [
        hypothesis(
          'h1',
          'Mutation.destroyWidget',
          'src/widget.resolver.ts',
          'src/widget.service.ts',
        ),
        hypothesis(
          'h2',
          'Mutation.renameGadget',
          'src/gadget.resolver.ts',
          'src/gadget.service.ts',
        ),
      ],
    },
  }

  it('renders the auditor_sink_hypotheses lane when hypotheses exist and omits it otherwise', async () => {
    const withHyps = await runAuditor(hypothesisKnowledge, async () => ({
      actions: [{ tool: 'complete', reason: 'done' }],
    }))
    const kickoff = kickoffText(withHyps.requests[0]!)
    assert.ok(
      kickoff.includes(
        'sink-hypothesis weak_or_missing_role_guard Mutation.destroyWidget @ src/widget.resolver.ts:20 -> ' +
          'src/widget.service.ts:40 (oracle intra_tenant_rbac_bfla)',
      ),
    )
    const without = await runAuditor(whiteBoxKnowledge, async () => ({
      actions: [{ tool: 'complete', reason: 'done' }],
    }))
    assert.ok(!kickoffText(without.requests[0]!).includes('sink-hypothesis'))
    assert.match(withHyps.requests[0]!.system, /GraphQL resolvers: method "POST"/)
  })

  it('dry-streak checkpoint nudges name unread seeds, then reset on emit', async () => {
    const N = AUDITOR_DRY_STREAK_NUDGE_TURNS
    const { requests, events, summary } = await runAuditor(hypothesisKnowledge, async req => {
      if (req.turn === 1)
        return { actions: [{ tool: 'read_source', callId: 'r1', path: 'src/gadget.resolver.ts' }] }
      if (req.turn === N + 1)
        return {
          actions: [
            { ...blueprint('bfla', 'POST', '/graphql', 'src/widget.resolver.ts'), callId: 'b1' },
          ],
        }
      if (req.turn === 2 * N + 2)
        return { actions: [{ tool: 'complete', callId: 'c', reason: 'done' }] }
      return { actions: [{ tool: 'grep_source', callId: `g${req.turn}`, pattern: 'Guard' }] }
    })
    assert.equal(summary.stopReason, 'complete')
    const live = (turn: number) => String(requests[turn - 1]!.messages.at(-1)?.content)
    assert.ok(!/Checkpoint/.test(live(N)), 'no nudge before the checkpoint')
    const first = live(N + 1)
    assert.match(first, new RegExp(`Checkpoint: ${N} turns without streaming a single blueprint`))
    assert.ok(
      first.includes(
        'weak_or_missing_role_guard Mutation.destroyWidget @ src/widget.resolver.ts:20',
      ),
    )
    assert.ok(!first.includes('Mutation.renameGadget'), 'an already-read seed is not re-cited')
    assert.match(first, /emit_blueprint/)
    assert.ok(!/Checkpoint/.test(live(N + 2)), 'the nudge clears after one turn')
    assert.match(
      live(2 * N + 2),
      new RegExp(`Checkpoint: ${N} turns since your last blueprint \\(1 streamed\\)`),
    )
    const nudges = events.filter(e => e.kind === 'swarm.code_auditor.emission_nudge')
    assert.deepEqual(
      nudges.map(e => e.detail),
      [
        {
          workerId: 'auditor-1',
          turn: N,
          turnsSinceEmit: N,
          emitted: 0,
          totalUnreadSeeds: 3, // h1 + the guard asymmetry + the unverified role premise (h2 was read)
          truncated: false,
        },
        {
          workerId: 'auditor-1',
          turn: 2 * N + 1,
          turnsSinceEmit: N,
          emitted: 1,
          totalUnreadSeeds: 0,
          truncated: false,
        },
      ],
    )
  })

  it('refuses a zero-blueprint complete() once while no sink hypothesis file was read', async () => {
    const { summary, results, events } = await runAuditor(hypothesisKnowledge, async req =>
      req.turn === 1
        ? { actions: [{ tool: 'repo_search', callId: 'r1', text: 'resolver' }] }
        : { actions: [{ tool: 'complete', callId: `c${req.turn}`, reason: 'leads checked' }] },
    )
    const refusal = results.find(r => r.includes('PREMATURE_COMPLETE'))
    assert.ok(
      refusal?.includes(
        'weak_or_missing_role_guard Mutation.destroyWidget @ src/widget.resolver.ts:20',
      ),
    )
    assert.equal(summary.stopReason, 'complete')
    assert.equal(summary.turnsUsed, 3, 'the second complete() is accepted')
    const refused = events.filter(e => e.kind === 'swarm.code_auditor.premature_complete_refused')
    assert.deepEqual(
      refused.map(e => [e.detail.unauditedHypotheses, e.detail.unauditedHypothesesOverflow]),
      [[2, 0]],
    )
    assert.ok(!refusal?.includes('more via repo_search'), 'no overflow line under the display cap')
    const audited = await runAuditor(hypothesisKnowledge, async req =>
      req.turn === 1
        ? {
            actions: [
              { tool: 'read_source', callId: 'r1', path: './src/widget.service.ts' },
              { tool: 'repo_search', callId: 'r2', text: 'x' },
            ],
          }
        : { actions: [{ tool: 'complete', callId: 'c', reason: 'done' }] },
    )
    assert.equal(audited.summary.turnsUsed, 2)
    assert.ok(!audited.results.some(r => r.includes('PREMATURE_COMPLETE')))
  })

  it('reports the full unread count and overflow when seeds exceed the registered display caps', async () => {
    const many = AUDITOR_REFUSAL_TARGET_LIMIT + 2
    const manyKnowledge: AppKnowledgeIndex = {
      ...hypothesisKnowledge,
      surface: {
        ...hypothesisKnowledge.surface,
        sinkHypotheses: Array.from({ length: many }, (_, i) =>
          hypothesis(`m${i}`, `Mutation.op${i}`, `src/m${i}.resolver.ts`, `src/m${i}.service.ts`),
        ),
      },
    }
    const refusedRun = await runAuditor(manyKnowledge, async req =>
      req.turn === 1
        ? { actions: [{ tool: 'repo_search', callId: 'r1', text: 'resolver' }] }
        : { actions: [{ tool: 'complete', callId: `c${req.turn}`, reason: 'done' }] },
    )
    const refusal = refusedRun.results.find(r => r.includes('PREMATURE_COMPLETE'))
    assert.ok(refusal?.includes(`Mutation.op${AUDITOR_REFUSAL_TARGET_LIMIT - 1} @`))
    assert.ok(!refusal?.includes(`Mutation.op${AUDITOR_REFUSAL_TARGET_LIMIT} @`))
    assert.ok(refusal?.includes('…+2 more via repo_search kinds [sink_hypothesis]'))
    const refused = refusedRun.events.find(
      e => e.kind === 'swarm.code_auditor.premature_complete_refused',
    )
    assert.equal(refused?.detail.unauditedHypotheses, many)
    assert.equal(refused?.detail.unauditedHypothesesOverflow, 2)

    const N = AUDITOR_DRY_STREAK_NUDGE_TURNS
    const nudged = await runAuditor(manyKnowledge, async req =>
      req.turn > N
        ? { actions: [{ tool: 'complete', callId: `c${req.turn}`, reason: 'done' }] }
        : { actions: [{ tool: 'grep_source', callId: `g${req.turn}`, pattern: 'Guard' }] },
    )
    const nudge = nudged.events.find(e => e.kind === 'swarm.code_auditor.emission_nudge')
    assert.ok(Number(nudge?.detail.totalUnreadSeeds) >= many)
    assert.equal(nudge?.detail.truncated, true)
    const text = String(nudged.requests[N]!.messages.at(-1)?.content)
    const overflow = Number(nudge?.detail.totalUnreadSeeds) - AUDITOR_NUDGE_SEED_LIMIT
    assert.ok(text.includes(`(…+${overflow} more via repo_search)`))
  })
})
