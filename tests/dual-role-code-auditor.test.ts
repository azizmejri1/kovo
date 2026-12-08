/**
 * Dual-Role Code Auditor (`code-auditor-backend.ts` + `cli-bridge-client.ts`) over a REAL `createCliBridgeServer`
 * with fake CLI stubs ($0 LLM, hermetic):
 *   1. `cli_bridge` routes a CAM mission over loopback TCP and a Unix socket; the bridge's blueprints + guard contracts
 *      replay as host `read_source` + `emit_blueprint` actions through the SAME Gate A (+ Gate B) admission;
 *   2. `selective` escalation routes Tier A (and D + the Gate-B skeptic) to the frontier backend, Tier B/C to primary;
 *   3. a bridge `fallback` (safety stop / timeout / CLI unavailable) or a frontier driver error emits
 *      `backend_fallback` and finishes the mission on the primary driver;
 *   4. zero bridge addresses, tokens, socket paths or repo paths leak into run events;
 *   5. the bridge mission rides the unified `cli_bridge` system prompt, preflights every blueprint (recipe
 *      canonicalization, emit args, sink inside the snapshot) and sends ONLY refused items back for one repair session;
 *   6. external / dotted checkouts resolve through an owner-registered `.kovo-links` snapshot link.
 */
import assert from 'node:assert/strict'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import {
  createCliBridgeServer,
  listenCliBridge,
  type CliBridgeServer,
} from '../scripts/lib/cli-bridge-core.mjs'
import { resolveAuditorBackendFlags } from '../scripts/lib/cli-auditor-backend-args.ts'
import type { RouteGuardIRRecord } from '../src/server/discovery/route-ir/types.ts'
import {
  buildAppKnowledgeIndex,
  type AppKnowledgeIndex,
} from '../src/server/engine/app-knowledge-index.ts'
import {
  armedRunCodeAuditorBackend,
  armRunCodeAuditorBackend,
  buildCodeAuditorBackendPorts,
  CODE_AUDITOR_BACKEND_FALLBACK,
  CODE_AUDITOR_BRIDGE_REPAIR_EXECUTED,
  CODE_AUDITOR_RECIPES_CANONICALIZED,
  codeAuditorLaneFor,
  disarmRunCodeAuditorBackend,
  splitCodeAuditorProfiles,
  type CodeAuditorBackendConfig,
} from '../src/server/engine/code-auditor-backend.ts'
import { attachCodeAuditorRuntime } from '../src/server/engine/code-auditor-cam.ts'
import {
  codeAuditorToolNames,
  runCodeAuditorLoop,
  type CodeAuditorSummary,
  type CodeAuditorTurnRequest,
} from '../src/server/engine/code-auditor-worker.ts'
import { SwarmBlackboard, type SwarmWorkUnit } from '../src/server/engine/swarm-blackboard.ts'
import {
  defaultSwarmContextBudget,
  type SwarmWorkerAction,
  type SwarmWorkerTurnResult,
} from '../src/server/engine/swarm-worker.ts'
import {
  createCliBridgeClient,
  parseCliBridgeAddr,
} from '../src/server/runtime/llm/cli-bridge-client.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'

const ORIGIN = 'https://app.test'
const TOKEN = 'b'.repeat(64)
const WORK = mkdtempSync(join(tmpdir(), 'kovo-dual-'))
after(() => rmSync(WORK, { recursive: true, force: true }))
// Kovo resolves the bridge's default snapshots root (`${KOVO_DATA_DIR}/scratch`); the test bridge serves the same one.
process.env.KOVO_DATA_DIR = WORK
const SNAPSHOTS = join(WORK, 'scratch')
const REPO = join(SNAPSHOTS, 'repo_snapshot')
/** An external checkout with a dotted directory name (not an id-safe snapshot id, outside the snapshots root). */
const EXTERNAL_REPO = join(WORK, 'ext', 'my.checkout')
const TOKEN_FILE = join(WORK, 'bridge.token')
const LOG = join(WORK, 'cli.log')
writeFileSync(TOKEN_FILE, TOKEN, { mode: 0o600 })

const FILES: Record<string, string> = {
  'src/mw/auth.ts':
    'export function requireAuth(req, res, next) {\n  if (!req.session?.user) return res.status(401).end()\n  next()\n}',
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
}
for (const root of [REPO, EXTERNAL_REPO])
  for (const [rel, text] of Object.entries(FILES)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), `${text}\n`)
  }

/** Bridge JSON a fake CLI returns for a mission (schema run) / the skeptic (plain run). */
const MISSION_OUTPUT = {
  blueprints: [
    {
      vulnClass: 'idor',
      method: 'GET',
      endpoint: '/api/orders/:id',
      sinkFile: 'src/routes/orders.ts',
      sinkLine: 5,
      guardChain: ['src/mw/auth.ts:2'],
      rationale: 'record lookup is not owner-scoped',
    },
    // Host preflight refuses a sink outside the repo checkout; only this item goes back for repair.
    {
      vulnClass: 'idor',
      method: 'GET',
      endpoint: '/api/orders',
      sinkFile: '../outside.ts',
      sinkLine: 1,
    },
  ],
  guardContracts: [
    {
      guardSymbol: 'requireAuth',
      file: 'src/mw/auth.ts',
      line: 1,
      summary: 'session presence only',
    },
    {
      guardSymbol: 'ghostGuard',
      file: 'src/unread/nowhere.ts',
      summary: 'never read: not admitted',
    },
  ],
}
/** The repair session's answer: the refused item fixed, carrying a strict `kovo.cam.recipe/v1` recipe. */
const REPAIR_OUTPUT = {
  blueprints: [
    {
      vulnClass: 'idor',
      method: 'GET',
      endpoint: '/api/orders',
      sinkFile: '../outside.ts',
      recipe: {
        schema: 'kovo.cam.recipe/v1',
        wireTarget: { transport: 'rest', method: 'POST', endpoint: '/api/orders' },
        requestTemplate: { contentType: 'json', body: {} },
        prereqSteps: [],
        defect: {
          vulnClass: 'bola',
          oracle: 'tenancy_canary',
          proveMethod: 'ctx.prove.mutation',
          attackerRole: 'cross_tenant_member',
        },
        guardAnchor: {
          sinkFile: 'src/routes/orders.ts',
          sinkLine: 2,
          handlerSymbol: 'createOrder',
          traceChain: ['src/routes/orders.ts:2'],
          guardChain: ['src/mw/auth.ts:2'],
          guardGapKind: 'missing_ownership_check',
        },
        cleanTwinFalsifier: {
          dominatingPredicateKind: 'ownership_check',
          expectedCleanBehavior: 'deny 403',
        },
      },
    },
  ],
  guardContracts: [],
}
const SKEPTIC_TEXT = JSON.stringify({ decision: 'admit', reason: 'no dominating owner check' })

function stub(name: string, body: string): string {
  const file = join(WORK, name)
  writeFileSync(
    file,
    `#!/usr/bin/env node
const fs = require('node:fs')
let input = ''
process.stdin.on('data', d => { input += d })
process.stdin.on('end', () => {
  const schema = process.argv.includes('--json-schema')
  const repair = input.includes('Host repair pass')
  const sys = process.argv[process.argv.indexOf('--append-system-prompt') + 1] || ''
  const tags = [
    repair ? 'repair' : '',
    sys.includes('Recipe rules (kovo.cam.recipe/v1)') ? 'unified' : '',
    process.argv.includes('--permission-mode') ? 'permission-mode' : '',
  ].filter(Boolean).join(',')
  fs.appendFileSync(${JSON.stringify(LOG)}, (schema ? 'mission ' : 'skeptic ') + tags + ' ' + process.cwd() + '\\n')
  ${body}
})
`,
  )
  chmodSync(file, 0o755)
  return file
}
const OK_STUB = stub(
  'fake-ok.cjs',
  `process.stdout.write(JSON.stringify({ type: 'result', subtype: 'success', is_error: false,
    result: ${JSON.stringify(SKEPTIC_TEXT)},
    structured_output: schema ? (repair ? ${JSON.stringify(REPAIR_OUTPUT)} : ${JSON.stringify(MISSION_OUTPUT)}) : undefined,
    usage: { input_tokens: 5, output_tokens: 5 } }))`,
)
/** A CLI that answers the repair session with the same refused item (it stays refused, never silently dropped). */
const STUBBORN_STUB = stub(
  'fake-stubborn.cjs',
  `process.stdout.write(JSON.stringify({ type: 'result', subtype: 'success', is_error: false, result: '',
    structured_output: repair ? { blueprints: [${JSON.stringify(MISSION_OUTPUT.blueprints[1])}], guardContracts: [] }
      : ${JSON.stringify(MISSION_OUTPUT)} }))`,
)
const SAFETY_STUB = stub('fake-safety.cjs', 'process.exit(42)')
const HANG_STUB = stub('fake-hang.cjs', 'setInterval(() => {}, 1000)')

const bridges: CliBridgeServer[] = []
after(async () => {
  for (const b of bridges) await b.close()
})
async function startBridge(bin: string, socket?: string): Promise<string> {
  const bridge = createCliBridgeServer({
    token: TOKEN,
    snapshotsRoot: SNAPSHOTS,
    tmpRoot: WORK,
    bins: { claude: bin, codex: bin, gemini: join(WORK, 'missing-gemini') },
    env: { PATH: process.env.PATH },
    minTimeoutMs: 50,
    killGraceMs: 100,
  })
  bridges.push(bridge)
  return listenCliBridge(bridge, socket ? { socket } : { port: 0 })
}

const guard = { label: 'requireAuth', file: 'src/mw/auth.ts', line: 1 }
const route = (method: string, pathTemplate: string, line: number): RouteGuardIRRecord => ({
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
function knowledgeOf(withSurface: boolean): AppKnowledgeIndex {
  return buildAppKnowledgeIndex({
    routes: [],
    staticSurface: withSurface
      ? {
          routeIr: [route('POST', '/api/orders', 2), route('GET', '/api/orders/:id', 3)],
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
const kickoffFiles = (req: CodeAuditorTurnRequest): string[] => [
  ...new Set(
    [...String(req.messages[0]?.content ?? '').matchAll(/@ ([^\s:]+):\d+/g)].map(m => m[1]!),
  ),
]

interface Call {
  readonly role: 'tactical' | 'reasoning'
  readonly mission: string
  readonly skeptic: boolean
}
interface CamRun {
  readonly summary: CodeAuditorSummary
  readonly calls: Call[]
  readonly reads: string[]
  readonly events: Array<{ kind: string; detail: Readonly<Record<string, unknown>> }>
  readonly units: SwarmWorkUnit[]
}

/** Primary / frontier fake model: read the mission targets, then complete (skeptic one-shots admit). */
async function runDualCam(
  knowledge: AppKnowledgeIndex,
  config: CodeAuditorBackendConfig,
  opts: { deadlineAt?: number; failRole?: 'reasoning'; repoDir?: string } = {},
): Promise<CamRun> {
  const repoDir = opts.repoDir ?? REPO
  const calls: Call[] = []
  const reads: string[] = []
  const events: CamRun['events'] = []
  const units: SwarmWorkUnit[] = []
  const onEvent = (kind: string, detail: Readonly<Record<string, unknown>>): void =>
    void events.push({ kind, detail })
  const toolNames = codeAuditorToolNames({ code_graph: false })
  const blackboard = new SwarmBlackboard()
  blackboard.onBlueprintUnit(unit => units.push(unit))
  const ports = buildCodeAuditorBackendPorts({
    config,
    repoDir,
    toolNames,
    onEvent,
    driverFor:
      (role, tools) =>
      async (req): Promise<SwarmWorkerTurnResult> => {
        const skeptic = tools.length === 0
        calls.push({ role, mission: skeptic ? 'skeptic' : missionOf(req), skeptic })
        if (opts.failRole === role) throw new Error('provider exhausted')
        if (skeptic) return { actions: [], text: SKEPTIC_TEXT }
        if (req.turn === 1)
          return {
            actions: kickoffFiles(req).map(path => ({
              tool: 'read_source',
              callId: `r_${path}`,
              path,
            })),
          }
        return { actions: [{ tool: 'complete', callId: 'done', summary: 'checked' }] }
      },
  })
  attachCodeAuditorRuntime(knowledge, {
    repoDir,
    ...ports,
    ...(opts.deadlineAt !== undefined ? { deadlineAt: opts.deadlineAt } : {}),
  })
  const summary = await runCodeAuditorLoop({
    workerId: 'code_auditor-1',
    toolNames,
    driver: async () => {
      throw new Error('opts.driver is never used once the runtime attaches a driver')
    },
    executeSource: async (_w: string, action: SwarmWorkerAction) => {
      reads.push(String(action.path))
      if (!existsSync(join(repoDir, String(action.path))))
        return JSON.stringify({ ok: false, error: 'NOT_FOUND' })
      return JSON.stringify({ ok: true, path: action.path, lines: ['1: x'], totalLines: 40 })
    },
    host: {
      blackboard,
      knowledge,
      origins: [ORIGIN],
      signal: new AbortController().signal,
      turnBudgetExhausted: () => false,
      isRunStop: () => false,
      onEvent,
    },
    onTurn: () => undefined,
    onDriverOutcome: () => undefined,
    contextBudget: defaultSwarmContextBudget(),
  })
  return { summary, calls, reads, events, units }
}

const bridgeConfig = (
  bridgeAddr: string,
  escalation?: 'all' | 'selective',
): CodeAuditorBackendConfig => ({
  kind: 'cli_bridge',
  provider: 'claude',
  bridgeAddr,
  tokenFile: TOKEN_FILE,
  ...(escalation ? { escalation } : {}),
})
const kinds = (run: CamRun, kind: string) =>
  run.events.filter(e => e.kind === kind).map(e => e.detail)
const cliLog = (): string[] => {
  try {
    return readFileSync(LOG, 'utf8').trim().split('\n').filter(Boolean)
  } catch {
    return []
  }
}

describe('cli_bridge backend: one read-only CLI session per frontier mission', () => {
  for (const transport of ['loopback', 'unix'] as const) {
    it(`routes a mission over ${transport}, replays its candidates through Gate A + Gate B`, async () => {
      writeFileSync(LOG, '')
      const addr = await startBridge(
        OK_STUB,
        transport === 'unix' ? join(WORK, 'b.sock') : undefined,
      )
      const run = await runDualCam(knowledgeOf(false), bridgeConfig(addr))
      assert.equal(run.summary.stopReason, 'complete')
      const served = kinds(run, 'swarm.code_auditor.bridge_mission_served')
      assert.equal(served.length, 1)
      assert.equal(served[0]!.mission, 'C/sweep')
      assert.equal(
        served[0]!.guardContracts,
        1,
        'only the host-anchored guard contract is admitted',
      )
      assert.equal(served[0]!.guardContractsOffered, 2)
      // Gate A anchors come from the host's own read of the cited sink; the outside-repo sink failed host preflight,
      // went back ALONE (with its exact host error code) for one repair session, and its recipe-canonicalized fix
      // walked the same admission path.
      assert.ok(run.reads.includes('src/routes/orders.ts'))
      assert.equal(run.units.length, 2)
      assert.match(JSON.stringify(run.units), /src\/routes\/orders\.ts/)
      assert.ok(!JSON.stringify(run.units).includes('outside.ts'))
      assert.deepEqual(kinds(run, CODE_AUDITOR_BRIDGE_REPAIR_EXECUTED), [
        {
          missionId: 'C/sweep',
          requested: 1,
          repaired: 1,
          status: 'ok',
          rejectedByReason: {},
        },
      ])
      assert.deepEqual(kinds(run, CODE_AUDITOR_RECIPES_CANONICALIZED), [
        {
          missionId: 'C/sweep',
          canonicalized: 1,
          blueprintsOffered: 2,
          blueprintsEmitted: 2,
          rejectedByReason: {},
          usage: { inputTokens: 10, outputTokens: 10 },
        },
      ])
      assert.equal(kinds(run, CODE_AUDITOR_BACKEND_FALLBACK).length, 0)
      // The Gate-B skeptic rides the in-process API port: no primary mission turn, no CLI skeptic spawn.
      assert.ok(run.calls.length > 0 && run.calls.every(c => c.skeptic && c.role === 'reasoning'))
      const log = cliLog()
      assert.deepEqual(
        log.map(l => l.split(' ').slice(0, 2).join(' ')),
        ['mission unified', 'mission repair,unified'],
        'one unified-prompt mission session + one repair session; zero skeptic spawns, no plan mode',
      )
      assert.ok(
        log.every(l => l.endsWith('repo_snapshot')),
        log.join('|'),
      )
      assert.equal(
        run.summary.turnsUsed,
        1,
        'the bridge turn counts (and reaches the durable transcript)',
      )
    })
  }

  it('a blueprint the repair session cannot fix stays refused and is counted by host error code', async () => {
    writeFileSync(LOG, '')
    const run = await runDualCam(knowledgeOf(false), bridgeConfig(await startBridge(STUBBORN_STUB)))
    assert.equal(run.summary.stopReason, 'complete')
    assert.equal(run.units.length, 1)
    const repair = kinds(run, CODE_AUDITOR_BRIDGE_REPAIR_EXECUTED)
    assert.equal(repair.length, 1)
    assert.deepEqual(repair[0]!.rejectedByReason, { SINK_OUTSIDE_REPO: 1 })
    assert.equal(repair[0]!.repaired, 0)
    const funnel = kinds(run, CODE_AUDITOR_RECIPES_CANONICALIZED)[0]!
    assert.equal(funnel.blueprintsEmitted, 1)
    assert.deepEqual(funnel.rejectedByReason, { SINK_OUTSIDE_REPO: 1 })
    assert.equal(cliLog().length, 2, 'exactly one bounded repair session')
  })

  it('an external dotted checkout resolves through an owner-registered snapshot link', async () => {
    writeFileSync(LOG, '')
    const run = await runDualCam(knowledgeOf(false), bridgeConfig(await startBridge(OK_STUB)), {
      repoDir: EXTERNAL_REPO,
    })
    assert.equal(kinds(run, CODE_AUDITOR_BACKEND_FALLBACK).length, 0)
    assert.equal(kinds(run, 'swarm.code_auditor.bridge_mission_served').length, 1)
    const log = cliLog()
    assert.ok(log.length > 0 && log.every(l => l.endsWith('my.checkout')), log.join('|'))
    const dump = JSON.stringify(run.events)
    assert.ok(
      !dump.includes(EXTERNAL_REPO) && !dump.includes('my-checkout'),
      'no checkout path or id in events',
    )
  })

  it('a registered snapshot link onto the snapshots root or an ancestor fails closed', async () => {
    const addr = await startBridge(OK_STUB)
    const links = join(SNAPSHOTS, '.kovo-links')
    mkdirSync(links, { recursive: true, mode: 0o700 })
    symlinkSync(WORK, join(links, 'ancestor-link'))
    symlinkSync(SNAPSHOTS, join(links, 'root-link'))
    const client = createCliBridgeClient({ env: {}, addr, tokenFile: TOKEN_FILE })
    for (const repoSnapshotId of ['ancestor-link', 'root-link']) {
      const res = await client.runReadOnlyAgent(
        { taskId: 't', provider: 'claude', systemPrompt: 's', userPrompt: 'u', repoSnapshotId },
        new AbortController().signal,
      )
      assert.deepEqual(res, { status: 'error', reason: 'repo_snapshot_escapes_root' })
    }
  })

  it('selective escalation: Tier A on the bridge, Tier B/C on the primary driver', async () => {
    const addr = await startBridge(OK_STUB)
    const run = await runDualCam(knowledgeOf(true), bridgeConfig(addr, 'selective'))
    const bridged = kinds(run, 'swarm.code_auditor.bridge_mission_served').map(d =>
      String(d.mission),
    )
    const primary = new Set(run.calls.filter(c => !c.skeptic).map(c => c.mission))
    assert.ok(bridged.length >= 1 && bridged.every(m => m.startsWith('A/')), bridged.join(','))
    assert.ok(
      [...primary].some(m => m.startsWith('B/')) && [...primary].some(m => m.startsWith('C/')),
    )
    assert.ok(![...primary].some(m => m.startsWith('A/')), 'Tier A never rides the primary driver')
    const started = kinds(run, 'swarm.code_auditor.mission_started')
    for (const s of started)
      assert.equal(s.lane, String(s.mission).startsWith('A/') ? 'frontier' : 'primary')
  })

  for (const [name, bin, reason] of [
    ['safety stop', SAFETY_STUB, 'safety_stop'],
    ['CLI unavailable', join(WORK, 'missing-claude'), 'cli_unavailable'],
    ['timeout', HANG_STUB, 'timeout'],
  ] as const) {
    it(`bridge ${name} falls back to the primary driver with backend_fallback telemetry`, async () => {
      const addr = await startBridge(bin)
      const deadlineAt = name === 'timeout' ? Date.now() + 400 : undefined
      const run = await runDualCam(knowledgeOf(false), bridgeConfig(addr), {
        ...(deadlineAt ? { deadlineAt } : {}),
      })
      const fb = kinds(run, CODE_AUDITOR_BACKEND_FALLBACK)
      assert.equal(fb.length, 1, JSON.stringify(fb))
      assert.deepEqual(fb[0], {
        missionId: 'C/sweep',
        backend: 'cli_bridge',
        provider: 'custom',
        cliProvider: 'claude',
        reason,
      })
      assert.ok(run.calls.some(c => c.mission === 'C/sweep' && c.role === 'reasoning'))
      assert.equal(run.summary.stopReason, 'complete')
      const finished = kinds(run, 'swarm.code_auditor.mission_finished')
      assert.equal(finished[0]?.stopReason, 'complete')
    })
  }
})

describe('profile backend: role-split API profiles', () => {
  it('selective: Tier A + skeptic on the reasoning (auditor) profile, Tier B/C on the tactical pool', async () => {
    const run = await runDualCam(knowledgeOf(true), {
      kind: 'profile',
      profileId: 'p_auditor',
      escalation: 'selective',
    })
    for (const c of run.calls.filter(c => !c.skeptic))
      assert.equal(c.role, c.mission.startsWith('A/') ? 'reasoning' : 'tactical', c.mission)
    assert.equal(run.summary.stopReason, 'complete')
  })

  it('a frontier driver error falls back to the primary driver and finishes the mission', async () => {
    const run = await runDualCam(
      knowledgeOf(false),
      { kind: 'profile', profileId: 'p' },
      { failRole: 'reasoning' },
    )
    const fb = kinds(run, CODE_AUDITOR_BACKEND_FALLBACK)
    assert.deepEqual(fb[0], {
      missionId: 'C/sweep',
      backend: 'profile',
      provider: 'custom',
      reason: 'frontier_driver_error',
    })
    assert.ok(run.calls.some(c => c.role === 'tactical' && c.mission === 'C/sweep'))
    assert.equal(run.summary.stopReason, 'complete')
  })

  it('splits profiles: the auditor profile becomes the only reasoning profile; unknown ids fail fast', () => {
    const p = (id: string, name: string, roleAffinity: ResolvedModelProfile['roleAffinity']) =>
      ({ id, name, roleAffinity, enabled: true, priority: 100 }) as ResolvedModelProfile
    const profiles = [
      p('flash', 'Flash', 'any'),
      p('opus', 'Opus', 'tactical'),
      p('r1', 'R1', 'reasoning'),
    ]
    const split = splitCodeAuditorProfiles(profiles, { kind: 'profile', profileId: 'Opus' })
    assert.deepEqual(
      split.map(x => [x.id, x.roleAffinity, x.enabled]),
      [
        ['flash', 'any', true],
        ['opus', 'reasoning', true],
        ['r1', 'reasoning', false],
      ],
    )
    assert.equal(splitCodeAuditorProfiles(profiles, { kind: 'default' }), profiles)
    assert.throws(() => splitCodeAuditorProfiles(profiles, { kind: 'profile', profileId: 'nope' }))
  })
})

describe('routing, config and privacy invariants', () => {
  it('lane table: default never escalates; selective escalates Tier A/D + the skeptic only', () => {
    const sel: CodeAuditorBackendConfig = {
      kind: 'profile',
      profileId: 'p',
      escalation: 'selective',
    }
    const all: CodeAuditorBackendConfig = { kind: 'profile', profileId: 'p' }
    for (const w of ['A', 'B', 'C', 'D', 'skeptic'] as const) {
      assert.equal(codeAuditorLaneFor({ kind: 'default' }, w), 'primary')
      assert.equal(codeAuditorLaneFor(all, w), 'frontier')
      assert.equal(codeAuditorLaneFor(sel, w), w === 'B' || w === 'C' ? 'primary' : 'frontier')
    }
  })

  it('run-id registry arms and disarms deterministically (default when unarmed)', () => {
    armRunCodeAuditorBackend('run_x', { kind: 'profile', profileId: 'p' })
    assert.equal(armedRunCodeAuditorBackend('run_x').kind, 'profile')
    disarmRunCodeAuditorBackend('run_x')
    assert.equal(armedRunCodeAuditorBackend('run_x').kind, 'default')
  })

  it('bridge addresses are loopback / unix only; CLI flags validate up front without echoing the token', () => {
    assert.throws(() => parseCliBridgeAddr('http://10.0.0.5:9000'))
    assert.throws(() => parseCliBridgeAddr('unix:relative.sock'))
    assert.deepEqual(parseCliBridgeAddr('unix:///tmp/b.sock'), {
      kind: 'unix',
      socketPath: '/tmp/b.sock',
    })
    assert.deepEqual(resolveAuditorBackendFlags({}, false), { kind: 'default' })
    assert.throws(() => resolveAuditorBackendFlags({ '--auditor-escalation': 'all' }, false))
    assert.throws(() =>
      resolveAuditorBackendFlags(
        { '--auditor-profile': 'p', '--auditor-cli-bridge': 'unix:///x' },
        false,
      ),
    )
    assert.throws(() => resolveAuditorBackendFlags({ '--auditor-profile': 'p' }, true))
    const short = join(WORK, 'short.token')
    writeFileSync(short, 'tiny-secret-value', { mode: 0o600 })
    assert.throws(
      () =>
        resolveAuditorBackendFlags(
          { '--auditor-cli-bridge': 'http://127.0.0.1:9', '--auditor-cli-token-file': short },
          false,
          {},
        ),
      (err: Error) => !err.message.includes('tiny-secret-value'),
    )
    assert.deepEqual(
      resolveAuditorBackendFlags(
        {
          '--auditor-cli-bridge': 'http://127.0.0.1:9',
          '--auditor-cli-token-file': TOKEN_FILE,
          '--auditor-escalation': 'selective',
        },
        false,
      ),
      {
        kind: 'cli_bridge',
        provider: 'claude',
        bridgeAddr: 'http://127.0.0.1:9',
        tokenFile: TOKEN_FILE,
        escalation: 'selective',
      },
    )
  })

  it('zero bridge addresses, tokens, socket paths or repo paths in any emitted event', async () => {
    const sock = join(WORK, 'leak.sock')
    const addrs = [await startBridge(OK_STUB), await startBridge(SAFETY_STUB, sock)]
    const runs = [
      await runDualCam(knowledgeOf(true), bridgeConfig(addrs[0]!, 'selective')),
      await runDualCam(knowledgeOf(false), bridgeConfig(addrs[1]!)),
    ]
    const dump = JSON.stringify(runs.map(r => r.events))
    for (const needle of [TOKEN, TOKEN_FILE, sock, WORK, REPO, ...addrs])
      assert.ok(!dump.includes(`${needle}`), 'leaked a bridge address / token / path into events')
    assert.ok(dump.includes('swarm.code_auditor.backend_bound'))
  })
})
