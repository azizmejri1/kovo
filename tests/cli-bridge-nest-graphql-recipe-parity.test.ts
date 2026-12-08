/**
 * C34 W2-B `$0` Twenty bridge parity (`C34-E1`..`C34-E4`): a Twenty-shape NestJS GraphQL workspace (multi-line
 * `@Mutation` / `@Query` resolvers under a custom `@MetadataResolver()` class decorator, class-level
 * `@UseGuards(WorkspaceAuthGuard)` over a `CanActivate` guard, constructor-injected services as sinks) driven through:
 *   - `C34-E1` the REAL route + guard IR extractor and CAM mission planner: the class guard's file plans a Tier A
 *     trust mission (`byTier.A >= 1`);
 *   - `C34-E2` the REAL `read_call_chain` pack: the `CanActivate#canActivate` body and the DI service callee resolve;
 *   - `C34-E3` / `C34-E4` a REAL `createCliBridgeServer` + fake CLI ($0 LLM, hermetic) on the Tier A mission: the
 *     bridge session rides the unified `cli_bridge` system prompt + the recipe output schema; the host canonicalizer
 *     maps injected `#gql:` endpoints and absolute repo paths; refused drafts (bad `proofPath`, sink outside the repo)
 *     go back ALONE with their exact host error codes for ONE repair session; `>= 5` valid `kovo.cam.recipe/v1`
 *     recipes are emitted with `0` silent drops (offered == emitted + counted refusals).
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import {
  createCliBridgeServer,
  listenCliBridge,
  type CliBridgeServer,
} from '../scripts/lib/cli-bridge-core.mjs'
import { extractRouteGuardIR } from '../src/server/discovery/route-ir/index.ts'
import type { RouteGuardIRRecord } from '../src/server/discovery/route-ir/types.ts'
import { buildAppKnowledgeIndex } from '../src/server/engine/app-knowledge-index.ts'
import {
  buildCodeAuditorBackendPorts,
  CODE_AUDITOR_BACKEND_FALLBACK,
  CODE_AUDITOR_BRIDGE_REPAIR_EXECUTED,
  CODE_AUDITOR_RECIPES_CANONICALIZED,
  type CodeAuditorBackendConfig,
} from '../src/server/engine/code-auditor-backend.ts'
import { attachCodeAuditorRuntime } from '../src/server/engine/code-auditor-cam.ts'
import { executeReadCallChain } from '../src/server/engine/code-auditor-callchain-pack.ts'
import { planCodeAuditorMissions } from '../src/server/engine/code-auditor-missions.ts'
import {
  canonicalizeRecipeDraft,
  type CamVerificationRecipeV1,
} from '../src/server/engine/code-auditor-recipe.ts'
import {
  codeAuditorToolNames,
  runCodeAuditorLoop,
} from '../src/server/engine/code-auditor-worker.ts'
import { SwarmBlackboard, type SwarmWorkUnit } from '../src/server/engine/swarm-blackboard.ts'
import {
  defaultSwarmContextBudget,
  type SwarmWorkerAction,
} from '../src/server/engine/swarm-worker.ts'

const ORIGIN = 'https://twenty.test'
const TOKEN = 'c'.repeat(64)
const WORK = mkdtempSync(join(tmpdir(), 'kovo-bridge-nest-gql-'))
after(() => rmSync(WORK, { recursive: true, force: true }))
// The bridge's default snapshots root is `${KOVO_DATA_DIR}/scratch`; the test bridge serves the same one.
process.env.KOVO_DATA_DIR = WORK
const SNAPSHOTS = join(WORK, 'scratch')
const REPO = join(SNAPSHOTS, 'twenty_snapshot')
const TOKEN_FILE = join(WORK, 'bridge.token')
const LOG = join(WORK, 'cli.log')
writeFileSync(TOKEN_FILE, TOKEN, { mode: 0o600 })

// ---- Twenty-shape NestJS GraphQL workspace.

const SERVER = 'packages/twenty-server/src/engine'
const GUARD_FILE = `${SERVER}/guards/workspace-auth.guard.ts`
const GUARD_SRC = [
  "import { CanActivate, ExecutionContext, Injectable } from '@nestjs/common'",
  "import { GqlExecutionContext } from '@nestjs/graphql'",
  '',
  '@Injectable()',
  'export class WorkspaceAuthGuard implements CanActivate {',
  '  canActivate(context: ExecutionContext): boolean {',
  '    const request = GqlExecutionContext.create(context).getContext().req',
  '    return request.workspace !== undefined',
  '  }',
  '}',
].join('\n')
const GUARD_RETURN_LINE = 8

interface Module {
  /** Kebab module name (`field-metadata`) -> `FieldMetadataResolver` / `FieldMetadataService`. */
  readonly name: string
  readonly mutation: string
  readonly query: string
}
const MODULES: readonly Module[] = [
  { name: 'field-metadata', mutation: 'updateOneField', query: 'field' },
  { name: 'object-metadata', mutation: 'deleteOneObject', query: 'object' },
  { name: 'api-key', mutation: 'revokeApiKey', query: 'apiKey' },
  { name: 'webhook', mutation: 'updateWebhook', query: 'webhook' },
  { name: 'workspace-member', mutation: 'updateWorkspaceMember', query: 'workspaceMember' },
  { name: 'role', mutation: 'upsertRole', query: 'role' },
]
const pascal = (kebab: string): string =>
  kebab.replace(/(^|-)([a-z])/g, (_m, _d, c: string) => c.toUpperCase())
const resolverFile = (m: Module) => `${SERVER}/metadata-modules/${m.name}/${m.name}.resolver.ts`
const serviceFile = (m: Module) => `${SERVER}/metadata-modules/${m.name}/${m.name}.service.ts`
/** The service sink line (`repository.update` of the unscoped write). */
const SERVICE_SINK_LINE = 6
/** The resolver's multi-line `@Mutation(` handler signature line. */
const RESOLVER_MUTATION_LINE = 17

function resolverSrc(m: Module): string {
  const R = pascal(m.name)
  const svc = `${m.name.replace(/-([a-z])/g, (_x, c: string) => c.toUpperCase())}Service`
  return [
    "import { UseGuards } from '@nestjs/common'",
    "import { Args, Mutation, Query } from '@nestjs/graphql'",
    "import { WorkspaceAuthGuard } from 'src/engine/guards/workspace-auth.guard'",
    "import { MetadataResolver } from 'src/engine/api/graphql/metadata-resolver.decorator'",
    `import { ${R}Service } from 'src/engine/metadata-modules/${m.name}/${m.name}.service'`,
    '',
    '@UseGuards(WorkspaceAuthGuard)',
    '@MetadataResolver()',
    `export class ${R}Resolver {`,
    '  constructor(',
    `    private readonly ${svc}: ${R}Service,`,
    '  ) {}',
    '',
    '  @Mutation(',
    `    () => ${R}DTO,`,
    '  )',
    `  async ${m.mutation}(`,
    "    @Args('input') input: UpdateInput,",
    '  ) {',
    `    return this.${svc}.updateOne(input.id, input.update)`,
    '  }',
    '',
    '  @Query(',
    `    () => ${R}DTO,`,
    '  )',
    `  async ${m.query}(`,
    "    @Args('id') id: string,",
    '  ) {',
    `    return this.${svc}.findOneById(id)`,
    '  }',
    '}',
  ].join('\n')
}

function serviceSrc(m: Module): string {
  return [
    "import { Injectable } from '@nestjs/common'",
    '',
    '@Injectable()',
    `export class ${pascal(m.name)}Service {`,
    '  async updateOne(id: string, update: Record<string, unknown>) {',
    '    return this.repository.update({ id }, update)',
    '  }',
    '',
    '  async findOneById(id: string) {',
    '    return this.repository.findOne({ where: { id } })',
    '  }',
    '}',
  ].join('\n')
}

const FILES: Record<string, string> = {
  [GUARD_FILE]: GUARD_SRC,
  [`${SERVER}/api/graphql/metadata-resolver.decorator.ts`]: [
    "import { Resolver } from '@nestjs/graphql'",
    'export function MetadataResolver(): ClassDecorator {',
    '  return Resolver()',
    '}',
  ].join('\n'),
  'packages/twenty-server/tsconfig.json': JSON.stringify({
    compilerOptions: { baseUrl: '.', paths: { 'src/*': ['src/*'] } },
  }),
  'packages/twenty-server/package.json': JSON.stringify({
    name: 'twenty-server',
    dependencies: { '@nestjs/common': '10', '@nestjs/graphql': '12' },
  }),
  ...Object.fromEntries(
    MODULES.flatMap(m => [
      [resolverFile(m), resolverSrc(m)],
      [serviceFile(m), serviceSrc(m)],
    ]),
  ),
}
for (const [rel, src] of Object.entries(FILES)) {
  mkdirSync(dirname(join(REPO, rel)), { recursive: true })
  writeFileSync(join(REPO, rel), `${src}\n`)
}

const routeIr = (): RouteGuardIRRecord[] => [...extractRouteGuardIR({ root: REPO }).records]
const staticSurfaceOf = (records: readonly RouteGuardIRRecord[]) => ({
  routeIr: [...records],
  sinkHypotheses: [],
  serverActions: { sourceOnly: [] },
})

// ---- CLI bridge recipe drafts (what a frontier CLI answers on the Tier A mission).

/**
 * One `kovo.cam.recipe/v1` draft per module, as a CLI drafts it: the wire target is the route IR's `#gql:` op key
 * (the host canonicalizer maps it onto the GraphQL mount); some anchors are absolute snapshot paths (stripped).
 */
function draft(m: Module, o: { abs?: boolean; proveMethod?: string; sinkFile?: string } = {}) {
  const at = (rel: string) => (o.abs ? join(REPO, rel) : rel)
  return {
    schema: 'kovo.cam.recipe/v1',
    wireTarget: { transport: 'graphql', method: 'POST', endpoint: `MUTATION #gql:${m.mutation}` },
    requestTemplate: {
      contentType: 'json',
      graphql: {
        document: `mutation M($input: UpdateInput!) { ${m.mutation}(input: $input) { id } }`,
        operationName: 'M',
        variables: { input: { id: '{id}', update: { label: 'peer edit' } } },
      },
    },
    prereqSteps: [],
    defect: {
      vulnClass: 'idor',
      oracle: 'tenancy_canary',
      proveMethod: o.proveMethod ?? 'ctx.prove.mutation',
      attackerRole: 'cross_tenant_member',
    },
    guardAnchor: {
      sinkFile: o.sinkFile ?? at(serviceFile(m)),
      sinkLine: SERVICE_SINK_LINE,
      handlerSymbol: `${pascal(m.name)}Service.updateOne`,
      traceChain: [
        `${at(resolverFile(m))}:${RESOLVER_MUTATION_LINE}`,
        `${at(serviceFile(m))}:${SERVICE_SINK_LINE}`,
      ],
      guardChain: [`${at(GUARD_FILE)}:${GUARD_RETURN_LINE}`],
      guardGapKind: 'missing_tenant_scope',
    },
    cleanTwinFalsifier: {
      dominatingPredicateKind: 'tenant_scope_filter',
      expectedCleanBehavior:
        'the update is scoped to the caller workspace (cross-workspace id is not found)',
    },
  }
}
const blueprint = (recipe: unknown) => ({ recipe })

/** First pass: 4 clean-after-canonicalization drafts + 2 the host must refuse (bad proofPath, sink outside repo). */
const FIRST_PASS = {
  blueprints: [
    blueprint(draft(MODULES[0]!, { abs: true })),
    blueprint(draft(MODULES[1]!)),
    blueprint(draft(MODULES[2]!, { abs: true })),
    blueprint(draft(MODULES[3]!)),
    blueprint(draft(MODULES[4]!, { proveMethod: 'ctx.prove.teleport' })),
    blueprint(draft(MODULES[5]!, { sinkFile: '/etc/role.service.ts' })),
  ],
  guardContracts: [
    {
      guardSymbol: 'WorkspaceAuthGuard',
      file: GUARD_FILE,
      line: GUARD_RETURN_LINE,
      summary: 'workspace presence only; never compares the target row workspace',
    },
  ],
}
/** The repair session fixes ONLY the two refused items. */
const REPAIR_PASS = {
  blueprints: [blueprint(draft(MODULES[4]!)), blueprint(draft(MODULES[5]!))],
  guardContracts: [],
}
const SKEPTIC_TEXT = JSON.stringify({ decision: 'admit', reason: 'no dominating workspace filter' })

function cliStub(): string {
  const file = join(WORK, 'fake-cli.cjs')
  writeFileSync(
    file,
    `#!/usr/bin/env node
const fs = require('node:fs')
let input = ''
process.stdin.on('data', d => { input += d })
process.stdin.on('end', () => {
  const argv = process.argv
  const schemaArg = argv.includes('--json-schema') ? argv[argv.indexOf('--json-schema') + 1] || '' : ''
  const sys = argv.includes('--append-system-prompt') ? argv[argv.indexOf('--append-system-prompt') + 1] || '' : ''
  const repair = input.includes('Host repair pass')
  const tierA = /Mission A\\//.test(input)
  let codes = []
  if (repair) {
    const line = input.split('\\n').find(l => l.startsWith('['))
    codes = line ? JSON.parse(line).map(i => i.error + '@' + i.field) : []
  }
  fs.appendFileSync(${JSON.stringify(LOG)}, JSON.stringify({
    kind: schemaArg ? 'mission' : 'skeptic',
    repair, tierA, codes,
    unifiedPrompt: sys.includes('Recipe rules (kovo.cam.recipe/v1)'),
    recipeSchema: schemaArg.includes('kovo.cam.recipe/v1'),
  }) + '\\n')
  const out = !schemaArg ? undefined
    : repair ? ${JSON.stringify(REPAIR_PASS)}
    : tierA ? ${JSON.stringify(FIRST_PASS)}
    : { blueprints: [], guardContracts: [] }
  process.stdout.write(JSON.stringify({ type: 'result', subtype: 'success', is_error: false,
    result: ${JSON.stringify(SKEPTIC_TEXT)}, structured_output: out,
    usage: { input_tokens: 7, output_tokens: 7 } }))
})
`,
  )
  chmodSync(file, 0o755)
  return file
}

const bridges: CliBridgeServer[] = []
after(async () => {
  for (const b of bridges) await b.close()
})
async function startBridge(): Promise<string> {
  const bin = cliStub()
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
  return listenCliBridge(bridge, { port: 0 })
}

interface BridgeRun {
  readonly events: Array<{ kind: string; detail: Readonly<Record<string, unknown>> }>
  readonly units: SwarmWorkUnit[]
  readonly log: Array<Record<string, unknown>>
}

/** The production CAM loop on the Twenty knowledge, every mission on the `cli_bridge` backend (skeptic in-process). */
async function runBridgeCam(): Promise<BridgeRun> {
  writeFileSync(LOG, '')
  const config: CodeAuditorBackendConfig = {
    kind: 'cli_bridge',
    provider: 'claude',
    bridgeAddr: await startBridge(),
    tokenFile: TOKEN_FILE,
  }
  const knowledge = buildAppKnowledgeIndex({
    routes: [],
    staticSurface: staticSurfaceOf(routeIr()),
  })
  const events: BridgeRun['events'] = []
  const units: SwarmWorkUnit[] = []
  const onEvent = (kind: string, detail: Readonly<Record<string, unknown>>): void =>
    void events.push({ kind, detail })
  const toolNames = codeAuditorToolNames({ code_graph: false })
  const blackboard = new SwarmBlackboard()
  blackboard.onBlueprintUnit(unit => units.push(unit))
  const ports = buildCodeAuditorBackendPorts({
    config,
    repoDir: REPO,
    toolNames,
    onEvent,
    // Only the Gate-B skeptic reaches an in-process driver (every mission is bridged).
    driverFor: () => async () => ({ actions: [], text: SKEPTIC_TEXT }),
  })
  attachCodeAuditorRuntime(knowledge, { repoDir: REPO, ...ports })
  await runCodeAuditorLoop({
    workerId: 'code_auditor-1',
    toolNames,
    driver: async () => {
      throw new Error('opts.driver is never used once the runtime attaches a driver')
    },
    executeSource: async (_w: string, action: SwarmWorkerAction) => {
      const path = String(action.path)
      const src = FILES[path]
      if (src === undefined) return JSON.stringify({ ok: false, error: 'NOT_FOUND' })
      const lines = src.split('\n')
      return JSON.stringify({
        ok: true,
        path,
        lines: lines.map((l, i) => `${i + 1}: ${l}`),
        totalLines: lines.length,
      })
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
  const log = readFileSync(LOG, 'utf8')
    .trim()
    .split('\n')
    .filter(Boolean)
    .map(l => JSON.parse(l) as Record<string, unknown>)
  return { events, units, log }
}

const kinds = (run: BridgeRun, kind: string) =>
  run.events.filter(e => e.kind === kind).map(e => e.detail)

let cached: Promise<BridgeRun> | undefined
const bridgeRun = (): Promise<BridgeRun> => (cached ??= runBridgeCam())

// ---- C34-E1 / C34-E2: static extraction + read_call_chain on the Twenty shape.

describe('C34-E1 Tier A planning on a Twenty-shape NestJS GraphQL workspace', () => {
  it('multi-line @Mutation / @Query under @MetadataResolver() carry the class @UseGuards origin', () => {
    const records = routeIr()
    const ops = records.map(r => r.opKey).sort()
    for (const m of MODULES) {
      assert.ok(ops.includes(`graphql:MUTATION #gql:${m.mutation}`), m.mutation)
      assert.ok(ops.includes(`graphql:QUERY #gql:${m.query}`), m.query)
    }
    for (const r of records) {
      assert.equal(r.framework, 'nestjs')
      assert.deepEqual(r.guardChain, ['WorkspaceAuthGuard'])
      assert.deepEqual(
        r.guardOrigins?.map(g => g.file),
        [GUARD_FILE],
      )
    }
  })

  it('plans byTier.A >= 1: the guard file becomes one Tier A trust mission over every guarded op', () => {
    const plan = planCodeAuditorMissions(
      buildAppKnowledgeIndex({ routes: [] }),
      staticSurfaceOf(routeIr()),
    )
    assert.ok(plan.byTier.A >= 1, JSON.stringify(plan.byTier))
    const tierA = plan.missions.filter(m => m.tier === 'A')
    assert.deepEqual(
      tierA.flatMap(m => m.files),
      [GUARD_FILE],
    )
    assert.match(tierA[0]!.targets[0]!.note ?? '', /WorkspaceAuthGuard guarding 12 operation/)
    assert.equal(plan.operations, MODULES.length * 2)
  })
})

describe('C34-E2 read_call_chain on the Twenty shape', () => {
  it('resolves the CanActivate#canActivate body and the constructor-injected service callee', () => {
    const records = routeIr()
    for (const m of MODULES) {
      const pack = JSON.parse(
        executeReadCallChain(
          { repoDir: REPO, routeGuards: records },
          { file: resolverFile(m), line: RESOLVER_MUTATION_LINE, depth: 2 },
        ),
      ) as {
        ok: boolean
        handler: { name: string; file: string }
        guards: Array<{ label: string; file: string; text: string }>
        callees: Array<{ name: string; file: string; hop: number }>
      }
      assert.equal(pack.ok, true, m.name)
      assert.equal(pack.handler.name, m.mutation)
      const guard = pack.guards.find(g => g.label === 'WorkspaceAuthGuard#canActivate')
      assert.equal(guard?.file, GUARD_FILE)
      assert.match(guard?.text ?? '', /canActivate\(context: ExecutionContext\)/)
      assert.match(guard?.text ?? '', /request\.workspace !== undefined/)
      const callee = pack.callees.find(c => c.name === `${pascal(m.name)}Service#updateOne`)
      assert.equal(callee?.file, serviceFile(m), JSON.stringify(pack.callees))
      assert.equal(callee?.hop, 1)
    }
  })
})

// ---- C34-E3 / C34-E4: the CLI bridge on the Tier A mission.

describe('C34-E3 / C34-E4 CLI bridge: unified prompt + schema + canonicalizer + 1-turn repair', () => {
  it('the host canonicalizer recovers injected #gql: endpoints and absolute snapshot paths', () => {
    const r = canonicalizeRecipeDraft(draft(MODULES[0]!, { abs: true }), { repoDir: REPO })
    assert.equal(r.ok, true)
    const recipe = (r as { recipe: CamVerificationRecipeV1 }).recipe
    assert.deepEqual(
      [recipe.wireTarget.transport, recipe.wireTarget.method, recipe.wireTarget.operation],
      ['graphql', 'POST', MODULES[0]!.mutation],
    )
    assert.ok(
      recipe.wireTarget.endpoint.startsWith('/') && !recipe.wireTarget.endpoint.includes('#'),
    )
    assert.equal(recipe.guardAnchor.sinkFile, serviceFile(MODULES[0]!))
    assert.ok(
      [...recipe.guardAnchor.traceChain, ...recipe.guardAnchor.guardChain].every(
        hop => !hop.startsWith('/') && !hop.includes(WORK),
      ),
    )
    assert.equal(recipe.defect.proveMethod, 'mutation')
    assert.deepEqual(
      canonicalizeRecipeDraft(draft(MODULES[4]!, { proveMethod: 'ctx.prove.teleport' }), {
        repoDir: REPO,
      }),
      { ok: false, code: 'INVALID_ENUM', field: 'defect.proveMethod' },
    )
  })

  it('one unified-prompt session + ONE repair session carrying only the refused items and their host codes', async () => {
    const run = await bridgeRun()
    const missions = run.log.filter(l => l.kind === 'mission')
    assert.ok(missions.length >= 1)
    assert.ok(
      missions.every(l => l.unifiedPrompt === true && l.recipeSchema === true),
      'every bridge session rides the unified cli_bridge prompt + the kovo.cam.recipe/v1 output schema',
    )
    const repairs = missions.filter(l => l.repair === true)
    assert.equal(repairs.length, 1, 'exactly one repair session')
    assert.deepEqual((repairs[0]!.codes as string[]).sort(), [
      'INVALID_ENUM@recipe.defect.proveMethod',
      'PATH_OUTSIDE_REPO@recipe.guardAnchor.sinkFile',
    ])
    assert.equal(run.log.filter(l => l.kind === 'skeptic').length, 0, 'zero CLI skeptic spawns')
    assert.deepEqual(
      kinds(run, CODE_AUDITOR_BRIDGE_REPAIR_EXECUTED).map(d => [
        d.requested,
        d.repaired,
        d.status,
        d.rejectedByReason,
      ]),
      [[2, 2, 'ok', {}]],
    )
    assert.equal(kinds(run, CODE_AUDITOR_BACKEND_FALLBACK).length, 0)
  })

  it('the Tier A funnel canonicalizes >= 5 recipes with 0 silent drops (offered == emitted + refused)', async () => {
    const run = await bridgeRun()
    const funnel = kinds(run, CODE_AUDITOR_RECIPES_CANONICALIZED).find(d =>
      String(d.missionId).startsWith('A/'),
    )
    assert.ok(funnel, JSON.stringify(kinds(run, CODE_AUDITOR_RECIPES_CANONICALIZED)))
    const refused = Object.values(funnel.rejectedByReason as Record<string, number>).reduce(
      (n, c) => n + c,
      0,
    )
    assert.equal(funnel.blueprintsOffered, FIRST_PASS.blueprints.length)
    assert.equal(
      Number(funnel.blueprintsEmitted) + refused,
      funnel.blueprintsOffered,
      '0 silent drops',
    )
    assert.deepEqual(funnel.rejectedByReason, {})
    assert.equal(funnel.canonicalized, MODULES.length)
    assert.ok(Number(funnel.canonicalized) >= 5)
  })

  it(
    'every emitted bridge recipe lands on the board as a bp/* unit carrying a valid kovo.cam.recipe/v1 recipe',
    {
      todo:
        'production gap: bridge preflight flattens the canonical recipe into legacy emit args (recipeEmitArgs) and ' +
        'serveEmitBlueprint refuses them (recipe_rejected_pre_gate INVALID_SHAPE@recipe): 0 bridge recipes reach ' +
        'the board (also red on main: tests/dual-role-code-auditor.test.ts)',
    },
    async () => {
      const run = await bridgeRun()
      assert.deepEqual(kinds(run, 'swarm.code_auditor.recipe_rejected_pre_gate'), [])
      const recipes = run.units.flatMap(u => (u.recipe ? [u.recipe] : []))
      assert.ok(recipes.length >= 5, `${recipes.length} recipe units`)
      assert.equal(
        recipes.length,
        MODULES.length,
        '0 silent drops between the bridge funnel and the board',
      )
      for (const r of recipes) {
        assert.equal(r.schema, 'kovo.cam.recipe/v1')
        assert.equal(r.wireTarget.transport, 'graphql')
        assert.ok(!r.wireTarget.endpoint.includes('#'))
        assert.ok(!r.guardAnchor.sinkFile.startsWith('/'))
        assert.ok(MODULES.some(m => r.guardAnchor.sinkFile === serviceFile(m)))
        const again = canonicalizeRecipeDraft(r, { repoDir: REPO })
        assert.equal(
          again.ok,
          true,
          'an emitted recipe re-canonicalizes (valid CamVerificationRecipeV1)',
        )
      }
    },
  )
})
