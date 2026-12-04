/**
 * NestJS + `@nestjs/graphql` monorepo white-box discovery.
 *
 * Live failure class: a large NestJS + GraphQL TypeScript monorepo reported `astRoutes: 0` and
 * `code_slices_attached: 0` in Phase 0 because
 *   (1) the workspace walk visited files lexicographically under a global file cap, so a big
 *       `packages/<web-client>` tree exhausted the budget before `packages/<server>` was listed, and
 *   (2) the Program Graph had no code-first GraphQL resolver extraction (and resolvers are commonly
 *       declared through workspace-defined wrapper class decorators, not a bare `@Resolver()`).
 * These tests pin the generic fix on a realistic multi-package fixture.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { extractProgramGraph } from '../src/server/discovery/graph/program-graph.ts'
import {
  attachCodeSlicesToPhase0Hypotheses,
  extractRepoProgramGraph,
  runPhase0Recon,
} from '../src/server/discovery/providers/phase0-recon.ts'
import { selectWorkspaceFiles, workspaceFileTier, type WorkspaceFileEntry } from '../src/server/discovery/workspace-file-budget.ts'
import { buildStaticWorkspaceSnapshot } from '../src/server/static-workspace-snapshot.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

const SERVER = 'packages/server/src/engine'
const ADMIN_RESOLVER = `${SERVER}/core-modules/admin-panel/admin-panel.resolver.ts`
const FIELD_RESOLVER = `${SERVER}/metadata-modules/field-metadata/field-metadata.resolver.ts`
const SCOPED_DECORATOR = `${SERVER}/api/graphql/decorators/scoped-resolver.decorator.ts`
const HEALTH_CONTROLLER = `${SERVER}/core-modules/health/health.controller.ts`
const FILE_CONTROLLER = `${SERVER}/core-modules/file/file.controller.ts`
const FRONT_FILES = 150
const SMALL_BUDGET = 60

const ADMIN_RESOLVER_SRC = [
  "import { UseGuards } from '@nestjs/common';",
  "import { Args, Mutation, Query, Resolver } from '@nestjs/graphql';",
  '',
  "import { AdminPanelGuard } from 'src/engine/guards/admin-panel-guard';",
  "import { UserAuthGuard } from 'src/engine/guards/user-auth.guard';",
  "import { AdminPanelService } from 'src/engine/core-modules/admin-panel/admin-panel.service';",
  '',
  '@Resolver()',
  '@UseGuards(UserAuthGuard, AdminPanelGuard)',
  'export class AdminPanelResolver {',
  '  constructor(private readonly adminPanelService: AdminPanelService) {}',
  '',
  '  @Query(() => SystemHealth)',
  '  async getSystemHealthStatus(): Promise<SystemHealth> {',
  '    return this.adminPanelService.getSystemHealthStatus();',
  '  }',
  '',
  "  @Mutation(() => Boolean, { name: 'impersonateUser' })",
  '  async impersonate(',
  "    @Args('userId') userId: string,",
  "    @Args('workspaceId') workspaceId: string,",
  '  ): Promise<boolean> {',
  '    return this.adminPanelService.impersonate(userId, workspaceId);',
  '  }',
  '}',
  '',
].join('\n')

// Workspace-defined wrapper class decorator + aliased `Query` import + multi-line method guard chain.
const FIELD_RESOLVER_SRC = [
  "import { UseGuards } from '@nestjs/common';",
  "import { Args, Mutation, Parent, Query as GqlQuery, ResolveField } from '@nestjs/graphql';",
  '',
  "import { ScopedResolver } from 'src/engine/api/graphql/decorators/scoped-resolver.decorator';",
  "import { SettingsPermissionGuard } from 'src/engine/guards/settings-permission.guard';",
  "import { WorkspaceAuthGuard } from 'src/engine/guards/workspace-auth.guard';",
  '',
  '@ScopedResolver(() => FieldMetadataDTO)',
  'export class FieldMetadataResolver {',
  '  constructor(private readonly fieldMetadataService: FieldMetadataService) {}',
  '',
  '  @UseGuards(',
  '    WorkspaceAuthGuard,',
  '    SettingsPermissionGuard(PermissionFlagType.DATA_MODEL),',
  '  )',
  '  @Mutation(() => FieldMetadataDTO)',
  '  async createOneField(',
  "    @Args('input') input: CreateOneFieldMetadataInput,",
  '    @AuthWorkspace() { id: workspaceId }: WorkspaceEntity,',
  '  ): Promise<FieldMetadataDTO> {',
  '    return this.fieldMetadataService.createOneField({ input, workspaceId });',
  '  }',
  '',
  '  @UseGuards(WorkspaceAuthGuard)',
  '  @GqlQuery(() => [FieldMetadataDTO])',
  '  async fields(@Args() args: FindManyFieldsArgs): Promise<FieldMetadataDTO[]> {',
  '    return this.fieldMetadataService.findMany(args);',
  '  }',
  '',
  '  @ResolveField(() => String)',
  '  label(@Parent() field: FieldMetadataDTO): string {',
  '    return field.label;',
  '  }',
  '}',
  '',
].join('\n')

const SCOPED_DECORATOR_SRC = [
  "import { applyDecorators, SetMetadata } from '@nestjs/common';",
  "import { Resolver } from '@nestjs/graphql';",
  '',
  'export const ScopedResolver = (typeFunc?: () => unknown) =>',
  "  applyDecorators(typeFunc ? Resolver(typeFunc) : Resolver(), SetMetadata('resolver-scope', 'schema'));",
  '',
].join('\n')

const HEALTH_CONTROLLER_SRC = [
  "import { Controller, Get, Param } from '@nestjs/common';",
  '',
  "@Controller('healthz')",
  'export class HealthController {',
  '  @Get()',
  '  check() {',
  "    return { status: 'ok' };",
  '  }',
  '',
  "  @Get('/:indicatorId')",
  "  checkIndicator(@Param('indicatorId') indicatorId: string) {",
  '    return this.healthService.check(indicatorId);',
  '  }',
  '}',
  '',
].join('\n')

// `Query` here is the REST query-string param decorator from `@nestjs/common` — never a GraphQL operation.
const FILE_CONTROLLER_SRC = [
  "import { Controller, Get, Param, Post, Query, UseGuards } from '@nestjs/common';",
  '',
  "import { FilePathGuard } from 'src/engine/core-modules/file/guards/file-path-guard';",
  '',
  "@Controller('files')",
  '@UseGuards(FilePathGuard)',
  'export class FileController {',
  "  @Get(':folder/:filename')",
  "  async getFile(@Param('folder') folder: string, @Param('filename') filename: string, @Query('token') token: string) {",
  '    return this.fileService.getFileStream(folder, filename, token);',
  '  }',
  '',
  "  @Post('upload')",
  "  async upload(@Query('token') token: string) {",
  '    return this.fileService.upload(token);',
  '  }',
  '}',
  '',
].join('\n')

function serverFiles(): Record<string, string> {
  return {
    [ADMIN_RESOLVER]: ADMIN_RESOLVER_SRC,
    [FIELD_RESOLVER]: FIELD_RESOLVER_SRC,
    [SCOPED_DECORATOR]: SCOPED_DECORATOR_SRC,
    [HEALTH_CONTROLLER]: HEALTH_CONTROLLER_SRC,
    [FILE_CONTROLLER]: FILE_CONTROLLER_SRC,
    [`${SERVER}/core-modules/admin-panel/admin-panel.service.ts`]: [
      'export class AdminPanelService {',
      '  async impersonate(userId: string, workspaceId: string) {',
      "    return this.userRepository.query('select 1', [userId, workspaceId]);",
      '  }',
      '}',
      '',
    ].join('\n'),
  }
}

/** Multi-package monorepo whose web client sorts before (and is larger than) the server package. */
function monorepoFixture(): Record<string, string> {
  const files: Record<string, string> = {
    'package.json': JSON.stringify({ name: 'acme-monorepo', private: true, workspaces: ['packages/*'] }),
    'packages/front/package.json': JSON.stringify({ name: 'acme-front', dependencies: { react: '18.0.0' } }),
    'packages/server/package.json': JSON.stringify({
      name: 'acme-server',
      dependencies: { '@nestjs/common': '10.0.0', '@nestjs/graphql': '12.0.0', '@nestjs/core': '10.0.0' },
    }),
    ...serverFiles(),
  }
  for (let i = 0; i < FRONT_FILES; i += 1) {
    const id = String(i).padStart(3, '0')
    files[`packages/front/src/modules/feature-${id}/components/Widget${id}.tsx`] = `export const Widget${id} = () => null\n`
  }
  return files
}

function makeTempDir(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function writeTree(root: string, files: Record<string, string>): void {
  for (const [rel, content] of Object.entries(files)) {
    const full = join(root, rel)
    mkdirSync(join(full, '..'), { recursive: true })
    writeFileSync(full, content, 'utf8')
  }
}

/** 1-based line of the first fixture line containing `needle`. */
function lineOf(source: string, needle: string): number {
  const idx = source.split('\n').findIndex(line => line.includes(needle))
  assert.ok(idx >= 0, `fixture is missing ${needle}`)
  return idx + 1
}

function graphOf(files: Record<string, string>) {
  return extractProgramGraph({ files: Object.entries(files).map(([path, content]) => ({ path, content })), repo: 'acme-monorepo' })
}

function makeGrant(origins: readonly string[]): Grant {
  const allowed = new Set(origins.map(o => new URL(o).origin))
  return {
    runId: 'nestjs-graphql-ast-discovery',
    scopeRevision: 1,
    tier: 0,
    allowLocalLab: true,
    canRead(origin: string) {
      try { return allowed.has(new URL(origin).origin) } catch { return false }
    },
    canWrite() { return false },
    canUseAuth() { return false },
    audit() { /* noop */ },
  } as unknown as Grant
}

describe('NestJS + GraphQL monorepo AST discovery', () => {
  test('prioritized workspace snapshot reaches packages/server even when a larger sibling sorts first', t => {
    const reposDir = makeTempDir(t, 'kovo-nest-gql-snap-')
    writeTree(reposDir, monorepoFixture())
    const snap = buildStaticWorkspaceSnapshot(reposDir, { maxFiles: SMALL_BUDGET })

    assert.equal(snap.walkStats.filesScanned, SMALL_BUDGET)
    assert.ok((snap.walkStats.filesObserved ?? 0) > SMALL_BUDGET, 'the fixture must actually exceed the file budget')
    assert.equal(snap.walkStats.maxFiles, SMALL_BUDGET)
    for (const rel of [ADMIN_RESOLVER, FIELD_RESOLVER, HEALTH_CONTROLLER, FILE_CONTROLLER, 'packages/server/package.json']) {
      assert.ok(snap.sourceByPath.has(rel), `${rel} must survive the file budget`)
    }
    // Fair share, not a server-only allowlist: the web client still gets part of the budget.
    assert.ok([...snap.sourceByPath.keys()].some(rel => rel.startsWith('packages/front/src/')))
    const gqlRoutes = snap.programGraph.routes.filter(route => route.path.includes('#gql:'))
    assert.ok(gqlRoutes.length >= 4, `expected GraphQL operations in the snapshot graph, got ${gqlRoutes.length}`)
  })

  test('@Resolver and wrapper-decorated resolvers emit canonical operation routes with exact file, line, handler, guards and args', () => {
    const graph = graphOf(serverFiles())
    const route = (path: string) => graph.routes.find(r => r.method === 'POST' && r.path === path)

    const health = route('/graphql#gql:query:getSystemHealthStatus')
    assert.ok(health, `missing getSystemHealthStatus in ${graph.routes.map(r => r.path).join(', ')}`)
    assert.equal(health.framework, 'nestjs')
    assert.equal(health.extraction, 'ast')
    assert.equal(health.file, ADMIN_RESOLVER)
    assert.equal(health.line, lineOf(ADMIN_RESOLVER_SRC, '@Query(() => SystemHealth)'))
    assert.equal(health.handler, 'getSystemHealthStatus')
    assert.deepEqual(health.guards, ['UseGuards(UserAuthGuard)', 'UseGuards(AdminPanelGuard)'])
    assert.deepEqual(health.input.params, [], 'the `#gql:query:` suffix must never be parsed as `:query` path params')

    const impersonate = route('/graphql#gql:mutation:impersonateUser')
    assert.ok(impersonate, 'explicit `name:` option names the root field')
    assert.equal(impersonate.handler, 'impersonate')
    assert.equal(impersonate.line, lineOf(ADMIN_RESOLVER_SRC, "{ name: 'impersonateUser' }"))
    assert.deepEqual(impersonate.input.body, ['userId', 'workspaceId'])
    assert.ok(impersonate.guards.includes('UseGuards(AdminPanelGuard)'))

    const create = route('/graphql#gql:mutation:createOneField')
    assert.ok(create, 'workspace wrapper class decorators (not a bare @Resolver) must still be discovered')
    assert.equal(create.file, FIELD_RESOLVER)
    assert.equal(create.line, lineOf(FIELD_RESOLVER_SRC, '@Mutation(() => FieldMetadataDTO)'))
    assert.deepEqual(create.guards, ['UseGuards(WorkspaceAuthGuard)', 'UseGuards(SettingsPermissionGuard(PermissionFlagType.DATA_MODEL))'])
    assert.deepEqual(create.input.body, ['input'])
    assert.ok(create.input.schemas.includes('CreateOneFieldMetadataInput'))

    const fields = route('/graphql#gql:query:fields')
    assert.ok(fields, 'aliased `Query as GqlQuery` import is a root query decorator')
    assert.deepEqual(fields.guards, ['UseGuards(WorkspaceAuthGuard)'])
    assert.ok(fields.input.schemas.includes('FindManyFieldsArgs'))

    assert.ok(!graph.routes.some(r => r.handler === 'label'), '@ResolveField members are not root operations')
    assert.ok(!graph.routes.some(r => r.file === FILE_CONTROLLER && r.path.includes('#gql:')), '@nestjs/common @Query param decorators are not GraphQL operations')
    assert.ok(!graph.routes.some(r => r.file === SCOPED_DECORATOR), 'the wrapper decorator definition itself declares no operation')
  })

  test('NestJS @Controller routes keep working inside nested monorepo packages', () => {
    const graph = graphOf(serverFiles())
    const rest = (method: string, path: string) => graph.routes.find(r => r.method === method && r.path === path)
    const check = rest('GET', '/healthz')
    assert.ok(check)
    assert.equal(check.file, HEALTH_CONTROLLER)
    assert.equal(check.line, lineOf(HEALTH_CONTROLLER_SRC, '@Get()'))
    const indicator = rest('GET', '/healthz/:indicatorId')
    assert.ok(indicator)
    assert.ok(indicator.input.params.includes('indicatorId'))
    const upload = rest('POST', '/files/upload')
    assert.ok(upload)
    assert.equal(upload.line, lineOf(FILE_CONTROLLER_SRC, "@Post('upload')"))
    assert.ok(upload.guards.some(g => g.includes('FilePathGuard')))
    assert.ok(rest('GET', '/files/:folder/:filename'))
  })

  test('mounted-repo fallback walk (no snapshot) is prioritized too and attaches code slices', t => {
    const reposDir = makeTempDir(t, 'kovo-nest-gql-walk-')
    writeTree(reposDir, monorepoFixture())
    const extraction = extractRepoProgramGraph({ reposDir, origins: ['http://127.0.0.1:3000'], maxFiles: SMALL_BUDGET })
    assert.ok(extraction)
    const truncation = extraction.truncations.find(tr => tr.category === 'repo_graph_files')
    assert.ok(truncation, 'the file budget truncation stays observable')
    assert.equal(truncation.cap, SMALL_BUDGET)
    const gql = extraction.routes.filter(route => route.pathTemplate.startsWith('/graphql#gql:'))
    assert.ok(gql.length >= 4, `expected operation-keyed static routes, got ${extraction.routes.map(r => r.pathTemplate).join(', ')}`)
    const admin = gql.find(route => route.pathTemplate === '/graphql#gql:query:getSystemHealthStatus')
    assert.ok(admin)
    assert.equal(admin.authClass, 'admin')
    assert.equal(`${admin.codeLocation.repo}/${admin.codeLocation.file}`, ADMIN_RESOLVER, 'repo-relative file: `${repo}/${file}` never doubles the mount prefix')
    assert.equal(admin.codeLocation.startLine, lineOf(ADMIN_RESOLVER_SRC, '@Query(() => SystemHealth)'))
    assert.ok(extraction.routes.length >= 4)

    const sliced = attachCodeSlicesToPhase0Hypotheses({ graph: extraction.graph, hypotheses: extraction.hypotheses })
    assert.ok(sliced.summary.attached > 0, `expected code slices, got ${JSON.stringify(sliced.summary)}`)
  })

  test('Phase 0 reports astRoutes >= 4 and code_slices_attached > 0, one shared /graphql transport row plus one canonical row per operation', async t => {
    const reposDir = makeTempDir(t, 'kovo-nest-gql-phase0-')
    writeTree(reposDir, monorepoFixture())
    const staticSnapshot = buildStaticWorkspaceSnapshot(reposDir, { maxFiles: SMALL_BUDGET })
    const origins = ['http://127.0.0.1:3000']
    const { storage } = makeStore(t, 'kovo-nest-gql-phase0-db-')
    const setup = await setupApprovedRun(storage, { seeds: origins, tier: 0 })
    const res = await runPhase0Recon({
      storage,
      runId: setup.runId,
      scopeRevision: setup.run.scopeRevision,
      tier: 0,
      origins,
      reposDir,
      staticSnapshot,
      broker: new RequestBroker({ rejectUnauthorized: false }),
      grant: makeGrant(origins),
      signal: AbortSignal.timeout(20_000),
    })

    const events = storage.eventsAfter(setup.runId, 0, 5000)
    const graphEvent = events.find(e => e.kind === 'phase0.program_graph')
    assert.ok(graphEvent, 'phase0.program_graph must be emitted')
    const graphDetail = graphEvent.detail as Record<string, unknown>
    assert.ok(Number(graphDetail.astRoutes) >= 4, `astRoutes=${String(graphDetail.astRoutes)}`)
    assert.ok(Number(graphDetail.mergedRoutes) >= 4)

    const sliceEvent = events.find(e => e.kind === 'phase0.code_slices')
    assert.ok(sliceEvent)
    const sliceDetail = sliceEvent.detail as Record<string, unknown>
    assert.ok(Number(sliceDetail.code_slices_attached) > 0, `code_slices_attached=${String(sliceDetail.code_slices_attached)}`)
    assert.equal(sliceDetail.codeSlice, 'attached')
    assert.ok((res.codeSlices?.attached ?? 0) > 0)
    assert.ok(
      (res.codeToRuntimeHypotheses ?? []).some(h => Boolean(h.codeSlice) && (h.file === ADMIN_RESOLVER || h.file === FIELD_RESOLVER)),
      'a GraphQL resolver operation carries a bounded code slice',
    )

    const endpoints = storage.listEndpoints(setup.runId, { limit: 500 })
    // C5-P1: each resolver operation keeps its own canonical operation row (never crushed into the transport row) and
    // never gains top-level params; the shared transport row below stays the wire target for black-box probes.
    const opRows = endpoints.filter(ep => ep.pathTemplate.includes('#'))
    assert.ok(opRows.length >= 2 && opRows.every(ep => /^\/graphql#gql:(?:query|mutation):\w+$/.test(ep.pathTemplate)), 'one canonical row per operation')
    const paramEndpointIds = new Set(storage.listEndpointParams(setup.runId).map(p => p.endpointId))
    assert.ok(opRows.every(ep => !paramEndpointIds.has(ep.id)), 'operation args never become top-level endpoint params')
    const transport = endpoints.filter(ep => ep.method === 'POST' && ep.pathTemplate === '/graphql')
    assert.equal(transport.length, 1, 'all resolver operations share one /graphql transport row')
    assert.equal(transport[0]!.authRequirement ?? null, null, 'one admin-guarded operation never relabels the shared endpoint')
    assert.ok(endpoints.some(ep => ep.method === 'GET' && ep.pathTemplate === '/healthz'))
  })

  test('non-resolver files and hostile input never fabricate GraphQL operations', () => {
    const unclosed = [
      "import { Query } from '@nestjs/graphql';",
      'export class Broken {',
      `  @Query(() => String, { name: '${'x'.repeat(5000)}'`,
      '  async never() { return 1 }',
      '}',
    ].join('\n')
    const commented = [
      "import { Query } from '@nestjs/graphql';",
      'export class Notes {',
      '  // @Query(() => String)',
      '  /* @Query(() => String) */',
      "  doc = `@Query(() => String) ${'$'}{x}`",
      '}',
    ].join('\n')
    const started = Date.now()
    const graph = graphOf({ 'packages/server/src/broken.resolver.ts': unclosed, 'packages/server/src/notes.resolver.ts': commented })
    assert.ok(Date.now() - started < 2000)
    assert.ok(!graph.routes.some(r => r.path.includes('#gql:')), JSON.stringify(graph.routes.map(r => r.path)))
  })
})

describe('workspace file budget prioritization', () => {
  const entry = (rel: string, lane: string): WorkspaceFileEntry => ({ rel, full: `/w/${rel}`, name: rel.slice(rel.lastIndexOf('/') + 1), size: 1, lane })

  test('tiers rank route surface first and tests/stories/docs last, never by brand', () => {
    assert.equal(workspaceFileTier('packages/server/src/users/users.resolver.ts'), 0)
    assert.equal(workspaceFileTier('apps/api/src/orders/orders.controller.ts'), 0)
    assert.equal(workspaceFileTier('src/main/java/com/acme/UserController.java'), 0)
    assert.equal(workspaceFileTier('blog/urls.py'), 0)
    assert.equal(workspaceFileTier('packages/server/package.json'), 0)
    assert.equal(workspaceFileTier('requirements.txt'), 0)
    assert.equal(workspaceFileTier('packages/server/src/users/users.service.ts'), 1)
    assert.equal(workspaceFileTier('packages/server/src/users/users.resolver.spec.ts'), 2)
    assert.equal(workspaceFileTier('packages/front/src/Button.stories.tsx'), 2)
    assert.equal(workspaceFileTier('packages/front/src/__tests__/routes.ts'), 2)
    assert.equal(workspaceFileTier('packages/docs/README.md'), 2)
  })

  test('fair-share selection is deterministic and lets every package into the budget', () => {
    const entries: WorkspaceFileEntry[] = []
    for (let i = 0; i < 40; i += 1) entries.push(entry(`packages/a-front/src/c${String(i).padStart(2, '0')}.tsx`, 'packages/a-front'))
    for (let i = 0; i < 40; i += 1) entries.push(entry(`packages/b-server/src/s${String(i).padStart(2, '0')}.service.ts`, 'packages/b-server'))
    entries.push(entry('packages/b-server/src/users.resolver.ts', 'packages/b-server'))
    entries.push(entry('packages/a-front/src/c.test.tsx', 'packages/a-front'))
    const first = selectWorkspaceFiles(entries, 21)
    const second = selectWorkspaceFiles(entries, 21)
    assert.deepEqual(first.selected.map(e => e.rel), second.selected.map(e => e.rel))
    assert.equal(first.selected[0]!.rel, 'packages/b-server/src/users.resolver.ts')
    assert.equal(first.selected.filter(e => e.lane === 'packages/a-front').length, 10)
    assert.equal(first.selected.filter(e => e.lane === 'packages/b-server').length, 11)
    assert.ok(!first.selected.some(e => e.rel.endsWith('.test.tsx')))
    assert.equal(first.observed, entries.length)
    assert.equal(first.deferred, entries.length - 21)
  })
})
