/**
 * Domain suite: code-first program graph, Phase-0 graph wiring, and det-lane lead promotion.
 *
 * Test-Suite v2 Phase 2 consolidation: folds these legacy ticket-named suites (one `describe`
 * block per former file; helpers and hooks stay scoped to their block):
 *   - tests/v6-graph.test.ts
 *   - tests/v6-graphwire.test.ts
 *   - tests/v6-detlane-leads.test.ts
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { type BrokerExchangeResult, type Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { parseDependencyManifests, parsePomDependencies } from '../src/server/cve-broker.ts'
import {
  analyzeSinkBackwardPaths,
  type CallGraphEdge,
  callGraphFromProgramGraph,
  type CallGraphIndex,
  type CallGraphNode,
  projectSecuritySpecSchema,
  resolveSuspectEntrypoint,
} from '../src/server/discovery/audit/semantic-audit.ts'
import {
  bogusIdControlOutcome,
  deriveLeadEvidence,
  type DeterministicEngineInput,
  type EngineEndpoint,
  type EngineHypothesis,
  type EngineLead,
  type EngineLeadCandidate,
  type EnginePersona,
  leadCandidateKey,
  leadCandidateScore,
  missingEvidenceCode,
  type RejectedSpecEvidence,
  runDeterministicEngine,
  selectEngineLeads,
} from '../src/server/discovery/detectors/deterministic-engine.ts'
import {
  type CodeToRuntimeHypothesis,
  deriveCodeToRuntimeHypotheses,
  extractProgramGraph,
  mapServicesToOrigins,
  mineSecurityRelevantCommitDiffs,
  resolveRouteForLocation,
  resolveRouteSinkPaths,
} from '../src/server/discovery/graph/program-graph.ts'
import {
  astRouteClusterSignature,
  extractRepoProgramGraph,
  extractStaticFrameworkRoutes,
  mergeStaticRouteExtractions,
  rankAndClusterAstRoutes,
  runPhase0Recon,
  type StaticExtractedRoute,
} from '../src/server/discovery/providers/phase0-recon.ts'
import { detLeadEvidenceFactFields, leadEvidenceRiskBonus } from '../src/server/graph-leads.ts'
import { cloneGithubRepos, readRepoCommitDiffs } from '../src/server/remediation/github-connector.ts'
import { detLeadsFromParentFacts } from '../src/server/runtime/agent/agent-session.ts'
import type { WorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import type { DifferentialResult } from '../src/server/surface-engine.ts'
import { makeLabGrant, makeStore, setupApprovedRun, startHttpFixture, withEnv } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

describe('program graph extraction (formerly v6-graph)', () => {
  /**
   * v6 Phase 4: code-first Program Graph.
   *
   * Covers mount-aware route extraction across frameworks, middleware/guard
   * chains, multi-hop reverse call graphs with sink kinds, code-to-runtime
   * hypotheses, monorepo service->origin mapping, preserved git history with
   * bounded commit-diff mining and Maven pom
   * multi-dependency parsing. Fixtures are synthetic; no benchmark identifiers.
   */
  function makeTempDir(t: TestContext, prefix: string): string {
    const dir = mkdtempSync(join(tmpdir(), prefix))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    return dir
  }

  function writeTree(root: string, files: Record<string, string>): void {
    for (const [path, content] of Object.entries(files)) {
      const full = join(root, path)
      mkdirSync(join(full, '..'), { recursive: true })
      writeFileSync(full, content)
    }
  }

  function git(cwd: string, args: readonly string[]): string {
    return execFileSync('git', ['-C', cwd, ...args], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] })
  }

  describe('program graph: framework-aware routes and mounts', () => {
    test('resolves nested Express mounts, methods and middleware chains', () => {
      const files = [
        {
          path: 'src/app.ts',
          content: [
            "const app = express()",
            "const api = express.Router()",
            "const v1 = express.Router()",
            "const users = express.Router()",
            "app.use('/api', api)",
            "api.use('/v1', requireAuth, v1)",
            "v1.use('/users', users)",
            "users.get('/:id', requireAdmin, getUser)",
            "users.route('/:id').patch(tenantScope, updateUser).delete(requireAdmin, deleteUser)",
            "users.post('/:id/restore', restoreUser)",
          ].join('\n'),
        },
        {
          path: 'src/admin.ts',
          content: [
            "const router = express.Router()",
            "router.get('/admin/users', requireAuth, listAllUsers)",
            "router.delete('/admin/users/:id', requireAuth, removeUser)",
            "module.exports = router",
          ].join('\n'),
        },
        {
          path: 'src/mount.ts',
          content: [
            "import adminRouter from './admin'",
            "const root = express()",
            "root.use('/internal', requireAuth, adminRouter)",
          ].join('\n'),
        },
      ]
      const graph = extractProgramGraph({ files })
      assert.deepEqual([...new Set(graph.frameworks)], ['express'])
      const getRoute = graph.routes.find(route => route.handler === 'getUser')
      assert.ok(getRoute, 'nested GET route must be extracted')
      assert.equal(getRoute.path, '/api/v1/users/:id')
      assert.equal(getRoute.method, 'GET')
      assert.deepEqual(getRoute.mountedFrom, ['/api', '/v1', '/users'])
      assert.deepEqual(getRoute.middleware, ['requireAuth', 'requireAdmin'])
      assert.ok(getRoute.guards.includes('requireAuth'))
      assert.ok(getRoute.guards.includes('requireAdmin'))

      const patchRoute = graph.routes.find(route => route.handler === 'updateUser')
      assert.equal(patchRoute?.method, 'PATCH')
      assert.equal(patchRoute?.path, '/api/v1/users/:id')
      assert.ok(patchRoute?.middleware.includes('tenantScope'))

      const crossFile = graph.routes.find(route => route.handler === 'removeUser')
      assert.equal(crossFile?.path, '/internal/admin/users/:id', 'cross-file router import must resolve the mounted prefix')
      assert.deepEqual(crossFile?.mountedFrom, ['/internal'])
    })

    test('extracts Next, Nest, FastAPI, Spring, Gin, Chi and Rails route samples', () => {
      const files = [
        {
          path: 'apps/web/src/app/api/users/[id]/route.ts',
          content: [
            'export async function GET(req: Request) { return listUser(req) }',
            'export async function DELETE(req: Request) { return deleteUser(req) }',
          ].join('\n'),
        },
        {
          path: 'src/cats.controller.ts',
          content: [
            "@Controller('cats')",
            '@UseGuards(AuthGuard)',
            'export class CatsController {',
            "  @Get(':id')",
            "  @Roles('admin')",
            "  async findOne(@Param('id') id: string) { return this.svc.find(id) }",
            '  @Post()',
            '  async create(@Body() dto: CreateCatDto) { return this.svc.create(dto) }',
            '}',
          ].join('\n'),
        },
        {
          path: 'services/api/main.py',
          content: [
            'from fastapi import APIRouter, Depends, FastAPI',
            'app = FastAPI()',
            "router = APIRouter(prefix='/items', dependencies=[Depends(get_user)])",
            "@router.get('/{item_id}')",
            'async def read_item(item_id: int, q: str = None):',
            '    return item_id',
            "app.include_router(router, prefix='/api/v1')",
          ].join('\n'),
        },
        {
          path: 'UsersController.java',
          content: [
            '@RestController',
            '@RequestMapping("/api/users")',
            'public class UsersController {',
            '  @GetMapping("/{id}")',
            '@PreAuthorize("hasRole(\'ADMIN\')")',
            '  public User get(@PathVariable Long id) { return repo.findById(id); }',
            '}',
          ].join('\n'),
        },
        {
          path: 'cmd/api/main.go',
          content: [
            'package main',
            'func main() {',
            '  r := gin.Default()',
            '  v1 := r.Group("/v1")',
            '  v1.GET("/users/:id", authMiddleware(), getUser)',
            '}',
          ].join('\n'),
        },
        {
          path: 'cmd/chi/main.go',
          content: [
            'package main',
            'func main() {',
            '  r := chi.NewRouter()',
            '  r.Route("/v1", func(r chi.Router) {',
            '    r.With(authMiddleware).Get("/users/{id}", getUser)',
            '  })',
            '}',
          ].join('\n'),
        },
        {
          path: 'config/routes.rb',
          content: [
            'Rails.application.routes.draw do',
            '  namespace :api do',
            '    resources :users, only: [:index, :show]',
            "    get 'health', to: 'health#show'",
            '  end',
            'end',
          ].join('\n'),
        },
      ]
      const graph = extractProgramGraph({ files })
      const find = (framework: string, method: string, path: string) =>
        graph.routes.find(route => route.framework === framework && route.method === method && route.path === path)

      assert.ok(find('nextjs', 'GET', '/api/users/:id'), 'Next app-router GET')
      assert.ok(find('nextjs', 'DELETE', '/api/users/:id'), 'Next app-router DELETE')

      const nest = find('nestjs', 'GET', '/cats/:id')
      assert.ok(nest, 'Nest @Controller + @Get')
      assert.deepEqual(nest?.guards, ['UseGuards(AuthGuard)', "Roles('admin')"])
      assert.ok(graph.routes.find(route => route.framework === 'nestjs' && route.method === 'POST' && route.path === '/cats'))

      const fastapi = find('fastapi', 'GET', '/api/v1/items/:item_id')
      assert.ok(fastapi, 'FastAPI APIRouter prefix + include_router')
      assert.ok(fastapi?.guards.some(guard => guard.includes('get_user')), 'FastAPI dependencies are guards')

      const spring = find('spring', 'GET', '/api/users/:id')
      assert.ok(spring, 'Spring class + method mapping')
      assert.ok(spring?.guards.some(guard => guard.includes('PreAuthorize')))

      const gin = find('gin', 'GET', '/v1/users/:id')
      assert.ok(gin, 'Gin group prefix')
      assert.ok(gin?.guards.some(guard => guard.startsWith('authMiddleware')))

      const chi = find('chi', 'GET', '/v1/users/:id')
      assert.ok(chi, 'Chi Route block + With middleware')
      assert.ok(chi?.guards.includes('authMiddleware'))

      assert.ok(find('rails', 'GET', '/api/users'), 'Rails namespace + resources index')
      assert.ok(find('rails', 'GET', '/api/users/:id'), 'Rails resources show')
      assert.ok(find('rails', 'GET', '/api/health'), 'Rails namespace + explicit get')
    })
  })

  describe('program graph: reverse call graph and hypotheses', () => {
    const chainFiles = [
      {
        path: 'src/routes/orders.ts',
        content: [
          'const router = express.Router()',
          "router.patch('/orders/:id', requireAuth, handleOrderPatch)",
          'export default router',
        ].join('\n'),
      },
      {
        path: 'src/controllers/order.ts',
        content: [
          'export async function handleOrderPatch(req, res) {',
          '  const result = await loadOrderProfile(req.params.id)',
          '  return res.json(result)',
          '}',
        ].join('\n'),
      },
      {
        path: 'src/services/order.ts',
        content: [
          'export async function loadOrderProfile(orderId) {',
          '  return findOrderRow(orderId)',
          '}',
        ].join('\n'),
      },
      {
        path: 'src/repos/order.ts',
        content: [
          'export async function findOrderRow(orderId) {',
          "  return db.query('select * from orders where id = ' + orderId)",
          '}',
        ].join('\n'),
      },
    ]

    test('records a 4-hop route -> controller -> service -> repository sink chain with file:line', () => {
      const graph = extractProgramGraph({ files: chainFiles })
      const paths = resolveRouteSinkPaths(graph, { maxDepth: 7 })
      assert.equal(paths.length, 1, 'one route-to-sink path expected')
      const path = paths[0]
      assert.equal(path.route.path, '/orders/:id')
      assert.equal(path.sinkKind, 'db_query')
      assert.equal(path.hops, 4)
      assert.deepEqual(path.chain.map(hop => hop.symbol), [
        'handleOrderPatch',
        'handleOrderPatch',
        'loadOrderProfile',
        'findOrderRow',
        'findOrderRow:db_query',
      ])
      assert.equal(path.sinkFile, 'src/repos/order.ts')
      assert.equal(path.sinkLine, 2)
      assert.ok(path.chain.every(hop => hop.file.length > 0 && hop.line > 0), 'every hop records file:line')

      const shallow = resolveRouteSinkPaths(graph, { maxDepth: 2 })
      assert.equal(shallow.length, 0, 'maxDepth is configurable and bounds the reverse traversal')
    })

    test('multi-hop resolveSuspectEntrypoint walks controller/service/repository edges beyond one hop', () => {
      const node = (
        id: string,
        kind: CallGraphNode['kind'],
        file: string,
        line: number,
        symbol: string,
        extra: Partial<CallGraphNode> = {},
      ): CallGraphNode => ({ id, kind, file, line, symbol, guards: [], sanitizers: [], calls: [], ...extra })
      const nodes: CallGraphNode[] = [
        node('ep', 'entrypoint', 'src/routes/orders.ts', 4, 'listOrders', { routePath: '/orders', httpMethod: 'GET' }),
        node('ctrl', 'function', 'src/controllers/order.ts', 2, 'listOrdersCtrl'),
        node('svc', 'function', 'src/services/order.ts', 2, 'readOrders'),
        node('repo', 'function', 'src/repos/order.ts', 2, 'selectOrders'),
        node('sink', 'sink', 'src/repos/order.ts', 5, 'db.query', { sinkKind: 'db_query' }),
      ]
      const edges: CallGraphEdge[] = [
        { fromId: 'ep', toId: 'ctrl', file: 'src/routes/orders.ts', line: 4 },
        { fromId: 'ctrl', toId: 'svc', file: 'src/controllers/order.ts', line: 2 },
        { fromId: 'svc', toId: 'repo', file: 'src/services/order.ts', line: 2 },
        { fromId: 'repo', toId: 'sink', file: 'src/repos/order.ts', line: 5 },
      ]
      const graph: CallGraphIndex = {
        repo: 'acme/api',
        filesScanned: 4,
        nodes,
        edges,
        analyzerSource: 'worker_analyzer',
      }
      const resolved = resolveSuspectEntrypoint(graph, { file: 'src/repos/order.ts', line: 5 }, undefined, { maxHops: 7 })
      assert.ok(resolved)
      assert.equal(resolved.routePath, '/orders')
      assert.equal(resolved.httpMethod, 'GET')
      assert.equal(resolved.matchedBy, 'reverse')

      const spec = projectSecuritySpecSchema.parse({ repo: 'acme/api', generatedAt: 1 })
      const paths = analyzeSinkBackwardPaths(graph, spec, { maxDepth: 7 })
      assert.equal(paths.length, 1)
      assert.equal(paths[0].sinkKind, 'db_query')
      assert.equal(paths[0].callChain.length, 5)
      assert.equal(analyzeSinkBackwardPaths(graph, spec, { maxDepth: 1 }).length, 0)
    })

    test('emits admin, tenant-scope and recent-diff code-to-runtime hypotheses', () => {
      const files = [
        {
          path: 'src/admin.ts',
          content: [
            "const router = express.Router()",
            "router.get('/admin/users', requireAuth, listAllUsers)",
            "router.delete('/admin/users/:id', requireAuth, removeUser)",
            "module.exports = router",
          ].join('\n'),
        },
        ...chainFiles,
      ]
      const graph = extractProgramGraph({ files })
      const base = deriveCodeToRuntimeHypotheses(graph)
      assert.ok(base.some(hypothesis => hypothesis.kind === 'admin_route_missing_admin_guard' && hypothesis.path === '/admin/users'))
      assert.ok(base.some(hypothesis => hypothesis.kind === 'tenant_param_without_scope' && hypothesis.path === '/admin/users/:id'))
      assert.ok(base.every(hypothesis => hypothesis.rationale.length > 0 && hypothesis.probeClass.length > 0))

      const diff = [
        'diff --git a/src/repos/order.ts b/src/repos/order.ts',
        '--- a/src/repos/order.ts',
        '+++ b/src/repos/order.ts',
        '@@ -1,3 +1,4 @@',
        ' export async function findOrderRow(orderId) {',
        "+  await db.query('select * from audit_log where id = ' + orderId)",
        '   return findOrderRow(orderId)',
        ' }',
      ].join('\n')
      const signals = mineSecurityRelevantCommitDiffs([{ sha: 'a'.repeat(40), subject: 'tighten order lookup', diff }])
      assert.equal(signals.length, 1)
      assert.equal(signals[0].sinkKinds.includes('db_query'), true)
      assert.equal(signals[0].routeTouched, false)
      assert.equal(signals[0].securityRelevant, true)

      const withDiff = deriveCodeToRuntimeHypotheses(graph, { recentDiffSignals: signals })
      const recent = withDiff.find(hypothesis => hypothesis.kind === 'recent_diff_touches_sink')
      assert.ok(recent, 'recent diff hypothesis must be emitted')
      assert.equal(recent.sinkKind, 'db_query')
      assert.equal(recent.path, '/orders/:id', 'diff location resolves to the live route through the call graph')

      const location = resolveRouteForLocation(graph, { file: 'src/repos/order.ts', line: 2 }, { maxDepth: 7 })
      assert.equal(location?.route.path, '/orders/:id')
      assert.equal(location?.depth, 4)
    })

    test('maps monorepo services to origins via compose labels, ingress and ports', () => {
      const compose = [
        'services:',
        '  api:',
        '    build: ./services/api',
        '    ports: ["8080:8080"]',
        '    labels:',
        '      traefik.http.routers.api.rule: Host(`api.shop.test`)',
        '  web:',
        '    build: ./services/web',
        '    ports: ["3000:3000"]',
        '  worker:',
        '    build: ./services/worker',
      ].join('\n')
      const ingress = [
        'spec:',
        '  rules:',
        '  - host: shop.test',
        '    http:',
        '      paths:',
        '      - path: /api',
        '        pathType: Prefix',
        '        backend:',
        '          service:',
        '            name: api',
      ].join('\n')
      const mappings = mapServicesToOrigins({
        services: [
          { name: 'api', root: 'services/api' },
          { name: 'web', root: 'services/web' },
          { name: 'worker', root: 'services/worker' },
        ],
        origins: ['https://api.shop.test', 'https://shop.test', 'http://localhost:3000'],
        compose,
        ingress,
        dockerfiles: [{ path: 'services/worker/Dockerfile', content: 'FROM node:24\nEXPOSE 9090\n' }],
      })
      const api = mappings.find(mapping => mapping.service === 'api')
      assert.equal(api?.origin, 'https://api.shop.test')
      assert.equal(api?.confidence, 'exact')
      const web = mappings.find(mapping => mapping.service === 'web')
      assert.equal(web?.origin, 'http://localhost:3000')
      assert.equal(web?.confidence, 'port')
      const worker = mappings.find(mapping => mapping.service === 'worker')
      assert.equal(worker?.origin, undefined)
      assert.equal(worker?.confidence, 'unmapped', 'genuinely unmapped multi-origin services must not misattribute to origins[0]')
    })
  })

  describe('github connector: preserved history and diff mining', () => {
    test('clones with bounded depth, keeps sanitized .git, and mines security-relevant commits', { timeout: 45_000 }, async t => {
      const work = makeTempDir(t, 'kovo-v6-git-')
      const source = join(work, 'source')
      const origin = join(work, 'origin')
      const bare = join(origin, 'acme', 'app.git')
      const pat = join(work, 'github.pat')
      writeFileSync(pat, 'dummy-token-1234567890', { mode: 0o600 })

      mkdirSync(source, { recursive: true })
      mkdirSync(join(origin, 'acme'), { recursive: true })
      execFileSync('git', ['init', '-b', 'main', source], { stdio: 'ignore' })
      git(source, ['config', 'user.email', 'test@kovo.local'])
      git(source, ['config', 'user.name', 'Kovo Test'])
      writeTree(source, {
        'package.json': JSON.stringify({ name: 'app', dependencies: { express: '^4.19.0' } }),
        'routes/users.ts': "router.get('/users/:id', requireAuth, getUser)\n",
      })
      git(source, ['add', '.'])
      git(source, ['commit', '-m', 'initial routes'])
      writeTree(source, {
        'routes/users.ts': [
          "router.get('/users/:id', requireAuth, getUser)",
          '// authorize before destructive handler',
          "router.delete('/users/:id', requireAuth, removeUser)",
        ].join('\n'),
      })
      git(source, ['add', '.'])
      git(source, ['commit', '-m', 'harden user route authorization'])
      execFileSync('git', ['clone', '--bare', source, bare], { stdio: 'ignore' })

      // The default clone is now shallow (DEFAULT_CLONE_DEPTH = 1); history mining opts into the
      // bounded 100-commit ceiling explicitly via `historyDepth`.
      const repos = await cloneGithubRepos(['acme/app'], join(work, 'data'), AbortSignal.timeout(30_000), {
        patPath: pat,
        gitBaseUrl: `file://${origin}`,
        historyDepth: 100,
      })
      assert.equal(repos.length, 1)
      const repo = repos[0]
      const checkout = join(work, 'data', 'acme', 'app')
      assert.equal(existsSync(join(checkout, '.git')), true, 'bounded .git history must be preserved')
      assert.equal(repo.gitHistory?.metadataPreserved, true)
      assert.equal(repo.gitHistory?.depth, 100)
      assert.ok((repo.gitHistory?.commitsScanned ?? 0) >= 2)
      assert.ok(repo.gitHistory?.commitDiffs.some(signal => signal.file === 'routes/users.ts' && signal.authMiddlewareTouched))
      assert.ok(repo.gitHistory?.commitDiffs.every(signal => signal.securityRelevant))

      const config = readFileSync(join(checkout, '.git', 'config'), 'utf8')
      assert.equal(/extraheader/i.test(config), false, 'credential headers must never persist in .git/config')
      assert.equal(/dummy-token/.test(config), false)

      const direct = readRepoCommitDiffs(checkout, { maxCommits: 10 })
      assert.equal(direct.available, true)
      assert.ok(direct.commitsScanned >= 2)
      assert.ok(direct.commitDiffs.some(signal => signal.authMiddlewareTouched))

      const stripped = await cloneGithubRepos(['acme/app'], join(work, 'data-stripped'), AbortSignal.timeout(30_000), {
        patPath: pat,
        gitBaseUrl: `file://${origin}`,
        stripGitMetadata: true,
      })
      assert.equal(existsSync(join(work, 'data-stripped', 'acme', 'app', '.git')), false)
      assert.equal(stripped[0].gitHistory?.metadataPreserved, false)
      assert.equal(stripped[0].gitHistory?.depth, 1, 'default clone stays shallow')
      assert.ok((stripped[0].gitHistory?.commitDiffs.length ?? 0) > 0, 'diffs survive optional metadata cleanup')
    })
  })

  describe('cve broker: Maven dependencies', () => {
    test('parses multiple pom.xml dependency blocks with resolved properties', () => {
      const pom = [
        '<project>',
        '  <properties>',
        '    <spring.version>5.3.20</spring.version>',
        '    <auth.version>1.2.3</auth.version>',
        '  </properties>',
        '  <dependencies>',
        '    <dependency>',
        '      <groupId>org.springframework</groupId>',
        '      <artifactId>spring-web</artifactId>',
        '      <version>${spring.version}</version>',
        '    </dependency>',
        '    <dependency>',
        '      <groupId>com.example</groupId>',
        '      <artifactId>auth-lib</artifactId>',
        '      <version>${auth.version}</version>',
        '    </dependency>',
        '    <dependency>',
        '      <groupId>junit</groupId>',
        '      <artifactId>junit</artifactId>',
        '      <version>4.13</version>',
        '      <scope>test</scope>',
        '    </dependency>',
        '  </dependencies>',
        '</project>',
      ].join('\n')
      const deps = parsePomDependencies(pom, 'pom.xml')
      assert.deepEqual(deps, [
        { ecosystem: 'Maven', package: 'spring-web', version: '5.3.20', sourceFile: 'pom.xml' },
        { ecosystem: 'Maven', package: 'auth-lib', version: '1.2.3', sourceFile: 'pom.xml' },
      ])
      assert.deepEqual(parseDependencyManifests([{ name: 'pom.xml', content: pom }]), deps)
    })
  })
})

describe('program graph -> Phase-0 discovery wiring (formerly v6-graphwire)', () => {
  /**
   * v6 GraphWire: wire the code-first Program Graph into Phase-0 discovery.
   *
   * Covers AST-derived routes (full mounted prefixes, guard chains, input schemas) merged with
   * declared/OpenAPI surface without duplicates, middleware-aware auth inference surfaced through
   * recon output, monorepo service→origin attribution, code-to-runtime hypotheses, and multi-hop
   * suspect binding through the Program Graph with a clean no-repo fallback.
   *
   * Fixtures are synthetic; no benchmark app, seed, route or challenge identifier is consulted.
   */
  function makeRepoDir(t: TestContext, prefix: string): string {
    const dir = mkdtempSync(join(tmpdir(), prefix))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    return dir
  }

  function writeTree(root: string, files: Record<string, string>): void {
    for (const [path, content] of Object.entries(files)) {
      const full = join(root, path)
      mkdirSync(join(full, '..'), { recursive: true })
      writeFileSync(full, content)
    }
  }

  const OPENAPI_SPEC = JSON.stringify({
    openapi: '3.0.3',
    info: { title: 'synthetic', version: '1' },
    paths: {
      '/api/v2/invoices/{id}': {
        get: { responses: { '200': { description: 'ok' } } },
        delete: { responses: { '204': { description: 'deleted' } } },
      },
      '/api/v2/reports': { get: { responses: { '200': { description: 'ok' } } } },
    },
  })

  async function runStaticRecon(input: {
    t: TestContext
    reposDir?: string
    origin: string
    openapi?: string
  }): Promise<{
    result: Awaited<ReturnType<typeof runPhase0Recon>>
    endpoints: ReturnType<ReturnType<typeof makeStore>['storage']['listEndpoints']>
  }> {
    const { storage } = makeStore(input.t, 'kovo-v6-graphwire-')
    const setup = await setupApprovedRun(storage, { seeds: [input.origin], budgetRequests: 900 })
    if (input.openapi) {
      storage.upsertProjectSpecRaw(setup.projectId, { name: 'reference.json', kind: 'openapi', content: input.openapi })
    }
    const grant: Grant = makeLabGrant(input.origin, { tier: 0 })
    const result = await runPhase0Recon({
      storage,
      runId: setup.runId,
      scopeRevision: setup.run.scopeRevision,
      tier: 0,
      origins: [input.origin],
      budgetRequests: 900,
      ...(input.reposDir ? { reposDir: input.reposDir } : {}),
      broker: new RequestBroker({ rejectUnauthorized: false }),
      grant,
      signal: AbortSignal.timeout(20_000),
    })
    return { result, endpoints: storage.listEndpoints(setup.runId, { origin: input.origin }) }
  }

  describe('v6 graphwire: AST routes merged with declared surface', () => {
    test('nested Express mounts yield /v2/... routes merged with OpenAPI without duplicates', async (t) => {
      const origin = 'https://app.graphwire.test'
      const reposDir = makeRepoDir(t, 'graphwire-nested-')
      writeTree(reposDir, {
        'acme/app/src/app.ts': [
          "const express = require('express')",
          'const app = express()',
          'const api = express.Router()',
          'const v2 = express.Router()',
          "app.use('/api', api)",
          "api.use('/v2', v2)",
          "v2.get('/invoices/:id', requireAuth, getInvoice)",
          "v2.delete('/invoices/:id', requireAuth, deleteInvoice)",
        ].join('\n'),
        'acme/app/src/health.ts': [
          'const router = express.Router()',
          "router.get('/health', healthCheck)",
        ].join('\n'),
      })

      const extracted = extractRepoProgramGraph({ reposDir, origins: [origin] })
      assert.ok(extracted, 'AST extraction must run for a mounted repo')
      const astPaths = extracted.routes.map(route => `${route.method} ${route.pathTemplate}`)
      assert.ok(astPaths.includes('GET /api/v2/invoices/:id'), `full mounted prefix resolved (${astPaths.join(', ')})`)
      assert.ok(astPaths.includes('DELETE /api/v2/invoices/:id'))

      const regex = extractStaticFrameworkRoutes(reposDir)
      const merged = mergeStaticRouteExtractions({
        astRoutes: extracted.routes,
        regexRoutes: regex.routes,
        defaultOrigin: origin,
      })
      assert.ok(merged.duplicates >= 1, 'the unmounted /health route is deduped across AST and regex')
      assert.equal(
        merged.routes.filter(route => route.method === 'GET' && route.pathTemplate === '/health').length,
        1,
        'dedupe key is (origin, METHOD, pathTemplate)',
      )

      const { result, endpoints } = await runStaticRecon({ t, reposDir, origin, openapi: OPENAPI_SPEC })
      const invoices = endpoints.filter(endpoint => endpoint.pathTemplate === '/api/v2/invoices/:id')
      assert.equal(invoices.filter(endpoint => endpoint.method === 'GET').length, 1, 'GET declared + AST is stored once')
      assert.equal(invoices.filter(endpoint => endpoint.method === 'DELETE').length, 1, 'DELETE declared + AST is stored once')
      assert.ok(endpoints.some(endpoint => endpoint.method === 'GET' && endpoint.pathTemplate === '/api/v2/reports'))

      const summary = result.repoStaticExtraction
      assert.ok(summary, 'recon result reports the AST/regex split')
      assert.ok(summary.astRoutes >= 3)
      assert.equal(
        summary.mergedRoutes,
        summary.astRoutes + summary.regexFallbackRoutes - summary.duplicateRoutes,
        'merged route accounting is consistent',
      )
      assert.ok(result.frameworksDetected.includes('express'))
      assert.equal(result.requestsUsed, 0, 'Tier-0 extraction never issues live requests')
    })

    test('declared-surface route count does not decrease when a repo is mounted', async (t) => {
      const origin = 'https://app.graphwire.test'
      const reposDir = makeRepoDir(t, 'graphwire-declared-')
      writeTree(reposDir, {
        'acme/app/src/app.ts': [
          "const express = require('express')",
          'const app = express()',
          "app.get('/api/v2/invoices/:id', getInvoice)",
        ].join('\n'),
      })
      const control = await runStaticRecon({ t, origin, openapi: OPENAPI_SPEC })
      const withRepo = await runStaticRecon({ t, reposDir, origin, openapi: OPENAPI_SPEC })

      const key = (endpoint: { method: string; pathTemplate: string }) => `${endpoint.method} ${endpoint.pathTemplate}`
      const controlKeys = new Set(control.endpoints.map(key))
      const repoKeys = new Set(withRepo.endpoints.map(key))
      for (const declared of controlKeys) {
        assert.ok(repoKeys.has(declared), `declared route ${declared} must survive repo ingestion`)
      }
      assert.ok(control.result.declaredSurface && control.result.declaredSurface.endpoints > 0)
      assert.ok((withRepo.result.declaredSurface?.endpoints ?? 0) >= 0)
      assert.ok(withRepo.endpoints.length >= control.endpoints.length)
      assert.equal(control.result.repoStaticExtraction, undefined, 'no repo means no AST summary')
    })
  })

  describe('v6 graphwire: middleware-aware auth inference', () => {
    test('resolved guard chains tag admin, tenant and unguarded routes', async (t) => {
      const origin = 'https://app.graphwire.test'
      const reposDir = makeRepoDir(t, 'graphwire-guards-')
      writeTree(reposDir, {
        'acme/app/src/app.ts': [
          "const express = require('express')",
          'const app = express()',
          'const api = express.Router()',
          "app.use('/api', api)",
          "api.get('/admin/users', requireAuth, requireAdmin, listUsers)",
          "api.get('/admin/audit', listAudit)",
          "api.patch('/orgs/:orgId/invoices/:id', requireAuth, tenantScope, updateInvoice)",
        ].join('\n'),
      })

      const extracted = extractRepoProgramGraph({ reposDir, origins: [origin] })
      assert.ok(extracted)
      const admin = extracted.routes.find(route => route.pathTemplate === '/api/admin/users')
      assert.equal(admin?.authClass, 'admin')
      assert.equal(admin?.authRequirement, 'admin:requireAuth,requireAdmin')
      assert.deepEqual(admin?.guards, ['requireAuth', 'requireAdmin'])
      const tenant = extracted.routes.find(route => route.pathTemplate === '/api/orgs/:orgId/invoices/:id')
      assert.equal(tenant?.authClass, 'tenant')
      assert.equal(tenant?.ownershipGuard, 'tenantScope')
      const unguarded = extracted.routes.find(route => route.pathTemplate === '/api/admin/audit')
      assert.equal(unguarded?.authClass, 'unguarded')
      assert.equal(unguarded?.authRequirement, null)

      const { endpoints, result } = await runStaticRecon({ t, reposDir, origin })
      const adminEndpoint = endpoints.find(endpoint => endpoint.method === 'GET' && endpoint.pathTemplate === '/api/admin/users')
      assert.ok(adminEndpoint?.authRequirement?.startsWith('admin:'), 'endpoint carries the resolved guard chain')
      assert.deepEqual(result.visibleToPersonas?.['GET /api/admin/users'], ['role:admin'])
      assert.deepEqual(result.visibleToPersonas?.['PATCH /api/orgs/:orgId/invoices/:id'], ['role:tenant'])
      assert.deepEqual(result.visibleToPersonas?.['GET /api/admin/audit'], ['anonymous'])
      const reasons = new Map((result.privilegedEndpoints ?? []).map(entry => [`${entry.method} ${entry.pathTemplate}`, entry.reason]))
      assert.equal(reasons.get('GET /api/admin/users'), 'code_admin_guard')
      assert.equal(reasons.get('GET /api/admin/audit'), 'code_admin_route_unguarded')
    })
  })

  describe('v6 graphwire: monorepo origin mapping', () => {
    test('multi-origin targets attribute each service route to the right origin', (t) => {
      const reposDir = makeRepoDir(t, 'graphwire-monorepo-')
      writeTree(reposDir, {
        'acme/product/docker-compose.yml': [
          'services:',
          '  api:',
          '    build: ./services/api',
          '    labels:',
          '      traefik.http.routers.api.rule: Host(`api.shop.test`)',
          '  web:',
          '    build: ./services/web',
          '    labels:',
          '      traefik.http.routers.web.rule: Host(`shop.test`)',
        ].join('\n'),
        'acme/product/services/api/Dockerfile': 'FROM node:24\nEXPOSE 8080\n',
        'acme/product/services/web/Dockerfile': 'FROM node:24\nEXPOSE 3000\n',
        'acme/product/services/api/src/routes.ts': [
          'const router = express.Router()',
          "router.get('/v1/accounts', requireAuth, listAccounts)",
        ].join('\n'),
        'acme/product/services/web/src/routes.ts': [
          'const router = express.Router()',
          "router.get('/v1/views', listViews)",
        ].join('\n'),
      })

      const extracted = extractRepoProgramGraph({
        reposDir,
        origins: ['https://api.shop.test', 'https://shop.test'],
      })
      assert.ok(extracted)
      const byPath = new Map(extracted.routes.map(route => [route.pathTemplate, route]))
      assert.equal(byPath.get('/v1/accounts')?.origin, 'https://api.shop.test')
      assert.equal(byPath.get('/v1/accounts')?.originConfidence, 'exact')
      assert.equal(byPath.get('/v1/accounts')?.service, 'api')
      assert.equal(byPath.get('/v1/views')?.origin, 'https://shop.test')
      assert.equal(byPath.get('/v1/views')?.service, 'web')

      const mappings = new Map(extracted.originMappings.map(mapping => [mapping.root, mapping]))
      assert.equal(mappings.get('acme/product/services/api')?.origin, 'https://api.shop.test')
      assert.equal(mappings.get('acme/product/services/web')?.origin, 'https://shop.test')
    })

    test('single-origin runs attribute without service evidence; multi-origin unmapped is explicit', (t) => {
      const reposDir = makeRepoDir(t, 'graphwire-single-')
      writeTree(reposDir, {
        'acme/app/src/app.ts': [
          'const app = express()',
          "app.get('/status', status)",
        ].join('\n'),
      })
      const extracted = extractRepoProgramGraph({ reposDir, origins: ['https://only.example.test'] })
      assert.ok(extracted)
      assert.equal(extracted.routes[0]?.origin, 'https://only.example.test')
      assert.equal(extracted.routes[0]?.originConfidence, 'exact')

      const multi = extractRepoProgramGraph({ reposDir, origins: ['https://a.example.test', 'https://b.example.test'] })
      assert.ok(multi)
      assert.equal(multi.routes[0]?.origin, undefined)
      assert.equal(multi.routes[0]?.originConfidence, 'unmapped')
      assert.ok((multi.routeOrigins['GET /status']?.evidence ?? []).some(evidence => evidence.includes('unmapped')))
    })
  })

  describe('v6 graphwire: code-to-runtime hypotheses', () => {
    test('recon result surfaces typed Program Graph hypotheses', async (t) => {
      const origin = 'https://app.graphwire.test'
      const reposDir = makeRepoDir(t, 'graphwire-hyp-')
      writeTree(reposDir, {
        'acme/app/src/app.ts': [
          "const express = require('express')",
          'const app = express()',
          'const api = express.Router()',
          "app.use('/api', api)",
          "api.get('/admin/audit', listAudit)",
          "api.delete('/admin/users/:id', requireAuth, removeUser)",
        ].join('\n'),
      })
      const { result } = await runStaticRecon({ t, reposDir, origin })
      const hypotheses = result.codeToRuntimeHypotheses ?? []
      assert.ok(hypotheses.length > 0, 'hypotheses are forwarded through the recon result')
      const admin = hypotheses.find(hypothesis => hypothesis.kind === 'admin_route_missing_admin_guard')
      assert.ok(admin, 'expected an unguarded admin route hypothesis')
      assert.equal(admin.path, '/api/admin/audit')
      assert.equal(admin.probeClass, 'auth_bypass')
      assert.ok(hypotheses.some(hypothesis => hypothesis.kind === 'tenant_param_without_scope' && hypothesis.path === '/api/admin/users/:id'))
      assert.ok(hypotheses.every(hypothesis => hypothesis.file.length > 0 && hypothesis.line > 0))
    })
  })

  describe('v6 graphwire: ranked probe plan (lossless store)', () => {
    function route(over: Partial<StaticExtractedRoute> & Pick<StaticExtractedRoute, 'method' | 'pathTemplate'>): StaticExtractedRoute {
      return {
        framework: 'express',
        authRequirement: null,
        ownershipGuard: null,
        sinkKinds: [],
        riskScore: 50,
        params: [],
        codeLocation: { repo: 'acme/app', file: 'src/app.ts', startLine: 1, endLine: 2 },
        extraction: 'ast',
        authClass: 'unguarded',
        guards: [],
        ...over,
      }
    }

    test('prioritizes hypothesis-linked and mutating/schema routes before clustered long tail', () => {
      const hypothesis: CodeToRuntimeHypothesis = {
        id: 'hyp:admin:r1',
        kind: 'admin_route_missing_admin_guard',
        severity: 'high',
        confidence: 0.8,
        framework: 'express',
        method: 'DELETE',
        path: '/admin/users/:id',
        file: 'src/app.ts',
        line: 3,
        routeId: 'r1',
        rationale: 'unguarded admin route',
        evidence: ['guards=[]'],
        probeClass: 'auth_bypass',
      }
      const routes = [
        route({ method: 'DELETE', pathTemplate: '/admin/users/:id', routeId: 'r1', riskScore: 90 }),
        route({ method: 'PATCH', pathTemplate: '/rest/projects/:id', params: [{ name: 'id', location: 'path', isObjectId: true }], riskScore: 70 }),
        route({ method: 'POST', pathTemplate: '/rest/reports', params: [{ name: 'title', location: 'json', isObjectId: false }], riskScore: 60 }),
        route({ method: 'GET', pathTemplate: '/rest/projects', riskScore: 55 }),
        route({ method: 'GET', pathTemplate: '/rest/billing-docs', riskScore: 54 }),
        route({ method: 'GET', pathTemplate: '/rest/audit-events', riskScore: 53 }),
        route({
          method: 'GET',
          pathTemplate: '/admin/settings',
          authClass: 'admin',
          guards: ['requireAdmin'],
          authRequirement: 'admin:requireAdmin',
          riskScore: 80,
        }),
      ]
      const plan = rankAndClusterAstRoutes({ routes, hypotheses: [hypothesis] })
      assert.equal(plan.totalRoutes, routes.length, 'raw store count stays lossless')
      assert.deepEqual(plan.priority.map(item => item.pathTemplate), ['/admin/users/:id'])
      assert.deepEqual(
        plan.schemaTyped.map(item => `${item.method} ${item.pathTemplate}`).sort(),
        ['GET /admin/settings', 'PATCH /rest/projects/:id', 'POST /rest/reports'],
        'role-exclusive admin and mutating ID/schema routes are tier B',
      )
      assert.deepEqual(
        plan.longTail.map(item => item.pathTemplate).sort(),
        ['/rest/audit-events', '/rest/billing-docs', '/rest/projects'],
      )

      const getCollections = plan.clusters.filter(cluster => cluster.signature.includes('|GET|/rest/'))
      assert.equal(getCollections.length, 1, 'CRUD boilerplate collapses to one structural cluster')
      assert.equal(getCollections[0]?.routes, 3)
      assert.equal(getCollections[0]?.representatives.length, 1, 'one representative is sampled per cluster')
      assert.ok(plan.probeSubset.length < plan.totalRoutes, 'the probe subset is smaller than the lossless store')
      assert.equal(plan.probeSubset.length, plan.priority.length + plan.schemaTyped.length + plan.representatives.length)

      assert.equal(
        astRouteClusterSignature(routes[3]!),
        astRouteClusterSignature(routes[4]!),
        'different resource literals share the CRUD signature',
      )

      const diffHypothesis: CodeToRuntimeHypothesis = {
        id: 'hyp:diff:abc',
        kind: 'recent_diff_touches_sink',
        severity: 'medium',
        confidence: 0.6,
        framework: 'express',
        method: 'GET',
        path: '/rest/audit-events',
        file: 'src/app.ts',
        line: 9,
        sinkKind: 'db_query',
        rationale: 'recent diff touches a sink reachable from this route',
        evidence: ['+1: db.query(...)'],
        probeClass: 'injection',
      }
      const withDiff = rankAndClusterAstRoutes({ routes, hypotheses: [hypothesis, diffHypothesis] })
      assert.ok(
        withDiff.priority.some(item => item.pathTemplate === '/rest/audit-events'),
        'recent-diff hypotheses promote their route into tier A',
      )
    })

    test('guard chain is part of the cluster boundary', () => {
      const guarded = route({
        method: 'GET',
        pathTemplate: '/rest/projects',
        authClass: 'auth',
        guards: ['requireAuth'],
        authRequirement: 'auth:requireAuth',
      })
      const unguarded = route({ method: 'GET', pathTemplate: '/rest/billing-docs' })
      assert.notEqual(astRouteClusterSignature(guarded), astRouteClusterSignature(unguarded), 'unguarded siblings are never merged away')
      const plan = rankAndClusterAstRoutes({ routes: [guarded, unguarded] })
      assert.equal(plan.clusters.length, 2)
      assert.equal(plan.representatives.length, 2, 'each guard class keeps its own representative')
    })

    test('recon reports both lossless store and ranked probe subset', async (t) => {
      const origin = 'https://app.graphwire.test'
      const reposDir = makeRepoDir(t, 'graphwire-plan-')
      writeTree(reposDir, {
        'acme/app/src/app.ts': [
          "const express = require('express')",
          'const app = express()',
          'const v2 = express.Router()',
          "app.use('/rest', v2)",
          "v2.get('/projects', listProjects)",
          "v2.get('/billing-docs', listBilling)",
          "v2.patch('/projects/:id', updateProject)",
          "v2.get('/admin/audit', listAudit)",
        ].join('\n'),
      })
      const { result, endpoints } = await runStaticRecon({ t, reposDir, origin })
      assert.ok(result.probePlan)
      assert.equal(result.probePlan.totalRoutes, result.repoStaticExtraction?.astRoutes)
      assert.ok(result.probePlan.probeSubset <= result.probePlan.totalRoutes)
      assert.ok(result.probePlan.sample.length > 0)
      assert.equal(endpoints.length, result.probePlan.totalRoutes, 'all AST routes remain stored')
    })
  })

  describe('v6 graphwire: sibling derivation suppression', () => {
    test('declared/AST surface disables speculative collection->item derivation', async (t) => {
      const fx = await startHttpFixture(t, (req, _body, res) => {
        const url = req.url ?? '/'
        if ((req.method ?? 'GET').toUpperCase() === 'OPTIONS') {
          res.statusCode = 204
          res.setHeader('Allow', 'GET, PATCH, DELETE, OPTIONS')
          res.end()
          return
        }
        if (url === '/') {
          res.setHeader('Content-Type', 'text/html')
          res.end('<html><body><a href="/api/things">things</a></body></html>')
          return
        }
        if (url === '/api/things') {
          res.setHeader('Content-Type', 'application/json')
          res.end(JSON.stringify({ items: [{ id: 'k-1', label: 'first' }] }))
          return
        }
        res.statusCode = 404
        res.end('{"error":"not found"}')
      })
      const reposDir = makeRepoDir(t, 'graphwire-siblings-')
      writeTree(reposDir, {
        'acme/app/src/app.ts': [
          'const app = express()',
          "app.get('/api/things', listThings)",
        ].join('\n'),
      })

      const { storage } = makeStore(t, 'kovo-v6-graphwire-sib-')
      const setup = await setupApprovedRun(storage, { seeds: [fx.origin], budgetRequests: 900 })
      const grant: Grant = makeLabGrant(fx.origin, { tier: 1 })
      const result = await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1', KOVO_RECON_SIBLINGS: '1' }, () => runPhase0Recon({
        storage,
        runId: setup.runId,
        scopeRevision: setup.run.scopeRevision,
        tier: 1,
        origins: [fx.origin],
        budgetRequests: 900,
        reposDir,
        broker: new RequestBroker({ rejectUnauthorized: false }),
        grant,
        signal: AbortSignal.timeout(20_000),
      }))

      assert.equal(result.siblingDerivationSuppressed, 'declared_surface')
      const endpoints = storage.listEndpoints(setup.runId, { origin: fx.origin })
      assert.equal(
        endpoints.filter(endpoint => endpoint.pathTemplate === '/api/things/:id').length,
        0,
        'no speculative item routes are added beside the AST-declared surface',
      )
      assert.equal(
        fx.requests.filter(request => (request.method ?? 'GET').toUpperCase() === 'OPTIONS').length,
        0,
        'suppression also skips sibling OPTIONS probes',
      )
    })
  })

  describe('v6 graphwire: multi-hop SAST binding', () => {
    const chainFiles = [
      {
        path: 'src/routes/orders.ts',
        content: [
          'const router = express.Router()',
          "router.patch('/orders/:id', handleOrderPatch)",
          'module.exports = router',
        ].join('\n'),
      },
      {
        path: 'src/controllers/order.ts',
        content: [
          'export async function handleOrderPatch(req, res) {',
          '  return loadOrderProfile(req.body.orderId)',
          '}',
        ].join('\n'),
      },
      {
        path: 'src/services/order.ts',
        content: [
          'export async function loadOrderProfile(orderId) {',
          '  return findOrderRow(orderId)',
          '}',
        ].join('\n'),
      },
      {
        path: 'src/repos/order.ts',
        content: [
          'export async function findOrderRow(orderId) {',
          "  return db.query('select * from orders where id = ' + orderId)",
          '}',
        ].join('\n'),
      },
    ]

    test('a 4-hop suspect resolves through the Program Graph edges', () => {
      const graph = extractProgramGraph({ files: chainFiles })
      const callGraph = callGraphFromProgramGraph(graph, { repo: 'acme/app' })
      const viaCallGraph = resolveSuspectEntrypoint(callGraph, { file: 'src/repos/order.ts', line: 2 })
      assert.ok(viaCallGraph)
      assert.equal(viaCallGraph.routePath, '/orders/:id')
      assert.equal(viaCallGraph.httpMethod, 'PATCH')
      assert.equal(viaCallGraph.matchedBy, 'reverse', 'resolution walks repository -> service -> controller -> route')

      const viaProgramGraph = resolveSuspectEntrypoint(undefined, { file: 'src/repos/order.ts', line: 2 }, undefined, {
        programGraph: graph,
        maxHops: 8,
      })
      assert.ok(viaProgramGraph)
      assert.equal(viaProgramGraph.routePath, '/orders/:id')
      assert.deepEqual(viaProgramGraph.paramNames, ['id'])

      const tooShallow = resolveSuspectEntrypoint(callGraph, { file: 'src/repos/order.ts', line: 2 }, undefined, { maxHops: 2 })
      assert.equal(tooShallow, null, 'hop budget bounds the reverse walk')
    })

    test('falls back cleanly when no repo graph is available', async (t) => {
      assert.equal(extractRepoProgramGraph({ origins: ['https://app.graphwire.test'] }), null)
      const emptyDir = makeRepoDir(t, 'graphwire-empty-')
      assert.equal(extractRepoProgramGraph({ reposDir: emptyDir, origins: ['https://app.graphwire.test'] }), null)
      assert.equal(resolveSuspectEntrypoint(undefined, { file: 'src/app.ts', line: 1 }), null)

      const origin = 'https://app.graphwire.test'
      const { result, endpoints } = await runStaticRecon({ t, origin, openapi: OPENAPI_SPEC })
      assert.equal(result.repoStaticExtraction, undefined)
      assert.equal(result.codeToRuntimeHypotheses, undefined)
      assert.ok(endpoints.length >= 3, 'declared surface ingestion is unaffected by the missing repo')
    })
  })
})

describe('det-lane lead promotion (formerly v6-detlane-leads)', () => {
  /**
   * v6 det-lane lead promotion (F3).
   *
   * A `det_lead` is only promoted when the observation carries real contrast:
   *  - a denied/failed control on the same route (actor differential, 401/403, or a rejected
   *    bogus-identifier control for a mutating route),
   *  - an observed data delta that only spec synthesis failed to bind, or
   *  - a near-miss verifier rejection with a concrete missing-evidence code.
   *
   * Bare anomalies ("a non-owner received a 2xx" on an idempotent route), 2xx-only signals and
   * unconfirmed authz matrices that accept nonexistent ids must not become leads.
   */
  const origin = 'http://127.0.0.1:4100'

  const personas: EnginePersona[] = [
    { handle: 'persona-a', roleLabel: 'owner (f6e944)', privilege: 'member', tenant: 'f6e944' },
    { handle: 'persona-b', roleLabel: 'owner (19837b)', privilege: 'member', tenant: '19837b' },
    { handle: 'admin', roleLabel: 'admin (f6e944)', privilege: 'admin', tenant: 'f6e944' },
    { handle: 'viewer', roleLabel: 'viewer (f6e944)', privilege: 'viewer', tenant: 'f6e944' },
  ]

  function hypothesis(over: Partial<EngineHypothesis> = {}): EngineHypothesis {
    return {
      key: 'authz|invoice',
      endpoint: {
        id: 'GET:/api/invoices/:invoiceId',
        origin,
        method: 'GET',
        pathTemplate: '/api/invoices/:invoiceId',
        params: [{ name: 'invoiceId', location: 'path' }],
        riskScore: 70,
      },
      probeClass: 'authz_matrix',
      intent: 'authz',
      method: 'GET',
      pathAndQuery: '/api/invoices/{{id}}',
      ownerPersona: 'persona-a',
      otherPersona: 'persona-b',
      risk: 70,
      ...over,
    } as EngineHypothesis
  }

  function signal(over: Partial<DifferentialResult> = {}): DifferentialResult {
    return {
      probeClass: 'authz_matrix',
      origin,
      pathAndQuery: '/api/invoices/{{id}}',
      verdict: 'signal',
      summary: 'cross-tenant observation',
      anomalies: [],
      details: {},
      requestsSent: 6,
      exchangeIds: ['ex-probe-1'],
      stoppedReason: null,
      notes: [],
      durationMs: 5,
      ...over,
    }
  }

  function rejection(over: Partial<RejectedSpecEvidence> = {}): RejectedSpecEvidence {
    return {
      kind: 'http_chain',
      verdict: 'inconclusive',
      controlPassed: false,
      observed: 'probe status=200 after status=200 bogus status=200',
      reason: null,
      exchangeIds: ['ex-verify-1'],
      ...over,
    }
  }

  function matrixRow(row: Record<string, unknown>): Record<string, unknown> {
    return { resourceId: 'inv_1', ...row }
  }

  // ---------------------------------------------------------------------------------------------
  // Evidence gate
  // ---------------------------------------------------------------------------------------------

  test('denied-control lead: a read 2xx with an actor denial on the same route is promoted', () => {
    const evidence = deriveLeadEvidence({
      hypothesis: hypothesis(),
      probe: signal({
        anomalies: [{ type: 'unauthorized_access', resourceId: 'inv_1', actor: 'other_persona', method: 'GET', status: 200 }],
        details: {
          matrix: [
            matrixRow({ actor: 'owner', status: 200, accessible: true, bodyBytes: 64 }),
            matrixRow({ actor: 'other_persona', status: 200, accessible: true, bodyBytes: 12 }),
            matrixRow({ actor: 'anonymous', status: 401, accessible: false }),
          ],
        },
      }),
    })
    assert.ok(evidence, 'denied control must promote the lead')
    assert.equal(evidence!.kind, 'denied_control')
    assert.match(evidence!.controlOutcome, /actor_denied_401/)
    assert.equal(evidence!.candidateProbeClass, 'authz_matrix')
    assert.ok(evidence!.evidenceExchangeIds.length > 0)
    assert.ok(evidence!.evidenceExchangeIds.includes('ex-probe-1'))
  })

  test('bare 2xx anomaly: no denied control and no owner-equivalent delta is not a lead', () => {
    const evidence = deriveLeadEvidence({
      hypothesis: hypothesis(),
      probe: signal({
        anomalies: [{ type: 'unauthorized_access', resourceId: 'inv_1', actor: 'other_persona', method: 'GET', status: 200, similarityToOwner: 0.1 }],
        details: {
          matrix: [
            matrixRow({ actor: 'owner', status: 200, accessible: true, bodyBytes: 64, bodySha256: 'owner-sha' }),
            matrixRow({ actor: 'other_persona', status: 200, accessible: true, bodyBytes: 12, bodySha256: 'other-sha' }),
          ],
        },
      }),
    })
    assert.equal(evidence, null, 'a 2xx without contrast must not become a lead')
  })

  test('false DELETE matrix with an accepted bogus-id control produces 0 leads', () => {
    // This is the acme false-lead signature: owner and non-owner both get an idempotent 200 for
    // every id, including nonexistent ones, so the "non-owner 2xx" carries no contrast.
    const evidence = deriveLeadEvidence({
      hypothesis: hypothesis({
        key: 'authz|people',
        endpoint: { id: 'DELETE:/api/people/:personId', origin, method: 'DELETE', pathTemplate: '/api/people/:personId', params: [{ name: 'personId', location: 'path' }], riskScore: 70 },
        method: 'DELETE',
        pathAndQuery: '/api/people/{{id}}',
      }),
      probe: signal({
        pathAndQuery: '/api/people/{{id}}',
        anomalies: [{
          type: 'unauthorized_access', resourceId: 'person_1', actor: 'other_persona', method: 'DELETE', status: 200, similarityToOwner: 1,
        }],
        details: {
          matrix: [
            matrixRow({ resourceId: 'person_1', actor: 'owner', status: 200, accessible: true }),
            matrixRow({ resourceId: 'person_1', actor: 'other_persona', status: 200, accessible: true }),
            matrixRow({ resourceId: 'person_1', actor: 'anonymous', status: 401, accessible: false }),
          ],
        },
      }),
      rejections: [rejection(), rejection({ exchangeIds: ['ex-verify-2'] })],
    })
    assert.equal(evidence, null, 'an accepted bogus-id control means the route is non-selective')
  })

  test('genuine near-miss: a denied bogus-id control on a mutating route produces exactly one lead', () => {
    const evidence = deriveLeadEvidence({
      hypothesis: hypothesis({
        key: 'authz|people',
        endpoint: { id: 'DELETE:/api/people/:personId', origin, method: 'DELETE', pathTemplate: '/api/people/:personId', params: [{ name: 'personId', location: 'path' }], riskScore: 70 },
        method: 'DELETE',
        pathAndQuery: '/api/people/{{id}}',
      }),
      probe: signal({
        pathAndQuery: '/api/people/{{id}}',
        anomalies: [{ type: 'unauthorized_access', resourceId: 'person_1', actor: 'other_persona', method: 'DELETE', status: 200 }],
        details: { matrix: [matrixRow({ actor: 'owner', status: 200, accessible: true })] },
      }),
      rejections: [rejection({
        observed: 'probe status=200 after status=404 bogus status=404',
        controlPassed: true,
        reason: 'Authorization claim rests on a different-body observation without identifier binding; assert a field-bound value.',
        exchangeIds: ['ex-verify-404'],
      })],
    })
    assert.ok(evidence, 'a denied control on the same route must promote the near-miss')
    assert.equal(evidence!.kind, 'near_miss')
    assert.match(evidence!.controlOutcome, /bogus_id_denied_404/)
    assert.equal(evidence!.verifyFailureCode, 'missing_identifier_binding')
    assert.ok(evidence!.verifyFailureReason?.includes('identifier binding'))
    assert.ok(evidence!.evidenceExchangeIds.includes('ex-verify-404'))
    const leads = selectEngineLeads([{ lead: { hypothesis: hypothesis(), probe: signal(), summary: 'x', evidence }, key: 'k', score: 1 }])
    assert.equal(leads.length, 1)
  })

  test('mutating 2xx without a bogus-id control, state delta or same-actor denial is not a lead', () => {
    const evidence = deriveLeadEvidence({
      hypothesis: hypothesis({
        endpoint: { id: 'DELETE:/api/spaces/:projectId', origin, method: 'DELETE', pathTemplate: '/api/spaces/:projectId', params: [], riskScore: 60 },
        method: 'DELETE',
        pathAndQuery: '/api/spaces/{{id}}',
        key: 'authz|spaces',
      }),
      probe: signal({
        anomalies: [{ type: 'unauthorized_access', resourceId: 'space_1', actor: 'other_persona', method: 'DELETE', status: 200, similarityToOwner: 1 }],
        details: {
          matrix: [
            matrixRow({ actor: 'owner', status: 200, accessible: true }),
            matrixRow({ actor: 'other_persona', status: 200, accessible: true }),
          ],
        },
      }),
    })
    assert.equal(evidence, null)
  })

  test('data delta that failed only spec synthesis is promoted with no verifier reason', () => {
    const evidence = deriveLeadEvidence({
      hypothesis: hypothesis({
        endpoint: { id: 'GET:/api/invoices/:invoiceId', origin, method: 'GET', pathTemplate: '/api/invoices/:invoiceId', params: [], riskScore: 64 },
        ownerPersona: 'persona-a',
        otherPersona: 'persona-b',
      }),
      probe: signal({
        anomalies: [{ type: 'unauthorized_access', resourceId: 'inv_1', actor: 'other_persona', method: 'GET', status: 200, similarityToOwner: 0.98 }],
        details: { matrix: [matrixRow({ actor: 'owner', status: 200, accessible: true })] },
      }),
      rejections: [],
    })
    assert.ok(evidence)
    assert.equal(evidence!.kind, 'data_delta')
    assert.equal(evidence!.controlOutcome, 'owner_equivalent_2xx')
    assert.equal(evidence!.verifyFailureReason, null)
  })

  test('non-authz differential anomalies are data-delta leads; status-only is never a near-miss code', () => {
    const evidence = deriveLeadEvidence({
      hypothesis: hypothesis({
        key: 'sqli|search',
        endpoint: { id: 'GET:/api/search', origin, method: 'GET', pathTemplate: '/api/search', params: [{ name: 'q', location: 'query' }], riskScore: 66 },
        probeClass: 'sqli_boolean',
        intent: 'sqli',
        pathAndQuery: '/api/search',
      }),
      probe: signal({
        probeClass: 'sqli_boolean',
        pathAndQuery: '/api/search',
        anomalies: [{ type: 'boolean_differential', style: 'single_quote' }],
      }),
    })
    assert.ok(evidence)
    assert.equal(evidence!.kind, 'data_delta')

    assert.equal(missingEvidenceCode('Authorization claim is status-only: a 2xx status is not a differential.'), 'status_only')
    assert.equal(missingEvidenceCode('Authorization claim has no genuine control-vs-probe differential in the recorded exchanges.'), 'missing_control_differential')
    assert.equal(missingEvidenceCode('Authorization claim rests on a different-body observation without identifier binding.'), 'missing_identifier_binding')
    assert.equal(missingEvidenceCode('nothing actionable'), null)
    assert.deepEqual(bogusIdControlOutcome('probe status=200 bogus status=204'), { status: 204, accepted: true })
    assert.deepEqual(bogusIdControlOutcome('probe status=200 bogus status=404'), { status: 404, accepted: false })
  })

  // ---------------------------------------------------------------------------------------------
  // Dedupe, severity ranking and cap
  // ---------------------------------------------------------------------------------------------

  function candidate(key: string, kind: 'near_miss' | 'denied_control' | 'data_delta', risk = 70, exchange = 'ex-1'): EngineLeadCandidate {
    const evidence = {
      kind,
      verifyFailureReason: null,
      verifyFailureCode: null,
      controlOutcome: 'x',
      evidenceExchangeIds: [exchange],
      candidateProbeClass: 'authz_matrix',
      detail: 'x',
    }
    return {
      lead: { hypothesis: hypothesis({ risk }), probe: signal({ exchangeIds: [exchange] }), summary: 'x', evidence },
      key,
      score: leadCandidateScore(hypothesis({ risk }), evidence),
    }
  }

  test('leads are deduplicated by origin/endpoint/method/mutated-input/class', () => {
    const hypA = hypothesis({ endpoint: { id: 'e', origin, method: 'DELETE', pathTemplate: '/api/invoices/:invoiceId', params: [], riskScore: 70 } })
    const hypB = hypothesis({ endpoint: { id: 'e', origin, method: 'DELETE', pathTemplate: '/api/invoices/:invoiceId', params: [], riskScore: 70 } })
    assert.equal(leadCandidateKey(hypA), leadCandidateKey(hypB))

    const sameRoute = 'same-key'
    const selected = selectEngineLeads([
      candidate(sameRoute, 'data_delta', 70, 'ex-a'),
      candidate(sameRoute, 'denied_control', 70, 'ex-b'),
      candidate(sameRoute, 'data_delta', 90, 'ex-c'),
    ])
    assert.equal(selected.length, 1, 'one key emits one lead')
    assert.equal(selected[0]!.lead.evidence?.kind, 'denied_control', 'the strongest evidence wins the dedupe')
  })

  test('lead emission is capped and severity-ranked', () => {
    const candidates: EngineLeadCandidate[] = []
    const kinds: Array<'near_miss' | 'denied_control' | 'data_delta'> = ['data_delta', 'denied_control', 'near_miss']
    for (let i = 0; i < 9; i += 1) {
      const kind = kinds[i % kinds.length]!
      candidates.push(candidate(`k${i}`, kind, 50 + i))
    }
    const selected = selectEngineLeads(candidates)
    assert.equal(selected.length, 6)
    const rank = { near_miss: 3, denied_control: 2, data_delta: 1 }
    for (let i = 1; i < selected.length; i += 1) {
      const prev = rank[selected[i - 1]!.lead.evidence!.kind]
      const curr = rank[selected[i]!.lead.evidence!.kind]
      assert.ok(prev >= curr, 'higher-evidence leads sort first')
    }

    for (const cap of [1, 2, 6, 12]) {
      assert.equal(selectEngineLeads(candidates, cap).length, Math.min(cap, 9))
    }
  })

  // ---------------------------------------------------------------------------------------------
  // Engine emission + fact payload
  // ---------------------------------------------------------------------------------------------

  function endpoint(over: Partial<EngineEndpoint> & Pick<EngineEndpoint, 'method' | 'pathTemplate'>): EngineEndpoint {
    return { id: `${over.method}:${over.pathTemplate}`, origin, params: [], riskScore: 55, ...over }
  }

  function fakeExchange(req: { origin: string; method: string; pathAndQuery: string; persona?: string }): BrokerExchangeResult {
    const body = req.pathAndQuery.includes('/api/invoices/')
      ? JSON.stringify({ id: 'inv_1', amount: 10, tenant_id: 'f6e944' })
      : JSON.stringify({ id: 'person_1', name: 'Alex', tenant_id: 'f6e944' })
    return {
      origin: req.origin,
      finalOrigin: req.origin,
      redirectOrigins: [],
      method: req.method,
      pathAndQuery: req.pathAndQuery,
      personaHandle: req.persona ?? null,
      status: 200,
      mediaType: 'application/json',
      reqHeaders: {},
      respHeaders: {},
      body,
      bodyPreview: body.slice(0, 200),
      bodyBytes: body.length,
      bodySha256: `sha-${body.length}`,
      durationMs: 2,
      secretMatches: [],
      setCookies: [],
    } as unknown as BrokerExchangeResult
  }

  function engineInput(over: Partial<DeterministicEngineInput>): DeterministicEngineInput {
    const broker = { executeHttp: async (req: { origin: string; method: string; pathAndQuery: string; persona?: string }) => fakeExchange(req) } as unknown as RequestBroker
    return {
      runId: randomUUID(),
      assignmentId: randomUUID(),
      signal: new AbortController().signal,
      endpoints: [],
      personas,
      broker,
      grant: { tier: 2, personas: [], secrets: [], canRead: () => true, audit: () => {} } as unknown as Grant,
      backend: {} as WorkerBackend,
      tier: 2,
      maxRequests: 200,
      maxDurationMs: 20_000,
      onConfirmed: () => 'finding-1',
      ...over,
    }
  }

  test('engine emits a denied-control lead with evidence fields on the emitted object', async () => {
    const leads: EngineLead[] = []
    const report = await runDeterministicEngine(engineInput({
      endpoints: [endpoint({ method: 'GET', pathTemplate: '/api/invoices/:invoiceId', params: [{ name: 'invoiceId', location: 'path' }] })],
      probe: async req => {
        if (req.probeClass !== 'authz_matrix') return signal({ probeClass: req.probeClass, verdict: 'no_signal', anomalies: [], details: {}, exchangeIds: [] })
        return signal({
          pathAndQuery: req.pathAndQuery,
          anomalies: [{ type: 'unauthorized_access', resourceId: 'inv_1', actor: 'other_persona', method: 'GET', status: 200, similarityToOwner: 0.8 }],
          details: {
            matrix: [
              { resourceId: 'inv_1', actor: 'owner', status: 200, accessible: true, bodyBytes: 64 },
              { resourceId: 'inv_1', actor: 'other_persona', status: 200, accessible: true, bodyBytes: 64, similarityToOwner: 0.8 },
              { resourceId: 'inv_1', actor: 'anonymous', status: 403, accessible: false },
            ],
          },
        })
      },
      verify: async () => ({
        verdict: 'dismissed',
        outcome: { confirmed: false, controlPassed: true, observed: 'probe status=200', expected: 'non-owner denied', reason: 'Authorization claim rests on a different-body observation without identifier binding.' },
        exchangeIds: ['ex-read-verify'],
        exchanges: [],
        evidencePayload: {},
        evidenceSha256: 'sha',
      }),
      onLead: lead => { leads.push(lead) },
    }))

    assert.ok(report.leads > 0, 'a genuine read differential emits a lead')
    assert.equal(leads.length, report.leads)
    const lead = leads.find(item => item.hypothesis.endpoint.pathTemplate === '/api/invoices/:invoiceId')
    assert.ok(lead, 'invoice route produced the lead')
    assert.ok(lead!.evidence, 'emitted leads always carry evidence')
    assert.equal(lead!.evidence!.kind, 'denied_control')
    assert.equal(lead!.evidence!.candidateProbeClass, 'authz_matrix')
    assert.ok(lead!.evidence!.evidenceExchangeIds.length > 0)
    assert.match(lead!.evidence!.controlOutcome, /actor_denied_403/)
    assert.ok(lead!.evidence!.verifyFailureReason, 'verifier wording is carried for the dispatcher')
  })

  test('engine emits 0 leads for a non-selective DELETE matrix', async () => {
    const leads: EngineLead[] = []
    const report = await runDeterministicEngine(engineInput({
      endpoints: [endpoint({ method: 'DELETE', pathTemplate: '/api/people/:personId', params: [{ name: 'personId', location: 'path' }] })],
      probe: async req => {
        if (req.probeClass !== 'authz_matrix') return signal({ probeClass: req.probeClass, verdict: 'no_signal', anomalies: [], details: {}, exchangeIds: [] })
        return signal({
          pathAndQuery: req.pathAndQuery,
          anomalies: [{ type: 'unauthorized_access', resourceId: 'person_1', actor: 'other_persona', method: 'DELETE', status: 200, similarityToOwner: 1 }],
          details: {
            matrix: [
              { resourceId: 'person_1', actor: 'owner', status: 200, accessible: true },
              { resourceId: 'person_1', actor: 'other_persona', status: 200, accessible: true },
              { resourceId: 'person_1', actor: 'anonymous', status: 401, accessible: false },
            ],
          },
        })
      },
      verify: async () => ({
        verdict: 'inconclusive',
        outcome: { confirmed: false, controlPassed: false, observed: 'probe status=200 after status=200 bogus status=200', expected: 'the mutation is denied and the protected state is unchanged' },
        exchangeIds: ['ex-delete-verify'],
        exchanges: [],
        evidencePayload: {},
        evidenceSha256: 'sha',
      }),
      onLead: lead => { leads.push(lead) },
    }))

    assert.equal(report.leads, 0, 'the false DELETE observation must not become a lead')
    assert.equal(leads.length, 0)
    assert.ok(report.leadsSuppressed > 0, 'the suppression is observable in the report')
  })

  test('fact payload carries the evidence fields and the dispatcher reads them', () => {
    const fields = detLeadEvidenceFactFields({
      kind: 'near_miss',
      verifyFailureReason: 'Authorization claim rests on a different-body observation without identifier binding.',
      verifyFailureCode: 'missing_identifier_binding',
      controlOutcome: 'bogus_id_denied_404',
      evidenceExchangeIds: ['ex-1', 'ex-2', 'ex-1'],
      candidateProbeClass: 'authz_matrix',
      detail: 'mutating 2xx with a denied bogus-id control',
    })
    assert.equal(fields.verifyFailureReason, 'Authorization claim rests on a different-body observation without identifier binding.')
    assert.equal(fields.verifyFailureCode, 'missing_identifier_binding')
    assert.equal(fields.controlOutcome, 'bogus_id_denied_404')
    assert.equal(fields.candidateProbeClass, 'authz_matrix')
    assert.deepEqual(fields.evidenceExchangeIds, ['ex-1', 'ex-2'])
    assert.equal(fields.leadEvidenceKind, 'near_miss')
    assert.equal(leadEvidenceRiskBonus(fields), 12)

    const leads = detLeadsFromParentFacts([{
      data: {
        kind: 'det_lead',
        probeClass: 'authz_matrix',
        endpoint: '/api/people/:personId',
        method: 'DELETE',
        reason: 'unproven signal',
        ...fields,
      },
    }])
    assert.equal(leads.length, 1)
    assert.equal(leads[0]!.verifyFailureReason, fields.verifyFailureReason)
  })
})
