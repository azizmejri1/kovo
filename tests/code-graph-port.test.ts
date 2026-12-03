import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { test } from 'node:test'
import {
  backfillUnresolvedHandlers,
  CompositeCodeGraph,
  createPolyglotCodeGraph,
  type CodeGraphPort,
} from '../src/server/discovery/graph/code-graph-port.ts'
import { extractProgramGraph } from '../src/server/discovery/graph/program-graph.ts'

const KIT = resolve(import.meta.dirname, '../benchmarks/mechanism-kit/apps')

const TS_FILES = [
  {
    path: 'src/routes/users.ts',
    content: [
      "import { Router } from 'express'",
      'const router = Router()',
      'router.use(requireAuth)',
      "router.get('/users/:id', requireRole('admin'), getUser)",
      "router.post('/users', async (req, res) => res.json(await createUser(req.body)))",
      'export async function getUser(req, res) {',
      '  const user = await loadUser(req.params.id)',
      '  res.json(user)',
      '}',
      'export function loadUser(id: string) {',
      '  return db.find(id)',
      '}',
    ].join('\n'),
  },
  {
    path: 'src/orders/orders.controller.ts',
    content: [
      "@Controller('orders')",
      '@UseGuards(JwtAuthGuard)',
      'export class OrdersController {',
      "  @Get(':id')",
      "  @Roles('admin')",
      "  async findOne(@Param('id') id: string): Promise<Order> {",
      '    return this.service.loadUser(id)',
      '  }',
      '}',
    ].join('\n'),
  },
]

const PY_FILES = [{
  path: 'app/api.py',
  content: [
    'from fastapi import APIRouter, Depends',
    'router = APIRouter(prefix="/items")',
    '',
    '@router.get("/{item_id}")',
    'async def read_item(item_id: int, user=Depends(current_user)):',
    '    return load_item(item_id)',
    '',
    'def load_item(item_id):',
    '    return db.get(item_id)',
    '',
    "@app.route('/admin/reports', methods=['GET', 'POST'])",
    '@login_required',
    'def reports():',
    '    return load_item(1)',
  ].join('\n'),
}]

const GO_FILES = [{
  path: 'internal/server/routes.go',
  content: [
    'package server',
    'import "github.com/gin-gonic/gin"',
    'func Register(r *gin.Engine) {',
    '\tapi := r.Group("/api", AuthRequired())',
    '\tapi.GET("/accounts/:id", RequireTenant(), (*Handler).GetAccount)',
    '\tapi.POST("/accounts", h.CreateAccount)',
    '}',
    'func (h *Handler) GetAccount(c *gin.Context) {',
    '\tacct := h.lookup(c.Param("id"))',
    '\tc.JSON(200, acct)',
    '}',
    'func (h *Handler) CreateAccount(c *gin.Context) {',
    '\th.lookup("x")',
    '}',
  ].join('\n'),
}]

const JAVA_FILES = [{
  path: 'src/main/java/com/acme/InvoiceController.java',
  content: [
    'package com.acme;',
    '@RestController',
    '@RequestMapping("/api/invoices")',
    'public class InvoiceController extends BaseController {',
    '    @GetMapping("/{id}")',
    '    @PreAuthorize("hasRole(\'ADMIN\')")',
    '    public Invoice getInvoice(@PathVariable Long id) {',
    '        return invoiceService.findInvoice(id);',
    '    }',
    '    @PostMapping',
    '    public Invoice create(@RequestBody Invoice body) {',
    '        return invoiceService.save(body);',
    '    }',
    '}',
  ].join('\n'),
}]

function kitGraph(app: string): CodeGraphPort {
  return createPolyglotCodeGraph(resolve(KIT, app))
}

test('TypeScript: Express + NestJS definitions, callers, routes and guard chains', () => {
  const cg = createPolyglotCodeGraph('', { files: TS_FILES })
  assert.deepEqual(cg.findDefinitions('getUser').map(d => [d.file, d.line, d.kind]), [['src/routes/users.ts', 6, 'function']])
  const findOne = cg.findDefinitions('findOne')
  assert.equal(findOne[0]?.container, 'OrdersController')
  assert.deepEqual(cg.findCallers('loadUser').map(c => [c.file, c.line, c.caller]), [
    ['src/orders/orders.controller.ts', 7, 'findOne'],
    ['src/routes/users.ts', 7, 'getUser'],
  ])
  const [express] = cg.resolveRouteHandler('GET /users/42')
  assert.equal(express?.framework, 'express')
  assert.equal(express?.handlerFile, 'src/routes/users.ts')
  assert.equal(express?.handlerLine, 6)
  assert.deepEqual(express?.middleware, ['requireAuth', "requireRole('admin')"])
  const inline = cg.resolveRouteHandler('POST /users')
  assert.equal(inline[0]?.handler, '<inline>')
  assert.equal(inline[0]?.handlerFile, undefined)
  const [nest] = cg.resolveRouteHandler('GET /orders/7')
  assert.equal(nest?.framework, 'nestjs')
  assert.equal(nest?.handlerLine, 6)
  const chain = cg.traceMiddlewareChain('src/orders/orders.controller.ts', 'findOne')
  assert.deepEqual(chain.map(s => [s.name, s.scope, s.kind]), [['JwtAuthGuard', 'class', 'guard'], ["Roles('admin')", 'method', 'guard']])
})

test('Python: FastAPI router prefix + Depends and Flask decorators', () => {
  const cg = createPolyglotCodeGraph('', { files: PY_FILES })
  assert.deepEqual(cg.findDefinitions('load_item').map(d => d.line), [8])
  assert.deepEqual(cg.findCallers('load_item').map(c => [c.line, c.caller]), [[6, 'read_item'], [14, 'reports']])
  const [fast] = cg.resolveRouteHandler('GET /items/3')
  assert.equal(fast?.framework, 'fastapi')
  assert.equal(fast?.handlerLine, 5)
  assert.deepEqual(fast?.middleware, ['Depends(current_user)'])
  assert.deepEqual(cg.resolveRouteHandler('POST /admin/reports').map(r => [r.framework, r.handler]), [['flask', 'reports']])
  const chain = cg.traceMiddlewareChain('app/api.py', 'reports')
  assert.deepEqual(chain.map(s => [s.name, s.kind]), [['login_required', 'guard']])
  assert.deepEqual(cg.traceMiddlewareChain('app/api.py', 'read_item').map(s => [s.name, s.kind]), [['Depends(current_user)', 'dependency']])
})

test('Go: gin groups carry middleware into route handler bindings', () => {
  const cg = createPolyglotCodeGraph('', { files: GO_FILES })
  assert.deepEqual(cg.findDefinitions('GetAccount').map(d => [d.line, d.container, d.kind]), [[8, 'Handler', 'method']])
  assert.deepEqual(cg.findCallers('lookup').map(c => [c.line, c.caller]), [[9, 'GetAccount'], [13, 'CreateAccount']])
  const [get] = cg.resolveRouteHandler('GET /api/accounts/9')
  assert.equal(get?.framework, 'gin')
  assert.equal(get?.handlerLine, 8)
  assert.deepEqual(get?.middleware, ['AuthRequired()', 'RequireTenant()'])
  assert.equal(cg.resolveRouteHandler('POST /api/accounts')[0]?.handler, 'h.CreateAccount')
  assert.equal(cg.resolveRouteHandler('POST /api/accounts')[0]?.handlerLine, 12)
})

test('Java: Spring class/method mappings and @PreAuthorize guards', () => {
  const cg = createPolyglotCodeGraph('', { files: JAVA_FILES })
  assert.deepEqual(cg.findDefinitions('getInvoice').map(d => [d.line, d.container]), [[7, 'InvoiceController']])
  assert.deepEqual(cg.findCallers('findInvoice').map(c => [c.line, c.caller]), [[8, 'getInvoice']])
  const [get] = cg.resolveRouteHandler('GET /api/invoices/5')
  assert.equal(get?.framework, 'spring')
  assert.equal(get?.handler, 'InvoiceController.getInvoice')
  assert.equal(get?.handlerLine, 7)
  assert.deepEqual(get?.middleware, ["PreAuthorize(\"hasRole('ADMIN')\")"])
  assert.equal(cg.resolveRouteHandler('POST /api/invoices')[0]?.handlerLine, 11)
  assert.deepEqual(cg.traceMiddlewareChain(JAVA_FILES[0]!.path, 'create'), [])
})

test('Ruby: railforge routes resolve to controller actions with before_action chains', () => {
  const cg = kitGraph('railforge/vulnerable')
  assert.equal(cg.stats().truncated, false)
  const [destroy] = cg.resolveRouteHandler('DELETE /memberships/12')
  assert.equal(destroy?.framework, 'rails')
  assert.equal(destroy?.handler, 'MembershipsController#destroy')
  assert.equal(destroy?.handlerFile, 'app/controllers/memberships_controller.rb')
  assert.deepEqual(destroy?.middleware, ['authenticate!', 'require_owner!'])
  // `require_owner!` is scoped `only: [:destroy]`, so the role-change action only inherits authentication.
  const roleChain = cg.traceMiddlewareChain('app/controllers/memberships_controller.rb', 'update_role')
  assert.deepEqual(roleChain.map(s => [s.name, s.scope, s.file]), [['authenticate!', 'class', 'app/controllers/application_controller.rb']])
  assert.deepEqual(cg.findDefinitions('current_org').map(d => [d.file, d.container]), [['app/controllers/application_controller.rb', 'ApplicationController']])
  const callers = cg.findCallers('current_org').map(c => `${c.file}:${c.caller}`)
  assert.ok(callers.includes('app/controllers/memberships_controller.rb:update_role'), callers.join(','))
  assert.ok(callers.includes('app/controllers/projects_controller.rb:index'), callers.join(','))
})

test('PHP: laradesk Laravel group middleware binds [Controller::class, method] handlers', () => {
  const cg = kitGraph('laradesk/vulnerable')
  assert.equal(cg.stats().truncated, false)
  assert.ok(cg.stats().languages.includes('php'))
  const [promote] = cg.resolveRouteHandler('POST /members/5/promote')
  assert.equal(promote?.framework, 'laravel')
  assert.equal(promote?.handler, 'MemberController@promote')
  assert.equal(promote?.handlerFile, 'app/Http/Controllers/MemberController.php')
  assert.deepEqual(promote?.middleware, ['auth:sanctum'])
  assert.deepEqual(cg.resolveRouteHandler('MemberController@remove').map(r => [r.method, r.path]), [['DELETE', '/members/:member']])
  assert.equal(cg.findDefinitions('TicketController.move')[0]?.file, 'app/Http/Controllers/TicketController.php')
  assert.ok(cg.findCallers('findOrFail').some(c => c.caller === 'show'))
})

test('TypeScript: edgekit tRPC procedures, GraphQL resolvers and server actions', () => {
  const cg = kitGraph('edgekit/vulnerable')
  assert.equal(cg.stats().truncated, false)
  const [create] = cg.resolveRouteHandler('/trpc/task.create')
  assert.deepEqual([create?.framework, create?.method, create?.handlerFile], ['trpc', 'POST', 'server/trpc.ts'])
  assert.deepEqual(create?.middleware, ['protectedProcedure'])
  assert.equal(cg.resolveRouteHandler('GET /trpc/project.list').length, 1)
  const [node] = cg.resolveRouteHandler('/graphql#Query.node')
  assert.equal(node?.handler, 'resolveNode')
  assert.equal(node?.handlerFile, 'server/graphql.ts')
  const [action] = cg.resolveRouteHandler('changeMemberRole')
  assert.deepEqual([action?.framework, action?.path, action?.handlerFile], ['next-action', 'action:changeMemberRole', 'server/actions.ts'])
})

test('mechanism-kit: whole-kit index covers Ruby, PHP and TS without truncation', () => {
  const cg = createPolyglotCodeGraph(KIT)
  const stats = cg.stats()
  assert.equal(stats.truncated, false)
  assert.deepEqual(stats.languages, ['php', 'ruby', 'typescript'])
  assert.ok(stats.filesIndexed >= 50, `filesIndexed=${stats.filesIndexed}`)
  assert.ok(stats.symbolsIndexed > 100, `symbolsIndexed=${stats.symbolsIndexed}`)
  // Deterministic across rebuilds.
  assert.deepEqual(createPolyglotCodeGraph(KIT).resolveRouteHandler('GET /projects/1'), cg.resolveRouteHandler('GET /projects/1'))
})

test('bounded walk reports truncation when caps are hit', () => {
  const cg = createPolyglotCodeGraph(KIT, { maxFiles: 3 })
  assert.equal(cg.stats().filesIndexed, 3)
  assert.equal(cg.stats().truncated, true)
})

test('CompositeCodeGraph: external adapter wins priority, built-in fills gaps, duplicates collapse', () => {
  const builtin = createPolyglotCodeGraph('', { files: TS_FILES })
  const external: CodeGraphPort = {
    findDefinitions: symbol => symbol === 'getUser'
      ? [{ symbol, kind: 'function', language: 'typescript', file: 'src/routes/users.ts', line: 6 }, { symbol, kind: 'function', language: 'typescript', file: 'gen/lsp.ts', line: 1 }]
      : [],
    findCallers: () => { throw new Error('adapter offline') },
    resolveRouteHandler: () => [],
    traceMiddlewareChain: () => [{ name: 'lspGuard', kind: 'guard', scope: 'route', file: 'gen/lsp.ts', line: 2 }],
    stats: () => ({ filesIndexed: 900, symbolsIndexed: 5000, languages: ['go'], truncated: false }),
  }
  const composite = new CompositeCodeGraph({ external, builtin })
  assert.deepEqual(composite.findDefinitions('getUser').map(d => `${d.file}:${d.line}`), ['src/routes/users.ts:6', 'gen/lsp.ts:1'])
  assert.deepEqual(composite.findDefinitions('getUser', { limit: 1 }).map(d => d.file), ['src/routes/users.ts'])
  assert.equal(composite.findCallers('loadUser').length, 2)
  assert.deepEqual(composite.traceMiddlewareChain('src/orders/orders.controller.ts', 'findOne').map(s => s.name), ['lspGuard', 'JwtAuthGuard', "Roles('admin')"])
  assert.equal(composite.resolveRouteHandler('GET /users/1')[0]?.handlerLine, 6)
  const stats = composite.stats()
  assert.deepEqual([stats.filesIndexed, stats.languages, stats.adapterErrors], [900, ['go', 'typescript'], 1])
  const viaFactory = createPolyglotCodeGraph('', { files: TS_FILES, external })
  assert.ok(viaFactory instanceof CompositeCodeGraph)
})

test('Program Graph backfills handler locations only for unbound, unambiguous handlers', () => {
  const graph = {
    routes: [
      { id: 'r1', handler: 'ProjectsController#show', file: 'config/routes.rb' },
      { id: 'r2', handler: 'bound', file: 'a.ts' },
      { id: 'r3', handler: 'dup', file: 'routes.ts' },
    ] as Array<{ id: string; handler: string; file: string; handlerFile?: string; handlerLine?: number }>,
    edges: [{ fromId: 'r2', kind: 'route_handler' }],
  }
  const files = [
    { path: 'app/controllers/projects_controller.rb', content: 'class ProjectsController < ApplicationController\n  def show\n  end\nend\n' },
    { path: 'a.ts', content: 'export function bound() {}\n' },
    { path: 'x.py', content: 'def dup():\n    pass\n' },
    { path: 'y.py', content: 'def dup():\n    pass\n' },
  ]
  backfillUnresolvedHandlers(graph, files)
  assert.deepEqual(graph.routes.map(r => [r.handlerFile, r.handlerLine]), [
    ['app/controllers/projects_controller.rb', 2], [undefined, undefined], [undefined, undefined],
  ])
})

test('Program Graph wiring: Rails `ctrl#action` routes gain controller handler locations', () => {
  const root = resolve(KIT, 'railforge/vulnerable')
  const files = ['config/routes.rb', 'app/controllers/application_controller.rb', 'app/controllers/memberships_controller.rb']
    .map(path => ({ path, content: readFileSync(resolve(root, path), 'utf8') }))
  const pg = extractProgramGraph({ files })
  const destroy = pg.routes.find(r => r.method === 'DELETE' && r.path === '/memberships/:id')
  assert.equal(destroy?.handler, 'memberships#destroy')
  assert.equal(destroy?.handlerFile, 'app/controllers/memberships_controller.rb')
  assert.equal(destroy?.handlerLine, 22)
  // Routes whose controller is absent stay unresolved rather than guessing a same-named action elsewhere.
  assert.equal(pg.routes.find(r => r.handler === 'projects#index')?.handlerFile, undefined)
})

test('adversarial long lines index in bounded time', () => {
  const nasty = [
    'a '.repeat(2048), ')'.repeat(4096), '@a('.repeat(1300), `x = "${'\\"'.repeat(1500)}`, 'Route::get(' + "'/".repeat(2000),
    'def ' + 'a!'.repeat(2000), 'r.GET("/x", ' + 'f('.repeat(2000), 'before_action ' + ':a, '.repeat(1000), 'public ' + 'List<'.repeat(1000),
  ]
  const files = (['ts', 'py', 'rb', 'go', 'php', 'java'] as const).map(ext => ({ path: `src/x.${ext}`, content: Array(8).fill(nasty).flat().join('\n') }))
  const started = performance.now()
  const cg = createPolyglotCodeGraph('', { files })
  cg.resolveRouteHandler('GET /x')
  assert.ok(performance.now() - started < 4000, `took ${Math.round(performance.now() - started)}ms`)
  assert.equal(cg.stats().filesIndexed, 6)
})

test('framework breadth: Next app router, Django, chi/echo/net-http, Rails resources, Laravel resources', () => {
  const files = [
    { path: 'app/api/orgs/[orgId]/route.ts', content: 'export async function GET(req: Request) {\n  return Response.json({})\n}\n' },
    { path: 'shop/urls.py', content: "urlpatterns = [\n    path('orders/<int:pk>/', views.order_detail),\n]\n" },
    { path: 'shop/views.py', content: '@login_required\ndef order_detail(request, pk):\n    return None\n' },
    { path: 'cmd/chi.go', content: 'import "github.com/go-chi/chi/v5"\nfunc routes(r chi.Router) {\n\tr.With(AdminOnly).Get("/admin/stats", stats)\n}\nfunc stats(w http.ResponseWriter, r *http.Request) {}\n' },
    { path: 'cmd/echo.go', content: 'import "github.com/labstack/echo/v4"\nfunc routes(e *echo.Echo) {\n\te.GET("/me", me, RequireLogin)\n}\nfunc me(c echo.Context) error { return nil }\n' },
    { path: 'cmd/std.go', content: 'func main() {\n\tmux.HandleFunc("DELETE /files/{id}", requireAuth(http.HandlerFunc(deleteFile)))\n}\nfunc deleteFile(w http.ResponseWriter, r *http.Request) {}\n' },
    { path: 'config/routes.rb', content: 'Rails.application.routes.draw do\n  namespace :admin do\n    resources :users, only: [:index, :destroy]\n  end\nend\n' },
    { path: 'app/controllers/admin/users_controller.rb', content: 'class UsersController < AdminController\n  skip_before_action :audit\n  def index\n  end\n  def destroy\n  end\nend\n' },
    { path: 'app/controllers/admin_controller.rb', content: 'class AdminController < ApplicationController\n  before_action :require_admin!\n  before_action :audit, except: [:index]\nend\n' },
    { path: 'routes/web.php', content: "<?php\nRoute::prefix('v2')->middleware(['auth'])->group(function () {\n    Route::apiResource('posts', PostController::class);\n});\n" },
    { path: 'app/Http/Controllers/PostController.php', content: "<?php\nclass PostController extends Controller\n{\n    public function __construct()\n    {\n        $this->middleware('can:manage')->only(['destroy']);\n    }\n    public function destroy($id) {}\n    public function index() {}\n}\n" },
  ]
  const cg = createPolyglotCodeGraph('', { files })
  const one = (hint: string) => cg.resolveRouteHandler(hint).map(r => [r.framework, r.handler, r.handlerFile, r.middleware])
  assert.deepEqual(one('GET /api/orgs/o1'), [['nextjs', 'GET', 'app/api/orgs/[orgId]/route.ts', []]])
  assert.deepEqual(one('GET /orders/3'), [['django', 'views.order_detail', 'shop/views.py', ['login_required']]])
  assert.deepEqual(one('GET /admin/stats'), [['chi', 'stats', 'cmd/chi.go', ['AdminOnly']]])
  assert.deepEqual(one('GET /me'), [['echo', 'me', 'cmd/echo.go', ['RequireLogin']]])
  assert.deepEqual(one('DELETE /files/7'), [['net/http', 'deleteFile', 'cmd/std.go', ['requireAuth']]])
  assert.deepEqual(one('DELETE /admin/users/1'), [['rails', 'Admin::UsersController#destroy', 'app/controllers/admin/users_controller.rb', ['require_admin!']]])
  assert.deepEqual(one('GET /admin/users'), [['rails', 'Admin::UsersController#index', 'app/controllers/admin/users_controller.rb', ['require_admin!']]])
  assert.equal(cg.resolveRouteHandler('POST /admin/users').length, 0)
  assert.deepEqual(one('DELETE /v2/posts/9'), [['laravel', 'PostController@destroy', 'app/Http/Controllers/PostController.php', ['auth', 'can:manage']]])
  assert.deepEqual(one('GET /v2/posts'), [['laravel', 'PostController@index', 'app/Http/Controllers/PostController.php', ['auth']]])
})
