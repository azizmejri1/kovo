/**
 * Polyglot sink families + `missing_authentication` for the SinkHypothesisCompiler: synthetic Java (JAX-RS + Velocity
 * templates), Rails (route table -> controller action -> service class lineage), Hono construction chains and Next.js
 * safe-action Server Actions, each paired with a clean twin that must bind zero hypotheses of the family under test.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import ts from 'typescript'
import {
  compileSinkHypotheses,
  type CompiledSinkReport,
} from '../src/server/discovery/audit/sink-hypothesis-compiler.ts'
import { buildSinkCallGraph } from '../src/server/discovery/audit/sink-callgraph-binder.ts'
import {
  buildSinkEntryIndex,
  nonIdentityGuardLabels,
  resolveEntryHandler,
} from '../src/server/discovery/audit/sink-entry-index.ts'
import { staticEarlyBypass } from '../src/server/discovery/audit/middleware-path-bypass.ts'
import { templateSites } from '../src/server/discovery/audit/sink-polyglot-families.ts'
import { extractRouteGuardIR } from '../src/server/discovery/route-ir/index.ts'
import type { RouteGuardIRRecord } from '../src/server/discovery/route-ir/types.ts'

const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})

function repo(files: Readonly<Record<string, string>>): string {
  const root = mkdtempSync(join(tmpdir(), 'sink-polyglot-'))
  roots.push(root)
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}
function compile(files: Readonly<Record<string, string>>): {
  readonly ir: readonly RouteGuardIRRecord[]
  readonly report: CompiledSinkReport
} {
  const root = repo(files)
  const ir = extractRouteGuardIR({ root }).records
  return { ir, report: compileSinkHypotheses({ repoDir: root, routeIr: ir }) }
}
const ofKind = (r: CompiledSinkReport, kind: string) => r.hypotheses.filter(h => h.kind === kind)

const JAVA_RESOURCE = (render: string, search: string): string => `package org.acme.rest;

@Path("/items/{space}")
public class ItemResource {
    @POST
    @Path("/render")
    public String render(@PathParam("space") String space, @FormParam("expr") String expr) {
        StringWriter out = new StringWriter();
${render}
        return out.toString();
    }

    @GET
    @Path("/search")
    public List<Item> search(@QueryParam("q") String q) {
${search}
    }
}
`
const JAVA_VULN = {
  'src/main/java/org/acme/rest/ItemResource.java': JAVA_RESOURCE(
    '        engine.evaluate(context, out, "render", expr);',
    `        String hql = "select i from Item i where i.name = '" + q + "'";
        return store.createQuery(hql).list();`,
  ),
  'src/main/resources/templates/preview.vm': `#set ($content = $request.getParameter('content'))
#evaluate($content)
`,
  'src/main/resources/Main/Search.xml': `<doc><content>{{velocity}}
#set ($text = $request.get('text'))
#set ($rows = $services.query.hql("where doc.title like '%$text%'").execute())
Results for $request.text
{{/velocity}}</content></doc>
`,
}
const JAVA_CLEAN = {
  'src/main/java/org/acme/rest/ItemResource.java': JAVA_RESOURCE(
    '        out.write(escaper.html(expr));',
    `        return store.createQuery("select i from Item i where i.name = :q").setParameter("q", q).list();`,
  ),
  'src/main/resources/templates/preview.vm': `#set ($content = $request.getParameter('content'))
<p>$escapetool.xml($content)</p>
`,
  'src/main/resources/Main/Search.xml': `<doc><content>{{velocity}}
#set ($text = $request.get('text'))
#set ($rows = $services.query.hql('where doc.title like :t').bindValue('t', $text).execute())
Results for $escapetool.xml($request.text)
{{/velocity}}</content></doc>
`,
  'pom.xml': '<project><artifactId>items</artifactId></project>\n',
}

const RAILS_ROUTES = `Rails.application.routes.draw do
  namespace :api do
    post 'reports/search', to: 'reports#search'
    post 'reports/archive', to: 'reports#archive'
    post 'reports/hooks', to: 'hooks#receive'
    post 'reports/missing', to: 'reports#missing'
  end
end
`
const railsRepo = (filter: string): Record<string, string> => ({
  'config/routes.rb': RAILS_ROUTES,
  'app/controllers/application_controller.rb': `class ApplicationController < ActionController::Base
  before_action :authenticate_user!
end
`,
  'app/controllers/api/base_controller.rb': `class Api::BaseController < ApplicationController
end
`,
  'app/controllers/api/reports_controller.rb': `class Api::ReportsController < Api::BaseController
  def search
    rows = Reports::FilterService.new(params.permit!, current_user).perform
    render json: rows
  end

  def archive
    Report.where(id: params[:id]).update_all(archived: true)
    head :ok
  end
end
`,
  'app/controllers/api/hooks_controller.rb': `class Api::HooksController < Api::BaseController
  skip_before_action :authenticate_user!

  def receive
    Report.create!(payload: params[:payload])
    head :ok
  end
end
`,
  'app/services/filter_service.rb': `class FilterService
  def initialize(params, user)
    @params = params
    @user = user
  end

  def query_builder
    base_relation.where(@query_string, @filter_values)
  end
${filter}
end
`,
  'app/services/reports/filter_service.rb': `class Reports::FilterService < FilterService
  def perform
    @query_string = build_condition(@params[:filters])
    query_builder
  end
end
`,
})
const RAILS_VULN = railsRepo(`
  def build_condition(filter)
    value = filter[:values][0]
    "#{filter[:attribute_key]} > '#{value}'"
  end`)
const RAILS_CLEAN = railsRepo(`
  def build_condition(filter)
    @filter_values = { value_0: filter[:values][0] }
    "reports.score > :value_#{filter[:index].to_i}"
  end`)

const HONO = (files: string): Record<string, string> => ({
  'package.json': JSON.stringify({ name: 'svc', dependencies: { hono: '*' } }),
  'server/db.ts': 'export const db: any = {}\n',
  'server/auth.ts':
    'export const requireAuth: any = async (c: any, next: any) => { if (!c.get("user")) return c.json({}, 401); await next() }\n',
  'server/files.ts': files,
  'server/app.ts': `import { Hono } from 'hono'
import { filesRouter } from './files'
const app = new Hono()
app.route('/api/files', filesRouter)
export default app
`,
})
const HONO_UNGUARDED = HONO(`import { Hono } from 'hono'
import { sValidator } from '@hono/standard-validator'
import { db } from './db'
export const filesRouter = new Hono()
  .post(
    '/upload-pdf',
    sValidator('form', ZUploadRequest),
    async (c) => {
      const body = await c.req.parseBody()
      return c.json(await db.file.create({ data: { name: body.name } }))
    },
  )
  .get('/list', async (c) => c.json(await db.file.findMany()))
`)
const HONO_GUARDED = HONO(`import { Hono } from 'hono'
import { sValidator } from '@hono/standard-validator'
import { db } from './db'
import { requireAuth } from './auth'
export const filesRouter = new Hono()
  .use(requireAuth)
  .post(
    '/upload-pdf',
    sValidator('form', ZUploadRequest),
    async (c) => {
      const body = await c.req.parseBody()
      return c.json(await db.file.create({ data: { name: body.name } }))
    },
  )
`)

const ACTION = (where: string): Record<string, string> => ({
  'package.json': JSON.stringify({ name: 'web' }),
  'app/lib/safe-action.ts':
    'export const authenticatedActionClient: any = {}\nexport const prisma: any = {}\n',
  'app/(app)/items/[itemId]/summary/actions.ts': `'use server'
import { z } from 'zod'
import { authenticatedActionClient, prisma } from '../../../../lib/safe-action'
const ZResetItem = z.object({ itemId: z.string() })
export const resetItemAction = authenticatedActionClient
  .inputSchema(ZResetItem)
  .action(async ({ ctx, parsedInput }) => {
    await prisma.response.deleteMany({ where: ${where} })
    return { ok: true }
  })
`,
})

describe('route IR: JAX-RS resources, Rails handler lines, Hono construction chains', () => {
  it('extracts JAX-RS @Path + verb annotations with class prefixes and parameter slots', () => {
    const { ir } = compile(JAVA_VULN)
    const render = ir.find(r => r.opKey === 'http:POST /items/:space/render')
    assert.ok(render, 'JAX-RS POST resource method extracted')
    assert.equal(render.framework, 'jaxrs')
    assert.deepEqual(render.paramSlots.map(s => `${s.location}:${s.name}`).sort(), [
      'body:expr',
      'path:space',
    ])
    assert.ok(ir.some(r => r.opKey === 'http:GET /items/:space/search'))
  })

  it('locates the Rails controller#action body and inherits guards through qualified superclasses', () => {
    const { ir } = compile(RAILS_VULN)
    const search = ir.find(r => r.opKey === 'http:POST /api/reports/search')
    assert.ok(search?.handler, 'routes.rb verb carries its resolved action location')
    assert.equal(search.handler.file, 'app/controllers/api/reports_controller.rb')
    assert.equal(search.handler.line, 2)
    assert.deepEqual(search.guardChain, ['authenticate_user!'])
    const hooks = ir.find(r => r.opKey === 'http:POST /api/reports/hooks')
    assert.deepEqual(hooks?.guardChain, [], 'skip_before_action removes the inherited guard')
    const missing = ir.find(r => r.opKey === 'http:POST /api/reports/missing')
    assert.equal(missing?.handler, undefined, 'an undefined action has no handler location')
  })

  it('binds Hono construction-chain routes under their .route() mount prefix', () => {
    const { ir, report } = compile(HONO_UNGUARDED)
    const upload = ir.find(r => r.opKey === 'http:POST /api/files/upload-pdf')
    assert.ok(upload, 'POST /api/files/upload-pdf extracted from new Hono().post(...)')
    assert.equal(upload.framework, 'hono')
    assert.equal(upload.provenance, 'proven')
    assert.ok(ir.some(r => r.opKey === 'http:GET /api/files/list'))
    assert.equal(report.unresolvedEntrypoints, 0, 'multi-line chain links resolve to their handler')
  })
})

describe('sink compiler: polyglot dynamic SQL + expression evaluation', () => {
  it('binds JAX-RS eval + concatenated HQL and Velocity template eval / query / raw macro output', () => {
    const { report } = compile(JAVA_VULN)
    const evals = ofKind(report, 'template_expression_eval')
    const queries = ofKind(report, 'dynamic_sql_query')
    assert.ok(
      evals.some(h => h.file.endsWith('ItemResource.java') && h.unboundParams.includes('expr')),
      'caller expr reaching an evaluator',
    )
    assert.ok(evals.some(h => h.file.endsWith('preview.vm') && h.entrypointKind === 'template'))
    assert.ok(evals.some(h => h.file.endsWith('Search.xml') && h.summary.includes('macro output')))
    assert.ok(
      queries.some(h => h.file.endsWith('ItemResource.java') && h.unboundParams.includes('q')),
    )
    assert.ok(queries.some(h => h.file.endsWith('Search.xml')))
    assert.ok(evals.every(h => h.suggestedOracle === 'compute_expr'))
    assert.ok(queries.every(h => h.suggestedOracle === 'sqli_boolean'))
    assert.ok(report.templateEntrypoints >= 2)
    assert.ok(report.entrypoints >= 2, 'polyglot entrypoints are counted')
  })

  it('binds nothing on the escaped / parameterized Java + template twin', () => {
    const { report } = compile(JAVA_CLEAN)
    assert.deepEqual(ofKind(report, 'template_expression_eval'), [])
    assert.deepEqual(ofKind(report, 'dynamic_sql_query'), [])
  })

  it('binds a Rails service SQL fragment reached through the controller -> service -> base lineage', () => {
    const { report } = compile(RAILS_VULN)
    const sql = ofKind(report, 'dynamic_sql_query')
    assert.ok(sql.length >= 1, 'interpolated SQL fragment bound')
    const hit = sql.find(h => h.file === 'app/services/filter_service.rb')
    assert.ok(hit, 'the fragment lives in the inherited base service')
    assert.equal(hit.hops, 1)
    assert.equal(hit.entrypointFile, 'config/routes.rb')
    assert.ok(hit.unboundParams.includes('value'))
  })

  it('binds no SQL hypothesis on the bound-placeholder Rails twin', () => {
    assert.deepEqual(ofKind(compile(RAILS_CLEAN).report, 'dynamic_sql_query'), [])
  })

  it('templateSites ignores comments, call arguments and plain XML documents', () => {
    const doc = `{{velocity}}
## $request.x in a comment
#if ($request.mode == 'a')
$response.sendRedirect($request.target)
#end
{{/velocity}}`
    assert.deepEqual(templateSites('Main/Page.xml', doc), [])
    assert.deepEqual(templateSites('pom.xml', '<project>$request.x</project>'), [])
  })
})

describe('sink compiler: missing_authentication (CWE-306)', () => {
  it('binds an unguarded Hono mutation (validator middleware is not identity evidence)', () => {
    const auth = ofKind(compile(HONO_UNGUARDED).report, 'missing_authentication')
    assert.equal(auth.length, 1)
    assert.equal(auth[0]!.operationKey, 'http:POST /api/files/upload-pdf')
    assert.equal(auth[0]!.suggestedOracle, 'missing_authentication')
  })

  it('does not bind when authentication middleware guards the chain', () => {
    assert.deepEqual(ofKind(compile(HONO_GUARDED).report, 'missing_authentication'), [])
  })

  it('binds only the Rails action that skips the inherited guard (sibling divergence)', () => {
    const auth = ofKind(compile(RAILS_VULN).report, 'missing_authentication')
    assert.deepEqual(
      auth.map(h => h.operationKey),
      ['http:POST /api/reports/hooks'],
    )
    assert.equal(auth[0]!.file, 'app/controllers/api/hooks_controller.rb')
  })
})

describe('sink compiler: destructive safe-action Server Actions', () => {
  it('binds a tenant-scope hypothesis for a bulk delete keyed by a caller id', () => {
    const { report } = compile(ACTION('{ itemId: parsedInput.itemId }'))
    const hit = ofKind(report, 'unscoped_orm_access')
    assert.equal(hit.length, 1)
    assert.equal(hit[0]!.entrypointKind, 'server_action')
    assert.deepEqual(hit[0]!.unboundParams, ['itemId'])
  })

  it('binds nothing when the bulk delete carries a tenant predicate', () => {
    const { report } = compile(
      ACTION('{ itemId: parsedInput.itemId, organizationId: ctx.organizationId }'),
    )
    assert.deepEqual(ofKind(report, 'unscoped_orm_access'), [])
  })
})

/** Hono app with global non-identity plumbing (`hono/csrf` + a 429 rate limiter); `routes` is the uploads router body. */
const HONO_PLUMBED = (
  routes: string,
  extra: Readonly<Record<string, string>> = {},
): Record<string, string> => ({
  'package.json': JSON.stringify({ name: 'api' }),
  'server/db.ts': 'export const db: any = {}\n',
  'server/schemas.ts': `import { z } from 'zod'
export const ZUploadSchema = z.object({ file: z.instanceof(File), title: z.string().optional() })
`,
  'server/middleware.ts': `import { createMiddleware } from 'hono/factory'
import { HTTPException } from 'hono/http-exception'
export const appContext = createMiddleware(async (c, next) => {
  c.set('requestMetadata', { ip: c.req.header('x-forwarded-for') ?? '' })
  await next()
})
export const csrfMiddleware = createMiddleware(async (c, next) => {
  if (c.req.method !== 'GET' && !c.req.header('origin')) throw new HTTPException(403)
  await next()
})
const hits = new Map<string, number>()
export const rateLimitMiddleware = createMiddleware(async (c, next) => {
  const key = c.req.header('x-forwarded-for') ?? ''
  const n = (hits.get(key) ?? 0) + 1
  hits.set(key, n)
  if (n > 100) return c.json({ error: 'Too many requests' }, 429)
  await next()
})
export const loadSession = createMiddleware(async (c, next) => {
  c.set('session', await getSession(c))
  await next()
})
export const requireAuth = createMiddleware(async (c, next) => {
  if (!c.req.header('authorization')) return c.json({ error: 'Unauthorized' }, 401)
  await next()
})
export async function resolveUserId(c: any): Promise<string | null> {
  return c.req.header('authorization') ?? null
}
export async function getSession(c: any) {
  const token = c.req.header('authorization')
  if (!token) throw new HTTPException(401, { message: 'Unauthorized' })
  return { user: { id: token } }
}
`,
  'server/uploads.ts': `import { Hono } from 'hono'
import { sValidator } from '@hono/standard-validator'
import { db } from './db'
import { ZUploadSchema } from './schemas'
import { getSession, requireAuth, resolveUserId } from './middleware'
export const uploadsRouter = new Hono()
${routes}
  .get('/items/:id', requireAuth, async (c) => c.json(await db.document.findFirst({ where: { id: c.req.param('id') } })))
`,
  'server/app.ts': `import { Hono } from 'hono'
import { contextStorage } from 'hono/context-storage'
import { csrf } from 'hono/csrf'
import { requestId } from 'hono/request-id'
import { appContext, csrfMiddleware, loadSession, rateLimitMiddleware } from './middleware'
import { uploadsRouter } from './uploads'
const app = new Hono()
app.use(contextStorage())
app.use(appContext)
app.use('*', requestId())
app.use('*', async (c, next) => {
  const started = Date.now()
  await next()
  console.log(c.req.method, c.req.path, Date.now() - started)
})
app.use('/api/*', csrf())
app.use('/api/*', rateLimitMiddleware)
app.route('/api/uploads', uploadsRouter)
export default app
`,
  ...extra,
})
const UPLOAD = (
  body: string,
): string => `  .post('/pdf', sValidator('form', ZUploadSchema), async (c) => {
${body}
    const { file } = c.req.valid('form')
    const row = await db.document.create({ data: { name: file.name } })
    return c.json({ id: row.id })
  })`
const HONO_PLUMBED_VULN = HONO_PLUMBED(UPLOAD(''))

describe('sink compiler: missing_authentication through non-identity Hono plumbing', () => {
  it('binds the upload behind global plumbing with request shape, schema fields and a guarded sibling', () => {
    const { ir, report } = compile(HONO_PLUMBED_VULN)
    const rec = ir.find(r => r.opKey === 'http:POST /api/uploads/pdf')
    assert.ok(rec, 'POST /api/uploads/pdf extracted')
    assert.equal(
      rec.guardOrigins?.length,
      rec.guardChain.length,
      'guard origins parallel the chain',
    )
    assert.ok(rec.paramSlots.some(s => s.name === 'file' && s.location === 'body'))
    assert.ok(
      rec.guardOrigins?.some(o => o.inlinePassthrough === true && o.label.startsWith('inline@L')),
      'the inline logger is marked a syntactic passthrough',
    )
    const auth = ofKind(report, 'missing_authentication')
    assert.deepEqual(
      auth.map(h => h.operationKey),
      ['http:POST /api/uploads/pdf'],
    )
    const h = auth[0]!
    assert.ok(h.unboundParams.includes('file'), `unbound ${h.unboundParams.join(',')}`)
    assert.ok(h.unboundParams.includes('title'), 'validator schema fields merge into unboundParams')
    assert.ok(h.requestShapeHint?.includes('multipart/form-data'), String(h.requestShapeHint))
    assert.ok(h.requestShapeHint?.includes('file field(s): file'), String(h.requestShapeHint))
    assert.ok(h.requestShapeHint?.includes('Origin: <origin:0>'), String(h.requestShapeHint))
    assert.equal(h.guardedSibling, 'GET /api/uploads/items/:id')
  })

  it('binds nothing when the handler body denies via a 401 identity lookup (clean twin A)', () => {
    const body = `    const userId = await resolveUserId(c)
    if (!userId) return c.json({ error: 'Unauthorized' }, 401)`
    assert.deepEqual(
      ofKind(compile(HONO_PLUMBED(UPLOAD(body))).report, 'missing_authentication'),
      [],
    )
  })

  it('binds nothing when a first-hop principal helper throws (clean twin B)', () => {
    const body = '    const { user } = await getSession(c)\n    void user'
    assert.deepEqual(
      ofKind(compile(HONO_PLUMBED(UPLOAD(body))).report, 'missing_authentication'),
      [],
    )
  })

  it('binds nothing when a real auth middleware returning 401 guards the mount (clean twin C)', () => {
    const files = HONO_PLUMBED_VULN
    const guarded = {
      ...files,
      'server/app.ts': files['server/app.ts']!.replace(
        'import { appContext,',
        'import { requireAuth, appContext,',
      ).replace(
        "app.route('/api/uploads'",
        "app.use('/api/*', requireAuth)\napp.route('/api/uploads'",
      ),
    }
    assert.deepEqual(ofKind(compile(guarded).report, 'missing_authentication'), [])
  })

  /** HONO_PLUMBED_VULN with `app.ts` rewritten by `edit`. */
  const withApp = (edit: (app: string) => string): Record<string, string> => ({
    ...HONO_PLUMBED_VULN,
    'server/app.ts': edit(HONO_PLUMBED_VULN['server/app.ts']!),
  })

  it('keeps a hand-rolled CSRF middleware that throws 403 as an identity guard (fail-closed, clean twin D)', () => {
    const files = withApp(app =>
      app.replace("app.use('/api/*', csrf())", "app.use('/api/*', csrfMiddleware)"),
    )
    assert.deepEqual(ofKind(compile(files).report, 'missing_authentication'), [])
  })

  it('keeps a next()-calling middleware whose first-hop callee throws as an identity guard (clean twin E)', () => {
    const files = withApp(app =>
      app.replace(
        "app.route('/api/uploads'",
        "app.use('/api/*', loadSession)\napp.route('/api/uploads'",
      ),
    )
    assert.deepEqual(ofKind(compile(files).report, 'missing_authentication'), [])
  })

  it('treats a 429-returning rate limiter as passthrough plumbing (the upload still binds)', () => {
    const { ir, report } = compile(HONO_PLUMBED_VULN)
    const rec = ir.find(r => r.opKey === 'http:POST /api/uploads/pdf')
    assert.ok(rec?.guardChain.includes('rateLimitMiddleware'), String(rec?.guardChain.join(',')))
    assert.deepEqual(
      ofKind(report, 'missing_authentication').map(h => h.operationKey),
      ['http:POST /api/uploads/pdf'],
    )
  })

  it('never suppresses by path words: an open login-shaped mutation binds like any other', () => {
    const extra = {
      'server/public.ts': `import { Hono } from 'hono'
import { db } from './db'
export const publicRouter = new Hono()
  .post('/auth/login', async (c) => c.json(await db.session.create({ data: await c.req.json() })))
`,
    }
    const { 'server/uploads.ts': _uploads, ...files } = HONO_PLUMBED(UPLOAD(''), extra)
    files['server/app.ts'] = files['server/app.ts']!.replace(
      "import { uploadsRouter } from './uploads'",
      "import { publicRouter } from './public'",
    ).replace("app.route('/api/uploads', uploadsRouter)", "app.route('/api', publicRouter)")
    const auth = ofKind(compile(files).report, 'missing_authentication')
    assert.deepEqual(
      auth.map(h => h.operationKey),
      ['http:POST /api/auth/login'],
    )
    assert.equal(auth[0]!.guardedSibling, undefined, 'no guarded route shares the namespace')
  })

  it('anchors identifier-rooted chain links on their own lines and handlers', () => {
    const root = repo({
      'package.json': JSON.stringify({ name: 'api' }),
      'server/handlers.ts': `export async function h1(c: any) { return c.text('a') }
export async function h2(c: any) { return c.text('b') }
export async function h3(c: any) { return c.text('c') }
`,
      'server/app.ts': `import { Hono } from 'hono'
import { h1, h2, h3 } from './handlers'
const app = new Hono()
app
  .all('/a', h1)
  .all('/b', h2)
  .all('/c', h3)
export default app
`,
    })
    const ir = extractRouteGuardIR({ root }).records.filter(r => r.sourceFile.endsWith('app.ts'))
    const lines = new Map(ir.map(r => [r.pathTemplate, r.line]))
    assert.deepEqual([lines.get('/a'), lines.get('/b'), lines.get('/c')], [5, 6, 7])
    const index = buildSinkEntryIndex({ repoDir: root, routeIr: ir })
    const g = buildSinkCallGraph(root, index.files)
    const names = index.routeIr.map(r => {
      const h = resolveEntryHandler(g, r.sourceFile, r.line)
      return `${r.pathTemplate}=${h.kind === 'handler' ? h.name : h.kind}`
    })
    assert.deepEqual(names.sort(), ['/a=h1', '/b=h2', '/c=h3'])
  })
})

/** Global page-only middlewares that hand non-page paths straight to `next()` (Hono SSR app shape). */
const HONO_PAGE_ONLY = (authMw: string, extraUse = ''): Record<string, string> => ({
  'package.json': JSON.stringify({ name: 'web' }),
  'server/db.ts': 'export const db: any = {}\n',
  'server/paths.ts': 'export const nonPagePathRegex = /^(\\/api\\/|\\/assets\\/|\\/__manifest)/\n',
  'server/security-headers.ts': `import { createMiddleware } from 'hono/factory'
type HonoEnv = { Variables: { nonce: string } }
const NON_PAGE_PATH_REGEX = /^(\\/api\\/|\\/assets\\/)/
function generateNonce(): string {
  const n = globalThis.crypto?.randomUUID?.()
  if (!n) throw new Error('nonce unavailable')
  return n
}
export const securityHeadersMiddleware = createMiddleware<HonoEnv>(async (c, next) => {
  if (NON_PAGE_PATH_REGEX.test(c.req.path)) {
    return next()
  }
  c.set('nonce', generateNonce())
  await next()
  c.res.headers.set('X-Frame-Options', 'DENY')
})
${authMw}
`,
  'server/app-middleware.ts': `import type { Context, Next } from 'hono'
import { nonPagePathRegex } from './paths'
async function handleRedirects(c: Context): Promise<string | null> {
  return c.req.query('next') ?? null
}
export const appMiddleware = async (c: Context, next: Next) => {
  const { path } = c.req
  if (nonPagePathRegex.test(path)) return next()
  const r = await handleRedirects(c)
  if (r) return c.redirect(r)
  return next()
}
`,
  'server/app.ts': `import { Hono } from 'hono'
import { db } from './db'
import { securityHeadersMiddleware, authGate } from './security-headers'
import { appMiddleware } from './app-middleware'
const app = new Hono()
app.use(securityHeadersMiddleware)
app.use('*', appMiddleware)
${extraUse}
app.post('/api/uploads/pdf', async (c) => c.json(await db.document.create({ data: await c.req.json() })))
app.post('/documents/submit', async (c) => c.json(await db.document.update({ where: { id: 1 }, data: {} })))
void authGate
export default app
`,
})
const NO_AUTH = 'export const authGate = undefined'

describe('sink compiler: missing_authentication through statically bypassed page-only middleware', () => {
  const labelsFor = (files: Record<string, string>, opKey: string): string[] => {
    const root = repo(files)
    const ir = extractRouteGuardIR({ root }).records
    const index = buildSinkEntryIndex({ repoDir: root, routeIr: ir })
    const g = buildSinkCallGraph(root, index.files)
    const rec = index.routeIr.find(r => r.opKey === opKey)
    assert.ok(rec, `${opKey} extracted`)
    return [...nonIdentityGuardLabels(g, rec)].sort()
  }

  it('filters generic createMiddleware<Env> + regex early-return middlewares on a non-page route', () => {
    const files = HONO_PAGE_ONLY(NO_AUTH)
    assert.deepEqual(labelsFor(files, 'http:POST /api/uploads/pdf'), [
      'appMiddleware',
      'securityHeadersMiddleware',
    ])
    assert.deepEqual(
      ofKind(compile(files).report, 'missing_authentication').map(h => h.operationKey),
      ['http:POST /api/uploads/pdf'],
    )
  })

  it('keeps both middlewares as guards on a page route the regex does not match (fail-closed)', () => {
    assert.deepEqual(labelsFor(HONO_PAGE_ONLY(NO_AUTH), 'http:POST /documents/submit'), [])
  })

  it('binds nothing when a real auth middleware only bypasses non-matching or runtime-gated paths (clean twins)', () => {
    const twins = [
      // Bypass regex does not cover /api/: the 401 branch runs.
      `export const authGate = createMiddleware(async (c, next) => {
  if (/^\\/assets\\//.test(c.req.path)) return next()
  if (!c.req.header('authorization')) return c.json({ error: 'Unauthorized' }, 401)
  await next()
})`,
      // Runtime conjunct: the bypass is not static.
      `export const authGate = createMiddleware(async (c, next) => {
  if (NON_PAGE_PATH_REGEX.test(c.req.path) && c.req.header('x-internal')) return next()
  if (!c.req.header('authorization')) return c.json({ error: 'Unauthorized' }, 401)
  await next()
})`,
      // Negated test: the bypass is taken only for page paths.
      `export const authGate = createMiddleware(async (c, next) => {
  if (!NON_PAGE_PATH_REGEX.test(c.req.path)) return next()
  if (!c.req.header('authorization')) throw new Error('Unauthorized')
  await next()
})`,
      // A denying call runs before the bypass.
      `async function requireUser(c: any) {
  if (!c.req.header('authorization')) throw new Error('Unauthorized')
  return c.req.header('authorization')
}
export const authGate = createMiddleware(async (c, next) => {
  const user = await requireUser(c)
  if (NON_PAGE_PATH_REGEX.test(c.req.path)) return next()
  c.set('nonce', user)
  await next()
})`,
    ]
    for (const mw of twins) {
      const files = HONO_PAGE_ONLY(mw, 'app.use(authGate)')
      assert.ok(!labelsFor(files, 'http:POST /api/uploads/pdf').includes('authGate'), mw)
      assert.deepEqual(ofKind(compile(files).report, 'missing_authentication'), [], mw)
    }
  })

  it('decides only prefix-sound tests: end anchors, lookaheads and branches returning a response fail closed', () => {
    const fnOf = (src: string): ts.FunctionLikeDeclaration => {
      const sf = ts.createSourceFile('m.ts', src, ts.ScriptTarget.Latest, true)
      let fn: ts.FunctionLikeDeclaration | undefined
      const visit = (n: ts.Node): void => {
        if (!fn && ts.isArrowFunction(n)) fn = n
        else ts.forEachChild(n, visit)
      }
      visit(sf)
      return fn!
    }
    const none = (): undefined => undefined
    const decide = (body: string, path: string): boolean =>
      staticEarlyBypass(fnOf(`const m = async (c, next) => {\n${body}\n}`), path, none)
    assert.equal(
      decide(
        "if (c.req.path.startsWith('/x') || c.req.path.startsWith('/api/')) return next()",
        '/api/a',
      ),
      true,
    )
    assert.equal(
      decide('const p = c.req.path\nif (/^\\/api\\//.test(p)) { return await next() }', '/api/:id'),
      true,
    )
    assert.equal(decide('if (/^\\/api\\/a$/.test(c.req.path)) return next()', '/api/a'), false)
    assert.equal(decide('if (/^\\/api\\/(?!a)/.test(c.req.path)) return next()', '/api/b'), false)
    assert.equal(decide('if (/^\\/api\\/a/.test(c.req.path)) return next()', '/api/:id'), false)
    assert.equal(
      decide("if (/^\\/api\\//.test(c.req.path)) return c.text('no', 404)", '/api/a'),
      false,
    )
    assert.equal(decide("if (/^\\/api\\//.test(c.req.header('x'))) return next()", '/api/a'), false)
    assert.equal(
      decide('const RE = /x/\nif (RE.test(c.req.path)) return next()', '/x'),
      false,
      'local consts shadow; only module consts resolve',
    )
    assert.equal(decide('if (RE.test(c.req.path)) return next()', '/x'), false, 'unresolved const')
  })
})

/** Hono app whose only global middleware is `mw` (exported from `./security-headers`), decorating the response. */
const HONO_POST_HOOK = (mw: string): Record<string, string> => ({
  'package.json': JSON.stringify({ name: 'web' }),
  'server/db.ts': 'export const db: any = {}\n',
  'server/security-headers.ts': `import { createMiddleware } from 'hono/factory'
import { HTTPException } from 'hono/http-exception'
type HonoEnv = { Variables: { cspNonce: string } }
const NON_PAGE = /^(\\/api\\/|\\/assets\\/)/
function generateNonce(): string {
  return Math.random().toString(36).slice(2)
}
function buildHeader(nonce: string): string {
  return \`script-src 'nonce-\${nonce}'\`
}
async function requireSession(c: any) {
  if (!c.req.header('authorization')) throw new HTTPException(401)
  return c.req.header('authorization')
}
void NON_PAGE; void buildHeader; void requireSession; void generateNonce
${mw}
`,
  'server/app.ts': `import { Hono } from 'hono'
import { db } from './db'
import { securityHeadersMiddleware } from './security-headers'
const app = new Hono()
app.use(securityHeadersMiddleware)
app.post('/api/uploads/pdf', async (c) => c.json(await db.document.create({ data: await c.req.json() })))
export default app
`,
})

describe('sink compiler: missing_authentication through unconditional await-next() response hooks', () => {
  const labelsFor = (files: Record<string, string>): string[] => {
    const root = repo(files)
    const ir = extractRouteGuardIR({ root }).records
    const index = buildSinkEntryIndex({ repoDir: root, routeIr: ir })
    const g = buildSinkCallGraph(root, index.files)
    const rec = index.routeIr.find(r => r.opKey === 'http:POST /api/uploads/pdf')
    assert.ok(rec, 'POST /api/uploads/pdf extracted')
    assert.ok(
      rec.guardChain.includes('securityHeadersMiddleware'),
      'middleware is in the guard chain',
    )
    return [...nonIdentityGuardLabels(g, rec)].sort()
  }
  const missingAuth = (files: Record<string, string>): string[] =>
    ofKind(compile(files).report, 'missing_authentication').map(h => h.operationKey)

  it('filters a generic createMiddleware<Env> hook with straight-line pre-next code and a void post-next return', () => {
    const files =
      HONO_POST_HOOK(`export const securityHeadersMiddleware = createMiddleware<HonoEnv>(async (c, next) => {
  const nonce = generateNonce()
  c.set('cspNonce', nonce)
  await next()
  if (NON_PAGE.test(c.req.path)) return
  c.res.headers.set('Content-Security-Policy', buildHeader(nonce))
})`)
    assert.deepEqual(labelsFor(files), ['securityHeadersMiddleware'])
    assert.deepEqual(missingAuth(files), ['http:POST /api/uploads/pdf'])
  })

  it('keeps denying, early-returning or response-returning hooks as identity guards (clean twins)', () => {
    const twins = [
      // Depth-1 callee throws 401 before next().
      `await requireSession(c)
  await next()`,
      // Returns a response before next().
      `if (!c.req.header('authorization')) return c.redirect('/login')
  await next()`,
      // Void early return before next() skips the handler.
      `if (!c.req.header('authorization')) return
  await next()`,
      // Post-next hook replaces the response with a response value.
      `await next()
  if (!c.get('cspNonce')) return c.redirect('/login')`,
      // Own throw after next().
      `await next()
  if (!c.req.header('authorization')) throw new HTTPException(403)`,
    ]
    for (const body of twins) {
      const mw = `export const securityHeadersMiddleware = createMiddleware<HonoEnv>(async (c, next) => {
  ${body}
})`
      const files = HONO_POST_HOOK(mw)
      assert.deepEqual(labelsFor(files), [], body)
      assert.deepEqual(missingAuth(files), [], body)
    }
  })
})
