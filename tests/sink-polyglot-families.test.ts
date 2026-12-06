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
import {
  compileSinkHypotheses,
  type CompiledSinkReport,
} from '../src/server/discovery/audit/sink-hypothesis-compiler.ts'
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
