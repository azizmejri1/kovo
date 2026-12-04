/**
 * Unified RouteGuardIR — syntax-only TS/JS framework extractors.
 *
 * Covers Next.js App Router / Pages API / server actions (bound to page routes, never `/_next/action`),
 * Express + Hono nested mounts across files (barrels, tsconfig path aliases, CommonJS), Fastify plugins,
 * NestJS controllers + guards, tRPC v11 nested routers + `mergeRouters`, GraphQL resolver maps + Pothos, the
 * two-tier `proven` / `inferred` provenance, the gitignore-aware bounded walker, the flag-gated `code-routes`
 * discovery provider, and a 500-file synthetic speed bound.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test, { describe } from 'node:test'
import { extractRouteGuardIR } from '../src/server/discovery/route-ir/index.ts'
import type { RouteGuardIRRecord, RouteIRResult } from '../src/server/discovery/route-ir/index.ts'
import { codeRoutesProviders } from '../src/server/discovery/providers/code-routes.ts'
import { createGraphView } from '../src/server/discovery/graph/view.ts'
import type { DiscoveryEnv } from '../src/server/discovery/spi.ts'

const run = (files: Record<string, string>): RouteIRResult => extractRouteGuardIR({ files: new Map(Object.entries(files)) })
const find = (res: RouteIRResult, opKey: string): RouteGuardIRRecord => {
  const hit = res.records.find(r => r.opKey === opKey)
  assert.ok(hit, `missing ${opKey}; have: ${res.records.map(r => r.opKey).join(', ')}`)
  return hit
}

describe('Next.js', () => {
  test('App Router handlers, route groups, dynamic + catch-all segments, wrapper guards', () => {
    const res = run({
      'src/app/(api)/users/[id]/route.ts': `
        import { withAuth } from '@/lib/auth'
        export async function GET(req: Request, { params }: { params: { id: string } }) {
          const q = new URL(req.url).searchParams.get('expand'); return Response.json({ q })
        }
        export const DELETE = withAuth(async (req: Request) => new Response(null))`,
      'src/app/docs/[...slug]/route.ts': `export function GET() { return new Response('ok') }`,
      'src/lib/auth.ts': `export const withAuth = (h: unknown) => h`,
    })
    const get = find(res, 'http:GET /users/:id')
    assert.equal(get.framework, 'next-app')
    assert.equal(get.provenance, 'proven')
    assert.deepEqual(get.paramSlots.map(s => `${s.location}:${s.name}`).sort(), ['path:id', 'query:expand'])
    assert.deepEqual(find(res, 'http:DELETE /users/:id').guardChain, ['withAuth'])
    assert.equal(find(res, 'http:GET /docs/:slug*').sourceFile, 'src/app/docs/[...slug]/route.ts')
  })

  test('Pages API methods from req.method dispatch; ALL when undetermined', () => {
    const res = run({
      'pages/api/orders/[orderId].ts': `
        export default async function handler(req, res) {
          if (req.method === 'PATCH') return res.json(req.body.status)
          switch (req.method) { case 'DELETE': return res.end() }
        }`,
      'pages/api/index.ts': `export default function handler(req, res) { res.json({}) }`,
    })
    assert.ok(find(res, 'http:PATCH /api/orders/:orderId'))
    assert.ok(find(res, 'http:DELETE /api/orders/:orderId'))
    assert.equal(find(res, 'http:ALL /api').framework, 'next-pages')
  })

  test('server actions bind to the importing page route (direct = proven, via client component = inferred)', () => {
    const res = run({
      'app/dashboard/page.tsx': `
        import { createPost } from './actions'
        import { Form } from '@/components/form'
        export default function Page() {
          async function rename(formData: FormData) { 'use server'; formData.get('title') }
          return <Form action={createPost} rename={rename} />
        }`,
      'app/dashboard/actions.ts': `'use server'\nexport async function createPost(fd: FormData) { fd.get('body') }`,
      'components/form.tsx': `'use client'\nimport { archive } from '../lib/archive'\nexport function Form() { return null }`,
      'lib/archive.ts': `'use server'\nexport async function archive(id: string) {}`,
      'lib/orphan.ts': `'use server'\nexport async function orphan() {}`,
      'tsconfig.json': `{ "compilerOptions": { "baseUrl": ".", "paths": { "@/*": ["./*"] } } }`,
    })
    const direct = find(res, 'server_action:POST /dashboard#action:createPost')
    assert.equal(direct.provenance, 'proven')
    assert.deepEqual(direct.paramSlots, [{ name: 'body', location: 'body' }])
    assert.equal(find(res, 'server_action:POST /dashboard#action:rename').provenance, 'proven')
    assert.equal(find(res, 'server_action:POST /dashboard#action:archive').provenance, 'inferred')
    assert.ok(res.records.every(r => !r.pathTemplate.startsWith('/_next/action')), 'never a phantom /_next/action route')
    assert.equal(res.diagnostics.unboundServerActions, 1)
  })
})

describe('Express / Hono / Fastify', () => {
  test('nested router.use mounts across files through barrels, tsconfig aliases and CommonJS', () => {
    const res = run({
      'tsconfig.json': `{ // comments allowed\n "compilerOptions": { "baseUrl": "src", "paths": { "@routes/*": ["routes/*"] } } }`,
      'src/server.ts': `
        import express from 'express'
        import { requireLogin } from './mw/auth'
        import { apiRouter } from '@routes/index'
        const app = express()
        app.use(express.json())
        app.use('/api', requireLogin, apiRouter)
        app.get('/health', (req, res) => res.send('ok'))`,
      'src/routes/index.ts': `export * from './api'`,
      'src/routes/api.ts': `
        import { Router } from 'express'
        const users = require('./users')
        export const apiRouter = Router()
        apiRouter.use('/v1/users', users)`,
      'src/routes/users.js': `
        const express = require('express')
        const router = express.Router()
        router.use(rateLimit)
        router.get('/:id', checkOwner, (req, res) => res.json(req.query.fields))
        router.route('/:id/avatar').put(upload, (req, res) => res.end())
        module.exports = router`,
      'src/mw/auth.ts': `export function requireLogin(req, res, next) { next() }`,
    })
    const r = find(res, 'http:GET /api/v1/users/:id')
    assert.equal(r.provenance, 'proven')
    assert.equal(r.sourceFile, 'src/routes/users.js')
    assert.deepEqual(r.mountChain, ['/api', '/v1/users'])
    assert.deepEqual(r.guardChain, ['express.json', 'requireLogin', 'rateLimit', 'checkOwner'])
    assert.deepEqual(r.paramSlots.map(s => `${s.location}:${s.name}`).sort(), ['path:id', 'query:fields'])
    assert.deepEqual(find(res, 'http:PUT /api/v1/users/:id/avatar').guardChain, ['express.json', 'requireLogin', 'rateLimit', 'upload'])
    assert.deepEqual(find(res, 'http:GET /health').guardChain, ['express.json'])
  })

  test('Hono basePath + app.route nesting + prefix-scoped middleware; HTTP clients are not routes', () => {
    const res = run({
      'api/index.ts': `
        import { Hono } from 'hono'
        import admin from './admin'
        const app = new Hono().basePath('/api')
        app.use('/admin/*', jwt)
        app.route('/admin', admin)
        app.get('/public', (c) => c.text(c.req.query('q')))
        export default app`,
      'api/admin.ts': `
        import { Hono } from 'hono'
        const admin = new Hono()
        admin.get('/stats', (c) => c.json({})).post('/reset', (c) => c.json({}))
        export default admin`,
      'client.ts': `import axios from 'axios'\naxios.post('/api/admin/reset', payload)\nconst m = new Map(); m.get('/x', 1)`,
    })
    const stats = find(res, 'http:GET /api/admin/stats')
    assert.equal(stats.framework, 'hono')
    assert.deepEqual(stats.mountChain, ['/api', '/admin'])
    assert.deepEqual(stats.guardChain, ['jwt'])
    assert.ok(find(res, 'http:POST /api/admin/reset'))
    assert.deepEqual(find(res, 'http:GET /api/public').guardChain, [])
    assert.equal(res.records.filter(r => r.sourceFile === 'client.ts').length, 0)
  })

  test('Fastify register prefix + plugin hooks + preHandler options', () => {
    const res = run({
      'src/app.ts': `
        import Fastify from 'fastify'
        import itemRoutes from './items'
        const app = Fastify()
        app.register(itemRoutes, { prefix: '/items' })
        app.register(missingPlugin, { prefix: '/gone' })`,
      'src/rpc.ts': `registry.register(handlerTable)\nrpc.route('listOrders', (ctx) => ctx)`,
      'src/items.ts': `
        export default async function itemRoutes(fastify) {
          fastify.addHook('onRequest', verifyJwt)
          fastify.get('/:itemId', { preHandler: [loadItem] }, async (req) => req.params.itemId)
          fastify.route({ method: ['POST'], url: '/', handler: async () => ({}) })
        }`,
    })
    const get = find(res, 'http:GET /items/:itemId')
    assert.equal(get.framework, 'fastify')
    assert.deepEqual(get.guardChain, ['verifyJwt', 'loadItem'])
    assert.equal(get.provenance, 'proven')
    assert.ok(find(res, 'http:POST /items'))
    assert.equal(res.diagnostics.unresolvedMounts, 1, 'only the unresolved plugin on a real app counts; non-path route() and non-HTTP register() do not')
  })

  test('two-tier provenance: const paths are proven; dynamic paths and unmounted routers are inferred', () => {
    const res = run({
      'server.ts': `
        import express from 'express'
        const BASE = '/v2'
        const app = express()
        app.get(BASE + '/ping', (req, res) => res.end())
        app.get(\`\${BASE}/items/\${kind}\`, (req, res) => res.end())`,
      'orphan.ts': `import { Router } from 'express'\nconst r = Router()\nr.post('/detached', (req, res) => res.end())`,
    })
    assert.equal(find(res, 'http:GET /v2/ping').provenance, 'proven')
    const dyn = find(res, 'http:GET /v2/items/:param')
    assert.equal(dyn.provenance, 'inferred')
    assert.ok(dyn.confidence < find(res, 'http:GET /v2/ping').confidence)
    assert.equal(find(res, 'http:POST /detached').provenance, 'inferred')
  })
})

describe('NestJS', () => {
  test('@Controller prefix + verb decorators + class/method @UseGuards + global prefix + param decorators', () => {
    const res = run({
      'src/main.ts': `const app = await NestFactory.create(AppModule); app.setGlobalPrefix('api')`,
      'src/projects.controller.ts': `
        @Controller('projects')
        @UseGuards(JwtAuthGuard)
        export class ProjectsController {
          @Get(':id') findOne(@Param('id') id: string, @Query('view') view: string) {}
          @Delete(':id') @UseGuards(ProjectWriteGuard) remove(@Param('id') id: string) {}
        }`,
      'src/projects.resolver.ts': `
        @Resolver(() => Project)
        export class ProjectsResolver {
          @Query(() => [Project], { name: 'projects' }) list() {}
          @Mutation(() => Project) @UseGuards(GqlGuard) archiveProject(@Args('id') id: string) {}
        }`,
    })
    const get = find(res, 'http:GET /api/projects/:id')
    assert.equal(get.framework, 'nestjs')
    assert.deepEqual(get.guardChain, ['JwtAuthGuard'])
    assert.deepEqual(get.mountChain, ['/api'])
    assert.deepEqual(get.paramSlots.map(s => `${s.location}:${s.name}`).sort(), ['path:id', 'query:view'])
    assert.deepEqual(find(res, 'http:DELETE /api/projects/:id').guardChain, ['JwtAuthGuard', 'ProjectWriteGuard'])
    assert.ok(find(res, 'graphql:QUERY #gql:projects'))
    assert.deepEqual(find(res, 'graphql:MUTATION #gql:archiveProject').guardChain, ['GqlGuard'])
  })
})

describe('tRPC v10/v11', () => {
  test('nested createTRPCRouter + plain nested objects + mergeRouters + cross-file procedure middleware', () => {
    const res = run({
      'server/trpc.ts': `
        const t = initTRPC.create()
        export const router = t.router
        export const publicProcedure = t.procedure
        export const protectedProcedure = t.procedure.use(enforceUser)
        export const orgProcedure = protectedProcedure.use(enforceOrgMember)`,
      'server/routers/post.ts': `
        import { router, publicProcedure, orgProcedure } from '../trpc'
        export const postRouter = router({
          byId: publicProcedure.input(z.object({ id: z.string() })).query(() => null),
          admin: { purge: orgProcedure.use(audit).mutation(() => null) },
        })`,
      'server/routers/user.ts': `
        import { createTRPCRouter, protectedProcedure } from '../trpc'
        export const userRouter = createTRPCRouter({ me: protectedProcedure.query(() => null) })`,
      'server/root.ts': `
        import { mergeRouters, router } from './trpc'
        import { postRouter } from './routers/post'
        import { userRouter } from './routers/user'
        const legacy = router({ ping: publicProcedure.query(() => 'pong') })
        export const appRouter = mergeRouters(router({ post: postRouter, user: userRouter }), legacy)
        const inner = router({ post: postRouter, user: userRouter })
        export const v11Router = mergeRouters(inner, legacy)`,
    })
    const byId = find(res, 'trpc:QUERY #trpc:post.byId')
    assert.deepEqual(byId.guardChain, ['publicProcedure'])
    assert.deepEqual(byId.paramSlots, [{ name: 'id', location: 'input' }])
    assert.deepEqual(find(res, 'trpc:MUTATION #trpc:post.admin.purge').guardChain, ['orgProcedure', 'enforceUser', 'enforceOrgMember', 'audit'])
    assert.deepEqual(find(res, 'trpc:QUERY #trpc:user.me').guardChain, ['protectedProcedure', 'enforceUser'])
    assert.ok(find(res, 'trpc:QUERY #trpc:ping'))
    assert.equal(res.records.filter(r => r.opKey === 'trpc:QUERY #trpc:byId').length, 0, 'child routers are never emitted as roots')
  })
})

describe('GraphQL', () => {
  test('resolver maps (with wrapper guards) and Pothos root fields (with authScopes)', () => {
    const res = run({
      'graphql/resolvers.ts': `
        export const resolvers = {
          Query: { me: (_, __, ctx) => ctx.user, invoice: requireAuth((_, args) => args.id) },
          Mutation: { signUp(_, args) { return args } },
        }`,
      'graphql/schema.ts': `
        builder.queryField('viewer', (t) => t.field({ type: User, resolve: () => null }))
        builder.mutationFields((t) => ({ deleteUser: t.field({ authScopes: { staff: true }, resolve: () => true }) }))
        builder.queryType({ fields: (t) => ({ version: t.string({ resolve: () => '1' }) }) })`,
    })
    assert.ok(find(res, 'graphql:QUERY #gql:me'))
    assert.deepEqual(find(res, 'graphql:QUERY #gql:invoice').guardChain, ['requireAuth'])
    assert.ok(find(res, 'graphql:MUTATION #gql:signUp'))
    assert.ok(find(res, 'graphql:QUERY #gql:viewer'))
    assert.deepEqual(find(res, 'graphql:MUTATION #gql:deleteUser').guardChain, ['authScopes'])
    assert.ok(find(res, 'graphql:QUERY #gql:version'))
  })
})

describe('walker, budgets, provider', () => {
  test('gitignore-aware walk prunes ignored/vendored trees and reports budget truncation', () => {
    const root = mkdtempSync(join(tmpdir(), 'route-ir-'))
    try {
      const write = (rel: string, body: string) => { mkdirSync(dirname(join(root, rel)), { recursive: true }); writeFileSync(join(root, rel), body) }
      write('.gitignore', 'generated/\r\n*.gen.ts\n!keep.gen.ts\n/docs/**\nsrc/legacy-[a-c]*.ts\n')
      write('docs/deep/x.ts', `const app = express(); app.get('/docs-ignored', (q, s) => s.end())`)
      write('src/legacy-b1.ts', `const app = express(); app.get('/legacy-ignored', (q, s) => s.end())`)
      write('src/legacy-z1.ts', `const app = express(); app.get('/legacy-kept', (q, s) => s.end())`)
      write('src/nested/.gitignore', 'local.ts\n')
      write('src/nested/local.ts', `const app = express(); app.get('/nested-ignored', (q, s) => s.end())`)
      write('src/app.ts', `import express from 'express'\nconst app = express()\napp.get('/a', (q, s) => s.end())\napp.post('/b', (q, s) => s.end())`)
      write('src/generated/x.ts', `const app = express(); app.get('/ignored', (q, s) => s.end())`)
      write('src/y.gen.ts', `const app = express(); app.get('/ignored-gen', (q, s) => s.end())`)
      write('src/keep.gen.ts', `const app = express(); app.get('/kept', (q, s) => s.end())`)
      write('node_modules/pkg/index.js', `const app = express(); app.get('/vendored', (q, s) => s.end())`)
      const res = extractRouteGuardIR({ root })
      assert.deepEqual(res.records.map(r => r.pathTemplate).sort(), ['/a', '/b', '/kept', '/legacy-kept'])
      const capped = extractRouteGuardIR({ root, budget: { maxFiles: 1, maxRecords: 1 } })
      assert.deepEqual(capped.truncated.map(t => t.budget).sort(), ['maxFiles', 'maxRecords'])
      assert.equal(capped.records.length, 1)
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })

  test('code-routes provider is absent unless KOVO_ROUTE_IR_V2=1 and projects HTTP records when on', async () => {
    const files = new Map([['src/app/api/items/[id]/route.ts', 'export async function GET() { return new Response() }']])
    assert.deepEqual(codeRoutesProviders({ files }, {}), [])
    assert.deepEqual(codeRoutesProviders({}, { KOVO_ROUTE_IR_V2: '1' }), [])
    const [provider] = codeRoutesProviders({ files }, { KOVO_ROUTE_IR_V2: '1' })
    assert.ok(provider)
    const graph = { filesScanned: 1, frameworks: [], routes: [], nodes: [], edges: [], globalMiddleware: [], warnings: [] }
    const env = { signal: new AbortController().signal, graph: createGraphView(graph) } as unknown as DiscoveryEnv
    const delta = await provider.discover({ runId: 'r', origins: ['https://app.test'] }, env)
    assert.deepEqual(delta.endpoints.map(e => `${e.method} ${e.routeTemplate} ${e.code?.file}`), ['GET /api/items/:id src/app/api/items/[id]/route.ts'])
    assert.deepEqual(delta.params.map(p => `${p.location}:${p.name}`), ['path:id'])
    const multi = await provider.discover({ runId: 'r', origins: ['https://a.test', 'https://b.test'] }, env)
    assert.equal(multi.endpoints.length, 0)
    assert.equal(multi.truncations[0]?.budget, 'originAttribution')
  })

  test('500-file synthetic monorepo extracts in under a second', () => {
    const files = new Map<string, string>()
    files.set('src/main.ts', `import express from 'express'\n${Array.from({ length: 100 }, (_, i) => `import { r${i} } from './routes/r${i}'`).join('\n')}\nconst app = express()\n${Array.from({ length: 100 }, (_, i) => `app.use('/m${i}', auth, r${i})`).join('\n')}`)
    for (let i = 0; i < 100; i++) files.set(`src/routes/r${i}.ts`, `import { Router } from 'express'\nexport const r${i} = Router()\nr${i}.get('/:id', (q, s) => s.json(q.params.id))\nr${i}.post('/', (q, s) => s.json(q.body.name))`)
    for (let i = 0; i < 399; i++) files.set(`src/lib/util${i}.ts`, `export function util${i}(a: number) { return a * ${i} }\nexport const K${i} = { a: 1, b: [1, 2, 3] }`)
    const started = performance.now()
    const res = extractRouteGuardIR({ files })
    const elapsed = performance.now() - started
    assert.equal(res.filesScanned, 500)
    assert.equal(res.records.filter(r => r.protocol === 'http').length, 200)
    assert.deepEqual(find(res, 'http:GET /m42/:id').guardChain, ['auth'])
    assert.ok(elapsed < 1000, `500 files took ${elapsed.toFixed(0)}ms`)
  })
})
