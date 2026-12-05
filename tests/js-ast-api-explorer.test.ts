import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import test from 'node:test'
import { jsHarvest } from '../worker/analyzers.ts'
import { extractJsAstApiSurface } from '../worker/js-ast-api-explorer.ts'
import { sanitizeSameOriginPath } from '../src/server/discovery/providers/phase0/surface-parsers.ts'

const ORIGIN = 'https://app.lab.invalid'

test('minified axios.create({ baseURL }) instance calls bind to the observed base', () => {
  const bundle = 'import o from"axios";const c=o.create({baseURL:"/api/v2"});function s(t){return c.post("/orders",{sku:t,qty:1})}'
    + 'function g(c){return c.get("/not-axios")}'
  const surface = extractJsAstApiSurface(bundle, `${ORIGIN}/assets/index-abc.js`)
  assert.equal(surface.parser, 'typescript')
  const post = surface.httpCalls.find(c => c.client === 'axios' && c.url === '/api/v2/orders')
  assert.ok(post, JSON.stringify(surface.httpCalls))
  assert.equal(post.method, 'POST')
  assert.deepEqual(post.bodyKeys, ['sku', 'qty'])
  assert.ok(!surface.httpCalls.some(c => c.url.includes('/not-axios')), 'shadowed minified param is not the axios instance')
})

test('fetch wrapper helpers resolve base + path with call-site method', () => {
  const bundle = 'const B="/api/v1",f=(p,o)=>fetch(B+p,o);f("/users/me");f("/users",{method:"DELETE"});'
    + 'function q(p){return fetch(`/rest${p}`,{method:"POST"})}q("/search")'
  const calls = extractJsAstApiSurface(bundle).httpCalls.map(c => `${c.method} ${c.url}`)
  assert.ok(calls.includes('GET /api/v1/users/me'), calls.join(','))
  assert.ok(calls.includes('DELETE /api/v1/users'), calls.join(','))
  assert.ok(calls.includes('POST /rest/search'), calls.join(','))
})

test('minified httpBatchLink base binds arbitrary-depth tRPC chains with zero /trpc/* phantoms', () => {
  const bundle = 'import{createTRPCReact as r,httpBatchLink as h}from"@trpc/react-query";const a=r();'
    + 'const l=a.createClient({links:[h({url:`${window.location.origin}/api/trpc`})]});'
    + 'function P(t){const x=a.billing.invoices.getById.useQuery({id:t});const y=a.billing.invoices.void.useMutation();return[x,y]}'
  const surface = extractJsAstApiSurface(bundle)
  assert.deepEqual(surface.trpcBases, ['/api/trpc'])
  const urls = surface.httpCalls.filter(c => c.client === 'trpc').map(c => `${c.method} ${c.url}`)
  assert.ok(urls.includes('GET /api/trpc/billing.invoices.getById'), urls.join(','))
  assert.ok(urls.includes('POST /api/trpc/billing.invoices.void'), urls.join(','))

  const harvested = jsHarvest(bundle, `${ORIGIN}/assets/app.js`) as { httpCalls: Array<{ url: string }>; apiPaths: string[] }
  const all = [...harvested.httpCalls.map(c => c.url), ...harvested.apiPaths]
  assert.ok(all.includes('/api/trpc/billing.invoices.getById'))
  assert.equal(all.filter(u => u.startsWith('/trpc/')).length, 0, 'no phantom /trpc/* when a link base is observed')
})

test('tRPC procedures without an observed link base never synthesize a URL in the explorer', () => {
  const surface = extractJsAstApiSurface('import{createTRPCProxyClient as c}from"@trpc/client";const t=c({links:[]});t.user.list.query()')
  assert.deepEqual(surface.trpcBases, [])
  assert.deepEqual(surface.trpcProcedures.map(p => `${p.method} ${p.path}`), ['GET user.list'])
  assert.equal(surface.httpCalls.length, 0)
})

test('createServerReference ids bind to the page route as #next-action opKeys', () => {
  const bundle = 'var n=require(1);let u=(0,n.createServerReference)("abc123def",n.callServer,void 0,n.findSourceMapURL,"updateUser");'
  const surface = extractJsAstApiSurface(bundle, `${ORIGIN}/_next/static/chunks/app/(dash)/admin/users/page-9f8e7d.js`)
  assert.deepEqual(surface.nextActions, [{ id: 'abc123def', name: 'updateUser', pageRoute: '/admin/users', opKey: '/admin/users#next-action:abc123def' }])
  const harvested = jsHarvest(bundle, `${ORIGIN}/_next/static/chunks/app/(dash)/admin/users/page-9f8e7d.js`)
  const text = JSON.stringify(harvested)
  assert.ok(text.includes('/admin/users#next-action:abc123def'))
  assert.equal(text.includes('/_next/action/'), false, 'no phantom action paths')
})

test('read-only GraphQL documents yield per-field args and SHA-256 APQ hashes; mutations are excluded', () => {
  const read = 'query Invoice($id: ID!) { invoice(id: $id, includeLines: true) { id total } viewer { id } }'
  const write = 'mutation VoidInvoice($id: ID!) { voidInvoice(id: $id) { id } }'
  const bundle = `const Q=gql\`${read}\`,M=(0,o.gql)\`${write}\`,E=new HttpLink({uri:"/graphql"});`
  const surface = extractJsAstApiSurface(bundle)
  const q = surface.graphqlOps.find(o => o.name === 'Invoice')
  assert.ok(q)
  assert.equal(q.readOnly, true)
  assert.deepEqual(q.variables, ['id'])
  assert.deepEqual(q.fields, [{ name: 'invoice', args: ['id', 'includeLines'] }, { name: 'viewer', args: [] }])
  const sha = createHash('sha256').update(read).digest('hex')
  assert.deepEqual(surface.readOnlyApqHashes, [sha])
  const m = surface.graphqlOps.find(o => o.name === 'VoidInvoice')
  assert.ok(m)
  assert.equal(m.readOnly, false)
  assert.equal(m.sha256, undefined)
  assert.deepEqual(surface.graphqlEndpoints, ['/graphql'])
})

test('router tables: hash routes, nested children composition, dynamic import chunk edges', () => {
  const bundle = 'const R=[{path:"/admin",children:[{path:"users"},{path:"audit"}]},{path:"#/billing/plans"}];'
    + 'location.hash="#!/reports";e.push("#/settings");const L=()=>import("./chunk-admin.js")'
  const surface = extractJsAstApiSurface(bundle)
  const paths = surface.routes.map(r => r.path)
  for (const p of ['/admin', '/admin/users', '/admin/audit', '/#/billing/plans', '/#!/reports', '/#/settings']) {
    assert.ok(paths.includes(p), `${p} in ${paths.join(',')}`)
  }
  assert.deepEqual(surface.chunkEdges, ['./chunk-admin.js'])
})

test('explorer is bounded and fail-soft on malformed, HTML, and deeply chained input', () => {
  assert.equal(extractJsAstApiSurface('<!doctype html><html></html>').parser, 'skipped')
  assert.equal(extractJsAstApiSurface('const = = ;;; {{{ ').parser, 'typescript')
  const chain = `const x = ${Array.from({ length: 20_000 }, (_, i) => `"s${i}"`).join('+')};`
  const surface = extractJsAstApiSurface(chain)
  assert.equal(surface.parser === 'typescript' || surface.parser === 'parse_error', true)
})

test('parse-recovery budget skips identifier-run blobs in O(n) but never trips on template/regex/JSX text', () => {
  assert.equal(extractJsAstApiSurface('query Ab '.repeat(110_000)).parser, 'recovery_budget')
  assert.equal(extractJsAstApiSurface('word '.repeat(5_000)).parser, 'recovery_budget')
  // Real code whose template, regex, and JSX text holds thousands of word pairs still gets a full parse.
  const text = 'lorem ipsum dolor sit amet '.repeat(400)
  const real = [
    'import o from"axios";const c=o.create({baseURL:"/api/v3"});',
    ...Array.from({ length: 40 }, (_, i) => `const t${i}=\`${text}\${a${i}} ${text}\`;const r${i}=/${text}/g.test(x);`),
    'for (const a of b) a.x();function s(t){return c.post("/orders",{sku:t})}',
  ].join('\n')
  const surface = extractJsAstApiSurface(real, 'https://target.invalid/app.js')
  assert.equal(surface.parser, 'typescript')
  assert.ok(surface.httpCalls.some(h => h.client === 'axios' && h.url === '/api/v3/orders'), JSON.stringify(surface.httpCalls))
  const jsx = `export const P = () => <p>${text.repeat(2)}</p>`
  assert.equal(extractJsAstApiSurface(jsx, 'page.tsx').parser, 'typescript')
})

test('sanitizeSameOriginPath preserves SPA hash routes and strips bare anchors', () => {
  assert.equal(sanitizeSameOriginPath('/#/admin/users', ORIGIN), '/#/admin/users')
  assert.equal(sanitizeSameOriginPath('#!/admin/users', ORIGIN), '/#!/admin/users')
  assert.equal(sanitizeSameOriginPath('/docs#heading', ORIGIN), '/docs')
  assert.equal(sanitizeSameOriginPath('#heading', ORIGIN), null)
  assert.equal(sanitizeSameOriginPath('https://evil.invalid/#/admin', ORIGIN), null)
})
