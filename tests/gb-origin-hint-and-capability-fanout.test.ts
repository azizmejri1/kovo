import assert from 'node:assert/strict'
import test from 'node:test'
import { sanitizeProofDraft } from '../src/server/capability-ledger.ts'
import { extractDeclaredOperations } from '../src/server/discovery/graph/world-graph.ts'
import { classifyRouteArchetypes } from '../src/server/orchestration/planner/greybox-fanout-archetypes.ts'

const ORIGIN_APP = 'https://app.example.test'
const ORIGIN_API = 'https://api.example.test'
const ORIGIN_AUTH = 'https://auth.example.test'

test('3b: classifyRouteArchetypes covers SSE, OAuth redirect, numeric state-transition, and search/facet', () => {
  const ops = extractDeclaredOperations({
    approvedOrigins: [ORIGIN_APP, ORIGIN_API, ORIGIN_AUTH],
    specs: [{
      name: 'multi.json',
      kind: 'openapi',
      origin: ORIGIN_API,
      content: JSON.stringify({
        openapi: '3.0.3',
        components: { securitySchemes: { jwt: { type: 'http', scheme: 'bearer' } } },
        paths: {
          '/v1/notifications/stream': {
            get: { security: [{ jwt: [] }], responses: { '200': { description: 'stream', content: { 'text/event-stream': {} } } } },
          },
          '/v1/orders': {
            post: {
              security: [{ jwt: [] }],
              requestBody: { content: { 'application/json': { schema: { type: 'object', properties: { amount: { type: 'number' }, quantity: { type: 'integer' } } } } } },
            },
          },
          '/v1/search/facets': {
            get: {
              security: [{ jwt: [] }],
              parameters: [{ name: 'q', in: 'query' }, { name: 'facets', in: 'query' }],
            },
          },
        },
      }),
    }, {
      name: 'auth.json',
      kind: 'openapi',
      origin: ORIGIN_AUTH,
      content: JSON.stringify({
        openapi: '3.0.3',
        paths: {
          '/oauth/authorize': {
            get: { parameters: [{ name: 'redirect_uri', in: 'query' }, { name: 'next', in: 'query' }] },
          },
        },
      }),
    }],
  })

  const sseOp = ops.find(o => o.pathTemplate === '/v1/notifications/stream')!
  const authOp = ops.find(o => o.pathTemplate === '/oauth/authorize')!
  const orderOp = ops.find(o => o.pathTemplate === '/v1/orders')!
  const searchOp = ops.find(o => o.pathTemplate === '/v1/search/facets')!
  assert.ok(classifyRouteArchetypes(sseOp).includes('event_stream'))
  assert.ok(classifyRouteArchetypes(authOp).includes('auth_redirect'))
  assert.ok(classifyRouteArchetypes(orderOp).includes('state_transition'))
  assert.ok(classifyRouteArchetypes(searchOp).includes('search_facet'))
})

// ---------------------------------------------------------------------------
// 4. Sanitize Continuation Proof-Draft Persona Carryover
// ---------------------------------------------------------------------------

test('4a: sanitizeProofDraft neutralizes cross-peer persona bindings', () => {
  const preExisting = sanitizeProofDraft({
    rejectedBy: 'oracle',
    scriptSkeleton: 'await ctx.http.get("/api/v1/search", { as: "other_tenant_user", arm: "control" })',
  })
  assert.ok(preExisting?.scriptSkeleton)
  assert.equal(preExisting.scriptSkeleton.includes('other_tenant_user'), false)
})
