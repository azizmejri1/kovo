// Code-first GraphQL suffix parsing (`#gql:<kind>:<fields>` / bare `#<opName>`) and the matrix-sweep
// `withSuffixGraphqlOperations` dependency wrapper (SDL dedup, transport-row collapse, lead hints, bounds).
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  MAX_SUFFIX_GRAPHQL_OPERATIONS,
  deriveSuffixGraphqlOperations,
  parseGraphqlOperationSuffix,
  withSuffixGraphqlOperations,
} from '../src/server/engine/matrix-sweep-graphql-ops.ts'
import type { GridRoute } from '../src/server/engine/proxy-grid.ts'

const route = (origin: string, method: string, pathTemplate: string): GridRoute => ({
  routeKey: `${origin} ${method} ${pathTemplate}`,
  origin,
  method,
  pathTemplate,
  authSchemes: ['cookie'],
  isMutation: method !== 'GET',
  isAuthInfra: false,
  authoritative: true,
})

test('code-first GraphQL suffix parsing: `#gql:<kind>:<fields>` + bare `#<opName>` on GraphQL transports only', () => {
  assert.deepEqual(parseGraphqlOperationSuffix('/graphql#gql:query:company,companies'), {
    transportPath: '/graphql',
    ops: [
      { type: 'Query', field: 'company' },
      { type: 'Query', field: 'companies' },
    ],
  })
  assert.deepEqual(parseGraphqlOperationSuffix('/metadata#deleteTwoFactorAuthenticationMethod'), {
    transportPath: '/metadata',
    ops: [{ type: 'Mutation', field: 'deleteTwoFactorAuthenticationMethod' }],
  })
  assert.deepEqual(parseGraphqlOperationSuffix('/api/graphql#currentWorkspace')?.ops, [
    { type: 'Query', field: 'currentWorkspace' },
  ])
  assert.deepEqual(
    parseGraphqlOperationSuffix('/graphql#settings')?.ops,
    [{ type: 'Query', field: 'settings' }],
    'a verb prefix must end at a word boundary',
  )
  for (const raw of [
    '/settings#next-action:abc',
    '/api/items#anchor',
    '/graphql#gql:subscription:onX',
    '/graphql#__schema',
    '/graphql#',
    '/graphql',
    '#gql:query:x',
    '/graphql#gql:query:bad-name',
  ])
    assert.equal(parseGraphqlOperationSuffix(raw), null, raw)
})

test('withSuffixGraphqlOperations: SDL wins dedup, routes collapse to one transport row, lead hints count, idempotent + bounded', () => {
  const o = 'http://127.0.0.1:9'
  const routes = [
    route(o, 'POST', '/graphql#gql:query:company'),
    route(o, 'POST', '/graphql#gql:mutation:createCompany'),
    route(o, 'POST', '/metadata#deleteFoo'),
    route(o, 'GET', '/api/items'),
  ]
  const leads = [
    { routeHint: 'POST /metadata#gql:mutation:updateWorkspaceMember' },
  ] as unknown as NonNullable<Parameters<typeof withSuffixGraphqlOperations>[0]['policyLeads']>
  const sdl = [{ type: 'Query' as const, field: 'company', file: 'schema.graphql', line: 7 }]
  const once = withSuffixGraphqlOperations({ routes, sdlOperations: sdl, policyLeads: leads })
  assert.deepEqual(
    once.routes!.map(r => `${r.method} ${r.pathTemplate}`),
    ['POST /graphql', 'POST /metadata', 'GET /api/items'],
  )
  assert.deepEqual(
    once.sdlOperations!.map(op => `${op.type}:${op.field}@${op.file}`),
    [
      'Query:company@schema.graphql',
      'Mutation:createCompany@/graphql',
      'Mutation:deleteFoo@/metadata',
      'Mutation:updateWorkspaceMember@/metadata',
    ],
  )
  const twice = withSuffixGraphqlOperations(once)
  assert.equal(twice, once, 'second pass is a no-op (every sweep stage may wrap its own deps)')
  const plain = { routes: [route(o, 'GET', '/api/items')] }
  assert.equal(withSuffixGraphqlOperations(plain), plain, 'REST-only deps pass through untouched')
  const huge = Array.from({ length: MAX_SUFFIX_GRAPHQL_OPERATIONS + 40 }, (_, i) =>
    route(o, 'POST', `/graphql#gql:query:field${i}`),
  )
  assert.equal(deriveSuffixGraphqlOperations(huge).length, MAX_SUFFIX_GRAPHQL_OPERATIONS)
  assert.equal(withSuffixGraphqlOperations({ routes: huge }).routes!.length, 1)
})
