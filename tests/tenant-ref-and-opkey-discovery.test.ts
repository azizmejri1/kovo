/**
 * Council #31 W1: discovery / engine modules keep the full multi-protocol `CanonicalOperationKey` (control vs. variant).
 *
 * Each module below used an ad-hoc `#`-splitter or hand-built `METHOD path#opId` template; they now route through the
 * canonical `mintOperationKey` / `splitOperationSuffix` primitives. The variants pin that a protocol opId (`#gql:`,
 * `#next-action:`, Socket.IO `#ns:`) is never truncated away, so distinct multiplexed operations never collapse onto one
 * transport path, while REST keys stay byte-identical (control).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  buildServerActionMap,
  canonicalRoleOperationKey,
  nestGqlOperationHint,
  serverActionOperationHint,
} from '../src/server/discovery/audit/policy-schema-premises.ts'
import { projectStaticSurfaceIndex } from '../src/server/discovery/audit/sink-digest.ts'
import type { CompiledSinkHypothesis } from '../src/server/discovery/audit/sink-hypothesis-compiler.ts'
import { NegativeKnowledgeCache } from '../src/server/engine/negative-knowledge.ts'
import { createWeakPermPivot } from '../src/server/engine/rbac-weak-perm-pivot.ts'
import type { RecordedRequestExchange } from '../src/server/verify/compiler/trace-proof-compiler-types.ts'
import type { PolicyOperationIndex } from '../src/server/verify/inline/role-premise-coverage.ts'

const ORIGIN = 'https://app.example.test'
const GQL_KEY = 'POST /graphql#gql:mutation:deleteUser'
const NEXT_KEY = 'POST /settings#next-action:abc123'
const SIO_KEY = 'socketio:EVENT /socket.io#ns:/admin|event:kick'

test('policy-schema-premises: minted GraphQL / Server Action hints keep their protocol opId', () => {
  assert.equal(nestGqlOperationHint('Mutation', '', 'deleteUser'), GQL_KEY)
  assert.equal(
    nestGqlOperationHint('Query', "{ name: 'listUsers' }", 'ignored'),
    'POST /graphql#gql:query:listUsers',
  )
  assert.equal(serverActionOperationHint({ actionId: 'ABC123', pageRoute: '/settings' }), NEXT_KEY)
  for (const key of [GQL_KEY, NEXT_KEY, SIO_KEY]) assert.equal(canonicalRoleOperationKey(key), key)
  // Control: REST keys stay byte-identical.
  assert.equal(canonicalRoleOperationKey(' DELETE /api/users/:id '), 'DELETE /api/users/:id')
})

test('policy-schema-premises: an action id that cannot mint a `#next-action:` opId never binds (fail closed)', () => {
  const map = buildServerActionMap([
    { actionId: 'ab#cd', exportName: 'hashed', pageRoute: '/a' },
    { actionId: 'ab?cd', exportName: 'queried', pageRoute: '/b' },
    { actionId: 'abcd', exportName: 'clean', pageRoute: '/c' },
  ])
  assert.deepEqual([...map.keys()], ['clean'])
})

const hypothesis = (id: string, operationKey: string): CompiledSinkHypothesis => ({
  id,
  family: 'role_guard_tier',
  kind: 'weak_or_missing_role_guard',
  file: 'src/handlers.ts',
  line: 10,
  entrypointFile: 'src/routes.ts',
  entrypointLine: 3,
  entrypointKind: 'http',
  operationKey,
  hops: 0,
  unboundParams: [],
  codeSlice: '',
  suggestedOracle: 'intra_tenant_rbac_bfla',
  summary: 'structural fixture',
})

test('sink-digest: sink rows keep the verbatim operation key and a suffix-free path template', () => {
  const sinks = {
    truncated: false,
    hypotheses: [
      hypothesis('h1', `http:${GQL_KEY}`),
      hypothesis('h2', SIO_KEY),
      hypothesis('h3', `http:${NEXT_KEY}`),
      hypothesis('h4', 'http:GET /api/users/:id'),
    ],
  }
  const { rows } = projectStaticSurfaceIndex(null, sinks, null)
  const shape = rows.map(r => [r.operationKey, r.method, r.pathTemplate])
  assert.deepEqual(shape, [
    [`http:${GQL_KEY}`, 'POST', '/graphql'],
    [SIO_KEY, 'EVENT', '/socket.io'],
    [`http:${NEXT_KEY}`, 'POST', '/settings'],
    ['http:GET /api/users/:id', 'GET', '/api/users/:id'],
  ])
})

test('negative-knowledge: key-less multiplexed templates never collapse onto one transport path', () => {
  const cache = new NegativeKnowledgeCache()
  const base = { origin: ORIGIN, credentialKey: 'cred-a', status: 403, stateEpoch: 1 }
  const gqlProof = cache.recordNegative({
    ...base,
    method: 'post',
    pathTemplate: '/graphql#gql:mutation:deleteUser',
    exchangeId: 'x1',
  })
  assert.equal(gqlProof?.operationKey, GQL_KEY)
  const sio = cache.recordNegative({
    ...base,
    method: 'EVENT',
    pathTemplate: '/socket.io#ns:/admin|event:kick',
    exchangeId: 'x2',
  })
  assert.equal(sio?.operationKey, SIO_KEY)
  const probe = { origin: ORIGIN, method: 'POST', credentialKey: 'cred-a' }
  assert.equal(
    cache.checkNegativeCache({ ...probe, pathTemplate: '/graphql#gql:mutation:deleteUser' }, 1).hit,
    true,
  )
  // Variant: a sibling GraphQL operation on the same transport path is NOT blocked by the first proof.
  assert.equal(
    cache.checkNegativeCache({ ...probe, pathTemplate: '/graphql#gql:query:listUsers' }, 1).hit,
    false,
  )
  assert.equal(cache.checkNegativeCache({ ...probe, pathTemplate: '/graphql' }, 1).hit, false)
  // Control: REST keys stay `METHOD /normalized/path` (dynamic ids fold to `:id`, browser fragments dropped).
  const restProof = cache.recordNegative({
    ...base,
    method: 'GET',
    pathTemplate: '/api/users/42#top',
    exchangeId: 'x3',
  })
  assert.equal(restProof?.operationKey, 'GET /api/users/:id')
})

const exchange = (id: string, method: string, pathAndQuery: string): RecordedRequestExchange => ({
  exchangeId: id,
  origin: ORIGIN,
  method,
  pathAndQuery,
  requestHeaders: { 'content-type': 'application/json' },
  status: 403,
  timestampMs: 1,
})

test('rbac-weak-perm-pivot: a bare `#fragment` key ranks as REST; only protocol opIds rank as multiplexed', () => {
  const index: PolicyOperationIndex = {
    guarded: [
      GQL_KEY,
      SIO_KEY,
      'GET /docs#section',
      'POST /api/projects/:id/archive',
      'DELETE /api/projects/:id',
    ],
    weakPermOnly: ['POST /api/projects/:id/archive'],
    unguarded: [],
  }
  const exchanges = new Map([['hx_1', exchange('hx_1', 'POST', '/api/projects/7/archive')]])
  const pivot = createWeakPermPivot({
    resolveExchange: id => exchanges.get(id),
    policyIndex: () => index,
    onEvicted: () => {},
  })
  const hint = pivot.observe(
    { oracle: 'intra_tenant_rbac_bfla', terminalExchangeId: 'hx_1' },
    ['hx_1'],
    { reason: 'missing_role_restriction_premise', premiseBasis: 'weak_perm_only' },
  )
  assert.ok(hint, 'weak-perm-only missing premise yields a pivot hint')
  const listed = hint.slice(hint.indexOf('operation: ') + 'operation: '.length, -1).split(', ')
  assert.deepEqual(listed, ['GET /docs#section', 'DELETE /api/projects/:id', GQL_KEY, SIO_KEY])
})
