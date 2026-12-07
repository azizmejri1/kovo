/**
 * Witness-replay response leaf budget on RSC Flight pages: React element scaffolding (marker / tag, presentation
 * props, `svg` drawing subtrees, deep element nesting) is walked structurally, so only data-bearing leaves count
 * against `WITNESS_RESPONSE_MAX_JSON_LEAVES`; plain JSON keeps the strict cap and still fails closed.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  WITNESS_FLIGHT_MAX_STRUCTURAL_NODES,
  WITNESS_RESPONSE_MAX_JSON_LEAVES,
} from '../src/server/run-safety-budgets.ts'
import { FlightAwareLeafWalker } from '../src/server/verify/compiler/trace-witness-flight-leaves.ts'
import {
  extractFlightAwareJsonLeaves,
  parseJsonOrFlight,
} from '../src/server/verify/compiler/trace-witness-modes.ts'
import { jsonLeaves, leafLimitFailure } from '../src/server/verify/compiler/trace-witness-plan.ts'

const FLIGHT = Object.freeze({ 'content-type': 'text/x-component' })
const JSON_CT = Object.freeze({ 'content-type': 'application/json' })

const countScalars = (n: unknown): number =>
  typeof n === 'string' || typeof n === 'number'
    ? 1
    : n && typeof n === 'object'
      ? Object.values(n).reduce<number>((a, v) => a + countScalars(v), 0)
      : 0

const icon = (i: number) => [
  '$',
  'svg',
  null,
  { viewBox: '0 0 24 24', children: ['$', 'path', null, { d: `M${i} 0h24v24H0z`, fill: 'none' }] },
]
const badge = (i: number) => ['$', 'span', null, { className: `badge b${i}`, style: { gap: i } }]
const users = Array.from({ length: 60 }, (_, i) => ({
  id: `usr_${1000 + i}`,
  email: `person${i}@tenant-a.test`,
}))

/** App Router page: a shared chrome row (`$3`) rendered six times, a client table (`$L5`) fed the record row `$4`. */
function appRouterPage(): string {
  const chrome = [
    '$',
    'div',
    null,
    {
      className: 'card',
      style: { display: 'flex' },
      children: [
        ...Array.from({ length: 120 }, (_, i) => icon(i)),
        ...Array.from({ length: 60 }, (_, i) => badge(i)),
      ],
    },
  ]
  const root = [
    '$',
    'main',
    null,
    {
      className: 'shell',
      children: ['$3', '$3', '$3', '$3', '$3', '$3', ['$', '$L5', null, { users: '$4' }]],
    },
  ]
  return [
    `0:${JSON.stringify(root)}`,
    `3:${JSON.stringify(chrome)}`,
    `4:${JSON.stringify({ users })}`,
    '5:I["chunk-users",[],"UserTable"]',
  ].join('\n')
}

test('Flight page with >5,000 structural UI leaves keeps every data leaf and never trips the leaf limit', () => {
  const body = appRouterPage()
  assert.ok(
    countScalars(parseJsonOrFlight(body, FLIGHT)) > 5000,
    'fixture must overflow a naive leaf count',
  )
  const walk = extractFlightAwareJsonLeaves(body, FLIGHT)
  assert.equal(walk.truncated, false)
  assert.equal(walk.truncationCause, null)
  assert.equal(leafLimitFailure(jsonLeaves(body, FLIGHT), 'page', 'GET /page'), null)
  const values = new Set(walk.leaves.values())
  for (const u of users) {
    assert.ok(values.has(u.id) && values.has(u.email), u.id)
  }
  // Data leaf pointers keep their full element path (consumers resolve them back into the decoded page).
  assert.equal(walk.leaves.get('/3/children/6/3/users/users/0/id'), users[0]!.id)
  assert.equal(walk.leaves.get('/users/59/email'), users[59]!.email)
  // Chrome never lands in the leaf map: no element marker / tag, presentation props, or svg drawing data.
  for (const [path, v] of walk.leaves) {
    assert.ok(!/\/(?:className|style|d|viewBox)(?:\/|$)/.test(path), path)
    assert.ok(v !== '$' && v !== 'svg' && v !== 'path', path)
  }
  assert.ok(walk.leaves.size < 400, `data leaves ${walk.leaves.size}`)
})

test('deep element nesting re-roots data depth at each props object instead of failing closed', () => {
  let node: unknown = ['$', '$L9', 'row-7', { record: { id: 'doc_77', owner: { id: 'usr_9' } } }]
  for (let i = 0; i < 25; i++) node = ['$', 'section', null, { className: `l${i}`, children: node }]
  const body = `0:${JSON.stringify(node)}`
  const walk = extractFlightAwareJsonLeaves(body, FLIGHT)
  assert.equal(walk.truncated, false)
  const values = [...walk.leaves.values()]
  assert.ok(values.includes('doc_77') && values.includes('usr_9') && values.includes('row-7'))
  assert.equal(values.length, 3)
})

test('plain JSON over the leaf cap still fails closed with response_leaf_limit_exceeded', () => {
  const items = Array.from({ length: WITNESS_RESPONSE_MAX_JSON_LEAVES + 8 }, (_, i) => ({
    id: `doc_${i}`,
  }))
  const body = JSON.stringify({ items })
  const walk = extractFlightAwareJsonLeaves(body, JSON_CT)
  assert.equal(walk.truncated, true)
  assert.equal(walk.truncationCause, 'data_leaves')
  assert.equal(walk.leaves.size, WITNESS_RESPONSE_MAX_JSON_LEAVES)
  const failure = leafLimitFailure(jsonLeaves(body, JSON_CT), 'setup', 'POST /api/docs')
  assert.equal(failure?.failureCode, 'response_leaf_limit_exceeded')
  assert.match(failure?.detail ?? '', /\(cause: data_leaves\)/)
  // Element-shaped tuples in a JSON transport are plain data: no Flight scaffolding exemption.
  const tuples = JSON.stringify(Array.from({ length: 1400 }, (_, i) => badge(i)))
  const tupleWalk = extractFlightAwareJsonLeaves(tuples, JSON_CT)
  assert.equal(tupleWalk.truncated, true)
  assert.equal(
    leafLimitFailure(tupleWalk, 'list', null)?.failureCode,
    'response_leaf_limit_exceeded',
  )
})

test('Flight structural traversal budget fails closed with a structured cause', () => {
  assert.ok(WITNESS_FLIGHT_MAX_STRUCTURAL_NODES > WITNESS_RESPONSE_MAX_JSON_LEAVES)
  const tree = [
    '$',
    'ul',
    null,
    { children: Array.from({ length: 50 }, (_, i) => ['$', 'li', null, { children: `r${i}` }]) },
  ]
  const walker = new FlightAwareLeafWalker(WITNESS_RESPONSE_MAX_JSON_LEAVES, true, 40)
  walker.walk(tree, '', 0, true)
  const walk = walker.result()
  assert.equal(walk.truncated, true)
  assert.equal(walk.truncationCause, 'flight_structural_nodes')
  const structural = leafLimitFailure(walk, 'page', null)
  assert.equal(structural?.failureCode, 'response_leaf_limit_exceeded')
  assert.match(structural?.detail ?? '', /\(cause: flight_structural_nodes\)/)
  const roomy = new FlightAwareLeafWalker(WITNESS_RESPONSE_MAX_JSON_LEAVES, true)
  roomy.walk(tree, '', 0, true)
  assert.equal(roomy.result().leaves.size, 50)
})
