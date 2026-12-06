/**
 * GraphQL witness / verify-arg slot binding on multiplexed `/metadata`-style transports (pure, zero transport):
 *
 *   1. victim seed slots: GraphQL String slots (quoted inline literals, non-Name `variables` values) are free text, never
 *      closed-set enum literals; the attacker reuse check compares carried slot VALUES, never the GraphQL document text;
 *      a genuinely missing slot names every exact variable path and why it was rejected (paths only, never values).
 *   2. field-scope mint slots: `fieldPath` binds at a unique nested carrier (`input.update.x`, `filter.x.eq`), in
 *      slot-path form (`body.variables.input.x`, `body.query.arg.input.x`), and stays exactly-once.
 *   3. guard-bound privileged GraphQL mutations rank first and mint Tier-0 work units with their oracle families.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { buildAppKnowledgeIndex } from '../src/server/engine/app-knowledge-index.ts'
import {
  PRIVILEGED_GRAPHQL_ORACLES,
  rankGraphqlOperations,
} from '../src/server/engine/graphql-op-priority.ts'
import { swarmModuleSignals } from '../src/server/engine/swarm-worker.ts'
import { SWARM_UNIT_TIER } from '../src/server/engine/swarm-unit-planning.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { decodeTemplate } from '../src/server/protocol/request-compiler.ts'
import { injectFieldCanary } from '../src/server/verify/compiler/field-canary-inject.ts'
import type { TraceStep } from '../src/server/verify/compiler/trace-witness-plan.ts'
import {
  carriedRequestText,
  seedSlotMissingDetail,
  seedSlotsOf,
} from '../src/server/verify/compiler/trace-witness-seed-slots.ts'

const ORIGIN = 'http://metadata.test'
const CANARY = 'kovo_tc_7f3a91c2'
let seq = 0

function gqlStep(log: HostFactLog, persona: string, body: unknown, res: unknown = {}): TraceStep {
  const raw = JSON.stringify(body)
  const headers = { 'content-type': 'application/json' }
  const fact = log.recordExchange({
    exchangeId: `gql_${(seq += 1)}`,
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/metadata',
    status: 200,
    requestHeaders: headers,
    rawRequestBody: raw,
    responseHeaders: headers,
    rawResponseBody: JSON.stringify(res),
    actor: persona,
  })
  const tpl = decodeTemplate({
    origin: ORIGIN,
    method: 'POST',
    path: '/metadata',
    headers,
    body: raw,
  })
  return { fact, persona, tpl }
}

const seeded = (m: Map<TraceStep, string[]>): string[] => [...m.values()].flat()

test('GraphQL variable slugs that are not legal GraphQL Names seed the victim (never closed-set enums)', () => {
  const log = new HostFactLog()
  const victim = gqlStep(log, 'org_a_owner', {
    query:
      'mutation CreateApiKey($input: CreateApiKeyInput!) { createApiKey(input: $input) { id } }',
    variables: { input: { name: 'audit-key', expiresAt: '2027-01-01T00:00:00Z' } },
  })
  const attacker = gqlStep(log, 'org_a_member', {
    query:
      'mutation RevokeApiKey($input: RevokeApiKeyInput!) { revokeApiKey(input: $input) { id } }',
    variables: { input: { id: 'key_8812' } },
  })
  assert.deepEqual(seeded(seedSlotsOf([victim], carriedRequestText([attacker]), '')), [
    'body.variables.input.name',
  ])
  // A legal GraphQL Name (`ACTIVE`) stays a closed-set literal: it is never seeded, and the miss names its exact path.
  const enumOnly = gqlStep(log, 'org_a_owner', {
    query: 'mutation CreateIdp($input: CreateIdpInput!) { createIdp(input: $input) { id } }',
    variables: { input: { type: 'OIDC' } },
  })
  const carried = carriedRequestText([attacker])
  assert.equal(seedSlotsOf([enumOnly], carried, '').size, 0)
  const detail = seedSlotMissingDetail([enumOnly], carried)
  assert.match(detail, /body\.variables\.input\.type=closed_set_literal/)
  assert.doesNotMatch(detail, /OIDC/, 'diagnostics carry slot paths, never recorded values')
})

test('a quoted inline GraphQL literal is String-typed: a short lower-case value seeds the victim', () => {
  const log = new HostFactLog()
  const victim = gqlStep(log, 'org_a_owner', {
    query:
      'mutation { createWebhook(input: {targetUrl: "https://hooks.test/in", description: "ops"}) { id } }',
  })
  const attacker = gqlStep(log, 'org_b_owner', {
    query: 'mutation { deleteWebhook(input: {id: "wh_4410"}) { id } }',
  })
  assert.deepEqual(seeded(seedSlotsOf([victim], carriedRequestText([attacker]), '')), [
    'body.query.arg.input.description',
  ])
})

test('attacker reuse compares carried slot values, never GraphQL document identifiers or selections', () => {
  const log = new HostFactLog()
  const victim = gqlStep(log, 'org_a_owner', {
    query:
      'mutation CreateOneRole($input: CreateRoleInput!) { createOneRole(input: $input) { id } }',
    variables: { input: { label: 'Editor', canUpdateAllSettings: true } },
  })
  // `Editor` occurs only inside the attacker's document text (operation name + selection set).
  const attacker = gqlStep(log, 'org_a_member', {
    query:
      'mutation AssignEditorRole($input: AssignRoleInput!) { assignRole(input: $input) { id roleEditor } }',
    variables: { input: { roleId: 'role_5521', workspaceMemberId: 'wm_3301' } },
  })
  assert.deepEqual(seeded(seedSlotsOf([victim], carriedRequestText([attacker]), '')), [
    'body.variables.input.label',
  ])
  // A value the attacker request really carries (in its variables) is never the victim seed.
  const reuse = gqlStep(log, 'org_a_member', {
    query:
      'mutation UpdateOneRole($input: UpdateRoleInput!) { updateOneRole(input: $input) { id } }',
    variables: { input: { id: 'role_5521', update: { label: 'Editor' } } },
  })
  const carried = carriedRequestText([reuse])
  assert.equal(seedSlotsOf([victim], carried, '').size, 0)
  assert.match(
    seedSlotMissingDetail([victim], carried),
    /body\.variables\.input\.label=reused_by_attacker/,
  )
})

test('field-scope mint binds the canary at a unique nested GraphQL carrier and in slot-path form', () => {
  const update = JSON.stringify({
    query: 'mutation U($input: UpdateOneObjectInput!) { updateOneObject(input: $input) { id } }',
    variables: { input: { id: 'obj_1', update: { labelSingular: 'Invoice' } } },
  })
  const nested = { input: { id: 'obj_1', update: { labelSingular: CANARY } } }
  for (const segs of [
    ['labelSingular'],
    ['body', 'variables', 'input', 'update', 'labelSingular'],
  ]) {
    const out = injectFieldCanary(update, segs, CANARY)
    assert.ok(out, segs.join('.'))
    assert.deepEqual(JSON.parse(out).variables, nested, segs.join('.'))
  }
  const filter = JSON.stringify({
    query: 'query Q($filter: ObjectFilter!) { objects(filter: $filter) { edges { node { id } } } }',
    variables: { filter: { nameSingular: { eq: 'invoice' } } },
  })
  const fOut = injectFieldCanary(filter, ['nameSingular', 'eq'], CANARY)
  assert.deepEqual(JSON.parse(fOut!).variables, { filter: { nameSingular: { eq: CANARY } } })
  const inline = JSON.stringify({
    query: 'mutation { updateOneRole(input: {id: "role_1", update: {label: "Old"}}) { id } }',
  })
  for (const segs of [['label'], ['body', 'query', 'arg', 'input', 'update', 'label']]) {
    const out = injectFieldCanary(inline, segs, CANARY)
    assert.ok(out?.includes(`update: {label: \\"${CANARY}\\"}`), `${segs.join('.')}: ${out}`)
  }
  // Two carriers of the same field never guess a nested position (exactly-once, no silent mis-bind).
  const twin = JSON.stringify({
    query: 'mutation M($a: A!, $b: B!) { m(a: $a, b: $b) { id } }',
    variables: { a: { x: { label: 'one' } }, b: { y: { label: 'two' } } },
  })
  const tOut = injectFieldCanary(twin, ['label'], CANARY)
  if (tOut) assert.deepEqual(JSON.parse(tOut).variables, JSON.parse(twin).variables)
})

test('guard-bound privileged GraphQL mutations rank first and mint Tier-0 leads with their oracle families', () => {
  const ops = [
    { type: 'Query' as const, field: 'apiKeys', mount: '/metadata' },
    { type: 'Mutation' as const, field: 'archiveNote', mount: '/graphql' },
    { type: 'Mutation' as const, field: 'renameView', mount: '/metadata' },
    { type: 'Mutation' as const, field: 'mintAppSecret', mount: '/metadata' },
  ]
  const ranked = rankGraphqlOperations(
    ops,
    [{ routeHint: 'POST /metadata#gql:mutation:mintAppSecret' }],
    [],
  )
  assert.deepEqual(
    ranked.map(o => `${o.field}${o.policyBound ? '*' : ''}`),
    ['mintAppSecret*', 'archiveNote', 'renameView', 'apiKeys'],
  )
  // Ranking is structural: an unbound op with a credential-sounding name gets no privilege.
  const unbound = rankGraphqlOperations(ops, [], ['POST /api/members/promote'])
  assert.ok(unbound.every(o => !o.policyBound))

  const index = buildAppKnowledgeIndex({
    routes: [
      {
        routeKey: `${ORIGIN} POST /metadata`,
        origin: ORIGIN,
        method: 'POST',
        pathTemplate: '/metadata#gql:mutation:mintAppSecret,renameView',
        authSchemes: ['bearer'],
        isMutation: true,
        isAuthInfra: false,
        authoritative: true,
      },
    ],
    hostRolePremises: [
      {
        kind: 'role_defining_mutation',
        hostVerified: true,
        operationKey: 'POST /metadata#gql:mutation:mintAppSecret',
        requiredRole: 'admin',
        effectKind: 'role_change',
        changedField: 'role',
      },
    ],
  })
  assert.equal(index.surface.graphqlOperations[0]?.field, 'mintAppSecret')
  const signals = swarmModuleSignals(index).filter(s => s.label.startsWith('GraphQL '))
  const priv = signals.find(s => s.pathTemplate.endsWith(':mintAppSecret'))
  const plain = signals.find(s => s.pathTemplate.endsWith(':renameView'))
  assert.equal(priv?.tier, SWARM_UNIT_TIER.policy_lead)
  for (const oracle of PRIVILEGED_GRAPHQL_ORACLES)
    assert.ok(priv?.label.includes(oracle), priv?.label)
  assert.equal(plain?.tier, SWARM_UNIT_TIER.protocol_mutation)
})
