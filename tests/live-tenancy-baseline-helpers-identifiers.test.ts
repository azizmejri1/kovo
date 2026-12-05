/**
 * Baseline object-ID key generalization: `extractBaselineObjectIds` must carry server-generated identifiers named
 * `universalIdentifier` / `uid` / `resourceIdentifier` / `<noun>Id` (row primary keys), while FK references beside a
 * self-identifier, envelope scalars (`requestId` / `traceId`), repeated scope containers (`workspaceId`), and low-entropy
 * values stay excluded (0 FP). Mode-2 `baseline_read` must plan from a `{ id, universalIdentifier }` GraphQL listing.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { decodeTemplate } from '../src/server/protocol/request-compiler.ts'
import type { TraceStep } from '../src/server/verify/compiler/trace-witness-plan.ts'
import { planBaselineReadArms } from '../src/server/verify/compiler/trace-witness-modes.ts'
import {
  baselineIdKeyKind,
  extractBaselineObjectIds,
} from '../src/server/verify/inline/live-tenancy-baseline-helpers.ts'

const U1 = '3f2a9c1e-7b4d-4e8a-9c21-5d6e7f8a9b01'
const U2 = '8c7b6a5d-4e3f-4a1b-8c9d-0e1f2a3b4c5d'
const U3 = 'b1c2d3e4-f5a6-4b7c-8d9e-0f1a2b3c4d5e'
const U4 = 'd4e5f6a7-b8c9-4d0e-9f1a-2b3c4d5e6f70'
const W = 'e9f8a7b6-c5d4-4e3f-a2b1-c0d9e8f7a6b5'

test('identifier key classification: self vs prefixed ref vs non-identifier', () => {
  for (const k of [
    'id',
    'ID',
    'uuid',
    'uid',
    'guid',
    'universalIdentifier',
    'resourceIdentifier',
    'objectId',
    'record_id',
  ])
    assert.equal(baselineIdKeyKind(k), 'self', k)
  for (const k of [
    'surveyId',
    'webhook_id',
    'teamId',
    'folderUuid',
    'externalId',
    'workspaceId',
    'requestId',
  ])
    assert.equal(baselineIdKeyKind(k), 'ref', k)
  for (const k of ['paid', 'valid', 'android', 'ids', 'surveyIds', 'name', 'idempotencyKey'])
    assert.equal(baselineIdKeyKind(k), null, k)
})

test('generalized keys: universalIdentifier / uid / resourceIdentifier / surveyId / webhookId are extracted', () => {
  assert.deepEqual(
    extractBaselineObjectIds({ data: [{ id: U1, universalIdentifier: U2, name: 'App' }] }),
    [U1, U2],
  )
  assert.deepEqual(extractBaselineObjectIds([{ uid: U1 }, { resourceIdentifier: U2 }]), [U1, U2])
  assert.deepEqual(
    extractBaselineObjectIds({
      surveys: [
        { surveyId: U1, title: 'Q' },
        { surveyId: U2, title: 'R' },
      ],
    }),
    [U1, U2],
  )
  assert.deepEqual(extractBaselineObjectIds({ webhookId: U3, url: 'x' }), [U3])
})

test('tenant-container, telemetry, FK-reference keys and low-entropy values are not extracted (0 FP)', () => {
  // FK refs / scope containers beside the record's own id are not the baseline object.
  assert.deepEqual(
    extractBaselineObjectIds({
      id: U1,
      tenantId: U2,
      orgId: U3,
      workspaceId: U4,
      requestId: W,
      traceId: W,
    }),
    [U1],
  )
  // Envelope scalars wrapping a collection / nested entity are not row primary keys.
  assert.deepEqual(extractBaselineObjectIds({ requestId: U2, traceId: U3, items: [{ id: U1 }] }), [
    U1,
  ])
  assert.deepEqual(extractBaselineObjectIds({ requestId: U2, data: { surveyId: U1 } }), [U1])
  // A value repeated across sibling rows is a scope container, not a per-row entity ID.
  assert.deepEqual(
    extractBaselineObjectIds([
      { surveyId: U1, workspaceId: W },
      { surveyId: U2, workspaceId: W },
    ]),
    [U1, U2],
  )
  // Strict value validity still applies to every generalized key.
  assert.deepEqual(
    extractBaselineObjectIds([
      { uid: 'default' },
      { surveyId: '12345' },
      { universalIdentifier: 'aaaaaaaaaa' },
    ]),
    [],
  )
})

const ORIGIN = 'http://127.0.0.1:1'
const persona = (handle: string, tenantRef: string): ResolvedPersona =>
  ({
    id: `p_${handle}`,
    handle,
    roleLabel: handle,
    tenantRef,
    privilege: 'owner',
    originAllowlist: [ORIGIN],
  }) as never

function gqlStep(
  seq: number,
  actor: string,
  query: string,
  variables: Record<string, unknown>,
  response: unknown,
): TraceStep {
  const body = JSON.stringify({ query, variables })
  const headers = { 'content-type': 'application/json' }
  const fact = {
    exchangeId: `x${seq}`,
    seq,
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/metadata',
    status: 200,
    requestHeaders: headers,
    rawRequestBody: body,
    responseHeaders: headers,
    rawResponseBody: JSON.stringify(response),
    actor,
  } as never
  return {
    fact,
    persona: actor,
    tpl: decodeTemplate({ origin: ORIGIN, method: 'POST', path: '/metadata', headers, body }),
  }
}

test('Mode-2 baseline_read plans from a { id, universalIdentifier } listing queried by universalIdentifier', () => {
  const personas = new Map([
    ['victim', persona('victim', 'ws-a')],
    ['attacker', persona('attacker', 'ws-b')],
  ])
  const listQ =
    'query FindManyApplicationRegistrations { findManyApplicationRegistrations { id universalIdentifier name } }'
  const victimList = gqlStep(
    1,
    'victim',
    listQ,
    {},
    {
      data: { findManyApplicationRegistrations: [{ id: U1, universalIdentifier: U2, name: 'A' }] },
    },
  )
  const attackerList = gqlStep(
    2,
    'attacker',
    listQ,
    {},
    {
      data: { findManyApplicationRegistrations: [{ id: U3, universalIdentifier: U4, name: 'B' }] },
    },
  )
  const terminal = gqlStep(
    3,
    'attacker',
    'query FindApp($universalIdentifier: String!) { findApplicationRegistrationByUniversalIdentifier(universalIdentifier: $universalIdentifier) { id name } }',
    { universalIdentifier: U2 },
    { data: { findApplicationRegistrationByUniversalIdentifier: { id: U1, name: 'A' } } },
  )
  const plan = planBaselineReadArms({
    sourceLog: new HostFactLog(),
    personas,
    steps: [victimList, attackerList, terminal],
    terminal,
    hops: [],
    hasVictimSeedSetup: false,
    hasSetupFreeRbac: false,
    allowedTenantHeaders: new Set(),
    tenantHeadersByTenant: new Map(),
    templateOf: () => {
      throw new Error('unused: all exchanges are cited steps')
    },
  })
  assert.ok(plan, 'expected a Mode-2 baseline_read plan')
  assert.equal(plan.baselineId, U2)
  assert.equal(plan.victimBaseline, victimList)
  assert.equal(plan.attackerBaseline, attackerList)
})
