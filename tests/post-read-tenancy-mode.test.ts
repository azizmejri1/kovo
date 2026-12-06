/**
 * POST-transported reads (Next.js Server Actions, GraphQL queries, tRPC read procedures) settle on the tenancy kernel's
 * `read` mode instead of being verb-forced into `write` (which demands an attacker mutation canary a lookup-only body
 * can never carry). Genuine POST mutations keep `write` so write-mode 0-FP guarantees stay intact.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  decodeProtocolRequest,
  type ProtocolRequestInput,
} from '../src/server/protocol/operation-ir.ts'
import { evaluateLiveTenancyOrRbac } from '../src/server/verify/inline/live-tenancy-verifier.ts'
import {
  fallbackTenancyMode,
  isSemanticReadProbe,
  rpcProcedureNamesAreRead,
} from '../src/server/verify/inline/live-tenancy-write-readback.ts'

const ORIGIN = 'https://forms.example.test'
const ACTION_ID = 'c'.repeat(40)
const VICTIM_SEED = 'kovo_tc_7f3a9c1e5b8d2f4a6c0e9b7d3a5f1c8e'
const ATTACKER_MUT = 'kovo_tc_e2a4c6f8d0b1e3a5c7f9d2b4e6a8c0f1'
const SURVEY_ID = 'clsurveyvictim0001'

interface ProbeShape {
  readonly req: ProtocolRequestInput
  readonly reqText: string
  readonly resText: string
}

function modeOf(p: ProbeShape, requested?: Parameters<typeof fallbackTenancyMode>[0]): string {
  const decoded = decodeProtocolRequest(p.req)
  const read = isSemanticReadProbe({
    decoded,
    method: p.req.method ?? 'GET',
    victimSeedCanaries: [VICTIM_SEED],
    attackerMutationCanaries: [ATTACKER_MUT],
    has: (t, scope) => (scope === 'req' ? p.reqText : p.resText).includes(t),
  })
  return fallbackTenancyMode(requested, read, p.req.method ?? 'GET')
}

const naHeaders = { 'next-action': ACTION_ID, 'content-type': 'text/plain;charset=UTF-8' }
const nextAction = (body: unknown, resText: string): ProbeShape => ({
  req: {
    origin: ORIGIN,
    method: 'POST',
    path: `/environments/env1/surveys/${SURVEY_ID}/summary`,
    headers: naHeaders,
    body: JSON.stringify(body),
  },
  reqText: JSON.stringify(body),
  resText,
})
const jsonPost = (path: string, body: unknown, resText = '{}'): ProbeShape => ({
  req: {
    origin: ORIGIN,
    method: 'POST',
    path,
    headers: { 'content-type': 'application/json' },
    body,
  },
  reqText: JSON.stringify(body),
  resText,
})

test('rpcProcedureNamesAreRead reuses the shared RPC accessor classifier', () => {
  assert.equal(rpcProcedureNamesAreRead(['survey.getSummary']), true)
  assert.equal(rpcProcedureNamesAreRead(['items.list', 'user.findMany']), true)
  assert.equal(rpcProcedureNamesAreRead(['survey.update']), false)
  assert.equal(rpcProcedureNamesAreRead(['survey.getOrCreate']), false)
  assert.equal(rpcProcedureNamesAreRead(['items.list', 'items.delete']), false)
  assert.equal(rpcProcedureNamesAreRead([]), false)
})

test('POST-transported reads classify as read (never demand attacker_mutation)', () => {
  const summaryFlight = `0:{"a":"$@1"}\n1:{"survey":{"name":"${VICTIM_SEED}","responses":3}}`
  assert.equal(modeOf(nextAction([{ surveyId: SURVEY_ID }], summaryFlight)), 'read')
  const gqlQuery = jsonPost('/graphql', {
    query: 'query Survey($id: ID!) { survey(id: $id) { id name } }',
    variables: { id: SURVEY_ID },
  })
  assert.equal(modeOf(gqlQuery), 'read')
  const trpcRead = jsonPost('/api/trpc/survey.getSummary', { json: { surveyId: SURVEY_ID } })
  assert.equal(modeOf(trpcRead), 'read')
  const trpcBatchRead = jsonPost('/api/trpc/survey.getSummary,survey.list?batch=1', {
    0: { surveyId: SURVEY_ID },
    1: {},
  })
  assert.equal(modeOf(trpcBatchRead), 'read')
  assert.equal(
    modeOf({
      req: { origin: ORIGIN, method: 'GET', path: `/api/surveys/${SURVEY_ID}` },
      reqText: '',
      resText: '',
    }),
    'read',
  )
})

test('POST-transported writes keep write mode (0-FP guard)', () => {
  // Server Action carrying the attacker mutation canary (resetSurveyAction / updateSurveyAction shape).
  assert.equal(
    modeOf(
      nextAction(
        [{ surveyId: SURVEY_ID, name: ATTACKER_MUT }],
        `0:{"a":"$@1"}\n1:{"name":"${VICTIM_SEED}"}`,
      ),
    ),
    'write',
  )
  // Server Action that leaks nothing of the victim (void return / delete* ack): no structural read proof.
  assert.equal(modeOf(nextAction([{ surveyId: SURVEY_ID }], '0:{"a":"$@1"}\n1:null')), 'write')
  // Victim canary present in the request is reflection, never a read proof.
  assert.equal(
    modeOf(nextAction([{ surveyId: SURVEY_ID, note: VICTIM_SEED }], `1:{"note":"${VICTIM_SEED}"}`)),
    'write',
  )
  const gqlMutation = jsonPost(
    '/graphql',
    { query: 'mutation { deleteSurvey(id: "x") { id } }' },
    VICTIM_SEED,
  )
  assert.equal(modeOf(gqlMutation), 'write')
  assert.equal(
    modeOf(jsonPost('/api/trpc/survey.update', { json: { surveyId: SURVEY_ID } }, VICTIM_SEED)),
    'write',
  )
  assert.equal(
    modeOf(jsonPost('/api/trpc/survey.delete', { json: { surveyId: SURVEY_ID } }, VICTIM_SEED)),
    'write',
  )
  // REST POST stays write even when the response echoes victim data.
  assert.equal(modeOf(jsonPost('/api/items', { surveyId: SURVEY_ID }, VICTIM_SEED)), 'write')
  assert.equal(
    modeOf({
      req: { origin: ORIGIN, method: 'DELETE', path: `/api/surveys/${SURVEY_ID}` },
      reqText: '',
      resText: '',
    }),
    'delete',
  )
})

test('explicit requested mode always wins', () => {
  const summary = nextAction([{ surveyId: SURVEY_ID }], `1:{"name":"${VICTIM_SEED}"}`)
  assert.equal(modeOf(summary, 'write'), 'write')
  assert.equal(modeOf(jsonPost('/api/items', { name: ATTACKER_MUT }), 'read'), 'read')
  assert.equal(fallbackTenancyMode('secondary_fk_write', true, 'POST'), 'read')
})

test('live verifier: lookup-only Server Action read reaches read mode, not mutation_canary_not_sent_by_attacker', () => {
  const personas = new Map([
    [
      'org_a_owner',
      {
        handle: 'org_a_owner',
        roleLabel: 'owner',
        privilege: 'owner',
        tenantRef: 'org-a',
      } as never,
    ],
    [
      'org_b_owner',
      {
        handle: 'org_b_owner',
        roleLabel: 'owner',
        privilege: 'owner',
        tenantRef: 'org-b',
      } as never,
    ],
  ])
  const flightHdrs = { 'content-type': 'text/x-component' }
  const run = (probeBody: unknown, probeResponse: string) =>
    evaluateLiveTenancyOrRbac({
      oracle: 'tenancy_canary',
      personas,
      terminalExchangeId: 'probe',
      hostMintLedger: [
        {
          canary: VICTIM_SEED,
          ownerPersona: 'org_a_owner',
          ownerTenant: 'org-a',
          purpose: 'victim_seed',
          mintedInExchangeId: 'seed',
        },
        {
          canary: ATTACKER_MUT,
          ownerPersona: 'org_b_owner',
          ownerTenant: 'org-b',
          purpose: 'attacker_mutation',
        },
      ],
      recordedExchanges: [
        {
          exchangeId: 'seed',
          origin: ORIGIN,
          method: 'POST',
          pathAndQuery: '/api/v1/surveys',
          status: 201,
          timestampMs: 1,
          persona: 'org_a_owner',
          requestHeaders: { 'content-type': 'application/json' },
          requestJson: { name: VICTIM_SEED },
          responseJson: { id: SURVEY_ID, name: VICTIM_SEED, environmentId: 'env1' },
        },
        {
          exchangeId: 'probe',
          origin: ORIGIN,
          method: 'POST',
          pathAndQuery: `/environments/env1/surveys/${SURVEY_ID}/summary`,
          status: 200,
          timestampMs: 2,
          persona: 'org_b_owner',
          requestHeaders: naHeaders,
          requestBody: JSON.stringify(probeBody),
          responseHeaders: flightHdrs,
          responseBody: probeResponse,
        },
        {
          exchangeId: 'anon',
          origin: ORIGIN,
          method: 'POST',
          pathAndQuery: `/environments/env1/surveys/${SURVEY_ID}/summary`,
          status: 200,
          timestampMs: 3,
          requestHeaders: naHeaders,
          requestBody: JSON.stringify(probeBody),
          responseHeaders: flightHdrs,
          responseBody: '0:{"a":"$@1"}\n1:E{"digest":"NEXT_HTTP_ERROR_FALLBACK;403"}',
        },
      ],
    })
  const leak = run(
    [{ surveyId: SURVEY_ID }],
    `0:{"a":"$@1"}\n1:{"survey":{"id":"${SURVEY_ID}","name":"${VICTIM_SEED}"},"responseCount":3}`,
  )
  assert.equal(leak.evidence.mode, 'read', leak.reason)
  assert.equal(leak.confirmed, true, leak.reason)
  // Clean twin: the action denies the attacker -> never confirmed (stays write: no structural read proof).
  const denied = run(
    [{ surveyId: SURVEY_ID }],
    '0:{"a":"$@1"}\n1:E{"digest":"NEXT_HTTP_ERROR_FALLBACK;403"}',
  )
  assert.equal(denied.confirmed, false)
  // Genuine Server Action write carrying the attacker mutation canary keeps write mode.
  const write = run(
    [{ surveyId: SURVEY_ID, name: ATTACKER_MUT }],
    `0:{"a":"$@1"}\n1:{"id":"${SURVEY_ID}"}`,
  )
  assert.equal(write.evidence.mode, 'write')
})
