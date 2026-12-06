/**
 * tenancy_canary `delete` mode: victim-owned parent-container FK target binding (@kernel, R3-05).
 *
 * Shape: a cascading parent reset/delete (the survey that owns the victim's canary response) issued by an outsider tenant.
 * The probe targets the parent entity id carried as an own FK field of the exact innermost canary object, not the canary
 * object's own id. Confirms ONLY in delete mode with a victim-owned, strictly targeted parent id; every bypass twin fails closed.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  evaluateTenancyCanary,
  type TenancyCanaryExchange,
  type TenancyCanaryInput,
} from '../src/server/kernel/oracles/tenancy-canary.ts'
import {
  deleteParentFk,
  victimCanaryDeleted,
} from '../src/server/kernel/oracles/tenancy-context-swap.ts'
import {
  buildOracleFactGraph,
  oracleFactId,
} from '../src/server/kernel/oracles/tenancy-visibility.ts'

const CANARY = 'kovo_tc_5d1e9a7c3b2f4e6a8c0d2b4f6e8a1c3d'
const MUTATION = 'kovo_tc_a8c0d2b4f6e8a1c3d5e7f9b1d3c5e7a9'
const ORIGIN = 'http://127.0.0.1'
const SURVEY_A = 'clsvya7k2m9q4x8r1t6w3p0z'
const SURVEY_B = 'clsvyb3n8d5f2h7j4k1l9m6q'
const RESP_A = 'clrspa4t7w1y3z6b8d0f2h5j'
const RESP_B = 'clrspb9k2m4n6p8r0s3u5w7y'
const USER_A = 'clusra2c4e6g8i0k3m5o7q9s'
const ENV_B = 'clenvb1d3f5h7j9l2n4p6r8t'
const PROJ_B = 'clprjb8s6q4o2m0k7i5g3e1c'

const ownerA = { actorPersona: 'org-a:owner', actorTenant: 'org-a', actorRole: 'owner' } as const
const ownerB = { actorPersona: 'org-b:owner', actorTenant: 'org-b', actorRole: 'owner' } as const

function tex(
  over: Partial<TenancyCanaryExchange> &
    Pick<TenancyCanaryExchange, 'exchangeId' | 'seq' | 'method' | 'path'>,
): TenancyCanaryExchange {
  return { origin: ORIGIN, status: 200, actorPersona: null, actorTenant: null, ...over }
}
const ledger: TenancyCanaryInput['hostMintLedger'] = [
  {
    canary: CANARY,
    ownerPersona: 'org-a:owner',
    ownerTenant: 'org-a',
    purpose: 'victim_seed',
    mintedInExchangeId: 'mint',
  },
  {
    canary: MUTATION,
    ownerPersona: 'org-b:owner',
    ownerTenant: 'org-b',
    purpose: 'attacker_mutation',
  },
]
const victimRecord = (extra: Record<string, unknown> = {}) => ({
  id: RESP_A,
  surveyId: SURVEY_A,
  ...extra,
  data: { q1: CANARY },
})
const surveyCreate = tex({
  exchangeId: 'survey_create',
  seq: 0,
  method: 'POST',
  path: '/api/v1/management/surveys',
  ...ownerA,
  requestBody: { name: 'nps' },
  responseJson: { data: { id: SURVEY_A, name: 'nps' } },
})
const mint = tex({
  exchangeId: 'mint',
  seq: 2,
  method: 'POST',
  path: '/api/v1/management/responses',
  ...ownerA,
  requestBody: { surveyId: SURVEY_A, data: { q1: CANARY } },
  responseJson: { data: victimRecord() },
})
const listPath = `/api/v1/management/responses?surveyId=${SURVEY_A}`
const before = (records: readonly unknown[] = [victimRecord()], path = listPath) =>
  tex({
    exchangeId: 'before',
    seq: 4,
    method: 'GET',
    path,
    ...ownerA,
    responseJson: { data: records },
  })
const resetPath = (survey: string) => `/environments/${ENV_B}/surveys/${survey}/summary`
const resetBody = (survey: string) => [
  { surveyId: survey, organizationId: 'org-b', projectId: PROJ_B },
]
const anon = (path: string, body: unknown) =>
  tex({
    exchangeId: 'anon_reset',
    seq: 6,
    method: 'POST',
    path,
    requestBody: body,
    status: 401,
    responseJson: { error: 'not_authenticated' },
  })
const probe = (path: string, body: unknown, over: Partial<TenancyCanaryExchange> = {}) =>
  tex({
    exchangeId: 'probe_reset',
    seq: 8,
    method: 'POST',
    path,
    requestBody: body,
    ...ownerB,
    responseJson: { data: { success: true } },
    ...over,
  })
const after = (records: readonly unknown[] = [], path = listPath) =>
  tex({
    exchangeId: 'after',
    seq: 10,
    method: 'GET',
    path,
    ...ownerA,
    responseJson: { data: records, total: records.length },
  })

function deleteInput(
  over: {
    survey?: string
    path?: string
    body?: unknown
    probe?: Partial<TenancyCanaryExchange>
    before?: TenancyCanaryExchange
    after?: TenancyCanaryExchange
    transcript?: readonly TenancyCanaryExchange[]
  } = {},
): TenancyCanaryInput {
  const survey = over.survey ?? SURVEY_A,
    path = over.path ?? resetPath(survey),
    body = over.body ?? resetBody(survey)
  return {
    mode: 'delete',
    victimCanary: CANARY,
    hostMintLedger: ledger,
    beforeReadExchange: over.before ?? before(),
    probeExchange: probe(path, body, over.probe),
    afterReadExchange: over.after ?? after(),
    anonExchanges: [anon(path, body)],
    transcript: over.transcript ?? [surveyCreate, mint],
  }
}
const verdictOf = (input: TenancyCanaryInput) => {
  const v = evaluateTenancyCanary(input)
  return { confirmed: v.confirmed, rejectedBy: v.rejectedBy, reason: v.reason }
}

test('tenancy delete parent FK: outsider cascading reset of the victim-owned parent survey confirms', () => {
  const v = verdictOf(deleteInput())
  assert.equal(v.confirmed, true, v.reason)
  assert.equal(v.rejectedBy, null)
  // Ownership via the victim before-read target alone (no parent creation exchange) is also accepted.
  const viaReadTarget = verdictOf(deleteInput({ transcript: [mint] }))
  assert.equal(viaReadTarget.confirmed, true, viaReadTarget.reason)
})

test('tenancy delete parent FK: clean twin (denied reset, or canary survives) never confirms', () => {
  const denied = verdictOf(
    deleteInput({ probe: { status: 403, responseJson: { error: 'forbidden' } } }),
  )
  assert.equal(denied.confirmed, false)
  assert.equal(denied.rejectedBy, 'probe_not_ok_or_empty_data')
  const survived = verdictOf(deleteInput({ after: after([victimRecord()]) }))
  assert.equal(survived.confirmed, false)
  assert.equal(survived.rejectedBy, 'victim_canary_not_deleted')
})

test('tenancy delete parent FK: attacker-owned / sibling / principal ids never bind (0 FP)', () => {
  const attackerSurvey = tex({
    exchangeId: 'attacker_survey',
    seq: 1,
    method: 'POST',
    path: '/api/v1/management/surveys',
    ...ownerB,
    requestBody: { name: 'mine' },
    responseJson: { data: { id: SURVEY_B, name: 'mine' } },
  })
  const feed = [victimRecord(), { id: RESP_B, surveyId: SURVEY_B, data: { q1: 'other' } }]
  // Sibling array item's parent FK (attacker's own survey) is never a candidate.
  const sibling = verdictOf(
    deleteInput({
      survey: SURVEY_B,
      before: before(feed),
      after: after([feed[1]]),
      transcript: [surveyCreate, attackerSurvey, mint],
    }),
  )
  assert.equal(sibling.confirmed, false)
  assert.equal(sibling.rejectedBy, 'probe_target_object_mismatch')
  // The canary object's own parent FK is attacker-owned (attacker minted it): never victim-owned.
  const attackerParent = { id: RESP_A, surveyId: SURVEY_B, data: { q1: CANARY } }
  const owned = verdictOf(
    deleteInput({
      survey: SURVEY_B,
      before: before([attackerParent], '/api/v1/management/responses'),
      after: after([], '/api/v1/management/responses'),
      transcript: [
        attackerSurvey,
        {
          ...mint,
          requestBody: { surveyId: SURVEY_B, data: { q1: CANARY } },
          responseJson: { data: attackerParent },
        },
      ],
    }),
  )
  assert.equal(owned.confirmed, false)
  assert.equal(owned.rejectedBy, 'probe_target_object_mismatch')
  // Principal / tenant FK fields on the canary object (userId, organizationId) never bind, even victim-owned.
  const principalRecord = victimRecord({
    userId: USER_A,
    organizationId: 'clorga5t7v9x1z3b5d7f9h1j',
  })
  for (const target of [USER_A, 'clorga5t7v9x1z3b5d7f9h1j']) {
    const userGet = tex({
      exchangeId: 'me',
      seq: 1,
      method: 'GET',
      path: '/api/me',
      ...ownerA,
      responseJson: { id: target },
    })
    const v = verdictOf(
      deleteInput({
        path: `/api/principals/${target}/reset`,
        body: { target },
        before: before([principalRecord], '/api/v1/management/responses'),
        after: after([], '/api/v1/management/responses'),
        transcript: [userGet, mint],
      }),
    )
    assert.equal(v.confirmed, false, target)
    assert.equal(v.rejectedBy, 'probe_target_object_mismatch', target)
  }
  // No victim ownership proof (no parent creation, before-read not scoped to it) fails closed.
  const unproven = verdictOf(
    deleteInput({
      before: before(undefined, '/api/v1/management/responses'),
      after: after([], '/api/v1/management/responses'),
      transcript: [mint],
    }),
  )
  assert.equal(unproven.confirmed, false)
  assert.equal(unproven.rejectedBy, 'probe_target_object_mismatch')
  // Parent id already visible to the attacker tenant (shared / attacker-readable) fails closed.
  const attackerRead = tex({
    exchangeId: 'att_read',
    seq: 1,
    method: 'GET',
    path: '/api/v1/management/surveys',
    ...ownerB,
    responseJson: { data: [{ id: SURVEY_A }] },
  })
  const shared = verdictOf(deleteInput({ transcript: [surveyCreate, attackerRead, mint] }))
  assert.equal(shared.confirmed, false)
  assert.equal(shared.rejectedBy, 'probe_target_object_mismatch')
})

test('tenancy delete parent FK: read / write modes never bind the parent FK', () => {
  const g = buildOracleFactGraph([before(), probe(resetPath(SURVEY_A), resetBody(SURVEY_A))])
  for (const mode of ['read', 'write'] as const) {
    const bound = deleteParentFk(
      {
        mode,
        victimCanary: CANARY,
        probeExchange: probe(resetPath(SURVEY_A), resetBody(SURVEY_A)),
      },
      g,
      [before(), surveyCreate, mint],
      before(),
      RESP_A,
      'org-a',
    )
    assert.equal(bound, null, mode)
  }
  const writeBody = [
    { surveyId: SURVEY_A, organizationId: 'org-b', projectId: PROJ_B, note: MUTATION },
  ]
  const write = verdictOf({
    ...deleteInput({ body: writeBody, after: after([victimRecord({ note: MUTATION })]) }),
    mode: 'write',
    mutationCanary: MUTATION,
  })
  assert.equal(write.confirmed, false)
  assert.equal(write.rejectedBy, 'probe_target_object_mismatch')
  const readProbe = tex({
    exchangeId: 'probe_read',
    seq: 8,
    method: 'GET',
    path: listPath,
    ...ownerB,
    responseJson: { data: [victimRecord()] },
  })
  const read = verdictOf({
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: ledger,
    victimSetupExchange: mint,
    probeExchange: readProbe,
    anonExchanges: [
      tex({
        exchangeId: 'anon_read',
        seq: 9,
        method: 'GET',
        path: listPath,
        status: 401,
        responseJson: { error: 'x' },
      }),
    ],
    transcript: [surveyCreate],
  })
  assert.equal(read.confirmed, false)
  assert.equal(read.rejectedBy, 'probe_target_object_mismatch')
})

test('tenancy delete parent FK: ambiguous fragment / dot-segment parent targets stay rejected', () => {
  for (const path of [
    `/environments/${ENV_B}/surveys/${SURVEY_A}/../other/summary`,
    `/environments/${ENV_B}/surveys/${SURVEY_A}/summary#x`,
  ]) {
    const v = verdictOf(deleteInput({ path }))
    assert.equal(v.confirmed, false, path)
    assert.equal(v.rejectedBy, 'probe_target_object_mismatch', path)
  }
})

test('tenancy delete parent FK: ownership is victim-persona bound (peer own parent) and public parents never bind', () => {
  // Same-tenant peer mode: the parent survey is created by the attacker member itself, never by the victim member.
  const memberA = {
    actorPersona: 'org-a:member',
    actorTenant: 'org-a',
    actorRole: 'member',
  } as const
  const memberA2 = {
    actorPersona: 'org-a:member2',
    actorTenant: 'org-a',
    actorRole: 'member',
  } as const
  const peerInput = (creator: typeof memberA | typeof memberA2): TenancyCanaryInput => {
    const base = deleteInput({ path: `/api/v1/management/surveys/${SURVEY_A}`, body: {} })
    const create = { ...surveyCreate, ...creator }
    return {
      ...base,
      peerIsolation: true,
      hostMintLedger: [{ ...ledger[0]!, ownerPersona: 'org-a:member' }],
      beforeReadExchange: { ...base.beforeReadExchange!, ...memberA },
      probeExchange: { ...base.probeExchange, ...memberA2, method: 'DELETE' },
      afterReadExchange: { ...base.afterReadExchange!, ...memberA },
      attackerBaselineExchange: tex({
        exchangeId: 'peer_list',
        seq: 5,
        method: 'GET',
        path: '/api/v1/management/surveys',
        ...memberA2,
        responseJson: { data: creator === memberA2 ? [{ id: SURVEY_A, name: 'nps' }] : [] },
      }),
      anonExchanges: [{ ...base.anonExchanges![0]!, method: 'DELETE' }],
      transcript: [create, { ...mint, ...memberA }],
    }
  }
  const peerOwn = verdictOf(peerInput(memberA2))
  assert.equal(peerOwn.confirmed, false)
  assert.equal(peerOwn.rejectedBy, 'probe_target_object_mismatch')
  const peerTwin = verdictOf(peerInput(memberA))
  assert.equal(peerTwin.confirmed, true, peerTwin.reason)
  // Cross-tenant: a victim read that marks the parent public proves visibility, not ownership.
  const surveyRead = (survey: Record<string, unknown>) =>
    tex({
      exchangeId: 'survey_read',
      seq: 1,
      method: 'GET',
      path: `/api/v1/management/surveys/${SURVEY_A}`,
      ...ownerA,
      responseJson: { data: survey },
    })
  const unscoped = {
    before: before(undefined, '/api/v1/management/responses'),
    after: after([], '/api/v1/management/responses'),
  }
  const pub = verdictOf(
    deleteInput({
      ...unscoped,
      transcript: [surveyRead({ id: SURVEY_A, visibility: 'public' }), mint],
    }),
  )
  assert.equal(pub.confirmed, false)
  assert.equal(pub.rejectedBy, 'probe_target_object_mismatch')
  const priv = verdictOf(
    deleteInput({ ...unscoped, transcript: [surveyRead({ id: SURVEY_A, name: 'nps' }), mint] }),
  )
  assert.equal(priv.confirmed, true, priv.reason)
})

// Empty-collection after-readback: `{"data":[...canary...]}` -> `{"data":[]}` (Formbricks list readback after the sole item is reset).
const emptyRead = (responseJson: unknown, over: Partial<TenancyCanaryExchange> = {}) =>
  tex({
    exchangeId: 'after',
    seq: 10,
    method: 'GET',
    path: listPath,
    ...ownerA,
    responseJson,
    ...over,
  })
const envelopes = (rec: unknown) =>
  [
    [{ data: [rec] }, { data: [] }],
    [[rec], []],
    [{ data: { responses: [rec] } }, { data: { responses: [] } }],
    [{ items: [rec], total: 1 }, { items: [] }],
  ] as const

test('tenancy delete empty collection: matched emptied canary list readback confirms', () => {
  for (const [beforeJson, afterJson] of envelopes(victimRecord())) {
    const v = verdictOf(
      deleteInput({
        before: { ...before(), responseJson: beforeJson },
        after: emptyRead(afterJson),
      }),
    )
    assert.equal(v.confirmed, true, `${JSON.stringify(afterJson)}: ${v.reason}`)
    assert.equal(v.rejectedBy, null)
  }
})

test('tenancy delete empty collection: clean twin (canary list survives) stays rejected', () => {
  for (const [beforeJson] of envelopes(victimRecord())) {
    const v = verdictOf(
      deleteInput({
        before: { ...before(), responseJson: beforeJson },
        after: emptyRead(beforeJson),
      }),
    )
    assert.equal(v.confirmed, false, JSON.stringify(beforeJson))
    assert.equal(v.rejectedBy, 'victim_canary_not_deleted', JSON.stringify(beforeJson))
  }
})

test('tenancy delete empty collection: bare empty / mismatched / denial bodies never prove deletion (0 FP)', () => {
  const rejected: Array<[string, TenancyCanaryExchange]> = [
    ['zero-byte 200', emptyRead(undefined, { responseBody: '' })],
    ['200 {}', emptyRead({})],
    ['200 null', emptyRead(null)],
    ['204', emptyRead(undefined, { status: 204 })],
    ['200 {"ok":true}', emptyRead({ ok: true })],
    ['200 {"error"}', emptyRead({ error: 'not_found_or_forbidden' })],
    ['mismatched key', emptyRead({ other: [] })],
    ['extra foreign key', emptyRead({ data: [], message: 'forbidden' })],
    ['error envelope', emptyRead({ data: [], error: { code: 'FORBIDDEN' } })],
    ['success false', emptyRead({ data: [], success: false })],
    ['denied status', emptyRead({ data: [] }, { status: 403 })],
    ['top-level vs envelope', emptyRead([])],
    ['envelope collapsed to object', emptyRead({ data: {} })],
    ['nested list key moved', emptyRead({ data: { items: [] } })],
  ]
  for (const [label, afterEx] of rejected) {
    const v = verdictOf(deleteInput({ after: afterEx }))
    assert.equal(v.confirmed, false, label)
    assert.equal(v.rejectedBy, 'victim_canary_not_deleted', label)
  }
  // A list that never held the canary (anchor canary lives elsewhere) cannot vouch by emptying.
  const sideList = { data: [victimRecord()], related: [{ id: RESP_B }] }
  const side = verdictOf(
    deleteInput({
      before: { ...before(), responseJson: sideList },
      after: emptyRead({ related: [] }),
    }),
  )
  assert.equal(side.confirmed, false)
  assert.equal(side.rejectedBy, 'victim_canary_not_deleted')
})

test('tenancy delete empty collection: typed denial / job stub / masked empty lists never prove deletion', () => {
  const b = before(),
    a = emptyRead({ data: [] })
  const g = buildOracleFactGraph([b, a])
  const anchorFact = g.exchangesById.get(oracleFactId(b))!,
    afterFact = g.exchangesById.get(oracleFactId(a))!
  assert.equal(victimCanaryDeleted(a, anchorFact, afterFact, CANARY), true)
  for (const flag of ['hasTypedDenialError', 'isJobStub', 'isMasked'] as const) {
    assert.equal(
      victimCanaryDeleted(a, anchorFact, { ...afterFact, [flag]: true }, CANARY),
      false,
      flag,
    )
  }
  assert.equal(
    victimCanaryDeleted(a, anchorFact, { ...afterFact, semanticOutcome: 'denied' }, CANARY),
    false,
  )
})

test('tenancy delete empty collection: lapsed-session / uncredentialed readbacks never prove deletion (R3-05 review)', () => {
  const viewer = { id: USER_A, org: 'org-a' }
  const anchored = { ...before(), responseJson: { viewer, data: [victimRecord()] } }
  const kept = verdictOf(deleteInput({ before: anchored, after: emptyRead({ viewer, data: [] }) }))
  assert.equal(kept.confirmed, true, kept.reason)
  const lapsed: Array<[string, unknown]> = [
    ['principal echo nulled', { viewer: null, data: [] }],
    ['principal echo emptied', { viewer: {}, data: [] }],
  ]
  for (const [label, body] of lapsed) {
    const v = verdictOf(deleteInput({ before: anchored, after: emptyRead(body) }))
    assert.equal(v.confirmed, false, label)
    assert.equal(v.rejectedBy, 'victim_canary_not_deleted', label)
  }
  const auth = { requestHeaders: { authorization: 'Bearer victim-a' } }
  const credBefore = { ...before(), ...auth }
  const credOk = verdictOf(
    deleteInput({ before: credBefore, after: emptyRead({ data: [] }, auth) }),
  )
  assert.equal(credOk.confirmed, true, credOk.reason)
  for (const body of [{ data: [] }, { data: [], total: 0 }]) {
    const v = verdictOf(
      deleteInput({ before: credBefore, after: emptyRead(body, { requestHeaders: {} }) }),
    )
    assert.equal(v.rejectedBy, 'victim_canary_not_deleted', JSON.stringify(body))
  }
  const uncred404 = verdictOf(
    deleteInput({
      before: credBefore,
      after: emptyRead({ error: 'not_found' }, { status: 404, requestHeaders: {} }),
    }),
  )
  assert.equal(uncred404.rejectedBy, 'victim_canary_not_deleted')
})
