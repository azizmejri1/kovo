/**
 * Bug-hunt fixes: evaluated-expression receipts match the kernel `compute_expr` bar, NoSQL boolean receipts keep their
 * class, finding narratives never swap probe/control or attacker/victim, flow_canary KIS keeps raw custody, and typed
 * GraphQL / login-redirect denials count as auth-bypass controls.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import test, { describe, it } from 'node:test'
import type { BrokerExchangeResult } from '../src/server/boundary/transport/broker.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  claimProbeExchangeId,
  composeKernelFindingNarrative,
  roleTaggedClaimSteps,
  V11_CLAIM_PROBE_POINTER,
  type CitedClaimExchange,
  type ReplayTranscriptExchange,
} from '../src/server/engine/finding-narrative.ts'
import { HostFactLog, type HostExchangeFactInput } from '../src/server/host-fact-log.ts'
import { createKernel, type HostCanaryMintRecord } from '../src/server/kernel/index.ts'
import {
  evaluateComputeExprOracle,
  rawExpressionEchoExplainsOutput,
  type ComputeExprChallenge,
  type ComputeExprInput,
} from '../src/server/kernel/oracles/compute-expr.ts'
import {
  buildAgentScriptReceipt,
  defaultHostMintedOracle,
  HostMintedOracle,
  verifyReceipt,
  type ImpactStep,
  type ReceiptTranscriptEntry,
  type ScriptProofExchange,
} from '../src/server/proof-receipt.ts'
import {
  authDeniedStatus,
  evaluateUniversalPrimitive,
  type HostSignedRecord,
} from '../src/server/v8-oracle-families.ts'
import {
  evaluateV11Claim,
  type V11FlowCanaryClaim,
  type V11OracleClaim,
} from '../src/server/verify/adjudicator/v11-claim-adjudicator.ts'
import { authProtocolTier1Decision } from '../src/server/verify/floor/floor-recipe-engine.ts'
import { evaluateClaim, TranscriptStore } from '../src/server/verify-claims.ts'
import {
  captureFlowCanarySnapshot,
  parseKernelInputSnapshot,
  saveKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisStoreLike,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import type { KernelInputSnapshotRow } from '../src/server/store.ts'

const ORIGIN = 'https://app.example.invalid'

// ------------------------------------------------------------------------------------------------
// BH2-01: host_evaluated_expression receipts need >=2 distinct host-minted challenges (kernel parity)
// ------------------------------------------------------------------------------------------------

const EXPR_RUN = 'run-bh-compute-expr'
type Expr = ReturnType<typeof defaultHostMintedOracle.mintExpressionChallenge>
const mint = (exchangeId: string): Expr =>
  defaultHostMintedOracle.mintExpressionChallenge('ssti', '*', {
    runId: EXPR_RUN,
    origin: ORIGIN,
    method: 'GET',
    route: '/render',
    param: 'tpl',
    armRole: 'probe',
    exchangeId,
  })
const control: ScriptProofExchange = {
  exchangeId: 'c1',
  method: 'GET',
  pathAndQuery: '/render?tpl=hello',
  origin: ORIGIN,
  status: 200,
  body: '<p>hello</p>',
}
const probe = (
  id: string,
  ch: Expr,
  body = `<p>${ch.expectedOutput}</p>`,
): ScriptProofExchange => ({
  exchangeId: id,
  method: 'GET',
  pathAndQuery: `/render?tpl=${encodeURIComponent(`{{${ch.expressionSyntax}}}`)}`,
  origin: ORIGIN,
  status: 200,
  body,
  hostExpressionChallenge: ch,
})
function exprVerdict(
  exchanges: readonly ScriptProofExchange[],
  probeIds: readonly string[],
  chs: readonly Expr[],
) {
  const built = buildAgentScriptReceipt({
    origin: ORIGIN,
    runId: EXPR_RUN,
    title: 'Template evaluation',
    exchanges: [...exchanges],
    claims: [
      {
        kind: 'host_evaluated_expression',
        controlIds: ['c1'],
        probeIds: [...probeIds],
        hostMintedChallengeIds: chs.map(c => c.challengeId),
      },
    ],
  })
  assert.ok(built, 'host-minted expression claim builds a receipt')
  return verifyReceipt(built.receipt, built.transcript, { runId: EXPR_RUN })
}

test('BH2-01: one solved host-minted challenge never confirms; two distinct ones do', () => {
  const a = mint('p1'),
    b = mint('p2')
  const single = exprVerdict([control, probe('p1', a)], ['p1'], [a])
  assert.equal(
    single.confirmed,
    false,
    'single_challenge_only must not slip through host_evaluated_expression',
  )

  const two = exprVerdict([control, probe('p1', a), probe('p2', b)], ['p1', 'p2'], [a, b])
  assert.equal(two.confirmed, true, two.reason)
  assert.deepEqual(
    new Set((two.evidence as { distinctOutputs: string[] }).distinctOutputs),
    new Set([a.expectedOutput, b.expectedOutput]),
  )
})

test('BH2-01: the benign control must precede the probes and the raw expression must not be echoed', () => {
  const a = mint('p1'),
    b = mint('p2')
  const late = exprVerdict([probe('p1', a), probe('p2', b), control], ['p1', 'p2'], [a, b])
  assert.equal(late.confirmed, false, 'control recorded after the probes is control_not_prior')

  const echoed = exprVerdict(
    [control, probe('p1', a, `<p>${a.expressionSyntax} = ${a.expectedOutput}</p>`), probe('p2', b)],
    ['p1', 'p2'],
    [a, b],
  )
  assert.equal(
    echoed.confirmed,
    false,
    'a response echoing the raw expression is reflection, not evaluation',
  )
})

// ------------------------------------------------------------------------------------------------
// BH2-08: NoSQL boolean differential receipts keep `nosqli`
// ------------------------------------------------------------------------------------------------

const BOOL_RUN = 'run-bh-nosqli-boolean'
const boolOracle = new HostMintedOracle()
const step = (
  id: string,
  arm: ImpactStep['arm'],
  pathAndQuery: string,
  json: unknown,
): ImpactStep => ({
  id,
  arm,
  method: 'GET',
  status: 200,
  route: '/search',
  pathAndQuery,
  json,
  actor: { handle: 'anon', role: null, tenant: null, auth: 'unknown', sameSite: null },
})
function booleanReceipt(vulnClass: string) {
  const rows = { rows: [{ id: 1 }, { id: 2 }] },
    empty = { rows: [] }
  const entries: ReceiptTranscriptEntry[] = [],
    exchangeIds: string[] = []
  for (const round of [1, 2]) {
    const pair = boolOracle.mintBooleanPair('kovo', {
      style: 'single_quote',
      param: 'q',
      binding: { runId: BOOL_RUN, origin: ORIGIN, method: 'GET', route: '/search' },
    })
    for (const [id, minted, arm, json] of [
      [`b${round}`, 'baseline', 'control', rows],
      [`c${round}`, 'true', 'control', rows],
      [`p${round}`, 'false', 'probe', empty],
    ] as const) {
      const stamp = boolOracle.stampBooleanPairArm(pair, minted, { exchangeId: id })
      entries.push({
        exchangeId: id,
        origin: ORIGIN,
        hostBooleanPair: stamp,
        ...(minted === 'baseline' ? { evidenceRole: 'benign_baseline' } : {}),
        step: step(id, arm, `/search?q=${encodeURIComponent(stamp.mintedValue)}`, json),
      })
      exchangeIds.push(id)
    }
  }
  const receipt = {
    vulnClass,
    target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/search?q=kovo', param: 'q' },
    exchangeIds,
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta: 'The false predicate empties the result set.',
  }
  return verifyReceipt(
    receipt,
    { runId: BOOL_RUN, entries },
    { hostMintedOracle: boolOracle, runId: BOOL_RUN },
  )
}

test('BH2-08: a NoSQL boolean differential keeps vulnClass nosqli under the same boolean rule as SQL', () => {
  const sql = booleanReceipt('sqli')
  assert.equal(sql.confirmed, true, sql.reason)
  const nosql = booleanReceipt('nosqli')
  assert.equal(nosql.confirmed, true, nosql.reason)
  assert.equal(nosql.rule, 'boolean')
  assert.equal(nosql.vulnClass, 'nosqli', 'CWE-943 class must not collapse to sqli (CWE-89)')

  const exchanges: ScriptProofExchange[] = ['c1', 'v1', 'c2', 'v2'].map((id, i) => ({
    exchangeId: id,
    method: 'GET',
    pathAndQuery: `/api/items?q=${i % 2 ? 'x_false' : 'x'}`,
    origin: ORIGIN,
    status: 200,
    body: i % 2 ? '[]' : '[1]',
  }))
  const claim = { kind: 'structural_diff', controlIds: ['c1', 'c2'], variantIds: ['v1', 'v2'] }
  const of = (extra: Record<string, unknown>) =>
    buildAgentScriptReceipt({
      origin: ORIGIN,
      title: 'boolean differential',
      exchanges,
      claims: [{ ...claim, ...extra }],
    })?.receipt.vulnClass
  assert.equal(of({ vulnClass: 'nosqli' }), 'nosqli')
  assert.equal(of({ vulnClass: 'nosql_injection' }), 'nosqli')
  assert.equal(of({}), 'sqli', 'unlabelled boolean differentials stay sqli')
})

// ------------------------------------------------------------------------------------------------
// BH2-02 / BH2-04: narrative role tagging and attacker/victim attribution
// ------------------------------------------------------------------------------------------------

test('BH2-02: every v11 claim kind names its probe pointer; a trailing masked GraphQL replay is never the probe', () => {
  const claims: Record<string, V11OracleClaim> = {
    field_scope_rls: {
      oracle: 'field_scope_rls',
      canary: 'k',
      objectId: 'o',
      fieldPath: 'ssn',
      privilegedExchangeId: 'priv',
      witnessExchangeId: 'wit',
    },
    identity_binding: {
      oracle: 'identity_binding',
      canary: 'k',
      attackerPrincipal: 'a',
      victimPrincipal: 'v',
      bindingExchangeId: 'bind',
      selfReadExchangeId: 'self',
    },
    anti_abuse_parity: {
      oracle: 'anti_abuse_parity',
      invalidBurstExchangeIds: ['b1'],
      validControlExchangeId: 'valid',
    },
    flow_canary: {
      oracle: 'flow_canary',
      canary: 'k',
      seedExchangeId: 'seed',
      probeExchangeId: 'fprobe',
      anonControlExchangeId: 'anon',
    },
    intra_tenant_rbac: {
      oracle: 'intra_tenant_rbac',
      probeExchangeId: 'rprobe',
      afterReadExchangeId: 'after',
    },
  }
  const expected = {
    field_scope_rls: 'wit',
    identity_binding: 'self',
    anti_abuse_parity: 'valid',
    flow_canary: 'fprobe',
    intra_tenant_rbac: 'rprobe',
  }
  assert.deepEqual(Object.keys(V11_CLAIM_PROBE_POINTER).sort(), Object.keys(claims).sort())
  for (const [kind, claim] of Object.entries(claims))
    assert.equal(claimProbeExchangeId(claim), expected[kind as keyof typeof expected], kind)

  const gql = (exchangeId: string, persona: string, status = 200): CitedClaimExchange => ({
    exchangeId,
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/graphql',
    status,
    persona,
  })
  const cited = [
    gql('mint', 'p_high'),
    gql('priv', 'p_high'),
    gql('wit', 'p_low'),
    gql('mask', 'p_low'),
  ]
  const steps = roleTaggedClaimSteps(cited, {
    probeExchangeId: claimProbeExchangeId(claims.field_scope_rls!),
    targetPathAndQuery: '/graphql',
  })
  assert.deepEqual(
    steps.filter(s => s.sessionRole === 'probe').map(s => s.exchangeId),
    ['wit'],
    'the leaking witness is the probe',
  )
  assert.equal(steps.find(s => s.exchangeId === 'mask')?.sessionRole, 'control')
})

test('BH2-04: a victim after-readback cited after the probe never becomes the attacker', () => {
  const ex = (
    exchangeId: string,
    personaHandle: string,
    sessionRole: 'probe' | 'control',
    method = 'DELETE',
    path = '/api/projects/p_9',
  ): ReplayTranscriptExchange => ({
    exchangeId,
    origin: ORIGIN,
    method,
    pathAndQuery: path,
    status: 200,
    personaHandle,
    sessionRole,
  })
  const exchanges = [
    ex('priv', 'org_admin', 'control'),
    ex('probe', 'org_viewer', 'probe'),
    ex('after', 'org_owner', 'control', 'GET'),
  ]
  const story = composeKernelFindingNarrative({
    vulnClass: 'bfla',
    attribution: {
      label: 'broken function level authorization',
      impact: 'A low role can delete projects.',
      remediation: 'Check roles.',
    },
    method: 'DELETE',
    path: '/api/projects/p_9',
    hopActors: exchanges.map(e => e.personaHandle),
    hopCount: 1,
    exchanges,
  })
  assert.equal(story.actorMode, 'cross_account')
  assert.match(story.reason, /signed in as org_viewer/, story.reason)
  assert.doesNotMatch(
    story.reason,
    /signed in as org_owner/,
    'the after-readback persona is never the attacker',
  )
})

// ------------------------------------------------------------------------------------------------
// BH2-09: flow_canary KIS keeps raw (pre-alignment) custody
// ------------------------------------------------------------------------------------------------

const CANARY = 'kovo_fc_7d1e3a9b5c2f4e80b6'
const persona = (handle: string, tenantRef: string): ResolvedPersona =>
  ({
    id: handle,
    handle,
    roleLabel: 'owner',
    tenantRef,
    privilege: 'owner',
    authKind: 'bearer',
    secret: 'never-persisted',
    canaryMarkers: [],
  }) as unknown as ResolvedPersona
const PERSONAS = new Map([
  ['org_a_owner', persona('org_a_owner', 'org_a')],
  ['org_b_owner', persona('org_b_owner', 'org_b')],
])
const MINT: HostCanaryMintRecord = {
  canary: CANARY,
  ownerPersona: 'org_a_owner',
  ownerTenant: 'org-a',
  purpose: 'victim_seed',
  mintedInExchangeId: 'seed',
  mintedSeq: 1,
}
function flowLog(): HostFactLog {
  const log = new HostFactLog({})
  const authed = {
    accept: 'application/json',
    authorization: 'Bearer bh-kis-bearer-credential-5e2a',
    origin: ORIGIN,
  }
  const rows: Omit<HostExchangeFactInput, 'origin' | 'responseHeaders'>[] = [
    {
      seq: 1,
      exchangeId: 'seed',
      actor: 'org_a_owner',
      status: 201,
      method: 'POST',
      pathAndQuery: '/api/docs',
      requestHeaders: authed,
      rawRequestBody: JSON.stringify({ title: CANARY }),
      rawResponseBody: '{"id":"doc_1"}',
    },
    {
      seq: 2,
      exchangeId: 'probe',
      actor: 'org_b_owner',
      status: 200,
      method: 'GET',
      pathAndQuery: '/api/docs/doc_1',
      requestHeaders: authed,
      rawRequestBody: null,
      rawResponseBody: JSON.stringify({ id: 'doc_1', title: CANARY }),
    },
    {
      seq: 3,
      exchangeId: 'anon',
      actor: null,
      status: 401,
      method: 'GET',
      pathAndQuery: '/api/docs/doc_1',
      requestHeaders: { accept: 'application/json' },
      rawRequestBody: null,
      rawResponseBody: '{"error":"unauthorized"}',
    },
  ]
  for (const r of rows)
    log.recordExchange({
      origin: ORIGIN,
      responseHeaders: { 'content-type': 'application/json' },
      actorTenant: r.actor ? (PERSONAS.get(r.actor)?.tenantRef ?? null) : null,
      ...r,
    })
  return log
}

test('BH2-09: captureFlowCanarySnapshot preserves raw facts, raw verdict and flowEnvelopeAligned', () => {
  const rows: KernelInputSnapshotRow[] = []
  const store: KisStoreLike = {
    insertKernelInputSnapshot: r => {
      const row = { ...r, id: `kis_${rows.length}`, createdAt: 'now' } as KernelInputSnapshotRow
      rows.push(row)
      return row
    },
  }
  const claim: V11FlowCanaryClaim = {
    oracle: 'flow_canary',
    canary: CANARY,
    seedExchangeId: 'seed',
    probeExchangeId: 'probe',
    anonControlExchangeId: 'anon',
  }
  const out = evaluateV11Claim(claim, {
    kernel: createKernel(),
    factLog: flowLog(),
    personas: PERSONAS,
    hostMintLedger: [MINT],
    kisSink: { store, runId: 'r', attemptIndex: 0 },
  })
  assert.equal(
    out.evidence.flowEnvelopeAligned,
    true,
    'fixture exercises the envelope-aligned re-judgement',
  )
  assert.equal(
    out.evidence.probeExchangeId,
    'probe',
    'BH2-02: the adjudication carries its explicit probe pointer',
  )
  const snap = parseKernelInputSnapshot(rows[0]!.snapshotJson)
  assert.ok(snap)
  assert.equal(snap.flowEnvelopeAligned, true)
  assert.equal(
    snap.verdict.confirmed,
    out.confirmed,
    'facts/verdict stay the adjudicated kernel input',
  )
  assert.equal(
    snap.rawVerdict?.reasonCode,
    'anon_target_mismatch',
    'the raw kernel verdict survives',
  )
  const rawProbe = snap.rawFacts?.find(f => f.exchangeId === 'probe'),
    alignedProbe = snap.facts.find(f => f.exchangeId === 'probe')
  assert.ok(rawProbe && alignedProbe)
  assert.ok(
    Object.keys(rawProbe.requestHeaders ?? {}).includes('origin'),
    'raw custody keeps the pre-alignment envelope header',
  )
  assert.ok(!Object.keys(alignedProbe.requestHeaders ?? {}).includes('origin'))
  assert.ok(
    !rows[0]!.snapshotJson.includes('bh-kis-bearer-credential-5e2a'),
    'raw facts are sanitized too',
  )

  const plain: KernelInputSnapshotV1 = captureFlowCanarySnapshot(
    {
      canary: CANARY,
      mintLedger: new Map(),
      factLog: [],
      seedExchangeId: 's',
      probeExchangeId: 'p',
      anonControlExchangeId: 'a',
    },
    {
      confirmed: false,
      reasonCode: 'canary_unminted',
      rejectedBy: 'flow_canary',
      reason: 'x',
      missingFact: null,
      oracleId: 'flow_canary',
    } as never,
  )
  assert.equal(plain.flowEnvelopeAligned, false)
  assert.equal(plain.rawFacts, undefined)
  assert.equal(saveKernelInputSnapshot(store, plain, { runId: 'r', attemptIndex: 1 }).saved, true)
})

// ------------------------------------------------------------------------------------------------
// BH4-07: typed GraphQL / login-redirect denials are auth-bypass controls
// ------------------------------------------------------------------------------------------------

const GQL_BODY = JSON.stringify({ query: 'query Me { me { id email plan } }' })
const GQL_DENIED = JSON.stringify({
  data: null,
  errors: [{ message: 'Not authenticated', extensions: { code: 'UNAUTHENTICATED' } }],
})
const GQL_DATA = JSON.stringify({
  data: { me: { id: 'u_1', email: 'owner@tenant-a.example', plan: 'enterprise' } },
})
const broker = (
  path: string,
  method: string,
  status: number,
  body: string,
  respHeaders: Record<string, string> = {},
): BrokerExchangeResult =>
  ({
    origin: ORIGIN,
    finalOrigin: ORIGIN,
    redirectOrigins: [],
    method,
    pathAndQuery: path,
    personaHandle: 'member_a',
    status,
    mediaType: 'application/json',
    reqHeaders: { 'content-type': 'application/json' },
    respHeaders,
    setCookies: [],
    bodyPreview: body,
    body,
    bodySha256: '',
    bodyBytes: body.length,
    bodyTruncated: false,
    durationMs: 1,
  }) as unknown as BrokerExchangeResult

test('BH4-07: GraphQL 200 + UNAUTHENTICATED and 302 -> /login are denied auth-bypass controls', () => {
  const rec = (
    id: string,
    ts: number,
    ex: BrokerExchangeResult,
    requestBody?: string,
  ): HostSignedRecord => ({
    id,
    hostSignature: 'f'.repeat(64),
    timestampMs: ts,
    status: ex.status,
    method: ex.method,
    route: ex.pathAndQuery.split('?')[0]!,
    pathAndQuery: ex.pathAndQuery,
    actorId: ex.personaHandle,
    body: ex.body,
    json: ex.body ? JSON.parse(ex.body) : undefined,
    requestHeaders: ex.reqHeaders,
    responseHeaders: ex.respHeaders,
    ...(requestBody ? { requestBody } : {}),
  })
  const gqlControl = broker('/graphql', 'POST', 200, GQL_DENIED),
    gqlProbe = broker('/graphql', 'POST', 200, GQL_DATA)
  assert.equal(authDeniedStatus(rec('c', 1, gqlControl, GQL_BODY)), 401)
  assert.equal(
    authDeniedStatus(rec('c', 1, gqlProbe, GQL_BODY)),
    null,
    'a substantive GraphQL answer is not a denial',
  )
  const redirect = broker('/api/me', 'GET', 302, '', { location: '/login?next=%2Fapi%2Fme' })
  assert.equal(authDeniedStatus(rec('r', 1, redirect)), 401)
  assert.equal(
    authDeniedStatus(rec('r', 1, broker('/api/me', 'GET', 302, '', { location: '/api/v2/me' }))),
    null,
  )

  const prim = evaluateUniversalPrimitive('access_differential', {
    control: rec('c', 1, gqlControl, GQL_BODY),
    variant: rec('v', 2, gqlProbe, GQL_BODY),
    bindRoute: true,
    requireChronology: true,
    verifySignature: () => true,
  })
  assert.equal(prim.satisfied, true, prim.reason)

  const decide = (c: BrokerExchangeResult, p: BrokerExchangeResult, body?: string) =>
    authProtocolTier1Decision({
      control: { exchange: c, exchangeId: 'ctl', ...(body ? { requestBody: body } : {}) },
      probe: { exchange: p, exchangeId: 'prb', ...(body ? { requestBody: body } : {}) },
      origin: ORIGIN,
    })
  const gql = decide(gqlControl, gqlProbe, GQL_BODY)
  assert.equal(gql.satisfied, true, gql.reason)
  const rest = decide(redirect, broker('/api/me', 'GET', 200, GQL_DATA))
  assert.equal(rest.satisfied, true, rest.reason)
  // 0-FP: the variant must still be a substantive 2xx — a second denial never confirms.
  assert.equal(
    decide(gqlControl, broker('/graphql', 'POST', 200, GQL_DENIED), GQL_BODY).satisfied,
    false,
  )
  assert.equal(decide(redirect, redirect).satisfied, false)
})

// ------------------------------------------------------------------------------------------------
// R3-05 bypass corpus pins (tests/parity/corpus/bh2-01-*.json, bh4-07-*.json): every rejecting FP
// variant must reject on the real kernel entry point, and each entry point keeps a confirming twin.
// ------------------------------------------------------------------------------------------------

interface R305Pin {
  id: string
  side: 'fp' | 'tp'
  entryPoint: 'verifyReceipt' | 'evaluateClaim' | 'access_differential' | 'authProtocolTier1'
  scenario?: string
  expectedReason?: string
  control?: Record<string, unknown>
  variant?: Record<string, unknown>
  probe?: Record<string, unknown>
}
const pinsOf = (id: string): R305Pin[] =>
  (
    JSON.parse(readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8')) as {
      r305Pins: R305Pin[]
    }
  ).r305Pins

function receiptScenario(scenario: string): boolean {
  const a = mint('p1'),
    b = mint('p2')
  const v =
    scenario === 'single_challenge'
      ? exprVerdict([control, probe('p1', a)], ['p1'], [a])
      : scenario === 'duplicate_challenge'
        ? exprVerdict([control, probe('p1', a), probe('p2', a)], ['p1', 'p2'], [a, a])
        : scenario === 'late_control'
          ? exprVerdict([probe('p1', a), probe('p2', b), control], ['p1', 'p2'], [a, b])
          : scenario === 'raw_echo'
            ? exprVerdict(
                [
                  control,
                  probe('p1', a, `<p>${a.expressionSyntax} = ${a.expectedOutput}</p>`),
                  probe('p2', b),
                ],
                ['p1', 'p2'],
                [a, b],
              )
            : scenario === 'two_distinct'
              ? exprVerdict([control, probe('p1', a), probe('p2', b)], ['p1', 'p2'], [a, b])
              : assert.fail(`unknown receipt scenario ${scenario}`)
  return v.confirmed
}

function claimScenario(scenario: string): boolean {
  const runId = 'run-bh-r305-claims'
  const store = new TranscriptStore()
  const hex = (t: string) => createHash('sha256').update(t).digest('hex')
  const rec = (role: 'control' | 'probe', body: string, rawRequestBody?: string) =>
    store.record({
      op: 'http' as const,
      startedAt: 1000,
      durationMs: 5,
      request: {
        origin: ORIGIN,
        method: role === 'probe' ? 'POST' : 'GET',
        pathAndQuery: role === 'probe' ? '/api/v1/render' : '/api/v1/render?view=control',
        headers: {},
        bodyBytes: rawRequestBody ? Buffer.byteLength(rawRequestBody) : 0,
        bodySha256: hex(rawRequestBody ?? ''),
        sessionRole: role,
        personaHandle: role === 'probe' ? 'member_a' : 'viewer_a',
        nonce: `n-${role}-${store.list().length}`,
      },
      response: {
        status: 200,
        headers: {},
        bodyBytes: Buffer.byteLength(body),
        bodySha256: hex(body),
        mediaType: 'application/json',
      },
      body,
      ...(rawRequestBody ? { rawRequestBody } : {}),
    })
  const ctl = () =>
    rec('control', JSON.stringify({ rendered: 'welcome page for the member dashboard template' }))
  const prb = (ch: Expr) => {
    const r = rec(
      'probe',
      JSON.stringify({ rendered: `rendered ${ch.expectedOutput} ok` }),
      JSON.stringify({ template: `{{ ${ch.expressionSyntax} }}` }),
    )
    const bound = defaultHostMintedOracle.bindExpressionChallenge(
      ch,
      {
        origin: ORIGIN,
        method: 'POST',
        route: '/api/v1/render',
        armRole: 'probe',
        exchangeId: r.exchangeId,
      },
      r.exchangeId,
    )
    store.updateHostStamps(r.exchangeId, { hostExpressionChallenge: bound })
    return r.exchangeId
  }
  const a = defaultHostMintedOracle.mintExpressionChallenge('ssti', '*', { runId })
  const b = defaultHostMintedOracle.mintExpressionChallenge('ssti', '*', { runId })
  let controlIds: string[], probeIds: string[], chs: Expr[]
  if (scenario === 'decoy_prior_control') {
    // An early decoy control satisfies a min(control) < min(probe) check while the PAIRED control (controlIds[0]) is late.
    const decoy = ctl().exchangeId
    probeIds = [prb(a), prb(b)]
    controlIds = [ctl().exchangeId, decoy]
    chs = [a, b]
  } else if (scenario === 'trailing_recheck_control') {
    // prove_injection_differential shape: the paired benign control is prior; a post-probe benign recheck is legitimate.
    const first = ctl().exchangeId
    probeIds = [prb(a), prb(b)]
    controlIds = [first, ctl().exchangeId]
    chs = [a, b]
  } else {
    controlIds = [ctl().exchangeId]
    chs =
      scenario === 'single_challenge'
        ? [a]
        : scenario === 'two_distinct'
          ? [a, b]
          : assert.fail(`unknown claim scenario ${scenario}`)
    probeIds = chs.map(prb)
  }
  const res = evaluateClaim(
    store,
    {
      kind: 'host_evaluated_expression',
      controlIds,
      probeIds,
      hostMintedChallengeIds: chs.map(c => c.challengeId),
    },
    { runId },
  )
  return res.passed
}

const signed = (r: Record<string, unknown>): HostSignedRecord =>
  ({
    hostSignature: 'f'.repeat(64),
    json: r.body ? JSON.parse(r.body as string) : undefined,
    ...r,
  }) as HostSignedRecord
const brokerOf = (b: Record<string, unknown>): BrokerExchangeResult =>
  broker(
    b.pathAndQuery as string,
    b.method as string,
    b.status as number,
    b.body as string,
    (b.respHeaders ?? {}) as Record<string, string>,
  )

for (const caseId of [
  'bh2-01-host-expr-single-or-late-control-opus-fp',
  'bh4-07-typed-denial-op-mismatch-opus-fp',
]) {
  test(`R3-05 bypass pins: ${caseId} rejects every FP variant and keeps its confirming twin`, () => {
    const pins = pinsOf(caseId)
    for (const ep of new Set(pins.map(p => p.entryPoint))) {
      const sides = new Set(pins.filter(p => p.entryPoint === ep).map(p => p.side))
      assert.ok(
        sides.has('fp') && sides.has('tp'),
        `${caseId} ${ep} needs both an FP pin and a confirming twin`,
      )
    }
    for (const pin of pins) {
      let confirmed: boolean,
        reason = ''
      if (pin.entryPoint === 'verifyReceipt') confirmed = receiptScenario(pin.scenario!)
      else if (pin.entryPoint === 'evaluateClaim') confirmed = claimScenario(pin.scenario!)
      else if (pin.entryPoint === 'access_differential') {
        const d = evaluateUniversalPrimitive('access_differential', {
          control: signed(pin.control!),
          variant: signed(pin.variant!),
          bindRoute: true,
          requireChronology: true,
          verifySignature: () => true,
        })
        confirmed = d.satisfied
        reason = d.reason
      } else {
        const body = (x: Record<string, unknown>) =>
          typeof x.requestBody === 'string' ? { requestBody: x.requestBody } : {}
        const d = authProtocolTier1Decision({
          control: { exchange: brokerOf(pin.control!), exchangeId: 'ctl', ...body(pin.control!) },
          probe: { exchange: brokerOf(pin.probe!), exchangeId: 'prb', ...body(pin.probe!) },
          origin: ORIGIN,
        })
        confirmed = d.satisfied
        reason = d.reason
      }
      assert.equal(confirmed, pin.side === 'tp', `${pin.id} (${pin.side}) ${reason}`)
      if (pin.expectedReason) assert.equal(reason, pin.expectedReason, pin.id)
    }
  })
}

// ------------------------------------------------------------------------------------------------
// Search/query-echoing pages: an echo of the expression only vetoes when it can explain the output
// ------------------------------------------------------------------------------------------------

const FILLER = `<div class="hint">${'Results are ranked by relevance across all indexed spaces. '.repeat(2)}</div>`
/** Search-page shape: evaluated output in its own element, query echoed later in an unrelated link. */
const searchPage = (out: string, echo: string): string =>
  `<html><body><div class="results"><span>${out}</span></div>\n${FILLER}\n` +
  `<a class="refine" href="/search?text=${echo}">Refine search</a></body></html>`

test('echo veto predicate: only an output > 64 chars and a markup boundary away from every echo survives', () => {
  const expr = '4817*3923',
    out = String(4817n * 3923n)
  const pad = (n: number) => 'x'.repeat(n)
  assert.equal(rawExpressionEchoExplainsOutput(`<p>${out}</p>`, expr, out), false, 'no echo')
  assert.equal(rawExpressionEchoExplainsOutput(searchPage(out, expr), expr, out), false)
  assert.equal(rawExpressionEchoExplainsOutput(`<p>${expr}</p>`, expr, out), true, 'echo only')
  assert.equal(rawExpressionEchoExplainsOutput(`<p>${expr} = ${out}</p>`, expr, out), true)
  assert.equal(
    rawExpressionEchoExplainsOutput(`${expr}${pad(63)}<${out}`, expr, out),
    true,
    'gap 64',
  )
  assert.equal(
    rawExpressionEchoExplainsOutput(`${expr}${pad(64)}<${out}`, expr, out),
    false,
    'gap 65',
  )
  assert.equal(
    rawExpressionEchoExplainsOutput(`${expr} ${pad(200)} ${out}`, expr, out),
    true,
    'same unseparated text segment',
  )
  assert.equal(
    rawExpressionEchoExplainsOutput(searchPage(`9${out}8`, expr), expr, out),
    true,
    'unbounded output',
  )
  assert.equal(
    rawExpressionEchoExplainsOutput(
      `<a href="/search?text=${expr}">again</a>${FILLER}<p>${expr.replace('*', '%2A')} = ${out}</p>`,
      expr,
      out,
    ),
    true,
    'a percent-encoded echo adjacent to every output still vetoes',
  )
  assert.equal(
    rawExpressionEchoExplainsOutput(`<p>${out}</p>${FILLER}<p>${expr} ${out}</p>`, expr, out),
    false,
    'one independent output suffices',
  )
  assert.equal(
    rawExpressionEchoExplainsOutput(`<p>${out}</p>`, '', out),
    true,
    'empty expr fails closed',
  )
})

describe('compute_expr oracle: search page echoing the query apart from the evaluated output', () => {
  const ex = (exchangeId: string, seq: number, text: string, body: string) => ({
    exchangeId,
    seq,
    method: 'GET',
    pathAndQuery: `/bin/view/Main/SolrSearch?text=${text}`,
    status: 200,
    responseHeaders: { 'content-type': 'text/html' },
    responseBody: body,
  })
  const LITERAL = 'kovo-benign-search-q7m2'
  const challenge = (
    id: string,
    seq: number,
    a: string,
    b: string,
    body: (expr: string, out: string) => string = (e, o) => searchPage(o, e),
    text?: (expr: string, out: string) => string,
  ): ComputeExprChallenge => {
    const expr = `${a}*${b}`,
      expected = String(BigInt(a) * BigInt(b))
    return {
      expr,
      factors: [a, b],
      expected,
      exchange: ex(id, seq, text ? text(expr, expected) : expr, body(expr, expected)),
    }
  }
  const input = (o: Partial<ComputeExprInput> = {}): ComputeExprInput => ({
    vulnClass: 'ssti',
    benignControl: {
      literal: LITERAL,
      exchange: ex('ctl', 1, LITERAL, searchPage('0 results', LITERAL)),
    },
    challengeA: challenge('ca', 2, '4817', '3923'),
    challengeB: challenge('cb', 3, '6271', '5039'),
    ...o,
  })
  const code = (o: Partial<ComputeExprInput> = {}) => evaluateComputeExprOracle(input(o)).reasonCode

  it('confirms two distinct challenges whose outputs sit apart from the echoed query', () => {
    const v = evaluateComputeExprOracle(input())
    assert.equal(v.confirmed, true, v.reason)
  })

  it('rejects echo-only and adjacent `expr = output` bodies as raw_expression_echoed', () => {
    assert.equal(
      code({ challengeA: challenge('ca', 2, '4817', '3923', e => `<p>${e}</p>`) }),
      'raw_expression_echoed',
    )
    assert.equal(
      code({ challengeB: challenge('cb', 3, '6271', '5039', (e, o) => `<p>${e} = ${o}</p>`) }),
      'raw_expression_echoed',
    )
  })

  it('rejects an output embedded in a longer digit run even when far from the echo', () => {
    assert.equal(
      code({ challengeA: challenge('ca', 2, '4817', '3923', (e, o) => searchPage(`9${o}8`, e)) }),
      'raw_expression_echoed',
    )
  })

  it('rejects an answer carried in the request even with a separated echo', () => {
    assert.equal(
      code({ challengeA: challenge('ca', 2, '4817', '3923', undefined, (e, o) => `${e}&n=${o}`) }),
      'answer_in_request',
    )
  })

  it('rejects benign-control leakage of an answer', () => {
    const leaky = ex('ctl', 1, LITERAL, searchPage(String(4817n * 3923n), LITERAL))
    assert.equal(
      code({ benignControl: { literal: LITERAL, exchange: leaky } }),
      'answer_in_benign_control',
    )
  })
})

test('host_evaluated_expression receipts: separated query echo confirms; echo-explained outputs never do', () => {
  const a = mint('p1'),
    b = mint('p2')
  const echoPage = (ch: Expr) => searchPage(ch.expectedOutput, `{{${ch.expressionSyntax}}}`)
  const ok = exprVerdict(
    [control, probe('p1', a, echoPage(a)), probe('p2', b, echoPage(b))],
    ['p1', 'p2'],
    [a, b],
  )
  assert.equal(ok.confirmed, true, ok.reason)
  const bodies: Record<string, (ch: Expr) => string> = {
    echo_only: ch => `<p>${ch.expressionSyntax}</p>`,
    adjacent: ch => `<p>${ch.expressionSyntax} = ${ch.expectedOutput}</p>`,
    unbounded: ch => searchPage(`9${ch.expectedOutput}8`, ch.expressionSyntax),
  }
  for (const [name, body] of Object.entries(bodies)) {
    const v = exprVerdict(
      [control, probe('p1', a, body(a)), probe('p2', b, echoPage(b))],
      ['p1', 'p2'],
      [a, b],
    )
    assert.equal(v.confirmed, false, name)
  }
  const carried = {
    ...probe('p1', a, echoPage(a)),
    pathAndQuery: `/render?tpl=${encodeURIComponent(`{{${a.expressionSyntax}}}`)}&n=${a.expectedOutput}`,
  }
  const inRequest = exprVerdict(
    [control, carried, probe('p2', b, echoPage(b))],
    ['p1', 'p2'],
    [a, b],
  )
  assert.equal(inRequest.confirmed, false, 'answer_in_request')
  const leaky = { ...control, body: `<p>hello ${a.expectedOutput}</p>` }
  const leaked = exprVerdict(
    [leaky, probe('p1', a, echoPage(a)), probe('p2', b, echoPage(b))],
    ['p1', 'p2'],
    [a, b],
  )
  assert.equal(leaked.confirmed, false, 'answer_in_benign_control')
})

test('host_evaluated_expression claims surface the concrete probe rejection reason', () => {
  const runId = 'run-echo-claim-reason'
  const store = new TranscriptStore()
  const hex = (t: string) => createHash('sha256').update(t).digest('hex')
  const rec = (role: 'control' | 'probe', pathAndQuery: string, body: string) =>
    store.record({
      op: 'http' as const,
      startedAt: 1000,
      durationMs: 5,
      request: {
        origin: ORIGIN,
        method: 'GET',
        pathAndQuery,
        headers: {},
        bodyBytes: 0,
        bodySha256: hex(''),
        sessionRole: role,
        nonce: `n-${role}-${store.list().length}`,
      },
      response: {
        status: 200,
        headers: {},
        bodyBytes: Buffer.byteLength(body),
        bodySha256: hex(body),
        mediaType: 'text/html',
      },
      body,
    })
  const ctl = rec('control', '/search?text=hello', '<p>hello</p>')
  const prb = (ch: Expr, body: string) => {
    const r = rec('probe', `/search?text=${encodeURIComponent(ch.expressionSyntax)}`, body)
    const bound = defaultHostMintedOracle.bindExpressionChallenge(
      ch,
      {
        origin: ORIGIN,
        method: 'GET',
        route: '/search',
        param: 'text',
        armRole: 'probe',
        exchangeId: r.exchangeId,
      },
      r.exchangeId,
    )
    store.updateHostStamps(r.exchangeId, { hostExpressionChallenge: bound })
    return r.exchangeId
  }
  const a = defaultHostMintedOracle.mintExpressionChallenge('ssti', '*', { runId })
  const b = defaultHostMintedOracle.mintExpressionChallenge('ssti', '*', { runId })
  const claim = (bodyA: string, bodyB: string) =>
    evaluateClaim(
      store,
      {
        kind: 'host_evaluated_expression',
        controlIds: [ctl.exchangeId],
        probeIds: [prb(a, bodyA), prb(b, bodyB)],
        hostMintedChallengeIds: [a.challengeId, b.challengeId],
      },
      { runId },
    )
  const page = (ch: Expr) => searchPage(ch.expectedOutput, ch.expressionSyntax)
  const ok = claim(page(a), page(b))
  assert.equal(ok.passed, true, ok.detail)
  const rejected = claim(
    `<p>${a.expressionSyntax} = ${a.expectedOutput}</p>`,
    `<p>${b.expressionSyntax} = ${b.expectedOutput}</p>`,
  )
  assert.equal(rejected.passed, false)
  assert.ok(rejected.detail.includes('echoes the raw host-minted expression'), rejected.detail)
})

test('host_evaluated_expression receipts: an encoded echo adjacent to the only output still vetoes', () => {
  const a = mint('p1'),
    b = mint('p2')
  const far = (ch: Expr) => `<a href="/render?tpl=${ch.expressionSyntax}">again</a>${FILLER}`
  const encodedAdjacent = (ch: Expr) =>
    `${far(ch)}<p>${ch.expressionSyntax.replace('*', '%2A')} = ${ch.expectedOutput}</p>`
  const entityAdjacent = (ch: Expr) =>
    `${far(ch)}<p>${ch.expressionSyntax.replace('*', '&#42;')} = ${ch.expectedOutput}</p>`
  for (const body of [encodedAdjacent, entityAdjacent]) {
    const v = exprVerdict(
      [control, probe('p1', a, body(a)), probe('p2', b, body(b))],
      ['p1', 'p2'],
      [a, b],
    )
    assert.equal(v.confirmed, false, body(a).slice(-40))
  }
})
