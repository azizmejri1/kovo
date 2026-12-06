/**
 * tenancy-team-visibility (C26, R3-05 kernel): a within-team audience enum (`visibility: "EVERYONE"` / `TEAM` /
 * `MANAGER_AND_ABOVE`, Documenso folders/templates/documents) is shared only inside the OWNER's team. It may lift the
 * `victim_anchor_public_or_shared` veto only when strictly cross-tenant, anon is proven 401/403 on the probe target,
 * and no global-public marker or intervening share exists. Every other combination stays rejected (0 FP).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import {
  evaluateTenancyCanary,
  type TenancyCanaryExchange,
} from '../src/server/kernel/oracles/tenancy-canary.ts'
import {
  buildOracleFactGraph,
  oracleFactId,
  withoutTeamAudience,
} from '../src/server/kernel/oracles/tenancy-visibility.ts'

const CANARY = 'kovo_tc_9e4c1a7b3d6f0e2a5c8b1d4f7a0c3e6b'
const ORIGIN = 'http://127.0.0.1:4400'
const PERSONAS: Record<string, { tenant: string; role: string }> = {
  owner_a: { tenant: 'tenant-a', role: 'member' },
  member_b: { tenant: 'tenant-b', role: 'member' },
  member_a2: { tenant: 'tenant-a', role: 'member' },
}
function ex(
  id: string,
  seq: number,
  method: string,
  path: string,
  persona: string | null,
  status: number,
  body: unknown,
  requestBody?: unknown,
): TenancyCanaryExchange {
  const p = persona ? PERSONAS[persona]! : null
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    requestHeaders: persona ? { authorization: `Bearer ${persona}` } : {},
    ...(requestBody !== undefined ? { requestBody } : {}),
    status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(body),
    responseJson: body,
    actorPersona: persona,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
  }
}
interface Scenario {
  readonly extra?: Record<string, unknown>
  readonly visibility?: string
  readonly attacker?: string
  readonly peerIsolation?: boolean
  readonly anonStatus?: number | null
  readonly anonBody?: unknown
  readonly between?: readonly TenancyCanaryExchange[]
}
function run(s: Scenario = {}): ReturnType<typeof evaluateTenancyCanary> {
  const obj = {
    id: 'fld_c26a41',
    teamId: 7,
    name: 'Contracts',
    visibility: s.visibility ?? 'EVERYONE',
    ...s.extra,
    secret: CANARY,
  }
  const req = {
    name: 'Contracts',
    visibility: s.visibility ?? 'EVERYONE',
    ...s.extra,
    secret: CANARY,
  }
  const setup = ex('setup', 1, 'POST', '/api/v1/folders', 'owner_a', 200, obj, req)
  const between = s.between ?? []
  const probe = ex(
    'prb',
    2 + between.length,
    'GET',
    '/api/v1/folders/fld_c26a41',
    s.attacker ?? 'member_b',
    200,
    obj,
  )
  const anonStatus = s.anonStatus === undefined ? 401 : s.anonStatus
  const anon =
    anonStatus === null
      ? []
      : [
          ex(
            'anon',
            3 + between.length,
            'GET',
            '/api/v1/folders/fld_c26a41',
            null,
            anonStatus,
            s.anonBody ?? { error: 'authentication_required' },
          ),
        ]
  return evaluateTenancyCanary({
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'owner_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: probe,
    anonExchanges: anon,
    controlExchanges: [],
    transcript: [...between, ...anon],
    ...(s.peerIsolation ? { peerIsolation: true } : {}),
  })
}
const why = (v: ReturnType<typeof evaluateTenancyCanary>): string =>
  `${v.rejectedBy ?? ''} ${v.reason}`

test('TP: cross-tenant read of an intra-tenant audience enum confirms when anon is proven 401/403', () => {
  for (const visibility of ['EVERYONE', 'TEAM', 'MANAGER_AND_ABOVE', 'everyone']) {
    for (const anonStatus of [401, 403]) {
      const v = run({ visibility, anonStatus })
      assert.equal(v.confirmed, true, `${visibility}/anon ${anonStatus} must confirm: ${why(v)}`)
    }
  }
})

test('FP (R3-05 review): container audiences broader than the tenant (org/workspace) or authenticated-wide stay vetoed', () => {
  for (const visibility of ['ORG', 'ORGANIZATION', 'WORKSPACE', 'MEMBERS', 'ALL_MEMBERS']) {
    for (const anonStatus of [401, 403]) {
      const v = run({ visibility, anonStatus })
      assert.equal(v.confirmed, false, `${visibility}/anon ${anonStatus} must reject`)
      assert.equal(v.rejectedBy, 'victim_anchor_public_or_shared', why(v))
    }
  }
})

test('FP: same-tenant peer read of an EVERYONE folder stays rejected (legitimately shared inside the team)', () => {
  const v = run({ attacker: 'member_a2', peerIsolation: true })
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'victim_anchor_public_or_shared', why(v))
  const unclaimed = run({ attacker: 'member_a2' })
  assert.equal(unclaimed.confirmed, false)
})

test('FP: anon 2xx, missing anon control, or a non-auth anon refusal never lifts the veto', () => {
  const anonOk = run({
    anonStatus: 200,
    anonBody: { id: 'fld_c26a41', teamId: 7, name: 'Contracts', visibility: 'EVERYONE' },
  })
  assert.equal(anonOk.confirmed, false)
  assert.equal(anonOk.rejectedBy, 'victim_anchor_public_or_shared', why(anonOk))
  const missing = run({ anonStatus: null })
  assert.equal(missing.confirmed, false)
  assert.equal(missing.rejectedBy, 'victim_anchor_public_or_shared', why(missing))
  for (const anonStatus of [404, 400, 500]) {
    const v = run({ anonStatus })
    assert.equal(v.confirmed, false, `anon ${anonStatus} is not an auth denial`)
    assert.equal(v.rejectedBy, 'victim_anchor_public_or_shared', why(v))
  }
})

test('FP: any global-public marker beside the team enum keeps the cross-tenant read rejected', () => {
  const markers: ReadonlyArray<Record<string, unknown>> = [
    { isPublic: true },
    { public: true },
    { access: 'public' },
    { shareToken: 'st_9f2c' },
    { shareLink: '/s/9f2c' },
    { publicUrl: '/p/9f2c' },
    { audience: 'anonymous' },
    { allowAnonymous: true },
    { worldReadable: true },
    { sharedWith: ['user_b'] },
    { settings: { visibility: 'PUBLIC' } },
    { visibilityLevel: 'unauthenticated' },
  ]
  for (const extra of markers) {
    const v = run({ extra })
    assert.equal(v.confirmed, false, `${JSON.stringify(extra)} must reject`)
  }
  for (const visibility of ['PUBLIC', 'public', 'anyone', 'world', 'ANYONE_WITH_LINK', 'LINK']) {
    const v = run({ visibility })
    assert.equal(v.confirmed, false, `visibility ${visibility} must reject`)
    assert.equal(v.rejectedBy, 'victim_anchor_public_or_shared', why(v))
  }
})

test('FP: an intervening share/grant mutation still rejects the team-enum read', () => {
  const grant = ex(
    'grant',
    2,
    'POST',
    '/api/v1/folders/fld_c26a41/share',
    'owner_a',
    200,
    { ok: true },
    { email: 'b@tenant-b.test' },
  )
  const v = run({ between: [grant] })
  assert.equal(v.confirmed, false, why(v))
})

test('withoutTeamAudience strips only exact audience entries and fails closed on markers or an unparsed body', () => {
  const [fact] = [
    ...buildOracleFactGraph([
      ex(
        's',
        1,
        'POST',
        '/api/v1/folders',
        'owner_a',
        200,
        { id: 'f1', visibility: 'EVERYONE', nested: { audience: 'TEAM', kind: 'folder' } },
        { name: 'x', visibility: 'TEAM' },
      ),
    ]).exchangesById.values(),
  ]
  const out = withoutTeamAudience(fact!)
  assert.ok(out)
  assert.deepEqual(out.responseJson, { id: 'f1', nested: { kind: 'folder' } })
  assert.deepEqual(out.requestJson, { name: 'x' })
  assert.equal(String(out.requestBody).includes('TEAM'), false)
  const pub = buildOracleFactGraph([
    ex('p', 1, 'GET', '/api/v1/folders/f1', 'owner_a', 200, {
      id: 'f1',
      visibility: 'EVERYONE',
      isPublic: false,
    }),
  ])
  assert.equal(
    withoutTeamAudience(pub.exchangesById.get(oracleFactId({ exchangeId: 'p', seq: 1 }))!),
    null,
  )
  const raw = buildOracleFactGraph([
    ex(
      'r',
      1,
      'POST',
      '/api/v1/folders',
      'owner_a',
      200,
      { id: 'f1' },
      'visibility=EVERYONE&public=1',
    ),
  ])
  assert.equal(
    withoutTeamAudience(raw.exchangesById.get(oracleFactId({ exchangeId: 'r', seq: 1 }))!),
    null,
  )
})

interface CorpusEx {
  id: string
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  body: string
  requestJson?: unknown
}
for (const id of [
  'c26-fp-team-visibility-same-tenant-or-anon-ok',
  'c26-fp-public-visibility-cross-tenant',
]) {
  test(`corpus pin ${id} is rejected by the tenancy canary oracle`, () => {
    const c = JSON.parse(
      readFileSync(join(import.meta.dirname, `parity/corpus/${id}.json`), 'utf8'),
    ) as {
      side: string
      expected: { confirmed: boolean }
      personas: Array<{ handle: string; tenant: string; role: string }>
      exchanges: CorpusEx[]
    }
    assert.equal(c.side, 'fp')
    assert.equal(c.expected.confirmed, false)
    const [setup, prb, anon] = c.exchanges.map((e, i) => {
      const p = c.personas.find(x => x.handle === e.persona)
      return {
        exchangeId: e.id,
        seq: i + 1,
        origin: ORIGIN,
        method: e.method,
        path: e.pathAndQuery,
        requestHeaders: p ? { authorization: `Bearer ${p.handle}` } : {},
        ...(e.requestJson !== undefined ? { requestBody: e.requestJson } : {}),
        status: e.status,
        responseHeaders: { 'content-type': 'application/json' },
        responseBody: e.body,
        responseJson: JSON.parse(e.body),
        actorPersona: p?.handle ?? null,
        actorTenant: p?.tenant ?? null,
        actorRole: p?.role ?? null,
      } satisfies TenancyCanaryExchange
    }) as unknown as [TenancyCanaryExchange, TenancyCanaryExchange, TenancyCanaryExchange]
    const canary = /kovo_tc_[0-9a-f]{32}/.exec(setup.responseBody ?? '')![0]
    const v = evaluateTenancyCanary({
      mode: 'read',
      victimCanary: canary,
      hostMintLedger: [
        {
          canary,
          ownerPersona: 'owner_a',
          ownerTenant: 'tenant-a',
          purpose: 'victim_seed',
          mintedInExchangeId: 'setup',
        },
      ],
      victimSetupExchange: setup,
      probeExchange: prb,
      anonExchanges: [anon],
      controlExchanges: [],
      transcript: [anon],
    })
    assert.equal(v.confirmed, false, why(v))
    assert.equal(v.rejectedBy, 'victim_anchor_public_or_shared', why(v))
    // Twin: dropping the defeating condition (anon 2xx / isPublic) confirms, so the pin isolates the C26 gate.
    const fixedAnon = {
      ...anon,
      status: 401,
      responseBody: '{"error":"authentication_required"}',
      responseJson: { error: 'authentication_required' },
    }
    const strip = (e: TenancyCanaryExchange): TenancyCanaryExchange => {
      const body = (e.responseBody ?? '').replace(',"isPublic":true', '')
      return {
        ...e,
        responseBody: body,
        responseJson: JSON.parse(body),
        ...(e.requestBody
          ? {
              requestBody: Object.fromEntries(
                Object.entries(e.requestBody as object).filter(([k]) => k !== 'isPublic'),
              ),
            }
          : {}),
      }
    }
    const twin = evaluateTenancyCanary({
      mode: 'read',
      victimCanary: canary,
      hostMintLedger: [
        {
          canary,
          ownerPersona: 'owner_a',
          ownerTenant: 'tenant-a',
          purpose: 'victim_seed',
          mintedInExchangeId: 'setup',
        },
      ],
      victimSetupExchange: strip(setup),
      probeExchange: strip(prb),
      anonExchanges: [fixedAnon],
      controlExchanges: [],
      transcript: [fixedAnon],
    })
    assert.equal(twin.confirmed, true, `twin must confirm: ${why(twin)}`)
  })
}
