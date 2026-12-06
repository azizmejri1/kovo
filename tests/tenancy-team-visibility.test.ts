/**
 * tenancy-team-visibility (C26, R3-05 kernel): purely behavioral wire proof, no vocabulary. An enum-shaped response field
 * the server DEFAULTED on the victim create (the caller never sent its key or value) may lift the
 * `victim_anchor_public_or_shared` veto only when strictly cross-tenant, anon is proven 401/403 on the probe target with
 * no anon success, and an authenticated cross-tenant outsider is denied there (B10a: anon denial alone cannot rule out an
 * authenticated-wide audience). Caller-sent audience/share parameters, booleans (a `true` public flag), non-enum values (tokens, links),
 * same-tenant peers, and a missing / non-auth / 2xx anon control all stay rejected (0 FP).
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
  serverDefaultedEnums,
} from '../src/server/kernel/oracles/tenancy-visibility.ts'

const CANARY = 'kovo_tc_9e4c1a7b3d6f0e2a5c8b1d4f7a0c3e6b'
const ORIGIN = 'http://127.0.0.1:4400'
const PERSONAS: Record<string, { tenant: string; role: string }> = {
  owner_a: { tenant: 'tenant-a', role: 'member' },
  member_b: { tenant: 'tenant-b', role: 'member' },
  member_a2: { tenant: 'tenant-a', role: 'member' },
  member_c: { tenant: 'tenant-c', role: 'member' },
  member_d: { tenant: 'tenant-d', role: 'member' },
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
  headers: Record<string, string> = {},
): TenancyCanaryExchange {
  const p = persona ? PERSONAS[persona]! : null
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    requestHeaders: { ...(persona ? { authorization: `Bearer ${persona}` } : {}), ...headers },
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
  /** Server-defaulted audience value on the created object (never sent unless `sent`). */
  readonly visibility?: string
  /** Request entries the caller sent (echoed in the response). */
  readonly reqExtra?: Record<string, unknown>
  /** Response-only (server-defaulted) entries. */
  readonly resExtra?: Record<string, unknown>
  /** Caller also sends the audience key + value in the create body. */
  readonly sent?: boolean
  readonly setupPath?: string
  readonly setupHeaders?: Record<string, string>
  readonly probeVisibility?: string
  readonly attacker?: string
  readonly peerIsolation?: boolean
  readonly anonStatus?: number | null
  readonly anonBody?: unknown
  /** Authenticated outsider control on the probe target (default tenant-C 403; `null` = none). */
  readonly outsider?: {
    persona?: string
    status?: number
    seq?: number
    headers?: Record<string, string>
    body?: unknown
  } | null
  /** Extra authenticated controls beside the outsider. */
  readonly moreControls?: readonly TenancyCanaryExchange[]
  readonly probeHeaders?: Record<string, string>
  readonly between?: readonly TenancyCanaryExchange[]
}
function run(s: Scenario = {}): ReturnType<typeof evaluateTenancyCanary> {
  const visibility = s.visibility ?? 'EVERYONE'
  const req = {
    name: 'Contracts',
    ...(s.sent ? { visibility } : {}),
    ...s.reqExtra,
    secret: CANARY,
  }
  const obj = (v: string) => ({
    id: 'fld_c26a41',
    teamId: 7,
    name: 'Contracts',
    visibility: v,
    ...s.reqExtra,
    ...s.resExtra,
    secret: CANARY,
  })
  const setupPath = s.setupPath ?? '/api/v1/folders'
  const setup = ex(
    'setup',
    1,
    'POST',
    setupPath,
    'owner_a',
    200,
    obj(visibility),
    req,
    s.setupHeaders,
  )
  const between = s.between ?? []
  const probe = ex(
    'prb',
    2 + between.length,
    'GET',
    '/api/v1/folders/fld_c26a41',
    s.attacker ?? 'member_b',
    200,
    obj(s.probeVisibility ?? visibility),
    undefined,
    s.probeHeaders,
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
  const o = s.outsider === null ? null : { persona: 'member_c', status: 403, ...s.outsider }
  const controls = o
    ? [
        ex(
          'outsider',
          o.seq ?? 4 + between.length,
          'GET',
          '/api/v1/folders/fld_c26a41',
          o.persona,
          o.status,
          o.body ?? { error: 'forbidden' },
          undefined,
          o.headers,
        ),
      ]
    : []
  controls.push(...(s.moreControls ?? []))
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
    controlExchanges: controls,
    transcript: [...between, ...anon, ...controls],
    ...(s.peerIsolation ? { peerIsolation: true } : {}),
  })
}
const why = (v: ReturnType<typeof evaluateTenancyCanary>): string =>
  `${v.rejectedBy ?? ''} ${v.reason}`
const VALUES = ['EVERYONE', 'TEAM', 'MEMBERS_ONLY', 'Restricted', 'everyone']

test('TP: cross-tenant read of a server-defaulted audience enum confirms when anon is proven 401/403', () => {
  for (const visibility of VALUES) {
    for (const anonStatus of [401, 403]) {
      const v = run({ visibility, anonStatus })
      assert.equal(v.confirmed, true, `${visibility}/anon ${anonStatus} must confirm: ${why(v)}`)
    }
  }
})

test('TP: the outsider control may be a 404, or the attacker itself without the tenant-context variant', () => {
  assert.equal(run({ outsider: { status: 404 } }).confirmed, true)
  const swap = run({
    probeHeaders: { 'x-team-id': '7' },
    outsider: { persona: 'member_b', headers: { 'x-team-id': '9' } },
  })
  assert.equal(swap.confirmed, true, why(swap))
})

test('FP (B10a): no authenticated outsider denial means the enum may be authenticated-wide, so the veto stays', () => {
  const cases: ReadonlyArray<Scenario> = [
    { outsider: null },
    { outsider: { status: 200, body: { id: 'fld_c26a41', name: 'Contracts', secret: CANARY } } },
    { outsider: { status: 500 } },
    { outsider: { persona: 'member_a2' } },
    { outsider: { persona: 'member_b' } },
    { outsider: { seq: 0 } },
    {
      moreControls: [
        ex('d', 9, 'GET', '/api/v1/folders/fld_c26a41', 'member_d', 200, {
          id: 'fld_c26a41',
          name: 'Contracts',
        }),
      ],
    },
  ]
  for (const s of cases) {
    const v = run(s)
    assert.equal(v.confirmed, false, `${JSON.stringify(s)} must reject`)
    assert.equal(v.rejectedBy, 'victim_anchor_public_or_shared', why(v))
  }
})

test('FP (R3-05): a credential-degraded outsider or a credentialed anon control never lifts the veto', () => {
  const cases: ReadonlyArray<Scenario> = [
    { outsider: { status: 401 } },
    { outsider: { status: 401, headers: { authorization: 'Bearer expired' } } },
    { outsider: { status: 403, headers: { authorization: '' } } },
    { outsider: { persona: 'member_b', status: 401, headers: { authorization: '' } } },
    {
      outsider: { persona: 'member_b', status: 403, headers: { authorization: 'Bearer expired' } },
    },
    {
      anonStatus: null,
      moreControls: [
        ex(
          'anon_cred',
          5,
          'GET',
          '/api/v1/folders/fld_c26a41',
          null,
          401,
          { error: 'invalid_token' },
          undefined,
          {
            authorization: 'Bearer expired',
          },
        ),
      ],
    },
  ]
  for (const s of cases) {
    const v = run({ visibility: 'authenticated', ...s })
    assert.equal(v.confirmed, false, `${JSON.stringify(s)} must reject`)
    assert.equal(v.rejectedBy, 'victim_anchor_public_or_shared', why(v))
  }
})

test('FP: private-stem keys, grantee maps, and an audience naming the attacker are never stripped', () => {
  const cases: ReadonlyArray<Scenario> = [
    { resExtra: { privacy: 'authenticated' } },
    { resExtra: { privacy: { view: 'authenticated' } } },
    { resExtra: { permissions: { 'tenant-b': 'viewer' } } },
    { visibility: 'tenant-b' },
    { visibility: 'member_b' },
  ]
  for (const s of cases) {
    const v = run(s)
    assert.equal(v.confirmed, false, `${JSON.stringify(s)} must reject`)
    assert.equal(v.rejectedBy, 'victim_anchor_public_or_shared', why(v))
  }
})

test('FP: a caller-sent audience parameter (body, other key, query, path, header) keeps the veto', () => {
  for (const visibility of VALUES) {
    const v = run({ visibility, sent: true })
    assert.equal(v.confirmed, false, `sent ${visibility} must reject`)
    assert.equal(v.rejectedBy, 'victim_anchor_public_or_shared', why(v))
  }
  const variants: Scenario[] = [
    { reqExtra: undefined, sent: false, setupPath: '/api/v1/folders?visibility=EVERYONE' },
    { setupPath: '/api/v1/folders?scope=EVERYONE' },
    { setupPath: '/api/v1/EVERYONE/folders' },
    { setupHeaders: { 'x-visibility': 'EVERYONE' } },
    { setupHeaders: { 'x-folder-scope': 'EVERYONE' } },
  ]
  for (const s of variants) {
    const v = run(s)
    assert.equal(v.confirmed, false, `${JSON.stringify(s)} must reject`)
    assert.equal(v.rejectedBy, 'victim_anchor_public_or_shared', why(v))
  }
  // The value sent under a different request key is still caller-chosen.
  const renamed = run({ reqExtra: { audience: 'EVERYONE' } })
  assert.equal(renamed.confirmed, false)
})

test('FP: a create carrying any share/grant/public input never gets the bypass', () => {
  for (const reqExtra of [
    { sharedWith: ['b@tenant-b.test'] },
    { grantees: ['tenant-b'] },
    { isPublic: true },
  ] as ReadonlyArray<Record<string, unknown>>) {
    const v = run({ reqExtra })
    assert.equal(v.confirmed, false, `${JSON.stringify(reqExtra)} must reject`)
  }
})

test('FP: same-tenant peer read of a server-defaulted enum stays rejected', () => {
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

test('FP: server-defaulted booleans, boolean text, tokens, links, and grant lists keep the veto', () => {
  const extras: ReadonlyArray<Record<string, unknown>> = [
    { isPublic: true },
    { public: 'true' },
    { isPublic: 'TRUE' },
    { settings: { isPublic: true } },
    { shareToken: 'st_9f2c' },
    { shareLink: '/s/9f2c' },
    { publicUrl: 'https://share.test/p/9f2c' },
    { links: { self: '/p/abc' } },
    { sharedWith: ['user_b'] },
    { access: 'anyone with link' },
  ]
  for (const resExtra of extras) {
    const v = run({ resExtra })
    assert.equal(v.confirmed, false, `${JSON.stringify(resExtra)} must reject`)
    assert.equal(v.rejectedBy, 'victim_anchor_public_or_shared', why(v))
  }
})

test('FP: an intervening share/grant mutation still rejects the server-defaulted read', () => {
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

test('serverDefaultedEnums returns only unsent enum-shaped pairs and fails closed', () => {
  const build = (setup: TenancyCanaryExchange, anonStatus = 401) => {
    const probe = ex('p', 2, 'GET', '/api/v1/folders/f1', 'member_b', 200, { id: 'f1' })
    const anon = ex('a', 3, 'GET', '/api/v1/folders/f1', null, anonStatus, { error: 'x' })
    const outsider = ex('o', 4, 'GET', '/api/v1/folders/f1', 'member_c', 403, { error: 'x' })
    const graph = buildOracleFactGraph([setup, probe, anon, outsider])
    const get = (e: TenancyCanaryExchange) => graph.exchangesById.get(oracleFactId(e))!
    return serverDefaultedEnums(graph, [anon, outsider], get(setup), get(probe), setup)
  }
  const setup = ex(
    's',
    1,
    'POST',
    '/api/v1/folders',
    'owner_a',
    200,
    {
      id: 'f1',
      name: 'x',
      kind: 'FOLDER',
      visibility: 'EVERYONE',
      ref: 'r9',
      flag: 'false',
      nested: { audience: 'TEAM' },
      tags: ['RED'],
    },
    { name: 'x', kind: 'FOLDER' },
  )
  const pairs = build(setup)
  assert.ok(pairs)
  assert.deepEqual([...pairs].sort(), ['audience\u0000TEAM', 'visibility\u0000EVERYONE'])
  assert.equal(build(setup, 200), null, 'anon success disables the bypass')
  assert.equal(build(setup, 404), null, 'non-auth anon refusal disables the bypass')
  const raw = ex(
    'r',
    1,
    'POST',
    '/api/v1/folders',
    'owner_a',
    200,
    { id: 'f1', visibility: 'EVERYONE' },
    'name=x&public=1',
  )
  assert.equal(build(raw), null, 'unparsed request body disables the bypass')
  const link = ex(
    'l',
    1,
    'POST',
    '/api/v1/folders',
    'owner_a',
    200,
    { id: 'f1', visibility: 'EVERYONE', href: '/f/x' },
    {},
  )
  assert.equal(build(link), null, 'an unsent link-shaped value disables the bypass')
  const read = ex('g', 1, 'GET', '/api/v1/folders/f1', 'owner_a', 200, {
    id: 'f1',
    visibility: 'EVERYONE',
  })
  assert.equal(build(read), null, 'a read anchor is never a create')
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
  'c26-fp-org-audience-broader-than-tenant',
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
    const [setup, prb, anon, outsider] = c.exchanges.map((e, i) => {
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
    }) as unknown as [
      TenancyCanaryExchange,
      TenancyCanaryExchange,
      TenancyCanaryExchange,
      TenancyCanaryExchange,
    ]
    assert.equal(outsider.actorTenant, 'tenant-c')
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
      controlExchanges: [outsider],
      transcript: [anon, outsider],
    })
    assert.equal(v.confirmed, false, why(v))
    assert.equal(v.rejectedBy, 'victim_anchor_public_or_shared', why(v))
    // Twin: dropping the defeating condition (anon 2xx / server-defaulted `isPublic: true` / caller-sent audience)
    // confirms, so each pin isolates one C26 gate conjunct.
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
                Object.entries(e.requestBody as object).filter(
                  ([k]) => k !== 'isPublic' && k !== 'visibility',
                ),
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
      controlExchanges: [outsider],
      transcript: [fixedAnon, outsider],
    })
    assert.equal(twin.confirmed, true, `twin must confirm: ${why(twin)}`)
  })
}
