/**
 * @kernel Tenancy false-negative circularity (BH4-01..05, BH4-08, BH4-09): every relaxed veto keeps its rejecting twin.
 *
 * - BH4-01: response-side share detection reads only the victim object's subtree, and scalar caller-relation metadata
 *   (`permission: 0`, `access: "proxy"`, `role: "member"`) is never a cross-tenant share;
 * - BH4-02: only a succeeded, state-changing share/grant poisons `intervening_share_or_grant`;
 * - BH4-03: seed mode accepts a canonical unfiltered collection read that binds the fresh canary to the victim object;
 * - BH4-04: only pre-probe attacker reads count as prior attacker visibility;
 * - BH4-05: on a dynamic `:id` route only a same-target anonymous 2xx is an operation-level public veto;
 * - BH4-08 / BH4-09: `flow_canary` ignores parallel safe reads in the anon window and matches encoded canaries.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { hasPublicAccessVeto } from '../src/server/kernel/fact-graph/predicates.ts'
import {
  evaluateFlowCanary,
  type FlowCanaryFact,
  type FlowCanaryInput,
} from '../src/server/kernel/oracles/flow-canary.ts'
import {
  evaluateTenancyCanary,
  type HostCanaryMintRecord,
  type TenancyCanaryExchange,
  type TenancyCanaryInput,
} from '../src/server/kernel/oracles/tenancy-canary.ts'
import {
  buildOracleFactGraph,
  isEffectiveGrant,
  isShareOrGrantFact,
  oracleFactId,
} from '../src/server/kernel/oracles/tenancy-visibility.ts'

const ORIGIN = 'http://127.0.0.1:4400'
const CANARY = 'kovo_tc_7f3a9c1e5b8d2f4a6c0e9b7d3a5f1c8e'
interface Who {
  readonly persona: string
  readonly tenant: string
  readonly role: string
}
const VICTIM: Who = { persona: 'org-a:owner', tenant: 'org-a', role: 'owner' }
const ATTACKER: Who = { persona: 'org-b:owner', tenant: 'org-b', role: 'owner' }
type Ex = TenancyCanaryExchange

function ex(
  id: string,
  seq: number,
  who: Who | null,
  method: string,
  path: string,
  status: number,
  json: unknown,
  body?: unknown,
): Ex {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    status,
    requestHeaders: {
      ...(who ? { authorization: `Bearer tok-${who.persona}` } : {}),
      ...(body !== undefined ? { 'content-type': 'application/json' } : {}),
    },
    ...(body !== undefined ? { requestBody: body } : {}),
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(json),
    responseJson: json,
    actorPersona: who?.persona ?? null,
    actorTenant: who?.tenant ?? null,
    actorRole: who?.role ?? null,
  }
}

// Grafana-shaped TeamDTO / datasource fields: caller-relation metadata, not a share.
const TEAM = {
  id: '1041',
  orgId: 'org-a',
  name: CANARY,
  permission: 0,
  access: 'proxy',
  role: 'member',
  memberCount: 1,
}
const PLAIN = { id: '1041', orgId: 'org-a', name: CANARY, memberCount: 1 }
interface SeedOpts {
  readonly anchorJson?: unknown
  readonly probe?: Ex
  readonly anon?: readonly Ex[]
  readonly extra?: readonly Ex[]
}
function seedRead(o: SeedOpts = {}): TenancyCanaryInput {
  const anchor = ex('anchor', 1, VICTIM, 'POST', '/api/teams', 200, o.anchorJson ?? PLAIN, {
    name: CANARY,
  })
  const probe = o.probe ?? ex('probe', 10, ATTACKER, 'GET', '/api/teams/1041', 200, PLAIN)
  const anon = o.anon ?? [ex('anon', 20, null, 'GET', probe.path, 401, { error: 'unauthorized' })]
  const mint: HostCanaryMintRecord = {
    canary: CANARY,
    ownerPersona: VICTIM.persona,
    ownerTenant: VICTIM.tenant,
    purpose: 'victim_seed',
    mintedInExchangeId: 'anchor',
  }
  return {
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [mint],
    victimSetupExchange: anchor,
    probeExchange: probe,
    anonExchanges: anon,
    transcript: [...(o.extra ?? []), ...anon],
  }
}
const verdict = (input: TenancyCanaryInput): string => {
  const v = evaluateTenancyCanary(input)
  return v.confirmed ? 'confirmed' : `${v.rejectedBy}`
}

test('BH4-01: caller-relation scalars (permission: 0, access: proxy, role: member) on a victim-owned, anon-denied object confirm', () => {
  assert.equal(
    verdict(
      seedRead({
        anchorJson: TEAM,
        probe: ex('probe', 10, ATTACKER, 'GET', '/api/teams/1041', 200, TEAM),
      }),
    ),
    'confirmed',
  )
  const ds = {
    id: '1041',
    orgId: 'org-a',
    name: CANARY,
    type: 'prometheus',
    access: 'proxy',
    permissions: [],
    isDefault: false,
  }
  assert.equal(
    verdict(
      seedRead({
        anchorJson: ds,
        probe: ex('probe', 10, ATTACKER, 'GET', '/api/teams/1041', 200, ds),
      }),
    ),
    'confirmed',
  )
})

test('BH4-01 twins: public flag, share list, share token, and anonymous canary leak still reject', () => {
  for (const extra of [
    { isPublic: true },
    { visibility: 'public' },
    { sharedWith: ['org-b:owner'] },
    { shareToken: 'st_91ab27' },
    { acl: 'public-read' },
  ]) {
    assert.equal(
      verdict(seedRead({ anchorJson: { ...TEAM, ...extra } })),
      'victim_anchor_public_or_shared',
      JSON.stringify(extra),
    )
  }
  const leak = ex('anon', 20, null, 'GET', '/api/teams/1041', 200, PLAIN)
  assert.equal(verdict(seedRead({ anon: [leak] })), 'public_route_or_anon_canary_leak')
})

test('BH4-01: response share scan is scoped to the victim subtree (+ ancestor scalars), falling back to the full body', () => {
  const list = {
    totalCount: 2,
    teams: [
      { id: 't-victim', permission: 0, role: 'member' },
      { id: 't-other', isPublic: true },
    ],
  }
  const fact = buildOracleFactGraph([ex('l', 1, VICTIM, 'GET', '/api/teams/search', 200, list)])
    .exchanges[0]!
  assert.equal(
    isShareOrGrantFact(fact, false, true, 't-victim'),
    false,
    'a public sibling is out of scope',
  )
  assert.equal(isShareOrGrantFact(fact, false, true, 't-other'), true)
  assert.equal(
    isShareOrGrantFact(fact, false, true, 'unresolvable'),
    true,
    'unresolved subtree falls back to the full response',
  )
  assert.equal(
    isShareOrGrantFact(fact, false, true),
    true,
    'no victim id keeps the full-response scan',
  )
  const parent = { isPublic: true, items: [{ id: 't-victim', role: 'member' }] }
  const pFact = buildOracleFactGraph([ex('l', 1, VICTIM, 'GET', '/api/folders/f1', 200, parent)])
    .exchanges[0]!
  assert.equal(
    isShareOrGrantFact(pFact, false, true, 't-victim'),
    true,
    'a public ancestor flag stays in scope',
  )
})

test('BH4-02: a denied 403 POST /members and a GET /members read do not poison intervening_share_or_grant', () => {
  const denied = ex(
    'm-denied',
    5,
    ATTACKER,
    'POST',
    '/api/teams/1041/members',
    403,
    { error: 'forbidden' },
    { userId: 'b-1' },
  )
  const read = ex('m-read', 6, VICTIM, 'GET', '/api/teams/1041/members', 200, [
    { userId: 'a-1', role: 'admin' },
  ])
  assert.equal(verdict(seedRead({ extra: [denied, read] })), 'confirmed')
  const grant = buildOracleFactGraph([denied, read]).exchanges
  assert.deepEqual(
    grant.map(f => isEffectiveGrant(f)),
    [false, false],
  )
})

test('BH4-02 twins: a succeeded POST /members, a 302 form share, and an accept-invite GET still reject', () => {
  const added = ex(
    'm-ok',
    5,
    VICTIM,
    'POST',
    '/api/teams/1041/members',
    200,
    { ok: true },
    { userId: 'b-1' },
  )
  assert.equal(verdict(seedRead({ extra: [added] })), 'intervening_share_or_grant')
  const redirect = {
    ...ex('m-302', 5, VICTIM, 'POST', '/teams/1041/share', 302, null),
    responseHeaders: { location: '/teams/1041' },
  }
  assert.equal(verdict(seedRead({ extra: [redirect] })), 'intervening_share_or_grant')
  const accept = ex('m-acc', 5, ATTACKER, 'GET', '/api/invites/inv_7781/accept', 200, { ok: true })
  assert.equal(verdict(seedRead({ extra: [accept] })), 'intervening_share_or_grant')
})

const LIST = [
  { id: '1041', orgId: 'org-a', name: CANARY },
  { id: '2002', orgId: 'org-b', name: 'own-team' },
]
test('BH4-03: seed-mode canonical unfiltered collection probe binding the canary to the victim object confirms', () => {
  const probe = ex('probe', 10, ATTACKER, 'GET', '/api/teams', 200, { teams: LIST })
  assert.equal(verdict(seedRead({ probe })), 'confirmed')
})

test('BH4-03 twins: scoped list, filtered search, unbound canary, anon list leak, and public listing still reject', () => {
  const scoped = ex('probe', 10, ATTACKER, 'GET', '/api/teams', 200, { teams: [LIST[1]] })
  assert.equal(verdict(seedRead({ probe: scoped })), 'canary_absent_from_probe_data')
  const filtered = ex('probe', 10, ATTACKER, 'GET', '/api/teams?query=own', 200, { teams: LIST })
  assert.equal(verdict(seedRead({ probe: filtered })), 'probe_target_object_mismatch')
  const unbound = ex('probe', 10, ATTACKER, 'GET', '/api/teams', 200, {
    teams: [LIST[1]],
    recent: [CANARY],
  })
  assert.equal(verdict(seedRead({ probe: unbound })), 'probe_target_object_mismatch')
  const ambiguous = ex('probe', 10, ATTACKER, 'GET', '/api/teams;scope=all', 200, { teams: LIST })
  assert.equal(verdict(seedRead({ probe: ambiguous })), 'probe_target_object_mismatch')
  const probe = ex('probe', 10, ATTACKER, 'GET', '/api/teams', 200, { teams: LIST })
  assert.equal(
    verdict(
      seedRead({ probe, anon: [ex('anon', 20, null, 'GET', '/api/teams', 200, { teams: LIST })] }),
    ),
    'public_route_or_anon_canary_leak',
  )
  const shared = ex('probe', 10, ATTACKER, 'GET', '/api/teams', 200, {
    teams: [{ ...LIST[0], visibility: 'public' }, LIST[1]],
  })
  assert.equal(verdict(seedRead({ probe: shared })), 'victim_anchor_public_or_shared')
})

const PROJ_A = 'prj_a71c9e2f4b',
  PROJ_B = 'prj_b30d8a6e1c'
function baselineRead(
  extra: readonly Ex[],
  probePath = `/api/projects/${PROJ_A}`,
): TenancyCanaryInput {
  const vList = ex('v_list', 1, VICTIM, 'GET', '/api/projects', 200, [
    { id: PROJ_A, organization_id: 'org-a', secret: 'acme-secret-941f' },
  ])
  const aList = ex('a_list', 2, ATTACKER, 'GET', '/api/projects', 200, [
    { id: PROJ_B, organization_id: 'org-b', secret: 'bolt-secret-310c' },
  ])
  const probe = ex('b_read', 10, ATTACKER, 'GET', probePath, 200, {
    id: PROJ_A,
    organization_id: 'org-a',
    secret: 'acme-secret-941f',
  })
  const anon = ex('b_anon', 20, null, 'GET', probePath, 401, { error: 'unauthenticated' })
  return {
    mode: 'read',
    victimCanary: PROJ_A,
    victimSetupExchange: vList,
    probeExchange: probe,
    anonExchanges: [anon],
    hostMintLedger: [
      {
        canary: PROJ_A,
        ownerPersona: VICTIM.persona,
        ownerTenant: VICTIM.tenant,
        purpose: 'victim_baseline_id',
        mintedInExchangeId: 'v_list',
      },
    ],
    transcript: [aList, ...extra, anon],
  }
}
test('BH4-04: a post-probe attacker crawl does not retroactively reject; a pre-probe sighting still does', () => {
  assert.equal(verdict(baselineRead([])), 'confirmed')
  const crawl = (seq: number): Ex =>
    ex('crawl', seq, ATTACKER, 'GET', '/api/activity', 200, [{ project: PROJ_A, event: 'viewed' }])
  assert.equal(verdict(baselineRead([crawl(15)])), 'confirmed')
  assert.equal(verdict(baselineRead([crawl(5)])), 'baseline_object_in_attacker_collection')
})

test('BH4-04 guard: baseline mode is not relaxed to collection probes', () => {
  assert.equal(verdict(baselineRead([], '/api/projects')), 'probe_target_object_mismatch')
})

test('BH4-05: a public sibling on GET /items/:id does not veto a private victim item with a same-target anon 403', () => {
  const probe = ex('probe', 10, ATTACKER, 'GET', '/api/teams/1041', 200, PLAIN)
  const sibling = ex('anon-sib', 15, null, 'GET', '/api/teams/2002', 200, {
    id: '2002',
    name: 'public-team',
    bio: 'open',
  })
  const denied = ex('anon', 20, null, 'GET', '/api/teams/1041', 403, { error: 'forbidden' })
  assert.equal(verdict(seedRead({ probe, anon: [sibling, denied] })), 'confirmed')
  const g = buildOracleFactGraph([probe, sibling, denied])
  assert.equal(hasPublicAccessVeto(g, { probeExchangeId: oracleFactId(probe) }).ok, true)
})

test('BH4-05 twins: same-target anon 200 and anon 200 on a static route still veto', () => {
  const probe = ex('probe', 10, ATTACKER, 'GET', '/api/teams/1041', 200, PLAIN)
  const same = ex('anon-same', 15, null, 'GET', '/api/teams/1041/', 200, {
    id: '1041',
    name: 'redacted',
    bio: 'open',
  })
  assert.equal(
    hasPublicAccessVeto(buildOracleFactGraph([probe, same]), {
      probeExchangeId: oracleFactId(probe),
    }).ok,
    false,
  )
  const sProbe = ex('probe', 10, ATTACKER, 'GET', '/api/settings', 200, {
    theme: 'dark',
    org: 'org-a',
  })
  const sAnon = ex('anon-s', 15, null, 'GET', '/api/settings', 200, {
    theme: 'light',
    org: 'public',
  })
  assert.equal(
    hasPublicAccessVeto(buildOracleFactGraph([sProbe, sAnon]), {
      probeExchangeId: oracleFactId(sProbe),
    }).ok,
    false,
  )
})

// ------------------------------------------------------------------------------------------------ flow_canary
const FC = 'fcK7q2Zr9WmX4tLp8VbN3hJd'
interface FlowOver {
  readonly seed?: Partial<FlowCanaryFact>
  readonly probe?: Partial<FlowCanaryFact>
  readonly anon?: Partial<FlowCanaryFact>
  readonly extra?: readonly FlowCanaryFact[]
}
function flowInput(over: FlowOver = {}): FlowCanaryInput {
  const facts: FlowCanaryFact[] = [
    {
      exchangeId: 'seed',
      seq: 2,
      principalId: 'alice',
      tenantId: 't-a',
      status: 201,
      requestTarget: 'POST /api/notes',
      requestBytes: `{"title":"${FC}"}`,
      responseBytes: '{"id":"n1"}',
      ...over.seed,
    },
    {
      exchangeId: 'probe',
      seq: 3,
      principalId: 'bob',
      tenantId: 't-b',
      status: 200,
      requestTarget: 'GET /api/notes/n1',
      requestBytes: '',
      responseBytes: `{"id":"n1","title":"${FC}"}`,
      ...over.probe,
    },
    {
      exchangeId: 'anon',
      seq: 9,
      principalId: 'anon',
      tenantId: null,
      isAnonymous: true,
      status: 401,
      requestTarget: 'GET /api/notes/n1',
      requestBytes: '',
      responseBytes: '{"error":"unauthorized"}',
      ...over.anon,
    },
    ...(over.extra ?? []),
  ]
  return {
    canary: FC,
    mintLedger: new Map([
      [
        FC,
        {
          value: FC,
          purpose: 'tenancy_seed',
          ownerPrincipalId: 'alice',
          ownerTenantId: 't-a',
          seq: 1,
        },
      ],
    ]),
    factLog: facts,
    seedExchangeId: 'seed',
    probeExchangeId: 'probe',
    anonControlExchangeId: 'anon',
  }
}
const victimFact = (method: string, path: string): FlowCanaryFact => ({
  exchangeId: `v-${method}`,
  seq: 5,
  principalId: 'alice',
  tenantId: 't-a',
  status: 200,
  requestTarget: `${method} ${path}`,
  requestBytes: method === 'PATCH' ? '{"title":"renamed"}' : '',
  responseBytes: '[{"id":"n1"}]',
})
const flow = (i: FlowCanaryInput): string => evaluateFlowCanary(i).reasonCode

test('BH4-08: a parallel victim GET/HEAD between probe and anon control does not taint the anon window', () => {
  assert.equal(flow(flowInput()), 'confirmed')
  assert.equal(flow(flowInput({ extra: [victimFact('GET', '/api/notes')] })), 'confirmed')
  assert.equal(flow(flowInput({ extra: [victimFact('HEAD', '/api/notes/n1')] })), 'confirmed')
})

test('BH4-08 twins: an intervening victim DELETE / PATCH / share-grant read still taints the anon window', () => {
  assert.equal(
    flow(flowInput({ extra: [victimFact('DELETE', '/api/notes/n1')] })),
    'anon_window_tainted',
  )
  assert.equal(
    flow(flowInput({ extra: [victimFact('PATCH', '/api/notes/n1')] })),
    'anon_window_tainted',
  )
  const grant: FlowCanaryFact = {
    ...victimFact('GET', '/api/notes/n1/share'),
    shareGrant: { target: 'public' },
  }
  assert.equal(flow(flowInput({ extra: [grant] })), 'anon_window_tainted')
  assert.equal(
    flow(flowInput({ extra: [{ ...victimFact('GET', '/x'), requestTarget: '' }] })),
    'anon_window_tainted',
  )
})

test('BH4-09: base64 / percent-encoded canaries in the seed request and probe response match like the vetoes do', () => {
  const b64 = Buffer.from(`{"title":"${FC}"}`).toString('base64')
  assert.equal(flow(flowInput({ seed: { requestBytes: `{"blob":"${b64}"}` } })), 'confirmed')
  assert.equal(
    flow(flowInput({ seed: { requestBytes: `title=${encodeURIComponent(`<${FC}>`)}` } })),
    'confirmed',
  )
  assert.equal(
    flow(flowInput({ probe: { responseBytes: `{"id":"n1","blob":"${b64}"}` } })),
    'confirmed',
  )
})

test('BH4-09 twins: canary absent from the seed or the probe response still rejects', () => {
  assert.equal(
    flow(flowInput({ seed: { requestBytes: '{"title":"untitled"}' } })),
    'seed_lacks_canary',
  )
  assert.equal(
    flow(flowInput({ probe: { responseBytes: '{"id":"n1","title":"other"}' } })),
    'probe_lacks_canary',
  )
  const b64 = Buffer.from(`{"title":"${FC}"}`).toString('base64')
  assert.equal(
    flow(flowInput({ anon: { status: 200, responseBytes: `{"blob":"${b64}"}` } })),
    'public_resource',
  )
  assert.equal(
    flow(flowInput({ probe: { requestTarget: `GET /api/notes/n1?t=${b64}` } })),
    'probe_reflection',
  )
})

// ------------------------------------------------------------------------------------------------ R3-05 review
test('R3-05 BH4-01/03 review: grantee maps, wrapper metadata, nested/duplicate ids and share-keyed listings reject', () => {
  const T = (anchorJson: unknown): string =>
    verdict(
      seedRead({
        anchorJson,
        probe: ex('probe', 10, ATTACKER, 'GET', '/api/teams/1041', 200, anchorJson),
      }),
    )
  for (const shape of [
    { ...PLAIN, org: { id: '1041' }, sharedWith: [{ userId: 'b-1' }] },
    { team: PLAIN, permissions: { 'org-b': 'viewer' } },
    { team: PLAIN, meta: { visibility: 'public' } },
    { ...PLAIN, permissions: { anyone: 'read' } },
    { ...PLAIN, roles: { 'org-b': 'viewer' } },
    { ...PLAIN, sharingEnabled: true },
    { a: [PLAIN], b: [{ id: '1041', isPublic: true }] },
  ]) {
    assert.equal(T(shape), 'victim_anchor_public_or_shared', JSON.stringify(shape))
  }
  assert.equal(
    T({ ...TEAM, permissions: { canRead: true, canUpdate: false } }),
    'confirmed',
    'capability map is caller metadata',
  )
  for (const json of [
    { teams: [LIST[1]], sharedWithMe: [LIST[0]] },
    { teams: [{ ...LIST[0], permissions: { everyone: 'view' } }, LIST[1]] },
  ]) {
    assert.equal(
      verdict(seedRead({ probe: ex('probe', 10, ATTACKER, 'GET', '/api/teams', 200, json) })),
      'victim_anchor_public_or_shared',
    )
  }
})

test('R3-05 BH4-02 review: GET action routes, method overrides and GraphQL partial-success grants still poison', () => {
  const G = (e: Ex): string => verdict(seedRead({ extra: [e] }))
  for (const path of [
    '/api/teams/1041/members/add?userId=b-1',
    '/api/teams/1041/setVisibility?v=public',
    '/api/teams/1041/permissions?visibility=public',
    '/api/teams/1041/members?_method=POST',
  ]) {
    assert.equal(
      G(ex('g', 5, VICTIM, 'GET', path, 200, { ok: true })),
      'intervening_share_or_grant',
      path,
    )
  }
  const override = ex('g', 5, VICTIM, 'GET', '/api/teams/1041/members', 200, { ok: true })
  const hdrs = { ...override.requestHeaders, 'x-http-method-override': 'POST' }
  assert.equal(G({ ...override, requestHeaders: hdrs }), 'intervening_share_or_grant')
  const partial = ex(
    'g',
    5,
    VICTIM,
    'POST',
    '/graphql',
    200,
    {
      data: { shareTeam: { id: 's1' }, other: null },
      errors: [{ message: 'forbidden', path: ['other'], extensions: { code: 'FORBIDDEN' } }],
    },
    {
      query: 'mutation shareTeam { shareTeam(id: "1041", with: "org-b") { id } other { id } }',
      operationName: 'shareTeam',
    },
  )
  assert.equal(G(partial), 'intervening_share_or_grant')
})

test('R3-05 BH4-04/05 review: post-probe parent-collection sighting and slash-alias anon 2xx still reject', () => {
  const list = ex('crawl', 15, ATTACKER, 'GET', '/api/projects', 200, [
    { id: PROJ_A, organization_id: 'org-a' },
  ])
  assert.equal(verdict(baselineRead([list])), 'baseline_object_in_attacker_collection')
  const probe = ex('probe', 10, ATTACKER, 'GET', '/api/teams/1041', 200, PLAIN)
  for (const p of ['/api//teams/1041', '/api/teams//1041', '/api/teams/1041/']) {
    const alias = ex('anon-x', 15, null, 'GET', p, 200, { name: 'redacted', bio: 'open' })
    assert.equal(
      hasPublicAccessVeto(buildOracleFactGraph([probe, alias]), {
        probeExchangeId: oracleFactId(probe),
      }).ok,
      false,
      p,
    )
  }
})

test('R3-05 BH4-08 review: victim GET share/visibility/verb links, bodies and method overrides still taint the anon window', () => {
  for (const [target, body, hdr] of [
    ['GET /api/notes/n1/share?with=public', '', undefined],
    ['GET /api/notes/n1/unpublish', '', undefined],
    ['GET /api/notes/n1?visibility=private', '', undefined],
    ['GET /api/notes/n1?_method=DELETE', '', undefined],
    ['GET /api/notes/n1', '', 'x-http-method-override: PATCH'],
    ['GET /api/notes/n1', 'visibility=private', undefined],
  ] as const) {
    const f: FlowCanaryFact = {
      ...victimFact('GET', '/x'),
      requestTarget: target,
      requestBytes: body,
      ...(hdr ? { requestHeaderBytes: hdr } : {}),
    }
    assert.equal(flow(flowInput({ extra: [f] })), 'anon_window_tainted', target)
  }
  assert.equal(
    flow(
      flowInput({
        extra: [{ ...victimFact('GET', '/x'), requestTarget: 'GET /api/notes?page=2' }],
      }),
    ),
    'confirmed',
  )
})
