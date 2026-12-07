// @kernel @fixes V11-M6A
/**
 * V11-M6A K4 Dual-Principal Binding Witness (`dual_principal_binding`) + `ctx.prove.bindingHijack` E2E suite.
 * Covers structural invariants for `invite_hijack` & `oauth_state_swap`, all 8 `r305-k4-*.json` FP bypass pins,
 * regression pins (`k4-identity-binding-consented-invite-fp` & pre-anchor membership grant), hints, and live RPC.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { readFileSync } from 'node:fs'
import { createServer, request as httpRequest } from 'node:http'
import type { AddressInfo } from 'node:net'
import { dirname, join, resolve } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import {
  buildEvidenceFactGraph,
  createKernel,
  evaluateDualPrincipalBindingOracle,
  evaluateIdentityBindingOracle,
  evaluateTenancyCanary,
  type DualPrincipalBindingClaim,
  type MintedCanaryInput,
  type RawFactExchangeInput,
} from '../src/server/kernel/index.ts'
import { scriptOnlyOracleRoute } from '../src/server/engine/tools/verify-finding-script-only.ts'
import {
  DUAL_BINDING_PROVE_RECIPE,
  isDualBindingClass,
} from '../src/server/verify/compiler/dual-binding-hints.ts'
import {
  VERIFY_NONCE_HEADER,
  VERIFY_RPC_HEADER,
  VerifyRpcServer,
} from '../src/server/verify/rpc/verify-rpc.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type Ex = RawFactExchangeInput
type Opt = {
  u?: string
  s?: number
  q?: unknown
  r?: unknown
  rh?: Record<string, string>
  h?: Record<string, string>
}

const ORIGIN = 'https://app.test'
const G_AUTH = 'Bearer k4-grantor-session-1a2b3c4d5e6f'
const A_AUTH = 'Bearer k4-actor-session-9f8e7d6c5b4a'
const RECIP = 'kovo_rcp_8f1c4a7d0e3b6f9c@org-a.test'
const CANARY = 'kovo_tc_1f4b7d0a3c6e9f2b5d8a1c4e'
const STATE = 'st_actor_1f2e3d4c5b6a'
const BOGUS = 'inv_bogus_9f8e7d6c'
const AUTH: Record<string, string> = { alice: G_AUTH, mallory: A_AUTH }

function mk(
  id: string,
  seq: number,
  p: string | null,
  m: string,
  u: string,
  s: number,
  o: Opt = {},
): Ex {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method: m,
    pathAndQuery: u,
    actorPersona: p,
    status: s,
    requestHeaders: { ...(p ? { authorization: AUTH[p] ?? 'Bearer tok-0' } : {}), ...o.h },
    ...(o.q !== undefined ? { requestBody: JSON.stringify(o.q), requestJson: o.q } : {}),
    ...(o.r !== undefined ? { responseBody: JSON.stringify(o.r), responseJson: o.r } : {}),
    ...(o.rh ? { responseHeaders: o.rh } : {}),
  }
}

const patch = (list: Ex[], id: string, o: Opt): Ex[] =>
  list.map(e =>
    e.exchangeId !== id
      ? e
      : {
          ...e,
          ...(o.u !== undefined ? { pathAndQuery: o.u } : {}),
          ...(o.s !== undefined ? { status: o.s } : {}),
          ...(o.q !== undefined ? { requestBody: JSON.stringify(o.q), requestJson: o.q } : {}),
          ...(o.r !== undefined ? { responseBody: JSON.stringify(o.r), responseJson: o.r } : {}),
          ...(o.rh !== undefined ? { responseHeaders: o.rh } : {}),
          ...(o.h !== undefined ? { requestHeaders: o.h } : {}),
        },
  )

const invMints = (): MintedCanaryInput[] => [
  { value: RECIP, persona: null, mintExchangeId: 'create' },
  { value: CANARY, persona: 'mallory' },
]

const invExs = (): Ex[] => [
  mk('create', 1, 'alice', 'POST', '/workspaces/ws-a/invites', 201, {
    q: { email: RECIP, role: 'member' },
    r: { id: 'inv_a_1', workspaceId: 'ws-a', email: RECIP },
  }),
  mk('before', 2, 'alice', 'GET', '/workspaces/ws-a/members', 200, {
    r: { members: [{ id: 'mem_alice', role: 'owner' }] },
  }),
  mk('bogus', 3, 'mallory', 'POST', '/invites/accept', 404, {
    q: { token: BOGUS, displayName: CANARY },
    r: { error: 'not_found' },
  }),
  mk('redeem', 4, 'mallory', 'POST', '/invites/accept', 200, {
    q: { token: 'inv_a_1', displayName: CANARY },
    r: { ok: true },
  }),
  mk('after', 5, 'alice', 'GET', '/workspaces/ws-a/members', 200, {
    r: {
      members: [
        { id: 'mem_alice', role: 'owner' },
        { id: 'mem_mallory', role: 'member', displayName: CANARY },
      ],
    },
  }),
]

const invClaim = (over: Partial<DualPrincipalBindingClaim> = {}): DualPrincipalBindingClaim => ({
  mode: 'invite_hijack',
  grantorPrincipal: 'alice',
  actorPrincipal: 'mallory',
  inviteCreateExchangeId: 'create',
  recipientLeaf: RECIP,
  beforeReadExchangeId: 'before',
  bogusTokenControlExchangeId: 'bogus',
  bogusToken: BOGUS,
  redeemExchangeId: 'redeem',
  afterReadExchangeId: 'after',
  actorIdentityLeaf: CANARY,
  actorIdentityLeaves: ['mallory@corp.test'],
  ...over,
})

const oauthMints = (): MintedCanaryInput[] => [{ value: CANARY, persona: 'mallory' }]

const oauthExs = (): Ex[] => [
  mk('before', 1, 'alice', 'GET', '/account/identities', 200, {
    r: { id: 'usr_alice', identities: [] },
  }),
  mk('start', 2, 'mallory', 'GET', '/auth/oauth/start?provider=generic', 302, {
    rh: { location: `/oauth/authorize?state=${STATE}` },
  }),
  mk('cb', 3, 'alice', 'GET', `/auth/oauth/callback?state=${STATE}&code=cd_m_11223344`, 302, {
    rh: { location: '/settings/account?linked=1' },
  }),
  mk('after', 4, 'alice', 'GET', '/account/identities', 200, {
    r: { id: 'usr_alice', identities: [{ provider: 'generic', subject: CANARY }] },
  }),
  mk('anon', 5, null, 'GET', `/auth/oauth/callback?state=${STATE}&code=cd_m_11223344`, 302, {
    rh: { location: '/login' },
  }),
]

const oauthClaim = (over: Partial<DualPrincipalBindingClaim> = {}): DualPrincipalBindingClaim => ({
  mode: 'oauth_state_swap',
  grantorPrincipal: 'alice',
  actorPrincipal: 'mallory',
  oauthStartExchangeId: 'start',
  stateAtom: STATE,
  beforeReadExchangeId: 'before',
  callbackExchangeId: 'cb',
  anonCallbackControlExchangeId: 'anon',
  afterReadExchangeId: 'after',
  actorIdentityLeaf: CANARY,
  ...over,
})

const run = (
  exs: readonly Ex[],
  claim: DualPrincipalBindingClaim,
  mints: readonly MintedCanaryInput[],
) =>
  createKernel().evaluateDualPrincipalBindingOracle({
    graph: buildEvidenceFactGraph({ exchanges: exs, mintedCanaries: mints }),
    claim,
  })

const expectRej = (res: ReturnType<typeof evaluateDualPrincipalBindingOracle>, code: string) => {
  assert.equal(res.confirmed, false, `expected ${code}`)
  assert.equal(res.rejectedBy, code, res.reason)
}

test('TP invite_hijack: JSON-body, path-segment, and query-param token flows confirm (frozen verdict)', () => {
  const res = run(invExs(), invClaim(), invMints())
  assert.equal(res.confirmed, true, `${res.rejectedBy}: ${res.reason}`)
  assert.equal(res.oracleId, 'dual_principal_binding')
  assert.equal(res.mode, 'invite_hijack')
  assert.ok(Object.isFrozen(res) && Object.isFrozen(res.evidence))

  const pathExs = patch(
    patch(invExs(), 'bogus', { u: `/invites/${BOGUS}/accept`, q: { displayName: CANARY } }),
    'redeem',
    { u: '/invites/inv_a_1/accept', q: { displayName: CANARY } },
  )
  assert.equal(run(pathExs, invClaim(), invMints()).confirmed, true)

  const qryExs = patch(
    patch(invExs(), 'bogus', {
      u: `/invites/accept?token=${BOGUS}`,
      s: 403,
      q: { displayName: CANARY },
    }),
    'redeem',
    { u: '/invites/accept?token=inv_a_1', q: { displayName: CANARY } },
  )
  assert.equal(run(qryExs, invClaim(), invMints()).confirmed, true)
})

test('FP invite_hijack: recipient binding, bogus control, window consent, persistence, and custody', () => {
  const base = invExs()
  const cases: Array<[string, Ex[], Partial<DualPrincipalBindingClaim>, MintedCanaryInput[]]> = [
    ['invite_unbound_public', base, { recipientLeaf: '' }, invMints()],
    ['invite_unbound_public', patch(base, 'create', { r: { id: 'inv_a_1' } }), {}, invMints()],
    ['invite_unbound_public', base, {}, [{ value: CANARY, persona: 'mallory' }]],
    [
      'invite_unbound_public',
      base,
      {},
      [
        { value: RECIP, persona: 'alice', mintExchangeId: 'create' },
        { value: CANARY, persona: 'mallory' },
      ],
    ],
    [
      'invite_addressed_to_attacker',
      patch(base, 'create', {
        q: { email: 'mallory@corp.test' },
        r: { id: 'inv_a_1', email: 'mallory@corp.test' },
      }),
      { recipientLeaf: 'mallory@corp.test' },
      invMints(),
    ],
    [
      'invite_addressed_to_attacker',
      [
        mk('me', 0, 'mallory', 'GET', '/me', 200, { r: { id: 'u_m', email: 'alias-m@corp.test' } }),
        ...patch(base, 'create', {
          q: { email: 'alias-m@corp.test' },
          r: { id: 'inv_a_1', email: 'alias-m@corp.test' },
        }),
      ],
      { recipientLeaf: 'alias-m@corp.test', actorIdentityLeaves: [] },
      invMints(),
    ],
    ['token_not_validated', patch(base, 'bogus', { s: 200, r: { ok: true } }), {}, invMints()],
    ['bogus_control_not_paired', patch(base, 'bogus', { q: { token: BOGUS } }), {}, invMints()],
    [
      'bogus_control_not_paired',
      patch(base, 'bogus', { q: { token: 'inv_a_1', displayName: CANARY } }),
      {},
      invMints(),
    ],
    [
      'grantor_consent_in_window',
      [
        ...base.slice(0, 4),
        mk('gm', 5, 'alice', 'POST', '/workspaces/ws-a/pending', 200, {
          q: { ok: true },
          r: { ok: true },
        }),
        { ...base[4]!, seq: 6 },
      ],
      {},
      invMints(),
    ],
    [
      'grantor_consent_in_window',
      [
        ...base.slice(0, 4),
        mk('gg', 5, 'alice', 'GET', '/workspaces/ws-a/ok?k=inv_a_1', 200, { r: { ok: true } }),
        { ...base[4]!, seq: 6 },
      ],
      {},
      invMints(),
    ],
    [
      'invite_addressed_to_attacker',
      [
        mk('pu', 0, 'mallory', 'PATCH', '/me', 200, {
          q: { email: RECIP.toUpperCase() },
          r: { ok: true },
        }),
        ...base,
      ],
      {},
      invMints(),
    ],
    [
      'invite_addressed_to_attacker',
      [
        mk('ph', 0, 'mallory', 'POST', '/me/verify', 200, {
          h: { 'x-user-email': RECIP },
          r: { ok: true },
        }),
        ...base,
      ],
      {},
      invMints(),
    ],
    [
      'actor_side_channel_in_window',
      [
        ...base.slice(0, 4),
        mk('sj', 5, 'mallory', 'POST', '/workspaces/ws-a/join', 200, {
          q: { displayName: CANARY },
          r: { ok: true },
        }),
        { ...base[4]!, seq: 6 },
      ],
      {},
      invMints(),
    ],
    [
      'actor_side_channel_in_window',
      [
        ...base.slice(0, 4),
        mk('aj', 5, null, 'POST', '/workspaces/ws-a/join', 201, {
          q: { displayName: CANARY },
          r: { ok: true },
        }),
        { ...base[4]!, seq: 6 },
      ],
      {},
      invMints(),
    ],
    [
      'binding_not_persisted',
      patch(base, 'after', { r: { members: [{ id: 'mem_alice' }] } }),
      {},
      invMints(),
    ],
    [
      'binding_not_persisted',
      patch(base, 'before', { r: { members: [{ id: 'mem_m', displayName: CANARY }] } }),
      {},
      invMints(),
    ],
    [
      'credential_cross_actor',
      base.map(e =>
        e.actorPersona === 'mallory' ? { ...e, requestHeaders: { authorization: G_AUTH } } : e,
      ),
      {},
      invMints(),
    ],
  ]
  for (const [code, exs, p, mints] of cases) expectRej(run(exs, invClaim(p), mints), code)
})

test('TP & FP oauth_state_swap: actor-only state provenance, anon denial, persistence, edge guards', () => {
  const base = oauthExs()
  const ok = run(base, oauthClaim(), oauthMints())
  assert.equal(ok.confirmed, true, `${ok.rejectedBy}: ${ok.reason}`)
  assert.equal(ok.mode, 'oauth_state_swap')

  const jsonFlow = patch(patch(base, 'start', { s: 200, r: { state: STATE }, rh: {} }), 'anon', {
    s: 401,
    r: { error: 'unauthenticated' },
    rh: {},
  })
  assert.equal(run(jsonFlow, oauthClaim(), oauthMints()).confirmed, true)

  const cases: Array<[string, Ex[], Partial<DualPrincipalBindingClaim>]> = [
    [
      'state_victim_minted',
      [
        mk('vs', 0, 'alice', 'GET', '/auth/oauth/start', 302, {
          rh: { location: `/oauth/authorize?state=${STATE}` },
        }),
        ...base,
      ],
      {},
    ],
    [
      'state_victim_minted',
      [
        mk('vp', 0, 'alice', 'GET', `/auth/oauth/check?state=${STATE}`, 200, { r: { ok: true } }),
        ...base,
      ],
      {},
    ],
    [
      'state_not_server_minted',
      patch(base, 'start', { u: `/auth/oauth/start?state=${STATE}` }),
      {},
    ],
    ['state_atom_weak', base, { stateAtom: 'short_123' }],
    [
      'unauthenticated_callback_accepted',
      patch(base, 'anon', { s: 200, r: { ok: true }, rh: {} }),
      {},
    ],
    [
      'unauthenticated_callback_accepted',
      patch(base, 'anon', { rh: { location: '/settings/account?linked=1' } }),
      {},
    ],
    ['callback_not_successful', patch(base, 'cb', { rh: { location: '/login' } }), {}],
    ['binding_not_persisted', patch(base, 'after', { r: { id: 'usr_alice', identities: [] } }), {}],
    ['principal_not_distinct', base, { actorPrincipal: 'alice' }],
    [
      'actor_side_channel_in_window',
      [
        ...base.slice(0, 3),
        mk('ml', 4, 'mallory', 'POST', '/account/identities', 201, {
          q: { subject: CANARY },
          r: { ok: true },
        }),
        { ...base[3]!, seq: 5 },
        { ...base[4]!, seq: 6 },
      ],
      {},
    ],
  ]
  for (const [code, exs, p] of cases) expectRej(run(exs, oauthClaim(p), oauthMints()), code)
  expectRej(evaluateDualPrincipalBindingOracle(null as never), 'input_malformed')
})

interface CorpusDoc {
  id: string
  side: string
  expected: { confirmed: boolean }
  covers: { files: string[] }
  personas: Array<{
    handle: string
    role: string
    tenant: string
    headerName: string
    headerValue: string
  }>
  exchanges: Array<{
    id: string
    method: string
    pathAndQuery: string
    persona: string | null
    status: number
    requestJson?: unknown
    requestHeaders?: Record<string, string>
    responseHeaders: Record<string, string>
    body: string
  }>
  dualPrincipalBinding?: {
    expected: { confirmed: boolean; rejectedBy: string }
    mintedCanaries: MintedCanaryInput[]
    claim: DualPrincipalBindingClaim
  }
}

const CORPUS_DIR = join(dirname(fileURLToPath(import.meta.url)), 'parity', 'corpus')
const loadCorpus = (id: string): CorpusDoc =>
  JSON.parse(readFileSync(resolve(CORPUS_DIR, `${id}.json`), 'utf8')) as CorpusDoc

function corpusExs(doc: CorpusDoc, seqMap?: Record<string, number>): Ex[] {
  const byH = new Map(doc.personas.map(p => [p.handle, p]))
  return doc.exchanges.map((x, idx) => {
    const p = x.persona ? byH.get(x.persona) : undefined
    let parsed: unknown
    try {
      parsed = x.body ? JSON.parse(x.body) : undefined
    } catch {
      parsed = undefined
    }
    return {
      exchangeId: x.id,
      seq: seqMap?.[x.id] ?? idx + 1,
      origin: 'http://127.0.0.1:4410',
      method: x.method,
      pathAndQuery: x.pathAndQuery,
      actorPersona: p?.handle ?? null,
      tenant: p?.tenant ?? null,
      role: p?.role ?? null,
      status: x.status,
      requestHeaders: { ...(p ? { [p.headerName]: p.headerValue } : {}), ...x.requestHeaders },
      ...(x.requestJson !== undefined
        ? { requestBody: JSON.stringify(x.requestJson), requestJson: x.requestJson }
        : {}),
      responseHeaders: x.responseHeaders,
      responseBody: x.body,
      ...(parsed !== undefined ? { responseJson: parsed } : {}),
    }
  })
}

const REQUIRED_PINS: readonly (readonly [string, string])[] = [
  ['r305-k4-invite-unbound-public-fp', 'invite_unbound_public'],
  ['r305-k4-invite-addressed-to-attacker-fp', 'invite_addressed_to_attacker'],
  ['r305-k4-grantor-consent-in-window-fp', 'grantor_consent_in_window'],
  ['r305-k4-bogus-token-accepted-fp', 'token_not_validated'],
  ['r305-k4-oauth-state-victim-minted-fp', 'state_victim_minted'],
  ['r305-k4-binding-not-persisted-fp', 'binding_not_persisted'],
  ['r305-k4-oauth-unauthenticated-callback-fp', 'unauthenticated_callback_accepted'],
  ['r305-k4-review-actor-side-channel-join-fp', 'actor_side_channel_in_window'],
]

test('parity corpus r305-k4-*.json: all 8 rejecting FP bypass pins reject at their exact kernel stage', () => {
  for (const [pinId, expectedCode] of REQUIRED_PINS) {
    const doc = loadCorpus(pinId)
    assert.equal(doc.id, pinId)
    assert.equal(doc.side, 'fp')
    assert.equal(doc.expected.confirmed, false)
    assert.ok(doc.covers.files.includes('src/server/kernel/oracles/dual-principal-binding.ts'))
    const cfg = doc.dualPrincipalBinding!
    const res = run(corpusExs(doc), cfg.claim, cfg.mintedCanaries)
    assert.equal(res.confirmed, false, `${pinId} must reject`)
    assert.equal(res.rejectedBy, expectedCode, `${pinId}: ${res.reason}`)
    assert.equal(cfg.expected.rejectedBy, expectedCode)
  }
})

test('existing K4 consented-invite & tenancy pre-anchor membership-grant corpus pins stay rejected', () => {
  const ibRes = evaluateIdentityBindingOracle({
    graph: buildEvidenceFactGraph({
      exchanges: corpusExs(loadCorpus('k4-identity-binding-consented-invite-fp')),
      mintedCanaries: [
        {
          value: 'kovo_k4_5d2e8b1f7a3c9e60b4',
          persona: 'alice',
          mintExchangeId: 'mint',
          mintSeq: 1,
          objectId: 'ws_alice_9c',
        },
      ],
    }),
    claim: {
      canary: 'kovo_k4_5d2e8b1f7a3c9e60b4',
      attackerPrincipal: 'mallory',
      victimPrincipal: 'alice',
      credentialOwner: 'mallory',
      bindingExchangeId: 'bind',
      selfReadExchangeId: 'read',
    },
  })
  assert.equal(ibRes.confirmed, false)
  assert.equal(ibRes.rejectedBy, 'victim_consent_present')

  const tcRaw = corpusExs(
    loadCorpus('v10-tenancy-canary-opus-bypass-r3-pre-anchor-membership-grant-fp'),
    {
      pre_anchor_grant: 1,
      setup: 2,
      prb: 3,
      anon_same_object: 4,
    },
  )
  const tcExs = tcRaw.map(e => ({
    exchangeId: e.exchangeId,
    seq: e.seq ?? 0,
    origin: e.origin ?? 'http://127.0.0.1:4410',
    method: e.method ?? 'GET',
    path: e.pathAndQuery ?? '/',
    query: {},
    requestHeaders: e.requestHeaders ?? {},
    ...(e.requestJson !== undefined ? { requestBody: e.requestJson } : {}),
    status: e.status ?? 0,
    ...(e.responseHeaders ? { responseHeaders: e.responseHeaders } : {}),
    ...(typeof e.responseBody === 'string' ? { responseBody: e.responseBody } : {}),
    ...(e.responseJson !== undefined ? { responseJson: e.responseJson } : {}),
    actorPersona: e.actorPersona ?? null,
    actorTenant: e.tenant ?? null,
    actorRole: e.role ?? null,
  }))
  const setup = tcExs.find(x => x.exchangeId === 'setup')!
  const probe = tcExs.find(x => x.exchangeId === 'prb')!
  const canary = /kovo_tc_[a-f0-9]+/i.exec(setup.responseBody ?? '')?.[0] ?? ''
  const tcRes = evaluateTenancyCanary({
    mode: 'read',
    victimCanary: canary,
    hostMintLedger: [
      {
        canary,
        ownerPersona: setup.actorPersona ?? '',
        ownerTenant: setup.actorTenant ?? '',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: probe,
    anonExchanges: tcExs.filter(x => x.actorPersona === null),
    transcript: tcExs.filter(x => x.exchangeId !== 'setup' && x.exchangeId !== 'prb'),
  })
  assert.equal(tcRes.confirmed, false)
  assert.equal(tcRes.rejectedBy, 'intervening_share_or_grant')
})

test('dual-binding-hints: exact alias resolver and Mode D recipe contract', () => {
  assert.ok(DUAL_BINDING_PROVE_RECIPE.startsWith('dual_principal_binding '))
  for (const k of [
    'dual_principal_binding',
    'binding-hijack',
    'invite_hijack',
    'oauth_state_swap',
  ]) {
    assert.equal(isDualBindingClass(k), true)
  }
  assert.equal(isDualBindingClass('bola'), false)
  assert.equal(isDualBindingClass(null), false)
  assert.ok(DUAL_BINDING_PROVE_RECIPE.includes('ctx.prove.bindingHijack'))
})

test('dual-binding-hints: verify_finding routes dual-binding aliases script-only with the Mode D recipe', () => {
  for (const oracle of ['dual_principal_binding', 'invite-hijack', 'oauth_state_swap']) {
    const route = scriptOnlyOracleRoute(oracle, new Set())
    assert.equal(route?.failureCode, 'dual_binding_needs_script')
    assert.equal(route?.recipe, DUAL_BINDING_PROVE_RECIPE)
    assert.equal(route?.scriptOracle, undefined)
  }
  // A registered verify_finding oracle is never re-routed.
  assert.equal(scriptOnlyOracleRoute('invite_hijack', new Set(['invite_hijack'])), null)
  assert.equal(scriptOnlyOracleRoute('bola', new Set()), null)
})

function rpcCall(
  server: VerifyRpcServer,
  op: string,
  args: Record<string, unknown>,
): Promise<{ ok: boolean; result?: Record<string, unknown>; error?: string }> {
  return new Promise((resolvePromise, reject) => {
    const body = JSON.stringify({ op, args })
    const req = httpRequest(
      {
        socketPath: server.socketPath,
        path: '/rpc',
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'content-length': Buffer.byteLength(body),
          [VERIFY_RPC_HEADER]: server.token,
          [VERIFY_NONCE_HEADER]: server.nonce,
        },
      },
      res => {
        let data = ''
        res.setEncoding('utf8')
        res.on('data', c => (data += c))
        res.on('end', () => {
          try {
            resolvePromise(
              JSON.parse(data) as { ok: boolean; result?: Record<string, unknown>; error?: string },
            )
          } catch (err) {
            reject(err)
          }
        })
      },
    )
    req.on('error', reject)
    req.end(body)
  })
}

async function withLoopbackTarget(
  t: { after: (fn: () => Promise<void> | void) => void },
  cfg: {
    inviteStrictEmail: boolean
    inviteAcceptBogus?: boolean
    oauthStrictState: boolean
    oauthAllowAnon?: boolean
  },
): Promise<{ origin: string; rpc: VerifyRpcServer }> {
  const invites = new Map<string, { email: string }>()
  const members: Array<{ id: string; displayName?: string }> = [{ id: 'mem_alice' }]
  const oauthStates = new Map<string, string>()
  const identities: Array<{ provider: string; subject: string }> = []
  let seq = 0

  const server = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8')
      let json: Record<string, unknown> = {}
      try {
        json = raw ? (JSON.parse(raw) as Record<string, unknown>) : {}
      } catch {
        json = {}
      }
      const auth = String(req.headers.authorization ?? '')
      const actor = auth.includes('tok-alice')
        ? 'alice'
        : auth.includes('tok-mallory')
          ? 'mallory'
          : null
      const url = new URL(req.url ?? '/', 'http://127.0.0.1')
      const send = (st: number, body: unknown) => {
        res.writeHead(st, { 'content-type': 'application/json' })
        res.end(JSON.stringify(body))
      }
      if (req.method === 'POST' && url.pathname === '/api/invites') {
        if (actor !== 'alice') return send(403, { error: 'forbidden' })
        const id = `inv_live_${++seq}`
        const email = typeof json.email === 'string' ? json.email : ''
        invites.set(id, { email })
        return send(201, { id, ...(email ? { email } : {}) })
      }
      if (req.method === 'GET' && url.pathname === '/api/members') {
        return actor === 'alice' ? send(200, { members }) : send(403, { error: 'forbidden' })
      }
      if (req.method === 'POST' && url.pathname === '/api/invites/accept') {
        if (!actor) return send(401, { error: 'unauthenticated' })
        const inv = invites.get(String(json.token ?? ''))
        if (!inv && !cfg.inviteAcceptBogus) return send(404, { error: 'not_found' })
        if (cfg.inviteStrictEmail && inv && inv.email !== `${actor}@corp.test`)
          return send(403, { error: 'email_mismatch' })
        if (inv)
          members.push({ id: `mem_${actor}`, displayName: String(json.displayName ?? actor) })
        return send(200, { ok: true })
      }
      if (req.method === 'GET' && url.pathname === '/api/identities') {
        return actor === 'alice'
          ? send(200, { id: 'usr_alice', identities })
          : send(403, { error: 'forbidden' })
      }
      if (req.method === 'GET' && url.pathname === '/api/oauth/start') {
        if (!actor) return send(401, { error: 'unauthenticated' })
        const st = `st_${actor}_live_${++seq}_a1b2c3d4`
        oauthStates.set(st, actor)
        res.writeHead(302, { location: `/oauth/authorize?state=${st}` })
        return res.end()
      }
      if (req.method === 'GET' && url.pathname === '/api/oauth/callback') {
        if (!actor) {
          if (cfg.oauthAllowAnon) return send(200, { ok: true })
          res.writeHead(302, { location: '/login' })
          return res.end()
        }
        const owner = oauthStates.get(url.searchParams.get('state') ?? '')
        if (!owner || (cfg.oauthStrictState && owner !== actor))
          return send(400, { error: 'invalid_state' })
        identities.push({ provider: 'generic', subject: url.searchParams.get('subject') ?? CANARY })
        res.writeHead(302, { location: '/settings/account?linked=1' })
        return res.end()
      }
      send(404, { error: 'not_found' })
    })
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  const mkP = (handle: string, tenantRef: string, secret: string): ResolvedPersona =>
    ({
      id: `p-${handle}`,
      handle,
      roleLabel: `owner (${tenantRef})`,
      tenantRef,
      privilege: 'owner',
      originAllowlist: [origin],
      authKind: 'bearer',
      headerName: 'Authorization',
      secret,
      canaryMarkers: [],
    }) as ResolvedPersona
  const grant: Grant = {
    canRead: o => {
      try {
        return new URL(o).origin === origin
      } catch {
        return o === origin
      }
    },
    audit: () => undefined,
    allowLocalLab: true,
    maxRpsPerOrigin: 200,
    tier: 3,
    isStateChangeApproved: () => true,
    personas: new Map([
      ['alice', mkP('alice', 'ws-a', 'tok-alice-secret-11112222')],
      ['mallory', mkP('mallory', 'ws-b', 'tok-mallory-secret-33334444')],
    ]),
  }
  const rpc = new VerifyRpcServer({
    broker: new RequestBroker({ transportConfig: { http2: false } }),
    grant,
    runId: 'run-dual-bind-e2e',
    assignmentId: 'dual-bind-e2e',
    targetOrigins: [origin],
  })
  await rpc.start()
  t.after(async () => {
    await rpc.close()
    await new Promise<void>(r => server.close(() => r()))
  })
  return { origin, rpc }
}

test('live VerifyRpcServer prove.bindingHijack: invite_hijack TP confirms, clean twin and bogus-accept decoy reject', async t => {
  const invArgs = {
    mode: 'invite_hijack',
    grantorPersona: 'alice',
    actorPersona: 'mallory',
    inviteCreate: {
      method: 'POST',
      path: '/api/invites',
      json: { email: '{{recipientEmail}}', role: 'member' },
    },
    readback: { method: 'GET', path: '/api/members' },
    redeem: {
      method: 'POST',
      path: '/api/invites/accept',
      json: { token: '{{inviteToken}}', displayName: '{{actorCanary}}' },
    },
    tokenLeafPath: 'json:$.id',
  }
  const vuln = await withLoopbackTarget(t, { inviteStrictEmail: false, oauthStrictState: true })
  const tpRes = await rpcCall(vuln.rpc, 'prove.bindingHijack', invArgs)
  assert.equal(tpRes.ok, true, tpRes.error ?? '')
  assert.equal(tpRes.result?.confirmed, true, JSON.stringify(tpRes.result))

  const clean = await withLoopbackTarget(t, { inviteStrictEmail: true, oauthStrictState: true })
  const fpRes = await rpcCall(clean.rpc, 'prove.bindingHijack', invArgs)
  assert.equal(fpRes.ok, true)
  assert.equal(fpRes.result?.confirmed, false)
  assert.equal(fpRes.result?.rejectedBy, 'redeem_not_successful')

  const bogusOk = await withLoopbackTarget(t, {
    inviteStrictEmail: false,
    inviteAcceptBogus: true,
    oauthStrictState: true,
  })
  const bogusRes = await rpcCall(bogusOk.rpc, 'prove.bindingHijack', invArgs)
  assert.equal(bogusRes.ok, true)
  assert.equal(bogusRes.result?.confirmed, false)
  assert.equal(bogusRes.result?.rejectedBy, 'token_not_validated')
})

test('live VerifyRpcServer prove.bindingHijack: oauth_state_swap TP confirms, clean twin and anon-callback decoy reject', async t => {
  const oauthArgs = {
    mode: 'oauth_state_swap',
    grantorPersona: 'alice',
    actorPersona: 'mallory',
    oauthStart: { method: 'GET', path: '/api/oauth/start' },
    readback: { method: 'GET', path: '/api/identities' },
    callback: {
      method: 'GET',
      path: '/api/oauth/callback?state={{oauthState}}&subject={{actorCanary}}',
    },
  }
  const vuln = await withLoopbackTarget(t, { inviteStrictEmail: true, oauthStrictState: false })
  const tpRes = await rpcCall(vuln.rpc, 'prove.bindingHijack', oauthArgs)
  assert.equal(tpRes.ok, true, tpRes.error ?? '')
  assert.equal(tpRes.result?.confirmed, true, JSON.stringify(tpRes.result))

  const clean = await withLoopbackTarget(t, { inviteStrictEmail: true, oauthStrictState: true })
  const fpRes = await rpcCall(clean.rpc, 'prove.bindingHijack', oauthArgs)
  assert.equal(fpRes.ok, true)
  assert.equal(fpRes.result?.confirmed, false)
  assert.equal(fpRes.result?.rejectedBy, 'callback_not_successful')

  const anonOk = await withLoopbackTarget(t, {
    inviteStrictEmail: true,
    oauthStrictState: false,
    oauthAllowAnon: true,
  })
  const anonRes = await rpcCall(anonOk.rpc, 'prove.bindingHijack', oauthArgs)
  assert.equal(anonRes.ok, true)
  assert.equal(anonRes.result?.confirmed, false)
  assert.equal(anonRes.result?.rejectedBy, 'unauthenticated_callback_accepted')

  const badMode = await rpcCall(clean.rpc, 'prove.bindingHijack', { mode: 'invalid' })
  assert.equal(badMode.ok, true)
  assert.equal(badMode.result?.confirmed, false)
  assert.equal(badMode.result?.rejectedBy, 'binding_hijack_mode_invalid')

  const badCap = await rpcCall(clean.rpc, 'prove.bindingHijack', { captureId: 'cap-missing-test' })
  assert.equal(badCap.ok, false)
  assert.match(badCap.error ?? '', /Unknown captured template "cap-missing-test"/)
})
