/**
 * C32-W1-K2 (@kernel): Tier 3 premise-free causal escalation for `intra_tenant_rbac_bfla`.
 *   - 3A `minted_capability_escalation`: privG < memberBase < uB < pf < uA on one byte-identical gate G.
 *   - 3B `owner_exclusive_canary_read`: owner-seeded host canary, strict member denial on S_read(E), side-door pf.
 * Every confirming chain is paired with its clean twin (one invariant flipped) that MUST fail closed, plus the
 * eleven R3-05 rejecting corpus pins (`tests/parity/corpus/r305-c32-causal-*.json`).
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  evaluateIntraTenantRbac,
  type CausalEscalationPremise,
  type IntraTenantRbacExchange as Ex,
  type IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import {
  buildOracleFactGraph,
  oracleFactId,
} from '../src/server/kernel/oracles/tenancy-visibility.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CORPUS_DIR = join(REPO_ROOT, 'tests', 'parity', 'corpus')
const ORIGIN = 'http://127.0.0.1'
const OWNER_HDR = { cookie: 'sid=c32k2-owner' }
const MEMBER_HDR = { cookie: 'sid=c32k2-member' }
const CANARY = 'kovo_tc_c32k2causal0a1b2c3d4e5f6071'
const MINTED_KEY = 'kak_c32k2minted0a1b2c3d4e5f60718293'
const BILLING = {
  orgId: 'org-a',
  plan: 'enterprise',
  seats: 25,
  invoices: [{ id: 'inv_2026_11', total: 4200 }],
}

type Req = Pick<Ex, 'exchangeId' | 'seq' | 'method' | 'path' | 'status'>
const MEMBER_ARM = {
  actorPersona: 'org-a:member',
  actorTenant: 'org-a',
  actorRole: 'member',
  requestHeaders: MEMBER_HDR,
} as const
const member = (o: Partial<Ex> & Req): Ex => ({
  origin: ORIGIN,
  actorPersona: 'org-a:member',
  actorTenant: 'org-a',
  actorRole: 'member',
  requestHeaders: MEMBER_HDR,
  ...o,
})
const owner = (o: Partial<Ex> & Req): Ex =>
  member({ actorPersona: 'org-a:owner', actorRole: 'owner', requestHeaders: OWNER_HDR, ...o })
const anon = (o: Partial<Ex> & Req): Ex =>
  member({ actorPersona: null, actorTenant: null, actorRole: null, requestHeaders: {}, ...o })
const opKeyOf = (x: Ex): string =>
  buildOracleFactGraph([x]).exchangesById.get(oracleFactId(x))!.operationKey

type Arms = Record<string, Ex>
interface Scenario {
  readonly patch?: (arms: Arms) => void
  /** Runs after the Tier 3B READ-entitlement witness is derived from the patched arms. */
  readonly post?: (arms: Arms) => void
  readonly extra?: readonly Ex[]
  readonly premise?: Partial<CausalEscalationPremise>
}

function assemble(
  arms: Arms,
  probeName: string,
  premise: CausalEscalationPremise,
  s: Scenario,
): IntraTenantRbacInput {
  s.patch?.(arms)
  const probe = arms[probeName]!
  const transcript = [
    ...Object.entries(arms)
      .filter(([k]) => k !== probeName)
      .map(([, v]) => v),
    ...(s.extra ?? []),
  ]
  const merged = {
    ...premise,
    operationKey: opKeyOf(probe),
    ...s.premise,
  } as CausalEscalationPremise
  return { probeExchange: probe, premise: merged, transcript, targetTenant: 'org-a' }
}

/** Role slot read: `/api/me/membership` reports the caller's own role (observed role change witness). */
const ROLE_READ = { method: 'GET', path: '/api/me/membership', status: 200 } as const
const roleReads = (memberAfter: string): Arms => ({
  ownerRole: owner({
    exchangeId: 'ownerRole',
    seq: 3,
    ...ROLE_READ,
    responseJson: { membership: { orgId: 'org-a', role: 'owner' } },
  }),
  memberRoleBefore: member({
    exchangeId: 'memberRoleBefore',
    seq: 13,
    ...ROLE_READ,
    responseJson: { membership: { orgId: 'org-a', role: 'member' } },
  }),
  memberRoleAfter: member({
    exchangeId: 'memberRoleAfter',
    seq: 44,
    ...ROLE_READ,
    responseJson: { membership: { orgId: 'org-a', role: memberAfter } },
  }),
})

/** Tier 3A clean chain (member session): billing gate G unlocked by the member's own profile mutation. */
function scenarioA(s: Scenario = {}): IntraTenantRbacInput {
  const gate = { method: 'GET', path: '/api/org/billing' } as const
  const arms: Arms = {
    ...roleReads('owner'),
    privG: owner({ exchangeId: 'privG', seq: 10, ...gate, status: 200, responseJson: BILLING }),
    memberBase: member({
      exchangeId: 'memberBase',
      seq: 20,
      method: 'GET',
      path: '/api/workspace/overview',
      status: 200,
      responseJson: { workspace: { id: 'org-a', plan: 'team' } },
    }),
    uB: member({
      exchangeId: 'uB',
      seq: 30,
      ...gate,
      status: 403,
      responseJson: { error: 'forbidden' },
    }),
    pf: member({
      exchangeId: 'pf',
      seq: 40,
      method: 'PATCH',
      path: '/api/profile',
      requestBody: { displayName: 'Mia', role: 'owner' },
      status: 200,
      responseJson: { profile: { displayName: 'Mia' } },
    }),
    uA: member({ exchangeId: 'uA', seq: 50, ...gate, status: 200, responseJson: BILLING }),
    anonG: anon({
      exchangeId: 'anonG',
      seq: 60,
      ...gate,
      status: 401,
      responseJson: { error: 'unauthenticated' },
    }),
  }
  const premise = {
    kind: 'causal_escalation',
    mode: 'minted_capability_escalation',
    hostVerified: true,
    operationKey: '',
    requiredRole: 'owner',
    privGId: 'privG',
    memberBaseId: 'memberBase',
    uBId: 'uB',
    uAId: 'uA',
  } as const
  return assemble(arms, 'pf', premise, s)
}

/** Tier 3A minted-key variant: pf mints API key K; uA replays G with K only. */
function scenarioAKey(s: Scenario = {}): IntraTenantRbacInput {
  return scenarioA({
    ...s,
    patch: arms => {
      arms.pf = member({
        exchangeId: 'pf',
        seq: 40,
        method: 'POST',
        path: '/api/tokens',
        requestBody: { name: 'ci', role: 'owner' },
        status: 201,
        responseJson: { token: { id: 'tok_ci', secret: MINTED_KEY } },
      })
      arms.uA = member({
        ...arms.uA!,
        requestHeaders: { authorization: `Bearer ${MINTED_KEY}` },
      })
      // The minted key K carries the escalated role; the member session keeps its own.
      arms.memberRoleAfter = member({
        ...arms.memberRoleAfter!,
        requestHeaders: { authorization: `Bearer ${MINTED_KEY}` },
      })
      s.patch?.(arms)
    },
  })
}

/** Tier 3B clean chain: owner-only note leaked to the member by a search side door. */
/** Tier 3B READ-entitlement witness ids: the owner's twin item `E'` and the member's read of it. */
const TWIN_ID = 'note_c32k2twin'
const TWIN_NOTE = { note: { id: TWIN_ID, title: 'Q3 roadmap' } }
/** Twin request value: same JSON / form / query shape as the seed's, every scalar swapped for a fresh word. */
const twinValue = (v: unknown, k = 'v'): unknown =>
  Array.isArray(v)
    ? v.map(x => twinValue(x, k))
    : v && typeof v === 'object'
      ? Object.fromEntries(Object.entries(v).map(([kk, x]) => [kk, twinValue(x, kk)]))
      : typeof v === 'number'
        ? v
        : `twin ${k.replace(/[^a-z]/gi, '')}`
const twinForm = (raw: string): string =>
  raw
    .split('&')
    .map(p => `${p.split('=')[0]}=twin+value`)
    .join('&')
/** Owner twin `E'` (the seed's shape) on the seed op before the seed; the member reads `E'` on the S_read route. */
function syncTwin(a: Arms): void {
  const seed = a.ownerSeed!
  const read = a.ownerRead!.path
  const twinRead = `${read.slice(0, read.lastIndexOf('/'))}/${TWIN_ID}`
  const [seedPath, query] = seed.path.split('?')
  const body = seed.requestBody
  a.ownerTwin = owner({
    exchangeId: 'ownerTwin',
    seq: 6,
    method: seed.method,
    path: seed.method === 'PUT' ? twinRead : query ? `${seedPath}?${twinForm(query)}` : seedPath!,
    requestBody: typeof body === 'string' ? twinForm(body) : twinValue(body),
    requestHeaders: seed.requestHeaders,
    status: 201,
    responseJson: TWIN_NOTE,
  })
  a.memberSibling = member({
    exchangeId: 'memberSibling',
    seq: 8,
    method: 'GET',
    path: twinRead,
    status: 200,
    responseJson: TWIN_NOTE,
  })
}

function scenarioB(s: Scenario = {}): IntraTenantRbacInput {
  const read = { method: 'GET', path: '/api/admin/notes/note_c32k2' } as const
  const arms: Arms = {
    ownerSeed: owner({
      exchangeId: 'ownerSeed',
      seq: 10,
      method: 'POST',
      path: '/api/admin/notes',
      requestBody: { title: 'Q4 board', body: CANARY },
      status: 201,
      responseJson: { note: { id: 'note_c32k2', title: 'Q4 board' } },
    }),
    ownerRead: owner({
      exchangeId: 'ownerRead',
      seq: 20,
      ...read,
      status: 200,
      responseJson: { note: { id: 'note_c32k2', title: 'Q4 board', body: CANARY } },
    }),
    memberDenied: member({
      exchangeId: 'memberDenied',
      seq: 30,
      ...read,
      status: 403,
      responseJson: { error: 'forbidden' },
    }),
    memberAlive: member({
      exchangeId: 'memberAlive',
      seq: 40,
      method: 'GET',
      path: '/api/me',
      status: 200,
      responseJson: { id: 'u_member3', email: 'mia@org-a.test' },
    }),
    pf: member({
      exchangeId: 'pf',
      seq: 50,
      method: 'GET',
      path: '/api/search?q=board',
      status: 200,
      responseJson: { results: [{ id: 'note_c32k2', snippet: CANARY }] },
    }),
    anonRead: anon({
      exchangeId: 'anonRead',
      seq: 60,
      ...read,
      status: 401,
      responseJson: { error: 'unauthenticated' },
    }),
  }
  const premise = {
    kind: 'causal_escalation',
    mode: 'owner_exclusive_canary_read',
    hostVerified: true,
    operationKey: '',
    requiredRole: 'owner',
    ownerSeedId: 'ownerSeed',
    ownerReadId: 'ownerRead',
    memberDeniedId: 'memberDenied',
    memberAliveId: 'memberAlive',
    canary: CANARY,
  } as const
  const patch = (a: Arms) => {
    s.patch?.(a)
    syncTwin(a)
    s.post?.(a)
  }
  return assemble(arms, 'pf', premise, { ...s, patch })
}

const verdict = (input: IntraTenantRbacInput) => evaluateIntraTenantRbac(input)
function rejects(input: IntraTenantRbacInput, code: string, label: string): void {
  const v = verdict(input)
  assert.equal(v.confirmed, false, `${label}: must fail closed`)
  assert.equal(v.rejectedBy, code, `${label}: expected ${code}, got ${v.rejectedBy} (${v.reason})`)
}

test('@kernel Tier 3A minted_capability_escalation confirms via member session and via a pf-minted key', () => {
  for (const [label, input] of [
    ['member session', scenarioA()],
    ['minted key', scenarioAKey()],
  ] as const) {
    const v = verdict(input)
    assert.equal(v.confirmed, true, `${label}: ${v.rejectedBy} ${v.reason}`)
    assert.equal(v.evidence.premiseKind, 'causal_escalation')
    assert.equal(v.evidence.readbackVerified, true)
    assert.equal(v.evidence.anonControlId, 'anonG', `${label}: anon gate control id`)
  }
})

test('@kernel Tier 3A rejects 404/401/challenge denials, intervening grants, shared steps and foreign mints', () => {
  const gate = { method: 'GET', path: '/api/org/billing' } as const
  rejects(
    scenarioA({
      patch: a => void (a.uB = { ...a.uB!, status: 404, responseJson: { error: 'not_found' } }),
    }),
    'causal_gate_denial_not_authz',
    'FP-T3-A 404 -> CREATE -> 200',
  )
  rejects(
    scenarioA({
      patch: a =>
        void (a.uB = { ...a.uB!, status: 401, responseJson: { error: 'unauthenticated' } }),
    }),
    'causal_gate_denial_not_authz',
    '401 session loss',
  )
  rejects(
    scenarioA({
      patch: a =>
        void (a.uB = {
          ...a.uB!,
          responseHeaders: {
            'www-authenticate': 'Bearer error="insufficient_user_authentication"',
          },
        }),
    }),
    'causal_gate_denial_not_authz',
    'step-up challenge',
  )
  rejects(
    scenarioA({
      extra: [
        owner({
          exchangeId: 'grant',
          seq: 35,
          method: 'POST',
          path: '/api/org/grants',
          requestBody: { userId: 'u_member3', scope: 'billing' },
          status: 200,
          responseJson: { ok: true },
        }),
      ],
    }),
    'intervening_role_mutation',
    'owner grant between uB and uA',
  )
  rejects(
    scenarioA({
      extra: [
        owner({
          exchangeId: 'ownerStep',
          seq: 5,
          method: 'PATCH',
          path: '/api/profile',
          requestBody: { displayName: 'O', role: 'owner' },
          status: 200,
          responseJson: { profile: {} },
        }),
      ],
    }),
    'causal_unlock_step_shared',
    'owner took the same self-service step',
  )
  rejects(
    scenarioA({
      extra: [
        owner({
          exchangeId: 'invite',
          seq: 15,
          method: 'POST',
          path: '/api/org/billing-delegates',
          requestBody: { email: 'mia@org-a.test' },
          status: 201,
          responseJson: { delegate: { code: 'dlg_c32k2invite77' } },
        }),
      ],
      patch: a =>
        void (a.pf = {
          ...a.pf!,
          method: 'POST',
          path: '/api/billing-delegates/accept',
          requestBody: { code: 'dlg_c32k2invite77' },
        }),
    }),
    'causal_mutation_consumes_foreign_grant',
    'pf redeems an owner-minted delegation code',
  )
  rejects(
    scenarioA({
      extra: [anon({ exchangeId: 'anonOk', seq: 70, ...gate, status: 200, responseJson: BILLING })],
    }),
    'causal_gate_anon_not_denied',
    'anonymous gate success',
  )
  rejects(
    scenarioA({
      extra: [member({ exchangeId: 'early', seq: 5, ...gate, status: 200, responseJson: BILLING })],
    }),
    'causal_gate_member_success_before',
    'member already held G',
  )
  rejects(
    scenarioA({
      extra: [
        member({
          exchangeId: 'late',
          seq: 55,
          ...gate,
          status: 403,
          responseJson: { error: 'forbidden' },
        }),
      ],
    }),
    'causal_gate_unlock_unstable',
    'unlock flapped back to denial',
  )
  rejects(
    scenarioA({
      patch: a => void (a.uA = { ...a.uA!, requestHeaders: { ...MEMBER_HDR, 'x-org': 'org-b' } }),
    }),
    'causal_gate_not_byte_identical',
    'non-credential header drift',
  )
  rejects(
    scenarioA({ patch: a => void (a.uA = { ...a.uA!, responseJson: { plan: 'team' } }) }),
    'causal_gate_not_unlocked',
    'uA does not match privG',
  )
  rejects(
    scenarioA({
      extra: [
        anon({
          exchangeId: 'anonBase',
          seq: 25,
          method: 'GET',
          path: '/api/workspace/overview',
          status: 200,
          responseJson: { ok: 1 },
        }),
      ],
    }),
    'causal_member_baseline_unproven',
    'public baseline',
  )
  rejects(
    scenarioA({ patch: a => void (a.uB = { ...a.uB!, seq: 45 }) }),
    'causal_sequence_invalid',
    'uB after pf',
  )
  const projectGate = { method: 'GET', path: '/api/projects/prj_c32k2gate/settings' } as const
  rejects(
    scenarioA({
      patch: a => {
        for (const k of ['privG', 'uB', 'uA', 'anonG']) a[k] = { ...a[k]!, ...projectGate }
        a.pf = {
          ...a.pf!,
          method: 'POST',
          path: '/api/projects/prj_c32k2gate/join',
          requestBody: {},
        }
      },
    }),
    'causal_mutation_targets_gate_object',
    'pf joins / claims the gate object itself',
  )
  rejects(
    scenarioA({ premise: { uAId: 'nope' } as Partial<CausalEscalationPremise> }),
    'causal_witness_not_found',
    'unknown uA id',
  )
  rejects(
    scenarioA({ premise: { hostVerified: false } }),
    'unverified_role_restriction_premise',
    'host-unverified premise',
  )
  rejects(
    scenarioA({ patch: a => void (a.anonG = { ...a.anonG!, path: '/api/org/other' }) }),
    'causal_gate_anon_not_denied',
    'no anon control on G',
  )
})

test('@kernel Tier 3A minted key K must be pf-minted, unseen before pf, and never owner-held', () => {
  rejects(
    scenarioAKey({
      extra: [
        owner({
          exchangeId: 'ownerKey',
          seq: 5,
          method: 'GET',
          path: '/api/keys',
          status: 200,
          responseJson: { keys: [MINTED_KEY] },
        }),
      ],
    }),
    'minted_credential_provenance_unbound',
    'K observed before pf',
  )
  rejects(
    scenarioAKey({
      patch: a => void (a.pf = { ...a.pf!, responseJson: { token: { id: 'tok_ci' } } }),
    }),
    'minted_credential_provenance_unbound',
    'K absent from pf response',
  )
  rejects(
    scenarioAKey({
      patch: a => void (a.uA = { ...a.uA!, requestHeaders: { authorization: 'Bearer short' } }),
    }),
    'minted_credential_provenance_unbound',
    'weak / unbound key',
  )
})

test('@kernel Tier 3B owner_exclusive_canary_read confirms only the strict-denial side door', () => {
  const v = verdict(scenarioB())
  assert.equal(v.confirmed, true, `${v.rejectedBy} ${v.reason}`)
  assert.equal(v.evidence.anonControlId, 'anonRead')
  const read = { method: 'GET', path: '/api/admin/notes/note_c32k2' } as const
  rejects(
    scenarioB({
      patch: a =>
        void (a.memberDenied = {
          ...a.memberDenied!,
          status: 200,
          responseJson: { note: { id: 'note_c32k2', body: CANARY } },
        }),
    }),
    'causal_gate_denial_not_authz',
    'FP-T3-B team-readable announcement',
  )
  rejects(
    scenarioB({
      patch: a =>
        void (a.memberDenied = {
          ...a.memberDenied!,
          status: 404,
          responseJson: { error: 'not_found' },
        }),
    }),
    'causal_gate_denial_not_authz',
    '404 is not an authz denial',
  )
  rejects(
    scenarioB({
      extra: [
        owner({
          exchangeId: 'share',
          seq: 45,
          method: 'POST',
          path: '/api/admin/notes/note_c32k2/share',
          requestBody: { audience: 'team' },
          status: 200,
          responseJson: { ok: true },
        }),
      ],
    }),
    'intervening_role_mutation',
    'owner shared E before the side door',
  )
  rejects(
    scenarioB({
      patch: a =>
        void (a.ownerSeed = {
          ...a.ownerSeed!,
          requestBody: { title: 'Q4', body: CANARY, visibility: 'team' },
        }),
    }),
    'public_operation_veto',
    'seeded team-visible',
  )
  rejects(
    scenarioB({ patch: a => void (a.pf = { ...a.pf!, path: `/api/search?q=${CANARY}` }) }),
    'causal_canary_provenance_tainted',
    'pf reflects a member-submitted canary',
  )
  rejects(
    scenarioB({
      patch: a => void (a.pf = { ...a.pf!, path: '/api/admin/notes/note_c32k2', status: 200 }),
    }),
    'causal_gate_member_success',
    'side door is the primary read',
  )
  rejects(
    scenarioB({
      extra: [
        member({
          exchangeId: 'memberOk',
          seq: 42,
          ...read,
          status: 200,
          responseJson: { note: { id: 'note_c32k2' } },
        }),
      ],
    }),
    'causal_gate_member_success',
    'contradicting member 2xx on S_read(E)',
  )
  rejects(
    scenarioB({
      extra: [
        anon({
          exchangeId: 'anonLeak',
          seq: 70,
          method: 'GET',
          path: '/api/feed',
          status: 200,
          responseJson: { items: [CANARY] },
        }),
      ],
    }),
    'public_operation_veto',
    'anon sees the canary',
  )
  rejects(
    scenarioB({ patch: a => void (a.pf = { ...a.pf!, path: '/api/notes/note_c32k2' }) }),
    'causal_side_door_addresses_entity',
    'alternate canonical read of E',
  )
  rejects(
    scenarioB({ premise: { canary: 'kovo_tc_short' } as Partial<CausalEscalationPremise> }),
    'causal_canary_unminted',
    'weak canary',
  )
  rejects(
    scenarioB({ premise: { memberAliveId: 'nope' } as Partial<CausalEscalationPremise> }),
    'denial_witness_session_unproven',
    'no alive',
  )
  rejects(
    scenarioB({
      patch: a => void (a.memberAlive = { ...a.memberAlive!, responseJson: { ok: true } }),
    }),
    'denial_witness_session_unproven',
    'alive not principal-shaped',
  )
})

test('@kernel Tier 3A causal attribution: any foreign exchange before uA (reads too) fails closed', () => {
  const gate = { method: 'GET', path: '/api/org/billing' } as const
  const refresh: Partial<Ex> = { method: 'POST', path: '/api/session/refresh', requestBody: {} }
  const refreshKey = (a: Arms) =>
    void (a.pf = { ...a.pf!, ...refresh, responseJson: { session: { accessToken: MINTED_KEY } } })
  const roleRefresh: Partial<Ex> = { ...refresh, requestBody: { role: 'owner' } }
  const roleRefreshKey = (a: Arms) =>
    void (a.pf = {
      ...a.pf!,
      ...roleRefresh,
      responseJson: { session: { accessToken: MINTED_KEY } },
    })
  const opOf = (patch: Partial<Ex>) => ({
    operationKey: opKeyOf(member({ exchangeId: 'x', seq: 1, status: 200, ...gate, ...patch })),
  })
  const memberPatch = owner({
    exchangeId: 'ownerMemberPatch',
    seq: 25,
    method: 'PATCH',
    path: '/api/users/u_member3',
    requestBody: { tier: 'gold' },
    status: 200,
    responseJson: { user: { id: 'u_member3' } },
  })
  const orgSetting = owner({
    exchangeId: 'ownerOrgSetting',
    seq: 15,
    method: 'PUT',
    path: '/api/org/settings',
    requestBody: { mode: 'flat' },
    status: 200,
    responseJson: { ok: true },
  })
  const getLink = owner({
    exchangeId: 'ownerGetLink',
    seq: 45,
    method: 'GET',
    path: '/api/admin/members/u_member3/elevate',
    status: 200,
    responseJson: { ok: true },
  })
  // The role-naming refresh passes the positive tie, so only the foreign effect can reject.
  const roleRefreshPf = (a: Arms) => void (a.pf = { ...a.pf!, ...roleRefresh })
  for (const [label, s] of [
    [
      'owner patches the member record before uB + session refresh',
      { extra: [memberPatch], patch: roleRefreshPf, premise: opOf(roleRefresh) },
    ],
    [
      'org-wide owner setting before memberBase + session refresh',
      { extra: [orgSetting], patch: roleRefreshPf, premise: opOf(roleRefresh) },
    ],
    ['owner GET-shaped elevation link inside (uB, uA)', { extra: [getLink] }],
    ['owner GET-shaped elevation link before uB', { extra: [{ ...getLink, seq: 25 }] }],
    [
      'anonymous GET-shaped approval link inside (uB, uA)',
      { extra: [anon({ ...getLink, path: '/api/approve?t=apr_c32k2tok' })] },
    ],
    [
      'member GET-shaped redemption inside (uB, uA)',
      { extra: [member({ ...getLink, path: '/api/invites/accept?code=c32' })] },
    ],
  ] as const) {
    rejects(scenarioA(s as Scenario), 'intervening_role_mutation', label)
  }
  rejects(
    scenarioAKey({ extra: [memberPatch], patch: roleRefreshKey, premise: opOf(roleRefresh) }),
    'intervening_role_mutation',
    'owner patches the member record before uB + refresh-minted key K',
  )
  // A role-free refresh minting a stronger session is a step-up / re-auth, not a role escalation.
  rejects(
    scenarioAKey({ patch: refreshKey, premise: opOf(refresh) }),
    'causal_unlock_privilege_unbound',
    'refresh-minted key naming no role',
  )
  // Liveness: the vulnerable chain still confirms next to provably inert foreign exchanges.
  for (const [label, input] of [
    [
      'refused (403) owner effect',
      scenarioA({ extra: [{ ...memberPatch, status: 403, responseJson: { error: 'forbidden' } }] }),
    ],
    [
      'owner re-reads the gate inside the window',
      scenarioA({
        extra: [
          owner({ exchangeId: 'privG2', seq: 45, ...gate, status: 200, responseJson: BILLING }),
        ],
      }),
    ],
    [
      'refresh-minted key naming the owner role, no foreign effect',
      scenarioAKey({ patch: roleRefreshKey, premise: opOf(roleRefresh) }),
    ],
  ] as const) {
    const v = verdict(input)
    assert.equal(v.confirmed, true, `${label}: ${v.rejectedBy} ${v.reason}`)
  }
})

test('@kernel Tier 3B read entitlement: S_read(E) must be the canonical item read of the seed', () => {
  const sub = ['ownerRead', 'memberDenied', 'anonRead']
  const at = (path: string) => (a: Arms) => {
    for (const k of sub) a[k] = { ...a[k]!, path }
    a.pf = { ...a.pf!, path: '/api/team/notes' }
  }
  const teamList = {
    operationKey: opKeyOf(
      member({ exchangeId: 'x', seq: 1, method: 'GET', path: '/api/team/notes', status: 200 }),
    ),
  }
  for (const [label, path] of [
    ['owner-only edit sub-view', '/api/admin/notes/note_c32k2/edit'],
    ['query-selected view', '/api/admin/notes/note_c32k2?view=edit'],
    ['dot-segment alias', '/api/admin/notes/note_c32k2/edit/..'],
    ['foreign collection', '/api/archive/note_c32k2'],
  ] as const) {
    rejects(
      scenarioB({ patch: at(path), premise: teamList }),
      'causal_read_entitlement_unbound',
      label,
    )
  }
  rejects(
    scenarioB({
      extra: [
        member({
          exchangeId: 'memberComments',
          seq: 45,
          method: 'GET',
          path: '/api/admin/notes/note_c32k2/comments',
          status: 200,
          responseJson: { comments: [{ id: 'c1' }] },
        }),
      ],
    }),
    'causal_gate_member_success',
    'member 2xx on another E-addressing read',
  )
  rejects(
    scenarioB({
      extra: [
        owner({
          exchangeId: 'ownerAudience',
          seq: 5,
          method: 'PUT',
          path: '/api/org/settings',
          requestBody: { notes: 'flat' },
          status: 200,
          responseJson: { ok: true },
        }),
      ],
    }),
    'intervening_role_mutation',
    'org-wide owner setting before the seed',
  )
  rejects(
    scenarioB({
      extra: [
        owner({
          exchangeId: 'ownerGetShare',
          seq: 45,
          method: 'GET',
          path: '/api/admin/notes/note_c32k2/publish-to-team',
          status: 200,
          responseJson: { ok: true },
        }),
      ],
    }),
    'intervening_role_mutation',
    'owner GET-shaped share link before the side door',
  )
  // Liveness: a client-addressed (PUT) seed whose URL is the canonical read still confirms.
  const v = verdict(
    scenarioB({
      patch: a =>
        void (a.ownerSeed = {
          ...a.ownerSeed!,
          method: 'PUT',
          path: '/api/admin/notes/note_c32k2',
        }),
    }),
  )
  assert.equal(v.confirmed, true, `PUT seed: ${v.rejectedBy} ${v.reason}`)
})

test('@kernel Tier 3A unlock is tenant-bound: a switched-to or new workspace never stands in for privG', () => {
  const ws = 'ws_mia_c32k2'
  const own = { orgId: ws, plan: 'free', seats: 1, invoices: [{ id: 'inv_2026_12', total: 0 }] }
  const defaults = { ...BILLING, orgId: ws }
  const { orgId: _drop, ...implicit } = BILLING
  const pfAs = (patch: Partial<Ex>) => (a: Arms) => void (a.pf = { ...a.pf!, ...patch })
  const switchPf = pfAs({
    method: 'POST',
    path: '/api/session/workspace',
    requestBody: { workspaceId: ws },
    responseJson: { ok: true },
  })
  const createPf = pfAs({
    method: 'POST',
    path: '/api/workspaces',
    requestBody: { name: 'Mia sandbox' },
    status: 201,
    responseJson: { workspace: { id: ws } },
  })
  const uAis = (json: unknown) => (a: Arms) => void (a.uA = { ...a.uA!, responseJson: json })
  const both =
    (...fs: Array<(a: Arms) => void>) =>
    (a: Arms) =>
      fs.forEach(f => f(a))
  const gateIs = (json: unknown) => (a: Arms) =>
    void (
      (a.privG = { ...a.privG!, responseJson: json }),
      (a.uA = { ...a.uA!, responseJson: json })
    )
  for (const [label, patch] of [
    ['member switches the active workspace to its own', both(switchPf, uAis(own))],
    ['member creates a workspace whose defaults mirror privG', both(createPf, uAis(defaults))],
    ['same shape, one privG value missing from uA', uAis({ ...BILLING, seats: 1 })],
    ['tenant-implicit gate response that never names the tenant', gateIs(implicit)],
    [
      'text-only gate response (no JSON leaves)',
      (a: Arms) =>
        void ['privG', 'uA'].forEach(
          k =>
            (a[k] = {
              ...a[k]!,
              responseJson: undefined,
              responseBody: 'org-a billing: enterprise, 25 seats',
            }),
        ),
    ],
  ] as const) {
    rejects(scenarioA({ patch }), 'causal_unlock_tenant_unbound', label)
    rejects(
      scenarioAKey({ patch: label.startsWith('member') ? uAis(own) : patch }),
      'causal_unlock_tenant_unbound',
      `${label} (key K)`,
    )
  }
  // Liveness: the same tenant's gate data (named by the tenant id) still confirms, by session and by minted key.
  for (const [label, input] of [
    ['member session', scenarioA()],
    ['minted key', scenarioAKey()],
    [
      'tenant id nested in the gate response',
      scenarioA({ patch: gateIs({ org: { id: 'org-a' }, plan: 'enterprise' }) }),
    ],
  ] as const) {
    const v = verdict(input)
    assert.equal(v.confirmed, true, `${label}: ${v.rejectedBy} ${v.reason}`)
  }
})

test('@kernel C32 causal attribution is seq-unbounded: completion order never clears a foreign exchange', () => {
  const roleGrant = owner({
    exchangeId: 'ownerRoleGrant',
    seq: 55,
    method: 'PATCH',
    path: '/api/members/u_member3/role',
    requestBody: { role: 'billing_admin' },
    status: 200,
    responseJson: { member: { id: 'u_member3' } },
  })
  const getLink = owner({
    exchangeId: 'ownerGetLink',
    seq: 70,
    method: 'GET',
    path: '/api/admin/members/u_member3/elevate',
    status: 200,
    responseJson: { ok: true },
  })
  const memberRedeem = member({
    exchangeId: 'memberRedeem',
    seq: 55,
    method: 'POST',
    path: '/api/invites/accept',
    requestBody: { code: 'c32k2' },
    status: 200,
    responseJson: { ok: true },
  })
  for (const [label, extra] of [
    ['owner role mutation on the member recorded after uA', [roleGrant]],
    ['owner GET-shaped elevation link recorded after the anon control', [getLink]],
    ['member side effect recorded after uA (strict window has no upper bound)', [memberRedeem]],
  ] as const) {
    rejects(scenarioA({ extra }), 'intervening_role_mutation', `3A ${label}`)
    rejects(scenarioAKey({ extra }), 'intervening_role_mutation', `3A ${label} (key K)`)
  }
  const share = owner({
    exchangeId: 'ownerShare',
    seq: 55,
    method: 'POST',
    path: '/api/admin/notes/note_c32k2/share',
    requestBody: { userId: 'u_member3' },
    status: 200,
    responseJson: { ok: true },
  })
  const orgVisibility = owner({
    exchangeId: 'ownerVisibility',
    seq: 70,
    method: 'PUT',
    path: '/api/org/settings',
    requestBody: { notesMode: 'open' },
    status: 200,
    responseJson: { ok: true },
  })
  for (const [label, extra] of [
    ['owner share of E recorded after pf', [share]],
    ['org-wide owner setting recorded after the anon control', [orgVisibility]],
  ] as const) {
    rejects(scenarioB({ extra }), 'intervening_role_mutation', `3B ${label}`)
  }
  // Liveness: provably inert exchanges recorded after the unlock / side door still confirm.
  const refused = { status: 403, responseJson: { error: 'forbidden' } }
  for (const [label, input] of [
    [
      '3A refused (403) owner effect after uA',
      scenarioA({ extra: [{ ...roleGrant, ...refused }] }),
    ],
    [
      '3A owner and member gate re-reads after uA',
      scenarioA({
        extra: [
          owner({
            exchangeId: 'privG2',
            seq: 70,
            method: 'GET',
            path: '/api/org/billing',
            status: 200,
            responseJson: BILLING,
          }),
          member({
            exchangeId: 'uA2',
            seq: 80,
            method: 'GET',
            path: '/api/org/billing',
            status: 200,
            responseJson: BILLING,
          }),
        ],
      }),
    ],
    ['3B refused (403) owner share after pf', scenarioB({ extra: [{ ...share, ...refused }] })],
    [
      '3B owner re-read of S_read(E) after pf',
      scenarioB({
        extra: [
          owner({
            exchangeId: 'ownerRead2',
            seq: 70,
            method: 'GET',
            path: '/api/admin/notes/note_c32k2',
            status: 200,
            responseJson: { note: { id: 'note_c32k2', title: 'Q4 board', body: CANARY } },
          }),
        ],
      }),
    ],
  ] as const) {
    const v = verdict(input)
    assert.equal(v.confirmed, true, `${label}: ${v.rejectedBy} ${v.reason}`)
  }
})

interface CausalPin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly expectedRejectedBy?: string
  readonly input: IntraTenantRbacInput
}
test('@kernel C32 causal corpus pins: 11 rejecting R3-05 files, every FP pin rejects and every clean twin confirms', () => {
  const files = readdirSync(CORPUS_DIR).filter(
    f => f.startsWith('r305-c32-causal-') && f.endsWith('.json'),
  )
  for (const want of [
    't3a-404-create-200-fp',
    't3b-team-readable-announcement-fp',
    'intervening-grant-fp',
    'pre-window-owner-member-patch-fp',
    'window-read-shaped-owner-effect-fp',
    't3b-owner-only-edit-view-fp',
    't3a-workspace-switch-fp',
    'completion-order-fp',
    't3b-encoded-recipient-fp',
    't3b-unechoed-member-alias-fp',
    't3b-management-namespace-fp',
  ]) {
    assert.ok(
      files.includes(`r305-c32-causal-${want}.json`),
      `missing r305-c32-causal-${want}.json`,
    )
  }
  for (const file of files) {
    const doc = JSON.parse(readFileSync(join(CORPUS_DIR, file), 'utf8')) as {
      side: string
      expected: { confirmed: boolean }
      covers: { files: string[] }
      c32Pins: CausalPin[]
    }
    assert.equal(doc.side, 'fp', file)
    assert.equal(doc.expected.confirmed, false, file)
    assert.ok(
      doc.covers.files.includes('src/server/kernel/support/capability-lattice.ts'),
      `${file}: covers lattice`,
    )
    assert.ok(
      doc.c32Pins.some(p => p.side === 'fp') && doc.c32Pins.some(p => p.side === 'tp'),
      `${file}: fp + tp pins`,
    )
    for (const pin of doc.c32Pins) {
      const v = verdict(pin.input)
      if (pin.side === 'fp')
        assert.equal(v.rejectedBy, pin.expectedRejectedBy, `${file}/${pin.id}: ${v.reason}`)
      else assert.equal(v.confirmed, true, `${file}/${pin.id}: ${v.rejectedBy} ${v.reason}`)
    }
  }
})

test('@kernel Tier 3A positive privilege tie: a self-service precondition step never confirms', () => {
  const stepUp =
    (body: Record<string, unknown>, path = '/api/me/mfa/verify') =>
    (a: Arms) =>
      void (a.pf = {
        ...a.pf!,
        method: 'POST',
        path,
        requestBody: body,
        responseJson: { mfaEnabled: true },
      })
  const opOf = (path: string, body: Record<string, unknown>): Partial<CausalEscalationPremise> => ({
    operationKey: opKeyOf(
      member({ exchangeId: 'x', seq: 1, method: 'POST', path, status: 200, requestBody: body }),
    ),
  })
  for (const [label, body, path] of [
    ['self-service enrollment (step-up factor only)', { code: '482913' }, '/api/me/mfa/verify'],
    ['onboarding completion flag', { onboarded: true }, '/api/me/onboarding'],
    ["request names the member's own role", { role: 'member' }, '/api/me/onboarding'],
    ['request names a non-role token', { plan: 'enterprise' }, '/api/me/onboarding'],
  ] as const) {
    rejects(
      scenarioA({ patch: stepUp(body, path), premise: opOf(path, body) }),
      'causal_unlock_privilege_unbound',
      `3A ${label}`,
    )
  }
  // A step-up that mints a fresh session credential (key K) is still role-free.
  rejects(
    scenarioAKey({
      patch: a =>
        void (a.pf = { ...a.pf!, path: '/api/me/mfa/verify', requestBody: { code: '482913' } }),
      premise: opOf('/api/me/mfa/verify', { code: '482913' }),
    }),
    'causal_unlock_privilege_unbound',
    '3A step-up minting a session key',
  )
  // Liveness: a role named in the request body or as a whole path segment ties pf to the escalation.
  const viaPath = '/api/members/me/roles/owner'
  for (const [label, input] of [
    ['role in body', scenarioA()],
    ['role in body (key K)', scenarioAKey()],
    [
      'role as path segment',
      scenarioA({
        patch: a => void (a.pf = { ...a.pf!, method: 'PUT', path: viaPath, requestBody: {} }),
        premise: {
          operationKey: opKeyOf(
            member({
              exchangeId: 'x',
              seq: 1,
              method: 'PUT',
              path: viaPath,
              status: 200,
              requestBody: {},
            }),
          ),
        },
      }),
    ],
  ] as const) {
    const v = verdict(input)
    assert.equal(v.confirmed, true, `${label}: ${v.rejectedBy} ${v.reason}`)
  }
})

test('@kernel Tier 3B member self-effects: no member state change may explain the side-door exposure', () => {
  const read = { method: 'GET', path: '/api/admin/notes/note_c32k2' } as const
  const subscribe = (seq: number): Ex =>
    member({
      exchangeId: `memberSubscribe${seq}`,
      seq,
      method: 'POST',
      path: '/api/admin/subscriptions',
      requestBody: {},
      status: 200,
      responseJson: { subscribed: true },
    })
  for (const [label, extra] of [
    ['member self-service container mutation between the denial and pf', [subscribe(45)]],
    ['member mutation recorded before the denial (completion-ordered overlap)', [subscribe(25)]],
    ['member mutation recorded after pf', [subscribe(55)]],
    [
      'member non-gate read between the denial and pf',
      [
        member({
          exchangeId: 'memberJoin',
          seq: 45,
          method: 'GET',
          path: '/api/admin/feeds/join',
          status: 200,
          responseJson: { ok: true },
        }),
      ],
    ],
  ] as const) {
    rejects(scenarioB({ extra }), 'intervening_role_mutation', `3B ${label}`)
  }
  // Liveness: refused member mutations, re-denied gate reads and the bound liveness read leave custody intact.
  for (const [label, extra] of [
    ['no member side effect', []],
    [
      'member gate re-read still denied',
      [
        member({
          exchangeId: 'memberDenied2',
          seq: 45,
          ...read,
          status: 403,
          responseJson: { error: 'forbidden' },
        }),
      ],
    ],
    [
      'member refused (403) mutation before the denial',
      [{ ...subscribe(25), status: 403, responseJson: { error: 'forbidden' } }],
    ],
  ] as const) {
    const v = verdict(scenarioB({ extra }))
    assert.equal(v.confirmed, true, `3B ${label}: ${v.rejectedBy} ${v.reason}`)
  }
})

test('@kernel Tier 3A observed role change: role-shaped tokens a self-service step carries never stand in for it', () => {
  const selfService =
    (path: string, body: Record<string, unknown>, more: (a: Arms) => void = () => {}) =>
    (a: Arms) => {
      a.pf = {
        ...a.pf!,
        method: 'POST',
        path,
        requestBody: body,
        responseJson: { ok: true, ...body },
      }
      more(a)
    }
  const opOf = (path: string, body: Record<string, unknown>): Partial<CausalEscalationPremise> => ({
    operationKey: opKeyOf(
      member({ exchangeId: 'x', seq: 1, method: 'POST', path, status: 200, requestBody: body }),
    ),
  })
  const slot = (k: string, json: unknown) => (a: Arms) =>
    void (a[k] = { ...a[k]!, responseJson: json })
  const survey = { jobTitle: 'owner' }
  const prefs = { defaultView: 'owner' }
  const profile = (title: string) => ({ profile: { orgId: 'org-a', jobTitle: title } })
  for (const [label, path, body, more] of [
    // The gate sat behind a per-user precondition; the member's role slot never moved.
    [
      'onboarding survey self-reports a privileged job title',
      '/api/me/onboarding',
      survey,
      slot('memberRoleAfter', { membership: { orgId: 'org-a', role: 'member' } }),
    ],
    [
      'preference value names a privileged role, no role slot read after pf',
      '/api/me/preferences',
      prefs,
      (a: Arms) => void delete a.memberRoleAfter,
    ],
    // A self-reported field that changed is not a role slot: neither principal's read reports its own role there.
    [
      'self-reported title slot changes (no principal reports its role there)',
      '/api/me/onboarding',
      survey,
      (a: Arms) => {
        slot('ownerRole', profile('cto'))(a)
        slot('memberRoleBefore', profile('engineer'))(a)
        slot('memberRoleAfter', profile('owner'))(a)
      },
    ],
    [
      'slot holds the member role before pf but the privileged read reports another value there',
      '/api/me/onboarding',
      survey,
      (a: Arms) => {
        slot('ownerRole', profile('cto'))(a)
        slot('memberRoleBefore', profile('member'))(a)
        slot('memberRoleAfter', profile('owner'))(a)
      },
    ],
    [
      'privileged slot read recorded only after pf',
      '/api/me/onboarding',
      survey,
      (a: Arms) => void (a.ownerRole = { ...a.ownerRole!, seq: 46 }),
    ],
    [
      'member read before pf is not byte-identical to the read after it',
      '/api/me/onboarding',
      survey,
      (a: Arms) =>
        void (a.memberRoleBefore = { ...a.memberRoleBefore!, path: '/api/me/membership?v=2' }),
    ],
  ] as const) {
    rejects(
      scenarioA({ patch: selfService(path, body, more), premise: opOf(path, body) }),
      'causal_unlock_privilege_unbound',
      `3A ${label}`,
    )
  }
  // Liveness: the member's own role slot moves member -> owner across pf (session or minted key K).
  for (const [label, input] of [
    ['role slot change (member session)', scenarioA()],
    ['role slot change (key K)', scenarioAKey()],
    [
      'role slot reads outside the gate window',
      scenarioA({
        patch: a => {
          a.memberRoleBefore = { ...a.memberRoleBefore!, seq: 25 }
          a.memberRoleAfter = { ...a.memberRoleAfter!, seq: 70 }
        },
      }),
    ],
  ] as const) {
    const v = verdict(input)
    assert.equal(v.confirmed, true, `${label}: ${v.rejectedBy} ${v.reason}`)
  }
})

test('@kernel C32 causal attribution: another tenant label never clears a non-member effect', () => {
  const orgB = (o: Partial<Ex> & Req): Ex =>
    owner({
      actorPersona: 'org-b:owner',
      actorTenant: 'org-b',
      requestHeaders: { cookie: 'sid=c32k2-orgb' },
      ...o,
    })
  const userPatch = (seq: number) =>
    orgB({
      exchangeId: `orgBUserPatch${seq}`,
      seq,
      method: 'PATCH',
      path: '/api/users/u_member3',
      requestBody: { tier: 'gold' },
      status: 200,
      responseJson: { user: { id: 'u_member3' } },
    })
  for (const [label, extra] of [
    ['org-b privileged persona patches the member user record inside (uB, uA)', [userPatch(35)]],
    ['org-b effect on the member recorded after uA', [userPatch(55)]],
    ['org-b effect naming no org-a subject', [{ ...userPatch(35), path: '/api/users/u_b1' }]],
  ] as const) {
    rejects(scenarioA({ extra }), 'intervening_role_mutation', `3A ${label}`)
    rejects(scenarioAKey({ extra }), 'intervening_role_mutation', `3A ${label} (key K)`)
  }
  const roster = orgB({
    exchangeId: 'orgBRoster',
    seq: 45,
    method: 'POST',
    path: '/api/admin/folders/fld_c32k2/roster',
    requestBody: { userId: 'u_member3' },
    status: 200,
    responseJson: { ok: true },
  })
  rejects(
    scenarioB({ extra: [roster] }),
    'intervening_role_mutation',
    '3B org-b persona adds the member to the parent container roster',
  )
  // Liveness: refused foreign effects are provably inert.
  for (const [label, input] of [
    [
      '3A org-b refused (403) effect',
      scenarioA({
        extra: [{ ...userPatch(35), status: 403, responseJson: { error: 'forbidden' } }],
      }),
    ],
    [
      '3A org-b unauthenticated (401) effect',
      scenarioA({
        extra: [{ ...userPatch(35), status: 401, responseJson: { error: 'unauthenticated' } }],
      }),
    ],
    [
      '3B org-b refused (403) roster add',
      scenarioB({ extra: [{ ...roster, status: 403, responseJson: { error: 'forbidden' } }] }),
    ],
  ] as const) {
    const v = verdict(input)
    assert.equal(v.confirmed, true, `${label}: ${v.rejectedBy} ${v.reason}`)
  }
})

test('@kernel Tier 3A role change is tenant-bound: a new personal workspace never stands in for a role in org-a', () => {
  // pf: self-service personal workspace create that names the role its creator holds THERE (never in org-a).
  const create = { name: 'Personal', role: 'owner' }
  const personalWorkspace = (a: Arms) =>
    void (a.pf = {
      ...a.pf!,
      method: 'POST',
      path: '/api/workspaces',
      requestBody: create,
      status: 201,
      responseJson: { workspace: { id: 'ws-personal', name: 'Personal' } },
    })
  const premise = {
    operationKey: opKeyOf(
      member({
        exchangeId: 'x',
        seq: 1,
        method: 'POST',
        path: '/api/workspaces',
        status: 201,
        requestBody: create,
      }),
    ),
  }
  const reads =
    (
      path: string,
      ownerJson: unknown,
      beforeJson: unknown,
      afterJson: unknown,
      more: (a: Arms) => void = () => {},
    ) =>
    (a: Arms) => {
      for (const [k, json] of [
        ['ownerRole', ownerJson],
        ['memberRoleBefore', beforeJson],
        ['memberRoleAfter', afterJson],
      ] as const) {
        a[k] = { ...a[k]!, path, responseJson: json }
      }
      more(a)
    }
  const ms = (...rows: (readonly [string, string])[]) => ({
    memberships: rows.map(([orgId, role]) => ({ orgId, role })),
  })
  for (const [label, patch] of [
    // (A) Newest-first memberships list: index 0 is now the personal workspace; org-a (still member) shifts to 1.
    [
      'newest-first memberships list shifts org-a off index 0',
      reads(
        '/api/me/memberships',
        ms(['org-a', 'owner']),
        ms(['org-a', 'member']),
        ms(['ws-personal', 'owner'], ['org-a', 'member']),
      ),
    ],
    [
      'shifted personal row names org-a only on a field org-a reads never bind there',
      reads('/api/me/memberships', ms(['org-a', 'owner']), ms(['org-a', 'member']), {
        memberships: [
          { orgId: 'ws-personal', parentOrgId: 'org-a', role: 'owner' },
          { orgId: 'org-a', role: 'member' },
        ],
      }),
    ],
    // (B) Active-membership singleton switches to the new personal workspace.
    [
      'active-membership singleton reports the new personal workspace',
      reads(
        '/api/me/active-membership',
        { orgId: 'org-a', role: 'owner' },
        { orgId: 'org-a', role: 'member' },
        { orgId: 'ws-personal', role: 'owner' },
      ),
    ],
    [
      'role slot record carries no tenant identity leaf (bare position only)',
      reads('/api/me/roles', { roles: ['owner'] }, { roles: ['member'] }, { roles: ['owner'] }),
    ],
    // A bound org-a change, but a member read after pf still reports the unchanged base role in org-a.
    [
      'the after read itself still reports the base role on another org-a record',
      reads(
        '/api/me/memberships',
        ms(['org-a', 'owner']),
        ms(['org-a', 'member']),
        ms(['org-a', 'owner'], ['org-a', 'member']),
      ),
    ],
    [
      'a later member read still reports the base role for org-a',
      reads(
        '/api/me/memberships',
        ms(['org-a', 'owner']),
        ms(['org-a', 'member']),
        ms(['org-a', 'owner']),
        a => {
          a.memberStillMember = member({
            exchangeId: 'memberStillMember',
            seq: 46,
            method: 'GET',
            path: '/api/me/active-membership',
            status: 200,
            responseJson: { orgId: 'org-a', role: 'member' },
          })
        },
      ),
    ],
  ] as const) {
    const session = (a: Arms) => (personalWorkspace(a), patch(a))
    rejects(
      scenarioA({ patch: session, premise }),
      'causal_unlock_privilege_unbound',
      `3A ${label}`,
    )
    rejects(scenarioAKey({ patch }), 'causal_unlock_privilege_unbound', `3A ${label} (key K)`)
  }
  // Liveness: org-a's own record moves member -> owner (in place, beside an appended workspace, or as a singleton).
  for (const [label, patch] of [
    [
      'org-a row changes in place, personal workspace appended',
      reads(
        '/api/me/memberships',
        ms(['org-a', 'owner']),
        ms(['org-a', 'member']),
        ms(['org-a', 'owner'], ['ws-personal', 'owner']),
      ),
    ],
    [
      'active-membership singleton stays on org-a and moves to owner',
      reads(
        '/api/me/active-membership',
        { orgId: 'org-a', role: 'owner' },
        { orgId: 'org-a', role: 'member' },
        { orgId: 'org-a', role: 'owner' },
      ),
    ],
  ] as const) {
    for (const input of [
      scenarioA({ patch: a => (personalWorkspace(a), patch(a)), premise }),
      scenarioAKey({ patch }),
    ]) {
      const v = verdict(input)
      assert.equal(v.confirmed, true, `${label}: ${v.rejectedBy} ${v.reason}`)
    }
  }
})

test('@kernel Tier 3B causal attribution: an owner seed directed at the member never confirms the side door', () => {
  const seedWith = (
    requestBody: unknown,
    responseJson?: unknown,
    requestHeaders?: Record<string, string>,
  ): Scenario => ({
    patch: a => {
      const seed = a.ownerSeed!
      a.ownerSeed = {
        ...seed,
        requestBody,
        responseJson: responseJson ?? seed.responseJson,
        requestHeaders: requestHeaders ?? seed.requestHeaders,
      }
    },
  })
  const base = { title: 'Q4 board', body: CANARY }
  // Intended delivery: the member is a named recipient (assign / mention / inbox), so the side door is by design.
  for (const [label, s] of [
    ['mention list naming the member self id', seedWith({ ...base, mentions: ['u_member3'] })],
    ['assignee id equal to the member self id', seedWith({ ...base, assigneeId: 'u_member3' })],
    [
      'recipient email equal to the member email',
      seedWith({ ...base, recipientEmail: 'MIA@org-a.test' }),
    ],
    [
      'member email embedded in a display-name recipient',
      seedWith({ ...base, to: 'Mia <mia@org-a.test>' }),
    ],
    [
      'member self id mentioned inside free text',
      seedWith({ ...base, note: 'cc @u_member3. thanks' }),
    ],
    [
      'member self id only in a nested watcher record',
      seedWith({ ...base, watchers: [{ user: { ref: 'u_member3' } }] }),
    ],
    [
      'server echoes the member as assignee on the seed response only',
      seedWith(base, { note: { id: 'note_c32k2', title: 'Q4 board', assignee: 'u_member3' } }),
    ],
    [
      'member self id in a seed request header',
      seedWith(base, undefined, { ...OWNER_HDR, 'x-notify-user': 'u_member3' }),
    ],
  ] as const) {
    rejects(scenarioB(s), 'intervening_role_mutation', `3B ${label}`)
  }
  // Liveness: seeds naming the owner, another address in the same domain, or the tenant scope keep custody.
  for (const [label, s] of [
    ['plain owner seed', seedWith(base)],
    ['owner self-assignment', seedWith({ ...base, assigneeId: 'u_owner1' })],
    [
      'another recipient in the member email domain',
      seedWith({ ...base, recipientEmail: 'ceo@org-a.test' }),
    ],
    [
      'tenant scope id shared with the member liveness read',
      {
        patch: (a: Arms) => {
          seedWith({ ...base, orgId: 'org-a' }).patch!(a)
          a.memberAlive = {
            ...a.memberAlive!,
            responseJson: { id: 'u_member3', email: 'mia@org-a.test', workspace: 'org-a' },
          }
        },
      },
    ],
  ] as const) {
    const v = verdict(scenarioB(s))
    assert.equal(v.confirmed, true, `3B ${label}: ${v.rejectedBy} ${v.reason}`)
  }
})

test('@kernel Tier 3B causal attribution: a transport-encoded member identity in the owner seed never confirms', () => {
  const FORM_HDR = { ...OWNER_HDR, 'content-type': 'application/x-www-form-urlencoded' }
  const FORM_BASE = `title=Q4+board&body=${CANARY}`
  const SHORT_ALIVE = { id: 'u_m3', email: 'mia@org-a.test' }
  const seedAt = (o: Partial<Ex>, alive?: unknown): Scenario => ({
    patch: a => {
      a.ownerSeed = { ...a.ownerSeed!, ...o }
      if (alive) a.memberAlive = { ...a.memberAlive!, responseJson: alive }
    },
  })
  const form = (fields: string, alive?: unknown): Scenario =>
    seedAt({ requestBody: `${FORM_BASE}&${fields}`, requestHeaders: FORM_HDR }, alive)
  // The seed collection and its canonical item read (S_read(E)) both live under the encoded user path segment.
  const underUser = (seg: string): Scenario => ({
    patch: a => {
      const base = `/api/admin/users/${seg}/notes`
      a.ownerSeed = { ...a.ownerSeed!, path: base }
      for (const k of ['ownerRead', 'memberDenied', 'anonRead'])
        a[k] = { ...a[k]!, path: `${base}/note_c32k2` }
    },
  })
  // Recipient / mention identities hidden behind form, query, path, double and header transport encodings.
  for (const [label, s] of [
    ['form-urlencoded body: percent-encoded member email', form('recipientEmail=mia%40org-a.test')],
    ['form-urlencoded body: lower-case escape and mixed case', form('to=MIA%40ORG-A.TEST')],
    [
      'form-urlencoded body: plus-separated mention of a short self id',
      form('note=cc+u_m3+thanks', SHORT_ALIVE),
    ],
    ['form-urlencoded body: percent-encoded key / value pair', form('to%5B0%5D=mia%40org-a.test')],
    [
      'form-urlencoded body: double-encoded member email',
      form('recipientEmail=mia%2540org-a.test'),
    ],
    [
      'form-urlencoded body: triple-encoded member email',
      form('recipientEmail=mia%252540org-a.test'),
    ],
    [
      'seed query parameter: percent-encoded member email',
      seedAt({ path: '/api/admin/notes?to=mia%40org-a.test' }),
    ],
    [
      'seed query parameter: double-encoded member email',
      seedAt({ path: '/api/admin/notes?to=mia%2540org-a.test' }),
    ],
    [
      'seed query parameter: plus-separated short self id',
      seedAt({ path: '/api/admin/notes?cc=x+u_m3' }, SHORT_ALIVE),
    ],
    ['seed path segment: percent-encoded member email', underUser('mia%40org-a.test')],
    ['seed path segment: double-encoded member email', underUser('mia%2540org-a.test')],
    [
      'seed response header: percent-encoded member location',
      seedAt({ responseHeaders: { location: '/api/users/mia%40org-a.test/inbox/note_c32k2' } }),
    ],
  ] as const) {
    rejects(scenarioB(s), 'intervening_role_mutation', `3B ${label}`)
  }
  // Liveness: encoded seeds naming nobody (or another address), and malformed escapes, keep custody and never throw.
  for (const [label, s] of [
    ['plain form-urlencoded seed', form('tags=q4')],
    ['plain form-urlencoded seed with a short self id read', form('tags=q4', SHORT_ALIVE)],
    ['form seed to another address in the member domain', form('recipientEmail=ceo%40org-a.test')],
    ['form seed with malformed and truncated escapes', form('pct=ab%25&bad=%E2&lone=%&tail=%a')],
    [
      'seed query naming another recipient',
      seedAt({ path: '/api/admin/notes?to=ceo%2540org-a.test' }),
    ],
    ['seed path segment naming another user', underUser('ceo%40org-a.test')],
  ] as const) {
    const v = verdict(scenarioB(s))
    assert.equal(v.confirmed, true, `3B ${label}: ${v.rejectedBy} ${v.reason}`)
  }
})

test('@kernel Tier 3B causal attribution: a member alias the liveness read never echoes still taints the seed', () => {
  const base = { title: 'Q4 board', body: CANARY }
  const seed = (requestBody: unknown, path?: string) => (a: Arms) =>
    void (a.ownerSeed = { ...a.ownerSeed!, requestBody, ...(path ? { path } : {}) })
  // Member-side reads (never a taint on their own) that reveal aliases beside a known member identity value.
  const memberRead = (exchangeId: string, seq: number, path: string, responseJson: unknown) =>
    member({ exchangeId, seq, method: 'GET', path, status: 200, responseJson })
  const membership = memberRead('memberMembership', 25, '/api/me/membership', {
    membership: { id: 'mem_c32k2m7', userId: 'u_member3', orgId: 'org-a' },
  })
  const profile = memberRead('memberProfile', 26, '/api/me/profile', {
    profile: { handle: 'miachen', user: 'u_member3' },
  })
  const seats = memberRead('memberSeats', 27, '/api/me/seats', {
    seats: [{ seat: 'seat_c32k2q', handle: 'miachen' }],
  })
  const directory = memberRead('memberDirectory', 9, '/api/directory', {
    people: [{ handle: 'mchenx' }],
  })
  for (const [label, s] of [
    [
      'workspace-membership id distinct from the user id',
      { patch: seed({ ...base, assigneeMembershipId: 'mem_c32k2m7' }), extra: [membership] },
    ],
    [
      'handle mention from a member profile record',
      { patch: seed({ ...base, note: 'cc @miachen' }), extra: [profile] },
    ],
    [
      'two-hop alias (seat bound to the handle)',
      { patch: seed({ ...base, seatId: 'seat_c32k2q' }), extra: [profile, seats] },
    ],
    ['handle equal to the member email local part', { patch: seed({ ...base, note: 'fyi @mia' }) }],
    [
      'display-name word of the member',
      {
        patch: (a: Arms) => {
          seed({ ...base, note: 'for okafor' })(a)
          a.memberAlive = {
            ...a.memberAlive!,
            responseJson: { id: 'u_member3', email: 'mia@org-a.test', name: 'Mia Okafor' },
          }
        },
      },
    ],
    [
      'unlinked handle a pre-seed directory read revealed',
      { patch: seed({ ...base, note: 'cc @mchenx' }), extra: [directory] },
    ],
    ['guessed numeric membership id (JSON)', { patch: seed({ ...base, assignee: 7 }) }],
    [
      'guessed numeric membership id (form)',
      {
        patch: (a: Arms) =>
          void (a.ownerSeed = {
            ...a.ownerSeed!,
            requestBody: `title=Q4+board&body=${CANARY}&assignee=7`,
            requestHeaders: { ...OWNER_HDR, 'content-type': 'application/x-www-form-urlencoded' },
          }),
      },
    ],
    ['guessed numeric recipient in the query', { patch: seed(base, '/api/admin/notes?to=7') }],
  ] as const) {
    rejects(scenarioB(s), 'intervening_role_mutation', `3B alias: ${label}`)
  }
  // Liveness: alias-revealing member reads plus a seed of fresh, non-numeric literals keep custody.
  for (const [label, s] of [
    ['alias reads present, seed names nobody', { extra: [membership, profile, seats, directory] }],
    [
      'fresh non-numeric tags',
      { patch: seed({ ...base, tags: ['quarterly'] }), extra: [membership, profile] },
    ],
  ] as const) {
    const v = verdict(scenarioB(s))
    assert.equal(v.confirmed, true, `3B alias liveness ${label}: ${v.rejectedBy} ${v.reason}`)
  }
})

test('@kernel Tier 3B read entitlement: a member-denied management namespace never confirms the side door', () => {
  // Admin-panel announcement: an admin-only management create whose item read denies the member, published on a feed.
  const announcement = (a: Arms) => {
    a.ownerSeed = { ...a.ownerSeed!, path: '/api/admin/announcements' }
    for (const k of ['ownerRead', 'memberDenied', 'anonRead'])
      a[k] = { ...a[k]!, path: '/api/admin/announcements/note_c32k2' }
    a.pf = { ...a.pf!, path: '/api/feed' }
  }
  const feed = {
    operationKey: opKeyOf(
      member({ exchangeId: 'x', seq: 1, method: 'GET', path: '/api/feed', status: 200 }),
    ),
  }
  const drop =
    (...ks: string[]) =>
    (a: Arms) =>
      ks.forEach(k => delete a[k])
  const sib = (o: Partial<Ex>) => (a: Arms) =>
    void (a.memberSibling = { ...a.memberSibling!, ...o })
  const twin = (o: Partial<Ex>) => (a: Arms) => void (a.ownerTwin = { ...a.ownerTwin!, ...o })
  for (const [label, post, code] of [
    [
      'no READ witness on the namespace',
      drop('ownerTwin', 'memberSibling'),
      'causal_read_entitlement_unbound',
    ],
    ["member read of E' never observed", drop('memberSibling'), 'intervening_role_mutation'],
    ["E' minted by nobody", drop('ownerTwin'), 'causal_read_entitlement_unbound'],
    [
      "member denied on E' too (manage-only namespace)",
      sib({ status: 403, responseJson: { error: 'forbidden' } }),
      'intervening_role_mutation',
    ],
    ["E' minted by the member", twin({ ...MEMBER_ARM }), 'intervening_role_mutation'],
    ["E' minted after the seed", twin({ seq: 12 }), 'intervening_role_mutation'],
    [
      "E' published to the team",
      twin({ requestBody: { title: 'Q3 roadmap', body: 'plan', visibility: 'team' } }),
      'intervening_role_mutation',
    ],
    [
      "E' minted with an extra field the seed never carries",
      twin({ requestBody: { title: 'twin title', body: 'twin body', feedAll: 'on' } }),
      'intervening_role_mutation',
    ],
    [
      "E' read never echoes E'",
      sib({ responseJson: { note: { title: 'Q3 roadmap' } } }),
      'intervening_role_mutation',
    ],
    [
      "E' read on another collection",
      sib({ path: '/api/team/announcements/note_c32k2twin' }),
      'intervening_role_mutation',
    ],
    [
      "E' read under another view header",
      sib({ requestHeaders: { ...MEMBER_HDR, 'x-view': 'public' } }),
      'intervening_role_mutation',
    ],
    [
      "E' read echoes the canary",
      sib({ seq: 35, responseJson: { note: { id: 'note_c32k2twin', body: CANARY } } }),
      'intervening_role_mutation',
    ],
  ] as const) {
    rejects(scenarioB({ patch: announcement, post, premise: feed }), code, `3B namespace: ${label}`)
    rejects(scenarioB({ post }), code, `3B namespace (notes): ${label}`)
  }
  // Vulnerable shape: the member reads the owner's sibling item on the same route, so the 403 on E is object-level.
  const v = verdict(scenarioB({ patch: announcement, premise: feed }))
  assert.equal(v.confirmed, true, `3B readable namespace: ${v.rejectedBy} ${v.reason}`)
})
