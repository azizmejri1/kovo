/**
 * C32-W1-K2 (@kernel): Tier 3 premise-free causal escalation for `intra_tenant_rbac_bfla` is RETIRED.
 *   - 3B `owner_exclusive_canary_read`: undecidable at the wire boundary without an open-ended alias/group/header
 *     deny-list.
 *   - 3A `minted_capability_escalation`: a member's own effect that unlocks a denied gate is wire-identical to an
 *     authorized self-service elevation (just-in-time / eligible-role activation provisioned before the transcript),
 *     and a sub-scope membership row that carries the parent tenant id cannot be told from a tenant role on the wire.
 * Every `causal_escalation` premise rejects fail-closed (`invalid_causal_escalation_mode`) before resolving arms, and
 * every pin of the eleven R3-05 corpus files (`tests/parity/corpus/r305-c32-causal-*.json`) is a rejecting FP pin.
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
const MINTED_KEY = 'kak_c32k2minted0a1b2c3d4e5f60718293'
const BILLING = {
  orgId: 'org-a',
  plan: 'enterprise',
  seats: 25,
  invoices: [{ id: 'inv_2026_11', total: 4200 }],
}

type Req = Pick<Ex, 'exchangeId' | 'seq' | 'method' | 'path' | 'status'>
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

const verdict = (input: IntraTenantRbacInput) => evaluateIntraTenantRbac(input)
function rejects(input: IntraTenantRbacInput, code: string, label: string): void {
  const v = verdict(input)
  assert.equal(v.confirmed, false, `${label}: must fail closed`)
  assert.equal(v.rejectedBy, code, `${label}: expected ${code}, got ${v.rejectedBy} (${v.reason})`)
}

const RETIRED = 'invalid_causal_escalation_mode'
const pf = (o: Partial<Ex>) => (a: Arms) => void (a.pf = { ...a.pf!, ...o })
/** The probe's operation key after `patch` (the premise binds the probe's own operation). */
const opOfPf = (patch: (a: Arms) => void): Partial<CausalEscalationPremise> => {
  const a: Arms = {
    pf: member({ exchangeId: 'pf', seq: 40, method: 'PATCH', path: '/api/profile', status: 200 }),
  }
  patch(a)
  return { operationKey: opKeyOf(a.pf!) }
}

test('@kernel Tier 3A retired: the former member-session and pf-minted-key chains reject fail-closed', () => {
  for (const [label, input] of [
    ['member session', scenarioA()],
    ['minted key', scenarioAKey()],
  ] as const) {
    const v = verdict(input)
    assert.equal(v.confirmed, false, `${label}: must fail closed`)
    assert.equal(v.rejectedBy, RETIRED, `${label}: ${v.reason}`)
    assert.equal(v.evidence.anonControlId ?? null, null, `${label}: no anon control is reported`)
  }
})

test('@kernel R3-05 finding 2: a pre-provisioned self-service role activation never confirms (wire-identical to a self-promotion)', () => {
  // Benign clean twin: the member activates an eligible role (just-in-time) provisioned before the transcript, so the
  // chain carries no foreign exchange. The member-named role, observed role change and unlock are the same wire facts.
  const activation = pf({
    method: 'POST',
    path: '/api/me/role-activations',
    requestBody: { role: 'owner', justification: 'on-call' },
    status: 201,
    responseJson: { activation: { role: 'owner', expiresInMinutes: 60 } },
  })
  const activationKey = pf({
    method: 'POST',
    path: '/api/me/elevated-sessions',
    requestBody: { role: 'owner' },
    status: 201,
    responseJson: { session: { token: MINTED_KEY, role: 'owner' } },
  })
  const self = scenarioA()
  const jit = scenarioA({ patch: activation, premise: opOfPf(activation) })
  const jitKey = scenarioAKey({ patch: activationKey, premise: opOfPf(activationKey) })
  for (const [label, input] of [
    ['mass-assigned self-promotion (formerly the 3A TP)', self],
    ['eligible-role activation (session)', jit],
    ['eligible-role activation (elevated token)', jitKey],
  ] as const) {
    rejects(input, RETIRED, label)
  }
  // Undecidability pin: the benign activation and the self-promotion get the SAME verdict.
  const [a, b] = [verdict(self), verdict(jit)]
  assert.deepEqual([a.confirmed, a.rejectedBy], [b.confirmed, b.rejectedBy])
})

test('@kernel R3-05 finding 1: a sub-scope membership row carrying the parent tenant id never confirms', () => {
  // Active-context singleton read: the role slot sits on a project membership whose record also names org-a.
  const scoped = (role: string) => ({
    membership: { orgId: 'org-a', projectId: 'prj-ops', scope: 'project', role },
  })
  const subScope = (a: Arms) => {
    for (const [k, role] of [
      ['ownerRole', 'owner'],
      ['memberRoleBefore', 'member'],
      ['memberRoleAfter', 'owner'],
    ] as const) {
      a[k] = { ...a[k]!, path: '/api/me/active-context', responseJson: scoped(role) }
    }
  }
  const projectOwner = pf({
    method: 'POST',
    path: '/api/projects/prj-ops/members/me',
    requestBody: { role: 'owner' },
    status: 200,
    responseJson: { membership: { projectId: 'prj-ops', role: 'owner' } },
  })
  const session = (a: Arms) => (projectOwner(a), subScope(a))
  rejects(
    scenarioA({ patch: session, premise: opOfPf(projectOwner) }),
    RETIRED,
    'sub-scope row (session)',
  )
  rejects(scenarioAKey({ patch: subScope }), RETIRED, 'sub-scope row (key K)')
  // The org-level record (no sub-scope leaf) is rejected the same way: no record binding admits Tier 3A.
  rejects(scenarioA(), RETIRED, 'org-level record')
})

test('@kernel C32 causal_escalation premise: every mode rejects before resolving arms', () => {
  for (const [label, premise] of [
    ['retired 3A minted_capability_escalation', { mode: 'minted_capability_escalation' }],
    [
      'retired 3B owner_exclusive_canary_read',
      { mode: 'owner_exclusive_canary_read', ownerSeedId: 'privG' },
    ],
    ['unknown side_door_read mode', { mode: 'side_door_read' }],
    ['empty mode', { mode: '' }],
    // Unresolvable witness ids: still the mode reject, never causal_witness_not_found (arms are never resolved).
    [
      '3A mode with missing witnesses',
      { mode: 'minted_capability_escalation', privGId: 'nope', uAId: 'nope' },
    ],
  ] as const) {
    const p = premise as unknown as Partial<CausalEscalationPremise>
    rejects(scenarioA({ premise: p }), RETIRED, label)
    rejects(scenarioAKey({ premise: p }), RETIRED, `${label} (key K)`)
  }
  // Premise-level gates still run first (host verification, operation binding).
  rejects(
    scenarioA({ premise: { hostVerified: false } }),
    'unverified_role_restriction_premise',
    'host-unverified',
  )
})

test('@kernel C32 causal escalation stays retired: no causal assessor is exported and seq/role shuffles never confirm', async () => {
  const lattice = await import('../src/server/kernel/support/capability-lattice.ts')
  const premises = await import('../src/server/kernel/oracles/intra-tenant-rbac-premises.ts')
  for (const mod of [lattice, premises]) {
    const leaked = Object.keys(mod).filter(k => /causal|escalation|minted/i.test(k))
    assert.deepEqual(leaked, [], 'no exported causal / minted-capability assessor')
  }
  // Class-level stress: every arm permutation of seq and actor role over the former TP chain fails closed.
  const names = [
    'privG',
    'memberBase',
    'uB',
    'pf',
    'uA',
    'anonG',
    'ownerRole',
    'memberRoleBefore',
    'memberRoleAfter',
  ]
  for (let i = 0; i < 64; i += 1) {
    const shuffle = (a: Arms) => {
      for (const [j, k] of names.entries()) {
        const x = a[k]!
        a[k] = {
          ...x,
          seq: ((j * 7 + i * 13) % 97) + 1,
          ...(i % 3 === 0 && x.actorRole === 'member' ? { actorRole: 'admin' } : {}),
        }
      }
    }
    for (const input of [scenarioA({ patch: shuffle }), scenarioAKey({ patch: shuffle })]) {
      assert.equal(verdict(input).confirmed, false, `shuffle ${i}`)
    }
  }
})

interface CausalPin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly expectedRejectedBy?: string
  readonly input: IntraTenantRbacInput
}
test('@kernel C32 causal corpus pins: 11 R3-05 files, every pin (incl. former 3A clean twins) rejects fail-closed', () => {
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
  assert.equal(files.length, 11)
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
    assert.ok(doc.c32Pins.length > 0, `${file}: pins`)
    for (const pin of doc.c32Pins) {
      assert.equal(pin.side, 'fp', `${file}/${pin.id}: retired causal tiers have no tp pin`)
      assert.equal(pin.expectedRejectedBy, RETIRED, `${file}/${pin.id}`)
      const v = verdict(pin.input)
      assert.equal(v.confirmed, false, `${file}/${pin.id}`)
      assert.equal(v.rejectedBy, RETIRED, `${file}/${pin.id}: ${v.reason}`)
    }
  }
})
