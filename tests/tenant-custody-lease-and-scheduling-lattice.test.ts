/**
 * Tenant custody & scheduling-lattice contract (C20 W0): per-tenant custody lease (FIFO, deadlock-free multi-key,
 * abort/throw release), attested persona multi-membership attribution in the `flow_canary` adjudicator (same-tenant
 * clean twins reject, true cross-tenant header swaps confirm), and scheduling-artifact reject codes moved out of `refuted` (never poison the escrow, never
 * admitted as leads).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import type { LeadHostExchange } from '../src/lead.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { HostFactLog, type HostExchangeFactInput } from '../src/server/host-fact-log.ts'
import { createKernel, type HostCanaryMintRecord } from '../src/server/kernel/index.ts'
import {
  evaluateV11Claim,
  hostTenantMembershipsFromFactLog,
  hostTenantMembershipsOf,
  type V11FlowCanaryClaim,
} from '../src/server/verify/adjudicator/v11-claim-adjudicator.ts'
import {
  executeExperimentPlan,
  type ExperimentBrokerTransport,
  type ExperimentPlan,
} from '../src/server/verify/adjudicator/transcript-adjudicator.ts'
import {
  canonicalTenantCustodyKeys,
  createTenantCustodyLease,
  tenantCustodyKeysForActors,
  withTenantCustodyLease,
  type TenantCustodyLease,
} from '../src/server/verify/inline/tenant-custody-lease.ts'
import {
  evaluateLeadAdmission,
  type LeadCandidate,
} from '../src/server/verify/leads/lead-admission.ts'
import {
  createReviewLeadEscrow,
  type ReviewLeadEscrowEvent,
} from '../src/server/verify/leads/lead-escrow.ts'
import { REFUTED_KERNEL_REJECT_CODES } from '../src/server/verify/leads/refuted-reject-codes.ts'
import {
  classifyKernelRejectCode,
  isClassifiedRejectCode,
  isHardDropRejectClass,
} from '../src/server/verify/leads/reject-lattice.ts'

const tick = (): Promise<void> => new Promise(resolve => setImmediate(resolve))

/** Behavioral free-check: true iff every key is grantable right now (the probe releases what it took). */
async function grantsNow(lease: TenantCustodyLease, keys: readonly string[]): Promise<boolean> {
  const ac = new AbortController()
  const probe = lease.acquire(keys, ac.signal).then(
    release => {
      release()
      return true
    },
    () => false,
  )
  await tick()
  await tick()
  ac.abort()
  return probe
}

// ------------------------------------------------------------------------------------------------
// Per-tenant custody lease
// ------------------------------------------------------------------------------------------------

test('custody lease serializes overlapping victim-tenant windows in FIFO order', async () => {
  const lease = createTenantCustodyLease()
  const log: string[] = []
  const window = (name: string, keys: readonly string[]) =>
    withTenantCustodyLease(lease, keys, async () => {
      log.push(`${name}:seed`)
      await tick()
      log.push(`${name}:probe`)
      await tick()
      log.push(`${name}:anon`)
    })
  await Promise.all([
    window('w1', ['tenant-a']),
    window('w2', ['tenant-a']),
    window('w3', ['tenant-a']),
  ])
  assert.deepEqual(log, [
    'w1:seed',
    'w1:probe',
    'w1:anon',
    'w2:seed',
    'w2:probe',
    'w2:anon',
    'w3:seed',
    'w3:probe',
    'w3:anon',
  ])
  assert.equal(await grantsNow(lease, ['tenant-a']), true, 'the last window released tenant-a')
})

test('custody lease: disjoint tenants run concurrently; key order never deadlocks (["a","b"] vs ["b","a"])', async () => {
  assert.deepEqual(canonicalTenantCustodyKeys(['b', ' a ', 'b', '', 'a']), ['a', 'b'])
  const lease = createTenantCustodyLease()
  const relA = await lease.acquire(['tenant-a'])
  const relB = await lease.acquire(['tenant-b'])
  assert.equal(await grantsNow(lease, ['tenant-a']), false, 'tenant-a is held exclusively')
  assert.equal(await grantsNow(lease, ['tenant-b']), false, 'tenant-b is held exclusively')
  assert.equal(await grantsNow(lease, ['tenant-c']), true, 'an unrelated tenant is never blocked')
  // FIFO hand-off: queued waiters on tenant-a are granted strictly in arrival order.
  const granted: string[] = []
  const queued = ['q1', 'q2', 'q3'].map(name =>
    lease.acquire(['tenant-a']).then(release => {
      granted.push(name)
      release()
    }),
  )
  await tick()
  assert.deepEqual(granted, [], 'no waiter is granted while tenant-a is held')
  relA()
  relA() // idempotent: a second release never hands tenant-a to a second holder
  await Promise.all(queued)
  assert.deepEqual(granted, ['q1', 'q2', 'q3'])
  relB()
  assert.equal(await grantsNow(lease, ['tenant-a', 'tenant-b']), true)

  const order: string[] = []
  const runs: Promise<void>[] = []
  for (let i = 0; i < 20; i++) {
    const keys = i % 2 === 0 ? ['a', 'b'] : ['b', 'a']
    runs.push(
      withTenantCustodyLease(lease, keys, async () => {
        order.push(`in${i}`)
        await tick()
        order.push(`out${i}`)
      }),
    )
  }
  await Promise.race([
    Promise.all(runs),
    new Promise((_, reject) => setTimeout(() => reject(new Error('deadlock')), 1000)),
  ])
  for (let i = 0; i < 20; i++) {
    assert.equal(order[2 * i], `in${i}`, 'FIFO and mutually exclusive')
    assert.equal(order[2 * i + 1], `out${i}`)
  }
  assert.equal(await grantsNow(lease, ['a', 'b']), true)
})

test('custody lease releases on throw and on abort (aborted waiter leaves the queue, held keys are freed)', async () => {
  const lease = createTenantCustodyLease()
  await assert.rejects(
    withTenantCustodyLease(lease, ['a'], async () => {
      throw new Error('boom')
    }),
    /boom/,
  )
  assert.equal(await grantsNow(lease, ['a']), true, 'a throwing window releases its keys')

  // Waiter holding `a` and queued on `b` aborts: it releases `a` and never takes `b`.
  const holdB = await lease.acquire(['b'])
  const ac = new AbortController()
  const waiting = lease.acquire(['a', 'b'], ac.signal)
  await tick()
  const third: string[] = []
  const thirdRun = withTenantCustodyLease(lease, ['a'], async () => {
    third.push('ran')
  })
  ac.abort()
  await assert.rejects(waiting, (err: unknown) => (err as { name?: string }).name === 'AbortError')
  await thirdRun
  assert.deepEqual(third, ['ran'])
  assert.equal(await grantsNow(lease, ['b']), false, 'the aborted waiter never took b')
  holdB()
  assert.equal(await grantsNow(lease, ['a', 'b']), true)

  const pre = new AbortController()
  pre.abort()
  await assert.rejects(lease.acquire(['a'], pre.signal))
  assert.equal(await grantsNow(lease, ['a']), true)
})

test('custody keys: tenant per origin, persona fallback when untenanted, non-persona principals hold no custody', () => {
  const personas = new Map([
    ['owner', { id: 'owner', handle: 'owner', tenantRef: 'Team-A' }],
    ['peer', { id: 'peer', handle: 'peer', tenantRef: 'team-a' }],
    ['solo', { id: 'solo', handle: 'Solo', tenantRef: null }],
    ['blank', { id: ' ', handle: '', tenantRef: 'team-b' }],
  ])
  const o = 'http://127.0.0.1:4100'
  assert.deepEqual(
    tenantCustodyKeysForActors(
      [
        { origin: o, principalId: 'owner' },
        { origin: o.toUpperCase(), principalId: 'PEER' },
        { origin: o, principalId: 'solo' },
        { origin: o, principalId: null },
        { origin: o, principalId: 'anonymous' },
        { origin: o, principalId: 'ghost-not-approved' },
        { origin: o, principalId: '   ' },
        { origin: o, principalId: 'blank' },
        { origin: 'http://other:1', principalId: 'owner' },
      ],
      personas,
    ),
    [
      'http://127.0.0.1:4100|persona:solo',
      'http://127.0.0.1:4100|tenant:team-a',
      'http://other:1|tenant:team-a',
    ],
  )
})

// ------------------------------------------------------------------------------------------------
// Production wiring: run_experiment passes hold the run's tenant custody lease
// ------------------------------------------------------------------------------------------------

const EXP_ORIGIN = 'http://127.0.0.1:4100'
const expPersonas = (): ReadonlyMap<string, ResolvedPersona> =>
  new Map([
    [
      'victim',
      { id: 'victim', handle: 'victim', tenantRef: 'team-a' } as unknown as ResolvedPersona,
    ],
    [
      'attacker',
      { id: 'attacker', handle: 'attacker', tenantRef: 'team-b' } as unknown as ResolvedPersona,
    ],
  ])
const expPlan = (tag: string): ExperimentPlan => ({
  bugClass: 'authz_tenancy',
  origin: EXP_ORIGIN,
  replayCount: 1,
  arms: [
    {
      role: 'victim_setup',
      origin: EXP_ORIGIN,
      method: 'POST',
      path: `/api/docs/${tag}`,
      principalId: 'victim',
    },
    {
      role: 'probe',
      origin: EXP_ORIGIN,
      method: 'GET',
      path: `/api/docs/${tag}`,
      principalId: 'attacker',
    },
    { role: 'anon_control', origin: EXP_ORIGIN, method: 'GET', path: `/api/docs/${tag}` },
  ],
})
const recordingTransport = (log: string[], tag: string): ExperimentBrokerTransport => {
  let n = 0
  return {
    sendHttp: async arm => {
      log.push(`${tag}:${arm.role}`)
      await tick()
      n += 1
      return {
        exchangeId: `${tag}_${n}`,
        status: arm.role === 'anon_control' ? 401 : 200,
        body: '{}',
      }
    },
  } as ExperimentBrokerTransport
}

test('run_experiment passes acquire the run tenant custody lease and never interleave same-tenant windows', async () => {
  const lease = createTenantCustodyLease()
  const log: string[] = []
  const run = (tag: string, autoChoreograph: boolean) =>
    executeExperimentPlan({
      plan: expPlan(tag),
      personas: expPersonas(),
      transport: recordingTransport(log, tag),
      autoChoreograph,
      custodyLease: lease,
    })

  // A foreign window already holds the victim tenant: the experiment waits for it before its seed arm.
  const foreign = await lease.acquire([`${EXP_ORIGIN}|tenant:team-a`])
  const blocked = run('x', false)
  await tick()
  await tick()
  assert.equal(log.length, 0, 'no arm is sent while another worker holds the victim tenant')
  foreign()
  await blocked
  assert.deepEqual([...log], ['x:victim_setup', 'x:probe', 'x:anon_control'])

  // Two concurrent experiments on the same tenants run whole windows back to back (incl. choreography: no re-entry).
  log.length = 0
  await Promise.race([
    Promise.all([run('p', true), run('q', true)]),
    new Promise((_, reject) => setTimeout(() => reject(new Error('custody deadlock')), 2000)),
  ])
  const firstQ = log.findIndex(e => e.startsWith('q:'))
  assert.ok(firstQ > 0, 'q waited for p')
  assert.ok(
    log.slice(firstQ).every(e => e.startsWith('q:')),
    `windows interleaved: ${log.join(',')}`,
  )
  assert.equal(
    await grantsNow(lease, [`${EXP_ORIGIN}|tenant:team-a`, `${EXP_ORIGIN}|tenant:team-b`]),
    true,
  )
})

// ------------------------------------------------------------------------------------------------
// Attested persona multi-membership (flow_canary)
// ------------------------------------------------------------------------------------------------

const ORIGIN = 'http://127.0.0.1:4100'
const CANARY = 'kovo_fc_9f3a7b2c1d8e4f60a5'
type PersonaOver = Record<string, unknown>
const persona = (handle: string, tenantRef: string, over: PersonaOver = {}): ResolvedPersona =>
  ({
    id: handle,
    handle,
    roleLabel: 'member',
    tenantRef,
    privilege: 'member',
    authKind: 'bearer',
    canaryMarkers: [],
    ...over,
  }) as unknown as ResolvedPersona
const MINT: HostCanaryMintRecord = {
  canary: CANARY,
  ownerPersona: 'team_a_owner',
  ownerTenant: 'team-a',
  purpose: 'victim_seed',
  mintedInExchangeId: 'ex_seed',
  mintedSeq: 1,
}
type Ex = Omit<HostExchangeFactInput, 'origin' | 'responseHeaders'>
function flowLog(
  personas: ReadonlyMap<string, ResolvedPersona>,
  probeHeaders: Record<string, string>,
  priorAttackerTenant?: string,
): HostFactLog {
  const log = new HostFactLog({})
  // A host exchange the attacker persona earlier sent inside another tenant (multi-org seat), host-stamped.
  if (priorAttackerTenant)
    log.recordExchange({
      origin: ORIGIN,
      seq: 0,
      exchangeId: 'ex_attacker_self',
      actor: 'attacker',
      actorTenant: priorAttackerTenant,
      status: 200,
      method: 'GET',
      pathAndQuery: '/api/me',
      requestHeaders: { accept: 'application/json' },
      rawRequestBody: null,
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: '{}',
    })
  const read = { method: 'GET', pathAndQuery: '/api/docs/doc_1', rawRequestBody: null }
  const exchanges: Ex[] = [
    {
      seq: 1,
      exchangeId: 'ex_seed',
      actor: 'team_a_owner',
      status: 201,
      method: 'POST',
      pathAndQuery: '/api/docs',
      requestHeaders: { accept: 'application/json', 'x-team-id': 'team-a' },
      rawRequestBody: JSON.stringify({ title: CANARY }),
      rawResponseBody: JSON.stringify({ id: 'doc_1' }),
    },
    {
      seq: 2,
      exchangeId: 'ex_probe',
      actor: 'attacker',
      status: 200,
      ...read,
      requestHeaders: probeHeaders,
      rawResponseBody: JSON.stringify({ id: 'doc_1', title: CANARY }),
    },
    {
      seq: 3,
      exchangeId: 'ex_anon',
      actor: null,
      status: 401,
      ...read,
      requestHeaders: probeHeaders,
      rawResponseBody: '{"error":"unauthorized"}',
    },
  ]
  for (const e of exchanges) {
    log.recordExchange({
      origin: ORIGIN,
      responseHeaders: { 'content-type': 'application/json' },
      actorTenant: e.actor ? (personas.get(e.actor)?.tenantRef ?? null) : null,
      ...e,
    })
  }
  return log
}
const CLAIM: V11FlowCanaryClaim = {
  oracle: 'flow_canary',
  canary: CANARY,
  seedExchangeId: 'ex_seed',
  probeExchangeId: 'ex_probe',
  anonControlExchangeId: 'ex_anon',
}
const adjudicate = (attacker: ResolvedPersona, priorAttackerTenant?: string) => {
  const personas = new Map([
    ['team_a_owner', persona('team_a_owner', 'team-a')],
    ['attacker', attacker],
  ])
  const factLog = flowLog(
    personas,
    { accept: 'application/json', 'x-team-id': 'team-a' },
    priorAttackerTenant,
  )
  // Same producer the production callers (transcript adjudicator, proof compiler) wire in.
  return evaluateV11Claim(CLAIM, {
    kernel: createKernel(),
    personas,
    hostMintLedger: [MINT],
    factLog,
    hostTenantMemberships: hostTenantMembershipsFromFactLog(factLog),
  })
}

test('true cross-tenant header swap (attacker attested only in team-b) confirms', () => {
  const out = adjudicate(persona('attacker', 'team-b'), 'team-b')
  assert.equal(out.confirmed, true, out.reason)
  assert.equal(out.rejectedBy, null)
  assert.equal(out.evidence.attackerMemberOfSeedTenant, undefined)
})

test('multi-membership attacker belonging to the victim team rejects as same_tenant (0 FP)', () => {
  // Operator persona config: the role label declares a second team seat.
  const viaConfig = adjudicate(
    persona('attacker', 'team-b', {
      roleLabel: 'member [memberships=team-b:member,team_a:member]',
    }),
  )
  assert.equal(viaConfig.confirmed, false)
  assert.equal(viaConfig.rejectedBy, 'same_tenant')
  assert.equal(viaConfig.evidence.attackerMemberOfSeedTenant, true)
  assert.equal(viaConfig.receiptRow, undefined)

  // Host fact log: the host itself sent an exchange as the attacker inside the victim team.
  const viaHostFacts = adjudicate(persona('attacker', 'team-b'), 'TEAM_A')
  assert.equal(viaHostFacts.confirmed, false)
  assert.equal(viaHostFacts.rejectedBy, 'same_tenant')

  const set = hostTenantMembershipsOf(
    'attacker',
    new Map([['attacker', persona('attacker', 'Team_B', { roleLabel: 'member (TEAM-A)' })]]),
  )
  assert.deepEqual([...set].sort(), ['team-a', 'team-b'])
  assert.equal(hostTenantMembershipsOf(null, new Map()).size, 0)
})

test('host fact-log membership producer: per-actor host-stamped tenants, cap: actors never widen', () => {
  const log = new HostFactLog({})
  const ex = (seq: number, actor: string | null, actorTenant: string | null) =>
    log.recordExchange({
      origin: ORIGIN,
      seq,
      exchangeId: `ex_${seq}`,
      actor,
      actorTenant,
      status: 200,
      method: 'GET',
      pathAndQuery: '/api/me',
      requestHeaders: {},
      rawRequestBody: null,
      responseHeaders: {},
      rawResponseBody: '{}',
    })
  ex(1, 'attacker', 'team-b')
  ex(2, 'attacker', 'team_a')
  ex(3, 'cap:attacker:invite', 'team-c')
  ex(4, null, null)
  ex(5, 'viewer', null)
  const out = hostTenantMembershipsFromFactLog(log)
  assert.deepEqual([...out.keys()], ['attacker'])
  assert.deepEqual([...(out.get('attacker') ?? [])].sort(), ['team-a', 'team-b'])
})

// ------------------------------------------------------------------------------------------------
// Scheduling artifacts are not refutations
// ------------------------------------------------------------------------------------------------

const SCHEDULING_ARTIFACTS = [
  'anon_window_tainted',
  'anon_control_inconclusive',
  'throttled_429',
  'throttled_503',
] as const

const hx = (id: string, over: Partial<LeadHostExchange> = {}): LeadHostExchange => ({
  exchangeId: id,
  kind: 'control',
  seq: 10,
  origin: ORIGIN,
  method: 'GET',
  operationKey: 'GET /api/docs/{id}',
  status: 200,
  wireSent: true,
  actorPersona: 'member_b',
  actorTenant: 'tenant-b',
  actorRole: 'member',
  isAnonymous: false,
  ...over,
})
const candidate = (reasonCode: string): LeadCandidate => ({
  origin: ORIGIN,
  operationKey: 'GET /api/docs/{id}',
  family: 'access_control',
  oracle: 'flow_canary',
  reasonCode,
  probeExchangeId: 'prb',
  exchanges: [
    hx('prb', { kind: 'probe', seq: 3, objectRef: 'doc-a1' }),
    hx('denied', {
      seq: 4,
      status: 401,
      isAnonymous: true,
      actorPersona: null,
      actorTenant: null,
      actorRole: null,
      objectRef: 'doc-a1',
    }),
  ],
})

test('scheduling artifacts are classified, never refuted, never poison the escrow, and admit 0 leads', () => {
  for (const code of SCHEDULING_ARTIFACTS) {
    assert.equal(Object.hasOwn(REFUTED_KERNEL_REJECT_CODES, code), false, code)
    assert.equal(isClassifiedRejectCode(code), true, code)
    const cls = classifyKernelRejectCode(code)
    assert.notEqual(cls, 'refuted', code)
    assert.ok(cls === 'glue' || cls === 'flash_suppliable', `${code}: ${cls}`)
    assert.equal(isHardDropRejectClass(cls), true, code)

    const decision = evaluateLeadAdmission({
      candidate: candidate(code),
      confirmedOperationKeys: new Set(),
    })
    assert.equal(decision.admitted, false, code)

    const events: ReviewLeadEscrowEvent[] = []
    const escrow = createReviewLeadEscrow({ onEvent: e => events.push(e) })
    escrow.observeRejection(candidate(code))
    assert.equal(
      events.filter(e => e.type === 'v9.lead.refuted').length,
      0,
      `${code} must not poison`,
    )
    assert.equal(escrow.flush().length, 0, `${code} admits 0 unverified leads`)
  }
  // A genuine refutation on the same key still poisons.
  const events: ReviewLeadEscrowEvent[] = []
  const escrow = createReviewLeadEscrow({ onEvent: e => events.push(e) })
  escrow.observeRejection(candidate('public_resource'))
  assert.deepEqual(
    events.map(e => e.type),
    ['v9.lead.refuted'],
  )
})
