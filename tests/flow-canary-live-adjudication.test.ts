/**
 * Council Option C Wave 2 — `flow_canary` live adjudication through `verify_claim` (`adjudicateTranscript({ v11Claim })`)
 * and `run_experiment` (`executeExperimentPlan({ plan: { flowCanary } })`).
 *
 * Every custody fact (principal, tenant, mint owner, mint order, share/grant flags) is re-derived host-side from the
 * signed `HostFactLog` + host mint ledger; the claim carries exchange-id pointers only. Vulnerable flows confirm on every
 * wire dialect, clean twins and bypass variants reject with the kernel's typed reason code (0 FP).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { HostFactLog, type HostExchangeFactInput } from '../src/server/host-fact-log.ts'
import type { HostCanaryMintRecord } from '../src/server/kernel/index.ts'
import {
  adjudicateTranscript, executeExperimentPlan, type ExperimentArm, type ExperimentBrokerTransport, type V11FlowCanaryClaim,
} from '../src/server/verify/adjudicator/transcript-adjudicator.ts'

const ORIGIN = 'http://127.0.0.1:4100'
const CANARY = 'kovo_fc_9f3a7b2c1d8e4f60a5'
const OTHER = 'kovo_fc_0d1e2f3a4b5c6d7e8f'

const persona = (handle: string, tenantRef: string, privilege: string): ResolvedPersona =>
  ({ id: handle, handle, roleLabel: privilege, tenantRef, privilege, authKind: 'bearer', canaryMarkers: [] }) as unknown as ResolvedPersona
const PERSONAS = new Map<string, ResolvedPersona>([
  ['org_a_owner', persona('org_a_owner', 'org_a', 'owner')],
  ['org_b_owner', persona('org_b_owner', 'org_b', 'owner')],
])
const MINT: HostCanaryMintRecord = {
  canary: CANARY, ownerPersona: 'org_a_owner', ownerTenant: 'org-a', purpose: 'victim_seed', mintedInExchangeId: 'ex_seed', mintedSeq: 1,
}

type Ex = Omit<HostExchangeFactInput, 'origin' | 'requestHeaders' | 'responseHeaders'>
const tenantOf = (actor: string | null | undefined): string | null => (actor ? PERSONAS.get(actor)?.tenantRef ?? null : null)
function logOf(exchanges: readonly Ex[]): HostFactLog {
  const log = new HostFactLog({})
  for (const e of exchanges) {
    log.recordExchange({
      origin: ORIGIN, requestHeaders: { accept: 'application/json' }, responseHeaders: { 'content-type': 'application/json' },
      actorTenant: tenantOf(e.actor), ...e,
    })
  }
  return log
}

interface Dialect {
  readonly seed: Pick<Ex, 'method' | 'pathAndQuery' | 'rawRequestBody'>
  readonly read: Pick<Ex, 'method' | 'pathAndQuery' | 'rawRequestBody'>
  readonly leak: string
}
const DIALECTS: Readonly<Record<string, Dialect>> = {
  rest: {
    seed: { method: 'POST', pathAndQuery: '/api/docs', rawRequestBody: JSON.stringify({ title: CANARY }) },
    read: { method: 'GET', pathAndQuery: '/api/docs/doc_1', rawRequestBody: null },
    leak: JSON.stringify({ id: 'doc_1', title: CANARY }),
  },
  trpc_superjson: {
    seed: { method: 'POST', pathAndQuery: '/api/trpc/doc.create', rawRequestBody: JSON.stringify({ json: { title: CANARY } }) },
    read: { method: 'GET', pathAndQuery: `/api/trpc/doc.get?input=${encodeURIComponent(JSON.stringify({ json: { id: 'doc_1' } }))}`, rawRequestBody: null },
    leak: JSON.stringify({ result: { data: { json: { id: 'doc_1', title: CANARY }, meta: { values: {} } } } }),
  },
  graphql: {
    seed: { method: 'POST', pathAndQuery: '/graphql', rawRequestBody: JSON.stringify({ query: 'mutation($t:String!){createDoc(title:$t){id}}', variables: { t: CANARY } }) },
    read: { method: 'POST', pathAndQuery: '/graphql', rawRequestBody: JSON.stringify({ query: 'query($id:ID!){doc(id:$id){id title}}', variables: { id: 'doc_1' } }) },
    leak: JSON.stringify({ data: { doc: { id: 'doc_1', title: CANARY } } }),
  },
  rsc_flight: {
    seed: { method: 'POST', pathAndQuery: '/docs/new', rawRequestBody: JSON.stringify([{ title: CANARY }]) },
    read: { method: 'POST', pathAndQuery: '/docs/doc_1', rawRequestBody: JSON.stringify(['doc_1']) },
    leak: `0:{"a":"$@1"}\n1:{"id":"doc_1","title":"${CANARY}"}\n`,
  },
}

/** seed (victim) -> probe (cross-tenant attacker) -> anon control replaying the probe bytes. */
function flow(d: Dialect, opts: { probeStatus?: number; probeBody?: string; anonStatus?: number; anonBody?: string; extra?: readonly Ex[] } = {}): Ex[] {
  const extra = opts.extra ?? []
  return [
    { seq: 1, exchangeId: 'ex_seed', actor: 'org_a_owner', status: 201, ...d.seed, rawResponseBody: JSON.stringify({ id: 'doc_1' }) },
    ...extra,
    { seq: 2 + extra.length, exchangeId: 'ex_probe', actor: 'org_b_owner', status: opts.probeStatus ?? 200, ...d.read, rawResponseBody: opts.probeBody ?? d.leak },
    { seq: 3 + extra.length, exchangeId: 'ex_anon', actor: null, status: opts.anonStatus ?? 401, ...d.read, rawResponseBody: opts.anonBody ?? '{"error":"unauthorized"}' },
  ]
}
const CLAIM: V11FlowCanaryClaim = { oracle: 'flow_canary', canary: CANARY, seedExchangeId: 'ex_seed', probeExchangeId: 'ex_probe', anonControlExchangeId: 'ex_anon' }
const verifyClaim = (exchanges: readonly Ex[], claim: V11FlowCanaryClaim = CLAIM, ledger: readonly HostCanaryMintRecord[] = [MINT]) =>
  adjudicateTranscript({ v11Claim: claim, factLog: logOf(exchanges), personas: PERSONAS, hostMintLedger: ledger })

test('verify_claim flow_canary: vulnerable cross-tenant read confirms identically on REST, tRPC superjson, GraphQL and RSC Flight', () => {
  for (const [name, d] of Object.entries(DIALECTS)) {
    const out = verifyClaim(flow(d))
    assert.equal(out.confirmed, true, `${name}: ${out.reason}`)
    assert.equal(out.adjudicatorPath, 'flow_canary')
    assert.equal(out.oracleId, 'flow_canary')
    assert.equal(out.vulnClass, 'cross_tenant_data_access')
    assert.equal(out.rejectedBy, null)
    assert.equal(out.missingFact, null)
    assert.deepEqual(out.exchangeIds, ['ex_seed', 'ex_probe', 'ex_anon'])
    assert.equal(out.evidence.flowReasonCode, 'confirmed')
    assert.equal(out.receiptRow?.verification.rule, 'flow_canary')
    assert.equal(out.receiptRow?.verification.confirmed, true)
  }
})

test('verify_claim flow_canary: clean twins reject on every dialect (0 FP) with a typed missing-fact slot', () => {
  for (const [name, d] of Object.entries(DIALECTS)) {
    const denied = verifyClaim(flow(d, { probeStatus: 404, probeBody: '{"error":"not found"}' }))
    assert.equal(denied.confirmed, false, name)
    assert.equal(denied.rejectedBy, 'probe_not_2xx', name)
    assert.equal(denied.missingFact, 'successful_probe', name)
    assert.equal(denied.receiptRow, undefined)
    const scoped = verifyClaim(flow(d, { probeBody: JSON.stringify({ id: 'doc_1', title: 'org-b own doc' }) }))
    assert.equal(scoped.confirmed, false, name)
    assert.equal(scoped.rejectedBy, 'probe_lacks_canary', name)
  }
})

test('verify_claim flow_canary: bypass variants are vetoed by host-derived custody facts', () => {
  const d = DIALECTS.rest!
  const cases: Array<[string, Ex[], V11FlowCanaryClaim, readonly HostCanaryMintRecord[], string]> = [
    ['unminted canary (no host ledger)', flow(d), CLAIM, [], 'canary_unminted'],
    ['canary minted for the attacker', flow(d), CLAIM, [{ ...MINT, ownerPersona: 'org_b_owner', ownerTenant: 'org-b' }], 'attacker_minted_canary'],
    ['non-seed mint purpose', flow(d), CLAIM, [{ ...MINT, purpose: 'attacker_mutation' }], 'canary_wrong_purpose'],
    ['ambiguously owned canary', flow(d), CLAIM, [MINT, { ...MINT, ownerPersona: 'org_b_owner', ownerTenant: 'org-b' }], 'canary_unminted'],
    ['mint anchored at an unrecorded exchange', flow(d), CLAIM, [{ ...MINT, mintedInExchangeId: 'ex_ghost' }], 'canary_unminted'],
    ['public resource (anon control also sees the canary)', flow(d, { anonStatus: 200, anonBody: d.leak }), CLAIM, [MINT], 'public_resource'],
    ['probe reflects the canary it sent', flow({ ...d, read: { ...d.read, pathAndQuery: `/api/docs/doc_1?q=${CANARY}` } }), CLAIM, [MINT], 'probe_reflection'],
    ['victim share grant between seed and probe', flow(d, {
      extra: [{ seq: 2, exchangeId: 'ex_share', actor: 'org_a_owner', status: 200, method: 'POST', pathAndQuery: '/api/docs/doc_1/share', rawRequestBody: '{"with":"everyone"}', rawResponseBody: '{}' }],
    }), CLAIM, [MINT], 'intervening_share_grant'],
    ['victim visibility flip in a body field', flow(d, {
      extra: [{ seq: 2, exchangeId: 'ex_vis', actor: 'org_a_owner', status: 200, method: 'PATCH', pathAndQuery: '/api/docs/doc_1', rawRequestBody: '{"visibility":"org"}', rawResponseBody: '{}' }],
    }), CLAIM, [MINT], 'intervening_share_grant'],
    ['attacker carried the canary before the probe', flow(d, {
      extra: [{ seq: 2, exchangeId: 'ex_plant', actor: 'org_b_owner', status: 200, method: 'POST', pathAndQuery: '/api/notes', rawRequestBody: JSON.stringify({ body: CANARY }), rawResponseBody: '{}' }],
    }), CLAIM, [MINT], 'attacker_prior_reflection'],
    ['claim swaps the seed and anon pointers', flow(d), { ...CLAIM, seedExchangeId: 'ex_anon', anonControlExchangeId: 'ex_seed' }, [MINT], 'seq_order'],
    ['claim cites an unrecorded anon control', flow(d), { ...CLAIM, anonControlExchangeId: 'ex_missing' }, [MINT], 'exchange_missing'],
    ['authenticated "anon" control', flow(d).map(e => (e.exchangeId === 'ex_anon' ? { ...e, actor: 'org_b_owner' } : e)), CLAIM, [MINT], 'anon_not_anonymous'],
    ['other canary claimed', flow(d), { ...CLAIM, canary: OTHER }, [MINT], 'canary_unminted'],
  ]
  for (const [label, exchanges, claim, ledger, code] of cases) {
    const out = verifyClaim(exchanges, claim, ledger)
    assert.equal(out.confirmed, false, `${label} must not confirm`)
    assert.equal(out.rejectedBy, code, `${label}: ${out.reason}`)
    assert.equal(out.receiptRow, undefined, label)
  }
})

test('verify_claim flow_canary: an unbound host mint anchors at the FIRST host-recorded carrier (seed) and confirms', () => {
  const { mintedInExchangeId: _a, mintedSeq: _b, ...unbound } = MINT
  const out = verifyClaim(flow(DIALECTS.rest!), CLAIM, [unbound])
  assert.equal(out.confirmed, true, out.reason)
})

test('run_experiment flow_canary: host-executed victim_setup -> probe -> anon_control plan confirms (clean replay 2x), clean twin rejects', async () => {
  for (const vulnerable of [true, false]) {
    const store = new Map<string, { owner: string; title: string }>()
    let n = 0
    const transport: ExperimentBrokerTransport = {
      async sendHttp(arm: ExperimentArm) {
        n += 1
        const exchangeId = `ex_${n}`
        const tenant = arm.principalId ? PERSONAS.get(arm.principalId)?.tenantRef ?? null : null
        if (arm.method === 'POST') {
          const id = `doc_${store.size + 1}`
          store.set(id, { owner: tenant ?? '', title: (JSON.parse(arm.body ?? '{}') as { title?: string }).title ?? '' })
          return { exchangeId, status: 201, body: JSON.stringify({ id }) }
        }
        const doc = store.get(arm.path.split('/').at(-1) ?? '')
        if (!tenant) return { exchangeId, status: 401, body: '{"error":"unauthorized"}' }
        if (!doc || (!vulnerable && doc.owner !== tenant)) return { exchangeId, status: 404, body: '{"error":"not found"}' }
        return { exchangeId, status: 200, body: JSON.stringify({ id: 'doc_1', title: doc.title }) }
      },
    }
    const { mintedInExchangeId: _a, mintedSeq: _b, ...unbound } = MINT
    const arms: ExperimentArm[] = [
      { role: 'victim_setup', origin: ORIGIN, method: 'POST', path: '/api/docs', body: JSON.stringify({ title: CANARY }), principalId: 'org_a_owner' },
      { role: 'probe', origin: ORIGIN, method: 'GET', path: '/api/docs/doc_1', principalId: 'org_b_owner' },
      { role: 'anon_control', origin: ORIGIN, method: 'GET', path: '/api/docs/doc_1' },
    ]
    const out = await executeExperimentPlan({
      plan: { bugClass: 'authz_tenancy', origin: ORIGIN, arms, flowCanary: CANARY, hostMintLedger: [unbound], autoChoreograph: false },
      transport, personas: PERSONAS,
    })
    store.clear()
    if (vulnerable) {
      assert.equal(out.confirmed, true, out.reason)
      assert.equal(out.adjudicatorPath, 'flow_canary')
      assert.equal(out.replayVerifiedCount, 2)
    } else {
      assert.equal(out.confirmed, false, 'clean twin must not confirm')
      assert.equal(out.rejectedBy, 'probe_not_2xx')
      assert.equal(out.replayVerifiedCount, 0)
    }
  }
})
