/**
 * Clean-replay canary rotation (`executeExperimentPlan`) + broker-envelope-aware `flow_canary` anon control (defensive QA:
 * control vs. variant over benign host-minted canary markers only).
 *
 *   S2  every clean replay pass mints + proves its OWN fresh `kovo_tc_` canary on its OWN created object in its OWN fresh
 *       host fact log — a pass-1 anchor never auto-destroys pass 2, and pass 2 still rejects when the leak is gone.
 *       `verify_claim` shares the `run_experiment` host choreography seam (same broker sender, same env gate).
 *   S3  authenticated POST reads (GraphQL / tRPC / RSC) carry broker-injected Origin / Referer / Cookie / CSRF /
 *       Content-Length the anon control lacks; only that envelope is aligned (raw custody bytes stay authoritative), and
 *       every genuine target / body / semantic-header mismatch still rejects. RSC Flight NDJSON bodies parse cleanly.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { V9LiveMetrics } from '../src/server/engine/live-adapters.ts'
import { createV9LiveOracleHandlers } from '../src/server/engine/oracle-tool-handlers.ts'
import { HostFactLog, type HostExchangeFactInput } from '../src/server/host-fact-log.ts'
import type { HostCanaryMintRecord } from '../src/server/kernel/index.ts'
import type { RecordedRequestExchange } from '../src/server/trace-proof-compiler.ts'
import {
  createdObjectId, experimentActorFacts, planForReplayPass, rebindObjectId,
} from '../src/server/verify/adjudicator/experiment-replay-pass.ts'
import {
  adjudicateTranscript, executeExperimentPlan, KOVO_V11_CONTROL_CHOREOGRAPHY_ENV,
  type ExperimentArm, type ExperimentBrokerTransport, type ExperimentPlan, type V11FlowCanaryClaim,
} from '../src/server/verify/adjudicator/transcript-adjudicator.ts'
import { parseJsonSafe } from '../src/server/verify/adjudicator/v11-claim-adjudicator.ts'
import { mintTenancyCanaryIntoLedger } from '../src/server/verify/inline/live-tenancy-verifier.ts'

const ORIGIN = 'http://127.0.0.1:4100'
const TC_RE = /^kovo_tc_[0-9a-f]{32}$/
const persona = (handle: string, tenantRef: string, privilege: string): ResolvedPersona =>
  ({ id: handle, handle, roleLabel: privilege, tenantRef, privilege, authKind: 'bearer', canaryMarkers: [] }) as unknown as ResolvedPersona
const PERSONAS = new Map<string, ResolvedPersona>([
  ['org_a_owner', persona('org_a_owner', 'org-a', 'owner')],
  ['org_b_owner', persona('org_b_owner', 'org-b', 'owner')],
])
const tenantOf = (h: string | undefined): string | null => (h ? PERSONAS.get(h)?.tenantRef ?? null : null)

/** By-id docs app: POST creates `doc_N` (sequential ids, like a real fixture), GET reads one doc by id. */
function docsApp(opts: { vulnerable: boolean; patchAfterCreates?: number }) {
  const docs = new Map<string, { tenant: string; title: string }>()
  const bodies: string[] = [], paths: string[] = []
  let n = 0
  const transport: ExperimentBrokerTransport = {
    async sendHttp(arm: ExperimentArm) {
      n += 1
      const exchangeId = `hx-${n}`, tenant = tenantOf(arm.principalId)
      paths.push(`${arm.method} ${arm.path}`)
      if (!tenant) return { exchangeId, status: 401, body: '{"error":"unauthorized"}' }
      if (arm.method === 'POST') {
        bodies.push(arm.body ?? '')
        const id = `doc_${docs.size + 1}`
        const title = String((JSON.parse(arm.body ?? '{}') as { title?: unknown }).title ?? '')
        docs.set(id, { tenant, title })
        return { exchangeId, status: 201, body: JSON.stringify({ id, title }) }
      }
      const doc = docs.get(arm.path.split('/').at(-1) ?? '')
      const patched = opts.patchAfterCreates !== undefined && docs.size > opts.patchAfterCreates
      if (!doc || ((!opts.vulnerable || patched) && doc.tenant !== tenant)) return { exchangeId, status: 404, body: '{"error":"not_found"}' }
      return { exchangeId, status: 200, body: JSON.stringify({ id: arm.path.split('/').at(-1), title: doc.title }) }
    },
  }
  return { transport, bodies, paths }
}

const byIdArms = (canary: string): ExperimentArm[] => [
  { role: 'victim_setup', origin: ORIGIN, method: 'POST', path: '/api/docs', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ title: canary }), principalId: 'org_a_owner' },
  { role: 'probe', origin: ORIGIN, method: 'GET', path: '/api/docs/doc_1', principalId: 'org_b_owner' },
  { role: 'anon_control', origin: ORIGIN, method: 'GET', path: '/api/docs/doc_1' },
]
const freshMint = (): { canary: string; ledger: HostCanaryMintRecord[] } => {
  const ledger: HostCanaryMintRecord[] = []
  const canary = mintTenancyCanaryIntoLedger({ purpose: 'victim_seed', principalId: 'org_a_owner' }, PERSONAS, ledger)!.token
  return { canary, ledger }
}

test('S2 TP: 2-pass run_experiment confirms with a fresh per-pass kovo_tc_ canary on each pass\'s own created object (flow_canary + tenancy_canary)', async () => {
  for (const flow of [true, false]) {
    const { canary, ledger } = freshMint()
    const app = docsApp({ vulnerable: true })
    // A shared run ledger bound in place on the first carrier (live egress binding): pass 1 anchors it at a pass-1 exchange.
    const bindingTransport: ExperimentBrokerTransport = {
      async sendHttp(arm) {
        const res = await app.transport.sendHttp(arm)
        const i = ledger.findIndex(m => m.canary === canary && !m.mintedInExchangeId && (arm.body ?? '').includes(canary))
        if (i >= 0) ledger[i] = { ...ledger[i]!, mintedInExchangeId: res.exchangeId, mintedSeq: 1 }
        return res
      },
    }
    const out = await executeExperimentPlan({
      plan: { bugClass: 'authz_tenancy', origin: ORIGIN, arms: byIdArms(canary), mode: 'read', hostMintLedger: ledger, autoChoreograph: false, ...(flow ? { flowCanary: canary } : {}) },
      transport: bindingTransport, personas: PERSONAS,
    })
    const label = flow ? 'flow_canary' : 'tenancy_canary'
    assert.equal(out.confirmed, true, `${label}: ${out.reason}`)
    assert.equal(out.adjudicatorPath, label)
    assert.equal(out.replayVerifiedCount, 2, label)
    assert.equal(app.bodies.length, 2, `${label}: one victim_setup per pass`)
    const [pass1, pass2] = app.bodies.map(b => (JSON.parse(b) as { title: string }).title)
    assert.equal(pass1, canary, `${label}: pass 1 writes the plan's own host mint`)
    assert.match(pass2!, TC_RE, `${label}: pass 2 writes a fresh 128-bit kovo_tc_ canary`)
    assert.notEqual(pass2, canary, `${label}: pass 2 never reuses the pass-1 canary`)
    assert.ok(app.paths.includes('GET /api/docs/doc_2'), `${label}: pass 2 probes the object its own victim_setup created`)
    assert.ok(out.exchangeIds.includes('hx-1') && !out.exchangeIds.includes('hx-4'), `${label}: receipt stays anchored on pass 1`)
    assert.equal(ledger.find(m => m.canary === pass2), undefined, `${label}: per-pass mints never leak into the shared run ledger`)
  }
})

test('S2 FP: clean twin rejects on pass 1; a leak that is gone by pass 2 rejects the whole experiment', async () => {
  for (const flow of [true, false]) {
    const label = flow ? 'flow_canary' : 'tenancy_canary'
    const clean = freshMint(), cleanApp = docsApp({ vulnerable: false })
    const rejected = await executeExperimentPlan({
      plan: { bugClass: 'authz_tenancy', origin: ORIGIN, arms: byIdArms(clean.canary), mode: 'read', hostMintLedger: clean.ledger, autoChoreograph: false, ...(flow ? { flowCanary: clean.canary } : {}) },
      transport: cleanApp.transport, personas: PERSONAS,
    })
    assert.equal(rejected.confirmed, false, `${label}: clean twin must never confirm`)
    assert.equal(rejected.replayVerifiedCount, 0)
    assert.equal(cleanApp.bodies.length, 1, `${label}: no replay after a pass-1 reject`)

    const flaky = freshMint(), flakyApp = docsApp({ vulnerable: true, patchAfterCreates: 1 })
    const lost = await executeExperimentPlan({
      plan: { bugClass: 'authz_tenancy', origin: ORIGIN, arms: byIdArms(flaky.canary), mode: 'read', hostMintLedger: flaky.ledger, autoChoreograph: false, ...(flow ? { flowCanary: flaky.canary } : {}) },
      transport: flakyApp.transport, personas: PERSONAS,
    })
    assert.equal(lost.confirmed, false, `${label}: pass 2 that does not reproduce must reject`)
    assert.equal(lost.replayVerifiedCount, 1)
    assert.match(lost.reason, /Clean replay pass 2\/2 did not reproduce/)
    assert.equal(lost.receiptRow, undefined)
  }
})

test('S2 planForReplayPass: pass 0 is the plan itself; later passes rotate only carried host mints into unbound clones', () => {
  const seed = freshMint(), other = freshMint()
  const ledger: HostCanaryMintRecord[] = [
    { ...seed.ledger[0]!, mintedInExchangeId: 'hx-1', mintedSeq: 1 },
    { ...seed.ledger[0]!, ownerPersona: 'org_b_owner', ownerTenant: 'org-b' }, // ambiguous owner: must stay ambiguous
    other.ledger[0]!, // never carried by any request: untouched
    { canary: 'srv_baseline_id_7f3a9c21', ownerPersona: 'org_a_owner', ownerTenant: 'org-a', purpose: 'victim_baseline_id' },
  ]
  const plan: ExperimentPlan = {
    bugClass: 'authz_tenancy', origin: ORIGIN, flowCanary: seed.canary, hostMintLedger: ledger,
    arms: [
      { role: 'victim_setup', origin: ORIGIN, method: 'POST', path: `/api/docs?tag=${seed.canary}`, query: { t: seed.canary }, headers: { 'x-note': seed.canary }, body: JSON.stringify({ title: seed.canary }), principalId: 'org_a_owner' },
      { role: 'probe', origin: ORIGIN, method: 'GET', path: '/api/docs/srv_baseline_id_7f3a9c21', principalId: 'org_b_owner' },
    ],
  }
  assert.equal(planForReplayPass(plan, 0, PERSONAS).plan, plan)
  const { plan: p1, rotated } = planForReplayPass(plan, 1, PERSONAS)
  const fresh = rotated.get(seed.canary)!
  assert.match(fresh, TC_RE)
  assert.equal(rotated.size, 1, 'only carried rotatable mints rotate (never baseline ids or uncarried mints)')
  assert.equal(p1.flowCanary, fresh)
  const setup = p1.arms[0]!
  assert.ok(setup.path.includes(fresh) && setup.query!.t === fresh && setup.headers!['x-note'] === fresh && setup.body!.includes(fresh))
  assert.ok(!JSON.stringify(p1.arms).includes(seed.canary), 'no request of pass 2 carries the pass-1 canary')
  const clones = p1.hostMintLedger!.filter(m => m.canary === fresh)
  assert.equal(clones.length, 2, 'ownership ambiguity survives rotation (fail-closed)')
  assert.ok(clones.every(m => m.mintedInExchangeId === undefined && m.mintedSeq === undefined), 'clones bind at their own pass carrier')
  assert.deepEqual(clones.map(m => [m.ownerPersona, m.purpose]), [['org_a_owner', 'victim_seed'], ['org_b_owner', 'victim_seed']])
  assert.ok(p1.hostMintLedger!.includes(other.ledger[0]!) && p1.hostMintLedger!.some(m => m.purpose === 'victim_baseline_id'))
  assert.notEqual(planForReplayPass(plan, 2, PERSONAS).rotated.get(seed.canary), fresh, 'every pass mints its own token')
})

test('S2 created-object rebinding is exact (segment / query value / JSON scalar), never a substring', () => {
  const arm: ExperimentArm = { role: 'probe', origin: ORIGIN, method: 'POST', path: '/api/docs/doc_1/doc_10?id=doc_1&x=doc_10', query: { id: 'doc_1', y: 'doc_1x' }, body: JSON.stringify({ id: 'doc_1', n: 7, ids: ['doc_10', 'doc_1'] }), principalId: 'org_b_owner' }
  const out = rebindObjectId(arm, 'doc_1', 'doc_2')
  assert.equal(out.path, '/api/docs/doc_2/doc_10?id=doc_2&x=doc_10')
  assert.deepEqual(out.query, { id: 'doc_2', y: 'doc_1x' })
  assert.deepEqual(JSON.parse(out.body!), { id: 'doc_2', n: 7, ids: ['doc_10', 'doc_2'] })
  assert.deepEqual(JSON.parse(rebindObjectId({ ...arm, body: '{"docId":7}' }, '7', '8').body!), { docId: 8 })
  assert.equal(rebindObjectId(arm, 'doc_1', 'doc_1'), arm)
  assert.equal(createdObjectId('{"id":"doc_9"}', []), 'doc_9')
  assert.equal(createdObjectId('{"items":[{"id":"a1"},{"id":"b2","title":"kovo_tc_x"}]}', ['kovo_tc_x']), 'b2', 'canary-carrying object wins')
  assert.equal(createdObjectId('{"items":[{"id":"a1"},{"id":"b2"}]}', []), null, 'ambiguous identity is never guessed')
  assert.equal(createdObjectId('0:{"a":"$@1"}\n1:{"id":"doc_5","title":"t"}\n', []), 'doc_5', 'RSC Flight create response')
})

test('S2 sparse personas fall back to classifyPersonaMetadata tenant + role label', () => {
  const sparse = new Map<string, ResolvedPersona>([['alice', { id: 'alice', handle: 'alice', roleLabel: 'member [org-a]', authKind: 'bearer', canaryMarkers: [] } as unknown as ResolvedPersona]])
  assert.deepEqual(experimentActorFacts('alice', sparse), { actor: 'alice', actorTenant: 'org_a', actorRoleLabel: 'member [org-a]' })
  assert.deepEqual(experimentActorFacts('org_a_owner', PERSONAS), { actor: 'org_a_owner', actorTenant: 'org-a', actorRole: 'owner' })
  assert.deepEqual(experimentActorFacts(null, PERSONAS), { actor: null })
  assert.deepEqual(experimentActorFacts('ghost', PERSONAS), { actor: 'ghost' })
})

// ---------------------------------------------------------------------------------------------------------------- S3
const CANARY = 'kovo_tc_9f3a7b2c1d8e4f60a5b7c9d1e3f5a7b9'
const MINT: HostCanaryMintRecord = { canary: CANARY, ownerPersona: 'org_a_owner', ownerTenant: 'org-a', purpose: 'victim_seed' }
const CLAIM: V11FlowCanaryClaim = { oracle: 'flow_canary', canary: CANARY, seedExchangeId: 'ex_seed', probeExchangeId: 'ex_probe', anonControlExchangeId: 'ex_anon' }
const ENVELOPE: Readonly<Record<string, string>> = {
  Origin: ORIGIN, Referer: `${ORIGIN}/`, Cookie: 'sid=s3ss10nvalue', 'X-CSRF-Token': 'csrf-abc123', 'Content-Length': '87', 'User-Agent': 'kovo', Host: '127.0.0.1:4100',
}
type Req = { readonly path: string; readonly body: string; readonly headers: Readonly<Record<string, string>> }
const DIALECTS: Readonly<Record<string, { seed: Req; read: Req; leak: string }>> = {
  graphql: {
    seed: { path: '/graphql', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ query: 'mutation($t:String!){createDoc(title:$t){id}}', variables: { t: CANARY } }) },
    read: { path: '/graphql', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ query: 'query($id:ID!){doc(id:$id){id title}}', variables: { id: 'doc_1' } }) },
    leak: JSON.stringify({ data: { doc: { id: 'doc_1', title: CANARY } } }),
  },
  trpc: {
    seed: { path: '/api/trpc/doc.create', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ json: { title: CANARY } }) },
    read: { path: '/api/trpc/doc.byId', headers: { 'content-type': 'application/json', 'trpc-accept': 'application/jsonl' }, body: JSON.stringify({ json: { id: 'doc_1' } }) },
    leak: JSON.stringify({ result: { data: { json: { id: 'doc_1', title: CANARY } } } }),
  },
  rsc: {
    seed: { path: '/docs/new', headers: { 'content-type': 'text/plain;charset=UTF-8', 'next-action': 'a1b2c3d4e5f6' }, body: JSON.stringify([{ title: CANARY }]) },
    read: { path: '/docs/doc_1', headers: { 'content-type': 'text/plain;charset=UTF-8', 'next-action': 'f6e5d4c3b2a1' }, body: JSON.stringify(['doc_1']) },
    leak: `0:{"a":"$@1"}\n1:{"id":"doc_1","title":"${CANARY}"}\n`,
  },
}
type Ex = Omit<HostExchangeFactInput, 'origin' | 'responseHeaders'>
function flowLog(d: { seed: Req; read: Req; leak: string }, over: { probe?: Partial<Req>; anon?: Partial<Req>; anonStatus?: number; anonBody?: string } = {}): HostFactLog {
  const probe = { ...d.read, headers: { ...d.read.headers, ...ENVELOPE }, ...over.probe }
  const anon = { ...d.read, ...over.anon }
  const exchanges: Ex[] = [
    { seq: 1, exchangeId: 'ex_seed', actor: 'org_a_owner', actorTenant: 'org-a', status: 201, method: 'POST', pathAndQuery: d.seed.path, requestHeaders: { ...d.seed.headers, ...ENVELOPE }, rawRequestBody: d.seed.body, rawResponseBody: '{"id":"doc_1"}' },
    { seq: 2, exchangeId: 'ex_probe', actor: 'org_b_owner', actorTenant: 'org-b', status: 200, method: 'POST', pathAndQuery: probe.path, requestHeaders: probe.headers, rawRequestBody: probe.body, rawResponseBody: d.leak },
    { seq: 3, exchangeId: 'ex_anon', actor: null, status: over.anonStatus ?? 401, method: 'POST', pathAndQuery: anon.path, requestHeaders: anon.headers, rawRequestBody: anon.body, rawResponseBody: over.anonBody ?? '{"error":"unauthorized"}' },
  ]
  const log = new HostFactLog({})
  for (const e of exchanges) log.recordExchange({ origin: ORIGIN, responseHeaders: { 'content-type': 'application/json' }, ...e })
  return log
}
const judge = (log: HostFactLog) => adjudicateTranscript({ v11Claim: CLAIM, factLog: log, personas: PERSONAS, hostMintLedger: [MINT] })

test('S3 TP: authenticated POST GraphQL / tRPC / RSC reads confirm although only the probe carries the broker envelope', () => {
  for (const [name, d] of Object.entries(DIALECTS)) {
    const out = judge(flowLog(d))
    assert.equal(out.confirmed, true, `${name}: ${out.reason}`)
    assert.equal(out.adjudicatorPath, 'flow_canary')
    assert.equal(out.evidence.flowEnvelopeAligned, true, name)
    // Header name case / order never distinguish requests (no alignment needed when the envelope matches).
    const same = judge(flowLog(d, { anon: { headers: Object.fromEntries(Object.entries({ ...d.read.headers, ...ENVELOPE }).reverse().map(([k, v]) => [k.toUpperCase(), v])) } }))
    assert.equal(same.confirmed, true, `${name} canonical header order/case: ${same.reason}`)
    assert.equal(same.evidence.flowEnvelopeAligned, undefined, name)
  }
})

test('S3 FP: genuine target / body / semantic-header mismatches and envelope-borne custody taint still reject (0 FP)', () => {
  const g = DIALECTS.graphql!, t = DIALECTS.trpc!, r = DIALECTS.rsc!
  const cases: Array<[string, HostFactLog, string]> = [
    ['different GraphQL variables', flowLog(g, { anon: { body: JSON.stringify({ query: 'query($id:ID!){doc(id:$id){id title}}', variables: { id: 'doc_2' } }) } }), 'anon_target_mismatch'],
    ['different GraphQL operation', flowLog(g, { anon: { body: JSON.stringify({ query: 'query{me{id}}' }) } }), 'anon_target_mismatch'],
    ['different path', flowLog(t, { anon: { path: '/api/trpc/doc.list' } }), 'anon_target_mismatch'],
    ['semantic header only on the probe (x-tenant-id)', flowLog(g, { probe: { headers: { ...g.read.headers, ...ENVELOPE, 'x-tenant-id': 'org-a' } } }), 'anon_target_mismatch'],
    ['semantic header differs (trpc-accept)', flowLog(t, { anon: { headers: { 'content-type': 'application/json' } } }), 'anon_target_mismatch'],
    ['different next-action id', flowLog(r, { anon: { headers: { ...r.read.headers, 'next-action': '000000000000' } } }), 'anon_target_mismatch'],
    ['"anon" control carries its own credential', flowLog(g, { anon: { headers: { ...g.read.headers, Authorization: 'Bearer bogus' } } }), 'anon_target_mismatch'],
    ['"anon" control carries a foreign Origin', flowLog(g, { anon: { headers: { ...g.read.headers, Origin: 'https://evil.example' } } }), 'anon_target_mismatch'],
    ['probe reflects the canary inside its Referer envelope', flowLog(g, { probe: { headers: { ...g.read.headers, ...ENVELOPE, Referer: `${ORIGIN}/?q=${CANARY}` } } }), 'probe_reflection'],
    ['public resource (envelope-aligned anon sees the canary)', flowLog(g, { anonStatus: 200, anonBody: g.leak }), 'public_resource'],
  ]
  for (const [label, log, code] of cases) {
    const out = judge(log)
    assert.equal(out.confirmed, false, `${label} must not confirm`)
    assert.equal(out.rejectedBy, code, `${label}: ${out.reason}`)
    assert.equal(out.receiptRow, undefined, label)
  }
})

test('S3 parseJsonSafe: RSC Flight NDJSON decodes its first data row via the shared Flight decoder; malformed input stays undefined', () => {
  assert.deepEqual(parseJsonSafe('0:{"a":"$@1"}\n1:{"id":"doc_1","title":"t"}\n'), { id: 'doc_1', title: 't' })
  assert.deepEqual(parseJsonSafe('0:["$@1",["dev"]]\r\n1:{"ok":true}'), { ok: true })
  assert.equal(parseJsonSafe('0:{"a":"$@1"}\n1:E{"digest":"NEXT_HTTP_ERROR_FALLBACK;403"}\n'), undefined, 'auth-denial frame fails closed')
  assert.equal(parseJsonSafe('hello world'), undefined)
  assert.equal(parseJsonSafe('{"broken":'), undefined)
  assert.deepEqual(parseJsonSafe(' {"a":1} '), { a: 1 })
})

const RBAC_PERSONAS = new Map<string, ResolvedPersona>([['org_a_owner', persona('org_a_owner', 'org-a', 'owner')], ['org_a_member', persona('org_a_member', 'org-a', 'member')]])
test('S2 verify_claim routes through the shared host choreography seam: broker-dispatched controls only when the v11 gate is on', async () => {
  const sends: string[] = []
  let n = 0
  const host = {
    storage: { recordExchange: () => ({ id: `hx-${++n}` }), event: () => undefined },
    broker: {
      async executeHttp(req: { origin: string; method: string; pathAndQuery: string; persona?: string }) {
        sends.push(`${req.persona ?? 'anon'} ${req.method} ${req.pathAndQuery}`)
        return { origin: req.origin, finalOrigin: req.origin, redirectOrigins: [], method: req.method, pathAndQuery: req.pathAndQuery, personaHandle: req.persona ?? null, status: 401, mediaType: 'application/json', reqHeaders: {}, respHeaders: {}, body: '{"error":"unauthorized"}', durationMs: 1 }
      },
    },
    signal: new AbortController().signal,
  }
  const metrics: V9LiveMetrics = { probesSent: 0, costUsd: 0, tokens: 0, confirmedPersisted: 0, startedAt: Date.now(), terminationReason: 'completed' }
  const handlers = createV9LiveOracleHandlers({
    host: host as never, run: { id: 'run_c', scopeRevision: 1 } as never, assignment: { id: 'as_c' } as never,
    grant: { personas: RBAC_PERSONAS } as never, secrets: [], metrics, approvedOrigins: [ORIGIN], verifyBackend: null, hostMintLedger: [],
    hostRolePremises: [{
      kind: 'whitebox_guard', hostVerified: true, operationKey: 'GET /api/trpc/organisation.member.invite.find',
      file: 'server/org/find-invites.ts', line: 18, symbol: 'findInvites', guardPattern: 'requireRole("owner")', requiredRole: 'owner', scope: 'target',
    }],
  })
  // K3 probe by a member with no privileged control cited: choreography may only ADD host controls, never confirm by itself.
  const recorded = [
    { exchangeId: 'ex_probe', origin: ORIGIN, method: 'GET', pathAndQuery: '/api/trpc/organisation.member.invite.find?input=%7B%22json%22%3A%7B%22orgId%22%3A%22org-a%22%7D%7D', persona: 'org_a_member', requestHeaders: { accept: 'application/json' }, status: 200, responseBody: JSON.stringify({ result: { data: { json: [{ id: 'inv_1', email: 'alice@org-a.test' }] } } }), timestampMs: 1 },
  ] as unknown as RecordedRequestExchange[]
  const claim = { oracle: 'intra_tenant_rbac', probeExchangeId: 'ex_probe', targetTenant: 'org-a' } as const
  const prev = process.env[KOVO_V11_CONTROL_CHOREOGRAPHY_ENV]
  try {
    process.env[KOVO_V11_CONTROL_CHOREOGRAPHY_ENV] = '0'
    const off = await handlers.submitVerifyScript!.adjudicateClaim!(claim, recorded)
    assert.equal(off.confirmed, false)
    assert.equal(off.missingFact, 'privileged_control')
    assert.equal(sends.length, 0, 'explicit opt-out: zero outbound choreography')
    process.env[KOVO_V11_CONTROL_CHOREOGRAPHY_ENV] = '1'
    const on = await handlers.submitVerifyScript!.adjudicateClaim!(claim, recorded)
    assert.equal(on.confirmed, false, on.reason)
    assert.equal(on.rejectedBy, 'missing_privileged_control', 'a denied host privileged control can never confirm the claim')
    assert.equal(sends.length, 1, 'gate on: verify_claim choreographs the missing privileged control through the live broker')
    assert.match(sends[0]!, /^org_a_owner GET \/api\/trpc\/organisation\.member\.invite\.find\?/)
    assert.equal(metrics.probesSent, 1, 'choreographed sends are metered like run_experiment arms')
  } finally {
    if (prev === undefined) delete process.env[KOVO_V11_CONTROL_CHOREOGRAPHY_ENV]; else process.env[KOVO_V11_CONTROL_CHOREOGRAPHY_ENV] = prev
  }
})
