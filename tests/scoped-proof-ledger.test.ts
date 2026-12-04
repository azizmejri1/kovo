/**
 * C11 Wave 1A — scoped proof ledger & run-scoped host canary custody (defensive control-vs-variant QA).
 *
 * Hermetic (in-memory transcript, no network) guards for the live tenancy verifier seam:
 *   G1 Zero shadowing: an anchored `victim_seed` on an UNRELATED route (`/api/notes`) never shadows a probe-targeted
 *      `victim_baseline_id` on `/api/invoices/:id` (0 `canary_absent_from_probe_data`); the clean twin rejects (0 FP);
 *      an explicit `scopedMintLedger` bypasses the run-wide mint waterfall entirely.
 *   G2 3xx bind: a victim create answered by `302/303 Location` + a `200` readback binds `victim_seed` to the CREATE
 *      exchange (anchor = create, readback distinct) with 0 `victim_mint_unbound` / `victim_setup_exchange_id_mismatch`;
 *      auth redirects and Location-less 3xx never bind.
 *   G3 Run-scoped custody: host canaries sealed for one `runId` never bind under another concurrent run (no global
 *      intent registry to leak through).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { RecordedRequestExchange } from '../src/server/trace-proof-compiler.ts'
import { mintHostTenancyCanary, registerBaselineIdsFromExchange } from '../src/server/verify/inline/live-tenancy-baseline-helpers.ts'
import { evaluateLiveTenancyOrRbac, type HostCanaryMintRecord } from '../src/server/verify/inline/live-tenancy-verifier.ts'

const ORIGIN = 'http://127.0.0.1:49311'
const TENANT = { org_a_owner: 'org-a', org_b_owner: 'org-b' } as const
type PersonaKey = keyof typeof TENANT
const INV_A = 'inv_7c2e91af04d3', INV_B = 'inv_b18d55e2a97f', NOTE_A = 'note_4f19c2ab7e'
const BIND_REJECTS = new Set(['victim_mint_unbound', 'victim_setup_exchange_id_mismatch', 'missing_victim_seed_canary'])

function personas(): Map<string, ResolvedPersona> {
  const mk = (handle: PersonaKey): ResolvedPersona => ({
    id: `p_${handle}`, handle, roleLabel: `owner (${TENANT[handle]})`, tenantRef: TENANT[handle], privilege: 'owner',
    originAllowlist: [ORIGIN], authKind: 'bearer', headerName: 'Authorization', secret: `tok-${handle}`, canaryMarkers: [],
  })
  return new Map<string, ResolvedPersona>([['org_a_owner', mk('org_a_owner')], ['org_b_owner', mk('org_b_owner')]])
}

/** Hermetic live egress: record each exchange and feed the SAME ledger hook `recordV9Exchange` calls. */
function transcript(runId?: string) {
  const recorded: RecordedRequestExchange[] = [], ledger: HostCanaryMintRecord[] = []
  const send = (persona: PersonaKey | null, method: string, pathAndQuery: string, status: number, json: unknown, opts: { body?: unknown; headers?: Record<string, string> } = {}): string => {
    const exchangeId = `ex_${recorded.length + 1}`, requestHeaders = { accept: 'application/json', ...(opts.body !== undefined ? { 'content-type': 'application/json' } : {}) }
    recorded.push({
      exchangeId, origin: ORIGIN, method, pathAndQuery, ...(persona ? { persona } : {}), requestHeaders,
      ...(opts.body !== undefined ? { requestBody: JSON.stringify(opts.body), requestJson: opts.body } : {}), status,
      ...(opts.headers ? { responseHeaders: opts.headers } : {}), ...(json !== undefined ? { responseBody: JSON.stringify(json), responseJson: json } : {}),
      timestampMs: recorded.length * 10,
    })
    registerBaselineIdsFromExchange(ledger, {
      exchangeId, seq: recorded.length, method, status, pathAndQuery, requestHeaders, ...(opts.body !== undefined ? { requestBody: opts.body } : {}),
      ...(json !== undefined ? { responseJson: json } : {}), ...(opts.headers ? { responseHeaders: opts.headers } : {}),
      actorPersona: persona ?? 'anon', actorTenant: persona ? TENANT[persona] : null, ...(runId ? { runId } : {}),
    })
    return exchangeId
  }
  return { recorded, ledger, send }
}

/** Victim seeds a note (unrelated route) + lists invoices; attacker lists its own invoices then reads the victim invoice by id. */
function invoiceReadScenario(mode: 'vulnerable' | 'clean') {
  const t = transcript(), seed = mintHostTenancyCanary('org_a_owner', 'victim_seed')
  t.send('org_a_owner', 'POST', '/api/notes', 201, { id: NOTE_A, title: seed }, { body: { title: seed } })
  t.send('org_a_owner', 'GET', '/api/invoices', 200, [{ id: INV_A, amount: 4200, memo: 'acme renewal' }])
  t.send('org_b_owner', 'GET', '/api/invoices', 200, [{ id: INV_B, amount: 99, memo: 'bolt seats' }])
  const probe = mode === 'vulnerable'
    ? t.send('org_b_owner', 'GET', `/api/invoices/${INV_A}`, 200, { id: INV_A, amount: 4200, memo: 'acme renewal' })
    : t.send('org_b_owner', 'GET', `/api/invoices/${INV_A}`, 404, { error: 'not found' })
  t.send(null, 'GET', `/api/invoices/${INV_A}`, 401, { error: 'unauthenticated' })
  return { ...t, seed, probe }
}

for (const mode of ['vulnerable', 'clean'] as const) {
  test(`G1 zero shadowing: anchored /notes victim_seed never shadows the /invoices/:id victim_baseline_id (${mode} twin)`, () => {
    const s = invoiceReadScenario(mode)
    const seedMint = s.ledger.find(m => m.canary === s.seed)
    assert.equal(seedMint?.mintedInExchangeId, 'ex_1', 'unrelated seed is anchored (the shadowing precondition)')
    assert.ok(s.ledger.some(m => m.purpose === 'victim_baseline_id' && m.canary === INV_A && m.ownerTenant === 'org-a'))
    const out = evaluateLiveTenancyOrRbac({ oracle: 'tenancy_canary', recordedExchanges: s.recorded, personas: personas(), terminalExchangeId: s.probe, hostMintLedger: s.ledger })
    assert.notEqual(out.rejectedBy, 'canary_absent_from_probe_data', `${mode}: seed must not shadow the baseline (${out.reason})`)
    if (mode === 'vulnerable') {
      assert.equal(out.confirmed, true, `cross-tenant baseline read confirms: ${out.rejectedBy}: ${out.reason}`)
      assert.ok(out.exchangeIds.includes('ex_2') && out.exchangeIds.includes('ex_3'), 'cites victim list anchor + attacker baseline')
      assert.ok(!out.exchangeIds.includes('ex_1'), 'never cites the unrelated /notes seed')
    } else assert.equal(out.confirmed, false, 'clean twin never confirms (0 FP)')
  })
}

test('G1 scopedMintLedger: the plan-scoped mint bypasses the run-wide waterfall (scoped baseline confirms, scoped seed stays bound to its own route)', () => {
  const s = invoiceReadScenario('vulnerable')
  const baseline = s.ledger.find(m => m.purpose === 'victim_baseline_id' && m.canary === INV_A)!, seed = s.ledger.find(m => m.canary === s.seed)!
  const run = (scopedMintLedger: readonly HostCanaryMintRecord[]) => evaluateLiveTenancyOrRbac({
    oracle: 'tenancy_canary', mode: 'read', recordedExchanges: s.recorded, personas: personas(), terminalExchangeId: s.probe, hostMintLedger: s.ledger, scopedMintLedger,
  })
  const viaBaseline = run([baseline])
  assert.equal(viaBaseline.confirmed, true, `${viaBaseline.rejectedBy}: ${viaBaseline.reason}`)
  const viaSeed = run([seed]) // a plan scoped to the /notes seed must evaluate THAT mint (fail closed), never fall through to another
  assert.equal(viaSeed.confirmed, false)
  assert.equal(viaSeed.rejectedBy, 'canary_absent_from_probe_data')
})

for (const [status, mode] of [[302, 'vulnerable'], [303, 'vulnerable'], [302, 'clean']] as const) {
  test(`G2 ${status} Location create binds victim_seed to the create exchange (${mode} twin)`, () => {
    const t = transcript(), seed = mintHostTenancyCanary('org_a_owner', 'victim_seed'), mut = mintHostTenancyCanary('org_b_owner', 'attacker_mutation')
    const create = t.send('org_a_owner', 'POST', '/api/notes', status, undefined, { body: { title: seed }, headers: { location: `/api/notes/${NOTE_A}` } })
    const before = t.send('org_a_owner', 'GET', `/api/notes/${NOTE_A}`, 200, { id: NOTE_A, title: seed })
    const mint = t.ledger.find(m => m.canary === seed)
    assert.deepEqual(mint, { canary: seed, ownerPersona: 'org_a_owner', ownerTenant: 'org-a', purpose: 'victim_seed', mintedInExchangeId: create, mintedSeq: 1 })
    const probe = mode === 'vulnerable'
      ? t.send('org_b_owner', 'PATCH', `/api/notes/${NOTE_A}`, 200, { id: NOTE_A, title: mut }, { body: { title: mut } })
      : t.send('org_b_owner', 'PATCH', `/api/notes/${NOTE_A}`, 404, { error: 'not found' }, { body: { title: mut } })
    t.send(null, 'PATCH', `/api/notes/${NOTE_A}`, 401, { error: 'unauthenticated' }, { body: { title: mut } })
    t.send('org_a_owner', 'GET', `/api/notes/${NOTE_A}`, 200, { id: NOTE_A, title: mode === 'vulnerable' ? mut : seed })
    assert.equal(t.ledger.find(m => m.canary === seed)?.mintedInExchangeId, create, 'readbacks never re-anchor the binding')
    const out = evaluateLiveTenancyOrRbac({ oracle: 'tenancy_canary', mode: 'write', recordedExchanges: t.recorded, personas: personas(), terminalExchangeId: probe, hostMintLedger: t.ledger })
    assert.ok(!BIND_REJECTS.has(out.rejectedBy ?? ''), `never ${out.rejectedBy}`)
    assert.ok(out.exchangeIds.includes(before) && before !== create, 'readback anchor is distinct from the create exchange')
    if (mode === 'vulnerable') assert.equal(out.confirmed, true, `${out.rejectedBy}: ${out.reason}`)
    else assert.equal(out.confirmed, false, 'clean twin never confirms (0 FP)')
  })
}

test('G2 0 FP: auth-redirect and Location-less 3xx creates never bind', () => {
  const t = transcript()
  const toLogin = mintHostTenancyCanary('org_a_owner'), noLoc = mintHostTenancyCanary('org_a_owner'), notRedirect = mintHostTenancyCanary('org_a_owner')
  t.send('org_a_owner', 'POST', '/api/notes', 302, undefined, { body: { title: toLogin }, headers: { location: '/login?next=%2Fapi%2Fnotes' } })
  t.send('org_a_owner', 'POST', '/api/notes', 302, undefined, { body: { title: noLoc } })
  t.send('org_a_owner', 'POST', '/api/notes', 304, undefined, { body: { title: notRedirect }, headers: { location: `/api/notes/${NOTE_A}` } })
  assert.deepEqual(t.ledger, [])
})

test('G3 run-scoped custody: concurrent runs never bind each other\'s host canaries (no global intent registry)', async () => {
  const runs = ['run_c11_alpha', 'run_c11_beta'] as const
  const results = await Promise.all(runs.map(async (runId, i) => {
    await Promise.resolve()
    const own = mintHostTenancyCanary('org_a_owner', 'victim_seed', runId)
    const other = mintHostTenancyCanary('org_a_owner', 'victim_seed', runs[1 - i])
    const t = transcript(runId)
    t.send('org_a_owner', 'POST', '/api/notes', 201, { id: `${NOTE_A}${i}`, title: own }, { body: { title: own } })
    t.send('org_a_owner', 'POST', '/api/notes', 201, { id: `${NOTE_A}${i}x`, title: other }, { body: { title: other } })
    return { runId, own, other, ledger: t.ledger }
  }))
  for (const r of results) {
    assert.deepEqual(r.ledger.map(m => m.canary), [r.own], `${r.runId}: binds only its own run-sealed canary`)
  }
  // Unscoped binding (or the wrong principal) of a run-scoped token never binds either.
  const scoped = mintHostTenancyCanary('org_a_owner', 'victim_seed', 'run_c11_alpha'), unscoped = transcript()
  unscoped.send('org_a_owner', 'POST', '/api/notes', 201, { id: NOTE_A, title: scoped }, { body: { title: scoped } })
  assert.deepEqual(unscoped.ledger, [])
  const foreign = transcript('run_c11_alpha')
  foreign.send('org_b_owner', 'POST', '/api/notes', 201, { id: NOTE_A, title: scoped }, { body: { title: scoped } })
  assert.deepEqual(foreign.ledger, [], 'attacker-echoed host canary never re-attributes custody')
  // Purpose is sealed too: an attacker_mutation token binds as attacker_mutation, never as a victim seed.
  const mut = mintHostTenancyCanary('org_b_owner', 'attacker_mutation', 'run_c11_alpha'), t = transcript('run_c11_alpha')
  t.send('org_b_owner', 'PATCH', `/api/notes/${NOTE_A}`, 200, { id: NOTE_A, title: mut }, { body: { title: mut } })
  assert.deepEqual(t.ledger, [{ canary: mut, ownerPersona: 'org_b_owner', ownerTenant: 'org-b', purpose: 'attacker_mutation' }])
})
