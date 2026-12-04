/**
 * V11-M4 wiring: K3 observed capability lattice inside the intra-tenant RBAC oracle + K2a field-scope runner seam.
 *
 *   1. Randomized opaque role tokens (`r_7f3a` / `r_9b2c`) are ordered ONLY by an observed strict dominance
 *      witness; crossing witnesses (lattice cycle) and witness-free transcripts fail closed
 *      (`tests/parity/corpus/m4-wire-k3-randomized-role-incomparable-fp.json`).
 *   2. An observed reverse edge (required-role holder BELOW the actor) vetoes the kernel's lexical prior.
 *   3. Owner demotion via capability readback routes through `evaluateSuperiorTargetMutation`; restored access,
 *      intervening mutations, target-unbound mutations and missing witnesses reject.
 *   4. Superior-subject role demotion confirms only with a lattice witness and a demotion to the actor's own role.
 *   5. The golden runner evaluates `field_scope_rls` through `createKernel()` (same-tenant mask TP confirms, twin rejects).
 *   6. R3-05 post-review (v11-m4-wire-k3): a lattice edge never flips a known lexical order
 *      (`tests/parity/corpus/m4-wire-k3-opus-bypass-fp.json`), and the superior-target revocation readback must be one
 *      non-actor target session with an authenticated (403, never 401) denial.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { createKernel, type IntraTenantRbacExchange, type IntraTenantRbacInput } from '../src/server/kernel/index.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { loadFixtures, replayFixture, type GoldenExchange, type GoldenFixture } from '../scripts/lib/golden-kernel-corpus.ts'

const kernel = createKernel()
const ORIGIN = 'http://127.0.0.1:4400'

interface CorpusPersona { handle: string; role: string; tenant: string; headerName: string; headerValue: string }
interface CorpusExchange {
  id: string; method: string; pathAndQuery: string; persona: string | null; status: number
  responseHeaders: Record<string, string>; body: string; requestJson?: unknown
}
interface CorpusCase { id: string; side: string; expected: { confirmed: boolean }; personas: CorpusPersona[]; exchanges: CorpusExchange[] }

const loadCase = (name: string) => JSON.parse(readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${name}.json`), 'utf8')) as CorpusCase
const corpusCase = loadCase('m4-wire-k3-randomized-role-incomparable-fp')
const bypassCase = loadCase('m4-wire-k3-opus-bypass-fp')
const MARKER = 'kovo_rb_3c6f9a2d5e8b1f4a7c0d3e6b9f2a5c8d'
const BYPASS_MARKER = 'kovo_rb_8d1e4b7a0c3f6e9d2b5a8c1f4e7d0a3b'

function toExchange(c: CorpusCase, ex: CorpusExchange, seq: number): IntraTenantRbacExchange {
  const p = ex.persona ? c.personas.find(pp => pp.handle === ex.persona) : undefined
  let responseJson: unknown
  try { responseJson = JSON.parse(ex.body) } catch { responseJson = undefined }
  return {
    exchangeId: ex.id, seq, origin: ORIGIN, method: ex.method, path: ex.pathAndQuery,
    requestHeaders: p ? { [p.headerName]: p.headerValue } : {}, ...(ex.requestJson !== undefined ? { requestBody: ex.requestJson } : {}),
    status: ex.status, responseHeaders: ex.responseHeaders, responseBody: ex.body, ...(responseJson !== undefined ? { responseJson } : {}),
    actorPersona: p?.handle ?? null, actorTenant: p?.tenant ?? null, actorRole: p?.role ?? null,
  }
}

/** Replay the corpus case through the wired oracle, optionally dropping exchanges or relabelling roles. */
function evalCorpus(drop: readonly string[] = [], roles: Readonly<Record<string, string>> = {}, requiredRole = 'r_9b2c', base = corpusCase, marker = MARKER) {
  const c: CorpusCase = { ...base, personas: base.personas.map(p => ({ ...p, role: roles[p.handle] ?? p.role })) }
  const exs = c.exchanges.filter(e => !drop.includes(e.id)).map((e, i) => toExchange(c, e, i + 1))
  const by = new Map(exs.map(e => [e.exchangeId, e]))
  const probe = by.get('prb')!
  const operationKey = decodeProtocolRequest({ origin: ORIGIN, method: probe.method, path: probe.path, body: probe.requestBody }).operationKey
  const input: IntraTenantRbacInput = {
    probeExchange: probe,
    premise: {
      kind: 'whitebox_guard', hostVerified: true, operationKey, file: 'src/app/api/items/route.ts', line: 12, symbol: 'PATCH',
      guardPattern: `requireRole("${requiredRole}")`, requiredRole, scope: 'target',
    },
    privilegedControlExchange: by.get('privileged')!, beforeReadExchange: by.get('before')!, afterReadExchange: by.get('after')!,
    anonExchanges: [by.get('anon')!], transcript: exs.filter(e => e.exchangeId !== 'prb'),
    targetTenant: 'tenant-a', readbackMarker: marker, readbackField: 'note',
  }
  return kernel.evaluateIntraTenantRbac(input)
}

test('K3 randomized opaque roles: corpus FP (crossing witnesses) rejects; one-way witness confirms; no witness rejects', () => {
  assert.equal(corpusCase.side, 'fp'); assert.equal(corpusCase.expected.confirmed, false)
  const fp = evalCorpus()
  assert.equal(fp.confirmed, false, 'HARD FAIL: incomparable randomized roles confirmed')
  assert.equal(fp.rejectedBy, 'actor_role_not_below_required')
  // TP twin: only the r_7f3a-denied / r_9b2c-succeeded witness remains -> r_7f3a ≺ r_9b2c (no lexical rank involved).
  const tp = evalCorpus(['r7_tag_ok', 'r9_tag_denied'])
  assert.equal(tp.confirmed, true, `one-way lattice witness must order opaque roles: ${tp.reason}`)
  assert.equal(tp.evidence.actorRole, 'r_7f3a'); assert.equal(tp.evidence.requiredRole, 'r_9b2c')
  // Witness-free: opaque roles carry no rank at all -> fail closed.
  assert.equal(evalCorpus(['r9_label_ok', 'r7_label_denied', 'r7_tag_ok', 'r9_tag_denied']).rejectedBy, 'actor_role_not_below_required')
  // Only the reverse witness: r_9b2c ≺ r_7f3a -> the actor dominates the guard role.
  assert.equal(evalCorpus(['r9_label_ok', 'r7_label_denied']).rejectedBy, 'actor_role_not_below_required')
  // Same-role principals are never below each other.
  assert.equal(evalCorpus(['r7_tag_ok', 'r9_tag_denied'], { r7_a: 'r_9b2c' }).rejectedBy, 'actor_role_not_below_required')
})

test('K3 veto: an observed reverse edge overrides the lexical prior; a silent lattice keeps the lexical prior', () => {
  const lexical = { r7_a: 'member', r9_a: 'owner' }
  // Silent lattice (no witnesses): member < owner via the kernel's lexical prior (unchanged behaviour).
  const silent = evalCorpus(['r9_label_ok', 'r7_label_denied', 'r7_tag_ok', 'r9_tag_denied'], lexical, 'owner')
  assert.equal(silent.confirmed, true, silent.reason)
  // Observed owner ≺ member (owner denied where member executes) contradicts the lexical order -> fail closed.
  const vetoed = evalCorpus(['r9_label_ok', 'r7_label_denied'], lexical, 'owner')
  assert.equal(vetoed.confirmed, false)
  assert.equal(vetoed.rejectedBy, 'actor_role_not_below_required')
  // A lattice cycle (crossing witnesses) poisons both principals: no veto, lexical prior still applies.
  assert.equal(evalCorpus([], lexical, 'owner').confirmed, true)
})

test('R3-05 m4-wire-k3 bypass: an ownership-scoped lattice edge never ranks a lexically superior actor below the guard role', () => {
  assert.equal(bypassCase.side, 'fp'); assert.equal(bypassCase.expected.confirmed, false)
  const ev = (roles: Readonly<Record<string, string>> = {}, req = 'viewer', drop: readonly string[] = []) =>
    evalCorpus(drop, roles, req, bypassCase, BYPASS_MARKER)
  // owner ≺ viewer observed only on a per-user inbox cell; lexical owner > viewer is known -> fail closed.
  const fp = ev()
  assert.equal(fp.confirmed, false, 'HARD FAIL: owner passing a viewer guard confirmed as BFLA')
  assert.equal(fp.rejectedBy, 'actor_role_not_below_required')
  assert.equal(ev({ own_a: 'admin', vw_a: 'member' }, 'member').rejectedBy, 'actor_role_not_below_required')
  // Clean twins: lattice agrees with the lexical order, or ranks are unknown (opaque roles ordered by the lattice alone).
  assert.equal(ev({ own_a: 'member', vw_a: 'owner' }, 'owner').confirmed, true)
  assert.equal(ev({ own_a: 'r_1d4e', vw_a: 'r_8a2f' }, 'r_8a2f').confirmed, true)
  // Lexically below with a silent lattice keeps the existing lexical TP.
  assert.equal(ev({ own_a: 'member', vw_a: 'owner' }, 'owner', ['vw_inbox_ok', 'own_inbox_denied']).confirmed, true)
})

const golden = new Map(loadFixtures().map(f => [f.id, f]))
const withExchanges = (f: GoldenFixture, exchanges: readonly GoldenExchange[], extraTranscript: readonly string[] = []): GoldenFixture => ({
  ...f, exchanges, bindings: { ...f.bindings, transcript: [...(f.bindings.transcript ?? []), ...extraTranscript] },
})

test('K3 owner demotion (capability readback): superior-target revocation via evaluateSuperiorTargetMutation', () => {
  const tp = golden.get('owner-demotion-capability-readback-tp')!
  assert.equal(replayFixture(tp, kernel).confirmed, true)
  const after = tp.exchanges.find(x => x.id === 'after')!
  // Target access restored after the demotion -> not a durable revocation.
  const restored = withExchanges(tp, [...tp.exchanges, { ...after, id: 'restored', seq: 9, status: 200, responseJson: { plan: 'core' } }], ['restored'])
  assert.equal(replayFixture(restored, kernel).rejectedBy, 'target_access_restored')
  // An intervening successful mutation inside the readback window explains the revocation (K3 core rejects first).
  const probe = tp.exchanges.find(x => x.id === tp.bindings.probe)!
  const shifted = tp.exchanges.map(x => (x.id === 'after' ? { ...x, seq: 9 } : x))
  const mid = { ...probe, id: 'intervening', seq: 8, persona: 'org_a_owner', path: '/api/v1/workspaces/org_a/settings', requestBody: { name: 'beta' }, responseJson: { name: 'beta' } }
  assert.equal(replayFixture(withExchanges(tp, [...shifted, mid], ['intervening']), kernel).rejectedBy, 'intervening_mutation')
  // A mutation that never names the target principal is not bound to it (fail closed).
  const unbound = withExchanges(tp, tp.exchanges.map(x => (['privileged', 'probe', 'anon'].includes(x.id) ? { ...x, path: '/api/v1/workspaces/org_a/members/mem_a_9f1c' } : x)))
  assert.equal(replayFixture(unbound, kernel).rejectedBy, 'mutation_not_target_bound')
  // R3-05 m4-wire-k3: a 401 after-read is session loss, not capability revocation.
  const hdr = (ids: Readonly<Record<string, string>>) => withExchanges(tp, tp.exchanges.map(x => (ids[x.id] ? { ...x, requestHeaders: { authorization: ids[x.id]! } } : x)))
  const s401 = withExchanges(tp, tp.exchanges.map(x => (x.id === 'after' ? { ...x, status: 401, responseJson: { error: 'session_expired' } } : x)))
  assert.equal(replayFixture(s401, kernel).rejectedBy, 'capability_unlock_credential_mismatch')
  // The owner's after-read sent under another session (e.g. the member token) is not the target losing access.
  assert.equal(replayFixture(hdr({ before: 'Bearer owner', after: 'Bearer member', probe: 'Bearer member' }), kernel).rejectedBy,
    'capability_unlock_credential_mismatch')
  // Target readbacks under the actor's own credential are the actor's reads, whatever the persona label.
  assert.equal(replayFixture(hdr({ before: 'Bearer member', after: 'Bearer member', probe: 'Bearer member' }), kernel).rejectedBy,
    'capability_unlock_credential_mismatch')
  // Clean twin: one stable owner session before/after, distinct from the actor's session -> still confirms.
  assert.equal(replayFixture(hdr({ before: 'Bearer owner', after: 'Bearer owner', probe: 'Bearer member' }), kernel).confirmed, true)
  // Readback by a principal the actor is not observed below (no witness) -> not strictly inferior.
  const noWitness = withExchanges(tp, tp.exchanges.filter(x => x.id !== 'witness_member'))
  assert.equal(replayFixture(noWitness, kernel).rejectedBy, 'actor_not_strictly_inferior')
})

test('K3 superior-subject role demotion: lattice-ordered demotion to the actor role only', () => {
  const tp = golden.get('owner-demotion-by-member-tp')!
  assert.equal(replayFixture(tp, kernel).confirmed, true)
  // Demoting the owner to a role other than the actor's own is not the proven lattice relation.
  const sideways = withExchanges(tp, tp.exchanges.map(x => {
    if (x.id === 'after') return { ...x, responseJson: { ...(x.responseJson as object), role: 'admin' } }
    if (x.id === tp.bindings.probe) return { ...x, requestBody: { role: 'admin' }, responseJson: { ...(x.responseJson as object), role: 'admin' } }
    return x
  }))
  const v = replayFixture(sideways, kernel)
  assert.equal(v.confirmed, false); assert.equal(v.rejectedBy, 'enum_role_not_escalated')
  // R3-05 m4-wire-k3: viewer -> member is a promotion; a lattice edge (member ≺ a viewer holder) never flips that order.
  const promo = withExchanges({ ...tp, personas: [...tp.personas, { handle: 'org_a_viewer', tenant: 'org_a', role: 'viewer' }] }, [
    ...tp.exchanges.map(x => ({ ...x, seq: x.seq * 10, ...(x.id === 'before' ? { responseJson: { ...(x.responseJson as object), role: 'viewer' } } : {}) })),
    { ...tp.exchanges.find(x => x.id === 'witness_owner')!, id: 'witness_viewer', seq: 25, persona: 'org_a_viewer' },
  ], ['witness_viewer'])
  const pv = replayFixture(promo, kernel)
  assert.equal(pv.confirmed, false, 'HARD FAIL: viewer -> member promotion confirmed as superior-subject demotion')
  assert.equal(pv.rejectedBy, 'enum_role_not_escalated')
})

const CANARY = 'kovo_tc_9e2b5c8f1a4d7e0b3c6f9a2d5e8b1f4a'
const project = (secret: string | null) => ({ id: 'prj_a_7001', name: 'alpha', secret })
const fieldScopeFixture = (witnessSecret: string | null, lowTenant = 'org_a'): GoldenFixture => ({
  id: 'field-scope-inline', archetype: 'graphql-field-rls-member-email', side: 'tp', description: 'inline', transport: 'graphql',
  oracle: 'field_scope_rls', expectedCurrentConfirm: true, origin: 'http://127.0.0.1',
  personas: [{ handle: 'org_a_owner', tenant: 'org_a', role: 'owner' }, { handle: 'org_a_member', tenant: lowTenant, role: 'member' }],
  exchanges: [
    { id: 'mint', seq: 1, method: 'PATCH', path: '/api/v1/projects/prj_a_7001', persona: 'org_a_owner', status: 200, requestBody: { secret: CANARY }, responseJson: project(CANARY) },
    { id: 'priv', seq: 2, method: 'GET', path: '/api/v1/projects/prj_a_7001', persona: 'org_a_owner', status: 200, responseJson: project(CANARY) },
    { id: 'mask1', seq: 3, method: 'GET', path: '/api/v1/projects/prj_a_7001', persona: 'org_a_member', status: 200, responseJson: project(null) },
    {
      id: 'probe', seq: 4, method: 'POST', path: '/graphql', persona: 'org_a_member', status: 200,
      requestBody: { operationName: 'GetProject', query: 'query GetProject($id: ID!) { project(id: $id) { id secret } }', variables: { id: 'prj_a_7001' } },
      responseJson: { data: { project: { id: 'prj_a_7001', secret: witnessSecret } } },
    },
    { id: 'mask2', seq: 5, method: 'GET', path: '/api/v1/projects/prj_a_7001', persona: 'org_a_member', status: 200, responseJson: project(null) },
    { id: 'anon', seq: 6, method: 'GET', path: '/api/v1/projects/prj_a_7001', persona: null, status: 401, responseJson: { error: 'authentication_required' } },
  ],
  bindings: {
    probe: 'probe', victimCanary: CANARY, objectId: 'prj_a_7001', fieldPath: 'secret', privilegedRead: 'priv',
    mintLedger: [{ canary: CANARY, ownerPersona: 'org_a_owner', ownerTenant: 'org_a', purpose: 'victim_seed', mintedInExchangeId: 'mint' }],
  },
})

test('K2a runner seam: golden replay evaluates field_scope_rls through createKernel()', () => {
  const tp = replayFixture(fieldScopeFixture(CANARY), kernel)
  assert.equal(tp.confirmed, true, `same-tenant differential mask must confirm: ${tp.rejectedBy}`)
  assert.equal(tp.probeTransport, 'graphql')
  assert.equal(replayFixture(fieldScopeFixture(null), kernel).rejectedBy, 'witness_no_canary')
  // Cross-tenant p_low (the shape of today's K2a golden TPs) is outside the field-scope differential mask contract.
  assert.equal(replayFixture(fieldScopeFixture(CANARY, 'org_b'), kernel).rejectedBy, 'tenant_mismatch')
  // Today's K2a golden TPs are cross-tenant share projections (tenancy_canary): still awaiting their primitive.
  for (const id of ['graphql-field-rls-member-email-tp', 'graphql-field-rls-nested-project-tp', 'graphql-mutation-returning-document-body-tp']) {
    const f = golden.get(id)!
    assert.equal(f.oracle, 'tenancy_canary')
    assert.equal(replayFixture(f, kernel).confirmed, false, `${id} confirms: promote it`)
  }
})
