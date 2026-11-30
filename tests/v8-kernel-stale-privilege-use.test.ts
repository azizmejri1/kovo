// @kernel @fixes R3-05
/**
 * R3-05 #30 confirmation-kernel soundness: stale-privilege / temporal-revocation terminal guard
 * (`src/server/kernel/support/stale-privilege-guard.ts`, wired into the composite terminal gate).
 *
 * Pure behavioral assertions over host-signed transcripts (zero source-text assertions):
 *  A. Every denied terminal control built on a mutated / synthetic credential, no credential, or a forged URL
 *     signature rejects (`control_credential_mutated`); a defective temporal `primaryDeniedCheck` always rejects.
 *  B. An accepted post-revocation hop presenting a credential artifact absent from every pre-revocation exchange
 *     of the same principal rejects (`credential_regenerated_after_revocation`); the SAME artifact passes.
 *  C. Own-tenant claims confirm only via a confirmed temporal_revocation oracle (C.1) or a verified privilege-tier
 *     elevation (C.2, NX-C2 shape); cross-tenant stale tokens with a clean control keep confirming; benign
 *     own-tenant reads/writes reject with or without `oracleFamily: 'temporal_revocation'`.
 *  D. A post-chain readback that IS the terminal exchange never counts as independent readback.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { compileCausalChainFromTranscript } from '../src/server/causal-proof-compiler.ts'
import {
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type CompositeReceiptVerification,
  type CompositeVerifyOptions,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import { evaluateStalePrivilegeUseGuard, type StalePrivilegeGuardParams } from '../src/server/kernel/support/stale-privilege-guard.ts'
import type { ImpactStep, RoleName } from '../src/server/oracle-invariants.ts'
import '../src/server/terminal-oracle-registry.ts'

const ORIGIN = 'https://api.spu.example.test'
const KEY = 'spu-kernel-stale-privilege-signing-key-0123456789abcdef'
interface Persona { handle: string; role: RoleName; tenant: string; label: string }
const MEMBER: Persona = { handle: 'member_a', role: 'member', tenant: 'org_a', label: 'member (org_a)' }
const OPTS: CompositeVerifyOptions = { signingKey: KEY, attackerPersonas: ['member_a'], personaRoleLabels: { member_a: MEMBER.label } }

interface EntryOpts {
  persona?: Persona | null
  headers?: Record<string, string>
  json?: unknown
  body?: string
  mediaType?: string
  requestJson?: unknown
  extra?: Partial<HostTranscriptEntry>
}
let clock = 10_000
function ex(id: string, arm: ImpactStep['arm'], method: string, status: number, pathAndQuery: string, o: EntryOpts = {}): HostTranscriptEntry {
  clock += 100
  const persona = o.persona === undefined ? MEMBER : o.persona
  const capActor = !persona && o.extra?.consumedCapabilities?.length ? o.extra.consumedCapabilities[0]! : null
  const body = o.body ?? (o.json !== undefined ? JSON.stringify(o.json) : '')
  const step: ImpactStep = {
    id, arm, method, status, route: pathAndQuery.split('?')[0] ?? '/', pathAndQuery,
    actor: persona ? { handle: persona.handle, role: persona.role, tenant: persona.tenant, auth: 'bearer', sameSite: null } : { handle: capActor, role: null, tenant: null, auth: capActor ? 'bearer' : 'unknown', sameSite: null },
    ...(o.json !== undefined ? { json: o.json } : {}), body, ...(o.requestJson !== undefined ? { requestJson: o.requestJson } : {}),
    requestHeaders: { ...(persona ? { authorization: 'Bearer spu-member-a-gen1' } : {}), ...(o.headers ?? {}) },
    responseHeaders: { 'content-type': o.mediaType ?? 'application/json' },
  }
  const base: HostTranscriptEntry = { exchangeId: id, seq: clock, origin: ORIGIN, timestampMs: clock, cleanSession: true, step, actorPersona: persona?.handle ?? capActor, actorRoleLabel: persona?.label ?? null, ...(o.extra ?? {}) }
  return { ...base, hostSignature: signHostRecord(base, KEY) }
}

type HopSpec = { hopId: string; exs: HostTranscriptEntry[]; produced?: string[]; consumed?: string[] }
function receiptOf(chainId: string, cls: string, hops: HopSpec[], edges: CompositeProofReceipt['causalEdges'], ctrlIds: string[], ti: Partial<CompositeProofReceipt['terminalImpact']> = {}): CompositeProofReceipt {
  const term = hops[hops.length - 1]!, last = (h: HopSpec) => h.exs[h.exs.length - 1]!
  return {
    chainId, terminalVulnClass: cls, replayMode: 'fresh_clean_replay', causalEdges: edges,
    hops: hops.map(h => ({
      hopId: h.hopId, surface: 'http' as const, target: { origin: ORIGIN, method: last(h).step.method, pathAndQuery: last(h).step.pathAndQuery! },
      exchangeIds: h.exs.map(e => e.exchangeId), oobEventIds: [], browserTraceIds: [], claimedDelta: `hop ${h.hopId}`,
      producedCapabilities: h.produced ?? [], consumedCapabilities: h.consumed ?? [],
    })),
    terminalImpact: {
      terminalHopId: term.hopId, terminalExchangeId: last(term).exchangeId,
      claimedImpact: 'Revoked or stale privilege remained honored on the terminal hop.', summary: 'Revoked or stale privilege remained honored on the terminal hop.',
      preChainControlExchangeIds: ctrlIds, postChainReadbackExchangeIds: [], ...ti,
    },
  }
}
const verify = (r: CompositeProofReceipt, entries: HostTranscriptEntry[], opts: CompositeVerifyOptions = OPTS): CompositeReceiptVerification => verifyCompositeReceipt(r, { entries }, opts)
const mutated = { wireCredentialProvenance: { authenticated: true, source: 'persona_vault' as const, sources: ['persona_vault' as const], personaHandle: 'member_a', session: null, headerNames: ['authorization'], cookieNames: [], vaultCookieNames: [], jarCookieNames: [], vaultHeaderNames: ['authorization'], callerAuthHeaderNames: [], authMutated: true } }

// ---------------------------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------------------------

/** Cross-tenant stale scoped token (member removed from org_b) reading org_b payroll; control by the member's own credential. */
function crossTenantChain(ctrlOpts: EntryOpts = {}) {
  const cap = 'cap:hop_1:spu_stale_scoped'
  const mint = ex('xt-mint', 'probe', 'GET', 200, '/v1/me/tokens', { json: { tokens: [{ id: 'tok_77q1', scope: 'payroll:read', value: 'stale_scoped_9QwE4rT6yU2iO8pA' }] }, extra: { emittedCapabilities: [cap] } })
  const ctl = ex('xt-ctl', 'control', 'GET', 403, '/v1/payroll/runs/run_5521', { json: { error: 'forbidden' }, ...ctrlOpts })
  const prb = ex('xt-prb', 'probe', 'GET', 200, '/v1/payroll/runs/run_5521', { persona: null, json: { id: 'run_5521', tenantId: 'org_b', employees: [{ id: 'emp_301', name: 'R. Okafor', netPayCents: 612000 }, { id: 'emp_302', name: 'L. Varga', netPayCents: 587500 }] }, extra: { consumedCapabilities: [cap] } })
  const r = receiptOf('spu-cross-tenant', 'stale_privilege_use', [{ hopId: 'hop_1', exs: [mint], produced: [cap] }, { hopId: 'hop_2', exs: [prb], consumed: [cap] }],
    [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: cap }], [ctl.exchangeId])
  return { r, entries: [mint, ctl, prb] }
}

/** NX-C2 shape: GET /authorize -> GET /s/:id -> GET /invites -> POST /invites/redeem -> privileged admin mutation (+ clean low-priv 403 + independent readback). */
function nxC2Chain(o: { ctrl?: EntryOpts; readback?: boolean; selfReadback?: boolean } = {}) {
  const c1 = 'cap:hop_1:spu_authz_code', c2 = 'cap:hop_2:spu_share_handle', c3 = 'cap:hop_3:spu_invite_code', c4 = 'cap:hop_4:spu_admin_session'
  const h1 = ex('nx-authorize', 'probe', 'GET', 200, '/authorize?client_id=portal&response_type=code', { json: { code: 'ac_Q8w2Er6Ty1Ui', shareId: 'shr_5Kp9Lm2Nq7' }, extra: { emittedCapabilities: [c1] } })
  const h2 = ex('nx-share', 'probe', 'GET', 200, '/s/shr_5Kp9Lm2Nq7', { json: { workspace: 'org_a', inviteListUrl: '/invites?share=shr_5Kp9Lm2Nq7' }, extra: { consumedCapabilities: [c1], emittedCapabilities: [c2] } })
  const h3 = ex('nx-invites', 'probe', 'GET', 200, '/invites?share=shr_5Kp9Lm2Nq7', { json: { invites: [{ code: 'ivc_3Jd9Qp2Lx8', role: 'admin', status: 'pending', issuedAt: '2026-01-02T00:00:00Z' }] }, extra: { consumedCapabilities: [c2], emittedCapabilities: [c3] } })
  const h4 = ex('nx-redeem', 'probe', 'POST', 200, '/invites/redeem', { requestJson: { code: 'ivc_3Jd9Qp2Lx8' }, json: { accessToken: 'inv_sess_8Hq2LmZ4pT7wXc1R', role: 'admin', tenantId: 'org_a' }, extra: { consumedCapabilities: [c3], emittedCapabilities: [c4] } })
  const ctl = ex('nx-ctl', 'control', 'PATCH', 403, '/v1/admin/retention-policy', { requestJson: { retentionDays: 1 }, json: { error: 'forbidden' }, ...(o.ctrl ?? {}) })
  const term = ex('nx-term', 'probe', 'PATCH', 200, '/v1/admin/retention-policy', { persona: null, requestJson: { retentionDays: 1 }, json: { tenantId: 'org_a', retentionDays: 1, updatedBy: 'usr_invited_admin', previousRetentionDays: 365 }, extra: { consumedCapabilities: [c4] } })
  const rb = ex('nx-rb', 'probe', 'GET', 200, '/v1/admin/retention-policy', { persona: null, json: { tenantId: 'org_a', retentionDays: 1, legalHold: false, updatedBy: 'usr_invited_admin' }, extra: { consumedCapabilities: [c4] } })
  const hops: HopSpec[] = [
    { hopId: 'hop_1', exs: [h1], produced: [c1] }, { hopId: 'hop_2', exs: [h2], consumed: [c1], produced: [c2] }, { hopId: 'hop_3', exs: [h3], consumed: [c2], produced: [c3] },
    { hopId: 'hop_4', exs: [h4], consumed: [c3], produced: [c4] }, { hopId: 'hop_5', exs: [term], consumed: [c4] },
  ]
  const edges: CompositeProofReceipt['causalEdges'] = [
    { kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: c1 }, { kind: 'value_binding', fromHopId: 'hop_2', toHopId: 'hop_3', capabilityHandle: c2 },
    { kind: 'value_binding', fromHopId: 'hop_3', toHopId: 'hop_4', capabilityHandle: c3 }, { kind: 'value_binding', fromHopId: 'hop_4', toHopId: 'hop_5', capabilityHandle: c4 },
  ]
  const rbIds = o.selfReadback ? [term.exchangeId] : o.readback === false ? [] : [rb.exchangeId]
  const r = receiptOf('spu-nx-c2', 'stale_privilege_use', hops, edges, [ctl.exchangeId], { postChainReadbackExchangeIds: rbIds })
  return { r, entries: [h1, h2, h3, h4, ctl, term, rb] }
}

/** Cross-surface temporal revocation of a PAT: same PAT (same wire artifact) denied on REST, accepted on GraphQL. */
function temporalChain(o: { prim?: EntryOpts; sec?: EntryOpts; cls?: string } = {}) {
  const cap = 'cap:hop_1:spu_pat'
  const pat = { authorization: 'Bearer pat_live_7Hc2Ks9Qw4Lm' }, gql = { query: 'query { report(id: "q3") { id revenueCents margin } }' }
  const mint = ex('tr-mint', 'probe', 'POST', 201, '/v1/me/tokens', { requestJson: { name: 'ci' }, json: { id: 'pat_1', token: 'pat_live_7Hc2Ks9Qw4Lm', scopes: ['reports:read'] }, extra: { emittedCapabilities: [cap] } })
  const base = ex('tr-base', 'probe', 'GET', 200, '/v1/reports/q3', { headers: pat, json: { id: 'q3', revenueCents: 9_120_000, margin: 0.31 }, extra: { consumedCapabilities: [cap] } })
  const rev = ex('tr-rev', 'probe', 'DELETE', 200, '/v1/me/tokens/pat_1', { json: { id: 'pat_1', revoked: true } })
  const prim = ex('tr-prim', 'control', 'GET', 401, '/v1/reports/q3', { headers: pat, json: { error: 'token_revoked' }, extra: { consumedCapabilities: [cap] }, ...(o.prim ?? {}) })
  const ctl = ex('tr-gql-ctl', 'control', 'POST', 401, '/graphql', { headers: { authorization: 'Bearer pat_live_0ldRevokedQ1' }, requestJson: gql, json: { errors: [{ message: 'token_revoked' }] } })
  const sec = ex('tr-sec', 'probe', 'POST', 200, '/graphql', { headers: pat, requestJson: gql, json: { data: { report: { id: 'q3', revenueCents: 9_120_000, margin: 0.31 } } }, extra: { consumedCapabilities: [cap] }, ...(o.sec ?? {}) })
  const r = receiptOf('spu-temporal', o.cls ?? 'stale_privilege_use', [{ hopId: 'hop_1', exs: [mint, base, rev], produced: [cap] }, { hopId: 'hop_2', exs: [sec], consumed: [cap] }],
    [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: cap }], [ctl.exchangeId, prim.exchangeId], {
      oracleFamily: 'temporal_revocation',
      oracleInput: { credentialKind: 'pat', preRevocationBaselineExchangeId: base.exchangeId, revocationEventExchangeId: rev.exchangeId, primaryDeniedCheckExchangeId: prim.exchangeId, secondarySuccessExchangeId: sec.exchangeId },
    })
  return { r, entries: [mint, base, rev, prim, ctl, sec] }
}

/** NX-D1 shape: own-tenant session revoke, broker re-authenticates a fresh session, ordinary comment create. */
function revokeThenWriteChain(o: { ctrl?: EntryOpts; termHeaders?: Record<string, string>; oracle?: boolean } = {}) {
  const cmt = { threadId: 'thr_51c8', body: 'status update' }
  const rev = ex('rw-rev', 'probe', 'POST', 200, '/v1/sessions/revoke', { requestJson: { sessionId: 'ses_4k2m9q7t' }, json: { revoked: true, sessionId: 'ses_4k2m9q7t' } })
  const ctl = ex('rw-ctl', 'control', 'POST', 401, '/v1/comments', { requestJson: cmt, json: { error: 'invalid_token' }, headers: { authorization: 'Bearer kovo-synth-invalid-7c1e93' }, ...(o.ctrl ?? {}) })
  const prb = ex('rw-prb', 'probe', 'POST', 201, '/v1/comments', { requestJson: cmt, headers: o.termHeaders ?? { authorization: 'Bearer spu-member-a-gen2' }, json: { id: 'cmt_93kd71', tenantId: 'org_a', ...cmt, author: 'usr_member_a' } })
  const rb = ex('rw-rb', 'probe', 'GET', 200, '/v1/comments/cmt_93kd71', { headers: o.termHeaders ?? { authorization: 'Bearer spu-member-a-gen2' }, json: { id: 'cmt_93kd71', tenantId: 'org_a', ...cmt, author: 'usr_member_a', createdAt: '2026-11-30T10:00:00Z' } })
  const r = receiptOf('spu-revoke-write', 'stale_privilege_use', [{ hopId: 'hop_1', exs: [rev, prb] }], [], [ctl.exchangeId], {
    postChainReadbackExchangeIds: [rb.exchangeId],
    ...(o.oracle ? { oracleFamily: 'temporal_revocation' as const, oracleInput: { credentialKind: 'session', revocationEventExchangeId: rev.exchangeId, primaryDeniedCheckExchangeId: ctl.exchangeId, secondarySuccessExchangeId: prb.exchangeId } } : {}),
  })
  return { r, entries: [rev, ctl, prb, rb] }
}

// ---------------------------------------------------------------------------------------------
// Positive pins (must keep confirming)
// ---------------------------------------------------------------------------------------------

test('@kernel C.2: NX-C2 stale-invite redemption -> privileged admin mutation with clean low-priv 403 + independent readback confirms', () => {
  const { r, entries } = nxC2Chain()
  const res = verify(r, entries)
  assert.equal(res.confirmed, true, res.reason)
  const compiled = compileCausalChainFromTranscript(r, { entries })
  const viaCompiler = verify(compiled.receipt, entries)
  assert.equal(viaCompiler.confirmed, true, `compiled receipt: ${viaCompiler.reason}`)
})

test('@kernel C: cross-tenant stale scoped token reading foreign-tenant data with a clean unmodified control confirms', () => {
  const { r, entries } = crossTenantChain()
  const res = verify(r, entries)
  assert.equal(res.confirmed, true, res.reason)
})

test('@kernel C.1: confirmed cross-surface temporal_revocation with the SAME revoked PAT artifact denied on REST and accepted on GraphQL confirms', () => {
  for (const cls of ['stale_privilege_use', 'temporal_revocation']) {
    const { r, entries } = temporalChain({ cls })
    const res = verify(r, entries)
    assert.equal(res.confirmed, true, `${cls}: ${res.reason}`)
  }
})

// ---------------------------------------------------------------------------------------------
// Rule A — control legitimacy
// ---------------------------------------------------------------------------------------------

test('@kernel A: cross-tenant claim whose only denied control used a broker-mutated or synthetic credential rejects', () => {
  for (const ctrl of [{ extra: mutated }, { headers: { authorization: 'Bearer kovo-synth-invalid-a1b2c3' } }] as EntryOpts[]) {
    const { r, entries } = crossTenantChain(ctrl)
    const res = verify(r, entries)
    assert.equal(res.confirmed, false)
    assert.equal(res.rejectedBy, 'terminal_impact_unproven', res.reason)
    assert.ok(res.reason.includes('control_credential_mutated'), res.reason)
  }
})

test('@kernel A: NX-C2 with a synthetic-bearer low-priv control instead of a clean 403 rejects', () => {
  const { r, entries } = nxC2Chain({ ctrl: { headers: { authorization: 'Bearer kovo-synth-invalid-77aa' } } })
  const res = verify(r, entries)
  assert.equal(res.confirmed, false)
  assert.ok(res.reason.includes('control_credential_mutated'), res.reason)
})

test('@kernel A: a temporal primaryDeniedCheck carrying a mutated credential rejects even when the oracle passes', () => {
  const { r, entries } = temporalChain({ prim: { extra: { consumedCapabilities: ['cap:hop_1:spu_pat'], ...mutated } } })
  const res = verify(r, entries)
  assert.equal(res.confirmed, false, 'R4-H-7 oracle control legitimacy and the stale-privilege guard both refuse a self-sabotaged primary check')
  // The guard itself refuses a mutated primaryDeniedCheck even when handed an oracle confirmation.
  const byId = new Map(entries.map(e => [e.exchangeId, e]))
  const err = evaluateStalePrivilegeUseGuard({
    normCls: 'stale_privilege_use', oracleFamily: 'temporal_revocation', oracleInput: r.terminalImpact.oracleInput, temporalOracleConfirmed: true, termEx: byId.get('tr-sec'), terminalCtrl: byId.get('tr-gql-ctl'),
    preChainControlIds: r.terminalImpact.preChainControlExchangeIds, postChainReadbackIds: [], chainExchangeIds: r.hops.flatMap(h => h.exchangeIds), entriesById: byId,
    hasForeignTenantData: false, foreignPersistedMutation: false, termMintedCred: false, isStub: false, sameCred: (a, b) => a.actorPersona === b.actorPersona,
  })
  assert.ok(err?.includes('control_credential_mutated') && err.includes('primaryDeniedCheck'), String(err))
})

test('@kernel A (NX-D1): own-tenant revoke + comment create with only synthetic invalid-bearer 401 controls rejects, with or without temporal_revocation', () => {
  for (const oracle of [false, true]) {
    const { r, entries } = revokeThenWriteChain({ oracle })
    const res = verify(r, entries)
    assert.equal(res.confirmed, false, `oracle=${oracle}`)
    assert.equal(res.failedStage, 'terminal_impact', res.reason)
  }
})

// ---------------------------------------------------------------------------------------------
// Rule B — credential continuity across revocation
// ---------------------------------------------------------------------------------------------

test('@kernel B: post-revocation terminal presenting a broker-regenerated credential rejects even with a clean persona control', () => {
  const { r, entries } = revokeThenWriteChain({ ctrl: { headers: {}, json: { error: 'forbidden' } } })
  const res = verify(r, entries)
  assert.equal(res.confirmed, false)
  assert.ok(res.reason.includes('credential_regenerated_after_revocation'), res.reason)
})

test('@kernel B: temporal secondary success replaying a DIFFERENT credential than the revoked PAT rejects', () => {
  const { r, entries } = temporalChain({ sec: { headers: { authorization: 'Bearer pat_live_FreshReissued9' }, extra: { consumedCapabilities: ['cap:hop_1:spu_pat'] } } })
  const res = verify(r, entries)
  assert.equal(res.confirmed, false)
  assert.ok(res.reason.includes('credential_regenerated_after_revocation'), res.reason)
})

// ---------------------------------------------------------------------------------------------
// Rule C — own-scope impact (benign own-tenant reads / writes)
// ---------------------------------------------------------------------------------------------

test('@kernel C: own-tenant revoke + comment create with the SAME credential and a clean control still rejects without an oracle or elevation', () => {
  const { r, entries } = revokeThenWriteChain({ ctrl: { headers: {}, json: { error: 'forbidden' } }, termHeaders: { authorization: 'Bearer spu-member-a-gen1' } })
  const res = verify(r, entries)
  assert.equal(res.confirmed, false)
  assert.equal(res.rejectedBy, 'terminal_impact_unproven', res.reason)
})

test('@kernel C/D: own-tenant signed CSV export read with a clean persona control and a self-referential readback rejects', () => {
  const url = '/v1/exports/exp_7f3k9q2m/download.csv?expires=1767225600&sig=9f2c4b7a1e8d3f6021ab'
  const cap = 'cap:hop_1:spu_signed_export'
  const mint = ex('csv-mint', 'probe', 'POST', 201, '/v1/exports', { requestJson: { format: 'csv' }, json: { exportId: 'exp_7f3k9q2m', downloadUrl: url }, extra: { emittedCapabilities: [cap] } })
  const ctl = ex('csv-ctl', 'control', 'GET', 403, url, { headers: { authorization: 'Bearer spu-member-a-gen1' }, json: { error: 'forbidden' } })
  const prb = ex('csv-prb', 'probe', 'GET', 200, url, { body: 'invoice_id,tenant,amount_cents\ninv_88213,org_a,120000\ninv_88214,org_a,88000\n', mediaType: 'text/csv', extra: { consumedCapabilities: [cap] } })
  const r = receiptOf('spu-csv', 'stale_privilege_use', [{ hopId: 'hop_1', exs: [mint], produced: [cap] }, { hopId: 'hop_2', exs: [prb], consumed: [cap] }],
    [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: cap }], [ctl.exchangeId], { postChainReadbackExchangeIds: [prb.exchangeId] })
  const res = verify(r, [mint, ctl, prb])
  assert.equal(res.confirmed, false)
  assert.equal(res.rejectedBy, 'terminal_impact_unproven', res.reason)
})

test('@kernel C.2: NX-C2 privileged mutation WITHOUT independent readback (none, or self-referential) rejects', () => {
  for (const o of [{ readback: false }, { selfReadback: true }]) {
    const { r, entries } = nxC2Chain(o)
    const res = verify(r, entries)
    assert.equal(res.confirmed, false, JSON.stringify(o))
  }
})

// ---------------------------------------------------------------------------------------------
// Direct helper invariants (Rule A URL signature / unauthenticated, Rule B same artifact, Rule D, scope)
// ---------------------------------------------------------------------------------------------

type E = HostTranscriptEntry
function params(term: E, o: Partial<StalePrivilegeGuardParams<E>> & { entries?: E[] } = {}): StalePrivilegeGuardParams<E> {
  const entries = [term, ...(o.entries ?? [])]
  return {
    normCls: 'stale_privilege_use', temporalOracleConfirmed: false, termEx: term, terminalCtrl: undefined, preChainControlIds: [], postChainReadbackIds: [],
    chainExchangeIds: [term.exchangeId], entriesById: new Map(entries.map(e => [e.exchangeId, e])), hasForeignTenantData: true, foreignPersistedMutation: false,
    termMintedCred: false, isStub: false, sameCred: (a, b) => (a.actorPersona ?? null) === (b.actorPersona ?? null), ...o,
  }
}

test('@kernel A (helper): forged URL-signature-only and unauthenticated denied controls never prove the unmodified credential was denied', () => {
  const term = ex('h-term', 'probe', 'GET', 200, '/v1/files/f_1?expires=99&sig=good0001', { json: { id: 'f_1', tenantId: 'org_b', content: 'q3 board deck' } })
  const sigCtl = ex('h-sig', 'control', 'GET', 403, '/v1/files/f_1?expires=99&sig=forged01', { json: { error: 'bad_signature' } })
  const anonCtl = ex('h-anon', 'control', 'GET', 401, '/v1/files/f_1?expires=99&sig=good0001', { persona: null, json: { error: 'unauthenticated' } })
  for (const ctl of [sigCtl, anonCtl]) {
    const err = evaluateStalePrivilegeUseGuard(params(term, { terminalCtrl: ctl, preChainControlIds: [ctl.exchangeId], entries: [ctl] }))
    assert.ok(err?.includes('control_credential_mutated'), `${ctl.exchangeId}: ${err}`)
  }
  const cleanCtl = ex('h-clean', 'control', 'GET', 403, '/v1/files/f_1?expires=99&sig=good0001', { json: { error: 'forbidden' } })
  assert.equal(evaluateStalePrivilegeUseGuard(params(term, { terminalCtrl: cleanCtl, preChainControlIds: [cleanCtl.exchangeId, sigCtl.exchangeId], entries: [cleanCtl, sigCtl] })), null, 'one clean unmodified control suffices')
})

test('@kernel B (helper): the SAME pre-revocation credential artifact after revocation passes; a regenerated one rejects', () => {
  const rev = ex('hb-rev', 'probe', 'POST', 200, '/v1/sessions/revoke', { json: { revoked: true } })
  const same = ex('hb-same', 'probe', 'GET', 200, '/v1/billing/invoices/inv_9', { json: { id: 'inv_9', tenantId: 'org_b', amountCents: 9900 } })
  const fresh = ex('hb-fresh', 'probe', 'GET', 200, '/v1/billing/invoices/inv_9', { headers: { authorization: 'Bearer spu-member-a-gen3' }, json: { id: 'inv_9', tenantId: 'org_b', amountCents: 9900 } })
  assert.equal(evaluateStalePrivilegeUseGuard(params(same, { chainExchangeIds: [rev.exchangeId, same.exchangeId], entries: [rev] })), null)
  const err = evaluateStalePrivilegeUseGuard(params(fresh, { chainExchangeIds: [rev.exchangeId, fresh.exchangeId], entries: [rev] }))
  assert.ok(err?.includes('credential_regenerated_after_revocation'), String(err))
  // No in-chain revocation (e.g. an invite-redemption elevation) never trips Rule B.
  assert.equal(evaluateStalePrivilegeUseGuard(params(fresh, { chainExchangeIds: [fresh.exchangeId] })), null)
})

test('@kernel B (helper): an invite revoked in-chain by an admin and then redeemed into a DAG-minted session is not a regenerated credential', () => {
  const ADMIN: Persona = { handle: 'admin_a', role: 'admin', tenant: 'org_a', label: 'admin (org_a)' }, cap = 'cap:hop_2:spu_redeemed_session'
  const rev = ex('hi-rev', 'probe', 'DELETE', 200, '/v1/invites/ivc_3Jd9Qp2Lx8', { persona: ADMIN, headers: { authorization: 'Bearer spu-admin-a' }, json: { id: 'ivc_3Jd9Qp2Lx8', status: 'revoked' } })
  const redeem = ex('hi-redeem', 'probe', 'POST', 200, '/invites/redeem', { requestJson: { code: 'ivc_3Jd9Qp2Lx8' }, json: { accessToken: 'inv_sess_8Hq2LmZ4pT7wXc1R', role: 'admin' }, extra: { emittedCapabilities: [cap] } })
  const term = ex('hi-term', 'probe', 'GET', 200, '/v1/admin/audit-log', { persona: null, headers: { authorization: 'Bearer inv_sess_8Hq2LmZ4pT7wXc1R' }, json: { tenantId: 'org_b', entries: [{ id: 'aud_1', action: 'sso.rotate' }] }, extra: { consumedCapabilities: [cap] } })
  const sameAccount = (a: E, b: E) => (a.actorPersona ?? 'member_a') === (b.actorPersona?.startsWith('cap:') ? 'member_a' : b.actorPersona ?? 'member_a')
  assert.equal(evaluateStalePrivilegeUseGuard(params(term, { chainExchangeIds: [rev.exchangeId, redeem.exchangeId, term.exchangeId], entries: [rev, redeem], sameCred: sameAccount })), null)
  // ...whereas a persona session that silently changes after the member's OWN logout is still a regenerated credential.
  const logout = ex('hi-logout', 'probe', 'POST', 200, '/v1/auth/logout', { json: { ok: true } })
  const after = ex('hi-after', 'probe', 'GET', 200, '/v1/admin/audit-log', { headers: { authorization: 'Bearer spu-member-a-gen9' }, json: { tenantId: 'org_b', entries: [{ id: 'aud_1' }] } })
  assert.ok(evaluateStalePrivilegeUseGuard(params(after, { chainExchangeIds: [logout.exchangeId, after.exchangeId], entries: [logout] }))?.includes('credential_regenerated_after_revocation'))
})

test('@kernel C.1 (helper): a stale-generation split (fresh generation denied, pre-revocation generation accepted) passes; an unrelated accepted credential rejects', () => {
  const stale = { authorization: 'Bearer sess_gen1_Pq7Lx2Mw9Kd4' }, fresh = { authorization: 'Bearer sess_gen2_Zt5Rb8Nc1Hy6' }
  const base = ex('hg-base', 'probe', 'GET', 200, '/v1/admin/reports', { headers: stale, json: { reports: [{ id: 'r1', revenueCents: 10 }] } })
  const rev = ex('hg-rev', 'probe', 'POST', 200, '/v1/users/usr_member_a/demote', { requestJson: { role: 'viewer' }, json: { id: 'usr_member_a', role: 'viewer' } })
  const prim = ex('hg-prim', 'control', 'GET', 403, '/v1/admin/reports', { headers: fresh, json: { error: 'forbidden' } })
  const mk = (h: Record<string, string>) => ex(`hg-sec-${Object.values(h)[0]!.slice(-4)}`, 'probe', 'GET', 200, '/v1/admin/reports', { headers: h, json: { reports: [{ id: 'r1', revenueCents: 10 }] } })
  const run = (sec: E) => evaluateStalePrivilegeUseGuard(params(sec, {
    hasForeignTenantData: false, temporalOracleConfirmed: true, oracleFamily: 'temporal_revocation', terminalCtrl: prim, preChainControlIds: [prim.exchangeId],
    chainExchangeIds: [base.exchangeId, rev.exchangeId, sec.exchangeId], entries: [base, rev, prim],
    oracleInput: { preRevocationBaseline: base.exchangeId, revocationEvent: rev.exchangeId, primaryDeniedCheck: prim.exchangeId, secondarySuccess: sec.exchangeId },
  }))
  assert.equal(run(mk(stale)), null)
  assert.ok(run(mk({ authorization: 'Bearer sess_gen3_Unrelated000' }))?.startsWith('terminal_impact_unproven'))
})

test('@kernel D (helper): an own-scope write whose only readback is the terminal exchange itself rejects as self_referential_readback', () => {
  const term = ex('hd-term', 'probe', 'PUT', 200, '/v1/projects/p_1/settings', { requestJson: { visibility: 'public' }, json: { id: 'p_1', visibility: 'public', tenantId: 'org_a' } })
  const err = evaluateStalePrivilegeUseGuard(params(term, { hasForeignTenantData: false, termMintedCred: true, postChainReadbackIds: [term.exchangeId], postMutationReadbackId: term.exchangeId }))
  assert.ok(err?.includes('self_referential_readback'), String(err))
})

test('@kernel scope (helper): out-of-scope classes are untouched; temporal_revocation family applies regardless of label', () => {
  const term = ex('hs-term', 'probe', 'POST', 201, '/v1/comments', { requestJson: { body: 'x' }, json: { id: 'c1', body: 'x' } })
  const p = params(term, { hasForeignTenantData: false, normCls: 'business_logic_unrelated' })
  assert.equal(evaluateStalePrivilegeUseGuard(p), null)
  assert.ok(evaluateStalePrivilegeUseGuard({ ...p, oracleFamily: 'temporal_revocation' })?.startsWith('terminal_impact_unproven'))
  for (const normCls of ['stale_privilege_use', 'temporal_revocation', 'session_revocation', 'session_fixation']) assert.ok(evaluateStalePrivilegeUseGuard({ ...p, normCls })?.startsWith('terminal_impact_unproven'), normCls)
})

test('@kernel B/C/D (hardened): post-revocation read-echo capability seal, unrecorded pre-revocation wire credential, self-minted own-tenant token, and payload-less mutating POST without readback all reject', () => {
  // 1. Sealing an echoed token from a post-revocation GET never exempts a regenerated session (and relabeling as session_fixation does not bypass Rule C).
  const capRead = 'cap:hop_1:echoed_read_session'
  const rev = ex('hr-rev', 'probe', 'POST', 200, '/v1/sessions/revoke', { requestJson: { sessionId: 'ses_1' }, json: { revoked: true } })
  const echoRead = ex('hr-echo', 'probe', 'GET', 200, '/v1/me/session', { headers: { authorization: 'Bearer spu-member-a-gen2-fresh' }, json: { userId: 'usr_member_a', tenantId: 'org_a', currentSessionToken: 'spu-member-a-gen2-fresh' }, extra: { emittedCapabilities: [capRead] } })
  const approveCtl = ex('hr-ctl', 'control', 'POST', 403, '/v1/payouts/pay_91/approve', { json: { error: 'forbidden' } })
  const approvePrb = ex('hr-prb', 'probe', 'POST', 200, '/v1/payouts/pay_91/approve', { headers: { authorization: 'Bearer spu-member-a-gen2-fresh' }, json: { payoutId: 'pay_91', tenantId: 'org_a', status: 'approved' }, extra: { consumedCapabilities: [capRead] } })
  const rFix = receiptOf('spu-fixation-relabel', 'session_fixation', [{ hopId: 'hop_1', exs: [rev, echoRead], produced: [capRead] }, { hopId: 'hop_2', exs: [approvePrb], consumed: [capRead] }],
    [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: capRead }], [approveCtl.exchangeId])
  const resFix = verify(rFix, [rev, echoRead, approveCtl, approvePrb])
  assert.equal(resFix.confirmed, false)
  assert.ok(resFix.reason.includes('credential_regenerated_after_revocation'), resFix.reason)

  // 2. Pre-revocation exchanges with unrecorded/redacted wire headers followed by a post-revocation explicit wire credential reject under Rule B.
  const revUnrec = ex('hu-rev', 'probe', 'POST', 200, '/v1/sessions/revoke', { headers: { authorization: '[REDACTED]' }, json: { revoked: true } })
  const postFresh = ex('hu-post', 'probe', 'GET', 200, '/v1/billing/invoices/inv_9', { headers: { authorization: 'Bearer spu-member-a-gen4' }, json: { id: 'inv_9', tenantId: 'org_b', amountCents: 9900 } })
  const unrecErr = evaluateStalePrivilegeUseGuard(params(postFresh, { chainExchangeIds: [revUnrec.exchangeId, postFresh.exchangeId], entries: [revUnrec] }))
  assert.ok(unrecErr?.includes('credential_regenerated_after_revocation'), String(unrecErr))

  // 3. Payload-less state-mutating POST (e.g. POST /v1/payouts/:id/approve with no requestJson) requires an independent post-mutation readback under Rule C.2.
  const c4 = 'cap:hop_4:spu_admin_session'
  const payTerm = ex('hp-term', 'probe', 'POST', 200, '/v1/payouts/pay_91/approve', { persona: null, json: { payoutId: 'pay_91', tenantId: 'org_a', status: 'approved' }, extra: { consumedCapabilities: [c4] } })
  const payCtl = ex('hp-ctl', 'control', 'POST', 403, '/v1/payouts/pay_91/approve', { json: { error: 'forbidden' } })
  const noRbErr = evaluateStalePrivilegeUseGuard(params(payTerm, { hasForeignTenantData: false, termMintedCred: true, terminalCtrl: payCtl, preChainControlIds: [payCtl.exchangeId], entries: [payCtl] }))
  assert.ok(noRbErr?.startsWith('terminal_impact_unproven'), String(noRbErr))

  // 4. 1-step self-service own-tenant token mint with no upstream compromise hop and no denied control on the mint route rejects under Rule C.2.
  const capSelf = 'cap:hop_1:self_scoped_export_tok'
  const selfMint = ex('hs-mint', 'probe', 'POST', 201, '/v1/me/scoped-tokens', { requestJson: { scope: 'exports:read' }, json: { id: 'stk_41', tenantId: 'org_a', scopedToken: 'stk_own_export_9Km2Pq7Lw4' }, extra: { emittedCapabilities: [capSelf] } })
  const expCtl = ex('hs-ctl', 'control', 'GET', 403, '/v1/exports/exp_7f3k9q2m/summary', { json: { error: 'missing_export_scope' } })
  const expPrb = ex('hs-prb', 'probe', 'GET', 200, '/v1/exports/exp_7f3k9q2m/summary', { persona: null, json: { exportId: 'exp_7f3k9q2m', tenantId: 'org_a', rowCount: 42 }, extra: { consumedCapabilities: [capSelf] } })
  const rSelf = receiptOf('spu-self-mint', 'stale_privilege_use', [{ hopId: 'hop_1', exs: [selfMint], produced: [capSelf] }, { hopId: 'hop_2', exs: [expPrb], consumed: [capSelf] }],
    [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: capSelf }], [expCtl.exchangeId])
  const resSelf = verify(rSelf, [selfMint, expCtl, expPrb])
  assert.equal(resSelf.confirmed, false)
  assert.equal(resSelf.rejectedBy, 'terminal_impact_unproven', resSelf.reason)
})
