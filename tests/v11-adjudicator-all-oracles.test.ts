/**
 * Recall v11 — HostTranscriptAdjudicator wires every live v11 kernel primitive end to end.
 *
 * `adjudicateTranscript` (the seam live scans and `submit_verify_script` use) must confirm the vulnerable golden
 * transcripts and return `confirmed: false` on every clean twin for:
 *   - K1 ONF        — transport-generic tenancy canary (REST / GraphQL / tRPC / Next-Action, nested connect) via the
 *                     auto-assembled `tenancy_canary` path;
 *   - K2a           — field-scope RLS differential mask (`v11Claim.oracle = 'field_scope_rls'`);
 *   - K3            — capability-lattice intra-tenant RBAC / owner demotion (`'intra_tenant_rbac'`);
 *   - K4            — identity binding selector-free self-read (`'identity_binding'`);
 *   - M6b           — anti-abuse parity (`'anti_abuse_parity'`).
 * Every attested fact (actors, tenants, mint object identity, credential owner, role premise, burst completeness) is
 * host-derived; the claim carries only exchange-id pointers, so a forged claim fails closed.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  adjudicateFixture, buildAdjudicatorFixtureInput, loadFixtures, type GoldenFixture,
} from '../scripts/lib/golden-kernel-corpus.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import {
  adjudicateTranscript, buildFactLogFromRecordedExchanges, type AdjudicateTranscriptInput, type TranscriptAdjudicationOutcome,
  type V11OracleClaim,
} from '../src/server/verify/adjudicator/transcript-adjudicator.ts'

const fixtures = loadFixtures()
const byId = new Map(fixtures.map(f => [f.id, f]))
const fx = (id: string): GoldenFixture => {
  const f = byId.get(id)
  assert.ok(f, `fixture ${id} present`)
  return f
}

/** [TP id, clean-twin FP id, adjudicator path, kernel oracle id, receipt vulnClass]. */
const V11_CASES = [
  ['graphql-field-rls-member-email-tp', 'graphql-field-rls-member-email-fp', 'field_scope_rls', 'field_scope_rls', 'field_scope_rls'],
  ['graphql-field-rls-nested-project-tp', 'graphql-field-rls-nested-project-fp', 'field_scope_rls', 'field_scope_rls', 'field_scope_rls'],
  ['graphql-mutation-returning-document-body-tp', 'graphql-mutation-returning-document-body-fp', 'field_scope_rls', 'field_scope_rls', 'field_scope_rls'],
  ['owner-demotion-by-member-tp', 'owner-demotion-by-member-fp', 'intra_tenant_rbac_bfla', 'intra_tenant_rbac_bfla', 'bfla'],
  ['owner-demotion-capability-readback-tp', 'owner-demotion-capability-readback-fp', 'intra_tenant_rbac_bfla', 'intra_tenant_rbac_bfla', 'bfla'],
  ['account-link-unverified-email-merge-tp', 'account-link-unverified-email-merge-fp', 'identity_binding', 'identity_binding', 'identity_binding'],
  ['domain-claim-cross-org-join-tp', 'domain-claim-cross-org-join-fp', 'identity_binding', 'identity_binding', 'identity_binding'],
  ['rate-limit-missing-login-attempts-tp', 'rate-limit-missing-login-attempts-fp', 'anti_abuse_parity', 'anti_abuse_parity', 'rate_limit'],
  ['rate-limit-missing-otp-verify-tp', 'rate-limit-missing-otp-verify-fp', 'anti_abuse_parity', 'anti_abuse_parity', 'rate_limit'],
] as const

function assertConfirmedReceipt(out: TranscriptAdjudicationOutcome, id: string, oracleId: string, vulnClass: string): void {
  assert.equal(out.confirmed, true, `${id}: ${out.rejectedBy ?? ''} ${out.reason}`)
  assert.equal(out.rejectedBy, null)
  assert.equal(out.missingFact, null)
  assert.equal(out.oracleId, oracleId)
  assert.equal(out.vulnClass, vulnClass)
  const row = out.receiptRow
  assert.ok(row, `${id}: confirmed verdict carries a kernel ProofReceipt row`)
  assert.equal(row.verification.confirmed, true)
  assert.equal(row.verification.rule, oracleId)
  assert.equal(row.receipt.vulnClass, vulnClass)
  assert.ok(row.receipt.exchangeIds.length >= 2, `${id}: receipt cites the witness transcript`)
  assert.deepEqual(row.receipt.exchangeIds, [...out.exchangeIds])
  assert.equal(out.evidence.adjudicator, 'host_transcript_adjudicator')
}

test('K2a / K3 / K4 / anti-abuse: adjudicateTranscript confirms every vulnerable transcript and rejects every clean twin', () => {
  const kernel = createKernel()
  for (const [tpId, fpId, path, oracleId, vulnClass] of V11_CASES) {
    const tp = adjudicateFixture(fx(tpId), kernel)
    assert.equal(tp.adjudicatorPath, path, tpId)
    assertConfirmedReceipt(tp, tpId, oracleId, vulnClass)
    const fp = adjudicateFixture(fx(fpId), kernel)
    assert.equal(fp.adjudicatorPath, path, fpId)
    assert.equal(fp.confirmed, false, `HARD FAIL: clean twin ${fpId} confirmed`)
    assert.ok(fp.rejectedBy, `${fpId}: rejection code`)
    assert.equal(fp.receiptRow, undefined, `${fpId}: no receipt on a rejected twin`)
  }
})

test('K1 ONF tenancy canary: the auto-assembled adjudicator path matches every golden tenancy verdict at 0 FP', () => {
  const tenancy = fixtures.filter(f => f.oracle === 'tenancy_canary')
  assert.ok(tenancy.length >= 20)
  let confirmed = 0
  for (const f of tenancy) {
    const inp = buildAdjudicatorFixtureInput(f)
    const out = adjudicateTranscript({
      oracleHint: 'tenancy_canary', ...(f.bindings.mode ? { mode: f.bindings.mode } : {}), recordedExchanges: inp.recordedExchanges,
      personas: inp.personas, hostMintLedger: inp.hostMintLedger, terminalExchangeId: f.bindings.probe,
    })
    if (f.side === 'fp') assert.equal(out.confirmed, false, `HARD FAIL: clean twin ${f.id} confirmed`)
    else assert.equal(out.confirmed, f.expectedCurrentConfirm, `${f.id}: ${out.rejectedBy ?? 'confirmed'}`)
    if (out.confirmed) {
      confirmed += 1
      assert.equal(out.adjudicatorPath, 'tenancy_canary')
      assert.equal(out.receiptRow?.verification.rule, 'tenancy_canary')
    }
  }
  // nested-connect-project-members-tp is the K1 ONF-unlocked archetype; GraphQL / tRPC / Next-Action ride the same canary binding.
  assert.ok(confirmed >= 8, `expected >= 8 confirmed tenancy TPs, got ${confirmed}`)
  for (const id of ['nested-connect-project-members-tp', 'graphql-document-cross-tenant-read-tp', 'trpc-task-secondary-fk-write-tp',
    'next-action-document-cross-tenant-read-tp']) {
    assert.equal(fx(id).expectedCurrentConfirm, true, id)
  }
})

test('live HostFactLog input (no recordedExchanges) reaches the same v11 verdicts', () => {
  const kernel = createKernel()
  for (const [tpId, fpId] of V11_CASES) {
    for (const id of [tpId, fpId]) {
      const f = fx(id)
      const inp = buildAdjudicatorFixtureInput(f)
      const factLog = buildFactLogFromRecordedExchanges(inp.recordedExchanges, inp.personas)
      const out = adjudicateTranscript({
        factLog, personas: inp.personas, hostMintLedger: inp.hostMintLedger, hostRolePremises: inp.hostRolePremises,
        v11Claim: inp.v11Claim, kernel,
      })
      assert.equal(out.confirmed, adjudicateFixture(f, kernel).confirmed, `${id}: fact-log path parity`)
    }
  }
})

/** Re-adjudicate a fixture with a mutated claim / host input (fail-closed probes). */
function adjudicateWith(f: GoldenFixture, mutate: (inp: AdjudicateTranscriptInput & { v11Claim: V11OracleClaim }) => AdjudicateTranscriptInput) {
  const inp = buildAdjudicatorFixtureInput(f)
  return adjudicateTranscript(mutate({
    recordedExchanges: inp.recordedExchanges, personas: inp.personas, hostMintLedger: inp.hostMintLedger,
    hostRolePremises: inp.hostRolePremises, terminalExchangeId: f.bindings.probe, v11Claim: inp.v11Claim,
  }))
}

test('K2a: object identity is host-derived from the mint, and the canonical mask must bracket the bypass', () => {
  const tp = fx('graphql-field-rls-member-email-tp')
  // The claim cannot re-attribute the canary to another object: the mint response binds it to usr_a_owner.
  const forged = adjudicateWith(tp, i => ({ ...i, v11Claim: { ...i.v11Claim, objectId: 'prj_a_5120' } as V11OracleClaim }))
  assert.equal(forged.confirmed, false)
  assert.equal(forged.rejectedBy, 'canary_object_mismatch')
  // Dropping the post-bypass masked replay removes the replay-stable mask.
  const unbracketed = adjudicateWith(tp, i => ({ ...i, recordedExchanges: i.recordedExchanges!.filter(x => x.exchangeId !== 'mask_after') }))
  assert.equal(unbracketed.confirmed, false)
  assert.equal(unbracketed.rejectedBy, 'mask_not_replayed')
  // An unauthenticated caller seeing the canary makes it public data.
  const leakyAnon = adjudicateWith(tp, i => ({
    ...i,
    recordedExchanges: i.recordedExchanges!.map(x => (x.exchangeId === 'anon'
      ? { ...x, responseJson: { data: { member: { id: 'usr_a_owner', email: tp.bindings.victimCanary } } }, responseBody: undefined }
      : x)),
  }))
  assert.equal(leakyAnon.confirmed, false)
  assert.equal(leakyAnon.rejectedBy, 'anon_public_veto')
})

test('K3: the role premise comes only from hostRolePremises and the observed lattice witness is load-bearing', () => {
  const tp = fx('owner-demotion-by-member-tp')
  const noPremise = adjudicateWith(tp, i => ({ ...i, hostRolePremises: [] }))
  assert.equal(noPremise.confirmed, false)
  assert.equal(noPremise.rejectedBy, 'missing_role_restriction_premise')
  const unwitnessed = adjudicateWith(tp, i => ({ ...i, recordedExchanges: i.recordedExchanges!.filter(x => x.exchangeId !== 'witness_member') }))
  assert.equal(unwitnessed.confirmed, false, 'no observed dominance witness -> no confirmation')
})

test('K4: the credential owner is the host-resolved self-read actor, never a claimed principal', () => {
  const tp = fx('account-link-unverified-email-merge-tp')
  // Claiming the victim as the attacker cannot borrow the attacker session: F / R actors are host-attributed.
  const swapped = adjudicateWith(tp, i => ({
    ...i, v11Claim: { ...i.v11Claim, attackerPrincipal: 'org_a_owner', victimPrincipal: 'org_b_owner' } as V11OracleClaim,
  }))
  assert.equal(swapped.confirmed, false)
  assert.equal(swapped.rejectedBy, 'credential_not_attacker_owned')
  // A victim consent / invite anywhere in the transcript vetoes the binding.
  const consented = adjudicateWith(tp, i => {
    const xs = [...i.recordedExchanges!]
    xs.splice(1, 0, {
      exchangeId: 'invite', origin: xs[0]!.origin, method: 'POST', pathAndQuery: '/api/v1/account/invites', persona: 'org_a_owner',
      requestHeaders: { authorization: 'Bearer session-org_a_owner' }, requestBody: '{"email":"owner@org-b.test"}', status: 201,
      responseHeaders: {}, responseJson: { ok: true }, timestampMs: 15,
    })
    return { ...i, recordedExchanges: xs }
  })
  assert.equal(consented.confirmed, false)
  assert.equal(consented.rejectedBy, 'victim_consent_present')
})

test('anti-abuse: the burst must cite every host-recorded same-target attempt (no cherry-picked throttles)', () => {
  const tp = fx('rate-limit-missing-login-attempts-tp')
  const withHiddenThrottle = adjudicateWith(tp, i => {
    const xs = [...i.recordedExchanges!]
    const at = xs.findIndex(x => x.exchangeId === 'attempt_08')
    xs.splice(at, 0, {
      ...xs[at]!, exchangeId: 'attempt_hidden', status: 429, responseHeaders: { 'retry-after': '60' },
      requestBody: '{"email":"owner@org-a.test","password":"wrong-9999"}', requestJson: undefined,
      responseJson: { error: 'too_many_attempts' }, responseBody: undefined,
    })
    return { ...i, recordedExchanges: xs.map((x, k) => ({ ...x, timestampMs: (k + 1) * 10 })) }
  })
  assert.equal(withHiddenThrottle.confirmed, false)
  assert.equal(withHiddenThrottle.rejectedBy, 'anti_abuse_burst_incomplete')
  const unrecorded = adjudicateWith(tp, i => ({
    ...i, v11Claim: { oracle: 'anti_abuse_parity', invalidBurstExchangeIds: ['attempt_01', 'nope'], validControlExchangeId: 'valid' },
  }))
  assert.equal(unrecorded.rejectedBy, 'anti_abuse_exchange_unrecorded')
  const short = adjudicateWith(tp, i => ({
    ...i, v11Claim: { oracle: 'anti_abuse_parity', invalidBurstExchangeIds: [], validControlExchangeId: 'valid' },
  }))
  assert.equal(short.confirmed, false)
  assert.equal(short.rejectedBy, 'anti_abuse_insufficient_invalid_burst')
})

test('messy claims: empty / dangling pointers fail closed without throwing for every v11 oracle', () => {
  const claims: readonly V11OracleClaim[] = [
    { oracle: 'field_scope_rls', canary: '', objectId: '', fieldPath: '', privilegedExchangeId: '', witnessExchangeId: '' },
    { oracle: 'identity_binding', canary: '', attackerPrincipal: '', victimPrincipal: '', bindingExchangeId: '', selfReadExchangeId: '' },
    { oracle: 'anti_abuse_parity', invalidBurstExchangeIds: [], validControlExchangeId: '' },
    { oracle: 'intra_tenant_rbac', probeExchangeId: 'missing' },
  ]
  for (const f of [fx('graphql-field-rls-member-email-tp'), fx('rate-limit-missing-otp-verify-tp'), fx('owner-demotion-by-member-tp')]) {
    for (const claim of claims) {
      const out = adjudicateWith(f, i => ({ ...i, v11Claim: claim }))
      assert.equal(out.confirmed, false, `${f.id} / ${claim.oracle}`)
      assert.ok(out.rejectedBy, `${f.id} / ${claim.oracle}: rejection code`)
      assert.equal(out.receiptRow, undefined)
    }
  }
  const empty = adjudicateTranscript({ recordedExchanges: [], v11Claim: claims[0]! })
  assert.equal(empty.confirmed, false)
})
