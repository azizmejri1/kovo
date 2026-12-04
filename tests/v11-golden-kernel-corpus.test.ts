/**
 * Recall v11 Move 0 — `$0`-LLM golden-transcript kernel corpus.
 *
 * Locks the 50-entry stage-bitmask ledger (`tests/parity/golden-oss-transcripts/stage-bitmask-ledger.json`) and
 * replays every synthetic host-recorded transcript fixture (`fixtures/*.json`) through the real synchronous
 * confirmation kernel (`createKernel()` facade):
 *   - every clean-twin `"side": "fp"` fixture must reject (hard 0-FP gate);
 *   - every TP must match its `expectedCurrentConfirm` — a future-unlock TP that starts confirming fails here on
 *     purpose so the Move that unlocked it promotes the fixture and its ledger entry to `existing` in the same change;
 *   - every fixture carries `phase` equal to its ledger `targetPhase`, and the Phase 2 (`K2a` field-scope RLS, `K3`
 *     capability lattice) TP / clean-twin archetype matrix is locked by id, oracle and today's rejection;
 *   - V11-M4 K3 wiring promoted `owner-demotion-by-member` (both TP variants confirm only via an observed lattice witness);
 *   - the HostTranscriptAdjudicator v11 seam promoted the K2a field-mask, K4 identity-binding and anti-abuse parity
 *     archetypes: those fixtures replay through `adjudicateTranscript` (explicit `v11Claim`), the seam live scans use.
 */
import assert from 'node:assert/strict'
import { readFileSync, readdirSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { createKernel } from '../src/server/kernel/index.ts'
import {
  FAMILY_SPECS, FIXTURES_DIR, LEDGER_PATH, LEDGER_SIZE, expectedKernelTransport, findNonGenericWords, loadFixtures, loadLedger,
  replayFixture, summarizeLedger, validateFixtures, validateLedger, type GoldenFixture, type GoldenVerdict, type LedgerFamily,
} from '../scripts/lib/golden-kernel-corpus.ts'
import { formatPhaseBreakdown, summarizePhases } from '../scripts/v11-ledger-status.ts'

const ledger = loadLedger()
const fixtures = loadFixtures()
const tps = fixtures.filter(f => f.side === 'tp')
const fps = fixtures.filter(f => f.side === 'fp')
const familyOf = (archetype: string): LedgerFamily | undefined => ledger.entries.find(e => e.id === archetype)?.family
const entryOf = (archetype: string) => ledger.entries.find(e => e.id === archetype)
/** Fixture JSON carries a `phase` tag (mirrors the ledger `targetPhase`) that the shared corpus type does not model. */
const phaseOf = (f: GoldenFixture): unknown => (f as GoldenFixture & { readonly phase?: unknown }).phase

test('stage-bitmask ledger: 50 archetypes with the exact empirical family distribution', () => {
  assert.deepEqual(validateLedger(ledger), [])
  assert.equal(ledger.entries.length, LEDGER_SIZE)
  const counts = Object.fromEntries(Object.keys(FAMILY_SPECS).map(f => [f, ledger.entries.filter(e => e.family === f).length]))
  assert.deepEqual(counts, {
    phase1_baseline: 22, nested_connect: 4, weak_permission_bfla: 4, graphql_field_rls: 4,
    owner_demotion: 1, step_up_2fa: 2, dual_principal: 10, anti_abuse: 3,
  })
  assert.equal(ledger.entries.filter(e => e.family === 'nested_connect' && e.severity === 'critical').length, 2)
  // Every phase-1 transport is represented.
  const p1Transports = new Set(ledger.entries.filter(e => e.family === 'phase1_baseline').map(e => e.transport))
  assert.deepEqual([...p1Transports].sort(), ['graphql', 'next-action', 'redirect', 'rest', 'trpc'])
})

test('ledger validator fails closed on distribution and stage-bitmask drift', () => {
  const dropOne = { ...ledger, entries: ledger.entries.slice(1) }
  assert.ok(validateLedger(dropOne).some(e => e.includes('expected 50')))
  const [first, ...rest] = ledger.entries
  const s4OnExisting = { ...ledger, entries: [{ ...first!, requiredPrimitive: 'existing' as const, blockingStages: ['S2_3', 'S4'] as const }, ...rest] }
  assert.ok(validateLedger(s4OnExisting).some(e => e.includes('S4 must block')))
  const wrongPhase = { ...ledger, entries: [{ ...first!, targetPhase: 3 as const }, ...rest] }
  assert.ok(validateLedger(wrongPhase).some(e => e.includes('targetPhase')))
})

test('golden fixtures: >= 22 TP fixtures, paired clean twins, ledger cross-references', () => {
  assert.deepEqual(validateFixtures(fixtures, ledger), [])
  assert.ok(tps.length >= 22, `expected >= 22 TP fixtures, got ${tps.length}`)
  assert.equal(fps.length, tps.length, 'every TP fixture has exactly one clean-twin fp fixture')
  for (const tp of tps) assert.equal(fps.filter(fp => fp.twinOf === tp.id).length, 1, `${tp.id}: exactly one clean twin`)
  const transports = new Set(tps.map(f => f.transport))
  for (const t of ['rest', 'graphql', 'trpc', 'next-action'] as const) assert.ok(transports.has(t), `missing ${t} TP fixture`)
  const families = new Set(tps.map(f => familyOf(f.archetype)))
  for (const fam of ['nested_connect', 'weak_permission_bfla', 'graphql_field_rls', 'owner_demotion', 'step_up_2fa', 'dual_principal', 'anti_abuse'] as const) {
    assert.ok(families.has(fam), `missing ${fam} TP fixture`)
  }
  // One archetype may carry several TP variants (e.g. role vs capability readback); hasFixture tracks archetypes.
  assert.equal(ledger.entries.filter(e => e.hasFixture).length, new Set(tps.map(f => f.archetype)).size)
  for (const f of fixtures) assert.equal(phaseOf(f), entryOf(f.archetype)?.targetPhase, `${f.id}: phase tag must equal ledger targetPhase`)
})

/** Phase 2 archetype matrix still awaiting a kernel primitive: [TP id, clean-twin FP id, ledger primitive, oracle]. */
const PHASE2_MATRIX = [
  // intra-tenant read BFLA on an owner-scoped field: the ledger family (weak_permission_bfla) is unlocked by K3
  ['read-bfla-member-billing-read-tp', 'read-bfla-member-billing-read-fp', 'K3', 'intra_tenant_rbac'],
  // K3 capability lattice / step-up dominance witness
  ['step-up-recovery-code-regenerate-tp', 'step-up-recovery-code-regenerate-fp', 'K3', 'intra_tenant_rbac'],
  ['step-up-mfa-disable-without-fresh-auth-tp', 'step-up-mfa-disable-without-fresh-auth-fp', 'K3', 'intra_tenant_rbac'],
  ['role-grant-item-write-tp', 'role-grant-item-write-fp', 'K3', 'intra_tenant_rbac'],
] as const

test('phase 2 golden matrix: K3 capability lattice TPs and clean twins still awaiting a primitive, rejected today', () => {
  const kernel = createKernel()
  const byId = new Map(fixtures.map(f => [f.id, f]))
  for (const [tpId, fpId, primitive, oracle] of PHASE2_MATRIX) {
    const tp = byId.get(tpId), fp = byId.get(fpId)
    assert.ok(tp && fp, `${tpId} / ${fpId}: fixtures present`)
    assert.equal(tp.side, 'tp'); assert.equal(fp.side, 'fp'); assert.equal(fp.twinOf, tpId)
    assert.equal(tp.oracle, oracle); assert.equal(fp.oracle, oracle)
    assert.equal(phaseOf(tp), 2); assert.equal(phaseOf(fp), 2)
    assert.equal(entryOf(tp.archetype)?.requiredPrimitive, primitive, `${tpId}: ledger primitive`)
    // Awaiting an unmerged Phase 2 primitive: the TP must not confirm until its Move promotes it; the twin never may.
    assert.equal(tp.expectedCurrentConfirm, false, `${tpId}: phase 2 TP awaits ${primitive}`)
    assert.equal(fp.expectedCurrentConfirm, false)
    const vt = replayFixture(tp, kernel), vf = replayFixture(fp, kernel)
    assert.equal(vt.confirmed, false, `${tpId}: confirms before ${primitive} merged — promote it`)
    assert.equal(vf.confirmed, false, `HARD FAIL: ${fpId} clean twin confirmed`)
    assert.ok(vt.rejectedBy && vf.rejectedBy, `${tpId} / ${fpId}: rejection codes`)
  }
  // Clean twins carry the mechanism-specific negative evidence, not just a broken transcript.
  const fp = (id: string) => byId.get(id)!
  const probeOf = (f: GoldenFixture) => f.exchanges.find(x => x.id === f.bindings.probe)!
  assert.equal(probeOf(fp('step-up-recovery-code-regenerate-fp')).status, 422, 'validation error, not a 403 denial')
  const anon = fp('read-bfla-member-billing-read-fp').exchanges.find(x => x.id === 'anon')!
  assert.equal(anon.status, 200, 'anon-visible public field')
  // Step-up TPs now carry an observed lattice witness (the `totp` stepped-up session succeeds where the stale session is
  // denied) and a same-route privileged control, so premise + dominance pass; they still await a marker-free state-delta
  // witness for non-role mutations (MFA disable / code regenerate submit no host marker).
  for (const id of ['step-up-recovery-code-regenerate-tp', 'step-up-mfa-disable-without-fresh-auth-tp']) {
    assert.equal(replayFixture(byId.get(id)!, kernel).rejectedBy, 'missing_readback_field', id)
  }
  // Randomized opaque role names: the TP's observed create-item denial now orders r_7f3a below r_9b2c, but its
  // `requireGrant(...)` guard names no role token (grant->role binding awaits K3); the twin's crossing denials stay incomparable.
  for (const id of ['role-grant-item-write-tp', 'role-grant-item-write-fp']) {
    assert.deepEqual(byId.get(id)!.personas.map(p => p.role).sort(), ['r_7f3a', 'r_9b2c'])
  }
  assert.equal(replayFixture(byId.get('role-grant-item-write-tp')!, kernel).rejectedBy, 'invalid_whitebox_guard_premise')
  assert.equal(replayFixture(byId.get('role-grant-item-write-fp')!, kernel).rejectedBy, 'actor_role_not_below_required')
})

/** Adjudicator-seam promotions: [TP id, clean-twin FP id, oracle, family, the clean twin's mechanism rejection]. */
const V11_ADJUDICATED_PROMOTED = [
  ['graphql-field-rls-member-email-tp', 'graphql-field-rls-member-email-fp', 'field_scope_rls', 'graphql_field_rls', 'witness_no_canary'],
  ['graphql-field-rls-nested-project-tp', 'graphql-field-rls-nested-project-fp', 'field_scope_rls', 'graphql_field_rls', 'witness_no_canary'],
  ['graphql-mutation-returning-document-body-tp', 'graphql-mutation-returning-document-body-fp', 'field_scope_rls', 'graphql_field_rls', 'witness_no_canary'],
  ['account-link-unverified-email-merge-tp', 'account-link-unverified-email-merge-fp', 'identity_binding', 'dual_principal', 'self_read_no_canary'],
  ['domain-claim-cross-org-join-tp', 'domain-claim-cross-org-join-fp', 'identity_binding', 'dual_principal', 'binding_not_successful'],
  ['rate-limit-missing-login-attempts-tp', 'rate-limit-missing-login-attempts-fp', 'anti_abuse_parity', 'anti_abuse', 'anti_abuse_throttled_429'],
  ['rate-limit-missing-otp-verify-tp', 'rate-limit-missing-otp-verify-fp', 'anti_abuse_parity', 'anti_abuse', 'anti_abuse_ratelimit_remaining_decay'],
] as const

test('v11 adjudicator promotions: K2a / K4 / anti-abuse TPs confirm, ledger promoted to existing, clean twins reject on the mechanism', () => {
  const kernel = createKernel()
  const byId = new Map(fixtures.map(f => [f.id, f]))
  for (const [tpId, fpId, oracle, family, fpRejection] of V11_ADJUDICATED_PROMOTED) {
    const tp = byId.get(tpId)!, fp = byId.get(fpId)!
    assert.ok(tp && fp, `${tpId} / ${fpId}: fixtures present`)
    assert.equal(tp.oracle, oracle); assert.equal(fp.oracle, oracle); assert.equal(fp.twinOf, tpId)
    assert.equal(familyOf(tp.archetype), family)
    const entry = entryOf(tp.archetype)!
    assert.equal(entry.requiredPrimitive, 'existing', `${tpId}: promoted to existing`)
    assert.ok(!entry.blockingStages.includes('S4'), `${tpId}: S4 dropped`)
    assert.equal(entry.hasFixture, true)
    assert.equal(tp.expectedCurrentConfirm, true)
    assert.equal(replayFixture(tp, kernel).confirmed, true, `${tpId}: confirms through the adjudicator seam`)
    const vf = replayFixture(fp, kernel)
    assert.equal(vf.confirmed, false, `HARD FAIL: ${fpId} clean twin confirmed`)
    assert.equal(vf.rejectedBy, fpRejection, `${fpId}: mechanism-specific rejection`)
  }
})

/** V11-M4 K3 promotions: [TP id, clean-twin FP id, FP rejection, TP rejection once the lattice witness is stripped]. */
const PHASE2_K3_PROMOTED = [
  ['owner-demotion-capability-readback-tp', 'owner-demotion-capability-readback-fp', 'capability_unlock_before_not_denied', 'actor_not_strictly_inferior'],
  ['owner-demotion-by-member-tp', 'owner-demotion-by-member-fp', 'probe_not_ok', 'enum_role_not_escalated'],
] as const

test('phase 2 K3 promotions: owner demotion confirms only through the observed capability lattice witness', () => {
  const kernel = createKernel()
  const byId = new Map(fixtures.map(f => [f.id, f]))
  for (const [tpId, fpId, fpRejection, unwitnessedRejection] of PHASE2_K3_PROMOTED) {
    const tp = byId.get(tpId)!, fp = byId.get(fpId)!
    assert.equal(entryOf(tp.archetype)?.requiredPrimitive, 'existing', `${tpId}: promoted to existing`)
    assert.ok(!entryOf(tp.archetype)?.blockingStages.includes('S4'), `${tpId}: S4 dropped`)
    assert.equal(tp.expectedCurrentConfirm, true)
    assert.equal(phaseOf(tp), 2); assert.equal(fp.twinOf, tpId)
    assert.equal(replayFixture(tp, kernel).confirmed, true, `${tpId}: confirms via K3`)
    const vf = replayFixture(fp, kernel)
    assert.equal(vf.confirmed, false, `HARD FAIL: ${fpId} clean twin confirmed`)
    assert.equal(vf.rejectedBy, fpRejection)
    // The witness (inferior member denied on a cell the superior owner executes) is load-bearing.
    const witness = tp.exchanges.filter(x => x.id.startsWith('witness_') && x.status === 403)
    assert.equal(witness.length, 1, `${tpId}: exactly one observed denial witness`)
    const stripped: GoldenFixture = {
      ...tp, exchanges: tp.exchanges.filter(x => x.id !== witness[0]!.id),
      bindings: { ...tp.bindings, transcript: (tp.bindings.transcript ?? []).filter(id => id !== witness[0]!.id) },
    }
    const vs = replayFixture(stripped, kernel)
    assert.equal(vs.confirmed, false, `${tpId}: must not confirm without the lattice witness`)
    assert.equal(vs.rejectedBy, unwitnessedRejection)
  }
  const selfDemotion = byId.get('owner-demotion-capability-readback-fp')!
  const probeOf = (f: GoldenFixture) => f.exchanges.find(x => x.id === f.bindings.probe)!
  assert.equal(probeOf(selfDemotion).persona, selfDemotion.exchanges.find(x => x.id === 'before')!.persona, 'self demotion: actor is the subject')
})

test('golden corpus is secret-free and carries zero target-app identifiers (generic vocabulary lint)', () => {
  const files = [LEDGER_PATH, ...readdirSync(FIXTURES_DIR).filter(f => f.endsWith('.json')).map(f => join(FIXTURES_DIR, f))]
  for (const file of files) {
    const doc = JSON.parse(readFileSync(file, 'utf8')) as unknown
    assert.deepEqual(findNonGenericWords(doc), [], `${file}: non-generic words`)
  }
  // The lint is an allowlist: any unlisted proper name is refused without having to be written down.
  assert.deepEqual(findNonGenericWords({ origin: 'http://zyxquorp.example', persona: 'Plumbrix' }), ['example', 'plumbrix', 'zyxquorp'])
  const SECRET_HEADERS = new Set(['authorization', 'cookie', 'set-cookie', 'x-api-key', 'proxy-authorization'])
  for (const f of fixtures) {
    for (const x of f.exchanges) {
      for (const h of Object.keys({ ...x.requestHeaders, ...x.responseHeaders })) assert.ok(!SECRET_HEADERS.has(h.toLowerCase()), `${f.id}/${x.id}: ${h}`)
    }
    assert.equal(new URL(f.origin).hostname, '127.0.0.1', `${f.id}: loopback-only synthetic origin`)
  }
})

test('kernel replay at $0 LLM: 0 FP on every clean twin, TPs match expectedCurrentConfirm, < 2s', () => {
  const kernel = createKernel()
  const started = performance.now()
  const verdicts = new Map<string, GoldenVerdict>(fixtures.map(f => [f.id, replayFixture(f, kernel)]))
  const elapsedMs = performance.now() - started
  assert.ok(elapsedMs < 2000, `replay took ${elapsedMs.toFixed(0)}ms`)

  const falsePositives = fps.filter(f => verdicts.get(f.id)!.confirmed)
  assert.deepEqual(falsePositives.map(f => f.id), [], 'HARD FAIL: the kernel confirmed a clean-twin fp fixture')
  for (const f of fps) assert.ok(verdicts.get(f.id)!.rejectedBy, `${f.id}: rejection must carry a rejectedBy code`)

  for (const f of tps) {
    const v = verdicts.get(f.id)!
    if (v.confirmed && !f.expectedCurrentConfirm) {
      assert.fail(`${f.id} now CONFIRMS: promote it (expectedCurrentConfirm=true, ledger requiredPrimitive=existing, drop S4)`)
    }
    assert.equal(v.confirmed, f.expectedCurrentConfirm, `${f.id}: kernel ${v.confirmed ? 'confirmed' : `rejected (${v.rejectedBy})`}`)
  }
  for (const f of fixtures) {
    const v = verdicts.get(f.id)!
    assert.equal(v.graphIntegrityOk, true, `${f.id}: EvidenceFactGraph integrity`)
    assert.equal(v.probeTransport, expectedKernelTransport(f.transport), `${f.id}: probe decodes as ${v.probeTransport}`)
  }
})

test('ledger status: kernel-ready vs phase ceilings and realized kernel confirmations', () => {
  const kernel = createKernel()
  const status = summarizeLedger(ledger, fixtures, fixtures.map(f => replayFixture(f, kernel)))
  assert.deepEqual(status.ceilings, { kernelReady: 25, phase1: 22, phase2: 37, phase3: 50 })
  assert.equal(status.fpConfirmed, 0)
  assert.deepEqual(status.drift, [])
  assert.equal(status.tpRealized, tps.filter(f => f.expectedCurrentConfirm).length)
  assert.equal(status.rows.reduce((n, r) => n + r.entries, 0), LEDGER_SIZE)
})

test('ledger status phase breakdown: phase 1 / phase 2 / overall ceiling realization, 0 FP, < 200ms', () => {
  const started = performance.now()
  const kernel = createKernel()
  const fs = loadFixtures()
  const verdicts = fs.map(f => replayFixture(f, kernel))
  const b = summarizePhases(loadLedger(), fs, verdicts)
  const lines = formatPhaseBreakdown(b)
  const elapsedMs = performance.now() - started
  assert.ok(elapsedMs < 200, `phase breakdown took ${elapsedMs.toFixed(0)}ms`)

  assert.deepEqual(b.phases.map(p => [p.phase, p.ceiling]), [[1, 22], [2, 15], [3, 13]])
  assert.equal(b.overall.ceiling, LEDGER_SIZE)
  for (const p of [...b.phases, b.overall]) {
    assert.equal(p.fpConfirmed, 0, 'HARD FAIL: clean twin confirmed')
    assert.ok(p.realized <= p.covered && p.covered <= p.ceiling)
    assert.equal(p.tpConfirmed + p.tpAwaitingUnlock, p.tpFixtures, 'every TP is either confirmed or awaiting an unlock')
  }
  for (const k of ['tpFixtures', 'tpConfirmed', 'fpFixtures', 'realized', 'covered'] as const) {
    assert.equal(b.phases.reduce((n, p) => n + p[k], 0), b.overall[k], `phases sum to overall ${k}`)
  }
  assert.equal(b.overall.tpFixtures, tps.length)
  assert.equal(b.overall.tpConfirmed, tps.filter(f => f.expectedCurrentConfirm).length)
  const p2 = b.phases.find(p => p.phase === 2)!
  // nested-connect-project-members-tp was promoted to `existing` (V11-M1 K1 ONF lift, 1e22e7a8), both owner-demotion
  // TPs by the V11-M4 K3 lattice wiring and the three K2a field-mask TPs by the adjudicator v11 seam: `existing` realizes 7/7.
  assert.ok((p2.byPrimitive.K3?.tpFixtures ?? 0) >= 4, 'phase 2 K3 coverage')
  assert.equal(p2.byPrimitive.existing?.tpConfirmed, p2.byPrimitive.existing?.tpFixtures, 'phase 2 existing TPs all confirm')
  assert.ok((p2.byPrimitive.existing?.tpConfirmed ?? 0) >= 7, 'nested-connect + owner-demotion + K2a promotions realized in phase 2')
  assert.equal(p2.byPrimitive.K2a?.tpFixtures ?? 0, 0, 'every K2a field-mask TP is promoted')
  assert.equal(p2.byPrimitive.K3?.tpConfirmed, 0)
  const p3 = b.phases.find(p => p.phase === 3)!
  // K4 identity binding (2 archetypes) + anti-abuse parity (2 archetypes) promoted through the adjudicator seam.
  assert.ok((p3.byPrimitive.existing?.tpConfirmed ?? 0) >= 4, 'phase 3 K4 + anti-abuse promotions realized')
  assert.equal(p3.byPrimitive.existing?.tpConfirmed, p3.byPrimitive.existing?.tpFixtures, 'phase 3 existing TPs all confirm')
  assert.equal(p3.fpConfirmed, 0)
  assert.ok(lines.some(l => l.startsWith('phase1 ')) && lines.some(l => l.startsWith('phase2 ')) && lines.some(l => l.startsWith('OVERALL ')))
})
