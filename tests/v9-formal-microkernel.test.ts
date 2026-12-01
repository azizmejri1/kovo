// @kernel
/**
 * V9-C1 formal confirmation microkernel (`src/server/kernel/invariants/`).
 *
 * Pure behavioral assertions (zero source-text assertions) for the four orthogonal invariant primitives and the unified
 * `evaluateKernelInvariants` entry point:
 *   1. Baseline-differential disclosure: structural singular/plural metadata envelopes, key-set & entropy diff, and the
 *      positive non-reflected foreign-tenant verdict.
 *   2. Before/after state-transition witness: independent post-mutation readback with a verified delta, zero-delta and
 *      self-referential rejection, and the `state_transition_binding` ablation witness.
 *   3. Credential provenance: control legitimacy (mutated/synthetic/unauthenticated rejected), pre- vs. post-revocation
 *      credential continuity, DAG-minted vs. persona-login credential lineage.
 *   4. Crypto / trust-boundary forgery: host-record HMAC integrity, Layer-1 `derived_crypto_binding`, and 1-hop
 *      signature-bearing terminal provenance.
 * Each invariant has confirming (TP) and fail-closed (FP) cases; delegating legacy exports stay identical functions.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import * as compiler from '../src/server/causal-proof-compiler.ts'
import * as composite from '../src/server/composite-receipt.ts'
import type { CausalEdgeBinding, HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import * as conversionGuards from '../src/server/kernel/support/conversion-guards.ts'
import type { StalePrivilegeGuardParams } from '../src/server/kernel/support/stale-privilege-guard.ts'
import {
  CROSS_TENANT_DISCLOSURE_UNPROVEN_REASON,
  ZERO_DELTA_READBACK_REASON,
  classifyControlCredentialLegitimacy,
  collectMintedCapabilities,
  diffDisclosureKeySets,
  evaluateBaselineDisclosureInvariant,
  evaluateCredentialProvenanceInvariant,
  evaluateCryptoForgeryInvariant,
  evaluateKernelInvariants,
  evaluateStateWitnessInvariant,
  hasSignatureCarrier,
  isCredentiallessEntry,
  isDagMintedCredential,
  isDistinctCrossRouteExportReadback,
  isReadOnlyDirectoryOrMetadataImpact,
  isSignatureCarrierKey,
  signHostRecord,
  verifyDerivedCryptoBindingWitness,
  verifyHostRecordSignature,
  verifyReadOnlyStateTransitionGuard,
  verifyStateTransitionWitness,
  type BaselineDisclosureInput,
  type SignatureProvenanceGuardParams,
  type StateTransitionWitnessParams,
  type StateWitnessInput,
} from '../src/server/kernel/invariants/index.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import '../src/server/terminal-oracle-registry.ts'

type E = HostTranscriptEntry
const ORIGIN = 'https://api.v9fm.example.test'
const KEY = 'v9-formal-microkernel-test-signing-key-0123456789abcdef'

interface Opts {
  actor?: string | null
  tenant?: string | null
  json?: unknown
  body?: string
  headers?: Record<string, string>
  requestJson?: unknown
  ts?: number
  extra?: Partial<E>
}
function ex(id: string, arm: ImpactStep['arm'], method: string, status: number, pathAndQuery: string, o: Opts = {}): E {
  const actor = o.actor === undefined ? 'member_a' : o.actor
  const ts = o.ts ?? 1_000
  const body = o.body ?? (o.json !== undefined ? JSON.stringify(o.json) : '')
  const step: ImpactStep = {
    id, arm, method, status, route: pathAndQuery.split('?')[0] ?? '/', pathAndQuery,
    actor: { handle: actor, role: actor ? 'member' : null, tenant: actor ? (o.tenant === undefined ? 'org_a' : o.tenant) : null, auth: actor ? 'bearer' : 'unknown', sameSite: null },
    ...(o.json !== undefined ? { json: o.json } : {}), body, ...(o.requestJson !== undefined ? { requestJson: o.requestJson } : {}),
    requestHeaders: { ...(actor ? { authorization: `Bearer v9fm-${actor}-gen1` } : {}), ...(o.headers ?? {}) },
    responseHeaders: { 'content-type': 'application/json' },
  }
  const base: E = { exchangeId: id, seq: ts, origin: ORIGIN, timestampMs: ts, cleanSession: true, step, actorPersona: actor, ...(o.extra ?? {}) }
  return { ...base, hostSignature: signHostRecord(base, KEY) }
}
const byId = (...es: E[]): Map<string, E> => new Map(es.map(e => [e.exchangeId, e]))

// ============================================================================
// 0. Delegation: legacy exports are the SAME functions (100% API compatibility)
// ============================================================================

test('@kernel V9-C1 delegation: legacy kernel exports are identical to the invariant microkernel functions', () => {
  assert.equal(compiler.isReadOnlyDirectoryOrMetadataImpact, isReadOnlyDirectoryOrMetadataImpact)
  assert.equal(compiler.verifyReadOnlyStateTransitionGuard, verifyReadOnlyStateTransitionGuard)
  assert.equal(composite.signHostRecord, signHostRecord)
  assert.equal(composite.verifyHostRecordSignature, verifyHostRecordSignature)
  assert.equal(conversionGuards.isDistinctCrossRouteExportReadback, isDistinctCrossRouteExportReadback)
})

// ============================================================================
// 1. Baseline-differential disclosure
// ============================================================================

const META = { id: 'doc_7731', title: 'Roadmap', folder: 'planning' }

test('@kernel V9-C1 baseline disclosure: singular wrappers are derived from plural content-container listings (doc <-> docs)', () => {
  const get = (json: unknown, path = '/api/v1/docs/doc_7731') => ex('t', 'probe', 'GET', 200, path, { json })
  for (const [plural, singular] of [['docs', 'doc'], ['documents', 'document'], ['files', 'file'], ['items', 'item'], ['projects', 'project']] as const) {
    assert.equal(isReadOnlyDirectoryOrMetadataImpact(get({ [singular]: META })), true, `{ ${singular}: metadata } is a singular metadata envelope`)
    assert.equal(isReadOnlyDirectoryOrMetadataImpact(get({ [plural]: [META, { ...META, id: 'doc_7732' }] })), true, `{ ${plural}: [metadata] } is a plural listing`)
    assert.equal(isReadOnlyDirectoryOrMetadataImpact(get({ [singular]: 'raw document text' })), false, `{ ${singular}: <scalar> } is payload, not an envelope`)
    assert.equal(isReadOnlyDirectoryOrMetadataImpact(get({ [singular]: [META] })), false, `{ ${singular}: [..] } is a malformed singular envelope`)
    assert.equal(isReadOnlyDirectoryOrMetadataImpact(get({ [singular]: { ...META, content: 'q3 board deck' } })), false, `{ ${singular}: { content } } is substantive`)
  }
  // Non-container singular nouns are never auto-derived envelopes (no allowlist growth by accident).
  for (const noun of ['user', 'member', 'team', 'invoice']) {
    assert.equal(isReadOnlyDirectoryOrMetadataImpact(get({ [noun]: { id: 'x_1', name: 'Ada' } }, '/api/v1/things/x_1')), false, `{ ${noun}: {...} } is not a derived envelope`)
  }
})

test('@kernel V9-C1 baseline disclosure: structural key-set & non-catalog entropy diff separates catalog envelopes from substantive fields', () => {
  const baseline = { doc: { id: 'doc_1', title: 'Own roadmap', folder: 'planning' } }
  const catalogOnly = diffDisclosureKeySets({ doc: { id: 'doc_2', title: 'Other', folder: 'x', tags: ['a'], owner_id: 'u_9' } }, [baseline])
  assert.deepEqual([...catalogOnly.novelKeys].sort(), ['doc.owner_id', 'doc.tags'])
  assert.deepEqual(catalogOnly.novelSubstantiveKeys, [])
  assert.equal(catalogOnly.novelHighEntropyValues, 0)
  assert.equal(catalogOnly.substantive, false, 'novel catalog/metadata keys are low-entropy envelope keys')

  const secretField = diffDisclosureKeySets({ doc: { id: 'doc_2', title: 'Other', apiKey: 'k' } }, [baseline])
  assert.deepEqual(secretField.novelSubstantiveKeys, ['doc.apikey'])
  assert.equal(secretField.substantive, true)

  const opaque = 'Zq8Lr2Xv9Tn4Wm7Kc1Pb6Hd3Jf5Gs0Ya'
  const novelEntropy = diffDisclosureKeySets({ doc: { id: 'doc_2', blob: opaque } }, [{ doc: { id: 'doc_1', blob: 'own' } }])
  assert.deepEqual(novelEntropy.novelSubstantiveKeys, [], 'doc.blob exists in the baseline key set')
  assert.equal(novelEntropy.novelHighEntropyValues, 1, 'a novel high-entropy non-catalog value is substantive')
  assert.equal(novelEntropy.substantive, true)
  assert.equal(diffDisclosureKeySets({ doc: { id: 'doc_2', blob: opaque } }, [{ doc: { id: 'doc_1', blob: opaque } }]).substantive, false, 'a value already in the own baseline is not novel')
  assert.equal(diffDisclosureKeySets({ doc: { id: 'doc_2', title: opaque } }, [baseline]).novelHighEntropyValues, 0, 'catalog keys never count as entropy disclosure')
})

function disclosureInput(termEx: E | undefined, o: Partial<BaselineDisclosureInput> = {}): BaselineDisclosureInput {
  return { termEx, attackerTenants: new Set(['org_a']), isStub: false, hasBody: true, upstreamEntries: [], hasPostMutation: false, hasVerifiedMultiHopTermEdge: true, ...o }
}

test('@kernel V9-C1 baseline disclosure TP: non-reflected foreign-tenant substantive record confirms beyond the own-tenant baseline', () => {
  const own = ex('own', 'probe', 'GET', 200, '/api/v1/invoices/inv_1', { json: { id: 'inv_1', tenantId: 'org_a', amountCents: 100, apiKey: 'own-key' } })
  const term = ex('term', 'probe', 'GET', 200, '/api/v1/invoices/inv_9', { ts: 2_000, json: { id: 'inv_9', tenantId: 'org_b', amountCents: 9900, apiKey: 'Zq8Lr2Xv9Tn4Wm7Kc1Pb6Hd3Jf5Gs0Ya' } })
  const v = evaluateBaselineDisclosureInvariant(disclosureInput(term, { upstreamEntries: [own] }))
  assert.equal(v.invariant, 'baseline_disclosure')
  assert.equal(v.holds, true)
  assert.equal(v.reason, null)
  assert.equal(v.hasForeignTenantData, true)
  assert.equal(v.ownTenantOnly, false)
  assert.equal(v.readOnlyMetadataImpact, false)
  assert.equal(v.keySetDiff.substantive, true, 'novel high-entropy secret value beyond the own-tenant baseline')
})

test('@kernel V9-C1 baseline disclosure FP: own-tenant-only, reflected-tenant, and metadata-envelope terminals never hold', () => {
  const ownOnly = ex('t1', 'probe', 'GET', 200, '/api/v1/invoices/inv_1', { json: { id: 'inv_1', tenantId: 'org_a', amountCents: 100 } })
  const a = evaluateBaselineDisclosureInvariant(disclosureInput(ownOnly))
  assert.equal(a.holds, false)
  assert.equal(a.ownTenantOnly, true)
  assert.equal(a.reason, CROSS_TENANT_DISCLOSURE_UNPROVEN_REASON)

  const reflected = ex('t2', 'probe', 'GET', 200, '/api/v1/orgs/org_b/settings?tenant=org_b', { json: { tenantId: 'org_b', theme: 'dark' } })
  const b = evaluateBaselineDisclosureInvariant(disclosureInput(reflected))
  assert.equal(b.holds, false, 'a tenant marker echoed from the request URL is reflection, not disclosure')
  assert.equal(b.reflectedTenantOnly, true)

  const envelope = ex('t3', 'probe', 'GET', 200, '/api/v1/docs/doc_7731', { json: { doc: META } })
  const c = evaluateBaselineDisclosureInvariant(disclosureInput(envelope))
  assert.equal(c.holds, false)
  assert.equal(c.readOnlyMetadataImpact, true, 'singular metadata envelope is metadata exposure only')
  assert.equal(c.keySetDiff.substantive, false)

  const stub = evaluateBaselineDisclosureInvariant(disclosureInput(ex('t4', 'probe', 'GET', 200, '/api/v1/invoices/inv_9', { json: { id: 'inv_9', tenantId: 'org_b', amountCents: 1 } }), { isStub: true }))
  assert.equal(stub.holds, false, 'a job/handle stub never proves disclosure')
  assert.equal(evaluateBaselineDisclosureInvariant(disclosureInput(undefined)).holds, false, 'no terminal exchange and no persisted mutation fails closed')
  assert.equal(evaluateBaselineDisclosureInvariant(disclosureInput(undefined, { hasPostMutation: true })).holds, true, 'a verified persisted mutation readback satisfies the invariant')
})

// ============================================================================
// 2. Before/after state-transition witness
// ============================================================================

function witnessInput(termEx: E | undefined, entries: E[], rbIds: string[], o: Partial<StateWitnessInput<E>> = {}): StateWitnessInput<E> {
  return {
    postChainReadbackIds: rbIds, termEx, entriesById: byId(...entries), isCrossTenantCls: false, isOwnTenantOnly: () => false,
    hasEntryBody: e => Boolean(e.step.body), isStubEntry: () => false, ...o,
  }
}

test('@kernel V9-C1 state witness TP: independent post-mutation readback with a verified persisted delta holds', () => {
  const pre = ex('pre', 'probe', 'GET', 200, '/api/v1/projects/prj_1', { ts: 1_000, json: { id: 'prj_1', visibility: 'private' } })
  const term = ex('term', 'probe', 'PATCH', 200, '/api/v1/projects/prj_1', { ts: 2_000, actor: 'viewer_a', requestJson: { visibility: 'public' }, json: { ok: true } })
  const rb = ex('rb', 'probe', 'GET', 200, '/api/v1/projects/prj_1', { ts: 3_000, json: { id: 'prj_1', visibility: 'public' } })
  const v = evaluateStateWitnessInvariant(witnessInput(term, [pre, term, rb], ['rb']))
  assert.equal(v.invariant, 'state_witness')
  assert.equal(v.holds, true)
  assert.equal(v.postMutRb?.exchangeId, 'rb')
  assert.equal(v.rejectedZeroDelta, false)
  assert.equal(v.reason, null)
})

test('@kernel V9-C1 state witness FP: zero-delta, self-referential, pre-terminal, stub, and state-read terminals never witness a mutation', () => {
  const pre = ex('pre', 'probe', 'GET', 200, '/api/v1/projects/prj_1', { ts: 1_000, json: { id: 'prj_1', visibility: 'private' } })
  const term = ex('term', 'probe', 'PATCH', 200, '/api/v1/projects/prj_1', { ts: 2_000, requestJson: { visibility: 'public' }, json: { ok: true } })
  const same = ex('rb-same', 'probe', 'GET', 200, '/api/v1/projects/prj_1', { ts: 3_000, json: { id: 'prj_1', visibility: 'private' } })
  const early = ex('rb-early', 'probe', 'GET', 200, '/api/v1/projects/prj_1', { ts: 1_500, json: { id: 'prj_1', visibility: 'public' } })
  const zero = evaluateStateWitnessInvariant(witnessInput(term, [pre, term, same], ['rb-same']))
  assert.equal(zero.holds, false)
  assert.equal(zero.rejectedZeroDelta, true)
  assert.equal(zero.reason, ZERO_DELTA_READBACK_REASON)
  assert.equal(evaluateStateWitnessInvariant(witnessInput(term, [pre, term], ['term'])).holds, false, 'the terminal exchange is never its own readback')
  assert.equal(evaluateStateWitnessInvariant(witnessInput(term, [pre, term, early], ['rb-early'])).holds, false, 'a readback preceding the terminal is not post-mutation')
  const rb = ex('rb', 'probe', 'GET', 200, '/api/v1/projects/prj_1', { ts: 3_000, json: { id: 'prj_1', visibility: 'public' } })
  assert.equal(evaluateStateWitnessInvariant(witnessInput(term, [pre, term, rb], ['rb'], { isStubEntry: () => true })).holds, false, 'a stub readback is not a witness')
  assert.equal(evaluateStateWitnessInvariant(witnessInput(term, [pre, term, rb], ['rb'], { terminalIsStateRead: true })).holds, false, 'state-read terminals carry no mutation witness')
  assert.equal(evaluateStateWitnessInvariant(witnessInput(term, [pre, term, rb], ['rb'], { isCrossTenantCls: true, isOwnTenantOnly: () => true })).holds, false, 'own-tenant-only readback never witnesses a cross-tenant mutation')
})

const STB: Extract<CausalEdgeBinding, { kind: 'state_transition_binding' }> = { kind: 'state_transition_binding', fromHopId: 'h1', toHopId: 'h2', entityId: 'doc_42', ablationExchangeIds: ['abl'] }
function stParams(entries: E[], o: Partial<StateTransitionWitnessParams> = {}): StateTransitionWitnessParams {
  return {
    edge: STB, fromHop: { hopId: 'h1', exchangeIds: ['mut'] }, toHop: { hopId: 'h2', exchangeIds: ['use'] }, termHopId: 'h2',
    entriesById: byId(...entries), dagDerivedCaps: new Set(), actorOf: e => e.actorPersona ?? e.step.actor.handle ?? null,
    probeTenantOf: () => 'org_a', resolveCapActor: () => null, isLoginCap: () => false,
    sameCredIdentity: (a, b) => (a.actorPersona ?? null) === (b.actorPersona ?? null), sameAccount: () => false,
    normRouteFam: p => (p ?? '').split('?')[0]!.replace(/\/doc_\d+/g, '/:id'), ...o,
  }
}

test('@kernel V9-C1 state-transition witness: mutation -> dependent use with a clean pre-mutation denied ablation verifies; defective ablations fail closed', () => {
  const abl = ex('abl', 'control', 'GET', 403, '/api/v1/docs/doc_42/share', { ts: 500, json: { error: 'forbidden' }, extra: { entityId: 'doc_42' } })
  const mut = ex('mut', 'probe', 'PATCH', 200, '/api/v1/docs/doc_42', { ts: 1_000, requestJson: { share: 'public' }, json: { id: 'doc_42', share: 'public' }, extra: { entityId: 'doc_42' } })
  const use = ex('use', 'probe', 'GET', 200, '/api/v1/docs/doc_42/share', { ts: 2_000, json: { id: 'doc_42', url: '/s/x' }, extra: { entityId: 'doc_42' } })
  const ok = verifyStateTransitionWitness(stParams([abl, mut, use]))
  assert.equal(ok.ok, true, ok.reason)
  assert.equal(ok.ok && ok.evidence.ablationExchangeId, 'abl')

  const reuse = verifyStateTransitionWitness(stParams([abl, mut, use], { edge: { ...STB, ablationExchangeIds: ['use'] } }))
  assert.equal(reuse.ok, false)
  assert.match(reuse.reason, /hop_exchange_reuse/)
  const granted = ex('abl', 'control', 'GET', 200, '/api/v1/docs/doc_42/share', { ts: 500, json: { id: 'doc_42' }, extra: { entityId: 'doc_42' } })
  assert.equal(verifyStateTransitionWitness(stParams([granted, mut, use])).ok, false, 'a 2xx ablation proves no dependency')
  const dirty = ex('abl', 'control', 'GET', 403, '/api/v1/docs/doc_42/share', { ts: 500, json: { error: 'forbidden' }, extra: { entityId: 'doc_42', cleanSession: false } })
  assert.equal(verifyStateTransitionWitness(stParams([dirty, mut, use])).ok, false, 'a dirty-session ablation is never clean')
  const foreignActor = ex('abl', 'control', 'GET', 403, '/api/v1/docs/doc_42/share', { ts: 500, actor: 'other_b', json: { error: 'forbidden' }, extra: { entityId: 'doc_42' } })
  assert.equal(verifyStateTransitionWitness(stParams([foreignActor, mut, use])).ok, false, 'an ablation by a different credential is not a paired control')
  const siblingRead = ex('mut', 'probe', 'GET', 200, '/api/v1/docs/doc_42/history', { ts: 1_000, json: { id: 'doc_42' }, extra: { entityId: 'doc_42' } })
  const siblingRes = verifyStateTransitionWitness(stParams([abl, siblingRead, use]))
  assert.equal(siblingRes.ok, false, 'read-only GET -> GET cannot establish a state transition')
  assert.match(siblingRes.reason, /requires a state-mutating fromHop/)
  const parentOpen = ex('mut', 'probe', 'GET', 200, '/api/v1/docs/doc_42', { ts: 1_000, json: { id: 'doc_42' }, extra: { entityId: 'doc_42' } })
  assert.equal(verifyStateTransitionWitness(stParams([abl, parentOpen, use])).ok, true, 'strict parent-resource open GET /r/:id -> GET /r/:id/<sub> with a pre-open ablation is the documented exception')
  assert.equal(verifyStateTransitionWitness(stParams([abl, mut, use], { edge: { ...STB, ablationExchangeIds: [] } })).ok, false, 'no ablation control cited')
})

test('@kernel V9-C1 readback independence: a distinct cross-route export readback is an undeclared downstream hop', () => {
  const term = ex('x-term', 'probe', 'POST', 200, '/api/v1/projects/prj_1/transfer', { json: { ok: true } })
  assert.equal(isDistinctCrossRouteExportReadback(ex('x-rb', 'probe', 'GET', 200, '/api/v1/repos/repo_1/downloads/main.zip', { body: 'PK' }), term), true)
  assert.equal(isDistinctCrossRouteExportReadback(ex('x-rb2', 'probe', 'GET', 200, '/api/v1/projects/prj_1/export', { body: 'a,b' }), term), false, 'same resource family')
  assert.equal(isDistinctCrossRouteExportReadback(term, term), false, 'terminal is never its own readback')
})

// ============================================================================
// 3. Credential provenance
// ============================================================================

function credParams(term: E, o: Partial<StalePrivilegeGuardParams<E>> & { entries?: E[] } = {}): StalePrivilegeGuardParams<E> {
  const entries = [term, ...(o.entries ?? [])]
  return {
    normCls: 'stale_privilege_use', temporalOracleConfirmed: false, termEx: term, terminalCtrl: undefined, preChainControlIds: [], postChainReadbackIds: [],
    chainExchangeIds: [term.exchangeId], entriesById: byId(...entries), hasForeignTenantData: true, foreignPersistedMutation: false,
    termMintedCred: false, isStub: false, sameCred: (a, b) => (a.actorPersona ?? null) === (b.actorPersona ?? null), ...o,
  }
}

test('@kernel V9-C1 credential provenance: control legitimacy rejects mutated / synthetic / unauthenticated controls', () => {
  const term = ex('c-term', 'probe', 'GET', 200, '/api/v1/billing/invoices/inv_9', { json: { id: 'inv_9', tenantId: 'org_b', amountCents: 9900 } })
  const sameCred = (a: E, b: E) => (a.actorPersona ?? null) === (b.actorPersona ?? null)
  const synthetic = ex('c-syn', 'control', 'GET', 403, '/api/v1/billing/invoices/inv_9', { headers: { authorization: 'Bearer kovo-synth-invalid-0001' } })
  const mutated = ex('c-mut', 'control', 'GET', 403, '/api/v1/billing/invoices/inv_9', { extra: { wireCredentialProvenance: { authMutated: true, authenticated: true } as E['wireCredentialProvenance'] } })
  const anon = ex('c-anon', 'control', 'GET', 401, '/api/v1/billing/invoices/inv_9', { actor: null })
  const clean = ex('c-clean', 'control', 'GET', 403, '/api/v1/billing/invoices/inv_9')
  assert.equal(classifyControlCredentialLegitimacy(synthetic, term, sameCred), 'mutated_or_synthetic_credential')
  assert.equal(classifyControlCredentialLegitimacy(mutated, term, sameCred), 'mutated_or_synthetic_credential')
  assert.equal(classifyControlCredentialLegitimacy(anon, term, sameCred), 'unauthenticated_control')
  assert.equal(classifyControlCredentialLegitimacy(clean, term, sameCred), 'legitimate')
  assert.equal(classifyControlCredentialLegitimacy(undefined, term, sameCred), 'absent')

  const fp = evaluateCredentialProvenanceInvariant(credParams(term, { terminalCtrl: synthetic, preChainControlIds: ['c-syn'], entries: [synthetic] }))
  assert.equal(fp.invariant, 'credential_provenance')
  assert.equal(fp.holds, false)
  assert.match(fp.reason ?? '', /control_credential_mutated/)
  assert.equal(fp.controlLegitimacy, 'mutated_or_synthetic_credential')

  const tp = evaluateCredentialProvenanceInvariant(credParams(term, { terminalCtrl: clean, preChainControlIds: ['c-clean', 'c-syn'], entries: [clean, synthetic] }))
  assert.equal(tp.holds, true, String(tp.reason))
  assert.equal(tp.controlLegitimacy, 'legitimate')
})

test('@kernel V9-C1 credential provenance: pre- vs. post-revocation wire credential continuity', () => {
  const rev = ex('r-rev', 'probe', 'POST', 200, '/api/v1/sessions/revoke', { ts: 1_000, json: { revoked: true } })
  const same = ex('r-same', 'probe', 'GET', 200, '/api/v1/billing/invoices/inv_9', { ts: 2_000, json: { id: 'inv_9', tenantId: 'org_b', amountCents: 9900 } })
  const fresh = ex('r-fresh', 'probe', 'GET', 200, '/api/v1/billing/invoices/inv_9', { ts: 2_000, headers: { authorization: 'Bearer v9fm-member_a-gen7' }, json: { id: 'inv_9', tenantId: 'org_b', amountCents: 9900 } })
  assert.equal(evaluateCredentialProvenanceInvariant(credParams(same, { chainExchangeIds: ['r-rev', 'r-same'], entries: [rev] })).holds, true, 'the revoked credential itself was replayed')
  const regen = evaluateCredentialProvenanceInvariant(credParams(fresh, { chainExchangeIds: ['r-rev', 'r-fresh'], entries: [rev] }))
  assert.equal(regen.holds, false)
  assert.match(regen.reason ?? '', /credential_regenerated_after_revocation/)
})

test('@kernel V9-C1 credential provenance: DAG-minted vs. persona-login credential lineage and credential-less provenance', () => {
  const cap = 'cap:hop_1:v9fm_minted_session', login = 'cap:login:member_a'
  const mint = ex('m-mint', 'probe', 'POST', 200, '/api/v1/invites/redeem', { json: { accessToken: 'tok' }, extra: { emittedCapabilities: [cap], cryptoAttestations: [{ derivedFromCapabilityId: cap, derivedCapabilityId: 'cap:derived:x', alg: 'hmac-sha256', artifactDigest: 'a'.repeat(64), timestampMs: 1 }] } })
  const minted = collectMintedCapabilities([mint])
  assert.deepEqual([...minted].sort(), ['cap:derived:x', cap])
  const term = (actor: string, extra: Partial<E> = {}) => ex('m-term', 'probe', 'GET', 200, '/api/v1/admin/audit', { actor, json: { entries: [] }, extra })
  const notLogin = (c: string) => c === login
  assert.equal(isDagMintedCredential(term(cap), cap, minted, notLogin), true, 'terminal uses an upstream DAG-minted capability')
  assert.equal(isDagMintedCredential(term(login), login, new Set([login]), notLogin), false, 'a persona login capability is never DAG-minted elevation')
  assert.equal(isDagMintedCredential(term('cap:other'), 'cap:other', minted, notLogin), false, 'capability minted outside the verified DAG')
  assert.equal(isDagMintedCredential(term('member_a'), 'member_a', minted, notLogin), false, 'plain persona credential')
  const derivedTerm = term('cap:z', { cryptoAttestations: [{ derivedFromCapabilityId: cap, derivedCapabilityId: 'cap:z', alg: 'hmac-sha256', artifactDigest: 'b'.repeat(64), timestampMs: 2 }] })
  assert.equal(isDagMintedCredential(derivedTerm, 'cap:z', minted, notLogin), true, 'host-attested derivation from an upstream-minted capability')

  assert.equal(isCredentiallessEntry(ex('anon', 'probe', 'GET', 200, '/public', { actor: null })), true)
  assert.equal(isCredentiallessEntry(ex('anon-cookie', 'probe', 'GET', 200, '/public', { actor: null, headers: { cookie: 'sid=abc' } })), false, 'a credential header is wire provenance')
  assert.equal(isCredentiallessEntry(ex('named', 'probe', 'GET', 200, '/public')), false)
})

// ============================================================================
// 4. Crypto / trust-boundary forgery
// ============================================================================

test('@kernel V9-C1 crypto forgery: host-record HMAC integrity is canonical, constant-time, and fail-closed', () => {
  const e = ex('s-1', 'probe', 'GET', 200, '/api/v1/x', { json: { a: 1 } })
  assert.equal(verifyHostRecordSignature(e, KEY), true)
  assert.equal(verifyHostRecordSignature(e, `${KEY}-other`), false, 'wrong key')
  assert.equal(verifyHostRecordSignature({ ...e, timestampMs: e.timestampMs! + 1 }, KEY), false, 'tampered record')
  assert.equal(verifyHostRecordSignature({ ...e, hostSignature: 'not-hex' }, KEY), false, 'malformed signature')
  assert.equal(verifyHostRecordSignature({ ...e, hostSignature: undefined }, KEY), false, 'absent signature')
  const { hostSignature: _sig, ...unsigned } = e
  assert.equal(signHostRecord(unsigned, KEY), e.hostSignature, 'hostSignature is excluded from the canonical encoding')
})

test('@kernel V9-C1 crypto forgery: Layer-1 derived_crypto_binding requires a monotonic host attestation from an emitted source', () => {
  const edge: Extract<CausalEdgeBinding, { kind: 'derived_crypto_binding' }> = { kind: 'derived_crypto_binding', fromHopId: 'h1', toHopId: 'h2', sourceCapabilityId: 'cap:h1:key', alg: 'hmac-sha256' }
  const att = (o: Record<string, unknown> = {}) => ({ derivedFromCapabilityId: 'cap:h1:key', alg: 'HMAC-SHA256', artifactDigest: 'c'.repeat(64), timestampMs: 1_500, ...o })
  const to = (a: ReturnType<typeof att>, ts = 2_000) => ex('dc-to', 'probe', 'POST', 200, '/webhooks/inbound', { ts, extra: { cryptoAttestations: [a as never] } })
  const sources = [{ sourceId: 'dc-src', timestampMs: 1_000 }]
  const ok = verifyDerivedCryptoBindingWitness(edge, 'h1', 'h2', sources, [to(att())])
  assert.equal(ok.ok, true)
  assert.equal(ok.ok && ok.evidence.sourceId, 'dc-src')
  const outOfOrder = verifyDerivedCryptoBindingWitness(edge, 'h1', 'h2', sources, [to(att({ timestampMs: 500 }))])
  assert.deepEqual(outOfOrder, { ok: false, reason: 'derived_crypto_binding violated monotonic ordering.' })
  assert.equal(verifyDerivedCryptoBindingWitness(edge, 'h1', 'h2', [], [to(att())]).ok, false, 'source capability never emitted')
  assert.equal(verifyDerivedCryptoBindingWitness(edge, 'h1', 'h2', sources, [to(att({ alg: 'md5' }))]).ok, false, 'algorithm mismatch')
  assert.equal(verifyDerivedCryptoBindingWitness(edge, 'h1', 'h2', sources, [to(att({ artifactDigest: 'zz' }))]).ok, false, 'malformed artifact digest')
  assert.equal(verifyDerivedCryptoBindingWitness(edge, 'h1', 'h2', sources, [to(att({ derivedFromCapabilityId: 'cap:other' }))]).ok, false, 'attestation from another capability')
})

function sigParams(termEx: E, o: Partial<SignatureProvenanceGuardParams> = {}): SignatureProvenanceGuardParams {
  return { normCls: 'webhook_forgery', hopCount: 1, verifiedEdgeCount: 0, singleHopProofOk: false, termEx, terminalCtrl: undefined, preChainControlIds: [], entriesById: byId(termEx), hasTermDerivedCrypto: false, ...o }
}

test('@kernel V9-C1 crypto forgery: 1-hop signature-bearing terminals fail closed without in-DAG provenance', () => {
  const forged = ex('w-term', 'probe', 'POST', 200, '/webhooks/payments', { headers: { 'x-signature': 'sha256=deadbeef' }, requestJson: { event: 'paid' }, json: { ok: true } })
  const fp = evaluateCryptoForgeryInvariant(sigParams(forged))
  assert.equal(fp.invariant, 'crypto_forgery')
  assert.equal(fp.holds, false)
  assert.match(fp.reason ?? '', /^forged_signature_unproven_secret_provenance/)
  assert.equal(fp.signatureCarrier, true)
  assert.equal(evaluateCryptoForgeryInvariant(sigParams(forged, { hopCount: 2 })).holds, true, 'multi-hop chains carry their own edge provenance')
  assert.equal(evaluateCryptoForgeryInvariant(sigParams(forged, { hasTermDerivedCrypto: true })).holds, true, 'host-attested derived_crypto_binding proves provenance')
  assert.equal(evaluateCryptoForgeryInvariant(sigParams(forged, { singleHopProofOk: true })).holds, true)

  const signedRead = ex('u-term', 'probe', 'GET', 200, '/files/f_1?expires=99&sig=abcd1234', { json: { id: 'f_1' } })
  const denied = ex('u-ctl', 'control', 'GET', 403, '/files/f_1?expires=99&sig=zzzz9999')
  const read = evaluateCryptoForgeryInvariant(sigParams(signedRead, { normCls: 'bola', terminalCtrl: denied, entriesById: byId(signedRead, denied) }))
  assert.equal(read.holds, false)
  assert.match(read.reason ?? '', /^signed_url_unproven_capability_provenance/)

  const mac = ex('m-term', 'probe', 'POST', 200, '/devices', { requestJson: { mac_address: '00:1a:2b:3c:4d:5e' }, json: { ok: true } })
  assert.equal(evaluateCryptoForgeryInvariant(sigParams(mac, { normCls: 'bola' })).holds, true, 'hardware MAC-address fields are not cryptographic carriers')
  assert.equal(isSignatureCarrierKey('mac_address'), false)
  assert.equal(isSignatureCarrierKey('stripe-signature'), true)
  assert.equal(hasSignatureCarrier(mac), false)
})

// ============================================================================
// 5. Unified entry point
// ============================================================================

test('@kernel V9-C1 evaluateKernelInvariants: evaluates exactly the supplied invariants and reports the first violation in canonical order', () => {
  const empty = evaluateKernelInvariants({})
  assert.deepEqual(empty.outcomes, [])
  assert.equal(empty.firstViolation, null)

  const forged = ex('k-term', 'probe', 'POST', 200, '/webhooks/payments', { headers: { 'x-signature': 'sha256=deadbeef' }, json: { ok: true } })
  const syn = ex('k-syn', 'control', 'POST', 403, '/webhooks/payments', { headers: { authorization: 'Bearer kovo-synth-invalid-0002' } })
  const pre = ex('k-pre', 'probe', 'GET', 200, '/api/v1/projects/prj_1', { ts: 500, json: { visibility: 'private' } })
  const rb = ex('k-rb', 'probe', 'GET', 200, '/api/v1/projects/prj_1', { ts: 3_000, json: { visibility: 'public' } })
  const all = evaluateKernelInvariants({
    baselineDisclosure: disclosureInput(ex('k-doc', 'probe', 'GET', 200, '/api/v1/docs/doc_1', { json: { doc: META } })),
    stateWitness: witnessInput(forged, [pre, forged, rb], ['k-rb']),
    credentialProvenance: credParams(forged, { terminalCtrl: syn, preChainControlIds: ['k-syn'], entries: [syn] }),
    cryptoForgery: sigParams(forged),
  })
  assert.deepEqual(all.outcomes.map(o => [o.invariant, o.holds]), [['crypto_forgery', false], ['credential_provenance', false], ['state_witness', true], ['baseline_disclosure', false]])
  assert.equal(all.firstViolation?.invariant, 'crypto_forgery')
  assert.equal(all.firstViolation?.reason, all.cryptoForgery?.reason)
  assert.equal(all.stateWitness?.postMutRb?.exchangeId, 'k-rb')
  assert.equal(all.baselineDisclosure?.readOnlyMetadataImpact, true)

  const credOnly = evaluateKernelInvariants({ credentialProvenance: credParams(forged, { terminalCtrl: syn, preChainControlIds: ['k-syn'], entries: [syn] }) })
  assert.equal(credOnly.firstViolation?.invariant, 'credential_provenance')
  assert.equal(credOnly.cryptoForgery, undefined)
  const holding = evaluateKernelInvariants({ cryptoForgery: sigParams(forged, { hopCount: 2 }), stateWitness: witnessInput(forged, [pre, forged, rb], ['k-rb']) })
  assert.equal(holding.firstViolation, null)
  assert.equal(holding.outcomes.length, 2)
})

// ============================================================================
// 6. R3-05 xhigh adversarial bug-hunt regressions (s07-01, s07-02)
// ============================================================================

test('@kernel xhigh s07-01: state-witness fails closed when termEx is undefined, non-2xx, or lacks a finite timestamp; refused mutation + victim read never confirms', () => {
  const prj = '/api/v1/projects/prj_1'
  const early = ex('rb-early', 'probe', 'GET', 200, prj, { ts: 1_500, json: { id: 'prj_1', visibility: 'public' } })
  const vUndef = evaluateStateWitnessInvariant(witnessInput(undefined, [early], ['rb-early']))
  assert.equal(vUndef.holds, false, 'unanchored readback with undefined termEx must fail closed')
  assert.match(vUndef.reason ?? '', /terminal_probe_not_succeeded/)

  const refused = ex('t403', 'probe', 'PATCH', 403, prj, { actor: 'attacker', ts: 2_000, requestJson: { visibility: 'public' }, json: { error: 'forbidden' } })
  assert.equal(evaluateStateWitnessInvariant(witnessInput(refused, [refused, early], ['rb-early'])).holds, false, 'non-2xx termEx cannot anchor readback')
  const noTs = { ...ex('t200-nots', 'probe', 'PATCH', 200, prj, { ts: 2_000 }), timestampMs: undefined }
  assert.equal(evaluateStateWitnessInvariant(witnessInput(noTs, [noTs, early], ['rb-early'])).holds, false, 'termEx without finite timestampMs cannot anchor readback')

  const c403 = ex('c403', 'control', 'GET', 403, prj, { actor: 'attacker', ts: 1_000, json: { error: 'forbidden' } })
  const rb = ex('rb-owner', 'probe', 'GET', 200, prj, { actor: 'owner_b', tenant: 'org_b', ts: 3_000, json: { id: 'prj_1', org_id: 'org_b', visibility: 'public' } })
  const sign = (e: E): E => ({ ...e, hostSignature: signHostRecord(e, KEY) })
  const res = composite.verifyCompositeReceipt({
    chainId: 'xhigh-s07-01-refused-mut',
    terminalVulnClass: 'privilege_escalation',
    hops: [{ hopId: 'hop_1', surface: 'http', target: { origin: ORIGIN, method: 'PATCH', pathAndQuery: prj }, exchangeIds: ['t403'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Attempted visibility change', producedCapabilities: [], consumedCapabilities: [] }],
    causalEdges: [],
    terminalImpact: { terminalHopId: 'hop_1', claimedImpact: 'Attempted visibility change on project.', summary: 'Attempted visibility change on project.', preChainControlExchangeIds: ['c403'], postChainReadbackExchangeIds: ['rb-owner'] },
    replayMode: 'fresh_clean_replay',
  }, { entries: [c403, refused, rb].map(sign) }, { signingKey: KEY, attackerPersonas: ['attacker'] })
  assert.equal(res.confirmed, false, `refused mutation + owner readback must not confirm (${res.reason})`)
})

test('@kernel xhigh s07-02: out-of-DAG cryptoAttestation never bypasses 1-hop signature-provenance guard', () => {
  const ownAtt = { derivedFromCapabilityId: 'cap:own_whsec', alg: 'hmac-sha256', artifactDigest: 'c'.repeat(64), timestampMs: 999 }
  const forged = ex('w-att', 'probe', 'POST', 200, '/webhooks/payments', {
    headers: { 'x-signature': 'sha256=deadbeef' }, requestJson: { event: 'paid' }, json: { ok: true },
    extra: { cryptoAttestations: [ownAtt] },
  })
  const v = evaluateCryptoForgeryInvariant(sigParams(forged))
  assert.equal(v.holds, false, 'out-of-DAG attestation without dagMintedCaps must fail closed')
  assert.match(v.reason ?? '', /^forged_signature_unproven_secret_provenance/)
  assert.equal(evaluateCryptoForgeryInvariant(sigParams(forged, { dagMintedCaps: new Set(['cap:other']) })).holds, false, 'non-matching dagMintedCaps must fail closed')
  assert.equal(evaluateCryptoForgeryInvariant(sigParams(forged, { dagMintedCaps: new Set(['cap:own_whsec']) })).holds, true, 'in-DAG minted capability satisfies provenance')
})

// ============================================================================
// 7. R3-05 Review #34 (independent different-family) bypass-variant regressions
// ============================================================================

test('@kernel R3-05 #34 s07-01 decoy anchor: a refused direct mutation is never laundered by a decoy 2xx anchor on another resource; exact-resource anchors and bracketed baselines still hold', () => {
  const prj = '/api/v1/projects/prj_1'
  const c403 = ex('d-c403', 'control', 'GET', 403, prj, { actor: 'attacker', ts: 1_000, json: { error: 'forbidden' } })
  const refused = ex('d-t403', 'probe', 'PATCH', 403, prj, { actor: 'attacker', ts: 2_000, requestJson: { visibility: 'public' }, json: { error: 'forbidden' } })
  const star = ex('d-star', 'probe', 'POST', 200, `${prj}/stars`, { actor: 'attacker', ts: 2_100, json: { starred: true, project_id: 'prj_1' } })
  const ownPatch = ex('d-own', 'probe', 'PATCH', 200, '/api/v1/projects/prj_own7', { actor: 'attacker', ts: 2_100, requestJson: { visibility: 'public' }, json: { id: 'prj_own7', visibility: 'public' } })
  const rb = ex('d-rb', 'control', 'GET', 200, prj, { actor: 'owner_b', tenant: 'org_b', ts: 3_000, json: { id: 'prj_1', org_id: 'org_b', visibility: 'public' } })

  // Invariant level: decoy anchors (sibling sub-action or unrelated own resource) cannot witness the refused mutation's resource.
  for (const decoy of [star, ownPatch]) {
    const v = evaluateStateWitnessInvariant(witnessInput(decoy, [c403, refused, decoy, rb], ['d-rb']))
    assert.equal(v.holds, false, `decoy anchor ${decoy.exchangeId} must not witness a refused-mutation readback`)
    assert.equal(v.postMutRb, undefined)
  }
  // An exact-resource 2xx mutation (e.g. a method-override bypass after the refused attempt) is a direct witness.
  const bypass = ex('d-bypass', 'probe', 'PATCH', 200, prj, { actor: 'attacker', ts: 2_100, requestJson: { visibility: 'public' }, json: { id: 'prj_1', visibility: 'public' } })
  assert.equal(evaluateStateWitnessInvariant(witnessInput(bypass, [c403, refused, bypass, rb], ['d-rb'])).holds, true, 'exact-resource 2xx anchor still witnesses its readback')
  // A host-observed pre-probe baseline delta (private -> public) brackets the readback even with a decoy anchor.
  const base = ex('d-rb0', 'control', 'GET', 200, prj, { actor: 'owner_b', tenant: 'org_b', ts: 500, json: { id: 'prj_1', org_id: 'org_b', visibility: 'private' } })
  assert.equal(evaluateStateWitnessInvariant(witnessInput(star, [base, c403, refused, star, rb], ['d-rb'])).holds, true, 'bracketing baseline delta keeps the readback attributable')
  // A refused CONTROL (the standard pre-mutation denied control) never contaminates the readback.
  const deniedCtrl = ex('d-ctl-patch', 'control', 'PATCH', 403, prj, { actor: 'attacker', ts: 1_500, json: { error: 'forbidden' } })
  assert.equal(evaluateStateWitnessInvariant(witnessInput(star, [deniedCtrl, star, rb], ['d-rb'])).holds, true, 'refused control arms are not refused probe mutations')

  // Composite level: implicit and explicit decoy terminal anchors both fail closed at terminal_impact.
  const sign = (e: E): E => ({ ...e, hostSignature: signHostRecord(e, KEY) })
  for (const explicit of [false, true]) {
    const res = composite.verifyCompositeReceipt({
      chainId: `r305-34-decoy-${explicit ? 'explicit' : 'implicit'}`,
      terminalVulnClass: 'privilege_escalation',
      hops: [{ hopId: 'hop_1', surface: 'http', target: { origin: ORIGIN, method: 'POST', pathAndQuery: `${prj}/stars` }, exchangeIds: ['d-t403', 'd-star'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Attempted visibility change', producedCapabilities: [], consumedCapabilities: [] }],
      causalEdges: [],
      terminalImpact: { terminalHopId: 'hop_1', ...(explicit ? { terminalExchangeId: 'd-star' } : {}), claimedImpact: 'Project visibility changed by a non-member.', summary: 'Project visibility changed by a non-member.', preChainControlExchangeIds: ['d-c403'], postChainReadbackExchangeIds: ['d-rb'] },
      replayMode: 'fresh_clean_replay',
    }, { entries: [c403, refused, star, rb].map(sign) }, { signingKey: KEY, attackerPersonas: ['attacker'] })
    assert.equal(res.confirmed, false, `decoy anchor (explicit=${explicit}) must not confirm (${res.reason})`)
    assert.equal(res.failedStage, 'terminal_impact')
  }
})

test('@kernel R3-05 #34 s07-02: in-DAG attestation provenance fails closed on missing/non-finite attestation or terminal timestamps', () => {
  const forged = ex('w34-att', 'probe', 'POST', 200, '/webhooks/payments', {
    ts: 1_000, headers: { 'x-signature': 'sha256=deadbeef' }, requestJson: { event: 'paid' }, json: { ok: true },
    extra: { cryptoAttestations: [{ derivedFromCapabilityId: 'cap:hop_1:whsec', alg: 'hmac-sha256', artifactDigest: 'c'.repeat(64), timestampMs: 999 }] },
  })
  const minted = { dagMintedCaps: new Set(['cap:hop_1:whsec']) }
  assert.equal(evaluateCryptoForgeryInvariant(sigParams(forged, minted)).holds, true, 'timestamped in-DAG attestation before the request holds')
  const noTermTs = { ...forged, timestampMs: undefined }
  assert.equal(evaluateCryptoForgeryInvariant(sigParams(noTermTs, minted)).holds, false, 'terminal without a finite timestamp cannot prove derivation-before-request ordering')
  const nanTermTs = { ...forged, timestampMs: Number.NaN }
  assert.equal(evaluateCryptoForgeryInvariant(sigParams(nanTermTs, minted)).holds, false, 'NaN terminal timestamp fails closed')
  const noAttTs = { ...forged, cryptoAttestations: [{ derivedFromCapabilityId: 'cap:hop_1:whsec', alg: 'hmac-sha256', artifactDigest: 'c'.repeat(64) } as unknown as NonNullable<E['cryptoAttestations']>[number]] }
  assert.equal(evaluateCryptoForgeryInvariant(sigParams(noAttTs, minted)).holds, false, 'attestation without a timestamp fails closed')
  const lateAtt = { ...forged, cryptoAttestations: [{ derivedFromCapabilityId: 'cap:hop_1:whsec', alg: 'hmac-sha256', artifactDigest: 'c'.repeat(64), timestampMs: 1_001 }] }
  assert.equal(evaluateCryptoForgeryInvariant(sigParams(lateAtt, minted)).holds, false, 'attestation after the request fails closed')
})

test('@kernel R3-05 #34 s08-01 poll ordering: a worker-supplied poll tTriggerMs never admits a toHop record that precedes the verified fromHop trigger', () => {
  const corr = 'job_7f3a9c21e4b8'
  const sign = <T extends object>(r: T): T => ({ ...r, hostSignature: signHostRecord(r as E, KEY) })
  const trig = ex('p34-trig', 'probe', 'POST', 202, '/api/v1/imports', { actor: 'attacker', ts: 2_000, requestJson: { url: 'http://metadata.internal/latest/' }, json: { jobId: corr, status: 'queued' } })
  const chain = (termTs: number, poll: Pick<composite.HostAsyncPollRecord, 'tTriggerMs' | 'triggerExchangeId'>) => {
    const term = ex('p34-term', 'probe', 'GET', 200, `/api/v1/imports/${corr}/result`, { actor: 'attacker', ts: termTs, json: { jobId: corr, fetched: 'instance-id hostname local-ipv4' } })
    return composite.verifyCompositeReceipt({
      chainId: `r305-34-poll-${termTs}`, terminalVulnClass: 'ssrf',
      hops: [
        { hopId: 'hop_1', surface: 'http', target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/v1/imports' }, exchangeIds: [trig.exchangeId], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Queued import of an internal URL', producedCapabilities: [], consumedCapabilities: [] },
        { hopId: 'hop_2', surface: 'http', target: { origin: ORIGIN, method: 'GET', pathAndQuery: `/api/v1/imports/${corr}/result` }, exchangeIds: [term.exchangeId], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Fetched internal content via the import job', producedCapabilities: [], consumedCapabilities: [] },
      ],
      causalEdges: [{ kind: 'async_pivot_binding', fromHopId: 'hop_1', toHopId: 'hop_2', channel: 'poll_convergence', correlationId: corr, pollRecordId: 'poll_34' }],
      terminalImpact: { terminalHopId: 'hop_2', terminalExchangeId: term.exchangeId, claimedImpact: 'Server-side fetch of an internal URL returned instance data.', summary: 'Server-side fetch of an internal URL returned instance data.', preChainControlExchangeIds: [], postChainReadbackExchangeIds: [] },
      replayMode: 'fresh_clean_replay',
    }, { entries: [trig, term], asyncPollRecords: [sign({ id: 'poll_34', tObservedMs: 2_600, converged: true, entityId: corr, ...poll })] }, { signingKey: KEY, attackerPersonas: ['attacker'] })
  }
  const ok = chain(2_700, { tTriggerMs: 2_000, triggerExchangeId: trig.exchangeId })
  assert.equal(ok.confirmed, true, `poll-bound terminal after the trigger confirms (${ok.reason})`)
  const early = chain(1_500, { tTriggerMs: 0 })
  assert.equal(early.confirmed, false, `toHop record preceding the fromHop trigger must not bind via a worker-supplied tTriggerMs (${early.reason})`)
  assert.equal(early.failedStage, 'edge_binding')
  assert.match(early.reason, /has no correlated host record/)
})
