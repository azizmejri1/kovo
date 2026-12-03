// @kernel @fixes R4-H-5 R4-H-6
/**
 * Confirmation-kernel precision soundness fixes (stream fix-kernel-prec-v2).
 *
 * Pure behavioral assertions over host-signed transcripts (zero source-text assertions):
 *  1a. `pre_creation_nonexistence_404`: a 404 control that is not provably AFTER the in-chain creation
 *      of its entity proves nonexistence, not authorization denial (missing timestamps fail closed);
 *      untouched-sibling 404s need a prior host 2xx sighting; seeded-entity and post-creation 404s and
 *      every 401/403 control stay valid.
 *  1b. Same-credential own-workflow `{409,412,422}` preconditions are tagged
 *      `bindingMode: 'state_precondition'` and never count as access-control flips (economic
 *      conservation only); `self_owned_entity_lifecycle` rejects own-org create-then-use by the same
 *      credential while preserving foreign-creator BFLA, cross-tenant classes, minted credentials and
 *      post-creation denials.
 *  2b. Credential identity requires session-tenant parity; plain-text/CSV `key[,:=]value` tenant pairs
 *      of host-known tenants count as tenant markers (unknown values / prose never do).
 *  F9. Actor continuity: a non-root exec-arm hop may not switch to a pre-seeded persona outside the
 *      root-hop actor set unless a DAG-derived capability / verified value binding admits it.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type CompositeReceiptVerification,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import { augmentCompositeReceiptWithAutoDag, matchesBoundTerminalControl } from '../src/server/composite-autodag.ts'
import { evaluateCausalDag, evaluateOwnScopeTerminalGuard, extractTenantMarkers, type HostSignedRecord, type OwnScopeGuardParams } from '../src/server/v8-oracle-families.ts'
import { findEntityCreationExchange, isPreCreationNonexistenceControl, type HydratableEntry } from '../src/server/v8-oracle-hydrate.ts'
import { assertLegitimateControl } from '../src/server/proof-kernel/control-legitimacy.ts'
import { DEFAULT_ORACLE_SPEC_REGISTRY } from '../src/server/oracle-spec.ts'
import { assessAuthorizationImpact, type ImpactStep } from '../src/server/oracle-invariants.ts'
import '../src/server/terminal-oracle-registry.ts'

const ORIGIN = 'https://api.example.test'
const KEY = 'kpv2-kernel-precision-signing-key-0123456789abcdef'

interface PersonaSpec { handle: string; role: 'member' | 'viewer'; tenant: string; label: string }
const MEMBER_A: PersonaSpec = { handle: 'member_a', role: 'member', tenant: 'tenant-a', label: 'member (tenant-a)' }
const HELPER_A: PersonaSpec = { handle: 'helper_a', role: 'member', tenant: 'tenant-a', label: 'member (tenant-a)' }
const dualIn = (tenant: string): PersonaSpec => ({ handle: 'dual_member', role: 'member', tenant, label: 'member (org_a); member (org_b)' })

type EntryExtra = Partial<HostTranscriptEntry> & { responseHeaders?: Record<string, string>; noTimestamp?: boolean; body?: string }
let clock = 1_000
function entry(id: string, arm: ImpactStep['arm'], method: string, status: number, pathAndQuery: string, persona: PersonaSpec | null, json: unknown, extra: EntryExtra = {}): HostTranscriptEntry {
  clock += 100
  const { responseHeaders, noTimestamp, body, ...rest } = extra
  const step: ImpactStep = {
    id, arm, method, status, route: pathAndQuery.split('?')[0] ?? '/', pathAndQuery,
    actor: persona ? { handle: persona.handle, role: persona.role, tenant: persona.tenant, auth: 'bearer', sameSite: null } : { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
    ...(json !== undefined ? { json } : {}), body: body ?? JSON.stringify(json),
    requestHeaders: persona ? { authorization: `Bearer tok-${persona.handle}` } : {},
    responseHeaders: responseHeaders ?? { 'content-type': 'application/json' },
  }
  const base: HostTranscriptEntry = {
    exchangeId: id, seq: clock, origin: ORIGIN, ...(noTimestamp ? {} : { timestampMs: clock }), cleanSession: true, step,
    actorPersona: persona?.handle ?? null, actorRoleLabel: persona?.label ?? null, ...rest,
  }
  return { ...base, hostSignature: signHostRecord(base, KEY) }
}

type HopSpec = { hopId: string; ex: HostTranscriptEntry; entityId?: string; produced?: string[]; consumed?: string[] }
function receiptOf(chainId: string, cls: string, hops: HopSpec[], causalEdges: CompositeProofReceipt['causalEdges'], ctrlIds: string[]): CompositeProofReceipt {
  const term = hops[hops.length - 1]!
  return {
    chainId, terminalVulnClass: cls, replayMode: 'fresh_clean_replay', causalEdges,
    hops: hops.map(h => ({
      hopId: h.hopId, surface: 'http' as const, target: { origin: ORIGIN, method: h.ex.step.method, pathAndQuery: h.ex.step.pathAndQuery! },
      exchangeIds: [h.ex.exchangeId], oobEventIds: [], browserTraceIds: [], claimedDelta: `hop ${h.hopId}`,
      producedCapabilities: h.produced ?? [], consumedCapabilities: h.consumed ?? [], ...(h.entityId ? { entityId: h.entityId } : {}),
    })),
    terminalImpact: {
      terminalHopId: term.hopId, terminalExchangeId: term.ex.exchangeId,
      claimedImpact: 'Terminal hop mutates a resource beyond the attacker identity scope.', summary: 'Terminal hop mutates a resource beyond the attacker identity scope.',
      preChainControlExchangeIds: ctrlIds, postChainReadbackExchangeIds: [],
    },
  }
}
const verify = (r: CompositeProofReceipt, entries: HostTranscriptEntry[]): CompositeReceiptVerification => verifyCompositeReceipt(r, { entries }, { signingKey: KEY, autoDagAugmenter: augmentCompositeReceiptWithAutoDag })

// ---------------------------------------------------------------------------------------------
// Fix 1a — pre_creation_nonexistence_404
// ---------------------------------------------------------------------------------------------

/** Control (404 or other) on the predicted project id, the member's own creation hop, then the update. */
function predictedIdChain(ctlStatus: number, order: 'before' | 'after', extra: EntryExtra = {}) {
  const create = () => entry('pc-create', 'probe', 'POST', 201, '/api/v1/projects', MEMBER_A, { id: 'prj_48213', name: 'roadmap', visibility: 'private' })
  const ctl = () => entry('pc-ctl', 'control', 'PATCH', ctlStatus, '/api/v1/projects/prj_48213', MEMBER_A, { error: ctlStatus === 404 ? 'not_found' : 'forbidden' }, extra)
  const [first, second] = order === 'before' ? [ctl(), create()] : [create(), ctl()]
  const [c, cr] = order === 'before' ? [first, second] : [second, first]
  const upd = entry('pc-update', 'probe', 'PATCH', 200, '/api/v1/projects/prj_48213', MEMBER_A, { id: 'prj_48213', name: 'roadmap', visibility: 'public' })
  return { ctl: c, create: cr, upd, entries: [first, second, upd] }
}

test('@kernel 1a: a 404 control executed before the in-chain creation of its predicted entity id is rejected', () => {
  const { ctl, create, entries } = predictedIdChain(404, 'before')
  assert.equal(findEntityCreationExchange('prj_48213', entries)?.exchangeId, create.exchangeId)
  assert.equal(isPreCreationNonexistenceControl(ctl, 'prj_48213', entries), true)
  assert.equal(isPreCreationNonexistenceControl(ctl, undefined, entries), true, 'dynamic path ids are checked when no entityId is host-recorded')
})

test('@kernel 1a: missing timestamps fail closed for a 404 control on an in-chain created entity', () => {
  const { ctl, entries } = predictedIdChain(404, 'after', { noTimestamp: true })
  assert.equal(isPreCreationNonexistenceControl(ctl, 'prj_48213', entries), true)
})

test('@kernel 1a: post-creation 404 controls and 401/403 controls are untouched', () => {
  const post = predictedIdChain(404, 'after')
  assert.equal(isPreCreationNonexistenceControl(post.ctl, 'prj_48213', post.entries), false, 'post-creation 404 stays a valid control')
  for (const st of [401, 403]) {
    const pre = predictedIdChain(st, 'before')
    assert.equal(isPreCreationNonexistenceControl(pre.ctl, 'prj_48213', pre.entries), false, `${st} controls are never affected`)
  }
})

test('@kernel 1a: seeded entities (no in-chain creation) keep genuine 404 tenant-isolation controls', () => {
  const ctl = entry('sd-ctl', 'control', 'GET', 404, '/api/v1/invoices/inv_7781', MEMBER_A, { error: 'not_found' })
  const join = entry('sd-join', 'probe', 'POST', 200, '/api/v1/invoices/inv_7781/share', MEMBER_A, { id: 'inv_7781', shared: true })
  const read = entry('sd-read', 'probe', 'GET', 200, '/api/v1/invoices/inv_7781', MEMBER_A, { id: 'inv_7781', amountCents: 125000 })
  const entries = [ctl, join, read]
  assert.equal(findEntityCreationExchange('inv_7781', entries), null, 'the id already in the request path (non-201) is not a creation')
  assert.equal(isPreCreationNonexistenceControl(ctl, 'inv_7781', entries), false)
})

test('@kernel 1a: untouched-sibling 404 controls require a prior host 2xx sighting of the sibling', () => {
  const sibCtl = (id: string) => entry(id, 'control', 'GET', 404, '/api/v1/invoices/inv_9001', MEMBER_A, { error: 'not_found' }, { entityId: 'inv_9001' })
  const noSight = sibCtl('sb-ctl-1')
  assert.equal(isPreCreationNonexistenceControl(noSight, 'inv_9001', [noSight], true), true, 'a sibling never seen in 2xx may simply not exist')
  const sighting = entry('sb-list', 'probe', 'GET', 200, '/api/v1/invoices', HELPER_A, { items: [{ id: 'inv_9001', amountCents: 500 }] })
  const sighted = sibCtl('sb-ctl-2')
  assert.equal(isPreCreationNonexistenceControl(sighted, 'inv_9001', [sighting, sighted], true), false, 'a host 2xx sighting proves the sibling existed')
  const later = entry('sb-list-late', 'probe', 'GET', 200, '/api/v1/invoices', HELPER_A, { items: [{ id: 'inv_9001' }] })
  assert.equal(isPreCreationNonexistenceControl(noSight, 'inv_9001', [noSight, later], true), true, 'a sighting AFTER the control does not count')
})

test('@kernel 1a: the auto-DAG terminal-control binder and the causal_dag ablation reject pre-creation 404s', () => {
  const ctx = (entries: HostTranscriptEntry[]) => ({ hasExplicitVerifiedTermEdge: true, entriesById: new Map(entries.map(e => [e.exchangeId, e])), attackerTenants: new Set<string>() })
  const pre = predictedIdChain(404, 'before'), post = predictedIdChain(404, 'after')
  assert.equal(matchesBoundTerminalControl(pre.ctl, pre.upd, ctx(pre.entries)), false)
  assert.equal(matchesBoundTerminalControl(post.ctl, post.upd, ctx(post.entries)), true)

  const rec = (id: string, partial: Partial<HostSignedRecord>): HostSignedRecord => ({ id, hostSignature: `sig-${id}-0123456789`, timestampMs: 1_000, method: 'GET', route: '/api/v1/records/rec-1', origin: ORIGIN, ...partial })
  const dag = (ablStatus: number, ablTs: number) => evaluateCausalDag({
    hops: [
      { hopId: 'h1', surface: 'http', record: rec('mut', { status: 201, method: 'POST', route: '/api/v1/grants', pathAndQuery: '/api/v1/grants', timestampMs: 1_000, json: { grant: 'grant-7f3a9c' }, body: '{"grant":"grant-7f3a9c"}' }) },
      { hopId: 'h2', surface: 'http', record: rec('read', { status: 200, timestampMs: 1_200, pathAndQuery: '/api/v1/records/rec-1?grant=grant-7f3a9c', json: { id: 'rec-1', grant: 'grant-7f3a9c', secretNote: 'payroll export' } }) },
    ],
    edges: [{ kind: 'state_transition_binding', fromHopId: 'h1', toHopId: 'h2', boundValue: 'grant-7f3a9c', ablationControl: rec('abl', { status: ablStatus, timestampMs: ablTs, pathAndQuery: '/api/v1/records/rec-1?grant=grant-7f3a9c' }) }],
    terminalHopId: 'h2',
  })
  assert.equal(dag(404, 950).reason, 'pre_creation_nonexistence_404')
  assert.notEqual(dag(404, 1_100).reason, 'pre_creation_nonexistence_404')
  assert.notEqual(dag(403, 950).reason, 'pre_creation_nonexistence_404')
})

test('@kernel 1a: end-to-end, a predicted-id 404 control no longer confirms the own create-then-update chain', () => {
  const run = (order: 'before' | 'after') => {
    const { ctl, create, upd, entries } = predictedIdChain(404, order)
    const r = receiptOf(`kpv2-1a-${order}`, 'broken_access_control', [{ hopId: 'hop_1', ex: create }, { hopId: 'hop_2', ex: upd }], [], [ctl.exchangeId]) // value binding is host-inferred from the minted id
    return verify(r, entries)
  }
  const pre = run('before')
  assert.equal(pre.verifiedEdges.some(e => e.verified), true, pre.reason)
  assert.equal(pre.confirmed, false, pre.reason)
  assert.equal(pre.failedStage, 'terminal_impact', pre.reason)
  assert.ok(pre.missingEvidence?.includes('clean_denied_control_401_403_404'), pre.reason)
})

// ---------------------------------------------------------------------------------------------
// Fix 1b — state_precondition + self_owned_entity_lifecycle
// ---------------------------------------------------------------------------------------------

function preconditionChain(ablStatus: number, cls: string) {
  const ctl = entry('sp-ctl', 'control', 'POST', ablStatus, '/api/v1/orders/ord_55210/approve', MEMBER_A, ablStatus === 403 ? { error: 'forbidden' } : { error: 'conflict', message: 'order must be submitted first' }, { entityId: 'ord_55210', replayAttempt: 'ablation_control' })
  const submit = entry('sp-submit', 'probe', 'POST', 200, '/api/v1/orders/ord_55210/submit', MEMBER_A, { id: 'ord_55210', state: 'submitted' }, { entityId: 'ord_55210' })
  const approve = entry('sp-approve', 'probe', 'POST', 200, '/api/v1/orders/ord_55210/approve', MEMBER_A, { id: 'ord_55210', state: 'approved' }, { entityId: 'ord_55210' })
  const r = receiptOf(`kpv2-sp-${ablStatus}-${cls}`, cls, [{ hopId: 'hop_1', ex: submit, entityId: 'ord_55210' }, { hopId: 'hop_2', ex: approve, entityId: 'ord_55210' }],
    [{ kind: 'state_transition_binding', fromHopId: 'hop_1', toHopId: 'hop_2', entityId: 'ord_55210', ablationExchangeIds: [ctl.exchangeId] }], [ctl.exchangeId])
  return verify(r, [ctl, submit, approve])
}
const bindingModeOf = (res: CompositeReceiptVerification): unknown => res.verifiedEdges.find(e => e.kind === 'state_transition_binding')?.evidence?.bindingMode

test('@kernel 1b: a same-credential own-workflow 409/412/422 precondition is tagged state_precondition and never confirms an access-control flip', () => {
  for (const st of [409, 412, 422]) {
    for (const cls of ['broken_access_control', 'business_logic']) {
      const res = preconditionChain(st, cls)
      assert.equal(bindingModeOf(res), 'state_precondition', `${st}/${cls}: ${res.reason}`)
      assert.equal(res.confirmed, false, `${st}/${cls}: own-workflow precondition must not confirm (${res.reason})`)
      assert.equal(res.failedStage, 'terminal_impact', res.reason)
    }
  }
})

test('@kernel 1b: a 403 ablation is not a precondition and the authorization flip still confirms', () => {
  const res = preconditionChain(403, 'broken_access_control')
  assert.equal(bindingModeOf(res), undefined)
  assert.equal(res.confirmed, true, res.reason)
})

test('@kernel 1b: for v8_economic the state_precondition edge stays a verified causal edge (the conservation oracle decides)', () => {
  const res = preconditionChain(409, 'economic_conservation')
  const edge = res.verifiedEdges.find(e => e.kind === 'state_transition_binding')
  assert.equal(edge?.verified, true, res.reason)
  assert.equal(edge?.evidence?.bindingMode, 'state_precondition')
  assert.ok(!res.missingEvidence?.includes('clean_denied_control_401_403_404'), `economic verdicts are not decided by the access-control gate (${res.reason})`)
})

function ownedDocEntries(creator: PersonaSpec, opts: { postCreationDenial?: boolean } = {}) {
  const pre = entry('so-ctl', 'control', 'PATCH', 403, '/api/v1/docs/doc_77120', MEMBER_A, { error: 'forbidden' })
  const create = entry('so-create', 'probe', 'POST', 201, '/api/v1/docs', creator, { id: 'doc_77120', tenantId: 'tenant-a', status: 'draft' })
  const post = entry('so-ctl-post', 'control', 'PATCH', 403, '/api/v1/docs/doc_77120', MEMBER_A, { error: 'forbidden' })
  const term = entry('so-publish', 'probe', 'PATCH', 200, '/api/v1/docs/doc_77120', MEMBER_A, { id: 'doc_77120', tenantId: 'tenant-a', status: 'published' })
  return { term, ctl: opts.postCreationDenial ? post : pre, entries: opts.postCreationDenial ? [pre, create, post, term] : [pre, create, term] }
}
function guard(opts: { creator?: PersonaSpec; postCreationDenial?: boolean; termMintedCred?: boolean; isCrossTenantCls?: boolean } = {}): string | null {
  const { term, ctl, entries } = ownedDocEntries(opts.creator ?? MEMBER_A, opts)
  const p: OwnScopeGuardParams = {
    normCls: 'broken_access_control', contract: 'access_control', isPrivEscCls: false, isCrossTenantCls: opts.isCrossTenantCls ?? false,
    termEx: term, terminalCtrl: ctl, attackerTenants: new Set(['tenant-a']), ownTenantOnly: true, hasForeignTenantData: false, hasPostMutation: false, hasV8Oracle: false,
    isReadOnlyDir: false, hasTermDerivedCrypto: false, hasVerifiedTermStateTransition: false, hasVerifiedTermValueBinding: true, hopCount: 2,
    entriesById: new Map<string, HydratableEntry>(entries.map(e => [e.exchangeId, e])), termMintedCred: opts.termMintedCred ?? false,
  }
  return evaluateOwnScopeTerminalGuard(p)
}

test('@kernel 1b: self_owned_entity_lifecycle rejects own-org same-credential create-then-use without a post-creation denial', () => {
  assert.ok(guard()?.includes('self_owned_entity_lifecycle'), String(guard()))
})

test('@kernel 1b: self_owned_entity_lifecycle preserves foreign-creator BFLA, cross-tenant classes, minted credentials and post-creation denials', () => {
  for (const [label, msg] of [
    ['creator != attacker', guard({ creator: HELPER_A })],
    ['cross-tenant class', guard({ isCrossTenantCls: true })],
    ['DAG-minted terminal credential', guard({ termMintedCred: true })],
    ['post-creation 403 for the same credential', guard({ postCreationDenial: true })],
  ] as const) assert.ok(!msg?.includes('self_owned_entity_lifecycle'), `${label}: ${msg}`)
})

// ---------------------------------------------------------------------------------------------
// Fix 2b — session-tenant parity + CSV/text tenant markers
// ---------------------------------------------------------------------------------------------

function dualTenantChain(ctlTenant: string | null) {
  const persona = (t: string | null) => (t ? dualIn(t) : { ...dualIn('org_a'), tenant: '' })
  const tenantOf = (t: string | null): EntryExtra => (t ? { actorTenant: t } : {})
  const ctl = entry('dt-ctl', 'control', 'PATCH', 403, '/api/v1/settings/billing', persona(ctlTenant), { error: 'forbidden' }, tenantOf(ctlTenant))
  const cap = 'cap:hop_1:accept_receipt'
  const accept = entry('dt-accept', 'probe', 'POST', 200, '/api/v1/invites/inv_88/accept', persona(ctlTenant === null ? null : 'org_a'), { accepted: true, id: 'inv_88' }, { ...tenantOf(ctlTenant === null ? null : 'org_a'), emittedCapabilities: [cap] })
  const term = entry('dt-term', 'probe', 'PATCH', 200, '/api/v1/settings/billing', persona(ctlTenant === null ? null : 'org_a'), { plan: 'enterprise', updated: true }, { ...tenantOf(ctlTenant === null ? null : 'org_a'), consumedCapabilities: [cap] })
  const r = receiptOf(`kpv2-dt-${ctlTenant ?? 'none'}`, 'broken_access_control', [{ hopId: 'hop_1', ex: accept, produced: [cap] }, { hopId: 'hop_2', ex: term, consumed: [cap] }],
    [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: cap }], [ctl.exchangeId])
  return verify(r, [ctl, accept, term])
}

test('@kernel 2b: the same persona denied under a DIFFERENT host-recorded session tenant never pairs as the terminal credential', () => {
  const res = dualTenantChain('org_b')
  assert.equal(res.confirmed, false, res.reason)
  assert.ok(res.missingEvidence?.includes('clean_denied_control_401_403_404'), res.reason)
})

test('@kernel 2b: matching or absent session tenants keep the same-credential control pairing', () => {
  assert.equal(dualTenantChain('org_a').confirmed, true, dualTenantChain('org_a').reason)
  assert.equal(dualTenantChain(null).confirmed, true, dualTenantChain(null).reason)
})

test('@kernel 2b: extractTenantMarkers reads host-known tenants from CSV/text key[,:=]value pairs and ignores unknown values and prose', () => {
  const known = new Set(['org_a', 'org_b'])
  assert.deepEqual([...extractTenantMarkers(undefined, 'tenant,org_a\nrows,42', false, known)], ['org_a'])
  assert.deepEqual([...extractTenantMarkers(undefined, 'export ready\norg_id: org_b\n', false, known)], ['org_b'])
  assert.deepEqual([...extractTenantMarkers(undefined, 'tenant_id="org_a"; region=eu', false, known)], ['org_a'])
  assert.equal(extractTenantMarkers(undefined, 'tenant,org_zz', false, known).size, 0, 'unknown tenant values are never markers')
  assert.equal(extractTenantMarkers(undefined, 'The tenant org_a asked for a refund', false, known).size, 0, 'free prose is never a marker')
  assert.equal(extractTenantMarkers(undefined, 'note,org_a', false, known).size, 0, 'non-tenant keys are never markers')
  assert.equal(extractTenantMarkers(undefined, 'tenant,org_a').size, 0, 'without host-known tenants the text scan is inert')
  assert.deepEqual([...extractTenantMarkers({ tenantId: 'org_b' }, undefined, false, known)], ['org_b'], 'JSON extraction is unchanged')
})

// ---------------------------------------------------------------------------------------------
// Fix F9 — kernel actor continuity
// ---------------------------------------------------------------------------------------------

function personaSwapChain(viaCap: boolean, withVictimControl = false) {
  const cap = 'cap:hop_1:transfer_grant'
  const ctl = entry('f9-ctl', 'control', 'PATCH', 403, '/api/v1/projects/prj_31/settings', HELPER_A, { error: 'forbidden' }, { entityId: 'prj_31' })
  const victimCtl = entry('f9-victim', 'control', 'GET', 403, '/api/v1/projects/prj_31/settings', MEMBER_A, { error: 'forbidden' }, { entityId: 'prj_31' })
  const mut = entry('f9-mut', 'probe', 'POST', 200, '/api/v1/projects/prj_31/transfer', MEMBER_A, { id: 'prj_31', transferred: true }, { entityId: 'prj_31', ...(viaCap ? { emittedCapabilities: [cap] } : {}) })
  const term = entry('f9-term', 'probe', 'PATCH', 200, '/api/v1/projects/prj_31/settings', HELPER_A, { id: 'prj_31', visibility: 'public' }, { entityId: 'prj_31', ...(viaCap ? { consumedCapabilities: [cap] } : {}) })
  const edges: CompositeProofReceipt['causalEdges'] = viaCap
    ? [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: cap }]
    : [{ kind: 'state_transition_binding', fromHopId: 'hop_1', toHopId: 'hop_2', entityId: 'prj_31', ablationExchangeIds: [ctl.exchangeId] }]
  const r = receiptOf(`kpv2-f9-${viaCap}`, 'broken_access_control', [{ hopId: 'hop_1', ex: mut, entityId: 'prj_31', ...(viaCap ? { produced: [cap] } : {}) }, { hopId: 'hop_2', ex: term, entityId: 'prj_31', ...(viaCap ? { consumed: [cap] } : {}) }], edges, [ctl.exchangeId])
  if (withVictimControl) r.hops[0]!.exchangeIds.unshift(victimCtl.exchangeId)
  return verify(r, withVictimControl ? [ctl, victimCtl, mut, term] : [ctl, mut, term])
}

test('@kernel F9: a non-root exec-arm hop switching to a pre-seeded persona outside the root actor set is rejected', () => {
  const res = personaSwapChain(false)
  assert.equal(res.confirmed, false, res.reason)
  assert.equal(res.failedStage, 'attacker_provenance')
  assert.equal(res.rejectedBy, 'actor_continuity', res.reason)
})

test('@kernel F9: a cross-persona hop authenticated through a DAG-minted capability stays valid, and control arms are not exec-arm hops', () => {
  const viaCap = personaSwapChain(true)
  assert.equal(viaCap.confirmed, true, viaCap.reason)
  const withVictim = personaSwapChain(true, true)
  assert.notEqual(withVictim.rejectedBy, 'actor_continuity', withVictim.reason)
})

// ---------------------------------------------------------------------------------------------
// R3-05 Independent Cross-Family Review (google-gemini/gemini-4-neon) Hardening Pins
// ---------------------------------------------------------------------------------------------

test('@kernel R3-05 Neon F9: plain non-credential value_binding, root stuffing, multi-root smuggling, and non-root transitive leaks reject with actor_continuity', () => {
  // 1. Plain non-credential value_binding (exportId/projectId) must NOT allow pre-seeded persona swap
  const ctl = entry('n-f9-ctl', 'control', 'PATCH', 403, '/api/v1/projects/prj_99912345', HELPER_A, { error: 'forbidden' }, { entityId: 'prj_99912345' })
  const h1 = entry('n-f9-h1', 'probe', 'POST', 200, '/api/v1/projects/lookup', MEMBER_A, { projectId: 'prj_99912345', tenantId: 'tenant-a' })
  const h2 = entry('n-f9-h2', 'probe', 'PATCH', 200, '/api/v1/projects/prj_99912345', HELPER_A, { id: 'prj_99912345', visibility: 'public' }, { entityId: 'prj_99912345' })
  const rVal = receiptOf('neon-f9-valbind', 'broken_access_control', [{ hopId: 'hop_1', ex: h1 }, { hopId: 'hop_2', ex: h2 }], [], [ctl.exchangeId])
  const vVal = verify(rVal, [ctl, h1, h2])
  assert.equal(vVal.confirmed, false, vVal.reason)
  assert.equal(vVal.rejectedBy, 'actor_continuity', vVal.reason)

  // 2. Root-hop persona stuffing: adding a benign helper_a probe to hop_1 must NOT smuggle helper_a into rootActor
  const benignHelper = entry('n-f9-stuff', 'probe', 'GET', 200, '/api/v1/health', HELPER_A, { ok: true })
  const rStuff = receiptOf('neon-f9-stuff', 'broken_access_control', [{ hopId: 'hop_1', ex: h1 }, { hopId: 'hop_2', ex: h2 }], [], [ctl.exchangeId])
  rStuff.hops[0]!.exchangeIds.push(benignHelper.exchangeId)
  const vStuff = verify(rStuff, [ctl, h1, benignHelper, h2])
  assert.equal(vStuff.confirmed, false, vStuff.reason)
  assert.equal(vStuff.rejectedBy, 'actor_continuity', vStuff.reason)

  // 3. Non-root transitive leak: hop_2 uses a DAG cap as helper_a, hop_3 switches to helper_a WITHOUT a cap
  const cap = 'cap:hop_1:grant_99'
  const c3 = entry('n-f9-c3', 'control', 'PATCH', 403, '/api/v1/projects/prj_32/lock', HELPER_A, { error: 'forbidden' }, { entityId: 'prj_32' })
  const t1 = entry('n-f9-t1', 'probe', 'POST', 200, '/api/v1/projects/prj_32/grant', MEMBER_A, { id: 'prj_32' }, { entityId: 'prj_32', emittedCapabilities: [cap] })
  const t2 = entry('n-f9-t2', 'probe', 'POST', 200, '/api/v1/projects/prj_32/accept', HELPER_A, { id: 'prj_32', ok: true }, { entityId: 'prj_32', consumedCapabilities: [cap] })
  const t3 = entry('n-f9-t3', 'probe', 'PATCH', 200, '/api/v1/projects/prj_32/lock', HELPER_A, { id: 'prj_32', locked: true }, { entityId: 'prj_32' })
  const rTrans = receiptOf('neon-f9-trans', 'broken_access_control',
    [{ hopId: 'hop_1', ex: t1, produced: [cap], entityId: 'prj_32' }, { hopId: 'hop_2', ex: t2, consumed: [cap], entityId: 'prj_32' }, { hopId: 'hop_3', ex: t3, entityId: 'prj_32' }],
    [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: cap }, { kind: 'state_transition_binding', fromHopId: 'hop_2', toHopId: 'hop_3', entityId: 'prj_32', ablationExchangeIds: [c3.exchangeId] }],
    [c3.exchangeId])
  const vTrans = verify(rTrans, [c3, t1, t2, t3])
  assert.equal(vTrans.confirmed, false, vTrans.reason)
  assert.equal(vTrans.rejectedBy, 'actor_continuity', vTrans.reason)
})

test('@kernel R3-05 Neon 1b: hasExplicitVerifiedTermEdge excludes state_precondition, and foreign-entity 403 on fromHop cannot clear statePrecondition', () => {
  const foreignFrom403 = entry('n-sp-for', 'control', 'POST', 403, '/api/v1/orders/ord_FOREIGN/submit', MEMBER_A, { error: 'forbidden' }, { entityId: 'ord_FOREIGN' })
  const ctl409 = entry('n-sp-409', 'control', 'POST', 409, '/api/v1/orders/ord_66100/approve', MEMBER_A, { error: 'conflict' }, { entityId: 'ord_66100', replayAttempt: 'ablation_control' })
  const submit = entry('n-sp-sub', 'probe', 'POST', 200, '/api/v1/orders/ord_66100/submit', MEMBER_A, { id: 'ord_66100', state: 'submitted' }, { entityId: 'ord_66100' })
  const approve = entry('n-sp-app', 'probe', 'POST', 200, '/api/v1/orders/ord_66100/approve', MEMBER_A, undefined, { entityId: 'ord_66100', body: 'approved ok', responseHeaders: { 'content-type': 'text/plain' } })
  const r = receiptOf('neon-sp-plain', 'cross_tenant_export', [{ hopId: 'hop_1', ex: submit, entityId: 'ord_66100' }, { hopId: 'hop_2', ex: approve, entityId: 'ord_66100' }],
    [{ kind: 'state_transition_binding', fromHopId: 'hop_1', toHopId: 'hop_2', entityId: 'ord_66100', ablationExchangeIds: [ctl409.exchangeId] }], [ctl409.exchangeId])
  const res = verify(r, [foreignFrom403, ctl409, submit, approve])
  assert.equal(bindingModeOf(res), 'state_precondition', res.reason)
  assert.equal(res.confirmed, false, res.reason)
})

test('@kernel R3-05 Neon 1a: search query echo, untimestamped creator, PUT 200 upsert, cross-origin 2xx, 3-hop causal_dag, control-legitimacy and oracle-invariants reject pre-creation 404s', () => {
  // Search query echo & cross-origin 2xx must not defeat findEntityCreationExchange
  const searchEcho = entry('n-1a-q', 'control', 'GET', 200, '/api/v1/projects?q=prj_55101', MEMBER_A, { query: 'prj_55101', items: [] })
  const otherOrigin = entry('n-1a-xo', 'probe', 'GET', 200, '/api/v1/projects/prj_55101', MEMBER_A, { id: 'prj_55101' }, { origin: 'https://other.example.test' })
  const ctl = entry('n-1a-ctl', 'control', 'PATCH', 404, '/api/v1/projects/prj_55101', MEMBER_A, { error: 'not_found' })
  const create = entry('n-1a-cr', 'probe', 'POST', 201, '/api/v1/projects', MEMBER_A, { id: 'prj_55101' })
  assert.equal(findEntityCreationExchange('PRJ_55101', [searchEcho, otherOrigin, ctl, create], ORIGIN)?.exchangeId, create.exchangeId)
  assert.equal(isPreCreationNonexistenceControl(ctl, 'prj_55101', [searchEcho, otherOrigin, ctl, create]), true)

  // Untimestamped creator fails closed even when a later timestamped PATCH 200 exists
  const crNoTs = entry('n-1a-nots', 'probe', 'POST', 201, '/api/v1/projects', MEMBER_A, { id: 'prj_55102' }, { noTimestamp: true })
  const ctl2 = entry('n-1a-ctl2', 'control', 'PATCH', 404, '/api/v1/projects/prj_55102', MEMBER_A, { error: 'not_found' })
  const upd2 = entry('n-1a-upd2', 'probe', 'PATCH', 200, '/api/v1/projects/prj_55102', MEMBER_A, { id: 'prj_55102', visibility: 'public' })
  assert.equal(isPreCreationNonexistenceControl(ctl2, 'prj_55102', [crNoTs, ctl2, upd2]), true)

  // PUT 200 upsert-create before PATCH 200 is recognized as creation, while 1-hop seeded PUT 200 is not
  const putCtl = entry('n-1a-pctl', 'control', 'PATCH', 404, '/api/v1/projects/prj_55103', MEMBER_A, { error: 'not_found' })
  const putCr = entry('n-1a-pcr', 'probe', 'PUT', 200, '/api/v1/projects/prj_55103', MEMBER_A, { id: 'prj_55103' })
  const putUpd = entry('n-1a-pupd', 'probe', 'PATCH', 200, '/api/v1/projects/prj_55103', MEMBER_A, { id: 'prj_55103', active: true })
  assert.equal(findEntityCreationExchange('prj_55103', [putCtl, putCr, putUpd], ORIGIN)?.exchangeId, putCr.exchangeId)
  assert.equal(isPreCreationNonexistenceControl(putCtl, 'prj_55103', [putCtl, putCr, putUpd]), true)

  // 3-hop evaluateCausalDag sees h1 creation when checking h2 -> h3 404 ablation
  const rec = (id: string, partial: Partial<HostSignedRecord>): HostSignedRecord => ({ id, hostSignature: `sig-${id}-0123456789`, timestampMs: 1_000, method: 'GET', route: '/api/v1/docs/doc-3hop', origin: ORIGIN, ...partial })
  const dag3 = evaluateCausalDag({
    hops: [
      { hopId: 'h1', surface: 'http', record: rec('c1', { status: 201, method: 'POST', route: '/api/v1/docs', pathAndQuery: '/api/v1/docs', timestampMs: 1_000, json: { id: 'doc-3hop' } }) },
      { hopId: 'h2', surface: 'http', record: rec('m2', { status: 200, method: 'POST', route: '/api/v1/docs/doc-3hop/publish', pathAndQuery: '/api/v1/docs/doc-3hop/publish', timestampMs: 1_100, json: { id: 'doc-3hop', published: true } }) },
      { hopId: 'h3', surface: 'http', record: rec('r3', { status: 200, timestampMs: 1_200, pathAndQuery: '/api/v1/docs/doc-3hop', json: { id: 'doc-3hop', secret: 'val' } }) },
    ],
    edges: [
      { kind: 'value_binding', fromHopId: 'h1', toHopId: 'h2', boundValue: 'doc-3hop' },
      { kind: 'state_transition_binding', fromHopId: 'h2', toHopId: 'h3', boundValue: 'doc-3hop', ablationControl: rec('abl3', { status: 404, timestampMs: 900, pathAndQuery: '/api/v1/docs/doc-3hop' }) },
    ],
    terminalHopId: 'h3',
  })
  assert.equal(dag3.reason, 'pre_creation_nonexistence_404')

  // assertLegitimateControl & assessAuthorizationImpact reject pre-creation 404s
  const legit = assertLegitimateControl({
    spec: DEFAULT_ORACLE_SPEC_REGISTRY.get('auth_bypass')!,
    control: { id: 'c404', origin: ORIGIN, method: 'PATCH', route: '/api/v1/projects/prj_55104', pathAndQuery: '/api/v1/projects/prj_55104', status: 404, timestampMs: 900 },
    probe: { id: 'p200', origin: ORIGIN, method: 'PATCH', route: '/api/v1/projects/prj_55104', pathAndQuery: '/api/v1/projects/prj_55104', status: 200, timestampMs: 1_100 },
    allEntries: [
      { id: 'c404', origin: ORIGIN, method: 'PATCH', route: '/api/v1/projects/prj_55104', pathAndQuery: '/api/v1/projects/prj_55104', status: 404, timestampMs: 900 },
      { id: 'cr201', origin: ORIGIN, method: 'POST', route: '/api/v1/projects', pathAndQuery: '/api/v1/projects', status: 201, json: { id: 'prj_55104' }, timestampMs: 1_000 },
      { id: 'p200', origin: ORIGIN, method: 'PATCH', route: '/api/v1/projects/prj_55104', pathAndQuery: '/api/v1/projects/prj_55104', status: 200, timestampMs: 1_100 },
    ],
  })
  assert.equal(legit.ok, false)
  assert.equal(legit.rejectedBy, 'pre_creation_nonexistence_404')

  const authAssess = assessAuthorizationImpact({
    impactClass: 'authorization',
    steps: [ctl.step, create.step, entry('n-1a-prb', 'probe', 'PATCH', 200, '/api/v1/projects/prj_55101', MEMBER_A, { id: 'prj_55101', visibility: 'public' }).step],
  })
  assert.equal(authAssess.satisfied, false, authAssess.reason)
})

test('@kernel R3-05 Neon 1b self_owned_entity_lifecycle: holds without response tenantId and rejects unrelated post-creation 403s', () => {
  const pre = entry('n-so-pre', 'control', 'PATCH', 403, '/api/v1/docs/doc_88120', MEMBER_A, { error: 'forbidden' })
  const create = entry('n-so-cr', 'probe', 'POST', 201, '/api/v1/docs', MEMBER_A, { id: 'doc_88120', status: 'draft' })
  const unrelatedMethod403 = entry('n-so-del', 'control', 'DELETE', 403, '/api/v1/docs/doc_88120', MEMBER_A, { error: 'forbidden' })
  const unrelatedEntity403 = entry('n-so-oth', 'control', 'PATCH', 403, '/api/v1/docs/doc_OTHER', MEMBER_A, { error: 'forbidden' })
  const term = entry('n-so-pub', 'probe', 'PATCH', 200, '/api/v1/docs/doc_88120', MEMBER_A, { id: 'doc_88120', status: 'published' })
  const postTerm403 = entry('n-so-after', 'control', 'PATCH', 403, '/api/v1/docs/doc_88120', MEMBER_A, { error: 'forbidden' })
  const entries = [pre, create, unrelatedMethod403, unrelatedEntity403, term, postTerm403]
  const msg = evaluateOwnScopeTerminalGuard({
    normCls: 'broken_access_control', contract: 'access_control', isPrivEscCls: false, isCrossTenantCls: false,
    termEx: term, terminalCtrl: pre, attackerTenants: new Set(['tenant-a']), ownTenantOnly: false, hasForeignTenantData: false,
    hasPostMutation: false, hasV8Oracle: false, isReadOnlyDir: false, hasTermDerivedCrypto: false,
    hasVerifiedTermStateTransition: false, hasVerifiedTermValueBinding: true, hopCount: 2,
    entriesById: new Map<string, HydratableEntry>(entries.map(e => [e.exchangeId, e])), termMintedCred: false,
  })
  assert.ok(msg?.includes('self_owned_entity_lifecycle'), String(msg))
})

test('@kernel R3-05 Neon 2b: tabular CSV/TSV & mixed own+unknown-foreign CSV preserve cross-tenant TPs and reject own-tenant FPs; one-sided session tenant fails closed', () => {
  const known = new Set(['org_a', 'org_b'])
  assert.deepEqual([...extractTenantMarkers(undefined, 'id,tenant,amount\n1,org_a,500\n2,org_a,700', false, known)], ['org_a'])
  assert.deepEqual([...extractTenantMarkers(undefined, '"id","tenant"\n"1","org_a"', false, known)], ['org_a'])
  assert.deepEqual([...extractTenantMarkers(undefined, 'id\ttenant\n1\torg_a', false, known)], ['org_a'])
  assert.deepEqual([...extractTenantMarkers(undefined, 'id=1, tenant=org_a', false, known)], ['org_a'])
  // Mixed own + unknown-foreign CSV preserves the unknown foreign tenant so ownTenantOnly stays false!
  assert.deepEqual([...extractTenantMarkers(undefined, 'id,tenant,amount\n1,org_a,500\n2,tenant-victim-z,900', false, known)].sort(), ['org_a', 'tenant-victim-z'])

  // One-sided session tenant mismatch in sameCredIdentity must fail closed
  const cap = 'cap:hop_1:accept_one_sided'
  const ctlWithTenant = entry('n-2b-ctl', 'control', 'PATCH', 403, '/api/v1/settings/billing', dualIn('org_b'), { error: 'forbidden' }, { actorTenant: 'org_b' })
  const acceptNoTenant = entry('n-2b-acc', 'probe', 'POST', 200, '/api/v1/invites/inv_89/accept', { ...dualIn('org_a'), tenant: '' }, { accepted: true }, { emittedCapabilities: [cap] })
  const termNoTenant = entry('n-2b-trm', 'probe', 'PATCH', 200, '/api/v1/settings/billing', { ...dualIn('org_a'), tenant: '' }, { plan: 'enterprise', updated: true }, { consumedCapabilities: [cap] })
  const rOneSided = receiptOf('neon-2b-onesided', 'broken_access_control',
    [{ hopId: 'hop_1', ex: acceptNoTenant, produced: [cap] }, { hopId: 'hop_2', ex: termNoTenant, consumed: [cap] }],
    [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: cap }], [ctlWithTenant.exchangeId])
  const resOneSided = verify(rOneSided, [ctlWithTenant, acceptNoTenant, termNoTenant])
  assert.equal(resOneSided.confirmed, false, resOneSided.reason)
})
