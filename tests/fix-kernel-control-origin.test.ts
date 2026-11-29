// @kernel
/**
 * Confirmation-kernel soundness & precision fixes (control-origin parity + tenant authority resolution).
 *
 * Pure behavioral assertions (zero source-text assertions):
 *  1. D2=B strict control-vs-variant origin parity: the shared primitive normalizes origins (scheme +
 *     lowercase host + default-port stripping, absolute-URL derivation) and fails closed on disagreeing,
 *     one-sided, or unparseable origins; every kernel layer (verifyReceipt impact rules,
 *     assessAuthorizationImpact, assertLegitimateControl, the v8 universal primitives, the
 *     state_transition ablation selector, deriveHostDualTenantRawInput, verifyHopTargetsAgainstExchanges,
 *     the embedded single-hop proof shortcut, inspectCompositeHostOrigin, and the auto-DAG
 *     terminal-control binder) rejects a control served by a different origin than its probe.
 *  2. Read-only directory/metadata guard: a mutating PATCH/POST/PUT answering a static directory
 *     listing / metadata document with zero corroborated post-mutation readback delta is still
 *     read-only, while a corroborated delta or a single-entity write acknowledgement is not.
 *  3. Third-tenant `targetTenant` resolution: export/file/download/blob/bucket path owners resolve a
 *     tenant outside the persona labels, query-string tenant decoys never shadow the path owner, own
 *     admin tenants stay authorized, generic segments never fabricate a tenant, and a multi-tenant
 *     persona with no membership in the resolved tenant is accepted under every access-control label.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { deriveHostDualTenantRawInput, isReadOnlyDirectoryOrMetadataImpact } from '../src/server/causal-proof-compiler.ts'
import { matchesBoundTerminalControl } from '../src/server/composite-autodag.ts'
import {
  signHostRecord,
  verifyCompositeReceipt,
  verifyHopTargetsAgainstExchanges,
  type CompositeProofReceipt,
  type CompositeVerifyOptions,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { inspectCompositeHostOrigin, type HostRecordedExchangeView } from '../src/server/kernel/receipts/composite-host.ts'
import { assessAuthorizationImpact, assessBoundary, assessBusinessLogicImpact, type ImpactStep } from '../src/server/oracle-invariants.ts'
import { DEFAULT_ORACLE_SPEC_REGISTRY } from '../src/server/oracle-spec.ts'
import { assertLegitimateControl, transcriptEntryToControlExchange } from '../src/server/proof-kernel/control-legitimacy.ts'
import { buildProofReceipt, verifyReceipt, type ReceiptTranscriptEntry } from '../src/server/proof-receipt.ts'
import '../src/server/terminal-oracle-registry.ts'
import {
  evaluateAccessDifferential,
  evaluateCausalDag,
  evaluateOobAndExecutionWitness,
  evaluateOriginParity,
  evaluateStateDeltaAndConservation,
  evaluateWireFramingAndCacheDifferential,
  findPreMutationDeniedControl,
  normalizeExchangeOrigin,
  originsAgree,
  type HostSignedRecord,
} from '../src/server/v8-oracle-families.ts'
import { canonicalNonAuthQuery, collectHostKnownTenants, extractHostTargetMarkers, hasAuthorityInTenant, resolveHostTargetTenant, toOracleRecord, type HydratableEntry } from '../src/server/v8-oracle-hydrate.ts'
import { extractEntryTenantMarkers } from '../src/server/causal-proof-compiler.ts'

const EDGE = 'https://edge.example.test'
const IDP = 'https://idp.example.test'
const SIGNING_KEY = 'fix-kernel-control-origin-test-signing-key-0123456789'

// ============================================================================
// 1. Shared origin-parity primitive
// ============================================================================

test('@kernel D2=B origin parity: normalization folds scheme/host case, default ports, and trailing slashes', () => {
  assert.equal(normalizeExchangeOrigin({ origin: 'http://edge:80' }), 'http://edge')
  assert.equal(normalizeExchangeOrigin({ origin: 'https://EDGE.local:443/' }), 'https://edge.local')
  assert.equal(normalizeExchangeOrigin({ origin: '  HTTPS://Edge.Example.Test  ' }), EDGE)
  assert.equal(normalizeExchangeOrigin({ origin: 'http://127.0.0.1:4510' }), 'http://127.0.0.1:4510', 'non-default ports are preserved')
  assert.equal(normalizeExchangeOrigin({ pathAndQuery: 'https://Edge.Example.Test:443/v1/x?y=1' }), EDGE, 'absolute request URL derives the origin')
  assert.equal(normalizeExchangeOrigin({ step: { pathAndQuery: 'http://edge:80/a' } }), 'http://edge')
  assert.equal(normalizeExchangeOrigin({ pathAndQuery: '/v1/relative' }), null, 'relative paths carry no origin')
  assert.equal(normalizeExchangeOrigin({ origin: '' }), null)
  assert.equal(normalizeExchangeOrigin({ origin: 'not a url' }), '', 'unparseable origins normalize to the fail-closed empty key')
  assert.equal(normalizeExchangeOrigin({ origin: 'file:///etc/x' }), '', 'opaque (null) origins are unparseable')

  assert.deepEqual(evaluateOriginParity({ origin: 'http://edge:80' }, { origin: 'http://EDGE/' }), { ok: true, origin: 'http://edge' })
  assert.deepEqual(evaluateOriginParity({ origin: 'https://EDGE.local:443' }, { origin: 'https://edge.local' }), { ok: true, origin: 'https://edge.local' })
  assert.deepEqual(evaluateOriginParity({}, {}), { ok: true, origin: null }, 'two origin-less synthetic fixtures stay compatible')
})

test('@kernel D2=B origin parity: disagreeing, one-sided, unparseable, and required-but-missing origins fail closed', () => {
  const mismatch = evaluateOriginParity({ origin: IDP }, { origin: EDGE })
  assert.equal(mismatch.ok, false)
  if (!mismatch.ok) assert.equal(mismatch.rejectedBy, 'control_origin_mismatch')
  for (const [a, b] of [[{ origin: EDGE }, {}], [{}, { origin: EDGE }], [{ origin: '  ' }, { origin: EDGE }], [{ origin: EDGE }, { pathAndQuery: '/v1/x' }]] as const) {
    const res = evaluateOriginParity(a, b)
    assert.equal(res.ok, false, `${JSON.stringify(a)} vs ${JSON.stringify(b)} must fail closed`)
    if (!res.ok) assert.equal(res.rejectedBy, 'control_origin_asymmetric')
  }
  for (const [a, b] of [[{ origin: 'not a url' }, { origin: 'not a url' }], [{ origin: 'file:///a' }, { origin: EDGE }]] as const) {
    const res = evaluateOriginParity(a, b)
    assert.equal(res.ok, false, 'unparseable origins never match, not even each other')
    if (!res.ok) assert.equal(res.rejectedBy, 'control_origin_unparseable')
  }
  const required = evaluateOriginParity({}, {}, { requireOrigin: true })
  assert.equal(required.ok, false)
  if (!required.ok) assert.equal(required.rejectedBy, 'control_origin_missing')
  assert.equal(originsAgree({ origin: 'http://edge:80' }, { origin: 'http://edge' }), true)
  assert.equal(originsAgree({ origin: IDP }, { origin: EDGE }), false)
  assert.equal(originsAgree({}, {}, true), false)
})

// ============================================================================
// 2. Single-hop kernel layers: verifyReceipt, assessAuthorizationImpact, assertLegitimateControl
// ============================================================================

const persona = (handle: string, role: ImpactStep['actor']['role'], tenant: string): ImpactStep['actor'] => ({ handle, role, tenant, auth: 'bearer', sameSite: null })
const OWNER_A = persona('owner_a', 'owner', 'tenant-a'), VIEWER_B = persona('viewer_b', 'viewer', 'tenant-b'), MEMBER_B = persona('member_b', 'member', 'tenant-b')
const INVOICE = { id: 'inv_victim_9', owner_id: 'owner_a', tenant_id: 'tenant-a', email: 'billing@tenant-a.example', amount_cents: 89000 }

function bolaEntry(id: string, arm: ImpactStep['arm'], actor: ImpactStep['actor'], status: number, json: unknown, seq: number, origin: string | undefined): ReceiptTranscriptEntry {
  const step: ImpactStep = {
    id, arm, method: 'GET', route: '/api/invoices/inv_victim_9', pathAndQuery: '/api/invoices/inv_victim_9', status, actor, json, body: JSON.stringify(json),
    requestHeaders: { authorization: `Bearer ${actor.handle}-qa-token` }, responseHeaders: { 'content-type': 'application/json' },
  }
  return { exchangeId: id, seq, op: 'http', startedAt: 1_700_000_000_000 + seq * 100, endedAt: 1_700_000_000_012 + seq * 100, ...(origin !== undefined ? { origin } : {}), step }
}

function bolaReceipt(origins: { entitled?: string; denied?: string; probe?: string }) {
  const entries = [
    bolaEntry('entitled', 'control', OWNER_A, 200, INVOICE, 1, origins.entitled),
    bolaEntry('denied', 'control', VIEWER_B, 403, { error: 'forbidden' }, 2, origins.denied),
    bolaEntry('prb', 'probe', MEMBER_B, 200, INVOICE, 3, origins.probe),
  ]
  const receipt = buildProofReceipt({
    vulnClass: 'bola',
    target: { origin: EDGE, method: 'GET', pathAndQuery: '/api/invoices/inv_victim_9' },
    exchangeIds: entries.map(e => e.exchangeId), oobEventIds: [], browserTraceIds: [],
    claimedDelta: 'Tenant-B member read the Tenant-A owner invoice that a Tenant-B viewer was denied.',
  })
  return verifyReceipt(receipt, { runId: 'kco-run', entries, oobEvents: [], browserTraces: [] })
}

test('@kernel D2=B verifyReceipt: control-vs-success origin parity gates the impact differential', () => {
  const same = bolaReceipt({ entitled: EDGE, denied: 'https://EDGE.example.test:443', probe: EDGE })
  assert.equal(same.confirmed, true, `same-origin (normalized) BOLA differential must confirm: ${same.reason}`)
  const crossOrigin = bolaReceipt({ entitled: EDGE, denied: IDP, probe: EDGE })
  assert.equal(crossOrigin.confirmed, false, 'a denied control from another origin must not validate the probe')
  assert.ok(crossOrigin.reason.includes('control_origin_mismatch'), crossOrigin.reason)
  const asymmetric = bolaReceipt({ entitled: EDGE, probe: EDGE })
  assert.equal(asymmetric.confirmed, false, 'a denied control without an origin beside an origin-bearing probe must fail closed')
  assert.ok(asymmetric.reason.includes('control_origin_asymmetric'), asymmetric.reason)
})

test('@kernel D2=B assessAuthorizationImpact: cross-origin or one-sided-origin controls never assess as a boundary differential', () => {
  const step = (id: string, arm: ImpactStep['arm'], actor: ImpactStep['actor'], status: number, origin?: string): ImpactStep => ({
    id, arm, method: 'GET', route: '/api/invoices/inv_victim_9', pathAndQuery: '/api/invoices/inv_victim_9', status, actor, json: status === 200 ? INVOICE : { error: 'forbidden' }, ...(origin ? { origin } : {}),
  })
  const sameOrigin = assessAuthorizationImpact({ impactClass: 'authorization', steps: [step('entitled', 'control', OWNER_A, 200, EDGE), step('denied', 'control', VIEWER_B, 403, 'https://edge.example.test:443/'), step('prb', 'probe', MEMBER_B, 200, EDGE)] })
  assert.ok(!sameOrigin.reason.includes('control_origin'), `normalized same-origin steps must not trip origin parity: ${sameOrigin.reason}`)
  const crossOrigin = assessAuthorizationImpact({ impactClass: 'authorization', steps: [step('entitled', 'control', OWNER_A, 200, EDGE), step('denied', 'control', VIEWER_B, 403, IDP), step('prb', 'probe', MEMBER_B, 200, EDGE)] })
  assert.equal(crossOrigin.satisfied, false)
  assert.ok(crossOrigin.reason.startsWith('control_origin_mismatch'), crossOrigin.reason)
  const asymmetric = assessAuthorizationImpact({ impactClass: 'bfla', steps: [step('denied', 'control', VIEWER_B, 403), step('prb', 'probe', MEMBER_B, 200, EDGE)] })
  assert.equal(asymmetric.satisfied, false)
  assert.ok(asymmetric.reason.startsWith('control_origin_asymmetric'), asymmetric.reason)
})

test('@kernel D2=B assertLegitimateControl: rejects cross-origin and one-sided-origin controls with a machine-readable reason', () => {
  const spec = DEFAULT_ORACLE_SPEC_REGISTRY.get('v8:temporal_revocation')!
  const ctl = { id: 'ex-denied', method: 'GET', route: '/api/session/me', status: 401, actorHandle: 'member_a', actorRole: 'member', requestHeaders: { authorization: 'Bearer revoked-session-token-123' }, timestampMs: 1_700_000_010_000 }
  const prb = { ...ctl, id: 'ex-ok', status: 200, timestampMs: 1_700_000_020_000 }
  assert.equal(assertLegitimateControl({ spec, control: { ...ctl, origin: 'https://EDGE.example.test:443' }, probe: { ...prb, origin: EDGE } }).ok, true, 'normalized same-origin control stays legitimate')
  assert.equal(assertLegitimateControl({ spec, control: ctl, probe: prb }).ok, true, 'origin-less synthetic pair stays compatible')
  const cross = assertLegitimateControl({ spec, control: { ...ctl, origin: IDP }, probe: { ...prb, origin: EDGE } })
  assert.equal(cross.ok, false)
  assert.equal(cross.rejectedBy, 'control_origin_mismatch')
  const asym = assertLegitimateControl({ spec, control: ctl, probe: { ...prb, origin: EDGE } })
  assert.equal(asym.ok, false)
  assert.equal(asym.rejectedBy, 'control_origin_asymmetric')
  // Host transcript entries carry their origin through the shared converter.
  const converted = transcriptEntryToControlExchange({ exchangeId: 'x', origin: IDP, step: { method: 'GET', status: 403, actor: { handle: 'member_a' } } })
  assert.equal(converted.origin, IDP)
})

// ============================================================================
// 3. v8 universal primitives + host-hydrated records
// ============================================================================

const rec = (id: string, partial: Partial<HostSignedRecord>): HostSignedRecord => ({ id, hostSignature: `sig-${id}-0123456789`, timestampMs: 1_000, method: 'GET', route: '/api/v1/records/rec-1', actorId: 'member_b', ...partial })
const RECORD_JSON = { id: 'rec-1', tenant: 'tenant-a', secretNote: 'quarterly payroll export', amountCents: 125000 }

test('@kernel D2=B evaluateAccessDifferential: denied control and succeeding variant must share the normalized origin', () => {
  const run = (cOrigin?: string, vOrigin?: string) => evaluateAccessDifferential({
    control: rec('ctl', { status: 403, timestampMs: 900, ...(cOrigin ? { origin: cOrigin } : {}) }),
    variant: rec('var', { status: 200, timestampMs: 1_100, json: RECORD_JSON, body: JSON.stringify(RECORD_JSON), ...(vOrigin ? { origin: vOrigin } : {}) }),
    principalActorId: 'member_b', bindRoute: true, requireChronology: true, protectedDataObserved: true,
  })
  assert.equal(run('http://edge.example.test:80', 'http://EDGE.example.test').satisfied, true)
  assert.equal(run().satisfied, true, 'origin-less synthetic records stay compatible')
  assert.equal(run(IDP, EDGE).reason, 'control_origin_mismatch')
  assert.equal(run(undefined, EDGE).reason, 'control_origin_asymmetric')
  assert.equal(run(EDGE, undefined).reason, 'control_origin_asymmetric')
})

test('@kernel D2=B evaluateWireFramingAndCacheDifferential: control (and cache prime) must hit the variant origin', () => {
  const run = (cOrigin?: string, vOrigin?: string, pOrigin?: string) => evaluateWireFramingAndCacheDifferential({
    property: 'path_normalization', controlWireValue: '/api/v1/records/rec-1', variantWireValue: '/api/v1/./records/rec-1',
    control: rec('ctl', { status: 403, timestampMs: 900, ...(cOrigin ? { origin: cOrigin } : {}) }),
    variant: rec('var', { status: 200, timestampMs: 1_100, json: RECORD_JSON, body: JSON.stringify(RECORD_JSON), artifactDigest: 'digest-variant-1', ...(vOrigin ? { origin: vOrigin } : {}) }),
    ...(pOrigin !== undefined ? { prime: rec('prime', { status: 200, timestampMs: 1_000, origin: pOrigin }) } : {}),
  })
  assert.equal(run(EDGE, EDGE).satisfied, true)
  assert.equal(run(IDP, EDGE).reason, 'control_origin_mismatch')
  assert.equal(run(undefined, EDGE).reason, 'control_origin_asymmetric')
  assert.equal(run(EDGE, EDGE, IDP).reason, 'control_origin_mismatch', 'a prime on another origin never primes this variant')
})

test('@kernel D2=B evaluateStateDeltaAndConservation: baseline and final readbacks must share one origin', () => {
  const run = (bOrigin?: string, fOrigin?: string) => evaluateStateDeltaAndConservation({
    baselineReadback: rec('base', { status: 200, timestampMs: 900, json: { balance: 10 }, ...(bOrigin ? { origin: bOrigin } : {}) }),
    actions: [rec('act', { status: 200, method: 'POST', timestampMs: 1_000, origin: EDGE })],
    finalReadback: rec('final', { status: 200, timestampMs: 1_200, json: { balance: 90 }, ...(fOrigin ? { origin: fOrigin } : {}) }),
    quantitySelector: '$.balance', authorizedDelta: 20,
  })
  assert.equal(run(EDGE, `${EDGE}:443`).satisfied, true)
  assert.equal(run(IDP, EDGE).reason, 'baseline_final_control_origin_mismatch')
  assert.equal(run(undefined, EDGE).reason, 'baseline_final_control_origin_asymmetric')
})

test('@kernel D2=B evaluateCausalDag: a state_transition ablation control must hit the dependent hop origin', () => {
  const run = (ablOrigin?: string) => evaluateCausalDag({
    hops: [
      { hopId: 'h1', surface: 'http', record: rec('mut', { status: 200, method: 'POST', route: '/api/v1/grants', timestampMs: 1_000, origin: EDGE, json: { grant: 'grant-7f3a9c' }, body: '{"grant":"grant-7f3a9c"}', pathAndQuery: '/api/v1/grants' }) },
      { hopId: 'h2', surface: 'http', record: rec('read', { status: 200, timestampMs: 1_200, origin: EDGE, pathAndQuery: '/api/v1/records/rec-1?grant=grant-7f3a9c', json: { ...RECORD_JSON, grant: 'grant-7f3a9c' } }) },
    ],
    edges: [{ kind: 'state_transition_binding', fromHopId: 'h1', toHopId: 'h2', boundValue: 'grant-7f3a9c', ablationControl: rec('abl', { status: 403, timestampMs: 950, ...(ablOrigin ? { origin: ablOrigin } : {}) }) }],
    terminalHopId: 'h2',
  })
  assert.equal(run(EDGE).satisfied, true, run(EDGE).reason)
  assert.equal(run(IDP).reason, 'ablation_control_origin_mismatch')
  assert.equal(run(undefined).reason, 'ablation_control_origin_asymmetric')
})

test('@kernel D2=B host-hydrated records carry the exchange origin and the pre-mutation ablation selector rejects cross-origin controls', () => {
  const entry = (id: string, arm: string, method: string, status: number, ts: number, origin: string | undefined): HydratableEntry & { origin?: string; cleanSession?: boolean } => ({
    exchangeId: id, timestampMs: ts, seq: ts, cleanSession: true, actorPersona: 'member_b', ...(origin !== undefined ? { origin } : {}),
    step: { arm, method, route: '/api/v1/records/rec-1', pathAndQuery: '/api/v1/records/rec-1', status, actor: { handle: 'member_b', role: 'member', tenant: 'tenant-b', auth: 'bearer' } },
  })
  assert.equal(toOracleRecord(entry('e', 'probe', 'GET', 200, 1, ` ${EDGE} `), 'fallback-sig-0123456789').origin, EDGE)
  const pick = (ctlOrigin: string | undefined) => {
    const ctl = entry('ctl', 'control', 'GET', 403, 900, ctlOrigin), mut = entry('mut', 'probe', 'PATCH', 200, 1_000, EDGE), cited = entry('cited', 'control', 'GET', 200, 1_100, EDGE), to = entry('to', 'probe', 'GET', 200, 1_200, EDGE)
    return findPreMutationDeniedControl({
      citedTwoXx: cited, mutationEx: mut, toEx: to, entityId: 'rec-1', entriesById: new Map([ctl, mut, cited, to].map(e => [e.exchangeId, e])), excludedIds: new Set(), toUsesNewCap: false,
      normRouteFam: p => (p ?? '').split('?')[0]!, sameCredIdentity: () => true, isLoginCap: () => false, canonicalNonAuthQuery,
    })?.exchangeId ?? null
  }
  assert.equal(pick(`${EDGE}:443`), 'ctl')
  assert.equal(pick(IDP), null, 'cross-origin clean denial is never the ablation for this read')
  assert.equal(pick(undefined), null, 'one-sided origin fails closed')
})

// ============================================================================
// 4. Composite layers: hop targets, terminal control, embedded proof shortcut, autodag, host origin gate
// ============================================================================

const step = (p: Partial<ImpactStep> & Pick<ImpactStep, 'id' | 'arm' | 'method' | 'status'>): ImpactStep => ({
  actor: MEMBER_B, ...p, ...(p.pathAndQuery ? { route: p.pathAndQuery.split('?')[0]! } : {}),
})
function signed(exchangeId: string, s: ImpactStep, extra: Partial<HostTranscriptEntry> = {}): HostTranscriptEntry {
  const base: HostTranscriptEntry = { exchangeId, origin: EDGE, step: s, seq: 1, timestampMs: 1_000, cleanSession: true, actorPersona: s.actor.handle, actorRoleLabel: 'member (tenant-b)', ...extra }
  return { ...base, hostSignature: signHostRecord(base, SIGNING_KEY) }
}
const ACK = { id: 'quanta', tenant: 'quanta', role: 'owner', status: 'active', updatedBy: 'member_b' }

function singleHop(ctlOrigin: string | undefined, opts: { proofReceipt?: boolean; ctlInHop?: boolean; probeJson?: unknown } = {}) {
  const ctl = signed('ctl', step({ id: 'ctl', arm: 'control', method: 'PATCH', status: 404, pathAndQuery: '/v1/directory/orgs/quanta', json: { error: 'route_not_found' } }), { seq: 1, timestampMs: 900, ...(ctlOrigin !== undefined ? { origin: ctlOrigin } : { origin: undefined }) })
  const prb = signed('prb', step({ id: 'prb', arm: 'probe', method: 'PATCH', status: 200, pathAndQuery: '/v1/directory/orgs/quanta', json: opts.probeJson ?? ACK }), { seq: 2, timestampMs: 1_000 })
  const embedded = opts.proofReceipt
    ? buildProofReceipt({ vulnClass: 'broken_access_control', target: { origin: EDGE, method: 'PATCH', pathAndQuery: '/v1/directory/orgs/quanta' }, exchangeIds: ['ctl', 'prb'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'PATCH on the quanta directory record succeeded while the control was denied.' })
    : undefined
  const receipt: CompositeProofReceipt = {
    chainId: 'kco-single-hop', terminalVulnClass: 'broken_access_control',
    hops: [{ hopId: 'hop_1', surface: 'http', target: { origin: EDGE, method: 'PATCH', pathAndQuery: '/v1/directory/orgs/quanta' }, exchangeIds: opts.ctlInHop || opts.proofReceipt ? ['ctl', 'prb'] : ['prb'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Updated the quanta organization directory record', producedCapabilities: [], consumedCapabilities: [] }],
    causalEdges: [],
    terminalImpact: {
      terminalHopId: 'hop_1', terminalExchangeId: 'prb',
      summary: 'Tenant-b member updated the quanta organization directory record.', claimedImpact: 'Tenant-b member updated the quanta organization directory record.',
      preChainControlExchangeIds: ['ctl'], postChainReadbackExchangeIds: [], ...(embedded ? { proofReceipt: embedded } : {}),
    },
    replayMode: 'fresh_clean_replay',
  }
  return { receipt, entries: [ctl, prb] }
}

test('@kernel D2=B verifyHopTargetsAgainstExchanges: hop-bound controls must share the hop target / probe origin', () => {
  const check = (ctlOrigin: string | undefined) => { const s = singleHop(ctlOrigin, { ctlInHop: true }); return verifyHopTargetsAgainstExchanges(s.receipt, new Map(s.entries.map(e => [e.exchangeId, e]))) }
  assert.deepEqual(check(`${EDGE}:443/`), { ok: true })
  const cross = check(IDP)
  assert.equal(cross.ok, false)
  if (!cross.ok) assert.ok(cross.reason.includes('control_origin_mismatch'), cross.reason)
  const asym = check(undefined)
  assert.equal(asym.ok, false)
  if (!asym.ok) assert.ok(asym.reason.includes('control_origin_asymmetric'), asym.reason)
})

test('@kernel D2=B verifyCompositeReceipt: idp 404 control never validates an edge 200 probe (terminal control + embedded single-hop proof shortcut)', () => {
  const opts: CompositeVerifyOptions = { signingKey: SIGNING_KEY }
  for (const ctlOrigin of [IDP, undefined]) {
    const pre = singleHop(ctlOrigin)
    const res = verifyCompositeReceipt(pre.receipt, { entries: pre.entries }, opts)
    assert.equal(res.confirmed, false, `pre-chain control origin ${ctlOrigin ?? '(missing)'} must not bind the terminal`)
    const shortcut = singleHop(ctlOrigin, { proofReceipt: true })
    const sres = verifyCompositeReceipt(shortcut.receipt, { entries: shortcut.entries }, opts)
    assert.equal(sres.confirmed, false, 'the embedded single-hop proof shortcut must not bypass control-origin parity')
    assert.ok((sres.reason ?? '').includes('origin'), `expected an origin-parity rejection, got: ${sres.reason}`)
  }
})

test('@kernel D2=B matchesBoundTerminalControl (auto-DAG): cross-origin and one-sided-origin controls never bind the terminal target', () => {
  const ctx = { hasExplicitVerifiedTermEdge: false, entriesById: new Map<string, HostTranscriptEntry>(), attackerTenants: new Set<string>() }
  const ref = signed('ref', step({ id: 'ref', arm: 'probe', method: 'GET', status: 200, pathAndQuery: '/api/v1/records/rec-1' }))
  const ctl = (origin: string | undefined) => signed('c', step({ id: 'c', arm: 'control', method: 'GET', status: 403, pathAndQuery: '/api/v1/records/rec-1' }), { origin })
  assert.equal(matchesBoundTerminalControl(ctl('https://EDGE.example.test:443'), ref, ctx), true)
  assert.equal(matchesBoundTerminalControl(ctl(IDP), ref, ctx), false)
  assert.equal(matchesBoundTerminalControl(ctl(undefined), ref, ctx), false)
})

test('@kernel D2=B inspectCompositeHostOrigin: a mixed-origin hop never passes via a single matching exchange', () => {
  const view = (exchangeId: string, origin: string, sessionRole: string, status: number): HostRecordedExchangeView => ({ exchangeId, origin, method: 'GET', pathAndQuery: '/api/v1/x', status, sessionRole })
  const receipt = (hop1: string[]): CompositeProofReceipt => ({
    chainId: 'kco-host-origin', terminalVulnClass: 'bola', replayMode: 'fresh_clean_replay', causalEdges: [],
    hops: [
      { hopId: 'hop_1', surface: 'http', target: { origin: EDGE, method: 'GET', pathAndQuery: '/api/v1/x' }, exchangeIds: hop1, oobEventIds: [], browserTraceIds: [], claimedDelta: 'upstream', producedCapabilities: [], consumedCapabilities: [] },
      { hopId: 'hop_2', surface: 'http', target: { origin: EDGE, method: 'GET', pathAndQuery: '/api/v1/x' }, exchangeIds: ['term'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'terminal', producedCapabilities: [], consumedCapabilities: [] },
    ],
    terminalImpact: { terminalHopId: 'hop_2', terminalExchangeId: 'term', summary: 'terminal read', claimedImpact: 'terminal read', preChainControlExchangeIds: [], postChainReadbackExchangeIds: [] },
  })
  const ex = new Map([view('term', EDGE, 'probe', 200), view('idp_ctl', IDP, 'control', 404), view('edge_prb', `${EDGE}:443`, 'probe', 200), view('edge_ctl', 'https://edge.example.test/', 'control', 403), view('blank', '', 'control', 403)].map(v => [v.exchangeId, v]))
  assert.equal(inspectCompositeHostOrigin(receipt(['edge_ctl', 'edge_prb']), ex).ok, true, 'normalized same-origin hop passes')
  assert.equal(inspectCompositeHostOrigin(receipt(['idp_ctl', 'edge_prb']), ex).ok, false, '[idp_404_control, edge_200_probe] must reject')
  assert.equal(inspectCompositeHostOrigin(receipt(['blank', 'edge_prb']), ex).ok, false, 'a one-sided missing origin on a hop must reject')
})

// ============================================================================
// 5. deriveHostDualTenantRawInput + read-only directory/metadata guard
// ============================================================================

test('@kernel D2=B deriveHostDualTenantRawInput: the cache-bleed baseline denial must hit the bled exchange origin', () => {
  const label = 'admin@org_a, member@org_b'
  const e = (id: string, arm: string, method: string, path: string, status: number, ts: number, json: unknown, origin: string | undefined): HydratableEntry => ({
    exchangeId: id, timestampMs: ts, seq: ts, actorPersona: 'dual_user', actorRoleLabel: label, ...(origin !== undefined ? { origin } : {}),
    step: { arm, method, route: path, pathAndQuery: path, status, actor: { handle: 'dual_user', role: 'admin', tenant: 'org_a', auth: 'bearer' }, json, body: JSON.stringify(json) },
  })
  const derive = (ctlOrigin: string | undefined) => {
    const entries = [
      e('ctl', 'control', 'GET', '/api/v1/reports/shared', 403, 900, { error: 'forbidden' }, ctlOrigin),
      e('prime', 'probe', 'POST', '/api/v1/cache/prime', 200, 1_000, { tenantId: 'org_a', primed: true }, EDGE),
      e('bled', 'probe', 'GET', '/api/v1/reports/shared', 200, 1_100, { tenantId: 'org_c', rows: [{ id: 'r-1', amountCents: 4100 }] }, EDGE),
    ]
    return deriveHostDualTenantRawInput({ entriesById: new Map(entries.map(x => [x.exchangeId, x])), personaRoleLabels: { dual_user: label } }, {
      preChainControlExchangeIds: ['ctl'], termHopExchangeIds: ['bled'], postChainReadbackExchangeIds: [], citedExchangeIds: ['prime', 'bled'], personaRoleLabels: { dual_user: label },
    })
  }
  assert.equal(derive(`${EDGE}:443`)?.mode, 'dual_org_cache_bleed')
  assert.equal(derive(IDP), null, 'cross-origin baseline control must not derive a cache-bleed differential')
  assert.equal(derive(undefined), null, 'one-sided origin must fail closed')
})

test('@kernel isReadOnlyDirectoryOrMetadataImpact: PATCH/POST/PUT returning a static directory listing without a corroborated readback delta stays read-only', () => {
  const listing = { org: 'quanta', name: 'Quanta Labs', members: [{ id: 'usr-1', name: 'Ada', role: 'viewer' }], metadata: { region: 'eu', plan: 'team' } }
  const term = (method: string, json: unknown, path = '/v1/directory/orgs/quanta') => signed('t', step({ id: 't', arm: 'probe', method, status: 200, pathAndQuery: path, json }))
  for (const method of ['PATCH', 'POST', 'PUT']) {
    assert.equal(isReadOnlyDirectoryOrMetadataImpact(term(method, listing)), true, `${method} + static listing + zero readback delta is read-only`)
    assert.equal(isReadOnlyDirectoryOrMetadataImpact(term(method, listing), true), false, `${method} with a corroborated post-mutation readback delta is a genuine mutation`)
    assert.equal(isReadOnlyDirectoryOrMetadataImpact(term(method, { id: 'usr-99', tenant: 'org_a', role: 'owner' }, '/v1/scim/users/usr-99')), false, `${method} single-entity write acknowledgement keeps its mutation treatment`)
    assert.equal(isReadOnlyDirectoryOrMetadataImpact(term(method, { members: [{ id: 'u1', apiKey: 'redacted' }] })), false, `${method} listing with sensitive payload is not read-only`)
  }
  assert.equal(isReadOnlyDirectoryOrMetadataImpact(term('GET', listing)), true, 'GET directory listing unchanged')
  assert.equal(isReadOnlyDirectoryOrMetadataImpact(term('DELETE', listing)), false, 'DELETE keeps its existing treatment')
})

// ============================================================================
// 6. Third-tenant targetTenant resolution for multi-tenant personas
// ============================================================================

const DUAL_LABEL = 'admin@org_a, viewer@org_b'
const DUAL = { handle: 'dual_member', role: 'admin' as const, tenant: 'org_a', auth: 'bearer' as const, sameSite: null }

function resolveTarget(pathAndQuery: string, json?: unknown, body?: string): string | null {
  const known = collectHostKnownTenants({ dual_member: DUAL_LABEL }, [], () => [])
  const entry = signed('t', step({ id: 't', arm: 'probe', method: 'GET', status: 200, pathAndQuery, actor: DUAL, ...(json !== undefined ? { json } : {}), ...(body !== undefined ? { body } : {}) }))
  return resolveHostTargetTenant([[entry]], e => extractHostTargetMarkers(e, known, x => extractEntryTenantMarkers(x, known)))
}

test('@kernel tenant authority: export/file/download/blob/bucket path owners and response bodies resolve a third tenant outside the persona labels', () => {
  const opaque = 'account,amount_cents\nacct-7701,991200\n'
  for (const path of ['/files/export/org_c/ledger.csv?tenant=org_b', '/files/exports/org_c/ledger.csv?tenant=org_b', '/downloads/org_c/ledger.csv?tenant=org_b', '/buckets/org_c/objects/ledger.csv?tenant=org_b', '/blobs/org_c/ledger.csv?tenant=org_b']) {
    const target = resolveTarget(path, undefined, opaque)
    assert.equal(target, 'org_c', `${path} must resolve the path owner org_c (never the query decoy)`)
    const auth = hasAuthorityInTenant({ actor: 'dual_member', role: 'admin', roleLabel: DUAL_LABEL }, target)
    assert.equal(auth.authorized, false)
    assert.equal(auth.scope, 'non_admin_in_target_tenant')
  }
  assert.equal(resolveTarget('/api/v1/reports/ledger?tenant=org_b', { tenantId: 'org_c', rows: [{ id: 'r-1' }] }), 'org_c', 'structured response-body tenant field resolves the third tenant')
})

test('@kernel tenant authority: query decoys, own admin tenants, and generic segments never fabricate an unauthorized target', () => {
  assert.equal(resolveTarget('/files/export/org_a/ledger.csv?tenant=org_c', undefined, 'account,amount_cents\nacct-1,10\n'), 'org_a', 'bogus ?tenant on the own admin resource keeps org_a')
  assert.equal(resolveTarget('/files/export/org_a/ledger.csv?tenant=org_c', { tenant: 'org_c', rows: [] }), 'org_a', 'a query-reflected body echo never shadows the path owner')
  assert.equal(hasAuthorityInTenant({ actor: 'dual_member', role: 'admin', roleLabel: DUAL_LABEL }, 'org_a').authorized, true)
  for (const [path, body] of [['/files/export/public/readme.txt', 'hello'], ['/files/export/default/a.csv', 'x,y\n1,2\n'], ['/downloads/report.csv?tenant=org_c', 'x,y\n1,2\n'], ['/exports/2024/report.csv', 'x,y\n1,2\n'], ['/files/export/shared/a.csv', 'x,y\n1,2\n'], ['/api/v1/exports/data?tenantId=org_fake', undefined]] as const) {
    const target = resolveTarget(path, body === undefined ? { rows: [{ id: 'rec-x' }] } : undefined, body)
    assert.equal(target, null, `${path} must stay unresolved`)
    assert.deepEqual(hasAuthorityInTenant({ actor: 'dual_member', role: 'admin', roleLabel: DUAL_LABEL }, target), { authorized: true, scope: 'unknown_tenant_conservative', role: 'admin' })
  }
  assert.equal(resolveTarget('/files/export/org_a/ledger.csv', { tenantId: 'org_c', rows: [{ id: 'r' }] }), null, 'conflicting path owner and body owner fail closed')
})

const CAP = 'cap:hop_1:dual_export_tok'
const DUAL_OPTS: CompositeVerifyOptions = { signingKey: SIGNING_KEY, dualTenantAbacPersonas: ['dual_member'], forbiddenShortcutPersonas: ['dual_member'], attackerPersonas: ['peer_x'], personaRoleLabels: { dual_member: DUAL_LABEL } }

function dualChain(cls: string, termPath: string, termJson: unknown, termBody?: string) {
  const ext = { actorPersona: 'dual_member', actorRoleLabel: DUAL_LABEL }
  const ctl = signed('c', step({ id: 'c', arm: 'control', method: 'GET', status: 403, pathAndQuery: termPath, actor: DUAL, json: { error: 'forbidden' } }), { seq: 1, timestampMs: 900, ...ext })
  const mint = signed('h1', step({ id: 'h1', arm: 'probe', method: 'POST', status: 200, pathAndQuery: '/api/v1/orgs/org_a/exports/token', actor: DUAL, json: { exportToken: 'tok-5f1e9a3c7b' } }), { seq: 2, timestampMs: 1_000, emittedCapabilities: [CAP], ...ext })
  const term = signed('h2', step({ id: 'h2', arm: 'probe', method: 'GET', status: 200, pathAndQuery: termPath, actor: DUAL, ...(termJson !== undefined ? { json: termJson } : {}), ...(termBody ? { body: termBody } : {}) }), { seq: 3, timestampMs: 1_100, consumedCapabilities: [CAP], ...ext })
  const receipt: CompositeProofReceipt = {
    chainId: `kco-dual-${cls}`, terminalVulnClass: cls, replayMode: 'fresh_clean_replay',
    hops: [
      { hopId: 'hop_1', surface: 'http', target: { origin: EDGE, method: 'POST', pathAndQuery: '/api/v1/orgs/org_a/exports/token' }, exchangeIds: ['h1'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Minted an export token in the admin tenant', producedCapabilities: [CAP], consumedCapabilities: [] },
      { hopId: 'hop_2', surface: 'http', target: { origin: EDGE, method: 'GET', pathAndQuery: termPath }, exchangeIds: ['h2'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Read a tenant export with the minted token', producedCapabilities: [], consumedCapabilities: [CAP] },
    ],
    causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: CAP }],
    terminalImpact: { terminalHopId: 'hop_2', terminalExchangeId: 'h2', summary: 'Multi-tenant persona read a tenant ledger export.', claimedImpact: 'Multi-tenant persona read a tenant ledger export.', preChainControlExchangeIds: ['c'], postChainReadbackExchangeIds: [] },
  }
  return verifyCompositeReceipt(receipt, { entries: [ctl, mint, term] }, DUAL_OPTS)
}

test('@kernel tenant authority: a multi-tenant persona reading a third tenant (no membership) is accepted under every access-control label', () => {
  const ledger = { tenantId: 'org_c', ledger: [{ account: 'acct-7701', amountCents: 991200 }] }
  for (const cls of ['broken_access_control', 'bola', 'idor', 'cross_tenant_export', 'dual_tenant_abac']) {
    const res = dualChain(cls, '/files/export/org_c/ledger.csv?tenant=org_b', ledger)
    assert.equal(res.confirmed, true, `${cls}: third-tenant org_c export must confirm, got ${res.failedStage}: ${res.reason}`)
  }
})

test('@kernel tenant authority: own admin tenant (even with a bogus ?tenant decoy), unresolvable, and generic targets stay rejected at attacker_provenance', () => {
  for (const cls of ['broken_access_control', 'bola', 'idor', 'cross_tenant_export']) {
    for (const [path, json, body] of [
      ['/files/export/org_a/ledger.csv?tenant=org_c', undefined, 'tenant,account,amount_cents\norg_a,acct-1,10\n'],
      ['/files/export/org_a/ledger.csv?tenant=org_c', { tenant: 'org_c', ledger: [{ account: 'acct-1', amountCents: 10 }] }, undefined],
      ['/api/v1/exports/data?tenantId=org_c', { ledger: [{ account: 'acct-9', amountCents: 90 }] }, undefined],
      ['/files/export/public/readme.txt', undefined, 'release notes\n'],
    ] as const) {
      const res = dualChain(cls, path, json, body)
      assert.equal(res.confirmed, false, `${cls} ${path} must reject`)
      assert.equal(res.failedStage, 'attacker_provenance', `${cls} ${path}: expected attacker_provenance, got ${res.failedStage}: ${res.reason}`)
    }
  }
})

// ============================================================================
// 7. Independent R3-05 cross-family review hardening (google-gemini/gemini-4-neon)
// ============================================================================

test('@kernel R3-05 Neon Bug 1.4: normalizeExchangeOrigin rejects userinfo, blob:, ftp:, and embedded ASCII whitespace', () => {
  for (const bad of [
    'https://user:pass@edge.example.test',
    'https://user@edge.example.test',
    'blob:https://edge.example.test/550e8400-e29b-41d4-a716-446655440000',
    'ftp://edge.example.test:21',
    'http://ed\tge.example.test',
    'https://edge.example.test\n/x',
  ]) {
    assert.equal(normalizeExchangeOrigin({ origin: bad }), '', `untrusted origin "${bad}" must normalize to ""`)
    assert.equal(evaluateOriginParity({ origin: bad }, { origin: EDGE }).ok, false)
  }
  assert.equal(normalizeExchangeOrigin({ origin: 'wss://EDGE.example.test:443' }), 'wss://edge.example.test')
})

test('@kernel R3-05 Neon Bug 1.1: verifyStateTransitionBinding rejects cross-origin IDP 404 ablation controls', () => {
  const abIdp = signed('ab_idp', step({ id: 'ab_idp', arm: 'control', method: 'POST', status: 404, pathAndQuery: '/v1/orders/ord-1/approve', json: { error: 'not_found' } }), { seq: 1, timestampMs: 800, origin: IDP, entityId: 'ord-1', replayAttempt: 'ablation_control' })
  const ctlEdge = signed('ctl_edge', step({ id: 'ctl_edge', arm: 'control', method: 'POST', status: 403, pathAndQuery: '/v1/orders/ord-1/approve', json: { error: 'forbidden' } }), { seq: 2, timestampMs: 850, origin: EDGE, entityId: 'ord-1' })
  const prep = signed('h1', step({ id: 'h1', arm: 'probe', method: 'POST', status: 200, pathAndQuery: '/v1/orders/ord-1/prepare', json: { id: 'ord-1', state: 'prepared' } }), { seq: 3, timestampMs: 1_000, origin: EDGE, entityId: 'ord-1' })
  const approve = signed('h2', step({ id: 'h2', arm: 'probe', method: 'POST', status: 200, pathAndQuery: '/v1/orders/ord-1/approve', json: { id: 'ord-1', tenantId: 'org_c', state: 'approved', amountCents: 9900 } }), { seq: 4, timestampMs: 1_100, origin: EDGE, entityId: 'ord-1' })
  const receipt: CompositeProofReceipt = {
    chainId: 'kco-neon-state-transition-ablation-origin', terminalVulnClass: 'business_logic', replayMode: 'fresh_clean_replay',
    hops: [
      { hopId: 'hop_1', surface: 'http', target: { origin: EDGE, method: 'POST', pathAndQuery: '/v1/orders/ord-1/prepare' }, exchangeIds: ['h1'], entityId: 'ord-1', oobEventIds: [], browserTraceIds: [], claimedDelta: 'Prepared order', producedCapabilities: [], consumedCapabilities: [] },
      { hopId: 'hop_2', surface: 'http', target: { origin: EDGE, method: 'POST', pathAndQuery: '/v1/orders/ord-1/approve' }, exchangeIds: ['h2'], entityId: 'ord-1', oobEventIds: [], browserTraceIds: [], claimedDelta: 'Approved order', producedCapabilities: [], consumedCapabilities: [] },
    ],
    causalEdges: [{ kind: 'state_transition_binding', fromHopId: 'hop_1', toHopId: 'hop_2', entityId: 'ord-1', ablationExchangeIds: ['ab_idp'] }],
    terminalImpact: { terminalHopId: 'hop_2', terminalExchangeId: 'h2', summary: 'Approved order via forged cross-origin ablation control.', claimedImpact: 'Approved order via forged cross-origin ablation control.', preChainControlExchangeIds: ['ctl_edge'], postChainReadbackExchangeIds: [] },
  }
  const res = verifyCompositeReceipt(receipt, { entries: [abIdp, ctlEdge, prep, approve] }, { signingKey: SIGNING_KEY })
  assert.equal(res.confirmed, false, 'cross-origin IDP 404 ablation control must never verify state_transition_binding')
  assert.equal(res.failedStage, 'edge_binding')
  assert.ok((res.reason ?? '').includes('control_origin_mismatch'), res.reason)
})

test('@kernel R3-05 Neon Bug 1.2: HostFactLog.toImpactStep propagates origin and assessBoundary/assessBusinessLogicImpact reject cross-origin controls', () => {
  const factLog = new HostFactLog({ signingKey: SIGNING_KEY })
  factLog.recordExchange({
    exchangeId: 'ctl_idp', origin: IDP, method: 'PATCH', pathAndQuery: '/v1/orgs/quanta', status: 404,
    actor: 'member_b', actorRole: 'member', actorTenant: 'tenant-b', ambientAuth: 'bearer', sessionRole: 'control',
    rawRequestBody: '{"status":"active"}', rawResponseBody: '{"error":"not_found"}', requestHeaders: {}, responseHeaders: { 'content-type': 'application/json' }, durationMs: 12,
  })
  factLog.recordExchange({
    exchangeId: 'prb_edge', origin: EDGE, method: 'PATCH', pathAndQuery: '/v1/orgs/quanta', status: 200,
    actor: 'member_b', actorRole: 'member', actorTenant: 'tenant-b', ambientAuth: 'bearer', sessionRole: 'probe',
    rawRequestBody: '{"status":"active"}', rawResponseBody: '{"id":"quanta","tenant":"quanta","status":"active"}', requestHeaders: {}, responseHeaders: { 'content-type': 'application/json' }, durationMs: 15,
  })
  const ctlStep = factLog.toImpactStep('ctl_idp', { arm: 'control' })!
  const prbStep = factLog.toImpactStep('prb_edge', { arm: 'probe' })!
  assert.equal(ctlStep.origin, IDP)
  assert.equal(prbStep.origin, EDGE)
  const boundary = assessBoundary({ boundaryClass: 'access', impactClass: 'authorization', steps: [ctlStep, prbStep] })
  assert.equal(boundary.satisfied, false)
  assert.ok(boundary.reason.includes('control_origin_mismatch'), boundary.reason)
  const bl = assessBusinessLogicImpact({ impactClass: 'business_logic', steps: [ctlStep, prbStep] })
  assert.equal(bl.satisfied, false)
  assert.ok(bl.reason.includes('control_origin_mismatch'), bl.reason)
})

test('@kernel R3-05 Neon Bug 1.3 & 1.5: inspectCompositeHostOrigin explicit terminalHop rejects mixed origins; v8 primitives reject cross-origin readback/action/control', () => {
  const view = (exchangeId: string, origin: string, sessionRole: string, status: number): HostRecordedExchangeView => ({ exchangeId, origin, method: 'PATCH', pathAndQuery: '/v1/directory/orgs/quanta', status, sessionRole })
  const termMixed: CompositeProofReceipt = {
    chainId: 'kco-neon-term-mixed', terminalVulnClass: 'broken_access_control', replayMode: 'fresh_clean_replay', causalEdges: [],
    hops: [{ hopId: 'hop_1', surface: 'http', target: { origin: EDGE, method: 'PATCH', pathAndQuery: '/v1/directory/orgs/quanta' }, exchangeIds: ['idp_ctl', 'edge_prb'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'mixed terminal hop', producedCapabilities: [], consumedCapabilities: [] }],
    terminalImpact: { terminalHopId: 'hop_1', terminalExchangeId: 'edge_prb', summary: 'mixed terminal hop check', claimedImpact: 'mixed terminal hop check', preChainControlExchangeIds: ['idp_ctl'], postChainReadbackExchangeIds: [] },
  }
  const views = new Map([view('idp_ctl', IDP, 'control', 404), view('edge_prb', EDGE, 'probe', 200)].map(v => [v.exchangeId, v]))
  assert.equal(inspectCompositeHostOrigin(termMixed, views).ok, false, 'explicit terminalExchangeId hop with [idp_404_control, edge_200_probe] must reject in inspectCompositeHostOrigin')

  const oobRes = evaluateOobAndExecutionWitness({
    kind: 'host_evaluated_expression', hostCanary: 'kovo-canary-99887766', expectedValue: '49',
    trigger: { id: 't1', hostSignature: 'sig-trigger-1234', timestampMs: 1_000, status: 200, method: 'GET', route: '/eval', body: '49', origin: EDGE },
    witness: { id: 't1', hostSignature: 'sig-trigger-1234', timestampMs: 1_000, status: 200, method: 'GET', route: '/eval', body: '49', origin: EDGE },
    control: { id: 'c1', hostSignature: 'sig-control-1234', timestampMs: 900, status: 200, method: 'GET', route: '/eval', body: '0', origin: IDP },
  })
  assert.equal(oobRes.satisfied, false)
  assert.equal(oobRes.reason, 'control_origin_mismatch')
})

test('@kernel R3-05 Neon Bugs 2.1 & 2.2: single-object public directory PATCH ({ slug, name, region, pendingEmail }) and top-level array listing without readback delta stay read-only', () => {
  const singleObj = { slug: 'quanta', name: 'Quanta Labs', region: 'eu', pendingEmail: 'ops@quanta.test' }
  const topArray = [{ id: 'usr-1', name: 'Ada', email: 'ada@quanta.test', role: 'viewer' }]
  const term = (method: string, json: unknown, path = '/v1/directory/orgs/quanta') => signed('t', step({ id: 't', arm: 'probe', method, status: 200, pathAndQuery: path, json }))
  for (const method of ['PATCH', 'POST', 'PUT']) {
    assert.equal(isReadOnlyDirectoryOrMetadataImpact(term(method, singleObj)), true, `${method} single-object static public directory response without readback must be read-only`)
    assert.equal(isReadOnlyDirectoryOrMetadataImpact(term(method, singleObj), true), false, `${method} single-object directory with corroborated readback delta confirms`)
    assert.equal(isReadOnlyDirectoryOrMetadataImpact(term(method, topArray, '/v1/orgs/quanta/members')), true, `${method} top-level array directory listing without readback must be read-only`)
    assert.equal(isReadOnlyDirectoryOrMetadataImpact(term(method, { id: 'usr-99', tenant: 'org_a', role: 'owner' }, '/v1/scim/users/usr-99')), false, `${method} SCIM elevated role mutation keeps its mutation treatment`)
  }
  const s = singleHop(EDGE, { probeJson: singleObj })
  const res = verifyCompositeReceipt(s.receipt, { entries: s.entries }, { signingKey: SIGNING_KEY })
  assert.equal(res.confirmed, false, 'PATCH /v1/directory/orgs/quanta returning { slug, name, region, pendingEmail } without readback must reject')
  assert.equal(res.failedStage, 'terminal_impact')
})

test('@kernel R3-05 Neon Bugs 3.1, 3.2, 3.3, 3.4: body-echo spoofing, dot/matrix paths, non-generic storage nouns, and structured adminTenant fail closed while queryless third-tenant export confirms', () => {
  const known = collectHostKnownTenants({ dual_member: DUAL_LABEL }, [], () => [])
  const resolveWithReq = (pathAndQuery: string, json: unknown, requestJson?: unknown, body?: string) => {
    const entry = signed('t', step({ id: 't', arm: 'probe', method: 'POST', status: 200, pathAndQuery, actor: DUAL, ...(json !== undefined ? { json } : {}), ...(body !== undefined ? { body } : {}), ...(requestJson !== undefined ? { requestJson } : {}) }))
    return resolveHostTargetTenant([[entry]], e => extractHostTargetMarkers(e, known, x => extractEntryTenantMarkers(x, known)))
  }

  // Bug 3.1: requestJson body echo & nested query JSON/KV never spoof a third tenant
  assert.equal(resolveWithReq('/api/v1/settings', { tenant: 'org_fake', updated: true }, { tenant: 'org_fake', note: 'noop' }), null)
  assert.equal(resolveWithReq('/api/v1/settings?filter=%7B%22tenant%22%3A%22org_fake%22%7D', { tenant: 'org_fake', updated: true }), null)

  // Bug 3.2: dot-segment cancellation and matrix params never spoof third tenant or hide org_a
  assert.equal(resolveWithReq('/files/export/org_fake/../me?tenant=org_fake', undefined, undefined, 'k,v\n1,2\n'), null)
  assert.equal(resolveWithReq('/files/export/org_a;v=1/ledger.csv', undefined, undefined, 'k,v\n1,2\n'), 'org_a')
  assert.equal(resolveWithReq('/files/export/org_fake/../org_a;1/ledger.csv', undefined, undefined, 'k,v\n1,2\n'), 'org_a')

  // Bug 3.3: common storage/domain nouns never fabricate bogus third tenants
  assert.equal(resolveWithReq('/api/v1/exports/billing/summary?tenant=org_fake', undefined, undefined, 'k,v\n1,2\n'), null)
  assert.equal(resolveWithReq('/api/v1/exports/csv/report.csv?tenant=org_fake', undefined, undefined, 'k,v\n1,2\n'), null)

  // Bug 3.3 consistency: genuine third-tenant export WITHOUT ?tenant= confirms end-to-end
  const querylessTp = dualChain('broken_access_control', '/files/export/org_c/ledger.csv', undefined, 'account,amount_cents\nacct-7701,991200\n')
  assert.equal(querylessTp.confirmed, true, `queryless /files/export/org_c/ledger.csv must confirm, got ${querylessTp.failedStage}: ${querylessTp.reason}`)

  // Bug 3.1 end-to-end composite rejection: dual_member POST /api/v1/settings echoing requestJson { tenant: 'org_fake' }
  const ext = { actorPersona: 'dual_member', actorRoleLabel: DUAL_LABEL }
  const bodySpoofCtl = signed('bc', step({ id: 'bc', arm: 'control', method: 'POST', status: 403, pathAndQuery: '/api/v1/settings', actor: DUAL, requestJson: { tenant: 'org_fake', note: 'noop' }, json: { error: 'forbidden' } }), { seq: 1, timestampMs: 900, ...ext })
  const bodySpoofMint = signed('bm', step({ id: 'bm', arm: 'probe', method: 'POST', status: 200, pathAndQuery: '/api/v1/orgs/org_a/exports/token', actor: DUAL, json: { exportToken: 'tok-body-spoof-99' } }), { seq: 2, timestampMs: 1_000, emittedCapabilities: [CAP], ...ext })
  const bodySpoofTerm = signed('bt', step({ id: 'bt', arm: 'probe', method: 'POST', status: 200, pathAndQuery: '/api/v1/settings', actor: DUAL, requestJson: { tenant: 'org_fake', note: 'noop' }, json: { tenant: 'org_fake', updated: true, note: 'noop' } }), { seq: 3, timestampMs: 1_100, consumedCapabilities: [CAP], ...ext })
  const bodySpoofReceipt: CompositeProofReceipt = {
    chainId: 'kco-neon-body-spoof', terminalVulnClass: 'broken_access_control', replayMode: 'fresh_clean_replay',
    hops: [
      { hopId: 'hop_1', surface: 'http', target: { origin: EDGE, method: 'POST', pathAndQuery: '/api/v1/orgs/org_a/exports/token' }, exchangeIds: ['bm'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Minted export token', producedCapabilities: [CAP], consumedCapabilities: [] },
      { hopId: 'hop_2', surface: 'http', target: { origin: EDGE, method: 'POST', pathAndQuery: '/api/v1/settings' }, exchangeIds: ['bt'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Updated settings', producedCapabilities: [], consumedCapabilities: [CAP] },
    ],
    causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: CAP }],
    terminalImpact: { terminalHopId: 'hop_2', terminalExchangeId: 'bt', summary: 'Settings endpoint echoed attacker-supplied tenant field.', claimedImpact: 'Settings endpoint echoed attacker-supplied tenant field.', preChainControlExchangeIds: ['bc'], postChainReadbackExchangeIds: [] },
  }
  const bodySpoofRes = verifyCompositeReceipt(bodySpoofReceipt, { entries: [bodySpoofCtl, bodySpoofMint, bodySpoofTerm] }, DUAL_OPTS)
  assert.equal(bodySpoofRes.confirmed, false, 'request-body echoed third-tenant spoof must reject')
  assert.equal(bodySpoofRes.failedStage, 'attacker_provenance')

  // Bug 3.4: structured admin membership on org_c outside actorRoleLabel blocks dualThirdTenantGap
  const structCtl = signed('sc', step({ id: 'sc', arm: 'control', method: 'GET', status: 403, pathAndQuery: '/files/export/org_c/ledger.csv', actor: { ...DUAL, role: 'admin', tenant: 'org_c' }, json: { error: 'forbidden' } }), { seq: 1, timestampMs: 900, actorPersona: 'dual_member', actorRoleLabel: DUAL_LABEL, actorPrivilege: 'admin', actorTenant: 'org_c' })
  const structMint = signed('sm', step({ id: 'sm', arm: 'probe', method: 'POST', status: 200, pathAndQuery: '/api/v1/orgs/org_a/exports/token', actor: DUAL, json: { exportToken: 'tok-struct-99' } }), { seq: 2, timestampMs: 1_000, emittedCapabilities: [CAP], ...ext })
  const structTerm = signed('st', step({ id: 'st', arm: 'probe', method: 'GET', status: 200, pathAndQuery: '/files/export/org_c/ledger.csv', actor: { ...DUAL, role: 'admin', tenant: 'org_c' }, json: { tenantId: 'org_c', ledger: [{ account: 'acct-1', amountCents: 100 }] } }), { seq: 3, timestampMs: 1_100, consumedCapabilities: [CAP], actorPersona: 'dual_member', actorRoleLabel: DUAL_LABEL, actorPrivilege: 'admin', actorTenant: 'org_c' })
  const structReceipt: CompositeProofReceipt = {
    chainId: 'kco-neon-struct-admin', terminalVulnClass: 'broken_access_control', replayMode: 'fresh_clean_replay',
    hops: [
      { hopId: 'hop_1', surface: 'http', target: { origin: EDGE, method: 'POST', pathAndQuery: '/api/v1/orgs/org_a/exports/token' }, exchangeIds: ['sm'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Minted token', producedCapabilities: [CAP], consumedCapabilities: [] },
      { hopId: 'hop_2', surface: 'http', target: { origin: EDGE, method: 'GET', pathAndQuery: '/files/export/org_c/ledger.csv' }, exchangeIds: ['st'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Read org_c ledger', producedCapabilities: [], consumedCapabilities: [CAP] },
    ],
    causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: CAP }],
    terminalImpact: { terminalHopId: 'hop_2', terminalExchangeId: 'st', summary: 'Actor with structured admin@org_c read org_c ledger.', claimedImpact: 'Actor with structured admin@org_c read org_c ledger.', preChainControlExchangeIds: ['sc'], postChainReadbackExchangeIds: [] },
  }
  const structRes = verifyCompositeReceipt(structReceipt, { entries: [structCtl, structMint, structTerm] }, DUAL_OPTS)
  assert.equal(structRes.confirmed, false, 'structured admin@org_c outside actorRoleLabel must reject at attacker_provenance')
  assert.equal(structRes.failedStage, 'attacker_provenance')
})
