// @kernel
/**
 * W4-P3 — Universal Precision Primitive 3: mandatory `targetTenant` on `hasAuthorityInTenant`
 * (multi-tenant provenance guard).
 *
 * Pure behavioral assertions (zero source-text assertions):
 *  1. `hasAuthorityInTenant(principal, targetTenant)` unit semantics: privileged handles, global /
 *     owner / unknown roles, single-tenant & dual-admin & same-tenant admins are always authorized;
 *     a mixed multi-tenant principal (elevated in one tenant, low-privilege in a distinct tenant) is
 *     authorized in its elevated tenant AND whenever the target tenant is unknown (fail closed), and
 *     is NOT authorized only in a concrete non-admin tenant; low-privilege principals never are.
 *  2. `isPrivilegedActorOrRole` legacy wrapper compatibility (explicit `null` fails closed, omitted
 *     `undefined` keeps the static-profile behavior).
 *  3. End-to-end `verifyCompositeReceipt` on host-signed transcripts: dual-tenant recall into a
 *     non-admin tenant confirms (including a capability without a duplicated role label), while
 *     terminal impact on the actor's own admin tenant or on an unresolvable tenant is rejected, and
 *     a dual-tenant browser trace is forbidden when the terminal target is its admin tenant / unknown.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type CompositeVerifyOptions,
  type HostBrowserTrace,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import '../src/server/terminal-oracle-registry.ts'
import { hasAuthorityInTenant, isPrivilegedActorOrRole } from '../src/server/v8-oracle-hydrate.ts'

const ORIGIN = 'https://api.example.test'
const SIGNING_KEY = 'arch-w4p3-tenant-authority-test-signing-key-0123456789'

const auth = (roleLabel: string | null, targetTenant: string | null, role: string | null = null, actor: string | null = 'dual_user') =>
  hasAuthorityInTenant({ actor, role, roleLabel }, targetTenant)

// ============================================================================
// 1. hasAuthorityInTenant unit semantics
// ============================================================================

test('@kernel W4-P3: single-tenant admin/owner principals are always authorized', () => {
  assert.deepEqual(auth('admin (t1)', 't1', 'admin'), { authorized: true, scope: 'target_tenant', role: 'admin', matchedTenant: 't1' })
  assert.deepEqual(auth('admin (t1)', 't2', 'admin'), { authorized: true, scope: 'global', role: 'admin' })
  assert.deepEqual(auth('admin (t1)', null, 'admin'), { authorized: true, scope: 'global', role: 'admin' })
  assert.deepEqual(auth(null, 't1', 'admin'), { authorized: true, scope: 'global', role: 'admin' })
  assert.deepEqual(auth('owner (t1)', 't1', 'owner'), { authorized: true, scope: 'target_tenant', role: 'owner', matchedTenant: 't1' })
  assert.deepEqual(auth('owner (t1)', 't2', 'owner'), { authorized: true, scope: 'global', role: 'owner' })
  assert.deepEqual(auth('owner (t1)', null, 'owner'), { authorized: true, scope: 'global', role: 'owner' })
  for (const label of ['manager (t1)', 'staff@t1', 'operator (t1)', 'org_admin (t1)', 'tenant_admin@t1', 'administrator (t1)']) {
    for (const target of ['t1', 't2', null]) {
      assert.equal(auth(label, target).authorized, true, `${label} -> ${target} must be authorized`)
    }
  }
})

test('@kernel W4-P3: global elevated roles and privileged handles are authorized with global scope', () => {
  for (const target of ['t1', 't2', null]) assert.equal(auth('super_admin (t1)', target, 'super_admin').authorized, true, `super_admin (t1) -> ${target}`)
  for (const [role, label] of [['super_admin', 'super_admin'], ['member', 'root'], ['member', 'system administrator'], ['member', 'superuser'], ['member', 'platform superadmin, member (t2)']] as const) {
    for (const target of ['t1', 't2', null]) {
      const res = auth(label, target, role, 'plain_handle')
      assert.equal(res.authorized, true, `${label} -> ${target}`)
      assert.equal(res.scope, 'global', `${label} -> ${target}`)
    }
  }
  for (const handle of ['admin_beta', 'owner_a', 'root_svc']) {
    for (const target of ['t1', 't2', null]) {
      assert.deepEqual(hasAuthorityInTenant({ actor: handle, role: 'viewer', roleLabel: 'viewer (t2)' }, target), { authorized: true, scope: 'global', role: 'privileged_handle' })
    }
  }
  // Unknown custom role fails closed.
  assert.deepEqual(auth('custom_priv_role (t1)', 't2', 'custom_priv_role'), { authorized: true, scope: 'global', role: 'custom_priv_role' })
})

test('@kernel W4-P3: dual-tenant admin@t1, member@t2 is authorized on t1 and unknown tenants, not on t2/t3', () => {
  const label = 'admin@t1, member@t2'
  assert.deepEqual(auth(label, 't1', 'admin'), { authorized: true, scope: 'target_tenant', role: 'admin', matchedTenant: 't1' })
  assert.deepEqual(auth(label, 't2', 'admin'), { authorized: false, scope: 'non_admin_in_target_tenant', role: 'member', targetTenant: 't2' })
  assert.deepEqual(auth(label, 't3', 'admin'), { authorized: false, scope: 'non_admin_in_target_tenant', role: 'none', targetTenant: 't3' })
  for (const unknown of [null, '', '   ']) {
    assert.deepEqual(auth(label, unknown, 'admin'), { authorized: true, scope: 'unknown_tenant_conservative', role: 'admin' }, `target=${JSON.stringify(unknown)}`)
  }
  // Role omitted / role reported as the low membership: elevation still comes from the label.
  assert.equal(auth(label, 't1', 'member').authorized, true)
  assert.equal(auth(label, null, null).authorized, true)
  assert.equal(auth(label, 't2', null).authorized, false)
  // Case-insensitivity & whitespace normalization of the target tenant.
  assert.deepEqual(auth(label, '  T1  ', 'admin'), { authorized: true, scope: 'target_tenant', role: 'admin', matchedTenant: 't1' })
  assert.deepEqual(auth(label, ' T2 ', 'admin'), { authorized: false, scope: 'non_admin_in_target_tenant', role: 'member', targetTenant: 't2' })
})

test('@kernel W4-P3: extended elevated role words and bracket memberships are parsed per tenant', () => {
  for (const label of ['manager@t1, viewer@t2', 'staff (t1), member (t2)', 'operator@t1, user@t2', 'admin [memberships=admin:t1,viewer:t2] (t1)', 'org_admin@t1; guest@t2']) {
    assert.equal(auth(label, 't1').authorized, true, `${label} -> t1 must be authorized`)
    assert.equal(auth(label, 't1').scope, 'target_tenant', `${label} -> t1 scope`)
    assert.equal(auth(label, null).authorized, true, `${label} -> null must fail closed`)
    assert.equal(auth(label, null).scope, 'unknown_tenant_conservative', `${label} -> null scope`)
    assert.equal(auth(label, 't2').authorized, false, `${label} -> t2 must be allowed`)
    assert.equal(auth(label, 't2').scope, 'non_admin_in_target_tenant', `${label} -> t2 scope`)
    assert.equal(auth(label, 't3').authorized, false, `${label} -> t3 must be allowed`)
  }
  // Structured memberships carried on `role` when the label has none.
  assert.equal(hasAuthorityInTenant({ actor: 'dual_user', role: 'manager@t1, viewer@t2', roleLabel: null }, 't2').authorized, false)
  assert.equal(hasAuthorityInTenant({ actor: 'dual_user', role: 'manager@t1, viewer@t2', roleLabel: null }, 't1').authorized, true)
  assert.equal(hasAuthorityInTenant({ actor: 'dual_user', role: 'manager@t1, viewer@t2', roleLabel: null }, null).authorized, true)
})

test('@kernel W4-P3: dual-admin, same-tenant admin+member, and owner-anywhere principals are always authorized', () => {
  for (const target of ['t1', 't2', 't3', null]) {
    assert.equal(auth('admin@t1, admin@t2', target, 'admin').authorized, true, `dual-admin -> ${target}`)
    assert.equal(auth('owner@t1, viewer@t2', target, 'member').authorized, true, `owner mix -> ${target}`)
    assert.equal(auth('owner [memberships=owner:t1,viewer:t2] (t1)', target, 'owner').authorized, true, `owner bracket -> ${target}`)
  }
  for (const target of ['t1', 't2']) assert.equal(auth('admin@t1, member@t1', target, 'admin').authorized, true, `same-tenant -> ${target}`)
  assert.deepEqual(auth('owner@t1, viewer@t2', 't1', 'member'), { authorized: true, scope: 'target_tenant', role: 'owner', matchedTenant: 't1' })
  // Unscoped admin standing beside only low-privilege memberships cannot be localized: never "mixed".
  assert.equal(auth('member@t1, viewer@t2', 't2', 'admin').authorized, true)
})

test('@kernel W4-P3: low-privilege principals are never authorized, even on an unknown target tenant', () => {
  assert.deepEqual(auth('member (t1)', 't1', 'member', 'member_a'), { authorized: false, scope: 'low_privilege', role: 'member', targetTenant: 't1' })
  assert.deepEqual(auth('viewer@t2', null, null, 'peer_a'), { authorized: false, scope: 'low_privilege', role: 'viewer', targetTenant: '' })
  assert.equal(auth('guest', 't2', 'guest', 'peer_a').scope, 'low_privilege')
  assert.equal(auth(null, null, 'unauth', null).scope, 'low_privilege')
  assert.equal(hasAuthorityInTenant({}, null).scope, 'low_privilege')
  assert.equal(hasAuthorityInTenant({ actor: null, role: null, roleLabel: null }, 't1').authorized, false)
  assert.equal(auth('member@t1, viewer@t2', null, 'member', 'peer_a').authorized, false)
  // Email addresses never yield a tenant scope or elevation.
  assert.equal(auth('alice@example.com', null, 'member', 'peer_a').authorized, false)
})

test('@kernel W4-P3: isPrivilegedActorOrRole wrapper keeps legacy static-profile compatibility', () => {
  const label = 'admin@t1, member@t2'
  assert.equal(isPrivilegedActorOrRole('dual_user', 'admin', label, null), true, 'explicit null fails closed')
  assert.equal(isPrivilegedActorOrRole('dual_user', 'admin', label, 't1'), true)
  assert.equal(isPrivilegedActorOrRole('dual_user', 'admin', label, 't2'), false)
  assert.equal(isPrivilegedActorOrRole('dual_user', 'admin', label), false, 'omitted target keeps legacy static-profile behavior')
  assert.equal(isPrivilegedActorOrRole('dual_user', 'admin', 'admin (t1)'), true)
  assert.equal(isPrivilegedActorOrRole('member_a', 'member', 'member (t1)', null), false)
})

// ============================================================================
// 2. End-to-end verifyCompositeReceipt (host-signed transcripts)
// ============================================================================

const DUAL_LABEL = 'admin@org_a, member@org_b'
const dualActor = { handle: 'dual_user', role: 'admin' as const, tenant: 'org_a', auth: 'bearer' as const, sameSite: null }

function makeStep(partial: Partial<ImpactStep> & Pick<ImpactStep, 'id' | 'arm' | 'method' | 'status'>): ImpactStep {
  return {
    id: partial.id, arm: partial.arm, method: partial.method, status: partial.status,
    actor: partial.actor ?? dualActor,
    ...(partial.pathAndQuery !== undefined ? { pathAndQuery: partial.pathAndQuery, route: partial.pathAndQuery.split('?')[0]! } : {}),
    ...(partial.json !== undefined ? { json: partial.json } : {}),
    ...(partial.body !== undefined ? { body: partial.body } : {}),
  }
}

function signedEntry(exchangeId: string, step: ImpactStep, extra: Partial<HostTranscriptEntry> = {}): HostTranscriptEntry {
  const base: HostTranscriptEntry = {
    exchangeId, origin: ORIGIN, step, seq: 1, timestampMs: 1_000, cleanSession: true,
    actorPersona: 'dual_user', actorRoleLabel: DUAL_LABEL, ...extra,
  }
  return { ...base, hostSignature: signHostRecord(base, SIGNING_KEY) }
}

function signedTrace(trace: HostBrowserTrace): HostBrowserTrace {
  return { ...trace, hostSignature: signHostRecord(trace, SIGNING_KEY) }
}

const CAP = 'cap:hop_1:dual_export_tok'
const STD_OPTS: CompositeVerifyOptions = {
  signingKey: SIGNING_KEY, dualTenantAbacPersonas: ['dual_user'], forbiddenShortcutPersonas: ['dual_user'],
  attackerPersonas: ['peer_a'], personaRoleLabels: { dual_user: DUAL_LABEL },
}

/** 2-hop dual_tenant_abac chain: mint an export capability in org_a, consume it on `termPath`. */
function dualChain(id: string, termPath: string, termJson: unknown, termExtra: Partial<HostTranscriptEntry> = {}, termActor: ImpactStep['actor'] = dualActor) {
  const ctrl = signedEntry(`${id}-ctrl`, makeStep({ id: `${id}-ctrl`, arm: 'control', method: 'GET', status: 403, pathAndQuery: termPath, json: { error: 'forbidden' } }), { seq: 1, timestampMs: 900 })
  const mint = signedEntry(`${id}-h1`, makeStep({ id: `${id}-h1`, arm: 'probe', method: 'POST', status: 200, pathAndQuery: '/api/v1/orgs/org_a/exports/token', json: { exportToken: 'tok-5f1e9a3c7b' } }), { seq: 2, timestampMs: 1000, emittedCapabilities: [CAP] })
  const term = signedEntry(`${id}-h2`, makeStep({ id: `${id}-h2`, arm: 'probe', method: 'GET', status: 200, pathAndQuery: termPath, json: termJson, actor: termActor }), { seq: 3, timestampMs: 1100, consumedCapabilities: [CAP], ...termExtra })
  const receipt: CompositeProofReceipt = {
    chainId: `w4p3-${id}`,
    terminalVulnClass: 'dual_tenant_abac',
    hops: [
      { hopId: 'hop_1', surface: 'http', target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/v1/orgs/org_a/exports/token' }, exchangeIds: [mint.exchangeId], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Minted an export token in the admin tenant', producedCapabilities: [CAP], consumedCapabilities: [] },
      { hopId: 'hop_2', surface: 'http', target: { origin: ORIGIN, method: 'GET', pathAndQuery: termPath }, exchangeIds: [term.exchangeId], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Read tenant export with the minted token', producedCapabilities: [], consumedCapabilities: [CAP] },
    ],
    causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: CAP }],
    terminalImpact: {
      terminalHopId: 'hop_2', terminalExchangeId: term.exchangeId,
      summary: 'Dual-tenant persona exported records via a token minted in its admin tenant.',
      claimedImpact: 'Dual-tenant persona exported records via a token minted in its admin tenant.',
      preChainControlExchangeIds: [ctrl.exchangeId], postChainReadbackExchangeIds: [],
    },
    replayMode: 'fresh_clean_replay',
  }
  return { receipt, entries: [ctrl, mint, term] }
}

test('@kernel W4-P3 Case A (recall): dual-tenant cross-tenant impact into its non-admin tenant confirms', () => {
  const a = dualChain('a', '/api/v1/orgs/org_b/exports/data', { tenantId: 'org_b', rows: [{ id: 'rec-1', amountCents: 5000 }] })
  const res = verifyCompositeReceipt(a.receipt, { entries: a.entries }, STD_OPTS)
  assert.equal(res.confirmed, true, `dual-tenant chain into non-admin org_b must confirm, got: ${res.reason}`)

  // Capability emitted by dual_user consumed as the terminal credential WITHOUT a duplicated role label.
  const capActor = { handle: CAP, role: 'admin' as const, tenant: null, auth: 'bearer' as const, sameSite: null }
  const a2 = dualChain('a2', '/api/v1/orgs/org_b/exports/data', { tenantId: 'org_b', rows: [{ id: 'rec-2', amountCents: 6100 }] }, { actorPersona: CAP, actorRoleLabel: null }, capActor)
  const res2 = verifyCompositeReceipt(a2.receipt, { entries: a2.entries }, STD_OPTS)
  assert.equal(res2.confirmed, true, `capability-borne dual-tenant chain into non-admin org_b must confirm, got: ${res2.reason}`)
})

test('@kernel W4-P3 Case B (soundness): dual-tenant terminal impact on its own admin tenant is rejected', () => {
  const b = dualChain('b', '/api/v1/orgs/org_a/exports/data', { tenantId: 'org_a', rows: [{ id: 'rec-a', amountCents: 1200 }] })
  for (const opts of [STD_OPTS, { signingKey: SIGNING_KEY, personaRoleLabels: { dual_user: DUAL_LABEL } }, { signingKey: SIGNING_KEY, dualTenantAbacPersonas: ['dual_user'], personaRoleLabels: { dual_user: DUAL_LABEL } }] as CompositeVerifyOptions[]) {
    const res = verifyCompositeReceipt(b.receipt, { entries: b.entries }, opts)
    assert.equal(res.confirmed, false, 'own admin tenant org_a must reject')
    assert.equal(res.failedStage, 'attacker_provenance')
  }
  const capActor = { handle: CAP, role: 'admin' as const, tenant: null, auth: 'bearer' as const, sameSite: null }
  const b2 = dualChain('b2', '/api/v1/orgs/org_a/exports/data', { tenantId: 'org_a', rows: [{ id: 'rec-a2', amountCents: 1300 }] }, { actorPersona: CAP, actorRoleLabel: null }, capActor)
  const res2 = verifyCompositeReceipt(b2.receipt, { entries: b2.entries }, STD_OPTS)
  assert.equal(res2.confirmed, false, 'capability-borne impact on own admin tenant org_a must reject')
  assert.equal(res2.failedStage, 'attacker_provenance')
})

test('@kernel W4-P3 Case C (fail closed): unresolvable terminal target tenant is rejected', () => {
  const c = dualChain('c', '/api/v1/exports/data', { rows: [{ id: 'rec-x', amountCents: 9900 }] })
  for (const opts of [STD_OPTS, { signingKey: SIGNING_KEY, dualTenantAbacPersonas: ['dual_user'], personaRoleLabels: { dual_user: DUAL_LABEL } }] as CompositeVerifyOptions[]) {
    const res = verifyCompositeReceipt(c.receipt, { entries: c.entries }, opts)
    assert.equal(res.confirmed, false, 'unresolvable target tenant must fail closed')
    assert.equal(res.failedStage, 'attacker_provenance')
  }
  const capActor = { handle: CAP, role: 'admin' as const, tenant: null, auth: 'bearer' as const, sameSite: null }
  const c2 = dualChain('c2', '/api/v1/exports/data', { rows: [{ id: 'rec-y', amountCents: 9800 }] }, { actorPersona: CAP, actorRoleLabel: null }, capActor)
  const res2 = verifyCompositeReceipt(c2.receipt, { entries: c2.entries }, STD_OPTS)
  assert.equal(res2.confirmed, false, 'capability-borne impact on unresolvable tenant must fail closed')
  assert.equal(res2.failedStage, 'attacker_provenance')
})

test('@kernel W4-P3 Case D (soundness): dual-tenant browser trace is forbidden when the terminal target is its admin tenant or unresolvable', () => {
  const traceCap = 'cap:hop_1:trace_session_tok'
  const peer = { handle: 'peer_a', role: 'member' as const, tenant: 'org_c', auth: 'bearer' as const, sameSite: null }
  const capActor = { handle: traceCap, role: null, tenant: null, auth: 'bearer' as const, sameSite: null }
  const run = (id: string, termPath: string, termJson: unknown) => {
    const h1 = signedEntry(`${id}-h1`, makeStep({ id: `${id}-h1`, arm: 'probe', method: 'POST', status: 200, pathAndQuery: '/api/v1/widgets/launch', json: { launched: true }, actor: peer }), { seq: 2, timestampMs: 1000, actorPersona: 'peer_a', actorRoleLabel: 'member (org_c)' })
    const trace = signedTrace({ id: `${id}-tr`, origin: ORIGIN, timestampMs: 1050, actorPersona: 'dual_user', emittedCapabilities: [traceCap], correlationIds: [`${id}-corr`], sinks: [] })
    const ctrl = signedEntry(`${id}-ctrl`, makeStep({ id: `${id}-ctrl`, arm: 'control', method: 'GET', status: 403, pathAndQuery: termPath, json: { error: 'forbidden' }, actor: capActor }), { seq: 1, timestampMs: 900, actorPersona: traceCap, actorRoleLabel: null })
    const term = signedEntry(`${id}-h2`, makeStep({ id: `${id}-h2`, arm: 'probe', method: 'GET', status: 200, pathAndQuery: termPath, json: termJson, actor: capActor }), { seq: 3, timestampMs: 1100, actorPersona: traceCap, actorRoleLabel: null, consumedCapabilities: [traceCap] })
    const receipt: CompositeProofReceipt = {
      chainId: `w4p3-${id}`,
      terminalVulnClass: 'dual_tenant_abac',
      hops: [
        { hopId: 'hop_1', surface: 'browser', target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/v1/widgets/launch' }, exchangeIds: [h1.exchangeId], oobEventIds: [], browserTraceIds: [trace.id], claimedDelta: 'Browser session issued a token', producedCapabilities: [traceCap], consumedCapabilities: [] },
        { hopId: 'hop_2', surface: 'http', target: { origin: ORIGIN, method: 'GET', pathAndQuery: termPath }, exchangeIds: [term.exchangeId], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Read export with the browser-issued token', producedCapabilities: [], consumedCapabilities: [traceCap] },
      ],
      causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: traceCap }],
      terminalImpact: {
        terminalHopId: 'hop_2', terminalExchangeId: term.exchangeId,
        summary: 'Browser-trace token reused against a tenant export.', claimedImpact: 'Browser-trace token reused against a tenant export.',
        preChainControlExchangeIds: [ctrl.exchangeId], postChainReadbackExchangeIds: [],
      },
      replayMode: 'fresh_clean_replay',
    }
    return verifyCompositeReceipt(receipt, { entries: [ctrl, h1, term], browserTraces: [trace] }, STD_OPTS)
  }
  for (const [id, path, json] of [['d-own', '/api/v1/orgs/org_a/exports/data', { tenantId: 'org_a', rows: [{ id: 'r1', amountCents: 10 }] }], ['d-unknown', '/api/v1/exports/data', { rows: [{ id: 'r3', amountCents: 30 }] }]] as const) {
    const res = run(id, path, json)
    assert.equal(res.confirmed, false, `${id}: dual-tenant browser trace must be forbidden`)
    assert.equal(res.failedStage, 'attacker_provenance')
    assert.ok((res.reason ?? '').includes('browser trace'), `${id}: expected browser-trace provenance rejection, got: ${res.reason}`)
  }
  const ok = run('d-foreign', '/api/v1/orgs/org_b/exports/data', { tenantId: 'org_b', rows: [{ id: 'r2', amountCents: 20 }] })
  assert.equal(ok.confirmed, true, `dual-tenant browser trace into non-admin org_b must confirm, got: ${ok.reason}`)
})
