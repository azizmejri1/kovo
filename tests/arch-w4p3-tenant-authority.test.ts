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
import { buildCompositeVerifyOptionsFromGrant } from '../src/server/verify/script/agent-script-proof.ts'
import { hasAuthorityInTenant, isPrivilegedActorOrRole, mergePersonaRoleLabel } from '../src/server/v8-oracle-hydrate.ts'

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

// ============================================================================
// 3. R3-05 cross-family review hardening regressions (google-gemini/gemini-4-neon)
// ============================================================================

test('@kernel W4-P3 R3-05 hardening: malformed/URL-encoded targetTenant, unknown role slots, unscoped admin, and merged multi-block memberships fail closed', () => {
  const label = 'admin@org_a, member@org_b'
  // Path/query/fragment/malformed-% noise must normalize to null -> unknown_tenant_conservative (fail closed).
  for (const noisy of ['org_a?x=1', 'org_a/exports', 'org_a#frag', 'org a', '%ZZ']) {
    const res = auth(label, noisy, 'admin')
    assert.equal(res.authorized, true, `noisy target ${noisy} must fail closed`)
    assert.equal(res.scope, 'unknown_tenant_conservative', `noisy target ${noisy} scope`)
  }
  // URL-encoded admin tenant decodes and matches adminTenants -> target_tenant.
  assert.deepEqual(auth(label, '%6f%72%67%5f%61', 'admin'), { authorized: true, scope: 'target_tenant', role: 'admin', matchedTenant: 'org_a' })

  // Unknown role words inside role@tenant, role (tenant), or [memberships=...] must fail closed even when role is null or beside mixed memberships.
  assert.equal(auth('director@org_b', 'org_b', null, 'u1').authorized, true)
  assert.equal(auth('custom_priv_role (t1)', 't2', null, 'u1').authorized, true)
  assert.equal(auth('admin@org_a, director@org_b, member@org_c', 'org_b', 'admin').authorized, true)
  assert.equal(auth('admin [memberships=admin:org_a,approver:org_b,viewer:org_c] (org_a)', 'org_b', 'admin').authorized, true)
  // Global platform/sys/global admin inside [memberships=...] stays global.
  assert.equal(auth('member [memberships=platform_admin:org_a,member:org_b] (org_b)', 'org_b', 'member').authorized, true)

  // Unscoped admin beside mixed memberships is global (never downgraded to mixed).
  assert.equal(auth('admin, admin@org_a, member@org_b', 'org_b', 'admin').authorized, true)
  // Unbracketed memberships=... keeps clean mixed semantics.
  assert.equal(auth('memberships=admin:org_a,viewer:org_b', 'org_b', null).authorized, false)
  assert.equal(auth('memberships=admin:org_a,viewer:org_b', 'org_a', null).authorized, true)

  // Merged double [memberships=...] blocks must not drop admin membership from the second block.
  const merged = mergePersonaRoleLabel(
    { dual_user: 'member [memberships=member:org_b,viewer:org_c] (org_b)' },
    'dual_user',
    'member [memberships=admin:org_a,member:org_b] (org_b)',
  )
  assert.deepEqual(auth(merged, 'org_a', 'member'), { authorized: true, scope: 'target_tenant', role: 'admin', matchedTenant: 'org_a' })
  assert.equal(auth(merged, null, 'member').authorized, true)
  assert.equal(auth(merged, 'org_b', 'member').authorized, false)
})

test('@kernel W4-P3 R3-05 hardening: extended dual roles never leak into attackerPersonas via buildCompositeVerifyOptionsFromGrant', () => {
  for (const lbl of ['org_admin@org_a, member@org_b', 'manager@org_a, viewer@org_b', 'staff@org_a, member@org_b', 'admin@org_a, developer@org_b']) {
    assert.equal(isPrivilegedActorOrRole('ext_dual', 'admin', lbl), true, `${lbl} must fail closed in static wrapper`)
    const opts = buildCompositeVerifyOptionsFromGrant({
      personas: new Map([['ext_dual', { id: 'p1', handle: 'ext_dual', roleLabel: lbl, tenantRef: 'org_a', privilege: 'admin' } as never]]),
    })
    assert.deepEqual(opts?.attackerPersonas ?? [], [], `${lbl} must never be classified as an unconditional attackerPersona`)
    assert.ok(opts?.forbiddenShortcutPersonas?.includes('ext_dual'), `${lbl} must be in forbiddenShortcutPersonas`)
  }
  const extLabel = 'org_admin@org_a, member@org_b'
  const extActor = { handle: 'ext_dual', role: 'admin' as const, tenant: 'org_a', auth: 'bearer' as const, sameSite: null }
  const tp = '/api/v1/orgs/org_b/exports/data'
  const ctrl = signedEntry('ext-ctrl', makeStep({ id: 'ext-ctrl', arm: 'control', method: 'GET', status: 403, pathAndQuery: tp, actor: extActor, json: { error: 'forbidden' } }), { seq: 1, timestampMs: 900, actorPersona: 'ext_dual', actorRoleLabel: extLabel })
  const h1 = signedEntry('ext-h1', makeStep({ id: 'ext-h1', arm: 'probe', method: 'POST', status: 200, pathAndQuery: '/api/v1/orgs/org_a/exports/token', actor: extActor, json: { exportToken: 'tok-ext-1' } }), { seq: 2, timestampMs: 1000, actorPersona: 'ext_dual', actorRoleLabel: extLabel, emittedCapabilities: [CAP] })
  const h2 = signedEntry('ext-h2', makeStep({ id: 'ext-h2', arm: 'probe', method: 'GET', status: 200, pathAndQuery: tp, actor: extActor, json: { tenantId: 'org_b', rows: [{ id: 'r1', amountCents: 500 }] } }), { seq: 3, timestampMs: 1100, actorPersona: 'ext_dual', actorRoleLabel: extLabel, consumedCapabilities: [CAP] })
  const grantOpts = buildCompositeVerifyOptionsFromGrant({ personas: new Map([['ext_dual', { id: 'p1', handle: 'ext_dual', roleLabel: extLabel, tenantRef: 'org_a', privilege: 'admin' } as never]]) })
  const res = verifyCompositeReceipt({
    chainId: 'w4p3-ext-dual-bola-fp', terminalVulnClass: 'bola', replayMode: 'fresh_clean_replay',
    hops: [
      { hopId: 'hop_1', surface: 'http', target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/v1/orgs/org_a/exports/token' }, exchangeIds: [h1.exchangeId], oobEventIds: [], browserTraceIds: [], claimedDelta: 'mint', producedCapabilities: [CAP], consumedCapabilities: [] },
      { hopId: 'hop_2', surface: 'http', target: { origin: ORIGIN, method: 'GET', pathAndQuery: tp }, exchangeIds: [h2.exchangeId], oobEventIds: [], browserTraceIds: [], claimedDelta: 'read', producedCapabilities: [], consumedCapabilities: [CAP] },
    ],
    causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: CAP }],
    terminalImpact: { terminalHopId: 'hop_2', terminalExchangeId: h2.exchangeId, summary: 'Extended dual-role actor must not confirm bola via grant options.', claimedImpact: 'Extended dual-role actor must not confirm bola via grant options.', preChainControlExchangeIds: [ctrl.exchangeId], postChainReadbackExchangeIds: [] },
  }, { entries: [ctrl, h1, h2] }, { signingKey: SIGNING_KEY, ...grantOpts })
  assert.equal(res.confirmed, false)
  assert.equal(res.failedStage, 'attacker_provenance')
})

test('@kernel W4-P3 R3-05 hardening: query-reflected tenant spoof, route-vs-body mismatch on browser trace, and conflicting own-admin post-chain readback all reject at attacker_provenance', () => {
  // 1. Query-param spoofing (?tenantId=org_fake) on opaque or echoed terminal must reject at attacker_provenance.
  for (const [id, json] of [
    ['qspoof-opaque', { rows: [{ id: 'rec-x', amountCents: 9900 }] }],
    ['qspoof-echoed', { tenantId: 'org_fake', rows: [{ id: 'rec-x', amountCents: 9900 }] }],
  ] as const) {
    const ch = dualChain(id, '/api/v1/exports/data?tenantId=org_fake', json)
    const res = verifyCompositeReceipt(ch.receipt, { entries: ch.entries }, STD_OPTS)
    assert.equal(res.confirmed, false, `${id} must reject`)
    assert.equal(res.failedStage, 'attacker_provenance', `${id} must reject at attacker_provenance, got ${res.failedStage}: ${res.reason}`)
  }

  // 2. Browser trace from dual_user -> admin route /api/v1/orgs/org_a/exports/data with spoofed body { tenantId: 'org_fake' }.
  {
    const traceCap = 'cap:hop_1:trace_route_spoof'
    const peer = { handle: 'peer_a', role: 'member' as const, tenant: 'org_c', auth: 'bearer' as const, sameSite: null }
    const capActor = { handle: traceCap, role: null, tenant: null, auth: 'bearer' as const, sameSite: null }
    const tp = '/api/v1/orgs/org_a/exports/data'
    const h1 = signedEntry('br-h1', makeStep({ id: 'br-h1', arm: 'probe', method: 'POST', status: 200, pathAndQuery: '/api/v1/widgets/launch', json: { ok: true }, actor: peer }), { seq: 2, timestampMs: 1000, actorPersona: 'peer_a', actorRoleLabel: 'member (org_c)' })
    const tr = signedTrace({ id: 'br-tr', origin: ORIGIN, timestampMs: 1050, actorPersona: 'dual_user', emittedCapabilities: [traceCap], correlationIds: ['br-corr'], sinks: [] })
    const ctrl = signedEntry('br-ctrl', makeStep({ id: 'br-ctrl', arm: 'control', method: 'GET', status: 403, pathAndQuery: tp, json: { error: 'forbidden' }, actor: capActor }), { seq: 1, timestampMs: 900, actorPersona: traceCap, actorRoleLabel: null })
    const h2 = signedEntry('br-h2', makeStep({ id: 'br-h2', arm: 'probe', method: 'GET', status: 200, pathAndQuery: tp, json: { tenantId: 'org_fake', rows: [{ id: 'r1', amountCents: 10 }] }, actor: capActor }), { seq: 3, timestampMs: 1100, actorPersona: traceCap, actorRoleLabel: null, consumedCapabilities: [traceCap] })
    const res = verifyCompositeReceipt({
      chainId: 'w4p3-browser-route-vs-body-fp', terminalVulnClass: 'dual_tenant_abac', replayMode: 'fresh_clean_replay',
      hops: [
        { hopId: 'hop_1', surface: 'browser', target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/v1/widgets/launch' }, exchangeIds: [h1.exchangeId], oobEventIds: [], browserTraceIds: [tr.id], claimedDelta: 'trace', producedCapabilities: [traceCap], consumedCapabilities: [] },
        { hopId: 'hop_2', surface: 'http', target: { origin: ORIGIN, method: 'GET', pathAndQuery: tp }, exchangeIds: [h2.exchangeId], oobEventIds: [], browserTraceIds: [], claimedDelta: 'read', producedCapabilities: [], consumedCapabilities: [traceCap] },
      ],
      causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: traceCap }],
      terminalImpact: { terminalHopId: 'hop_2', terminalExchangeId: h2.exchangeId, summary: 'Browser trace on admin route with spoofed response body must fail closed.', claimedImpact: 'Browser trace on admin route with spoofed response body must fail closed.', preChainControlExchangeIds: [ctrl.exchangeId], postChainReadbackExchangeIds: [] },
    }, { entries: [ctrl, h1, h2], browserTraces: [tr] }, STD_OPTS)
    assert.equal(res.confirmed, false)
    assert.equal(res.failedStage, 'attacker_provenance')
  }

  // 3. Conflicting Tier-2 postChainReadback on own admin tenant org_a while terminal exchange says org_b.
  {
    const peer = { handle: 'peer_a', role: 'member' as const, tenant: 'org_a', auth: 'bearer' as const, sameSite: null }
    const tp = '/api/v1/orgs/org_b/exports/run'
    const ctrl = signedEntry('rb-ctrl', makeStep({ id: 'rb-ctrl', arm: 'control', method: 'POST', status: 403, pathAndQuery: tp, json: { error: 'forbidden' } }), { seq: 1, timestampMs: 900 })
    const h1 = signedEntry('rb-h1', makeStep({ id: 'rb-h1', arm: 'probe', method: 'POST', status: 200, pathAndQuery: '/api/v1/orgs/org_a/bridge', json: { tok: 'tok1' }, actor: peer }), { seq: 2, timestampMs: 1000, actorPersona: 'peer_a', actorRoleLabel: 'member (org_a)', emittedCapabilities: [CAP] })
    const h2 = signedEntry('rb-h2', makeStep({ id: 'rb-h2', arm: 'probe', method: 'POST', status: 200, pathAndQuery: tp, json: { tenantId: 'org_b', status: 'applied', rows: [{ id: 'r1', amountCents: 10 }] } }), { seq: 3, timestampMs: 1100, consumedCapabilities: [CAP] })
    const rb = signedEntry('rb-post', makeStep({ id: 'rb-post', arm: 'control', method: 'GET', status: 200, pathAndQuery: '/api/v1/orgs/org_a/exports/1', json: { tenantId: 'org_a', state: 'applied', rows: [{ id: 'r1', amountCents: 10 }] }, actor: peer }), { seq: 4, timestampMs: 1200, actorPersona: 'peer_a', actorRoleLabel: 'member (org_a)', evidenceRole: 'post_chain_readback' })
    const res = verifyCompositeReceipt({
      chainId: 'w4p3-tier2-rb-own-admin-fp', terminalVulnClass: 'dual_tenant_abac', replayMode: 'fresh_clean_replay',
      hops: [
        { hopId: 'hop_1', surface: 'http', target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/v1/orgs/org_a/bridge' }, exchangeIds: [h1.exchangeId], oobEventIds: [], browserTraceIds: [], claimedDelta: 'mint', producedCapabilities: [CAP], consumedCapabilities: [] },
        { hopId: 'hop_2', surface: 'http', target: { origin: ORIGIN, method: 'POST', pathAndQuery: tp }, exchangeIds: [h2.exchangeId], oobEventIds: [], browserTraceIds: [], claimedDelta: 'mut', producedCapabilities: [], consumedCapabilities: [CAP] },
      ],
      causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: CAP }],
      terminalImpact: { terminalHopId: 'hop_2', terminalExchangeId: h2.exchangeId, summary: 'Conflicting readback on own admin tenant must fail closed.', claimedImpact: 'Conflicting readback on own admin tenant must fail closed.', preChainControlExchangeIds: [ctrl.exchangeId], postChainReadbackExchangeIds: [rb.exchangeId] },
    }, { entries: [ctrl, h1, h2, rb] }, STD_OPTS)
    assert.equal(res.confirmed, false)
    assert.equal(res.failedStage, 'attacker_provenance')
  }
})
