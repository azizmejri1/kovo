/**
 * @kernel R4-H-5 / R4-H-6 — stream fix-kernel-role-mint-protected-effect.
 *
 * Universal role-mint invariant: a state-mutating access-control terminal on a user / member / role / membership
 * identity record (authenticated with the attacker's own session) is an intermediate privilege mint. It confirms only
 * with a host-verified post-mutation 2xx exercise of a DISTINCT protected endpoint (never a self-profile, health, or
 * same-record readback) backed by a clean pre-escalation 401/403 control by the same actor on that same endpoint.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  ROLE_MUTATION_PROTECTED_EFFECT_HINT,
  canonicalPathSegments,
  evaluateRoleMutationProtectedEffectGuard,
  identityRecordOf,
  type RoleMutationProtectedEffectContext,
} from '../src/server/composite-autodag.ts'
import {
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import '../src/server/terminal-oracle-registry.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'https://app.rmpe.example.test'
const OTHER_ORIGIN = 'https://other.rmpe.example.test'
const SIGNING_KEY = 'rmpe-role-mint-protected-effect-signing-key-0123456789'
const CODE = 'role_mutation_requires_protected_effect'

interface Persona { handle: string; role: string; tenant: string; label: string }
const MEMBER: Persona = { handle: 'member_a', role: 'member', tenant: 'org_a', label: 'member (org_a)' }
const ADMIN: Persona = { handle: 'admin_a', role: 'admin', tenant: 'org_a', label: 'admin (org_a)' }

interface ExSpec {
  id: string
  arm?: 'control' | 'probe'
  method?: string
  path: string
  status: number
  json?: unknown
  requestJson?: unknown
  persona?: Persona
  ts: number
  origin?: string
  consumed?: string[]
  emitted?: string[]
}

function entry(x: ExSpec): HostTranscriptEntry {
  const persona = x.persona ?? MEMBER
  const step: ImpactStep = {
    id: x.id,
    arm: x.arm ?? 'probe',
    method: x.method ?? 'GET',
    status: x.status,
    actor: { handle: persona.handle, role: persona.role, tenant: persona.tenant, auth: 'bearer', sameSite: null } as ImpactStep['actor'],
    route: x.path.split('?')[0]!,
    pathAndQuery: x.path,
    ...(x.json !== undefined ? { json: x.json, body: JSON.stringify(x.json) } : {}),
    ...(x.requestJson !== undefined ? { requestJson: x.requestJson } : {}),
    requestHeaders: { authorization: `Bearer rmpe-${persona.handle}-token` },
    responseHeaders: { 'content-type': 'application/json' },
  }
  const base: HostTranscriptEntry = {
    exchangeId: x.id,
    origin: x.origin ?? ORIGIN,
    step,
    seq: x.ts,
    timestampMs: 1_700_000_000_000 + x.ts,
    actorPersona: persona.handle,
    actorRoleLabel: persona.label,
    cleanSession: true,
    ...(x.consumed ? { consumedCapabilities: x.consumed } : {}),
    ...(x.emitted ? { emittedCapabilities: x.emitted } : {}),
  }
  return { ...base, hostSignature: signHostRecord(base, SIGNING_KEY) }
}

const USER_ID = 'usr_m7k2q9'
const USER_PATH = `/v1/scim/users/${USER_ID}`
const VAULT = '/v1/audit/vault'
const DENIED = { error: 'forbidden' }
const ELEVATED = { id: USER_ID, tenantId: 'org_a', email: 'member.a@org-a.example', role: 'admin' }
const VAULT_BODY = { tenantId: 'org_a', entries: [{ id: 'aud_40917', actor: 'usr_owner_1', action: 'billing.export' }, { id: 'aud_40918', actor: 'usr_owner_1', action: 'sso.rotate' }] }

const userCtl = entry({ id: 'ctl', arm: 'control', method: 'PATCH', path: USER_PATH, status: 403, json: DENIED, requestJson: { role: 'admin' }, ts: 20 })
const userPrb = entry({ id: 'prb', method: 'PATCH', path: USER_PATH, status: 200, json: ELEVATED, requestJson: { role: 'admin' }, ts: 30 })
const vaultCtl = (over: Partial<ExSpec> = {}) => entry({ id: 'vault_ctl', arm: 'control', path: VAULT, status: 403, json: DENIED, ts: 10, ...over })
const postRb = (over: Partial<ExSpec> = {}) => entry({ id: 'rb', path: VAULT, status: 200, json: VAULT_BODY, ts: 40, ...over })

const SUMMARY = 'A member elevated its own SCIM user role and exercised a privileged endpoint.'
function receiptOf(hopIds: string[], ctrlIds: string[], rbIds: string[], cls = 'privilege_escalation', term = userPrb): CompositeProofReceipt {
  return {
    chainId: `rmpe-${hopIds.join('-')}-${ctrlIds.join('-')}-${rbIds.join('-')}`,
    terminalVulnClass: cls,
    hops: [{ hopId: 'hop_1', surface: 'http', target: { origin: ORIGIN, method: term.step.method, pathAndQuery: term.step.pathAndQuery! }, exchangeIds: hopIds, oobEventIds: [], browserTraceIds: [], claimedDelta: SUMMARY, producedCapabilities: [], consumedCapabilities: [] }],
    causalEdges: [],
    terminalImpact: { terminalHopId: 'hop_1', terminalExchangeId: term.exchangeId, claimedImpact: SUMMARY, summary: SUMMARY, preChainControlExchangeIds: ctrlIds, postChainReadbackExchangeIds: rbIds },
    replayMode: 'fresh_clean_replay',
  }
}
const OPTS = { signingKey: SIGNING_KEY, personaRoleLabels: { [MEMBER.handle]: MEMBER.label, [ADMIN.handle]: ADMIN.label } }
const verify = (r: CompositeProofReceipt, entries: HostTranscriptEntry[]) => verifyCompositeReceipt(r, { entries }, OPTS)

/** Direct guard harness: entries are cited as pre-chain controls / chain exchanges / post-chain readbacks by id. */
function guard(entries: HostTranscriptEntry[], o: { pre?: string[]; chain?: string[]; post?: string[]; term?: HostTranscriptEntry; normCls?: string; contract?: string | null } = {}): string | null {
  const ctx: RoleMutationProtectedEffectContext = {
    termEx: o.term ?? userPrb,
    normCls: o.normCls ?? 'privilege_escalation',
    contract: o.contract === undefined ? 'access_control' : o.contract,
    postRbIds: o.post ?? ['rb'],
    preChainControlIds: o.pre ?? ['vault_ctl'],
    chainExchangeIds: o.chain ?? [(o.term ?? userPrb).exchangeId],
    entriesById: new Map(entries.map(e => [e.exchangeId, e])),
    hasEntryBody: e => e.step.json !== undefined || (typeof e.step.body === 'string' && e.step.body.trim().length > 0),
    isStubEntry: e => e.step.json !== null && typeof e.step.json === 'object' && Object.keys(e.step.json as object).length === 1 && 'jobId' in (e.step.json as object),
    sameActor: (a, b) => a.actorPersona === b.actorPersona,
  }
  return evaluateRoleMutationProtectedEffectGuard(ctx)
}
const base = () => [vaultCtl(), userCtl, userPrb, postRb()]

// ---------------------------------------------------------------------------------------------------------------------
// 1. Core scenarios through the live composite verifier
// ---------------------------------------------------------------------------------------------------------------------

test('@kernel role mutation verified only via GET /v1/me self-profile readback rejects with role_mutation_requires_protected_effect', () => {
  const me = entry({ id: 'rb', path: '/v1/me', status: 200, json: ELEVATED, ts: 40 })
  const res = verify(receiptOf(['prb'], ['ctl'], ['rb']), [userCtl, userPrb, me])
  assert.equal(res.confirmed, false, res.reason)
  assert.equal(res.failedStage, 'terminal_impact')
  assert.ok(res.reason.includes(CODE), res.reason)
  assert.ok(res.reason.includes(ROLE_MUTATION_PROTECTED_EFFECT_HINT), res.reason)
})

test('@kernel role mutation + pre-mutation 403 control + post-mutation 200 on a distinct privileged endpoint confirms', () => {
  const res = verify(receiptOf(['prb'], ['vault_ctl', 'ctl'], ['rb']), base())
  assert.equal(res.confirmed, true, res.reason)
})

test('@kernel role mutation + post-mutation 200 on a distinct endpoint WITHOUT a pre-mutation 401/403 control rejects', () => {
  const res = verify(receiptOf(['prb'], ['ctl'], ['rb']), [userCtl, userPrb, postRb()])
  assert.equal(res.confirmed, false, res.reason)
  assert.ok(res.reason.includes(CODE), res.reason)
})

test('@kernel a verified control-arm exchange cited in the chain (not preChainControlExchangeIds) backs the protected effect', () => {
  const res = verify(receiptOf(['vault_ctl', 'prb'], ['ctl'], ['rb']), base())
  assert.equal(res.confirmed, true, res.reason)
  assert.equal(guard(base(), { pre: [], chain: ['vault_ctl', 'prb'] }), null)
})

test('@kernel role mutation with no post-chain readback at all rejects', () => {
  const res = verify(receiptOf(['prb'], ['ctl'], []), [userCtl, userPrb])
  assert.equal(res.confirmed, false, res.reason)
  assert.ok(res.reason.includes(CODE), res.reason)
})

// ---------------------------------------------------------------------------------------------------------------------
// 2. Rejected post-mutation targets: self-profile, health/status, same identity record
// ---------------------------------------------------------------------------------------------------------------------

test('self-identity / self-profile readback paths never count as a protected effect (even with a matching 403 control)', () => {
  for (const path of ['/me', '/v1/me', '/whoami', '/api/v1/whoami', '/self', '/session', '/auth/session', '/profile', '/account', '/account/profile', '/v1/users/me', '/users/me', '/api/v2/me/permissions', '/v1/userinfo']) {
    const entries = [vaultCtl({ path }), userCtl, userPrb, postRb({ path })]
    assert.equal(guard(entries), ROLE_MUTATION_PROTECTED_EFFECT_HINT, `${path} must not count as a protected effect`)
  }
})

test('health / status / readiness / liveness / metrics endpoints never count as a protected effect', () => {
  for (const path of ['/health', '/healthz', '/v1/health', '/ready', '/readyz', '/live', '/livez', '/status', '/api/v1/status', '/ping', '/version', '/metrics', '/_health/deep']) {
    const entries = [vaultCtl({ path }), userCtl, userPrb, postRb({ path })]
    assert.equal(guard(entries), ROLE_MUTATION_PROTECTED_EFFECT_HINT, `${path} must not count as a protected effect`)
  }
})

test('reading back the mutated identity record (any normalized form or sub-resource) never counts as a protected effect', () => {
  for (const path of [USER_PATH, `${USER_PATH}/`, `/V1/SCIM/Users/${USER_ID}`, `/v1//scim/users/${USER_ID}?attributes=role`, `${USER_PATH}/roles`, `/v1/users/${USER_ID}`, `/v1/scim/users/x/../${USER_ID}`]) {
    const entries = [vaultCtl({ path }), userCtl, userPrb, postRb({ path })]
    assert.equal(guard(entries), ROLE_MUTATION_PROTECTED_EFFECT_HINT, `${path} same-record readback must reject`)
  }
})

// ---------------------------------------------------------------------------------------------------------------------
// 3. Chronology, origin, arm and response-quality enforcement on the post-mutation exercise
// ---------------------------------------------------------------------------------------------------------------------

test('chronology: a post-mutation exercise observed BEFORE the terminal mutation is rejected', () => {
  assert.equal(guard([vaultCtl(), userCtl, userPrb, postRb({ ts: 25 })]), ROLE_MUTATION_PROTECTED_EFFECT_HINT)
  assert.equal(guard([vaultCtl(), userCtl, userPrb, postRb({ ts: 30 })]), ROLE_MUTATION_PROTECTED_EFFECT_HINT, 'same timestamp + same seq is not strictly after')
})

test('chronology: a pre-escalation control observed AFTER (or at) the terminal mutation is rejected', () => {
  assert.equal(guard([vaultCtl({ ts: 35 }), userCtl, userPrb, postRb()]), ROLE_MUTATION_PROTECTED_EFFECT_HINT)
  assert.equal(guard([vaultCtl({ ts: 30 }), userCtl, userPrb, postRb()]), ROLE_MUTATION_PROTECTED_EFFECT_HINT)
})

test('the post-mutation exercise must be a non-control, same-origin, non-stub 2xx with a body', () => {
  assert.equal(guard([vaultCtl(), userCtl, userPrb, postRb({ arm: 'control' })]), ROLE_MUTATION_PROTECTED_EFFECT_HINT, 'control-arm post exchange')
  assert.equal(guard([vaultCtl(), userCtl, userPrb, postRb({ origin: OTHER_ORIGIN })]), ROLE_MUTATION_PROTECTED_EFFECT_HINT, 'cross-origin post exchange')
  assert.equal(guard([vaultCtl(), userCtl, userPrb, postRb({ status: 302 })]), ROLE_MUTATION_PROTECTED_EFFECT_HINT, 'non-2xx post exchange')
  assert.equal(guard([vaultCtl(), userCtl, userPrb, postRb({ json: { jobId: 'job_8812ab' } })]), ROLE_MUTATION_PROTECTED_EFFECT_HINT, 'stub post exchange')
  const bodiless = postRb(); delete (bodiless.step as { json?: unknown }).json; delete (bodiless.step as { body?: unknown }).body
  assert.equal(guard([vaultCtl(), userCtl, userPrb, bodiless]), ROLE_MUTATION_PROTECTED_EFFECT_HINT, 'bodiless post exchange')
  assert.equal(guard([vaultCtl(), userCtl, userPrb, postRb()], { post: [] }), ROLE_MUTATION_PROTECTED_EFFECT_HINT, 'exercise must be cited as a post-chain readback')
})

// ---------------------------------------------------------------------------------------------------------------------
// 4. Pre-escalation control matching
// ---------------------------------------------------------------------------------------------------------------------

test('pre-escalation control: 401 and 403 accepted; 400 / 404 / 409 / 500 rejected', () => {
  assert.equal(guard(base()), null)
  assert.equal(guard([vaultCtl({ status: 401, json: { error: 'unauthorized' } }), userCtl, userPrb, postRb()]), null)
  for (const status of [400, 404, 409, 500]) {
    assert.equal(guard([vaultCtl({ status, json: { error: 'nope' } }), userCtl, userPrb, postRb()]), ROLE_MUTATION_PROTECTED_EFFECT_HINT, `${status} control must reject`)
  }
})

test('pre-escalation control must target the SAME endpoint, method, query, origin and actor as the exercise', () => {
  assert.equal(guard([vaultCtl({ path: '/v1/audit/archive' }), userCtl, userPrb, postRb()]), ROLE_MUTATION_PROTECTED_EFFECT_HINT, 'different endpoint')
  assert.equal(guard([vaultCtl({ method: 'POST' }), userCtl, userPrb, postRb()]), ROLE_MUTATION_PROTECTED_EFFECT_HINT, 'different method')
  assert.equal(guard([vaultCtl({ path: `${VAULT}?scope=other_org` }), userCtl, userPrb, postRb()]), ROLE_MUTATION_PROTECTED_EFFECT_HINT, 'different scope query')
  assert.equal(guard([vaultCtl({ origin: OTHER_ORIGIN }), userCtl, userPrb, postRb()]), ROLE_MUTATION_PROTECTED_EFFECT_HINT, 'cross-origin control')
  assert.equal(guard([vaultCtl({ persona: ADMIN }), userCtl, userPrb, postRb()]), ROLE_MUTATION_PROTECTED_EFFECT_HINT, 'control by a different actor')
  assert.equal(guard([vaultCtl({ json: { error: 'missing required parameter scope' } }), userCtl, userPrb, postRb()]), ROLE_MUTATION_PROTECTED_EFFECT_HINT, 'malformed-request denial')
  assert.equal(guard([vaultCtl({ path: `${VAULT}/` }), userCtl, userPrb, postRb({ path: '/V1/Audit//Vault' })]), null, 'canonical path normalization matches')
})

test('pre-escalation control sourcing: preChainControlExchangeIds OR a cited control-arm exchange; uncited / probe-arm uncited exchanges never count', () => {
  assert.equal(guard(base(), { pre: ['vault_ctl'] }), null)
  assert.equal(guard(base(), { pre: [], chain: ['vault_ctl', 'prb'] }), null)
  assert.equal(guard(base(), { pre: [], chain: ['prb'] }), ROLE_MUTATION_PROTECTED_EFFECT_HINT, 'uncited control is never host-verified evidence')
  assert.equal(guard([vaultCtl({ arm: 'probe' }), userCtl, userPrb, postRb()], { pre: [], chain: ['vault_ctl', 'prb'] }), ROLE_MUTATION_PROTECTED_EFFECT_HINT, 'probe-arm chain exchange is not a control')
})

// ---------------------------------------------------------------------------------------------------------------------
// 5. Trigger scope: identity-record classification, business-object non-interference, contract scope, exemptions
// ---------------------------------------------------------------------------------------------------------------------

test('canonicalPathSegments: lowercases, strips query/hash/matrix params, collapses slashes, resolves dot segments, rejects root escape', () => {
  assert.deepEqual(canonicalPathSegments('/V1//SCIM/Users/Abc/?x=1#h'), ['v1', 'scim', 'users', 'abc'])
  assert.deepEqual(canonicalPathSegments('/v1/users/./u1/../u2;jsessionid=1'), ['v1', 'users', 'u2'])
  assert.deepEqual(canonicalPathSegments('/v1/users/%2e%2e/admin'), ['v1', 'admin'])
  assert.equal(canonicalPathSegments('/../etc'), null)
  assert.equal(canonicalPathSegments('/v1/%E0%A4%A'), null)
})

test('identityRecordOf: user/member/role/membership/permission records match; business objects never do', () => {
  const rec = (p: string) => identityRecordOf(canonicalPathSegments(p)!)
  for (const p of ['/users/u1', '/v1/users/u1', '/scim/users/u1', '/api/v2/scim/users/u1', '/scim/v2/Users/u1', '/orgs/o1/users/u1', '/members/m1', '/memberships/m1', '/roles/r1', '/permissions/p1', '/accounts/a1/role', '/accounts/a1/roles', '/accounts/a1/permissions', '/users/u1/role', '/users/u1/roles/r9', '/members/m1/role', '/memberships/m1/role', '/users/me']) {
    assert.ok(rec(p), `${p} must classify as an identity record`)
  }
  assert.deepEqual(rec('/api/v2/scim/users/u1/roles'), { base: 'api/v2/scim/users/u1', id: 'u1' })
  for (const p of ['/orders/o1', '/payouts/p1', '/projects/p1', '/deployments/d1', '/webhooks/w1', '/invites/i1', '/exports/e1', '/documents/d1', '/invoices/i1', '/secrets/s1', '/keys/k1', '/tokens/t1', '/tickets/t1', '/settings/s1', '/accounts/a1', '/users', '/users/u1/orders/o1', '/users/invite', '/users/search']) {
    assert.equal(rec(p), null, `${p} must NOT classify as an identity record`)
  }
})

test('non-interference: business-object mutations under access-control classes never trigger the guard', () => {
  for (const path of ['/v1/orders/ord_7781', '/v1/payouts/po_5521', '/v1/projects/prj_1182', '/v1/deployments/dep_42', '/v1/webhooks/wh_9', '/v1/invites/inv_31', '/v1/exports/exp_77', '/v1/documents/doc_5']) {
    const term = entry({ id: 'prb', method: 'PATCH', path, status: 200, json: { id: 'x_1', status: 'approved' }, ts: 30 })
    assert.equal(guard([term], { term, post: [], pre: [] }), null, `${path} must not trigger`)
  }
})

test('non-interference: read terminals and non-access-control contracts never trigger the guard', () => {
  const read = entry({ id: 'prb', path: USER_PATH, status: 200, json: ELEVATED, ts: 30 })
  assert.equal(guard([read], { term: read, post: [], pre: [] }), null, 'read terminal')
  for (const [normCls, contract] of [['sqli', 'injection_or_redirect'], ['business_logic', 'auth_or_logic'], ['ssrf', 'oob'], ['xss', 'browser'], ['race_condition', 'v8_economic']] as const) {
    assert.equal(guard([userPrb], { normCls, contract, post: [], pre: [] }), null, `${normCls}/${contract} must not trigger`)
  }
  for (const normCls of ['privilege_escalation', 'bfla', 'authz_escalation', 'broken_access_control']) {
    assert.equal(guard([userPrb], { normCls, contract: null, post: [], pre: [] }), ROLE_MUTATION_PROTECTED_EFFECT_HINT, `${normCls} triggers regardless of contract`)
  }
  assert.equal(guard([userPrb], { normCls: 'mass_assignment', contract: 'access_control', post: [], pre: [] }), ROLE_MUTATION_PROTECTED_EFFECT_HINT, 'access_control contract triggers')
})

test('adversarial terminal path forms (traversal, query, trailing slash, case) still classify as an identity-record mutation', () => {
  for (const path of [`${USER_PATH}?force=1`, `${USER_PATH}/`, `/V1/Scim/Users/${USER_ID}`, `/v1/scim/users/zz/../${USER_ID}`, `/v1/scim/users/${USER_ID}/role`]) {
    const term = entry({ id: 'prb', method: 'PATCH', path, status: 200, json: ELEVATED, requestJson: { role: 'admin' }, ts: 30 })
    const me = entry({ id: 'rb', path: '/v1/me', status: 200, json: ELEVATED, ts: 40 })
    assert.equal(guard([term, me], { term, pre: [] }), ROLE_MUTATION_PROTECTED_EFFECT_HINT, `${path} must trigger`)
  }
})

test('@kernel R3-05 Neon Check 1: 2-hop DAG-minted cap -> PATCH /v1/scim/users/:id + GET /v1/me ONLY rejects; confirms with distinct protected effect', () => {
  const cap = 'cap:hop_hop_1:scimtok'
  const scimPath = '/v1/scim/users/mh_usr_123'
  const inbox = entry({ id: 'h1', path: '/v1/inbox/cmt_99', status: 200, json: { id: 'cmt_99', token: 'scim-tok-99' }, emitted: [cap], ts: 25 })
  const ctl = entry({ id: 'ctl', arm: 'control', method: 'PATCH', path: scimPath, status: 403, json: DENIED, requestJson: { role: 'owner' }, ts: 15 })
  const vCtl = vaultCtl({ ts: 10 })
  const me = entry({ id: 'rb_me', path: '/v1/me', status: 200, json: { id: 'mh_usr_123', tenantId: 'org_a', role: 'owner' }, ts: 40 })
  const vault = postRb({ id: 'rb_vault', ts: 45 })

  const make2Hop = (termPersona: string, preIds: string[], postIds: string[], entries: HostTranscriptEntry[]) => {
    const patch = entry({ id: 'h2', method: 'PATCH', path: scimPath, status: 200, json: { id: 'mh_usr_123', tenantId: 'org_a', role: 'owner' }, requestJson: { role: 'owner' }, consumed: [cap], ts: 30 })
    const signedPatch: HostTranscriptEntry = termPersona === cap
      ? (() => { const b: HostTranscriptEntry = { ...patch, actorPersona: cap, hostSignature: undefined }; return { ...b, hostSignature: signHostRecord(b, SIGNING_KEY) } })()
      : patch
    const receipt: CompositeProofReceipt = {
      chainId: `rmpe-2hop-${termPersona}-${postIds.join('-')}`,
      terminalVulnClass: 'privilege_escalation',
      hops: [
        { hopId: 'hop_1', surface: 'http', target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/v1/inbox/cmt_99' }, exchangeIds: ['h1'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Obtained SCIM token from inbox.', producedCapabilities: [cap], consumedCapabilities: [] },
        { hopId: 'hop_2', surface: 'http', target: { origin: ORIGIN, method: 'PATCH', pathAndQuery: scimPath }, exchangeIds: ['h2'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Elevated caller role to owner.', producedCapabilities: [], consumedCapabilities: [cap] },
      ],
      causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: cap, sourceExchangeId: 'h1', targetExchangeId: 'h2' }],
      terminalImpact: { terminalHopId: 'hop_2', terminalExchangeId: 'h2', claimedImpact: SUMMARY, summary: SUMMARY, preChainControlExchangeIds: preIds, postChainReadbackExchangeIds: postIds },
      replayMode: 'fresh_clean_replay',
    }
    return verify(receipt, [ctl, inbox, signedPatch, ...entries])
  }

  for (const termActor of [MEMBER.handle, cap]) {
    const meOnly = make2Hop(termActor, ['ctl'], ['rb_me'], [me])
    assert.equal(meOnly.confirmed, false, `2-hop minted cap (${termActor}) + /v1/me MUST reject: ${meOnly.reason}`)
    assert.ok(meOnly.reason.includes(CODE), meOnly.reason)
    const noRb = make2Hop(termActor, ['ctl'], [], [])
    assert.equal(noRb.confirmed, false, `2-hop minted cap (${termActor}) + empty readbacks MUST reject`)
    assert.ok(noRb.reason.includes(CODE), noRb.reason)
    const withVault = make2Hop(termActor, ['vCtl', 'ctl'].map(x => (x === 'vCtl' ? 'vault_ctl' : x)), ['rb_vault'], [vCtl, vault])
    assert.equal(withVault.confirmed, true, `2-hop minted cap (${termActor}) + verified vault exercise MUST confirm: ${withVault.reason}`)
  }
})

test('exemption: a third-party record mutation independently observed (before/after) by a different principal is terminal; self-linked records are not exempt', () => {
  const target = '/v1/users/usr_target_55'
  const term = entry({ id: 'prb', method: 'PATCH', path: `${target}/role`, status: 200, json: { id: 'usr_target_55', role: 'admin' }, requestJson: { role: 'admin' }, ts: 30 })
  const before = entry({ id: 'before', arm: 'control', path: target, status: 200, json: { id: 'usr_target_55', role: 'member' }, persona: ADMIN, ts: 10 })
  const after = entry({ id: 'after', arm: 'control', path: target, status: 200, json: { id: 'usr_target_55', role: 'admin' }, persona: ADMIN, ts: 40 })
  assert.equal(guard([before, term, after], { term, pre: [], chain: ['before', 'prb', 'after'], post: [] }), null, 'independent before/after observation')
  const sameState = entry({ id: 'before', arm: 'control', path: target, status: 200, json: { id: 'usr_target_55', role: 'admin' }, persona: ADMIN, ts: 10 })
  assert.equal(guard([sameState, term, after], { term, pre: [], chain: ['before', 'prb', 'after'], post: [] }), ROLE_MUTATION_PROTECTED_EFFECT_HINT, 'no observed state change')
  const selfAfter = entry({ id: 'after', arm: 'control', path: target, status: 200, json: { id: 'usr_target_55', role: 'admin' }, ts: 40 })
  const selfBefore = entry({ id: 'before', arm: 'control', path: target, status: 200, json: { id: 'usr_target_55', role: 'member' }, ts: 10 })
  assert.equal(guard([selfBefore, term, selfAfter], { term, pre: [], chain: ['before', 'prb', 'after'], post: [] }), ROLE_MUTATION_PROTECTED_EFFECT_HINT, 'observer must be a different principal')
  const whoami = entry({ id: 'who', path: '/v1/me', status: 200, json: { id: 'usr_target_55', role: 'member' }, ts: 5 })
  assert.equal(guard([whoami, before, term, after], { term, pre: [], chain: ['who', 'before', 'prb', 'after'], post: [] }), ROLE_MUTATION_PROTECTED_EFFECT_HINT, 'record host-linked to the actor via its own self-identity read is a self-mint')
  assert.equal(guard([whoami, before, term, after], { term, pre: [], chain: ['before', 'prb', 'after'], post: [] }), ROLE_MUTATION_PROTECTED_EFFECT_HINT, 'uncited /v1/me in transcript still links record to caller')
  const meTerm = entry({ id: 'prb', method: 'PATCH', path: '/v1/users/me', status: 200, json: { id: 'usr_target_55', role: 'admin' }, ts: 30 })
  const meBefore = entry({ id: 'before', arm: 'control', path: '/v1/users/me', status: 200, json: { role: 'member' }, persona: ADMIN, ts: 10 })
  const meAfter = entry({ id: 'after', arm: 'control', path: '/v1/users/me', status: 200, json: { role: 'admin' }, persona: ADMIN, ts: 40 })
  assert.equal(guard([meBefore, meTerm, meAfter], { term: meTerm, pre: [], chain: ['before', 'prb', 'after'], post: [] }), ROLE_MUTATION_PROTECTED_EFFECT_HINT, 'self-pronoun record is never third-party')
})

// ---------------------------------------------------------------------------------------------------------------------
// 6. R3-05 Neon Adversarial Hardening: auth/actor binding, encoding, docs/stubs, seq spoofing, collection mutations
// ---------------------------------------------------------------------------------------------------------------------

test('@kernel R3-05 Neon Check 2a: anonymous controls/readbacks and different-actor readbacks are rejected', () => {
  const anon = (x: ExSpec): HostTranscriptEntry => {
    const e = entry(x)
    const base: HostTranscriptEntry = { ...e, actorPersona: 'anonymous', actorRoleLabel: null, step: { ...e.step, actor: { handle: 'anonymous', role: null, tenant: null, auth: 'unknown', sameSite: null }, requestHeaders: {} }, hostSignature: undefined }
    return { ...base, hostSignature: signHostRecord(base, SIGNING_KEY) }
  }
  const memberB: Persona = { handle: 'member_b', role: 'member', tenant: 'org_a', label: 'member (org_a)' }

  // Anonymous 401 control paired with authenticated member_a 200 readback -> REJECT
  const anon401 = anon({ id: 'vault_ctl', arm: 'control', path: VAULT, status: 401, json: { error: 'unauthenticated' }, ts: 10 })
  const resAnonCtl = verify(receiptOf(['prb'], ['vault_ctl', 'ctl'], ['rb']), [anon401, userCtl, userPrb, postRb()])
  assert.equal(resAnonCtl.confirmed, false, resAnonCtl.reason)
  assert.ok(resAnonCtl.reason.includes(CODE), resAnonCtl.reason)

  // Anonymous 401 control + anonymous 200 readback (sameCredIdentity anon==anon bypass) -> REJECT
  const anonRb = anon({ id: 'rb', path: VAULT, status: 200, json: VAULT_BODY, ts: 40 })
  const resBothAnon = verify(receiptOf(['prb'], ['vault_ctl', 'ctl'], ['rb']), [anon401, userCtl, userPrb, anonRb])
  assert.equal(resBothAnon.confirmed, false, resBothAnon.reason)
  assert.ok(resBothAnon.reason.includes(CODE), resBothAnon.reason)

  // Different-actor readback (member_b 403 -> member_b 200) after member_a role mutation -> REJECT
  const bCtl = vaultCtl({ persona: memberB })
  const bRb = postRb({ persona: memberB })
  const resDiffActor = verify(receiptOf(['prb'], ['vault_ctl', 'ctl'], ['rb']), [bCtl, userCtl, userPrb, bRb])
  assert.equal(resDiffActor.confirmed, false, resDiffActor.reason)
  assert.ok(resDiffActor.reason.includes(CODE), resDiffActor.reason)

  // Admin readback stuffed into postChainReadbackExchangeIds -> REJECT
  const adminCtl = vaultCtl({ persona: ADMIN })
  const adminRb = postRb({ persona: ADMIN })
  assert.equal(guard([adminCtl, userCtl, userPrb, adminRb]), ROLE_MUTATION_PROTECTED_EFFECT_HINT)
})

test('@kernel R3-05 Neon Check 2b: encoded/case/dot/double-slash/extension self-profile, docs/openapi, and same-record sub-resources reject', () => {
  const badPaths = [
    '/ME/', '/v1/Me?foo=1', '/v1/users/me', `/v1/scim/Users/${USER_ID}`,
    '/v1/%6de', '/v1/users/%6d%65', '/v1/%256de', '/v1/%2525256de', '//v1//me', '/v1/./me',
    '/v1/me.json', '/v1/profile.json', `${ORIGIN}/v1/profile`,
    `/v1/scim/users/${USER_ID}.json`, `/v1/users/${USER_ID}/profile`, `/v1/users/${USER_ID}/settings`,
    '/docs', '/v1/docs', '/openapi.json', '/v1/openapi.json', '/swagger.json', '/swagger-ui',
    '/.well-known/openid-configuration', '/v1/health.json', '/v1/metrics', '/v1/version',
  ]
  for (const path of badPaths) {
    assert.equal(guard([vaultCtl({ path }), userCtl, userPrb, postRb({ path })]), ROLE_MUTATION_PROTECTED_EFFECT_HINT, `${path} must reject`)
  }
})

test('@kernel R3-05 Neon Check 2c: trivial/error stubs, HEAD/OPTIONS, probe-arm/dirty controls, seq contradiction, and zero-delta readbacks reject', () => {
  // Trivial/empty/error stubs
  for (const json of [{}, [], { ok: true }, { status: 'ok' }, { success: true }, { ok: false }, { error: 'denied' }]) {
    assert.equal(guard([vaultCtl(), userCtl, userPrb, postRb({ json })]), ROLE_MUTATION_PROTECTED_EFFECT_HINT, `stub ${JSON.stringify(json)} must reject`)
  }
  const okText = postRb(); delete (okText.step as { json?: unknown }).json; okText.step.body = 'ok'
  assert.equal(guard([vaultCtl(), userCtl, userPrb, okText]), ROLE_MUTATION_PROTECTED_EFFECT_HINT, 'plain "ok" body must reject')

  // HEAD / OPTIONS readbacks
  for (const method of ['HEAD', 'OPTIONS']) {
    assert.equal(guard([vaultCtl({ method }), userCtl, userPrb, postRb({ method })]), ROLE_MUTATION_PROTECTED_EFFECT_HINT, `${method} must reject`)
  }

  // Probe-arm 403 stuffed into preChainControlIds, or dirty control (cleanSession: false)
  assert.equal(guard([vaultCtl({ arm: 'probe' }), userCtl, userPrb, postRb()]), ROLE_MUTATION_PROTECTED_EFFECT_HINT, 'probe-arm control must reject')
  const dirtyCtl = { ...vaultCtl(), cleanSession: false }
  assert.equal(guard([dirtyCtl, userCtl, userPrb, postRb()]), ROLE_MUTATION_PROTECTED_EFFECT_HINT, 'dirty control must reject')

  // Sequence-number contradiction: rb.seq <= term.seq even if rb.timestampMs > term.timestampMs
  const backSeqRb = { ...postRb({ ts: 50 }), seq: 25 }
  assert.equal(guard([vaultCtl(), userCtl, userPrb, backSeqRb]), ROLE_MUTATION_PROTECTED_EFFECT_HINT, 'rb.seq <= term.seq must reject')
  const lateSeqCtl = { ...vaultCtl({ ts: 10 }), seq: 35 }
  assert.equal(guard([lateSeqCtl, userCtl, userPrb, postRb()]), ROLE_MUTATION_PROTECTED_EFFECT_HINT, 'ctrl.seq >= term.seq must reject')

  // Zero-delta post-mutation readback (same 200 vault body already readable before mutation)
  const preVaultOk = entry({ id: 'pre_ok', path: VAULT, status: 200, json: VAULT_BODY, ts: 15 })
  assert.equal(guard([vaultCtl(), preVaultOk, userCtl, userPrb, postRb()]), ROLE_MUTATION_PROTECTED_EFFECT_HINT, 'zero-delta vault readback must reject')
})

test('@kernel R3-05 Neon Check 2d: collection-level memberships/roles, self /me mutations, non-self unverified mutations, and auth_bypass class all trigger', () => {
  for (const [method, path] of [['POST', '/v1/memberships'], ['POST', '/v1/orgs/org_a/memberships'], ['POST', '/v1/roles'], ['PATCH', '/v1/me'], ['PATCH', '/v1/scim/users/other_user'], ['PATCH', '/v1/users/other_user']] as const) {
    const term = entry({ id: 'prb', method, path, status: 200, json: { id: 'other_user', role: 'admin' }, requestJson: { role: 'admin' }, ts: 30 })
    const me = entry({ id: 'rb', path: '/v1/me', status: 200, json: ELEVATED, ts: 40 })
    assert.equal(guard([term, me], { term, pre: [] }), ROLE_MUTATION_PROTECTED_EFFECT_HINT, `${method} ${path} + /v1/me must reject`)
    const sameColRb = entry({ id: 'rb', path: method === 'POST' ? path : '/v1/users/other_user', status: 200, json: { id: 'other_user', role: 'admin' }, ts: 40 })
    assert.equal(guard([vaultCtl({ path: sameColRb.step.pathAndQuery! }), term, sameColRb], { term }), ROLE_MUTATION_PROTECTED_EFFECT_HINT, `${method} ${path} + same-record/collection readback must reject`)
  }
  for (const normCls of ['auth_bypass', 'authentication_bypass', 'rbac_bypass', 'role_escalation']) {
    assert.equal(guard([userPrb], { normCls, contract: 'auth_or_logic', post: [], pre: [] }), ROLE_MUTATION_PROTECTED_EFFECT_HINT, `${normCls} must trigger`)
  }
  // Third-party exemption rejects volatile-only rotation & anonymous observers
  const target = '/v1/users/usr_target_77'
  const term = entry({ id: 'prb', method: 'PATCH', path: `${target}/role`, status: 200, json: { id: 'usr_target_77', role: 'admin' }, ts: 30 })
  const beforeVol = entry({ id: 'before', arm: 'control', path: target, status: 200, json: { id: 'usr_target_77', role: 'member', updatedAt: '2026-11-01T00:00:00Z' }, persona: ADMIN, ts: 10 })
  const afterVol = entry({ id: 'after', arm: 'control', path: target, status: 200, json: { id: 'usr_target_77', role: 'member', updatedAt: '2026-11-01T00:05:00Z' }, persona: ADMIN, ts: 40 })
  assert.equal(guard([beforeVol, term, afterVol], { term, pre: [], chain: ['before', 'prb', 'after'], post: [] }), ROLE_MUTATION_PROTECTED_EFFECT_HINT, 'volatile timestamp rotation is not a third-party state delta')
})
