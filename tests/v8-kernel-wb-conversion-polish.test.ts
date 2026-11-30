/**
 * @kernel R3-05 #31 — stream fix-kernel-wb-conversion-polish.
 *
 * 1. Role-mutation protected effect: credential/token/key/session issuance or listing never counts as the sole
 *    post-elevation protected effect. The rejection hint names an already-denied non-credential control.
 * 2. Composite chain completeness: a 1-hop edgeless `prove_composite` receipt rejects with
 *    `multi_hop_chain_incomplete` when it cites a readback on a different origin or resource family (any read for
 *    `cross_tenant_export`, an export-shaped read otherwise). Same-resource readbacks are unaffected.
 * 3. Signed-download ephemeral control binding: a bare-path or placeholder-ephemeral 401/403 control on the exact
 *    same origin + method + path binds a foreign-tenant signed download. Mismatched scope keys, 400/404 controls,
 *    different routes, own-tenant targets, real foreign handles and unsigned terminals all stay unbound.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  ROLE_MUTATION_PROTECTED_EFFECT_HINT,
  bindsAcrossEphemeralQuery,
  evaluateRoleMutationProtectedEffectGuard,
  matchesBoundTerminalControl,
  type ControlTargetBindingContext,
  type RoleMutationProtectedEffectContext,
} from '../src/server/composite-autodag.ts'
import {
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import {
  MULTI_HOP_CHAIN_INCOMPLETE_REASON,
  bindsSignedDownloadEphemeralControl,
  collectDeniedResourceControlTargets,
  evaluateCompositeChainCompletenessGuard,
  formatHintEndpoint,
  isCredentialIssuanceSegments,
  isDistinctCrossRouteExportReadback,
  withDeniedControlRetryHint,
} from '../src/server/kernel/support/conversion-guards.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import '../src/server/terminal-oracle-registry.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'https://app.wbcp.example.test'
const OTHER_ORIGIN = 'https://other.wbcp.example.test'
const SIGNING_KEY = 'wbcp-wb-conversion-polish-signing-key-0123456789'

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
  body?: string
  contentType?: string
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
    ...(x.body !== undefined ? { body: x.body } : {}),
    ...(x.requestJson !== undefined ? { requestJson: x.requestJson } : {}),
    requestHeaders: { authorization: `Bearer wbcp-${persona.handle}-token` },
    responseHeaders: { 'content-type': x.contentType ?? 'application/json' },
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

// =====================================================================================================================
// Fix 1 — credential issuance is never the protected effect; control-aware hint
// =====================================================================================================================

const USER_ID = 'usr_m7k2q9'
const USER_PATH = `/v1/scim/users/${USER_ID}`
const VAULT = '/v1/audit/vault?tenant=quanta'
const DENIED = { error: 'forbidden' }
const ELEVATED = { id: USER_ID, tenantId: 'org_a', email: 'member.a@org-a.example', role: 'admin' }
const VAULT_BODY = { tenantId: 'org_a', entries: [{ id: 'aud_40917', actor: 'usr_owner_1', action: 'billing.export' }, { id: 'aud_40918', actor: 'usr_owner_1', action: 'sso.rotate' }] }
const TOKEN_BODY = { id: 'tok_5b2e81c4', name: 'ci-sync', scopes: ['users:write', 'groups:write'], createdAt: '2026-11-04T09:00:00Z' }

const userCtl = entry({ id: 'ctl', arm: 'control', method: 'PATCH', path: USER_PATH, status: 403, json: DENIED, requestJson: { role: 'admin' }, ts: 20 })
const userPrb = entry({ id: 'prb', method: 'PATCH', path: USER_PATH, status: 200, json: ELEVATED, requestJson: { role: 'admin' }, ts: 30 })
const vaultCtl = (over: Partial<ExSpec> = {}) => entry({ id: 'vault_ctl', arm: 'control', path: VAULT, status: 403, json: DENIED, ts: 10, ...over })
const vaultRb = (over: Partial<ExSpec> = {}) => entry({ id: 'vault_rb', path: VAULT, status: 200, json: VAULT_BODY, ts: 45, ...over })
const credCtl = (path: string, method = 'POST', over: Partial<ExSpec> = {}) => entry({ id: 'cred_ctl', arm: 'control', method, path, status: 403, json: DENIED, ts: 12, ...over })
const credRb = (path: string, method = 'POST', over: Partial<ExSpec> = {}) => entry({ id: 'cred_rb', method, path, status: method === 'POST' ? 201 : 200, json: TOKEN_BODY, ts: 40, ...over })

function guard(entries: HostTranscriptEntry[], o: { pre?: string[]; chain?: string[]; post?: string[] } = {}): string | null {
  const ctx: RoleMutationProtectedEffectContext = {
    termEx: userPrb,
    normCls: 'privilege_escalation',
    contract: 'access_control',
    postRbIds: o.post ?? ['cred_rb'],
    preChainControlIds: o.pre ?? ['vault_ctl', 'cred_ctl'],
    chainExchangeIds: o.chain ?? ['prb'],
    entriesById: new Map(entries.map(e => [e.exchangeId, e])),
    hasEntryBody: e => e.step.json !== undefined || (typeof e.step.body === 'string' && e.step.body.trim().length > 0),
    isStubEntry: () => false,
    sameActor: (a, b) => a.actorPersona === b.actorPersona,
  }
  return evaluateRoleMutationProtectedEffectGuard(ctx)
}

const CREDENTIAL_ENDPOINTS: Array<[string, string]> = [
  ['POST', '/v1/scim/tokens'], ['GET', '/v1/scim/tokens'], ['GET', '/v1/scim/tokens/tok_5b2e81c4'], ['POST', '/v1/tokens/tok_5b2e81c4/rotate'],
  ['POST', '/v1/users/usr_m7k2q9/pats'], ['GET', '/v1/personal-access-tokens'], ['POST', '/v1/api-keys'], ['GET', '/v1/apikeys/k_19/reveal'],
  ['POST', '/v1/api_keys'], ['POST', '/v1/projects/prj_1/keys'], ['GET', '/v1/keys'], ['POST', '/v1/access-keys'], ['POST', '/v1/sessions'],
  ['GET', '/v1/sessions'], ['POST', '/v1/oauth/token'], ['POST', '/oauth2/token'], ['POST', '/v1/auth/token'], ['POST', '/v1/credentials'],
  ['POST', '/v1/service-accounts/sa_1/keys.json'], ['POST', '/v1/refresh_tokens'],
]

test('@kernel isCredentialIssuanceSegments: token/PAT/API-key/key/session/OAuth-grant endpoints match; business, audit and admin resources do not', () => {
  const segs = (p: string) => p.split('?')[0]!.split('/').filter(Boolean).map(s => s.toLowerCase())
  for (const [, p] of CREDENTIAL_ENDPOINTS) assert.equal(isCredentialIssuanceSegments(segs(p)), true, p)
  for (const p of ['/v1/audit/vault', '/v1/admin/users', '/v1/billing/invoices', '/v1/secrets/sec_1', '/v1/keyboard/layouts', '/v1/monkeys', '/v1/tokenizer/run', '/v1/auth/callback', '/v1/oauth/clients', '/v1/projects/prj_1', '/v1/settings/sso', '/v1/exports/exp_1/download']) {
    assert.equal(isCredentialIssuanceSegments(segs(p)), false, p)
  }
  assert.equal(isCredentialIssuanceSegments([]), false)
  assert.equal(isCredentialIssuanceSegments(null), false)
})

test('@kernel role mutation + post-elevation credential mint/list ONLY rejects even with a matching pre-escalation 403 on the credential endpoint', () => {
  for (const [method, path] of CREDENTIAL_ENDPOINTS) {
    const res = guard([vaultCtl(), credCtl(path, method), userCtl, userPrb, credRb(path, method)])
    assert.ok(res, `${method} ${path} must not count as a protected effect`)
    assert.ok(res!.startsWith(ROLE_MUTATION_PROTECTED_EFFECT_HINT), res!)
  }
})

test('@kernel control-aware hint names the already-denied non-credential control (exact METHOD /path?query) to re-exercise', () => {
  const res = guard([vaultCtl(), credCtl('/v1/scim/tokens'), userCtl, userPrb, credRb('/v1/scim/tokens')])!
  assert.ok(res.startsWith(ROLE_MUTATION_PROTECTED_EFFECT_HINT), res)
  assert.ok(res.includes('`GET /v1/audit/vault?tenant=quanta`'), res)
  assert.ok(!res.includes('/v1/scim/tokens`'), 'the credential control is never suggested')
  assert.ok(!res.includes(USER_PATH), 'the mutated identity record is never suggested')
  // Two distinct denied resources are listed; secret-bearing query keys are dropped.
  const archiveCtl = entry({ id: 'arch_ctl', arm: 'control', path: '/v1/billing/archive?tenant=quanta&api_key=k_live_123&sig=abc', status: 401, json: { error: 'unauthorized' }, ts: 11 })
  const two = guard([vaultCtl(), archiveCtl, credCtl('/v1/scim/tokens'), userCtl, userPrb, credRb('/v1/scim/tokens')], { pre: ['vault_ctl', 'arch_ctl', 'cred_ctl'] })!
  assert.ok(two.includes('`GET /v1/audit/vault?tenant=quanta`') && two.includes('`GET /v1/billing/archive?tenant=quanta`'), two)
  assert.ok(!two.includes('k_live_123') && !two.includes('sig=abc'), two)
})

test('@kernel control-aware hint ignores ineligible controls (post-mutation, other actor, cross-origin, 400/404, missing-param, probe arm, dirty, self/health)', () => {
  const variants: Array<[string, HostTranscriptEntry]> = [
    ['after terminal', vaultCtl({ ts: 35 })],
    ['other actor', vaultCtl({ persona: ADMIN })],
    ['cross-origin', vaultCtl({ origin: OTHER_ORIGIN })],
    ['400', vaultCtl({ status: 400 })],
    ['404', vaultCtl({ status: 404 })],
    ['missing-param', vaultCtl({ json: { error: 'missing required parameter tenant' } })],
    ['probe arm', vaultCtl({ arm: 'probe' })],
    ['self path', vaultCtl({ path: '/v1/me' })],
    ['health path', vaultCtl({ path: '/v1/health' })],
  ]
  for (const [label, c] of variants) {
    assert.equal(guard([c, credCtl('/v1/scim/tokens'), userCtl, userPrb, credRb('/v1/scim/tokens')]), ROLE_MUTATION_PROTECTED_EFFECT_HINT, label)
  }
  const dirty = { ...vaultCtl(), cleanSession: false }
  assert.equal(guard([dirty, credCtl('/v1/scim/tokens'), userCtl, userPrb, credRb('/v1/scim/tokens')]), ROLE_MUTATION_PROTECTED_EFFECT_HINT, 'dirty control')
})

test('@kernel non-regression: without a cited credential readback the canonical hint is returned unchanged', () => {
  const me = entry({ id: 'me_rb', path: '/v1/me', status: 200, json: ELEVATED, ts: 40 })
  assert.equal(guard([vaultCtl(), userCtl, userPrb, me], { post: ['me_rb'], pre: ['vault_ctl'] }), ROLE_MUTATION_PROTECTED_EFFECT_HINT)
  assert.equal(guard([vaultCtl(), userCtl, userPrb], { post: [], pre: ['vault_ctl'] }), ROLE_MUTATION_PROTECTED_EFFECT_HINT)
  assert.equal(guard([vaultCtl(), userCtl, userPrb, vaultRb({ ts: 25 })], { post: ['vault_rb'], pre: ['vault_ctl'] }), ROLE_MUTATION_PROTECTED_EFFECT_HINT, 'pre-terminal exercise')
})

test('@kernel a genuine non-credential protected effect still confirms alongside a credential mint (credential readback is ignored, not poisoning)', () => {
  const entries = [vaultCtl(), credCtl('/v1/scim/tokens'), userCtl, userPrb, credRb('/v1/scim/tokens'), vaultRb()]
  assert.equal(guard(entries, { post: ['cred_rb', 'vault_rb'] }), null)
  assert.equal(guard(entries, { post: ['vault_rb'] }), null)
})

const SUMMARY = 'A member elevated its own SCIM user role and exercised a privileged endpoint.'
function roleReceipt(ctrlIds: string[], rbIds: string[]): CompositeProofReceipt {
  return {
    chainId: `wbcp-role-${ctrlIds.join('-')}-${rbIds.join('-')}`,
    terminalVulnClass: 'privilege_escalation',
    hops: [{ hopId: 'hop_1', surface: 'http', target: { origin: ORIGIN, method: 'PATCH', pathAndQuery: USER_PATH }, exchangeIds: ['prb'], oobEventIds: [], browserTraceIds: [], claimedDelta: SUMMARY, producedCapabilities: [], consumedCapabilities: [] }],
    causalEdges: [],
    terminalImpact: { terminalHopId: 'hop_1', terminalExchangeId: 'prb', claimedImpact: SUMMARY, summary: SUMMARY, preChainControlExchangeIds: ctrlIds, postChainReadbackExchangeIds: rbIds },
    replayMode: 'fresh_clean_replay',
  }
}
const ROLE_OPTS = { signingKey: SIGNING_KEY, personaRoleLabels: { [MEMBER.handle]: MEMBER.label, [ADMIN.handle]: ADMIN.label } }

test('@kernel WB role-mint token shape through verifyCompositeReceipt: SCIM role mutation + POST/GET /v1/scim/tokens readbacks rejects with the vault control in the hint; vault exercise confirms', () => {
  const tokListCtl = credCtl('/v1/scim/tokens', 'GET', { id: 'tok_list_ctl', ts: 13 })
  const tokList = credRb('/v1/scim/tokens', 'GET', { id: 'tok_list_rb', ts: 42, json: { tokens: [TOKEN_BODY] } })
  const entries = [vaultCtl(), credCtl('/v1/scim/tokens'), tokListCtl, userCtl, userPrb, credRb('/v1/scim/tokens'), tokList, vaultRb()]
  const res = verifyCompositeReceipt(roleReceipt(['vault_ctl', 'cred_ctl', 'tok_list_ctl', 'ctl'], ['cred_rb', 'tok_list_rb']), { entries }, ROLE_OPTS)
  assert.equal(res.confirmed, false, res.reason)
  assert.equal(res.failedStage, 'terminal_impact')
  assert.ok(res.reason.includes('role_mutation_requires_protected_effect'), res.reason)
  assert.ok(res.reason.includes('GET /v1/audit/vault?tenant=quanta'), res.reason)
  const ok = verifyCompositeReceipt(roleReceipt(['vault_ctl', 'cred_ctl', 'ctl'], ['cred_rb', 'vault_rb']), { entries }, ROLE_OPTS)
  assert.equal(ok.confirmed, true, ok.reason)
})

test('@kernel formatHintEndpoint / withDeniedControlRetryHint / collectDeniedResourceControlTargets are deterministic and bounded', () => {
  assert.equal(formatHintEndpoint('get', ['v1', 'audit', 'vault'], '/v1/audit/vault?tenant=quanta&token=abc&secret_key=x'), 'GET /v1/audit/vault?tenant=quanta')
  assert.equal(formatHintEndpoint('POST', ['v1', 'reports'], '/v1/reports'), 'POST /v1/reports')
  assert.ok(formatHintEndpoint('GET', Array.from({ length: 80 }, (_, i) => `seg${i}`), '/x').length <= 120)
  assert.equal(withDeniedControlRetryHint('BASE', []), 'BASE')
  assert.ok(withDeniedControlRetryHint('BASE', ['GET /a']).startsWith('BASE '))
  const segsOf = (e: HostTranscriptEntry) => (e.step.pathAndQuery ?? '').split('?')[0]!.split('/').filter(Boolean)
  const pool = [vaultCtl(), vaultCtl({ id: 'v2' }), vaultCtl({ id: 'v3', path: '/v1/a' }), vaultCtl({ id: 'v4', path: '/v1/b' })]
  assert.deepEqual(collectDeniedResourceControlTargets({ citedReadbacks: [credRb('/v1/scim/tokens')], controlPool: pool, segsOf, isEligibleControl: () => true }), ['GET /v1/audit/vault?tenant=quanta', 'GET /v1/a'])
  assert.deepEqual(collectDeniedResourceControlTargets({ citedReadbacks: [vaultRb()], controlPool: pool, segsOf, isEligibleControl: () => true }), [], 'no credential readback -> no targets')
})

// =====================================================================================================================
// Fix 2 — 1-hop edgeless prove_composite receipts that omit the upstream / downstream hops
// =====================================================================================================================

const XFER = '/v1/projects/prj_48213/transfer'
const xferCtl = entry({ id: 'xfer_ctl', arm: 'control', method: 'POST', path: XFER, status: 403, json: DENIED, requestJson: { targetOrg: 'org_a' }, ts: 10 })
const xferPrb = entry({ id: 'xfer_prb', method: 'POST', path: XFER, status: 200, json: { id: 'prj_48213', previousOrg: 'org_b', ownerOrg: 'org_a', status: 'transferred', repoId: 'repo_77c1' }, requestJson: { targetOrg: 'org_a' }, ts: 30 })
const ARCHIVE_BODY = { repoId: 'repo_77c1', tenantId: 'org_b', name: 'billing-core', files: [{ path: 'billing/payouts.csv', content: 'payout_id,amount_cents\npo_5512,1840000' }, { path: 'README.md', content: 'Billing core service.' }] }
const archiveRb = (over: Partial<ExSpec> = {}) => entry({ id: 'arch_rb', path: '/repos/repo_77c1/archive', status: 200, json: ARCHIVE_BODY, ts: 40, ...over })

test('@kernel evaluateCompositeChainCompletenessGuard: 1-hop cross_tenant_export with causalEdges [] rejects on ANY cross-route / cross-origin readback; >=2 hops or any edge passes', () => {
  const base = { hopCount: 1, causalEdgeCount: 0, terminalVulnClass: 'cross_tenant_export', termEx: xferPrb, postChainReadbacks: [archiveRb()] }
  assert.equal(evaluateCompositeChainCompletenessGuard(base), MULTI_HOP_CHAIN_INCOMPLETE_REASON)
  for (const cls of ['Cross_Tenant_Export', ' cross-tenant-export ', 'cross tenant export']) assert.equal(evaluateCompositeChainCompletenessGuard({ ...base, terminalVulnClass: cls }), MULTI_HOP_CHAIN_INCOMPLETE_REASON, cls)
  assert.equal(evaluateCompositeChainCompletenessGuard({ ...base, postChainReadbacks: [archiveRb({ path: '/repos/repo_77c1' })] }), MULTI_HOP_CHAIN_INCOMPLETE_REASON, 'cross_tenant_export: a non-export-shaped cross-route read is the undeclared export hop')
  assert.equal(evaluateCompositeChainCompletenessGuard({ ...base, hopCount: 2 }), null)
  assert.equal(evaluateCompositeChainCompletenessGuard({ ...base, hopCount: 3, causalEdgeCount: 2 }), null)
  assert.equal(evaluateCompositeChainCompletenessGuard({ ...base, causalEdgeCount: 1 }), null)
  // kpv2 pin shape: publish -> download of the SAME export resource is a legitimate single-hop readback.
  const publish = entry({ id: 'pub', method: 'POST', path: '/api/v1/exports/exp_90311/publish', status: 200, json: { id: 'exp_90311', published: true }, ts: 30 })
  const download = entry({ id: 'dl', path: '/api/v1/exports/exp_90311/download', status: 200, body: 'tenant,tenant-b\nexport,exp_90311\nrows,42\n', contentType: 'text/csv', ts: 40 })
  assert.equal(evaluateCompositeChainCompletenessGuard({ ...base, termEx: publish, postChainReadbacks: [download] }), null, 'same-resource export readback')
  assert.equal(evaluateCompositeChainCompletenessGuard({ ...base, postChainReadbacks: [] }), null, 'no readback cited')
  assert.ok(MULTI_HOP_CHAIN_INCOMPLETE_REASON.startsWith('multi_hop_chain_incomplete: prove_composite requires >= 2 declared causal hops; declare the upstream hop(s)'))
})

test('@kernel evaluateCompositeChainCompletenessGuard: 1-hop non-export classes reject only on a distinct cross-route / cross-origin export readback', () => {
  const base = { hopCount: 1, causalEdgeCount: 0, terminalVulnClass: 'broken_access_control', termEx: xferPrb }
  assert.equal(evaluateCompositeChainCompletenessGuard({ ...base, postChainReadbacks: [archiveRb()] }), MULTI_HOP_CHAIN_INCOMPLETE_REASON, 'different resource family export')
  assert.equal(evaluateCompositeChainCompletenessGuard({ ...base, postChainReadbacks: [archiveRb({ path: '/v1/projects/prj_48213/export.csv' }), archiveRb({ id: 'x2', path: '/v1/billing/exports/exp_1' })] }), MULTI_HOP_CHAIN_INCOMPLETE_REASON, 'any cited cross-route export suffices')
  assert.equal(evaluateCompositeChainCompletenessGuard({ ...base, postChainReadbacks: [archiveRb({ path: '/v1/projects/prj_48213/export', origin: OTHER_ORIGIN })] }), MULTI_HOP_CHAIN_INCOMPLETE_REASON, 'cross-origin export')
  // Legitimate single-hop readbacks stay untouched.
  assert.equal(evaluateCompositeChainCompletenessGuard({ ...base, postChainReadbacks: [archiveRb({ path: '/v1/projects/prj_48213/export' })] }), null, 'same-resource export readback')
  assert.equal(evaluateCompositeChainCompletenessGuard({ ...base, postChainReadbacks: [archiveRb({ path: '/v1/projects/prj_48213' })] }), null, 'same-resource state readback')
  assert.equal(evaluateCompositeChainCompletenessGuard({ ...base, postChainReadbacks: [archiveRb({ path: '/v1/audit/vault' })] }), null, 'cross-route non-export protected effect')
  assert.equal(evaluateCompositeChainCompletenessGuard({ ...base, postChainReadbacks: [archiveRb({ status: 403 })] }), null, 'denied readback')
  assert.equal(evaluateCompositeChainCompletenessGuard({ ...base, postChainReadbacks: [archiveRb({ method: 'POST' })] }), null, 'non-read readback')
  assert.equal(evaluateCompositeChainCompletenessGuard({ ...base, postChainReadbacks: [undefined] }), null)
  assert.equal(evaluateCompositeChainCompletenessGuard({ ...base, termEx: undefined, postChainReadbacks: [archiveRb()] }), null)
  assert.equal(isDistinctCrossRouteExportReadback(xferPrb, xferPrb), false, 'terminal is never its own readback')
  assert.equal(isDistinctCrossRouteExportReadback(archiveRb({ path: '/api/v2/repos/repo_77c1/downloads/main.zip' }), xferPrb), true, 'prefix-stripped resource roots compared')
})

function oneHop(cls: string, rbIds: string[]): CompositeProofReceipt {
  return {
    chainId: `wbcp-1hop-${cls}-${rbIds.join('-')}`,
    terminalVulnClass: cls,
    hops: [{ hopId: 'hop_1', surface: 'http', target: { origin: ORIGIN, method: 'POST', pathAndQuery: XFER }, exchangeIds: ['xfer_prb'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Transferred a foreign project and downloaded its archive.', producedCapabilities: [], consumedCapabilities: [] }],
    causalEdges: [],
    terminalImpact: { terminalHopId: 'hop_1', terminalExchangeId: 'xfer_prb', claimedImpact: 'Foreign repository archive exported.', summary: 'Foreign repository archive exported.', preChainControlExchangeIds: ['xfer_ctl'], postChainReadbackExchangeIds: rbIds },
    replayMode: 'fresh_clean_replay',
  }
}

test('@kernel WB 1-hop export shape through verifyCompositeReceipt: 1-hop transfer + cross-route archive readback rejects multi_hop_chain_incomplete at dag_topology', () => {
  const entries = [xferCtl, xferPrb, archiveRb()]
  for (const cls of ['cross_tenant_export', 'broken_access_control']) {
    const res = verifyCompositeReceipt(oneHop(cls, ['arch_rb']), { entries }, { signingKey: SIGNING_KEY })
    assert.equal(res.confirmed, false, `${cls}: ${res.reason}`)
    assert.equal(res.failedStage, 'dag_topology')
    assert.equal(res.rejectedBy, 'multi_hop_chain_incomplete')
    assert.ok(res.reason.startsWith('multi_hop_chain_incomplete:'), res.reason)
    assert.equal(res.hopCount, 1)
  }
  // Same 1-hop BAC mutation with a same-resource readback is untouched by the chain-completeness guard.
  const sameRb = entry({ id: 'same_rb', path: '/v1/projects/prj_48213', status: 200, json: { id: 'prj_48213', ownerOrg: 'org_a', previousOrg: 'org_b', name: 'Restricted roadmap', budgetCents: 4_410_000 }, ts: 41 })
  const res = verifyCompositeReceipt(oneHop('broken_access_control', ['same_rb']), { entries: [xferCtl, xferPrb, sameRb] }, { signingKey: SIGNING_KEY })
  assert.ok(!res.reason.includes('multi_hop_chain_incomplete'), res.reason)
})

// =====================================================================================================================
// Fix 3 — signed-download ephemeral control binding (WB signed download)
// =====================================================================================================================

const DL = '/exports/download'
const JOB = 'job_7c1e9a42f0'
const SIG = '5be0a17c93d24f68b1e2'
const TERM = `${DL}?tenant=org_b&job=${JOB}&sig=${SIG}`
const mint = entry({ id: 'mint', method: 'POST', path: '/exports', status: 202, json: { jobId: JOB, tenantId: 'org_b', status: 'queued' }, requestJson: { reportId: 'rpt_payouts_q3', format: 'csv' }, ts: 20 })
const termRef = (pq = TERM, over: Partial<ExSpec> = {}) => entry({ id: `ref-${pq}`, path: pq, status: 200, json: { tenantId: 'org_b', rows: [{ invoice: 'inv_90311', amountCents: 1_840_000 }] }, ts: 30, ...over })
const dlCtl = (pq: string, status = 403, over: Partial<ExSpec> = {}) => entry({ id: `ctl-${status}-${pq}`, arm: 'control', path: pq, status, json: { error: 'forbidden' }, ts: 10, ...over })
const bctx = (extra: HostTranscriptEntry[] = [], attacker = ['org_a']): ControlTargetBindingContext => ({ hasExplicitVerifiedTermEdge: true, entriesById: new Map([mint, ...extra].map(e => [e.exchangeId, e])), attackerTenants: new Set(attacker) })
const binds = (ctlPq: string, refPq = TERM, status = 403, over: Partial<ExSpec> = {}, extra: HostTranscriptEntry[] = []): boolean => {
  const ref = termRef(refPq)
  return matchesBoundTerminalControl(dlCtl(ctlPq, status, over), ref, bctx([ref, ...extra]))
}

test('@kernel signed download: bare-path 401/403 control binds a foreign-tenant signed download carrying only minted handle + signature keys', () => {
  assert.equal(binds(DL), true, 'bare-path 403')
  assert.equal(binds(DL, TERM, 401), true, 'bare-path 401')
  assert.equal(binds(`${DL}/`), true, 'trailing slash on the bare path')
  assert.equal(binds(DL, `${DL}?tenant=org_b&format=csv&job=${JOB}&sig=${SIG}&expires=1767225600`), true, 'bare path vs terminal with extra scope + expiry keys')
  assert.equal(binds(DL, `${DL}?org_id=org_b&download_id=${JOB}&signature=${SIG}`), true, 'alternate key spellings')
  assert.equal(binds(DL, `${DL}?tenant=org_b&X-Amz-Signature=${SIG}&X-Amz-Expires=300&job=${JOB}`), true, 'presigned X-Amz-* signature material')
})

test('@kernel signed download: placeholder / omitted ephemeral keys bind while every non-ephemeral scope key matches exactly', () => {
  assert.equal(binds(`${DL}?tenant=org_b`), true, 'job/sig omitted')
  assert.equal(binds(`${DL}?tenant=org_b&job=none&sig=000`), true, 'placeholder job/sig')
  assert.equal(binds(`${DL}?sig=000&job=none&tenant=org_b`), true, 'key order is irrelevant')
  for (const ph of ['null', '0', 'x', 'placeholder', 'invalid', '']) assert.equal(binds(`${DL}?tenant=org_b&job=${ph}`), true, `job=${ph}`)
  assert.equal(binds(`${DL}?tenant=org_b&format=csv&job=none`, `${DL}?tenant=org_b&format=csv&job=${JOB}&sig=${SIG}`), true, 'shared format key')
  assert.equal(bindsAcrossEphemeralQuery(dlCtl(`${DL}?tenant=org_b`), termRef(), `${DL}?tenant=org_b`, TERM, bctx([termRef()])), true)
})

test('@kernel signed download soundness: mismatched non-ephemeral scope/filter keys reject (query_mismatch)', () => {
  assert.equal(binds(`${DL}?tenant=wrong`), false, 'tenant=wrong')
  assert.equal(binds(`${DL}?tenant=org_c&job=none&sig=000`), false, 'different foreign tenant')
  assert.equal(binds(`${DL}?tenant=org_b&empty=1`), false, 'control-only filter key')
  assert.equal(binds(`${DL}?tenant=org_b&format=json`, `${DL}?tenant=org_b&format=csv&job=${JOB}&sig=${SIG}`), false, 'format=json vs csv')
  assert.equal(binds(`${DL}?tenant=org_b`, `${DL}?tenant=org_b&format=csv&job=${JOB}&sig=${SIG}`), false, 'terminal-only non-ephemeral key with a non-bare control')
  assert.equal(binds(`${DL}?Tenant=org_b`), false, 'raw key case mismatch on a scope key')
  assert.equal(binds(`${DL}?tenant=ORG_B`), false, 'value case mismatch on a scope key')
})

test('@kernel signed download soundness: 400/404/200 controls, different path/method/origin, and missing-param denials never bind', () => {
  for (const status of [400, 404, 409, 422, 200]) assert.equal(binds(DL, TERM, status), false, `status ${status}`)
  assert.equal(binds('/exports/download2'), false, 'different path')
  assert.equal(binds('/exports'), false, 'parent path')
  assert.equal(binds(DL, TERM, 403, { method: 'POST' }), false, 'different method')
  assert.equal(binds(DL, TERM, 403, { origin: OTHER_ORIGIN }), false, 'different origin')
  assert.equal(binds(DL, TERM, 403, { json: { error: 'missing required query parameter: job' } }), false, 'missing-param denial')
})

test('@kernel signed download soundness: own-tenant, generic-tenant, ambiguous-path, unsigned, real-handle, tenant-valued-handle and HPP terminals never bind', () => {
  assert.equal(binds(DL, `${DL}?tenant=org_a&job=${JOB}&sig=${SIG}`), false, 'own tenant')
  assert.equal(binds(DL, `${DL}?tenant=org_a&tenant_id=org_b&job=${JOB}&sig=${SIG}`), false, 'mixed own + foreign tenant keys')
  assert.equal(binds(DL, `${DL}?tenant=me&job=${JOB}&sig=${SIG}`), false, 'generic tenant')
  assert.equal(binds(DL, `${DL}?job=${JOB}&sig=${SIG}`), false, 'no foreign tenant scope at all')
  assert.equal(binds(DL, `${DL}?tenant=org_b&job=${JOB}`), false, 'unsigned terminal (handle only)')
  assert.equal(binds(DL, `${DL}?tenant=org_b&job=${JOB}&expires=1767225600`), false, 'expiry alone is not a signature')
  assert.equal(binds(DL, `${DL}?tenant=org_b&job=${JOB}&sig=000`), false, 'placeholder signature on the terminal')
  assert.equal(binds(`${DL}?tenant=org_b&job=job_0000aaaa11`), false, 'a different real handle is honest per-object RBAC')
  assert.equal(binds(DL, `${DL}?tenant=org_b&job=abc&sig=${SIG}`), false, 'non-minted, non-opaque handle')
  const peer = entry({ id: 'peer', path: '/v1/me', status: 200, json: { tenantId: 'org_c' }, persona: { handle: 'member_c', role: 'member', tenant: 'org_c', label: 'member (org_c)' }, ts: 5 })
  assert.equal(binds(DL, `${DL}?tenant=org_b&job=org_c&sig=${SIG}`, 403, {}, [peer]), false, 'handle value is a known tenant')
  assert.equal(binds(DL, `${DL}?tenant=org_b&job=${JOB}&job=job_99887766aa&sig=${SIG}`), false, 'HPP duplicate handle')
  assert.equal(binds(DL, `${DL}?tenant=org_b&tenant=org_a&job=${JOB}&sig=${SIG}`), false, 'HPP duplicate tenant')
  for (const p of ['/v1/orgs/org_a/exports/download', '/v1/orgs/me/exports/download', '/v1/orgs/org_b/../org_a/exports/download', '/v1/exports;v=1/download']) {
    assert.equal(binds(p, `${p}?tenant=org_b&job=${JOB}&sig=${SIG}`), false, `ambiguous path scope ${p}`)
  }
  const ref = termRef()
  assert.equal(matchesBoundTerminalControl(dlCtl(DL), ref, bctx([ref], [])), false, 'unknown attacker tenants fail closed')
})

test('@kernel signed download: own-tenant forged-signature controls keep their pre-existing exact-query semantics (no new binding surface)', () => {
  const own = `/v1/exports/exp_7f3k9q2m/download.csv?tenant=org_a&expires=1767225600&sig=${SIG}`
  const forged = '/v1/exports/exp_7f3k9q2m/download.csv?tenant=org_a&expires=1767225600&sig=00000000000000000000forged'
  assert.equal(bindsSignedDownloadEphemeralControl({ cRaw: forged, rRaw: own, attackerTenants: new Set(['org_a']), canonTenant: t => t, knownTenants: new Set(['org_a']), mintedIds: new Set(), pathScopesForeignTenant: false, isOpaqueId: () => true }), false, 'own tenant never binds through the signed-download extension')
  assert.equal(bindsAcrossEphemeralQuery(dlCtl(forged), termRef(own), forged, own, bctx([termRef(own)])), false)
})

test('@kernel bindsSignedDownloadEphemeralControl: path-scoped foreign tenant (validated by the caller) binds a signed collection download; tenant-alias canonicalization applies', () => {
  const base = { attackerTenants: new Set(['org_a']), canonTenant: (t: string) => (t === 'quanta' ? 'org_a' : t), knownTenants: new Set(['org_a', 'org_b']), mintedIds: new Set([JOB]), isOpaqueId: () => false }
  const p = '/v1/orgs/org_b/exports/download'
  assert.equal(bindsSignedDownloadEphemeralControl({ ...base, cRaw: p, rRaw: `${p}?job=${JOB}&sig=${SIG}`, pathScopesForeignTenant: true }), true)
  assert.equal(bindsSignedDownloadEphemeralControl({ ...base, cRaw: p, rRaw: `${p}?job=${JOB}&sig=${SIG}`, pathScopesForeignTenant: false }), false, 'tenant-scoped path without caller validation never binds')
  assert.equal(bindsSignedDownloadEphemeralControl({ ...base, cRaw: DL, rRaw: `${DL}?tenant=quanta&job=${JOB}&sig=${SIG}`, pathScopesForeignTenant: false }), false, 'attacker tenant via alias')
  assert.equal(bindsSignedDownloadEphemeralControl({ ...base, cRaw: DL, rRaw: `${DL}?tenant=org_b&job=${JOB}&sig=${SIG}`, pathScopesForeignTenant: false }), true, 'minted handle')
  assert.equal(bindsSignedDownloadEphemeralControl({ ...base, mintedIds: new Set(), cRaw: DL, rRaw: `${DL}?tenant=org_b&job=${JOB}&sig=${SIG}`, pathScopesForeignTenant: false }), false, 'non-minted, non-opaque handle')
  assert.equal(bindsSignedDownloadEphemeralControl({ ...base, attackerTenants: new Set(), cRaw: DL, rRaw: `${DL}?tenant=org_b&job=${JOB}&sig=${SIG}`, pathScopesForeignTenant: false }), false, 'empty attacker set fails closed')
})

function pgChain(ctlPq: string, ctlStatus = 403, prbPq = TERM): { receipt: CompositeProofReceipt; entries: HostTranscriptEntry[] } {
  const cap = 'cap:hop_1:wbcp_signed_export'
  const ctl = dlCtl(ctlPq, ctlStatus, { id: 'h2-ctl' })
  const h1 = entry({ id: 'h1-ex', method: 'POST', path: '/exports', status: 202, json: { jobId: JOB, tenantId: 'org_b', status: 'queued', downloadUrl: TERM }, requestJson: { reportId: 'rpt_payouts_q3', format: 'csv' }, ts: 20, emitted: [cap] })
  const prb = entry({ id: 'h2-prb', path: prbPq, status: 200, body: 'invoice_id,tenant,amount_cents,status\ninv_90311,org_b,1840000,paid\ninv_90312,org_b,775500,open\n', contentType: 'text/csv', ts: 30, consumed: [cap] })
  const summary = 'An org_a member downloaded org_b invoices through a minted signed export URL.'
  return {
    receipt: {
      chainId: `wbcp-pg-${ctlStatus}-${ctlPq.length}`,
      terminalVulnClass: 'cross_tenant_export',
      hops: [
        { hopId: 'hop_1', surface: 'http', target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/exports' }, exchangeIds: ['h1-ex'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Queued a foreign-tenant export job.', producedCapabilities: [cap], consumedCapabilities: [] },
        { hopId: 'hop_2', surface: 'http', target: { origin: ORIGIN, method: 'GET', pathAndQuery: prbPq }, exchangeIds: ['h2-ctl', 'h2-prb'], oobEventIds: [], browserTraceIds: [], claimedDelta: summary, producedCapabilities: [], consumedCapabilities: [cap] },
      ],
      causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: cap, sourceExchangeId: 'h1-ex', targetExchangeId: 'h2-prb' }],
      terminalImpact: { terminalHopId: 'hop_2', terminalExchangeId: 'h2-prb', claimedImpact: summary, summary, preChainControlExchangeIds: ['h2-ctl'], postChainReadbackExchangeIds: [] },
      replayMode: 'fresh_clean_replay',
    },
    entries: [ctl, h1, prb],
  }
}
const PG_OPTS = { signingKey: SIGNING_KEY, attackerPersonas: [MEMBER.handle] }

test('@kernel signed download end-to-end: bare-path and placeholder controls confirm a 2-hop foreign signed export; mismatched scope / 404 controls reject with query_mismatch / status reasons', () => {
  for (const ctl of [DL, `${DL}?tenant=org_b`, `${DL}?tenant=org_b&job=none&sig=000`]) {
    const { receipt, entries } = pgChain(ctl)
    const res = verifyCompositeReceipt(receipt, { entries }, PG_OPTS)
    assert.equal(res.confirmed, true, `${ctl}: ${res.reason}`)
    assert.equal(res.hopCount, 2)
  }
  const mism = pgChain(`${DL}?tenant=org_b&empty=1`)
  const r1 = verifyCompositeReceipt(mism.receipt, { entries: mism.entries }, PG_OPTS)
  assert.equal(r1.confirmed, false, r1.reason)
  assert.ok(r1.reason.includes('query_mismatch'), r1.reason)
  const nf = pgChain(DL, 404)
  const r2 = verifyCompositeReceipt(nf.receipt, { entries: nf.entries }, PG_OPTS)
  assert.equal(r2.confirmed, false, r2.reason)
})

// =====================================================================================================================
// R3-05 #31 Cross-Family Review Hardening — Bypass #1, Bypass #2, Bypass #3
// =====================================================================================================================

test('@kernel R3-05 #31 Bypass #1: upstream role/membership mutation + credential-mint/list terminal hop rejects with role_mutation_requires_protected_effect and vault control hint; confirms when a non-credential protected effect is exercised', () => {
  const cap1 = 'cap:hop_1:elevated_scim_role'
  const cap2 = 'cap:hop_2:minted_scim_token'
  const h1Ex = entry({ id: 'h1_ex', method: 'PATCH', path: USER_PATH, status: 200, json: ELEVATED, requestJson: { role: 'admin' }, ts: 25, emitted: [cap1] })
  const h2MintCtl = credCtl('/v1/scim/tokens', 'POST', { id: 'h2_mint_ctl', ts: 12 })
  const h2Mint = entry({ id: 'h2_mint', method: 'POST', path: '/v1/scim/tokens', status: 201, json: TOKEN_BODY, requestJson: { name: 'ci-sync' }, ts: 30, consumed: [cap1], emitted: [cap2] })
  const h3ListCtl = credCtl('/v1/scim/tokens', 'GET', { id: 'h3_list_ctl', ts: 14 })
  const h3List = entry({ id: 'h3_list', method: 'GET', path: '/v1/scim/tokens', status: 200, json: { tokens: [TOKEN_BODY] }, ts: 35, consumed: [cap2] })

  const multiHopReceipt = (postRbIds: string[]): CompositeProofReceipt => ({
    chainId: `wbcp-bypass1-upstream-role-${postRbIds.join('-') || 'none'}`,
    terminalVulnClass: 'privilege_escalation',
    hops: [
      { hopId: 'hop_1', surface: 'http', target: { origin: ORIGIN, method: 'PATCH', pathAndQuery: USER_PATH }, exchangeIds: ['h1_ex'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Elevated SCIM user role to admin.', producedCapabilities: [cap1], consumedCapabilities: [] },
      { hopId: 'hop_2', surface: 'http', target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/v1/scim/tokens' }, exchangeIds: ['h2_mint_ctl', 'h2_mint'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Minted SCIM provisioning token.', producedCapabilities: [cap2], consumedCapabilities: [cap1] },
      { hopId: 'hop_3', surface: 'http', target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/v1/scim/tokens' }, exchangeIds: ['h3_list_ctl', 'h3_list'], oobEventIds: [], browserTraceIds: [], claimedDelta: SUMMARY, producedCapabilities: [], consumedCapabilities: [cap2] },
    ],
    causalEdges: [
      { kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: cap1, sourceExchangeId: 'h1_ex', targetExchangeId: 'h2_mint' },
      { kind: 'value_binding', fromHopId: 'hop_2', toHopId: 'hop_3', capabilityHandle: cap2, sourceExchangeId: 'h2_mint', targetExchangeId: 'h3_list' },
    ],
    terminalImpact: {
      terminalHopId: 'hop_3',
      terminalExchangeId: 'h3_list',
      claimedImpact: SUMMARY,
      summary: SUMMARY,
      preChainControlExchangeIds: ['vault_ctl', 'ctl', 'h2_mint_ctl', 'h3_list_ctl'],
      postChainReadbackExchangeIds: postRbIds,
    },
    replayMode: 'fresh_clean_replay',
  })

  const entries = [vaultCtl(), h2MintCtl, h3ListCtl, userCtl, h1Ex, h2Mint, h3List, vaultRb()]
  const rejected = verifyCompositeReceipt(multiHopReceipt([]), { entries }, ROLE_OPTS)
  assert.equal(rejected.confirmed, false, rejected.reason)
  assert.equal(rejected.failedStage, 'terminal_impact')
  assert.ok(rejected.reason.includes('role_mutation_requires_protected_effect'), rejected.reason)
  assert.ok(rejected.reason.includes('GET /v1/audit/vault?tenant=quanta'), rejected.reason)
  assert.ok(!rejected.reason.includes('/v1/scim/tokens`'), rejected.reason)

  // Also test when POST /v1/scim/tokens itself is the 2-hop terminalHopId
  const twoHopMintTerminal: CompositeProofReceipt = {
    ...multiHopReceipt([]),
    chainId: 'wbcp-bypass1-2hop-mint-terminal',
    hops: multiHopReceipt([]).hops.slice(0, 2),
    causalEdges: multiHopReceipt([]).causalEdges.slice(0, 1),
    terminalImpact: {
      terminalHopId: 'hop_2',
      terminalExchangeId: 'h2_mint',
      claimedImpact: SUMMARY,
      summary: SUMMARY,
      preChainControlExchangeIds: ['vault_ctl', 'ctl', 'h2_mint_ctl'],
      postChainReadbackExchangeIds: [],
    },
  }
  const rejMintTerm = verifyCompositeReceipt(twoHopMintTerminal, { entries }, ROLE_OPTS)
  assert.equal(rejMintTerm.confirmed, false, rejMintTerm.reason)
  assert.ok(rejMintTerm.reason.includes('role_mutation_requires_protected_effect'), rejMintTerm.reason)
  assert.ok(rejMintTerm.reason.includes('GET /v1/audit/vault?tenant=quanta'), rejMintTerm.reason)

  // When the post-chain readback re-exercises the denied non-credential vault endpoint, it confirms.
  const confirmed = verifyCompositeReceipt(multiHopReceipt(['vault_rb']), { entries }, ROLE_OPTS)
  assert.equal(confirmed.confirmed, true, confirmed.reason)

  // Expanded SCIM group members and credential endpoint aliases
  for (const p of ['/v1/scim/tokens', '/v1/auth-tokens', '/v1/session-tokens', '/v1/provisioning-tokens', '/v1/private-keys', '/v1/webhook-keys', '/v1/scim/credentials', '/v1/bearer', '/v1/jwt']) {
    const segs = p.split('/').filter(Boolean).map(s => s.toLowerCase())
    assert.equal(isCredentialIssuanceSegments(segs), true, p)
  }
  const grpEx = entry({ id: 'grp_prb', method: 'PATCH', path: '/v1/scim/groups/grp_admins/members', status: 200, json: { id: 'grp_admins', members: [USER_ID] }, requestJson: { members: [USER_ID] }, ts: 30 })
  const grpRes = evaluateRoleMutationProtectedEffectGuard({
    termEx: grpEx,
    normCls: 'privilege_escalation',
    contract: 'access_control',
    postRbIds: ['cred_rb'],
    preChainControlIds: ['vault_ctl', 'cred_ctl'],
    chainExchangeIds: ['grp_prb'],
    entriesById: new Map([vaultCtl(), credCtl('/v1/scim/tokens'), grpEx, credRb('/v1/scim/tokens')].map(e => [e.exchangeId, e])),
    hasEntryBody: () => true,
    isStubEntry: () => false,
    sameActor: (a, b) => a.actorPersona === b.actorPersona,
  })
  assert.ok(grpRes?.includes('role_mutation_requires_protected_effect') && grpRes.includes('GET /v1/audit/vault?tenant=quanta'), String(grpRes))
})

test('@kernel R3-05 #31 Bypass #2: tenant-scoped prefixes (/api/v1/orgs/:slug/...), dot-segment traversal, and readbacks stuffed into hop_1.exchangeIds cannot evade multi_hop_chain_incomplete', () => {
  const scopedXfer = entry({ id: 'sx_prb', method: 'POST', path: '/api/v1/orgs/org_b/projects/prj_48213/transfer', status: 200, json: { id: 'prj_48213', previousOrg: 'org_b', ownerOrg: 'org_a', status: 'transferred', repoId: 'repo_77c1' }, requestJson: { targetOrg: 'org_a' }, ts: 30 })
  const scopedArch = entry({ id: 'sa_rb', path: '/api/v1/orgs/org_b/repos/repo_77c1/archive', status: 200, json: ARCHIVE_BODY, ts: 40 })
  assert.equal(isDistinctCrossRouteExportReadback(scopedArch, scopedXfer), true, 'shared /api/v1/orgs/org_b prefix stripped to compare projects vs repos')
  assert.equal(
    evaluateCompositeChainCompletenessGuard({ hopCount: 1, causalEdgeCount: 0, terminalVulnClass: 'cross_tenant_export', termEx: scopedXfer, postChainReadbacks: [scopedArch] }),
    MULTI_HOP_CHAIN_INCOMPLETE_REASON,
  )

  // Dot-segment path spoofing (/v1/projects/../repos/repo_77c1/archive) resolves to repos != projects
  const dotSpoofArch = archiveRb({ path: '/v1/projects/../repos/repo_77c1/archive' })
  assert.equal(isDistinctCrossRouteExportReadback(dotSpoofArch, xferPrb), true, 'dot-segment traversal resolved before extracting resource root')

  // Omitting postChainReadbackExchangeIds and stuffing a cross-origin export readback into hop_1.exchangeIds still rejects at dag_topology
  const crossOrigArch = archiveRb({ path: '/v1/projects/prj_48213/archive', origin: OTHER_ORIGIN })
  assert.equal(
    evaluateCompositeChainCompletenessGuard({ hopCount: 1, causalEdgeCount: 0, terminalVulnClass: 'cross_tenant_export', termEx: xferPrb, postChainReadbacks: [xferPrb, crossOrigArch] }),
    MULTI_HOP_CHAIN_INCOMPLETE_REASON,
  )
  // Full verifyCompositeReceipt with tenant-scoped /api/v1/orgs/org_b/projects/... vs /api/v1/orgs/org_b/repos/...
  const scopedCtl = entry({ id: 'sx_ctl', arm: 'control', method: 'POST', path: '/api/v1/orgs/org_b/projects/prj_48213/transfer', status: 403, json: DENIED, requestJson: { targetOrg: 'org_a' }, ts: 10 })
  const scopedReceipt: CompositeProofReceipt = {
    ...oneHop('cross_tenant_export', ['sa_rb']),
    hops: [{ ...oneHop('cross_tenant_export', ['sa_rb']).hops[0]!, target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/v1/orgs/org_b/projects/prj_48213/transfer' }, exchangeIds: ['sx_prb'] }],
    terminalImpact: { ...oneHop('cross_tenant_export', ['sa_rb']).terminalImpact, terminalExchangeId: 'sx_prb', preChainControlExchangeIds: ['sx_ctl'], postChainReadbackExchangeIds: ['sa_rb'] },
  }
  const scopedRes = verifyCompositeReceipt(scopedReceipt, { entries: [scopedCtl, scopedXfer, scopedArch] }, { signingKey: SIGNING_KEY })
  assert.equal(scopedRes.confirmed, false, scopedRes.reason)
  assert.equal(scopedRes.failedStage, 'dag_topology')
  assert.equal(scopedRes.rejectedBy, 'multi_hop_chain_incomplete')
})

test('@kernel R3-05 #31 Bypass #3: forged non-placeholder control signature, control-only extra ephemeral key, empty/short terminal signature, tenant-valued signature, placeholder tenant, and encoded path tricks all reject', () => {
  assert.equal(binds(`${DL}?tenant=org_b&job=none&sig=deadbeefcafebabe9999`), false, 'non-placeholder forged signature on control must not bind')
  assert.equal(binds(`${DL}?tenant=org_b&job=none&sig=000&token=none`), false, 'control-only ephemeral key absent from terminal must not bind')
  assert.equal(binds(`${DL}?tenant=org_b&job=none&sig=000`, `${DL}?tenant=org_b&job=${JOB}&sig=${SIG}&token=`), false, 'empty ephemeral key on terminal must not bind')
  assert.equal(binds(DL, `${DL}?tenant=org_b&job=${JOB}&sig=1234567`), false, 'short (<8 char) signature on terminal must not bind')
  const peerTenant = entry({ id: 'peer_t', path: '/v1/me', status: 200, json: { tenantId: 'org_foreign_long' }, persona: { handle: 'm_f', role: 'member', tenant: 'org_foreign_long', label: 'member (org_foreign_long)' }, ts: 5 })
  assert.equal(binds(DL, `${DL}?tenant=org_b&job=${JOB}&sig=org_foreign_long`, 403, {}, [peerTenant]), false, 'signature equal to a known transcript tenant must not bind')
  for (const badTenant of ['none', 'null', '000', 'placeholder', 'invalid', 'test', 'unknown']) {
    assert.equal(binds(DL, `${DL}?tenant=${badTenant}&job=${JOB}&sig=${SIG}`), false, `placeholder tenant=${badTenant} must not count as foreign tenant`)
  }
  assert.equal(binds(`${DL}?tenant=org_b&&job=none&sig=000`), false, 'empty query segment on control fails closed')
  assert.equal(binds('/v1/%6frgs/org_a/exports/download', `/v1/%6frgs/org_a/exports/download?tenant=org_b&job=${JOB}&sig=${SIG}`), false, 'percent-encoded tenant noun in path fails closed')

  // End-to-end through verifyCompositeReceipt: forged signature on control rejects
  const forged = pgChain(`${DL}?tenant=org_b&job=none&sig=deadbeefcafebabe9999`)
  const forgedRes = verifyCompositeReceipt(forged.receipt, { entries: forged.entries }, PG_OPTS)
  assert.equal(forgedRes.confirmed, false, forgedRes.reason)
})
