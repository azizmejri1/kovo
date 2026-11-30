// @kernel @fixes R4-H-5 R4-H-6
/**
 * Canonical account-identity grouping for multi-membership session aliases (stream fix-kernel-account-alias).
 *
 * Pure behavioral assertions over host-signed transcripts and host-attested grants (zero source-text assertions):
 *  1. `buildCompositeVerifyOptionsFromGrant` derives `accountAliases` only from host-attested persona metadata:
 *     a shared normalized `loginConfig.email`, or a `<base>__<tenant>` sibling session whose base persona carries
 *     the exact same >= 2-tenant `memberships` profile. Distinct emails / distinct memberships never alias, and
 *     the canonical handle is chosen deterministically.
 *  2. `verifyAttackerProvenance` resolves every actor through the canonical account: one account's own
 *     tenant-scoped sessions pass `hostDualBleed`, F9 actor continuity and the cross-tenant probe-arm check,
 *     while a sibling handle inherits every restriction list, label and admin tenant of its canonical base and a
 *     second pre-seeded account still fails closed.
 *  3. `applyDualTenantClassRepairHint` appends an actionable (never verifier-relaxing) repair hint when a mixed
 *     dual-tenant persona is rejected as a forbidden shortcut under a generic single-tenant access-control class.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import {
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type CompositeReceiptVerification,
  type CompositeVerifyOptions,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import type { ImpactStep, RoleName } from '../src/server/oracle-invariants.ts'
import { applyDualTenantClassRepairHint } from '../src/server/orchestration/assignments/exec-worker-runner.ts'
import { buildCompositeVerifyOptionsFromGrant } from '../src/server/verify/script/agent-script-proof.ts'
import '../src/server/terminal-oracle-registry.ts'

const ORIGIN = 'https://api.example.test'
const KEY = 'kaa-kernel-account-alias-signing-key-0123456789abcdef'
const MEMBERSHIPS = 'memberships=admin:org_a,viewer:org_b'

interface PersonaSpec { handle: string; role: RoleName | null; tenant: string; label: string; email?: string }
/** Primary (lowest-privilege) session of the multi-membership account, logged into org_b. */
const BASE: PersonaSpec = { handle: 'dual_member', role: 'viewer', tenant: 'org_b', label: `viewer [slug=helix; ${MEMBERSHIPS}] (org_b)`, email: 'dual@x.example' }
/** Same account's tenant-scoped sibling session, logged into its admin tenant org_a. */
const SIB: PersonaSpec = { handle: 'dual_member__org_a', role: 'admin', tenant: 'org_a', label: `admin [slug=quanta; ${MEMBERSHIPS}] (org_a)`, email: 'dual@x.example' }
const MEMBER_B: PersonaSpec = { handle: 'member_b', role: 'member', tenant: 'org_b', label: 'member (org_b)', email: 'b@x.example' }
const MEMBER_C: PersonaSpec = { handle: 'member_c', role: 'member', tenant: 'org_c', label: 'member (org_c)', email: 'c@x.example' }

function grantOf(personas: Array<{ handle: string; roleLabel: string; email?: string }>): Pick<Grant, 'personas'> {
  return { personas: new Map(personas.map(p => [p.handle, { handle: p.handle, roleLabel: p.roleLabel, ...(p.email !== undefined ? { loginConfig: { adapter: 'auto', email: p.email } } : {}) }])) } as unknown as Pick<Grant, 'personas'>
}
const grantFor = (specs: PersonaSpec[]) => grantOf(specs.map(p => ({ handle: p.handle, roleLabel: p.label, ...(p.email ? { email: p.email } : {}) })))
const HOST_OPTS: CompositeVerifyOptions = { signingKey: KEY, ...buildCompositeVerifyOptionsFromGrant(grantFor([BASE, SIB, MEMBER_B, MEMBER_C])) }
const { accountAliases: _dropAliases, ...UNALIASED_OPTS } = HOST_OPTS

type EntryExtra = Partial<HostTranscriptEntry>
let clock = 1_000
function entry(id: string, arm: ImpactStep['arm'], method: string, status: number, pathAndQuery: string, persona: PersonaSpec, json: unknown, extra: EntryExtra = {}): HostTranscriptEntry {
  clock += 100
  const step: ImpactStep = {
    id, arm, method, status, route: pathAndQuery.split('?')[0] ?? '/', pathAndQuery,
    actor: { handle: persona.handle, role: persona.role, tenant: persona.tenant, auth: 'bearer', sameSite: null },
    json, body: JSON.stringify(json),
    requestHeaders: { authorization: `Bearer tok-${persona.handle}` }, responseHeaders: { 'content-type': 'application/json' },
  }
  const base: HostTranscriptEntry = { exchangeId: id, seq: clock, origin: ORIGIN, timestampMs: clock, cleanSession: true, step, actorPersona: persona.handle, actorRoleLabel: persona.label, ...extra }
  return { ...base, hostSignature: signHostRecord(base, KEY) }
}

type HopSpec = { hopId: string; exs: HostTranscriptEntry[]; produced?: string[]; consumed?: string[] }
function receiptOf(chainId: string, cls: string, hops: HopSpec[], causalEdges: CompositeProofReceipt['causalEdges'], ctrlIds: string[]): CompositeProofReceipt {
  const term = hops[hops.length - 1]!, last = (h: HopSpec) => h.exs[h.exs.length - 1]!
  return {
    chainId, terminalVulnClass: cls, replayMode: 'fresh_clean_replay', causalEdges,
    hops: hops.map(h => ({
      hopId: h.hopId, surface: 'http' as const, target: { origin: ORIGIN, method: last(h).step.method, pathAndQuery: last(h).step.pathAndQuery! },
      exchangeIds: h.exs.map(e => e.exchangeId), oobEventIds: [], browserTraceIds: [], claimedDelta: `hop ${h.hopId}`,
      producedCapabilities: h.produced ?? [], consumedCapabilities: h.consumed ?? [],
    })),
    terminalImpact: {
      terminalHopId: term.hopId, terminalExchangeId: last(term).exchangeId,
      claimedImpact: 'Terminal hop exposes data beyond the attacker identity scope.', summary: 'Terminal hop exposes data beyond the attacker identity scope.',
      preChainControlExchangeIds: ctrlIds, postChainReadbackExchangeIds: [],
    },
  }
}

const CAP = 'cap:hop_1:kaa_alias_tok'
interface ChainOpts { cls?: string; primeActor?: PersonaSpec; listActor?: PersonaSpec | null; readActor?: PersonaSpec; readPath?: string; readJson?: unknown; primePath?: string }
/** `primeActor` performs an admin-tenant hop that mints a capability; the terminal hop reads org_b data with it. An optional extra
 *  terminal-hop probe (`listActor`) authenticates WITHOUT the DAG capability, so F9 actor continuity applies to it. */
function aliasChain(opts: CompositeVerifyOptions, o: ChainOpts = {}): CompositeReceiptVerification {
  const cls = o.cls ?? 'broken_access_control', readActor = o.readActor ?? BASE, readPath = o.readPath ?? '/api/v1/orgs/org_b/exports/full'
  const ctl = entry('aa-ctl', 'control', 'GET', 403, readPath, readActor, { error: 'forbidden' })
  const prime = entry('aa-prime', 'probe', 'POST', 200, o.primePath ?? '/api/v1/orgs/org_a/permissions/prime', o.primeActor ?? SIB, { primed: true, scope: 'tenantless' }, { emittedCapabilities: [CAP] })
  const list = o.listActor === null ? null : entry('aa-list', 'probe', 'GET', 200, '/api/v1/orgs/org_b/exports', o.listActor ?? readActor, { tenantId: 'org_b', exports: [{ id: 'full' }] })
  const read = entry('aa-read', 'probe', 'GET', 200, readPath, readActor, o.readJson ?? { tenantId: 'org_b', rows: [{ id: 'rec-1', balanceCents: 440000 }] }, { consumedCapabilities: [CAP] })
  const r = receiptOf(`kaa-${cls}`, cls, [{ hopId: 'hop_1', exs: [prime], produced: [CAP] }, { hopId: 'hop_2', exs: [...(list ? [list] : []), read], consumed: [CAP] }],
    [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: CAP }], [ctl.exchangeId])
  return verifyCompositeReceipt(r, { entries: [ctl, prime, ...(list ? [list] : []), read] }, opts)
}

// ---------------------------------------------------------------------------------------------
// 1. Host-attested alias derivation
// ---------------------------------------------------------------------------------------------

test('@kernel 1: a shared normalized login email groups sessions into one canonical account', () => {
  const opts = buildCompositeVerifyOptionsFromGrant(grantOf([
    { handle: 'alice_session_b', roleLabel: 'member (org_b)', email: '  Alice@X.example ' },
    { handle: 'alice', roleLabel: 'member (org_a)', email: 'alice@x.example' },
    { handle: 'bob', roleLabel: 'member (org_b)', email: 'bob@x.example' },
  ]))!
  assert.deepEqual(opts.accountAliases, { alice_session_b: 'alice', alice: 'alice' })
})

test('@kernel 1: a <base>__<tenant> sibling with the same multi-tenant memberships aliases to its base', () => {
  const opts = buildCompositeVerifyOptionsFromGrant(grantOf([
    { handle: 'dual_member', roleLabel: BASE.label },
    { handle: 'dual_member__org_a', roleLabel: SIB.label },
    { handle: 'dual_member__org_a-2', roleLabel: SIB.label },
    { handle: 'member_b', roleLabel: MEMBER_B.label },
  ]))!
  assert.deepEqual(opts.accountAliases, { dual_member: 'dual_member', dual_member__org_a: 'dual_member', 'dual_member__org_a-2': 'dual_member' })
  assert.deepEqual(opts.dualTenantAbacPersonas, ['dual_member', 'dual_member__org_a', 'dual_member__org_a-2'], 'aliasing never moves a session out of the dual-tenant restriction lists')
})

test('@kernel 1: distinct emails, distinct memberships, or single-tenant siblings never alias', () => {
  const variants: Array<[string, Array<{ handle: string; roleLabel: string; email?: string }>]> = [
    ['conflicting emails', [{ handle: 'dual_member', roleLabel: BASE.label, email: 'd@x.example' }, { handle: 'dual_member__org_a', roleLabel: SIB.label, email: 'other@x.example' }]],
    ['distinct memberships', [{ handle: 'dual_member', roleLabel: BASE.label }, { handle: 'dual_member__org_a', roleLabel: 'admin [memberships=admin:org_a,viewer:org_c] (org_a)' }]],
    ['single-tenant base and sibling', [{ handle: 'member', roleLabel: 'member (org_a)' }, { handle: 'member__org_a', roleLabel: 'member (org_a)' }]],
    ['no base persona', [{ handle: 'dual_member__org_a', roleLabel: SIB.label }, { handle: 'member_b', roleLabel: MEMBER_B.label }]],
    ['distinct single-tenant accounts', [{ handle: 'member_a', roleLabel: 'member (org_a)', email: 'a@x.example' }, { handle: 'member_b', roleLabel: 'member (org_b)', email: 'b@x.example' }]],
  ]
  for (const [name, personas] of variants) assert.equal(buildCompositeVerifyOptionsFromGrant(grantOf(personas))!.accountAliases, undefined, name)
  // A group that would transitively join two distinct emails is never aliased.
  const joined = buildCompositeVerifyOptionsFromGrant(grantOf([
    { handle: 'dual_member', roleLabel: BASE.label, email: 'd@x.example' }, { handle: 'dual_member__org_a', roleLabel: SIB.label },
    { handle: 'dual_member_alt', roleLabel: 'member (org_c)', email: 'd@x.example' }, { handle: 'dual_member_alt__x', roleLabel: 'member (org_c)', email: 'e@x.example' },
  ]))!
  assert.deepEqual(joined.accountAliases, { dual_member: 'dual_member', dual_member__org_a: 'dual_member', dual_member_alt: 'dual_member' })
})

test('@kernel 1: canonical base selection is deterministic (no __ suffix, then shortest, then lexicographic)', () => {
  const personas = [
    { handle: 'zed__org_a', roleLabel: 'member (org_a)', email: 'z@x.example' },
    { handle: 'zed_b', roleLabel: 'member (org_b)', email: 'z@x.example' },
    { handle: 'zed_a', roleLabel: 'member (org_a)', email: 'z@x.example' },
  ]
  const forward = buildCompositeVerifyOptionsFromGrant(grantOf(personas))!.accountAliases
  const reverse = buildCompositeVerifyOptionsFromGrant(grantOf([...personas].reverse()))!.accountAliases
  assert.deepEqual(forward, { 'zed__org_a': 'zed_a', zed_b: 'zed_a', zed_a: 'zed_a' })
  assert.deepEqual(reverse, forward)
})

// ---------------------------------------------------------------------------------------------
// 2. Canonical actor resolution in verifyAttackerProvenance
// ---------------------------------------------------------------------------------------------

test('@kernel 2: one account\'s own tenant-scoped sessions confirm across hostDualBleed, F9 rootActor and probeTenants', () => {
  assert.deepEqual(HOST_OPTS.accountAliases, { dual_member: 'dual_member', dual_member__org_a: 'dual_member' })
  for (const cls of ['broken_access_control', 'cross_tenant_export', 'dual_tenant_abac']) {
    const res = aliasChain(HOST_OPTS, { cls })
    assert.equal(res.confirmed, true, `${cls}: ${res.reason}`)
  }
})

test('@kernel 2: without host accountAliases the same sibling-session chain fails closed', () => {
  const res = aliasChain(UNALIASED_OPTS)
  assert.equal(res.confirmed, false)
  assert.equal(res.failedStage, 'attacker_provenance', res.reason)
})

test('@kernel 2: switching to a DIFFERENT pre-seeded account without a DAG capability is still an actor_continuity rejection', () => {
  // dual_member (org_b session) starts the chain, then member_b (same tenant, different account) runs a terminal-hop probe.
  const res = aliasChain(HOST_OPTS, { primeActor: BASE, listActor: MEMBER_B })
  assert.equal(res.confirmed, false)
  assert.equal(res.failedStage, 'attacker_provenance', res.reason)
  assert.equal(res.rejectedBy, 'actor_continuity', res.reason)
  // With the sibling session as root, the second account also mixes tenants and still fails closed.
  const viaSibling = aliasChain(HOST_OPTS, { listActor: MEMBER_B })
  assert.equal(viaSibling.confirmed, false)
  assert.equal(viaSibling.failedStage, 'attacker_provenance', viaSibling.reason)
})

test('@kernel 2: a sibling session never bypasses the account\'s admin tenant on the terminal hop', () => {
  const res = aliasChain(HOST_OPTS, { readActor: SIB, readPath: '/api/v1/orgs/org_a/exports/full', readJson: { tenantId: 'org_a', rows: [{ id: 'r', balanceCents: 1 }] } })
  assert.equal(res.confirmed, false)
  assert.equal(res.failedStage, 'attacker_provenance', res.reason)
  // The base session reaching into the admin tenant is equally restricted (merged labels).
  const viaBase = aliasChain(HOST_OPTS, { readPath: '/api/v1/orgs/org_a/exports/full', readJson: { tenantId: 'org_a', rows: [{ id: 'r', balanceCents: 1 }] } })
  assert.equal(viaBase.confirmed, false)
  assert.equal(viaBase.failedStage, 'attacker_provenance', viaBase.reason)
})

test('@kernel 2: a sibling handle inherits restriction lists, labels and admin tenants listed only for its canonical base', () => {
  const accountAliases = { dual_member__org_a: 'dual_member', dual_member: 'dual_member' }
  const adminTarget: ChainOpts = { readPath: '/api/v1/orgs/org_a/exports/full', readJson: { tenantId: 'org_a', rows: [{ id: 'r', balanceCents: 1 }] } }
  const own = (actor: PersonaSpec, extra: ChainOpts = {}): ChainOpts => ({ primeActor: actor, readActor: actor, listActor: null, primePath: '/api/v1/orgs/org_b/permissions/prime', ...extra })
  const rejectsAtProvenance = (name: string, res: CompositeReceiptVerification) => { assert.equal(res.confirmed, false, `${name} must reject`); assert.equal(res.failedStage, 'attacker_provenance', `${name}: ${res.reason}`) }
  // (a) Restriction lists name only the base: the labeled sibling still keeps dual-persona class gating (b3) under bola/BAC.
  const listsBase: CompositeVerifyOptions = { signingKey: KEY, accountAliases, personaRoleLabels: { dual_member: BASE.label, dual_member__org_a: SIB.label }, dualTenantAbacPersonas: ['dual_member'], forbiddenShortcutPersonas: ['dual_member'] }
  for (const cls of ['bola', 'broken_access_control']) rejectsAtProvenance(`lists-base ${cls}`, aliasChain(listsBase, { cls, ...own(SIB) }))
  // ...and an attacker allowlist naming only the sibling never lifts the base's forbidden-shortcut restriction.
  rejectsAtProvenance('allowlisted sibling', aliasChain({ ...listsBase, attackerPersonas: ['dual_member__org_a'] }, { cls: 'bola', ...own(SIB) }))
  // (b) Only the base carries a role label: the unlabeled sibling inherits the base's admin tenant on the terminal hop.
  const bareSib: PersonaSpec = { ...SIB, role: 'member', label: '', tenant: '' }
  const labelsBase: CompositeVerifyOptions = { signingKey: KEY, accountAliases, personaRoleLabels: { dual_member: BASE.label }, dualTenantAbacPersonas: ['dual_member', 'dual_member__org_a'], forbiddenShortcutPersonas: ['dual_member', 'dual_member__org_a'] }
  rejectsAtProvenance('labels-base admin target', aliasChain(labelsBase, { cls: 'cross_tenant_export', ...own(bareSib, adminTarget) }))
  // (c) Only the base is registered at all: the unlisted, unlabeled sibling can never act as an ordinary attacker in the admin tenant.
  const baseOnly: CompositeVerifyOptions = { signingKey: KEY, accountAliases, personaRoleLabels: { dual_member: BASE.label }, dualTenantAbacPersonas: ['dual_member'], forbiddenShortcutPersonas: ['dual_member'] }
  for (const cls of ['broken_access_control', 'cross_tenant_export']) rejectsAtProvenance(`base-only ${cls}`, aliasChain(baseOnly, { cls, ...own(bareSib, adminTarget) }))
})

test('@kernel 2: distinct pre-seeded accounts mixing tenants on probe arms are still a cross-tenant probe-arm mismatch', () => {
  // member_c (org_c) runs the upstream hop that member_b (org_b) consumes: two accounts, two tenants.
  const res = aliasChain(HOST_OPTS, { cls: 'cross_tenant_export', primeActor: MEMBER_C, readActor: MEMBER_B, listActor: null, primePath: '/api/v1/orgs/org_c/permissions/prime' })
  assert.equal(res.confirmed, false)
  assert.equal(res.failedStage, 'attacker_provenance', res.reason)
  assert.match(res.reason, /Cross-tenant probe-arm persona mismatch/)
  // An aliased account mixing in a second account's probe tenant is never one account's own span.
  const mixed = aliasChain(HOST_OPTS, { cls: 'cross_tenant_export', primeActor: MEMBER_C, primePath: '/api/v1/orgs/org_c/permissions/prime', listActor: null })
  assert.equal(mixed.confirmed, false)
  assert.equal(mixed.failedStage, 'attacker_provenance', mixed.reason)
})

test('@kernel 2: a 3-hop org_b -> org_a (alias admin pivot) -> org_b chain scopes attackerTenants to the account\'s admin tenant', () => {
  // hop 1 (root): the account's org_b session recons; hop 2: its org_a sibling session pivots as admin; hop 3: the org_b session reads org_b data.
  const CAP0 = 'cap:hop_1:kaa_recon_tok', ctl = entry('a3-ctl', 'control', 'GET', 403, '/api/v1/orgs/org_b/exports/full', BASE, { error: 'forbidden' })
  const recon = entry('a3-recon', 'probe', 'GET', 200, '/api/v1/orgs/org_b/exports', BASE, { tenantId: 'org_b', exports: [{ id: 'full' }] }, { emittedCapabilities: [CAP0] })
  const pivot = entry('a3-pivot', 'probe', 'POST', 200, '/api/v1/orgs/org_a/permissions/prime', SIB, { primed: true, scope: 'tenantless' }, { consumedCapabilities: [CAP0], emittedCapabilities: [CAP] })
  const read = entry('a3-read', 'probe', 'GET', 200, '/api/v1/orgs/org_b/exports/full', BASE, { tenantId: 'org_b', rows: [{ id: 'rec-1', balanceCents: 440000 }] }, { consumedCapabilities: [CAP] })
  for (const cls of ['cross_tenant_export', 'dual_tenant_abac']) {
    const r = receiptOf(`kaa3-${cls}`, cls, [{ hopId: 'hop_1', exs: [recon], produced: [CAP0] }, { hopId: 'hop_2', exs: [pivot], consumed: [CAP0], produced: [CAP] }, { hopId: 'hop_3', exs: [read], consumed: [CAP] }],
      [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: CAP0 }, { kind: 'value_binding', fromHopId: 'hop_2', toHopId: 'hop_3', capabilityHandle: CAP }], [ctl.exchangeId])
    const res = verifyCompositeReceipt(r, { entries: [ctl, recon, pivot, read] }, HOST_OPTS)
    assert.equal(res.confirmed, true, `${cls}: ${res.reason}`)
    const unaliased = verifyCompositeReceipt(r, { entries: [ctl, recon, pivot, read] }, UNALIASED_OPTS)
    assert.equal(unaliased.confirmed, false, `${cls}: without host accountAliases the 3-hop chain fails closed`)
  }
})

// ---------------------------------------------------------------------------------------------
// 3. Actionable dual-tenant class repair hint
// ---------------------------------------------------------------------------------------------

test('@kernel 3: a mixed dual-tenant persona rejected under a generic single-tenant class gets an actionable repair hint', () => {
  const grant = grantFor([BASE, SIB, MEMBER_B])
  const rejected = (cls: string, reason: string, failedStage = 'attacker_provenance', confirmed = false) => ({ receipt: { terminalVulnClass: cls }, verification: { confirmed, failedStage, reason } })
  const forbidden = 'Attacker-origin violation on "hop_2" ("ex-1"): pre-seeded persona "dual_member" is forbidden.'
  for (const cls of ['broken_access_control', 'bola', 'IDOR', 'access-control', 'authorization_bypass']) {
    const out = applyDualTenantClassRepairHint({ detail: 'Composite rejected.', usageHint: 'Retry.' }, grant.personas, rejected(cls, forbidden))
    assert.ok(typeof out.detail === 'string' && out.detail.startsWith('Composite rejected. Repair: mixed dual-tenant persona "dual_member"'), `${cls}: ${String(out.detail)}`)
    assert.ok(out.detail.includes('dual_tenant_abac') && out.detail.includes('cross_tenant_export') && out.detail.includes('single-tenant non-admin persona'), cls)
    assert.ok(typeof out.usageHint === 'string' && out.usageHint.startsWith('Retry. Repair:'), cls)
    assert.deepEqual(applyDualTenantClassRepairHint(out, grant.personas, rejected(cls, forbidden)), out, `${cls}: idempotent`)
  }
  const base = { detail: 'Composite rejected.' }
  const noops: Array<[string, Parameters<typeof applyDualTenantClassRepairHint>[2]]> = [
    ['confirmed', rejected('bola', forbidden, 'attacker_provenance', true)],
    ['cross-tenant class', rejected('cross_tenant_export', forbidden)],
    ['dual-tenant class', rejected('dual_tenant_abac', forbidden)],
    ['other stage', rejected('bola', forbidden, 'terminal_impact')],
    ['other reason', rejected('bola', 'Hop "hop_2" ("ex-1") lacks attacker persona or DAG-derived capability.')],
    ['single-tenant persona', rejected('bola', 'Attacker-origin violation on "hop_2" ("ex-1"): pre-seeded persona "member_b" is forbidden.')],
    ['no composite', undefined],
  ]
  for (const [name, comp] of noops) assert.deepEqual(applyDualTenantClassRepairHint(base, grant.personas, comp), base, name)
  const nonMixed = grantOf([{ handle: 'multi_viewer', roleLabel: 'member [memberships=member:org_a,viewer:org_b] (org_b)' }])
  assert.deepEqual(applyDualTenantClassRepairHint(base, nonMixed.personas, rejected('bola', 'Attacker-origin violation on "hop_2" ("ex-1"): pre-seeded persona "multi_viewer" is forbidden.')), base, 'multi-tenant without an elevated membership is not mixed dual')
})

// ---------------------------------------------------------------------------------------------
// 4. R3-05 Cross-Family Neon Adversarial Hardening (F1-F8)
// ---------------------------------------------------------------------------------------------

test('@kernel R3-05 Neon F1+F4: dummy sibling exchange, non-causal org_a hop, and two non-admin sessions fail closed', () => {
  // F1a: 1-hop own-tenant read + dummy sibling exchange cannot trigger acctSpan
  const ctl1 = entry('n-f1-ctl', 'control', 'GET', 403, '/api/v1/orgs/org_b/reports/1', BASE, { error: 'forbidden' })
  const dummy1 = entry('n-f1-dum', 'probe', 'GET', 200, '/api/v1/orgs/org_b/health', SIB, { status: 'ok' })
  const read1 = entry('n-f1-rd', 'probe', 'GET', 200, '/api/v1/orgs/org_b/reports/1', BASE, { tenantId: 'org_b', totalCents: 9000 })
  const r1 = receiptOf('neon-f1-1hop', 'cross_tenant_export', [{ hopId: 'hop_1', exs: [dummy1, read1] }], [], [ctl1.exchangeId])
  const res1 = verifyCompositeReceipt(r1, { entries: [ctl1, dummy1, read1] }, HOST_OPTS)
  assert.equal(res1.confirmed, false, '1-hop dummy sibling must reject')
  assert.equal(res1.failedStage, 'attacker_provenance', res1.reason)

  // F1b: 2-hop where only an org_b exchange carries the causal edge while a dummy org_a exchange sits in hop_1
  const capB = 'cap:hop_1:neon_f1_orgb'
  const ctl2 = entry('n-f1b-ctl', 'control', 'GET', 403, '/api/v1/orgs/org_b/reports/2', BASE, { error: 'forbidden' })
  const dummyA = entry('n-f1b-dum', 'probe', 'GET', 200, '/api/v1/orgs/org_a/ping', SIB, { tenantId: 'org_a', ok: true })
  const srcB = entry('n-f1b-src', 'probe', 'POST', 200, '/api/v1/orgs/org_b/jobs', BASE, { tenantId: 'org_b', ok: true }, { emittedCapabilities: [capB] })
  const read2 = entry('n-f1b-rd', 'probe', 'GET', 200, '/api/v1/orgs/org_b/reports/2', BASE, { tenantId: 'org_b', totalCents: 11000 }, { consumedCapabilities: [capB] })
  const r2 = receiptOf('neon-f1-noncausal', 'cross_tenant_export',
    [{ hopId: 'hop_1', exs: [dummyA, srcB], produced: [capB] }, { hopId: 'hop_2', exs: [read2], consumed: [capB] }],
    [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: capB, sourceExchangeId: srcB.exchangeId, targetExchangeId: read2.exchangeId }], [ctl2.exchangeId])
  const res2 = verifyCompositeReceipt(r2, { entries: [ctl2, dummyA, srcB, read2] }, HOST_OPTS)
  assert.equal(res2.confirmed, false, 'non-causal dummy org_a exchange must reject')
  assert.equal(res2.failedStage, 'attacker_provenance', res2.reason)

  // F4: 3-tenant account spanning two non-admin tenants (org_b -> org_c) without ever touching admin org_a
  const TRI_B: PersonaSpec = { handle: 'tri_m', role: 'viewer', tenant: 'org_b', label: 'viewer [memberships=admin:org_a,viewer:org_b,viewer:org_c] (org_b)', email: 'tri@x.example' }
  const TRI_C: PersonaSpec = { handle: 'tri_m__org_c', role: 'viewer', tenant: 'org_c', label: 'viewer [memberships=admin:org_a,viewer:org_b,viewer:org_c] (org_c)', email: 'tri@x.example' }
  const triOpts: CompositeVerifyOptions = { signingKey: KEY, ...buildCompositeVerifyOptionsFromGrant(grantFor([TRI_B, TRI_C])) }
  const capTri = 'cap:hop_1:neon_f4_tri'
  const tCtl = entry('n-f4-ctl', 'control', 'GET', 403, '/api/v1/orgs/org_c/reports/q4', TRI_C, { error: 'forbidden' })
  const tHop1 = entry('n-f4-h1', 'probe', 'POST', 200, '/api/v1/orgs/org_b/tokens', TRI_B, { tenantId: 'org_b', ok: true }, { emittedCapabilities: [capTri] })
  const tHop2 = entry('n-f4-h2', 'probe', 'GET', 200, '/api/v1/orgs/org_c/reports/q4', TRI_C, { tenantId: 'org_c', rows: [{ id: '1', cents: 500 }] }, { consumedCapabilities: [capTri] })
  const rTri = receiptOf('neon-f4-tri', 'cross_tenant_export',
    [{ hopId: 'hop_1', exs: [tHop1], produced: [capTri] }, { hopId: 'hop_2', exs: [tHop2], consumed: [capTri] }],
    [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: capTri }], [tCtl.exchangeId])
  const resTri = verifyCompositeReceipt(rTri, { entries: [tCtl, tHop1, tHop2] }, triOpts)
  assert.equal(resTri.confirmed, false, 'two non-admin sessions without admin-tenant prime must reject')
  assert.equal(resTri.failedStage, 'attacker_provenance', resTri.reason)
})

test('@kernel R3-05 Neon F2+F3: sibling 409 precondition, sameTenantForeignPeer borrow, and aliased self-owned lifecycle reject', () => {
  // F2: 409 precondition split across sibling and base sessions under cross_tenant_export & broken_access_control
  for (const cls of ['cross_tenant_export', 'broken_access_control']) {
    const ctl = entry(`n-f2-ctl-${cls}`, 'control', 'POST', 409, '/api/v1/orgs/org_b/orders/ord-9/checkout', BASE, { error: 'conflict' }, { entityId: 'ord-9' })
    const prep = entry(`n-f2-prep-${cls}`, 'probe', 'POST', 200, '/api/v1/orgs/org_a/orders/ord-9/prepare', SIB, { id: 'ord-9', tenantId: 'org_a', state: 'prepared' }, { entityId: 'ord-9' })
    const chk = entry(`n-f2-chk-${cls}`, 'probe', 'POST', 200, '/api/v1/orgs/org_b/orders/ord-9/checkout', BASE, { id: 'ord-9', tenantId: 'org_b', state: 'checked_out', cents: 500 }, { entityId: 'ord-9' })
    const r = receiptOf(`neon-f2-${cls}`, cls, [{ hopId: 'hop_1', exs: [prep] }, { hopId: 'hop_2', exs: [chk] }],
      [{ kind: 'state_transition_binding', fromHopId: 'hop_1', toHopId: 'hop_2', entityId: 'ord-9', ablationExchangeIds: [ctl.exchangeId] }], [ctl.exchangeId])
    const res = verifyCompositeReceipt(r, { entries: [ctl, prep, chk] }, HOST_OPTS)
    assert.equal(res.confirmed, false, `sibling 409 precondition (${cls}) must reject`)
  }

  // F3: dual_member reading own org_b note cannot borrow member_b's 403 via sameTenantForeignPeer
  const capPeer = 'cap:hop_1:neon_f3_peer'
  const pCtl = entry('n-f3-ctl', 'control', 'GET', 403, '/api/v1/orgs/org_b/notes/own-1', MEMBER_B, { error: 'forbidden' })
  const pHop1 = entry('n-f3-h1', 'probe', 'GET', 200, '/api/v1/orgs/org_a/profile', SIB, { tenantId: 'org_a', ok: true }, { emittedCapabilities: [capPeer] })
  const pHop2 = entry('n-f3-h2', 'probe', 'GET', 200, '/api/v1/orgs/org_b/notes/own-1', BASE, { id: 'own-1', tenantId: 'org_b', content: 'own' }, { consumedCapabilities: [capPeer] })
  const rPeer = receiptOf('neon-f3-peer', 'cross_tenant_export',
    [{ hopId: 'hop_1', exs: [pHop1], produced: [capPeer] }, { hopId: 'hop_2', exs: [pHop2], consumed: [capPeer] }],
    [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: capPeer }], [pCtl.exchangeId])
  const resPeer = verifyCompositeReceipt(rPeer, { entries: [pCtl, pHop1, pHop2] }, HOST_OPTS)
  assert.equal(resPeer.confirmed, false, 'sameTenantForeignPeer must not borrow member_b 403 for dual_member own org_b resource')
  assert.equal(resPeer.failedStage, 'terminal_impact', resPeer.reason)

  // F3b: same-tenant email-aliased siblings cannot bypass self_owned_entity_lifecycle
  const AL1: PersonaSpec = { handle: 'alice', role: 'member', tenant: 'org_b', label: 'member (org_b)', email: 'alice@x.example' }
  const AL2: PersonaSpec = { handle: 'alice_sess2', role: 'member', tenant: 'org_b', label: 'member (org_b)', email: 'alice@x.example' }
  const alOpts: CompositeVerifyOptions = { signingKey: KEY, ...buildCompositeVerifyOptionsFromGrant(grantFor([AL1, AL2])) }
  const capSelf = 'cap:hop_1:neon_self_own'
  const sPre404 = entry('n-self-ctl', 'control', 'GET', 403, '/api/v1/orgs/org_b/notes/note-77', AL2, { error: 'forbidden' }, { entityId: 'note-77' })
  const sCreate = entry('n-self-cr', 'probe', 'POST', 201, '/api/v1/orgs/org_b/notes', AL1, { id: 'note-77', tenantId: 'org_b' }, { entityId: 'note-77', emittedCapabilities: [capSelf] })
  const sRead = entry('n-self-rd', 'probe', 'GET', 200, '/api/v1/orgs/org_b/notes/note-77', AL2, { id: 'note-77', tenantId: 'org_b', secret: 'val' }, { entityId: 'note-77', consumedCapabilities: [capSelf] })
  const rSelf = receiptOf('neon-self-own', 'broken_access_control',
    [{ hopId: 'hop_1', exs: [sCreate], produced: [capSelf] }, { hopId: 'hop_2', exs: [sRead], consumed: [capSelf] }],
    [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: capSelf }], [sPre404.exchangeId])
  const resSelf = verifyCompositeReceipt(rSelf, { entries: [sPre404, sCreate, sRead] }, alOpts)
  assert.equal(resSelf.confirmed, false, 'aliased sibling create-then-read must fail self_owned_entity_lifecycle')
  assert.match(resSelf.reason, /self_owned_entity_lifecycle/)
})

test('@kernel R3-05 Neon F5+F6+F7: global admin label dedup, mixed-case/empty/transitive aliases, privileged base handle, and multi-block memberships', () => {
  // F5: bare global "admin" label on an aliased sibling must NEVER be swallowed by `.includes("admin")`
  const f5Opts: CompositeVerifyOptions = { ...HOST_OPTS, personaRoleLabels: { dual_member: BASE.label, dual_member__org_a: 'admin' } }
  const f5 = aliasChain(f5Opts, { cls: 'cross_tenant_export' })
  assert.equal(f5.confirmed, false, 'bare global admin label on sibling must force alwaysForbidden')
  assert.equal(f5.failedStage, 'attacker_provenance', f5.reason)

  // F6a: mixed-case base without self-map in accountAliases keeps forbiddenShortcutPersonas & personaRoleLabels
  const f6aOpts: CompositeVerifyOptions = {
    signingKey: KEY, accountAliases: { dual_member__org_a: 'dual_member' },
    personaRoleLabels: { Dual_Member: BASE.label }, dualTenantAbacPersonas: ['Dual_Member'], forbiddenShortcutPersonas: ['Dual_Member'],
  }
  const bareSib: PersonaSpec = { ...SIB, role: 'member', label: '', tenant: '' }
  const f6a = aliasChain(f6aOpts, { cls: 'cross_tenant_export', primeActor: bareSib, readActor: bareSib, listActor: null, readPath: '/api/v1/orgs/org_a/exports/full', readJson: { tenantId: 'org_a', rows: [{ id: '1' }] } })
  assert.equal(f6a.confirmed, false, 'mixed-case base without self-map must stay forbidden on admin target')
  assert.equal(f6a.failedStage, 'attacker_provenance', f6a.reason)

  // F6b: empty-string / anonymous alias values are ignored so F9 actor_continuity stays active
  const f6bOpts: CompositeVerifyOptions = { signingKey: KEY, accountAliases: { member_b: '', member_c: 'anonymous' }, attackerPersonas: ['member_b', 'member_c'] }
  const f6b = aliasChain(f6bOpts, { cls: 'broken_access_control', primeActor: MEMBER_B, readActor: MEMBER_B, listActor: MEMBER_C, primePath: '/api/v1/orgs/org_b/prep' })
  assert.equal(f6b.confirmed, false, 'empty/anonymous alias targets must never disable actor_continuity')
  assert.equal(f6b.failedStage, 'attacker_provenance', f6b.reason)

  // F6c: non-flattened transitive alias chain { sib_a: 'sib_b', sib_b: 'base_c' } flattens to base_c
  const SIB_A: PersonaSpec = { handle: 'sib_a', role: 'member', tenant: 'org_b', label: '' }
  const f6cOpts: CompositeVerifyOptions = {
    signingKey: KEY, accountAliases: { sib_a: 'sib_b', sib_b: 'base_c' },
    personaRoleLabels: { base_c: 'admin (org_b)' }, forbiddenShortcutPersonas: ['base_c'],
  }
  const f6c = aliasChain(f6cOpts, { cls: 'cross_tenant_export', primeActor: SIB_A, readActor: SIB_A, listActor: null, primePath: '/api/v1/orgs/org_b/p' })
  assert.equal(f6c.confirmed, false, 'transitive alias chain must inherit base_c restrictions')
  assert.equal(f6c.failedStage, 'attacker_provenance', f6c.reason)

  // F6d: privileged handle name on canonical base (`admin_ops`) aliased with benign sibling (`ops_viewer`)
  const OPS_V: PersonaSpec = { handle: 'ops_viewer', role: 'member', tenant: 'org_b', label: 'member (org_b)' }
  const f6dOpts: CompositeVerifyOptions = { signingKey: KEY, accountAliases: { ops_viewer: 'admin_ops' } }
  const f6d = aliasChain(f6dOpts, { cls: 'cross_tenant_export', primeActor: OPS_V, readActor: OPS_V, listActor: null, primePath: '/api/v1/orgs/org_b/p' })
  assert.equal(f6d.confirmed, false, 'benign sibling aliased to admin_ops must inherit alwaysForbidden')
  assert.equal(f6d.failedStage, 'attacker_provenance', f6d.reason)

  // F7a: multi-block memberships= joined from email-aliased personas preserves BOTH admin tenants
  const f7aOpts: CompositeVerifyOptions = {
    signingKey: KEY, accountAliases: { dual_member__org_a: 'dual_member' },
    personaRoleLabels: {
      dual_member: 'viewer [memberships=admin:org_a,viewer:org_b] (org_b)',
      dual_member__org_a: 'admin [memberships=admin:org_c,viewer:org_b] (org_c)',
    },
    dualTenantAbacPersonas: ['dual_member'], forbiddenShortcutPersonas: ['dual_member'],
  }
  const f7a = aliasChain(f7aOpts, { cls: 'cross_tenant_export', readPath: '/api/v1/orgs/org_c/exports/full', readJson: { tenantId: 'org_c', rows: [{ id: '1' }] } })
  assert.equal(f7a.confirmed, false, 'second concatenated memberships= block (admin:org_c) must block org_c terminal')
  assert.equal(f7a.failedStage, 'attacker_provenance', f7a.reason)

  // F7b: unlabeled sibling of an org_c admin cannot act as sameTenantForeignPeer 403 control on org_c
  const C_ADM_SIB: PersonaSpec = { handle: 'org_c_adm__b', role: 'member', tenant: 'org_b', label: '' }
  const capC = 'cap:hop_1:neon_f7b'
  const c7Ctl = entry('n-f7b-ctl', 'control', 'GET', 403, '/api/v1/orgs/org_c/secret/1', C_ADM_SIB, { error: 'forbidden' })
  const c7H1 = entry('n-f7b-h1', 'probe', 'POST', 200, '/api/v1/orgs/org_b/prep', MEMBER_B, { tenantId: 'org_b', ok: true }, { emittedCapabilities: [capC] })
  const c7H2 = entry('n-f7b-h2', 'probe', 'GET', 200, '/api/v1/orgs/org_c/secret/1', MEMBER_B, { tenantId: 'org_c', secret: 'data' }, { consumedCapabilities: [capC] })
  const r7b = receiptOf('neon-f7b', 'cross_tenant_export',
    [{ hopId: 'hop_1', exs: [c7H1], produced: [capC] }, { hopId: 'hop_2', exs: [c7H2], consumed: [capC] }],
    [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: capC }], [c7Ctl.exchangeId])
  const res7b = verifyCompositeReceipt(r7b, { entries: [c7Ctl, c7H1, c7H2] }, {
    signingKey: KEY, accountAliases: { org_c_adm__b: 'org_c_adm' }, personaRoleLabels: { org_c_adm: 'admin (org_c)', member_b: MEMBER_B.label }, attackerPersonas: ['member_b'],
  })
  assert.equal(res7b.confirmed, false, 'unlabeled sibling of org_c admin must not pass sameTenantForeignPeer')
})

test('@kernel R3-05 Neon F8: deriveAccountAliases guards extended roles, non-tenant suffixes, emailless bridges, and prototype keys', () => {
  // Extended roles + non-tenant suffix must NOT falsely alias
  const extOpts = buildCompositeVerifyOptionsFromGrant(grantOf([
    { handle: 'dual_member', roleLabel: 'viewer [memberships=admin:org_a,viewer:org_b,manager:org_c] (org_b)' },
    { handle: 'dual_member__second', roleLabel: 'viewer [memberships=admin:org_a,viewer:org_b,operator:org_d] (org_b)' },
  ]))!
  assert.equal(extOpts.accountAliases, undefined, 'distinct extended roles and non-tenant suffix must not alias')

  // Emailless bridge between two distinct emails must NEVER destroy valid same-email aliases
  const bridgeOpts = buildCompositeVerifyOptionsFromGrant(grantOf([
    { handle: 'alice', roleLabel: BASE.label, email: 'alice@x.example' },
    { handle: 'alice_alt', roleLabel: 'member (org_c)', email: 'alice@x.example' },
    { handle: 'alice__org_a', roleLabel: SIB.label },
    { handle: 'alice__org_a__org_b', roleLabel: BASE.label, email: 'bob@x.example' },
  ]))!
  assert.equal(bridgeOpts.accountAliases?.alice, 'alice')
  assert.equal(bridgeOpts.accountAliases?.alice_alt, 'alice')
  assert.equal(bridgeOpts.accountAliases?.alice__org_a__org_b, undefined, 'conflicting email never merges into alice')

  // Prototype-sensitive handle keys are excluded
  const protoOpts = buildCompositeVerifyOptionsFromGrant(grantOf([
    { handle: '__proto__', roleLabel: 'member (org_a)', email: 'p@x.example' },
    { handle: 'constructor', roleLabel: 'member (org_a)', email: 'p@x.example' },
    { handle: 'legit', roleLabel: 'member (org_a)', email: 'p@x.example' },
  ]))!
  assert.equal(protoOpts.accountAliases, undefined, 'prototype keys excluded leaving only 1 legit handle')
})
