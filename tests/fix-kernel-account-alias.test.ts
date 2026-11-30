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
