// @kernel @fixes R4-H-5 R4-H-6
/**
 * Confirmation-kernel host-attested tenant slug aliases + structural dual-tenant pivot admission
 * (stream fix-kernel-tenant-slug-alias).
 *
 * Pure behavioral assertions over host-signed transcripts (zero source-text assertions):
 *  1. `deriveHostTenantAliases`: `role [..; slug=<slug>; ..] (<tenantId>)` persona labels (merged with explicit
 *     host aliases) yield a null-prototype `lowercaseSlug -> canonicalTenantId` map; prototype-sensitive and generic
 *     tokens, self-aliases, slugs that are themselves an attested tenant ID, and conflicted slugs are never aliased.
 *  2. `extractHostTargetMarkers` / `resolveHostTargetTenant` / `evaluateExchangeTenantPrivilege` canonicalize every
 *     marker BEFORE cardinality checks: a slug path + canonical-ID body collapse to ONE tenant, while two distinct
 *     tenants (or an unattested slug beside a tenant ID) still fail closed.
 *  3. `hostDualBleed` admits a mixed dual account across access-control/escalation labels only when the host-resolved
 *     target is non-null and non-admin, every admin-tenant exchange of the account is a non-terminal verified causal
 *     prime, every other chain exchange of the account resolves to ONE canonical tenant, and (escalation labels) the
 *     terminal subject is the account's own host-attested non-admin session in the target tenant.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { canonicalTenantOf, deriveHostTenantAliases } from '../src/server/composite-autodag.ts'
import { evaluateExchangeTenantPrivilege, parsePersonaPrivilegeProfile } from '../src/server/causal-proof-compiler.ts'
import {
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type CompositeReceiptVerification,
  type CompositeVerifyOptions,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import type { ImpactStep, RoleName } from '../src/server/oracle-invariants.ts'
import { buildCapOriginIndex, extractHostTargetMarkers, resolveHostTargetTenant } from '../src/server/v8-oracle-hydrate.ts'
import { buildCompositeVerifyOptionsFromGrant } from '../src/server/verify/script/agent-script-proof.ts'
import '../src/server/terminal-oracle-registry.ts'

const ORIGIN = 'https://api.example.test'
const KEY = 'tsa-kernel-tenant-slug-alias-signing-key-0123456789'

interface PersonaSpec { handle: string; role: RoleName | null; tenant: string; label: string }
const VIEW_LABEL = 'viewer [slug=quanta-labs; memberships=admin:org_a,viewer:org_b] (org_b)'
const ADM_LABEL = 'admin [slug=quanta; memberships=admin:org_a,viewer:org_b] (org_a)'
const VIEW: PersonaSpec = { handle: 'dual_member', role: 'viewer', tenant: 'org_b', label: VIEW_LABEL }
const ADM: PersonaSpec = { handle: 'dual_member__org_a', role: 'admin', tenant: 'org_a', label: ADM_LABEL }
const LABELS = { dual_member: VIEW_LABEL, dual_member__org_a: ADM_LABEL }
const KNOWN = new Set(['org_a', 'org_b'])

const makePersona = (handle: string, roleLabel: string): ResolvedPersona => ({
  id: `p-${handle}`, handle, roleLabel, originAllowlist: [ORIGIN], authKind: 'bearer', headerName: 'Authorization', secret: `secret-${handle}-token`, canaryMarkers: [],
})
const grantOpts = (labels: Record<string, string>): CompositeVerifyOptions => {
  const grant: Pick<Grant, 'personas'> = { personas: new Map(Object.entries(labels).map(([h, l]) => [h, makePersona(h, l)])) }
  return { ...buildCompositeVerifyOptionsFromGrant(grant)!, signingKey: KEY }
}
const OPTS = grantOpts(LABELS)

type EntryExtra = Partial<HostTranscriptEntry>
let clock = 1_000
function entry(id: string, arm: ImpactStep['arm'], method: string, status: number, pathAndQuery: string, persona: PersonaSpec, json: unknown, extra: EntryExtra = {}): HostTranscriptEntry {
  clock += 100
  const step: ImpactStep = {
    id, arm, method, status, route: pathAndQuery.split('?')[0] ?? '/', pathAndQuery,
    actor: { handle: persona.handle, role: persona.role, tenant: persona.tenant, auth: 'bearer', sameSite: null },
    json, body: JSON.stringify(json), requestHeaders: { authorization: `Bearer tok-${persona.handle}` }, responseHeaders: { 'content-type': 'application/json' },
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
      claimedImpact: 'Terminal hop exposes data beyond the acting session scope.', summary: 'Terminal hop exposes data beyond the acting session scope.',
      preChainControlExchangeIds: ctrlIds, postChainReadbackExchangeIds: [],
    },
  }
}

const CAP = 'cap:hop_1:tsa_pivot_tok'
const ROWS = [{ id: 'rec-1', balanceCents: 440000 }]
const B_PATH = '/api/v1/orgs/quanta-labs/exports/full'
interface PivotVariant {
  readPath?: string; readJson?: unknown; readBy?: PersonaSpec; primePath?: string; primeJson?: unknown; edge?: boolean
  extraHop1?: (p: PersonaSpec) => HostTranscriptEntry[]; opts?: CompositeVerifyOptions
}
/** Account admin session primes in org_a (slug `quanta`) -> same account's viewer session reads org_b (slug `quanta-labs`). */
function pivot(cls: string, v: PivotVariant = {}): CompositeReceiptVerification {
  const readPath = v.readPath ?? B_PATH, reader = v.readBy ?? VIEW, edge = v.edge ?? true
  const ctl = entry('tsa-ctl', 'control', 'GET', 403, readPath, reader, { error: 'forbidden' })
  const prime = entry('tsa-prime', 'probe', 'POST', 200, v.primePath ?? '/api/v1/orgs/quanta/permissions/prime', ADM, v.primeJson ?? { primed: true, scope: 'tenantless' }, edge ? { emittedCapabilities: [CAP] } : {})
  const extra = v.extraHop1?.(VIEW) ?? []
  const read = entry('tsa-read', 'probe', 'GET', 200, readPath, reader, v.readJson ?? { tenantId: 'org_b', rows: ROWS }, edge ? { consumedCapabilities: [CAP] } : {})
  const r = receiptOf(`tsa-${cls}`, cls, [{ hopId: 'hop_1', exs: [...extra, prime], produced: edge ? [CAP] : [] }, { hopId: 'hop_2', exs: [read], consumed: edge ? [CAP] : [] }],
    edge ? [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: CAP }] : [], [ctl.exchangeId])
  return verifyCompositeReceipt(r, { entries: [ctl, ...extra, prime, read] }, v.opts ?? OPTS)
}

// ---------------------------------------------------------------------------------------------
// 1. Host-attested alias derivation
// ---------------------------------------------------------------------------------------------

test('@kernel tenant-slug-alias 1: persona labels attest slug -> canonical tenant ID in a null-prototype map', () => {
  const al = deriveHostTenantAliases(LABELS)!
  assert.equal(Object.getPrototypeOf(al), null)
  assert.deepEqual({ ...al }, { 'quanta-labs': 'org_b', quanta: 'org_a' })
  assert.deepEqual({ ...deriveHostTenantAliases({ p: 'Viewer [Slug=Quanta-Labs; memberships=admin:ORG_A,viewer:ORG_B] ( ORG_B )' })! }, { 'quanta-labs': 'org_b' }, 'slug and tenant are lowercased')
  assert.deepEqual({ ...deriveHostTenantAliases(undefined, { Acme: 'Org_C' })! }, { acme: 'org_c' }, 'explicit host aliases are normalized')
  assert.equal(deriveHostTenantAliases({ p: 'viewer (org_b)', q: 'viewer [memberships=viewer:org_b] (org_b)' }), undefined, 'labels without slug metadata attest nothing')
  assert.equal(deriveHostTenantAliases({ p: 'viewer [slug=quanta-labs]' }), undefined, 'a slug without a canonical (tenant) is unattested')
  assert.equal(deriveHostTenantAliases(null, null), undefined)
})

test('@kernel tenant-slug-alias 1: conflicted slugs are dropped fail-closed', () => {
  assert.equal(deriveHostTenantAliases({ a: 'viewer [slug=shared-co] (org_a)', b: 'viewer [slug=shared-co] (org_b)' }), undefined, 'one slug -> two tenants across labels')
  assert.deepEqual({ ...deriveHostTenantAliases({ a: 'viewer [slug=shared-co] (org_a)', b: 'viewer [slug=quanta] (org_b)' }, { 'shared-co': 'org_z' })! }, { quanta: 'org_b' }, 'label vs explicit conflict drops only that slug')
  assert.deepEqual({ ...deriveHostTenantAliases({ a: 'viewer [slug=quanta] (org_a)' }, { quanta: 'ORG_A' })! }, { quanta: 'org_a' }, 'consistent explicit alias is kept')
  assert.equal(deriveHostTenantAliases({ a: 'viewer [slug=x1] (org_a)', b: 'viewer [slug=x1] (org_b)', c: 'viewer [slug=x1] (org_a)' }), undefined, 'a conflicted slug never re-enters')
  assert.equal(deriveHostTenantAliases({ a: 'viewer [slug=org_a] (org_b)', b: 'admin (org_a)' }), undefined, 'a slug that is itself an attested tenant ID is never remapped')
  assert.equal(deriveHostTenantAliases({ a: 'viewer [slug=alpha] (beta)', b: 'viewer [slug=beta] (gamma)' })?.beta, undefined, 'alias chains are dropped')
})

test('@kernel tenant-slug-alias 1: prototype-sensitive and generic tokens are never aliased', () => {
  for (const tok of ['__proto__', 'constructor', 'prototype', 'toString', 'valueOf', 'hasOwnProperty', 'me', 'self', 'default', 'public', 'null', 'undefined', 'none', 'admin', 'root', 'system', 'all', 'any', 'api', 'v1', 'v2', 'orgs', 'tenant']) {
    assert.equal(deriveHostTenantAliases({ p: `viewer [slug=${tok}] (org_b)` }), undefined, `slug ${tok} must be rejected`)
    assert.equal(deriveHostTenantAliases({ p: `viewer [slug=quanta] (${tok})` }), undefined, `tenant ${tok} must be rejected`)
  }
  const fromJson = deriveHostTenantAliases(undefined, JSON.parse('{"__proto__":"org_a","constructor":"org_b","quanta":"org_c"}') as Record<string, string>)!
  assert.deepEqual(Object.keys(fromJson), ['quanta'])
  for (const k of ['constructor', 'toString', '__proto__', 'hasOwnProperty']) assert.equal(canonicalTenantOf(k, fromJson), k, `${k} canonicalizes to itself`)
  assert.equal(canonicalTenantOf('quanta', fromJson), 'org_c')
  assert.equal(canonicalTenantOf('quanta', undefined), 'quanta')
})

test('@kernel tenant-slug-alias 1: grant-derived options preserve slug metadata for in-kernel derivation', () => {
  assert.equal(OPTS.personaRoleLabels?.dual_member, VIEW_LABEL)
  assert.equal(OPTS.accountAliases?.dual_member__org_a, 'dual_member')
  assert.ok(OPTS.dualTenantAbacPersonas?.includes('dual_member'))
  assert.deepEqual({ ...deriveHostTenantAliases(OPTS.personaRoleLabels)! }, { 'quanta-labs': 'org_b', quanta: 'org_a' })
})

// ---------------------------------------------------------------------------------------------
// 2. Canonicalization before cardinality
// ---------------------------------------------------------------------------------------------

const AL = deriveHostTenantAliases(LABELS)!
const mk = (path: string, json: unknown, p: PersonaSpec = VIEW) => entry(`m-${clock}`, 'probe', 'GET', 200, path, p, json)
const markers = (e: HostTranscriptEntry, al?: Readonly<Record<string, string>>) => [...extractHostTargetMarkers(e, KNOWN, undefined, undefined, al)].sort()

test('@kernel tenant-slug-alias 2: extractHostTargetMarkers collapses an attested slug onto its canonical tenant', () => {
  const same = mk(B_PATH, { tenantId: 'org_b', rows: ROWS })
  assert.deepEqual(markers(same), ['org_b', 'quanta-labs'], 'unaliased slug + canonical ID look like two tenants')
  assert.deepEqual(markers(same, AL), ['org_b'])
  assert.deepEqual(markers(mk('/api/v1/t/quanta/exports', { rows: ROWS }), AL), ['org_a'], 'an attested slug is path-known outside tenant-scope segments')
  assert.deepEqual(markers(mk(B_PATH, { tenantId: 'org_a', rows: ROWS }), AL), ['org_a', 'org_b'], 'two distinct tenants stay two')
  assert.deepEqual(markers(mk('/api/v1/orgs/quanta/exports/full', { tenantId: 'org_b' }), AL), ['org_a', 'org_b'], 'org_a slug + org_b body stays two')
  assert.deepEqual(markers(mk('/api/v1/orgs/zenith-co/exports/full', { tenantId: 'org_b' }), AL), ['org_b', 'zenith-co'], 'an unattested slug is never aliased')
})

test('@kernel tenant-slug-alias 2: resolveHostTargetTenant resolves only an unambiguous canonical tenant', () => {
  const same = mk(B_PATH, { tenantId: 'org_b', rows: ROWS }), mixed = mk(B_PATH, { tenantId: 'org_a', rows: ROWS })
  const raw = (e: HostTranscriptEntry) => extractHostTargetMarkers(e, KNOWN), aliased = (e: HostTranscriptEntry) => extractHostTargetMarkers(e, KNOWN, undefined, undefined, AL)
  assert.equal(resolveHostTargetTenant([[same]], raw), null, 'unaliased slug + ID fails closed')
  assert.equal(resolveHostTargetTenant([[same]], aliased), 'org_b')
  assert.equal(resolveHostTargetTenant([[same]], raw, AL), 'org_b', 'tenantAliases canonicalizes raw markers too')
  assert.equal(resolveHostTargetTenant([[mixed]], aliased), null)
  assert.equal(resolveHostTargetTenant([[same], [mk('/api/v1/orgs/quanta/exports/full', { rows: ROWS })]], aliased, AL), null, 'tiers spanning two canonical tenants fail closed')
})

test('@kernel tenant-slug-alias 2: evaluateExchangeTenantPrivilege canonicalizes before admin-hit and ambiguity checks', () => {
  const prof = parsePersonaPrivilegeProfile('dual_member', 'viewer', `${VIEW_LABEL}; ${ADM_LABEL}`), capIdx = buildCapOriginIndex([], /^anon/i)
  assert.equal(prof.isMixedDual, true)
  const term = { isTermHop: true, isDualTenantAbac: true, allowDualAbacPrimeHop: false }
  const same = mk(B_PATH, { tenantId: 'org_b', rows: ROWS })
  assert.equal(evaluateExchangeTenantPrivilege(same, prof, capIdx, term).forbidden, true, 'without aliases the slug is a second tenant')
  assert.deepEqual(evaluateExchangeTenantPrivilege(same, prof, capIdx, { ...term, tenantAliases: AL }), { forbidden: false, resolvedTenant: 'org_b' })
  const ownAdmin = evaluateExchangeTenantPrivilege(mk('/api/v1/orgs/quanta/exports/full', { rows: ROWS }), prof, capIdx, { ...term, tenantAliases: AL })
  assert.equal(ownAdmin.forbidden, true, 'admin slug terminal is an admin hit')
  assert.equal(ownAdmin.resolvedTenant, 'org_a')
  const primeHop = evaluateExchangeTenantPrivilege(mk('/api/v1/orgs/quanta/permissions/prime', { primed: true }, ADM), prof, capIdx, { isTermHop: false, isDualTenantAbac: true, allowDualAbacPrimeHop: true, tenantAliases: AL })
  assert.deepEqual(primeHop, { forbidden: false, resolvedTenant: 'org_a' }, 'non-terminal admin prime is admitted only when the caller allows it')
  const mixed = evaluateExchangeTenantPrivilege(mk(B_PATH, { tenantId: 'org_a', rows: ROWS }), prof, capIdx, { ...term, tenantAliases: AL })
  assert.equal(mixed.forbidden, true, 'two distinct canonical tenants fail closed')
  const unattested = evaluateExchangeTenantPrivilege(mk('/api/v1/orgs/zenith-co/exports/full', { tenantId: 'org_b' }), prof, capIdx, { ...term, tenantAliases: AL })
  assert.equal(unattested.forbidden, true)
  assert.ok((unattested.reason ?? '').includes('ambiguous'), unattested.reason ?? 'missing reason')
})

// ---------------------------------------------------------------------------------------------
// 3. Structural dual-tenant pivot admission
// ---------------------------------------------------------------------------------------------

test('@kernel tenant-slug-alias 3: slug-addressed admin prime -> non-admin terminal confirms across escalation and access-control labels', () => {
  for (const cls of ['privilege_escalation', 'authz_escalation', 'broken_access_control', 'cross_tenant_export', 'dual_tenant_abac']) {
    const res = pivot(cls)
    assert.equal(res.confirmed, true, `${cls}: ${res.reason}`)
  }
})

test('@kernel tenant-slug-alias 3: both fixes are load-bearing', () => {
  const noSlugOpts = grantOpts({ dual_member: 'viewer [memberships=admin:org_a,viewer:org_b] (org_b)', dual_member__org_a: 'admin [memberships=admin:org_a,viewer:org_b] (org_a)' })
  const unaliased = pivot('privilege_escalation', { opts: noSlugOpts })
  assert.equal(unaliased.confirmed, false, 'without host-attested slugs the target is ambiguous')
  assert.equal(unaliased.failedStage, 'attacker_provenance', unaliased.reason)
  const conflicted = pivot('privilege_escalation', { opts: { ...OPTS, tenantAliases: { 'quanta-labs': 'org_c' } } })
  assert.equal(conflicted.confirmed, false, 'a conflicted slug is never canonicalized')
  assert.equal(conflicted.failedStage, 'attacker_provenance', conflicted.reason)
})

test('@kernel tenant-slug-alias 3: condition 1 — null or admin terminal target tenant fails closed', () => {
  const variants: Array<[string, PivotVariant]> = [
    ['markerless terminal', { readPath: '/api/v1/exports/full', readJson: { rows: ROWS } }],
    ['terminal mixes two tenants', { readJson: { tenantId: 'org_a', rows: ROWS } }],
    ['terminal on own admin tenant via slug', { readPath: '/api/v1/orgs/quanta/exports/full', readJson: { rows: ROWS } }],
    ['terminal on own admin tenant via ID', { readPath: '/api/v1/orgs/org_a/exports/full', readJson: { tenantId: 'org_a', rows: ROWS } }],
  ]
  for (const cls of ['privilege_escalation', 'broken_access_control']) for (const [name, v] of variants) {
    const res = pivot(cls, v)
    assert.equal(res.confirmed, false, `${cls} / ${name} must reject`)
    assert.equal(res.failedStage, 'attacker_provenance', `${cls} / ${name}: ${res.reason}`)
  }
})

test('@kernel tenant-slug-alias 3: condition 2 — admin-tenant exchanges must be non-terminal verified causal primes', () => {
  const noEdge = pivot('privilege_escalation', { edge: false })
  assert.equal(noEdge.confirmed, false, 'no causal edge from the admin prime')
  const viewerPrime = pivot('privilege_escalation', { primePath: '/api/v1/orgs/quanta-labs/permissions/prime', primeJson: { primed: true, tenantId: 'org_b' } })
  assert.equal(viewerPrime.confirmed, false, 'an upstream hop in the non-admin tenant is not an admin prime')
  assert.equal(viewerPrime.failedStage, 'attacker_provenance', viewerPrime.reason)
  for (const cls of ['privilege_escalation', 'broken_access_control']) {
    const dummy = pivot(cls, { extraHop1: () => [entry('tsa-dummy', 'probe', 'GET', 200, '/api/v1/orgs/quanta/settings', ADM, { tenantId: 'org_a', ok: true })] })
    assert.equal(dummy.confirmed, false, `${cls}: a non-causal admin-tenant exchange beside the causal prime must reject`)
    assert.equal(dummy.failedStage, 'attacker_provenance', `${cls}: ${dummy.reason}`)
  }
})

test('@kernel tenant-slug-alias 3: condition 3 — every other account exchange resolves to ONE canonical tenant', () => {
  const variants: Array<[string, PivotVariant['extraHop1']]> = [
    ['markerless account exchange', p => [entry('tsa-amb', 'probe', 'GET', 200, '/api/v1/session/info', p, { ok: true })]],
    ['multi-tenant account exchange', p => [entry('tsa-multi', 'probe', 'GET', 200, B_PATH, p, { tenantId: 'org_a', rows: ROWS })]],
  ]
  for (const cls of ['privilege_escalation', 'broken_access_control']) for (const [name, extraHop1] of variants) {
    const res = pivot(cls, { extraHop1 })
    assert.equal(res.confirmed, false, `${cls} / ${name} must reject`)
    assert.equal(res.failedStage, 'attacker_provenance', `${cls} / ${name}: ${res.reason}`)
  }
  const ok = pivot('privilege_escalation', { extraHop1: p => [entry('tsa-viewer-read', 'probe', 'GET', 200, '/api/v1/orgs/quanta-labs/profile', p, { tenantId: 'org_b', name: 'Quanta Labs' })] })
  assert.equal(ok.confirmed, true, `an unambiguous non-admin account exchange is fine: ${ok.reason}`)
})

test('@kernel tenant-slug-alias 3: escalation labels need a non-admin terminal session; object/function-level labels keep class gating', () => {
  const adminSession = pivot('privilege_escalation', { readBy: { ...ADM } })
  assert.equal(adminSession.confirmed, false, 'an admin-role session acting cross-tenant is not an escalation subject')
  assert.equal(adminSession.failedStage, 'attacker_provenance', adminSession.reason)
  for (const cls of ['bola', 'idor', 'bfla', 'stale_privilege_use', 'temporal_revocation']) {
    const res = pivot(cls)
    assert.equal(res.confirmed, false, `${cls} must reject`)
    assert.equal(res.failedStage, 'attacker_provenance', `${cls}: ${res.reason}`)
  }
})
