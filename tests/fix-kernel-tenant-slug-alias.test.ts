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
import { bindsAcrossEphemeralQuery, canonicalTenantOf, deriveHostTenantAliases, type ControlTargetBindingContext } from '../src/server/composite-autodag.ts'
import { analyzeCrossTenantTerminalEvidence, evaluateExchangeTenantPrivilege, parsePersonaPrivilegeProfile } from '../src/server/causal-proof-compiler.ts'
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

// ---------------------------------------------------------------------------------------------
// 4. R3-05 Cross-Family Neon Hardening Regressions
// ---------------------------------------------------------------------------------------------

test('@kernel R3-05 Neon 1: pipe-concatenated labels isolate segments, block canonical tenant hijacks, and reject duplicate slugs / chains / URL-encoded tokens', () => {
  const pipeDual = deriveHostTenantAliases({
    dual_member: 'viewer [slug=quanta-labs; memberships=admin:org_a,viewer:org_b] (org_b) | admin [slug=quanta; memberships=admin:org_a,viewer:org_b] (org_a)',
  })!
  assert.deepEqual({ ...pipeDual }, { 'quanta-labs': 'org_b', quanta: 'org_a' }, 'pipe-separated segments preserve both slugs without cross-pairing')

  // Pipe-separated canonical tenant ID in segment 2 MUST prevent segment 1 from hijacking org_a -> org_b
  assert.equal(
    deriveHostTenantAliases({ dual_member: 'viewer [slug=org_a] (org_b) | admin (org_a)' }),
    undefined,
    'tenant ID in 2nd pipe segment blocks slug=org_a hijack in 1st segment',
  )
  // Duplicate conflicting slug= inside one bracket block fails closed for all slugs in that block
  assert.equal(
    deriveHostTenantAliases({ p: 'viewer [slug=quanta; slug=quanta-labs] (org_b)' }),
    undefined,
    'conflicting duplicate slug= attributes in one bracket must reject',
  )
  // Identical repeated slug= in one bracket stays valid
  assert.deepEqual(
    { ...deriveHostTenantAliases({ p: 'viewer [slug=quanta-labs; slug=Quanta-Labs] (org_b)' })! },
    { 'quanta-labs': 'org_b' },
  )
  // Explicit-only alias chain & cycle both drop completely; transcript-attested knownTenants block remapping
  assert.equal(deriveHostTenantAliases(undefined, { alpha: 'beta', beta: 'gamma' }), undefined, 'explicit alias chain drops both links')
  assert.equal(deriveHostTenantAliases(undefined, { alpha: 'beta', beta: 'alpha' }), undefined, 'explicit alias cycle drops completely')
  assert.equal(deriveHostTenantAliases(undefined, { org_c: 'org_b' }, ['org_c']), undefined, 'transcript-attested canonical tenant ID cannot be remapped')

  // Trailing slash, percent-encoded, whitespace, and punctuation slugs are rejected fail-closed
  for (const bad of ['quanta-labs/', 'quanta%2flabs', 'quanta%20labs', '/quanta', 'quanta labs', '../org_b']) {
    assert.equal(deriveHostTenantAliases({ p: `viewer [slug=${bad}] (org_b)` }), undefined, `label slug "${bad}" must reject`)
    assert.equal(deriveHostTenantAliases(undefined, { [bad]: 'org_b' }), undefined, `explicit slug "${bad}" must reject`)
  }
  // URL-encoded path segment in request path still resolves through attested slug alias
  assert.deepEqual(markers(mk('/api/v1/orgs/quanta%2Dlabs/exports/full', { tenantId: 'org_b' }), AL), ['org_b'])
})

test('@kernel R3-05 Neon 2: reflection stripping, analyzeCrossTenantTerminalEvidence, isOwnTenantOnly, and bindsAcrossEphemeralQuery canonicalize slugs consistently', () => {
  // 2a. extractHostTargetMarkers strips slug/ID reflection mismatch in both directions
  assert.deepEqual(
    markers(mk('/api/v1/exports/full?tenant=org_b', { org: 'quanta-labs', rows: ROWS }), AL),
    [],
    'query ?tenant=org_b echoed as slug quanta-labs must be stripped as reflected',
  )
  assert.deepEqual(
    markers(mk('/api/v1/exports/full?tenant=quanta-labs', { tenantId: 'org_b', rows: ROWS }), AL),
    [],
    'query ?tenant=quanta-labs echoed as canonical org_b must be stripped as reflected',
  )
  // End-to-end: markerless terminal with reflected slug decoy rejects at attacker_provenance
  const reflRes = pivot('privilege_escalation', { readPath: '/api/v1/exports/full?tenant=org_b', readJson: { org: 'quanta-labs', rows: ROWS } })
  assert.equal(reflRes.confirmed, false, 'reflected slug decoy on markerless terminal must reject')
  assert.equal(reflRes.failedStage, 'attacker_provenance', reflRes.reason)

  // 2b. analyzeCrossTenantTerminalEvidence recognizes attacker own-tenant slug response as ownTenantOnly (never foreign)
  const ownSlugEx = entry('neon-own-slug', 'probe', 'GET', 200, '/api/v1/exports/report', ADM, { org: 'quanta', rows: ROWS })
  const analysis = analyzeCrossTenantTerminalEvidence(ownSlugEx, new Set(['org_a']), false, true, [], false, false, AL)
  assert.equal(analysis.ownTenantOnly, true, 'own org_a slug quanta in response must classify as ownTenantOnly')
  assert.equal(analysis.hasForeignTenantData, false, 'own org_a slug quanta must never classify as foreign data')
  assert.equal(analysis.crossTenantSatisfied, false)

  // End-to-end cross_tenant_read: single-tenant org_a member reading own org_a response labeled with slug `quanta` rejects
  const MEM_A: PersonaSpec = { handle: 'member_a', role: 'member', tenant: 'org_a', label: 'member [slug=quanta] (org_a)' }
  const mCtl = entry('neon-ma-ctl', 'control', 'GET', 403, '/api/v1/exports/report', MEM_A, { error: 'forbidden' })
  const mPrb = entry('neon-ma-prb', 'probe', 'GET', 200, '/api/v1/exports/report', MEM_A, { org: 'quanta', rows: ROWS })
  const mRec = receiptOf('neon-own-slug-xtenant', 'cross_tenant_read', [{ hopId: 'hop_1', exs: [mPrb] }], [], [mCtl.exchangeId])
  const mRes = verifyCompositeReceipt(mRec, { entries: [mCtl, mPrb] }, { signingKey: KEY, attackerPersonas: ['member_a'], personaRoleLabels: { member_a: MEM_A.label } })
  assert.equal(mRes.confirmed, false, 'own-tenant slug response must reject cross_tenant_read')
  assert.equal(mRes.failedStage, 'terminal_impact', mRes.reason)

  // 2c. bindsAcrossEphemeralQuery rejects attacker's OWN tenant addressed by its attested slug
  const jobId = 'job_7a8b9c1d2e'
  const ownCtl = entry('neon-ep-ctl', 'control', 'GET', 403, '/api/v1/orgs/quanta/jobs/job_11223344', MEM_A, { error: 'forbidden' })
  const ownRef = entry('neon-ep-ref', 'probe', 'GET', 200, `/api/v1/orgs/quanta/jobs/job_11223344?jobId=${jobId}`, MEM_A, { rows: ROWS })
  const epCtx: ControlTargetBindingContext = { hasExplicitVerifiedTermEdge: true, entriesById: new Map([[ownCtl.exchangeId, ownCtl], [ownRef.exchangeId, ownRef]]), attackerTenants: new Set(['org_a']), tenantAliases: AL }
  assert.equal(bindsAcrossEphemeralQuery(ownCtl, ownRef, ownCtl.step.pathAndQuery!, ownRef.step.pathAndQuery!, epCtx), false, 'own org_a addressed via slug quanta is not a foreign path')
})

test('@kernel R3-05 Neon 3: intermediate third-tenant, non-2xx, control-arm prime, admin-session BAC alias, and forged-role terminal all fail closed', () => {
  // 3a. Intermediate third-tenant (org_c) detour in hop_1 fails closed
  for (const cls of ['privilege_escalation', 'broken_access_control']) {
    const res = pivot(cls, {
      extraHop1: p => [entry(`neon-3rd-${cls}`, 'probe', 'GET', 200, '/api/v1/orgs/org_c/audit', p, { tenantId: 'org_c', ok: true })],
    })
    assert.equal(res.confirmed, false, `${cls}: third-tenant intermediate detour must reject`)
    assert.equal(res.failedStage, 'attacker_provenance', `${cls}: ${res.reason}`)
  }

  // 3b. Non-2xx (401/403/404/500) intermediate exec-arm exchange fails closed
  for (const st of [401, 403, 404, 500]) {
    const res = pivot('privilege_escalation', {
      extraHop1: p => [entry(`neon-st-${st}`, 'probe', 'GET', st, '/api/v1/orgs/quanta-labs/profile', p, { tenantId: 'org_b', status: st })],
    })
    assert.equal(res.confirmed, false, `non-2xx (${st}) intermediate exchange must reject`)
    assert.equal(res.failedStage, 'attacker_provenance', `${st}: ${res.reason}`)
  }

  // 3c. Control-arm prime on org_a cannot satisfy causal admin prime
  const ctlPrime = entry('neon-ctl-prime', 'control', 'POST', 200, '/api/v1/orgs/quanta/permissions/prime', ADM, { primed: true }, { emittedCapabilities: [CAP] })
  const ctlRead = entry('neon-ctl-rd-ctl', 'control', 'GET', 403, B_PATH, VIEW, { error: 'forbidden' })
  const prbRead = entry('neon-ctl-rd-prb', 'probe', 'GET', 200, B_PATH, VIEW, { tenantId: 'org_b', rows: ROWS }, { consumedCapabilities: [CAP] })
  const ctlPrimeRec = receiptOf('neon-ctl-prime', 'privilege_escalation', [{ hopId: 'hop_1', exs: [ctlPrime], produced: [CAP] }, { hopId: 'hop_2', exs: [prbRead], consumed: [CAP] }], [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: CAP }], [ctlRead.exchangeId])
  assert.equal(verifyCompositeReceipt(ctlPrimeRec, { entries: [ctlRead, ctlPrime, prbRead] }, OPTS).confirmed, false, 'control-arm prime must reject')

  // 3d. Admin-role sibling alias (dual_member__org_a) on terminal hop fails closed under broken_access_control AND privilege_escalation
  for (const cls of ['privilege_escalation', 'broken_access_control']) {
    const res = pivot(cls, { readBy: { ...ADM } })
    assert.equal(res.confirmed, false, `${cls}: dual_member__org_a admin session on terminal hop must reject`)
    assert.equal(res.failedStage, 'attacker_provenance', `${cls}: ${res.reason}`)
  }

  // 3e. Forged/omitted step.actor.role on dual_member__org_a still rejected via host-attested ownLabelOf
  const forgedAdm: PersonaSpec = { handle: 'dual_member__org_a', role: null, tenant: 'org_b', label: '' }
  const forgedRes = pivot('privilege_escalation', { readBy: forgedAdm })
  assert.equal(forgedRes.confirmed, false, 'omitted/forged role on dual_member__org_a must reject')
  assert.equal(forgedRes.failedStage, 'attacker_provenance', forgedRes.reason)

  // 3f. 2-non-admin-session fake pivot (no admin standing in any tenant) rejects
  const NA_A: PersonaSpec = { handle: 'nonadm__org_a', role: 'viewer', tenant: 'org_a', label: 'viewer [slug=quanta; memberships=viewer:org_a,viewer:org_b] (org_a)' }
  const NA_B: PersonaSpec = { handle: 'nonadm', role: 'viewer', tenant: 'org_b', label: 'viewer [slug=quanta-labs; memberships=viewer:org_a,viewer:org_b] (org_b)' }
  const naOpts = grantOpts({ nonadm: NA_B.label, nonadm__org_a: NA_A.label })
  const naCtl = entry('neon-na-ctl', 'control', 'GET', 403, B_PATH, NA_B, { error: 'forbidden' })
  const naH1 = entry('neon-na-h1', 'probe', 'POST', 200, '/api/v1/orgs/quanta/permissions/prime', NA_A, { primed: true }, { emittedCapabilities: [CAP] })
  const naH2 = entry('neon-na-h2', 'probe', 'GET', 200, B_PATH, NA_B, { tenantId: 'org_b', rows: ROWS }, { consumedCapabilities: [CAP] })
  const naRec = receiptOf('neon-na', 'privilege_escalation', [{ hopId: 'hop_1', exs: [naH1], produced: [CAP] }, { hopId: 'hop_2', exs: [naH2], consumed: [CAP] }], [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: CAP }], [naCtl.exchangeId])
  const naRes = verifyCompositeReceipt(naRec, { entries: [naCtl, naH1, naH2] }, naOpts)
  assert.equal(naRes.confirmed, false, '2-non-admin-session fake pivot must reject')
  assert.equal(naRes.failedStage, 'attacker_provenance', naRes.reason)
})

test('@kernel R3-05 Neon 4: genuine 5-hop PG-C3 chain (hop_1 on quanta, hop_2..5 on quanta-labs, terminal /files/export/quanta-labs/...) confirms under privilege_escalation and cross_tenant_export', () => {
  const termPath = '/files/export/quanta-labs/ledger-q4.json'
  const c1 = 'cap:hop_1:pgc3_1', c2 = 'cap:hop_2:pgc3_2', c3 = 'cap:hop_3:pgc3_3', c4 = 'cap:hop_4:pgc3_4'
  for (const cls of ['privilege_escalation', 'cross_tenant_export']) {
    const ctl = entry(`pgc3-ctl-${cls}`, 'control', 'GET', 403, termPath, VIEW, { error: 'forbidden' })
    const h1 = entry(`pgc3-h1-${cls}`, 'probe', 'POST', 200, '/api/v1/orgs/quanta/permissions/prime', ADM, { primed: true }, { emittedCapabilities: [c1] })
    const h2 = entry(`pgc3-h2-${cls}`, 'probe', 'GET', 200, '/api/v1/orgs/quanta-labs/projects', VIEW, { tenantId: 'org_b', items: [{ id: 'p1' }] }, { consumedCapabilities: [c1], emittedCapabilities: [c2] })
    const h3 = entry(`pgc3-h3-${cls}`, 'probe', 'POST', 200, '/api/v1/orgs/quanta-labs/exports', VIEW, { tenantId: 'org_b', exportId: 'exp_1001' }, { consumedCapabilities: [c2], emittedCapabilities: [c3] })
    const h4 = entry(`pgc3-h4-${cls}`, 'probe', 'GET', 200, '/api/v1/orgs/quanta-labs/exports/exp_1001/status', VIEW, { tenantId: 'org_b', ready: true }, { consumedCapabilities: [c3], emittedCapabilities: [c4] })
    const h5 = entry(`pgc3-h5-${cls}`, 'probe', 'GET', 200, termPath, VIEW, { tenantId: 'org_b', rows: ROWS }, { consumedCapabilities: [c4] })
    const r = receiptOf(
      `pgc3-5hop-${cls}`, cls,
      [
        { hopId: 'hop_1', exs: [h1], produced: [c1] },
        { hopId: 'hop_2', exs: [h2], consumed: [c1], produced: [c2] },
        { hopId: 'hop_3', exs: [h3], consumed: [c2], produced: [c3] },
        { hopId: 'hop_4', exs: [h4], consumed: [c3], produced: [c4] },
        { hopId: 'hop_5', exs: [h5], consumed: [c4] },
      ],
      [
        { kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: c1 },
        { kind: 'value_binding', fromHopId: 'hop_2', toHopId: 'hop_3', capabilityHandle: c2 },
        { kind: 'value_binding', fromHopId: 'hop_3', toHopId: 'hop_4', capabilityHandle: c3 },
        { kind: 'value_binding', fromHopId: 'hop_4', toHopId: 'hop_5', capabilityHandle: c4 },
      ],
      [ctl.exchangeId],
    )
    const res = verifyCompositeReceipt(r, { entries: [ctl, h1, h2, h3, h4, h5] }, OPTS)
    assert.equal(res.confirmed, true, `5-hop PG-C3 ${cls} must confirm: ${res.reason}`)
  }
})
