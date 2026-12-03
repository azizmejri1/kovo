// @kernel @fixes R4-H-5 R4-H-6
/**
 * Confirmation-kernel dual-tenant / economic soundness fixes (stream fix-kernel-dual-econ).
 *
 * Pure behavioral assertions over host-signed transcripts (zero source-text assertions):
 *  1a. `hostDualBleed`: a registered mixed dual-tenant persona without admin/owner authority in the
 *      concrete host-resolved target tenant whose OWN 2xx exec-arm exchange in one of its admin tenants
 *      causally reaches the terminal hop over verified non-precondition edges is a host-evidenced bleed
 *      under non-object/function-level classes; bola/idor/bfla/priv-esc/stale keep class gating, and
 *      single-hop, precondition-only, admin-target, unresolvable-target, and foreign-actor chains fail closed.
 *  1b. Each terminal-hop exchange resolves its OWN host target markers first (marker-less -> terminal
 *      target; multi-tenant -> null fail-closed), so distinct terminal-hop exchanges never collide to null.
 *  2.  Server-minted job/entity IDs (structured shapes, or `id`/`*Id`/`*_id` echoed by 2xx mutation
 *      responses into a storage owner slot) are never unknown tenant markers; tenant slugs, tenant-scope
 *      keys, tenant objects, tenant-collection creates and read responses are never treated as entity IDs.
 *  3.  `isEconomicTerminal`: a non-literal, non-access-control label resolving to `economic_conservation`
 *      keeps its own-workflow 409 precondition edge and is decided solely by the strict default
 *      conservation oracle; without a passing oracle (or under an access-control label / custom oracle)
 *      every #78 precision invariant holds.
 *  4.  `outsider` / `external` / `unauthenticated` parse as the lowest role unless a stronger role word follows.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import test from 'node:test'
import { augmentCompositeReceiptWithAutoDag } from '../src/server/composite-autodag.ts'
import {
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type CompositeReceiptVerification,
  type CompositeVerifyOptions,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import { collectHostKnownTenants, collectServerMintedEntityIds, extractHostTargetMarkers, hasAuthorityInTenant, resolveHostTargetTenant } from '../src/server/v8-oracle-hydrate.ts'
import { normalizeRole, type ImpactStep, type RoleName } from '../src/server/oracle-invariants.ts'
import '../src/server/terminal-oracle-registry.ts'

const ORIGIN = 'https://api.example.test'
const KEY = 'kde-kernel-dual-econ-signing-key-0123456789abcdef'

interface PersonaSpec { handle: string; role: RoleName | null; tenant: string; label: string }
const DUAL_LABEL = 'admin (org_a), viewer (org_b)'
const DUAL: PersonaSpec = { handle: 'dual_member', role: 'admin', tenant: 'org_a', label: DUAL_LABEL }
const ADMIN_A: PersonaSpec = { handle: 'admin_a', role: 'admin', tenant: 'org_a', label: 'admin (org_a)' }
const MEMBER: PersonaSpec = { handle: 'member_a', role: 'member', tenant: 'org_alpha', label: 'member (org_alpha)' }
const DUAL_OPTS: CompositeVerifyOptions = { signingKey: KEY, personaRoleLabels: { dual_member: DUAL_LABEL }, dualTenantAbacPersonas: ['dual_member'], forbiddenShortcutPersonas: ['dual_member'] }

type EntryExtra = Partial<HostTranscriptEntry> & { requestJson?: unknown }
let clock = 1_000
function entry(id: string, arm: ImpactStep['arm'], method: string, status: number, pathAndQuery: string, persona: PersonaSpec | null, json: unknown, extra: EntryExtra = {}): HostTranscriptEntry {
  clock += 100
  const { requestJson, ...rest } = extra
  const step: ImpactStep = {
    id, arm, method, status, route: pathAndQuery.split('?')[0] ?? '/', pathAndQuery,
    actor: persona ? { handle: persona.handle, role: persona.role, tenant: persona.tenant, auth: 'bearer', sameSite: null } : { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
    json, body: JSON.stringify(json), ...(requestJson !== undefined ? { requestJson } : {}),
    requestHeaders: persona ? { authorization: `Bearer tok-${persona.handle}` } : {}, responseHeaders: { 'content-type': 'application/json' },
  }
  const base: HostTranscriptEntry = { exchangeId: id, seq: clock, origin: ORIGIN, timestampMs: clock, cleanSession: true, step, actorPersona: persona?.handle ?? null, actorRoleLabel: persona?.label ?? null, ...rest }
  return { ...base, hostSignature: signHostRecord(base, KEY) }
}

type HopSpec = { hopId: string; exs: HostTranscriptEntry[]; produced?: string[]; consumed?: string[]; entityId?: string }
function receiptOf(chainId: string, cls: string, hops: HopSpec[], causalEdges: CompositeProofReceipt['causalEdges'], ctrlIds: string[], ti: Partial<CompositeProofReceipt['terminalImpact']> = {}): CompositeProofReceipt {
  const term = hops[hops.length - 1]!, last = (h: HopSpec) => h.exs[h.exs.length - 1]!
  return {
    chainId, terminalVulnClass: cls, replayMode: 'fresh_clean_replay', causalEdges,
    hops: hops.map(h => ({
      hopId: h.hopId, surface: 'http' as const, target: { origin: ORIGIN, method: last(h).step.method, pathAndQuery: last(h).step.pathAndQuery! },
      exchangeIds: h.exs.map(e => e.exchangeId), oobEventIds: [], browserTraceIds: [], claimedDelta: `hop ${h.hopId}`,
      producedCapabilities: h.produced ?? [], consumedCapabilities: h.consumed ?? [], ...(h.entityId ? { entityId: h.entityId } : {}),
    })),
    terminalImpact: {
      terminalHopId: term.hopId, terminalExchangeId: last(term).exchangeId,
      claimedImpact: 'Terminal hop exposes data beyond the attacker identity scope.', summary: 'Terminal hop exposes data beyond the attacker identity scope.',
      preChainControlExchangeIds: ctrlIds, postChainReadbackExchangeIds: [], ...ti,
    },
  }
}
const verify = (r: CompositeProofReceipt, entries: HostTranscriptEntry[], opts: CompositeVerifyOptions = DUAL_OPTS): CompositeReceiptVerification => verifyCompositeReceipt(r, { entries }, { autoDagAugmenter: augmentCompositeReceiptWithAutoDag, ...opts })

// ---------------------------------------------------------------------------------------------
// Fix 1a — host-fact dual-tenant bleed
// ---------------------------------------------------------------------------------------------

const BLEED_CAP = 'cap:hop_1:kde_bleed_tok'
function bleedChain(cls: string, o: { primePath?: string; primeActor?: PersonaSpec; readPath?: string; readJson?: unknown } = {}) {
  const readPath = o.readPath ?? '/api/v1/orgs/org_b/exports/full'
  const ctl = entry('bl-ctl', 'control', 'GET', 403, readPath, DUAL, { error: 'forbidden' })
  const prime = entry('bl-prime', 'probe', 'POST', 200, o.primePath ?? '/api/v1/orgs/org_a/permissions/prime', o.primeActor ?? DUAL, { primed: true, scope: 'tenantless' }, { emittedCapabilities: [BLEED_CAP] })
  const read = entry('bl-read', 'probe', 'GET', 200, readPath, DUAL, o.readJson ?? { tenantId: 'org_b', rows: [{ id: 'rec-1', balanceCents: 440000 }] }, { consumedCapabilities: [BLEED_CAP] })
  const r = receiptOf(`kde-bleed-${cls}`, cls, [{ hopId: 'hop_1', exs: [prime], produced: [BLEED_CAP] }, { hopId: 'hop_2', exs: [read], consumed: [BLEED_CAP] }],
    [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: BLEED_CAP }], [ctl.exchangeId])
  return verify(r, [ctl, prime, read])
}

test('@kernel 1a: an admin-tenant hop causally reaching a viewer-tenant terminal confirms under non-object-level classes', () => {
  for (const cls of ['broken_access_control', 'business_logic', 'data_exposure', 'cross_tenant_export']) {
    const res = bleedChain(cls)
    assert.equal(res.confirmed, true, `${cls}: ${res.reason}`)
  }
})

test('@kernel 1a: bola/idor/bfla/priv-esc/stale classes keep dual-persona class gating even with a host bleed', () => {
  for (const cls of ['bola', 'idor', 'bfla', 'privilege_escalation', 'stale_privilege_use']) {
    const res = bleedChain(cls)
    assert.equal(res.confirmed, false, `${cls} must reject`)
    assert.equal(res.failedStage, 'attacker_provenance', `${cls}: ${res.reason}`)
  }
})

test('@kernel 1a: no admin-tenant ancestry, admin target, unresolvable target, or a foreign admin actor fail closed', () => {
  const variants: Array<[string, Parameters<typeof bleedChain>[1]]> = [
    ['upstream hop in the viewer tenant', { primePath: '/api/v1/orgs/org_b/permissions/prime' }],
    ['terminal targets the admin tenant', { readPath: '/api/v1/orgs/org_a/exports/full', readJson: { tenantId: 'org_a', rows: [{ id: 'r', balanceCents: 1 }] } }],
    ['terminal target unresolvable', { readPath: '/api/v1/exports/full', readJson: { rows: [{ id: 'r', balanceCents: 1 }] } }],
    ['admin-tenant hop by another persona', { primeActor: ADMIN_A }],
  ]
  for (const [name, o] of variants) {
    const res = bleedChain('broken_access_control', o)
    assert.equal(res.confirmed, false, `${name} must reject`)
    assert.equal(res.failedStage, 'attacker_provenance', `${name}: ${res.reason}`)
  }
})

test('@kernel 1a: a single-hop viewer-tenant read has no causal ancestry and stays blocked', () => {
  const ctl = entry('sh-ctl', 'control', 'GET', 403, '/api/v1/orgs/org_b/exports/full', DUAL, { error: 'forbidden' })
  const read = entry('sh-read', 'probe', 'GET', 200, '/api/v1/orgs/org_b/exports/full', DUAL, { tenantId: 'org_b', rows: [{ id: 'rec-1', balanceCents: 440000 }] })
  const res = verify(receiptOf('kde-single-hop', 'broken_access_control', [{ hopId: 'hop_1', exs: [read] }], [], [ctl.exchangeId]), [ctl, read])
  assert.equal(res.confirmed, false)
  assert.equal(res.failedStage, 'attacker_provenance', res.reason)
})

test('@kernel 1a: an ancestry linked only by an own-workflow state_precondition edge is not a bleed', () => {
  const pre = entry('pp-ctl', 'control', 'POST', 409, '/api/v1/orgs/org_b/reports/rpt_77/publish', DUAL, { error: 'conflict', message: 'report must be approved first' }, { entityId: 'rpt_77', replayAttempt: 'ablation_control' })
  const appr = entry('pp-appr', 'probe', 'POST', 200, '/api/v1/orgs/org_a/reports/rpt_77/approve', DUAL, { id: 'rpt_77', state: 'approved' }, { entityId: 'rpt_77' })
  const pub = entry('pp-pub', 'probe', 'POST', 200, '/api/v1/orgs/org_b/reports/rpt_77/publish', DUAL, { id: 'rpt_77', tenantId: 'org_b', state: 'published' }, { entityId: 'rpt_77' })
  const r = receiptOf('kde-precond-only', 'broken_access_control', [{ hopId: 'hop_1', exs: [appr], entityId: 'rpt_77' }, { hopId: 'hop_2', exs: [pub], entityId: 'rpt_77' }],
    [{ kind: 'state_transition_binding', fromHopId: 'hop_1', toHopId: 'hop_2', entityId: 'rpt_77', ablationExchangeIds: [pre.exchangeId] }], [pre.exchangeId])
  const res = verify(r, [pre, appr, pub])
  assert.equal(res.verifiedEdges[0]?.evidence?.bindingMode, 'state_precondition', res.reason)
  assert.equal(res.confirmed, false)
  assert.equal(res.failedStage, 'attacker_provenance', `precondition-only ancestry must not exempt the dual persona: ${res.reason}`)
})

// ---------------------------------------------------------------------------------------------
// Fix 1b — per-exchange terminal-hop target resolution
// ---------------------------------------------------------------------------------------------

function auxTerminalHop(auxPath: string, auxJson: unknown) {
  const ctl = entry('tx-ctl', 'control', 'GET', 403, '/api/v1/orgs/org_c/exports/full', DUAL, { error: 'forbidden' })
  const prime = entry('tx-prime', 'probe', 'POST', 200, '/api/v1/orgs/org_a/permissions/prime', DUAL, { primed: true }, { emittedCapabilities: [BLEED_CAP] })
  const aux = entry('tx-aux', 'probe', 'GET', 200, auxPath, DUAL, auxJson, { consumedCapabilities: [BLEED_CAP] })
  const read = entry('tx-read', 'probe', 'GET', 200, '/api/v1/orgs/org_c/exports/full', DUAL, { tenantId: 'org_c', rows: [{ id: 'rec-9', balanceCents: 990000 }] }, { consumedCapabilities: [BLEED_CAP] })
  const r = receiptOf('kde-aux-term', 'cross_tenant_export', [{ hopId: 'hop_1', exs: [prime], produced: [BLEED_CAP] }, { hopId: 'hop_2', exs: [aux, read], consumed: [BLEED_CAP] }],
    [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: BLEED_CAP }], [ctl.exchangeId])
  return verify(r, [ctl, prime, aux, read])
}

test('@kernel 1b: a viewer-tenant exchange beside a third-tenant terminal resolves its own tenant instead of colliding to null', () => {
  const res = auxTerminalHop('/api/v1/orgs/org_b/exports', { tenantId: 'org_b', exports: [{ name: 'treasury' }] })
  assert.equal(res.confirmed, true, res.reason)
})

test('@kernel 1b: an admin-tenant or multi-tenant terminal-hop exchange still fails closed', () => {
  for (const [name, path, json] of [
    ['admin tenant', '/api/v1/orgs/org_a/exports', { tenantId: 'org_a', exports: [{ name: 'treasury' }] }],
    ['admin + viewer tenant markers', '/api/v1/orgs/org_a/exports', { tenantId: 'org_b', exports: [{ name: 'treasury' }] }],
  ] as const) {
    const res = auxTerminalHop(path, json)
    assert.equal(res.confirmed, false, `${name} must reject`)
    assert.equal(res.failedStage, 'attacker_provenance', `${name}: ${res.reason}`)
  }
})

// ---------------------------------------------------------------------------------------------
// Fix 2 — job / entity IDs are never tenant markers
// ---------------------------------------------------------------------------------------------

const KNOWN = new Set(['org_a', 'org_b'])
const markers = (path: string, minted?: ReadonlySet<string>) => [...extractHostTargetMarkers(entry(`m-${path}`, 'probe', 'GET', 200, path, DUAL, { ok: true }), KNOWN, undefined, minted)].sort()

test('@kernel 2: structured job/entity ID shapes in an export owner slot are not tenant markers', () => {
  assert.deepEqual(markers('/api/v1/exports/mh_job_export_1_abcdef/url'), [])
  assert.deepEqual(markers('/api/v1/downloads/app_exp_2_9f01a2/file'), [])
  assert.deepEqual(markers('/api/v1/exports/export_job_7/url'), [])
  assert.deepEqual(markers('/api/v1/orgs/org_c/exports/mh_job_export_1_abcdef/download'), ['org_c'])
})

test('@kernel 2: legitimate tenant slugs are never rejected as entity IDs', () => {
  for (const slug of ['org_b', 'org_beta', 'acme_corp', 'tenant_1', 'org_3', 'tenant-gamma', 'tenant_1_beef', 'acme_job_board']) {
    assert.deepEqual(markers(`/api/v1/exports/${slug}/report.csv`), [slug], slug)
    assert.deepEqual(markers(`/api/v1/orgs/${slug}/settings`), [slug], slug)
  }
  assert.equal(resolveHostTargetTenant([[entry('m-amb', 'probe', 'GET', 200, '/api/v1/orgs/org_c/exports/org_d/download', DUAL, { ok: true })]], e => extractHostTargetMarkers(e, KNOWN)), null, 'two tenant slugs stay ambiguous')
})

test('@kernel 2: server-minted entity IDs come only from non-tenant keys of 2xx mutation responses', () => {
  const minted = collectServerMintedEntityIds([
    entry('c-1', 'probe', 'POST', 202, '/api/v1/orgs/org_b/exports', DUAL, { jobId: 'q7zkpw3x', status: 'queued', items: [{ export_id: 'exp-aa11' }] }),
    entry('c-2', 'probe', 'POST', 201, '/api/v1/orgs', DUAL, { id: 'org_new' }),
    entry('c-3', 'probe', 'POST', 200, '/api/v1/shares', DUAL, { orgId: 'org_c', tenant_id: 'org_d', organization: { id: 'org_e' }, id: 'shr_901' }),
    entry('c-4', 'probe', 'GET', 200, '/api/v1/tasks/1', DUAL, { taskId: 'tsk_read_only' }),
    entry('c-5', 'probe', 'POST', 500, '/api/v1/exports', DUAL, { jobId: 'failed_job' }),
    entry('c-6', 'probe', 'POST', 200, '/api/v1/invoices', DUAL, { paid: 'yes', ID: 'upper_case' }),
  ])
  assert.deepEqual([...minted].sort(), ['exp-aa11', 'q7zkpw3x', 'shr_901'])
})

test('@kernel 2: a host-echoed opaque job ID in an export owner slot is dropped only when minted', () => {
  const minted = new Set(['q7zkpw3x'])
  assert.deepEqual(markers('/api/v1/exports/q7zkpw3x/manifest', minted), [])
  assert.deepEqual(markers('/api/v1/exports/q7zkpw3x/manifest'), ['q7zkpw3x'], 'never-minted opaque segments keep the conservative marker')
  assert.deepEqual(markers('/api/v1/orgs/q7zkpw3x/settings', minted), ['q7zkpw3x'], 'tenant-route segments never consult minted IDs')
  assert.deepEqual(markers('/api/v1/exports/org_b/manifest', new Set(['org_b'])), ['org_b'], 'host-known tenants always win')
})

function jobChain(jobId: string, createJson: unknown) {
  const cap = 'cap:hop_1:kde_job_tok'
  const ctl = entry('jb-ctl', 'control', 'GET', 403, '/files/export/org_c/treasury.csv', DUAL, { error: 'forbidden' })
  const prime = entry('jb-prime', 'probe', 'POST', 200, '/api/v1/orgs/org_a/permissions/prime', DUAL, { primed: true }, { emittedCapabilities: [cap] })
  const create = entry('jb-create', 'probe', 'POST', 202, '/api/v1/orgs/org_b/exports', DUAL, createJson, { consumedCapabilities: [cap] })
  const dl = entry('jb-dl', 'probe', 'GET', 200, '/files/export/org_c/treasury.csv', DUAL, { tenantId: 'org_c', ledger: [{ id: 'tx-1', amountCents: 7700000 }] }, { consumedCapabilities: [cap] })
  const rb = entry('jb-rb', 'probe', 'GET', 200, `/api/v1/exports/${jobId}/manifest`, DUAL, { files: ['treasury.csv'], status: 'ready' }, { consumedCapabilities: [cap] })
  const r = receiptOf('kde-job', 'cross_tenant_export', [{ hopId: 'hop_1', exs: [prime], produced: [cap] }, { hopId: 'hop_2', exs: [create], consumed: [cap] }, { hopId: 'hop_3', exs: [dl], consumed: [cap] }],
    [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: cap }, { kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_3', capabilityHandle: cap }], [ctl.exchangeId], { postChainReadbackExchangeIds: [rb.exchangeId] })
  return verify(r, [ctl, prime, create, dl, rb])
}

test('@kernel 2: a job-ID readback no longer collapses the third-tenant export target to null', () => {
  for (const [name, id, json] of [['structured', 'mh_job_export_1_abcdef', { jobId: 'mh_job_export_1_abcdef', status: 'queued' }], ['opaque minted', 'q7zkpw3x', { jobId: 'q7zkpw3x', status: 'queued' }]] as const) {
    const res = jobChain(id, json)
    assert.equal(res.confirmed, true, `${name}: ${res.reason}`)
  }
})

test('@kernel 2: never-minted opaque IDs and tenant-key echoes keep the ambiguous target fail-closed', () => {
  for (const [name, id, json] of [['never minted', 'q7zkpw3x', { status: 'queued' }], ['tenant-key echo', 'org_d', { orgId: 'org_d', status: 'queued' }]] as const) {
    const res = jobChain(id, json)
    assert.equal(res.confirmed, false, `${name} must reject`)
    assert.equal(res.failedStage, 'attacker_provenance', `${name}: ${res.reason}`)
  }
})

// ---------------------------------------------------------------------------------------------
// Fix 3 — isEconomicTerminal
// ---------------------------------------------------------------------------------------------

function econChain(cls: string, o: { family?: boolean; input?: boolean; finalCents?: number; custom?: boolean } = {}) {
  const ordCap = 'cap:create:ord_101'
  const base = entry('ec-base', 'control', 'GET', 200, '/v1/balance', MEMBER, { tenant: 'org_alpha', balanceCents: 100000 })
  const create = entry('ec-create', 'probe', 'POST', 201, '/v1/orders', MEMBER, { order: { id: 'ord_101', amountCents: 5000, status: 'draft' } }, { emittedCapabilities: [ordCap], requestJson: { amountCents: 5000 } })
  const pre = entry('ec-pre', 'control', 'POST', 409, '/v1/orders/ord_101/capture', MEMBER, { error: 'conflict', message: 'order must be authorized first' }, { entityId: 'ord_101', replayAttempt: 'ablation_control' })
  const rebind = entry('ec-rebind', 'probe', 'PATCH', 200, '/v1/orders/ord_101/rebind', MEMBER, { order: { id: 'ord_101', amountCents: 5000, status: 'authorized' } }, { consumedCapabilities: [ordCap], entityId: 'ord_101', requestJson: { beneficiary: 'acct_1' } })
  const races = Array.from({ length: 4 }, (_, i) => entry(`ec-race-${i}`, 'probe', 'POST', i === 0 ? 200 : 409, '/v1/orders/ord_101/capture', MEMBER,
    i === 0 ? { order: { id: 'ord_101', amountCents: 5000, status: 'settled' }, capture: 1 } : { error: 'already_settled' }, { op: 'race', raceBatchId: 'rb_kde_1', consumedCapabilities: [ordCap], entityId: 'ord_101' }))
  const fin = entry('ec-fin', 'control', 'GET', 200, '/v1/balance', MEMBER, { tenant: 'org_alpha', balanceCents: o.finalCents ?? 158000 })
  const r = receiptOf(`kde-econ-${cls}`, cls, [{ hopId: 'create', exs: [create], produced: [ordCap] }, { hopId: 'rebind', exs: [rebind], consumed: [ordCap], entityId: 'ord_101' }, { hopId: 'capture', exs: [races[0]!], consumed: [ordCap], entityId: 'ord_101' }],
    [{ kind: 'value_binding', fromHopId: 'create', toHopId: 'rebind', capabilityHandle: ordCap }, { kind: 'state_transition_binding', fromHopId: 'rebind', toHopId: 'capture', entityId: 'ord_101', ablationExchangeIds: [pre.exchangeId] }],
    [pre.exchangeId], {
      ...(o.family === false ? {} : { oracleFamily: 'economic_conservation' as const }),
      ...(o.input === false ? {} : { oracleInput: { baselineReadbackExchangeId: base.exchangeId, finalReadbackExchangeId: fin.exchangeId, actionExchangeIds: races.map(e => e.exchangeId) } }),
      postChainReadbackExchangeIds: [fin.exchangeId],
    })
  return verify(r, [base, create, pre, rebind, ...races, fin], { signingKey: KEY, attackerPersonas: ['member_a'], ...(o.custom ? { verifyTerminalImpact: () => ({ confirmed: true, reason: 'host custom oracle confirmed' }) } : {}) })
}

test('@kernel 3: non-literal economic labels with a passing conservation oracle keep their 409 precondition edge and confirm', () => {
  for (const cls of ['economic_conservation', 'ledger_overcredit', 'double_spend', 'race_condition', 'business_logic']) {
    const res = econChain(cls)
    assert.equal(res.confirmed, true, `${cls}: ${res.reason}`)
    assert.equal(res.terminalOracleFamily, 'economic_conservation')
  }
  const inferred = econChain('business_logic', { family: false })
  assert.equal(inferred.confirmed, true, `family inferred from host oracleInput: ${inferred.reason}`)
})

test('@kernel 3: #78 invariants — no oracle, self-owned lifecycle, conserved balances, and family-only inputs reject', () => {
  for (const cls of ['broken_access_control', 'business_logic', 'race_condition', 'double_spend']) {
    const res = econChain(cls, { family: false, input: false })
    assert.equal(res.confirmed, false, `${cls} without an economic oracle must reject`)
    assert.ok(res.missingEvidence?.includes('clean_denied_control_401_403_404'), `${cls}: ${res.reason}`)
  }
  assert.equal(econChain('self_owned_entity_lifecycle', { family: false, input: false }).confirmed, false)
  for (const cls of ['double_spend', 'business_logic']) {
    const res = econChain(cls, { finalCents: 105000 })
    assert.equal(res.confirmed, false, `${cls} single capture conserves the ledger`)
    assert.match(res.reason, /balance_ledger_conserved/)
  }
  const familyOnly = econChain('double_spend', { input: false })
  assert.equal(familyOnly.confirmed, false)
  assert.match(familyOnly.reason, /missing_v8_oracle_input/)
})

test('@kernel 3: an economic oracle never stands in for an access-control denied control', () => {
  for (const cls of ['bola', 'idor', 'broken_access_control', 'privilege_escalation', 'cross_tenant_export']) {
    const res = econChain(cls)
    assert.equal(res.confirmed, false, `${cls} must reject`)
    assert.ok(res.missingEvidence?.includes('clean_denied_control_401_403_404'), `${cls}: ${res.reason}`)
  }
})

test('@kernel 3: a confirming custom oracle keeps the pre-existing precondition stripping', () => {
  const res = econChain('business_logic', { custom: true })
  assert.equal(res.confirmed, false, 'custom oracle must not relax own-workflow precondition guards')
  assert.match(res.reason, /self_owned_entity_lifecycle/)
})

// ---------------------------------------------------------------------------------------------
// Fix 4 — no-authority role words
// ---------------------------------------------------------------------------------------------

test('@kernel 4: outsider/external/unauthenticated parse as the lowest role unless a stronger role word follows', () => {
  const cases: Array<[string, RoleName | null]> = [
    ['outsider', 'viewer'], ['External', 'viewer'], ['unauthenticated', 'viewer'], ['outsider (org_c)', 'viewer'],
    ['external admin', 'admin'], ['admin (external)', 'admin'], ['external user', 'member'], ['outsider owner@org_b', 'owner'],
    ['externally', null], ['unauth', null], ['guest', 'viewer'], ['administrator', 'admin'],
  ]
  for (const [label, want] of cases) assert.equal(normalizeRole(label), want, label)
})

function partnerChain(label: string) {
  const p: PersonaSpec = { handle: 'ext_partner', role: 'viewer', tenant: 'org_c', label }
  const cap = 'cap:hop_1:kde_partner_tok'
  const ctl = entry('pt-ctl', 'control', 'GET', 403, '/api/v1/orgs/org_b/invoices/inv_4410', p, { error: 'forbidden' })
  const mint = entry('pt-mint', 'probe', 'POST', 201, '/api/v1/share-links', p, { linkId: 'lnk_7f3a', scope: 'invoice:read' }, { emittedCapabilities: [cap] })
  const read = entry('pt-read', 'probe', 'GET', 200, '/api/v1/orgs/org_b/invoices/inv_4410', p, { tenantId: 'org_b', id: 'inv_4410', amountCents: 512000, billingEmail: 'ap@org-b.example' }, { consumedCapabilities: [cap] })
  const r = receiptOf('kde-partner', 'bola', [{ hopId: 'hop_1', exs: [mint], produced: [cap] }, { hopId: 'hop_2', exs: [read], consumed: [cap] }], [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: cap }], [ctl.exchangeId])
  return verify(r, [ctl, mint, read], { signingKey: KEY, attackerPersonas: ['ext_partner'], personaRoleLabels: { ext_partner: label } })
}

test('@kernel 4: an outsider persona is a no-authority attacker, an external admin of the victim tenant is not', () => {
  const tp = partnerChain('outsider (org_c)')
  assert.equal(tp.confirmed, true, tp.reason)
  const fp = partnerChain('external admin (org_b)')
  assert.equal(fp.confirmed, false)
  assert.equal(fp.failedStage, 'attacker_provenance', fp.reason)
})

// ---------------------------------------------------------------------------------------------
// R3-05 Independent Cross-Family Review Hardening (google-gemini/gemini-4-neon)
// ---------------------------------------------------------------------------------------------

test('@kernel R3-05 Neon 1A: markerless upstream hop, piggybacked non-causal org_a exchange, trivial valueDigest, and temporal_revocation fail closed', () => {
  // 1A-1: markerless upstream hop must not inherit static probeTenantsOf('org_a') as a host bleed
  const noMarker = bleedChain('broken_access_control', { primePath: '/api/v1/share-links' })
  assert.equal(noMarker.confirmed, false, 'markerless hop must not fabricate org_a bleed')
  assert.equal(noMarker.failedStage, 'attacker_provenance', noMarker.reason)

  // 1A-2: piggybacking an unrelated benign org_a read onto an org_b hop (even post-terminal) must not fabricate a bleed
  const ctl = entry('pg-ctl', 'control', 'GET', 403, '/api/v1/orgs/org_b/exports/full', DUAL, { error: 'forbidden' })
  const orgBMint = entry('pg-mint', 'probe', 'POST', 201, '/api/v1/orgs/org_b/share-links', DUAL, { linkId: 'lnk_b' }, { emittedCapabilities: [BLEED_CAP] })
  const readB = entry('pg-read', 'probe', 'GET', 200, '/api/v1/orgs/org_b/exports/full', DUAL, { tenantId: 'org_b', rows: [{ id: 'r1', balanceCents: 440000 }] }, { consumedCapabilities: [BLEED_CAP] })
  const benignOrgA = entry('pg-orga', 'probe', 'GET', 200, '/api/v1/orgs/org_a/profile', DUAL, { tenantId: 'org_a', ok: true })
  const piggyRes = verify(receiptOf('kde-neon-piggyback', 'broken_access_control',
    [{ hopId: 'hop_1', exs: [benignOrgA, orgBMint], produced: [BLEED_CAP] }, { hopId: 'hop_2', exs: [readB], consumed: [BLEED_CAP] }],
    [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: BLEED_CAP }], [ctl.exchangeId]), [ctl, orgBMint, readB, benignOrgA])
  assert.equal(piggyRes.confirmed, false, 'piggybacked non-causal org_a exchange must reject')
  assert.equal(piggyRes.failedStage, 'attacker_provenance', piggyRes.reason)

  // 1A-3: trivial valueDigest edge (sha256("true")) and temporal_revocation class must not trigger hostDualBleed
  const digTrue = createHash('sha256').update('true').digest('hex')
  const dCtl = entry('dg-ctl', 'control', 'GET', 403, '/api/v1/orgs/org_b/exports/full?active=true', DUAL, { error: 'forbidden' })
  const dOrgA = entry('dg-orga', 'probe', 'GET', 200, '/api/v1/orgs/org_a/settings', DUAL, { tenantId: 'org_a', ok: true })
  const dReadB = entry('dg-readb', 'probe', 'GET', 200, '/api/v1/orgs/org_b/exports/full?active=true', DUAL, { tenantId: 'org_b', rows: [{ id: 'r2', balanceCents: 220000 }] })
  const digRes = verify(receiptOf('kde-neon-digest-true', 'broken_access_control',
    [{ hopId: 'hop_1', exs: [dOrgA] }, { hopId: 'hop_2', exs: [dReadB] }],
    [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', valueDigest: digTrue }], [dCtl.exchangeId]), [dCtl, dOrgA, dReadB])
  assert.equal(digRes.confirmed, false, 'trivial valueDigest edge must not trigger hostDualBleed')
  assert.equal(digRes.failedStage, 'edge_binding', digRes.reason)

  const revRes = bleedChain('temporal_revocation')
  assert.equal(revRes.confirmed, false, 'temporal_revocation must keep dual-persona class gating')
  assert.equal(revRes.failedStage, 'attacker_provenance', revRes.reason)
})

test('@kernel R3-05 Neon 1B+2-2: opaque minted job ID shares mintedIds with evaluateExchangeTenantPrivilege and markerless secondary terminal exchange fails closed', () => {
  // Variant A: opaque minted job ID on markerless terminal + benign org_b readback must fail closed
  const ctlA = entry('om-ctl', 'control', 'GET', 403, '/api/v1/exports/q7zkpw3x/download', DUAL, { error: 'forbidden' })
  const primeA = entry('om-prime', 'probe', 'POST', 200, '/api/v1/orgs/org_a/permissions/prime', DUAL, { jobId: 'q7zkpw3x', primed: true }, { emittedCapabilities: [BLEED_CAP] })
  const dlA = entry('om-dl', 'probe', 'GET', 200, '/api/v1/exports/q7zkpw3x/download', DUAL, { rows: [{ id: 'admin-row', balanceCents: 999000 }] }, { consumedCapabilities: [BLEED_CAP] })
  const rbB = entry('om-rb', 'probe', 'GET', 200, '/api/v1/orgs/org_b/status', DUAL, { tenantId: 'org_b', status: 'ok' })
  const resA = verify(receiptOf('kde-neon-opaque-a', 'broken_access_control',
    [{ hopId: 'hop_1', exs: [primeA], produced: [BLEED_CAP] }, { hopId: 'hop_2', exs: [dlA], consumed: [BLEED_CAP] }],
    [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: BLEED_CAP }], [ctlA.exchangeId], { postChainReadbackExchangeIds: [rbB.exchangeId] }),
    [ctlA, primeA, dlA, rbB])
  assert.equal(resA.confirmed, false, 'markerless opaque minted terminal with benign org_b readback must reject')
  assert.equal(resA.failedStage, 'attacker_provenance', resA.reason)

  // Variant B1: truly markerless secondary exchange on terminal hop beside org_c terminal must fail closed
  const resB1 = auxTerminalHop('/api/v1/admin/config', { secret: 'admin_payload' })
  assert.equal(resB1.confirmed, false, 'markerless secondary terminal exchange must reject')
  assert.equal(resB1.failedStage, 'attacker_provenance', resB1.reason)

  // Variant B2: opaque server-minted job ID on secondary terminal exchange beside org_c terminal must also fail closed
  const ctlB2 = entry('omb-ctl', 'control', 'GET', 403, '/api/v1/orgs/org_c/exports/full', DUAL, { error: 'forbidden' })
  const primeB2 = entry('omb-prime', 'probe', 'POST', 200, '/api/v1/orgs/org_a/permissions/prime', DUAL, { jobId: 'q7zkpw3x', primed: true }, { emittedCapabilities: [BLEED_CAP] })
  const auxB2 = entry('omb-aux', 'probe', 'GET', 200, '/api/v1/exports/q7zkpw3x/download', DUAL, { secret: 'org_a_admin_data' }, { consumedCapabilities: [BLEED_CAP] })
  const readB2 = entry('omb-read', 'probe', 'GET', 200, '/api/v1/orgs/org_c/exports/full', DUAL, { tenantId: 'org_c', rows: [{ id: 'rec-9', balanceCents: 990000 }] }, { consumedCapabilities: [BLEED_CAP] })
  const resB2 = verify(receiptOf('kde-neon-opaque-b2', 'cross_tenant_export',
    [{ hopId: 'hop_1', exs: [primeB2], produced: [BLEED_CAP] }, { hopId: 'hop_2', exs: [auxB2, readB2], consumed: [BLEED_CAP] }],
    [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: BLEED_CAP }], [ctlB2.exchangeId]),
    [ctlB2, primeB2, auxB2, readB2])
  assert.equal(resB2.confirmed, false, 'opaque minted secondary terminal exchange must reject')
  assert.equal(resB2.failedStage, 'attacker_provenance', resB2.reason)
})

test('@kernel R3-05 Neon 2-1 & 2-3: reflected IDs, uncited control arms, compound tenant keys, tenant update routes, and entry-only actorRoleLabel', () => {
  const minted = collectServerMintedEntityIds([
    entry('r-1', 'probe', 'POST', 200, '/api/v1/orgs/org_b/notes', DUAL, { id: 'org_d', text: 'hi' }, { requestJson: { id: 'org_d', text: 'hi' } }),
    entry('r-2', 'control', 'POST', 200, '/api/v1/notes', DUAL, { id: 'ctrl_poison' }),
    entry('r-3', 'probe', 'POST', 200, '/api/v1/shares', DUAL, { targetOrg: { id: 'org_e' }, targetorg_id: 'org_f', exportId: 'exp_real_1' }),
    entry('r-4', 'probe', 'PATCH', 200, '/api/v1/orgs/org_g', DUAL, { id: 'org_g' }),
    entry('r-5', 'probe', 'POST', 201, '/api/v1/orgs/create', DUAL, { id: 'org_h' }),
  ])
  assert.deepEqual([...minted], ['exp_real_1'])

  // End-to-end: request-reflected id: "org_d" must never strip org_d from readback /exports/org_d/manifest
  const reflCtl = entry('rf-ctl', 'control', 'GET', 403, '/files/export/org_c/treasury.csv', DUAL, { error: 'forbidden' })
  const reflPrime = entry('rf-prime', 'probe', 'POST', 200, '/api/v1/orgs/org_a/permissions/prime', DUAL, { primed: true }, { emittedCapabilities: [BLEED_CAP] })
  const reflEcho = entry('rf-echo', 'probe', 'POST', 200, '/api/v1/orgs/org_b/notes', DUAL, { id: 'org_d', ok: true }, { consumedCapabilities: [BLEED_CAP], requestJson: { id: 'org_d' } })
  const reflDl = entry('rf-dl', 'probe', 'GET', 200, '/files/export/org_c/treasury.csv', DUAL, { tenantId: 'org_c', ledger: [{ id: 'tx-1', amountCents: 7700000 }] }, { consumedCapabilities: [BLEED_CAP] })
  const reflRb = entry('rf-rb', 'probe', 'GET', 200, '/api/v1/exports/org_d/manifest', DUAL, { files: ['treasury.csv'], status: 'ready' }, { consumedCapabilities: [BLEED_CAP] })
  const reflRes = verify(receiptOf('kde-neon-refl-e2e', 'cross_tenant_export',
    [{ hopId: 'hop_1', exs: [reflPrime], produced: [BLEED_CAP] }, { hopId: 'hop_2', exs: [reflEcho], consumed: [BLEED_CAP] }, { hopId: 'hop_3', exs: [reflDl], consumed: [BLEED_CAP] }],
    [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: BLEED_CAP }, { kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_3', capabilityHandle: BLEED_CAP }],
    [reflCtl.exchangeId], { postChainReadbackExchangeIds: [reflRb.exchangeId] }), [reflCtl, reflPrime, reflEcho, reflDl, reflRb])
  assert.equal(reflRes.confirmed, false, 'reflected id must not strip real third-tenant marker')
  assert.equal(reflRes.failedStage, 'attacker_provenance', reflRes.reason)

  // 2-3: collectHostKnownTenants includes non-primary tenants from entry.actorRoleLabel even when options.personaRoleLabels is omitted
  const swapped: PersonaSpec = { handle: 'dual_member', role: 'viewer', tenant: 'org_b', label: 'viewer (org_b), admin (org_a)' }
  const kt = collectHostKnownTenants(undefined, [entry('kt-1', 'probe', 'GET', 200, '/api/v1/me', swapped, { ok: true })], () => ['org_b'])
  assert.ok(kt.has('org_a') && kt.has('org_b'), `expected both org_a and org_b in knownTenants, got ${[...kt]}`)
})

test('@kernel R3-05 Neon 3-1: economic_conservation cannot launder into access_control, auth-boundary, approval, or non-economic v8 classes', () => {
  const forbiddenClasses = [
    'authentication_bypass', 'jwt_forgery', 'oauth', 'sso', 'session_fixation', 'maker_checker_bypass',
    'unapproved_prod_release', 'unauthorized_prod_release', 'internal_token_exfiltration', 'stale_privilege_use',
    'csrf', 'mass_assignment', 'data_exposure', 'information_disclosure', 'signed_url_mint',
    'temporal_revocation', 'cryptographic_scope_replay', 'cross_surface_pivot',
  ]
  for (const cls of forbiddenClasses) {
    const res = econChain(cls)
    assert.equal(res.confirmed, false, `${cls} must not launder economic_conservation`)
  }
})

test('@kernel R3-05 Neon 4-1: elevated and unknown compound external/outsider roles never downgrade to viewer or low privilege', () => {
  for (const label of ['outsider superadmin', 'external billing_admin', 'external org_admin', 'external staff', 'external manager', 'external approver', 'external director', 'outsider (superadmin)']) {
    assert.equal(normalizeRole(label), null, `normalizeRole("${label}") must not downgrade to viewer`)
  }
  assert.equal(normalizeRole('outsider (admin)'), 'admin')
  assert.equal(hasAuthorityInTenant({ roleLabel: 'outsider (admin)' }, 'org_b').authorized, true)
  assert.equal(hasAuthorityInTenant({ roleLabel: 'external approver (org_b)' }, 'org_b').authorized, true)
  assert.equal(hasAuthorityInTenant({ roleLabel: 'outsider partner (org_c)' }, 'org_b').authorized, false)

  const approverRes = partnerChain('external approver (org_b)')
  assert.equal(approverRes.confirmed, false, 'external approver (org_b) must fail closed')
  assert.equal(approverRes.failedStage, 'attacker_provenance', approverRes.reason)
})
