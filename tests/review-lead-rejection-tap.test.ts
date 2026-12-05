/**
 * Review-lead cutover fast guards (< 1s, $0, no network): the silent kernel-rejection tap, the run-session escrow
 * settlement into `verification_leads`, the coverage-laundering fix (only `refuted` rejections report
 * `no_issue_found`), and the unified stored-lead export record (no severity; superseded / dismissed excluded).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { createSeamTrace } from '../src/server/core/ports/run-graph.ts'
import {
  buildStoredLeadRecord,
  buildUnverifiedLeadsDocument,
  selectStoredLeads,
} from '../src/server/app/export/leads-export.ts'
import {
  settleV9RejectedVerify,
  settleVerifyFindingRejection,
  v9RejectCode,
} from '../src/server/engine/verify-reject-leads.ts'
import {
  evaluateIntraTenantRbac,
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import {
  createRunSessionLeadEscrow,
  observeLeadConfirmed,
  settleRunSessionLeads,
} from '../src/server/orchestration/run-session-leads.ts'
import type {
  StoredVerificationLead,
  VerificationLeadInput,
} from '../src/server/storage/repos/verification-leads.ts'
import type { RecordedRequestExchange } from '../src/server/verify/compiler/trace-proof-compiler-types.ts'
import { createReviewLeadEscrow } from '../src/server/verify/leads/lead-escrow.ts'
import { bindHostRolePremise } from '../src/server/verify/leads/premise-substitution.ts'
import {
  createLeadRejectionTap,
  leadOperationCovers,
  leadOperationKey,
  readbackRoleEffect,
} from '../src/server/verify/leads/rejection-tap.ts'
import {
  captureIntraTenantRbacSnapshot,
  hydrateIntraTenantRbacInput,
  sanitizeKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'

const ORIGIN = 'http://127.0.0.1:4410'
const ROTATE = '/api/orgs/org-a/api-keys/rotate'
const LIST = '/api/orgs/org-a/api-keys'
const MARKER = 'kovo_rb_a1b2c3d4e5f60718293a4b5c6d7e8f90'
const PERSONAS = new Map([
  ['owner_a', { tenantRef: 'tenant-a', privilege: 'owner' }],
  ['member_a', { tenantRef: 'tenant-a', privilege: 'member' }],
  ['viewer_a', { tenantRef: 'tenant-a', privilege: 'viewer' }],
])
const PREMISE = {
  kind: 'role_defining_mutation',
  hostVerified: true,
  operationKey: 'POST /api/orgs/{id}/api-keys/rotate',
  requiredRole: 'owner',
  effectKind: 'api_key_rotation',
  changedField: 'keys',
} as const

function kx(
  id: string,
  seq: number,
  method: string,
  path: string,
  persona: string | null,
  status: number,
  body?: unknown,
): IntraTenantRbacExchange {
  const role = persona ? (PERSONAS.get(persona)?.privilege ?? null) : null
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    query: {},
    status,
    actorPersona: persona,
    actorTenant: persona ? 'tenant-a' : null,
    actorRole: role,
    requestHeaders: persona ? { 'x-persona': persona } : {},
    ...(body !== undefined ? { responseBody: JSON.stringify(body), responseJson: body } : {}),
  }
}

/** The premise-stripped attempt: the kernel rejects ONLY for the missing role premise. */
function strippedSnapshotRow() {
  const probe = { ...kx('prb', 3, 'POST', ROTATE, 'member_a', 200), requestBody: { label: MARKER } }
  const priv = kx('owner_rotate', 1, 'POST', ROTATE, 'owner_a', 200)
  const before = kx('before', 2, 'GET', LIST, 'owner_a', 200, {
    keys: [{ id: 'k1', label: 'old' }],
  })
  const denied = kx('denied', 4, 'POST', ROTATE, null, 401)
  const after = kx('after', 5, 'GET', LIST, 'owner_a', 200, { keys: [{ id: 'k2', label: MARKER }] })
  const input: IntraTenantRbacInput = {
    probeExchange: probe,
    premise: null,
    privilegedControlExchange: priv,
    targetTenant: 'tenant-a',
    beforeReadExchange: before,
    afterReadExchange: after,
    readbackMarker: MARKER,
    readbackField: 'label',
    anonExchanges: [denied],
    transcript: [priv, before, denied, after],
  }
  const verdict = evaluateIntraTenantRbac(input)
  assert.equal(verdict.confirmed, false)
  const snap = captureIntraTenantRbacSnapshot(input, verdict, {
    personas: [...PERSONAS].map(([handle, p]) => ({
      handle,
      tenantRef: p.tenantRef,
      role: p.privilege,
    })),
  })
  return {
    attemptIndex: 0,
    outcome: 'rejected',
    snapshotJson: JSON.stringify(snap),
    reasonCode: verdict.rejectedBy,
  }
}

const rx = (
  id: string,
  method: string,
  path: string,
  persona: string | undefined,
  status: number,
): RecordedRequestExchange => ({
  exchangeId: id,
  origin: ORIGIN,
  method,
  pathAndQuery: path,
  ...(persona ? { persona } : {}),
  status,
  timestampMs: 0,
})
const RECORDED = [
  rx('owner_rotate', 'POST', ROTATE, 'owner_a', 200),
  rx('before', 'GET', LIST, 'owner_a', 200),
  rx('prb', 'POST', ROTATE, 'member_a', 200),
  rx('denied', 'POST', ROTATE, undefined, 401),
  rx('viewer_denied', 'POST', ROTATE, 'viewer_a', 403),
  rx('after', 'GET', LIST, 'owner_a', 200),
]

function fakeLeadStorage() {
  const rows: VerificationLeadInput[] = []
  const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
  return {
    rows,
    events,
    upsertVerificationLead(input: VerificationLeadInput) {
      rows.push(input)
      return input as unknown as StoredVerificationLead
    },
    event(_runId: string, kind: string, _message: string, detail: Record<string, unknown> = {}) {
      events.push({ kind, detail })
    },
  }
}

function tapFor(
  escrow: ReturnType<typeof createReviewLeadEscrow>,
  opts: { tapped?: () => void } = {},
) {
  const row = strippedSnapshotRow()
  return createLeadRejectionTap({
    escrow,
    runId: 'run-1',
    kisStore: { listKernelInputSnapshots: () => [row] },
    recordedExchanges: () => RECORDED,
    personas: PERSONAS,
    hostRolePremises: [PREMISE],
    ...(opts.tapped ? { onTapped: opts.tapped } : {}),
  })
}

test('lead operation identity: concrete ids fold to :id and templates cover their concrete paths', () => {
  assert.equal(leadOperationKey('post', '/api/orgs/{id}/x?y=1'), 'POST /api/orgs/:id/x')
  assert.equal(leadOperationKey('GET', '/api/items/12345'), 'GET /api/items/:id')
  assert.ok(leadOperationCovers('POST /api/orgs/:id/api-keys/rotate', `POST ${ROTATE}`))
  assert.ok(!leadOperationCovers('GET /api/orgs/:id/api-keys/rotate', `POST ${ROTATE}`))
  assert.ok(!leadOperationCovers('POST /api/orgs/:id', `POST ${ROTATE}`))
})

test('premise-stripped rejection: tap -> escrow -> settlement persists ONE premise_gap lead (C19-E1..E5)', () => {
  const graph = { storage: fakeLeadStorage(), trace: createSeamTrace() }
  const escrow = createRunSessionLeadEscrow(graph as never, { id: 'run-1' }, 4)
  let tapped = 0
  const tap = tapFor(escrow, { tapped: () => (tapped += 1) })
  tap.observe({
    family: 'privilege_escalation',
    oracle: 'intra_tenant_rbac_bfla',
    reasonCode: 'missing_role_restriction_premise',
    exchangeIds: ['prb', 'denied'],
  })
  assert.equal(tapped, 1)
  const res = settleRunSessionLeads(graph as never, { id: 'run-1' }, escrow)
  assert.deepEqual(res, { admitted: 1, persisted: 1, failed: 0 })
  const [row] = graph.storage.rows
  assert.equal(row!.admitClass, 'premise_gap')
  assert.equal(row!.operationKey, `POST ${ROTATE}`)
  assert.equal(row!.rejectCode, 'missing_role_restriction_premise')
  assert.match(row!.witnessKind ?? '', /P1_lower_role_denied/)
  assert.ok(row!.exchangeIds?.includes('viewer_denied'))
  for (const c of [
    'seam.lead.flushed',
    'seam.lead.evaluated',
    'seam.lead.admitted',
    'seam.lead.persisted',
  ] as const)
    assert.ok(graph.trace.get(c) > 0, c)
  assert.ok(graph.storage.events.some(e => e.kind === 'v9.lead.admitted'))
  // One-shot: a second settlement persists nothing.
  assert.equal(settleRunSessionLeads(graph as never, { id: 'run-1' }, escrow).persisted, 0)
})

test('a confirmed (template) operation suppresses its concrete-path lead (C19-E7)', () => {
  const graph = { storage: fakeLeadStorage(), trace: createSeamTrace() }
  const escrow = createRunSessionLeadEscrow(graph as never, { id: 'run-1' }, 4)
  tapFor(escrow).observe({
    family: 'privilege_escalation',
    oracle: 'intra_tenant_rbac_bfla',
    reasonCode: 'missing_role_restriction_premise',
    exchangeIds: ['prb'],
  })
  observeLeadConfirmed(escrow, graph.trace, ORIGIN, 'POST', '/api/orgs/{id}/api-keys/rotate')
  assert.equal(graph.trace.get('seam.lead.confirmed_observed'), 1)
  assert.equal(settleRunSessionLeads(graph as never, { id: 'run-1' }, escrow).persisted, 0)
  assert.equal(graph.storage.rows.length, 0)
})

test('refuted / glue / no-witness rejections never persist a lead (refuted poisons the key, C19-E6)', () => {
  const graph = { storage: fakeLeadStorage(), trace: createSeamTrace() }
  const escrow = createRunSessionLeadEscrow(graph as never, { id: 'run-1' }, 4)
  const tap = tapFor(escrow)
  tap.observe({
    family: 'privilege_escalation',
    oracle: 'x',
    reasonCode: 'v9_no_matched_host_exchanges',
    exchangeIds: ['prb'],
  })
  tap.observe({
    family: 'privilege_escalation',
    oracle: 'x',
    reasonCode: 'missing_role_restriction_premise',
    exchangeIds: ['prb'],
  })
  tap.observe({
    family: 'privilege_escalation',
    oracle: 'x',
    reasonCode: 'some_unknown_kernel_code',
    exchangeIds: ['prb'],
  })
  assert.ok(graph.trace.get('seam.lead.refuted') > 0)
  assert.equal(settleRunSessionLeads(graph as never, { id: 'run-1' }, escrow).persisted, 0)

  // Without a lower-role denial / static guard the premise gap has no independent witness.
  const g2 = { storage: fakeLeadStorage(), trace: createSeamTrace() }
  const e2 = createRunSessionLeadEscrow(g2 as never, { id: 'run-2' }, 4)
  const row = strippedSnapshotRow()
  createLeadRejectionTap({
    escrow: e2,
    runId: 'run-2',
    kisStore: { listKernelInputSnapshots: () => [row] },
    recordedExchanges: () => RECORDED.filter(e => e.exchangeId !== 'viewer_denied'),
    personas: PERSONAS,
    hostRolePremises: [PREMISE],
  }).observe({
    family: 'privilege_escalation',
    oracle: 'x',
    reasonCode: 'missing_role_restriction_premise',
    exchangeIds: ['prb'],
  })
  assert.equal(settleRunSessionLeads(g2 as never, { id: 'run-2' }, e2).persisted, 0)
  assert.ok(
    g2.storage.events.some(
      e => e.kind === 'v9.lead.evaluated' && e.detail.dropReason === 'no_independent_witness',
    ),
  )
})

test('the tap is silent: a throwing escrow never reaches the caller; a null escrow is inert', () => {
  const failures: string[] = []
  const tap = createLeadRejectionTap({
    escrow: {
      observeRejection: () => {
        throw new TypeError('boom')
      },
    },
    runId: 'run-1',
    recordedExchanges: () => RECORDED,
    onTapFailed: name => failures.push(name),
  })
  assert.doesNotThrow(() =>
    tap.observe({
      family: 'f',
      oracle: 'o',
      reasonCode: 'missing_role_restriction_premise',
      probeExchangeId: 'prb',
    }),
  )
  assert.deepEqual(failures, ['TypeError'])
  let read = 0
  const inert = createLeadRejectionTap({
    escrow: null,
    runId: 'r',
    recordedExchanges: () => {
      read += 1
      return RECORDED
    },
  })
  inert.observe({ family: 'f', oracle: 'o', reasonCode: 'x', probeExchangeId: 'prb' })
  assert.equal(read, 0)
})

test('coverage laundering fix: only a refuted rejection on a recorded terminal reports no_issue_found', () => {
  const cells: Array<Record<string, unknown>> = []
  const coverage = { report: (e: Record<string, unknown>) => void cells.push(e) }
  const base = {
    origin: ORIGIN,
    method: 'POST',
    path: ROTATE,
    vulnClass: 'privilege_escalation',
    category: 'access_control',
    cleanReason: 'rejected',
    gap: 'v9_kernel_rejected',
    kernelRan: true,
    terminalExchangeId: 'prb',
    terminalRecorded: true,
    exchangeIds: ['prb'],
  }
  settleV9RejectedVerify(coverage as never, null, {
    ...base,
    kernelReason: 'missing_role_restriction_premise',
  })
  settleV9RejectedVerify(coverage as never, null, {
    ...base,
    kernelReason: 'missing_anon_denied_control',
  })
  settleV9RejectedVerify(coverage as never, null, {
    ...base,
    gap: 'v9_kernel_compile_failed',
    kernelRan: false,
  })
  settleV9RejectedVerify(coverage as never, null, {
    ...base,
    kernelReason: 'oracle_failed',
    kernelRejectedBy: 'public_access_veto',
  })
  settleV9RejectedVerify(coverage as never, null, {
    ...base,
    kernelReason: 'missing_role_restriction_premise',
    terminalRecorded: false,
  })
  assert.deepEqual(
    cells.map(c => [c.status, c.proofGapReason ?? null]),
    [
      ['needs_follow_up', 'premise_gap:missing_role_restriction_premise'],
      ['needs_follow_up', 'flash_suppliable:missing_anon_denied_control'],
      ['needs_follow_up', 'glue:v9_kernel_compile_failed'],
      ['no_issue_found', null],
      ['needs_follow_up', 'v9_kernel_rejected'],
    ],
  )
  assert.equal(
    v9RejectCode({
      gap: 'v9_kernel_rejected',
      kernelRan: true,
      kernelReason: 'oracle_failed',
      kernelRejectedBy: 'missing_role_restriction_premise',
    }),
    'missing_role_restriction_premise',
  )
})

test('stored lead export: no severity, superseded and dismissed leads excluded from leads.json', () => {
  const lead = (over: Partial<StoredVerificationLead>): StoredVerificationLead => ({
    id: 'l1',
    runId: 'run-1',
    origin: ORIGIN,
    method: 'POST',
    pathTemplate: ROTATE,
    operationKey: `POST ${ROTATE}`,
    vulnClass: 'privilege_escalation',
    oracle: 'intra_tenant_rbac_bfla',
    rejectCode: 'missing_role_restriction_premise',
    admitClass: 'premise_gap',
    missingFact: null,
    witnessKind: 'P1_lower_role_denied',
    kisSnapshotId: null,
    exchangeIds: ['prb'],
    evidence: {},
    attemptCount: 1,
    supersededByFindingId: null,
    operatorDisposition: 'open',
    operatorNote: null,
    createdAt: 0,
    updatedAt: 0,
    ...over,
  })
  const stored = [
    lead({}),
    lead({ id: 'l2', supersededByFindingId: 'f1' }),
    lead({ id: 'l3', operatorDisposition: 'dismissed' }),
  ]
  assert.deepEqual(
    selectStoredLeads(stored).map(l => l.id),
    ['l1'],
  )
  const rec = buildStoredLeadRecord(stored[0]!)
  assert.equal(rec.severity, null)
  assert.equal(rec.findingId, null)
  assert.equal(rec.leadId, 'l1')
  const doc = buildUnverifiedLeadsDocument('run-1', [], stored)
  assert.equal(doc.confirmed, false)
  assert.equal(doc.unverifiedLeadsCount, 1)
})

test('premise-stripped live shape: with NO host premise the readback-observed effect still admits (fail-closed otherwise)', () => {
  const graph = { storage: fakeLeadStorage(), trace: createSeamTrace() }
  const escrow = createRunSessionLeadEscrow(graph as never, { id: 'run-3' }, 4)
  const row = strippedSnapshotRow()
  createLeadRejectionTap({
    escrow,
    runId: 'run-3',
    kisStore: { listKernelInputSnapshots: () => [row] },
    recordedExchanges: () => RECORDED,
    personas: PERSONAS,
  }).observe({
    family: 'privilege_escalation',
    oracle: 'intra_tenant_rbac_bfla',
    reasonCode: 'missing_role_restriction_premise',
    exchangeIds: ['prb'],
  })
  assert.equal(settleRunSessionLeads(graph as never, { id: 'run-3' }, escrow).persisted, 1)
  assert.equal(graph.storage.rows[0]!.admitClass, 'premise_gap')

  const snap = JSON.parse(row.snapshotJson)
  assert.deepEqual(readbackRoleEffect(snap), {
    effectKind: 'api_key_rotation',
    changedField: 'keys',
  })
  const withFacts = (before: unknown, after: unknown) => ({
    ...snap,
    facts: snap.facts.map((f: { exchangeId: string }) =>
      f.exchangeId === 'before'
        ? { ...f, responseJson: before }
        : f.exchangeId === 'after'
          ? { ...f, responseJson: after }
          : f,
    ),
  })
  assert.equal(
    readbackRoleEffect(withFacts({ keys: [1] }, { keys: [1] })),
    undefined,
    'nothing changed',
  )
  assert.equal(
    readbackRoleEffect(withFacts({ label: 'a' }, { label: 'b' })),
    undefined,
    'no canonical effect field',
  )
  assert.equal(
    readbackRoleEffect(withFacts({ keys: [1], role: 'a' }, { keys: [2], role: 'b' })),
    undefined,
    'ambiguous across effect kinds',
  )
  assert.equal(readbackRoleEffect(null), undefined)
})

test('KIS replay fidelity: redacted credentials never collapse distinct personas into one principal', () => {
  const masked = (e: IntraTenantRbacExchange): IntraTenantRbacExchange =>
    e.actorPersona
      ? { ...e, requestHeaders: { ...e.requestHeaders, authorization: 'Bearer [redacted]' } }
      : e
  const input = (premise: IntraTenantRbacInput['premise']): IntraTenantRbacInput => {
    const priv = masked(kx('owner_rotate', 1, 'POST', ROTATE, 'owner_a', 200))
    const before = masked(
      kx('before', 2, 'GET', LIST, 'owner_a', 200, { keys: [{ id: 'k1', label: 'old' }] }),
    )
    const denied = kx('denied', 4, 'POST', ROTATE, null, 401)
    const after = masked(
      kx('after', 5, 'GET', LIST, 'owner_a', 200, { keys: [{ id: 'k2', label: MARKER }] }),
    )
    return {
      probeExchange: {
        ...masked(kx('prb', 3, 'POST', ROTATE, 'member_a', 200)),
        requestBody: { label: MARKER },
      },
      premise,
      privilegedControlExchange: priv,
      targetTenant: 'tenant-a',
      beforeReadExchange: before,
      afterReadExchange: after,
      readbackMarker: MARKER,
      readbackField: 'label',
      anonExchanges: [denied],
      transcript: [priv, before, denied, after],
    }
  }
  // The premise bound to the kernel's own operation key (the restored-premise twin).
  const stripped = captureIntraTenantRbacSnapshot(input(null), evaluateIntraTenantRbac(input(null)))
  const effect = { effectKind: 'api_key_rotation', changedField: 'keys' }
  const bound = bindHostRolePremise(stripped, () => effect)!.policyPremise
  assert.equal(
    evaluateIntraTenantRbac(input(bound)).confirmed,
    true,
    'live kernel confirms the restored premise',
  )
  for (const premise of [null, bound]) {
    const live = evaluateIntraTenantRbac(input(premise))
    const saved = sanitizeKernelInputSnapshot(captureIntraTenantRbacSnapshot(input(premise), live))
    const replayed = evaluateIntraTenantRbac(hydrateIntraTenantRbacInput(saved))
    assert.equal(
      replayed.confirmed,
      live.confirmed,
      `replay verdict drifted (premise ${premise ? 'bound' : 'null'})`,
    )
    assert.equal(replayed.rejectedBy, live.rejectedBy)
  }
})

test('verify_finding rejection settles ONE coverage cell + ONE tap; arg-shape / Mode D / confirmed never settle', () => {
  const cells: Array<Record<string, unknown>> = []
  const taps: Array<Record<string, unknown>> = []
  const coverage = { report: (e: Record<string, unknown>) => void cells.push(e) }
  const tap = { observe: (o: Record<string, unknown>) => void taps.push(o) }
  const recorded = [
    {
      exchangeId: 'ex-term',
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: `${ROTATE}?x=1`,
      status: 200,
    },
  ] as RecordedRequestExchange[]
  const rejected = {
    verified: false,
    mode: 'A',
    failureCode: 'missing_role_restriction_premise',
    rejectedBy: 'kernel:intra_tenant_rbac_bfla',
  }
  settleVerifyFindingRejection(
    coverage as never,
    tap as never,
    {},
    rejected,
    ['ex-setup', 'ex-term'],
    recorded,
  )
  for (const out of [
    { verified: true, mode: 'A' },
    { ...rejected, mode: 'D' },
    { ...rejected, rejectedBy: 'verify_finding_args' },
  ])
    settleVerifyFindingRejection(coverage as never, tap as never, {}, out, ['ex-term'], recorded)
  assert.deepEqual(
    cells.map(c => [c.origin, c.category, c.route, c.status, c.proofGapReason ?? null]),
    [
      [
        ORIGIN,
        'broken-access-control',
        `POST ${ROTATE}`,
        'needs_follow_up',
        'premise_gap:missing_role_restriction_premise',
      ],
    ],
  )
  assert.equal(taps.length, 1)
  assert.equal(taps[0]!.oracle, 'intra_tenant_rbac_bfla')
  assert.equal(taps[0]!.reasonCode, 'missing_role_restriction_premise')
  assert.equal(taps[0]!.probeExchangeId, 'ex-term')

  // Unresolvable terminal (no recorded exchange, no reproducer): tap only, no origin-less coverage cell.
  settleVerifyFindingRejection(coverage as never, tap as never, {}, rejected, [], recorded)
  assert.equal(cells.length, 1)
  assert.equal(taps.length, 2)
})
