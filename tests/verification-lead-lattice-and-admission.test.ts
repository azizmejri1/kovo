/**
 * C19 W0 verification-lead contract: closed reject lattice (AST totality over every kernel oracle reject literal),
 * counterfactual premise substitution against the UNCHANGED kernel, fail-closed host-witness admission, and the silent
 * post-settlement escrow (dedup, confirmed suppression, exculpatory poisoning, finite ceiling).
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'

import type { Finding } from '../src/domain.ts'
import type { LeadHostExchange, VerificationLead } from '../src/lead.ts'
import { isGlueOrPreflightVerifyReject } from '../src/server/engine/confirmed-endpoint-ledger.ts'
import {
  evaluateIntraTenantRbac,
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
} from '../src/server/kernel/index.ts'
import {
  captureIntraTenantRbacSnapshot,
  type KernelInputSnapshotV1,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  confirmedOperationKeyOf,
  evaluateLeadAdmission,
  type LeadCandidate,
} from '../src/server/verify/leads/lead-admission.ts'
import {
  createReviewLeadEscrow,
  type ReviewLeadEscrowEvent,
} from '../src/server/verify/leads/lead-escrow.ts'
import {
  bindHostRolePremise,
  evaluateCounterfactualPremiseKernel,
} from '../src/server/verify/leads/premise-substitution.ts'
import {
  classifyKernelRejectCode,
  isClassifiedRejectCode,
} from '../src/server/verify/leads/reject-lattice.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const ORACLES_DIR = join(REPO_ROOT, 'src/server/kernel/oracles')

// ------------------------------------------------------------------------------------------------
// AST totality
// ------------------------------------------------------------------------------------------------

/** Local reject-helper callees across the oracles -> index of the reject-code argument. */
const REJECT_CALLEES: Readonly<Record<string, number>> = {
  fail: 0,
  rej: 0,
  reject: 0,
  no: 0,
  bad: 0,
  mit: 0,
  r: 0,
  verdict: 0,
  mk: 1,
  rejectModernSaasVerdict: 1,
}
const CODE_RE = /^[a-z][a-z0-9]*(?:_[a-z0-9]+)*$/

/** Every reject-code literal: reject-helper call arguments + snake_case keys of reason-description tables. */
function kernelOracleRejectLiterals(): Map<string, string> {
  const out = new Map<string, string>()
  for (const file of readdirSync(ORACLES_DIR).filter(f => f.endsWith('.ts'))) {
    const sf = ts.createSourceFile(
      file,
      readFileSync(join(ORACLES_DIR, file), 'utf8'),
      ts.ScriptTarget.Latest,
      true,
    )
    const visit = (n: ts.Node): void => {
      if (
        ts.isCallExpression(n) &&
        ts.isIdentifier(n.expression) &&
        Object.hasOwn(REJECT_CALLEES, n.expression.text)
      ) {
        const arg = n.arguments[REJECT_CALLEES[n.expression.text]!]
        if (
          arg &&
          ts.isStringLiteralLike(arg) &&
          CODE_RE.test(arg.text) &&
          arg.text !== 'confirmed'
        )
          out.set(arg.text, file)
      }
      if (
        ts.isPropertyAssignment(n) &&
        ts.isIdentifier(n.name) &&
        n.name.text.includes('_') &&
        CODE_RE.test(n.name.text) &&
        ts.isStringLiteralLike(n.initializer)
      )
        out.set(n.name.text, file)
      ts.forEachChild(n, visit)
    }
    visit(sf)
  }
  return out
}

test('lattice is total over every kernel oracle reject literal; unknown codes fail closed to refuted', () => {
  const literals = kernelOracleRejectLiterals()
  assert.ok(literals.size > 300, `extractor found only ${literals.size} literals`)
  const unclassified = [...literals]
    .filter(([code]) => !isClassifiedRejectCode(code))
    .map(([c, f]) => `${f}:${c}`)
  assert.deepEqual(
    unclassified,
    [],
    'classify every new kernel reject code in reject-lattice.ts / refuted-reject-codes.ts',
  )
  for (const code of [
    'definitely_not_a_kernel_code',
    '',
    '   ',
    'constructor',
    '__proto__',
    'toString',
  ]) {
    assert.equal(classifyKernelRejectCode(code), 'refuted', JSON.stringify(code))
  }
  assert.equal(classifyKernelRejectCode(42 as unknown as string), 'refuted')
  assert.equal(classifyKernelRejectCode('preflight_anything'), 'glue')
  assert.equal(classifyKernelRejectCode('missing_role_restriction_premise'), 'premise_gap')
  assert.equal(classifyKernelRejectCode('missing_privileged_control'), 'flash_suppliable')
  assert.equal(classifyKernelRejectCode('graph_integrity'), 'integrity')
  assert.equal(
    classifyKernelRejectCode('singleton_destructive_unprovable'),
    'safety_blocked_destructive',
  )
})

/** String literals of the engine's (unexported) `GLUE_REJECT_CODES` set, via the TypeScript AST. */
function engineGlueRejectCodes(): string[] {
  const file = join(REPO_ROOT, 'src/server/engine/confirmed-endpoint-ledger.ts')
  const sf = ts.createSourceFile(file, readFileSync(file, 'utf8'), ts.ScriptTarget.Latest, true)
  const out: string[] = []
  const collect = (n: ts.Node): void => {
    if (ts.isStringLiteralLike(n)) out.push(n.text)
    ts.forEachChild(n, collect)
  }
  const visit = (n: ts.Node): void => {
    if (
      ts.isVariableDeclaration(n) &&
      ts.isIdentifier(n.name) &&
      n.name.text === 'GLUE_REJECT_CODES' &&
      n.initializer
    ) {
      collect(n.initializer)
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

test('glue class mirrors every engine verify-reject glue code', () => {
  const engineGlue = engineGlueRejectCodes()
  assert.ok(engineGlue.length >= 10)
  for (const code of engineGlue) {
    assert.equal(isGlueOrPreflightVerifyReject({ reasonCode: code }), true, code)
    assert.equal(classifyKernelRejectCode(code), 'glue', code)
  }
})

test('victim_anchor_public_or_shared is refuted unless a same-object anon 401/403 witness is bound', () => {
  assert.equal(classifyKernelRejectCode('victim_anchor_public_or_shared'), 'refuted')
  assert.equal(
    classifyKernelRejectCode('victim_anchor_public_or_shared', { anonDeniedOnSameObject: false }),
    'refuted',
  )
  assert.equal(
    classifyKernelRejectCode('victim_anchor_public_or_shared', { anonDeniedOnSameObject: true }),
    'unseedable_custody',
  )
})

// ------------------------------------------------------------------------------------------------
// Fixtures: member-rotates-owner-only-key access-control attempt (parity TP with its premise removed)
// ------------------------------------------------------------------------------------------------

const ORIGIN = 'http://127.0.0.1:4410'
const OP = 'POST /api/orgs/{id}/api-keys/rotate'
const READ_OP = 'GET /api/orgs/{id}/api-keys'
const MARKER = 'kovo_rb_a1b2c3d4e5f60718293a4b5c6d7e8f90'
const EFFECT = { effectKind: 'api_key_rotation', changedField: 'keys' } as const

function kx(
  id: string,
  seq: number,
  method: string,
  path: string,
  persona: string | null,
  role: string | null,
  status: number,
  body?: unknown,
): IntraTenantRbacExchange {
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
function rbacSnapshot(
  opts: { dropPriv?: boolean; premise?: IntraTenantRbacInput['premise'] } = {},
): KernelInputSnapshotV1 {
  const rotate = '/api/orgs/org-a/api-keys/rotate',
    list = '/api/orgs/org-a/api-keys'
  const priv = kx('owner_rotate', 1, 'POST', rotate, 'owner_a', 'owner', 200)
  const before = kx('before', 2, 'GET', list, 'owner_a', 'owner', 200, {
    keys: [{ id: 'k1', label: 'old' }],
  })
  const probe = {
    ...kx('prb', 3, 'POST', rotate, 'member_a', 'member', 200),
    requestBody: { label: MARKER },
  }
  const denied = kx('denied', 4, 'POST', rotate, null, null, 401)
  const after = kx('after', 5, 'GET', list, 'owner_a', 'owner', 200, {
    keys: [{ id: 'k2', label: MARKER }],
  })
  const input: IntraTenantRbacInput = {
    probeExchange: probe,
    premise: opts.premise ?? null,
    ...(opts.dropPriv ? {} : { privilegedControlExchange: priv }),
    targetTenant: 'tenant-a',
    beforeReadExchange: before,
    afterReadExchange: after,
    readbackMarker: MARKER,
    readbackField: 'label',
    anonExchanges: [denied],
    transcript: [priv, before, denied, after],
  }
  const personas = [
    { handle: 'owner_a', tenantRef: 'tenant-a', role: 'owner' },
    { handle: 'member_a', tenantRef: 'tenant-a', role: 'member' },
  ]
  return captureIntraTenantRbacSnapshot(input, evaluateIntraTenantRbac(input), { personas })
}

function hx(id: string, over: Partial<LeadHostExchange> = {}): LeadHostExchange {
  return {
    exchangeId: id,
    kind: 'control',
    seq: 10,
    origin: ORIGIN,
    method: 'POST',
    operationKey: OP,
    status: 200,
    wireSent: true,
    actorPersona: 'member_a',
    actorTenant: 'tenant-a',
    actorRole: 'member',
    isAnonymous: false,
    ...over,
  }
}
const PROBE = hx('prb', { kind: 'probe', seq: 3, objectRef: 'org-a' })
const ANON_DENIED = hx('denied', {
  seq: 4,
  status: 401,
  isAnonymous: true,
  actorPersona: null,
  actorTenant: null,
  actorRole: null,
  objectRef: 'org-a',
})
const VIEWER_403 = hx('viewer_denied', {
  seq: 6,
  status: 403,
  actorPersona: 'viewer_a',
  actorRole: 'viewer',
})

function candidate(over: Partial<LeadCandidate> = {}): LeadCandidate {
  return {
    origin: ORIGIN,
    operationKey: OP,
    family: 'access_control',
    oracle: 'access_control',
    reasonCode: 'missing_role_restriction_premise',
    probeExchangeId: 'prb',
    exchanges: [PROBE, ANON_DENIED],
    kernelSnapshot: rbacSnapshot(),
    hostEffect: EFFECT,
    ...over,
  }
}
const admit = (c: LeadCandidate, confirmed: readonly string[] = []) =>
  evaluateLeadAdmission({ candidate: c, confirmedOperationKeys: new Set(confirmed) })
const dropReason = (c: LeadCandidate): string => {
  const d = admit(c)
  assert.equal(d.admitted, false)
  return d.admitted ? '' : d.dropReason
}

// ------------------------------------------------------------------------------------------------
// Counterfactual premise substitution
// ------------------------------------------------------------------------------------------------

test('premise substitution re-runs the unchanged kernel: confirms only when the premise was the sole gap', () => {
  const snap = rbacSnapshot()
  assert.equal(snap.verdict.confirmed, false)
  assert.equal(snap.verdict.reasonCode, 'missing_role_restriction_premise')
  const edited = bindHostRolePremise(snap, () => EFFECT)
  assert.ok(edited?.policyPremise)
  assert.equal(edited.policyPremise.requiredRole, 'owner')
  assert.deepEqual(evaluateCounterfactualPremiseKernel(snap, edited.policyPremise), {
    confirmed: true,
    reasonCode: null,
  })
  assert.equal(
    bindHostRolePremise(snap, () => null),
    null,
    'no structural effect -> no substitution',
  )
  const noPriv = rbacSnapshot({ dropPriv: true })
  const cf = evaluateCounterfactualPremiseKernel(
    noPriv,
    bindHostRolePremise(noPriv, () => EFFECT)!.policyPremise,
  )
  assert.equal(cf.confirmed, false)
  assert.equal(evaluateCounterfactualPremiseKernel(snap, null).confirmed, false)
})

// ------------------------------------------------------------------------------------------------
// Admission
// ------------------------------------------------------------------------------------------------

test('premise_gap admits only with kernel counterfactual confirmation AND a P1/P2/P3 witness', () => {
  const p1 = admit(candidate({ exchanges: [PROBE, ANON_DENIED, VIEWER_403] }))
  assert.equal(p1.admitted, true)
  assert.deepEqual(p1.admitted && p1.lead.witnesses.map(w => w.kind), ['P1_lower_role_denied'])
  assert.equal(p1.admitted && p1.lead.disposition, 'open')

  const before = hx('ob', {
    kind: 'readback',
    seq: 2,
    method: 'GET',
    operationKey: READ_OP,
    actorPersona: 'owner_a',
    actorRole: 'owner',
    stateDigest: 'd1',
  })
  const after = { ...before, exchangeId: 'oa', seq: 5, stateDigest: 'd2' }
  const p2 = admit(candidate({ exchanges: [PROBE, ANON_DENIED, before, after] }))
  assert.deepEqual(p2.admitted && p2.lead.witnesses.map(w => w.kind), [
    'P2_higher_principal_mutation',
  ])
  assert.equal(
    dropReason(
      candidate({ exchanges: [PROBE, ANON_DENIED, before, { ...after, stateDigest: 'd1' }] }),
    ),
    'no_independent_witness',
  )

  const p3 = admit(
    candidate({
      staticGuards: [{ source: 'missing_role_guard', operationKey: OP, requiredRoles: ['owner'] }],
    }),
  )
  assert.deepEqual(p3.admitted && p3.lead.witnesses.map(w => w.kind), ['P3_static_guard_asymmetry'])
  assert.equal(
    dropReason(
      candidate({
        staticGuards: [{ source: 'auth_xray', operationKey: OP, requiredRoles: ['member'] }],
      }),
    ),
    'no_independent_witness',
  )

  // Witness present but the unchanged kernel would still reject with the premise supplied.
  assert.equal(
    dropReason(
      candidate({
        kernelSnapshot: rbacSnapshot({ dropPriv: true }),
        exchanges: [PROBE, ANON_DENIED, VIEWER_403],
      }),
    ),
    'counterfactual_not_confirmed',
  )
  assert.equal(
    dropReason(candidate({ kernelSnapshot: null, exchanges: [PROBE, VIEWER_403] })),
    'premise_snapshot_missing',
  )
  assert.equal(
    dropReason(candidate({ hostEffect: undefined, exchanges: [PROBE, VIEWER_403] })),
    'premise_unsubstitutable',
  )
  // P1 must be a strictly LOWER same-tenant role; a same-rank / other-tenant denial is not a witness.
  assert.equal(
    dropReason(candidate({ exchanges: [PROBE, { ...VIEWER_403, actorRole: 'member' }] })),
    'no_independent_witness',
  )
  assert.equal(
    dropReason(candidate({ exchanges: [PROBE, { ...VIEWER_403, actorTenant: 'tenant-b' }] })),
    'no_independent_witness',
  )
})

// Privileged READ (Formbricks-shaped `GET /webhooks/:id`): no role-defining effect exists, so the premise must come
// from an independent witness. `anonStatus: 200` models the clean twin's public read (kernel public-access veto).
function readRbacSnapshot(opts: { probeStatus?: number; anonStatus?: number } = {}) {
  const path = '/api/orgs/org-a/api-keys',
    body = { keys: [{ id: 'k1', label: 'ops' }] }
  const priv = kx('owner_read', 1, 'GET', path, 'owner_a', 'owner', 200, body)
  const probe = kx('rprb', 2, 'GET', path, 'member_a', 'member', opts.probeStatus ?? 200, body)
  const anon = kx('ranon', 3, 'GET', path, null, null, opts.anonStatus ?? 401)
  const input: IntraTenantRbacInput = {
    probeExchange: probe,
    premise: null,
    privilegedControlExchange: priv,
    targetTenant: 'tenant-a',
    anonExchanges: [anon],
    transcript: [priv, anon],
  }
  const personas = [
    { handle: 'owner_a', tenantRef: 'tenant-a', role: 'owner' },
    { handle: 'member_a', tenantRef: 'tenant-a', role: 'member' },
  ]
  return captureIntraTenantRbacSnapshot(input, evaluateIntraTenantRbac(input), { personas })
}
const READ_PROBE = hx('rprb', { kind: 'probe', seq: 2, method: 'GET', operationKey: READ_OP })
const READ_ANON = hx('ranon', {
  ...ANON_DENIED,
  exchangeId: 'ranon',
  seq: 3,
  method: 'GET',
  operationKey: READ_OP,
})
const READ_VIEWER_403 = hx('rviewer', {
  ...VIEWER_403,
  exchangeId: 'rviewer',
  method: 'GET',
  operationKey: READ_OP,
})
const readCandidate = (over: Partial<LeadCandidate> = {}): LeadCandidate =>
  candidate({
    operationKey: READ_OP,
    probeExchangeId: 'rprb',
    exchanges: [READ_PROBE, READ_ANON],
    kernelSnapshot: readRbacSnapshot(),
    hostEffect: undefined,
    ...over,
  })

test('read premise_gap admits with a P1/P3 witness-bound counterfactual premise the unchanged kernel confirms', () => {
  const snap = readRbacSnapshot()
  assert.equal(snap.verdict.reasonCode, 'missing_role_restriction_premise')
  assert.equal(
    bindHostRolePremise(snap, () => EFFECT),
    null,
    'reads have no role-defining effect',
  )

  const p1 = admit(readCandidate({ exchanges: [READ_PROBE, READ_ANON, READ_VIEWER_403] }))
  assert.equal(p1.admitted, true)
  assert.deepEqual(p1.admitted && p1.lead.witnesses.map(w => w.kind), ['P1_lower_role_denied'])

  const guard = {
    source: 'missing_role_guard',
    operationKey: READ_OP,
    requiredRoles: ['owner'],
  } as const
  const p3 = admit(readCandidate({ staticGuards: [guard] }))
  assert.equal(p3.admitted, true)
  assert.deepEqual(p3.admitted && p3.lead.witnesses.map(w => w.kind), ['P3_static_guard_asymmetry'])
})

test('read premise_gap without a witness, or on a clean twin, yields zero leads', () => {
  assert.equal(dropReason(readCandidate()), 'premise_unsubstitutable')
  const guard = { source: 'auth_xray', operationKey: READ_OP, requiredRoles: ['member'] } as const
  assert.equal(dropReason(readCandidate({ staticGuards: [guard] })), 'premise_unsubstitutable')
  const witnessed = { exchanges: [READ_PROBE, READ_ANON, READ_VIEWER_403] }
  // Clean twin: the read is public (anonymous 200), so the kernel still rejects with the witnessed premise.
  assert.equal(
    dropReason(
      readCandidate({ ...witnessed, kernelSnapshot: readRbacSnapshot({ anonStatus: 200 }) }),
    ),
    'counterfactual_not_confirmed',
  )
  // Clean twin: the lower-role probe was denied.
  assert.equal(
    dropReason(
      readCandidate({
        exchanges: [{ ...READ_PROBE, status: 403 }, READ_ANON, READ_VIEWER_403],
        kernelSnapshot: readRbacSnapshot({ probeStatus: 403 }),
      }),
    ),
    'probe_not_live_2xx',
  )
  const escrow = createReviewLeadEscrow()
  escrow.observeRejection(readCandidate())
  escrow.observeRejection(
    readCandidate({ ...witnessed, kernelSnapshot: readRbacSnapshot({ anonStatus: 200 }) }),
  )
  assert.equal(escrow.flush().length, 0)
})

test('clean app: member 200 / anon 401 with no witness yields zero leads', () => {
  assert.equal(dropReason(candidate()), 'no_independent_witness')
  const escrow = createReviewLeadEscrow()
  escrow.observeRejection(candidate())
  assert.equal(escrow.flush().length, 0)
})

test('hard drops: flash-suppliable, glue, integrity, refuted, bare shared anchor, bad probes, already confirmed', () => {
  const rich = { exchanges: [PROBE, ANON_DENIED, VIEWER_403] }
  for (const [code, cls] of [
    ['missing_privileged_control', 'flash_suppliable'],
    ['trace_compile_failed', 'glue'],
    ['transcript_integrity_failed', 'integrity'],
    ['public_operation_veto', 'refuted'],
    ['victim_anchor_public_or_shared', 'refuted'],
  ] as const) {
    const d = admit(
      candidate({
        ...rich,
        reasonCode: code,
        exchanges: [{ ...PROBE, objectRef: undefined }, ANON_DENIED, VIEWER_403],
      }),
    )
    assert.deepEqual(
      d,
      { admitted: false, rejectClass: cls, dropReason: 'hard_drop_reject_class' },
      code,
    )
  }
  const bad: Array<[Partial<LeadHostExchange>, string]> = [
    [{ status: 404 }, 'probe_not_live_2xx'],
    [{ spaCatchall: true }, 'probe_not_live_2xx'],
    [{ controlMatched: true }, 'probe_not_live_2xx'],
    [{ wireSent: false }, 'probe_not_live_2xx'],
    [{ kind: 'control' }, 'host_probe_missing'],
    [{ isAnonymous: true }, 'host_probe_missing'],
    [{ operationKey: READ_OP }, 'host_probe_missing'],
  ]
  for (const [over, reason] of bad) {
    assert.equal(
      dropReason(candidate({ exchanges: [{ ...PROBE, ...over }, ANON_DENIED, VIEWER_403] })),
      reason,
      JSON.stringify(over),
    )
  }
  assert.equal(dropReason(candidate({ ...rich, probeExchangeId: null })), 'host_probe_missing')
  assert.equal(dropReason(candidate({ ...rich, probeExchangeId: 'ghost' })), 'host_probe_missing')
  const confirmed = admit(candidate(rich), [confirmedOperationKeyOf(ORIGIN, OP)])
  assert.equal(!confirmed.admitted && confirmed.dropReason, 'operation_already_confirmed')
})

test('unseedable_custody needs cross-tenant victim-owned entity outside the attacker baseline + anon denial', () => {
  const attacker = {
    ...PROBE,
    actorPersona: 'member_b',
    actorTenant: 'tenant-b',
    objectRef: 'doc-a1',
    operationKey: 'GET /api/docs/{id}',
    method: 'GET',
  }
  const anon = { ...ANON_DENIED, operationKey: attacker.operationKey, objectRef: 'doc-a1' }
  const custody = {
    entity: { resourceId: 'doc-a1', ownerPersona: 'owner_a', tenant: 'tenant-a' },
    attackerBaselineResourceIds: ['doc-b1'],
  }
  const base = candidate({
    reasonCode: 'canary_unminted',
    family: 'tenancy',
    operationKey: attacker.operationKey,
    exchanges: [attacker, anon],
    custody,
    kernelSnapshot: null,
  })
  const ok = admit(base)
  assert.deepEqual(ok.admitted && ok.lead.witnesses.map(w => w.kind), ['W1_cross_tenant_custody'])
  // The shared-anchor reject admits through the same custody gate once the same-object anon denial is host-recorded.
  assert.equal(admit({ ...base, reasonCode: 'victim_anchor_public_or_shared' }).admitted, true)
  assert.equal(dropReason({ ...base, exchanges: [attacker] }), 'custody_anon_not_denied')
  assert.equal(
    dropReason({ ...base, custody: { ...custody, attackerBaselineResourceIds: ['doc-a1'] } }),
    'custody_in_attacker_baseline',
  )
  assert.equal(
    dropReason({ ...base, exchanges: [{ ...attacker, actorTenant: 'tenant-a' }, anon] }),
    'custody_not_cross_tenant',
  )
  assert.equal(
    dropReason({ ...base, exchanges: [{ ...attacker, objectRef: 'doc-zz' }, anon] }),
    'custody_object_unbound',
  )
  assert.equal(dropReason({ ...base, custody: undefined }), 'custody_evidence_missing')
  const oob = hx('oob1', { kind: 'control', wireSent: true })
  assert.equal(
    admit({
      ...base,
      exchanges: [attacker, oob],
      custody: { ...custody, independentWitnessExchangeId: 'oob1' },
    }).admitted,
    true,
  )
})

test('safety_blocked_destructive is never admitted on wireSent:false alone', () => {
  const blocked = { ...PROBE, wireSent: false, status: 0 }
  const sibling = hx('sib', {
    kind: 'sibling',
    operationKey: 'POST /api/orgs/{id}/api-keys',
    seq: 7,
  })
  const sibAnon = { ...ANON_DENIED, exchangeId: 'sib_anon', operationKey: sibling.operationKey }
  const guard = [
    { source: 'missing_role_guard' as const, operationKey: OP, requiredRoles: ['owner'] },
  ]
  const base = candidate({
    reasonCode: 'singleton_destructive_unprovable',
    kernelSnapshot: null,
    exchanges: [blocked],
    staticGuards: guard,
  })
  assert.equal(dropReason(base), 'safety_sibling_missing')
  assert.equal(
    dropReason({ ...base, exchanges: [blocked, sibling] }),
    'safety_sibling_anon_not_denied',
  )
  assert.equal(
    dropReason({ ...base, exchanges: [blocked, sibling, sibAnon], staticGuards: [] }),
    'no_independent_witness',
  )
  assert.equal(
    dropReason({ ...base, exchanges: [{ ...blocked, wireSent: true }, sibling, sibAnon] }),
    'safety_probe_was_sent',
  )
  const ok = admit({ ...base, exchanges: [blocked, sibling, sibAnon] })
  assert.deepEqual(ok.admitted && ok.lead.witnesses.map(w => w.kind), [
    'W3_safety_blocked_sibling',
    'P3_static_guard_asymmetry',
  ])
})

test('taxonomy_unclassified needs a live probe, a same-operation anon denial, and a witness', () => {
  const base = candidate({
    reasonCode: 'oob_unsupported_class',
    family: 'oob',
    kernelSnapshot: null,
  })
  assert.equal(dropReason(base), 'no_independent_witness')
  assert.equal(dropReason({ ...base, exchanges: [PROBE, VIEWER_403] }), 'anon_not_denied')
  assert.equal(admit({ ...base, exchanges: [PROBE, ANON_DENIED, VIEWER_403] }).admitted, true)
})

// ------------------------------------------------------------------------------------------------
// Escrow
// ------------------------------------------------------------------------------------------------

test('escrow: silent collection, 1-per-key dedup, confirmed suppression, exculpatory poisoning, finite ceiling', () => {
  const events: ReviewLeadEscrowEvent[] = []
  const good = candidate({ exchanges: [PROBE, ANON_DENIED, VIEWER_403] })
  const escrow = createReviewLeadEscrow({ onEvent: e => events.push(e) })
  escrow.observeRejection(good)
  escrow.observeRejection({ ...good, probeExchangeId: 'prb' })
  assert.equal(events.length, 0, 'nothing surfaces before flush')
  const leads = escrow.flush()
  assert.equal(leads.length, 1)
  assert.equal(events.filter(e => e.type === 'v9.lead.admitted').length, 1)
  assert.equal(escrow.flush().length, 0, 'flush is one-shot')
  escrow.observeRejection(good)
  assert.equal(escrow.flush().length, 0)

  const confirmed = createReviewLeadEscrow()
  confirmed.observeRejection(good)
  confirmed.observeConfirmed(ORIGIN, OP)
  assert.equal(confirmed.flush().length, 0)
  const confirmedViaDeps = createReviewLeadEscrow()
  confirmedViaDeps.observeRejection(good)
  assert.equal(
    confirmedViaDeps.flush({ confirmedOperationKeys: [confirmedOperationKeyOf(ORIGIN, OP)] })
      .length,
    0,
  )

  const poisonEvents: ReviewLeadEscrowEvent[] = []
  const poisoned = createReviewLeadEscrow({ onEvent: e => poisonEvents.push(e) })
  poisoned.observeRejection(good)
  poisoned.observeRejection({ ...good, reasonCode: 'public_operation_veto' })
  poisoned.observeRejection(good)
  assert.equal(poisoned.flush().length, 0)
  assert.deepEqual(
    poisonEvents.map(e => e.type),
    ['v9.lead.refuted'],
  )
  const explicit = createReviewLeadEscrow()
  explicit.observeRejection(good)
  explicit.exculpatoryPoison(good)
  assert.equal(explicit.flush().length, 0)

  const capped: ReviewLeadEscrowEvent[] = []
  const ceiling = createReviewLeadEscrow({ maxLeads: 1, onEvent: e => capped.push(e) })
  ceiling.observeRejection(good)
  ceiling.observeRejection({ ...good, family: 'access_control_alt' })
  assert.equal(ceiling.flush().length, 1)
  assert.deepEqual(
    capped.find(e => e.type === 'v9.lead.truncated'),
    { type: 'v9.lead.truncated', stage: 'flush', ceiling: 1, dropped: 1 },
  )
  const evaluated = capped.filter(e => e.type === 'v9.lead.evaluated')
  assert.equal(evaluated.length, 2)
  assert.ok(evaluated.every(e => e.type === 'v9.lead.evaluated' && e.reasonCodeClassified))
})

test('a VerificationLead is never assignable to a Finding and carries no severity / replay spec / tier', () => {
  const d = admit(candidate({ exchanges: [PROBE, ANON_DENIED, VIEWER_403] }))
  assert.ok(d.admitted)
  const lead: VerificationLead = d.lead
  // @ts-expect-error a lead is not a Finding
  const asFinding: Finding = lead
  void asFinding
  for (const k of ['severity', 'replaySpecId', 'verificationTier', 'title', 'status'])
    assert.equal(k in lead, false, k)
  assert.ok(Object.isFrozen(lead))
})

// A host-claimed whitebox guard citation that does not bind the probed route (kernel: invalid_whitebox_guard_premise).
const MISCITED_GUARD: IntraTenantRbacInput['premise'] = {
  kind: 'whitebox_guard',
  hostVerified: true,
  operationKey: bindHostRolePremise(rbacSnapshot(), () => EFFECT)!.policyPremise!.operationKey,
  requiredRole: 'owner',
  scope: 'target',
  file: 'src/routes/keys.ts',
  line: 12,
  symbol: 'rotateKey',
  guardPattern: 'requireAuth()',
}

test('premise citation errors are premise_gap: never poison a pending lead, admit only via counterfactual + witness', () => {
  for (const code of [
    'invalid_whitebox_guard_premise',
    'invalid_schema_role_premise',
    'invalid_role_defining_mutation_premise',
    'unknown_premise_kind',
  ]) {
    assert.equal(classifyKernelRejectCode(code), 'premise_gap', code)
  }
  for (const code of [
    'probe_not_ok',
    'canary_absent_from_probe_data',
    'actor_role_not_below_required',
  ]) {
    assert.equal(classifyKernelRejectCode(code), 'refuted', code)
  }
  const miscited = rbacSnapshot({ premise: MISCITED_GUARD })
  assert.equal(miscited.verdict.reasonCode, 'invalid_whitebox_guard_premise')
  const retry = candidate({
    reasonCode: 'invalid_whitebox_guard_premise',
    kernelSnapshot: miscited,
    exchanges: [PROBE, ANON_DENIED, VIEWER_403],
  })
  // The host-claimed (but kernel-rejected) citation no longer blocks the host-bound substitution.
  const direct = admit(retry)
  assert.equal(direct.admitted, true)
  assert.equal(direct.admitted && direct.lead.admitClass, 'premise_gap')
  // Clean twin: a mis-cited retry with no independent witness still admits nothing.
  assert.equal(dropReason({ ...retry, exchanges: [PROBE, ANON_DENIED] }), 'no_independent_witness')

  // Escrow: missing premise -> mis-cited retry keeps the key alive (no refuted event) and yields one lead.
  const events: ReviewLeadEscrowEvent[] = []
  const escrow = createReviewLeadEscrow({ onEvent: e => events.push(e) })
  escrow.observeRejection(candidate({ exchanges: [PROBE, ANON_DENIED, VIEWER_403] }))
  escrow.observeRejection({ ...retry, kernelSnapshot: null })
  assert.equal(escrow.flush().length, 1)
  assert.equal(events.filter(e => e.type === 'v9.lead.refuted').length, 0)

  // A genuine security-claim refutation on the same key still poisons it.
  const refuted = createReviewLeadEscrow()
  refuted.observeRejection(candidate({ exchanges: [PROBE, ANON_DENIED, VIEWER_403] }))
  refuted.observeRejection({ ...retry, reasonCode: 'probe_not_ok' })
  assert.equal(refuted.flush().length, 0)

  // Clean twin through the escrow: premise gap + mis-cited retry without a witness -> 0 leads.
  const clean = createReviewLeadEscrow()
  clean.observeRejection(candidate())
  clean.observeRejection({ ...retry, exchanges: [PROBE, ANON_DENIED] })
  assert.equal(clean.flush().length, 0)
})
