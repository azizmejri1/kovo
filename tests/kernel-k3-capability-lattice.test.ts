// @kernel
/**
 * Recall v11 Move 4a — K3 Observed Capability Lattice behavioral suite.
 *
 * Facts are produced by the real `buildEvidenceFactGraph` builder; principals use opaque IDs only, so any
 * confirmation here is driven by observed capability evidence (zero lexical role-name heuristics).
 * Pure behavioral suite: zero source-text reads.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { buildEvidenceFactGraph, type RawFactExchangeInput } from '../src/server/kernel/fact-graph/index.ts'
import {
  assessCapabilityDominance, buildCapabilityLattice, evaluateSuperiorTargetMutation, type CapabilityFact,
} from '../src/server/kernel/support/capability-lattice.ts'
import * as rbacSeam from '../src/server/kernel/oracles/intra-tenant-rbac-helpers.ts'

const ORIGIN = 'https://app.example.test'
const T1 = 'tenant-a', T2 = 'tenant-b'
const OK_BODY = { project: { id: 'p7', name: 'Roadmap', budget: 1200 } }
const DENY_BODY = { error: 'forbidden' }

type Arm = Partial<RawFactExchangeInput> & { readonly replayVerified?: boolean }
let nextSeq = 0
function ex(actor: string, tenant: string, method: string, path: string, status: number, responseJson: unknown, extra: Arm = {}): RawFactExchangeInput {
  nextSeq += 1
  return {
    exchangeId: `ex-${nextSeq}`, seq: nextSeq, origin: ORIGIN, method, pathAndQuery: path, actorPersona: actor, tenant,
    status, responseJson, requestHeaders: { authorization: `Bearer tok-${actor}` }, ...extra,
  }
}
function facts(raws: readonly RawFactExchangeInput[], replay: Readonly<Record<string, boolean>> = {}): CapabilityFact[] {
  const g = buildEvidenceFactGraph({ exchanges: raws })
  return g.exchanges.map(f => (f.exchangeId in replay ? { ...f, replayVerified: replay[f.exchangeId] } : f))
}
const okGet = (actor: string, tenant: string, path: string) => ex(actor, tenant, 'GET', path, 200, OK_BODY)
const deny = (actor: string, tenant: string, path: string, status = 403) => ex(actor, tenant, 'GET', path, status, DENY_BODY)
const dominates = (fs: readonly CapabilityFact[], tenant: string, inferior: string, superior: string): boolean =>
  assessCapabilityDominance(buildCapabilityLattice(fs), tenant, inferior, superior)

// ---- True positives -------------------------------------------------------------------------------------------

test('K3 TP: randomized opaque principal IDs are ordered purely by observed capability (r_7f3a ≺ r_9b2c)', () => {
  const fs = facts([
    okGet('r_9b2c', T1, '/api/projects/p7'), okGet('r_7f3a', T1, '/api/projects/p7'),
    okGet('r_9b2c', T1, '/api/projects/p7/settings'), deny('r_7f3a', T1, '/api/projects/p7/settings'),
  ])
  assert.equal(dominates(fs, T1, 'r_7f3a', 'r_9b2c'), true)
  assert.equal(dominates(fs, T1, 'r_9b2c', 'r_7f3a'), false, 'dominance is strict and antisymmetric')
  // Lexically "privileged-looking" names carry zero weight: swapping names swaps nothing but labels.
  const swapped = facts([okGet('viewer', T1, '/api/projects/p7/settings'), deny('owner', T1, '/api/projects/p7/settings')])
  assert.equal(dominates(swapped, T1, 'owner', 'viewer'), true)
  assert.equal(dominates(swapped, T1, 'viewer', 'owner'), false)
})

test('K3 TP: pre_mfa ≺ post_mfa step-up dominance through the same observed-evidence rule (REST 401 and GraphQL FORBIDDEN)', () => {
  const rest = facts([
    okGet('u1~post_mfa', T1, '/api/billing/export'), deny('u1~pre_mfa', T1, '/api/billing/export', 401),
    okGet('u1~pre_mfa', T1, '/api/profile'), okGet('u1~post_mfa', T1, '/api/profile'),
  ])
  assert.equal(dominates(rest, T1, 'u1~pre_mfa', 'u1~post_mfa'), true)
  assert.equal(dominates(rest, T1, 'u1~post_mfa', 'u1~pre_mfa'), false)
  const gqlReq = { query: 'query Billing { billingExport { id total } }' }
  const gql = facts([
    ex('s_post', T1, 'POST', '/graphql', 200, { data: { billingExport: { id: 'b1', total: 42 } } }, { requestJson: gqlReq }),
    ex('s_pre', T1, 'POST', '/graphql', 200, { data: { billingExport: null }, errors: [{ message: 'x', extensions: { code: 'FORBIDDEN' } }] },
      { requestJson: gqlReq }),
  ])
  assert.equal(dominates(gql, T1, 's_pre', 's_post'), true)
})

test('K3 TP: transitive closure a ≺ b ≺ c => a ≺ c (a and c never observed on a shared operation)', () => {
  const fs = facts([
    okGet('p_b', T1, '/api/op1'), deny('p_a', T1, '/api/op1'),
    okGet('p_c', T1, '/api/op2'), deny('p_b', T1, '/api/op2'),
  ])
  assert.equal(dominates(fs, T1, 'p_a', 'p_b'), true)
  assert.equal(dominates(fs, T1, 'p_b', 'p_c'), true)
  assert.equal(dominates(fs, T1, 'p_a', 'p_c'), true)
  assert.equal(dominates(fs, T1, 'p_c', 'p_a'), false)
})

function demotionScenario(opts: { actor?: string; target?: string; afterStatus?: number; witness?: boolean } = {}) {
  const actor = opts.actor ?? 'r_7f3a', target = opts.target ?? 'r_9b2c'
  const before = okGet(target, T1, '/api/org/settings')
  const witness = opts.witness === false ? [] : [deny(actor, T1, '/api/org/settings')]
  const mutation = ex(actor, T1, 'PATCH', `/api/org/members/${target}`, 200, { ok: true, member: { id: target } }, { requestJson: { level: 'x1' } })
  const after = opts.afterStatus === 200 ? okGet(target, T1, '/api/org/settings') : deny(target, T1, '/api/org/settings', opts.afterStatus ?? 403)
  const raws = [before, ...witness, mutation, after]
  return { raws, input: { actor, target, mutationExchangeId: mutation.exchangeId, beforeExchangeId: before.exchangeId, afterExchangeId: after.exchangeId } }
}

test('K3 TP: owner-demotion by a strictly inferior actor is confirmed via before/after capability readback', () => {
  const { raws, input } = demotionScenario()
  const v = evaluateSuperiorTargetMutation({ ...input, facts: facts(raws) })
  assert.deepEqual(v, { ok: true, reasonCode: 'inferior_actor_revoked_superior_capability' })
  // The RBAC helper seam re-exports the identical primitives.
  assert.equal(rbacSeam.evaluateSuperiorTargetMutation, evaluateSuperiorTargetMutation)
  assert.equal(rbacSeam.assessCapabilityDominance, assessCapabilityDominance)
  assert.equal(rbacSeam.buildCapabilityLattice, buildCapabilityLattice)
})

// ---- Adversarial FP bypasses (all MUST fail closed) ----------------------------------------------------------

test('K3 FP(a): 400/404/422/5xx and GraphQL validation errors are never denials', () => {
  for (const status of [400, 404, 409, 422, 500, 503]) {
    const fs = facts([okGet('q', T1, '/api/projects/p7/settings'), deny('p', T1, '/api/projects/p7/settings', status)])
    assert.equal(dominates(fs, T1, 'p', 'q'), false, `status ${status} must not count as a denial`)
  }
  const gqlReq = { query: 'mutation Rename { rename(id: "p7", name: "") { id } }' }
  const gql = facts([
    ex('q', T1, 'POST', '/graphql', 200, { data: { rename: { id: 'p7', name: 'n' } } }, { requestJson: gqlReq }),
    ex('p', T1, 'POST', '/graphql', 200, { data: { rename: null }, errors: [{ message: 'bad', extensions: { code: 'BAD_USER_INPUT' } }] },
      { requestJson: gqlReq }),
    ex('p', T1, 'POST', '/graphql', 200, {
      data: { rename: null },
      errors: [{ message: 'no', extensions: { code: 'FORBIDDEN' } }, { message: 'bad', extensions: { code: 'GRAPHQL_VALIDATION_FAILED' } }],
    }, { requestJson: gqlReq }),
  ])
  assert.equal(dominates(gql, T1, 'p', 'q'), false, 'mixed authz + validation GraphQL errors fail closed')
  const demo = demotionScenario({ afterStatus: 422 })
  assert.equal(evaluateSuperiorTargetMutation({ ...demo.input, facts: facts(demo.raws) }).ok, false)
})

test('K3 FP(b): flaky / non-replay-stable denials never produce an edge', () => {
  const flaky = facts([
    okGet('q', T1, '/api/projects/p7/settings'), deny('p', T1, '/api/projects/p7/settings'), okGet('p', T1, '/api/projects/p7/settings'),
  ])
  assert.equal(dominates(flaky, T1, 'p', 'q'), false, 'p also succeeded once on the exact witness op')
  const raws = [okGet('q', T1, '/api/projects/p7/settings'), deny('p', T1, '/api/projects/p7/settings')]
  assert.equal(dominates(facts(raws, { [raws[1]!.exchangeId]: false }), T1, 'p', 'q'), false, 'replay disagreement poisons the cell')
  assert.equal(dominates(facts(raws, { [raws[1]!.exchangeId]: true }), T1, 'p', 'q'), true, 'replay-verified twin still confirms')
  const qFlaky = facts([...raws, deny('q', T1, '/api/projects/p7/settings')])
  assert.equal(dominates(qFlaky, T1, 'p', 'q'), false, 'superior also denied on the witness op: not stable')
})

test('K3 FP(c): cross-tenant-only denials never order principals', () => {
  const fs = facts([okGet('q', T2, '/api/projects/p7/settings'), deny('p', T1, '/api/projects/p7/settings')])
  assert.equal(dominates(fs, T1, 'p', 'q'), false)
  assert.equal(dominates(fs, T2, 'p', 'q'), false)
  const sameTenant = facts([okGet('q', T1, '/api/projects/p7/settings'), deny('p', T1, '/api/projects/p7/settings')])
  assert.equal(dominates(sameTenant, T2, 'p', 'q'), false, 'an edge proven in T1 never answers a T2 query')
  const otherTarget = facts([okGet('q', T1, '/api/projects/p7/settings'), deny('p', T1, '/api/projects/p8/settings')])
  assert.equal(dominates(otherTarget, T1, 'p', 'q'), false, 'different concrete target is not ONF-identical')
})

test('K3 FP(d): self-leave / self-demotion is rejected even with lattice evidence', () => {
  const { raws, input } = demotionScenario({ actor: 'r_9b2c', target: 'r_9b2c', witness: false })
  const v = evaluateSuperiorTargetMutation({ ...input, facts: facts(raws) })
  assert.deepEqual(v, { ok: false, rejectedBy: 'self_target_mutation', failedStage: 'principal_binding' })
  const cased = evaluateSuperiorTargetMutation({ ...input, actor: ' R_9B2C ', facts: facts(raws) })
  assert.equal(cased.ok, false)
  const demo = demotionScenario()
  const sameSubject = evaluateSuperiorTargetMutation({ ...demo.input, facts: facts(demo.raws), actorSubjectId: 'u-1', targetSubjectId: 'U-1' })
  assert.deepEqual(sameSubject, { ok: false, rejectedBy: 'self_target_mutation', failedStage: 'principal_binding' })
})

test('K3 FP(e): incomparable partial-order principals (p has op1, q has op2) dominate neither way', () => {
  const fs = facts([
    okGet('p', T1, '/api/op1'), deny('q', T1, '/api/op1'),
    okGet('q', T1, '/api/op2'), deny('p', T1, '/api/op2'),
  ])
  assert.equal(dominates(fs, T1, 'p', 'q'), false)
  assert.equal(dominates(fs, T1, 'q', 'p'), false)
})

test('K3 FP(f): cycles and transitive contradictions fail closed', () => {
  const cycle = facts([
    okGet('b', T1, '/api/op1'), deny('a', T1, '/api/op1'),
    okGet('c', T1, '/api/op2'), deny('b', T1, '/api/op2'),
    okGet('a', T1, '/api/op3'), deny('c', T1, '/api/op3'),
  ])
  for (const [x, y] of [['a', 'b'], ['b', 'c'], ['c', 'a'], ['a', 'c'], ['b', 'a'], ['c', 'b']] as const) {
    assert.equal(dominates(cycle, T1, x, y), false, `${x} ≺ ${y} must not survive a cycle`)
  }
  const contra = facts([
    okGet('b', T1, '/api/op1'), deny('a', T1, '/api/op1'),
    okGet('c', T1, '/api/op2'), deny('b', T1, '/api/op2'),
    okGet('a', T1, '/api/op4'), ex('c', T1, 'GET', '/api/op4', 401, DENY_BODY),
  ])
  assert.equal(dominates(contra, T1, 'a', 'c'), false, 'inferred a ≺ c contradicted by a direct counter cell')
  // A contradicted edge (a ≺ b witnessed on op1, but a succeeded where b was denied on an unstable op5 cell) must
  // not seed transitive inference through b.
  const tainted = facts([
    okGet('b', T1, '/api/op1'), deny('a', T1, '/api/op1'),
    okGet('c', T1, '/api/op2'), deny('b', T1, '/api/op2'),
    okGet('a', T1, '/api/op5'), deny('a', T1, '/api/op5'), deny('b', T1, '/api/op5'),
  ])
  assert.equal(dominates(tainted, T1, 'b', 'c'), true, 'untainted edge survives')
  assert.equal(dominates(tainted, T1, 'a', 'b'), false)
  assert.equal(dominates(tainted, T1, 'a', 'c'), false, 'no transitive inference through a contradicted edge')
})

test('K3 FP(g): demotion by a non-inferior actor, or with only post-mutation evidence, is rejected', () => {
  const peer = demotionScenario({ witness: false })
  assert.deepEqual(evaluateSuperiorTargetMutation({ ...peer.input, facts: facts(peer.raws) }),
    { ok: false, rejectedBy: 'actor_not_strictly_inferior', failedStage: 'capability_lattice' })
  const pre = [okGet('r_7f3a', T1, '/api/admin/audit'), deny('r_9b2c', T1, '/api/admin/audit')]
  const sup = demotionScenario()
  const fs = facts([...pre, ...sup.raws])
  assert.equal(evaluateSuperiorTargetMutation({ ...sup.input, facts: fs }).ok, false, 'incomparable actor/target fails closed')
})

test('K3 FP(h): demotion readback must be target-specific and stay revoked', () => {
  const restored = demotionScenario()
  const later = okGet(restored.input.target, T1, '/api/org/settings')
  assert.deepEqual(evaluateSuperiorTargetMutation({ ...restored.input, facts: facts([...restored.raws, later]) }),
    { ok: false, rejectedBy: 'target_access_restored', failedStage: 'capability_readback' })
  const third = [okGet('r_x', T1, '/api/org/settings')]
  const global = demotionScenario()
  const fs = facts([...third, ...global.raws, deny('r_x', T1, '/api/org/settings')])
  assert.deepEqual(evaluateSuperiorTargetMutation({ ...global.input, facts: fs }),
    { ok: false, rejectedBy: 'revocation_not_target_specific', failedStage: 'capability_readback' })
  const noRevoke = demotionScenario({ afterStatus: 200 })
  assert.equal(evaluateSuperiorTargetMutation({ ...noRevoke.input, facts: facts(noRevoke.raws) }).ok, false)
})

test('K3 determinism: lattice verdicts are independent of fact order', () => {
  const raws = [
    okGet('p_b', T1, '/api/op1'), deny('p_a', T1, '/api/op1'), okGet('p_c', T1, '/api/op2'), deny('p_b', T1, '/api/op2'),
    okGet('p_d', T1, '/api/op3'), deny('p_c', T1, '/api/op3'),
  ]
  const fwd = facts(raws), rev = [...fwd].reverse()
  for (const [x, y] of [['p_a', 'p_d'], ['p_b', 'p_d'], ['p_d', 'p_a']] as const) {
    assert.equal(dominates(fwd, T1, x, y), dominates(rev, T1, x, y))
  }
  assert.equal(dominates(fwd, T1, 'p_a', 'p_d'), true)
})

// ---- v11-m4a-k3 independent post-merge review (claude-opus-5-5): rejecting bypass-variant pins -----------------

const OPUS_READ = '/api/org/settings'
/** Witness (q ok / p denied on an owner-only op), then before-readback, optional window, mutation, after-readback. */
function opusScenario(o: { pre?: readonly RawFactExchangeInput[]; window?: readonly RawFactExchangeInput[]; mutation?: RawFactExchangeInput } = {}) {
  const pre = o.pre ?? [okGet('q', T1, '/api/admin/audit'), deny('p', T1, '/api/admin/audit')]
  const before = okGet('q', T1, OPUS_READ)
  const mutation = o.mutation ?? ex('p', T1, 'PATCH', '/api/org/members/q', 200, { ok: true, member: { id: 'q' } }, { requestJson: { level: 'x1' } })
  const after = deny('q', T1, OPUS_READ)
  const raws = [...pre, before, ...(o.window ?? []), mutation, after].map((r, i) => ({ ...r, seq: i + 1 }))
  return { facts: facts(raws), actor: 'p', target: 'q', mutationExchangeId: mutation.exchangeId, beforeExchangeId: before.exchangeId,
    afterExchangeId: after.exchangeId }
}
const verdict = (o: Parameters<typeof opusScenario>[0]) => evaluateSuperiorTargetMutation(opusScenario(o))

test('K3 opus-review TP control: target-bound demotion with a clean window still confirms', () => {
  assert.deepEqual(verdict({}), { ok: true, reasonCode: 'inferior_actor_revoked_superior_capability' })
})

test('K3 opus-review FP: request VALUES are part of the witness cell (body, GraphQL variables, form bodies)', () => {
  const body = [ex('q', T1, 'POST', '/api/export', 200, OK_BODY, { requestJson: { projectId: 'a1' } }),
    ex('p', T1, 'POST', '/api/export', 403, DENY_BODY, { requestJson: { projectId: 'b9' } })]
  assert.equal(dominates(facts(body), T1, 'p', 'q'), false, 'denial on a different object id is not a capability gap')
  assert.deepEqual(verdict({ pre: body }), { ok: false, rejectedBy: 'actor_not_strictly_inferior', failedStage: 'capability_lattice' })
  const q = 'query($id: ID!) { project(id: $id) { id name } }'
  const gql = facts([
    ex('q', T1, 'POST', '/graphql', 200, { data: { project: { id: 'a1', name: 'n' } } }, { requestJson: { query: q, variables: { id: 'a1' } } }),
    ex('p', T1, 'POST', '/graphql', 200, { data: { project: null }, errors: [{ message: 'x', extensions: { code: 'FORBIDDEN' } }] },
      { requestJson: { query: q, variables: { id: 'b9' } } }),
  ])
  assert.equal(dominates(gql, T1, 'p', 'q'), false, 'GraphQL variables are part of the cell')
  const formHdr = (who: string) => ({ authorization: `Bearer tok-${who}`, 'content-type': 'application/x-www-form-urlencoded' })
  const form = facts([
    ex('q', T1, 'POST', '/api/export', 200, OK_BODY, { requestBody: 'projectId=a1', requestHeaders: formHdr('q') }),
    ex('p', T1, 'POST', '/api/export', 403, DENY_BODY, { requestBody: 'projectId=b9', requestHeaders: formHdr('p') }),
  ])
  assert.equal(dominates(form, T1, 'p', 'q'), false, 'non-JSON bodies are part of the cell')
  const same = facts([ex('q', T1, 'POST', '/api/export', 200, OK_BODY, { requestJson: { projectId: 'a1' } }),
    ex('p', T1, 'POST', '/api/export', 403, DENY_BODY, { requestJson: { projectId: 'a1' } })])
  assert.equal(dominates(same, T1, 'p', 'q'), true, 'byte-identical request still witnesses')
})

test('K3 opus-review FP: escaped query delimiters never collide into one cell', () => {
  const amp = facts([okGet('q', T1, '/api/r?a=x&b=y'), deny('p', T1, '/api/r?a=x%26b%3Dy')])
  assert.equal(dominates(amp, T1, 'p', 'q'), false)
  const eq = facts([okGet('q', T1, '/api/r?a%3Db=c'), deny('p', T1, '/api/r?a=b%3Dc')])
  assert.equal(dominates(eq, T1, 'p', 'q'), false)
})

test('K3 opus-review FP: object-level ACL (p succeeds on a sibling object of the same operation) is not role dominance', () => {
  const pre = [okGet('p', T1, '/api/projects/8812/report'), okGet('q', T1, '/api/projects/9913/report'), deny('p', T1, '/api/projects/9913/report')]
  assert.equal(dominates(facts(pre), T1, 'p', 'q'), false)
  assert.deepEqual(verdict({ pre }), { ok: false, rejectedBy: 'actor_not_strictly_inferior', failedStage: 'capability_lattice' })
})

test('K3 opus-review FP: the mutation must name the target subject', () => {
  const mutation = ex('p', T1, 'PATCH', '/api/features', 200, { ok: true, features: { x: false } }, { requestJson: { settingsEnabled: false } })
  assert.deepEqual(verdict({ mutation }), { ok: false, rejectedBy: 'mutation_not_target_bound', failedStage: 'mutation' })
  const bodyBound = ex('p', T1, 'POST', '/api/org/seats', 200, { ok: true, seat: { id: 's1' } }, { requestJson: { member: 'Q', level: 'x1' } })
  assert.equal(verdict({ mutation: bodyBound }).ok, true, 'subject named in a request leaf (case-folded) binds')
})

test('K3 opus-review FP: any other state change between the readbacks fails closed', () => {
  const window = [ex('o', T1, 'PATCH', '/api/org/members/q', 200, { ok: true, member: { id: 'q' } }, { requestJson: { level: 'x0' } })]
  assert.deepEqual(verdict({ window }), { ok: false, rejectedBy: 'intervening_mutation', failedStage: 'capability_readback' })
  const err = [ex('o', T2, 'POST', '/api/other', 500, { error: 'x' }, { requestJson: { a: 1 } })]
  assert.deepEqual(verdict({ window: err }), { ok: false, rejectedBy: 'intervening_mutation', failedStage: 'capability_readback' },
    '5xx writes (any tenant) may have applied')
  const rejected = [ex('o', T1, 'POST', '/api/other', 403, DENY_BODY, { requestJson: { a: 1 } })]
  assert.equal(verdict({ window: rejected }).ok, true, 'a cleanly rejected write is not a state change')
})

test('K3 opus-review FP: dominance evidence predating a privilege change to either principal is stale', () => {
  const promote = ex('o', T1, 'PATCH', '/api/org/members/p', 200, { ok: true, member: { id: 'p' } }, { requestJson: { level: 'x2' } })
  const pre = [okGet('q', T1, '/api/admin/audit'), deny('p', T1, '/api/admin/audit'), promote]
  assert.deepEqual(verdict({ pre }), { ok: false, rejectedBy: 'actor_not_strictly_inferior', failedStage: 'capability_lattice' })
})

test('K3 opus-review FP: a readback on the mutated resource (or its subtree) is not a principal capability drop', () => {
  const raws = [okGet('q', T1, '/api/admin/audit'), deny('p', T1, '/api/admin/audit'), okGet('q', T1, '/api/org/settings/q'),
    ex('p', T1, 'DELETE', '/api/org/settings/q', 200, { ok: true, deleted: { id: 'q' } }), deny('q', T1, '/api/org/settings/q')]
  const fs = facts(raws.map((r, i) => ({ ...r, seq: i + 1 })))
  const v = evaluateSuperiorTargetMutation({ facts: fs, actor: 'p', target: 'q', mutationExchangeId: raws[3]!.exchangeId,
    beforeExchangeId: raws[2]!.exchangeId, afterExchangeId: raws[4]!.exchangeId })
  assert.deepEqual(v, { ok: false, rejectedBy: 'readback_resource_mutated', failedStage: 'readback_binding' })
})

test('K3 opus-review FP: before/after readbacks must be byte-identical requests (no loose path folding)', () => {
  const base = opusScenario({})
  const raws = [okGet('q', T1, '/api/admin/audit'), deny('p', T1, '/api/admin/audit'), okGet('q', T1, '/api/org/settings'),
    ex('p', T1, 'PATCH', '/api/org/members/q', 200, { ok: true, member: { id: 'q' } }, { requestJson: { level: 'x1' } }),
    deny('q', T1, '/api/org/./settings/')]
  const fs = facts(raws.map((r, i) => ({ ...r, seq: i + 1 })))
  assert.equal(evaluateSuperiorTargetMutation({ ...base, facts: fs, mutationExchangeId: raws[3]!.exchangeId, beforeExchangeId: raws[2]!.exchangeId,
    afterExchangeId: raws[4]!.exchangeId }).ok, false)
})
