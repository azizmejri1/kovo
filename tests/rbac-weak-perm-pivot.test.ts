/**
 * W7-P1 weak-permission premise basis + RBAC hunter pivot (control vs. variant).
 *
 * `PolicyOperationIndex.weakPermOnly` marks restricted operations bound ONLY by a weak (role-less) permission guard, which
 * carry no kernel-bindable role premise (`op_guarded_unbindable`); the RBAC settlement keeps its `premise_gap` follow-up
 * verdict and only adds `premiseBasis: weak_perm_only`; the run-scoped pivot memo
 * refuses a REPEAT RBAC attempt on such an operation pre-kernel (`verify_finding_args`, never settled), while the first attempt,
 * other operations, other oracles and other reject codes always pass through.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { extractPolicyModel } from '../src/server/discovery/audit/policy-model-extractor.ts'
import { createWeakPermPivot } from '../src/server/engine/rbac-weak-perm-pivot.ts'
import { settleVerifyFindingRejection } from '../src/server/engine/verify-reject-leads.ts'
import type { RecordedRequestExchange } from '../src/server/verify/compiler/trace-proof-compiler-types.ts'
import {
  buildPolicyOperationIndex,
  classifyExchangePremiseCoverage,
  type PolicyOperationIndex,
} from '../src/server/verify/inline/role-premise-coverage.ts'
import type { PolicyRolePremiseInput } from '../src/server/verify/inline/role-premise-projection.ts'

const ORIGIN = 'https://app.example.test'
const HDRS = { 'content-type': 'application/json' }
const RBAC = 'intra_tenant_rbac_bfla'
const MISSING = 'missing_role_restriction_premise'

const rest = (id: string, method: string, pathAndQuery: string): RecordedRequestExchange => ({
  exchangeId: id,
  origin: ORIGIN,
  method,
  pathAndQuery,
  persona: 'org_a_member',
  requestHeaders: HDRS,
  status: 200,
  timestampMs: 1,
})
const gql = (id: string, op: string): RecordedRequestExchange => ({
  ...rest(id, 'POST', '/api/gql'),
  requestBody: JSON.stringify({
    query: `mutation ${op} { ${op}(id: "n1") { id } }`,
    operationName: op,
  }),
})

/** A kernel-bindable target guard premise (privileged role named in the handler's own guard evidence). */
const premise = (operationHint: string): PolicyRolePremiseInput => ({
  kind: 'whitebox_guard_premise',
  resource: 'ProjectsController',
  operationHint,
  requiredRoles: ['admin'],
  file: 'src/projects.controller.ts',
  line: 12,
  evidenceSummary: 'requireRole(admin)',
})

const MODEL = {
  rolePremises: [
    premise('DELETE /api/projects/:id'),
    premise('POST /graphql#gql:mutation:deleteOneGroup'),
    premise('POST /api/projects/:id/transfer'),
  ],
  guardLevelLeads: [
    { routeHint: 'GET /api/projects/:id/report', guardStrengthTier: 'authn_only' },
    { routeHint: 'POST /api/projects/:id/archive', guardStrengthTier: 'weak_perm' },
    { routeHint: 'POST /graphql#gql:mutation:createItem', guardStrengthTier: 'weak_perm' },
    // A weak lead that is also a role-premise operation is never weak-only (any role premise wins).
    { routeHint: 'POST /api/projects/:id/transfer', guardStrengthTier: 'weak_perm' },
  ],
}
const INDEX = buildPolicyOperationIndex(MODEL)

test('index: weakPermOnly lists weak-tier keys that carry no role premise; they are guarded but unbindable', () => {
  assert.deepEqual(INDEX.weakPermOnly, [
    'POST /api/projects/:id/archive',
    'POST /graphql#gql:mutation:createItem',
  ])
  assert.deepEqual(INDEX.unguarded, ['GET /api/projects/:id/report'])
  for (const k of MODEL.rolePremises.map(p => p.operationHint))
    assert.ok(INDEX.guarded.includes(k), k)
  assert.equal(INDEX.guarded.length, 3)
  assert.deepEqual(INDEX.guardedUnbindable, INDEX.weakPermOnly)
  // Control: no model / no weak lead -> no weakPermOnly key at all.
  assert.deepEqual(buildPolicyOperationIndex(null), { guarded: [], unguarded: [] })
  assert.equal(
    'weakPermOnly' in buildPolicyOperationIndex({ ...MODEL, guardLevelLeads: [] }),
    false,
  )
})

test('coverage: weak-only binding is op_guarded_unbindable; any bindable role premise wins; unguarded / unbound stay', () => {
  const cov = (ex: RecordedRequestExchange, index: PolicyOperationIndex | null = INDEX) =>
    classifyExchangePremiseCoverage(ex, index)
  assert.equal(cov(rest('a', 'POST', '/api/projects/4021/archive')), 'op_guarded_unbindable')
  assert.equal(cov(rest('b', 'DELETE', '/api/projects/4021')), 'op_guarded')
  assert.equal(cov(rest('c', 'POST', '/api/projects/4021/transfer')), 'op_guarded')
  assert.equal(cov(gql('d', 'createItem')), 'op_guarded_unbindable')
  assert.equal(cov(gql('e', 'deleteOneGroup')), 'op_guarded')
  assert.equal(cov(rest('f', 'GET', '/api/projects/4021/report')), 'op_unguarded')
  assert.equal(cov(rest('g', 'GET', '/api/settings')), 'op_unbound')
  assert.equal(cov(gql('h', 'assignRoleToMember')), 'op_unbound')
  assert.equal(cov(rest('i', 'POST', '/api/projects/4021/archive'), null), 'op_unbound')
  // Variant: an ANY-method premise on the weak key's template binds the probe -> op_guarded (fail-closed).
  const anyPremised = buildPolicyOperationIndex({
    ...MODEL,
    rolePremises: [...MODEL.rolePremises, premise('ANY /api/projects/:id/archive')],
  })
  assert.equal(cov(rest('j', 'POST', '/api/projects/4021/archive'), anyPremised), 'op_guarded')
})

function settle(
  ex: RecordedRequestExchange,
  code = MISSING,
  oracle = RBAC,
  rejectedBy = `kernel:${oracle}`,
) {
  const reports: unknown[] = []
  let taps = 0
  const settled = settleVerifyFindingRejection(
    { report: r => void reports.push(r) },
    { observe: () => void (taps += 1) } as unknown as Parameters<
      typeof settleVerifyFindingRejection
    >[1],
    { oracle, terminalExchangeId: ex.exchangeId },
    { verified: false, mode: 'A', failureCode: code, rejectedBy },
    [ex.exchangeId],
    [ex],
    INDEX,
  )
  return { settled, reports, taps }
}

test('settlement: weak-only RBAC premise miss keeps premise_gap / needs_follow_up and only adds premiseBasis', () => {
  const weak = settle(rest('hx_w', 'POST', '/api/projects/4021/archive'))
  assert.deepEqual(
    [
      weak.settled?.reason,
      weak.settled?.rejectClass,
      weak.settled?.premiseCoverage,
      weak.settled?.premiseBasis,
    ],
    [MISSING, 'premise_gap', 'op_guarded_unbindable', 'weak_perm_only'],
  )
  assert.equal((weak.reports[0] as { status: string }).status, 'needs_follow_up')
  assert.equal(weak.taps, 1)
  // Controls: a role-premised op and a non-RBAC oracle never carry premiseBasis.
  assert.equal(
    settle(rest('hx_r', 'DELETE', '/api/projects/4021')).settled?.premiseBasis,
    undefined,
  )
  assert.equal(
    settle(rest('hx_t', 'POST', '/api/projects/4021/archive'), MISSING, 'tenancy_canary').settled
      ?.premiseBasis,
    undefined,
  )
})

function harness(exchanges: RecordedRequestExchange[], index: PolicyOperationIndex = INDEX) {
  const evicted: number[] = []
  const pivot = createWeakPermPivot({
    resolveExchange: id => exchanges.find(e => e.exchangeId === id),
    policyIndex: () => index,
    onEvicted: n => void evicted.push(n),
  })
  return { pivot, evicted }
}

test('pivot gate: first attempt reaches the kernel; a repeat RBAC attempt on the same op is refused pre-kernel and never settled', () => {
  const first = rest('hx_1', 'POST', '/api/projects/4021/archive')
  const repeat = rest('hx_2', 'POST', '/api/projects/7/archive?x=1')
  const other = gql('hx_3', 'createItem')
  const { pivot } = harness([first, repeat, other])
  const args = { oracle: RBAC, terminalExchangeId: 'hx_1' }
  assert.equal(pivot.preGate(args, ['hx_1']), null)
  const hint = pivot.observe(args, ['hx_1'], settle(first).settled)
  assert.ok(hint && hint.includes('tenancy_canary'))
  const gated = pivot.preGate({ oracle: RBAC }, ['hx_2'])
  assert.equal(gated?.failureCode, 'rbac_weak_perm_only_repeat')
  assert.equal(gated?.rejectedBy, 'verify_finding_args')
  assert.equal(gated?.nextHint, hint)
  // The gated rejection carries no kernel evidence: zero cell reports, zero taps.
  const reports: unknown[] = []
  let taps = 0
  const tap = { observe: () => void (taps += 1) } as unknown as Parameters<
    typeof settleVerifyFindingRejection
  >[1]
  const s = settleVerifyFindingRejection(
    { report: r => void reports.push(r) },
    tap,
    { oracle: RBAC },
    gated!,
    ['hx_2'],
    [repeat],
    INDEX,
  )
  assert.deepEqual([s, reports.length, taps], [null, 0, 0])
  // Pass-through: another op, a non-RBAC oracle, an omitted oracle.
  assert.equal(pivot.preGate({ oracle: RBAC, terminalExchangeId: 'hx_3' }, []), null)
  assert.equal(pivot.preGate({ oracle: 'tenancy_canary' }, ['hx_2']), null)
  assert.equal(pivot.preGate({}, ['hx_2']), null)
  assert.equal(pivot.preGate({ oracle: RBAC }, ['hx_unknown']), null)
})

test('pivot memo: only weak-only missing-premise settlements are recorded; FIFO eviction at the physical cap is signalled', () => {
  const ex = rest('hx_1', 'POST', '/api/projects/4021/archive')
  const { pivot } = harness([ex])
  const args = { oracle: RBAC, terminalExchangeId: 'hx_1' }
  assert.equal(pivot.observe(args, [], settle(ex, 'missing_privileged_control').settled), null)
  assert.equal(pivot.observe(args, [], { reason: MISSING }), null)
  assert.equal(pivot.observe(args, [], null), null)
  assert.equal(pivot.preGate(args, []), null)
  assert.ok(
    pivot.observe(args, [], {
      reason: 'unverified_role_restriction_premise',
      premiseBasis: 'weak_perm_only',
    }),
  )
  assert.ok(pivot.preGate(args, []))

  const many = Array.from({ length: 257 }, (_, i) => gql(`hx_m${i}`, `createItem${i}`))
  const h = harness(many)
  for (const m of many)
    h.pivot.observe({ oracle: RBAC, terminalExchangeId: m.exchangeId }, [], {
      reason: MISSING,
      premiseBasis: 'weak_perm_only',
    })
  assert.deepEqual(h.evicted, [256])
  assert.equal(h.pivot.preGate({ oracle: RBAC, terminalExchangeId: 'hx_m0' }, []), null)
  assert.ok(h.pivot.preGate({ oracle: RBAC, terminalExchangeId: 'hx_m1' }, []))
  assert.ok(h.pivot.preGate({ oracle: RBAC, terminalExchangeId: 'hx_m256' }, []))
})

test('pivot hint: at most 5 role-premised keys, never a weak-only key, same transport first, tail counted', () => {
  const premises = [
    ...['a', 'b', 'c', 'd'].map(n => premise(`DELETE /api/${n}/:id`)),
    ...['x', 'y', 'z'].map(n => premise(`POST /graphql#gql:mutation:deleteOne${n}`)),
  ]
  const index = buildPolicyOperationIndex({ ...MODEL, rolePremises: premises })
  const gqlEx = gql('hx_g', 'createItem')
  const restEx = rest('hx_r', 'POST', '/api/projects/4021/archive')
  const { pivot } = harness([gqlEx, restEx], index)
  const weak = { reason: MISSING, premiseBasis: 'weak_perm_only' as const }
  const keysOf = (hint: string | null) =>
    hint!
      .split(': ')
      .at(-1)!
      .replace(/ \(\+\d+ more\)\.$/, '')
      .split(', ')
  const gHint = pivot.observe({ oracle: RBAC, terminalExchangeId: 'hx_g' }, [], weak)
  const gKeys = keysOf(gHint)
  assert.equal(gKeys.length, 5)
  assert.ok(gKeys.slice(0, 3).every(k => k.includes('#')))
  assert.ok(gHint!.endsWith('(+2 more).'))
  for (const w of index.weakPermOnly!) assert.ok(!gHint!.includes(w), w)
  const rKeys = keysOf(pivot.observe({ oracle: RBAC, terminalExchangeId: 'hx_r' }, [], weak))
  assert.ok(rKeys.slice(0, 4).every(k => !k.includes('#')))
  // Control: no role-premised operation -> no sibling list.
  const bare = harness(
    [restEx],
    buildPolicyOperationIndex({ rolePremises: [], guardLevelLeads: MODEL.guardLevelLeads }),
  )
  const bareHint = bare.pivot.observe({ oracle: RBAC, terminalExchangeId: 'hx_r' }, [], weak)!
  assert.ok(!bareHint.includes('role-premised operation:'))
})

test('extractor integration: a role-less permission decorator is guarded-unbindable; an admin-default guard sibling binds', () => {
  const files: Record<string, string> = {
    'src/guards/settings-permission.guard.ts': `
import { CanActivate, ExecutionContext, ForbiddenException, mixin, Type } from '@nestjs/common'
export const SettingsPermissionGuard = (flag: PermissionFlagType): Type<CanActivate> => {
  class SettingsPermissionMixin implements CanActivate {
    async canActivate(context: ExecutionContext): Promise<boolean> {
      if (!(await this.permissions.userHasSettingPermission(context, flag))) throw new ForbiddenException()
      return true
    }
  }
  return mixin(SettingsPermissionMixin)
}
`,
    'src/items/items.controller.ts': `
import { Body, Controller, Delete, Param, Patch, UseGuards } from '@nestjs/common'

@Controller('api/rest/items')
export class ItemsController {
  constructor(private readonly svc: ItemService) {}

  @Patch(':id')
  @RequirePermissions('item:update')
  async update(@Param('id') id: string, @Body() dto: UpdateItemDto) {
    return this.svc.update(id, dto)
  }

  @Delete(':id')
  @UseGuards(SettingsPermissionGuard(PermissionFlagType.SCHEMA))
  async remove(@Param('id') id: string) {
    return this.svc.remove(id)
  }
}
`,
  }
  const model = extractPolicyModel({
    index: {
      files: Object.entries(files).map(([rel, text]) => ({
        rel,
        ext: rel.slice(rel.lastIndexOf('.')),
        text,
      })),
      truncated: false,
      bytesRead: 0,
    },
    env: {},
  })
  const index = buildPolicyOperationIndex(model)
  assert.deepEqual(index.weakPermOnly, ['PATCH /api/rest/items/:id'])
  assert.equal(
    classifyExchangePremiseCoverage(rest('p', 'PATCH', '/api/rest/items/4021'), index),
    'op_guarded_unbindable',
  )
  assert.equal(
    classifyExchangePremiseCoverage(rest('d', 'DELETE', '/api/rest/items/4021'), index),
    'op_guarded',
  )
})

test('pivot key: a multi-cite memo keys on the judged probe, never the trailing readback; ambiguous multi-cites reach the kernel', () => {
  const probe = rest('hx_p', 'POST', '/api/projects/4021/archive')
  const readback = rest('hx_rb', 'GET', '/api/items')
  const premised = rest('hx_d', 'DELETE', '/api/projects/4021')
  const { pivot } = harness([probe, readback, premised])
  const weak = { reason: MISSING, premiseBasis: 'weak_perm_only' as const }
  assert.ok(pivot.observe({ oracle: RBAC }, ['hx_p', 'hx_rb'], weak, 'hx_p'))
  // The readback was never memoized: a role-premised attempt sharing it reaches the kernel.
  assert.equal(pivot.preGate({ oracle: RBAC }, ['hx_d', 'hx_rb']), null)
  assert.equal(pivot.preGate({ oracle: RBAC, terminalExchangeId: 'hx_rb' }, []), null)
  // Ambiguous multi-cite on the memoized op without a terminal: fail open (the kernel judges it).
  assert.equal(pivot.preGate({ oracle: RBAC }, ['hx_p', 'hx_rb']), null)
  // No judged probe + ambiguous multi-cite: nothing is memoized.
  const bare = harness([probe, readback])
  assert.equal(bare.pivot.observe({ oracle: RBAC }, ['hx_p', 'hx_rb'], weak), null)
  assert.equal(bare.pivot.preGate({ oracle: RBAC, terminalExchangeId: 'hx_rb' }, []), null)
})

test('pivot key: an explicit terminal or a single cite still refuses the repeat on the memoized weak-perm op', () => {
  const probe = rest('hx_p', 'POST', '/api/projects/4021/archive')
  const readback = rest('hx_rb', 'GET', '/api/items')
  const { pivot } = harness([probe, readback])
  const weak = { reason: MISSING, premiseBasis: 'weak_perm_only' as const }
  assert.ok(pivot.observe({ oracle: RBAC }, ['hx_p', 'hx_rb'], weak, 'hx_p'))
  const viaTerminal = pivot.preGate({ oracle: RBAC, terminalExchangeId: 'hx_p' }, ['hx_p', 'hx_rb'])
  assert.equal(viaTerminal?.failureCode, 'rbac_weak_perm_only_repeat')
  assert.equal(pivot.preGate({ oracle: RBAC }, ['hx_p'])?.failureCode, 'rbac_weak_perm_only_repeat')
})

test('policy index: a key carrying both a weak-perm lead and a stronger restricting lead is never weak-only', () => {
  const index = buildPolicyOperationIndex({
    rolePremises: [],
    guardLevelLeads: [
      { routeHint: 'POST /api/projects/:id/archive', guardStrengthTier: 'weak_perm' },
      { routeHint: 'POST /api/projects/:id/archive', guardStrengthTier: 'role_perm' },
      { routeHint: 'POST /api/projects/:id/pin', guardStrengthTier: 'weak_perm' },
      { routeHint: 'POST /api/projects/:id/pin', guardStrengthTier: 'authn_only' },
    ],
  })
  assert.deepEqual(index.weakPermOnly, ['POST /api/projects/:id/pin'])
  const both = rest('hx_b', 'POST', '/api/projects/4021/archive')
  // Still restricted, but no kernel-bindable premise is attached: unbindable, never op_guarded.
  assert.equal(classifyExchangePremiseCoverage(both, index), 'op_guarded_unbindable')
  assert.deepEqual(index.guarded, [])
})
