/**
 * Defang before delete: guard-name trust never certifies a guard as enforced and never suppresses a lead.
 *
 * A guard is `proven_enforced` ONLY when its resolved live body has a deny exit (`throw`, `return false`, 401/403,
 * `next(err)`, or a falsifiable identity check returned as the verdict). A grant-only body is `vacuous`; an unknown call,
 * a body with no deny exit, or a guard with no body on disk is `unknown`. `ADMIN_GUARD_RE` / `TENANT_GUARD_RE` /
 * `ROLE_NAMED_GUARD_RE` name matches are rank hints at most: they never suppress `admin_route_missing_admin_guard` /
 * `tenant_param_without_scope` leads and never make a NestJS guard list restrictive.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import {
  classifyGuardBody, collectVacuousGuardNames, guardLabelEnforces, type GuardVerdictIndex,
} from '../src/server/discovery/audit/guard-body-liveness.ts'
import { dropVacuousGuards, nestGuardShape } from '../src/server/discovery/audit/policy-callee-guards.ts'
import { extractPolicyModel } from '../src/server/discovery/audit/policy-model-extractor.ts'
import { deriveCodeToRuntimeHypotheses, type CodeToRuntimeHypothesis, type ProgramGraph } from '../src/server/discovery/graph/program-graph.ts'

const guardClass = (name: string, body: string): string =>
  `@Injectable()\nexport class ${name} implements CanActivate {\n  canActivate(ctx: ExecutionContext): boolean {\n    ${body}\n  }\n}\n`
const VACUOUS = 'return true'
const TAUTOLOGY = 'log(); return user || true'
const REAL_ADMIN = 'if (!ctx.user?.isAdmin) throw new ForbiddenException(); return true;'
const REAL_TENANT = "const req = ctx.switchToHttp().getRequest()\n    if (req.user?.tenantId !== req.params.tenantId) throw new ForbiddenException()\n    return true"

function graphWith(guard: string, overrides: { path?: string; method?: string; params?: string[] } = {}): ProgramGraph {
  const label = `UseGuards(${guard})`
  return {
    filesScanned: 1, frameworks: ['nestjs'], nodes: [], edges: [], globalMiddleware: [], warnings: [],
    routes: [{
      id: 'r1', framework: 'nestjs', method: overrides.method ?? 'POST', path: overrides.path ?? '/admin/users', file: 'src/admin.controller.ts', line: 10,
      handler: 'UsersController.create', input: { params: overrides.params ?? [], query: [], body: [], headers: [] },
      middleware: [label], guards: [label], mountedFrom: [], extraction: 'ast',
    }],
  } as unknown as ProgramGraph
}
const leads = (graph: ProgramGraph, index?: GuardVerdictIndex): CodeToRuntimeHypothesis[] =>
  deriveCodeToRuntimeHypotheses(graph, index ? { vacuousGuards: index } : {})
const leadKinds = (graph: ProgramGraph, index?: GuardVerdictIndex): string[] => leads(graph, index).map(h => h.kind)

test('(a) AdminPanelGuard { canActivate() { return true } } is vacuous and never suppresses the admin lead', () => {
  assert.equal(classifyGuardBody(VACUOUS).verdict, 'vacuous')
  const index = collectVacuousGuardNames([{ content: guardClass('AdminPanelGuard', VACUOUS) }])
  assert.equal(index.verdicts.get('AdminPanelGuard')?.verdict, 'vacuous')
  assert.ok(leadKinds(graphWith('AdminPanelGuard'), index).includes('admin_route_missing_admin_guard'))
  assert.equal(nestGuardShape('AdminPanelGuard', index).restricts, false)
})

test('(b) a logged `user || true` tautology is never proven_enforced and never suppresses the admin lead', () => {
  const ev = classifyGuardBody(TAUTOLOGY)
  assert.notEqual(ev.verdict, 'proven_enforced')
  for (const body of ['return user || true', 'return (user.role === "admin") || true', 'return true || user.isAdmin', 'return (true)']) {
    assert.equal(classifyGuardBody(body).verdict, 'vacuous', body)
  }
  const index = collectVacuousGuardNames([{ content: guardClass('AdminPanelGuard', TAUTOLOGY) }])
  assert.notEqual(index.verdicts.get('AdminPanelGuard')?.verdict, 'proven_enforced')
  assert.ok(leadKinds(graphWith('AdminPanelGuard'), index).includes('admin_route_missing_admin_guard'))
  assert.equal(nestGuardShape('AdminPanelGuard', index).restricts, false)
})

test('(c) a real deny exit is proven_enforced from the body alone, even under an opaque name', () => {
  assert.deepEqual(classifyGuardBody(REAL_ADMIN), { verdict: 'proven_enforced', admin: true, tenant: false })
  for (const name of ['OpaqueGuard', 'G_7f3a']) {
    const index = collectVacuousGuardNames([{ content: guardClass(name, REAL_ADMIN) }])
    assert.equal(index.verdicts.get(name)?.verdict, 'proven_enforced', name)
    assert.ok(guardLabelEnforces(`UseGuards(${name})`, index, 'admin'), name)
    assert.ok(!leadKinds(graphWith(name), index).includes('admin_route_missing_admin_guard'), `${name}: a proven body suppresses`)
    assert.equal(nestGuardShape(name, index).restricts, true, name)
  }
  // Other deny-exit shapes: 403 response, next(err), returned falsifiable identity check, guard factory (mixin) class.
  for (const body of [
    'if (!req.user?.isAdmin) return res.status(403).json({})\n next()',
    'if (!req.user?.roles.includes("admin")) return next(new ForbiddenError())\n next()',
    'const request = ctx.switchToHttp().getRequest()\n return (\n request.user?.role === "admin" &&\n !request.impersonating\n )',
  ]) assert.equal(classifyGuardBody(body).verdict, 'proven_enforced', body)
  const factory = 'export const ScopedPermissionGuard = (flag: Flag): Type<CanActivate> => {\n  class Mixin implements CanActivate {\n'
    + '    async canActivate(ctx: ExecutionContext): Promise<boolean> {\n      const ok = await this.svc.userHasPermission(ctx, flag)\n'
    + '      if (ok === true) return true\n      throw new PermissionsException()\n    }\n  }\n  return mixin(Mixin)\n}\n'
  const fIndex = collectVacuousGuardNames([{ content: factory }])
  assert.equal(fIndex.verdicts.get('ScopedPermissionGuard')?.verdict, 'proven_enforced')
  // Static-flag factory: admin needs the proven body AND a flag no member preset grants (structural predicate on the index).
  const scoped = 'ScopedPermissionGuard(Flag.WORKSPACE)'
  assert.equal(nestGuardShape(scoped, Object.assign(fIndex, { memberGranted: () => false })).adminDefault, true)
  assert.equal(nestGuardShape(scoped, Object.assign(fIndex, { memberGranted: () => true })).adminDefault, false)
  assert.equal(nestGuardShape(scoped, collectVacuousGuardNames([{ content: factory }])).adminDefault, false, 'no grant predicate')
})

test('(d) an unresolved guard (no body on disk) is unknown and never suppresses a lead', () => {
  const index = collectVacuousGuardNames([{ content: guardClass('SomeOtherGuard', REAL_ADMIN) }])
  assert.equal(index.verdicts.get('WorkspaceAdminGuard'), undefined, 'unresolved = unknown')
  assert.ok(!guardLabelEnforces('UseGuards(WorkspaceAdminGuard)', index, 'admin'))
  assert.ok(!guardLabelEnforces('UseGuards(WorkspaceAdminGuard)', undefined, 'admin'), 'no index at all = unknown')
  for (const idx of [index, undefined]) {
    const out = leads(graphWith('AdminGuard'), idx).find(h => h.kind === 'admin_route_missing_admin_guard')
    assert.ok(out, 'name-only admin guard never suppresses the lead')
    assert.ok(out.confidence < 0.82, 'the name match is a rank-only hint (lower confidence), not a suppressor')
  }
  assert.equal(nestGuardShape('WorkspaceAdminGuard', index).restricts, false, 'with body evidence an unresolved name never restricts')
  // An unknown call and no deny exit stay unknown (never vacuous, never proven).
  for (const body of ['return super.canActivate(ctx)', 'audit(ctx)\n return true', 'if (!this.enabled) throw new ForbiddenException("admin only")\n return true']) {
    assert.equal(classifyGuardBody(body).verdict, 'unknown', body)
  }
})

test('tenant leads: a tenant-named unresolved guard never suppresses; a proven tenant body does', () => {
  const route = { path: '/orgs/:orgId/projects/:id', method: 'PATCH', params: ['orgId', 'id'] }
  const unresolved = leadKinds(graphWith('OrganizationMembershipGuard', route), collectVacuousGuardNames([]))
  assert.ok(unresolved.includes('tenant_param_without_scope'))
  const vacuous = collectVacuousGuardNames([{ content: guardClass('OrganizationMembershipGuard', VACUOUS) }])
  assert.ok(leadKinds(graphWith('OrganizationMembershipGuard', route), vacuous).includes('tenant_param_without_scope'))
  const proven = collectVacuousGuardNames([{ content: guardClass('T9', REAL_TENANT) }])
  assert.ok(!leadKinds(graphWith('T9', route), proven).includes('tenant_param_without_scope'))
  // A proven admin-only (non-tenant) body does not certify tenant scope.
  const adminOnly = collectVacuousGuardNames([{ content: guardClass('T9', REAL_ADMIN) }])
  assert.ok(leadKinds(graphWith('T9', route), adminOnly).includes('tenant_param_without_scope'))
})

test('dropVacuousGuards body-resolves name-only role guards; ambiguous definitions never certify', () => {
  const guards = [{ text: '@UseGuards(WorkspaceAdminGuard)' }, { text: "@Roles('admin')" }, { text: 'if (user.role !== "admin") throw new Forbidden()' }]
  const none = collectVacuousGuardNames([])
  assert.deepEqual(dropVacuousGuards(guards, none).map(g => g.text), guards.slice(1).map(g => g.text))
  const real = collectVacuousGuardNames([{ content: guardClass('WorkspaceAdminGuard', REAL_ADMIN) }])
  assert.equal(dropVacuousGuards(guards, real).length, 3)
  const ambiguous = collectVacuousGuardNames([{ content: guardClass('WorkspaceAdminGuard', REAL_ADMIN) }, { content: guardClass('WorkspaceAdminGuard', 'audit(ctx)\n return true') }])
  assert.equal(ambiguous.verdicts.get('WorkspaceAdminGuard')?.verdict, 'unknown')
  assert.equal(dropVacuousGuards(guards, ambiguous).length, 2)
})

const CONTROLLER = `import { Body, Controller, Delete, Param, Post, UseGuards } from '@nestjs/common'
import { WorkspaceAdminGuard } from './workspace-admin.guard'
@Controller('workspace')
export class WorkspaceController {
  @Post('members/:id/role')
  @UseGuards(WorkspaceAdminGuard)
  async updateMemberRole(@Param('id') id: string, @Body() body: { role: string }) {
    return this.members.update(id, { role: body.role })
  }

  @Post('billing/plan')
  @Roles('admin')
  async updatePlan(@Body() body: unknown) {
    return this.billing.updatePlan(body)
  }

  @Post('settings/sso')
  @Roles('admin')
  async updateSso(@Body() body: unknown) {
    return this.settings.updateSso(body)
  }
}
`
function policyLeads(guardSource: string | null): string[] {
  const root = mkdtempSync(join(tmpdir(), 'kovo-defang-guards-'))
  try {
    mkdirSync(join(root, 'src', 'workspace'), { recursive: true })
    writeFileSync(join(root, 'package.json'), '{"name":"x"}')
    if (guardSource !== null) writeFileSync(join(root, 'src', 'workspace', 'workspace-admin.guard.ts'), guardSource)
    writeFileSync(join(root, 'src', 'workspace', 'workspace.controller.ts'), CONTROLLER)
    return extractPolicyModel({ repoRoot: root }).missingGuardLeads.map(l => l.enclosingSymbol).sort()
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}

test('policy extractor: only a proven guard body suppresses the missing-guard lead (end to end)', () => {
  assert.deepEqual(policyLeads(guardClass('WorkspaceAdminGuard', REAL_ADMIN)), [], 'clean twin: proven body guards the handler')
  assert.deepEqual(policyLeads(null), ['updateMemberRole'], 'unresolved guard (no body on disk) never suppresses')
  assert.deepEqual(policyLeads(guardClass('WorkspaceAdminGuard', TAUTOLOGY)), ['updateMemberRole'], 'tautology body never suppresses')
})

test('deny subject (admin / tenant) is read from check structure, not vocabulary', () => {
  const subject = (body: string): string => {
    const ev = classifyGuardBody(body)
    return ev.verdict === 'proven_enforced' ? `${ev.admin ? 'A' : '-'}${ev.tenant ? 'T' : '-'}` : ev.verdict
  }
  // Privilege: the principal is partitioned by a fixed value, whatever that value is called.
  for (const body of [
    'if (req.user.tier !== Tier.GOLD) throw new Error()\n return true',
    'if (Tier.GOLD !== req.user.tier) throw new Error()\n return true',
    'if (!["x", "y"].includes(req.user.tier)) throw new Error()\n return true',
    'if (!req.user.tiers.includes(TIER_X)) throw new Error()\n return true',
    'if (!ability.can("a", "b")) throw new Error()\n return true',
    'if (!this.svc.hasFlag(req.user, flag)) throw new Error()\n return true',
    'return userIsGold(request.user)',
    'if (!ctx.user?.isGold) throw new Error()\n return true',
  ]) assert.equal(subject(body), 'A-', body)
  // Authentication only: presence / credential checks never certify a privilege.
  for (const body of [
    'if (!req.user) throw new Error()\n return true',
    'const token = this.extract(req)\n if (!this.isValid(token)) throw new Error()\n return true',
    'if (!req.isAuthenticated()) return res.status(401).end()\n next()',
    'if (!token || token.length === 0) throw new Error()\n return true',
  ]) assert.equal(subject(body), '--', body)
  // Tenant: an identity check bound to a caller-supplied selector (directly or via a destructured local).
  for (const body of [
    'const { orgId } = req.params\n if (!req.user.orgIds.includes(orgId)) throw new Error()\n return true',
    'const m = await this.repo.find(req.user.id, req.params.orgId)\n if (!m) throw new Error()\n return true',
  ]) assert.equal(subject(body), '-T', body)
  // A selector presence check plus a separate authn check binds nothing.
  assert.equal(subject('if (!req.params.tenantId) throw new Error()\n if (!req.user) throw new Error()\n return true'), '--')
  // A symbolic status is never resolved by name: the exit is not a proven deny.
  assert.equal(subject('if (!req.user) return res.status(HttpStatus.X).end()\n next()'), 'unknown')
})
