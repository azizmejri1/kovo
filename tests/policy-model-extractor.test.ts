/**
 * v10 Phase 3a: polyglot Policy Model & Role-Restriction Premise Extractor.
 *
 * Every language fixture comes as a vulnerable / clean twin. The vulnerable twin has one privileged sibling handler
 * that lacks the role guard its siblings enforce; the clean twin adds that guard. The extractor must report a lead
 * on the vulnerable twin and ZERO leads on the clean twin.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { bindServerActionsToPolicyLeads, extractPolicyModel, type NextServerActionBinding, type PolicyModel } from '../src/server/discovery/audit/policy-model-extractor.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { buildHostRolePremisesFromPolicy } from '../src/server/verify/inline/live-tenancy-verifier.ts'
import { attestSiblingRolePremise, resolveVerifiedRolePremise } from '../src/server/discovery/audit/sibling-role-attestation.ts'
import { autoResolvedRolePremises } from '../src/server/engine/tools/verify-finding-premises.ts'
import { canonicalRoleOperationKey } from '../src/server/discovery/audit/policy-schema-premises.ts'

type Twin = 'vulnerable' | 'clean'
type Files = Readonly<Record<string, string>>
/** Structural tRPC builders: `adminProcedure` is a role guard because its definition chains a role-checking `.use()`. */
const TRPC_ROLE_BUILDERS: Files = {
  'src/server/trpc.ts': [
    `export const protectedProcedure = t.procedure.use(enforceUserIsAuthed)`,
    `export const adminProcedure = protectedProcedure.use(({ ctx, next }) => {`,
    `  if (ctx.user.role !== 'ADMIN') throw new TRPCError({ code: 'FORBIDDEN' })`,
    `  return next()`,
    `})`,
  ].join('\n'),
}

function modelOf(files: Files): PolicyModel {
  const root = mkdtempSync(join(tmpdir(), 'kovo-policy-model-'))
  try {
    for (const [rel, text] of Object.entries(files)) { mkdirSync(dirname(join(root, rel)), { recursive: true }); writeFileSync(join(root, rel), text, 'utf8') }
    return extractPolicyModel({ repoRoot: root, env: {} })
  } finally { rmSync(root, { recursive: true, force: true }) }
}

/**
 * Real NestJS guard bodies on disk: a role-named / `*PermissionGuard` name alone never restricts (C6-P1, body-proven only),
 * so fixtures that expect admin premises ship the guard classes / factories with a live deny exit.
 */
const NEST_GUARD_BODIES: Files = {
  'src/engine/guards/nest-guards.ts': [
    `export const SettingsPermissionGuard = (flag: PermissionFlagType): Type<CanActivate> => {`,
    `  class SettingsPermissionMixin implements CanActivate {`,
    `    async canActivate(context: ExecutionContext): Promise<boolean> {`,
    `      const ok = await this.permissions.userHasWorkspaceSettingPermission(context, flag)`,
    `      if (ok === true) return true`,
    `      throw new PermissionsException()`,
    `    }`,
    `  }`,
    `  return mixin(SettingsPermissionMixin)`,
    `}`,
    `export function PermissionGuard(permission: WorkspacePermission): Type<CanActivate> {`,
    `  class PermissionMixin implements CanActivate {`,
    `    canActivate(context: ExecutionContext): boolean {`,
    `      if (!this.roles.memberHasPermission(context, permission)) throw new ForbiddenException()`,
    `      return true`,
    `    }`,
    `  }`,
    `  return mixin(PermissionMixin)`,
    `}`,
    `export class AdminPanelGuard implements CanActivate {`,
    `  canActivate(context: ExecutionContext): boolean {`,
    `    const request = GqlExecutionContext.create(context).getContext().req`,
    `    return userIsFullAdmin(request.user)`,
    `  }`,
    `}`,
  ].join('\n'),
}

function assertTwin(name: string, build: (twin: Twin) => Files, expect: { symbol: string; roles: readonly string[]; language: string }): PolicyModel {
  const vuln = modelOf(build('vulnerable')), clean = modelOf(build('clean'))
  const leads = vuln.missingGuardLeads.filter(l => l.confidence === 'high')
  assert.equal(leads.length, 1, `${name}: exactly one high-confidence lead on the vulnerable twin (got ${JSON.stringify(vuln.missingGuardLeads.map(l => l.enclosingSymbol))})`)
  const lead = leads[0]!
  assert.equal(lead.enclosingSymbol, expect.symbol, `${name}: lead names the unguarded privileged sibling`)
  assert.equal(lead.language, expect.language)
  assert.deepEqual([...lead.requiredRoles], [...expect.roles], `${name}: required roles come from the guarded siblings`)
  assert.ok(lead.guardedSiblings.length >= 1)
  assert.equal(lead.rolePremise.kind, 'sibling_handler_premise')
  assert.deepEqual([...lead.rolePremise.requiredRoles], [...expect.roles])
  assert.ok(vuln.rolePremises.some(p => p.kind === 'whitebox_guard_premise'), `${name}: guarded siblings emit white-box guard premises`)
  assert.equal(clean.missingGuardLeads.length, 0, `${name}: clean twin has zero leads (got ${JSON.stringify(clean.missingGuardLeads.map(l => l.enclosingSymbol))})`)
  assert.ok(clean.rules.length > vuln.rules.length - 1, `${name}: clean twin extracts the added guard rule`)
  return vuln
}

// ---- TypeScript: NestJS decorators, tRPC procedures, Express route middleware --------------------------------

const nestController = (twin: Twin): string => [
  `import { Controller, Delete, Get, Param, Post } from '@nestjs/common'`,
  `@Controller('projects')`,
  `export class ProjectsController {`,
  `  @Get()`,
  `  list() {`,
  `    return []`,
  `  }`,
  ...['remove', 'archive', 'transferOwnership'].flatMap(m => [
    `  @Post(':id/${m}')`, `  @Roles(Role.OWNER, Role.ADMIN)`, `  async ${m}(@Param('id') id: string) {`, `    return this.svc.${m}(id)`, `  }`]),
  `  @Delete(':id/keys')`,
  ...(twin === 'clean' ? [`  @Roles(Role.OWNER, Role.ADMIN)`] : []),
  `  async revokeApiKeys(@Param('id') id: string) {`,
  `    return this.svc.revokeApiKeys(id)`,
  `  }`,
  `}`,
].join('\n')

test('TS NestJS: @Roles sibling divergence on the same controller', () => {
  const m = assertTwin('nest', twin => ({ 'src/projects/projects.controller.ts': nestController(twin) }), { symbol: 'revokeApiKeys', roles: ['owner', 'admin'], language: 'typescript' })
  const lead = m.missingGuardLeads[0]!
  assert.equal(lead.reason, 'privileged_sibling_divergence')
  assert.equal(lead.routeHint, 'DELETE /projects/:id/keys', 'route hint joins @Controller prefix and method decorator')
  assert.ok(m.rules.some(r => r.guardKind === 'role_decorator' && r.role === 'owner' && r.enclosingSymbol === 'archive'))
  assert.deepEqual([...m.roleHierarchy], ['owner', 'admin'])
})

const trpcRouter = (twin: Twin): string => [
  `export const teamRouter = createTRPCRouter({`,
  `  getTeam: protectedProcedure.input(z.object({ id: z.string() })).query(async ({ ctx, input }) => {`,
  `    return ctx.db.team.findUnique({ where: { id: input.id } })`,
  `  }),`,
  `  deleteTeam: adminProcedure.input(z.object({ id: z.string() })).mutation(async ({ ctx, input }) => {`,
  `    return ctx.db.team.delete({ where: { id: input.id } })`,
  `  }),`,
  `  updateMemberRole: ${twin === 'clean' ? 'adminProcedure' : 'protectedProcedure'}`,
  `    .input(z.object({ memberId: z.string(), role: z.enum(['ADMIN', 'MEMBER']) }))`,
  `    .mutation(async ({ ctx, input }) => {`,
  `      return ctx.db.member.update({ where: { id: input.memberId }, data: { role: input.role } })`,
  `    }),`,
  `  leaveTeam: protectedProcedure.mutation(async ({ ctx }) => {`,
  `    return ctx.db.member.delete({ where: { userId: ctx.user.id } })`,
  `  }),`,
  `})`,
].join('\n')

test('TS tRPC: role-defining mutation on protectedProcedure beside adminProcedure siblings', () => {
  const m = assertTwin('trpc', twin => ({ ...TRPC_ROLE_BUILDERS, 'src/server/routers/team.router.ts': trpcRouter(twin) }),
    { symbol: 'updateMemberRole', roles: ['admin'], language: 'typescript' })
  assert.equal(m.missingGuardLeads[0]!.reason, 'role_defining_mutation')
  assert.equal(m.missingGuardLeads[0]!.resource, 'team')
  assert.ok(m.rules.some(r => r.guardKind === 'role_procedure' && r.enclosingSymbol === 'deleteTeam'))
})

test('TS Express: route-level requireRole middleware binds to controller handlers', () => {
  const build = (twin: Twin): Files => ({
    'src/routes/billing.ts': [
      `import { Router } from 'express'`,
      `export const router = Router()`,
      `router.get('/billing', showBilling)`,
      `router.post('/billing/plan', requireRole('owner'), changePlan)`,
      `router.delete('/billing/card', requireRole('owner'), removeCard)`,
      `router.delete('/billing/invoices/:id', requireRole('owner'), deleteInvoice)`,
      `router.post('/billing/transfer', ${twin === 'clean' ? "requireRole('owner'), " : ''}transferBilling)`,
    ].join('\n'),
    'src/controllers/billing.ts': ['showBilling', 'changePlan', 'removeCard', 'deleteInvoice', 'transferBilling']
      .map(h => `export async function ${h}(req, res) {\n  res.json(await svc.${h}(req.params))\n}`).join('\n'),
  })
  const m = assertTwin('express', build, { symbol: 'transferBilling', roles: ['owner'], language: 'typescript' })
  assert.equal(m.missingGuardLeads[0]!.routeHint, 'POST /billing/transfer')
})

// ---- Python: Django REST Framework permission classes + FastAPI dependencies ---------------------------------

const drfViews = (twin: Twin): string => [
  `from rest_framework import viewsets`,
  `from rest_framework.decorators import action`,
  `from rest_framework.permissions import BasePermission, IsAuthenticated`,
  ``,
  `class IsOrgAdmin(BasePermission):`,
  `    def has_permission(self, request, view):`,
  `        return request.user.membership.role in ('owner', 'admin')`,
  ``,
  `class ProjectViewSet(viewsets.ModelViewSet):`,
  `    permission_classes = [IsAuthenticated]`,
  ``,
  `    def list(self, request):`,
  `        return Response([])`,
  ...['archive', 'transfer_ownership', 'delete_environment'].flatMap(a => [
    ``, `    @action(detail=True, methods=['post'], permission_classes=[IsOrgAdmin])`, `    def ${a}(self, request, pk=None):`, `        return Response(status=204)`]),
  ``,
  `    @action(detail=True, methods=['post'], permission_classes=[${twin === 'clean' ? 'IsOrgAdmin' : 'IsAuthenticated'}])`,
  `    def revoke_access(self, request, pk=None):`,
  `        return Response(status=204)`,
].join('\n')

test('Python DRF: BasePermission subclass resolves to roles; IsAuthenticated-only sibling is the lead', () => {
  const m = assertTwin('drf', twin => ({ 'app/projects/views.py': drfViews(twin) }), { symbol: 'revoke_access', roles: ['owner', 'admin'], language: 'python' })
  assert.ok(m.rules.some(r => r.guardKind === 'permission_class' && r.role === 'admin' && r.enclosingSymbol === 'archive'))
})

test('Python FastAPI: Depends(require_admin) and @user_passes_test are role guards', () => {
  const build = (twin: Twin): Files => ({
    'app/routers/workspaces.py': [
      `from fastapi import APIRouter, Depends`,
      `router = APIRouter()`,
      ``,
      `@router.get("/workspaces/{wid}")`,
      `def get_workspace(wid: int, user=Depends(get_current_user)):`,
      `    return {}`,
      ...['delete_workspace', 'archive_workspace', 'ban_member'].flatMap(f => [
        ``, `@router.post("/workspaces/{wid}/${f}")`, `def ${f}(wid: int, user=Depends(require_admin)):`, `    return {}`]),
      ``,
      `@router.post("/workspaces/{wid}/suspend")`,
      `def suspend_workspace(wid: int, user=Depends(${twin === 'clean' ? 'require_admin' : 'get_current_user'})):`,
      `    return {}`,
    ].join('\n'),
  })
  const m = assertTwin('fastapi', build, { symbol: 'suspend_workspace', roles: ['admin'], language: 'python' })
  assert.equal(m.missingGuardLeads[0]!.routeHint, 'POST /workspaces/{wid}/suspend')
  const django = modelOf({ 'app/admin_views.py': `@user_passes_test(lambda u: u.is_superuser)\ndef purge_all(request):\n    return None\n` })
  assert.ok(django.rules.some(r => r.role === 'superadmin' && r.scope === 'global' && r.enclosingSymbol === 'purge_all'))
})

// ---- Ruby / Rails: Pundit policies, CanCanCan abilities, before_action ----------------------------------------

const railsFiles = (twin: Twin): Files => ({
  'app/controllers/projects_controller.rb': [
    `class ProjectsController < ApplicationController`,
    `  def index`,
    `    render json: policy_scope(Project)`,
    `  end`,
    ...['destroy', 'archive', 'transfer'].flatMap(a => [
      ``, `  def ${a}`, `    project = Project.find(params[:id])`, `    authorize project`, `    project.public_send(:${a})`, `    head :no_content`, `  end`]),
    ``,
    `  def purge`,
    `    project = Project.find(params[:id])`,
    ...(twin === 'clean' ? [`    authorize project`] : []),
    `    project.purge!`,
    `    head :no_content`,
    `  end`,
    `end`,
  ].join('\n'),
  'app/policies/project_policy.rb': [
    `class ProjectPolicy < ApplicationPolicy`,
    ...['destroy', 'archive', 'transfer', 'purge'].flatMap(a => [`  def ${a}?`, `    user.${a === 'transfer' ? 'owner' : 'admin'}?`, `  end`]),
    `end`,
  ].join('\n'),
  'app/models/ability.rb': [
    `class Ability`,
    `  include CanCan::Ability`,
    `  def initialize(user)`,
    `    can :read, Project`,
    `    if user.admin?`,
    `      can :manage, Project`,
    `    end`,
    `  end`,
    `end`,
  ].join('\n'),
})

test('Ruby Rails: Pundit authorize resolves through *Policy methods; CanCanCan rows become rules', () => {
  const m = assertTwin('rails', railsFiles, { symbol: 'purge', roles: ['admin'], language: 'ruby' })
  assert.ok(m.rules.some(r => r.guardKind === 'policy_authorize' && r.role === 'owner' && r.enclosingSymbol === 'transfer'))
  assert.ok(m.rules.some(r => r.guardKind === 'ability_check' && r.role === 'admin' && r.action === 'manage' && r.objectType === 'Project'))
  assert.ok(m.rules.some(r => r.guardKind === 'ability_check' && r.role === 'user' && r.action === 'read'))
})

// ---- Go: chi route middleware + in-handler claims.Role checks ------------------------------------------------

test('Go: RequireRole route middleware + claims.Role comparison', () => {
  const handler = (n: string, body = '\tw.WriteHeader(http.StatusNoContent)'): string =>
    `func (h *ProjectHandler) ${n}(w http.ResponseWriter, r *http.Request) {\n${body}\n}`
  const build = (twin: Twin): Files => ({
    'internal/handlers/project.go': [
      `package handlers`, `type ProjectHandler struct{}`, handler('List'), handler('DeleteProject'), handler('ArchiveProject'), handler('TransferProject'),
      handler('RevokeTokens', twin === 'clean'
        ? `\tif claims(r).Role != "admin" {\n\t\thttp.Error(w, "denied", http.StatusForbidden)\n\t\treturn\n\t}\n\tw.WriteHeader(http.StatusNoContent)`
        : '\tw.WriteHeader(http.StatusNoContent)'),
    ].join('\n'),
    'internal/server/routes.go': [
      `package server`,
      `func Routes(r chi.Router, h *handlers.ProjectHandler) {`,
      `\tr.Get("/projects", h.List)`,
      `\tr.With(RequireRole("admin")).Delete("/projects/{id}", h.DeleteProject)`,
      `\tr.With(RequireRole("admin")).Post("/projects/{id}/archive", h.ArchiveProject)`,
      `\tr.With(RequireRole("admin")).Post("/projects/{id}/transfer", h.TransferProject)`,
      `\tr.Post("/projects/{id}/tokens/revoke", h.RevokeTokens)`,
      `}`,
    ].join('\n'),
  })
  const m = assertTwin('go', build, { symbol: 'RevokeTokens', roles: ['admin'], language: 'go' })
  assert.equal(m.missingGuardLeads[0]!.resource, 'project')
  assert.equal(m.missingGuardLeads[0]!.routeHint, 'POST /projects/{id}/tokens/revoke')
})

// ---- boolean role predicates: a non-denying data-scoping branch is never a role guard ----------------------------

/** `[guardKind, role]` rules and whitebox premise roles for one handler body (route-mounted where the language needs it). */
function predicateGuards(files: Files): { rules: string[][]; premises: string[][] } {
  const m = modelOf(files)
  const premises = m.rolePremises.filter(p => p.kind === 'whitebox_guard_premise').map(p => [...p.requiredRoles])
  return { rules: m.rules.map(r => [r.guardKind, r.role]), premises }
}
const goPluginList = (body: string): Files => ({
  'pkg/api/api.go': `package api\nfunc (hs *HTTPServer) registerRoutes() {\n\tapiRoute.Get("/plugins", routing.Wrap(hs.GetPluginList))\n}\n`,
  'pkg/api/plugins.go': `package api\nfunc (hs *HTTPServer) GetPluginList(c *models.ReqContext) response.Response {\n\tcoreFilter := "0"\n${body}\n\treturn response.JSON(200, coreFilter)\n}\n`,
})
const tsPluginList = (body: string): Files => ({
  'src/controllers/plugins.controller.ts': `export class PluginsController {\n  list(req, res) {\n    let filter = "all"\n${body}\n    return res.json(filter)\n  }\n}\n`,
})
const rbPluginIndex = (body: string): Files => ({
  'app/controllers/plugins_controller.rb': `class PluginsController < ApplicationController\n  def index\n    scope = Plugin.all\n${body}\n    render json: scope\n  end\nend\n`,
})

test('negated boolean role predicate with a data-scoping consequent emits 0 role guards (rejecting FP pin, all languages)', () => {
  const none = { rules: [], premises: [] }
  assert.deepEqual(predicateGuards(goPluginList(`\tif !c.HasRole(models.ROLE_ADMIN) {\n\t\tcoreFilter = "1"\n\t}`)), none, 'Go block scoping')
  assert.deepEqual(predicateGuards(goPluginList(`\tif !c.HasRole(models.ROLE_ADMIN) { coreFilter = "1" }`)), none, 'Go one-line block')
  assert.deepEqual(predicateGuards(tsPluginList(`    if (!req.user.hasRole("admin")) { filter = "public"; }`)), none, 'TS inline block')
  assert.deepEqual(predicateGuards(tsPluginList(`    if (!req.user.hasRole("admin")) {\n      filter = "public"\n    }`)), none, 'TS multi-line block')
  assert.deepEqual(predicateGuards(rbPluginIndex(`    unless current_user.has_role?(:admin)\n      scope = scope.where(core: true)\n    end`)), none, 'Ruby unless block')
  assert.deepEqual(predicateGuards(rbPluginIndex(`    scope = scope.where(core: true) unless current_user.has_role?(:admin)`)), none, 'Ruby postfix unless')
})

test('negated boolean role predicate with a denying consequent (or a guard-helper return) keeps its role guard (TP preserved)', () => {
  const admin = (files: Files, premise: boolean, label: string): void => {
    const got = predicateGuards(files)
    assert.deepEqual(got.rules, [['role_call', 'admin']], `${label}: role rule`)
    if (premise) assert.deepEqual(got.premises, [['admin']], `${label}: whitebox premise`)
  }
  admin(goPluginList(`\tif !c.HasRole(models.ROLE_ADMIN) {\n\t\treturn response.Error(403, "Forbidden", nil)\n\t}`), true, 'Go response.Error')
  admin(goPluginList(`\tif !c.HasRole(models.ROLE_ADMIN) {\n\t\tc.JsonApiErr(403, "Permission denied", nil)\n\t\treturn\n\t}`), true, 'Go JsonApiErr')
  admin(goPluginList(`\tif !c.HasRole(models.ROLE_ADMIN) {\n\t\tlog.Warn("denied")\n\t\thttp.Error(w, "denied", http.StatusForbidden)\n\t}`), true, 'Go log then deny')
  admin(tsPluginList(`    if (!req.user.hasRole("admin")) return res.status(403).end()`), true, 'TS inline deny')
  admin(tsPluginList(`    if (!req.user.hasRole("admin")) {\n      filter = "public"\n      throw new ForbiddenException()\n    }`), true, 'TS assignment then deny')
  admin(rbPluginIndex(`    head :forbidden unless current_user.has_role?(:admin)`), true, 'Ruby postfix deny')
  admin(rbPluginIndex(`    unless current_user.has_role?(:admin)\n      head :forbidden\n      return\n    end`), true, 'Ruby unless deny block')
  admin({ 'src/policies/plugin.policy.ts': `export class PluginPolicy {\n  canManage(user) {\n    return user.hasRole("admin")\n  }\n}\n` }, false, 'guard-helper return')
})

// ---- PHP / Laravel: $this->authorize + Policy, Gate::define, route middleware ----------------------------------

test('PHP Laravel: Policy methods, Gate::define abilities, and role: route middleware', () => {
  const method = (n: string, guard = ''): string =>
    `    public function ${n}(Request $request, Workspace $workspace)\n    {\n${guard ? `        ${guard}\n` : ''}        return $workspace;\n    }`
  const build = (twin: Twin): Files => ({
    'app/Http/Controllers/WorkspaceController.php': [
      `<?php`, `namespace App\\Http\\Controllers;`, `class WorkspaceController extends Controller`, `{`,
      method('show'), method('destroy', `$this->authorize('delete', $workspace);`), method('archive', `Gate::authorize('archive-workspace', $workspace);`),
      method('transfer'), method('revokeInvites', twin === 'clean' ? `$this->authorize('delete', $workspace);` : ''), `}`,
    ].join('\n'),
    'routes/api.php': [
      `<?php`,
      `Route::get('/workspaces/{workspace}', [WorkspaceController::class, 'show']);`,
      `Route::post('/workspaces/{workspace}/transfer', [WorkspaceController::class, 'transfer'])->middleware('role:owner');`,
      `Route::delete('/workspaces/{workspace}/invites', [WorkspaceController::class, 'revokeInvites']);`,
    ].join('\n'),
    'app/Policies/WorkspacePolicy.php': [
      `<?php`, `class WorkspacePolicy`, `{`, `    public function delete(User $user, Workspace $workspace): bool`, `    {`,
      `        return $user->membership->role === 'admin';`, `    }`, `}`,
    ].join('\n'),
    'app/Providers/AuthServiceProvider.php': [
      `<?php`, `class AuthServiceProvider extends ServiceProvider`, `{`, `    public function boot(): void`, `    {`,
      `        Gate::define('archive-workspace', function (User $user) {`, `            return $user->membership->role === 'owner';`, `        });`, `    }`, `}`,
    ].join('\n'),
  })
  // Required roles are the majority among guarded siblings (owner x2: Gate + middleware; admin x1: Policy).
  const m = assertTwin('laravel', build, { symbol: 'revokeInvites', roles: ['owner'], language: 'php' })
  assert.equal(m.missingGuardLeads[0]!.routeHint, 'DELETE /workspaces/{workspace}/invites')
  assert.ok(m.rules.some(r => r.guardKind === 'middleware' && r.role === 'owner' && r.enclosingSymbol === 'transfer'))
  assert.ok(m.rules.some(r => r.guardKind === 'policy_method' && r.role === 'admin' && r.enclosingSymbol === 'delete'))
})

// ---- Java / Spring: @PreAuthorize, @Secured, @RolesAllowed ---------------------------------------------------

test('Java Spring: method security annotations', () => {
  const method = (verb: string, path: string, name: string, ann?: string): string =>
    [`    @${verb}Mapping("${path}")`, ...(ann ? [`    ${ann}`] : []), `    public void ${name}(@PathVariable Long id) {`, `        service.${name}(id);`, `    }`].join('\n')
  const build = (twin: Twin): Files => ({
    'src/main/java/com/acme/web/ProjectController.java': [
      `package com.acme.web;`, `@RestController`, `@RequestMapping("/api/projects")`, `public class ProjectController {`,
      method('Get', '/{id}', 'show'),
      method('Delete', '/{id}', 'delete', `@PreAuthorize("hasRole('ADMIN')")`),
      method('Post', '/{id}/archive', 'archive', `@Secured({"ROLE_ADMIN"})`),
      method('Post', '/{id}/transfer', 'transfer', `@RolesAllowed("ADMIN")`),
      method('Post', '/{id}/revoke', 'revokeAccess', twin === 'clean' ? `@PreAuthorize("hasAnyRole('ADMIN', 'OWNER')")` : undefined),
      `}`,
    ].join('\n'),
  })
  const m = assertTwin('spring', build, { symbol: 'revokeAccess', roles: ['admin'], language: 'java' })
  assert.equal(m.missingGuardLeads[0]!.routeHint, 'POST /api/projects/{id}/revoke')
})

// ---- conservative (0-FP) behavior ----------------------------------------------------------------------------

test('no lead without a role-guarded sibling, for self-service / read handlers, or when a deny signal is present', () => {
  const m = modelOf({
    'src/members/members.controller.ts': [
      `@Controller('members')`, `export class MembersController {`,
      ...['remove', 'promote', 'banMember'].flatMap(n => [`  @Post('${n}')`, `  @Roles('OWNER')`, `  async ${n}() {`, `    return 1`, `  }`]),
      `  @Get()`, `  async listMembers() {`, `    return []`, `  }`,
      `  @Post('accept-invite')`, `  async acceptInvite() {`, `    return 1`, `  }`,
      `  @Post('archive')`, `  async archiveMember() {`, `    if (!(await this.policy.check(user))) throw new ForbiddenException()`, `    return 1`, `  }`,
      `}`,
    ].join('\n'),
    'src/projects/projects.controller.ts': [
      `@Controller('projects')`, `export class ProjectsController {`, `  @Delete(':id')`, `  async remove() {`, `    return 1`, `  }`, `}`,
    ].join('\n'),
  })
  assert.deepEqual(m.missingGuardLeads.map(l => l.enclosingSymbol), [], 'read, self-service, deny-signal, and unguarded-resource handlers are never leads')
  assert.ok(m.resourcePolicies.some(r => r.resource === 'members' && r.guardedHandlers === 3))
})

test('empty / missing repo roots yield an empty, untruncated model', () => {
  const m = extractPolicyModel({ repoRoot: join(tmpdir(), 'kovo-policy-model-does-not-exist'), env: {} })
  assert.deepEqual({ rules: m.rules.length, leads: m.missingGuardLeads.length, truncated: m.truncated, files: m.filesScanned }, { rules: 0, leads: 0, truncated: false, files: 0 })
})

test('lead cap is enforced with structured truncation telemetry', () => {
  const files: Record<string, string> = {}
  for (let i = 0; i < 4; i += 1) files[`src/r${i}/r${i}.controller.ts`] = nestController('vulnerable')
  const root = mkdtempSync(join(tmpdir(), 'kovo-policy-model-cap-'))
  try {
    for (const [rel, text] of Object.entries(files)) { mkdirSync(dirname(join(root, rel)), { recursive: true }); writeFileSync(join(root, rel), text, 'utf8') }
    const capped = extractPolicyModel({ repoRoot: root, env: {}, limits: { maxLeads: 2 } })
    assert.equal(capped.missingGuardLeads.length, 2)
    assert.equal(capped.truncated, true)
  } finally { rmSync(root, { recursive: true, force: true }) }
})

// ---- mechanism kit (real twin apps) --------------------------------------------------------------------------

const KIT = join(import.meta.dirname, 'fixtures', 'mechanism-kit-twins')

test('mechanism kit: railforge (Rails before_action) and laradesk (Laravel Policy) twins', { skip: !existsSync(KIT) }, () => {
  for (const [app, symbol, route] of [['railforge', 'update_role', 'PATCH /memberships/:id/role'], ['laradesk', 'promote', 'POST /members/{member}/promote']] as const) {
    const vuln = extractPolicyModel({ repoRoot: join(KIT, app, 'vulnerable'), env: {} }), clean = extractPolicyModel({ repoRoot: join(KIT, app, 'clean'), env: {} })
    assert.ok(vuln.rules.length > 0 && clean.rules.length > 0, `${app}: policy rules extracted`)
    assert.deepEqual([...vuln.roleHierarchy], ['owner'])
    assert.deepEqual(vuln.missingGuardLeads.map(l => [l.enclosingSymbol, l.reason, l.confidence, l.routeHint]), [[symbol, 'role_defining_mutation', 'high', route]])
    assert.equal(clean.missingGuardLeads.length, 0, `${app}: clean twin has zero leads`)
  }
})

test('mechanism kit: edgekit Next server actions flag deleteOrg via the 1-guarded-sibling rule; every clean twin stays at zero', { skip: !existsSync(KIT) }, () => {
  const vuln = extractPolicyModel({ repoRoot: join(KIT, 'edgekit', 'vulnerable'), env: {} })
  assert.deepEqual(vuln.missingGuardLeads.map(l => [l.enclosingSymbol, l.file, l.reason, l.confidence, [...l.requiredRoles], [...l.guardedSiblings]]),
    [['deleteOrg', 'server/actions.ts', 'privileged_sibling_divergence', 'medium', ['owner'], ['changeMemberRole']]])
  assert.equal(vuln.missingGuardLeads[0]!.rolePremise.kind, 'sibling_handler_premise')
  for (const app of ['edgekit', 'railforge', 'laradesk']) {
    assert.equal(extractPolicyModel({ repoRoot: join(KIT, app, 'clean'), env: {} }).missingGuardLeads.length, 0, `${app}: clean twin has zero leads`)
    assert.ok(extractPolicyModel({ repoRoot: join(KIT, app, 'vulnerable'), env: {} }).missingGuardLeads.length >= 1, `${app}: vulnerable twin has a lead`)
  }
})

test("Kovo's own src/ yields zero policy leads (no false positives on a large non-target codebase)", () => {
  const m = extractPolicyModel({ repoRoot: join(import.meta.dirname, '..', 'src'), env: {} })
  assert.ok(m.filesScanned > 100, 'the source walk actually covered src/')
  assert.deepEqual(m.missingGuardLeads.map(l => `${l.file}#${l.enclosingSymbol}`), [])
})

test('1-guarded-sibling rule: only clearly privileged tenant-level actions next to a guarded sibling mutation become leads', () => {
  const ctl = (unguarded: readonly string[], guarded = 'updateSettings', guardedVerb = 'Patch'): Files => ({
    'src/org/org.controller.ts': [
      `@Controller('org')`, `export class OrgController {`,
      `  @${guardedVerb}('${guarded}')`, `  @Roles('ADMIN')`, `  async ${guarded}() {`, `    return 1`, `  }`,
      ...unguarded.flatMap(n => [`  @Post('${n}')`, `  async ${n}() {`, `    return 1`, `  }`]),
      `}`,
    ].join('\n'),
  })
  for (const n of ['deleteWorkspace', 'destroyOrganization', 'transferOwnership', 'rotateApiKey', 'updateBillingPlan', 'grantPermission', 'disableSso']) {
    const leads = modelOf(ctl([n])).missingGuardLeads
    assert.deepEqual(leads.map(l => [l.enclosingSymbol, l.confidence, [...l.requiredRoles]]), [[n, 'medium', ['admin']]], `${n} is a tenant-level privileged action`)
  }
  // Not tenant-level (member removal, invite), self-service, or reads: never a lead from a single guarded sibling.
  for (const n of ['removeTeamMember', 'inviteMember', 'leaveWorkspace', 'deleteOwnAccount', 'listWorkspaces', 'archivePost']) {
    assert.deepEqual(modelOf(ctl([n])).missingGuardLeads.map(l => l.enclosingSymbol), [], `${n} is not a 1-sibling lead`)
  }
  // The single guarded sibling must itself be a mutation: a guarded read does not establish the premise.
  assert.deepEqual(modelOf(ctl(['deleteWorkspace'], 'listAuditLog', 'Get')).missingGuardLeads.map(l => l.enclosingSymbol), [])
})

// ---- Wave 4: NestJS/GraphQL (Twenty), tRPC (Documenso), Next.js App Router (Formbricks) ----------------------

test('TS NestJS/GraphQL (Twenty): @Mutation/@Query route hints (/graphql & /metadata) + @UseGuards(PermissionGuard/AdminGuard)/WorkspacePermission', () => {
  const buildCore = (twin: Twin): Files => ({
    ...NEST_GUARD_BODIES,
    'src/engine/core-modules/workspace/workspace.resolver.ts': [
      `import { UseGuards } from '@nestjs/common'`,
      `import { Mutation, Query, Resolver } from '@nestjs/graphql'`,
      `@Resolver()`,
      `export class WorkspaceResolver {`,
      `  @Query(() => WorkspaceDTO)`,
      `  async currentWorkspace() {`,
      `    return this.svc.current()`,
      `  }`,
      `  @UseGuards(WorkspaceAuthGuard, SettingsPermissionGuard(PermissionFlagType.WORKSPACE))`,
      `  @Mutation(() => WorkspaceDTO, { name: 'updateWorkspaceSettings' })`,
      `  async updateWorkspace(`,
      `    @AuthWorkspace() workspace: Workspace,`,
      `  ): Promise<WorkspaceDTO> {`,
      `    return this.svc.update(workspace.id)`,
      `  }`,
      `  @UseGuards(AdminPanelGuard)`,
      `  @Mutation(() => Boolean)`,
      `  async rotateApiKey() {`,
      `    return this.svc.rotate()`,
      `  }`,
      `  @UseGuards(PermissionGuard(WorkspacePermission.MANAGE_BILLING))`,
      `  @Mutation(() => Boolean)`,
      `  async updateBillingPlan() {`,
      `    return this.svc.billing()`,
      `  }`,
      ...(twin === 'clean' ? [`  @UseGuards(SettingsPermissionGuard(PermissionFlagType.WORKSPACE))`] : []),
      `  @Mutation(() => Boolean, { name: 'deleteWorkspace' })`,
      `  async removeWorkspace(`,
      `    @AuthWorkspace() workspace: Workspace,`,
      `  ): Promise<boolean> {`,
      `    return this.svc.deleteWorkspace(workspace.id)`,
      `  }`,
      `}`,
    ].join('\n'),
  })
  const vulnCore = assertTwin('twenty-graphql', buildCore, { symbol: 'removeWorkspace', roles: ['admin'], language: 'typescript' })
  assert.equal(vulnCore.missingGuardLeads[0]!.routeHint, 'POST /graphql#gql:mutation:deleteWorkspace')
  assert.ok(vulnCore.rolePremises.some(p => p.kind === 'whitebox_guard_premise' && p.operationHint === 'POST /graphql#gql:mutation:updateWorkspaceSettings'))
  assert.ok(vulnCore.rolePremises.some(p => p.kind === 'whitebox_guard_premise' && p.operationHint === 'POST /graphql#gql:mutation:rotateApiKey'))
  assert.ok(vulnCore.rolePremises.some(p => p.kind === 'whitebox_guard_premise' && p.operationHint === 'POST /graphql#gql:mutation:updateBillingPlan'))

  const meta = modelOf({
    ...NEST_GUARD_BODIES,
    'src/engine/metadata-modules/role/role.resolver.ts': [
      `@Resolver()`,
      `export class RoleResolver {`,
      `  @UseGuards(SettingsPermissionGuard(PermissionFlagType.ROLES))`,
      `  @Query(() => [RoleDTO])`,
      `  async getRoles() {`,
      `    return this.svc.findAll()`,
      `  }`,
      `  @UseGuards(SettingsPermissionGuard(PermissionFlagType.ROLES))`,
      `  @Mutation(() => RoleDTO)`,
      `  async updateOneRole() {`,
      `    return this.svc.updateRole()`,
      `  }`,
      `}`,
    ].join('\n'),
  })
  assert.ok(meta.rolePremises.some(p => p.kind === 'whitebox_guard_premise' && p.operationHint === 'POST /graphql#gql:query:getRoles'))
  assert.ok(meta.rolePremises.some(p => p.kind === 'whitebox_guard_premise' && p.operationHint === 'POST /graphql#gql:mutation:updateOneRole'))
})

test('TS tRPC (Documenso): object-property procedures, POST /api/trpc/<router>.<proc> hints, and role-comparison / role-call / role-list guards', () => {
  const buildTrpc = (twin: Twin): Files => ({
    'packages/trpc/server/team-router/router.ts': [
      `export const teamRouter = router({`,
      `  getTeam: authenticatedProcedure`,
      `    .input(z.object({ teamId: z.number() }))`,
      `    .query(async ({ ctx, input }) => {`,
      `      return getTeamById({ teamId: input.teamId, userId: ctx.user.id })`,
      `    }),`,
      `  updateTeam: authenticatedProcedure`,
      `    .meta({`,
      `      openapi: { method: 'POST', path: '/team/update' },`,
      `    })`,
      `    .input(z.object({ teamId: z.number(), name: z.string() }))`,
      `    .mutation(async ({ ctx, input }) => {`,
      `      if (ctx.member.role !== TeamMemberRole.ADMIN) throw new Error('denied')`,
      `      return updateTeam(input)`,
      `    }),`,
      `  updateOrganisationSettings: authenticatedProcedure`,
      `    .input(z.object({ orgId: z.string() }))`,
      `    .mutation(async ({ ctx, input }) => {`,
      `      await requireRole(ctx.member, OrganisationMemberRole.ADMIN)`,
      `      const org = await findOrg({ orgId: input.orgId })`,
      `      return updateOrg(org)`,
      `    }),`,
      `  archiveTeamBilling: authenticatedProcedure`,
      `    .input(z.object({ teamId: z.number() }))`,
      `    .mutation(async ({ ctx, input }) => {`,
      `      if (![TeamMemberRole.ADMIN].includes(ctx.member.role)) throw new Error('denied')`,
      `      const team = await findTeam({ teamId: input.teamId })`,
      `      return archiveBilling(team)`,
      `    }),`,
      `  deleteTeam: authenticatedProcedure`,
      `    .input(z.object({ teamId: z.number() }))`,
      `    .mutation(async ({ ctx, input }) => {`,
      ...(twin === 'clean' ? [`      if (ctx.member.role !== OrganisationMemberRole.ADMIN) throw new Error('denied')`] : []),
      `      return ctx.db.team.delete({ where: { id: input.teamId } })`,
      `    }),`,
      `})`,
    ].join('\n'),
  })
  const vuln = assertTwin('documenso-trpc', buildTrpc, { symbol: 'deleteTeam', roles: ['admin'], language: 'typescript' })
  assert.equal(vuln.missingGuardLeads[0]!.routeHint, 'POST /api/trpc/team.deleteTeam')
  assert.ok(vuln.rolePremises.some(p => p.kind === 'whitebox_guard_premise' && p.operationHint === 'POST /api/trpc/team.updateTeam'))
  assert.ok(vuln.rolePremises.some(p => p.kind === 'whitebox_guard_premise' && p.operationHint === 'POST /api/trpc/team.updateOrganisationSettings'))
  assert.ok(vuln.rolePremises.some(p => p.kind === 'whitebox_guard_premise' && p.operationHint === 'POST /api/trpc/team.archiveTeamBilling'))
})

test('TS Next.js App Router (Formbricks): dynamic [param] segments normalize to canonical :id routeHint', () => {
  const m = modelOf({
    'apps/web/app/api/v1/management/surveys/[surveyId]/route.ts': [
      `export async function DELETE(req: Request) {`,
      `  await requireOrgAdmin(req)`,
      `  return Response.json({ ok: true })`,
      `}`,
    ].join('\n'),
    'apps/web/app/(app)/api/v2/organizations/[organizationId]/members/[memberId]/route.ts': [
      `export async function PATCH(req: Request) {`,
      `  if (membership.role !== 'OWNER') return new Response(null, { status: 403 })`,
      `  return Response.json({ ok: true })`,
      `}`,
    ].join('\n'),
  })
  assert.ok(m.rolePremises.some(p => p.kind === 'whitebox_guard_premise' && p.operationHint === 'DELETE /api/v1/management/surveys/:id'))
  assert.ok(m.rolePremises.some(p => p.kind === 'whitebox_guard_premise' && p.operationHint === 'PATCH /api/v2/organizations/:id/members/:id'))
})

// ---- Wave 5: Cross-file tRPC router sibling grouping + 20-line NestJS decorator lookback ---------------------

test('Wave 5 TS tRPC: one-procedure-per-file router directories group siblings across files (*-router/, routers/<group>/, /trpc/<group>/)', () => {
  const buildTeamRouterDir = (twin: Twin): Files => ({
    'packages/trpc/server/team-router/create-team.ts': [
      `export const createTeamRoute = authenticatedProcedure`,
      `  .input(z.object({ name: z.string() }))`,
      `  .mutation(async ({ ctx, input }) => {`,
      `    if (ctx.member.role !== TeamMemberRole.ADMIN) throw new Error('denied')`,
      `    return createTeam(input)`,
      `  })`,
    ].join('\n'),
    'packages/trpc/server/team-router/invite-member.ts': [
      `export const inviteMemberRoute = authenticatedProcedure`,
      `  .input(z.object({ teamId: z.number(), email: z.string() }))`,
      `  .mutation(async ({ ctx, input }) => {`,
      `    await assertRole(ctx.member, TeamMemberRole.ADMIN)`,
      `    const team = await findTeam({ teamId: input.teamId })`,
      `    return inviteMember(team, input.email)`,
      `  })`,
    ].join('\n'),
    'packages/trpc/server/team-router/update-team-settings.ts': [
      `export const updateTeamSettingsRoute = authenticatedProcedure`,
      `  .input(z.object({ teamId: z.number(), name: z.string() }))`,
      `  .mutation(async ({ ctx, input }) => {`,
      `    if (![TeamMemberRole.ADMIN].includes(ctx.member.role)) throw new Error('denied')`,
      `    const team = await findTeam({ teamId: input.teamId })`,
      `    return updateTeam(team, input.name)`,
      `  })`,
    ].join('\n'),
    'packages/trpc/server/team-router/delete-team.ts': [
      `export const deleteTeamRoute = authenticatedProcedure`,
      `  .input(z.object({ teamId: z.number() }))`,
      `  .mutation(async ({ ctx, input }) => {`,
      ...(twin === 'clean' ? [`    if (ctx.member.role !== TeamMemberRole.ADMIN) throw new Error('denied')`] : []),
      `    return ctx.db.team.delete({ where: { id: input.teamId } })`,
      `  })`,
    ].join('\n'),
  })
  const vuln = assertTwin('trpc-cross-file-dir', buildTeamRouterDir, { symbol: 'deleteTeamRoute', roles: ['admin'], language: 'typescript' })
  assert.equal(vuln.missingGuardLeads[0]!.resource, 'team')
  assert.equal(vuln.missingGuardLeads[0]!.routeHint, 'POST /api/trpc/team.deleteTeam')
  assert.equal(vuln.missingGuardLeads[0]!.rolePremise.kind, 'sibling_handler_premise')
  assert.equal(vuln.missingGuardLeads[0]!.rolePremise.operationHint, 'POST /api/trpc/team.deleteTeam')

  // routers/<group>/*.ts also groups across files; flat /trpc/routers/<router>.ts files stay isolated by file.
  const routersGroup = modelOf({
    ...TRPC_ROLE_BUILDERS,
    'src/server/routers/billing/updatePlan.ts': `export const updatePlanProcedure = adminProcedure.mutation(async () => ({ ok: true }))\n`,
    'src/server/routers/billing/rotateApiKey.ts': `export const rotateApiKeyProcedure = protectedProcedure.mutation(async () => ({ ok: true }))\n`,
  })
  assert.equal(routersGroup.missingGuardLeads.length, 1)
  assert.equal(routersGroup.missingGuardLeads[0]!.routeHint, 'POST /api/trpc/billing.rotateApiKey')
  assert.equal(routersGroup.missingGuardLeads[0]!.resource, 'billing')

  const flatSeparateRouters = modelOf({
    ...TRPC_ROLE_BUILDERS,
    'src/server/trpc/routers/team.ts': `export const deleteTeam = adminProcedure.mutation(async () => ({ ok: true }))\n`,
    'src/server/trpc/routers/billing.ts': `export const deleteBilling = protectedProcedure.mutation(async () => ({ ok: true }))\n`,
  })
  assert.equal(flatSeparateRouters.missingGuardLeads.length, 0, 'distinct router files under /trpc/routers/ must never cross-group')
})

test('Wave 5 TS NestJS: 20-line decorator stack above @Mutation retains @UseGuards without truncation', () => {
  const buildTall = (twin: Twin): Files => ({
    ...NEST_GUARD_BODIES,
    'src/engine/core-modules/workspace/workspace.resolver.ts': [
      `import { UseGuards } from '@nestjs/common'`,
      `import { Mutation, Resolver } from '@nestjs/graphql'`,
      `@Resolver()`,
      `export class WorkspaceResolver {`,
      `  @UseGuards(SettingsPermissionGuard(PermissionFlagType.WORKSPACE))`,
      `  @UseFilters(WorkspaceGraphqlApiExceptionFilter)`,
      `  // Tall decorator/comment stack (20 lines between @UseGuards and method signature)`,
      `  /**`,
      `   * Updates workspace settings for the authenticated tenant.`,
      `   * Line 1`,
      `   * Line 2`,
      `   * Line 3`,
      `   * Line 4`,
      `   * Line 5`,
      `   * Line 6`,
      `   * Line 7`,
      `   * Line 8`,
      `   * Line 9`,
      `   * Line 10`,
      `   */`,
      `  @Mutation(() => WorkspaceDTO, {`,
      `    name: 'updateWorkspaceSettings',`,
      `    nullable: true,`,
      `  })`,
      `  async updateWorkspaceSettings() {`,
      `    return this.svc.update()`,
      `  }`,
      ...(twin === 'clean' ? [`  @UseGuards(SettingsPermissionGuard(PermissionFlagType.WORKSPACE))`] : []),
      `  @Mutation(() => Boolean)`,
      `  async deleteWorkspace() {`,
      `    return this.svc.deleteWorkspace()`,
      `  }`,
      `}`,
    ].join('\n'),
  })
  const vuln = modelOf(buildTall('vulnerable'))
  assert.ok(vuln.rolePremises.some(p => p.kind === 'whitebox_guard_premise' && p.operationHint === 'POST /graphql#gql:mutation:updateWorkspaceSettings'),
    'guard 20 lines above method signature must be captured')
  assert.equal(vuln.missingGuardLeads.length, 1)
  assert.equal(vuln.missingGuardLeads[0]!.enclosingSymbol, 'deleteWorkspace')
  assert.equal(modelOf(buildTall('clean')).missingGuardLeads.length, 0)
})

test('binds Phase-0 Next.js Server Actions onto use-server policyLeads & hostRolePremises (canonical POST <pageRoute>#next-action:<id>; 0 clean-twin leads)', { skip: !existsSync(KIT) }, () => {
  const deleteId = 'a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2'
  const changeId = 'f6e5d4c3b2a1f6e5d4c3b2a1f6e5d4c3b2a1f6e5'
  const actions: readonly NextServerActionBinding[] = [
    { origin: 'http://127.0.0.1:4100', actionId: deleteId, exportName: 'deleteOrg', pageRoute: '/settings' },
    { origin: 'http://127.0.0.1:4100', actionId: changeId, exportName: 'changeMemberRole', pageRoute: '/settings' },
  ]
  const vuln = extractPolicyModel({ repoRoot: join(KIT, 'edgekit', 'vulnerable'), env: {}, runtimeServerActions: actions })
  const clean = extractPolicyModel({ repoRoot: join(KIT, 'edgekit', 'clean'), env: {}, runtimeServerActions: actions })

  assert.equal(clean.missingGuardLeads.length, 0, 'clean twin must still have zero leads when server actions are bound')
  assert.equal(vuln.missingGuardLeads.length, 1)
  const lead = vuln.missingGuardLeads[0]!
  const expectedOpKey = `POST /settings#next-action:${deleteId}`
  assert.equal(lead.enclosingSymbol, 'deleteOrg')
  assert.equal(lead.routeHint, expectedOpKey)
  assert.equal(lead.operationHint, expectedOpKey)
  assert.equal(lead.nextActionId, deleteId)
  assert.equal(lead.rolePremise.operationHint, expectedOpKey)

  const decoded = decodeProtocolRequest({ method: 'POST', path: '/settings', headers: { 'Next-Action': deleteId, Accept: 'text/x-component' }, body: '[]' })
  const hostPremises = buildHostRolePremisesFromPolicy(vuln.rolePremises)
  assert.ok(hostPremises.some(p => p.operationKey === decoded.operationKey && p.requiredRole === 'owner'),
    `hostRolePremises must carry canonical ${decoded.operationKey}, got ${JSON.stringify(hostPremises.map(p => p.operationKey))}`)
  assert.ok(hostPremises.some(p => p.operationKey === `POST /settings#next-action:${changeId}`),
    'guarded server action sibling must also bind its canonical Next-Action operationKey')

  // Post-extraction binding helper produces identical canonical bindings.
  const unbound = extractPolicyModel({ repoRoot: join(KIT, 'edgekit', 'vulnerable'), env: {} })
  const rebound = bindServerActionsToPolicyLeads(unbound.missingGuardLeads, actions)
  assert.equal(rebound[0]?.routeHint, expectedOpKey)
  assert.equal(rebound[0]?.nextActionId, deleteId)
})

// ---- GraphQL mount equivalence + attested sibling premises in `resolveVerifiedRolePremise` ---------------------

/** Twenty-shaped NestJS resolver: three role-guarded mutations beside one unguarded privileged mutation (vulnerable). */
const gqlWorkspaceResolver = (twin: Twin): Files => ({
  ...NEST_GUARD_BODIES,
  'src/engine/core-modules/workspace/workspace.resolver.ts': [
    `@Resolver()`,
    `export class WorkspaceResolver {`,
    `  @Query(() => WorkspaceDTO)`,
    `  async currentWorkspace() {`,
    `    return this.svc.current()`,
    `  }`,
    `  @UseGuards(WorkspaceAuthGuard, SettingsPermissionGuard(PermissionFlagType.WORKSPACE))`,
    `  @Mutation(() => WorkspaceDTO, { name: 'updateWorkspaceSettings' })`,
    `  async updateWorkspace(@AuthWorkspace() workspace: Workspace) {`,
    `    return this.svc.update(workspace.id)`,
    `  }`,
    `  @UseGuards(AdminPanelGuard)`,
    `  @Mutation(() => Boolean)`,
    `  async rotateApiKey() {`,
    `    return this.svc.rotate()`,
    `  }`,
    `  @UseGuards(PermissionGuard(WorkspacePermission.MANAGE_BILLING))`,
    `  @Mutation(() => Boolean)`,
    `  async updateBillingPlan() {`,
    `    return this.svc.billing()`,
    `  }`,
    ...(twin === 'clean' ? [`  @UseGuards(SettingsPermissionGuard(PermissionFlagType.WORKSPACE))`] : []),
    `  @Mutation(() => Boolean, { name: 'deleteWorkspace' })`,
    `  async removeWorkspace(@AuthWorkspace() workspace: Workspace) {`,
    `    return this.svc.deleteWorkspace(workspace.id)`,
    `  }`,
    `}`,
  ].join('\n'),
})

function withRepo<T>(files: Files, fn: (root: string) => T): T {
  const root = mkdtempSync(join(tmpdir(), 'kovo-policy-resolve-'))
  try {
    for (const [rel, text] of Object.entries(files)) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), text, 'utf8')
    }
    return fn(root)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}

test('role premise lookup: any GraphQL transport mount resolves one #gql: operation (never a bare path)', () => {
  const vuln = modelOf(gqlWorkspaceResolver('vulnerable'))
  for (const mount of ['/graphql', '/metadata', '/api/metadata', '/metadata/graphql', '/v1/gql/:tenantId']) {
    const own = resolveVerifiedRolePremise(vuln, `POST ${mount}#gql:mutation:rotateApiKey`)
    assert.equal(own?.kind, 'whitebox_guard_premise', mount)
    assert.equal(own?.operationKey, canonicalRoleOperationKey(`POST ${mount}#gql:mutation:rotateApiKey`))
  }
  for (const miss of [
    'POST /metadata#gql:mutation:unknownField',
    'POST /metadata#gql:query:rotateApiKey',
    'POST /metadata',
    'POST /graphql',
    'POST /metadata#rotateApiKey',
    'POST /metadata#trpc:rotateApiKey',
  ]) {
    assert.equal(resolveVerifiedRolePremise(vuln, miss), undefined, miss)
  }
  const clean = modelOf(gqlWorkspaceResolver('clean'))
  const guarded = resolveVerifiedRolePremise(clean, 'POST /metadata#gql:mutation:deleteWorkspace')
  assert.equal(guarded?.kind, 'whitebox_guard_premise', 'the clean twin resolves its OWN guard over /metadata')
})

test('role premise lookup: an unguarded mutation resolves through its attested sibling guard (both mounts)', () => {
  withRepo(gqlWorkspaceResolver('vulnerable'), root => {
    const model = extractPolicyModel({ repoRoot: root, env: {} })
    for (const mount of ['/graphql', '/metadata']) {
      const key = `POST ${mount}#gql:mutation:deleteWorkspace`
      const hit = resolveVerifiedRolePremise(model, key)
      assert.equal(hit?.kind, 'sibling_handler_premise', mount)
      assert.equal(hit?.requiredRole, 'admin')
      assert.equal(hit?.operationKey, key)
      const auto = autoResolvedRolePremises(root, key)
      assert.equal(auto.kind, 'sibling_handler_premise')
      assert.ok(auto.premises.every(p => p.operationKey === key && p.hostVerified === true), mount)
    }
    // The sibling attestation still sees the probed handler as weaker: its OWN lookup ignores the sibling premise.
    const attested = attestSiblingRolePremise(root, 'removeWorkspace', 'rotateApiKey', {
      operationKey: 'POST /metadata#gql:mutation:deleteWorkspace',
    })
    assert.equal(attested.attested, true, JSON.stringify(attested))
  })
})

test('role premise lookup: a sibling premise without a verified same-scope guard of its tier never resolves (0 FP)', () => {
  const op = 'POST /graphql#gql:mutation:deleteWorkspace'
  const sibling: PolicyModel['rolePremises'][number] = {
    kind: 'sibling_handler_premise',
    resource: 'workspace',
    operationHint: op,
    requiredRoles: ['admin'],
    file: 'src/workspace/workspace.resolver.ts',
    line: 20,
    evidenceSummary: '1 sibling handler(s) on workspace (rotateApiKey) enforce admin; removeWorkspace enforces no role guard',
  }
  const guard = (over: Partial<PolicyModel['rolePremises'][number]>): PolicyModel['rolePremises'][number] => ({
    kind: 'whitebox_guard_premise',
    resource: 'workspace',
    operationHint: 'POST /graphql#gql:mutation:rotateApiKey',
    requiredRoles: ['admin'],
    file: 'src/workspace/workspace.resolver.ts',
    line: 10,
    evidenceSummary: 'role_decorator on rotateApiKey requires admin',
    ...over,
  })
  const lookup = (premises: PolicyModel['rolePremises'], key = op) => resolveVerifiedRolePremise({ rolePremises: premises }, key)
  assert.equal(lookup([sibling, guard({})])?.requiredRole, 'admin', 'positive control')
  assert.equal(lookup([sibling, guard({})], 'POST /metadata#gql:mutation:deleteWorkspace')?.kind, 'sibling_handler_premise')
  assert.equal(lookup([sibling]), undefined, 'no guarded sibling')
  assert.equal(lookup([sibling, guard({ file: 'src/other/other.resolver.ts' })]), undefined, 'guard in another scope')
  assert.equal(lookup([sibling, guard({ resource: 'billing' })]), undefined, 'guard on another resource')
  assert.equal(lookup([sibling, guard({ requiredRoles: ['manager'] })]), undefined, 'guard below the premise tier')
  assert.equal(lookup([sibling, guard({ requiredRoles: ['member'] })]), undefined, 'unprivileged guard')
  assert.equal(lookup([sibling, guard({ kind: 'schema_role_annotation' })]), undefined, 'only white-box guards attest')
  const self = lookup([sibling, guard({ operationHint: op })])
  assert.equal(self?.kind, 'whitebox_guard_premise', "the probed operation's own guard binds as itself, never as sibling attestation")
  const read = { ...sibling, operationHint: 'POST /graphql#gql:query:workspaceAuditLog' }
  const readGuard = guard({ operationHint: 'POST /graphql#gql:query:workspaceSettings' })
  assert.equal(lookup([read, readGuard], read.operationHint), undefined, 'a read never binds a sibling inference')
  const restRead = { ...sibling, operationHint: 'GET /workspaces/:id/audit' }
  assert.equal(lookup([restRead, guard({})], 'GET /workspaces/:id/audit'), undefined)
})
