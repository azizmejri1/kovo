/**
 * Polyglot canonical-OperationKey role premises: NestJS GraphQL class / factory guards, Rails Pundit headless (symbol)
 * policies, Go RBAC permission evaluators resolved through `RoleRegistration` grant tables, and Java JAX-RS resources
 * (interface `@Path` + implementing bodies, `Right.X` checks with structural right implication). Every positive case
 * has a clean-twin / open-route negative control that must emit ZERO premises, and every premise key is the canonical
 * `OperationKey`. `resolveVerifiedRolePremise` is the one fail-closed lookup consumers use.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import {
  extractPolicyModel,
  type PolicyModel,
} from '../src/server/discovery/audit/policy-model-extractor.ts'
import {
  attestSiblingRolePremise,
  resolveVerifiedRolePremise,
} from '../src/server/discovery/audit/sibling-role-attestation.ts'
import { mintOperationKey } from '../src/server/protocol/operation-key.ts'

type Files = Readonly<Record<string, string>>

function withRepo<T>(files: Files, fn: (root: string) => T): T {
  const root = mkdtempSync(join(tmpdir(), 'kovo-polyglot-c25-'))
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
const modelOf = (files: Files): PolicyModel =>
  withRepo(files, root => extractPolicyModel({ repoRoot: root, env: {} }))
const premises = (m: PolicyModel): string[] =>
  m.rolePremises
    .filter(p => p.kind === 'whitebox_guard_premise')
    .map(p => `${p.operationHint} [${p.requiredRoles.join('|')}]`)
    .sort()

// ---- NestJS GraphQL -----------------------------------------------------------------------------------------------

const nestGuard = (check: string): string => `
import { CanActivate, ExecutionContext, ForbiddenException, mixin, Type } from '@nestjs/common'
export const SettingsPermissionsGuard = (flag: string): Type<CanActivate> =>
  mixin(class implements CanActivate {
    canActivate(context: ExecutionContext): boolean {
      const req = context.switchToHttp().getRequest()
      if (!req.user.permissionFlags.includes(${check})) throw new ForbiddenException()
      return true
    }
  })
`
const nestResolver = `
import { Mutation, Query, Resolver, UseGuards } from '@nestjs/graphql'
@UseGuards(
  WorkspaceAuthGuard,
  SettingsPermissionsGuard(PermissionFlagType.API_KEYS),
)
@Resolver(() => ApiKey)
export class ApiKeyResolver {
  @Mutation(() => ApiKey)
  async deleteApiKey(@Args('id') id: string) {
    return this.svc.delete(id)
  }

  @Query(() => [ApiKey], { name: 'apiKeys' })
  async list() {
    return this.svc.list()
  }
}
`
const openResolver = `
import { Query, Resolver, UseGuards } from '@nestjs/graphql'
@Resolver()
@UseGuards(WorkspaceAuthGuard)
export class ViewResolver {
  @Query(() => [View])
  async views() {
    return this.svc.list()
  }
}
`

test('NestJS: a class-level composed permission factory propagates onto @Mutation / @Query canonical gql keys', () => {
  const m = modelOf({
    'src/guards/settings-permissions.guard.ts': nestGuard('PermissionFlagType.SETTINGS'),
    'src/api-key/api-key.resolver.ts': nestResolver,
    'src/view/view.resolver.ts': openResolver,
  })
  assert.deepEqual(premises(m), [
    'POST /graphql#gql:mutation:deleteApiKey [admin]',
    'POST /graphql#gql:query:apiKeys [admin]',
  ])
})

test('NestJS clean twin: a dynamic-flag factory body and an authn-only resolver emit ZERO premises', () => {
  const m = modelOf({
    'src/guards/settings-permissions.guard.ts': nestGuard('flag'),
    'src/api-key/api-key.resolver.ts': nestResolver,
    'src/view/view.resolver.ts': openResolver,
  })
  assert.deepEqual(premises(m), [])
})

// ---- Rails Pundit ---------------------------------------------------------------------------------------------------

const railsApp = (createQuery: string): Files => ({
  'config/routes.rb': `Rails.application.routes.draw do
  namespace :api do
    namespace :v1 do
      resources :accounts, only: [:show] do
        scope module: :accounts do
          namespace :integrations do
            resources :hooks, only: [:create, :update, :destroy] do
              post :process_event, on: :member
            end
          end
          resources :summary_reports, only: [] do
            collection do
              get :agent
            end
          end
        end
      end
    end
  end
end
`,
  'app/controllers/application_controller.rb': `class ApplicationController < ActionController::Base
  include Pundit::Authorization
end
`,
  'app/controllers/api/v1/accounts/base_controller.rb': `class Api::V1::Accounts::BaseController < ApplicationController
  before_action :authenticate_user!
end
`,
  'app/controllers/api/v1/accounts/integrations/hooks_controller.rb': `class Api::V1::Accounts::Integrations::HooksController < Api::V1::Accounts::BaseController
  before_action :check_authorization

  def create
    @hook = Current.account.hooks.create!(permitted_params)
  end

  def update
    @hook.update!(permitted_params)
  end

  def process_event
    render json: { ok: true }
  end

  def destroy
    @hook.destroy!
    head :ok
  end

  private

  def check_authorization
    authorize(:hook)
  end
end
`,
  'app/controllers/api/v1/accounts/summary_reports_controller.rb': `class Api::V1::Accounts::SummaryReportsController < Api::V1::Accounts::BaseController
  before_action :check_authorization

  def agent
    render json: {}
  end

  private

  def check_authorization
    authorize :report, :view?
  end
end
`,
  'app/policies/application_policy.rb': `class ApplicationPolicy
  def initialize(user_context, record)
    @account_user = user_context[:account_user]
    @record = record
  end
end
`,
  'app/policies/hook_policy.rb': `class HookPolicy < ApplicationPolicy
  def create?
    ${createQuery}
  end

  def update?
    ${createQuery}
  end

  def process_event?
    true
  end

  def destroy?
    ${createQuery}
  end
end
`,
  'app/policies/report_policy.rb': `class ReportPolicy < ApplicationPolicy
  def view?
    ${createQuery}
  end
end
`,
})

test('Rails: headless Pundit symbol policies (authorize(:hook), authorize :report, :view?) bind admin premises to routes', () => {
  const m = modelOf(railsApp('@account_user.administrator?'))
  assert.deepEqual(premises(m), [
    'DELETE /api/v1/accounts/:account_id/integrations/hooks/:id [admin]',
    'GET /api/v1/accounts/:account_id/summary_reports/agent [admin]',
    'PATCH /api/v1/accounts/:account_id/integrations/hooks/:id [admin]',
    'POST /api/v1/accounts/:account_id/integrations/hooks [admin]',
    'PUT /api/v1/accounts/:account_id/integrations/hooks/:id [admin]',
  ])
  assert.ok(
    !premises(m).some(p => p.includes('process_event')),
    'an open (`true`) policy query never over-claims',
  )
})

test('Rails clean twin: member-open symbol policies emit ZERO premises', () => {
  const m = modelOf(railsApp('@account_user.administrator? || @account_user.agent?'))
  assert.deepEqual(premises(m), [])
})

// ---- Go RBAC permission evaluators ----------------------------------------------------------------------------------

const goApp = (writerGrants: string): Files => ({
  'pkg/api/accesscontrol.go': `package api
func (hs *HTTPServer) declareFixedRoles() error {
	usersReader := ac.RoleRegistration{
		Role: ac.RoleDTO{
			Name: "fixed:org.users:reader",
			Permissions: []ac.Permission{
				{Action: ac.ActionOrgUsersRead, Scope: ac.ScopeUsersAll},
			},
		},
		Grants: []string{string(org.RoleAdmin), string(org.RoleViewer)},
	}
	usersWriter := ac.RoleRegistration{
		Role: ac.RoleDTO{
			Name: "fixed:org.users:writer",
			Permissions: ac.ConcatPermissions(usersReader.Role.Permissions, []ac.Permission{
				{Action: ac.ActionOrgUsersAdd, Scope: ac.ScopeUsersAll},
				{Action: ac.ActionOrgUsersRemove, Scope: ac.ScopeUsersAll},
			}),
		},
		Grants: []string{${writerGrants}},
	}
	return hs.ac.DeclareFixedRoles(usersReader, usersWriter)
}
`,
  'pkg/api/api.go': `package api
func (hs *HTTPServer) registerRoutes() {
	reqSignedIn := middleware.ReqSignedIn
	authorize := ac.Middleware(hs.AccessControl)
	r := hs.RouteRegister
	r.Group("/api", func(apiRoute routing.RouteRegister) {
		apiRoute.Group("/org", func(orgRoute routing.RouteRegister) {
			orgRoute.Get("/users", authorize(ac.EvalPermission(ac.ActionOrgUsersRead)), routing.Wrap(hs.GetOrgUsers))
			orgRoute.Post("/users", authorize(ac.EvalPermission(ac.ActionOrgUsersAdd)), routing.Wrap(hs.AddOrgUser))
			orgRoute.Delete("/users/:userId", authorize(ac.EvalPermission(ac.ActionOrgUsersRemove, userIDScope)), routing.Wrap(hs.RemoveOrgUser))
			orgRoute.Patch("/users/:userId", authorize(ac.EvalPermission(ac.ActionOrgUsersUnregistered)), routing.Wrap(hs.UpdateOrgUser))
		})
	}, reqSignedIn)
}
`,
  'pkg/api/org_users.go': `package api
func (hs *HTTPServer) GetOrgUsers(c *Ctx) response.Response { return nil }
func (hs *HTTPServer) AddOrgUser(c *Ctx) response.Response { return nil }
func (hs *HTTPServer) RemoveOrgUser(c *Ctx) response.Response { return nil }
func (hs *HTTPServer) UpdateOrgUser(c *Ctx) response.Response { return nil }
`,
})

test('Go: a scope-less EvalPermission whose action only admin is granted binds an admin premise to the full route', () => {
  const m = modelOf(goApp('string(org.RoleAdmin)'))
  // GET: a Viewer grant opens it; DELETE: a scoped evaluator (resource principals); PATCH: unregistered action.
  assert.deepEqual(premises(m), ['POST /api/org/users [admin]'])
})

test('Go clean twin: an Editor (lower ladder role) grant opens the evaluator => ZERO premises', () => {
  assert.deepEqual(premises(modelOf(goApp('string(org.RoleAdmin), string(org.RoleEditor)'))), [])
  assert.deepEqual(
    premises(modelOf(goApp('ac.SomeCustomPrincipal'))),
    [],
    'an unrecognized grant is fail-closed',
  )
})

// ---- Java JAX-RS --------------------------------------------------------------------------------------------------

const RIGHT = `package org.example.security;
public final class Right
{
    public static final Right VIEW;
    public static final Right ADMIN;
    public static final Right PROGRAM;
    static {
        VIEW = new Right("view", ALLOW, DENY, true, null, WIKI_ALL, true);
        ADMIN = new Right("admin", DENY, ALLOW, false,
            new RightSet(VIEW), WIKI_ONLY, false);
        PROGRAM = new Right("programming", DENY, ALLOW, false,
            new RightSet(VIEW, ADMIN), FARM_ONLY, true);
    }
}
`
const jobsIface = `package org.example.rest.resources;
@Path("/" + JobsResource.NAME)
public interface JobsResource
{
    String NAME = "jobs";

    /** Start a job. */
    @PUT
    JobStatus executeJob(@QueryParam("jobType") String jobType, JobRequest jobRequest) throws RestException;
}
`
const jobsImpl = (check: string): string => `package org.example.rest.internal;
@Component
public class JobsResourceImpl extends BaseResource implements JobsResource
{
    @Override
    public JobStatus executeJob(String jobType, JobRequest request) throws RestException
    {
${check}
        return this.executor.execute(jobType, request);
    }
}
`
const PROGRAM_CHECK = `        if (!this.authorization.hasAccess(Right.PROGRAM, null)) {
            throw new WebApplicationException(Status.UNAUTHORIZED);
        }`
const wikiResource = `package org.example.rest.internal;
@Path("/wikis/{wikiName: [a-z]+}")
public class WikiResourceImpl extends BaseResource
{
    @PUT
    @Path("/config")
    public Response updateConfig(@PathParam("wikiName") String wikiName, String body) throws RestException
    {
        this.authorization.checkAccess(Right.ADMIN, new WikiReference(wikiName));
        return Response.ok().build();
    }

    @POST
    @Path("/pages")
    @RolesAllowed("admin")
    public Response importPages(@PathParam("wikiName") String wikiName) throws RestException
    {
        return Response.ok().build();
    }

    @GET
    public Wiki get(@PathParam("wikiName") String wikiName) throws RestException
    {
        if (this.authorization.hasAccess(Right.ADMIN, null)) {
            return this.full(wikiName);
        }
        return this.summary(wikiName);
    }

    @DELETE
    public Response delete(@PathParam("wikiName") String wikiName) throws RestException
    {
        if (!this.authorization.hasAccess(Right.ADMIN, null) && !this.isOwner(wikiName)) {
            throw new WebApplicationException(Status.FORBIDDEN);
        }
        return Response.ok().build();
    }
}
`
const javaApp = (check: string): Files => ({
  'core/security/src/main/java/org/example/security/Right.java': RIGHT,
  'rest/api/src/main/java/org/example/rest/resources/JobsResource.java': jobsIface,
  'rest/server/src/main/java/org/example/rest/internal/JobsResourceImpl.java': jobsImpl(check),
  'rest/server/src/main/java/org/example/rest/internal/WikiResourceImpl.java': wikiResource,
})

test('Java JAX-RS: interface @Path + implementing body, Allman methods, @RolesAllowed and implied rights bind premises', () => {
  assert.deepEqual(premises(modelOf(javaApp(PROGRAM_CHECK))), [
    'POST /wikis/{wikiName}/pages [admin]', // method-level @RolesAllowed never leaks onto sibling methods
    'PUT /jobs [admin]', // Right.PROGRAM implies Right.ADMIN (structural initializer reference)
    'PUT /wikis/{wikiName}/config [admin]', // bare checkAccess statement throws by contract
  ])
})

test('Java clean twin: view rights, nested / non-throwing / compound checks and unresolved rights emit ZERO premises', () => {
  const view = `        this.authorization.checkAccess(Right.VIEW, null);`
  const nested = `        if (request != null) {\n            this.authorization.checkAccess(Right.ADMIN, null);\n        }`
  for (const check of [view, nested, '']) {
    const hits = premises(modelOf(javaApp(check)))
    assert.ok(
      !hits.some(p => p.startsWith('PUT /jobs')),
      `no premise for: ${check || '(no check)'}`,
    )
  }
  const noRightClass = modelOf({
    ...javaApp(PROGRAM_CHECK),
    'core/security/src/main/java/org/example/security/Right.java': '',
  })
  assert.ok(
    !premises(noRightClass).some(p => p.startsWith('PUT /jobs')),
    'an unresolvable right never maps to a role',
  )
  const all = premises(modelOf(javaApp(PROGRAM_CHECK)))
  assert.ok(
    !all.some(p => p.startsWith('GET ') || p.startsWith('DELETE ')),
    'branch-only / compound checks prove nothing',
  )
})

// ---- canonical OperationKey + resolveVerifiedRolePremise ---------------------------------------------------------

test('every extracted premise key is the canonical OperationKey', () => {
  const models = [
    modelOf({
      'src/guards/settings-permissions.guard.ts': nestGuard('PermissionFlagType.SETTINGS'),
      'src/api-key/api-key.resolver.ts': nestResolver,
    }),
    modelOf(railsApp('@account_user.administrator?')),
    modelOf(goApp('string(org.RoleAdmin)')),
    modelOf(javaApp(PROGRAM_CHECK)),
  ]
  for (const m of models) {
    assert.ok(m.rolePremises.length > 0)
    for (const p of m.rolePremises) {
      const [method, endpoint] = p.operationHint.split(' ')
      assert.equal(p.operationHint, mintOperationKey({ method, endpoint }), p.operationHint)
    }
  }
})

test('resolveVerifiedRolePremise: one fail-closed lookup across route shapes (param-agnostic, gql suffix)', () => {
  const java = modelOf(javaApp(PROGRAM_CHECK))
  assert.equal(resolveVerifiedRolePremise(java, 'put /jobs')?.requiredRole, 'admin')
  assert.equal(resolveVerifiedRolePremise(java, 'PUT /wikis/:wiki/config')?.requiredRole, 'admin')
  assert.equal(
    resolveVerifiedRolePremise(java, 'GET /wikis/:wiki'),
    undefined,
    'an unguarded route never resolves',
  )
  assert.equal(resolveVerifiedRolePremise(java, 'PUT /unknown'), undefined)
  const nest = modelOf({
    'src/guards/settings-permissions.guard.ts': nestGuard('PermissionFlagType.SETTINGS'),
    'src/api-key/api-key.resolver.ts': nestResolver,
  })
  const gql = resolveVerifiedRolePremise(nest, 'POST /graphql#gql:mutation:deleteApiKey')
  assert.equal(gql?.requiredRole, 'admin')
  assert.equal(gql?.kind, 'whitebox_guard_premise')
  assert.equal(resolveVerifiedRolePremise(nest, 'POST /graphql#gql:mutation:otherField'), undefined)
  // A key bound only by a sibling-handler premise (an UNGUARDED handler) never resolves.
  const siblingOnly: Pick<PolicyModel, 'rolePremises'> = {
    rolePremises: [
      {
        kind: 'sibling_handler_premise',
        resource: 'teams',
        operationHint: 'DELETE /teams/:id',
        requiredRoles: ['admin'],
        file: 'a.ts',
        line: 1,
        evidenceSummary: 'x',
      },
    ],
  }
  assert.equal(resolveVerifiedRolePremise(siblingOnly, 'DELETE /teams/:id'), undefined)
})

test("sibling attestation consults the replayed operation's own verified premise (handler_not_weaker, fail-closed)", () => {
  const files: Files = {
    'app/controllers/teams_controller.rb': `class TeamsController < ApplicationController
  def destroy
    raise Forbidden unless current_user.admin?
    Team.find(params[:id]).destroy!
  end

  def archive
    Team.find(params[:id]).update!(archived: true)
  end
end
`,
    'config/routes.rb': `Rails.application.routes.draw do
  resources :teams, only: [:destroy] do
    post :archive, on: :member
  end
end
`,
  }
  withRepo(files, root => {
    const free = attestSiblingRolePremise(root, 'archive', 'destroy')
    assert.equal(free.attested, true, 'the unguarded sibling is weaker than the admin-guarded one')
    const guardedOp = attestSiblingRolePremise(root, 'archive', 'destroy', {
      operationKey: 'DELETE /teams/:team_id',
    })
    assert.deepEqual(guardedOp, { attested: false, reason: 'handler_not_weaker' })
  })
})
