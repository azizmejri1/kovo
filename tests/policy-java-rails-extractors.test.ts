/**
 * Rails role predicates (`administrator?` / `super_admin?` / `role?(:admin)`, `before_action` helpers, Pundit policy
 * bodies) and Java role guards (Spring SpEL `@PreAuthorize`, `@Secured`, `@RolesAllowed`, XWiki `checkAccess(Right.ADMIN)`)
 * become white-box role premises; authentication-only checks and any guard that also admits ordinary members stay silent.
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
import { springExpressionRoles } from '../src/server/discovery/audit/policy-java-rails-extractors.ts'

type Files = Readonly<Record<string, string>>

function modelOf(files: Files): PolicyModel {
  const root = mkdtempSync(join(tmpdir(), 'kovo-policy-jr-'))
  try {
    for (const [rel, text] of Object.entries(files)) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), text, 'utf8')
    }
    return extractPolicyModel({ repoRoot: root, env: {} })
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}

const premises = (m: PolicyModel): Array<[string, string]> =>
  m.rolePremises
    .filter(p => p.kind === 'whitebox_guard_premise')
    .map(p => [p.operationHint, p.requiredRoles.join('|')])

const rbController = (name: string, body: readonly string[]): Files => ({
  [`app/controllers/api/${name}_controller.rb`]: [
    `class Api::${name[0]!.toUpperCase()}${name.slice(1)}Controller < ApplicationController`,
    ...body,
    `end`,
    ``,
  ].join('\n'),
})

const javaController = (
  cls: string,
  base: string,
  methods: readonly string[],
  classAnn: readonly string[] = [],
): Files => ({
  [`src/main/java/com/acme/web/${cls}.java`]: [
    `package com.acme.web;`,
    ...classAnn,
    `@RestController`,
    `@RequestMapping("${base}")`,
    `public class ${cls} {`,
    ...methods,
    `}`,
    ``,
  ].join('\n'),
})
const javaMethod = (
  anns: readonly string[],
  mapping: string,
  sig: string,
  stmt = 'service.run(id);',
): string =>
  [
    ...anns.map(a => `    ${a}`),
    `    ${mapping}`,
    `    public void ${sig} {`,
    `        ${stmt}`,
    `    }`,
  ].join('\n')

// ---- Rails ---------------------------------------------------------------------------------------------------

test('Rails: deny-unless administrator? / super_admin? / role?(:admin) predicates yield role premises', () => {
  const m = modelOf({
    ...rbController('widgets', [
      `  def destroy`,
      `    return head :unauthorized unless current_user.administrator?`,
      `    Widget.find(params[:id]).destroy!`,
      `  end`,
      ``,
      `  def update`,
      `    raise Pundit::NotAuthorizedError unless Current.user.super_admin?`,
      `    Widget.find(params[:id]).update!(enabled: true)`,
      `  end`,
      ``,
      `  def archive`,
      `    unless current_user.role?(:admin)`,
      `      head :forbidden`,
      `      return`,
      `    end`,
      `    Widget.find(params[:id]).archive!`,
      `  end`,
    ]),
  })
  assert.deepEqual(premises(m).sort(), [
    ['archive', 'admin'],
    ['destroy', 'admin'],
    ['update', 'superadmin'],
  ])
})

test('Rails: before_action helper (only:) and Pundit policy body resolve administrator? roles', () => {
  const m = modelOf({
    ...rbController('hooks', [
      `  before_action :check_authorization, only: [:destroy]`,
      ``,
      `  def show`,
      `    render json: Hook.find(params[:id])`,
      `  end`,
      ``,
      `  def destroy`,
      `    Hook.find(params[:id]).destroy!`,
      `  end`,
      ``,
      `  private`,
      ``,
      `  def check_authorization`,
      `    raise Pundit::NotAuthorizedError unless Current.account_user&.administrator?`,
      `  end`,
    ]),
    ...rbController('inboxes', [
      `  def destroy`,
      `    @inbox = Inbox.find(params[:id])`,
      `    authorize @inbox, :destroy?`,
      `    @inbox.destroy!`,
      `  end`,
    ]),
    'app/policies/inbox_policy.rb': [
      `class InboxPolicy < ApplicationPolicy`,
      `  def destroy?`,
      `    @account_user.administrator?`,
      `  end`,
      `end`,
      ``,
    ].join('\n'),
  })
  const got = premises(m)
  assert.ok(
    got.some(([op, r]) => op === 'destroy' && r === 'admin'),
    JSON.stringify(got),
  )
  assert.ok(!got.some(([op]) => op === 'show'), 'only: [:destroy] keeps show unguarded')
  const files = m.rolePremises.map(p => p.file)
  assert.ok(
    files.includes('app/controllers/api/hooks_controller.rb') &&
      files.includes('app/controllers/api/inboxes_controller.rb'),
  )
})

test('Rails 0-FP: authentication-only, member-or-admin, and grant-branch predicates never claim a role', () => {
  const m = modelOf({
    ...rbController('notes', [
      `  before_action :authenticate_user!`,
      ``,
      `  def destroy`,
      `    Note.find(params[:id]).destroy!`,
      `  end`,
    ]),
    ...rbController('labels', [
      `  def destroy`,
      `    return head :unauthorized unless current_user.administrator? || current_user.agent?`,
      `    Label.find(params[:id]).destroy!`,
      `  end`,
      ``,
      `  def index`,
      `    @labels = current_user.administrator? ? Label.all : current_user.labels`,
      `  end`,
      ``,
      `  def update`,
      `    if current_user.administrator?`,
      `      @label.update!(params.permit(:color, :system))`,
      `    else`,
      `      @label.update!(params.permit(:color))`,
      `    end`,
      `  end`,
    ]),
    ...rbController('macros', [
      ...['admin_or_agent', 'non_admin', 'admin_mode', 'adminable'].flatMap(pred => [
        `  def destroy_${pred}`,
        `    return head :forbidden unless current_user.${pred}?`,
        `    Macro.find(params[:id]).destroy!`,
        `  end`,
        ``,
      ]),
    ]),
    'app/policies/label_policy.rb': [
      `class LabelPolicy < ApplicationPolicy`,
      `  def destroy?`,
      `    @account_user.administrator? || @account_user.agent?`,
      `  end`,
      `end`,
      ``,
    ].join('\n'),
  })
  assert.deepEqual(premises(m), [])
  assert.equal(m.missingGuardLeads.length, 0)
})

test('Rails: unguarded privileged sibling of administrator?-guarded actions becomes a BFLA lead (clean twin silent)', () => {
  const build = (clean: boolean): Files =>
    rbController('agents', [
      ...['destroy', 'update_role', 'bulk_invite'].flatMap(a => [
        `  def ${a}`,
        `    return head :forbidden unless Current.account_user.administrator?`,
        `    Agent.find(params[:id]).${a}!`,
        `  end`,
        ``,
      ]),
      `  def revoke_access`,
      ...(clean ? [`    return head :forbidden unless Current.account_user.administrator?`] : []),
      `    Agent.find(params[:id]).revoke!`,
      `  end`,
    ])
  const vuln = modelOf(build(false)),
    clean = modelOf(build(true))
  const lead = vuln.missingGuardLeads.find(l => l.enclosingSymbol === 'revoke_access')
  assert.ok(lead, JSON.stringify(vuln.missingGuardLeads.map(l => l.enclosingSymbol)))
  assert.deepEqual([...lead.requiredRoles], ['admin'])
  assert.equal(lead.language, 'ruby')
  assert.equal(clean.missingGuardLeads.length, 0)
})

// ---- Java / Spring / JAX-RS / XWiki ---------------------------------------------------------------------------

test('Spring SpEL evaluation: every disjunct must require a privileged role', () => {
  const tools = {
    rolesInArgs: (t: string) =>
      /ADMIN/i.test(t)
        ? ['admin']
        : /OWNER/i.test(t)
          ? ['owner']
          : /MEMBER/i.test(t)
            ? ['member']
            : [],
    rolesInName: () => [],
    privRoles: (r: readonly string[]) => r.filter(x => x === 'admin' || x === 'owner'),
    rankRoles: (r: readonly string[]) => [...new Set(r)].sort(),
  }
  assert.deepEqual(springExpressionRoles(`hasRole('ADMIN')`, tools), ['admin'])
  assert.deepEqual(springExpressionRoles(`hasAnyRole('ADMIN', 'OWNER')`, tools), ['admin', 'owner'])
  assert.deepEqual(
    springExpressionRoles(`isAuthenticated() and hasAuthority('ROLE_ADMIN')`, tools),
    ['admin'],
  )
  assert.deepEqual(
    springExpressionRoles(
      `(hasRole('ADMIN') or hasRole('OWNER')) and isFullyAuthenticated()`,
      tools,
    ),
    ['admin', 'owner'],
  )
  assert.deepEqual(springExpressionRoles(`hasAnyRole('ADMIN', 'USER')`, tools), [])
  assert.deepEqual(springExpressionRoles(`hasRole('ADMIN') or #id == principal.id`, tools), [])
  assert.deepEqual(springExpressionRoles(`hasRole('ADMIN') || permitAll()`, tools), [])
  assert.deepEqual(springExpressionRoles(`!hasRole('ADMIN')`, tools), [])
  assert.deepEqual(springExpressionRoles(`isAuthenticated()`, tools), [])
})

test('Spring: @PreAuthorize / @Secured / @RolesAllowed admin guards yield premises with route hints', () => {
  const m = modelOf(
    javaController('UserController', '/api/users', [
      javaMethod(
        [`@PreAuthorize("hasRole('ADMIN')")`],
        `@DeleteMapping("/{id}")`,
        `deleteUser(@PathVariable Long id)`,
      ),
      javaMethod(
        [`@Secured("ROLE_ADMIN")`],
        `@PostMapping("/{id}/promote")`,
        `promoteUser(@PathVariable Long id)`,
      ),
      javaMethod(
        [`@RolesAllowed({"admin", "owner"})`],
        `@PostMapping("/{id}/ban")`,
        `banUser(@PathVariable Long id)`,
      ),
      javaMethod(
        [`@PreAuthorize("isAuthenticated()")`],
        `@GetMapping("/{id}")`,
        `getUser(@PathVariable Long id)`,
      ),
    ]),
  )
  assert.deepEqual(premises(m).sort(), [
    ['DELETE /api/users/{id}', 'admin'],
    ['POST /api/users/{id}/ban', 'owner|admin'],
    ['POST /api/users/{id}/promote', 'admin'],
  ])
})

test('Spring 0-FP: member-admitting role lists, owner-or-admin SpEL, auth-only, and method @PermitAll overrides', () => {
  const m = modelOf({
    ...javaController('DocController', '/api/docs', [
      javaMethod(
        [`@PreAuthorize("hasAnyRole('ADMIN', 'USER')")`],
        `@DeleteMapping("/{id}")`,
        `deleteDoc(@PathVariable Long id)`,
      ),
      javaMethod(
        [`@Secured({"ROLE_ADMIN", "ROLE_USER"})`],
        `@PostMapping("/{id}/archive")`,
        `archiveDoc(@PathVariable Long id)`,
      ),
      javaMethod(
        [`@RolesAllowed({"admin", "member"})`],
        `@PostMapping("/{id}/purge")`,
        `purgeDoc(@PathVariable Long id)`,
      ),
      javaMethod(
        [`@PreAuthorize("hasRole('ADMIN') or #id == principal.id")`],
        `@PostMapping("/{id}/transfer")`,
        `transferDoc(@PathVariable Long id)`,
      ),
    ]),
    ...javaController(
      'TeamController',
      '/api/teams',
      [
        javaMethod(
          [`@PermitAll`],
          `@DeleteMapping("/{id}/leave")`,
          `leaveTeam(@PathVariable Long id)`,
        ),
        javaMethod(
          [`@PreAuthorize("hasRole('USER')")`],
          `@PostMapping("/{id}/rename")`,
          `renameTeam(@PathVariable Long id)`,
        ),
        javaMethod([], `@PostMapping("/{id}/delete")`, `deleteTeam(@PathVariable Long id)`),
      ],
      [`@RolesAllowed("admin")`],
    ),
    'src/main/java/com/acme/web/NoteResource.java': [
      `package com.acme.web;`,
      `@Path("/notes")`,
      `@Authenticated`,
      `public class NoteResource {`,
      `    @DELETE`,
      `    @Path("/{id}")`,
      `    public void deleteNote(@PathParam("id") long id) {`,
      `        if (!isLoggedIn()) throw new NotAuthorizedException("login");`,
      `        repo.delete(id);`,
      `    }`,
      `}`,
      ``,
    ].join('\n'),
  })
  // Only the un-annotated method inherits the class-level @RolesAllowed("admin").
  assert.deepEqual(premises(m), [['POST /api/teams/{id}/delete', 'admin']])
})

test('XWiki: checkAccess(Right.ADMIN|PROGRAM) and negated hasAccess deny yield premises; view rights / grant branches do not', () => {
  const m = modelOf({
    'src/main/java/org/xwiki/acme/rest/WikiAdminResource.java': [
      `package org.xwiki.acme.rest;`,
      `@Path("/wikis/{wikiName}/admin")`,
      `public class WikiAdminResource {`,
      `    @POST`,
      `    @Path("/reset")`,
      `    public Response resetWiki(@PathParam("wikiName") String wikiName) throws Exception {`,
      `        this.authorizationManager.checkAccess(Right.ADMIN, this.xcontextProvider.get().getUserReference(), new WikiReference(wikiName));`,
      `        return service.reset(wikiName);`,
      `    }`,
      `    @POST`,
      `    @Path("/script")`,
      `    public Response runScript(@PathParam("wikiName") String wikiName) throws Exception {`,
      `        if (!this.contextualAuthorizationManager.hasAccess(Right.PROGRAM)) {`,
      `            throw new WebApplicationException(Status.FORBIDDEN);`,
      `        }`,
      `        return service.run(wikiName);`,
      `    }`,
      `    @GET`,
      `    @Path("/view")`,
      `    public Response viewWiki(@PathParam("wikiName") String wikiName) throws Exception {`,
      `        this.authorizationManager.checkAccess(Right.VIEW, null, new WikiReference(wikiName));`,
      `        return service.view(wikiName);`,
      `    }`,
      `    @GET`,
      `    @Path("/stats")`,
      `    public Response stats(@PathParam("wikiName") String wikiName) throws Exception {`,
      `        if (!this.contextualAuthorizationManager.hasAccess(Right.ADMIN)) {`,
      `            return service.publicStats(wikiName);`,
      `        }`,
      `        return service.fullStats(wikiName);`,
      `    }`,
      `}`,
      ``,
    ].join('\n'),
  })
  assert.deepEqual(premises(m).sort(), [
    ['POST /wikis/{wikiName}/admin/reset', 'admin'],
    ['POST /wikis/{wikiName}/admin/script', 'superadmin'],
  ])
})
