/**
 * Polyglot role premises: NestJS plural / `mixin(...)` permission guards, GraphQL SDL + OpenAPI `schema_role_annotation`
 * premises, boolean privilege flag guards, and host premise binding on read operations (`GET`, `#gql:query:`).
 *
 * Every positive fixture has a negative control (vacuous mixin body, non-privileged alternative role, ownership rule, OR'd
 * security requirement, non-privilege boolean flag, data-scoping ternary) that must yield no premise (0-FP direction).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import {
  extractPolicyModel,
  type ExtractedRolePremise,
  type PolicyModel,
} from '../src/server/discovery/audit/policy-model-extractor.ts'
import { buildHostRolePremisesFromPolicy } from '../src/server/verify/inline/live-tenancy-verifier.ts'

type Files = Readonly<Record<string, string>>
const extOf = (rel: string): string => rel.slice(rel.lastIndexOf('.'))
const modelOf = (files: Files): PolicyModel =>
  extractPolicyModel({
    index: {
      files: Object.entries(files).map(([rel, text]) => ({ rel, ext: extOf(rel), text })),
      truncated: false,
      bytesRead: 0,
    },
    env: {},
  })
function withRepo<T>(files: Files, fn: (root: string) => T): T {
  const root = mkdtempSync(join(tmpdir(), 'kovo-polyglot-premises-'))
  try {
    for (const [rel, text] of Object.entries(files)) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), text)
    }
    return fn(root)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}
const premiseFor = (m: PolicyModel, hint: string): ExtractedRolePremise | undefined =>
  m.rolePremises.find(p => p.operationHint === hint)
const hintsOf = (m: PolicyModel, kind: ExtractedRolePremise['kind']): string[] =>
  m.rolePremises
    .filter(p => p.kind === kind)
    .map(p => p.operationHint)
    .sort()

// ---- NestJS plural `*PermissionsGuard` + concise `mixin(class ..)` factories ---------------------------------------

const mixinGuard = (name: string, body: string): string => `
import { CanActivate, ExecutionContext, ForbiddenException, mixin, Type } from '@nestjs/common'
export const ${name} = (flag: string): Type<CanActivate> =>
  mixin(class implements CanActivate {
    canActivate(context: ExecutionContext): boolean {
${body}
    }
  })
`
/** A static permission-flag membership check: a proven privilege deny with no role vocabulary for helper-name inference. */
const ENFORCED_BODY = `      const req = context.switchToHttp().getRequest()
      if (!req.user.permissionFlags.includes(PermissionFlagType.SETTINGS)) throw new ForbiddenException()
      return true`
const settingsResolver = (guard: string): string => `
import { Mutation, Query, Resolver, UseGuards } from '@nestjs/graphql'
import { ${guard} } from '../guards/settings-permissions.guard'
@Resolver()
export class ApiKeyResolver {
  @Query(() => [ApiKey])
  @UseGuards(${guard}(PermissionFlagType.API_KEYS))
  async apiKeys() {
    return this.service.list()
  }

  @Mutation(() => ApiKey, { name: 'rotateApiKey' })
  @UseGuards(${guard}(PermissionFlagType.API_KEYS))
  async rotate(id: string) {
    return this.service.rotate(id)
  }

  @Query(() => ApiKey)
  async publicApiKeyInfo() {
    return this.service.info()
  }
}
`

test('plural *PermissionsGuard mixin factory with an enforcing canActivate body binds GraphQL query + mutation premises', () => {
  const m = modelOf({
    'src/guards/settings-permissions.guard.ts': mixinGuard(
      'SettingsPermissionsGuard',
      ENFORCED_BODY,
    ),
    'src/api-key/api-key.resolver.ts': settingsResolver('SettingsPermissionsGuard'),
  })
  const query = premiseFor(m, 'POST /graphql#gql:query:apiKeys')
  const mutation = premiseFor(m, 'POST /graphql#gql:mutation:rotateApiKey')
  assert.equal(query?.kind, 'whitebox_guard_premise')
  assert.deepEqual(query?.requiredRoles, ['admin'])
  assert.equal(mutation?.kind, 'whitebox_guard_premise')
  assert.deepEqual(mutation?.requiredRoles, ['admin'])
  assert.equal(premiseFor(m, 'POST /graphql#gql:query:publicApiKeyInfo'), undefined)
  const host = buildHostRolePremisesFromPolicy(m.rolePremises)
  const hostQuery = host.find(p => p.operationKey === 'POST /graphql#gql:query:apiKeys')
  assert.equal(hostQuery?.kind, 'whitebox_guard')
  assert.equal(hostQuery?.kind === 'whitebox_guard' ? hostQuery.scope : '', 'target')
})

test('negative control: a mixin body whose check depends on the dynamic factory argument never defaults to admin', () => {
  const dynamic = ENFORCED_BODY.replace('PermissionFlagType.SETTINGS', 'flag')
  const m = modelOf({
    'src/guards/settings-permissions.guard.ts': mixinGuard('SettingsPermissionsGuard', dynamic),
    'src/api-key/api-key.resolver.ts': settingsResolver('SettingsPermissionsGuard'),
  })
  assert.deepEqual(hintsOf(m, 'whitebox_guard_premise'), [])
})

test('negative control: a vacuous mixin body (grants unconditionally) never restricts, whatever its name', () => {
  const m = modelOf({
    'src/guards/settings-permissions.guard.ts': mixinGuard(
      'SettingsPermissionsGuard',
      '      return true',
    ),
    'src/api-key/api-key.resolver.ts': settingsResolver('SettingsPermissionsGuard'),
  })
  assert.deepEqual(hintsOf(m, 'whitebox_guard_premise'), [])
})

test('negative control: an unresolved permissions guard factory (no body anywhere) never certifies a route', () => {
  const m = modelOf({
    'src/api-key/api-key.resolver.ts': settingsResolver('SettingsPermissionsGuard'),
  })
  assert.deepEqual(hintsOf(m, 'whitebox_guard_premise'), [])
})

// ---- GraphQL SDL directives -> schema_role_annotation ---------------------------------------------------------------

const SDL = `
"""Root query"""
type Query {
  users(first: Int): [User!]! @auth(requires: ADMIN)
  me: User @auth(requires: USER)
  reports(filter: ReportFilter @deprecated(reason: "use range")): [Report] @hasRole(roles: [ADMIN, OWNER])
  mixed: [User] @hasRole(roles: [ADMIN, USER])
  notes: [Note] @auth(rules: [{ allow: owner }, { allow: groups, groups: ["Admin"] }])
  auditLog: [Entry] @requireRole(role: "admin", message: "Only admins may read the audit log")
}

type Mutation @auth(requires: OWNER) {
  deleteWorkspace(id: ID!): Boolean
  updateProfile(name: String): User @auth(requires: USER)
}
`

test('GraphQL SDL role directives emit schema_role_annotation premises with the least-privileged admitted role', () => {
  const m = modelOf({ 'src/schema/schema.graphql': SDL })
  assert.deepEqual(hintsOf(m, 'schema_role_annotation'), [
    'POST /graphql#gql:mutation:deleteWorkspace',
    'POST /graphql#gql:query:auditLog',
    'POST /graphql#gql:query:reports',
    'POST /graphql#gql:query:users',
  ])
  assert.deepEqual(premiseFor(m, 'POST /graphql#gql:query:users')?.requiredRoles, ['admin'])
  assert.deepEqual(premiseFor(m, 'POST /graphql#gql:query:reports')?.requiredRoles, ['admin'])
  assert.deepEqual(premiseFor(m, 'POST /graphql#gql:mutation:deleteWorkspace')?.requiredRoles, [
    'owner',
  ])
  const users = premiseFor(m, 'POST /graphql#gql:query:users')!
  assert.equal(users.file, 'src/schema/schema.graphql')
  assert.equal(users.line, 4)
  assert.match(users.evidenceSummary, /@auth\(requires: ADMIN\)/)
})

test('negative controls: non-privileged alternatives, field-level relaxations, and ownership rules bind nothing', () => {
  const m = modelOf({ 'src/schema/schema.graphql': SDL })
  for (const op of ['query:me', 'query:mixed', 'query:notes', 'mutation:updateProfile']) {
    assert.equal(premiseFor(m, `POST /graphql#gql:${op}`), undefined, op)
  }
})

test('code-first SDL in a typeDefs template and a NestJS resolver share one operation key', () => {
  const m = modelOf({
    'src/graphql/type-defs.ts':
      'export const typeDefs = gql`\n  type Query {\n    billingPlans: [Plan] @hasRole(role: ADMIN)\n  }\n`\n',
  })
  assert.equal(
    premiseFor(m, 'POST /graphql#gql:query:billingPlans')?.kind,
    'schema_role_annotation',
  )
})

test('directive grammar: only access argument keys or role-named directives restrict; unrelated directives never relax', () => {
  const m = modelOf({
    'src/schema/admin.graphql': `
type Query @hasRole(roles: [ADMIN]) {
  auditTrail: [Entry] @cacheControl(maxAge: 30, scope: PRIVATE)
  legacyStats: Stats @deprecated(reason: "use stats")
  billing: Billing @join__field(graph: ACCOUNTS, requires: "id")
  orgSettings: Settings @isAdmin
  feed: [Post] @auth(requires: USER)
}
type Mutation {
  purgeCache: Boolean @trace(level: ADMIN)
  rotateKeys: Boolean @aws_auth(cognito_groups: ["Admin"])
  inviteUser: Boolean @hasPermission(permissions: [ADMIN, MEMBER])
}
`,
  })
  assert.deepEqual(hintsOf(m, 'schema_role_annotation'), [
    'POST /graphql#gql:mutation:rotateKeys',
    'POST /graphql#gql:query:auditTrail',
    'POST /graphql#gql:query:legacyStats',
    'POST /graphql#gql:query:orgSettings',
  ])
  // `@trace(level: ADMIN)` is not an access argument; a field-level `requires:` (even a field-set one) and a
  // member-admitting permission list override the type-level role and bind nothing (0-FP direction).
  for (const op of ['mutation:purgeCache', 'query:billing', 'query:feed', 'mutation:inviteUser']) {
    assert.equal(premiseFor(m, `POST /graphql#gql:${op}`), undefined, op)
  }
})

test('live entrypoint: extractPolicyModel({ repoRoot }) walks .graphql / .gql SDL and openapi.yaml into schema premises', () => {
  const m = withRepo(
    {
      'server/schema/metadata.graphql':
        'type Mutation {\n  updateWorkspaceMember(id: ID!): Member @auth(requires: ADMIN)\n}\n',
      'server/schema/core.gql':
        'type Query {\n  workspaces: [Workspace] @hasRole(role: OWNER)\n}\n',
      'server/openapi.yaml':
        'openapi: 3.0.0\npaths:\n  /admin/flags:\n    patch:\n      x-roles: [admin]\n',
      'server/README.graphql.md': 'type Query {\n  ignored: Int @auth(requires: ADMIN)\n}\n',
    },
    root => extractPolicyModel({ repoRoot: root, env: {} }),
  )
  assert.deepEqual(hintsOf(m, 'schema_role_annotation'), [
    'PATCH /admin/flags',
    'POST /graphql#gql:mutation:updateWorkspaceMember',
    'POST /graphql#gql:query:workspaces',
  ])
  const member = premiseFor(m, 'POST /graphql#gql:mutation:updateWorkspaceMember')!
  assert.equal(member.file, 'server/schema/metadata.graphql')
  assert.deepEqual(member.requiredRoles, ['admin'])
  assert.equal(premiseFor(m, 'POST /graphql#gql:query:workspaces')?.file, 'server/schema/core.gql')
  assert.equal(premiseFor(m, 'PATCH /admin/flags')?.file, 'server/openapi.yaml')
  const host = buildHostRolePremisesFromPolicy(m.rolePremises)
  assert.ok(
    host.some(
      p =>
        p.kind === 'schema_role_annotation' &&
        p.operationKey === 'POST /graphql#gql:mutation:updateWorkspaceMember',
    ),
  )
})

// ---- OpenAPI role extensions / privileged scopes -> schema_role_annotation ----------------------------------------

const OPENAPI_JSON = JSON.stringify({
  openapi: '3.0.3',
  servers: [{ url: 'https://api.example.test/api/v1' }],
  paths: {
    '/users/{id}': {
      delete: { 'x-roles': ['admin'] },
      get: { 'x-roles': ['admin', 'member'] },
    },
    '/stats': { get: { security: [{ oauth: ['admin:read'] }] } },
    '/projects': { get: { security: [{ oauth: ['admin'] }, { apiKey: [] }] } },
  },
})
const OPENAPI_YAML = `openapi: 3.1.0
paths:
  /settings/sso:
    put:
      x-required-role: owner
      summary: Update SSO
    get:
      summary: Read SSO
  /teams/{teamId}/members:
    post:
      security:
        - bearer: []
          oauth:
            - admin:write
`
const JSDOC_ROUTE = `
/**
 * @openapi
 * /webhooks/{id}:
 *   delete:
 *     x-roles: [admin]
 *     responses:
 *       204:
 *         description: deleted
 */
export function deleteWebhook(req, res) {
  return res.status(204).end()
}
`

test('OpenAPI x-roles / x-required-role / privileged scopes (JSON, YAML, JSDoc) emit schema_role_annotation premises', () => {
  const m = withRepo(
    {
      'openapi.json': OPENAPI_JSON,
      'api/openapi.yaml': OPENAPI_YAML,
      'src/routes/webhooks.ts': JSDOC_ROUTE,
    },
    root => extractPolicyModel({ repoRoot: root, env: {} }),
  )
  assert.deepEqual(hintsOf(m, 'schema_role_annotation'), [
    'DELETE /api/v1/users/{id}',
    'DELETE /webhooks/{id}',
    'GET /api/v1/stats',
    'POST /teams/{teamId}/members',
    'PUT /settings/sso',
  ])
  assert.deepEqual(premiseFor(m, 'PUT /settings/sso')?.requiredRoles, ['owner'])
  assert.deepEqual(premiseFor(m, 'GET /api/v1/stats')?.requiredRoles, ['admin'])
  assert.equal(premiseFor(m, 'PUT /settings/sso')?.file, 'api/openapi.yaml')
})

test('negative controls: a member-admitting x-roles list, an OR-ed non-privileged requirement, and unannotated ops bind nothing', () => {
  const m = withRepo({ 'openapi.json': OPENAPI_JSON, 'api/openapi.yaml': OPENAPI_YAML }, root =>
    extractPolicyModel({ repoRoot: root, env: {} }),
  )
  for (const hint of ['GET /api/v1/users/{id}', 'GET /api/v1/projects', 'GET /settings/sso']) {
    assert.equal(premiseFor(m, hint), undefined, hint)
  }
})

// ---- boolean privilege flag guards ----------------------------------------------------------------------------------

const EXPRESS_CONTROLLER = `
import { Router } from 'express'
const router = Router()
router.get('/settings/smtp', readSmtpSettings)
router.patch('/settings/smtp', updateSmtpSettings)
router.delete('/users/:id', deleteUser)
router.get('/flows/active', listActiveFlows)
router.get('/presets', listPresets)

export async function readSmtpSettings(req, res) {
  if (!req.accountability?.admin) throw new ForbiddenError()
  return res.json(await settings.smtp())
}
export async function updateSmtpSettings(req, res) {
  if (req.accountability.admin !== true) {
    throw new ForbiddenError()
  }
  return res.json(await settings.updateSmtp(req.body))
}
export async function deleteUser(req, res) {
  if (!req.user.is_admin) return res.status(403).end()
  return res.json(await users.remove(req.params.id))
}
export async function listActiveFlows(req, res) {
  if (!req.user.is_active) throw new ForbiddenError()
  return res.json(await flows.list())
}
export async function listPresets(req, res) {
  const rows = req.accountability.admin ? await presets.all() : await presets.own(req.accountability.user)
  return res.json(rows)
}
`
const DJANGO_VIEW = `
from django.core.exceptions import PermissionDenied

def export_audit_log(request):
    if not request.user.is_staff:
        raise PermissionDenied
    return JsonResponse(audit.export())

def update_profile(request):
    if not request.user.is_authenticated:
        raise PermissionDenied
    return JsonResponse(profile.update(request))
`

test('boolean admin flags (accountability.admin, is_admin, is_staff) produce host-verified role premises', () => {
  const m = modelOf({
    'src/controllers/settings.ts': EXPRESS_CONTROLLER,
    'app/views.py': DJANGO_VIEW,
  })
  for (const hint of ['GET /settings/smtp', 'PATCH /settings/smtp', 'DELETE /users/:id']) {
    const p = premiseFor(m, hint)
    assert.equal(p?.kind, 'whitebox_guard_premise', hint)
    assert.deepEqual(p?.requiredRoles, ['admin'], hint)
  }
  const staff = m.rolePremises.find(p => p.operationHint === 'export_audit_log')
  assert.deepEqual(staff?.requiredRoles, ['staff'])
  const host = buildHostRolePremisesFromPolicy(m.rolePremises)
  assert.ok(
    host.some(
      p =>
        p.kind === 'whitebox_guard' &&
        p.operationKey === 'GET /settings/smtp' &&
        p.requiredRole === 'admin',
    ),
  )
})

test('negative controls: non-privilege flags (is_active, is_authenticated) and data-scoping ternaries are never role guards', () => {
  const m = modelOf({
    'src/controllers/settings.ts': EXPRESS_CONTROLLER,
    'app/views.py': DJANGO_VIEW,
  })
  for (const hint of ['GET /flows/active', 'GET /presets', 'update_profile']) {
    assert.equal(premiseFor(m, hint), undefined, hint)
  }
})

test('negative control: a non-negated flag read that grants (fast-path) is not a restriction', () => {
  const m = modelOf({
    'src/controllers/items.ts': `
export async function listItems(req, res) {
  if (req.user.isAdmin) return res.json(await items.all())
  return res.json(await items.mine(req.user.id))
}
`,
  })
  assert.deepEqual(hintsOf(m, 'whitebox_guard_premise'), [])
})

test('boolean flag deny consequents share the callee-guard deny grammar (next(new ..), inline Python raise)', () => {
  const m = modelOf({
    'src/controllers/flags.ts': `
import { Router } from 'express'
const router = Router()
router.delete('/flags/:id', deleteFlag)
router.get('/flags/export', exportFlags)
export async function deleteFlag(req, res, next) {
  if (!req.accountability?.admin) return next(new ForbiddenError())
  return res.json(await flags.remove(req.params.id))
}
export async function exportFlags(req, res) {
  if (!req.accountability?.admin) console.warn('non-admin export')
  return res.json(await flags.all())
}
`,
    'app/views.py': `
def purge_sessions(request):
    if not request.user.is_staff: raise PermissionDenied
    return JsonResponse(sessions.purge())
`,
  })
  assert.deepEqual(premiseFor(m, 'DELETE /flags/:id')?.requiredRoles, ['admin'])
  assert.deepEqual(m.rolePremises.find(p => p.operationHint === 'purge_sessions')?.requiredRoles, [
    'staff',
  ])
  // A negated flag whose consequent only logs is not a deny: no premise.
  assert.equal(premiseFor(m, 'GET /flags/export'), undefined)
})

// ---- host premise binding on read operations ------------------------------------------------------------------------

const premise = (over: Partial<ExtractedRolePremise>): ExtractedRolePremise => ({
  kind: 'whitebox_guard_premise',
  resource: 'settings',
  operationHint: 'GET /settings/smtp',
  requiredRoles: ['admin'],
  file: 'src/controllers/settings.ts',
  line: 11,
  evidenceSummary: 'role_flag on readSmtpSettings requires admin',
  ...over,
})

test('buildHostRolePremisesFromPolicy keeps target-scoped guards and schema annotations on GET and #gql:query: reads', () => {
  const host = buildHostRolePremisesFromPolicy([
    premise({}),
    premise({
      operationHint: 'POST /graphql#gql:query:apiKeys',
      evidenceSummary: 'permission_decorator on apiKeys requires admin',
    }),
    premise({
      kind: 'schema_role_annotation',
      operationHint: 'POST /graphql#gql:query:users',
      file: 'src/schema/schema.graphql',
      line: 4,
      evidenceSummary: 'graphql query users @auth(requires: ADMIN) requires admin',
    }),
    premise({
      kind: 'schema_role_annotation',
      operationHint: 'GET /api/v1/stats',
      file: 'openapi.json',
      line: 1,
      evidenceSummary: 'openapi GET /api/v1/stats security scope requires admin',
    }),
  ])
  assert.deepEqual(
    host.map(p => [p.kind, p.operationKey]),
    [
      ['whitebox_guard', 'GET /settings/smtp'],
      ['whitebox_guard', 'POST /graphql#gql:query:apiKeys'],
      ['schema_role_annotation', 'POST /graphql#gql:query:users'],
      ['schema_role_annotation', 'GET /api/v1/stats'],
    ],
  )
  const sdl = host[2]!
  assert.ok(sdl.kind === 'schema_role_annotation')
  assert.equal(sdl.hostVerified, true)
  assert.equal(sdl.requiredRole, 'admin')
  assert.equal(sdl.operationRef, sdl.operationKey)
  assert.equal(sdl.schemaRef, 'src/schema/schema.graphql:4')
})

test('buildHostRolePremisesFromPolicy still refuses speculative sibling reads and unverifiable schema annotations', () => {
  const host = buildHostRolePremisesFromPolicy([
    premise({
      kind: 'sibling_handler_premise',
      operationHint: 'GET /settings/roles',
      evidenceSummary:
        '3 sibling handler(s) on settings enforce admin; listRoles enforces no role guard',
    }),
    premise({
      kind: 'sibling_handler_premise',
      operationHint: 'POST /graphql#gql:query:members',
      evidenceSummary:
        '2 sibling handler(s) on members enforce admin; members enforces no role guard',
    }),
    premise({
      kind: 'schema_role_annotation',
      operationHint: 'GET /a',
      evidenceSummary: 'openapi GET /a annotated',
    }),
    premise({
      kind: 'schema_role_annotation',
      operationHint: 'GET /b',
      requiredRoles: ['member'],
      evidenceSummary: 'requires member',
    }),
    premise({
      kind: 'schema_role_annotation',
      operationHint: 'GET /c',
      file: ' ',
      evidenceSummary: 'requires admin',
    }),
  ])
  assert.deepEqual(host, [])
})
