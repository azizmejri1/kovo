/**
 * Zero-FP white-box guard premises: a `whitebox_guard_premise` with an `admin` / `owner` requirement must only come from a
 * guard that DENIES non-privileged callers on THAT route. Live FP class: a workspace-member CRM read
 * (`GET /rest/companies`) was confirmed as intra-tenant RBAC/BFLA because a controller with
 *   - a non-literal class prefix (`@Controller(SOME_CONST)`) and an all-wildcard method path (`@Get(':a/:b')`) produced a
 *     `GET /:a/:b` premise that binds every two-segment GET, and
 *   - an explicit opt-out guard (`@UseGuards(PublicEndpointGuard, NoPermissionGuard)`) was read as an `admin` permission guard.
 * Clean twins cover every non-restrictive shape (opt-out / delegated guards, grant-only fast-paths, alternatives, data
 * scoping, sibling-method decorators, unresolvable / unanchored routes); TP pins keep genuine unconditional guards.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  classRoutePrefix, decoratorRoutePath, isOptOutGuard, nonRestrictiveRoleCheck, stripOptOutGuards, unanchoredRouteHint, UNRESOLVED_ROUTE_PREFIX,
} from '../src/server/discovery/audit/policy-callee-guards.ts'
import { extractPolicyModel, type PolicyModel } from '../src/server/discovery/audit/policy-model-extractor.ts'
import { buildHostRolePremisesFromPolicy } from '../src/server/verify/inline/live-tenancy-verifier.ts'

function modelOf(files: Readonly<Record<string, string>>): PolicyModel {
  const index = {
    files: Object.entries(files).map(([rel, text]) => ({ rel, ext: rel.slice(rel.lastIndexOf('.')), text })), truncated: false, bytesRead: 0,
  }
  return extractPolicyModel({ index, env: {} })
}
const premiseDump = (m: PolicyModel): string => JSON.stringify(m.rolePremises.map(p => `${p.operationHint} ${p.requiredRoles.join('|')} ${p.evidenceSummary}`))
const privileged = (m: PolicyModel) => m.rolePremises.filter(p => p.requiredRoles.some(r => r === 'admin' || r === 'owner' || r === 'superadmin'))
/** Same REST matching as the live verifier: method + same arity, `:id` wildcard segments. */
function bindsRoute(m: PolicyModel, method: string, path: string): string[] {
  const segs = path.split('/').filter(Boolean)
  return buildHostRolePremisesFromPolicy(m.rolePremises).flatMap(p => {
    const r = /^(GET|POST|PUT|PATCH|DELETE|ANY)\s+(\/[^\s#?]*)$/i.exec(p.operationKey)
    if (!r || (r[1]!.toUpperCase() !== 'ANY' && r[1]!.toUpperCase() !== method)) return []
    const ps = r[2]!.split('/').filter(Boolean)
    return ps.length === segs.length && ps.every((s, i) => s === ':id' || s === segs[i]) ? [p.operationKey] : []
  })
}

const nestController = (head: readonly string[], body: readonly string[]): string => [
  `import { Controller, Delete, Get, Param, Patch, Post, Req, Res, UseGuards } from '@nestjs/common'`,
  ...head,
  `export class RecordsController {`,
  `  constructor(private readonly recordsService: RecordsService) {}`,
  ...body,
  `}`,
].join('\n')

// ---- the live FP shape --------------------------------------------------------------------------------------------

test('live FP: non-literal class prefix + all-wildcard path + opt-out guard never yields a premise binding GET /rest/companies', () => {
  const routeTrigger = nestController([
    `@Controller(SERVER_ROUTE_PATH)`,
    `@UseGuards(PublicEndpointGuard, NoPermissionGuard)`,
  ], [
    `  @Get(':registrationId/:functionIdentifier')`,
    `  async getInRegistration(@Param('registrationId') registrationId: string, @Req() request: Request, @Res() response: Response) {`,
    `    await this.recordsService.handle({ registrationId, request, response })`,
    `  }`,
    `  @Post(':registrationId/:functionIdentifier')`,
    `  async postInRegistration(@Param('registrationId') registrationId: string, @Req() request: Request, @Res() response: Response) {`,
    `    await this.recordsService.handle({ registrationId, request, response })`,
    `  }`,
  ])
  const restCore = nestController([
    `@Controller(ApiPath.Rest)`,
    `@UseGuards(`,
    `  JwtAuthGuard,`,
    `  AccessPolicyGuard({`,
    `    authPrincipals: { userSession: { standard: true }, apiKey: true },`,
    `    requiredPermissionFlags: [],`,
    `  }),`,
    `  CustomPermissionGuard,`,
    `)`,
  ], [
    `  @Get('*path')`,
    `  async handleApiGet(@Req() request: Request, @Res() res: Response) {`,
    `    const result = await this.recordsService.get(request)`,
    `    res.status(200).send(result)`,
    `  }`,
    `  @Delete('*path')`,
    `  async handleApiDelete(@Req() request: Request, @Res() res: Response) {`,
    `    res.status(200).send(await this.recordsService.delete(request))`,
    `  }`,
  ])
  const m = modelOf({
    'src/engine/server-route/server-route.controller.ts': routeTrigger,
    'src/engine/api/rest/core/controllers/rest-api-core.controller.ts': restCore,
  })
  assert.deepEqual(bindsRoute(m, 'GET', '/rest/companies'), [], premiseDump(m))
  assert.deepEqual(bindsRoute(m, 'DELETE', '/rest/companies'), [], premiseDump(m))
  assert.equal(privileged(m).length, 0, `opt-out / delegated guards are not admin restrictions: ${premiseDump(m)}`)
})

test('opt-out / delegated guard names are stripped; real permission / admin guards are kept', () => {
  for (const g of ['NoPermissionGuard', 'PublicEndpointGuard', 'CustomPermissionGuard', 'OptionalAuthGuard', 'SkipThrottleGuard']) assert.ok(isOptOutGuard(g), g)
  for (const g of ['SettingsPermissionGuard', 'AdminGuard', 'WorkspaceOwnerGuard', 'Nominal', 'NotesPermissionGuard']) assert.ok(!isOptOutGuard(g), g)
  assert.ok(!/PermissionGuard/.test(stripOptOutGuards('PublicEndpointGuard, NoPermissionGuard')))
  assert.ok(/SettingsPermissionGuard/.test(stripOptOutGuards('NoPermissionGuard, SettingsPermissionGuard(Flag.X)')))

  // C6-P1: the permission factory's body must be on disk with a live deny; a guard name alone never restricts.
  const factory = ['export const SettingsPermissionGuard = (flag: PermissionFlag): Type<CanActivate> => {', '  class Mixin implements CanActivate {',
    '    async canActivate(ctx: ExecutionContext): Promise<boolean> {', '      if (!(await this.svc.userHasPermission(ctx, flag))) throw new ForbiddenException()',
    '      return true', '    }', '  }', '  return mixin(Mixin)', '}'].join('\n')
  const guarded = modelOf({ 'src/settings/settings-permission.guard.ts': factory, 'src/settings/settings.controller.ts': nestController([`@Controller('settings')`], [
    `  @Patch('security')`,
    `  @UseGuards(JwtAuthGuard, NoPermissionGuard, SettingsPermissionGuard(PermissionFlag.SECURITY))`,
    `  async updateSecurity(@Req() req: Request) {`,
    `    return this.recordsService.update(req.body)`,
    `  }`,
  ]) })
  const p = guarded.rolePremises.find(x => x.operationHint === 'PATCH /settings/security')
  assert.ok(p && p.requiredRoles.includes('admin'), `a real permission guard beside an opt-out one still restricts: ${premiseDump(guarded)}`)
})

// ---- route anchoring ------------------------------------------------------------------------------------------

test('route anchoring: literal prefixes resolve; non-literal / multi-line prefixes and non-literal paths fail closed', () => {
  assert.equal(classRoutePrefix(`@Controller('companies')`), 'companies')
  assert.equal(classRoutePrefix(`@Controller({ path: 'companies', version: '1' })`), 'companies')
  assert.equal(classRoutePrefix(`@RequestMapping(value = "/api/companies")`), '/api/companies')
  assert.equal(classRoutePrefix(`@Controller()`), undefined)
  assert.equal(classRoutePrefix(`export class X {}`), undefined)
  for (const l of [`@Controller(API_PREFIX)`, '@Controller(`${ApiPath.Rest}/metadata`)', `@Controller(`, `@RequestMapping(value = {"/a", "/b"})`]) {
    assert.equal(classRoutePrefix(l), UNRESOLVED_ROUTE_PREFIX, l)
  }
  assert.equal(decoratorRoutePath(`  @Get(':id')`, 'companies'), '/companies/:id')
  assert.equal(decoratorRoutePath(`  @Get()`, 'companies'), '/companies')
  assert.equal(decoratorRoutePath(`@app.route('/teams/<int:id>', methods=['DELETE'])`, undefined), '/teams/<int:id>')
  assert.equal(decoratorRoutePath(`  @Get(':id')`, UNRESOLVED_ROUTE_PREFIX), undefined)
  assert.equal(decoratorRoutePath(`  @Get(SOME_PATH)`, 'companies'), undefined)
  assert.equal(decoratorRoutePath("  @Get([`${A}/core`, `${B}/core`])", undefined), undefined)

  for (const h of ['GET /:a/:b', 'DELETE /:id', 'GET /{id}', 'GET /[slug]', 'GET /*path', 'GET /<int:id>']) assert.ok(unanchoredRouteHint(h), h)
  for (const h of ['GET /rest/:id', 'GET /', 'POST /graphql#gql:query:me', 'POST /#next-action:abc', 'deleteTeam', undefined]) assert.ok(!unanchoredRouteHint(h), String(h))
})

test('a genuine admin guard on an unanchored or unresolvable route keeps its premise, but never as a bindable route', () => {
  const m = modelOf({
    'src/a/no-prefix.controller.ts': nestController([`@Controller()`], [
      `  @Delete(':id')`,
      `  @Roles('ADMIN')`,
      `  async removeRecord(@Param('id') id: string) {`,
      `    return this.recordsService.remove(id)`,
      `  }`,
    ]),
    'src/b/const-prefix.controller.ts': nestController([`@Controller(API_PREFIX)`], [
      `  @Delete('companies/:id')`,
      `  @Roles('ADMIN')`,
      `  async purgeCompany(@Param('id') id: string) {`,
      `    return this.recordsService.remove(id)`,
      `  }`,
    ]),
  })
  assert.equal(privileged(m).length, 2, premiseDump(m))
  for (const p of m.rolePremises) assert.ok(!/^[A-Z]+\s+\//.test(p.operationHint), `unanchored / unresolved hint must not be a route: ${p.operationHint}`)
  assert.deepEqual(bindsRoute(m, 'DELETE', '/companies/c1'), [])
  assert.deepEqual(bindsRoute(m, 'DELETE', '/anything'), [])
})

// ---- restriction shape ------------------------------------------------------------------------------------------

test('sibling-method decorators: @Roles(ADMIN) on DELETE never restricts the GET handler of the same controller', () => {
  const m = modelOf({ 'src/companies/companies.controller.ts': nestController([`@Controller('companies')`, `@UseGuards(JwtAuthGuard)`], [
    `  @Get()`,
    `  async findAll(@Req() req: Request) {`,
    `    return this.recordsService.findAll(req.user.workspaceId)`,
    `  }`,
    ``,
    `  @Delete(':id')`,
    `  @Roles('ADMIN')`,
    `  async remove(@Param('id') id: string) {`,
    `    return this.recordsService.remove(id)`,
    `  }`,
    `  @Get(':id')`,
    `  async findOne(@Param('id') id: string) {`,
    `    return this.recordsService.findOne(id)`,
    `  }`,
  ]) })
  assert.deepEqual(bindsRoute(m, 'GET', '/companies'), [], premiseDump(m))
  assert.deepEqual(bindsRoute(m, 'GET', '/companies/c1'), [], premiseDump(m))
  assert.deepEqual(bindsRoute(m, 'DELETE', '/companies/c1'), ['DELETE /companies/:id'], 'TP: the DELETE handler keeps its own admin guard')
})

const readHandler = (bodyLines: readonly string[]): string => nestController([`@Controller('companies')`], [
  `  @Get()`,
  `  async findAll(@Req() req: Request) {`,
  ...bodyLines.map(l => `    ${l}`),
  `    return this.recordsService.findAll(req.user.workspaceId)`,
  `  }`,
])

test('clean twins: grant-only fast-paths, alternatives, and data scoping never emit an admin premise', () => {
  const twins: Readonly<Record<string, readonly string[]>> = {
    'admin bypass fast-path, then a dynamic permission check': [
      `if (req.user.role === 'ADMIN') return true`,
      `const allowed = await this.permissions.canReadObjectRecords(req.user, 'company')`,
      `if (!allowed) throw new ForbiddenException()`,
    ],
    'admin bypass fast-path in a block': [
      `if (req.user.isAdmin) {`,
      `  return next()`,
      `}`,
      `await this.permissions.assertObjectPermission(req.user, 'company')`,
    ],
    'includes() bypass fast-path': [
      `if (['ADMIN', 'OWNER'].includes(req.user.role)) return true`,
      `await this.permissions.assertObjectPermission(req.user, 'company')`,
    ],
    'admin OR record permission': [
      `if (req.user.role === 'ADMIN' || this.permissions.hasObjectPermission(req.user, 'company')) {`,
      `  this.audit.log('read')`,
      `}`,
    ],
    'deny unless admin AND lacking permission (permission is an escape hatch)': [
      `if (req.user.role !== 'ADMIN' && !this.permissions.hasObjectPermission(req.user, 'company')) throw new ForbiddenException('Only owners')`,
    ],
    'ternary data scoping': [
      `const where = req.user.role === 'ADMIN' ? {} : { ownerId: req.user.id }`,
    ],
    'collection filter on member roles': [
      `const admins = (await this.recordsService.members()).filter(m => m.role === 'ADMIN')`,
      `if (admins.length === 0) this.audit.log('no admins')`,
    ],
  }
  for (const [name, lines] of Object.entries(twins)) {
    const m = modelOf({ 'src/companies/companies.controller.ts': readHandler(lines) })
    assert.equal(privileged(m).length, 0, `${name}: ${premiseDump(m)}`)
    assert.deepEqual(bindsRoute(m, 'GET', '/companies'), [], name)
  }
})

test('clean twin: a 1-hop imported helper with an admin bypass fast-path is not an admin restriction', () => {
  const helper = (tail: string) => [
    `export async function canReadObjectRecords(user: User, object: string) {`,
    `  if (user.role === 'ADMIN') return true`,
    `  ${tail}`,
    `}`,
  ].join('\n')
  const controller = nestController([`import { canReadObjectRecords } from '../lib/object-access'`, `@Controller('companies')`], [
    `  @Get()`,
    `  async findAll(@Req() req: Request) {`,
    `    if (!(await canReadObjectRecords(req.user, 'company'))) throw new ForbiddenException()`,
    `    return this.recordsService.findAll(req.user.workspaceId)`,
    `  }`,
  ])
  const clean = modelOf({ 'src/lib/object-access.ts': helper(`return this.permissions.check(user, object)`), 'src/companies/companies.controller.ts': controller })
  assert.equal(privileged(clean).length, 0, premiseDump(clean))
  // TP twin: the same fast-path followed by an unconditional deny IS admin-only.
  const vuln = modelOf({ 'src/lib/object-access.ts': helper(`throw new ForbiddenException('admins only')`), 'src/companies/companies.controller.ts': controller })
  assert.deepEqual(bindsRoute(vuln, 'GET', '/companies'), ['GET /companies'], premiseDump(vuln))
})

test('clean twins (Python / Ruby): grant-only fast-paths are not restrictions', () => {
  const py = modelOf({ 'app/views/companies.py': [
    `def list_companies(request):`,
    `    if request.user.role == 'admin':`,
    `        return True`,
    `    check_object_permission(request.user, 'company')`,
    `    return Company.objects.filter(workspace=request.user.workspace)`,
  ].join('\n') })
  assert.equal(privileged(py).length, 0, premiseDump(py))
  const rb = modelOf({ 'app/policies/company_access.rb': [
    `class CompaniesController < ApplicationController`,
    `  def index`,
    `    return true if current_user.admin?`,
    `    @companies = policy_scope(Company)`,
    `  end`,
    `end`,
  ].join('\n') })
  assert.equal(privileged(rb).length, 0, premiseDump(rb))
})

// ---- true-positive preservation -----------------------------------------------------------------------------------

test('TP: unconditional handler / 1-hop / inline admin-owner guards still emit the white-box premise', () => {
  const decorated = modelOf({ 'src/companies/companies.controller.ts': nestController([`@Controller('companies')`], [
    `  @Delete(':id')`,
    `  @Roles('ADMIN')`,
    `  async remove(@Param('id') id: string) {`,
    `    return this.recordsService.remove(id)`,
    `  }`,
  ]) })
  assert.deepEqual(bindsRoute(decorated, 'DELETE', '/companies/c1'), ['DELETE /companies/:id'], premiseDump(decorated))

  const ownerHelper = modelOf({
    'src/lib/team-access.ts': [
      `export function assertOwner(ctx: Ctx) {`,
      `  if (ctx.membership.role !== 'OWNER') throw new ForbiddenException()`,
      `}`,
    ].join('\n'),
    'src/teams/teams.controller.ts': nestController([`import { assertOwner } from '../lib/team-access'`, `@Controller('teams')`], [
      `  @Delete(':id')`,
      `  async deleteTeam(@Req() req: Request, @Param('id') id: string) {`,
      `    assertOwner(req.ctx)`,
      `    return this.recordsService.remove(id)`,
      `  }`,
    ]),
  })
  const op = ownerHelper.rolePremises.find(p => p.operationHint === 'DELETE /teams/:id')
  assert.ok(op && op.requiredRoles.includes('owner'), premiseDump(ownerHelper))

  const roleArg = modelOf({ 'src/teams/teams.controller.ts': nestController([`@Controller('teams')`], [
    `  @Patch(':id/billing')`,
    `  async updateBilling(@Req() req: Request, @Param('id') id: string) {`,
    `    await requireOrgRole({ orgId: id, userId: req.user.id, roles: ['ADMIN'] })`,
    `    return this.recordsService.update(id)`,
    `  }`,
  ]) })
  assert.deepEqual(bindsRoute(roleArg, 'PATCH', '/teams/t1/billing'), ['PATCH /teams/:id/billing'], premiseDump(roleArg))

  const inline: Readonly<Record<string, string>> = {
    negatedIncludes: `if (!['ADMIN', 'OWNER'].includes(req.user.role)) throw new ForbiddenException()`,
    negatedFlag: `if (!req.user.isAdmin) throw new ForbiddenException()`,
    bothRoles: `if (req.user.role !== 'ADMIN' && req.user.role !== 'OWNER') return res.status(403).json({ error: 'forbidden' })`,
    grantThenDeny: `if (req.user.role === 'ADMIN') return next()\n    return res.status(403).json({ error: 'forbidden' })`,
  }
  for (const [name, line] of Object.entries(inline)) {
    const m = modelOf({ 'src/teams/teams.controller.ts': nestController([`@Controller('teams')`], [
      `  @Delete(':id')`,
      `  async deleteTeam(@Req() req: Request, @Res() res: Response, @Param('id') id: string) {`,
      `    ${line}`,
      `    return this.recordsService.remove(id)`,
      `  }`,
    ]) })
    assert.deepEqual(bindsRoute(m, 'DELETE', '/teams/t1'), ['DELETE /teams/:id'], `${name}: ${premiseDump(m)}`)
  }

  const py = modelOf({ 'app/views/teams.py': [
    `def delete_team(request, team_id):`,
    `    if request.user.role != 'admin':`,
    `        raise PermissionDenied()`,
    `    Team.objects.filter(id=team_id).delete()`,
  ].join('\n') })
  assert.ok(privileged(py).some(p => p.requiredRoles.includes('admin')), premiseDump(py))
})

test('nonRestrictiveRoleCheck classifies statement shapes directly', () => {
  const soft = (line: string, match: string, post = ''): boolean => {
    const at = line.indexOf(match)
    return nonRestrictiveRoleCheck(line.slice(0, at), match, line.slice(at + match.length), post)
  }
  assert.ok(soft(`if (user.role === 'ADMIN') return true`, `.role === 'ADMIN'`, `return this.perms.check(user)`))
  assert.ok(!soft(`if (user.role === 'ADMIN') return true`, `.role === 'ADMIN'`, `throw new ForbiddenException()`))
  assert.ok(!soft(`if (user.role !== 'ADMIN') throw new ForbiddenException()`, `.role !== 'ADMIN'`))
  assert.ok(!soft(`return user.role === 'ADMIN'`, `.role === 'ADMIN'`))
  assert.ok(soft(`return user.role === 'ADMIN' || hasPermission(user, 'x')`, `.role === 'ADMIN'`))
  assert.ok(!soft(`if (user.role === 'ADMIN' || user.role === 'OWNER') { doThing() }`, `.role === 'ADMIN'`))
  assert.ok(soft(`const scope = user.role === 'ADMIN' ? all : own`, `.role === 'ADMIN'`))
  assert.ok(soft(`const xs = members.filter(m => m.role === 'ADMIN')`, `.role === 'ADMIN'`))
  assert.ok(!soft(`raise PermissionDenied unless user.role == 'admin'`, `.role == 'admin'`))
})
