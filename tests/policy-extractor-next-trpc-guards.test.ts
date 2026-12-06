/**
 * Static policy extractor: Next.js App Router route handlers, `'use server'` Server Actions and tRPC procedure chains
 * that pass an explicit role set to an authorization helper (multi-line object / positional arguments, bare `role`
 * bindings, chained action clients). Every positive has a negative twin: authentication-only handlers, OR-of-grant
 * access lists, member-tier allow sets, unresolved helpers, data use of the call result, and checks that DENY the
 * named role must never yield a privileged role premise.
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

type Files = Readonly<Record<string, string>>

function modelOf(files: Files): PolicyModel {
  const root = mkdtempSync(join(tmpdir(), 'kovo-policy-next-trpc-'))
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

const premiseRoles = (m: PolicyModel, op: string): string[][] =>
  m.rolePremises.filter(p => p.operationHint === op).map(p => [...p.requiredRoles])

/** In-repo authorization helpers whose bodies throw on denial (callee deny evidence). */
const AUTHZ_HELPERS: Files = {
  'apps/web/lib/authz.ts': [
    `export const assertAccess = async ({ userId, orgId, access }: AccessArgs) => {`,
    `  const role = await membershipRole(userId, orgId)`,
    `  for (const item of access) if (item.roles?.includes(role)) return true`,
    `  throw new AuthorizationError('Not authorized')`,
    `}`,
    `export async function assertOrgRole({ userId, allowedRoles }: RoleArgs) {`,
    `  if (!allowedRoles.includes(await membershipRole(userId))) throw new ForbiddenError('forbidden')`,
    `}`,
    `export async function authorizeOrg({ orgId, minRole }: MinRoleArgs) {`,
    `  if (!(await meetsRole(orgId, minRole))) throw new ForbiddenError('forbidden')`,
    `}`,
    `export const requireRoleIn = (opts: { allowedRoles: string[] }) => async ({ ctx, next }: Mw) => {`,
    `  if (!opts.allowedRoles.includes(ctx.membership.role)) throw new TRPCError({ code: 'FORBIDDEN' })`,
    `  return next()`,
    `}`,
    `export async function notifyRoles({ orgId, roles }: NotifyArgs) {`,
    `  await mailer.send(orgId, roles)`,
    `}`,
  ].join('\n'),
}

const serverActions = (body: readonly string[]): Files => ({
  ...AUTHZ_HELPERS,
  'apps/web/modules/team/actions.ts': [`'use server'`, ...body].join('\n'),
})

test('Server Action: multi-line access list with a privileged-only role set yields a whitebox premise', () => {
  const m = modelOf(
    serverActions([
      `export const deleteTeamAction = actionClient.schema(ZDelete).action(async ({ ctx, parsedInput }) => {`,
      `  await assertAccess({`,
      `    userId: ctx.user.id,`,
      `    orgId: parsedInput.orgId,`,
      `    access: [`,
      `      {`,
      `        type: 'organization',`,
      `        roles: ['owner', 'manager'],`,
      `      },`,
      `    ],`,
      `  })`,
      `  return await removeTeam(parsedInput.teamId)`,
      `})`,
    ]),
  )
  assert.deepEqual(premiseRoles(m, 'deleteTeamAction'), [['owner', 'manager']])
  assert.ok(
    m.rules.some(r => r.enclosingSymbol === 'deleteTeamAction' && r.guardKind === 'role_call'),
  )
})

test('Server Action: OR-of-grant access list (role entry beside a non-role entry) never yields a premise', () => {
  const m = modelOf(
    serverActions([
      `export const updateTeamAction = actionClient.schema(ZUpdate).action(async ({ ctx, parsedInput }) => {`,
      `  await assertAccess({`,
      `    userId: ctx.user.id,`,
      `    orgId: parsedInput.orgId,`,
      `    access: [`,
      `      { type: 'organization', roles: ['owner', 'manager'] },`,
      `      { type: 'projectTeam', projectId: parsedInput.projectId, minPermission: 'readWrite' },`,
      `    ],`,
      `  })`,
      `  return await editTeam(parsedInput)`,
      `})`,
    ]),
  )
  assert.deepEqual(premiseRoles(m, 'updateTeamAction'), [])
})

test('Server Action: an allow set that includes a member-tier role restricts nobody', () => {
  const m = modelOf(
    serverActions([
      `export async function deleteTeamAction(input: Input) {`,
      `  await assertAccess({ userId: input.userId, orgId: input.orgId, access: [{ type: 'organization', roles: ['owner', 'manager', 'member'] }] })`,
      `  return removeTeam(input.teamId)`,
      `}`,
    ]),
  )
  assert.deepEqual(premiseRoles(m, 'deleteTeamAction'), [])
})

test('Server Action: qualified role-set keys (allowedRoles / minRole) through a deny-backed helper', () => {
  const m = modelOf(
    serverActions([
      `export async function updateOrgSettingsAction(input: Input) {`,
      `  const session = await getServerSession(authOptions)`,
      `  await assertOrgRole({ userId: session.user.id, allowedRoles: ['owner', 'admin'] })`,
      `  return saveOrg(input)`,
      `}`,
      `export async function rotateApiKeyAction(input: Input) {`,
      `  await authorizeOrg({`,
      `    orgId: input.orgId,`,
      `    minRole: 'admin',`,
      `  })`,
      `  return rotate(input)`,
      `}`,
    ]),
  )
  assert.deepEqual(premiseRoles(m, 'updateOrgSettingsAction'), [['owner', 'admin']])
  assert.deepEqual(premiseRoles(m, 'rotateApiKeyAction'), [['admin']])
})

test('Server Action: unresolved helper, assigned result, data payload, or non-deny helper never yields a premise', () => {
  const m = modelOf(
    serverActions([
      `export async function unresolvedAction(input: Input) {`,
      `  await externalCheck({ userId: input.userId, allowedRoles: ['owner', 'admin'] })`,
      `  return removeTeam(input.teamId)`,
      `}`,
      `export async function assignedAction(input: Input) {`,
      `  const ok = await assertOrgRole({ userId: input.userId, allowedRoles: ['owner', 'admin'] })`,
      `  return removeTeam(input.teamId, ok)`,
      `}`,
      `export async function payloadAction(input: Input) {`,
      `  await assertOrgRole({ userId: input.userId, data: { allowedRoles: ['owner', 'admin'] } })`,
      `  return removeTeam(input.teamId)`,
      `}`,
      `export async function notifyAction(input: Input) {`,
      `  await notifyRoles({ orgId: input.orgId, recipientRoles: ['owner', 'admin'] })`,
      `  return removeTeam(input.teamId)`,
      `}`,
    ]),
  )
  for (const op of ['unresolvedAction', 'assignedAction', 'payloadAction', 'notifyAction']) {
    assert.deepEqual(premiseRoles(m, op), [], op)
  }
})

test('Server Action: member-role reads and negated positional role sets restrict; checks that DENY the role or validate input do not', () => {
  const m = modelOf(
    serverActions([
      `export async function deleteOrgAction(input: Input) {`,
      `  const membership = await getMembership(input.orgId)`,
      `  if (!['owner', 'manager'].includes(membership.role)) throw new AuthorizationError('Not authorized')`,
      `  return removeOrg(input)`,
      `}`,
      `export async function transferOrgAction(input: Input) {`,
      `  const membership = await getMembership(input.orgId)`,
      `  if (membership.role !== 'owner') throw new AuthorizationError('Not authorized')`,
      `  return transfer(input)`,
      `}`,
      `export async function inviteMemberAction(input: Input) {`,
      `  const membership = await getMembership(input.orgId)`,
      `  if (!isRoleIn(membership.role, ['owner', 'manager'])) throw new AuthorizationError('Not authorized')`,
      `  return invite(input)`,
      `}`,
      `export async function removeMemberAction(input: Input) {`,
      `  const target = await getMembership(input.memberId)`,
      `  if (target.role === 'owner') throw new AuthorizationError('Cannot remove the owner')`,
      `  return removeMember(input)`,
      `}`,
      `export async function leaveOrgAction(input: Input) {`,
      `  const membership = await getMembership(input.orgId)`,
      `  if (['owner'].includes(membership.role)) throw new ValidationError('Owner cannot leave')`,
      `  return leave(input)`,
      `}`,
      `export async function setMemberRoleAction(input: Input) {`,
      `  const { role } = input`,
      `  if (role !== 'owner' && role !== 'manager') throw new ValidationError('Bad role')`,
      `  if (!['owner', 'manager'].includes(role)) throw new ValidationError('Bad role')`,
      `  if (!isRoleIn(input.role, ['owner', 'manager'])) throw new ValidationError('Bad role')`,
      `  return assign(input.memberId, role)`,
      `}`,
      `export async function listMembersAction(input: Input) {`,
      `  if (!isRoleIn(input.viewerRole, ['owner', 'manager'])) {`,
      `    logger.info('member view')`,
      `  }`,
      `  return listMembers(input)`,
      `}`,
    ]),
  )
  assert.deepEqual(premiseRoles(m, 'deleteOrgAction'), [['owner', 'manager']])
  assert.deepEqual(premiseRoles(m, 'transferOrgAction'), [['owner']])
  assert.deepEqual(premiseRoles(m, 'inviteMemberAction'), [['owner', 'manager']])
  assert.deepEqual(
    premiseRoles(m, 'removeMemberAction'),
    [],
    'deny-on-owner is not an owner requirement',
  )
  assert.deepEqual(
    premiseRoles(m, 'leaveOrgAction'),
    [],
    'deny-on-owner is not an owner requirement',
  )
  assert.deepEqual(
    premiseRoles(m, 'setMemberRoleAction'),
    [],
    'validating the requested role restricts nobody',
  )
  assert.deepEqual(
    premiseRoles(m, 'listMembersAction'),
    [],
    'negated check without a deny consequent',
  )
})

test('Server Action: chained action clients take the declared name and emit a sibling lead for the unguarded mutation', () => {
  const m = modelOf(
    serverActions([
      `export const updateTeamSettingsAction = actionClient`,
      `  .schema(ZSettings)`,
      `  .action(async ({ ctx, parsedInput }) => {`,
      `    await assertAccess({ userId: ctx.user.id, orgId: parsedInput.orgId, access: [{ type: 'organization', roles: ['owner', 'manager'] }] })`,
      `    return await saveTeamSettings(parsedInput)`,
      `  })`,
      `export const deleteTeamAction = actionClient`,
      `  .schema(ZDelete)`,
      `  .action(async ({ ctx, parsedInput }) => {`,
      `    await assertAccess({ userId: ctx.user.id, orgId: parsedInput.orgId, access: [{ type: 'organization', roles: ['owner', 'manager'] }] })`,
      `    return await removeTeam(parsedInput.teamId)`,
      `  })`,
      `export const updateMemberRoleAction = actionClient`,
      `  .schema(ZRole)`,
      `  .action(async ({ ctx, parsedInput }) => {`,
      `    const session = await getServerSession(authOptions)`,
      `    if (!session) throw new AuthenticationError('Not authenticated')`,
      `    return await db.membership.update({ where: { id: parsedInput.memberId }, data: { role: parsedInput.role } })`,
      `  })`,
    ]),
  )
  assert.deepEqual(premiseRoles(m, 'updateTeamSettingsAction'), [['owner', 'manager']])
  assert.deepEqual(premiseRoles(m, 'deleteTeamAction'), [['owner', 'manager']])
  assert.equal(
    m.rolePremises.filter(
      p => p.kind === 'whitebox_guard_premise' && p.operationHint === 'updateMemberRoleAction',
    ).length,
    0,
  )
  const lead = m.missingGuardLeads.find(l => l.enclosingSymbol === 'updateMemberRoleAction')
  assert.ok(lead, 'unguarded role-defining sibling becomes a lead')
  assert.deepEqual(lead.requiredRoles, ['owner', 'manager'])
})

test('Server Action twin: an authentication-only module yields no premise and no lead', () => {
  const m = modelOf(
    serverActions([
      `export async function deleteTeamAction(input: Input) {`,
      `  const session = await getServerSession(authOptions)`,
      `  if (!session) throw new AuthenticationError('Not authenticated')`,
      `  return removeTeam(input.teamId)`,
      `}`,
      `export async function updateMemberRoleAction(input: Input) {`,
      `  const session = await getServerSession(authOptions)`,
      `  if (!session?.user) throw new AuthenticationError('Not authenticated')`,
      `  return db.membership.update({ where: { id: input.memberId }, data: { role: input.role } })`,
      `}`,
    ]),
  )
  assert.equal(m.rolePremises.length, 0)
  assert.equal(m.missingGuardLeads.length, 0)
})

test('Next.js route handlers: role-set helper arguments bind to METHOD /path; auth-only twins stay unpremised', () => {
  const m = modelOf({
    ...AUTHZ_HELPERS,
    'apps/web/app/api/v2/organizations/[organizationId]/teams/route.ts': [
      `export async function GET(request: Request, { params }: Ctx) {`,
      `  const session = await getServerSession(authOptions)`,
      `  if (!session) return new Response(null, { status: 401 })`,
      `  return Response.json(await listTeams(params.organizationId))`,
      `}`,
      `export async function POST(request: Request, { params }: Ctx) {`,
      `  const session = await getServerSession(authOptions)`,
      `  await assertAccess({`,
      `    userId: session.user.id,`,
      `    orgId: params.organizationId,`,
      `    access: [{ type: 'organization', roles: ['owner', 'manager'] }],`,
      `  })`,
      `  return Response.json(await addTeam(params.organizationId, await request.json()))`,
      `}`,
    ].join('\n'),
    'apps/web/app/api/v1/orgs/[orgId]/members/[memberId]/route.ts': [
      `export async function DELETE(request: Request) {`,
      `  const session = await getServerSession(authOptions)`,
      `  if (!isRoleIn(session.user.role, { roles: ['owner', 'admin'] })) {`,
      `    return new Response('Forbidden', { status: 403 })`,
      `  }`,
      `  return Response.json(await removeMember())`,
      `}`,
      `export async function PATCH(request: Request) {`,
      `  const session = await getServerSession(authOptions)`,
      `  if (!session) return new Response(null, { status: 401 })`,
      `  return Response.json(await patchMember(await request.json()))`,
      `}`,
    ].join('\n'),
  })
  assert.deepEqual(premiseRoles(m, 'POST /api/v2/organizations/:id/teams'), [['owner', 'manager']])
  assert.deepEqual(premiseRoles(m, 'GET /api/v2/organizations/:id/teams'), [])
  assert.deepEqual(premiseRoles(m, 'DELETE /api/v1/orgs/:id/members/:id'), [['owner', 'admin']])
  assert.equal(
    m.rolePremises.filter(
      p => p.kind === 'whitebox_guard_premise' && p.operationHint.startsWith('PATCH '),
    ).length,
    0,
  )
})

test('tRPC: `.use(helper({ allowedRoles }))` across lines is a role guard; unenforced `.meta` and auth-only procedures are not', () => {
  const m = modelOf({
    ...AUTHZ_HELPERS,
    'src/server/api/routers/team.ts': [
      `export const teamRouter = createTRPCRouter({`,
      `  deleteTeam: protectedProcedure`,
      `    .use(`,
      `      requireRoleIn({`,
      `        allowedRoles: ['OWNER', 'ADMIN'],`,
      `      }),`,
      `    )`,
      `    .input(z.object({ id: z.string() }))`,
      `    .mutation(async ({ ctx, input }) => ctx.db.team.delete({ where: { id: input.id } })),`,
      `  archiveTeam: protectedProcedure`,
      `    .meta({ allowedRoles: ['OWNER', 'ADMIN'] })`,
      `    .mutation(async ({ ctx, input }) => ctx.db.team.update({ where: { id: input.id }, data: { archived: true } })),`,
      `  renameTeam: protectedProcedure`,
      `    .input(z.object({ id: z.string(), name: z.string() }))`,
      `    .mutation(async ({ ctx, input }) => ctx.db.team.update({ where: { id: input.id }, data: { name: input.name } })),`,
      `})`,
    ].join('\n'),
  })
  assert.deepEqual(premiseRoles(m, 'POST /api/trpc/team.deleteTeam'), [['owner', 'admin']])
  assert.equal(
    m.rolePremises.filter(
      p =>
        p.kind === 'whitebox_guard_premise' &&
        p.operationHint === 'POST /api/trpc/team.archiveTeam',
    ).length,
    0,
  )
  assert.equal(
    m.rolePremises.filter(
      p =>
        p.kind === 'whitebox_guard_premise' && p.operationHint === 'POST /api/trpc/team.renameTeam',
    ).length,
    0,
  )
})
