/**
 * Role allow-set grammar for the static policy extractor: a role list restricts ordinary members only when EVERY token
 * is a privileged role (mixed / unresolved lists mint no privileged premise), multi-line where-builder `roles:` keys
 * reach their enclosing call (bounded lookback), and an any-of premise binds its LEAST privileged role downstream.
 * Every positive has a fail-closed negative twin.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import {
  extractPolicyModel,
  privRoles,
  rankRoles,
  ROLE_RANK,
  type ExtractedRolePremise,
  type PolicyModel,
} from '../src/server/discovery/audit/policy-model-extractor.ts'
import {
  allowSetRoles,
  callArgAllowSet,
  roleKeyPre,
  type RoleSetTools,
} from '../src/server/discovery/audit/policy-role-sets.ts'
import { resolveVerifiedRolePremise } from '../src/server/discovery/audit/sibling-role-attestation.ts'
import { POLICY_ROLE_KEY_SCAN_BUDGETS } from '../src/server/run-safety-budgets.ts'
import { buildHostRolePremisesFromPolicy } from '../src/server/verify/inline/live-tenancy-verifier.ts'

type Files = Readonly<Record<string, string>>

function modelOf(files: Files): PolicyModel {
  const root = mkdtempSync(join(tmpdir(), 'kovo-policy-role-sets-'))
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

/** Role vocabulary probe: canonical ladder tokens resolve, everything else does not (mirrors the extractor's tools). */
const TOOLS: RoleSetTools = {
  rolesInArgs: text =>
    rankRoles(
      (text.match(/[A-Za-z_$][\w$]*/g) ?? [])
        .map(t => t.toLowerCase().replace(/^role_?(?=.)/, ''))
        .filter(t => ROLE_RANK.includes(t)),
    ),
  privRoles,
}

const serviceAndRouter = (key: string, pad: number): Files => ({
  'src/server/services/team.ts': [
    `export async function removeTeamService({ teamId, userId }: Args) {`,
    `  const team = await prisma.team.findFirst({`,
    `    ${key}: buildTeamWhereQuery({`,
    `      teamId,`,
    ...Array.from({ length: pad }, (_, k) => `      field${k},`),
    `      userId,`,
    `      roles: TEAM_MEMBER_ROLE_PERMISSIONS_MAP['MANAGE_TEAM'],`,
    `    }),`,
    `  })`,
    `  if (!team) throw new AppError('UNAUTHORIZED')`,
    `  return prisma.team.delete({ where: { id: teamId } })`,
    `}`,
  ].join('\n'),
  // Explicit map definition: an undefined map never defaults to a role (fail-closed const role-map resolution).
  'src/server/constants/teams.ts': [
    `export const TEAM_MEMBER_ROLE_PERMISSIONS_MAP = {`,
    `  MANAGE_TEAM: [TeamMemberRole.ADMIN],`,
    `  DELETE_TEAM: [TeamMemberRole.ADMIN],`,
    `} satisfies Record<string, TeamMemberRole[]>`,
  ].join('\n'),
  'src/server/routers/team.router.ts': [
    `import { removeTeamService } from '../services/team'`,
    `export const teamRouter = router({`,
    `  deleteTeam: authenticatedProcedure.input(ZDelete).mutation(async ({ ctx, input }) => {`,
    `    return removeTeamService({ teamId: input.teamId, userId: ctx.user.id })`,
    `  }),`,
    `})`,
  ].join('\n'),
})
const TRPC_OP = 'POST /api/trpc/team.deleteTeam'

const action = (guard: string): Files => ({
  'apps/web/modules/team/actions.ts': [
    `'use server'`,
    `export async function deleteTeamAction(input: Input) {`,
    `  ${guard}`,
    `  return removeTeam(input.teamId)`,
    `}`,
  ].join('\n'),
})

const builders = (guard: string): Files => ({
  'src/server/trpc.ts': [
    `export const protectedProcedure = t.procedure.use(enforceUserIsAuthed)`,
    `export const adminProcedure = t.procedure.use(${guard})`,
  ].join('\n'),
  'src/server/routers/team.router.ts': [
    `export const teamRouter = createTRPCRouter({`,
    `  deleteTeam: adminProcedure.input(z.object({ id: z.string() })).mutation(async ({ ctx, input }) => {`,
    `    return ctx.db.team.delete({ where: { id: input.id } })`,
    `  }),`,
    `})`,
  ].join('\n'),
})

test('allow-set grammar: every token privileged, else no role (unit)', () => {
  assert.deepEqual(allowSetRoles(`'owner', 'manager'`, TOOLS), ['owner', 'manager'])
  assert.deepEqual(allowSetRoles(`'owner', 'member'`, TOOLS), [])
  assert.deepEqual(allowSetRoles(`'admin', 'org_admin'`, TOOLS), [], 'unresolved token vetoes')
  assert.deepEqual(allowSetRoles(`admin|owner`, TOOLS), ['owner', 'admin'], 'PHP pipe list')
  assert.deepEqual(allowSetRoles(`admin|member`, TOOLS), [])
  assert.deepEqual(callArgAllowSet(`ctx, ['admin', 'member']`, TOOLS), [])
  assert.deepEqual(callArgAllowSet(`ctx, ['admin', 'owner']`, TOOLS), ['owner', 'admin'])
  assert.deepEqual(
    callArgAllowSet(`'admin', 'user'`, TOOLS),
    [],
    'variadic scalars are an allow set',
  )
  assert.deepEqual(
    callArgAllowSet(`user, 'member'`, TOOLS),
    ['member'],
    'a lone scalar keeps its rules row',
  )
  assert.deepEqual(callArgAllowSet(`models.ROLE_ADMIN`, TOOLS), ['admin'], 'dotted role constant')
  assert.deepEqual(
    callArgAllowSet(`ctx.member, OrgRole.ADMIN`, TOOLS),
    ['admin'],
    'lower-case subject binding ignored',
  )
  assert.deepEqual(callArgAllowSet(`{ type: 'org', mode: 'strict', roles: ['owner'] }`, TOOLS), [
    'owner',
  ])
  assert.deepEqual(callArgAllowSet(`{ roles: ['owner', 'member'] }`, TOOLS), [])
})

test('roleKeyPre: widens to the enclosing call opener within the bound, else keeps the 2-line default', () => {
  const lines = [
    'x = find({',
    '  where: build({',
    '    a,',
    '    b,',
    '    c,',
    '    roles: M[K],',
    '  }),',
    '})',
  ]
  assert.match(roleKeyPre(lines, 5), /where: build\(\{/)
  assert.equal(roleKeyPre(lines, 4), '    a,\n    b,\n', 'no role key: default lead-in')
  assert.equal(
    roleKeyPre(lines, 5, 2),
    '    b,\n    c,\n',
    'opener beyond the bound: default lead-in',
  )
  const helper = ['  hasOrgRole({', '    a,', '    b,', '    roles: [X],', '  })']
  assert.equal(
    roleKeyPre(helper, 3),
    '    a,\n    b,\n',
    'guard-helper argument: stays with the call-arg pass',
  )
  assert.ok(POLICY_ROLE_KEY_SCAN_BUDGETS.maxCallOpenerLookbackLines > 2)
})

test('P1: multi-line where-builder roles map in a service yields an admin premise on the calling tRPC route', () => {
  assert.deepEqual(premiseRoles(modelOf(serviceAndRouter('where', 0)), TRPC_OP), [['admin']])
})

test('N6: the same builder call as a data: payload value never yields a premise', () => {
  assert.deepEqual(premiseRoles(modelOf(serviceAndRouter('data', 0)), TRPC_OP), [])
})

test('P7: a constant role map deep inside a where-builder binds structurally (no lookback cliff, key name irrelevant)', () => {
  const pad = POLICY_ROLE_KEY_SCAN_BUDGETS.maxCallOpenerLookbackLines + 4
  assert.deepEqual(premiseRoles(modelOf(serviceAndRouter('where', pad)), TRPC_OP), [['admin']])
  assert.deepEqual(
    premiseRoles(modelOf(serviceAndRouter('data', pad)), TRPC_OP),
    [],
    'payload stays unbound',
  )
})

test('P2 / N2: single-line roles: allow set through a guard-call object argument', () => {
  const ok = modelOf(
    action(`await requireTeamRole({ teamId: input.teamId, roles: ['owner', 'manager'] })`),
  )
  assert.deepEqual(premiseRoles(ok, 'deleteTeamAction'), [['owner', 'manager']])
  const mixed = modelOf(
    action(`await requireTeamRole({ teamId: input.teamId, roles: ['owner', 'member'] })`),
  )
  assert.deepEqual(premiseRoles(mixed, 'deleteTeamAction'), [])
})

test('N1 / N3 / N4: mixed or unresolved line-local role lists mint no privileged premise', () => {
  for (const guard of [
    `await requireRole(ctx, ['admin', 'member'])`,
    `if (!['owner', 'viewer'].includes(membership.role)) throw new ForbiddenError('forbidden')`,
    `if (!hasRole(user, ['admin', 'agent'])) throw new ForbiddenError('forbidden')`,
    `await requireRole(ctx, 'admin', 'user')`,
  ]) {
    assert.deepEqual(premiseRoles(modelOf(action(guard)), 'deleteTeamAction'), [], guard)
  }
  const nest = modelOf({
    'src/team/team.controller.ts': [
      `@Controller('teams')`,
      `export class TeamController {`,
      `  @Delete(':id')`,
      `  @Roles('admin', 'user')`,
      `  remove(@Param('id') id: string) { return this.svc.remove(id) }`,
      `}`,
    ].join('\n'),
  })
  assert.equal(nest.rolePremises.length, 0)
  const ok = modelOf(action(`await requireRole(ctx, ['admin', 'owner'])`))
  assert.deepEqual(premiseRoles(ok, 'deleteTeamAction'), [['owner', 'admin']])
})

test('P4 / N5: cross-file role_procedure builder honors the allow-set veto', () => {
  const ok = modelOf(builders(`requireRole(['admin'])`))
  assert.ok(
    ok.rules.some(
      r =>
        r.guardKind === 'role_procedure' &&
        r.enclosingSymbol === 'deleteTeam' &&
        r.role === 'admin',
    ),
  )
  const mixed = modelOf(builders(`requireRole(['admin', 'member'])`))
  assert.ok(!mixed.rules.some(r => r.guardKind === 'role_procedure'))
})

const premise = (requiredRoles: string[], evidenceSummary: string): ExtractedRolePremise => ({
  kind: 'whitebox_guard_premise',
  resource: 'team',
  operationHint: 'POST /teams/:id/archive',
  requiredRoles,
  file: 'src/team.ts',
  line: 3,
  evidenceSummary,
})

test('P3: an any-of premise binds its least privileged role in the verifier (rankRoles order pinned)', () => {
  assert.deepEqual(rankRoles(['manager', 'owner']), ['owner', 'manager'])
  const [hp] = buildHostRolePremisesFromPolicy([
    premise(['owner', 'manager'], `requireTeamRole roles owner|manager`),
  ])
  assert.equal(hp?.requiredRole, 'manager')
  const [solo] = buildHostRolePremisesFromPolicy([premise(['admin'], `requireRole admin`)])
  assert.equal(solo?.requiredRole, 'admin')
})

test('sibling attestation resolves an any-of premise to its least privileged role', () => {
  const p = premise(['owner', 'manager'], `requireTeamRole roles owner|manager`)
  assert.equal(
    resolveVerifiedRolePremise({ rolePremises: [p] }, p.operationHint)?.requiredRole,
    'manager',
  )
})
