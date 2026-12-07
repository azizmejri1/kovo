/**
 * Policy-model recall on large TypeScript / NestJS / tRPC / Next.js repos without new false positives:
 *   - callee guards resolve through the RouteIR `ImportGraph` (tsconfig `paths` aliases, `index.ts` barrels) and through
 *     up to 3 helper -> helper hops, plus NestJS constructor-injected services (`this.<field>.<method>(..)`);
 *   - block-bodied NestJS `mixin(class ..)` guard factories with enum-flag arguments resolve their proven `canActivate`;
 *   - tRPC routers and Next.js Server Action modules attest a weakly guarded mutation against >= 2 admin-guarded sibling
 *     mutations of the same router / action module (`scope: 'target'` host guard at the least-privileged sibling floor);
 *   - colliding `'use server'` export names bind by `(pageRoute, action file route dir)` when that pairing is unique.
 * Clean twins (`0` FP): a self-service mutation beside admin siblings, a mixed owner|member helper, and a vacuous
 * `canActivate` body yield no admin premise.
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
import type { NextServerActionBinding } from '../src/server/discovery/audit/policy-schema-premises.ts'
import { resolveVerifiedRolePremise } from '../src/server/discovery/audit/sibling-role-attestation.ts'
import { withUnifiedPolicyWalk } from '../src/server/discovery/audit/policy-source-walk.ts'
import { POLICY_REPO_WALK_MAX_FILES } from '../src/server/core/budgets/run-safety-budgets-workload.ts'
import { resolvePolicyModelScanBudget } from '../src/server/run-safety-budgets.ts'

type Files = Readonly<Record<string, string>>

function modelOf(
  files: Files,
  runtimeServerActions?: readonly NextServerActionBinding[],
): PolicyModel {
  const root = mkdtempSync(join(tmpdir(), 'kovo-policy-multihop-'))
  try {
    for (const [rel, text] of Object.entries(files)) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), text, 'utf8')
    }
    return extractPolicyModel({
      repoRoot: root,
      env: {},
      ...(runtimeServerActions ? { runtimeServerActions } : {}),
    })
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}
const lines = (...ls: string[]): string => ls.join('\n')
const adminPremises = (m: PolicyModel, op: string): string[][] =>
  m.rolePremises
    .filter(p => p.kind === 'whitebox_guard_premise' && p.operationHint === op)
    .map(p => [...p.requiredRoles])

// ---- 1. ImportGraph 3-hop barrels + aliases ---------------------------------------------------------------------

const TSCONFIG = JSON.stringify({ compilerOptions: { baseUrl: '.', paths: { '@/*': ['src/*'] } } })
const GUARD_HELPER = (roleCheck: string): string =>
  lines(
    `export async function resolveBillingWorkspace(ctx: Ctx) {`,
    `  if (${roleCheck}) throw new TRPCError({ code: 'FORBIDDEN' })`,
    `}`,
  )
const barrelRepo = (roleCheck: string, handlerImport: string): Files => ({
  'tsconfig.json': TSCONFIG,
  'src/lib/authz/require-admin.ts': GUARD_HELPER(roleCheck),
  'src/lib/authz/guards.ts': `export { resolveBillingWorkspace } from './require-admin'`,
  'src/lib/authz/index.ts': `export * from './guards'`,
  'src/server/routers/billing.ts': lines(
    handlerImport,
    `export const billingRouter = router({`,
    `  cancelSubscription: protectedProcedure.input(z.object({ id: z.string() })).mutation(async ({ ctx, input }) => {`,
    `    await resolveBillingWorkspace(ctx)`,
    `    return ctx.db.subscription.delete({ where: { id: input.id } })`,
    `  }),`,
    `})`,
  ),
})

test('3-hop barrel + `@/` alias helper guard binds onto the calling tRPC procedure', () => {
  const m = modelOf(
    barrelRepo(
      `ctx.user.role !== 'ADMIN'`,
      `import { resolveBillingWorkspace } from '@/lib/authz'`,
    ),
  )
  assert.deepEqual(adminPremises(m, 'POST /api/trpc/billing.cancelSubscription'), [['admin']])
})

test('0 FP: a mixed owner|member helper or an unrelated import never binds an admin premise', () => {
  const mixed = modelOf(
    barrelRepo(
      `!['OWNER', 'MEMBER'].includes(ctx.user.role)`,
      `import { resolveBillingWorkspace } from '@/lib/authz'`,
    ),
  )
  assert.deepEqual(adminPremises(mixed, 'POST /api/trpc/billing.cancelSubscription'), [])
  const unrelated = modelOf(
    barrelRepo(
      `ctx.user.role !== 'ADMIN'`,
      `import { resolveBillingWorkspace } from '@/lib/other'`,
    ),
  )
  assert.deepEqual(adminPremises(unrelated, 'POST /api/trpc/billing.cancelSubscription'), [])
})

test('helper -> helper chain (2 hops) through an alias inherits the leaf role guard', () => {
  const files: Files = {
    ...barrelRepo(
      `ctx.user.role !== 'ADMIN'`,
      `import { loadBillingAccount } from '@/lib/billing/load'`,
    ),
    'src/lib/billing/load.ts': lines(
      `import { resolveBillingWorkspace } from '@/lib/authz'`,
      `export async function loadBillingAccount(ctx: Ctx) {`,
      `  await resolveBillingWorkspace(ctx)`,
      `  return ctx.db.billing.findFirst()`,
      `}`,
    ),
  }
  const withCall: Files = {
    ...files,
    'src/server/routers/billing.ts': files['src/server/routers/billing.ts']!.replace(
      'await resolveBillingWorkspace(ctx)',
      'await loadBillingAccount(ctx)',
    ),
  }
  const m = modelOf(withCall)
  assert.deepEqual(adminPremises(m, 'POST /api/trpc/billing.cancelSubscription'), [['admin']])
  // A helper that only calls the guard conditionally never inherits it.
  const conditional = {
    ...withCall,
    'src/lib/billing/load.ts': withCall['src/lib/billing/load.ts']!.replace(
      '  await resolveBillingWorkspace(ctx)',
      '  if (ctx.flags.strict) {\n    await resolveBillingWorkspace(ctx)\n  }',
    ),
  }
  assert.deepEqual(
    adminPremises(modelOf(conditional), 'POST /api/trpc/billing.cancelSubscription'),
    [],
  )
})

// ---- 2. NestJS DI service + block-bodied mixin guard factory ----------------------------------------------------

const nestController = (method: string, guards = ''): string =>
  lines(
    `import { Controller, Delete, Param, Req, UseGuards } from '@nestjs/common'`,
    `import { TeamsService } from './teams.service'`,
    `import { ScopeGuard } from '../auth/scope.guard'`,
    `import { Scope } from '../auth/scope'`,
    `@Controller('teams')`,
    `export class TeamsController {`,
    `  constructor(private readonly teamsService: TeamsService) {}`,
    guards,
    `  @Delete(':id')`,
    `  async remove(@Param('id') id: string, @Req() req: Request) {`,
    `    return this.teamsService.${method}(req.user, id)`,
    `  }`,
    `}`,
  )
const TEAMS_SERVICE = lines(
  `import { Injectable, ForbiddenException } from '@nestjs/common'`,
  `@Injectable()`,
  `export class TeamsService {`,
  `  async removeTeam(user: User, id: string) {`,
  `    if (user.role !== 'admin') throw new ForbiddenException()`,
  `    return this.repo.delete(id)`,
  `  }`,
  `  async archiveTeam(user: User, id: string) {`,
  `    return this.repo.update(id, { archived: true })`,
  `  }`,
  `}`,
)
const scopeGuard = (check: string): string =>
  lines(
    `import { CanActivate, ExecutionContext, ForbiddenException, mixin } from '@nestjs/common'`,
    `export function ScopeGuard(scope: Scope) {`,
    `  return mixin(class implements CanActivate {`,
    `    canActivate(context: ExecutionContext): boolean {`,
    `      const user = context.switchToHttp().getRequest().user`,
    check,
    `      return true`,
    `    }`,
    `  })`,
    `}`,
  )

test('NestJS constructor-injected service method guard binds onto the controller route', () => {
  const m = modelOf({
    'src/teams/teams.controller.ts': nestController('removeTeam'),
    'src/teams/teams.service.ts': TEAMS_SERVICE,
  })
  assert.deepEqual(adminPremises(m, 'DELETE /teams/:id'), [['admin']])
  const unguarded = modelOf({
    'src/teams/teams.controller.ts': nestController('archiveTeam'),
    'src/teams/teams.service.ts': TEAMS_SERVICE,
  })
  assert.deepEqual(adminPremises(unguarded, 'DELETE /teams/:id'), [])
})

test('block-bodied mixin guard factory with an enum-flag argument restricts only with a proven body', () => {
  const files = (check: string): Files => ({
    'src/teams/teams.controller.ts': nestController(
      'archiveTeam',
      `  @UseGuards(ScopeGuard(Scope.MANAGE_TEAMS))`,
    ),
    'src/teams/teams.service.ts': TEAMS_SERVICE,
    'src/auth/scope.guard.ts': scopeGuard(check),
  })
  const proven = modelOf(files(`      if (user.role !== 'admin') throw new ForbiddenException()`))
  assert.deepEqual(adminPremises(proven, 'DELETE /teams/:id'), [['admin']])
  const vacuous = modelOf(files(`      console.log(user)`))
  assert.deepEqual(adminPremises(vacuous, 'DELETE /teams/:id'), [])
})

// ---- 3. tRPC router + Next.js Server Action multiplexed sibling premises ----------------------------------------

const ADMIN_PROCEDURE = lines(
  `export const adminProcedure = protectedProcedure.use(({ ctx, next }) => {`,
  `  if (ctx.user.role !== 'ADMIN') throw new TRPCError({ code: 'FORBIDDEN' })`,
  `  return next()`,
  `})`,
)
const trpcRouter = (target: string): Files => ({
  'src/server/trpc.ts': ADMIN_PROCEDURE,
  'src/server/routers/user.ts': lines(
    `import { adminProcedure, protectedProcedure } from '../trpc'`,
    `export const userRouter = router({`,
    `  deleteUser: adminProcedure.input(z.string()).mutation(({ ctx, input }) => ctx.db.user.delete({ where: { id: input } })),`,
    `  disableUserAccount: adminProcedure.input(z.string()).mutation(({ ctx, input }) => ctx.db.user.update({ where: { id: input }, data: { disabled: true } })),`,
    // Self-service twins carry no client-selected entity key (input schema / callback params); the caller-bound record is
    // read through an opaque helper, so only the structural parameter shape (never a caller-identity name) decides.
    target === 'updateOwnProfile'
      ? `  ${target}: protectedProcedure.input(z.object({ name: z.string() }))` +
          `.mutation(({ ctx, input }) => ctx.db.user.update({ where: { id: currentOf(ctx) }, data: { name: input.name } })),`
      : target === 'touchOwnSession'
        ? `  ${target}: protectedProcedure` +
          `.mutation(({ ctx }) => ctx.db.session.update({ where: { id: currentOf(ctx) }, data: { seen: true } })),`
        : `  ${target}: protectedProcedure.input(z.object({ id: z.string(), name: z.string() }))` +
          `.mutation(({ ctx, input }) => ctx.db.user.update({ where: { id: input.id }, data: { name: input.name } })),`,
    `})`,
  ),
})

test('tRPC router: a weakly guarded mutation attests its >= 2 admin sibling procedures as a target guard', () => {
  const m = modelOf(trpcRouter('updateUserName'))
  const v = resolveVerifiedRolePremise(m, 'POST /api/trpc/user.updateUserName')
  assert.ok(v, 'expected a multiplexed sibling premise')
  assert.equal(v.requiredRole, 'admin')
  assert.equal(v.kernelPremise?.kind, 'whitebox_guard')
  if (v.kernelPremise?.kind === 'whitebox_guard') assert.equal(v.kernelPremise.scope, 'target')
})

test('0 FP: a tRPC mutation without an entity-key input beside admin siblings yields no admin premise', () => {
  for (const target of ['updateOwnProfile', 'touchOwnSession']) {
    const m = modelOf(trpcRouter(target)),
      key = `POST /api/trpc/user.${target}`
    assert.equal(resolveVerifiedRolePremise(m, key), undefined, target)
    assert.deepEqual(adminPremises(m, key), [], target)
  }
})

const ACTION_ADMIN = (name: string): string =>
  lines(
    `export async function ${name}(id: string) {`,
    `  const session = await auth()`,
    `  if (session.user.role !== 'ADMIN') throw new Error('Forbidden')`,
    `  await db.team.update({ where: { id }, data: {} })`,
    `}`,
  )
const actionModule = (target: string): Files => ({
  'app/(dashboard)/settings/team/actions.ts': lines(
    `'use server'`,
    ACTION_ADMIN('removeTeamMember'),
    ACTION_ADMIN('changeTeamPlan'),
    `export async function ${target}(id: string, name: string) {`,
    `  const session = await auth()`,
    `  if (!session) throw new Error('Unauthenticated')`,
    `  await db.team.update({ where: { id }, data: { name } })`,
    `}`,
  ),
})
const ACTIONS = (target: string): NextServerActionBinding[] => [
  { actionId: 'a1b2c3d4e5f6a7b8c9d0', exportName: target, pageRoute: '/settings/team' },
]

test('Next.js Server Action: a weakly guarded action attests its same-module admin sibling actions', () => {
  const m = modelOf(actionModule('renameTeam'), ACTIONS('renameTeam'))
  const v = resolveVerifiedRolePremise(m, 'POST /settings/team#next-action:a1b2c3d4e5f6a7b8c9d0')
  assert.ok(v, 'expected a next-action sibling premise')
  assert.equal(v.requiredRole, 'admin')
  assert.equal(v.kernelPremise?.kind, 'whitebox_guard')
})

test('colliding Server Action export names bind by the unique (pageRoute, action dir) pairing', () => {
  const files: Files = {
    ...actionModule('renameTeam'),
    'app/(dashboard)/settings/billing/actions.ts': lines(
      `'use server'`,
      ACTION_ADMIN('removeTeamMember'),
    ),
  }
  const m = modelOf(files, [
    {
      actionId: 'aaaaaaaaaaaaaaaaaaaa11',
      exportName: 'removeTeamMember',
      pageRoute: '/settings/team',
    },
    {
      actionId: 'bbbbbbbbbbbbbbbbbbbb22',
      exportName: 'removeTeamMember',
      pageRoute: '/settings/billing',
    },
  ])
  const hints = m.rolePremises.map(p => p.operationHint)
  assert.ok(
    hints.includes('POST /settings/team#next-action:aaaaaaaaaaaaaaaaaaaa11'),
    JSON.stringify(hints),
  )
  assert.ok(
    hints.includes('POST /settings/billing#next-action:bbbbbbbbbbbbbbbbbbbb22'),
    JSON.stringify(hints),
  )
  // One page route both action dirs pair with (a shared parent page) stays unbound (fail closed).
  const shared = modelOf(files, [
    { actionId: 'cccccccccccccccccccc33', exportName: 'removeTeamMember', pageRoute: '/settings' },
  ])
  assert.ok(!shared.rolePremises.some(p => p.operationHint.includes('#next-action:')))
})

// ---- 4. multiplexed sibling binding, relaxed resolver class group, unified walk budget ----------------------------

test('multiplexed tRPC sibling group binds a kernel target premise on the unguarded mutation', () => {
  const v = resolveVerifiedRolePremise(
    modelOf(trpcRouter('updateUserName')),
    'POST /api/trpc/user.updateUserName',
  )
  assert.equal(v?.kind, 'sibling_handler_premise')
  if (v?.kernelPremise?.kind === 'whitebox_guard') assert.equal(v.kernelPremise.scope, 'target')
  else assert.fail('expected a whitebox_guard kernel premise')
})

test('GraphQL resolver group relaxes the file stem only for a single resolver class whose stem names no operation', () => {
  const resolver = (target: string): string =>
    lines(
      `@Resolver(() => UserEntity)`,
      `export class CoreResolver {`,
      ...['banAccount', 'purgeAccount', target].map(op =>
        lines(
          op === target ? `  @UseGuards(AuthGuard)` : `  @UseGuards(AuthGuard, AdminGuard)`,
          `  @Mutation(() => UserEntity)`,
          op === 'updateProfile'
            ? `  async ${op}(@Context() ctx: GqlContext) {`
            : `  async ${op}(@Args('id') id: string) {`,
          op === 'updateProfile'
            ? `    return this.users.${op}(currentOf(ctx))`
            : `    return this.users.${op}(id)`,
          `  }`,
        ),
      ),
      `}`,
    )
  const guard = lines(
    `export class AdminGuard implements CanActivate {`,
    `  canActivate(ctx: ExecutionContext): boolean {`,
    `    const user = ctx.switchToHttp().getRequest().user`,
    `    if (user.role !== 'admin') throw new ForbiddenException()`,
    `    return true`,
    `  }`,
    `}`,
  )
  const m = modelOf({
    'src/core/core.resolver.ts': resolver('renameAccount'),
    'src/auth/admin.guard.ts': guard,
  })
  const v = resolveVerifiedRolePremise(m, 'POST /graphql#gql:mutation:renameAccount')
  assert.equal(v?.requiredRole, 'admin', JSON.stringify(m.rolePremises.map(p => p.operationHint)))
  // A mutation without an entity-key parameter in the same class never inherits the admin floor.
  const self = modelOf({
    'src/core/core.resolver.ts': resolver('updateProfile'),
    'src/auth/admin.guard.ts': guard,
  })
  assert.equal(
    resolveVerifiedRolePremise(self, 'POST /graphql#gql:mutation:updateProfile'),
    undefined,
  )
})

test('policy walk file ceiling unifies at 50k unless an override or operator env pin decides it', () => {
  const budget = resolvePolicyModelScanBudget({ env: {} })
  assert.equal(withUnifiedPolicyWalk(budget, {}).walk.maxFiles, POLICY_REPO_WALK_MAX_FILES)
  assert.equal(withUnifiedPolicyWalk(budget, {}, 123).walk.maxFiles, budget.walk.maxFiles)
  const pinned = resolvePolicyModelScanBudget({ env: { KOVO_DAO_MAX_FILES: '9000' } })
  assert.equal(withUnifiedPolicyWalk(pinned, { KOVO_DAO_MAX_FILES: '9000' }).walk.maxFiles, 9000)
})

// ---- 5. tRPC builders: inline `.use()` helper hops and role-parameterized procedure factories ---------------------

const BILLING_HELPER = (check: string): string =>
  lines(
    `export async function loadOrgForBilling(ctx: Ctx) {`,
    `  if (${check}) throw new TRPCError({ code: 'FORBIDDEN' })`,
    `  return ctx.org`,
    `}`,
  )
const builderRepo = (check: string): Files => ({
  'src/server/lib/org-billing.ts': BILLING_HELPER(check),
  'src/server/trpc.ts': lines(
    `import { loadOrgForBilling } from './lib/org-billing'`,
    `export const billingProcedure = protectedProcedure.use(async ({ ctx, next }) => {`,
    `  await loadOrgForBilling(ctx)`,
    `  return next()`,
    `})`,
  ),
  'src/server/routers/invoice.ts': lines(
    `import { billingProcedure } from '../trpc'`,
    `export const invoiceRouter = router({`,
    `  voidInvoice: billingProcedure.input(z.string()).mutation(({ ctx, input }) => ctx.db.invoice.delete({ where: { id: input } })),`,
    `})`,
  ),
})

test('tRPC builder: an inline `.use()` middleware calling a guarded imported helper guards its procedures', () => {
  const m = modelOf(builderRepo(`ctx.membership.role !== 'ADMIN'`))
  assert.deepEqual(adminPremises(m, 'POST /api/trpc/invoice.voidInvoice'), [['admin']])
  const mixed = modelOf(builderRepo(`!['OWNER', 'MEMBER'].includes(ctx.membership.role)`))
  assert.deepEqual(adminPremises(mixed, 'POST /api/trpc/invoice.voidInvoice'), [])
})

const factoryRepo = (roles: string): Files => ({
  'src/server/trpc.ts': lines(
    `export const roleProcedure = (allowed: Role[]) => protectedProcedure.use(({ ctx, next }) => {`,
    `  if (!allowed.includes(ctx.membership.role)) throw new TRPCError({ code: 'FORBIDDEN' })`,
    `  return next()`,
    `})`,
  ),
  'src/server/routers/seat.ts': lines(
    `import { roleProcedure } from '../trpc'`,
    `export const seatRouter = router({`,
    `  removeSeat: roleProcedure(${roles}).input(z.string()).mutation(({ ctx, input }) => ctx.db.seat.delete({ where: { id: input } })),`,
    `})`,
  ),
})

test('tRPC role-parameterized procedure factory binds its privileged-only allow set; mixed sets bind nothing', () => {
  const m = modelOf(factoryRepo(`['OWNER', 'ADMIN']`))
  assert.deepEqual(adminPremises(m, 'POST /api/trpc/seat.removeSeat'), [['owner', 'admin']])
  const mixed = modelOf(factoryRepo(`['OWNER', 'MEMBER']`))
  assert.deepEqual(adminPremises(mixed, 'POST /api/trpc/seat.removeSeat'), [])
})
