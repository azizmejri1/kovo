/**
 * Global unique-key ORM scope, all-path step-up dominance, cross-file Surface Cohorts and role-lattice amplification.
 *
 * Every positive fixture is paired with a clean twin (tenant-scoped / principal-bound / dominated by a step-up / admin
 * guarded / sibling-equal guard) that must yield zero hypotheses or advisory leads of that kind (0 FP direction).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import {
  extractPolicyModel,
  type PolicyModel,
} from '../src/server/discovery/audit/policy-model-extractor.ts'
import {
  compileSinkHypotheses,
  type CompiledSinkHypothesis,
} from '../src/server/discovery/audit/sink-hypothesis-compiler.ts'
import {
  isGlobalIdentifierKey,
  schemaUniqueFields,
} from '../src/server/discovery/audit/data-access-obligations.ts'
import {
  restMountPrefix,
  surfaceCohortKey,
} from '../src/server/discovery/audit/policy-surface-cohorts.ts'
import { extractRouteGuardIR } from '../src/server/discovery/route-ir/index.ts'
import type { RouteGuardIRRecord } from '../src/server/discovery/route-ir/types.ts'
import { buildAppKnowledgeIndex } from '../src/server/engine/app-knowledge-index.ts'

type Files = Readonly<Record<string, string>>
const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})

function compile(files: Files): readonly CompiledSinkHypothesis[] {
  const root = mkdtempSync(join(tmpdir(), 'key-stepup-'))
  roots.push(root)
  for (const [rel, text] of Object.entries({ ...BASE, ...files })) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  const ir = extractRouteGuardIR({ root })
  return compileSinkHypotheses({ repoDir: root, routeIr: ir.records }).hypotheses
}
const ofKind = (
  hs: readonly CompiledSinkHypothesis[],
  kind: string,
  op = '',
): CompiledSinkHypothesis[] => hs.filter(h => h.kind === kind && h.operationKey.includes(op))

const modelOf = (files: Files): PolicyModel =>
  extractPolicyModel({
    index: {
      files: Object.entries(files).map(([rel, text]) => ({
        rel,
        ext: rel.slice(rel.lastIndexOf('.')),
        text,
      })),
      truncated: false,
      bytesRead: 0,
    },
  })

const BASE: Files = {
  'package.json': JSON.stringify({ name: 'fixture', private: true }),
  'src/lib/safe-action.ts':
    'export const authActionClient: any = {}\nexport const prisma: any = {}\n',
}

// ---- global unique-key ORM scope ------------------------------------------------------------------------------------

const emailPatch = (where: string): Files => ({
  'src/server.ts': `import express from 'express'
import { prisma } from './lib/safe-action'
declare const requireAuth: any
const app = express()
app.patch('/users/by-email', requireAuth, async (req, res) => {
  const { email, name } = req.body
  res.json(await prisma.user.update({ where: ${where}, data: { name } }))
})
`,
})

const uniqueKeyUpdate = (unique: boolean): Files => ({
  'prisma/schema.prisma': `model Customer {
  id        String @id
  taxNumber String${unique ? ' @unique' : ''}
  teamId    String
}
`,
  'src/customers.ts': `import express from 'express'
import { prisma } from './lib/safe-action'
declare const requireAuth: any
const app = express()
app.put('/customers/by-tax-number', requireAuth, async (req, res) => {
  const { taxNumber, label } = req.body
  res.json(await prisma.customer.update({ where: { taxNumber }, data: { label } }))
})
`,
})

const orBranchLookup = (ownerValue: string): Files => ({
  'src/actions/doc-actions.ts': `'use server'
import { z } from 'zod'
import { authActionClient, prisma } from '../lib/safe-action'
export const getDoc = authActionClient
  .schema(z.object({ docId: z.string(), ownerId: z.string() }))
  .action(async ({ parsedInput, ctx }) =>
    prisma.doc.findFirst({ where: { id: parsedInput.docId, OR: [{ ownerId: ${ownerValue} }, { teamId: ctx.teamId }] } }))
`,
})

describe('global unique-key ORM scope', () => {
  it('flags a mutating PATCH located by a global email without a tenant predicate', () => {
    const hs = ofKind(compile(emailPatch('{ email }')), 'unscoped_orm_access', '/users/by-email')
    assert.equal(hs.length, 1)
    assert.deepEqual(hs[0]!.unboundParams, ['email'])
  })

  it('clean twin: the same email update scoped by a tenant column yields nothing', () => {
    const hs = compile(emailPatch('{ email, teamId: req.user.teamId }'))
    assert.deepEqual(ofKind(hs, 'unscoped_orm_access', '/users/by-email'), [])
  })

  it('treats a schema `@unique` field as a global lookup key only when the schema declares it', () => {
    assert.equal(
      ofKind(compile(uniqueKeyUpdate(true)), 'unscoped_orm_access', '/customers').length,
      1,
    )
    assert.deepEqual(
      ofKind(compile(uniqueKeyUpdate(false)), 'unscoped_orm_access', '/customers'),
      [],
    )
  })

  it('parses unique fields across Prisma, SQLAlchemy / Django and TypeORM schemas', () => {
    const uniques = schemaUniqueFields([
      ['schema.prisma', 'model U {\n  slugName String @unique\n  bio String\n}'],
      [
        'models.py',
        'class U(Base):\n    nickname = Column(String, unique=True)\n    bio = Column(String)',
      ],
      ['u.entity.ts', '@Entity()\nclass U {\n  @Column({ unique: true })\n  apiHandle: string\n}'],
    ])
    assert.deepEqual([...uniques].sort(), ['apihandle', 'nickname', 'slugname'])
    assert.ok(isGlobalIdentifierKey('user_name') && isGlobalIdentifierKey('externalId'))
    assert.ok(!isGlobalIdentifierKey('bio') && isGlobalIdentifierKey('nickname', uniques))
  })

  it('flags a disjunctive OR branch bound to a caller-chosen owner', () => {
    const hs = ofKind(
      compile(orBranchLookup('parsedInput.ownerId')),
      'unscoped_orm_access',
      'getDoc',
    )
    assert.equal(hs.length, 1)
    assert.ok(hs[0]!.unboundParams.includes('ownerId'))
  })

  it('clean twin: every OR branch bound to the principal stays suppressed', () => {
    assert.deepEqual(
      ofKind(compile(orBranchLookup('ctx.user.id')), 'unscoped_orm_access', 'getDoc'),
      [],
    )
  })
})

// ---- all-path step-up dominance ---------------------------------------------------------------------------------------

const securityActions = (rotateGate: string, deleteGate: string): Files => ({
  'src/actions/security-actions.ts': `'use server'
import { z } from 'zod'
import { authActionClient, prisma } from '../lib/safe-action'
declare function verifyTotpCode(userId: string, code: string): Promise<void>
declare function verifyPassword(pw: string, hash: string): Promise<boolean>
declare function loadHotpathConfig(): Promise<void>
export const rotateTwoFactor = authActionClient
  .schema(z.object({ newSecret: z.string(), code: z.string() }))
  .action(async ({ parsedInput, ctx }) => {
    ${rotateGate}
    await prisma.user.update({ where: { id: ctx.user.id }, data: { twoFactorSecret: parsedInput.newSecret } })
  })
export const deleteMyAccount = authActionClient
  .schema(z.object({ password: z.string() }))
  .action(async ({ parsedInput, ctx }) => {
    ${deleteGate}
    await prisma.user.delete({ where: { id: ctx.user.id } })
  })
`,
})

const usersController = (gate: string): Files => ({
  'src/users/users.controller.ts': `import { Body, Controller, Delete, Param } from '@nestjs/common'
import { InjectRepository } from '@nestjs/typeorm'
@Controller('users')
export class UsersController {
  constructor(@InjectRepository(User) private readonly userRepository: any, private readonly auth: any) {}
  @Delete(':id')
  async deleteUser(@Param('id') id: string, @Body() body: any) {
    ${gate}
    return this.userRepository.softDelete(id)
  }
}
`,
})

describe('step-up factor omission: any factor write, teardown via repositories, all-path dominance', () => {
  it('flags a 2FA secret overwrite; an `otp` substring inside an unrelated callee never suppresses it', () => {
    const hs = compile(
      securityActions(
        'await loadHotpathConfig()',
        'await verifyPassword(parsedInput.password, ctx.user.hash)',
      ),
    )
    const rotate = ofKind(hs, 'step_up_factor_omission', 'rotateTwoFactor')
    assert.equal(rotate.length, 1)
    assert.match(rotate[0]!.summary, /second-factor/)
    assert.deepEqual(ofKind(hs, 'step_up_factor_omission', 'deleteMyAccount'), [])
  })

  it('clean twin: an unconditional TOTP verification dominates the overwrite', () => {
    const hs = compile(securityActions('await verifyTotpCode(ctx.user.id, parsedInput.code)', ''))
    assert.deepEqual(ofKind(hs, 'step_up_factor_omission', 'rotateTwoFactor'), [])
  })

  it('a conditional `if (passwordHash) verifyPassword(..)` does not suppress the fall-through teardown', () => {
    const gate =
      'if (ctx.user.passwordHash) await verifyPassword(parsedInput.password, ctx.user.passwordHash)'
    const hs = compile(securityActions('await verifyTotpCode(ctx.user.id, parsedInput.code)', gate))
    assert.equal(ofKind(hs, 'step_up_factor_omission', 'deleteMyAccount').length, 1)
  })

  it('clean twin: a step-up in the branch condition (deny on failure) dominates every path', () => {
    const gate =
      "if (!(await verifyPassword(parsedInput.password, ctx.user.passwordHash))) throw new Error('denied')"
    const hs = compile(securityActions('await verifyTotpCode(ctx.user.id, parsedInput.code)', gate))
    assert.deepEqual(ofKind(hs, 'step_up_factor_omission', 'deleteMyAccount'), [])
  })

  it('flags `deleteUser` tearing the account down through `userRepository.softDelete`', () => {
    const hs = ofKind(compile(usersController('')), 'step_up_factor_omission', '/users/')
    assert.equal(hs.length, 1)
    assert.match(hs[0]!.summary, /deleteUser tears down/)
  })

  it('clean twin: an unconditional re-authentication before the repository teardown', () => {
    const hs = compile(usersController('await this.auth.reauthenticate(id, body.password)'))
    assert.deepEqual(ofKind(hs, 'step_up_factor_omission', '/users/'), [])
  })
})

// ---- cross-file surface cohorts (sink compiler) ---------------------------------------------------------------------

const projectRoutes = (activityGuards: string): Files => ({
  'src/server.ts': `import express from 'express'
declare const requireAuth: any
declare const requireTeamMember: any
const app = express()
app.get('/api/v2/projects/:id', requireAuth, requireTeamMember, async (req, res) => res.json({}))
app.patch('/api/v2/projects/:id', requireAuth, requireTeamMember, async (req, res) => res.json({}))
`,
  'src/activity.ts': `import express from 'express'
declare const requireAuth: any
declare const requireTeamMember: any
const router = express.Router()
router.get('/api/v2/projects/:id/activity', ${activityGuards}, async (req, res) => res.json([]))
export default router
`,
})

describe('role-tier family over cross-file REST mount cohorts', () => {
  it('flags a sensitive activity read in another file whose same-mount siblings enforce a tenant guard', () => {
    const hs = ofKind(
      compile(projectRoutes('requireAuth')),
      'weak_or_missing_role_guard',
      '/activity',
    )
    assert.equal(hs.length, 1)
    assert.match(hs[0]!.summary, /same-cohort sibling/)
  })

  it('clean twin: the activity read wears the same tenant guard', () => {
    const hs = compile(projectRoutes('requireAuth, requireTeamMember'))
    assert.deepEqual(ofKind(hs, 'weak_or_missing_role_guard'), [])
  })

  it('keys REST mounts by their resource prefix and GraphQL resolvers by their root entity across files', () => {
    assert.equal(restMountPrefix('/api/v2/projects/:id/activity'), '/api/v2/projects')
    assert.equal(restMountPrefix('/teams/:id/members'), '/teams')
    const at = { resource: 'x', isServerAction: false }
    const a = surfaceCohortKey({
      ...at,
      file: 'a/project.resolver.ts',
      routeHint: 'POST /graphql#gql:query:p',
    })
    const b = surfaceCohortKey({
      ...at,
      file: 'b/project-activity.resolver.ts',
      routeHint: 'POST /graphql#gql:query:t',
    })
    assert.equal(a, 'graphql|project')
    assert.equal(a, b)
  })
})

// ---- policy extractor: lattice amplification + cross-file GraphQL read divergence -------------------------------------

const ssoController = (role: string): Files => ({
  'src/sso/sso.controller.ts': `import { Body, Controller, Get, Post } from '@nestjs/common'
@Controller('sso')
export class SsoController {
  @Post('providers')
  @Roles('${role}')
  createSsoProvider(@Body() dto: any) { return this.sso.create(dto) }
  @Get('providers')
  @Roles('${role}')
  listProviders() { return this.sso.list() }
}
`,
})

const projectResolvers = (activityGuard: string): Files => ({
  'src/project/project.resolver.ts': `import { Args, Mutation, Query, Resolver } from '@nestjs/graphql'
@Resolver(() => Project)
export class ProjectResolver {
  @Query(() => Project)
  @Roles('admin')
  async project(@Args('id') id: string) { return this.svc.get(id) }
  @Mutation(() => Project)
  @Roles('admin')
  async updateProject(@Args('id') id: string) { return this.svc.update(id) }
}
`,
  'src/project/project-activity.resolver.ts': `import { Args, Query, Resolver } from '@nestjs/graphql'
@Resolver(() => Project)
export class ProjectActivityResolver {
  @Query(() => [Activity])${activityGuard}
  async projectActivityTimeline(@Args('id') id: string) { return this.svc.timeline(id) }
}
`,
})

const leadsOf = (m: PolicyModel, kind: string) => (m.cohortLeads ?? []).filter(l => l.kind === kind)

describe('policy extractor: advisory surface cohort leads', () => {
  it('emits a privilege_lattice_amplification lead when a manager guard reaches an SSO provider mutation', () => {
    const m = modelOf(ssoController('manager'))
    const leads = leadsOf(m, 'privilege_lattice_amplification')
    assert.deepEqual(
      leads.map(l => [l.enclosingSymbol, l.routeHint, l.latticeTier, l.advisory]),
      [['createSsoProvider', 'POST /sso/providers', 2.5, true]],
    )
    // Advisory only: the lattice lead never becomes (or alters) a role premise.
    assert.ok(
      m.rolePremises.every(
        p => p.kind === 'whitebox_guard_premise' && p.requiredRoles.join() === 'manager',
      ),
    )
  })

  it('clean twin: an admin-guarded SSO provider mutation is no amplification', () => {
    assert.deepEqual(
      leadsOf(modelOf(ssoController('admin')), 'privilege_lattice_amplification'),
      [],
    )
  })

  it('flags an unguarded activity @Query in another resolver file of the same GraphQL entity', () => {
    const leads = leadsOf(modelOf(projectResolvers('')), 'cohort_guard_divergence')
    assert.equal(leads.length, 1)
    assert.equal(leads[0]!.file, 'src/project/project-activity.resolver.ts')
    assert.equal(leads[0]!.cohort, 'graphql|project')
    assert.deepEqual([...leads[0]!.guardedSiblings].sort(), ['project', 'updateProject'])
  })

  it('clean twin: the activity @Query wears the sibling role guard', () => {
    const m = modelOf(projectResolvers("\n  @Roles('admin')"))
    assert.deepEqual(leadsOf(m, 'cohort_guard_divergence'), [])
  })
})

// ---- app knowledge index -----------------------------------------------------------------------------------------------

describe('app knowledge index: advisory leads + GraphQL resolver source binding', () => {
  const resolverRecord: RouteGuardIRRecord = {
    opKey: 'graphql:QUERY #gql:projectActivityTimeline',
    protocol: 'graphql',
    framework: 'nestjs',
    method: 'QUERY',
    pathTemplate: '#gql:projectActivityTimeline',
    sourceFile: 'src/project/project-activity.resolver.ts',
    line: 5,
    mountChain: [],
    guardChain: [],
    paramSlots: [],
    provenance: 'proven',
    confidence: 1,
  }
  const sdl = [
    { type: 'Query' as const, field: 'projectActivityTimeline', file: 'schema.graphql', line: 3 },
  ]

  it('binds a GraphQL operation to its @Resolver source file and indexes advisory leads as reference rows', () => {
    const model = modelOf({ ...ssoController('manager'), ...projectResolvers('') })
    const index = buildAppKnowledgeIndex({
      routes: [],
      sdlOperations: sdl,
      staticRoutes: [resolverRecord],
      advisoryPolicyLeads: model,
    })
    const op = index.entries.find(e => e.id === 'sdl:Query:projectActivityTimeline')
    assert.equal(op?.file, 'src/project/project-activity.resolver.ts')
    const advisory = index.entries.filter(e => e.id.startsWith('cohort:'))
    assert.equal(advisory.length, model.cohortLeads?.length)
    assert.ok(advisory.length >= 2 && advisory.every(e => e.kind === 'guard_asymmetry'))
    assert.ok(advisory.some(e => e.summary.includes('privilege_lattice_amplification')))
    assert.ok(index.entries.every(e => e.kind !== 'role_premise' || !e.id.startsWith('cohort:')))
  })

  it('falls back to the SDL file when no resolver record binds the operation', () => {
    const index = buildAppKnowledgeIndex({ routes: [], sdlOperations: sdl })
    assert.equal(index.entries.find(e => e.kind === 'sdl_operation')?.file, 'schema.graphql')
  })
})
