/**
 * Schema-declared unique-key ORM scope, guard-body lineage dominance, structural (crypto-library) step-up dominance,
 * unique-key identity merges, cross-file Surface Cohorts and role-set lattice amplification - all structural (schema /
 * AST provenance / package imports / set inclusion), zero English field-name, verb or role-tier vocabulary.
 *
 * Every positive fixture is paired with a clean twin (tenant-scoped / principal-bound / lineage-gated / dominated by a
 * crypto verification / sibling-equal guard) that must yield zero hypotheses or advisory leads of that kind (0 FP).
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
  isSchemaUniqueKey,
  schemaUniqueFields,
} from '../src/server/discovery/audit/data-access-obligations.ts'
import {
  restMountPrefix,
  surfaceCohortKey,
} from '../src/server/discovery/audit/policy-surface-cohorts.ts'
import { extractRouteGuardIR } from '../src/server/discovery/route-ir/index.ts'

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

// ---- schema-declared unique-key ORM scope + guard-body lineage --------------------------------------------------------

const userSchema = (emailUnique: boolean): string =>
  `model User {\n  id    String @id\n  email String${emailUnique ? ' @unique' : ''}\n  teamId String\n}\n`
const emailPatch = (where: string, emailUnique = true): Files => ({
  'prisma/schema.prisma': userSchema(emailUnique),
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

const trpcGuarded = (gateArg: string): Files => ({
  'src/server/routers/doc.ts': `import { z } from 'zod'
import { router, protectedProcedure } from '../trpc'
import { prisma } from '../../lib/safe-action'
declare function assertDocAccess(userId: string, docId: string): Promise<void>
export const isDocOwner = async ({ ctx, input, next }: any) => {
  await assertDocAccess(ctx.user.id, ${gateArg})
  return next()
}
export const docRouter = router({
  rename: protectedProcedure
    .use(isDocOwner)
    .input(z.object({ docId: z.string(), title: z.string() }))
    .mutation(async ({ ctx, input }) =>
      prisma.doc.update({ where: { id: input.docId }, data: { title: input.title } })),
})
`,
  'src/server/trpc.ts':
    'export const router: any = (x: any) => x\nexport const protectedProcedure: any = {}\n',
})

describe('schema-declared unique-key ORM scope (no field-name vocabulary)', () => {
  it('flags a mutating PATCH located by a schema-@unique email without a tenant predicate', () => {
    const hs = ofKind(compile(emailPatch('{ email }')), 'unscoped_orm_access', '/users/by-email')
    assert.equal(hs.length, 1)
    assert.deepEqual(hs[0]!.unboundParams, ['email'])
  })

  it('clean twin: the same email update scoped by a tenant column yields nothing', () => {
    const hs = compile(emailPatch('{ email, teamId: req.user.teamId }'))
    assert.deepEqual(ofKind(hs, 'unscoped_orm_access', '/users/by-email'), [])
  })

  it('clean twin: an `email` column the schema never declares unique is no natural key', () => {
    const hs = compile(emailPatch('{ email }', false))
    assert.deepEqual(ofKind(hs, 'unscoped_orm_access', '/users/by-email'), [])
  })

  it('treats a schema `@unique` field as a natural lookup key only when the schema declares it', () => {
    assert.equal(
      ofKind(compile(uniqueKeyUpdate(true)), 'unscoped_orm_access', '/customers').length,
      1,
    )
    assert.deepEqual(
      ofKind(compile(uniqueKeyUpdate(false)), 'unscoped_orm_access', '/customers'),
      [],
    )
  })

  it('parses unique fields across Prisma, SQLAlchemy / Django, TypeORM, Drizzle and SQL schemas', () => {
    const uniques = schemaUniqueFields([
      [
        'schema.prisma',
        'model U {\n  slugName String @unique\n  bio String\n  @@unique([refCode])\n}',
      ],
      [
        'models.py',
        'class U(Base):\n    nickname = Column(String, unique=True)\n    bio = Column(String)',
      ],
      ['u.entity.ts', '@Entity()\nclass U {\n  @Column({ unique: true })\n  apiHandle: string\n}'],
      [
        'i.entity.ts',
        'class I {\n  @Index({ unique: true })\n  @Column()\n  inviteCode: string\n}',
      ],
      [
        'schema.ts',
        "export const t = pgTable('t', {\n  extRef: text('ext_ref').notNull().unique(),\n})",
      ],
      [
        'init.sql',
        'CREATE TABLE a (\n  badge_no TEXT NOT NULL UNIQUE,\n  note TEXT\n);\nALTER TABLE a ADD UNIQUE (serial);',
      ],
    ])
    const want = [
      'apihandle',
      'badge_no',
      'extref',
      'invitecode',
      'nickname',
      'refcode',
      'serial',
      'slugname',
    ]
    assert.deepEqual([...uniques].sort(), want)
    assert.ok(!isSchemaUniqueKey('email', uniques) && !isSchemaUniqueKey('bio', uniques))
    assert.ok(isSchemaUniqueKey('nickname', uniques) && isSchemaUniqueKey('slugName', uniques))
  })

  it('flags a disjunctive OR branch bound to a caller-chosen owner (taint provenance)', () => {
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

  it('a route guard-body gate on a DISJOINT lineage never dominates the sink', () => {
    const hs = ofKind(compile(trpcGuarded('input.folderId')), 'unscoped_orm_access', 'rename')
    assert.equal(hs.length, 1)
  })

  it('clean twin: an upward guard-body gate binding the sink lineage (`input.docId`) suppresses it', () => {
    assert.deepEqual(
      ofKind(compile(trpcGuarded('input.docId')), 'unscoped_orm_access', 'rename'),
      [],
    )
  })
})

// ---- structural step-up dominance (crypto-library verification) -------------------------------------------------------

const securityActions = (rotateGate: string, deleteGate: string): Files => ({
  'src/actions/security-actions.ts': `'use server'
import { z } from 'zod'
import { authenticator } from 'otplib'
import bcrypt from 'bcryptjs'
import { authActionClient, prisma } from '../lib/safe-action'
async function verifyTotpCode(secret: string, code: string) {
  if (!authenticator.verify({ token: code, secret })) throw new Error('denied')
}
async function verifyPassword(pw: string, hash: string) {
  return bcrypt.compare(pw, hash)
}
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
const PW_GATE = 'await verifyPassword(parsedInput.password, ctx.user.hash)'
const TOTP_GATE = 'await verifyTotpCode(ctx.user.totpSecret, parsedInput.code)'

/** `storedHash`: the re-auth compares against the stored record's hash; else against a caller-supplied one. */
const usersController = (gate: string, storedHash = true): Files => ({
  'src/users/auth.service.ts': `import * as bcrypt from 'bcrypt'
export class AuthService {
  constructor(private readonly users: any) {}
  async reauthenticate(userId: string, password: string) {
    const user = await this.users.findOne(userId)
    const ok = await bcrypt.compare(password, ${storedHash ? 'user.passwordHash' : 'userId'})
    if (!ok) throw new Error('denied')
  }
}
`,
  'src/users/users.controller.ts': `import { Body, Controller, Delete, Param } from '@nestjs/common'
import { InjectRepository } from '@nestjs/typeorm'
import * as bcrypt from 'bcrypt'
import { AuthService } from './auth.service'
@Controller('users')
export class UsersController {
  constructor(@InjectRepository(User) private readonly userRepository: any, private readonly auth: AuthService) {}
  @Delete(':id')
  async deleteUser(@Param('id') id: string, @Body() body: any) {
    ${gate}
    return this.userRepository.softDelete(id)
  }
  hashOf(pw: string) { return bcrypt.hash(pw, 10) }
}
`,
})

const plainSettings = (): Files => ({
  'src/actions/settings-actions.ts': `'use server'
import { z } from 'zod'
import { authActionClient, prisma } from '../lib/safe-action'
export const renameWorkspace = authActionClient
  .schema(z.object({ name: z.string() }))
  .action(async ({ parsedInput, ctx }) =>
    prisma.workspace.update({ where: { id: ctx.workspaceId }, data: { name: parsedInput.name } }))
`,
})

describe('step-up omission: crypto-library modules, unique-key writes, all-path dominance', () => {
  it('flags a credential overwrite; an `otp` substring inside an unrelated callee never suppresses it', () => {
    const hs = compile(securityActions('await loadHotpathConfig()', PW_GATE))
    const rotate = ofKind(hs, 'step_up_factor_omission', 'rotateTwoFactor')
    assert.equal(rotate.length, 1)
    assert.match(rotate[0]!.summary, /credential/)
    assert.deepEqual(ofKind(hs, 'step_up_factor_omission', 'deleteMyAccount'), [])
  })

  it('clean twin: an unconditional TOTP verification (wrapping `authenticator.verify`) dominates the overwrite', () => {
    const hs = compile(securityActions(TOTP_GATE, ''))
    assert.deepEqual(ofKind(hs, 'step_up_factor_omission', 'rotateTwoFactor'), [])
  })

  it('a conditional `if (passwordHash) verifyPassword(..)` does not suppress the fall-through teardown', () => {
    const gate = `if (ctx.user.passwordHash) ${PW_GATE}`
    const hs = compile(securityActions(TOTP_GATE, gate))
    assert.equal(ofKind(hs, 'step_up_factor_omission', 'deleteMyAccount').length, 1)
  })

  it('clean twin: a step-up in the branch condition (deny on failure) dominates every path', () => {
    const gate =
      "if (!(await verifyPassword(parsedInput.password, ctx.user.passwordHash))) throw new Error('denied')"
    const hs = compile(securityActions(TOTP_GATE, gate))
    assert.deepEqual(ofKind(hs, 'step_up_factor_omission', 'deleteMyAccount'), [])
  })

  it('flags `deleteUser` tearing the row down in a crypto-library module (`userRepository.softDelete`)', () => {
    const hs = ofKind(compile(usersController('')), 'step_up_factor_omission', '/users/')
    assert.equal(hs.length, 1)
    assert.match(hs[0]!.summary, /deleteUser tears down/)
  })

  it('clean twin: an unconditional injected re-authentication (`bcrypt.compare` gate) before the teardown', () => {
    const hs = compile(usersController('await this.auth.reauthenticate(id, body.password)'))
    assert.deepEqual(ofKind(hs, 'step_up_factor_omission', '/users/'), [])
    // Comparing caller input against a caller-supplied hash verifies nothing: it never dominates the teardown.
    const forged = usersController(
      'await this.auth.reauthenticate(body.hash, body.password)',
      false,
    )
    assert.equal(ofKind(compile(forged), 'step_up_factor_omission', '/users/').length, 1)
  })

  it('clean twin: a plain row write outside any credential module / unique column is no step-up sink', () => {
    assert.deepEqual(ofKind(compile(plainSettings()), 'step_up_factor_omission'), [])
  })
})

// ---- unique-key identity merge ----------------------------------------------------------------------------------------

const callback = (condition: string, emailUnique = true): Files => ({
  'prisma/schema.prisma': userSchema(emailUnique),
  'src/app/api/oauth/route.ts': `import { prisma } from '../../../lib/safe-action'
export async function POST(req: Request) {
  const profile = await req.json()
  const existing = await prisma.user.findUnique({ where: { email: profile.email } })
  if (${condition}) {
    await prisma.account.create({ data: { userId: existing.id, provider: profile.provider } })
  }
  return new Response('ok')
}
`,
})

describe('identity merge: rows located by schema-unique keys bound to caller identity data', () => {
  it('flags linking a row located by a caller-supplied unique key under a bare presence check', () => {
    const hs = ofKind(compile(callback('existing')), 'unverified_identity_merge')
    assert.equal(hs.length, 1)
    assert.deepEqual(hs[0]!.unboundParams, ['email'])
  })

  it('clean twin: a verifying condition (comparison / member read) guards the link', () => {
    const hs = compile(callback('existing && profile.email_verified === true'))
    assert.deepEqual(ofKind(hs, 'unverified_identity_merge'), [])
  })

  it('clean twin: a column the schema never declares unique locates no identity', () => {
    assert.deepEqual(ofKind(compile(callback('existing', false)), 'unverified_identity_merge'), [])
  })
})

// ---- cross-file surface cohorts (sink compiler) ---------------------------------------------------------------------

const projectRoutes = (itemGuards: string, activityGuards: string): Files => ({
  'src/server.ts': `import express from 'express'
declare const requireAuth: any
declare const requireTeamMember: any
const app = express()
app.get('/api/v2/projects/:id', ${itemGuards}, async (req, res) => res.json({}))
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
const MEMBER = 'requireAuth, requireTeamMember'

describe('role-tier family over cross-file REST mount cohorts x operation class', () => {
  it('flags a read in another file whose same-mount read siblings enforce a tenant guard', () => {
    const hs = ofKind(
      compile(projectRoutes(MEMBER, 'requireAuth')),
      'weak_or_missing_role_guard',
      '/activity',
    )
    assert.equal(hs.length, 1)
    assert.match(hs[0]!.summary, /same-cohort sibling/)
  })

  it('clean twin: the activity read wears the same tenant guard', () => {
    const hs = compile(projectRoutes(MEMBER, MEMBER))
    assert.deepEqual(ofKind(hs, 'weak_or_missing_role_guard'), [])
  })

  it('clean twin: only a MUTATION sibling is guarded (reads compare with reads only)', () => {
    const hs = compile(projectRoutes('requireAuth', 'requireAuth'))
    assert.deepEqual(ofKind(hs, 'weak_or_missing_role_guard', '/activity'), [])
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

// ---- policy extractor: role-set amplification + cross-file divergence (advisory, live via guard-level leads) ----------

const teamController = (renameRoles: string): Files => ({
  'src/teams/teams.controller.ts': `import { Controller, Param, Post } from '@nestjs/common'
@Controller('teams')
export class TeamsController {
  @Post(':id/archive')
  @Roles('owner')
  archiveTeam(@Param('id') id: string) { return this.svc.archive(id) }
  @Post(':id/transfer')
  @Roles('owner')
  transferTeam(@Param('id') id: string) { return this.svc.transfer(id) }
  @Post(':id/rename')
  @Roles(${renameRoles})
  renameTeam(@Param('id') id: string) { return this.svc.rename(id) }
}
`,
})

const projectResolvers = (queryGuard: string, activityGuard: string): Files => ({
  'src/project/project.resolver.ts': `import { Args, Mutation, Query, Resolver } from '@nestjs/graphql'
@Resolver(() => Project)
export class ProjectResolver {
  @Query(() => Project)${queryGuard}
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
const ADMIN = "\n  @Roles('admin')"

const leadsOf = (m: PolicyModel, kind: string) => (m.cohortLeads ?? []).filter(l => l.kind === kind)

describe('policy extractor: advisory surface cohort leads (structural geometry, set inclusion)', () => {
  it('emits privilege_lattice_amplification when a sibling admits a strict superset of the role set', () => {
    const m = modelOf(teamController("'owner', 'admin'"))
    const leads = leadsOf(m, 'privilege_lattice_amplification')
    assert.deepEqual(
      leads.map(l => [l.enclosingSymbol, l.routeHint, l.widerRoles, l.advisory]),
      [['renameTeam', 'POST /teams/:id/rename', ['admin'], true]],
    )
    assert.deepEqual([...leads[0]!.guardedSiblings].sort(), ['archiveTeam', 'transferTeam'])
    // Live consumer: the lead ranks first in the weak-guard leads as `weak_perm`, never as a role premise.
    assert.equal(m.guardLevelLeads[0]?.enclosingSymbol, 'renameTeam')
    assert.equal(m.guardLevelLeads[0]?.guardStrengthTier, 'weak_perm')
    assert.ok(m.rolePremises.every(p => p.kind === 'whitebox_guard_premise'))
  })

  it('clean twin: sibling-equal role sets are no amplification (and add no weak-guard lead)', () => {
    const m = modelOf(teamController("'owner'"))
    assert.deepEqual(leadsOf(m, 'privilege_lattice_amplification'), [])
    assert.ok(m.guardLevelLeads.every(l => l.enclosingSymbol !== 'renameTeam'))
  })

  it('flags an unguarded @Query in another resolver file of the same GraphQL entity (read cohort)', () => {
    const m = modelOf(projectResolvers(ADMIN, ''))
    const leads = leadsOf(m, 'cohort_guard_divergence')
    assert.equal(leads.length, 1)
    assert.equal(leads[0]!.file, 'src/project/project-activity.resolver.ts')
    assert.equal(leads[0]!.cohort, 'read|graphql|project')
    assert.deepEqual([...leads[0]!.guardedSiblings], ['project'])
    assert.equal(m.guardLevelLeads[0]?.enclosingSymbol, 'projectActivityTimeline')
  })

  it('clean twin: the activity @Query wears the sibling role guard', () => {
    assert.deepEqual(
      leadsOf(modelOf(projectResolvers(ADMIN, ADMIN)), 'cohort_guard_divergence'),
      [],
    )
  })

  it('clean twin: only the @Mutation sibling is guarded (reads compare with reads only)', () => {
    assert.deepEqual(leadsOf(modelOf(projectResolvers('', '')), 'cohort_guard_divergence'), [])
  })
})
