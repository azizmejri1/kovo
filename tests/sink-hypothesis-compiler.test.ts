/**
 * Single-pass 2-hop SinkHypothesisCompiler: synthetic multi-package TS + polyglot fixtures for all six structural sink
 * families, each paired with a clean twin (properly guarded / scoped) that must yield zero hypotheses.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import {
  compileSinkHypotheses,
  type CompiledSinkHypothesis,
} from '../src/server/discovery/audit/sink-hypothesis-compiler.ts'
import ts from 'typescript'
import {
  denyGateShape,
  privilegeTierOf,
  residualDenyText,
} from '../src/server/discovery/audit/sink-callgraph-binder.ts'
import { ROLE_LADDER, ROLE_RANK } from '../src/server/discovery/audit/policy-model-extractor.ts'
import { extractRouteGuardIR } from '../src/server/discovery/route-ir/index.ts'
import type { RouteGuardIRRecord } from '../src/server/discovery/route-ir/types.ts'
import {
  polyglotEntry,
  type PolyEmit,
} from '../src/server/discovery/audit/sink-polyglot-families.ts'

const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})

function repo(files: Readonly<Record<string, string>>): string {
  const root = mkdtempSync(join(tmpdir(), 'sink-compiler-'))
  roots.push(root)
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}
function compile(
  root: string,
  allowedRelRoots?: readonly string[],
): readonly CompiledSinkHypothesis[] {
  const ir = extractRouteGuardIR({ root })
  return compileSinkHypotheses({
    repoDir: root,
    routeIr: ir.records,
    ...(allowedRelRoots ? { allowedRelRoots } : {}),
  }).hypotheses
}
const kinds = (hs: readonly CompiledSinkHypothesis[]): string[] =>
  [...new Set(hs.map(h => h.kind))].sort()

const SHARED: Readonly<Record<string, string>> = {
  'package.json': JSON.stringify({
    name: 'mono',
    private: true,
    workspaces: ['apps/*', 'packages/*'],
  }),
  'packages/lib/package.json': JSON.stringify({ name: '@mono/lib' }),
  'packages/lib/src/db.ts': 'export const prisma: any = {}\n',
  'apps/web/package.json': JSON.stringify({ name: 'web', dependencies: { '@mono/lib': '*' } }),
  'apps/web/src/lib/safe-action.ts':
    'export const authActionClient: any = {}\nexport const prisma: any = {}\n',
  // Schema-declared natural key: identity merges locate rows by `@unique` columns, never by field-name vocabulary.
  'prisma/schema.prisma': 'model User {\n  id    String @id\n  email String @unique\n}\n',
}

const VULN: Readonly<Record<string, string>> = {
  ...SHARED,
  'packages/lib/src/document-service.ts': `import { prisma } from './db'
export async function updateDocument(documentId: string, input: { title: string; projectId: string }) {
  return prisma.document.update({
    where: { id: documentId },
    data: { title: input.title, project: { connect: { id: input.projectId } } },
  })
}
export async function createItem(dto: { name: string; folderId: string }) {
  const record = { ...dto }
  return prisma.item.create({ data: record })
}
`,
  'apps/web/src/actions/document-actions.ts': `'use server'
import { z } from 'zod'
import { authActionClient } from '../lib/safe-action'
import { updateDocument, createItem } from '@mono/lib/document-service'

export const updateDocumentAction = authActionClient
  .schema(z.object({ documentId: z.string(), projectId: z.string(), title: z.string() }))
  .action(async ({ parsedInput, ctx }) => {
    return updateDocument(parsedInput.documentId, parsedInput)
  })

export const createItemAction = authActionClient
  .schema(z.object({ name: z.string(), folderId: z.string() }))
  .action(async ({ parsedInput }) => createItem(parsedInput))
`,
  'apps/web/src/actions/member-actions.ts': `'use server'
import { z } from 'zod'
import { authActionClient, prisma } from '../lib/safe-action'
declare function requireTeamRole(userId: string, roles: string[]): Promise<void>

export const updateMemberRole = authActionClient
  .schema(z.object({ memberId: z.string(), role: z.string() }))
  .action(async ({ parsedInput, ctx }) => {
    await requireTeamRole(ctx.user.id, ['MANAGER'])
    return prisma.member.update({ where: { id: parsedInput.memberId, teamId: ctx.teamId }, data: { role: parsedInput.role } })
  })
export const removeMember = authActionClient
  .schema(z.object({ memberId: z.string() }))
  .action(async ({ parsedInput, ctx }) => {
    await requireTeamRole(ctx.user.id, ['ADMIN', 'OWNER'])
    return prisma.member.delete({ where: { id: parsedInput.memberId, teamId: ctx.teamId } })
  })
export const inviteMember = authActionClient
  .schema(z.object({ email: z.string() }))
  .action(async ({ parsedInput, ctx }) => {
    await requireTeamRole(ctx.user.id, ['ADMIN'])
    return prisma.invite.create({ data: { email: parsedInput.email, teamId: ctx.teamId } })
  })
`,
  'apps/web/src/actions/security-actions.ts': `'use server'
import { authenticator } from 'otplib'
import { authActionClient, prisma } from '../lib/safe-action'
export const newFactorSecret = () => authenticator.generateSecret()
export const disableTwoFactor = authActionClient.action(async ({ ctx }) => {
  await prisma.user.update({ where: { id: ctx.user.id }, data: { twoFactorEnabled: false, twoFactorSecret: null } })
})
`,
  'apps/web/src/app/api/auth/callback/route.ts': `import { prisma } from '../../../../lib/safe-action'
export async function POST(req: Request) {
  const profile = await req.json()
  const existing = await prisma.user.findUnique({ where: { email: profile.email } })
  if (existing) {
    await prisma.account.create({ data: { userId: existing.id, provider: profile.provider, providerAccountId: profile.sub } })
  }
  return new Response('ok')
}
`,
  'apps/api/src/server.ts': `import express from 'express'
import { prisma } from '@mono/lib/db'
declare const requireAuth: any
const app = express()
app.get('/reports', requireAuth, async (req, res) => {
  const teamId = req.headers['x-team-id'] as string
  res.json(await prisma.report.findMany({ where: { teamId } }))
})
app.post('/preview', requireAuth, async (req, res) => {
  const { url } = req.body
  const r = await fetch(url)
  res.send(await r.text())
})
`,
  'apps/api/src/widget.controller.ts': `import { Controller, Delete, Param } from '@nestjs/common'
import { WidgetService } from './widget.service'
@Controller('widgets')
export class WidgetController {
  constructor(private readonly widgetService: WidgetService) {}
  @Delete(':id')
  remove(@Param('id') id: string) { return this.widgetService.remove(id) }
}
`,
  'apps/api/src/widget.service.ts': `export class WidgetService {
  constructor(private readonly globalOrmManager: any) {}
  async remove(id: string) {
    const repo = await this.globalOrmManager.getRepository('widget')
    return repo.findOneBy({ id })
  }
}
`,
  'services/py/app.py': `from flask import Flask, request
import requests
app = Flask(__name__)

@app.route("/fetch", methods=["POST"])
def fetch_preview():
    target = request.json["url"]
    resp = requests.get(target)
    return resp.text
`,
  'services/go/main.go': `package main

import "github.com/gin-gonic/gin"

func main() {
	r := gin.Default()
	r.GET("/reports", func(c *gin.Context) {
		teamID := c.GetHeader("X-Team-Id")
		c.JSON(200, loadReports(teamID))
	})
}
`,
}

const CLEAN: Readonly<Record<string, string>> = {
  ...SHARED,
  'packages/lib/src/document-service.ts': `import { prisma } from './db'
declare function assertProjectAccess(projectId: string, orgId: string): Promise<void>
declare function assertFolderInTenant(folderId: string, orgId: string): Promise<void>
export async function updateDocument(documentId: string, input: { title: string; projectId: string }, orgId: string) {
  await assertProjectAccess(input.projectId, orgId)
  return prisma.document.update({
    where: { id: documentId, organizationId: orgId },
    data: { title: input.title, project: { connect: { id: input.projectId } } },
  })
}
export async function createItem(dto: { name: string; folderId: string }, orgId: string) {
  await assertFolderInTenant(dto.folderId, orgId)
  const record = { ...dto }
  return prisma.item.create({ data: record })
}
`,
  'apps/web/src/actions/document-actions.ts': `'use server'
import { z } from 'zod'
import { authActionClient } from '../lib/safe-action'
import { updateDocument, createItem } from '@mono/lib/document-service'

export const updateDocumentAction = authActionClient
  .schema(z.object({ documentId: z.string(), projectId: z.string(), title: z.string() }))
  .action(async ({ parsedInput, ctx }) => {
    return updateDocument(parsedInput.documentId, parsedInput, ctx.orgId)
  })

export const createItemAction = authActionClient
  .schema(z.object({ name: z.string(), folderId: z.string() }))
  .action(async ({ parsedInput, ctx }) => createItem(parsedInput, ctx.orgId))
`,
  'apps/web/src/actions/member-actions.ts': VULN['apps/web/src/actions/member-actions.ts']!.replace(
    "['MANAGER']",
    "['ADMIN']",
  ),
  'apps/web/src/actions/security-actions.ts': `'use server'
import { authenticator } from 'otplib'
import { authActionClient, prisma } from '../lib/safe-action'
async function verifyTotpCode(secret: string, code: string) {
  if (!authenticator.verify({ token: code, secret })) throw new Error('denied')
}
export const disableTwoFactor = authActionClient.action(async ({ parsedInput, ctx }) => {
  await verifyTotpCode(ctx.user.id, parsedInput.code)
  await prisma.user.update({ where: { id: ctx.user.id }, data: { twoFactorEnabled: false, twoFactorSecret: null } })
})
`,
  'apps/web/src/app/api/auth/callback/route.ts': VULN[
    'apps/web/src/app/api/auth/callback/route.ts'
  ]!.replace('if (existing) {', 'if (existing && profile.email_verified === true) {'),
  'apps/api/src/server.ts': `import express from 'express'
import { prisma } from '@mono/lib/db'
declare const requireAuth: any
declare function assertTeamMembership(userId: string, teamId: string): Promise<void>
declare function isAllowedHost(host: string): boolean
const app = express()
app.get('/reports', requireAuth, async (req, res) => {
  const teamId = req.headers['x-team-id'] as string
  await assertTeamMembership(req.user.id, teamId)
  res.json(await prisma.report.findMany({ where: { teamId } }))
})
app.post('/preview', requireAuth, async (req, res) => {
  const { url } = req.body
  if (!isAllowedHost(new URL(url).hostname)) return res.status(400).end()
  const r = await fetch(url)
  res.send(await r.text())
})
`,
  'apps/api/src/widget.controller.ts': VULN['apps/api/src/widget.controller.ts']!.replace(
    "remove(@Param('id') id: string) { return this.widgetService.remove(id) }",
    "remove(@Param('id') id: string, @Req() req: any) { return this.widgetService.remove(id, req.workspaceId) }",
  ),
  'apps/api/src/widget.service.ts': `export class WidgetService {
  constructor(private readonly globalOrmManager: any) {}
  async remove(id: string, workspaceId: string) {
    const repo = await this.globalOrmManager.getRepository(workspaceId, 'widget')
    return repo.findOneBy({ id })
  }
}
`,
  'services/py/app.py': VULN['services/py/app.py']!.replace(
    '    resp = requests.get(target)',
    '    if not is_allowed_host(urlparse(target).hostname):\n        abort(400)\n    resp = requests.get(target)',
  ),
  'services/go/main.go': VULN['services/go/main.go']!.replace(
    '\t\tc.JSON(200',
    '\t\tif !isTeamMember(c, teamID) {\n\t\t\tc.AbortWithStatus(403)\n\t\t\treturn\n\t\t}\n\t\tc.JSON(200',
  ),
}

describe('sink hypothesis compiler', () => {
  const vuln = compile(repo(VULN))
  const find = (
    kind: string,
    pred: (h: CompiledSinkHypothesis) => boolean = () => true,
  ): CompiledSinkHypothesis | undefined => vuln.find(h => h.kind === kind && pred(h))

  it('emits every structural sink family on the vulnerable fixture', () => {
    assert.deepEqual(kinds(vuln), [
      'outbound_ssrf_sink',
      'secondary_fk_binding',
      'step_up_factor_omission',
      'unchecked_tenant_header',
      'unscoped_orm_access',
      'unverified_identity_merge',
      'weak_or_missing_role_guard',
    ])
  })

  it('links a multiline builder-chain action across a workspace package to an unscoped Prisma write and a nested connect', () => {
    const unscoped = find(
      'unscoped_orm_access',
      h => h.file === 'packages/lib/src/document-service.ts',
    )
    assert.ok(unscoped, JSON.stringify(vuln.map(h => [h.kind, h.file, h.line])))
    assert.equal(unscoped.entrypointKind, 'server_action')
    assert.equal(unscoped.entrypointFile, 'apps/web/src/actions/document-actions.ts')
    assert.equal(unscoped.hops, 1)
    assert.deepEqual(unscoped.unboundParams, ['documentId'])
    assert.equal(unscoped.suggestedOracle, 'tenancy-visibility')
    assert.ok(unscoped.operationKey.includes('#action:updateDocumentAction'), unscoped.operationKey)
    assert.ok(
      unscoped.codeSlice.includes('prisma.document.update') &&
        unscoped.codeSlice.split('\n').length <= 30,
    )
    const connect = find('secondary_fk_binding', h => h.unboundParams.includes('project.connect'))
    assert.ok(connect)
    assert.equal(connect.suggestedOracle, 'tenancy-secondary-fk')
  })

  it('flags a variable DTO spread carrying a secondary FK from the action schema', () => {
    const spread = find('secondary_fk_binding', h => h.unboundParams.includes('folderId'))
    assert.ok(spread, JSON.stringify(vuln.filter(h => h.kind === 'secondary_fk_binding')))
    assert.ok(spread.operationKey.includes('createItemAction'))
  })

  it('flags an unscoped custom ORM-manager repository reached from a NestJS controller', () => {
    const repoHit = find('unscoped_orm_access', h => h.file === 'apps/api/src/widget.service.ts')
    assert.ok(repoHit)
    assert.equal(repoHit.entrypointFile, 'apps/api/src/widget.controller.ts')
    assert.equal(repoHit.hops, 1)
  })

  it('flags a MANAGER-only mutation whose sibling mutations enforce ADMIN / OWNER', () => {
    const weak = vuln.filter(h => h.kind === 'weak_or_missing_role_guard')
    assert.equal(weak.length, 1)
    assert.ok(weak[0]!.operationKey.includes('updateMemberRole'), weak[0]!.operationKey)
    assert.deepEqual(weak[0]!.unboundParams, ['tenant_member'])
  })

  it('flags the tenant header, outbound fetch, 2FA disable and unverified email link (TS + polyglot)', () => {
    assert.ok(
      find(
        'unchecked_tenant_header',
        h => h.file === 'apps/api/src/server.ts' && h.unboundParams[0] === 'x-team-id',
      ),
    )
    assert.ok(
      find(
        'unchecked_tenant_header',
        h => h.file === 'services/go/main.go' && h.entrypointKind === 'polyglot_controller',
      ),
    )
    assert.ok(
      find(
        'outbound_ssrf_sink',
        h => h.file === 'apps/api/src/server.ts' && h.unboundParams.includes('url'),
      ),
    )
    assert.ok(
      find(
        'outbound_ssrf_sink',
        h => h.file === 'services/py/app.py' && h.unboundParams.includes('target'),
      ),
    )
    assert.ok(find('step_up_factor_omission', h => h.operationKey.includes('disableTwoFactor')))
    const merge = find('unverified_identity_merge')
    assert.ok(merge)
    assert.equal(merge.entrypointKind, 'http')
    assert.equal(merge.suggestedOracle, 'identity-binding')
  })

  it('emits zero hypotheses on the guarded / scoped clean twin', () => {
    const clean = compile(repo(CLEAN))
    assert.deepEqual(
      clean.map(h => `${h.kind} ${h.file}:${h.line} ${h.summary}`),
      [],
    )
  })

  it('honours allowedRelRoots', () => {
    const scoped = compile(repo(VULN), ['services'])
    assert.ok(scoped.length > 0)
    assert.ok(scoped.every(h => h.entrypointFile.startsWith('services/')))
  })

  it('classifies structural guard evidence into the privilege-tier lattice (ladder-only roles)', () => {
    const role = (token: string) => ({ kind: 'role' as const, token })
    assert.equal(privilegeTierOf([], ROLE_LADDER), 'public')
    assert.equal(privilegeTierOf([role('requireAuth')], ROLE_LADDER), 'public')
    assert.equal(privilegeTierOf([{ kind: 'identity_gate' }], ROLE_LADDER), 'authenticated')
    assert.equal(privilegeTierOf([role('MANAGER')], ROLE_LADDER), 'tenant_member')
    assert.equal(privilegeTierOf([{ kind: 'resource_binding' }], ROLE_LADDER), 'tenant_member')
    assert.equal(
      privilegeTierOf([{ kind: 'identity_gate' }, role('OWNER')], ROLE_LADDER),
      'tenant_admin_or_owner',
    )
    assert.equal(privilegeTierOf([{ kind: 'step_up' }], ROLE_LADDER), 'step_up_mfa')
    // The admin threshold comes from the caller's ladder, not a binder-side role word.
    assert.equal(
      privilegeTierOf([role('MANAGER')], {
        roles: ROLE_RANK,
        adminRank: ROLE_RANK.indexOf('manager'),
      }),
      'tenant_admin_or_owner',
    )
  })
  it('excises only AST-classified weak deny gates: binding / identity gates go, opaque or owner checks stay', () => {
    const vetoes = (src: string) => residualDenyText(src, ROLE_LADDER).includes('Forbidden')
    assert.equal(
      vetoes('const m = await svc.lookup(id, req.user.id)\nif (!m) throw new ForbiddenException()'),
      false,
    )
    assert.equal(
      vetoes('const s = await getServerSession()\nif (!s) throw new ForbiddenException()'),
      false,
    )
    assert.equal(
      vetoes("if (!(await policy.check(req.user, 'team:delete'))) throw new ForbiddenException()"),
      true,
    )
    // A decision call tested directly is opaque policy, whatever its argument shape.
    assert.equal(
      vetoes('if (!(await svc.canEdit(doc, req.user))) throw new ForbiddenException()'),
      true,
    )
    // An operand that does not resolve to a lookup in the window stays opaque (conservative).
    assert.equal(vetoes('if (!allowed) throw new ForbiddenException()'), true)
    // Role tokens are AST nodes ranked on the canonical ladder: an owner-tier gate stays a veto.
    assert.equal(
      vetoes(
        "const m = await svc.lookup(id, req.user.id)\nif (m.role !== 'owner') throw new ForbiddenException()",
      ),
      true,
    )
    // A presence test that does not deny is not a gate.
    assert.equal(
      vetoes('const s = await getServerSession()\nif (!s) log(s)\nthrow new ForbiddenException()'),
      true,
    )
  })
})

const OBLIGATION_BASE: Readonly<Record<string, string>> = {
  'prisma/schema.prisma': `model Document {
  id String @id
  organizationId String
  projectId String
}
model Item {
  id String @id
  organizationId String
  folderId String
}
model Folder {
  id String @id
  organizationId String
}
`,
  'src/entities/widget.entity.ts': `@Entity()
export class Widget {
  @PrimaryGeneratedColumn() id: string
  @Column() workspaceId: string
}
`,
  'src/services/widget.service.ts': `export class WidgetService {
  constructor(
    @InjectRepository(Widget)
    private readonly widgets: WidgetRepo,
    private readonly ormManager: OrmManager,
  ) {}
  async one(id: string) {
    return this.widgets.findOneBy({ id })
  }
  async scoped(id: string, workspaceId: string) {
    const repo = await this.ormManager.getRepository(workspaceId, 'widget')
    return repo.findOneBy({ id })
  }
  async viaBuilder(id: string) {
    return this.widgets.createQueryBuilder('w').where('w.id = :id', { id }).getOne()
  }
}
`,
}
const actionsFile = (guarded: boolean): string => `'use server'
export const createItemAction = authActionClient
  .schema(z.object({ name: z.string(), folderId: z.string() }))
  .action(async ({ parsedInput, ctx }) => {
    ${guarded ? 'await prisma.folder.findFirst({ where: { id: parsedInput.folderId, organizationId: ctx.orgId } })' : 'await prisma.folder.findMany({ where: { organizationId: ctx.orgId } })'}
    const record = { ...parsedInput, organizationId: ctx.orgId }
    return prisma.item.create({ data: record })
  })

export const getDocumentAction = authActionClient
  .schema(z.object({ documentId: z.string() }))
  .action(async ({ parsedInput, ctx }) => {
    const doc = await prisma.document.findUnique({ where: { id: parsedInput.documentId } })
    ${guarded ? 'await assertAccess(doc, ctx.orgId)' : 'await logAccess(ctx.user.id)'}
    return doc
  })
`

describe('sink hypothesis compiler: structural (AST) replacements for lexical heuristics', () => {
  const sdlHits = (resolvers: string) =>
    compileSinkHypotheses({
      repoDir: repo({
        'src/db.ts': 'export const prisma: any = {}\n',
        'src/graphql/schema.ts': resolvers,
      }),
      routeIr: [],
      sdlOperations: [{ type: 'Mutation', field: 'renameDoc', file: 'schema.graphql', line: 1 }],
    }).hypotheses
  const resolverMap = (rootKey: string): string => `import { prisma } from '../db'
export const resolvers = {
  ${rootKey}: {
    renameDoc: async (_parent: unknown, args: { id: string; title: string }) =>
      prisma.doc.update({ where: { id: args.id }, data: { title: args.title } }),
  },
}
`
  it('binds an SDL root field to its resolver-map member by GraphQL root-type key (no file-name heuristic)', () => {
    const hit = sdlHits(resolverMap('Mutation')).find(h => h.kind === 'unscoped_orm_access')
    assert.ok(hit)
    assert.equal(hit.entrypointKind, 'graphql')
    assert.ok(hit.operationKey.includes('#gql:renameDoc'), hit.operationKey)
    assert.deepEqual(sdlHits(resolverMap('Helpers')), [])
  })

  const headerRepo = (where: string) =>
    compile(
      repo({
        'src/server.ts': `import express from 'express'
declare const prisma: any
const app = express()
app.get('/reports', async (req, res) => {
  const teamId = req.headers['x-team-id'] as string
  res.json(await prisma.report.findMany({ where: ${where} }))
})
`,
      }),
    ).filter(h => h.kind === 'unchecked_tenant_header')
  it('treats a second tenant-ownership key not derived from the header as the membership predicate', () => {
    assert.equal(headerRepo('{ teamId, status: req.query.status }').length, 1)
    assert.deepEqual(headerRepo('{ teamId, userId: req.user.id }'), [])
  })

  const callbackRepo = (call: string) =>
    compile(
      repo({
        'prisma/schema.prisma': 'model User {\n  id    String @id\n  email String @unique\n}\n',
        'src/app/api/auth/callback/route.ts': `declare function getUserByEmail(email: string): Promise<{ id: string } | null>
declare function linkIdentity(input: object): Promise<void>
declare function notify(input: object): Promise<void>
export async function POST(req: Request) {
  const profile = await req.json()
  const existing = await getUserByEmail(profile.email)
  if (existing) await ${call}
  return new Response('ok')
}
`,
      }),
    ).filter(h => h.kind === 'unverified_identity_merge')
  it('flags a payload binding an email-located user to caller identity data, not a payload carrying only the row', () => {
    assert.equal(
      callbackRepo('linkIdentity({ userId: existing.id, provider: profile.provider })').length,
      1,
    )
    assert.deepEqual(callbackRepo('notify({ userId: existing.id })'), [])
  })
})

describe('data-access obligations: AST builder unwrapping + parameter-bound dominance', async () => {
  const { collectDataAccessObligations } =
    await import('../src/server/discovery/audit/data-access-obligations.ts')
  const { tsPrismaTypeormAdapter } =
    await import('../src/server/discovery/audit/orm-adapters/ts-prisma-typeorm.ts')
  const run = (guarded: boolean) =>
    collectDataAccessObligations(
      repo({ ...OBLIGATION_BASE, 'src/actions/item-actions.ts': actionsFile(guarded) }),
      { adapters: [tsPrismaTypeormAdapter] },
    ).obligations

  it('resolves multiline builder-chain actions to their exported symbol and flags DTO-spread FKs + unbound post-fetch checks', () => {
    const obs = run(false)
    const spread = obs.find(
      o => o.kind === 'unverified_secondary_fk_binding' && o.file === 'src/actions/item-actions.ts',
    )
    assert.ok(spread, JSON.stringify(obs))
    assert.equal(spread.enclosingSymbol, 'createItemAction')
    assert.deepEqual(spread.secondaryFkFields, ['folderId'])
    const lookup = obs.find(o => o.kind === 'unscoped_entity_lookup' && o.model === 'Document')
    assert.ok(lookup, 'an unrelated access-logging call must not dominate the lookup')
    assert.equal(lookup.enclosingSymbol, 'getDocumentAction')
  })

  it('suppresses only when the check consumes the looked-up id / fetched row or the FK under a tenant predicate', () => {
    const obs = run(true).filter(o => o.file === 'src/actions/item-actions.ts')
    assert.deepEqual(
      obs.map(o => `${o.kind}:${o.enclosingSymbol}`),
      [],
    )
  })

  it('covers @InjectRepository, workspace-scoped manager wrappers and createQueryBuilder', () => {
    const widget = run(true).filter(
      o => o.file === 'src/services/widget.service.ts' && o.kind === 'unscoped_entity_lookup',
    )
    assert.deepEqual(widget.map(o => o.enclosingSymbol).sort(), ['one', 'viaBuilder'])
  })
})

describe('policy model extractor: tier-aware deny signals', async () => {
  const { extractPolicyModel } =
    await import('../src/server/discovery/audit/policy-model-extractor.ts')
  const controller = (
    denyCondition: string,
  ): string => `import { Controller, Delete, Param, Post, ForbiddenException } from '@nestjs/common'
@Controller('teams')
export class TeamController {
  @Post(':id/members')
  @Roles('ADMIN')
  async addMember(@Param('id') id: string) {
    return this.svc.addMember(id)
  }

  @Delete(':id/members/:memberId')
  @Roles('OWNER')
  async removeMember(@Param('id') id: string) {
    return this.svc.removeMember(id)
  }

  @Delete(':id')
  async deleteTeam(@Param('id') id: string, @Req() req: any) {
    ${denyCondition}
    return this.svc.deleteTeam(id)
  }
}
`
  const leadsFor = (denyCondition: string) =>
    extractPolicyModel({
      repoRoot: repo({ 'src/teams/team.controller.ts': controller(denyCondition) }),
      env: {},
    }).missingGuardLeads.map(l => l.enclosingSymbol)

  it('a member-only 403 among owner/admin-guarded siblings is a lead (no blanket deny veto)', () => {
    assert.deepEqual(
      leadsFor(
        'const membership = await this.svc.membership(id, req.user.id)\n    if (!membership) throw new ForbiddenException()',
      ),
      ['deleteTeam'],
    )
  })
  it('an owner check or an uninterpretable policy deny stays conservative (0 leads)', () => {
    assert.deepEqual(
      leadsFor(
        'if (!(await this.svc.isTeamOwner(id, req.user.id))) throw new ForbiddenException()',
      ),
      [],
    )
    assert.deepEqual(
      leadsFor(
        "if (!(await this.policy.check(req.user, 'team:delete'))) throw new ForbiddenException()",
      ),
      [],
    )
  })
})

describe('C21 physical budget ceilings', async () => {
  const b = await import('../src/server/run-safety-budgets.ts')
  it('registers generous OOM ceilings', () => {
    assert.equal(b.NEXT_ACTIONS_PER_CHUNK_MAX, 500)
    assert.equal(b.NEXT_ACTIONS_PER_ORIGIN_MAX, 2_000)
    assert.equal(b.MAX_SINK_CALL_DEPTH, 5)
    assert.equal(b.APP_KNOWLEDGE_BRIEFING_MAX_CHARS, 64_000)
  })
})

describe('sink call-graph binder: structural deny-gate shapes (no callee-name grammar)', () => {
  /** Shape of the call to `target` inside `body` (syntax-only parse). */
  const shapeOf = (body: string, target: string) => {
    const sf = ts.createSourceFile(
      'gate.ts',
      `async function h(req: any, id: string, uid: string) {\n${body}\n}`,
      ts.ScriptTarget.Latest,
      true,
    )
    let found: ts.CallExpression | undefined
    const visit = (n: ts.Node): void => {
      if (!found && ts.isCallExpression(n) && n.expression.getText(sf) === target) found = n
      ts.forEachChild(n, visit)
    }
    visit(sf)
    assert.ok(found, `call ${target} present`)
    // Caller taint by provenance (request + the routed id); `uid` is an untainted context value, never a name match.
    return denyGateShape(found, new Set(['req', 'id']))
  }
  it('classifies assertion / decision / lookup gates by shape', () => {
    assert.deepEqual(shapeOf('await guardDoc(id, uid)', 'guardDoc'), {
      shape: 'assertion',
      bindsResource: true,
    })
    assert.deepEqual(shapeOf("await gateRole(uid, ['ADMIN'])", 'gateRole'), {
      shape: 'assertion',
      bindsResource: false,
    })
    assert.deepEqual(shapeOf('if (!(await svc.decide(id, uid))) throw new Error()', 'svc.decide'), {
      shape: 'decision',
      bindsResource: true,
    })
    assert.deepEqual(
      shapeOf('const m = await svc.find(id, uid)\nif (!m) return null', 'svc.find'),
      {
        shape: 'lookup',
        bindsResource: true,
      },
    )
  })
  it('rejects non-gate shapes: discarded single-reference calls, ORM object args, untested lookups', () => {
    assert.equal(shapeOf('await audit.log(id)', 'audit.log'), undefined)
    assert.equal(
      shapeOf('await db.doc.update({ where: { id }, data: req.body })', 'db.doc.update'),
      undefined,
    )
    assert.equal(shapeOf('const m = await svc.find(id, uid)\nreturn m', 'svc.find'), undefined)
    assert.equal(shapeOf('if (await svc.decide(id, uid)) console.log(id)', 'svc.decide'), undefined)
  })
})

describe('sink hypothesis compiler: Django / DRF outbound SSRF sinks route to the ssrf oracle', () => {
  const VIEWS = `import requests
from django.http import HttpResponse
from rest_framework.views import APIView
from rest_framework.response import Response

session = requests.Session()

def preview(request):
    url = request.POST.get("url")
    resp = requests.get(url)
    return HttpResponse(resp.text)

def mirror(request):
    target = request.POST["target"]
    resp = requests.request("GET", target)
    return HttpResponse(resp.status_code)

class FetchView(APIView):
    def get(self, request):
        link = request.query_params.get("link")
        return Response(session.get(link).text)

def cached(request):
    key = request.GET.get("k")
    note = request.session.get(key)
    value = redis_client.get(key)
    return HttpResponse(str(note) + str(value))
`
  const GUARD = `from urllib.parse import urlparse
ALLOWED_HOSTS = {"cdn.example.com"}

def is_allowed_host(url):
    parsed = urlparse(url)
    return parsed.scheme == "https" and parsed.hostname in ALLOWED_HOSTS

`
  const deny = (v: string, pad = '    '): string =>
    `${pad}if not is_allowed_host(${v}):\n${pad}    return HttpResponse(status=400)\n`
  const GUARDED = VIEWS.replace(
    'session = requests.Session()\n',
    `${GUARD}session = requests.Session()\n`,
  )
    .replace('    resp = requests.get(url)', `${deny('url')}    resp = requests.get(url)`)
    .replace('    resp = requests.request(', `${deny('target')}    resp = requests.request(`)
    .replace(
      '        return Response(session.get(',
      `${deny('link', '        ')}        return Response(session.get(`,
    )
  const lineOf = (text: string, needle: string): number =>
    text.split('\n').findIndex(l => l.includes(needle)) + 1
  /** Lexical polyglot pass over each view with its handler location bound (Django function views + DRF CBV). */
  const ssrf = (text: string): [string, number, readonly string[]][] => {
    const out: [string, number, readonly string[]][] = []
    const files = new Map([['shop/views.py', text]])
    for (const view of ['def preview(', 'def mirror(', 'def get(self', 'def cached(']) {
      const line = lineOf(text, view)
      const rec = { sourceFile: 'shop/urls.py', line: 1, handler: { file: 'shop/views.py', line } }
      const emit: PolyEmit = (k, _at, l, unbound) => {
        if (k === 'outbound_ssrf_sink') out.push([view, l, unbound])
      }
      assert.ok(polyglotEntry(rec as unknown as RouteGuardIRRecord, view, files, new Set(), emit))
    }
    return out
  }

  it('binds form-POST, requests.request and DRF query_params URL fetchers (not request.session / redis_client)', () => {
    assert.deepEqual(ssrf(VIEWS), [
      ['def preview(', lineOf(VIEWS, 'requests.get(url)'), ['url']],
      ['def mirror(', lineOf(VIEWS, 'requests.request('), ['target']],
      ['def get(self', lineOf(VIEWS, 'session.get(link)'), ['link']],
    ])
  })

  it('stays silent on the host-allowlist guarded clean twin (0 FP)', () => {
    assert.deepEqual(ssrf(GUARDED), [])
  })

  it('suggests the verify_finding-accepted ssrf oracle, never oob-custody', () => {
    const hs = compile(repo(VULN)).filter(h => h.kind === 'outbound_ssrf_sink')
    assert.ok(
      hs.some(h => h.file === 'services/py/app.py'),
      JSON.stringify(hs.map(h => h.file)),
    )
    assert.ok(hs.length > 0 && hs.every(h => h.suggestedOracle === 'ssrf'))
  })
})

describe('unjoined deny gate rationale (disjoint caller lineage)', () => {
  const gated = (gateArg: string) =>
    compile(
      repo({
        ...SHARED,
        'apps/web/src/actions/webhook-actions.ts': `'use server'
import { z } from 'zod'
import { authActionClient, prisma } from '../lib/safe-action'
declare function checkMembership(userId: string, scopeId: string): Promise<void>

export const readWebhook = authActionClient
  .schema(z.object({ organizationId: z.string(), webhookId: z.string() }))
  .action(async ({ parsedInput, ctx }) => {
    await checkMembership(ctx.user.id, ${gateArg})
    return prisma.webhook.findUnique({ where: { id: parsedInput.webhookId } })
  })
`,
      }),
    ).filter(h => h.kind === 'unscoped_orm_access')
  it('notes a membership gate on a disjoint lineage that never dominates the sink', () => {
    const hits = gated('parsedInput.organizationId')
    assert.equal(hits.length, 1, JSON.stringify(hits.map(h => h.summary)))
    assert.match(
      hits[0]!.summary,
      /1 deny gate\(s\) on a disjoint caller lineage do not dominate the sink/,
    )
  })
  it('clean twin: a gate on the sink lineage binds it (no hypothesis)', () => {
    assert.deepEqual(gated('parsedInput.webhookId'), [])
  })
})
