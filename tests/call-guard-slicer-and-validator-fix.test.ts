/**
 * Call-guard slicer + validator false-dominance: structural resource-binding gates (principal x caller target, never
 * input / schema validators), disjunctive unscoped `OR` / `??` predicates over upward guard bodies, parameter-lineage
 * intersection, 4-hop cross-package sink reach, and un-clipped multi-argument guard decorator labels.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import ts from 'typescript'
import { SINK_CALLGRAPH_REACH_BUDGETS } from '../src/server/core/budgets/run-safety-budgets-sink-scan.ts'
import {
  analyzeGuardAndWherePredicates,
  hasDisjunctiveUnscopedBranch,
  lineagesIntersect,
  paramLineages,
  reachGuardBodies,
} from '../src/server/discovery/audit/guard-predicate-ast.ts'
import {
  denyGateShape,
  isValidatorCall,
} from '../src/server/discovery/audit/privilege-tier-lattice.ts'
import { buildSinkCallGraph } from '../src/server/discovery/audit/sink-callgraph-binder.ts'
import { extractRouteGuardIR } from '../src/server/discovery/route-ir/index.ts'

const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})
const writeRepo = (files: Readonly<Record<string, string>>): string => {
  const root = mkdtempSync(join(tmpdir(), 'call-guard-slicer-'))
  roots.push(root)
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}
const parse = (body: string): ts.SourceFile =>
  ts.createSourceFile(
    'gate.ts',
    `async function h(input: any, session: any, ctx: any) {\n${body}\n}`,
    ts.ScriptTarget.Latest,
    true,
  )
const callIn = (sf: ts.SourceFile, callee: string): ts.CallExpression => {
  let found: ts.CallExpression | undefined
  const visit = (n: ts.Node): void => {
    if (!found && ts.isCallExpression(n) && n.expression.getText(sf) === callee) found = n
    ts.forEachChild(n, visit)
  }
  visit(sf)
  assert.ok(found, `call ${callee} present`)
  return found
}
const shapeOf = (body: string, callee: string, tainted?: ReadonlySet<string>) =>
  denyGateShape(callIn(parse(body), callee), tainted)

describe('validator false-dominance: resource binding needs principal x caller target', () => {
  it('input / schema validators never bind a resource (nor gate at all)', () => {
    const tuple = 'await validateInputs([environmentId, ZId], [limit, ZOptionalNumber])'
    assert.equal(shapeOf(tuple, 'validateInputs'), undefined)
    assert.equal(shapeOf('await validateInputs([environmentId, ZId])', 'validateInputs'), undefined)
    assert.equal(
      shapeOf('if (!Body.safeParse(input).success) throw new Error()', 'Body.safeParse'),
      undefined,
    )
    assert.equal(shapeOf('await assertValid(input.id, IdSchema)', 'assertValid'), undefined)
    assert.ok(isValidatorCall(callIn(parse('z.string().parse(input.id)'), 'z.string().parse')))
  })
  it('a principal / session root plus a caller target binds the resource', () => {
    assert.deepEqual(
      shapeOf('await verifyUserAccess(session.userId, environmentId)', 'verifyUserAccess'),
      {
        shape: 'assertion',
        bindsResource: true,
      },
    )
    assert.deepEqual(shapeOf('await checkAccess(ctx.user.id, input.webhookId)', 'checkAccess'), {
      shape: 'assertion',
      bindsResource: true,
    })
  })
  it('two caller references with no principal root never bind (unverified 2-arg inference deleted)', () => {
    const tainted = new Set(['input', 'environmentId', 'webhookId'])
    const g = shapeOf('await touch(environmentId, webhookId)', 'touch', tainted)
    assert.equal(g?.bindsResource, false)
    assert.equal(shapeOf('await touch(input.a, input.b)', 'touch')?.bindsResource, false)
  })
  it('with caller taint known, a non-tainted scope root counts as the context side', () => {
    const tainted = new Set(['dto'])
    assert.equal(
      shapeOf('await assertFolder(dto.folderId, orgId)', 'assertFolder', tainted)?.bindsResource,
      true,
    )
    assert.equal(
      shapeOf('await assertFolder(dto.folderId, dto.orgId)', 'assertFolder', tainted)
        ?.bindsResource,
      false,
    )
  })
  it('parameter lineage: membership on input.organizationId never joins input.environmentId', () => {
    const sf = parse(
      'await checkMembership(ctx.user.id, input.organizationId)\n' +
        'return db.webhook.findUnique({ where: { id: input.environmentId } })',
    )
    const tainted = new Set(['input'])
    const gate = paramLineages(callIn(sf, 'checkMembership'), tainted)
    const sink = paramLineages(callIn(sf, 'db.webhook.findUnique'), tainted)
    assert.deepEqual([...gate], ['input.organizationId'])
    assert.equal(lineagesIntersect(gate, sink), false)
    assert.equal(lineagesIntersect(new Set(['input']), sink), true)
    const report = analyzeGuardAndWherePredicates({
      scopes: [{ node: sf, tainted }],
      sink: { node: callIn(sf, 'db.webhook.findUnique'), tainted },
    })
    assert.equal(report.lineageBoundGates, 0)
    assert.equal(report.unjoinedGates, 1)
  })
})

describe('disjunctive OR-branch analyzer', () => {
  it('flags OR arms / nullish fallbacks lacking principal binding', () => {
    assert.equal(
      hasDisjunctiveUnscopedBranch('db.doc.findMany({ where: { OR: [{ userId }, { teamId }] } })'),
      true,
    )
    assert.equal(hasDisjunctiveUnscopedBranch('({ teamId: input.teamId ?? ctx.teamId })'), true)
    assert.equal(
      hasDisjunctiveUnscopedBranch(
        '({ where: { $or: [{ ownerId: ctx.user.id }, { id: input.id }] } })',
      ),
      true,
    )
  })
  it('suppresses conjunctive scope and principal-pinned / static arms', () => {
    assert.equal(
      hasDisjunctiveUnscopedBranch(
        'db.doc.findFirst({ where: { AND: [{ id, organizationId }] } })',
      ),
      false,
    )
    const pinned =
      '({ where: { OR: [{ ownerId: ctx.user.id }, { members: { some: { userId: ctx.user.id } } }] } })'
    assert.equal(hasDisjunctiveUnscopedBranch(pinned), false)
    assert.equal(
      hasDisjunctiveUnscopedBranch('({ where: { OR: [{ userId }, { isPublic: true }] } })'),
      false,
    )
    assert.equal(hasDisjunctiveUnscopedBranch('if (!a || !b) throw new Error()'), false)
  })
  it('reaches guard bodies upward: inline middleware, named middleware, guard-class canActivate', () => {
    const sf = ts.createSourceFile(
      'guards.ts',
      'const isMember = async ({ ctx, input, next }) => { const m = await db.member.findFirst({ where: { OR: ' +
        '[{ userId: ctx.user.id }, { teamId: input.teamId }] } }); if (!m) throw new Error(); return next() }\n' +
        'class TeamGuard { canActivate(c) { return c.switchToHttp().getRequest().user != null } }',
      ts.ScriptTarget.Latest,
      true,
    )
    const decl = (name: string): ts.FunctionLikeDeclaration[] => {
      const out: ts.FunctionLikeDeclaration[] = []
      const visit = (n: ts.Node): void => {
        if (
          ts.isVariableDeclaration(n) &&
          n.name.getText(sf) === name &&
          n.initializer &&
          ts.isArrowFunction(n.initializer)
        )
          out.push(n.initializer)
        if (ts.isMethodDeclaration(n) && n.name.getText(sf) === name) out.push(n)
        ts.forEachChild(n, visit)
      }
      visit(sf)
      return out
    }
    const bodies = reachGuardBodies(
      ['isMember', 'UseGuards(TeamGuard)', 'async ({ next }) => next()'],
      (ident, member) => decl(member ?? ident),
    )
    assert.equal(bodies.length, 3)
    const report = analyzeGuardAndWherePredicates({ scopes: bodies.map(node => ({ node })) })
    assert.deepEqual(
      report.disjunctive.map(d => d.kind),
      ['or_array'],
    )
  })
})

describe('4-hop cross-package sink reach', () => {
  const repo = writeRepo({
    'package.json': '{"name":"root","private":true}',
    'packages/data/package.json': '{"name":"@mono/data"}',
    'apps/api/src/routes.ts':
      "import * as controller from './controller'\n" +
      '// route handler\n' +
      'export async function handler(req: any) { return controller.remove(req.params.id) }\n',
    'apps/api/src/controller.ts':
      "import { removeWebhook } from './service'\n" +
      'export async function remove(id: string) { return removeWebhook(id) }\n',
    'apps/api/src/service.ts':
      "import { deleteRow } from './helper'\n" +
      'export async function removeWebhook(webhookId: string) { return deleteRow({ webhookId }) }\n',
    'apps/api/src/helper.ts':
      "import { purge } from '@mono/data'\n" +
      'export async function deleteRow({ webhookId }: { webhookId: string }) { return purge(webhookId) }\n',
    'packages/data/src/index.ts':
      'declare const prisma: any\n' +
      'export async function purge(rowId: string) { return prisma.webhook.delete({ where: { id: rowId } }) }\n',
  })
  it('walks route -> controller -> service -> helper -> ORM package with caller taint', () => {
    const rels = [
      'apps/api/src/routes.ts',
      'apps/api/src/controller.ts',
      'apps/api/src/service.ts',
      'apps/api/src/helper.ts',
      'packages/data/src/index.ts',
    ]
    const files = rels.map(rel => ({
      rel,
      text: ts.sys.readFile(join(repo, rel)) ?? '',
    }))
    const g = buildSinkCallGraph(repo, files)
    const entry = g.entryFunctionAt('apps/api/src/routes.ts', 3)
    assert.ok(entry)
    const reached = g.reach('apps/api/src/routes.ts', entry.node, entry.name)
    assert.equal(SINK_CALLGRAPH_REACH_BUDGETS.maxDepth, 5)
    const sink = reached.find(r => r.file === 'packages/data/src/index.ts')
    assert.ok(sink, `reached: ${reached.map(r => `${r.file}@${r.depth}`).join(', ')}`)
    assert.equal(sink.depth, 4)
    assert.ok(sink.tainted.has('rowId'))
    assert.equal(g.fanoutTruncatedEntries(), 0)
    assert.deepEqual(g.guardPredicates('apps/api/src/routes.ts', [], reached).disjunctive, [])
  })
})

describe('240-char guard decorator labels', () => {
  it('keeps a long multi-argument permission decorator whole', () => {
    const flags = Array.from({ length: 8 }, (_, i) => `PermissionFlag.SETTING_${i}`).join(', ')
    const res = extractRouteGuardIR({
      files: new Map([
        [
          'src/settings.controller.ts',
          `@Controller('settings')\nexport class SettingsController {\n` +
            `  @Get() @UseGuards(SettingsGuard(${flags})) list() {}\n}\n`,
        ],
      ]),
    })
    const rec = res.records.find(r => r.opKey === 'http:GET /settings')
    assert.ok(rec)
    const label = rec.guardChain.find(l => l.startsWith('SettingsGuard('))
    assert.ok(label, `chain: ${rec.guardChain.join(' | ')}`)
    assert.ok(label.length > 96 && label.length <= 240)
    assert.ok(label.includes('SETTING_7'))
  })
})
