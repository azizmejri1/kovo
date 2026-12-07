/**
 * Call-guard slicer + validator false-dominance: structural resource-binding gates (principal x caller target, never
 * input / schema validators), caller-chosen disjunctive `OR` / `??` predicates by AST taint provenance (never identifier
 * vocabulary) over upward guard bodies, parameter-lineage intersection, 4-hop cross-package sink reach, and un-clipped
 * multi-argument guard decorator labels with clip telemetry.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import ts from 'typescript'
import {
  ROUTE_IR_GUARD_LABEL_BUDGETS,
  SINK_CALLGRAPH_REACH_BUDGETS,
} from '../src/server/core/budgets/run-safety-budgets-sink-scan.ts'
import {
  analyzeGuardAndWherePredicates,
  reachGuardBodies,
} from '../src/server/discovery/audit/guard-predicate-ast.ts'
import {
  callerParamNames,
  denyGateShape,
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
    assert.equal(
      shapeOf(
        'const v = z.string().parse(input.id)\nif (!v) throw new Error()',
        'z.string().parse',
      ),
      undefined,
    )
  })
  it('a caller-untainted root plus a caller target binds the resource (taint provenance, never names)', () => {
    const tainted = new Set(['input', 'environmentId'])
    const verify = 'await verifyUserAccess(session.userId, environmentId)'
    assert.deepEqual(shapeOf(verify, 'verifyUserAccess', tainted), {
      shape: 'assertion',
      bindsResource: true,
    })
    assert.deepEqual(
      shapeOf('await checkAccess(ctx.user.id, input.webhookId)', 'checkAccess', tainted),
      {
        shape: 'assertion',
        bindsResource: true,
      },
    )
    // R2: the same `session` / `ctx` roots are caller data once tainted; a name never makes a principal.
    const all = new Set(['input', 'environmentId', 'session', 'ctx'])
    assert.notEqual(shapeOf(verify, 'verifyUserAccess', all)?.bindsResource, true)
    // Fail-closed: with provenance absent nothing is a principal, so nothing binds a resource.
    assert.notEqual(shapeOf(verify, 'verifyUserAccess')?.bindsResource, true)
    assert.notEqual(
      shapeOf('await checkAccess(ctx.user.id, input.webhookId)', 'checkAccess')?.bindsResource,
      true,
    )
  })
  it('two caller references with no principal root never bind (unverified 2-arg inference deleted)', () => {
    const tainted = new Set(['input', 'environmentId', 'webhookId'])
    // Caller input alone carries no identity fact: never a gate, so never a binding one.
    assert.equal(shapeOf('await touch(environmentId, webhookId)', 'touch', tainted), undefined)
    assert.equal(shapeOf('await touch(input.a, input.b)', 'touch'), undefined)
    const local = 'const a = await load(input.a)\nawait touch(a, input.b)'
    assert.equal(shapeOf(local, 'touch')?.bindsResource, false)
  })
  it('validators are input-only by provenance, never by callee name (R2)', () => {
    // A module-level / imported schema constant is never a principal, even with caller taint known.
    const tainted = new Set(['environmentId'])
    const tuple = 'await validateInputs([environmentId, ZId])'
    assert.equal(shapeOf(tuple, 'validateInputs', tainted), undefined)
    // An ownership check over locally bound values stays a gate whatever its callee is named.
    const own =
      'const user = session.user\nconst doc = await load(input.id)\nif (!validateOwnership(user, doc)) throw new Error()'
    assert.deepEqual(shapeOf(own, 'validateOwnership'), { shape: 'decision', bindsResource: false })
    const ownTainted = shapeOf(own, 'validateOwnership', new Set(['input', 'doc']))
    assert.deepEqual(ownTainted, { shape: 'decision', bindsResource: true })
    // A literal capability token is an authorization input, never schema validation.
    const role = "if (!(await canAccess(input.id, 'admin'))) throw new Error()"
    assert.equal(shapeOf(role, 'canAccess')?.shape, 'decision')
  })
  it('with caller taint known, a non-tainted scope root counts as the context side', () => {
    const tainted = new Set(['dto'])
    assert.equal(
      shapeOf(
        'const orgId = await currentOrg()\nawait assertFolder(dto.folderId, orgId)',
        'assertFolder',
        tainted,
      )?.bindsResource,
      true,
    )
    assert.notEqual(
      shapeOf('await assertFolder(dto.folderId, dto.orgId)', 'assertFolder', tainted)
        ?.bindsResource,
      true,
    )
  })
  it('principal provenance: a request-envelope member beside a caller container is context (`req.user.id`)', () => {
    const tainted = new Set(['req'])
    const body = 'const { id } = req.body\nawait assertMember(req.user.id, req.params.id)'
    assert.equal(shapeOf(body, 'assertMember', tainted)?.bindsResource, true)
    // No envelope evidence and no taint: unknown provenance never counts as a principal (conservative).
    assert.notEqual(
      shapeOf('await assertMember(me.id, target.id)', 'assertMember')?.bindsResource,
      true,
    )
  })
  it('parameter lineage: membership on input.organizationId never joins input.environmentId', () => {
    const report = (gateArg: string) => {
      const sf = parse(
        `await checkMembership(ctx.user.id, ${gateArg})\n` +
          'return db.webhook.findUnique({ where: { id: input.environmentId } })',
      )
      const tainted = new Set(['input'])
      return analyzeGuardAndWherePredicates({
        scopes: [{ node: sf, tainted }],
        sink: { node: callIn(sf, 'db.webhook.findUnique'), tainted },
      })
    }
    const disjoint = report('input.organizationId')
    assert.equal(disjoint.lineageBoundGates, 0)
    assert.equal(disjoint.unjoinedGates, 1)
    // Positive twin: the gate binds the sink's own lineage (or its whole-object prefix).
    assert.equal(report('input.environmentId').lineageBoundGates, 1)
    assert.equal(report('input').lineageBoundGates, 1)
  })
})

describe('entry caller taint seeding (structural, zero parameter-name vocabulary)', () => {
  const params = (src: string): string[][] => {
    const sf = ts.createSourceFile('e.ts', src, ts.ScriptTarget.Latest, true)
    const fn = sf.statements[0] as ts.FunctionDeclaration
    return fn.parameters.map(callerParamNames)
  }
  it('a destructured input container is caller data; its sibling bindings are framework context', () => {
    assert.deepEqual(params('function h({ ctx, input }) {}'), [['input']])
    assert.deepEqual(params('function h({ next, body: b, ctx }) {}'), [['b']])
  })
  it('positional / container-free parameters are caller data whatever they are named (R2)', () => {
    assert.deepEqual(params('function h(session, ctx, res) {}'), [['session'], ['ctx'], ['res']])
    assert.deepEqual(params('function h({ ctx, session }) {}'), [['ctx', 'session']])
  })
})

const disjunctive = (text: string, tainted?: ReadonlySet<string>): boolean => {
  const sf = ts.createSourceFile('p.ts', `(${text})`, ts.ScriptTarget.Latest, true)
  return analyzeGuardAndWherePredicates({ scopes: [{ node: sf, tainted }] }).disjunctive.length > 0
}

describe('disjunctive OR-branch analyzer (AST taint provenance, zero name vocabulary)', () => {
  it('flags OR arms / nullish fallbacks reading caller input with no context binding', () => {
    const where = 'db.doc.findMany({ where: { OR: [{ userId }, { teamId }] } })'
    assert.equal(disjunctive(where, new Set(['userId', 'teamId'])), true)
    assert.equal(disjunctive(where, new Set(['teamId'])), true) // the untainted `userId` arm is context
    const inFn = (e: string): string => `function h(input, ctx) { return ${e} }`
    assert.equal(
      disjunctive(inFn('({ teamId: input.teamId ?? ctx.teamId })'), new Set(['input'])),
      true,
    )
    // Fail-closed: no taint, no principal side, so a nullish fallback is never classified as mixed.
    assert.equal(disjunctive(inFn('({ teamId: input.teamId ?? ctx.teamId })')), false)
    assert.equal(
      disjunctive('({ where: { $or: [{ ownerId: ctx.user.id }, { id: input.id }] } })'),
      true,
    )
    assert.equal(
      disjunctive('repo.find({ where: [{ id: input.id }, { ownerId: ctx.user.id }] })'),
      true,
    )
  })
  it('clean twins: conjunctive scope, context-pinned / static arms and unknown provenance stay suppressed', () => {
    assert.equal(
      disjunctive('db.doc.findFirst({ where: { AND: [{ id, organizationId }] } })'),
      false,
    )
    const pinned =
      '({ where: { OR: [{ ownerId: ctx.user.id }, { members: { some: { userId: ctx.user.id } } }] } })'
    assert.equal(disjunctive(pinned), false)
    assert.equal(
      disjunctive('({ where: { OR: [{ userId }, { isPublic: true }] } })', new Set()),
      false,
    )
    // Bare names with no taint: provenance unknown, never guessed from the identifier (`userId` / `teamId`).
    assert.equal(disjunctive('db.doc.findMany({ where: { OR: [{ userId }, { teamId }] } })'), false)
    assert.equal(disjunctive('if (!a || !b) throw new Error()'), false)
  })
  it('a request-envelope member (`req.user.id` beside `req.body`) binds the arm to context', () => {
    const fn = (arm: string): string =>
      `function h(req) { const b = req.body; return db.doc.findMany({ where: { OR: [{ ownerId: req.user.id }, ${arm}] } }) }`
    const tainted = new Set(['req', 'b'])
    assert.equal(disjunctive(fn('{ teamId: req.body.teamId }'), tainted), true)
    assert.equal(
      disjunctive(fn('{ sharedWith: { some: { userId: req.user.id } } }'), tainted),
      false,
    )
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

describe('registered guard decorator label ceiling', () => {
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
    assert.ok(label.length > 96 && label.length <= ROUTE_IR_GUARD_LABEL_BUDGETS.maxChars)
    assert.ok(label.includes('SETTING_7'))
  })
  it('counts a guard label clipped past the registered ceiling (never silent)', () => {
    const flags = Array.from({ length: 40 }, (_, i) => `PermissionFlag.SETTING_${i}`).join(', ')
    const res = extractRouteGuardIR({
      files: new Map([
        [
          'src/big.controller.ts',
          `@Controller('big')\nexport class BigController {\n` +
            `  @Get() @UseGuards(SettingsGuard(${flags})) list() {}\n}\n`,
        ],
      ]),
    })
    const rec = res.records.find(r => r.opKey === 'http:GET /big')
    assert.ok(rec)
    assert.ok(rec.guardChain.every(l => l.length <= ROUTE_IR_GUARD_LABEL_BUDGETS.maxChars))
    assert.ok(res.diagnostics.guardLabelClips > 0)
    // Per-extraction, never process-global: a later clip-free extraction reports zero (no bleed across runs).
    const clean = extractRouteGuardIR({ files: new Map([['src/a.ts', `export const x = 1\n`]]) })
    assert.equal(clean.diagnostics.guardLabelClips, 0)
  })
})
