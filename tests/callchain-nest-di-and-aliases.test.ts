/**
 * Static call-chain blind spots on monorepo NestJS / multi-line code: the polyglot CodeGraph indexes multi-line decorated
 * resolver methods (GraphQL `@Mutation` / `@Query` / `@ResolveField`) without mis-attaching `@UseGuards`, and
 * `read_call_chain` slices class guards' entry method, resolves constructor-injected services through workspace-package
 * and `tsconfig` `paths` imports, reads multi-line parameter lists for caller-argument taint, and reuses its per-repo
 * source index until the repo root changes.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, statSync, utimesSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, test } from 'node:test'
import { createPolyglotCodeGraph } from '../src/server/discovery/graph/code-graph-port.ts'
import { executeReadCallChain } from '../src/server/engine/code-auditor-callchain-pack.ts'

const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})

function repo(files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-callchain-nest-'))
  roots.push(root)
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}

type Arg = { pos: number; text: string; fromCallerParam: boolean }
type Pack = {
  ok: boolean
  handler: { file: string; name: string; startLine: number; endLine: number }
  guards: Array<{ label: string; file: string; text: string }>
  callees: Array<{ name: string; file: string; hop: number; args?: Arg[] }>
  filesRead: string[]
}
const run = (root: string, args: Record<string, unknown>): Pack =>
  JSON.parse(executeReadCallChain({ repoDir: root }, args)) as Pack

const RESOLVER = 'apps/api/src/application.resolver.ts'
const RESOLVER_SRC = [
  "import { UseGuards } from '@nestjs/common'",
  "import { Args, Mutation, Query, ResolveField, Resolver } from '@nestjs/graphql'",
  "import { ApplicationTokenService } from '@acme/lib'",
  "import { AdminPanelGuard } from '@app/guards/admin-panel.guard'",
  '',
  '@Resolver(() => Application)',
  'export class ApplicationResolver {',
  '  constructor(',
  '    private readonly tokenService: ApplicationTokenService,',
  '  ) {}',
  '',
  '  @Mutation(() => Application)',
  '  @UseGuards(AdminPanelGuard)',
  '  async renewApplicationTokens(',
  "    @Args('input') input: RenewTokensInput,",
  "    @Args('dryRun') dryRun: boolean,",
  '  ): Promise<string> {',
  '    auditTrail(dryRun)',
  '    return this.tokenService.renewTokens(input.applicationId)',
  '  }',
  '',
  '  @Query(() => Application)',
  "  async application(@Args('id') id: string): Promise<string> {",
  '    return id',
  '  }',
  '',
  "  @ResolveField('owner')",
  '  async ownerOf(',
  '    application: Application,',
  '  ): Promise<string> {',
  '    return application.ownerId',
  '  }',
  '}',
  '',
].join('\n')

const MONOREPO: Record<string, string> = {
  'package.json': '{ "name": "acme", "private": true, "workspaces": ["apps/*", "packages/*"] }\n',
  'tsconfig.json':
    '{ "compilerOptions": { "baseUrl": ".", "paths": { "@app/*": ["apps/api/src/*"] } } }\n',
  'packages/lib/package.json': '{ "name": "@acme/lib", "main": "./dist/index.js" }\n',
  'packages/lib/src/index.ts': "export * from './token.service'\n",
  'packages/lib/src/token.service.ts': [
    'export class ApplicationTokenService {',
    '  async renewTokens(applicationId: string): Promise<string> {',
    '    return applicationId',
    '  }',
    '}',
    '',
  ].join('\n'),
  'apps/api/src/guards/admin-panel.guard.ts': [
    "import { CanActivate, ExecutionContext } from '@nestjs/common'",
    '',
    'export class AdminPanelGuard implements CanActivate {',
    '  constructor(private readonly reflector: Reflector) {}',
    '',
    '  canActivate(context: ExecutionContext): boolean {',
    '    const request = context.switchToHttp().getRequest()',
    '    return request.user?.isAdmin === true',
    '  }',
    '}',
    '',
  ].join('\n'),
  [RESOLVER]: RESOLVER_SRC,
  'svc/views.py': [
    'def update_item(',
    '    request,',
    '    item_id,',
    '):',
    '    return save_item(item_id)',
    '',
    '',
    'def save_item(pk):',
    '    return pk',
    '',
  ].join('\n'),
}

describe('CodeGraph: multi-line decorated NestJS resolver methods', () => {
  const graph = createPolyglotCodeGraph('', { files: [{ path: RESOLVER, content: RESOLVER_SRC }] })

  test('indexes the multi-line @Mutation method and binds @UseGuards to it only', () => {
    const def = graph.findDefinitions('ApplicationResolver#renewApplicationTokens')
    assert.deepEqual(
      def.map(d => [d.kind, d.line]),
      [['method', 14]],
    )
    const chain = graph.traceMiddlewareChain(RESOLVER, 'renewApplicationTokens')
    assert.deepEqual(
      chain.map(s => [s.name, s.scope]),
      [['AdminPanelGuard', 'method']],
    )
    assert.deepEqual(graph.traceMiddlewareChain(RESOLVER, 'application'), [])
    assert.deepEqual(graph.traceMiddlewareChain(RESOLVER, 'ownerOf'), [])
  })

  test('GraphQL operation decorators bind routes to their methods (param decorators never bind)', () => {
    const [mutation] = graph.resolveRouteHandler(
      'MUTATION /graphql#Mutation.renewApplicationTokens',
    )
    assert.equal(mutation?.handlerLine, 14)
    assert.deepEqual(mutation?.middleware, ['AdminPanelGuard'])
    assert.equal(graph.resolveRouteHandler('QUERY /graphql#Query.application')[0]?.handlerLine, 23)
    assert.equal(graph.resolveRouteHandler('QUERY /graphql#Application.owner')[0]?.handlerLine, 28)
    assert.deepEqual(
      graph.membersOf?.('ApplicationResolver', RESOLVER).map(d => d.symbol),
      ['renewApplicationTokens', 'application', 'ownerOf'],
    )
  })
})

describe('read_call_chain: class guards, DI services across workspace aliases, cached index', () => {
  const root = repo(MONOREPO)
  const args = { file: RESOLVER, symbol: 'renewApplicationTokens', depth: 2 }

  test('slices the guard class entry and resolves the injected service through @acme/lib', () => {
    const pack = run(root, args)
    assert.equal(pack.ok, true)
    assert.equal(pack.handler.name, 'renewApplicationTokens')
    assert.deepEqual([pack.handler.startLine, pack.handler.endLine], [14, 20])
    const guard = pack.guards.find(g => g.label === 'AdminPanelGuard#canActivate')
    assert.equal(guard?.file, 'apps/api/src/guards/admin-panel.guard.ts')
    assert.match(guard?.text ?? '', /^6: {3}canActivate\(/)
    const renew = pack.callees.find(c => c.name === 'ApplicationTokenService#renewTokens')
    assert.equal(renew?.file, 'packages/lib/src/token.service.ts')
    assert.equal(renew?.hop, 1)
    assert.deepEqual(renew?.args, [{ pos: 0, text: 'input.applicationId', fromCallerParam: true }])
    assert.ok(pack.filesRead.includes('packages/lib/src/token.service.ts'))
    assert.equal(
      pack.callees.some(c => c.name === 'auditTrail'),
      false,
    )
  })

  test('reuses the cached repo index until the repo root stamp changes', () => {
    writeFileSync(
      join(root, 'apps/api/src/audit.ts'),
      'export function auditTrail(flag: boolean) {\n  return flag\n}\n',
    )
    const stale = run(root, args)
    assert.equal(
      stale.callees.some(c => c.name === 'auditTrail'),
      false,
    )
    const { atime, mtime } = statSync(root)
    utimesSync(root, atime, new Date(mtime.getTime() + 5_000))
    const fresh = run(root, args)
    const audit = fresh.callees.find(c => c.name === 'auditTrail')
    assert.equal(audit?.file, 'apps/api/src/audit.ts')
    assert.deepEqual(audit?.args, [{ pos: 0, text: 'dryRun', fromCallerParam: true }])
  })

  test('multi-line Python parameter lists keep the body span and caller-argument taint', () => {
    const pack = run(root, { file: 'svc/views.py', symbol: 'update_item', depth: 1 })
    assert.deepEqual([pack.handler.startLine, pack.handler.endLine], [1, 5])
    const save = pack.callees.find(c => c.name === 'save_item')
    assert.deepEqual(save?.args, [{ pos: 0, text: 'item_id', fromCallerParam: true }])
  })
})
