/**
 * NestJS declarative permission-flag REST routes (`extractNestPermissionFlagHits`): a `@Controller(..)` prefix or a method
 * route decorator path that is not one static string literal (constant, `${..}` template, multi-element array, expression)
 * fails closed — no REST `route` hit — instead of collapsing to `''` and binding the admin premise to a shorter, unrelated
 * open route (clean-twin BFLA 0 FP). Static literal forms (`'x'`, `['x']`, `{ path: 'x' }`, empty args) still bind, and GraphQL
 * hits in the same class are unaffected.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { extractNestPermissionFlagHits } from '../src/server/discovery/audit/policy-nest-permission-flags.ts'

const ADMIN = 'AccessPolicyGuard({ requiredPermissionFlags: [PermissionFlagType.WORKSPACE] })'
const READER = `export const readPolicy = (policy: AccessPolicy) => policy.requiredPermissionFlags\n`
const handler = (deco: string, name: string, guarded = true): string => `
  @${deco}${guarded ? `\n  @UseGuards(WorkspaceAuthGuard, ${ADMIN})` : ''}
  async ${name}(@Body() body: Input) {
    return this.svc.${name}(body)
  }
`
const controller = (ctrlArgs: string, ...methods: string[]): string => `
const SETTINGS_PATH = 'settings'
@Controller(${ctrlArgs})
export class WorkspaceController {
${methods.join('')}
}
`
const routesOf = (src: string): string[] =>
  extractNestPermissionFlagHits([
    { rel: 'src/workspace/workspace.controller.ts', text: src },
    { rel: 'src/guards/policy-reader.ts', text: READER },
  ])
    .flatMap(f => f.hits)
    .flatMap(h => (h.route ? [h.route] : []))
    .sort()

test('positive controls: static literal prefixes and paths bind the full REST route', () => {
  assert.deepEqual(routesOf(controller(`'workspace'`, handler('Post()', 'update'))), [
    'POST /workspace',
  ])
  assert.deepEqual(routesOf(controller(`'workspace'`, handler(`Post('settings')`, 'update'))), [
    'POST /workspace/settings',
  ])
  assert.deepEqual(routesOf(controller(`['workspace']`, handler(`Get(['items'])`, 'list'))), [
    'GET /workspace/items',
  ])
  assert.deepEqual(
    routesOf(controller(`{ path: 'workspace', version: '1' }`, handler('Delete(`items`)', 'drop'))),
    ['DELETE /workspace/items'],
  )
  assert.deepEqual(routesOf(controller('', handler(`Patch("invite")`, 'invite'))), [
    'PATCH /invite',
  ])
})

test('0 FP: unresolved method path never collapses onto the open sibling route under the same prefix', () => {
  const src = controller(
    `'workspace'`,
    handler('Post()', 'open', false),
    handler('Post(SETTINGS_PATH)', 'updateSettings'),
    handler('Post(`${SETTINGS_PATH}/x`)', 'updateNested'),
    handler(`Post('a' + SETTINGS_PATH)`, 'updateConcat'),
    handler(`Get(['a', 'b'])`, 'listMany'),
  )
  assert.deepEqual(routesOf(src), [])
})

test('0 FP: unresolved @Controller prefix never binds the bare method path', () => {
  for (const ctrlArgs of [
    'DYNAMIC_PREFIX',
    '`${BASE}/workspace`',
    `['a', 'b']`,
    `{ path: ['a', 'b'] }`,
    `{ path: BASE }`,
    `'a' + BASE`,
  ]) {
    assert.deepEqual(
      routesOf(controller(ctrlArgs, handler(`Post('invite')`, 'invite'))),
      [],
      ctrlArgs,
    )
    assert.deepEqual(routesOf(controller(ctrlArgs, handler(`Get('items')`, 'items'))), [], ctrlArgs)
  }
})

test('GraphQL hits under an unresolved @Controller prefix are unaffected', () => {
  const src = controller(
    'DYNAMIC_PREFIX',
    handler('Mutation(() => Workspace)', 'deleteWorkspace'),
    handler(`Post('invite')`, 'invite'),
  )
  const hits = extractNestPermissionFlagHits([
    { rel: 'src/workspace/workspace.controller.ts', text: src },
    { rel: 'src/guards/policy-reader.ts', text: READER },
  ]).flatMap(f => f.hits)
  assert.deepEqual(
    hits.map(h => [h.method, h.gql?.kind, h.route]),
    [['deleteWorkspace', 'mutation', undefined]],
  )
})
