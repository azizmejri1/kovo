/**
 * Monorepo policy walk priority: `extractPolicyModel({ repoRoot })` must read backend authorization surface (resolvers,
 * controllers, guards) before tests / stories / docs / UI, so a file budget that a huge monorepo exhausts never truncates
 * away a NestJS resolver's `SettingsPermissionGuard(PermissionFlagType.SECURITY)` admin premise.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { buildRepoSourceIndex } from '../src/server/discovery/audit/data-access-obligations.ts'
import {
  extractPolicyModel,
  type PolicyModel,
} from '../src/server/discovery/audit/policy-model-extractor.ts'
import {
  buildPolicySourceIndex,
  isPolicyNoiseFile,
  policyFileReadTier,
} from '../src/server/discovery/audit/policy-source-walk.ts'
import { resolvePolicyModelScanBudget } from '../src/server/run-safety-budgets.ts'

const RESOLVER = `
import { UseGuards } from '@nestjs/common'
import { Args, Mutation, Query } from '@nestjs/graphql'
import { PermissionFlagType } from 'shared/constants'

@MetadataResolver(() => WorkspaceEntity)
export class WorkspaceResolver {
  constructor(private readonly svc: WorkspaceService) {}

  @UseGuards(WorkspaceAuthGuard, SettingsPermissionGuard(PermissionFlagType.SECURITY))
  @Mutation(() => WorkspaceEntity)
  async updateWorkspace(
    @Args('data') data: UpdateWorkspaceInput,
    @AuthWorkspace() { id }: WorkspaceEntity,
  ): Promise<WorkspaceEntity> {
    return this.svc.update(id, data)
  }

  @UseGuards(WorkspaceAuthGuard)
  @Query(() => WorkspaceEntity, { name: 'currentWorkspace' })
  async current(@AuthWorkspace() ws: WorkspaceEntity) {
    return ws
  }
}
`
const SETTINGS_GUARD = `
import { CanActivate, ExecutionContext, ForbiddenException, mixin, Type } from '@nestjs/common'
export const SettingsPermissionGuard = (flag: PermissionFlagType): Type<CanActivate> => {
  class SettingsPermissionMixin implements CanActivate {
    async canActivate(context: ExecutionContext): Promise<boolean> {
      if (!(await this.permissions.userHasWorkspaceSettingPermission(context, flag))) throw new ForbiddenException()
      return true
    }
  }
  return mixin(SettingsPermissionMixin)
}
`
const UPDATE_WORKSPACE = 'POST /graphql#gql:mutation:updateWorkspace'

function withRepo(files: Readonly<Record<string, string>>, run: (root: string) => void): void {
  const root = mkdtempSync(join(tmpdir(), 'kovo-policy-walk-'))
  try {
    for (const [rel, text] of Object.entries(files)) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), text)
    }
    run(root)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}
const noise = (
  count: number,
  path: (i: number) => string,
  text: (i: number) => string,
): Record<string, string> =>
  Object.fromEntries(Array.from({ length: count }, (_, i) => [path(i), text(i)]))
const adminHints = (m: PolicyModel): string[] =>
  m.rolePremises
    .filter(p => p.requiredRoles.includes('admin'))
    .map(p => p.operationHint)
    .sort()

const backend = (pkg: string): Record<string, string> => ({
  [`packages/${pkg}/src/engine/core-modules/workspace/workspace.resolver.ts`]: RESOLVER,
  [`packages/${pkg}/src/engine/guards/settings-permission.guard.ts`]: SETTINGS_GUARD,
})

test('thousands of spec / stories / docs files never displace the resolver admin premise', () => {
  const files = {
    ...noise(
      1500,
      i => `packages/front/src/modules/m${i % 40}/c${i}.spec.ts`,
      i => `it('c${i}', () => { expect(${i}).toBe(${i}) })\n`,
    ),
    ...noise(
      1500,
      i => `packages/front/src/modules/m${i % 40}/c${i}.stories.tsx`,
      i => `export default { title: 'C${i}' }\n`,
    ),
    ...noise(
      1000,
      i => `docs/pages/p${i % 25}/page${i}.ts`,
      i => `export const page${i} = ${i}\n`,
    ),
    ...noise(
      500,
      i => `packages/server/src/engine/__tests__/t${i}.ts`,
      i => `export const t${i} = ${i}\n`,
    ),
    ...backend('server'),
  }
  withRepo(files, root => {
    // Room for the separate OpenAPI spec walk (counts every visited entry); the policy walk itself reads only 2 files.
    const model = extractPolicyModel({ repoRoot: root, env: {}, limits: { maxFiles: 10_000 } })
    assert.deepEqual(adminHints(model), [UPDATE_WORKSPACE])
    assert.equal(
      model.filesScanned,
      2,
      'spec / stories / docs / __tests__ noise is skipped, never read',
    )
    assert.equal(model.truncated, false)
  })
})

test('handler files are read before a larger neutral package that walks first; truncation is reported', () => {
  // `alpha` and `zeta` are both neutral sibling names, so the depth-first shared walk reaches `alpha` first.
  const files = {
    ...noise(
      2000,
      i => `packages/alpha/src/lib/l${i % 50}/helper${i}.ts`,
      i => `export const helper${i} = (x: number) => x + ${i}\n`,
    ),
    ...noise(
      400,
      i => `packages/alpha/src/components/Widget${i}.tsx`,
      i => `export const Widget${i} = () => <div>${i}</div>\n`,
    ),
    ...backend('zeta'),
  }
  withRepo(files, root => {
    const limits = { maxFiles: 50 }
    const walk = resolvePolicyModelScanBudget({ env: {}, overrides: limits }).walk
    const shared = buildRepoSourceIndex(root, walk)
    assert.ok(
      !shared.files.some(f => f.rel.endsWith('workspace.resolver.ts')),
      'control: depth-first walk truncates before the resolver',
    )
    const model = extractPolicyModel({ repoRoot: root, env: {}, limits })
    assert.deepEqual(adminHints(model), [UPDATE_WORKSPACE])
    assert.equal(model.truncated, true, 'unread candidates are reported, never silent')
    assert.equal(model.filesScanned, 50)
  })
})

test('untruncated walks return the same files in the same order as the shared walk', () => {
  const files = {
    ...noise(
      30,
      i => `packages/web/src/c${i}.tsx`,
      i => `export const C${i} = () => null\n`,
    ),
    ...noise(
      30,
      i => `packages/api/src/routes/r${i}.ts`,
      i => `export const r${i} = ${i}\n`,
    ),
    'app/controllers/users_controller.rb': 'class UsersController < ApplicationController\nend\n',
    ...backend('server'),
  }
  withRepo(files, root => {
    const walk = resolvePolicyModelScanBudget({ env: {} }).walk
    const mine = buildPolicySourceIndex(root, walk),
      shared = buildRepoSourceIndex(root, walk)
    assert.equal(mine.truncated, false)
    assert.deepEqual(
      mine.files.map(f => f.rel),
      shared.files.map(f => f.rel),
    )
  })
})

test('read tiers: handler-shaped and server-language files first, UI and frontend paths last', () => {
  assert.equal(
    policyFileReadTier('packages/x/src/engine/core-modules/workspace/workspace.resolver.ts'),
    0,
  )
  assert.equal(policyFileReadTier('src/users/users.controller.ts'), 0)
  assert.equal(policyFileReadTier('src/auth/roles.guard.ts'), 0)
  assert.equal(policyFileReadTier('app/api/projects/route.ts'), 0)
  assert.equal(policyFileReadTier('app/(dash)/settings/actions.ts'), 0)
  assert.equal(policyFileReadTier('app/controllers/users_controller.rb'), 0)
  assert.equal(policyFileReadTier('internal/handlers/users.go'), 0)
  assert.equal(policyFileReadTier('packages/app-server/src/utils/strings.ts'), 1)
  assert.equal(policyFileReadTier('packages/core/src/utils/strings.ts'), 2)
  assert.equal(policyFileReadTier('packages/core/src/Widget.tsx'), 3)
  assert.equal(policyFileReadTier('packages/app-front/src/utils/strings.ts'), 3)
  for (const n of [
    'a.spec.ts',
    'a.test.tsx',
    'a.stories.tsx',
    'a.d.ts',
    'b.min.js',
    'x_test.go',
    'test_x.py',
    'x_spec.rb',
  ]) {
    assert.equal(isPolicyNoiseFile(n), true, n)
  }
  assert.equal(isPolicyNoiseFile('workspace.resolver.ts'), false)
})
