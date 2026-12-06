/**
 * GraphQL resolver sibling role attestation: every resolver operation is keyed on its own field, so a weakly guarded
 * mutation in a resolver file attests the admin floor of >= 2 admin-guarded mutations on the same resource stem in that
 * same file (any GraphQL mount path). 0-FP controls: queries, a lone admin sibling, an explicitly guarded probed mutation,
 * a probed mutation off the resolver's resource stem, and a premise-only model (no weak-guard leads) attest nothing.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  extractPolicyModel,
  type PolicyModel,
} from '../src/server/discovery/audit/policy-model-extractor.ts'
import type { RepoSourceIndex } from '../src/server/discovery/audit/data-access-obligations.ts'
import {
  attestSiblingRolePremise,
  resolveVerifiedRolePremise,
} from '../src/server/discovery/audit/sibling-role-attestation.ts'

const RESOLVER_FILE = 'packages/server/src/engine/core-modules/workspace/workspace.resolver.ts'
const ACCESS_POLICY_GUARD = `
export const AccessPolicyGuard = (policy: AccessPolicy): Type<CanActivate> => {
  class AccessPolicyMixin implements CanActivate {
    async canActivate(context: ExecutionContext): Promise<boolean> {
      const ok = await this.permissions.hasAll(context, policy.requiredPermissionFlags)
      if (!ok) throw new ForbiddenException()
      return true
    }
  }
  return mixin(AccessPolicyMixin)
}
`
const ADMIN =
  'WorkspaceAuthGuard, AccessPolicyGuard({ requiredPermissionFlags: [PermissionFlagType.WORKSPACE] })'
const mutation = (name: string, guards = 'WorkspaceAuthGuard'): string => `
  @UseGuards(${guards})
  @Mutation(() => WorkspaceEntity)
  async ${name}(@Args('data') data: UpdateWorkspaceInput, @AuthWorkspace() { id }: WorkspaceEntity) {
    return this.svc.${name}(id, data)
  }
`
const query = (name: string): string => `
  @UseGuards(WorkspaceAuthGuard)
  @Query(() => WorkspaceEntity, { name: '${name}' })
  async ${name}(@AuthWorkspace() ws: WorkspaceEntity) {
    return ws
  }
`
const resolverClass = (cls: string, members: readonly string[]): string => `
import { UseGuards } from '@nestjs/common'
import { Args, Mutation, Query } from '@nestjs/graphql'
import { PermissionFlagType } from 'shared/constants'

@MetadataResolver(() => WorkspaceEntity)
export class ${cls} {
  constructor(private readonly svc: WorkspaceService) {}
${members.join('')}
}
`
const indexOf = (files: Readonly<Record<string, string>>): RepoSourceIndex => ({
  files: Object.entries({ ...files, 'src/guards/access-policy.guard.ts': ACCESS_POLICY_GUARD }).map(
    ([rel, text]) => ({ rel, ext: rel.slice(rel.lastIndexOf('.')), text }),
  ),
  truncated: false,
  bytesRead: 0,
})
const modelOf = (index: RepoSourceIndex): PolicyModel => extractPolicyModel({ index, env: {} })

/** Unguarded `updateWorkspace` beside 4 admin-guarded mutations (one off the resource stem) and a read query. */
const workspaceIndex = indexOf({
  [RESOLVER_FILE]: resolverClass('WorkspaceResolver', [
    mutation('updateWorkspace'),
    mutation('updateWorkspaceAllowedEmbeddingOrigins', ADMIN),
    mutation('updateWorkspaceIframeMediaPermissions', ADMIN),
    mutation('deleteCurrentWorkspace', ADMIN),
    mutation('checkCustomDomainValidRecords', ADMIN),
    query('getWorkspace'),
  ]),
})

test('unguarded resolver mutation resolves the admin floor of its same-file admin sibling mutations on any mount', () => {
  const m = modelOf(workspaceIndex)
  for (const key of [
    'POST /metadata#gql:mutation:updateWorkspace',
    'POST /graphql#gql:mutation:updateWorkspace',
  ]) {
    const v = resolveVerifiedRolePremise(m, key)
    assert.ok(v, key)
    assert.equal(v.requiredRole, 'admin')
    assert.equal(v.kind, 'sibling_handler_premise')
    assert.equal(v.resource, 'workspace')
    assert.equal(v.file, RESOLVER_FILE)
    assert.match(v.evidenceSummary, /updateWorkspace enforces no role guard/)
  }
  // The admin-guarded siblings keep resolving their own schema annotation.
  const own = resolveVerifiedRolePremise(m, 'POST /metadata#gql:mutation:deleteCurrentWorkspace')
  assert.equal(own?.kind, 'schema_role_annotation')
})

test('attestSiblingRolePremise attests a cited same-file admin resolver sibling (advisory, never kernel-bindable)', () => {
  const res = attestSiblingRolePremise(
    '/nonexistent',
    'updateWorkspace',
    'deleteCurrentWorkspace',
    {
      index: workspaceIndex,
      operationKey: 'POST /metadata#gql:mutation:updateWorkspace',
    },
  )
  assert.equal(res.attested, true)
  if (!res.attested) return
  assert.equal(res.requiredRole, 'admin')
  assert.equal(res.kernelBindable, false)
  assert.deepEqual(res.handlerRoles, [])
  assert.equal(res.premise.kind, 'whitebox_guard')
  if (res.premise.kind === 'whitebox_guard') {
    assert.equal(res.premise.scope, 'sibling')
    assert.equal(res.premise.symbol, 'deleteCurrentWorkspace')
    assert.equal(res.premise.operationKey, 'POST /metadata#gql:mutation:updateWorkspace')
  }
  // A full sibling route ref on another mount resolves the same sibling.
  const byRoute = attestSiblingRolePremise(
    '/nonexistent',
    'updateWorkspace',
    'POST /graphql#gql:mutation:updateWorkspaceAllowedEmbeddingOrigins',
    { index: workspaceIndex },
  )
  assert.equal(byRoute.attested, true)
})

test('0 FP: a read query in the same resolver file never attests a sibling premise', () => {
  const m = modelOf(workspaceIndex)
  assert.equal(resolveVerifiedRolePremise(m, 'POST /metadata#gql:query:getWorkspace'), undefined)
  assert.equal(resolveVerifiedRolePremise(m, 'POST /graphql#gql:query:getWorkspace'), undefined)
  const res = attestSiblingRolePremise('/nonexistent', 'getWorkspace', 'deleteCurrentWorkspace', {
    index: workspaceIndex,
  })
  assert.equal(res.attested, false)
})

test('0 FP: a single admin-guarded mutation in a mixed resolver file attests nothing', () => {
  const index = indexOf({
    [RESOLVER_FILE]: resolverClass('WorkspaceResolver', [
      mutation('updateWorkspace'),
      mutation('deleteCurrentWorkspace', ADMIN),
      mutation('checkCustomDomainValidRecords', ADMIN),
      query('getWorkspace'),
    ]),
  })
  assert.equal(
    resolveVerifiedRolePremise(modelOf(index), 'POST /metadata#gql:mutation:updateWorkspace'),
    undefined,
  )
  const res = attestSiblingRolePremise(
    '/nonexistent',
    'updateWorkspace',
    'deleteCurrentWorkspace',
    {
      index,
    },
  )
  assert.equal(res.attested, false)
})

test('0 FP: admin siblings in a different resolver file or a mutation off the resource stem attest nothing', () => {
  const split = indexOf({
    [RESOLVER_FILE]: resolverClass('WorkspaceResolver', [mutation('updateWorkspace')]),
    'packages/server/src/engine/core-modules/workspace/workspace-admin.resolver.ts': resolverClass(
      'WorkspaceAdminResolver',
      [
        mutation('deleteCurrentWorkspace', ADMIN),
        mutation('updateWorkspaceIframeMediaPermissions', ADMIN),
      ],
    ),
  })
  assert.equal(
    resolveVerifiedRolePremise(modelOf(split), 'POST /metadata#gql:mutation:updateWorkspace'),
    undefined,
  )
  const offStem = indexOf({
    [RESOLVER_FILE]: resolverClass('WorkspaceResolver', [
      mutation('updateProfile'),
      mutation('deleteCurrentWorkspace', ADMIN),
      mutation('updateWorkspaceIframeMediaPermissions', ADMIN),
    ]),
  })
  assert.equal(
    resolveVerifiedRolePremise(modelOf(offStem), 'POST /metadata#gql:mutation:updateProfile'),
    undefined,
  )
})

test('0 FP: an explicit own guard premise (member) or a premise-only model never resolves a sibling admin floor', () => {
  const m = modelOf(workspaceIndex)
  const memberOwn: PolicyModel = {
    ...m,
    rolePremises: [
      ...m.rolePremises,
      {
        kind: 'whitebox_guard_premise',
        resource: 'workspace',
        operationHint: 'POST /graphql#gql:mutation:updateWorkspace',
        requiredRoles: ['member'],
        file: RESOLVER_FILE,
        line: 9,
        evidenceSummary: 'member guard',
      },
    ],
  }
  assert.equal(
    resolveVerifiedRolePremise(memberOwn, 'POST /metadata#gql:mutation:updateWorkspace'),
    undefined,
  )
  assert.equal(
    resolveVerifiedRolePremise(
      { rolePremises: m.rolePremises },
      'POST /metadata#gql:mutation:updateWorkspace',
    ),
    undefined,
  )
})
