/**
 * GraphQL resolver sibling role attestation: every resolver operation is keyed on its own field, so a weakly guarded
 * mutation in a resolver file attests the admin floor of >= 2 admin-guarded mutations on the same resource stem in that
 * same file (any GraphQL mount path), bound as a kernel `scope: 'target'` white-box guard the untouched
 * `intra_tenant_rbac_bfla` kernel accepts. 0-FP controls: queries, a lone admin sibling, an explicitly guarded probed
 * mutation, a probed mutation off the resolver's resource stem, and a premise-only model (no weak-guard leads) attest nothing.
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
import type { RepoSourceIndex } from '../src/server/discovery/audit/data-access-obligations.ts'
import {
  attestSiblingRolePremise,
  resolveVerifiedRolePremise,
} from '../src/server/discovery/audit/sibling-role-attestation.ts'
import { autoResolvedRolePremises } from '../src/server/engine/tools/verify-finding-premises.ts'
import {
  evaluateIntraTenantRbac,
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
  type IntraTenantRolePremise,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'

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
    assert.equal(v.kernelPremise?.kind, 'whitebox_guard')
    if (v.kernelPremise?.kind === 'whitebox_guard') {
      assert.equal(v.kernelPremise.scope, 'target')
      assert.equal(v.kernelPremise.symbol, 'updateWorkspace')
      assert.equal(v.kernelPremise.file, RESOLVER_FILE)
      assert.equal(v.kernelPremise.requiredRole, 'admin')
      assert.ok(v.kernelPremise.line > 0)
    }
  }
  // The admin-guarded siblings keep resolving their own schema annotation.
  const own = resolveVerifiedRolePremise(m, 'POST /metadata#gql:mutation:deleteCurrentWorkspace')
  assert.equal(own?.kind, 'schema_role_annotation')
})

test('attestSiblingRolePremise attests a cited same-file admin resolver sibling as a kernel-bindable target guard', () => {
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
  assert.equal(res.kernelBindable, true)
  assert.deepEqual(res.handlerRoles, [])
  assert.deepEqual(res.siblingRoles, ['admin'])
  assert.equal(res.premise.kind, 'whitebox_guard')
  if (res.premise.kind === 'whitebox_guard') {
    assert.equal(res.premise.scope, 'target')
    assert.equal(res.premise.symbol, 'updateWorkspace')
    assert.match(res.premise.guardPattern, /deleteCurrentWorkspace/)
    assert.equal(res.premise.operationKey, 'POST /metadata#gql:mutation:updateWorkspace')
  }
  // The cited-ref attestation binds the same premise the omitted-ref auto-resolution resolves.
  const auto = resolveVerifiedRolePremise(
    modelOf(workspaceIndex),
    'POST /metadata#gql:mutation:updateWorkspace',
  )
  assert.deepEqual(res.premise, auto?.kernelPremise)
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

// ---- Kernel binding: the host-resolved premise through the untouched `intra_tenant_rbac_bfla` kernel. ----

const METADATA_KEY = 'POST /metadata#gql:mutation:updateWorkspace'
const tmpRepos: string[] = []
test.after(() => {
  for (const dir of tmpRepos) rmSync(dir, { recursive: true, force: true })
})
/** Materialize a source index as an on-disk repo (the verify_finding auto-resolution walks `repoRoot`). */
const repoOf = (index: RepoSourceIndex): string => {
  const root = mkdtempSync(join(tmpdir(), 'gql-resolver-sibling-'))
  tmpRepos.push(root)
  for (const f of index.files) {
    mkdirSync(dirname(join(root, f.rel)), { recursive: true })
    writeFileSync(join(root, f.rel), f.text)
  }
  return root
}

const admin = { actorPersona: 'org-a:admin', actorTenant: 'org-a', actorRole: 'admin' } as const
const member = { actorPersona: 'org-a:member', actorTenant: 'org-a', actorRole: 'member' } as const
const ex = (
  over: Partial<IntraTenantRbacExchange> & Pick<IntraTenantRbacExchange, 'exchangeId' | 'seq'>,
): IntraTenantRbacExchange => ({
  origin: 'http://127.0.0.1',
  method: 'POST',
  path: '/metadata',
  status: 200,
  actorPersona: null,
  actorTenant: null,
  actorRole: null,
  ...over,
})
const bearer = (who: string) => ({ requestHeaders: { authorization: `Bearer tok-${who}` } })
const setDefaultRole = (role: string) => ({
  query:
    'mutation UpdateWorkspace($data: UpdateWorkspaceInput!) { updateWorkspace(data: $data) { id defaultRole } }',
  variables: { data: { id: 'ws_1', defaultRole: role } },
})
const readWorkspace = { query: 'query CurrentWorkspace { currentWorkspace { id defaultRole } }' }
const workspaceState = (role: string, field = 'currentWorkspace') => ({
  data: { [field]: { id: 'ws_1', defaultRole: role } },
})
/** Mock BFLA: a member escalates the workspace default role via the unguarded `updateWorkspace` on `/metadata`. */
const updateWorkspaceBfla: Omit<IntraTenantRbacInput, 'premise'> = {
  privilegedControlExchange: ex({
    exchangeId: 'admin_control',
    seq: 1,
    ...admin,
    ...bearer('admin'),
    requestBody: setDefaultRole('admin'),
    responseJson: workspaceState('admin', 'updateWorkspace'),
  }),
  transcript: [
    ex({
      exchangeId: 'admin_reset',
      seq: 2,
      ...admin,
      ...bearer('admin'),
      requestBody: setDefaultRole('member'),
      responseJson: workspaceState('member', 'updateWorkspace'),
    }),
  ],
  beforeReadExchange: ex({
    exchangeId: 'before',
    seq: 3,
    ...admin,
    ...bearer('admin'),
    requestBody: readWorkspace,
    responseJson: workspaceState('member'),
  }),
  probeExchange: ex({
    exchangeId: 'member_probe',
    seq: 4,
    ...member,
    ...bearer('member'),
    requestBody: setDefaultRole('admin'),
    responseJson: workspaceState('admin', 'updateWorkspace'),
  }),
  afterReadExchange: ex({
    exchangeId: 'after',
    seq: 5,
    ...admin,
    ...bearer('admin'),
    requestBody: readWorkspace,
    responseJson: workspaceState('admin'),
  }),
  anonExchanges: [
    ex({
      exchangeId: 'anon',
      seq: 6,
      status: 401,
      requestBody: setDefaultRole('admin'),
      responseJson: { errors: [{ message: 'Unauthenticated' }] },
    }),
  ],
  targetTenant: 'org-a',
  readbackField: 'defaultRole',
}
const verdict = (
  premise: IntraTenantRolePremise | null,
  over: Partial<IntraTenantRbacInput> = {},
) => evaluateIntraTenantRbac({ ...updateWorkspaceBfla, premise, ...over })

test('verify_finding auto-resolution binds a target guard the untouched RBAC kernel confirms on /metadata', () => {
  const auto = autoResolvedRolePremises(repoOf(workspaceIndex), METADATA_KEY)
  assert.equal(auto.kind, 'sibling_handler_premise')
  const guard = auto.premises.find(p => p.kind === 'whitebox_guard' && p.scope === 'target')
  assert.ok(guard, 'resolver sibling group binds a target-scoped white-box guard')
  assert.equal(guard.operationKey, METADATA_KEY)
  const v = verdict(guard)
  assert.equal(v.confirmed, true, `${v.rejectedBy} ${v.reason}`)
  assert.equal(v.evidence.requiredRole, 'admin')
  assert.equal(v.evidence.premiseKind, 'whitebox_guard')
  // The cited-ref attestation premise confirms identically.
  const cited = attestSiblingRolePremise(
    '/nonexistent',
    'updateWorkspace',
    'deleteCurrentWorkspace',
    {
      index: workspaceIndex,
      operationKey: METADATA_KEY,
    },
  )
  assert.ok(cited.attested && cited.kernelBindable)
  assert.equal(verdict(cited.premise as IntraTenantRolePremise).confirmed, true)
  // Without the host premise the same transcript stays rejected (the pre-fix live failure).
  assert.equal(verdict(null).rejectedBy, 'missing_role_restriction_premise')
})

test('0 FP: queries and < 2 admin sibling resolvers bind no kernel premise and the kernel rejects', () => {
  const root = repoOf(workspaceIndex)
  assert.deepEqual(
    autoResolvedRolePremises(root, 'POST /metadata#gql:query:getWorkspace').premises,
    [],
  )
  // The mutation's target guard never transfers onto a read of the same resolver.
  const guard = autoResolvedRolePremises(root, METADATA_KEY).premises[0]!
  const readProbe = ex({
    exchangeId: 'member_read',
    seq: 4,
    ...member,
    ...bearer('member'),
    requestBody: readWorkspace,
    responseJson: workspaceState('member'),
  })
  const onRead = verdict(guard, { probeExchange: readProbe })
  assert.equal(onRead.confirmed, false)
  assert.equal(onRead.rejectedBy, 'premise_operation_mismatch')

  const lone = indexOf({
    [RESOLVER_FILE]: resolverClass('WorkspaceResolver', [
      mutation('updateWorkspace'),
      mutation('deleteCurrentWorkspace', ADMIN),
      query('getWorkspace'),
    ]),
  })
  const loneAuto = autoResolvedRolePremises(repoOf(lone), METADATA_KEY)
  assert.deepEqual(loneAuto.premises, [])
  const loneVerdict = verdict(loneAuto.premises[0] ?? null)
  assert.equal(loneVerdict.confirmed, false)
  assert.equal(loneVerdict.rejectedBy, 'missing_role_restriction_premise')
  const loneCited = attestSiblingRolePremise(
    '/nonexistent',
    'updateWorkspace',
    'deleteCurrentWorkspace',
    {
      index: lone,
      operationKey: METADATA_KEY,
    },
  )
  assert.equal(loneCited.attested, false)
})

// ---- Live Twenty shape: the NestJS resolver weak-guard lead carries NO route hint. ----

/** Strip every route hint from the `updateWorkspace` weak-guard lead (the live `workspace.resolver.ts` extraction). */
const withoutLeadRouteHint = (m: PolicyModel, symbol = 'updateWorkspace'): PolicyModel => ({
  ...m,
  guardLevelLeads: m.guardLevelLeads.map(l => {
    if (l.enclosingSymbol !== symbol) return l
    const { routeHint: _drop, ...rest } = l
    return rest
  }),
})

test('a route-hint-less resolver mutation lead binds by exact symbol and the untouched kernel confirms', () => {
  const m = withoutLeadRouteHint(modelOf(workspaceIndex))
  const lead = m.guardLevelLeads.find(l => l.enclosingSymbol === 'updateWorkspace')
  assert.ok(lead)
  assert.equal(lead.routeHint, undefined)
  assert.equal(lead.sensitivity, 'mutation')
  assert.equal(lead.guardStrengthTier === 'none' || lead.guardStrengthTier === 'authn_only', true)
  const v = resolveVerifiedRolePremise(m, METADATA_KEY)
  assert.ok(v)
  assert.equal(v.requiredRole, 'admin')
  assert.equal(v.resource, 'workspace')
  assert.equal(v.kernelPremise?.kind, 'whitebox_guard')
  const res = verdict(v.kernelPremise as IntraTenantRolePremise)
  assert.equal(res.confirmed, true, `${res.rejectedBy} ${res.reason}`)
})

test('0 FP: route-hint-less leads never bind a query, a read lead, or an ambiguous symbol', () => {
  const m = withoutLeadRouteHint(modelOf(workspaceIndex))
  assert.equal(resolveVerifiedRolePremise(m, 'POST /metadata#gql:query:updateWorkspace'), undefined)
  const asRead: PolicyModel = {
    ...m,
    guardLevelLeads: m.guardLevelLeads.map(l =>
      l.enclosingSymbol === 'updateWorkspace' ? { ...l, sensitivity: 'privileged_read' } : l,
    ),
  }
  assert.equal(resolveVerifiedRolePremise(asRead, METADATA_KEY), undefined)
  const lead = m.guardLevelLeads.find(l => l.enclosingSymbol === 'updateWorkspace')!
  const ambiguous: PolicyModel = {
    ...m,
    guardLevelLeads: [
      ...m.guardLevelLeads,
      { ...lead, id: `${lead.id}-dup`, file: 'packages/server/src/other/workspace.controller.ts' },
    ],
  }
  assert.equal(resolveVerifiedRolePremise(ambiguous, METADATA_KEY), undefined)
})
