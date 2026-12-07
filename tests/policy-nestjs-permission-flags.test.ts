/**
 * NestJS declarative permission-flag access policies (`requiredPermissionFlags: [PermissionFlagType.X]`) bind an admin
 * `schema_role_annotation` premise onto the decorated GraphQL resolver / REST controller method when the repo's guard machinery
 * reads the key back; the static-flag guard factory (`SettingsPermissionGuard(PermissionFlagType.X)`) binds admin only once its
 * enforcing `canActivate` body is on disk (C6-P1).
 *
 * 0-FP controls: an empty flag list, a dynamic flag item, an ambiguous / missing policy constant, a policy no guard consumes,
 * a bare authn guard, an opt-out guard, and an undecorated sibling class all yield no admin premise.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  extractPolicyModel,
  type PolicyModel,
} from '../src/server/discovery/audit/policy-model-extractor.ts'
import { buildHostRolePremisesFromPolicy } from '../src/server/verify/inline/live-tenancy-verifier.ts'

type Files = Readonly<Record<string, string>>
/** Generic access-policy guard that enforces whatever flags the policy declares (the enforcement evidence). */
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
const modelOf = (files: Files, enforced = true): PolicyModel =>
  extractPolicyModel({
    index: {
      files: Object.entries({
        ...files,
        ...(enforced ? { 'src/guards/access-policy.guard.ts': ACCESS_POLICY_GUARD } : {}),
      }).map(([rel, text]) => ({
        rel,
        ext: rel.slice(rel.lastIndexOf('.')),
        text,
      })),
      truncated: false,
      bytesRead: 0,
    },
    env: {},
  })
const adminHints = (m: PolicyModel): string[] =>
  m.rolePremises
    .filter(p => p.requiredRoles.includes('admin'))
    .map(p => p.operationHint)
    .sort()

const policy = (flags: string): string => `{
      authPrincipals: { userSession: { standard: true, impersonated: true }, apiKey: true },
      requiredPermissionFlags: [${flags}],
    }`
const resolver = (guards: string, extra = ''): string => `
import { UseGuards } from '@nestjs/common'
import { Args, Mutation, Query } from '@nestjs/graphql'
import { PermissionFlagType } from 'shared/constants'
${extra}
@MetadataResolver(() => WorkspaceEntity)
export class WorkspaceSettingsResolver {
  constructor(private readonly svc: WorkspaceService) {}

  @UseGuards(${guards})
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

test('inline AccessPolicyGuard with a static requiredPermissionFlags list binds an admin premise on the mutation', () => {
  const m = modelOf({
    'packages/server/src/engine/core-modules/workspace/workspace.resolver.ts': resolver(
      `AccessPolicyGuard(${policy('PermissionFlagType.WORKSPACE')}), WorkspaceAuthGuard`,
    ),
  })
  assert.deepEqual(adminHints(m), ['POST /graphql#gql:mutation:updateWorkspace'])
  const p = m.rolePremises.find(
    x => x.operationHint === 'POST /graphql#gql:mutation:updateWorkspace',
  )!
  assert.equal(p.kind, 'schema_role_annotation')
  assert.match(p.evidenceSummary, /requiredPermissionFlags WORKSPACE requires admin/)
  const host = buildHostRolePremisesFromPolicy(m.rolePremises)
  assert.ok(host.some(h => h.operationKey === 'POST /graphql#gql:mutation:updateWorkspace'))
})

test('a policy constant (same file or a unique repo-wide definition) with multiple static flags resolves', () => {
  const local = resolver(
    'AccessPolicyGuard(WRITE_POLICY)',
    `const WRITE_POLICY: AccessPolicy = ${policy('PermissionFlagType.API_KEYS_AND_WEBHOOKS, PermissionFlagType.ROLES')}`,
  )
  assert.deepEqual(adminHints(modelOf({ 'src/ws/ws.resolver.ts': local })), [
    'POST /graphql#gql:mutation:updateWorkspace',
  ])
  const imported = modelOf({
    'src/ws/ws.resolver.ts': resolver('AccessPolicyGuard(SECURITY_POLICY)'),
    'src/ws/policies.ts': `export const SECURITY_POLICY = ${policy('PermissionFlagType.SECURITY')}`,
  })
  assert.deepEqual(adminHints(imported), ['POST /graphql#gql:mutation:updateWorkspace'])
})

test('class-level admin policy propagates to every operation; REST controllers bind METHOD /prefix/path', () => {
  const classLevel = `
@UseGuards(WorkspaceAuthGuard, AccessPolicyGuard(${policy('PermissionFlagType.SECURITY')}))
@Resolver()
export class SsoResolver {
  @Mutation(() => Boolean)
  async deleteSsoProvider(@Args('id') id: string) { return this.svc.delete(id) }
  @Query(() => [Sso], { name: 'listSsoProviders' })
  async list() { return this.svc.list() }
}
export class OpenSiblingResolver {
  @Query(() => [View])
  async views() { return this.svc.views() }
}
`
  const controller = `
@Controller('settings/billing')
export class BillingController {
  @UseGuards(AccessPolicyGuard(${policy('PermissionFlagType.BILLING')}))
  @Post('portal')
  async portal() { return this.svc.portal() }
  @Get('plans')
  async plans() { return this.svc.plans() }
}
`
  const m = modelOf({
    'src/sso/sso.resolver.ts': classLevel,
    'src/billing/billing.controller.ts': controller,
  })
  assert.deepEqual(adminHints(m), [
    'POST /graphql#gql:mutation:deleteSsoProvider',
    'POST /graphql#gql:query:listSsoProviders',
    'POST /settings/billing/portal',
  ])
})

test('negative (0 FP): empty / dynamic flags, ambiguous constants, bare and opt-out guards emit no admin premise', () => {
  const cases: readonly (readonly [string, Files])[] = [
    [
      'empty flag list',
      { 'a.resolver.ts': resolver(`AccessPolicyGuard(${policy('')}), ApplicationTargetGuard`) },
    ],
    ['bare authn guard', { 'a.resolver.ts': resolver('WorkspaceAuthGuard') }],
    [
      'one dynamic item among static flags',
      {
        'a.resolver.ts': resolver(
          `AccessPolicyGuard(${policy('PermissionFlagType.ROLES, flagFor(ctx)')})`,
        ),
      },
    ],
    [
      'dynamic flag item',
      { 'a.resolver.ts': resolver(`AccessPolicyGuard(${policy('...flags')})`) },
    ],
    [
      'opt-out guard',
      { 'a.resolver.ts': resolver(`NoPermissionGuard(${policy('PermissionFlagType.WORKSPACE')})`) },
    ],
    [
      'ambiguous imported constant',
      {
        'a.resolver.ts': resolver('AccessPolicyGuard(P)'),
        'p1.ts': `export const P = ${policy('PermissionFlagType.WORKSPACE')}`,
        'p2.ts': `export const P = ${policy('PermissionFlagType.UPLOAD_FILE')}`,
      },
    ],
    [
      'unresolved constant',
      {
        'a.resolver.ts': resolver(
          'AccessPolicyGuard(MISSING_POLICY)',
          '// requiredPermissionFlags',
        ),
      },
    ],
    [
      'flags outside a guard',
      {
        'a.resolver.ts': resolver(
          'WorkspaceAuthGuard',
          `const TOOL = ${policy('PermissionFlagType.WORKSPACE')}`,
        ),
      },
    ],
  ]
  for (const [label, files] of cases) assert.deepEqual(adminHints(modelOf(files)), [], label)
})

test('negative (0 FP): a static policy that no source reads back (no enforcement evidence) never restricts', () => {
  const r = resolver(`AccessPolicyGuard(${policy('PermissionFlagType.WORKSPACE')})`)
  assert.deepEqual(adminHints(modelOf({ 'a.resolver.ts': r }, false)), [])
  assert.deepEqual(adminHints(modelOf({ 'a.resolver.ts': r })), [
    'POST /graphql#gql:mutation:updateWorkspace',
  ])
})

const settingsGuardBody = `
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

test('SettingsPermissionGuard(PermissionFlagType.SECURITY) binds admin with its enforcing body on disk; a name alone never does', () => {
  const r = resolver('WorkspaceAuthGuard, SettingsPermissionGuard(PermissionFlagType.SECURITY)')
  const withBody = modelOf({
    'src/ws/ws.resolver.ts': r,
    'src/guards/settings-permission.guard.ts': settingsGuardBody,
  })
  assert.deepEqual(adminHints(withBody), ['POST /graphql#gql:mutation:updateWorkspace'])
  assert.deepEqual(
    adminHints(modelOf({ 'src/ws/ws.resolver.ts': r })),
    [],
    'unresolved guard body never restricts (C6-P1)',
  )
})

/** Repo role preset granting member-tier capabilities to the member role (structural attribution by its `label`). */
const MEMBER_PRESET = `
export const STANDARD_ROLES = [
  {
    label: 'Member',
    permissionFlags: [
      PermissionFlagType.AI,
      PermissionFlagType.WORKFLOWS,
      PermissionFlagType.VIEWS,
      PermissionFlagType.UPLOAD_FILE,
      PermissionFlagType.EXPORT_CSV,
      PermissionFlagType.SEND_EMAIL_TOOL,
    ],
  },
  { label: 'Admin', permissionFlags: [PermissionFlagType.ROLES, PermissionFlagType.SECURITY] },
]`

test('negative (0 FP): flags a repo preset grants to the member role never bind an admin premise', () => {
  for (const flags of [
    'PermissionFlagType.AI',
    'PermissionFlagType.WORKFLOWS',
    'PermissionFlagType.VIEWS',
    'PermissionFlagType.UPLOAD_FILE, PermissionFlagType.EXPORT_CSV',
    'PermissionFlagType.SEND_EMAIL_TOOL',
  ]) {
    const m = modelOf({
      'src/agent-chat/agent-chat-channel.resolver.ts': resolver(
        `WorkspaceAuthGuard, AccessPolicyGuard(${policy(flags)})`,
      ),
      'src/roles/standard-roles.ts': MEMBER_PRESET,
    })
    assert.deepEqual(adminHints(m), [], flags)
  }
  // Flag names never decide: without a member preset the same capability flag is admin-exclusive by repo structure.
  const noPreset = modelOf({
    'src/ws/ws.resolver.ts': resolver(`AccessPolicyGuard(${policy('PermissionFlagType.VIEWS')})`),
  })
  assert.deepEqual(adminHints(noPreset), ['POST /graphql#gql:mutation:updateWorkspace'])
})

test('flags no member preset grants keep their admin premise: SECURITY, AI_SETTINGS, a mixed list, a proven factory', () => {
  for (const flags of [
    'PermissionFlagType.SECURITY',
    'PermissionFlagType.AI_SETTINGS',
    'PermissionFlagType.AI, PermissionFlagType.ROLES',
  ]) {
    const m = modelOf({
      'src/ws/ws.resolver.ts': resolver(`AccessPolicyGuard(${policy(flags)})`),
      'src/roles/standard-roles.ts': MEMBER_PRESET,
    })
    assert.deepEqual(adminHints(m), ['POST /graphql#gql:mutation:updateWorkspace'], flags)
  }
  const mixed = modelOf({
    'src/ws/ws.resolver.ts': resolver(
      `AccessPolicyGuard(${policy('PermissionFlagType.AI, PermissionFlagType.ROLES')})`,
    ),
    'src/roles/standard-roles.ts': MEMBER_PRESET,
  })
  const p = mixed.rolePremises.find(x => x.requiredRoles.includes('admin'))!
  assert.match(p.evidenceSummary, /requiredPermissionFlags ROLES requires admin/)
  const settingsGuard = modelOf({
    'src/ws/ws.resolver.ts': resolver(
      'WorkspaceAuthGuard, SettingsPermissionGuard(PermissionFlagType.WORKSPACE)',
    ),
    'src/guards/settings-permission.guard.ts': settingsGuardBody,
  })
  assert.deepEqual(adminHints(settingsGuard), ['POST /graphql#gql:mutation:updateWorkspace'])
})
