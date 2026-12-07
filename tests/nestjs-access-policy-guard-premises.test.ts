/**
 * NestJS declarative access-policy guards (`@UseGuards(AccessPolicyGuard(POLICY))`, mixin guard factories delegating to a
 * policy service) bind admin role premises from STRUCTURE only: a delegating `canActivate` is resolved ONE hop into the in-repo
 * callee body, which `classifyGuardBody` classifies by its own deny exits and role / permission comparisons (never by the
 * callee's or its arguments' names); a multi-line guard decorator keeps its `@Mutation` route; generalized key consumers; and
 * static governance `requiredPermissionFlags` (inline, `Object.freeze`, `OBJ.PROP`). Sibling attestation normalizes qualified /
 * `#gql:` refs, exact multi-word resolver file stems and REST declarative-policy siblings.
 *
 * 0-FP clean twins: no callee body on disk, vacuous / ambiguous / return-only callees, authn-only callees, opt-out guards,
 * empty / capability-only flags, unread keys, key-name / constant-name shapes (`isAdminOnly`, `requiredRoles`,
 * `ADMIN_*_POLICY`), a vacuous policy guard, reads, `< 2` admin siblings and explicit non-RBAC oracles.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import {
  classifyGuardBody,
  collectGuardBodyVerdicts,
  MAX_VACUOUS_GUARD_FILES,
} from '../src/server/discovery/audit/guard-body-liveness.ts'
import { collectMixinFactoryVerdicts } from '../src/server/discovery/audit/policy-callee-guards.ts'
import {
  extractPolicyModel,
  type PolicyModel,
} from '../src/server/discovery/audit/policy-model-extractor.ts'
import { hasKeyConsumer } from '../src/server/discovery/audit/policy-nest-permission-flags.ts'
import type { RepoSourceIndex } from '../src/server/discovery/audit/data-access-obligations.ts'
import {
  attestSiblingRolePremise,
  resolveVerifiedRolePremise,
} from '../src/server/discovery/audit/sibling-role-attestation.ts'
import { resolveHostRolePremises } from '../src/server/engine/tools/verify-finding-premises.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { WitnessReplayRound } from '../src/server/verify/compiler/trace-witness-plan.ts'

type Files = Readonly<Record<string, string>>
const indexOf = (files: Files): RepoSourceIndex => ({
  files: Object.entries(files).map(([rel, text]) => ({
    rel,
    ext: rel.slice(rel.lastIndexOf('.')),
    text,
  })),
  truncated: false,
  bytesRead: 0,
})
const modelOf = (files: Files): PolicyModel =>
  extractPolicyModel({ index: indexOf(files), env: {} })
const adminHints = (m: PolicyModel): string[] =>
  m.rolePremises
    .filter(p => p.kind === 'schema_role_annotation' && p.requiredRoles.includes('admin'))
    .map(p => p.operationHint)
    .sort()

// ---- guard bodies --------------------------------------------------------------------------------------------------

/** Mixin guard factory delegating to a policy service; `body` is its `canActivate` body. */
const policyGuard = (body: string, name = 'AccessPolicyGuard'): string => `
export const ${name} = <T extends AccessPolicy>(policy: T): Type<CanActivate> => {
  class PolicyMixin implements CanActivate {
    constructor(private readonly accessPolicyService: AccessPolicyService) {}
    async canActivate(context: ExecutionContext): Promise<boolean> {
      const request = GqlExecutionContext.create(context).getContext().req
${body}
    }
  }
  return mixin(PolicyMixin)
}
`
const INLINE_DENY = `
      const allowed = await this.accessPolicyService.evaluateAccessPolicy({ policy, workspaceId: request.workspace.id, user: request.user })
      if (!allowed) throw new ForbiddenException()
      return true`
const DELEGATE_ONLY = `
      await this.accessPolicyService.assertRequestAccessPolicySatisfiedOrThrow({ policy, user: request.user })
      return true`
/** In-repo callee performing a real structural permission check (static role / flag operands) and a throwing deny exit. */
const POLICY_SERVICE = `
@Injectable()
export class AccessPolicyService {
  async assertRequestAccessPolicySatisfiedOrThrow({ policy, user }: { policy: AccessPolicy; user: UserEntity }): Promise<void> {
    const { requiredPermissionFlags = [] } = policy
    const member = await this.members.findOneOrFail({ where: { userId: user.id } })
    if (member.role !== WorkspaceRole.ADMIN && !requiredPermissionFlags.every(flag => member.permissions.includes(flag))) {
      throw new ForbiddenException()
    }
  }

  async evaluateAccessPolicy({ policy, user }: { policy: AccessPolicy; user: UserEntity }): Promise<boolean> {
    const member = await this.members.findOneOrFail({ where: { userId: user.id } })
    return member.role === WorkspaceRole.ADMIN
  }
}
`
const VACUOUS_SERVICE = `
export class AccessPolicyService {
  async assertRequestAccessPolicySatisfiedOrThrow(args: AccessPolicyArgs): Promise<void> {
    return
  }
}
`
/** Same structural check, but the callee only RETURNS its verdict: a discarded result never denies. */
const RETURN_ONLY_SERVICE = `
export class AccessPolicyService {
  async assertRequestAccessPolicySatisfiedOrThrow({ user }: AccessPolicyArgs): Promise<boolean> {
    return user.role === WorkspaceRole.ADMIN
  }
}
`
const SESSION_SERVICE = `
export class SessionService {
  async assertSessionValid({ req, token }: SessionArgs): Promise<void> {
    if (!req.session || req.session.token !== token) throw new UnauthorizedException()
  }
}
`
const verdictOf = (files: readonly string[], name = 'AccessPolicyGuard') =>
  collectGuardBodyVerdicts(files.map(text => ({ text }))).get(name)
const ADMIN_PROVEN = { verdict: 'proven_enforced', admin: true, tenant: false }

test('policy delegate guards: admin only from the structural 1-hop callee body; no callee on disk stays admin:false', () => {
  // No callee body on disk: a delegating canActivate stays unknown / admin:false whatever the callee is called (C6-P1).
  assert.deepEqual(verdictOf([policyGuard(DELEGATE_ONLY)]), {
    verdict: 'unknown',
    admin: false,
    tenant: false,
  })
  assert.equal(verdictOf([policyGuard(INLINE_DENY)])?.admin, false, 'bound result, no callee body')
  // The in-repo callee body performs a structural permission comparison + throw: that body, not a name, proves admin.
  assert.deepEqual(verdictOf([policyGuard(DELEGATE_ONLY), POLICY_SERVICE]), ADMIN_PROVEN)
  // A bound result the caller denies on: the callee's returned verdict decides (a structural role comparison).
  assert.deepEqual(verdictOf([policyGuard(INLINE_DENY), POLICY_SERVICE]), ADMIN_PROVEN)
  // A returned delegate result decides too.
  const returned = policyGuard(
    '      return this.accessPolicyService.evaluateAccessPolicy({ policy, user: request.user })',
  )
  assert.equal(verdictOf([returned])?.admin, false)
  assert.equal(verdictOf([returned, POLICY_SERVICE])?.admin, true)
  // Concise-arrow mixin factories resolve the callee across the whole index too.
  const arrow = `export const AccessPolicyGuard = (policy: AccessPolicy): Type<CanActivate> => mixin(class implements CanActivate {
  async canActivate(context: ExecutionContext): Promise<boolean> {
    await this.accessPolicyService.assertRequestAccessPolicySatisfiedOrThrow({ policy, user: context.user })
    return true
  }
})`
  const mixinAdmin = (files: readonly string[]) =>
    collectMixinFactoryVerdicts(files.map(text => ({ text }))).get('AccessPolicyGuard')?.admin
  assert.equal(mixinAdmin([arrow, POLICY_SERVICE]), true)
  assert.equal(mixinAdmin([arrow]), false)
  // The callee index is the caller's already-budgeted repo index: no second silent file cut drops a late callee
  // (27k-file monorepos), while a vacuous late callee still fails closed.
  const filler = Array.from({ length: MAX_VACUOUS_GUARD_FILES + 1 }, () => '')
  assert.equal(
    mixinAdmin([arrow, ...filler, POLICY_SERVICE]),
    true,
    'callee past the guard-scan file budget',
  )
  assert.equal(
    mixinAdmin([arrow, ...filler, VACUOUS_SERVICE]),
    false,
    'vacuous callee past the budget',
  )
  // Fail closed: vacuous callee, a return-only callee whose result is discarded, two disagreeing callee definitions.
  assert.equal(verdictOf([policyGuard(DELEGATE_ONLY), VACUOUS_SERVICE])?.verdict, 'unknown')
  assert.equal(verdictOf([policyGuard(DELEGATE_ONLY), RETURN_ONLY_SERVICE])?.verdict, 'unknown')
  assert.equal(
    verdictOf([policyGuard(DELEGATE_ONLY), POLICY_SERVICE, VACUOUS_SERVICE])?.verdict,
    'unknown',
  )
  // A bound result the caller never checks is a discarded result.
  const unchecked = policyGuard(`
      const result = await this.accessPolicyService.evaluateAccessPolicy({ policy, user: request.user })
      return true`)
  assert.equal(verdictOf([unchecked, POLICY_SERVICE])?.verdict, 'unknown')
  // Authentication-only callees never carry a privilege subject.
  const authn = policyGuard(`
      await this.sessionService.assertSessionValid({ req: request, token: request.token })
      return true`)
  assert.deepEqual(verdictOf([authn, SESSION_SERVICE]), {
    verdict: 'proven_enforced',
    admin: false,
    tenant: false,
  })
  // Asserting / policy-named calls never imply privilege by name alone.
  for (const body of [
    'if (!this.auth.assertAuthenticated(request)) throw new UnauthorizedException()\nreturn true',
    'const ok = await verifyJwt(token, secret)\nif (!ok) throw new UnauthorizedException()\nreturn true',
    'const ok = await this.svc.assertAccessPolicy({ policy, user: request.user })\nif (!ok) throw new ForbiddenException()',
    'await this.svc.assertWorkspacePolicy({ ...ctx })\nif (!ok) throw new ForbiddenException()',
  ])
    assert.equal(classifyGuardBody(body).admin, false, body)
  assert.equal(
    verdictOf([policyGuard('      return true', 'NoPermissionGuard')], 'NoPermissionGuard')
      ?.verdict,
    'vacuous',
  )
})

// ---- declarative policies on resolvers / controllers -------------------------------------------------------------

const GUARD_FILE = 'packages/server/src/engine/guards/access-policy.guard.ts'
const SERVICE_FILE = 'packages/server/src/engine/guards/access-policy.service.ts'
const RESOLVER_FILE = 'packages/server/src/engine/core-modules/workspace/workspace.resolver.ts'
const PROVEN_GUARD = { [GUARD_FILE]: policyGuard(DELEGATE_ONLY), [SERVICE_FILE]: POLICY_SERVICE }
const multiLineResolver = (policy: string, extra = ''): string => `
import { UseGuards } from '@nestjs/common'
${extra}
@Resolver(() => WorkspaceEntity)
export class WorkspaceResolver {
  @Mutation(() => WorkspaceEntity)
  @UseGuards(
    WorkspaceAuthGuard,
    AccessPolicyGuard(${policy}),
  )
  async updateWorkspace(@Args('data') data: UpdateWorkspaceInput) {
    return this.workspaceService.updateWorkspace(data)
  }
}
`
const INLINE_POLICY = (flags: string) => `{
      // settings surface: interactive sessions and API keys
      authPrincipals: { userSession: { standard: true }, apiKey: true },
      /* governance */ requiredPermissionFlags: [${flags}],
    }`
const UPDATE_KEY = 'POST /graphql#gql:mutation:updateWorkspace'
/** Repo role preset granting the AI capability to the member role: the structural evidence (flag names never decide). */
const MEMBER_PRESET = {
  'packages/server/src/engine/roles/standard-roles.ts': `export const STANDARD_ROLES = [
  { label: 'Member', permissionFlags: [PermissionFlagType.AI] },
  { label: 'Admin', permissionFlags: [PermissionFlagType.AI, PermissionFlagType.WORKSPACE] },
]`,
}

test('multi-line @UseGuards(AccessPolicyGuard({ .. })) keeps its @Mutation route, binds admin, and leaves the lead list', () => {
  const m = modelOf({
    ...PROVEN_GUARD,
    [RESOLVER_FILE]: multiLineResolver(INLINE_POLICY('PermissionFlagType.WORKSPACE')),
  })
  assert.deepEqual(adminHints(m), [UPDATE_KEY])
  assert.ok(!m.guardLevelLeads.some(l => l.enclosingSymbol === 'updateWorkspace'))
  assert.equal(m.guardTierCounts.role_perm >= 1, true)
  // Capability-only twin: no premise, so the handler is a weak lead that still carries its @Mutation route (lookback intact),
  // and nested policy properties are never mistaken for handlers.
  const cap = modelOf({
    ...PROVEN_GUARD,
    ...MEMBER_PRESET,
    [RESOLVER_FILE]: multiLineResolver(INLINE_POLICY('PermissionFlagType.AI')),
  })
  assert.deepEqual(adminHints(cap), [])
  const lead = cap.guardLevelLeads.find(l => l.enclosingSymbol === 'updateWorkspace')
  assert.equal(lead?.routeHint, UPDATE_KEY)
  assert.ok(!cap.guardLevelLeads.some(l => /authPrincipals|userSession/.test(l.enclosingSymbol)))
})

test('hasKeyConsumer reads member / bracket / destructuring consumers, never literal declarations', () => {
  const k = 'requiredPermissionFlags'
  const yes = [
    'const flags = policy?.requiredPermissionFlags ?? []',
    "const flags = policy['requiredPermissionFlags']",
    'const { requiredPermissionFlags: flags } = policy',
    'const { policy: { requiredPermissionFlags } } = ctx',
    'const { requiredPermissionFlags = [] }: AccessPolicy = policy',
    'const check = ({ requiredPermissionFlags }: AccessPolicy) => requiredPermissionFlags.length > 0',
  ]
  for (const text of yes) assert.equal(hasKeyConsumer([{ text }], k), true, text)
  const no = [
    'const POLICY = { requiredPermissionFlags: [PermissionFlagType.SECURITY] }',
    'return { requiredPermissionFlags }\n}',
    'const P = { isAdminOnly: true, requiredPermissionFlags: [] }',
    '// policy.requiredPermissionFlagsLegacy is gone',
  ]
  for (const text of no) assert.equal(hasKeyConsumer([{ text }], k), false, text)
  assert.equal(hasKeyConsumer([{ text: 'const P = { isAdminOnly: true }' }], 'isAdminOnly'), false)
})

const POLICY_FILE = 'packages/server/src/engine/guards/access-policies.ts'
const constResolver = (constName: string, guard = 'AccessPolicyGuard'): string => `
import { ${constName} } from '../../guards/access-policies'
@Resolver(() => WorkspaceEntity)
export class WorkspaceResolver {
  @UseGuards(WorkspaceAuthGuard, ${guard}(${constName}))
  @Mutation(() => WorkspaceEntity)
  async updateWorkspace(@Args('data') data: UpdateWorkspaceInput) {
    return this.workspaceService.updateWorkspace(data)
  }
}
`
/** A policy guard enforcing whatever keys it reads back (the enforcement evidence), body NOT proven (no deny on disk). */
const KEY_READER = `
export const readPolicy = (policy: AccessPolicy) => {
  const { isAdminOnly, requiredRoles } = policy
  return { isAdminOnly, requiredRoles, flags: policy.requiredPermissionFlags }
}
`
const shapeHints = (constName: string, policies: string, extra: Files = {}): string[] =>
  adminHints(
    modelOf({
      [POLICY_FILE]: policies,
      [RESOLVER_FILE]: constResolver(constName),
      'packages/server/src/engine/guards/policy-reader.ts': KEY_READER,
      ...extra,
    }),
  )

test('declarative governance flags bind admin: inline, Object.freeze and OBJ.PROP constants', () => {
  assert.deepEqual(
    shapeHints(
      'SECURITY_POLICY',
      'export const SECURITY_POLICY = Object.freeze({ requiredPermissionFlags: [PermissionFlagType.SECURITY] } as const)',
    ),
    [UPDATE_KEY],
  )
  assert.deepEqual(
    shapeHints(
      'POLICIES.SECURITY',
      'export const POLICIES = { SECURITY: { /* settings */ requiredPermissionFlags: [PermissionFlagType.SECURITY] } }',
    ),
    [UPDATE_KEY],
  )
})

test('0 FP: empty / capability flags, key- and constant-name shapes, opt-out, unread keys, and vacuous guards bind nothing', () => {
  const empty = 'export const ADMIN_PANEL_ACCESS_POLICY = { requiredPermissionFlags: [] }'
  assert.deepEqual(shapeHints('ADMIN_PANEL_ACCESS_POLICY', empty, PROVEN_GUARD), [])
  const capability =
    'export const ADMIN_AI_POLICY = { requiredPermissionFlags: [PermissionFlagType.AI] }'
  assert.deepEqual(
    shapeHints('ADMIN_AI_POLICY', capability, { ...PROVEN_GUARD, ...MEMBER_PRESET }),
    [],
  )
  const standard = 'export const STANDARD_ACCESS_POLICY = { authPrincipals: { userSession: true } }'
  assert.deepEqual(shapeHints('STANDARD_ACCESS_POLICY', standard, PROVEN_GUARD), [])
  const off =
    'export const SETTINGS_ACCESS_POLICY = { isAdminOnly: false, requiredRoles: [WorkspaceRole.MEMBER] }'
  assert.deepEqual(shapeHints('SETTINGS_ACCESS_POLICY', off, PROVEN_GUARD), [])
  const mixedRoles =
    'export const P = { requiredRoles: [WorkspaceRole.ADMIN, WorkspaceRole.MEMBER] }'
  assert.deepEqual(shapeHints('P', mixedRoles), [])
  // Key names and constant names never decide privilege, even when the key is read back and the guard body is proven.
  for (const policy of [
    'export const ADMIN_PANEL_ACCESS_POLICY = { isAdminOnly: true }',
    'export const ADMIN_PANEL_ACCESS_POLICY: AccessPolicy = { requiredRoles: [WorkspaceRole.ADMIN, WorkspaceRole.OWNER] }',
    'export const ADMIN_PANEL_ACCESS_POLICY = defineAccessPolicy({ apiKey: false })',
  ])
    assert.deepEqual(shapeHints('ADMIN_PANEL_ACCESS_POLICY', policy, PROVEN_GUARD), [], policy)
  for (const optOut of ['NoPermissionGuard', 'CustomPermissionGuard']) {
    const m = modelOf({
      [POLICY_FILE]: 'export const ADMIN_PANEL_ACCESS_POLICY = { isAdminOnly: true }',
      [RESOLVER_FILE]: constResolver('ADMIN_PANEL_ACCESS_POLICY', optOut),
      'packages/server/src/engine/guards/policy-reader.ts': KEY_READER,
      ...PROVEN_GUARD,
    })
    assert.deepEqual(adminHints(m), [], optOut)
  }
  // No source reads the key back: a declared key is not enforcement.
  const unread = modelOf({
    [POLICY_FILE]: 'export const ADMIN_PANEL_ACCESS_POLICY = { isAdminOnly: true }',
    [RESOLVER_FILE]: constResolver('ADMIN_PANEL_ACCESS_POLICY'),
  })
  assert.deepEqual(adminHints(unread), [])
  // A vacuous policy guard (canActivate grants unconditionally) never restricts, whatever its policy declares.
  const vacuous = modelOf({
    [POLICY_FILE]: 'export const ADMIN_PANEL_ACCESS_POLICY = { isAdminOnly: true }',
    [RESOLVER_FILE]: constResolver('ADMIN_PANEL_ACCESS_POLICY'),
    'packages/server/src/engine/guards/policy-reader.ts': KEY_READER,
    [GUARD_FILE]: policyGuard('      return true'),
  })
  assert.deepEqual(adminHints(vacuous), [])
  // Role-named policy whose guard body is unresolved: the name alone never certifies.
  assert.deepEqual(
    shapeHints(
      'ADMIN_PANEL_ACCESS_POLICY',
      'export const ADMIN_PANEL_ACCESS_POLICY = defineAccessPolicy({ apiKey: false })',
    ),
    [],
  )
})

// ---- sibling attestation & verify_finding host premises ----------------------------------------------------------

const ADMIN_FLAGS = 'AccessPolicyGuard({ requiredPermissionFlags: [PermissionFlagType.WORKSPACE] })'
const mutation = (name: string, guards = 'WorkspaceAuthGuard'): string => `
  @UseGuards(${guards})
  @Mutation(() => WorkspaceEntity)
  async ${name}(@Args('data') data: UpdateInput) {
    return this.svc.${name}(data)
  }
`
const query = (name: string): string => `
  @UseGuards(WorkspaceAuthGuard)
  @Query(() => WorkspaceEntity)
  async ${name}() {
    return this.svc.${name}()
  }
`
const resolverClass = (cls: string, members: readonly string[]): string => `
@Resolver(() => WorkspaceEntity)
export class ${cls} {
${members.join('')}
}
`
const INVITE_FILE =
  'packages/server/src/engine/core-modules/workspace-invitation/workspace-invitation.resolver.ts'
const sibFiles: Files = {
  ...PROVEN_GUARD,
  [RESOLVER_FILE]: resolverClass('WorkspaceResolver', [
    mutation('updateWorkspace'),
    mutation('deleteWorkspace', `WorkspaceAuthGuard, ${ADMIN_FLAGS}`),
    mutation('activateWorkspace', `WorkspaceAuthGuard, ${ADMIN_FLAGS}`),
    query('getWorkspace'),
  ]),
  [INVITE_FILE]: resolverClass('WorkspaceInvitationResolver', [
    mutation('resendWorkspaceInvitation'),
    mutation('sendWorkspaceInvitations', `WorkspaceAuthGuard, ${ADMIN_FLAGS}`),
    mutation('deleteWorkspaceInvitation', `WorkspaceAuthGuard, ${ADMIN_FLAGS}`),
  ]),
  'packages/server/src/engine/core-modules/approved-access/approved-access.controller.ts': `
@Controller('rest/approved-access')
export class ApprovedAccessController {
  @Post('domains')
  @UseGuards(WorkspaceAuthGuard)
  async createApprovedDomain(@Body() body: CreateInput) {
    return this.svc.createApprovedDomain(body)
  }

  @Delete('domains/:id')
  @UseGuards(WorkspaceAuthGuard, ${ADMIN_FLAGS})
  async deleteApprovedDomain(@Param('id') id: string) {
    return this.svc.deleteApprovedDomain(id)
  }
}
`,
  'packages/server/src/engine/guards/policy-reader.ts': KEY_READER,
}
const sibIndex = indexOf(sibFiles)
const METADATA = (op: string, kind = 'mutation') => `POST /metadata#gql:${kind}:${op}`

test('attestSiblingRolePremise: qualified refs, #gql: refs, exact multi-word resolver file stem, REST declarative-policy siblings', () => {
  const model = extractPolicyModel({ index: sibIndex, env: {} })
  const cases: Array<[string, string, string]> = [
    [
      'WorkspaceResolver.updateWorkspace',
      'WorkspaceResolver.deleteWorkspace',
      METADATA('updateWorkspace'),
    ],
    [
      'POST /metadata#gql:mutation:updateWorkspace',
      'POST /metadata#gql:mutation:activateWorkspace',
      METADATA('updateWorkspace'),
    ],
    // Multi-word resolver file: the probed and sibling ops name the exact file stem (`workspaceinvitation`).
    [
      'resendWorkspaceInvitation',
      `${INVITE_FILE}:sendWorkspaceInvitations`,
      METADATA('resendWorkspaceInvitation'),
    ],
  ]
  for (const [handler, sibling, operationKey] of cases) {
    const res = attestSiblingRolePremise('/nonexistent', handler, sibling, { model, operationKey })
    assert.ok(res.attested && res.kernelBindable, `${handler} <- ${sibling}`)
    assert.equal(res.requiredRole, 'admin')
  }
  assert.equal(
    resolveVerifiedRolePremise(model, METADATA('resendWorkspaceInvitation'))?.requiredRole,
    'admin',
  )
  // Clean twin: ops naming only a word of the multi-word file stem (`invitation`) form no structural sibling group.
  const partialStem = extractPolicyModel({
    index: indexOf({
      ...sibFiles,
      [INVITE_FILE]: resolverClass('WorkspaceInvitationResolver', [
        mutation('resendInvitation'),
        mutation('sendInvitations', `WorkspaceAuthGuard, ${ADMIN_FLAGS}`),
        mutation('deleteInvitation', `WorkspaceAuthGuard, ${ADMIN_FLAGS}`),
      ]),
    }),
    env: {},
  })
  assert.equal(resolveVerifiedRolePremise(partialStem, METADATA('resendInvitation')), undefined)
  const partial = attestSiblingRolePremise(
    '/nonexistent',
    'resendInvitation',
    `${INVITE_FILE}:sendInvitations`,
    { model: partialStem, operationKey: METADATA('resendInvitation') },
  )
  assert.equal(partial.attested, false)
  // REST: the sibling controller method carries only its declarative policy premise (no role rule).
  const rest = attestSiblingRolePremise(
    '/nonexistent',
    'ApprovedAccessController.createApprovedDomain',
    'deleteApprovedDomain',
    { model, operationKey: 'POST /rest/approved-access/domains' },
  )
  assert.ok(rest.attested, 'REST declarative-policy sibling attests')
  assert.equal(rest.premise.kind === 'whitebox_guard' && rest.premise.scope, 'sibling')
  // Clean twins: a read handler, a single admin sibling, an equally guarded handler.
  const read = attestSiblingRolePremise('/nonexistent', 'getWorkspace', 'deleteWorkspace', {
    model,
    operationKey: METADATA('getWorkspace', 'query'),
  })
  assert.equal(read.attested, false)
  const lone = extractPolicyModel({
    index: indexOf({
      ...PROVEN_GUARD,
      [RESOLVER_FILE]: resolverClass('WorkspaceResolver', [
        mutation('updateWorkspace'),
        mutation('deleteWorkspace', `WorkspaceAuthGuard, ${ADMIN_FLAGS}`),
      ]),
    }),
    env: {},
  })
  const one = attestSiblingRolePremise(
    '/nonexistent',
    'updateWorkspace',
    'WorkspaceResolver.deleteWorkspace',
    {
      model: lone,
      operationKey: METADATA('updateWorkspace'),
    },
  )
  assert.equal(one.attested, false)
  const capOnly = extractPolicyModel({
    index: indexOf({
      ...sibFiles,
      ...MEMBER_PRESET,
      [RESOLVER_FILE]: resolverClass('WorkspaceResolver', [
        mutation('updateWorkspace'),
        mutation(
          'deleteWorkspace',
          'AccessPolicyGuard({ requiredPermissionFlags: [PermissionFlagType.AI] })',
        ),
        mutation(
          'activateWorkspace',
          'AccessPolicyGuard({ requiredPermissionFlags: [PermissionFlagType.AI] })',
        ),
      ]),
    }),
    env: {},
  })
  assert.equal(resolveVerifiedRolePremise(capOnly, METADATA('updateWorkspace')), undefined)
})

const tmpRepos: string[] = []
test.after(() => {
  for (const dir of tmpRepos) rmSync(dir, { recursive: true, force: true })
})
const repoOf = (files: Files): string => {
  const root = mkdtempSync(join(tmpdir(), 'nest-access-policy-'))
  tmpRepos.push(root)
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}
function roundWith(query: string): WitnessReplayRound {
  const factLog = new HostFactLog()
  factLog.recordExchange({
    exchangeId: 'probe_0',
    origin: 'http://app.test',
    method: 'POST',
    pathAndQuery: '/metadata',
    status: 200,
    requestHeaders: { 'content-type': 'application/json' },
    rawRequestBody: JSON.stringify({ query, variables: {} }),
    responseHeaders: { 'content-type': 'application/json' },
    rawResponseBody: '{"data":{}}',
    actor: 'member',
  })
  return {
    round: 0,
    factLog,
    mintLedger: [],
    victimCanary: 'canary',
    mutationCanary: null,
    arms: { attacker_probe: 'probe_0' },
    hops: [],
    capabilities: [],
    reboundEntityIds: 0,
  }
}
const replayOf = (query: string) => ({ operationKey: 'POST /metadata', rounds: [roundWith(query)] })

test('resolveHostRolePremises: a failed cited ref with an omitted oracle falls back to the verified premise; clean twins bind 0', () => {
  const root = repoOf(sibFiles)
  const refs = { handlerRef: 'WorkspaceResolver.updateWorkspace', siblingRef: 'NoSuchSibling' }
  const UPDATE = 'mutation UpdateWorkspace { updateWorkspace(data: {}) { id } }'
  const bound = resolveHostRolePremises(refs, { repoRoot: root }, replayOf(UPDATE), undefined)
  assert.ok(bound.premises.length > 0, 'omitted oracle is an RBAC verdict: fallback binds')
  assert.ok(bound.premises.every(p => p.operationKey === METADATA('updateWorkspace')))
  // Qualified cited refs attest directly (memoized model, no per-verdict repo walk).
  const cited = resolveHostRolePremises(
    {
      handlerRef: 'WorkspaceResolver.updateWorkspace',
      siblingRef: 'WorkspaceResolver.deleteWorkspace',
    },
    { repoRoot: root },
    replayOf(UPDATE),
    'intra_tenant_rbac_bfla',
  )
  assert.ok(cited.premises.some(p => p.kind === 'whitebox_guard' && p.scope === 'target'))
  // Explicit non-RBAC oracle and a read query never fall back.
  assert.deepEqual(
    resolveHostRolePremises(refs, { repoRoot: root }, replayOf(UPDATE), 'idor').premises,
    [],
  )
  const READ = 'query GetWorkspace { getWorkspace { id } }'
  assert.deepEqual(
    resolveHostRolePremises(refs, { repoRoot: root }, replayOf(READ), undefined).premises,
    [],
  )
})
