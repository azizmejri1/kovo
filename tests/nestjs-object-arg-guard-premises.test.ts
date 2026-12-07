/**
 * NestJS GraphQL RBAC guards whose `canActivate` calls a permission helper with ONE options object
 * (`svc.userHasWorkspaceSettingPermission({ userWorkspaceId, setting, workspaceId, apiKeyId })`) are privilege checks: the body
 * classifier reads the object's property values like positional arguments, so static permission-flag guard factories
 * (`SettingsPermissionGuard(PermissionFlagType.WORKSPACE)`) bind admin premises instead of being stripped as non-role guards.
 * A `#gql:` ref cited on any transport mount (`/metadata`) matches its `/graphql` handler, and a failed sibling citation on an
 * RBAC oracle falls back to the operation's own verified premise (kernel re-validates every premise).
 *
 * 0-FP clean twins: auth-only guards, opt-out guards, a guard body not on disk, auth-only object-arg probes
 * (`isSessionValid({ req })`, spread `{ ...ctx }`), a check with no deny exit, reads / non-RBAC oracles, and an operation that
 * already carries a premise all bind nothing.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { classifyGuardBody } from '../src/server/discovery/audit/guard-body-liveness.ts'
import { nestGuardShape } from '../src/server/discovery/audit/policy-callee-guards.ts'
import {
  extractPolicyModel,
  type PolicyModel,
} from '../src/server/discovery/audit/policy-model-extractor.ts'
import {
  attestSiblingRolePremise,
  resolveVerifiedRolePremise,
} from '../src/server/discovery/audit/sibling-role-attestation.ts'
import {
  resolveHostRolePremises,
  type HostPremisesResolvedEvent,
} from '../src/server/engine/tools/verify-finding-premises.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { IntraTenantRolePremise } from '../src/server/kernel/index.ts'
import type { WitnessReplayRound } from '../src/server/verify/compiler/trace-witness-plan.ts'

type Files = Readonly<Record<string, string>>

const OBJECT_ARG_BODY = `
      const ctx = GqlExecutionContext.create(context)
      const workspaceId = ctx.getContext().req.workspace.id
      const userWorkspaceId = ctx.getContext().req.userWorkspaceId
      const apiKeyId = ctx.getContext().req.apiKey?.id
      const hasPermission = await this.permissionsService.userHasWorkspaceSettingPermission({
        userWorkspaceId,
        setting: requiredPermission,
        workspaceId,
        apiKeyId,
      })
      if (hasPermission === true) {
        return true
      }
      throw new PermissionsException('denied', PermissionsExceptionCode.PERMISSION_DENIED)
`
/** Block-bodied mixin guard factory with the object-argument permission helper call (the enforcing body on disk). */
const SETTINGS_GUARD = `
import { CanActivate, ExecutionContext, Injectable, mixin, Type } from '@nestjs/common'
import { GqlExecutionContext } from '@nestjs/graphql'
export const SettingsPermissionGuard = (requiredPermission: PermissionFlagType): Type<CanActivate> => {
  @Injectable()
  class SettingsPermissionMixin implements CanActivate {
    constructor(private readonly permissionsService: PermissionsService) {}

    async canActivate(context: ExecutionContext): Promise<boolean> {${OBJECT_ARG_BODY}    }
  }
  return mixin(SettingsPermissionMixin)
}
`
const API_KEY_RESOLVER = `
import { UseGuards } from '@nestjs/common'
import { Args, Mutation, Query } from '@nestjs/graphql'
@UseGuards(WorkspaceAuthGuard, SettingsPermissionGuard(PermissionFlagType.API_KEYS_AND_WEBHOOKS))
@MetadataResolver(() => ApiKey)
export class ApiKeyResolver {
  constructor(private readonly apiKeyService: ApiKeyService) {}

  @Mutation(() => ApiKey)
  async createApiKey(@Args('input') input: CreateApiKeyInput) {
    return this.apiKeyService.create(input)
  }

  @Mutation(() => ApiKey)
  async updateApiKey(@Args('input') input: UpdateApiKeyInput) {
    return this.apiKeyService.update(input)
  }

  @Mutation(() => ApiKey)
  async revokeApiKey(@Args('input') input: RevokeApiKeyInput) {
    return this.apiKeyService.revoke(input)
  }
}
`
const WORKSPACE_RESOLVER = `
import { UseGuards } from '@nestjs/common'
import { Args, Mutation, Query } from '@nestjs/graphql'
@MetadataResolver(() => WorkspaceEntity)
export class WorkspaceResolver {
  constructor(private readonly svc: WorkspaceService) {}

  @Mutation(() => WorkspaceEntity)
  @UseGuards(
    WorkspaceAuthGuard,
    SettingsPermissionGuard(PermissionFlagType.WORKSPACE),
  )
  async updateWorkspace(
    @Args('data') data: UpdateWorkspaceInput,
    @AuthWorkspace() { id }: WorkspaceEntity,
  ): Promise<WorkspaceEntity> {
    return this.svc.update(id, data)
  }

  @Query(() => UserEntity)
  @UseGuards(WorkspaceAuthGuard)
  async currentUser(@AuthUser() user: UserEntity) {
    return user
  }
}
`
/** Auth-only (workspace-member) operations: the clean twins of the governance mutations above. */
const MEMBER_RESOLVER = `
import { UseGuards } from '@nestjs/common'
import { Args, Mutation, Query } from '@nestjs/graphql'
@UseGuards(WorkspaceAuthGuard)
@MetadataResolver(() => ViewEntity)
export class ViewResolver {
  @Mutation(() => WorkspaceMember)
  async updateWorkspaceMemberSettings(@Args('input') input: UpdateMemberSettingsInput) {
    return this.svc.updateSettings(input)
  }

  @Mutation(() => Favorite)
  async createFavorite(@Args('input') input: CreateFavoriteInput) {
    return this.svc.createFavorite(input)
  }

  @Mutation(() => ViewEntity)
  async createView(@Args('input') input: CreateViewInput) {
    return this.svc.createView(input)
  }

  @Query(() => [ViewEntity])
  async findManyViews() {
    return this.svc.findMany()
  }
}
`
const WORKSPACE_AUTH_GUARD = `
export class WorkspaceAuthGuard implements CanActivate {
  canActivate(context: ExecutionContext): boolean {
    const request = GqlExecutionContext.create(context).getContext().req
    if (!request.workspace) throw new ForbiddenException()
    return true
  }
}
`
const ON_DISK: Files = {
  'packages/server/src/engine/guards/settings-permission.guard.ts': SETTINGS_GUARD,
  'packages/server/src/engine/guards/workspace-auth.guard.ts': WORKSPACE_AUTH_GUARD,
  'packages/server/src/engine/core-modules/api-key/api-key.resolver.ts': API_KEY_RESOLVER,
  'packages/server/src/engine/core-modules/workspace/workspace.resolver.ts': WORKSPACE_RESOLVER,
  'packages/server/src/engine/core-modules/view/view.resolver.ts': MEMBER_RESOLVER,
}

const modelOf = (files: Files): PolicyModel =>
  extractPolicyModel({
    index: {
      files: Object.entries(files).map(([rel, text]) => ({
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
  [
    ...new Set(
      m.rolePremises.filter(p => p.requiredRoles.includes('admin')).map(p => p.operationHint),
    ),
  ].sort()

const GOVERNANCE_MUTATIONS = [
  'POST /graphql#gql:mutation:createApiKey',
  'POST /graphql#gql:mutation:revokeApiKey',
  'POST /graphql#gql:mutation:updateApiKey',
  'POST /graphql#gql:mutation:updateWorkspace',
]

test('object-argument permission helper in canActivate is a privilege check (admin: true)', () => {
  assert.deepEqual(classifyGuardBody(OBJECT_ARG_BODY), {
    verdict: 'proven_enforced',
    admin: true,
    tenant: false,
  })
  const inline = classifyGuardBody(
    `if (!(await this.permissions.userHasWorkspaceSettingPermission({ userWorkspaceId, setting: flag }))) throw new ForbiddenException()\nreturn true`,
  )
  assert.equal(inline.admin, true)
})

test('negative (0 FP): auth-only object-arg probes, spread arguments, and a check with no deny exit are not admin', () => {
  const sessionOnly = classifyGuardBody(
    `if (!(await this.auth.isSessionValid({ req }))) throw new UnauthorizedException()\nreturn true`,
  )
  assert.equal(sessionOnly.admin, false, 'isSessionValid({ req })')
  const spread = classifyGuardBody(
    `if (!(await this.auth.userHasAccess({ ...ctx }))) throw new ForbiddenException()\nreturn true`,
  )
  assert.equal(spread.admin, false, 'spread object argument')
  const spreadWithKeys = classifyGuardBody(
    `if (!this.auth.isValid({ ...ctx, userWorkspaceId })) throw new ForbiddenException()\nreturn true`,
  )
  assert.equal(spreadWithKeys.admin, false, 'spread among named keys')
  const noDeny = classifyGuardBody(
    `const ok = await this.svc.userHasWorkspaceSettingPermission({ userWorkspaceId, setting: flag, workspaceId })\nthis.logger.log(ok)\nreturn true`,
  )
  assert.notEqual(noDeny.verdict, 'proven_enforced', 'no deny exit')
  assert.equal(noDeny.admin, false)
})

test('class-level and multi-line method-level governance guards bind admin premises on every governance mutation', () => {
  const m = modelOf(ON_DISK)
  assert.deepEqual(adminHints(m), GOVERNANCE_MUTATIONS)
  const verified = resolveVerifiedRolePremise(m, 'POST /metadata#gql:mutation:createApiKey')
  assert.equal(verified?.requiredRole, 'admin')
})

test('negative (0 FP): auth-only member mutations / queries never resolve an admin premise', () => {
  const m = modelOf(ON_DISK)
  for (const op of [
    'POST /graphql#gql:mutation:updateWorkspaceMemberSettings',
    'POST /graphql#gql:mutation:createFavorite',
    'POST /graphql#gql:mutation:createView',
    'POST /graphql#gql:query:currentUser',
    'POST /graphql#gql:query:findManyViews',
  ]) {
    assert.ok(!adminHints(m).includes(op), op)
    assert.equal(resolveVerifiedRolePremise(m, op), undefined, op)
  }
})

test('negative (0 FP): opt-out guards and a guard body not on disk bind nothing', () => {
  assert.equal(
    nestGuardShape('SettingsPermissionGuard(PermissionFlagType.WORKSPACE)').adminDefault,
    false,
    'no proven canActivate body and no member-grant evidence: never a role (fail closed)',
  )
  for (const optOut of ['NoPermissionGuard', 'CustomPermissionGuard']) {
    const resolver = WORKSPACE_RESOLVER.replace(
      'SettingsPermissionGuard(PermissionFlagType.WORKSPACE)',
      optOut,
    )
    const m = modelOf({
      ...ON_DISK,
      'packages/server/src/engine/core-modules/workspace/workspace.resolver.ts': resolver,
    })
    assert.ok(!adminHints(m).includes('POST /graphql#gql:mutation:updateWorkspace'), optOut)
  }
  const { 'packages/server/src/engine/guards/settings-permission.guard.ts': _guard, ...noBody } =
    ON_DISK
  assert.deepEqual(adminHints(modelOf(noBody)), [], 'unresolved guard body never restricts (C6-P1)')
})

// ---- verify_finding host premises (refs on disk) --------------------------------------------------------------

function roundWith(path: string, query: string): WitnessReplayRound {
  const factLog = new HostFactLog()
  factLog.recordExchange({
    exchangeId: 'probe_0',
    origin: 'http://app.test',
    method: 'POST',
    pathAndQuery: path,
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

function withRepo<T>(fn: (root: string) => T): T {
  const root = mkdtempSync(join(tmpdir(), 'kovo-nest-objarg-'))
  try {
    for (const [rel, text] of Object.entries(ON_DISK)) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), text, 'utf8')
    }
    return fn(root)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}

const replayOf = (query: string) => ({
  operationKey: 'POST /metadata',
  rounds: [roundWith('/metadata', query)],
})
const CREATE_API_KEY = 'mutation CreateApiKey { createApiKey(input: {}) { id } }'
const FIND_VIEWS = 'query FindManyViews { findManyViews { id } }'

function resolveWith(
  repoRoot: string,
  query: string,
  oracle: string,
  hostRolePremises: readonly IntraTenantRolePremise[] = [],
) {
  const events: HostPremisesResolvedEvent[] = []
  const deps = {
    repoRoot,
    hostRolePremises,
    emit: (e: { type: string }) => {
      if (e.type === 'swarm.verify_finding.host_premises_resolved')
        events.push(e as HostPremisesResolvedEvent)
    },
  }
  const refs = {
    handlerRef: 'POST /metadata#gql:mutation:createApiKey',
    siblingRef: 'NoSuchSiblingResolver',
  }
  return { out: resolveHostRolePremises(refs, deps, replayOf(query), oracle), events }
}

test('a /metadata#gql: handler ref matches the /graphql handler in sibling attestation', () => {
  withRepo(root => {
    const res = attestSiblingRolePremise(
      root,
      'POST /metadata#gql:mutation:createApiKey',
      'NoSuchSiblingResolver',
    )
    assert.equal(res.attested, false)
    assert.notEqual(res.attested ? '' : res.reason, 'handler_not_found')
  })
})

test('cited refs that fail to attest on an RBAC oracle fall back to the operation verified premise', () => {
  withRepo(root => {
    for (const oracle of ['intra_tenant_rbac_bfla', 'bfla']) {
      const { out, events } = resolveWith(root, CREATE_API_KEY, oracle)
      assert.equal(events.length, 1, oracle)
      assert.equal(events[0]!.resolved, true, oracle)
      assert.ok(out.premises.length > 0, oracle)
      assert.ok(
        out.premises.every(p => p.operationKey === 'POST /metadata#gql:mutation:createApiKey'),
      )
      assert.ok(
        out.premises.some(p => 'requiredRole' in p && p.requiredRole === 'admin'),
        oracle,
      )
    }
  })
})

test('negative (0 FP): reads, non-RBAC oracles, and an operation with an existing premise never take the fallback', () => {
  withRepo(root => {
    const query = resolveWith(root, FIND_VIEWS, 'intra_tenant_rbac_bfla')
    assert.equal(query.events.length, 0, 'query')
    assert.equal(query.out.premises.length, 0, 'query')
    const idor = resolveWith(root, CREATE_API_KEY, 'idor')
    assert.equal(idor.events.length, 0, 'idor')
    assert.equal(idor.out.premises.length, 0, 'idor')
    const existing = {
      kind: 'whitebox_guard',
      hostVerified: true,
      operationKey: 'POST /metadata#gql:mutation:createApiKey',
      requiredRole: 'owner',
      scope: 'target',
      file: 'x.ts',
      line: 1,
      symbol: 'x',
      guardPattern: 'x',
    } as unknown as IntraTenantRolePremise
    const pre = resolveWith(root, CREATE_API_KEY, 'intra_tenant_rbac_bfla', [existing])
    assert.equal(pre.events.length, 0, 'existing premise')
    assert.deepEqual(pre.out.premises, [existing])
  })
})
