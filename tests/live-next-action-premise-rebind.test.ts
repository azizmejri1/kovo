/**
 * Live on-demand Next.js Server Action premise write-back (control vs. variant, framework grammar only):
 *   - a session policy surface frozen at T=0 (no Phase-0 pairing for an export) binds nothing on the export's live
 *     `POST <page>#next-action:<id>` key; after `rebindLiveServerAction` (CAM on-demand pairing / REPL `ctx.nextAction`)
 *     the export's own white-box premise binds that key, the CAM path emits the rebound counter, a repeat pairing is a
 *     no-op, a shared export name / a different Phase-0 id fails closed, and session release detaches the rebinder;
 *   - bounded 2-hop structural wrapper forwarding guards (3 hops and other-slot forwarding mint nothing);
 *   - the role-premise projection keeps an attested sibling premise on any resource name, with no resource-name
 *     vocabulary (unattested sibling inference with no role-defining effect still binds nothing);
 *   - a multiplexed action module with ONE admin-or-higher guarded sibling attests its lone weak mutation only.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { RepoSourceIndex } from '../src/server/discovery/audit/data-access-obligations.ts'
import {
  extractPolicyModel,
  type PolicyModel,
} from '../src/server/discovery/audit/policy-model-extractor.ts'
import type { NextServerActionBinding } from '../src/server/discovery/audit/policy-schema-premises.ts'
import { resolveVerifiedRolePremise } from '../src/server/discovery/audit/sibling-role-attestation.ts'
import type { AppKnowledgeIndex } from '../src/server/engine/app-knowledge-index.ts'
import {
  serveEmitBlueprint,
  type BlueprintAdmission,
  type BlueprintEmitHost,
} from '../src/server/engine/code-auditor-emit.ts'
import type { SwarmBlackboard } from '../src/server/engine/swarm-blackboard.ts'
import type { BlueprintGateLedger } from '../src/server/engine/swarm-blueprint-gate.ts'
import {
  attachSessionPolicySurface,
  autoResolvedRolePremises,
  LIVE_ACTION_PREMISE_REBOUND_EVENT,
  rebindLiveServerAction,
} from '../src/server/engine/tools/verify-finding-premises.ts'
import {
  buildHostRolePremisesFromPolicy,
  type PolicyRolePremiseInput,
} from '../src/server/verify/inline/role-premise-projection.ts'
import { emitRecipe } from './helpers/cam-recipe-draft.ts'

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
const modelOf = (
  files: Files,
  runtimeServerActions?: readonly NextServerActionBinding[],
): PolicyModel =>
  extractPolicyModel({
    index: indexOf(files),
    env: {},
    ...(runtimeServerActions ? { runtimeServerActions } : {}),
  })

// ---- fixtures ------------------------------------------------------------------------------------------------------

const MIDDLEWARE = 'apps/web/lib/utils/action-client-middleware.ts'
const ACTIONS = 'apps/web/modules/webhooks/actions.ts'
const OTHER_ACTIONS = 'apps/web/modules/integrations/actions.ts'
const HELPERS = 'apps/web/lib/organization/access.ts'
const DELETE_ID = 'c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00'
const UPDATE_ID = 'beef0000beef0000beef0000beef0000beef0000'
const PAGE = '/environments/env_1/webhooks'
const KEY = (id: string): string => `POST /environments/:id/webhooks#next-action:${id}`

const middleware = `
export const checkAuthorizationUpdated = async ({ userId, organizationId, access }) => {
  const role = await getMembershipRole(userId, organizationId)
  for (const item of access) {
    if (item.type === 'organization' && item.roles.includes(role)) return true
  }
  throw new AuthorizationError('Not authorized')
}
`
const guardedAction = (name: string, roles: string): string => `
export const ${name} = authenticatedActionClient
  .inputSchema(ZWebhookInput)
  .action(async ({ ctx, parsedInput }) => {
    await checkAuthorizationUpdated({
      userId: ctx.user.id,
      organizationId: parsedInput.organizationId,
      access: [{ type: 'organization', roles: [${roles}] }],
    })
    return await removeWebhook(parsedInput.webhookId)
  })
`
const unguardedAction = (name: string, sink: string): string => `
export const ${name} = authenticatedActionClient
  .inputSchema(ZWebhookInput)
  .action(async ({ ctx, parsedInput }) => {
    return await ${sink}(parsedInput.webhookId, parsedInput.data)
  })
`
const actionsFile = (...bodies: string[]): string =>
  `'use server'\nimport { authenticatedActionClient } from '@/lib/utils/action-client'\n${bodies.join('')}`

const FROZEN: Files = {
  [MIDDLEWARE]: middleware,
  [ACTIONS]: actionsFile(guardedAction('deleteWebhookAction', `'owner', 'manager'`)),
}

// ---- 1. live write-back -------------------------------------------------------------------------------------------

test('a T=0 frozen surface binds the live next-action key only after rebindLiveServerAction (idempotent, detached)', () => {
  const root = `/virtual/kovo-live-rebind-${process.pid}-1`
  const detach = attachSessionPolicySurface(root, {
    policyModel: modelOf(FROZEN),
    mountPrefixes: [],
  })
  const pairing = { actionId: DELETE_ID, exportName: 'deleteWebhookAction', pageRoute: PAGE }
  try {
    assert.equal(autoResolvedRolePremises(root, KEY(DELETE_ID)).premises.length, 0, 'frozen at T=0')
    assert.ok(rebindLiveServerAction(root, pairing) > 0, 'live write-back re-binds the export')
    const after = autoResolvedRolePremises(root, KEY(DELETE_ID))
    assert.equal(after.kind, 'whitebox_guard_premise')
    assert.ok(after.premises.length > 0)
    for (const p of after.premises) {
      assert.equal(p.operationKey, KEY(DELETE_ID))
      assert.equal(p.requiredRole, 'manager', 'any-of list binds its least privileged role')
    }
    assert.equal(rebindLiveServerAction(root, pairing), 0, 'a repeated pairing re-binds nothing')
    assert.equal(
      autoResolvedRolePremises(root, KEY(UPDATE_ID)).premises.length,
      0,
      'other ids stay unbound',
    )
  } finally {
    detach()
  }
  assert.equal(
    rebindLiveServerAction(root, { ...pairing, actionId: UPDATE_ID }),
    0,
    'released session',
  )
})

test('the CAM pairing path writes back and emits the rebound counter', async () => {
  const root = `/virtual/kovo-live-rebind-${process.pid}-2`
  const detach = attachSessionPolicySurface(root, {
    policyModel: modelOf(FROZEN),
    mountPrefixes: [],
  })
  const events: Array<{ kind: string; detail: Readonly<Record<string, unknown>> }> = []
  const host: BlueprintEmitHost = {
    blackboard: { observationsFor: () => [] } as unknown as SwarmBlackboard,
    knowledge: {
      entries: [],
      surface: {
        serverActions: [{ actionId: DELETE_ID, exportName: 'deleteWebhookAction', page: PAGE }],
        trpcProcedures: [],
        graphqlMounts: [],
      },
    } as unknown as AppKnowledgeIndex,
    origins: ['https://app.example.test'],
    onEvent: (kind, detail) => void events.push({ kind, detail }),
  }
  const admission: BlueprintAdmission = {
    repoDir: root,
    ledger: {} as BlueprintGateLedger,
    readFiles: new Set(),
    fileLineCounts: new Map(),
    fetchText: async () => undefined,
    admitted: new Map(),
  }
  try {
    await serveEmitBlueprint(
      host,
      admission,
      { workerId: 'cam-1', tier: 'B' } as never,
      // A source-only export on its page endpoint: the host pairs it with the live Next-Action id.
      emitRecipe({
        vulnClass: 'bfla',
        method: 'POST',
        endpoint: PAGE,
        sinkFile: ACTIONS,
        transport: 'next_action',
        operation: 'deleteWebhookAction',
      }),
    )
    const rebound = events.find(e => e.kind === LIVE_ACTION_PREMISE_REBOUND_EVENT)
    assert.equal(
      LIVE_ACTION_PREMISE_REBOUND_EVENT,
      'swarm.verify_finding.live_action_premise_rebound',
    )
    assert.ok(
      Number(rebound?.detail.rebound) > 0,
      'swarm.verify_finding.live_action_premise_rebound > 0',
    )
    assert.equal(autoResolvedRolePremises(root, KEY(DELETE_ID)).kind, 'whitebox_guard_premise')
  } finally {
    detach()
  }
})

test('a shared export name binds only with its declaring file; a different Phase-0 id fails closed', () => {
  const shared: Files = {
    ...FROZEN,
    [OTHER_ACTIONS]: actionsFile(guardedAction('deleteWebhookAction', `'owner'`)),
  }
  const root = `/virtual/kovo-live-rebind-${process.pid}-3`
  const detach = attachSessionPolicySurface(root, {
    policyModel: modelOf(shared),
    mountPrefixes: [],
  })
  const pairing = { actionId: DELETE_ID, exportName: 'deleteWebhookAction', pageRoute: PAGE }
  try {
    assert.equal(rebindLiveServerAction(root, pairing), 0, 'ambiguous export name: fail closed')
    assert.ok(rebindLiveServerAction(root, { ...pairing, filePath: ACTIONS }) > 0)
    assert.equal(
      autoResolvedRolePremises(root, KEY(DELETE_ID)).premises[0]?.requiredRole,
      'manager',
    )
  } finally {
    detach()
  }
  const phase0 = modelOf(FROZEN, [
    { actionId: UPDATE_ID, exportName: 'deleteWebhookAction', pageRoute: PAGE },
  ])
  const root2 = `/virtual/kovo-live-rebind-${process.pid}-4`
  const detach2 = attachSessionPolicySurface(root2, { policyModel: phase0, mountPrefixes: [] })
  try {
    assert.equal(
      rebindLiveServerAction(root2, pairing),
      0,
      'already paired to another id: fail closed',
    )
    assert.equal(autoResolvedRolePremises(root2, KEY(DELETE_ID)).premises.length, 0)
  } finally {
    detach2()
  }
})

// ---- 2. bounded 2-hop wrapper forwarding --------------------------------------------------------------------------

const helpers = `
export async function requireOrgRole(userId: string, organizationId: string, allowed: string[]) {
  await checkAuthorizationUpdated({ userId, organizationId, access: [{ type: 'organization', roles: allowed }] })
}
export async function requireOrgRoleOnce(userId: string, organizationId: string, allowed: string[]) {
  return requireOrgRole(userId, organizationId, allowed)
}
export async function requireOrgRoleTwice(userId: string, organizationId: string, allowed: string[]) {
  return requireOrgRoleOnce(userId, organizationId, allowed)
}
export async function requireOrgRoleIdOnly(userId: string, organizationId: string, allowed: string[]) {
  return requireOrgRole(userId, organizationId, ownRoles)
}
`
const positionalAction = (name: string, callee: string): string => `
export const ${name} = authenticatedActionClient
  .inputSchema(ZWebhookInput)
  .action(async ({ ctx, parsedInput }) => {
    await ${callee}(ctx.user.id, parsedInput.organizationId, ['owner', 'manager'])
    return await persistWebhook(parsedInput.webhookId, parsedInput.data)
  })
`

test('2-hop wrapper forwarding of the role-set slot guards; 3 hops and other-slot forwarding mint nothing', () => {
  const m = modelOf({
    [MIDDLEWARE]: middleware,
    [HELPERS]: helpers,
    [ACTIONS]: actionsFile(
      positionalAction('createWebhookAction', 'requireOrgRole'),
      positionalAction('updateWebhookAction', 'requireOrgRoleOnce'),
      positionalAction('testWebhookAction', 'requireOrgRoleTwice'),
      positionalAction('pauseWebhookAction', 'requireOrgRoleIdOnly'),
    ),
  })
  const owned = m.rolePremises
    .filter(p => p.kind === 'whitebox_guard_premise' && p.file === ACTIONS)
    .map(p => `${p.operationHint} [${p.requiredRoles.join('|')}]`)
    .sort()
  assert.deepEqual(owned, [
    'createWebhookAction [owner|manager]',
    'updateWebhookAction [owner|manager]',
  ])
})

// ---- 3. projection without a resource-name wordlist ------------------------------------------------------------------

const premise = (over: Partial<PolicyRolePremiseInput>): PolicyRolePremiseInput => ({
  kind: 'whitebox_guard_premise',
  resource: 'webhooks',
  operationHint: `POST ${PAGE}#next-action:${DELETE_ID}`,
  requiredRoles: ['owner'],
  file: ACTIONS,
  line: 12,
  evidenceSummary: 'requireOrgRole(owner)',
  ...over,
})

test('the projection keeps an attested sibling premise on any resource name; unattested inference binds nothing', () => {
  const sibling = premise({
    kind: 'sibling_handler_premise',
    requiredRoles: ['owner', 'manager'],
    evidenceSummary:
      '1 sibling handler(s) on webhooks (deleteWebhookAction) enforce owner|manager; updateWebhookAction enforces no role guard',
  })
  assert.deepEqual(
    buildHostRolePremisesFromPolicy([sibling]),
    [],
    'unattested sibling inference binds nothing',
  )
  const attested = buildHostRolePremisesFromPolicy([{ ...sibling, siblingAttested: true }])
  assert.deepEqual(
    attested.map(p => [p.kind, p.requiredRole, p.kind === 'whitebox_guard' ? p.scope : '']),
    [['whitebox_guard', 'manager', 'target']],
  )
  const read = premise({ ...sibling, operationHint: 'GET /webhooks/:id', siblingAttested: true })
  assert.deepEqual(buildHostRolePremisesFromPolicy([read]), [], 'never on a read')
})

// ---- 4. multiplexed action module: one guarded sibling + lone weak mutation ---------------------------------------

type PremiseModel = Parameters<typeof resolveVerifiedRolePremise>[0]
const weakLead = (
  symbol: string,
  id: string,
  line: number,
): PolicyModel['guardLevelLeads'][number] => ({
  id: `lead_${symbol}`,
  language: 'typescript',
  resource: 'webhooks',
  file: ACTIONS,
  line,
  enclosingSymbol: symbol,
  operationHint: KEY(id),
  routeHint: KEY(id),
  nextActionId: id,
  verb: 'POST',
  guardStrengthTier: 'authn_only',
  sensitivity: 'mutation',
  targetInput: true,
})
/** Multiplexed-only model: no extractor sibling-divergence premise, so only the action-module group can attest. */
const moduleModel = (extraLeads: PolicyModel['guardLevelLeads']): PremiseModel => ({
  rolePremises: [
    {
      kind: 'whitebox_guard_premise',
      resource: 'webhooks',
      operationHint: KEY(DELETE_ID),
      requiredRoles: ['owner', 'admin'],
      file: ACTIONS,
      line: 8,
      evidenceSummary: 'checkAuthorizationUpdated(..) roles owner|admin',
    },
  ],
  rules: [
    {
      role: 'admin',
      action: 'delete',
      objectType: 'webhooks',
      scope: 'tenant',
      guardKind: 'role_call',
      file: ACTIONS,
      line: 8,
      enclosingSymbol: 'deleteWebhookAction',
      language: 'typescript',
      routeHint: KEY(DELETE_ID),
    } as PolicyModel['rules'][number],
  ],
  guardLevelLeads: [weakLead('updateWebhookAction', UPDATE_ID, 20), ...extraLeads],
  missingGuardLeads: [],
})

test('one guarded sibling attests the lone weak mutation of an action module; a second weak mutation fails closed', () => {
  const hit = resolveVerifiedRolePremise(moduleModel([]), KEY(UPDATE_ID))
  assert.equal(hit?.kind, 'sibling_handler_premise')
  assert.equal(hit?.requiredRole, 'admin')
  assert.equal(hit?.kernelPremise?.kind, 'whitebox_guard')
  const crowded = moduleModel([weakLead('renameWebhookAction', 'a'.repeat(40), 30)])
  assert.equal(
    resolveVerifiedRolePremise(crowded, KEY(UPDATE_ID)),
    undefined,
    'not the lone weak mutation',
  )
  const privilegedRead = {
    ...weakLead('listWebhooksAction', 'b'.repeat(40), 40),
    sensitivity: 'privileged_read' as const,
  }
  assert.equal(
    resolveVerifiedRolePremise(moduleModel([privilegedRead]), KEY(UPDATE_ID))?.requiredRole,
    'admin',
  )
})
