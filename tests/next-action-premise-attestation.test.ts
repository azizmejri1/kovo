/**
 * Next.js App Router Server Action role premises (framework grammar only, zero app identifiers):
 *   - HOF-wrapped builder chains (`client.inputSchema(Z).action(withWrapper(.., async () => ..))`) resolve to the real
 *     exported action symbol (never the inner wrapper) and bind Phase-0 `POST <page>#next-action:<id>` keys;
 *   - a 1-hop delegating authz wrapper (returned from a concise arrow / discarded) guards only when it structurally
 *     forwards the declared parameter that receives the call-site role set (destructured key or positional slot) into a
 *     directly denying helper; boolean predicates and wrappers forwarding only other parameters bind nothing (0 FP);
 *   - org-only privileged role sets bind their floor; mixed OR-grant access arrays (org roles OR project-team membership)
 *     mint nothing;
 *   - premise lookup and sibling attestation bind a Server Action by its action id on any page (`/`, env A, env B), cite
 *     `file#symbol` / `#next-action:<id>` refs, and fall back to the operation's own premise (vuln twin binds, clean twin
 *     binds nothing).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import type { RepoSourceIndex } from '../src/server/discovery/audit/data-access-obligations.ts'
import {
  extractPolicyModel,
  type PolicyModel,
} from '../src/server/discovery/audit/policy-model-extractor.ts'
import type { NextServerActionBinding } from '../src/server/discovery/audit/policy-schema-premises.ts'
import {
  attestSiblingRolePremise,
  resolveVerifiedRolePremise,
} from '../src/server/discovery/audit/sibling-role-attestation.ts'
import {
  autoResolvedRolePremises,
  resolveHostRolePremises,
} from '../src/server/engine/tools/verify-finding-premises.ts'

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
function withRepo<T>(files: Files, fn: (root: string) => T): T {
  const root = mkdtempSync(join(tmpdir(), 'kovo-next-action-premise-'))
  try {
    for (const [rel, text] of Object.entries(files)) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), text, 'utf8')
    }
    return fn(root)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}
const guardPremises = (m: PolicyModel): string[] =>
  m.rolePremises
    .filter(p => p.kind === 'whitebox_guard_premise')
    .map(p => `${p.operationHint} [${p.requiredRoles.join('|')}]`)
    .sort()

// ---- fixtures ------------------------------------------------------------------------------------------------------

const MIDDLEWARE = 'apps/web/lib/utils/action-client-middleware.ts'
const ACTIONS = 'apps/web/modules/organization/settings/actions.ts'
const HELPERS = 'apps/web/lib/organization/access.ts'
const UPDATE_ID = 'a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2'
const DELETE_ID = 'f6e5d4c3b2a1f6e5d4c3b2a1f6e5d4c3b2a1f6e5'
const ROTATE_ID = '0a1b2c3d4e5f0a1b2c3d4e5f0a1b2c3d4e5f0a1b'
const REORDER_ID = '1f2e3d4c5b6a1f2e3d4c5b6a1f2e3d4c5b6a1f2e'

/** Directly denying access helper: throws an authorization error unless one access entry admits the caller. */
const middleware = `
export const checkAuthorizationUpdated = async ({ userId, organizationId, access }) => {
  const role = await getMembershipRole(userId, organizationId)
  for (const item of access) {
    if (item.type === 'organization' && item.roles.includes(role)) return true
  }
  throw new AuthorizationError('Not authorized')
}
`
/** Org-only access array literal (multi-line, nested object in array). */
const orgAccess = (roles: string): string => `access: [
            {
              type: 'organization',
              roles: [${roles}],
            },
          ]`
/** Mixed OR-grant access array: org roles OR project-team membership (restricts nobody to the org roles). */
const mixedAccess = `access: [
            { type: 'organization', roles: ['owner', 'manager'] },
            { type: 'projectTeam', minPermission: 'readWrite', projectId: parsedInput.projectId },
          ]`
/** Multi-line HOF-wrapped builder chain: `client.inputSchema(Z).action(withAuditLogging(.., async () => {..}))`. */
const hofAction = (name: string, access: string): string => `
export const ${name} = authenticatedActionClient
  .inputSchema(ZOrganizationInput)
  .action(
    withAuditLogging(
      'updated',
      'organization',
      async ({ ctx, parsedInput }) => {
        await checkAuthorizationUpdated({
          userId: ctx.user.id,
          organizationId: parsedInput.organizationId,
          ${access},
        })
        return await persistOrganization(parsedInput.organizationId, parsedInput.data)
      },
    ),
  )
`
/** Same chain with the wrapper and its handler opened on one line. */
const inlineHofAction = (name: string, access: string): string => `
export const ${name} = authenticatedActionClient
  .inputSchema(ZOrganizationInput)
  .action(
    withAuditLogging('deleted', 'organization', async ({ ctx, parsedInput }) => {
      await checkAuthorizationUpdated({
        userId: ctx.user.id,
        organizationId: parsedInput.organizationId,
        ${access},
      })
      return await removeOrganization(parsedInput.organizationId)
    }),
  )
`
/** Authenticated-only actions (no role guard) whose names carry no CRUD verb. */
const unguardedAction = (name: string, sink: string): string => `
export const ${name} = authenticatedActionClient
  .inputSchema(ZOrganizationInput)
  .action(async ({ ctx, parsedInput }) => {
    return await ${sink}(parsedInput.organizationId)
  })
`
const rotateAction = unguardedAction('rotateApiKeyAction', 'regenerateApiKey')
const reorderAction = unguardedAction('reorderSurveysAction', 'persistSurveyOrder')
const actionsFile = (...bodies: string[]): string =>
  `'use server'\nimport { authenticatedActionClient } from '@/lib/utils/action-client'\n${bodies.join('')}`

const ACTIONS_AT = (page: string): readonly NextServerActionBinding[] => [
  { actionId: UPDATE_ID, exportName: 'updateOrganizationNameAction', pageRoute: page },
  { actionId: DELETE_ID, exportName: 'deleteOrganizationAction', pageRoute: page },
  { actionId: ROTATE_ID, exportName: 'rotateApiKeyAction', pageRoute: page },
  { actionId: REORDER_ID, exportName: 'reorderSurveysAction', pageRoute: page },
]
const ENV_A = '/environments/env_a/settings'
const ENV_B_KEY = (id: string): string =>
  `POST /environments/env_b/settings#next-action:${id.toUpperCase()}`

const twin = (deleteAccess: string): Files => ({
  [MIDDLEWARE]: middleware,
  [ACTIONS]: actionsFile(
    hofAction('updateOrganizationNameAction', orgAccess(`'owner', 'manager'`)),
    inlineHofAction('deleteOrganizationAction', deleteAccess),
    rotateAction,
    reorderAction,
  ),
})
const VULN = twin(orgAccess(`'owner'`))
const CLEAN = twin(mixedAccess)

// ---- 1. HOF-wrapped builder chains ---------------------------------------------------------------------------------

test('HOF-wrapped Server Action chains resolve the exported symbol and bind Phase-0 next-action keys', () => {
  const m = modelOf(VULN, ACTIONS_AT(ENV_A))
  const symbols = new Set(m.rules.map(r => r.enclosingSymbol))
  assert.ok(symbols.has('updateOrganizationNameAction'), 'multi-line HOF chain names the export')
  assert.ok(symbols.has('deleteOrganizationAction'), 'one-line HOF opener names the export')
  assert.ok(!symbols.has('withAuditLogging'), 'the inner HOF wrapper is never the handler symbol')
  assert.deepEqual(guardPremises(m), [
    `POST ${ENV_A}#next-action:${UPDATE_ID} [owner|manager]`,
    `POST ${ENV_A}#next-action:${DELETE_ID} [owner]`,
  ])
  // Without Phase-0 bindings the premise is keyed on the real export name, never the wrapper.
  const unbound = modelOf(VULN)
  assert.ok(unbound.rolePremises.some(p => p.operationHint === 'updateOrganizationNameAction'))
  assert.ok(!unbound.rolePremises.some(p => /withAuditLogging/.test(p.evidenceSummary)))
  // Unguarded non-CRUD-named Server Actions stay leads and bind their next-action keys: a privileged one diverges from its
  // guarded siblings; a plain one is a weak-guard mutation lead (not dropped for lacking a CRUD verb).
  const rotate = m.missingGuardLeads.find(l => l.enclosingSymbol === 'rotateApiKeyAction')
  assert.equal(rotate?.routeHint, `POST ${ENV_A}#next-action:${ROTATE_ID}`)
  const reorder = m.guardLevelLeads.find(l => l.enclosingSymbol === 'reorderSurveysAction')
  assert.equal(reorder?.sensitivity, 'mutation')
  assert.equal(reorder?.routeHint, `POST ${ENV_A}#next-action:${REORDER_ID}`)
})

// ---- 2. 1-hop delegating authz wrapper ----------------------------------------------------------------------------

const helpers = `
export const updateOrgWithAccess = async ({ userId, organizationId, roles, data }) => {
  await checkAuthorizationUpdated({ userId, organizationId, access: [{ type: 'organization', roles }] })
  return persistOrganization(organizationId, data)
}
export async function hasOrgRole({ userId, organizationId, roles }) {
  const role = await getMembershipRole(userId, organizationId)
  return roles.includes(role)
}
export const updateOrgIgnoringRoles = async ({ userId, organizationId, roles, data }) => {
  await checkAuthorizationUpdated({ userId, organizationId, access: [{ type: 'organization', roles: ownRoles }] })
  return persistOrganization(organizationId, data)
}
export async function requireOrgRole(userId: string, organizationId: string, allowed: string[]) {
  await checkAuthorizationUpdated({ userId, organizationId, access: [{ type: 'organization', roles: allowed }] })
}
export async function requireOrgMember(userId: string, organizationId: string, allowed: string[]) {
  await checkAuthorizationUpdated({ userId, organizationId, access: [{ type: 'organization', roles: memberRoles }] })
}
`
const conciseAction = (name: string, callee: string): string => `
export const ${name} = authenticatedActionClient
  .inputSchema(ZOrganizationInput)
  .action(async ({ ctx, parsedInput }) =>
    ${callee}({
      userId: ctx.user.id,
      organizationId: parsedInput.organizationId,
      roles: ['owner'],
      data: parsedInput.data,
    }),
  )
`

/** Discarded positional call: the role array is the wrapper's third argument. */
const positionalAction = (name: string, callee: string): string => `
export const ${name} = authenticatedActionClient
  .inputSchema(ZOrganizationInput)
  .action(async ({ ctx, parsedInput }) => {
    await ${callee}(ctx.user.id, parsedInput.organizationId, ['owner', 'manager'])
    return await persistOrganization(parsedInput.organizationId, parsedInput.data)
  })
`

test('1-hop delegating wrapper guards only through the forwarded role-set slot; predicates and other-slot forwarding mint nothing', () => {
  const m = modelOf({
    [MIDDLEWARE]: middleware,
    [HELPERS]: helpers,
    [ACTIONS]: actionsFile(
      conciseAction('transferOwnershipAction', 'updateOrgWithAccess'),
      conciseAction('archiveOrganizationAction', 'hasOrgRole'),
      conciseAction('renameOrganizationAction', 'updateOrgIgnoringRoles'),
      positionalAction('updateOrganizationPlanAction', 'requireOrgRole'),
      positionalAction('updateOrganizationLogoAction', 'requireOrgMember'),
    ),
  })
  const owned = m.rolePremises.filter(
    p => p.kind === 'whitebox_guard_premise' && p.file === ACTIONS,
  )
  assert.deepEqual(
    owned.map(p => `${p.operationHint} [${p.requiredRoles.join('|')}]`).sort(),
    ['transferOwnershipAction [owner]', 'updateOrganizationPlanAction [owner|manager]'],
    'only wrappers forwarding the role-set slot to a denying helper guard (predicate / other-slot forwarding: 0 FP)',
  )
})

// ---- 3. org-only privileged floor + mixed OR-grant -----------------------------------------------------------------

test('org-only privileged roles bind their floor; a mixed OR-grant access array mints no org-role premise', () => {
  const orgOnly = modelOf(
    {
      [MIDDLEWARE]: middleware,
      [ACTIONS]: actionsFile(
        hofAction('updateOrganizationNameAction', orgAccess(`'owner', 'manager', 'admin'`)),
      ),
    },
    ACTIONS_AT(ENV_A),
  )
  assert.deepEqual(guardPremises(orgOnly), [
    `POST ${ENV_A}#next-action:${UPDATE_ID} [owner|admin|manager]`,
  ])
  assert.equal(
    resolveVerifiedRolePremise(orgOnly, `POST ${ENV_A}#next-action:${UPDATE_ID}`)?.requiredRole,
    'manager',
  )
  const mixed = modelOf(
    {
      [MIDDLEWARE]: middleware,
      [ACTIONS]: actionsFile(hofAction('updateOrganizationNameAction', mixedAccess)),
    },
    ACTIONS_AT(ENV_A),
  )
  assert.deepEqual(guardPremises(mixed), [], 'OR of grant paths restricts nobody to the org roles')
  assert.equal(
    resolveVerifiedRolePremise(mixed, `POST ${ENV_A}#next-action:${UPDATE_ID}`),
    undefined,
  )
})

// ---- 4. page-agnostic next-action premise lookup -------------------------------------------------------------------

test('a next-action premise paired on / or env A binds a probe posted from env B (action id, case-insensitive)', () => {
  for (const page of ['/', ENV_A]) {
    const m = modelOf(VULN, ACTIONS_AT(page))
    const hit = resolveVerifiedRolePremise(m, ENV_B_KEY(DELETE_ID))
    assert.equal(hit?.requiredRole, 'owner', `paired on ${page}`)
    const sibling = resolveVerifiedRolePremise(m, ENV_B_KEY(ROTATE_ID))
    assert.equal(sibling?.kind, 'sibling_handler_premise', 'attested sibling divergence binds too')
    assert.equal(sibling?.requiredRole, 'manager')
    assert.equal(
      resolveVerifiedRolePremise(m, ENV_B_KEY(REORDER_ID)),
      undefined,
      'unguarded, no premise',
    )
    assert.equal(
      resolveVerifiedRolePremise(m, `POST ${ENV_A}#next-action:${'9'.repeat(40)}`),
      undefined,
      'a different action id never binds',
    )
    withRepo(VULN, root => {
      const auto = autoResolvedRolePremises(root, ENV_B_KEY(DELETE_ID), ACTIONS_AT(page))
      assert.ok(auto.premises.length > 0, `auto-resolved on ${page}`)
      assert.ok(auto.premises.every(p => p.operationKey === ENV_B_KEY(DELETE_ID)))
    })
  }
  withRepo(CLEAN, root => {
    assert.deepEqual(
      autoResolvedRolePremises(root, ENV_B_KEY(DELETE_ID), ACTIONS_AT(ENV_A)).premises,
      [],
    )
  })
})

// ---- 5. sibling attestation refs + fallback -----------------------------------------------------------------------

test('attestSiblingRolePremise binds runtime Server Actions via file#symbol and #next-action refs', () => {
  withRepo(VULN, root => {
    const model = extractPolicyModel({ repoRoot: root, runtimeServerActions: ACTIONS_AT(ENV_A) })
    const opts = { model, operationKey: ENV_B_KEY(ROTATE_ID) }
    for (const [handlerRef, siblingRef] of [
      [`#next-action:${ROTATE_ID}`, `${ACTIONS}#updateOrganizationNameAction`],
      [`POST /#next-action:${ROTATE_ID}`, `/repo/${ACTIONS}#updateOrganizationNameAction`],
      [
        `${ACTIONS}#rotateApiKeyAction`,
        `POST /environments/env_b/settings#next-action:${UPDATE_ID}`,
      ],
    ]) {
      const res = attestSiblingRolePremise(root, handlerRef!, siblingRef!, opts)
      assert.ok(res.attested, `${handlerRef} vs ${siblingRef}`)
      assert.equal(res.requiredRole, 'manager')
      assert.equal(res.premise.kind, 'whitebox_guard')
    }
    // A file#symbol ref naming another file never binds.
    const wrongFile = attestSiblingRolePremise(
      root,
      `#next-action:${ROTATE_ID}`,
      'apps/web/other/actions.ts#updateOrganizationNameAction',
      opts,
    )
    assert.deepEqual(wrongFile, { attested: false, reason: 'sibling_not_found' })
  })
})

test('resolveHostRolePremises falls back to the own premise on omitted oracle / handler_not_weaker (clean twin: 0)', () => {
  const refs = {
    handlerRef: `${ACTIONS}#deleteOrganizationAction`,
    siblingRef: `${ACTIONS}#updateOrganizationNameAction`,
  }
  const replay = { operationKey: ENV_B_KEY(DELETE_ID), rounds: [] }
  withRepo(VULN, root => {
    const attest = attestSiblingRolePremise(root, refs.handlerRef, refs.siblingRef, {
      model: extractPolicyModel({ repoRoot: root, runtimeServerActions: ACTIONS_AT(ENV_A) }),
      operationKey: replay.operationKey,
    })
    assert.deepEqual(attest, { attested: false, reason: 'handler_not_weaker' })
    for (const oracle of [undefined, 'intra_tenant_rbac_bfla']) {
      const deps = { repoRoot: root, runtimeServerActions: ACTIONS_AT(ENV_A) }
      const bound = resolveHostRolePremises(refs, deps, replay, oracle)
      assert.ok(bound.premises.length > 0, `vuln twin binds its own owner guard (oracle ${oracle})`)
      assert.ok(bound.premises.every(p => p.operationKey === replay.operationKey))
      assert.equal(bound.routerSiblingGuard, undefined)
    }
    const deps = { repoRoot: root, runtimeServerActions: ACTIONS_AT(ENV_A) }
    assert.deepEqual(resolveHostRolePremises(refs, deps, replay, 'idor').premises, [])
  })
  withRepo(CLEAN, root => {
    const deps = { repoRoot: root, runtimeServerActions: ACTIONS_AT(ENV_A) }
    const bound = resolveHostRolePremises(refs, deps, replay, undefined)
    assert.deepEqual(bound.premises, [], 'clean twin (mixed OR grant) binds no premise')
    assert.equal(bound.routerSiblingGuard, undefined)
  })
})
