/**
 * Recall v10 Wave 7 regression suite for the 3 white-box `wb_static_matrix` role-premise drops:
 *   1. Medium-confidence `privileged_sibling_divergence` leads with an explicit `sibling_handler_premise`
 *      are promoted deterministically (0 FP on clean twins; other medium leads remain excluded).
 *   2. Phase-0 `runtimeServerActions` are forwarded into `extractPolicyModel` by `runWhiteBoxPipeline` so
 *      `'use server'` leads bind to canonical `POST <pageRoute>#next-action:<id>` and survive `synthesizeWhiteBoxWorkflows`.
 *   3. Distinct Server Actions on the same page route never collide or drop each other.
 *
 * Hermetic: mechanism-kit twins + synthetic workspace, $0-LLM pre-pass, Trivy off, no network.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { extractPolicyModel, type MissingRoleGuardLead } from '../src/server/discovery/audit/policy-model-extractor.ts'
import type { RuntimeServerAction } from '../src/server/engine/probing-helpers.ts'
import { promoteDeterministicHypotheses } from '../src/server/engine/whitebox-deterministic-promotion.ts'
import { describeWhiteBoxStaticMatrix, runWhiteBoxPipeline } from '../src/server/engine/whitebox-pipeline.ts'

const KIT = join(import.meta.dirname, 'fixtures', 'mechanism-kit-twins')
const ORIGIN = 'http://127.0.0.1:4310'
const PERSONAS = ['anon', 'org_a_owner', 'org_a_member', 'org_b_owner'] as const

const DELETE_ORG_ACTION_ID = 'a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2'
const CHANGE_ROLE_ACTION_ID = 'b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3'
const EDGEKIT_ACTIONS: readonly RuntimeServerAction[] = [
  { origin: ORIGIN, actionId: DELETE_ORG_ACTION_ID, exportName: 'deleteOrg', pagePath: '/settings' },
  { origin: ORIGIN, actionId: CHANGE_ROLE_ACTION_ID, exportName: 'changeMemberRole', pagePath: '/settings' },
]

// ---- Fix 1: medium-confidence privileged_sibling_divergence promotion ------------------------------------------

test('Fix 1: promoteDeterministicHypotheses promotes medium privileged_sibling_divergence with sibling_handler_premise (0 FP on clean twin)', { skip: !existsSync(KIT) }, () => {
  const vulnModel = extractPolicyModel({ repoRoot: join(KIT, 'edgekit', 'vulnerable'), runtimeServerActions: EDGEKIT_ACTIONS })
  assert.equal(vulnModel.missingGuardLeads.length, 1)
  const lead = vulnModel.missingGuardLeads[0]!
  assert.equal(lead.confidence, 'medium')
  assert.equal(lead.reason, 'privileged_sibling_divergence')
  assert.equal(lead.rolePremise.kind, 'sibling_handler_premise')

  // Non-privileged_sibling_divergence medium lead and a whitebox_guard_premise medium lead stay excluded.
  const wrongReason: MissingRoleGuardLead = { ...lead, id: 'rbac_wrong_reason', reason: 'role_defining_mutation' }
  const wrongPremiseKind: MissingRoleGuardLead = {
    ...lead, id: 'rbac_wrong_premise',
    rolePremise: { ...lead.rolePremise, kind: 'whitebox_guard_premise' },
  }

  const promoted = promoteDeterministicHypotheses({
    units: [{ appId: 'edgekit', relRoot: '', origins: [ORIGIN] }],
    allowedOrigins: [ORIGIN],
    policyLeads: [lead, wrongReason, wrongPremiseKind],
  })
  assert.equal(promoted.length, 1, 'only medium privileged_sibling_divergence with sibling_handler_premise promotes')
  const h = promoted[0]!
  assert.equal(h.anomalyKind, 'intra_tenant_rbac_bfla')
  assert.equal(h.method, 'POST')
  assert.equal(h.pathTemplate, '/settings')
  assert.equal(h.verificationHint?.actionId, DELETE_ORG_ACTION_ID)
  assert.equal(h.rolePremise?.kind, 'sibling_handler_premise')
  assert.deepEqual([...(h.rolePremise?.requiredRoles ?? [])], ['owner'])

  const cleanModel = extractPolicyModel({ repoRoot: join(KIT, 'edgekit', 'clean'), runtimeServerActions: EDGEKIT_ACTIONS })
  assert.equal(cleanModel.missingGuardLeads.length, 0)
  const cleanPromoted = promoteDeterministicHypotheses({
    units: [{ appId: 'edgekit', relRoot: '', origins: [ORIGIN] }],
    allowedOrigins: [ORIGIN],
    policyLeads: cleanModel.missingGuardLeads,
  })
  assert.equal(cleanPromoted.length, 0, 'clean twin promotes zero dossiers')
})

// ---- Fix 2: forward runtimeServerActions into extractPolicyModel ----------------------------------------------

test('Fix 2: edgekit runtimeServerActions bind use-server RBAC dossier + next-action workflow plan (0 clean-twin FP)', { skip: !existsSync(KIT) }, async () => {
  const expectedOpKey = `POST /settings#next-action:${DELETE_ORG_ACTION_ID}`
  const res = await runWhiteBoxPipeline({
    repoDir: join(KIT, 'edgekit', 'vulnerable'),
    allowedOrigins: [ORIGIN],
    allowedPersonas: [...PERSONAS],
    runtimeServerActions: EDGEKIT_ACTIONS,
    trivy: 'off',
  })
  assert.equal(res.matrixStats.mode, 'hunters_stream')
  assert.equal(res.matrixStats.policyDossiers, 1, '1 role-premise dossier')
  assert.match(describeWhiteBoxStaticMatrix(res.matrixStats), /1 role-premise dossier\(s\), \d+ workflow plan\(s\)/)

  const rbac = res.hypotheses.filter(h => h.rolePremise !== undefined)
  assert.equal(rbac.length, 1, 'one RBAC dossier')
  assert.equal(rbac[0]!.method, 'POST')
  assert.equal(rbac[0]!.pathTemplate, '/settings')
  assert.equal(rbac[0]!.verificationHint?.actionId, DELETE_ORG_ACTION_ID)
  assert.ok(rbac[0]!.verificationHint?.requiredHeaders?.some(hdr => hdr.includes(DELETE_ORG_ACTION_ID)), 'enriched with Next-Action header')

  const rbacPlans = (res.workflowPlans ?? []).filter(p => p.archetype === 'intra_tenant_role_escalation')
  assert.equal(rbacPlans.length, 1, '1 intra-tenant role escalation plan')
  const plan = rbacPlans[0]!
  assert.equal(plan.transport, 'next-action')
  assert.equal(plan.operationKey, expectedOpKey)
  assert.equal(plan.actorPersona, 'org_a_member')
  assert.equal(plan.victimPersona, 'org_a_owner')
  assert.equal(plan.steps[1]!.protocolHeaders?.nextAction, DELETE_ORG_ACTION_ID)

  // Clean twin stays strictly at zero leads, zero dossiers, zero workflow plans.
  const clean = await runWhiteBoxPipeline({
    repoDir: join(KIT, 'edgekit', 'clean'),
    allowedOrigins: [ORIGIN],
    allowedPersonas: [...PERSONAS],
    runtimeServerActions: EDGEKIT_ACTIONS,
    trivy: 'off',
  })
  assert.equal(clean.matrixStats.policyDossiers, 0, 'clean: 0 dossiers')
  assert.equal(clean.hypotheses.filter(h => h.rolePremise !== undefined).length, 0)
  assert.deepEqual(clean.workflowPlans, [], 'clean: 0 workflow plans')
})

// ---- Fix 3 edge case: distinct Server Actions on one page route --------------------------------------------

test('Fix 3 edge case: two distinct Next.js Server Actions on the same page route never collide or drop each other', async () => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-w7-multi-action-'))
  try {
    const put = (rel: string, body: string) => { mkdirSync(dirname(join(root, rel)), { recursive: true }); writeFileSync(join(root, rel), body, 'utf8') }
    put('package.json', `${JSON.stringify({ name: 'next-multi', dependencies: { next: '15.0.0' } }, null, 2)}\n`)
    put('app/actions.ts', [
      `'use server'`,
      `export async function updateBillingPlan(orgId: string) {`,
      `  const session = await requireOrgOwner(orgId)`,
      `  return db.org.update({ where: { id: session.orgId }, data: { plan: 'pro' } })`,
      `}`,
      `export async function deleteWorkspace(orgId: string) {`,
      `  return db.org.delete({ where: { id: orgId } })`,
      `}`,
      `export async function rotateApiKey(orgId: string) {`,
      `  return db.apiKey.rotate({ where: { orgId } })`,
      `}`,
    ].join('\n'))
    const act1 = '1'.repeat(40), act2 = '2'.repeat(40), act3 = '3'.repeat(40)
    const actions: readonly RuntimeServerAction[] = [
      { origin: ORIGIN, actionId: act1, exportName: 'updateBillingPlan', pagePath: '/settings' },
      { origin: ORIGIN, actionId: act2, exportName: 'deleteWorkspace', pagePath: '/settings' },
      { origin: ORIGIN, actionId: act3, exportName: 'rotateApiKey', pagePath: '/settings' },
    ]
    const res = await runWhiteBoxPipeline({
      repoDir: root,
      allowedOrigins: [ORIGIN],
      allowedPersonas: [...PERSONAS],
      runtimeServerActions: actions,
      trivy: 'off',
    })
    assert.equal(res.matrixStats.mode, 'hunters_stream')
    assert.equal(res.matrixStats.policyDossiers, 2, 'both distinct server actions on /settings survive without colliding')
    const opKeys = (res.workflowPlans ?? []).map(p => p.operationKey).sort()
    assert.deepEqual(opKeys, [
      `POST /settings#next-action:${act2}`,
      `POST /settings#next-action:${act3}`,
    ])
  } finally { rmSync(root, { recursive: true, force: true }) }
})
