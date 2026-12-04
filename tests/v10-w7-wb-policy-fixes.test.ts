/**
 * Recall v10 Wave 7 regression suite for the 3 white-box `wb_static_matrix` role-premise drops:
 *   1. Medium-confidence `privileged_sibling_divergence` leads with an explicit `sibling_handler_premise`
 *      are promoted deterministically (0 FP on clean twins; other medium leads remain excluded).
 *   2. Phase-0 `runtimeServerActions` are forwarded into `extractPolicyModel` in both chunked (`runWhiteBoxPipeline`)
 *      and sharded (`runShardedAppAudit`) modes so `'use server'` leads bind to canonical
 *      `POST <pageRoute>#next-action:<id>` and survive `synthesizeWhiteBoxWorkflows`.
 *   3. Chunked-mode route collisions between LLM planner hypotheses and promoted RBAC dossiers merge
 *      `rolePremise` + policy provenance onto the existing hypothesis instead of dropping it (counting it in telemetry).
 *
 * Hermetic: mechanism-kit twins + synthetic workspace, scripted turn driver, Trivy off, no network.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { extractPolicyModel, type MissingRoleGuardLead } from '../src/server/discovery/audit/policy-model-extractor.ts'
import type { InvestigatorAction, Option7TurnRequest } from '../src/server/engine/option7-coordinator.ts'
import type { RuntimeServerAction } from '../src/server/engine/probing-helpers.ts'
import { runShardedAppAudit } from '../src/server/engine/whitebox-app-auditor.ts'
import { POLICY_LEADS_ENV, promoteDeterministicHypotheses } from '../src/server/engine/whitebox-deterministic-promotion.ts'
import { describeWhiteBoxStaticMatrix, runWhiteBoxPipeline } from '../src/server/engine/whitebox-pipeline.ts'

const KIT = join(import.meta.dirname, '..', 'benchmarks', 'mechanism-kit', 'apps')
const ORIGIN = 'http://127.0.0.1:4310'
const PERSONAS = ['anon', 'org_a_owner', 'org_a_member', 'org_b_owner'] as const
const PLANNER_TOOL = 'submit_whitebox_hypotheses'
const ON = { [POLICY_LEADS_ENV]: '1' }

const DELETE_ORG_ACTION_ID = 'a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2'
const CHANGE_ROLE_ACTION_ID = 'b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3'
const EDGEKIT_ACTIONS: readonly RuntimeServerAction[] = [
  { origin: ORIGIN, actionId: DELETE_ORG_ACTION_ID, exportName: 'deleteOrg', pagePath: '/settings' },
  { origin: ORIGIN, actionId: CHANGE_ROLE_ACTION_ID, exportName: 'changeMemberRole', pagePath: '/settings' },
]

const emptyDriver = async (req: Option7TurnRequest): Promise<readonly InvestigatorAction[]> =>
  req.toolNames.includes(PLANNER_TOOL)
    ? [{ tool: PLANNER_TOOL, hypotheses: [] } as unknown as InvestigatorAction]
    : [{ tool: 'complete', summary: 'done' } as InvestigatorAction]

function plannerDriver(hypotheses: readonly Record<string, unknown>[]) {
  return async (req: Option7TurnRequest): Promise<readonly InvestigatorAction[]> =>
    req.toolNames.includes(PLANNER_TOOL)
      ? [{ tool: PLANNER_TOOL, hypotheses } as unknown as InvestigatorAction]
      : [{ tool: 'complete', summary: 'done' } as InvestigatorAction]
}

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

// ---- Fix 2: forward runtimeServerActions into extractPolicyModel (chunked + sharded) ---------------------------

test('Fix 2: edgekit runtimeServerActions bind use-server RBAC dossier + next-action workflow plan in chunked and sharded modes (0 clean-twin FP)', { skip: !existsSync(KIT) }, async () => {
  const expectedOpKey = `POST /settings#next-action:${DELETE_ORG_ACTION_ID}`
  for (const modeFlag of ['0', '1'] as const) {
    const res = await runWhiteBoxPipeline({
      repoDir: join(KIT, 'edgekit', 'vulnerable'),
      allowedOrigins: [ORIGIN],
      allowedPersonas: [...PERSONAS],
      runtimeServerActions: EDGEKIT_ACTIONS,
      turnDriver: emptyDriver,
      trivy: 'off',
      env: { ...ON, KOVO_WB_SHARDED_AUDITOR: modeFlag },
    })
    assert.equal(res.matrixStats.mode, modeFlag === '0' ? 'chunked' : 'sharded_app')
    assert.equal(res.matrixStats.policyDossiers, 1, `mode=${modeFlag}: 1 role-premise dossier`)
    assert.match(describeWhiteBoxStaticMatrix(res.matrixStats), /1 role-premise dossier\(s\), \d+ workflow plan\(s\)/)

    const rbac = res.hypotheses.filter(h => h.rolePremise !== undefined)
    assert.equal(rbac.length, 1, `mode=${modeFlag}: one RBAC dossier`)
    assert.equal(rbac[0]!.method, 'POST')
    assert.equal(rbac[0]!.pathTemplate, '/settings')
    assert.equal(rbac[0]!.verificationHint?.actionId, DELETE_ORG_ACTION_ID)
    assert.ok(rbac[0]!.verificationHint?.requiredHeaders?.some(hdr => hdr.includes(DELETE_ORG_ACTION_ID)), 'enriched with Next-Action header')

    const rbacPlans = (res.workflowPlans ?? []).filter(p => p.archetype === 'intra_tenant_role_escalation')
    assert.equal(rbacPlans.length, 1, `mode=${modeFlag}: 1 intra-tenant role escalation plan`)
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
      turnDriver: emptyDriver,
      trivy: 'off',
      env: { ...ON, KOVO_WB_SHARDED_AUDITOR: modeFlag },
    })
    assert.equal(clean.matrixStats.policyDossiers, 0, `mode=${modeFlag} clean: 0 dossiers`)
    assert.equal(clean.hypotheses.filter(h => h.rolePremise !== undefined).length, 0)
    assert.deepEqual(clean.workflowPlans, [], `mode=${modeFlag} clean: 0 workflow plans`)
  }

  // Direct runShardedAppAudit call also forwards runtimeServerActions into extractPolicyModel.
  const direct = await runShardedAppAudit({
    repoDir: join(KIT, 'edgekit', 'vulnerable'),
    allowedOrigins: [ORIGIN],
    allowedPersonas: [...PERSONAS],
    runtimeServerActions: EDGEKIT_ACTIONS,
    turnDriver: emptyDriver,
    maxFollowUpTurns: 0,
    env: ON,
  })
  const directRbac = direct.hypotheses.filter(h => h.rolePremise !== undefined)
  assert.equal(directRbac.length, 1)
  assert.equal(directRbac[0]!.method, 'POST')
  assert.equal(directRbac[0]!.pathTemplate, '/settings')
  assert.equal(directRbac[0]!.verificationHint?.actionId, DELETE_ORG_ACTION_ID)
})

// ---- Fix 3: merge rolePremise onto colliding LLM hypotheses in chunked mode ------------------------------------

test('Fix 3: chunked mode merges rolePremise onto colliding LLM hypotheses (both :id and {id} templates) and counts them in telemetry', { skip: !existsSync(KIT) }, async () => {
  for (const llmRoute of ['PATCH /memberships/:id/role', 'PATCH /memberships/{id}/role'] as const) {
    const res = await runWhiteBoxPipeline({
      repoDir: join(KIT, 'railforge', 'vulnerable'),
      allowedOrigins: [ORIGIN],
      allowedPersonas: [...PERSONAS],
      turnDriver: plannerDriver([{
        title: 'Member can escalate membership role without owner guard',
        routes: [llmRoute],
        sourceFiles: ['app/controllers/memberships_controller.rb:12'],
        category: 'identity_access',
        priority: 85,
        steps: ['Send PATCH as org_a_member'],
      }]),
      trivy: 'off',
      env: { ...ON, KOVO_WB_SHARDED_AUDITOR: '0' },
    })
    assert.equal(res.matrixStats.mode, 'chunked')
    assert.equal(res.matrixStats.policyLeads, 1)
    assert.equal(res.matrixStats.policyDossiers, 1, `${llmRoute}: rolePremise preserved on collision`)
    assert.equal(res.matrixStats.workflowPlans, 1, `${llmRoute}: workflow plan synthesized from merged dossier`)
    assert.ok(res.matrixStats.deterministicAppended >= 1, `${llmRoute}: merged RBAC dossier counted in deterministicAppended`)
    assert.match(describeWhiteBoxStaticMatrix(res.matrixStats), /1 role-premise dossier\(s\), 1 workflow plan\(s\)/)

    const matching = res.hypotheses.filter(h => h.method === 'PATCH' && h.pathTemplate?.includes('/memberships/'))
    assert.equal(matching.length, 1, `${llmRoute}: single merged dossier, no duplicate`)
    const merged = matching[0]!
    assert.equal(merged.summary, 'Member can escalate membership role without owner guard')
    assert.equal(merged.rolePremise?.kind, 'sibling_handler_premise')
    assert.deepEqual([...(merged.rolePremise?.requiredRoles ?? [])], ['owner'])
    assert.equal(merged.evidenceSource, 'sibling_diff', 'upgraded from llm_audit to deterministic policy provenance')
    assert.equal(merged.leadSignal, 'high_sibling_diff')
    assert.equal(merged.anomalyKind, 'intra_tenant_rbac_bfla')
    assert.ok((merged.priority ?? 0) >= 93)

    const plan = res.workflowPlans![0]!
    assert.equal(plan.archetype, 'intra_tenant_role_escalation')
    assert.equal(plan.actorPersona, 'org_a_member')
    assert.equal(plan.victimPersona, 'org_a_owner')
    assert.ok(plan.premiseRef?.startsWith('app/controllers/memberships_controller.rb:'))
  }

  // Clean twin with the same LLM hypothesis receives zero policy leads and zero rolePremise.
  const clean = await runWhiteBoxPipeline({
    repoDir: join(KIT, 'railforge', 'clean'),
    allowedOrigins: [ORIGIN],
    allowedPersonas: [...PERSONAS],
    turnDriver: plannerDriver([{
      title: 'Check role endpoint',
      routes: ['PATCH /memberships/{id}/role'],
      sourceFiles: ['app/controllers/memberships_controller.rb:12'],
      category: 'identity_access',
      priority: 85,
    }]),
    trivy: 'off',
    env: { ...ON, KOVO_WB_SHARDED_AUDITOR: '0' },
  })
  assert.equal(clean.matrixStats.policyLeads, 0)
  assert.equal(clean.matrixStats.policyDossiers, 0)
  assert.equal(clean.hypotheses.filter(h => h.rolePremise !== undefined).length, 0)
  assert.deepEqual(clean.workflowPlans, [])
})

test('Fix 3 edge case: two distinct Next.js Server Actions on the same page route never collide or drop each other in chunked mode', async () => {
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
      turnDriver: emptyDriver,
      trivy: 'off',
      env: { ...ON, KOVO_WB_SHARDED_AUDITOR: '0' },
    })
    assert.equal(res.matrixStats.mode, 'chunked')
    assert.equal(res.matrixStats.policyDossiers, 2, 'both distinct server actions on /settings survive without colliding')
    const opKeys = (res.workflowPlans ?? []).map(p => p.operationKey).sort()
    assert.deepEqual(opKeys, [
      `POST /settings#next-action:${act2}`,
      `POST /settings#next-action:${act3}`,
    ])
  } finally { rmSync(root, { recursive: true, force: true }) }
})
