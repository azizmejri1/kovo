/**
 * Policy-model extractor safety ceilings (`run-safety-budgets.ts`) and the default-ON `KOVO_V10_POLICY_LEADS`
 * promotion in the white-box pipeline (chunked AND sharded modes produce the same sibling RBAC dossiers).
 *
 * Hermetic: synthetic single-app repo (vulnerable / clean twin), scripted turn driver, Trivy off.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { extractPolicyModel } from '../src/server/discovery/audit/policy-model-extractor.ts'
import {
  DATA_ACCESS_OBLIGATION_SCAN_DEFAULTS, POLICY_MODEL_SCAN_DEFAULTS, POLICY_MODEL_SCAN_ENV_KEYS, POLICY_MODEL_SCAN_HARD_CEILINGS,
  resolvePolicyModelScanBudget,
} from '../src/server/run-safety-budgets.ts'
import type { InvestigatorAction, Option7TurnRequest } from '../src/server/engine/option7-coordinator.ts'
import type { CodeGuidedHypothesis } from '../src/server/engine/whitebox-app-auditor.ts'
import { POLICY_LEADS_ENV } from '../src/server/engine/whitebox-deterministic-promotion.ts'
import { runWhiteBoxPipeline, type WhiteBoxStaticMatrixStats } from '../src/server/engine/whitebox-pipeline.ts'

const ORIGIN = 'http://127.0.0.1:4300'
const PLANNER_TOOL = 'submit_whitebox_hypotheses'

// ---- budgets -------------------------------------------------------------------------------------------------

test('policy-model budget: defaults, walk fallback to the obligation-scan caps, and finite hard ceilings', () => {
  const b = resolvePolicyModelScanBudget({ env: {} })
  assert.equal(b.maxRules, POLICY_MODEL_SCAN_DEFAULTS.maxRules)
  assert.equal(b.maxLeads, POLICY_MODEL_SCAN_DEFAULTS.maxLeads)
  assert.equal(b.maxPremises, POLICY_MODEL_SCAN_DEFAULTS.maxPremises)
  assert.equal(b.maxResources, POLICY_MODEL_SCAN_DEFAULTS.maxResources)
  assert.equal(b.walk.maxFiles, POLICY_MODEL_SCAN_DEFAULTS.maxFiles)
  assert.equal(b.walk.maxTotalBytes, POLICY_MODEL_SCAN_DEFAULTS.maxTotalBytes)
  assert.equal(b.walk.maxDepth, DATA_ACCESS_OBLIGATION_SCAN_DEFAULTS.maxDepth)
  for (const [key, ceiling] of Object.entries(POLICY_MODEL_SCAN_HARD_CEILINGS)) {
    assert.ok(Number.isSafeInteger(ceiling) && ceiling >= POLICY_MODEL_SCAN_DEFAULTS[key as keyof typeof POLICY_MODEL_SCAN_DEFAULTS], `${key}: finite ceiling >= default`)
  }
  // The shared repo walk follows the obligation-scan knob unless a policy-specific override is set.
  assert.equal(resolvePolicyModelScanBudget({ env: { KOVO_DAO_MAX_FILES: '30000' } }).walk.maxFiles, 30_000)
  assert.equal(resolvePolicyModelScanBudget({ env: { KOVO_DAO_MAX_FILES: '30000', [POLICY_MODEL_SCAN_ENV_KEYS.maxFiles]: '500' } }).walk.maxFiles, 500)
})

test('policy-model budget: env overrides, explicit precedence, and clamping to [1, hardCeiling]', () => {
  const k = POLICY_MODEL_SCAN_ENV_KEYS, h = POLICY_MODEL_SCAN_HARD_CEILINGS
  const env = { [k.maxRules]: '700', [k.maxLeads]: '9', [k.maxPremises]: '33', [k.maxResources]: '44', [k.maxTotalBytes]: '1048576' }
  const b = resolvePolicyModelScanBudget({ env })
  assert.deepEqual([b.maxRules, b.maxLeads, b.maxPremises, b.maxResources, b.walk.maxTotalBytes], [700, 9, 33, 44, 1_048_576])
  assert.equal(resolvePolicyModelScanBudget({ env, overrides: { maxLeads: 3 } }).maxLeads, 3, 'explicit override beats env')
  const huge = resolvePolicyModelScanBudget({ env: {
    [k.maxFiles]: '999999999', [k.maxTotalBytes]: '999999999999', [k.maxRules]: '999999999', [k.maxLeads]: '999999999',
    [k.maxPremises]: '999999999', [k.maxResources]: '999999999',
  } })
  assert.deepEqual(
    [huge.walk.maxFiles, huge.walk.maxTotalBytes, huge.maxRules, huge.maxLeads, huge.maxPremises, huge.maxResources],
    [h.maxFiles, h.maxTotalBytes, h.maxRules, h.maxLeads, h.maxPremises, h.maxResources], 'env values clamp to the hard ceilings',
  )
  assert.equal(resolvePolicyModelScanBudget({ overrides: { maxRules: 10 ** 9 }, env: {} }).maxRules, h.maxRules)
  assert.equal(resolvePolicyModelScanBudget({ overrides: { maxLeads: 0 }, env: {} }).maxLeads, 1, 'explicit values clamp to >= 1')
  for (const bad of ['', '0', '-4', 'abc', '1.5', ' ']) {
    assert.equal(resolvePolicyModelScanBudget({ env: { [k.maxLeads]: bad } }).maxLeads, POLICY_MODEL_SCAN_DEFAULTS.maxLeads, `malformed env ${JSON.stringify(bad)} ignored`)
  }
})

test('extractPolicyModel honors the KOVO_POLICY_MAX_LEADS env ceiling with truncation telemetry', () => {
  const root = buildRepo('vulnerable', 3)
  try {
    const full = extractPolicyModel({ repoRoot: root, env: {} })
    assert.ok(full.missingGuardLeads.length >= 2, `fixture yields several leads (got ${full.missingGuardLeads.length})`)
    assert.equal(full.truncated, false)
    const capped = extractPolicyModel({ repoRoot: root, env: { [POLICY_MODEL_SCAN_ENV_KEYS.maxLeads]: '1' } })
    assert.equal(capped.missingGuardLeads.length, 1)
    assert.equal(capped.truncated, true, 'hitting the lead ceiling is reported, never silent')
  } finally { rmSync(root, { recursive: true, force: true }) }
})

// ---- pipeline wiring -----------------------------------------------------------------------------------------

const put = (root: string, rel: string, content: string): void => {
  mkdirSync(dirname(join(root, rel)), { recursive: true })
  writeFileSync(join(root, rel), content, 'utf8')
}

/** Single-app NestJS repo: `controllers` controllers, each with owner/admin-guarded siblings and one sibling missing the guard. */
function buildRepo(twin: 'vulnerable' | 'clean', controllers = 1): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-policy-pipeline-'))
  put(root, 'package.json', `${JSON.stringify({ name: 'projects-api', dependencies: { '@nestjs/common': '10.0.0', '@nestjs/core': '10.0.0' } }, null, 2)}\n`)
  for (let c = 0; c < controllers; c += 1) {
    const res = ['projects', 'boards', 'reports'][c]!
    put(root, `src/${res}/${res}.controller.ts`, [
      `import { Controller, Delete, Get, Param, Post } from '@nestjs/common'`,
      `@Controller('${res}')`,
      `export class ${res[0]!.toUpperCase()}${res.slice(1)}Controller {`,
      `  @Get()`, `  list() {`, `    return []`, `  }`,
      ...['remove', 'archive', 'transferOwnership'].flatMap(m => [
        `  @Post(':id/${m}')`, `  @Roles(Role.OWNER, Role.ADMIN)`, `  async ${m}(@Param('id') id: string) {`, `    return this.svc.${m}(id)`, `  }`]),
      `  @Delete(':id/keys')`,
      ...(twin === 'clean' ? [`  @Roles(Role.OWNER, Role.ADMIN)`] : []),
      `  async revokeApiKeys(@Param('id') id: string) {`, `    return this.svc.revokeApiKeys(id)`, `  }`,
      `}`,
    ].join('\n'))
  }
  return root
}

const turnDriver = async (req: Option7TurnRequest): Promise<readonly InvestigatorAction[]> =>
  req.toolNames.includes(PLANNER_TOOL)
    ? [{ tool: PLANNER_TOOL, hypotheses: [] } as unknown as InvestigatorAction]
    : [{ tool: 'complete', summary: 'no further leads' } as InvestigatorAction]

async function runPipeline(root: string, env: NodeJS.ProcessEnv): Promise<{ hypotheses: readonly CodeGuidedHypothesis[]; matrix: WhiteBoxStaticMatrixStats }> {
  let matrix: WhiteBoxStaticMatrixStats | undefined
  const res = await runWhiteBoxPipeline({
    repoDir: root, allowedOrigins: [ORIGIN], allowedPersonas: ['org_a_owner', 'org_a_member'], turnDriver, trivy: 'off', env,
    onMatrixStats: m => { matrix = m },
  })
  assert.ok(matrix, 'matrix stats emitted')
  return { hypotheses: res.hypotheses, matrix }
}

const rbacOf = (hs: readonly CodeGuidedHypothesis[]) => hs.filter(h => h.anomalyKind === 'intra_tenant_rbac_bfla')
const dossierShape = (h: CodeGuidedHypothesis) => ({
  method: h.method, pathTemplate: h.pathTemplate, file: h.file, line: h.line, authCheck: h.authCheck, authState: h.authState,
  evidenceSource: h.evidenceSource, origin: h.origin, rolePremise: h.rolePremise,
})

test('non-sharded pipeline: KOVO_V10_POLICY_LEADS=0|false|off opt-out emits zero policy leads and no policy telemetry', async () => {
  const root = buildRepo('vulnerable')
  try {
    for (const optOut of ['0', 'false', 'off']) {
      const env = { KOVO_WB_SHARDED_AUDITOR: '0', [POLICY_LEADS_ENV]: optOut }
      const { hypotheses, matrix } = await runPipeline(root, env)
      assert.equal(matrix.mode, 'chunked')
      assert.equal(rbacOf(hypotheses).length, 0, 'flag OFF: no policy-derived dossiers')
      assert.ok(hypotheses.every(h => h.rolePremise === undefined))
      assert.equal(matrix.policyLeads, undefined, 'flag OFF: matrix stats unchanged')
      assert.equal(matrix.policyModelTruncated, undefined)
    }
  } finally { rmSync(root, { recursive: true, force: true }) }
})

test('non-sharded pipeline: KOVO_V10_POLICY_LEADS unset (default ON) or =1 promotes intra_tenant_rbac_bfla dossiers with the role premise', async () => {
  const vuln = buildRepo('vulnerable'), clean = buildRepo('clean')
  try {
    const unset = await runPipeline(vuln, { KOVO_WB_SHARDED_AUDITOR: '0' })
    assert.equal(rbacOf(unset.hypotheses).length, 1, 'default ON: unset env promotes the sibling RBAC dossier')
    assert.equal(unset.matrix.policyLeads, 1)
    const { hypotheses, matrix } = await runPipeline(vuln, { KOVO_WB_SHARDED_AUDITOR: '0', [POLICY_LEADS_ENV]: '1' })
    assert.equal(matrix.mode, 'chunked')
    const rbac = rbacOf(hypotheses)
    assert.equal(rbac.length, 1, `one sibling RBAC dossier (got ${JSON.stringify(rbac.map(h => h.pathTemplate))})`)
    const h = rbac[0]!
    assert.equal(h.method, 'DELETE')
    assert.equal(h.pathTemplate, '/projects/:id/keys')
    assert.equal(h.origin, ORIGIN)
    assert.equal(h.authState, 'user')
    assert.equal(h.rolePremise?.kind, 'sibling_handler_premise')
    assert.deepEqual([...(h.rolePremise?.requiredRoles ?? [])], ['owner', 'admin'])
    assert.equal(matrix.policyLeads, 1)
    assert.equal(matrix.policyModelTruncated, false)
    assert.ok((matrix.deterministicAppended ?? 0) >= 1, 'policy dossiers count toward the deterministic append telemetry')

    const cleanRun = await runPipeline(clean, { KOVO_WB_SHARDED_AUDITOR: '0', [POLICY_LEADS_ENV]: '1' })
    assert.equal(rbacOf(cleanRun.hypotheses).length, 0, 'clean twin: zero policy leads')
    assert.equal(cleanRun.matrix.policyLeads, 0)
  } finally {
    rmSync(vuln, { recursive: true, force: true }); rmSync(clean, { recursive: true, force: true })
  }
})

test('sharded and non-sharded pipelines produce identical policy dossiers behind KOVO_V10_POLICY_LEADS=1', async () => {
  const root = buildRepo('vulnerable', 3)
  try {
    const chunked = await runPipeline(root, { KOVO_WB_SHARDED_AUDITOR: '0', [POLICY_LEADS_ENV]: '1' })
    const sharded = await runPipeline(root, { KOVO_WB_SHARDED_AUDITOR: '1', [POLICY_LEADS_ENV]: '1' })
    assert.equal(chunked.matrix.mode, 'chunked')
    assert.equal(sharded.matrix.mode, 'sharded_app')
    assert.equal(sharded.matrix.policyLeads, undefined, 'sharded mode: the auditor owns policy promotion (no double extraction)')
    const shape = (hs: readonly CodeGuidedHypothesis[]) => rbacOf(hs).map(dossierShape).sort((a, b) => `${a.pathTemplate}`.localeCompare(`${b.pathTemplate}`))
    const c = shape(chunked.hypotheses), s = shape(sharded.hypotheses)
    assert.equal(c.length, 3, 'one dossier per controller')
    assert.deepEqual(c, s)
    assert.ok(c.every(h => h.rolePremise !== undefined))
  } finally { rmSync(root, { recursive: true, force: true }) }
})
