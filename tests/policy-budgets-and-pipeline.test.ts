/**
 * Policy-model extractor safety ceilings (`run-safety-budgets.ts`) and the sibling RBAC leads the run session's
 * static surface (`session-static-surface.ts`) feeds both turn sources (role premise, clean twin, determinism).
 *
 * Hermetic: synthetic single-app repo (vulnerable / clean twin), Trivy off.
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

const rbacLeadShape = (root: string) =>
  extractPolicyModel({ repoRoot: root, env: {} }).missingGuardLeads
    .map(l => ({ routeHint: l.routeHint, file: l.file, line: l.line, requiredRoles: [...l.requiredRoles], premise: l.rolePremise?.kind }))
    .sort((a, b) => `${a.routeHint}`.localeCompare(`${b.routeHint}`))

test('policy model yields the sibling RBAC lead with its role premise; clean twin yields none', () => {
  const vuln = buildRepo('vulnerable'), clean = buildRepo('clean')
  try {
    const leads = rbacLeadShape(vuln)
    assert.equal(leads.length, 1, `one sibling RBAC lead (got ${JSON.stringify(leads.map(l => l.routeHint))})`)
    assert.equal(leads[0]!.premise, 'sibling_handler_premise')
    assert.deepEqual(leads[0]!.requiredRoles, ['owner', 'admin'])
    assert.equal(rbacLeadShape(clean).length, 0, 'clean twin: zero policy leads')
  } finally {
    rmSync(vuln, { recursive: true, force: true }); rmSync(clean, { recursive: true, force: true })
  }
})

test('multi-controller policy model yields one lead per controller, deterministically across runs', () => {
  const root = buildRepo('vulnerable', 3)
  try {
    const first = rbacLeadShape(root), second = rbacLeadShape(root)
    assert.equal(first.length, 3, 'one lead per controller (no double extraction)')
    assert.deepEqual(first, second)
    assert.ok(first.every(l => l.premise !== undefined))
  } finally { rmSync(root, { recursive: true, force: true }) }
})
