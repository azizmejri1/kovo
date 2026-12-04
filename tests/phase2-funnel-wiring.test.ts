/**
 * Phase 2 funnel wiring guards (from the Phase 1 KVM forensics on large monorepos):
 *   - the data-access obligation walk defaults to 20k files (4k truncated `twenty` before its server packages);
 *   - the per-asset total source-call ceiling stays small enough that one unmapped asset cannot starve Wave 2;
 *   - `data_access_obligation` dossiers arrive pre-bound to a known static route when the matrix already maps the
 *     obligation's handler (no source-call chase to map ORM symbols to entrypoints);
 *   - the KVM dogfood harness forwards only allowlisted v10 Phase 2 flags and tallies verify rejections as enum
 *     codes only (never reason text, URLs, bodies, cookies, or payloads).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import {
  DATA_ACCESS_OBLIGATION_SCAN_DEFAULTS, DATA_ACCESS_OBLIGATION_SCAN_HARD_CEILINGS, resolveDataAccessObligationScanBudgets,
} from '../src/server/run-safety-budgets.ts'
import {
  consumeSourceCallSlot, createSourceCallBudgetState, IDENTICAL_SOURCE_CALL_REPEAT_LIMIT, recordSourceBudgetWireProgress,
} from '../src/server/engine/source-call-budgets.ts'
import { bindObligationToStaticRoute } from '../src/server/engine/obligation-route-binding.ts'
import {
  promoteDeterministicHypotheses, type AppAuditUnit, type ObligationLeadSummary, type StaticRouteSummary,
} from '../src/server/engine/whitebox-app-auditor.ts'

const ROOT = resolve(import.meta.dirname, '..')
const SCRIPT_PATH = join(ROOT, 'scripts', 'oss-dogfood-vm.sh')
const ORIGIN = 'http://app.local.test:3000'

const scratch: string[] = []
const tempDir = (): string => { const d = mkdtempSync(join(tmpdir(), 'kovo-p2-funnel-')); scratch.push(d); return d }
test.after(() => { for (const d of scratch) rmSync(d, { recursive: true, force: true }) })

// ---- 1. obligation scan budget -------------------------------------------------------------------------------

test('data-access obligation walk defaults to 20k files with headroom above the default and scaled byte ceiling', () => {
  assert.equal(DATA_ACCESS_OBLIGATION_SCAN_DEFAULTS.maxFiles, 20_000)
  assert.ok(DATA_ACCESS_OBLIGATION_SCAN_HARD_CEILINGS.maxFiles > DATA_ACCESS_OBLIGATION_SCAN_DEFAULTS.maxFiles, 'env override can still raise maxFiles')
  assert.ok(DATA_ACCESS_OBLIGATION_SCAN_DEFAULTS.maxTotalBytes >= 64 * 1024 * 1024, 'byte ceiling scales with the file ceiling')
  assert.ok(DATA_ACCESS_OBLIGATION_SCAN_DEFAULTS.maxTotalBytes <= DATA_ACCESS_OBLIGATION_SCAN_HARD_CEILINGS.maxTotalBytes)

  const defaults = resolveDataAccessObligationScanBudgets({ env: {} })
  assert.equal(defaults.maxFiles, 20_000)
  assert.equal(defaults.maxTotalBytes, DATA_ACCESS_OBLIGATION_SCAN_DEFAULTS.maxTotalBytes)
  assert.equal(resolveDataAccessObligationScanBudgets({ env: { KOVO_DAO_MAX_FILES: '30000' } }).maxFiles, 30_000)
  assert.equal(resolveDataAccessObligationScanBudgets({ env: { KOVO_DAO_MAX_FILES: '9999999' } }).maxFiles, DATA_ACCESS_OBLIGATION_SCAN_HARD_CEILINGS.maxFiles)
  assert.equal(resolveDataAccessObligationScanBudgets({ env: { KOVO_DAO_MAX_FILES: '500' } }).maxFiles, 500)
  assert.equal(resolveDataAccessObligationScanBudgets({ overrides: { maxFiles: 120 }, env: { KOVO_DAO_MAX_FILES: '30000' } }).maxFiles, 120, 'explicit beats env')
})

// ---- 2. per-asset source-call ceiling ------------------------------------------------------------------------

test('v11: no per-asset total source-call ceiling — only identical zero-progress repeats stop a source loop', () => {
  const state = createSourceCallBudgetState()
  let allowed = 0
  for (let i = 0; i < 100; i += 1) if (consumeSourceCallSlot(state, 'read_source', `read_source|path=f${i}.ts`).allowed) allowed += 1
  assert.equal(allowed, 100, 'the retired 24-call total ceiling no longer gags distinct source reads')
  let identical = 0
  for (let i = 0; i < 10; i += 1) if (consumeSourceCallSlot(state, 'read_source', 'read_source|path=same.ts').allowed) identical += 1
  assert.equal(identical, IDENTICAL_SOURCE_CALL_REPEAT_LIMIT, 'identical repeats are refused once the stall limit is reached')
  recordSourceBudgetWireProgress(state)
  assert.equal(consumeSourceCallSlot(state, 'read_source', 'read_source|path=same.ts').allowed, true)
})

// ---- 3. obligation -> static route pre-binding ---------------------------------------------------------------

const UNIT: AppAuditUnit = { appId: 'packages/api-server', relRoot: 'packages/api-server', origins: [ORIGIN] }
const obligation = (over: Partial<ObligationLeadSummary> = {}): ObligationLeadSummary => ({
  id: 'dao_1', appId: 'packages/api-server', kind: 'unscoped_entity_lookup', language: 'ts', model: 'Invoice',
  file: 'packages/api-server/src/invoices/invoices.controller.ts', line: 42, enclosingSymbol: 'getInvoice',
  missingPredicates: ['workspaceId'], secondaryFkFields: [], severity: 'high', summary: 'findUnique on Invoice without workspace scope', ...over,
})
const route = (over: Partial<StaticRouteSummary>): StaticRouteSummary => ({
  appId: 'packages/api-server', method: 'GET', path: '/api/invoices/:id', file: 'packages/api-server/src/invoices/invoices.controller.ts', line: 38, ...over,
})

test('promoteDeterministicHypotheses pre-binds the nearest same-file route onto an obligation', () => {
  const routes = [
    route({ method: 'GET', path: '/api/invoices', line: 20 }),
    route({ method: 'GET', path: '/api/invoices/:id', line: 38 }),
    route({ method: 'DELETE', path: '/api/invoices/:id', line: 60 }),
  ]
  const [h] = promoteDeterministicHypotheses({ units: [UNIT], obligations: [obligation()], staticRoutes: routes, allowedOrigins: [ORIGIN] })
  assert.ok(h)
  assert.equal(h.evidenceSource, 'data_access_obligation')
  assert.equal(h.method, 'GET')
  assert.equal(h.pathTemplate, '/api/invoices/:id')
  assert.equal(h.routeOrAction, 'GET /api/invoices/:id')
  assert.equal(h.origin, ORIGIN)
  assert.ok(h.verificationHint?.controlVsVariant?.includes('pre-bound from the static route matrix (same_file)'))
  assert.ok(!h.verificationHint?.controlVsVariant?.includes('to its live entrypoint'), 'bound dossiers do not ask the model to map the entrypoint')
  assert.ok(h.detail?.includes('route=GET /api/invoices/:id'))
})

test('handler-symbol match through resolved handler files beats a same-file positional guess and prefers write methods for write obligations', () => {
  const serviceFile = 'packages/api-server/src/invoices/invoices.service.ts'
  const o = obligation({ file: serviceFile, line: 90, enclosingSymbol: 'InvoicesService.updateInvoice', kind: 'unverified_secondary_fk_binding', secondaryFkFields: ['customerId'] })
  const routes = [
    route({ method: 'GET', path: '/api/invoices/:id', handler: 'getInvoice', relatedFiles: [serviceFile] }),
    route({ method: 'PATCH', path: '/api/invoices/:id', handler: 'updateInvoice', line: 50, relatedFiles: [serviceFile] }),
    route({ method: 'GET', path: '/api/health', file: serviceFile, line: 10 }),
  ]
  const b = bindObligationToStaticRoute(o, routes)
  assert.equal(b?.kind, 'handler_symbol')
  assert.equal(b?.route.method, 'PATCH')
  const [h] = promoteDeterministicHypotheses({ units: [UNIT], obligations: [o], staticRoutes: routes, allowedOrigins: [ORIGIN] })
  assert.equal(h?.routeOrAction, 'PATCH /api/invoices/:id')
  assert.ok(h?.relatedFiles?.includes('packages/api-server/src/invoices/invoices.controller.ts'), 'the route file rides along as a related file')
})

test('logical ops (GraphQL / tRPC) bind routeOrAction only; Server Actions bind page path + action id', () => {
  const resolver = 'packages/api-server/src/workspace/workspace.resolver.ts'
  const gql = promoteDeterministicHypotheses({
    units: [UNIT], allowedOrigins: [ORIGIN],
    obligations: [obligation({ file: resolver, line: 30, enclosingSymbol: 'deleteWorkspaceMember' })],
    staticRoutes: [route({ method: 'POST', path: 'graphql:Mutation.deleteWorkspaceMember', file: resolver, line: 12, framework: 'graphql' })],
  })[0]
  assert.equal(gql?.routeOrAction, 'POST graphql:Mutation.deleteWorkspaceMember')
  assert.equal(gql?.pathTemplate, undefined, 'a logical op never invents an HTTP path')

  const actionFile = 'packages/api-server/src/app/teams/actions.ts'
  const sa = promoteDeterministicHypotheses({
    units: [UNIT], allowedOrigins: [ORIGIN],
    obligations: [obligation({ file: actionFile, line: 8, enclosingSymbol: 'removeTeamMember', kind: 'unverified_secondary_fk_binding' })],
    staticRoutes: [route({ method: 'POST', path: 'action:removeTeamMember', file: actionFile, line: 5, isServerAction: true, actionId: 'abc123def', pagePath: '/teams/:teamId/settings' })],
  })[0]
  assert.equal(sa?.method, 'POST')
  assert.equal(sa?.pathTemplate, '/teams/:teamId/settings')
  assert.equal(sa?.verificationHint?.actionId, 'abc123def')
})

test('unmatched or ambiguous obligations stay unbound (no invented routes, no cross-app binding)', () => {
  const o = obligation({ file: 'packages/api-server/src/billing/ledger.ts', line: 12, enclosingSymbol: 'update' })
  // Same-named handlers in two other files: an ambiguous cross-file symbol match is refused.
  const ambiguous = [
    route({ method: 'PATCH', path: '/api/a/:id', handler: 'update', file: 'packages/api-server/src/a.controller.ts' }),
    route({ method: 'PATCH', path: '/api/b/:id', handler: 'update', file: 'packages/api-server/src/b.controller.ts' }),
  ]
  assert.equal(bindObligationToStaticRoute(o, ambiguous), undefined)
  // A unique cross-file symbol match binds.
  assert.equal(bindObligationToStaticRoute(o, ambiguous.slice(0, 1))?.kind, 'symbol_in_app')
  // A route from another app never binds, even on an exact file + symbol match.
  const foreign = [route({ appId: 'packages/other-app', file: o.file, handler: 'update', line: 1 })]
  assert.equal(bindObligationToStaticRoute(o, foreign), undefined)
  // Module-level obligation in a multi-route file without line info: no positional guess.
  const noLines = [route({ file: o.file, line: undefined, path: '/x' }), route({ file: o.file, line: undefined, path: '/y' })]
  assert.equal(bindObligationToStaticRoute({ ...o, enclosingSymbol: '(module)' }, noLines), undefined)

  const [h] = promoteDeterministicHypotheses({ units: [UNIT], obligations: [o], staticRoutes: ambiguous, allowedOrigins: [ORIGIN] })
  assert.equal(h?.routeOrAction, undefined)
  assert.equal(h?.method, undefined)
  assert.ok(h?.verificationHint?.controlVsVariant?.includes('to its live entrypoint'), 'unbound dossiers keep the mapping instruction')
})

// ---- 4. KVM dogfood harness: v10 Phase 2 flags + verify_reject_counts ----------------------------------------

const hermeticEnv = (home: string): Record<string, string> => ({
  PATH: process.env.PATH ?? '/usr/bin:/bin', HOME: home, TMPDIR: home, KOVO_RELEASE_VM_CACHE: join(home, 'vm-cache'),
})

test('oss-dogfood-vm.sh --dry-run forwards only the explicitly pinned v10 Phase 2 flags (product default-ON)', () => {
  const run = (extra: string[]) => {
    const home = tempDir()
    const res = spawnSync('bash', [SCRIPT_PATH, '--dry-run', '--target', 'twenty', ...extra], { cwd: ROOT, encoding: 'utf8', timeout: 30_000, env: hermeticEnv(home) })
    assert.equal(res.status, 0, res.stderr)
    return res.stdout
  }
  const off = run([])
  assert.ok(off.includes('feature flags:    default-ON (KOVO_V10_LEAD_MARKET, KOVO_V10_MATRIX_SWEEP, KOVO_V10_POLICY_LEADS, KOVO_V9_BROWSER_DISCOVERY; set =0 to opt out)'))
  for (const name of ['KOVO_V10_LEAD_MARKET', 'KOVO_V10_MATRIX_SWEEP', 'KOVO_V9_BROWSER_DISCOVERY']) assert.ok(!off.includes(`${name}=1`), `${name}=1 is only forwarded when explicitly pinned`)

  const all = run(['--lead-market', '--matrix-sweep', '--browser-discovery'])
  assert.ok(all.includes('feature flags:    KOVO_V10_LEAD_MARKET=1 KOVO_V10_MATRIX_SWEEP=1 KOVO_V9_BROWSER_DISCOVERY=1'))
  assert.ok(all.includes('KOVO_V10_LEAD_MARKET=1 KOVO_V10_MATRIX_SWEEP=1 KOVO_V9_BROWSER_DISCOVERY=1 kovo scan --local-lab'))
  assert.ok(all.includes('verify_reject_counts'))

  const one = run(['--browser-discovery'])
  assert.ok(one.includes('feature flags:    KOVO_V9_BROWSER_DISCOVERY=1\n'))
})

test('the in-VM driver re-validates feature flags against the allowlist and passes them only to the scan exec', () => {
  const home = tempDir()
  const gen = spawnSync('bash', ['-c', 'set -euo pipefail; source "$1"; OSS_TARGET=twenty; load_target_plugin; vm_driver_sh', 'h', SCRIPT_PATH], {
    cwd: ROOT, encoding: 'utf8', timeout: 30_000, env: hermeticEnv(home),
  })
  assert.equal(gen.status, 0, gen.stderr)
  const driver = gen.stdout
  assert.ok(driver.includes('declare -ar OSS_FEATURE_FLAG_ALLOWLIST=([0]="KOVO_V10_LEAD_MARKET" [1]="KOVO_V10_MATRIX_SWEEP" [2]="KOVO_V9_BROWSER_DISCOVERY" [3]="KOVO_V10_POLICY_LEADS")'))
  assert.ok(driver.includes('docker exec -w /app -e KOVO_ALLOW_LOCAL_LAB=1 "${feature_env[@]}" "$CONTAINER" node'))
  assert.equal(driver.split('"${feature_env[@]}"').length - 1, 1, 'flags reach exactly one exec: the scan')
  assert.ok(driver.includes('add_error "unknown_feature_flag"'))

  // Exercise the validation block in isolation: allowlisted NAME=1 passes, anything else fails closed.
  const block = /^# Re-validate the v10 engine flags[\s\S]*?^fi$/m.exec(driver)?.[0] ?? ''
  assert.ok(block, 'driver must carry the flag validation block')
  const validate = (flags: string) => spawnSync('bash', ['-c', [
    'set -euo pipefail', 'declare -ar OSS_FEATURE_FLAG_ALLOWLIST=(KOVO_V10_LEAD_MARKET KOVO_V10_MATRIX_SWEEP KOVO_V9_BROWSER_DISCOVERY)',
    'add_error() { printf "ERR:%s\\n" "$1"; }', `FEATURE_FLAGS='${flags}'`, "feature_env=(); feature_flags_json='[]'", block,
    'printf "ENV:%s\\n" "${feature_env[*]}"; printf "JSON:%s\\n" "$feature_flags_json"',
  ].join('\n')], { encoding: 'utf8' })
  const ok = validate('KOVO_V10_LEAD_MARKET=1 KOVO_V9_BROWSER_DISCOVERY=1')
  assert.equal(ok.status, 0, ok.stderr)
  assert.ok(ok.stdout.includes('ENV:-e KOVO_V10_LEAD_MARKET=1 -e KOVO_V9_BROWSER_DISCOVERY=1'))
  assert.ok(ok.stdout.includes('JSON:["KOVO_V10_LEAD_MARKET","KOVO_V9_BROWSER_DISCOVERY"]'))
  for (const bad of ['NODE_OPTIONS=1', 'KOVO_V10_LEAD_MARKET=0', 'KOVO_V10_LEAD_MARKET=1;id', 'KOVO_ALLOW_LOCAL_LAB=1']) {
    const res = validate(bad)
    assert.equal(res.status, 2, `${bad} must fail closed`)
    assert.ok(res.stdout.includes('ERR:unknown_feature_flag'))
    assert.ok(!res.stdout.includes('ENV:'))
  }
  const none = validate('none')
  assert.equal(none.status, 0)
  assert.ok(none.stdout.includes('JSON:[]'))
})

test('findings.mjs tallies verify rejections as enum codes only (zero reason text, URLs, bodies, cookies, or tokens)', () => {
  const home = tempDir()
  const dataDir = join(home, 'data')
  mkdirSync(dataDir)
  const db = new DatabaseSync(join(dataDir, 'kovo.sqlite'))
  db.exec(`
    CREATE TABLE endpoints (run_id TEXT, source TEXT, code_location TEXT);
    CREATE TABLE chain_steps (run_id TEXT, category TEXT, skills TEXT, title TEXT, hypothesis TEXT);
    CREATE TABLE facts (run_id TEXT, kind TEXT);
    CREATE TABLE findings (id TEXT, run_id TEXT, finding TEXT, replay_spec_id TEXT);
    CREATE TABLE replay_specs (id TEXT, spec TEXT, proof_kind TEXT);
    CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT, kind TEXT, message TEXT, detail TEXT);
  `)
  const ev = db.prepare('INSERT INTO events (run_id, kind, message, detail) VALUES (?, ?, ?, ?)')
  const vr = (detail: Record<string, unknown>, runId = 'run1') => ev.run(runId, 'v9.option7.verify_result', 'SECRETMESSAGE http://oss-target:3000/api/x?token=SECRETQUERY', JSON.stringify(detail))
  vr({ verified: false, reason: 'v8_oracle_failed (dual_tenant_abac): missing_denied_control_on_terminal_route (expected=GET /api/docs/42?token=SECRETQUERY, received=[])' })
  vr({ verified: false, reason: 'v8_oracle_failed (dual_tenant_abac): missing_denied_control_on_terminal_route (expected=POST /x)' })
  vr({ verified: false, reason: 'terminal_impact_unproven: obtaining a job/export handle, signed URL, or cache ack is an intermediate capability' })
  vr({ verified: false, reason: 'terminal_impact_unproven: zero_delta_post_mutation_readback — post-chain readback identical' })
  vr({ verified: false, reason: 'no confirmed receipt', scriptReason: 'compile: failed' })
  vr({ verified: false, reason: 'Cookie: sessionId=SECRETCOOKIE body={"SECRETBODY":1}' })
  vr({ verified: false, reason: 'deadbeefdeadbeefdeadbeef_cafe: SECRETHEX' })
  vr({ verified: true, reason: 'Kernel confirmed.' })
  vr({ verified: false, reason: 'missing_denied_control' }, 'run2')
  ev.run('run1', 'v9.option7.submit_verify_script', 'm', JSON.stringify({ confirmed: false, reason: 'missing_denied_control: control returned 200 with SECRETBODY' }))
  ev.run('run1', 'v9.option7.submit_verify_script', 'm', JSON.stringify({ confirmed: true, reason: 'ok' }))
  ev.run('run1', 'v9.option7.corroborated_verify', 'm', JSON.stringify({ confirmed: false, rejectedBy: 'host_sca_lead_not_found', params: { path: '/SECRETPATH' } }))
  ev.run('run1', 'v9.option7.corroborated_verify', 'm', JSON.stringify({ confirmed: false, rejectedBy: 'Bearer SECRETTOKEN', reason: 'x' }))
  db.close()

  const js = spawnSync('bash', ['-c', 'set -euo pipefail; source "$1"; findings_js', 'h', SCRIPT_PATH], { cwd: ROOT, encoding: 'utf8', env: hermeticEnv(home) })
  assert.equal(js.status, 0, js.stderr)
  const res = spawnSync(process.execPath, ['--input-type=module', '-e', js.stdout], {
    encoding: 'utf8', env: { PATH: process.env.PATH ?? '', OSS_DATA_DIR: dataDir, OSS_RUN_ID: 'run1' },
  })
  assert.equal(res.status, 0, res.stderr)
  const out = JSON.parse(res.stdout.trim().split('\n').pop() ?? '{}')
  assert.deepEqual(out.verify_reject_counts, {
    'unclassified': 3,
    'v8_oracle_failed:missing_denied_control_on_terminal_route': 2,
    'compile_failed': 1,
    'host_sca_lead_not_found': 1,
    'missing_denied_control': 1,
    'terminal_impact_unproven': 1,
    'terminal_impact_unproven:zero_delta_post_mutation_readback': 1,
  })
  assert.deepEqual(out.verify_outcomes, {
    verify_chain: { confirmed: 1, rejected: 7 }, submit_verify_script: { confirmed: 1, rejected: 1 }, verify_corroborated: { confirmed: 0, rejected: 2 },
  })
  for (const key of Object.keys(out.verify_reject_counts)) assert.ok(/^[a-z0-9_:]+$/.test(key), `enum-only key: ${key}`)
  for (const leak of ['SECRET', 'oss-target', '/api/', 'token', 'Cookie', 'Bearer', 'deadbeef']) assert.ok(!res.stdout.includes(leak), `scorecard must not leak ${leak}`)
  assert.equal(out.counter_errors, undefined)
})
