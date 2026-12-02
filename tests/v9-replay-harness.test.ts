/**
 * Hermetic suite for the 0-LLM sanitized trajectory & seam replay harness (`scripts/v9-replay-dogfood-trajectories.ts`).
 *
 * Builds a synthetic Kovo-shaped run DB (temp SQLite, same column names as `src/server/store.ts`) plus a synthetic
 * `<org>/<repo>` multi-repo fixture, then proves:
 *   1. `--mode diagnose` emits a Seam Funnel Report with per-origin probes, rejection taxonomy, sentinel presence,
 *      and explicit failed seam assertions for the live run's plumbing seams;
 *   2. `--mode replay` re-runs the live production seams at $0 LLM, flags a broken signed-URL bucket binding and an
 *      unresolvable SCA lead, and flips them to PASS once the fixture is fixed (broken seam vs fixed seam);
 *   3. no raw body, header value, query string, or quoted literal ever reaches the JSON output;
 *   4. the CLI exit codes (0 pass / 1 hard seam failure / 2 usage) and `--out` file contract.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, before, describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { Store } from '../src/server/store.ts'
import {
  buildSeamFunnel, parseArgs, reasonKey, readRunMetadata, runHarness, sanitizePath, type HarnessReport, type SeamAssertion,
} from '../scripts/v9-replay-dogfood-trajectories.ts'

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'v9-replay-dogfood-trajectories.ts')
const RUN_ID = '00000000-0000-4000-8000-000000000001'
const PORTAL = 'http://portal.example.test', UPLOADS = 'http://uploads.example.test', IDLE = 'http://idle.example.test'
/** Canary values planted in fields the harness must never emit. */
const CANARIES = ['BODYCANARY7f3a9c', 'COOKIECANARY51be0d', 'QUERYCANARY2c88e4', 'REASONCANARY9d01aa', 'SEGMENTCANARY<x>']

const put = (root: string, rel: string, content: string): void => {
  mkdirSync(dirname(join(root, rel)), { recursive: true })
  writeFileSync(join(root, rel), content)
}
const json = (v: unknown): string => `${JSON.stringify(v, null, 2)}\n`

const SIGN = "file(req.body.name).getSignedUrl({ version: 'v4', action: 'write', expires: Date.now() + 60000 })"
const uploadHandler = (bucketExpr: string): string => [
  "const express = require('express')",
  "const { Storage } = require('@google-cloud/storage')",
  'const app = express()',
  'const storage = new Storage()',
  "app.post('/mint-upload-url', async (req, res) => {",
  `  const [url] = await storage.bucket(${bucketExpr}).${SIGN}`,
  '  res.json({ url })',
  '})',
  "app.get('/healthz', (req, res) => res.send('ok'))",
  'module.exports = app',
  '',
].join('\n')

function buildRepos(root: string): void {
  // Portal: Next.js app whose pinned version + middleware matcher yields a confirmed SCA x config lead.
  put(root, 'example-org/web-portal/package.json', json({ name: 'web-portal', homepage: `${PORTAL}/`, dependencies: { next: '14.2.10' } }))
  put(root, 'example-org/web-portal/package-lock.json', json({ lockfileVersion: 3, packages: { '': {}, 'node_modules/next': { version: '14.2.10' } } }))
  put(root, 'example-org/web-portal/src/middleware.ts', [
    "import { NextResponse } from 'next/server'",
    'export function middleware() { return NextResponse.next() }',
    "export const config = { matcher: ['/admin/:path*', '/dashboard'] }",
    '',
  ].join('\n'))
  // Upload service: signed-URL mint whose bucket comes from an unresolvable call (broken seam until fixed).
  put(root, 'example-org/upload-svc/package.json', json({ name: 'upload-svc', homepage: `${UPLOADS}/`, dependencies: { express: '4.21.2' } }))
  put(root, 'example-org/upload-svc/index.js', uploadHandler('pickBucket(req)'))
}

function buildRunDb(path: string): void {
  const db = new DatabaseSync(path)
  db.exec(`
    CREATE TABLE runs (id TEXT PRIMARY KEY, status TEXT, phase TEXT, source_mode TEXT, approved TEXT NOT NULL, created_at INTEGER NOT NULL);
    CREATE TABLE endpoints (id TEXT PRIMARY KEY, run_id TEXT, origin TEXT, method TEXT, path_template TEXT, source TEXT, auth_requirement TEXT);
    CREATE TABLE broker_exchanges (
      id TEXT PRIMARY KEY, run_id TEXT, origin TEXT, method TEXT, path_and_query TEXT, persona_handle TEXT, status INTEGER,
      req_headers TEXT, resp_headers TEXT, body_preview TEXT, secret_matches TEXT, created_at INTEGER);
    CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT, kind TEXT, message TEXT, detail TEXT, created_at INTEGER);
  `)
  db.prepare('INSERT INTO runs VALUES (?, ?, ?, ?, ?, ?)').run(RUN_ID, 'completed', 'done', 'repo', JSON.stringify([PORTAL, UPLOADS, IDLE]), 1)
  db.prepare('INSERT INTO runs VALUES (?, ?, ?, ?, ?, ?)').run('00000000-0000-4000-8000-000000000000', 'completed', 'done', 'public', '[]', 0)
  const ep = db.prepare('INSERT INTO endpoints VALUES (?, ?, ?, ?, ?, ?, ?)')
  ep.run('e1', RUN_ID, PORTAL, 'GET', '/dashboard', 'phase0', 'session')
  ep.run('e2', RUN_ID, UPLOADS, 'POST', '/mint-upload-url', 'whitebox', null)
  const ex = db.prepare('INSERT INTO broker_exchanges VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)')
  const secretHeaders = JSON.stringify({ cookie: `sid=${CANARIES[1]}`, accept: 'application/json' })
  ex.run('x1', RUN_ID, PORTAL, 'GET', `/dashboard?token=${CANARIES[2]}`, 'alice', 200, secretHeaders, JSON.stringify({ 'set-cookie': CANARIES[1] }), `{"secret":"${CANARIES[0]}"}`, JSON.stringify([CANARIES[0]]), 1)
  ex.run('x2', RUN_ID, PORTAL, 'GET', '/admin', null, 401, '{}', '{}', CANARIES[0], '[]', 2)
  ex.run('x3', RUN_ID, PORTAL, 'GET', '/admin', 'anon', 200, JSON.stringify({ Authorization: 'Bearer kovo-invalid-probe' }), '{}', CANARIES[0], '[]', 3)
  ex.run('x4', RUN_ID, UPLOADS, 'POST', `/mint-upload-url/${encodeURIComponent(CANARIES[4])}`, 'alice', 200, secretHeaders, '{}', CANARIES[0], '[]', 4)
  ex.run('x5', RUN_ID, UPLOADS, 'GET', '/files/123e4567-e89b-42d3-a456-426614174000', 'alice', 404, '{}', '{}', CANARIES[0], '[]', 5)
  const ev = db.prepare('INSERT INTO events (run_id, kind, message, detail, created_at) VALUES (?, ?, ?, ?, ?)')
  ev.run(RUN_ID, 'v9.option7.wb_plan', 'plan', JSON.stringify({ filesPacked: 4, sourceChars: 900, hypothesesCount: 2, elapsedMs: 10, reposDetected: 2, repoOriginBindings: 1, hypothesesPerRepo: { 'web-portal': 2 } }), 1)
  ev.run(RUN_ID, 'v9.option7.wb_static_matrix', 'matrix', JSON.stringify({ mode: 'chunked', appsTotal: 2, siblingAnomalies: 1, scaConfirmedLeads: 1, trivyStatus: 'disabled' }), 2)
  ev.run(RUN_ID, 'v9.option7.verify_result', 'vr', JSON.stringify({ assetId: 'asset_admin', terminalExchangeId: 'x3', verified: false, reason: `terminal status mismatch on "${CANARIES[3]}" at /admin?q=${CANARIES[2]}`, invariant: 'authz_guard', hopCount: 2 }), 3)
  ev.run(RUN_ID, 'v9.option7.verify_result', 'vr', JSON.stringify({ assetId: 'asset_admin', terminalExchangeId: 'x3', verified: true, reason: 'ok', invariant: 'authz_guard', hopCount: 2 }), 4)
  ev.run(RUN_ID, 'v9.option7.corroborated_verify', 'cv', JSON.stringify({ oracleId: 'sca_corroborated_cve', confirmed: false, rejectedBy: 'host_sca_lead_not_found', exchangeIds: ['x2', 'x3'] }), 5)
  ev.run(RUN_ID, 'v9.option7.corroborated_verify', 'cv', JSON.stringify({ oracleId: 'signed_url_upload_policy', confirmed: false, rejectedBy: 'signed_url_missing_bucket_allowlist', exchangeIds: ['x4'] }), 6)
  ev.run(RUN_ID, 'v9.option7.turn', 'unrelated', JSON.stringify({ note: CANARIES[3] }), 7)
  db.close()
}

const byId = (r: { assertions: readonly SeamAssertion[] }, id: string): SeamAssertion | undefined => r.assertions.find(a => a.id === id)
const assertNoLeak = (text: string): void => {
  for (const c of CANARIES) assert.equal(text.includes(c), false, `output leaked planted canary ${c}`)
  assert.equal(text.includes(encodeURIComponent(CANARIES[4]!)), false)
  assert.equal(text.toLowerCase().includes('kovo-invalid-probe'), false, 'sentinel header value is reduced to a boolean')
}

describe('v9 replay harness', () => {
  let tmp = '', repos = '', dbPath = '', seamsPath = ''
  before(() => {
    tmp = mkdtempSync(join(tmpdir(), 'kovo-replay-harness-'))
    repos = join(tmp, 'repos'); dbPath = join(tmp, 'kovo.sqlite'); seamsPath = join(tmp, 'seams.json')
    buildRepos(repos)
    buildRunDb(dbPath)
    writeFileSync(seamsPath, json([
      { kind: 'signed_url_upload_policy', handlerFile: 'upload-svc/index.js', handlerSymbol: '/mint-upload-url', method: 'POST', path: '/mint-upload-url' },
    ]))
  })
  after(() => rmSync(tmp, { recursive: true, force: true }))

  test('sanitizers strip queries, opaque/probe segments, and quoted literals', () => {
    assert.equal(sanitizePath('/api/users/42/files/abc?x=1#y'), '/api/users/{param}/files/abc')
    assert.equal(sanitizePath('/a/<b>/c'), '/a/{param}/c')
    assert.equal(sanitizePath('/r/{id}/:slug'), '/r/{id}/:slug')
    assert.equal(reasonKey(`mismatch on "${CANARIES[3]}" at /admin?q=1`), 'mismatch on at')
    assert.equal(reasonKey(undefined), 'unspecified')
  })

  test('readRunMetadata reads structured tuples only (read-only, latest run by default)', () => {
    const meta = readRunMetadata(dbPath)
    assert.equal(meta.runId, RUN_ID)
    assert.deepEqual(meta.approvedOrigins, [PORTAL, UPLOADS, IDLE])
    assert.equal(meta.exchanges.length, 5)
    assert.deepEqual(meta.exchanges.map(e => e.hasSentinelHeader), [false, false, true, false, false])
    assert.deepEqual(meta.exchanges.map(e => e.path), ['/dashboard', '/admin', '/admin', '/mint-upload-url/{param}', '/files/{param}'])
    assert.equal(meta.exchanges[1]!.persona, 'anon')
    assert.equal(meta.verifyChain.length, 2)
    assert.equal(meta.corroborated.length, 2)
    assert.equal(meta.wbPlan?.reposDetected, 2)
    assertNoLeak(JSON.stringify(meta))
    assert.throws(() => readRunMetadata(dbPath, 'missing-run'), /run not found/)
  })

  test('--mode diagnose: Seam Funnel Report flags live plumbing seams with explicit failed assertions', async () => {
    const report = await runHarness(parseArgs(['--mode', 'diagnose', '--db', dbPath, '--run-id', RUN_ID]))
    const text = JSON.stringify(report)
    assertNoLeak(text)
    assert.equal(report.passed, false)
    assert.equal(byId(report, 'all_approved_origins_probed')?.status, 'failed')
    assert.match(byId(report, 'all_approved_origins_probed')!.detail, /idle\.example\.test/)
    assert.equal(byId(report, 'no_host_sca_lead_not_found')?.status, 'failed')
    assert.equal(byId(report, 'no_signed_url_missing_bucket_allowlist')?.status, 'failed')
    assert.equal(byId(report, 'no_host_handler_not_found')?.status, 'passed')
    assert.equal(byId(report, 'no_out_of_scope_exchanges')?.status, 'passed')
    assert.equal(byId(report, 'sentinel_probe_present')?.status, 'passed')
    assert.equal(byId(report, 'repos_bound')?.status, 'failed')
    const perOrigin = report.perOrigin as Record<string, { exchanges: number; sentinelProbes: number; anonProbes: number }>
    assert.equal(perOrigin[PORTAL]!.exchanges, 3)
    assert.equal(perOrigin[PORTAL]!.sentinelProbes, 1)
    assert.equal(perOrigin[PORTAL]!.anonProbes, 2)
    assert.equal(perOrigin[IDLE]!.exchanges, 0)
    assert.deepEqual(report.verifyCorroboratedRejections, { 'sca_corroborated_cve:host_sca_lead_not_found': 1, 'signed_url_upload_policy:signed_url_missing_bucket_allowlist': 1 })
    assert.deepEqual(report.verifyChainRejections, { 'terminal status mismatch on at': 1 })
    const seams = (report.diagnostics as Array<{ seam: string }>).map(d => d.seam).sort()
    assert.deepEqual(seams, ['host_sca_lead_not_found', 'origin_never_probed', 'sca_lead_resolution_mismatch', 'signed_url_missing_bucket_allowlist', 'unbound_repos'])
  })

  test('buildSeamFunnel skips corroborated assertions when the run made no verify_corroborated calls', () => {
    const { assertions } = buildSeamFunnel({ ...readRunMetadata(dbPath, RUN_ID), corroborated: [] })
    assert.equal(byId({ assertions }, 'no_host_sca_lead_not_found')?.status, 'skipped')
  })

  test('--mode replay: broken seams FAIL, then PASS after the fixture is fixed (0 LLM, fast)', async () => {
    const t0 = performance.now()
    const broken = await runHarness(parseArgs(['--mode', 'replay', '--repos-dir', repos, '--db', dbPath, '--run-id', RUN_ID, '--seams', seamsPath]))
    assertNoLeak(JSON.stringify(broken))
    assert.equal(broken.passed, false)
    assert.equal(byId(broken, 'repos_bound')?.status, 'passed', 'both repos bind via config-declared hostnames')
    assert.equal(byId(broken, 'app_units_discovered')?.status, 'passed')
    assert.equal(byId(broken, 'sca_lead_resolves:next:CVE-2025-29927')?.status, 'passed', 'pipeline SCA lead resolves on the host')
    assert.equal(byId(broken, 'deterministic_hypotheses_bound')?.status, 'passed')
    const handler = byId(broken, 'signed_url_handler_resolves:upload-svc/index.js')
    assert.equal(handler?.status, 'failed')
    assert.equal(handler?.detail, 'signed_url_missing_bucket_allowlist')
    const live = Object.fromEntries((broken.liveSeamStatus as Array<{ seam: string; status: string }>).map(s => [s.seam, s.status]))
    assert.deepEqual(live, { host_sca_lead_not_found: 'now_passing', signed_url_missing_bucket_allowlist: 'still_failing' })
    const bindings = broken.repoOriginBindings as Array<{ repoKey: string; origins: string[] }>
    assert.deepEqual(Object.fromEntries(bindings.map(b => [b.repoKey, b.origins])), { 'web-portal': [PORTAL], 'upload-svc': [UPLOADS] })
    const pipeline = broken.pipeline as { deterministic: number; scaConfirmedLeads: number }
    assert.ok(pipeline.deterministic >= 1 && pipeline.scaConfirmedLeads >= 1)

    // Fix the seam (handler-scoped bucket literal) and replay: every hard assertion passes.
    put(repos, 'example-org/upload-svc/index.js', uploadHandler("'tenant-uploads'"))
    const fixed = await runHarness(parseArgs(['--mode', 'replay', '--repos-dir', repos, '--db', dbPath, '--run-id', RUN_ID, '--seams', seamsPath]))
    assertNoLeak(JSON.stringify(fixed))
    assert.equal(byId(fixed, 'signed_url_handler_resolves:upload-svc/index.js')?.status, 'passed')
    assert.equal(byId(fixed, 'live_seam_fixed:signed_url_missing_bucket_allowlist')?.status, 'passed')
    assert.equal(fixed.passed, true, JSON.stringify(fixed.assertions.filter(a => a.status === 'failed')))
    assert.ok(performance.now() - t0 < 15_000, 'two replays stay well inside the fast inner-loop budget')
    put(repos, 'example-org/upload-svc/index.js', uploadHandler('pickBucket(req)'))
  })

  test('--mode replay: an SCA probe the host cannot resolve is a hard host_sca_lead_not_found failure', async () => {
    const bogus = join(tmp, 'bogus-seams.json')
    writeFileSync(bogus, json([{ kind: 'sca_corroborated_cve', advisoryId: 'GHSA-0000-0000-0000', packageName: 'next' }]))
    const report = await runHarness(parseArgs(['--mode', 'replay', '--repos-dir', repos, '--origins', `${PORTAL},${UPLOADS}`, '--seams', bogus]))
    const a = byId(report, 'sca_lead_resolves:next:GHSA-0000-0000-0000')
    assert.equal(a?.status, 'failed')
    assert.equal(a?.detail, 'host_sca_lead_not_found')
    assert.equal(report.passed, false)
    assert.equal('liveSeamStatus' in report, false, 'no --db => no live-run regression map')
  })

  test('parseArgs rejects incomplete invocations', () => {
    assert.throws(() => parseArgs([]), /--mode/)
    assert.throws(() => parseArgs(['--mode', 'diagnose']), /requires --db/)
    assert.throws(() => parseArgs(['--mode', 'replay', '--repos-dir', '/x']), /--db or --origins/)
    assert.throws(() => parseArgs(['--mode', 'bogus']), /unknown --mode/)
  })

  test('CLI: exit codes, --out file contract, and stdout carries no raw data', () => {
    const outPath = join(tmp, 'diag.json')
    const run = (args: string[]) => spawnSync(process.execPath, [SCRIPT, ...args], { cwd: REPO_ROOT, encoding: 'utf8', timeout: 60_000 })
    const diag = run(['--mode', 'diagnose', '--db', dbPath, '--out', outPath])
    assert.equal(diag.status, 1, diag.stderr)
    assert.match(diag.stdout, /^v9-replay: diagnose FAIL/)
    const written = readFileSync(outPath, 'utf8')
    assertNoLeak(written + diag.stdout + diag.stderr)
    assert.equal((JSON.parse(written) as HarnessReport).mode, 'diagnose')
    assert.equal(run(['--mode', 'diagnose', '--db', dbPath, '--no-fail', '--out', outPath]).status, 0)
    assert.equal(run(['--mode', 'diagnose']).status, 2)
    assert.equal(run(['--mode', 'diagnose', '--db', join(tmp, 'absent.sqlite')]).status, 2)
  })

  test('schema drift guard: every column the harness reads exists in a freshly migrated Kovo store', () => {
    const storeDir = join(tmp, 'store')
    mkdirSync(storeDir, { recursive: true })
    const store = new Store(storeDir)
    store.close()
    const db = new DatabaseSync(join(storeDir, 'kovo.sqlite'), { readOnly: true })
    try {
      const cols = (table: string): Set<string> => new Set((db.prepare(`PRAGMA table_info(${table})`).all() as Array<{ name: string }>).map(r => r.name))
      const need: Record<string, readonly string[]> = {
        runs: ['id', 'status', 'phase', 'source_mode', 'approved', 'created_at'],
        endpoints: ['run_id', 'origin', 'method', 'path_template', 'source', 'auth_requirement'],
        broker_exchanges: ['run_id', 'origin', 'method', 'path_and_query', 'persona_handle', 'status', 'req_headers', 'created_at'],
        events: ['id', 'run_id', 'kind', 'detail'],
      }
      for (const [table, wanted] of Object.entries(need)) {
        const have = cols(table)
        assert.deepEqual(wanted.filter(c => !have.has(c)), [], `${table} is missing harness column(s)`)
      }
    } finally {
      db.close()
    }
    assert.throws(() => readRunMetadata(join(storeDir, 'kovo.sqlite')), /no runs/, 'an empty real store is read cleanly (read-only)')
  })
})
