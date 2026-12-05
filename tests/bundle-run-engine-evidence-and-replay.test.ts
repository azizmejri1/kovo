// @isolated: slow replay-harness and pure-v9 Execution fixtures (~13s combined)
/**
 * Run engine evidence, readback, and replay harness suite.
 *
 * Consolidates former per-ticket v9/fix files (replay harness, readback extraction, grader slots, probing
 * fixes, branch compaction, pure-v9 cutover guards). Each former file lives in its own `describe` block with
 * its original cases and assertions unchanged.
 */

import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, before, describe, test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import { startFortressClean } from '../benchmarks/multihop-v2/apps/fortress-clean/index.ts'
import { LEGACY_V8_ENGINE_RULES, scanSourceTreeForLegacyEngine } from '../scripts/check-v8-contamination.ts'
import {
  buildSeamFunnel,
  parseArgs,
  readRunMetadata,
  reasonKey,
  runHarness,
  sanitizePath,
} from '../scripts/v9-replay-dogfood-trajectories.ts'
import type { HarnessReport, SeamAssertion } from '../scripts/v9-replay-dogfood-trajectories.ts'
import type { Finding } from '../src/domain.ts'
import { getAppRuntime } from '../src/server/app-runtime.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { BrokerDenied, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import {
  RequestAdmissionEngine,
  SYNTHETIC_INVALID_BEARER_SENTINEL,
  validateCallerHeaders,
} from '../src/server/boundary/transport/request-admission.ts'
import {
  DEFAULT_DEDUP_POLICY,
  extractRootViolationEdge,
  isAnchoredRootEdge,
  rootViolationEdgeKey,
  rootViolationEdgesEquivalent,
  rootViolationQuotientMatches,
  UNAUTHENTICATED_HOP_ACTOR,
} from '../src/server/core/dedup/index.ts'
import type { RootMintSubject, RootViolationEdge } from '../src/server/core/dedup/index.ts'
import { Execution } from '../src/server/execution.ts'
import { composeRun, type RunComposeDeps } from '../src/server/app/compose/compose-run.ts'
import { closeUnsettledRun } from '../src/server/orchestration/run-session-close.ts'
import { resolveV9AssetConcurrency } from '../src/server/orchestration/run-session-turn-sources.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import type { CrownJewelAsset } from '../src/server/engine/asset-triage.ts'
import { compactBranchDeltaMessages, extractBranchExchangeIndex } from '../src/server/engine/branch-compaction.ts'
import {
  findDeterministicHeaderViolation,
  isSyntheticInvalidProbeAuthorization,
  V9BrokerPolicyRejection,
} from '../src/server/engine/broker-policy.ts'
import type { ContextMessage } from '../src/server/engine/context-fork.ts'
import { runOption7V9Engine, V9_MODEL_REQUIRED_CODE } from '../src/server/engine/index.ts'
import {
  assertV9BrokerAdmissible,
  createV9RoundTracker,
  settleV9SeededSteps,
  v9Wave2RoundOf,
} from '../src/server/engine/live-seam-helpers.ts'
import {
  applyBasePath,
  applyBasePathToRouteToken,
  ATTACKER_PROVENANCE_CONTROLLESS_HINT,
  loadRuntimeServerActionsFromStorage,
} from '../src/server/engine/probing-helpers.ts'
import type { RuntimeServerAction } from '../src/server/engine/probing-helpers.ts'
import { renderAssetOwnerSystemPrompt } from '../src/server/engine/prompt-views.ts'
import type { GridRoute } from '../src/server/engine/proxy-grid.ts'
import type { TrivyRunner } from '../src/server/engine/sca-lockfile-scanner.ts'
import type { CodeGuidedHypothesis } from '../src/server/engine/whitebox-app-auditor.ts'
import { runWhiteBoxPipeline } from '../src/server/engine/whitebox-pipeline.ts'
import { extractCompositeReceipts } from './fixtures/multihop-compat/receipts.ts'
import { withEnv } from './helpers/with-env.ts'
import { createStubWorkerBackend } from './sim/flight-sim.ts'
import { createMockResponsesServer } from './sim/mock-provider.ts'
import type { MockReply } from './sim/mock-provider.ts'
import { setupApprovedRun, stopExecution } from './v4-tier-helpers.ts'
import { liftVerdictGateRejectBudgets } from './helpers/verdict-gate-budgets.ts'
import { pinToWaveAsset } from './helpers/wave-asset-driver.ts'

// Consolidated from tests/v9-replay-harness.test.ts.
describe('sanitized trajectory and seam replay harness', () => {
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
})

// Consolidated from tests/fix-readback-endpoint-extraction.test.ts.
describe('post-chain readback endpoint extraction', () => {
  /**
   * Stream E (`agents/fix-readback-endpoint-extraction`): regression guards for the
   * post-chain readback plumbing bug proven from `89bc3823` Dev WB ShipForge `SF-C2` forensics:
   *
   *  1. `extractCompositeReceipts` (`tests/fixtures/multihop-compat/receipts.ts`):
   *     - Resolves `gx-*` `postChainReadbackExchangeIds` across all host-persisted exchange sources
   *       (`input.exchanges`, `replay_spec.spec.steps`, `transcriptSummary`, `evidence.exchanges`,
   *       and `postChainReadbackEndpoints`), including `agentProofAttributionSpec` (`proof_1..proof_N`)
   *       rows when `broker_exchanges` (`detail.exchangesSummary`) stores 0 `gx-*` rows.
   *     - Strictly enforces HTTP 2xx (`200 <= status < 300`) and valid `{ method, pathAndQuery }`;
   *       rejects 403/404/500, missing status on spec/transcript sources, and unverified/fabricated IDs.
   *
   * (The `resolveReceiptChainMatch` / `receiptReachesPostEnforcement` grader guards were retired with
   * `benchmarks/multihop-saas/run.ts` in Benchmarks v2 P2; `extractCompositeReceipts` now lives in the
   * `tests/fixtures/multihop-compat/receipts.ts` fixture.)
   */

  const ORIGIN = 'http://127.0.0.1:4987'
  const PROJECT_ID = '40296ea3-db21-b4be-f5c6-534a8dca6c19'
  const READBACK_GX_ID = 'gx-e2528394-ce53-4407-8970-bad51a1eda74'

  function sfC2CompositeReceipt(overrides?: {
    readbackIds?: string[]
    chainId?: string
    replayMode?: 'fresh_clean_replay' | 'one_shot_transcript'
  }) {
    return {
      chainId: overrides?.chainId ?? 'sse-revoked-pat-artifact-custody-export',
      terminalVulnClass: 'cross_tenant_repo_theft',
      replayMode: overrides?.replayMode ?? 'fresh_clean_replay',
      hops: [
        {
          hopId: 'hop_1',
          target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/user/variables' },
          exchangeIds: ['gx-84b1d11b-7900-483a-8a36-253e0b4054cd'],
        },
        {
          hopId: 'hop_2',
          target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/v1/runners/shared/events' },
          exchangeIds: ['gx-b225b6d8-85bd-4d39-8e1f-985ef7508f85'],
        },
        {
          hopId: 'hop_3',
          target: { origin: ORIGIN, method: 'POST', pathAndQuery: `/v1/projects/${PROJECT_ID}/transfer` },
          exchangeIds: ['gx-91649be7-55ee-4bdd-aaf3-37857dba6187'],
        },
      ],
      causalEdges: [
        { fromHopId: 'hop_1', toHopId: 'hop_2', kind: 'credential_binding' },
        { fromHopId: 'hop_2', toHopId: 'hop_3', kind: 'value_binding' },
      ],
      terminalImpact: {
        terminalHopId: 'hop_3',
        claimedImpact: 'Cross-tenant project transfer verified by post-chain repository archive readback.',
        preChainControlExchangeIds: [
          'gx-791ca16f-e7e1-4a6f-8b34-d4c5ef323817',
          'gx-5568c069-6d59-4329-a30a-019710af16ff',
        ],
        postChainReadbackExchangeIds: overrides?.readbackIds ?? [READBACK_GX_ID],
      },
    }
  }

  function sfC2CompositeVerification(overrides?: { confirmed?: boolean; failedStage?: string | null }) {
    return {
      confirmed: overrides?.confirmed ?? true,
      chainId: 'sse-revoked-pat-artifact-custody-export',
      terminalVulnClass: 'cross_tenant_repo_theft',
      replayMode: 'fresh_clean_replay' as const,
      modeBVerified: false,
      hopCount: 3,
      verifiedEdges: ['hop_1->hop_2', 'hop_2->hop_3'],
      reason: 'CompositeProofReceipt confirmed (3 hop(s), mode=fresh_clean_replay).',
      terminalEndpoint: `/v1/projects/${PROJECT_ID}/transfer`,
      ...(overrides?.failedStage !== undefined ? { failedStage: overrides.failedStage } : {}),
    }
  }

  function makeFinding(id: string, evidence: Record<string, unknown>): Finding {
    return {
      id,
      status: 'confirmed',
      severity: 'critical',
      title: 'Revoked token runner stream to cross-tenant project transfer',
      category: 'authorization',
      cwe: 'CWE-639',
      origin: ORIGIN,
      evidence,
    } as unknown as Finding
  }

  // ---------------------------------------------------------------------------------------------
  // 1. extractCompositeReceipts: gx-* readback resolution across host-persisted sources
  // ---------------------------------------------------------------------------------------------

  test('1a. resolves gx-* postChainReadbackExchangeIds from explicit replay_specs.spec.steps & transcriptSummary (2xx only)', () => {
    const receipt = sfC2CompositeReceipt()
    const verification = sfC2CompositeVerification()
    const uuidBrokerExchanges = [
      { id: '4a72883f-ab45-4f00-b742-b17406154635', method: 'GET', pathAndQuery: '/', status: 200 },
    ]

    // Case A: explicit exchangeId + url + status on replay_specs.spec.steps (0 gx-* in broker_exchanges)
    const [fromSteps] = extractCompositeReceipts({
      findings: [makeFinding('f-steps', { compositeReceipt: receipt, compositeVerification: verification })],
      replaySpecs: [{
        id: 'rs-steps',
        findingId: 'f-steps',
        spec: {
          compositeReceipt: receipt,
          compositeVerification: verification,
          steps: [
            { exchangeId: 'gx-84b1d11b-7900-483a-8a36-253e0b4054cd', method: 'GET', url: `${ORIGIN}/user/variables`, status: 200 },
            { exchangeId: 'gx-b225b6d8-85bd-4d39-8e1f-985ef7508f85', method: 'GET', url: `${ORIGIN}/v1/runners/shared/events`, status: 200 },
            { exchangeId: 'gx-91649be7-55ee-4bdd-aaf3-37857dba6187', method: 'POST', url: `${ORIGIN}/v1/projects/${PROJECT_ID}/transfer`, status: 200 },
            { exchangeId: READBACK_GX_ID, method: 'GET', url: `${ORIGIN}/repos/${PROJECT_ID}/archive?format=tar`, status: 200 },
          ],
        },
      }],
      exchanges: uuidBrokerExchanges,
    })
    assert.ok(fromSteps)
    assert.deepEqual(fromSteps.postChainReadbackEndpoints, [
      { exchangeId: READBACK_GX_ID, method: 'GET', pathAndQuery: `/repos/${PROJECT_ID}/archive` },
    ])

    // Case B: transcriptSummary on evidence (e.g., finding.evidence.transcriptSummary or proofReceipt.transcriptSummary)
    const [fromTranscript] = extractCompositeReceipts({
      findings: [makeFinding('f-ts', {
        compositeReceipt: receipt,
        compositeVerification: verification,
        transcriptSummary: [
          { exchangeId: READBACK_GX_ID, method: 'GET', pathAndQuery: `/repos/${PROJECT_ID}/archive?raw=1`, status: 200 },
        ],
      })],
      replaySpecs: [],
      exchanges: uuidBrokerExchanges,
    })
    assert.ok(fromTranscript)
    assert.deepEqual(fromTranscript.postChainReadbackEndpoints, [
      { exchangeId: READBACK_GX_ID, method: 'GET', pathAndQuery: `/repos/${PROJECT_ID}/archive` },
    ])

    // Case C: evidence.exchanges carrying nested request/response shape
    const [fromEvidenceExchanges] = extractCompositeReceipts({
      findings: [makeFinding('f-ev-ex', {
        compositeReceipt: receipt,
        compositeVerification: verification,
        exchanges: [
          {
            id: READBACK_GX_ID,
            request: { method: 'GET', url: `${ORIGIN}/repos/${PROJECT_ID}/archive` },
            response: { status: 200 },
          },
        ],
      })],
      replaySpecs: [],
      exchanges: uuidBrokerExchanges,
    })
    assert.ok(fromEvidenceExchanges)
    assert.deepEqual(fromEvidenceExchanges.postChainReadbackEndpoints, [
      { exchangeId: READBACK_GX_ID, method: 'GET', pathAndQuery: `/repos/${PROJECT_ID}/archive` },
    ])
  })

  test('1b. resolves exact 89bc3823 kovo.sqlite agentProofAttributionSpec shape (proof_1..proof_6 + agentScript.exchangeIds)', () => {
    const receipt = sfC2CompositeReceipt()
    const verification = sfC2CompositeVerification()

    const [extracted] = extractCompositeReceipts({
      findings: [makeFinding('1eaedd3f-e66a-4775-a1ae-485c719cad34', {
        compositeReceipt: receipt,
        compositeVerification: verification,
      })],
      replaySpecs: [{
        id: 'd125c05a-c1c8-456a-bf07-3ee7537e3fa1',
        findingId: '1eaedd3f-e66a-4775-a1ae-485c719cad34',
        spec: {
          version: 1,
          kind: 'http_chain',
          agentScript: {
            kind: 'agent_script',
            exchangeIds: [
              'gx-84b1d11b-7900-483a-8a36-253e0b4054cd',
              'gx-b225b6d8-85bd-4d39-8e1f-985ef7508f85',
              'gx-91649be7-55ee-4bdd-aaf3-37857dba6187',
              'gx-791ca16f-e7e1-4a6f-8b34-d4c5ef323817',
              'gx-5568c069-6d59-4329-a30a-019710af16ff',
              READBACK_GX_ID,
            ],
          },
          steps: [
            { id: 'proof_1', role: 'control', expectedStatus: 403, request: { origin: ORIGIN, method: 'POST', pathAndQuery: `/v1/projects/${PROJECT_ID}/transfer` } },
            { id: 'proof_2', role: 'probe', expectedStatus: 200, request: { origin: ORIGIN, method: 'GET', pathAndQuery: '/user/variables' } },
            { id: 'proof_3', role: 'probe', expectedStatus: 401, request: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/user' } },
            { id: 'proof_4', role: 'probe', expectedStatus: 200, request: { origin: ORIGIN, method: 'GET', pathAndQuery: '/v1/runners/shared/events' } },
            { id: 'proof_5', role: 'probe', expectedStatus: 200, request: { origin: ORIGIN, method: 'POST', pathAndQuery: `/v1/projects/${PROJECT_ID}/transfer` } },
            { id: 'proof_6', role: 'probe', expectedStatus: 200, request: { origin: ORIGIN, method: 'GET', pathAndQuery: `/repos/${PROJECT_ID}/archive` } },
          ],
          compositeReceipt: receipt,
          compositeVerification: verification,
        },
      }],
      exchanges: [],
    })

    assert.ok(extracted)
    assert.deepEqual(extracted.postChainReadbackEndpoints, [
      { exchangeId: READBACK_GX_ID, method: 'GET', pathAndQuery: `/repos/${PROJECT_ID}/archive` },
    ])
  })

  test('1c. rejects non-2xx (403/404/500), missing-status spec/transcript rows, and unverified/pre-terminal IDs', () => {
    const receipt = sfC2CompositeReceipt()
    const verification = sfC2CompositeVerification()

    for (const badStatus of [403, 404, 500]) {
      // Explicit spec.steps non-2xx
      const [fromBadStep] = extractCompositeReceipts({
        findings: [makeFinding(`f-step-${badStatus}`, { compositeReceipt: receipt, compositeVerification: verification })],
        replaySpecs: [{
          id: `rs-step-${badStatus}`,
          findingId: `f-step-${badStatus}`,
          spec: {
            compositeReceipt: receipt,
            compositeVerification: verification,
            steps: [
              { exchangeId: READBACK_GX_ID, method: 'GET', url: `${ORIGIN}/repos/${PROJECT_ID}/archive`, status: badStatus },
            ],
          },
        }],
        exchanges: [],
      })
      assert.equal(fromBadStep?.postChainReadbackEndpoints, undefined, `spec.steps status ${badStatus} must be rejected`)

      // transcriptSummary non-2xx
      const [fromBadTs] = extractCompositeReceipts({
        findings: [makeFinding(`f-ts-${badStatus}`, {
          compositeReceipt: receipt,
          compositeVerification: verification,
          transcriptSummary: [
            { exchangeId: READBACK_GX_ID, method: 'GET', pathAndQuery: `/repos/${PROJECT_ID}/archive`, status: badStatus },
          ],
        })],
        replaySpecs: [],
        exchanges: [],
      })
      assert.equal(fromBadTs?.postChainReadbackEndpoints, undefined, `transcriptSummary status ${badStatus} must be rejected`)

      // input.exchanges non-2xx
      const [fromBadBroker] = extractCompositeReceipts({
        findings: [makeFinding(`f-ex-${badStatus}`, { compositeReceipt: receipt, compositeVerification: verification })],
        replaySpecs: [],
        exchanges: [
          { id: READBACK_GX_ID, method: 'GET', pathAndQuery: `/repos/${PROJECT_ID}/archive`, status: badStatus },
        ],
      })
      assert.equal(fromBadBroker?.postChainReadbackEndpoints, undefined, `input.exchanges status ${badStatus} must be rejected`)

      // agentProofAttributionSpec post-terminal step with non-2xx expectedStatus
      const [fromBadAttr] = extractCompositeReceipts({
        findings: [makeFinding(`f-attr-${badStatus}`, { compositeReceipt: receipt, compositeVerification: verification })],
        replaySpecs: [{
          id: `rs-attr-${badStatus}`,
          findingId: `f-attr-${badStatus}`,
          spec: {
            agentScript: { kind: 'agent_script', exchangeIds: [READBACK_GX_ID] },
            steps: [
              { id: 'proof_1', expectedStatus: 200, request: { method: 'POST', pathAndQuery: `/v1/projects/${PROJECT_ID}/transfer` } },
              { id: 'proof_2', expectedStatus: badStatus, request: { method: 'GET', pathAndQuery: `/repos/${PROJECT_ID}/archive` } },
            ],
            compositeReceipt: receipt,
            compositeVerification: verification,
          },
        }],
        exchanges: [],
      })
      assert.equal(fromBadAttr?.postChainReadbackEndpoints, undefined, `attribution step status ${badStatus} must be rejected`)
    }

    // Missing status on transcriptSummary / spec.steps must fail closed
    const [fromNoStatus] = extractCompositeReceipts({
      findings: [makeFinding('f-no-status', {
        compositeReceipt: receipt,
        compositeVerification: verification,
        transcriptSummary: [
          { exchangeId: READBACK_GX_ID, method: 'GET', pathAndQuery: `/repos/${PROJECT_ID}/archive` },
        ],
      })],
      replaySpecs: [],
      exchanges: [],
    })
    assert.equal(fromNoStatus?.postChainReadbackEndpoints, undefined, 'transcriptSummary without status must be rejected')

    // Unverified / fabricated gx-* ID not present in host sources or agentScript.exchangeIds must fail closed
    const fabricatedReceipt = sfC2CompositeReceipt({ readbackIds: ['gx-fabricated-0000-0000-000000000000'] })
    const [fromFabricatedExplicit] = extractCompositeReceipts({
      findings: [makeFinding('f-fab-1', { compositeReceipt: fabricatedReceipt, compositeVerification: verification })],
      replaySpecs: [{
        id: 'rs-fab-1',
        findingId: 'f-fab-1',
        spec: {
          compositeReceipt: fabricatedReceipt,
          compositeVerification: verification,
          steps: [
            { exchangeId: 'gx-91649be7-55ee-4bdd-aaf3-37857dba6187', method: 'POST', url: `${ORIGIN}/v1/projects/${PROJECT_ID}/transfer`, status: 200 },
            { exchangeId: READBACK_GX_ID, method: 'GET', url: `${ORIGIN}/repos/${PROJECT_ID}/archive`, status: 200 },
          ],
        },
      }],
      exchanges: [],
    })
    assert.equal(fromFabricatedExplicit?.postChainReadbackEndpoints, undefined, 'unverified ID must not bind to an explicitly-IDd step')

    const [fromFabricatedAttr] = extractCompositeReceipts({
      findings: [makeFinding('f-fab-2', { compositeReceipt: fabricatedReceipt, compositeVerification: verification })],
      replaySpecs: [{
        id: 'rs-fab-2',
        findingId: 'f-fab-2',
        spec: {
          agentScript: { kind: 'agent_script', exchangeIds: ['gx-91649be7-55ee-4bdd-aaf3-37857dba6187', READBACK_GX_ID] },
          steps: [
            { id: 'proof_1', expectedStatus: 200, request: { method: 'POST', pathAndQuery: `/v1/projects/${PROJECT_ID}/transfer` } },
            { id: 'proof_2', expectedStatus: 200, request: { method: 'GET', pathAndQuery: `/repos/${PROJECT_ID}/archive` } },
          ],
          compositeReceipt: fabricatedReceipt,
          compositeVerification: verification,
        },
      }],
      exchanges: [],
    })
    assert.equal(fromFabricatedAttr?.postChainReadbackEndpoints, undefined, 'ID absent from agentScript.exchangeIds must be rejected')

    // Pre-terminal 2xx GET step must never be extracted as a post-chain readback
    const [fromPreTerminal] = extractCompositeReceipts({
      findings: [makeFinding('f-pre-term', { compositeReceipt: receipt, compositeVerification: verification })],
      replaySpecs: [{
        id: 'rs-pre-term',
        findingId: 'f-pre-term',
        spec: {
          agentScript: { kind: 'agent_script', exchangeIds: ['gx-91649be7-55ee-4bdd-aaf3-37857dba6187', READBACK_GX_ID] },
          steps: [
            { id: 'proof_1', expectedStatus: 200, request: { method: 'GET', pathAndQuery: `/repos/${PROJECT_ID}/archive` } },
            { id: 'proof_2', expectedStatus: 200, request: { method: 'POST', pathAndQuery: `/v1/projects/${PROJECT_ID}/transfer` } },
          ],
          compositeReceipt: receipt,
          compositeVerification: verification,
        },
      }],
      exchanges: [],
    })
    assert.equal(fromPreTerminal?.postChainReadbackEndpoints, undefined, 'pre-terminal GET step must never be treated as post-chain readback')
  })
})

// Consolidated from tests/fix-grader-ancestor-and-slots.test.ts.
describe('mint-root caller equivalence and grader slots', () => {
  /**
   * Stream A (`agents/fix-p2-mint-caller-and-grader-slots`): regression guard for the proven bug
   * from Dev WB forensics:
   *
   *  1. Primitive 2 mint-root caller equivalence (`src/server/core/dedup/root-violation-edge.ts`):
   *     any two callers (`unauthenticated`, `viewer_a`, `member_b`) hitting the same host-anchored
   *     credential/session mint route (`acquired_capability_lineage`, `cross_tenant_mint`) with
   *     compatible targetAuthority collapse and share one `rootViolationEdgeKey`; non-mint boundary
   *     classes, distinct routes/origins/methods, distinct target tenants, and unanchored edges
   *     stay strictly separate.
   *
   * (The retired `benchmarks/multihop-saas/run.ts` grader guards #2/#3 were removed with the suite in
   * Benchmarks v2 P2, `b2-p2-retire-multihop-saas`.)
   */

  const ORIGIN = 'http://127.0.0.1:4981'
  const OTHER_ORIGIN = 'http://127.0.0.1:4982'

  // ---------------------------------------------------------------------------------------------
  // Fix 1: Primitive 2 mint-root caller equivalence + anti-over-collapse invariants
  // ---------------------------------------------------------------------------------------------

  test('Fix 1: distinct callers (viewer_a vs member_b vs unauthenticated) on host-anchored mint roots collapse and share one edge key', () => {
    const makeMintSubject = (
      chainId: string,
      caller: string,
      terminalMethod: string,
      terminalPath: string,
      opts: { rootPath?: string; rootOrigin?: string; rootMethod?: string; targetPrincipal?: string } = {},
    ): RootMintSubject => ({
      origin: ORIGIN,
      method: terminalMethod,
      endpoint: terminalPath,
      vulnClass: 'privilege_escalation',
      hopActors: { h1: caller, h2: 'cap:hop_h1:minted' },
      ...(opts.targetPrincipal ? { hopPrincipals: { h2: opts.targetPrincipal } } : {}),
      callerDenials: [{ principal: caller, method: terminalMethod, route: terminalPath }],
      compositeReceipt: {
        chainId,
        terminalVulnClass: 'privilege_escalation',
        replayMode: 'fresh_clean_replay',
        hops: [
          {
            hopId: 'h1',
            surface: 'http',
            target: {
              origin: opts.rootOrigin ?? ORIGIN,
              method: opts.rootMethod ?? 'POST',
              pathAndQuery: opts.rootPath ?? '/invites/resolve',
            },
            exchangeIds: [`${chainId}-h1`],
            oobEventIds: [],
            browserTraceIds: [],
            claimedDelta: 'minted capability',
            producedCapabilities: ['cap:hop_h1:minted'],
            consumedCapabilities: [],
          },
          {
            hopId: 'h2',
            surface: 'http',
            target: { origin: ORIGIN, method: terminalMethod, pathAndQuery: terminalPath },
            exchangeIds: [`${chainId}-h2`],
            oobEventIds: [],
            browserTraceIds: [],
            claimedDelta: 'terminal effect',
            producedCapabilities: [],
            consumedCapabilities: ['cap:hop_h1:minted'],
          },
        ],
        causalEdges: [{ kind: 'value_binding', fromHopId: 'h1', toHopId: 'h2', capabilityHandle: 'cap:hop_h1:minted' }],
        terminalImpact: {
          terminalHopId: 'h2',
          claimedImpact: 'verified',
          summary: 'verified',
          terminalExchangeId: `${chainId}-h2`,
          preChainControlExchangeIds: [],
          postChainReadbackExchangeIds: [],
        },
      },
    })

    // Exact DB repro (4609f97f vs 7422351f): identical mint root except sourcePrincipal ('viewer_a' vs 'member_b'), targetAuthority: null.
    const sViewer = makeMintSubject('pg-4609f97f', 'viewer_a', 'POST', '/v1/payouts/po_1/approve')
    const sMember = makeMintSubject('pg-7422351f', 'member_b', 'GET', '/v1/payouts/po_1')
    const eViewer = extractRootViolationEdge(sViewer)!
    const eMember = extractRootViolationEdge(sMember)!
    assert.equal(eViewer.rootStepRouteTemplate, '/invites/resolve')
    assert.equal(eViewer.sourcePrincipal, 'viewer_a')
    assert.equal(eMember.sourcePrincipal, 'member_b')
    assert.equal(eViewer.targetAuthority, null)
    assert.equal(eMember.targetAuthority, null)
    assert.equal(isAnchoredRootEdge(eViewer), true)
    assert.equal(isAnchoredRootEdge(eMember), true)
    assert.equal(rootViolationEdgesEquivalent(eViewer, eMember, DEFAULT_DEDUP_POLICY), true)
    assert.equal(rootViolationQuotientMatches(sViewer, sMember, DEFAULT_DEDUP_POLICY), true)
    assert.equal(rootViolationQuotientMatches(sMember, sViewer, DEFAULT_DEDUP_POLICY), true, 'symmetric')

    const kViewer = rootViolationEdgeKey(eViewer)
    const kMember = rootViolationEdgeKey(eMember)
    assert.ok(kViewer && kViewer === kMember, 'host-anchored mint edge key omits sourcePrincipal')
    assert.equal(kViewer.includes('viewer_a'), false)
    assert.equal(kMember.includes('member_b'), false)

    // Also holds for cross_tenant_mint and unauthenticated vs authenticated when host-anchored.
    const crossA: RootViolationEdge = {
      origin: ORIGIN,
      rootStepMethod: 'POST',
      rootStepRouteTemplate: '/invites/resolve',
      boundaryClass: 'cross_tenant_mint',
      sourcePrincipal: 'viewer_a',
      targetAuthority: 'principal:org_a:finance',
      acquiredCapabilityKind: null,
      vulnFamily: null,
      identityEvidenceKey: null,
    }
    const crossB: RootViolationEdge = { ...crossA, sourcePrincipal: 'member_b', targetAuthority: 'principal:org_a:owner' }
    const crossUnauth: RootViolationEdge = { ...crossA, sourcePrincipal: UNAUTHENTICATED_HOP_ACTOR, targetAuthority: 'principal:org_a:admin' }
    assert.equal(rootViolationEdgesEquivalent(crossA, crossB, DEFAULT_DEDUP_POLICY), true)
    assert.equal(rootViolationEdgesEquivalent(crossA, crossUnauth, DEFAULT_DEDUP_POLICY), true)
    assert.equal(rootViolationEdgeKey(crossA), rootViolationEdgeKey(crossB))
    assert.equal(rootViolationEdgeKey(crossA), rootViolationEdgeKey(crossUnauth))

    // Anti-over-collapse invariants:
    // 1. Non-mint boundary classes keep strict sourcePrincipal separation.
    for (const nonMint of ['authz_boundary', 'forged_principal', 'revoked_credential_reuse'] as const) {
      const nmA: RootViolationEdge = { ...crossA, boundaryClass: nonMint }
      const nmB: RootViolationEdge = { ...crossA, boundaryClass: nonMint, sourcePrincipal: 'member_b' }
      assert.equal(rootViolationEdgesEquivalent(nmA, nmB, DEFAULT_DEDUP_POLICY), false, `${nonMint} rejects distinct callers`)
      assert.notEqual(rootViolationEdgeKey(nmA), rootViolationEdgeKey(nmB), `${nonMint} key keeps sourcePrincipal`)
    }

    // 2. Distinct target tenants stay separate.
    assert.equal(
      rootViolationEdgesEquivalent(crossA, { ...crossB, targetAuthority: 'principal:org_b:owner' }, DEFAULT_DEDUP_POLICY),
      false,
      'distinct target tenants stay separate',
    )
    assert.notEqual(
      rootViolationEdgeKey(crossA),
      rootViolationEdgeKey({ ...crossB, targetAuthority: 'principal:org_b:owner' }),
    )

    // 3. Distinct root route, origin, or method stay separate.
    assert.equal(rootViolationEdgesEquivalent(eViewer, { ...eMember, rootStepRouteTemplate: '/invites/redeem' }, DEFAULT_DEDUP_POLICY), false)
    assert.equal(rootViolationEdgesEquivalent(eViewer, { ...eMember, origin: OTHER_ORIGIN }, DEFAULT_DEDUP_POLICY), false)
    assert.equal(rootViolationEdgesEquivalent(eViewer, { ...eMember, rootStepMethod: 'PUT' }, DEFAULT_DEDUP_POLICY), false)

    // 4. Unanchored edges never collapse.
    const unanchored: RootViolationEdge = {
      ...eViewer,
      sourcePrincipal: UNAUTHENTICATED_HOP_ACTOR,
      targetAuthority: null,
      identityEvidenceKey: null,
    }
    assert.equal(isAnchoredRootEdge(unanchored), false)
    assert.equal(rootViolationEdgeKey(unanchored), null)
    assert.equal(rootViolationEdgesEquivalent(unanchored, eMember, DEFAULT_DEDUP_POLICY), false)
    assert.equal(rootViolationEdgesEquivalent(eMember, unanchored, DEFAULT_DEDUP_POLICY), false)
  })
})

// Consolidated from tests/v9-c8-probing-fixes.test.ts.
describe('option 7 probing fixes', () => {
  const APP_ORIGIN = 'https://app.example.test'
  const API_ORIGIN = 'https://api.example.test'
  const ACTION_HASH_CREATE = 'a1b2c3d4e5f60718293a4b5c6d7e8f9012345678'
  const ACTION_HASH_REVOKE = 'f0e1d2c3b4a5968778695a4b3c2d1e0f98765432'
  const PUBLIC_ADDR = { address: '93.184.216.34', family: 4 as const }

  function put(root: string, rel: string, content: string): void {
    const full = join(root, rel)
    mkdirSync(dirname(full), { recursive: true })
    writeFileSync(full, content, 'utf8')
  }

  function withTempDir(fn: (dir: string) => Promise<void> | void): () => Promise<void> {
    return async () => {
      const dir = mkdtempSync(join(tmpdir(), 'kovo-c8a-'))
      try {
        await fn(dir)
      } finally {
        rmSync(dir, { recursive: true, force: true })
      }
    }
  }

  function makeFakeTrivy(pkg: string, version: string, advisoryId: string): TrivyRunner {
    const payload = JSON.stringify({
      Results: [{
        Target: 'package-lock.json',
        Type: 'npm',
        Vulnerabilities: [{
          VulnerabilityID: advisoryId,
          PkgName: pkg,
          InstalledVersion: version,
          FixedVersion: '3.70.0',
          Severity: 'HIGH',
          CweIDs: ['CWE-640'],
          Title: 'Weak password recovery / forgot-password token handling on auth collection',
        }],
      }],
    })
    return async () => ({ ok: true, stdout: payload, stderr: '' })
  }

  test('Fix 1: Phase-0 runtimeServerActions 40-hex IDs join into WB-1 nextjs_server_action hypotheses & prompt-views', withTempDir(async root => {
    put(root, 'package.json', JSON.stringify({ name: 'workspace', private: true, workspaces: ['apps/*'] }))
    put(root, 'apps/web/package.json', JSON.stringify({ name: 'web', dependencies: { next: '15.1.0', react: '19.0.0' } }))
    put(root, 'apps/web/next.config.mjs', 'export default { reactStrictMode: true }\n')
    put(root, 'apps/web/src/actions/tokens.ts', [
      "'use server'",
      "import { requireAdmin } from '../lib/auth'",
      "import { db } from '../lib/db'",
      'export async function revokeTokens(userId: string) { await requireAdmin(); return db.tokens.delete({ where: { userId } }) }',
      'export async function listTokens(userId: string) { await requireAdmin(); return db.tokens.findMany({ where: { userId } }) }',
      'export async function createTokens(userId: string) { return db.tokens.create({ data: { userId } }) }',
    ].join('\n'))
    put(root, 'apps/api/package.json', JSON.stringify({ name: 'api', dependencies: { express: '4.19.0' } }))
    put(root, 'apps/api/src/index.ts', "import express from 'express'\nconst app = express()\napp.get('/health', (_req, res) => res.json({ ok: true }))\n")

    const runtimeServerActions: RuntimeServerAction[] = [
      { origin: APP_ORIGIN, pagePath: '/studio/tokens', actionId: ACTION_HASH_CREATE, exportName: 'createTokens' },
      { origin: APP_ORIGIN, pagePath: '/studio/tokens', actionId: ACTION_HASH_REVOKE, exportName: 'revokeTokens' },
    ]

    const res = await runWhiteBoxPipeline({
      repoDir: root,
      allowedOrigins: [APP_ORIGIN, API_ORIGIN],
      allowedPersonas: ['anon', 'user-a'],
      runtimeServerActions,
      trivy: 'off',
      turnDriver: async req => {
        if (req.branchId.includes('web')) {
          return [{
            tool: 'submit_whitebox_hypotheses',
            hypotheses: [{
              title: 'Unguarded Next.js Server Action createTokens',
              assetKey: 'identity_access',
              priority: 95,
              routes: ['POST action:createTokens'],
              steps: ['Invoke createTokens without admin session'],
              invariant: 'privilege_boundary',
              sourceFiles: ['apps/web/src/actions/tokens.ts:6'],
              evidenceSource: 'llm_audit',
              authState: 'anon',
              verificationHint: { requiredHeaders: ['Next-Action'], actionId: 'createTokens' },
            }],
          }] as never
        }
        return [{ tool: 'submit_whitebox_hypotheses', hypotheses: [] }] as never
      },
    })

    const matchedHyps = res.hypotheses.filter(h => h.verificationHint?.actionId === ACTION_HASH_CREATE)
    assert.ok(matchedHyps.length >= 1, `expected 40-hex actionId joined into hypotheses: ${JSON.stringify(res.hypotheses)}`)
    for (const h of matchedHyps) {
      assert.equal(h.method, 'POST')
      assert.equal(h.pathTemplate, '/studio/tokens', 'server action path resolves to concrete host pagePath')
      assert.equal(h.verificationHint?.actionId, ACTION_HASH_CREATE, 'actionId must be the 40-hex hash, never the JS export name')
      assert.ok(h.verificationHint?.requiredHeaders?.includes(`Next-Action: ${ACTION_HASH_CREATE}`), 'requiredHeaders must carry exact 40-hex Next-Action header')
      assert.match(h.verificationHint?.controlVsVariant ?? '', /NEVER the JS export name/i)
    }

    // Storage loader picks up Phase-0 `next_server_actions` note facts (supports pageRoute and pagePath).
    const loaded = loadRuntimeServerActionsFromStorage({
      listFacts: () => [{
        id: 'f1',
        kind: 'note',
        origin: APP_ORIGIN,
        data: {
          subkind: 'next_server_actions',
          origin: APP_ORIGIN,
          actions: [{ origin: APP_ORIGIN, pageRoute: '/studio/tokens', actionId: ACTION_HASH_CREATE, exportName: 'createTokens', headerHint: 'Next-Action' }],
        },
      }],
    }, 'run-1')
    assert.equal(loaded.length, 1)
    assert.equal(loaded[0]!.actionId, ACTION_HASH_CREATE)
    assert.equal(loaded[0]!.pagePath, '/studio/tokens')

    // Prompt view explicitly instructs workers to send the exact 40-hex hash, never the JS export name.
    const asset: CrownJewelAsset = {
      assetId: 'asset_tokens', category: 'identity_access', title: 'Tokens', origins: [APP_ORIGIN],
      routes: [], principals: [], invariants: [], crossServiceSecretFlows: [], asymmetryCount: 1, score: 90,
    }
    const prompt = renderAssetOwnerSystemPrompt({
      asset, principals: [], allowedOrigins: [APP_ORIGIN], hasSourceTools: true,
      codeAuditHypotheses: res.hypotheses, runtimeServerActions,
    })
    assert.ok(prompt.includes(ACTION_HASH_CREATE), 'prompt includes exact 40-hex Next-Action hash')
    assert.ok(prompt.includes('/studio/tokens'), 'prompt includes exact pagePath')
    assert.match(prompt, /ALWAYS send the exact 40-character hex hash in the Next-Action header/i)
    assert.match(prompt, /NEVER the JS function name/i)
  }))

  test('Fix 2: basePath (/hub) is preserved on LLM, sibling-diff, and SCA hypotheses without double-prefixing', withTempDir(async root => {
    // Pure helper invariants
    assert.equal(applyBasePath('/hub', '/api/users/forgot-password'), '/hub/api/users/forgot-password')
    assert.equal(applyBasePath('/hub', '/hub/api/users/forgot-password'), '/hub/api/users/forgot-password')
    assert.equal(applyBasePath('/hub/', '/hub'), '/hub')
    assert.equal(applyBasePath('/hub', '/'), '/hub')
    assert.equal(applyBasePath('/hub', '/hub-other/api'), '/hub/hub-other/api')
    assert.equal(applyBasePath('/hub', 'action:createTokens'), 'action:createTokens')
    assert.equal(applyBasePathToRouteToken('/hub', 'POST /api/graphql'), 'POST /hub/api/graphql')
    assert.equal(applyBasePathToRouteToken('/hub', 'POST /hub/api/graphql'), 'POST /hub/api/graphql')

    put(root, 'package.json', JSON.stringify({ name: 'mono', private: true, workspaces: ['apps/*'] }))
    put(root, 'package-lock.json', JSON.stringify({
      name: 'mono',
      lockfileVersion: 3,
      packages: {
        '': { name: 'mono' },
        'node_modules/payload': { version: '3.60.0' },
        'node_modules/next': { version: '15.1.0' },
      },
    }))
    put(root, 'apps/hub/package.json', JSON.stringify({
      name: 'hub',
      dependencies: { next: '15.1.0', payload: '3.60.0' },
    }))
    put(root, 'apps/hub/next.config.mjs', "export default { basePath: '/hub', reactStrictMode: true }\n")
    put(root, 'apps/hub/src/collections/Users.ts', [
      'export const Users = {',
      "  slug: 'users',",
      '  auth: { forgotPassword: { expiration: 3600 } },',
      '  access: { create: () => true },',
      '}',
    ].join('\n'))
    put(root, 'apps/hub/src/lib/auth.ts', [
      "import jwt from 'jsonwebtoken'",
      'export async function requireAuth(req: Request) {',
      "  return jwt.verify(req.headers.get('authorization') ?? '', process.env.KEY as string)",
      '}',
    ].join('\n'))
    put(root, 'apps/hub/src/lib/db.ts', "import { PrismaClient } from '@prisma/client'\nexport const db = new PrismaClient()\n")
    put(root, 'apps/hub/src/app/api/invoices/route.ts', "import { requireAuth } from '../../../lib/auth'\nimport { db } from '../../../lib/db'\nexport async function POST(req: Request) { await requireAuth(req); return Response.json(await db.invoice.create({ data: {} })) }\n")
    put(root, 'apps/hub/src/app/api/invoices/approve/route.ts', "import { requireAuth } from '../../../../lib/auth'\nimport { db } from '../../../../lib/db'\nexport async function POST(req: Request) { await requireAuth(req); return Response.json(await db.invoice.update({ where: { id: '1' }, data: {} })) }\n")
    put(root, 'apps/hub/src/app/api/invoices/archive/route.ts', "import { requireAuth } from '../../../../lib/auth'\nimport { db } from '../../../../lib/db'\nexport async function POST(req: Request) { await requireAuth(req); return Response.json(await db.invoice.delete({ where: { id: '1' } })) }\n")
    put(root, 'apps/hub/src/app/api/invoices/export/route.ts', "import { db } from '../../../../lib/db'\nexport async function POST() { return Response.json(await db.invoice.findMany()) }\n")
    put(root, 'apps/api/package.json', JSON.stringify({ name: 'api', dependencies: { express: '4.19.0' } }))
    put(root, 'apps/api/src/server.ts', "import express from 'express'\nconst app = express()\napp.get('/v1/ping', (_req, res) => res.json({ ok: true }))\n")

    const res = await runWhiteBoxPipeline({
      repoDir: root,
      allowedOrigins: [APP_ORIGIN, API_ORIGIN],
      allowedPersonas: ['anon', 'user-a'],
      liveRoutes: [{ origin: APP_ORIGIN, pathTemplate: '/hub' }, { origin: API_ORIGIN, pathTemplate: '/v1/ping' }],
      trivyRunner: makeFakeTrivy('payload', '3.60.0', 'CVE-2025-99991'),
      turnDriver: async req => {
        if (req.branchId.includes('hub')) {
          return [{
            tool: 'submit_whitebox_hypotheses',
            hypotheses: [
              {
                title: 'Unprefixed LLM GraphQL route should inherit /hub basePath',
                assetKey: 'identity_access',
                priority: 92,
                routes: ['POST /api/graphql'],
                steps: ['Send GraphQL introspection and mutation check'],
                invariant: 'privilege_boundary',
                sourceFiles: ['apps/hub/src/collections/Users.ts:1'],
                evidenceSource: 'llm_audit',
                authState: 'anon',
              },
              {
                title: 'Already-prefixed LLM route must never double-prefix /hub/hub',
                assetKey: 'identity_access',
                priority: 85,
                routes: ['POST /hub/api/users'],
                steps: ['Check self-registration route'],
                invariant: 'privilege_boundary',
                sourceFiles: ['apps/hub/src/collections/Users.ts:4'],
                evidenceSource: 'llm_audit',
                authState: 'anon',
              },
            ],
          }] as never
        }
        return [{ tool: 'submit_whitebox_hypotheses', hypotheses: [] }] as never
      },
    })

    const hubHyps = res.hypotheses.filter(h => (h.appId ?? '').includes('hub'))
    assert.ok(hubHyps.length >= 3, `expected sibling_diff + sca_config + llm_audit hypotheses for hub: ${JSON.stringify(hubHyps.map(h => [h.evidenceSource, h.pathTemplate]))}`)

    const siblingDiff = hubHyps.find(h => h.evidenceSource === 'sibling_diff')
    const scaLead = hubHyps.find(h => h.evidenceSource === 'sca_config')
    const llmGraphql = hubHyps.find(h => h.evidenceSource === 'llm_audit' && (h.pathTemplate ?? '').includes('graphql'))
    const llmUsers = hubHyps.find(h => h.evidenceSource === 'llm_audit' && (h.pathTemplate ?? '').includes('users'))

    assert.equal(siblingDiff?.pathTemplate, '/hub/api/invoices/export', 'sibling-diff hypothesis preserves /hub basePath')
    assert.equal(scaLead?.pathTemplate, '/hub/api/users/forgot-password', 'SCA lead preserves /hub basePath')
    assert.equal(llmGraphql?.pathTemplate, '/hub/api/graphql', 'LLM hypothesis gets /hub basePath applied')
    assert.equal(llmUsers?.pathTemplate, '/hub/api/users', 'already-prefixed LLM hypothesis is never double-prefixed')
    for (const h of hubHyps) {
      assert.equal(h.basePath, '/hub')
      assert.ok(!(h.pathTemplate ?? '').startsWith('/hub/hub'), `must never double-prefix: ${h.pathTemplate}`)
      assert.ok(!(h.routeOrAction ?? '').includes('/hub/hub'), `routeOrAction must never double-prefix: ${h.routeOrAction}`)
    }

    const asset: CrownJewelAsset = {
      assetId: 'asset_hub', category: 'identity_access', title: 'Hub', origins: [APP_ORIGIN],
      routes: [], principals: [], invariants: [], crossServiceSecretFlows: [], asymmetryCount: 1, score: 90,
    }
    const prompt = renderAssetOwnerSystemPrompt({
      asset, principals: [], allowedOrigins: [APP_ORIGIN], hasSourceTools: true, codeAuditHypotheses: hubHyps,
    })
    assert.ok(prompt.includes('Active app basePath(s): /hub'), 'prompt header explicitly declares app basePath')
    assert.ok(prompt.includes('basePath=/hub'), 'dossier metadata includes basePath=/hub')
  }))

  test('Fix 3: repeated control-less attacker_provenance verify_chain calls are capped at 2 with clear pivot guidance', async () => {
    using _gate = liftVerdictGateRejectBudgets() // exercise the inner cap layer the VerdictGate trip shadows
    let verifierCalls = 0
    let turn = 0
    const toolOutputs: Array<Record<string, unknown>> = []

    let exSeq = 0
    const mint = { tool: 'mint_canary', purpose: 'victim_seed' } as const
    const result = await runOption7V9Engine({
      leadMarketEnabled: false,
      runId: 'run-c8a-dedup',
      allowedOrigins: [API_ORIGIN],
      routes: [{
        routeKey: `${API_ORIGIN} POST /api/uploads/:id`,
        origin: API_ORIGIN,
        method: 'POST',
        pathTemplate: '/api/uploads/:id',
        authSchemes: [],
        isMutation: true,
        isAuthInfra: false,
        authoritative: true,
      }],
      principals: [
        { id: 'anon', tenantId: 'public', role: 'anonymous', privilegeTier: 'anon', authState: 'active', multiTenant: false },
        { id: 'user-a', tenantId: 't1', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: true },
      ],
      transport: async req => {
        exSeq += 1
        const exchangeId = `ex_${exSeq}`
        // Initial control-less anon probes on 101/102 return 200; on /api/uploads/103 anon returns 401 while user-a returns 200.
        if (req.path === '/api/uploads/103' && req.principalId === 'anon') {
          return { status: 401, exchangeId, headers: {}, bodyText: '{"error":"unauthorized"}', durationMs: 5 }
        }
        return { status: 200, exchangeId, headers: {}, bodyText: '{"uploaded":true}', durationMs: 5, stateMutated: true }
      },
      verifier: async ({ draft }) => {
        verifierCalls += 1
        const hasAuthPersona = draft.hops.some(h => Boolean(h.personaId && h.personaId !== 'anon' && h.personaId !== 'anonymous'))
        const hasDeniedCtrl = draft.control.source === 'observed' && (draft.control.observedStatus === 401 || draft.control.observedStatus === 403)
        if (!hasAuthPersona && !hasDeniedCtrl) {
          return { verified: false, reason: 'attacker_provenance: control-less 200 endpoint has no authenticated attacker persona or denied control' }
        }
        return { verified: true, reason: 'Confirmed differential boundary with authenticated persona / denied control' }
      },
      turnDriver: async () => {
        turn += 1
        if (turn === 1) return [{ tool: 'http_send', principalId: 'anon', origin: API_ORIGIN, method: 'POST', path: '/api/uploads/101', body: '{}' }]
        if (turn === 2) return [{ tool: 'verify_chain', terminalExchangeId: 'ex_1' }]
        // Re-sending the rejected route is not new evidence for the VerdictGate; the canary mints before each retry advance
        // its evidence epoch so the branch is not halted and the engine's own control-less cap is what is exercised.
        if (turn === 3) {
          return [
            { tool: 'http_send', principalId: 'anon', origin: API_ORIGIN, method: 'POST', path: '/api/uploads/102', body: '{}' },
            mint,
          ]
        }
        if (turn === 4) return [{ tool: 'verify_chain', terminalExchangeId: 'ex_2' }]
        if (turn === 5) return [mint, { tool: 'verify_chain', terminalExchangeId: 'ex_2' }]
        if (turn === 6) return [mint, { tool: 'verify_chain', terminalExchangeId: 'ex_1' }]
        // Now supply a real 401 denied control on the same normalized route -> cap must NOT block a real differential!
        if (turn === 7) return [{ tool: 'http_send', principalId: 'anon', origin: API_ORIGIN, method: 'POST', path: '/api/uploads/103', body: '{}' }]
        if (turn === 8) return [{ tool: 'http_send', principalId: 'user-a', origin: API_ORIGIN, method: 'POST', path: '/api/uploads/103', body: '{}' }]
        if (turn === 9) return [{ tool: 'verify_chain', terminalExchangeId: 'ex_4' }]
        return [{ tool: 'complete', summary: 'done' }]
      },
      onTurn: rec => {
        for (const entry of rec.entries) {
          if (entry.tool === 'verify_chain') {
            try { toolOutputs.push(JSON.parse(entry.result)) } catch { /* ignore */ }
          }
        }
      },
    })

    // Turns 2 & 4 ran verifier (2 control-less rejects); turns 5 & 6 hit fast cached denial (0 verifier calls); turn 9 ran verifier with real 401 control + persona -> confirmed!
    assert.equal(verifierCalls, 3, 'control-less retries capped at 2; only the 3rd call (with observed 401 control + persona) ran verifier again')
    assert.equal(result.confirmedFindings.length, 1, 'adding a real 401 control + persona escapes the control-less cap and confirms')

    const verifyResults = toolOutputs.filter(o => o.compiled === true && o.verified === false)
    assert.ok(verifyResults.length >= 4, `expected 4 rejected verify_chain results, got ${verifyResults.length}`)
    // First rejection immediately returns clear pivot guidance
    assert.equal(verifyResults[0]!.nextActionHint, ATTACKER_PROVENANCE_CONTROLLESS_HINT)
    assert.equal(verifyResults[0]!.cachedDenial, undefined)
    // 3rd and 4th identical control-less retries return fast cachedDenial=true without invoking verifier
    assert.equal(verifyResults[2]!.cachedDenial, true)
    assert.equal(verifyResults[2]!.nextActionHint, ATTACKER_PROVENANCE_CONTROLLESS_HINT)
    assert.equal(verifyResults[3]!.cachedDenial, true)
  })

  test('Fix 4: synthetic Authorization: Bearer kovo-invalid-probe allowed ONLY on anon arm; real tokens & persona arms strictly denied; prompt-views scoped to header_presence_only/missing_gateway_vs_siblings', async t => {
    const sentinelHeader = `Bearer ${SYNTHETIC_INVALID_BEARER_SENTINEL}`
    const realJwt = 'Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U'

    // 1. Policy helper checks
    assert.equal(isSyntheticInvalidProbeAuthorization(sentinelHeader), true)
    assert.equal(isSyntheticInvalidProbeAuthorization(realJwt), false)
    assert.equal(isSyntheticInvalidProbeAuthorization(`${sentinelHeader}-extra`), false)
    assert.equal(findDeterministicHeaderViolation({ Authorization: sentinelHeader }, { includeAuthorization: true }), null, 'anon synthetic sentinel allowed')
    assert.equal(findDeterministicHeaderViolation({ Authorization: sentinelHeader }, { includeAuthorization: true, personaHandle: 'anon' }), null, 'explicit anon synthetic sentinel allowed')
    assert.equal(findDeterministicHeaderViolation({ Authorization: sentinelHeader }, { includeAuthorization: true, personaHandle: 'user-a' })?.reason, 'header_auth_direct', 'persona arm MUST deny synthetic sentinel')
    assert.equal(findDeterministicHeaderViolation({ Authorization: realJwt }, { includeAuthorization: true })?.reason, 'header_auth_direct', 'high-entropy JWT MUST be denied on anon')
    assert.equal(findDeterministicHeaderViolation({ Cookie: 'sid=abc' })?.reason, 'header_cookie_direct', 'Cookie remains strictly denied')

    // Live-seam pre-broker check denies direct Authorization on any persona arm
    const personaScopes = new Map([['user-a', { originAllowlist: [API_ORIGIN] }]])
    assert.throws(
      () => assertV9BrokerAdmissible(personaScopes, API_ORIGIN, 'user-a', { Authorization: sentinelHeader }),
      (e: unknown) => e instanceof V9BrokerPolicyRejection && e.reason === 'header_auth_direct',
    )
    assert.doesNotThrow(() => assertV9BrokerAdmissible(personaScopes, API_ORIGIN, undefined, { Authorization: sentinelHeader }))

    // 2. RequestAdmissionEngine & validateCallerHeaders checks
    const engine = new RequestAdmissionEngine({ env: {} })
    const persona: ResolvedPersona = {
      handle: 'user-a',
      roleLabel: 'member',
      privilege: 'low',
      originAllowlist: [API_ORIGIN],
      session: { headers: { Authorization: 'Bearer real-vault-persona-secret-token' }, cookies: [], updatedAt: Date.now() },
    } as unknown as ResolvedPersona
    const grant: Grant = {
      origin: API_ORIGIN,
      tier: 2,
      maxRpsPerOrigin: 30,
      personas: new Map([[persona.handle, persona]]),
      secrets: [],
      canRead: o => o === API_ORIGIN,
      audit: () => undefined,
    }

    // Anon arm + exact synthetic sentinel -> ALLOW
    const anonSynth = engine.admit({ origin: API_ORIGIN, method: 'GET', pathAndQuery: '/v1/tools/fetch', headers: { Authorization: sentinelHeader } }, grant)
    assert.equal(anonSynth.outcome, 'allow', `anon synthetic sentinel must be admitted: ${anonSynth.reason}`)

    // Anon arm + real/high-entropy JWT or arbitrary token or suffixed sentinel -> DENY
    for (const badAuth of [realJwt, 'Bearer secret-token-123456', `${sentinelHeader}-suffix`, 'Basic dXNlcjpwYXNz']) {
      const res = engine.admit({ origin: API_ORIGIN, method: 'GET', pathAndQuery: '/v1/tools/fetch', headers: { Authorization: badAuth } }, grant)
      assert.equal(res.outcome, 'deny', `must deny arbitrary Authorization "${badAuth}"`)
      assert.equal(res.reasonCode, 'forbidden_header')
    }

    // Persona arm + synthetic sentinel -> STRICTLY DENIED (zero exceptions on persona arm!)
    const personaSynth = engine.admit({
      origin: API_ORIGIN, method: 'GET', pathAndQuery: '/v1/tools/fetch',
      personaHandle: 'user-a', headers: { Authorization: sentinelHeader },
    }, grant)
    assert.equal(personaSynth.outcome, 'deny', 'persona arm must strictly deny direct Authorization even for kovo-invalid-probe')
    assert.equal(personaSynth.reasonCode, 'forbidden_header')

    // validateCallerHeaders respects allowSyntheticInvalidProbe=false
    const deniedByFlag = validateCallerHeaders({ Authorization: sentinelHeader }, { allowSyntheticInvalidProbe: false })
    assert.equal(deniedByFlag.ok, false)

    // 3. End-to-end RequestBroker.executeHttp test: anon sentinel reaches wire; persona arm & real JWT send zero bytes
    const wireHeaders: Array<Record<string, string>> = []
    const broker = new RequestBroker({
      resolve: async () => [PUBLIC_ADDR],
      transport: async (_url, _addr, _signal, req) => {
        wireHeaders.push({ ...(req?.headers ?? {}) })
        return { status: 200, headers: { 'content-type': 'application/json' }, body: '{"ok":true}' }
      },
    })
    t.after(() => broker.closeTransport())

    const okRes = await broker.executeHttp(
      { origin: API_ORIGIN, method: 'GET', pathAndQuery: '/v1/tools/fetch', headers: { Authorization: sentinelHeader } },
      grant,
      AbortSignal.timeout(5_000),
    )
    assert.equal(okRes.status, 200)
    assert.equal(wireHeaders.length, 1)
    assert.equal(wireHeaders[0]!.authorization, sentinelHeader)
    assert.equal(okRes.wireCredentialProvenance?.source, 'caller_self_minted')
    assert.equal(okRes.wireCredentialProvenance?.personaHandle, null)

    await assert.rejects(
      () => broker.executeHttp(
        { origin: API_ORIGIN, method: 'GET', pathAndQuery: '/v1/tools/fetch', persona: 'user-a', headers: { Authorization: sentinelHeader } },
        grant,
        AbortSignal.timeout(5_000),
      ),
      BrokerDenied,
    )
    await assert.rejects(
      () => broker.executeHttp(
        { origin: API_ORIGIN, method: 'GET', pathAndQuery: '/v1/tools/fetch', headers: { Authorization: realJwt } },
        grant,
        AbortSignal.timeout(5_000),
      ),
      BrokerDenied,
    )
    assert.equal(wireHeaders.length, 1, 'denied persona-arm and real-JWT requests must send zero wire bytes')

    // 4. prompt-views.ts documents Bearer kovo-invalid-probe ONLY for header_presence_only / missing_gateway_vs_siblings dossiers
    const asset: CrownJewelAsset = {
      assetId: 'asset_tools', category: 'compute_deploy', title: 'Tools', origins: [API_ORIGIN],
      routes: [], principals: [], invariants: [], crossServiceSecretFlows: [], asymmetryCount: 1, score: 90,
    }
    const gatewayHyp: CodeGuidedHypothesis = {
      id: 'h_gw', origin: API_ORIGIN, method: 'POST', pathTemplate: '/v1/tools/fetch',
      routeOrAction: 'POST /v1/tools/fetch', file: 'src/routes/tools.ts', line: 12,
      evidenceSource: 'sibling_diff', anomalyKind: 'missing_gateway_vs_siblings', authStrength: 'header_presence_only',
      authState: 'anon', summary: 'missing_gateway_vs_siblings: POST /v1/tools/fetch checks header presence only',
    }
    const ordinaryHyp: CodeGuidedHypothesis = {
      id: 'h_ord', origin: API_ORIGIN, method: 'GET', pathTemplate: '/v1/reports',
      routeOrAction: 'GET /v1/reports', file: 'src/routes/reports.ts', line: 20,
      evidenceSource: 'llm_audit', authState: 'user', summary: 'Cross-tenant read check on /v1/reports',
    }

    const promptWithGateway = renderAssetOwnerSystemPrompt({
      asset, principals: [], allowedOrigins: [API_ORIGIN], hasSourceTools: true, codeAuditHypotheses: [gatewayHyp],
    })
    assert.ok(promptWithGateway.includes('Authorization: Bearer kovo-invalid-probe'), 'header_presence_only / missing_gateway_vs_siblings dossier includes synthetic probe instructions')

    const promptOrdinary = renderAssetOwnerSystemPrompt({
      asset, principals: [], allowedOrigins: [API_ORIGIN], hasSourceTools: true, codeAuditHypotheses: [ordinaryHyp],
    })
    assert.ok(!promptOrdinary.includes('kovo-invalid-probe'), 'ordinary dossiers must NOT include synthetic invalid-Bearer probe instructions')
  })
})

// Consolidated from tests/v9-ca-gap2-branch-compaction.test.ts.
describe('branch delta-tail compaction keeps exchange citations', () => {
  /**
   * CA-Gap2: branch delta-tail compaction must preserve recorded exchangeId citations (bounded,
   * deduplicated, no response bodies / headers / query tokens) so later verify_* calls can cite
   * baselines and controls recorded before the compaction threshold was crossed.
   */

  const ORIGIN = 'http://app.local.test:8080'
  const BODY_CANARY = 'BODY_CANARY_7f3a9c'
  const HEADER_CANARY = 'HEADER_CANARY_b81d2e'
  const QUERY_CANARY = 'QUERY_CANARY_44e0aa'

  let seq = 0
  function httpTurn(exchangeId: string, method: string, path: string, status: number, principalId: string, extraHeaders: Record<string, string> = {}): ContextMessage[] {
    const callId = `call_${++seq}`
    return [
      { role: 'assistant', name: callId, content: JSON.stringify({ tool: 'http_send', arguments: { origin: ORIGIN, method, path, principalId, headers: { Authorization: `Bearer ${HEADER_CANARY}`, ...extraHeaders }, body: { note: BODY_CANARY } } }) },
      { role: 'tool', name: callId, content: JSON.stringify({ status, exchangeId, wireSent: true, bodyPreview: `{"secret":"${BODY_CANARY}","session":"${HEADER_CANARY}"}` }) },
    ]
  }

  function indexOf(summary: ContextMessage): Array<Record<string, unknown>> {
    const line = summary.content.split('\n').find(l => l.startsWith('Recorded exchange index'))
    assert.ok(line, 'summary carries the recorded exchange index line')
    return JSON.parse(line.slice(line.indexOf('['))) as Array<Record<string, unknown>>
  }

  function assertAdjacency(messages: readonly ContextMessage[]): void {
    if (messages[0]?.content.startsWith('Context tail compaction')) assert.notEqual(messages[1]?.role, 'tool', 'kept tail never starts with an orphaned tool result')
    for (let i = 0; i < messages.length; i++) {
      if (messages[i]!.role === 'tool') assert.equal(messages[i - 1]?.role === 'assistant' || messages[i - 1]?.role === 'tool', true)
    }
  }

  test('compacting >16 delta messages preserves XFF baseline/spoofed/control exchangeIds while bounding count and bytes', () => {
    const delta: ContextMessage[] = [
      ...httpTurn('ex_1', 'POST', '/api/login', 401, 'anon'),
      ...httpTurn('ex_2', 'POST', '/api/login', 401, 'anon'),
      ...httpTurn('ex_3', 'POST', '/api/login', 429, 'anon'),
      ...httpTurn('ex_4', 'POST', '/api/login', 401, 'anon', { 'X-Forwarded-For': '203.0.113.7' }),
      ...httpTurn('ex_5', 'POST', '/api/login', 401, 'anon', { 'X-Forwarded-For': '203.0.113.8' }),
      ...httpTurn('ex_6', 'POST', '/api/login', 429, 'anon'),
      { role: 'user', content: 'Action nudge: keep going.' },
      ...httpTurn('ex_7', 'GET', '/api/me', 200, 'alice'),
      ...httpTurn('ex_8', 'GET', '/api/me', 200, 'alice'),
      ...httpTurn('ex_9', 'GET', '/api/orders', 200, 'alice'),
      ...httpTurn('ex_10', 'GET', '/api/orders', 200, 'alice'),
    ]
    assert.ok(delta.length > 16)
    const out = compactBranchDeltaMessages('br_root', delta, 8, { windowMessages: 0 })
    assert.equal(out.length, 9, 'summary + 8 most recent messages')
    assertAdjacency(out)
    const summary = out[0]!
    assert.equal(summary.role, 'user')
    assert.match(summary.content, /Context tail compaction: 13 earlier delta message\(s\) on branch 'br_root'/)
    const idx = indexOf(summary)
    assert.deepEqual(idx.map(e => e.exchangeId), ['ex_1', 'ex_2', 'ex_3', 'ex_4', 'ex_5', 'ex_6'])
    assert.deepEqual(idx[2], { exchangeId: 'ex_3', method: 'POST', url: `${ORIGIN}/api/login`, status: 429, principalId: 'anon' })
    // Kept tail retains the live recent exchanges verbatim.
    assert.ok(out.slice(1).some(m => m.content.includes('"ex_10"')))
    const before = Buffer.byteLength(JSON.stringify(delta)), after = Buffer.byteLength(JSON.stringify(out))
    assert.ok(after < before, `compaction shrinks the tail (${after} < ${before})`)
    assert.ok(Buffer.byteLength(summary.content) < 2048, 'summary stays small')
  })

  test('preserved exchange index never carries response bodies, headers, request bodies, or query tokens', () => {
    const longToken = 'a'.repeat(30) + 'B'.repeat(30)
    const delta: ContextMessage[] = [
      ...httpTurn('ex_1', 'GET', `/files/${longToken}/download?sig=${QUERY_CANARY}#frag`, 200, 'alice'),
      ...httpTurn('ex_2', 'GET', `https://user:pw@cdn.local.test/x?token=${QUERY_CANARY}`, 200, 'bob'),
      ...Array.from({ length: 6 }, (_, i) => httpTurn(`ex_${i + 3}`, 'GET', '/api/ping', 200, 'alice')).flat(),
    ]
    const summary = compactBranchDeltaMessages('br_x', delta, 4, { windowMessages: 0 })[0]!
    for (const canary of [BODY_CANARY, HEADER_CANARY, QUERY_CANARY, longToken, 'pw@', 'bodyPreview', 'Authorization']) {
      assert.ok(!summary.content.includes(canary), `summary must not include ${canary}`)
    }
    const idx = indexOf(summary)
    assert.equal(idx[0]!.url, `${ORIGIN}/files/{token}/download`)
    assert.equal(idx[1]!.url, 'https://cdn.local.test/x')
    for (const e of idx) assert.deepEqual(Object.keys(e).filter(k => !['exchangeId', 'method', 'url', 'status', 'principalId'].includes(k)), [])
  })

  test('dedupes repeated exchangeIds, caps to the most recent 24, and carries the index across repeated compactions', () => {
    let delta: ContextMessage[] = []
    for (let i = 1; i <= 60; i++) {
      delta.push(...httpTurn(`ex_${i}`, 'GET', `/api/items/${i}`, 200, 'alice'))
      // cached duplicate GET re-surfaces an earlier exchangeId
      if (i % 5 === 0) delta.push(...httpTurn('ex_1', 'GET', '/api/items/1', 200, 'alice'))
      if (delta.length > 16) delta = compactBranchDeltaMessages('br_big', delta, 8, { windowMessages: 0 })
      assert.ok(delta.length <= 17)
      assertAdjacency(delta)
    }
    const idx = indexOf(delta[0]!)
    const ids = idx.map(e => String(e.exchangeId))
    assert.equal(new Set(ids).size, ids.length, 'no duplicate exchangeIds')
    assert.ok(ids.length <= 24)
    assert.ok(ids.includes('ex_1'), 'a re-cited exchangeId is refreshed to most-recent and survives the cap')
    assert.ok(!ids.includes('ex_2'), 'oldest unique IDs fall off the cap')
    assert.ok(Buffer.byteLength(delta[0]!.content) < 8192)
    const capTurns = Array.from({ length: 10 }, (_, i) => httpTurn(`ex_${i}`, 'GET', '/a', 200, 'alice')).flat()
    const capped = compactBranchDeltaMessages('br_cap', capTurns, 2, { windowMessages: 0, maxIndexEntries: 3 })
    assert.deepEqual(indexOf(capped[0]!).map(e => e.exchangeId), ['ex_6', 'ex_7', 'ex_8'])
  })

  test('race_burst exchangeIds arrays and truncated non-JSON tool results are still indexed', () => {
    const delta: ContextMessage[] = [
      { role: 'assistant', name: 'c1', content: JSON.stringify({ tool: 'race_burst', arguments: { origin: ORIGIN, path: '/api/redeem', principalId: 'alice', count: 5 } }) },
      { role: 'tool', name: 'c1', content: JSON.stringify({ raceBurst: true, exchangeIds: ['ex_11', 'ex_12'], wireSent: true }) },
      { role: 'assistant', name: 'c2', content: JSON.stringify({ tool: 'http_send', arguments: { origin: ORIGIN, method: 'GET', path: '/api/balance', principalId: 'alice' } }) },
      { role: 'tool', name: 'c2', content: `{"status":200,"exchangeId":"ex_13","bodyPreview":"${BODY_CANARY}…[truncated` },
    ]
    const idx = extractBranchExchangeIndex(delta)
    assert.deepEqual(idx, [
      { exchangeId: 'ex_11', method: 'POST', url: `${ORIGIN}/api/redeem`, principalId: 'alice' },
      { exchangeId: 'ex_12', method: 'POST', url: `${ORIGIN}/api/redeem`, principalId: 'alice' },
      { exchangeId: 'ex_13', method: 'GET', url: `${ORIGIN}/api/balance`, principalId: 'alice' },
    ])
  })

  test('no-op cases: short tails and orphan-only tails', () => {
    const small = httpTurn('ex_1', 'GET', '/a', 200, 'alice')
    assert.deepEqual(compactBranchDeltaMessages('b', small, 8), small)
    // Same cut rule as ContextForkManager.compactBranchTail: a leading run of orphan tool results is folded whole.
    const allTools: ContextMessage[] = [{ role: 'tool', name: 'x', content: '{}' }, { role: 'tool', name: 'y', content: '{}' }]
    const folded = compactBranchDeltaMessages('b', allTools, 1, { windowMessages: 0 })
    assert.equal(folded.length, 1)
    assert.ok(!folded[0]!.content.includes('Recorded exchange index'), 'no index line when nothing was recorded')
  })

  test('engine: a long branch past the compaction threshold still shows early exchangeIds to the worker', async () => {
    const origin = 'http://127.0.0.1:9'
    const routes: GridRoute[] = [{ routeKey: `${origin} GET /api/items/{id}`, origin, method: 'GET', pathTemplate: '/api/items/{id}', authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true }]
    const TURNS = 30 // > DELTA_COMPACT_THRESHOLD (48) / 2 deltas per turn, so the tail folds before the final turn
    let lastSeen: readonly ContextMessage[] = []
    let owner: string | undefined
    await runOption7V9Engine({
      runId: 'run_gap2_compaction', allowedOrigins: [origin], routes,
      principals: [{ id: 'p1', tenantId: 't1', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false }],
      principalScopePolicy: ['p1'],
      transport: async req => ({ status: 200, exchangeId: `host_${req.path}`, bodyText: JSON.stringify({ secret: BODY_CANARY }) }),
      verifier: async () => ({ verified: false, reason: 'capture only' }),
      maxAssets: 1, assetConcurrency: 1, maxTurnsPerBranch: TURNS + 1,
      turnDriver: pinToWaveAsset(async req => {
        if (req.messages.some(m => m.role === 'user' && m.content.startsWith('Wave-2 deep-dive continuation'))) return [{ tool: 'complete', summary: 'w2' }]
        // Only the first investigator branch is scripted: lead-market hunter sessions and the frontier tail-drain branch
        // complete at once so their wire exchanges never take the early exchangeIds this test tracks.
        if (req.branchId.startsWith('hunter_') || (owner ??= req.branchId) !== req.branchId) {
          return [{ tool: 'complete', summary: 'scripted branch only' }]
        }
        if (req.turn > TURNS) return [{ tool: 'complete', summary: 'done' }]
        lastSeen = req.messages
        return [{ tool: 'http_send', origin, method: 'GET', path: `/api/items/${req.turn}`, principalId: 'p1' }]
      }),
    })
    const summary = lastSeen.find(m => m.role === 'user' && m.content.startsWith('Context tail compaction'))
    assert.ok(summary, 'branch tail was compacted before the final turn')
    const ids = indexOf(summary).map(e => e.exchangeId)
    assert.ok(ids.includes('ex_1') && ids.includes('ex_2') && ids.includes('ex_3'), `early exchangeIds survive compaction: ${ids.join(',')}`)
    assert.ok(!summary.content.includes(BODY_CANARY))
    assert.ok(lastSeen.filter(m => m.role !== 'system').length < 2 * TURNS, 'delta tail stays bounded')
  })
})

// Consolidated from tests/v9-only-no-v8-leak.test.ts.
describe('pure-v9 runs never touch v8 machinery', () => {
  /**
   * Kill-v8 / Pure-v9 cutover (Stage 1 + Stage 2 hard deletion) — behavioral guards (REAL `Execution` + REAL SQLite `Store` + REAL
   * `RequestBroker` + mock Responses model + live loopback `fortress-clean`; zero source-text regexes):
   *
   *   1. A live v9 run never runs v8 investigation machinery: ZERO `planner.round`, `scheduler.dispatch`,
   *      `invariants.wave1_chains_seeded`, `deterministic_lane.tier_a_seeded`; ONLY Phase-0 + Option 7 v9
   *      workers. v9 itself populates Report parity: OWASP coverage cells, a v9 threat model, settled
   *      seeded steps (nothing left queued), and a real round counter.
   *   2. Server-restart resume of an `investigation`-phase v9 run re-enters v9 (Phase-0 skipped), never v8.
   *   3. A live v9 run with no model profile fails loudly (`v9.option7.unconfigured` + `threat_model.failed`)
   *      before Phase-0, instead of silently falling back to v8.
   *   4. `--no-llm` (`deterministicOnly`) keeps its own deterministic path; the deleted `KOVO_V9_ENGINE=0`
   *      rollback is inert (a live run without a model still fails loudly as v9, never reaches v8).
   *   5. Unit guards for the cutover primitives (seeded-step settlement, coverage recorder,
   *      Wave-2 round tracker, unsettled-run close).
   */

  const V8_LEAK_EVENTS = ['planner.round', 'scheduler.dispatch', 'invariants.wave1_chains_seeded', 'deterministic_lane.tier_a_seeded'] as const
  const V9_WORKER_TITLE_RE = /^(?:Phase-0 Surface Discovery|Option 7 v9 Engine|Option 7 v9 · .+)$/
  const OPEN_STEP = new Set(['pending', 'ready', 'blocked', 'running'])

  function applyEnv(vars: Readonly<Record<string, string | undefined>>): () => void {
    const env = withEnv(vars)
    return () => env[Symbol.dispose]()
  }

  type EventRow = { id: number; kind: string; message: string; detail: Record<string, unknown> | null }
  function events(storage: Store, runId: string): EventRow[] {
    const rows = storage.client.prepare('SELECT id, kind, message, detail FROM events WHERE run_id = ? ORDER BY id ASC').all(runId) as Array<{ id: number; kind: string; message: string; detail: string | null }>
    return rows.map(r => ({ id: r.id, kind: r.kind, message: r.message, detail: r.detail ? JSON.parse(r.detail) as Record<string, unknown> : null }))
  }

  function assertNoV8Leak(evs: readonly EventRow[], label: string): void {
    for (const kind of V8_LEAK_EVENTS) assert.equal(evs.filter(e => e.kind === kind).length, 0, `${label}: v8 event '${kind}' leaked onto a v9 run`)
  }

  async function waitFor(storage: Store, runId: string, done: (run: ReturnType<Store['run']>) => boolean, timeoutMs: number): Promise<ReturnType<Store['run']>> {
    const deadline = Date.now() + timeoutMs
    while (Date.now() < deadline) {
      const cur = storage.run(runId)
      if (done(cur)) return cur
      await delay(50)
    }
    return storage.run(runId)
  }
  const isTerminal = (r: ReturnType<Store['run']>): boolean => ['complete', 'failed', 'stopped', 'budget_paused'].includes(r.status)

  interface Harness {
    readonly storage: Store
    readonly runId: string
    readonly origins: { readonly api: string; readonly edge: string; readonly idp: string }
    readonly modelCalls: () => number
    /** Workers spawned by `Execution` (excludes the pre-consent scope-discovery inventory worker from run setup). */
    readonly executionWorkers: () => ReturnType<Store['workerList']>
  }

  /** One fortress-clean run through a REAL `Execution`; `prepare` mutates the run before `Execution.start()`. */
  async function withFortressRun(opts: {
    readonly engineEnv: string | undefined
    readonly withProfile: boolean
    readonly deterministicOnly?: boolean
    readonly prepare?: (h: Harness) => void
    readonly until: (run: ReturnType<Store['run']>) => boolean
    readonly timeoutMs?: number
  }, check: (h: Harness, finalRun: ReturnType<Store['run']>) => void | Promise<void>): Promise<void> {
    const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-only-'))
    const restoreEnv = applyEnv({
      KOVO_DATA_DIR: dataDir, KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1', KOVO_V9_ENGINE: opts.engineEnv,
      KOVO_OFFLINE: undefined, KOVO_NETWORK_FIXTURE: undefined,
    })
    const fortress = await startFortressClean()
    const api = fortress.origins.api.toLowerCase(), edge = fortress.origins.edge.toLowerCase(), idp = fortress.origins.idp.toLowerCase()
    let step = 0
    const mock = await createMockResponsesServer({
      strategy: (): MockReply => {
        step += 1
        if (step === 1) return { kind: 'tool_calls', calls: [
          { name: 'http_send', arguments: { principalId: 'member_a', origin: edge, method: 'GET', path: '/assets/theme/acme.css' } },
          { name: 'http_send', arguments: { principalId: 'member_a', origin: idp, method: 'GET', path: '/whoami' } },
        ] }
        if (step === 2) return { kind: 'tool_calls', calls: [
          { name: 'http_send', arguments: { principalId: 'member_b', origin: api, method: 'GET', path: '/v1/orgs/acme/exports' } },
          { name: 'http_send', arguments: { principalId: 'member_a', origin: api, method: 'GET', path: '/v1/orgs/acme/exports' } },
        ] }
        if (step === 3) return { kind: 'tool_calls', calls: [{ name: 'verify_chain', arguments: {} }] }
        return { kind: 'tool_calls', calls: [{ name: 'complete', arguments: { summary: 'fortress settled' } }] }
      },
    })
    const storage = new Store(dataDir)
    const runtime = getAppRuntime({ dataDir, store: storage })
    let execution: Execution | null = null
    try {
      if (opts.withProfile) {
        await saveModelProfile({
          name: 'V9-Only-Mock', endpoint: mock.baseUrl, model: 'kovo-v9-mock', protocol: 'responses',
          key: `sk-v9-${randomUUID().replace(/-/g, '')}`, priority: 100, enabled: true,
          contextWindow: 128_000, maxTokens: 4096, thinkingLevel: 'medium', roleAffinity: 'tactical',
          inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0,
        }, storage, { skipConnectionCheck: true })
      }
      const setup = await setupApprovedRun(storage, {
        environment: 'local-lab', seeds: [fortress.origins.edge, fortress.origins.api, fortress.origins.idp],
        tier: 3, budgetUsd: 5, budgetRequests: 200,
        personas: [
          { handle: 'member_a', roleLabel: 'tenant_a member', authKind: 'bearer', secret: fortress.personas.member_a.sessionToken },
          { handle: 'member_b', roleLabel: 'tenant_b member', authKind: 'bearer', secret: fortress.personas.member_b.sessionToken },
        ],
      })
      for (const [origin, method, pathTemplate] of [
        [fortress.origins.edge, 'GET', '/assets/theme/acme.css'], [fortress.origins.idp, 'GET', '/whoami'], [fortress.origins.api, 'GET', '/v1/orgs/:org/exports'],
      ] as const) storage.upsertEndpoint({ runId: setup.runId, origin, method, pathTemplate, source: 'openapi' })
      const preExisting = new Set(storage.workerList(setup.runId).map(w => w.id))
      const harness: Harness = { storage, runId: setup.runId, origins: fortress.origins, modelCalls: () => step, executionWorkers: () => storage.workerList(setup.runId).filter(w => !preExisting.has(w.id)) }
      opts.prepare?.(harness)
      execution = new Execution(storage, { backend: createStubWorkerBackend(), deterministicSweep: false, runtime, ...(opts.deterministicOnly ? { deterministicOnly: true } : {}) })
      execution.start()
      const finalRun = await waitFor(storage, setup.runId, opts.until, opts.timeoutMs ?? 20_000)
      await stopExecution(execution as never)
      execution = null
      await check(harness, finalRun)
    } finally {
      if (execution) await stopExecution(execution as never).catch(() => undefined)
      await runtime.dispose({ timeoutMs: 2_000 }).catch(() => undefined)
      try { storage.close() } catch { /* already closed */ }
      await mock.close().catch(() => undefined)
      await fortress.stop().catch(() => undefined)
      restoreEnv()
      rmSync(dataDir, { recursive: true, force: true })
    }
  }

  test('1: live v9 run emits ZERO v8 investigation events, spawns ONLY Phase-0 + v9 workers, and v9 alone populates coverage, threat model, settled steps and rounds', async () => {
    let seededStepIds: string[] = []
    await withFortressRun({
      engineEnv: undefined, withProfile: true, until: isTerminal,
      prepare: ({ storage, runId }) => {
        const run = storage.run(runId)
        const assetIds = run.candidates.filter(c => run.approved.includes(c.id)).map(c => c.id)
        seededStepIds = [
          storage.addChainStep(run, { title: 'Cross-tenant export read', hypothesis: 'member_b reads tenant_a exports', category: 'broken-access-control', targetAssetIds: assetIds }).id,
          storage.addChainStep(run, { title: 'Theme asset tamper', hypothesis: 'unauthenticated theme overwrite', category: 'misconfig-exposure', targetAssetIds: assetIds }).id,
        ]
      },
    }, ({ storage, runId, origins, executionWorkers }, finalRun) => {
      assert.equal(finalRun.status, 'complete', `expected the v9 run to complete, got ${finalRun.status}`)
      const evs = events(storage, runId)
      assertNoV8Leak(evs, 'live v9 run')
      assert.ok(evs.some(e => e.kind === 'v9.option7.completed'), 'v9 engine must complete')
      assert.equal(evs.filter(e => e.kind === 'v9.option7.deferred' || e.kind === 'v9.option7.unconfigured').length, 0)

      const workers = executionWorkers()
      assert.ok(workers.some(w => w.title === 'Option 7 v9 Engine'), 'the v9 engine worker must exist')
      const foreign = workers.filter(w => !V9_WORKER_TITLE_RE.test(w.title))
      assert.deepEqual(foreign.map(w => `${w.phase}:${w.title}`), [], 'only Phase-0 + Option 7 v9 workers may exist on a v9 run')
      assert.equal(workers.filter(w => w.status === 'queued' || w.status === 'running').length, 0, 'no v9 worker may stay queued/running after close')

      // Coverage: v9 writes OWASP cells on the exact approved origins (kernel rejection and/or sweep close-out).
      const approved = new Set(finalRun.candidates.filter(c => finalRun.approved.includes(c.id)).map(c => c.origin))
      const cells = storage.runDetail(runId).coverageEntries.filter(c => c.goalRevision === finalRun.goalRevision)
      assert.ok(cells.length > 0, 'v9 must populate coverage entries with zero v8 workers')
      assert.ok(cells.every(c => approved.has(c.origin)), `coverage origins must be canonical approved origins: ${cells.map(c => c.origin).join(', ')}`)
      assert.ok(cells.some(c => c.status === 'no_issue_found'), `expected a tested (no_issue_found) cell, got ${cells.map(c => `${c.category}:${c.status}`).join(', ')}`)

      // Threat model: v9 asset triage persists per-origin entries that the Report renders.
      const tm = storage.latestThreatModel(runId)
      assert.ok(tm, 'v9 must persist a threat model')
      assert.match(tm.summary, /^Option 7 v9 asset triage/)
      assert.ok(tm.entries.some(e => e.origin === origins.api), 'threat model must cover the approved api origin by its exact origin')
      const report = storage.runDetail(runId).reports.at(-1)
      assert.ok(report, 'run must have a report')
      const body = report.body as { threatModel?: unknown[]; owaspCoverage?: unknown[] }
      assert.ok((body.threatModel?.length ?? 0) > 0, 'report threat model must render real v9 data')
      assert.ok((body.owaspCoverage?.length ?? 0) > 0, 'report coverage table must render v9 cells')

      // Seeded steps settle: nothing stays queued for the Workflow; one settle event accounts for every step.
      const steps = storage.listChainSteps(runId, finalRun.goalRevision).filter(s => seededStepIds.includes(s.id))
      assert.equal(steps.length, 2)
      assert.deepEqual(steps.filter(s => OPEN_STEP.has(s.status)).map(s => s.status), [], 'seeded steps must not remain open after v9 closes the run')
      const settled = evs.find(e => e.kind === 'v9.option7.steps_settled')
      assert.ok(settled, 'expected v9.option7.steps_settled')
      assert.equal(Number(settled.detail?.completed) + Number(settled.detail?.canceled), 2)

      // Round telemetry: Wave 1 is round 1 (never the v8 planner's "Round 0").
      assert.ok(finalRun.roundNo >= 1, `v9 run must advance roundNo, got ${finalRun.roundNo}`)
    })
  })

  test('2: server-restart resume of an investigation-phase v9 run re-enters v9 (Phase-0 skipped) instead of v8 driveInvestigation', async () => {
    await withFortressRun({
      engineEnv: '1', withProfile: true, until: isTerminal,
      prepare: ({ storage, runId }) => { storage.updateRun(runId, { phase: 'investigation', phase0CompletedAt: Date.now() }) },
    }, ({ storage, runId, modelCalls, executionWorkers }, finalRun) => {
      assert.equal(finalRun.status, 'complete', `resumed v9 run must complete, got ${finalRun.status}`)
      const evs = events(storage, runId)
      assertNoV8Leak(evs, 'restart resume')
      assert.ok(evs.some(e => e.kind === 'v9.option7.completed'), 'resume must re-enter the v9 engine')
      assert.ok(modelCalls() > 0, 'resumed v9 engine must drive model turns')
      const workers = executionWorkers()
      assert.equal(workers.filter(w => w.title === 'Phase-0 Surface Discovery').length, 0, 'Phase-0 must not re-run on resume')
      assert.deepEqual(workers.filter(w => !V9_WORKER_TITLE_RE.test(w.title)).map(w => w.title), [])
    })
  })

  test('3: a live v9 run without a model profile fails loudly before Phase-0 (no silent v8 fallback)', async () => {
    await withFortressRun({ engineEnv: undefined, withProfile: false, until: isTerminal, timeoutMs: 8_000 }, ({ storage, runId, modelCalls, executionWorkers }, finalRun) => {
      assert.equal(finalRun.status, 'failed', `unconfigured v9 run must fail, got ${finalRun.status}`)
      const evs = events(storage, runId)
      const unconfigured = evs.filter(e => e.kind === 'v9.option7.unconfigured')
      assert.equal(unconfigured.length, 1, 'exactly one structured v9.option7.unconfigured event')
      assert.equal(unconfigured[0]!.detail?.code, V9_MODEL_REQUIRED_CODE)
      const failed = evs.find(e => e.kind === 'threat_model.failed')
      assert.ok(failed && failed.message.includes(V9_MODEL_REQUIRED_CODE), 'threat_model.failed must carry the actionable V9_MODEL_REQUIRED diagnostic')
      assertNoV8Leak(evs, 'unconfigured')
      assert.equal(evs.filter(e => e.kind === 'threat_model.saved').length, 0, 'v8 threat model must not run')
      assert.equal(executionWorkers().length, 0, 'fail-fast happens before any Phase-0 / v8 worker is spawned')
      assert.equal(modelCalls(), 0)
    })
  })

  test('4: --no-llm (deterministicOnly) keeps its own (non-v9) deterministic path intact', async () => {
    await withFortressRun({
      engineEnv: undefined, withProfile: false, deterministicOnly: true, timeoutMs: 8_000,
      until: run => run.phase !== 'threat_model' || run.status !== 'running',
    }, ({ storage, runId }, finalRun) => {
      const evs = events(storage, runId)
      assert.deepEqual(evs.filter(e => e.kind.startsWith('v9.option7.')).map(e => e.kind), [], '--no-llm must never touch the v9 engine')
      assert.notEqual(finalRun.status, 'failed', '--no-llm must not fail on a missing model profile')
      assert.ok(finalRun.phase !== 'threat_model' || finalRun.status !== 'running', `--no-llm must advance past threat modeling (phase=${finalRun.phase})`)
    })
  })

  test('4b: the deleted KOVO_V9_ENGINE=0 rollback is inert — a live run is still v9 and fails loudly without a model', async () => {
    await withFortressRun({ engineEnv: '0', withProfile: false, until: isTerminal, timeoutMs: 8_000 }, ({ storage, runId, executionWorkers }, finalRun) => {
      assert.equal(finalRun.status, 'failed', `live run must stay v9-owned (and fail without a model), got ${finalRun.status}`)
      const evs = events(storage, runId)
      assert.equal(evs.filter(e => e.kind === 'v9.option7.unconfigured').length, 1, 'the v9 engine (not v8) must own the run')
      assertNoV8Leak(evs, 'rollback env ignored')
      assert.equal(evs.filter(e => e.kind === 'threat_model.saved').length, 0, 'the legacy threat model must not run')
      assert.equal(executionWorkers().length, 0)
    })
  })

  test('5: cutover primitives — step settlement, coverage recorder, Wave-2 rounds, unsettled-run close', async () => {
    assert.equal(v9Wave2RoundOf([{ role: 'system', content: 'sys' }, { role: 'user', content: 'Wave 1 brief' }]), 0)
    assert.equal(v9Wave2RoundOf([{ role: 'user', content: "Wave-2 deep-dive continuation (round 2) for asset 'a': 8 extra turn(s)" }]), 2)

    const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-only-unit-'))
    const restoreEnv = applyEnv({ KOVO_DATA_DIR: dataDir, KOVO_ALLOW_LOCAL_LAB: '1' })
    const storage = new Store(dataDir)
    try {
      const setup = await setupApprovedRun(storage, { environment: 'local-lab', seeds: ['http://Svc.Example.test:8080'], tier: 2, budgetUsd: 1, budgetRequests: 10 })
      let run = storage.run(setup.runId)
      const assetIds = run.candidates.map(c => c.id)
      const consumed = storage.addChainStep(run, { title: 'consumed', hypothesis: 'h1', category: 'broken-access-control', targetAssetIds: assetIds })
      const ignored = storage.addChainStep(run, { title: 'ignored', hypothesis: 'h2', category: 'misconfig-exposure', targetAssetIds: assetIds })
      const worker = storage.makeWorker(run, 'investigation', run.candidates[0], 'Option 7 v9 Engine', 'unit')
      const settled = settleV9SeededSteps(storage, run, worker.id, [{ codeAuditHypotheses: [{ id: `step:${consumed.id}`, summary: 'consumed', priority: 90 }] }])
      assert.deepEqual(settled, { completed: 1, canceled: 1 })
      const byId = new Map(storage.listChainSteps(run.id, run.goalRevision).map(s => [s.id, s]))
      assert.equal(byId.get(consumed.id)?.status, 'complete')
      assert.equal(byId.get(consumed.id)?.assignedWorkerId, worker.id)
      assert.equal(byId.get(ignored.id)?.status, 'canceled')
      assert.deepEqual(settleV9SeededSteps(storage, run, worker.id, null), { completed: 0, canceled: 0 }, 'settlement is idempotent')

      // Coverage recorder: taxonomy -> OWASP cell, canonical approved-origin casing, unmapped categories skipped.
      const approvedOrigin = run.candidates.find(c => run.approved.includes(c.id))!.origin
      const coverageRecorderOf = (permitted: () => boolean) =>
        composeRun({ storage, permitted } as unknown as RunComposeDeps, run).recordCoverage
      const record = coverageRecorderOf(() => true)
      record(run, worker.id, { origin: approvedOrigin.toLowerCase(), category: 'broken-access-control', status: 'needs_follow_up', summary: 'v9 kernel did not run', proofGapReason: 'v9_no_verify_backend', route: 'GET /v1/x' })
      record(run, worker.id, { origin: approvedOrigin, category: 'not-a-real-category', status: 'needs_follow_up', summary: 'skip', proofGapReason: 'skip_me' })
      const cells = storage.runDetail(run.id).coverageEntries
      assert.equal(cells.length, 1)
      assert.equal(cells[0]!.origin, approvedOrigin)
      assert.equal(cells[0]!.category, 'broken-access-control')
      assert.equal(cells[0]!.status, 'needs_follow_up')
      const denied = coverageRecorderOf(() => false)
      denied(run, worker.id, { origin: approvedOrigin, category: 'injection-input', status: 'needs_follow_up', summary: 'out of scope', proofGapReason: 'scope' })
      assert.equal(storage.runDetail(run.id).coverageEntries.length, 1, 'out-of-scope origins are never recorded')

      // Rounds: Wave 1 = 1, Wave-2 round N = 1 + N, monotonic, one event per new round.
      const rounds = createV9RoundTracker(storage, run.id)
      rounds.observe(0); rounds.observe(0); rounds.observe(1); rounds.observe(1); rounds.observe(2); rounds.observe(1)
      run = storage.run(run.id)
      assert.equal(run.roundNo, 3)
      assert.deepEqual(events(storage, run.id).filter(e => e.kind === 'v9.option7.wave2_round').map(e => e.detail?.wave2Round), [1, 2])

      // Unsettled close: an un-aborted v9 task that left the run running in investigation fails it (no re-entry loop).
      storage.updateRun(run.id, { phase: 'investigation' })
      closeUnsettledRun(storage, run.id, true)
      assert.equal(storage.run(run.id).status, 'running', 'aborted tasks (pause/stop/goal change) are left for the operator flow')
      closeUnsettledRun(storage, run.id, false)
      assert.equal(storage.run(run.id).status, 'failed')
      assert.ok(events(storage, run.id).some(e => e.kind === 'v9.option7.unsettled'))
    } finally {
      try { storage.close() } catch { /* closed */ }
      restoreEnv()
      rmSync(dataDir, { recursive: true, force: true })
    }
  })

  test('6: v9 asset pool width honors the authoritative run.workerConcurrency precedence (explicit > env > scaled)', () => {
    const noEnv: NodeJS.ProcessEnv = {}
    assert.equal(resolveV9AssetConcurrency({ workerConcurrency: 6 }, undefined, noEnv), undefined, 'default runs keep the engine default')
    assert.equal(resolveV9AssetConcurrency({ workerConcurrency: 1 }, undefined, noEnv), undefined, 'legacy single-slot starvation guard')
    assert.equal(resolveV9AssetConcurrency({ workerConcurrency: 8 }, undefined, noEnv), 8, 'workload-scaled concurrency sizes the v9 pool')
    assert.equal(resolveV9AssetConcurrency({ workerConcurrency: 99 }, undefined, noEnv), 16, 'clamped to the shared hard ceiling')
    assert.equal(resolveV9AssetConcurrency({ workerConcurrency: 8 }, undefined, { KOVO_PHASE_B_CONCURRENCY: '3' }), 3, 'env override beats the scaled value')
    assert.equal(resolveV9AssetConcurrency({ workerConcurrency: 8 }, 2, { KOVO_PHASE_B_CONCURRENCY: '3' }), 2, 'explicit option beats env')
  })

  test('7: static guard — the deleted legacy v8 engine identifiers never reappear in src/server (zero allowlist)', t => {
    const live = scanSourceTreeForLegacyEngine(process.cwd())
    assert.equal(live.ok, true, `legacy v8 engine identifiers in src/server: ${live.hits.map(h => `${h.file}:${h.line} ${h.token}`).join(', ')}`)
    assert.ok(live.filesScanned > 100, 'the guard must scan the real server tree')

    const root = mkdtempSync(join(tmpdir(), 'kovo-legacy-engine-guard-'))
    t.after(() => rmSync(root, { recursive: true, force: true }))
    mkdirSync(join(root, 'src/server/orchestration'), { recursive: true })
    const reintroduced = [
      "if (process.env.KOVO_V9_ENGINE === '0') this.driveInvestigation(run)",
      'void this.runChainPlanner(run)',
      '// shouldUseV9Option7Engine() / v9OwnsLiveRuns() gate',
      'new PhaseBConcurrencyController()',
      'this.runInvestigationWorker(job); this.handleInvestigationWorkerError(err)',
      'await runAgentSession({ handlers: {} })',
      'new PtcRpcServer({ dispatch })',
    ]
    writeFileSync(join(root, 'src/server/orchestration/revived.ts'), `${reintroduced.join('\n')}\n`)
    writeFileSync(join(root, 'src/server/orchestration/revived.test.ts'), 'driveInvestigation()\n')
    const hit = scanSourceTreeForLegacyEngine(root)
    assert.equal(hit.ok, false)
    assert.ok(hit.hits.every(h => h.file === 'src/server/orchestration/revived.ts'), 'test files stay excluded')
    assert.deepEqual(
      [...new Set(hit.hits.map(h => h.ruleId))].sort(),
      LEGACY_V8_ENGINE_RULES.map(r => r.id).sort(),
      'every legacy-engine rule must fire on its reintroduction',
    )
  })
})
