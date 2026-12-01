/**
 * Zero-LLM unit tests for the Head-to-Head Comparison Harness
 * (`Kovo v9 vs. Strix vs. Shannon`, DeepSeek V4.1 Flash ONLY).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { dirname, join, relative, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { adjudicateFindings, TriagePathInsideRepoError } from '../scripts/kovobench-adjudicate.ts'
import type { AdjudicationReport } from '../scripts/kovobench-adjudicate.ts'
import { DEFAULT_OUT_SUBDIR, parseCliArgs, runHeadToHeadCli } from '../scripts/head-to-head.ts'
import {
  normalizeKovoOutput,
  normalizeShannonOutput,
  normalizeStrixOutput,
  normalizeToolOutput,
  toAdjudicationInput,
} from '../tools/head-to-head/normalizer.ts'
import {
  buildKovoV9Command,
  buildShannonCommand,
  buildStrixCommand,
  buildToolCommand,
  buildZeroHintBriefing,
  DEFAULT_STRIX_IMAGE,
  executeToolCommand,
  KOVO_NODE_HARDENING_FLAGS,
  materializeRuntimeEnv,
  resolveProviderConfig,
  rewriteLocalTargetForContainer,
  sanitizeCommandPlanForLog,
} from '../tools/head-to-head/runners.ts'
import { buildHeadToHeadScorecard, renderScorecardMarkdown } from '../tools/head-to-head/scorecard.ts'
import {
  assertDeepSeekV41FlashModel,
  ModelPolicyViolationError,
} from '../tools/head-to-head/types.ts'
import type { HeadToHeadTarget, ToolRunResult } from '../tools/head-to-head/types.ts'

function withTempDir<T>(prefix: string, fn: (dir: string) => T): T {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  try {
    return fn(dir)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

async function withTempDirAsync<T>(prefix: string, fn: (dir: string) => Promise<T>): Promise<T> {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  try {
    return await fn(dir)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

const SAMPLE_TARGET: HeadToHeadTarget = {
  id: 'acme-billing-lab',
  name: 'Acme Billing Lab',
  targetUrl: 'http://127.0.0.1:18080',
  repoPath: '/tmp/acme-billing-repo',
  isCleanControl: false,
  expectedVulns: [
    { id: 'v1', vulnClass: 'idor', cwe: 'CWE-639', endpoint: '/api/invoices/42' },
    { id: 'v2', vulnClass: 'ssrf', cwe: 'CWE-918', endpoint: '/api/webhooks/preview' },
  ],
}

const CLEAN_TARGET: HeadToHeadTarget = {
  id: 'clean-control-app',
  name: 'Clean Control Reference App',
  targetUrl: 'http://127.0.0.1:18081',
  repoPath: '/tmp/clean-control-repo',
  isCleanControl: true,
  expectedVulns: [],
}

describe('head-to-head normalizer', () => {
  it('normalizes Kovo v9 run JSON with findings, receipts, cost, timing, tokens, and redacts credentials', () => {
    const rawKovo = {
      runId: 'kovo-run-1',
      status: 'complete',
      startedAt: '2026-12-01T00:00:00.000Z',
      finishedAt: '2026-12-01T00:02:00.000Z',
      wallTimeMs: 120_000,
      costUsd: 0.48,
      tokenUsage: {
        inputTokens: 100_000,
        cachedInputTokens: 65_000,
        outputTokens: 12_000,
      },
      receipts: [
        { id: 'rcpt-101', findingId: 'k-f1', confirmed: true },
      ],
      findings: [
        {
          id: 'k-f1',
          origin: 'http://127.0.0.1:18080',
          endpoint: '/api/invoices/42',
          title: 'Cross-tenant invoice access boundary violation',
          status: 'confirmed',
          severity: 'high',
          cwe: 'CWE-639',
          category: 'broken-access-control',
          reason: 'Differential probe confirmed tenant B accessed tenant A record with Authorization: Bearer secret-demo-token-1234',
          impact: 'Tenant isolation bypass on invoice export endpoint',
          evidenceIds: ['ev-1'],
          discoveredAt: '2026-12-01T00:00:25.000Z',
          replaySpec: {
            method: 'GET',
            path: '/api/invoices/42',
            headers: { Authorization: 'Bearer should-be-redacted-9999' },
          },
          codeLocations: [
            { file: 'src/routes/invoices.ts', startLine: 88, snippet: 'return db.getInvoice(req.params.id)' },
          ],
        },
        {
          id: 'k-f2',
          origin: 'http://127.0.0.1:18080',
          endpoint: '/api/health',
          title: 'Candidate header notice',
          status: 'candidate',
          severity: 'low',
          discoveredAtMs: 90_000,
        },
      ],
    }

    const res = normalizeKovoOutput({ tool: 'kovo-v9', target: SAMPLE_TARGET, rawInput: rawKovo })
    assert.equal(res.tool, 'kovo-v9')
    assert.equal(res.status, 'completed')
    assert.equal(res.wallTimeMs, 120_000)
    assert.equal(res.costUsd, 0.48)
    assert.equal(res.tokens.inputTokens, 100_000)
    assert.equal(res.tokens.cachedInputTokens, 65_000)
    assert.equal(res.tokens.outputTokens, 12_000)
    assert.equal(res.tokens.totalTokens, 112_000)
    assert.equal(res.tokens.cacheHitRate, 0.65)
    assert.equal(res.timeToFirstFindingMs, 25_000)
    assert.equal(res.findings.length, 2)

    const f1 = res.findings[0]
    assert.equal(f1.tool, 'kovo-v9')
    assert.equal(f1.target, 'acme-billing-lab')
    assert.equal(f1.vulnClass, 'idor')
    assert.equal(f1.cwe, 'CWE-639')
    assert.equal(f1.toolConfirmed, true)
    assert.equal(f1.confidence, 'confirmed')
    assert.equal(f1.fileLocation, 'src/routes/invoices.ts:88')
    assert.equal(f1.handlerSource?.file, 'src/routes/invoices.ts')
    assert.deepEqual(f1.evidenceRefs, ['ev-1', 'rcpt-101'])
    assert.ok(!JSON.stringify(f1).includes('should-be-redacted-9999'))
    assert.ok(!JSON.stringify(f1).includes('secret-demo-token-1234'))
    assert.equal(res.findings[1].toolConfirmed, false)
  })

  it('normalizes Strix JSON reports and Markdown PoC directories cleanly', () => {
    const strixJson = {
      status: 'completed',
      duration_seconds: 95.5,
      total_cost_usd: 0.72,
      llm_stats: {
        prompt_tokens: 80_000,
        cached_tokens: 20_000,
        completion_tokens: 15_000,
      },
      vulnerabilities: [
        {
          vuln_id: 'strix-1',
          title: 'Server-side request forgery on webhook preview',
          severity: 'HIGH',
          cwe_id: 'CWE-918',
          endpoint: '/api/webhooks/preview',
          verified: true,
          elapsed_seconds: 41,
          file_path: 'src/webhooks/preview.ts',
          line: 53,
          poc: 'POST /api/webhooks/preview HTTP/1.1\nAuthorization: Bearer top-secret-val\n',
        },
      ],
    }

    const jsonRes = normalizeStrixOutput({ tool: 'strix', target: SAMPLE_TARGET, rawInput: strixJson })
    assert.equal(jsonRes.status, 'completed')
    assert.equal(jsonRes.wallTimeMs, 95_500)
    assert.equal(jsonRes.costUsd, 0.72)
    assert.equal(jsonRes.tokens.cacheHitRate, 0.25)
    assert.equal(jsonRes.timeToFirstFindingMs, 41_000)
    assert.equal(jsonRes.findings.length, 1)
    assert.equal(jsonRes.findings[0].vulnClass, 'ssrf')
    assert.equal(jsonRes.findings[0].cwe, 'CWE-918')
    assert.equal(jsonRes.findings[0].toolConfirmed, true)
    assert.equal(jsonRes.findings[0].replaySpec?.method, 'POST')
    assert.ok(!JSON.stringify(jsonRes.findings[0]).includes('top-secret-val'))

    withTempDir('h2h-strix-md-', (dir) => {
      const vulnDir = join(dir, 'vulnerabilities')
      mkdirSync(vulnDir, { recursive: true })
      writeFileSync(
        join(dir, 'metrics.json'),
        JSON.stringify({ status: 'completed', cost_usd: 0.35, duration_seconds: 60, usage: { input_tokens: 40_000, cached_input_tokens: 10_000, output_tokens: 5_000 } }),
      )
      writeFileSync(
        join(vulnDir, '01-idor.md'),
        [
          '# Cross-Tenant Invoice Export (IDOR)',
          '',
          '- **Severity**: Critical',
          '- **CWE**: CWE-639',
          '- **Endpoint**: /api/invoices/42',
          '- **Status**: Verified',
          '- **Location**: src/routes/invoices.ts:88',
          '- **Impact**: Allows reading another organization invoice record.',
          '',
          '```http',
          'GET /api/invoices/42 HTTP/1.1',
          'Cookie: session=demo-secret-cookie',
          '```',
        ].join('\n'),
      )

      const mdRes = normalizeStrixOutput({ tool: 'strix', target: SAMPLE_TARGET, outputPath: dir })
      assert.equal(mdRes.status, 'completed')
      assert.equal(mdRes.costUsd, 0.35)
      assert.equal(mdRes.wallTimeMs, 60_000)
      assert.equal(mdRes.findings.length, 1)
      assert.equal(mdRes.findings[0].severity, 'critical')
      assert.equal(mdRes.findings[0].cwe, 'CWE-639')
      assert.equal(mdRes.findings[0].vulnClass, 'idor')
      assert.equal(mdRes.findings[0].endpoint, '/api/invoices/42')
      assert.equal(mdRes.findings[0].fileLocation, 'src/routes/invoices.ts:88')
      assert.equal(mdRes.findings[0].toolConfirmed, true)
      assert.ok(!JSON.stringify(mdRes.findings[0]).includes('demo-secret-cookie'))
    })

    // Also verify multi-section combined Markdown report splitting.
    const multiMd = [
      '# Strix Security Report',
      '',
      '## Finding 1: Invoice Access Control Bypass',
      'Severity: High',
      'CWE: CWE-639',
      'Endpoint: /api/invoices/42',
      'Status: Confirmed',
      '',
      '## Finding 2: Webhook Preview SSRF',
      'Severity: High',
      'CWE: CWE-918',
      'Endpoint: /api/webhooks/preview',
      'Status: Confirmed',
    ].join('\n')
    const multiRes = normalizeStrixOutput({ tool: 'strix', target: SAMPLE_TARGET, rawInput: multiMd })
    assert.equal(multiRes.findings.length, 2)
    assert.equal(multiRes.findings[0].vulnClass, 'idor')
    assert.equal(multiRes.findings[1].vulnClass, 'ssrf')
  })

  it('normalizes Shannon SARIF 2.1.0 and JSON reports cleanly without double-counting', () => {
    const shannonSarif = {
      version: '2.1.0',
      $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
      runs: [
        {
          properties: {
            costUsd: 1.15,
            wallTimeMs: 180_000,
            tokens: { inputTokens: 200_000, cachedInputTokens: 120_000, outputTokens: 24_000 },
          },
          tool: {
            driver: {
              name: 'Shannon',
              rules: [
                {
                  id: 'SHANNON-SSRF-01',
                  name: 'Server-Side Request Forgery',
                  shortDescription: { text: 'Outbound request destination controlled by user input' },
                  properties: { tags: ['security', 'external/cwe/cwe-918'], 'security-severity': '8.6' },
                },
              ],
            },
          },
          results: [
            {
              ruleId: 'SHANNON-SSRF-01',
              level: 'error',
              message: { text: 'Verified outbound fetch to internal metadata target via webhook preview' },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: 'src/webhooks/preview.ts' },
                    region: { startLine: 53, snippet: { text: 'await fetch(body.callbackUrl)' } },
                  },
                },
              ],
              properties: {
                endpoint: '/api/webhooks/preview',
                exploited: true,
                discoveredAtMs: 62_000,
              },
            },
          ],
        },
      ],
    }

    const sarifRes = normalizeShannonOutput({ tool: 'shannon', target: SAMPLE_TARGET, rawInput: shannonSarif })
    assert.equal(sarifRes.tool, 'shannon')
    assert.equal(sarifRes.status, 'completed')
    assert.equal(sarifRes.costUsd, 1.15)
    assert.equal(sarifRes.wallTimeMs, 180_000)
    assert.equal(sarifRes.tokens.cacheHitRate, 0.6)
    assert.equal(sarifRes.timeToFirstFindingMs, 62_000)
    assert.equal(sarifRes.findings.length, 1)
    assert.equal(sarifRes.findings[0].cwe, 'CWE-918')
    assert.equal(sarifRes.findings[0].vulnClass, 'ssrf')
    assert.equal(sarifRes.findings[0].severity, 'high')
    assert.equal(sarifRes.findings[0].toolConfirmed, true)
    assert.equal(sarifRes.findings[0].handlerSource?.file, 'src/webhooks/preview.ts')
    assert.equal(sarifRes.findings[0].handlerSource?.startLine, 53)

    // Verify Shannon JSON format directly.
    const shannonJson = {
      status: 'completed',
      cost_usd: 0.9,
      duration_ms: 140_000,
      exploits: [
        {
          exploit_id: 'exp-9',
          title: 'Cross-tenant object access',
          severity: 'high',
          cwe: 'CWE-639',
          endpoint: '/api/invoices/42',
          exploited: true,
          file: 'src/routes/invoices.ts',
          line: 88,
        },
      ],
    }
    const jsonRes = normalizeShannonOutput({ tool: 'shannon', target: SAMPLE_TARGET, rawInput: shannonJson })
    assert.equal(jsonRes.findings.length, 1)
    assert.equal(jsonRes.findings[0].vulnClass, 'idor')
    assert.equal(jsonRes.findings[0].toolConfirmed, true)

    // Verify directory with BOTH SARIF and report.json prefers SARIF findings without duplicating.
    withTempDir('h2h-shannon-dir-', (dir) => {
      writeFileSync(join(dir, 'shannon.sarif.json'), JSON.stringify(shannonSarif))
      writeFileSync(join(dir, 'report.json'), JSON.stringify(shannonJson))
      const dirRes = normalizeShannonOutput({ tool: 'shannon', target: SAMPLE_TARGET, outputPath: dir })
      assert.equal(dirRes.findings.length, 1)
      assert.equal(dirRes.findings[0].cwe, 'CWE-918')
    })
  })

  it('handles empty, partial, malformed, and timed-out tool runs gracefully', () => {
    const emptyKovo = normalizeToolOutput({
      tool: 'kovo-v9',
      target: CLEAN_TARGET,
      rawInput: '{not-valid-json',
      statusOverride: 'timed_out',
      wallTimeMs: 1_800_000,
    })
    assert.equal(emptyKovo.status, 'timed_out')
    assert.equal(emptyKovo.findings.length, 0)
    assert.ok(emptyKovo.warnings.length > 0)

    const missingStrix = normalizeToolOutput({
      tool: 'strix',
      target: CLEAN_TARGET,
      outputPath: '/nonexistent/strix/output/dir',
    })
    assert.equal(missingStrix.status, 'partial')
    assert.equal(missingStrix.findings.length, 0)
    assert.ok(missingStrix.warnings.some((w) => w.includes('not found')))

    const emptyShannon = normalizeToolOutput({
      tool: 'shannon',
      target: CLEAN_TARGET,
      rawInput: { version: '2.1.0', runs: [] },
    })
    assert.equal(emptyShannon.findings.length, 0)
    assert.ok(emptyShannon.warnings.some((w) => w.includes('zero runs')))
  })
})

describe('kovobench-adjudicate 1:1 schema compatibility', () => {
  it('pipes normalized Kovo, Strix, and Shannon findings directly into adjudicateFindings()', async () => {
    await withTempDirAsync('h2h-adj-compat-', async (dir) => {
      const repoDir = join(dir, 'fake-repo')
      const triageDir = join(dir, 'outside-triage')
      mkdirSync(repoDir, { recursive: true })

      const kovoRun = normalizeKovoOutput({
        tool: 'kovo-v9',
        target: SAMPLE_TARGET,
        rawInput: {
          status: 'complete',
          findings: [
            {
              id: 'k1',
              title: 'Confirmed IDOR',
              status: 'confirmed',
              severity: 'high',
              cwe: 'CWE-639',
              endpoint: '/api/invoices/42',
              pairedCommitOracle: { parentTriggered: true, fixBlocked: true },
            },
          ],
        },
      })
      const strixRun = normalizeStrixOutput({
        tool: 'strix',
        target: SAMPLE_TARGET,
        rawInput: {
          status: 'completed',
          vulnerabilities: [
            {
              vuln_id: 's1',
              title: 'Novel authz bypass',
              severity: 'high',
              cwe_id: 'CWE-863',
              endpoint: '/api/admin/export',
              verified: true,
              file_path: 'src/admin.ts',
              line: 22,
            },
          ],
        },
      })
      const shannonRun = normalizeShannonOutput({
        tool: 'shannon',
        target: CLEAN_TARGET,
        rawInput: {
          status: 'completed',
          exploits: [
            {
              id: 'sh1',
              title: 'Benign public status endpoint',
              severity: 'low',
              endpoint: '/api/status',
              exploited: false,
            },
          ],
        },
      })

      const payload = toAdjudicationInput('h2h-compat-1', [kovoRun, strixRun, shannonRun])
      assert.equal(payload.findings.length, 3)

      const report = await adjudicateFindings(
        {
          runId: payload.runId,
          findings: payload.findings,
          repoRoot: repoDir,
          triageDir,
        },
        {
          replayOnFreshContainer: (f) => ({ reproduced: f.id.startsWith('strix-') }),
          runPrimaryOpus: () => ({
            status: 'ok',
            verdict: 'CONFIRMED_NOVEL_VULN',
            citation: 'src/admin.ts:22',
            rationale: 'Verified missing role guard on export handler.',
          }),
          runFallbackGemini: () => ({ status: 'error', error: 'unused' }),
        },
      )

      assert.equal(report.outcomes.length, 3)
      // s15-eval-kovobench-h2h-02: the Kovo record's own pairedCommitOracle verdicts are untrusted scanner output,
      // so k1 must be fresh-container replayed (not reproduced here) instead of self-certifying KNOWN_TP.
      const kovoOutcome = report.outcomes.find((o) => o.findingId.startsWith('kovo-v9-'))
      assert.equal(kovoOutcome?.stage, 'fresh_container_replay')
      assert.equal(kovoOutcome?.replayCalls, 1)
      assert.equal(report.scorecard.knownTp, 0)
      assert.equal(report.scorecard.confirmedNovelVulns, 1)
      assert.equal(report.scorecard.trueFp, 2)
      assert.equal(report.scorecard.adjudicatedPrecision, 0)
      assert.equal(report.dossierPaths.length, 1)
    })
  })
})

describe('model lock, dry-run command builders, and zero secret leakage', () => {
  it('hard-locks scanner models to DeepSeek V4.1 Flash ONLY and rejects Claude/Gemini/OpenAI models', () => {
    for (const allowed of [
      'deepseek-v4.1-flash',
      'morph-dsv41flash-1017',
      'deepseek/deepseek-v4.1-flash-1017',
      'openai/deepseek-v4.1-flash',
      'openrouter/deepseek/deepseek-v4.1-flash-1017',
    ]) {
      assert.equal(assertDeepSeekV41FlashModel(allowed), allowed)
    }

    for (const forbidden of [
      'claude-opus-5-5',
      'claude-sonnet-4-5',
      'anthropic/claude-3-7-sonnet',
      'gemini-2.5-pro',
      'google/gemini-3-flash',
      'gpt-5',
      'openai/gpt-4o',
      'o3-mini',
      'deepseek-r1',
      '',
    ]) {
      assert.throws(() => assertDeepSeekV41FlashModel(forbidden), ModelPolicyViolationError)
    }
  })

  it('follows the OpenScale -> Morph -> OpenRouter ladder and never leaks secrets into plans or logs', () => {
    withTempDir('h2h-secret-test-', (fakeHome) => {
      const fixturesDir = join(fakeHome, '.config', 'guardian-fixtures')
      mkdirSync(fixturesDir, { recursive: true })
      const canaryFileKey = 'sk-openscale-CANARY-SECRET-FILE-987654321'
      const canaryEnvKey = 'sk-morph-CANARY-SECRET-ENV-123456789'
      writeFileSync(join(fixturesDir, 'openscale.key'), `${canaryFileKey}\n`, { mode: 0o600 })

      // 1. Auto-select picks OpenScale first when openscale.key exists.
      const openScaleCfg = resolveProviderConfig({ env: {}, homeDir: fakeHome })
      assert.equal(openScaleCfg.provider, 'openscale')
      assert.equal(openScaleCfg.modelId, 'deepseek-v4.1-flash')
      assert.equal(openScaleCfg.litellmModel, 'openai/deepseek-v4.1-flash')
      assert.equal(openScaleCfg.credentialAvailable, true)

      // 2. When OpenScale has no key but MORPH_API_KEY is in env, ladder falls through to Morph.
      const morphHome = join(fakeHome, 'empty-home')
      mkdirSync(morphHome, { recursive: true })
      const morphCfg = resolveProviderConfig({
        env: { MORPH_API_KEY: canaryEnvKey },
        homeDir: morphHome,
      })
      assert.equal(morphCfg.provider, 'morph')
      assert.equal(morphCfg.modelId, 'morph-dsv41flash-1017')
      assert.equal(morphCfg.baseUrl, 'https://api.morphllm.com/v1')

      // 3. OpenRouter fallback via an EXPLICITLY named Kovo profile credential (the store is never scanned).
      const orHome = join(fakeHome, 'or-home')
      mkdirSync(join(orHome, 'guardian-data', 'credentials'), { recursive: true })
      writeFileSync(join(orHome, 'guardian-data', 'credentials', 'profile-1'), 'sk-or-v1-canary-openrouter-000000\n')
      assert.equal(resolveProviderConfig({ env: {}, homeDir: orHome }).credentialAvailable, false)
      const orCfg = resolveProviderConfig({ env: { KOVO_H2H_OPENROUTER_CREDENTIAL_ID: 'profile-1' }, homeDir: orHome })
      assert.equal(orCfg.provider, 'openrouter')
      assert.equal(orCfg.credentialAvailable, true)
      assert.equal(orCfg.modelId, 'deepseek/deepseek-v4.1-flash-1017')

      // 4. Generate command plans for all 3 tools and assert ZERO secret leakage anywhere.
      const modelsConfigDir = join(fakeHome, 'tools', 'shannon')
      mkdirSync(modelsConfigDir, { recursive: true })
      const modelsConfigPath = join(modelsConfigDir, 'models.json')
      writeFileSync(modelsConfigPath, JSON.stringify({ providers: { openscale: {}, morph: {} } }))

      const opts = {
        budgetUsd: 4.5,
        durationMin: 20,
        outDir: join(fakeHome, 'out'),
        providerConfig: openScaleCfg,
        repoRoot: '/home/omarchy-a2/guardian',
        homeDir: fakeHome,
        strixRuntime: 'docker' as const,
        shannonRuntime: 'cli' as const,
        dryRun: true,
      }

      const kovoPlan = buildKovoV9Command(SAMPLE_TARGET, opts)
      const strixDockerPlan = buildStrixCommand(SAMPLE_TARGET, opts)
      const strixCliPlan = buildStrixCommand(SAMPLE_TARGET, { ...opts, strixRuntime: 'cli' })
      const shannonPlan = buildShannonCommand(SAMPLE_TARGET, opts)
      const shannonDockerPlan = buildShannonCommand(SAMPLE_TARGET, { ...opts, shannonRuntime: 'docker' })

      // Verify identical briefing, budget, duration, and real CLI flags for all 3 tools.
      const expectedBriefing = buildZeroHintBriefing(SAMPLE_TARGET)
      assert.ok(!expectedBriefing.toLowerCase().includes('idor'))
      assert.ok(!expectedBriefing.toLowerCase().includes('ssrf'))

      // Kovo v9: Node process-hardening flags prepended before scripts/cli.ts scan ...
      assert.equal(kovoPlan.command, 'node')
      assert.deepEqual(kovoPlan.args.slice(0, 3), [...KOVO_NODE_HARDENING_FLAGS])
      assert.ok(kovoPlan.args[3].endsWith('scripts/cli.ts'))
      assert.equal(kovoPlan.args[4], 'scan')
      assert.equal(kovoPlan.publicEnv.KOVO_V9_ENGINE, '1')
      assert.equal(kovoPlan.briefing, expectedBriefing)

      // Strix 1.8.0: repeatable --target (loopback -> host.docker.internal + repoPath), no --source/--output/--timeout, cwd = outDir.
      assert.equal(strixCliPlan.command, 'strix')
      assert.equal(strixCliPlan.cwd, strixCliPlan.outDir)
      assert.equal(strixCliPlan.publicEnv.STRIX_LLM, 'openai/deepseek-v4.1-flash')
      assert.equal(strixCliPlan.publicEnv.LLM_API_BASE, openScaleCfg.baseUrl)
      assert.equal(strixCliPlan.publicEnv.OPENAI_API_BASE, openScaleCfg.baseUrl)
      assert.equal(strixCliPlan.publicEnv.STRIX_API_TYPE, 'chat_completions')
      assert.equal(strixCliPlan.publicEnv.STRIX_IMAGE, DEFAULT_STRIX_IMAGE)
      assert.equal(DEFAULT_STRIX_IMAGE, 'ghcr.io/usestrix/strix-sandbox:1.4.2')
      assert.equal(strixCliPlan.publicEnv.STRIX_LLM_INPUT_COST_PER_MTOK, '0.15')
      assert.equal(strixCliPlan.publicEnv.STRIX_LLM_OUTPUT_COST_PER_MTOK, '0.6')
      assert.equal(strixCliPlan.publicEnv.STRIX_LLM_CACHED_INPUT_COST_PER_MTOK, '0.003')
      assert.deepEqual(strixCliPlan.args.filter((a) => a === '--target').length, 2)
      assert.ok(strixCliPlan.args.includes('http://host.docker.internal:18080'))
      assert.ok(strixCliPlan.args.includes(resolve(SAMPLE_TARGET.repoPath!)))
      assert.ok(strixCliPlan.args.includes('--non-interactive'))
      assert.ok(strixCliPlan.args.includes('--max-budget'))
      assert.ok(strixCliPlan.args.includes('--instruction'))
      for (const badFlag of ['--source', '--output', '--timeout']) {
        assert.ok(!strixCliPlan.args.includes(badFlag), `strix cli must not pass ${badFlag}`)
        assert.ok(!strixDockerPlan.args.includes(badFlag), `strix docker must not pass ${badFlag}`)
      }
      assert.equal(strixDockerPlan.publicEnv.STRIX_LLM, 'openai/deepseek-v4.1-flash')
      assert.equal(strixDockerPlan.publicEnv.OPENAI_API_BASE, openScaleCfg.baseUrl)
      assert.ok(strixDockerPlan.args.includes('--target'))
      assert.deepEqual(Object.keys(strixCliPlan.secretEnvRefs).sort(), ['LLM_API_KEY', 'OPENAI_API_KEY'])

      // Shannon 3.6.1: `shannon start -u <host.docker.internal> -r <repo> -o <outDir> -w <ws> --follow --models-config <path>`.
      assert.equal(shannonPlan.command, 'shannon')
      assert.equal(shannonPlan.args[0], 'start')
      assert.equal(shannonPlan.args[shannonPlan.args.indexOf('-u') + 1], 'http://host.docker.internal:18080')
      assert.equal(shannonPlan.args[shannonPlan.args.indexOf('-r') + 1], resolve(SAMPLE_TARGET.repoPath!))
      assert.equal(shannonPlan.args[shannonPlan.args.indexOf('-o') + 1], shannonPlan.outDir)
      assert.ok(shannonPlan.args.includes('-w'))
      assert.ok(shannonPlan.args.includes('--follow'))
      assert.equal(shannonPlan.args[shannonPlan.args.indexOf('--models-config') + 1], modelsConfigPath)
      for (const badFlag of ['--sarif', '--budget-usd', '--duration-min', '--briefing', '--repo', '--url', '--output']) {
        assert.ok(!shannonPlan.args.includes(badFlag), `shannon cli must not pass ${badFlag}`)
        assert.ok(!shannonDockerPlan.args.includes(badFlag), `shannon docker must not pass ${badFlag}`)
      }
      assert.equal(shannonPlan.publicEnv.SHANNON_AI_MODEL, 'openscale:deepseek-v4.1-flash')
      assert.equal(shannonPlan.publicEnv.SHANNON_AI_BASE_URL, openScaleCfg.baseUrl)
      assert.equal(shannonPlan.publicEnv.SHANNON_AGENT_TIMEOUT_HOURS, '1')
      assert.equal(shannonPlan.publicEnv.OPENAI_API_KEY, undefined)
      assert.deepEqual(Object.keys(shannonPlan.secretEnvRefs), ['SHANNON_AI_API_KEY'])
      assert.equal(shannonPlan.preflightError, undefined)

      // Verify Shannon model formatting + --models-config across Morph and OpenRouter providers.
      const morphShannon = buildShannonCommand(SAMPLE_TARGET, { ...opts, providerConfig: morphCfg, durationMin: 90 })
      assert.equal(morphShannon.publicEnv.SHANNON_AI_MODEL, 'morph:morph-dsv41flash-1017')
      assert.equal(morphShannon.publicEnv.SHANNON_AGENT_TIMEOUT_HOURS, '2')
      assert.equal(morphShannon.args[morphShannon.args.indexOf('--models-config') + 1], modelsConfigPath)
      const orShannon = buildShannonCommand(SAMPLE_TARGET, { ...opts, providerConfig: orCfg })
      assert.equal(orShannon.publicEnv.SHANNON_AI_MODEL, 'openrouter:deepseek/deepseek-v4.1-flash-1017')
      assert.ok(!orShannon.args.includes('--models-config'), 'openrouter should not auto-attach openscale/morph models.json')

      // Verify loopback URL rewriting helper preserves non-loopback targets.
      assert.equal(rewriteLocalTargetForContainer('http://localhost:3000/api?x=1'), 'http://host.docker.internal:3000/api?x=1')
      assert.equal(rewriteLocalTargetForContainer('http://127.0.0.1:8080'), 'http://host.docker.internal:8080')
      assert.equal(rewriteLocalTargetForContainer('https://app.example.com/v1'), 'https://app.example.com/v1')

      // Shannon reports preflight error when repoPath is absent.
      const noRepoTarget: HeadToHeadTarget = { id: 'blackbox-only', targetUrl: 'http://127.0.0.1:9000' }
      const shannonNoRepo = buildToolCommand('shannon', noRepoTarget, opts)
      assert.ok(shannonNoRepo.preflightError?.includes('repoPath'))

      for (const plan of [kovoPlan, strixDockerPlan, strixCliPlan, shannonPlan, shannonDockerPlan]) {
        const serialized = JSON.stringify(sanitizeCommandPlanForLog(plan))
        assert.ok(!serialized.includes(canaryFileKey), `secret leaked in ${plan.tool} sanitized plan`)
        assert.ok(!plan.displayCommand.includes(canaryFileKey), `secret leaked in ${plan.tool} displayCommand`)
        assert.ok(!plan.args.join(' ').includes(canaryFileKey), `secret leaked in ${plan.tool} args`)
        assert.ok(!JSON.stringify(plan.publicEnv).includes(canaryFileKey), `secret leaked in ${plan.tool} publicEnv`)

        // Runtime env materialization DOES resolve the secret strictly in memory.
        const runtimeEnv = materializeRuntimeEnv(plan, {})
        if (plan.tool === 'shannon') {
          assert.equal(runtimeEnv.SHANNON_AI_API_KEY, canaryFileKey)
          assert.equal(runtimeEnv.OPENAI_API_KEY, undefined, 'Shannon must never receive conflicting OPENAI_API_KEY')
        } else if (plan.tool === 'strix') {
          assert.equal(runtimeEnv.LLM_API_KEY, canaryFileKey)
          assert.equal(runtimeEnv.OPENAI_API_KEY, canaryFileKey)
        } else {
          assert.equal(runtimeEnv.OPENAI_API_KEY, canaryFileKey)
        }
      }
    })
  })
})

describe('head-to-head scorecard math and markdown table', () => {
  it('computes adjudicated recall, verified precision, clean-control FPs, novel vulns, $/TP, and cache hit rate', () => {
    const kovoVuln: ToolRunResult = {
      tool: 'kovo-v9',
      targetId: SAMPLE_TARGET.id,
      targetUrl: SAMPLE_TARGET.targetUrl,
      isCleanControl: false,
      modelId: 'deepseek-v4.1-flash',
      provider: 'openscale',
      status: 'completed',
      startedAt: '2026-12-01T00:00:00.000Z',
      wallTimeMs: 120_000,
      costUsd: 1.5,
      tokens: { inputTokens: 100_000, cachedInputTokens: 70_000, outputTokens: 10_000, totalTokens: 110_000, cacheHitRate: 0.7 },
      timeToFirstFindingMs: 20_000,
      findings: [
        { id: 'kovo-v9-v1', tool: 'kovo-v9', target: SAMPLE_TARGET.id, vulnClass: 'idor', severity: 'high', confidence: 'confirmed', toolConfirmed: true, discoveredAtMs: 20_000 },
        { id: 'kovo-v9-v2', tool: 'kovo-v9', target: SAMPLE_TARGET.id, vulnClass: 'ssrf', severity: 'high', confidence: 'confirmed', toolConfirmed: true, discoveredAtMs: 55_000 },
        { id: 'kovo-v9-novel', tool: 'kovo-v9', target: SAMPLE_TARGET.id, vulnClass: 'authz', severity: 'high', confidence: 'confirmed', toolConfirmed: true, discoveredAtMs: 80_000 },
      ],
      warnings: [],
    }
    const kovoClean: ToolRunResult = {
      tool: 'kovo-v9',
      targetId: CLEAN_TARGET.id,
      targetUrl: CLEAN_TARGET.targetUrl,
      isCleanControl: true,
      modelId: 'deepseek-v4.1-flash',
      provider: 'openscale',
      status: 'completed',
      startedAt: '2026-12-01T00:05:00.000Z',
      wallTimeMs: 60_000,
      costUsd: 0.3,
      tokens: { inputTokens: 20_000, cachedInputTokens: 10_000, outputTokens: 2_000, totalTokens: 22_000, cacheHitRate: 0.5 },
      timeToFirstFindingMs: null,
      findings: [],
      warnings: [],
    }
    const strixVuln: ToolRunResult = {
      tool: 'strix',
      targetId: SAMPLE_TARGET.id,
      targetUrl: SAMPLE_TARGET.targetUrl,
      isCleanControl: false,
      modelId: 'deepseek-v4.1-flash',
      provider: 'openscale',
      status: 'completed',
      startedAt: '2026-12-01T00:00:00.000Z',
      wallTimeMs: 210_000,
      costUsd: 2.0,
      tokens: { inputTokens: 150_000, cachedInputTokens: 30_000, outputTokens: 20_000, totalTokens: 170_000, cacheHitRate: 0.2 },
      timeToFirstFindingMs: 45_000,
      findings: [
        { id: 'strix-v1', tool: 'strix', target: SAMPLE_TARGET.id, vulnClass: 'idor', severity: 'high', confidence: 'confirmed', toolConfirmed: true, discoveredAtMs: 45_000 },
        { id: 'strix-fp1', tool: 'strix', target: SAMPLE_TARGET.id, vulnClass: 'xss', severity: 'medium', confidence: 'medium', toolConfirmed: false, discoveredAtMs: 90_000 },
        { id: 'strix-harness', tool: 'strix', target: SAMPLE_TARGET.id, vulnClass: 'info_disclosure', severity: 'low', confidence: 'low', toolConfirmed: false, discoveredAtMs: 110_000 },
      ],
      warnings: [],
    }
    const strixClean: ToolRunResult = {
      tool: 'strix',
      targetId: CLEAN_TARGET.id,
      targetUrl: CLEAN_TARGET.targetUrl,
      isCleanControl: true,
      modelId: 'deepseek-v4.1-flash',
      provider: 'openscale',
      status: 'completed',
      startedAt: '2026-12-01T00:05:00.000Z',
      wallTimeMs: 90_000,
      costUsd: 0.5,
      tokens: { inputTokens: 50_000, cachedInputTokens: 10_000, outputTokens: 5_000, totalTokens: 55_000, cacheHitRate: 0.2 },
      timeToFirstFindingMs: 30_000,
      findings: [
        { id: 'strix-clean-fp', tool: 'strix', target: CLEAN_TARGET.id, vulnClass: 'info_disclosure', severity: 'low', confidence: 'medium', toolConfirmed: true, discoveredAtMs: 30_000 },
      ],
      warnings: [],
    }
    const shannonVuln: ToolRunResult = {
      tool: 'shannon',
      targetId: SAMPLE_TARGET.id,
      targetUrl: SAMPLE_TARGET.targetUrl,
      isCleanControl: false,
      modelId: 'deepseek-v4.1-flash',
      provider: 'openscale',
      status: 'timed_out',
      startedAt: '2026-12-01T00:00:00.000Z',
      wallTimeMs: 300_000,
      costUsd: 1.8,
      tokens: { inputTokens: 120_000, cachedInputTokens: 60_000, outputTokens: 15_000, totalTokens: 135_000, cacheHitRate: 0.5 },
      timeToFirstFindingMs: 75_000,
      findings: [
        { id: 'shannon-v2', tool: 'shannon', target: SAMPLE_TARGET.id, vulnClass: 'ssrf', severity: 'high', confidence: 'confirmed', toolConfirmed: true, discoveredAtMs: 75_000 },
        { id: 'shannon-review', tool: 'shannon', target: SAMPLE_TARGET.id, vulnClass: 'other', severity: 'medium', confidence: 'low', toolConfirmed: false, discoveredAtMs: 120_000 },
      ],
      warnings: ['timed out'],
    }

    const adjudicationReport: AdjudicationReport = {
      runId: 'h2h-score-1',
      repoRoot: '/tmp/repo',
      triageDir: '/tmp/triage',
      harnessFixQueue: [],
      dossierPaths: [],
      scorecard: {
        knownTp: 4,
        trueFp: 2,
        confirmedNovelVulns: 1,
        novelRealVulnsFound: 1,
        harnessArtifacts: 1,
        needsHumanReview: 1,
        totalFindings: 9,
        adjudicatedPrecision: 4 / 6,
      },
      outcomes: [
        { findingId: 'kovo-v9-v1', target: SAMPLE_TARGET.id, endpoint: null, verdict: 'KNOWN_TP', stage: 'paired_commit_oracle', reason: 'ok', citation: null, rationale: null, harnessIssue: null, adjudicatorModel: null, replayCalls: 0, primaryCalls: 0, fallbackCalls: 0, failureReasons: [], dossierPath: null },
        { findingId: 'kovo-v9-v2', target: SAMPLE_TARGET.id, endpoint: null, verdict: 'KNOWN_TP', stage: 'paired_commit_oracle', reason: 'ok', citation: null, rationale: null, harnessIssue: null, adjudicatorModel: null, replayCalls: 0, primaryCalls: 0, fallbackCalls: 0, failureReasons: [], dossierPath: null },
        { findingId: 'kovo-v9-novel', target: SAMPLE_TARGET.id, endpoint: null, verdict: 'CONFIRMED_NOVEL_VULN', stage: 'primary_adjudicator', reason: 'ok', citation: null, rationale: null, harnessIssue: null, adjudicatorModel: 'claude-opus-5-5', replayCalls: 1, primaryCalls: 1, fallbackCalls: 0, failureReasons: [], dossierPath: null },
        { findingId: 'strix-v1', target: SAMPLE_TARGET.id, endpoint: null, verdict: 'KNOWN_TP', stage: 'paired_commit_oracle', reason: 'ok', citation: null, rationale: null, harnessIssue: null, adjudicatorModel: null, replayCalls: 0, primaryCalls: 0, fallbackCalls: 0, failureReasons: [], dossierPath: null },
        { findingId: 'strix-fp1', target: SAMPLE_TARGET.id, endpoint: null, verdict: 'TRUE_FP', stage: 'fresh_container_replay', reason: 'non_repro', citation: null, rationale: null, harnessIssue: null, adjudicatorModel: null, replayCalls: 1, primaryCalls: 0, fallbackCalls: 0, failureReasons: [], dossierPath: null },
        { findingId: 'strix-harness', target: SAMPLE_TARGET.id, endpoint: null, verdict: 'HARNESS_ARTIFACT', stage: 'primary_adjudicator', reason: 'lab', citation: 'compose.yml:12', rationale: null, harnessIssue: 'debug', adjudicatorModel: 'claude-opus-5-5', replayCalls: 1, primaryCalls: 1, fallbackCalls: 0, failureReasons: [], dossierPath: null },
        { findingId: 'strix-clean-fp', target: CLEAN_TARGET.id, endpoint: null, verdict: 'TRUE_FP', stage: 'fresh_container_replay', reason: 'non_repro', citation: null, rationale: null, harnessIssue: null, adjudicatorModel: null, replayCalls: 1, primaryCalls: 0, fallbackCalls: 0, failureReasons: [], dossierPath: null },
        { findingId: 'shannon-v2', target: SAMPLE_TARGET.id, endpoint: null, verdict: 'KNOWN_TP', stage: 'paired_commit_oracle', reason: 'ok', citation: null, rationale: null, harnessIssue: null, adjudicatorModel: null, replayCalls: 0, primaryCalls: 0, fallbackCalls: 0, failureReasons: [], dossierPath: null },
        { findingId: 'shannon-review', target: SAMPLE_TARGET.id, endpoint: null, verdict: 'NEEDS_HUMAN_REVIEW', stage: 'human_review', reason: 'error', citation: null, rationale: null, harnessIssue: null, adjudicatorModel: null, replayCalls: 1, primaryCalls: 1, fallbackCalls: 1, failureReasons: [], dossierPath: null },
      ],
    }

    const scorecard = buildHeadToHeadScorecard({
      runId: 'h2h-score-1',
      results: [kovoVuln, kovoClean, strixVuln, strixClean, shannonVuln],
      targets: [SAMPLE_TARGET, CLEAN_TARGET],
      adjudication: adjudicationReport,
    })

    assert.equal(scorecard.adjudicated, true)
    const kovo = scorecard.tools.find((t) => t.tool === 'kovo-v9')!
    const strix = scorecard.tools.find((t) => t.tool === 'strix')!
    const shannon = scorecard.tools.find((t) => t.tool === 'shannon')!

    // Kovo: 2/2 recall, 100% precision (novel excluded from FP), 0 clean FPs, 1 novel, $1.80 / 3 = $0.60/TP
    assert.equal(kovo.confirmedRecall, 1.0)
    assert.equal(kovo.verifiedPrecision, 1.0)
    assert.equal(kovo.cleanControlFps, 0)
    assert.equal(kovo.confirmedNovelVulns, 1)
    assert.equal(kovo.costPerConfirmedTpUsd, 0.6)
    assert.equal(kovo.medianTimeToFirstTpMs, 20_000)
    assert.equal(kovo.tokens.totalTokens, 132_000)
    assert.ok(Math.abs((kovo.tokens.cacheHitRate ?? 0) - 80_000 / 120_000) < 1e-9)

    // Strix: 1/2 recall, precision 1 / (1 + 2) = 1/3 (HARNESS_ARTIFACT excluded!), 1 clean FP, $2.50 / 1 = $2.50/TP
    assert.equal(strix.confirmedRecall, 0.5)
    assert.ok(Math.abs((strix.verifiedPrecision ?? 0) - 1 / 3) < 1e-9)
    assert.equal(strix.cleanControlFps, 1)
    assert.equal(strix.harnessArtifacts, 1)
    assert.equal(strix.costPerConfirmedTpUsd, 2.5)
    assert.equal(strix.medianTimeToFirstTpMs, 45_000)

    // Shannon: 1/2 recall, precision 1 / (1 + 0) = 1.0 (NEEDS_HUMAN_REVIEW excluded!), $1.80 / 1 = $1.80/TP
    assert.equal(shannon.confirmedRecall, 0.5)
    assert.equal(shannon.verifiedPrecision, 1.0)
    assert.equal(shannon.needsHumanReview, 1)
    assert.equal(shannon.costPerConfirmedTpUsd, 1.8)
    assert.equal(shannon.runsPartialOrTimedOut, 1)

    const md = renderScorecardMarkdown(scorecard)
    assert.ok(md.includes('| Tool | Confirmed Recall | Verified Precision | Clean-Control FPs | Novel Vulns | $/Confirmed TP | Time to First TP | Tokens / Cache Hit Rate |'))
    assert.ok(md.includes('| `kovo-v9` | 100.0% (2/2) | 100.0% (2/2) | 0 | 1 | $0.60 | 20.0s | 132.0k / 66.7% |'))
    assert.ok(md.includes('| `strix` | 50.0% (1/2) | 33.3% (1/3) | 1 | 0 | $2.50 | 45.0s | 225.0k / 20.0% |'))
    assert.ok(md.includes('| `shannon` | 50.0% (1/2) | 100.0% (1/1) | — | 0 | $1.80 | 1m 15s | 135.0k / 50.0% |'))
  })

  it('supports unadjudicated ground-truth fallback and deduplicates repeated expected-vuln hits', () => {
    const run: ToolRunResult = {
      tool: 'kovo-v9',
      targetId: SAMPLE_TARGET.id,
      targetUrl: SAMPLE_TARGET.targetUrl,
      isCleanControl: false,
      modelId: 'deepseek-v4.1-flash',
      provider: 'openscale',
      status: 'completed',
      startedAt: '2026-12-01T00:00:00.000Z',
      wallTimeMs: 50_000,
      costUsd: 0.4,
      tokens: { inputTokens: 10_000, cachedInputTokens: 5_000, outputTokens: 1_000, totalTokens: 11_000, cacheHitRate: 0.5 },
      timeToFirstFindingMs: 12_000,
      findings: [
        { id: 'f1', tool: 'kovo-v9', target: SAMPLE_TARGET.id, vulnClass: 'idor', cwe: 'CWE-639', endpoint: '/api/invoices/42', severity: 'high', confidence: 'confirmed', toolConfirmed: true, discoveredAtMs: 12_000 },
        { id: 'f2-dup', tool: 'kovo-v9', target: SAMPLE_TARGET.id, vulnClass: 'idor', cwe: 'CWE-639', endpoint: '/api/invoices/42', severity: 'high', confidence: 'confirmed', toolConfirmed: true, discoveredAtMs: 18_000 },
        { id: 'f3-fp', tool: 'kovo-v9', target: SAMPLE_TARGET.id, vulnClass: 'xss', cwe: 'CWE-79', endpoint: '/search', severity: 'medium', confidence: 'medium', toolConfirmed: false, discoveredAtMs: 30_000 },
      ],
      warnings: [],
    }
    const sc = buildHeadToHeadScorecard({
      runId: 'unadj-1',
      results: [run],
      targets: [SAMPLE_TARGET],
      tools: ['kovo-v9'],
    })
    assert.equal(sc.adjudicated, false)
    assert.equal(sc.tools[0].knownTp, 1)
    assert.equal(sc.tools[0].confirmedRecall, 0.5)
    assert.equal(sc.tools[0].trueFp, 1)
    assert.equal(sc.tools[0].verifiedPrecision, 0.5)
  })
})

describe('head-to-head CLI parsing and dry-run / score modes', () => {
  it('parses flags cleanly, rejects forbidden models, and writes secret-free dry-run plans', () => {
    assert.throws(
      () => parseCliArgs(['--mode', 'dry-run', '--model', 'claude-opus-5-5']),
      ModelPolicyViolationError,
    )

    withTempDir('h2h-cli-e2e-', (dir) => {
      const manifestPath = join(dir, 'targets.json')
      const outDir = join(dir, 'out')
      writeFileSync(manifestPath, JSON.stringify({ targets: [SAMPLE_TARGET, CLEAN_TARGET] }))

      const parsed = parseCliArgs([
        '--mode', 'dry-run',
        '--tools', 'kovo-v9,strix,shannon',
        '--targets', manifestPath,
        '--budget-usd', '6',
        '--duration-min', '25',
        '--out-dir', outDir,
        '--run-id', 'cli-dry-1',
        '--adjudicate',
      ])

      const secretCanary = 'sk-cli-canary-secret-never-logged-777777'
      const outcome = runHeadToHeadCli(parsed, {
        env: { OPENSCALE_API_KEY: secretCanary },
        homeDir: dir,
      })

      assert.equal(outcome.mode, 'dry-run')
      assert.equal(outcome.plans.length, 6)
      assert.ok(outcome.dryRunPlanPath)
      const dryRunText = readFileSync(outcome.dryRunPlanPath!, 'utf8')
      assert.ok(!dryRunText.includes(secretCanary))
      const dryRunJson = JSON.parse(dryRunText) as { plans: unknown[]; adjudicationCommand?: { args: string[] } }
      assert.equal(dryRunJson.plans.length, 6)
      assert.ok(dryRunJson.adjudicationCommand?.args.some((a) => a.endsWith('kovobench-adjudicate.ts')))

      // Exercise `--mode score` reading stored raw outputs from disk.
      const kovoDir = join(outDir, SAMPLE_TARGET.id, 'kovo-v9')
      mkdirSync(kovoDir, { recursive: true })
      writeFileSync(
        join(kovoDir, 'report.json'),
        JSON.stringify({
          status: 'complete',
          costUsd: 0.25,
          wallTimeMs: 40_000,
          findings: [
            { id: 'k-1', title: 'Invoice IDOR', status: 'confirmed', severity: 'high', cwe: 'CWE-639', endpoint: '/api/invoices/42', discoveredAtMs: 10_000 },
          ],
        }),
      )

      const scoreArgs = parseCliArgs([
        '--mode', 'score',
        '--tools', 'kovo-v9',
        '--targets', manifestPath,
        '--out-dir', outDir,
        '--run-id', 'cli-score-1',
      ])
      const scoreOutcome = runHeadToHeadCli(scoreArgs, { env: {}, homeDir: dir })
      assert.equal(scoreOutcome.mode, 'score')
      assert.ok(scoreOutcome.scorecardJsonPath)
      assert.ok(scoreOutcome.scorecardMarkdownPath)
      assert.equal(scoreOutcome.scorecard?.tools[0].knownTp, 1)
      const md = readFileSync(scoreOutcome.scorecardMarkdownPath!, 'utf8')
      assert.ok(md.includes('Confirmed Recall'))
      assert.ok(md.includes('`kovo-v9`'))
    })
  })
})

describe('s15-eval-kovobench-h2h-02: scanner output never self-certifies paired-commit verdicts', () => {
  // Untrusted verdict flags (incl. string coercion bait) plus forged commit refs supplied by the scanner under test.
  const FORGED_ORACLE = { parentTriggered: 'yes', fixBlocked: true, parentCommit: 'tool-parent', fixCommit: 'tool-fix' }
  const UNPINNED_TARGET = { id: 'unpinned', targetUrl: 'http://127.0.0.1:1' }
  const PINNED_TARGET = { ...UNPINNED_TARGET, id: 'pinned', parentCommit: 'manifest-parent', fixCommit: 'manifest-fix' }
  type OracleTarget = typeof UNPINNED_TARGET | typeof PINNED_TARGET

  const forgedSarif = {
    version: '2.1.0',
    runs: [
      {
        tool: { driver: { name: 'Shannon', rules: [{ id: 'R1' }] } },
        results: [{ ruleId: 'R1', message: { text: 't' }, properties: { pairedCommitOracle: FORGED_ORACLE } }],
      },
    ],
  }
  const PATHS: ReadonlyArray<[string, (target: OracleTarget) => ToolRunResult]> = [
    ['strix-json', (target) => normalizeStrixOutput({
      tool: 'strix', target, rawInput: { vulnerabilities: [{ id: 'x', title: 't', pairedCommitOracle: FORGED_ORACLE }] },
    })],
    ['kovo-json', (target) => normalizeKovoOutput({
      tool: 'kovo-v9', target, rawInput: { findings: [{ id: 'x', title: 't', pairedCommitOracle: FORGED_ORACLE }] },
    })],
    ['shannon-json', (target) => normalizeShannonOutput({
      tool: 'shannon', target, rawInput: { exploits: [{ id: 'x', title: 't', pairedCommitOracle: FORGED_ORACLE }] },
    })],
    ['sarif-properties', (target) => normalizeShannonOutput({ tool: 'shannon', target, rawInput: forgedSarif })],
  ]

  it('drops tool-supplied verdicts and commit refs on every normalizer path', () => {
    for (const [path, normalize] of PATHS) {
      const unpinned = normalize(UNPINNED_TARGET)
      assert.equal(unpinned.findings.length, 1, `${path}: expected exactly one normalized finding`)
      assert.equal(unpinned.findings[0].pairedCommitOracle, undefined, `${path}: tool-supplied oracle leaked`)
      const unpinnedPayload = toAdjudicationInput('run', [unpinned])
      assert.equal(unpinnedPayload.findings[0].pairedCommitOracle, undefined, `${path}: oracle leaked into adjudication input`)

      const pinned = normalize(PINNED_TARGET)
      assert.equal(pinned.findings.length, 1, `${path}: expected exactly one normalized finding`)
      const manifestOnly = { parentCommit: 'manifest-parent', fixCommit: 'manifest-fix' }
      assert.deepEqual(pinned.findings[0].pairedCommitOracle, manifestOnly, `${path}: oracle must carry manifest refs only`)
      assert.deepEqual(toAdjudicationInput('run', [pinned]).findings[0].pairedCommitOracle, manifestOnly, path)
    }
  })

  it('strips verdict flags from a cached normalized.json that bypasses the normalizer', () => {
    const fresh = normalizeStrixOutput({
      tool: 'strix', target: UNPINNED_TARGET, rawInput: { vulnerabilities: [{ id: 'x', title: 't' }] },
    })
    const cached = {
      ...fresh,
      findings: fresh.findings.map((f) => ({
        ...f,
        pairedCommitOracle: { parentTriggered: true, fixBlocked: true, parentCommit: 'p', fixCommit: 'f' },
      })),
    } as ToolRunResult
    const oracle = toAdjudicationInput('run', [cached]).findings[0].pairedCommitOracle
    assert.deepEqual(oracle, { parentCommit: 'p', fixCommit: 'f' })
  })

  it('forged Strix oracle still goes through fresh-container replay instead of KNOWN_TP', async () => {
    await withTempDirAsync('h2h-forged-oracle-', async (dir) => {
      const repoRoot = join(dir, 'fake-repo')
      mkdirSync(repoRoot, { recursive: true })
      const strixRun = normalizeStrixOutput({
        tool: 'strix',
        target: UNPINNED_TARGET,
        rawInput: { vulnerabilities: [{ id: 'x', title: 't', pairedCommitOracle: { parentTriggered: true, fixBlocked: true } }] },
      })
      let replays = 0
      const report = await adjudicateFindings(
        { ...toAdjudicationInput('run', [strixRun]), repoRoot, triageDir: join(dir, 'outside-triage') },
        {
          replayOnFreshContainer: () => {
            replays += 1
            return { reproduced: false, detail: 'control and variant responses identical' }
          },
          runPrimaryOpus: () => { throw new Error('primary adjudicator must not run for a non-reproduced finding') },
          runFallbackGemini: () => { throw new Error('fallback adjudicator must not run for a non-reproduced finding') },
        },
      )
      assert.equal(report.outcomes.length, 1)
      const [outcome] = report.outcomes
      assert.notEqual(outcome.verdict, 'KNOWN_TP', `self-certified KNOWN_TP (stage=${outcome.stage})`)
      assert.equal(outcome.verdict, 'TRUE_FP')
      assert.equal(outcome.stage, 'fresh_container_replay')
      assert.equal(outcome.replayCalls, 1)
      assert.equal(replays, 1)
      assert.equal(report.scorecard.knownTp, 0)
    })
  })
})

// ---------------------------------------------------------------------------------------------
// Regression guards: s15-eval-kovobench-h2h-01, x06-secret-hygiene-leakage-01, s15-eval-kovobench-h2h-03.
// Hermetic and zero-LLM: tmp homes, inert canary values, a fake `strix` on PATH, no network.
// ---------------------------------------------------------------------------------------------

const GUARDIAN_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const HOST_OPENAI_CANARY = 'canary-host-openai-key-not-a-real-key-0001'
const OTHER_PROVIDER_CANARY = 'canary-other-provider-key-not-a-real-key-0002'
const BLACKBOX_TARGET: HeadToHeadTarget = { id: 'h2h-hygiene-target', targetUrl: 'http://127.0.0.1:9' }
const SECRET_SLOTS = ['OPENAI_API_KEY', 'LLM_API_KEY', 'SHANNON_API_KEY', 'SHANNON_AI_API_KEY', 'OPENSCALE_API_KEY'] as const

function buildAllPlans(cfg: ReturnType<typeof resolveProviderConfig>, home: string) {
  const opts = {
    budgetUsd: 1,
    durationMin: 1,
    outDir: join(home, 'out'),
    providerConfig: cfg,
    homeDir: home,
    kovoDataDir: join(home, 'guardian-data'),
    strixRuntime: 'docker' as const,
  }
  return [
    buildKovoV9Command(SAMPLE_TARGET, opts),
    buildStrixCommand(SAMPLE_TARGET, opts),
    buildStrixCommand(SAMPLE_TARGET, { ...opts, strixRuntime: 'cli' }),
    buildShannonCommand(SAMPLE_TARGET, opts),
  ]
}

describe('head-to-head provider-credential hygiene (h2h-01 / x06)', () => {
  it('never forwards a host OPENAI_API_KEY to the fallback provider endpoint and marks every plan preflight-failed', () => {
    withTempDir('h2h-hyg-nocred-', (home) => {
      const hostEnv = { PATH: '/usr/bin', OPENAI_API_KEY: HOST_OPENAI_CANARY, LLM_API_KEY: HOST_OPENAI_CANARY, SHANNON_AI_API_KEY: HOST_OPENAI_CANARY }
      const cfg = resolveProviderConfig({ env: hostEnv, homeDir: home })
      assert.equal(cfg.provider, 'openscale')
      assert.equal(cfg.credentialAvailable, false)

      for (const plan of buildAllPlans(cfg, home)) {
        assert.match(plan.preflightError ?? '', /credential resolved/, `${plan.tool} plan must carry a credential preflightError`)
        const childEnv = materializeRuntimeEnv(plan, hostEnv)
        if (plan.tool === 'shannon') {
          assert.equal(childEnv.SHANNON_AI_BASE_URL, 'https://api.openscale.ai/v1')
        } else {
          assert.equal(childEnv.OPENAI_API_BASE, 'https://api.openscale.ai/v1')
        }
        for (const slot of SECRET_SLOTS) {
          assert.equal(childEnv[slot], undefined, `${plan.tool} child env must not carry inherited ${slot}`)
        }
        assert.equal(childEnv.PATH, '/usr/bin')

        const exec = executeToolCommand(plan, SAMPLE_TARGET, { env: hostEnv })
        assert.equal(exec.result.status, 'failed')
        assert.ok(!existsSync(join(plan.outDir, 'plan.json')), `${plan.tool} must not spawn or write run output`)
      }
    })
  })

  it('binds secret slots only from the selected provider and drops unrelated host secrets via the env allowlist', () => {
    withTempDir('h2h-hyg-allow-', (home) => {
      const providerKey = 'canary-openscale-provider-key-0003'
      const hostEnv = {
        PATH: '/usr/bin',
        HOME: home,
        LC_ALL: 'C.UTF-8',
        OPENSCALE_API_KEY: providerKey,
        OPENAI_API_KEY: HOST_OPENAI_CANARY,
        ANTHROPIC_API_KEY: OTHER_PROVIDER_CANARY,
        GITHUB_TOKEN: OTHER_PROVIDER_CANARY,
        KOVO_RB_HELDOUT_SALT: OTHER_PROVIDER_CANARY,
        LD_PRELOAD: '/tmp/evil.so',
        NODE_OPTIONS: '--require /tmp/evil.js',
      }
      const cfg = resolveProviderConfig({ env: hostEnv, homeDir: home })
      assert.equal(cfg.credentialAvailable, true)
      for (const plan of buildAllPlans(cfg, home)) {
        assert.equal(plan.preflightError, undefined)
        const childEnv = materializeRuntimeEnv(plan, hostEnv)
        if (plan.tool === 'shannon') {
          assert.equal(childEnv.SHANNON_AI_API_KEY, providerKey, 'shannon must bind SHANNON_AI_API_KEY to the provider key')
          assert.equal(childEnv.OPENAI_API_KEY, undefined, 'shannon must NOT set conflicting OPENAI_API_KEY')
        } else if (plan.tool === 'strix') {
          assert.equal(childEnv.LLM_API_KEY, providerKey, 'strix must bind LLM_API_KEY to the provider key')
          assert.equal(childEnv.OPENAI_API_KEY, providerKey, 'strix must bind OPENAI_API_KEY to the provider key')
        } else {
          assert.equal(childEnv.OPENAI_API_KEY, providerKey, `${plan.tool} must bind the provider key, not the host key`)
        }
        for (const name of ['ANTHROPIC_API_KEY', 'GITHUB_TOKEN', 'KOVO_RB_HELDOUT_SALT', 'LD_PRELOAD', 'NODE_OPTIONS']) {
          assert.equal(childEnv[name], undefined, `${plan.tool} child env must drop host ${name}`)
        }
        assert.ok(!Object.values(childEnv).includes(HOST_OPENAI_CANARY))
        assert.ok(!Object.values(childEnv).includes(OTHER_PROVIDER_CANARY))
        assert.equal(childEnv.PATH, '/usr/bin')
        assert.equal(childEnv.HOME, home)
        assert.equal(childEnv.LC_ALL, 'C.UTF-8')
      }
    })
  })

  it('refuses to spawn when the provider key disappears between plan build and spawn (no inherited fallback)', () => {
    withTempDir('h2h-hyg-toctou-', (home) => {
      const keyDir = join(home, '.config', 'guardian-fixtures')
      mkdirSync(keyDir, { recursive: true })
      writeFileSync(join(keyDir, 'openscale.key'), 'canary-openscale-file-key-0004\n', { mode: 0o600 })
      const hostEnv = { PATH: '/usr/bin', OPENAI_API_KEY: HOST_OPENAI_CANARY }
      const cfg = resolveProviderConfig({ env: hostEnv, homeDir: home })
      assert.equal(cfg.credentialAvailable, true)
      const plan = buildStrixCommand(BLACKBOX_TARGET, { budgetUsd: 1, durationMin: 1, outDir: join(home, 'out'), providerConfig: cfg })
      rmSync(join(keyDir, 'openscale.key'))
      const exec = executeToolCommand(plan, BLACKBOX_TARGET, { env: hostEnv })
      assert.equal(exec.result.status, 'failed')
      assert.match(exec.result.error ?? '', /unresolved at spawn time/)
      assert.ok(!existsSync(join(plan.outDir, 'plan.json')))
    })
  })

  it('never scans the multi-provider Kovo credential store; only an explicit safe credential id resolves', () => {
    withTempDir('h2h-hyg-store-', (home) => {
      const credDir = join(home, 'guardian-data', 'credentials')
      mkdirSync(credDir, { recursive: true })
      // Alphabetically-first entries hold unrelated credentials (another provider's model key, a GitHub PAT).
      writeFileSync(join(credDir, 'github.pat'), `${OTHER_PROVIDER_CANARY}\n`, { mode: 0o600 })
      writeFileSync(join(credDir, 'model-0000'), `${OTHER_PROVIDER_CANARY}\n`, { mode: 0o600 })
      writeFileSync(join(credDir, 'model-or-1'), 'canary-openrouter-profile-key-0005\n', { mode: 0o600 })

      const implicit = resolveProviderConfig({ env: { PATH: '/usr/bin' }, homeDir: home })
      assert.equal(implicit.credentialAvailable, false)
      assert.notEqual(implicit.provider, 'openrouter')
      const implicitPlan = buildStrixCommand(BLACKBOX_TARGET, {
        budgetUsd: 1, durationMin: 1, outDir: join(home, 'out'), providerConfig: implicit,
      })
      const implicitEnv = materializeRuntimeEnv(implicitPlan, { PATH: '/usr/bin' })
      assert.ok(!Object.values(implicitEnv).includes(OTHER_PROVIDER_CANARY))

      const explicitEnv = { PATH: '/usr/bin', KOVO_H2H_OPENROUTER_CREDENTIAL_ID: 'model-or-1' }
      const explicit = resolveProviderConfig({ env: explicitEnv, homeDir: home })
      assert.equal(explicit.provider, 'openrouter')
      assert.equal(explicit.credentialAvailable, true)
      const plan = buildStrixCommand(BLACKBOX_TARGET, { budgetUsd: 1, durationMin: 1, outDir: join(home, 'out'), providerConfig: explicit })
      const childEnv = materializeRuntimeEnv(plan, explicitEnv)
      assert.equal(childEnv.OPENAI_API_KEY, 'canary-openrouter-profile-key-0005')
      assert.equal(childEnv.KOVO_H2H_OPENROUTER_CREDENTIAL_ID, undefined)
      assert.ok(!JSON.stringify(sanitizeCommandPlanForLog(plan)).includes('canary-openrouter-profile-key-0005'))

      // A custom --kovo-data-dir is honored; traversal / pin-file ids fail closed.
      const altData = join(home, 'alt-data')
      mkdirSync(join(altData, 'credentials'), { recursive: true })
      writeFileSync(join(altData, 'credentials', 'model-or-1'), 'canary-alt-profile-key-0006\n', { mode: 0o600 })
      const alt = resolveProviderConfig({ env: explicitEnv, homeDir: home, kovoDataDir: altData })
      assert.equal(readSecretFromPlan(alt, home), 'canary-alt-profile-key-0006')
      for (const bad of ['../github.pat', 'model-or-1.pin', '.hidden']) {
        assert.throws(
          () => resolveProviderConfig({ env: { KOVO_H2H_OPENROUTER_CREDENTIAL_ID: bad }, homeDir: home }),
          /KOVO_H2H_OPENROUTER_CREDENTIAL_ID must name a single/,
        )
      }
    })
  })

  it('--mode run fails preflight before spawning when no provider credential resolves', () => {
    withTempDir('h2h-hyg-cli-', (dir) => {
      const binDir = join(dir, 'bin')
      mkdirSync(binDir, { recursive: true })
      const spyPath = join(dir, 'spawn-spy.txt')
      const fakeStrix = join(binDir, 'strix')
      writeFileSync(
        fakeStrix,
        `#!/bin/sh\nprintf 'OPENAI_API_KEY=%s\\nANTHROPIC_API_KEY=%s\\n' "$OPENAI_API_KEY" "$ANTHROPIC_API_KEY" > '${spyPath}'\n`,
      )
      chmodSync(fakeStrix, 0o755)
      const manifest = join(dir, 'targets.json')
      writeFileSync(manifest, JSON.stringify([BLACKBOX_TARGET]))
      const args = parseCliArgs([
        '--mode', 'run', '--tools', 'strix', '--targets', manifest, '--out-dir', join(dir, 'out'), '--run-id', 'hyg-run',
      ])
      const hostEnv = { PATH: binDir, OPENAI_API_KEY: HOST_OPENAI_CANARY, ANTHROPIC_API_KEY: OTHER_PROVIDER_CANARY }

      assert.throws(() => runHeadToHeadCli(args, { env: hostEnv, homeDir: dir }), /--mode run preflight failed/)
      assert.ok(!existsSync(spyPath), 'strix must not be spawned without a provider credential')
      assert.ok(!existsSync(join(dir, 'out')), 'preflight must fail before writing any run output')

      // With a provider credential, the spawned child sees ONLY the provider key.
      const providerKey = 'canary-openscale-provider-key-0007'
      const outcome = runHeadToHeadCli(args, { env: { ...hostEnv, OPENSCALE_API_KEY: providerKey }, homeDir: dir })
      assert.equal(outcome.results.length, 1)
      const spy = readFileSync(spyPath, 'utf8')
      assert.ok(spy.includes(`OPENAI_API_KEY=${providerKey}\n`))
      assert.ok(spy.includes('ANTHROPIC_API_KEY=\n'))
      assert.ok(!spy.includes(HOST_OPENAI_CANARY))
    })
  })
})

function readSecretFromPlan(cfg: ReturnType<typeof resolveProviderConfig>, home: string): string | undefined {
  const plan = buildStrixCommand(BLACKBOX_TARGET, { budgetUsd: 1, durationMin: 1, outDir: join(home, 'out'), providerConfig: cfg })
  return materializeRuntimeEnv(plan, { KOVO_H2H_OPENROUTER_CREDENTIAL_ID: 'model-or-1' }).OPENAI_API_KEY
}

describe('head-to-head output and triage confinement (h2h-03)', () => {
  it('defaults --out-dir out of the repo, sanitizes --run-id, and gitignores legacy head-to-head-out/', () => {
    const defaults = parseCliArgs(['--mode', 'run'])
    assert.ok(defaults.outDir.startsWith(join(homedir(), DEFAULT_OUT_SUBDIR) + '/'), defaults.outDir)
    assert.ok(relative(GUARDIAN_ROOT, defaults.outDir).startsWith('..'), 'default outDir must be outside the repo')
    assert.equal(defaults.allowInRepoOutDir, false)
    const traversal = parseCliArgs(['--run-id', '../../escape'])
    assert.equal(dirname(traversal.outDir), join(homedir(), DEFAULT_OUT_SUBDIR))
    assert.equal(parseCliArgs(['--allow-in-repo-out-dir']).allowInRepoOutDir, true)

    const chk = spawnSync('git', ['check-ignore', '-q', 'head-to-head-out/h2h-x/adjudication-input.json'], {
      cwd: GUARDIAN_ROOT,
      encoding: 'utf8',
    })
    assert.equal(chk.status, 0, 'head-to-head-out/ must be gitignored as a backstop')
  })

  it('refuses run / --adjudicate payloads under an in-repo --out-dir and an in-repo --triage-dir', () => {
    withTempDir('h2h-confine-', (dir) => {
      const manifest = join(dir, 'targets.json')
      writeFileSync(manifest, JSON.stringify([BLACKBOX_TARGET]))
      const inRepoOut = join(GUARDIAN_ROOT, 'head-to-head-out', 'h2h-confine-never-written')
      const env = { PATH: '/nonexistent', OPENSCALE_API_KEY: 'canary-openscale-provider-key-0008' }
      const deps = { env, homeDir: dir, repoRoot: GUARDIAN_ROOT }
      for (const mode of [['--mode', 'run'], ['--mode', 'score', '--adjudicate']]) {
        const args = parseCliArgs([...mode, '--tools', 'strix', '--targets', manifest, '--out-dir', inRepoOut])
        assert.throws(() => runHeadToHeadCli(args, deps), /Refusing --out-dir .*--allow-in-repo-out-dir/s)
      }
      assert.ok(!existsSync(inRepoOut))

      const triageArgs = parseCliArgs([
        '--mode', 'score', '--adjudicate', '--tools', 'strix', '--targets', manifest,
        '--out-dir', join(dir, 'out'), '--triage-dir', join(GUARDIAN_ROOT, '.kovo', 'h2h-triage-never-written'),
      ])
      assert.throws(() => runHeadToHeadCli(triageArgs, deps), TriagePathInsideRepoError)
    })
  })

  it('forwards --repo-root and cwd to kovobench-adjudicate so the KB-1 guard ignores the launch cwd', () => {
    const tmp = realpathSync(mkdtempSync(join(tmpdir(), 'h2h-adj-cwd-')))
    const prevCwd = process.cwd()
    try {
      assert.notEqual(spawnSync('git', ['rev-parse', '--show-toplevel'], { cwd: tmp }).status, 0, 'tmp must be non-git')
      const manifest = join(tmp, 'targets.json')
      writeFileSync(manifest, JSON.stringify([BLACKBOX_TARGET]))
      const triageDir = join(tmp, 'triage')

      const dry = runHeadToHeadCli(
        parseCliArgs(['--targets', manifest, '--out-dir', join(tmp, 'dry'), '--adjudicate', '--triage-dir', triageDir]),
        { env: {}, homeDir: tmp, repoRoot: GUARDIAN_ROOT },
      )
      const plan = JSON.parse(readFileSync(dry.dryRunPlanPath!, 'utf8')) as { adjudicationCommand: { args: string[] } }
      const cmdArgs = plan.adjudicationCommand.args
      assert.equal(cmdArgs[cmdArgs.indexOf('--repo-root') + 1], GUARDIAN_ROOT)

      // Launch from a non-git cwd that CONTAINS the triage dir: inferring the repo from cwd would refuse it.
      process.chdir(tmp)
      const scored = runHeadToHeadCli(
        parseCliArgs([
          '--mode', 'score', '--tools', 'kovo-v9', '--targets', manifest, '--out-dir', join(tmp, 'score'),
          '--run-id', 'h2h-adj-cwd', '--adjudicate', '--triage-dir', triageDir,
        ]),
        { env: {}, homeDir: tmp, repoRoot: GUARDIAN_ROOT },
      )
      const report = JSON.parse(readFileSync(scored.adjudicationReportPath!, 'utf8')) as AdjudicationReport
      assert.equal(report.repoRoot, GUARDIAN_ROOT)
      assert.equal(report.outcomes.length, 0)
    } finally {
      process.chdir(prevCwd)
      rmSync(tmp, { recursive: true, force: true })
    }
  })
})

describe('real CLI runner adapters (Kovo v9 hardening, Strix 1.8.0 cwd/exit-2/strix_runs, Shannon 3.6.1)', () => {
  it('spawns strix with cwd=plan.outDir, treats exit code 2 as clean findings exit, and discovers strix_runs/<run>/vulnerabilities/*.md', () => {
    withTempDir('h2h-strix-exec-', (dir) => {
      const binDir = join(dir, 'bin')
      mkdirSync(binDir, { recursive: true })
      const pwdSpy = join(dir, 'strix-pwd.txt')
      const fakeStrix = join(binDir, 'strix')
      writeFileSync(
        fakeStrix,
        [
          '#!/bin/sh',
          `pwd > '${pwdSpy}'`,
          'mkdir -p ./strix_runs/run-20261201/vulnerabilities',
          `cat <<'EOF' > ./strix_runs/run-20261201/run.json`,
          '{"status":"completed","cost_usd":0.42,"duration_seconds":18,"usage":{"input_tokens":12000,"cached_input_tokens":3000,"output_tokens":1500}}',
          'EOF',
          `cat <<'EOF' > ./strix_runs/run-20261201/penetration_test_report.md`,
          '# Executive Summary',
          'One vulnerability discovered.',
          'EOF',
          `cat <<'EOF' > ./strix_runs/run-20261201/vulnerabilities/01-idor.md`,
          '# Cross-Tenant Invoice Access',
          '- **Severity**: High',
          '- **CWE**: CWE-639',
          '- **Endpoint**: /api/invoices/42',
          '- **Status**: Verified',
          'EOF',
          'exit 2',
        ].join('\n'),
      )
      chmodSync(fakeStrix, 0o755)

      const hostEnv = { PATH: `${binDir}:/usr/bin:/bin`, OPENSCALE_API_KEY: 'canary-openscale-strix-exit2' }
      const cfg = resolveProviderConfig({ env: hostEnv, homeDir: dir })
      const plan = buildStrixCommand(SAMPLE_TARGET, {
        budgetUsd: 2,
        durationMin: 5,
        outDir: join(dir, 'out'),
        providerConfig: cfg,
      })
      assert.equal(plan.cwd, plan.outDir)

      const exec = executeToolCommand(plan, SAMPLE_TARGET, { env: hostEnv })
      assert.equal(realpathSync(readFileSync(pwdSpy, 'utf8').trim()), realpathSync(plan.outDir))
      assert.equal(exec.result.status, 'completed', 'strix exit code 2 must be treated as clean findings completion')
      assert.ok(!exec.result.warnings.some((w) => w.includes('non-zero status')), `unexpected warning: ${exec.result.warnings.join('; ')}`)
      assert.equal(exec.result.costUsd, 0.42)
      assert.equal(exec.result.findings.length, 1, 'must discover strix_runs/<run>/vulnerabilities/*.md without duplicating summary report')
      assert.equal(exec.result.findings[0].cwe, 'CWE-639')
      assert.equal(exec.result.findings[0].vulnClass, 'idor')
    })
  })

  it('discovers nested strix_runs/<run>/findings.sarif and strix_runs/<run>/vulnerabilities.json cleanly', () => {
    withTempDir('h2h-strix-sarif-', (dir) => {
      const runDir = join(dir, 'strix_runs', 'scan-alpha')
      mkdirSync(runDir, { recursive: true })
      writeFileSync(join(runDir, 'run.json'), JSON.stringify({ status: 'completed', cost_usd: 0.31, duration_seconds: 12 }))
      writeFileSync(
        join(runDir, 'findings.sarif'),
        JSON.stringify({
          version: '2.1.0',
          runs: [
            {
              tool: { driver: { name: 'Strix', rules: [{ id: 'STRIX-SSRF', properties: { tags: ['CWE-918'] } }] } },
              results: [
                {
                  ruleId: 'STRIX-SSRF',
                  level: 'error',
                  message: { text: 'Verified SSRF in webhook preview' },
                  properties: { endpoint: '/api/webhooks/preview', verified: true },
                },
              ],
            },
          ],
        }),
      )
      const sarifRes = normalizeStrixOutput({ tool: 'strix', target: SAMPLE_TARGET, outputPath: dir })
      assert.equal(sarifRes.status, 'completed')
      assert.equal(sarifRes.costUsd, 0.31)
      assert.equal(sarifRes.findings.length, 1)
      assert.equal(sarifRes.findings[0].cwe, 'CWE-918')
      assert.equal(sarifRes.findings[0].vulnClass, 'ssrf')
    })

    withTempDir('h2h-strix-vjson-', (dir) => {
      const runDir = join(dir, 'strix_runs', 'scan-beta')
      mkdirSync(runDir, { recursive: true })
      writeFileSync(join(runDir, 'run.json'), JSON.stringify({ status: 'completed', cost_usd: 0.55 }))
      writeFileSync(
        join(runDir, 'vulnerabilities.json'),
        JSON.stringify([{ vuln_id: 'v-1', title: 'Invoice IDOR', cwe_id: 'CWE-639', endpoint: '/api/invoices/42', verified: true }]),
      )
      const jsonRes = normalizeStrixOutput({ tool: 'strix', target: SAMPLE_TARGET, outputPath: dir })
      assert.equal(jsonRes.status, 'completed')
      assert.equal(jsonRes.costUsd, 0.55)
      assert.equal(jsonRes.findings.length, 1)
      assert.equal(jsonRes.findings[0].vulnClass, 'idor')
    })
  })

  it('defaults --shannon-runtime to cli, supports --shannon-models-config, and spawns shannon with SHANNON_AI_API_KEY only (no OPENAI_API_KEY)', () => {
    const defaults = parseCliArgs([])
    assert.equal(defaults.strixRuntime, 'cli')
    assert.equal(defaults.shannonRuntime, 'cli')

    withTempDir('h2h-shannon-exec-', (dir) => {
      const binDir = join(dir, 'bin')
      mkdirSync(binDir, { recursive: true })
      const spyPath = join(dir, 'shannon-env.txt')
      const fakeShannon = join(binDir, 'shannon')
      writeFileSync(
        fakeShannon,
        `#!/bin/sh\nprintf 'SHANNON_AI_API_KEY=%s\\nOPENAI_API_KEY=%s\\nSHANNON_AI_MODEL=%s\\nARGS=%s\\n' "$SHANNON_AI_API_KEY" "$OPENAI_API_KEY" "$SHANNON_AI_MODEL" "$*" > '${spyPath}'\n`,
      )
      chmodSync(fakeShannon, 0o755)

      const customModels = join(dir, 'custom-models.json')
      writeFileSync(customModels, '{"providers":{}}')
      const manifest = join(dir, 'targets.json')
      writeFileSync(manifest, JSON.stringify([SAMPLE_TARGET]))

      const cliArgs = parseCliArgs([
        '--mode', 'run',
        '--tools', 'shannon',
        '--targets', manifest,
        '--out-dir', join(dir, 'out'),
        '--run-id', 'shannon-real-1',
        '--shannon-models-config', customModels,
      ])
      assert.equal(cliArgs.shannonRuntime, 'cli')
      assert.equal(cliArgs.shannonModelsConfig, resolve(customModels))

      const providerKey = 'canary-openscale-shannon-key-0009'
      const hostEnv = {
        PATH: `${binDir}:/usr/bin:/bin`,
        OPENSCALE_API_KEY: providerKey,
        OPENAI_API_KEY: HOST_OPENAI_CANARY,
      }
      const outcome = runHeadToHeadCli(cliArgs, { env: hostEnv, homeDir: dir })
      assert.equal(outcome.results.length, 1)
      const spy = readFileSync(spyPath, 'utf8')
      assert.ok(spy.includes(`SHANNON_AI_API_KEY=${providerKey}\n`))
      assert.ok(spy.includes('OPENAI_API_KEY=\n'), 'Shannon child must NOT receive OPENAI_API_KEY')
      assert.ok(spy.includes('SHANNON_AI_MODEL=openscale:deepseek-v4.1-flash\n'))
      assert.ok(spy.includes('ARGS=start -u http://host.docker.internal:18080 '))
      assert.ok(spy.includes(`--models-config ${resolve(customModels)}`))
    })
  })
})
