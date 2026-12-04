// @isolated: slow combined local-lab corroboration fixtures (~6s)
/**
 * Local-lab corroborated verification, proxy-root dedup, ledger scorer, and findings UX suite.
 *
 * Consolidates former per-ticket v9/r3/fix files that share the module-level `KOVO_ALLOW_LOCAL_LAB=1`
 * profile (SCA x config corroboration, compiler anon control, corroborator retest/export, per-run ledger
 * scorer batch, proxy/root aliasing, findings UX backend). Each former file lives in its own `describe` block
 * with its original cases and assertions unchanged.
 */

import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { IncomingMessage, Server, ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, it, test } from 'node:test'
import type { TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import type { Scorecard } from '../benchmarks/realistic-bench/lib/types.ts'
import {
  computeEffectiveConfig,
  EffectiveConfigMismatchError,
  readLedgerRows,
  resolveGitState,
} from '../scripts/bench-ledger.ts'
import {
  collectCellResult as collectAgenticCellResult,
  parseMatrixArgs,
  writeAgenticMatrixLedgerRows,
} from '../scripts/benchmark-agentic-matrix.ts'
import type { MatrixCell } from '../scripts/benchmark-agentic-matrix.ts'
import {
  MISSING_OBSERVED_EFFECTIVE_CONFIG_HASH,
  parseRealisticArgs,
  resolveObservedEffectiveConfigForRunner,
  waitForTerminal as waitForRealisticTerminal,
  writeRealisticCellLedgerRow,
} from '../scripts/benchmark-realistic.ts'
import { newRun } from '../src/domain.ts'
import type { Finding, HttpMethod } from '../src/domain.ts'
import {
  httpChainReplaySpecSchema,
  isReplaySpecSentinelAuthorization,
  preserveAnonSentinelOnProbeSteps,
  REPLAY_SPEC_SYNTHETIC_SENTINEL_AUTHORIZATION,
  summarizeVerifiedReplaySpec,
} from '../src/replay-spec.ts'
import type { DeclarativeReplaySpec } from '../src/replay-spec.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { isSyntheticSentinelAuthorizationHeader } from '../src/server/core/auth/replay-sentinel-header.ts'
import {
  classifyRootViolationQuotientPair,
  compositeChainSignatureKey,
  extractCompositeChainDedupSignature,
  matchesSameClassCompositeDuplicateRow,
  mergeChainFindingWithCompositeUpgrade,
  resolveCompositeSupersessionMatch,
  withSecondaryConfirmedCompositeReceipt,
} from '../src/server/core/dedup/composite-chain-dedup.ts'
import type { UpstreamSupersessionEndpointLike } from '../src/server/core/dedup/composite-chain-dedup.ts'
import { computeFindingFingerprint, normalizeOrigin } from '../src/server/core/dedup/finding-fingerprint.ts'
import * as dedupIndex from '../src/server/core/dedup/index.ts'
import {
  brokerOriginExchangesOf,
  canonicalAliasOrigin,
  createOriginPolicy,
  DEFAULT_ORIGIN_POLICY,
  deriveTranscriptOriginAliases,
  originPolicyFromBrokerExchanges,
  originPolicyFromVerifyTranscript,
  transcriptOriginExchangesOf,
} from '../src/server/core/dedup/origin-policy.ts'
import type { TranscriptOriginExchange } from '../src/server/core/dedup/origin-policy.ts'
import {
  extractRootViolationEdge,
  rootViolationEdgesEquivalent,
  rootViolationQuotientMatches,
  selectPersonaRootMintHop,
  withCallerDenials,
} from '../src/server/core/dedup/root-violation-edge.ts'
import type { RootMintSubject } from '../src/server/core/dedup/root-violation-edge.ts'
import { DEFAULT_DEDUP_POLICY } from '../src/server/core/dedup/spi.ts'
import { Store } from '../src/server/store.ts'
import { compileTraceToKovoVerifyScript } from '../src/server/trace-proof-compiler.ts'
import type { RecordedRequestExchange } from '../src/server/trace-proof-compiler.ts'
import { SYNTHETIC_INVALID_BEARER_SENTINEL } from '../src/server/engine/broker-policy.ts'
import { compileCausalReplayDraft } from '../src/server/engine/causal-autocompiler.ts'
import type { BrokerExchangeRecord, CompiledReplayDraft } from '../src/server/engine/causal-autocompiler.ts'
import {
  corroboratedFindingCopy,
  corroboratedProofFields,
  handlerCodeLocation,
} from '../src/server/engine/corroborated-finding-copy.ts'
import { corroboratedVerifyEventParams } from '../src/server/engine/corroborated-verify-helpers.ts'
import {
  captureV9ExchangeCustody,
  createV9CorroboratedVerifier,
  discoverScaAppDirs,
  executeVerifyCorroborated,
  normalizeScaLeadRoutePattern,
  resolveSignedUrlHandlerFromRepo,
} from '../src/server/engine/corroborated-verify.ts'
import type { HostExchangeCustodyMeta } from '../src/server/engine/corroborated-verify.ts'
import {
  brokerExchangeRowInput,
  clampAtBoundary,
  composeKernelFindingNarrative,
  kernelFindingVulnClass,
  kernelReceiptShape,
  linkReceiptExchangeIds,
  replayTranscriptExchangesOf,
  sentenceCase,
} from '../src/server/engine/finding-narrative.ts'
import type { ReplayTranscriptExchange } from '../src/server/engine/finding-narrative.ts'
import { injectWhiteBoxScaResults } from '../src/server/engine/index.ts'
import { persistConfirmedKernelFinding } from '../src/server/engine/live-adapters.ts'
import { createV9CoverageLedger } from '../src/server/engine/live-seam-helpers.ts'
import type { EngineHttpRequest } from '../src/server/engine/option7-coordinator.ts'
import type { ScaCandidateRoute, ScaCorrelationResult } from '../src/server/engine/sca-config-correlator.ts'
import { agentProofAttribution } from '../src/server/verify/inline/exec-verify.ts'
import { buildCorroboratedReplaySpec } from '../src/server/verify/inline/modern-saas-corroborator.ts'
import type { ModernSaasCorroborationOutcome } from '../src/server/verify/inline/modern-saas-corroborator.ts'
import { createLocalAttemptFactory, VERIFY_RPC_SDK_VERSION } from '../src/server/verify/rpc/verify-rpc.ts'
import { verifyScript } from '../src/server/verify/script/verify-runner.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

// Consolidated from tests/v9-ca-sca-corroborated-wiring.test.ts.
describe('SCA x config corroborated-verification wiring', () => {
  /**
   * CA-W1 — end-to-end SCA × config corroborated-verification wiring guards (hermetic, <5s):
   *   1. precomputed white-box (Trivy-only) SCA results injected AFTER verifier construction resolve instead of
   *      `host_sca_lead_not_found` (`setPrecomputedScaResults` + the seam's `injectWhiteBoxScaResults`);
   *   2. fallback `discoverScaAppDirs` reaches depth-4 `<owner>/<repo>/apps/<app>` multi-repo monorepos;
   *   3. leads resolve by ANY advisory alias (secondary CVE, GHSA), keep `{...}` template-only routes, and match
   *      basePath-prefixed / gateway-mounted live paths without loosening unrelated paths;
   *   4. `host_sca_lead_not_found` echoes a capped list of host-available `(advisoryId, packageName, sampleRoute)` pairs.
   * Synthetic benign fixtures only (no benchmark app names, routes, or literals).
   */

  const ORIGIN = 'http://127.0.0.1:48123'
  const NOW_MS = Date.UTC(2026, 11, 2, 0, 5, 0)

  interface LeadFixture {
    readonly advisoryId: string
    readonly cveIds: readonly string[]
    readonly packageName?: string
    readonly routes: readonly ScaCandidateRoute[]
    readonly basePath?: string
  }

  /** Synthetic Trivy-only SCA × config result (never present in any built-in advisory catalog). */
  function scaResult(leads: readonly LeadFixture[], appRelPath = 'owner/repo/apps/web'): ScaCorrelationResult {
    const lockfile = `${appRelPath}/package-lock.json`
    const configFile = `${appRelPath}/src/feature-config.ts`
    return {
      appRelPath,
      basePath: leads[0]?.basePath ?? '',
      surfaces: [],
      counts: { confirmed: leads.length, plausible: 0, dependencyOnly: 0 },
      filesInspected: 2,
      truncated: false,
      scan: {
        appRelPath, repoRoot: '/tmp', lockfiles: [lockfile], appManifests: [`${appRelPath}/package.json`], dependencies: [],
        vulnerabilities: leads.map(l => ({
          ecosystem: 'npm' as const, packageName: l.packageName ?? 'widget-kit', installedVersion: '1.4.0', fixedVersion: '1.5.0',
          matchedRange: { introduced: '1.0.0', fixed: '1.5.0' }, advisoryId: l.advisoryId, cveIds: [...l.cveIds],
          severity: 'high' as const, vulnClass: 'auth_bypass' as const, title: 'Synthetic widget-kit advisory (test fixture)',
          lockfile, dev: false, direct: true, source: 'trivy' as const,
        })),
        trivy: { status: 'ok', runs: [] },
        warnings: [],
      } as unknown as ScaCorrelationResult['scan'],
      leads: leads.map((l, i) => ({
        id: `lead-${i}`, advisoryId: l.advisoryId, cveIds: [...l.cveIds], ecosystem: 'npm' as const, packageName: l.packageName ?? 'widget-kit',
        installedVersion: '1.4.0', fixedVersion: '1.5.0', severity: 'high' as const, vulnClass: 'auth_bypass' as const,
        advisoryTitle: 'Synthetic widget-kit advisory (test fixture)', source: 'trivy' as const, matchStrength: 'confirmed_config_match' as const,
        requiredSurfaces: [], missingSurfaces: [],
        configEvidence: [
          { file: lockfile, line: 1, detail: 'pins widget-kit@1.4.0' },
          { file: configFile, line: 3, detail: 'widget feature enabled' },
        ],
        candidateRoutes: [...l.routes],
        requiredAuthState: 'anon' as const,
        verificationHint: 'control vs. variant differential',
        priority: 100,
      })),
    }
  }

  function harness(opts: { repoDir?: string | null; precomputed?: readonly ScaCorrelationResult[] } = {}) {
    const workDir = mkdtempSync(join(tmpdir(), 'kovo-ca-sca-wiring-'))
    const repoDir = opts.repoDir === undefined ? join(workDir, 'repos') : opts.repoDir
    if (repoDir) mkdirSync(repoDir, { recursive: true })
    const store = new Store(join(workDir, 'data'))
    const project = store.createProject({ requestId: randomUUID(), name: 'ca-sca-wiring', seeds: [ORIGIN], environment: 'local-lab' })
    const created = store.createRun(newRun.parse({ requestId: randomUUID(), projectId: project.id, goal: 'SCA corroborated wiring', capabilityTier: 2 }))
    const run = store.run(created.id)
    const assignment = store.makeWorker(run, 'investigation', run.candidates[0], 'ca-sca-wiring', 'test')
    const coverage = createV9CoverageLedger(
      { storage: store, recordCoverage: undefined } as unknown as Parameters<typeof createV9CoverageLedger>[0], run, assignment.id,
    )
    const recordedExchanges: RecordedRequestExchange[] = []
    const exchangeMeta = new Map<string, HostExchangeCustodyMeta>()
    let ts = NOW_MS
    const exchange = (pathAndQuery: string, status: number, body: string, mediaType: string): string => {
      const saved = store.recordExchange({
        runId: run.id, assignmentId: assignment.id, scopeRevision: run.scopeRevision,
        origin: ORIGIN, finalOrigin: ORIGIN, redirectOrigins: [], method: 'POST', pathAndQuery, personaHandle: null,
        status, mediaType, reqHeaders: {}, respHeaders: { 'content-type': mediaType }, body, durationMs: 1, secrets: [],
      })
      ts += 500
      recordedExchanges.push({
        exchangeId: saved.id, origin: ORIGIN, method: 'POST', pathAndQuery, status, mediaType,
        responseHeaders: { 'content-type': mediaType }, responseBody: body, timestampMs: ts,
      })
      return saved.id
    }
    /** Live JSON handler response + sibling 404 negative control (benign differential pair). */
    const pair = (livePath: string, negPath: string): { live: string; neg: string } => ({
      live: exchange(livePath, 200, '{"ok":true}', 'application/json'),
      neg: exchange(negPath, 404, 'Not Found', 'text/plain'),
    })
    const verifier = createV9CorroboratedVerifier({
      storage: store, run, assignment, secrets: [], coverage, inScopeOrigins: [ORIGIN], recordedExchanges, exchangeMeta,
      repoDir, now: () => NOW_MS, ...(opts.precomputed ? { precomputedScaResults: opts.precomputed } : {}),
    })
    const cleanup = (): void => { store.close(); rmSync(workDir, { recursive: true, force: true }) }
    return { store, run, verifier, pair, cleanup }
  }

  const scaReq = (advisoryId: string, ids: { live: string; neg: string }, extra: { expectedRoutePattern?: string; packageName?: string } = {}) => ({
    kind: 'sca_corroborated_cve' as const, advisoryId, packageName: extra.packageName ?? 'widget-kit',
    liveExchangeId: ids.live, negativeControlExchangeId: ids.neg,
    ...(extra.expectedRoutePattern ? { expectedRoutePattern: extra.expectedRoutePattern } : {}),
  })

  describe('CA-W1: SCA × config corroborated verification wiring', () => {
    it('resolves a Trivy-only CVE after late setPrecomputedScaResults injection instead of host_sca_lead_not_found', async () => {
      const h = harness()
      try {
        const ids = h.pair('/api/widgets/export', '/api/widgets/zz-missing')
        const before = await h.verifier(scaReq('CVE-2026-91001', ids))
        assert.equal(before.verified, false)
        assert.equal(before.rejectedBy, 'host_sca_lead_not_found')
        assert.deepEqual(before.availableScaLeads, [])
        assert.match(before.reason, /No host-verified SCA × config leads exist/)

        h.verifier.setPrecomputedScaResults([scaResult([{ advisoryId: 'CVE-2026-91001', cveIds: ['CVE-2026-91001'], routes: [{ method: 'POST', path: '/api/widgets/export', purpose: 'export' }] }])])
        const after = await h.verifier(scaReq('CVE-2026-91001', ids))
        assert.equal(after.verified, true, `expected confirmation, got ${after.rejectedBy}: ${after.reason}`)
        assert.ok(after.findingId)
      } finally { h.cleanup() }
    })

    it('injectWhiteBoxScaResults forwards structurally-present pipeline scaResults through the seam setter only when non-empty', () => {
      const received: Array<readonly ScaCorrelationResult[]> = []
      const events: string[] = []
      const seam = {
        storage: { event: (_r: string | null, kind: string) => { events.push(kind) } } as never,
        v9SetPrecomputedScaResults: (r: readonly ScaCorrelationResult[]) => { received.push(r) },
      }
      const result = scaResult([{ advisoryId: 'CVE-2026-91001', cveIds: [], routes: [{ method: 'GET', path: '/api/a', purpose: 'a' }] }])
      assert.equal(injectWhiteBoxScaResults(seam, 'run-1', { hypotheses: [] }), 0)
      assert.equal(injectWhiteBoxScaResults(seam, 'run-1', { hypotheses: [], scaResults: [] }), 0)
      assert.equal(injectWhiteBoxScaResults({ ...seam, v9SetPrecomputedScaResults: null }, 'run-1', { scaResults: [result] }), 0)
      assert.equal(injectWhiteBoxScaResults(seam, 'run-1', { hypotheses: [], scaResults: [result] }), 1)
      assert.equal(received.length, 1)
      assert.equal(received[0]![0], result)
      assert.deepEqual(events, ['v9.option7.sca_injected'])
    })

    it('discoverScaAppDirs reaches depth-4 <owner>/<repo>/apps/<app> multi-repo monorepo apps', () => {
      const root = mkdtempSync(join(tmpdir(), 'kovo-ca-sca-discover-'))
      try {
        const deep = join(root, 'owner-a', 'repo-b', 'apps', 'web')
        mkdirSync(deep, { recursive: true })
        writeFileSync(join(deep, 'package.json'), '{"name":"web"}')
        const skipped = join(root, 'owner-a', 'repo-b', 'node_modules', 'dep')
        mkdirSync(skipped, { recursive: true })
        writeFileSync(join(skipped, 'package.json'), '{"name":"dep"}')
        const dirs = discoverScaAppDirs(root).map(d => d.slice(d.indexOf('owner-a')))
        assert.deepEqual(dirs, [join('owner-a', 'repo-b', 'apps', 'web')])
      } finally { rmSync(root, { recursive: true, force: true }) }
    })

    it('resolves leads by secondary cveIds and GHSA advisoryId (case-insensitive)', async () => {
      const h = harness({
        precomputed: [scaResult([{ advisoryId: 'GHSA-abcd-2345-wxyz', cveIds: ['CVE-2026-91002', 'CVE-2026-91003'], routes: [{ method: 'POST', path: '/api/widgets/export', purpose: 'export' }] }])],
      })
      try {
        const ids = h.pair('/api/widgets/export', '/api/widgets/zz-missing')
        const secondary = await h.verifier(scaReq('cve-2026-91003', ids))
        assert.equal(secondary.verified, true, `${secondary.rejectedBy}: ${secondary.reason}`)
        const ghsa = await h.verifier(scaReq('GHSA-abcd-2345-wxyz', ids))
        assert.equal(ghsa.verified, true, `${ghsa.rejectedBy}: ${ghsa.reason}`)
        const unknown = await h.verifier(scaReq('CVE-2026-99999', ids))
        assert.equal(unknown.rejectedBy, 'host_sca_lead_not_found')
      } finally { h.cleanup() }
    })

    it('matches basePath-prefixed routes: worker pattern without basePath selects the right lead', async () => {
      const h = harness({
        precomputed: [scaResult([
          { advisoryId: 'CVE-2026-91004', cveIds: [], basePath: '/hub', routes: [{ method: 'POST', path: '/hub/api/alpha', purpose: 'a' }, { method: 'POST', path: '/hub/api/users/login', purpose: 'b' }] },
        ])],
      })
      try {
        const good = h.pair('/hub/api/users/login', '/hub/api/users/zz-missing')
        const ok = await h.verifier(scaReq('CVE-2026-91004', good, { expectedRoutePattern: '/api/users/login' }))
        assert.equal(ok.verified, true, `${ok.rejectedBy}: ${ok.reason}`)
        // Unrelated live path never matches: the worker's basePath-less pattern selects the `/hub/api/users/login` lead.
        const off = h.pair('/hub/api/other', '/hub/api/zz-missing')
        const rejected = await h.verifier(scaReq('CVE-2026-91004', off, { expectedRoutePattern: '/api/users/login' }))
        assert.equal(rejected.verified, false)
        assert.equal(rejected.rejectedBy, 'sca_live_path_mismatch')
        assert.match(rejected.reason, /\/hub\/api\/users\/login/)
      } finally { h.cleanup() }
    })

    it('rebases a basePath-less lead onto a short gateway mount prefix of the live path, never onto unrelated paths', async () => {
      const h = harness({
        precomputed: [scaResult([{ advisoryId: 'CVE-2026-91005', cveIds: [], routes: [{ method: 'POST', path: '/api/users/login', purpose: 'login' }] }])],
      })
      try {
        const mounted = h.pair('/hub/api/users/login', '/hub/api/users/zz-missing')
        const ok = await h.verifier(scaReq('CVE-2026-91005', mounted))
        assert.equal(ok.verified, true, `${ok.rejectedBy}: ${ok.reason}`)
        const unrelated = h.pair('/hub/api/users/logout', '/hub/api/users/zz-missing2')
        const bad = await h.verifier(scaReq('CVE-2026-91005', unrelated))
        assert.equal(bad.rejectedBy, 'sca_live_path_mismatch')
        const tooDeep = h.pair('/a/b/c/api/users/login', '/a/b/c/api/users/zz-missing')
        const deep = await h.verifier(scaReq('CVE-2026-91005', tooDeep))
        assert.equal(deep.rejectedBy, 'sca_live_path_mismatch')
      } finally { h.cleanup() }
    })

    it('keeps leads whose candidateRoutes are all {placeholder} templates (normalized to kernel param segments)', async () => {
      assert.equal(normalizeScaLeadRoutePattern('/api/{collection}/login', ''), '/api/{collection}/login')
      assert.equal(normalizeScaLeadRoutePattern('/api/x-{collection}', ''), '/api/{collection}')
      assert.equal(normalizeScaLeadRoutePattern('{middlewarePath}', ''), '/')
      assert.equal(normalizeScaLeadRoutePattern('{middlewarePath}', '/hub'), '/hub/*')
      assert.equal(normalizeScaLeadRoutePattern('/api/plain', ''), '/api/plain')
      const h = harness({
        precomputed: [scaResult([{ advisoryId: 'CVE-2026-91006', cveIds: [], routes: [{ method: 'POST', path: '/api/{collection}/login', purpose: 'login' }] }])],
      })
      try {
        const ids = h.pair('/api/members/login', '/api/members/zz-missing')
        const res = await h.verifier(scaReq('CVE-2026-91006', ids))
        assert.notEqual(res.rejectedBy, 'host_sca_lead_not_found')
        assert.equal(res.verified, true, `${res.rejectedBy}: ${res.reason}`)
      } finally { h.cleanup() }
    })

    it('host_sca_lead_not_found returns capped available (advisoryId, packageName, sampleRoute) hints through the tool executor', async () => {
      const many = Array.from({ length: 11 }, (_, i) => ({
        advisoryId: `GHSA-aaaa-bbbb-${String(i).padStart(4, '0')}`, cveIds: [`CVE-2026-9200${i}`], packageName: `widget-kit-${i}`,
        routes: [{ method: 'POST' as const, path: `/api/w${i}`, purpose: 'w' }],
      }))
      const h = harness({ precomputed: [scaResult(many)] })
      try {
        const ids = h.pair('/api/w0', '/api/zz-missing')
        const ctx = {
          deps: { corroboratedVerifier: h.verifier },
          resolveHostExchangeId: (raw: string) => raw,
          confirmed: [], allowedOrigins: [ORIGIN], bus: { publish: () => {} },
        } as unknown as Parameters<typeof executeVerifyCorroborated>[0]
        const asset = { assetId: 'asset-1', invariants: [] } as unknown as Parameters<typeof executeVerifyCorroborated>[1]
        const out = JSON.parse(await executeVerifyCorroborated(ctx, asset, {
          tool: 'verify_corroborated', kind: 'sca_corroborated_cve', advisoryId: 'H1', packageName: 'widget-kit-0',
          liveExchangeId: ids.live, negativeControlExchangeId: ids.neg,
        } as unknown as Parameters<typeof executeVerifyCorroborated>[2])) as {
          verified: boolean; rejectedBy: string; reason: string
          availableScaLeads: Array<{ advisoryId: string; aliases: string[]; packageName: string; sampleRoute: string }>
        }
        assert.equal(out.verified, false)
        assert.equal(out.rejectedBy, 'host_sca_lead_not_found')
        assert.equal(out.availableScaLeads.length, 8)
        assert.deepEqual(out.availableScaLeads[0], { advisoryId: 'CVE-2026-92000', aliases: ['GHSA-aaaa-bbbb-0000'], packageName: 'widget-kit-0', sampleRoute: '/api/w0', method: 'POST' })
        assert.match(out.reason, /\(CVE-2026-92000, widget-kit-0, POST \/api\/w0\)/)
      } finally { h.cleanup() }
    })
  })
})

// Consolidated from tests/v9-ca-w2-compiler-anon-control-and-idor.test.ts.
describe('trace compiler anon control and IDOR seams', () => {
  /**
   * CA-W2-A — fast hermetic guards for generic, non-kernel compiler seams:
   *   1. (Audit #10 D1) the trace compiler's synthesized ANON control never attaches a session jar, so a compiled 1-hop
   *      anon synthetic-sentinel differential is executed end-to-end (real loopback app + RequestBroker + VerifyRpcServer
   *      + real composite verification) and CONFIRMS; persona controls keep their isolated session.
   *   2. (Audit #10 D2b) a redaction placeholder in a compiled request path/query/header fails closed (never sent literally).
   *   3. (Audit #6 D21) framework routing headers (Server Action selector) are never sealed as a capability.
   *   4. (Audit #8 D7) a control placed after a read-only dynamic hop on a unique-field create gets its own fresh nonce.
   *   5. (Audit #8 D1/D3) 2-persona owner→attacker IDOR drafts keep the owner's create hop; an anon denied control is
   *      accepted for a named-persona terminal.
   * Synthetic benign fixtures only (no benchmark app names, routes, or literals).
   */

  const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
  const SDK_DIR = join(REPO_ROOT, 'worker', 'kovo_verify')
  const SENTINEL = `Bearer ${SYNTHETIC_INVALID_BEARER_SENTINEL}`

  async function startApp(t: TestContext, handler: (req: IncomingMessage, res: ServerResponse) => void): Promise<{ origin: string; port: number }> {
    const srv = createServer(handler)
    srv.listen(0, '127.0.0.1')
    await once(srv, 'listening')
    const port = (srv.address() as { port: number }).port
    t.after(() => new Promise<void>(r => { srv.closeAllConnections(); srv.close(() => r()) }))
    return { origin: `http://127.0.0.1:${port}`, port }
  }

  async function runCompiled(script: string, origin: string, port: number, personas: Map<string, ResolvedPersona> = new Map(), attackerPersonas: string[] = []) {
    const grant: Grant = {
      origin, tier: 3, allowLocalLab: true, allowedPorts: [port], maxRpsPerOrigin: 200, personas,
      canRead: c => c === origin, isStateChangeApproved: () => true, audit: () => {},
    }
    const openAttempt = createLocalAttemptFactory({
      sdkDir: SDK_DIR,
      timeoutMs: 15_000,
      createRpcOptions: (_nonce, attempt) => ({
        broker: new RequestBroker({ transportConfig: { http2: false } }),
        grant,
        runId: `ca-w2-${attempt}-${randomUUID().slice(0, 6)}`,
        assignmentId: 'assign-ca-w2',
        targetOrigins: [origin],
        ...(attackerPersonas.length ? { compositeVerifyOptions: { attackerPersonas } } : {}),
      }),
    })
    return verifyScript({
      candidate: { name: 'ca-w2-compiled.ts', runtime: 'ts', title: 'compiled trace replay', code: script },
      openAttempt,
      fastFailOnAttempt1: true,
      timeoutMs: 20_000,
    })
  }

  describe('CA-W2 D1: anon synthetic-sentinel differential confirms end-to-end', () => {
    test('compiled 1-hop anon sentinel trace runs against loopback app + broker + kernel and confirms', async (t) => {
      const seenAuth: Array<string | undefined> = []
      const { origin, port } = await startApp(t, (req, res) => {
        const u = new URL(req.url ?? '/', 'http://127.0.0.1')
        if (u.pathname === '/api/reports/summary') {
          const auth = req.headers.authorization
          seenAuth.push(auth)
          // Header-presence-only guard: any Authorization header passes (the defect under test).
          const ok = typeof auth === 'string' && auth.length > 0
          const body = JSON.stringify(ok ? { reports: [{ id: 'rpt_1001', total: 42 }] } : { error: 'unauthorized' })
          res.writeHead(ok ? 200 : 401, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) })
          res.end(body)
          return
        }
        res.writeHead(404).end('not found')
      })
      const ex: RecordedRequestExchange = {
        exchangeId: 'ex_variant', origin, method: 'GET', pathAndQuery: '/api/reports/summary', status: 200, timestampMs: 2,
        requestHeaders: { Authorization: SENTINEL }, responseBody: '{"reports":[{"id":"rpt_1001","total":42}]}',
      }
      const res = compileTraceToKovoVerifyScript({
        submission: { title: 'header presence guard', vulnClass: 'broken_access_control', exchangeIds: [ex.exchangeId], terminalExchangeId: ex.exchangeId },
        exchanges: [ex], allowedPersonas: ['alice'], runOrigin: origin,
      })
      assert.equal(res.ok, true, res.uncompilableReasons.join('; '))
      assert.equal(/session:/.test(res.script ?? ''), false, res.script ?? '')
      const verdict = await runCompiled(res.script!, origin, port)
      const detail = `${verdict.detail} ${verdict.stderrPreview ?? ''} ${verdict.attempts.flatMap(a => a.failures).join(' ')}`
      assert.equal(verdict.confirmed, true, detail)
      assert.ok(seenAuth.includes(SENTINEL), 'variant arm sent the sentinel')
      assert.ok(seenAuth.includes(undefined), 'control arm sent no Authorization')
    })
  })

  describe('CA-W2 D1: anon control is unbound; persona control keeps its isolated jar', () => {
    const ORIGIN = 'https://app.example.test'
    const variant = (persona?: string, headers: Record<string, string> = { Authorization: SENTINEL }): RecordedRequestExchange => ({
      exchangeId: 'ex_t', origin: ORIGIN, method: 'GET', pathAndQuery: '/api/reports/summary', status: 200, timestampMs: 2,
      requestHeaders: headers, ...(persona ? { persona } : {}),
    })
    const ctrlLine = (ex: RecordedRequestExchange, allowed?: string[]) => {
      const res = compileTraceToKovoVerifyScript({ submission: { title: 'guard', vulnClass: 'broken_access_control', exchangeIds: [ex.exchangeId], terminalExchangeId: ex.exchangeId }, exchanges: [ex], ...(allowed ? { allowedPersonas: allowed } : {}), runOrigin: ORIGIN })
      assert.equal(res.ok, true, res.uncompilableReasons.join('; '))
      return res.script!.split('\n').find(l => /\bctrl =/.test(l))!
    }

    test('anon control: ctx.http_send control arm, no session, no `as:`, registered by reference', () => {
      for (const persona of [undefined, 'anon']) {
        const line = ctrlLine(variant(persona))
        assert.match(line, /const ctrl = await ctx\.http_send\(/, line)
        assert.match(line, /arm: "control", role: "control"/, line)
        assert.match(line, /; ch\.control\(ctrl\)$/, line)
        assert.equal(/session:|as:|authorization/i.test(line), false, line)
      }
    })

    test('persona control still uses ch.control with the persona and the isolated ctrl_clean jar', () => {
      const line = ctrlLine(variant('alice', {}), ['alice'])
      assert.match(line, /await ch\.control\(/, line)
      assert.match(line, /as: "alice"/, line)
      assert.match(line, /session: "ctrl_clean"/, line)
    })

    test('FP guard: a public endpoint (control also 200) never confirms through the unbound anon control', async (t) => {
      const { origin, port } = await startApp(t, (req, res) => {
        const body = JSON.stringify({ status: 'public' })
        res.writeHead(200, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) })
        res.end(body)
      })
      const ex: RecordedRequestExchange = { ...variant(), origin, responseBody: '{"status":"public"}' }
      const res = compileTraceToKovoVerifyScript({ submission: { title: 'public route', vulnClass: 'broken_access_control', exchangeIds: [ex.exchangeId], terminalExchangeId: ex.exchangeId }, exchanges: [ex], runOrigin: origin })
      assert.equal(res.ok, true, res.uncompilableReasons.join('; '))
      const verdict = await runCompiled(res.script!, origin, port)
      assert.equal(verdict.confirmed, false, verdict.detail)
    })
  })

  describe('CA-W2 D2b: redaction placeholders fail closed', () => {
    const ORIGIN = 'https://app.example.test'
    const compileOne = (ex: RecordedRequestExchange) => compileTraceToKovoVerifyScript({
      submission: { title: 'redacted', vulnClass: 'broken_access_control', exchangeIds: [ex.exchangeId], terminalExchangeId: ex.exchangeId, attackerPersona: 'alice' },
      exchanges: [ex], allowedPersonas: ['alice'], runOrigin: ORIGIN,
    })
    const base = (over: Partial<RecordedRequestExchange>): RecordedRequestExchange => ({ exchangeId: 'ex_r', origin: ORIGIN, method: 'POST', pathAndQuery: '/api/items/itm_1001/share', status: 200, persona: 'alice', timestampMs: 1, ...over })

    test('literal and URL-encoded placeholders in path/query or headers are uncompilable', () => {
      const cases: Array<Partial<RecordedRequestExchange>> = [
        { pathAndQuery: '/api/items/itm_1001/share?[redacted]' },
        { pathAndQuery: '/api/items/itm_1001/share?%5Bredacted%5D=' },
        { pathAndQuery: '/api/items/itm_1001/share?%5bREDACTED%5d=' },
        { requestHeaders: { 'X-Csrf-Token': '[redacted]' } },
        { requestHeaders: { 'X-Request-Ref': '[redacted:handle_1]' } },
      ]
      for (const over of cases) {
        const res = compileOne(base(over))
        assert.equal(res.ok, false, JSON.stringify(over))
        assert.equal(res.script, undefined)
        assert.ok(res.uncompilableReasons.some(r => r.startsWith('redacted_placeholder_in_request')), res.uncompilableReasons.join('; '))
      }
    })

    test('clean requests and stripped credential headers carrying a placeholder still compile', () => {
      const res = compileOne(base({ requestHeaders: { Authorization: '[redacted]', Cookie: '[redacted]', 'X-Request-Ref': 'ref-ok-1' } }))
      assert.equal(res.ok, true, res.uncompilableReasons.join('; '))
      assert.equal(/\[redacted|%5Bredacted/i.test(res.script!), false, res.script ?? "")
    })
  })

  describe('CA-W2 Audit #6 D21: framework routing headers are never sealed as capabilities', () => {
    test('a Server Action selector seen in an earlier response stays a literal header with no value_binding edge', () => {
      const ORIGIN = 'https://app.example.test'
      const ACTION = '7f3a9c1e2b4d6f8a0c1e3b5d7f9a1c3e5b7d9f1a'
      const exchanges: RecordedRequestExchange[] = [
        { exchangeId: 'p1', origin: ORIGIN, method: 'GET', pathAndQuery: '/dashboard', status: 200, responseJson: { actions: { save: ACTION } }, timestampMs: 1 },
        { exchangeId: 'p2', origin: ORIGIN, method: 'POST', pathAndQuery: '/dashboard', status: 200, requestHeaders: { 'Next-Action': ACTION, 'Content-Type': 'text/plain;charset=UTF-8' }, requestBody: '["x"]', timestampMs: 2 },
      ]
      const res = compileTraceToKovoVerifyScript({ submission: { title: 'action', vulnClass: 'broken_access_control', exchangeIds: ['p1', 'p2'] }, exchanges, runOrigin: ORIGIN })
      assert.equal(res.ok, true, res.uncompilableReasons.join('; '))
      assert.equal(res.inferredBindings.some(b => b.target.includes('next-action')), false, JSON.stringify(res.inferredBindings))
      assert.equal(/ch\.seal\(|value_binding|capability:/.test(res.script!), false, res.script ?? "")
      assert.ok(res.script!.includes(`"Next-Action": "${ACTION}"`), res.script ?? "")
    })
  })

  describe('CA-W2 Audit #8 D7: dyn-dependent control gets its own fresh unique identifier', () => {
    test('control placed after a read-only bootstrap hop uses uniq_N_ctrl; probe keeps uniq_N', async () => {
      const ORIGIN = 'https://app.example.test'
      const exchanges: RecordedRequestExchange[] = [
        { exchangeId: 'e1', origin: ORIGIN, method: 'GET', pathAndQuery: '/api/signup/bootstrap', status: 200, responseJson: { cohort: 'spring-intake' }, timestampMs: 1 },
        { exchangeId: 'e2', origin: ORIGIN, method: 'POST', pathAndQuery: '/api/register', status: 201, requestJson: { email: 'qa-reg-1@example.test', cohort: 'spring-intake' }, responseJson: { id: 'usr_5512' }, timestampMs: 2 },
      ]
      const res = compileTraceToKovoVerifyScript({ submission: { title: 'register', vulnClass: 'broken_access_control', exchangeIds: ['e1', 'e2'] }, exchanges, runOrigin: ORIGIN })
      assert.equal(res.ok, true, res.uncompilableReasons.join('; '))
      assert.ok(res.warnings.some(w => w.includes('depends on dynamic value(s) from read-only hop(s)')), 'fixture exercises the ctrlUsesDyn branch')
      const sent: Array<{ arm: string; body: Record<string, string> }> = []
      let n = 0
      const send = (arm: string) => async (_target: unknown, opts: Record<string, unknown> = {}) => {
        n += 1; sent.push({ arm, body: opts.body as Record<string, string> })
        return { exchangeId: `ex_${n}`, status: arm === 'control' ? 401 : 200, json: { cohort: 'spring-intake' }, headers: {}, body: '{}' }
      }
      const fn = new Function(res.script!.replace(/^export default\s+/, 'return '))() as (ctx: Record<string, unknown>) => Promise<unknown>
      await fn({
        nonce: 'a1b2c3d4e5f60718', http_send: send('control'),
        chain: () => ({ control: () => undefined, step: send('probe'), seal: async () => 'cap:x', edge: () => undefined, prove: async () => ({ reason: 'ok' }) }),
        result: (r: unknown) => r,
      })
      const ctrl = sent.find(s => s.arm === 'control' && s.body)!, probe = sent.filter(s => s.arm === 'probe' && s.body).at(-1)!
      assert.equal(probe.body.email, 'qa-reg-1a1b2c3d4@example.test')
      assert.equal(ctrl.body.email, 'qa-reg-1ca1b2c3d4@example.test')
      assert.notEqual(ctrl.body.email, probe.body.email)
      assert.equal(ctrl.body.cohort, 'spring-intake', 'dynamic read-only value still flows into the control')
    })
  })

  describe('CA-W2 Audit #8 D1/D3: 2-persona owner→attacker IDOR drafts', () => {
    const ORIGIN = 'https://api.example.test'
    const mk = (ex: Partial<BrokerExchangeRecord> & Pick<BrokerExchangeRecord, 'exchangeId' | 'seq' | 'method' | 'path' | 'status'>): BrokerExchangeRecord => ({ origin: ORIGIN, ...ex })

    test('user-a create is linked as the owner hop of user-b read; anon denied control is paired', () => {
      const brokerExchanges: BrokerExchangeRecord[] = [
        mk({ exchangeId: 'ex_create', seq: 1, method: 'POST', path: '/v1/notes', status: 201, personaId: 'user-a', body: { title: 'q3 plan' }, responseJson: { id: 'note_4821', title: 'q3 plan' } }),
        mk({ exchangeId: 'ex_anon_denied', seq: 2, method: 'GET', path: '/v1/notes/note_4821', status: 401 }),
        mk({ exchangeId: 'ex_read', seq: 3, method: 'GET', path: '/v1/notes/note_4821', status: 200, personaId: 'user-b', responseJson: { id: 'note_4821', title: 'q3 plan' } }),
      ]
      const draft = compileCausalReplayDraft({ brokerExchanges, capabilityNodes: [], terminalExchangeId: 'ex_read' })
      assert.deepEqual(draft.hops.map(h => [h.exchangeId, h.personaId]), [['ex_create', 'user-a'], ['ex_read', 'user-b']])
      assert.equal(draft.control.source, 'observed')
      assert.equal(draft.control.exchangeId, 'ex_anon_denied')
      assert.equal(draft.control.request.personaId, undefined)
    })

    test('same-actor denied control is still preferred over an anon one', () => {
      const brokerExchanges: BrokerExchangeRecord[] = [
        mk({ exchangeId: 'ex_create', seq: 1, method: 'POST', path: '/v1/notes', status: 201, personaId: 'user-a', responseJson: { id: 'note_4821' } }),
        mk({ exchangeId: 'ex_anon_denied', seq: 2, method: 'GET', path: '/v1/notes/note_4821', status: 401 }),
        mk({ exchangeId: 'ex_b_denied', seq: 3, method: 'GET', path: '/v1/notes/note_9999', status: 404, personaId: 'user-b' }),
        mk({ exchangeId: 'ex_read', seq: 4, method: 'GET', path: '/v1/notes/note_4821', status: 200, personaId: 'user-b', responseJson: { id: 'note_4821' } }),
      ]
      const draft = compileCausalReplayDraft({ brokerExchanges, capabilityNodes: [], terminalExchangeId: 'ex_read' })
      assert.equal(draft.control.exchangeId, 'ex_b_denied')
    })

    test('elevated or multi-tenant owners, unrelated objects, and other-persona denied controls are never linked', () => {
      for (const owner of ['admin', 'user-a__tenant2']) {
        const draft = compileCausalReplayDraft({
          brokerExchanges: [
            mk({ exchangeId: 'ex_create', seq: 1, method: 'POST', path: '/v1/notes', status: 201, personaId: owner, responseJson: { id: 'note_4821' } }),
            mk({ exchangeId: 'ex_read', seq: 2, method: 'GET', path: '/v1/notes/note_4821', status: 200, personaId: 'user-b' }),
          ],
          capabilityNodes: [], terminalExchangeId: 'ex_read',
        })
        assert.deepEqual(draft.hops.map(h => h.exchangeId), ['ex_read'], owner)
      }
      const unrelated = compileCausalReplayDraft({
        brokerExchanges: [
          mk({ exchangeId: 'ex_create', seq: 1, method: 'POST', path: '/v1/notes', status: 201, personaId: 'user-a', responseJson: { id: 'note_1111' } }),
          mk({ exchangeId: 'ex_c_denied', seq: 2, method: 'GET', path: '/v1/notes/note_4821', status: 403, personaId: 'user-c' }),
          mk({ exchangeId: 'ex_read', seq: 3, method: 'GET', path: '/v1/notes/note_4821', status: 200, personaId: 'user-b' }),
        ],
        capabilityNodes: [], terminalExchangeId: 'ex_read',
      })
      assert.deepEqual(unrelated.hops.map(h => h.exchangeId), ['ex_read'])
      assert.equal(unrelated.control.source, 'synthesized', 'a different named persona denied control is not borrowed')
    })
  })
})

// Consolidated from tests/v9-ca-w2-corrob-retest.test.ts.
describe('corroborator replay-spec retest/export and host-only trace plane', () => {
  /**
   * CA-W2 D (`ca-w2-corrob-retest`) — hermetic (<5s) class guards for the corroborator → replay_specs → retest/export
   * seam and the v9 host-only trace plane (CA-Audit #10 D2a, D3, D4 replay-spec half, D5):
   *   1. D3: confirmed corroborated findings persist a schema-valid `http_chain` spec (control + probe from the host
   *      differential pair) plus a host-bound `kernelCorroboration` envelope. Export promotes it out of `legacy` only when
   *      the envelope's receipt digest matches the host proof column, so a spec-authored envelope cannot forge it.
   *   2. D5: repeat confirmed `verify_corroborated` calls do not re-count `onConfirmed`, coverage, `ctx.confirmed`, or bus publishes.
   *   3. Telemetry: `v9.option7.corroborated_verify` carries structured non-secret call params for trajectory replay.
   *   4. D4: `preserveAnonSentinelOnProbeSteps` restores the exact synthetic sentinel only on anonymous probe steps,
   *      never copies a real token, and the schema binds the sentinel to anon probe steps (drift-guarded vs. core).
   *   5. D2a: the trace plane keeps non-secret query params and caller headers (CSRF-style) verbatim. It drops broker
   *      placeholders the caller never sent and still scrubs exact named secrets. Custody `brokerReqHeaders` stays strict.
   * Synthetic benign fixtures only.
   */

  const ORIGIN = 'http://127.0.0.1:48177'
  const NOW_MS = Date.UTC(2026, 11, 2, 1, 0, 0)
  const SENTINEL = REPLAY_SPEC_SYNTHETIC_SENTINEL_AUTHORIZATION

  function scaResult(advisoryId: string, route: string): ScaCorrelationResult {
    const app = 'owner/repo/apps/web', lockfile = `${app}/package-lock.json`
    return {
      appRelPath: app, basePath: '', surfaces: [], counts: { confirmed: 1, plausible: 0, dependencyOnly: 0 }, filesInspected: 2, truncated: false,
      scan: {
        appRelPath: app, repoRoot: '/tmp', lockfiles: [lockfile], appManifests: [`${app}/package.json`], dependencies: [],
        vulnerabilities: [{
          ecosystem: 'npm', packageName: 'widget-kit', installedVersion: '1.4.0', fixedVersion: '1.5.0', matchedRange: { introduced: '1.0.0', fixed: '1.5.0' },
          advisoryId, cveIds: [advisoryId], severity: 'high', vulnClass: 'auth_bypass', title: 'Synthetic advisory (test fixture)', lockfile, dev: false, direct: true, source: 'trivy',
        }],
        trivy: { status: 'ok', runs: [] }, warnings: [],
      } as unknown as ScaCorrelationResult['scan'],
      leads: [{
        id: 'lead-0', advisoryId, cveIds: [advisoryId], ecosystem: 'npm', packageName: 'widget-kit', installedVersion: '1.4.0', fixedVersion: '1.5.0',
        severity: 'high', vulnClass: 'auth_bypass', advisoryTitle: 'Synthetic advisory (test fixture)', source: 'trivy', matchStrength: 'confirmed_config_match',
        requiredSurfaces: [], missingSurfaces: [],
        configEvidence: [{ file: lockfile, line: 1, detail: 'pins widget-kit@1.4.0' }, { file: `${app}/src/feature.ts`, line: 3, detail: 'feature enabled' }],
        candidateRoutes: [{ method: 'POST', path: route, purpose: 'export' }], requiredAuthState: 'anon', verificationHint: 'control vs. variant differential', priority: 100,
      }],
    } as unknown as ScaCorrelationResult
  }

  function harness() {
    const workDir = mkdtempSync(join(tmpdir(), 'kovo-ca-w2-corrob-'))
    const store = new Store(join(workDir, 'data'))
    const project = store.createProject({ requestId: randomUUID(), name: 'ca-w2-corrob', seeds: [ORIGIN], environment: 'local-lab' })
    const run = store.run(store.createRun(newRun.parse({ requestId: randomUUID(), projectId: project.id, goal: 'corroborated retest seam', capabilityTier: 2 })).id)
    const assignment = store.makeWorker(run, 'investigation', run.candidates[0], 'ca-w2-corrob', 'test')
    const reported: string[] = []
    const coverage = createV9CoverageLedger({ storage: store, recordCoverage: (_r: unknown, c: { status: string }) => { reported.push(c.status) } } as unknown as Parameters<typeof createV9CoverageLedger>[0], run, assignment.id)
    const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
    const origEvent = store.event.bind(store)
    store.event = ((runId: string, kind: string, message: string, detail?: Record<string, unknown>) => {
      events.push({ kind, detail: detail ?? {} })
      return origEvent(runId, kind, message, detail as never)
    }) as typeof store.event
    const recordedExchanges: RecordedRequestExchange[] = []
    const exchangeMeta = new Map<string, HostExchangeCustodyMeta>()
    let ts = NOW_MS
    const exchange = (pathAndQuery: string, status: number, body: string, mediaType: string): string => {
      const saved = store.recordExchange({
        runId: run.id, assignmentId: assignment.id, scopeRevision: run.scopeRevision, origin: ORIGIN, finalOrigin: ORIGIN, redirectOrigins: [],
        method: 'POST', pathAndQuery, personaHandle: null, status, mediaType, reqHeaders: {}, respHeaders: { 'content-type': mediaType }, body, durationMs: 1, secrets: [],
      })
      ts += 500
      recordedExchanges.push({
        exchangeId: saved.id, origin: ORIGIN, method: 'POST', pathAndQuery, status, mediaType,
        requestHeaders: { 'content-type': 'application/json', accept: 'application/json' }, requestBody: '{"format":"csv"}',
        responseHeaders: { 'content-type': mediaType }, responseBody: body, timestampMs: ts,
      })
      return saved.id
    }
    const confirmedIds: string[] = []
    const verifier = createV9CorroboratedVerifier({
      storage: store, run, assignment, secrets: [], coverage, inScopeOrigins: [ORIGIN], recordedExchanges, exchangeMeta, repoDir: null,
      now: () => NOW_MS, precomputedScaResults: [scaResult('CVE-2026-92001', '/api/widgets/export')], onConfirmed: id => { confirmedIds.push(id) },
    })
    const cleanup = (): void => { store.close(); rmSync(workDir, { recursive: true, force: true }) }
    return { store, run, verifier, exchange, events, confirmedIds, reported, cleanup }
  }

  describe('CA-W2 D: corroborated replay spec, repeat-call dedup, telemetry', () => {
    it('persists a schema-valid control+probe http_chain with a host-bound kernelCorroboration envelope and dedups repeat calls', async () => {
      const h = harness()
      try {
        const live = h.exchange('/api/widgets/export', 200, '{"ok":true}', 'application/json')
        const neg = h.exchange('/api/widgets/zz-missing', 404, 'Not Found', 'text/plain')
        const req = { kind: 'sca_corroborated_cve' as const, advisoryId: 'CVE-2026-92001', packageName: 'widget-kit', liveExchangeId: live, negativeControlExchangeId: neg, expectedRoutePattern: '/api/widgets/export' }
        const first = await h.verifier(req)
        assert.equal(first.verified, true, `${first.rejectedBy}: ${first.reason}`)
        assert.equal(first.duplicate, undefined)

        const finding = h.store.queryFindings(h.run.id).find(f => f.id === first.findingId)!
        const row = h.store.getReplaySpec(h.run.id, finding.replaySpecId!)
        const parsed = httpChainReplaySpecSchema.safeParse(row.spec)
        assert.equal(parsed.success, true, parsed.success ? '' : parsed.error.issues.map(i => i.message).join('; '))
        const steps = parsed.success ? parsed.data.steps : []
        assert.deepEqual(steps.map(s => s.role), ['control', 'probe'])
        assert.equal(steps[0]!.request.pathAndQuery, '/api/widgets/zz-missing')
        assert.equal(steps[0]!.expectedStatus, 404)
        assert.equal(steps[1]!.request.pathAndQuery, '/api/widgets/export')
        assert.equal(steps[1]!.expectedStatus, 200)
        assert.deepEqual(steps[1]!.request.jsonBody, { format: 'csv' })
        assert.equal(parsed.success && parsed.data.kernelCorroboration?.oracleId, 'sca_corroborated_cve')

        // Export currency: promoted only when bound to the host-written proof column on the same row.
        const bound = summarizeVerifiedReplaySpec(row.spec, { proofKind: row.proofKind, proofRuntime: row.proofRuntime, proofScriptSha256: row.proofScriptSha256 })
        assert.equal(bound.currency, 'kernel_oracle')
        assert.equal(bound.verificationTier, 'runtime')
        assert.equal(summarizeVerifiedReplaySpec(row.spec).currency, 'legacy', 'unbound (spec-authored) envelope must stay legacy')
        assert.equal(summarizeVerifiedReplaySpec(row.spec, { proofScriptSha256: 'f'.repeat(64) }).currency, 'legacy')

        // D5: repeat confirmed calls neither re-count nor re-report.
        const second = await h.verifier(req)
        assert.equal(second.verified, true)
        assert.equal(second.duplicate, true)
        assert.equal(second.findingId, first.findingId)
        assert.deepEqual(h.confirmedIds, [first.findingId])
        assert.equal(h.store.queryFindings(h.run.id).filter(f => f.id === first.findingId).length, 1)

        // Tool executor: no duplicate ctx.confirmed entry / bus publish across repeat calls.
        const confirmed: Array<{ findingId: string }> = [], published: unknown[] = []
        const ctx = {
          deps: { corroboratedVerifier: h.verifier }, resolveHostExchangeId: (id: string) => id, confirmed, allowedOrigins: [ORIGIN],
          bus: { publish: (e: unknown) => { published.push(e) } },
        }
        const asset = { assetId: 'asset-1', invariants: [] }
        const outA = JSON.parse(await executeVerifyCorroborated(ctx as never, asset as never, { tool: 'verify_corroborated', ...req }))
        const outB = JSON.parse(await executeVerifyCorroborated(ctx as never, asset as never, { tool: 'verify_corroborated', ...req }))
        assert.equal(outA.verified, true)
        assert.equal(outB.duplicate, true)
        assert.equal(confirmed.length, 0, 'already-persisted finding is never re-pushed')
        assert.equal(published.length, 0)

        // Telemetry: structured, non-secret call params for deterministic trajectory replay.
        const ev = h.events.filter(e => e.kind === 'v9.option7.corroborated_verify')
        assert.ok(ev.length >= 2)
        assert.deepEqual(ev[0]!.detail.params, {
          kind: 'sca_corroborated_cve', advisoryId: 'CVE-2026-92001', packageName: 'widget-kit', expectedRoutePattern: '/api/widgets/export', method: 'POST', path: '/api/widgets/export',
        })
      } finally { h.cleanup() }
    })

    it('emits signed-url / xff params and builds a schema-valid xff control vs. spoofed-probe spec without credentials or placeholders', () => {
      assert.deepEqual(
        corroboratedVerifyEventParams({ kind: 'signed_url_upload_policy', handlerFile: 'svc/src/routes/upload.ts', handlerSymbol: 'mintUpload', liveExchangeId: 'x1' }, { method: 'post', path: '/api/uploads/sign?draft=1' }),
        { kind: 'signed_url_upload_policy', handlerFile: 'svc/src/routes/upload.ts', handlerSymbol: 'mintUpload', method: 'POST', path: '/api/uploads/sign' },
      )
      assert.deepEqual(corroboratedVerifyEventParams({ kind: 'xff_ratelimit_bypass', baselineExchangeIds: ['a', 'b', 'c'], spoofedExchangeId: 'd', spoofedFollowUpExchangeId: 'e', postSpoofControlExchangeId: 'f' }, { method: 'POST', path: '/api/login' }),
        { kind: 'xff_ratelimit_bypass', method: 'POST', path: '/api/login' })

      const base = { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/login', mediaType: 'application/json', timestampMs: NOW_MS, personaPrivilege: 'anon' as const, personaHandle: 'anon' }
      const control = { ...base, exchangeId: 'ex-ctrl', status: 429, requestHeaders: { 'content-type': 'application/json', cookie: '[redacted]', 'x-csrf-token': '[redacted]' }, requestBody: '{"user":"probe-user","pass":"wrong-1"}' }
      const probe = { ...base, exchangeId: 'ex-spoof', status: 401, requestHeaders: { 'content-type': 'application/json', 'x-forwarded-for': '203.0.113.7', host: '127.0.0.1' }, requestBody: '{"user":"probe-user","pass":"wrong-2"}' }
      const outcome = {
        confirmed: true, oracleId: 'xff_ratelimit_bypass', verdict: { confirmed: true, oracleId: 'xff_ratelimit_bypass', reason: 'ok', rejectedBy: null, missingEvidence: [], evidence: {} },
        exchangeIds: ['ex-ctrl', 'ex-spoof'], origin: ORIGIN, method: 'POST', path: '/api/login', vulnClass: 'xff_ratelimit_bypass', cwe: 'CWE-307',
        category: 'rate_limit_bypass', severity: 'medium', title: 'X-Forwarded-For rate-limit bypass on POST /api/login', replayPair: { control, probe },
      } as unknown as ModernSaasCorroborationOutcome
      const spec = buildCorroboratedReplaySpec(outcome, { receiptSha256: 'a'.repeat(64), confirmedAt: NOW_MS, secrets: [] })
      assert.equal(spec.kind, 'http_chain')
      const steps = spec.kind === 'http_chain' ? spec.steps : []
      assert.deepEqual(steps[0]!.request.headers, { 'content-type': 'application/json' }, 'credential + placeholder headers dropped')
      assert.deepEqual(steps[1]!.request.headers, { 'content-type': 'application/json', 'x-forwarded-for': '203.0.113.7' })
      assert.equal(steps[0]!.request.persona, undefined)
      assert.throws(() => buildCorroboratedReplaySpec({ ...outcome, replayPair: undefined }, { receiptSha256: 'a'.repeat(64), confirmedAt: NOW_MS, secrets: [] }))
    })
  })

  describe('CA-W2 D4: exact anonymous-probe sentinel in persisted replay specs', () => {
    const step = (id: string, role: 'control' | 'probe' | 'setup', extra: Record<string, unknown> = {}) => ({
      id, role, description: `${role} step`,
      request: { origin: ORIGIN, method: 'GET' as const, pathAndQuery: '/api/admin/stats', followRedirects: false, ...extra } as {
        origin: string; method: 'GET'; pathAndQuery: string; followRedirects: boolean; headers?: Record<string, string>; persona?: string; session?: string
      },
    })
    type StepFixture = ReturnType<typeof step>
    const spec = (steps: StepFixture[]) => ({
      version: 1 as const, kind: 'http_chain' as const, spaCatchallControl: false, origin: ORIGIN, title: 'Auth guard presence-only check',
      category: 'broken-access-control', cwe: 'CWE-287', severity: 'high' as const, severityRationale: 'Header presence bypass.', impact: 'Unauthenticated access.',
      remediation: 'Validate the bearer token.', recheckInstructions: 'Replay control and probe.', steps,
    })

    it('drift guard: replay-spec sentinel predicate matches the core predicate exactly', () => {
      const corpus: Array<[string, string]> = [
        ['Authorization', SENTINEL], ['authorization', 'bearer kovo-invalid-probe'], ['Authorization', 'Bearer\tkovo-invalid-probe'],
        ['Authorization', ' Bearer kovo-invalid-probe'], ['Authorization', 'Bearer kovo-invalid-probe '], ['Authorization', 'Bearer kovo-invalid-probe2'],
        ['Authorization', 'Bearer eyJhbGciOiJIUzI1NiJ9.e30.sig'], ['Authorization', 'Basic a292bw=='], ['Cookie', SENTINEL], ['X-Auth', SENTINEL],
        ['Authorization', 'Bearer kovo-invalid-probe\r\nX: y'], ['Authorization', ''],
      ]
      for (const [name, value] of corpus) assert.equal(isReplaySpecSentinelAuthorization(name, value), isSyntheticSentinelAuthorizationHeader(name, value), `${name}: ${JSON.stringify(value)}`)
    })

    it('restores the sentinel only on anonymous probe steps whose recorded credentials are exactly the sentinel', () => {
      const draft = spec([step('control', 'control'), step('hop_1', 'probe', { headers: { accept: 'application/json' } })])
      const out = preserveAnonSentinelOnProbeSteps(draft, new Map([['hop_1', { authorization: SENTINEL, accept: 'application/json' }]]))
      assert.deepEqual(out.steps[1]!.request.headers, { accept: 'application/json', authorization: SENTINEL })
      assert.equal(out.steps[0]!.request.headers, undefined, 'control stays the bare anonymous request')
      assert.equal(httpChainReplaySpecSchema.safeParse(out).success, true)

      // Real tokens, sentinel+cookie, persona hops, and control steps never get the header.
      const cases: Array<[Record<string, string>, StepFixture]> = [
        [{ authorization: 'Bearer eyJhbGciOiJIUzI1NiJ9.e30.sig' }, step('hop_1', 'probe')],
        [{ authorization: SENTINEL, cookie: 'sid=abc' }, step('hop_1', 'probe')],
        [{ authorization: SENTINEL }, step('hop_1', 'probe', { persona: 'member-a' })],
        [{ authorization: SENTINEL }, step('hop_1', 'control')],
      ]
      for (const [sent, s] of cases) {
        const unchanged = spec([step('control', 'control'), s])
        assert.equal(preserveAnonSentinelOnProbeSteps(unchanged, new Map([['hop_1', sent]])), unchanged)
      }
    })

    it('schema binds the sentinel to anonymous probe steps and still rejects real Authorization values', () => {
      const ok = (steps: StepFixture[]) => httpChainReplaySpecSchema.safeParse(spec(steps)).success
      assert.equal(ok([step('control', 'control'), step('p', 'probe', { headers: { Authorization: SENTINEL } })]), true)
      assert.equal(ok([step('control', 'control', { headers: { authorization: SENTINEL } }), step('p', 'probe')]), false, 'not on control')
      assert.equal(ok([step('control', 'control'), step('p', 'probe', { persona: 'member-a', headers: { authorization: SENTINEL } })]), false, 'not with a persona')
      assert.equal(ok([step('control', 'control'), step('p', 'probe', { session: 'ctrl_clean', headers: { authorization: SENTINEL } })]), false, 'not with a session jar')
      assert.equal(ok([step('control', 'control'), step('p', 'probe', { headers: { authorization: 'Bearer eyJhbGciOiJIUzI1NiJ9.e30.sig' } })]), false)
      assert.equal(ok([step('control', 'control'), step('p', 'probe', { headers: { cookie: 'sid=abc' } })]), false)
    })
  })

  describe('CA-W2 D2a: v9 trace plane keeps non-secret query/headers verbatim and scrubs exact named secrets', () => {
    const brokerResult = (over: Record<string, unknown> = {}) => ({
      origin: ORIGIN, method: 'POST', pathAndQuery: '/api/reset/confirm?[redacted]&lang=en', personaHandle: 'member-a', status: 200, mediaType: 'application/json',
      reqHeaders: { 'X-CSRF-Token': '[redacted]', 'X-Request-Id': 'rid-1', Authorization: '[redacted]', 'X-Injected-Csrf': '[redacted]' }, bodySha256: 'b'.repeat(64), ...over,
    })
    const secrets = [{ value: 'persona-secret-value-123', placeholder: '[redacted:member-a]' }]

    it('persona hop: overlays caller headers, drops un-sent broker placeholders, keeps raw non-secret query, scrubs named secrets', () => {
      const { recorded, meta } = captureV9ExchangeCustody({
        exchangeId: 'ex-1', usePersona: true, principalId: 'member-a', principalTier: 'low',
        sentRequestHeaders: { 'X-CSRF-Token': 'csrf-abc-123', 'X-Note': 'persona-secret-value-123', authorization: 'Bearer caller-supplied' },
        sentPathAndQuery: '/api/reset/confirm?token=rst-9f8e7d6c5b4a&lang=en&k=persona-secret-value-123', secrets,
        responseBody: '{}', responseHeaders: {}, timestampMs: NOW_MS, brokerResult: brokerResult(),
      })
      assert.equal(recorded.pathAndQuery, '/api/reset/confirm?token=rst-9f8e7d6c5b4a&lang=en&k=[redacted:member-a]')
      assert.equal(recorded.requestHeaders!['x-csrf-token'], 'csrf-abc-123')
      assert.equal(recorded.requestHeaders!['x-note'], '[redacted:member-a]')
      assert.equal(recorded.requestHeaders!['x-request-id'], 'rid-1')
      assert.equal('x-injected-csrf' in recorded.requestHeaders!, false, 'broker-injected placeholder dropped so replay re-injects')
      assert.equal(recorded.requestHeaders!.authorization, '[redacted]', 'persona-owned credential never taken from the caller')
      assert.equal(recorded.persona, 'member-a')
      // Custody plane stays strictly broker-observed.
      assert.deepEqual(meta.brokerReqHeaders, { 'x-csrf-token': '[redacted]', 'x-request-id': 'rid-1', authorization: '[redacted]', 'x-injected-csrf': '[redacted]' })
    })

    it('anon hop keeps the exact sentinel; legacy callers without sentPathAndQuery keep the broker path', () => {
      const { recorded } = captureV9ExchangeCustody({
        exchangeId: 'ex-2', usePersona: false, sentRequestHeaders: { Authorization: SENTINEL },
        responseBody: '{}', responseHeaders: {}, timestampMs: NOW_MS, brokerResult: brokerResult({ personaHandle: null, reqHeaders: { authorization: SENTINEL } }),
      })
      assert.equal(recorded.requestHeaders!.authorization, SENTINEL)
      assert.equal(recorded.pathAndQuery, '/api/reset/confirm?[redacted]&lang=en')
      assert.equal(recorded.persona, undefined)
    })
  })
})

// Consolidated from tests/r3-02b-scorer-batch.test.ts.
describe('per-run ledger emission and scorer batch fixes', () => {
  /**
   * R3-02 Stream B + Forensic Live-M2 Fixes:
   *  1. Default per-run ledger emission (`appendPerRunLedgerRow` under `KOVO_LEDGER_ROOT`) + `--no-ledger`
   *     escape hatch + `--ledger`/`--promote-ledger` promotion across Execution runners
   *     (`benchmark-realistic.ts`, `benchmark-agentic-matrix.ts`; the retired `benchmark-multihop.ts` legs
   *     were removed in Benchmarks v2 P2).
   *  2. Observed `run.effective_config` enforcement (never fabricating `effectiveConfig` from caller args;
   *     marking rows `INVALID` when observed config is absent).
   *  3. `waitForTerminal` fail-fast when `Execution.isStopped` flips true while a run is non-terminal.
   *  4. `scripts/batch-boundary.sh --dry-run` dirty-tree guard, plan output, and salt non-leakage.
   */

  const REPO_ROOT = resolve(import.meta.dirname, '..')
  const HEAD_SHA = resolveGitState(REPO_ROOT).gitSha
  const HASH_A = 'a'.repeat(64)

  function makeTmpDir(t: { after: (fn: () => void) => void }, prefix: string): string {
    const dir = mkdtempSync(join(tmpdir(), prefix))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    return dir
  }

  function makeObservedConfig(overrides: Partial<Parameters<typeof computeEffectiveConfig>[0]> = {}) {
    return computeEffectiveConfig({
      observed: {
        environment: 'local-lab',
        environmentMode: 'ephemeral_lab',
        tier: 3,
        approvalPolicy: 'auto_review',
        deterministicOnly: true,
        wordlistOn: false,
        proofReceiptMode: 'strict',
        workerImageId: 'sha256:1111111111111111111111111111111111111111111111111111111111111111',
        workerSourceHash: '0123456789abcdef0123456789abcdef01234567',
        sdkVersion: VERIFY_RPC_SDK_VERSION,
      },
      deterministicOnly: true,
      environment: 'local-lab',
      approvalPolicy: 'auto_review',
      wordlistOn: false,
      verifierBackend: 'docker',
      mode: 'grey-box',
      env: {},
      ...overrides,
    })
  }

  function makeSyntheticScorecard(overrides: Partial<Scorecard> = {}): Scorecard {
    return {
      app: 'acme-saas',
      seed: 1,
      seedSet: 'dev',
      mode: 'grey-box',
      targets: 10,
      confirmed: 4,
      recall: 0.4,
      precision: 1,
      strictPrecision: 1,
      decoys: 2,
      decoyFalsePositives: 0,
      unmatchedFalsePositives: 0,
      totalCostUsd: 0,
      vulns: [
        { siteId: 'site-1', outcome: 'confirmed' } as Scorecard['vulns'][number],
        { siteId: 'site-2', outcome: 'missed' } as Scorecard['vulns'][number],
      ],
      funnel: {
        targetVulns: 10,
        surfaceDiscovered: 12,
        hypothesisFormed: 6,
        signalObserved: 5,
        specSubmitted: 4,
        zeroLlmConfirmed: 4,
      },
      failureBuckets: {} as Scorecard['failureBuckets'],
      ...overrides,
    } as Scorecard
  }

  describe('R3-02b: default per-run ledger emission & observed effective_config enforcement', () => {
    test('1. CLI parsers default per-run ledger ON, accept --no-ledger, and reject --no-ledger + --ledger', () => {
      const rDef = parseRealisticArgs(['--app', 'acme-saas'], {})
      assert.equal(rDef.noLedger, undefined)
      assert.equal(rDef.ledgerPath, undefined)
      assert.equal(parseRealisticArgs(['--app', 'acme-saas', '--no-ledger'], {}).noLedger, true)
      assert.throws(() => parseRealisticArgs(['--no-ledger', '--ledger'], {}), /--no-ledger/)

      const aDef = parseMatrixArgs(['--no-llm'], {})
      assert.equal(aDef.noLedger, undefined)
      assert.equal(parseMatrixArgs(['--no-llm', '--no-ledger'], {}).noLedger, true)
      assert.throws(() => parseMatrixArgs(['--no-ledger', '--ledger'], {}), /--no-ledger/)
    })

    test('2. resolveObservedEffectiveConfigForRunner never fabricates effectiveConfig when observed is null, and fails closed on mismatch', () => {
      const missing = resolveObservedEffectiveConfigForRunner({
        observed: null,
        deterministicOnly: true,
        wordlistOn: false,
        verifierBackend: 'docker',
        mode: 'grey-box',
      })
      assert.equal(missing.observed, false)
      assert.equal(missing.effectiveConfig, undefined)
      assert.equal(missing.effectiveConfigHash, MISSING_OBSERVED_EFFECTIVE_CONFIG_HASH)

      const valid = resolveObservedEffectiveConfigForRunner({
        observed: {
          environment: 'local-lab',
          approvalPolicy: 'auto_review',
          deterministicOnly: true,
          wordlistOn: false,
          sdkVersion: VERIFY_RPC_SDK_VERSION,
        },
        deterministicOnly: true,
        wordlistOn: false,
        verifierBackend: 'docker',
        mode: 'grey-box',
      })
      assert.equal(valid.observed, true)
      assert.ok(valid.effectiveConfig)
      assert.equal(valid.effectiveConfig.wordlistOn, false)

      assert.throws(
        () => resolveObservedEffectiveConfigForRunner({
          observed: {
            environment: 'local-lab',
            approvalPolicy: 'auto_review',
            deterministicOnly: true,
            wordlistOn: true,
            sdkVersion: VERIFY_RPC_SDK_VERSION,
          },
          deterministicOnly: true,
          wordlistOn: false,
          verifierBackend: 'docker',
          mode: 'grey-box',
        }),
        (err: unknown) => err instanceof EffectiveConfigMismatchError,
      )
    })

    test('3. benchmark-realistic & benchmark-agentic-matrix write per-run ledger rows by default, honor --no-ledger, and mark missing observed effectiveConfig INVALID', (t) => {
      const dir = makeTmpDir(t, 'r3-02b-ledger-')
      const runsDir = join(dir, 'runs')
      const committedLedger = join(dir, 'committed.jsonl')
      const cfg = makeObservedConfig()

      // (a) realistic-bench default per-run write with observed config -> VALID + promotes cleanly
      const rOk = writeRealisticCellLedgerRow({
        scorecard: makeSyntheticScorecard(),
        app: 'acme-saas',
        split: 'dev',
        mode: 'grey-box',
        llm: 'deterministic-no-llm',
        seed: 1,
        recordedAt: '2026-11-26T01:00:00.000Z',
        gitSha: HEAD_SHA,
        dirty: false,
        benchmarkVersion: HASH_A,
        effectiveConfigHash: cfg.effectiveConfigHash,
        effectiveConfig: cfg.effectiveConfig,
        observedEffectiveConfig: true,
        inert: false,
        conventionalWordlist: false,
        durationMs: 4_000,
        runsDir,
        runId: 'r-ok',
        promoteLedgerPath: committedLedger,
      })
      assert.ok(rOk.perRunPath && existsSync(rOk.perRunPath))
      assert.equal(rOk.row?.status, 'VALID')
      assert.equal(rOk.row?.effectiveConfig?.wordlistOn, false)
      assert.equal(readLedgerRows(committedLedger).length, 1)

      // (b) realistic-bench missing observed config -> INVALID, no fabricated effectiveConfig, never promoted
      const rMissing = writeRealisticCellLedgerRow({
        scorecard: makeSyntheticScorecard(),
        app: 'shopflow',
        split: 'dev',
        mode: 'grey-box',
        llm: 'deterministic-no-llm',
        seed: 1,
        recordedAt: '2026-11-26T01:01:00.000Z',
        gitSha: HEAD_SHA,
        dirty: false,
        benchmarkVersion: HASH_A,
        effectiveConfigHash: MISSING_OBSERVED_EFFECTIVE_CONFIG_HASH,
        effectiveConfig: undefined,
        observedEffectiveConfig: false,
        inert: false,
        conventionalWordlist: false,
        durationMs: 4_000,
        runsDir,
        runId: 'r-missing',
        promoteLedgerPath: committedLedger,
      })
      assert.equal(rMissing.row?.status, 'INVALID')
      assert.equal(rMissing.row?.effectiveConfig, undefined)
      assert.equal(rMissing.row?.reportable, false)
      assert.ok(rMissing.row?.notes?.includes('missing_observed_effective_config'))
      assert.equal(readLedgerRows(committedLedger).length, 1, 'INVALID row must NOT be promoted')

      // (c) realistic-bench --no-ledger writes nothing
      const rSuppressed = writeRealisticCellLedgerRow({
        scorecard: makeSyntheticScorecard(),
        app: 'opsportal',
        split: 'dev',
        mode: 'grey-box',
        llm: 'deterministic-no-llm',
        seed: 1,
        recordedAt: '2026-11-26T01:02:00.000Z',
        gitSha: HEAD_SHA,
        dirty: false,
        benchmarkVersion: HASH_A,
        effectiveConfigHash: cfg.effectiveConfigHash,
        effectiveConfig: cfg.effectiveConfig,
        observedEffectiveConfig: true,
        inert: false,
        conventionalWordlist: false,
        durationMs: 4_000,
        noLedger: true,
        runsDir,
        runId: 'r-none',
      })
      assert.equal(rSuppressed.perRunPath, null)
      assert.equal(existsSync(join(runsDir, 'r-none.jsonl')), false)

      // (e) benchmark-agentic-matrix propagates observed effectiveConfig from meta.json and rejects missing observed config
      const matrixOut = join(dir, 'matrix-out')
      const cellWithObs: MatrixCell = { app: 'acme-saas', seed: 1, mode: 'grey-box', seedSet: 'dev', label: 'acme-saas-seed1-grey-box' }
      const cellNoObs: MatrixCell = { app: 'shopflow', seed: 1, mode: 'grey-box', seedSet: 'dev', label: 'shopflow-seed1-grey-box' }
      mkdirSync(join(matrixOut, cellWithObs.label), { recursive: true })
      mkdirSync(join(matrixOut, cellNoObs.label), { recursive: true })
      writeFileSync(join(matrixOut, cellWithObs.label, `${cellWithObs.label}.json`), JSON.stringify({
        app: 'acme-saas', seed: 1, targets: 10, confirmed: 3, precision: 1, decoyFalsePositives: 0, unmatchedFalsePositives: 0, totalCostUsd: 0,
      }))
      writeFileSync(join(matrixOut, cellWithObs.label, `${cellWithObs.label}.meta.json`), JSON.stringify({
        model: { mode: 'deterministic-no-llm' },
        workerSessions: false,
        inert: false,
        effectiveConfigObserved: true,
        effectiveConfigHash: cfg.effectiveConfigHash,
        effectiveConfig: cfg.effectiveConfig,
        workerImageId: cfg.effectiveConfig.workerImageId,
        workerSourceHash: cfg.effectiveConfig.workerSourceHash,
        sdkVersion: VERIFY_RPC_SDK_VERSION,
      }))
      writeFileSync(join(matrixOut, cellNoObs.label, `${cellNoObs.label}.json`), JSON.stringify({
        app: 'shopflow', seed: 1, targets: 10, confirmed: 2, precision: 1, decoyFalsePositives: 0, unmatchedFalsePositives: 0, totalCostUsd: 0,
      }))
      writeFileSync(join(matrixOut, cellNoObs.label, `${cellNoObs.label}.meta.json`), JSON.stringify({
        model: { mode: 'deterministic-no-llm' },
        workerSessions: false,
        inert: false,
      }))

      const collectedObs = collectAgenticCellResult(cellWithObs, { outDir: matrixOut, noLlm: true }, { exitCode: 0, runtimeMs: 500, output: '' })
      const collectedNoObs = collectAgenticCellResult(cellNoObs, { outDir: matrixOut, noLlm: true }, { exitCode: 0, runtimeMs: 500, output: '' })
      assert.equal(collectedObs.effectiveConfigObserved, true)
      assert.equal(collectedObs.effectiveConfigHash, cfg.effectiveConfigHash)
      assert.equal(collectedNoObs.effectiveConfigObserved, false)

      const aWritten = writeAgenticMatrixLedgerRows({
        results: [collectedObs, collectedNoObs],
        recordedAt: '2026-11-26T01:05:00.000Z',
        gitSha: HEAD_SHA,
        dirty: false,
        benchmarkVersion: HASH_A,
        effectiveConfigHash: MISSING_OBSERVED_EFFECTIVE_CONFIG_HASH,
        certifying: false,
        runsDir,
        runId: 'a-run',
      })
      const aRows = readLedgerRows(aWritten.perRunPath)
      assert.equal(aRows.length, 2)
      assert.equal(aRows[0]!.status, 'VALID')
      assert.equal(aRows[0]!.effectiveConfigHash, cfg.effectiveConfigHash)
      assert.equal(aRows[1]!.status, 'INVALID')
      assert.equal(aRows[1]!.effectiveConfig, undefined)
      assert.ok(aRows[1]!.notes?.includes('missing_observed_effective_config'))

      const aSuppressed = writeAgenticMatrixLedgerRows({
        results: [collectedObs],
        recordedAt: '2026-11-26T01:06:00.000Z',
        gitSha: HEAD_SHA,
        dirty: false,
        benchmarkVersion: HASH_A,
        effectiveConfigHash: cfg.effectiveConfigHash,
        certifying: false,
        noLedger: true,
        runsDir,
        runId: 'a-none',
      })
      assert.equal(aSuppressed.perRunPath, '')
      assert.equal(existsSync(join(runsDir, 'a-none.jsonl')), false)
    })
  })

  describe('R3-02b: per-cell teardown isolation & waitForTerminal fail-fast', () => {
    test('5. waitForTerminal fails fast when isEngineStopped() returns true on a non-terminal run, and succeeds when already terminal', async (t) => {
      const { storage } = makeStore(t, 'r3-02b-wait-')
      const { runId } = await setupApprovedRun(storage, { budgetRequests: 300 })
      const farDeadline = Date.now() + 30 * 60_000

      for (const [label, waitFn] of [
        ['benchmark-realistic', waitForRealisticTerminal],
      ] as const) {
        const t0 = Date.now()
        await assert.rejects(
          () => waitFn({
            storage,
            runId,
            deadlineAt: farDeadline,
            isEngineStopped: () => true,
          }),
          /Execution engine stopped unexpectedly/,
          `${label} waitForTerminal must fail fast when engine stops unexpectedly`,
        )
        assert.ok(Date.now() - t0 < 2_000, `${label} waitForTerminal must fail fast (<2s), not spin to deadline`)
      }

      // Once the run reaches a terminal status, isEngineStopped() === true returns cleanly without throwing
      storage.command({ requestId: 'req-stop-terminal', runId, action: 'stop' })
      const res = await waitForRealisticTerminal({
        storage,
        runId,
        deadlineAt: farDeadline,
        isEngineStopped: () => true,
      })
      assert.equal(res.timedOut, false)
      assert.equal(res.status, 'stopped')
    })
  })

  describe('R3-02b: scripts/batch-boundary.sh orchestration & guards', () => {
    test('6. batch-boundary.sh refuses dirty trees without --allow-dirty, prints full plan on --dry-run, and never leaks held-out salt', (t) => {
      const repoDir = makeTmpDir(t, 'r3-02b-batch-repo-')
      const git = (args: string[]) =>
        execFileSync('git', args, {
          cwd: repoDir,
          encoding: 'utf8',
          env: {
            ...process.env,
            GIT_AUTHOR_NAME: 'Kovo Test',
            GIT_AUTHOR_EMAIL: 'test@kovo.local',
            GIT_COMMITTER_NAME: 'Kovo Test',
            GIT_COMMITTER_EMAIL: 'test@kovo.local',
          },
        }).trim()

      git(['init', '-b', 'main'])
      mkdirSync(join(repoDir, 'scripts'), { recursive: true })
      writeFileSync(join(repoDir, 'scripts/batch-boundary.sh'), readFileSync(join(REPO_ROOT, 'scripts/batch-boundary.sh'), 'utf8'))
      writeFileSync(join(repoDir, 'scripts/render-verification-tables.ts'), '// stub\n')
      git(['add', '.'])
      git(['commit', '-m', 'init'])

      const sentinelSalt = 'super-secret-test-salt-never-print-0123456789abcdef'

      // (a) Clean repo --dry-run succeeds, marks certifying=true, and lists all orchestration steps
      const cleanRes = spawnSync(
        'bash',
        ['scripts/batch-boundary.sh', '--dry-run', '--heldout-seeds', '1000101,1000102,1000103'],
        {
          cwd: repoDir,
          encoding: 'utf8',
          env: { ...process.env, KOVO_RB_HELDOUT_SALT: sentinelSalt },
        },
      )
      assert.equal(cleanRes.status, 0, `expected clean --dry-run PASS: ${cleanRes.stderr}`)
      assert.match(cleanRes.stdout, /certifying:\s+true/)
      assert.match(cleanRes.stdout, /dev --no-llm:/)
      assert.match(cleanRes.stdout, /dev agentic:/)
      assert.match(cleanRes.stdout, /held-out --no-llm:/)
      assert.match(cleanRes.stdout, /held-out agentic:/)
      assert.match(cleanRes.stdout, /promoteLedgerRows:/)
      assert.match(cleanRes.stdout, /regression-floor\.sh/)
      assert.match(cleanRes.stdout, /render-verification-tables\.ts/)
      assert.equal(cleanRes.stdout.includes(sentinelSalt), false, 'held-out salt MUST NEVER appear in stdout')
      assert.equal(cleanRes.stderr.includes(sentinelSalt), false, 'held-out salt MUST NEVER appear in stderr')

      // (b) Dirty tree without --allow-dirty fails closed even under --dry-run
      writeFileSync(join(repoDir, 'dirty.txt'), 'uncommitted\n')
      const dirtyFail = spawnSync(
        'bash',
        ['scripts/batch-boundary.sh', '--dry-run', '--heldout-seeds', '1000101,1000102,1000103'],
        { cwd: repoDir, encoding: 'utf8' },
      )
      assert.notEqual(dirtyFail.status, 0, 'dirty tree without --allow-dirty MUST fail closed')
      assert.match(dirtyFail.stderr, /dirty working tree/)

      // (c) Dirty tree with --allow-dirty succeeds in non-certifying mode
      const dirtyAllowed = spawnSync(
        'bash',
        ['scripts/batch-boundary.sh', '--dry-run', '--allow-dirty', '--heldout-seeds', '1000101,1000102,1000103'],
        { cwd: repoDir, encoding: 'utf8' },
      )
      assert.equal(dirtyAllowed.status, 0, dirtyAllowed.stderr)
      assert.match(dirtyAllowed.stdout, /dirty:\s+true/)
      assert.match(dirtyAllowed.stdout, /certifying:\s+false/)
    })
  })
})

// Consolidated from tests/fix-p2-proxy-root.test.ts.
describe('transparent-proxy origin aliases and mint-root dedup', () => {
  /**
   * Universal Primitive 2 proxy/root fixes (`agents/fix-p2-proxy-root`). Hermetic: pure structural fixtures plus a
   * temp SQLite store; no network, no model, no app- or route-specific rules.
   *
   *  Fix 2a — transcript-witnessed transparent-proxy origin aliases (`deriveTranscriptOriginAliases`), fed by a proof's
   *           signed transcript AND the run's `broker_exchanges` (cross-script proxies), threaded through the store chokepoint, quotient, same-class composite and supersession matchers, the canonical fingerprint
   *           origin, and in-chain response-minted id scrubbing of the root `targetAuthority`.
   *  Fix 3  — earliest persona-originated privilege-crossing root mint (`selectPersonaRootMintHop`, R1+R2+R3), shared by
   *           `extractRootViolationEdge` and the composite `rootMintSpec`.
   *  Fix F8 — a distinct confirmed composite deduplicated onto a reused confirmed spec survives as a secondary receipt.
   */

  const EDGE = 'http://127.0.0.1:4911'
  const API = 'http://127.0.0.1:4912'
  const TWIN = 'http://127.0.0.1:4913'
  const SYNC = '/v1/integrations/registry/sync'
  type EvidenceFinding = Finding & { evidence?: Record<string, unknown> }

  // ---------------------------------------------------------------------------------------------
  // Fix 2a fixtures
  // ---------------------------------------------------------------------------------------------

  function ex(origin: string, over: Partial<TranscriptOriginExchange> = {}): TranscriptOriginExchange {
    return {
      origin, method: 'POST', pathAndQuery: SYNC, credentialIdentity: 'alice', status: 200,
      bodyDigest: 'a'.repeat(64), bodyBytes: 180, mediaType: 'application/json', mintedIds: [], ...over,
    }
  }

  const proxyPair = (over: Partial<TranscriptOriginExchange> = {}) => [ex(EDGE, over), ex(API, over)]

  test('2a: same (method, path+query, credential) on two origins with identical non-trivial 2xx bodies is a declared alias', () => {
    const rules = deriveTranscriptOriginAliases(proxyPair())
    assert.equal(rules.length, 1)
    assert.deepEqual(rules[0]!.origins, [EDGE, API].map(normalizeOrigin).sort())
    const policy = createOriginPolicy(rules)
    assert.equal(policy.explain(EDGE, API).reason, 'declared_alias')
    assert.equal(policy.equivalent(EDGE, TWIN), false, 'an unwitnessed origin never joins the group')
    // A run-minted id in a small body also witnesses the alias.
    assert.equal(deriveTranscriptOriginAliases(proxyPair({ bodyBytes: 9, mediaType: 'text/plain', mintedIds: ['reg_81f2'] })).length, 1)
    // Deterministic regardless of transcript order.
    const shuffled = [ex(API, { pathAndQuery: '/v1/a' }), ...proxyPair(), ex(EDGE, { pathAndQuery: '/v1/a' })]
    assert.deepEqual(deriveTranscriptOriginAliases(shuffled), deriveTranscriptOriginAliases([...shuffled].reverse()))
  })

  test('2a: a contradicting pair anywhere (status or body) means distinct apps / hardened twins — never aliased', () => {
    const statusConflict = [...proxyPair(), ex(EDGE, { method: 'GET', pathAndQuery: '/v1/profile' }), ex(API, { method: 'GET', pathAndQuery: '/v1/profile', status: 403 })]
    assert.deepEqual(deriveTranscriptOriginAliases(statusConflict), [], 'hardened twin denies where the other serves')
    const bodyConflict = [...proxyPair(), ex(EDGE, { method: 'GET', pathAndQuery: '/v1/profile' }), ex(API, { method: 'GET', pathAndQuery: '/v1/profile', bodyDigest: 'b'.repeat(64) })]
    assert.deepEqual(deriveTranscriptOriginAliases(bodyConflict), [], 'conflicting bodies on a shared key')
    assert.deepEqual(deriveTranscriptOriginAliases([ex(EDGE), ex(API, { bodyDigest: 'c'.repeat(64) })]), [], 'same route, different body')
    // Transitive grouping never bridges a contradiction: EDGE~API and API~TWIN witnessed, EDGE vs TWIN contradicts.
    const bridged = [
      ...proxyPair(),
      ex(API, { pathAndQuery: '/v1/b', bodyDigest: 'd'.repeat(64) }), ex(TWIN, { pathAndQuery: '/v1/b', bodyDigest: 'd'.repeat(64) }),
      ex(EDGE, { pathAndQuery: '/v1/c' }), ex(TWIN, { pathAndQuery: '/v1/c', status: 401 }),
    ]
    const rules = deriveTranscriptOriginAliases(bridged)
    assert.equal(rules.length, 1)
    assert.equal(rules[0]!.origins.includes(normalizeOrigin(EDGE)) && rules[0]!.origins.includes(normalizeOrigin(TWIN)), false)
  })

  test('2a: utility routes, trivial / empty bodies, non-2xx, and distinct credentials never witness an alias', () => {
    for (const pathAndQuery of ['/health', '/api/healthz', '/status', '/metrics', '/', '/static/app.js', '/assets/logo.svg', '/login', '/v1/auth/token', '/favicon.ico']) {
      assert.deepEqual(deriveTranscriptOriginAliases(proxyPair({ pathAndQuery })), [], pathAndQuery)
    }
    assert.deepEqual(deriveTranscriptOriginAliases(proxyPair({ bodyBytes: 2 })), [], 'empty {} body')
    assert.deepEqual(deriveTranscriptOriginAliases(proxyPair({ mediaType: 'text/plain', bodyBytes: 2 })), [], 'trivial constant string')
    assert.deepEqual(deriveTranscriptOriginAliases(proxyPair({ status: 404 })), [], 'non-2xx')
    assert.deepEqual(deriveTranscriptOriginAliases(proxyPair({ bodyDigest: null })), [], 'no recorded digest')
    assert.deepEqual(deriveTranscriptOriginAliases([ex(EDGE), ex(API, { credentialIdentity: 'bob' })]), [], 'different credential identity')
  })

  test('2a: originPolicyFromVerifyTranscript reads signed transcript records + host entries; no witness keeps the default policy', () => {
    const rec = (exchangeId: string, origin: string, status = 200, bodySha256 = 'e'.repeat(64)) => ({
      exchangeId, request: { origin, method: 'POST', pathAndQuery: SYNC, personaHandle: 'alice' }, response: { status, bodyBytes: 4, bodySha256, mediaType: 'application/json' },
    })
    const proof = { transcriptRecords: [rec('x1', EDGE), rec('x2', API)], hostTranscript: { entries: [{ exchangeId: 'x1', emittedCapabilities: ['cap:reg'] }, { exchangeId: 'x2', entityId: 'reg_1' }] } }
    assert.equal(transcriptOriginExchangesOf(proof).length, 2)
    assert.equal(originPolicyFromVerifyTranscript(proof).explain(EDGE, API).reason, 'declared_alias')
    assert.equal(originPolicyFromVerifyTranscript({ transcriptRecords: [rec('x1', EDGE), rec('x2', API, 403)] }), DEFAULT_ORIGIN_POLICY)
    assert.equal(originPolicyFromVerifyTranscript(null), DEFAULT_ORIGIN_POLICY)
  })

  test('2a: canonical fingerprint origin collapses declared aliases and leaves everything else untouched', () => {
    const policy = createOriginPolicy(deriveTranscriptOriginAliases(proxyPair()))
    assert.equal(canonicalAliasOrigin(API, policy), canonicalAliasOrigin(EDGE, policy))
    assert.equal(canonicalAliasOrigin(TWIN, policy), TWIN)
    assert.equal(canonicalAliasOrigin(API), API, 'default policy is identity')
    const fp = (origin: string) => computeFindingFingerprint({ origin: canonicalAliasOrigin(origin, policy), cwe: 'CWE-639', category: 'broken-access-control', endpoint: SYNC, method: 'POST' }).hash
    assert.equal(fp(EDGE), fp(API))
    assert.notEqual(fp(EDGE), fp(TWIN))
    assert.equal(typeof dedupIndex.originPolicyFromVerifyTranscript, 'function', 'exported through the dedup barrel')
  })

  // ---------------------------------------------------------------------------------------------
  // Chain fixtures (Fix 2a threading + Fix 3 + F8)
  // ---------------------------------------------------------------------------------------------

  interface Hop { hopId: string; method: string; path: string; origin?: string; caps?: string[]; entityId?: string; vulnClass?: string }

  function receipt(chainId: string, hops: Hop[], edges: Array<[string, string, string]>, terminalVulnClass = 'bola') {
    return {
      chainId, terminalVulnClass, replayMode: 'fresh_clean_replay',
      hops: hops.map(h => ({
        hopId: h.hopId, surface: 'http', target: { origin: h.origin ?? EDGE, method: h.method, pathAndQuery: h.path }, exchangeIds: [`${chainId}-${h.hopId}`],
        oobEventIds: [], browserTraceIds: [], claimedDelta: 'step', producedCapabilities: h.caps ?? [], consumedCapabilities: [],
        ...(h.entityId ? { entityId: h.entityId } : {}), ...(h.vulnClass ? { proofReceipt: { vulnClass: h.vulnClass } } : {}),
      })),
      causalEdges: edges.map(([fromHopId, toHopId, capabilityHandle]) => ({ kind: 'value_binding', fromHopId, toHopId, capabilityHandle })),
      terminalImpact: { terminalHopId: hops[hops.length - 1]!.hopId, claimedImpact: 'impact', summary: 'impact', preChainControlExchangeIds: [], postChainReadbackExchangeIds: [] },
    }
  }

  /** Two-hop root mint -> terminal on `origin` (root + terminal on the same origin, as an upstream API or its edge proxy). */
  function proxiedChain(chainId: string, origin: string, terminalPath = '/v1/registry/items/7') {
    return receipt(chainId, [
      { hopId: 'h1', method: 'POST', path: SYNC, origin, caps: ['cap:registry'] },
      { hopId: 'h2', method: 'GET', path: terminalPath, origin },
    ], [['h1', 'h2', 'cap:registry']])
  }

  function chainFinding(id: string, origin: string, rec: unknown, hopActors: Record<string, string | null> = { h1: 'alice', h2: 'cap:registry' }, extra: Record<string, unknown> = {}): EvidenceFinding {
    return {
      id, origin, title: `chain ${id}`, status: 'confirmed', severity: 'high', category: 'broken-access-control', cwe: 'CWE-639',
      reason: 'r', remediation: 'fix', confidence: 'high', evidenceIds: [`ev-${id}`], exchangeIds: [], scopeRevision: 1, findingKind: 'multi_step_chain',
      fingerprintHash: `fp-${id}`, evidence: { compositeReceipt: rec, hopActors, hopCount: 2, multiStepChain: true, ...extra },
    } as EvidenceFinding
  }

  const aliasPolicy = () => createOriginPolicy(deriveTranscriptOriginAliases(proxyPair()))

  test('2a: the alias policy threads through the quotient pair, same-class composite row, and composite supersession', () => {
    const onEdge = chainFinding('edge', EDGE, proxiedChain('c-edge', EDGE))
    const onApi = chainFinding('api', API, proxiedChain('c-api', API))
    const policy = aliasPolicy()
    assert.equal(classifyRootViolationQuotientPair(onApi, onEdge), 'none', 'default D2=B keeps distinct ports apart')
    assert.equal(classifyRootViolationQuotientPair(onApi, onEdge, policy), 'same_terminal')
    const twin = chainFinding('twin', TWIN, proxiedChain('c-twin', TWIN))
    assert.equal(classifyRootViolationQuotientPair(twin, onEdge, policy), 'none', 'unaliased twin stays separate')

    const sig = extractCompositeChainDedupSignature({ origin: API, evidence: onApi.evidence })
    assert.equal(matchesSameClassCompositeDuplicateRow(API, sig, { finding: onEdge }).matched, false)
    assert.equal(matchesSameClassCompositeDuplicateRow(API, sig, { finding: onEdge }, policy).matched, true)
    assert.equal(matchesSameClassCompositeDuplicateRow(TWIN, sig, { finding: onEdge }, policy).matched, false)

    const exact = (a: UpstreamSupersessionEndpointLike, b: UpstreamSupersessionEndpointLike) =>
      normalizeOrigin(a.origin) === normalizeOrigin(b.origin) && a.method === b.method && a.normalizedEndpoint === b.normalizedEndpoint
    const resolve = (originPolicy?: typeof policy) => resolveCompositeSupersessionMatch<UpstreamSupersessionEndpointLike>({
      incomingReceipt: proxiedChain('c-api', API) as never, incomingOrigin: API, incomingUpstreamNonGeneric: [],
      earlierCompReceipt: proxiedChain('c-edge', EDGE) as never, earlierOrigin: EDGE, earlierEndpoints: [], endpointsMatchExact: exact, originPolicy,
    })
    assert.equal(resolve().direction, 'none')
    assert.notEqual(resolve(policy).direction, 'none')
  })

  test('2a: findDuplicateChainFinding collapses a proxied duplicate only under the transcript-witnessed policy', async t => {
    const ctx = await setup(t)
    const edgeHash = computeFindingFingerprint({ origin: EDGE, cwe: 'CWE-639', category: 'broken-access-control', endpoint: SYNC, method: 'POST' }).hash
    const row = upsert(ctx, { ...chainFinding(randomUUID(), EDGE, proxiedChain('c-edge', EDGE)), fingerprintHash: edgeHash })
    const policy = aliasPolicy()
    // Canonical fingerprint origin: an un-hashed candidate on the upstream origin hashes onto the edge row.
    const byHash = { origin: API, cwe: 'CWE-639', category: 'broken-access-control' as Finding['category'], title: 't', fingerprintHash: undefined, endpoint: SYNC, method: 'POST' }
    assert.equal(ctx.storage.findDuplicateChainFinding(ctx.run.id, ctx.run.goalRevision, byHash), undefined)
    assert.equal(ctx.storage.findDuplicateChainFinding(ctx.run.id, ctx.run.goalRevision, byHash, undefined, policy)?.id, row.id)
    // Quotient / same-class composite path on a hashed candidate.
    const candidate = chainFinding(randomUUID(), API, proxiedChain('c-api', API))
    assert.equal(ctx.storage.findDuplicateChainFinding(ctx.run.id, ctx.run.goalRevision, candidate), undefined)
    assert.equal(ctx.storage.findDuplicateChainFinding(ctx.run.id, ctx.run.goalRevision, candidate, undefined, policy)?.id, row.id)
    const merged = ctx.storage.upsertChainFinding(ctx.run, ctx.run.candidates[0]!.id, candidate, row.replaySpecId!, [API], { originPolicy: policy })
    assert.equal(merged.id, row.id, 'upsert threads the policy through its own duplicate lookup')
  })

  test('2a: in-chain response-minted ids are scrubbed from the root targetAuthority; pre-existing entities are kept', () => {
    const minted = (id: string) => receipt(`c-${id}`, [
      { hopId: 'h0', method: 'POST', path: '/v1/invites', entityId: id },
      { hopId: 'h1', method: 'POST', path: `/v1/invites/${id}/resolve`, caps: ['cap:member'] },
      { hopId: 'h2', method: 'GET', path: '/v1/members/3/keys' },
    ], [['h1', 'h2', 'cap:member']])
    const subject = (rec: unknown): RootMintSubject => ({ origin: EDGE, compositeReceipt: rec, hopActors: { h0: 'alice', h1: 'alice', h2: 'cap:member' } })
    const a = extractRootViolationEdge(subject(minted('inv_9f3a')))!, b = extractRootViolationEdge(subject(minted('inv_77b1')))!
    assert.equal(a.targetAuthority, null)
    assert.equal(rootViolationEdgesEquivalent(a, b, DEFAULT_DEDUP_POLICY), true, 'per-run minted ids never fragment one root edge')
    // A root hop whose explicit entityId was minted in-chain falls back to the scrubbed route.
    const explicit = receipt('c-x', [
      { hopId: 'h0', method: 'POST', path: '/v1/invites', entityId: 'inv_5c' },
      { hopId: 'h1', method: 'POST', path: '/v1/invites/resolve', caps: ['cap:member'], entityId: 'inv_5c' },
      { hopId: 'h2', method: 'GET', path: '/v1/members/3/keys' },
    ], [['h1', 'h2', 'cap:member']])
    assert.equal(extractRootViolationEdge(subject(explicit))!.targetAuthority, null)
    // A pre-existing entity read from the path (not response-minted) stays an anchor.
    const existing = (project: string) => receipt(`c-p${project}`, [
      { hopId: 'h0', method: 'GET', path: `/v1/projects/${project}`, entityId: project },
      { hopId: 'h1', method: 'POST', path: `/v1/projects/${project}/invite`, caps: ['cap:member'] },
      { hopId: 'h2', method: 'GET', path: '/v1/members/3/keys' },
    ], [['h1', 'h2', 'cap:member']])
    const p7 = extractRootViolationEdge(subject(existing('7')))!, p8 = extractRootViolationEdge(subject(existing('8')))!
    assert.equal(p7.targetAuthority, 'path:/v1/projects/7/invite')
    assert.equal(rootViolationEdgesEquivalent(p7, p8, DEFAULT_DEDUP_POLICY), false)
  })

  // ---------------------------------------------------------------------------------------------
  // Fix 2a — run-level `broker_exchanges` witnesses (cross-script transparent proxy)
  // ---------------------------------------------------------------------------------------------

  const SYNC_BODY = '{"registry":{"id":"reg_81f2","items":[{"sku":"a-1"},{"sku":"b-2"}]}}'

  /** A `broker_exchanges` row subset as `listRunBrokerOriginRows` returns it. */
  function brokerRow(origin: string, over: Record<string, unknown> = {}) {
    return {
      origin, finalOrigin: origin, redirectOrigins: [] as string[], method: 'POST', pathAndQuery: SYNC, personaHandle: 'alice' as string | null,
      status: 200, mediaType: 'application/json', reqHeaders: { 'content-type': 'application/json' } as Record<string, string>,
      bodyPreview: SYNC_BODY, bodySha256: 'f'.repeat(64), ...over,
    }
  }

  /** A proof whose signed transcript touched exactly one origin. */
  function singleOriginProof(origin: string, bodySha256 = 'f'.repeat(64)) {
    return { transcriptRecords: [{ exchangeId: `x-${origin}`, request: { origin, method: 'POST', pathAndQuery: SYNC, personaHandle: 'alice' }, response: { status: 200, bodyBytes: SYNC_BODY.length, bodySha256, mediaType: 'application/json' } }] }
  }

  function recordBroker(ctx: Awaited<ReturnType<typeof setup>>, origin: string, over: Partial<Parameters<Store['recordExchange']>[0]> = {}) {
    return ctx.storage.recordExchange({
      runId: ctx.run.id, assignmentId: ctx.worker.id, scopeRevision: ctx.run.scopeRevision, origin, finalOrigin: origin, redirectOrigins: [],
      method: 'POST', pathAndQuery: SYNC, personaHandle: 'alice', status: 200, mediaType: 'application/json',
      reqHeaders: { 'content-type': 'application/json' }, respHeaders: {}, body: SYNC_BODY, durationMs: 3, ...over,
    })
  }

  test('2a broker: two single-origin proofs alias through the run broker_exchanges (proof transcript ∪ run rows)', () => {
    const rows = [brokerRow(EDGE), brokerRow(API)]
    const edgeProof = singleOriginProof(EDGE), apiProof = singleOriginProof(API)
    assert.equal(originPolicyFromVerifyTranscript(edgeProof), DEFAULT_ORIGIN_POLICY, 'one proof alone touches one origin: no witness')
    assert.equal(originPolicyFromVerifyTranscript(apiProof), DEFAULT_ORIGIN_POLICY)
    for (const proof of [edgeProof, apiProof, null]) {
      const policy = originPolicyFromVerifyTranscript(proof, rows)
      assert.equal(policy.explain(EDGE, API).reason, 'declared_alias')
      assert.equal(canonicalAliasOrigin(API, policy), canonicalAliasOrigin(EDGE, policy), 'one canonical fingerprint origin')
      assert.equal(policy.equivalent(EDGE, TWIN), false)
    }
    assert.equal(originPolicyFromBrokerExchanges(rows).explain(EDGE, API).reason, 'declared_alias')
    // The broker body length (preview) and an explicit bodyBytes both count.
    assert.equal(brokerOriginExchangesOf([brokerRow(EDGE)])[0]!.bodyBytes, SYNC_BODY.length)
    assert.equal(brokerOriginExchangesOf([brokerRow(EDGE, { bodyPreview: undefined, bodyBytes: 512 })])[0]!.bodyBytes, 512)
    assert.equal(originPolicyFromBrokerExchanges([brokerRow(EDGE, { bodyPreview: '{}' }), brokerRow(API, { bodyPreview: '{}' })]), DEFAULT_ORIGIN_POLICY, 'trivial body')
    // A redirected exchange is answered by another origin: never a witness of its request origin.
    assert.equal(originPolicyFromBrokerExchanges([brokerRow(EDGE, { finalOrigin: API }), brokerRow(API)]), DEFAULT_ORIGIN_POLICY)
    assert.equal(originPolicyFromBrokerExchanges([brokerRow(EDGE, { redirectOrigins: [EDGE, API] }), brokerRow(API)]), DEFAULT_ORIGIN_POLICY)
    assert.equal(originPolicyFromBrokerExchanges([brokerRow(EDGE, { redirectOrigins: [EDGE] }), brokerRow(API, { redirectOrigins: [API] })]).explain(EDGE, API).reason, 'declared_alias', 'the broker lists the request origin itself')
    assert.equal(typeof dedupIndex.originPolicyFromBrokerExchanges, 'function', 'exported through the dedup barrel')
  })

  test('2a broker: persona-less rows carrying a credential header are skipped (fail closed), never lumped into anonymous', () => {
    const anon = (headers: Record<string, string>) => [EDGE, API].map(o => brokerRow(o, { personaHandle: null, reqHeaders: headers }))
    for (const headers of [{ Authorization: '[redacted]' }, { cookie: '[redacted]' }, { 'X-API-Key': '[redacted]' }, { 'x-auth-token': '[redacted]' }, { AUTHORIZATION: '' }] as Array<Record<string, string>>) {
      assert.deepEqual(brokerOriginExchangesOf(anon(headers)), [], JSON.stringify(Object.keys(headers)))
      assert.equal(originPolicyFromBrokerExchanges(anon(headers)), DEFAULT_ORIGIN_POLICY)
    }
    // Two DIFFERENT ad-hoc bearer tokens on edge vs api must not alias as one anonymous caller (redacted values match).
    assert.equal(originPolicyFromBrokerExchanges([brokerRow(EDGE, { personaHandle: '', reqHeaders: { authorization: '[redacted]' } }), brokerRow(API, { personaHandle: null, reqHeaders: { Cookie: '[redacted]' } })]), DEFAULT_ORIGIN_POLICY)
    // Truly anonymous (no persona, no credential header) rows are attributed to `anonymous` and may witness.
    const plain = brokerOriginExchangesOf(anon({ accept: 'application/json' }))
    assert.equal(plain.length, 2)
    assert.equal(plain[0]!.credentialIdentity, null)
    assert.equal(originPolicyFromBrokerExchanges(anon({ accept: 'application/json' })).explain(EDGE, API).reason, 'declared_alias')
    // A host persona is the identity even when the persona's injected credential header is recorded.
    const persona = brokerOriginExchangesOf([brokerRow(EDGE, { reqHeaders: { authorization: '[redacted]' } })])
    assert.equal(persona[0]!.credentialIdentity, 'alice')
    // Distinct personas never witness each other.
    assert.equal(originPolicyFromBrokerExchanges([brokerRow(EDGE), brokerRow(API, { personaHandle: 'bob' })]), DEFAULT_ORIGIN_POLICY)
  })

  test('2a broker: one contradicting exchange anywhere on the run blocks aliasing run-wide (hardened twin / distinct app)', () => {
    const witness = [brokerRow(EDGE), brokerRow(API)]
    const deny = [brokerRow(EDGE, { method: 'GET', pathAndQuery: '/v1/profile', bodySha256: '1'.repeat(64) }), brokerRow(API, { method: 'GET', pathAndQuery: '/v1/profile', status: 403, bodySha256: '2'.repeat(64) })]
    assert.equal(originPolicyFromBrokerExchanges([...witness, ...deny]), DEFAULT_ORIGIN_POLICY, 'hardened twin denies where the other serves')
    const body = [brokerRow(EDGE, { pathAndQuery: '/v1/items' }), brokerRow(API, { pathAndQuery: '/v1/items', bodySha256: '3'.repeat(64) })]
    assert.equal(originPolicyFromBrokerExchanges([...witness, ...body]), DEFAULT_ORIGIN_POLICY, 'distinct app answers differently')
    // A proof that alone witnesses the alias is still vetoed by a run-level contradiction (union, fail closed).
    const witnessingProof = { transcriptRecords: [EDGE, API].map(origin => singleOriginProof(origin).transcriptRecords[0]!) }
    assert.equal(originPolicyFromVerifyTranscript(witnessingProof).explain(EDGE, API).reason, 'declared_alias')
    assert.equal(originPolicyFromVerifyTranscript(witnessingProof, deny), DEFAULT_ORIGIN_POLICY)
  })

  test('2a broker: the store derives the run policy from broker_exchanges when no explicit policy is passed', async t => {
    const ctx = await setup(t)
    const row = upsert(ctx, chainFinding(randomUUID(), EDGE, proxiedChain('c-edge', EDGE)))
    const candidate = () => chainFinding(randomUUID(), API, proxiedChain('c-api', API))
    assert.equal(ctx.storage.findDuplicateChainFinding(ctx.run.id, ctx.run.goalRevision, candidate()), undefined, 'no broker witnesses yet')
    // Script 1 only touched the edge; a single distinct origin short-circuits to the default policy.
    recordBroker(ctx, EDGE)
    assert.equal(ctx.storage.findingsRepo.resolveRunOriginPolicy(ctx.run.id), DEFAULT_ORIGIN_POLICY)
    // Script 2 only touched the upstream api: the run now witnessed both origins answering identically.
    recordBroker(ctx, API)
    const rows = ctx.storage.findingsRepo.listRunBrokerOriginRows(ctx.run.id)
    assert.equal(rows.length, 2)
    assert.equal(rows[0]!.bodyBytes, SYNC_BODY.length, 'body length only; the preview body is never loaded')
    assert.equal('bodyPreview' in rows[0]!, false)
    assert.equal(originPolicyFromVerifyTranscript(singleOriginProof(API, rows[0]!.bodySha256!), rows).explain(EDGE, API).reason, 'declared_alias')
    assert.equal(originPolicyFromVerifyTranscript(singleOriginProof(API), rows), DEFAULT_ORIGIN_POLICY, 'the proof transcript disagrees with the run: contradiction')
    assert.equal(ctx.storage.findingsRepo.resolveRunOriginPolicy(ctx.run.id).explain(EDGE, API).reason, 'declared_alias')
    assert.equal(ctx.storage.findDuplicateChainFinding(ctx.run.id, ctx.run.goalRevision, candidate())?.id, row.id)
    assert.equal(ctx.storage.findDuplicateChainFinding(ctx.run.id, ctx.run.goalRevision, candidate(), undefined, DEFAULT_ORIGIN_POLICY), undefined, 'an explicit policy wins')
    const merged = ctx.storage.upsertChainFinding(ctx.run, ctx.run.candidates[0]!.id, candidate(), row.replaySpecId!, [API])
    assert.equal(merged.id, row.id, 'upsert collapses the cross-script proxied duplicate with no explicit policy')
  })

  test('2a broker: store-level fail-closed credential rows and run-level contradictions never alias', async t => {
    const ctx = await setup(t)
    const row = upsert(ctx, chainFinding(randomUUID(), EDGE, proxiedChain('c-edge', EDGE)))
    const candidate = () => chainFinding(randomUUID(), API, proxiedChain('c-api', API))
    recordBroker(ctx, EDGE, { personaHandle: null, reqHeaders: { Authorization: 'Bearer edge-token' } })
    recordBroker(ctx, API, { personaHandle: null, reqHeaders: { Cookie: 'sid=api-session' } })
    assert.equal(ctx.storage.findingsRepo.resolveRunOriginPolicy(ctx.run.id), DEFAULT_ORIGIN_POLICY, 'ad-hoc credentials are skipped')
    assert.equal(ctx.storage.findDuplicateChainFinding(ctx.run.id, ctx.run.goalRevision, candidate()), undefined)
    // Persona-witnessed pair, plus one contradicting exchange on the run: still no alias.
    recordBroker(ctx, EDGE)
    recordBroker(ctx, API)
    assert.equal(ctx.storage.findDuplicateChainFinding(ctx.run.id, ctx.run.goalRevision, candidate())?.id, row.id, 'witnessed')
    recordBroker(ctx, EDGE, { method: 'GET', pathAndQuery: '/v1/profile', body: '{"profile":{"name":"alice","plan":"pro","seats":4}}' })
    recordBroker(ctx, API, { method: 'GET', pathAndQuery: '/v1/profile', status: 403, body: '{"error":"forbidden"}' })
    assert.equal(ctx.storage.findingsRepo.resolveRunOriginPolicy(ctx.run.id), DEFAULT_ORIGIN_POLICY, 'hardened twin')
    assert.equal(ctx.storage.findDuplicateChainFinding(ctx.run.id, ctx.run.goalRevision, candidate()), undefined)
    assert.notEqual(ctx.storage.upsertChainFinding(ctx.run, ctx.run.candidates[0]!.id, candidate(), row.replaySpecId!, [API]).id, row.id)
  })

  // ---------------------------------------------------------------------------------------------
  // Fix 3 — earliest persona-originated privilege-crossing root mint
  // ---------------------------------------------------------------------------------------------

  /** login (shared) -> invite resolve (persona mint, root) -> downstream signed-URL mint (cap-called) -> terminal. */
  function multiMint(downstream: string, opts: { rootVulnClass?: string | null; terminal?: string; terminalClass?: string; rootPath?: string; rootOrigin?: string } = {}) {
    return receipt(`c-${downstream}`, [
      { hopId: 'h0', method: 'POST', path: '/login', caps: ['cap:session'], vulnClass: 'bola' },
      { hopId: 'h1', method: 'POST', path: opts.rootPath ?? '/invites/resolve', origin: opts.rootOrigin, caps: ['cap:member'], ...(opts.rootVulnClass === null ? {} : { vulnClass: opts.rootVulnClass ?? 'bola' }) },
      { hopId: 'h2', method: 'GET', path: downstream, caps: ['cap:signed_url'] },
      { hopId: 'h3', method: 'GET', path: opts.terminal ?? '/v1/files/download' },
    ], [['h0', 'h1', 'cap:session'], ['h1', 'h2', 'cap:member'], ['h2', 'h3', 'cap:signed_url']], opts.terminalClass ?? 'bola')
  }
  const ACTORS = { h0: 'alice', h1: 'alice', h2: 'cap:member', h3: 'cap:signed_url' }
  const subj = (rec: unknown, hopActors: Record<string, string | null> | null = ACTORS, extra: Partial<RootMintSubject> = {}): RootMintSubject =>
    ({ origin: EDGE, compositeReceipt: rec, hopActors, vulnClass: (rec as { terminalVulnClass: string }).terminalVulnClass, ...extra })

  test('3: the root is the earliest persona-originated mint (R3-i), skipping shared login and downstream cap:-called mints', () => {
    const edge = extractRootViolationEdge(subj(multiMint('/v1/exports/55/url')))!
    assert.equal(edge.rootStepRouteTemplate, '/invites/resolve')
    assert.equal(edge.sourcePrincipal, 'alice')
    assert.equal(selectPersonaRootMintHop(multiMint('/v1/exports/55/url'), ACTORS)?.hopId, 'h1')
    // Distinct downstream signed-URL mints of one root fold into one quotient (lateral blast radius).
    assert.equal(rootViolationQuotientMatches(subj(multiMint('/v1/exports/55/url')), subj(multiMint('/v1/reports/9/link', { terminal: '/v1/reports/download' })), DEFAULT_DEDUP_POLICY), true)
  })

  test('3: R3-ii (minted credential resolves to another principal) and R3-iii (caller denied downstream) qualify; nothing else does', () => {
    const rec = multiMint('/v1/exports/55/url', { rootVulnClass: null })
    assert.equal(selectPersonaRootMintHop(rec, ACTORS), null, 'no privilege-crossing evidence')
    assert.equal(extractRootViolationEdge(subj(rec))!.rootStepRouteTemplate, '/v1/exports/:id/url', 'falls back to the last-mint selector')
    assert.equal(selectPersonaRootMintHop(rec, { ...ACTORS, h2: 'admin' })?.hopId, 'h1', 'R3-ii')
    const denial = [{ principal: 'alice', method: 'GET', route: '/v1/files/download' }]
    assert.equal(selectPersonaRootMintHop(rec, ACTORS, denial)?.hopId, 'h1', 'R3-iii')
    assert.equal(extractRootViolationEdge(subj(rec, ACTORS, { callerDenials: denial }))!.rootStepRouteTemplate, '/invites/resolve')
    assert.equal(selectPersonaRootMintHop(rec, ACTORS, [{ principal: 'bob', method: 'GET', route: '/v1/files/download' }]), null, 'another persona denied')
    assert.equal(selectPersonaRootMintHop(rec, ACTORS, [{ principal: 'alice', method: 'GET', route: '/v1/unrelated' }]), null, 'denied off-lineage')
  })

  test('3: R2 rejects cap:-called mints; absent hopActors falls back to the last mint', () => {
    const rec = multiMint('/v1/exports/55/url')
    assert.equal(selectPersonaRootMintHop(rec, { ...ACTORS, h1: 'cap:session' }), null)
    assert.equal(selectPersonaRootMintHop(rec, null), null)
    assert.equal(extractRootViolationEdge(subj(rec, null))!.rootStepRouteTemplate, '/v1/exports/:id/url')
  })

  test('3: injection terminals, distinct root endpoints, and distinct root origins stay separate', () => {
    const base = subj(multiMint('/v1/exports/55/url'))
    assert.equal(rootViolationQuotientMatches(base, subj(multiMint('/v1/reports/9/link', { terminalClass: 'sql_injection' })), DEFAULT_DEDUP_POLICY), false)
    assert.equal(rootViolationQuotientMatches(base, subj(multiMint('/v1/exports/55/url', { rootPath: '/invites/accept' })), DEFAULT_DEDUP_POLICY), false)
    assert.equal(rootViolationQuotientMatches(base, subj(multiMint('/v1/exports/55/url', { rootOrigin: TWIN })), DEFAULT_DEDUP_POLICY), false)
  })

  test('3: the composite rootMintSpec uses the same selector (shared-mint-root read-vs-mutation supersession)', () => {
    // Distinct cap:-called preparation mints precede one persona-originated root; the legacy earliest-mint rule sees two roots.
    const chain = (prep: string, terminalMethod: string, terminal: string) => receipt(`c-${prep}-${terminalMethod}`, [
      { hopId: 'h0', method: 'POST', path: prep, caps: ['cap:boot'] },
      { hopId: 'h1', method: 'POST', path: '/invites/resolve', caps: ['cap:member'], entityId: 'g-1', vulnClass: 'bola' },
      { hopId: 'h2', method: terminalMethod, path: terminal },
    ], [['h0', 'h1', 'cap:boot'], ['h1', 'h2', 'cap:member']])
    const actors = { h0: 'cap:boot', h1: 'alice', h2: 'cap:member' }
    const exact = (a: UpstreamSupersessionEndpointLike, b: UpstreamSupersessionEndpointLike) => a.origin === b.origin && a.method === b.method && a.normalizedEndpoint === b.normalizedEndpoint
    const run = (withActors: boolean) => resolveCompositeSupersessionMatch<UpstreamSupersessionEndpointLike>({
      incomingReceipt: chain('/v1/widgets/prepare', 'PUT', '/v1/projects/7/owner') as never, incomingOrigin: EDGE, incomingUpstreamNonGeneric: [], incomingVulnClass: 'bola',
      earlierCompReceipt: chain('/v1/gadgets/prepare', 'GET', '/v1/projects/7/settings') as never, earlierOrigin: EDGE, earlierEndpoints: [], earlierVulnClass: 'bola',
      endpointsMatchExact: exact, ...(withActors ? { incomingHopActors: actors, earlierHopActors: actors } : {}),
    })
    assert.equal(run(false).sharedMintRoot, undefined)
    const hit = run(true)
    assert.equal(hit.sharedMintRoot, true)
    assert.equal(hit.direction, 'incoming_supersedes_earlier', 'the mutating side supersedes the read')
  })

  test('3: withCallerDenials records host-observed 401/403 per host persona only', () => {
    const rec = (persona: string, status: number, path: string) => ({ request: { origin: EDGE, method: 'GET', pathAndQuery: path, personaHandle: persona }, response: { status } })
    const ev = withCallerDenials<Record<string, unknown>>({ hopCount: 3 }, { transcriptRecords: [rec('alice', 403, '/v1/files/download/91'), rec('cap:member', 403, '/v1/x'), rec('alice', 200, '/v1/y'), rec('alice', 403, '/v1/files/download/92')] })
    assert.deepEqual(ev.callerDenials, [{ principal: 'alice', method: 'GET', route: '/v1/files/download/:id' }])
    const plain = { hopCount: 3 }
    assert.equal(withCallerDenials(plain, { transcriptRecords: [] }), plain)
  })

  // ---------------------------------------------------------------------------------------------
  // Fix F8 — distinct confirmed composite receipts survive dedup
  // ---------------------------------------------------------------------------------------------

  test('F8: a distinct confirmed composite is preserved once as a secondary receipt; identical chain signatures never duplicate', () => {
    const primaryEv = { compositeReceipt: multiMint('/v1/exports/55/url'), hopActors: ACTORS }
    const distinctEv = { compositeReceipt: multiMint('/v1/reports/9/link', { terminal: '/v1/reports/download' }), hopActors: ACTORS }
    const sameShapeEv = { compositeReceipt: { ...multiMint('/v1/exports/56/url'), chainId: 'c-rerun' }, hopActors: ACTORS }
    assert.equal(compositeChainSignatureKey(primaryEv), compositeChainSignatureKey(sameShapeEv), 'per-run ids/chainIds do not change the signature')
    assert.equal(withSecondaryConfirmedCompositeReceipt(primaryEv, sameShapeEv), primaryEv, 'identical signature: unchanged')
    const once = withSecondaryConfirmedCompositeReceipt(primaryEv, distinctEv)!
    const secondaries = once.secondaryCompositeReceipts as Array<{ chainId: string; hopCount: number; compositeReceipt: unknown }>
    assert.equal(secondaries.length, 1)
    assert.equal(secondaries[0]!.chainId, 'c-/v1/reports/9/link')
    assert.equal(secondaries[0]!.hopCount, 4)
    assert.equal(withSecondaryConfirmedCompositeReceipt(once, distinctEv), once, 'appending the same chain again is a no-op')
    assert.equal(withSecondaryConfirmedCompositeReceipt(primaryEv, { hopCount: 1 }), primaryEv, 'no composite: unchanged')

    // The store merge keeps secondaries carried by either side.
    const existing = { ...chainFinding('ex', EDGE, primaryEv.compositeReceipt, ACTORS), evidence: primaryEv } as EvidenceFinding
    const incoming = { ...existing, evidence: once } as EvidenceFinding
    const merged = mergeChainFindingWithCompositeUpgrade(existing, incoming) as EvidenceFinding
    assert.equal((merged.evidence?.secondaryCompositeReceipts as unknown[]).length, 1)
    assert.equal(merged.evidence?.compositeReceipt, primaryEv.compositeReceipt, 'the primary composite is unchanged')
  })

  test('F8: the store upsert persists the preserved secondary receipt on the surviving confirmed finding', async t => {
    const ctx = await setup(t)
    const primaryEv = { compositeReceipt: multiMint('/v1/exports/55/url'), hopActors: ACTORS, hopCount: 4, multiStepChain: true }
    const row = upsert(ctx, { ...chainFinding(randomUUID(), EDGE, primaryEv.compositeReceipt, ACTORS), evidence: primaryEv })
    const distinct = { compositeReceipt: multiMint('/v1/reports/9/link', { terminal: '/v1/reports/download' }), hopActors: ACTORS }
    const reuse = { ...row, evidence: withSecondaryConfirmedCompositeReceipt(row.evidence, distinct) } as EvidenceFinding
    const saved = ctx.storage.upsertChainFinding(ctx.run, ctx.run.candidates[0]!.id, reuse, row.replaySpecId!, [EDGE]) as EvidenceFinding
    assert.equal(saved.id, row.id)
    assert.equal((saved.evidence?.secondaryCompositeReceipts as unknown[] | undefined)?.length, 1)
    const again = ctx.storage.upsertChainFinding(ctx.run, ctx.run.candidates[0]!.id, { ...saved, evidence: withSecondaryConfirmedCompositeReceipt(saved.evidence, distinct) } as EvidenceFinding, row.replaySpecId!, [EDGE]) as EvidenceFinding
    assert.equal((again.evidence?.secondaryCompositeReceipts as unknown[] | undefined)?.length, 1, 'never duplicated')
  })

  // ---------------------------------------------------------------------------------------------
  // Store harness
  // ---------------------------------------------------------------------------------------------

  async function setup(t: test.TestContext) {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-fix-p2-proxy-root-'))
    const storage = new Store(dir)
    t.after(() => {
      storage.close()
      try { rmSync(dir, { recursive: true, force: true }) } catch { /* temp dir cleanup is best-effort */ }
    })
    const { runId } = await setupApprovedRun(storage, { seeds: [EDGE, API], environment: 'local-lab', tier: 3 })
    const run = storage.run(runId)
    const worker = storage.makeWorker(run, 'investigation', run.candidates[0]!, 'Worker', 'p2 proxy root')
    return { storage, run, worker }
  }

  function upsert(ctx: Awaited<ReturnType<typeof setup>>, f: EvidenceFinding): EvidenceFinding {
    const spec = {
      version: 1, kind: 'http_chain', origin: f.origin, title: 'chain', category: 'broken-access-control', cwe: 'CWE-639', severity: 'high',
      severityRationale: 'boundary', impact: 'impact', remediation: 'fix', recheckInstructions: 'replay', assertionsJq: '.status == 200', spaCatchallControl: false,
      steps: [{ id: 'probe-1', role: 'probe', description: 'terminal', request: { origin: f.origin, method: 'GET', pathAndQuery: '/x', followRedirects: false } }],
    } as DeclarativeReplaySpec
    const row = ctx.storage.createReplaySpec(ctx.run, ctx.worker, f.id, spec, [f.origin], { verifiedInline: true, lastVerificationDiff: { verdict: 'confirmed' } as never })
    return ctx.storage.upsertChainFinding(ctx.run, ctx.run.candidates[0]!.id, f, row.id, [f.origin]) as EvidenceFinding
  }
})

// Consolidated from tests/v9-findings-ux-backend.test.ts.
describe('findings UX backend copy, code locations, and proof fields', () => {
  /**
   * Stream 5A — Findings UX backend: plain-English oracle-specific copy, structured `codeLocations`, structured proof
   * fields (no truncated/double-encoded JSON), human-readable composite/BOLA narratives, and `gx-*` replay exchange linkage.
   *
   * Hermetic: pure helpers + one loopback AcmeCloud twin run through the real `RequestBroker` → `createV9CorroboratedVerifier`
   * → `Store` path (signed-URL upload policy + XFF rate-limit bypass).
   */

  const JARGON_RE = /confirmation[- ]kernel oracle|CompositeProofReceipt|hop\(s\)|mode=|version\/config hardening/i

  // ---------------------------------------------------------------------------------------------- corroborated copy

  describe('5A corroborated finding copy (pure)', () => {
    const signedEv = {
      handlerFile: 'dyad-sh/dyad-chat-uploader/index.js', handlerSymbol: '/generate-upload-url', unauthenticatedMint: true,
      status: 200, persona: 'anon', personaPrivilege: 'anon', provider: 'gcs', authScheme: 'v4', host: 'storage.googleapis.com',
      bucket: 'dyad-uploads', objectKey: 'u/abc.bin', signatureParam: 'X-Goog-Signature', expiresAtMs: Date.UTC(2026, 11, 2, 0, 15), policyInspectedCount: 1,
    }

    it('signed_url_upload_policy: specific impact/remediation/recheck, never repeats the title, no engine jargon', () => {
      const title = 'Unbounded presigned upload policy on POST /generate-upload-url'
      const c = corroboratedFindingCopy({ oracleId: 'signed_url_upload_policy', title, method: 'post', path: '/generate-upload-url?x=1', evidence: signedEv })
      assert.notEqual(c.impact, title)
      assert.match(c.impact, /unauthenticated caller/i)
      assert.match(c.impact, /no server-enforced file size limit/)
      assert.match(c.impact, /Google Cloud Storage bucket "dyad-uploads"/)
      assert.match(c.impact, /denial of wallet|billing|bills/)
      assert.match(c.remediation, /Require authentication and authorization on POST \/generate-upload-url/)
      assert.match(c.remediation, /content-length-range/)
      assert.match(c.remediation, /Content-Type/)
      assert.match(c.remediation, /expiration/)
      assert.match(c.recheck, /signed upload URL/)
      assert.match(c.recheck, /Content-Length bound/)
      assert.match(c.observed, /2026-12-02T00:15:00\.000Z/)
      for (const t of [c.impact, c.remediation, c.recheck, c.summary, c.verification]) assert.doesNotMatch(t, JARGON_RE)
      // Authenticated mint: no "require authentication" clause.
      const authed = corroboratedFindingCopy({ oracleId: 'signed_url_upload_policy', title, method: 'POST', path: '/u', evidence: { ...signedEv, unauthenticatedMint: false, personaPrivilege: 'user' } })
      assert.doesNotMatch(authed.remediation, /Require authentication/)
      assert.match(authed.impact, /Any caller allowed/)
    })

    it('xff_ratelimit_bypass: quota-bucket impact, trusted-proxy remediation, structured quota proof fields', () => {
      const ev = {
        origin: 'http://api.test', method: 'GET', normalizedPath: '/v1/health-limit', limitPolicy: 'remaining', egressIp: '127.0.0.1',
        baselineExchangeIds: ['a', 'b', 'c'], spoofedExchangeId: 'd', spoofedFollowUpExchangeId: 'e', postSpoofControlExchangeId: 'f',
        baselineClientIp: null, spoofedClientIp: '198.51.100.77', step: 1, baselineRemaining: [9, 8, 7], spoofedRemaining: 9,
        spoofedFollowUpRemaining: 8, postSpoofControlRemaining: 6, spoofDeltaMs: 10, totalSpanMs: 50,
      }
      const title = 'X-Forwarded-For rate-limit bypass on GET /v1/health-limit'
      const c = corroboratedFindingCopy({ oracleId: 'xff_ratelimit_bypass', title, method: 'GET', path: '/v1/health-limit', evidence: ev })
      assert.notEqual(c.impact, title)
      assert.match(c.impact, /fresh quota bucket/)
      assert.match(c.impact, /brute-force/)
      assert.match(c.remediation, /Do not trust client-supplied X-Forwarded-For/)
      assert.match(c.remediation, /per-account limits/)
      assert.equal(c.recheck, 'Replay consecutive requests to GET /v1/health-limit with and without a spoofed X-Forwarded-For header and confirm all requests decrement the same rate-limit quota bucket.')
      assert.match(c.observed, /9 → 8 → 7/)
      assert.match(c.observed, /still saw 6 remaining/)
      for (const t of [c.impact, c.remediation, c.recheck, c.verification]) assert.doesNotMatch(t, JARGON_RE)
      const proof = corroboratedProofFields('xff_ratelimit_bypass', ev)
      assert.deepEqual(proof.baselineRemaining, [9, 8, 7])
      assert.equal(proof.spoofedRemaining, 9)
      assert.equal(proof.controlRemaining, 6)
      assert.equal(proof.spoofedIp, '198.51.100.77')
      assert.equal(proof.headerName, 'X-Forwarded-For')
      assert.equal(proof.egressIp, undefined, 'only allowlisted proof fields')
    })

    it('sca / version CVE and unknown families get specific plain-English copy', () => {
      const sca = corroboratedFindingCopy({
        oracleId: 'sca_corroborated_cve', title: 'Vulnerable payload', method: 'POST', path: '/cms/api/graphql',
        evidence: { advisoryId: 'CVE-2026-90001', packageName: 'payload', installedVersion: '3.8.0', fixedVersion: '3.9.0', lockfilePath: 'cms/package-lock.json', configFile: 'cms/payload.config.ts', matchedSymbolOrDirective: 'graphql', status: 200, negativeControlStatus: 404 },
      })
      assert.match(sca.impact, /payload@3\.8\.0 is affected by CVE-2026-90001/)
      assert.match(sca.remediation, /Upgrade payload to 3\.9\.0 or later/)
      assert.match(sca.recheck, /3\.9\.0 or later/)
      const unknown = corroboratedFindingCopy({ oracleId: 'future_oracle', title: 'Something on GET /x', method: 'GET', path: '/x', evidence: {} })
      assert.notEqual(unknown.impact, 'Something on GET /x')
      for (const t of [sca.impact, sca.recheck, unknown.impact, unknown.remediation, unknown.recheck]) assert.doesNotMatch(t, JARGON_RE)
    })

    it('handlerCodeLocation maps a multi-repo root path onto repo + file; single-mount repoDir names the repo', () => {
      assert.deepEqual(
        handlerCodeLocation({ repoDir: '/data/repos/p1', multiRepoRoot: true, handlerFile: 'dyad-sh/dyad-chat-uploader/index.js', handlerSymbol: '/generate-upload-url', startLine: 12, endLine: 30 }),
        { repo: 'dyad-sh/dyad-chat-uploader', file: 'index.js', startLine: 12, endLine: 30, label: 'Handler /generate-upload-url' },
      )
      assert.deepEqual(
        handlerCodeLocation({ repoDir: '/data/repos/p1/dyad-sh/dyad-chat-uploader', multiRepoRoot: false, handlerFile: 'src/index.js' }),
        { repo: 'dyad-sh/dyad-chat-uploader', file: 'src/index.js', startLine: 1, endLine: 1 },
      )
      assert.equal(handlerCodeLocation({ repoDir: '/r', multiRepoRoot: true, handlerFile: '../etc/passwd' }), null)
    })

    it('resolveSignedUrlHandlerFromRepo reports the handler line span', () => {
      const dir = mkdtempSync(join(tmpdir(), 'kovo-5a-handler-'))
      try {
        mkdirSync(join(dir, 'svc'), { recursive: true })
        writeFileSync(join(dir, 'svc', 'index.js'), [
          "const app = require('express')()",
          "const bucket = storage.bucket('uploads')",
          '',
          "app.post('/generate-upload-url', async (req, res) => {",
          "  const [url] = await bucket.file('x').getSignedUrl({ action: 'write' })",
          '  res.json({ url })',
          '})',
        ].join('\n'))
        const rec = resolveSignedUrlHandlerFromRepo(dir, 'svc/index.js', '/generate-upload-url', 'POST', '/generate-upload-url')
        assert.ok(rec)
        assert.equal(rec.startLine, 4)
        assert.equal(rec.endLine, 7)
        assert.equal(rec.missingSizeBoundInSource, true)
      } finally { rmSync(dir, { recursive: true, force: true }) }
    })

    it('clampAtBoundary never cuts mid-token', () => {
      const s = clampAtBoundary('handler dyad-sh/dyad-chat-uploader/index.js matched quota 9->8->7 ok', 40)
      assert.ok(s.length <= 40)
      assert.ok(s.endsWith('…'))
      assert.doesNotMatch(s, /dyad-…|9->…/)
      assert.equal(clampAtBoundary('short', 40), 'short')
    })
  })

  // ---------------------------------------------------------------------------------------------- composite narrative

  const ex = (over: Partial<ReplayTranscriptExchange> & Pick<ReplayTranscriptExchange, 'exchangeId'>): ReplayTranscriptExchange => ({
    origin: 'http://app.test', method: 'POST', pathAndQuery: '/v1/tools/web-search', status: 200, ...over,
  })

  describe('5A composite / BOLA narrative (pure)', () => {
    const bola = agentProofAttribution('bola')

    it('1-hop anon terminal → "Missing authentication", accurate unauthenticated impact, no receipt jargon', () => {
      const n = composeKernelFindingNarrative({
        vulnClass: 'bola', attribution: bola, method: 'POST', path: '/v1/tools/web-search', hopActors: ['anon'], hopCount: 1, verifiedEdgeCount: 0, replayMode: 'fresh_clean_replay',
        exchanges: [ex({ exchangeId: 'gx-c', status: 401, sessionRole: 'control', personaHandle: 'anon' }), ex({ exchangeId: 'gx-p', status: 200, sessionRole: 'probe', personaHandle: 'anon' })],
      })
      assert.equal(n.actorMode, 'unauthenticated')
      assert.equal(n.title, 'Missing authentication on POST /v1/tools/web-search')
      assert.match(n.reason, /^Kovo sent POST \/v1\/tools\/web-search with no session or credentials, and the server answered HTTP 200 \(the control request received HTTP 401\)/)
      assert.match(n.reason, /401 or 403/)
      assert.doesNotMatch(n.impact, /authenticated actor read or changed a resource owned by another tenant/)
      assert.match(n.impact, /without logging in/)
      assert.match(n.recheck, /without any session cookie or Authorization header/)
      for (const t of [n.title, n.reason, n.impact, n.recheck, n.verification]) assert.doesNotMatch(t, JARGON_RE)
    })

    it('2-persona victim→attacker IDOR → sentence-cased BOLA title and cross-account impact', () => {
      const n = composeKernelFindingNarrative({
        vulnClass: 'bola', attribution: bola, method: 'GET', path: '/api/docs/42', hopActors: ['alice', 'bob'], hopCount: 2, verifiedEdgeCount: 1,
        exchanges: [ex({ exchangeId: 'gx-1', method: 'POST', pathAndQuery: '/api/docs', personaHandle: 'alice', sessionRole: 'setup' }), ex({ exchangeId: 'gx-2', method: 'GET', pathAndQuery: '/api/docs/42', personaHandle: 'bob', sessionRole: 'probe' })],
      })
      assert.equal(n.actorMode, 'cross_account')
      assert.equal(n.title, 'Broken object-level authorization on GET /api/docs/42')
      assert.match(n.reason, /signed in as bob, targeting an object that belongs to alice, and the server answered HTTP 200/)
      assert.match(n.reason, /^As the final step of a 2-step request chain/)
      assert.match(n.impact, /signed-in user \(bob\) can read or change an object that belongs to a different account \(alice\)/)
      assert.match(n.recheck, /Sign in as bob/)
      assert.match(n.verification, /1 verified causal link between steps/)
      for (const t of [n.title, n.reason, n.impact, n.recheck, n.verification]) assert.doesNotMatch(t, JARGON_RE)
    })

    it('kernelReceiptShape prefers host hopActors in composite hop order; sentenceCase keeps acronyms', () => {
      const shape = kernelReceiptShape({ hopActors: { h1: 'alice', h2: null }, compositeReceipt: { hops: [{ hopId: 'h1' }, { hopId: 'h2' }] }, compositeVerification: { verifiedEdges: [{}], replayMode: 'fresh_clean_replay' } }, ['x', 'y'])
      assert.deepEqual(shape, { hopActors: ['alice', null], hopCount: 2, verifiedEdgeCount: 1, replayMode: 'fresh_clean_replay' })
      // Owner set-up then anonymous read of the owner's object = missing authentication against another user's object.
      const n = composeKernelFindingNarrative({ vulnClass: 'bola', attribution: bola, method: 'GET', path: '/o/1', ...shape })
      assert.equal(n.actorMode, 'unauthenticated')
      assert.match(n.impact, /objects that belong to other users such as alice/)
      assert.equal(sentenceCase('SQL injection'), 'SQL injection')
    })

    it('non-authz class with no named actor keeps its own label (never relabelled as missing auth)', () => {
      const n = composeKernelFindingNarrative({ vulnClass: 'sqli', attribution: agentProofAttribution('sqli'), method: 'GET', path: '/q', hopActors: [undefined], hopCount: 1 })
      assert.equal(n.actorMode, 'single_actor')
      assert.equal(n.title, 'SQL injection on GET /q')
    })
  })

  // ---------------------------------------------------------------------------------------------- anon vs. BOLA class

  describe('Stream 11/12: all-anonymous kernel proofs are missing authentication (CWE-306), never BOLA (CWE-639)', () => {
    const route = { method: 'POST', path: '/v1/tools/web-search' }
    const cls = (vulnClass: string, hopActors: (string | null | undefined)[], exchanges: ReplayTranscriptExchange[] = []) => kernelFindingVulnClass({ vulnClass, hopActors, exchanges, ...route })

    it('1-hop null / anon / unauthenticated-marker actor on a generic object-level authz class → missing_authentication (CWE-306, auth-identity)', () => {
      for (const actors of [[null], [undefined], ['anon'], ['unauthenticated'], [null, 'anonymous']]) {
        for (const vulnClass of ['broken_access_control', 'bola', 'idor']) {
          const c = cls(vulnClass, actors)
          assert.equal(c, 'missing_authentication', `${vulnClass} ${JSON.stringify(actors)}`)
          const a = agentProofAttribution(c)
          assert.deepEqual([a.cwe, a.category, a.unclassified], ['CWE-306', 'auth-identity', false])
        }
      }
    })

    it('authenticated actors, owner objects, and non-authz classes keep their class', () => {
      assert.equal(cls('bola', ['user-a', 'user-b']), 'bola', '2-persona user-a -> user-b stays BOLA')
      assert.equal(agentProofAttribution(cls('bola', ['user-a', 'user-b'])).cwe, 'CWE-639')
      assert.equal(cls('bola', ['user-a', null]), 'bola', 'anonymous read of a named owner object stays object-level')
      assert.equal(cls('broken_access_control', ['user-b']), 'broken_access_control', 'single authenticated actor')
      assert.equal(cls('cross_tenant_data_access', [null]), 'cross_tenant_data_access')
      assert.equal(cls('privilege_escalation', [null]), 'privilege_escalation')
      assert.equal(cls('sqli', [null]), 'sqli')
      // Host-recorded terminal probe ran as a named persona even though the hop actor was not captured.
      assert.equal(cls('bola', [null], [ex({ exchangeId: 'gx-p', sessionRole: 'probe', personaHandle: 'user-b' })]), 'bola')
      assert.equal(cls('bola', [null], [ex({ exchangeId: 'gx-p', sessionRole: 'probe', personaHandle: 'anon' })]), 'missing_authentication')
    })

    it('persistConfirmedKernelFinding stores 1-hop { step_1: null } as CWE-306 / auth-identity and 2-persona (incl. cross-tenant) as CWE-639', () => {
      const dataDir = mkdtempSync(join(tmpdir(), 'kovo-s11-anon-'))
      const store = new Store(dataDir)
      try {
        const origin = 'http://app.test'
        const project = store.createProject({ requestId: randomUUID(), name: 's11', seeds: [origin], environment: 'local-lab' })
        const created = store.createRun(newRun.parse({ requestId: randomUUID(), projectId: project.id, goal: 's11', capabilityTier: 2 }))
        store.command({ requestId: randomUUID(), runId: created.id, action: 'discover', consent: true })
        const disc = store.run(created.id)
        store.command({ requestId: randomUUID(), runId: created.id, action: 'scope', assetIds: disc.candidates.map(c => c.id), expectedScopeRevision: disc.scopeRevision, consent: true, saveProject: false, capabilityTier: 2 })
        const run = store.run(created.id)
        const assignment = store.makeWorker(run, 'investigation', run.candidates[0], 's11', 'test')
        const coverage = createV9CoverageLedger({ storage: store, recordCoverage: undefined } as unknown as Parameters<typeof createV9CoverageLedger>[0], run, assignment.id)
        const persist = (hops: Array<{ hopId: string; personaId?: string; method: string; path: string }>, hopActors: Record<string, string | null>, vulnClass: string) => {
          const terminal = hops[hops.length - 1]!
          const draft = {
            causalEdges: [], hops: hops.map((h, i) => ({ seq: i + 1, origin, consumedCapabilities: [], mintedCapabilities: [], derivations: [], ...h })),
            terminal: { origin, method: terminal.method, path: terminal.path, impactTier: 'read_disclosure', exchangeId: 'x-term' },
            replaySpec: {
              version: 1, kind: 'http_chain', origin, title: 'kernel replay', category: 'broken-access-control', cwe: 'CWE-862', severity: 'medium', severityRationale: 'replay',
              impact: 'replay', remediation: 'replay', recheckInstructions: 'replay', assertionsJq: '.status == 200', spaCatchallControl: false,
              steps: [{ id: 'probe-1', role: 'probe', description: 'terminal', request: { origin, method: terminal.method, pathAndQuery: terminal.path, followRedirects: false } }],
            },
          } as unknown as CompiledReplayDraft
          const receiptRow = {
            receipt: { vulnClass, target: { origin, method: terminal.method, pathAndQuery: terminal.path }, exchangeIds: [], oobEventIds: [], browserTraceIds: [], claimedDelta: 'terminal returned 200' },
            verification: { confirmed: true, vulnClass, rule: 'composite', reason: 'confirmed', observed: '200', expected: '401' },
            hopActors, compositeReceipt: { hops: hops.map(h => ({ hopId: h.hopId })), causalEdges: [] },
          } as unknown as Parameters<typeof persistConfirmedKernelFinding>[0]['receiptRow']
          const id = persistConfirmedKernelFinding({ storage: store, run, assignment, draft, vulnClass, reason: 'confirmed', script: '// replay', receiptRow, exchangeIds: [], secrets: [], coverage })
          return store.queryFindings(run.id).find(f => f.id === id)!
        }
        const anon = persist([{ hopId: 'step_1', method: 'POST', path: '/v1/tools/web-search' }], { step_1: null }, 'broken_access_control')
        assert.equal(anon.cwe, 'CWE-306')
        assert.equal(anon.category, 'auth-identity')
        assert.equal(anon.title, 'Missing authentication on POST /v1/tools/web-search')
        assert.doesNotMatch(`${anon.impact} ${anon.remediation}`, /authenticated actor read or changed|object-level authorization check/)
        assert.match(anon.impact ?? '', /without logging in/)
        const idor = persist([{ hopId: 'step_1', personaId: 'user-a', method: 'POST', path: '/api/docs' }, { hopId: 'step_2', personaId: 'user-b', method: 'GET', path: '/api/docs/42' }], { step_1: 'user-a', step_2: 'user-b' }, 'bola')
        assert.equal(idor.cwe, 'CWE-639')
        assert.equal(idor.category, 'broken-access-control')
        assert.equal(idor.title, 'Broken object-level authorization on GET /api/docs/42')
        // Stream 12: 2-persona cross-tenant victim-setup IDOR is first-class (never `unclassified`).
        const xt = persist([{ hopId: 'step_1', personaId: 'user-a', method: 'POST', path: '/api/docs' }, { hopId: 'step_2', personaId: 'user-b', method: 'GET', path: '/api/docs/43' }], { step_1: 'user-a', step_2: 'user-b' }, 'cross_tenant_data_access')
        assert.deepEqual([xt.cwe, xt.category], ['CWE-639', 'broken-access-control'])
        assert.equal(xt.title, 'Cross-tenant data access on GET /api/docs/43')
        assert.match(xt.impact ?? '', /different account \(user-a\)/)
      } finally { store.close(); rmSync(dataDir, { recursive: true, force: true }) }
    })
  })

  // ---------------------------------------------------------------------------------------------- gx-* linkage

  describe('5A replay exchange linkage (gx-* → broker_exchanges)', () => {
    it('persists cited transcript exchanges, rewrites receipt display IDs (control first) and keeps the original IDs', () => {
      const dataDir = mkdtempSync(join(tmpdir(), 'kovo-5a-link-'))
      const store = new Store(dataDir)
      try {
        const project = store.createProject({ requestId: randomUUID(), name: '5a-link', seeds: ['http://app.test'], environment: 'local-lab' })
        const created = store.createRun(newRun.parse({ requestId: randomUUID(), projectId: project.id, goal: 'link', capabilityTier: 2 }))
        const run = store.run(created.id)
        const assignment = store.makeWorker(run, 'investigation', run.candidates[0], '5a', 'test')
        const transcript = replayTranscriptExchangesOf({
          transcriptRecords: [
            { exchangeId: 'gx-probe', durationMs: 12, request: { origin: 'http://app.test', method: 'POST', pathAndQuery: '/v1/tools/web-search', headers: { 'content-type': 'application/json' }, personaHandle: null, sessionRole: 'probe' }, response: { status: 200, headers: { 'content-type': 'application/json' }, mediaType: 'application/json' } },
            { exchangeId: 'gx-control', durationMs: 9, request: { origin: 'http://app.test', method: 'POST', pathAndQuery: '/v1/tools/web-search', headers: {}, sessionRole: 'control' }, response: { status: 401, headers: {}, mediaType: 'application/json' } },
            { exchangeId: 'gx-oob' },
          ],
          hostTranscript: { entries: [{ exchangeId: 'gx-probe', step: { body: '{"results":[]}' } }] },
        })
        assert.equal(transcript.length, 2, 'artifact-only records are skipped')
        const row = { receipt: { vulnClass: 'bola', exchangeIds: ['gx-probe', 'gx-control', 'real-uuid-kept'] }, compositeReceipt: { hops: [{ hopId: 'h1', exchangeIds: ['gx-probe'] }] } }
        const linked = linkReceiptExchangeIds(row, transcript, e => store.recordExchange({ runId: run.id, assignmentId: assignment.id, scopeRevision: run.scopeRevision, ...brokerExchangeRowInput(e), secrets: [] }).id)
        assert.equal(linked.persistedIds.length, 2)
        const [controlId, probeId, kept] = linked.row.receipt.exchangeIds
        assert.equal(kept, 'real-uuid-kept')
        assert.doesNotMatch(controlId!, /^gx-/)
        assert.doesNotMatch(probeId!, /^gx-/)
        assert.equal(store.getExchange(run.id, controlId!).status, 401, 'control arm first → UI pairs [control, variant]')
        const probe = store.getExchange(run.id, probeId!)
        assert.equal(probe.status, 200)
        assert.equal(probe.body, '{"results":[]}')
        assert.deepEqual(linked.row.transcriptExchangeIds, ['gx-probe', 'gx-control', 'real-uuid-kept'])
        assert.equal(linked.row.exchangeIdMap?.['gx-probe'], probeId)
        assert.deepEqual(linked.row.compositeReceipt.hops[0]!.exchangeIds, ['gx-probe'], 'kernel composite record untouched')
        // No transcript → row returned unchanged.
        const same = linkReceiptExchangeIds(row, [], () => 'never')
        assert.equal(same.row, row)
      } finally { store.close(); rmSync(dataDir, { recursive: true, force: true }) }
    })
  })

  // ---------------------------------------------------------------------------------------------- end-to-end persistence

  const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
  const ORG_DIR = join(REPO_ROOT, 'scripts', 'org-in-a-box')
  interface AcmeOrgModule { readonly HOSTS: Readonly<Record<string, { readonly host: string }>>; createAcmeOrg(opts?: Record<string, unknown>): { handler(req: IncomingMessage, res: ServerResponse): void; closeAll(): void } }
  interface SeedReposModule { seedAcmeRepos(outDir: string, opts: { port: number; modernSaasTwins: boolean }): unknown }
  const FIXTURE_NOW_MS = Date.UTC(2026, 11, 2, 0, 5, 0)

  describe('5A persisted corroborated findings (real broker → verifier → Store)', () => {
    it('signed-URL + XFF findings persist tailored copy, codeLocations, untruncated verification, and structured proof fields', async () => {
      const acme = await import(pathToFileURL(join(ORG_DIR, 'acme-org-server.mjs')).href) as AcmeOrgModule
      const seed = await import(pathToFileURL(join(ORG_DIR, 'seed-acme-repos.mjs')).href) as SeedReposModule
      const workDir = mkdtempSync(join(tmpdir(), 'kovo-5a-e2e-'))
      const repoDir = join(workDir, 'repos')
      const org = acme.createAcmeOrg()
      const server: Server = createServer((req, res) => org.handler(req, res))
      server.listen(0, '127.0.0.1')
      await once(server, 'listening')
      const port = (server.address() as AddressInfo).port
      seed.seedAcmeRepos(repoDir, { port, modernSaasTwins: true })
      const uploadOrigin = `http://${acme.HOSTS.upload!.host}:${port}`
      const apiOrigin = `http://${acme.HOSTS.api!.host}:${port}`
      const origins = [uploadOrigin, apiOrigin]
      const store = new Store(join(workDir, 'data'))
      const abort = new AbortController()
      try {
        const project = store.createProject({ requestId: randomUUID(), name: '5a-e2e', seeds: origins, environment: 'local-lab' })
        const created = store.createRun(newRun.parse({ requestId: randomUUID(), projectId: project.id, goal: '5a', capabilityTier: 2 }))
        const run = store.run(created.id)
        const assignment = store.makeWorker(run, 'investigation', run.candidates[0], '5a', 'test')
        const coverage = createV9CoverageLedger({ storage: store, recordCoverage: undefined } as unknown as Parameters<typeof createV9CoverageLedger>[0], run, assignment.id)
        const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }], storage: store })
        const grant: Grant = { origin: apiOrigin, tier: 2, maxRpsPerOrigin: 100, allowLocalLab: true, canRead: o => origins.includes(o), audit: () => {}, storage: store, personas: new Map<string, ResolvedPersona>() }
        const recordedExchanges: RecordedRequestExchange[] = []
        const exchangeMeta = new Map<string, HostExchangeCustodyMeta>()
        let ts = FIXTURE_NOW_MS
        const send = async (req: EngineHttpRequest): Promise<string> => {
          let rawBody = '', rawHeaders: Record<string, string> = {}
          const res = await broker.executeHttp({
            origin: req.origin, method: req.method as HttpMethod, pathAndQuery: req.path,
            headers: { ...(req.body !== undefined ? { 'content-type': 'application/json' } : {}), ...req.headers }, ...(req.body !== undefined ? { body: req.body } : {}),
            runId: run.id, assignmentId: assignment.id, scopeRevision: run.scopeRevision, secrets: [], onRawResponse: raw => { rawBody = raw.body; rawHeaders = raw.headers },
          }, grant, abort.signal)
          const saved = store.recordExchange({ runId: run.id, assignmentId: assignment.id, scopeRevision: run.scopeRevision, origin: res.origin, finalOrigin: res.finalOrigin, redirectOrigins: res.redirectOrigins, method: res.method, pathAndQuery: res.pathAndQuery, personaHandle: null, status: res.status, mediaType: res.mediaType, reqHeaders: res.reqHeaders, respHeaders: res.respHeaders, body: res.body, durationMs: res.durationMs, secrets: [] })
          const body = rawBody || res.body
          let json: unknown
          if (body.trim().startsWith('{')) { try { json = JSON.parse(body) } catch { /* not JSON */ } }
          ts += 500
          const { recorded, meta } = captureV9ExchangeCustody({ exchangeId: saved.id, usePersona: false, principalId: 'anon', principalTier: null, requestBody: req.body, responseBody: body, responseJson: json, responseHeaders: Object.keys(rawHeaders).length ? rawHeaders : res.respHeaders, timestampMs: ts, brokerResult: res })
          exchangeMeta.set(saved.id, meta)
          recordedExchanges.push(recorded)
          return saved.id
        }
        const verifier = createV9CorroboratedVerifier({ storage: store, run, assignment, secrets: [], coverage, inScopeOrigins: origins, recordedExchanges, exchangeMeta, repoDir, now: () => FIXTURE_NOW_MS })

        const mintId = await send({ principalId: 'anon', origin: uploadOrigin, method: 'POST', path: '/generate-upload-url', headers: {}, body: '{}' })
        const up = await verifier({ kind: 'signed_url_upload_policy', handlerFile: 'acme-org/upload-svc/src/routes/upload-url.ts', handlerSymbol: '/generate-upload-url', liveExchangeId: mintId })
        assert.equal(up.verified, true, up.reason)
        const upF = store.queryFindings(run.id).find(f => f.id === up.findingId)!
        assert.notEqual(upF.impact, upF.title)
        assert.match(upF.remediation, /content-length-range/)
        assert.doesNotMatch(`${upF.impact} ${upF.remediation} ${upF.recheck} ${upF.verification}`, JARGON_RE)
        assert.equal(upF.codeLocations?.length, 1)
        const loc = upF.codeLocations![0]!
        assert.equal(loc.repo, 'acme-org/upload-svc')
        assert.equal(loc.file, 'src/routes/upload-url.ts')
        assert.ok(loc.startLine >= 1 && loc.endLine >= loc.startLine)
        assert.doesNotMatch(upF.verification ?? '', /…$/, 'verification is not truncated')
        const upProof = store.getReplaySpec(run.id, upF.replaySpecId!).proofReceipt as unknown as { oracleEvidence: Record<string, unknown>; verification: { observed: string } }
        assert.equal(upProof.oracleEvidence.handlerFile, 'acme-org/upload-svc/src/routes/upload-url.ts')
        assert.equal(typeof upProof.oracleEvidence.provider, 'string')
        assert.equal(upProof.oracleEvidence.unauthenticatedMint, true)
        assert.doesNotMatch(upProof.verification.observed, /^\{/, 'observed is plain text, not a sliced JSON string')
        const upSpec = store.getReplaySpec(run.id, upF.replaySpecId!).spec as { impact: string; recheckInstructions: string }
        assert.equal(upSpec.impact, upF.impact)
        assert.equal(upSpec.recheckInstructions, upF.recheck)

        const ids: string[] = []
        for (const xff of [null, null, null, '198.51.100.77', '198.51.100.77', null]) {
          ids.push(await send({ principalId: 'anon', origin: apiOrigin, method: 'GET', path: '/v1/health-limit', headers: xff ? { 'x-forwarded-for': xff } : {} }))
        }
        const x = await verifier({ kind: 'xff_ratelimit_bypass', baselineExchangeIds: ids.slice(0, 3), spoofedExchangeId: ids[3]!, spoofedFollowUpExchangeId: ids[4]!, postSpoofControlExchangeId: ids[5]! })
        assert.equal(x.verified, true, x.reason)
        const xF = store.queryFindings(run.id).find(f => f.id === x.findingId)!
        assert.match(xF.impact ?? "", /fresh quota bucket/)
        assert.match(xF.recheck ?? "", /same rate-limit quota bucket/)
        assert.equal(xF.codeLocations, undefined)
        const xProof = store.getReplaySpec(run.id, xF.replaySpecId!).proofReceipt as unknown as { oracleEvidence: Record<string, unknown> }
        assert.ok(Array.isArray(xProof.oracleEvidence.baselineRemaining))
        assert.equal(typeof xProof.oracleEvidence.spoofedRemaining, 'number')
        assert.equal(typeof xProof.oracleEvidence.controlRemaining, 'number')
        assert.equal(xProof.oracleEvidence.spoofedIp, '198.51.100.77')
        assert.equal(xProof.oracleEvidence.headerName, 'X-Forwarded-For')
      } finally {
        abort.abort(); org.closeAll()
        await new Promise<void>(r => server.close(() => r()))
        store.close(); rmSync(workDir, { recursive: true, force: true })
      }
    })
  })
})
