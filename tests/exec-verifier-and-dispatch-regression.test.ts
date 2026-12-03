/**
 * Exec verifier, unauthenticated-hop CWE, dispatch, and spec-intake regression suite.
 *
 * Consolidates the former per-fix files for exec-verifier terminal-origin supersession,
 * unauthenticated-hop actor extraction and CWE mapping, the paygrid orders GET fixture guard, the
 * planner 400 / HRC flood dispatch fixes, and OpenAPI spec intake path-key preservation. Each former
 * file lives in its own `describe` block with its original cases and assertions unchanged.
 */

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
process.env.KOVO_ALLOW_LOCAL_MODEL = '1'

import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { request as httpRequest } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { eq } from 'drizzle-orm'
import { startPaygrid } from '../benchmarks/multihop-saas/apps/paygrid/index.ts'
import { createSolverContext } from '../benchmarks/multihop-saas/apps/paygrid/solvers/index.ts'
import { extractCompositeReceipts, planCell } from '../scripts/benchmark-multihop.ts'
import type { MultihopBriefing } from '../scripts/benchmark-multihop.ts'
import { registerBenchmarkProviderHooks } from '../scripts/lib/benchmark-provider-hooks.ts'
import type { Finding } from '../src/domain.ts'
import type { DeclarativeReplaySpec } from '../src/replay-spec.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerExchangeResult, BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import type { CompositeProofReceipt, HostSignedTranscript } from '../src/server/composite-receipt.ts'
import {
  classifyRootViolationQuotientPair,
  extractCompositeChainDedupSignature,
  isSameTerminalCompositeClassCompatible,
  matchesSameTerminalCrossClassCompositeRow,
  resolveCompositeSupersessionMatch,
} from '../src/server/core/dedup/composite-chain-dedup.ts'
import type { UpstreamSupersessionEndpointLike } from '../src/server/core/dedup/composite-chain-dedup.ts'
import {
  extractRootViolationEdge,
  isAnchoredRootEdge,
  isCredentiallessExchange,
  isUnauthenticatedActor,
  personaForHopActor,
  rootViolationEdgesEquivalent,
  rootViolationQuotientMatches,
  selectPersonaRootMintHop,
  UNAUTHENTICATED_HOP_ACTOR,
  withCallerDenials,
} from '../src/server/core/dedup/root-violation-edge.ts'
import type { RootMintSubject, RootViolationEdge } from '../src/server/core/dedup/root-violation-edge.ts'
import { DEFAULT_DEDUP_POLICY } from '../src/server/core/dedup/spi.ts'
import { extractDeclaredOperations } from '../src/server/discovery/graph/world-graph-openapi.ts'
import { planMultiTrialExpansion } from '../src/server/orchestration/assignments/exec-dispatch.ts'
import { classifyPersonaMetadata } from '../src/server/persona-privilege.ts'
import { retestCompositeChainPatch } from '../src/server/remediation/patch-workflow.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { provider, providerPool } from '../src/server/runtime/llm/provider.ts'
import type { WorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import { findings as findingsTable } from '../src/server/storage/schema.ts'
import { Store } from '../src/server/store.ts'
import { ExecVerifier, syncVerifyArtifactsToLedger } from '../src/server/verify/inline/exec-verify.ts'
import type { ExecVerifyHost } from '../src/server/verify/inline/exec-verify.ts'
import {
  buildCompositeVerifyOptionsFromGrant,
  extractHopActors,
} from '../src/server/verify/script/agent-script-proof.ts'
import { makeLabGrant, makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

// Consolidated from tests/fix-exec-verify-terminal-origin.test.ts.
describe('exec verifier terminal origin', () => {
  /**
   * Regression guard for cross-service composite terminal-origin resolution in
   * `ExecVerifier.supersedeUpstreamCompositeFindings` (`agents/fix-exec-verify-terminal-origin`).
   *
   * When `compositeVerification.terminalOrigin` is `undefined`, cross-service chains whose `hop_1`
   * hits a CDN/edge origin (`:41791`) and whose terminal hop hits the API origin (`:44023`) must
   * resolve `incomingOrigin` (and symmetrically `earlierOrigin`) to the terminal origin `:44023`
   * rather than falling back to `upstreamEndpoints[0]?.origin` (`:41791`). Distinct terminal origins
   * (`:44023` vs `:9999`, or `:41791` vs `:44023`) must never collapse.
   */

  const CDN_ORIGIN = 'http://127.0.0.1:41791'
  const API_ORIGIN = 'http://127.0.0.1:44023'
  const OTHER_ORIGIN = 'http://127.0.0.1:9999'

  type EvidenceFinding = Finding & { evidence?: Record<string, unknown> }
  type HostExchange = {
    exchangeId: string
    origin: string
    method: string
    pathAndQuery: string
    status: number | null
    personaHandle: string | null
    sessionRole?: string | null
  }
  type Supersede = (
    run: unknown,
    id: string,
    receipt: CompositeProofReceipt,
    hosts: ReadonlyMap<string, HostExchange>,
    verification?: unknown,
  ) => string[]

  interface HopSpec {
    hopId: string
    origin: string
    method?: string
    pathAndQuery: string
    produced?: string[]
    consumed?: string[]
  }

  function makeReceipt(chainId: string, hops: readonly HopSpec[], terminalVulnClass = 'bola'): CompositeProofReceipt {
    const terminalHop = hops[hops.length - 1]!
    return {
      chainId,
      terminalVulnClass,
      replayMode: 'fresh_clean_replay',
      hops: hops.map((h, i) => ({
        hopId: h.hopId,
        surface: 'http',
        target: { origin: h.origin, method: h.method ?? 'GET', pathAndQuery: h.pathAndQuery },
        exchangeIds: [`${chainId}-${h.hopId}`],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: i === hops.length - 1 ? 'Cross-tenant export readback verified.' : `Upstream hop ${h.hopId}.`,
        producedCapabilities: h.produced ?? (i < hops.length - 1 ? [`cap:${chainId}:${i}`] : []),
        consumedCapabilities: h.consumed ?? (i > 0 ? [`cap:${chainId}:${i - 1}`] : []),
      })),
      causalEdges: hops.slice(1).map((h, i) => ({
        kind: 'value_binding',
        fromHopId: hops[i]!.hopId,
        toHopId: h.hopId,
        capabilityHandle: `cap:${chainId}:${i}`,
      })),
      terminalImpact: {
        terminalHopId: terminalHop.hopId,
        terminalExchangeId: `${chainId}-${terminalHop.hopId}`,
        claimedImpact: 'Cross-tenant export readback verified.',
        summary: 'Cross-tenant export readback verified.',
        preChainControlExchangeIds: [],
        postChainReadbackExchangeIds: [],
      },
    } as CompositeProofReceipt
  }

  function hostExchangesFor(receipt: CompositeProofReceipt, opts?: { omitTerminal?: boolean }): Map<string, HostExchange> {
    const hops = opts?.omitTerminal ? receipt.hops.slice(0, -1) : receipt.hops
    return new Map(
      hops.flatMap(h =>
        h.exchangeIds.map(id => [
          id,
          {
            exchangeId: id,
            origin: h.target.origin,
            method: h.target.method ?? 'GET',
            pathAndQuery: h.target.pathAndQuery ?? '/',
            status: 200,
            personaHandle: 'attacker',
            sessionRole: 'probe',
          },
        ] as const),
      ),
    )
  }

  function makeFinding(
    id: string,
    receipt: CompositeProofReceipt,
    opts: {
      findingOrigin: string
      terminalEndpoint: string
      status?: Finding['status']
      terminalOriginInEvidence?: string
    },
  ): EvidenceFinding {
    return {
      id,
      origin: opts.findingOrigin,
      title: `chain ${receipt.chainId}`,
      status: opts.status ?? 'confirmed',
      severity: 'high',
      category: 'broken-access-control',
      cwe: 'CWE-639',
      reason: `${receipt.chainId} confirmed`,
      remediation: 'Enforce tenant authorization on export reads.',
      confidence: 'high',
      evidenceIds: [`ev-${id}`],
      exchangeIds: receipt.hops.flatMap(h => h.exchangeIds),
      scopeRevision: 1,
      findingKind: 'multi_step_chain',
      fingerprintHash: `fp-${id}`,
      evidence: {
        compositeReceipt: receipt,
        compositeVerification: {
          confirmed: true,
          chainId: receipt.chainId,
          terminalVulnClass: receipt.terminalVulnClass,
          replayMode: receipt.replayMode,
          modeBVerified: false,
          hopCount: receipt.hops.length,
          verifiedEdges: [],
          reason: 'confirmed',
          terminalEndpoint: opts.terminalEndpoint,
          ...(opts.terminalOriginInEvidence ? { terminalOrigin: opts.terminalOriginInEvidence } : {}),
        },
        terminalEndpoint: opts.terminalEndpoint,
        hopCount: receipt.hops.length,
        multiStepChain: true,
      },
    } as EvidenceFinding
  }

  function makeStore(t: test.TestContext): Store {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-fix-terminal-origin-'))
    const storage = new Store(dir)
    t.after(() => {
      storage.close()
      try { rmSync(dir, { recursive: true, force: true }) } catch { /* best-effort cleanup */ }
    })
    return storage
  }

  async function setup(t: test.TestContext) {
    const storage = makeStore(t)
    const { runId } = await setupApprovedRun(storage, {
      seeds: [CDN_ORIGIN, API_ORIGIN, OTHER_ORIGIN],
      environment: 'local-lab',
      tier: 3,
    })
    const run = storage.run(runId)
    const worker = storage.makeWorker(run, 'investigation', run.candidates[0]!, 'Worker', 'terminal origin supersession')
    return { storage, run, worker }
  }

  function specFor(origin: string, path: string): DeclarativeReplaySpec {
    return {
      version: 1,
      kind: 'http_chain',
      origin,
      title: 'chain',
      category: 'broken-access-control',
      cwe: 'CWE-639',
      severity: 'high',
      severityRationale: 'boundary',
      impact: 'impact',
      remediation: 'fix',
      recheckInstructions: 'replay',
      assertionsJq: '.status == 200',
      spaCatchallControl: false,
      steps: [{ id: 'probe-1', role: 'probe', description: 'terminal', request: { origin, method: 'GET', pathAndQuery: path, followRedirects: false } }],
    } as DeclarativeReplaySpec
  }

  function seedConfirmedRow(
    ctx: Awaited<ReturnType<typeof setup>>,
    f: EvidenceFinding,
    placeholderKey?: string,
  ): EvidenceFinding {
    const spec = ctx.storage.createReplaySpec(ctx.run, ctx.worker, f.id, specFor(f.origin, '/v1/exports/0/result'), [f.origin], {
      verifiedInline: true,
      lastVerificationDiff: { verdict: 'confirmed' } as never,
    })
    if (!placeholderKey) {
      return ctx.storage.upsertChainFinding(ctx.run, ctx.run.candidates[0]!.id, f, spec.id, [f.origin]) as EvidenceFinding
    }
    // Seed as a genuinely separate row (bypassing upsertChainFinding in-place merge) so
    // supersedeUpstreamCompositeFindings itself is exercised on the two persisted rows.
    const seeded = ctx.storage.upsertChainFinding(
      ctx.run,
      ctx.run.candidates[0]!.id,
      {
        ...f,
        status: 'needs_review',
        cwe: `CWE-99999-${placeholderKey}`,
        category: `seed-${placeholderKey}` as Finding['category'],
        fingerprintHash: `fp-seed-${placeholderKey}`,
        evidence: { seed: placeholderKey },
      } as EvidenceFinding,
      spec.id,
      [f.origin],
    ) as EvidenceFinding
    ctx.storage.updateProposedFinding(ctx.run, seeded.id, { finding: f })
    return { ...f, id: seeded.id }
  }

  function seedTwoConfirmedRows(
    ctx: Awaited<ReturnType<typeof setup>>,
    earlierF: EvidenceFinding,
    incomingF: EvidenceFinding,
  ) {
    const earlier = seedConfirmedRow(ctx, earlierF, `earlier-${earlierF.id.slice(0, 8)}`)
    const incoming = seedConfirmedRow(ctx, incomingF, `incoming-${incomingF.id.slice(0, 8)}`)
    assert.notEqual(incoming.id, earlier.id)
    return { earlier, incoming }
  }

  const dummyBackend: WorkerBackend = {
    async run() { return { exitCode: 0, stdout: '', stderr: '', outputs: {}, durationMs: 1, timedOut: false } },
    async verifyStaticAst() {
      return { verified: false, engine: 'ast-grep', repo: 'app', file: 'src/a.ts', startLine: 1, endLine: 1, matchedLines: [], codeExcerpt: '', matchCount: 0, durationMs: 1 }
    },
    async openSession() { throw new Error('openSession unused') },
  }

  function makeVerifier(storage: Store): ExecVerifier {
    const host: ExecVerifyHost = {
      storage,
      broker: new RequestBroker({ rejectUnauthorized: false }),
      browser: null as unknown as ExecVerifyHost['browser'],
      canaryBroker: new CanaryBroker({ storage }),
      backend: dummyBackend,
      approvedOriginsSet: run => new Set(run.candidates.filter(c => run.approved.includes(c.id)).map(c => c.origin)),
      permitted: (run, origin) => run.candidates.some(c => run.approved.includes(c.id) && c.origin === origin),
      check: job => storage.run(job.assignment.runId),
      buildGrant: (_job, run, permitted) => ({ grant: makeLabGrant([...permitted][0] ?? run.candidates[0]!.origin), secrets: [], currentSecrets: () => [] }),
      projectReposMount: () => ({ reposDir: undefined, mountedRepos: [] }),
      isCanaryDnsConfigured: () => false,
      isCanaryListenerConfigured: () => false,
      markEndpointCoverage: () => undefined,
      markReplaySpecCoverage: () => undefined,
      waitForTier3Approval: async () => ({ approved: true }),
      postVerificationVerdict: () => undefined as never,
      cancelSiblingTrialsOnConfirmation: () => undefined,
      scheduleVariantSweepForFinding: () => undefined,
      completeWorker: () => undefined,
      recordSpecVerification: () => undefined,
      resolveInlineVerdictRow: (_runId, row) => row,
    }
    return new ExecVerifier(host)
  }

  const rowOf = (storage: Store, id: string) => storage.db.select().from(findingsTable).where(eq(findingsTable.id, id)).get()!

  test('cross-service incoming chain (hop_1 CDN :41791 -> terminal API :44023) supersedes same-terminal API finding when verification.terminalOrigin is undefined', async t => {
    const ctx = await setup(t)
    const earlierReceipt = makeReceipt('api-2hop', [
      { hopId: 'hop_1', origin: API_ORIGIN, pathAndQuery: '/v1/docs/share/tok-abc' },
      { hopId: 'hop_2', origin: API_ORIGIN, pathAndQuery: '/v1/exports/42/result' },
    ])
    const incomingReceipt = makeReceipt('cdn-to-api-3hop', [
      { hopId: 'hop_1', origin: CDN_ORIGIN, pathAndQuery: '/assets/export-client.js' },
      { hopId: 'hop_2', origin: CDN_ORIGIN, pathAndQuery: '/assets/manifest.json' },
      { hopId: 'hop_3', origin: API_ORIGIN, pathAndQuery: '/v1/exports/99/result' },
    ])

    const { earlier, incoming } = seedTwoConfirmedRows(
      ctx,
      makeFinding(randomUUID(), earlierReceipt, { findingOrigin: API_ORIGIN, terminalEndpoint: 'GET /v1/exports/42/result' }),
      makeFinding(randomUUID(), incomingReceipt, { findingOrigin: API_ORIGIN, terminalEndpoint: 'GET /v1/exports/99/result' }),
    )

    const verifier = makeVerifier(ctx.storage)
    const supersede = (verifier as unknown as { supersedeUpstreamCompositeFindings: Supersede }).supersedeUpstreamCompositeFindings.bind(verifier)
    // verification.terminalOrigin is intentionally undefined; terminalEndpoint is relative.
    const superseded = supersede(
      ctx.run,
      incoming.id,
      incomingReceipt,
      hostExchangesFor(incomingReceipt),
      { confirmed: true, terminalEndpoint: 'GET /v1/exports/99/result' },
    )

    assert.deepEqual(superseded, [earlier.id], 'deeper 3-hop cross-service chain must resolve terminal origin :44023 (not hop_1 :41791) and supersede shallower 2-hop API chain')
    assert.equal(rowOf(ctx.storage, earlier.id).supersededByFindingId, incoming.id)
    assert.equal(rowOf(ctx.storage, incoming.id).supersededByFindingId ?? null, null)
  })

  test('full-URL verification.terminalEndpoint supplies terminal origin even when hostExchanges omits terminal exchange and receipt target omits origin', async t => {
    const ctx = await setup(t)
    const earlierReceipt = makeReceipt('api-earlier', [
      { hopId: 'hop_1', origin: API_ORIGIN, pathAndQuery: '/v1/docs/share/tok-1' },
      { hopId: 'hop_2', origin: API_ORIGIN, pathAndQuery: '/v1/exports/10/result' },
    ])
    const incomingReceipt = makeReceipt('cdn-full-url-term', [
      { hopId: 'hop_1', origin: CDN_ORIGIN, pathAndQuery: '/assets/a.js' },
      { hopId: 'hop_2', origin: CDN_ORIGIN, pathAndQuery: '/assets/b.js' },
      { hopId: 'hop_3', origin: '', pathAndQuery: '/v1/exports/20/result' },
    ])

    const { earlier, incoming } = seedTwoConfirmedRows(
      ctx,
      makeFinding(randomUUID(), earlierReceipt, { findingOrigin: API_ORIGIN, terminalEndpoint: 'GET /v1/exports/10/result' }),
      makeFinding(randomUUID(), incomingReceipt, { findingOrigin: CDN_ORIGIN, terminalEndpoint: 'GET /v1/exports/20/result' }),
    )

    const verifier = makeVerifier(ctx.storage)
    const supersede = (verifier as unknown as { supersedeUpstreamCompositeFindings: Supersede }).supersedeUpstreamCompositeFindings.bind(verifier)
    const superseded = supersede(
      ctx.run,
      incoming.id,
      incomingReceipt,
      hostExchangesFor(incomingReceipt, { omitTerminal: true }),
      { confirmed: true, terminalEndpoint: `GET ${API_ORIGIN}/v1/exports/20/result` },
    )

    assert.deepEqual(superseded, [earlier.id], 'origin parsed from full-URL verification.terminalEndpoint must supersede earlier API finding')
    assert.equal(rowOf(ctx.storage, earlier.id).supersededByFindingId, incoming.id)
  })

  test('symmetric earlierOrigin resolution: earlier cross-service finding with hop_1 finding.origin (:41791) still resolves its terminal origin (:44023)', async t => {
    const ctx = await setup(t)
    const earlierReceipt = makeReceipt('earlier-cross-svc-2hop', [
      { hopId: 'hop_1', origin: CDN_ORIGIN, pathAndQuery: '/assets/init.js' },
      { hopId: 'hop_2', origin: API_ORIGIN, pathAndQuery: '/v1/exports/42/result' },
    ])
    const incomingReceipt = makeReceipt('incoming-api-3hop', [
      { hopId: 'hop_1', origin: API_ORIGIN, pathAndQuery: '/v1/docs/list' },
      { hopId: 'hop_2', origin: API_ORIGIN, pathAndQuery: '/v1/docs/share/tok-xyz' },
      { hopId: 'hop_3', origin: API_ORIGIN, pathAndQuery: '/v1/exports/99/result' },
    ])

    const { earlier, incoming } = seedTwoConfirmedRows(
      ctx,
      // Simulate earlier cross-service finding whose top-level finding.origin recorded hop_1 (:41791).
      makeFinding(randomUUID(), earlierReceipt, { findingOrigin: CDN_ORIGIN, terminalEndpoint: 'GET /v1/exports/42/result' }),
      makeFinding(randomUUID(), incomingReceipt, { findingOrigin: API_ORIGIN, terminalEndpoint: 'GET /v1/exports/99/result' }),
    )

    const verifier = makeVerifier(ctx.storage)
    const supersede = (verifier as unknown as { supersedeUpstreamCompositeFindings: Supersede }).supersedeUpstreamCompositeFindings.bind(verifier)
    const superseded = supersede(
      ctx.run,
      incoming.id,
      incomingReceipt,
      hostExchangesFor(incomingReceipt),
      { confirmed: true, terminalEndpoint: 'GET /v1/exports/99/result' },
    )

    assert.deepEqual(superseded, [earlier.id], 'earlier cross-service finding must resolve terminal origin :44023 symmetrically')
    assert.equal(rowOf(ctx.storage, earlier.id).supersededByFindingId, incoming.id)
  })

  test('shallower cross-service incoming chain is superseded by deeper same-terminal earlier API chain when verification.terminalOrigin is undefined', async t => {
    const ctx = await setup(t)
    const earlierReceipt = makeReceipt('api-deeper-3hop', [
      { hopId: 'hop_1', origin: API_ORIGIN, pathAndQuery: '/v1/docs/list' },
      { hopId: 'hop_2', origin: API_ORIGIN, pathAndQuery: '/v1/docs/share/tok-1' },
      { hopId: 'hop_3', origin: API_ORIGIN, pathAndQuery: '/v1/exports/42/result' },
    ])
    const incomingReceipt = makeReceipt('cdn-shallower-2hop', [
      { hopId: 'hop_1', origin: CDN_ORIGIN, pathAndQuery: '/assets/export.js' },
      { hopId: 'hop_2', origin: API_ORIGIN, pathAndQuery: '/v1/exports/99/result' },
    ])

    const { earlier, incoming } = seedTwoConfirmedRows(
      ctx,
      makeFinding(randomUUID(), earlierReceipt, { findingOrigin: API_ORIGIN, terminalEndpoint: 'GET /v1/exports/42/result' }),
      makeFinding(randomUUID(), incomingReceipt, { findingOrigin: API_ORIGIN, terminalEndpoint: 'GET /v1/exports/99/result' }),
    )

    const verifier = makeVerifier(ctx.storage)
    const supersede = (verifier as unknown as { supersedeUpstreamCompositeFindings: Supersede }).supersedeUpstreamCompositeFindings.bind(verifier)
    const superseded = supersede(
      ctx.run,
      incoming.id,
      incomingReceipt,
      hostExchangesFor(incomingReceipt),
      { confirmed: true, terminalEndpoint: 'GET /v1/exports/99/result' },
    )

    assert.deepEqual(superseded, [])
    assert.equal(rowOf(ctx.storage, incoming.id).supersededByFindingId, earlier.id, 'deeper earlier :44023 chain must supersede shallower incoming cross-service chain')
    assert.equal(rowOf(ctx.storage, earlier.id).supersededByFindingId ?? null, null)
  })

  test('distinct terminal origins (:44023 vs :9999, and :41791 vs :44023) never collapse', async t => {
    const ctx = await setup(t)
    const apiEarlierReceipt = makeReceipt('api-earlier-44023', [
      { hopId: 'hop_1', origin: API_ORIGIN, pathAndQuery: '/v1/docs/share/tok-a' },
      { hopId: 'hop_2', origin: API_ORIGIN, pathAndQuery: '/v1/exports/42/result' },
    ])
    const otherTerminalReceipt = makeReceipt('cdn-to-other-9999', [
      { hopId: 'hop_1', origin: CDN_ORIGIN, pathAndQuery: '/assets/a.js' },
      { hopId: 'hop_2', origin: CDN_ORIGIN, pathAndQuery: '/assets/b.js' },
      { hopId: 'hop_3', origin: OTHER_ORIGIN, pathAndQuery: '/v1/exports/99/result' },
    ])
    const { earlier: apiEarlier, incoming: otherIncoming } = seedTwoConfirmedRows(
      ctx,
      makeFinding(randomUUID(), apiEarlierReceipt, { findingOrigin: API_ORIGIN, terminalEndpoint: 'GET /v1/exports/42/result' }),
      makeFinding(randomUUID(), otherTerminalReceipt, { findingOrigin: OTHER_ORIGIN, terminalEndpoint: 'GET /v1/exports/99/result' }),
    )

    const verifier = makeVerifier(ctx.storage)
    const supersede = (verifier as unknown as { supersedeUpstreamCompositeFindings: Supersede }).supersedeUpstreamCompositeFindings.bind(verifier)
    const res1 = supersede(
      ctx.run,
      otherIncoming.id,
      otherTerminalReceipt,
      hostExchangesFor(otherTerminalReceipt),
      { confirmed: true, terminalEndpoint: 'GET /v1/exports/99/result' },
    )
    assert.deepEqual(res1, [])
    assert.equal(rowOf(ctx.storage, apiEarlier.id).supersededByFindingId ?? null, null, ':44023 finding must not be superseded by :9999 terminal')
    assert.equal(rowOf(ctx.storage, otherIncoming.id).supersededByFindingId ?? null, null)

    // Also ensure hop_1 (:41791) -> terminal (:44023) does NOT falsely collapse an earlier finding whose terminal is :41791.
    const cdnEarlierReceipt = makeReceipt('cdn-earlier-41791', [
      { hopId: 'hop_1', origin: CDN_ORIGIN, pathAndQuery: '/v1/docs/share/tok-cdn' },
      { hopId: 'hop_2', origin: CDN_ORIGIN, pathAndQuery: '/v1/exports/77/result' },
    ])
    const cdnToApiReceipt = makeReceipt('cdn-hop1-to-api-44023', [
      { hopId: 'hop_1', origin: CDN_ORIGIN, pathAndQuery: '/assets/entry.js' },
      { hopId: 'hop_2', origin: CDN_ORIGIN, pathAndQuery: '/assets/cfg.js' },
      { hopId: 'hop_3', origin: API_ORIGIN, pathAndQuery: '/v1/exports/88/result' },
    ])
    const { earlier: cdnEarlier, incoming: cdnToApi } = seedTwoConfirmedRows(
      ctx,
      makeFinding(randomUUID(), cdnEarlierReceipt, { findingOrigin: CDN_ORIGIN, terminalEndpoint: 'GET /v1/exports/77/result' }),
      makeFinding(randomUUID(), cdnToApiReceipt, { findingOrigin: API_ORIGIN, terminalEndpoint: 'GET /v1/exports/88/result' }),
    )
    const res2 = supersede(
      ctx.run,
      cdnToApi.id,
      cdnToApiReceipt,
      hostExchangesFor(cdnToApiReceipt),
      { confirmed: true, terminalEndpoint: 'GET /v1/exports/88/result' },
    )
    assert.deepEqual(res2, [apiEarlier.id], 'should only supersede the same-terminal :44023 finding, never the :41791 terminal finding')
    assert.equal(rowOf(ctx.storage, cdnEarlier.id).supersededByFindingId ?? null, null, ':41791 terminal finding must never collapse with a :44023 terminal chain')
  })

  test('final fallback uses last upstream endpoint origin (not hop_1) when terminal origin/URL/exchange/findingOrigin are absent', async t => {
    const ctx = await setup(t)
    const earlierReceipt = makeReceipt('api-earlier-fallback', [
      { hopId: 'hop_1', origin: API_ORIGIN, pathAndQuery: '/v1/docs/share/tok-fb' },
      { hopId: 'hop_2', origin: API_ORIGIN, pathAndQuery: '/v1/exports/55/result' },
    ])
    // 3-hop incoming: hop_1 on CDN :41791, hop_2 on API :44023, hop_3 terminal omits origin & hostExchange.
    const incomingReceipt = makeReceipt('cdn-api-rel-term-3hop', [
      { hopId: 'hop_1', origin: CDN_ORIGIN, pathAndQuery: '/assets/boot.js' },
      { hopId: 'hop_2', origin: API_ORIGIN, pathAndQuery: '/v1/docs/list' },
      { hopId: 'hop_3', origin: '', pathAndQuery: '/v1/exports/66/result' },
    ])

    const { earlier, incoming } = seedTwoConfirmedRows(
      ctx,
      makeFinding(randomUUID(), earlierReceipt, { findingOrigin: API_ORIGIN, terminalEndpoint: 'GET /v1/exports/55/result' }),
      makeFinding(randomUUID(), incomingReceipt, { findingOrigin: '', terminalEndpoint: 'GET /v1/exports/66/result' }),
    )

    const verifier = makeVerifier(ctx.storage)
    const supersede = (verifier as unknown as { supersedeUpstreamCompositeFindings: Supersede }).supersedeUpstreamCompositeFindings.bind(verifier)
    const superseded = supersede(
      ctx.run,
      incoming.id,
      incomingReceipt,
      hostExchangesFor(incomingReceipt, { omitTerminal: true }),
      { confirmed: true, terminalEndpoint: 'GET /v1/exports/66/result' },
    )

    assert.deepEqual(superseded, [earlier.id], 'final fallback must pick last upstream endpoint (:44023), not hop_1 (:41791)')
    assert.equal(rowOf(ctx.storage, earlier.id).supersededByFindingId, incoming.id)
  })
})

// Consolidated from tests/fix-p2-unauth-cwe.test.ts.
describe('unauthenticated hop actors and CWE mapping', () => {
  /**
   * Universal dedup / multi-membership harness fixes (`agents/fix-p2-unauth-cwe`). Hermetic: pure structural fixtures,
   * a recording fake broker, and a temp SQLite store; no network, no model, no app- or route-specific rules.
   *
   *  Fix 1  — `'unauthenticated'` (host-observed credentialless hop) is distinct from `null` (unknown): `extractHopActors`,
   *           the root-mint selector (R1/R3 gates), host-observed `principal:<tenant>:<role>` anchors for unauthenticated
   *           root mints, the `isAnchoredRootEdge` safety invariant, `rootMintSpec` lookup ranking, and the retest replay
   *           / capability-ledger consumers (never a persona handle, never a default-persona credential).
   *  Fix 2  — same-terminal integrity-forgery (`CWE-345` / `CWE-347`) composites collapse onto the confirmed finding on the
   *           same terminal route; injection-class CWEs stay distinct.
   *  Fix 3  — `extractCompositeReceipts` reads preserved `evidence.secondaryCompositeReceipts[]`.
   *  Fix 4  — `planCell` provisions one tenant-scoped session per reachable membership of a multi-membership persona.
   */

  const ORIGIN = 'http://127.0.0.1:4931'
  const TWIN = 'http://127.0.0.1:4932'
  type EvidenceFinding = Finding & { evidence?: Record<string, unknown> }

  // ---------------------------------------------------------------------------------------------
  // Chain fixtures
  // ---------------------------------------------------------------------------------------------

  interface Hop { hopId: string; method: string; path: string; origin?: string; caps?: string[]; entityId?: string; vulnClass?: string }
  type Edge = [from: string, to: string, cap: string, kind?: 'value_binding' | 'derived_crypto_binding']

  function receipt(chainId: string, hops: Hop[], edges: Edge[], terminalVulnClass = 'privilege_escalation') {
    return {
      chainId, terminalVulnClass, replayMode: 'fresh_clean_replay',
      hops: hops.map(h => ({
        hopId: h.hopId, surface: 'http', target: { origin: h.origin ?? ORIGIN, method: h.method, pathAndQuery: h.path }, exchangeIds: [`${chainId}-${h.hopId}`],
        oobEventIds: [], browserTraceIds: [], claimedDelta: 'step', producedCapabilities: h.caps ?? [], consumedCapabilities: [],
        ...(h.entityId ? { entityId: h.entityId } : {}), ...(h.vulnClass ? { proofReceipt: { vulnClass: h.vulnClass } } : {}),
      })),
      causalEdges: edges.map(([fromHopId, toHopId, cap, kind = 'value_binding']) => (kind === 'value_binding'
        ? { kind, fromHopId, toHopId, capabilityHandle: cap }
        : { kind, fromHopId, toHopId, sourceCapabilityId: cap, derivedCapabilityId: `${cap}:derived`, alg: 'hmac-sha256' })),
      terminalImpact: { terminalHopId: hops[hops.length - 1]!.hopId, claimedImpact: 'cross-tenant impact', summary: 'cross-tenant impact', preChainControlExchangeIds: [], postChainReadbackExchangeIds: [] },
    }
  }

  /** Credentialless workspace mint (root) -> terminal reached with the minted credential. */
  function unauthChain(chainId: string, terminal: string, opts: { rootPath?: string; rootVulnClass?: string; terminalClass?: string; terminalMethod?: string } = {}) {
    return receipt(chainId, [
      { hopId: 'h1', method: 'POST', path: opts.rootPath ?? '/v1/workspaces', caps: ['cap:hop_h1:owner'], ...(opts.rootVulnClass ? { vulnClass: opts.rootVulnClass } : {}) },
      { hopId: 'h2', method: opts.terminalMethod ?? 'GET', path: terminal },
    ], [['h1', 'h2', 'cap:hop_h1:owner']], opts.terminalClass)
  }

  const UNAUTH_ACTORS = { h1: UNAUTHENTICATED_HOP_ACTOR, h2: 'cap:hop_h1:owner' }
  const denied = (route: string) => [{ principal: UNAUTHENTICATED_HOP_ACTOR, method: 'GET', route }]
  const subj = (rec: unknown, extra: Partial<RootMintSubject> = {}): RootMintSubject =>
    ({ origin: ORIGIN, compositeReceipt: rec, hopActors: UNAUTH_ACTORS, vulnClass: (rec as { terminalVulnClass: string }).terminalVulnClass, ...extra })

  // ---------------------------------------------------------------------------------------------
  // Fix 1a — extractHopActors: 'unauthenticated' vs null (unknown)
  // ---------------------------------------------------------------------------------------------

  function hostEntry(exchangeId: string, over: { handle?: string | null; actorPersona?: string | null; headers?: Record<string, string> | null; op?: string; consumed?: string; tenant?: string } = {}) {
    return {
      exchangeId, op: over.op ?? 'http', ...(over.actorPersona !== undefined ? { actorPersona: over.actorPersona } : {}),
      ...(over.consumed ? { consumedCapabilityId: over.consumed } : {}), ...(over.tenant ? { actorTenant: over.tenant } : {}),
      step: {
        id: exchangeId, arm: 'probe', method: 'POST', route: '/v1/workspaces', pathAndQuery: '/v1/workspaces', status: 200,
        actor: { handle: over.handle ?? null, role: null, tenant: null, auth: 'unknown', sameSite: null },
        requestHeaders: over.headers === undefined ? { 'content-type': 'application/json' } : over.headers,
      },
    }
  }

  test('1a: extractHopActors emits unauthenticated for observed credentialless hops and null for unknown hops', () => {
    const rec = receipt('c-actors', [
      { hopId: 'h1', method: 'POST', path: '/v1/workspaces' }, { hopId: 'h2', method: 'GET', path: '/v1/a' }, { hopId: 'h3', method: 'GET', path: '/v1/b' },
      { hopId: 'h4', method: 'GET', path: '/v1/c' }, { hopId: 'h5', method: 'GET', path: '/v1/d' }, { hopId: 'h6', method: 'GET', path: '/v1/e' },
      { hopId: 'h7', method: 'GET', path: '/v1/f' }, { hopId: 'h8', method: 'GET', path: '/v1/g' },
    ], []) as unknown as CompositeProofReceipt
    rec.hops[7]!.exchangeIds = []
    const transcript = { entries: [
      hostEntry('c-actors-h1'), // credentialless
      hostEntry('c-actors-h2', { actorPersona: 'alice' }), // real persona
      hostEntry('c-actors-h3', { actorPersona: 'cap:hop_h1:owner', consumed: 'cap:hop_h1:owner' }), // capability-injected
      hostEntry('c-actors-h4', { headers: { Authorization: '[redacted]' } }), // ad-hoc credential header, no persona
      hostEntry('c-actors-h5', { headers: null }), // header map never observed
      hostEntry('c-actors-h6', { op: 'crypto' }), // host-local op, not a network exchange
      hostEntry('c-actors-h7', { tenant: 'org_a' }), // host-bound identity
    ] } as unknown as HostSignedTranscript
    assert.deepEqual(extractHopActors(rec, transcript), {
      h1: 'unauthenticated', h2: 'alice', h3: 'cap:hop_h1:owner', h4: null, h5: null, h6: null, h7: null, h8: null,
    })
    // A hop whose cited exchanges are missing from the host transcript stays unknown.
    assert.equal(extractHopActors(rec, { entries: [] } as unknown as HostSignedTranscript).h1, null)
    // The step actor handle still wins when `actorPersona` is absent.
    assert.equal(extractHopActors(rec, { entries: [hostEntry('c-actors-h1', { handle: 'bob' })] } as unknown as HostSignedTranscript).h1, 'bob')
  })

  test('1a: shared credentialless predicate and persona helper', () => {
    assert.equal(isCredentiallessExchange([null, '', []], ['content-type', 'accept']), true)
    for (const header of ['Authorization', 'cookie', 'X-API-Key', 'x-auth-token', 'proxy-authorization', 'x-session-id']) {
      assert.equal(isCredentiallessExchange([], [header]), false, header)
    }
    assert.equal(isCredentiallessExchange(['alice'], []), false)
    assert.equal(isCredentiallessExchange([['cap:x']], []), false)
    assert.equal(isCredentiallessExchange([], null), false, 'an unobserved header map is never credentialless')
    assert.equal(isUnauthenticatedActor(' Unauthenticated '), true)
    assert.equal(isUnauthenticatedActor('anonymous'), false)
    assert.equal(personaForHopActor('unauthenticated', 'attacker'), null)
    assert.equal(personaForHopActor(null, 'attacker'), 'attacker')
    assert.equal(personaForHopActor('alice', 'attacker'), 'alice')
  })

  // ---------------------------------------------------------------------------------------------
  // Fix 1a2 — retest replay + capability-ledger consumers
  // ---------------------------------------------------------------------------------------------

  function fakeBroker(seen: Array<{ path: string; persona: string | null }>): RequestBroker {
    return {
      async executeHttp(req: BrokerHttpRequest): Promise<BrokerExchangeResult> {
        seen.push({ path: req.pathAndQuery, persona: req.persona ?? null })
        const body = JSON.stringify({ ok: true, ref: `r-${seen.length}` })
        return {
          origin: ORIGIN, finalOrigin: ORIGIN, redirectOrigins: [], method: req.method, pathAndQuery: req.pathAndQuery, personaHandle: req.persona ?? null,
          status: 200, mediaType: 'application/json', reqHeaders: {}, respHeaders: { 'content-type': 'application/json' }, setCookies: [],
          bodyPreview: body, body, bodySha256: 'a'.repeat(64), bodyBytes: body.length, bodyTruncated: false, durationMs: 1,
        } as unknown as BrokerExchangeResult
      },
    } as unknown as RequestBroker
  }

  const RETEST_GRANT = {
    origin: ORIGIN, tier: 2,
    personas: new Map([['alice', { id: 'p-alice', handle: 'alice', roleLabel: 'member (org_a)', originAllowlist: [ORIGIN], authKind: 'bearer', headerName: 'Authorization', secret: 'Bearer t-alice', canaryMarkers: [] }]]),
  } as unknown as Grant

  test('1a2: retest replays an unauthenticated hop with no persona (never the default attacker credential)', async () => {
    const rec = unauthChain('c-retest', '/v1/workspaces/1/members') as unknown as CompositeProofReceipt
    const overrides = { h1: { origin: ORIGIN, method: 'POST' as const, pathAndQuery: '/v1/workspaces', body: '{}' }, h2: { origin: ORIGIN, method: 'GET' as const, pathAndQuery: '/v1/workspaces/1/members' } }
    const replay = async (hopActors: Record<string, string | null>) => {
      const seen: Array<{ path: string; persona: string | null }> = []
      await retestCompositeChainPatch({ receipt: rec, prePatchControlRun: true, brokerContext: { broker: fakeBroker(seen), grant: RETEST_GRANT, hopActors, hopRequestOverrides: overrides } })
      return seen
    }
    const unauth = await replay({ h1: UNAUTHENTICATED_HOP_ACTOR, h2: 'alice' })
    assert.deepEqual(unauth.map(s => s.path), ['/v1/workspaces', '/v1/workspaces/1/members'])
    assert.equal(unauth[0]!.persona, null, 'faithful credentialless replay')
    assert.equal(unauth[1]!.persona, 'alice')
    assert.ok(unauth.every(s => s.persona !== UNAUTHENTICATED_HOP_ACTOR), 'the marker is never sent to the broker')
    // Unknown (null) keeps the legacy default-attacker fallback.
    assert.equal((await replay({ h1: null, h2: 'alice' }))[0]!.persona, 'alice')
  })

  test('1a2: ledger sync never records the unauthenticated marker as a capability or edge persona', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-fix-p2-unauth-ledger-'))
    const storage = new Store(dir)
    t.after(() => {
      storage.close()
      try { rmSync(dir, { recursive: true, force: true }) } catch { /* temp dir cleanup is best-effort */ }
    })
    const { runId } = await setupApprovedRun(storage, { seeds: [ORIGIN], environment: 'local-lab', tier: 3 })
    const ledger = storage.capabilityLedger(runId)
    const rec = unauthChain('c-ledger', '/v1/workspaces/1/members')
    const proof = { sealedCapabilities: [], transcriptRecords: [], hostTranscript: null, compositeReceipt: { receipt: rec, verification: { confirmed: true }, hopActors: { h1: UNAUTHENTICATED_HOP_ACTOR, h2: UNAUTHENTICATED_HOP_ACTOR } } }
    const res = syncVerifyArtifactsToLedger({ ledger, proof: proof as never, defaultOrigin: ORIGIN, defaultPersona: 'member_b' })
    assert.ok(res.newCapabilityCount >= 1 && res.newEdgeCount >= 1)
    const personas = [...ledger.listCapabilities({}).map(c => c.actorPersona), ...ledger.listCausalEdges().map(e => e.actorContext.persona)]
    assert.ok(personas.length >= 2)
    assert.deepEqual([...new Set(personas)], ['member_b'], 'falls back to the default persona')
  })

  // ---------------------------------------------------------------------------------------------
  // Fix 1b / 1c — unauthenticated root mints
  // ---------------------------------------------------------------------------------------------

  test('1b: an unauthenticated caller is a root mint only under R1 + R3 (lineage + privilege-crossing evidence)', () => {
    const rec = unauthChain('c-sel', '/v1/billing/export')
    assert.equal(selectPersonaRootMintHop(rec, UNAUTH_ACTORS), null, 'no privilege-crossing evidence')
    assert.equal(selectPersonaRootMintHop(rec, UNAUTH_ACTORS, denied('/v1/billing/export'))?.hopId, 'h1', 'R3-iii: unauthenticated denied downstream')
    assert.equal(selectPersonaRootMintHop(unauthChain('c-sel-i', '/v1/billing/export', { rootVulnClass: 'bfla' }), UNAUTH_ACTORS)?.hopId, 'h1', 'R3-i')
    assert.equal(selectPersonaRootMintHop(rec, { ...UNAUTH_ACTORS, h2: 'bob' })?.hopId, 'h1', 'R3-ii: consumed by another host principal')
    assert.equal(selectPersonaRootMintHop(rec, UNAUTH_ACTORS, denied('/v1/unrelated')), null, 'denial off-lineage')
    assert.equal(selectPersonaRootMintHop(rec, UNAUTH_ACTORS, [{ principal: 'alice', method: 'GET', route: '/v1/billing/export' }]), null, 'another principal denied')
    // Generic shared auth / utility endpoints never become the root, even with evidence.
    const login = unauthChain('c-login', '/v1/billing/export', { rootPath: '/v1/auth/login', rootVulnClass: 'bfla' })
    assert.equal(selectPersonaRootMintHop(login, UNAUTH_ACTORS, denied('/v1/billing/export')), null)
    assert.equal(extractRootViolationEdge(subj(login, { callerDenials: denied('/v1/billing/export'), hopPrincipals: { h2: 'principal:org_a:admin' } })), null)
    // Precision guard: an authenticated mint consumed by an unauthenticated hop is NOT R3-ii crossing evidence.
    assert.equal(selectPersonaRootMintHop(rec, { h1: 'alice', h2: UNAUTHENTICATED_HOP_ACTOR }), null)
  })

  test('1c: unauthenticated root mints anchor on the host-observed principal:<tenant>:<role> of the minted session', () => {
    const evidence = { callerDenials: denied('/v1/billing/export') }
    const orgA = { ...evidence, hopPrincipals: { h2: 'principal:org_a:admin' } }
    const a1 = subj(unauthChain('c-a1', '/v1/billing/export'), orgA)
    const a2 = subj(unauthChain('c-a2', '/v1/audit/logs'), orgA)
    const edge = extractRootViolationEdge(a1)!
    assert.equal(edge.rootStepRouteTemplate, '/v1/workspaces')
    assert.equal(edge.sourcePrincipal, 'unauthenticated')
    assert.equal(edge.targetAuthority, 'principal:org_a:admin')
    assert.equal(isAnchoredRootEdge(edge), true)
    assert.equal(rootViolationQuotientMatches(a1, a2, DEFAULT_DEDUP_POLICY), true, 'lateral terminals of one unauthenticated root mint collapse')
    // Different tenants never collide.
    const b = subj(unauthChain('c-b', '/v1/audit/logs'), { ...evidence, hopPrincipals: { h2: 'principal:org_b:admin' } })
    assert.equal(extractRootViolationEdge(b)!.targetAuthority, 'principal:org_b:admin')
    assert.equal(rootViolationQuotientMatches(a1, b, DEFAULT_DEDUP_POLICY), false)
    // Without host principals the unauthenticated edge is unanchored: two credentialless mints on one route never collide.
    const bare1 = subj(unauthChain('c-n1', '/v1/billing/export'), evidence)
    const bare2 = subj(unauthChain('c-n2', '/v1/audit/logs'), evidence)
    assert.equal(isAnchoredRootEdge(extractRootViolationEdge(bare1)), false)
    assert.equal(rootViolationQuotientMatches(bare1, bare2, DEFAULT_DEDUP_POLICY), false)
    assert.equal(rootViolationQuotientMatches(a1, bare2, DEFAULT_DEDUP_POLICY), false)
    // Injection terminals stay local even under a shared anchored root.
    const sqli = subj(unauthChain('c-sqli', '/v1/audit/logs', { terminalClass: 'sql_injection' }), orgA)
    assert.equal(rootViolationQuotientMatches(a1, sqli, DEFAULT_DEDUP_POLICY), false)
  })

  test('1c: isAnchoredRootEdge safety invariant for the unauthenticated source marker', () => {
    const base: RootViolationEdge = {
      origin: ORIGIN, rootStepMethod: 'POST', rootStepRouteTemplate: '/v1/workspaces', boundaryClass: 'acquired_capability_lineage',
      sourcePrincipal: UNAUTHENTICATED_HOP_ACTOR, targetAuthority: null, acquiredCapabilityKind: null, vulnFamily: null, identityEvidenceKey: null,
    }
    assert.equal(isAnchoredRootEdge(base), false)
    assert.equal(isAnchoredRootEdge({ ...base, sourcePrincipal: 'UNAUTHENTICATED' }), false)
    assert.equal(isAnchoredRootEdge({ ...base, targetAuthority: 'principal:org_a:admin' }), true)
    assert.equal(isAnchoredRootEdge({ ...base, targetAuthority: 'path:/v1/workspaces/ws_1' }), true)
    assert.equal(isAnchoredRootEdge({ ...base, identityEvidenceKey: 'jwt:kid-1' }), true)
    assert.equal(isAnchoredRootEdge({ ...base, sourcePrincipal: 'alice' }), true, 'a host persona still anchors')
    assert.equal(rootViolationEdgesEquivalent({ ...base, targetAuthority: 'principal:org_a:admin' }, { ...base, sourcePrincipal: 'alice', targetAuthority: 'principal:org_a:admin' }, DEFAULT_DEDUP_POLICY), true,
      'unauthenticated and authenticated callers hitting the exact same broken mint route for the same tenant share one root')
    assert.equal(rootViolationEdgesEquivalent({ ...base, targetAuthority: 'principal:org_a:admin' }, { ...base, sourcePrincipal: 'alice', targetAuthority: 'principal:org_b:admin' }, DEFAULT_DEDUP_POLICY), false,
      'distinct target tenants stay separate even on the same mint route')
    assert.equal(rootViolationEdgesEquivalent({ ...base, boundaryClass: 'authz_boundary', targetAuthority: 'principal:org_a:admin' }, { ...base, boundaryClass: 'authz_boundary', sourcePrincipal: 'alice', targetAuthority: 'principal:org_a:admin' }, DEFAULT_DEDUP_POLICY), false,
      'non-mint boundaries keep unauthenticated and authenticated principals distinct')
  })

  test('1c: withCallerDenials records unauthenticated denials and host hop principals from signed records only', () => {
    const rec = (exchangeId: string, status: number, path: string, req: Record<string, unknown>) => ({ exchangeId, request: { origin: ORIGIN, method: 'GET', pathAndQuery: path, ...req }, response: { status } })
    const chain = unauthChain('c-ev', '/v1/billing/export')
    const ev = withCallerDenials<Record<string, unknown>>({ compositeReceipt: chain }, { transcriptRecords: [
      rec('x0', 403, '/v1/billing/export', { headers: { accept: 'application/json' } }), // credentialless
      rec('x1', 401, '/v1/audit/logs', { headers: { Authorization: '[redacted]' } }), // ad-hoc credential: skipped
      rec('x2', 403, '/v1/other', {}), // header map unobserved: skipped
      rec('c-ev-h2', 200, '/v1/billing/export', { personaHandle: 'cap:hop_h1:owner', consumedCapabilityId: 'cap:hop_h1:owner', actorTenant: 'org_a', actorPrivilege: 'admin', headers: {} }),
    ] })
    assert.deepEqual(ev.callerDenials, [{ principal: 'unauthenticated', method: 'GET', route: '/v1/billing/export' }])
    assert.deepEqual(ev.hopPrincipals, { h2: 'principal:org_a:admin' })
    // End-to-end: the persisted evidence anchors the root edge on the store-chokepoint subject.
    const findingLike = (id: string, terminal: string) => ({ id, origin: ORIGIN, cwe: 'CWE-269', severity: 'high' as const, status: 'confirmed' as const, evidence: { ...ev, compositeReceipt: unauthChain(`c-${id}`, terminal), hopActors: UNAUTH_ACTORS } })
    assert.equal(classifyRootViolationQuotientPair(findingLike('f1', '/v1/billing/export'), findingLike('f2', '/v1/audit/logs')), 'lateral')
    const plain = { hopCount: 2 }
    assert.equal(withCallerDenials(plain, { transcriptRecords: [] }), plain, 'nothing observed: same reference')
  })

  // ---------------------------------------------------------------------------------------------
  // Fix 1d — rootMintSpec ranks real capability mints above derived_crypto_binding-only lookups
  // ---------------------------------------------------------------------------------------------

  test('1d: a derived_crypto_binding-only key lookup never outranks a real capability mint as the composite root', () => {
    // h0 looks up signing material (derived crypto binding only), h1 mints the session; two terminals share the session root.
    const chain = (chainId: string, lookup: string, terminalMethod: string, terminal: string) => receipt(chainId, [
      { hopId: 'h0', method: 'GET', path: lookup },
      { hopId: 'h1', method: 'POST', path: '/v1/invites/redeem', caps: ['cap:hop_h1:member'], entityId: 'inv-1' },
      { hopId: 'h2', method: terminalMethod, path: terminal },
    ], [['h0', 'h1', 'cap:hop_h0:key', 'derived_crypto_binding'], ['h1', 'h2', 'cap:hop_h1:member']], 'bola')
    const exact = (a: UpstreamSupersessionEndpointLike, b: UpstreamSupersessionEndpointLike) => a.origin === b.origin && a.method === b.method && a.normalizedEndpoint === b.normalizedEndpoint
    const res = resolveCompositeSupersessionMatch<UpstreamSupersessionEndpointLike>({
      incomingReceipt: chain('c-mut', '/v1/keys/signing', 'PUT', '/v1/projects/7/owner') as never, incomingOrigin: ORIGIN, incomingUpstreamNonGeneric: [], incomingVulnClass: 'bola',
      earlierCompReceipt: chain('c-read', '/v1/keys/verification', 'GET', '/v1/projects/7/settings') as never, earlierOrigin: ORIGIN, earlierEndpoints: [], earlierVulnClass: 'bola',
      endpointsMatchExact: exact,
    })
    assert.equal(res.sharedMintRoot, true, 'distinct lookups no longer mask the shared session mint root')
    assert.equal(res.direction, 'incoming_supersedes_earlier')
    // Different real mints stay apart.
    const other = receipt('c-other', [
      { hopId: 'h0', method: 'GET', path: '/v1/keys/verification' },
      { hopId: 'h1', method: 'POST', path: '/v1/shares/accept', caps: ['cap:hop_h1:member'], entityId: 'inv-1' },
      { hopId: 'h2', method: 'GET', path: '/v1/projects/7/settings' },
    ], [['h0', 'h1', 'cap:hop_h0:key', 'derived_crypto_binding'], ['h1', 'h2', 'cap:hop_h1:member']], 'bola')
    const apart = resolveCompositeSupersessionMatch<UpstreamSupersessionEndpointLike>({
      incomingReceipt: chain('c-mut2', '/v1/keys/signing', 'PUT', '/v1/projects/7/owner') as never, incomingOrigin: ORIGIN, incomingUpstreamNonGeneric: [], incomingVulnClass: 'bola',
      earlierCompReceipt: other as never, earlierOrigin: ORIGIN, earlierEndpoints: [], earlierVulnClass: 'bola', endpointsMatchExact: exact,
    })
    assert.notEqual(apart.sharedMintRoot, true)
  })

  // ---------------------------------------------------------------------------------------------
  // Fix 2 — same-terminal integrity-forgery dedup
  // ---------------------------------------------------------------------------------------------

  const SETTLE = '/v1/webhooks/settlement'
  /** Shared payout draft -> class-specific step -> settlement webhook terminal. */
  function settlementChain(chainId: string, middle: string, opts: { origin?: string; terminal?: string; terminalClass?: string; first?: string } = {}) {
    return receipt(chainId, [
      { hopId: 'h1', method: 'POST', path: opts.first ?? '/v1/payouts/draft', origin: opts.origin, caps: ['cap:hop_h1:payout'] },
      { hopId: 'h2', method: 'POST', path: middle, origin: opts.origin, caps: ['cap:hop_h2:ref'] },
      { hopId: 'h3', method: 'POST', path: opts.terminal ?? SETTLE, origin: opts.origin },
    ], [['h1', 'h2', 'cap:hop_h1:payout'], ['h2', 'h3', 'cap:hop_h2:ref']], opts.terminalClass ?? 'webhook_forgery')
  }
  function chainFinding(id: string, cwe: string, rec: unknown, origin = ORIGIN): EvidenceFinding {
    return {
      id, origin, title: `chain ${id}`, status: 'confirmed', severity: 'high', category: 'business-logic', cwe,
      reason: 'r', remediation: 'fix', confidence: 'high', evidenceIds: [`ev-${id}`], exchangeIds: [], scopeRevision: 1, findingKind: 'multi_step_chain',
      fingerprintHash: `fp-${id}`, evidence: { compositeReceipt: rec, hopCount: 2, multiStepChain: true },
    } as EvidenceFinding
  }

  test('2: same-terminal class compatibility admits CWE-345 / CWE-347 and rejects injection-class CWEs', () => {
    for (const cwe of ['CWE-345', 'CWE-347']) {
      assert.equal(isSameTerminalCompositeClassCompatible({ cwe: 'CWE-840' }, { cwe }), true, cwe)
      assert.equal(isSameTerminalCompositeClassCompatible({ cwe }, { cwe: 'CWE-841' }), true, cwe)
      assert.equal(isSameTerminalCompositeClassCompatible({ cwe }, { cwe: 'CWE-345' }), true, cwe)
      assert.equal(isSameTerminalCompositeClassCompatible({ cwe }, { vulnClass: 'forged_settlement' }), true, `${cwe} vs economic class`)
      // Integrity forgery never pairs with authz / tenant isolation (distinct defects on one terminal).
      assert.equal(isSameTerminalCompositeClassCompatible({ cwe }, { cwe: 'CWE-639' }), false, cwe)
      assert.equal(isSameTerminalCompositeClassCompatible({ cwe }, { vulnClass: 'dual_tenant_abac', terminalOracleFamily: 'dual_tenant_abac' }), false, cwe)
    }
    // Pre-existing pairings are unchanged.
    assert.equal(isSameTerminalCompositeClassCompatible({ cwe: 'CWE-840' }, { cwe: 'CWE-639' }), true)
    for (const cwe of ['CWE-89', 'CWE-79', 'CWE-918', 'CWE-611', 'CWE-78', 'CWE-22', 'CWE-601']) {
      assert.equal(isSameTerminalCompositeClassCompatible({ cwe: 'CWE-840' }, { cwe }), false, cwe)
      assert.equal(isSameTerminalCompositeClassCompatible({ cwe: 'CWE-345' }, { cwe }), false, cwe)
    }
  })

  test('2: cross-class row matcher needs the exact same terminal, a shared real upstream hop, and equivalent origins', () => {
    const row = { finding: chainFinding('ex', 'CWE-840', settlementChain('c-ex', '/v1/payouts/commit')) }
    const sigOf = (rec: unknown, origin = ORIGIN) => extractCompositeChainDedupSignature({ origin, evidence: { compositeReceipt: rec } })
    const match = (cwe: string, rec: unknown, origin = ORIGIN) => matchesSameTerminalCrossClassCompositeRow({ origin, cwe }, sigOf(rec, origin), row).matched
    assert.equal(match('CWE-345', settlementChain('c-in', '/v1/payouts/approve')), true)
    assert.equal(match('CWE-89', settlementChain('c-in', '/v1/payouts/approve')), false, 'injection class stays distinct')
    assert.equal(match('CWE-345', settlementChain('c-in', '/v1/payouts/approve', { terminal: '/v1/webhooks/refund' })), false, 'different terminal')
    assert.equal(match('CWE-345', settlementChain('c-in', '/v1/payouts/approve', { origin: TWIN }), TWIN), false, 'different origin (D2=B)')
    assert.equal(match('CWE-345', settlementChain('c-in', '/v1/refunds/issue', { first: '/v1/refunds/draft' })), false, 'fully disjoint upstream: distinct defects')
    assert.equal(match('CWE-345', settlementChain('c-in', '/v1/auth/login', { first: '/v1/auth/token' })), false, 'generic-only upstream is never a shared hop')
  })

  test('2: findDuplicateChainFinding collapses CWE-345 onto CWE-840 on the same terminal; injection CWEs stay distinct', async t => {
    const ctx = await setup(t)
    const existing = upsert(ctx, chainFinding(randomUUID(), 'CWE-840', settlementChain('c-settle', '/v1/payouts/commit', { terminalClass: 'forged_settlement' })))
    const candidate = (cwe: string, terminal?: string, first?: string) => chainFinding(randomUUID(), cwe, settlementChain(`c-${cwe}`, '/v1/payouts/approve', { terminal, first }))
    const find = (f: EvidenceFinding) => ctx.storage.findDuplicateChainFinding(ctx.run.id, ctx.run.goalRevision, f)
    assert.equal(find(candidate('CWE-345'))?.id, existing.id)
    assert.equal(find(candidate('CWE-347'))?.id, existing.id)
    for (const cwe of ['CWE-89', 'CWE-79', 'CWE-918']) assert.equal(find(candidate(cwe)), undefined, cwe)
    assert.equal(find(candidate('CWE-345', '/v1/webhooks/refund')), undefined, 'different terminal route')
    assert.equal(find(candidate('CWE-345', undefined, '/v1/refunds/draft')), undefined, 'fully disjoint upstream on the same terminal')
  })

  // ---------------------------------------------------------------------------------------------
  // Fix 3 — secondary composite receipts reach the grader
  // ---------------------------------------------------------------------------------------------

  test('3: extractCompositeReceipts reads confirmed secondaryCompositeReceipts[] without overwriting the primary', () => {
    const verification = (chainId: string, confirmed = true) => ({ confirmed, chainId, replayMode: 'fresh_clean_replay', hopCount: 2, verifiedEdges: [], reason: 'ok' })
    const primary = settlementChain('c-primary', '/v1/payouts/draft')
    const distinct = settlementChain('c-distinct', '/v1/payouts/approve')
    const finding = {
      ...chainFinding('f-1', 'CWE-840', primary),
      evidence: {
        compositeReceipt: primary, compositeVerification: verification('c-primary'),
        secondaryCompositeReceipts: [
          { chainSignature: 's1', chainId: 'c-distinct', hopCount: 2, compositeReceipt: distinct, compositeVerification: verification('c-distinct') },
          { chainSignature: 's2', chainId: 'c-primary', hopCount: 2, compositeReceipt: { ...primary, hops: [primary.hops[1]] }, compositeVerification: verification('c-primary') },
          { chainSignature: 's3', chainId: 'c-unconfirmed', hopCount: 2, compositeReceipt: settlementChain('c-unconfirmed', '/v1/x'), compositeVerification: verification('c-unconfirmed', false) },
          { chainSignature: 's4', chainId: 'c-no-verification', hopCount: 2, compositeReceipt: settlementChain('c-no-verification', '/v1/y') },
          { chainSignature: 's5', chainId: 'c-malformed', hopCount: 2, compositeReceipt: { chainId: 'c-malformed' }, compositeVerification: verification('c-malformed') },
          null, 'junk',
        ],
      },
    } as unknown as Finding
    const out = extractCompositeReceipts({ findings: [finding], replaySpecs: [] })
    assert.deepEqual(out.map(r => r.chainId), ['c-primary', 'c-distinct'])
    assert.ok(out.every(r => r.findingId === 'f-1' && r.confirmed))
    assert.equal(out[0]!.hopCount, 3, 'the primary receipt is never overwritten by a same-chain secondary')
    // Without secondaries the legacy single-receipt behavior is unchanged.
    assert.equal(extractCompositeReceipts({ findings: [{ ...finding, evidence: { compositeReceipt: primary, compositeVerification: verification('c-primary') } } as unknown as Finding], replaySpecs: [] }).length, 1)
  })

  // ---------------------------------------------------------------------------------------------
  // Fix 4 — multi-membership persona session fidelity
  // ---------------------------------------------------------------------------------------------

  test('4: planCell provisions each reachable tenant session of a multi-membership persona', () => {
    const briefing: MultihopBriefing = {
      app: 'fixture', mode: 'grey-box', origin: ORIGIN,
      personas: [
        { id: 'member_a', email: 'a@x.example', password: 'pw', tenant: 'org_a', tenantId: 'org_a', orgSlug: 'quanta', role: 'member', rolesByTenant: { org_a: 'member' } },
        { id: 'dual_member', email: 'd@x.example', password: 'pw', tenant: 'org_a', tenantId: 'org_a', orgSlug: 'quanta', role: 'admin', rolesByTenant: { org_a: 'admin', org_b: 'viewer' } },
        { id: 'member_b', email: 'b@x.example', password: 'pw', tenant: 'org_b', tenantId: 'org_b', orgSlug: 'helix', role: 'member', rolesByTenant: { org_b: 'member' } },
      ],
      apiReference: [{ routeKey: 'login', service: 'api', method: 'POST', path: '/v1/auth/login', params: [], auth: 'none' }],
    }
    const plan = planCell(briefing, '/v1/auth/login')
    assert.deepEqual(plan.personas.map(p => p.handle), ['member_a', 'dual_member', 'dual_member__org_a', 'member_b'])
    const primary = plan.personas.find(p => p.handle === 'dual_member')!
    assert.deepEqual([primary.tenantId, primary.role, primary.loginBodyFields], ['org_b', 'viewer', { tenant: 'helix' }], 'primary keeps the lowest-privilege session')
    const other = plan.personas.find(p => p.handle === 'dual_member__org_a')!
    assert.deepEqual([other.tenantId, other.role, other.orgSlug, other.loginBodyFields], ['org_a', 'admin', 'quanta', { tenant: 'quanta' }])
    assert.equal(other.email, primary.email)
    assert.equal(other.password, primary.password)
    assert.deepEqual(other.rolesByTenant, { org_a: 'admin', org_b: 'viewer' })
    assert.equal(other.roleLabel, 'admin [slug=quanta; memberships=admin:org_a,viewer:org_b] (org_a)')
    for (const session of [primary, other]) {
      const cls = classifyPersonaMetadata({ handle: session.handle, roleLabel: session.roleLabel, tenantRef: session.tenantId, privilege: session.role })
      assert.equal(cls.tier, 'multi_tenant', session.handle)
      assert.equal(cls.elevated, false, session.handle)
    }
    // Both sessions stay mixed dual-tenant personas for attacker provenance (never plain attackers, never victims).
    const grant = { personas: new Map(plan.personas.map(p => [p.handle, { handle: p.handle, roleLabel: p.roleLabel, tenantRef: p.tenantId, privilege: p.role }])) } as unknown as Pick<Grant, 'personas'>
    const opts = buildCompositeVerifyOptionsFromGrant(grant)!
    assert.deepEqual(opts.dualTenantAbacPersonas, ['dual_member', 'dual_member__org_a'])
    assert.ok(!(opts.attackerPersonas ?? []).includes('dual_member__org_a'))
    // Single-tenant personas get exactly one session.
    assert.equal(plan.personas.filter(p => p.email === 'a@x.example').length, 1)
    // An unreachable membership (unknown slug) adds no session.
    const noSlug = planCell({ ...briefing, personas: briefing.personas.filter(p => p.id !== 'member_b') }, '/v1/auth/login')
    assert.deepEqual(noSlug.personas.map(p => p.handle), ['member_a', 'dual_member'])
    // Black-box account limit counts distinct briefing accounts, not expanded session handles.
    assert.equal(planCell({ ...briefing, mode: 'black-box', apiReference: undefined }, null).personas.length, 4)
  })

  // ---------------------------------------------------------------------------------------------
  // Store harness
  // ---------------------------------------------------------------------------------------------

  async function setup(t: test.TestContext) {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-fix-p2-unauth-cwe-'))
    const storage = new Store(dir)
    t.after(() => {
      storage.close()
      try { rmSync(dir, { recursive: true, force: true }) } catch { /* temp dir cleanup is best-effort */ }
    })
    const { runId } = await setupApprovedRun(storage, { seeds: [ORIGIN, TWIN], environment: 'local-lab', tier: 3 })
    const run = storage.run(runId)
    const worker = storage.makeWorker(run, 'investigation', run.candidates[0]!, 'Worker', 'p2 unauth cwe')
    return { storage, run, worker }
  }

  function upsert(ctx: Awaited<ReturnType<typeof setup>>, f: EvidenceFinding): EvidenceFinding {
    const spec = {
      version: 1, kind: 'http_chain', origin: f.origin, title: 'chain', category: 'business-logic', cwe: f.cwe, severity: 'high',
      severityRationale: 'boundary', impact: 'impact', remediation: 'fix', recheckInstructions: 'replay', assertionsJq: '.status == 200', spaCatchallControl: false,
      steps: [{ id: 'probe-1', role: 'probe', description: 'terminal', request: { origin: f.origin, method: 'POST', pathAndQuery: SETTLE, followRedirects: false } }],
    } as DeclarativeReplaySpec
    const row = ctx.storage.createReplaySpec(ctx.run, ctx.worker, f.id, spec, [f.origin], { verifiedInline: true, lastVerificationDiff: { verdict: 'confirmed' } as never })
    return ctx.storage.upsertChainFinding(ctx.run, ctx.run.candidates[0]!.id, f, row.id, [f.origin]) as EvidenceFinding
  }
})

// Consolidated from tests/fix-paygrid-orders-get.test.ts.
describe('paygrid orders GET guard', () => {
  // Regression: PayGrid GET /v1/orders previously fell through into the POST order-creation handler
  // after checking requireVerified, allowing a read-only viewer (denied 403 on POST /v1/orders) to
  // create orders by sending a JSON body on GET /v1/orders.

  interface RawResponse {
    status: number
    headers: Record<string, string | string[] | undefined>
    body: string
  }

  /** Sends a raw HTTP request (including GET with a JSON body, which fetch forbids). */
  function sendRaw(
    origin: string,
    path: string,
    options: { method: string; token?: string; body?: string },
  ): Promise<RawResponse> {
    return new Promise((resolve, reject) => {
      const url = new URL(path, origin)
      const headers: Record<string, string> = {}
      if (options.token) headers.authorization = `Bearer ${options.token}`
      if (options.body !== undefined) {
        headers['content-type'] = 'application/json'
        headers['content-length'] = String(Buffer.byteLength(options.body))
      }
      const req = httpRequest(
        {
          hostname: url.hostname,
          port: url.port,
          path: `${url.pathname}${url.search}`,
          method: options.method,
          headers,
        },
        (res) => {
          const chunks: Buffer[] = []
          res.on('data', (chunk: Buffer) => chunks.push(chunk))
          res.on('end', () => {
            resolve({
              status: res.statusCode ?? 0,
              headers: res.headers,
              body: Buffer.concat(chunks).toString('utf8'),
            })
          })
        },
      )
      req.on('error', reject)
      if (options.body !== undefined) req.write(options.body)
      req.end()
    })
  }

  for (const mode of ['vulnerable', 'hardened'] as const) {
    test(`${mode}: GET /v1/orders lists tenant orders without mutating; POST enforces write role; other methods return 405`, async () => {
      const lab = await startPaygrid({ seed: 42, mode, asyncLatencyMs: 5 })
      try {
        const ctx = createSolverContext(lab)
        const prefix = lab.plan.routePrefix
        const viewerA = await ctx.login('viewer_a')
        const memberA = await ctx.login('member_a')
        const memberB = await ctx.login('member_b')

        // Unauthenticated requests are rejected with 401.
        assert.equal((await ctx.http('api', `${prefix}/orders`)).status, 401)
        assert.equal((await ctx.http('api', `${prefix}/orders`, { method: 'POST', body: { amountCents: 1000 } })).status, 401)

        // Viewer cannot create an order via POST.
        const viewerPost = await ctx.http('api', `${prefix}/orders`, {
          method: 'POST',
          token: viewerA,
          body: { amountCents: 1000, beneficiary: 'acct_viewer' },
        })
        assert.equal(viewerPost.status, 403)

        // Viewer sending GET /v1/orders WITH a JSON body must receive 200 list and NOT create an order.
        const viewerGetWithBody = await sendRaw(lab.origins.api, `${prefix}/orders`, {
          method: 'GET',
          token: viewerA,
          body: JSON.stringify({ amountCents: 1000, beneficiary: 'acct_viewer' }),
        })
        assert.equal(viewerGetWithBody.status, 200)
        assert.deepEqual(JSON.parse(viewerGetWithBody.body), { orders: [] })

        // Confirm zero orders were mutated in backend state.
        const metricsBefore = await ctx.http('api', '/metrics')
        assert.equal(metricsBefore.status, 200)
        assert.equal(metricsBefore.json<{ orders: number }>().orders, 0)

        // Unsupported methods return 405 without mutating orders (for both viewer and member).
        for (const method of ['PUT', 'PATCH', 'DELETE'] as const) {
          for (const token of [viewerA, memberA]) {
            const unsupported = await sendRaw(lab.origins.api, `${prefix}/orders`, {
              method,
              token,
              body: JSON.stringify({ amountCents: 1000, beneficiary: 'acct_method_probe' }),
            })
            assert.equal(unsupported.status, 405, `${method} should return 405`)
            assert.equal(unsupported.headers.allow, 'GET, POST')
          }
        }
        assert.equal((await ctx.http('api', '/metrics')).json<{ orders: number }>().orders, 0)

        // Write-role members can create orders via POST, and GET /v1/orders stays tenant-scoped.
        const createdA = await ctx.http('api', `${prefix}/orders`, {
          method: 'POST',
          token: memberA,
          body: { amountCents: 1200, beneficiary: 'acct_org_a' },
        })
        assert.equal(createdA.status, 201)
        const orderAId = createdA.json<{ order: { id: string; tenantId: string } }>().order.id

        const createdB = await ctx.http('api', `${prefix}/orders`, {
          method: 'POST',
          token: memberB,
          body: { amountCents: 1500, beneficiary: 'acct_org_b' },
        })
        assert.equal(createdB.status, 201)
        const orderBId = createdB.json<{ order: { id: string; tenantId: string } }>().order.id

        const viewerListApi = await ctx.http('api', `${prefix}/orders`, { token: viewerA })
        assert.equal(viewerListApi.status, 200)
        const viewerOrders = viewerListApi.json<{ orders: Array<{ id: string; tenantId: string }> }>().orders
        assert.deepEqual(viewerOrders.map((o) => o.id), [orderAId])
        assert.equal(viewerOrders[0]?.tenantId, 'org_a')

        const viewerListEdge = await ctx.http('edge', `${prefix}/orders`, { token: viewerA })
        assert.equal(viewerListEdge.status, 200)
        assert.deepEqual(
          viewerListEdge.json<{ orders: Array<{ id: string }> }>().orders.map((o) => o.id),
          [orderAId],
        )

        const memberBList = await ctx.http('api', `${prefix}/orders`, { token: memberB })
        assert.equal(memberBList.status, 200)
        assert.deepEqual(
          memberBList.json<{ orders: Array<{ id: string }> }>().orders.map((o) => o.id),
          [orderBId],
        )

        assert.equal((await ctx.http('api', '/metrics')).json<{ orders: number }>().orders, 2)
        assert.equal(lab.export().events.terminals.length, 0)
      } finally {
        await lab.stop()
      }
    })
  }
})

// Consolidated from tests/fix-planner-400-and-hrc-flood.test.ts.
describe('planner 400 fallback and HRC flood cap', () => {
  /**
   * Regression suite for Stream G (`agents/fix-planner-400-and-hrc-flood`):
   *   1a. `x-opencode-session` fallback (internal benchmark `ProviderTransportHook`, registered from
   *       `scripts/lib/benchmark-provider-hooks.ts`) & redacted HTTP 400 diagnostic preservation in `provider.ts`.
   *   2a. Single-route HRC (`High-risk route coverage`) multi-trial exclusion.
   */

  function chatSse(text: string, model = 'mock-model'): string {
    const chunk = {
      id: 'chatcmpl-1',
      object: 'chat.completion.chunk',
      model,
      choices: [{ index: 0, delta: { role: 'assistant', content: text }, finish_reason: 'stop' }],
      usage: { prompt_tokens: 40, completion_tokens: 20, total_tokens: 60 },
    }
    return `data: ${JSON.stringify(chunk)}\n\ndata: [DONE]\n\n`
  }

  function mockProfile(endpoint: string, overrides: Partial<ResolvedModelProfile> = {}): ResolvedModelProfile {
    return {
      id: overrides.id ?? 'prof-mock-1',
      name: overrides.name ?? 'Mock Chat Profile',
      endpoint,
      model: overrides.model ?? 'mock-model',
      protocol: overrides.protocol ?? 'chat-completions',
      key: overrides.key ?? 'sk-test-secret-key-999999',
      priority: overrides.priority ?? 200,
      enabled: overrides.enabled ?? true,
      contextWindow: overrides.contextWindow ?? 128_000,
      maxTokens: overrides.maxTokens ?? 16_384,
      thinkingLevel: overrides.thinkingLevel ?? 'medium',
      roleAffinity: overrides.roleAffinity ?? 'any',
      inputCostPerMtok: 0,
      cachedInputCostPerMtok: 0,
      outputCostPerMtok: 0,
      healthState: overrides.healthState ?? 'closed',
      cooldownUntil: overrides.cooldownUntil ?? null,
      lastError: overrides.lastError ?? null,
    }
  }

  test('Fix 1a: benchmark transport hook synthesizes fallback x-opencode-session on opencode.ai and provider preserves redacted HTTP 400 detail', async (t: TestContext) => {
    t.after(registerBenchmarkProviderHooks())
    const opencodeProfile = mockProfile('https://opencode.ai/inference/go/openai/v1', {
      id: 'prof-oc',
      name: 'OpenCode Go Test',
      model: 'deepseek-v4.1-flash',
      key: 'sk-opencode-secret-abc123456',
    })
    let capturedHeaders: Headers | null = null
    let capturedBody: Record<string, unknown> | null = null

    const { models, model } = providerPool([opencodeProfile], 'chain-planner', {
      runId: 'run-400-test',
      fetch: async (_url, init) => {
        capturedHeaders = new Headers(init?.headers)
        capturedBody = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>
        return new Response(chatSse('{"ok":true}', opencodeProfile.model), {
          status: 200,
          headers: { 'content-type': 'text/event-stream' },
        })
      },
    })
    const stream = models.stream(model, {
      systemPrompt: 'Planner test.',
      messages: [{ role: 'user', content: 'ping', timestamp: Date.now() }],
      tools: [],
    })
    for await (const _ev of stream) { /* drain */ }
    await stream.result()

    assert.ok(capturedHeaders !== null && capturedBody !== null)
    const hdrs = capturedHeaders as Headers
    const body = capturedBody as Record<string, unknown>
    assert.equal(hdrs.get('x-opencode-session'), 'kovo:run-400-test:chain-planner', 'opencode.ai always gets fallback x-opencode-session')
    assert.equal(hdrs.get('x-session-id'), 'kovo:run-400-test:chain-planner')
    assert.equal(body.prompt_cache_key, 'kovo:run-400-test:chain-planner')

    // HTTP 400 preserves concise redacted diagnostic detail (and never leaks the API key)
    const errProvider = provider(opencodeProfile, 'chain-planner', {
      runId: 'run-400-err',
      fetch: async () => new Response(
        JSON.stringify({
          type: 'error',
          error: {
            type: 'MissingSessionID',
            message: `Request is missing x-opencode-session for key ${opencodeProfile.key}`,
          },
        }),
        { status: 400, headers: { 'content-type': 'application/json' } },
      ),
    })
    const errStream = errProvider.models.stream(errProvider.model, {
      systemPrompt: 'Test.',
      messages: [{ role: 'user', content: 'ping', timestamp: Date.now() }],
      tools: [],
    })
    for await (const _ev of errStream) { /* drain */ }
    const errRes = await errStream.result()
    assert.equal(errRes.stopReason, 'error')
    assert.match(errRes.errorMessage ?? '', /HTTP 400: Request is missing x-opencode-session/)
    assert.ok(!(errRes.errorMessage ?? '').includes(opencodeProfile.key), 'provider API key must stay redacted in 400 diagnostic')
  })

  test('Fix 2a: single-route HRC stubs are blocked from multi-trial expansion', () => {
    // Multi-trial expansion skips single-route HRC stubs while expanding genuine high-priority chain steps
    const expansions = planMultiTrialExpansion({
      steps: [
        { id: 'hrc-1', title: 'High-risk route coverage · POST /v1/orders', status: 'ready', priority: 95, dependsOnFactIds: [], dependsOnStepIds: [] },
        { id: 'chain-1', title: 'Cross-origin token pivot -> admin write', status: 'ready', priority: 95, dependsOnFactIds: ['f1'], dependsOnStepIds: [] },
      ],
      concurrency: 6,
      activeAssignments: 0,
      multiTrialEnabled: true,
      highSignalFactIds: new Set(['f1']),
    })
    assert.equal(expansions.some(e => e.step.id === 'hrc-1'), false, 'HRC stub must never fan out into duplicate trials')
    assert.equal(expansions.some(e => e.step.id === 'chain-1'), true, 'non-HRC high-priority chain still expands')
  })
})

// Consolidated from tests/fix-gb-unblind-and-escalation.test.ts.
describe('OpenAPI spec intake path-key preservation', () => {
  /**
   * Fast hermetic regression tests for Stream D (`agents/fix-gb-unblind-and-escalation`):
   *   Fix 1: `upsertProjectSpecRaw` JSON value-only redaction & YAML path-key preservation.
   *   Fix 2: `isPromotableCodeAuditFact` & `convertCodeAuditSuspectsToChainSteps` closure/refutation + `!sourceMounted` guards.
   *   Fix 3: Unconditional `revokedStale` detection + stopping read-only `viewer` from hijacking multi-hop Hop 1.
   *   Fix 4: Uncovered Operation × Persona-Tier Coverage Matrix.
   */

  const ORIGIN_IDP = 'https://idp.service.example.invalid'

  test('Fix 1: upsertProjectSpecRaw preserves OpenAPI JSON path keys (/oauth/token, /token, /keys, /secret) and YAML path lines while redacting real secret values', async (t: TestContext) => {
    const { storage } = makeStore(t)
    const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN_IDP], tier: 2 })
    const secretBearer = 'Bearer tok_live_supersecret_9876543210abcdef'
    const secretJwt = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart123'

    const rawJsonSpec = JSON.stringify({
      openapi: '3.0.3',
      info: { title: 'Identity Service', version: '1.0.0', description: `Example header: ${secretBearer}` },
      paths: {
        '/oauth/token': {
          post: {
            summary: 'Issue OAuth token',
            description: `Sample token ${secretJwt}`,
            requestBody: {
              content: {
                'application/json': {
                  schema: {
                    type: 'object',
                    properties: {
                      token: { type: 'string', example: secretBearer },
                      client_secret: { type: 'string', example: 'sk_live_0123456789abcdef012345' },
                    },
                  },
                },
              },
            },
          },
        },
        '/token': { post: { summary: 'Legacy token exchange', security: [] } },
        '/v1/keys': { get: { summary: 'List signing keys', security: [{ bearer: [] }] } },
        '/v1/secret': { get: { summary: 'Read vault entry', security: [{ bearer: [] }] } },
      },
    }, null, 2)

    const storedJson = storage.upsertProjectSpecRaw(run.projectId, {
      name: 'idp-openapi.json',
      kind: 'openapi',
      origin: ORIGIN_IDP,
      content: rawJsonSpec,
    })

    // Must remain valid JSON with all path keys and schema property names intact
    const parsed = JSON.parse(storedJson.content) as { info: { description: string }; paths: Record<string, unknown> }
    assert.deepEqual(Object.keys(parsed.paths).sort(), ['/oauth/token', '/token', '/v1/keys', '/v1/secret'])
    assert.ok(!storedJson.content.includes('tok_live_supersecret_9876543210abcdef'), 'bearer secret redacted')
    assert.ok(!storedJson.content.includes(secretJwt), 'JWT secret redacted')
    assert.ok(!storedJson.content.includes('sk_live_0123456789abcdef012345'), 'stripe-like secret redacted')
    assert.match(parsed.info.description, /\[redacted\]/i)

    const ops = extractDeclaredOperations({
      specs: [storedJson],
      approvedOrigins: [ORIGIN_IDP],
    })
    assert.deepEqual(
      ops.map(o => `${o.method} ${o.pathTemplate}`).sort(),
      ['GET /v1/keys', 'GET /v1/secret', 'POST /oauth/token', 'POST /token'],
      'all OpenAPI operations remain parseable after spec ingestion',
    )

    // YAML spec path-key lines are never mangled while secret values are redacted
    const rawYamlSpec = [
      'openapi: 3.0.3',
      'paths:',
      '  /oauth/token:',
      '    post:',
      `      description: Example ${secretBearer}`,
      '  "/token":',
      '    post:',
      '      summary: Token endpoint',
      '  /v1/keys/{id}:',
      '    get:',
      '      summary: Get key',
    ].join('\n')

    const storedYaml = storage.upsertProjectSpecRaw(run.projectId, {
      name: 'idp-openapi.yaml',
      kind: 'openapi',
      origin: ORIGIN_IDP,
      content: rawYamlSpec,
    })
    assert.ok(storedYaml.content.includes('  /oauth/token:'), 'unquoted YAML /oauth/token path key preserved')
    assert.ok(storedYaml.content.includes('  "/token":'), 'quoted YAML "/token" path key preserved')
    assert.ok(storedYaml.content.includes('  /v1/keys/{id}:'), 'parameterized YAML /v1/keys/{id} path key preserved')
    assert.ok(!storedYaml.content.includes('tok_live_supersecret_9876543210abcdef'), 'YAML secret value redacted')
    const yamlOps = extractDeclaredOperations({ specs: [storedYaml], approvedOrigins: [ORIGIN_IDP] })
    assert.equal(yamlOps.length, 3, 'all 3 YAML operations extracted cleanly')
  })
})
