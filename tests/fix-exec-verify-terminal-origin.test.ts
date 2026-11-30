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
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { eq } from 'drizzle-orm'
import type { Finding } from '../src/domain.ts'
import type { DeclarativeReplaySpec } from '../src/replay-spec.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import type { CompositeProofReceipt } from '../src/server/composite-receipt.ts'
import { findings as findingsTable } from '../src/server/storage/schema.ts'
import { Store } from '../src/server/store.ts'
import type { WorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import { ExecVerifier, type ExecVerifyHost } from '../src/server/verify/inline/exec-verify.ts'
import { makeLabGrant, setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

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
