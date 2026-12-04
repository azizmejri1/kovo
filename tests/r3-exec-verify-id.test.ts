// @kernel @fixes R3-H-13, R3-H-15
/**
 * Regression suite for R3-H-15 (`src/server/kernel/receipts/composite-host.ts` +
 * `serializeCompositeProofReceiptRow` in `src/server/verify/inline/exec-verify.ts`):
 *  - A composite's authoritative origin is derived strictly from the terminal exchange's
 *    host-signed `origin` in the transcript — never from worker-declared
 *    `hops[terminal].target.origin`. When a declared hop origin (terminal or upstream) disagrees
 *    with its host-signed exchange origin, the host-origin gate and receipt serialization fail
 *    closed (never silently binding to origin B).
 *
 * The R3-H-13 supersession cases were retired with the dead V8 `persistAgentScriptProof` /
 * `reverifyAgentScriptProof` cluster (no production caller); the shared dedup matchers keep their
 * own suites.
 */
import assert from 'node:assert/strict'
import test from 'node:test'

import type { AgentScriptProofResult, V8CompositeProofBundle } from '../src/server/verify/script/agent-script-proof.ts'
import type { CompositeProofReceipt, HostSignedTranscript } from '../src/server/composite-receipt.ts'
import {
  inspectCompositeHostOrigin,
  serializeCompositeProofReceiptRow,
  type HostRecordedExchangeView,
} from '../src/server/verify/inline/exec-verify.ts'
import { InvariantError } from '../src/server/store.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

/** Host-recorded exchange index (signed transcript entries first, then uncovered script exchanges). */
function exchangeIndexOf(proof: AgentScriptProofResult): Map<string, HostRecordedExchangeView> {
  const byId = new Map<string, HostRecordedExchangeView>()
  for (const entry of proof.hostTranscript?.entries ?? []) {
    byId.set(entry.exchangeId, {
      exchangeId: entry.exchangeId, origin: entry.origin ?? '', method: entry.step.method?.toUpperCase() ?? null,
      pathAndQuery: entry.step.pathAndQuery ?? '', status: entry.step.status ?? null, sessionRole: entry.step.arm ?? null,
    })
  }
  for (const ex of proof.exchanges) {
    if (byId.has(ex.exchangeId)) continue
    byId.set(ex.exchangeId, {
      exchangeId: ex.exchangeId, origin: ex.origin, method: ex.method.toUpperCase(),
      pathAndQuery: ex.pathAndQuery, status: ex.status ?? null, sessionRole: ex.sessionRole ?? null,
    })
  }
  return byId
}

function makeAttemptReport(attempt: 1 | 2, digest: string) {
  return {
    attempt,
    nonce: `nonce-${digest}`,
    exitCode: 0,
    durationMs: 8,
    oraclePassed: true,
    failures: [],
    claimCount: 1,
    exchangeCount: 2,
    transcriptDigest: digest,
    signaturesValid: true,
    causal: [],
    title: null,
    nonceMismatch: false,
    rejectedBy: null,
    missingEvidence: [],
    transcriptSummary: [],
  }
}

interface HopFixture {
  hopId: string
  /** Declared hop.target.origin (may intentionally differ from signed exchange origin in negative tests). */
  declaredOrigin: string
  declaredMethod: string
  declaredPathAndQuery: string
  /** Actual host-signed exchange origin/method/path in transcript. */
  signedOrigin?: string
  signedMethod?: string
  signedPathAndQuery?: string
  exchangeId: string
  /** Optional explicitly declared precondition receipt on this hop. */
  preconditionVulnClass?: string
}

function makeCompositeProof(opts: {
  chainId: string
  terminalVulnClass?: string
  hops: readonly HopFixture[]
  terminalHopId?: string
  claimTitle: string
  includeHostTranscript?: boolean
}): AgentScriptProofResult {
  const terminalVulnClass = opts.terminalVulnClass ?? 'dual_tenant_abac'
  const terminalHop = opts.hops.find(h => h.hopId === opts.terminalHopId) ?? opts.hops[opts.hops.length - 1]!
  const ctrlId = `${opts.chainId}-ctrl`
  const readbackId = `${opts.chainId}-rb`
  const termSignedOrigin = terminalHop.signedOrigin ?? terminalHop.declaredOrigin
  const termSignedMethod = terminalHop.signedMethod ?? terminalHop.declaredMethod
  const termSignedPath = terminalHop.signedPathAndQuery ?? terminalHop.declaredPathAndQuery

  const receipt: CompositeProofReceipt = {
    chainId: opts.chainId,
    terminalVulnClass,
    replayMode: 'fresh_clean_replay',
    hops: opts.hops.map(h => ({
      hopId: h.hopId,
      surface: 'http',
      target: {
        origin: h.declaredOrigin,
        method: h.declaredMethod,
        pathAndQuery: h.declaredPathAndQuery,
      },
      exchangeIds: [h.exchangeId],
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta: `Hop ${h.hopId} delta`,
      producedCapabilities: [],
      consumedCapabilities: [],
      ...(h.preconditionVulnClass ? {
        proofReceipt: {
          vulnClass: h.preconditionVulnClass,
          target: {
            origin: h.declaredOrigin,
            method: h.declaredMethod,
            pathAndQuery: h.declaredPathAndQuery,
          },
          exchangeIds: [h.exchangeId],
          oobEventIds: [],
          browserTraceIds: [],
          claimedDelta: `Precondition ${h.preconditionVulnClass}`,
        },
      } : {}),
    })),
    causalEdges: [],
    terminalImpact: {
      terminalHopId: terminalHop.hopId,
      claimedImpact: 'Confirmed multi-hop terminal impact.',
      summary: 'Confirmed multi-hop terminal impact.',
      terminalExchangeId: terminalHop.exchangeId,
      oracleFamily: terminalVulnClass as CompositeProofReceipt['terminalImpact']['oracleFamily'],
      preChainControlExchangeIds: [ctrlId],
      postChainReadbackExchangeIds: [readbackId],
    },
  }

  const compositeReceipt: V8CompositeProofBundle = {
    receipt,
    verification: {
      confirmed: true,
      chainId: opts.chainId,
      terminalVulnClass,
      replayMode: 'fresh_clean_replay',
      modeBVerified: false,
      hopCount: opts.hops.length,
      verifiedEdges: [],
      reason: 'Composite chain verified.',
      terminalOracleFamily: terminalVulnClass,
      terminalEndpoint: termSignedPath,
    },
    hopActors: Object.fromEntries(opts.hops.map(h => [h.hopId, 'member_a'])),
  }

  const exchanges: AgentScriptProofResult['exchanges'] = [
    {
      exchangeId: ctrlId,
      op: 'http',
      method: termSignedMethod,
      pathAndQuery: termSignedPath,
      origin: termSignedOrigin,
      status: 403,
      durationMs: 3,
      personaHandle: 'member_a',
      sessionRole: 'control',
      actorRoleLabel: 'member',
      body: '{"error":"forbidden"}',
      requestHeaders: {},
      responseHeaders: { 'content-type': 'application/json' },
    },
    ...opts.hops.map((h, idx) => ({
      exchangeId: h.exchangeId,
      op: 'http' as const,
      method: h.signedMethod ?? h.declaredMethod,
      pathAndQuery: h.signedPathAndQuery ?? h.declaredPathAndQuery,
      origin: h.signedOrigin ?? h.declaredOrigin,
      status: 200,
      durationMs: 5 + idx,
      personaHandle: 'member_a',
      sessionRole: h.hopId === terminalHop.hopId ? 'probe' as const : 'control' as const,
      actorRoleLabel: 'member',
      body: '{"ok":true}',
      requestHeaders: {},
      responseHeaders: { 'content-type': 'application/json' },
    })),
    {
      exchangeId: readbackId,
      op: 'http',
      method: 'GET',
      pathAndQuery: termSignedPath,
      origin: termSignedOrigin,
      status: 200,
      durationMs: 2,
      personaHandle: 'member_a',
      sessionRole: 'control',
      actorRoleLabel: 'member',
      body: '{"ok":true}',
      requestHeaders: {},
      responseHeaders: { 'content-type': 'application/json' },
    },
  ]

  const hostTranscript: HostSignedTranscript | null = opts.includeHostTranscript
    ? {
        entries: exchanges.map((ex, idx) => ({
          exchangeId: ex.exchangeId,
          origin: ex.origin,
          seq: idx + 1,
          timestampMs: 1_700_000_000_000 + idx * 10,
          step: {
            id: ex.exchangeId,
            arm: ex.sessionRole === 'probe' ? 'probe' : 'control',
            method: ex.method,
            pathAndQuery: ex.pathAndQuery,
            status: ex.status,
            actor: { handle: 'member_a', role: 'member', tenant: 'tenant_a', auth: 'bearer', sameSite: null },
          },
        })),
      }
    : null

  return {
    verdict: {
      confirmed: true,
      reason: 'confirmed',
      detail: 'Two fresh runs confirmed composite proof.',
      attempts: [
        makeAttemptReport(1, `c1-${opts.chainId}`),
        makeAttemptReport(2, `c2-${opts.chainId}`),
      ],
      disagreements: [],
      claimTitle: opts.claimTitle,
      rejectedBy: null,
      missingEvidence: [],
      transcriptSummary: [],
    },
    exchanges,
    receipt: null,
    compositeReceipt,
    vulnClass: terminalVulnClass,
    transcriptDigests: [`c1-${opts.chainId}`, `c2-${opts.chainId}`],
    sealedCapabilities: [],
    transcriptRecords: [],
    hostTranscript,
    claimTitle: opts.claimTitle,
    severity: 'high',
    description: 'Composite proof.',
  }
}

// ============================================================================
// R3-H-15: Host-derived signed origin for composite proofs
// ============================================================================

test('R3-H-15: composite declaring terminal origin B while signed terminal exchange hit origin A fails the host-origin gate and receipt serialization; valid composites bind strictly to signed transcript origin', () => {
  const originA = 'http://127.0.0.1:4631'
  const originB = 'http://127.0.0.1:4632'

  // (a) Spoofed terminal hop: signed terminal exchange hit originA, but hops[terminal].target.origin declares originB!
  const spoofedTerminalProof = makeCompositeProof({
    chainId: 'chain-r3h15-spoofed-terminal',
    terminalVulnClass: 'dual_tenant_abac',
    includeHostTranscript: true,
    hops: [
      {
        hopId: 'h1',
        declaredOrigin: originA,
        declaredMethod: 'GET',
        declaredPathAndQuery: '/v1/tenants/t1/keys',
        signedOrigin: originA,
        exchangeId: 'sp-h1',
      },
      {
        hopId: 'h2',
        declaredOrigin: originB /* <-- spoofed declared origin B; signed exchange hit origin A */,
        declaredMethod: 'POST',
        declaredPathAndQuery: '/v1/payouts/p9/approve',
        signedOrigin: originA,
        exchangeId: 'sp-h2',
      },
    ],
    claimTitle: 'Spoofed cross-origin terminal claim',
  })

  // inspectCompositeHostOrigin must fail closed
  const idx = exchangeIndexOf(spoofedTerminalProof)
  const originCheck = inspectCompositeHostOrigin(spoofedTerminalProof.compositeReceipt!.receipt, idx)
  assert.equal(originCheck.ok, false)
  if (!originCheck.ok) {
    assert.match(originCheck.reason, /disagrees with host-signed terminal exchange/i)
  }

  // serializeCompositeProofReceiptRow must fail closed when terminal exchange origin disagrees with declared origin
  assert.throws(
    () => serializeCompositeProofReceiptRow(
      spoofedTerminalProof.compositeReceipt!,
      null,
      idx.get('sp-h2')!,
    ),
    InvariantError,
  )

  // (b) Non-terminal hop origin mismatch must also fail closed at the host-origin gate
  const spoofedUpstreamProof = makeCompositeProof({
    chainId: 'chain-r3h15-spoofed-upstream',
    terminalVulnClass: 'dual_tenant_abac',
    includeHostTranscript: true,
    hops: [
      {
        hopId: 'h1',
        declaredOrigin: originB /* <-- disagrees with signed originA */,
        declaredMethod: 'GET',
        declaredPathAndQuery: '/v1/tenants/t1/keys',
        signedOrigin: originA,
        exchangeId: 'su-h1',
      },
      {
        hopId: 'h2',
        declaredOrigin: originA,
        declaredMethod: 'POST',
        declaredPathAndQuery: '/v1/payouts/p9/approve',
        signedOrigin: originA,
        exchangeId: 'su-h2',
      },
    ],
    claimTitle: 'Spoofed upstream hop origin',
  })
  assert.equal(inspectCompositeHostOrigin(spoofedUpstreamProof.compositeReceipt!.receipt, exchangeIndexOf(spoofedUpstreamProof)).ok, false)

  // (c) Valid composite where signed terminal exchange hits originA binds strictly to originA
  const validProof = makeCompositeProof({
    chainId: 'chain-r3h15-valid-origin-a',
    terminalVulnClass: 'dual_tenant_abac',
    includeHostTranscript: true,
    hops: [
      {
        hopId: 'h1',
        declaredOrigin: originA,
        declaredMethod: 'GET',
        declaredPathAndQuery: '/v1/tenants/t1/keys',
        signedOrigin: originA,
        exchangeId: 'va-h1',
      },
      {
        hopId: 'h2',
        declaredOrigin: originA,
        declaredMethod: 'POST',
        declaredPathAndQuery: '/v1/payouts/p9/approve',
        signedOrigin: originA,
        exchangeId: 'va-h2',
      },
    ],
    claimTitle: 'Valid composite on origin A',
  })
  const validCheck = inspectCompositeHostOrigin(validProof.compositeReceipt!.receipt, exchangeIndexOf(validProof))
  assert.equal(validCheck.ok, true)
  if (validCheck.ok) {
    assert.equal(validCheck.origin, originA, 'composite origin must be the signed terminal exchange origin A')
    assert.equal(validCheck.terminalExchange.exchangeId, 'va-h2')
  }
})
