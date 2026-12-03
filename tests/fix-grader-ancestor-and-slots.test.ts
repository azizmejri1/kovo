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
import assert from 'node:assert/strict'
import { test } from 'node:test'

import {
  DEFAULT_DEDUP_POLICY,
  extractRootViolationEdge,
  isAnchoredRootEdge,
  rootViolationEdgeKey,
  rootViolationEdgesEquivalent,
  rootViolationQuotientMatches,
  UNAUTHENTICATED_HOP_ACTOR,
  type RootMintSubject,
  type RootViolationEdge,
} from '../src/server/core/dedup/index.ts'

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
