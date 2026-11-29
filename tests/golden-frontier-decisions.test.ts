/**
 * Golden characterization suite for `src/server/frontier-scheduler.ts`.
 *
 * Locks CURRENT ranking / scoring / tie-breaking / pruning / quota-selection / termination behavior
 * of the frontier beam scheduler across deterministic synthetic frontier inputs. Every expectation is
 * an inline golden literal so any drift in ordering, EVI arithmetic, key shapes, quota math, brief
 * byte budgets, or 2-strike pruning surfaces as a diff here.
 *
 * The module is pure (no clock, no randomness), so no timer/seed injection is required.
 * Hermetic: no network, filesystem, Docker, or model calls.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  DEAD_END_STRIKE_LIMIT,
  DEFAULT_BEAM_WIDTH,
  DEFAULT_DISCOVERY_SLICE_SHARE,
  DEFAULT_PARTIAL_CHAIN_MIN_SHARE,
  DEFAULT_UNPRODUCTIVE_WAVE_LIMIT,
  FrontierScheduler,
  MAX_BEAM_WIDTH,
  MAX_CHAIN_DEPTH,
  MAX_CHECKPOINT_BRIEF_BYTES,
  MAX_DEAD_END_WASTE_RATE,
  MIN_BEAM_WIDTH,
  MIN_CHAIN_DEPTH,
  branchPreconditionCapIds,
  buildHopCheckpointBrief,
  chainLineageKey,
  clampBeamWidth,
  computeBranchEvi,
  computeBranchPairKey,
  computeNegativeEdgeKey,
  computeSiblingGroupEdgeKey,
  createEmptyReachState,
  evaluateWaveProgress,
  rankAndPruneBeam,
  recordVerifiedHopDepth,
  resolveBeamWidthForTier,
  selectNextWaveAssignments,
  type DiscoverySurfaceCandidate,
  type FrontierBranch,
  type RouteSweepCandidate,
  type VerifiedHopHandle,
  type VerifiedHopReceiptEvent,
} from '../src/server/frontier-scheduler.ts'

// ---------------------------------------------------------------------------
// Deterministic synthetic fixtures (neutral placeholders only)
// ---------------------------------------------------------------------------

const SVC = 'https://svc.example.invalid'

function hop(hopIndex: number, cap: string, overrides: Partial<VerifiedHopHandle> = {}): VerifiedHopHandle {
  return {
    hopIndex, hopReceiptId: `hop:r-${cap}`, capabilityId: `cap:${cap}`, kind: 'scoped_token', surface: 'http',
    serviceOrigin: SVC, tenantScope: 'tenant-a', actorPersona: 'persona-a', ...overrides,
  }
}

function branch(
  branchKey: string, depth: number, p: number, w: number, n: number, attempts: number,
  overrides: Partial<FrontierBranch> = {},
): FrontierBranch {
  return {
    branchKey, depth,
    verifiedHops: Array.from({ length: depth }, (_, i) => hop(i + 1, `${branchKey}.h${i + 1}`)),
    nextTarget: {
      targetSurfaceKey: `svc|http|/t/${branchKey}`, surface: 'http', serviceOrigin: SVC,
      endpoint: `/t/${branchKey}`, hypothesisClass: 'Class_A', goalSummary: `advance ${branchKey}`,
    },
    feasibilityProb: p, terminalImpactWeight: w, surfaceNovelty: n, attemptsOnBranch: attempts,
    consecutiveFailedAttempts: 0, createdWave: 0, lastUpdatedWave: 0, ...overrides,
  }
}

function disc(candidateKey: string, noveltyScore: number): DiscoverySurfaceCandidate {
  return { candidateKey, surface: 'graphql', serviceOrigin: SVC, endpoint: `/d/${candidateKey}`, hypothesisClass: 'Class_B', goalSummary: 'explore', noveltyScore }
}

function sweep(candidateKey: string, priorityScore: number): RouteSweepCandidate {
  return { candidateKey, surface: 'http', serviceOrigin: SVC, endpoint: `/s/${candidateKey}`, hypothesisClass: 'Class_C', goalSummary: 'sweep', priorityScore }
}

function hopEvent(hopReceiptId: string, branchKey: string, depth: number, overrides: Partial<VerifiedHopReceiptEvent> = {}): VerifiedHopReceiptEvent {
  return { hopReceiptId, branchKey, depth, hostVerified: true, tenantScope: 'tenant-a', serviceOrigin: SVC, surface: 'http', ...overrides }
}

/** Tie-break fixture: every entry except the first/last carries EVI exactly 1. */
function tieBreakFixture(): FrontierBranch[] {
  return [
    branch('m-plain', 2, 1, 1, 1, 0), // evi 1, depth 2, weight 1, attempts 0
    branch('deeper', 3, 1, 1, 1, 0), // evi 1, depth 3
    branch('heavy-lo', 2, 0.5, 2, 1, 0), // evi 1, weight 2, attempts 0
    branch('heavy-hi', 2, 1, 2, 1, 1), // evi 1, weight 2, attempts 1
    branch('a-plain', 2, 1, 1, 1, 0), // identical to m-plain except key
    branch('top', 1, 1, 2, 1, 0), // evi 2
    branch('zero', 4, 0, 5, 1, 0), // evi 0
  ]
}

const TIE_BREAK_ORDER = ['top', 'deeper', 'heavy-lo', 'heavy-hi', 'a-plain', 'm-plain', 'zero']

function quotaFixture(): { branches: FrontierBranch[]; discovery: DiscoverySurfaceCandidate[]; sweeps: RouteSweepCandidate[] } {
  return {
    branches: [
      branch('flat-a', 1, 1, 4, 1, 0), // evi 4
      branch('deep-a', 2, 1, 3, 1, 0), // evi 3
      branch('deep-b', 3, 1, 2, 1, 0), // evi 2
      branch('deep-c', 2, 0.5, 2, 1, 0), // evi 1
      branch('flat-b', 1, 1, 1, 1, 0), // evi 1
      branch('flat-c', 1, 0.5, 1, 1, 0), // evi 0.5
    ],
    discovery: [disc('disc-c', 0.4), disc('disc-b', 0.9), disc('disc-a', 0.9)],
    sweeps: [sweep('sweep-b', 0.2), sweep('sweep-a', 0.7)],
  }
}

// ---------------------------------------------------------------------------
// Constants & beam width
// ---------------------------------------------------------------------------

describe('golden: frontier constants and beam width', () => {
  test('exported tunables snapshot', () => {
    assert.deepEqual(
      {
        MIN_BEAM_WIDTH, MAX_BEAM_WIDTH, DEFAULT_BEAM_WIDTH, MIN_CHAIN_DEPTH, MAX_CHAIN_DEPTH, MAX_CHECKPOINT_BRIEF_BYTES,
        DEAD_END_STRIKE_LIMIT, MAX_DEAD_END_WASTE_RATE, DEFAULT_UNPRODUCTIVE_WAVE_LIMIT, DEFAULT_PARTIAL_CHAIN_MIN_SHARE, DEFAULT_DISCOVERY_SLICE_SHARE,
      },
      {
        MIN_BEAM_WIDTH: 8, MAX_BEAM_WIDTH: 16, DEFAULT_BEAM_WIDTH: 12, MIN_CHAIN_DEPTH: 1, MAX_CHAIN_DEPTH: 6, MAX_CHECKPOINT_BRIEF_BYTES: 2048,
        DEAD_END_STRIKE_LIMIT: 2, MAX_DEAD_END_WASTE_RATE: 0.05, DEFAULT_UNPRODUCTIVE_WAVE_LIMIT: 2, DEFAULT_PARTIAL_CHAIN_MIN_SHARE: 0.6, DEFAULT_DISCOVERY_SLICE_SHARE: 0.25,
      },
    )
  })

  test('clampBeamWidth table (rounding, clamping, non-finite fallback)', () => {
    const inputs = [undefined, Number.NaN, Number.POSITIVE_INFINITY, -5, 0, 7.4, 8, 12.49, 12.5, 15.5, 16, 17, 1000]
    assert.deepEqual(inputs.map(clampBeamWidth), [12, 12, 12, 8, 8, 8, 8, 12, 13, 16, 16, 16, 16])
  })

  test('resolveBeamWidthForTier maps smoke/standard/deep to 8/12/16', () => {
    assert.deepEqual((['smoke', 'standard', 'deep'] as const).map(resolveBeamWidthForTier), [8, 12, 16])
  })
})

// ---------------------------------------------------------------------------
// EVI scoring
// ---------------------------------------------------------------------------

describe('golden: computeBranchEvi exact scores', () => {
  test('exact EVI values including clamping and non-finite coercion', () => {
    const rows: Array<[number, number, number, number]> = [
      [0.5, 4, 1, 1], // 1
      [1, 1, 1, 0], // 1
      [2, 3, 1, 0], // p clamped to 1 -> 3
      [-1, 3, 1, 0], // p clamped to 0 -> 0
      [0.5, Number.NaN, 1, 0], // weight NaN -> 0
      [0.5, 2, -4, 0], // novelty clamped to 0
      [1, 6, 1, -3], // negative attempts treated as 0 -> 6
      [1, 6, 1, Number.POSITIVE_INFINITY], // non-finite attempts treated as 0 -> 6
      [0.25, 8, 0.5, 3], // 0.25
      [0.1, 0.2, 0.3, 0], // float product
      [0.3, 0.7, 0.9, 2], // float product / 3
      [Number.NaN, 1, 1, 0], // p NaN -> 0
    ]
    const scores = rows.map(([feasibilityProb, terminalImpactWeight, surfaceNovelty, attemptsOnBranch]) =>
      computeBranchEvi({ feasibilityProb, terminalImpactWeight, surfaceNovelty, attemptsOnBranch }))
    assert.deepEqual(scores, [1, 1, 3, 0, 0, 0, 6, 6, 0.25, 0.006000000000000001, 0.063, 0])
  })

  test('EVI decays as 1/(1+attempts)', () => {
    const scores = [0, 1, 2, 3, 4, 9].map(attemptsOnBranch =>
      computeBranchEvi({ feasibilityProb: 1, terminalImpactWeight: 12, surfaceNovelty: 1, attemptsOnBranch }))
    assert.deepEqual(scores, [12, 6, 4, 3, 2.4, 1.2])
  })
})

// ---------------------------------------------------------------------------
// Key derivation
// ---------------------------------------------------------------------------

describe('golden: frontier key derivation', () => {
  test('computeBranchPairKey trims both sides', () => {
    assert.equal(computeBranchPairKey('  bk  ', ' svc|http|/t '), 'bk::svc|http|/t')
    assert.equal(computeBranchPairKey('', ''), '::')
  })

  test('computeNegativeEdgeKey sorts, dedupes, trims caps and lowercases hypothesis class', () => {
    assert.equal(
      computeNegativeEdgeKey([' cap:z ', 'cap:a', 'cap:z', '', '  '], ' svc|http|/t ', ' Class_A '),
      'cap:a,cap:z|svc|http|/t|class_a',
    )
    assert.equal(computeNegativeEdgeKey([], 't', 'H'), '|t|h')
    // Order of precondition caps never changes the key.
    assert.equal(computeNegativeEdgeKey(['b', 'a', 'c'], 't', 'h'), computeNegativeEdgeKey(['c', 'b', 'a'], 't', 'h'))
  })

  test('computeSiblingGroupEdgeKey returns null for missing/blank group', () => {
    assert.deepEqual(
      [null, undefined, '', '   ', ' grp-1 '].map(g => computeSiblingGroupEdgeKey(g, ' t ', ' Hyp ')),
      [null, null, null, null, 'group:grp-1|t|hyp'],
    )
  })

  test('branchPreconditionCapIds sorts/dedupes hop caps, falls back to branch handle', () => {
    assert.deepEqual(
      branchPreconditionCapIds({ branchKey: 'bk', verifiedHops: [hop(2, 'z'), hop(1, 'a'), hop(3, 'z'), hop(4, 'x', { capabilityId: '  ' })] }),
      ['cap:a', 'cap:z'],
    )
    assert.deepEqual(branchPreconditionCapIds({ branchKey: '  bk  ', verifiedHops: [] }), ['branch:bk'])
  })

  test('chainLineageKey strips child hop suffixes', () => {
    assert.deepEqual(['root>h2>h3', '  root>h2 ', 'root', '', 'a>b'].map(chainLineageKey), ['root', 'root', 'root', '', 'a>b'])
  })
})

// ---------------------------------------------------------------------------
// rankAndPruneBeam
// ---------------------------------------------------------------------------

describe('golden: rankAndPruneBeam ordering, tie-breaks, filtering, caps', () => {
  test('tie-break chain: evi desc, depth desc, weight desc, attempts asc, key asc', () => {
    const ranked = rankAndPruneBeam(tieBreakFixture())
    assert.deepEqual(ranked.map(s => [s.branch.branchKey, s.evi]), [
      ['top', 2], ['deeper', 1], ['heavy-lo', 1], ['heavy-hi', 1], ['a-plain', 1], ['m-plain', 1], ['zero', 0],
    ])
  })

  test('ordering is stable under every rotation and reversal of the input', () => {
    const base = tieBreakFixture()
    const perms: FrontierBranch[][] = [[...base].reverse()]
    for (let r = 1; r < base.length; r += 1) perms.push([...base.slice(r), ...base.slice(0, r)])
    for (const perm of perms) {
      assert.deepEqual(rankAndPruneBeam(perm).map(s => s.branch.branchKey), TIE_BREAK_ORDER)
    }
  })

  test('scored entry carries exact derived keys', () => {
    const [scored] = rankAndPruneBeam([branch('bk', 2, 0.5, 2, 1, 1, { preconditionGroupKey: 'grp-1' })])
    assert.deepEqual(
      { evi: scored!.evi, pairKey: scored!.pairKey, negativeEdgeKey: scored!.negativeEdgeKey, siblingEdgeKey: scored!.siblingEdgeKey },
      { evi: 0.5, pairKey: 'bk::svc|http|/t/bk', negativeEdgeKey: 'cap:bk.h1,cap:bk.h2|svc|http|/t/bk|class_a', siblingEdgeKey: 'group:grp-1|svc|http|/t/bk|class_a' },
    )
  })

  test('filters confirmed/expanded/pruned, out-of-range depth, pruned pairs, negative + sibling edges', () => {
    const branches = [
      branch('keep-1', 1, 1, 1, 1, 0),
      branch('keep-6', 6, 1, 1, 1, 0),
      branch('conf', 2, 1, 9, 1, 0, { confirmed: true }),
      branch('expd', 2, 1, 9, 1, 0, { expanded: true }),
      branch('prnd', 2, 1, 9, 1, 0, { pruned: true }),
      branch('d0', 0, 1, 9, 1, 0),
      branch('d7', 7, 1, 9, 1, 0),
      branch('pair', 2, 1, 9, 1, 0),
      branch('neg', 2, 1, 9, 1, 0),
      branch('sib', 2, 1, 9, 1, 0, { preconditionGroupKey: 'grp-x' }),
    ]
    const negative = new Set([
      'cap:neg.h1,cap:neg.h2|svc|http|/t/neg|class_a',
      'group:grp-x|svc|http|/t/sib|class_a',
    ])
    const prunedPairs = new Set(['pair::svc|http|/t/pair'])
    assert.deepEqual(rankAndPruneBeam(branches, undefined, negative, prunedPairs).map(s => s.branch.branchKey), ['keep-6', 'keep-1'])
  })

  test('beam width cap clamps to 8..16 and keeps the top-EVI prefix', () => {
    const many = Array.from({ length: 20 }, (_, i) => branch(`b${String(i).padStart(2, '0')}`, 1, 1, i + 1, 1, 0))
    const keys = (width?: number) => rankAndPruneBeam(many, width).map(s => s.branch.branchKey)
    assert.deepEqual(keys(), ['b19', 'b18', 'b17', 'b16', 'b15', 'b14', 'b13', 'b12', 'b11', 'b10', 'b09', 'b08'])
    assert.deepEqual(keys(3), ['b19', 'b18', 'b17', 'b16', 'b15', 'b14', 'b13', 'b12'])
    assert.equal(keys(100).length, 16)
    assert.deepEqual(keys(100).slice(-2), ['b05', 'b04'])
  })

  test('empty and fully-filtered inputs return an empty beam', () => {
    assert.deepEqual(rankAndPruneBeam([]), [])
    assert.deepEqual(rankAndPruneBeam([branch('x', 2, 1, 1, 1, 0, { confirmed: true })]), [])
  })
})

// ---------------------------------------------------------------------------
// buildHopCheckpointBrief
// ---------------------------------------------------------------------------

describe('golden: buildHopCheckpointBrief serialization', () => {
  test('full-fidelity brief golden (hop ordering, upper-cased methods, optional goal fields, evi rounding)', () => {
    const b = branch('bk', 2, 1, 1, 1, 0, {
      verifiedHops: [hop(2, 'bk.h2', { roleLabel: 'member', endpoint: '/step/two', method: 'post', edgeBindingKind: 'value_binding' }), hop(1, 'bk.h1')],
      nextTarget: {
        targetSurfaceKey: 'svc|http|/t/bk', surface: 'http', serviceOrigin: SVC, endpoint: '/t/bk', method: 'put', hypothesisClass: 'Class_A',
        goalSummary: 'advance bk', expectedBindingKind: 'state_transition_binding', targetTenantScope: 'tenant-b', targetRoleLabel: 'admin',
      },
    })
    const out = buildHopCheckpointBrief(b, 1 / 3)
    assert.deepEqual(out.brief, {
      schema: 'v8.hop_checkpoint.v1', branchKey: 'bk', depth: 2, targetHop: 3, mode: 'pivot', evi: 0.333333,
      verifiedHops: [
        { hop: 1, receiptId: 'hop:r-bk.h1', capId: 'cap:bk.h1', kind: 'scoped_token', surface: 'http', service: SVC, tenant: 'tenant-a', actor: 'persona-a' },
        { hop: 2, receiptId: 'hop:r-bk.h2', capId: 'cap:bk.h2', kind: 'scoped_token', surface: 'http', service: SVC, tenant: 'tenant-a', actor: 'persona-a', role: 'member', at: 'POST /step/two', binding: 'value_binding' },
      ],
      capabilityHandles: ['cap:bk.h1', 'cap:bk.h2'],
      nextGoal: {
        targetSurfaceKey: 'svc|http|/t/bk', surface: 'http', service: SVC, endpoint: '/t/bk', method: 'PUT', hypothesisClass: 'Class_A',
        expectedBinding: 'state_transition_binding', targetTenant: 'tenant-b', targetRole: 'admin', goal: 'advance bk',
      },
      doNotRediscover: true,
    })
    assert.equal(out.checkpointBytes, 884)
    assert.equal(out.checkpointJson, JSON.stringify(out.brief))
  })

  test('targetHop saturates at MAX_CHAIN_DEPTH and fuse mode carries the fuse key', () => {
    const out = buildHopCheckpointBrief(branch('d6', 6, 1, 1, 1, 0, { fuseWithBranchKey: 'peer' }), 2.0000004)
    assert.deepEqual(
      { depth: out.brief.depth, targetHop: out.brief.targetHop, mode: out.brief.mode, fuse: out.brief.fuseWithBranchKey, evi: out.brief.evi, hops: out.brief.verifiedHops.length },
      { depth: 6, targetHop: 6, mode: 'fuse', fuse: 'peer', evi: 2, hops: 6 },
    )
  })

  test('byte-budget degradation ladder (hop dropping, compact pass, 256-byte floor)', () => {
    const long = 'seg-'.repeat(60)
    const base = branch('big', 5, 1, 1, 1, 0)
    const big: FrontierBranch = {
      ...base, fuseWithBranchKey: 'other',
      verifiedHops: [1, 2, 3, 4, 5].map(i => hop(i, `big.h${i}`, { serviceOrigin: long, tenantScope: long, actorPersona: long, roleLabel: long, endpoint: long })),
      nextTarget: { ...base.nextTarget, method: 'put', expectedBindingKind: 'value_binding', targetTenantScope: 'tenant-b', targetRoleLabel: 'admin', goalSummary: long, endpoint: long },
    }
    const ladder = [2048, 1024, 512, 256, 10].map(cap => {
      const x = buildHopCheckpointBrief(big, 0.1234567, cap)
      return {
        cap, bytes: x.checkpointBytes, keptHops: x.brief.verifiedHops.length, omitted: x.brief.omittedEarlierHops ?? 0,
        handles: x.brief.capabilityHandles, truncated: x.brief.truncated === true, evi: x.brief.evi,
        goalLen: x.brief.nextGoal.goal.length, endpointLen: x.brief.nextGoal.endpoint.length, goalKeys: Object.keys(x.brief.nextGoal).length,
      }
    })
    const all = ['cap:big.h1', 'cap:big.h2', 'cap:big.h3', 'cap:big.h4', 'cap:big.h5']
    assert.deepEqual(ladder, [
      { cap: 2048, bytes: 1936, keptHops: 3, omitted: 2, handles: all, truncated: false, evi: 0.123457, goalLen: 180, endpointLen: 96, goalKeys: 10 },
      { cap: 1024, bytes: 805, keptHops: 0, omitted: 5, handles: all.slice(1), truncated: false, evi: 0.123457, goalLen: 180, endpointLen: 96, goalKeys: 10 },
      { cap: 512, bytes: 510, keptHops: 0, omitted: 5, handles: all.slice(3), truncated: false, evi: 0.123457, goalLen: 48, endpointLen: 40, goalKeys: 7 },
      // Characterized current behavior: at the 256-byte floor the finalized brief still exceeds the
      // requested cap (412 bytes); requests below 256 are clamped up to the same floor.
      { cap: 256, bytes: 412, keptHops: 0, omitted: 5, handles: all.slice(4), truncated: true, evi: 0.123457, goalLen: 12, endpointLen: 24, goalKeys: 6 },
      { cap: 10, bytes: 412, keptHops: 0, omitted: 5, handles: all.slice(4), truncated: true, evi: 0.123457, goalLen: 12, endpointLen: 24, goalKeys: 6 },
    ])
  })
})

// ---------------------------------------------------------------------------
// selectNextWaveAssignments
// ---------------------------------------------------------------------------

describe('golden: selectNextWaveAssignments quotas and lanes', () => {
  test('empty / zero-capacity input yields an empty wave with zeroed quota', () => {
    const r = selectNextWaveAssignments({ waveNo: 1, waveCapacity: 0, branches: [] })
    assert.deepEqual(
      { waveNo: r.waveNo, beamWidth: r.beamWidth, activeBeam: r.activeBeam, assignments: r.assignments, quota: r.quota },
      {
        waveNo: 1, beamWidth: 12, activeBeam: [], assignments: [],
        quota: {
          capacity: 0, reservedDeepChainSlots: 0, reservedDiscoverySlots: 0, assignedDeepChainSlots: 0, assignedShallowChainSlots: 0,
          assignedDiscoverySlots: 0, assignedRouteSweepSlots: 0, skippedNegativeEdges: 0, skippedPrunedBranches: 0, skippedMaxDepthBranches: 0, skippedSameWaveSiblings: 0,
        },
      },
    )
    // Fractional / negative capacity floors to >= 0.
    assert.equal(selectNextWaveAssignments({ waveNo: 1, waveCapacity: -3.7, branches: quotaFixture().branches }).quota.capacity, 0)
  })

  test('capacity 8: deep reservation, discovery slice, then shallow fill; sweeps starved', () => {
    const f = quotaFixture()
    const r = selectNextWaveAssignments({ waveNo: 4, waveCapacity: 8, branches: f.branches, discoveryCandidates: f.discovery, routeSweepCandidates: f.sweeps })
    assert.deepEqual(r.activeBeam.map(s => s.branch.branchKey), ['flat-a', 'deep-a', 'deep-b', 'deep-c', 'flat-b', 'flat-c'])
    assert.deepEqual(r.assignments.map(a => [a.assignmentId, a.evi, a.depth, a.targetHop]), [
      ['w4:partial_chain:deep-a', 3, 2, 3],
      ['w4:partial_chain:deep-b', 2, 3, 4],
      ['w4:partial_chain:deep-c', 1, 2, 3],
      ['w4:discovery:disc-a', 0.9, 0, 1],
      ['w4:discovery:disc-b', 0.9, 0, 1],
      ['w4:partial_chain:flat-a', 4, 1, 2],
      ['w4:partial_chain:flat-b', 1, 1, 2],
      ['w4:partial_chain:flat-c', 0.5, 1, 2],
    ])
    assert.deepEqual(r.quota, {
      capacity: 8, reservedDeepChainSlots: 3, reservedDiscoverySlots: 2, assignedDeepChainSlots: 3, assignedShallowChainSlots: 3,
      assignedDiscoverySlots: 2, assignedRouteSweepSlots: 0, skippedNegativeEdges: 0, skippedPrunedBranches: 0, skippedMaxDepthBranches: 0, skippedSameWaveSiblings: 0,
    })
  })

  test('capacity 4 and 1: reservation math under tight capacity', () => {
    const f = quotaFixture()
    const run = (waveCapacity: number) => {
      const r = selectNextWaveAssignments({ waveNo: 1, waveCapacity, branches: f.branches, discoveryCandidates: f.discovery, routeSweepCandidates: f.sweeps })
      return { ids: r.assignments.map(a => a.branchKey), reservedDeep: r.quota.reservedDeepChainSlots, reservedDisc: r.quota.reservedDiscoverySlots }
    }
    assert.deepEqual(run(4), { ids: ['deep-a', 'deep-b', 'deep-c', 'disc-a'], reservedDeep: 3, reservedDisc: 1 })
    assert.deepEqual(run(1), { ids: ['deep-a'], reservedDeep: 1, reservedDisc: 0 })
  })

  test('no deep chains: shallow chains fill first, then route sweeps by priority', () => {
    const f = quotaFixture()
    const flats = f.branches.filter(b => b.depth === 1)
    const r = selectNextWaveAssignments({ waveNo: 2, waveCapacity: 5, branches: flats, routeSweepCandidates: f.sweeps })
    assert.deepEqual(r.assignments.map(a => [a.lane, a.branchKey]), [
      ['partial_chain', 'flat-a'], ['partial_chain', 'flat-b'], ['partial_chain', 'flat-c'], ['route_sweep', 'sweep-a'], ['route_sweep', 'sweep-b'],
    ])
    assert.equal(r.quota.reservedDeepChainSlots, 0)
  })

  test('quota overrides: discovery share clamps at 0.5; zero partial share still reserves one deep slot', () => {
    const f = quotaFixture()
    const r = selectNextWaveAssignments({
      waveNo: 1, waveCapacity: 6, branches: f.branches, discoveryCandidates: f.discovery,
      quota: { discoverySliceShare: 0.9, partialChainMinShare: 0 },
    })
    assert.deepEqual(r.assignments.map(a => a.branchKey), ['deep-a', 'disc-a', 'disc-b', 'disc-c', 'deep-b', 'deep-c'])
    assert.deepEqual([r.quota.reservedDeepChainSlots, r.quota.reservedDiscoverySlots], [1, 3])
  })

  test('skip counters: pruned, negative/sibling edges, max depth, same-wave siblings, seed negatives', () => {
    const sharedTarget = { targetSurfaceKey: 'svc|http|/t/shared', surface: 'http' as const, serviceOrigin: SVC, endpoint: '/t/shared', hypothesisClass: 'Class_A', goalSummary: 'shared' }
    const branches = [
      branch('x-pruned', 2, 1, 1, 1, 0, { pruned: true }),
      branch('x-pair', 2, 1, 1, 1, 0),
      branch('x-neg', 2, 1, 1, 1, 0),
      branch('x-sib', 2, 1, 1, 1, 0, { preconditionGroupKey: 'grp-1' }),
      branch('x-max', 6, 1, 1, 1, 0),
      branch('x-conf', 2, 1, 1, 1, 0, { confirmed: true }),
      branch('x-zero', 0, 1, 1, 1, 0),
      branch('s-1', 2, 1, 2, 1, 0, { preconditionGroupKey: 'grp-2', nextTarget: sharedTarget }),
      branch('s-2', 2, 1, 1, 1, 0, { preconditionGroupKey: 'grp-2', nextTarget: sharedTarget }),
    ]
    const badSeed = disc('seed-bad', 0.8)
    const negativeEdgeKeys = new Set([
      computeNegativeEdgeKey(['cap:x-neg.h1', 'cap:x-neg.h2'], 'svc|http|/t/x-neg', 'Class_A'),
      'group:grp-1|svc|http|/t/x-sib|class_a',
      computeNegativeEdgeKey(['branch:seed-bad'], `${SVC}|graphql|/d/seed-bad`, 'Class_B'),
    ])
    const r = selectNextWaveAssignments({
      waveNo: 9, waveCapacity: 8, branches, discoveryCandidates: [badSeed, disc('seed-ok', 0.1)],
      negativeEdgeKeys, prunedPairKeys: new Set(['x-pair::svc|http|/t/x-pair']),
    })
    assert.deepEqual(r.assignments.map(a => a.assignmentId), ['w9:partial_chain:s-1', 'w9:discovery:seed-ok'])
    assert.deepEqual(
      [r.quota.skippedPrunedBranches, r.quota.skippedNegativeEdges, r.quota.skippedMaxDepthBranches, r.quota.skippedSameWaveSiblings],
      // Same-wave sibling counter counts attempts: s-2 is rejected in both the reserved-deep and the
      // deep-fill passes, so it contributes 2.
      [2, 3, 1, 2],
    )
  })

  test('assignments are invariant under input permutation', () => {
    const f = quotaFixture()
    const ids = (bs: FrontierBranch[], ds: DiscoverySurfaceCandidate[], ss: RouteSweepCandidate[]) =>
      selectNextWaveAssignments({ waveNo: 1, waveCapacity: 7, branches: bs, discoveryCandidates: ds, routeSweepCandidates: ss }).assignments.map(a => a.assignmentId)
    const golden = ids(f.branches, f.discovery, f.sweeps)
    assert.deepEqual(golden, [
      'w1:partial_chain:deep-a', 'w1:partial_chain:deep-b', 'w1:partial_chain:deep-c', 'w1:discovery:disc-a',
      'w1:partial_chain:flat-a', 'w1:partial_chain:flat-b', 'w1:partial_chain:flat-c',
    ])
    assert.deepEqual(ids([...f.branches].reverse(), [...f.discovery].reverse(), [...f.sweeps].reverse()), golden)
    assert.deepEqual(ids([...f.branches.slice(3), ...f.branches.slice(0, 3)], f.discovery.slice(1).concat(f.discovery[0]!), f.sweeps), golden)
  })

  test('seed assignment golden (discover brief, seed keys)', () => {
    const r = selectNextWaveAssignments({
      waveNo: 3, waveCapacity: 2, branches: [],
      discoveryCandidates: [{ ...disc('disc-a', 0.5), endpoint: '/gql', method: 'post', tenantScope: 'tenant-a' }],
    })
    const [a] = r.assignments
    assert.deepEqual(
      { ...a!, checkpointJson: undefined },
      {
        assignmentId: 'w3:discovery:disc-a', waveNo: 3, lane: 'discovery', branchKey: 'disc-a', depth: 0, targetHop: 1, evi: 0.5,
        targetSurfaceKey: `${SVC}|graphql|/gql`, hypothesisClass: 'Class_B', preconditionCapIds: ['branch:disc-a'],
        negativeEdgeKey: `branch:disc-a|${SVC}|graphql|/gql|class_b`,
        checkpointBrief: {
          schema: 'v8.hop_checkpoint.v1', branchKey: 'disc-a', depth: 0, targetHop: 1, mode: 'discover', evi: 0.5, verifiedHops: [], capabilityHandles: [],
          nextGoal: { targetSurfaceKey: `${SVC}|graphql|/gql`, surface: 'graphql', service: SVC, endpoint: '/gql', method: 'POST', hypothesisClass: 'Class_B', targetTenant: 'tenant-a', goal: 'explore' },
          doNotRediscover: true,
        },
        checkpointJson: undefined, checkpointBytes: 410,
      },
    )
  })
})

// ---------------------------------------------------------------------------
// Progress-aware termination
// ---------------------------------------------------------------------------

describe('golden: recordVerifiedHopDepth and evaluateWaveProgress', () => {
  test('recordVerifiedHopDepth advance sequence across lineages', () => {
    const reach = createEmptyReachState()
    const steps: Array<[string, number]> = [['L1', 1], ['L1', 2], ['L2', 2], ['L2', 3], ['L1', 3], ['L1', 3], ['L1', 9], ['L1', Number.NaN], ['L1', 0], ['', 6], ['L3', 2.9]]
    assert.deepEqual(steps.map(([l, d]) => recordVerifiedHopDepth(reach, l, d)), [false, true, false, true, true, false, true, false, false, false, false])
    assert.equal(reach.maxVerifiedHopDepth, 6)
    assert.deepEqual([...reach.lineageHopDepths!.entries()], [['L1', 6], ['L2', 3], ['L3', 2]])
  })

  test('outer bounds stop first (budget > duration > request) and preserve streak', () => {
    const base = { waveNo: 5, completedAssignments: 3, activeFrontierCount: 4, consecutiveUnproductiveWaves: 1 }
    const budget = evaluateWaveProgress({ ...base, reach: createEmptyReachState(), budgetUsdSpent: 2, budgetUsdLimit: 2, elapsedMs: 99, maxDurationMs: 10, requestsSpent: 9, agentRequestBudget: 1 })
    const duration = evaluateWaveProgress({ ...base, reach: createEmptyReachState(), elapsedMs: 10, maxDurationMs: 10, requestsSpent: 9, agentRequestBudget: 1 })
    const requests = evaluateWaveProgress({ ...base, reach: createEmptyReachState(), requestsSpent: 9, agentRequestBudget: 1 })
    assert.deepEqual(
      [budget, duration, requests].map(d => [d.decision, d.reason, d.nextUnproductiveWaves, d.detail]),
      [
        ['stop', 'budget_exhausted', 1, 'USD budget bound reached (2/2).'],
        ['stop', 'duration_exhausted', 1, 'Wall-clock bound reached (10ms/10ms).'],
        ['stop', 'request_budget_exhausted', 1, 'Agent request budget bound reached (9/1).'],
      ],
    )
  })

  test('productive wave: reach delta golden, dedupe, host-verified gating, streak reset', () => {
    const reach = createEmptyReachState()
    reach.confirmedCompositeReceiptIds.add('cmp-old')
    const d = evaluateWaveProgress({
      waveNo: 2, completedAssignments: 2, reach, activeFrontierCount: 1, consecutiveUnproductiveWaves: 1,
      confirmedCompositeReceipts: [' cmp-new ', 'cmp-old', ''],
      verifiedHopReceipts: [
        hopEvent('h-1', 'root', 1, { roleLabel: ' admin ' }),
        hopEvent('h-1', 'root', 1, { tenantScope: 'tenant-z' }), // duplicate id ignored
        hopEvent('h-x', 'root', 2, { hostVerified: false, tenantScope: 'tenant-q' }), // not host verified
        hopEvent('h-2', 'root>h2', 2), // same reach, deeper lineage depth
        hopEvent('h-3', 'other', 1, { surface: 'ws' }), // new surface key only
      ],
    })
    assert.deepEqual(d, {
      decision: 'continue', reason: 'frontier_progress', productive: true, nextUnproductiveWaves: 0,
      reachDelta: {
        newTenants: ['tenant-a'], newRoles: ['tenant-a::admin'], newServices: [SVC], newSurfaces: [`${SVC}::http`, `${SVC}::ws`],
        newHopReceiptIds: ['h-1', 'h-2', 'h-3'], newCompositeReceiptIds: ['cmp-new'], newChainDepthHopReceiptIds: ['h-2'],
      },
      detail: 'Wave 2 advanced frontier (1 composite, 3 productive hop(s), 1 chain-depth advance(s); max verified depth 2).',
    })
  })

  test('non-productive decisions: async drain, exhausted, awaiting, active, stagnated', () => {
    const mk = (over: Partial<Parameters<typeof evaluateWaveProgress>[0]>) => {
      const d = evaluateWaveProgress({ waveNo: 7, completedAssignments: 1, reach: createEmptyReachState(), activeFrontierCount: 2, consecutiveUnproductiveWaves: 0, ...over })
      return [d.decision, d.reason, d.nextUnproductiveWaves, d.detail]
    }
    assert.deepEqual(
      [
        mk({ pendingAsyncOrOob: 2, consecutiveUnproductiveWaves: 5 }),
        mk({ activeFrontierCount: 0, unlockedDiscoveryCount: 0, coverageSettledCount: 3 }),
        mk({ activeFrontierCount: 0, unlockedDiscoveryCount: 1 }),
        mk({ completedAssignments: 0, consecutiveUnproductiveWaves: 1 }),
        mk({}),
        mk({ consecutiveUnproductiveWaves: 1 }),
        mk({ consecutiveUnproductiveWaves: 0, unproductiveWaveLimit: 0.4 }),
      ],
      [
        ['continue', 'async_drain_pending', 6, 'Continuing wave 7: 2 async/OOB callback(s) pending.'],
        ['stop', 'frontier_exhausted', 1, 'Frontier exhausted after wave 7 (3 coverage settlement(s)).'],
        ['continue', 'frontier_active', 1, 'Wave 7 unproductive (1/2); frontier remains active.'],
        ['continue', 'awaiting_completions', 1, 'Wave 7 awaiting completed assignments (streak 1).'],
        ['continue', 'frontier_active', 1, 'Wave 7 unproductive (1/2); frontier remains active.'],
        ['stop', 'frontier_stagnated', 2, 'Frontier stagnated for 2 consecutive unproductive wave(s).'],
        ['stop', 'frontier_stagnated', 1, 'Frontier stagnated for 1 consecutive unproductive wave(s).'],
      ],
    )
  })
})

// ---------------------------------------------------------------------------
// Stateful FrontierScheduler
// ---------------------------------------------------------------------------

describe('golden: FrontierScheduler 2-strike pruning and telemetry', () => {
  test('constructor beam width / strike / limit resolution', () => {
    const cfg = (s: FrontierScheduler) => [s.beamWidth, s.strikeLimit, s.unproductiveWaveLimit]
    assert.deepEqual(
      [
        cfg(new FrontierScheduler()),
        cfg(new FrontierScheduler({ budgetTier: 'smoke' })),
        cfg(new FrontierScheduler({ budgetTier: 'deep', beamWidth: 3 })),
        cfg(new FrontierScheduler({ strikeLimit: 0, unproductiveWaveLimit: 3.9 })),
      ],
      [[12, 2, 2], [8, 2, 2], [8, 2, 2], [12, 1, 3]],
    )
  })

  test('multi-wave scenario: strikes, prune, child admission, suppression, reprobe, telemetry', () => {
    const s = new FrontierScheduler({ budgetTier: 'smoke' })
    assert.equal(s.admitBranches([
      branch('root', 1, 0.5, 2, 1, 0, { preconditionGroupKey: 'g-1' }),
      branch('alt', 1, 1, 1, 0.5, 0),
      branch('bad-depth', 7, 1, 1, 1, 0),
    ]), 2)

    const w1 = s.selectNextWaveAssignments(4)
    assert.deepEqual(w1.assignments.map(a => [a.assignmentId, a.evi]), [['w1:partial_chain:root', 1], ['w1:partial_chain:alt', 0.5]])

    const altTarget = 'svc|http|/t/alt'
    const f1 = s.recordAttemptOutcome({ branchKey: 'alt', targetSurfaceKey: altTarget, status: 'failed' })
    const f2 = s.recordAttemptOutcome({ branchKey: 'alt', targetSurfaceKey: altTarget, status: 'failed', falsifiedByExchangeIds: ['ex-1'] })
    assert.deepEqual([f1.reason, f1.pruned, f2.reason, f2.pruned], ['strike_1_of_2', false, 'pruned_2_strike', true])
    assert.deepEqual(f2.negativeEdge, {
      negativeEdgeKey: 'cap:alt.h1|svc|http|/t/alt|class_a', branchKey: 'alt', preconditionCapIds: ['cap:alt.h1'],
      targetSurfaceKey: altTarget, hypothesisClass: 'Class_A', reason: 'stagnation_2_strike', failedAttempts: 2,
      falsifiedByExchangeIds: ['ex-1'], recordedAtWave: 1,
    })

    const noHost = s.recordAttemptOutcome({ branchKey: 'root', targetSurfaceKey: 'svc|http|/t/root', status: 'hop_verified', hostVerified: false, newHop: hop(2, 'root.h2') })
    assert.deepEqual([noHost.accepted, noHost.reason], [false, 'missing_host_verified_hop'])
    const adv = s.recordAttemptOutcome({ branchKey: 'root', targetSurfaceKey: 'svc|http|/t/root', status: 'hop_verified', newHop: hop(9, 'root.h2'), nextFeasibilityProb: 0.8 })
    assert.deepEqual([adv.accepted, adv.reason, adv.childBranchKey], [true, 'hop_advanced', 'root>h2'])
    assert.deepEqual([s.getBranch('root')!.attemptsOnBranch, s.getBranch('root')!.expanded], [2, true])
    assert.deepEqual(s.getBranch('root>h2')!.verifiedHops.map(h => [h.hopIndex, h.capabilityId]), [[1, 'cap:root.h1'], [2, 'cap:root.h2']])

    assert.deepEqual(s.getActiveBeam().map(b => [b.branch.branchKey, b.evi]), [['root>h2', 1.6]])
    assert.equal(s.admitBranch(branch('alt', 1, 1, 1, 1, 0)), false)
    assert.equal(s.hasNegativeEdge(['cap:alt.h1'], altTarget, 'CLASS_A'), true)

    const reprobe = s.recordAttemptOutcome({ branchKey: 'alt', targetSurfaceKey: altTarget, status: 'failed' })
    assert.deepEqual([reprobe.wasDeadEndReprobe, reprobe.reason, reprobe.negativeEdge?.failedAttempts], [true, 'pruned_2_strike', 3])
    const unknown = s.recordAttemptOutcome({ branchKey: 'ghost', targetSurfaceKey: 't', status: 'failed' })
    assert.deepEqual([unknown.accepted, unknown.reason, unknown.wasDeadEndReprobe], [false, 'unknown_branch', false])

    assert.deepEqual(s.exportNegativeEdges().map(e => [e.negativeEdgeKey, e.failedAttempts, e.recordedAtWave]), [['cap:alt.h1|svc|http|/t/alt|class_a', 3, 1]])
    assert.deepEqual(s.getTelemetry(), {
      wavesScheduled: 1, totalAssignmentsDispatched: 2, deadEndReprobeCount: 1, deadEndSuppressedCount: 1, deadEndReprobeWasteRate: 0.5,
      prunedEdgeCount: 1, stagnationPrunedBranches: 1, activeBeamSize: 1, maxDepthReached: 2, confirmedCompositeCount: 0,
      reachCounts: { tenants: 0, roles: 0, services: 0, surfaces: 0 },
    })
  })

  test('scheduler progress loop: productive -> active -> stagnated; seeded sibling edges suppress admission', () => {
    const s = new FrontierScheduler()
    s.admitBranch(branch('root', 2, 1, 1, 1, 0))
    s.selectNextWaveAssignments(2)
    const seq = [
      s.evaluateWaveProgress({ completedAssignments: 1, verifiedHopReceipts: [hopEvent('h-1', 'root', 2)] }),
      s.evaluateWaveProgress({ completedAssignments: 1, verifiedHopReceipts: [hopEvent('h-1', 'root', 2)] }),
      s.evaluateWaveProgress({ completedAssignments: 1 }),
    ].map(d => [d.decision, d.reason, d.nextUnproductiveWaves])
    assert.deepEqual(seq, [['continue', 'frontier_progress', 0], ['continue', 'frontier_active', 1], ['stop', 'frontier_stagnated', 2]])

    s.seedNegativeEdges([{
      negativeEdgeKey: 'cap:other|svc|http|/t/sib|class_a', branchKey: 'other', preconditionCapIds: ['cap:other'], preconditionGroupKey: 'grp-s',
      targetSurfaceKey: 'svc|http|/t/sib', hypothesisClass: 'Class_A', reason: 'control_blocked_cleanly', failedAttempts: 2, falsifiedByExchangeIds: [], recordedAtWave: 0,
    }])
    assert.equal(s.admitBranch(branch('sib', 1, 1, 1, 1, 0, { preconditionGroupKey: 'grp-s' })), false)
    assert.equal(s.admitBranch(branch('sib', 1, 1, 1, 1, 0)), true)
    assert.equal(s.getTelemetry().prunedEdgeCount, 1)
  })
})
