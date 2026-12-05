/**
 * CapabilityLedger module split: `src/server/capability-ledger.ts` is a facade over
 * `storage/capability-ledger-{types,brief,rows,read-layer}.ts`. These checks pin that every moved
 * export is re-exported by identity, that `CapabilityLedger` keeps one definition per method across
 * its two-class chain, and that an in-memory ledger dispatches through both layers end to end.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import * as facade from '../src/server/capability-ledger.ts'
import * as brief from '../src/server/storage/capability-ledger-brief.ts'
import { CapabilityLedgerReadLayer } from '../src/server/storage/capability-ledger-read-layer.ts'
import * as types from '../src/server/storage/capability-ledger-types.ts'

const TYPES_REEXPORTS = [
  'ALWAYS_QUARANTINED_KINDS',
  'CAPABILITY_KINDS',
  'CAPABILITY_PROVENANCES',
  'CAPABILITY_SURFACES',
  'CAPABILITY_TEMPORAL_STATES',
  'CAUSAL_EDGE_BINDING_KINDS',
  'CapabilityLedgerError',
  'DERIVED_CAPABILITY_HANDLE_RE',
  'NEGATIVE_EDGE_REASONS',
  'PROMOTION_STATUSES',
  'canonicalPreconditionKey',
  'computeArtifactDigest',
  'formatDerivedCapabilityHandle',
] as const
const BRIEF_REEXPORTS = [
  'sanitizeCheckpointHandleRef',
  'sanitizeCheckpointText',
  'sanitizeWorkflowNotebook',
  'truncateBriefText',
] as const
const FACADE_OWNED = [
  'CapabilityLedger',
  'DEFAULT_CHECKPOINT_BRIEF_MAX_BYTES',
  'DEFAULT_PRUNE_STRIKE_THRESHOLD',
  'finalizeHopCheckpointBrief',
  'initCapabilityLedgerSchema',
  'isDerivedCapabilityHandle',
  'parseHopCheckpointBriefJson',
  'sanitizeProofDraft',
] as const

test('facade runtime export surface is exactly the moved re-exports plus facade-owned symbols', () => {
  const expected = [...TYPES_REEXPORTS, ...BRIEF_REEXPORTS, ...FACADE_OWNED].sort()
  assert.deepEqual(Object.keys(facade).sort(), expected)
  const f = facade as Record<string, unknown>
  for (const name of TYPES_REEXPORTS)
    assert.equal(f[name], (types as Record<string, unknown>)[name], name)
  for (const name of BRIEF_REEXPORTS)
    assert.equal(f[name], (brief as Record<string, unknown>)[name], name)
})

test('CapabilityLedger chain: read layer base, one definition per method', () => {
  const { CapabilityLedger } = facade
  assert.equal(Object.getPrototypeOf(CapabilityLedger), CapabilityLedgerReadLayer)
  const own = (c: { prototype: object }) =>
    Object.getOwnPropertyNames(c.prototype).filter(n => n !== 'constructor')
  const facadeMethods = own(CapabilityLedger)
  const readMethods = own(CapabilityLedgerReadLayer)
  assert.deepEqual(
    facadeMethods.filter(m => readMethods.includes(m)),
    [],
  )
  for (const m of [
    'addCapability',
    'addCausalEdge',
    'recordNegativeEdge',
    'buildHopCheckpointBrief',
  ])
    assert.ok(facadeMethods.includes(m), m)
  for (const m of ['getCapability', 'traceProvenanceToAttacker', 'isBranchPruned', 'getStats'])
    assert.ok(readMethods.includes(m), m)
})

test('in-memory ledger dispatches through facade writes and read-layer queries', () => {
  const ledger = new facade.CapabilityLedger(':memory:', { runId: 'split-run' })
  try {
    assert.ok(ledger instanceof CapabilityLedgerReadLayer)
    const root = facade.formatDerivedCapabilityHandle('seed', 'session')
    const child = facade.formatDerivedCapabilityHandle('h1', 'token')
    const base = {
      tenantScope: 'org_a',
      actorPersona: 'attacker',
      serviceOrigin: 'api',
      surface: 'http' as const,
      artifactSummary: 'split smoke',
    }
    ledger.addCapability({
      ...base,
      capId: root,
      kind: 'identity_session',
      provenance: 'attacker_seed',
      artifactDigest: facade.computeArtifactDigest(root),
    })
    ledger.addCapability({
      ...base,
      capId: child,
      kind: 'scoped_token',
      provenance: 'derived_hop',
      artifactDigest: facade.computeArtifactDigest(child),
    })
    ledger.addCausalEdge({
      edgeId: 'edge-1',
      preconditionCapIds: [root],
      actorContext: { persona: 'attacker' },
      hopReceiptId: 'hop:1',
      edgeBindingKind: 'value_binding',
      postconditionCapId: child,
      sourceTimestampMs: 1,
      targetTimestampMs: 2,
    })
    const trace = ledger.traceProvenanceToAttacker(child, ['attacker'])
    assert.equal(trace.valid, true)
    assert.equal(trace.hopDepth, 1)
    assert.deepEqual(trace.pathCapIds, [root, child])
    assert.equal(ledger.getIncomingEdges(child).length, 1)
    ledger.recordNegativeEdge({
      preconditionCapIds: [child],
      targetSurfaceKey: 'api|http|/x',
      hypothesisClass: 'bola',
      falsifiedByExchangeIds: ['ex-1'],
      reason: 'control_blocked_cleanly',
      forcePrune: true,
    })
    assert.equal(ledger.isBranchPruned([child], 'api|http|/x', 'bola'), true)
    const stats = ledger.getStats()
    assert.equal(stats.totalNodes, 2)
    assert.equal(stats.positiveEdges, 1)
    assert.equal(stats.prunedBranches, 1)
    const hopBrief = ledger.buildHopCheckpointBrief(child)
    assert.equal(hopBrief.schema, 'v8.hop_checkpoint.v1')
    assert.equal(hopBrief.verifiedHops.length, 2)
    assert.deepEqual(facade.parseHopCheckpointBriefJson(JSON.stringify(hopBrief)), hopBrief)
  } finally {
    ledger.close()
  }
})
