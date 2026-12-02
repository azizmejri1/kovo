/**
 * R2 — Proof-carrying hop-checkpoint handoff (behavioral guards).
 *
 * Pins, against real exported functions plus a real `CapabilityLedger`:
 *  1. Hop-checkpoint handoff briefs carry a sanitized `proofDraft` and trimming under a tight byte
 *     budget drops notebook chatter / off-spine hops first while preserving the root hop and the
 *     terminal hop of the root-to-terminal spine.
 *  2. Continuation parent context marks shorter composites partial and picks the predicted next hop.
 *
 * The v8 hop-continuation rotation (`enqueueHopContinuationOnRotation`, `HOP_CONTINUATION_DIRECTIVE`,
 * `MAX_CHAIN_CONTINUATIONS`) and the v8 worker proof-handoff state were deleted in Kill-v8 Stage 2.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { CapabilityLedger, DEFAULT_CHECKPOINT_BRIEF_MAX_BYTES, finalizeHopCheckpointBrief, formatDerivedCapabilityHandle, sanitizeProofDraft, type CompactCheckpointHop, type HopCheckpointBrief, type HopProofDraft } from '../src/server/capability-ledger.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'https://app.example.invalid'
const FAKE_BEARER = `Bearer ${'Q'.repeat(12)}.${'R'.repeat(16)}.${'S'.repeat(16)}`
const FAKE_JWT = `eyJ${'a'.repeat(20)}.${'b'.repeat(20)}.${'c'.repeat(20)}`

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

function hop(n: number, extra: Partial<CompactCheckpointHop> = {}): CompactCheckpointHop {
  return {
    hop: n, receiptId: `rcpt:hop-${n}`, capId: `cap:hop_h${n}:slot`, kind: 'state_handle', surface: 'http',
    service: `${ORIGIN}/service-${n}`, tenant: 'tenant_alpha', actor: 'member_alpha', role: 'member', binding: 'value_binding', ...extra,
  }
}

function sampleDraft(): HopProofDraft {
  return {
    rejectedBy: 'composite_receipt:terminal_oracle',
    missingEvidence: ['terminal exchange lacks foreign-tenant marker', 'control exchange missing', 'edge h2->h3 unbound'],
    orderedHops: ['POST /api/v1/a', 'GET /api/v1/b', 'PUT /api/v1/c'],
    scriptSkeleton: 'const a = await ctx.http.post(\'/api/v1/a\')\nconst b = await ctx.http.get(\'/api/v1/b\')\nreturn ctx.prove_composite({ hops })',
  }
}

function bigBrief(hops: CompactCheckpointHop[], proofDraft?: HopProofDraft): HopCheckpointBrief {
  const filler = (prefix: string, n: number) => Array.from({ length: n }, (_, i) => `${prefix} /api/v1/resource-${i}/collection-item [persona_${i}] -> 200 observed notebook chatter`)
  return {
    schema: 'v8.hop_checkpoint.v1', branchKey: 'branch:r2', depth: hops.length, targetHop: hops.length + 1, mode: 'pivot', evi: 1,
    verifiedHops: hops, capabilityHandles: hops.map(h => h.capId),
    nextGoal: { targetSurfaceKey: `${ORIGIN}|http|/api/v1/next`, surface: 'http', service: ORIGIN, endpoint: '/api/v1/next', hypothesisClass: 'multi_hop_chain', goal: 'Continue the verified hop chain to the next hop.' },
    workflowNotebook: { triedRecipes: filler('GET', 10), discoveredRoutes: filler('POST', 10), openHypotheses: filler('open', 6), verifiedHypotheses: filler('verified', 6) },
    ...(proofDraft ? { proofDraft } : {}),
    doNotRediscover: true,
  }
}

// ---------------------------------------------------------------------------
// 1. Proof-carrying brief + root-hop-preserving trimming
// ---------------------------------------------------------------------------

test('R2.1b: sanitizeProofDraft scrubs secrets in every field and bounds the skeleton', () => {
  const clean = sanitizeProofDraft({
    rejectedBy: `oracle ${FAKE_BEARER}`, missingEvidence: [`missing access_token=${'z'.repeat(24)}`],
    orderedHops: [`GET /api/v1/items?sig=${FAKE_JWT}`], scriptSkeleton: `await ctx.http.get('/x', '${FAKE_JWT}')`,
  })
  const json = JSON.stringify(clean)
  assert.ok(!json.includes(FAKE_JWT) && !json.includes('z'.repeat(24)) && !json.includes(FAKE_BEARER))
  assert.equal(sanitizeProofDraft({}), undefined)
})

test('R2.1c: finalizeHopCheckpointBrief keeps proofDraft and the root-to-terminal hop spine under a tight budget', () => {
  const spine = [1, 2, 3, 4, 5].map(n => hop(n))
  const sideBranch = hop(9, { capId: 'cap:hop_side:slot', receiptId: 'rcpt:side', offSpine: true })
  const raw = bigBrief([spine[0]!, sideBranch, ...spine.slice(1)], sampleDraft())

  const full = finalizeHopCheckpointBrief(raw, DEFAULT_CHECKPOINT_BRIEF_MAX_BYTES)
  assert.ok(full.checkpointBytes <= DEFAULT_CHECKPOINT_BRIEF_MAX_BYTES)
  assert.equal(full.brief.verifiedHops[0]!.capId, spine[0]!.capId, 'root hop never dropped from the front')
  assert.equal(full.brief.verifiedHops.at(-1)!.capId, spine[4]!.capId, 'terminal hop preserved')
  assert.equal(full.brief.verifiedHops.some(h => h.offSpine), false, 'off-spine side branch trimmed before spine hops')
  assert.deepEqual(full.brief.verifiedHops.map(h => h.capId), spine.map(h => h.capId), 'contiguous spine survives intact at 2 KB')
  assert.ok(full.brief.proofDraft?.rejectedBy, 'proofDraft retained in the 2 KB handoff')
  assert.ok(full.brief.workflowNotebook === undefined || (full.brief.workflowNotebook.triedRecipes?.length ?? 0) < 10, 'notebook chatter trimmed first')

  const tight = finalizeHopCheckpointBrief(raw, 1100)
  assert.ok(tight.checkpointBytes <= 1100, `expected <= 1100 B, got ${tight.checkpointBytes}`)
  assert.equal(tight.brief.truncated, true)
  assert.equal(tight.brief.workflowNotebook, undefined, 'notebook chatter is the first thing dropped')
  assert.equal(tight.brief.verifiedHops[0]!.capId, spine[0]!.capId, 'root hop survives a tight budget')
  assert.equal(tight.brief.verifiedHops.at(-1)!.capId, spine[4]!.capId, 'terminal hop survives a tight budget')
  assert.ok((tight.brief.omittedEarlierHops ?? 0) >= 1, 'omitted hops are accounted for')

  const lean = finalizeHopCheckpointBrief(raw, 700)
  assert.ok(lean.checkpointBytes <= 700, `expected <= 700 B, got ${lean.checkpointBytes}`)
  assert.equal(lean.brief.verifiedHops.length, 1, 'only the root survives a lean budget')
  assert.equal(lean.brief.verifiedHops[0]!.receiptId, spine[0]!.receiptId, 'the root hop is the last hop standing')

  const floor = finalizeHopCheckpointBrief(raw, 512)
  assert.ok(floor.checkpointBytes <= 512, `hard byte cap still holds at the ledger minimum (got ${floor.checkpointBytes})`)
})

test('R2.1d: CapabilityLedger.buildHopCheckpointBrief marks side branches off-spine, carries proofDraft, and trims them first', () => {
  const ledger = new CapabilityLedger(':memory:', { runId: 'run-r2' })
  const caps = [1, 2, 3, 4].map(n => formatDerivedCapabilityHandle(`spine${n}`, 'slot'))
  const side = formatDerivedCapabilityHandle('side1', 'slot')
  const add = (capId: string, at: number, provenance: 'attacker_seed' | 'derived_hop') => ledger.addCapability({
    capId, kind: 'state_handle', provenance, tenantScope: 'tenant_alpha', actorPersona: 'member_alpha',
    serviceOrigin: ORIGIN, surface: 'http', artifactDigest: computeDigest(capId), artifactSummary: `node ${capId}`, createdAtMs: at,
  })
  add(caps[0]!, 1000, 'attacker_seed'); add(side, 1050, 'attacker_seed')
  caps.slice(1).forEach((c, i) => add(c, 1100 + i * 100, 'derived_hop'))
  caps.slice(1).forEach((c, i) => ledger.addCausalEdge({
    preconditionCapIds: i === 1 ? [caps[i]!, side] : [caps[i]!], actorContext: { persona: 'member_alpha', tenantScope: 'tenant_alpha' },
    hopReceiptId: `rcpt-${i + 1}-${i + 2}`, edgeBindingKind: 'value_binding', postconditionCapId: c,
    sourceTimestampMs: 1000 + i * 100, targetTimestampMs: 1100 + i * 100,
  }))
  const brief = ledger.buildHopCheckpointBrief(caps[3]!, DEFAULT_CHECKPOINT_BRIEF_MAX_BYTES, { proofDraft: sampleDraft() })
  assert.equal(brief.verifiedHops[0]!.capId, caps[0], 'root-most hop first')
  assert.equal(brief.verifiedHops.at(-1)!.capId, caps[3], 'terminal hop last')
  assert.deepEqual(brief.verifiedHops.filter(h => h.offSpine).map(h => h.capId), [side], 'only the side branch is off-spine')
  assert.equal(brief.proofDraft?.rejectedBy, 'composite_receipt:terminal_oracle')
  assert.deepEqual(brief.proofDraft?.orderedHops, sampleDraft().orderedHops)

  const tight = finalizeHopCheckpointBrief({ ...brief, workflowNotebook: bigBrief([]).workflowNotebook! }, 900)
  assert.ok(tight.checkpointBytes <= 900)
  assert.equal(tight.brief.verifiedHops[0]!.capId, caps[0], 'root hop preserved through trimming')
  assert.equal(tight.brief.verifiedHops.at(-1)!.capId, caps[3], 'terminal hop preserved through trimming')
  assert.equal(tight.brief.verifiedHops.some(h => h.capId === side), false, 'off-spine hop dropped before any spine hop')
})

function computeDigest(seed: string): string {
  let hex = ''
  for (let i = 0; hex.length < 64; i += 1) hex += (seed.charCodeAt(i % seed.length) + i).toString(16).padStart(2, '0')
  return hex.slice(0, 64)
}

