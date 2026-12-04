/**
 * v7 M0 — ProofReceipt unification tests.
 *
 * Cut 1 retires the agent-facing DSL plumbing (prove_* bindings, Phase-3 refinement queues).
 * Cut 2 adds the receipt primitive: verifyReceipt() fixtures (boundary, persisted mutation, OOB,
 * timing), the replay/retest adapter, and the async `pending_oob` promotion path.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { once } from 'node:events'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import type { DeclarativeReplaySpec } from '../src/replay-spec.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { Execution, probeCanaryClass } from '../src/server/execution.ts'
import type { ExecVerifier } from '../src/server/verify/inline/exec-verify.ts'
import { buildReplayReceipt } from '../src/server/verify/floor/floor-recipe-engine.ts'
import { applyReceiptGate } from '../src/server/kernel/floor/engine-verdicts.ts'
import {
  RETIRED_LEGACY_SPEC_REASON,
  proofReceiptMode,
  retestReplaySpec,
  verifyReplaySpec,
} from '../src/server/verify/replay/replay-verifier.ts'
import { brokerFloorRecipeDeps, floorRecipe, runFloorRecipe } from '../src/server/verify/floor/floor-recipes.ts'
import type { FloorRecipeExecution, PersistedMutationArgs } from '../src/server/verify/floor/floor-recipes.ts'
import {
  HostMintedOracle,
  proofReceiptSchema,
  receiptRuleFor,
  verifyReceipt,
} from '../src/server/proof-receipt.ts'
import type { ImpactStep, ReceiptTranscript, ReceiptTranscriptEntry } from '../src/server/proof-receipt.ts'
import { Store } from '../src/server/store.ts'
import { LocalJqBackend } from './helpers/local-jq-backend.ts'
import { makeLabGrant, setupApprovedRun } from './v4-tier-helpers.ts'

const repoRoot = join(dirname(fileURLToPath(import.meta.url)), '..')
const executionSource = readFileSync(join(repoRoot, 'src/server/execution.ts'), 'utf8')

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

function makeStore(t: { after: (fn: () => void) => void }): Store {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-v7-receipt-'))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  return storage
}

function step(partial: Partial<ImpactStep> & Pick<ImpactStep, 'id' | 'arm' | 'method' | 'status'>): ImpactStep {
  return {
    id: partial.id,
    arm: partial.arm,
    method: partial.method,
    status: partial.status,
    actor: { handle: partial.actor?.handle ?? 'anon', role: partial.actor?.role ?? null, tenant: partial.actor?.tenant ?? null, auth: 'unknown', sameSite: null },
    ...(partial.route !== undefined ? { route: partial.route } : {}),
    ...(partial.pathAndQuery !== undefined ? { pathAndQuery: partial.pathAndQuery } : {}),
    ...(partial.json !== undefined ? { json: partial.json } : {}),
    ...(partial.body !== undefined ? { body: partial.body } : {}),
    ...(partial.requestJson !== undefined ? { requestJson: partial.requestJson } : {}),
    ...(partial.requestHeaders !== undefined ? { requestHeaders: partial.requestHeaders } : {}),
  }
}

function entry(exchangeId: string, s: ImpactStep, extra: Partial<ReceiptTranscriptEntry> = {}): ReceiptTranscriptEntry {
  return { exchangeId, step: s, ...extra }
}

// ============================================================================
// Cut 1 — deletions
// ============================================================================

test('M0 cut 1: agent-facing prove_* compiler bindings are gone from Execution', () => {
  assert.ok(!executionSource.includes('submitProofSpec'))
  assert.ok(!executionSource.includes('prove_authz_read_diff:'))
  assert.ok(!executionSource.includes('prove_state_mutation_diff:'))
  assert.ok(!executionSource.includes('prove_business_invariant:'))
  assert.ok(!executionSource.includes('prove_canary_or_redirect:'))
  assert.ok(!executionSource.includes("from './proof-tools.ts'"))
})

test('M0 cut 1: Phase-3 DSL refinement queue and fallback exposure are gone', () => {
  assert.ok(!executionSource.includes('refinementEligible'))
  assert.ok(!executionSource.includes('runPhase3RefinementJob'))
  assert.ok(!executionSource.includes('phase3RefinementAttempt'))
  assert.ok(!/stepId: `refine:/.test(executionSource))
  assert.ok(!executionSource.includes('Phase-3 refinement'))
})

test('M0: replay_spec_id stays nullable for historical findings', () => {
  const schema = readFileSync(join(repoRoot, 'src/server/storage/schema.ts'), 'utf8')
  assert.match(schema, /replaySpecId: text\('replay_spec_id'\)(?!\.notNull)/)
})

// ============================================================================
// Cut 2 — receipt schema + boundary
// ============================================================================

const baseReceipt = {
  vulnClass: 'business_logic',
  target: { origin: 'https://app.example.invalid', method: 'PATCH', pathAndQuery: '/api/invoices/42' },
  exchangeIds: ['ex-before', 'ex-write', 'ex-after'],
  oobEventIds: [],
  browserTraceIds: [],
  claimedDelta: 'The owner_id field moved from u1 to u2 and persisted.',
}

test('M0 receipt: schema rejects an empty claimed delta, missing ids, and non-scoped origins', () => {
  assert.equal(proofReceiptSchema.safeParse(baseReceipt).success, true)
  assert.equal(proofReceiptSchema.safeParse({ ...baseReceipt, claimedDelta: '  ' }).success, false)
  assert.equal(proofReceiptSchema.safeParse({ ...baseReceipt, exchangeIds: [''] }).success, false)
  assert.equal(proofReceiptSchema.safeParse({ ...baseReceipt, target: { origin: 'ftp://x' } }).success, false)
  assert.equal(proofReceiptSchema.safeParse({ ...baseReceipt, oobEventIds: Array(17).fill('id') }).success, false)
})

test('M0 receipt boundary: a cited exchange absent from the transcript is rejected', () => {
  const transcript: ReceiptTranscript = {
    entries: [
      entry('ex-before', step({ id: 'b1', arm: 'control', method: 'GET', status: 200, json: { owner_id: 'u1' } })),
      entry('ex-write', step({ id: 'p1', arm: 'probe', method: 'PATCH', status: 200, requestJson: { owner_id: 'u2' }, json: { owner_id: 'u2' } })),
      // ex-after is deliberately missing
    ],
  }
  const verdict = verifyReceipt(baseReceipt, transcript)
  assert.equal(verdict.confirmed, false)
  assert.match(verdict.reason, /ex-after/)
})

test('M0 receipt: persisted protected-field mutation confirms; an unchanged readback is rejected', () => {
  const transcript: ReceiptTranscript = {
    entries: [
      entry('ex-before', step({ id: 'b1', arm: 'control', method: 'GET', status: 200, json: { owner_id: 'u1', status: 'open' } })),
      entry('ex-write', step({ id: 'p1', arm: 'probe', method: 'PATCH', status: 200, requestJson: { owner_id: 'u2' }, json: { owner_id: 'u2', status: 'open' } })),
      entry('ex-after', step({ id: 'a1', arm: 'control', method: 'GET', status: 200, json: { owner_id: 'u2', status: 'open' } })),
    ],
  }
  const confirmed = verifyReceipt(baseReceipt, transcript)
  assert.equal(confirmed.confirmed, true, confirmed.reason)
  assert.equal(confirmed.rule, 'impact')

  const noop: ReceiptTranscript = {
    entries: transcript.entries!.map((item, index) => index === 2
      ? entry('ex-after', step({ id: 'a1', arm: 'control', method: 'GET', status: 200, json: { owner_id: 'u1', status: 'open' } }))
      : item),
  }
  const rejected = verifyReceipt(baseReceipt, noop)
  assert.equal(rejected.confirmed, false)
  assert.match(rejected.reason, /before\/after readback|state echo|not impact|No before/i)
})

test('M0 receipt: an OOB callback confirms only when a cited exchange carried the delivered token', () => {
  const token = 'kovo-canary-0123456789abcdef01234567'
  const receipt = {
    vulnClass: 'ssrf',
    target: { origin: 'http://127.0.0.1:7777', method: 'POST', pathAndQuery: '/v1/integrations/webhook-test' },
    exchangeIds: ['ex-inject'],
    oobEventIds: ['sub-1'],
    browserTraceIds: [],
    claimedDelta: 'The stored URL was fetched after the 202 response.',
  }
  // R2-H-11: the canary must ride the request plane (`requestJson` / carrier request body); `body`
  // is the response plane, so the target's 202 acknowledgement is recorded there.
  const transcript: ReceiptTranscript = {
    entries: [entry('ex-inject', step({
      id: 'p1', arm: 'probe', method: 'POST', status: 202,
      pathAndQuery: '/v1/integrations/webhook-test',
      requestJson: { url: `http://relay.invalid/c/${token}` },
      json: { status: 'queued' },
    }), { carrierText: `POST /v1/integrations/webhook-test\n{"url":"http://relay.invalid/c/${token}"}` })],
    oobEvents: [{ id: 'sub-1', canaryId: 'c-1', token, targetOrigin: 'http://127.0.0.1:7777', delivered: true, stage: 'late', receivedAtMs: 30_000, latencyMs: 30_000 }],
  }
  const confirmed = verifyReceipt(receipt, transcript)
  assert.equal(confirmed.confirmed, true, confirmed.reason)

  const wrongToken: ReceiptTranscript = {
    ...transcript,
    entries: [entry('ex-inject', step({
      id: 'p1', arm: 'probe', method: 'POST', status: 202,
      pathAndQuery: '/v1/integrations/webhook-test',
      requestJson: { url: 'http://safe.invalid/' },
      json: { status: 'queued' },
    }), { carrierText: 'POST /v1/integrations/webhook-test\n{"url":"http://safe.invalid/"}' })],
  }
  assert.equal(verifyReceipt(receipt, wrongToken).confirmed, false)

  // A token seen only on the response plane (the carrier text is just the response echoed back)
  // is never a valid request-side carrier.
  const responseOnlyEcho: ReceiptTranscript = {
    ...transcript,
    entries: [entry('ex-inject', step({
      id: 'p1', arm: 'probe', method: 'POST', status: 202,
      pathAndQuery: '/v1/integrations/webhook-test',
      body: JSON.stringify({ url: `http://relay.invalid/c/${token}` }),
    }), { carrierText: `POST /v1/integrations/webhook-test\n{"url":"http://relay.invalid/c/${token}"}` })],
  }
  const echoVerdict = verifyReceipt(receipt, responseOnlyEcho)
  assert.equal(echoVerdict.confirmed, false)
  assert.ok(echoVerdict.reason.includes('response-only echoes are never valid carriers'), echoVerdict.reason)

  const notDelivered: ReceiptTranscript = {
    ...transcript,
    oobEvents: [{ ...transcript.oobEvents![0]!, delivered: false }],
  }
  assert.equal(verifyReceipt(receipt, notDelivered).confirmed, false)

  const wrongOrigin: ReceiptTranscript = {
    ...transcript,
    oobEvents: [{ ...transcript.oobEvents![0]!, targetOrigin: 'http://other.invalid' }],
  }
  assert.equal(verifyReceipt(receipt, wrongOrigin).confirmed, false)
})

test('M0 receipt: timing confirms only a stable >3x probe separation', () => {
  // H-15 / R3-16: >= 5 interleaved control/probe arms, one differing parameter, and a host-minted
  // timing challenge stamped on every arm and verified against the per-run nonce ledger.
  const origin = 'https://app.example.invalid'
  const runId = 'run-v7-proofreceipt-timing'
  const oracle = new HostMintedOracle()
  const challenge = oracle.mintTimingChallenge('sqli', 2_000, undefined, { runId, origin, method: 'GET', route: '/search', param: 'q' })
  const receiptFor = (count: number) => ({
    vulnClass: 'blind_sqli',
    target: { origin, method: 'GET', pathAndQuery: '/search?q=', param: 'q' },
    exchangeIds: Array.from({ length: count }, (_, i) => [`ctl${i}`, `prb${i}`]).flat(),
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta: 'The injected comparison adds a measurable delay.',
  })
  const make = (controlMs: number, probeMs: number, count = 5): ReceiptTranscript => ({
    runId,
    entries: Array.from({ length: count }, (_, i) => [
      entry(`ctl${i}`, step({ id: `c${i}`, arm: 'control', method: 'GET', status: 200, route: '/search', pathAndQuery: `/search?q=${encodeURIComponent(challenge.controlToken)}` }), {
        seq: i * 2, origin, durationMs: controlMs, hostTimingChallenge: oracle.stampTimingChallengeArm(challenge, 'control', { exchangeId: `ctl${i}` }),
      }),
      entry(`prb${i}`, step({ id: `p${i}`, arm: 'probe', method: 'GET', status: 200, route: '/search', pathAndQuery: `/search?q=${encodeURIComponent(challenge.delayToken)}` }), {
        seq: i * 2 + 1, origin, durationMs: probeMs, hostTimingChallenge: oracle.stampTimingChallengeArm(challenge, 'probe', { exchangeId: `prb${i}` }),
      }),
    ]).flat(),
  })
  const verify = (controlMs: number, probeMs: number, count = 5) =>
    verifyReceipt(receiptFor(count), make(controlMs, probeMs, count), { hostMintedOracle: oracle, runId })
  const separated = verify(40, 2_400)
  assert.equal(separated.confirmed, true, separated.reason)
  assert.equal(separated.rule, 'timing')
  assert.equal(verify(40, 500).confirmed, false)
  assert.equal(verify(1_500, 3_000).confirmed, false)
  // A single control/probe pair is never a stable separation, however large the gap.
  const singlePair = verify(40, 2_400, 1)
  assert.equal(singlePair.confirmed, false)
  assert.ok(singlePair.reason.includes('>= 5 control arms'), singlePair.reason)
})

test('M0 receipt: a static/unknown class never becomes runtime_confirmed', () => {
  const receipt = {
    vulnClass: 'static_ast_proof',
    target: { origin: 'https://app.example.invalid' },
    exchangeIds: [],
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta: 'A sink exists in source.',
  }
  const verdict = verifyReceipt(receipt, {})
  assert.equal(verdict.confirmed, false)
  assert.match(verdict.reason, /No confirmation rule/)
})

// R4-C-1: boolean differentials confirm only over host-minted baseline/true/false triangles. Each
// round mints a fresh pair bound to the run, target, and parameter; every arm carries its stamp.
const BOOLEAN_ORIGIN = 'https://app.example.invalid'
const BOOLEAN_RUN_ID = 'run-v7-proofreceipt-boolean'
const booleanOracle = new HostMintedOracle()
type BooleanBody = unknown | ((mintedValue: string) => unknown)
interface BooleanRound { baseline: BooleanBody; true: BooleanBody; false: BooleanBody; status?: { baseline?: number; true?: number; false?: number }; falseQuerySuffix?: string }

function booleanTriangles(rounds: readonly BooleanRound[]): { exchangeIds: string[]; transcript: ReceiptTranscript } {
  const entries: ReceiptTranscriptEntry[] = []
  const exchangeIds: string[] = []
  rounds.forEach((round, index) => {
    const pair = booleanOracle.mintBooleanPair('kovo', {
      style: 'single_quote',
      param: 'q',
      binding: { runId: BOOLEAN_RUN_ID, origin: BOOLEAN_ORIGIN, method: 'GET', route: '/search' },
    })
    const arms = [
      { id: `b${index + 1}`, minted: 'baseline', arm: 'control', body: round.baseline, status: round.status?.baseline ?? 200, suffix: '' },
      { id: `c${index + 1}`, minted: 'true', arm: 'control', body: round.true, status: round.status?.true ?? 200, suffix: '' },
      { id: `p${index + 1}`, minted: 'false', arm: 'probe', body: round.false, status: round.status?.false ?? 200, suffix: round.falseQuerySuffix ?? '' },
    ] as const
    for (const arm of arms) {
      const stamp = booleanOracle.stampBooleanPairArm(pair, arm.minted, { exchangeId: arm.id })
      const json = typeof arm.body === 'function' ? (arm.body as (value: string) => unknown)(stamp.mintedValue) : arm.body
      entries.push(entry(arm.id, step({
        id: arm.id, arm: arm.arm, method: 'GET', status: arm.status, route: '/search',
        pathAndQuery: `/search?q=${encodeURIComponent(stamp.mintedValue)}${arm.suffix}`, json,
      }), { origin: BOOLEAN_ORIGIN, hostBooleanPair: stamp, ...(arm.minted === 'baseline' ? { evidenceRole: 'benign_baseline' } : {}) }))
      exchangeIds.push(arm.id)
    }
  })
  return { exchangeIds, transcript: { runId: BOOLEAN_RUN_ID, entries } }
}

function verifyBoolean(rounds: readonly BooleanRound[], claimedDelta = 'The predicates diverge.') {
  const { exchangeIds, transcript } = booleanTriangles(rounds)
  const receipt = {
    vulnClass: 'sqli',
    target: { origin: BOOLEAN_ORIGIN, method: 'GET', pathAndQuery: '/search?q=kovo', param: 'q' },
    exchangeIds,
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta,
  }
  return verifyReceipt(receipt, transcript, { hostMintedOracle: booleanOracle, runId: BOOLEAN_RUN_ID })
}

test('M0 receipt: boolean differential confirms a stable paired structural change', () => {
  const rows = { rows: [{ id: 1 }, { id: 2 }], message: 'ok' }
  const empty = { rows: [], message: 'ok' }
  const confirmed = verifyBoolean(
    [{ baseline: rows, true: rows, false: empty }, { baseline: rows, true: rows, false: empty }],
    'The false predicate returns an empty result set while the true predicate returns rows.',
  )
  assert.equal(confirmed.confirmed, true, confirmed.reason)
  assert.equal(confirmed.rule, 'boolean')

  // Without a host runId the stamped pairs cannot be verified (zero wildcard fallback).
  const { exchangeIds, transcript } = booleanTriangles([{ baseline: rows, true: rows, false: empty }, { baseline: rows, true: rows, false: empty }])
  const noRunId = verifyReceipt({
    vulnClass: 'sqli',
    target: { origin: BOOLEAN_ORIGIN, method: 'GET', pathAndQuery: '/search?q=kovo', param: 'q' },
    exchangeIds, oobEventIds: [], browserTraceIds: [], claimedDelta: 'The predicates diverge.',
  }, { entries: transcript.entries }, { hostMintedOracle: booleanOracle })
  assert.equal(noRunId.confirmed, false)
  assert.ok(noRunId.reason.includes('requires a host runId'), noRunId.reason)

  assert.equal(receiptRuleFor('sqli').rule, 'boolean')
  assert.equal(receiptRuleFor('blind_sqli').rule, 'timing', 'the timing path stays on blind_sqli')
})

test('M0 receipt: boolean differential rejects one round, echo-only, nonce-only and 5xx', () => {
  const rows = { rows: [{ id: 1 }] }
  const empty = { rows: [] }

  const oneRound = verifyBoolean([{ baseline: rows, true: rows, false: empty }])
  assert.equal(oneRound.confirmed, false)
  assert.match(oneRound.reason, /two paired/i)

  // The false arm only reflects its own injected predicate back; nothing structural changed.
  const blank = { result: '' }
  const echoFalse = (minted: string) => ({ result: minted })
  const echoOnly = verifyBoolean([
    { baseline: blank, true: blank, false: echoFalse },
    { baseline: blank, true: blank, false: echoFalse },
  ])
  assert.equal(echoOnly.confirmed, false)
  assert.match(echoOnly.reason, /echoed|nonce/i)

  const stableNonce = { rows: [], nonce: 'abc12345' }
  const rotatedNonce = { rows: [], nonce: 'abcdef0123456789abcdef01' }
  const nonceOnly = verifyBoolean([
    { baseline: stableNonce, true: stableNonce, false: rotatedNonce },
    { baseline: stableNonce, true: stableNonce, false: rotatedNonce },
  ])
  assert.equal(nonceOnly.confirmed, false)
  assert.ok(nonceOnly.reason.includes('injected predicate echoed back (or a rotating nonce)'), nonceOnly.reason)

  // Error behaviour is never proof: a round whose arms all fail with 5xx is rejected as a server error.
  const serverError = verifyBoolean([
    { baseline: { error: 'boom' }, true: { error: 'boom' }, false: { error: 'bang' }, status: { baseline: 500, true: 500, false: 500 } },
    { baseline: rows, true: rows, false: empty },
  ])
  assert.equal(serverError.confirmed, false)
  assert.match(serverError.reason, /server error|5xx/i)

  // A 5xx on the false arm alone diverges from the 2xx true arm and is rejected before scoring.
  const falseArm5xx = verifyBoolean([
    { baseline: rows, true: rows, false: { error: 'boom' }, status: { false: 500 } },
    { baseline: rows, true: rows, false: empty },
  ])
  assert.equal(falseArm5xx.confirmed, false)
  assert.ok(falseArm5xx.reason.includes('HTTP status class'), falseArm5xx.reason)

  const shapeMismatch = verifyBoolean([
    { baseline: rows, true: rows, false: empty, falseQuerySuffix: '&extra=1' },
    { baseline: rows, true: rows, false: empty, falseQuerySuffix: '&extra=1' },
  ])
  assert.equal(shapeMismatch.confirmed, false)
  assert.match(shapeMismatch.reason, /request shape/i)
})

// ============================================================================
// Cut 2 — replay/retest adapter + promotion classifier
// ============================================================================

test('M0 receipt: mode env is off/shadow/strict, defaults to strict, and only NODE_ENV=test may relax it', () => {
  const env = (vars: Record<string, string | undefined>) => vars as NodeJS.ProcessEnv
  // Strict is the default and is always allowed, in any environment.
  for (const nodeEnv of [undefined, 'production', 'development', 'test']) {
    const base = nodeEnv ? { NODE_ENV: nodeEnv } : {}
    assert.equal(proofReceiptMode(env(base)), 'strict')
    assert.equal(proofReceiptMode(env({ ...base, KOVO_PROOF_RECEIPT: 'strict' })), 'strict')
    assert.equal(proofReceiptMode(env({ ...base, KOVO_PROOF_RECEIPT: '1' })), 'strict')
  }
  // Relaxed modes parse under NODE_ENV=test (parity tests only).
  const testEnv = { NODE_ENV: 'test' }
  assert.equal(proofReceiptMode(env({ ...testEnv, KOVO_PROOF_RECEIPT: '0' })), 'off')
  assert.equal(proofReceiptMode(env({ ...testEnv, KOVO_PROOF_RECEIPT: 'off' })), 'off')
  assert.equal(proofReceiptMode(env({ ...testEnv, KOVO_PROOF_RECEIPT: 'false' })), 'off')
  assert.equal(proofReceiptMode(env({ ...testEnv, KOVO_PROOF_RECEIPT: 'shadow' })), 'shadow')
  assert.equal(proofReceiptMode(env({ ...testEnv, KOVO_PROOF_RECEIPT: 'advisory' })), 'shadow')
  // Safety invariant: outside NODE_ENV=test, any request to relax strict receipt confirmation fails fast.
  for (const nodeEnv of [undefined, 'production', 'development']) {
    for (const raw of ['0', 'off', 'false', 'no', 'shadow', 'advisory']) {
      const vars = { ...(nodeEnv ? { NODE_ENV: nodeEnv } : {}), KOVO_PROOF_RECEIPT: raw }
      assert.throws(() => proofReceiptMode(env(vars)), /rejected outside NODE_ENV=test; strict receipt confirmation is mandatory/, `${raw} under NODE_ENV=${nodeEnv ?? '(unset)'}`)
    }
  }
})

test('M0 receipt: the floor adapter builds a receipt and strict mode can only downgrade', () => {
  const spec = {
    kind: 'http_chain',
    origin: 'https://app.example.invalid',
    title: 'Business logic owner reassignment',
    category: 'business-logic-race',
    cwe: 'CWE-840',
    impact: 'A caller reassigns the object owner.',
    expectedImpactEvents: ['invariant_violation'],
    steps: [
      { id: 'b1', role: 'control', request: { origin: 'https://app.example.invalid', method: 'GET', pathAndQuery: '/api/invoices/42' } },
      { id: 'p1', role: 'probe', request: { origin: 'https://app.example.invalid', method: 'PATCH', pathAndQuery: '/api/invoices/42', jsonBody: { owner_id: 'u2' } } },
      { id: 'a1', role: 'control', request: { origin: 'https://app.example.invalid', method: 'GET', pathAndQuery: '/api/invoices/42' } },
    ],
  } as unknown as DeclarativeReplaySpec
  const exchangeIds = ['ex-b1', 'ex-p1', 'ex-a1']
  const built = buildReplayReceipt({
    spec,
    evidencePayload: {
      evidenceClass: 'mass_assignment',
      impactGate: { required: true, satisfied: true },
      steps: {
        b1: { id: 'b1', role: 'control', exchangeId: 'ex-b1', status: 200, json: { owner_id: 'u1' }, actorRole: 'member' },
        p1: { id: 'p1', role: 'probe', exchangeId: 'ex-p1', status: 200, json: { owner_id: 'u2' }, actorRole: 'member' },
        a1: { id: 'a1', role: 'control', exchangeId: 'ex-a1', status: 200, json: { owner_id: 'u2' }, actorRole: 'member' },
      },
    },
    exchangeIds,
    exchanges: [],
  })
  assert.ok(built, 'adapter must produce a receipt for a persisted mutation')
  const verification = verifyReceipt(built.receipt, built.transcript)
  assert.equal(verification.confirmed, true, verification.reason)

  assert.equal(built.receipt.vulnClass, 'mass_assignment', 'evidence class wins over the declared label')

  // A class the verifier never gated (no impactGate) keeps its legacy evidence model.
  assert.equal(buildReplayReceipt({
    spec,
    evidencePayload: { steps: { b1: { id: 'b1', role: 'control', exchangeId: 'ex-b1', status: 200 } } },
    exchangeIds: ['ex-b1'],
    exchanges: [],
  }), null)

  const strict = applyReceiptGate({
    mode: 'strict',
    verdict: 'confirmed',
    outcome: { confirmed: true, controlPassed: true, observed: 'x', expected: 'y' },
    receipt: built.receipt,
    verification: { ...verification, confirmed: false, reason: 'transcript mismatch' },
  })
  assert.equal(strict.verdict, 'inconclusive')
  assert.equal(strict.outcome.confirmed, false)
  assert.ok(strict.check)

  const shadow = applyReceiptGate({
    mode: 'shadow',
    verdict: 'confirmed',
    outcome: { confirmed: true, controlPassed: true, observed: 'x', expected: 'y' },
    receipt: built.receipt,
    verification: { ...verification, confirmed: false, reason: 'transcript mismatch' },
  })
  assert.equal(shadow.verdict, 'confirmed')
  assert.equal(shadow.outcome.confirmed, true)
})

test('M0: canary purpose classifier only accepts probe-minted ssrf/xxe canaries', () => {
  assert.deepEqual(probeCanaryClass('engine:ssrf:url (http://127.0.0.1:7777)'), { vulnClass: 'ssrf', origin: 'http://127.0.0.1:7777', param: 'url' })
  assert.deepEqual(probeCanaryClass('ssrf:callback:dns (https://api.example)'), { vulnClass: 'ssrf', origin: 'https://api.example', param: 'callback' })
  assert.deepEqual(probeCanaryClass('xxe:general_entity (https://api.example)'), { vulnClass: 'xxe', origin: 'https://api.example', param: null })
  assert.equal(probeCanaryClass('jwt-jku (https://api.example)'), null)
  assert.equal(probeCanaryClass('template:openapi-31 (https://api.example)'), null)
  assert.equal(probeCanaryClass('engine:ssrf:url'), null)
})

// ============================================================================
// Cut 2 — real verify + patch retest carry the receipt
// ============================================================================

/**
 * Persisted floor-recipe record for a confirmed `persisted_mutation` execution: attribution-only
 * `http_chain` steps (the host-recorded exchanges), a fail-closed DSL assertion, and the
 * `{ recipeId, args }` envelope that owns verify/retest.
 */
function persistedMutationRecipeSpec(origin: string, args: PersistedMutationArgs, execution: FloorRecipeExecution): DeclarativeReplaySpec {
  const steps = (execution.result.transcript.entries ?? []).map((entry, index) => {
    const step = entry.step
    const persona = step.actor.handle && step.actor.handle !== 'anon' ? step.actor.handle : null
    return {
      id: `s${index + 1}`,
      role: step.arm,
      description: execution.result.steps[index]?.role ?? step.arm,
      request: {
        origin,
        method: step.method,
        pathAndQuery: step.pathAndQuery ?? step.route ?? '/',
        ...(persona ? { persona } : {}),
        ...(step.requestJson !== undefined ? { jsonBody: step.requestJson } : {}),
        ...(step.requestHeaders ? { headers: step.requestHeaders } : {}),
        followRedirects: false,
      },
    }
  })
  return {
    version: 1,
    origin,
    title: 'Persisted unauthorized state change',
    category: 'mass_assignment',
    cwe: 'CWE-915',
    severity: 'high',
    severityRationale: 'Deterministic differential evidence was reproduced by the Zero-LLM verifier.',
    impact: 'A caller changes a protected field and the change persists.',
    remediation: 'Allowlist writable fields server-side.',
    recheckInstructions: 'Replay the control and probe requests and compare the responses.',
    assertionsJq: '{ controlPassed: false, confirmed: false, observed: "typed floor recipe: verdict owned by the recipe envelope", expected: "Tier-1 primitive and ProofReceipt verdict" }',
    kind: 'http_chain',
    steps,
    recipe: { recipeId: 'persisted_mutation', args },
  } as unknown as DeclarativeReplaySpec
}

test('M0: legacy http_chain replay is retired; verifyReplaySpec and retestReplaySpec confirm through the persisted_mutation recipe receipt on a real replay', async (t) => {
  let state = { owner_id: 'u1', status: 'open' }
  const server = createServer((req, res) => {
    if (req.method === 'GET' && req.url === '/api/invoices/42') {
      res.setHeader('content-type', 'application/json')
      res.end(JSON.stringify(state))
      return
    }
    if (req.method === 'PATCH' && req.url === '/api/invoices/42') {
      let body = ''
      req.on('data', chunk => { body += chunk })
      req.on('end', () => {
        try { state = { ...state, ...JSON.parse(body) } } catch { /* ignore */ }
        res.setHeader('content-type', 'application/json')
        res.end(JSON.stringify(state))
      })
      return
    }
    res.statusCode = 404
    res.end('{}')
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const port = (server.address() as { port: number }).port
  t.after(async () => {
    server.closeAllConnections()
    await new Promise<void>(resolve => server.close(() => resolve()))
  })
  const origin = `http://127.0.0.1:${port}`
  const grant = makeLabGrant(origin, { tier: 3, isStateChangeApproved: () => true })
  const broker = new RequestBroker({ rejectUnauthorized: false })
  const backend = new LocalJqBackend()
  const signal = AbortSignal.timeout(20_000)
  const resetState = () => { state = { owner_id: 'u1', status: 'open' } }

  // The retired legacy jq `http_chain` VM fails closed: it never executes and never confirms.
  const legacySpec = {
    version: 1,
    kind: 'http_chain',
    origin,
    title: 'Business logic owner reassignment',
    category: 'business-logic-race',
    cwe: 'CWE-840',
    severity: 'high',
    severityRationale: 'An owner field moves outside the workflow rules.',
    impact: 'A caller reassigns the object owner and the change persists.',
    remediation: 'Bind owner changes to an authorized workflow transition.',
    recheckInstructions: 'Replay the before/write/after chain after the patch.',
    assertionsJq: '{ controlPassed: (.steps.p1.status == 200), confirmed: (.steps.a1.json.owner_id == "u2"), observed: ("owner=" + (.steps.a1.json.owner_id | tostring)), expected: "owner=u1" }',
    expectedImpactEvents: ['invariant_violation'],
    steps: [
      { id: 'b1', role: 'control', description: 'Read before', expectedStatus: 200, request: { origin, method: 'GET', pathAndQuery: '/api/invoices/42', followRedirects: false } },
      { id: 'p1', role: 'probe', description: 'Reassign owner', expectedStatus: 200, request: { origin, method: 'PATCH', pathAndQuery: '/api/invoices/42', jsonBody: { owner_id: 'u2' }, followRedirects: false } },
      { id: 'a1', role: 'control', description: 'Read after', expectedStatus: 200, request: { origin, method: 'GET', pathAndQuery: '/api/invoices/42', followRedirects: false } },
    ],
  } as unknown as DeclarativeReplaySpec
  const legacy = await verifyReplaySpec({ spec: legacySpec, broker, backend, grant, signal, envelopeTrust: 'host_persisted' })
  assert.equal(legacy.verdict, 'dismissed')
  assert.equal(legacy.outcome.confirmed, false)
  assert.equal(legacy.outcome.reason, RETIRED_LEGACY_SPEC_REASON)
  assert.equal(legacy.receipt, undefined, 'a retired legacy spec never carries a confirming receipt')
  assert.deepEqual(state, { owner_id: 'u1', status: 'open' }, 'the retired VM sends no requests')

  // The product path: the `persisted_mutation` floor recipe confirms, persists `{ recipeId, args }`
  // on the spec record, and verify/retest re-run it through a strict ProofReceipt.
  const args: PersistedMutationArgs = {
    origin,
    method: 'PATCH',
    pathAndQuery: '/api/invoices/42',
    vulnClass: 'mass_assignment',
    actor: { handle: 'anonymous', role: null },
    body: { owner_id: 'u2' },
  }
  const execution = await runFloorRecipe(floorRecipe('persisted_mutation', args), brokerFloorRecipeDeps({ broker, grant, signal, origin, runId: 'run-v7-proofreceipt-replay' }))
  assert.equal(execution.result.confirmed, true, execution.failure?.message ?? execution.result.verification.reason)
  const params = { spec: persistedMutationRecipeSpec(origin, args, execution), broker, backend, grant, signal, envelopeTrust: 'host_persisted' as const }

  resetState()
  const verified = await verifyReplaySpec(params)
  assert.equal(verified.verdict, 'confirmed', verified.outcome.reason ?? 'no reason')
  assert.equal(verified.verificationTier, 'runtime_confirmed')
  assert.ok(verified.receipt, 'a confirmed impact replay must carry a receipt')
  assert.equal(verified.receipt!.verification.confirmed, true, verified.receipt!.verification.reason)
  assert.equal(verified.receipt!.mode, 'strict')
  assert.equal(verified.receipt!.receipt.exchangeIds.length, 3)

  // A recipe-owned receipt is always strict: the legacy-DSL shadow override cannot relax it.
  const priorMode = process.env.KOVO_PROOF_RECEIPT
  process.env.KOVO_PROOF_RECEIPT = 'shadow'
  try {
    resetState()
    const shadow = await verifyReplaySpec(params)
    assert.equal(shadow.verdict, 'confirmed', shadow.outcome.reason ?? 'no reason')
    assert.equal(shadow.receipt?.mode, 'strict')
    assert.equal(shadow.receipt?.verification.confirmed, true)
  } finally {
    if (priorMode === undefined) delete process.env.KOVO_PROOF_RECEIPT
    else process.env.KOVO_PROOF_RECEIPT = priorMode
  }

  resetState()
  const retest = await retestReplaySpec(params)
  assert.equal(retest.verdict, 'reproduced', retest.replay.outcome.reason ?? 'no reason')
  assert.equal(retest.replay.receipt?.verification.confirmed, true)

  // H-5: the same envelope without host-persisted trust is default-denied, never confirmed.
  resetState()
  const untrusted = await verifyReplaySpec({ ...params, envelopeTrust: undefined })
  assert.notEqual(untrusted.verdict, 'confirmed')
  assert.equal(untrusted.outcome.confirmed, false)
})

// ============================================================================
// Cut 2 — pending_oob promotion becomes a runtime_confirmed finding
// ============================================================================

test('M0: a late pending_oob callback for an SSRF canary becomes a runtime_confirmed finding', async (t) => {
  const storage = makeStore(t)
  const origin = 'http://127.0.0.1:7777'
  const { runId } = await setupApprovedRun(storage, { seeds: [origin], environment: 'local-lab', tier: 2 })
  const run = storage.run(runId)
  storage.updateRun(runId, { status: 'running', phase: 'verification' })
  const asset = run.candidates[0]!
  const worker = storage.workerList(runId)[0]
    ?? storage.makeWorker(run, 'verification', asset, 'Async SSRF check', 'Promotion fixture')
  const canaryBroker = new CanaryBroker({ storage })
  const execution = new Execution(storage, { canaryBroker })
  t.after(() => execution.stop())

  const minted = canaryBroker.mintCanary(runId, 'engine:ssrf:url', origin, { storage, assignmentId: worker.id })
  canaryBroker.subscribe({
    runId,
    assignmentId: worker.id,
    canaryId: minted.id,
    token: minted.token,
    artifact: '',
    immediateMs: 0,
    windowMs: 120_000,
  })
  // R2-H-11 / H-20: the canary must ride the request plane. The engine's `url` probe carries it in
  // the query string, which the broker exchange records; the response body is never a carrier.
  const carrier = storage.recordExchange({
    runId,
    assignmentId: worker.id,
    scopeRevision: storage.run(runId).scopeRevision,
    origin,
    finalOrigin: origin,
    redirectOrigins: [],
    method: 'POST',
    pathAndQuery: `/v1/integrations/webhook-test?url=${encodeURIComponent(minted.httpUrl)}`,
    personaHandle: null,
    status: 202,
    mediaType: 'application/json',
    reqHeaders: { 'content-type': 'application/json' },
    respHeaders: { 'content-type': 'application/json' },
    body: JSON.stringify({ status: 'queued', note: 'queued for integration tester' }),
    durationMs: 7,
  })
  const recorded = canaryBroker.recordCallback({
    token: minted.token,
    callbackId: `cb-${randomUUID().slice(0, 8)}`,
    protocol: 'http',
    sourceIp: '127.0.0.1',
    method: 'GET',
    path: `/c/${minted.token}`,
    runId,
    assignmentId: worker.id,
    canaryId: minted.id,
  })
  assert.equal(recorded.accepted, true)

  // A second async class on the same asset (XXE) must coexist under the chain check key.
  const xxe = canaryBroker.mintCanary(runId, 'xxe:general_entity', origin, { storage, assignmentId: worker.id })
  canaryBroker.subscribe({ runId, assignmentId: worker.id, canaryId: xxe.id, token: xxe.token, artifact: '', immediateMs: 0, windowMs: 120_000 })
  const xxeCarrier = storage.recordExchange({
    runId,
    assignmentId: worker.id,
    scopeRevision: storage.run(runId).scopeRevision,
    origin,
    finalOrigin: origin,
    redirectOrigins: [],
    method: 'POST',
    pathAndQuery: '/v1/import/preview',
    personaHandle: null,
    status: 202,
    mediaType: 'application/xml',
    reqHeaders: { 'content-type': 'application/xml' },
    respHeaders: { 'content-type': 'application/json' },
    body: JSON.stringify({ status: 'queued' }),
    durationMs: 9,
  })
  // H-20: broker exchanges keep only the request path/headers, so an XML request body carrier
  // is indexed through the run-scoped request-side carrier map (as `kovo_verify` / `prove.oob` do).
  const { verifier } = execution as unknown as { verifier: Pick<ExecVerifier, 'recordOobCarrier'> }
  verifier.recordOobCarrier(runId, xxe.token, {
    exchangeId: xxeCarrier.id,
    origin,
    method: 'POST',
    pathAndQuery: '/v1/import/preview',
    status: 202,
    personaHandle: null,
    assignmentId: worker.id,
    reqHeaders: { 'content-type': 'application/xml' },
    respHeaders: { 'content-type': 'application/json' },
    requestBody: `<?xml version="1.0"?><!DOCTYPE root [<!ENTITY x SYSTEM "${xxe.httpUrl}">]><root>&x;</root>`,
    responseBody: JSON.stringify({ status: 'queued' }),
  })
  assert.equal(canaryBroker.recordCallback({
    token: xxe.token,
    callbackId: `cb-${randomUUID().slice(0, 8)}`,
    protocol: 'http',
    sourceIp: '127.0.0.1',
    method: 'GET',
    path: `/c/${xxe.token}`,
    runId,
    assignmentId: worker.id,
    canaryId: xxe.id,
  }).accepted, true)

  await execution.drainPendingOob(runId, { graceMs: 0, pollMs: 1, sleep: async () => {} })

  const rows = storage.db.select().from((await import('../src/server/storage/schema.ts')).findings).all()
    .filter(row => row.runId === runId)
  const ssrfRows = rows.filter(row => row.finding.cwe === 'CWE-918')
  const xxeRows = rows.filter(row => row.finding.cwe === 'CWE-611')
  assert.equal(ssrfRows.length, 1, 'exactly one receipt-confirmed SSRF finding')
  assert.equal(xxeRows.length, 1, 'the XXE promotion coexists with the SSRF finding')
  assert.equal(ssrfRows[0]!.finding.status, 'confirmed')
  assert.equal(ssrfRows[0]!.verificationTier, 'runtime_confirmed')
  assert.equal(ssrfRows[0]!.replaySpecId, null, 'a receipt-only finding keeps replay_spec_id null')
  assert.ok(ssrfRows[0]!.finding.exchangeIds?.includes(carrier.id))
  assert.match(ssrfRows[0]!.finding.verification ?? '', /ProofReceipt/)
  assert.ok(xxeRows[0]!.finding.exchangeIds?.includes(xxeCarrier.id))
})

test('M0: a promotion without a carrying exchange or for a non-probe canary never becomes a finding', async (t) => {
  const storage = makeStore(t)
  const origin = 'http://127.0.0.1:7778'
  const { runId } = await setupApprovedRun(storage, { seeds: [origin], environment: 'local-lab', tier: 2 })
  const run = storage.run(runId)
  storage.updateRun(runId, { status: 'running', phase: 'verification' })
  const asset = run.candidates[0]!
  const worker = storage.workerList(runId)[0]
    ?? storage.makeWorker(run, 'verification', asset, 'Async SSRF negative', 'Promotion fixture')
  const canaryBroker = new CanaryBroker({ storage })
  const execution = new Execution(storage, { canaryBroker })
  t.after(() => execution.stop())

  // 1. Probe canary whose callback is delivered, but no recorded request ever carried the URL.
  const uncarried = canaryBroker.mintCanary(runId, 'engine:ssrf:url', origin, { storage, assignmentId: worker.id })
  canaryBroker.subscribe({ runId, assignmentId: worker.id, canaryId: uncarried.id, token: uncarried.token, artifact: '', immediateMs: 0, windowMs: 60_000 })
  canaryBroker.recordCallback({ token: uncarried.token, callbackId: `cb-${randomUUID().slice(0, 8)}`, protocol: 'http', sourceIp: '127.0.0.1', method: 'GET', path: `/c/${uncarried.token}`, runId, assignmentId: worker.id, canaryId: uncarried.id })

  // 2. A JWT/JKU canary is not an async-injection proof even with a carrying exchange.
  const jku = canaryBroker.mintCanary(runId, 'jwt-jku', origin, { storage, assignmentId: worker.id })
  canaryBroker.subscribe({ runId, assignmentId: worker.id, canaryId: jku.id, token: jku.token, artifact: '', immediateMs: 0, windowMs: 60_000 })
  storage.recordExchange({
    runId,
    assignmentId: worker.id,
    scopeRevision: storage.run(runId).scopeRevision,
    origin,
    finalOrigin: origin,
    redirectOrigins: [],
    method: 'GET',
    pathAndQuery: `/jwks?u=${encodeURIComponent(jku.httpUrl)}`,
    personaHandle: null,
    status: 200,
    mediaType: 'application/json',
    reqHeaders: {},
    respHeaders: {},
    body: JSON.stringify({ keys: [] }),
    durationMs: 3,
  })
  canaryBroker.recordCallback({ token: jku.token, callbackId: `cb-${randomUUID().slice(0, 8)}`, protocol: 'http', sourceIp: '127.0.0.1', method: 'GET', path: `/c/${jku.token}`, runId, assignmentId: worker.id, canaryId: jku.id })

  await execution.drainPendingOob(runId, { graceMs: 0, pollMs: 1, sleep: async () => {} })

  const rows = storage.db.select().from((await import('../src/server/storage/schema.ts')).findings).all()
    .filter(row => row.runId === runId && row.finding.cwe === 'CWE-918')
  assert.equal(rows.length, 0)
})
