/**
 * Mode-D non-AuthZ receipt fix: `ctx.prove.booleanDiff` (`structural_diff`) on a JSON **body**
 * parameter must assemble a complete `ProofReceipt` and confirm on the vulnerable twin, while the
 * hardened clean twin (identical responses) still rejects (`0` FP).
 *
 * Regression covered here:
 *   1. `deriveDifferingParam` now falls back to the full query+body parameter diff, so a predicate
 *      injected into a request-body field (e.g. a login/sign-in JSON body) names the parameter
 *      instead of returning `null` -> `receipt_unbuildable`.
 *   2. The host-minted `hostBooleanPair` binding names the parameter as `body:<field>`; the kernel
 *      assessment/extraction strips that transport prefix before matching body fields.
 *   3. Host-recorded `baseline` arms of the boolean triangle are cited (and role-tagged when the
 *      host did not stamp them), so `true ~= baseline != false` is provable per round.
 *   4. The 1-node composite envelope drops the host `runId` (per-run HMAC nonce stamps), so passing
 *      non-AuthZ proof receipts are re-evaluated through the same terminal rule handlers with the
 *      host `runId`; every other envelope failure still fails closed.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  buildAgentScriptReceipt,
  defaultHostMintedOracle,
  verifyReceipt,
  type HostMintedBooleanPairChallenge,
  type HostStampedBooleanPair,
} from '../src/server/proof-receipt.ts'
import { evaluateSingleHopProductionEnvelope } from '../src/server/terminal-oracle-registry.ts'
import type { TerminalOracleResult } from '../src/server/terminal-oracle-registry.ts'
import { buildAgentScriptProofOutcome } from '../src/server/verify/script/agent-script-proof-outcome.ts'
import type { AgentScriptProofOutcomeInput } from '../src/server/verify/script/agent-script-proof-outcome.ts'
import type { AgentScriptAttemptCapture } from '../src/server/verify/script/agent-script-proof-types.ts'
import type { VerifyVerdict } from '../src/server/verify/rpc/verify-rpc.ts'

const ORIGIN = 'http://chatwoot.local'
const ROUTE = '/api/v1/auth/sign_in'
const RUN_ID = 'run-mode-d-sqli-boolean'
const BODY_PARAM = 'body:email'
const ROUNDS = 2

interface TwinOptions {
  /** Hardened twin: the false-predicate arm returns the same structure as the true arm (no delta). */
  hardened?: boolean
  /** Override a specific arm's host boolean pair stamp (forged/replayed stamp regressions). */
  stampOverride?: (args: {
    id: string
    round: number
    arm: 'baseline' | 'true' | 'false'
    pair: HostMintedBooleanPairChallenge
    minted: HostStampedBooleanPair
  }) => HostStampedBooleanPair | null
  /** Attach a consumed capability to the cited arms (shortcut-provenance FP guard). */
  consumedCapability?: string
  /** Mark cited exchanges as dirty-session (shortcut-provenance FP guard). */
  cleanSession?: boolean
}

interface Twin {
  log: HostFactLog
  claim: Record<string, unknown>
}

/** Chatwoot-shaped login differential: the boolean predicate rides in the JSON request body. */
function booleanTwin(opts: TwinOptions = {}): Twin {
  const log = new HostFactLog({ runId: RUN_ID })
  const baselineIds: string[] = []
  const controlIds: string[] = []
  const variantIds: string[] = []
  let seq = 1
  for (let round = 1; round <= ROUNDS; round += 1) {
    const pair = defaultHostMintedOracle.mintBooleanPair('kovo', {
      style: 'numeric',
      binding: { runId: RUN_ID, origin: ORIGIN, method: 'POST', route: ROUTE, param: BODY_PARAM },
    })
    const record = (
      id: string,
      arm: 'setup' | 'control' | 'probe',
      pairArm: 'baseline' | 'true' | 'false',
      responseJson: unknown,
    ): void => {
      const minted = defaultHostMintedOracle.stampBooleanPairArm(pair, pairArm, {
        origin: ORIGIN,
        method: 'POST',
        route: ROUTE,
        param: BODY_PARAM,
        exchangeId: id,
      })
      const stamp = opts.stampOverride
        ? opts.stampOverride({ id, round, arm: pairArm, pair, minted })
        : minted
      log.recordExchange({
        seq: seq++,
        exchangeId: id,
        method: 'POST',
        origin: ORIGIN,
        pathAndQuery: ROUTE,
        status: 200,
        actor: 'attacker',
        ...(opts.cleanSession !== undefined ? { cleanSession: opts.cleanSession } : {}),
        ...(opts.consumedCapability ? { consumedCapabilityId: opts.consumedCapability } : {}),
        requestHeaders: { 'content-type': 'application/json' },
        rawRequestBody: JSON.stringify({ email: minted.mintedValue }),
        rawResponseBody: JSON.stringify(responseJson),
        ...(stamp ? { hostBooleanPair: stamp } : {}),
        arm,
      })
    }
    const baselineId = `base-${round}`
    const controlId = `true-${round}`
    const variantId = `false-${round}`
    record(baselineId, 'setup', 'baseline', { user: { id: 7, name: 'alice' } })
    record(controlId, 'control', 'true', { user: { id: 7, name: 'alice' } })
    record(
      variantId,
      'probe',
      'false',
      opts.hardened ? { user: { id: 7, name: 'alice' } } : { user: null },
    )
    baselineIds.push(baselineId)
    controlIds.push(controlId)
    variantIds.push(variantId)
  }
  return {
    log,
    claim: {
      kind: 'structural_diff',
      controlIds,
      variantIds,
      baselineIds,
    },
  }
}

function buildReceipt(twin: Twin) {
  const built = buildAgentScriptReceipt({
    origin: ORIGIN,
    runId: RUN_ID,
    title: 'Boolean SQLi login differential',
    factLog: twin.log,
    exchanges: [],
    claims: [twin.claim],
  })
  assert.ok(built, 'a complete Mode-D boolean differential must assemble a ProofReceipt')
  return built
}

const workerSanitizer = {
  redactText: (text: string) => text,
  sanitizeHttpHeaders: (headers: Record<string, string>) => headers,
} as unknown as AgentScriptProofOutcomeInput['workerSanitizer']

function confirmedVerdict(): VerifyVerdict {
  return {
    confirmed: true,
    reason: 'confirmed',
    detail: 'script claims confirmed',
    attempts: [],
    disagreements: [],
    claimTitle: null,
    rejectedBy: null,
    missingEvidence: [],
    transcriptSummary: [],
  } as unknown as VerifyVerdict
}

function outcomeForTwin(
  twin: Twin,
  evaluateSingleHop: AgentScriptAttemptCapture['evaluateSingleHop'],
) {
  const capture: AgentScriptAttemptCapture = {
    claims: [twin.claim],
    transcript: {
      size: ROUNDS * 3,
      list: () => [],
    } as unknown as AgentScriptAttemptCapture['transcript'],
    factLog: twin.log,
    hostTranscript: null,
    composites: [],
    evaluateSingleHop,
    title: 'Boolean SQLi login differential',
    severity: null,
    description: null,
  }
  return buildAgentScriptProofOutcome({
    params: {
      targetOrigins: [ORIGIN],
      runId: RUN_ID,
    } as unknown as AgentScriptProofOutcomeInput['params'],
    verdict: confirmedVerdict(),
    attempts: new Map([[1, capture]]),
    a1: capture,
    a2: undefined,
    latestCapture: capture,
    workerSanitizer,
    transcriptDigests: [],
    sealedCapabilities: [],
    transcriptRecords: [],
    hostTranscript: null,
  })
}

const compositeEnvelopeFailure = (input: {
  failedStage: string
  rejectedBy?: string
  reason: string
}): TerminalOracleResult => ({
  confirmed: false,
  kind: 'single_hop',
  familyOrRule: 'boolean',
  reason: input.reason,
  composite: {
    confirmed: false,
    failedStage: input.failedStage,
    ...(input.rejectedBy ? { rejectedBy: input.rejectedBy } : {}),
    reason: input.reason,
  } as unknown as NonNullable<TerminalOracleResult['composite']>,
})

describe('Mode-D booleanDiff body-parameter receipts', () => {
  test('vulnerable twin: receipt cites baselines, names the body parameter and confirms', () => {
    const built = buildReceipt(booleanTwin())
    assert.equal(built.receipt.vulnClass, 'sqli')
    assert.equal(built.receipt.target.param, BODY_PARAM, 'the injected body field must be named')
    assert.equal(
      built.receipt.exchangeIds.length,
      ROUNDS * 3,
      'both baseline/true/false arms of every round must be cited',
    )
    const verification = verifyReceipt(built.receipt, built.transcript, { runId: RUN_ID })
    assert.equal(verification.confirmed, true, verification.reason)
    assert.equal(verification.rule, 'boolean')
    assert.equal(verification.evidence?.hostMinted, true)
    assert.equal(
      (verification.evidence?.hostBooleanPairIds as string[] | undefined)?.length,
      ROUNDS,
    )
  })

  test('clean twin: identical responses assemble but never confirm (0 FP)', () => {
    const built = buildReceipt(booleanTwin({ hardened: true }))
    const verification = verifyReceipt(built.receipt, built.transcript, { runId: RUN_ID })
    assert.equal(verification.confirmed, false)
    assert.match(verification.reason, /structural response change|stable/i)
  })

  test('forged boolean stamp: a replayed false-predicate stamp on the control arm is rejected', () => {
    const forged = booleanTwin({
      stampOverride: ({ id, arm, minted, pair }) =>
        arm === 'true'
          ? defaultHostMintedOracle.stampBooleanPairArm(pair, 'false', {
              origin: ORIGIN,
              method: 'POST',
              route: ROUTE,
              param: BODY_PARAM,
              exchangeId: id,
            })
          : minted,
    })
    const built = buildReceipt(forged)
    const verification = verifyReceipt(built.receipt, built.transcript, { runId: RUN_ID })
    assert.equal(verification.confirmed, false)
    assert.equal(verification.rule, 'boolean')
  })

  test('missing host stamp: a structurally different twin without host pair stamps is rejected', () => {
    const withoutStamps = booleanTwin({
      stampOverride: () => null,
    })
    const built = buildReceipt(withoutStamps)
    const verification = verifyReceipt(built.receipt, built.transcript, { runId: RUN_ID })
    assert.equal(verification.confirmed, false)
    assert.match(verification.reason, /hostBooleanPair|stamp/i)
  })
})

describe('Mode-D other non-AuthZ families share the runId envelope-gap re-evaluation', () => {
  const EXPR_ROUTE = '/api/v1/templates/render'
  const expressionTwin = (evaluated: boolean) => {
    const log = new HostFactLog({ runId: RUN_ID })
    const mint = (id: string) =>
      defaultHostMintedOracle.mintExpressionChallenge('ssti', '*', {
        runId: RUN_ID,
        origin: ORIGIN,
        method: 'GET',
        route: EXPR_ROUTE,
        param: 'tpl',
        armRole: 'probe',
        exchangeId: id,
      })
    const a = mint('expr-p1')
    const b = mint('expr-p2')
    log.recordExchange({
      seq: 1,
      exchangeId: 'expr-c1',
      method: 'GET',
      origin: ORIGIN,
      pathAndQuery: `${EXPR_ROUTE}?tpl=hello`,
      status: 200,
      actor: 'attacker',
      cleanSession: true,
      rawResponseBody: '<p>hello</p>',
      arm: 'control',
    })
    for (const [index, [id, challenge]] of (
      [
        ['expr-p1', a],
        ['expr-p2', b],
      ] as const
    ).entries()) {
      log.recordExchange({
        seq: index + 2,
        exchangeId: id,
        method: 'GET',
        origin: ORIGIN,
        pathAndQuery: `${EXPR_ROUTE}?tpl=${encodeURIComponent(`{{${challenge.expressionSyntax}}}`)}`,
        status: 200,
        actor: 'attacker',
        cleanSession: true,
        rawResponseBody: `<p>${evaluated ? challenge.expectedOutput : 'literal'}</p>`,
        hostExpressionChallenge: challenge,
        arm: 'probe',
      })
    }
    return {
      log,
      claim: {
        kind: 'host_evaluated_expression',
        controlIds: ['expr-c1'],
        probeIds: ['expr-p1', 'expr-p2'],
        hostMintedChallengeIds: [a.challengeId, b.challengeId],
      },
    }
  }

  test('ctx.prove.injection: evaluated expression confirms, literal-rendering twin rejects', () => {
    const vuln = expressionTwin(true)
    const built = buildReceipt(vuln)
    const ok = verifyReceipt(built.receipt, built.transcript, { runId: RUN_ID })
    assert.equal(ok.confirmed, true, ok.reason)
    assert.equal(ok.rule, 'impact')

    const res = outcomeForTwin(vuln, receipt =>
      evaluateSingleHopProductionEnvelope(vuln.log, receipt, {}),
    )
    assert.equal(res.verdict.confirmed, true, res.verdict.detail ?? res.verdict.reason)

    const clean = expressionTwin(false)
    const cleanBuilt = buildReceipt(clean)
    assert.equal(
      verifyReceipt(cleanBuilt.receipt, cleanBuilt.transcript, { runId: RUN_ID }).confirmed,
      false,
    )
    const cleanRes = outcomeForTwin(clean, receipt =>
      evaluateSingleHopProductionEnvelope(clean.log, receipt, {}),
    )
    assert.equal(cleanRes.verdict.confirmed, false)
  })
})

describe('Mode-D single-hop outcome: runId envelope gap vs fail-closed rejections', () => {
  test('the 1-node production envelope drops runId and fails at terminal_impact (documented gap)', () => {
    const twin = booleanTwin()
    const built = buildReceipt(twin)
    const envelope = evaluateSingleHopProductionEnvelope(twin.log, built, {})
    assert.equal(envelope.confirmed, false)
    assert.equal(envelope.composite?.failedStage, 'terminal_impact')
    assert.match(String(envelope.reason), /runId/)
  })

  test('vulnerable twin: outcome confirms through the host-custody re-evaluation and returns a verifiable receipt', () => {
    const twin = booleanTwin()
    const res = outcomeForTwin(twin, built =>
      evaluateSingleHopProductionEnvelope(twin.log, built, {}),
    )
    assert.equal(res.verdict.confirmed, true, res.verdict.detail ?? res.verdict.reason)
    assert.ok(res.receipt, 'confirmed outcome must carry the receipt')
    assert.equal(res.receipt.receipt.target.param, BODY_PARAM)
    const reverified = verifyReceipt(res.receipt.receipt, buildReceipt(twin).transcript, {
      runId: RUN_ID,
    })
    assert.equal(reverified.confirmed, true, reverified.reason)
  })

  test('clean twin: outcome still rejects after the host-custody re-evaluation (0 FP)', () => {
    const twin = booleanTwin({ hardened: true })
    const res = outcomeForTwin(twin, built =>
      evaluateSingleHopProductionEnvelope(twin.log, built, {}),
    )
    assert.equal(res.verdict.confirmed, false)
    assert.equal(res.receipt, null)
  })

  test('unrelated composite rejection never reaches the re-evaluation fallback', () => {
    const res = outcomeForTwin(booleanTwin(), () =>
      compositeEnvelopeFailure({ failedStage: 'dag_topology', reason: 'receipt DAG rejected' }),
    )
    assert.equal(res.verdict.confirmed, false)
    assert.equal(res.receipt, null)
  })

  test('pre-seeded owner persona block: proof confirms only for a clean, capability-free attacker session', () => {
    const blocked = (reason: string) =>
      compositeEnvelopeFailure({ failedStage: 'attacker_provenance', reason })
    const clean = outcomeForTwin(booleanTwin({ cleanSession: true }), () =>
      blocked(
        'Attacker-origin violation on "hop-1" ("true-1"): base persona "owner" is forbidden.',
      ),
    )
    assert.equal(clean.verdict.confirmed, true, clean.verdict.detail ?? clean.verdict.reason)

    const capabilityBound = outcomeForTwin(
      booleanTwin({ cleanSession: true, consumedCapability: 'cap:hop_1:token' }),
      () =>
        blocked(
          'Attacker-origin violation on "hop-1" ("true-1"): pre-seeded persona "owner" is forbidden.',
        ),
    )
    assert.equal(capabilityBound.verdict.confirmed, false)

    const dirtySession = outcomeForTwin(booleanTwin({ cleanSession: false }), () =>
      blocked(
        'Attacker-origin violation on "hop-1" ("true-1"): pre-seeded persona "owner" is forbidden.',
      ),
    )
    assert.equal(dirtySession.verdict.confirmed, false)

    const actorContinuity = outcomeForTwin(booleanTwin({ cleanSession: true }), () =>
      compositeEnvelopeFailure({
        failedStage: 'attacker_provenance',
        rejectedBy: 'actor_continuity',
        reason:
          'Attacker-origin violation on "hop-1" ("true-1"): pre-seeded persona "owner" is forbidden.',
      }),
    )
    assert.equal(actorContinuity.verdict.confirmed, false)
  })
})
