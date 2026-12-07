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
 *   4. The authoritative 1-node production envelope binds the host-owned fact-log `runId` (per-run
 *      HMAC nonce stamps) into its embedded terminal rule handlers, so non-AuthZ proofs confirm through
 *      the envelope itself. There is no outcome-layer re-evaluation: every envelope stage
 *      (attacker_provenance, replay_mode, terminal_impact contract vetoes) stays fail-closed.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import {
  resolveDeferredDiffArms,
  verifyFreshCleanReplay,
} from '../src/server/kernel/receipts/composite-clean-replay.ts'
import type { CleanReplayScope } from '../src/server/kernel/receipts/composite-clean-replay.ts'
import type { HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  buildAgentScriptReceipt,
  buildProofReceipt,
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
import {
  verifyBooleanTriangleBinding,
  type BooleanDifferentialArm,
} from '../src/server/proof-kernel/boolean-differential.ts'
import {
  jsonParamHits,
  maskJsonLeaf,
  parseIndexedJsonPath,
} from '../src/server/proof-kernel/json-leaf-path.ts'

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
  /** Mark cited exchanges as dirty-session (shortcut-provenance FP guard). */
  cleanSession?: boolean
  /** Persona recorded on every arm (default `attacker`). */
  actor?: string
  /** False-predicate arm returns a bare token-sized stub (terminal contract `isStub` veto shape). */
  tokenStubFalseArm?: boolean
  /** Host fact-log runId (default RUN_ID; `null` = log without a runId). */
  logRunId?: string | null
  /** Recorded rounds (default ROUNDS). */
  rounds?: number
  /** Production shape: ONE host pair challenge minted per `booleanDiff` call and shared by all its rounds. */
  sharedPair?: boolean
  /** Rounds (1-based) whose false arm reproduces the true arm (no delta in that round). */
  hardenedRounds?: readonly number[]
  /** Rounds (1-based) the worker claim cites (default: all). */
  citedRounds?: readonly number[]
}

/** Realistic false-predicate login response: no user, plus a human-facing error message. */
const FALSE_ARM_BODY = { user: null, errors: ['Invalid login credentials. Please try again.'] }

interface Twin {
  log: HostFactLog
  claim: Record<string, unknown>
}

/** Chatwoot-shaped login differential: the boolean predicate rides in the JSON request body. */
function booleanTwin(opts: TwinOptions = {}): Twin {
  const logRunId = opts.logRunId === undefined ? RUN_ID : opts.logRunId
  const log = new HostFactLog(logRunId ? { runId: logRunId } : {})
  const baselineIds: string[] = []
  const controlIds: string[] = []
  const variantIds: string[] = []
  let seq = 1
  const mintPair = () =>
    defaultHostMintedOracle.mintBooleanPair('kovo', {
      style: 'numeric',
      binding: { runId: RUN_ID, origin: ORIGIN, method: 'POST', route: ROUTE, param: BODY_PARAM },
    })
  const shared = opts.sharedPair ? mintPair() : null
  for (let round = 1; round <= (opts.rounds ?? ROUNDS); round += 1) {
    const pair = shared ?? mintPair()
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
        actor: opts.actor ?? 'attacker',
        ...(opts.cleanSession !== undefined ? { cleanSession: opts.cleanSession } : {}),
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
      opts.hardened || opts.hardenedRounds?.includes(round)
        ? { user: { id: 7, name: 'alice' } }
        : opts.tokenStubFalseArm
          ? { user: null }
          : FALSE_ARM_BODY,
    )
    if (opts.citedRounds && !opts.citedRounds.includes(round)) continue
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
    assert.equal(
      buildAgentScriptReceipt({
        origin: ORIGIN,
        runId: RUN_ID,
        title: 'Boolean SQLi login differential',
        factLog: forged.log,
        exchanges: [],
        claims: [forged.claim],
      }),
      null,
      'inconsistent host pair stamps never assemble host-derived boolean arms',
    )
    // Kernel: an honest receipt replayed against the forged-stamp transcript still rejects.
    const honest = buildReceipt(booleanTwin())
    const forgedTranscript = forged.log.toReceiptTranscript({ armOverrides: honest.armOverrides })
    const verification = verifyReceipt(honest.receipt, forgedTranscript, { runId: RUN_ID })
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

describe('Mode-D other non-AuthZ families confirm only through the authoritative envelope', () => {
  const EXPR_ROUTE = '/api/v1/templates/render'
  const expressionTwin = (evaluated: boolean, tokenSizedBody = false) => {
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
        rawResponseBody: tokenSizedBody
          ? `<p>${evaluated ? challenge.expectedOutput : 'literal'}</p>`
          : `<p>Rendered preview: ${evaluated ? challenge.expectedOutput : 'literal'}</p>`,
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

  test('terminal contract veto: a token-sized evaluated body passes the rule handler but the envelope rejects', () => {
    const stub = expressionTwin(true, true)
    const built = buildReceipt(stub)
    assert.equal(verifyReceipt(built.receipt, built.transcript, { runId: RUN_ID }).confirmed, true)
    const envelope = evaluateSingleHopProductionEnvelope(stub.log, built, {})
    assert.equal(envelope.confirmed, false)
    assert.equal(envelope.composite?.failedStage, 'terminal_impact')
    const res = outcomeForTwin(stub, receipt =>
      evaluateSingleHopProductionEnvelope(stub.log, receipt, {}),
    )
    assert.equal(res.verdict.confirmed, false)
    assert.equal(res.receipt, null)
  })
})

describe('Mode-D single-hop outcome: one authoritative envelope, every stage fail-closed', () => {
  test('the 1-node production envelope binds the host fact-log runId and confirms the vulnerable twin', () => {
    const twin = booleanTwin()
    const built = buildReceipt(twin)
    const envelope = evaluateSingleHopProductionEnvelope(twin.log, built, {})
    assert.equal(envelope.confirmed, true, envelope.reason)
    assert.equal(envelope.singleHop?.rule, 'boolean')
  })

  test('nonce-bound proofs fail closed when the host fact log carries no runId', () => {
    const twin = booleanTwin({ logRunId: null })
    const built = buildAgentScriptReceipt({
      origin: ORIGIN,
      runId: RUN_ID,
      title: 'Boolean SQLi login differential',
      factLog: twin.log,
      exchanges: [],
      claims: [twin.claim],
    })
    if (built) {
      assert.equal(evaluateSingleHopProductionEnvelope(twin.log, built, {}).confirmed, false)
    }
    const res = outcomeForTwin(twin, receipt =>
      evaluateSingleHopProductionEnvelope(twin.log, receipt, {}),
    )
    assert.equal(res.verdict.confirmed, false)
  })

  test('vulnerable twin: outcome confirms through the envelope and returns a verifiable receipt', () => {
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

  test('clean twin: outcome rejects through the envelope (0 FP)', () => {
    const twin = booleanTwin({ hardened: true })
    const res = outcomeForTwin(twin, built =>
      evaluateSingleHopProductionEnvelope(twin.log, built, {}),
    )
    assert.equal(res.verdict.confirmed, false)
    assert.equal(res.receipt, null)
  })

  test('terminal contract veto: a stub-only false arm passes the boolean rule but the outcome rejects', () => {
    const twin = booleanTwin({ tokenStubFalseArm: true })
    const built = buildReceipt(twin)
    assert.equal(verifyReceipt(built.receipt, built.transcript, { runId: RUN_ID }).confirmed, true)
    const envelope = evaluateSingleHopProductionEnvelope(twin.log, built, {})
    assert.equal(envelope.confirmed, false)
    assert.equal(envelope.composite?.failedStage, 'terminal_impact')
    const res = outcomeForTwin(twin, receipt =>
      evaluateSingleHopProductionEnvelope(twin.log, receipt, {}),
    )
    assert.equal(res.verdict.confirmed, false)
    assert.equal(res.receipt, null)
  })

  test('no outcome-layer fallback: any envelope rejection of a passing proof stays rejected', () => {
    for (const failure of [
      { failedStage: 'dag_topology', reason: 'receipt DAG rejected' },
      {
        failedStage: 'replay_mode',
        reason: 'Clean host replay rejected a dirty-session exchange.',
      },
      { failedStage: 'terminal_impact', reason: 'terminal hop is a host capability operation' },
      {
        failedStage: 'attacker_provenance',
        reason:
          'Attacker-origin violation on "hop-1" ("true-1"): pre-seeded persona "owner" is forbidden.',
      },
    ]) {
      const res = outcomeForTwin(booleanTwin({ cleanSession: true }), () =>
        compositeEnvelopeFailure(failure),
      )
      assert.equal(res.verdict.confirmed, false, failure.failedStage)
      assert.equal(res.receipt, null, failure.failedStage)
    }
  })

  test('forbidden shortcut persona: the envelope rejects at attacker_provenance even for a clean session', () => {
    const policy = {
      compositeOptions: { attackerPersonas: ['attacker'], forbiddenShortcutPersonas: ['owner'] },
    }
    const allowed = booleanTwin({ cleanSession: true })
    const allowedRes = outcomeForTwin(allowed, built =>
      evaluateSingleHopProductionEnvelope(allowed.log, built, policy),
    )
    assert.equal(
      allowedRes.verdict.confirmed,
      true,
      allowedRes.verdict.detail ?? allowedRes.verdict.reason,
    )

    const owner = booleanTwin({ cleanSession: true, actor: 'owner' })
    const envelope = evaluateSingleHopProductionEnvelope(owner.log, buildReceipt(owner), policy)
    assert.equal(envelope.confirmed, false)
    assert.equal(envelope.composite?.failedStage, 'attacker_provenance')
    const ownerRes = outcomeForTwin(owner, built =>
      evaluateSingleHopProductionEnvelope(owner.log, built, policy),
    )
    assert.equal(ownerRes.verdict.confirmed, false)
    assert.equal(ownerRes.receipt, null)
  })
})

describe('C-7: a boolean differential reproduces across ALL host-recorded rounds of its pair challenge', () => {
  const verify = (built: ReturnType<typeof buildReceipt>) =>
    verifyReceipt(built.receipt, built.transcript, { runId: RUN_ID })

  test('vulnerable shape: citing 2 of 3 rounds of one host challenge assembles all 3 and confirms', () => {
    const built = buildReceipt(booleanTwin({ sharedPair: true, rounds: 3, citedRounds: [1, 2] }))
    assert.equal(
      built.receipt.exchangeIds.length,
      9,
      'the host supplies every round of the cited challenge',
    )
    const verification = verify(built)
    assert.equal(verification.confirmed, true, verification.reason)
    assert.equal(verification.rule, 'boolean')
  })

  test('bypass shape: cherry-picking the 2 differing rounds and omitting a non-differing round rejects', () => {
    const twin = booleanTwin({
      sharedPair: true,
      rounds: 3,
      hardenedRounds: [3],
      citedRounds: [1, 2],
    })
    const built = buildReceipt(twin)
    assert.ok(
      built.receipt.exchangeIds.includes('false-3'),
      'the omitted round is host-cited, not worker-dropped',
    )
    const verification = verify(built)
    assert.equal(verification.confirmed, false)
    assert.equal(verification.rule, 'boolean')
    const outcome = outcomeForTwin(twin, receipt =>
      evaluateSingleHopProductionEnvelope(twin.log, receipt, {}),
    )
    assert.equal(
      outcome.verdict.confirmed,
      false,
      'the production single-hop outcome never confirms a cherry-picked subset',
    )
    // Control: the same worker citation on a fully differing challenge confirms through the production outcome.
    const vuln = booleanTwin({ sharedPair: true, rounds: 3, citedRounds: [1, 2] })
    const vulnOutcome = outcomeForTwin(vuln, receipt =>
      evaluateSingleHopProductionEnvelope(vuln.log, receipt, {}),
    )
    assert.equal(
      vulnOutcome.verdict.confirmed,
      true,
      vulnOutcome.verdict.detail ?? vulnOutcome.verdict.reason,
    )
  })

  test('kernel primitive: a receipt citing a subset of a cited challenge rounds rejects at verifyReceipt', () => {
    const twin = booleanTwin({ sharedPair: true, rounds: 3, hardenedRounds: [3] })
    const built = buildReceipt(twin)
    const subset = built.receipt.exchangeIds.filter(id => !id.endsWith('-3'))
    const verification = verifyReceipt(
      { ...built.receipt, exchangeIds: subset },
      built.transcript,
      { runId: RUN_ID },
    )
    assert.equal(verification.confirmed, false)
    assert.match(verification.reason, /omits host round .*-3/)
    // The same subset on a fully differing challenge also rejects: completeness is structural, not outcome-based.
    const vulnerable = buildReceipt(booleanTwin({ sharedPair: true, rounds: 3 }))
    const partial = vulnerable.receipt.exchangeIds.filter(id => !id.endsWith('-3'))
    const partialVerdict = verifyReceipt(
      { ...vulnerable.receipt, exchangeIds: partial },
      vulnerable.transcript,
      { runId: RUN_ID },
    )
    assert.equal(partialVerdict.confirmed, false)
    assert.match(partialVerdict.reason, /omits host round/)
  })

  test('a status-only receipt citing a subset of a cited challenge rounds rejects at the shared guard', () => {
    const twin = booleanTwin({ sharedPair: true, rounds: 3 })
    const built = buildReceipt(twin)
    const subset = built.receipt.exchangeIds.filter(id => !id.endsWith('-3'))
    const verification = verifyReceipt(
      { ...built.receipt, vulnClass: 'sqli_status', exchangeIds: subset },
      built.transcript,
      { runId: RUN_ID },
    )
    assert.equal(verification.confirmed, false)
    assert.equal(verification.rule, 'status_differential')
    assert.match(verification.reason, /omits host round/)
  })

  test('a worker claim mixing an unstamped arm into a host challenge never assembles', () => {
    const twin = booleanTwin({ sharedPair: true, rounds: 3 })
    twin.log.recordExchange({
      seq: 100,
      exchangeId: 'unstamped-true',
      method: 'POST',
      origin: ORIGIN,
      pathAndQuery: ROUTE,
      status: 200,
      actor: 'attacker',
      requestHeaders: { 'content-type': 'application/json' },
      rawRequestBody: JSON.stringify({ email: 'kovo' }),
      rawResponseBody: JSON.stringify({ user: { id: 7, name: 'alice' } }),
      arm: 'control',
    })
    const claim = {
      ...twin.claim,
      controlIds: [...(twin.claim.controlIds as string[]), 'unstamped-true'],
    }
    const built = buildAgentScriptReceipt({
      origin: ORIGIN,
      runId: RUN_ID,
      title: 'Boolean SQLi login differential',
      factLog: twin.log,
      exchanges: [],
      claims: [claim],
    })
    assert.equal(built, null)
  })
})

describe('fresh_clean_replay: host-stamped single-hop differential POST arms', () => {
  const FILTER_ROUTE = '/api/v1/accounts/1/contacts/filter'
  const SHORTCUT_POLICY = {
    compositeOptions: { attackerPersonas: ['attacker'], forbiddenShortcutPersonas: ['owner'] },
  }

  /** POST timing differential: 5 interleaved host-stamped control/probe arms on one (dirty) session. */
  const timingTwin = (opts: { cleanSession?: boolean; separated?: boolean } = {}) => {
    const log = new HostFactLog({ runId: RUN_ID })
    const bind = { origin: ORIGIN, method: 'POST', route: FILTER_ROUTE, param: 'body:q' }
    const challenge = defaultHostMintedOracle.mintTimingChallenge('sqli', 2_000, undefined, {
      runId: RUN_ID,
      ...bind,
    })
    const ids: string[] = []
    for (let i = 0; i < 5; i += 1) {
      for (const arm of ['control', 'probe'] as const) {
        const id = `${arm === 'control' ? 'tc' : 'tp'}${i}`
        log.recordExchange({
          seq: ids.length + 1,
          exchangeId: id,
          method: 'POST',
          origin: ORIGIN,
          pathAndQuery: FILTER_ROUTE,
          status: 200,
          actor: 'attacker',
          ...(opts.cleanSession !== undefined ? { cleanSession: opts.cleanSession } : {}),
          requestHeaders: { 'content-type': 'application/json' },
          rawRequestBody: JSON.stringify({
            q: arm === 'control' ? challenge.controlToken : challenge.delayToken,
            page: 1,
          }),
          rawResponseBody: JSON.stringify({
            payload: [{ id: 1, name: 'contact' }],
            meta: { count: 1 },
          }),
          durationMs: arm === 'probe' && opts.separated !== false ? 2_100 + i : 35 + i,
          hostTimingChallenge: defaultHostMintedOracle.stampTimingChallengeArm(challenge, arm, {
            ...bind,
            exchangeId: id,
          }),
          arm,
        })
        ids.push(id)
      }
    }
    const receipt = buildProofReceipt({
      vulnClass: 'timing',
      target: { origin: ORIGIN, method: 'POST', pathAndQuery: FILTER_ROUTE, param: 'body:q' },
      exchangeIds: ids,
      claimedDelta: 'Host-minted timing delay separation on the filter body parameter.',
    })
    return { log, receipt }
  }

  test('positive: dirty-session POST boolean arms with host pair stamps confirm through the envelope', () => {
    const twin = booleanTwin({ cleanSession: false })
    const envelope = evaluateSingleHopProductionEnvelope(
      twin.log,
      buildReceipt(twin),
      SHORTCUT_POLICY,
    )
    assert.equal(envelope.confirmed, true, envelope.reason)
    assert.equal(envelope.singleHop?.rule, 'boolean')
    const res = outcomeForTwin(twin, built =>
      evaluateSingleHopProductionEnvelope(twin.log, built, SHORTCUT_POLICY),
    )
    assert.equal(res.verdict.confirmed, true, res.verdict.detail ?? res.verdict.reason)
  })

  test('clean twin: dirty-session POST boolean arms with identical responses still reject (0 FP)', () => {
    const twin = booleanTwin({ cleanSession: false, hardened: true })
    const envelope = evaluateSingleHopProductionEnvelope(twin.log, buildReceipt(twin), {})
    assert.equal(envelope.confirmed, false)
  })

  test('positive: dirty-session POST timing arms with host timing stamps confirm; flat latency rejects', () => {
    const vuln = timingTwin({ cleanSession: false })
    const envelope = evaluateSingleHopProductionEnvelope(
      vuln.log,
      { receipt: vuln.receipt },
      SHORTCUT_POLICY,
    )
    assert.equal(envelope.confirmed, true, envelope.reason)
    assert.equal(envelope.singleHop?.rule, 'timing')
    const flat = timingTwin({ cleanSession: false, separated: false })
    const flatEnv = evaluateSingleHopProductionEnvelope(flat.log, { receipt: flat.receipt }, {})
    assert.equal(flatEnv.confirmed, false)
    assert.equal(flatEnv.composite?.failedStage, 'terminal_impact')
  })

  test('negative: an unstamped dirty-session exchange cited beside stamped arms rejects at replay_mode', () => {
    const twin = booleanTwin({ cleanSession: false })
    twin.log.recordExchange({
      seq: 0,
      exchangeId: 'dirty-unstamped',
      method: 'POST',
      origin: ORIGIN,
      pathAndQuery: ROUTE,
      status: 200,
      actor: 'attacker',
      cleanSession: false,
      requestHeaders: { 'content-type': 'application/json' },
      rawRequestBody: JSON.stringify({ email: 'kovo' }),
      rawResponseBody: JSON.stringify({ user: { id: 7, name: 'alice' } }),
      arm: 'probe',
    })
    const built = buildReceipt(twin)
    const cited = {
      ...built,
      receipt: { ...built.receipt, exchangeIds: ['dirty-unstamped', ...built.receipt.exchangeIds] },
    }
    const envelope = evaluateSingleHopProductionEnvelope(twin.log, cited, {})
    assert.equal(envelope.confirmed, false)
    assert.equal(envelope.composite?.failedStage, 'replay_mode')
    assert.match(envelope.reason, /"dirty-unstamped" marked cleanSession=false/)
  })

  test('negative: AuthZ-class receipts over stamped dirty-session arms reject at replay_mode', () => {
    const twin = booleanTwin({ cleanSession: false })
    const built = buildReceipt(twin)
    for (const vulnClass of ['idor', 'bola', 'bfla', 'privilege_escalation']) {
      const relabeled = { ...built, receipt: { ...built.receipt, vulnClass } }
      const envelope = evaluateSingleHopProductionEnvelope(twin.log, relabeled, {})
      assert.equal(envelope.confirmed, false, vulnClass)
      assert.equal(envelope.composite?.failedStage, 'replay_mode', vulnClass)
    }
  })

  test('negative: a forbidden privileged persona on stamped dirty-session arms rejects at attacker_provenance', () => {
    const owner = booleanTwin({ cleanSession: false, actor: 'owner' })
    const envelope = evaluateSingleHopProductionEnvelope(
      owner.log,
      buildReceipt(owner),
      SHORTCUT_POLICY,
    )
    assert.equal(envelope.confirmed, false)
    assert.equal(envelope.composite?.failedStage, 'attacker_provenance')
  })

  test('R3-05: dirty-session POST arms whose rounds drift (state persisted by earlier arms) never release the deferral', () => {
    const drift = booleanTwin({ cleanSession: false, hardenedRounds: [2] })
    const envelope = evaluateSingleHopProductionEnvelope(
      drift.log,
      buildReceipt(drift),
      SHORTCUT_POLICY,
    )
    assert.equal(envelope.confirmed, false)
    assert.notEqual(envelope.composite?.failedStage, undefined)
  })

  test('R3-05: a cited dirty arm stamped by a different (unverified) pair challenge never rides a confirmed one', () => {
    const twin = booleanTwin({ cleanSession: false })
    const other = defaultHostMintedOracle.mintBooleanPair('kovo', {
      style: 'numeric',
      binding: { runId: RUN_ID, origin: ORIGIN, method: 'POST', route: ROUTE, param: BODY_PARAM },
    })
    const minted = defaultHostMintedOracle.stampBooleanPairArm(other, 'false', {
      origin: ORIGIN,
      method: 'POST',
      route: ROUTE,
      param: BODY_PARAM,
      exchangeId: 'foreign-pair-arm',
    })
    twin.log.recordExchange({
      seq: 0,
      exchangeId: 'foreign-pair-arm',
      method: 'POST',
      origin: ORIGIN,
      pathAndQuery: ROUTE,
      status: 200,
      actor: 'attacker',
      cleanSession: false,
      requestHeaders: { 'content-type': 'application/json' },
      rawRequestBody: JSON.stringify({ email: minted.mintedValue }),
      rawResponseBody: JSON.stringify({ user: { id: 7, name: 'alice' } }),
      hostBooleanPair: minted,
      arm: 'probe',
    })
    const built = buildReceipt(twin)
    const cited = {
      ...built,
      receipt: {
        ...built.receipt,
        exchangeIds: ['foreign-pair-arm', ...built.receipt.exchangeIds],
      },
    }
    const envelope = evaluateSingleHopProductionEnvelope(twin.log, cited, SHORTCUT_POLICY)
    assert.equal(envelope.confirmed, false)
  })

  describe('gate primitive: deferral is scoped to 1-hop, 0-edge, non-AuthZ stamped differential rules', () => {
    const pairStamp = { challengeId: 'pair-a' } as HostTranscriptEntry['hostBooleanPair']
    const entry = (id: string, stamped: boolean): HostTranscriptEntry =>
      ({
        exchangeId: id,
        cleanSession: false,
        ...(stamped ? { hostBooleanPair: pairStamp } : {}),
        step: { id, method: 'POST', route: ROUTE, pathAndQuery: ROUTE, status: 200, arm: 'probe' },
      }) as unknown as HostTranscriptEntry
    const scope = (over: Partial<CleanReplayScope> = {}, stamped = true): CleanReplayScope => {
      const e = entry('p1', stamped)
      return {
        r: { hops: [{}], causalEdges: [] },
        cls: 'sqli',
        isCross: false,
        isPrivEsc: false,
        opt: {},
        execItems: [{ id: 'p1', e }],
        exOf: id => (id === 'p1' ? e : undefined),
        ...over,
      }
    }
    const confirmedBoolean = {
      confirmed: true,
      vulnClass: 'sqli',
      rule: 'boolean' as const,
      reason: 'ok',
      observed: '',
      expected: '',
      evidence: { hostBooleanPairIds: ['pair-a'] },
    }

    test('a stamped dirty arm in the eligible scope defers and resolves only against the verified challenge', () => {
      const s = scope()
      const gate = verifyFreshCleanReplay(s)
      assert.equal(gate.ok, true)
      assert.equal(resolveDeferredDiffArms(gate, s, confirmedBoolean), null)
      for (const tv of [
        undefined,
        { ...confirmedBoolean, confirmed: false },
        { ...confirmedBoolean, rule: 'impact' as const },
        { ...confirmedBoolean, rule: 'timing' as const, evidence: { challengeId: 'pair-a' } },
        { ...confirmedBoolean, evidence: { hostBooleanPairIds: ['pair-other'] } },
        { ...confirmedBoolean, evidence: {} },
      ]) {
        assert.match(resolveDeferredDiffArms(gate, s, tv) ?? '', /marked cleanSession=false/)
      }
    })

    test('multi-hop, causal-edge, cross-tenant, priv-esc, AuthZ-class or unstamped scopes never defer', () => {
      for (const over of [
        { r: { hops: [{}, {}], causalEdges: [] } },
        { r: { hops: [{}], causalEdges: [{}] } },
        { isCross: true },
        { isPrivEsc: true },
        { cls: 'idor' },
        { cls: 'bfla' },
        { cls: 'sqli_error' },
      ] satisfies Partial<CleanReplayScope>[]) {
        const gate = verifyFreshCleanReplay(scope(over))
        assert.equal(gate.ok, false, JSON.stringify(over))
      }
      assert.equal(verifyFreshCleanReplay(scope({}, false)).ok, false)
    })
  })
})

describe('R3-05 W10: exact indexed JSON leaf binding for boolean-differential receipts', () => {
  const LEAF = 'payload[0].values[0]'
  const BASE = '7',
    TRUE_ARM = '7 AND 1=1',
    FALSE_ARM = '7 AND 1=2'
  const arm = (requestJson: unknown, requestBody?: string): BooleanDifferentialArm => ({
    status: 200,
    method: 'POST',
    origin: 'http://127.0.0.1:4500',
    persona: null,
    pathAndQuery: '/api/v1/reports/query',
    requestJson,
    ...(requestBody !== undefined ? { requestBody } : {}),
    requestHeaders: { 'content-type': 'application/json' },
  })
  const triangle = (build: (v: string, which: 'base' | 'true' | 'false') => unknown) =>
    verifyBooleanTriangleBinding({
      baseline: arm(build(BASE, 'base')),
      armA: arm(build(TRUE_ARM, 'true')),
      armB: arm(build(FALSE_ARM, 'false')),
      param: LEAF,
      requireNamedParam: true,
    })

  test('parser accepts root-anchored indexed paths and rejects malformed, unindexed or over-deep ones', () => {
    assert.deepEqual(parseIndexedJsonPath(LEAF), ['payload', 0, 'values', 0])
    assert.deepEqual(parseIndexedJsonPath('[0].q'), [0, 'q'])
    assert.deepEqual(parseIndexedJsonPath('m[0][1]'), ['m', 0, 1])
    for (const bad of [
      'values',
      'a.b',
      'a[01]',
      'a[-1]',
      'a[]',
      'a[1e3]',
      '.a[0]',
      'a.[0]',
      'a[0]b',
      'a[0].',
      'a..b[0]',
      'a[x]',
      '',
      'a[0].b.c.d.e.f.g',
    ]) {
      assert.equal(parseIndexedJsonPath(bad), null, bad)
    }
    assert.deepEqual(parseIndexedJsonPath('a[0].b.c.d.e.f'), ['a', 0, 'b', 'c', 'd', 'e', 'f'])
  })

  test('exact lookup ignores decoy keys, object-index confusion and prototype keys; mask preserves array lengths', () => {
    const segs = parseIndexedJsonPath(LEAF)!
    assert.deepEqual(
      jsonParamHits({ payload: [{ values: ['a', 'b'] }], 'values[0]': 'decoy' }, LEAF, segs),
      ['a'],
    )
    assert.deepEqual(jsonParamHits({ payload: [{ values: { 0: 'a' } }] }, LEAF, segs), [])
    assert.deepEqual(jsonParamHits({ payload: [{ values: [] }] }, LEAF, segs), [])
    assert.equal(jsonParamHits({ payload: [{ values: [{ nested: 1 }] }] }, LEAF, segs), null)
    assert.deepEqual(
      jsonParamHits(
        JSON.parse('{"__proto__":[{"x":1}]}'),
        '__proto__[0].x',
        parseIndexedJsonPath('__proto__[0].x'),
      ),
      ['1'],
    )
    assert.deepEqual(
      jsonParamHits({}, 'constructor[0]', parseIndexedJsonPath('constructor[0]')),
      [],
    )
    assert.deepEqual(maskJsonLeaf({ payload: [{ values: ['a', 'b'] }], k: 1 }, segs, '*'), {
      payload: [{ values: ['*', 'b'] }],
      k: 1,
    })
    // Legacy (unindexed) params keep the key-name walk.
    assert.deepEqual(jsonParamHits({ user: { email: 'x' } }, 'user.email', null), ['x'])
  })

  test('a single injected array-element leaf binds all three arms', () => {
    const res = triangle(v => ({ payload: [{ field: 'id', values: [v] }], limit: 10 }))
    assert.equal(res.ok, true, res.reason)
    assert.equal(res.baseValue, BASE)
  })

  test('bypass variants reject at the binding gate (decoy key, index shift, length smuggle, sibling, object index)', () => {
    const cases: Array<
      [string, 'shape' | 'base_binding', (v: string, w: 'base' | 'true' | 'false') => unknown]
    > = [
      ['decoy key', 'shape', v => ({ payload: [{ values: [BASE] }], 'values[0]': v })],
      ['index shift', 'shape', v => ({ payload: [{ values: [BASE, v] }] })],
      [
        'length smuggle',
        'shape',
        (v, w) => ({ payload: [{ values: w === 'true' ? [v, BASE] : [v] }] }),
      ],
      ['sibling element', 'shape', v => ({ payload: [{ values: [v] }, { values: [v] }] })],
      ['object index', 'shape', v => ({ payload: [{ values: { 0: v } }] })],
    ]
    for (const [name, code, build] of cases) {
      const res = triangle(build)
      assert.equal(res.ok, false, name)
      assert.equal(res.code, code, `${name}: ${res.reason}`)
    }
  })

  test('raw body and structured requestJson must agree on the exact leaf', () => {
    const json = (v: string) => ({ payload: [{ values: [v] }] })
    const res = verifyBooleanTriangleBinding({
      baseline: arm(json(BASE), JSON.stringify(json(BASE))),
      armA: arm(json(TRUE_ARM), JSON.stringify(json(BASE))),
      armB: arm(json(FALSE_ARM), JSON.stringify(json(FALSE_ARM))),
      param: LEAF,
      requireNamedParam: true,
    })
    assert.equal(res.ok, false)
  })
})
