/**
 * BH14-02: host-minted boolean custody for the direct `exchangeIds` `query_differential` path of `verify_finding`
 * (`sqli_boolean` / `sqli_error` / `nosqli`).
 *
 * Worker-cited exchange ids only NAME host-minted boolean pair challenges; they are never positional kernel arms.
 * Custody is settled by the authoritative R3-05 receipt pipeline verbatim (`buildAgentScriptReceipt` structural_diff
 * -> `verifyReceipt` boolean rule: per-arm `hostBooleanPair` stamp verification, `verifyBooleanTriangleBinding`
 * single-parameter / persona / origin / auth parity, C-7 every-round inclusion). Only then are the host-stamped
 * baseline/true/false arms projected into the pure `query_differential` kernel input. Any gap throws
 * `NonAuthzHostCustodyMissingError` (a typed preflight rejection; the kernel never runs).
 */
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import { uncitedBooleanPairRound } from '../../proof-kernel/boolean-differential.ts'
import { buildAgentScriptReceipt, verifyReceipt } from '../../proof-receipt.ts'
import { BOOLEAN_DIFF_SCRIPT_EXAMPLE } from '../inline/differential-arg-shaping.ts'
import type { NonAuthzCustodyRequest } from '../inline/non-authz-dispatch.ts'
import { NonAuthzHostCustodyMissingError } from './non-authz-host-custody.ts'

type Fact = Readonly<HostExchangeFact>
export type QueryDifferentialOracle = 'sqli_boolean' | 'sqli_error' | 'nosqli'

/**
 * Oracle-specific actionable recovery hint for `query_differential` custody gaps.
 * - Mode A `sqli_boolean` / `nosqli`: never asks the model to cite more raw `http_send` rounds;
 *   points straight to Mode D script proof via `ctx.prove.booleanDiff`.
 * - `sqli_error`: never auto-relabels `oracle`; explains error-only evidence cannot confirm and
 *   shows concrete templates for `ctx.prove.booleanDiff`, `ctx.prove.timingDiff`, and `ctx.prove.injection`.
 */
export function queryDifferentialCustodyHint(
  oracle: QueryDifferentialOracle,
  failureCode: string,
): string {
  if (oracle === 'sqli_error') {
    return (
      'No error-only proof (Modes A/B/C unstamped; OMIT exchangeIds/scriptRunId/reproducer): ' +
      `Mode D "sqli_boolean" 1-template { method, path, persona: '<non-owner>', booleanBase: '<valid>', ` +
      `json: { items: [{ '<f>': '{{bool}}' }] } } or ${BOOLEAN_DIFF_SCRIPT_EXAMPLE} ` +
      '| blind_time_sqli ctx.prove.timingDiff | ctx.prove.injection'
    )
  }
  if (failureCode === 'uncited_boolean_pair_round') {
    return (
      'Cited exchanges omitted a round of the host-minted boolean pair; pass every stamped ' +
      `baseline/true/false exchangeId from that ctx.prove.booleanDiff call, or re-run verify_finding({ oracle: "${oracle}", script }).`
    )
  }
  if (failureCode === 'host_boolean_pair_custody_missing') {
    return (
      'Modes A/B/C (exchangeIds/scriptRunId/reproducer) carry no hostBooleanPair stamp; ' +
      `switch to Mode D ONLY verify_finding({ oracle: "${oracle}", script }) (OMIT exchangeIds/scriptRunId/reproducer). ` +
      `Nested JSON 1-template: await ctx.prove.booleanDiff({ method: 'POST', path: '/<route>', ` +
      `persona: '<non-owner>', booleanBase: '<valid>', json: { items: [{ '<f>': '{{bool}}' }] } }); ` +
      `or 3-arm: ${BOOLEAN_DIFF_SCRIPT_EXAMPLE}.`
    )
  }
  return (
    `Run verify_finding({ oracle: "${oracle}", script }) (OMIT exchangeIds/scriptRunId/reproducer) with ${BOOLEAN_DIFF_SCRIPT_EXAMPLE} ` +
    'so the host mints and stamps a complete baseline plus >=2 paired true/false rounds.'
  )
}

const missing = (
  oracle: QueryDifferentialOracle,
  code: string,
  reason: string,
  evidence: readonly string[],
): never => {
  throw new NonAuthzHostCustodyMissingError(
    code,
    reason,
    evidence,
    queryDifferentialCustodyHint(oracle, code),
  )
}

const toOutcomeExchange = (fact: Fact) => ({
  exchangeId: fact.exchangeId,
  seq: fact.seq,
  method: fact.method,
  pathAndQuery: fact.pathAndQuery,
  status: fact.status ?? 0,
  requestHeaders: fact.requestHeaders,
  requestBody: fact.rawRequestBody ?? undefined,
  responseHeaders: fact.responseHeaders,
  responseBody: fact.rawResponseBody ?? '',
})

/**
 * Build the `query_differential` kernel request from host-stamped boolean custody only. Throws
 * `NonAuthzHostCustodyMissingError` on unstamped/forged stamps, an omitted host round, or a receipt-gate rejection.
 */
export function queryDifferentialCustodyFromFacts(
  oracle: QueryDifferentialOracle,
  facts: readonly Fact[],
  factLog: HostFactLog | undefined,
  runId: string,
): NonAuthzCustodyRequest {
  const unstamped = facts.filter(f => !f.hostBooleanPair)
  if (!factLog || facts.length === 0 || unstamped.length > 0) {
    missing(
      oracle,
      'host_boolean_pair_custody_missing',
      `${oracle}: ${unstamped.length || facts.length} cited exchange(s) carry no host-minted hostBooleanPair stamp; ` +
        'worker-selected requests are never boolean differential arms.',
      ['host_boolean_pair_custody_missing'],
    )
  }
  const log = factLog!
  const cited = facts.map(f => f.exchangeId)
  // C-7: a cited host pair challenge must cite EVERY host-recorded round (no cherry-picked subset).
  const skipped = uncitedBooleanPairRound(log.toReceiptTranscript().entries ?? [], cited)
  if (skipped) {
    missing(
      oracle,
      'uncited_boolean_pair_round',
      `${oracle}: cited exchanges omit host round ${skipped} of a cited host-minted boolean pair challenge.`,
      ['uncited_boolean_pair_round'],
    )
  }
  const byArm = (arm: string) => facts.filter(f => f.hostBooleanPair!.arm === arm)
  const [baselines, trues, falses] = [byArm('baseline'), byArm('true'), byArm('false')]
  if (baselines.length === 0 || trues.length < 2 || trues.length !== falses.length) {
    missing(
      oracle,
      'host_boolean_pair_rounds_incomplete',
      `${oracle}: host-stamped arms (${baselines.length} baseline / ${trues.length} true / ${falses.length} false) ` +
        'do not form a baseline plus >=2 paired true/false rounds.',
      ['host_boolean_pair_rounds'],
    )
  }
  const built = buildAgentScriptReceipt({
    claims: [
      {
        kind: 'structural_diff',
        vulnClass: oracle,
        baselineIds: baselines.map(f => f.exchangeId),
        controlIds: trues.map(f => f.exchangeId),
        variantIds: falses.map(f => f.exchangeId),
      },
    ],
    exchanges: [],
    factLog: log,
    origin: trues[0]!.origin,
    title: `${oracle} host-minted boolean differential`,
    ...(runId ? { runId } : {}),
  })
  if (!built) {
    return missing(
      oracle,
      'host_boolean_pair_custody_missing',
      `${oracle}: host-stamped arms could not assemble a boolean differential receipt.`,
      ['host_boolean_pair_custody_missing'],
    )
  }
  const verdict = verifyReceipt(built.receipt, built.transcript, runId ? { runId } : {})
  if (!verdict.confirmed) {
    missing(
      oracle,
      'host_boolean_pair_custody_rejected',
      `${oracle}: host boolean custody gate rejected: ${verdict.reason}`.slice(0, 400),
      [verdict.failureCode ?? 'verified_host_boolean_pair_round'],
    )
  }
  // The kernel evaluates the host-ordered receipt arms (never worker positions).
  const ordered = log.orderedExchanges(built.receipt.exchangeIds)
  const pick = (arm: string) => ordered.filter(f => f.hostBooleanPair?.arm === arm)
  const [b, t, f] = [pick('baseline'), pick('true'), pick('false')]
  return {
    family: 'query_differential',
    input: {
      vulnClass: oracle,
      baseline: toOutcomeExchange(b[0]!),
      pair1: { trueStep: toOutcomeExchange(t[0]!), falseStep: toOutcomeExchange(f[0]!) },
      pair2: { trueStep: toOutcomeExchange(t[1]!), falseStep: toOutcomeExchange(f[1]!) },
    },
  }
}
