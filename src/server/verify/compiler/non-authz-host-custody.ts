/**
 * Host-custody extraction for the trace-based `verify_finding` non-AuthZ families whose kernel input needs host-minted
 * artifacts beyond raw exchange bytes:
 *
 *   compute_expr  per-exchange `hostExpressionChallenge` (operands / product / expression, nonce-ledger stamped)
 *   timing_dose   per-exchange `hostTimingChallenge` (delay ms + arm role, nonce-ledger stamped)
 *   browser_exec  isolated sink-binding custody (no host recorder exists on `HostFactLog` yet)
 *
 * Every artifact is re-verified against `defaultHostMintedOracle` with the exchange's host-observed binding tuple
 * (run, origin, method, route, exchange), so a forged or transplanted stamp never reaches the kernel. When the host
 * recorded no verifiable custody the builder throws `NonAuthzHostCustodyMissingError` (a typed preflight
 * rejection, the kernel never runs) instead of synthesizing empty custody.
 */
import type { HostExchangeFact } from '../../host-fact-log.ts'
import {
  defaultHostMintedOracle,
  exactPathnameOf,
  type HostMintedExpressionChallenge,
  type HostMintedTimingChallenge,
} from '../../proof-receipt.ts'
import {
  computeExprCustodyRequest,
  computeExprVulnClassOf,
  timingDoseMechanismOf,
  type CustodyExchange,
  type NonAuthzCustodyRequest,
} from '../inline/non-authz-dispatch.ts'
import { paramMapFromArmArgs } from '../inline/verify-prove-handlers-shared.ts'

/** The host recorded no verifiable custody for the cited exchanges: a preflight rejection, never a fallback. */
export class NonAuthzHostCustodyMissingError extends Error {
  readonly failureCode: string
  readonly missingEvidence: readonly string[]
  readonly hint: string
  constructor(
    failureCode: string,
    reason: string,
    missingEvidence: readonly string[],
    hint: string,
  ) {
    super(reason)
    this.name = 'NonAuthzHostCustodyMissingError'
    this.failureCode = failureCode
    this.missingEvidence = missingEvidence
    this.hint = hint
  }
}

type Fact = Readonly<HostExchangeFact>

/** Host-observed binding tuple of one exchange; stamp-carried dims (param / arm) are MAC-authenticated by the ledger. */
const bindingOf = (
  f: Fact,
  runId: string,
  stamp: { readonly param?: string | null; readonly armRole?: string | null } | undefined,
) => ({
  runId,
  origin: f.origin,
  method: f.method.toUpperCase(),
  route: exactPathnameOf(f.pathAndQuery),
  exchangeId: f.exchangeId,
  ...(stamp?.param != null ? { param: stamp.param } : {}),
  ...(stamp?.armRole != null ? { armRole: stamp.armRole } : {}),
})

function verifiedExpression(f: Fact, runId: string): HostMintedExpressionChallenge | null {
  const ch = f.hostExpressionChallenge
  if (!ch || !runId) return null
  const ok = defaultHostMintedOracle.verifyExpressionChallenge(
    ch,
    bindingOf(f, runId, ch.nonceStamp),
  )
  return ok ? ch : null
}

function verifiedTiming(f: Fact, runId: string): HostMintedTimingChallenge | null {
  const ch = f.hostTimingChallenge
  if (!ch || !runId) return null
  return defaultHostMintedOracle.verifyTimingChallenge(ch, bindingOf(f, runId, ch.nonceStamp))
    ? ch
    : null
}

const custodyExchange = (f: Fact): CustodyExchange =>
  Object.freeze({
    exchangeId: f.exchangeId,
    seq: f.seq,
    origin: f.origin,
    method: f.method,
    pathAndQuery: f.pathAndQuery,
    status: f.status ?? 0,
    requestHeaders: f.requestHeaders,
    requestBody: f.rawRequestBody,
    responseHeaders: f.responseHeaders,
    responseBody: f.rawResponseBody ?? '',
  })

const paramsOf = (f: Fact): Record<string, string> =>
  paramMapFromArmArgs({ path: f.pathAndQuery, body: f.rawRequestBody ?? undefined })

/** The single slot where control and probe differ (stamp-bound param first, else the sole differing key). */
function injectedSlot(control: Fact, probe: Fact, stampParam: string | null | undefined) {
  const [ctl, prb] = [paramsOf(control), paramsOf(probe)]
  if (stampParam && stampParam in ctl && stampParam in prb) return stampParam
  const diff = [...new Set([...Object.keys(ctl), ...Object.keys(prb)])].filter(
    k => ctl[k] !== prb[k],
  )
  return diff.length === 1 ? diff[0]! : null
}

/** Narrowest span of the probe slot value carrying both operands (custom-dialect carrier), else the bare syntax. */
function expressionCarrier(slotValue: string | undefined, ch: HostMintedExpressionChallenge) {
  if (!slotValue || slotValue.includes(ch.expressionSyntax)) return ch.expressionSyntax
  const [a, b] = [String(ch.operandA), String(ch.operandB)]
  const [ia, ib] = [slotValue.indexOf(a), slotValue.indexOf(b)]
  if (ia < 0 || ib < 0) return ch.expressionSyntax
  const start = Math.min(ia, ib)
  const end = Math.max(ia + a.length, ib + b.length)
  return slotValue.slice(start, end)
}

const COMPUTE_HINT =
  'Run verify_finding({ oracle, script }) with ctx.prove.injection({ control, probe }) where the probe carries ' +
  '{{expr}} (or {{operandA}}/{{operandB}}): the host mints two independent challenges plus the benign control.'

function computeExprFromFacts(
  oracle: string,
  facts: readonly Fact[],
  runId: string,
): NonAuthzCustodyRequest {
  const stamped = facts.flatMap(f => {
    const ch = verifiedExpression(f, runId)
    return ch ? [{ fact: f, ch }] : []
  })
  const distinct = stamped.filter(
    (s, i) => stamped.findIndex(o => o.ch.challengeId === s.ch.challengeId) === i,
  )
  const [first, second] = distinct
  const control = facts.find(f => !f.hostExpressionChallenge)
  if (!first || !second || !control) {
    const missing = [
      ...(distinct.length < 2 ? ['two_host_minted_expression_challenges'] : []),
      ...(control ? [] : ['benign_control_exchange']),
    ]
    throw new NonAuthzHostCustodyMissingError(
      'compute_expr_host_custody_missing',
      `${oracle}: cited exchanges carry ${distinct.length} verifiable host-minted expression challenge(s)` +
        `${control ? '' : ' and no benign control'}; compute_expr needs 2 + a prior control.`,
      missing,
      COMPUTE_HINT,
    )
  }
  const slot = injectedSlot(control, first.fact, first.ch.nonceStamp?.param)
  const benignLiteral = slot ? (paramsOf(control)[slot] ?? '') : ''
  const arm = (s: { fact: Fact; ch: HostMintedExpressionChallenge }) => ({
    ...s.ch,
    expressionCarrier: expressionCarrier(slot ? paramsOf(s.fact)[slot] : undefined, s.ch),
    exchange: custodyExchange(s.fact),
  })
  return computeExprCustodyRequest({
    vulnClass: computeExprVulnClassOf(oracle),
    benignLiteral,
    control: custodyExchange(control),
    challenges: [arm(first), arm(second)],
  })
}

function timingDoseFromFacts(oracle: string, facts: readonly Fact[], runId: string) {
  const trials = facts.flatMap(f => {
    const ch = verifiedTiming(f, runId)
    const role = ch?.nonceStamp?.armRole
    if (!ch || (role !== 'control' && role !== 'probe')) return []
    const doseSeconds = role === 'probe' ? ch.delayMs / 1000 : ch.controlDelayMs / 1000
    return [{ seq: f.seq, doseSeconds, latencyMs: f.durationMs, family: ch.family }]
  })
  if (trials.length === 0) {
    throw new NonAuthzHostCustodyMissingError(
      'timing_dose_host_custody_missing',
      `${oracle}: no cited exchange carries a verifiable host-minted timing challenge (dose unknown).`,
      ['host_minted_timing_challenge'],
      'Run verify_finding({ oracle, script }) with ctx.prove.timingDiff({ control, variant }) using ' +
        '{{delayToken}} templates so the host mints and times every dose arm.',
    )
  }
  // The host-minted construct family decides the linear sleep mechanism (never the worker's oracle label).
  const family = trials[0]!.family
  return {
    family: 'timing_dose' as const,
    input: {
      mechanism: timingDoseMechanismOf(family),
      trials: trials
        .map(({ seq, doseSeconds, latencyMs }) => ({ seq, doseSeconds, latencyMs }))
        .sort((a, b) => a.seq - b.seq),
    },
  }
}

/** No host recorder for isolated sink-binding custody exists on `HostFactLog`: always a typed preflight gap. */
function browserExecUnavailable(oracle: string): never {
  throw new NonAuthzHostCustodyMissingError(
    'browser_exec_host_custody_missing',
    `${oracle}: the host transcript records no isolated sink-binding custody (per-run sink nonce, binding ` +
      'install/invoke, sink witness, clean-twin navigation), so browser execution cannot be kernel-confirmed.',
    ['host_sink_nonce', 'isolated_sink_binding', 'sink_witness', 'clean_twin_navigation'],
    'XSS has no host browser-exec custody path yet: keep it as an unconfirmed lead with the ctx.browser evidence; ' +
      'do not re-cite exchanges or self-report a verdict.',
  )
}

/**
 * Build the host-custody kernel request for `compute_expr` / `timing_dose` / `browser_exec` oracles from cited
 * host facts. Throws `NonAuthzHostCustodyMissingError` when the host recorded no verifiable custody.
 */
export function hostCustodyRequestFromFacts(
  family: 'compute_expr' | 'timing_dose' | 'browser_exec',
  oracle: string,
  facts: readonly Fact[],
  runId: string,
): NonAuthzCustodyRequest {
  if (family === 'compute_expr') return computeExprFromFacts(oracle, facts, runId)
  if (family === 'timing_dose') return timingDoseFromFacts(oracle, facts, runId)
  return browserExecUnavailable(oracle)
}
