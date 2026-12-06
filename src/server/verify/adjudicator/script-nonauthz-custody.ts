/**
 * Mode-D non-AuthZ host-custody adjudication for claim-less (`claims_missing`) script transcripts.
 *
 * Some non-AuthZ script classes have no single-hop receipt rule: `sqli_boolean`, `blind_time_sqli` and
 * `blind_time_cmdi` resolve to rule `none` in the R3-05 oracle registry. For these classes the generic transcript
 * adjudicator used to build a single-hop receipt that the kernel always rejected with "No confirmation rule ...".
 * They do have a pure kernel custody family (`query_differential`, `timing_dose`), and that family is fed only by
 * host-minted stamps (`hostBooleanPair`, `hostTimingChallenge`). This module routes such transcripts through the
 * same host custody builders the direct `verify_finding({ oracle, exchangeIds })` path uses (BH14-02):
 *   - Arms come only from the HMAC-signed host transcript, never from worker claims or prose.
 *   - The boolean builder re-runs `verifyReceipt`'s boolean rule (stamp verification, every-round inclusion, and
 *     single-parameter parity) before the `query_differential` kernel runs.
 *   - Missing or forged custody throws `NonAuthzHostCustodyMissingError` and becomes a typed rejection carrying
 *     the family's `ctx.prove.*` recovery hint. Nothing is ever confirmed on a fallback.
 */
import type { HostSignedTranscript } from '../../composite-receipt.ts'
import { HostFactLog, type HostExchangeFact } from '../../host-fact-log.ts'
import { resolveReceiptRule } from '../../oracle-spec.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import { NonAuthzLeafDepthExceededError } from '../compiler/non-authz-choreo-primitives.ts'
import { NonAuthzHostCustodyMissingError } from '../compiler/non-authz-host-custody.ts'
import {
  buildNonAuthzCustodyFromFactLog,
  isNonAuthzOracle,
  NON_AUTHZ_ORACLE_FAMILY,
  nonAuthzScriptUsageHint,
  type NonAuthzOracleId,
} from '../compiler/non-authz-trace-verify.ts'
import { dispatchNonAuthzCustody } from '../inline/non-authz-dispatch.ts'
import type { TranscriptAdjudicationOutcome } from './transcript-adjudicator.ts'

/** Families whose kernel input is assembled only from verifiable host stamps (safe to select from a whole transcript). */
const HOST_STAMPED_FAMILIES: ReadonlySet<string> = new Set(['query_differential', 'timing_dose'])

/**
 * Exact (normalized) script `vulnClass` that is a non-AuthZ oracle id with a host-stamped custody family and no
 * single-hop receipt rule. `null` keeps the generic receipt / transcript path, which still applies to classes that
 * have a rule (`sqli_error`, `nosqli`) and to every AuthZ class.
 */
export function scriptNonAuthzCustodyOracleFor(
  vulnClass: string | null | undefined,
): NonAuthzOracleId | null {
  const key =
    typeof vulnClass === 'string'
      ? vulnClass.trim().toLowerCase().replaceAll('-', '_').replaceAll(' ', '_')
      : ''
  if (!key || !isNonAuthzOracle(key) || !HOST_STAMPED_FAMILIES.has(NON_AUTHZ_ORACLE_FAMILY[key]!))
    return null
  return resolveReceiptRule(key).rule === 'none' ? key : null
}

/**
 * Recovery hint for a REJECTED generic (single-hop) transcript adjudication of a script class. A non-AuthZ class
 * (`sqli_error`, `ssrf`, ...) always gets its class `ctx.prove.*` hint: the generic missing-fact sentence (e.g. after
 * `oracle_disagreement`) never names the host-stamped proof the kernel needs, so agents loop on it. AuthZ / unknown
 * classes keep the adjudicator's own hint. Hint text only: the verdict is never touched.
 */
export function scriptNonAuthzRecoveryHint(
  vulnClass: string | null | undefined,
  adjudicatorHint: string | undefined,
): string | undefined {
  return nonAuthzScriptUsageHint(vulnClass) ?? adjudicatorHint
}

/** Rounds of the newest host-minted boolean pair challenge, or the whole transcript when nothing is stamped. */
function booleanCustodyFacts(ordered: readonly HostExchangeFact[]): readonly HostExchangeFact[] {
  const newest = ordered.filter(f => f.hostBooleanPair).at(-1)?.hostBooleanPair?.challengeId
  return newest ? ordered.filter(f => f.hostBooleanPair?.challengeId === newest) : ordered
}

const isStamped = (f: HostExchangeFact): boolean =>
  Boolean(f.hostBooleanPair || f.hostTimingChallenge)

/**
 * Adjudicate a claim-less script transcript through its non-AuthZ host-custody kernel family. Signed entries carry
 * no origin, so they are backfilled from the same capture's host records (`exchangeOrigins`) before the stamps'
 * origin binding is verified, the same way the witness fallback does it.
 */
export function adjudicateScriptNonAuthzCustody(
  oracle: NonAuthzOracleId,
  hostTranscript: HostSignedTranscript,
  runId: string,
  exchangeOrigins: ReadonlyMap<string, string>,
): TranscriptAdjudicationOutcome {
  const entries = (hostTranscript.entries ?? []).map(e => {
    const origin = (e as { origin?: string }).origin || exchangeOrigins.get(e.exchangeId)
    return origin ? { ...e, origin } : e
  })
  const factLog = HostFactLog.fromTranscript({ ...hostTranscript, entries }, { runId })
  const ordered = factLog.orderedExchanges()
  const facts =
    NON_AUTHZ_ORACLE_FAMILY[oracle] === 'query_differential'
      ? booleanCustodyFacts(ordered)
      : ordered
  let out: {
    readonly oracle: string
    readonly confirmed: boolean
    readonly reasonCode: string
    readonly reason: string
  }
  let custodyHint: string | undefined
  try {
    out = dispatchNonAuthzCustody(buildNonAuthzCustodyFromFactLog(oracle, facts, runId, factLog))
  } catch (err) {
    if (err instanceof NonAuthzHostCustodyMissingError) custodyHint = err.hint
    else if (!(err instanceof NonAuthzLeafDepthExceededError)) throw err
    out = {
      oracle,
      confirmed: false,
      reasonCode: err.failureCode,
      reason: `${oracle}: ${err.message}`.slice(0, 400),
    }
  }
  const cited = facts.filter(isStamped)
  const probe = cited.at(-1) ?? facts.at(-1)
  const exchangeIds = (cited.length > 0 ? cited : probe ? [probe] : []).map(f => f.exchangeId)
  const confirmed = out.confirmed && cited.length > 0 && probe !== undefined
  const recoveryHint = confirmed ? null : (custodyHint ?? nonAuthzScriptUsageHint(oracle))
  const decoded = probe
    ? decodeProtocolRequest({
        origin: probe.origin,
        method: probe.method,
        path: probe.pathAndQuery,
        headers: probe.requestHeaders,
        ...(probe.rawRequestBody !== null ? { body: probe.rawRequestBody } : {}),
      })
    : null
  return {
    confirmed,
    adjudicatorPath: 'v8_family_kernel',
    oracleId: out.oracle,
    vulnClass: oracle,
    transport: decoded?.transport ?? 'unknown',
    operationKey: decoded?.operationKey ?? null,
    reason: out.reason,
    rejectedBy: confirmed ? null : out.reasonCode,
    missingFact: null,
    ...(recoveryHint ? { recoveryHint } : {}),
    exchangeIds,
    oobEventIds: [],
    browserTraceIds: [],
    ...(confirmed && probe
      ? {
          receiptRow: {
            receipt: {
              vulnClass: oracle,
              target: {
                origin: probe.origin,
                method: probe.method,
                pathAndQuery: probe.pathAndQuery,
              },
              exchangeIds: [...exchangeIds],
              oobEventIds: [],
              browserTraceIds: [],
              claimedDelta: out.reason,
            },
            verification: {
              confirmed,
              vulnClass: oracle,
              rule: out.oracle,
              reason: out.reason,
              observed: 'host-stamped differential arms diverge on the injected parameter',
              expected:
                'the parameter is treated as data so every host-minted arm returns the same response',
            },
          },
        }
      : {}),
    evidence: {
      adjudicator: 'host_transcript_adjudicator',
      kernelOracle: out.oracle,
      kernelConfirmed: confirmed,
      reasonCode: out.reasonCode,
    },
  }
}
