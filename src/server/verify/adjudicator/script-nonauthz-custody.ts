/**
 * Mode-D non-AuthZ host-custody adjudication for claim-less (`claims_missing`) script transcripts.
 *
 * Some non-AuthZ script classes have no single-hop receipt rule: `sqli_boolean`, `blind_time_sqli` and
 * `blind_time_cmdi` resolve to rule `none` in the R3-05 oracle registry; `compute_expr` classes (`ssti` / `cmdi` /
 * `code_eval`) confirm only from host-minted `hostExpressionChallenge` stamps, and `sqli_error` / `nosqli` (whose
 * single-hop error-signature rule is not differential proof) only from `hostBooleanPair` custody. For these classes
 * the generic transcript adjudicator used to build a single-hop receipt that the kernel rejected ("No confirmation
 * rule ...") or, for `sqli_error`, confirmed from one benign error token.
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
import { canonicalVulnClassForImpact, resolveReceiptRule } from '../../oracle-spec.ts'
import type { ReceiptVerification } from '../../proof-receipt.ts'
import { lookupVulnTaxonomy } from '../../../vuln-taxonomy.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import { NonAuthzLeafDepthExceededError } from '../compiler/non-authz-choreo-primitives.ts'
import { NonAuthzHostCustodyMissingError } from '../compiler/non-authz-host-custody.ts'
import {
  normalizeComputeExprAlias,
  normalizeQueryDiffAlias,
} from '../compiler/non-authz-script-hints.ts'
import {
  buildNonAuthzCustodyFromFactLog,
  isNonAuthzOracle,
  NON_AUTHZ_ORACLE_FAMILY,
  NON_AUTHZ_ORACLE_IDS,
  nonAuthzScriptUsageHint,
  type NonAuthzOracleId,
} from '../compiler/non-authz-trace-verify.ts'
import { consumeBooleanDiffPreflightRejection } from '../inline/boolean-diff-style-ladder.ts'
import { dispatchNonAuthzCustody } from '../inline/non-authz-dispatch.ts'
import type { TranscriptAdjudicationOutcome } from './transcript-adjudicator.ts'

/** Families whose kernel input is assembled only from verifiable host stamps (safe to select from a whole transcript). */
const HOST_STAMPED_FAMILIES: ReadonlySet<string> = new Set([
  'query_differential',
  'timing_dose',
  'compute_expr',
])

const normalizeClassLabel = (vulnClass: unknown): string =>
  typeof vulnClass === 'string'
    ? vulnClass.trim().toLowerCase().replaceAll('-', '_').replaceAll(' ', '_')
    : ''

/**
 * Exact (normalized) script `vulnClass` that is a non-AuthZ oracle id with a host-stamped custody family. `null` keeps
 * the generic receipt / transcript path (every AuthZ class and the remaining non-AuthZ families).
 *
 * `compute_expr` (`ssti` / `cmdi` / `code_eval` and aliases such as `template_injection`) and `query_differential`
 * (`sqli_boolean` / `sqli_error` / `nosqli`) classes always take the custody route: their only confirming kernel input
 * is host-minted stamps (`hostExpressionChallenge` / `hostBooleanPair`), so a claim-less transcript is judged by that
 * kernel (or fails closed with its typed gap), whatever single-hop label rule the class also resolves to. A benign
 * driver/package token in a single JSON error response is therefore never a `sqli_error` confirmation.
 */
export function scriptNonAuthzCustodyOracleFor(
  vulnClass: string | null | undefined,
): NonAuthzOracleId | null {
  const raw = normalizeClassLabel(vulnClass)
  const key = normalizeComputeExprAlias(raw) ?? normalizeQueryDiffAlias(raw) ?? raw
  if (!key || !isNonAuthzOracle(key) || !HOST_STAMPED_FAMILIES.has(NON_AUTHZ_ORACLE_FAMILY[key]!))
    return null
  const family = NON_AUTHZ_ORACLE_FAMILY[key]
  if (family === 'compute_expr' || family === 'query_differential') return key
  return resolveReceiptRule(key).rule === 'none' ? key : null
}

/** `query_differential` oracles sharing one vulnerability taxonomy entry (`sqli` -> sqli_boolean + sqli_error). */
const queryDifferentialOraclesForTaxonomy = (taxonomyId: string | undefined): NonAuthzOracleId[] =>
  taxonomyId
    ? NON_AUTHZ_ORACLE_IDS.filter(
        id =>
          NON_AUTHZ_ORACLE_FAMILY[id] === 'query_differential' &&
          lookupVulnTaxonomy(id)?.id === taxonomyId,
      )
    : []

/**
 * `query_differential` custody oracles a CONFIRMED single-hop script receipt must also clear, most specific first.
 * Empty = the receipt is outside the family and keeps its single-hop verdict. The family is derived from host data:
 * the receipt class taxonomy (`sqli_error`, `sqli`, `nosqli`) and the host-matched error fingerprint family of an
 * `impact` verification. The worker hint (`sqli_error`, ...) only adds its oracle (tried first) when the receipt is
 * the generic class of an impact rule whose canonical class is in the family (`injection`); a specific non-family
 * receipt class (`ssti`, `xss_reflected`) is never re-routed.
 */
export function receiptQueryDifferentialOracles(
  verification: Pick<ReceiptVerification, 'vulnClass' | 'evidence'>,
  vulnClassHint?: string | null,
): readonly NonAuthzOracleId[] {
  const label = normalizeClassLabel(verification.vulnClass)
  const fingerprint = verification.evidence?.fingerprint
  const fingerprintFamily =
    fingerprint && typeof fingerprint === 'object'
      ? normalizeClassLabel((fingerprint as { readonly family?: unknown }).family)
      : ''
  const fromReceipt = [label, fingerprintFamily].flatMap(l =>
    l ? queryDifferentialOraclesForTaxonomy(lookupVulnTaxonomy(l)?.id) : [],
  )
  const hint = normalizeClassLabel(vulnClassHint)
  // Generic receipt: the label IS its impact rule's own class, and that rule's canonical class is in the family.
  const rule = label ? resolveReceiptRule(label) : null
  const genericLabel = rule?.impactClass ? canonicalVulnClassForImpact(rule.impactClass) : undefined
  const canonical = rule?.spec?.canonicalVulnClass ?? ''
  const genericReceipt =
    genericLabel !== undefined &&
    lookupVulnTaxonomy(label)?.id === lookupVulnTaxonomy(genericLabel)?.id &&
    isNonAuthzOracle(canonical) &&
    NON_AUTHZ_ORACLE_FAMILY[canonical] === 'query_differential'
  const hinted =
    isNonAuthzOracle(hint) &&
    NON_AUTHZ_ORACLE_FAMILY[hint] === 'query_differential' &&
    (fromReceipt.length > 0 || genericReceipt)
      ? [hint]
      : []
  return [...new Set([...hinted, ...fromReceipt])]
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

/**
 * Benign control + rounds of the newest host-minted expression differential: the stamped probes of the latest
 * `prove.injection` call (its two challenges are recorded back to back) and the unstamped exchange that precedes
 * them. Older differentials on the transcript never mix into the newest one; nothing stamped = the whole transcript.
 */
function computeExprCustodyFacts(
  ordered: readonly HostExchangeFact[],
): readonly HostExchangeFact[] {
  const lastProbe = ordered.findLastIndex(f => f.hostExpressionChallenge)
  if (lastProbe < 0) return ordered
  let firstProbe = lastProbe
  while (firstProbe > 0 && ordered[firstProbe - 1]!.hostExpressionChallenge) firstProbe -= 1
  const prior = ordered.slice(0, firstProbe)
  const control = prior.findLast(f => !f.hostExpressionChallenge)
  return [...(control ? [control] : []), ...ordered.slice(firstProbe, lastProbe + 1)]
}

const isStamped = (f: HostExchangeFact): boolean =>
  Boolean(f.hostBooleanPair || f.hostTimingChallenge || f.hostExpressionChallenge)

/** Kernel family -> the transcript slice its host custody builder judges. */
const custodyFactsFor = (
  oracle: NonAuthzOracleId,
  ordered: readonly HostExchangeFact[],
): readonly HostExchangeFact[] => {
  const family = NON_AUTHZ_ORACLE_FAMILY[oracle]
  if (family === 'query_differential') return booleanCustodyFacts(ordered)
  return family === 'compute_expr' ? computeExprCustodyFacts(ordered) : ordered
}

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
  const family = NON_AUTHZ_ORACLE_FAMILY[oracle]
  const hasBooleanStamp = ordered.some(f => Boolean(f.hostBooleanPair))
  const preflight =
    family === 'query_differential' && !hasBooleanStamp
      ? consumeBooleanDiffPreflightRejection(
          runId,
          ordered.map(f => f.exchangeId),
        )
      : null
  if (preflight) {
    const probe = ordered.at(-1)
    const decoded = probe
      ? decodeProtocolRequest({
          origin: probe.origin,
          method: probe.method,
          path: probe.pathAndQuery,
          headers: probe.requestHeaders,
          ...(probe.rawRequestBody !== null ? { body: probe.rawRequestBody } : {}),
        })
      : null
    const recoveryHint =
      oracle === 'sqli_error' && preflight.parityDefect === 'missing_host_boolean_pair'
        ? nonAuthzScriptUsageHint('sqli_error')
        : preflight.hint?.trim() || nonAuthzScriptUsageHint(oracle)
    const rejectTag = preflight.parityDefect
      ? `${preflight.rejectedBy}/${preflight.parityDefect}`
      : preflight.rejectedBy
    return {
      confirmed: false,
      adjudicatorPath: 'v8_family_kernel',
      oracleId: oracle,
      vulnClass: oracle,
      transport: decoded?.transport ?? 'unknown',
      operationKey: decoded?.operationKey ?? null,
      reason: `${oracle}: booleanDiff preflight rejected (${rejectTag}): ${preflight.reason}`,
      rejectedBy: preflight.rejectedBy,
      missingFact: null,
      ...(recoveryHint ? { recoveryHint } : {}),
      exchangeIds: probe ? [probe.exchangeId] : [],
      oobEventIds: [],
      browserTraceIds: [],
      evidence: {
        adjudicator: 'host_transcript_adjudicator',
        kernelOracle: oracle,
        kernelConfirmed: false,
        reasonCode: preflight.rejectedBy,
        booleanPairPreflightRejected: true,
        ...(preflight.missingEvidence.length > 0
          ? { missingEvidence: preflight.missingEvidence.join(',') }
          : {}),
        ...(preflight.parityDefect ? { parityDefect: preflight.parityDefect } : {}),
      },
    }
  }
  const facts = custodyFactsFor(oracle, ordered)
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
  // compute_expr: the class hint carries the exact ctx.prove.injection example (the generic custody hint does not).
  const computeExpr = NON_AUTHZ_ORACLE_FAMILY[oracle] === 'compute_expr'
  const recoveryHint = confirmed
    ? null
    : ((computeExpr ? null : custodyHint) ?? nonAuthzScriptUsageHint(oracle))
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
              observed: computeExpr
                ? 'both host-minted arithmetic challenges were evaluated server-side; the benign control stayed clean'
                : 'host-stamped differential arms diverge on the injected parameter',
              expected: computeExpr
                ? 'the parameter is rendered as data so no host-minted product appears in any response'
                : 'the parameter is treated as data so every host-minted arm returns the same response',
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

/** Structural view of a script proof whose single-hop receipt the host may re-judge (`AgentScriptProofResult`). */
export interface ReceiptCustodyProofView {
  readonly receipt: {
    readonly verification: Pick<ReceiptVerification, 'confirmed' | 'vulnClass' | 'evidence'>
  } | null
  readonly hostTranscript: HostSignedTranscript | null
  readonly transcriptRecords?: readonly {
    readonly exchangeId: string
    readonly request?: { readonly origin?: string }
  }[]
}

/**
 * Re-judge a single-hop-CONFIRMED `query_differential` script receipt through the family's host custody kernel (the
 * same `adjudicateScriptNonAuthzCustody` a claim-less transcript takes), so error-signature / receipt-only matching
 * never confirms the family on its own. Each candidate oracle is an authoritative kernel: the first confirmation
 * wins, otherwise the first (most specific) typed rejection is returned. `null` = the receipt is unconfirmed or
 * outside the family. A missing host transcript is judged as an empty one (custody missing: fails closed).
 */
export function adjudicateReceiptQueryDifferentialCustody(
  proof: ReceiptCustodyProofView,
  runId: string,
  vulnClassHint?: string | null,
): TranscriptAdjudicationOutcome | null {
  const verification = proof.receipt?.verification
  if (verification?.confirmed !== true) return null
  const origins = new Map<string, string>()
  for (const r of proof.transcriptRecords ?? []) {
    const origin = r.request?.origin?.trim()
    if (origin) origins.set(r.exchangeId, origin)
  }
  let rejected: TranscriptAdjudicationOutcome | null = null
  for (const oracle of receiptQueryDifferentialOracles(verification, vulnClassHint)) {
    const out = adjudicateScriptNonAuthzCustody(oracle, proof.hostTranscript ?? {}, runId, origins)
    if (out.confirmed) return out
    rejected ??= out
  }
  return rejected
}
