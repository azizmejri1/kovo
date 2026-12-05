/**
 * C17 exact kernel rejection feedback + recorded-transcript adjudication candidate pick for the Option 7 tool
 * executors (`verify_chain` rejections, `submit_verify_script` `claims_missing` re-judging).
 *
 * Every ceiling is registered in `run-safety-budgets.ts` and its overflow is reported on the outcome
 * (`responsePreviewTruncatedChars`, `adjudicationCandidatesTruncated`), never silently dropped.
 */
import type { ResolvedPersona } from '../boundary/custody/vault.ts'
import {
  OPTION7_RECORDED_ADJUDICATION_MAX_CANDIDATES,
  OPTION7_REJECT_PREVIEW_CHARS,
} from '../run-safety-budgets.ts'
import type { RecordedRequestExchange } from '../trace-proof-compiler.ts'
import {
  bugClassFromVulnClassHint,
  isAdjudicableTerminalStatus,
} from '../verify/adjudicator/transcript-adjudicator.ts'
import {
  selectSecondaryTenancyOracle,
  type LiveTenancyOracleId,
} from '../verify/inline/live-tenancy-verifier.ts'
import type { Option7VerifyVerdict } from './option7-coordinator.ts'

export const isAnonPrincipal = (id: string): boolean =>
  id === '' || id === 'anon' || id === 'anonymous'

/** Enum-safe kernel rejection codes (`failedStage` -> `failureCode`, `rejectedBy`); empty / non-string values are omitted. */
export function kernelRejectCodes(v: Option7VerifyVerdict): {
  readonly failureCode?: string
  readonly rejectedBy?: string
} {
  const f = v.evidence?.failedStage,
    r = v.evidence?.rejectedBy
  return {
    ...(typeof f === 'string' && f ? { failureCode: f } : {}),
    ...(typeof r === 'string' && r ? { rejectedBy: r } : {}),
  }
}

/** Engine-redacted terminal body bounded by `OPTION7_REJECT_PREVIEW_CHARS`; the dropped tail length is reported. */
export function boundedRejectPreview(body: string | undefined): {
  readonly responsePreview?: string
  readonly responsePreviewTruncatedChars?: number
} {
  if (!body) return {}
  const over = body.length - OPTION7_REJECT_PREVIEW_CHARS
  return {
    responsePreview: body.slice(0, OPTION7_REJECT_PREVIEW_CHARS),
    ...(over > 0 ? { responsePreviewTruncatedChars: over } : {}),
  }
}

const AUTHZ_ORACLE_BY_CLASS: Readonly<Record<string, LiveTenancyOracleId>> = {
  authz_tenancy: 'tenancy_canary',
  authz_rbac: 'intra_tenant_rbac_bfla',
}

interface RecordedAdjudicationPick {
  readonly term?: RecordedRequestExchange
  readonly oracle: LiveTenancyOracleId | null
  /** `{ adjudicationCandidatesTruncated }` when adjudicable candidates were left unscanned past the ceiling. */
  readonly truncation: { readonly adjudicationCandidatesTruncated?: number }
}

/**
 * Newest-first authenticated adjudicable exchange whose host persona evidence selects the oracle (or the hinted
 * authz oracle's newest candidate). Lazy scan bounded by `OPTION7_RECORDED_ADJUDICATION_MAX_CANDIDATES` (each
 * oracle selection is O(recorded exchanges)); the unscanned remainder is reported, never silently dropped.
 */
export function pickRecordedAdjudicationTerm(
  vulnClass: string | undefined,
  exchanges: readonly RecordedRequestExchange[],
  personas: ReadonlyMap<string, ResolvedPersona>,
): RecordedAdjudicationPick {
  const cls = bugClassFromVulnClassHint(vulnClass),
    hinted = cls ? AUTHZ_ORACLE_BY_CLASS[cls] : undefined
  const usable =
    cls && !hinted
      ? []
      : [...exchanges].reverse().filter(
          ex =>
            !isAnonPrincipal((ex.persona ?? '').trim().toLowerCase()) &&
            isAdjudicableTerminalStatus({
              method: ex.method,
              path: ex.pathAndQuery,
              headers: ex.requestHeaders,
              body: ex.requestJson ?? ex.requestBody,
              status: ex.status,
              responseHeaders: ex.responseHeaders,
              responseBody: ex.responseBody,
              responseJson: ex.responseJson,
            }),
        )
  const scan = Math.min(usable.length, OPTION7_RECORDED_ADJUDICATION_MAX_CANDIDATES),
    cut = usable.length - scan
  const truncation = cut > 0 ? { adjudicationCandidatesTruncated: cut } : {}
  for (let i = 0; i < scan; i++) {
    const ex = usable[i]!,
      o = selectSecondaryTenancyOracle(exchanges, personas, ex.exchangeId)
    if (o !== null && (!hinted || o === hinted))
      return { term: ex, oracle: hinted ?? o, truncation: {} }
  }
  return { ...(hinted && usable[0] ? { term: usable[0] } : {}), oracle: hinted ?? null, truncation }
}
