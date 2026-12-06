/**
 * Clean-twin precision gate for `query_differential` (`sqli_boolean` / `sqli_error` / `nosqli`) script proofs settled
 * by `verify_finding` (Mode A `oracle` + `script`, and Mode D scripts).
 *
 * The family confirms only from host-minted `hostBooleanPair` stamps judged by its custody kernel
 * (`adjudicateScriptNonAuthzCustody`, adjudicator path `v8_family_kernel`). A script proof the host settled any other
 * way (single-hop error-signature receipt, generic transcript adjudication, composite, or an unattributed result) is
 * a typed rejection, never a confirmation: a benign driver/package token in one JSON error response is not differential
 * proof. The host `submit_verify_script` seam reports the settling path as `adjudicatorPath`.
 */

/** The only host adjudicator path that may confirm a `query_differential` script proof. */
export const QUERY_DIFFERENTIAL_CUSTODY_PATH = 'v8_family_kernel'

/** Structural view of a host script-proof result (`NonAuthzScriptProofResult`). */
export interface ScriptProofCustodyView {
  readonly confirmed: boolean
  readonly reason: string
  readonly adjudicatorPath?: string
  readonly failedStage?: string
  readonly rejectedBy?: string
}

/**
 * Downgrade a confirmed script proof to a typed rejection when any of `families` (kernel families of the routing oracle
 * and the host-confirmed class) is `query_differential` and the proof was not settled by that family's custody
 * kernel. Every other result is returned unchanged.
 */
export function requireQueryDifferentialCustody<T extends ScriptProofCustodyView>(
  res: T,
  families: readonly (string | undefined)[],
): T {
  if (!res.confirmed || !families.includes('query_differential')) return res
  if (res.adjudicatorPath === QUERY_DIFFERENTIAL_CUSTODY_PATH) return res
  const path = res.adjudicatorPath ?? 'unattributed'
  return {
    ...res,
    confirmed: false,
    failedStage: 'query_differential_custody_missing',
    rejectedBy: 'kernel:query_differential',
    reason:
      `The script proof was settled by the ${path} path, not the query_differential host custody kernel; ` +
      'only host-stamped boolean pair rounds (ctx.prove.booleanDiff) can confirm this class.',
  }
}
