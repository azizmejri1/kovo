/**
 * Single authoritative family-specific `ctx.prove.*` recovery hints for non-AuthZ script proofs.
 *
 * Every non-AuthZ script rejection (`claims_missing`, receipt rejections, script errors, kernel rejections, and
 * custody gaps) renders its `nextHint` / `usageHint` from this table, so a `sqli_boolean` rejection always teaches
 * `ctx.prove.booleanDiff` and never the AuthZ `prove_access_boundary` / `ctx.prove.isolation` helpers. The
 * boolean example matches the host arm shaping in `verify/inline/differential-arg-shaping.ts`: shared top-level
 * request fields, `json` arm bodies, and host placeholders that mint and stamp the boolean pair. Each hint stays
 * at most 320 characters, the bound the tool layer applies.
 */
import { BOOLEAN_DIFF_SCRIPT_EXAMPLE } from '../inline/differential-arg-shaping.ts'
import type { NonAuthzOracleFamily } from '../inline/non-authz-dispatch.ts'

const FAMILY_HINT: Readonly<Record<NonAuthzOracleFamily, (oracle: string) => string>> =
  Object.freeze({
    query_differential: () =>
      `${BOOLEAN_DIFF_SCRIPT_EXAMPLE}: one persona/route, only <f> differs; host mints+stamps+replays it. Pass title.`,
    timing_dose: (oracle: string) =>
      `Run verify_finding({ oracle: "${oracle}", script }) using ctx.prove.timingDiff({ control, variant }) with ` +
      '{{delayToken}} for interleaved multi-dose trials.',
    compute_expr: (oracle: string) =>
      `Run verify_finding({ oracle: "${oracle}", script }) using ctx.prove.injection({ control, probe }) with {{expr}} ` +
      'in the probe so the host mints two independent arithmetic challenges + benign control.',
    oob_custody: (oracle: string) =>
      `Run verify_finding({ oracle: "${oracle}", script }) using ctx.prove.oob({ inject }) (host HMAC OOB token + inert control twin).`,
    browser_exec: (oracle: string) =>
      `No host browser-exec custody path exists for ${oracle} yet; keep it as an unconfirmed lead with ctx.browser evidence.`,
    protocol_state: (oracle: string) =>
      `Cite the http_send arms with verify_finding({ oracle: "${oracle}", exchangeIds }) so the host choreographs the ` +
      'protocol-state controls.',
  })

/** The family-specific recovery hint (no evidence suffix); `oracle` is the non-AuthZ oracle id it names. */
export function nonAuthzFamilyScriptHint(family: NonAuthzOracleFamily, oracle: string): string {
  return FAMILY_HINT[family](oracle)
}
