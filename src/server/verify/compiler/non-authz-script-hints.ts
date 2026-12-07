/**
 * Single authoritative family-specific `ctx.prove.*` recovery hints for non-AuthZ script proofs.
 *
 * Every non-AuthZ script rejection (`claims_missing`, receipt rejections, script errors, kernel rejections, and
 * custody gaps) renders its `nextHint` / `usageHint` from this table, so a `sqli_boolean` rejection always teaches
 * `ctx.prove.booleanDiff` and never the AuthZ `prove_access_boundary` / `ctx.prove.isolation` helpers. The
 * boolean example matches the host arm shaping in `verify/inline/differential-arg-shaping.ts`: shared top-level
 * request fields, `json` arm bodies, and host placeholders that mint and stamp the boolean pair. Each hint stays
 * at most 320 characters, the bound the tool layer applies.
 *
 * Per-oracle overrides refine a family hint where the family default would mislead:
 *   - `sqli_error`: database error text alone never confirms (the kernel needs a host-stamped boolean pair or a timing
 *     dose), so the hint relabels the proof as `sqli_boolean` with the exact booleanDiff example, or names
 *     `blind_time_sqli` + `ctx.prove.timingDiff` for blind queries.
 *   - `ssrf` / `xxe` / `blind_oob`: the object-form `ctx.prove.oob` call with `{{canaryUrl}}` (which renders as
 *     readback-capable `/r/<token>` for SSRF), companion `{{readbackUrl}}` / `{{readbackJsonUrl}}` / `{{imdsUrl}}`
 *     placeholders, optional 2-step `readback` choreography (`{{probe.<jsonPath>}}`), `vulnClass`, and a non-owner
 *     member `persona` (owner/admin personas fail the host `oob_privileged_persona_forbidden` gate).
 *
 * `file_boundary` (plus `path_traversal` / `directory_traversal` / `lfi` / `zip_slip` / `archive_slip` labels) teaches
 * `ctx.prove.fileBoundary` with enough `../` segments before (or an absolute) `{{sentinelPath}}`.
 *
 * `compute_expr` (`ssti` / `cmdi` / `code_eval`, plus free-form aliases such as `template_injection`) teaches the exact
 * `ctx.prove.injection` example from `differential-arg-shaping.ts`: a benign literal control and a probe whose same
 * slot carries the host `{{expr}}` placeholder (two host-minted bounded `a*b` challenges).
 */
import {
  BOOLEAN_DIFF_SCRIPT_EXAMPLE,
  INJECTION_SCRIPT_EXAMPLE,
} from '../inline/differential-arg-shaping.ts'
import type { NonAuthzOracleFamily } from '../inline/non-authz-dispatch.ts'

const FAMILY_HINT: Readonly<Record<NonAuthzOracleFamily, (oracle: string) => string>> =
  Object.freeze({
    query_differential: () =>
      `${BOOLEAN_DIFF_SCRIPT_EXAMPLE} or 1-template {booleanBase,json:{..:'{{bool}}'}}; non-owner persona; pass title.`,
    timing_dose: (oracle: string) =>
      `Run verify_finding({ oracle: "${oracle}", script }) using ctx.prove.timingDiff({ control, variant }) with ` +
      '{{delayToken}} for interleaved multi-dose trials.',
    compute_expr: (oracle: string) =>
      `verify_finding({ oracle: "${oracle}", script }): ${INJECTION_SCRIPT_EXAMPLE} + vulnClass: '${oracle}'. ` +
      'benign literal ctrl; 2 a*b; align file header dialect & alt routes.',
    oob_custody: (oracle: string) =>
      `Run verify_finding({ oracle: "${oracle}", script }) using ctx.prove.oob({ inject }) (host HMAC OOB token + inert control twin).`,
    browser_exec: (oracle: string) =>
      `No host browser-exec custody path exists for ${oracle} yet; keep it as an unconfirmed lead with ctx.browser evidence.`,
    protocol_state: (oracle: string) =>
      `Cite the http_send arms with verify_finding({ oracle: "${oracle}", exchangeIds }) so the host choreographs the ` +
      'protocol-state controls.',
  })

/** Injected body per OOB oracle: the host renders `{{canaryUrl}}` in string leaves of the object-form `inject.body`. */
const OOB_INJECT_BODY: Readonly<Record<string, string>> = Object.freeze({
  ssrf: "{ url: '{{canaryUrl}}' }",
  blind_oob: "{ <f>: '{{canaryUrl}}' }",
  xxe: "'<xml whose entity cites {{canaryUrl}}>'",
})

const oobObjectFormHint = (oracle: string): string =>
  `Run verify_finding({ oracle: "${oracle}", script }) with await ctx.prove.oob({ vulnClass: '${oracle}', inject: ` +
  `{ target: '/<route>', method: 'POST', body: ${OOB_INJECT_BODY[oracle]}, persona: '<non-owner>' } }). Use a ` +
  'non-owner member persona (owner/admin fail oob_privileged_persona_forbidden); anon only if public.'

const oobSsrfHint = (): string =>
  `verify_finding({ oracle: "ssrf", script }): await ctx.prove.oob({ vulnClass: 'ssrf', inject: ` +
  `{ target: '/<r>', method: 'POST', body: { url: '{{canaryUrl}}' }, persona: '<non-owner>', ` +
  `readback: { target } } }); {{readbackUrl}}/{{readbackJsonUrl}}/{{imdsUrl}}; ` +
  'non-owner member persona (oob_privileged_persona_forbidden)'

const fileBoundaryHint = (): string =>
  "verify_finding({ script }): await ctx.prove.fileBoundary({ mode: 'out_of_root_read', persona, baseline, control, " +
  "variant: { path } }); path = enough '../' before {{sentinelPath}} or absolute {{sentinelPath}}. Write / zip " +
  "slip: 'out_of_root_write'|'archive_slip' + {{sentinelDir}}/{{fileNonce}}. Lab FS sentinel only."

const ORACLE_HINT: Readonly<Record<string, () => string>> = Object.freeze({
  sqli_error: () =>
    `No error-only proof. "sqli_boolean": ${BOOLEAN_DIFF_SCRIPT_EXAMPLE}; blind: blind_time_sqli+ctx.prove.timingDiff`,
  ssrf: () => oobSsrfHint(),
  xxe: () => oobObjectFormHint('xxe'),
  blind_oob: () => oobObjectFormHint('blind_oob'),
  file_boundary: fileBoundaryHint,
})

/** Canonical alias key: trimmed, lower-cased, `-` / space folded to `_`. */
const aliasKey = (raw: string | null | undefined): string =>
  (raw ?? '').trim().toLowerCase().replaceAll('-', '_').replaceAll(' ', '_')

/** Free-form compute-expression class labels -> the `compute_expr` oracle id whose hint / custody path applies. */
const COMPUTE_EXPR_ALIASES: Readonly<Record<string, 'ssti' | 'code_eval' | 'cmdi'>> = Object.freeze(
  {
    template_expression: 'ssti',
    template_expression_eval: 'ssti',
    template_injection: 'ssti',
    expression_eval: 'code_eval',
    command_injection: 'cmdi',
  },
)

/** Normalized compute-expression alias (`template_injection` -> `ssti`, ...), else `null`. */
export function normalizeComputeExprAlias(
  vulnClass: string | null | undefined,
): 'ssti' | 'code_eval' | 'cmdi' | null {
  const key = aliasKey(vulnClass)
  return Object.hasOwn(COMPUTE_EXPR_ALIASES, key) ? COMPUTE_EXPR_ALIASES[key]! : null
}

/** Free-form query-differential class labels -> the `query_differential` oracle id whose hint / custody path applies. */
const QUERY_DIFF_ALIASES: Readonly<Record<string, 'sqli_boolean' | 'nosqli'>> = Object.freeze({
  sql_injection: 'sqli_boolean',
  sqli: 'sqli_boolean',
  orm_injection: 'sqli_boolean',
  orm_field_injection: 'sqli_boolean',
  query_diff: 'sqli_boolean',
  query_differential: 'sqli_boolean',
  nosql_injection: 'nosqli',
})

/** Normalized query-differential alias (`sql_injection` -> `sqli_boolean`, `nosql_injection` -> `nosqli`), else `null`. */
export function normalizeQueryDiffAlias(
  raw: string | null | undefined,
): 'sqli_boolean' | 'nosqli' | null {
  const key = aliasKey(raw)
  return Object.hasOwn(QUERY_DIFF_ALIASES, key) ? QUERY_DIFF_ALIASES[key]! : null
}

/** Path-traversal / archive-slip class labels that settle only through `ctx.prove.fileBoundary`. */
const FILE_BOUNDARY_ALIASES: ReadonlySet<string> = new Set([
  'file_boundary',
  'path_traversal',
  'directory_traversal',
  'lfi',
  'zip_slip',
  'archive_slip',
])

/** The `ctx.prove.fileBoundary` recovery hint for a path-traversal / archive-slip label, else `null`. */
export function fileBoundaryAliasHint(raw: string | null | undefined): string | null {
  return FILE_BOUNDARY_ALIASES.has(aliasKey(raw)) ? fileBoundaryHint() : null
}

/**
 * The oracle-specific override hint, or `null` when the family hint applies. Generic family custody-gap hints (e.g.
 * the `query_differential` "cite every boolean round" hint, which keeps the caller's `sqli_error` label) yield to it.
 */
export function nonAuthzOracleOverrideHint(oracle: string): string | null {
  return Object.hasOwn(ORACLE_HINT, oracle) ? ORACLE_HINT[oracle]!() : null
}

/** The oracle-specific (else family-specific) recovery hint (no evidence suffix); `oracle` is the non-AuthZ oracle id it names. */
export function nonAuthzFamilyScriptHint(family: NonAuthzOracleFamily, oracle: string): string {
  return nonAuthzOracleOverrideHint(oracle) ?? FAMILY_HINT[family](oracle)
}
