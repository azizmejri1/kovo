/**
 * Host arm shaping for `prove.boolean_or_timing_diff` (`ctx.prove.booleanDiff` / `ctx.prove.timingDiff` /
 * `prove_boolean_or_timing_diff`). This is the single place that defines which argument shapes the host accepts:
 *   - Arm aliases: `trueArm` / `falseArm` / `probe` (and object-valued `controlArm` / `probeArm`) for
 *     `control` / `variant`, and `baselineArm` for `baseline`.
 *   - Shared request: top-level `method` / `path|url|route|endpoint` / `persona` / `headers` / `origin`, a `request`
 *     object, or a request-shaped `booleanBase` object. Every arm inherits these fields unless it sets its own, so
 *     all arms share one persona, route and method.
 *   - Arm forms: a path string, a request `{ path|url, method, json|body, headers, persona }`, a `{ request }`
 *     wrapper, or just the JSON body itself when the shared request names the route.
 * Shaping only normalizes call shape. Arm identity parity, base-value parity, host pair minting and every kernel
 * check still run unchanged on the shaped arms. `BOOLEAN_DIFF_EXAMPLE_ARGS` is the documented example that the
 * hints render, and `tests/sys-contract-canary.test.ts` drives it through the host executor.
 *
 * `prove.injection` (`ctx.prove.injection` / `prove_injection_differential`) shares the same shaping primitives
 * (`shapeInjectionArgs`): arms `control` / `probe` (aliases `controlArm` / `probeArm` / `variant`, body-only
 * `controlBody` / `probeBody`), the same shared top-level request, and bare-object arm promotion. A bare arm object
 * becomes the query (`{ query }`) of a GET / HEAD route when every value is a scalar, else its JSON body.
 * `INJECTION_EXAMPLE_ARGS` is the documented compute-expression example the `compute_expr` hints render.
 */
import type { ExpressionConstructFamily } from '../../proof-receipt.ts'
import { isPrivilegedActorOrRole } from '../../v8-oracle-hydrate.ts'
import { asRecord } from '../../verify-claims.ts'

const TARGET_KEYS: readonly string[] = [
  'url',
  'path',
  'pathAndQuery',
  'endpoint',
  'route',
  'target',
  'origin',
]
/** Keys that make an arm object a request (target, method or body); an arm object with none of them is a bare JSON body. */
const REQUEST_SHAPE_KEYS: readonly string[] = [
  ...TARGET_KEYS,
  'method',
  'body',
  'json',
  'jsonBody',
  'textBody',
  'request',
]
/** Request fields a top-level call (or its `request` / request-shaped `booleanBase`) lends every arm. */
const SHARED_KEYS: readonly string[] = [
  ...TARGET_KEYS,
  'method',
  'headers',
  'persona',
  'as',
  'as_persona',
]
const ARM_ALIASES: Readonly<Record<'control' | 'variant' | 'baseline', readonly string[]>> =
  Object.freeze({
    control: ['trueArm', 'true_arm'],
    variant: ['falseArm', 'false_arm', 'probe'],
    baseline: ['baselineArm', 'baseline_arm'],
  })
/** Capability-arm names in the AuthZ helpers: aliased only when they carry a request object (never a handle string). */
const OBJECT_ONLY_ALIASES: Readonly<Record<'control' | 'variant', string>> = Object.freeze({
  control: 'controlArm',
  variant: 'probeArm',
})

/** Documented JSON-body POST boolean differential (host placeholders mint and stamp the pair; one field differs). */
export const BOOLEAN_DIFF_EXAMPLE_ARGS = Object.freeze({
  method: 'POST',
  path: '/<route>',
  persona: '<p>',
  booleanBase: '<base>',
  baseline: { json: { '<f>': '{{boolBase}}' } },
  control: { json: { '<f>': '{{boolTrue}}' } },
  variant: { json: { '<f>': '{{boolFalse}}' } },
})

/** Documented compute-expression differential: benign literal control vs. host `{{expr}}` probe in the same slot. */
export const INJECTION_EXAMPLE_ARGS = Object.freeze({
  method: 'GET',
  path: '/<route>',
  persona: '<p>',
  control: { query: { '<f>': 'kovo' } },
  probe: { query: { '<f>': '<syntax>{{expr}}<syntax>' } },
})

const literal = (v: unknown): string =>
  typeof v === 'string'
    ? `'${v}'`
    : v && typeof v === 'object'
      ? `{ ${Object.entries(v)
          .map(([k, x]) => `${k}: ${literal(x)}`)
          .join(', ')} }`
      : String(v)

/** `BOOLEAN_DIFF_EXAMPLE_ARGS` rendered as the exact `ctx.prove.booleanDiff(...)` call the hints teach. */
export const BOOLEAN_DIFF_SCRIPT_EXAMPLE = `await ctx.prove.booleanDiff(${literal(BOOLEAN_DIFF_EXAMPLE_ARGS)})`

/** `INJECTION_EXAMPLE_ARGS` rendered as the exact `ctx.prove.injection(...)` call the `compute_expr` hints teach. */
export const INJECTION_SCRIPT_EXAMPLE = `await ctx.prove.injection(${literal(INJECTION_EXAMPLE_ARGS)})`

const hasAny = (rec: Record<string, unknown>, keys: Iterable<string>): boolean => {
  for (const k of keys) if (rec[k] !== undefined) return true
  return false
}
const pick = (rec: Record<string, unknown>, keys: readonly string[]): Record<string, unknown> =>
  Object.fromEntries(keys.filter(k => rec[k] !== undefined).map(k => [k, rec[k]]))
/** Received argument key names (never values) for shape diagnostics. */
export function describeArgKeys(rec: Record<string, unknown>): string {
  // kovo-cap: render:diagnostic-key-name-list
  return Object.keys(rec)
    .slice(0, 10)
    .map(k => k.slice(0, 32))
    .join(', ')
}

function sharedRequest(args: Record<string, unknown>): Record<string, unknown> {
  const base = asRecord(args.booleanBase)
  const src = asRecord(args.request) ?? (base && hasAny(base, REQUEST_SHAPE_KEYS) ? base : null)
  return { ...(src ? pick(src, SHARED_KEYS) : {}), ...pick(args, SHARED_KEYS) }
}

const isScalar = (v: unknown): boolean =>
  typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean'

/**
 * Bare arm object -> request fields. Injection arms may also be request-shaped by an object `query`, and a bare
 * all-scalar object on a GET / HEAD route (the default method) is that route's query instead of a JSON body.
 */
function promoteBareArm(
  rec: Record<string, unknown>,
  shared: Record<string, unknown>,
  queryArms: boolean,
): Record<string, unknown> {
  if (hasAny(rec, REQUEST_SHAPE_KEYS) || (queryArms && asRecord(rec.query))) return rec
  const method = typeof shared.method === 'string' ? shared.method.trim().toUpperCase() : 'GET'
  const getLike = method === 'GET' || method === 'HEAD'
  return queryArms && getLike && Object.values(rec).every(isScalar) ? { query: rec } : { json: rec }
}

function shapeArm(arm: unknown, shared: Record<string, unknown>, queryArms = false): unknown {
  let rec = asRecord(arm)
  const inner = rec ? asRecord(rec.request) : null
  if (rec && inner && !hasAny(rec, TARGET_KEYS))
    rec = { ...inner, ...Object.fromEntries(Object.entries(rec).filter(([k]) => k !== 'request')) }
  if (Object.keys(shared).length === 0) return rec ?? arm
  const withoutTarget = Object.fromEntries(
    Object.entries(shared).filter(([k]) => !TARGET_KEYS.includes(k)),
  )
  if (typeof arm === 'string') return { ...withoutTarget, path: arm }
  if (!rec) return arm
  if (hasAny(shared, TARGET_KEYS)) rec = promoteBareArm(rec, shared, queryArms)
  const base = hasAny(rec, TARGET_KEYS) ? withoutTarget : shared
  const sharedHeaders = asRecord(base.headers)
  const armHeaders = asRecord(rec.headers)
  return {
    ...base,
    ...rec,
    ...(sharedHeaders && armHeaders ? { headers: { ...sharedHeaders, ...armHeaders } } : {}),
  }
}

export type ShapedDifferentialArgs =
  | { readonly ok: true; readonly args: Record<string, unknown> }
  | { readonly ok: false; readonly error: string }

/** Normalize a differential call to `{ control, variant, baseline? }` request arms, or explain the accepted shape. */
export function shapeDifferentialArgs(args: Record<string, unknown>): ShapedDifferentialArgs {
  const present = (v: unknown): boolean => v !== undefined && v !== null
  const armOf = (slot: 'control' | 'variant' | 'baseline'): unknown => {
    if (present(args[slot])) return args[slot]
    const alias = ARM_ALIASES[slot].find(k => present(args[k]))
    if (alias) return args[alias]
    const objectAlias = slot === 'baseline' ? undefined : OBJECT_ONLY_ALIASES[slot]
    return objectAlias && asRecord(args[objectAlias]) ? args[objectAlias] : undefined
  }
  const control = armOf('control')
  const variant = armOf('variant')
  if (!present(control) || !present(variant)) {
    return {
      ok: false,
      error:
        'prove_boolean_or_timing_diff (ctx.prove.booleanDiff / timingDiff) requires `control` and `variant` arms ' +
        `(aliases trueArm / falseArm); got keys [${describeArgKeys(args)}]. Example: ${BOOLEAN_DIFF_SCRIPT_EXAMPLE}. ` +
        'Top-level method/path/persona/headers are shared by every arm; an arm is a path, a request ' +
        '{ path|url, method, json|body, headers, persona }, or just its JSON body.',
    }
  }
  const shared = sharedRequest(args)
  const baseline = armOf('baseline')
  return {
    ok: true,
    args: {
      ...args,
      control: shapeArm(control, shared),
      variant: shapeArm(variant, shared),
      ...(present(baseline) ? { baseline: shapeArm(baseline, shared) } : {}),
    },
  }
}

const INJECTION_ARM_ALIASES: Readonly<Record<'control' | 'probe', readonly string[]>> =
  Object.freeze({
    control: ['control', 'controlArm', 'control_arm'],
    probe: ['probe', 'probeArm', 'probe_arm', 'variant'],
  })
const INJECTION_BODY_ALIASES: Readonly<Record<'control' | 'probe', readonly string[]>> =
  Object.freeze({
    control: ['controlBody', 'control_body'],
    probe: ['probeBody', 'probe_body'],
  })

/**
 * Normalize a `prove.injection` call to `{ control, probe }` request arms sharing the top-level request, or explain
 * the accepted shape. Body-only arms (`controlBody` / `probeBody`) inherit the shared route, method and persona.
 */
export function shapeInjectionArgs(args: Record<string, unknown>): ShapedDifferentialArgs {
  const present = (v: unknown): boolean => v !== undefined && v !== null
  const armOf = (slot: 'control' | 'probe'): unknown => {
    const alias = INJECTION_ARM_ALIASES[slot].find(k => present(args[k]))
    if (alias) return args[alias]
    const bodyKey = INJECTION_BODY_ALIASES[slot].find(k => args[k] !== undefined)
    return bodyKey ? { body: args[bodyKey] } : undefined
  }
  const control = armOf('control')
  const probe = armOf('probe')
  if (!present(control) || !present(probe)) {
    return {
      ok: false,
      error:
        'prove_injection_differential (ctx.prove.injection) requires `control` and `probe` arms (aliases ' +
        `controlArm / probeArm / variant, or controlBody / probeBody with a shared route); got keys ` +
        `[${describeArgKeys(args)}]. Example: ${INJECTION_SCRIPT_EXAMPLE}.`,
    }
  }
  const shared = sharedRequest(args)
  return {
    ok: true,
    args: {
      ...args,
      control: shapeArm(control, shared, true),
      probe: shapeArm(probe, shared, true),
    },
  }
}

/** Class labels whose `prove.injection` proof is a host-minted compute-expression differential (`{{expr}}` required). */
const COMPUTE_EXPR_INTENTS: ReadonlySet<string> = new Set([
  'ssti',
  'cmdi',
  'command_injection',
  'code_eval',
  'expression',
  'template_injection',
  'template_expression',
  'template_expression_eval',
  'expression_eval',
])
const EXPRESSION_FAMILY_OF: Readonly<Record<string, ExpressionConstructFamily>> = Object.freeze({
  cmdi: 'cmdi',
  command_injection: 'cmdi',
  sqli: 'sqli',
  sqli_error: 'sqli',
  expression: 'expression',
  code_eval: 'expression',
  expression_eval: 'expression',
})

/**
 * Expression intent of a `prove.injection` call: its explicit `expressionFamily`, else its `vulnClass`. `computeIntent`
 * = the class confirms only through host-minted challenges; `family` = the construct family the host mints for
 * (`ssti` unless the label names another family).
 */
export function injectionExpressionIntent(
  expressionFamily: string,
  vulnClass: string | undefined,
): {
  readonly label: string
  readonly computeIntent: boolean
  readonly family: ExpressionConstructFamily
} {
  const label = (expressionFamily || vulnClass || '').trim().toLowerCase().replaceAll('-', '_')
  return {
    label,
    computeIntent: COMPUTE_EXPR_INTENTS.has(label),
    family: Object.hasOwn(EXPRESSION_FAMILY_OF, label) ? EXPRESSION_FAMILY_OF[label]! : 'ssti',
  }
}

/** Operand-free rejection summary of a host-minted expression differential (never the expected output or operands). */
export function computeExprRejectionReason(
  family: ExpressionConstructFamily,
  kernelReasonCode: string,
  missingEvidence: readonly string[],
): string {
  return (
    `Host-minted ${family} expression differential not confirmed (kernel: ${kernelReasonCode}); missing evidence: ` +
    `${missingEvidence.join(', ') || 'none'}. Keep the control a benign literal in the same slot the probe wraps ` +
    'around {{expr}}, and keep every arm a 2xx request.'
  )
}

/** Persona an arm request acts as (`persona` / `as` / `as_persona`); `null` = anonymous. */
export function armPersonaOf(arm: Record<string, unknown> | null | undefined): string | null {
  const v = arm ? (arm.persona ?? arm.as ?? arm.as_persona) : undefined
  return typeof v === 'string' && v.trim() ? v.trim() : null
}

/**
 * Advisory for a non-AuthZ differential whose arms act as a privileged persona (the receipt kernel's own
 * `isPrivilegedActorOrRole` classifier). The recorded `ctx.prove` claim is settled by the attacker-origin rule,
 * which rejects a privileged same-tenant base persona; this names the fix BEFORE that rejection. Advisory only:
 * verdicts are unchanged (a cross-tenant owner can be a legitimate attacker, and only the kernel knows the tenant).
 */
export function privilegedPersonaAdvisory(persona: string | null): string | null {
  if (!persona || !isPrivilegedActorOrRole(persona, null)) return null
  return (
    `Arms act as privileged persona "${persona.slice(0, 48)}": the host proof receipt rejects a privileged ` +
    'base persona on non-AuthZ differentials ("base persona ... is forbidden"). Re-run with persona set to a ' +
    'non-owner member/peer persona (e.g. org_a_member) that reaches the same route, or omit persona when the ' +
    'route is reachable anonymously.'
  )
}

/** Why a differential stopped issuing rounds early (host-observed; never a worker claim). */
export type DifferentialRoundStop =
  | { readonly kind: 'server_error'; readonly round: number; readonly status: number }
  | { readonly kind: 'exchange_failed'; readonly round: number; readonly error: string }

/** `missingEvidence` token + actionable hint for an early-stopped differential (both arms keep their stamps). */
export function differentialRoundStopDiagnostic(
  stop: DifferentialRoundStop,
  requested: number,
): { readonly token: string; readonly hint: string } {
  const done = `${stop.round - 1}/${requested} rounds completed`
  if (stop.kind === 'server_error')
    return {
      token: 'arm_server_error',
      hint:
        `An arm returned HTTP ${stop.status} in round ${stop.round} (${done}); the host stopped issuing rounds ` +
        'because a server-error arm never confirms and repeated 5xx responses trip the route breaker. Keep every ' +
        'arm a well-formed request: match booleanStyle (numeric / single_quote / double_quote) to how the field ' +
        'is embedded, keep booleanBase a value the endpoint accepts, and check the baseline arm returns 2xx alone.',
    }
  return {
    token: 'differential_round_aborted',
    hint:
      `Round ${stop.round} exchange failed (${done}): ${stop.error.slice(0, 160)}. A differential needs a baseline ` +
      'plus >=2 complete paired true/false rounds; wait for the route to recover (or fix the arm that errors) ' +
      'and re-run the whole call. Partial rounds never confirm.',
  }
}
