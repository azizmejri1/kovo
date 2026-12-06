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
 */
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

function shapeArm(arm: unknown, shared: Record<string, unknown>): unknown {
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
  if (hasAny(shared, TARGET_KEYS) && !hasAny(rec, REQUEST_SHAPE_KEYS)) rec = { json: rec }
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
