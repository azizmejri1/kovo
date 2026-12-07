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
import type { BooleanPairStyle } from '../../kernel/support/boolean-pair.ts'
import { classifyPersonaPrivilege } from '../../persona-privilege.ts'
import type { ExpressionConstructFamily } from '../../proof-receipt.ts'
import { asRecord } from '../../verify-claims.ts'
import {
  agreedControlVariantShared,
  expandSingleTemplateBooleanArgs,
} from './boolean-diff-placeholder-shaping.ts'
import {
  alignAbsentControlQueryParams,
  canonicalizeExpressionPlaceholders,
  encodeQueryHashInPath,
  expandSingleTemplateInjectionArgs,
  extractSharedQuery,
  mergeSharedQuery,
  normalizeParamsAlias,
  resolveInjectionArmCandidates,
} from './injection-arg-shaping.ts'
import {
  hasQueryObject,
  isGetLikeMethod,
  wrapGraphqlDocumentArm,
} from './request-document-shaping.ts'
import {
  cleanPersona,
  describeArgKeys,
  paramMapFromArmArgs,
  parseJsonSafe,
} from './verify-prove-handlers-shared.ts'

export { describeArgKeys }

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
  const getLike = isGetLikeMethod(shared.method)
  if (hasAny(rec, REQUEST_SHAPE_KEYS) || (queryArms && asRecord(rec.query))) return rec
  if (getLike && hasQueryObject(rec)) return rec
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

/** Shaped boolean arm -> `params` alias as URL query, GraphQL document as JSON body, shared top-level query merged. */
function finishDifferentialArm(
  shaped: unknown,
  sharedQuery: Record<string, unknown> | null,
): unknown {
  const rec = asRecord(shaped)
  if (!rec) return mergeSharedQuery(shaped, sharedQuery)
  const arm = wrapGraphqlDocumentArm(normalizeParamsAlias(rec))
  return typeof arm.query === 'string' ? arm : mergeSharedQuery(arm, sharedQuery)
}

/** Normalize a differential call to `{ control, variant, baseline? }` request arms, or explain the accepted shape. */
export function shapeDifferentialArgs(rawArgs: Record<string, unknown>): ShapedDifferentialArgs {
  const args = normalizeParamsAlias(rawArgs)
  const sharedQuery = extractSharedQuery(args)
  const present = (v: unknown): boolean => v !== undefined && v !== null
  const armOf = (slot: 'control' | 'variant' | 'baseline'): unknown => {
    if (present(args[slot])) return args[slot]
    const alias = ARM_ALIASES[slot].find(k => present(args[k]))
    if (alias) return args[alias]
    const objectAlias = slot === 'baseline' ? undefined : OBJECT_ONLY_ALIASES[slot]
    return objectAlias && asRecord(args[objectAlias]) ? args[objectAlias] : undefined
  }
  const shared = sharedRequest(args)
  let workArgs = args
  let control = armOf('control')
  let variant = armOf('variant')
  if (!present(control) && !present(variant)) {
    const expanded = expandSingleTemplateBooleanArgs(args, shared)
    if (expanded) {
      workArgs = expanded
      control = expanded.control
      variant = expanded.variant
    }
  }
  if (!present(control) || !present(variant)) {
    return {
      ok: false,
      error:
        'prove_boolean_or_timing_diff (ctx.prove.booleanDiff / timingDiff) requires `control` and `variant` arms ' +
        `(aliases trueArm / falseArm); got keys [${describeArgKeys(rawArgs)}]. Example: ${BOOLEAN_DIFF_SCRIPT_EXAMPLE}. ` +
        'Top-level method/path/persona/headers are shared by every arm; an arm is a path, a request ' +
        '{ path|url, method, json|body, headers, persona }, or just its JSON body.',
    }
  }
  const workShared = workArgs === args ? shared : sharedRequest(workArgs)
  const shapedControl = finishDifferentialArm(shapeArm(control, workShared), sharedQuery)
  const shapedVariant = finishDifferentialArm(shapeArm(variant, workShared), sharedQuery)
  const baseline = workArgs === args ? armOf('baseline') : (workArgs.baseline ?? armOf('baseline'))
  let shapedBaseline: unknown
  if (present(baseline)) {
    const { shared: baseShared, agreedOrigin } = agreedControlVariantShared(
      workShared,
      shapedControl,
      shapedVariant,
      baseline,
    )
    shapedBaseline = finishDifferentialArm(shapeArm(baseline, baseShared), sharedQuery)
    const sbRec = asRecord(shapedBaseline)
    if (agreedOrigin && sbRec && sbRec.origin === undefined) {
      const targetStr = String(
        sbRec.url ?? sbRec.path ?? sbRec.pathAndQuery ?? sbRec.endpoint ?? sbRec.route ?? '',
      )
      if (!/^https?:\/\//i.test(targetStr)) shapedBaseline = { ...sbRec, origin: agreedOrigin }
    }
  }
  const baseObj = asRecord(workArgs.booleanBase)
  const shapedBooleanBase =
    baseObj &&
    Object.keys(baseObj).length > 0 &&
    !hasAny(baseObj, TARGET_KEYS) &&
    !hasAny(baseObj, ['method']) &&
    hasAny(workShared, TARGET_KEYS)
      ? finishDifferentialArm(shapeArm(baseObj, workShared), sharedQuery)
      : undefined
  return {
    ok: true,
    args: {
      ...workArgs,
      control: shapedControl,
      variant: shapedVariant,
      ...(present(baseline) ? { baseline: shapedBaseline } : {}),
      ...(shapedBooleanBase !== undefined ? { booleanBase: shapedBooleanBase } : {}),
    },
  }
}

/**
 * Normalize a `prove.injection` call to `{ control, probe }` request arms sharing the top-level request, or explain
 * the accepted shape. Body-only arms (`controlBody` / `probeBody`) inherit the shared route, method and persona.
 */
export function shapeInjectionArgs(args: Record<string, unknown>): ShapedDifferentialArgs {
  const present = (v: unknown): boolean => v !== undefined && v !== null
  const normArgs = normalizeParamsAlias(args)
  const shared = sharedRequest(normArgs)
  const sharedQuery = extractSharedQuery(normArgs)
  const prepArm = (arm: unknown, canon: boolean): unknown => {
    const base = canon ? canonicalizeExpressionPlaceholders(arm) : arm
    const pre = asRecord(base) ? normalizeParamsAlias(base as Record<string, unknown>) : base
    const shaped = shapeArm(pre, shared, true)
    const post = asRecord(shaped) ? normalizeParamsAlias(shaped as Record<string, unknown>) : shaped
    return encodeQueryHashInPath(mergeSharedQuery(post, sharedQuery))
  }
  const { control: rawControl, probe: rawProbe } = resolveInjectionArmCandidates(normArgs)
  const shapedProbe = present(rawProbe) ? prepArm(rawProbe, true) : undefined
  const expanded = expandSingleTemplateInjectionArgs(
    normArgs,
    shared,
    sharedQuery,
    shapedProbe,
    rawControl,
  )
  if (expanded) return { ok: true, args: { ...normArgs, ...expanded } }
  if (!present(rawControl) || !present(rawProbe)) {
    return {
      ok: false,
      error:
        'prove_injection_differential (ctx.prove.injection) requires `control` and `probe` arms (aliases ' +
        `controlArm / probeArm / variant, or controlBody / probeBody with a shared route); got keys ` +
        `[${describeArgKeys(args)}]. Example: ${INJECTION_SCRIPT_EXAMPLE}.`,
    }
  }
  const control = alignAbsentControlQueryParams(prepArm(rawControl, false), shapedProbe)
  return { ok: true, args: { ...normArgs, control, probe: shapedProbe } }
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

/** Host-minted boolean differential placeholders replaced per candidate style. */
export const BOOLEAN_PLACEHOLDERS: readonly string[] = Object.freeze([
  '{{boolBase}}',
  '{{boolTrue}}',
  '{{boolFalse}}',
  '{{boolTrueSuffix}}',
  '{{boolFalseSuffix}}',
])

export type PlaceholderLeafEmbedding =
  | 'json_string'
  | 'json_array_element'
  | 'json_key'
  | 'path_query'
  | 'raw_body'

export interface PlaceholderLeafLocation {
  readonly path: string
  readonly embedding: PlaceholderLeafEmbedding
}

const hasBoolPlaceholder = (text: string): boolean =>
  BOOLEAN_PLACEHOLDERS.some(p => text.includes(p))

function armShapeForParamMap(arm: unknown): Record<string, unknown> | null {
  if (typeof arm === 'string') return { path: arm }
  const rec = asRecord(arm)
  if (!rec) return null
  const rawPath = rec.path ?? rec.url ?? rec.pathAndQuery ?? rec.endpoint ?? rec.route
  let path = typeof rawPath === 'string' && rawPath.trim() ? rawPath.trim() : '/'
  const query = asRecord(rec.query)
  if (query) {
    const params = new URLSearchParams()
    for (const [k, v] of Object.entries(query)) {
      for (const item of Array.isArray(v) ? v : [v]) {
        if (isScalar(item)) params.append(k, String(item))
      }
    }
    const qs = params.toString()
    if (qs) path = `${path}${path.includes('?') ? '&' : '?'}${qs}`
  }
  const rawBody =
    rec.body !== undefined
      ? rec.body
      : rec.jsonBody !== undefined
        ? rec.jsonBody
        : rec.json !== undefined
          ? rec.json
          : rec.textBody
  const body =
    typeof rawBody === 'string'
      ? rawBody
      : rawBody !== undefined && rawBody !== null
        ? JSON.stringify(rawBody)
        : undefined
  return { path, ...(body !== undefined ? { body } : {}) }
}

/**
 * Walk an already size-bounded parsed JSON value completely (no depth/index clipping) for a placeholder
 * object key; `seen` guards against cyclic object graphs from non-JSON callers.
 */
function findPlaceholderJsonKey(
  val: unknown,
  prefix = '',
  seen: WeakSet<object> = new WeakSet<object>(),
): string | null {
  if (val === null || typeof val !== 'object' || seen.has(val)) return null
  seen.add(val)
  if (Array.isArray(val)) {
    for (let i = 0; i < val.length; i += 1) {
      const hit = findPlaceholderJsonKey(val[i], `${prefix}[${i}]`, seen)
      if (hit) return hit
    }
    return null
  }
  for (const [k, child] of Object.entries(val as Record<string, unknown>)) {
    const next = prefix ? `${prefix}.${k}` : k
    if (hasBoolPlaceholder(k)) return `body:${next}`
    const hit = findPlaceholderJsonKey(child, next, seen)
    if (hit) return hit
  }
  return null
}

/**
 * Inspect the placeholder leaf across one or more shaped/normalized arms using `paramMapFromArmArgs`
 * flattening so style inference and arm-identity parity agree on the exact differing leaf path and embedding.
 */
export function locatePlaceholderLeaf(...arms: readonly unknown[]): PlaceholderLeafLocation | null {
  for (const arm of arms) {
    const norm = armShapeForParamMap(arm)
    if (!norm) continue
    const params = paramMapFromArmArgs(norm)
    const bodyStr = typeof norm.body === 'string' ? norm.body : ''
    const parsed = bodyStr.trim() ? parseJsonSafe(bodyStr) : undefined
    const isJsonBody = Boolean(parsed && typeof parsed === 'object')
    for (const [key, value] of Object.entries(params)) {
      if (hasBoolPlaceholder(key)) {
        const embedding: PlaceholderLeafEmbedding = !key.startsWith('body:')
          ? 'path_query'
          : isJsonBody
            ? 'json_key'
            : 'raw_body'
        return { path: key, embedding }
      }
      if (hasBoolPlaceholder(value)) {
        if (!key.startsWith('body:')) return { path: key, embedding: 'path_query' }
        if (isJsonBody) {
          return {
            path: key,
            embedding: key.endsWith(']') ? 'json_array_element' : 'json_string',
          }
        }
        return { path: key, embedding: 'raw_body' }
      }
    }
    if (isJsonBody) {
      const keyPath = findPlaceholderJsonKey(parsed)
      if (keyPath) return { path: keyPath, embedding: 'json_key' }
    }
    const pathStr = typeof norm.path === 'string' ? norm.path : ''
    if (hasBoolPlaceholder(pathStr)) return { path: 'path', embedding: 'path_query' }
    if (bodyStr && hasBoolPlaceholder(bodyStr)) return { path: 'body:$', embedding: 'raw_body' }
  }
  return null
}

/** Deterministic 3-style candidate ladder ordered by placeholder leaf embedding. */
export function booleanStyleLadderForEmbedding(
  embedding: PlaceholderLeafEmbedding | null | undefined,
): readonly BooleanPairStyle[] {
  if (embedding === 'json_string' || embedding === 'json_array_element') {
    return ['single_quote', 'double_quote', 'numeric']
  }
  return ['numeric', 'single_quote', 'double_quote']
}

/** Exact accepted `booleanStyle` values (plus the `single` / `double` shorthand aliases). */
export const VALID_BOOLEAN_STYLES: readonly BooleanPairStyle[] = [
  'numeric',
  'single_quote',
  'double_quote',
]

const BOOLEAN_STYLE_ALIASES: Readonly<Record<string, BooleanPairStyle>> = {
  numeric: 'numeric',
  single_quote: 'single_quote',
  single: 'single_quote',
  double_quote: 'double_quote',
  double: 'double_quote',
}

export type ExplicitBooleanStyleParse =
  | { readonly ok: true; readonly style: BooleanPairStyle | null }
  | { readonly ok: false; readonly reason: string }

/**
 * Parse an explicit caller-supplied `booleanStyle` / `boolean_style`. Omitted / empty yields `style: null`
 * (run the ladder); any unrecognized value fails closed with a validation reason naming the valid styles.
 */
export function parseExplicitBooleanStyle(raw: unknown): ExplicitBooleanStyleParse {
  if (raw === undefined || raw === null) return { ok: true, style: null }
  const norm = typeof raw === 'string' ? raw.trim().toLowerCase() : null
  if (norm === '') return { ok: true, style: null }
  const style =
    norm !== null && Object.hasOwn(BOOLEAN_STYLE_ALIASES, norm)
      ? BOOLEAN_STYLE_ALIASES[norm]
      : undefined
  if (style) return { ok: true, style }
  return {
    ok: false,
    reason:
      `Invalid booleanStyle (${typeof raw}): expected one of ${VALID_BOOLEAN_STYLES.join(', ')} ` +
      '(or omit booleanStyle to let the host run the bounded style ladder).',
  }
}

const AUTHZ_VULN_CLASS_EXACT: ReadonlySet<string> = new Set([
  'authz',
  'bfla',
  'bola',
  'idor',
  'rbac',
  'tenancy',
  'tenancy_canary',
  'tenancy_visibility',
  'tenancy_context_swap',
  'tenancy_peer_unauth',
  'tenancy_secondary_fk',
  'cross_tenant_idor',
  'cross_tenant_write',
  'intra_tenant_rbac',
  'intra_tenant_rbac_bfla',
  'missing_authentication',
  'broken_access_control',
  'privilege_escalation',
])

/** True when `vulnClass` is omitted or names a non-AuthZ differential class (e.g. boolean/timing SQLi). */
export function isNonAuthzDifferentialClass(vulnClass: unknown): boolean {
  if (typeof vulnClass !== 'string' || !vulnClass.trim()) return true
  const norm = vulnClass
    .trim()
    .toLowerCase()
    .replace(/[\s-]+/g, '_')
  if (AUTHZ_VULN_CLASS_EXACT.has(norm)) return false
  return (
    !norm.startsWith('authz_') &&
    !norm.startsWith('tenancy_') &&
    !norm.startsWith('intra_tenant_') &&
    !norm.startsWith('cross_tenant_')
  )
}

/** Persona an arm request acts as (`persona` / `as` / `as_persona`); `null` = anonymous. */
export function armPersonaOf(arm: Record<string, unknown> | null | undefined): string | null {
  const v = arm ? (arm.persona ?? arm.as ?? arm.as_persona) : undefined
  return cleanPersona(v) ?? null
}

/** True when a pre-seeded persona (not a `cap:` handle or anon) is elevated per `persona-privilege.ts`. */
export function isPrivilegedDifferentialPersona(
  handle: string | null | undefined,
  roleLabel?: string | null,
  privilege?: string | null,
): boolean {
  const clean = cleanPersona(handle)
  if (!clean || /^cap:/i.test(clean)) return false
  return classifyPersonaPrivilege({
    handle: clean,
    roleLabel: roleLabel ?? null,
    privilege: privilege ?? null,
  }).elevated
}

/**
 * Advisory / rejection text for a non-AuthZ differential whose arms act as a privileged persona
 * (`classifyPersonaPrivilege` from `src/server/persona-privilege.ts`, zero kernel imports).
 */
export function privilegedPersonaAdvisory(persona: string | null): string | null {
  if (!persona || !isPrivilegedDifferentialPersona(persona)) return null
  return (
    `Arms act as privileged persona "${persona.slice(0, 48)}": the host proof receipt rejects a privileged ` +
    'base persona on non-AuthZ differentials ("base persona ... is forbidden"). Re-run with persona set to a ' +
    'non-owner member/peer persona (e.g. org_a_member) that reaches the same route, or anonymous ("anon" / ' +
    'omit persona) when the route is reachable anonymously.'
  )
}

export type BooleanPairCandidateOutcome =
  | 'resolved'
  | 'server_error'
  | 'client_error'
  | 'no_separation'
  | 'exchange_failed'

export interface BooleanPairCandidateEntry {
  readonly style: BooleanPairStyle
  readonly outcome: BooleanPairCandidateOutcome
  readonly baselineStatus: number | null
  readonly trueStatus: number | null
  readonly falseStatus: number | null
  readonly trueMatchesBaseline: boolean | null
  readonly falseDiffersFromTrue: boolean | null
}

export interface BooleanPairResolution {
  readonly style: BooleanPairStyle | null
  readonly persona: string | null
  readonly candidateMatrix: readonly BooleanPairCandidateEntry[]
}

/** Fail-fast rejection for privileged personas on non-AuthZ differentials (zero minted claims). */
export function privilegedPersonaRejectionResponse(input: {
  readonly mode: 'boolean' | 'timing'
  readonly endpoint: string | null
  readonly persona: string
  readonly transcriptSummary?: readonly Record<string, unknown>[]
}): Record<string, unknown> {
  const hint =
    privilegedPersonaAdvisory(input.persona) ??
    `Arms act as privileged persona "${input.persona.slice(0, 48)}": the host proof receipt rejects a ` +
      'privileged base persona on non-AuthZ differentials ("base persona ... is forbidden"). Retry with a ' +
      'non-owner member persona (e.g. org_a_member) or anonymous ("anon").'
  return {
    ok: false,
    confirmed: false,
    mode: input.mode,
    endpoint: input.endpoint,
    controlIds: [],
    variantIds: [],
    claims: [],
    stats: { reason: hint },
    exchanges: { control: [], variant: [] },
    rejectedBy: 'boolean_privileged_persona_forbidden',
    missingEvidence: ['non_privileged_persona'],
    hint,
    personaAdvisory: hint,
    booleanPairResolution: {
      style: null,
      persona: input.persona,
      candidateMatrix: [],
    } satisfies BooleanPairResolution,
    transcriptSummary: input.transcriptSummary ? [...input.transcriptSummary] : [],
  }
}

/** Fail-closed verdict when no candidate style in the bounded ladder resolved a valid boolean separation. */
export function unresolvedBooleanStyleVerdict(input: {
  readonly endpoint: string | null
  readonly rounds: number
  readonly differingParam: string | null
  readonly persona: string | null
  readonly leaf: PlaceholderLeafLocation | null
  readonly candidateMatrix: readonly BooleanPairCandidateEntry[]
  readonly stop: DifferentialRoundStop | null
  readonly kernelCustody?: unknown
  readonly transcriptSummary: readonly Record<string, unknown>[]
}): Record<string, unknown> {
  const matrix = input.candidateMatrix
  const hasServerErr = matrix.some(c => c.outcome === 'server_error')
  const hasClientErr = matrix.some(c => c.outcome === 'client_error')
  const allServerErr = matrix.length > 0 && matrix.every(c => c.outcome === 'server_error')
  const allClientErr = matrix.length > 0 && matrix.every(c => c.outcome === 'client_error')
  const missing = new Set<string>()
  if (input.stop?.kind === 'exchange_failed') missing.add('differential_round_aborted')
  if (hasServerErr) missing.add('arm_server_error')
  if (hasClientErr) missing.add('arm_client_error')
  missing.add('boolean_pair_style_unresolved')
  const rejectedBy =
    input.stop?.kind === 'exchange_failed'
      ? 'differential_round_aborted'
      : allServerErr
        ? 'arm_server_error'
        : allClientErr
          ? 'arm_client_error'
          : 'boolean_pair_style_unresolved'
  const triedStyles = matrix.map(c => c.style).join(', ') || 'none'
  const firstServerStatus = matrix
    .map(c => c.trueStatus ?? c.falseStatus ?? c.baselineStatus)
    .find(s => typeof s === 'number' && s >= 500)
  const firstClientStatus = matrix
    .map(c => c.trueStatus ?? c.falseStatus ?? c.baselineStatus)
    .find(s => typeof s === 'number' && s >= 400 && s < 500)
  const hint =
    input.stop?.kind === 'exchange_failed'
      ? differentialRoundStopDiagnostic(input.stop, input.rounds).hint
      : allServerErr
        ? `All candidate booleanStyle styles (${triedStyles}) returned HTTP ${firstServerStatus ?? 500} on an arm; ` +
          'the host stopped each failing style immediately without retrying. Verify booleanBase is accepted by the ' +
          'endpoint or pass an explicit booleanStyle matching the sink quoting context.'
        : allClientErr
          ? `All candidate booleanStyle styles (${triedStyles}) returned HTTP ${firstClientStatus ?? 400} on an arm; ` +
            'the host advanced without retrying. Verify the request shape, booleanBase value, and explicit booleanStyle.'
          : `Tried candidate booleanStyle styles (${triedStyles}) without observing 2xx baseline≈true≠false separation; ` +
            'endpoint appears parameterized or requires an explicit booleanStyle / different booleanBase.'
  return {
    ok: false,
    confirmed: false,
    mode: 'boolean',
    endpoint: input.endpoint,
    controlIds: [],
    variantIds: [],
    claims: [],
    ...(input.kernelCustody ? { kernelCustody: input.kernelCustody } : {}),
    stats: {
      reason: hint,
      roundsRequested: input.rounds,
      roundsCompleted: 0,
      ...(input.differingParam ? { differingParam: input.differingParam } : {}),
      ...(input.leaf
        ? { placeholderPath: input.leaf.path, placeholderEmbedding: input.leaf.embedding }
        : {}),
    },
    exchanges: { control: [], variant: [] },
    rejectedBy,
    missingEvidence: [...missing],
    hint,
    booleanPairResolution: {
      style: null,
      persona: input.persona,
      candidateMatrix: matrix,
    } satisfies BooleanPairResolution,
    transcriptSummary: [...input.transcriptSummary],
  }
}

/** Why a differential stopped issuing rounds early (host-observed; never a worker claim). */
export type DifferentialRoundStop =
  | { readonly kind: 'server_error'; readonly round: number; readonly status: number }
  | { readonly kind: 'client_error'; readonly round: number; readonly status: number }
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
  if (stop.kind === 'client_error')
    return {
      token: 'arm_client_error',
      hint:
        `An arm returned HTTP ${stop.status} in round ${stop.round} (${done}); the host stopped issuing rounds ` +
        'because a 4xx arm cannot confirm a boolean differential. Check booleanStyle, booleanBase, and request shape.',
    }
  return {
    token: 'differential_round_aborted',
    hint:
      `Round ${stop.round} exchange failed (${done}): ${stop.error.slice(0, 160)}. A differential needs a baseline ` +
      'plus >=2 complete paired true/false rounds; wait for the route to recover (or fix the arm that errors) ' +
      'and re-run the whole call. Partial rounds never confirm.',
  }
}
