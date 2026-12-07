/**
 * Pure non-kernel ergonomic shaping & canonicalization helpers for `ctx.prove.booleanDiff`:
 *   - Canonical placeholder alias normalization (`{{true}}`/`{{bool_true}}`/`{{ booleanTrue }}` -> `{{boolTrue}}`, etc.)
 *   - Single-template expansion (Form 1: `{{bool}}` / `{{boolPair}}`; Form 2: concrete template + `param`/`slot`)
 *   - Agreed `control`/`variant` envelope inheritance for `baseline`
 *   - Redundant base-echo / quote-delimiter inference (`status'` -> `single_quote`)
 *   - Baseline identity parity that permits `baseline[param] === control[param] | variant[param]` while enforcing
 *     strict identity on origin, method, path, persona, session, capability, and every non-injected parameter.
 *
 * Every normalized result still produces whole-leaf `{{boolBase}}`/`{{boolTrue}}`/`{{boolFalse}}` arms routed
 * through the untouched confirmation kernel (`mintHostBooleanPair`, `verifyBooleanArmBaseParity`, `query_differential`).
 */
import type { BooleanPairStyle } from '../../kernel/support/boolean-pair.ts'
import {
  parseStandaloneBooleanPredicate,
  stripBooleanPredicateSuffix,
} from '../../proof-kernel/boolean-differential.ts'
import { exactPathnameOf } from '../../proof-receipt.ts'
import { asRecord } from '../../verify-claims.ts'
import { GRAPHQL_DOCUMENT_KEYS, wrapGraphqlDocumentArm } from './request-document-shaping.ts'
import { paramMapFromArmArgs, parseJsonSafe } from './verify-prove-handlers-shared.ts'

const ALIAS_RULES: readonly (readonly [RegExp, string])[] = Object.freeze([
  [/\{\{\s*(?:bool[_-]?base|boolean[_-]?base|base)\s*\}\}/gi, '{{boolBase}}'],
  [/\{\{\s*(?:bool[_-]?true|boolean[_-]?true|true)\s*\}\}/gi, '{{boolTrue}}'],
  [/\{\{\s*(?:bool[_-]?false|boolean[_-]?false|false)\s*\}\}/gi, '{{boolFalse}}'],
  [
    /\{\{\s*(?:bool[_-]?true[_-]?suffix|boolean[_-]?true[_-]?suffix|true[_-]?suffix)\s*\}\}/gi,
    '{{boolTrueSuffix}}',
  ],
  [
    /\{\{\s*(?:bool[_-]?false[_-]?suffix|boolean[_-]?false[_-]?suffix|false[_-]?suffix)\s*\}\}/gi,
    '{{boolFalseSuffix}}',
  ],
])

const BASE_PAIR_DELIM_RE =
  /\{\{boolBase\}\}\s*(['"])\s*(?:(?:AND|OR|&&|\|\|)\s*)?\{\{bool(?:True|False)(?:Suffix)?\}\}/i

const BASE_PAIR_COLLAPSE_RULES: readonly (readonly [RegExp, string])[] = Object.freeze([
  [
    /\{\{boolBase\}\}\s*(?:['"]\s*)?(?:(?:AND|OR|&&|\|\|)\s*)?\{\{boolTrue(?:Suffix)?\}\}/gi,
    '{{boolTrue}}',
  ],
  [
    /\{\{boolBase\}\}\s*(?:['"]\s*)?(?:(?:AND|OR|&&|\|\|)\s*)?\{\{boolFalse(?:Suffix)?\}\}/gi,
    '{{boolFalse}}',
  ],
])

const TRAILING_SQL_COMMENT_RE = /^\s*(?:--[^\r\n]*|#[^\r\n]*|\/\*[^*]{0,128}\*\/)\s*$/
const TRAILING_WORD_COMB_RE = /\s+(?:AND|OR)$/i
const TRAILING_SYM_COMB_RE = /\s*(?:&&|\|\|)$/

const SINGLE_SLOT_RE = /\{\{\s*(?:bool|bool[_-]?pair|boolean[_-]?pair)\s*\}\}/gi
const CANONICAL_TOKENS: readonly string[] = Object.freeze([
  '{{boolBase}}',
  '{{boolTrue}}',
  '{{boolFalse}}',
  '{{boolTrueSuffix}}',
  '{{boolFalseSuffix}}',
])
const TARGET_KEYS: readonly string[] = Object.freeze([
  'url',
  'path',
  'pathAndQuery',
  'endpoint',
  'route',
  'target',
  'origin',
])
const PATH_STRING_KEYS: readonly string[] = Object.freeze([
  'url',
  'path',
  'pathAndQuery',
  'endpoint',
  'route',
])
const TEMPLATE_REQUEST_KEYS: readonly string[] = Object.freeze([
  ...TARGET_KEYS,
  'method',
  'headers',
  'persona',
  'as',
  'as_persona',
  'query',
  'body',
  'json',
  'jsonBody',
  'textBody',
  'actionId',
  'action_id',
  'nextAction',
  'next_action',
])
const PAYLOAD_SCAN_KEYS: readonly string[] = Object.freeze([
  ...PATH_STRING_KEYS,
  'query',
  'json',
  'jsonBody',
  'body',
  'textBody',
])
const AGREED_ENVELOPE_KEYS: readonly string[] = Object.freeze([
  'method',
  'path',
  'url',
  'route',
  'endpoint',
  'origin',
])
const PERSONA_KEYS: readonly string[] = Object.freeze(['persona', 'as', 'as_persona'])

const hasAnyKey = (rec: Record<string, unknown>, keys: readonly string[]): boolean =>
  keys.some(k => rec[k] !== undefined)

const pickKeys = (rec: Record<string, unknown>, keys: readonly string[]): Record<string, unknown> =>
  Object.fromEntries(keys.filter(k => rec[k] !== undefined).map(k => [k, rec[k]]))

const isScalar = (v: unknown): v is string | number | boolean =>
  typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean'

const isFiniteScalar = (v: unknown): v is string | number | boolean =>
  typeof v === 'string' || typeof v === 'boolean' || (typeof v === 'number' && Number.isFinite(v))

export type ScalarBaseExtraction =
  | { readonly kind: 'scalar'; readonly value: string }
  | { readonly kind: 'array_invalid' }
  | { readonly kind: 'none' }

/**
 * Extract a scalar `booleanBase` from string, finite number, boolean, or a 1-element scalar array
 * (mirroring JSON filter `values: ['open']`). Empty arrays yield `scalar: ''` (triggers
 * `empty_boolean_base`); multi-element or non-scalar arrays yield `array_invalid`.
 */
export function extractScalarBaseValue(raw: unknown): ScalarBaseExtraction {
  if (typeof raw === 'string') return { kind: 'scalar', value: raw }
  if (typeof raw === 'boolean' || (typeof raw === 'number' && Number.isFinite(raw))) {
    return { kind: 'scalar', value: String(raw) }
  }
  if (Array.isArray(raw)) {
    if (raw.length === 0) return { kind: 'scalar', value: '' }
    if (raw.length === 1 && isFiniteScalar(raw[0])) {
      return { kind: 'scalar', value: String(raw[0]) }
    }
    return { kind: 'array_invalid' }
  }
  return { kind: 'none' }
}

const mergeHeaders = (
  base: Record<string, unknown>,
  rec: Record<string, unknown>,
): Record<string, unknown> => {
  const bh = asRecord(base.headers)
  const rh = asRecord(rec.headers)
  return bh && rh ? { headers: { ...bh, ...rh } } : {}
}

function normalizeBooleanAliases(raw: string): string {
  let out = raw
  for (const [pattern, replacement] of ALIAS_RULES) {
    out = out.replace(pattern, replacement)
  }
  return out
}

/**
 * Extract the SQL quote delimiter style (`'` -> `single_quote`, `"` -> `double_quote`) embedded
 * between `{{boolBase}}` and a following boolean placeholder token before base-pair collapsing.
 */
export function extractBasePairDelimiterStyle(raw: string): BooleanPairStyle | null {
  if (!raw.includes('{{')) return null
  const match = BASE_PAIR_DELIM_RE.exec(normalizeBooleanAliases(raw))
  if (!match) return null
  return match[1] === "'" ? 'single_quote' : 'double_quote'
}

/**
 * Normalize unambiguous LLM boolean-placeholder spellings (case, underscores/hyphens, inner whitespace,
 * and redundant `{{boolBase}}` + delimiter/combinator + suffix/full pairings) into the 5 canonical
 * host placeholder tokens.
 */
export function canonicalizeBooleanPlaceholders(raw: string): string {
  if (!raw.includes('{{')) return raw
  let out = normalizeBooleanAliases(raw)
  for (const [pattern, replacement] of BASE_PAIR_COLLAPSE_RULES) {
    out = out.replace(pattern, replacement)
  }
  return out
}

/**
 * Strip a pure trailing SQL comment suffix (`--...`, `#...`, or bounded block comment) from a
 * placeholder suffix after symmetric affix parity has already been verified.
 */
export function stripTrailingSqlComment(rawSuf: string): string {
  return TRAILING_SQL_COMMENT_RE.test(rawSuf) ? '' : rawSuf
}

function peelTrailingSqlCombinator(trimmedEnd: string): {
  readonly peeled: string
  readonly hadCombinator: boolean
} {
  if (TRAILING_WORD_COMB_RE.test(trimmedEnd)) {
    return { peeled: trimmedEnd.replace(TRAILING_WORD_COMB_RE, '').trimEnd(), hadCombinator: true }
  }
  if (TRAILING_SYM_COMB_RE.test(trimmedEnd)) {
    return { peeled: trimmedEnd.replace(TRAILING_SYM_COMB_RE, '').trimEnd(), hadCombinator: true }
  }
  return { peeled: trimmedEnd, hadCombinator: false }
}

/** True when a placeholder prefix ends with a SQL quote delimiter (`'`/`"`) or boolean combinator. */
export function hasTrailingSqlDelimiterOrCombinator(rawPre: string): boolean {
  const trimmed = rawPre.trimEnd()
  if (!trimmed) return false
  return (
    trimmed.endsWith("'") ||
    trimmed.endsWith('"') ||
    peelTrailingSqlCombinator(trimmed).hadCombinator
  )
}

function matchBaseWithQuote(
  candidate: string,
  expectedBase: string,
): { readonly base: string; readonly style: BooleanPairStyle | null } | null {
  if (candidate === expectedBase) return { base: expectedBase, style: null }
  if (!expectedBase.endsWith("'") && candidate === `${expectedBase}'`) {
    return { base: expectedBase, style: 'single_quote' }
  }
  if (!expectedBase.endsWith('"') && candidate === `${expectedBase}"`) {
    return { base: expectedBase, style: 'double_quote' }
  }
  return null
}

/**
 * Match a placeholder prefix against an expected base value, tolerating trailing whitespace, an
 * optional SQL quote delimiter (`'` -> `single_quote`, `"` -> `double_quote`), and at most one
 * trailing SQL boolean combinator (`AND`/`OR`/`&&`/`||`).
 */
export function inferDelimiterStyle(
  rawPre: string,
  expectedBase: string,
): { readonly base: string; readonly style: BooleanPairStyle | null } | null {
  if (!expectedBase.trim()) return null
  const trimmed = rawPre.trimEnd()
  const direct = matchBaseWithQuote(trimmed, expectedBase)
  if (direct) return direct
  const { peeled, hadCombinator } = peelTrailingSqlCombinator(trimmed)
  return hadCombinator ? matchBaseWithQuote(peeled, expectedBase) : null
}

/**
 * Infer `{ base, style }` from an unanchored placeholder prefix ONLY when it ends with an explicit
 * SQL quote delimiter (`'`/`"`) or a single SQL boolean combinator. Never matches semantic prefixes
 * (e.g. `ns:`) or multi-clause predicate prefixes.
 */
export function inferUnanchoredDelimiterPrefix(
  rawPre: string,
): { readonly base: string; readonly style: BooleanPairStyle | null } | null {
  const trimmed = rawPre.trimEnd()
  if (!trimmed) return null
  const { peeled, hadCombinator } = peelTrailingSqlCombinator(trimmed)
  let base = peeled
  let style: BooleanPairStyle | null = null
  if (peeled.endsWith("'")) {
    base = peeled.slice(0, -1)
    style = 'single_quote'
  } else if (peeled.endsWith('"')) {
    base = peeled.slice(0, -1)
    style = 'double_quote'
  } else if (!hadCombinator) {
    return null
  }
  if (!base.trim()) return null
  if (peelTrailingSqlCombinator(base.trimEnd()).hadCombinator) return null
  if (
    stripBooleanPredicateSuffix(base).predicateTruth !== null ||
    parseStandaloneBooleanPredicate(base) !== null
  ) {
    return null
  }
  return { base, style }
}

/**
 * Verify baseline arm identity parity against control/variant arms: origin, method, path, persona,
 * session, capability, and every parameter OTHER than `differingParam` must match identically.
 * `baselineArgs[differingParam]` may equal `controlArgs[differingParam]` or `variantArgs[differingParam]`.
 */
export function checkBaselineArmIdentityParity(
  defaultOrigin: string | undefined,
  baselineArgs: Record<string, unknown>,
  controlArgs: Record<string, unknown>,
  variantArgs: Record<string, unknown>,
  differingParam: string,
): { readonly ok: true } | { readonly ok: false; readonly reason: string } {
  const baseOrigin = String(baselineArgs.origin ?? defaultOrigin ?? '')
    .trim()
    .toLowerCase()
  const varOrigin = String(variantArgs.origin ?? defaultOrigin ?? '')
    .trim()
    .toLowerCase()
  if (baseOrigin !== varOrigin) {
    return {
      ok: false,
      reason: `origin mismatch (${baseOrigin || 'none'} vs ${varOrigin || 'none'})`,
    }
  }
  if (
    String(baselineArgs.method ?? 'GET').toUpperCase() !==
    String(variantArgs.method ?? 'GET').toUpperCase()
  ) {
    return {
      ok: false,
      reason: `method mismatch (${String(baselineArgs.method)} vs ${String(variantArgs.method)})`,
    }
  }
  const basePath = exactPathnameOf(String(baselineArgs.path ?? '/'))
  const varPath = exactPathnameOf(String(variantArgs.path ?? '/'))
  if (basePath !== varPath) {
    return { ok: false, reason: `path mismatch (${basePath} vs ${varPath})` }
  }
  if ((baselineArgs.persona ?? null) !== (variantArgs.persona ?? null)) {
    return {
      ok: false,
      reason: `persona mismatch (${String(baselineArgs.persona ?? 'anon')} vs ${String(variantArgs.persona ?? 'anon')})`,
    }
  }
  if ((baselineArgs.session ?? null) !== (variantArgs.session ?? null)) {
    return {
      ok: false,
      reason: `session mismatch (${String(baselineArgs.session ?? 'none')} vs ${String(variantArgs.session ?? 'none')})`,
    }
  }
  if (
    JSON.stringify(baselineArgs.capability ?? null) !==
    JSON.stringify(variantArgs.capability ?? null)
  ) {
    return { ok: false, reason: 'capability set mismatch across baseline and variant arms' }
  }
  const baseParams = paramMapFromArmArgs(baselineArgs)
  const ctlParams = paramMapFromArmArgs(controlArgs)
  const varParams = paramMapFromArmArgs(variantArgs)
  const allKeys = [
    ...new Set([...Object.keys(baseParams), ...Object.keys(ctlParams), ...Object.keys(varParams)]),
  ].sort()
  const mismatched = allKeys.filter(
    k => k !== differingParam && (baseParams[k] !== varParams[k] || baseParams[k] !== ctlParams[k]),
  )
  if (mismatched.length > 0) {
    return {
      ok: false,
      reason: `baseline differs on non-injected parameter(s): ${mismatched.join(', ')}`,
    }
  }
  return { ok: true }
}

const personaOfRec = (rec: Record<string, unknown> | null): unknown =>
  rec ? (rec.persona ?? rec.as ?? rec.as_persona) : undefined

const unwrappedRec = (arm: unknown): Record<string, unknown> | null => {
  const rec = asRecord(arm)
  if (!rec) return null
  const inner = asRecord(rec.request)
  return inner && !hasAnyKey(rec, TARGET_KEYS) ? { ...inner, ...rec } : rec
}

/**
 * Compute baseline shared envelope from top-level `shared` plus transport/identity fields that both
 * shaped `control` and `variant` agree on identically when `rawBaseline` omits them.
 */
export function agreedControlVariantShared(
  shared: Record<string, unknown>,
  shapedControl: unknown,
  shapedVariant: unknown,
  rawBaseline: unknown,
): { readonly shared: Record<string, unknown>; readonly agreedOrigin: string | null } {
  const cRec = asRecord(shapedControl)
  const vRec = asRecord(shapedVariant)
  if (!cRec || !vRec) return { shared, agreedOrigin: null }
  const bRec = unwrappedRec(rawBaseline)
  const out: Record<string, unknown> = { ...shared }
  const cPersona = personaOfRec(cRec)
  const vPersona = personaOfRec(vRec)
  if (cPersona !== undefined && cPersona === vPersona && !(bRec && hasAnyKey(bRec, PERSONA_KEYS))) {
    out.persona = cPersona
  }
  for (const k of AGREED_ENVELOPE_KEYS) {
    if (cRec[k] !== undefined && cRec[k] === vRec[k] && (!bRec || bRec[k] === undefined)) {
      out[k] = cRec[k]
    }
  }
  const agreedOrigin =
    typeof cRec.origin === 'string' && cRec.origin && cRec.origin === vRec.origin
      ? cRec.origin
      : null
  return { shared: out, agreedOrigin }
}

function countSingleSlots(value: unknown, seen: WeakSet<object> = new WeakSet()): number {
  if (typeof value === 'string') {
    SINGLE_SLOT_RE.lastIndex = 0
    return (value.match(SINGLE_SLOT_RE) ?? []).length
  }
  if (!value || typeof value !== 'object' || seen.has(value)) return 0
  seen.add(value)
  if (Array.isArray(value)) return value.reduce((n, item) => n + countSingleSlots(item, seen), 0)
  return Object.values(value as Record<string, unknown>).reduce<number>(
    (n, child) => n + countSingleSlots(child, seen),
    0,
  )
}

function replaceSingleSlots(value: unknown, token: string): unknown {
  if (typeof value === 'string') {
    SINGLE_SLOT_RE.lastIndex = 0
    return value.replace(SINGLE_SLOT_RE, token)
  }
  if (Array.isArray(value)) return value.map(item => replaceSingleSlots(item, token))
  if (value && typeof value === 'object') {
    return Object.fromEntries(
      Object.entries(value as Record<string, unknown>).map(([k, v]) => [
        k,
        replaceSingleSlots(v, token),
      ]),
    )
  }
  return value
}

function mergeWithShared(
  raw: unknown,
  shared: Record<string, unknown>,
): Record<string, unknown> | null {
  const withoutTarget = Object.fromEntries(
    Object.entries(shared).filter(([k]) => !TARGET_KEYS.includes(k)),
  )
  if (typeof raw === 'string' && raw.trim()) {
    return { ...withoutTarget, path: raw }
  }
  let rec = asRecord(raw)
  if (!rec) return null
  const inner = asRecord(rec.request)
  if (inner && !hasAnyKey(rec, TARGET_KEYS)) {
    rec = { ...inner, ...Object.fromEntries(Object.entries(rec).filter(([k]) => k !== 'request')) }
  }
  if (hasAnyKey(rec, TARGET_KEYS)) {
    return wrapGraphqlDocumentArm({ ...withoutTarget, ...rec, ...mergeHeaders(withoutTarget, rec) })
  }
  if (!hasAnyKey(shared, TARGET_KEYS)) return null
  const promoted =
    hasAnyKey(rec, ['method', 'body', 'json', 'jsonBody', 'textBody']) || asRecord(rec.query)
      ? rec
      : { json: rec }
  return wrapGraphqlDocumentArm({ ...shared, ...promoted, ...mergeHeaders(shared, promoted) })
}

function extractTemplateArm(
  args: Record<string, unknown>,
  shared: Record<string, unknown>,
  allowBooleanBaseTemplate: boolean,
): Record<string, unknown> | null {
  const explicit = args.armTemplate ?? args.template ?? args.request
  if (explicit !== undefined && explicit !== null) {
    return mergeWithShared(explicit, shared)
  }
  const hasTopTarget = hasAnyKey(args, TARGET_KEYS)
  const topKeys =
    typeof args.query === 'string'
      ? [...TEMPLATE_REQUEST_KEYS, ...GRAPHQL_DOCUMENT_KEYS]
      : TEMPLATE_REQUEST_KEYS
  const topLevel = hasTopTarget ? wrapGraphqlDocumentArm(pickKeys(args, topKeys)) : null
  const topHasPayload =
    topLevel !== null &&
    (hasAnyKey(topLevel, ['body', 'json', 'jsonBody', 'textBody']) ||
      asRecord(topLevel.query) ||
      PATH_STRING_KEYS.some(
        k => typeof topLevel[k] === 'string' && (topLevel[k] as string).includes('?'),
      ))
  if (allowBooleanBaseTemplate) {
    const baseRec = asRecord(args.booleanBase)
    if (baseRec) {
      if (!topLevel && hasAnyKey(baseRec, TARGET_KEYS)) {
        const withoutTarget = Object.fromEntries(
          Object.entries(shared).filter(([k]) => !TARGET_KEYS.includes(k)),
        )
        return { ...baseRec, ...withoutTarget, ...mergeHeaders(baseRec, withoutTarget) }
      }
      if (
        topLevel &&
        !topHasPayload &&
        !hasAnyKey(baseRec, TARGET_KEYS) &&
        !hasAnyKey(baseRec, ['method']) &&
        Object.keys(baseRec).length > 0
      ) {
        const payload =
          hasAnyKey(baseRec, ['body', 'json', 'jsonBody', 'textBody']) || asRecord(baseRec.query)
            ? baseRec
            : { json: baseRec }
        return { ...topLevel, ...payload }
      }
    }
  }
  if (topHasPayload || (topLevel !== null && countSingleSlots(topLevel) > 0)) return topLevel
  if (args.baseline !== undefined && args.baseline !== null) {
    const fromBaseline = mergeWithShared(args.baseline, shared)
    if (fromBaseline) return fromBaseline
  }
  return topLevel
}

type SlotHit =
  | { readonly kind: 'query'; readonly key: string; readonly value: string }
  | { readonly kind: 'json'; readonly segs: readonly string[]; readonly value: string }
  | { readonly kind: 'form'; readonly key: string; readonly value: string }
  | { readonly kind: 'raw_body'; readonly value: string }

function parseJsonBodyOf(arm: Record<string, unknown>): unknown {
  const raw = arm.json ?? arm.jsonBody ?? arm.body ?? arm.textBody
  if (raw && typeof raw === 'object') return raw
  if (typeof raw === 'string' && raw.trim()) {
    const parsed = parseJsonSafe(raw)
    if (parsed && typeof parsed === 'object') return parsed
  }
  return undefined
}

function readJsonSegments(root: unknown, segs: readonly string[]): string | null {
  if (segs.length === 0) return null
  let cur: unknown = root
  for (const seg of segs) {
    if (cur === null || typeof cur !== 'object') return null
    if (Array.isArray(cur)) {
      if (!/^\d+$/.test(seg)) return null
      const idx = Number(seg)
      if (idx < 0 || idx >= cur.length) return null
      cur = cur[idx]
    } else {
      const rec = cur as Record<string, unknown>
      if (!Object.hasOwn(rec, seg)) return null
      cur = rec[seg]
    }
  }
  return isScalar(cur) ? String(cur) : null
}

function readQuerySlot(arm: Record<string, unknown>, key: string): string | null {
  const query = asRecord(arm.query)
  if (query && Object.hasOwn(query, key)) {
    const val = query[key]
    if (isScalar(val)) return String(val)
    if (Array.isArray(val) && val.length > 0 && isScalar(val[0])) return String(val[0])
  }
  for (const pk of PATH_STRING_KEYS) {
    const raw = arm[pk]
    if (typeof raw !== 'string') continue
    const q = raw.indexOf('?')
    if (q < 0) continue
    const sp = new URLSearchParams(raw.slice(q + 1))
    if (sp.has(key)) return sp.get(key) ?? ''
  }
  return null
}

function readFormSlot(arm: Record<string, unknown>, key: string): string | null {
  const raw =
    typeof arm.body === 'string' ? arm.body : typeof arm.textBody === 'string' ? arm.textBody : ''
  if (!raw || !raw.includes('=') || parseJsonSafe(raw) !== undefined) return null
  const sp = new URLSearchParams(raw)
  return sp.has(key) ? (sp.get(key) ?? '') : null
}

/**
 * Walk a size-bounded JSON body with cycle protection to locate a single-segment shorthand leaf
 * property name; resolves ONLY when exactly one scalar leaf carries that property key.
 */
function findUniqueJsonLeaf(
  root: unknown,
  leafKey: string,
): { readonly segs: readonly string[]; readonly value: string } | null {
  const hits: Array<{ readonly segs: readonly string[]; readonly value: string }> = []
  const seen = new WeakSet<object>()
  const walk = (node: unknown, path: readonly string[]): void => {
    if (node === null || typeof node !== 'object' || seen.has(node)) return
    seen.add(node)
    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i += 1) {
        walk(node[i], [...path, String(i)])
      }
      return
    }
    for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
      const next = [...path, k]
      if (k === leafKey && isScalar(v)) {
        hits.push({ segs: next, value: String(v) })
      } else {
        walk(v, next)
      }
    }
  }
  walk(root, [])
  return hits.length === 1 ? hits[0]! : null
}

function locateJsonSlot(jsonRoot: unknown, segs: readonly string[]): SlotHit | null {
  const value = readJsonSegments(jsonRoot, segs)
  if (value !== null) return { kind: 'json', segs, value }
  if (segs.length === 1) {
    const unique = findUniqueJsonLeaf(jsonRoot, segs[0]!)
    if (unique) return { kind: 'json', segs: unique.segs, value: unique.value }
  }
  return null
}

function locateSlot(arm: Record<string, unknown>, rawSlot: string): SlotHit | null {
  const trimmed = rawSlot.trim()
  if (!trimmed) return null
  const toSegs = (field: string) =>
    field
      .replace(/\[(\d+)\]/g, '.$1')
      .split('.')
      .filter(Boolean)
  if (trimmed.startsWith('query:')) {
    const key = trimmed.slice(6)
    const value = key ? readQuerySlot(arm, key) : null
    return value !== null ? { kind: 'query', key, value } : null
  }
  if (trimmed.startsWith('body:')) {
    const field = trimmed.slice(5)
    if (!field) return null
    if (field === '$') {
      const raw =
        typeof arm.body === 'string'
          ? arm.body
          : typeof arm.textBody === 'string'
            ? arm.textBody
            : null
      return raw !== null ? { kind: 'raw_body', value: raw } : null
    }
    const jsonRoot = parseJsonBodyOf(arm)
    if (jsonRoot !== undefined) {
      const hit = locateJsonSlot(jsonRoot, toSegs(field))
      if (hit) return hit
    }
    const formVal = readFormSlot(arm, field)
    return formVal !== null ? { kind: 'form', key: field, value: formVal } : null
  }
  const qVal = readQuerySlot(arm, trimmed)
  if (qVal !== null) return { kind: 'query', key: trimmed, value: qVal }
  const jsonRoot = parseJsonBodyOf(arm)
  if (jsonRoot !== undefined) {
    const hit = locateJsonSlot(jsonRoot, toSegs(trimmed))
    if (hit) return hit
  }
  const fVal = readFormSlot(arm, trimmed)
  return fVal !== null ? { kind: 'form', key: trimmed, value: fVal } : null
}

function applySlot(
  arm: Record<string, unknown>,
  hit: SlotHit,
  repl: string,
): Record<string, unknown> {
  if (hit.kind === 'query') {
    const next: Record<string, unknown> = { ...arm }
    const query: Record<string, unknown> = {}
    for (const pk of PATH_STRING_KEYS) {
      const raw = next[pk]
      if (typeof raw !== 'string') continue
      const q = raw.indexOf('?')
      if (q < 0) continue
      for (const [k, v] of new URLSearchParams(raw.slice(q + 1)).entries()) {
        if (k === hit.key) continue
        const cur = query[k]
        query[k] = cur === undefined ? v : Array.isArray(cur) ? [...cur, v] : [cur, v]
      }
      next[pk] = raw.slice(0, q)
    }
    const existing = asRecord(arm.query)
    if (existing) {
      for (const [k, v] of Object.entries(existing)) {
        if (k !== hit.key) query[k] = structuredClone(v)
      }
    }
    query[hit.key] = repl
    return { ...next, query }
  }
  if (hit.kind === 'json') {
    const clone = structuredClone(parseJsonBodyOf(arm))
    let cur: unknown = clone
    for (let i = 0; i < hit.segs.length - 1; i += 1) {
      const seg = hit.segs[i]!
      cur = Array.isArray(cur) ? cur[Number(seg)] : (cur as Record<string, unknown>)[seg]
    }
    const last = hit.segs.at(-1)!
    if (Array.isArray(cur)) cur[Number(last)] = repl
    else (cur as Record<string, unknown>)[last] = repl
    const { body: _b, jsonBody: _jb, textBody: _tb, ...rest } = arm
    return { ...rest, json: clone }
  }
  if (hit.kind === 'form') {
    const raw = typeof arm.body === 'string' ? arm.body : String(arm.textBody ?? '')
    const out = [...new URLSearchParams(raw).entries()].map(
      ([k, v]) => `${encodeURIComponent(k)}=${k === hit.key ? repl : encodeURIComponent(v)}`,
    )
    const { textBody: _tb, ...rest } = arm
    return { ...rest, body: out.join('&') }
  }
  const { textBody: _tb, ...rest } = arm
  return { ...rest, body: repl }
}

/**
 * Expand a single-template `ctx.prove.booleanDiff` call (omitting `control`/`variant`) into full
 * `{ baseline, control, variant }` arms:
 *   - Form 1: template carries exactly ONE `{{bool}}` / `{{boolPair}}` placeholder leaf (requires `booleanBase`).
 *   - Form 2: concrete template + `param` / `slot` / `injectParam` / `fieldPath` derives `booleanBase` from
 *     the template leaf (or preserves a conflicting explicit `booleanBase` so preflight fails closed with
 *     `baseline_base_value_mismatch`).
 */
export function expandSingleTemplateBooleanArgs(
  args: Record<string, unknown>,
  shared: Record<string, unknown>,
): Record<string, unknown> | null {
  if (args.mode === 'timing') return null

  const form1Template = extractTemplateArm(args, shared, false)
  if (form1Template) {
    const slotCount = PAYLOAD_SCAN_KEYS.reduce((n, k) => n + countSingleSlots(form1Template[k]), 0)
    if (slotCount === 1) {
      const renderArm = (token: string): Record<string, unknown> => {
        const cloned = structuredClone(form1Template)
        for (const k of PAYLOAD_SCAN_KEYS) {
          if (cloned[k] !== undefined) cloned[k] = replaceSingleSlots(cloned[k], token)
        }
        return cloned
      }
      const keepExplicitBaseline =
        args.baseline !== undefined &&
        args.baseline !== null &&
        countSingleSlots(args.baseline) === 0
      return {
        ...args,
        ...(keepExplicitBaseline ? {} : { baseline: renderArm('{{boolBase}}') }),
        control: renderArm('{{boolTrue}}'),
        variant: renderArm('{{boolFalse}}'),
      }
    }
    if (slotCount > 1) return null
  }

  const rawSlot = args.param ?? args.slot ?? args.injectParam ?? args.fieldPath
  if (typeof rawSlot !== 'string' || !rawSlot.trim()) return null
  const form2Template = extractTemplateArm(args, shared, true)
  if (!form2Template) return null
  const hit = locateSlot(form2Template, rawSlot)
  if (!hit) return null

  const canonicalVal = canonicalizeBooleanPlaceholders(hit.value)
  if (CANONICAL_TOKENS.some(tok => canonicalVal.includes(tok))) return null

  const rawScalarBase = args.booleanBase ?? args.boolean_base ?? args.baseValue ?? args.base_value
  const parsedBase = extractScalarBaseValue(rawScalarBase)
  const explicitScalar = parsedBase.kind === 'scalar' ? parsedBase.value : null
  const isPredicate =
    stripBooleanPredicateSuffix(hit.value).predicateTruth !== null ||
    parseStandaloneBooleanPredicate(hit.value) !== null
  const validConcrete = hit.value.trim().length > 0 && !isPredicate
  const conflictsExplicit = explicitScalar !== null && explicitScalar !== hit.value
  const control = applySlot(form2Template, hit, '{{boolTrue}}')
  const variant = applySlot(form2Template, hit, '{{boolFalse}}')
  if (conflictsExplicit || parsedBase.kind === 'array_invalid' || !validConcrete) {
    return {
      ...args,
      ...(explicitScalar === null && asRecord(args.booleanBase) ? { booleanBase: undefined } : {}),
      baseline: structuredClone(form2Template),
      control,
      variant,
    }
  }
  return {
    ...args,
    booleanBase: hit.value,
    baseline: applySlot(form2Template, hit, '{{boolBase}}'),
    control,
    variant,
  }
}
