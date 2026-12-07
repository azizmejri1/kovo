/**
 * Structural arm normalizer for `ctx.prove.booleanDiff` (`prove.differential`, mode `boolean`).
 */
import {
  verifyBooleanArmBaseParity,
  type BooleanPairStyle,
} from '../../kernel/support/boolean-pair.ts'
import {
  parseBooleanPredicate,
  parseStandaloneBooleanPredicate,
  stripBooleanPredicateSuffix,
} from '../../proof-kernel/boolean-differential.ts'
import { asRecord } from '../../verify-claims.ts'
import {
  canonicalizeBooleanPlaceholders,
  checkBaselineArmIdentityParity,
  extractBasePairDelimiterStyle,
  extractScalarBaseValue,
  hasTrailingSqlDelimiterOrCombinator,
  inferDelimiterStyle,
  inferUnanchoredDelimiterPrefix,
  stripTrailingSqlComment,
} from './boolean-diff-placeholder-shaping.ts'
import { BOOLEAN_DIFF_SCRIPT_EXAMPLE, BOOLEAN_PLACEHOLDERS } from './differential-arg-shaping.ts'
import {
  checkArmIdentityParity,
  hasAnyPlaceholder,
  normalizeArmTarget,
  paramMapFromArmArgs,
  parseJsonSafe,
} from './verify-prove-handlers-shared.ts'

export type BooleanParityDefect =
  | 'empty_boolean_base'
  | 'missing_boolean_base'
  | 'invalid_boolean_base_object'
  | 'baseline_base_value_mismatch'
  | 'arm_base_value_mismatch'
  | 'baseline_arm_identity_mismatch'
  | 'baseline_contains_predicate'
  | 'standalone_predicate_forbidden'
  | 'same_truth_predicates'
  | 'placeholder_affix_mismatch'
  | 'placeholder_arm_mismatch'
  | 'missing_host_boolean_pair'
  | 'arm_identity_parity'

export type BooleanDiffNormalizationResult =
  | {
      readonly ok: true
      readonly kind: 'host_pair'
      readonly baseValue: string
      readonly args: Record<string, unknown>
      readonly differingParam: string
      readonly preferredStyle: BooleanPairStyle | null
    }
  | { readonly ok: true; readonly kind: 'non_predicate_passthrough' }
  | {
      readonly ok: false
      readonly rejectedBy: 'boolean_base_mismatch' | 'structural_diff'
      readonly missingEvidence: string
      readonly parityDefect: BooleanParityDefect
      readonly reason: string
      readonly hint: string
      readonly endpoint: string | null
      readonly differingParam?: string
    }

const QD_CLASSES: ReadonlySet<string> = new Set(['sqli_boolean', 'sqli_error', 'nosqli'])
const TARGET_OR_METHOD_KEYS: ReadonlySet<string> = new Set([
  'url',
  'path',
  'pathAndQuery',
  'endpoint',
  'route',
  'target',
  'origin',
  'method',
])
const ONE_TPL = 'or one template with {{bool}} and booleanBase'
const PH_FULL = '{{boolTrue}}/{{boolFalse}} already include base+delimiter+predicate+comment'
const DEFECT_HINTS: Readonly<Record<BooleanParityDefect, string>> = {
  empty_boolean_base: 'Pass a non-empty booleanBase or concrete baseline arm value on {p}.',
  missing_boolean_base: `Pass booleanBase: '<value>' or a concrete baseline arm on {p}, ${ONE_TPL}.`,
  invalid_boolean_base_object:
    "Object booleanBase must be a request target (path/url + query/json) or JSON body carrying {p}; or pass booleanBase: '<value>'.",
  baseline_base_value_mismatch: `Match baseline {p} to booleanBase, omit baseline, ${ONE_TPL} (${PH_FULL}).`,
  arm_base_value_mismatch: `Share one base on {p}; use {{boolBase}}/{{boolTrue}}/{{boolFalse}} ${ONE_TPL}.`,
  baseline_arm_identity_mismatch: `Keep baseline/control/variant identical except {p}, omit baseline, ${ONE_TPL}.`,
  baseline_contains_predicate:
    'Baseline {p} must hold a non-predicate base value (or {{boolBase}}).',
  standalone_predicate_forbidden: `Anchor {p} to a non-empty booleanBase + {{boolTrue}}/{{boolFalse}} (${ONE_TPL}).`,
  same_truth_predicates: `Use opposite truth values on {p} ({{boolTrue}} vs {{boolFalse}}, ${ONE_TPL}).`,
  placeholder_affix_mismatch: `Keep prefix/suffix identical around placeholders on {p}; ${PH_FULL}.`,
  placeholder_arm_mismatch: `Use opposing {{boolTrue}} and {{boolFalse}} on {p} (${ONE_TPL}).`,
  missing_host_boolean_pair: `Host pair required: pass one template with {{bool}} + booleanBase, or 3-arm ${BOOLEAN_DIFF_SCRIPT_EXAMPLE}.`,
  arm_identity_parity:
    'Keep origin, method, path, persona, and other fields identical across arms.',
}
const DEFECT_REASONS: Readonly<Record<BooleanParityDefect, string>> = {
  empty_boolean_base: 'empty booleanBase or baseline leaf',
  missing_boolean_base: 'placeholder arms lack booleanBase and concrete baseline',
  invalid_boolean_base_object: 'booleanBase object/array is not a valid target or scalar',
  baseline_base_value_mismatch: 'baseline, booleanBase, or placeholder prefix disagree on base',
  arm_base_value_mismatch: 'control and variant do not share one base value',
  baseline_arm_identity_mismatch: 'baseline differs from control/variant outside injected param',
  baseline_contains_predicate: 'baseline carries a predicate or non-base placeholder',
  standalone_predicate_forbidden: 'concrete arm is an unanchored standalone predicate',
  same_truth_predicates: 'control and variant evaluate to the same truth value',
  placeholder_affix_mismatch: 'prefix or suffix around placeholders differs across arms',
  placeholder_arm_mismatch: 'arms do not form a valid opposing boolean placeholder pair',
  missing_host_boolean_pair: 'concrete arms lack host placeholders or opposite predicates',
  arm_identity_parity: 'control and variant differ on transport, identity, or >1 param',
}

export const booleanParityDefectHint = (defect: BooleanParityDefect, param?: string): string =>
  DEFECT_HINTS[defect].replaceAll('{p}', param ? `"${param}"` : 'the injected param')

const defaultDefectReason = (defect: BooleanParityDefect, param?: string): string =>
  `[${defect}] on ${param ? `"${param}"` : 'injected param'}: ${DEFECT_REASONS[defect]}`

type PhValue = { readonly k: 'v'; readonly v: string }
type PhToken = {
  readonly k: 'p'
  readonly tok: string
  readonly pre: string
  readonly suf: string
  readonly delimStyle: BooleanPairStyle | null
}
type Ph = PhValue | PhToken | { readonly k: 'bad' }

function parsePh(raw: string): Ph {
  const delimStyle = extractBasePairDelimiterStyle(raw)
  const s = canonicalizeBooleanPlaceholders(raw)
  let hit: { tok: string; i: number } | null = null
  for (const tok of BOOLEAN_PLACEHOLDERS) {
    for (let i = s.indexOf(tok); i >= 0; i = s.indexOf(tok, i + tok.length)) {
      if (hit) return { k: 'bad' }
      hit = { tok, i }
    }
  }
  return hit
    ? {
        k: 'p',
        tok: hit.tok,
        pre: s.slice(0, hit.i),
        suf: s.slice(hit.i + hit.tok.length),
        delimStyle,
      }
    : { k: 'v', v: raw }
}

export function replaceParam(norm: Record<string, unknown>, key: string, repl: string) {
  const { sessionGroupRole: _, ...base } = norm
  if (!key.startsWith('body:')) {
    const p = String(norm.path ?? '/'),
      q = p.indexOf('?'),
      query: Record<string, string | string[]> = {}
    if (q >= 0) {
      for (const [k, v] of new URLSearchParams(p.slice(q + 1)).entries()) {
        if (k === key) continue
        const cur = query[k]
        query[k] = cur === undefined ? v : Array.isArray(cur) ? [...cur, v] : [cur, v]
      }
    }
    return { ...base, path: q >= 0 ? p.slice(0, q) : p, query: { ...query, [key]: repl } }
  }
  const body = typeof norm.body === 'string' ? norm.body : '',
    field = key.slice(5)
  const parsed = field === '$' ? undefined : parseJsonSafe(body)
  if (parsed && typeof parsed === 'object') {
    const clone = structuredClone(parsed),
      segs = field
        .replace(/\[(\d+)\]/g, '.$1')
        .split('.')
        .filter(Boolean)
    let cur: unknown = clone
    for (let i = 0; i < segs.length - 1; i += 1)
      cur = cur && typeof cur === 'object' ? (cur as Record<string, unknown>)[segs[i]!] : null
    if (segs.length > 0 && cur && typeof cur === 'object') {
      ;(cur as Record<string, unknown>)[segs.at(-1)!] = repl
      const { body: _b, ...noBody } = base
      return { ...noBody, json: clone }
    }
  }
  if (field === '$' || !body.includes('=')) return { ...base, body: repl }
  const enc = encodeURIComponent(field)
  const out = [...new URLSearchParams(body).entries()].map(
    ([k, v]) => `${encodeURIComponent(k)}=${k === field ? repl : encodeURIComponent(v)}`,
  )
  return {
    ...base,
    body: (out.some(e => e.startsWith(`${enc}=`)) ? out : [...out, `${enc}=${repl}`]).join('&'),
  }
}

const isPair = (a: string, b: string, x: string, y: string) =>
  (a === x && b === y) || (a === y && b === x)

const preferredStyleOf = (q: '' | "'" | '"' | null): BooleanPairStyle | null =>
  q === null ? null : q === "'" ? 'single_quote' : q === '"' ? 'double_quote' : 'numeric'

const isConcretePredicate = (raw: string): boolean =>
  stripBooleanPredicateSuffix(raw).predicateTruth !== null ||
  parseStandaloneBooleanPredicate(raw) !== null

const PAYLOAD_ARM_KEYS: readonly string[] = ['body', 'json', 'jsonBody', 'textBody', 'query']

function looksLikeBareScalarBaseline(rawBaseline: unknown, ctlN: Record<string, unknown>): boolean {
  const hasPayload =
    (typeof ctlN.body === 'string' && ctlN.body.length > 0) || String(ctlN.path ?? '').includes('?')
  if (!hasPayload) return false
  const rawB = asRecord(rawBaseline)
  const rawStr =
    typeof rawBaseline === 'string'
      ? rawBaseline
      : rawB && typeof rawB.path === 'string'
        ? rawB.path
        : ''
  const s = rawStr.trim()
  if (!s || s.includes('/') || s.includes('?')) return false
  return !rawB || !PAYLOAD_ARM_KEYS.some(k => rawB[k] !== undefined)
}

function extractObjectBooleanBase(
  defaultOrigin: string | undefined,
  rawBase: Record<string, unknown>,
  param: string,
  session: string,
):
  | { readonly ok: true; readonly value: string | null }
  | { readonly ok: false; readonly reason: string } {
  const keys = Object.keys(rawBase)
  const hasTarget = keys.some(k => TARGET_OR_METHOD_KEYS.has(k) && rawBase[k] !== undefined)
  let map: Record<string, string>
  if (keys.length > 0 && !hasTarget) {
    map = paramMapFromArmArgs({ path: '/', body: JSON.stringify(rawBase) })
  } else {
    try {
      map = paramMapFromArmArgs(
        normalizeArmTarget(defaultOrigin, rawBase, { sessionGroupRole: 'setup', session }),
      )
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err)
      return { ok: false, reason: `Object booleanBase is not a request target: ${detail}` }
    }
  }
  let v: string | undefined = map[param]
  if (v === undefined && param.startsWith('body:') && !param.endsWith(']')) {
    const leaf = param.slice(5).split('.').pop() ?? ''
    const matches = leaf
      ? Object.entries(map).filter(
          ([k]) => k === `body:${leaf}` || (k.startsWith('body:') && k.endsWith(`.${leaf}`)),
        )
      : []
    if (matches.length === 1) v = matches[0]![1]
  }
  const okVal =
    typeof v === 'string' &&
    v.trim() &&
    !BOOLEAN_PLACEHOLDERS.some(p => canonicalizeBooleanPlaceholders(v).includes(p))
  return { ok: true, value: okVal ? v : null }
}

type BadFn = (
  d: BooleanParityDefect,
  r?: string,
  m?: string,
  rb?: 'boolean_base_mismatch' | 'structural_diff',
) => BooleanDiffNormalizationResult
type OkHostFn = (
  baseValue: string,
  cTrue: boolean,
  pref: BooleanPairStyle | null,
  keep?: boolean,
) => BooleanDiffNormalizationResult
interface PlaceholderNormCtx {
  readonly rawExp: string | null
  readonly exp: string | null
  readonly bPh: PhValue | PhToken | null
  readonly bVal: string | undefined
  readonly cVal: string
  readonly vVal: string
  readonly bad: BadFn
  readonly okHost: OkHostFn
}

const baseConflicts = (ctx: PlaceholderNormCtx, eff: string): boolean =>
  (ctx.rawExp !== null && ctx.rawExp !== eff) || (ctx.bPh?.k === 'v' && ctx.bPh.v !== eff)

const wrapsValue = (val: string, pre: string, suf: string): boolean =>
  val.startsWith(pre) && val.endsWith(suf) && val.length >= pre.length + suf.length

const baselinePhMismatch = (
  bPh: PhValue | PhToken | null,
  pre: string,
  suf: string,
  allowBare = false,
): boolean => {
  if (bPh?.k !== 'p') return false
  const bp = bPh.pre.trim()
  const bs = bPh.suf.trim()
  if (allowBare && !bp && !bs) return false
  return bp !== pre || bs !== suf
}

function resolvePrefixBase(
  pre: string,
  anchor: string | null,
  isSuffix: boolean,
):
  | { readonly ok: true; readonly base: string; readonly style: BooleanPairStyle | null }
  | { readonly ok: false; readonly defect: BooleanParityDefect } {
  if (anchor !== null) {
    const hit = inferDelimiterStyle(pre, anchor)
    return hit ? { ok: true, ...hit } : { ok: false, defect: 'baseline_base_value_mismatch' }
  }
  const inf = inferUnanchoredDelimiterPrefix(pre)
  if (inf) return { ok: true, ...inf }
  if (isSuffix && !hasTrailingSqlDelimiterOrCombinator(pre)) {
    const trimmed = pre.trimEnd()
    if (!isConcretePredicate(trimmed)) return { ok: true, base: trimmed, style: null }
    return { ok: false, defect: 'baseline_base_value_mismatch' }
  }
  return {
    ok: false,
    defect: isSuffix ? 'baseline_base_value_mismatch' : 'placeholder_affix_mismatch',
  }
}

const isTrueTok = (tok: string): boolean => tok === '{{boolTrue}}' || tok === '{{boolTrueSuffix}}'
const isFalseTok = (tok: string): boolean =>
  tok === '{{boolFalse}}' || tok === '{{boolFalseSuffix}}'

function normalizeSinglePlaceholderArm(
  ctx: PlaceholderNormCtx,
  ph: PhToken,
  conc: PhValue,
  concIsControl: boolean,
): BooleanDiffNormalizationResult {
  if (ph.tok === '{{boolBase}}') {
    const pred = parseBooleanPredicate(conc.v)
    if (!pred) return ctx.bad('placeholder_arm_mismatch')
    if (pred.truth) return ctx.bad('same_truth_predicates')
    if (ph.pre.trim() || ph.suf.trim() || baselinePhMismatch(ctx.bPh, '', '')) {
      return ctx.bad('placeholder_affix_mismatch')
    }
    if (!pred.baseValue.trim()) return ctx.bad('empty_boolean_base')
    if (baseConflicts(ctx, pred.baseValue)) return ctx.bad('baseline_base_value_mismatch')
    return ctx.okHost(pred.baseValue, !concIsControl, preferredStyleOf(pred.quoteDelimiter))
  }
  if (isTrueTok(ph.tok)) {
    return ctx.bad(
      isConcretePredicate(conc.v) ? 'placeholder_arm_mismatch' : 'same_truth_predicates',
    )
  }
  if (!conc.v.trim()) return ctx.bad('empty_boolean_base')
  if (isConcretePredicate(conc.v)) return ctx.bad('placeholder_arm_mismatch')
  const pPre = ph.pre
  const pSuf = stripTrailingSqlComment(ph.suf)
  const isFull = ph.tok === '{{boolFalse}}'
  let eff = conc.v
  let pref: BooleanPairStyle | null = ph.delimStyle
  let wrapped = false
  if (!pPre.trim() && !pSuf.trim()) {
    if (baselinePhMismatch(ctx.bPh, '', '')) return ctx.bad('placeholder_affix_mismatch')
  } else {
    const hit = pPre.trim() && !pSuf.trim() ? inferDelimiterStyle(pPre, conc.v) : null
    if (hit) {
      eff = hit.base
      pref = hit.style ?? ph.delimStyle
      if (baselinePhMismatch(ctx.bPh, pPre.trim(), '', true)) {
        return ctx.bad('placeholder_affix_mismatch')
      }
    } else if (
      isFull &&
      wrapsValue(conc.v, pPre, pSuf) &&
      (pSuf.trim().length > 0 || conc.v.length > pPre.length)
    ) {
      wrapped = true
      if (baselinePhMismatch(ctx.bPh, pPre.trim(), pSuf.trim())) {
        return ctx.bad('placeholder_affix_mismatch')
      }
    } else {
      return ctx.bad(
        !isFull && pPre.trim() && !pSuf.trim()
          ? 'baseline_base_value_mismatch'
          : 'placeholder_affix_mismatch',
      )
    }
  }
  const expMismatch =
    ctx.rawExp !== null && ctx.rawExp !== eff && !(wrapped && `${pPre}${ctx.rawExp}${pSuf}` === eff)
  if (expMismatch || (ctx.bPh?.k === 'v' && ctx.bPh.v !== eff)) {
    return ctx.bad('baseline_base_value_mismatch')
  }
  return ctx.okHost(eff, concIsControl, pref)
}

function normalizeBaseAndPlaceholderPair(
  ctx: PlaceholderNormCtx,
  baseArm: PhToken,
  otherArm: PhToken,
  baseIsControl: boolean,
): BooleanDiffNormalizationResult {
  if (otherArm.tok === '{{boolBase}}') return ctx.bad('placeholder_arm_mismatch')
  if (isTrueTok(otherArm.tok)) return ctx.bad('same_truth_predicates')
  const oPre = otherArm.pre
  const oSuf = stripTrailingSqlComment(otherArm.suf)
  const bPre = baseArm.pre.trim()
  const bSuf = baseArm.suf.trim()
  let eff = ''
  let pref: BooleanPairStyle | null = otherArm.delimStyle
  if (oPre.trim() === bPre && oSuf.trim() === bSuf) {
    if (ctx.rawExp !== null) {
      eff = `${bPre}${ctx.rawExp}${bSuf}`
      if (ctx.bPh?.k === 'v' && ctx.bPh.v !== eff) return ctx.bad('baseline_base_value_mismatch')
    } else if (ctx.bPh?.k === 'v') {
      if (!wrapsValue(ctx.bPh.v, bPre, bSuf)) return ctx.bad('baseline_base_value_mismatch')
      eff = ctx.bPh.v
    } else {
      return ctx.bad('missing_boolean_base')
    }
  } else if (!bPre && !bSuf && oPre.trim() && !oSuf.trim()) {
    const anchor = ctx.rawExp ?? (ctx.bPh?.k === 'v' ? ctx.bPh.v : null)
    const res = resolvePrefixBase(oPre, anchor, otherArm.tok === '{{boolFalseSuffix}}')
    if (!res.ok) return ctx.bad(res.defect)
    eff = res.base
    pref = res.style ?? pref
    if (baseConflicts(ctx, eff)) return ctx.bad('baseline_base_value_mismatch')
  } else {
    return ctx.bad('placeholder_affix_mismatch')
  }
  if (baselinePhMismatch(ctx.bPh, bPre, bSuf, true)) return ctx.bad('placeholder_affix_mismatch')
  return !eff.trim() ? ctx.bad('empty_boolean_base') : ctx.okHost(eff, baseIsControl, pref)
}

function normalizeMixedFullSuffixArms(
  ctx: PlaceholderNormCtx,
  cPh: PhToken,
  vPh: PhToken,
  cIsTrue: boolean,
): BooleanDiffNormalizationResult {
  const anchor = ctx.rawExp ?? (ctx.bPh?.k === 'v' ? ctx.bPh.v : null)
  const resolveOne = (ph: PhToken) => {
    if (stripTrailingSqlComment(ph.suf).trim()) {
      return { ok: false as const, defect: 'placeholder_affix_mismatch' as BooleanParityDefect }
    }
    if (!ph.pre.trim()) return { ok: true as const, eff: anchor, style: ph.delimStyle }
    const isSuf = ph.tok === '{{boolTrueSuffix}}' || ph.tok === '{{boolFalseSuffix}}'
    const res = resolvePrefixBase(ph.pre, anchor, isSuf)
    return res.ok ? { ok: true as const, eff: res.base, style: res.style ?? ph.delimStyle } : res
  }
  const rC = resolveOne(cPh)
  if (!rC.ok) return ctx.bad(rC.defect)
  const rV = resolveOne(vPh)
  if (!rV.ok) return ctx.bad(rV.defect)
  if (rC.eff !== null && rV.eff !== null && rC.eff !== rV.eff) {
    return ctx.bad('arm_base_value_mismatch')
  }
  if ((rC.style && rV.style && rC.style !== rV.style) || baselinePhMismatch(ctx.bPh, '', '')) {
    return ctx.bad('placeholder_affix_mismatch')
  }
  const eff = rC.eff ?? rV.eff ?? ''
  if (!eff) return ctx.bad('missing_boolean_base')
  if (!eff.trim()) return ctx.bad('empty_boolean_base')
  if (baseConflicts(ctx, eff)) return ctx.bad('baseline_base_value_mismatch')
  return ctx.okHost(eff, cIsTrue, rC.style ?? rV.style)
}

function normalizePairedPlaceholderArms(
  ctx: PlaceholderNormCtx,
  cPh: PhToken,
  vPh: PhToken,
  full: boolean,
  suf: boolean,
): BooleanDiffNormalizationResult {
  if (cPh.delimStyle && vPh.delimStyle && cPh.delimStyle !== vPh.delimStyle) {
    return ctx.bad('placeholder_affix_mismatch')
  }
  const sameRaw = cPh.pre === vPh.pre && cPh.suf === vPh.suf
  if (!sameRaw && (cPh.pre.trim() !== vPh.pre.trim() || cPh.suf.trim() !== vPh.suf.trim())) {
    return ctx.bad('placeholder_affix_mismatch')
  }
  let cPre = sameRaw ? (cPh.pre.trim() ? cPh.pre : '') : cPh.pre.trim()
  const rawSuf = sameRaw ? (cPh.suf.trim() ? cPh.suf : '') : cPh.suf.trim()
  let cSuf = stripTrailingSqlComment(rawSuf)
  let affixTrimmed = !sameRaw || cPre !== cPh.pre || cSuf !== cPh.suf
  const bareBasePh = ctx.bPh?.k === 'p' && !ctx.bPh.pre.trim() && !ctx.bPh.suf.trim()
  const echoTarget = ctx.rawExp ?? (ctx.bPh?.k === 'v' ? ctx.bPh.v : null)
  const fullEcho =
    full && cPre.trim() && !cSuf.trim()
      ? echoTarget !== null
        ? inferDelimiterStyle(cPre, echoTarget)
        : inferUnanchoredDelimiterPrefix(cPre)
      : null
  if (ctx.bPh?.k === 'p' && (ctx.bPh.pre !== cPre || ctx.bPh.suf !== cSuf)) {
    if (ctx.bPh.pre.trim() === cPre.trim() && ctx.bPh.suf.trim() === cSuf.trim()) {
      cPre = cPre.trim()
      cSuf = cSuf.trim()
      affixTrimmed = true
    } else if (!((suf && bareBasePh) || (fullEcho !== null && bareBasePh))) {
      return ctx.bad('placeholder_affix_mismatch')
    }
  }
  let eff = ''
  let pref: BooleanPairStyle | null = cPh.delimStyle ?? vPh.delimStyle
  if (suf && `${cPre}${cSuf}`.trim()) {
    if (!cSuf.trim()) {
      const target = ctx.exp ?? (ctx.bPh?.k === 'v' ? ctx.bPh.v : null) ?? ctx.rawExp
      const res = resolvePrefixBase(cPre, target, true)
      if (!res.ok) return ctx.bad(res.defect)
      eff = res.base
      pref = res.style ?? pref
    } else {
      eff = `${cPre}${cSuf}`
    }
    if (baseConflicts(ctx, eff)) return ctx.bad('baseline_base_value_mismatch')
  } else if (fullEcho !== null) {
    eff = fullEcho.base
    pref = fullEcho.style ?? pref
    if (baseConflicts(ctx, eff)) return ctx.bad('baseline_base_value_mismatch')
  } else if (full && cPre.trim() && hasTrailingSqlDelimiterOrCombinator(cPre)) {
    return ctx.bad('baseline_base_value_mismatch')
  } else if (ctx.rawExp !== null) {
    eff = suf ? ctx.rawExp : `${cPre}${ctx.rawExp}${cSuf}`
    if (ctx.bPh?.k === 'v' && ctx.bPh.v !== eff) return ctx.bad('baseline_base_value_mismatch')
  } else if (ctx.bPh?.k === 'v') {
    if (!suf && !wrapsValue(ctx.bPh.v, cPre, cSuf)) return ctx.bad('baseline_base_value_mismatch')
    eff = ctx.bPh.v
  } else {
    return ctx.bad('missing_boolean_base')
  }
  const canonicalLeaf =
    full &&
    !affixTrimmed &&
    !cPre &&
    !cSuf &&
    ctx.cVal === cPh.tok &&
    ctx.vVal === vPh.tok &&
    ctx.bPh?.k === 'p' &&
    ctx.bVal === '{{boolBase}}'
  return !eff.trim()
    ? ctx.bad('empty_boolean_base')
    : ctx.okHost(eff, isTrueTok(cPh.tok), pref, canonicalLeaf)
}

function normalizePlaceholderArms(
  ctx: PlaceholderNormCtx,
  cPh: PhValue | PhToken,
  vPh: PhValue | PhToken,
): BooleanDiffNormalizationResult {
  if (ctx.bPh?.k === 'p' && ctx.bPh.tok !== '{{boolBase}}') {
    return ctx.bad('baseline_contains_predicate')
  }
  if (ctx.bPh?.k === 'v' && (!ctx.bPh.v.trim() || isConcretePredicate(ctx.bPh.v))) {
    return ctx.bad(!ctx.bPh.v.trim() ? 'empty_boolean_base' : 'baseline_contains_predicate')
  }
  if (cPh.k !== vPh.k) {
    return cPh.k === 'p'
      ? normalizeSinglePlaceholderArm(ctx, cPh, vPh as PhValue, false)
      : normalizeSinglePlaceholderArm(ctx, vPh as PhToken, cPh, true)
  }
  const cTok = cPh as PhToken
  const vTok = vPh as PhToken
  if (cTok.tok === '{{boolBase}}' || vTok.tok === '{{boolBase}}') {
    return cTok.tok === '{{boolBase}}'
      ? normalizeBaseAndPlaceholderPair(ctx, cTok, vTok, true)
      : normalizeBaseAndPlaceholderPair(ctx, vTok, cTok, false)
  }
  const full = isPair(cTok.tok, vTok.tok, '{{boolTrue}}', '{{boolFalse}}')
  const suf = isPair(cTok.tok, vTok.tok, '{{boolTrueSuffix}}', '{{boolFalseSuffix}}')
  if (full || suf) return normalizePairedPlaceholderArms(ctx, cTok, vTok, full, suf)
  if (
    (isTrueTok(cTok.tok) && isFalseTok(vTok.tok)) ||
    (isFalseTok(cTok.tok) && isTrueTok(vTok.tok))
  ) {
    return normalizeMixedFullSuffixArms(ctx, cTok, vTok, isTrueTok(cTok.tok))
  }
  return ctx.bad('placeholder_arm_mismatch')
}

export function normalizeBooleanDiffArgs(
  defaultOrigin: string | undefined,
  args: Record<string, unknown>,
  session: string,
): BooleanDiffNormalizationResult {
  const rawBase = args.booleanBase ?? args.boolean_base ?? args.baseValue ?? args.base_value
  let ep: string | null = null
  let param: string | undefined
  const bad = (
    d: BooleanParityDefect,
    r?: string,
    m = 'boolean_base_value_parity',
    rb: 'boolean_base_mismatch' | 'structural_diff' = 'boolean_base_mismatch',
  ): BooleanDiffNormalizationResult => ({
    ok: false,
    rejectedBy: rb,
    missingEvidence: m,
    parityDefect: d,
    reason: r ?? defaultDefectReason(d, param),
    hint: booleanParityDefectHint(d, param),
    endpoint: ep,
    ...(param ? { differingParam: param } : {}),
  })
  const scalarBase = extractScalarBaseValue(rawBase)
  if (scalarBase.kind === 'array_invalid') {
    return bad('invalid_boolean_base_object', 'Array booleanBase must hold a single scalar value.')
  }
  const exp = scalarBase.kind === 'scalar' ? scalarBase.value : null
  if (exp !== null && !exp.trim()) return bad('empty_boolean_base')

  const ctlN = normalizeArmTarget(defaultOrigin, args.control, {
    sessionGroupRole: 'control',
    session,
  })
  const varN = normalizeArmTarget(defaultOrigin, args.variant, {
    sessionGroupRole: 'probe',
    session,
  })
  const baseN =
    args.baseline != null
      ? normalizeArmTarget(defaultOrigin, args.baseline, { sessionGroupRole: 'setup', session })
      : null
  ep = String(varN.path ?? '')
  const par = checkArmIdentityParity(defaultOrigin, ctlN, varN)
  if (!par.ok) {
    return bad(
      'arm_identity_parity',
      `Differential arm identity rejected: ${par.reason}`,
      'arm_identity_parity',
      'structural_diff',
    )
  }
  param = par.differingParam
  if (baseN) {
    const bp = checkBaselineArmIdentityParity(defaultOrigin, baseN, ctlN, varN, param)
    if (!bp.ok) {
      const bareNote = looksLikeBareScalarBaseline(args.baseline, ctlN)
        ? " (baseline looks like a bare value, not a request arm — pass booleanBase: '<value>' and omit baseline)"
        : ''
      return bad(
        'baseline_arm_identity_mismatch',
        `Differential baseline arm identity rejected: ${bp.reason}${bareNote}`,
        'arm_identity_parity',
      )
    }
  }
  const cVal = paramMapFromArmArgs(ctlN)[param] ?? ''
  const vVal = paramMapFromArmArgs(varN)[param] ?? ''
  const bVal = baseN ? (paramMapFromArmArgs(baseN)[param] ?? '') : undefined
  let objB: string | null = null
  const rawBaseRec = exp === null ? asRecord(rawBase) : null
  if (rawBaseRec) {
    const extracted = extractObjectBooleanBase(defaultOrigin, rawBaseRec, param, session)
    if (!extracted.ok) return bad('invalid_boolean_base_object', extracted.reason)
    objB = extracted.value
  }
  const rawExp = exp ?? objB
  const cPh = parsePh(cVal)
  const vPh = parsePh(vVal)
  const bPh = bVal !== undefined ? parsePh(bVal) : null
  if (cPh.k === 'bad' || vPh.k === 'bad' || bPh?.k === 'bad') {
    return bad('placeholder_arm_mismatch')
  }

  const okHost = (
    baseValue: string,
    cTrue: boolean,
    pref: BooleanPairStyle | null,
    keep = false,
  ): BooleanDiffNormalizationResult => ({
    ok: true,
    kind: 'host_pair',
    baseValue,
    differingParam: param!,
    preferredStyle: pref,
    args:
      keep && baseN
        ? args
        : {
            ...args,
            baseline: replaceParam(baseN ?? ctlN, param!, '{{boolBase}}'),
            control: replaceParam(ctlN, param!, cTrue ? '{{boolTrue}}' : '{{boolFalse}}'),
            variant: replaceParam(varN, param!, cTrue ? '{{boolFalse}}' : '{{boolTrue}}'),
          },
  })

  if (cPh.k === 'p' || vPh.k === 'p') {
    return normalizePlaceholderArms({ rawExp, exp, bPh, bVal, cVal, vVal, bad, okHost }, cPh, vPh)
  }

  if (bPh?.k === 'p' && bPh.tok !== '{{boolBase}}') return bad('baseline_contains_predicate')
  if (bPh?.k === 'v' && (!bPh.v.trim() || isConcretePredicate(bPh.v))) {
    return bad(!bPh.v.trim() ? 'empty_boolean_base' : 'baseline_contains_predicate')
  }
  const cP = parseBooleanPredicate(cVal)
  const vP = parseBooleanPredicate(vVal)
  if (
    (!cP && parseStandaloneBooleanPredicate(cVal)) ||
    (!vP && parseStandaloneBooleanPredicate(vVal))
  ) {
    return bad('standalone_predicate_forbidden')
  }
  const conflicts = (v: string) =>
    (rawExp !== null && rawExp !== v) || (bPh?.k === 'v' && bPh.v !== v)
  if (cP && vP) {
    if (cP.truth === vP.truth) return bad('same_truth_predicates')
    if (cP.baseValue !== vP.baseValue) return bad('arm_base_value_mismatch')
    if (!cP.baseValue.trim()) return bad('empty_boolean_base')
    if (conflicts(cP.baseValue)) return bad('baseline_base_value_mismatch')
    const q = cP.quoteDelimiter === vP.quoteDelimiter ? cP.quoteDelimiter : null
    return okHost(cP.baseValue, cP.truth, preferredStyleOf(q))
  }
  const vc =
    typeof args.vulnClass === 'string'
      ? args.vulnClass
          .trim()
          .toLowerCase()
          .replace(/[\s-]+/g, '_')
      : ''
  const hasPh =
    bPh?.k === 'p' ||
    hasAnyPlaceholder(args.control, BOOLEAN_PLACEHOLDERS) ||
    hasAnyPlaceholder(args.variant, BOOLEAN_PLACEHOLDERS) ||
    (args.baseline != null && hasAnyPlaceholder(args.baseline, BOOLEAN_PLACEHOLDERS))
  const requireHostPair = exp !== null || hasPh || QD_CLASSES.has(vc)
  if ((cP && !vP) || (!cP && vP)) {
    const pred = cP ?? vP!
    const other = cP ? vVal : cVal
    if (pred.baseValue.trim() && other === pred.baseValue && pred.truth && requireHostPair) {
      return bad('same_truth_predicates')
    }
    if (pred.baseValue.trim() && other === pred.baseValue && !pred.truth) {
      if (conflicts(pred.baseValue)) return bad('baseline_base_value_mismatch')
      return okHost(pred.baseValue, !Boolean(cP), preferredStyleOf(pred.quoteDelimiter))
    }
  }
  if (!requireHostPair) return { ok: true, kind: 'non_predicate_passthrough' }
  if (vc === 'sqli_error') {
    return bad(
      'missing_host_boolean_pair',
      'sqli_error cannot confirm from error-only concrete arms; switch to oracle "sqli_boolean" with ' +
        'ctx.prove.booleanDiff ({{bool}} + booleanBase) or blind_time_sqli with ctx.prove.timingDiff.',
      'host_boolean_pair_custody_missing',
    )
  }
  return bad('missing_host_boolean_pair', undefined, 'host_boolean_pair_custody_missing')
}

type ArmParityInput = Parameters<typeof verifyBooleanArmBaseParity>[0]
export type BooleanArmParityResult =
  | Extract<ReturnType<typeof verifyBooleanArmBaseParity>, { ok: true }>
  | { readonly ok: false; readonly reason: string; readonly parityDefect: BooleanParityDefect }

/**
 * Kernel boolean base-value parity verdict plus a typed `parityDefect`. The verdict is the kernel's alone; the
 * defect is derived from the same structural facts the kernel branches on (predicate truth, base values, host pair),
 * never from its `reason` prose, so hints cannot drift when the kernel rewords a rejection.
 */
export function checkBooleanArmBaseParity(input: ArmParityInput): BooleanArmParityResult {
  const verdict = verifyBooleanArmBaseParity(input)
  return verdict.ok
    ? verdict
    : { ok: false, reason: verdict.reason, parityDefect: armParityDefect(input) }
}

function armParityDefect(input: ArmParityInput): BooleanParityDefect {
  const { controlValue: cv, variantValue: vv, baselineValue: bv, hostPair: hp } = input
  if (hp) {
    if (!hp.baseValue.trim()) return 'empty_boolean_base'
    return bv !== undefined && bv !== hp.baseValue
      ? 'baseline_base_value_mismatch'
      : 'arm_base_value_mismatch'
  }
  const standalone = (raw: string, truth: boolean | null) =>
    truth === null && parseStandaloneBooleanPredicate(raw) !== null
  if (
    bv !== undefined &&
    (stripBooleanPredicateSuffix(bv).predicateTruth !== null || standalone(bv, null))
  )
    return 'baseline_contains_predicate'
  const c = stripBooleanPredicateSuffix(cv),
    v = stripBooleanPredicateSuffix(vv)
  if (standalone(cv, c.predicateTruth) || standalone(vv, v.predicateTruth))
    return 'standalone_predicate_forbidden'
  const both = c.predicateTruth !== null && v.predicateTruth !== null
  if (both && c.predicateTruth === v.predicateTruth) return 'same_truth_predicates'
  // The arms agree on one base; the rejection is the baseline disagreeing with it.
  const armBase = both ? c.baseValue : c.predicateTruth !== null ? vv : cv
  const armsAgree = both
    ? c.baseValue === v.baseValue
    : (c.predicateTruth !== null ? c : v).baseValue === armBase
  return armsAgree && bv !== undefined && bv !== armBase
    ? 'baseline_base_value_mismatch'
    : 'arm_base_value_mismatch'
}
