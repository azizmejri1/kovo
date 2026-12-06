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
const DEFECT_HINTS: Readonly<Record<BooleanParityDefect, string>> = {
  empty_boolean_base: 'Pass a non-empty booleanBase or concrete baseline arm value.',
  missing_boolean_base: "Pass booleanBase: '<value>' or a concrete baseline arm on {p}.",
  invalid_boolean_base_object:
    "Object booleanBase must be a request target (path/url + query/json) carrying {p}; or pass booleanBase: '<value>'.",
  baseline_base_value_mismatch:
    'Match baseline {p} to booleanBase (with affixes), or omit baseline.',
  arm_base_value_mismatch: 'Share one base on {p}; use {{boolBase}}/{{boolTrue}}/{{boolFalse}}.',
  baseline_arm_identity_mismatch:
    'Keep baseline/control/variant identical except {p} (or omit baseline).',
  baseline_contains_predicate:
    'Baseline {p} must hold a non-predicate base value (or {{boolBase}}).',
  standalone_predicate_forbidden:
    'Anchor {p} to a non-empty booleanBase + {{boolTrue}}/{{boolFalse}}.',
  same_truth_predicates: 'Use opposite truth values on {p} ({{boolTrue}} vs {{boolFalse}}).',
  placeholder_affix_mismatch:
    'Keep prefix/suffix around placeholders identical on {p} across arms.',
  placeholder_arm_mismatch: 'Use opposing {{boolTrue}} and {{boolFalse}} on control and variant.',
  missing_host_boolean_pair: `Host pair required: ${BOOLEAN_DIFF_SCRIPT_EXAMPLE}.`,
  arm_identity_parity:
    'Keep origin, method, path, persona, and other fields identical across arms.',
}

export const booleanParityDefectHint = (defect: BooleanParityDefect, param?: string): string =>
  DEFECT_HINTS[defect].replaceAll('{p}', param ? `"${param}"` : 'the injected param')

type Ph = { k: 'v'; v: string } | { k: 'p'; tok: string; pre: string; suf: string } | { k: 'bad' }

function parsePh(raw: string): Ph {
  const s = raw
    .replaceAll('{{boolBase}}{{boolTrueSuffix}}', '{{boolTrue}}')
    .replaceAll('{{boolBase}}{{boolFalseSuffix}}', '{{boolFalse}}')
  let hit: { tok: string; i: number } | null = null
  for (const tok of BOOLEAN_PLACEHOLDERS) {
    for (let i = s.indexOf(tok); i >= 0; i = s.indexOf(tok, i + tok.length)) {
      if (hit) return { k: 'bad' }
      hit = { tok, i }
    }
  }
  return hit
    ? { k: 'p', tok: hit.tok, pre: s.slice(0, hit.i), suf: s.slice(hit.i + hit.tok.length) }
    : { k: 'v', v: raw }
}

function replaceParam(norm: Record<string, unknown>, key: string, repl: string) {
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

export function normalizeBooleanDiffArgs(
  defaultOrigin: string | undefined,
  args: Record<string, unknown>,
  session: string,
): BooleanDiffNormalizationResult {
  const rawBase = args.booleanBase ?? args.boolean_base ?? args.baseValue ?? args.base_value
  const exp =
    typeof rawBase === 'string'
      ? rawBase
      : typeof rawBase === 'number' && Number.isFinite(rawBase)
        ? String(rawBase)
        : null
  let ep: string | null = null,
    param: string | undefined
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
    reason: r ?? booleanParityDefectHint(d, param),
    hint: booleanParityDefectHint(d, param),
    endpoint: ep,
    ...(param ? { differingParam: param } : {}),
  })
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
  if (!par.ok)
    return bad(
      'arm_identity_parity',
      `Differential arm identity rejected: ${par.reason}`,
      'arm_identity_parity',
      'structural_diff',
    )
  param = par.differingParam
  if (baseN) {
    const bp = checkArmIdentityParity(defaultOrigin, baseN, varN)
    if (!bp.ok || bp.differingParam !== param) {
      const detail = bp.ok
        ? `baseline differing parameter "${bp.differingParam}" != "${param}"`
        : bp.reason
      return bad(
        'baseline_arm_identity_mismatch',
        `Differential baseline arm identity rejected: ${detail}`,
        'arm_identity_parity',
      )
    }
  }
  const cVal = paramMapFromArmArgs(ctlN)[param] ?? '',
    vVal = paramMapFromArmArgs(varN)[param] ?? ''
  const bVal = baseN ? (paramMapFromArmArgs(baseN)[param] ?? '') : undefined
  let objB: string | null = null
  if (exp === null && asRecord(rawBase)) {
    let baseTarget: Record<string, unknown>
    try {
      baseTarget = normalizeArmTarget(defaultOrigin, rawBase, {
        sessionGroupRole: 'setup',
        session,
      })
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err)
      return bad(
        'invalid_boolean_base_object',
        `Object booleanBase is not a request target: ${detail}`,
      )
    }
    const v = paramMapFromArmArgs(baseTarget)[param]
    if (typeof v === 'string' && v.trim() && !BOOLEAN_PLACEHOLDERS.some(p => v.includes(p)))
      objB = v
  }
  const rawExp = exp ?? objB,
    cPh = parsePh(cVal),
    vPh = parsePh(vVal),
    bPh = bVal !== undefined ? parsePh(bVal) : null
  if (cPh.k === 'bad' || vPh.k === 'bad' || bPh?.k === 'bad') return bad('placeholder_arm_mismatch')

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
    if (cPh.k !== 'p' || vPh.k !== 'p') return bad('placeholder_arm_mismatch')
    const full = isPair(cPh.tok, vPh.tok, '{{boolTrue}}', '{{boolFalse}}'),
      suf = isPair(cPh.tok, vPh.tok, '{{boolTrueSuffix}}', '{{boolFalseSuffix}}')
    if (!full && !suf) return bad('placeholder_arm_mismatch')
    if (cPh.pre !== vPh.pre || cPh.suf !== vPh.suf) return bad('placeholder_affix_mismatch')
    if (bPh?.k === 'p' && bPh.tok !== '{{boolBase}}') return bad('baseline_contains_predicate')
    if (bPh?.k === 'p' && (bPh.pre !== cPh.pre || bPh.suf !== cPh.suf))
      return bad('placeholder_affix_mismatch')
    const affix = Boolean(cPh.pre || cPh.suf),
      cTrue = cPh.tok === '{{boolTrue}}' || cPh.tok === '{{boolTrueSuffix}}'
    let eff = ''
    if (suf && `${cPh.pre}${cPh.suf}`.trim()) {
      eff = `${cPh.pre}${cPh.suf}`
      if ((exp !== null && exp !== eff) || (bPh?.k === 'v' && bPh.v !== eff))
        return bad('baseline_base_value_mismatch')
    } else if (rawExp !== null) {
      eff = suf ? rawExp : `${cPh.pre}${rawExp}${cPh.suf}`
      if (bPh?.k === 'v' && bPh.v !== eff) return bad('baseline_base_value_mismatch')
    } else if (bPh?.k === 'v') {
      if (!bPh.v.trim()) return bad('empty_boolean_base')
      if (
        !suf &&
        (!bPh.v.startsWith(cPh.pre) ||
          !bPh.v.endsWith(cPh.suf) ||
          bPh.v.length < cPh.pre.length + cPh.suf.length)
      )
        return bad('baseline_base_value_mismatch')
      eff = bPh.v
    } else return bad('missing_boolean_base')
    return !eff.trim()
      ? bad('empty_boolean_base')
      : okHost(eff, cTrue, null, full && !affix && bPh?.k === 'p' && !bPh.pre && !bPh.suf)
  }

  if (bPh?.k === 'p' && bPh.tok !== '{{boolBase}}') return bad('baseline_contains_predicate')
  if (
    bPh?.k === 'v' &&
    (!bPh.v.trim() ||
      stripBooleanPredicateSuffix(bPh.v).predicateTruth !== null ||
      parseStandaloneBooleanPredicate(bPh.v))
  ) {
    return bad(!bPh.v.trim() ? 'empty_boolean_base' : 'baseline_contains_predicate')
  }
  const cP = parseBooleanPredicate(cVal),
    vP = parseBooleanPredicate(vVal)
  if (
    (!cP && parseStandaloneBooleanPredicate(cVal)) ||
    (!vP && parseStandaloneBooleanPredicate(vVal))
  )
    return bad('standalone_predicate_forbidden')
  if (cP && vP) {
    if (cP.truth === vP.truth) return bad('same_truth_predicates')
    if (cP.baseValue !== vP.baseValue) return bad('arm_base_value_mismatch')
    if (!cP.baseValue.trim()) return bad('empty_boolean_base')
    if ((exp !== null && exp !== cP.baseValue) || (bPh?.k === 'v' && bPh.v !== cP.baseValue))
      return bad('baseline_base_value_mismatch')
    const q = cP.quoteDelimiter === vP.quoteDelimiter ? cP.quoteDelimiter : null
    return okHost(
      cP.baseValue,
      cP.truth,
      q === null ? null : q === "'" ? 'single_quote' : q === '"' ? 'double_quote' : 'numeric',
    )
  }
  const vc =
    typeof args.vulnClass === 'string'
      ? args.vulnClass
          .trim()
          .toLowerCase()
          .replace(/[\s-]+/g, '_')
      : ''
  const hasPh =
    hasAnyPlaceholder(args.control, BOOLEAN_PLACEHOLDERS) ||
    hasAnyPlaceholder(args.variant, BOOLEAN_PLACEHOLDERS) ||
    (args.baseline != null && hasAnyPlaceholder(args.baseline, BOOLEAN_PLACEHOLDERS))
  return exp !== null || hasPh || QD_CLASSES.has(vc)
    ? bad('missing_host_boolean_pair', undefined, 'host_boolean_pair_custody_missing')
    : { ok: true, kind: 'non_predicate_passthrough' }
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
