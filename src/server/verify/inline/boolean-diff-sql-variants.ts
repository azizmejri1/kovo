/**
 * C27 W0D — boolean differential style variants beyond a plain SQL `WHERE` literal (defensive QA ladder only).
 *
 * The confirmation kernel mints exactly three host boolean pair styles (`numeric` / `single_quote` /
 * `double_quote`) and `parseBooleanPredicate` only recognizes trailing comparison predicates. This module therefore
 * describes the *sink shapes* an investigator must retry with (ORM `ORDER BY` CASE, `CASE WHEN`, JSONB key-path and
 * HQL boolean predicates) as host-side templates, plus the style order for quoted-key sinks. Only the kernel-compatible
 * whole-leaf `{{bool}}` + `booleanBase` hint of each variant is surfaced to callers (the templates stay host-internal,
 * so an investigator never loops on placeholders the host cannot render). It never mints, evaluates or confirms
 * anything: the untouched kernel remains authoritative.
 */
import type { BooleanPairStyle } from '../../kernel/support/boolean-pair.ts'

/** Boolean differential embedding contexts beyond a plain SQL `WHERE` literal. */
export type BooleanDifferentialStyleKind =
  | 'where_literal'
  | 'order_by'
  | 'case_when'
  | 'jsonb_key_path'
  | 'hql_boolean'

/**
 * One host-side candidate differential template for a non-`WHERE` sink shape. Templates are rendered with
 * `{{base}}` (the host-minted base value), `{{pred}}` (`a`/`b` predicate), `{{true}}`/`{{false}}` (minted pair
 * literals) and `{{path}}` (host-chosen column/key path). They are surfaced with an `unresolved` rejection so the
 * investigator retries with the sink-appropriate shape instead of repeating the same `WHERE` literal probe.
 */
export interface BooleanDifferentialStyleVariant {
  readonly kind: BooleanDifferentialStyleKind
  readonly template: string
  readonly preferredStyle: BooleanPairStyle
  /** Caller-facing retry guidance: only the renderable whole-leaf `{{bool}}` placeholder + `booleanBase`. */
  readonly hint: string
}

/** Caller-facing projection of a variant (no host-internal template). */
export type BooleanDifferentialStyleDiagnostic = Pick<
  BooleanDifferentialStyleVariant,
  'kind' | 'preferredStyle' | 'hint'
>

const WHOLE_LEAF_HINT =
  "Pass ONE template whose {{bool}} placeholder is the entire leaf value (no surrounding SQL) plus booleanBase: '<valid>'"
const wholeLeafHint = (sink: string, style: BooleanPairStyle): string =>
  `${WHOLE_LEAF_HINT} for this ${sink} leaf; omit booleanStyle (the host ladder tries ${style} first).`

const SQL_STYLE_KINDS: readonly BooleanDifferentialStyleKind[] = Object.freeze([
  'where_literal',
  'order_by',
  'case_when',
  'jsonb_key_path',
  'hql_boolean',
])

const STYLE_VARIANTS: Readonly<
  Record<BooleanDifferentialStyleKind, BooleanDifferentialStyleVariant>
> = Object.freeze({
  where_literal: {
    kind: 'where_literal',
    template: "{{base}}' AND {{pred}}-- -",
    preferredStyle: 'numeric',
    hint: wholeLeafHint('filter', 'numeric'),
  },
  order_by: {
    kind: 'order_by',
    template: '{{base}} ORDER BY (CASE WHEN ({{pred}}) THEN 1 ELSE 2 END)-- -',
    preferredStyle: 'numeric',
    hint: wholeLeafHint('sort / order', 'numeric'),
  },
  case_when: {
    kind: 'case_when',
    template: '{{base}} AND (CASE WHEN ({{pred}}) THEN 1 ELSE 2 END)',
    preferredStyle: 'numeric',
    hint: wholeLeafHint('conditional expression', 'numeric'),
  },
  jsonb_key_path: {
    kind: 'jsonb_key_path',
    template: "{{base}}' AND ({{path}}->>'{{key}}' = {{true}})-- -",
    preferredStyle: 'single_quote',
    hint: wholeLeafHint('JSON key-path', 'single_quote'),
  },
  hql_boolean: {
    kind: 'hql_boolean',
    template: "{{base}}' AND ({{path}} = {{true}})-- -",
    preferredStyle: 'single_quote',
    hint: wholeLeafHint('entity-query', 'single_quote'),
  },
})

/** Structural SQL/HQL syntax markers of one arm (bounded; no target names, no English word lists). */
function styleKindsOf(text: string): BooleanDifferentialStyleKind[] {
  const kinds: BooleanDifferentialStyleKind[] = ['where_literal']
  if (/\border\s+by\b/i.test(text)) kinds.push('order_by')
  if (/\bcase\s+when\b/i.test(text)) kinds.push('case_when')
  if (/->>|\bjsonb\b/i.test(text)) kinds.push('jsonb_key_path')
  if (/\bhql\b|\bentity\s+name\b/i.test(text)) kinds.push('hql_boolean')
  return kinds
}

/**
 * Host-side contextual differential ladder: detects the sink shape from the caller's arm templates (or an explicit
 * `sqlContext` argument) and returns every applicable non-`WHERE` variant, `where_literal` always first.
 */
export function booleanDifferentialStyleVariants(input: {
  readonly arms?: readonly unknown[]
  readonly sqlContext?: string | null
}): readonly BooleanDifferentialStyleVariant[] {
  const kinds = new Set<BooleanDifferentialStyleKind>(['where_literal'])
  const explicit = (input.sqlContext ?? '')
    .trim()
    .toLowerCase()
    .replace(/[\s-]+/g, '_')
  if (SQL_STYLE_KINDS.includes(explicit as BooleanDifferentialStyleKind)) {
    kinds.add(explicit as BooleanDifferentialStyleKind)
  }
  let text = ''
  try {
    text = JSON.stringify(input.arms ?? []).slice(0, 16_384)
  } catch {
    text = ''
  }
  if (text) for (const kind of styleKindsOf(text)) kinds.add(kind)
  return Object.freeze(
    SQL_STYLE_KINDS.filter(kind => kinds.has(kind)).map(kind => STYLE_VARIANTS[kind]),
  )
}

/**
 * Order the bounded style ladder for the detected sink shape: a JSONB key-path / HQL predicate compares quoted
 * strings, so `single_quote` is tried first; everything else keeps the embedding-derived order.
 */
export function booleanDifferentialStyleLadderForContext(
  base: readonly BooleanPairStyle[],
  kinds: readonly BooleanDifferentialStyleKind[],
): readonly BooleanPairStyle[] {
  if (!kinds.some(k => k === 'jsonb_key_path' || k === 'hql_boolean')) return base
  return [...base].sort((a, b) => (a === 'single_quote' ? -1 : b === 'single_quote' ? 1 : 0))
}

/** Caller-facing diagnostics for an `unresolved` rejection: kind, preferred style and whole-leaf hint only. */
export function booleanDifferentialStyleDiagnostics(
  variants: readonly BooleanDifferentialStyleVariant[],
): readonly BooleanDifferentialStyleDiagnostic[] {
  return variants.map(({ kind, preferredStyle, hint }) => ({ kind, preferredStyle, hint }))
}

/** Coerced `booleanStyle` alias: a sink kind / leaf embedding that orders the ladder instead of pinning one style. */
export interface BooleanStyleSinkAlias {
  readonly sinkKind: BooleanDifferentialStyleKind | null
  readonly ladderPreference: BooleanPairStyle | null
}

/** Leaf-embedding aliases (separator-normalized) whose sink compares quoted strings. */
const QUOTED_EMBEDDING_ALIASES: ReadonlySet<string> = new Set([
  'json_string',
  'json_array_element',
  'quoted',
])

/**
 * Map a separator-normalized `booleanStyle` value naming a sink kind (`order_by`, `jsonb_key_path`, ...) or a
 * quoted leaf embedding (`json_string`, `json_array_element`, `quoted`) to a ladder preference. The kernel still
 * mints one of its three styles; this only reorders the bounded ladder. `null` = not an alias (fail closed upstream).
 */
export function booleanStyleSinkAlias(folded: string): BooleanStyleSinkAlias | null {
  if (QUOTED_EMBEDDING_ALIASES.has(folded))
    return { sinkKind: null, ladderPreference: 'single_quote' }
  const kind = SQL_STYLE_KINDS.find(k => k === folded)
  if (!kind) return null
  return {
    sinkKind: kind,
    ladderPreference: kind === 'where_literal' ? null : STYLE_VARIANTS[kind].preferredStyle,
  }
}
