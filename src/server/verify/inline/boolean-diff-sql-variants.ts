/**
 * C27 W0D — boolean differential style variants beyond a plain SQL `WHERE` literal (defensive QA ladder only).
 *
 * The confirmation kernel mints exactly three host boolean pair styles (`numeric` / `single_quote` /
 * `double_quote`) and `parseBooleanPredicate` only recognizes trailing comparison predicates. This module therefore
 * describes the *sink shapes* an investigator must retry with (ORM `ORDER BY` CASE, `CASE WHEN`, JSONB key-path and
 * HQL boolean predicates) as host-side templates surfaced with an `unresolved` style rejection, plus the style order
 * for quoted-key sinks. It never mints, evaluates or confirms anything: the untouched kernel remains authoritative.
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
}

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
  },
  order_by: {
    kind: 'order_by',
    template: '{{base}} ORDER BY (CASE WHEN ({{pred}}) THEN 1 ELSE 2 END)-- -',
    preferredStyle: 'numeric',
  },
  case_when: {
    kind: 'case_when',
    template: '{{base}} AND (CASE WHEN ({{pred}}) THEN 1 ELSE 2 END)',
    preferredStyle: 'numeric',
  },
  jsonb_key_path: {
    kind: 'jsonb_key_path',
    template: "{{base}}' AND ({{path}}->>'{{key}}' = {{true}})-- -",
    preferredStyle: 'single_quote',
  },
  hql_boolean: {
    kind: 'hql_boolean',
    template: "{{base}}' AND ({{path}} = {{true}})-- -",
    preferredStyle: 'single_quote',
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
