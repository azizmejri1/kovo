/**
 * Schema-validated data/logic split for `boolean-diff-style-ladder.ts`: the shipped
 * `boolean-diff-styles.data.json` catalog parses cleanly with pre-split parity, and
 * `parseBooleanDiffStyleCatalog` fails closed on every schema violation.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import {
  BOOLEAN_STYLE_INVALID_HINT,
  normalizeBooleanStyleArg,
  parseBooleanDiffStyleCatalog,
} from '../src/server/verify/inline/boolean-diff-style-ladder.ts'

const CATALOG_URL = new URL(
  '../src/server/verify/inline/boolean-diff-styles.data.json',
  import.meta.url,
)
const loadRaw = (): Record<string, unknown> =>
  JSON.parse(readFileSync(CATALOG_URL, 'utf8')) as Record<string, unknown>

/** Pre-split inline tables, pinned verbatim. */
const PRE_SPLIT_SYNONYMS = {
  string: 'single_quote',
  single_quoted: 'single_quote',
  singlequote: 'single_quote',
  double_quoted: 'double_quote',
  doublequote: 'double_quote',
  number: 'numeric',
  int: 'numeric',
  integer: 'numeric',
}
const PRE_SPLIT_PLACEHOLDERS = [
  { token: '{{boolBase}}', pairField: 'baseValue' },
  { token: '{{boolTrue}}', pairField: 'trueValue' },
  { token: '{{boolFalse}}', pairField: 'falseValue' },
  { token: '{{boolTrueSuffix}}', pairField: 'trueSuffix' },
  { token: '{{boolFalseSuffix}}', pairField: 'falseSuffix' },
]
const PRE_SPLIT_HINT =
  'Omit booleanStyle to let the host try single_quote -> double_quote -> numeric automatically, ' +
  "or pass one of: 'numeric' | 'single_quote' | 'double_quote' (a sink kind such as order_by only orders the ladder)."

type Mutate = (raw: Record<string, unknown>) => void
const styles = (raw: Record<string, unknown>) => raw.styles as Record<string, unknown>[]
const placeholders = (raw: Record<string, unknown>) =>
  raw.templatePlaceholders as Record<string, unknown>[]

function assertRejects(mutate: Mutate, message: RegExp): void {
  const raw = loadRaw()
  mutate(raw)
  assert.throws(() => parseBooleanDiffStyleCatalog(raw), message)
}

describe('boolean-diff-styles.data.json catalog', () => {
  test('the shipped catalog parses and reproduces the pre-split tables exactly', () => {
    const catalog = parseBooleanDiffStyleCatalog(loadRaw())
    assert.deepEqual({ ...catalog.synonyms }, PRE_SPLIT_SYNONYMS)
    assert.deepEqual(catalog.templatePlaceholders, PRE_SPLIT_PLACEHOLDERS)
    assert.equal(catalog.invalidHint, PRE_SPLIT_HINT)
    assert.equal(BOOLEAN_STYLE_INVALID_HINT, PRE_SPLIT_HINT)
  })

  test('normalizeBooleanStyleArg keeps pre-split folding behavior', () => {
    for (const [raw, style] of Object.entries(PRE_SPLIT_SYNONYMS)) {
      assert.deepEqual(normalizeBooleanStyleArg(raw), { ok: true, style }, raw)
    }
    assert.deepEqual(normalizeBooleanStyleArg(' Single-Quoted '), {
      ok: true,
      style: 'single_quote',
    })
    for (const raw of ['bogus', 'constructor', '__proto__', 'hasOwnProperty', 7]) {
      const parsed = normalizeBooleanStyleArg(raw)
      assert.equal(parsed.ok, false, String(raw))
      if (!parsed.ok) assert.ok(parsed.reason.endsWith(PRE_SPLIT_HINT), parsed.reason)
    }
  })
})

describe('parseBooleanDiffStyleCatalog fails closed', () => {
  test('rejects non-object roots and a wrong schema tag', () => {
    for (const raw of [null, undefined, 'x', [], 3]) {
      assert.throws(() => parseBooleanDiffStyleCatalog(raw), /root must be an object/)
    }
    assertRejects(raw => {
      raw.schema = 'kovo-boolean-diff-styles/v2'
    }, /schema must be "kovo-boolean-diff-styles\/v1"/)
  })

  test('rejects unknown extra keys at the root and per entry', () => {
    assertRejects(raw => {
      raw.extra = true
    }, /root has unknown key "extra"/)
    assertRejects(raw => {
      styles(raw)[0]!.ladderRank = 1
    }, /styles\[0\] has unknown key "ladderRank"/)
    assertRejects(raw => {
      placeholders(raw)[1]!.note = 'x'
    }, /templatePlaceholders\[1\] has unknown key "note"/)
  })

  test('rejects missing required fields', () => {
    assertRejects(raw => {
      delete raw.invalidHint
    }, /root is missing key "invalidHint"/)
    assertRejects(raw => {
      delete styles(raw)[2]!.synonyms
    }, /styles\[2\] is missing key "synonyms"/)
    assertRejects(raw => {
      delete placeholders(raw)[0]!.pairField
    }, /templatePlaceholders\[0\] is missing key "pairField"/)
  })

  test('rejects empty arrays, empty ids, and duplicate ids', () => {
    assertRejects(raw => {
      raw.styles = []
    }, /styles must be a non-empty array/)
    assertRejects(raw => {
      styles(raw)[0]!.id = ''
    }, /styles\[0\] id must be a non-empty string/)
    assertRejects(raw => {
      styles(raw)[1]!.id = styles(raw)[0]!.id
    }, /styles\[1\] duplicates id "single_quote"/)
    assertRejects(raw => {
      placeholders(raw)[2]!.id = placeholders(raw)[0]!.id
    }, /templatePlaceholders\[2\] duplicates id "boolBase"/)
  })

  test('rejects invalid enum values', () => {
    assertRejects(raw => {
      styles(raw)[0]!.id = 'backtick'
    }, /styles\[0\] id "backtick" is not a boolean pair style/)
    assertRejects(raw => {
      placeholders(raw)[0]!.pairField = 'challengeId'
    }, /templatePlaceholders\[0\] pairField is not a boolean pair field/)
  })

  test('rejects malformed or colliding synonyms', () => {
    assertRejects(raw => {
      styles(raw)[0]!.synonyms = 'string'
    }, /styles\[0\] synonyms must be an array/)
    assertRejects(raw => {
      styles(raw)[0]!.synonyms = ['Single Quote']
    }, /styles\[0\] bad synonym/)
    assertRejects(raw => {
      styles(raw)[2]!.synonyms = ['string']
    }, /styles\[2\] repeats synonym "string"/)
    assertRejects(raw => {
      styles(raw)[2]!.synonyms = ['numeric']
    }, /styles\[2\] repeats synonym "numeric"/)
  })

  test('rejects missing or unwrapped placeholder variables', () => {
    assertRejects(raw => {
      raw.templatePlaceholders = placeholders(raw).slice(0, 4)
    }, /must bind pairField "falseSuffix" exactly once \(got 0\)/)
    assertRejects(raw => {
      placeholders(raw)[4]!.pairField = 'baseValue'
    }, /must bind pairField "baseValue" exactly once \(got 2\)/)
    assertRejects(raw => {
      placeholders(raw)[0]!.token = 'boolBase'
    }, /templatePlaceholders\[0\] token must wrap the variable "boolBase"/)
    assertRejects(raw => {
      placeholders(raw)[0]!.token = '{{other}}'
    }, /templatePlaceholders\[0\] token must wrap the variable "boolBase"/)
  })

  test('rejects a hint that is empty or omits a catalog style', () => {
    assertRejects(raw => {
      raw.invalidHint = '  '
    }, /invalidHint must be non-empty/)
    assertRejects(raw => {
      raw.invalidHint = "pass 'numeric' or 'single_quote'"
    }, /invalidHint omits 'double_quote'/)
  })
})
