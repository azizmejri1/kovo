// @kernel
/**
 * C13-S1 kernel zero-FP fortress: pure sync `compute_expr` (ssti / cmdi / code_eval) and `query_differential`
 * (sqli_boolean / sqli_error / nosqli) custody oracles. Runs every `tests/parity/corpus/c13-fp-compute-query-*.json`
 * `c13Pins` entry (rejecting FP variants + confirming vulnerable twins) against the real oracle, plus edge guards.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  evaluateComputeExprOracle,
  type ComputeExprChallenge,
  type ComputeExprInput,
} from '../src/server/kernel/oracles/compute-expr.ts'
import {
  evaluateQueryDifferentialOracle,
  type QueryDiffExchange,
  type QueryDiffInput,
} from '../src/server/kernel/oracles/query-differential.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CORPUS_DIR = join(ROOT, 'tests', 'parity', 'corpus')

interface Pin {
  id: string
  side: 'fp' | 'tp'
  oracle: 'compute_expr' | 'query_differential'
  input: ComputeExprInput | QueryDiffInput
  expected: { confirmed: boolean; reasonCode: string }
}
interface C13Case {
  id: string
  side: string
  expected: { confirmed: boolean }
  covers: { files: string[] }
  paths: Record<string, boolean>
  c13Pins: Pin[]
}

const cases: C13Case[] = readdirSync(CORPUS_DIR)
  .filter(f => f.startsWith('c13-fp-compute-query-') && f.endsWith('.json'))
  .sort()
  .map(f => JSON.parse(readFileSync(join(CORPUS_DIR, f), 'utf8')) as C13Case)

const COVER: Record<Pin['oracle'], string> = {
  compute_expr: 'src/server/kernel/oracles/compute-expr.ts',
  query_differential: 'src/server/kernel/oracles/query-differential.ts',
}
const run = (p: Pin) =>
  p.oracle === 'compute_expr'
    ? evaluateComputeExprOracle(p.input as ComputeExprInput)
    : evaluateQueryDifferentialOracle(p.input as QueryDiffInput)

describe('c13 compute/query corpus pins (@kernel)', () => {
  it('ships >= 6 rejecting FP corpus cases, each with FP variants and a confirming twin', () => {
    assert.ok(cases.length >= 6, `expected >= 6 c13-fp-compute-query cases, found ${cases.length}`)
    for (const c of cases) {
      assert.equal(c.side, 'fp', c.id)
      assert.equal(c.expected.confirmed, false, c.id)
      assert.ok(Object.values(c.paths).filter(Boolean).length >= 2, `${c.id}: >= 2 entry points`)
      assert.ok(
        c.c13Pins.some(p => p.side === 'fp'),
        `${c.id}: needs an FP pin`,
      )
      assert.ok(
        c.c13Pins.some(p => p.side === 'tp'),
        `${c.id}: needs a vulnerable twin`,
      )
    }
    const ids = cases.flatMap(c => c.c13Pins.map(p => p.id))
    assert.equal(new Set(ids).size, ids.length, 'pin ids are unique')
    const codes = new Set(
      cases.flatMap(c => c.c13Pins.filter(p => p.side === 'fp').map(p => p.expected.reasonCode)),
    )
    for (const need of [
      'raw_expression_echoed',
      'single_challenge_only',
      'answer_in_benign_control',
      'volatile_only_divergence',
      'non_repeatable_pair',
      'identical_error_envelopes',
    ]) {
      assert.ok(codes.has(need), `missing required FP class ${need}`)
    }
  })

  for (const c of cases) {
    for (const p of c.c13Pins) {
      it(`${c.id} :: ${p.side.toUpperCase()} ${p.id}`, () => {
        assert.ok(
          c.covers.files.includes(COVER[p.oracle]),
          `${c.id}: covers.files must list ${COVER[p.oracle]}`,
        )
        const v = run(p)
        assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.reasonCode} (${v.reason})`)
        assert.equal(v.reasonCode, p.expected.reasonCode, `${p.id}: ${v.reason}`)
        assert.equal(v.rejectedBy, v.confirmed ? null : v.reasonCode)
        assert.ok(Object.isFrozen(v))
        assert.deepEqual(run(p), v, `${p.id}: deterministic`)
      })
    }
  }
})

// ---- compute_expr edge guards ----------------------------------------------------------------

const H = { 'content-type': 'application/json' }
const ROUTE = '/api/v1/preview/render'
const mul = (a: string, b: string): string => String(BigInt(a) * BigInt(b))
const html = (v: string): string => JSON.stringify({ html: `<p>Hello ${v}</p>` })
const ceEx = (exchangeId: string, seq: number, template: string, body: string, status = 200) => ({
  exchangeId,
  seq,
  method: 'POST',
  pathAndQuery: ROUTE,
  status,
  requestHeaders: H,
  requestJson: { template },
  responseHeaders: H,
  responseBody: body,
})
function chal(
  id: string,
  seq: number,
  a: string,
  b: string,
  body: (expr: string, x: string) => string = (_e, x) => html(x),
): ComputeExprChallenge {
  const expr = `{{${a}*${b}}}`
  const expected = mul(a, b)
  return { expr, factors: [a, b], expected, exchange: ceEx(id, seq, expr, body(expr, expected)) }
}
const LIT = 'kovo-benign-literal-q7m2'
const ce = (o: Partial<ComputeExprInput> = {}): ComputeExprInput => ({
  vulnClass: 'ssti',
  benignControl: { literal: LIT, exchange: ceEx('ctl', 1, LIT, html(LIT)) },
  challengeA: chal('ca', 2, '4817', '3923'),
  challengeB: chal('cb', 3, '6271', '5039'),
  ...o,
})
const ceCode = (o: Partial<ComputeExprInput>) => evaluateComputeExprOracle(ce(o)).reasonCode

describe('compute_expr oracle guards (@kernel)', () => {
  it('confirms the clean vulnerable twin for every class', () => {
    for (const vulnClass of ['ssti', 'cmdi', 'code_eval'] as const) {
      const v = evaluateComputeExprOracle(ce({ vulnClass }))
      assert.equal(v.confirmed, true, v.reason)
      assert.equal(v.vulnClass, vulnClass)
      assert.equal(v.witnessExchangeId, 'cb')
    }
  })

  it('fails closed on malformed input and unknown classes', () => {
    assert.equal(evaluateComputeExprOracle(null as never).reasonCode, 'malformed_input')
    assert.equal(ceCode({ vulnClass: 'xss' as never }), 'malformed_input')
    assert.equal(ceCode({ challengeB: undefined as never }), 'malformed_input')
    const noSeq = { ...chal('cb', 3, '6271', '5039') }
    assert.equal(
      ceCode({ challengeB: { ...noSeq, exchange: { ...noSeq.exchange, seq: 1.5 } } }),
      'malformed_input',
    )
  })

  it('rejects duplicate exchanges, route drift, and a control that does not precede the challenges', () => {
    const a = chal('ca', 2, '4817', '3923')
    assert.equal(
      ceCode({ challengeB: { ...chal('cb', 3, '6271', '5039'), exchange: { ...a.exchange } } }),
      'duplicate_exchange',
    )
    const off = chal('cb', 3, '6271', '5039')
    assert.equal(
      ceCode({
        challengeB: { ...off, exchange: { ...off.exchange, pathAndQuery: '/api/v1/other' } },
      }),
      'route_mismatch',
    )
    assert.equal(
      ceCode({
        benignControl: { literal: LIT, exchange: ceEx('ctl', 3, LIT, html(LIT)) },
        challengeB: chal('cb', 4, '6271', '5039'),
      }),
      'control_not_prior',
    )
  })

  it('rejects a product mismatch, factors inside the product, and non-distinct challenges', () => {
    assert.equal(
      ceCode({ challengeA: { ...chal('ca', 2, '4817', '3923'), expected: '18897092' } }),
      'challenge_product_mismatch',
    )
    assert.equal(ceCode({ challengeA: chal('ca', 2, '123456', '100') }), 'challenge_trivial')
    assert.equal(ceCode({ challengeA: chal('ca', 2, '0481', '3923') }), 'challenge_trivial')
    const same = chal('cb', 3, '4817', '3923')
    assert.equal(
      ceCode({ challengeB: { ...same, expr: `${same.expr} ` } }),
      'challenge_not_distinct',
    )
  })

  it('rejects answers or expressions missing from / tainting the request plane', () => {
    const tainted = chal('cb', 3, '6271', '5039')
    assert.equal(
      ceCode({
        challengeB: {
          ...tainted,
          exchange: { ...tainted.exchange, pathAndQuery: `${ROUTE}?hint=${tainted.expected}` },
        },
      }),
      'answer_in_request',
    )
    // R3-05: a percent-encoded answer smuggled into a sibling slot is decoded-reflected, not evaluated.
    const enc = [...tainted.expected].map(d => `%3${d}`).join('')
    for (const where of ['query', 'body'] as const) {
      const ex =
        where === 'query'
          ? { ...tainted.exchange, pathAndQuery: `${ROUTE}?note=${enc}` }
          : { ...tainted.exchange, requestJson: { template: tainted.expr, note: enc } }
      assert.equal(ceCode({ challengeB: { ...tainted, exchange: ex } }), 'answer_in_request')
    }
    const unsent = chal('cb', 3, '6271', '5039')
    assert.equal(
      ceCode({
        challengeB: {
          ...unsent,
          exchange: { ...unsent.exchange, requestJson: { template: 'other' } },
        },
      }),
      'challenge_not_sent',
    )
    assert.equal(
      ceCode({ benignControl: { literal: 'not-sent', exchange: ceEx('ctl', 1, LIT, html(LIT)) } }),
      'control_lacks_literal',
    )
  })

  it('rejects error / non-2xx outcomes on the control and probes, including 2xx error envelopes', () => {
    assert.equal(
      ceCode({ benignControl: { literal: LIT, exchange: ceEx('ctl', 1, LIT, html(LIT), 500) } }),
      'control_not_ok',
    )
    const gql = chal('ca', 2, '4817', '3923', (_e, x) =>
      JSON.stringify({ errors: [{ message: `bad ${x}` }] }),
    )
    assert.equal(ceCode({ challengeA: gql }), 'probe_not_ok')
  })

  it('rejects percent-encoded echo, cross-talk, and a fully unsolved pair', () => {
    const enc = chal('ca', 2, '4817', '3923', (e, x) => html(`${encodeURIComponent(e)} ${x}`))
    assert.equal(ceCode({ challengeA: enc }), 'raw_expression_echoed')
    const b = chal('cb', 3, '6271', '5039')
    const leaky = chal('ca', 2, '4817', '3923', (_e, x) => html(`${x} ${b.expected}`))
    assert.equal(ceCode({ challengeA: leaky, challengeB: b }), 'stale_answer_cross_talk')
    assert.equal(
      ceCode({
        challengeA: chal('ca', 2, '4817', '3923', () => html('x')),
        challengeB: chal('cb', 3, '6271', '5039', () => html('y')),
      }),
      'challenge_unsolved',
    )
  })
})

// ---- query_differential edge guards ----------------------------------------------------------

const QR = '/api/v1/catalog/items'
const item = { id: 7, name: 'Widget', price: 1299 }
const rid = (n: number): string => `3f2a9c1e-4b1d-4e8a-9c7f-${String(n).padStart(12, '0')}`
const body = (items: unknown[], n: number, extra: Record<string, unknown> = {}): string =>
  JSON.stringify({
    items,
    total: items.length,
    requestId: rid(n),
    servedAt: `2026-12-04T10:00:0${n}Z`,
    ...extra,
  })
const qx = (
  exchangeId: string,
  arm: string,
  responseBody: string,
  status = 200,
): QueryDiffExchange => ({
  exchangeId,
  method: 'GET',
  pathAndQuery: `${QR}?id=7&kovo_arm=${arm}`,
  status,
  responseHeaders: H,
  responseBody,
})
const qd = (
  o: {
    vc?: QueryDiffInput['vulnClass']
    b?: QueryDiffExchange
    t1?: QueryDiffExchange
    f1?: QueryDiffExchange
    t2?: QueryDiffExchange
    f2?: QueryDiffExchange
  } = {},
): QueryDiffInput => ({
  vulnClass: o.vc ?? 'sqli_boolean',
  baseline: o.b ?? qx('base', 'b', body([item], 1)),
  pair1: {
    trueStep: o.t1 ?? qx('t1', 't1', body([item], 2)),
    falseStep: o.f1 ?? qx('f1', 'f1', body([], 3)),
  },
  pair2: {
    trueStep: o.t2 ?? qx('t2', 't2', body([item], 4)),
    falseStep: o.f2 ?? qx('f2', 'f2', body([], 5)),
  },
})
const qdCode = (o: Parameters<typeof qd>[0]) => evaluateQueryDifferentialOracle(qd(o)).reasonCode

describe('query_differential oracle guards (@kernel)', () => {
  it('confirms the clean twin (JSON count delta, auth-denied false arm, HTML list delta)', () => {
    assert.equal(evaluateQueryDifferentialOracle(qd()).confirmed, true)
    assert.equal(evaluateQueryDifferentialOracle(qd({ vc: 'nosqli' })).confirmed, true)
    const den = JSON.stringify({ error: 'invalid_credentials' })
    assert.equal(
      qdCode({ f1: qx('f1', 'f1', den, 401), f2: qx('f2', 'f2', den, 401) }),
      'confirmed',
    )
    const page = (rows: string[], n: number) =>
      `<ul>${rows.map(r => `<li>${r}</li>`).join('')}</ul><small>${rid(n)} at 10:00:0${n}</small>`
    const h = (id: string, rows: string[], n: number) => qx(id, id, page(rows, n))
    const v = evaluateQueryDifferentialOracle(
      qd({
        b: h('base', ['Widget'], 1),
        t1: h('t1', ['Widget'], 2),
        f1: h('f1', [], 3),
        t2: h('t2', ['Widget'], 4),
        f2: h('f2', [], 5),
      }),
    )
    assert.equal(v.confirmed, true, v.reason)
  })

  it('fails closed on malformed input, duplicates, route drift, and identical true/false requests', () => {
    assert.equal(evaluateQueryDifferentialOracle(undefined as never).reasonCode, 'malformed_input')
    assert.equal(qdCode({ vc: 'xss' as never }), 'malformed_input')
    assert.equal(qdCode({ t2: qx('t1', 't2', body([item], 4)) }), 'duplicate_exchange')
    assert.equal(
      qdCode({ f2: { ...qx('f2', 'f2', body([], 5)), pathAndQuery: '/api/v1/other?x=1' } }),
      'route_mismatch',
    )
    assert.equal(qdCode({ f1: qx('f1', 't1', body([], 3)) }), 'same_request_arms')
  })

  it('R3-05 FP: a true arm that replays the baseline request carries no injected predicate', () => {
    // Plain lookup-by-value endpoint: baseline replayed as "true", any other value as "false".
    assert.equal(qdCode({ t1: qx('t1', 'b', body([item], 2)) }), 'true_arm_replays_baseline')
    assert.equal(qdCode({ t2: qx('t2', 'b', body([item], 4)) }), 'true_arm_replays_baseline')
  })

  it('rejects identical raw responses and unstable / class-mismatched false arms', () => {
    const same = body([item], 9)
    assert.equal(
      qdCode({ t1: qx('t1', 't1', same), f1: qx('f1', 'f1', same), b: qx('base', 'b', same) }),
      'identical_true_false',
    )
    assert.equal(
      qdCode({ f2: qx('f2', 'f2', JSON.stringify({ items: [], total: 0, note: 'x' })) }),
      'false_arm_unstable',
    )
    const err = JSON.stringify({ error: 'internal' })
    assert.equal(
      qdCode({ f1: qx('f1', 'f1', err, 500), f2: qx('f2', 'f2', err, 500) }),
      'false_arm_error',
    )
    assert.equal(qdCode({ vc: 'sqli_error' }), 'false_arm_not_error')
  })

  it('treats a field that differs between same-polarity repeats as noise, never as signal', () => {
    const v = evaluateQueryDifferentialOracle(
      qd({
        t1: qx('t1', 't1', body([item], 2, { shard: 'a' })),
        t2: qx('t2', 't2', body([item], 4, { shard: 'b' })),
        f1: qx('f1', 'f1', body([item], 3, { shard: 'c' })),
        f2: qx('f2', 'f2', body([item], 5, { shard: 'd' })),
        b: qx('base', 'b', body([item], 1, { shard: 'e' })),
      }),
    )
    assert.equal(v.reasonCode, 'volatile_only_divergence')
  })

  it('caps pathological depth instead of recursing unbounded', () => {
    let deep: unknown = 1
    for (let i = 0; i < 64; i++) deep = { d: deep }
    assert.equal(qdCode({ t1: qx('t1', 't1', JSON.stringify(deep)) }), 'input_over_cap')
  })
})

describe('c13 oracle purity (@kernel)', () => {
  it('imports only the TypedOutcome fold and never reads clocks, randomness, or I/O', () => {
    for (const f of Object.values(COVER)) {
      const src = readFileSync(join(ROOT, f), 'utf8')
      const imports = [...src.matchAll(/^import [^;]*? from '([^']+)'/gms)].map(m => m[1])
      assert.deepEqual(imports, ['../support/typed-outcome.ts'], f)
      for (const banned of [
        'Date.now',
        'new Date(',
        'Math.random',
        'performance.now',
        'process.env',
        'async ',
        'new RegExp',
      ]) {
        assert.ok(!src.includes(banned), `${f}: ${banned}`)
      }
    }
  })
})
