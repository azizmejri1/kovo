// @kernel
/**
 * BH6-02 / BH6-04 kernel hardening pins (pure, hermetic, no I/O).
 *
 * BH6-02: `compute-expr` treats request headers as request plane (a header-echo clean twin that smuggles the
 * answer is rejected with `answer_in_request`; a header-carried expression counts as sent), decodes form `+`, and
 * the live dispatcher passes the rendered expression carrier of custom-dialect templates.
 * BH6-04: `sqli_error` stays error-class through the dispatcher, and `query-differential` distinguishes
 * header-carried true / false / baseline arms while per-request nonce headers never make arms look distinct.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  evaluateComputeExprOracle,
  type ComputeExprExchange,
  type ComputeExprInput,
} from '../src/server/kernel/oracles/compute-expr.ts'
import {
  evaluateQueryDifferentialOracle,
  type QueryDiffExchange,
  type QueryDiffInput,
} from '../src/server/kernel/oracles/query-differential.ts'
import {
  computeExprCustodyRequest,
  dispatchNonAuthzCustody,
  queryDiffCustodyRequest,
  queryDiffVulnClassOf,
  renderedExpressionCarrier,
  type CustodyExchange,
} from '../src/server/verify/inline/non-authz-dispatch.ts'

// ===== compute-expr (BH6-02) =====

const A = { a: 123, b: 4567, expected: '561741' }
const B = { a: 271, b: 3049, expected: '826279' }

function cx(
  id: string,
  seq: number,
  pathAndQuery: string,
  responseBody: string,
  requestHeaders: Record<string, string> | null = null,
): ComputeExprExchange & CustodyExchange {
  return {
    exchangeId: id,
    seq,
    origin: 'http://127.0.0.1:1',
    method: 'GET',
    pathAndQuery,
    status: 200,
    requestHeaders,
    requestBody: null,
    responseHeaders: { 'content-type': 'text/plain' },
    responseBody,
  }
}

function computeInput(
  control: ComputeExprExchange,
  exA: ComputeExprExchange,
  exB: ComputeExprExchange,
  exprA = `${A.a}*${A.b}`,
  exprB = `${B.a}*${B.b}`,
  literal = 'hello',
): ComputeExprInput {
  return {
    vulnClass: 'ssti',
    challengeA: {
      expr: exprA,
      factors: [String(A.a), String(A.b)],
      expected: A.expected,
      exchange: exA,
    },
    challengeB: {
      expr: exprB,
      factors: [String(B.a), String(B.b)],
      expected: B.expected,
      exchange: exB,
    },
    benignControl: { literal, exchange: control },
  }
}

describe('BH6-02 compute-expr request-header plane', () => {
  it('rejects a header-echo clean twin that smuggles the answer in a request header (answer_in_request)', () => {
    // Non-evaluating twin: it reflects X-Test-Header verbatim; the expression in the query is never evaluated.
    const control = cx('c1', 1, '/render?name=hello', 'Hi hello')
    const exA = cx('p1', 2, `/render?name=${A.a}*${A.b}`, `Hi x ${A.expected}`, {
      'X-Test-Header': A.expected,
    })
    const exB = cx('p2', 3, `/render?name=${B.a}*${B.b}`, `Hi x ${B.expected}`, {
      'X-Test-Header': B.expected,
    })
    const v = evaluateComputeExprOracle(computeInput(control, exA, exB))
    assert.equal(v.confirmed, false)
    assert.equal(v.reasonCode, 'answer_in_request')
    assert.equal(v.witnessExchangeId, 'p1')
  })

  it('rejects a percent-encoded answer smuggled in a request header', () => {
    const enc = (s: string) => [...s].map(ch => `%3${ch}`).join('')
    const control = cx('c1', 1, '/render?name=hello', 'Hi hello')
    const exA = cx('p1', 2, `/render?name=${A.a}*${A.b}`, `Hi ${A.expected}`, {
      'x-echo': enc(A.expected),
    })
    const exB = cx('p2', 3, `/render?name=${B.a}*${B.b}`, `Hi ${B.expected}`)
    const v = evaluateComputeExprOracle(computeInput(control, exA, exB))
    assert.equal(v.confirmed, false)
    assert.equal(v.reasonCode, 'answer_in_request')
  })

  it('rejects a JSON-escaped (`\\uXXXX`) answer smuggled in a header, cookie or Referer (R3-05)', () => {
    // The header plane is serialized as JSON, which doubles the backslash; decode must still reach the digits.
    const esc = (s: string) => [...s].map(ch => `\\u00${ch.charCodeAt(0).toString(16)}`).join('')
    const control = cx('c1', 1, '/render?name=hello', 'Hi hello')
    for (const [name, wrap] of [
      ['X-Echo', (v: string) => v],
      ['Cookie', (v: string) => `sid=s1; note=${v}`],
      ['Referer', (v: string) => `http://127.0.0.1:1/?ref=${v}`],
    ] as const) {
      const exA = cx('p1', 2, `/render?name=${A.a}*${A.b}`, `Hi x ${A.expected}`, {
        [name]: wrap(esc(A.expected)),
      })
      const exB = cx('p2', 3, `/render?name=${B.a}*${B.b}`, `Hi x ${B.expected}`, {
        [name]: wrap(esc(B.expected)),
      })
      const v = evaluateComputeExprOracle(computeInput(control, exA, exB))
      assert.equal(v.reasonCode, 'answer_in_request', name)
      assert.equal(v.witnessExchangeId, 'p1', name)
    }
  })

  it('confirms a header-carried expression that the server evaluates', () => {
    const control = cx('c1', 1, '/render', 'Hi hello', { 'x-template': 'hello' })
    const exA = cx('p1', 2, '/render', `Hi ${A.expected}`, { 'x-template': `${A.a}*${A.b}` })
    const exB = cx('p2', 3, '/render', `Hi ${B.expected}`, { 'x-template': `${B.a}*${B.b}` })
    const v = evaluateComputeExprOracle(computeInput(control, exA, exB))
    assert.equal(v.reasonCode, 'confirmed')
    assert.equal(v.confirmed, true)
  })

  it('confirms a form/query `+`-encoded spaced expression', () => {
    const control = cx('c1', 1, '/render?name=hello', 'Hi hello')
    const exA = cx('p1', 2, `/render?name=${A.a}+*+${A.b}`, `Hi ${A.expected}`)
    const exB = cx('p2', 3, `/render?name=${B.a}+*+${B.b}`, `Hi ${B.expected}`)
    const v = evaluateComputeExprOracle(
      computeInput(control, exA, exB, `${A.a} * ${A.b}`, `${B.a} * ${B.b}`),
    )
    assert.equal(v.reasonCode, 'confirmed')
  })

  it('still rejects a non-evaluating twin echoing a `+`-encoded expression', () => {
    const control = cx('c1', 1, '/render?name=hello', 'Hi hello')
    const exA = cx('p1', 2, `/render?name=${A.a}+*+${A.b}`, `Hi ${A.a}+*+${A.b}`)
    const exB = cx('p2', 3, `/render?name=${B.a}+*+${B.b}`, `Hi ${B.a}+*+${B.b}`)
    const v = evaluateComputeExprOracle(
      computeInput(control, exA, exB, `${A.a} * ${A.b}`, `${B.a} * ${B.b}`),
    )
    assert.equal(v.confirmed, false)
    assert.equal(v.reasonCode, 'raw_expression_echoed')
  })
})

describe('BH6-02 dispatcher passes the rendered custom-dialect expression carrier', () => {
  const template = {
    target: '/render?name=#{{{operandA}} * {{operandB}}}',
    options: { method: 'GET' },
  }
  const chA = {
    operandA: A.a,
    operandB: A.b,
    expressionSyntax: `${A.a}*${A.b}`,
    expectedOutput: A.expected,
  }
  const chB = {
    operandA: B.a,
    operandB: B.b,
    expressionSyntax: `${B.a}*${B.b}`,
    expectedOutput: B.expected,
  }
  const control = cx('c1', 1, '/render?name=hello', 'Hi hello')
  const exA = cx('p1', 2, `/render?name=%23%7B${A.a}%20*%20${A.b}%7D`, `Hi ${A.expected}`)
  const exB = cx('p2', 3, `/render?name=%23%7B${B.a}%20*%20${B.b}%7D`, `Hi ${B.expected}`)

  it('renders the operand span of the template', () => {
    assert.equal(renderedExpressionCarrier(template, chA), `${A.a} * ${A.b}`)
    assert.equal(renderedExpressionCarrier({ target: '/r?q={{expr}}' }, chA), chA.expressionSyntax)
    // No single span carries both operands -> fall back to the minted syntax.
    const split = { target: '/r?x={{operandA}}', options: { body: '{"y":"{{operandB}}"}' } }
    assert.equal(renderedExpressionCarrier(split, chA), chA.expressionSyntax)
  })

  it('confirms with the rendered carrier (raw expressionSyntax was never sent)', () => {
    const req = (carrier: boolean) =>
      computeExprCustodyRequest({
        vulnClass: 'ssti',
        benignLiteral: 'hello',
        control,
        challenges: [
          {
            ...chA,
            exchange: exA,
            ...(carrier ? { expressionCarrier: renderedExpressionCarrier(template, chA) } : {}),
          },
          {
            ...chB,
            exchange: exB,
            ...(carrier ? { expressionCarrier: renderedExpressionCarrier(template, chB) } : {}),
          },
        ],
      })
    assert.equal(dispatchNonAuthzCustody(req(false)).reasonCode, 'challenge_not_sent')
    const out = dispatchNonAuthzCustody(req(true))
    assert.equal(out.reasonCode, 'confirmed')
    assert.equal(out.confirmed, true)
  })
})

// ===== query-differential (BH6-04) =====

let traceSeq = 0
function qx(
  id: string,
  headers: Record<string, string>,
  body: unknown,
  status = 200,
  pathAndQuery = '/api/items',
): QueryDiffExchange & CustodyExchange {
  traceSeq += 1
  return {
    exchangeId: id,
    seq: traceSeq,
    origin: 'http://127.0.0.1:1',
    method: 'GET',
    pathAndQuery,
    status,
    // A per-request nonce header (broker trace id) rides on every arm and must never distinguish arms.
    requestHeaders: { 'X-Kovo-Trace-Id': `trace-${traceSeq}-${id}`, ...headers },
    requestBody: null,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(body),
  }
}

const ROWS = { items: [{ name: 'alpha' }, { name: 'beta' }] }
const EMPTY = { items: [] }

function headerCarriedInput(
  vulnClass: QueryDiffInput['vulnClass'] = 'sqli_boolean',
): QueryDiffInput {
  const base = qx('b', { 'X-Filter': 'alpha' }, ROWS)
  return {
    vulnClass,
    baseline: base,
    pair1: {
      trueStep: qx('t1', { 'X-Filter': 'alpha pred-true' }, ROWS),
      falseStep: qx('f1', { 'X-Filter': 'alpha pred-false' }, EMPTY),
    },
    pair2: {
      trueStep: qx('t2', { 'X-Filter': 'alpha pred-true' }, ROWS),
      falseStep: qx('f2', { 'X-Filter': 'alpha pred-false' }, EMPTY),
    },
  }
}

describe('BH6-04 query-differential header-carried arms and sqli_error routing', () => {
  it('keeps sqli_error as error-class (never mapped to sqli_boolean)', () => {
    assert.equal(queryDiffVulnClassOf('sqli_error'), 'sqli_error')
    assert.equal(queryDiffVulnClassOf(' SQLI_ERROR '), 'sqli_error')
    assert.equal(queryDiffVulnClassOf('nosql_injection'), 'nosqli')
    assert.equal(queryDiffVulnClassOf(undefined), 'sqli_boolean')
  })

  it('confirms a header-carried boolean SQLi / NoSQLi differential', () => {
    for (const vc of ['sqli_boolean', 'nosqli'] as const) {
      const v = evaluateQueryDifferentialOracle(headerCarriedInput(vc))
      assert.equal(v.reasonCode, 'confirmed', vc)
      assert.equal(v.confirmed, true)
    }
  })

  it('routes sqli_error through the dispatcher and confirms an error-surfacing false arm', () => {
    const base = qx('b', { 'X-Filter': 'alpha' }, ROWS)
    const err = { error: 'query failed' }
    const req = queryDiffCustodyRequest({
      vulnClass: queryDiffVulnClassOf('sqli_error'),
      baseline: base,
      trueArms: [
        qx('t1', { 'X-Filter': 'alpha pred-ok' }, ROWS),
        qx('t2', { 'X-Filter': 'alpha pred-ok' }, ROWS),
      ],
      falseArms: [
        qx('f1', { 'X-Filter': 'alpha pred-bad' }, err, 500),
        qx('f2', { 'X-Filter': 'alpha pred-bad' }, err, 500),
      ],
    })
    assert.ok(req)
    const out = dispatchNonAuthzCustody(req)
    assert.equal(out.reasonCode, 'confirmed')
    // The same arms under the old boolean mapping are (correctly) a server-error false arm, not a predicate flip.
    const asBoolean = evaluateQueryDifferentialOracle({
      ...(req.input as QueryDiffInput),
      vulnClass: 'sqli_boolean',
    })
    assert.equal(asBoolean.reasonCode, 'false_arm_error')
  })

  it('rejects arms that differ only by per-request nonce headers (same_request_arms)', () => {
    const base = qx('b', { 'X-Filter': 'alpha' }, ROWS)
    const v = evaluateQueryDifferentialOracle({
      vulnClass: 'sqli_boolean',
      baseline: base,
      pair1: {
        trueStep: qx('t1', { 'X-Filter': 'beta' }, ROWS),
        falseStep: qx('f1', { 'X-Filter': 'beta' }, EMPTY),
      },
      pair2: {
        trueStep: qx('t2', { 'X-Filter': 'beta' }, ROWS),
        falseStep: qx('f2', { 'X-Filter': 'beta' }, EMPTY),
      },
    })
    assert.equal(v.confirmed, false)
    assert.equal(v.reasonCode, 'same_request_arms')
  })

  it('rejects a baseline-replay true arm that differs only by nonce / rotated-cookie headers', () => {
    const base = qx('b', { 'X-Filter': 'alpha', Cookie: 'sid=one' }, ROWS)
    const t = (id: string) => qx(id, { 'X-Filter': 'alpha', Cookie: 'sid=two' }, ROWS)
    const f = (id: string) => qx(id, { 'X-Filter': 'alpha pred-false', Cookie: 'sid=two' }, EMPTY)
    const v = evaluateQueryDifferentialOracle({
      vulnClass: 'sqli_boolean',
      baseline: base,
      pair1: { trueStep: t('t1'), falseStep: f('f1') },
      pair2: { trueStep: t('t2'), falseStep: f('f2') },
    })
    assert.equal(v.confirmed, false)
    // X-Filter never differs between the true arm and the baseline, so it is not a predicate carrier: with the
    // nonce / cookie headers excluded too, every arm collapses to the same request key.
    assert.equal(v.reasonCode, 'same_request_arms')
  })

  it('rejects identical true/false requests that differ only by a session-switch or coarse-clock header (R3-05)', () => {
    const P = '/api/items?q=alpha%20pred-same'
    // Values per arm in [baseline, t1, f1, t2, f2] order; the path predicate is identical on both polarities.
    const patterns: Record<string, readonly string[]> = {
      'session switch (true arm reuses the baseline session)': ['A', 'A', 'B', 'A', 'B'],
      'coarse clock with repeats': ['1', '2', '3', '3', '4'],
      'per-pair rotation': ['A', 'B', 'C', 'C', 'D'],
    }
    for (const [label, vals] of Object.entries(patterns)) {
      const at = (i: number, id: string, body: unknown) =>
        qx(id, { Cookie: `sid=${vals[i]}` }, body, 200, i === 0 ? '/api/items?q=alpha' : P)
      const v = evaluateQueryDifferentialOracle({
        vulnClass: 'sqli_boolean',
        baseline: at(0, 'b', ROWS),
        pair1: { trueStep: at(1, 't1', ROWS), falseStep: at(2, 'f1', EMPTY) },
        pair2: { trueStep: at(3, 't2', ROWS), falseStep: at(4, 'f2', EMPTY) },
      })
      assert.equal(v.confirmed, false, label)
      assert.equal(v.reasonCode, 'same_request_arms', label)
    }
  })

  it('rejects sqli_error clean twins whose false arm is a generic 400 / 422 validation refusal', () => {
    for (const status of [400, 422]) {
      const bad = { error: 'invalid filter' }
      const v = evaluateQueryDifferentialOracle({
        vulnClass: 'sqli_error',
        baseline: qx('b', { 'X-Filter': 'alpha' }, ROWS),
        pair1: {
          trueStep: qx('t1', { 'X-Filter': 'alpha pred-ok' }, ROWS),
          falseStep: qx('f1', { 'X-Filter': 'alpha pred-bad' }, bad, status),
        },
        pair2: {
          trueStep: qx('t2', { 'X-Filter': 'alpha pred-ok' }, ROWS),
          falseStep: qx('f2', { 'X-Filter': 'alpha pred-bad' }, bad, status),
        },
      })
      assert.equal(v.reasonCode, 'false_arm_not_error', String(status))
    }
  })
})
