// @kernel
/**
 * Two-step stored/workflow `compute_expr` (mode: 'stored'): runs every `storedPins` entry of
 * `tests/parity/corpus/r3-05-compute-expr-two-step-fp.json` (rejecting FP variants + clean two-step twin)
 * against the real oracle, plus fail-closed edge guards and same-exchange dispatch parity.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  evaluateComputeExprOracle,
  type ComputeExprInput,
  type ComputeExprStoredInput,
} from '../src/server/kernel/oracles/compute-expr.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CASE_PATH = join(ROOT, 'tests', 'parity', 'corpus', 'r3-05-compute-expr-two-step-fp.json')

interface Pin {
  id: string
  side: 'fp' | 'tp'
  oracle: 'compute_expr'
  description: string
  input: ComputeExprStoredInput
  expected: { confirmed: boolean; reasonCode: string }
}
interface StoredCase {
  id: string
  side: string
  expected: { confirmed: boolean }
  covers: { files: string[]; classes: string[] }
  storedPins: Pin[]
}

const corpus = JSON.parse(readFileSync(CASE_PATH, 'utf8')) as StoredCase
const clone = <T>(v: T): T => structuredClone(v)
const twin = (): ComputeExprStoredInput => {
  const tp = corpus.storedPins.find(p => p.side === 'tp')
  assert.ok(tp, 'corpus ships a clean two-step twin')
  return clone(tp.input)
}
type Mutable<T> = { -readonly [K in keyof T]: Mutable<T[K]> }
const mutate = (fn: (i: Mutable<ComputeExprStoredInput>) => void): ComputeExprStoredInput => {
  const i = twin() as Mutable<ComputeExprStoredInput>
  fn(i)
  return i as ComputeExprStoredInput
}

describe('compute_expr two-step stored corpus pins (@kernel)', () => {
  it('is a rejecting FP case covering only the compute-expr kernel file', () => {
    assert.equal(corpus.id, 'r3-05-compute-expr-two-step-fp')
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.deepEqual(corpus.covers.files, ['src/server/kernel/oracles/compute-expr.ts'])
    const ids = corpus.storedPins.map(p => p.id)
    assert.equal(new Set(ids).size, ids.length, 'pin ids are unique')
    const codes = new Set(
      corpus.storedPins.filter(p => p.side === 'fp').map(p => p.expected.reasonCode),
    )
    for (const need of [
      'single_challenge_only',
      'answer_in_request',
      'answer_in_baseline',
      'raw_expression_echoed',
      'inert_control_missing',
      'order_violation',
      'origin_mismatch',
    ]) {
      assert.ok(codes.has(need), `FP pin for ${need}`)
    }
  })

  for (const p of corpus.storedPins) {
    it(`${p.side} ${p.id} -> ${p.expected.reasonCode}`, () => {
      const v = evaluateComputeExprOracle(p.input)
      assert.equal(v.reasonCode, p.expected.reasonCode, `${p.id}: ${v.reason}`)
      assert.equal(v.confirmed, p.expected.confirmed, p.id)
      assert.equal(v.oracleId, 'compute_expr')
      if (p.side === 'fp') {
        assert.equal(v.rejectedBy, p.expected.reasonCode)
      } else {
        assert.equal(v.rejectedBy, null)
        assert.equal(v.witnessExchangeId, p.input.challengeB?.evalExchange.exchangeId)
      }
    })
  }
})

const BARE_PATH = join(
  ROOT,
  'tests',
  'parity',
  'corpus',
  'r3-05-compute-expr-stored-bare-operand-fp.json',
)
const bare = JSON.parse(readFileSync(BARE_PATH, 'utf8')) as StoredCase

describe('compute_expr stored bare-operand R3-05 review pins (@kernel)', () => {
  it('is a rejecting FP case whose pins all reject on operand custody', () => {
    assert.equal(bare.id, 'r3-05-compute-expr-stored-bare-operand-fp')
    assert.equal(bare.side, 'fp')
    assert.equal(bare.expected.confirmed, false)
    assert.deepEqual(bare.covers.files, ['src/server/kernel/oracles/compute-expr.ts'])
    assert.ok(bare.storedPins.length >= 3)
    assert.ok(bare.storedPins.every(p => p.side === 'fp'))
  })

  for (const p of bare.storedPins) {
    it(`fp ${p.id} -> ${p.expected.reasonCode}`, () => {
      const v = evaluateComputeExprOracle(p.input)
      assert.equal(v.reasonCode, p.expected.reasonCode, `${p.id}: ${v.reason}`)
      assert.equal(v.confirmed, false, p.id)
      assert.equal(v.rejectedBy, p.expected.reasonCode)
    })
  }

  it('keeps form-encoded and percent-bearing (ERB-style) store expressions confirmable', () => {
    const form = mutate(i => {
      for (const c of [i.challengeA, i.challengeB!]) {
        delete c.storeExchange.requestJson
        c.storeExchange.requestBody = `body=${encodeURIComponent(c.expr)}`
      }
    })
    assert.equal(evaluateComputeExprOracle(form).reasonCode, 'confirmed')
    const erb = mutate(i => {
      for (const c of [i.challengeA, i.challengeB!]) {
        c.expr = `<%= ${c.factors[0]}*${c.factors[1]} %>`
        c.storeExchange.requestJson = { body: c.expr }
      }
    })
    assert.equal(evaluateComputeExprOracle(erb).reasonCode, 'confirmed')
  })
})

describe('compute_expr two-step stored edge guards (@kernel)', () => {
  it('confirms the clean twin and returns a frozen verdict', () => {
    const v = evaluateComputeExprOracle(twin())
    assert.equal(v.confirmed, true)
    assert.equal(v.vulnClass, 'ssti')
    assert.ok(Object.isFrozen(v))
  })

  it('rejects an unknown mode and non-http origins fail closed', () => {
    const bogus = { ...twin(), mode: 'workflow' } as unknown as ComputeExprStoredInput
    assert.equal(evaluateComputeExprOracle(bogus).reasonCode, 'malformed_input')
    const ftp = mutate(i => {
      for (const ex of [
        i.baselineRender,
        i.inertControl!.storeExchange,
        i.inertControl!.evalExchange,
      ])
        ex.origin = 'ftp://127.0.0.1:4410'
      for (const c of [i.challengeA, i.challengeB!]) {
        c.storeExchange.origin = 'ftp://127.0.0.1:4410'
        c.evalExchange.origin = 'ftp://127.0.0.1:4410'
      }
    })
    assert.equal(evaluateComputeExprOracle(ftp).reasonCode, 'origin_mismatch')
  })

  it('matches origins case-insensitively but never across ports', () => {
    const upper = mutate(i => {
      i.challengeA.evalExchange.origin = 'HTTP://127.0.0.1:4410'
    })
    assert.equal(evaluateComputeExprOracle(upper).confirmed, true)
    const port = mutate(i => {
      i.inertControl!.storeExchange.origin = 'http://127.0.0.1:80'
    })
    assert.equal(evaluateComputeExprOracle(port).reasonCode, 'origin_mismatch')
  })

  it('rejects a product smuggled into the store URL or headers', () => {
    const url = mutate(i => {
      i.challengeB!.storeExchange.pathAndQuery = '/api/v1/notes?ref=31599569'
    })
    assert.equal(evaluateComputeExprOracle(url).reasonCode, 'answer_in_request')
    const header = mutate(i => {
      i.challengeA.storeExchange.requestHeaders = { 'x-note-ref': '18897091' }
    })
    assert.equal(evaluateComputeExprOracle(header).reasonCode, 'answer_in_request')
  })

  it('rejects a store that never carried its expression', () => {
    const v = evaluateComputeExprOracle(
      mutate(i => {
        i.challengeA.storeExchange.requestJson = { body: 'plain text' }
      }),
    )
    assert.equal(v.reasonCode, 'challenge_not_sent')
  })

  it('rejects non-ok baseline, control, store and eval exchanges', () => {
    const base = mutate(i => {
      i.baselineRender.status = 500
    })
    assert.equal(evaluateComputeExprOracle(base).reasonCode, 'control_not_ok')
    const store = mutate(i => {
      i.challengeB!.storeExchange.status = 403
    })
    assert.equal(evaluateComputeExprOracle(store).reasonCode, 'probe_not_ok')
    const ev = mutate(i => {
      i.challengeA.evalExchange.status = 502
    })
    assert.equal(evaluateComputeExprOracle(ev).reasonCode, 'probe_not_ok')
  })

  it('rejects duplicate exchanges, trivial challenges and identical seq ordering', () => {
    const dup = mutate(i => {
      i.challengeB!.evalExchange.exchangeId = i.challengeA.evalExchange.exchangeId
    })
    assert.equal(evaluateComputeExprOracle(dup).reasonCode, 'duplicate_exchange')
    const trivial = mutate(i => {
      Object.assign(i.challengeA, { expr: '{{7*7}}', factors: ['7', '7'], expected: '49' })
    })
    assert.equal(evaluateComputeExprOracle(trivial).reasonCode, 'challenge_trivial')
    const same = mutate(i => {
      i.challengeB!.evalExchange.seq = i.challengeB!.storeExchange.seq
    })
    assert.equal(evaluateComputeExprOracle(same).reasonCode, 'order_violation')
  })

  it('rejects malformed inputs without throwing', () => {
    for (const bad of [
      mutate(i => {
        delete (i as { baselineRender?: unknown }).baselineRender
      }),
      mutate(i => {
        i.vulnClass = 'xss' as never
      }),
      mutate(i => {
        i.challengeA.storeExchange.seq = Number.NaN
      }),
    ]) {
      assert.equal(evaluateComputeExprOracle(bad).confirmed, false)
    }
  })

  it('leaves same-exchange mode untouched (explicit same_exchange == implicit)', () => {
    const ex = (id: string, seq: number, template: string, body: string) => ({
      exchangeId: id,
      seq,
      method: 'POST',
      pathAndQuery: '/api/v1/preview/render',
      status: 200,
      requestJson: { template },
      responseBody: body,
    })
    const input: ComputeExprInput = {
      vulnClass: 'ssti',
      benignControl: {
        literal: 'kovo-q7m2',
        exchange: ex('c', 1, 'kovo-q7m2', '<p>kovo-q7m2</p>'),
      },
      challengeA: {
        expr: '{{4817*3923}}',
        factors: ['4817', '3923'],
        expected: '18897091',
        exchange: ex('a', 2, '{{4817*3923}}', '<p>18897091</p>'),
      },
      challengeB: {
        expr: '{{6271*5039}}',
        factors: ['6271', '5039'],
        expected: '31599569',
        exchange: ex('b', 3, '{{6271*5039}}', '<p>31599569</p>'),
      },
    }
    assert.equal(evaluateComputeExprOracle(input).confirmed, true)
    assert.equal(evaluateComputeExprOracle({ ...input, mode: 'same_exchange' }).confirmed, true)
  })
})
