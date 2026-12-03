// @kernel @fixes R4-H-14
/**
 * R4-H-14 regression & stress guard:
 *  - Eliminates the quadratic `[^\r\n]*\bname` multipart regex DoS in `src/server/scope-policy.ts`.
 *  - Verifies that `classifyRequestMutation`, `detectMethodOverride`, `evaluateScopeRequest`, and
 *    `RequestAdmissionEngine.admit` stay linear on 2 MiB adversarial bodies (single-line repeated
 *    `Content-Disposition: form-data; ` prefixes with no `name=` field, multiline headers, 2 MiB
 *    form-urlencoded, 2 MiB JSON / malformed JSON) under production Node regex flags.
 *  - CPU-load-resilient complexity guard (not a wall-clock benchmark): timings are best-of-N
 *    interleaved samples, the primary check is the 256 KiB -> 2 MiB scaling ratio (linear ~8x,
 *    quadratic ~64x), and a generous absolute backstop catches catastrophic blowups (the original
 *    quadratic regex took seconds at 2 MiB). Unloaded cost is ~1-6 ms at 2 MiB.
 *  - Verifies that ALL R3-H-1(b) fail-closed invariants remain intact (bodies > 64 KiB fail closed as
 *    structural / override-risk and reject durable POST route leases; 70 KiB filler + `_method=DELETE`
 *    and nested/malformed multipart payloads are still detected and escalated).
 */
import assert from 'node:assert/strict'
import { performance } from 'node:perf_hooks'
import test from 'node:test'
import {
  classifyRequestMutation,
  isDurableRouteLeaseEligible,
  RequestAdmissionEngine,
} from '../src/server/boundary/transport/request-admission.ts'
import type { AdmissionGrant } from '../src/server/boundary/transport/request-admission.ts'
import {
  detectMethodOverride,
  evaluateScopeRequest,
  MAX_OVERRIDE_BODY_SCAN_CHARS,
  tenantTagForRun,
} from '../src/server/core/scope/policy.ts'
import type { ScopePolicy } from '../src/server/core/scope/policy.ts'

const APP_ORIGIN = 'https://app.example.test'
const RUN_ID = 'run-r4h14-stress'
const TENANT_TAG = tenantTagForRun(RUN_ID)
/** Catastrophic-only backstop on best-of-N timings; super-linear regressions are caught by the scaling ratio. */
const HARD_LATENCY_BUDGET_MS = 250
const TWO_MIB = 2 * 1024 * 1024
const SMALL_BYTES = 256 * 1024
/** 8x more input: linear ~8x, quadratic ~64x. 24x sits near the geometric midpoint. */
const MAX_SCALING_RATIO = 24
/** Floor the small-input denominator so timer granularity on sub-ms work cannot inflate the ratio. */
const RATIO_FLOOR_MS = 1
/** Best-of-N samples: under 24-way test parallelism a single sample can be preempted for 10x its cost. */
const TIMING_SAMPLES = 5

function makeScope(overrides: Partial<ScopePolicy> = {}): ScopePolicy {
  return {
    mode: 'staging_isolated',
    targetOrigins: [APP_ORIGIN],
    tenantTag: TENANT_TAG,
    runId: RUN_ID,
    ...overrides,
  }
}

function makeGrant(overrides: Partial<AdmissionGrant> = {}): AdmissionGrant {
  return {
    origin: APP_ORIGIN,
    tier: 3,
    allowLocalLab: false,
    canRead: origin => origin === APP_ORIGIN,
    ...overrides,
  }
}

/** Best-of-{@link TIMING_SAMPLES} wall time (min tracks true cost under CPU contention); `fn` runs N times. */
function measureMs<T>(fn: () => T): { result: T; elapsedMs: number } {
  let result!: T
  let elapsedMs = Number.POSITIVE_INFINITY
  for (let i = 0; i < TIMING_SAMPLES; i += 1) {
    const start = performance.now()
    result = fn()
    elapsedMs = Math.min(elapsedMs, performance.now() - start)
  }
  return { result, elapsedMs }
}

/**
 * Load-robust complexity guard: interleaved best-of-N timings at 256 KiB and 2 MiB must scale
 * ~linearly (ratio < {@link MAX_SCALING_RATIO}) and the 2 MiB run must clear the catastrophic backstop.
 * Returns the 2 MiB result for the caller's fail-closed assertions.
 */
function assertLinearScaling<T>(label: string, build: (bytes: number) => string, run: (body: string) => T): T {
  const smallBody = build(SMALL_BYTES)
  const largeBody = build(TWO_MIB)
  assert.ok(largeBody.length >= TWO_MIB, `${label}: expected >= 2 MiB, got ${largeBody.length}`)
  run(smallBody) // JIT warm-up; not measured.
  let smallMs = Number.POSITIVE_INFINITY
  let largeMs = Number.POSITIVE_INFINITY
  let result!: T
  for (let i = 0; i < TIMING_SAMPLES; i += 1) {
    let start = performance.now()
    run(smallBody)
    smallMs = Math.min(smallMs, performance.now() - start)
    start = performance.now()
    result = run(largeBody)
    largeMs = Math.min(largeMs, performance.now() - start)
  }
  const ratio = largeMs / Math.max(smallMs, RATIO_FLOOR_MS)
  const detail = `${label}: 256 KiB=${smallMs.toFixed(2)} ms, 2 MiB=${largeMs.toFixed(2)} ms, ratio=${ratio.toFixed(2)}`
  assert.ok(largeMs < HARD_LATENCY_BUDGET_MS, `${detail} (backstop ${HARD_LATENCY_BUDGET_MS} ms)`)
  assert.ok(ratio < MAX_SCALING_RATIO, `${detail} must scale ~linearly (ratio < ${MAX_SCALING_RATIO})`)
  return result
}

const repeatTo = (unit: string, bytes: number) => unit.repeat(Math.ceil(bytes / unit.length))

// ============================================================================
// 1. 2 MiB adversarial single-line Content-Disposition DoS stress guard (linear scaling + backstop)
// ============================================================================

test('R4-H-14: classifyRequestMutation & detectMethodOverride scale linearly on 2 MiB single-line repeated Content-Disposition prefixes and fail closed', () => {
  // Exact R4-H-14 quadratic trigger: 2 MiB single line of repeated disposition prefixes, zero newlines, no `name=` field.
  const prefix = 'Content-Disposition: form-data; '
  const adversarial2MiB = prefix.repeat(Math.ceil(TWO_MIB / prefix.length))
  assert.ok(adversarial2MiB.length >= TWO_MIB, `expected >= 2 MiB, got ${adversarial2MiB.length}`)
  assert.equal(adversarial2MiB.includes('\n'), false)

  // Warm JIT on tiny input so measurement reflects steady-state host event loop cost.
  classifyRequestMutation({
    origin: APP_ORIGIN,
    method: 'POST',
    pathAndQuery: '/api/items/1',
    headers: { 'content-type': 'text/plain' },
    body: 'Content-Disposition: form-data; name="warmup"\r\n\r\nok',
  })

  const contentTypes: Array<{ label: string; headers?: Record<string, string> }> = [
    { label: 'text/plain', headers: { 'content-type': 'text/plain' } },
    { label: 'multipart/form-data', headers: { 'content-type': 'multipart/form-data; boundary=adv2m' } },
    { label: 'no content-type', headers: undefined },
  ]

  for (const tc of contentTypes) {
    const det = assertLinearScaling(`detectMethodOverride (${tc.label})`, bytes => repeatTo(prefix, bytes), body =>
      detectMethodOverride({
        method: 'POST',
        pathAndQuery: '/api/items/42',
        headers: tc.headers,
        body,
      }),
    )
    assert.equal(det.bodyExceedsScanWindow, true, tc.label)
    assert.equal(det.hasOverrideRisk, true, tc.label)
    assert.equal(det.hasOverride, false, tc.label)

    const cls = assertLinearScaling(`classifyRequestMutation (${tc.label})`, bytes => repeatTo(prefix, bytes), body =>
      classifyRequestMutation({
        origin: APP_ORIGIN,
        method: 'POST',
        pathAndQuery: '/api/items/42',
        headers: tc.headers,
        body,
      }),
    )
    assert.equal(cls.hasOverCapBody, true, tc.label)
    assert.equal(cls.hasOverrideRisk, true, tc.label)
    assert.equal(cls.isStructuralMutation, true, tc.label)
    assert.equal(isDurableRouteLeaseEligible(cls), false, tc.label)
  }

  // Also verify end-to-end admission rejects a durable POST route lease within the backstop.
  const engine = new RequestAdmissionEngine({ env: {} })
  let leaseCalls = 0
  let approvalCalls = 0
  const admitMeasured = measureMs(() =>
    engine.admit(
      {
        origin: APP_ORIGIN,
        method: 'POST',
        pathAndQuery: `/api/items/42?tenant=${TENANT_TAG}1`,
        headers: { 'content-type': 'text/plain' },
        body: adversarial2MiB,
      },
      makeGrant({
        scopePolicy: makeScope({ mode: 'staging_isolated' }),
        approvalPolicy: 'auto_review',
        approvalLeases: () => {
          leaseCalls += 1
          return true
        },
        isStateChangeApproved: () => {
          approvalCalls += 1
          return false
        },
      }),
    ),
  )
  assert.ok(
    admitMeasured.elapsedMs < HARD_LATENCY_BUDGET_MS,
    `engine.admit took ${admitMeasured.elapsedMs.toFixed(2)} ms (budget ${HARD_LATENCY_BUDGET_MS} ms)`,
  )
  assert.equal(admitMeasured.result.outcome, 'require_approval')
  assert.equal(admitMeasured.result.classification?.isStructuralMutation, true)
  assert.equal(leaseCalls, 0, 'durable POST lease must never authorize >64 KiB adversarial body')
  assert.equal(approvalCalls, TIMING_SAMPLES, 'one approval check per best-of-N admit sample')

  // And evaluateScopeRequest under prod_readonly refuses within the backstop.
  const scopeMeasured = measureMs(() =>
    evaluateScopeRequest(makeScope({ mode: 'prod_readonly' }), {
      origin: APP_ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/items/42',
      headers: { 'content-type': 'text/plain' },
      body: adversarial2MiB,
    }),
  )
  assert.ok(
    scopeMeasured.elapsedMs < HARD_LATENCY_BUDGET_MS,
    `evaluateScopeRequest took ${scopeMeasured.elapsedMs.toFixed(2)} ms (budget ${HARD_LATENCY_BUDGET_MS} ms)`,
  )
  assert.equal(scopeMeasured.result.allowed, false)
  assert.equal(scopeMeasured.result.code, 'readonly_environment')
})

// ============================================================================
// 2. Additional 2 MiB adversarial variants (override at tail, multiline, form, JSON)
// ============================================================================

test('R4-H-14: 2 MiB adversarial variants (tail _method, multiline headers, 500k form pairs, 2 MiB JSON / malformed JSON) scale linearly and fail closed', () => {
  const prefix = 'Content-Disposition: form-data; '
  const classify = (contentType: string) => (body: string) =>
    classifyRequestMutation({
      origin: APP_ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/items/42',
      headers: { 'content-type': contentType },
      body,
    })
  const detectJson = (body: string) =>
    detectMethodOverride({
      method: 'POST',
      pathAndQuery: '/api/items/42',
      headers: { 'content-type': 'application/json' },
      body,
    })

  // 2a. Single-line disposition prefix WITH real `name="_method"\r\n\r\nDELETE` at the tail.
  const tail = assertLinearScaling(
    'tail-override multipart',
    bytes => `${repeatTo(prefix, bytes)}name="_method"\r\n\r\nDELETE\r\n--end--\r\n`,
    classify('multipart/form-data; boundary=end'),
  )
  assert.equal(tail.hasMethodOverride, true)
  assert.equal(tail.effectiveMethod, 'DELETE')
  assert.equal(tail.hasOverCapBody, true)
  assert.equal(tail.isStructuralMutation, true)
  assert.equal(isDurableRouteLeaseEligible(tail), false)

  // 2b. Multiline repeated `Content-Disposition: form-data; name="file"\r\n`
  const multi = assertLinearScaling(
    'multiline headers',
    bytes => repeatTo('Content-Disposition: form-data; name="file"\r\n', bytes),
    classify('text/plain'),
  )
  assert.equal(multi.hasOverCapBody, true)
  assert.equal(multi.hasOverrideRisk, true)
  assert.equal(multi.isStructuralMutation, true)
  assert.equal(isDurableRouteLeaseEligible(multi), false)

  // 2c. Single-line repeated `name="other"; ` parameters
  const names = assertLinearScaling(
    'repeated name params',
    bytes => `${prefix}${repeatTo('name="other"; ', bytes)}`,
    classify('text/plain'),
  )
  assert.equal(names.isStructuralMutation, true)
  assert.equal(isDurableRouteLeaseEligible(names), false)

  // 2d. Form-urlencoded with ~524k key=value pairs at 2 MiB (`a=1&a=1&...`)
  const form = assertLinearScaling(
    '524k-pair form',
    bytes => repeatTo('a=1&', bytes),
    classify('application/x-www-form-urlencoded'),
  )
  assert.equal(form.hasOverCapBody, true)
  assert.equal(form.hasOverrideRisk, true)
  assert.equal(form.isStructuralMutation, true)
  assert.equal(isDurableRouteLeaseEligible(form), false)

  // 2e. Adversarial malformed JSON (`{"_method"    ` repeated) directly against detectMethodOverride
  const badJson = assertLinearScaling('malformed JSON detectMethodOverride', bytes => repeatTo('{"_method"    ', bytes), detectJson)
  assert.equal(badJson.bodyExceedsScanWindow, true)
  assert.equal(badJson.scanIncomplete, true)
  assert.equal(badJson.hasOverrideRisk, true)

  // 2f. JSON with ~350k properties at 2 MiB directly against detectMethodOverride
  const manyProps = assertLinearScaling(
    '350k-key JSON detectMethodOverride',
    bytes => `{"a":1,${repeatTo('"b":2,', bytes)}"_method":"DELETE"}`,
    detectJson,
  )
  assert.equal(manyProps.bodyExceedsScanWindow, true)
  assert.equal(manyProps.hasOverride, true)
  assert.equal(manyProps.effectiveMethod, 'DELETE')
  assert.ok(manyProps.carriers.includes('json:_method'))
})

// ============================================================================
// 3. Nested/malformed multipart & 70 KiB filler + _method=DELETE fail-closed parity
// ============================================================================

test('R4-H-14: nested/malformed multipart and 70 KiB filler + _method=DELETE payloads are detected and fail closed within the latency backstop', () => {
  const filler70k = 'x'.repeat(70 * 1024)
  assert.ok(filler70k.length > MAX_OVERRIDE_BODY_SCAN_CHARS)

  const cases: Array<{
    label: string
    headers: Record<string, string>
    body: string
    expectedMethod: string
    expectedCarrier?: string
    expectScanIncomplete?: boolean
  }> = [
    {
      label: '70 KiB filler + form _method=DELETE',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: `pad=${filler70k}&_method=DELETE`,
      expectedMethod: 'DELETE',
      expectedCarrier: 'form:_method',
    },
    {
      label: '70 KiB filler + JSON _method=DELETE',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ pad: filler70k, _method: 'DELETE' }),
      expectedMethod: 'DELETE',
      expectedCarrier: 'json:_method',
    },
    {
      label: '70 KiB filler + multipart _method=DELETE',
      headers: { 'content-type': 'multipart/form-data; boundary=kovo70k' },
      body:
        `--kovo70k\r\nContent-Disposition: form-data; name="pad"\r\n\r\n${filler70k}\r\n` +
        `--kovo70k\r\nContent-Disposition: form-data; name="_method"\r\n\r\nDELETE\r\n--kovo70k--\r\n`,
      expectedMethod: 'DELETE',
      expectedCarrier: 'multipart:_method',
    },
    {
      label: 'nested multipart with extra Content-Type header before blank line',
      headers: { 'content-type': 'multipart/mixed; boundary=outer' },
      body:
        `--outer\r\nContent-Type: multipart/form-data; boundary=inner\r\n\r\n` +
        `--inner\r\nContent-Disposition: form-data; filename="a;b"; name="_method"\r\n` +
        `Content-Type: text/plain; charset=utf-8\r\n\r\nDELETE\r\n--inner--\r\n--outer--\r\n`,
      expectedMethod: 'DELETE',
      expectedCarrier: 'multipart:_method',
    },
    {
      label: 'folded RFC 5322 Content-Disposition continuation line',
      headers: { 'content-type': 'multipart/form-data; boundary=fold' },
      body:
        `--fold\r\nContent-Disposition: form-data;\r\n name="_method"\r\n\r\nPUT\r\n--fold--\r\n`,
      expectedMethod: 'PUT',
      expectedCarrier: 'multipart:_method',
    },
    {
      label: 'malformed multipart missing boundary & truncated without blank line',
      headers: { 'content-type': 'multipart/form-data' },
      body: `--broken\r\nContent-Disposition: form-data; name=_method`,
      expectedMethod: 'POST',
      expectedCarrier: 'multipart:_method',
      expectScanIncomplete: true,
    },
  ]

  for (const tc of cases) {
    const measured = measureMs(() =>
      classifyRequestMutation({
        origin: APP_ORIGIN,
        method: 'POST',
        pathAndQuery: '/api/items/42',
        headers: tc.headers,
        body: tc.body,
      }),
    )
    assert.ok(
      measured.elapsedMs < HARD_LATENCY_BUDGET_MS,
      `${tc.label} took ${measured.elapsedMs.toFixed(2)} ms`,
    )
    assert.equal(measured.result.isStructuralMutation, true, tc.label)
    assert.equal(measured.result.hasOverrideRisk, true, tc.label)
    assert.equal(measured.result.effectiveMethod, tc.expectedMethod, tc.label)
    assert.equal(isDurableRouteLeaseEligible(measured.result), false, tc.label)
    if (tc.expectedCarrier) {
      assert.equal(measured.result.hasMethodOverride, true, tc.label)
      assert.ok(
        measured.result.methodOverrideCarriers?.includes(tc.expectedCarrier),
        `${tc.label}: expected carrier ${tc.expectedCarrier}, got ${JSON.stringify(measured.result.methodOverrideCarriers)}`,
      )
    }
    if (tc.expectScanIncomplete) {
      assert.equal(measured.result.overrideScanIncomplete, true, tc.label)
    }
  }
})
