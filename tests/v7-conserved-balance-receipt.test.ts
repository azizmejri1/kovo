/**
 * v7 conserved_balance receipt rule tests:
 *  - Positive cases: under-debit double-spend (with exact serial debit control), negative balance /
 *    inventory oversell (with 409 serial rejection after a serial 2xx), cap/quota overshoot (with
 *    409 serial rejection after a serial 2xx), and `buildAgentScriptReceipt` round-trip for `race` / `conserved_balance`.
 *  - Fail-closed negative cases: missing serial control, serial control itself violating
 *    conservation, missing baseline/post readback, 5xx-only burst, single acked burst, status-only
 *    differential without numeric delta, conserved (no-violation) debit, and unverified exchange IDs.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { test } from 'node:test'
import {
  buildAgentScriptReceipt,
  buildProofReceipt,
  receiptRuleFor,
  verifyReceipt,
  type ImpactStep,
  type ReceiptTranscript,
  type ReceiptTranscriptEntry,
  type ScriptProofExchange,
} from '../src/server/proof-receipt.ts'
import { TranscriptStore, evaluateClaims, type VerifyClaimContext } from '../src/server/verify-claims.ts'

const ORIGIN = 'https://app.example.invalid'

function mkStep(overrides: Partial<ImpactStep> & { id: string; arm: ImpactStep['arm']; method: string; status: number | null }): ImpactStep {
  return {
    route: '/api/v1/wallets/1/redeem',
    pathAndQuery: '/api/v1/wallets/1/redeem',
    actor: { handle: 'owner', role: 'member', tenant: 'tenant-a', auth: 'bearer', sameSite: null },
    ...overrides,
  }
}

function mkEntry(
  exchangeId: string,
  step: ImpactStep,
  evidenceRole?: string,
): ReceiptTranscriptEntry {
  return { exchangeId, step, ...(evidenceRole ? { evidenceRole } : {}) }
}

const RACE_BATCH_ID = 'race_batch_v7_1'

/**
 * C-5 host stamping: mirrors what the host race runner records in production. Burst entries
 * (`burst_*` evidence role) are executed by `op: 'race'` inside ONE host-generated `raceBatchId`
 * with overlapping host timestamps; every other exchange is an ordinary sequential `op: 'http'`
 * request with strictly increasing host timestamps.
 */
function hostStamp(entries: ReceiptTranscriptEntry[]): ReceiptTranscriptEntry[] {
  let clock = 1_000
  let burstStart: number | null = null
  return entries.map((entry, index) => {
    const isBurst = /^burst/i.test(entry.evidenceRole ?? '')
    if (isBurst) {
      burstStart ??= clock
      const startedAt = burstStart + index
      clock = Math.max(clock, burstStart + 100)
      return { ...entry, seq: index + 1, op: 'race', raceBatchId: RACE_BATCH_ID, startedAt, endedAt: startedAt + 60 }
    }
    burstStart = null
    const startedAt = clock
    clock += 100
    return { ...entry, seq: index + 1, op: 'http', startedAt, endedAt: startedAt + 10 }
  })
}

test('receiptRuleFor routes race/double-spend/oversell classes to conserved_balance without disturbing blind_sqli timing', () => {
  for (const cls of ['race', 'race_double_spend', 'race_condition', 'race_burst', 'double_spend', 'oversell', 'inventory_oversell', 'conserved_balance', 'toctou']) {
    assert.equal(receiptRuleFor(cls).rule, 'conserved_balance', `${cls} must map to conserved_balance`)
  }
  assert.equal(receiptRuleFor('blind_sqli').rule, 'timing')
  assert.equal(receiptRuleFor('sqli_time').rule, 'timing')
})

test('conserved_balance confirms under-debit double-spend backed by exact serial debit control', () => {
  const transcript: ReceiptTranscript = {
    entries: hostStamp([
      mkEntry('pre', mkStep({ id: 'pre', arm: 'setup', method: 'GET', route: '/api/v1/wallets/1', pathAndQuery: '/api/v1/wallets/1', status: 200, json: { balance: 100 } }), 'baseline_read'),
      mkEntry('b1', mkStep({ id: 'b1', arm: 'probe', method: 'POST', status: 200, requestJson: { amount: 10 }, json: { ok: true, debited: 10 } }), 'burst_1'),
      mkEntry('b2', mkStep({ id: 'b2', arm: 'probe', method: 'POST', status: 200, requestJson: { amount: 10 }, json: { ok: true, debited: 10 } }), 'burst_2'),
      mkEntry('b3', mkStep({ id: 'b3', arm: 'probe', method: 'POST', status: 200, requestJson: { amount: 10 }, json: { ok: true, debited: 10 } }), 'burst_3'),
      mkEntry('post', mkStep({ id: 'post', arm: 'control', method: 'GET', route: '/api/v1/wallets/1', pathAndQuery: '/api/v1/wallets/1', status: 200, json: { balance: 90 } }), 'post_read'),
      mkEntry('s1', mkStep({ id: 's1', arm: 'control', method: 'POST', status: 200, requestJson: { amount: 10 }, json: { ok: true, debited: 10 } }), 'serial_control_1'),
      mkEntry('spost', mkStep({ id: 'spost', arm: 'control', method: 'GET', route: '/api/v1/wallets/1', pathAndQuery: '/api/v1/wallets/1', status: 200, json: { balance: 80 } }), 'serial_post_read'),
    ]),
  }
  const receipt = buildProofReceipt({
    vulnClass: 'race_double_spend',
    target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/v1/wallets/1/redeem' },
    exchangeIds: ['pre', 'b1', 'b2', 'b3', 'post', 's1', 'spost'],
    claimedDelta: '3 concurrent 10-credit redemptions succeeded but balance only dropped from 100 to 90; serial control debited 10 cleanly.',
  })
  const verdict = verifyReceipt(receipt, transcript)
  assert.equal(verdict.confirmed, true, verdict.reason)
  assert.equal(verdict.rule, 'conserved_balance')
  assert.equal(verdict.evidence?.violationKind, 'under_debit')
  assert.equal(verdict.evidence?.serialControlKind, 'serial_debit_exact')
  assert.equal(verdict.evidence?.actualBurstDebit, 10)
  assert.equal(verdict.evidence?.expectedBurstDebit, 30)
})

test('conserved_balance confirms negative balance / inventory oversell backed by 4xx serial rejection control', () => {
  const transcript: ReceiptTranscript = {
    entries: hostStamp([
      mkEntry('pre', mkStep({ id: 'pre', arm: 'setup', method: 'GET', route: '/api/v1/items/9', pathAndQuery: '/api/v1/items/9', status: 200, json: { stock: 1 } }), 'baseline_read'),
      mkEntry('b1', mkStep({ id: 'b1', arm: 'probe', method: 'POST', route: '/api/v1/checkout', pathAndQuery: '/api/v1/checkout', status: 201, requestJson: { qty: 1 }, json: { orderId: 'o-1' } }), 'burst_1'),
      mkEntry('b2', mkStep({ id: 'b2', arm: 'probe', method: 'POST', route: '/api/v1/checkout', pathAndQuery: '/api/v1/checkout', status: 201, requestJson: { qty: 1 }, json: { orderId: 'o-2' } }), 'burst_2'),
      mkEntry('post', mkStep({ id: 'post', arm: 'control', method: 'GET', route: '/api/v1/items/9', pathAndQuery: '/api/v1/items/9', status: 200, json: { stock: -1 } }), 'post_read'),
      // C-5: serial_rejection is a 409/410/422 chronologically FOLLOWING a serial 2xx.
      mkEntry('s0', mkStep({ id: 's0', arm: 'control', method: 'POST', route: '/api/v1/checkout', pathAndQuery: '/api/v1/checkout', status: 201, requestJson: { qty: 1 }, json: { orderId: 'o-3' } }), 'serial_control_1'),
      mkEntry('s1', mkStep({ id: 's1', arm: 'control', method: 'POST', route: '/api/v1/checkout', pathAndQuery: '/api/v1/checkout', status: 409, requestJson: { qty: 1 }, json: { error: 'out of stock' } }), 'serial_control_2'),
    ]),
  }
  const receipt = buildProofReceipt({
    vulnClass: 'inventory_oversell',
    target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/v1/checkout' },
    exchangeIds: ['pre', 'b1', 'b2', 'post', 's0', 's1'],
    claimedDelta: 'Concurrent checkout drove stock from 1 to -1 while a second serial checkout returned 409 after a serial 201.',
  })
  const verdict = verifyReceipt(receipt, transcript)
  assert.equal(verdict.confirmed, true, verdict.reason)
  assert.equal(verdict.rule, 'conserved_balance')
  assert.equal(verdict.evidence?.violationKind, 'negative_balance')
  assert.equal(verdict.evidence?.serialControlKind, 'serial_rejection')
})

test('conserved_balance confirms cap/quota overshoot backed by 4xx serial rejection control', () => {
  const transcript: ReceiptTranscript = {
    entries: hostStamp([
      mkEntry('pre', mkStep({ id: 'pre', arm: 'setup', method: 'GET', route: '/api/v1/org/seats', pathAndQuery: '/api/v1/org/seats', status: 200, json: { seats_used: 3, seat_limit: 4 } }), 'baseline_read'),
      mkEntry('b1', mkStep({ id: 'b1', arm: 'probe', method: 'POST', route: '/api/v1/org/seats', pathAndQuery: '/api/v1/org/seats', status: 201, json: { ok: true } }), 'burst_1'),
      mkEntry('b2', mkStep({ id: 'b2', arm: 'probe', method: 'POST', route: '/api/v1/org/seats', pathAndQuery: '/api/v1/org/seats', status: 201, json: { ok: true } }), 'burst_2'),
      mkEntry('post', mkStep({ id: 'post', arm: 'control', method: 'GET', route: '/api/v1/org/seats', pathAndQuery: '/api/v1/org/seats', status: 200, json: { seats_used: 5, seat_limit: 4 } }), 'post_read'),
      // C-5: serial_rejection narrowed to 409/410/422 following a serial 2xx (a bare 403 is not a conservation conflict).
      mkEntry('s0', mkStep({ id: 's0', arm: 'control', method: 'POST', route: '/api/v1/org/seats', pathAndQuery: '/api/v1/org/seats', status: 201, json: { ok: true } }), 'serial_control_1'),
      mkEntry('s1', mkStep({ id: 's1', arm: 'control', method: 'POST', route: '/api/v1/org/seats', pathAndQuery: '/api/v1/org/seats', status: 409, json: { error: 'seat limit reached' } }), 'serial_control_2'),
    ]),
  }
  const receipt = buildProofReceipt({
    vulnClass: 'oversell',
    target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/v1/org/seats' },
    exchangeIds: ['pre', 'b1', 'b2', 'post', 's0', 's1'],
    claimedDelta: 'Concurrent seat invites pushed seats_used to 5 past seat_limit 4; serial invite rejected 409 after a serial 201.',
  })
  const verdict = verifyReceipt(receipt, transcript)
  assert.equal(verdict.confirmed, true, verdict.reason)
  assert.equal(verdict.evidence?.violationKind, 'cap_overshoot')
  assert.equal(verdict.evidence?.capField, 'seat_limit')
})

test('conserved_balance fails closed on missing control, missing readbacks, 5xx burst, status-only diff, conserved debit, and unverified IDs', () => {
  const baseEntries: ReceiptTranscriptEntry[] = hostStamp([
    mkEntry('pre', mkStep({ id: 'pre', arm: 'setup', method: 'GET', status: 200, json: { balance: 100 } }), 'baseline_read'),
    mkEntry('b1', mkStep({ id: 'b1', arm: 'probe', method: 'POST', status: 200, requestJson: { amount: 10 }, json: { ok: true } }), 'burst_1'),
    mkEntry('b2', mkStep({ id: 'b2', arm: 'probe', method: 'POST', status: 200, requestJson: { amount: 10 }, json: { ok: true } }), 'burst_2'),
    mkEntry('post', mkStep({ id: 'post', arm: 'control', method: 'GET', status: 200, json: { balance: 90 } }), 'post_read'),
    mkEntry('s1', mkStep({ id: 's1', arm: 'control', method: 'POST', status: 200, requestJson: { amount: 10 }, json: { ok: true } }), 'serial_control_1'),
    mkEntry('spost', mkStep({ id: 'spost', arm: 'control', method: 'GET', status: 200, json: { balance: 80 } }), 'serial_post_read'),
  ])
  const mkReceipt = (exchangeIds: string[]) => buildProofReceipt({
    vulnClass: 'race_double_spend',
    target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/v1/wallets/1/redeem' },
    exchangeIds,
    claimedDelta: 'Concurrent debit claim.',
  })

  // 1. Missing serial control
  const noSerial = verifyReceipt(mkReceipt(['pre', 'b1', 'b2', 'post']), { entries: baseEntries.slice(0, 4) })
  assert.equal(noSerial.confirmed, false)
  assert.match(noSerial.reason, /serial control/i)

  // 2. Missing baseline readback
  const noBaseline = verifyReceipt(mkReceipt(['b1', 'b2', 'post', 's1', 'spost']), { entries: baseEntries.slice(1) })
  assert.equal(noBaseline.confirmed, false)
  assert.match(noBaseline.reason, /baseline numeric readback/i)

  // 3. Missing post-burst readback
  const noPost = verifyReceipt(mkReceipt(['pre', 'b1', 'b2', 's1', 'spost']), {
    entries: baseEntries.filter(e => e.exchangeId !== 'post'),
  })
  assert.equal(noPost.confirmed, false)
  assert.match(noPost.reason, /post-burst numeric readback/i)

  // 4. 5xx-only burst
  const burst5xx = verifyReceipt(mkReceipt(['pre', 'b1', 'b2', 'post', 's1', 'spost']), {
    entries: baseEntries.map(e => e.exchangeId.startsWith('b') ? { ...e, step: { ...e.step, status: 500 } } : e),
  })
  assert.equal(burst5xx.confirmed, false)
  assert.match(burst5xx.reason, /no 2xx acknowledged mutations/i)

  // 5. Status-only differential without numeric conserved field
  const statusOnly = verifyReceipt(mkReceipt(['pre', 'b1', 'b2', 'post', 's1', 'spost']), {
    entries: baseEntries.map(e => ({ ...e, step: { ...e.step, json: { message: 'ok' } } })),
  })
  assert.equal(statusOnly.confirmed, false)
  assert.match(statusOnly.reason, /status-only differential/i)

  // 6. Conservation held (pre=100, 2x10 burst -> post=80, serial 1x10 -> 70)
  const conservedOk = verifyReceipt(mkReceipt(['pre', 'b1', 'b2', 'post', 's1', 'spost']), {
    entries: baseEntries.map(e =>
      e.exchangeId === 'post' ? { ...e, step: { ...e.step, json: { balance: 80 } } }
        : e.exchangeId === 'spost' ? { ...e, step: { ...e.step, json: { balance: 70 } } }
          : e),
  })
  assert.equal(conservedOk.confirmed, false)
  assert.match(conservedOk.reason, /no conservation violation/i)

  // 7. Serial control itself under-debited (conservation fails serially too)
  const badSerial = verifyReceipt(mkReceipt(['pre', 'b1', 'b2', 'post', 's1', 'spost']), {
    entries: baseEntries.map(e => e.exchangeId === 'spost' ? { ...e, step: { ...e.step, json: { balance: 90 } } } : e),
  })
  assert.equal(badSerial.confirmed, false)
  assert.match(badSerial.reason, /Serial control under-debited/i)

  // 8. Unverified exchange ID absent from transcript
  const ghostId = verifyReceipt(mkReceipt(['pre', 'b1', 'ghost-id', 'post', 's1', 'spost']), { entries: baseEntries })
  assert.equal(ghostId.confirmed, false)
  assert.match(ghostId.reason, /absent from the transcript/i)
})

test('buildAgentScriptReceipt builds and verifies a conserved_balance receipt from Layer-3 race claim', () => {
  const exchanges: ScriptProofExchange[] = [
    { exchangeId: 'ex-pre', seq: 1, op: 'http', startedAt: 1000, endedAt: 1010, method: 'GET', pathAndQuery: '/api/v1/credits', origin: ORIGIN, status: 200, body: '{"credits":50}' },
    { exchangeId: 'ex-b1', seq: 2, op: 'race', raceBatchId: RACE_BATCH_ID, startedAt: 1100, endedAt: 1160, method: 'POST', pathAndQuery: '/api/v1/credits/redeem', origin: ORIGIN, status: 200, body: '{"redeemed":10}' },
    { exchangeId: 'ex-b2', seq: 3, op: 'race', raceBatchId: RACE_BATCH_ID, startedAt: 1101, endedAt: 1161, method: 'POST', pathAndQuery: '/api/v1/credits/redeem', origin: ORIGIN, status: 200, body: '{"redeemed":10}' },
    { exchangeId: 'ex-post', seq: 4, op: 'http', startedAt: 1200, endedAt: 1210, method: 'GET', pathAndQuery: '/api/v1/credits', origin: ORIGIN, status: 200, body: '{"credits":40}' },
    { exchangeId: 'ex-s1', seq: 5, op: 'http', startedAt: 1300, endedAt: 1310, method: 'POST', pathAndQuery: '/api/v1/credits/redeem', origin: ORIGIN, status: 200, body: '{"redeemed":10}' },
    { exchangeId: 'ex-spost', seq: 6, op: 'http', startedAt: 1400, endedAt: 1410, method: 'GET', pathAndQuery: '/api/v1/credits', origin: ORIGIN, status: 200, body: '{"credits":30}' },
  ]
  const built = buildAgentScriptReceipt({
    origin: ORIGIN,
    title: 'Credit wallet double-spend under synchronized burst',
    exchanges,
    claims: [{
      kind: 'race',
      vulnClass: 'race_double_spend',
      baselineExchangeId: 'ex-pre',
      burstExchangeIds: ['ex-b1', 'ex-b2'],
      postExchangeId: 'ex-post',
      serialExchangeIds: ['ex-s1'],
      serialPostExchangeId: 'ex-spost',
      balanceField: 'credits',
      unitDebit: 10,
    }],
  })
  assert.ok(built, 'race claim with full conserved-balance evidence must build a receipt')
  const verdict = verifyReceipt(built.receipt, built.transcript)
  assert.equal(verdict.confirmed, true, verdict.reason)
  assert.equal(verdict.rule, 'conserved_balance')
  assert.equal(verdict.evidence?.balanceField, 'credits')
  assert.equal(verdict.evidence?.violationKind, 'under_debit')
})

test('evaluateClaims rejects bare/conserved race claims under other/CWE-362/empty labels while confirming genuine conservation & single-use race TPs', () => {
  const sha = (s: string) => createHash('sha256').update(s).digest('hex')
  const mkStore = () => new TranscriptStore(Buffer.from('race-claim-tighten-secret'))
  const recRead = (store: TranscriptStore, path: string, body: string, startedAt: number, role: 'setup' | 'control') => store.record({
    op: 'http', startedAt, durationMs: 5,
    request: { origin: ORIGIN, method: 'GET', pathAndQuery: path, headers: {}, bodyBytes: 0, bodySha256: sha(''), nonce: `r-${startedAt}`, sessionRole: role, personaHandle: 'member_a' },
    response: { status: 200, headers: { 'content-type': 'application/json' }, bodyBytes: body.length, bodySha256: sha(body), mediaType: 'application/json' },
    body,
  })
  const recMut = (
    store: TranscriptStore,
    opts: { op: 'race' | 'http'; path: string; reqBody: string; status: number; body: string; startedAt: number; durationMs: number; batchId?: string },
  ) => store.record({
    op: opts.op, ...(opts.op === 'race' ? { raceTransport: 'http1-fallback' as const } : {}),
    startedAt: opts.startedAt, durationMs: opts.durationMs,
    request: {
      origin: ORIGIN, method: 'POST', pathAndQuery: opts.path, headers: {}, bodyBytes: opts.reqBody.length,
      bodySha256: sha(opts.reqBody), nonce: `m-${opts.startedAt}`, sessionRole: opts.op === 'race' ? 'probe' : 'control',
      personaHandle: 'member_a', ...(opts.batchId ? { raceBatchId: opts.batchId } : {}),
    },
    rawRequestBody: opts.reqBody,
    response: { status: opts.status, headers: { 'content-type': 'application/json' }, bodyBytes: opts.body.length, bodySha256: sha(opts.body), mediaType: 'application/json' },
    body: opts.body,
  })

  // 1. Conserved wallet with >=2 successes and >=2 distinct outcomes (exact PR-K1 Opus R3-05 FP shape)
  const conserved = mkStore()
  const cPre = recRead(conserved, '/api/wallet/balance', '{"balance":300}', 100, 'setup')
  const cB1 = recMut(conserved, { op: 'race', path: '/api/wallet/redeem', reqBody: '{"amount":100}', status: 200, body: '{"txId":"tx-1","remaining":200}', startedAt: 200, durationMs: 60, batchId: 'b-cons' })
  const cB2 = recMut(conserved, { op: 'race', path: '/api/wallet/redeem', reqBody: '{"amount":100}', status: 200, body: '{"txId":"tx-2","remaining":100}', startedAt: 205, durationMs: 60, batchId: 'b-cons' })
  const cB201 = recMut(conserved, { op: 'race', path: '/api/wallet/redeem', reqBody: '{"amount":100}', status: 201, body: '{"txId":"tx-201"}', startedAt: 206, durationMs: 60, batchId: 'b-cons' })
  const cB409 = recMut(conserved, { op: 'race', path: '/api/wallet/redeem', reqBody: '{"amount":100}', status: 409, body: '{"error":"conflict"}', startedAt: 207, durationMs: 60, batchId: 'b-cons' })
  const cPost = recRead(conserved, '/api/wallet/balance', '{"balance":100}', 320, 'control')
  const cSer1 = recMut(conserved, { op: 'http', path: '/api/wallet/redeem', reqBody: '{"amount":100}', status: 200, body: '{"txId":"tx-s1","remaining":0}', startedAt: 400, durationMs: 20 })
  const cSer2 = recMut(conserved, { op: 'http', path: '/api/wallet/redeem', reqBody: '{"amount":100}', status: 409, body: '{"error":"insufficient_funds"}', startedAt: 450, durationMs: 20 })

  const otherLabels: VerifyClaimContext[] = [
    {},
    { claimedImpact: 'other' },
    { cwe: 'CWE-20', title: 'Concurrent burst anomaly' },
    { cwe: 'CWE-362', title: 'Wallet redemption race' },
    { title: 'Concurrent redemption burst accepted twice with divergent responses' },
  ]
  for (const ctx of otherLabels) {
    // 1a. Bare race claim (200 + 200 distinct bodies) MUST fail closed under every label
    const bare = evaluateClaims(conserved, [{ kind: 'race', exchangeIds: [cB1.exchangeId, cB2.exchangeId], expectAllSuccess: true, minDistinctOutcomes: 2 }], ctx)
    assert.equal(bare.passed, false, `bare race must reject under ctx=${JSON.stringify(ctx)}`)
    assert.equal(bare.rejectedBy, 'conserved_balance')

    // 1b. Bare race with 200 + 201 (distinct statuses) MUST fail closed
    const s200_201 = evaluateClaims(conserved, [{ kind: 'race', exchangeIds: [cB1.exchangeId, cB201.exchangeId], minDistinctOutcomes: 2 }], ctx)
    assert.equal(s200_201.passed, false)

    // 1c. Bare race with 200 + 409 (expectAllSuccess: false) MUST fail closed
    const s200_409 = evaluateClaims(conserved, [{ kind: 'race', exchangeIds: [cB1.exchangeId, cB409.exchangeId], expectAllSuccess: false, minDistinctOutcomes: 2 }], ctx)
    assert.equal(s200_409.passed, false)

    // 1d. Race claim WITH conservation refs on a conserved balance MUST fail closed
    const fullConserved = evaluateClaims(conserved, [{
      kind: 'race', exchangeIds: [cB1.exchangeId, cB2.exchangeId], burstExchangeIds: [cB1.exchangeId, cB2.exchangeId],
      baselineExchangeId: cPre.exchangeId, postExchangeId: cPost.exchangeId,
      serialExchangeIds: [cSer1.exchangeId, cSer2.exchangeId], balanceField: 'balance',
    }], ctx)
    assert.equal(fullConserved.passed, false, `conserved balance must reject under ctx=${JSON.stringify(ctx)}`)
    assert.equal(fullConserved.rejectedBy, 'conserved_balance')
  }

  // 1e. Partial conservation refs and split-brain burstExchangeIds MUST fail closed
  assert.equal(evaluateClaims(conserved, [{ kind: 'race', exchangeIds: [cB1.exchangeId, cB2.exchangeId], baselineExchangeId: cPre.exchangeId }], {}).passed, false)
  assert.equal(evaluateClaims(conserved, [{ kind: 'race', exchangeIds: [cB1.exchangeId, cB2.exchangeId], burstExchangeIds: [cB1.exchangeId, cB201.exchangeId] }], {}).passed, false)

  // 2. Legitimate TP #1: under-debit double-spend (even with identical {"ok":true} burst bodies) confirms under 'other' and 'business_logic'
  const underDebit = mkStore()
  const uPre = recRead(underDebit, '/api/wallet/balance', '{"balance":100}', 100, 'setup')
  const uB1 = recMut(underDebit, { op: 'race', path: '/api/wallet/redeem', reqBody: '{"amount":10}', status: 200, body: '{"ok":true}', startedAt: 200, durationMs: 60, batchId: 'b-ud' })
  const uB2 = recMut(underDebit, { op: 'race', path: '/api/wallet/redeem', reqBody: '{"amount":10}', status: 200, body: '{"ok":true}', startedAt: 205, durationMs: 60, batchId: 'b-ud' })
  const uPost = recRead(underDebit, '/api/wallet/balance', '{"balance":90}', 320, 'control')
  const uSer = recMut(underDebit, { op: 'http', path: '/api/wallet/redeem', reqBody: '{"amount":10}', status: 200, body: '{"ok":true}', startedAt: 400, durationMs: 20 })
  const uSerPost = recRead(underDebit, '/api/wallet/balance', '{"balance":80}', 460, 'control')
  const underDebitClaim = {
    kind: 'race' as const, exchangeIds: [uB1.exchangeId, uB2.exchangeId], burstExchangeIds: [uB1.exchangeId, uB2.exchangeId],
    baselineExchangeId: uPre.exchangeId, postExchangeId: uPost.exchangeId,
    serialExchangeIds: [uSer.exchangeId], serialPostExchangeId: uSerPost.exchangeId, balanceField: 'balance',
  }
  for (const ctx of [{ claimedImpact: 'other' }, { cwe: 'CWE-362' }, { claimedImpact: 'business_logic', cwe: 'CWE-840' }] as VerifyClaimContext[]) {
    const res = evaluateClaims(underDebit, [underDebitClaim], ctx)
    assert.equal(res.passed, true, `genuine under-debit TP must pass under ${JSON.stringify(ctx)}: ${res.failures.join('; ')}`)
  }

  // 3. Legitimate TP #2: single-use coupon over-credit race with 409 serial rejection confirms under 'other' and 'business_logic'
  const coupon = mkStore()
  const cpPre = recRead(coupon, '/api/credits', '{"credits":0}', 100, 'setup')
  const cpB1 = recMut(coupon, { op: 'race', path: '/api/coupons/redeem', reqBody: '{"amount":50}', status: 200, body: '{"tx":"c1"}', startedAt: 200, durationMs: 60, batchId: 'b-cp' })
  const cpB2 = recMut(coupon, { op: 'race', path: '/api/coupons/redeem', reqBody: '{"amount":50}', status: 200, body: '{"tx":"c2"}', startedAt: 205, durationMs: 60, batchId: 'b-cp' })
  const cpPost = recRead(coupon, '/api/credits', '{"credits":100}', 320, 'control')
  const cpS0 = recMut(coupon, { op: 'http', path: '/api/coupons/redeem', reqBody: '{"amount":50}', status: 200, body: '{"tx":"c3"}', startedAt: 400, durationMs: 20 })
  const cpS1 = recMut(coupon, { op: 'http', path: '/api/coupons/redeem', reqBody: '{"amount":50}', status: 409, body: '{"error":"already redeemed"}', startedAt: 450, durationMs: 20 })
  const couponClaim = {
    kind: 'race' as const, exchangeIds: [cpB1.exchangeId, cpB2.exchangeId], burstExchangeIds: [cpB1.exchangeId, cpB2.exchangeId],
    baselineExchangeId: cpPre.exchangeId, postExchangeId: cpPost.exchangeId,
    serialExchangeIds: [cpS0.exchangeId, cpS1.exchangeId], balanceField: 'credits',
  }
  assert.equal(evaluateClaims(coupon, [couponClaim], { claimedImpact: 'other' }).passed, true)
  assert.equal(evaluateClaims(coupon, [couponClaim], { claimedImpact: 'business_logic' }).passed, true)

  // 4. Bare race paired with unrelated business_logic impact (probeExchangeId not in race.exchangeIds) MUST reject
  const unlinked = mkStore()
  const ulPre = recRead(unlinked, '/api/wallet/balance', '{"balance":100}', 100, 'setup')
  const ulB1 = recMut(unlinked, { op: 'race', path: '/api/other/action', reqBody: '{"x":1}', status: 200, body: '{"id":"a"}', startedAt: 200, durationMs: 40, batchId: 'b-ul' })
  const ulB2 = recMut(unlinked, { op: 'race', path: '/api/other/action', reqBody: '{"x":1}', status: 200, body: '{"id":"b"}', startedAt: 205, durationMs: 40, batchId: 'b-ul' })
  const ulOverdraft = recMut(unlinked, { op: 'http', path: '/api/wallet/redeem', reqBody: '{"amount":200}', status: 200, body: '{"remaining":-100}', startedAt: 300, durationMs: 20 })
  const ulPost = recRead(unlinked, '/api/wallet/balance', '{"balance":-100}', 350, 'control')
  const ulS1 = recMut(unlinked, { op: 'http', path: '/api/wallet/redeem', reqBody: '{"amount":200}', status: 200, body: '{"remaining":0}', startedAt: 400, durationMs: 20 })
  const ulS2 = recMut(unlinked, { op: 'http', path: '/api/wallet/redeem', reqBody: '{"amount":200}', status: 409, body: '{"error":"insufficient"}', startedAt: 450, durationMs: 20 })
  const unlinkedRes = evaluateClaims(unlinked, [
    { kind: 'race', exchangeIds: [ulB1.exchangeId, ulB2.exchangeId], minDistinctOutcomes: 2 },
    { kind: 'impact', impactClass: 'business_logic', probeExchangeId: ulOverdraft.exchangeId, beforeExchangeId: ulPre.exchangeId, afterExchangeId: ulPost.exchangeId, controlExchangeIds: [ulS1.exchangeId, ulS2.exchangeId] },
  ], { claimedImpact: 'other' })
  assert.equal(unlinkedRes.passed, false, 'bare race claim cannot piggyback on an unrelated business_logic impact claim')
})
