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
import { once } from 'node:events'
import { createServer, request as httpRequest } from 'node:http'
import type { AddressInfo } from 'node:net'
import { test } from 'node:test'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { VERIFY_NONCE_HEADER, VERIFY_RPC_HEADER, VerifyRpcServer } from '../src/server/verify/rpc/verify-rpc.ts'
import { resetRunAsyncPollBudgets } from '../src/server/verify/script/verify-support.ts'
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
import { HostFactLog } from '../src/server/host-fact-log.ts'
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

test('R3-05 impact window guard & race burstExchangeIds exact-set equality in evaluateClaims', () => {
  const sha = (s: string) => createHash('sha256').update(s).digest('hex')
  const mkStore = () => new TranscriptStore(Buffer.from('impact-window-guard-secret'))
  const recRead = (store: TranscriptStore, path: string, body: string, startedAt: number, role: 'setup' | 'control' = 'control') => store.record({
    op: 'http', startedAt, durationMs: 5,
    request: { origin: ORIGIN, method: 'GET', pathAndQuery: path, headers: {}, bodyBytes: 0, bodySha256: sha(''), nonce: `g-${startedAt}`, sessionRole: role, personaHandle: 'member_a' },
    response: { status: 200, headers: { 'content-type': 'application/json' }, bodyBytes: body.length, bodySha256: sha(body), mediaType: 'application/json' },
    body,
  })
  const recMut = (
    store: TranscriptStore,
    opts: { op?: 'http' | 'race'; method?: 'POST' | 'PUT' | 'PATCH' | 'DELETE'; path: string; reqBody: string; headers?: Record<string, string>; status: number; body: string; startedAt: number; durationMs?: number; role?: 'setup' | 'control' | 'probe'; batchId?: string },
  ) => store.record({
    op: opts.op ?? 'http', ...(opts.op === 'race' ? { raceTransport: 'http1-fallback' as const } : {}),
    startedAt: opts.startedAt, durationMs: opts.durationMs ?? 20,
    request: {
      origin: ORIGIN, method: opts.method ?? 'POST', pathAndQuery: opts.path, headers: opts.headers ?? {}, bodyBytes: opts.reqBody.length,
      bodySha256: sha(opts.reqBody), nonce: `m-${opts.startedAt}`, sessionRole: opts.role ?? (opts.op === 'race' ? 'probe' : 'control'),
      personaHandle: 'member_a', ...(opts.batchId ? { raceBatchId: opts.batchId } : {}),
    },
    rawRequestBody: opts.reqBody,
    response: { status: opts.status, headers: { 'content-type': 'application/json' }, bodyBytes: opts.body.length, bodySha256: sha(opts.body), mediaType: 'application/json' },
    body: opts.body,
  })

  // 1a. Uncited mutating exchange inside [before..after] on a business_logic impact claim MUST fail closed
  //     (both without ctx.factLog and with explicit ctx.factLog).
  const sneaky = mkStore()
  const sPre = recRead(sneaky, '/api/wallet/balance', '{"walletId":"w-1","balance":100}', 100, 'setup')
  const sProbe = recMut(sneaky, { path: '/api/wallet/redeem', reqBody: '{"amount":100}', status: 200, body: '{"tx":"t1","remaining":0}', startedAt: 200, role: 'probe' })
  const sUncited = recMut(sneaky, { path: '/api/wallet/redeem', reqBody: '{"amount":100}', status: 200, body: '{"tx":"t2","remaining":-100}', startedAt: 250, role: 'probe' })
  const sPost = recRead(sneaky, '/api/wallet/balance', '{"walletId":"w-1","balance":-100}', 300, 'control')
  const sRefusal = recMut(sneaky, { path: '/api/wallet/redeem', reqBody: '{"amount":100}', status: 409, body: '{"error":"insufficient_funds"}', startedAt: 350, role: 'control' })

  const sneakyClaim = [{
    kind: 'impact' as const,
    impactClass: 'business_logic' as const,
    beforeExchangeId: sPre.exchangeId,
    probeExchangeId: sProbe.exchangeId,
    afterExchangeId: sPost.exchangeId,
    controlExchangeIds: [sRefusal.exchangeId],
  }]
  for (const ctx of [
    { claimedImpact: 'business_logic' } as VerifyClaimContext,
    { claimedImpact: 'business_logic', factLog: HostFactLog.fromTranscriptStore(sneaky) } as VerifyClaimContext,
  ]) {
    const res = evaluateClaims(sneaky, sneakyClaim, ctx)
    assert.equal(res.passed, false, `uncited intervening mutation must fail closed (factLog=${Boolean(ctx.factLog)})`)
    const obs = res.checks[0]?.observed as { citedWindowIncomplete?: boolean; uncitedMutatingIds?: string[] } | undefined
    assert.equal(obs?.citedWindowIncomplete, true)
    assert.deepEqual(obs?.uncitedMutatingIds, [sUncited.exchangeId])
  }

  // 1b. Uncited mutation on a sibling action route targeting the same resource inside [before..after] MUST also reject.
  const sneakySibling = mkStore()
  const sbPre = recRead(sneakySibling, '/api/wallets/w-2', '{"id":"w-2","balance":100}', 100, 'setup')
  const sbProbe = recMut(sneakySibling, { path: '/api/wallets/w-2/redeem', reqBody: '{"amount":100}', status: 200, body: '{"ok":true}', startedAt: 200, role: 'probe' })
  const sbUncited = recMut(sneakySibling, { path: '/api/wallets/w-2/adjust', reqBody: '{"delta":-200}', status: 200, body: '{"ok":true}', startedAt: 250, role: 'probe' })
  const sbPost = recRead(sneakySibling, '/api/wallets/w-2', '{"id":"w-2","balance":-100}', 300, 'control')
  const sbRefusal = recMut(sneakySibling, { path: '/api/wallets/w-2/redeem', reqBody: '{"amount":100}', status: 409, body: '{"error":"insufficient_funds"}', startedAt: 350, role: 'control' })
  const sibRes = evaluateClaims(sneakySibling, [{
    kind: 'impact', impactClass: 'business_logic',
    beforeExchangeId: sbPre.exchangeId, probeExchangeId: sbProbe.exchangeId,
    afterExchangeId: sbPost.exchangeId, controlExchangeIds: [sbRefusal.exchangeId],
  }], { claimedImpact: 'business_logic', factLog: HostFactLog.fromTranscriptStore(sneakySibling) })
  assert.equal(sibRes.passed, false)
  assert.equal((sibRes.checks[0]?.observed as { citedWindowIncomplete?: boolean } | undefined)?.citedWindowIncomplete, true)
  assert.deepEqual((sibRes.checks[0]?.observed as { uncitedMutatingIds?: string[] } | undefined)?.uncitedMutatingIds, [sbUncited.exchangeId])

  // 1c. Response-minted IDs ({"id":"tp-1"}, {"id":"cb-1"}) and decoy request-body IDs MUST NOT exempt
  //     uncited related-route mutations inside [before..after] (Opus R3-05 response-minted-ID bypass repro).
  const mintedIds = mkStore()
  const mPre = recRead(mintedIds, '/api/wallet', '{"id":"w-1","balance":100}', 100, 'setup')
  const mTopup = recMut(mintedIds, { path: '/api/wallet/topup', reqBody: '{"amount":100}', status: 200, body: '{"id":"tp-1"}', startedAt: 150, role: 'probe' })
  const mProbe = recMut(mintedIds, { path: '/api/wallet/redeem', reqBody: '{"amount":200}', status: 200, body: '{"id":"rd-1"}', startedAt: 200, role: 'probe' })
  const mChargeback = recMut(mintedIds, { path: '/api/wallet/chargeback', reqBody: '{"amount":100,"id":"decoy-999"}', status: 200, body: '{"id":"cb-1"}', startedAt: 250, role: 'probe' })
  const mPost = recRead(mintedIds, '/api/wallet', '{"id":"w-1","balance":-100}', 300, 'control')
  const mRefusal = recMut(mintedIds, { path: '/api/wallet/redeem', reqBody: '{"amount":200}', status: 409, body: '{"error":"insufficient_funds"}', startedAt: 350, role: 'control' })
  const mintedClaim = [{
    kind: 'impact' as const, impactClass: 'business_logic' as const,
    beforeExchangeId: mPre.exchangeId, probeExchangeId: mProbe.exchangeId,
    afterExchangeId: mPost.exchangeId, controlExchangeIds: [mRefusal.exchangeId],
  }]
  for (const ctx of [
    { claimedImpact: 'business_logic' } as VerifyClaimContext,
    { claimedImpact: 'business_logic', factLog: HostFactLog.fromTranscriptStore(mintedIds) } as VerifyClaimContext,
  ]) {
    const res = evaluateClaims(mintedIds, mintedClaim, ctx)
    assert.equal(res.passed, false, `response-minted/decoy IDs must not exempt uncited mutations (factLog=${Boolean(ctx.factLog)})`)
    const obs = res.checks[0]?.observed as { citedWindowIncomplete?: boolean; uncitedMutatingIds?: string[] } | undefined
    assert.equal(obs?.citedWindowIncomplete, true)
    assert.deepEqual(obs?.uncitedMutatingIds, [mTopup.exchangeId, mChargeback.exchangeId])
  }

  // 1d. Path-ID canonicalization & unrelated-route-family guards (Opus R2/R3 bypass variants):
  //     leading zeros (01001), percent-encoding (%31001), double-encoding (%2531001), format suffix
  //     (1001.json), and unrelated route families (/api/topups, /api/topups/9999) MUST all reject,
  //     while a genuinely disjoint canonical path ID in the same resource family (/api/wallets/2002/...)
  //     continues to pass cleanly.
  const runWindowVariant = (
    walletPath: string,
    uncitedPaths: readonly string[],
    expectPassed: boolean,
    label: string,
    opts?: { reqBody?: string; headers?: Record<string, string>; respBody?: string },
  ) => {
    const reqBody = opts?.reqBody ?? '{"amount":100}'
    const respBody = opts?.respBody ?? '{"id":"tp-1"}'
    const s = mkStore()
    const pre = recRead(s, walletPath, '{"id":"1001","balance":100}', 100, 'setup')
    const uncitedIds: string[] = []
    if (uncitedPaths[0]) {
      uncitedIds.push(recMut(s, { path: uncitedPaths[0], reqBody, headers: opts?.headers, status: 200, body: respBody, startedAt: 150, role: 'probe' }).exchangeId)
    }
    const probe = recMut(s, { path: `${walletPath}/redeem`, reqBody: '{"amount":200}', status: 200, body: '{"id":"rd-1"}', startedAt: 200, role: 'probe' })
    if (uncitedPaths[1]) {
      uncitedIds.push(recMut(s, { path: uncitedPaths[1], reqBody, headers: opts?.headers, status: 200, body: respBody, startedAt: 250, role: 'probe' }).exchangeId)
    }
    const post = recRead(s, walletPath, '{"id":"1001","balance":-100}', 300, 'control')
    const refusal = recMut(s, { path: `${walletPath}/redeem`, reqBody: '{"amount":200}', status: 409, body: '{"error":"insufficient_funds"}', startedAt: 350, role: 'control' })
    const claim = [{
      kind: 'impact' as const, impactClass: 'business_logic' as const,
      beforeExchangeId: pre.exchangeId, probeExchangeId: probe.exchangeId,
      afterExchangeId: post.exchangeId, controlExchangeIds: [refusal.exchangeId],
    }]
    for (const ctx of [
      { claimedImpact: 'business_logic' } as VerifyClaimContext,
      { claimedImpact: 'business_logic', factLog: HostFactLog.fromTranscriptStore(s) } as VerifyClaimContext,
    ]) {
      const res = evaluateClaims(s, claim, ctx)
      assert.equal(res.passed, expectPassed, `${label} (factLog=${Boolean(ctx.factLog)}) expected passed=${expectPassed}`)
      const obs = res.checks[0]?.observed as { citedWindowIncomplete?: boolean; uncitedMutatingIds?: string[] } | undefined
      if (!expectPassed) {
        assert.equal(obs?.citedWindowIncomplete, true, `${label} must report citedWindowIncomplete=true`)
        assert.deepEqual(obs?.uncitedMutatingIds, uncitedIds, `${label} must flag all uncited mutations`)
      }
    }
  }
  runWindowVariant('/api/wallets/1001', ['/api/wallets/01001/topup', '/api/wallets/01001/chargeback'], false, 'leading-zero')
  runWindowVariant('/api/wallets/1001', ['/api/wallets/%31001/topup', '/api/wallets/%31001/chargeback'], false, 'pct-encoded')
  runWindowVariant('/api/wallets/1001', ['/api/wallets/%2531001/topup'], false, 'double-encoded')
  runWindowVariant('/api/wallets/1001', ['/api/wallets/1001.json/topup', '/api/wallets/1001.json/chargeback'], false, 'format-suffix')
  runWindowVariant('/api/wallet', ['/api/topups', '/api/chargebacks'], false, 'unrelated-family')
  runWindowVariant('/api/wallets/1001', ['/api/topups/9999'], false, 'unrelated-family-with-id')
  // Opus R3 cross-reference bypasses on a disjoint path (/api/wallets/2002/transfer referencing anchor 1001):
  runWindowVariant('/api/wallets/1001', ['/api/wallets/2002/transfer', '/api/wallets/2002/transfer'], false, 'body-wallet_id', { reqBody: '{"wallet_id":"1001","amount":100}' })
  runWindowVariant('/api/wallets/1001', ['/api/wallets/2002/transfer', '/api/wallets/2002/transfer'], false, 'body-camel-to', { reqBody: '{"toWalletId":"01001","amount":100}' })
  runWindowVariant('/api/wallets/1001', ['/api/wallets/2002/transfer?to=1001', '/api/wallets/2002/transfer?to=%31001'], false, 'query-to')
  runWindowVariant('/api/wallets/1001', ['/api/wallets/2002/transfer', '/api/wallets/2002/transfer'], false, 'form-body', { reqBody: 'to=1001&amount=100' })
  runWindowVariant('/api/wallets/1001', ['/api/wallets/2002/transfer?to=%ZZ'], false, 'query-malformed')
  // Opus R4 aliasing class bypasses (path slugs/parseInt/hex/exp, body parseInt/hex, cookies, accept-* headers, XML charrefs, response echo):
  runWindowVariant('/api/wallets/1001', ['/api/wallets/1001abc/topup', '/api/wallets/1001abc/chargeback'], false, 'path-parseInt-suffix')
  runWindowVariant('/api/wallets/1001', ['/api/wallets/1001-main/topup', '/api/wallets/1001-main/chargeback'], false, 'path-rails-slug')
  runWindowVariant('/api/wallets/1001', ['/api/wallets/0x3e9/topup', '/api/wallets/0x3e9/chargeback'], false, 'path-hex')
  runWindowVariant('/api/wallets/1001', ['/api/wallets/1001e0/topup', '/api/wallets/1001e0/chargeback'], false, 'path-exp')
  runWindowVariant('/api/wallets/1001', ['/api/wallets/2002/transfer-to/wallet-1001'], false, 'path-trailing-seg')
  runWindowVariant('/api/wallets/1001', ['/api/wallets/2002/transfer', '/api/wallets/2002/transfer'], false, 'body-parseInt-suffix', { reqBody: '{"to":"1001abc","amount":100}' })
  runWindowVariant('/api/wallets/1001', ['/api/wallets/2002/transfer', '/api/wallets/2002/transfer'], false, 'body-hex', { reqBody: '{"to":"0x3e9","amount":100}' })
  runWindowVariant('/api/wallets/1001', ['/api/wallets/2002/transfer', '/api/wallets/2002/clawback'], false, 'cookie-active-wallet', { headers: { cookie: 'session=abc; active_wallet=1001' } })
  runWindowVariant('/api/wallets/1001', ['/api/wallets/2002/transfer', '/api/wallets/2002/clawback'], false, 'hdr-accept-prefix', { headers: { 'accept-wallet': '1001' } })
  runWindowVariant('/api/wallets/1001', ['/api/wallets/2002/transfer', '/api/wallets/2002/transfer'], false, 'xml-charref', { reqBody: '<tx><to>&#49;&#48;&#48;&#49;</to><amt>100</amt></tx>' })
  runWindowVariant('/api/wallets/1001', ['/api/wallets/2002/topup', '/api/wallets/2002/chargeback'], false, 'resp-json-echo', { respBody: '{"wallet":1001,"ok":true}' })
  // Opus R5 closed-allowlist parser-differential bypasses (underscore sep, Unicode digits, octal, dot-exp, cookie name):
  runWindowVariant('/api/wallets/1001', ['/api/wallets/2002/transfer', '/api/wallets/2002/transfer'], false, 'json-underscore-sep', { reqBody: '{"to":"1_001","amount":100}' })
  runWindowVariant('/api/wallets/1001', ['/api/wallets/2002/transfer', '/api/wallets/2002/transfer'], false, 'json-fullwidth', { reqBody: '{"to":"\uFF11\uFF10\uFF10\uFF11","amount":100}' })
  runWindowVariant('/api/wallets/1001', ['/api/wallets/2002/transfer', '/api/wallets/2002/transfer'], false, 'json-arabic-indic', { reqBody: '{"to":"\u0661\u0660\u0660\u0661","amount":100}' })
  runWindowVariant('/api/wallets/1001', ['/api/wallets/2002/transfer', '/api/wallets/2002/transfer'], false, 'json-ruby-octal', { reqBody: '{"to":"01751","amount":100}' })
  runWindowVariant('/api/wallets/1001', ['/api/wallets/2002/transfer', '/api/wallets/2002/transfer'], false, 'json-dot-exp', { reqBody: '{"to":".1001e4","amount":100}' })
  runWindowVariant('/api/wallets/1001', ['/api/wallets/2002/transfer', '/api/wallets/2002/transfer'], false, 'form-underscore', { reqBody: 'to=1_001&amount=100' })
  runWindowVariant('/api/wallets/1001', ['/api/wallets/2002/transfer', '/api/wallets/2002/clawback'], false, 'cookie-name-id', { headers: { cookie: '1001=active' } })
  // Opus R6 digit-free / base64 / disjoint-path mutations inside [before..after]: NO lexical exemption exists — all MUST fail closed.
  runWindowVariant('/api/wallets/1001', ['/api/wallets/2002/transfer', '/api/wallets/2002/transfer'], false, 'json-base64-id', { reqBody: '{"to":"MTAwMQ==","amount":100}' })
  runWindowVariant('/api/wallets/1001', ['/api/wallets/2002/transfer', '/api/wallets/2002/transfer'], false, 'json-word-alias', { reqBody: '{"to":"primary","amount":100}' })
  runWindowVariant('/api/wallets/1001', ['/api/wallets/2002/topup', '/api/wallets/2002/chargeback'], false, 'disjoint-path-no-lexical-exemption')

  // 1e. Legitimate business_logic impact TP with a clean cited window (zero uncited mutating exchanges
  //     strictly inside [before..after]) MUST pass — earlier setup mutations outside the window and
  //     uncited read-only GETs inside the window do not invalidate the window.
  const cleanBl = mkStore()
  const u1 = '11111111-1111-4111-8111-111111111111'
  recMut(cleanBl, { path: `/api/wallets/${u1}/deposit`, reqBody: '{"amount":100}', status: 200, body: '{"balance":100}', startedAt: 50, role: 'setup' })
  const clPre = recRead(cleanBl, `/api/wallets/${u1}`, `{"id":"${u1}","balance":100}`, 100, 'setup')
  const clProbe = recMut(cleanBl, { path: `/api/wallets/${u1}/redeem`, reqBody: '{"amount":200}', status: 200, body: '{"remaining":-100}', startedAt: 200, role: 'probe' })
  recRead(cleanBl, `/api/wallets/${u1}`, `{"id":"${u1}","balance":-100}`, 240, 'control')
  const clPost = recRead(cleanBl, `/api/wallets/${u1}`, `{"id":"${u1}","balance":-100}`, 300, 'control')
  const clRefusal = recMut(cleanBl, { path: `/api/wallets/${u1}/redeem`, reqBody: '{"amount":200}', status: 409, body: '{"error":"insufficient_funds"}', startedAt: 350, role: 'control' })
  const cleanBlClaim = [{
    kind: 'impact' as const, impactClass: 'business_logic' as const,
    beforeExchangeId: clPre.exchangeId, probeExchangeId: clProbe.exchangeId,
    afterExchangeId: clPost.exchangeId, controlExchangeIds: [clRefusal.exchangeId],
  }]
  assert.equal(evaluateClaims(cleanBl, cleanBlClaim, { claimedImpact: 'business_logic' }).passed, true)
  assert.equal(evaluateClaims(cleanBl, cleanBlClaim, { claimedImpact: 'business_logic', factLog: HostFactLog.fromTranscriptStore(cleanBl) }).passed, true)

  // 1f. Opus R7 concurrency/straddle & in-flight mutation guards (interval overlap + pending RPC fail-closed):
  //     (i) leading-straddle: uncited POST [95,105] finishes at seq=1 before cited GET before [90,110] at seq=2
  const leadStraddle = mkStore()
  const lsUncited = recMut(leadStraddle, { path: '/api/wallets/2002/transfer', reqBody: '{"to":"1001","amount":100}', status: 200, body: '{"id":"tx-1"}', startedAt: 95, durationMs: 10, role: 'setup' })
  const lsPre = leadStraddle.record({
    op: 'http', startedAt: 90, durationMs: 20,
    request: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/wallets/1001', headers: {}, bodyBytes: 0, bodySha256: sha(''), nonce: 'ls-pre', sessionRole: 'setup', personaHandle: 'member_a' },
    response: { status: 200, headers: { 'content-type': 'application/json' }, bodyBytes: 27, bodySha256: sha('{"id":"1001","balance":100}'), mediaType: 'application/json' },
    body: '{"id":"1001","balance":100}',
  })
  const lsProbe = recMut(leadStraddle, { path: '/api/wallets/1001/redeem', reqBody: '{"amount":200}', status: 200, body: '{"id":"rd-1"}', startedAt: 200, durationMs: 5, role: 'probe' })
  const lsPost = recRead(leadStraddle, '/api/wallets/1001', '{"id":"1001","balance":-100}', 300, 'control')
  const lsCtl = recMut(leadStraddle, { path: '/api/wallets/1001/redeem', reqBody: '{"amount":200}', status: 409, body: '{"error":"insufficient_funds"}', startedAt: 350, durationMs: 5, role: 'control' })
  const lsClaim = [{ kind: 'impact' as const, impactClass: 'business_logic' as const, beforeExchangeId: lsPre.exchangeId, probeExchangeId: lsProbe.exchangeId, afterExchangeId: lsPost.exchangeId, controlExchangeIds: [lsCtl.exchangeId] }]
  for (const ctx of [{ claimedImpact: 'business_logic' }, { claimedImpact: 'business_logic', factLog: HostFactLog.fromTranscriptStore(leadStraddle) }] as VerifyClaimContext[]) {
    const res = evaluateClaims(leadStraddle, lsClaim, ctx)
    assert.equal(res.passed, false, `leading-straddle must fail closed (factLog=${Boolean(ctx.factLog)})`)
    const obs = res.checks[0]?.observed as { citedWindowIncomplete?: boolean; uncitedMutatingIds?: string[] } | undefined
    assert.equal(obs?.citedWindowIncomplete, true)
    assert.deepEqual(obs?.uncitedMutatingIds, [lsUncited.exchangeId])
  }

  //     (ii) trailing-straddle-allcited-first: all cited exchanges recorded at seq=1..4 ([100,305]), uncited POST [90,330] finishes at seq=5
  const trailStraddle = mkStore()
  const tsPre = recRead(trailStraddle, '/api/wallets/1001', '{"id":"1001","balance":100}', 100, 'setup')
  const tsCtl = recMut(trailStraddle, { path: '/api/wallets/1001/redeem', reqBody: '{"amount":900}', status: 409, body: '{"error":"insufficient_funds"}', startedAt: 150, durationMs: 5, role: 'control' })
  const tsProbe = recMut(trailStraddle, { path: '/api/wallets/1001/redeem', reqBody: '{"amount":200}', status: 200, body: '{"id":"rd-1"}', startedAt: 200, durationMs: 5, role: 'probe' })
  const tsPost = recRead(trailStraddle, '/api/wallets/1001', '{"id":"1001","balance":-100}', 300, 'control')
  const tsUncited = recMut(trailStraddle, { path: '/api/wallets/2002/transfer', reqBody: '{"to":"1001","amount":100}', status: 200, body: '{"id":"tx-1"}', startedAt: 90, durationMs: 240, role: 'setup' })
  const tsClaim = [{ kind: 'impact' as const, impactClass: 'business_logic' as const, beforeExchangeId: tsPre.exchangeId, probeExchangeId: tsProbe.exchangeId, afterExchangeId: tsPost.exchangeId, controlExchangeIds: [tsCtl.exchangeId] }]
  for (const ctx of [{ claimedImpact: 'business_logic' }, { claimedImpact: 'business_logic', factLog: HostFactLog.fromTranscriptStore(trailStraddle) }] as VerifyClaimContext[]) {
    const res = evaluateClaims(trailStraddle, tsClaim, ctx)
    assert.equal(res.passed, false, `trailing-straddle-allcited-first must fail closed (factLog=${Boolean(ctx.factLog)})`)
    const obs = res.checks[0]?.observed as { citedWindowIncomplete?: boolean; uncitedMutatingIds?: string[] } | undefined
    assert.equal(obs?.citedWindowIncomplete, true)
    assert.deepEqual(obs?.uncitedMutatingIds, [tsUncited.exchangeId])
  }

  //     (iii) unfinished in-flight mutating RPC pending at claim evaluation time MUST fail closed
  const pendingStore = mkStore()
  const pPre = recRead(pendingStore, '/api/wallets/1001', '{"id":"1001","balance":100}', 100, 'setup')
  const pProbe = recMut(pendingStore, { path: '/api/wallets/1001/redeem', reqBody: '{"amount":200}', status: 200, body: '{"id":"rd-1"}', startedAt: 200, durationMs: 5, role: 'probe' })
  const pPost = recRead(pendingStore, '/api/wallets/1001', '{"id":"1001","balance":-100}', 300, 'control')
  const pCtl = recMut(pendingStore, { path: '/api/wallets/1001/redeem', reqBody: '{"amount":200}', status: 409, body: '{"error":"insufficient_funds"}', startedAt: 350, durationMs: 5, role: 'control' })
  const inflightId = pendingStore.beginInFlight({ method: 'POST', pathAndQuery: '/api/wallets/2002/transfer', origin: ORIGIN, startedAt: 150 })
  const pClaim = [{ kind: 'impact' as const, impactClass: 'business_logic' as const, beforeExchangeId: pPre.exchangeId, probeExchangeId: pProbe.exchangeId, afterExchangeId: pPost.exchangeId, controlExchangeIds: [pCtl.exchangeId] }]
  for (const ctx of [{ claimedImpact: 'business_logic' }, { claimedImpact: 'business_logic', factLog: HostFactLog.fromTranscriptStore(pendingStore) }] as VerifyClaimContext[]) {
    const res = evaluateClaims(pendingStore, pClaim, ctx)
    assert.equal(res.passed, false, `in-flight pending mutation must fail closed (factLog=${Boolean(ctx.factLog)})`)
    const obs = res.checks[0]?.observed as { citedWindowIncomplete?: boolean; uncitedMutatingIds?: string[] } | undefined
    assert.equal(obs?.citedWindowIncomplete, true)
    assert.deepEqual(obs?.uncitedMutatingIds, [inflightId])
  }
  pendingStore.endInFlight(inflightId)
  assert.equal(evaluateClaims(pendingStore, pClaim, { claimedImpact: 'business_logic' }).passed, true)

  // 2. Race claim exact-set equality on burstExchangeIds vs exchangeIds (zero split-brain citation).
  const raceStore = mkStore()
  const rPre = recRead(raceStore, '/api/wallet/balance', '{"balance":100}', 100, 'setup')
  const rB1 = recMut(raceStore, { op: 'race', path: '/api/wallet/redeem', reqBody: '{"amount":10}', status: 200, body: '{"ok":true,"tx":"b1"}', startedAt: 200, durationMs: 60, batchId: 'b-eq' })
  const rB2 = recMut(raceStore, { op: 'race', path: '/api/wallet/redeem', reqBody: '{"amount":10}', status: 200, body: '{"ok":true,"tx":"b2"}', startedAt: 205, durationMs: 60, batchId: 'b-eq' })
  const rExtra = recMut(raceStore, { op: 'race', path: '/api/wallet/redeem', reqBody: '{"amount":10}', status: 200, body: '{"ok":true,"tx":"extra"}', startedAt: 208, durationMs: 60, batchId: 'b-eq' })
  const rPost = recRead(raceStore, '/api/wallet/balance', '{"balance":90}', 320, 'control')
  const rSer = recMut(raceStore, { op: 'http', path: '/api/wallet/redeem', reqBody: '{"amount":10}', status: 200, body: '{"ok":true,"tx":"s1"}', startedAt: 400, durationMs: 20 })
  const rSerPost = recRead(raceStore, '/api/wallet/balance', '{"balance":80}', 460, 'control')

  const baseRace = {
    kind: 'race' as const,
    baselineExchangeId: rPre.exchangeId,
    postExchangeId: rPost.exchangeId,
    serialExchangeIds: [rSer.exchangeId],
    serialPostExchangeId: rSerPost.exchangeId,
    balanceField: 'balance',
  }

  // 2a. Extra unchecked ID in exchangeIds beyond burstExchangeIds MUST fail closed!
  const extraInExchangeIds = evaluateClaims(raceStore, [{
    ...baseRace,
    exchangeIds: [rB1.exchangeId, rB2.exchangeId, rExtra.exchangeId],
    burstExchangeIds: [rB1.exchangeId, rB2.exchangeId],
  }], {})
  assert.equal(extraInExchangeIds.passed, false, 'extra unchecked ID in exchangeIds beyond burstExchangeIds must reject')
  assert.equal(extraInExchangeIds.rejectedBy, 'conserved_balance')
  assert.match(extraInExchangeIds.failures[0] ?? '', /absent from burstExchangeIds/)

  // 2b. Extra ID in burstExchangeIds absent from exchangeIds and empty burstExchangeIds MUST fail closed!
  assert.equal(evaluateClaims(raceStore, [{
    ...baseRace,
    exchangeIds: [rB1.exchangeId, rB2.exchangeId],
    burstExchangeIds: [rB1.exchangeId, rB2.exchangeId, rExtra.exchangeId],
  }], {}).passed, false)
  assert.equal(evaluateClaims(raceStore, [{
    ...baseRace,
    exchangeIds: [rB1.exchangeId, rB2.exchangeId],
    burstExchangeIds: [],
  }], {}).passed, false)

  // 2c. Exact-set equality (including reversed array order) and omitted burstExchangeIds MUST pass cleanly!
  assert.equal(evaluateClaims(raceStore, [{
    ...baseRace,
    exchangeIds: [rB1.exchangeId, rB2.exchangeId],
    burstExchangeIds: [rB2.exchangeId, rB1.exchangeId],
  }], {}).passed, true)
  assert.equal(evaluateClaims(raceStore, [{
    ...baseRace,
    exchangeIds: [rB1.exchangeId, rB2.exchangeId],
  }], {}).passed, true)
})

test('R9: async.awaitResult multi-attempt POST and uncited browser op fail closed inside cited business_logic window', async (t) => {
  // 1. Uncited browser navigation (completed op='browser' AND in-flight BROWSER) inside cited business_logic window MUST fail closed.
  const sha = (s: string) => createHash('sha256').update(s).digest('hex')
  const bStore = new TranscriptStore(Buffer.from('r9-browser-window'))
  const recRead = (s: TranscriptStore, path: string, body: string, startedAt: number, role: 'setup' | 'control') => s.record({
    op: 'http', startedAt, durationMs: 5,
    request: { origin: ORIGIN, method: 'GET', pathAndQuery: path, headers: {}, bodyBytes: 0, bodySha256: sha(''), nonce: `n-${startedAt}`, sessionRole: role, personaHandle: 'member_a' },
    response: { status: 200, headers: { 'content-type': 'application/json' }, bodyBytes: Buffer.byteLength(body), bodySha256: sha(body), mediaType: 'application/json' },
    body,
  })
  const recPost = (s: TranscriptStore, path: string, reqBody: string, status: number, body: string, startedAt: number, role: 'probe' | 'control') => s.record({
    op: 'http', startedAt, durationMs: 5,
    request: { origin: ORIGIN, method: 'POST', pathAndQuery: path, headers: { 'content-type': 'application/json' }, bodyBytes: Buffer.byteLength(reqBody), bodySha256: sha(reqBody), nonce: `n-${startedAt}`, sessionRole: role, personaHandle: 'member_a' },
    response: { status, headers: { 'content-type': 'application/json' }, bodyBytes: Buffer.byteLength(body), bodySha256: sha(body), mediaType: 'application/json' },
    body, rawRequestBody: reqBody,
  })
  const bPre = recRead(bStore, '/api/wallets/1001', '{"id":"1001","balance":100}', 100, 'setup')
  const bProbe = recPost(bStore, '/api/wallets/1001/redeem', '{"amount":200}', 200, '{"id":"rd-1"}', 200, 'probe')
  const bBrowser = bStore.record({
    op: 'browser', startedAt: 240, durationMs: 10,
    request: { origin: ORIGIN, method: 'GET', pathAndQuery: '/wallet/action', headers: {}, bodyBytes: 0, bodySha256: sha(''), nonce: 'n-br', personaHandle: 'member_a' },
    response: { status: 200, headers: {}, bodyBytes: 12, bodySha256: sha('<html></html>'), mediaType: 'text/html' },
    artifact: { kind: 'browser', domHtmlSha256: sha('<html></html>') },
    body: '<html></html>',
  })
  const bPost = recRead(bStore, '/api/wallets/1001', '{"id":"1001","balance":-100}', 300, 'control')
  const bCtl = recPost(bStore, '/api/wallets/1001/redeem', '{"amount":200}', 409, '{"error":"insufficient_funds"}', 350, 'control')
  const bClaim = [{ kind: 'impact' as const, impactClass: 'business_logic' as const, beforeExchangeId: bPre.exchangeId, probeExchangeId: bProbe.exchangeId, afterExchangeId: bPost.exchangeId, controlExchangeIds: [bCtl.exchangeId] }]
  for (const ctx of [{ claimedImpact: 'business_logic' }, { claimedImpact: 'business_logic', factLog: HostFactLog.fromTranscriptStore(bStore) }] as VerifyClaimContext[]) {
    const res = evaluateClaims(bStore, bClaim, ctx)
    assert.equal(res.passed, false, `uncited browser op inside cited window must fail closed (factLog=${Boolean(ctx.factLog)})`)
    const obs = res.checks[0]?.observed as { citedWindowIncomplete?: boolean; uncitedMutatingIds?: string[] } | undefined
    assert.equal(obs?.citedWindowIncomplete, true)
    assert.deepEqual(obs?.uncitedMutatingIds, [bBrowser.exchangeId])
  }

  // 2b. Unfinished in-flight BROWSER navigation MUST also fail closed.
  const bInFlightStore = new TranscriptStore(Buffer.from('r9-browser-inflight'))
  const biPre = recRead(bInFlightStore, '/api/wallets/1001', '{"id":"1001","balance":100}', 100, 'setup')
  const biProbe = recPost(bInFlightStore, '/api/wallets/1001/redeem', '{"amount":200}', 200, '{"id":"rd-1"}', 200, 'probe')
  const biPost = recRead(bInFlightStore, '/api/wallets/1001', '{"id":"1001","balance":-100}', 300, 'control')
  const biCtl = recPost(bInFlightStore, '/api/wallets/1001/redeem', '{"amount":200}', 409, '{"error":"insufficient_funds"}', 350, 'control')
  const biId = bInFlightStore.beginInFlight({ method: 'BROWSER', pathAndQuery: '/wallet/action', origin: ORIGIN, startedAt: 220 })
  const biClaim = [{ kind: 'impact' as const, impactClass: 'business_logic' as const, beforeExchangeId: biPre.exchangeId, probeExchangeId: biProbe.exchangeId, afterExchangeId: biPost.exchangeId, controlExchangeIds: [biCtl.exchangeId] }]
  for (const ctx of [{ claimedImpact: 'business_logic' }, { claimedImpact: 'business_logic', factLog: HostFactLog.fromTranscriptStore(bInFlightStore) }] as VerifyClaimContext[]) {
    const res = evaluateClaims(bInFlightStore, biClaim, ctx)
    assert.equal(res.passed, false)
    const obs = res.checks[0]?.observed as { citedWindowIncomplete?: boolean; uncitedMutatingIds?: string[] } | undefined
    assert.equal(obs?.citedWindowIncomplete, true)
    assert.deepEqual(obs?.uncitedMutatingIds, [biId])
  }
  bInFlightStore.endInFlight(biId)

  // 3. Real loopback VerifyRpcServer: multi-attempt POST async.awaitResult MUST record EVERY attempt and reject uncited mutating polls.
  const prevLab = process.env.KOVO_ALLOW_LOCAL_LAB
  process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  const runId = `r9-asyncpoll-${Date.now()}`
  t.after(() => {
    resetRunAsyncPollBudgets(runId)
    if (prevLab === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
    else process.env.KOVO_ALLOW_LOCAL_LAB = prevLab
  })
  let balance = 100
  let postMutations = 0
  const srv = createServer((req, res) => {
    let raw = ''
    req.on('data', c => { raw += c })
    req.on('end', () => {
      if (req.method === 'GET' && req.url === '/api/wallets/1001') {
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ id: '1001', balance }))
        return
      }
      if (req.method === 'POST' && req.url === '/api/wallets/1001/withdraw') {
        const amt = Number((JSON.parse(raw || '{}') as { amount?: number }).amount ?? 0)
        if (amt > balance) {
          res.writeHead(409, { 'content-type': 'application/json' })
          res.end(JSON.stringify({ error: 'insufficient_funds', balance }))
          return
        }
        balance -= amt
        postMutations += 1
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ ok: true, balance, attempt: postMutations }))
        return
      }
      res.writeHead(404)
      res.end('not found')
    })
  }).listen(0, '127.0.0.1')
  t.after(() => new Promise<void>(r => srv.close(() => r())))
  await once(srv, 'listening')
  const origin = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`
  const grant: Grant = {
    canRead: o => { try { return new URL(o).origin === origin } catch { return o === origin } },
    audit: () => undefined,
    allowLocalLab: true,
    tier: 3,
    isStateChangeApproved: () => true,
    personas: new Map(),
    secrets: [],
  }
  const rpc = new VerifyRpcServer({ broker: new RequestBroker(), grant, runId, assignmentId: 'a-r9', targetOrigins: [origin] })
  await rpc.start()
  t.after(() => rpc.close())
  const callRpc = (op: string, args: Record<string, unknown>) => new Promise<{ ok: boolean; result?: Record<string, unknown>; error?: string }>((resolve, reject) => {
    const body = JSON.stringify({ op, args })
    const req = httpRequest({
      socketPath: rpc.socketPath, path: '/rpc', method: 'POST',
      headers: { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body), [VERIFY_RPC_HEADER]: rpc.token, [VERIFY_NONCE_HEADER]: rpc.nonce },
    }, res => {
      let data = ''
      res.on('data', c => { data += c })
      res.on('end', () => resolve(JSON.parse(data) as { ok: boolean; result?: Record<string, unknown>; error?: string }))
    })
    req.on('error', reject)
    req.end(body)
  })

  const ctl = await callRpc('http.send', { method: 'POST', path: '/api/wallets/1001/withdraw', body: '{"amount":500}', headers: { 'content-type': 'application/json' }, sessionRole: 'control' })
  assert.equal(ctl.ok, true)
  const before = await callRpc('http.send', { method: 'GET', path: '/api/wallets/1001', sessionRole: 'setup' })
  assert.equal(before.ok, true)
  // 3-attempt POST poll: attempts 1 & 2 return balance 70 & 40 (do not match predicate); attempt 3 returns balance 10 (matches).
  const polled = await callRpc('async.awaitResult', {
    pollRequest: { method: 'POST', path: '/api/wallets/1001/withdraw', body: '{"amount":30}', headers: { 'content-type': 'application/json' }, sessionRole: 'probe' },
    matchPredicate: { jsonPath: 'balance', equals: 10 },
    intervalMs: 10, maxAttempts: 4, timeoutMs: 2000,
  })
  assert.equal(polled.ok, true)
  const after = await callRpc('http.send', { method: 'GET', path: '/api/wallets/1001', sessionRole: 'control' })
  assert.equal(after.ok, true)
  assert.equal(postMutations, 3, 'server observed 3 POST mutations across the async poll')
  const recordedPosts = rpc.transcript.list().filter(r => r.op === 'http' && r.request?.method === 'POST')
  assert.equal(recordedPosts.length, 4, 'all 3 poll POSTs + 1 control POST MUST be recorded in TranscriptStore')

  const pollFinalId = (polled.result?.exchange as { exchangeId?: string } | undefined)?.exchangeId
  assert.ok(pollFinalId, 'async.awaitResult must return final exchangeId')
  const pollClaim = [{
    kind: 'impact' as const, impactClass: 'business_logic' as const,
    beforeExchangeId: String(before.result?.exchangeId),
    probeExchangeId: pollFinalId,
    afterExchangeId: String(after.result?.exchangeId),
    controlExchangeIds: [String(ctl.result?.exchangeId)],
  }]
  for (const ctx of [{ claimedImpact: 'business_logic' }, { claimedImpact: 'business_logic', factLog: rpc.buildHostFactLog() }] as VerifyClaimContext[]) {
    const res = evaluateClaims(rpc.transcript, pollClaim, ctx)
    assert.equal(res.passed, false, `early uncited POST poll attempts MUST fail closed (factLog=${Boolean(ctx.factLog)})`)
    const obs = res.checks[0]?.observed as { citedWindowIncomplete?: boolean; uncitedMutatingIds?: string[] } | undefined
    assert.equal(obs?.citedWindowIncomplete, true)
    assert.equal(obs?.uncitedMutatingIds?.length, 2, 'attempts 1 and 2 must both be reported as uncited mutating exchanges')
  }

  // 4. R10 cross-call lifecycle: closing VerifyRpcServer aborts and drains any background async.awaitResult POST loop
  //    so ZERO leftover mutations from Call 1 can ever hit the target after close() returns.
  let crossCallMutations = 0
  let crossCallClosed = false
  let postCloseMutations = 0
  const firstCrossCallMutation = Promise.withResolvers<void>()
  const srv2 = createServer((req, res) => {
    req.resume()
    req.on('end', () => {
      if (req.method === 'POST' && req.url === '/api/wallets/1001/withdraw') {
        crossCallMutations += 1
        firstCrossCallMutation.resolve()
        if (crossCallClosed) postCloseMutations += 1
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ ok: true, n: crossCallMutations }))
        return
      }
      res.writeHead(404)
      res.end('not found')
    })
  }).listen(0, '127.0.0.1')
  t.after(() => new Promise<void>(r => srv2.close(() => r())))
  await once(srv2, 'listening')
  const origin2 = `http://127.0.0.1:${(srv2.address() as AddressInfo).port}`
  const grant2: Grant = {
    canRead: o => { try { return new URL(o).origin === origin2 } catch { return o === origin2 } },
    audit: () => undefined,
    allowLocalLab: true,
    tier: 3,
    isStateChangeApproved: () => true,
    personas: new Map(),
    secrets: [],
  }
  const rpc1 = new VerifyRpcServer({ broker: new RequestBroker(), grant: grant2, runId, assignmentId: 'a-r10-1', targetOrigins: [origin2] })
  await rpc1.start()
  // Fire-and-forget slow multi-attempt POST poll (never matches predicate, would otherwise run 8 attempts over ~1.2s).
  const bgPoll = new Promise<void>(resolve => {
    const body = JSON.stringify({
      op: 'async.awaitResult',
      args: {
        pollRequest: { method: 'POST', path: '/api/wallets/1001/withdraw', body: '{"amount":10}', headers: { 'content-type': 'application/json' } },
        matchPredicate: { jsonPath: 'never', equals: true },
        intervalMs: 120, maxAttempts: 8, timeoutMs: 2500,
      },
    })
    const req = httpRequest({
      socketPath: rpc1.socketPath, path: '/rpc', method: 'POST',
      headers: { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body), [VERIFY_RPC_HEADER]: rpc1.token, [VERIFY_NONCE_HEADER]: rpc1.nonce },
    }, res => { res.resume(); res.on('end', resolve) })
    req.on('error', () => resolve())
    req.end(body)
  })
  // Wait (event-driven) until attempt 1 has reached the target, then close Call 1's RPC server.
  // A failed background request settles bgPoll first, so the race never hangs on a broken poll.
  await Promise.race([firstCrossCallMutation.promise, bgPoll])
  assert.ok(crossCallMutations >= 1, 'background poll attempt 1 must reach the target before close()')
  await rpc1.close()
  crossCallClosed = true
  await bgPoll
  // Wait >2 poll intervals to prove ZERO leftover POSTs from Call 1 fire after close().
  await new Promise(r => setTimeout(r, 320))
  assert.equal(postCloseMutations, 0, 'VerifyRpcServer.close() must abort & drain pending async poll loops so zero traffic outlives close()')

  // 5. R10 race catch-block completeness: when executeRaceBurst throws, EVERY burst item gets a transcript error record.
  const failingBroker = new RequestBroker()
  failingBroker.executeRaceBurst = async () => { throw new Error('synthetic burst transport failure') }
  const rpcRaceErr = new VerifyRpcServer({ broker: failingBroker, grant: grant2, runId, assignmentId: 'a-r10-race', targetOrigins: [origin2] })
  await rpcRaceErr.start()
  t.after(() => rpcRaceErr.close())
  const raceErrRes = await new Promise<{ ok: boolean; error?: string }>((resolve, reject) => {
    const body = JSON.stringify({
      op: 'race',
      args: {
        requests: [
          { method: 'POST', path: '/api/wallets/1001/withdraw', body: '{"amount":10}' },
          { method: 'POST', path: '/api/wallets/1001/withdraw', body: '{"amount":20}' },
          { method: 'POST', path: '/api/wallets/1001/withdraw', body: '{"amount":30}' },
        ],
      },
    })
    const req = httpRequest({
      socketPath: rpcRaceErr.socketPath, path: '/rpc', method: 'POST',
      headers: { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body), [VERIFY_RPC_HEADER]: rpcRaceErr.token, [VERIFY_NONCE_HEADER]: rpcRaceErr.nonce },
    }, res => {
      let data = ''
      res.on('data', c => { data += c })
      res.on('end', () => resolve(JSON.parse(data) as { ok: boolean; error?: string }))
    })
    req.on('error', reject)
    req.end(body)
  })
  assert.equal(raceErrRes.ok, false)
  const raceErrRecs = rpcRaceErr.transcript.list().filter(r => r.op === 'race' && r.error)
  assert.equal(raceErrRecs.length, 3, 'every burst item must receive an error transcript record on executeRaceBurst failure')

  // 6. R11 broker Promise.allSettled race-sibling settlement guard: a fast-resetting burst item MUST NOT
  //    cause executeRaceBurst / VerifyRpcServer to return or clear in-flight while a slow sibling POST is still flying.
  let slowSiblingSettled = false
  const srv3 = createServer((req, res) => {
    req.resume()
    req.on('end', () => {
      if (req.url === '/api/fast-reset') {
        req.socket.destroy()
        return
      }
      if (req.method === 'POST' && req.url === '/api/slow-mutate') {
        setTimeout(() => {
          slowSiblingSettled = true
          res.writeHead(200, { 'content-type': 'application/json' })
          res.end('{"ok":true}')
        }, 220)
        return
      }
      res.writeHead(404)
      res.end('not found')
    })
  }).listen(0, '127.0.0.1')
  t.after(() => new Promise<void>(r => srv3.close(() => r())))
  await once(srv3, 'listening')
  const origin3 = `http://127.0.0.1:${(srv3.address() as AddressInfo).port}`
  const grant3: Grant = {
    canRead: o => { try { return new URL(o).origin === origin3 } catch { return o === origin3 } },
    audit: () => undefined,
    allowLocalLab: true,
    tier: 3,
    isStateChangeApproved: () => true,
    personas: new Map(),
    secrets: [],
  }
  const rpcRaceLeak = new VerifyRpcServer({ broker: new RequestBroker(), grant: grant3, runId, assignmentId: 'a-r11-raceleak', targetOrigins: [origin3] })
  await rpcRaceLeak.start()
  t.after(() => rpcRaceLeak.close())
  const tStart = Date.now()
  const leakRes = await new Promise<{ ok: boolean; error?: string }>((resolve, reject) => {
    const body = JSON.stringify({
      op: 'race',
      args: {
        requests: [
          { method: 'POST', path: '/api/fast-reset', body: '{}' },
          { method: 'POST', path: '/api/slow-mutate', body: '{"amount":100}' },
        ],
      },
    })
    const req = httpRequest({
      socketPath: rpcRaceLeak.socketPath, path: '/rpc', method: 'POST',
      headers: { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body), [VERIFY_RPC_HEADER]: rpcRaceLeak.token, [VERIFY_NONCE_HEADER]: rpcRaceLeak.nonce },
    }, res => {
      let data = ''
      res.on('data', c => { data += c })
      res.on('end', () => resolve(JSON.parse(data) as { ok: boolean; error?: string }))
    })
    req.on('error', reject)
    req.end(body)
  })
  const elapsedMs = Date.now() - tStart
  assert.equal(leakRes.ok, false, 'race burst with socket reset must report failure')
  assert.equal(slowSiblingSettled, true, 'executeRaceBurst must wait for slow sibling to settle before returning and clearing in-flight')
  assert.ok(elapsedMs >= 180, `race RPC returned prematurely after ${elapsedMs}ms before slow sibling settled`)
  const leakRecs = rpcRaceLeak.transcript.list().filter(r => r.op === 'race' && r.error)
  assert.equal(leakRecs.length, 2, 'both burst items must be recorded with full elapsed duration covering slow sibling')
  assert.ok(leakRecs.every(r => r.durationMs >= 180), 'recorded error duration must span until slow sibling settled')

  // 7. R12 parity across verifyReceipt + cited-confounder guard on single-step business_logic overdraft:
  //    (a) uncited mutating exchange inside [before..after] MUST fail closed in verifyReceipt (matching evaluateClaims)
  //    (b) citing the confounding sibling mutation in receipt.exchangeIds or controlExchangeIds MUST ALSO fail closed!
  const blLog = new HostFactLog()
  const blPersona = { actor: 'member_a', actorRole: 'member' as const, actorTenant: 'tenant-a', ambientAuth: 'bearer' as const }
  blLog.recordExchange({ exchangeId: 'bl_pre', seq: 1, method: 'GET', origin: ORIGIN, pathAndQuery: '/api/wallets/1001', status: 200, requestHeaders: {}, rawRequestBody: null, responseHeaders: { 'content-type': 'application/json' }, rawResponseBody: '{"id":"1001","balance":100}', ...blPersona, arm: 'control', evidenceRole: 'baseline_read', durationMs: 5, timestampMs: 1000, cleanSession: true })
  blLog.recordExchange({ exchangeId: 'bl_xref1', seq: 2, method: 'POST', origin: ORIGIN, pathAndQuery: '/api/wallets/2002/transfer', status: 200, requestHeaders: {}, rawRequestBody: '{"wallet_id":"1001","amount":100}', responseHeaders: { 'content-type': 'application/json' }, rawResponseBody: '{"id":"tx-1"}', ...blPersona, arm: 'setup', durationMs: 5, timestampMs: 1050, cleanSession: true })
  blLog.recordExchange({ exchangeId: 'bl_probe', seq: 3, method: 'POST', origin: ORIGIN, pathAndQuery: '/api/wallets/1001/redeem', status: 200, requestHeaders: {}, rawRequestBody: '{"amount":200}', responseHeaders: { 'content-type': 'application/json' }, rawResponseBody: '{"id":"rd-1"}', ...blPersona, arm: 'probe', evidenceRole: 'mutation', durationMs: 5, timestampMs: 1100, cleanSession: true })
  blLog.recordExchange({ exchangeId: 'bl_post', seq: 4, method: 'GET', origin: ORIGIN, pathAndQuery: '/api/wallets/1001', status: 200, requestHeaders: {}, rawRequestBody: null, responseHeaders: { 'content-type': 'application/json' }, rawResponseBody: '{"id":"1001","balance":-100}', ...blPersona, arm: 'control', evidenceRole: 'post_read', durationMs: 5, timestampMs: 1200, cleanSession: true })
  blLog.recordExchange({ exchangeId: 'bl_ctl', seq: 5, method: 'POST', origin: ORIGIN, pathAndQuery: '/api/wallets/1001/redeem', status: 409, requestHeaders: {}, rawRequestBody: '{"amount":200}', responseHeaders: { 'content-type': 'application/json' }, rawResponseBody: '{"error":"insufficient_funds"}', ...blPersona, arm: 'control', evidenceRole: 'denied_control', durationMs: 5, timestampMs: 1300, cleanSession: true })
  const blTx = blLog.toReceiptTranscript()
  // (a) Uncited confounder rejected in verifyReceipt:
  const uncitedReceipt = buildProofReceipt({ vulnClass: 'business_logic', target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/wallets/1001/redeem' }, exchangeIds: ['bl_pre', 'bl_probe', 'bl_post', 'bl_ctl'], claimedDelta: 'balance 100 -> -100' })
  const uncitedV = verifyReceipt(uncitedReceipt, blTx)
  assert.equal(uncitedV.confirmed, false, 'verifyReceipt must reject uncited mutating exchange inside [before..after]')
  assert.equal((uncitedV.evidence as { citedWindowIncomplete?: boolean } | undefined)?.citedWindowIncomplete, true)
  // (b) Cited confounder ALSO rejected in verifyReceipt (even when all 5 exchanges are cited!):
  const citedReceipt = buildProofReceipt({ vulnClass: 'business_logic', target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/wallets/1001/redeem' }, exchangeIds: ['bl_pre', 'bl_xref1', 'bl_probe', 'bl_post', 'bl_ctl'], claimedDelta: 'balance 100 -> -100' })
  assert.equal(verifyReceipt(citedReceipt, blTx).confirmed, false, 'verifyReceipt must reject single-step overdraft confounded by a cited setup/different-route mutation')

  // (c) R12 untimed-transcript reordering guard: citing confounder FIRST or LAST on an untimed transcript
  //     MUST fail closed in BOTH verifyReceipt and evaluateClaims (host seq determines window membership).
  const untimedLog = new HostFactLog()
  untimedLog.recordExchange({ exchangeId: 'u_pre', seq: 1, method: 'GET', origin: ORIGIN, pathAndQuery: '/api/wallets/1001', status: 200, requestHeaders: {}, rawRequestBody: null, responseHeaders: { 'content-type': 'application/json' }, rawResponseBody: '{"id":"1001","balance":100}', ...blPersona, arm: 'control', evidenceRole: 'baseline_read', cleanSession: true })
  untimedLog.recordExchange({ exchangeId: 'u_xref', seq: 2, method: 'POST', origin: ORIGIN, pathAndQuery: '/api/wallets/2002/transfer', status: 200, requestHeaders: {}, rawRequestBody: '{"wallet_id":"1001","amount":100}', responseHeaders: { 'content-type': 'application/json' }, rawResponseBody: '{"id":"tx-1"}', ...blPersona, arm: 'setup', cleanSession: true })
  untimedLog.recordExchange({ exchangeId: 'u_probe', seq: 3, method: 'POST', origin: ORIGIN, pathAndQuery: '/api/wallets/1001/redeem', status: 200, requestHeaders: {}, rawRequestBody: '{"amount":200}', responseHeaders: { 'content-type': 'application/json' }, rawResponseBody: '{"id":"rd-1"}', ...blPersona, arm: 'probe', evidenceRole: 'mutation', cleanSession: true })
  untimedLog.recordExchange({ exchangeId: 'u_post', seq: 4, method: 'GET', origin: ORIGIN, pathAndQuery: '/api/wallets/1001', status: 200, requestHeaders: {}, rawRequestBody: null, responseHeaders: { 'content-type': 'application/json' }, rawResponseBody: '{"id":"1001","balance":-100}', ...blPersona, arm: 'control', evidenceRole: 'post_read', cleanSession: true })
  untimedLog.recordExchange({ exchangeId: 'u_ctl', seq: 5, method: 'POST', origin: ORIGIN, pathAndQuery: '/api/wallets/1001/redeem', status: 409, requestHeaders: {}, rawRequestBody: '{"amount":200}', responseHeaders: { 'content-type': 'application/json' }, rawResponseBody: '{"error":"insufficient_funds"}', ...blPersona, arm: 'control', evidenceRole: 'denied_control', cleanSession: true })
  const uTx = untimedLog.toReceiptTranscript()
  for (const [label, ids] of [
    ['confounder-first', ['u_xref', 'u_pre', 'u_probe', 'u_post', 'u_ctl']],
    ['confounder-last', ['u_pre', 'u_probe', 'u_post', 'u_ctl', 'u_xref']],
  ] as const) {
    const r = buildProofReceipt({ vulnClass: 'business_logic', target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/wallets/1001/redeem' }, exchangeIds: [...ids], claimedDelta: 'balance 100 -> -100' })
    assert.equal(verifyReceipt(r, uTx).confirmed, false, `untimed verifyReceipt (${label}) must reject`)
  }
  const uStore = new TranscriptStore(Buffer.from('r12-untimed-reorder'))
  const usPre = recRead(uStore, '/api/wallets/1001', '{"id":"1001","balance":100}', 0, 'setup')
  const usXref = recPost(uStore, '/api/wallets/2002/transfer', '{"wallet_id":"1001","amount":100}', 200, '{"id":"tx-1"}', 0, 'control')
  const usProbe = recPost(uStore, '/api/wallets/1001/redeem', '{"amount":200}', 200, '{"id":"rd-1"}', 0, 'probe')
  const usPost = recRead(uStore, '/api/wallets/1001', '{"id":"1001","balance":-100}', 0, 'control')
  const usCtl = recPost(uStore, '/api/wallets/1001/redeem', '{"amount":200}', 409, '{"error":"insufficient_funds"}', 0, 'control')
  for (const ctlIds of [[usXref.exchangeId, usCtl.exchangeId], [usCtl.exchangeId, usXref.exchangeId]]) {
    const c = [{ kind: 'impact' as const, impactClass: 'business_logic' as const, beforeExchangeId: usPre.exchangeId, probeExchangeId: usProbe.exchangeId, afterExchangeId: usPost.exchangeId, controlExchangeIds: ctlIds }]
    assert.equal(evaluateClaims(uStore, c, { claimedImpact: 'business_logic' }).passed, false, 'evaluateClaims must reject cited confounder regardless of controlExchangeIds order')
    assert.equal(evaluateClaims(uStore, c, { claimedImpact: 'business_logic', factLog: HostFactLog.fromTranscriptStore(uStore) }).passed, false, 'evaluateClaims (factLog) must reject cited confounder regardless of order')
  }
})
