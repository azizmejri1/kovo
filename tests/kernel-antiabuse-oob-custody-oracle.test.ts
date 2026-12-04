// @kernel
/**
 * Kernel zero-FP fortress: anti-abuse progressive-latency tarpit veto (`anti_abuse_parity`) and signed OOB custody
 * token verification (`verifySignedOobCustodyToken`). Runs every `tests/parity/corpus/c10-fp-abuse-oob-*.json`
 * `c10Pins` entry (rejecting FP variants + confirming clean twins) against the real oracle, plus edge-case guards.
 */
import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { evaluateAntiAbuseParity, type AntiAbuseExchange, type AntiAbuseParityInput } from '../src/server/kernel/oracles/anti-abuse-parity.ts'
import { verifySignedOobCustodyToken, type OobCustodyBinding } from '../src/server/kernel/oracles/flow-canary.ts'
import { evaluateXffRateLimitBypass, type XffRateLimitBypassInput } from '../src/server/kernel/oracles/xff-ratelimit-bypass.ts'

const CORPUS_DIR = join(resolve(dirname(fileURLToPath(import.meta.url)), '..'), 'tests', 'parity', 'corpus')

interface AbusePin { id: string; side: 'fp' | 'tp'; oracle: 'anti_abuse_parity'; input: AntiAbuseParityInput; expected: { confirmed: boolean; rejectedBy: string | null } }
interface OobPin {
  id: string; side: 'fp' | 'tp'; oracle: 'oob_custody'; token: string; binding: OobCustodyBinding; consumedTokens?: string[]
  expected: { ok: boolean; reasonCode: string }
}
interface C10Case { id: string; side: string; expected: { confirmed: boolean }; covers: { files: string[] }; paths: Record<string, boolean>; c10Pins: Array<AbusePin | OobPin> }

const cases: C10Case[] = readdirSync(CORPUS_DIR).filter(f => /^c10-fp-abuse-oob-.*\.json$/.test(f)).sort()
  .map(f => JSON.parse(readFileSync(join(CORPUS_DIR, f), 'utf8')) as C10Case)

const runOob = (p: OobPin) => verifySignedOobCustodyToken(p.token, { ...p.binding, consumedTokens: new Set(p.consumedTokens ?? []) })

describe('c10 corpus pins (@kernel)', () => {
  it('ships >= 4 rejecting FP corpus cases, each with FP variants and a confirming clean twin', () => {
    assert.ok(cases.length >= 4, `expected >= 4 c10-fp-abuse-oob cases, found ${cases.length}`)
    for (const c of cases) {
      assert.equal(c.side, 'fp', c.id)
      assert.equal(c.expected.confirmed, false, c.id)
      assert.ok(Object.values(c.paths).filter(Boolean).length >= 2, `${c.id}: >= 2 entry points`)
      assert.ok(c.c10Pins.some(p => p.side === 'fp'), `${c.id}: needs an FP pin`)
      assert.ok(c.c10Pins.some(p => p.side === 'tp'), `${c.id}: needs a clean twin`)
    }
    const all = cases.flatMap(c => c.c10Pins.map(p => p.id))
    assert.equal(new Set(all).size, all.length, 'pin ids are unique')
  })

  for (const c of cases) {
    for (const p of c.c10Pins) {
      it(`${c.id} :: ${p.side.toUpperCase()} ${p.id}`, () => {
        if (p.oracle === 'anti_abuse_parity') {
          assert.ok(c.covers.files.includes('src/server/kernel/oracles/anti-abuse-parity.ts'))
          const v = evaluateAntiAbuseParity(p.input)
          assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.rejectedBy} (${v.reason})`)
          assert.equal(v.rejectedBy, p.expected.rejectedBy, `${p.id}: ${v.reason}`)
          // The XFF delegate route must agree (no seam drops the veto).
          const viaXff = evaluateXffRateLimitBypass({ antiAbuseParity: p.input } as unknown as XffRateLimitBypassInput)
          assert.equal(viaXff.confirmed, v.confirmed, `${p.id}: xff delegate parity`)
        } else {
          assert.ok(c.covers.files.includes('src/server/kernel/oracles/flow-canary.ts'))
          const r = runOob(p)
          assert.deepEqual({ ok: r.ok, reasonCode: r.reasonCode }, p.expected, p.id)
          assert.ok(Object.isFrozen(r))
        }
      })
    }
  }
})

const ORIGIN = 'https://auth.example.test'
const BASE_TS = 1_796_200_000_000
const guess = (i: number, latencyMs?: unknown): AntiAbuseExchange => ({
  exchangeId: `g-${i}`, seq: i + 1, origin: ORIGIN, method: 'POST', pathAndQuery: '/api/v1/auth/login', status: 401,
  timestampMs: BASE_TS + i * 1000, requestHeaders: { 'content-type': 'application/json' },
  requestBody: { email: 'alice@example.test', password: `wrong-${i}` }, responseHeaders: { 'content-type': 'application/json' },
  responseBody: '{"ok":false,"error":"invalid_credentials"}',
  ...(latencyMs !== undefined ? { latencyMs: latencyMs as number } : {}),
})
const control = (seq: number): AntiAbuseExchange => ({
  exchangeId: 'ctrl', seq, origin: ORIGIN, method: 'POST', pathAndQuery: '/api/v1/auth/login', status: 200,
  timestampMs: BASE_TS + seq * 1000, requestHeaders: { 'content-type': 'application/json' },
  requestBody: { email: 'alice@example.test', password: 'valid-account-credential' },
  responseHeaders: { 'content-type': 'application/json', 'set-cookie': 'sid=v; HttpOnly' }, responseBody: '{"ok":true,"sessionId":"s1"}',
})
const burstInput = (lat: readonly unknown[]): AntiAbuseParityInput =>
  ({ invalidBurst: lat.map((l, i) => guess(i, l)), validControl: control(lat.length + 1) })
const RAMP = Array.from({ length: 15 }, (_, i) => 50 * 1.4 ** i)

describe('anti_abuse_parity progressive-latency tarpit veto (@kernel)', () => {
  it('leaves latency-free bursts (current host wiring) untouched: existing TPs still confirm', () => {
    assert.equal(evaluateAntiAbuseParity(burstInput(Array(15).fill(undefined))).confirmed, true)
  })

  it('rejects a progressive ramp with anti_abuse_tarpit_backoff_detected and reports thirds medians', () => {
    const v = evaluateAntiAbuseParity(burstInput(RAMP))
    assert.equal(v.rejectedBy, 'anti_abuse_tarpit_backoff_detected')
    assert.deepEqual(v.missingEvidence, ['zero_progressive_latency_backoff'])
    assert.ok((v.evidence.tailMedianMs as number) >= 3 * (v.evidence.headMedianMs as number))
  })

  it('needs every threshold: ratio, 400ms floor and positive slope', () => {
    // tail >= 400ms but only 2.5x head -> no veto
    assert.equal(evaluateAntiAbuseParity(burstInput([...Array(5).fill(200), ...Array(5).fill(300), ...Array(5).fill(500)])).confirmed, true)
    // 3x ratio but tail < 400ms -> no veto
    assert.equal(evaluateAntiAbuseParity(burstInput([...Array(5).fill(100), ...Array(5).fill(200), ...Array(5).fill(390)])).confirmed, true)
    // decreasing latency (warm-up) -> no veto
    assert.equal(evaluateAntiAbuseParity(burstInput([...RAMP].reverse())).confirmed, true)
  })

  it('fails closed on partial latency (a cherry-picked measured subset can hide the ramp)', () => {
    const sparse = RAMP.map((l, i) => (i % 3 === 1 ? undefined : l))
    assert.equal(evaluateAntiAbuseParity(burstInput(sparse)).rejectedBy, 'anti_abuse_malformed_exchange')
    const five = RAMP.map((l, i) => (i % 3 === 0 ? l : undefined))
    assert.equal(evaluateAntiAbuseParity(burstInput(five)).rejectedBy, 'anti_abuse_malformed_exchange')
    const headOnly = RAMP.map((l, i) => (i < 6 ? l : undefined))
    assert.equal(evaluateAntiAbuseParity(burstInput(headOnly)).rejectedBy, 'anti_abuse_malformed_exchange')
  })

  it('fails closed on finite-but-absurd latency that would overflow the slope sum to NaN', () => {
    assert.equal(evaluateAntiAbuseParity(burstInput([...RAMP.slice(0, 13), 1e308, 1.7e308])).rejectedBy, 'anti_abuse_malformed_exchange')
    assert.equal(evaluateAntiAbuseParity(burstInput([...RAMP.slice(0, 14), 86_400_001])).rejectedBy, 'anti_abuse_malformed_exchange')
    assert.equal(evaluateAntiAbuseParity(burstInput([...Array(14).fill(50), 86_400_000])).confirmed, true)
  })

  it('fails closed on malformed latency values (string, negative, NaN, Infinity)', () => {
    for (const bad of ['900', -1, Number.NaN, Number.POSITIVE_INFINITY]) {
      const lat: unknown[] = Array(15).fill(50); lat[7] = bad
      const v = evaluateAntiAbuseParity(burstInput(lat))
      assert.equal(v.rejectedBy, 'anti_abuse_malformed_exchange', String(bad))
    }
  })

  it('earlier explicit throttle signals keep precedence over the tarpit veto', () => {
    const input = burstInput(RAMP)
    const burst = input.invalidBurst.map((ex, i) => (i === 3 ? { ...ex, status: 429 } : ex))
    assert.equal(evaluateAntiAbuseParity({ ...input, invalidBurst: burst }).rejectedBy, 'anti_abuse_throttled_429')
  })

  it('orders by host seq, not array order (a shuffled ramp is still a tarpit)', () => {
    const input = burstInput(RAMP)
    const shuffled = [...input.invalidBurst].sort((a, b) => (a.seq * 7) % 15 - (b.seq * 7) % 15)
    assert.equal(evaluateAntiAbuseParity({ ...input, invalidBurst: shuffled }).rejectedBy, 'anti_abuse_tarpit_backoff_detected')
  })
})

const KEY = 'c10-unit-oob-custody-hmac-key-0123456789abcdef'
const T0 = 1_796_200_000_000
const mint = (run: string, probe: string, origin: string, at: number, key: string | Uint8Array = KEY): string => {
  const sig = createHmac('sha256', key).update(['kovo-oob1', run, probe, origin, String(at)].join('\0')).digest('base64url')
  return `kovo-oob1.${at}.${sig}`
}
const bind = (o: Partial<OobCustodyBinding> = {}): OobCustodyBinding => ({
  runNonce: 'run_unit_alpha_0001', probeExchangeId: 'ex_probe_0042', targetOrigin: 'https://media.example.test',
  hmacKey: KEY, receivedAtMs: T0 + 5_000, consumedTokens: new Set<string>(), ...o,
})
const TOKEN = mint('run_unit_alpha_0001', 'ex_probe_0042', 'https://media.example.test', T0)

describe('verifySignedOobCustodyToken (@kernel)', () => {
  it('accepts a run/probe/origin-bound token received inside the window', () => {
    assert.deepEqual({ ...verifySignedOobCustodyToken(TOKEN, bind()) }, { ok: true, reasonCode: 'ok' })
    assert.equal(verifySignedOobCustodyToken(TOKEN, bind({ receivedAtMs: T0 })).ok, true)
    assert.equal(verifySignedOobCustodyToken(TOKEN, bind({ receivedAtMs: T0 + 600_000 })).ok, true)
  })

  it('normalizes the target origin (case, default port) before binding', () => {
    assert.equal(verifySignedOobCustodyToken(TOKEN, bind({ targetOrigin: 'HTTPS://Media.Example.Test:443' })).ok, true)
    assert.equal(verifySignedOobCustodyToken(TOKEN, bind({ targetOrigin: 'https://media.example.test:8443' })).reasonCode, 'oob_bad_signature')
  })

  it('accepts Uint8Array keys equivalently to string keys', () => {
    assert.equal(verifySignedOobCustodyToken(TOKEN, bind({ hmacKey: Buffer.from(KEY) })).ok, true)
  })

  it('rejects non-canonical base64url signature encodings (no replay-set evasion by malleability)', () => {
    const sig = TOKEN.slice(TOKEN.lastIndexOf('.') + 1)
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
    const last = alphabet.indexOf(sig.at(-1)!)
    const twin = alphabet[last ^ 1]! // flips one of the 2 padding bits ignored by lenient decoders
    const forged = TOKEN.slice(0, -1) + twin
    assert.deepEqual(Buffer.from(forged.split('.')[2]!, 'base64url'), Buffer.from(sig, 'base64url'))
    assert.equal(verifySignedOobCustodyToken(forged, bind()).reasonCode, 'oob_bad_signature')
  })

  it('fails closed on malformed tokens and bindings', () => {
    for (const t of [undefined, null, 42, '', TOKEN.toUpperCase(), `${TOKEN}.x`, TOKEN.replace('kovo-oob1', 'kovo-oob2'), ` ${TOKEN}`]) {
      assert.equal(verifySignedOobCustodyToken(t, bind()).reasonCode, 'oob_malformed', String(t))
    }
    for (const b of [
      bind({ targetOrigin: 'ftp://media.example.test' }), bind({ targetOrigin: 'not a url' }), bind({ runNonce: 'short' }),
      bind({ probeExchangeId: 'ex probe 42' }), bind({ receivedAtMs: Number.NaN }), bind({ receivedAtMs: 1.5 }),
    ]) assert.equal(verifySignedOobCustodyToken(TOKEN, b).reasonCode, 'oob_malformed', JSON.stringify(b))
    assert.equal(verifySignedOobCustodyToken(TOKEN, null as unknown as OobCustodyBinding).reasonCode, 'oob_malformed')
    // Replay protection is not opt-in: a binding without a consumed-token Set fails closed.
    for (const consumedTokens of [undefined, null, ['x'], { has: () => false }]) {
      const b = { ...bind(), consumedTokens } as unknown as OobCustodyBinding
      assert.equal(verifySignedOobCustodyToken(TOKEN, b).reasonCode, 'oob_malformed', String(consumedTokens))
    }
  })

  it('rejects weak or missing HMAC keys', () => {
    assert.equal(verifySignedOobCustodyToken(TOKEN, bind({ hmacKey: 'short-key' })).reasonCode, 'oob_weak_key')
    assert.equal(verifySignedOobCustodyToken(TOKEN, bind({ hmacKey: undefined as unknown as string })).reasonCode, 'oob_weak_key')
    // Placeholder keys of sufficient length but trivial entropy (all-zero bytes, repeated char) are refused.
    assert.equal(verifySignedOobCustodyToken(mint('run_unit_alpha_0001', 'ex_probe_0042', 'https://media.example.test', T0, Buffer.alloc(32)),
      bind({ hmacKey: Buffer.alloc(32) })).reasonCode, 'oob_weak_key')
    assert.equal(verifySignedOobCustodyToken(TOKEN, bind({ hmacKey: 'a'.repeat(64) })).reasonCode, 'oob_weak_key')
    assert.equal(verifySignedOobCustodyToken(TOKEN, bind({ hmacKey: Buffer.from('0123456789abcdef'.repeat(4), 'hex') })).reasonCode, 'oob_bad_signature')
  })

  it('caps and honours the custody window; non-finite windows fail closed', () => {
    assert.equal(verifySignedOobCustodyToken(TOKEN, bind({ receivedAtMs: T0 + 600_001 })).reasonCode, 'oob_out_of_window')
    assert.equal(verifySignedOobCustodyToken(TOKEN, bind({ windowMs: 1_000 })).reasonCode, 'oob_out_of_window')
    assert.equal(verifySignedOobCustodyToken(TOKEN, bind({ windowMs: Number.NaN })).reasonCode, 'oob_out_of_window')
    assert.equal(verifySignedOobCustodyToken(TOKEN, bind({ windowMs: -5 })).reasonCode, 'oob_out_of_window')
  })

  it('rejects a token already consumed by an earlier receipt', () => {
    assert.equal(verifySignedOobCustodyToken(TOKEN, bind({ consumedTokens: new Set([TOKEN]) })).reasonCode, 'oob_replayed')
    assert.equal(verifySignedOobCustodyToken(TOKEN, bind({ consumedTokens: new Set(['other']) })).ok, true)
  })
})
