/**
 * `oob_custody` Mode A (`exchangeIds`) / Mode B (`scriptRunId`) trace adapter: cited exchanges + host collector
 * custody assemble a well-formed kernel input (never `oob_malformed_input`), and every missing custody fact fails
 * closed — no callback, a DNS-only callback, an unminted token, a fetched inert control, or no collector.
 */
import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { describe, test } from 'node:test'
import { HostFactLog, type HostExchangeFactInput } from '../src/server/host-fact-log.ts'
import type { OobCollectorHit } from '../src/server/kernel/oracles/oob-custody.ts'
import { verifyNonAuthzFinding } from '../src/server/verify/compiler/non-authz-trace-verify.ts'
import type { HostOobCollectorCustody } from '../src/server/verify/compiler/oob-custody-trace-assembly.ts'

const ORIGIN = 'http://127.0.0.1:4611'
const RUN = 'run-oob-adapter-0001'
const KEY = 'oob-adapter-loopback-hmac-key-0123456789abcdef'
const COLLECTOR = 'http://collector.kovo.test/c/'
const T0 = 1_760_000_000_000

const mint = (exchangeId: string, issuedAtMs: number, key = KEY) => {
  const sig = createHmac('sha256', key)
    .update(['kovo-oob1', RUN, exchangeId, ORIGIN, String(issuedAtMs)].join('\0'))
    .digest('base64url')
  return `kovo-oob1.${issuedAtMs}.${sig}`
}

function carrier(id: string, seq: number, url: string): HostExchangeFactInput {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/api/webhooks/test',
    status: 200,
    requestHeaders: { 'content-type': 'application/json' },
    rawRequestBody: JSON.stringify({ project: 3, url }),
    responseHeaders: { 'content-type': 'application/json' },
    rawResponseBody: '{"ok":true}',
    startedAt: T0 + seq * 1000,
    durationMs: 200,
  }
}

const hit = (token: string, at: number, extra: Partial<OobCollectorHit> = {}): OobCollectorHit => ({
  token,
  tokenRunId: RUN,
  protocol: 'http',
  hmacVerified: true,
  receivedAtMs: at,
  ...extra,
})

interface Scenario {
  readonly probeUrl?: (token: string) => string
  readonly controlUrl?: ((token: string) => string) | null
  readonly probeHits?: (token: string) => OobCollectorHit[]
  readonly controlHits?: (token: string) => OobCollectorHit[]
  readonly probeToken?: string
  readonly collector?: boolean
}

async function settle(s: Scenario = {}) {
  const probeToken = s.probeToken ?? mint('ex-probe', T0)
  const controlToken = mint('ex-control', T0 + 500)
  const arms = [carrier('ex-probe', 1, (s.probeUrl ?? (t => `${COLLECTOR}${t}`))(probeToken))]
  if (s.controlUrl !== null)
    arms.push(carrier('ex-control', 2, (s.controlUrl ?? (t => t))(controlToken)))
  const log = new HostFactLog()
  for (const a of arms) log.recordExchange(a)
  const watches = new Map([
    [
      probeToken,
      { observedUntilMs: T0 + 9000, hits: (s.probeHits ?? (t => [hit(t, T0 + 1400)]))(probeToken) },
    ],
    [controlToken, { observedUntilMs: T0 + 9000, hits: s.controlHits?.(controlToken) ?? [] }],
  ])
  const oobCollector: HostOobCollectorCustody = {
    runId: RUN,
    hmacKey: KEY,
    watch: token => watches.get(token) ?? null,
  }
  return verifyNonAuthzFinding({
    oracle: 'ssrf',
    factLog: log,
    exchangeIds: arms.map(a => a.exchangeId),
    ...(s.collector === false ? {} : { oobCollector }),
  })
}

const code = (v: Awaited<ReturnType<typeof settle>>) => (v.verified ? 'confirmed' : v.failureCode)

describe('oob_custody Mode A/B trace adapter assembles host custody fail-closed', () => {
  test('signed live probe + HTTP callback + silent inert twin confirms (never oob_malformed_input)', async () => {
    const v = await settle()
    assert.equal(v.verified, true, JSON.stringify(v))
    if (v.verified) assert.deepEqual(v.exchangeIds, ['ex-control', 'ex-probe'])
  })

  test('no collector callback for the probe token rejects (oob_no_hit)', async () => {
    assert.equal(code(await settle({ probeHits: () => [] })), 'oob_no_hit')
  })

  test('DNS-only prefetch callback rejects (oob_dns_only)', async () => {
    assert.equal(
      code(await settle({ probeHits: t => [hit(t, T0 + 1400, { protocol: 'dns' })] })),
      'oob_dns_only',
    )
  })

  test('token not minted under the host key rejects (kernel HMAC re-verification)', async () => {
    const forged = mint('ex-probe', T0, 'attacker-chosen-key-zyxwvutsrqponmlkjihgfedcba')
    const v = await settle({ probeToken: forged })
    assert.equal(v.verified, false)
    assert.equal(code(v), 'oob_bad_signature')
  })

  test('clean twin: inert control also fetched rejects (oob_inert_control_fetched)', async () => {
    const v = await settle({ controlHits: t => [hit(t, T0 + 2400)] })
    assert.equal(code(v), 'oob_inert_control_fetched')
  })

  test('no inert-carrier control twin cited rejects (oob_missing_inert_control)', async () => {
    assert.equal(code(await settle({ controlUrl: null })), 'oob_missing_inert_control')
  })

  test('no host collector custody is a preflight rejection, not a malformed kernel input', async () => {
    const v = await settle({ collector: false })
    assert.equal(v.verified, false)
    if (!v.verified) {
      assert.equal(v.failureCode, 'oob_collector_custody_unavailable')
      assert.equal(v.rejectedBy, 'verify_finding_custody')
      assert.match(v.nextHint, /ctx\.prove\.oob/)
    }
  })

  test('cited exchanges carrying no signed token never reach the kernel', async () => {
    const v = await settle({
      probeUrl: () => `${COLLECTOR}plain-canary`,
      controlUrl: () => 'plain',
    })
    assert.equal(code(v), 'oob_signed_token_not_carried')
  })

  test('only bare (inert) carriers cited => no live carrier preflight rejection', async () => {
    assert.equal(code(await settle({ probeUrl: t => t })), 'oob_live_carrier_missing')
  })
})
