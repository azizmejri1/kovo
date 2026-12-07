/**
 * `oob_custody` Mode A (`exchangeIds`) / Mode B (`scriptRunId`) over the live host OOB collector: the run's canary
 * broker (`hostOobCollectorFromBroker`) supplies run-bound carriers + callback receipts, the host binds each cited
 * carrier exchange to a kernel-format token, and the untouched kernel settles every case. Positive: a fetched live
 * carrier with a silent inert twin. Fail-closed: no callback, DNS-only, unminted / foreign-run carrier, fetched
 * control, missing twin, ambiguous re-sent carrier, pre-send callback, no collector. Also pins `verify_finding` seam
 * plumbing (`deps.oobCollector` -> `verifyNonAuthzFinding`).
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { describe, test } from 'node:test'
import { HostTimeoutBreaker } from '../src/server/engine/host-timeout-breaker.ts'
import { createV9BrokerTransport, type V9EgressCtx } from '../src/server/engine/live-egress.ts'
import { executeVerifyFinding } from '../src/server/engine/tools/verify-finding.ts'
import { HostFactLog, type HostExchangeFactInput } from '../src/server/host-fact-log.ts'
import { verifyNonAuthzFinding } from '../src/server/verify/compiler/non-authz-trace-verify.ts'
import {
  hostOobCollectorFromBroker,
  type HostOobBrokerView,
} from '../src/server/verify/compiler/oob-custody-trace-assembly.ts'

const ORIGIN = 'http://127.0.0.1:4611'
const RUN = 'run-oob-adapter-0001'
const COLLECTOR = 'http://collector.kovo.test/c/'
const T0 = 1_760_000_000_000
const PROBE = 'kovo-canary-0123456789abcdef01234567'
const CONTROL = 'kovo-canary-89abcdef0123456789abcdef'

type Hit = {
  protocol: string
  timestamp?: number
  receiptKind?: string
  responseSecretSha256?: string
  imdsCanaryTokenSha256?: string
}

const sha256 = (s: string): string => createHash('sha256').update(s).digest('hex')
/** Broker per-token readback secret the vulnerable (full-read) target echoes back in its probe response. */
const SECRET = '5f0c2d9e8a7b6c5d4e3f2a1b0c9d8e7f'
const IMDS = 'kovo-canary-cafebabecafebabecafebabe'
const IMDS_URL = `http://collector.kovo.test/i/${IMDS}/latest/meta-data/iam/security-credentials/kovo-lab-role`
const readbackHit = (timestamp: number): Hit => ({
  protocol: 'http',
  timestamp,
  receiptKind: 'readback_served',
  responseSecretSha256: sha256(SECRET),
})
const imdsHit = (timestamp: number): Hit => ({
  protocol: 'http',
  timestamp,
  receiptKind: 'imds_hit',
  imdsCanaryTokenSha256: sha256('kovo-imds-synthetic'),
})

/** Run-scoped fake of `CanaryBroker.checkCanary` (only tokens it minted for `RUN` are found). */
function broker(
  hits: Record<string, Hit[]>,
  minted: Record<string, string> = {},
): HostOobBrokerView {
  const runOf: Record<string, string> = { [PROBE]: RUN, [CONTROL]: RUN, [IMDS]: RUN, ...minted }
  return {
    checkCanary(token, options) {
      const owned =
        runOf[token] !== undefined && (!options?.runId || runOf[token] === options.runId)
      return { found: owned, hits: owned ? (hits[token] ?? []) : [] }
    },
  }
}

function carrier(
  id: string,
  seq: number,
  url: string,
  responseBody = '{"ok":true}',
): HostExchangeFactInput {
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
    rawResponseBody: responseBody,
    startedAt: T0 + seq * 1000,
    durationMs: 200,
  }
}

interface Scenario {
  readonly probeValue?: string
  readonly controlValue?: string | null
  readonly probeHits?: Hit[]
  readonly controlHits?: Hit[]
  readonly imdsHits?: Hit[]
  /** Probe response body; default = full-read SSRF echoing the fetched readback secret. */
  readonly probeResponse?: string
  readonly minted?: Record<string, string>
  readonly earlierProbeSend?: boolean
  readonly collector?: boolean
  /** Live `ctx.prove.oob` order: the inert control is sent (seq 1) and completes before the probe (seq 2). */
  readonly controlFirst?: boolean
}

function fixture(s: Scenario = {}) {
  const probeResponse = s.probeResponse ?? JSON.stringify({ preview: SECRET })
  const arms = [carrier('ex-probe', 2, s.probeValue ?? `${COLLECTOR}${PROBE}`, probeResponse)]
  if (s.controlValue !== null) {
    const ctrl = carrier('ex-control', s.controlFirst ? 1 : 3, s.controlValue ?? CONTROL)
    if (s.controlFirst) arms.unshift(ctrl)
    else arms.push(ctrl)
  }
  const log = new HostFactLog()
  if (s.earlierProbeSend) log.recordExchange(carrier('ex-probe-early', 1, `${COLLECTOR}${PROBE}`))
  for (const a of arms) log.recordExchange(a)
  const hits = {
    [PROBE]: s.probeHits ?? [readbackHit(T0 + 2100)],
    [CONTROL]: s.controlHits ?? [],
    [IMDS]: s.imdsHits ?? [],
  }
  const oobCollector = hostOobCollectorFromBroker(
    broker(hits, s.minted),
    RUN,
    () => log.orderedExchanges(),
    () => T0 + 60_000,
  )
  return { log, exchangeIds: arms.map(a => a.exchangeId), oobCollector }
}

async function settle(s: Scenario = {}) {
  const { log, exchangeIds, oobCollector } = fixture(s)
  return verifyNonAuthzFinding({
    oracle: 'ssrf',
    factLog: log,
    exchangeIds,
    runId: RUN,
    ...(s.collector === false ? {} : { oobCollector }),
  })
}

const code = (v: Awaited<ReturnType<typeof settle>>) => (v.verified ? 'confirmed' : v.failureCode)

describe('oob_custody Mode A/B settles over the live host OOB collector (canary broker)', () => {
  test('fetched live carrier + HTTP callback + silent inert twin confirms through the kernel', async () => {
    const v = await settle()
    assert.equal(v.verified, true, JSON.stringify(v))
    if (v.verified) {
      assert.equal(v.oracleId, 'oob_custody')
      assert.deepEqual(v.exchangeIds, ['ex-control', 'ex-probe'])
    }
  })

  test('blind external callback with no readback echo is a by-design webhook (oob_external_blind_webhook_only)', async () => {
    for (const s of [
      { probeHits: [{ protocol: 'http', timestamp: T0 + 2100 }] },
      { probeResponse: '{"ok":true}' },
      { probeResponse: JSON.stringify({ preview: 'ffffffffffffffffffffffffffffffff' }) },
    ]) {
      assert.equal(code(await settle(s)), 'oob_external_blind_webhook_only', JSON.stringify(s))
    }
  })

  test('readback secret echoed in the request plane is an echo, not a fetch (oob_readback_echo_not_isolated)', async () => {
    const v = await settle({ probeValue: `${COLLECTOR}${PROBE} ${SECRET}` })
    assert.equal(code(v), 'oob_readback_echo_not_isolated')
  })

  test('readback served outside the probe exchange window is unattested (oob_readback_unattested)', async () => {
    const v = await settle({
      probeHits: [{ protocol: 'http', timestamp: T0 + 2100 }, readbackHit(T0 + 2500)],
    })
    assert.equal(code(v), 'oob_readback_unattested')
  })

  test('Tier B: carried IMDS sentinel hit in the probe window confirms; the callback carrier stays the probe', async () => {
    const blind = {
      probeHits: [{ protocol: 'http', timestamp: T0 + 2100 }],
      probeResponse: '{"ok":true}',
    }
    const probeValue = `${COLLECTOR}${PROBE} ${IMDS_URL}`
    const v = await settle({ ...blind, probeValue, imdsHits: [imdsHit(T0 + 2150)] })
    assert.equal(v.verified, true, JSON.stringify(v))
    assert.equal(
      code(
        await settle({ ...blind, probeValue, imdsHits: [imdsHit(T0 + 2150), imdsHit(T0 + 500)] }),
      ),
      'oob_imds_unattested',
    )
    assert.equal(
      code(await settle({ ...blind, probeValue, imdsHits: [imdsHit(T0 + 3100)] })),
      'oob_imds_control_overlap',
    )
  })

  test('Tier B live order: control sent before the probe; probe-window IMDS hit confirms, control-window hit vetoes', async () => {
    const live = {
      controlFirst: true,
      probeHits: [{ protocol: 'http', timestamp: T0 + 2100 }],
      probeResponse: '{"ok":true}',
      probeValue: `${COLLECTOR}${PROBE} ${IMDS_URL}`,
    }
    const v = await settle({ ...live, imdsHits: [imdsHit(T0 + 2150)] })
    assert.equal(v.verified, true, JSON.stringify(v))
    if (v.verified) assert.deepEqual(v.exchangeIds, ['ex-control', 'ex-probe'])
    // A sentinel hit while the control was in flight, or after it ended but before the probe started, overlaps.
    for (const at of [T0 + 1100, T0 + 1500, T0 + 1999]) {
      const s = { ...live, imdsHits: [imdsHit(T0 + 2150), imdsHit(at)] }
      assert.equal(code(await settle(s)), 'oob_imds_control_overlap', String(at - T0))
    }
    // The clamp never hides a late control callback: the inert twin fetched after the probe still vetoes.
    const late = {
      ...live,
      imdsHits: [imdsHit(T0 + 2150)],
      controlHits: [{ protocol: 'http', timestamp: T0 + 2120 }],
    }
    assert.equal(code(await settle(late)), 'oob_inert_control_fetched')
  })

  test('IMDS sentinel as the only callback carrier never proves Tier B (own-token veto)', async () => {
    const v = await settle({
      probeValue: IMDS_URL,
      probeResponse: '{"ok":true}',
      imdsHits: [imdsHit(T0 + 2150)],
    })
    assert.equal(code(v), 'oob_imds_unattested')
  })

  test('no collector callback for the probe carrier rejects (oob_no_hit)', async () => {
    assert.equal(code(await settle({ probeHits: [] })), 'oob_no_hit')
  })

  test('DNS-only prefetch callback rejects (oob_dns_only)', async () => {
    assert.equal(
      code(await settle({ probeHits: [{ protocol: 'dns', timestamp: T0 + 2100 }] })),
      'oob_dns_only',
    )
  })

  test('callback received before the probe was sent rejects (oob_out_of_window)', async () => {
    const v = await settle({ probeHits: [{ protocol: 'http', timestamp: T0 + 1500 }] })
    assert.equal(code(v), 'oob_out_of_window')
  })

  test('clean twin: inert control also fetched rejects (oob_inert_control_fetched)', async () => {
    const v = await settle({ controlHits: [{ protocol: 'http', timestamp: T0 + 3100 }] })
    assert.equal(code(v), 'oob_inert_control_fetched')
  })

  test('no inert-carrier control twin cited rejects (oob_missing_inert_control)', async () => {
    assert.equal(code(await settle({ controlValue: null })), 'oob_missing_inert_control')
  })

  test('live carrier re-sent in another host exchange cannot attribute the callback (oob_no_hit)', async () => {
    assert.equal(code(await settle({ earlierProbeSend: true })), 'oob_no_hit')
  })

  test('carrier the broker never minted for this run is not custody (kernel fail-closed)', async () => {
    const foreign = 'kovo-canary-fedcba9876543210fedcba98'
    for (const s of [
      { probeValue: `${COLLECTOR}kovo-canary-ffffffffffffffffffffffff` },
      { probeValue: `${COLLECTOR}${foreign}`, minted: { [foreign]: 'run-someone-else-0002' } },
    ]) {
      const v = await settle(s)
      assert.equal(v.verified, false)
      if (!v.verified) assert.equal(v.rejectedBy, 'kernel:oob_custody')
    }
  })

  test('no host collector custody still settles fail-closed in the kernel (never a preflight bypass)', async () => {
    const v = await settle({ collector: false })
    assert.equal(v.verified, false)
    if (!v.verified) {
      assert.equal(v.rejectedBy, 'kernel:oob_custody')
      assert.match(v.nextHint, /ctx\.prove\.oob/)
    }
  })

  test('host signing key is stable per broker and never reaches the kernel input as worker prose', () => {
    const b = broker({})
    const log = new HostFactLog()
    const a = hostOobCollectorFromBroker(b, RUN, () => log.orderedExchanges())
    const c = hostOobCollectorFromBroker(b, RUN, () => log.orderedExchanges())
    assert.equal(a.hmacKey, c.hmacKey)
    assert.ok(a.hmacKey.length >= 32)
    assert.notEqual(hostOobCollectorFromBroker(broker({}), RUN, () => []).hmacKey, a.hmacKey)
  })
})

describe('verify_finding plumbs live host OOB collector custody into Mode A/B', () => {
  const noopTransport = async () => ({
    exchangeId: 'noop',
    status: 200,
    headers: {},
    bodyText: '{}',
  })

  test('deps.oobCollector reaches the kernel: confirmed with custody, kernel rejection without', async () => {
    const { log, exchangeIds, oobCollector } = fixture()
    const base = { factLog: log, personas: new Map(), transport: noopTransport, runId: RUN }
    const withCustody = await executeVerifyFinding(
      { oracle: 'ssrf', exchangeIds },
      { ...base, oobCollector },
    )
    assert.equal(withCustody.verified, true, JSON.stringify(withCustody))
    assert.equal(withCustody.mode, 'A')
    const without = await executeVerifyFinding({ oracle: 'ssrf', exchangeIds }, base)
    assert.equal(without.verified, false)
    if (!without.verified) assert.equal(without.rejectedBy, 'kernel:oob_custody')
  })
})

describe('live egress stamps the wall clock OOB custody binds to (no hand-stamped startedAt)', () => {
  const LIVE_RUN = 'run-oob-live-egress-0001'
  const LIVE_PROBE = 'kovo-canary-aaaaaaaaaaaaaaaaaaaaaaaa'
  const LIVE_CONTROL = 'kovo-canary-bbbbbbbbbbbbbbbbbbbbbbbb'

  /**
   * Drives the production `createV9BrokerTransport` -> `recordV9Exchange` seam against a fake broker. The fake target
   * fetches the live collector carrier mid-request (the canary broker stamps the receipt); the inert twin carries the
   * bare token and stays silent unless `controlFetched`.
   */
  function liveEgress(opts: { controlFetched?: boolean } = {}) {
    const hits: Record<string, Hit[]> = { [LIVE_PROBE]: [], [LIVE_CONTROL]: [] }
    const runOf: Record<string, string> = { [LIVE_PROBE]: LIVE_RUN, [LIVE_CONTROL]: LIVE_RUN }
    const canary: HostOobBrokerView = {
      checkCanary(token, options) {
        const owned =
          runOf[token] !== undefined && (!options?.runId || runOf[token] === options.runId)
        return { found: owned, hits: owned ? (hits[token] ?? []) : [] }
      },
    }
    const factLog = new HostFactLog()
    let n = 0
    const broker = {
      executeHttp: async (req: { method: string; pathAndQuery: string; body?: string }) => {
        const t0 = Date.now()
        await new Promise(r => setTimeout(r, 5))
        // Full-read SSRF: the target relays the broker's per-token readback secret it fetched.
        let body = '{"ok":true}'
        for (const token of [LIVE_PROBE, LIVE_CONTROL]) {
          const fetched = token === LIVE_PROBE || opts.controlFetched === true
          if (!fetched || !(req.body ?? '').includes(token)) continue
          hits[token]!.push(readbackHit(Date.now()))
          body = JSON.stringify({ preview: SECRET })
        }
        await new Promise(r => setTimeout(r, 5))
        return {
          origin: ORIGIN,
          finalOrigin: ORIGIN,
          redirectOrigins: [],
          method: req.method,
          pathAndQuery: req.pathAndQuery,
          personaHandle: null,
          status: 200,
          mediaType: 'application/json',
          reqHeaders: {},
          respHeaders: { 'content-type': 'application/json' },
          setCookies: [],
          bodyPreview: body,
          body,
          bodySha256: '',
          bodyBytes: body.length,
          bodyTruncated: false,
          durationMs: Date.now() - t0,
        }
      },
    }
    const e = {
      host: {
        signal: new AbortController().signal,
        broker,
        storage: { checkBudgetExceeded: () => false, noteEndpointProbe: () => {}, event: () => {} },
        exchangeRecorder: { record: () => ({ id: `ex-live-${++n}` }) },
        trace: { count: () => {} },
      },
      run: { id: LIVE_RUN, scopeRevision: 1 },
      assignmentId: 'asg-oob-live',
      grant: { origin: ORIGIN, personas: new Map(), canRead: () => true, audit: () => {} },
      secrets: [],
      metrics: { terminationReason: 'completed', probesSent: 0 },
      recordedExchanges: [],
      exchangeMeta: new Map(),
      principalTiers: new Map(),
      deadlineMs: Date.now() + 60_000,
      breaker: new HostTimeoutBreaker(),
      factLog,
    } as unknown as V9EgressCtx
    const send = createV9BrokerTransport(e)
    const post = (url: string) =>
      send({
        origin: ORIGIN,
        method: 'POST',
        path: '/api/webhooks/test',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ project: 3, url }),
        principalId: 'anon',
      })
    const oobCollector = hostOobCollectorFromBroker(canary, LIVE_RUN, () =>
      factLog.orderedExchanges(),
    )
    return { factLog, post, oobCollector }
  }

  async function settleLive(opts: { controlFetched?: boolean } = {}) {
    const { factLog, post, oobCollector } = liveEgress(opts)
    const probe = await post(`${COLLECTOR}${LIVE_PROBE}`)
    const control = await post(LIVE_CONTROL)
    const exchangeIds = [probe.exchangeId, control.exchangeId]
    for (const id of exchangeIds) {
      const f = factLog.getExchange(id)
      assert.ok(f, `fact ${id} recorded by live egress`)
      assert.ok(Number.isSafeInteger(f.startedAt), 'live egress stamps a safe-integer startedAt')
      assert.ok(Number.isSafeInteger(f.endedAt), 'live egress stamps a safe-integer endedAt')
      assert.ok(f.startedAt! <= f.endedAt!)
    }
    // Watch the control at least as long as the whole probe exchange took (>= its callback latency), as a real
    // collector does; otherwise CI timer jitter on the probe trips oob_control_window_too_short first.
    const pf = factLog.getExchange(probe.exchangeId)!
    const cf = factLog.getExchange(control.exchangeId)!
    const watchUntil = cf.startedAt! + (pf.endedAt! - pf.startedAt!) + 1
    while (Date.now() < watchUntil) await new Promise(r => setTimeout(r, watchUntil - Date.now()))
    return verifyNonAuthzFinding({
      oracle: 'ssrf',
      factLog,
      exchangeIds,
      runId: LIVE_RUN,
      oobCollector,
    })
  }

  test('live broker callback during a recorded probe confirms through the kernel', async () => {
    const v = await settleLive()
    assert.equal(v.verified, true, JSON.stringify(v))
    if (v.verified) assert.equal(v.oracleId, 'oob_custody')
  })

  test('clean twin: control carrier also fetched on the live seam rejects', async () => {
    assert.equal(code(await settleLive({ controlFetched: true })), 'oob_inert_control_fetched')
  })
})
