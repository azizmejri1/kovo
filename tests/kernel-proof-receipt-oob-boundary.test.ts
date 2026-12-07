/**
 * @kernel Single-hop `oob` receipt boundary parity with the `oob_custody` kernel (K4).
 *
 * A delivered external callback only proves the target fetched a URL — exactly what a by-design outbound webhook /
 * storage-validation endpoint does. `verifyReceipt` (`rule === 'oob'`) therefore confirms only when every cited host
 * OOB event carries the K4 boundary tier (`response_secret_readback` / `internal_imds_boundary`) bound to the
 * receipt's unique carrier exchange; otherwise it fails closed as `oob_external_blind_webhook_only`. The live
 * `prove.oob` path forwards a confirmed K4 tier onto the host-signed OOB events, so a full-read SSRF still confirms
 * end to end while a blind fetcher (clean twin of the by-design webhook shape) never does.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { createServer, request as httpRequest } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'

import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { oobReceiptBoundaryCode } from '../src/server/kernel/oracles/oob-custody.ts'
import {
  buildAgentScriptReceipt,
  verifyReceipt,
  type ProofReceipt,
  type ReceiptOobEvent,
  type ReceiptTranscript,
} from '../src/server/proof-receipt.ts'
import '../src/server/storage/oob-relay.ts'
import {
  VERIFY_NONCE_HEADER,
  VERIFY_RPC_HEADER,
  VerifyRpcServer,
} from '../src/server/verify/rpc/verify-rpc.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'http://127.0.0.1:7781'
const TOKEN = 'kovo-canary-00112233445566778899aabb'

function receipt(vulnClass = 'ssrf'): ProofReceipt {
  return {
    vulnClass,
    target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/outbound/validate' },
    exchangeIds: ['ex-carrier'],
    oobEventIds: ['evt-1'],
    browserTraceIds: [],
    claimedDelta: 'The target fetched the injected canary URL.',
  }
}

function transcript(event: Partial<ReceiptOobEvent> = {}): ReceiptTranscript {
  return {
    entries: [
      {
        exchangeId: 'ex-carrier',
        op: 'http',
        seq: 1,
        startedAt: 1_000,
        endedAt: 1_100,
        origin: ORIGIN,
        carrierText: `POST /api/outbound/validate\n{"url":"http://relay.invalid/c/${TOKEN}"}`,
        step: {
          id: 'ex-carrier',
          arm: 'probe',
          method: 'POST',
          route: '/api/outbound/validate',
          pathAndQuery: '/api/outbound/validate',
          status: 200,
          actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
          requestJson: { url: `http://relay.invalid/c/${TOKEN}` },
          body: '{"valid":true}',
        },
      },
    ],
    oobEvents: [
      {
        id: 'evt-1',
        token: TOKEN,
        targetOrigin: ORIGIN,
        delivered: true,
        receivedAtMs: 1_050,
        ...event,
      },
    ],
  }
}

describe('verifyReceipt rule=oob requires a K4 boundary tier', () => {
  test('blind external callback (by-design webhook shape) fails closed for every oob-rule label', () => {
    for (const label of ['ssrf', 'xxe', 'oob', 'blind_ssrf']) {
      const v = verifyReceipt(receipt(label), transcript())
      assert.equal(v.rule, 'oob', label)
      assert.equal(v.confirmed, false, label)
      assert.match(v.reason, /^oob_external_blind_webhook_only:/, label)
    }
  })

  test('Tier A / Tier B attestation bound to the unique carrier confirms', () => {
    for (const tier of ['response_secret_readback', 'internal_imds_boundary'] as const) {
      const v = verifyReceipt(
        receipt(),
        transcript({ custodyBoundary: { tier, probeExchangeId: 'ex-carrier' } }),
      )
      assert.equal(v.confirmed, true, v.reason)
      assert.equal(v.evidence?.boundaryTier, tier)
    }
  })

  test('attestation for another exchange, unknown tier, or a partially attested event set fails closed', () => {
    const elsewhere = { tier: 'response_secret_readback', probeExchangeId: 'ex-other' } as const
    const other = verifyReceipt(receipt(), transcript({ custodyBoundary: elsewhere }))
    assert.equal(other.confirmed, false)
    assert.match(other.reason, /oob_external_blind_webhook_only/)
    const forged = {
      tier: 'external_callback',
      probeExchangeId: 'ex-carrier',
    } as unknown as ReceiptOobEvent['custodyBoundary']
    assert.equal(verifyReceipt(receipt(), transcript({ custodyBoundary: forged })).confirmed, false)
    const two = transcript({
      custodyBoundary: { tier: 'internal_imds_boundary', probeExchangeId: 'ex-carrier' },
    })
    two.oobEvents = [
      ...two.oobEvents!,
      { id: 'evt-2', token: TOKEN, targetOrigin: ORIGIN, delivered: true, receivedAtMs: 1_060 },
    ]
    const partial = verifyReceipt({ ...receipt(), oobEventIds: ['evt-1', 'evt-2'] }, two)
    assert.equal(partial.confirmed, false)
    assert.match(partial.reason, /oob_external_blind_webhook_only/)
    assert.equal(oobReceiptBoundaryCode([], 'ex-carrier'), 'oob_external_blind_webhook_only')
  })

  test('worker receipt fields never carry the attestation (it lives only on host OOB events)', () => {
    const smuggled = {
      ...receipt(),
      custodyBoundary: { tier: 'response_secret_readback', probeExchangeId: 'ex-carrier' },
    }
    const v = verifyReceipt(smuggled, transcript())
    assert.equal(v.confirmed, false)
  })

  test('parity corpus pins: blind-webhook FPs reject, Tier A / Tier B twins confirm', () => {
    const raw = readFileSync(
      new URL('./parity/corpus/r3-05-proof-receipt-oob-blind-webhook-fp.json', import.meta.url),
      'utf8',
    )
    const doc = JSON.parse(raw) as {
      side: string
      expected: { confirmed: boolean }
      covers: { files: string[] }
      exchanges: {
        id: string
        method: string
        pathAndQuery: string
        status: number
        body: string
        requestJson: unknown
      }[]
      r305OobReceiptPins: {
        id: string
        side: string
        custodyBoundary: ReceiptOobEvent['custodyBoundary'] | null
        expected: { confirmed: boolean; reasonCode: string }
      }[]
    }
    assert.equal(doc.side, 'fp')
    assert.equal(doc.expected.confirmed, false)
    assert.deepEqual(doc.covers.files.sort(), [
      'src/server/kernel/oracles/oob-custody.ts',
      'src/server/proof-receipt.ts',
    ])
    const ex = doc.exchanges[0]!
    const token = /kovo-canary-[0-9a-f]+/.exec(JSON.stringify(ex.requestJson))![0]
    const pr: ProofReceipt = {
      vulnClass: 'ssrf',
      target: { origin: ORIGIN, method: ex.method, pathAndQuery: ex.pathAndQuery },
      exchangeIds: [ex.id],
      oobEventIds: ['evt'],
      browserTraceIds: [],
      claimedDelta: 'callback delivered',
    }
    const sides = new Set<string>()
    for (const pin of doc.r305OobReceiptPins) {
      sides.add(pin.side)
      const t: ReceiptTranscript = {
        entries: [
          {
            exchangeId: ex.id,
            op: 'http',
            seq: 1,
            startedAt: 1_000,
            endedAt: 1_100,
            origin: ORIGIN,
            step: {
              id: ex.id,
              arm: 'probe',
              method: ex.method,
              route: ex.pathAndQuery,
              pathAndQuery: ex.pathAndQuery,
              status: ex.status,
              actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
              requestJson: ex.requestJson as never,
              body: ex.body,
            },
          },
        ],
        oobEvents: [
          {
            id: 'evt',
            token,
            targetOrigin: ORIGIN,
            delivered: true,
            receivedAtMs: 1_050,
            ...(pin.custodyBoundary ? { custodyBoundary: pin.custodyBoundary } : {}),
          },
        ],
      }
      const v = verifyReceipt(pr, t)
      assert.equal(v.confirmed, pin.expected.confirmed, `${pin.id}: ${v.reason}`)
      if (!pin.expected.confirmed)
        assert.ok(v.reason.startsWith(`${pin.expected.reasonCode}:`), `${pin.id}: ${v.reason}`)
    }
    assert.deepEqual([...sides].sort(), ['fp', 'tp'])
  })

  test('independent review pins: sibling-attestation laundering and case-variant attestations reject', () => {
    const doc = JSON.parse(
      readFileSync(
        new URL('./parity/corpus/r3-05-oob-receipt-mixed-attestation-fp.json', import.meta.url),
        'utf8',
      ),
    ) as {
      side: string
      expected: { confirmed: boolean }
      exchanges: {
        id: string
        method: string
        pathAndQuery: string
        status: number
        body: string
        requestJson: unknown
      }[]
      r305OobReceiptPins: {
        id: string
        side: string
        events: { custodyBoundary: ReceiptOobEvent['custodyBoundary'] | null }[]
        expected: { confirmed: boolean; reasonCode: string }
      }[]
    }
    assert.equal(doc.side, 'fp')
    assert.equal(doc.expected.confirmed, false)
    const ex = doc.exchanges[0]!
    const token = /kovo-canary-[0-9a-f]+/.exec(JSON.stringify(ex.requestJson))![0]
    const sides = new Set<string>()
    for (const pin of doc.r305OobReceiptPins) {
      sides.add(pin.side)
      const ids = pin.events.map((_, i) => `evt-${i}`)
      const t: ReceiptTranscript = {
        entries: [
          {
            exchangeId: ex.id,
            op: 'http',
            seq: 1,
            startedAt: 1_000,
            endedAt: 1_100,
            origin: ORIGIN,
            step: {
              id: ex.id,
              arm: 'probe',
              method: ex.method,
              route: ex.pathAndQuery,
              pathAndQuery: ex.pathAndQuery,
              status: ex.status,
              actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
              requestJson: ex.requestJson as never,
              body: ex.body,
            },
          },
        ],
        oobEvents: pin.events.map((e, i) => ({
          id: ids[i]!,
          token,
          targetOrigin: ORIGIN,
          delivered: true,
          receivedAtMs: 1_050 + i,
          ...(e.custodyBoundary ? { custodyBoundary: e.custodyBoundary } : {}),
        })),
      }
      const pr: ProofReceipt = {
        vulnClass: 'ssrf',
        target: { origin: ORIGIN, method: ex.method, pathAndQuery: ex.pathAndQuery },
        exchangeIds: [ex.id],
        oobEventIds: ids,
        browserTraceIds: [],
        claimedDelta: 'callback delivered',
      }
      const v = verifyReceipt(pr, t)
      assert.equal(v.confirmed, pin.expected.confirmed, `${pin.id}: ${v.reason}`)
      if (!pin.expected.confirmed)
        assert.ok(v.reason.startsWith(`${pin.expected.reasonCode}:`), `${pin.id}: ${v.reason}`)
    }
    assert.deepEqual([...sides].sort(), ['fp', 'tp'])
  })
})

function rpc(server: VerifyRpcServer, op: string, args: Record<string, unknown>): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const payload = JSON.stringify({ op, args })
    const req = httpRequest(
      {
        socketPath: server.socketPath,
        path: '/rpc',
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'content-length': Buffer.byteLength(payload),
          [VERIFY_RPC_HEADER]: server.token,
          [VERIFY_NONCE_HEADER]: server.nonce,
        },
      },
      res => {
        const chunks: Buffer[] = []
        res.on('data', c => chunks.push(Buffer.from(c)))
        res.on('end', () => {
          try {
            const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8')) as {
              ok: boolean
              result?: unknown
              error?: string
            }
            if (parsed.ok) resolve(parsed.result)
            else reject(new Error(parsed.error ?? 'rpc failed'))
          } catch (err) {
            reject(err)
          }
        })
      },
    )
    req.once('error', reject)
    req.end(payload)
  })
}

/** Loopback outbound fetcher: `/fetch-echo` reflects fetched bodies (full-read SSRF), `/fetch-blind` does not. */
async function startFetchTarget() {
  const server = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(Buffer.from(c)))
    req.on('end', async () => {
      let urls: string[] = []
      try {
        const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { urls?: unknown }
        if (Array.isArray(parsed.urls))
          urls = parsed.urls.filter((u): u is string => typeof u === 'string')
      } catch (err) {
        void err
      }
      const bodies: string[] = []
      for (const url of urls) {
        try {
          bodies.push(await (await fetch(url)).text())
        } catch (err) {
          void err
        }
      }
      res
        .writeHead(200, { 'content-type': 'text/plain' })
        .end(req.url === '/fetch-echo' ? bodies.join('\n') : '{"queued":true}')
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const { port } = server.address() as AddressInfo
  return {
    origin: `http://127.0.0.1:${port}`,
    close: () => new Promise<void>(r => server.close(() => r())),
  }
}

describe('prove.oob forwards the K4 tier to the single-hop oob receipt (live VerifyRpcServer)', () => {
  let canary: CanaryBroker
  let target: Awaited<ReturnType<typeof startFetchTarget>>
  let server: VerifyRpcServer
  const runId = `oob-boundary-${randomUUID().slice(0, 8)}`

  before(async () => {
    canary = new CanaryBroker()
    await canary.startLocalListener()
    target = await startFetchTarget()
    const grant: Grant = {
      canRead: o => o === target.origin,
      audit: () => undefined,
      allowLocalLab: true,
      tier: 3,
      isStateChangeApproved: () => true,
    }
    server = new VerifyRpcServer({
      broker: new RequestBroker(),
      grant,
      runId,
      assignmentId: 'assign-oob-boundary',
      targetOrigins: [target.origin],
      canary,
    })
    await server.start()
  })

  after(async () => {
    await server.close()
    await target.close()
    await canary.stop()
    canary.closeOob()
  })

  const proveAndReceipt = async (path: string, urls: string[]) => {
    const proof = (await rpc(server, 'prove.oob', {
      vulnClass: 'ssrf',
      inject: { target: path, method: 'POST', body: { urls } },
      immediateMs: 600,
      timeoutMs: 1_200,
    })) as { ok: boolean; hit: boolean; claim: Record<string, unknown> }
    const factLog = HostFactLog.fromTranscriptStore(server.transcript, {
      hostTranscript: server.buildHostSignedTranscript(),
      runId,
    })
    const built = buildAgentScriptReceipt({
      claims: [proof.claim],
      exchanges: [],
      factLog,
      origin: target.origin,
      title: 'ssrf',
      runId,
    })
    assert.ok(built, 'a delivered callback with a unique carrier builds the receipt')
    return { proof, verdict: server.evaluateSingleHopReceipt(built.factLog, built).singleHop }
  }

  test('full-read SSRF (Tier A readback echoed) confirms through the receipt plane', async () => {
    const { proof, verdict } = await proveAndReceipt('/fetch-echo', [
      '{{canaryUrl}}',
      '{{readbackUrl}}',
    ])
    assert.equal(proof.ok, true)
    assert.equal(verdict?.confirmed, true, verdict?.reason ?? 'no single-hop verdict')
    assert.equal(verdict?.evidence?.boundaryTier, 'response_secret_readback')
  })

  test('blind outbound fetch (by-design webhook shape) never confirms via a raw oob claim', async () => {
    const { proof, verdict } = await proveAndReceipt('/fetch-blind', ['{{canaryUrl}}'])
    assert.equal(proof.hit, true, 'the external callback itself is delivered')
    assert.equal(proof.ok, false)
    assert.equal(verdict?.confirmed, false)
    assert.match(verdict?.reason ?? '', /oob_external_blind_webhook_only/)
  })
})
