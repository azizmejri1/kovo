/**
 * `prove.oob` object-form injection ergonomics: a structured (object/array) `inject.body` (or `inject.json`) keeps
 * its shape so the shared normalizer serializes it and the host-recorded injection request carries
 * `content-type: application/json` (the caller's own content type wins), `{{canary*}}` placeholders render inside
 * nested string leaves, explicit string bodies stay byte-identical, and a target that never fetches the canary still
 * rejects fail-closed (`oob_callback_hit` missing). The importer is a blind fetcher (no readback, no internal reach), so
 * every callback it makes is vetoed by the oob-custody kernel as `oob_external_blind_webhook_only` (C27 W2).
 *
 * Harness: real `VerifyRpcServer` + `CanaryBroker` local listener + a loopback target whose JSON routes answer 415
 * unless the request is JSON and whose form route only parses urlencoded bodies.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer, request as httpRequest } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'

import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
// Composition: storage registers the canary broker's OOB relay module port when it loads.
import '../src/server/storage/oob-relay.ts'
import {
  VERIFY_NONCE_HEADER,
  VERIFY_RPC_HEADER,
  VerifyRpcServer,
} from '../src/server/verify/rpc/verify-rpc.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

interface RpcResponse {
  ok: boolean
  result?: unknown
  error?: string
}

interface OobProof {
  ok: boolean
  confirmed: boolean
  hit: boolean
  missingEvidence: string[]
  url: string
  dnsHost: string
  exchanges: { injection: string | null }
}

interface Received {
  path: string
  contentType: string
  body: string
  fetched: string | null
}

function rpc(
  server: VerifyRpcServer,
  op: string,
  args: Record<string, unknown>,
): Promise<RpcResponse> {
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
        res.on('data', chunk => chunks.push(Buffer.from(chunk)))
        res.on('end', () => {
          try {
            resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')) as RpcResponse)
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

function makeGrant(allowedOrigins: readonly string[]): Grant {
  const allowed = new Set(allowedOrigins)
  return {
    canRead: origin => allowed.has(origin),
    audit: () => undefined,
    allowLocalLab: true,
    // POST injections need Tier 3 (approval-gated state validation) on the loopback lab target.
    tier: 3,
    isStateChangeApproved: () => true,
  }
}

/** Loopback "URL import" target: JSON routes require a JSON content type; the form route only reads urlencoded. */
async function startImportTarget(): Promise<{
  origin: string
  received: Received[]
  close: () => Promise<void>
}> {
  const received: Received[] = []
  const server = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', chunk => chunks.push(Buffer.from(chunk)))
    req.on('end', async () => {
      const body = Buffer.concat(chunks).toString('utf8')
      const contentType = String(req.headers['content-type'] ?? '')
      const path = req.url ?? '/'
      const entry: Received = { path, contentType, body, fetched: null }
      received.push(entry)
      let target: string | undefined
      if (path.startsWith('/import-json') || path.startsWith('/noop-json')) {
        if (!/^application\/(?:[\w.+-]*\+)?json\b/i.test(contentType)) {
          res.writeHead(415).end()
          return
        }
        let parsed: Record<string, unknown>
        try {
          parsed = JSON.parse(body) as Record<string, unknown>
        } catch {
          res.writeHead(400).end()
          return
        }
        const nested = parsed.config as Record<string, unknown> | undefined
        const fromBody = typeof parsed.url === 'string' ? parsed.url : nested?.endpoint
        if (path.startsWith('/import-json') && typeof fromBody === 'string') target = fromBody
      } else if (path.startsWith('/import-form')) {
        if (!/^application\/x-www-form-urlencoded\b/i.test(contentType)) {
          res.writeHead(415).end()
          return
        }
        target = new URLSearchParams(body).get('url') ?? undefined
      }
      if (target) {
        entry.fetched = target
        try {
          await fetch(target)
        } catch {
          // A failed fetch simply yields no callback.
        }
      }
      res.writeHead(200, { 'content-type': 'application/json' }).end('{"imported":true}')
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const { port } = server.address() as AddressInfo
  return {
    origin: `http://127.0.0.1:${port}`,
    received,
    close: () => new Promise<void>(resolve => server.close(() => resolve())),
  }
}

describe('prove.oob object-form injection ergonomics', () => {
  let canary: CanaryBroker
  let target: Awaited<ReturnType<typeof startImportTarget>>
  let server: VerifyRpcServer

  before(async () => {
    canary = new CanaryBroker()
    await canary.startLocalListener()
    target = await startImportTarget()
    server = new VerifyRpcServer({
      broker: new RequestBroker(),
      grant: makeGrant([target.origin]),
      runId: `prove-oob-ergo-${randomUUID().slice(0, 8)}`,
      assignmentId: 'assign-oob-ergo',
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

  const proveOob = async (inject: Record<string, unknown>, timeoutMs = 2_000) => {
    const res = await rpc(server, 'prove.oob', { inject, immediateMs: 1_000, timeoutMs })
    assert.equal(res.ok, true, res.error ?? 'prove.oob rpc failed')
    return res.result as OobProof
  }
  /** The blind importer calls back, but a callback alone never confirms (kernel blind-webhook veto). */
  const assertBlindWebhookVeto = (proof: OobProof): void => {
    assert.equal(proof.hit, true, 'the importer fetched the canary')
    assert.equal(proof.ok, false)
    assert.deepEqual(proof.missingEvidence, [
      'kernel_custody:oob_custody:oob_external_blind_webhook_only',
    ])
  }
  const lastReceived = (path: string): Received => {
    const hit = target.received.filter(r => r.path === path).at(-1)
    assert.ok(hit, `target received a request on ${path}`)
    return hit
  }
  const recordedContentType = (exchangeId: string | null): string | undefined => {
    assert.ok(exchangeId, 'the injection exchange is recorded')
    const rec = server.transcript.get(exchangeId) as
      | { request?: { headers?: Record<string, string> } }
      | undefined
    const headers = rec?.request?.headers ?? {}
    return Object.entries(headers).find(([k]) => k.toLowerCase() === 'content-type')?.[1]
  }

  test('object body {url: "{{canaryUrl}}"} is sent as JSON and calls back (blind webhook vetoed)', async () => {
    const proof = await proveOob({
      target: '/import-json',
      method: 'POST',
      body: { url: '{{canaryUrl}}', retries: 2, dryRun: false, tags: ['a', null] },
    })
    assertBlindWebhookVeto(proof)
    assert.equal(proof.confirmed, false)
    const wire = lastReceived('/import-json')
    assert.match(wire.contentType, /^application\/json/)
    // Non-string primitives are untouched; only string leaves render.
    assert.deepEqual(JSON.parse(wire.body), {
      url: proof.url,
      retries: 2,
      dryRun: false,
      tags: ['a', null],
    })
    assert.match(recordedContentType(proof.exchanges.injection) ?? '', /^application\/json/)
  })

  test('nested object body renders placeholders in deep string leaves and calls back', async () => {
    const proof = await proveOob({
      target: '/import-json',
      body: { config: { endpoint: '{{canaryUrl}}', label: 'host={{canaryHost}}' } },
    })
    assertBlindWebhookVeto(proof)
    const parsed = JSON.parse(lastReceived('/import-json').body) as {
      config: { endpoint: string; label: string }
    }
    assert.equal(parsed.config.endpoint, proof.url)
    assert.equal(parsed.config.label, `host=${proof.dnsHost}`)
    assert.ok(!lastReceived('/import-json').body.includes('{{'), 'no unrendered placeholder')
  })

  test('inject.json alias and an explicit JSON-family content type are honored', async () => {
    const proof = await proveOob({
      target: '/import-json',
      headers: { 'Content-Type': 'application/merge-patch+json' },
      json: { url: '{{canaryUrl}}' },
    })
    assertBlindWebhookVeto(proof)
    const wire = lastReceived('/import-json')
    assert.equal(wire.contentType, 'application/merge-patch+json', 'caller content-type wins')
    assert.deepEqual(JSON.parse(wire.body), { url: proof.url })
  })

  test('string body with an explicit urlencoded header stays byte-identical (regression)', async () => {
    const tpl = 'name=probe&url={{canaryUrl}}&note=a%20b+c'
    const proof = await proveOob({
      target: '/import-form',
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: tpl,
    })
    assertBlindWebhookVeto(proof)
    const wire = lastReceived('/import-form')
    assert.equal(wire.contentType, 'application/x-www-form-urlencoded')
    assert.equal(wire.body, tpl.split('{{canaryUrl}}').join(proof.url))
  })

  test('object body against a target that never fetches rejects fail-closed (0 FP)', async () => {
    const before = target.received.length
    const proof = await proveOob({ target: '/noop-json', body: { url: '{{canaryUrl}}' } }, 600)
    assert.equal(
      target.received.length,
      before + 2,
      'the host inert-carrier twin and the injection reached the target',
    )
    assert.match(lastReceived('/noop-json').contentType, /^application\/json/)
    assert.equal(lastReceived('/noop-json').fetched, null)
    assert.equal(proof.ok, false)
    assert.equal(proof.confirmed, false)
    assert.equal(proof.hit, false)
    assert.ok(proof.missingEvidence.includes('oob_callback_hit'), proof.missingEvidence.join(','))
  })
})
