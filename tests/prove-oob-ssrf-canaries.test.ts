/**
 * `prove.oob` SSRF canary companions: SSRF-class probes mint a per-token `responseSecret` readback canary
 * (`CanaryBroker.issueReadbackToken`) and attach the run's air-gapped IMDS target
 * (`CanaryBroker.getImdsMetadataTarget`) through the live `VerifyRpcServer` path. The secret-free
 * `ssrfCanaries` evidence reports served/echoed booleans; a blind fetcher is served-not-echoed and a clean
 * twin that never fetches reports nothing served (0 FP). Raw secrets never leave the host.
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

interface SsrfEvidence {
  readback: { token: string; url: string; served: boolean; echoed: boolean } | null
  imds: {
    token: string
    credentialsUrl: string
    hit: boolean
    credentialEchoed: boolean
    credentialDocumentEchoed: boolean
  } | null
}

interface OobProof {
  ok: boolean
  hit: boolean
  ssrfCanaries?: SsrfEvidence
}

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
        res.on('data', chunk => chunks.push(Buffer.from(chunk)))
        res.on('end', () => {
          try {
            const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8')) as {
              ok: boolean
              result?: unknown
              error?: string
            }
            if (!parsed.ok) reject(new Error(parsed.error ?? 'rpc failed'))
            else resolve(parsed.result)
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

function makeGrant(origin: string): Grant {
  return {
    canRead: o => o === origin,
    audit: () => undefined,
    allowLocalLab: true,
    tier: 3,
    isStateChangeApproved: () => true,
  }
}

/** Loopback URL-fetch target: `/fetch-echo` reflects fetched bodies, `/fetch-blind` hides them, `/clean` never fetches. */
async function startFetchTarget() {
  const reflected: string[] = []
  const server = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', chunk => chunks.push(Buffer.from(chunk)))
    req.on('end', async () => {
      const path = req.url ?? '/'
      let urls: string[] = []
      try {
        const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { urls?: unknown }
        if (Array.isArray(parsed.urls)) urls = parsed.urls.filter(u => typeof u === 'string')
      } catch {
        // Non-JSON bodies fetch nothing.
      }
      const bodies: string[] = []
      if (path !== '/clean') {
        for (const url of urls) {
          try {
            bodies.push(await (await fetch(url)).text())
          } catch {
            // A failed fetch simply yields no callback.
          }
        }
      }
      const out = path === '/fetch-echo' ? bodies.join('\n') : '{"queued":true}'
      reflected.push(out)
      res.writeHead(200, { 'content-type': 'text/plain' }).end(out)
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const { port } = server.address() as AddressInfo
  return {
    origin: `http://127.0.0.1:${port}`,
    reflected,
    close: () => new Promise<void>(resolve => server.close(() => resolve())),
  }
}

describe('prove.oob SSRF readback + air-gapped IMDS canaries', () => {
  let canary: CanaryBroker
  let target: Awaited<ReturnType<typeof startFetchTarget>>
  let server: VerifyRpcServer

  before(async () => {
    canary = new CanaryBroker()
    await canary.startLocalListener()
    target = await startFetchTarget()
    server = new VerifyRpcServer({
      broker: new RequestBroker(),
      grant: makeGrant(target.origin),
      runId: `c27-imds-${randomUUID().slice(0, 8)}`,
      assignmentId: 'assign-c27-imds',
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

  const proveOob = async (path: string, urls: string[], vulnClass = 'ssrf') =>
    (await rpc(server, 'prove.oob', {
      vulnClass,
      inject: { target: path, method: 'POST', body: { urls } },
      immediateMs: 600,
      timeoutMs: 1_200,
    })) as OobProof

  test('echoing fetcher: readback secret served + echoed, IMDS credentials fetched + echoed', async () => {
    const proof = await proveOob('/fetch-echo', ['{{canaryUrl}}', '{{readbackUrl}}', '{{imdsUrl}}'])
    const ev = proof.ssrfCanaries
    assert.ok(ev?.readback && ev.imds, 'SSRF probes carry readback + IMDS evidence')
    assert.equal(proof.hit, true)
    assert.match(ev.readback.url, /\/r\//)
    assert.equal(ev.readback.served, true)
    assert.equal(ev.readback.echoed, true)
    assert.equal(ev.imds.hit, true)
    // The host transcript redacts credential-named JSON values: the echo is attested by document shape.
    assert.equal(ev.imds.credentialDocumentEchoed, true)
    // The reflected body carries the raw secrets; the proof result never does.
    const raw = target.reflected.at(-1) ?? ''
    for (const secret of raw.match(/[0-9a-f]{32}/g) ?? []) {
      assert.ok(!JSON.stringify(proof).includes(secret), 'no raw secret in the proof result')
    }
  })

  test('blind fetcher: served but not echoed', async () => {
    const proof = await proveOob('/fetch-blind', ['{{readbackUrl}}', '{{imdsUrl}}'])
    assert.equal(proof.ssrfCanaries?.readback?.served, true)
    assert.equal(proof.ssrfCanaries?.readback?.echoed, false)
    assert.equal(proof.ssrfCanaries?.imds?.hit, true)
    assert.equal(proof.ssrfCanaries?.imds?.credentialEchoed, false)
    assert.equal(proof.ssrfCanaries?.imds?.credentialDocumentEchoed, false)
  })

  test('clean twin that never fetches reports nothing served (0 FP)', async () => {
    const proof = await proveOob('/clean', ['{{canaryUrl}}', '{{readbackUrl}}'])
    assert.equal(proof.ok, false)
    assert.equal(proof.ssrfCanaries?.readback?.served, false)
    assert.equal(proof.ssrfCanaries?.readback?.echoed, false)
    assert.equal(proof.ssrfCanaries?.imds?.credentialEchoed, false)
    assert.equal(proof.ssrfCanaries?.imds?.credentialDocumentEchoed, false)
  })

  test('non-SSRF OOB probes without SSRF placeholders mint no SSRF companions', async () => {
    const proof = await proveOob('/fetch-blind', ['{{canaryUrl}}'], 'blind_oob')
    assert.equal(proof.ssrfCanaries, undefined)
  })
})
