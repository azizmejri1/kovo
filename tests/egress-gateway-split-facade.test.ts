/**
 * `boundary/egress/gateway.ts` facade contract after the sub-module split: the public runtime
 * surface is unchanged, and every transport still reaches the facade-pinned primitives (raw
 * dialers, kill-switch resolver, loopback policy + CONNECT port resolvers) through the host port.
 */
import assert from 'node:assert/strict'
import { createServer as createHttpServer, request as httpRequest } from 'node:http'
import type { IncomingMessage, Server } from 'node:http'
import { createServer as createHttp2Server } from 'node:http2'
import type { Http2Server } from 'node:http2'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'
import * as gateway from '../src/server/boundary/egress/gateway.ts'
import * as egressIndex from '../src/server/boundary/egress/index.ts'
import { killSwitchAwareEgressError } from '../src/server/boundary/egress/gateway-headers.ts'
import { GlobalKillSwitch, KillSwitchTrippedError } from '../src/server/kill-switch.ts'

const FACADE_RUNTIME_EXPORTS = [
  'EgressDeniedError',
  'EgressGateway',
  'classifyAddress',
  'classifyDetailedAddress',
  'cloneNullProtoHeaders',
  'createLoopbackProxy',
  'createPinnedLookup',
  'defaultResolveHost',
  'egressFetch',
  'egressFetchStream',
  'egressHttp2',
  'egressRawHttp1',
  'isLoopbackLiteral',
  'isMetadataOrLinkLocalAddress',
  'isPublicIpAddress',
  'isReservedProtoHeaderKey',
  'parseRawHeadersNullProto',
  'resolveAndValidateHost',
  'responseHeadersFromRawHeaders',
  'socketEgressIp',
  'warnIfEnvProxyEnabled',
]

function trippedKillSwitch(): GlobalKillSwitch {
  const ks = new GlobalKillSwitch()
  ks.trip({ reason: 'facade split contract' })
  return ks
}

function listen<T extends Server | Http2Server>(server: T): Promise<string> {
  return new Promise(resolve => {
    server.listen(0, '127.0.0.1', () =>
      resolve(`http://127.0.0.1:${(server.address() as AddressInfo).port}`),
    )
  })
}

function readAll(res: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = []
    res.on('data', (c: Buffer) => chunks.push(c))
    res.once('end', () => resolve(Buffer.concat(chunks).toString('utf8')))
    res.once('error', reject)
  })
}

describe('egress gateway facade surface', () => {
  test('runtime exports are exactly the pre-split public surface', () => {
    assert.deepEqual(Object.keys(gateway).sort(), FACADE_RUNTIME_EXPORTS)
  })

  test('EgressGateway namespace and boundary index re-export the facade functions by identity', () => {
    assert.equal(gateway.EgressGateway.egressFetch, gateway.egressFetch)
    assert.equal(gateway.EgressGateway.egressFetchStream, gateway.egressFetchStream)
    assert.equal(gateway.EgressGateway.egressRawHttp1, gateway.egressRawHttp1)
    assert.equal(gateway.EgressGateway.egressHttp2, gateway.egressHttp2)
    assert.equal(gateway.EgressGateway.createLoopbackProxy, gateway.createLoopbackProxy)
    assert.equal(gateway.EgressGateway.resolveAndValidateHost, gateway.resolveAndValidateHost)
    for (const name of FACADE_RUNTIME_EXPORTS) {
      assert.equal(
        (egressIndex as Record<string, unknown>)[name],
        (gateway as Record<string, unknown>)[name],
        name,
      )
    }
  })
})

describe('egress gateway transports through the facade host', () => {
  let httpServer: Server
  let h2Server: Http2Server
  let httpOrigin = ''
  let h2Origin = ''

  before(async () => {
    httpServer = createHttpServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'text/plain' })
      res.end('pinned-ok')
    })
    h2Server = createHttp2Server((_req, res) => {
      res.writeHead(200, { 'content-type': 'text/plain' })
      res.end('h2-ok')
    })
    httpOrigin = await listen(httpServer)
    h2Origin = await listen(h2Server)
  })

  after(async () => {
    await new Promise<void>(resolve => httpServer.close(() => resolve()))
    await new Promise<void>(resolve => h2Server.close(() => resolve()))
  })

  test('HTTP/1.1, streaming, raw, and HTTP/2 dialers reach a local-lab origin', async () => {
    const fetched = await gateway.egressFetch(`${httpOrigin}/a`, {}, { allowLocalLab: true })
    assert.equal(await fetched.text(), 'pinned-ok')
    const streamed = await gateway.egressFetchStream(`${httpOrigin}/b`, {}, { allowLocalLab: true })
    assert.equal(await streamed.text(), 'pinned-ok')
    const raw = await gateway.egressRawHttp1(
      new URL(`${httpOrigin}/c`),
      { address: '127.0.0.1', family: 4 },
      { readBody: true },
    )
    assert.equal(raw.status, 200)
    assert.equal(raw.body, 'pinned-ok')
    const h2 = await gateway.egressHttp2(`${h2Origin}/d`, {}, { allowLocalLab: true })
    assert.equal(h2.status, 200)
    assert.equal(h2.body, 'h2-ok')
  })

  test('a caller-supplied tripped kill switch halts every dialer before dialing', async () => {
    const policy = { allowLocalLab: true, killSwitch: trippedKillSwitch() }
    await assert.rejects(gateway.egressFetch(`${httpOrigin}/a`, {}, policy), KillSwitchTrippedError)
    await assert.rejects(
      gateway.egressFetchStream(`${httpOrigin}/b`, {}, policy),
      KillSwitchTrippedError,
    )
    await assert.rejects(gateway.egressHttp2(`${h2Origin}/d`, {}, policy), KillSwitchTrippedError)
    await assert.rejects(
      gateway.egressRawHttp1(
        new URL(`${httpOrigin}/c`),
        { address: '127.0.0.1' },
        { killSwitch: policy.killSwitch },
      ),
      KillSwitchTrippedError,
    )
  })

  test('raw HTTP/1 dialer still refuses cloud-metadata pinned addresses', async () => {
    await assert.rejects(
      gateway.egressRawHttp1(new URL('http://metadata.test/'), { address: '169.254.169.254' }),
      (err: unknown) => err instanceof gateway.EgressDeniedError && err.code === 'metadata_blocked',
    )
  })

  test('loopback proxy authenticates, forwards, and applies the facade CONNECT port policy', async () => {
    const proxy = await gateway.createLoopbackProxy({ allowLocalLab: true })
    try {
      const forward = (auth: string | null): Promise<{ status: number; body: string }> =>
        new Promise((resolve, reject) => {
          const req = httpRequest(
            {
              host: proxy.host,
              port: proxy.port,
              path: `${httpOrigin}/proxied`,
              headers: auth ? { 'proxy-authorization': auth } : {},
            },
            res =>
              readAll(res).then(body => resolve({ status: res.statusCode ?? 0, body }), reject),
          )
          req.once('error', reject)
          req.end()
        })
      assert.equal((await forward(null)).status, 407)
      assert.deepEqual(await forward(proxy.authorizationHeader), { status: 200, body: 'pinned-ok' })

      const ctx = proxy.registerContextPolicy({ allowLocalLab: false })
      const connect = (auth: string): Promise<{ status: number; code: string | undefined }> =>
        new Promise((resolve, reject) => {
          const req = httpRequest({
            host: proxy.host,
            port: proxy.port,
            method: 'CONNECT',
            path: 'blocked-port.test:8443',
            headers: { 'proxy-authorization': auth },
          })
          req.once('connect', (res, socket) => {
            socket.destroy()
            const denied = res.headers['x-kovo-egress-denied']
            resolve({
              status: res.statusCode ?? 0,
              code: typeof denied === 'string' ? denied : undefined,
            })
          })
          req.once('error', reject)
          req.end()
        })
      assert.deepEqual(await connect(ctx.authorizationHeader), {
        status: 403,
        code: 'proxy_connect_denied',
      })

      ctx.updatePolicy({ killSwitch: trippedKillSwitch() })
      assert.deepEqual(await connect(ctx.authorizationHeader), {
        status: 403,
        code: 'kill_switch_active',
      })
    } finally {
      await proxy.close()
    }
  })
})

describe('killSwitchAwareEgressError', () => {
  test('prefers the kill-switch trip over the transport error it caused', () => {
    const ks = new GlobalKillSwitch()
    const transportErr = new Error('socket hang up')
    const controller = new AbortController()
    assert.equal(
      killSwitchAwareEgressError(ks, null, controller.signal, transportErr),
      transportErr,
    )

    const trip = new KillSwitchTrippedError(ks.status(null))
    controller.abort(trip)
    assert.equal(killSwitchAwareEgressError(ks, null, controller.signal, transportErr), trip)

    ks.trip({ reason: 'tripped mid-request' })
    assert.throws(
      () => killSwitchAwareEgressError(ks, null, new AbortController().signal, transportErr),
      KillSwitchTrippedError,
    )
  })
})
