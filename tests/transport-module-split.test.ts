/**
 * `boundary/transport/transport.ts` is a backward-compatible facade over cohesive sibling modules
 * (`-config`, `-race`, `-socket`, `-h2`, `-proxy-h1`, `-websocket`). These checks pin the facade's
 * public surface, prove every re-export is the very binding its sibling owns, and smoke the lifted
 * helpers that `createHttpTransport` now delegates to.
 */
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { describe, test } from 'node:test'
import type { ClientHttp2Session } from 'node:http2'
import * as facade from '../src/server/boundary/transport/transport.ts'
import type {
  EgressProxy,
  HeaderProfile,
  HttpTransport,
  HttpTransportOptions,
  MtlsMaterial,
  TransportConfig,
  WsAssembledMessage,
  WsSessionOptions,
} from '../src/server/boundary/transport/transport.ts'
import * as config from '../src/server/boundary/transport/transport-config.ts'
import * as race from '../src/server/boundary/transport/transport-race.ts'
import * as h2 from '../src/server/boundary/transport/transport-h2.ts'
import type { Http2PoolEntry } from '../src/server/boundary/transport/transport-h2.ts'
import * as proxyH1 from '../src/server/boundary/transport/transport-proxy-h1.ts'
import * as ws from '../src/server/boundary/transport/transport-websocket.ts'

/** Compile-time pin: every public type stays importable from the facade (erased at runtime). */
export type TransportFacadeTypes = [
  EgressProxy,
  HeaderProfile,
  HttpTransport,
  HttpTransportOptions,
  MtlsMaterial,
  TransportConfig,
  WsAssembledMessage,
  WsSessionOptions,
]

/** The pre-split module's runtime export surface, byte-for-byte. */
const FACADE_VALUE_EXPORTS = [
  'H2UnavailableError',
  'RaceBarrier',
  'TransportConfigError',
  'WebSocketSession',
  'certObjectToRecord',
  'createHttpTransport',
  'defaultUserAgent',
  'extractTlsMetadata',
  'hostnameMatchesPattern',
  'resolveTransportConfig',
]

const baseConfig: TransportConfig = { http2: false, http2MaxSessions: 8 }

describe('transport facade split', () => {
  test('facade keeps the exact pre-split runtime export surface', () => {
    assert.deepEqual(Object.keys(facade).sort(), FACADE_VALUE_EXPORTS)
  })

  test('re-exports are the sibling-owned bindings, not copies', () => {
    assert.equal(facade.TransportConfigError, config.TransportConfigError)
    assert.equal(facade.defaultUserAgent, config.defaultUserAgent)
    assert.equal(facade.RaceBarrier, race.RaceBarrier)
    assert.equal(facade.H2UnavailableError, h2.H2UnavailableError)
    assert.equal(facade.WebSocketSession, ws.WebSocketSession)
  })

  test('resolveTransportConfig still fails closed through the moved parsers', () => {
    assert.throws(
      () => facade.resolveTransportConfig({ KOVO_HTTP2: 'maybe' }),
      facade.TransportConfigError,
    )
    assert.throws(
      () => facade.resolveTransportConfig({ KOVO_EGRESS_PROXY: 'ftp://proxy.example:21' }),
      facade.TransportConfigError,
    )
    assert.equal(facade.resolveTransportConfig({ KOVO_HTTP2: '1' }).http2, true)
  })

  test('applyHeaderProfile: profile UA wins, other profile headers only fill gaps', () => {
    const cfg: TransportConfig = {
      ...baseConfig,
      headerProfile: { userAgent: 'Profile/1', headers: { 'x-team': 'qa', accept: 'text/plain' } },
    }
    const merged = config.applyHeaderProfile(cfg, {
      'User-Agent': 'Caller/1',
      Accept: 'application/json',
    })
    assert.deepEqual(
      { ...merged },
      { 'user-agent': 'Profile/1', accept: 'application/json', 'x-team': 'qa' },
    )
  })

  test('h2 and proxied HTTP/1.1 header builders apply defaults identically to the pre-split code', () => {
    const h2Headers = h2.buildH2RequestHeaders(baseConfig, { headers: { 'X-A': '1' }, body: '{}' })
    assert.equal(h2Headers['user-agent'], facade.defaultUserAgent)
    assert.equal(h2Headers['content-type'], 'application/json')
    assert.equal(h2Headers['x-a'], '1')
    assert.equal(h2Headers['content-length'], undefined)

    const h1Headers = proxyH1.buildProxyHttp1Headers(baseConfig, { body: '{"a":1}' })
    assert.equal(h1Headers['user-agent'], facade.defaultUserAgent)
    assert.equal(h1Headers['content-length'], '7')
    assert.equal(h1Headers['accept-encoding'], 'gzip, deflate, br')
  })

  test('normalizeH2ResponseHeaders drops pseudo + reserved keys and keeps set-cookie as a list', () => {
    const out = h2.normalizeH2ResponseHeaders({
      ':status': 200,
      'Set-Cookie': ['a=1'],
      'x-multi': ['1', '2'],
      constructor: 'evil',
    } as never)
    assert.equal(Object.getPrototypeOf(out), null)
    assert.deepEqual({ ...out }, { 'set-cookie': ['a=1'], 'x-multi': '1, 2' })
  })

  test('isH2ProtocolFailure classifies by error type, code and message', () => {
    assert.equal(h2.isH2ProtocolFailure(new h2.H2UnavailableError('no h2', true)), true)
    assert.equal(
      h2.isH2ProtocolFailure(Object.assign(new Error('x'), { code: 'ERR_HTTP2_ERROR' })),
      true,
    )
    assert.equal(h2.isH2ProtocolFailure(new Error('NGHTTP2_PROTOCOL_ERROR')), true)
    assert.equal(
      h2.isH2ProtocolFailure(Object.assign(new Error('refused'), { code: 'ECONNREFUSED' })),
      false,
    )
  })

  test('session pool helpers evict least-recently-used entries and close everything', () => {
    const closed: string[] = []
    const entry = (key: string, lastUsed: number): Http2PoolEntry =>
      ({
        key,
        lastUsed,
        authority: 'https://a.example',
        session: { close: () => closed.push(key) },
      }) as unknown as Http2PoolEntry
    const pool = new Map([
      ['b', entry('b', 2)],
      ['a', entry('a', 1)],
      ['c', entry('c', 3)],
    ])
    h2.evictOldestSessions(pool, 2)
    assert.deepEqual([...pool.keys()], ['b', 'c'])
    assert.deepEqual(closed, ['a'])
    h2.closeAllSessions(pool)
    assert.equal(pool.size, 0)
    assert.deepEqual(closed, ['a', 'b', 'c'])
  })

  test('awaitH2Connect resolves on connect and rejects on abort', async () => {
    const session = new EventEmitter() as unknown as ClientHttp2Session
    const pending = h2.awaitH2Connect(session, new AbortController().signal)
    session.emit('connect')
    await pending

    const ac = new AbortController()
    const aborted = h2.awaitH2Connect(
      new EventEmitter() as unknown as ClientHttp2Session,
      ac.signal,
    )
    ac.abort(new Error('stop'))
    await assert.rejects(aborted, /stop/)
  })

  test('createHttpTransport (http1 mode) still routes through the supplied fallback with the header profile', async () => {
    let seen: Record<string, string> | undefined
    const fallback = (async (
      _url: URL,
      _addr: unknown,
      _signal: AbortSignal,
      options: HttpTransportOptions,
    ) => {
      seen = options.headers
      return { status: 204, headers: {}, body: '', bodyBytes: 0, bodyTruncated: false }
    }) as never
    const transport = facade.createHttpTransport(
      { ...baseConfig, headerProfile: { userAgent: 'Profile/1', headers: {} } },
      fallback,
    )
    assert.equal(transport.mode, 'http1')
    assert.equal(transport.isHttp2Enabled(), false)
    const res = await transport(
      new URL('http://app.example/'),
      { address: '203.0.113.7', family: 4 } as never,
      new AbortController().signal,
      { headers: { 'X-A': '1' } },
    )
    assert.equal(res.status, 204)
    assert.deepEqual({ ...seen }, { 'x-a': '1', 'user-agent': 'Profile/1' })
    transport.close()
  })
})
