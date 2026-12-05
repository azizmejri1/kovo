/**
 * `src/server/surface-engine.ts` is a facade over cohesive `discovery/surface/surface-engine-*.ts`
 * sub-modules: the broker-routed probe runner, SPA catch-all calibration, shared types, the three
 * probe_surface modes (paths / params / methods) and run_safe_templates matcher helpers. This suite
 * locks the facade's runtime surface (re-exports are the sibling bindings) and smoke-checks each
 * probe_surface mode end to end through an in-memory broker, so the split stays behavior-preserving.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { describe, test } from 'node:test'

import type {
  BrokerHttpRequest,
  Grant,
  RequestBroker,
} from '../src/server/boundary/transport/broker.ts'
import * as calibration from '../src/server/discovery/surface/surface-engine-calibration.ts'
import * as modes from '../src/server/discovery/surface/surface-engine-modes.ts'
import * as params from '../src/server/discovery/surface/surface-engine-params.ts'
import * as runner from '../src/server/discovery/surface/surface-engine-runner.ts'
import * as templateMatch from '../src/server/discovery/surface/surface-engine-template-match.ts'
import * as facade from '../src/server/surface-engine.ts'

const FACADE_RUNTIME_EXPORTS = [
  'FORBIDDEN_PROTO_KEYS',
  'analyzeXssReflection',
  'appendCacheBuster',
  'assertSafeParamName',
  'clampMaxRequests',
  'dbErrorDialect',
  'defaultSurfaceMaxRequests',
  'defaultTemplateLimit',
  'escapeXmlAttr',
  'escapeXmlText',
  'hasForbiddenProtoSegment',
  'injectUniversalParam',
  'isForbiddenProtoSegment',
  'maxParamCandidates',
  'maxWorkerPaths',
  'normalizeEphemeralNoise',
  'parseGraphqlIntrospection',
  'parseGraphqlSdl',
  'probeDifferential',
  'probeSurface',
  'redirectHostOf',
  'redirectTargetOf',
  'responseSimilarity',
  'runSafeTemplates',
  'setJsonPath',
  'surfaceMaxConcurrency',
  'surfaceMaxRequestsCeiling',
  'surfaceParamLocations',
  'surfaceProbeTimeoutMs',
  'surfaceWordlists',
  'templateLimitCeiling',
  'toSafeJsonContainer',
]

interface FakeResponse {
  status: number
  body?: string
  mediaType?: string
  headers?: Record<string, string>
}

const ORIGIN = 'https://app.example.test'
const signal = new AbortController().signal
const grant = { tier: 2, canRead: () => true, audit: () => {} } as unknown as Grant

function fakeBroker(respond: (req: BrokerHttpRequest) => FakeResponse): {
  broker: RequestBroker
  sent: BrokerHttpRequest[]
} {
  const sent: BrokerHttpRequest[] = []
  const broker = {
    async executeHttp(req: BrokerHttpRequest) {
      sent.push(req)
      const r = respond(req)
      const body = r.body ?? ''
      return {
        status: r.status,
        body,
        bodyPreview: body,
        bodyBytes: Buffer.byteLength(body),
        bodySha256: createHash('sha256').update(body).digest('hex'),
        mediaType: r.mediaType ?? 'text/html',
        respHeaders: r.headers ?? {},
      }
    },
  } as unknown as RequestBroker
  return { broker, sent }
}

describe('surface-engine module split', () => {
  test('facade exposes exactly the pre-split runtime surface, bound to the sibling modules', () => {
    assert.deepEqual(Object.keys(facade).sort(), [...FACADE_RUNTIME_EXPORTS].sort())
    assert.strictEqual(facade.maxWorkerPaths, modes.maxWorkerPaths)
    assert.strictEqual(facade.maxParamCandidates, params.maxParamCandidates)
    assert.strictEqual(facade.surfaceMaxConcurrency, runner.surfaceMaxConcurrency)
    assert.strictEqual(facade.surfaceProbeTimeoutMs, runner.surfaceProbeTimeoutMs)
    assert.deepEqual(
      [facade.maxWorkerPaths, facade.maxParamCandidates, facade.surfaceMaxConcurrency],
      [500, 500, 2],
    )
    assert.equal(facade.surfaceProbeTimeoutMs, 10_000)
    assert.equal(runner.clampProbeTimeoutMs(undefined), 10_000)
    assert.equal(runner.clampProbeTimeoutMs(60_000), 30_000)
    assert.equal(calibration.classify(403), 'protected')
    assert.equal(templateMatch.substitute('/x/{{rand}}', { rand: 'a b' }, true), '/x/a%20b')
  })

  test('paths mode suppresses calibrated catch-all + 404s and reports distinct routes', async () => {
    const { broker, sent } = fakeBroker(req =>
      req.pathAndQuery === '/hidden-console'
        ? { status: 200, body: 'console page' }
        : { status: 404, body: 'not here' },
    )
    const res = await facade.probeSurface(
      { origin: ORIGIN, mode: 'paths', paths: ['/hidden-console'], wordlists: ['well-known'] },
      broker,
      grant,
      signal,
    )
    assert.equal(res.calibration?.ok, true)
    assert.equal(res.baselineSignature, res.calibration?.signature)
    assert.ok(res.candidates > 1)
    assert.equal(res.suppressedAsBaseline + res.suppressedNotFound, res.candidates - 1)
    assert.deepEqual(
      res.anomalies.map(a => [a.kind, a.path, a.classification]),
      [['path', '/hidden-console', 'exists']],
    )
    assert.equal(res.requestsSent, sent.length)
    assert.equal(res.stoppedReason, null)
  })

  test('params mode skips the site root and bisects a reflected JSON field', async () => {
    const root = await facade.probeSurface(
      { origin: ORIGIN, mode: 'params', basePath: '/' },
      fakeBroker(() => ({ status: 200 })).broker,
      grant,
      signal,
    )
    assert.equal(root.requestsSent, 0)
    assert.deepEqual(root.notes, ['Skipped parameter probing of the baseline site root.'])

    const { broker, sent } = fakeBroker(req => {
      const body =
        typeof req.body === 'string' ? (JSON.parse(req.body) as Record<string, string>) : {}
      return {
        status: 200,
        mediaType: 'application/json',
        body: body.debug ? `{"echo":"${body.debug}"}` : '{"ok":true}',
      }
    })
    const res = await facade.probeSurface(
      {
        origin: ORIGIN,
        mode: 'params',
        basePath: '/api/items',
        paramLocation: 'json',
        params: ['debug', 'page'],
      },
      broker,
      grant,
      signal,
    )
    assert.equal(res.candidates, 2)
    assert.ok(
      sent.every(r => r.method === 'POST' && r.headers?.['Content-Type'] === 'application/json'),
    )
    assert.match(res.baselineSignature, /^200:/)
    assert.deepEqual(res.anomalies.map(a => [a.param, a.classification]).sort(), [
      ['debug', 'param_effect'],
      ['debug', 'reflected_param'],
      ['debug', 'reflected_param'],
    ])
  })

  test('methods mode flags unsafe Allow headers and denies when no endpoint is given', async () => {
    const empty = await facade.probeSurface(
      { origin: ORIGIN, mode: 'methods' },
      fakeBroker(() => ({ status: 200 })).broker,
      grant,
      signal,
    )
    assert.equal(empty.stoppedReason, 'denied')
    assert.deepEqual(empty.notes, ['methods mode requires basePath or paths.'])

    const { broker } = fakeBroker(req =>
      req.method === 'OPTIONS'
        ? { status: 204, headers: { allow: 'GET, PUT' } }
        : { status: 200, body: 'item' },
    )
    const res = await facade.probeSurface(
      { origin: ORIGIN, mode: 'methods', basePath: '/api/items' },
      broker,
      grant,
      signal,
    )
    assert.equal(res.candidates, 3)
    assert.deepEqual(
      res.anomalies.map(a => [a.method, a.classification]),
      [['OPTIONS', 'allow_header']],
    )
  })
})
