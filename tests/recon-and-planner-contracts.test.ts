/**
 * Recon, differential-probe, and deterministic-planner selection contract suite.
 *
 * Consolidates former per-ticket v5/v7 files (noise-tolerant differential signals, anomaly shapes,
 * blind timing separation under jitter, held-out floor engine defects, bounded GraphQL fixture parsing,
 * injection target selection quota). Each former file lives in its own `describe` block with its original
 * cases and assertions unchanged.
 */

import assert from 'node:assert/strict'
import { createHmac, randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { createServer } from 'node:http'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, test } from 'node:test'
import {
  executeGraph,
  GraphQueryParseError,
  MAX_GRAPH_QUERY_DEPTH,
  MAX_GRAPH_QUERY_STEPS,
} from '../benchmarks/realistic-bench/apps/opsportal/src/context.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerExchangeResult, Grant } from '../src/server/boundary/transport/broker.ts'
import {
  buildIdentityProfiles,
  enumerateHypotheses,
  IDENTITY_ASSUMPTION_ROUTE_RE,
  isIdentityAssignmentField,
  pathHasSearchHint,
  withoutIdentityFields,
} from '../src/server/discovery/detectors/deterministic-engine.ts'
import type {
  EndpointHarvest,
  EngineEndpoint,
  EnginePersona,
  QuotaReservationEvent,
} from '../src/server/discovery/detectors/deterministic-engine.ts'
import type { DiffContext } from '../src/server/probes/context.ts'
import {
  adaptiveTimingDelayMs,
  assessTimingDifferential,
  diffSqlTimeDifferential,
  medianAbsoluteDeviation,
} from '../src/server/probes/injection.ts'
import { probeDifferential } from '../src/server/surface-engine.ts'
import { withEnv } from './helpers/with-env.ts'

// Consolidated from tests/v5-m3-signals.test.ts.
describe('differential-probe signal contracts', () => {
  /**
   * v5 M3 signal contracts for the live `probeDifferential` engine: noise-tolerant boolean
   * differentials and filter-aware traversal. Each vulnerable fixture must signal and each
   * hardened/ignoring fixture must stay silent with a bounded request count. (Parameter-inference and
   * hypothesis-formation cases covered the procedural harness deleted in Benchmarks v2 Phase 1a.)
   */

  async function withLocalLab<T>(fn: () => Promise<T>): Promise<T> {
    return await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, fn)
  }

  async function fixture(handler: (req: IncomingMessage, res: ServerResponse) => void) {
    const requests: Array<{ method: string; url: string }> = []
    const server = createServer((req, res) => {
      requests.push({ method: req.method ?? 'GET', url: req.url ?? '/' })
      handler(req, res)
    }).listen(0, '127.0.0.1')
    await once(server, 'listening')
    const address = server.address()
    if (!address || typeof address === 'string') throw new Error('fixture has no port')
    return {
      origin: `http://127.0.0.1:${address.port}`,
      requests,
      close: () => new Promise<void>(resolve => { server.closeAllConnections(); server.close(() => resolve()) }),
    }
  }

  const grant = (origin: string): Grant => ({
    origin, tier: 3, allowLocalLab: true, maxRpsPerOrigin: 200,
    canRead: o => o === origin,
    isIdempotentPostAllowed: () => true,
    isStateChangeApproved: () => true,
    audit: () => undefined,
  })

  function json(res: ServerResponse, status: number, value: unknown): void {
    res.statusCode = status
    res.setHeader('Content-Type', 'application/json')
    res.end(JSON.stringify(value))
  }

  // ---------------------------------------------------------------------------
  // Boolean differential: query echo must not mask the true/false divergence
  // ---------------------------------------------------------------------------

  const names = ['alpha widget', 'beta widget', 'gamma gadget']

  async function likeSearchFixture(injectable: boolean) {
    return fixture((req, res) => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1')
      const q = url.searchParams.get('q') ?? ''
      if (!injectable) return json(res, 200, { fixed: true, items: names.map(n => ({ name: n })) })
      const breakout = /^(.*)%' AND (\d+)=(\d+)-- -$/.exec(q)
      let rows: string[]
      if (breakout) rows = breakout[2] === breakout[3] ? names.filter(n => n.includes(breakout[1])) : []
      else rows = names.filter(n => n.includes(q))
      // The response echoes the query, as real JSON search APIs do.
      return json(res, 200, { query: q, items: rows.map(name => ({ name })) })
    })
  }

  test('sqli_boolean: LIKE-wrapped search signals despite a query echo', async () => {
    await withLocalLab(async () => {
      const fx = await likeSearchFixture(true)
      try {
        const broker = new RequestBroker({ rejectUnauthorized: false })
        const res = await probeDifferential({
          probeClass: 'sqli_boolean', origin: fx.origin, pathAndQuery: '/search', method: 'GET',
          param: 'q', paramLocation: 'query', baselineValue: 'a',
        }, broker, grant(fx.origin), undefined, AbortSignal.timeout(15_000))
        assert.equal(res.verdict, 'signal')
        const hit = res.anomalies.find(a => a.type === 'boolean_differential')
        assert.ok(hit, JSON.stringify(res.details))
        assert.equal(hit.style, 'like_breakout')
      } finally { await fx.close() }
    })
  })

  test('sqli_boolean: an ignored parameter stops early without burning the matrix', async () => {
    await withLocalLab(async () => {
      const fx = await likeSearchFixture(false)
      try {
        const broker = new RequestBroker({ rejectUnauthorized: false })
        const res = await probeDifferential({
          probeClass: 'sqli_boolean', origin: fx.origin, pathAndQuery: '/search', method: 'GET',
          param: 'q', paramLocation: 'query', baselineValue: 'a',
        }, broker, grant(fx.origin), undefined, AbortSignal.timeout(15_000))
        assert.equal(res.verdict, 'no_signal')
        assert.ok(res.requestsSent <= 12, `expected an early stop, used ${res.requestsSent} requests`)
      } finally { await fx.close() }
    })
  })

  // ---------------------------------------------------------------------------
  // Traversal: plain payloads only; a single-segment handler must stay quiet
  // ---------------------------------------------------------------------------

  async function traversalFixture(hardened: boolean) {
    return fixture((req, res) => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1')
      const requested = url.searchParams.get('file') ?? ''
      const serve = (path: string) => {
        if (path === '/etc/passwd') {
          res.statusCode = 200
          res.setHeader('Content-Type', 'text/plain')
          return res.end('root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin/nologin\n')
        }
        json(res, 404, { error: 'not_found' })
      }
      if (hardened) return serve(`/srv/files/${requested.split('/').filter(Boolean).pop() ?? ''}`)
      const parts = `/${requested}`.split('/')
      const stack: string[] = []
      for (const part of parts) {
        if (!part || part === '.') continue
        if (part === '..') stack.pop()
        else stack.push(part)
      }
      return serve(`/${stack.join('/')}`)
    })
  }

  test('path_traversal: a real jail escape signals', async () => {
    await withLocalLab(async () => {
      const fx = await traversalFixture(false)
      try {
        const broker = new RequestBroker({ rejectUnauthorized: false })
        const res = await probeDifferential({
          probeClass: 'path_traversal_benign', origin: fx.origin, pathAndQuery: '/download', method: 'GET',
          param: 'file', paramLocation: 'query',
        }, broker, grant(fx.origin), undefined, AbortSignal.timeout(15_000))
        assert.equal(res.verdict, 'signal')
        assert.ok(res.anomalies.some(a => a.type === 'path_traversal_escape'))
      } finally { await fx.close() }
    })
  })

  test('path_traversal: final-segment hardening stays silent and never double-encodes', async () => {
    await withLocalLab(async () => {
      const fx = await traversalFixture(true)
      try {
        const broker = new RequestBroker({ rejectUnauthorized: false })
        const res = await probeDifferential({
          probeClass: 'path_traversal_benign', origin: fx.origin, pathAndQuery: '/download', method: 'GET',
          param: 'file', paramLocation: 'query',
        }, broker, grant(fx.origin), undefined, AbortSignal.timeout(15_000))
        assert.equal(res.verdict, 'no_signal')
        assert.equal(res.anomalies.length, 0)
        assert.ok(!fx.requests.some(r => /%252f(?:etc|private|app|var)/i.test(r.url)), 'encoded traversal payloads are not sent without filter evidence')
      } finally { await fx.close() }
    })
  })
})

// Consolidated from tests/v5-m3-probes3.test.ts.
describe('differential-probe anomaly shapes', () => {
  /**
   * v5 M3 probes3: anomaly shapes emitted by the live `probeDifferential` engine.
   *
   * These fixtures are deliberately target-agnostic: form-encoded create + detail read, body-token
   * forging, inline webhook keys, and a read-then-write quantity invariant. Each test asserts the exact
   * fields the synthesizer requires, not just that a signal fired.
   */

  async function withLocalLab<T>(fn: () => Promise<T>): Promise<T> {
    return withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, fn)
  }

  async function fixture(handler: (req: IncomingMessage, res: ServerResponse, body: string) => void) {
    const server = createServer(async (req, res) => {
      const chunks: Buffer[] = []
      for await (const chunk of req) chunks.push(chunk as Buffer)
      handler(req, res, Buffer.concat(chunks).toString('utf8'))
    }).listen(0, '127.0.0.1')
    await once(server, 'listening')
    const address = server.address()
    if (!address || typeof address === 'string') throw new Error('fixture has no port')
    return {
      origin: `http://127.0.0.1:${address.port}`,
      close: () => new Promise<void>(resolve => { server.closeAllConnections(); server.close(() => resolve()) }),
    }
  }

  const grant = (origin: string): Grant => ({
    origin, tier: 3, allowLocalLab: true, maxRpsPerOrigin: 200,
    canRead: o => o === origin,
    isIdempotentPostAllowed: () => true,
    isStateChangeApproved: () => true,
    audit: () => undefined,
  })

  function json(res: ServerResponse, status: number, value: unknown): void {
    res.statusCode = status
    res.setHeader('Content-Type', 'application/json')
    res.end(JSON.stringify(value))
  }

  test('csrf: form-encoded create is proven through the created detail (form encoding + record selector)', async () => {
    await withLocalLab(async () => {
      const rows = new Map<string, { id: string; amount: number }>()
      const fx = await fixture((req, res, body) => {
        const url = new URL(req.url ?? '/', 'http://fixture')
        if (req.method === 'POST' && url.pathname === '/api/refunds') {
          const form = new URLSearchParams(body)
          const amount = Number(form.get('amount') ?? 0)
          const id = randomUUID()
          rows.set(id, { id, amount })
          return json(res, 201, { id, status: 'pending' })
        }
        const detail = /^\/api\/refunds\/([A-Za-z0-9-]+)$/.exec(url.pathname)
        if (req.method === 'GET' && detail) {
          const row = rows.get(detail[1]!)
          return row ? json(res, 200, row) : json(res, 404, { error: 'not_found' })
        }
        return json(res, 404, { error: 'not_found' })
      })
      const broker = new RequestBroker({ rejectUnauthorized: false })
      try {
        const res = await probeDifferential({
          probeClass: 'csrf_state_change',
          origin: fx.origin,
          pathAndQuery: '/api/refunds',
          method: 'POST',
          bodyField: 'amount',
          stateField: 'amount',
          createReadTemplate: '/api/refunds/:id',
          bodyEncodings: ['form', 'json'],
          session: 'bench',
          foreignOrigin: 'https://untrusted.invalid',
          maxRequests: 20,
        }, broker, grant(fx.origin), undefined, AbortSignal.timeout(15_000))
        assert.equal(res.verdict, 'signal', res.summary)
        const hit = res.anomalies.find(a => a.type === 'csrf_state_change')
        assert.ok(hit, 'csrf anomaly required')
        assert.equal(hit.bodyEncoding, 'form')
        assert.equal(hit.create, true)
        assert.equal(hit.stateField, 'amount')
        assert.match(String(hit.readPath), /^\/api\/refunds\/[A-Za-z0-9-]+$/)
        assert.ok(typeof hit.stateRecordId === 'string' && String(hit.readPath).endsWith(String(hit.stateRecordId)))
      } finally {
        await fx.close()
      }
    })
  })

  test('jwt: an unsigned token in a JSON body is reported with the merged body-token contract', async () => {
    await withLocalLab(async () => {
      const email = 'probe@example.test'
      const fx = await fixture((req, res, body) => {
        const url = new URL(req.url ?? '/', 'http://fixture')
        if (req.method === 'GET' && url.pathname === '/api/me') {
          return json(res, 200, { user: { id: 'u-1', email, role: 'owner', tenant: 'acme' } })
        }
        if (req.method === 'POST' && url.pathname === '/api/auth/token') {
          const token = String((JSON.parse(body || '{}') as Record<string, unknown>).token ?? '')
          const parts = token.split('.')
          if (parts.length !== 3) return json(res, 401, { error: 'invalid_token' })
          try {
            const header = JSON.parse(Buffer.from(parts[0]!, 'base64url').toString('utf8')) as { alg?: string }
            const payload = JSON.parse(Buffer.from(parts[1]!, 'base64url').toString('utf8')) as { sub?: string }
            if (header.alg !== 'none' || payload.sub !== email) return json(res, 401, { error: 'invalid_token' })
            return json(res, 200, { ok: true, access: 'issued' })
          } catch { return json(res, 401, { error: 'invalid_token' }) }
        }
        return json(res, 404, { error: 'not_found' })
      })
      const broker = new RequestBroker({ rejectUnauthorized: false })
      try {
        const res = await probeDifferential({
          probeClass: 'auth_protocol_audit',
          origin: fx.origin,
          pathAndQuery: '/api/auth/token',
          method: 'POST',
          identityClaims: { email, id: 'u-1', role: 'owner', tenant: 'acme' },
          tokenFields: ['token'],
          maxRequests: 20,
        }, broker, grant(fx.origin), undefined, AbortSignal.timeout(15_000))
        assert.equal(res.verdict, 'signal', res.summary)
        const hit = res.anomalies.find(a => a.type === 'jwt_body_token_bypass')
        assert.ok(hit, 'jwt body anomaly required')
        assert.equal(hit.tokenField, 'token')
        assert.equal(hit.tokenTransport, 'json')
        assert.equal(hit.subject, email)
        assert.equal(hit.method, 'POST')
        assert.equal(hit.path, '/api/auth/token')
        assert.equal(Number(hit.acceptedStatus), 200)
        assert.equal(Number(hit.controlStatus), 401)
      } finally {
        await fx.close()
      }
    })
  })

  test('webhook: an attacker-supplied inline signing key is reported with a rejected tampered control', async () => {
    await withLocalLab(async () => {
      const fx = await fixture((req, res, body) => {
        if (req.method !== 'POST') return json(res, 404, { error: 'not_found' })
        let parsed: Record<string, unknown>
        try { parsed = JSON.parse(body) as Record<string, unknown> } catch { return json(res, 400, { error: 'bad_json' }) }
        const key = String(parsed.key ?? '')
        const sig = String(parsed.signature ?? '')
        const ts = String(parsed.ts ?? '')
        const canonical = `${ts}.${JSON.stringify(parsed.event ?? {})}`
        const expected = key ? createHmac('sha256', key).update(canonical).digest('hex') : ''
        if (!key || !sig || sig !== expected) return json(res, 401, { error: 'bad_signature' })
        return json(res, 200, { ok: true, received: true })
      })
      const broker = new RequestBroker({ rejectUnauthorized: false })
      try {
        const res = await probeDifferential({
          probeClass: 'webhook_signature_bypass',
          origin: fx.origin,
          pathAndQuery: '/api/webhooks/receive',
          method: 'POST',
          webhookBody: { endpoint: 'hook-1', event: { type: 'probe', id: 'evt-1' } },
          webhookHeader: 'x-webhook-signature',
          maxRequests: 30,
        }, broker, grant(fx.origin), undefined, AbortSignal.timeout(15_000))
        assert.equal(res.verdict, 'signal', res.summary)
        const hit = res.anomalies.find(a => a.type === 'webhook_signature_bypass')
        assert.ok(hit, 'webhook anomaly required')
        assert.match(String(hit.variant), /^inline_key:key\/signature$/)
        assert.equal(hit.proof, 'acceptance')
        assert.equal(hit.controlRejected, true)
        assert.equal(hit.acceptanceAck, true)
        const accepted = hit.body as Record<string, unknown>
        assert.ok(typeof accepted.key === 'string' && String(accepted.key).startsWith('kovo_whk_'))
        assert.ok(typeof accepted.signature === 'string')
        assert.ok(typeof accepted.ts === 'string')
      } finally {
        await fx.close()
      }
    })
  })

  test('invariant: a negative quantity that changes the conserved total emits the business-logic contract', async () => {
    await withLocalLab(async () => {
      const fx = await fixture((req, res, body) => {
        if (req.method !== 'POST') return json(res, 404, { error: 'not_found' })
        const parsed = JSON.parse(body || '{}') as Record<string, unknown>
        const qty = Number(parsed.qty ?? 1)
        if (qty === 0) return json(res, 400, { error: 'invalid_quantity' })
        return json(res, 201, { ok: true, subtotal: qty * 1200 })
      })
      const broker = new RequestBroker({ rejectUnauthorized: false })
      try {
        const res = await probeDifferential({
          probeClass: 'workflow_invariant',
          origin: fx.origin,
          pathAndQuery: '/api/cart/items',
          method: 'POST',
          quantityField: 'qty',
          maxRequests: 20,
        }, broker, grant(fx.origin), undefined, AbortSignal.timeout(15_000))
        assert.equal(res.verdict, 'signal', res.summary)
        const hit = res.anomalies.find(a => a.type === 'invariant_violation')
        assert.ok(hit, 'invariant anomaly required')
        assert.equal(hit.mode, 'delta')
        assert.equal(hit.field, 'subtotal')
        assert.equal(hit.comparator, 'ne')
        assert.ok(Number(hit.controlValue) > 0)
        assert.ok(Number(hit.expectedValue) < Number(hit.controlValue))
        assert.equal(hit.encoding, 'json')
        assert.equal((hit.controlBody as Record<string, unknown>).qty, 1)
      } finally {
        await fx.close()
      }
    })
  })
})

// Consolidated from tests/v7-realism2-capability.test.ts.
describe('blind timing separation under WAN jitter', () => {
  /**
   * Realism #2 remainder — blind SQLi under WAN jitter.
   *
   * The timing oracle must decide from the *separation between arms*, not from absolute latencies or
   * a single min/max comparison: a 50–300 ms edge-proxy jitter makes `min(probe) > max(baseline)`
   * false roughly half the time for a real sleep, and makes one slow probe sample enough to miss it.
   *
   * These tests pin the robust decision and the adaptive delay, plus one end-to-end probe run against
   * a fake jittered transport.
   */

  /** Deterministic PRNG so jittered samples are reproducible. */
  function lcg(seed: number): () => number {
    let state = seed >>> 0
    return () => {
      state = (state * 1664525 + 1013904223) >>> 0
      return state / 0x1_0000_0000
    }
  }

  const jitter = (rand: () => number): number => 50 + Math.floor(rand() * 251) // 50..300

  describe('realism2: timing spread', () => {
    test('median absolute deviation is robust to one outlier', () => {
      assert.equal(medianAbsoluteDeviation([100, 110, 120]), 10)
      assert.ok(medianAbsoluteDeviation([100, 110, 900]) <= 10)
    })
  })

  describe('realism2: adaptive delay', () => {
    test('stays at the requested delay on a clean link', () => {
      assert.equal(adaptiveTimingDelayMs([100, 102, 99, 101], 1500), 1500)
    })

    test('rises above a spread that exceeds the requested delay', () => {
      // 50–300 ms jitter is already clear of a 1.5 s sleep; a ~1.1 s spread is not, so the delay rises.
      assert.equal(adaptiveTimingDelayMs([50, 300, 80, 290], 1500), 1500)
      const delay = adaptiveTimingDelayMs([50, 1200, 80, 1100], 1500)
      assert.ok(delay > 1500, `expected a raised delay, got ${delay}`)
      assert.ok(delay >= 3 * 1150, 'delay must be several times the observed spread')
    })

    test('never exceeds the probe bound', () => {
      assert.equal(adaptiveTimingDelayMs([10, 4000], 3000), 5000)
      assert.equal(adaptiveTimingDelayMs([], 900), 1500)
    })
  })

  describe('realism2: jitter-tolerant timing decision', () => {
    const jitteredBaseline = [60, 280, 120, 300]

    test('confirms a real sleep despite 50–300 ms jitter', () => {
      const assessment = assessTimingDifferential({
        baselineDurations: jitteredBaseline,
        probeDurations: [1580, 1720, 1610, 1690],
        statuses: [200, 200, 200, 200, 200, 200, 200, 200],
        delayMs: 1500,
      })
      assert.equal(assessment.passed, true, assessment.reason)
    })

    test('tolerates one slow control outlier that breaks min > max', () => {
      const assessment = assessTimingDifferential({
        baselineDurations: [80, 120, 295, 90],
        probeDurations: [1600, 1610, 1595, 1620],
        statuses: [200, 200, 200, 200, 200, 200, 200, 200],
        delayMs: 1500,
      })
      assert.equal(assessment.passed, true, assessment.reason)
    })

    test('rejects a uniformly slow server (no separation)', () => {
      const assessment = assessTimingDifferential({
        baselineDurations: [1200, 1250, 1180],
        probeDurations: [1300, 1280, 1310],
        statuses: [200, 200, 200, 200, 200, 200],
        delayMs: 1500,
      })
      assert.equal(assessment.passed, false, assessment.reason)
    })

    test('rejects a jitter-only difference', () => {
      const assessment = assessTimingDifferential({
        baselineDurations: [60, 300, 120, 280],
        probeDurations: [280, 310, 90, 300],
        statuses: [200, 200, 200, 200, 200, 200, 200, 200],
        delayMs: 1500,
      })
      assert.equal(assessment.passed, false, assessment.reason)
    })

    test('rejects a 5xx arm and too few rounds', () => {
      const withError = assessTimingDifferential({
        baselineDurations: [100, 120, 110],
        probeDurations: [1600, 1650, 1620],
        statuses: [200, 500, 200, 200, 200, 200],
        delayMs: 1500,
      })
      assert.equal(withError.passed, false)
      const tooFew = assessTimingDifferential({
        baselineDurations: [100, 110],
        probeDurations: [1600, 1620],
        statuses: [200, 200, 200, 200],
        delayMs: 1500,
      })
      assert.equal(tooFew.passed, false)
      assert.match(tooFew.reason, /too few/i)
    })
  })

  // ---------------------------------------------------------------------------
  // End-to-end probe against a fake jittered transport
  // ---------------------------------------------------------------------------

  interface FakeTransport {
    /** True when the injected value reaches a real sleep. */
    sleep: boolean
    /** Adds the sleep duration to requests whose injected value carries a delay expression. */
    delayMs: number
  }

  function fakeProbeContext(transport: FakeTransport, seed = 7): DiffContext {
    const rand = lcg(seed)
    const sleepMarker = /SLEEP|pg_sleep|WAITFOR|RANDOMBLOB/i
    const ctx = {
      req: {
        probeClass: 'sqli_time_diff' as const,
        origin: 'http://127.0.0.1:4100',
        pathAndQuery: '/v1/catalog/search?q=widgets',
        method: 'GET' as const,
        param: 'q',
        paramLocation: 'query' as const,
        baselineValue: 'widgets',
      },
      origin: 'http://127.0.0.1:4100',
      runner: {} as never,
      notes: [],
      anomalies: [] as Array<Record<string, unknown>>,
      send: async (request: { pathAndQuery: string; jsonBody?: unknown; body?: string }): Promise<BrokerExchangeResult> => {
        const encoded = `${request.pathAndQuery} ${typeof request.body === 'string' ? request.body : JSON.stringify(request.body ?? {})}`
        const decoded = decodeURIComponent(encoded)
        const injected = sleepMarker.test(decoded)
        const durationMs = (transport.sleep && injected ? transport.delayMs : 0) + jitter(rand)
        return {
          status: 200,
          durationMs,
          body: '{"results":[],"tookMs":12}',
          headers: {},
        } as unknown as BrokerExchangeResult
      },
    }
    return ctx as unknown as DiffContext
  }

  const localLabGrant = { allowLocalLab: true, tier: 3 } as unknown as Grant

  describe('realism2: probe end-to-end', () => {
    test('a real sleep confirms through a 50–300 ms jittered transport', async () => {
      using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
      const ctx = fakeProbeContext({ sleep: true, delayMs: 1500 })
      const outcome = await diffSqlTimeDifferential(ctx, localLabGrant)
      assert.equal(outcome.verdict, 'signal', outcome.summary)
      const details = outcome.details as { delayMs?: number; baselineMedianMs?: number; probeMedianMs?: number }
      assert.ok((details.probeMedianMs ?? 0) > (details.baselineMedianMs ?? 0) + 700, 'probe median must clear the jitter envelope')
    })

    test('identical responses with no delay never confirm', async () => {
      using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
      const ctx = fakeProbeContext({ sleep: false, delayMs: 0 })
      const outcome = await diffSqlTimeDifferential(ctx, localLabGrant)
      assert.notEqual(outcome.verdict, 'signal', outcome.summary)
    })
  })
})

// Consolidated from tests/v7-heldout-floor.test.ts.
describe('held-out floor engine-side defects', () => {
  // v7 held-out floor regress: four engine-side defects that cost salted held-out targets without
  // touching the verification gates.
  //
  //  1. A differential probe dropped its class on the way to the broker, so a payload-induced 5xx was
  //     charged to the availability circuit and could pause a healthy run.
  //  2. A template/command hypothesis was formed for a numeric/money body field; the payload could
  //     never render and the target's validator answered with 5xx.
  //  3. An XXE hypothesis required a wire XML sample, so a document-import route whose declared
  //     surface ships no sample was never probed.
  //  4. A mutating probe on an identity-assumption route (impersonation) could persist a foreign
  //     scope on the instrument's own session, which silently turned later reads into other-tenant
  //     reads.
  //
  // Fixtures are synthetic shapes only: no benchmark app or route literal appears here.

  const ORIGIN = 'http://fixture.invalid'
  const PERSONAS: EnginePersona[] = [
    { handle: 'admin', roleLabel: 'admin (acme)', privilege: 'admin', tenant: 'acme' },
    { handle: 'owner_a', roleLabel: 'owner (acme)', privilege: 'member', tenant: 'acme' },
    { handle: 'owner_b', roleLabel: 'owner (globex)', privilege: 'member', tenant: 'globex' },
    { handle: 'viewer', roleLabel: 'viewer (acme)', privilege: 'viewer', tenant: 'acme' },
  ]

  function harvestOf(over: Partial<EndpointHarvest> = {}): EndpointHarvest {
    return {
      ownerIds: [], otherIds: [], fields: [], values: {}, otherValues: {},
      seedValues: [], activeQueryParams: [], viewerIds: [], rowIds: {}, ...over,
    }
  }

  // ---------------------------------------------------------------------------
  // 1. The differential class reaches the broker request
  // ---------------------------------------------------------------------------

  function fakeExchange(req: Record<string, unknown>): BrokerExchangeResult {
    return {
      origin: ORIGIN,
      finalOrigin: ORIGIN,
      redirectOrigins: [],
      method: String(req.method ?? 'GET'),
      pathAndQuery: String(req.pathAndQuery ?? '/'),
      personaHandle: (req.persona as string | undefined) ?? null,
      status: 200,
      mediaType: 'application/json',
      reqHeaders: {},
      respHeaders: {},
      setCookies: [],
      bodyPreview: '{"ok":true}',
      body: '{"ok":true}',
      bodySha256: '0'.repeat(64),
      bodyBytes: 11,
      bodyTruncated: false,
      durationMs: 1,
      observation: {
        origin: ORIGIN, finalOrigin: ORIGIN, source: 'supplied observation',
      } as BrokerExchangeResult['observation'],
    } as BrokerExchangeResult
  }

  test('held-out floor: a differential probe carries its class into the brokered request', async () => {
    const seen: Array<string | undefined> = []
    const broker = {
      executeHttp: async (req: Record<string, unknown>) => {
        seen.push(req.probeClass as string | undefined)
        return fakeExchange(req)
      },
    } as unknown as RequestBroker
    const grant: Grant = {
      tier: 3,
      allowLocalLab: true,
      maxRpsPerOrigin: 100,
      canRead: origin => origin === ORIGIN,
      audit: () => undefined,
    }
    const result = await probeDifferential(
      {
        origin: ORIGIN,
        pathAndQuery: '/api/items?q=kovo',
        method: 'GET',
        probeClass: 'sqli_boolean',
        param: 'q',
        paramLocation: 'query',
        maxRequests: 3,
      },
      broker,
      grant,
      undefined,
      new AbortController().signal,
    )
    assert.ok(result.requestsSent >= 2, `expected at least two differential requests, got ${result.requestsSent}`)
    assert.deepEqual([...new Set(seen)], ['sqli_boolean'],
      'every differential exchange must name its class, so an injection 5xx is evidence rather than unavailability')
  })

  // ---------------------------------------------------------------------------
  // 2. Template/command hypotheses need a free-text carrier
  // ---------------------------------------------------------------------------

  test('held-out floor: no template hypothesis for a numeric/money body field', () => {
    const endpoint: EngineEndpoint = {
      id: 'POST:/api/render-docs', origin: ORIGIN, method: 'POST', pathTemplate: '/api/render-docs',
      params: [
        { name: 'amount', location: 'json' },
        { name: 'title', location: 'json' },
      ],
    }
    const harvests = new Map<string, EndpointHarvest>([
      [endpoint.id, harvestOf({ fields: ['amount', 'title'], values: { amount: ['1200'], title: ['Q3'] } })],
    ])
    const hypotheses = enumerateHypotheses([endpoint], harvests, { tier: 3, personas: PERSONAS })
    const sstiParams = hypotheses.filter(hyp => hyp.intent === 'ssti').map(hyp => hyp.param?.name)
    // `amount` is a validator-owned number: an arithmetic expression can never render there and the
    // target answers with a 5xx. `title` is a real free-text carrier and stays eligible.
    assert.ok(!sstiParams.includes('amount'), `numeric field must not be templated: ${sstiParams.join(',')}`)
    assert.ok(sstiParams.includes('title'), `free-text field must stay eligible: ${sstiParams.join(',')}`)
  })

  // ---------------------------------------------------------------------------
  // 3. A document-import route is XXE-eligible without a wire XML sample
  // ---------------------------------------------------------------------------

  test('held-out floor: an import-shaped POST forms an XXE hypothesis without a wire sample', () => {
    const importRoute: EngineEndpoint = {
      id: 'POST:/api/feeds/import', origin: ORIGIN, method: 'POST', pathTemplate: '/api/feeds/import',
      params: [],
    }
    const urlRoute: EngineEndpoint = {
      id: 'POST:/api/hooks', origin: ORIGIN, method: 'POST', pathTemplate: '/api/hooks',
      params: [{ name: 'callbackUrl', location: 'json' }],
    }
    const harvests = new Map<string, EndpointHarvest>([
      [importRoute.id, harvestOf()],
      [urlRoute.id, harvestOf({ fields: ['callbackUrl'], values: { callbackUrl: ['http://example.test/'] } })],
    ])
    const hypotheses = enumerateHypotheses([importRoute, urlRoute], harvests, { tier: 3, personas: PERSONAS })
    const xxe = hypotheses.filter(hyp => hyp.probeClass === 'xxe_canary')
    assert.equal(xxe.length, 1, 'exactly the document-import route is XXE-eligible')
    assert.equal(xxe[0]!.endpoint.pathTemplate, '/api/feeds/import')
    // A URL-consuming route is structurally excluded: its body carries a fetch target, not a document.
    assert.ok(!hypotheses.some(hyp => hyp.probeClass === 'xxe_canary' && hyp.endpoint.pathTemplate === '/api/hooks'))
  })

  // ---------------------------------------------------------------------------
  // 4. Identity-assumption routes never receive a scope selector from a probe
  // ---------------------------------------------------------------------------

  test('held-out floor: identity-assumption routes are recognised and scope fields are stripped', () => {
    assert.equal(IDENTITY_ASSUMPTION_ROUTE_RE.test('/api/admin/assume-role'), true)
    assert.equal(IDENTITY_ASSUMPTION_ROUTE_RE.test('/api/v1/admin/act-as'), true)
    assert.equal(IDENTITY_ASSUMPTION_ROUTE_RE.test('/api/switch-tenant'), true)
    assert.equal(IDENTITY_ASSUMPTION_ROUTE_RE.test('/api/admin/people'), false)

    assert.equal(isIdentityAssignmentField('store'), true)
    assert.equal(isIdentityAssignmentField('tenantId'), true)
    assert.equal(isIdentityAssignmentField('isAdmin'), true)
    assert.equal(isIdentityAssignmentField('displayName'), false)
    assert.deepEqual(withoutIdentityFields({ store: 'globex', role: 'admin', name: 'x', nested: { org: 'b', note: 'n' } }),
      { name: 'x', nested: { note: 'n' } })
  })

  test('held-out floor: an impersonation route gets no mass-assignment recipe and no foreign scope body', () => {
    const impersonate: EngineEndpoint = {
      id: 'POST:/api/admin/assume-role', origin: ORIGIN, method: 'POST', pathTemplate: '/api/admin/assume-role',
      params: [],
    }
    const collection: EngineEndpoint = {
      id: 'GET:/api/customers', origin: ORIGIN, method: 'GET', pathTemplate: '/api/customers', params: [],
    }
    const harvests = new Map<string, EndpointHarvest>([
      [impersonate.id, harvestOf({ fields: ['store', 'name'], values: { store: ['globex'], name: ['v'] } })],
      [collection.id, harvestOf({ fields: ['store', 'name'], values: { store: ['globex'], name: ['v'] } })],
    ])
    const hypotheses = enumerateHypotheses([impersonate, collection], harvests, { tier: 3, personas: PERSONAS })
    const impersonateMass = hypotheses.filter(hyp => hyp.probeClass === 'mass_assignment' &&
      hyp.endpoint.pathTemplate === '/api/admin/assume-role')
    assert.equal(impersonateMass.length, 0, 'a scope-write probe must not run on a session-scoping route')

    const authz = hypotheses.find(hyp => hyp.intent === 'authz' && hyp.endpoint.pathTemplate === '/api/admin/assume-role')
    assert.ok(authz, 'the access-control probe still runs on the impersonation route')
    assert.equal(Object.hasOwn(authz!.jsonBody ?? {}, 'store'), false,
      'the access probe must not carry a scope selector that the server would persist on the operator session')
  })

  test('held-out floor: identity profiles still bind scope values for the replay (not the probe)', () => {
    const actAs: EngineEndpoint = {
      id: 'POST:/api/admin/act-as', origin: ORIGIN, method: 'POST', pathTemplate: '/api/admin/act-as', params: [],
    }
    const identity: EngineEndpoint = { id: 'GET:/api/session', origin: ORIGIN, method: 'GET', pathTemplate: '/api/session', params: [] }
    const harvests = new Map<string, EndpointHarvest>([
      [actAs.id, harvestOf({ fields: ['store'], values: { store: ['acme'] } })],
      [identity.id, harvestOf({
        values: { store: ['acme'] }, otherValues: { store: ['globex'] }, viewerValues: { store: ['acme'] },
      })],
    ])
    const hypotheses = enumerateHypotheses([actAs, identity], harvests, {
      tier: 3,
      personas: PERSONAS,
      identityProfiles: buildIdentityProfiles([actAs, identity], harvests),
    })
    const self = hypotheses.find(hyp => hyp.key.startsWith('authz-self|'))
    assert.ok(self, 'a self-state variant exists')
    // The replay still proves the scope change (target value) and can restore the baseline.
    assert.deepEqual(self!.functionState?.bindings, [{ field: 'store', value: 'globex' }])
    assert.deepEqual(self!.functionState?.reset, [{ field: 'store', value: 'acme' }])
    // The live probe writes no scope selector at all: even the actor's "own" value would rewrite the
    // session on an identity-assumption route, and a stale own binding must never re-scope it.
    assert.equal(Object.hasOwn(self!.jsonBody ?? {}, 'store'), false,
      'the live probe must not persist any scope value on the operator session')
  })
})

// Consolidated from tests/v7-opsportal-parser.test.ts.
describe('bounded GraphQL fixture parser', () => {
  /**
   * v7 opsportal GraphQL parser — hang regression + bounded-parse contract.
   *
   * The measured defect: `parseSelections` in the opsportal fixture looped forever when an argument
   * value began with `$`, `[` or `{` (nothing advanced the cursor after a failed scalar scan). A probe
   * sending `{ items(first: $n) { id } }` stalled the whole benchmark cell inside the app process.
   *
   * Contract pinned here:
   *  - the exact hanging input reaches a result in well under 500 ms;
   *  - variable, list, object and escaped-string argument values parse (values stay strings; composite
   *    literals keep their source text and strings are decoded);
   *  - outputs for every case the old parser already handled are byte-identical in shape;
   *  - malformed input throws `GraphQueryParseError`, never spins;
   *  - 200 generated strings either parse or throw that bounded error, all within the time bound.
   */

  const TIME_BOUND_MS = 500

  /** Field map that exposes arguments/values so tests can assert the parsed argument shape. */
  function recordingFields(): {
    fields: Record<string, (args: Record<string, string>, parent: unknown) => unknown>
    seen: Array<Record<string, string>>
  } {
    const seen: Array<Record<string, string>> = []
    const fields: Record<string, (args: Record<string, string>, parent: unknown) => unknown> = {
      items: (args) => { seen.push(args); return [{ id: 'i1' }, { id: 'i2' }] },
      hero: () => ({ label: 'hero-label', tickets: [{ subject: 's', body: 'b' }] }),
      id: (_args, parent) => (parent as { id?: string } | null)?.id,
      name: () => 'hero-label',
      label: (_args, parent) => (parent as { label?: string } | null)?.label,
      tickets: (_args, parent) => (parent as { tickets?: unknown } | null)?.tickets,
      subject: (_args, parent) => (parent as { subject?: string } | null)?.subject,
      body: (_args, parent) => (parent as { body?: string } | null)?.body,
    }
    return { fields, seen }
  }

  function argsOf(query: string): Record<string, string> {
    const { fields, seen } = recordingFields()
    executeGraph(query, fields, {})
    assert.equal(seen.length, 1, `expected one resolved field for ${JSON.stringify(query)}`)
    return seen[0]!
  }

  function timed<T>(fn: () => T): { value: T; ms: number } {
    const start = performance.now()
    const value = fn()
    return { value, ms: performance.now() - start }
  }

  function expectBoundedError(src: string): GraphQueryParseError {
    const start = performance.now()
    try {
      executeGraph(src, recordingFields().fields, {})
    } catch (err) {
      const ms = performance.now() - start
      assert.ok(err instanceof GraphQueryParseError, `expected GraphQueryParseError, got ${String(err)}`)
      assert.ok(ms < TIME_BOUND_MS, `bounded rejection took ${ms.toFixed(1)} ms`)
      return err
    }
    assert.fail(`expected a bounded parse error for ${JSON.stringify(src.slice(0, 80))}`)
  }

  test('the exact hanging input terminates under the strict time bound', () => {
    const query = '{ items(first: $n) { id } }'
    const { value, ms } = timed(() => executeGraph(query, recordingFields().fields, {}))
    assert.deepEqual(value, { items: [{ id: 'i1' }, { id: 'i2' }] })
    assert.ok(ms < TIME_BOUND_MS, `parse+execute took ${ms.toFixed(1)} ms`)
  })

  test('repeated hanging input stays fast and never grows the cursor unbounded', () => {
    const query = '{ items(first: $n) { id } }'
    const start = performance.now()
    for (let n = 0; n < 100; n++) executeGraph(query, recordingFields().fields, {})
    const ms = performance.now() - start
    assert.ok(ms < TIME_BOUND_MS, `100 iterations took ${ms.toFixed(1)} ms`)
  })

  test('variable, list and object argument values parse', () => {
    assert.deepEqual(argsOf('{ items(first: $n) { id } }'), { first: '$n' })
    assert.deepEqual(argsOf('{ items(first: [1, 2, {x: 3}], after: $cursor) { id } }'), {
      first: '[1, 2, {x: 3}]',
      after: '$cursor',
    })
    assert.deepEqual(argsOf('{ items(first: {nested: 1}, modes: [_A, _B]) { id } }'), {
      first: '{nested: 1}',
      modes: '[_A, _B]',
    })
    assert.deepEqual(argsOf('{ items(first: -12, ratio: 1.5e3, flag: true, empty: []) { id } }'), {
      first: '-12',
      ratio: '1.5e3',
      flag: 'true',
      empty: '[]',
    })
  })

  test('quoted strings decode escapes and keep plain values unchanged', () => {
    assert.deepEqual(argsOf('{ items(id: "acct_1") { id } }'), { id: 'acct_1' })
    assert.deepEqual(argsOf('{ items(id: "a\\"b\\\\c\\n\\t\\u0041") { id } }'), { id: 'a"b\\c\n\tA' })
    assert.deepEqual(argsOf('{ items(id: """block "quoted" text""") { id } }'), { id: 'block "quoted" text' })
  })

  test('nested selections, aliases, directives and variable definitions parse', () => {
    assert.deepEqual(
      executeGraph('{ hero { label tickets { subject body } } }', recordingFields().fields, {}),
      { hero: { label: 'hero-label', tickets: [{ subject: 's', body: 'b' }] } },
    )
    assert.deepEqual(
      executeGraph('{ alias: hero @include(if: true) { label } }', recordingFields().fields, {}),
      { hero: { label: 'hero-label' } },
    )
    assert.deepEqual(argsOf('query Q($n: Int = 3) { items(first: $n) { id } }'), { first: '$n' })
  })

  test('fragments (named spread and inline) resolve to the same shape as inline fields', () => {
    const { fields } = recordingFields()
    const expanded = executeGraph('{ hero { label tickets { subject } } }', fields, {})
    assert.deepEqual(executeGraph('{ hero { ...heroFields } } fragment heroFields on Hero { label tickets { subject } }', fields, {}), expanded)
    assert.deepEqual(executeGraph('{ hero { ... on Hero { label tickets { subject } } } }', fields, {}), expanded)
    assert.deepEqual(executeGraph('fragment F on Hero { label } { hero { ...F } }', fields, {}), { hero: { label: 'hero-label' } })
  })

  test('leading/trailing whitespace, comments and comma separators are ignored', () => {
    const { fields } = recordingFields()
    assert.deepEqual(
      executeGraph('  \n\t{ items ( first : 5 , other : "x y" ) # trailing comment\n { id } }  \n', fields, {}),
      { items: [{ id: 'i1' }, { id: 'i2' }] },
    )
    assert.deepEqual(
      executeGraph('{ hero { label } # comment with a stray } brace\n }', fields, {}),
      { hero: { label: 'hero-label' } },
    )
    assert.deepEqual(executeGraph('', fields, {}), {})
    assert.deepEqual(executeGraph('   ', fields, {}), {})
  })

  test('previously working queries keep their exact parsed shape', () => {
    const { fields } = recordingFields()
    const cases: Array<[string, unknown]> = [
      ['{ hero { label } }', { hero: { label: 'hero-label' } }],
      ['{hero{label}}', { hero: { label: 'hero-label' } }],
      ['query Foo { hero { label } }', { hero: { label: 'hero-label' } }],
      ['mutation M { hero { label } }', { hero: { label: 'hero-label' } }],
      ['{ items { id } hero { label } }', { items: [{ id: 'i1' }, { id: 'i2' }], hero: { label: 'hero-label' } }],
      ['{ missingField }', { missingField: undefined }],
      ['{ hero { missingField } }', { hero: { missingField: undefined } }],
    ]
    for (const [query, expected] of cases) {
      assert.deepEqual(executeGraph(query, fields, {}), expected, query)
    }
  })

  test('malformed input throws a bounded parse error instead of spinning', () => {
    const malformed = [
      '{ items(first: ) { id } }',
      '{ items(first: [1, 2 } { id } }',
      '{ items(first: {nested: 1) { id } }',
      '{ items(first: "unterminated) { id } }',
      '{ items(first: 5 { id } }',
      '{ items(first: 5 }',
      '{ items(',
      '{ hero { ...MissingFragment } }',
      'fragment F { label } { hero { ...F } }',
      '{ hero { label }',
    ]
    for (const src of malformed) expectBoundedError(src)
  })

  test('recursion cap rejects deep nesting with a bounded error', () => {
    const depth = MAX_GRAPH_QUERY_DEPTH + 5
    const deep = `{ ${'hero { '.repeat(depth)}label ${'} '.repeat(depth)}}`
    const err = expectBoundedError(deep)
    assert.match(err.message, /nesting levels/)

    const allowed = `{ ${'hero { '.repeat(MAX_GRAPH_QUERY_DEPTH - 1)}label ${'} '.repeat(MAX_GRAPH_QUERY_DEPTH - 1)}}`
    assert.doesNotThrow(() => executeGraph(allowed, recordingFields().fields, {}))
  })

  test('iteration cap rejects oversized documents with a bounded error', () => {
    const oversized = `{${','.repeat(MAX_GRAPH_QUERY_STEPS + 10)}hero}`
    const err = expectBoundedError(oversized)
    assert.match(err.message, /parse steps/)
  })

  test('fuzz: 200 generated strings parse or fail bounded, never overrun the cap', () => {
    // Deterministic PRNG so failures reproduce.
    let seed = 0x5eed1e55
    const rand = (): number => {
      seed ^= seed << 13
      seed ^= seed >>> 17
      seed ^= seed << 5
      return (seed >>> 0) / 0x1_0000_0000
    }
    const alphabet = ['{', '}', '(', ')', '[', ']', '$', ':', ',', '"', '\\', '#', '@', '...', 'on', 'fragment', 'hero', 'label', 'items', 'first', ' ', '\n', '0', '_', '=']
    const inputs: string[] = ['{ items(first: $n) { id } }']
    while (inputs.length < 200) {
      let s = ''
      const len = 1 + Math.floor(rand() * 40)
      for (let n = 0; n < len; n++) s += alphabet[Math.floor(rand() * alphabet.length)]!
      inputs.push(s)
    }
    const { fields } = recordingFields()
    const start = performance.now()
    for (const src of inputs) {
      const t0 = performance.now()
      try {
        executeGraph(src, fields, {})
      } catch (err) {
        assert.ok(err instanceof GraphQueryParseError, `non-parse error for ${JSON.stringify(src)}: ${String(err)}`)
      }
      const ms = performance.now() - t0
      assert.ok(ms < TIME_BOUND_MS, `fuzz input took ${ms.toFixed(1)} ms: ${JSON.stringify(src)}`)
    }
    const total = performance.now() - start
    assert.ok(total < 200 * TIME_BOUND_MS, `fuzz total ${total.toFixed(1)} ms`)
  })
})

// Consolidated from tests/v7-sqli-quota.test.ts.
describe('injection target selection quota', () => {
  /**
   * v7 SQLi quota stream: two general selection defects that masked accessible SQL injection targets.
   *
   * 1. Route-noun hint matching was a substring match, so `catalog` was treated as a search surface
   *    and its derived routes formed search-parameter SQLi hypotheses that consumed the class quota.
   *    The predicate now matches whole path segments / whole tokens only.
   * 2. Class quotas are a flat cap: a genuine reading parameter verified by a paired differential
   *    (the engine's `activeQueryParams`, recon's `inferred_*:sensitive`) can rank just outside the
   *    SQLi quota and never be probed. Selection now reserves exactly one slot per class for such a
   *    candidate, and releases it to the normal ranking when no candidate needs it.
   *
   * Nothing here relaxes a probe or an oracle: a reserved candidate still runs the normal
   * differential and the normal replay/recipe confirmation path.
   */

  const BASE = 'http://127.0.0.1:4200'

  function endpoint(
    overrides: Partial<EngineEndpoint> & Pick<EngineEndpoint, 'id' | 'method' | 'pathTemplate'>,
  ): EngineEndpoint {
    return {
      origin: BASE,
      params: [],
      riskScore: 40,
      ...overrides,
    }
  }

  function harvest(activeQueryParams: string[]): EndpointHarvest {
    return {
      ownerIds: [],
      otherIds: [],
      fields: [],
      values: {},
      otherValues: {},
      seedValues: [],
      activeQueryParams,
    }
  }

  /** Same quota inputs the product floor uses (`maxHypotheses=90`, `maxRequests=1800` => SQLi 17). */
  const FLOOR_OPTIONS = { tier: 3, personas: [], maxHypotheses: 90, maxRequests: 1800 } as const

  function select(
    endpoints: readonly EngineEndpoint[],
    harvests: ReadonlyMap<string, EndpointHarvest>,
  ): { keys: string[]; events: QuotaReservationEvent[] } {
    const events: QuotaReservationEvent[] = []
    const selected = enumerateHypotheses(endpoints, harvests, {
      ...FLOOR_OPTIONS,
      personas: [],
      onQuotaReservation: event => events.push(event),
    })
    return { keys: selected.map(hyp => hyp.key), events }
  }

  // ---------------------------------------------------------------------------------------------
  // 1. Route-noun hint tokenisation
  // ---------------------------------------------------------------------------------------------

  test('search hint matches whole route tokens only, never a substring', () => {
    // Rule: a search hint is a whole path segment (or a whole token inside a segment, split on
    // `-`, `_`, `.`). `catalog` is a listing noun and must not match; `logs`/`audit-log` are
    // file/audit surfaces and belong to `pathHasFileHint`, not the search vocabulary.
    const expected: Array<[string, boolean]> = [
      ['/api/v1/search', true],
      ['/api/v1/searches', true],
      ['/api/v1/catalog-search', true],
      ['/api/v1/catalog/search', true],
      ['/api/v1/query', true],
      // Query-string keys are parameters, not route shape: `inferEndpointParams` already reads them,
      // so the hint predicate ignores the query string entirely.
      ['/api/v1/products?query=kovo', false],
      ['/api/v1/catalog', false],
      ['/api/v1/catalogs', false],
      ['/api/v1/catalog-items', false],
      ['/api/v1/catalog/:id', false],
      ['/api/v1/logs', false],
      ['/api/v1/audit-log', false],
      ['/api/v1/journal', false],
      ['/api/v1/reports', false],
    ]
    for (const [path, want] of expected) {
      assert.equal(pathHasSearchHint(path), want, `${path} search hint`)
    }
  })

  test('catalog routes no longer form search SQLi candidates; the search route still does', () => {
    const catalogs = Array.from({ length: 25 }, (_, idx) => endpoint({
      id: `ep-catalog-${idx}`,
      method: 'GET',
      pathTemplate: `/api/v1/catalog-${idx}`,
      riskScore: 150,
    }))
    const search = endpoint({
      id: 'ep-search',
      method: 'GET',
      pathTemplate: '/api/v1/search',
      params: [{ name: 'query', location: 'query' }],
      riskScore: 40,
    })
    const { keys } = select([...catalogs, search], new Map([['ep-search', harvest(['query'])]]))

    assert.equal(keys.some(key => key.startsWith('sqli_boolean|ep-catalog-')), false,
      'catalog listing routes must not generate SQLi hypotheses from a search-noun match')
    assert.ok(keys.includes('sqli_boolean|ep-search|query'),
      'the genuine search route keeps its SQLi hypothesis even behind 25 higher-risk routes')
  })

  // ---------------------------------------------------------------------------------------------
  // 2. Evidence-based quota reservation
  // ---------------------------------------------------------------------------------------------

  test('verified reading param that would miss the SQLi quota gets one reserved slot', () => {
    // The search route forms two SQLi candidates (`query` verified, plus an unverified sibling name).
    // Sixteen higher-risk candidates fill the quota up to 17, so the verified candidate ranks 18th
    // and used to be dropped. Its `query` param is verified by the harvest differential
    // (`activeQueryParams`), which is the evidence the reservation is keyed on.
    const noise = Array.from({ length: 16 }, (_, idx) => endpoint({
      id: `ep-items-${idx}`,
      method: 'GET',
      pathTemplate: `/api/v1/items-${idx}`,
      params: [{ name: 'sku', location: 'query' }],
      riskScore: 150,
    }))
    const search = endpoint({
      id: 'ep-search',
      method: 'GET',
      pathTemplate: '/api/v1/search',
      params: [{ name: 'query', location: 'query' }],
      riskScore: 40,
    })
    const { keys, events } = select([...noise, search], new Map([['ep-search', harvest(['query'])]]))

    const searchKey = 'sqli_boolean|ep-search|query'
    assert.ok(keys.includes(searchKey), 'reserved candidate is selected despite ranking outside the quota')
    // The run-time per-class probe cap is a second, tighter cut applied in plan order. A reserved
    // candidate left at its low-risk rank would be selected but never probed, so it heads its class.
    const sqliKeys = keys.filter(key => key.startsWith('sqli_boolean|'))
    assert.equal(sqliKeys[0], searchKey,
      'reserved candidate heads the class block so the probe cap cannot drop it')
    assert.equal(sqliKeys.length, 17, 'the reservation stays inside the quota (no class-wide bump)')

    const event = events.find(entry => entry.class === 'sqli')
    assert.ok(event, 'sqli reservation decision is reported')
    assert.equal(event.released, false, 'the slot was used, not released')
    assert.equal(event.reservedFor, searchKey)
    assert.equal(event.quota, 17, 'product floor SQLi quota')
    assert.equal(event.rankBefore, 18, 'the candidate ranked just outside the quota')
    assert.equal(event.rankAfter, keys.indexOf(searchKey) + 1, 'reported position matches the plan')
  })

  test('reservation is released to the normal ranking when the verified candidate already fits', () => {
    // The verified search candidate ranks first, well inside the quota. No slot is held back, so the
    // selected set is exactly the normal quota fill (17 SQLi hypotheses here, never 18).
    const noise = Array.from({ length: 25 }, (_, idx) => endpoint({
      id: `ep-items-${idx}`,
      method: 'GET',
      pathTemplate: `/api/v1/items-${idx}`,
      params: [{ name: 'sku', location: 'query' }],
      riskScore: 100,
    }))
    const search = endpoint({
      id: 'ep-search',
      method: 'GET',
      pathTemplate: '/api/v1/search',
      params: [{ name: 'query', location: 'query' }],
      riskScore: 160,
    })
    const endpoints = [...noise, search]
    const evidence = new Map([['ep-search', harvest(['query'])]])
    const { keys, events } = select(endpoints, evidence)

    const searchKey = 'sqli_boolean|ep-search|query'
    const sqliKeys = keys.filter(key => key.startsWith('sqli_boolean|'))
    assert.equal(sqliKeys.length, 17, 'quota is unchanged when no reservation is needed')
    assert.ok(keys.includes(searchKey))

    const event = events.find(entry => entry.class === 'sqli')!
    assert.equal(event.released, true)
    assert.equal(event.reservedFor, searchKey)
    assert.ok(event.rankBefore <= event.quota, 'verified candidate was already inside the quota')
    assert.equal(event.rankAfter, keys.indexOf(searchKey) + 1)

    // Same quota fill without any verified-reading evidence: the slot went back to the normal
    // ranking instead of being wasted.
    const control = select(endpoints, new Map())
    assert.equal(control.keys.filter(key => key.startsWith('sqli_boolean|')).length, 17)
    assert.equal(control.events.length, 0, 'no reservation is evaluated without evidence')
  })

  test('reservation never fires for an unverified (merely inferred) parameter', () => {
    // Same surface, but the harvest did not prove the parameter is read. No evidence, no slot: the
    // candidate is dropped by the normal quota exactly as before.
    const noise = Array.from({ length: 17 }, (_, idx) => endpoint({
      id: `ep-items-${idx}`,
      method: 'GET',
      pathTemplate: `/api/v1/items-${idx}`,
      params: [{ name: 'sku', location: 'query' }],
      riskScore: 150,
    }))
    const search = endpoint({
      id: 'ep-search',
      method: 'GET',
      pathTemplate: '/api/v1/search',
      params: [{ name: 'query', location: 'query' }],
      riskScore: 40,
    })
    const { keys, events } = select([...noise, search], new Map([['ep-search', harvest([])]]))
    assert.equal(keys.includes('sqli_boolean|ep-search|query'), false)
    assert.equal(events.length, 0)
  })

  // ---------------------------------------------------------------------------------------------
  // 3. Determinism
  // ---------------------------------------------------------------------------------------------

  test('quota reservation is deterministic under permuted surface and harvest order', () => {
    const noise = Array.from({ length: 20 }, (_, idx) => endpoint({
      id: `ep-items-${idx}`,
      method: 'GET',
      pathTemplate: `/api/v1/items-${idx}`,
      params: [{ name: 'sku', location: 'query' }],
      riskScore: 150,
    }))
    const search = endpoint({
      id: 'ep-search',
      method: 'GET',
      pathTemplate: '/api/v1/search',
      params: [{ name: 'query', location: 'query' }],
      riskScore: 40,
    })
    const first = select([...noise, search], new Map([['ep-search', harvest(['query'])]]))
    const second = select(
      [search, ...[...noise].reverse()],
      new Map([[ 'ep-search', harvest(['query']) ]]),
    )
    assert.deepEqual(second.keys, first.keys, 'identical surface => identical selection order')
    assert.deepEqual(second.events, first.events, 'identical reservation outcome')
  })
})
