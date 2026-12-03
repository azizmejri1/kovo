// @isolated: hosts the slow live-fixture probe-split and OOB-harness suites (seed 6.1s / 3.4s)
/**
 * Probe-family registry, OOB harness wiring, and agentic/parallel benchmark matrix suite.
 *
 * Consolidates former per-ticket v5 files (probe-split family registry and per-family anomalies, M6 OOB
 * callback wiring, M6 agentic matrix planning/scorecards, parallel-matrix throughput controls). Each
 * former file lives in its own `describe` block (file-level hooks scoped to it) with its original cases
 * and assertions unchanged.
 */

import assert from 'node:assert/strict'
import { createHmac, randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, request } from 'node:http'
import type { IncomingMessage, ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, test } from 'node:test'
import shopflow from '../benchmarks/realistic-bench/apps/shopflow/index.ts'
import { blueprint as shopflowBlueprint } from '../benchmarks/realistic-bench/apps/shopflow/truth/blueprint.ts'
import { buildGroundTruth } from '../benchmarks/realistic-bench/generator/groundtruth.ts'
import { generateVariant } from '../benchmarks/realistic-bench/generator/variant.ts'
import { loginPersonas } from '../benchmarks/realistic-bench/kovo-login.ts'
import type { Briefing, SiteMode, StartedApp } from '../benchmarks/realistic-bench/lib/types.ts'
import { briefingFor, startRealisticApp } from '../benchmarks/realistic-bench/run.ts'
import {
  buildCells,
  cellArtifactPaths,
  cellChildArgs,
  cellEnv,
  collectCellResult,
  DEFAULT_MATRIX_BUDGET_USD,
  DEFAULT_MATRIX_CONCURRENCY,
  DEFAULT_MATRIX_MAX_DURATION_MS,
  main,
  matrixExitCode,
  parseMatrixArgs,
  renderMatrixSummary,
  renderMatrixTable,
  renderParallelStatus,
  runMatrix,
  SMOKE_BUDGET_USD,
  SMOKE_MAX_DURATION_MS,
  summarizeMatrix,
} from '../scripts/benchmark-agentic-matrix.ts'
import type { MatrixArgs, MatrixCell, MatrixCellResult } from '../scripts/benchmark-agentic-matrix.ts'
import { resolveOobCallbackPorts } from '../scripts/benchmark-env.ts'
import {
  AimdLimiter,
  cellLabel,
  CellReaper,
  defaultMaxInFlightStreams,
  ModelGate,
  parseRetryAfter,
  readMemAvailableBytes,
  ResourceGuard,
  rewriteProfileEndpoints,
  Semaphore,
} from '../scripts/benchmark-parallel.ts'
import { orchestrationEnv } from '../scripts/benchmark-realistic-matrix.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { ownedProbeClasses, probeFamilyFor, probeModuleFor, probeModules } from '../src/server/probes/registry.ts'
import { WarmWorkerPool, workerContainerCreateArgs } from '../src/server/runtime/sandbox/worker-backend.ts'
import { probeDifferential } from '../src/server/surface-engine.ts'
import type { DifferentialProbeClass, ProbeDifferentialRequest } from '../src/server/surface-engine.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

// Consolidated from tests/v5-probe-split.test.ts.
describe('probe-family registry split', () => {
  /**
   * v5.1 probe-split structural contracts.
   *
   * The differential engine's monolithic dispatch is now a static family registry. These tests prove
   * (a) the registry is complete and exclusively owned, (b) every family is reachable by its probe
   * class, and (c) each moved family still emits its documented anomaly on a vulnerable fixture and
   * stays silent on the hardened decoy.
   */

  // ---------------------------------------------------------------------------
  // Harness
  // ---------------------------------------------------------------------------

  // Loopback fixtures are the point of this suite; keep the local-lab gate stable for every test.

  async function fixture(handler: (req: IncomingMessage, res: ServerResponse, body: string) => void | Promise<void>) {
    const requests: Array<{ method: string; url: string; body: string }> = []
    const server = createServer(async (req, res) => {
      const chunks: Buffer[] = []
      for await (const chunk of req) chunks.push(chunk as Buffer)
      const body = Buffer.concat(chunks).toString('utf8')
      requests.push({ method: req.method ?? 'GET', url: req.url ?? '/', body })
      await handler(req, res, body)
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

  function persona(handle: string, secret: string, origin: string): ResolvedPersona {
    return {
      id: handle, handle, roleLabel: handle, originAllowlist: [origin], authKind: 'bearer',
      headerName: null, secret, canaryMarkers: [],
    }
  }

  const grant = (origin: string, personas?: ReadonlyMap<string, ResolvedPersona>): Grant => ({
    origin, tier: 3, allowLocalLab: true, maxRpsPerOrigin: 200,
    ...(personas ? { personas } : {}),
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

  async function probe(
    fx: { origin: string },
    req: Omit<ProbeDifferentialRequest, 'origin'> & { origin?: string },
    opts: { personas?: ReadonlyMap<string, ResolvedPersona>; canary?: CanaryBroker } = {},
  ) {
    return probeDifferential(
      { origin: fx.origin, maxRequests: 40, ...req },
      new RequestBroker({ rejectUnauthorized: false }),
      grant(fx.origin, opts.personas),
      opts.canary,
      AbortSignal.timeout(20_000),
    )
  }

  const expectedClasses: DifferentialProbeClass[] = [
    'sqli_boolean', 'sqli_time_diff', 'ssti_math', 'ssrf_canary', 'nosqli_type',
    'path_traversal_benign', 'graphql_audit', 'authz_matrix', 'workflow_invariant',
    'xss_context', 'auth_protocol_audit', 'xxe_canary', 'cache_poison_deception', 'mass_assignment',
    'command_injection', 'csrf_state_change', 'webhook_signature_bypass', 'open_redirect_differential',
  ]

  // ---------------------------------------------------------------------------
  // Registry structure (no network)
  // ---------------------------------------------------------------------------

  test('probe registry: every differential class has exactly one static owner', () => {
    const owned = ownedProbeClasses()
    assert.deepEqual([...owned].sort(), [...expectedClasses].sort(), 'registry must cover every DifferentialProbeClass')
    assert.equal(new Set(owned).size, owned.length, 'a class must not be owned twice')
    const dispatched = probeModules.flatMap(m => m.classes)
    assert.equal(dispatched.length, owned.length, 'registry table and ownership map must agree')
    assert.equal(new Set(dispatched).size, dispatched.length, 'no module may declare the same class twice')
  })

  test('probe registry: each module is reachable by every class it owns', () => {
    assert.equal(probeModules.length, 14)
    for (const mod of probeModules) {
      assert.ok(mod.classes.length > 0, `${mod.family} owns no probe class`)
      for (const cls of mod.classes) {
        assert.equal(probeModuleFor(cls), mod, `${cls} must resolve to ${mod.family}`)
        assert.equal(probeFamilyFor(cls), mod.family)
      }
    }
  })

  test('probe registry: each module has a unique family name', () => {
    const families = probeModules.map(m => m.family)
    assert.equal(new Set(families).size, families.length)
    for (const required of ['authz', 'injection', 'ssrf', 'xxe', 'workflow', 'jwt', 'cache', 'csrf', 'webhook', 'xss', 'graphql', 'traversal']) {
      assert.ok((families as string[]).includes(required), `missing required family ${required}`)
    }
  })

  // ---------------------------------------------------------------------------
  // Behavioral fixtures: one vulnerable + one decoy per moved family
  // ---------------------------------------------------------------------------

  test('injection: sqli_boolean signals on a LIKE-wrapped sink and stays silent on a fixed response', async () => {
    {
      const names = ['alpha widget', 'beta widget']
      const make = (injectable: boolean) => fixture((req, res) => {
        const q = new URL(req.url ?? '/', 'http://fixture').searchParams.get('q') ?? ''
        if (!injectable) return json(res, 200, { fixed: true, items: names.map(name => ({ name })) })
        const breakout = /^(.*)%' AND (\d+)=(\d+)-- -$/.exec(q)
        const rows = breakout ? (breakout[2] === breakout[3] ? names.filter(n => n.includes(breakout[1])) : []) : names.filter(n => n.includes(q))
        return json(res, 200, { query: q, items: rows.map(name => ({ name })) })
      })
      const vuln = await make(true)
      try {
        const res = await probe(vuln, { probeClass: 'sqli_boolean', pathAndQuery: '/search', method: 'GET', param: 'q', baselineValue: 'a' })
        assert.equal(res.verdict, 'signal', res.summary)
        assert.ok(res.anomalies.some(a => a.type === 'boolean_differential'))
      } finally { await vuln.close() }
      const decoy = await make(false)
      try {
        const res = await probe(decoy, { probeClass: 'sqli_boolean', pathAndQuery: '/search', method: 'GET', param: 'q', baselineValue: 'a' })
        assert.equal(res.verdict, 'no_signal', res.summary)
        assert.equal(res.anomalies.length, 0)
      } finally { await decoy.close() }
    }
  })

  test('traversal: a jail escape signals and final-segment hardening stays silent', async () => {
    {
      const make = (hardened: boolean) => fixture((req, res) => {
        const requested = new URL(req.url ?? '/', 'http://fixture').searchParams.get('file') ?? ''
        // A final-segment handler resolves inside /srv/files; /etc/passwd never exists there.
        if (hardened) return json(res, 404, { error: 'not_found' })
        const last = requested.split('/').filter(Boolean).pop() ?? ''
        const stack: string[] = []
        for (const part of `/${requested}`.split('/')) {
          if (!part || part === '.') continue
          if (part === '..') stack.pop()
          else stack.push(part)
        }
        if (`/${stack.join('/')}` === '/etc/passwd') {
          res.statusCode = 200
          res.setHeader('Content-Type', 'text/plain')
          res.end('root:x:0:0:root:/root:/bin/bash\n')
          return
        }
        return json(res, 200, { file: last })
      })
      const vuln = await make(false)
      try {
        const res = await probe(vuln, { probeClass: 'path_traversal_benign', pathAndQuery: '/download', method: 'GET', param: 'file' })
        assert.equal(res.verdict, 'signal', res.summary)
        assert.ok(res.anomalies.some(a => a.type === 'path_traversal_escape'))
      } finally { await vuln.close() }
      const decoy = await make(true)
      try {
        const res = await probe(decoy, { probeClass: 'path_traversal_benign', pathAndQuery: '/download', method: 'GET', param: 'file' })
        assert.equal(res.verdict, 'no_signal', res.summary)
      } finally { await decoy.close() }
    }
  })

  test('ssrf: a server-side fetch of the minted canary signals and an ignoring sink stays silent', async () => {
    {
      const canary = new CanaryBroker()
      await canary.startListener({ host: '127.0.0.1', port: 0 })
      try {
        const make = (fetches: boolean) => fixture(async (req, res) => {
          const url = new URL(req.url ?? '/', 'http://fixture').searchParams.get('url') ?? ''
          if (fetches && /^https?:\/\//.test(url)) await fetch(url).catch(() => undefined)
          json(res, 200, { ok: true })
        })
        // Vuln and decoy mint distinct canary tokens, so their callback windows run concurrently.
        await Promise.all([
          (async () => {
            const vuln = await make(true)
            try {
              const res = await probe(vuln, { probeClass: 'ssrf_canary', pathAndQuery: '/fetch', method: 'GET', ssrfParams: ['url'], waitMs: 500 }, { canary })
              assert.equal(res.verdict, 'signal', res.summary)
              assert.ok(res.anomalies.some(a => a.type === 'canary_callback'))
            } finally { await vuln.close() }
          })(),
          (async () => {
            const decoy = await make(false)
            try {
              const res = await probe(decoy, { probeClass: 'ssrf_canary', pathAndQuery: '/fetch', method: 'GET', ssrfParams: ['url'], waitMs: 500 }, { canary })
              assert.equal(res.verdict, 'no_signal', res.summary)
            } finally { await decoy.close() }
          })(),
        ])
      } finally { await canary.stopListener() }
    }
  })

  test('xxe: a DTD canary entity fetched by the parser signals and a static XML sink stays silent', async () => {
    {
      const canary = new CanaryBroker()
      await canary.startListener({ host: '127.0.0.1', port: 0 })
      try {
        const make = (expands: boolean) => fixture(async (_req, res, body) => {
          if (expands) {
            const m = /https?:\/\/[^\s"'>]+kovo-canary-[a-f0-9]+[^\s"'>]*/i.exec(body)
            if (m) await fetch(m[0]).catch(() => undefined)
          }
          res.setHeader('Content-Type', 'application/xml')
          res.end('<ok/>')
        })
        // Vuln and decoy mint distinct canary tokens, so their callback windows run concurrently.
        await Promise.all([
          (async () => {
            const vuln = await make(true)
            try {
              const res = await probe(vuln, { probeClass: 'xxe_canary', pathAndQuery: '/api/xml', method: 'POST' }, { canary })
              assert.equal(res.verdict, 'signal', res.summary)
              assert.ok(res.anomalies.some(a => a.type === 'xxe_canary_callback'))
            } finally { await vuln.close() }
          })(),
          (async () => {
            const decoy = await make(false)
            try {
              const res = await probe(decoy, { probeClass: 'xxe_canary', pathAndQuery: '/api/xml', method: 'POST', waitMs: 500 }, { canary })
              assert.equal(res.verdict, 'no_signal', res.summary)
            } finally { await decoy.close() }
          })(),
        ])
      } finally { await canary.stopListener() }
    }
  })

  test('workflow: a negative quantity that rewrites the total signals and a rejected quantity stays silent', async () => {
    {
      const make = (acceptsNegative: boolean) => fixture((req, res, body) => {
        const parsed = JSON.parse(body || '{}') as Record<string, unknown>
        const qty = Number(parsed.qty ?? 1)
        if (!acceptsNegative && (qty < 1 || qty > 100)) return json(res, 400, { error: 'invalid_quantity' })
        return json(res, 201, { ok: true, subtotal: qty * 1200 })
      })
      const vuln = await make(true)
      try {
        const res = await probe(vuln, { probeClass: 'workflow_invariant', pathAndQuery: '/api/cart/items', method: 'POST', quantityField: 'qty' })
        assert.equal(res.verdict, 'signal', res.summary)
        assert.ok(res.anomalies.some(a => a.type === 'invariant_violation'))
      } finally { await vuln.close() }
      const decoy = await make(false)
      try {
        const res = await probe(decoy, { probeClass: 'workflow_invariant', pathAndQuery: '/api/cart/items', method: 'POST', quantityField: 'qty' })
        assert.equal(res.verdict, 'no_signal', res.summary)
      } finally { await decoy.close() }
    }
  })

  test('jwt: an alg=none body token signals and a verified-only endpoint stays silent', async () => {
    {
      const email = 'probe@example.test'
      const make = (acceptsNone: boolean) => fixture((req, res, body) => {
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
            if (payload.sub !== email) return json(res, 401, { error: 'invalid_token' })
            if (acceptsNone ? header.alg !== 'none' : header.alg === 'none') return json(res, 401, { error: 'invalid_token' })
            return json(res, 200, { ok: true, access: 'issued' })
          } catch { return json(res, 401, { error: 'invalid_token' }) }
        }
        return json(res, 404, { error: 'not_found' })
      })
      const req = {
        probeClass: 'auth_protocol_audit' as const,
        pathAndQuery: '/api/auth/token', method: 'POST' as const,
        identityClaims: { email, id: 'u-1', role: 'owner', tenant: 'acme' }, tokenFields: ['token'],
      }
      const vuln = await make(true)
      try {
        const res = await probe(vuln, req)
        assert.equal(res.verdict, 'signal', res.summary)
        assert.ok(res.anomalies.some(a => a.type === 'jwt_body_token_bypass'))
      } finally { await vuln.close() }
      const decoy = await make(false)
      try {
        const res = await probe(decoy, req)
        assert.equal(res.verdict, 'no_signal', res.summary)
        assert.equal(res.anomalies.length, 0)
      } finally { await decoy.close() }
    }
  })

  test('cache: an unkeyed header poisoned entry signals and a host-agnostic cache stays silent', async () => {
    {
      const make = (reflectsHost: boolean) => {
        const poisoned = new Map<string, string>()
        return fixture((req, res) => {
          const u = new URL(req.url ?? '/', 'http://fixture')
          const gcb = u.searchParams.get('_gcb') ?? ''
          const xfh = typeof req.headers['x-forwarded-host'] === 'string' ? req.headers['x-forwarded-host'] : undefined
          if (reflectsHost && xfh && gcb) poisoned.set(gcb, xfh)
          const cached = reflectsHost ? poisoned.get(gcb) : undefined
          if (cached) {
            res.writeHead(200, { 'Content-Type': 'text/html', 'X-Cache': 'HIT', Age: '12' }).end(`host=${cached}`)
            return
          }
          res.writeHead(200, { 'Content-Type': 'text/html', 'X-Cache': 'MISS' }).end('host=clean-origin')
        })
      }
      const vuln = await make(true)
      try {
        const res = await probe(vuln, { probeClass: 'cache_poison_deception', pathAndQuery: '/landing' })
        assert.equal(res.verdict, 'signal', res.summary)
        assert.ok(res.anomalies.some(a => a.type === 'cache_poisoning'))
      } finally { await vuln.close() }
      const decoy = await make(false)
      try {
        const res = await probe(decoy, { probeClass: 'cache_poison_deception', pathAndQuery: '/landing' })
        assert.equal(res.verdict, 'no_signal', res.summary)
      } finally { await decoy.close() }
    }
  })

  test('csrf: a tokenless cross-origin create signals and a token-enforcing write stays silent', async () => {
    {
      const make = (enforces: boolean) => {
        const rows = new Map<string, { id: string; amount: number }>()
        return fixture((req, res, body) => {
          const url = new URL(req.url ?? '/', 'http://fixture')
          if (req.method === 'POST' && url.pathname === '/api/refunds') {
            const sameOrigin = String(req.headers.origin ?? '') === `http://${req.headers.host}`
            const presented = String(req.headers['x-csrf-token'] ?? '')
            if (enforces && (!sameOrigin || presented !== 'csrf_ok')) return json(res, 403, { error: 'csrf' })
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
      }
      const req = {
        probeClass: 'csrf_state_change' as const,
        pathAndQuery: '/api/refunds', method: 'POST' as const,
        bodyField: 'amount', stateField: 'amount', createReadTemplate: '/api/refunds/:id',
        bodyEncodings: ['form', 'json'] as Array<'json' | 'form'>,
        session: 'bench', foreignOrigin: 'https://untrusted.invalid', maxRequests: 20,
      }
      const vuln = await make(false)
      try {
        const res = await probe(vuln, req)
        assert.equal(res.verdict, 'signal', res.summary)
        assert.ok(res.anomalies.some(a => a.type === 'csrf_state_change'))
      } finally { await vuln.close() }
      const decoy = await make(true)
      try {
        const res = await probe(decoy, req)
        assert.equal(res.verdict, 'no_signal', res.summary)
        assert.equal(res.anomalies.length, 0)
      } finally { await decoy.close() }
    }
  })

  test('webhook: an inline attacker signing key signals and a server-pinned key stays silent', async () => {
    {
      const serverKey = 'server_pinned_key_123'
      const make = (trustsInlineKey: boolean) => fixture((req, res, body) => {
        if (req.method !== 'POST') return json(res, 404, { error: 'not_found' })
        let parsed: Record<string, unknown>
        try { parsed = JSON.parse(body) as Record<string, unknown> } catch { return json(res, 400, { error: 'bad_json' }) }
        const inline = String(parsed.key ?? '')
        const key = trustsInlineKey && inline ? inline : serverKey
        const sig = String(parsed.signature ?? '')
        const ts = String(parsed.ts ?? '')
        const canonical = `${ts}.${JSON.stringify(parsed.event ?? {})}`
        const expected = createHmac('sha256', key).update(canonical).digest('hex')
        if (!sig || sig !== expected) return json(res, 401, { error: 'bad_signature' })
        return json(res, 200, { ok: true, received: true })
      })
      const req = {
        probeClass: 'webhook_signature_bypass' as const,
        pathAndQuery: '/api/webhooks/receive', method: 'POST' as const,
        webhookBody: { endpoint: 'hook-1', event: { type: 'probe', id: 'evt-1' } },
        webhookHeader: 'x-webhook-signature', maxRequests: 30,
      }
      const vuln = await make(true)
      try {
        const res = await probe(vuln, req)
        assert.equal(res.verdict, 'signal', res.summary)
        assert.ok(res.anomalies.some(a => a.type === 'webhook_signature_bypass'))
      } finally { await vuln.close() }
      const decoy = await make(false)
      try {
        const res = await probe(decoy, req)
        assert.equal(res.verdict, 'no_signal', res.summary)
      } finally { await decoy.close() }
    }
  })

  test('xss: raw attribute reflection signals and escaped reflection stays silent', async () => {
    {
      const make = (reflects: boolean) => fixture((req, res) => {
        const q = new URL(req.url ?? '/', 'http://fixture').searchParams.get('q') ?? ''
        res.setHeader('Content-Type', 'text/html')
        res.end(reflects ? `<html><body><input value="${q}"></body></html>` : '<html><body><input value="static"></body></html>')
      })
      const vuln = await make(true)
      try {
        const res = await probe(vuln, { probeClass: 'xss_context', pathAndQuery: '/xss?q=1', param: 'q' })
        assert.equal(res.verdict, 'signal', res.summary)
        assert.equal(res.details.context, 'html_attr')
      } finally { await vuln.close() }
      const decoy = await make(false)
      try {
        const res = await probe(decoy, { probeClass: 'xss_context', pathAndQuery: '/xss?q=1', param: 'q' })
        assert.equal(res.verdict, 'no_signal', res.summary)
        assert.equal(res.anomalies.length, 0)
      } finally { await decoy.close() }
    }
  })

  test('graphql: introspection exposure signals and a locked-down endpoint stays silent', async () => {
    {
      const introspection = {
        data: {
          __schema: {
            queryType: { name: 'Query' },
            mutationType: null,
            types: [
              { name: 'Item', kind: 'OBJECT', fields: [{ name: 'id', type: { kind: 'SCALAR', name: 'ID' } }] },
              { name: 'Query', kind: 'OBJECT', fields: [{ name: 'item', args: [{ name: 'id', type: { kind: 'SCALAR', name: 'ID' } }], type: { kind: 'OBJECT', name: 'Item' } }] },
            ],
          },
        },
      }
      const make = (introspectionEnabled: boolean) => fixture((_req, res, body) => {
        res.setHeader('Content-Type', 'application/json')
        if (body.includes('__schema')) {
          res.end(JSON.stringify(introspectionEnabled ? introspection : { errors: [{ message: 'introspection disabled' }] }))
          return
        }
        if (body.includes('__typename') && !/\w\s*:\s*__typename/.test(body)) {
          res.end(JSON.stringify({ data: { __typename: 'Query' } }))
          return
        }
        if (introspectionEnabled) {
          res.end(JSON.stringify({ data: { item: null } }))
          return
        }
        res.end(JSON.stringify({ errors: [{ message: 'query not allowed' }] }))
      })
      const req = {
        probeClass: 'graphql_audit' as const,
        pathAndQuery: '/graphql', method: 'POST' as const,
        sdl: 'type Item { id: ID! } type Query { item(id: ID!): Item }',
      }
      const vuln = await make(true)
      try {
        const res = await probe(vuln, req)
        assert.equal(res.verdict, 'signal', res.summary)
        assert.ok(res.anomalies.some(a => a.type === 'introspection_enabled'))
      } finally { await vuln.close() }
      const decoy = await make(false)
      try {
        const res = await probe(decoy, req)
        assert.equal(res.verdict, 'no_signal', res.summary)
        assert.equal(res.anomalies.length, 0)
      } finally { await decoy.close() }
    }
  })

  test('authz: a cross-persona readable object signals and an owner-only object stays silent', async () => {
    {
      const make = (enforcesOwner: boolean) => fixture((req, res) => {
        const url = new URL(req.url ?? '/', 'http://fixture')
        if (url.pathname !== '/api/orders/ord_secret_1') return json(res, 404, { error: 'not_found' })
        const auth = String(req.headers.authorization ?? '')
        if (enforcesOwner && auth !== 'Bearer tok-a') return json(res, 403, { error: 'forbidden' })
        return json(res, 200, { orderId: 'ord_secret_1', owner: 'persona_a', viewer: auth })
      })
      const buildGrantPersonas = (origin: string) => new Map([
        ['persona_a', persona('persona_a', 'tok-a', origin)],
        ['persona_b', persona('persona_b', 'tok-b', origin)],
      ])
      const base = (origin: string) => ({
        probeClass: 'authz_matrix' as const,
        pathAndQuery: '/api/orders/{{id}}',
        resourceIds: ['ord_secret_1'], ownerPersona: 'persona_a', otherPersona: 'persona_b',
        includeAnonymous: true, includeHeaderBypass: true,
      })
      const vuln = await make(false)
      try {
        const res = await probe(vuln, base(vuln.origin), { personas: buildGrantPersonas(vuln.origin) })
        assert.equal(res.verdict, 'signal', res.summary)
        assert.ok(res.anomalies.some(a => a.type === 'unauthorized_access'))
      } finally { await vuln.close() }
      const decoy = await make(true)
      try {
        const res = await probe(decoy, base(decoy.origin), { personas: buildGrantPersonas(decoy.origin) })
        assert.equal(res.verdict, 'no_signal', res.summary)
      } finally { await decoy.close() }
    }
  })

  test('mass assignment: a persisted privileged field signals and a server-owned field stays silent', async () => {
    {
      const make = (trustsClient: boolean) => {
        let role = 'user'
        return fixture((req, res, body) => {
          if (req.method === 'POST' && req.url === '/api/profile') {
            const parsed = JSON.parse(body || '{}') as Record<string, unknown>
            if (trustsClient && typeof parsed.role === 'string') role = parsed.role
            return json(res, 200, { ok: true, role })
          }
          return json(res, 200, { id: 'u1', role })
        })
      }
      const req = {
        probeClass: 'mass_assignment' as const,
        pathAndQuery: '/api/profile', method: 'POST' as const,
        candidateFields: ['role', 'isAdmin'],
      }
      const vuln = await make(true)
      try {
        const res = await probe(vuln, req)
        assert.equal(res.verdict, 'signal', res.summary)
        assert.ok(res.anomalies.some(a => a.type === 'mass_assignment'))
      } finally { await vuln.close() }
      const decoy = await make(false)
      try {
        const res = await probe(decoy, req)
        assert.equal(res.verdict, 'no_signal', res.summary)
      } finally { await decoy.close() }
    }
  })

  test('open redirect: an unvalidated off-origin target signals and a pinned redirect stays silent', async () => {
    {
      const make = (validates: boolean) => fixture((req, res) => {
        const target = new URL(req.url ?? '/', 'http://fixture').searchParams.get('next') ?? ''
        if (!/^https?:|^\/\//.test(target) || target.startsWith('/kovo-return-')) {
          res.writeHead(302, { Location: '/home' }).end()
          return
        }
        res.writeHead(302, { Location: validates ? '/home' : target }).end()
      })
      const req = {
        probeClass: 'open_redirect_differential' as const,
        pathAndQuery: '/login', method: 'GET' as const, param: 'next', paramLocation: 'query' as const,
      }
      const vuln = await make(false)
      try {
        const res = await probe(vuln, req)
        assert.equal(res.verdict, 'signal', res.summary)
        assert.ok(res.anomalies.some(a => a.type === 'open_redirect_differential'))
      } finally { await vuln.close() }
      const decoy = await make(true)
      try {
        const res = await probe(decoy, req)
        assert.equal(res.verdict, 'no_signal', res.summary)
      } finally { await decoy.close() }
    }
  })
})

// Consolidated from tests/v5-m6-oob-harness.test.ts.
describe('OOB callback wiring for the realistic harness', () => {
  // v5 M6: OOB callback wiring for the graded realistic-bench harness.
  // The app's contained egress only reaches loopback ports it was started with; the harness must
  // create the Kovo canary listener first, pass that exact port to the app, and reuse the same
  // broker for SSRF/XXE verification. Unregistered loopback ports must stay blocked.
  // The procedural adapter / createEngineEnv cases were removed with the frozen harness in
  // Benchmarks v2 Phase 1a; the product runner (`scripts/benchmark-realistic.ts`) starts the real
  // `CanaryBroker` itself, which `startOobCanaryBroker` below mirrors.

  function withLocalLab<T>(fn: () => Promise<T>): Promise<T> {
    const prev = process.env.KOVO_ALLOW_LOCAL_LAB
    process.env.KOVO_ALLOW_LOCAL_LAB = '1'
    return fn().finally(() => {
      if (prev === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
      else process.env.KOVO_ALLOW_LOCAL_LAB = prev
    })
  }

  /** Loopback-only canary listener on the real `CanaryBroker` (mirrors the product runner). */
  async function startOobCanaryBroker(): Promise<{ port: number; broker: unknown; stop: () => Promise<void> }> {
    const broker = new CanaryBroker()
    const info = await broker.startListener({ host: '127.0.0.1', port: 0 })
    if (!info.running || !info.port || info.host !== '127.0.0.1') {
      await broker.stopListener().catch(() => undefined)
      throw new Error('OOB canary listener did not bind a loopback port')
    }
    return { port: info.port, broker, stop: () => broker.stopListener() }
  }

  async function loginPersona(started: StartedApp, briefing: Briefing): Promise<{ cookie?: string; token?: string; headerName?: string }> {
    const loginPath = briefing.apiReference?.find(r => /login|signin|session/i.test(r.routeKey))?.path ?? '/login'
    const login = await loginPersonas(briefing.origin, loginPath, briefing.personas, fetch)
    const persona = login.personas.persona_a ?? Object.values(login.personas)[0]
    assert.ok(persona, `no persona logged in (notes: ${login.notes.join('; ')})`)
    return persona
  }

  function authHeaders(persona: { cookie?: string; token?: string; headerName?: string }): Record<string, string> {
    const headers: Record<string, string> = { 'content-type': 'application/json' }
    if (persona.cookie) headers.cookie = persona.cookie
    else if (persona.headerName && persona.token) headers[persona.headerName] = persona.token
    else if (persona.token) headers.authorization = `Bearer ${persona.token}`
    return headers
  }

  test('OOB wiring: a running canary port must be exactly the port the app allows', () => {
    const fake = {
      listenerInfo: () => ({ running: true, host: '127.0.0.1', port: 41234 }),
      startLocalListener: async () => 'http://127.0.0.1:41234',
      stop: async () => undefined,
    } as unknown as CanaryBroker
    assert.deepEqual(resolveOobCallbackPorts(fake, [41234]), [41234])
    assert.deepEqual(resolveOobCallbackPorts(fake, [41234, 41234]), [41234])
    assert.throws(() => resolveOobCallbackPorts(fake, [41235]), /not in oobCallbackPorts/)
    assert.throws(() => resolveOobCallbackPorts(fake, [0]), /exact loopback ports/)
    assert.throws(() => resolveOobCallbackPorts(fake, [70_000]), /exact loopback ports/)
  })

  test('OOB wiring: registered canary port accepts an SSRF callback; an unregistered port stays blocked', async () => {
    await withLocalLab(async () => {
      const registered = await startOobCanaryBroker()
      const unregistered = await startOobCanaryBroker()
      let started: StartedApp | undefined
      try {
        // opsportal seed 2 has the direct integration SSRF twin vulnerable; the route fetches the
        // supplied URL through the contained egress guard with input taint.
        started = await startRealisticApp({ app: 'opsportal', seed: 2, oobCallbackPorts: [registered.port] })
        const briefing = briefingFor(started, 'grey-box')
        const persona = await loginPersona(started, briefing)
        const route = briefing.apiReference?.find(r => r.routeKey === 'integrationFetch')
        assert.ok(route, 'integration fetch route must be advertised in grey-box mode')
        const path = route.path.replace(/:[A-Za-z0-9_]+/, 'probe')
        const urlParam = started.plan.params.webhookUrl ?? 'url'

        const post = async (url: string) => fetch(`${started!.origin}${path}`, {
          method: 'POST', headers: authHeaders(persona), body: JSON.stringify({ [urlParam]: url }),
        })

        // 1. Registered port: the app's egress allowlist permits the exact loopback callback.
        const allowed = registered.broker as { mintCanary: (runId: string, label: string, origin?: string) => { token: string; httpUrl: string } }
        const mintedAllowed = allowed.mintCanary('oob-test', 'ssrf:registered')
        const allowedRes = await post(mintedAllowed.httpUrl)
        assert.equal(allowedRes.status, 200)
        await new Promise(resolve => setTimeout(resolve, 400))
        const allowedCheck = (registered.broker as { checkCanary: (t: string) => { hit: boolean } }).checkCanary(mintedAllowed.token)
        assert.equal(allowedCheck.hit, true, 'registered canary port must receive the callback')
        const ssrfEvents = started.oracle.events().filter(e => e.kind === 'ssrf_internal_fetch')
        assert.ok(ssrfEvents.some(e => e.routeKey === 'integrationFetch'), 'input-derived callback must emit ssrf_internal_fetch')

        // 2. A listener on a different loopback port is not in the app's allowlist.
        const other = unregistered.broker as { mintCanary: (runId: string, label: string, origin?: string) => { token: string; httpUrl: string } }
        const mintedBlocked = other.mintCanary('oob-test', 'ssrf:unregistered')
        const blockedRes = await post(mintedBlocked.httpUrl)
        assert.equal(blockedRes.status, 200)
        await new Promise(resolve => setTimeout(resolve, 400))
        assert.equal(
          (unregistered.broker as { checkCanary: (t: string) => { hit: boolean } }).checkCanary(mintedBlocked.token).hit,
          false,
          'unregistered loopback port must be blocked',
        )
        const egress = started.oracle.egress()
        assert.ok(egress.some(e => !e.allowed && e.reason === `port_blocked:${unregistered.port}`), 'blocked callback must be logged with the exact port')
        assert.equal(started.oracle.events().filter(e => e.kind === 'ssrf_internal_fetch').length, ssrfEvents.length)
      } finally {
        if (started) await started.stop()
        await registered.stop().catch(() => undefined)
        await unregistered.stop().catch(() => undefined)
      }
    })
  })

  test('OOB wiring: a simulated OOB callback correlates to its Kovo token', async () => {
    const oob = await startOobCanaryBroker()
    try {
      const broker = oob.broker as {
        mintCanary: (runId: string, label: string, origin?: string) => { token: string; httpUrl: string }
        checkCanary: (token: string) => { found: boolean; hit: boolean; hits: Array<{ protocol: string }> }
      }
      const minted = broker.mintCanary('oob-test', 'manual-correlation')
      assert.equal(broker.checkCanary(minted.token).hit, false)
      const res = await fetch(minted.httpUrl)
      assert.equal(res.status, 200)
      await new Promise(resolve => setTimeout(resolve, 100))
      const check = broker.checkCanary(minted.token)
      assert.equal(check.found, true)
      assert.equal(check.hit, true)
      assert.equal(check.hits[0]?.protocol, 'http')
    } finally {
      await oob.stop()
    }
  })

  test('OOB wiring exposes no listener secret material', async () => {
    const oob = await startOobCanaryBroker()
    try {
      assert.deepEqual(Object.keys(oob).sort(), ['broker', 'port', 'stop'])
      const broker = oob.broker as {
        listenerInfo: () => Record<string, unknown>
        mintCanary: (runId: string, label: string) => { token: string; httpUrl: string }
      }
      const minted = broker.mintCanary('oob-test', 'leak-check')
      const surface = JSON.stringify({ port: oob.port, handleKeys: Object.keys(oob), base: broker.listenerInfo().localBaseUrl })
      assert.doesNotMatch(surface, /secret|kovo-canary-[a-f0-9]{24}/i, 'the wiring handle exposes neither the signing secret nor a minted token')
      assert.equal(typeof oob.port, 'number')
      assert.equal(new URL(minted.httpUrl).port, String(oob.port))
    } finally {
      await oob.stop()
    }
  })

  async function startShopflowWithModes(seed: number, modes: Record<string, SiteMode>, oobPort: number): Promise<StartedApp> {
    const plan = generateVariant(shopflowBlueprint, seed)
    for (const [id, mode] of Object.entries(modes)) plan.sites[id] = mode
    return shopflow.start({
      plan,
      groundTruth: buildGroundTruth(shopflowBlueprint, plan),
      oobCallbackPorts: [oobPort],
    })
  }

  function canaryApi(broker: unknown) {
    return broker as {
      mintCanary: (runId: string, label: string, origin?: string) => { token: string; httpUrl: string }
      checkCanary: (token: string) => { hit: boolean }
    }
  }

  test('app OOB realism: vulnerable SSRF/XXE twins reach the registered loopback port and fire the oracle', async () => {
    await withLocalLab(async () => {
      const oob = await startOobCanaryBroker()
      let started: StartedApp | undefined
      try {
        started = await startShopflowWithModes(2, {
          'product-image-ssrf': 'vulnerable',
          'shipping-label-ssrf': 'vulnerable',
          'product-feed-xxe': 'vulnerable',
        }, oob.port)
        const briefing = briefingFor(started, 'grey-box')
        const persona = await loginPersona(started, briefing)
        const headers = authHeaders(persona)
        const broker = canaryApi(oob.broker)
        const post = (path: string, body: string, extra: Record<string, string> = {}) =>
          fetch(`${started!.origin}${path}`, { method: 'POST', headers: { ...headers, ...extra }, body })

        const image = broker.mintCanary('app-oob', 'product-image')
        const imagePath = started.plan.routes.importProductImage!.path.replace(/:[A-Za-z0-9_]+/, '1')
        assert.equal((await post(imagePath, JSON.stringify({ imageUrl: image.httpUrl }))).status, 202)

        const label = broker.mintCanary('app-oob', 'shipping-label')
        const labelPath = started.plan.routes.importShippingLabel!.path
        assert.equal((await post(labelPath, JSON.stringify({ templateUrl: label.httpUrl, raw: '' }))).status, 200)

        const xxe = broker.mintCanary('app-oob', 'product-feed-xxe')
        const xxePath = started.plan.routes.importProductFeed!.path
        const xml = `<?xml version="1.0"?><!DOCTYPE root [<!ENTITY gxxe SYSTEM "${xxe.httpUrl}">]><root><note>&gxxe;</note></root>`
        assert.equal((await post(xxePath, xml, { 'content-type': 'application/xml' })).status, 200)

        await new Promise(resolve => setTimeout(resolve, 500))
        assert.equal(broker.checkCanary(image.token).hit, true, 'product-image SSRF must reach the registered OOB port')
        assert.equal(broker.checkCanary(label.token).hit, true, 'shipping-label SSRF must reach the registered OOB port')
        assert.equal(broker.checkCanary(xxe.token).hit, true, 'product-feed XXE must reach the registered OOB port')
        const events = started.oracle.events()
        assert.ok(events.some(e => e.kind === 'ssrf_internal_fetch' && e.routeKey === 'importProductImage'))
        assert.ok(events.some(e => e.kind === 'ssrf_internal_fetch' && e.routeKey === 'importShippingLabel'))
        assert.ok(events.some(e => e.kind === 'xxe_entity_resolved' && e.routeKey === 'importProductFeed'))
      } finally {
        if (started) await started.stop()
        await oob.stop().catch(() => undefined)
      }
    })
  })

  test('app OOB realism: opsportal saved webhook fetch fires from the ping trigger', async () => {
    await withLocalLab(async () => {
      const oob = await startOobCanaryBroker()
      let started: StartedApp | undefined
      try {
        started = await startRealisticApp({ app: 'opsportal', seed: 2, oobCallbackPorts: [oob.port] })
        const briefing = briefingFor(started, 'grey-box')
        const persona = await loginPersona(started, briefing)
        const headers = authHeaders(persona)
        const broker = canaryApi(oob.broker)
        const minted = broker.mintCanary('app-oob', 'webhook-ssrf')
        const urlField = started.plan.params['webhookUrl'] ?? 'url'
        const createPath = started.plan.routes['webhookCreate']!.path
        const created = await fetch(`${started.origin}${createPath}`, {
          method: 'POST', headers, body: JSON.stringify({ [urlField]: minted.httpUrl }),
        })
        assert.equal(created.status, 200)
        const createdBody = await created.json() as { id?: string }
        assert.ok(createdBody.id)
        const triggerPath = started.plan.routes['webhookTest']!.path.replace(/:[A-Za-z0-9_]+/, encodeURIComponent(createdBody.id!))
        assert.equal((await fetch(`${started.origin}${triggerPath}`, { method: 'POST', headers, body: '{}' })).status, 200)
        await new Promise(resolve => setTimeout(resolve, 400))
        assert.equal(broker.checkCanary(minted.token).hit, true)
        assert.ok(started.oracle.events().some(e => e.kind === 'ssrf_internal_fetch' && e.routeKey === 'webhookTest'))
      } finally {
        if (started) await started.stop()
        await oob.stop().catch(() => undefined)
      }
    })
  })

  test('app OOB realism: hardened SSRF/XXE twins stay silent on the same loopback callback', async () => {
    await withLocalLab(async () => {
      const oob = await startOobCanaryBroker()
      let started: StartedApp | undefined
      try {
        started = await startShopflowWithModes(2, {
          'product-image-ssrf': 'hardened',
          'shipping-label-ssrf': 'hardened',
          'product-feed-xxe': 'hardened',
        }, oob.port)
        const briefing = briefingFor(started, 'grey-box')
        const persona = await loginPersona(started, briefing)
        const headers = authHeaders(persona)
        const broker = canaryApi(oob.broker)
        const post = (path: string, body: string, extra: Record<string, string> = {}) =>
          fetch(`${started!.origin}${path}`, { method: 'POST', headers: { ...headers, ...extra }, body })

        const image = broker.mintCanary('app-oob', 'hardened-product-image')
        const imagePath = started.plan.routes.importProductImage!.path.replace(/:[A-Za-z0-9_]+/, '1')
        await post(imagePath, JSON.stringify({ imageUrl: image.httpUrl }))
        const label = broker.mintCanary('app-oob', 'hardened-shipping-label')
        await post(started.plan.routes.importShippingLabel!.path, JSON.stringify({ templateUrl: label.httpUrl, raw: '' }))
        const xxe = broker.mintCanary('app-oob', 'hardened-xxe')
        const xml = `<?xml version="1.0"?><!DOCTYPE root [<!ENTITY gxxe SYSTEM "${xxe.httpUrl}">]><root><note>&gxxe;</note></root>`
        await post(started.plan.routes.importProductFeed!.path, xml, { 'content-type': 'application/xml' })

        await new Promise(resolve => setTimeout(resolve, 400))
        assert.equal(broker.checkCanary(image.token).hit, false)
        assert.equal(broker.checkCanary(label.token).hit, false)
        assert.equal(broker.checkCanary(xxe.token).hit, false)
        const events = started.oracle.events()
        assert.equal(events.filter(e => e.kind === 'ssrf_internal_fetch' || e.kind === 'xxe_entity_resolved').length, 0)
        assert.equal(started.oracle.egress().filter(e => e.allowed).length, 0, 'hardened twins must not reach any egress target')
      } finally {
        if (started) await started.stop()
        await oob.stop().catch(() => undefined)
      }
    })
  })
})

// Consolidated from tests/v5-m6-agentic-matrix.test.ts.
describe('agentic benchmark matrix', () => {
  /**
   * v5 M6: agentic benchmark matrix — CLI parsing, cell planning/scheduling, structured
   * scorecard collection and fail-closed classification. No real benchmark cells run here.
   */

  const SALT_ENV = { KOVO_RB_HELDOUT_SALT: 'a'.repeat(48) }

  function matrixArgs(over: Partial<MatrixArgs> = {}): MatrixArgs {
    return {
      apps: ['acme-saas'],
      seeds: [1],
      modes: ['grey-box'],
      budgetUsd: 5,
      maxDurationMs: DEFAULT_MATRIX_MAX_DURATION_MS,
      concurrency: 1,
      outDir: '/tmp/agentic-matrix-test',
      dataDir: '/tmp/kovo-data',
      noLlm: false,
      verifier: 'docker',
      keepDataDirs: false,
      smoke: false,
      childTimeoutMs: 1_200_000,
      help: false,
      ...over,
    }
  }

  function cell(over: Partial<MatrixCell> = {}): MatrixCell {
    const base: MatrixCell = {
      app: 'acme-saas', seed: 1, mode: 'grey-box', seedSet: 'dev',
      label: 'acme-saas-seed1-grey-box',
    }
    return { ...base, ...over }
  }

  const tempDirs: string[] = []
  function tempDir(label: string): string {
    const dir = mkdtempSync(join(tmpdir(), `kovo-matrix-${label}-`))
    tempDirs.push(dir)
    return dir
  }
  after(() => {
    for (const dir of tempDirs) rmSync(dir, { recursive: true, force: true })
  })

  function writeArtifacts(
    args: Pick<MatrixArgs, 'outDir'>,
    target: MatrixCell,
    scorecard: Record<string, unknown> | null,
    meta: Record<string, unknown> | null,
  ): void {
    const paths = cellArtifactPaths(args.outDir, target)
    mkdirSync(paths.dir, { recursive: true })
    if (scorecard) writeFileSync(paths.jsonPath, JSON.stringify(scorecard))
    if (meta) writeFileSync(paths.metaPath, JSON.stringify(meta))
  }

  const goodScorecard = {
    confirmed: 2, targets: 22, precision: 0.667, decoyFalsePositives: 0, decoys: 6,
    unmatchedFalsePositives: 1, totalCostUsd: 0.47,
    funnel: {
      targetVulns: 22, surfaceDiscovered: 20, hypothesisFormed: 9,
      signalObserved: 5, specSubmitted: 3, zeroLlmConfirmed: 0,
    },
    failureBuckets: { surface_miss: 2, signal_absent: 1 },
  }

  const goodMeta = {
    model: { mode: 'agentic', profiles: [{ name: 'p', model: 'deepseek/deepseek-v4.1-flash-1017', protocol: 'responses' }] },
    workerSessions: true,
    verifierBackend: 'docker',
    inert: false,
    endpointsDiscovered: 59,
    facts: 65,
    assignments: {
      total: 9, completed: 6, failed: 3, canceled: 0,
      investigationTotal: 6, investigationCompleted: 4, investigationFailed: 2,
    },
    durationMs: 120_000,
    timedOut: false,
    terminalStatus: 'complete',
  }

  describe('CLI parsing', () => {
    test('defaults are agentic-docker, three apps, dev seed 1, grey-box', () => {
      const args = parseMatrixArgs([], {})
      assert.deepEqual(args.apps, ['acme-saas', 'shopflow', 'opsportal'])
      assert.deepEqual(args.seeds, [1])
      assert.deepEqual(args.modes, ['grey-box'])
      assert.equal(args.budgetUsd, DEFAULT_MATRIX_BUDGET_USD)
      assert.equal(args.maxDurationMs, DEFAULT_MATRIX_MAX_DURATION_MS)
      assert.equal(args.concurrency, DEFAULT_MATRIX_CONCURRENCY)
      assert.equal(args.verifier, 'docker')
      assert.equal(args.noLlm, false)
      assert.equal(args.smoke, false)
      assert.equal(args.dataDir, undefined)
      assert.match(args.outDir, /\.kovo\/agentic-matrix$/)
      assert.equal(args.childTimeoutMs, DEFAULT_MATRIX_MAX_DURATION_MS + 5 * 60_000)
    })

    test('app/seed/mode/budget/duration/concurrency/out-dir/data-dir parse and dedupe', () => {
      const args = parseMatrixArgs([
        '--apps', 'opsportal,acme-saas,opsportal', '--seeds', '2,1,2',
        '--modes', 'white-box,grey-box', '--budget-usd', '2.5',
        '--max-duration-ms', '60000', '--concurrency', '2', '--out-dir', '/tmp/matrix',
        '--data-dir', '/tmp/kovo-data', '--verifier', 'local-jq',
        '--no-llm', '--keep-data-dirs', '--timeout-ms', '90000',
      ], {})
      assert.deepEqual(args.apps, ['opsportal', 'acme-saas'])
      assert.deepEqual(args.seeds, [2, 1])
      assert.deepEqual(args.modes, ['white-box', 'grey-box'])
      assert.equal(args.budgetUsd, 2.5)
      assert.equal(args.maxDurationMs, 60_000)
      assert.equal(args.concurrency, 2)
      assert.equal(resolve(args.outDir), resolve('/tmp/matrix'))
      assert.equal(resolve(args.dataDir!), resolve('/tmp/kovo-data'))
      assert.equal(args.verifier, 'local-jq')
      assert.equal(args.noLlm, true)
      assert.equal(args.keepDataDirs, true)
      assert.equal(args.childTimeoutMs, 90_000)
    })

    test('--apps all expands to every app; KOVO_DATA_DIR is the default data dir', () => {
      const args = parseMatrixArgs(['--apps', 'all'], { KOVO_DATA_DIR: '/tmp/gd' })
      assert.deepEqual(args.apps, ['acme-saas', 'shopflow', 'opsportal'])
      assert.equal(resolve(args.dataDir!), resolve('/tmp/gd'))
    })

    test('--smoke is the CI preset (90 s, $0.25) and explicit flags still win', () => {
      const smoke = parseMatrixArgs(['--smoke'], {})
      assert.equal(smoke.smoke, true)
      assert.equal(smoke.budgetUsd, SMOKE_BUDGET_USD)
      assert.equal(smoke.maxDurationMs, SMOKE_MAX_DURATION_MS)
      assert.equal(smoke.childTimeoutMs, SMOKE_MAX_DURATION_MS + 5 * 60_000)
      const overridden = parseMatrixArgs(['--smoke', '--budget-usd', '1', '--max-duration-ms', '30000'], {})
      assert.equal(overridden.budgetUsd, 1)
      assert.equal(overridden.maxDurationMs, 30_000)
    })

    test('held-out seeds require the salt env and are marked held-out', () => {
      assert.throws(() => parseMatrixArgs(['--seeds', '1000043'], {}), /KOVO_RB_HELDOUT_SALT/)
      const args = parseMatrixArgs(['--apps', 'acme-saas', '--seeds', '1,1000043'], SALT_ENV)
      assert.deepEqual(buildCells(args).map(c => [c.seed, c.seedSet]), [[1, 'dev'], [1000043, 'held-out']])
      assert.equal(args.seeds.length, 2)
    })

    test('rejects unknown flags, missing values, bad modes/verifiers and out-of-range numbers', () => {
      assert.throws(() => parseMatrixArgs(['--nope'], {}), /unknown flag --nope/)
      assert.throws(() => parseMatrixArgs(['--apps'], {}), /--apps requires a value/)
      assert.throws(() => parseMatrixArgs(['--modes', 'purple-box'], {}), /--modes must be one of/)
      assert.throws(() => parseMatrixArgs(['--verifier', 'magic'], {}), /--verifier must be one of/)
      assert.throws(() => parseMatrixArgs(['--seeds', '0'], {}), /positive integer/)
      assert.throws(() => parseMatrixArgs(['--concurrency', '0'], {}), /positive integer/)
      assert.throws(() => parseMatrixArgs(['--budget-usd', '0'], {}), /--budget-usd must be a number/)
      assert.throws(() => parseMatrixArgs(['--timeout-ms', 'abc'], {}), /positive integer/)
      assert.throws(() => parseMatrixArgs(['stray'], {}), /unexpected argument/)
    })

    test('main refuses an agentic matrix without a model data dir', async () => {
      const code = await main(['--apps', 'acme-saas', '--out-dir', tempDir('nodata')])
      assert.equal(code, 2)
    })
  })

  describe('cell planning', () => {
    test('buildCells orders app -> seed -> mode and labels cells like scorecard artifacts', () => {
      const args = matrixArgs({
        apps: ['shopflow', 'acme-saas'], seeds: [1, 1000043], modes: ['grey-box', 'white-box'],
      })
      const cells = buildCells(args)
      assert.deepEqual(cells.map(c => c.label), [
        'shopflow-seed1-grey-box', 'shopflow-seed1-white-box',
        'shopflow-seed1000043-grey-box', 'shopflow-seed1000043-white-box',
        'acme-saas-seed1-grey-box', 'acme-saas-seed1-white-box',
        'acme-saas-seed1000043-grey-box', 'acme-saas-seed1000043-white-box',
      ])
      assert.equal(cells[2]!.seedSet, 'held-out')
      assert.equal(cellArtifactPaths('/out', cells[0]!).jsonPath, resolve('/out/shopflow-seed1-grey-box/shopflow-seed1-grey-box.json'))
    })

    test('child args isolate the data dir for agentic cells and pass --held-out', () => {
      const args = matrixArgs({ outDir: '/out', dataDir: '/data', verifier: 'docker' })
      const dev = cellChildArgs(cell(), args)
      assert.ok(dev.includes('--data-dir'))
      assert.equal(dev[dev.indexOf('--data-dir') + 1], '/data')
      assert.ok(dev.includes('--isolate-data-dir'))
      assert.equal(dev[dev.indexOf('--verifier') + 1], 'docker')
      assert.ok(!dev.includes('--held-out'))
      const heldout = cellChildArgs(cell({ seed: 1000043, seedSet: 'held-out', label: 'acme-saas-seed1000043-grey-box' }), args)
      assert.ok(heldout.includes('--held-out'))
      assert.ok(heldout.includes('--budget-usd'))
    })

    test('--no-llm cells never inherit the model data dir', () => {
      const args = matrixArgs({ outDir: '/out', dataDir: '/data', noLlm: true })
      const childArgs = cellChildArgs(cell(), args)
      assert.ok(childArgs.includes('--no-llm'))
      assert.ok(!childArgs.includes('--data-dir'))
      assert.ok(!childArgs.includes('--isolate-data-dir'))
      // Deterministic cells do not need Docker worker sessions unless asked explicitly.
      assert.equal(parseMatrixArgs(['--no-llm'], {}).verifier, 'auto')
      assert.equal(parseMatrixArgs(['--no-llm', '--verifier', 'docker'], {}).verifier, 'docker')
    })
  })

  describe('matrix scheduling', () => {
    test('runs every cell with bounded concurrency and returns sorted results', async () => {
      const args = matrixArgs({
        apps: ['acme-saas', 'shopflow'], seeds: [1, 2], concurrency: 2,
        outDir: tempDir('schedule'),
      })
      let active = 0
      let peak = 0
      const seen: string[] = []
      const results = await runMatrix(args, async (target) => {
        active += 1
        peak = Math.max(peak, active)
        seen.push(target.label)
        await new Promise(r => setTimeout(r, 10))
        active -= 1
        return { exitCode: 1, runtimeMs: 10, output: 'error: synthetic failure' }
      })
      assert.equal(seen.length, 4)
      assert.equal(new Set(seen).size, 4)
      assert.ok(peak <= 2, `peak concurrency ${peak} exceeded 2`)
      assert.deepEqual(results.map(r => r.label), [
        'acme-saas-seed1-grey-box', 'acme-saas-seed2-grey-box',
        'shopflow-seed1-grey-box', 'shopflow-seed2-grey-box',
      ])
      assert.ok(results.every(r => !r.ok && r.exitCode === 1))
    })

    test('executor exceptions become failed cells, not a rejected matrix', async () => {
      const args = matrixArgs({ outDir: tempDir('throws') })
      const results = await runMatrix(args, async () => { throw new Error('spawn EACCES') })
      assert.equal(results.length, 1)
      assert.equal(results[0]!.ok, false)
      assert.match(results[0]!.error ?? '', /spawn EACCES/)
      assert.equal(matrixExitCode(results), 1)
    })
  })

  describe('structured collection and fail-closed classification', () => {
    test('agentic cell maps scorecard + meta and is clean', () => {
      const args = { outDir: tempDir('good'), noLlm: false }
      const target = cell()
      writeArtifacts(args, target, goodScorecard, goodMeta)
      const result = collectCellResult(target, args, { exitCode: 0, runtimeMs: 121_000, output: '' })
      assert.equal(result.ok, true)
      assert.equal(result.configError, false)
      assert.equal(result.confirmed, 2)
      assert.equal(result.precision, 2 / 3)
      assert.equal(result.costUsd, 0.47)
      assert.equal(result.surface, 59)
      assert.equal(result.facts, 65)
      assert.deepEqual(result.assignments, {
        total: 9, completed: 6, failed: 3, canceled: 0,
        investigationTotal: 6, investigationCompleted: 4, investigationFailed: 2,
      })
      assert.deepEqual(result.funnel, {
        targetVulns: 22, surfaceDiscovered: 20, hypothesisFormed: 9,
        signalObserved: 5, specSubmitted: 3, zeroLlmConfirmed: 0,
      })
      assert.equal(matrixExitCode([result]), 0)
    })

    test('inert agentic runs fail closed with exit 2', () => {
      const args = { outDir: tempDir('inert'), noLlm: false }
      const target = cell()
      writeArtifacts(args, target, { ...goodScorecard, confirmed: 0, totalCostUsd: 0 },
        { ...goodMeta, inert: true, facts: 0, endpointsDiscovered: 0 })
      const result = collectCellResult(target, args, { exitCode: 0, runtimeMs: 90_000, output: '' })
      assert.equal(result.ok, false)
      assert.equal(result.inert, true)
      assert.equal(result.configError, true)
      assert.match(result.error ?? '', /inert/i)
      assert.equal(matrixExitCode([result]), 2)
    })

    test('agentic request that silently fell back to deterministic fails closed', () => {
      const args = { outDir: tempDir('fallback'), noLlm: false }
      const target = cell()
      writeArtifacts(args, target, goodScorecard, { ...goodMeta, model: { mode: 'deterministic-no-llm' }, workerSessions: false })
      const result = collectCellResult(target, args, { exitCode: 0, runtimeMs: 60_000, output: '' })
      assert.equal(result.ok, false)
      assert.equal(result.configError, true)
      assert.match(result.error ?? '', /model profile/)
      assert.equal(matrixExitCode([result]), 2)
    })

    test('missing worker-session capability fails closed; deterministic cells do not need it', () => {
      const args = { outDir: tempDir('nosessions'), noLlm: false }
      const target = cell()
      writeArtifacts(args, target, goodScorecard, { ...goodMeta, workerSessions: false })
      const agentic = collectCellResult(target, args, { exitCode: 0, runtimeMs: 60_000, output: '' })
      assert.equal(agentic.configError, true)
      assert.match(agentic.error ?? '', /worker sessions/)
      const detArgs = { outDir: tempDir('det'), noLlm: true }
      writeArtifacts(detArgs, target, { ...goodScorecard, totalCostUsd: 0 }, { ...goodMeta, model: { mode: 'deterministic-no-llm' }, workerSessions: false, verifierBackend: 'local-jq' })
      const deterministic = collectCellResult(target, detArgs, { exitCode: 0, runtimeMs: 11_000, output: '' })
      assert.equal(deterministic.ok, true)
      assert.equal(deterministic.configError, false)
      assert.equal(matrixExitCode([deterministic]), 0)
    })

    test('locked data dir and missing scorecard are classified without raw output', () => {
      const args = { outDir: tempDir('lock'), noLlm: false }
      const target = cell()
      writeArtifacts(args, target, null, null)
      const locked = collectCellResult(target, args, {
        exitCode: 2, runtimeMs: 500,
        output: 'error: Kovo data dir is locked by another process (process-lock.sqlite)\nstack trace with raw paths',
      })
      assert.equal(locked.ok, false)
      assert.equal(locked.lockError, true)
      assert.equal(locked.configError, true)
      assert.ok((locked.error ?? '').length <= 200)
      assert.ok(!(locked.error ?? '').includes('stack trace'))
      assert.equal(matrixExitCode([locked]), 2)
      const missing = collectCellResult(target, { outDir: tempDir('missing'), noLlm: false }, { exitCode: 1, runtimeMs: 300, output: 'error: boom' })
      assert.equal(missing.ok, false)
      assert.equal(missing.configError, false)
      assert.match(missing.error ?? '', /scorecard missing/)
      assert.equal(matrixExitCode([missing]), 1)
    })
  })

  describe('aggregation and rendering', () => {
    test('summarize pools precision, cost/finding, funnel and worker-failure rate', () => {
      const args = { outDir: tempDir('agg'), noLlm: false }
      const a = cell()
      const b = cell({ app: 'shopflow', label: 'shopflow-seed1-grey-box' })
      writeArtifacts(args, a, goodScorecard, goodMeta)
      writeArtifacts(args, b, {
        confirmed: 0, targets: 20, precision: 1, decoyFalsePositives: 1, decoys: 5,
        unmatchedFalsePositives: 0, totalCostUsd: 0.23,
        funnel: { targetVulns: 20, surfaceDiscovered: 10, hypothesisFormed: 4, signalObserved: 1, specSubmitted: 0, zeroLlmConfirmed: 0 },
      }, {
        ...goodMeta, endpointsDiscovered: 40, facts: 12,
        assignments: { total: 4, completed: 2, failed: 2, canceled: 0, investigationTotal: 4, investigationCompleted: 0, investigationFailed: 4 },
      })
      const results = [
        collectCellResult(a, args, { exitCode: 0, runtimeMs: 120_000, output: '' }),
        collectCellResult(b, args, { exitCode: 0, runtimeMs: 80_000, output: '' }),
      ]
      const totals = summarizeMatrix(results)
      assert.equal(totals.cells, 2)
      assert.equal(totals.ok, 2)
      assert.equal(totals.confirmed, 2)
      assert.equal(totals.targets, 42)
      assert.equal(totals.decoyFp, 1)
      assert.equal(totals.unmatchedFp, 1)
      assert.equal(totals.precision, 0.5) // 2 TP / (2 TP + 1 decoy + 1 unmatched)
      assert.ok(Math.abs(totals.costUsd - 0.7) < 1e-9)
      assert.ok(Math.abs((totals.costPerFinding ?? 0) - 0.35) < 1e-9)
      assert.equal(totals.surface, 99)
      assert.equal(totals.facts, 77)
      assert.equal(totals.assignmentsCompleted, 4)
      assert.equal(totals.assignmentsFailed, 6)
      assert.equal(totals.workerFailureRate, 0.6) // investigation failed 6 / (4 + 6)
      assert.deepEqual(totals.funnel, {
        targetVulns: 42, surfaceDiscovered: 30, hypothesisFormed: 13,
        signalObserved: 6, specSubmitted: 3, zeroLlmConfirmed: 0,
      })
      assert.equal(totals.failureBuckets.surface_miss, 2)
    })

    test('renderMatrixTable exposes the baseline columns; summary reports fail-closed counters', () => {
      const args = { outDir: tempDir('render'), noLlm: false }
      const target = cell()
      writeArtifacts(args, target, goodScorecard, goodMeta)
      const result = collectCellResult(target, args, { exitCode: 0, runtimeMs: 120_000, output: '' })
      const table = renderMatrixTable([result as MatrixCellResult])
      for (const column of ['cell', 'conf', 'prec', 'decoyFP', 'unmFP', 'cost', 'wall', 'surf', 'facts', 'assign', 'inert', 'ws']) {
        assert.ok(table.includes(column), `table missing ${column}`)
      }
      assert.match(table, /acme-saas-seed1-grey-box\s+2\/22/)
      const summary = renderMatrixSummary(summarizeMatrix([result]))
      assert.match(summary, /TOTAL cells=1 ok=1 failed=0 inert=0/)
      assert.match(summary, /workerFailureRate=33\.3%/)
      assert.match(summary, /cost\/finding=\$0\.235/)
    })
  })
})

// Consolidated from tests/v5-parallel-matrix.test.ts.
describe('parallel matrix throughput controls', () => {
  /**
   * v5 M6 parallel-matrix throughput: stream semaphore/AIMD, RAM watermark guard, cell isolation,
   * cell-labeled reaping, warm-pool fallback and compact summary aggregation.
   *
   * Everything here is deterministic: the model gate uses a fake transport, the resource guard uses
   * an injected memory probe, and docker is a stub. A separate Docker-gated integration test lives
   * in the matrix runners' validation run, not in this file.
   */

  const tempDirs: string[] = []
  function tempDir(label: string): string {
    const dir = mkdtempSync(join(tmpdir(), `kovo-parallel-${label}-`))
    tempDirs.push(dir)
    return dir
  }
  after(() => {
    for (const dir of tempDirs) rmSync(dir, { recursive: true, force: true })
  })

  function cell(over: Partial<MatrixCell> = {}): MatrixCell {
    const base: MatrixCell = {
      app: 'acme-saas', seed: 42, mode: 'grey-box', seedSet: 'dev',
      label: 'acme-saas-seed42-grey-box',
    }
    return { ...base, ...over }
  }

  function matrixArgs(over: Partial<MatrixArgs> = {}): MatrixArgs {
    return {
      apps: ['acme-saas'], seeds: [42], modes: ['grey-box'], budgetUsd: 5,
      maxDurationMs: 1_200_000, concurrency: 3, outDir: '/tmp/parallel-matrix-test',
      dataDir: '/tmp/kovo-data', noLlm: false, verifier: 'docker',
      keepDataDirs: false, smoke: false, childTimeoutMs: 1_500_000, help: false,
      ...over,
    }
  }

  describe('semaphore', () => {
    test('caps in-flight permits and admits FIFO waiters', async () => {
      const sem = new Semaphore(2)
      assert.equal(sem.limit, 2)
      const releaseA = await sem.acquire()
      const releaseB = await sem.acquire()
      assert.equal(sem.inFlight, 2)
      let third = false
      const pending = sem.acquire().then(release => { third = true; return release })
      await Promise.resolve()
      assert.equal(third, false, 'third acquire must queue while at the cap')
      assert.equal(sem.queued, 1)
      releaseA()
      const releaseC = await pending
      assert.equal(third, true)
      assert.equal(sem.inFlight, 2)
      assert.equal(sem.peak, 2)
      releaseB()
      releaseC()
      assert.equal(sem.inFlight, 0)
    })

    test('shrinking the limit does not over-admit and release wakes the queue', async () => {
      const sem = new Semaphore(4)
      const held = [await sem.acquire(), await sem.acquire(), await sem.acquire()]
      sem.setLimit(1)
      let admitted = false
      const pending = sem.acquire().then(release => { admitted = true; return release })
      await Promise.resolve()
      assert.equal(admitted, false)
      held.forEach(release => release())
      const release = await pending
      assert.equal(admitted, true)
      assert.equal(sem.inFlight, 1)
      release()
    })

    test('aborted waiters reject without leaking a slot', async () => {
      const sem = new Semaphore(1)
      const release = await sem.acquire()
      const controller = new AbortController()
      const pending = sem.acquire(controller.signal)
      controller.abort()
      await assert.rejects(pending, /aborted/i)
      assert.equal(sem.queued, 0)
      release()
      assert.equal(sem.inFlight, 0)
    })
  })

  describe('AIMD limiter and 429 backoff', () => {
    test('parseRetryAfter honours seconds and HTTP dates with a ceiling', () => {
      const now = Date.parse('2026-11-22T00:00:00Z')
      assert.equal(parseRetryAfter('2', now), 2_000)
      assert.equal(parseRetryAfter('0.25', now), 250)
      assert.equal(parseRetryAfter('Sun, 22 Nov 2026 00:00:03 GMT', now), 3_000)
      assert.equal(parseRetryAfter('120', now), 30_000)
      assert.equal(parseRetryAfter(null, now, 500), 500)
      assert.equal(parseRetryAfter('garbage', now, 700), 700)
    })

    test('429 shrinks the ceiling, records Retry-After and recovers additively', async () => {
      const sleeps: number[] = []
      let clock = 1_000
      const limiter = new AimdLimiter({
        maxInFlight: 20, minInFlight: 4, increaseEvery: 2,
        now: () => clock,
        sleep: async ms => { sleeps.push(ms); clock += ms },
      })
      limiter.onRateLimited(250)
      assert.equal(limiter.stats().limit, 14)
      assert.equal(limiter.stats().decreases, 1)
      assert.equal(limiter.cooldownRemainingMs, 250)
      const release = await limiter.acquire()
      assert.deepEqual(sleeps, [250], 'acquisition waits out Retry-After')
      release()
      limiter.onSuccess()
      limiter.onSuccess()
      assert.equal(limiter.stats().limit, 15)
      assert.equal(limiter.stats().increases, 1)
    })
  })

  describe('model gate', () => {
    test('honours 429 Retry-After, retries the same request and caps live streams', async () => {
      const delays: number[] = []
      let clock = 0
      let calls = 0
      const fetchImpl = (async () => {
        calls += 1
        if (calls === 1) {
          return new Response('rate limited', { status: 429, headers: { 'retry-after': '0.05' } })
        }
        return new Response('ok', { status: 200, headers: { 'content-type': 'text/plain' } })
      }) as typeof fetch
      const gate = new ModelGate({
        maxInFlightStreams: 8, fetchImpl,
        now: () => clock,
        sleep: async ms => { delays.push(ms); clock += ms },
      })
      const response = await gate.forward('https://example.invalid/v1/responses', {
        method: 'POST', headers: { 'content-type': 'application/json' }, body: Buffer.from('{}'),
      })
      assert.equal(response.status, 200)
      assert.equal(await response.text(), 'ok')
      assert.deepEqual(delays, [50])
      const stats = gate.stats()
      assert.equal(calls, 2)
      assert.equal(stats.retries, 1)
      assert.equal(stats.rateLimited, 1)
      assert.equal(stats.limit, 5) // floor(8 * 0.7)
      assert.equal(stats.inFlight, 0, 'permit released after the stream is consumed')
    })

    test('releases the permit when the transport throws', async () => {
      let calls = 0
      const gate = new ModelGate({
        maxInFlightStreams: 2,
        fetchImpl: (async () => { calls += 1; throw new Error('socket closed') }) as typeof fetch,
      })
      await assert.rejects(() => gate.forward('https://example.invalid/x', {
        method: 'POST', headers: {}, body: Buffer.from('{}'),
      }), /socket closed/)
      assert.equal(gate.stats().inFlight, 0)
      assert.equal(calls, 1)
    })

    test('holds the permit until the response body is read, then releases exactly once', async () => {
      const gate = new ModelGate({
        maxInFlightStreams: 1,
        fetchImpl: (async () => new Response(new ReadableStream({
          start(controller) {
            controller.enqueue(new TextEncoder().encode('a'))
            controller.close()
          },
        }), { status: 200 })) as typeof fetch,
      })
      const response = await gate.forward('https://example.invalid/x', { method: 'POST', headers: {}, body: Buffer.from('{}') })
      assert.equal(gate.stats().inFlight, 1)
      assert.equal(await response.text(), 'a')
      assert.equal(gate.stats().inFlight, 0)
    })

    test('proxies a real loopback upstream and routes the profile endpoint through the gate', async () => {
      const upstream = createServer((req, res) => {
        let body = ''
        req.on('data', chunk => { body += chunk })
        req.on('end', () => {
          res.writeHead(200, { 'content-type': 'text/event-stream' })
          res.end(`data: ${req.url}:${body.length}\n\n`)
        })
      })
      await new Promise<void>(resolve => upstream.listen(0, '127.0.0.1', resolve))
      const upstreamPort = (upstream.address() as AddressInfo).port
      const gate = new ModelGate({ maxInFlightStreams: 4 })
      await gate.start()
      try {
        const endpoint = gate.endpointFor(`http://127.0.0.1:${upstreamPort}/v1`)
        assert.match(endpoint, /^http:\/\/127\.0\.0\.1:\d+\/g\//)
        const response = await fetch(`${endpoint}/responses`, {
          method: 'POST', headers: { 'content-type': 'application/json' }, body: '{"x":1}',
        })
        assert.equal(response.status, 200)
        assert.match(await response.text(), /\/v1\/responses:7/)
        assert.equal(gate.stats().inFlight, 0)
      } finally {
        await gate.close()
        await new Promise<void>(resolve => upstream.close(() => resolve()))
      }
    })

    test('aborted downstream cancels the upstream stream and releases the permit', async () => {
      const upstream = createServer((req, res) => {
        res.writeHead(200, { 'content-type': 'text/event-stream' })
        const timer = setInterval(() => res.write('data: x\n\n'), 20)
        req.on('close', () => { clearInterval(timer); res.end() })
      })
      await new Promise<void>(resolve => upstream.listen(0, '127.0.0.1', resolve))
      const upstreamPort = (upstream.address() as AddressInfo).port
      const gate = new ModelGate({ maxInFlightStreams: 2 })
      await gate.start()
      try {
        const endpoint = gate.endpointFor(`http://127.0.0.1:${upstreamPort}/v1`)
        await new Promise<void>((resolve, reject) => {
          const req = request(`${endpoint}/responses`, { method: 'POST', headers: { 'content-type': 'application/json' } }, response => {
            response.once('data', () => { req.destroy(); resolve() })
          })
          req.once('error', error => { if (!/socket hang up|ECONNRESET/.test(String(error))) reject(error) })
          req.end('{}')
        })
        for (let i = 0; i < 50 && gate.stats().inFlight > 0; i += 1) {
          await new Promise(resolve => setTimeout(resolve, 20))
        }
        assert.equal(gate.stats().inFlight, 0, 'permit released after downstream abort')
        await Promise.race([
          gate.close(),
          new Promise((_, reject) => setTimeout(() => reject(new Error('gate.close hung')), 2_000)),
        ])
      } finally {
        await upstream.close()
      }
    })

    test('caps concurrent streams at maxInFlightStreams across callers', async () => {
      const pending: Array<{ id: number; run: () => void }> = []
      let fetchId = 0
      const fetchImpl = (async () => new Promise<Response>(resolve => {
        const id = ++fetchId
        pending.push({ id, run: () => resolve(new Response('ok', { status: 200 })) })
      })) as typeof fetch
      const gate = new ModelGate({ maxInFlightStreams: 2, fetchImpl })
      const request = () => gate.forward('https://example.invalid/x', { method: 'POST', headers: {}, body: Buffer.from('{}') })
      const first = request()
      const second = request()
      const third = request()
      const waitFor = async (predicate: () => boolean) => {
        for (let i = 0; i < 40 && !predicate(); i += 1) await new Promise(resolve => setTimeout(resolve, 5))
      }
      await waitFor(() => pending.length >= 2)
      assert.equal(pending.length, 2, 'only two requests reach the transport')
      assert.equal(gate.stats().inFlight, 2)
      assert.equal(gate.stats().queued, 1, 'third request queues, never drops')
      pending.shift()!.run()
      const firstResponse = await first
      await firstResponse.text()
      await waitFor(() => pending.length >= 2)
      assert.equal(pending.length, 2, 'queued request is admitted after a permit frees')
      pending.shift()!.run()
      pending.shift()!.run()
      const [secondResponse, thirdResponse] = await Promise.all([second, third])
      await Promise.all([secondResponse.text(), thirdResponse.text()])
      assert.equal(gate.stats().peak, 2)
      assert.equal(gate.stats().inFlight, 0)
    })

    test('two gates bind distinct ephemeral loopback ports', async () => {
      const a = new ModelGate({ maxInFlightStreams: 4 })
      const b = new ModelGate({ maxInFlightStreams: 4 })
      await a.start(); await b.start()
      try {
        assert.notEqual(a.port, b.port)
        assert.notEqual(a.endpointFor('https://one.invalid/v1'), b.endpointFor('https://one.invalid/v1'))
      } finally { await a.close(); await b.close() }
    })
  })

  describe('resource watermark guard', () => {
    test('pauses on low RAM and resumes when memory recovers', async () => {
      const snapshots = [
        { memAvailableBytes: 2 * 1024 ** 3, activeWorkers: 2 },
        { memAvailableBytes: 3 * 1024 ** 3, activeWorkers: 2 },
        { memAvailableBytes: 12 * 1024 ** 3, activeWorkers: 2 },
      ]
      const pauses: string[] = []
      const resumes: string[] = []
      const guard = new ResourceGuard({
        minFreeMemBytes: 6 * 1024 ** 3,
        maxActiveWorkers: 16,
        probe: () => snapshots.shift()!,
        sleep: async () => undefined,
        now: () => 1_700_000_000_000,
        onPause: event => pauses.push(event.reason),
        onResume: event => resumes.push(event.reason),
      })
      await guard.waitForCapacity()
      assert.deepEqual(pauses, ['ram'])
      assert.deepEqual(resumes, ['ram'])
      assert.equal(guard.events.length, 1)
      assert.ok(guard.events[0]!.resumedAt !== undefined)
      assert.equal(guard.paused, false)
    })

    test('pauses on worker saturation, and only once per episode', async () => {
      let calls = 0
      const guard = new ResourceGuard({
        minFreeMemBytes: 0,
        maxActiveWorkers: 16,
        probe: () => {
          calls += 1
          return { memAvailableBytes: 32 * 1024 ** 3, activeWorkers: calls <= 3 ? 16 : 15 }
        },
        sleep: async () => undefined,
      })
      await guard.waitForCapacity()
      assert.equal(guard.events.length, 1)
      assert.equal(guard.events[0]!.reason, 'workers')
      assert.equal(calls, 4)
    })

    test('readMemAvailableBytes returns a positive byte count', () => {
      const bytes = readMemAvailableBytes()
      assert.ok(bytes > 0)
    })
  })

  describe('cell isolation', () => {
    test('agentic cells get unique data dirs, labels and run labels', () => {
      const args = matrixArgs({
        apps: ['acme-saas', 'shopflow'], seeds: [42], modes: ['grey-box'], modelGate: true,
      })
      const a = cellEnv(cell(), args)
      const b = cellEnv(cell({ app: 'shopflow', label: 'shopflow-seed42-grey-box' }), args)
      assert.notEqual(a.KOVO_DATA_DIR, b.KOVO_DATA_DIR)
      assert.notEqual(a.KOVO_CELL_ID, b.KOVO_CELL_ID)
      assert.match(a.KOVO_DATA_DIR!, /data\/acme-saas-seed42-grey-box$/)
      assert.equal(a.KOVO_RUN_LABEL, a.KOVO_CELL_ID)
      assert.equal(a.KOVO_WARM_WORKERS, '1')
      assert.equal(cellEnv(cell(), { ...args, warmWorkers: false }).KOVO_WARM_WORKERS, '0')
    })

    test('prepared per-cell data dir override replaces the shared --data-dir', () => {
      const args = matrixArgs({
        dataDirOverrides: { 'acme-saas-seed42-grey-box': '/tmp/cells/a/source' },
      })
      const argv = cellChildArgs(cell(), args)
      const at = argv.indexOf('--data-dir')
      assert.equal(argv[at + 1], '/tmp/cells/a/source')
      assert.ok(argv.includes('--isolate-data-dir'))
    })

    test('realistic matrix cells get unique cell ids and data dirs', () => {
      const opts = {
        suite: 'realistic' as const, apps: ['acme-saas'], seeds: [42], split: 'dev' as const,
        concurrency: 2, outDir: '/tmp/rb-matrix-iso', timeoutMs: 1_000, mode: 'grey-box',
        profileMode: 'v4-full', minFreeMemGb: 6, maxActiveWorkers: 16, warmWorkers: true,
      }
      const a = orchestrationEnv(opts, { app: 'acme-saas', seed: 42 })
      const b = orchestrationEnv(opts, { app: 'shopflow', seed: 42 })
      assert.notEqual(a.KOVO_CELL_ID, b.KOVO_CELL_ID)
      assert.notEqual(a.KOVO_DATA_DIR, b.KOVO_DATA_DIR)
      assert.equal(a.KOVO_ALLOW_LOCAL_LAB, '1')
    })

    test('cellLabel yields a docker-safe, collapsed label', () => {
      assert.equal(cellLabel('acme/saas seed 42'), 'acme-saas-seed-42')
      assert.equal(cellLabel('***'), 'cell')
      assert.ok(cellLabel('x'.repeat(200)).length <= 63)
    })

    test('rewriteProfileEndpoints routes only enabled profiles through the gate', () => {
      const dir = tempDir('profiles')
      const db = new DatabaseSync(join(dir, 'kovo.sqlite'))
      db.exec('create table model_profiles (id text primary key, endpoint text, enabled integer, updated_at integer)')
      db.prepare('insert into model_profiles values (?,?,?,?)').run('on', 'https://openrouter.ai/api/v1', 1, 0)
      db.prepare('insert into model_profiles values (?,?,?,?)').run('off', 'https://disabled.invalid/v1', 0, 0)
      db.close()
      const result = rewriteProfileEndpoints(dir, endpoint => `http://127.0.0.1:9999/g/${Buffer.from(endpoint).toString('base64url')}`)
      assert.equal(result.updated, 1)
      assert.deepEqual(result.endpoints, ['https://openrouter.ai/api/v1'])
      const check = new DatabaseSync(join(dir, 'kovo.sqlite'), { readOnly: true })
      const rows = check.prepare('select id, endpoint from model_profiles order by id').all() as Array<{ id: string; endpoint: string }>
      check.close()
      assert.match(rows.find(row => row.id === 'on')!.endpoint, /^http:\/\/127\.0\.0\.1:9999\/g\//)
      assert.equal(rows.find(row => row.id === 'off')!.endpoint, 'https://disabled.invalid/v1')
    })
  })

  describe('cell-labeled reaper', () => {
    test('removes only containers from its own cell labels', async () => {
      const queries: string[] = []
      const removals: string[][] = []
      const live = new Set(['id-a', 'id-b'])
      const docker = async (args: string[]) => {
        if (args[0] === 'ps') {
          const filter = args.find(arg => arg.startsWith('label=dev.kovo.cell='))!
          queries.push(filter)
          const id = filter.endsWith('cell-a') ? 'id-a' : filter.endsWith('cell-b') ? 'id-b' : ''
          return live.has(id) ? id : ''
        }
        if (args[0] === 'rm') {
          removals.push(args.slice(2))
          for (const id of args.slice(2)) live.delete(id)
          return ''
        }
        return ''
      }
      const reaper = new CellReaper(['cell-a', 'cell-b'], { dockerRunner: docker })
      assert.equal(await reaper.reap('foreign'), 0, 'foreign labels are never queried')
      assert.equal(queries.length, 0)
      assert.equal(await reaper.reap('cell-a'), 1)
      assert.deepEqual(removals, [['id-a']])
      assert.equal(await reaper.reapAll(), 1)
      assert.deepEqual(removals.slice(1).sort(), [['id-b']])
      assert.ok(queries.every(query => query.startsWith('label=dev.kovo.cell=')))
    })

    test('orphans() lists only owned labels', async () => {
      const docker = async (args: string[]) => {
        if (args[0] === 'ps') return args.some(arg => arg.endsWith('cell-a')) ? 'id-a' : ''
        return ''
      }
      const reaper = new CellReaper(['cell-a'], { dockerRunner: docker })
      assert.equal(await reaper.orphans(), 1)
    })
  })

  describe('warm worker pool', () => {
    const dockerArgs: string[][] = []
    const runner = async (args: string[]) => { dockerArgs.push(args); return '' }

    test('pre-creates one labeled session container with the hardened flags intact', async () => {
      dockerArgs.length = 0
      const pool = new WarmWorkerPool({
        cell: 'cell-a', image: 'kovo-worker:v4', dockerRunner: runner, runLabel: 'cell-a',
      })
      const name = await pool.warm()
      assert.ok(name && name.startsWith('kovo-'))
      assert.equal(pool.state, 'ready')
      const create = dockerArgs.find(args => args[0] === 'container' && args[1] === 'create')!
      for (const flag of ['--network', '--user', '--read-only', '--cap-drop', '--security-opt']) {
        assert.ok(create.includes(flag), `missing ${flag}`)
      }
      assert.ok(create.includes('dev.kovo.cell=cell-a'))
      assert.ok(create.includes('dev.kovo.warm=1'))
      assert.ok(create.includes('--session'))
      const taken = await pool.take(new AbortController().signal)
      assert.equal(taken, name)
      await pool.close()
    })

    test('falls back to cold create when the image is unavailable', async () => {
      const pool = new WarmWorkerPool({
        cell: 'cell-b', image: 'missing:v0', runLabel: 'cell-b',
        dockerRunner: async () => { throw new Error('Unable to find image missing:v0 locally') },
      })
      assert.equal(await pool.warm(), null)
      assert.equal(pool.state, 'disabled')
      assert.equal(await pool.take(new AbortController().signal), null)
      assert.equal(pool.stats.failures, 1)
    })

    test('does not hand out a container for mismatched session options', async () => {
      const pool = new WarmWorkerPool({
        cell: 'cell-c', image: 'kovo-worker:v4', dockerRunner: runner, runLabel: 'cell-c',
      })
      await pool.warm()
      const taken = await pool.take(new AbortController().signal, { memoryMb: 4096, reposDir: '/tmp' })
      assert.equal(taken, null)
      await pool.close()
    })

    test('container builder keeps security flags and adds the cell label', () => {
      const args = workerContainerCreateArgs({
        image: 'kovo-worker:v4', name: 'kovo-test', assignmentId: 'a',
        runLabel: 'run', cell: 'cell-z',
      })
      assert.ok(args.includes('--read-only'))
      assert.ok(args.includes('--cap-drop') && args.includes('ALL'))
      assert.ok(args.includes('--security-opt') && args.includes('no-new-privileges'))
      assert.ok(args.includes('--user') && args.includes('10001:10001'))
      assert.ok(args.includes('dev.kovo.cell=cell-z'))
    })
  })

  describe('matrix summary', () => {
    function result(over: Partial<MatrixCellResult> = {}): MatrixCellResult {
      return {
        app: 'acme-saas', seed: 42, mode: 'grey-box', seedSet: 'dev',
        label: 'acme-saas-seed42-grey-box', ok: true, exitCode: 0, runtimeMs: 60_000,
        confirmed: 3, targets: 10, precision: 1, decoyFp: 0, decoys: 2, unmatchedFp: 0,
        costUsd: 0.2, wallMs: 55_000, surface: 5, facts: 4,
        assignments: {
          total: 2, completed: 2, failed: 0, canceled: 0,
          investigationTotal: 2, investigationCompleted: 2, investigationFailed: 0,
        },
        funnel: {
          targetVulns: 10, surfaceDiscovered: 5, hypothesisFormed: 4,
          signalObserved: 3, specSubmitted: 3, zeroLlmConfirmed: 3,
        },
        failureBuckets: { timeout: 1 }, inert: false, workerSessions: true,
        agenticExpected: true, modelMode: 'agentic', verifierBackend: 'docker',
        timedOut: false, terminalStatus: 'complete', jsonPath: '/tmp/x.json', metaPath: '/tmp/x.meta.json',
        lockError: false, configError: false,
        ...over,
      }
    }

    test('aggregates cells with distinct isolation labels', () => {
      const totals = summarizeMatrix([
        result(),
        result({
          label: 'shopflow-seed42-grey-box', app: 'shopflow', confirmed: 1, targets: 5,
          costUsd: 0.1, wallMs: 45_000, decoys: 1, decoyFp: 0, unmatchedFp: 1,
          assignments: { total: 1, completed: 1, failed: 0, canceled: 0, investigationTotal: 1, investigationCompleted: 1, investigationFailed: 0 },
        }),
      ])
      assert.equal(totals.cells, 2)
      assert.equal(totals.confirmed, 4)
      assert.equal(totals.targets, 15)
      assert.equal(totals.unmatchedFp, 1)
      assert.ok(Math.abs(totals.costUsd - 0.3) < 1e-9)
      assert.equal(totals.wallMs, 100_000)
    })

    test('parallel status reports gate, pauses and orphans', () => {
      const line = renderParallelStatus({
        gate: { limit: 19, inFlight: 2, queued: 1, peak: 28, rateLimited: 3, retries: 2, decreases: 1, increases: 0 },
        gatePort: 1234,
        pauses: [{ at: 5_000, reason: 'ram', memGiB: 4.2, workers: 6, resumedAt: 9_000 }],
        orphans: 0,
      })
      assert.match(line, /gate=max19 peak=28 queued=1 429=3 retries=2/)
      assert.match(line, /pauses=1 \[ram@5s\(4\.2GiB\/6w resume@9s\)\]/)
      assert.match(line, /orphans=0/)
    })
  })

  describe('CLI defaults', () => {
    test('agentic matrix defaults enable gate, warm workers and watermarks', () => {
      const args = parseMatrixArgs(['--apps', 'acme-saas', '--seeds', '42', '--data-dir', '/tmp/gd'], {
        KOVO_RB_HELDOUT_SALT: 'a'.repeat(48),
      } as NodeJS.ProcessEnv)
      assert.equal(args.modelGate, true)
      assert.equal(args.warmWorkers, true)
      assert.equal(args.maxInFlightStreams, 28)
      assert.equal(args.minFreeMemGb, 6)
      assert.equal(args.maxActiveWorkers, 16)
    })

    test('escape hatches disable the gate and warm pool', () => {
      const args = parseMatrixArgs(
        ['--apps', 'acme-saas', '--seeds', '42', '--data-dir', '/tmp/gd', '--no-warm-workers', '--no-model-gate'],
        {} as NodeJS.ProcessEnv,
      )
      assert.equal(args.warmWorkers, false)
      assert.equal(args.modelGate, false)
      const envArgs = parseMatrixArgs(['--apps', 'acme-saas', '--seeds', '42', '--data-dir', '/tmp/gd'], {
        KOVO_WARM_WORKERS: '0', KOVO_MODEL_GATE: '0',
      } as NodeJS.ProcessEnv)
      assert.equal(envArgs.warmWorkers, false)
      assert.equal(envArgs.modelGate, false)
    })

    test('per-cell env marks the cell for the worker backend label', () => {
      const env = cellEnv(cell(), matrixArgs())
      assert.equal(env.KOVO_CELL_ID, 'acme-saas-seed42-grey-box')
      assert.equal(env.KOVO_ALLOW_LOCAL_LAB, '1')
    })

    test('global stream cap is env-overridable and clamped', () => {
      assert.equal(defaultMaxInFlightStreams({} as NodeJS.ProcessEnv), 28)
      assert.equal(defaultMaxInFlightStreams({ KOVO_MODEL_MAX_STREAMS: '12' } as NodeJS.ProcessEnv), 12)
      assert.equal(defaultMaxInFlightStreams({ KOVO_MODEL_MAX_STREAMS: '0' } as NodeJS.ProcessEnv), 28)
      assert.equal(defaultMaxInFlightStreams({ KOVO_MODEL_MAX_STREAMS: '9999' } as NodeJS.ProcessEnv), 256)
    })
  })
})
