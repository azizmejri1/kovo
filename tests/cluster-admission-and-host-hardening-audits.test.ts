// @isolated: timing-sensitive linear-time (anti-ReDoS) ceilings
/**
 * Admission, broker transport, host DoS, and medium-severity audit hardening suite.
 *
 * Consolidates former per-ticket audit/t3 files (audit #730 admission/broker/transport findings, host ReDoS /
 * quadratic parsing / router-cycle OOM hardening, medium-severity audit fixes).
 * Each former file lives in its own `describe` block with its original cases and assertions unchanged.
 */

import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs'
import { createServer } from 'node:http'
import { createServer as createTcpServer } from 'node:net'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { performance } from 'node:perf_hooks'
import { describe, test } from 'node:test'
import { eq } from 'drizzle-orm'
import type { Finding } from '../src/domain.ts'
import { matchesApprovedEndpointPattern, normalizeApprovalPathPattern } from '../src/server/approval-pattern.ts'
import { BrokerApprovalRequired, BrokerDenied, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant, PublicAddress, RawHttpResponse, Transport } from '../src/server/boundary/transport/broker.ts'
import { RequestAdmissionEngine, validateCallerHeaders } from '../src/server/boundary/transport/request-admission.ts'
import type { AdmissionGrant } from '../src/server/boundary/transport/request-admission.ts'
import {
  createHttpTransport,
  resolveTransportConfig,
  TransportConfigError,
  WebSocketSession,
} from '../src/server/boundary/transport/transport.ts'
import { evaluateScopeRequest, isRouteDenylisted, routePatternForPath } from '../src/server/core/scope/policy.ts'
import type { ScopePolicy } from '../src/server/core/scope/policy.ts'
import { extractProgramGraph, extractStaticSecretsAndIacLeads } from '../src/server/discovery/graph/program-graph.ts'
import { applyUnifiedDiffToDirectory } from '../src/server/lab-runner.ts'
import { normalizeEphemeralNoise, responseSimilarity } from '../src/server/probes/context.ts'
import {
  exportRunReceiptBundle,
  getReceiptSigningPublicKey,
  loadOrCreateReceiptSigningKeyPair,
  verifyProofReceiptBundle,
} from '../src/server/receipt-export.ts'
import { generateAndReviewPatch, runPatchReviewer } from '../src/server/remediation/patch-workflow.ts'
import {
  checkModelConnection,
  computeCredentialEndpointPin,
  deleteModelProfile,
  privateModelProfiles,
  saveModelProfile,
} from '../src/server/runtime/llm/model-settings.ts'
import { buildSarifLog } from '../src/server/sarif-export.ts'
import { modelProfiles } from '../src/server/storage/schema.ts'
import { Store } from '../src/server/store.ts'
import {
  parseUnifiedDiff,
  UnifiedDiffError,
  validateDiffPath,
  validateUnifiedDiff,
} from '../src/server/unified-diff.ts'
import { jsHarvest } from '../worker/analyzers.ts'
import { withEnv } from './helpers/with-env.ts'

// Consolidated from tests/audit-admission-fixes.test.ts.
describe('admission, broker, and transport audit fixes', () => {
  /** Regression coverage for audit #730 admission, broker, and transport findings. */

  const APP_ORIGIN = 'https://app.example.test'
  const IDP_ORIGIN = 'https://idp.example.test'
  const PUBLIC_ADDRESS: PublicAddress = { address: '93.184.216.34', family: 4 }

  type SeenRequest = {
    method: string
    path: string
    headers: Record<string, string>
    body: string | undefined
  }

  function admissionGrant(overrides: Partial<AdmissionGrant> = {}): AdmissionGrant {
    return {
      tier: 3,
      canRead: origin => origin === APP_ORIGIN || origin === IDP_ORIGIN,
      ...overrides,
    }
  }

  function brokerGrant(overrides: Partial<Grant> = {}): Grant {
    return {
      origin: APP_ORIGIN,
      tier: 3,
      canRead: origin => origin === APP_ORIGIN || origin === IDP_ORIGIN,
      audit: () => {},
      ...overrides,
    }
  }

  function scopePolicy(overrides: Partial<ScopePolicy> = {}): ScopePolicy {
    return {
      mode: 'prod_readonly',
      targetOrigins: [APP_ORIGIN],
      authOrigins: [IDP_ORIGIN],
      routeDenylist: ['/blocked'],
      ...overrides,
    }
  }

  async function listen(server: ReturnType<typeof createServer> | ReturnType<typeof createTcpServer>): Promise<number> {
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    return (server.address() as AddressInfo).port
  }

  async function closeServer(server: ReturnType<typeof createServer> | ReturnType<typeof createTcpServer>): Promise<void> {
    if ('closeAllConnections' in server) server.closeAllConnections()
    await new Promise<void>(resolve => server.close(() => resolve()))
  }

  // ---------------------------------------------------------------------------
  // C1: one canonical path interpretation for admission, scope, leases, approvals
  // ---------------------------------------------------------------------------

  test('C1: ambiguous path spellings fail closed at admission, scope, denylist, and approval boundaries', () => {
    const engine = new RequestAdmissionEngine({ env: {} })
    const ambiguousPaths = [
      '/safe/../blocked',
      '/safe/%2e%2e/blocked',
      '/safe/%2E%2E/blocked',
      '/safe%2f..%2fblocked',
      '/safe%5c..%5cblocked',
      '/safe\\..\\blocked',
      '/safe/..\\blocked',
    ]
    for (const pathAndQuery of ambiguousPaths) {
      const decision = engine.admit({ origin: APP_ORIGIN, method: 'GET', pathAndQuery }, admissionGrant())
      assert.equal(decision.allowed, false, pathAndQuery)
      assert.equal(decision.reasonCode, 'malformed_path', pathAndQuery)
      assert.equal(routePatternForPath(pathAndQuery), '', pathAndQuery)
      assert.equal(normalizeApprovalPathPattern(pathAndQuery), '', pathAndQuery)
      assert.equal(evaluateScopeRequest(scopePolicy(), {
        origin: APP_ORIGIN, method: 'POST', pathAndQuery, body: '{}',
      }).allowed, false, `${pathAndQuery}: ${decision.reason}`)
      assert.equal(matchesApprovedEndpointPattern({
        origin: APP_ORIGIN, method: 'POST', pathAndQuery,
      }, [{ origin: APP_ORIGIN, method: 'POST', pathPattern: '/safe/**' }]), undefined, pathAndQuery)
    }
    assert.equal(engine.admit({
      origin: APP_ORIGIN, method: 'GET', pathAndQuery: '/safe/./item',
    }, admissionGrant()).allowed, true)
  })

  test('C1: denylist, scope, budget, lease, and exact approval all receive pathname + search', () => {
    const contexts: Array<{ source: string; pathAndQuery: string }> = []
    const policy = scopePolicy({ mode: 'ephemeral_lab', routeDenylist: ['/blocked'] })
    const grant = admissionGrant({
      scopePolicy: policy,
      approvalLeases: (_origin, _method, pathAndQuery) => {
        contexts.push({ source: 'lease', pathAndQuery })
        return false
      },
      isStateChangeApproved: (_origin, _method, pathAndQuery) => {
        contexts.push({ source: 'approval', pathAndQuery })
        return false
      },
    })
    const engine = new RequestAdmissionEngine({
      env: {},
      budgetCheck: ctx => {
        contexts.push({ source: 'budget', pathAndQuery: ctx.pathAndQuery })
        return { allowed: true }
      },
      rateLimitCheck: ctx => {
        contexts.push({ source: 'rate', pathAndQuery: ctx.pathAndQuery })
        return { allowed: true }
      },
    })

    const canonical = '/api/items/123?view=full&next=/home'
    const decision = engine.admit({
      origin: APP_ORIGIN,
      method: 'POST',
      pathAndQuery: `${APP_ORIGIN}${canonical}`,
      body: '{}',
    }, grant)
    assert.equal(decision.outcome, 'require_approval')
    assert.equal(decision.normalizedPath, canonical)
    assert.ok(contexts.length >= 4)
    assert.ok(contexts.every(ctx => ctx.pathAndQuery === canonical), JSON.stringify(contexts))
    assert.deepEqual(new Set(contexts.map(ctx => ctx.source)), new Set(['budget', 'rate', 'lease', 'approval']))

    assert.equal(isRouteDenylisted(policy, `${APP_ORIGIN}/blocked?x=1`), true)
    assert.equal(isRouteDenylisted(policy, '/safe/%2e%2e/blocked'), true)
    assert.equal(routePatternForPath('/API/Items/123?x=1'), '/api/items/*')
    assert.equal(routePatternForPath(`${APP_ORIGIN}/API/Items/123?x=1`), '/api/items/*')
  })

  // ---------------------------------------------------------------------------
  // C2: duplicate header names cannot select different admission and wire values
  // ---------------------------------------------------------------------------

  test('C2: caller header validation rejects case-variant duplicates and returns one canonical map', async () => {
    const duplicateHeaders: Array<Record<string, string>> = [
      { 'Content-Type': 'text/plain', 'content-type': 'application/json' },
      { 'Content-Encoding': 'identity', 'content-encoding': 'gzip' },
      { 'X-Probe': 'control', 'x-probe': 'variant' },
    ]
    for (const headers of duplicateHeaders) {
      const checked = validateCallerHeaders(headers)
      assert.equal(checked.ok, false)
      if (!checked.ok) assert.equal(checked.reasonCode, 'invalid_header')
      const decision = new RequestAdmissionEngine({ env: {} }).admit({
        origin: APP_ORIGIN, method: 'GET', pathAndQuery: '/', headers,
      }, admissionGrant())
      assert.equal(decision.reasonCode, 'invalid_header')
    }

    const checked = validateCallerHeaders({ 'Content-Type': 'application/json', 'X-Probe': 'control' })
    assert.equal(checked.ok, true)
    if (checked.ok) assert.deepEqual(checked.headers, { 'content-type': 'application/json', 'x-probe': 'control' })

    const unsignedHeader = Buffer.from(JSON.stringify({ alg: 'none' })).toString('base64url')
    const unsignedPayload = Buffer.from(JSON.stringify({ sub: 'audit-control' })).toString('base64url')
    const broker = new RequestBroker({
      resolve: async () => [PUBLIC_ADDRESS],
      transport: async (_url, _address, _signal, options) => {
        assert.equal(options?.headers?.authorization, `Bearer ${unsignedHeader}.${unsignedPayload}.`)
        return { status: 200, headers: { 'content-type': 'text/plain' }, body: 'ok' }
      },
    })
    try {
      await broker.executeHttp({
        origin: APP_ORIGIN,
        method: 'GET',
        pathAndQuery: '/self-minted-control',
        headers: { Authorization: `Bearer ${unsignedHeader}.${unsignedPayload}.` },
      }, brokerGrant(), AbortSignal.timeout(5_000))
    } finally {
      broker.closeTransport()
    }

    const engine = new RequestAdmissionEngine({ env: {} })
    const decision = engine.admit({
      origin: APP_ORIGIN,
      method: 'GET',
      pathAndQuery: '/',
      headers: { 'Content-Type': 'application/json', 'content-encoding': 'identity' },
    }, admissionGrant())
    assert.equal(decision.outcome, 'allow')
    assert.deepEqual(decision.normalizedHeaders, { 'content-type': 'application/json', 'content-encoding': 'identity' })
    assert.equal(decision.classification?.hasCompressedBody, false)
  })

  // ---------------------------------------------------------------------------
  // H6: WebSocket subprotocol tokens and every scripted turn are checked
  // ---------------------------------------------------------------------------

  test('H6: WebSocket subprotocol offers reject CRLF, controls, separators, and invalid token chars', async () => {
    const invalid = ['chat\r\nInjected: yes', 'chat\n', 'chat\r', 'chat\0', 'chat\u000b', 'chat\u007f', 'chat, other', 'chat other', 'chat/other', '(chat)', '']
    for (const subprotocol of invalid) {
      const decision = new RequestAdmissionEngine({ env: {} }).admit({
        kind: 'websocket', origin: APP_ORIGIN, pathAndQuery: '/socket', wsSubprotocols: [subprotocol],
      }, admissionGrant())
      assert.equal(decision.allowed, false, JSON.stringify(subprotocol))
      assert.equal(decision.reasonCode, 'invalid_header')

      let transportCalled = false
      const broker = new RequestBroker({
        resolve: async () => [PUBLIC_ADDRESS],
        wsTransport: async () => {
          transportCalled = true
          throw new Error('must not be called')
        },
      })
      try {
        await assert.rejects(broker.probeWebsocket({
          origin: APP_ORIGIN, pathAndQuery: '/socket', subprotocols: [subprotocol],
        }, brokerGrant(), AbortSignal.timeout(2_000)), BrokerDenied)
        assert.equal(transportCalled, false)
      } finally {
        broker.closeTransport()
      }
    }

    const accepted = new RequestAdmissionEngine({ env: {} }).admit({
      kind: 'websocket', origin: APP_ORIGIN, pathAndQuery: '/socket', wsSubprotocols: ['chat.1', 'superchat'],
    }, admissionGrant())
    assert.equal(accepted.allowed, true)

    await assert.rejects(WebSocketSession.connect(new URL(`${APP_ORIGIN}/socket`), PUBLIC_ADDRESS, {
      subprotocols: ['chat\r\nInjected: yes'],
    }), TransportConfigError)
  })

  test('H6: WebSocket turn payloads cannot bypass the destructive denylist in either session mode', async () => {
    const deniedPayload = 'mkfs /dev/audit-canary'
    let transportCalled = false
    const broker = new RequestBroker({
      resolve: async () => [PUBLIC_ADDRESS],
      wsTransport: async () => {
        transportCalled = true
        return {
          connected: true, upgradeStatus: 101, upgradeHeaders: {}, subprotocol: null,
          frames: [], closeCode: null, closeReason: null, error: null,
        }
      },
    })
    try {
      for (const wsSessionEnabled of [false, true]) {
        const scoped = new RequestBroker({
          resolve: async () => [PUBLIC_ADDRESS],
          wsSessionEnabled,
          wsTransport: async () => {
            transportCalled = true
            throw new Error('must not be called')
          },
        })
        try {
          await assert.rejects(scoped.probeWebsocket({
            origin: APP_ORIGIN,
            pathAndQuery: '/socket',
            turns: [{ send: 'benign greeting' }, { send: deniedPayload, awaitMessages: 0 }],
          }, brokerGrant(), AbortSignal.timeout(2_000)), BrokerDenied)
        } finally {
          scoped.closeTransport()
        }
      }
      assert.equal(transportCalled, false)
    } finally {
      broker.closeTransport()
    }
  })

  // ---------------------------------------------------------------------------
  // H10: redirect scope/containment, destructive targets, and credential stripping
  // ---------------------------------------------------------------------------

  test('H10: redirect-hop admission enforces scope roles, route denylist, destructive URLs, and local-lab containment', async () => {
    const engine = new RequestAdmissionEngine({ env: {}, explicitDenylist: { pathPrefixes: ['/explicit'] } })
    const grant = admissionGrant({ scopePolicy: scopePolicy({ mode: 'staging_isolated' }) })
    const blocked = [
      { url: new URL(`${APP_ORIGIN}/blocked`), code: 'staging_denylist' },
      { url: new URL(`${APP_ORIGIN}/explicit`), code: 'explicit_denylist' },
      { url: new URL(`${APP_ORIGIN}/safe%252f..%252fblocked`), code: 'malformed_path' },
      { url: new URL('https://outside.example.test/'), code: 'out_of_scope' },
    ]
    for (const { url, code } of blocked) {
      const decision = engine.admitScopeHop(url, grant, { redirectHop: true })
      assert.equal(decision.allowed, false, url.href)
      assert.equal(decision.reasonCode, code, url.href)
    }
    assert.equal(engine.admitScopeHop(new URL(`${IDP_ORIGIN}/oauth/authorize`), grant, { redirectHop: true }).allowed, true)
    assert.equal(engine.admitScopeHop(new URL(`${IDP_ORIGIN}/admin`), grant).reasonCode, 'auth_origin_active_probe')

    const destructive = new RequestAdmissionEngine({ env: {} }).admitScopeHop(
      new URL(`${APP_ORIGIN}/169.254.169.254/latest/meta-data/`), admissionGrant(), { redirectHop: true },
    )
    assert.equal(destructive.allowed, false)
    assert.equal(destructive.reasonCode, 'destructive_payload')

    await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, async () => {
      const local = new RequestAdmissionEngine({ env: process.env })
      const labGrant = admissionGrant({ allowLocalLab: true, canRead: () => true })
      const escape = local.admitScopeHop(new URL(APP_ORIGIN), labGrant, { redirectHop: true })
      assert.equal(escape.reasonCode, 'local_lab_redirect_escape')
      assert.equal(local.admitScopeHop(new URL('http://127.0.0.1:8080/'), labGrant, { redirectHop: true }).allowed, true)
    })
  })

  test('H10: cross-origin redirects strip caller and persona auth headers and POST-to-GET strips entity headers', async t => {
    const seen: Array<{ origin: string; request: SeenRequest }> = []
    let appPort = 0
    let idpPort = 0
    const app = createServer((req, res) => {
      const chunks: Buffer[] = []
      req.on('data', chunk => chunks.push(Buffer.from(chunk)))
      req.on('end', () => {
        seen.push({ origin: 'app', request: {
          method: req.method ?? '', path: req.url ?? '',
          headers: req.headers as Record<string, string>, body: Buffer.concat(chunks).toString('utf8'),
        } })
        if (req.url?.startsWith('/cross')) {
          res.writeHead(302, { location: `http://127.0.0.1:${idpPort}/landing` })
          res.end()
        } else if (req.url?.startsWith('/rewrite')) {
          res.writeHead(303, { location: '/landing' })
          res.end()
        } else {
          res.writeHead(200, { 'content-type': 'text/plain' })
          res.end('ok')
        }
      })
    })
    const idp = createServer((req, res) => {
      seen.push({ origin: 'idp', request: {
        method: req.method ?? '', path: req.url ?? '', headers: req.headers as Record<string, string>, body: '',
      } })
      res.writeHead(200, { 'content-type': 'text/plain' })
      res.end('ok')
    })
    appPort = await listen(app)
    idpPort = await listen(idp)
    t.after(async () => { await closeServer(app); await closeServer(idp) })
    await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, async () => {
      const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
      t.after(() => broker.closeTransport())
      const grant: Grant = {
        tier: 3,
        allowLocalLab: true,
        canRead: () => true,
        scopePolicy: scopePolicy({
          mode: 'ephemeral_lab',
          targetOrigins: [`http://127.0.0.1:${appPort}`],
          authOrigins: [`http://127.0.0.1:${idpPort}`],
        }),
        audit: () => {},
      }
      const result = await broker.executeHttp({
        origin: grant.scopePolicy!.targetOrigins[0]!,
        method: 'GET',
        pathAndQuery: '/cross',
        followRedirects: true,
        headers: {
          'X-API-Key': 'caller-api-canary',
          'X-Auth-Token': 'caller-auth-canary',
          'X-Keep': 'benign-control',
        },
        persona: 'audit_persona',
        personaHeaders: {
          Authorization: 'Bearer persona-canary',
          Cookie: 'persona=canary',
          'X-API-Key': 'persona-api-canary',
          'X-Auth-Token': 'persona-auth-canary',
        },
      }, grant, AbortSignal.timeout(5_000))
      assert.equal(result.finalOrigin, grant.scopePolicy!.authOrigins![0])
      const target = seen.find(entry => entry.origin === 'idp')!.request
      for (const name of ['authorization', 'proxy-authorization', 'cookie', 'x-api-key', 'x-auth-token']) {
        assert.equal(target.headers[name], undefined, name)
      }
      assert.equal(target.headers['x-keep'], 'benign-control')

      seen.length = 0
      const rewritten = await broker.executeHttp({
        origin: grant.scopePolicy!.targetOrigins[0]!,
        method: 'POST',
        pathAndQuery: '/rewrite',
        followRedirects: true,
        headers: {
          'Content-Type': 'application/json',
          'Content-Encoding': 'identity',
          'X-Keep': 'benign-control',
        },
        body: '{}',
      }, grant, AbortSignal.timeout(5_000))
      assert.equal(rewritten.method, 'POST')
      assert.deepEqual(seen.map(entry => entry.request.method), ['POST', 'GET'])
      const landing = seen[1]!.request
      assert.equal(landing.body, '')
      assert.equal(landing.headers['content-type'], undefined)
      assert.equal(landing.headers['content-encoding'], undefined)
      assert.equal(landing.headers['content-length'], undefined)
      assert.equal(landing.headers['x-keep'], 'benign-control')
    })
  })

  test('H10: redirect scope and destructive denylist failures are audited before any target bytes are sent', async () => {
    const calls: string[] = []
    const denied: Array<{ outcome: string; origin: string; reason?: string }> = []
    const transport: Transport = async url => {
      calls.push(url.href)
      if (url.pathname === '/redirect') return { status: 302, headers: { location: '/blocked' }, body: '' }
      return { status: 200, headers: { 'content-type': 'text/plain' }, body: 'ok' }
    }
    const broker = new RequestBroker({ resolve: async () => [PUBLIC_ADDRESS], transport })
    try {
      const grant: Grant = {
        tier: 3,
        canRead: () => true,
        scopePolicy: scopePolicy({ mode: 'staging_isolated' }),
        audit: (outcome, origin, _status, meta) => denied.push({ outcome, origin, reason: meta?.reason }),
      }
      await assert.rejects(broker.executeHttp({
        origin: APP_ORIGIN, method: 'GET', pathAndQuery: '/redirect', followRedirects: true,
      }, grant, AbortSignal.timeout(5_000)), BrokerDenied)
      assert.deepEqual(calls, [`${APP_ORIGIN}/redirect`])
      assert.ok(denied.some(entry => entry.outcome === 'denied' && entry.reason?.includes('denylist')))
    } finally {
      broker.closeTransport()
    }

    calls.length = 0
    const outside = new RequestBroker({
      resolve: async () => [PUBLIC_ADDRESS],
      transport: async url => {
        calls.push(url.href)
        return url.pathname === '/redirect'
          ? { status: 302, headers: { location: 'https://outside.example.test/' }, body: '' }
          : { status: 200, headers: {}, body: 'ok' }
      },
    })
    try {
      const grant = brokerGrant({ scopePolicy: scopePolicy() })
      await assert.rejects(outside.executeHttp({
        origin: APP_ORIGIN, method: 'GET', pathAndQuery: '/redirect', followRedirects: true,
      }, grant, AbortSignal.timeout(5_000)), BrokerDenied)
      assert.deepEqual(calls, [`${APP_ORIGIN}/redirect`])
    } finally {
      outside.closeTransport()
    }
  })

  test('H10: 307/308 redirects still require exact approval for the new path after header canonicalization', async () => {
    const approvals: string[] = []
    const calls: string[] = []
    const broker = new RequestBroker({
      resolve: async () => [PUBLIC_ADDRESS],
      transport: async url => {
        calls.push(url.href)
        return url.pathname === '/start'
          ? { status: 307, headers: { location: '/target' }, body: '' }
          : { status: 200, headers: { 'content-type': 'text/plain' }, body: 'ok' }
      },
    })
    try {
      const grant = brokerGrant({
        scopePolicy: scopePolicy({ mode: 'ephemeral_lab' }),
        isStateChangeApproved: (_origin, _method, pathAndQuery) => {
          approvals.push(pathAndQuery)
          return true
        },
      })
      await assert.rejects(broker.executeHttp({
        origin: APP_ORIGIN, method: 'POST', pathAndQuery: '/start', body: '{}',
        headers: { 'Content-Type': 'application/json' },
      }, { ...grant, isStateChangeApproved: () => false }, AbortSignal.timeout(5_000)), BrokerApprovalRequired)
      assert.deepEqual(calls, [])

      const result = await broker.executeHttp({
        origin: APP_ORIGIN, method: 'POST', pathAndQuery: '/start', body: '{}',
        headers: { 'Content-Type': 'application/json' },
      }, grant, AbortSignal.timeout(5_000))
      assert.equal(result.finalPathAndQuery, '/target')
      assert.deepEqual(approvals, ['/start', '/target'])
    } finally {
      broker.closeTransport()
    }
  })

  // ---------------------------------------------------------------------------
  // M11: offline DNS, proxy host validation, and SOCKS5 IPv6 serialization
  // ---------------------------------------------------------------------------

  test('M11: inspectDns refuses external DNS offline while literal inspection remains available', async () => {
    await withEnv({ KOVO_OFFLINE: '1' }, async () => {
      let dnsCalls = 0
      const broker = new RequestBroker({
        dnsResolver: async () => {
          dnsCalls += 1
          return { a: [], aaaa: [], cname: [], txt: [], ns: [], nxdomain: true }
        },
      })
      try {
        const grant = brokerGrant()
        await assert.rejects(broker.inspectDns(APP_ORIGIN, grant, AbortSignal.timeout(2_000)), BrokerDenied)
        assert.equal(dnsCalls, 0)
        const literal = await broker.inspectDns('https://93.184.216.34', brokerGrant({ canRead: () => true }), AbortSignal.timeout(2_000))
        assert.equal(literal.hostname, '93.184.216.34')
        assert.equal(dnsCalls, 1)
        await assert.rejects(broker.inspectDns('http://169.254.169.254', {
          ...grant, allowLocalLab: true,
        }, AbortSignal.timeout(2_000)), BrokerDenied)
        assert.equal(dnsCalls, 1)
      } finally {
        broker.closeTransport()
      }
    })
  })

  test('M11: egress proxy configuration rejects metadata and malformed hosts and accepts valid IPv6', () => {
    for (const raw of [
      'http://169.254.169.254:3128',
      'http://[fd00:ec2::254]:3128',
      'http://[::]:3128',
      'http://metadata.google.internal:3128',
      'http://proxy.internal:3128',
      'http://localhost:3128',
      'http://bad_host.example:3128',
      'http://proxy.example/path',
      'http://user:%ZZ@proxy.example:3128',
    ]) {
      assert.throws(() => resolveTransportConfig({ KOVO_EGRESS_PROXY: raw }), TransportConfigError, raw)
    }
    const proxy = resolveTransportConfig({ KOVO_EGRESS_PROXY: 'socks5h://[2001:4860:4860::8888]:1080' }).proxy
    assert.equal(proxy?.host, '2001:4860:4860:0:0:0:0:8888')
    assert.equal(proxy?.port, 1080)
  })

  test('M11: SOCKS5 tunnel serializes compressed and expanded IPv6 targets as 16 bytes', async t => {
    const sockets = new Set<import('node:net').Socket>()
    const handshakes: Array<{ connect: Buffer }> = []
    const server = createTcpServer(socket => {
      sockets.add(socket)
      socket.on('close', () => sockets.delete(socket))
      socket.on('error', () => {})
      let buffer = Buffer.alloc(0)
      let phase: 'greeting' | 'connect' | 'http' = 'greeting'
      socket.on('data', (chunk: Buffer) => {
        buffer = Buffer.concat([buffer, chunk])
        if (phase === 'http') {
          if (buffer.includes('\r\n\r\n')) {
            buffer = Buffer.alloc(0)
            socket.end('ok')
          }
          return
        }
        for (;;) {
          if (phase === 'greeting' && buffer.length >= 3) {
            buffer = buffer.subarray(3)
            phase = 'connect'
            socket.write(Buffer.from([0x05, 0x00]))
            continue
          }
          if (phase === 'connect' && buffer.length >= 22) {
            handshakes.push({ connect: buffer.subarray(0, 22) })
            buffer = buffer.subarray(22)
            phase = 'http'
            socket.write(Buffer.concat([
              Buffer.from([0x05, 0x00, 0x00, 0x04]),
              Buffer.from('20010db8000000000000000000000001', 'hex'),
              Buffer.from([0x1f, 0x90]),
            ]))
            setImmediate(() => socket.write('HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok'))
            continue
          }
          return
        }
      })
    })
    const port = await listen(server)
    t.after(async () => {
      for (const socket of sockets) socket.destroy()
      await closeServer(server)
    })

    const config = resolveTransportConfig({}, { proxy: {
      protocol: 'socks5:', host: '127.0.0.1', port,
    } })
    for (const address of ['2001:db8::1', '2001:0db8:0000:0000:0000:0000:0000:0001']) {
      const transport = createHttpTransport(config, async () => {
        throw new Error('direct fallback must not run')
      })
      try {
        const response: RawHttpResponse = await transport(
          new URL('http://[2001:db8::1]/'),
          { address, family: 6 },
          AbortSignal.timeout(5_000),
          { readBody: true, method: 'GET' },
        )
        assert.equal(response.status, 200)
        assert.equal(response.body, 'ok')
        const connect = handshakes.at(-1)!.connect
        assert.equal(connect[0], 0x05)
        assert.equal(connect[1], 0x01)
        assert.equal(connect[3], 0x04)
        assert.deepEqual(connect.subarray(4, 20), Buffer.from('20010db8000000000000000000000001', 'hex'))
        handshakes.length = 0
      } finally {
        transport.close()
      }
    }
  })

  test('M11: the WebSocket upgrade writer rejects injected subprotocols before opening a socket', async () => {
    const sockets = new Set<import('node:net').Socket>()
    const server = createTcpServer(socket => {
      sockets.add(socket)
      socket.on('close', () => sockets.delete(socket))
    })
    const port = await listen(server)
    try {
      await assert.rejects(WebSocketSession.connect(new URL(`http://127.0.0.1:${port}/socket`), {
        address: '127.0.0.1', family: 4,
      }, { subprotocols: ['chat\r\nX-Injected: yes'] }), TransportConfigError)
      await new Promise(resolve => setImmediate(resolve))
      assert.equal(sockets.size, 0)
    } finally {
      for (const socket of sockets) socket.destroy()
      await closeServer(server)
    }
  })
})

// Consolidated from tests/t3-host-dos-regex.test.ts.
describe('host ReDoS, quadratic parsing, and router cycle hardening', () => {
  /**
   * Host ReDoS, quadratic parsing & router cycle OOM hardening regression tests
   * (CLAUDE_AUDIT H-33, H-34, H-35, H-36).
   */

  // Unloaded targets are 50ms / 100ms (test titles). Asserted ceilings carry a fixed 6x CPU-contention margin everywhere,
  // not just on CI: local `run-fast-tests.sh` runs 24-way in parallel and stretched ~29ms cases past a bare 50ms ceiling.
  // The guarded failure modes stay orders of magnitude above 300ms / 600ms on these 50K-line / 60-100 KB inputs:
  // catastrophic backtracking is exponential, quadratic rescans are billions of char ops, router cycles never terminate.
  const CONTENTION_MULT = 6
  const MAX_50MS = 50 * CONTENTION_MULT
  const MAX_100MS = 100 * CONTENTION_MULT

  function measureMs(fn: () => void): number {
    const start = performance.now()
    fn()
    return performance.now() - start
  }

  describe('H-33: program-graph.ts linear-time parsing (anti-ReDoS)', () => {
    test('adversarial 80KB stringLiteralValue backslash/unclosed inputs complete in < 50ms', () => {
      const evilBackslashes = "'" + '\\'.repeat(60_000) + 'a'
      const evilEscaped = "'" + 'a\\'.repeat(30_000) + 'x'
      const code = [
        'const app = express()',
        `app.get(${evilBackslashes}, handlerA)`,
        `app.post(${evilEscaped}, handlerB)`,
        `app.get('/api/escaped\\'ok', handlerC)`,
        `app.get(\`/api/template\`, handlerD)`,
        `app.get(\`/api/\${dynamic}\`, handlerE)`,
      ].join('\n')

      let graph!: ReturnType<typeof extractProgramGraph>
      const elapsed = measureMs(() => {
        graph = extractProgramGraph({ files: [{ path: 'src/routes.ts', content: code }] })
      })
      assert.ok(elapsed < MAX_50MS, `Expected < ${MAX_50MS}ms on adversarial string literals, got ${elapsed.toFixed(2)}ms`)
      assert.ok(graph.routes.some(r => r.handler === 'handlerC' && r.path === "/api/escaped'ok"))
      assert.ok(graph.routes.some(r => r.handler === 'handlerD' && r.path === '/api/template'))
      assert.ok(!graph.routes.some(r => r.handler === 'handlerE'), 'interpolated template literal must not be treated as static path')
    })

    test('adversarial 80KB JS/TS method inputs complete in < 50ms while extracting real methods', () => {
      const payloads = [
        ' '.repeat(80_000) + '!',
        'public '.repeat(12_000) + '!',
        'async static readonly '.repeat(4_000) + 'notAMethod;',
        'foo(): ' + 'x'.repeat(80_000),
        'const a = ('.repeat(7_000),
        'function f(){'.repeat(6_000),
        [
          'class OrderController {',
          '  public async getOrder(id: string): Promise<Order> { return loadOrder(id) }',
          '  static helper(a: number) { return a + 1 }',
          '}',
        ].join('\n'),
      ]

      for (const [idx, content] of payloads.entries()) {
        let graph!: ReturnType<typeof extractProgramGraph>
        const elapsed = measureMs(() => {
          graph = extractProgramGraph({ files: [{ path: `src/evil-${idx}.ts`, content }] })
        })
        assert.ok(elapsed < MAX_50MS, `JS payload #${idx} took ${elapsed.toFixed(2)}ms (expected < ${MAX_50MS}ms)`)
        if (idx === payloads.length - 1) {
          const fnNames = graph.nodes.filter(n => n.kind === 'function').map(n => n.symbol)
          assert.ok(fnNames.includes('getOrder'), 'must extract TS class method with return type')
          assert.ok(fnNames.includes('helper'), 'must extract static class method')
        }
      }
    })

    test('adversarial 80KB Java and Go inputs complete in < 50ms while extracting real methods', () => {
      const javaPayloads = [
        ' '.repeat(80_000) + '!',
        'public '.repeat(12_000) + '!',
        'public static final synchronized '.repeat(2_500) + '!',
        'public List<Map<String, Integer>> '.repeat(2_500) + '!',
        [
          '@RestController',
          '@RequestMapping("/api/v1")',
          'public class BillingController {',
          '  @GetMapping("/invoices/{id}")',
          '  public ResponseEntity<Invoice> getInvoice(@PathVariable Long id) {',
          '    return repo.findById(id);',
          '  }',
          '}',
        ].join('\n'),
      ]

      for (const [idx, content] of javaPayloads.entries()) {
        let graph!: ReturnType<typeof extractProgramGraph>
        const elapsed = measureMs(() => {
          graph = extractProgramGraph({ files: [{ path: `Billing${idx}.java`, content }] })
        })
        assert.ok(elapsed < MAX_50MS, `Java payload #${idx} took ${elapsed.toFixed(2)}ms (expected < ${MAX_50MS}ms)`)
        if (idx === javaPayloads.length - 1) {
          const fnNames = graph.nodes.filter(n => n.kind === 'function').map(n => n.symbol)
          assert.ok(fnNames.includes('getInvoice'), 'must extract Java method')
          assert.ok(graph.routes.some(r => r.framework === 'spring' && r.path === '/api/v1/invoices/:id' && r.handler === 'getInvoice'))
        }
      }

      const goEvil = 'package main\n' + 'func ('.repeat(12_000)
      const goElapsed = measureMs(() => {
        extractProgramGraph({ files: [{ path: 'cmd/evil.go', content: goEvil }] })
      })
      assert.ok(goElapsed < MAX_50MS, `Go payload took ${goElapsed.toFixed(2)}ms (expected < ${MAX_50MS}ms)`)
    })

    test('adversarial 80KB HINT_PREFILTER_RE / conn-string inputs complete in < 50ms', () => {
      const adversarialFiles = [
        { path: 'config/a.txt', content: '://' + ':'.repeat(80_000) },
        { path: 'config/b.env', content: 'postgres://' + ':'.repeat(80_000) },
        { path: 'config/c.ts', content: '://user:'.repeat(10_000) },
        { path: 'config/d.env', content: 'password' + ' '.repeat(80_000) + '!' },
        {
          path: 'config/real.env',
          content: [
            'DATABASE_URL=postgres://admin:s3cr3tpass@db.internal:5432/app',
            'REDIS_URL=redis://:redispass123@cache.internal:6379/0',
          ].join('\n'),
        },
      ]

      let leads!: ReturnType<typeof extractStaticSecretsAndIacLeads>
      const elapsed = measureMs(() => {
        leads = extractStaticSecretsAndIacLeads(adversarialFiles)
      })
      assert.ok(elapsed < MAX_50MS, `extractStaticSecretsAndIacLeads took ${elapsed.toFixed(2)}ms (expected < ${MAX_50MS}ms)`)
      assert.equal(leads.filter(l => l.file === 'config/real.env').length, 2, 'must detect both real credentialed conn-strings')
      assert.equal(leads.filter(l => l.file !== 'config/real.env').length, 0, 'adversarial non-secret files must not produce false leads')
    })
  })

  describe('H-34: normalizeEphemeralNoise & responseSimilarity linear time', () => {
    test('adversarial 100KB payloads complete in < 50ms each', () => {
      const adversarialInputs = [
        'a'.repeat(100_000),
        'csrf'.repeat(25_000),
        'requestId'.repeat(11_000),
        'a:'.repeat(50_000),
        'requestId="' + 'x'.repeat(100_000),
        'requestId="a '.repeat(7_500),
        'x-nonce-token=' + '0'.repeat(100_000),
        ' '.repeat(100_000) + 'requestId: "abc"',
      ]

      for (const [idx, payload] of adversarialInputs.entries()) {
        const elapsed = measureMs(() => {
          normalizeEphemeralNoise(payload)
        })
        assert.ok(elapsed < MAX_50MS, `normalizeEphemeralNoise payload #${idx} took ${elapsed.toFixed(2)}ms (expected < ${MAX_50MS}ms)`)
      }
    })

    test('responseSimilarity on 100KB bodies completes in < 50ms and preserves exact semantics', () => {
      const padding = 'item_stable_token '.repeat(5_500) // ~99KB
      const a = `{"id":"doc_42","requestId":"req-111","csrfToken":"tok-aaa","etag":"W/\\"1\\"","ts":1767225600000,"at":"2026-01-01T00:00:00Z","data":"${padding}"}`
      const b = `{"id":"doc_42","requestId":"req-999","csrfToken":"tok-zzz","etag":"W/\\"2\\"","ts":1767312000000,"at":"2026-05-05T12:34:56.789+02:00","data":"${padding}"}`

      let sim = 0
      const elapsed = measureMs(() => {
        sim = responseSimilarity(a, b)
      })
      assert.ok(elapsed < MAX_50MS, `responseSimilarity on 100KB bodies took ${elapsed.toFixed(2)}ms (expected < ${MAX_50MS}ms)`)
      assert.equal(sim, 1, 'identical bodies differing only in ephemeral values must have similarity 1')

      const c = `{"id":"doc_999","other":"totally_different_body","requestId":"req-111"}`
      assert.ok(responseSimilarity(a, c) < 0.5)
    })

    test('preserves exact normalization behavior across JSON, headers, form params, and quotes', () => {
      const input = [
        '{"id":"usr_123","request_id":"r1","x-trace-id":"t1","correlationId":"c1","span-id":"s1",',
        '"_csrf":"abc","xsrfToken":"def","scriptNonce":"ghi","etag":"W/\\"v1\\"","server_time":"100","request-time":200}',
        "x-csrf-token=rawval&keep=yes single='val'",
        "traceId='single-quoted' requestId=\"esc\\\"quote\" bare_nonce=xyz;",
        'created=2026-03-14T15:09:26.535Z epoch=1700000000000 small=12345',
      ].join('\n')

      const out = normalizeEphemeralNoise(input)
      assert.ok(out.includes('"id":"usr_123"'), 'resource id must not be masked')
      assert.ok(out.includes('keep=yes'), 'non-ephemeral form param must not be masked')
      assert.ok(out.includes('small=12345'), 'non-epoch small numbers must not be masked')
      assert.ok(out.includes('"request_id":"<ephemeral>"'))
      assert.ok(out.includes('"x-trace-id":"<ephemeral>"'))
      assert.ok(out.includes('"correlationId":"<ephemeral>"'))
      assert.ok(out.includes('"span-id":"<ephemeral>"'))
      assert.ok(out.includes('"_csrf":"<ephemeral>"'))
      assert.ok(out.includes('"xsrfToken":"<ephemeral>"'))
      assert.ok(out.includes('"scriptNonce":"<ephemeral>"'))
      assert.ok(out.includes('"etag":"<ephemeral>"'))
      assert.ok(out.includes('"server_time":"<ephemeral>"'))
      assert.ok(out.includes('"request-time":"<ephemeral>"'))
      assert.ok(out.includes('x-csrf-token="<ephemeral>"&keep=yes'))
      assert.ok(out.includes('traceId="<ephemeral>"'))
      assert.ok(out.includes('requestId="<ephemeral>"'))
      assert.ok(out.includes('bare_nonce="<ephemeral>";'))
      assert.ok(out.includes('created=<ephemeral>'))
      assert.ok(out.includes('epoch=<ephemeral>'))
    })
  })

  describe('H-35: worker/analyzers.ts jsHarvest O(log n) nodeLine on 50K-line JS', () => {
    test('50,000-line JS file completes in < 100ms with accurate line numbers', () => {
      const lines: string[] = []
      lines.push("fetch('/api/first');")
      for (let i = 2; i < 25_000; i += 1) {
        if (i % 500 === 0) lines.push(`fetch('/api/step/${i}');`)
        else if (i % 50 === 0) lines.push(`const r${i} = { path: '/api/route/${i}' };`)
        else lines.push('// padding line')
      }
      lines.push("fetch('/api/middle');")
      for (let i = 25_001; i < 50_000; i += 1) {
        if (i % 500 === 0) lines.push(`fetch('/api/step/${i}');`)
        else if (i % 50 === 0) lines.push(`const r${i} = { path: '/api/route/${i}' };`)
        else lines.push('// padding line')
      }
      lines.push("fetch('/api/last');")
      const largeJs = lines.join('\n')
      assert.equal(lines.length, 50_000)

      // Warm up lazy parser module load once so measurement reflects jsHarvest runtime.
      jsHarvest("fetch('/api/warmup');", 'warmup.js')

      let out!: Record<string, unknown>
      const elapsed = measureMs(() => {
        out = jsHarvest(largeJs, 'https://app.invalid/large-50k.js')
      })
      assert.ok(elapsed < MAX_100MS, `jsHarvest on 50K-line JS took ${elapsed.toFixed(2)}ms (expected < ${MAX_100MS}ms)`)
      assert.ok(out.parserUsed === 'swc' || out.parserUsed === 'acorn', `expected AST parser, got ${String(out.parserUsed)}`)

      const calls = out.httpCalls as Array<{ url: string; line?: number }>
      assert.ok(Array.isArray(calls) && calls.length >= 100)
      const first = calls.find(c => c.url === '/api/first')
      const mid = calls.find(c => c.url === '/api/middle')
      const last = calls.find(c => c.url === '/api/last')
      assert.equal(first?.line, 1)
      assert.equal(mid?.line, 25_000)
      assert.equal(last?.line, 50_000)
    })
  })

  describe('H-36: program-graph.ts router cycle & diamond OOM hardening', () => {
    test('self-mounting router with repeated self-mounts terminates in < 50ms without path blowup', () => {
      const selfMounts = Array.from({ length: 200 }, (_, i) => `r.use('/loop${i}', r)`).join('\n')
      const code = [
        'const r = express.Router()',
        selfMounts,
        "r.get('/health', healthHandler)",
      ].join('\n')

      let graph!: ReturnType<typeof extractProgramGraph>
      const elapsed = measureMs(() => {
        graph = extractProgramGraph({ files: [{ path: 'src/self-loop.ts', content: code }] })
      })
      assert.ok(elapsed < MAX_50MS, `Self-mounting router took ${elapsed.toFixed(2)}ms (expected < ${MAX_50MS}ms)`)
      const route = graph.routes.find(r => r.handler === 'healthHandler')
      assert.ok(route, 'non-cyclic route on self-mounting router should still be emitted')
      assert.equal(route.path, '/health', 'self-mount must not expand path repeatedly')
      assert.ok(graph.warnings.some(w => /self-mounting|cycle/i.test(w)), 'must record cycle warning')
    })

    test('mutual 2-cycle, 3-cycle, and lasso router graphs terminate in < 50ms', () => {
      const code = [
        'const app = express()',
        'const a = express.Router()',
        'const b = express.Router()',
        'const c = express.Router()',
        "app.use('/api', a)",
        "a.use('/b', b)",
        "b.use('/c', c)",
        "c.use('/a', a)",
        "a.get('/one', hOne)",
        "b.get('/two', hTwo)",
        "c.get('/three', hThree)",
        // Pure 2-cycle with no external root (Fastify-style router)
        'const x = fastify()',
        'const y = fastify()',
        "x.use('/x', y)",
        "y.use('/y', x)",
        "x.get('/ping', hPing)",
        "y.get('/pong', hPong)",
      ].join('\n')

      let graph!: ReturnType<typeof extractProgramGraph>
      const elapsed = measureMs(() => {
        graph = extractProgramGraph({ files: [{ path: 'src/cyclic.ts', content: code }] })
      })
      assert.ok(elapsed < MAX_50MS, `Cyclic router graph took ${elapsed.toFixed(2)}ms (expected < ${MAX_50MS}ms)`)

      assert.equal(graph.routes.find(r => r.handler === 'hOne')?.path, '/api/one')
      assert.equal(graph.routes.find(r => r.handler === 'hTwo')?.path, '/api/b/two')
      assert.equal(graph.routes.find(r => r.handler === 'hThree')?.path, '/api/b/c/three')
      assert.ok(graph.routes.find(r => r.handler === 'hPing'), 'pure cycle node route emitted')
      assert.ok(graph.routes.find(r => r.handler === 'hPong'), 'pure cycle peer route emitted')
      assert.ok(graph.warnings.some(w => /cyclic router mount/i.test(w)), 'must record cyclic router mount warning')
    })

    test('exponential diamond DAG (30 stages = 2^30 paths) and deep chain terminate in < 50ms', () => {
      const lines: string[] = ['const r0 = express.Router()']
      for (let i = 1; i <= 30; i += 1) {
        lines.push(`const r${i} = express.Router()`)
        lines.push(`r${i - 1}.use('/a', r${i})`)
        lines.push(`r${i - 1}.use('/b', r${i})`)
      }
      lines.push("r30.get('/leaf', leafHandler)")
      const code = lines.join('\n')

      let graph!: ReturnType<typeof extractProgramGraph>
      const elapsed = measureMs(() => {
        graph = extractProgramGraph({ files: [{ path: 'src/diamond.ts', content: code }] })
      })
      assert.ok(elapsed < MAX_50MS, `Diamond/deep router DAG took ${elapsed.toFixed(2)}ms (expected < ${MAX_50MS}ms)`)
      const leaf = graph.routes.find(r => r.handler === 'leafHandler')
      assert.ok(leaf, 'leaf route should still be present')
      assert.ok(leaf.path.length <= 2048, 'mounted path length must remain bounded')
      assert.ok(graph.warnings.some(w => /depth capped/i.test(w)), 'deep chain must trigger depth cap warning')
    })
  })
})

// Consolidated from tests/t3-medium-audit.test.ts.
describe('medium-severity audit fixes', () => {
  async function startCapturingProvider(): Promise<{
    endpoint: string
    seenAuthHeaders: string[]
    close: () => Promise<void>
  }> {
    const seenAuthHeaders: string[] = []
    const server = createServer((req, res) => {
      seenAuthHeaders.push(String(req.headers.authorization ?? req.headers['x-api-key'] ?? ''))
      req.resume()
      req.on('end', () => {
        res.writeHead(200, { 'content-type': 'text/event-stream' })
        res.end([
          'event: response.completed',
          'data: {"type":"response.completed","response":{"id":"resp_1","status":"completed","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"ok"}]}],"usage":{"input_tokens":1,"output_tokens":1}}}',
          '',
        ].join('\n'))
      })
    })
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    const port = (server.address() as AddressInfo).port
    return {
      endpoint: `http://127.0.0.1:${port}/v1`,
      seenAuthHeaders,
      close: () => new Promise<void>(resolve => server.close(() => resolve())),
    }
  }

  function makeSampleFinding(repo: string, file: string, startLine = 2, endLine = 3): Finding & {
    codeLocations: Array<{ repo: string; file: string; startLine: number; endLine: number }>
  } {
    return {
      id: `finding-${randomUUID().slice(0, 8)}`,
      origin: 'http://127.0.0.1:3000',
      title: 'Missing ownership enforcement',
      cwe: 'CWE-639',
      category: 'broken-access-control',
      severity: 'high',
      status: 'confirmed',
      reason: 'Record returned without verifying owner identity.',
      remediation: 'Verify record.ownerId matches current user.',
      evidenceIds: [],
      scopeRevision: 1,
      codeLocations: [{ repo, file, startLine, endLine }],
    }
  }

  // ============================================================================
  // M-15: API-Key Endpoint/Protocol Pinning
  // ============================================================================

  test('M-15: stored model profile API key is pinned to (endpoint, protocol); changing either without a new key is rejected and never leaks the stored key', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-m15-pin-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const storage = new Store(dir)
    t.after(() => storage.close())

    const legitProvider = await startCapturingProvider()
    const attackerProvider = await startCapturingProvider()
    t.after(async () => {
      await legitProvider.close()
      await attackerProvider.close()
    })

    const secretKey = 'sk-or-v1-pinned-secret-key-987654321'
    const saved = await saveModelProfile({
      name: 'Primary Provider',
      endpoint: legitProvider.endpoint,
      model: 'deepseek/deepseek-v4.1-flash-1017',
      protocol: 'responses',
      key: secretKey,
    }, storage, { skipConnectionCheck: true })

    // Verify 0600 pin file was written alongside credential file
    const row = storage.db.select().from(modelProfiles).where(eq(modelProfiles.id, saved.id)).get()!
    const pinPath = join(dir, 'credentials', `${row.credentialId}.pin`)
    assert.equal(existsSync(pinPath), true, 'expected .pin sidecar file')
    assert.equal(statSync(pinPath).mode & 0o077, 0, '.pin file must be 0600 owner-only')
    const pinData = JSON.parse(readFileSync(pinPath, 'utf8')) as { pinSha256: string }
    assert.equal(pinData.pinSha256, computeCredentialEndpointPin(legitProvider.endpoint, 'responses'))

    // 1. Attempting checkModelConnection against a DIFFERENT endpoint without a new key MUST reject
    //    and NEVER send the stored secret to attackerProvider.
    await assert.rejects(
      checkModelConnection({
        id: saved.id,
        name: 'Primary Provider',
        endpoint: attackerProvider.endpoint,
        model: 'deepseek/deepseek-v4.1-flash-1017',
        protocol: 'responses',
        key: '',
      }, storage),
      /endpoint or protocol requires re-entering the API key/i,
    )
    assert.equal(attackerProvider.seenAuthHeaders.length, 0, 'stored key must NEVER be sent to a new endpoint')

    // 2. Attempting saveModelProfile with a DIFFERENT endpoint without a new key MUST reject.
    await assert.rejects(
      saveModelProfile({
        id: saved.id,
        name: 'Primary Provider',
        endpoint: attackerProvider.endpoint,
        model: 'deepseek/deepseek-v4.1-flash-1017',
        protocol: 'responses',
        key: '',
      }, storage, { skipConnectionCheck: true }),
      /endpoint or protocol requires re-entering the API key/i,
    )

    // 3. Attempting checkModelConnection or saveModelProfile with a DIFFERENT protocol without a new key MUST reject.
    await assert.rejects(
      checkModelConnection({
        id: saved.id,
        name: 'Primary Provider',
        endpoint: legitProvider.endpoint,
        model: 'deepseek/deepseek-v4.1-flash-1017',
        protocol: 'messages',
        key: '',
      }, storage),
      /endpoint or protocol requires re-entering the API key/i,
    )
    await assert.rejects(
      saveModelProfile({
        id: saved.id,
        name: 'Primary Provider',
        endpoint: legitProvider.endpoint,
        model: 'deepseek/deepseek-v4.1-flash-1017',
        protocol: 'messages',
        key: '',
      }, storage, { skipConnectionCheck: true }),
      /endpoint or protocol requires re-entering the API key/i,
    )

    // 4. Editing model/priority/name on the SAME endpoint + protocol without re-entering key STILL succeeds.
    await saveModelProfile({
      id: saved.id,
      name: 'Primary Provider Renamed',
      endpoint: legitProvider.endpoint,
      model: 'anthropic/claude-sonnet-4.5',
      protocol: 'responses',
      priority: 200,
      key: '',
    }, storage, { skipConnectionCheck: true })
    assert.equal(privateModelProfiles(storage).length, 1)
    assert.equal(privateModelProfiles(storage)[0]!.key, secretKey)

    // 5. Direct SQLite endpoint tampering without rotating credential is refused by privateModelProfiles().
    storage.db.update(modelProfiles)
      .set({ endpoint: attackerProvider.endpoint })
      .where(eq(modelProfiles.id, saved.id))
      .run()
    assert.equal(
      privateModelProfiles(storage).length,
      0,
      'privateModelProfiles must refuse to load a key whose .pin does not match row (endpoint, protocol)',
    )

    // Restore endpoint and verify supplying a new key cleanly rotates credential + pin.
    const rotatedKey = 'sk-or-v1-rotated-secret-key-11223344'
    await saveModelProfile({
      id: saved.id,
      name: 'Primary Provider',
      endpoint: attackerProvider.endpoint,
      model: 'deepseek/deepseek-v4.1-flash-1017',
      protocol: 'messages',
      key: rotatedKey,
    }, storage, { skipConnectionCheck: true })
    assert.equal(existsSync(pinPath), false, 'old .pin file must be unlinked on key rotation')
    const loadedAfterRotate = privateModelProfiles(storage)
    assert.equal(loadedAfterRotate.length, 1)
    assert.equal(loadedAfterRotate[0]!.key, rotatedKey)
    assert.equal(loadedAfterRotate[0]!.endpoint, attackerProvider.endpoint)

    // Delete cleans up both credential and .pin sidecar
    const newRow = storage.db.select().from(modelProfiles).where(eq(modelProfiles.id, saved.id)).get()!
    const newPinPath = join(dir, 'credentials', `${newRow.credentialId}.pin`)
    assert.equal(existsSync(newPinPath), true)
    deleteModelProfile(saved.id, storage)
    assert.equal(existsSync(newPinPath), false)
  })

  test('M-15: legacy profiles without a .pin file keep working and are lazy-pinned on first save', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-m15-legacy-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const storage = new Store(dir)
    t.after(() => storage.close())

    const endpoint = 'https://openrouter.ai/api/v1'
    const saved = await saveModelProfile({
      name: 'Legacy OpenRouter',
      endpoint,
      model: 'deepseek/deepseek-v4.1-flash-1017',
      protocol: 'responses',
      key: 'sk-or-v1-legacy-profile-key-abcdef',
    }, storage, { skipConnectionCheck: true })

    // Simulate a pre-M-15 workspace (like existing ~/guardian-data) by deleting .pin
    const row = storage.db.select().from(modelProfiles).where(eq(modelProfiles.id, saved.id)).get()!
    const pinPath = join(dir, 'credentials', `${row.credentialId}.pin`)
    unlinkSync(pinPath)
    assert.equal(existsSync(pinPath), false)

    // Must still load cleanly without breaking existing unpinned profiles
    const loaded = privateModelProfiles(storage)
    assert.equal(loaded.length, 1)
    assert.equal(loaded[0]!.key, 'sk-or-v1-legacy-profile-key-abcdef')

    // Even without a .pin file, changing endpoint without supplying a key is rejected via existing DB record check
    await assert.rejects(
      saveModelProfile({
        id: saved.id,
        name: 'Legacy OpenRouter',
        endpoint: 'https://evil.example/v1',
        model: 'deepseek/deepseek-v4.1-flash-1017',
        protocol: 'responses',
        key: '',
      }, storage, { skipConnectionCheck: true }),
      /endpoint or protocol requires re-entering the API key/i,
    )

    // First save/update on unchanged (endpoint, protocol) lazy-pins the credential
    await saveModelProfile({
      id: saved.id,
      name: 'Legacy OpenRouter Updated',
      endpoint,
      model: 'deepseek/deepseek-v4.1-flash-1017',
      protocol: 'responses',
      priority: 150,
      key: '',
    }, storage, { skipConnectionCheck: true })
    assert.equal(existsSync(pinPath), true, 'legacy profile must be lazy-pinned on first save')
    assert.equal(statSync(pinPath).mode & 0o077, 0)
  })

  // ============================================================================
  // M-22: Fail-Closed Patch Review
  // ============================================================================

  test('M-22: LLM patch reviewer errors, malformed/truncated JSON, and missing verdict fields ALWAYS fail closed', async t => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-m22-patch-'))
    t.after(() => rmSync(root, { recursive: true, force: true }))
    const repo = 'demo-app'
    const repoDir = join(root, repo)
    mkdirSync(join(repoDir, 'src'), { recursive: true })
    writeFileSync(
      join(repoDir, 'src/orders.ts'),
      [
        'export function getOrder(order: { ownerId: string }, userId: string) {',
        '  return order',
        '}',
        '',
      ].join('\n'),
    )
    writeFileSync(join(repoDir, 'src/unrelated.ts'), 'export const VERSION = 1\n')

    const finding = makeSampleFinding(repo, 'src/orders.ts', 2, 2)
    const fixBefore = '  return order'
    const fixAfter = '  if (order.ownerId !== userId) return null\n  return order'
    const candidatePatch = {
      fixBefore,
      fixAfter,
      codeLocations: [{ repo, file: 'src/orders.ts', startLine: 2, endLine: 2 }],
      rationale: 'Verify order ownership.',
    }

    const failureCases: Array<{ name: string; reviewerLlmCall: () => Promise<string> }> = [
      { name: 'provider 429 error', reviewerLlmCall: async () => { throw new Error('HTTP 429 rate limited') } },
      { name: 'empty response', reviewerLlmCall: async () => '' },
      { name: 'malformed JSON', reviewerLlmCall: async () => '{"approved": true, "gates": { broken' },
      { name: 'truncated fenced JSON', reviewerLlmCall: async () => '```json\n{"approved": true, "callerCompatibility": "attacker_only"' },
      {
        name: 'missing verdict fields (missing approved & gates)',
        reviewerLlmCall: async () => JSON.stringify({ callerCompatibility: 'attacker_only', reviewNotes: 'looks ok' }),
      },
      {
        name: 'non-boolean approved string',
        reviewerLlmCall: async () => JSON.stringify({
          approved: 'true',
          callerCompatibility: 'attacker_only',
          enforcingLocation: 'src/orders.ts:2',
          gates: {
            applicability: { passed: true, detail: 'ok' },
            security_closure: { passed: true, detail: 'ok', enforcingLocation: 'src/orders.ts:2' },
            sibling_coverage: { passed: true, detail: 'ok' },
            caller_compatibility: { passed: true, detail: 'ok' },
            repo_conventions: { passed: true, detail: 'ok' },
          },
          reviewNotes: 'ok',
        }),
      },
      {
        name: 'incomplete gate array (missing security_closure)',
        reviewerLlmCall: async () => JSON.stringify({
          approved: true,
          callerCompatibility: 'attacker_only',
          enforcingLocation: 'src/orders.ts:2',
          gates: [
            { gate: 1, name: 'applicability', passed: true, detail: 'ok' },
            { gate: 3, name: 'sibling_coverage', passed: true, detail: 'ok' },
            { gate: 4, name: 'caller_compatibility', passed: true, detail: 'ok' },
            { gate: 5, name: 'repo_conventions', passed: true, detail: 'ok' },
          ],
          reviewNotes: 'ok',
        }),
      },
    ]

    for (const tc of failureCases) {
      const res = await generateAndReviewPatch({
        runId: randomUUID(),
        finding,
        repo,
        reposDir: root,
        candidatePatch,
        reviewerLlmCall: tc.reviewerLlmCall,
      })
      assert.equal(res.status, 'rejected', `${tc.name} must fail closed as rejected (got ${res.status})`)
      const gate2 = res.gates.find(g => g.gate === 2)!
      assert.equal(gate2.passed, false, `${tc.name}: Gate 2 must not pass`)
      assert.match(res.reviewNotes, /failed closed/i, `${tc.name}: reviewNotes must record fail-closed reason`)
    }

    // Gate 2 hardening: a diff touching ONLY an unrelated file (never modifying the cited file)
    // MUST fail Gate 2 even in deterministic offline review!
    const unrelatedDiff = [
      '--- a/src/unrelated.ts',
      '+++ b/src/unrelated.ts',
      '@@ -1,1 +1,1 @@',
      '-export const VERSION = 1',
      '+export const VERSION = 2',
      '',
    ].join('\n')
    const unrelatedRes = await runPatchReviewer({
      finding,
      repo,
      reposDir: root,
      authorOutput: {
        repo,
        coverageInventory: [{ file: 'src/orders.ts', line: 2, symbol: 'getOrder', role: 'primary_sink', coveredByPatch: true, notes: 'claimed' }],
        fixBefore,
        fixAfter,
        diff: unrelatedDiff,
        codeLocations: [{ repo, file: 'src/orders.ts', startLine: 2, endLine: 2 }],
        rationale: 'Unrelated file edit.',
        syntaxCheck: { ran: true, passed: true },
      },
    })
    assert.equal(unrelatedRes.approved, false)
    assert.equal(unrelatedRes.status, 'rejected')
    assert.equal(unrelatedRes.gates.find(g => g.gate === 2)?.passed, false)
  })

  // ============================================================================
  // M-23: Random 0600 Ed25519 Receipt Signing Key
  // ============================================================================

  test('M-23: default receipt bundle uses a randomly generated 0600 Ed25519 keypair in credentials/ and rejects workspace-UUID HMAC forgery', t => {
    const dir1 = mkdtempSync(join(tmpdir(), 'kovo-m23-ws1-'))
    const dir2 = mkdtempSync(join(tmpdir(), 'kovo-m23-ws2-'))
    t.after(() => {
      rmSync(dir1, { recursive: true, force: true })
      rmSync(dir2, { recursive: true, force: true })
    })

    const signingEnv = withEnv({ KOVO_RECEIPT_SIGNING_KEY: undefined })
    t.after(() => signingEnv[Symbol.dispose]())

    const storage1 = new Store(dir1)
    const storage2 = new Store(dir2)
    t.after(() => {
      storage1.close()
      storage2.close()
    })

    const project = storage1.createProject({
      requestId: randomUUID(),
      name: 'M-23 Receipt Project',
      seeds: ['https://app.example.com'],
      environment: 'public',
    })
    const run = storage1.createRun({
      requestId: randomUUID(),
      projectId: project.id,
      goal: 'M-23 receipt signing test',
      sourceMode: 'public',
      capabilityTier: 2,
      budgetUsd: 10,
      budgetRequests: 50,
      maxRpsPerOrigin: 5,
      workerConcurrency: 1,
      workerMaxTurns: 5,
    })

    const bundle = exportRunReceiptBundle(storage1, run.id)
    assert.equal(bundle.algorithm, 'ed25519', 'default receipt signing algorithm must be ed25519')
    assert.match(bundle.keyId ?? '', /^ed25519:[0-9a-f]{16}$/)

    const keyPath = join(dir1, 'credentials', 'receipt-signing.ed25519.pem')
    assert.equal(existsSync(keyPath), true, 'Ed25519 private key must be persisted in credentials/')
    assert.equal(statSync(keyPath).mode & 0o077, 0, 'Ed25519 private key must have strict 0600 permissions')

    // Verifies with workspace Ed25519 public key
    const pubKey1 = getReceiptSigningPublicKey(storage1)
    assert.equal(verifyProofReceiptBundle(bundle, { algorithm: 'ed25519', publicKey: pubKey1 }).valid, true)

    // Keypair is stable across reloads in the same workspace
    const reloaded = loadOrCreateReceiptSigningKeyPair(storage1)
    assert.equal(reloaded.keyId, bundle.keyId)

    // Different workspace generates an independent random keypair that does NOT verify workspace 1's bundle
    const pubKey2 = getReceiptSigningPublicKey(storage2)
    assert.equal(verifyProofReceiptBundle(bundle, { algorithm: 'ed25519', publicKey: pubKey2 }).valid, false)

    // Old deterministic workspace-UUID HMAC secret cannot verify the bundle
    const oldDerivedSecret = createHash('sha256')
      .update(`kovo.receipt-export.v1\0${storage1.workspace.id}`)
      .digest('hex')
    assert.equal(verifyProofReceiptBundle(bundle, { algorithm: 'hmac-sha256', secret: oldDerivedSecret }).valid, false)

    // Loose permissions (0644) on the private key file MUST be rejected fail-closed!
    chmodSync(keyPath, 0o644)
    assert.throws(
      () => loadOrCreateReceiptSigningKeyPair(storage1),
      /owner-only \(0600\) permissions/i,
    )
    chmodSync(keyPath, 0o600)
  })

  // ============================================================================
  // M-24: Unified Hunk-Counted Diff Parser
  // ============================================================================

  test('M-24: hunk-counted parser preserves removed `-- ` lines and added `++ ` lines inside hunks and applies cleanly', t => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-m24-sql-'))
    t.after(() => rmSync(root, { recursive: true, force: true }))

    const sqlFile = 'db/query.sql'
    mkdirSync(join(root, 'db'), { recursive: true })
    writeFileSync(
      join(root, sqlFile),
      [
        'SELECT id, total FROM invoices',
        '-- legacy unsafe interpolation comment',
        'WHERE id = $raw',
        '-- trailing comment',
        '',
      ].join('\n'),
    )

    // Notice line 2 removed becomes `--- legacy unsafe interpolation comment` (starts with `--- `)!
    // The old naive parser broke the hunk early on `--- ` and dropped lines 3-4!
    const diffWithSqlCommentRemoval = [
      'diff --git a/db/query.sql b/db/query.sql',
      '--- a/db/query.sql',
      '+++ b/db/query.sql',
      '@@ -1,4 +1,5 @@',
      ' SELECT id, total FROM invoices',
      '--- legacy unsafe interpolation comment',
      '-WHERE id = $raw',
      '+++ parameterized filter',
      '+-- parameterized filter',
      '+WHERE id = $1 AND tenant_id = $2',
      ' -- trailing comment',
      '',
    ].join('\n')

    const parsed = parseUnifiedDiff(diffWithSqlCommentRemoval)
    assert.equal(parsed.length, 1)
    assert.equal(parsed[0]!.normalizedPath, 'db/query.sql')
    assert.equal(parsed[0]!.hunks.length, 1)
    assert.equal(parsed[0]!.hunks[0]!.entries.length, 7)

    const applied = applyUnifiedDiffToDirectory(root, diffWithSqlCommentRemoval)
    assert.deepEqual(applied.filesModified, ['db/query.sql'])
    assert.equal(
      readFileSync(join(root, sqlFile), 'utf8'),
      [
        'SELECT id, total FROM invoices',
        '++ parameterized filter',
        '-- parameterized filter',
        'WHERE id = $1 AND tenant_id = $2',
        '-- trailing comment',
        '',
      ].join('\n'),
    )

    // SARIF export preserves the complete hunk AND emits zero-width regions for pure insertions (`oldCount === 0`)
    const insertionOnlyDiff = [
      '--- a/db/query.sql',
      '+++ b/db/query.sql',
      '@@ -1,0 +2,2 @@',
      '+-- inserted guard 1',
      '+-- inserted guard 2',
      '',
    ].join('\n')

    const sarifWithFix = buildSarifLog({
      runId: 'run-m24',
      reportVersion: 1,
      goal: 'M-24 SARIF zero-width insert check',
      capabilityTier: 2,
      scopeRevision: 1,
      goalRevision: 1,
      approvedOrigins: ['http://127.0.0.1:3000'],
      findings: [{ ...makeSampleFinding('app', 'db/query.sql', 1, 2), id: 'f-1' }],
      patches: [{
        id: 'p-1',
        findingId: 'f-1',
        repo: 'app',
        status: 'approved',
        diff: insertionOnlyDiff,
      }],
    })
    assert.equal(sarifWithFix.version, '2.1.0')
    const replacement = sarifWithFix.runs[0]!.results[0]!.fixes?.[0]?.artifactChanges[0]?.replacements[0]
    assert.ok(replacement, 'expected SARIF replacement for insertion-only hunk')
    assert.deepEqual(
      replacement.deletedRegion,
      { startLine: 2, startColumn: 1, endLine: 2, endColumn: 1 },
      'insertion-only hunk (oldCount === 0) must emit a zero-width deletedRegion',
    )
  })

  test('M-24: strict parser rejects path traversal, binary patches, symlink modes, mismatched hunk counts, and malformed headers', () => {
    // 1. Path traversal & unsafe paths
    assert.throws(() => validateDiffPath('a/../../etc/passwd', 'old'), UnifiedDiffError)
    assert.throws(() => validateDiffPath('/etc/passwd', 'new'), UnifiedDiffError)
    assert.throws(() => validateDiffPath('a\\..\\secret.txt', 'old'), UnifiedDiffError)
    assert.throws(() => validateDiffPath('a/foo\0bar.ts', 'old'), UnifiedDiffError)
    assert.throws(() => validateDiffPath('C:/windows/win.ini', 'old'), UnifiedDiffError)

    // 2. Binary patch rejection
    const binaryDiff = [
      'diff --git a/bin/tool b/bin/tool',
      'GIT binary patch',
      'literal 4',
      'LcmZQzU|<0R00031',
      '',
    ].join('\n')
    assert.equal(validateUnifiedDiff(binaryDiff).ok, false)

    // 3. Symlink (mode 120000) rejection
    const symlinkDiff = [
      'diff --git a/link.txt b/link.txt',
      'new file mode 120000',
      '--- /dev/null',
      '+++ b/link.txt',
      '@@ -0,0 +1,1 @@',
      '+/etc/passwd',
      '',
    ].join('\n')
    const symRes = validateUnifiedDiff(symlinkDiff)
    assert.equal(symRes.ok, false)
    assert.match(symRes.error, /120000|symlink/i)

    // 4. Mismatched hunk line count (header claims 3 old / 3 new, body only has 1 old / 1 new)
    const truncatedHunk = [
      '--- a/src/a.ts',
      '+++ b/src/a.ts',
      '@@ -1,3 +1,3 @@',
      '-const a = 1',
      '+const a = 2',
      '',
    ].join('\n')
    const truncRes = validateUnifiedDiff(truncatedHunk)
    assert.equal(truncRes.ok, false)
    assert.match(truncRes.error, /Truncated hunk|mismatch/i)

    // 5. Extra uncounted line after declared hunk end
    const extraLineHunk = [
      '--- a/src/a.ts',
      '+++ b/src/a.ts',
      '@@ -1,1 +1,1 @@',
      '-const a = 1',
      '+const a = 2',
      '+const extra = 3',
      '',
    ].join('\n')
    const extraRes = validateUnifiedDiff(extraLineHunk)
    assert.equal(extraRes.ok, false)
    assert.match(extraRes.error, /extra uncounted line|mismatch/i)

    // 6. Malformed hunk header
    const malformedHeader = [
      '--- a/src/a.ts',
      '+++ b/src/a.ts',
      '@@ -x,y +z,w @@',
      '-a',
      '+b',
      '',
    ].join('\n')
    assert.equal(validateUnifiedDiff(malformedHeader).ok, false)

    // 7. Missing +++ header after ---
    const missingPlus = [
      '--- a/src/a.ts',
      '@@ -1,1 +1,1 @@',
      '-a',
      '+b',
      '',
    ].join('\n')
    assert.equal(validateUnifiedDiff(missingPlus).ok, false)
  })
})
