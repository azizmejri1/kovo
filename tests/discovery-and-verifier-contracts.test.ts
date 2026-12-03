/**
 * Discovery, scope-policy, and verifier contract suite.
 *
 * Consolidates former per-ticket v6/v8 files (reflection occurrence analysis, staging_isolated tagging,
 * vault auto-binding of sealed values, deterministic-engine determinism, causal-fingerprint FP fixes and
 * verify-claims budgets). Each former file lives in its own `describe` block with its original cases and
 * assertions unchanged.
 */

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { once } from 'node:events'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { createServer, request as httpRequest } from 'node:http'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { createServer as createH2Server } from 'node:http2'
import type { ServerHttp2Stream } from 'node:http2'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { loadRepoMoveLedger, resolveCanonicalPath } from '../scripts/lib/path-aliases.ts'
import { DerivedCapabilityVault } from '../src/server/boundary/custody/derived.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { evaluateScopeRequest, tenantTagForRun } from '../src/server/core/scope/policy.ts'
import type { ScopePolicy } from '../src/server/core/scope/policy.ts'
import {
  buildProbeRequest,
  cleanupStagedEntities,
  collapseRouteVariants,
  enumerateHypotheses,
  probeHypothesisMutates,
  rankEndpoints,
  rankEngineParams,
  runDeterministicEngine,
  stagingCleanupTarget,
  stagingProbeTag,
  tagStagingEntityBody,
  tagStagingEntityForm,
} from '../src/server/discovery/detectors/deterministic-engine.ts'
import type {
  EndpointHarvest,
  EngineEndpoint,
  EngineHypothesis,
  EngineParam,
} from '../src/server/discovery/detectors/deterministic-engine.ts'
import { Execution, selectRankedProbeTargets } from '../src/server/execution.ts'
import { graphLeadTargets } from '../src/server/graph-leads.ts'
import { analyzeXssReflection } from '../src/server/probes/xss.ts'
import { probeDifferential } from '../src/server/surface-engine.ts'
import { causalFingerprints, TranscriptStore } from '../src/server/verify-claims.ts'
import type { VerifyClaimCheck } from '../src/server/verify-claims.ts'
import { VERIFY_NONCE_HEADER, VERIFY_RPC_HEADER, VerifyRpcServer } from '../src/server/verify/rpc/verify-rpc.ts'
import { verifyScript } from '../src/server/verify/script/verify-runner.ts'
import type { AttemptExecution, VerifyAttemptSession } from '../src/server/verify/script/verify-runner.ts'
import { withEnv } from './helpers/with-env.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

// Consolidated from tests/v6-xss-occurrence.test.ts.
describe('reflection occurrence analysis', () => {
  /**
   * v6 XSS occurrence analysis: the reflection analyzer must inspect every canary occurrence, not
   * just the first one. A filter control that HTML-escapes the term must not mask a raw echo later
   * in the same response. Escaped-only echoes and legitimately encoded values stay silent.
   */

    const CANARY = 'gxssdeadbeef'

  function analyze(body: string, mediaType = 'text/html; charset=utf-8') {
    return analyzeXssReflection(body, mediaType, CANARY)
  }

  // ---------------------------------------------------------------------------
  // Multi-occurrence analysis
  // ---------------------------------------------------------------------------

  test('xss occurrence: first escaped attribute echo does not mask a later raw HTML-body echo', () => {
    // Shape of og.account-search-xss: escaped in the filter input, raw in the results banner.
    const body =
      `<form class="account-filter"><input name="q" value="${CANARY}&quot;&#39;&lt;&gt;" /></form>` +
      `<p class="results-banner">Results for ${CANARY}"'<> (3)</p>` +
      `<ul class="account-results"><li>Example</li></ul>`
    const analysis = analyze(body)
    assert.equal(analysis.reflected, true)
    assert.equal(analysis.occurrences, 2)
    assert.equal(analysis.exploitable, true)
    assert.equal(analysis.context, 'html_body')
    assert.deepEqual(analysis.unencodedChars, ['"', "'", '<', '>'])
  })

  test('xss occurrence: escaped-only echo stays silent', () => {
    const body =
      `<form class="account-filter"><input name="q" value="${CANARY}&quot;&#39;&lt;&gt;" /></form>` +
      `<p class="results-banner">Results for ${CANARY}&quot;&#39;&lt;&gt; (0)</p>`
    const analysis = analyze(body)
    assert.equal(analysis.reflected, true)
    assert.equal(analysis.exploitable, false)
    assert.deepEqual(analysis.unencodedChars, [])
  })

  test('xss occurrence: mixed encodings (&lt;, &#x3c;, &quot;) are not raw', () => {
    const body =
      `<div>${CANARY}&lt;&#x3c;&#60;</div>` +
      `<div>${CANARY}&#34;&#x22;&quot;</div>` +
      `<div>${CANARY}&apos;&#39;&#x27;</div>` +
      `<div>${CANARY}&gt;&#x3e;&#62;</div>`
    const analysis = analyze(body)
    assert.equal(analysis.exploitable, false)
    assert.deepEqual(analysis.unencodedChars, [])
  })

  test('xss occurrence: picks the strongest context among multiple raw echoes', () => {
    const body =
      `<input value="${CANARY}"'<>" />` +
      `<div>${CANARY}"'<></div>`
    const analysis = analyze(body)
    assert.equal(analysis.occurrences, 2)
    assert.equal(analysis.exploitable, true)
    assert.equal(analysis.context, 'html_body')
  })

  test('xss occurrence: raw echo inside a quoted JS event-handler attribute signals', () => {
    const body = `<button type="button" onclick="go('${CANARY}"'<>')">Run</button>`
    const analysis = analyze(body)
    assert.equal(analysis.exploitable, true)
    assert.equal(analysis.context, 'event_handler_attr')
    assert.ok(analysis.unencodedChars.includes("'"))
  })

  test('xss occurrence: raw echo inside a single-quoted attribute signals', () => {
    const body = `<input title='${CANARY}"'<>' />`
    const analysis = analyze(body)
    assert.equal(analysis.exploitable, true)
    assert.equal(analysis.context, 'html_attr')
    assert.ok(analysis.unencodedChars.includes("'"))
  })

  test('xss occurrence: URL-encoded echo in a URL parameter is not a signal', () => {
    const body = `<a href="/search?q=${CANARY}%22%27%3C%3E">search</a>`
    const analysis = analyze(body)
    assert.equal(analysis.reflected, true)
    assert.equal(analysis.exploitable, false)
    assert.deepEqual(analysis.unencodedChars, [])
  })

  test('xss occurrence: JSON/JS escaped echo in a script string is not a signal', () => {
    const body = `<script>const q = ${JSON.stringify(CANARY + `"'<>`)};</script>`
    const analysis = analyze(body)
    // JSON.stringify escapes the double quote but leaves ' < > literal; < enables a script breakout.
    assert.equal(analysis.context, 'js_string')
    assert.equal(analysis.exploitable, true)
    assert.deepEqual(analysis.unencodedChars, ["'", '<', '>'])
  })

  test('xss occurrence: fully escaped script string stays silent', () => {
    const body = `<script>const q = "${CANARY}\\u0022\\u0027\\u003c\\u003e";</script>`
    const analysis = analyze(body)
    assert.equal(analysis.exploitable, false)
    assert.deepEqual(analysis.unencodedChars, [])
  })

  test('xss occurrence: marker echoed without its suffix (sanitizer strip) is not a signal', () => {
    const body = `<input value="${CANARY}" />`
    const analysis = analyze(body)
    assert.equal(analysis.exploitable, false)
  })

  test('xss occurrence: naive canary string match does not count markup accidentally near the echo', () => {
    const body = `<p>Hello ${CANARY} <strong>world</strong></p>`
    const analysis = analyze(body)
    assert.equal(analysis.exploitable, false)
  })

  test('xss occurrence: reflection inside an HTML comment is inert', () => {
    const body = `<!-- debug echo: ${CANARY}"'<> -->`
    const analysis = analyze(body)
    assert.equal(analysis.exploitable, false)
  })

  test('xss occurrence: absent marker reports not reflected', () => {
    const analysis = analyze('<div>nothing here</div>')
    assert.equal(analysis.reflected, false)
    assert.equal(analysis.exploitable, false)
    assert.equal(analysis.occurrences, 0)
  })

  // ---------------------------------------------------------------------------
  // End-to-end probe verdict on the opsportal shape
  // ---------------------------------------------------------------------------

  async function fixture(handler: (req: IncomingMessage, res: ServerResponse) => void) {
    const server = createServer((req, res) => handler(req, res)).listen(0, '127.0.0.1')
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

  function lab(run: () => Promise<unknown>): Promise<unknown> {
    return withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, run)
  }

  async function probeSearch(escapedBanner: boolean) {
    const escape = (term: string) => term.replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c] ?? c))
    const render = (term: string) => {
      const banner = escapedBanner ? escape(term) : term
      return `<form><input name="q" value="${escape(term)}" /></form><p class="banner">Results for ${banner}</p>`
    }
    const fx = await fixture((req, res) => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1')
      res.setHeader('Content-Type', 'text/html; charset=utf-8')
      res.end(render(url.searchParams.get('q') ?? ''))
    })
    try {
      const result = await lab(() => probeDifferential(
        { probeClass: 'xss_context', origin: fx.origin, pathAndQuery: '/search?q=hi', param: 'q' } as unknown as Parameters<typeof probeDifferential>[0],
        new RequestBroker({ rejectUnauthorized: false }),
        grant(fx.origin),
        undefined,
        AbortSignal.timeout(15_000),
      ))
      return result as { verdict: string; anomalies: Array<{ type: string; context?: string }> }
    } finally {
      await fx.close()
    }
  }

  test('xss occurrence: probe signals when an escaped attribute echo precedes a raw banner echo', async () => {
    const result = await probeSearch(false)
    assert.equal(result.verdict, 'signal')
    const hit = result.anomalies.find(a => a.type === 'xss_context')
    assert.ok(hit)
    assert.equal(hit.context, 'html_body')
  })

  test('xss occurrence: probe stays silent when every echo is escaped', async () => {
    const result = await probeSearch(true)
    assert.equal(result.verdict, 'no_signal')
    assert.equal(result.anomalies.length, 0)
  })
})

// Consolidated from tests/v6-staging-tag.test.ts.
describe('staging_isolated tagging contract', () => {
  /**
   * v6 staging_isolated tagging contract.
   *
   * Defensive QA framing: the scope policy already refuses untagged staging mutations. These tests
   * pin that probe generation (not the policy) carries the run tag, that an untaggable mutation is
   * skipped locally instead of being refused by the broker, and that the fixture's run-scoped cleanup
   * hook removes tagged entities while leaving pre-existing owner rows untouched.
   */

    const origin = 'https://staging.example.com'
  const runId = 'run-stag-1'
  const tenantTag = tenantTagForRun(runId)
  const publicAddress = { address: '93.184.216.34', family: 4 as const }

  function stagingPolicy(overrides: Partial<ScopePolicy> = {}): ScopePolicy {
    return {
      mode: 'staging_isolated',
      targetOrigins: [origin],
      routeDenylist: [],
      tenantTag,
      runId,
      ...overrides,
    }
  }

  function endpoint(method: string, pathTemplate: string) {
    return { id: `${method}:${pathTemplate}`, origin, method, pathTemplate, params: [], riskScore: 80, source: 'openapi' as const }
  }

  function postHypothesis(pathAndQuery: string, jsonBody: Record<string, unknown>): EngineHypothesis {
    return {
      key: `mass_assignment|${pathAndQuery}`,
      endpoint: endpoint('POST', pathAndQuery),
      probeClass: 'mass_assignment',
      intent: 'mass_assignment',
      method: 'POST',
      pathAndQuery,
      jsonBody,
      risk: 80,
    }
  }

  test('v6 staging-tag: mutating probe carries the run tag on values and headers, and is authorized', () => {
    const hyp = postHypothesis('/v1/checkout/start', { name: 'cart', title: 'probe', total: 249 })
    assert.equal(probeHypothesisMutates(hyp), true)

    const staging = stagingProbeTag({
      environmentMode: 'staging_isolated',
      entityTag: tenantTag,
      runId,
      method: hyp.method,
      probeClass: hyp.probeClass,
      pathAndQuery: hyp.pathAndQuery,
      mutates: probeHypothesisMutates(hyp),
      jsonBody: hyp.jsonBody,
    })
    assert.equal(staging.action, 'tag')
    assert.equal(staging.headers?.['x-kovo-run-id'], runId)
    assert.equal(staging.headers?.['x-kovo-tenant-tag'], tenantTag)
    assert.equal(staging.jsonBody?.name, `${tenantTag}cart`)
    assert.equal(staging.jsonBody?.title, `${tenantTag}probe`)
    assert.equal(staging.jsonBody?.total, 249, 'numeric prices are never rewritten')

    // The tagged request passes the unchanged scope policy; the same body without the tag is refused.
    const request = buildProbeRequest(hyp, 20, { runId, assignmentId: 'asg-1' }, staging)
    const allowed = evaluateScopeRequest(stagingPolicy(), {
      origin,
      method: 'POST',
      pathAndQuery: request.pathAndQuery,
      body: JSON.stringify(request.jsonBody),
      headers: request.headers,
    })
    assert.equal(allowed.allowed, true, allowed.reason)
    assert.equal(allowed.code, 'allowed')

    const untagged = evaluateScopeRequest(stagingPolicy(), {
      origin,
      method: 'POST',
      pathAndQuery: request.pathAndQuery,
      body: JSON.stringify(hyp.jsonBody),
    })
    assert.equal(untagged.allowed, false)
    assert.equal(untagged.code, 'staging_untagged_mutation', 'safety is unchanged: untagged writes stay refused')
  })

  test('v6 staging-tag: read-only probes and non-staging modes are never tagged', () => {
    const getHyp: EngineHypothesis = {
      key: 'authz|invoices',
      endpoint: endpoint('GET', '/v1/invoices/:id'),
      probeClass: 'authz_matrix',
      intent: 'authz',
      method: 'GET',
      pathAndQuery: '/v1/invoices/{{id}}',
      resourceIds: ['inv-alpha-1'],
      risk: 90,
    }
    assert.equal(probeHypothesisMutates(getHyp), false)
    const readOnly = stagingProbeTag({
      environmentMode: 'staging_isolated',
      entityTag: tenantTag,
      runId,
      method: getHyp.method,
      probeClass: getHyp.probeClass,
      pathAndQuery: getHyp.pathAndQuery,
      mutates: probeHypothesisMutates(getHyp),
    })
    assert.equal(readOnly.action, 'none')
    assert.equal(readOnly.reason, 'read_only')

    for (const mode of ['prod_readonly', 'ephemeral_lab'] as const) {
      const staging = stagingProbeTag({
        environmentMode: mode,
        entityTag: null,
        runId,
        method: 'POST',
        probeClass: 'mass_assignment',
        pathAndQuery: '/v1/checkout/start',
        jsonBody: { name: 'cart' },
      })
      assert.equal(staging.action, 'none')
      assert.equal(staging.reason, 'not_staging')
    }
  })

  test('v6 staging-tag: an untaggable identity mutation is skipped instead of reaching the policy', () => {
    for (const path of ['/login', '/api/session/token', '/accounts/password/reset']) {
      const staging = stagingProbeTag({
        environmentMode: 'staging_isolated',
        entityTag: tenantTag,
        runId,
        method: 'POST',
        probeClass: 'auth_protocol_audit',
        pathAndQuery: path,
        mutates: true,
      })
      assert.equal(staging.action, 'skip', `${path} must be skipped`)
      assert.equal(staging.reason, 'pre_existing_identity')
    }

    // Missing run tag is also untaggable in staging: skip, never send an untagged mutation.
    const missing = stagingProbeTag({
      environmentMode: 'staging_isolated',
      entityTag: null,
      runId: null,
      method: 'POST',
      probeClass: 'mass_assignment',
      pathAndQuery: '/v1/checkout/start',
      mutates: true,
    })
    assert.equal(missing.action, 'skip')
    assert.equal(missing.reason, 'missing_tag')

    // The engine's counter records the skip; the uploaded body is not silently sent untagged.
    const hyp = postHypothesis('/login', { email: 'alice@staging.example.invalid' })
    const request = buildProbeRequest(hyp, 10, { runId: '', assignmentId: 'asg-1' })
    assert.equal(request.headers, undefined, 'a skipped mutation builds no tag headers')
  })

  test('v6 prod_readonly still refuses staging writes and ephemeral remains open', () => {
    const readonly = evaluateScopeRequest(
      stagingPolicy({ mode: 'prod_readonly', tenantTag: null }),
      { origin, method: 'POST', pathAndQuery: '/v1/checkout/start', body: JSON.stringify({ name: `${tenantTag}cart` }), headers: { 'x-kovo-tenant-tag': tenantTag } },
    )
    assert.equal(readonly.allowed, false)
    assert.equal(readonly.code, 'readonly_environment')

    const ephemeral = evaluateScopeRequest(
      { mode: 'ephemeral_lab', targetOrigins: [origin], routeDenylist: [] },
      { origin, method: 'POST', pathAndQuery: '/v1/checkout/start', body: JSON.stringify({ name: 'cart' }) },
    )
    assert.equal(ephemeral.allowed, true)
    assert.equal(ephemeral.code, 'allowed')
  })

  test('v6 staging-tag: entity taggers touch only benign string fields', () => {
    const json = tagStagingEntityBody(
      { name: 'n', email: 'a@example.invalid', memo: 'm', slug: 's', total: 3, id: 'inv-alpha-1', password: 'p' },
      tenantTag,
    )
    assert.equal(json.name, `${tenantTag}n`)
    assert.equal(json.email, `${tenantTag}a@example.invalid`)
    assert.equal(json.memo, `${tenantTag}m`)
    assert.equal(json.slug, `${tenantTag}s`)
    assert.equal(json.total, 3)
    assert.equal(json.id, 'inv-alpha-1', 'pre-existing owner-row identifiers are never rewritten')
    assert.equal(json.password, 'p')

    const form = tagStagingEntityForm({ name: 'n', price: '100' }, tenantTag)
    assert.equal(form.name, `${tenantTag}n`)
    assert.equal(form.price, '100')
  })

  test('v6 staging-tag: engine counts tagged vs skipped mutations and never sends the skipped probe', async () => {
    const captured: Array<{ pathAndQuery: string; headers?: Record<string, string>; jsonBody?: Record<string, unknown> }> = []
    const report = await runDeterministicEngine({
      runId,
      assignmentId: 'asg-1',
      signal: new AbortController().signal,
      endpoints: [
        endpoint('POST', '/api/admin/orders'),
        endpoint('POST', '/api/admin/login'),
      ],
      personas: [],
      broker: {} as never,
      grant: { tier: 3, canRead: () => true, audit: () => {}, scopePolicy: stagingPolicy() } as Grant,
      backend: {} as never,
      tier: 3,
      maxRequests: 20,
      maxDurationMs: 10_000,
      environmentMode: 'staging_isolated',
      entityTag: tenantTag,
      probe: async req => {
        captured.push({ pathAndQuery: req.pathAndQuery, headers: req.headers, jsonBody: req.jsonBody })
        return {
          probeClass: req.probeClass,
          origin: req.origin,
          pathAndQuery: req.pathAndQuery,
          verdict: 'no_signal',
          summary: 'no signal',
          anomalies: [],
          details: {},
          requestsSent: 1,
          exchangeIds: [],
          stoppedReason: null,
          notes: [],
          durationMs: 1,
        } as never
      },
      onConfirmed: () => null,
    })
    assert.ok(report.stagingTaggedMutations >= 1, 'the create-shaped mutation is tagged')
    assert.equal(report.stagingUntaggedSkipped, 1, 'the login mutation is skipped locally')
    assert.equal(captured.some(req => /\/login$/.test(req.pathAndQuery)), false, 'skipped probe never reaches the probe layer')
    const orders = captured.find(req => req.pathAndQuery === '/api/admin/orders')
    assert.ok(orders)
    assert.equal(orders!.headers?.['x-kovo-tenant-tag'], tenantTag)
    assert.equal(orders!.headers?.['x-kovo-run-id'], runId)
  })

  test('v6 staging-tag: cleanup falls back to the next in-scope origin when the label is mis-mapped', async () => {
    const h2Origin = 'https://h2.staging.example.com'
    const entities = new Set([`${tenantTag}cart-9`])
    const hits: string[] = []
    const broker = new RequestBroker({
      resolve: async () => [publicAddress],
      transport: async (url: URL) => {
        hits.push(url.origin)
        if (url.origin === h2Origin) {
          return { status: 404, headers: { 'content-type': 'application/json' }, body: JSON.stringify({ error: 'not_found' }) }
        }
        let removed = 0
        for (const id of [...entities]) {
          if (id.startsWith(`${tenantTag}`)) { entities.delete(id); removed += 1 }
        }
        return { status: 200, headers: { 'content-type': 'application/json' }, body: JSON.stringify({ removed, restored: 0 }) }
      },
    })
    const grant: Grant = {
      tier: 3,
      canRead: () => true,
      scopePolicy: stagingPolicy({ targetOrigins: [origin, h2Origin] }),
      audit: () => {},
    }
    const cleaned = await cleanupStagedEntities({
      endpoints: [
        { origin: h2Origin, method: 'POST', pathTemplate: '/__staging__/cleanup' },
        { origin, method: 'GET', pathTemplate: '/v1/health' },
      ],
      runId,
      broker,
      grant,
      signal: new AbortController().signal,
    })
    assert.equal(cleaned, 1)
    assert.deepEqual(hits, [h2Origin, origin], 'teardown retries the hook on the real app origin')
    assert.equal(entities.size, 0)
  })

  test('v6 staging-tag: run-scoped cleanup hook removes tagged entities only', async () => {
    const cleanupPath = '/__staging__/cleanup'
    const entities = new Set([
      'inv-alpha-1',
      `${tenantTag}cart-1`,
      `${tenantTag}order-2`,
    ])
    const calls: Array<{ method: string; url: string; body: string }> = []
    const broker = new RequestBroker({
      resolve: async () => [publicAddress],
      transport: async (url: URL, _address, _signal, options) => {
        calls.push({ method: options?.method ?? 'GET', url: url.href, body: options?.body ?? '' })
        const queryRunId = url.searchParams.get('runId') ?? ''
        let removed = 0
        for (const id of [...entities]) {
          if (id.startsWith(`kovo-qa-${queryRunId}-`)) {
            entities.delete(id)
            removed += 1
          }
        }
        return {
          status: 200,
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ runId: queryRunId, removed, restored: 0, remaining: [] }),
        }
      },
    })
    const grant: Grant = {
      tier: 3,
      canRead: value => value === origin,
      scopePolicy: stagingPolicy(),
      audit: () => {},
    }

    assert.deepEqual(stagingCleanupTarget([endpoint('POST', cleanupPath)], runId), {
      origin,
      pathAndQuery: `${cleanupPath}?runId=${runId}`,
    })
    assert.equal(stagingCleanupTarget([endpoint('GET', cleanupPath)], runId), null, 'cleanup hook must be POST')

    const cleaned = await cleanupStagedEntities({
      endpoints: [{ origin, method: 'POST', pathTemplate: cleanupPath }],
      runId,
      broker,
      grant,
      signal: new AbortController().signal,
    })
    assert.equal(cleaned, 2, 'both tagged entities are reported removed')
    assert.equal(calls.length, 1)
    assert.equal(calls[0].method, 'POST')
    assert.equal(new URL(calls[0].url).searchParams.get('runId'), runId)
    assert.deepEqual([...entities], ['inv-alpha-1'], 'pre-existing owner row survives cleanup')
  })
})

// Consolidated from tests/v8-q29-vault-autobind.test.ts.
describe('vault auto-binding of sealed values', () => {
  /**
   * Queue #29 regression suite: encapsulated vault auto-binding of literal sealed values.
   *
   *  1. `DerivedCapabilityVault.matchSealedHandlesInRequest` returns only `{ handleId, rawDigest }`
   *     (raw values never leave the vault) and skips short/trivial, expired, run-mismatched and
   *     origin-incompatible entries.
   *  2. `http.send`, `http2`, `race` (every burst exchange) and `async.awaitResult` attest
   *     `consumedCapabilities` + `injectedRequestDigests` when a worker sends the literal sealed
   *     value instead of a `cap:...` placeholder, so `value_binding` verifies.
   *  3. A literal derived JWT (sealed by `crypto.jwtSign`) passed in a header also attests
   *     `derived_crypto_binding`.
   *  4. Control: without a seal, literal values never produce consumed capabilities.
   */

    const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
  const ORDER_ID = 'ord_7Kq2xZ9mVb41'
  const SIGNING_SECRET = 'autobind-signing-key-5566778899'

  async function rpcCall(socketPath: string, token: string, nonce: string, op: string, args: Record<string, unknown>): Promise<{ ok: boolean; result?: unknown; error?: string }> {
    const payload = JSON.stringify({ op, args })
    return await new Promise((resolve, reject) => {
      const req = httpRequest({
        socketPath, path: '/rpc', method: 'POST',
        headers: { 'content-type': 'application/json', 'content-length': Buffer.byteLength(payload), [VERIFY_RPC_HEADER]: token, [VERIFY_NONCE_HEADER]: nonce },
      }, (res) => {
        const chunks: Buffer[] = []
        res.on('data', c => chunks.push(Buffer.from(c)))
        res.on('end', () => { try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))) } catch (err) { reject(err) } })
      })
      req.on('error', reject)
      req.end(payload)
    })
  }

  function makeGrant(origin: string): Grant {
    return {
      canRead: (o: string) => { try { return new URL(o).origin === origin } catch { return o === origin } },
      allowLocalLab: true,
      tier: 3,
      isStateChangeApproved: () => true,
      audit: () => undefined,
    }
  }

  async function startFixture() {
    const settled = new Set<string>()
    const server = createServer((req, res) => {
      const chunks: Buffer[] = []
      req.on('data', c => chunks.push(Buffer.from(c)))
      req.on('end', () => {
        const body = Buffer.concat(chunks).toString('utf8')
        const url = new URL(req.url ?? '/', 'http://127.0.0.1')
        const send = (status: number, value: unknown) => {
          res.writeHead(status, { 'content-type': 'application/json' })
          res.end(JSON.stringify(value))
        }
        if (url.pathname === '/api/orders' && req.method === 'POST') {
          return send(201, { order_id: ORDER_ID, code: 'ab12', state: 'approved', signingKey: SIGNING_SECRET })
        }
        const receipt = /^\/api\/orders\/([^/]+)\/receipt$/.exec(url.pathname)
        if (receipt) {
          const id = decodeURIComponent(receipt[1]!)
          return id === ORDER_ID ? send(200, { id, amountCents: 125000, payee: 'acct-foreign' }) : send(403, { error: 'forbidden' })
        }
        if (url.pathname === '/api/settle' && req.method === 'POST') {
          let parsed: { order_id?: string } = {}
          try { parsed = JSON.parse(body) } catch { /* ignore */ }
          const id = parsed.order_id ?? ''
          if (id !== ORDER_ID) return send(404, { error: 'not_found' })
          // Deliberately racy: first two arrivals both settle.
          if (settled.size >= 2) return send(409, { error: 'already_settled' })
          settled.add(`${settled.size}`)
          return send(200, { settled: true, id })
        }
        if (url.pathname === '/api/status') {
          return send(200, { id: url.searchParams.get('id'), state: 'done', ready: true })
        }
        if (url.pathname === '/api/signed') {
          const sig = String(req.headers['x-signature'] ?? '')
          const [jh, jp, js] = sig.split('.')
          const validJwt = Boolean(jh && jp && js && createHmac('sha256', SIGNING_SECRET).update(`${jh}.${jp}`).digest('base64url') === js)
          const validHmac = sig === createHmac('sha256', SIGNING_SECRET).update('GET /api/signed').digest('hex')
          const ok = validJwt || validHmac
          return send(ok ? 200 : 401, { ok })
        }
        return send(200, { ok: true })
      })
    })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    const addr = server.address() as { port: number }
    return { server, origin: `http://127.0.0.1:${addr.port}` }
  }

  async function startRpc(origin: string, runId: string, nowFn?: () => number) {
    const hostDir = mkdtempSync(join(tmpdir(), 'kovo-q29-'))
    const vault = new DerivedCapabilityVault({ runId, ...(nowFn ? { now: nowFn } : {}) })
    const rpc = new VerifyRpcServer({
      runId, assignmentId: 'assign-q29', broker: new RequestBroker(), grant: makeGrant(origin),
      targetOrigins: [origin], hostDir, capabilityVault: vault,
    })
    await rpc.start()
    const call = (op: string, args: Record<string, unknown>) => rpcCall(rpc.socketPath, rpc.token, rpc.nonce, op, args)
    const close = async () => { await rpc.close(); rmSync(hostDir, { recursive: true, force: true }) }
    return { rpc, vault, call, close }
  }

  test('vault.matchSealedHandlesInRequest returns only handle/digest and honors expiry, run, origin and triviality filters', () => {
    let nowMs = 1_700_000_000_000
    const vault = new DerivedCapabilityVault({ runId: 'run-q29-unit', now: () => nowMs })
    const longMeta = vault.seal({ hopReceiptId: '1', slot: 'order_id', rawValue: ORDER_ID })
    vault.seal({ hopReceiptId: '1', slot: 'short', rawValue: 'ab12' })
    vault.seal({ hopReceiptId: '1', slot: 'trivial', rawValue: 'approved' })
    vault.seal({ hopReceiptId: '1', slot: 'repeat', rawValue: '0000000000' })
    const scoped = vault.seal({ hopReceiptId: '1', slot: 'scoped', rawValue: 'scoped-value-123456', allowedOrigins: ['https://a.example'] })
    const spaced = vault.seal({ hopReceiptId: '1', slot: 'spaced', rawValue: 'has space & amp 99' })
    vault.seal({ hopReceiptId: '1', slot: 'expiring', rawValue: 'expiring-value-778899', ttlMs: 1000 })

    const parts = [
      `/api/orders/${ORDER_ID}/receipt?q=ab12&s=approved&z=0000000000`,
      `x=${encodeURIComponent('has space & amp 99')}`,
      '{"v":"scoped-value-123456","e":"expiring-value-778899"}',
    ]
    const hits = vault.matchSealedHandlesInRequest({ runId: 'run-q29-unit', targetOrigin: 'http://127.0.0.1:1', parts })
    assert.deepEqual(hits.map(h => h.handleId).sort(), [longMeta.handle, spaced.handle, 'cap:hop_1:expiring'].sort())
    for (const h of hits) assert.deepEqual(Object.keys(h).sort(), ['handleId', 'rawDigest'])
    assert.equal(hits.find(h => h.handleId === longMeta.handle)!.rawDigest, longMeta.sha256)
    const serialized = JSON.stringify(hits)
    assert.equal(serialized.includes(ORDER_ID), false, 'raw values must never leave the vault')

    // Origin-compatible scoped entry matches only for its allowed origin.
    const scopedHits = vault.matchSealedHandlesInRequest({ targetOrigin: 'https://a.example', parts })
    assert.ok(scopedHits.some(h => h.handleId === scoped.handle))
    assert.equal(vault.matchSealedHandlesInRequest({ parts }).some(h => h.handleId === scoped.handle), false)

    // Expiry, run mismatch, minLength override.
    nowMs += 5000
    assert.equal(vault.matchSealedHandlesInRequest({ parts }).some(h => h.handleId === 'cap:hop_1:expiring'), false)
    assert.deepEqual(vault.matchSealedHandlesInRequest({ runId: 'other-run', parts }), [])
    assert.deepEqual(vault.matchSealedHandlesInRequest({ parts: [] }), [])
    assert.equal(vault.matchSealedHandlesInRequest({ parts, minLength: 64 }).length, 0)
  })

  test('literal sealed order_id auto-binds on http.send, race (every burst exchange) and async.awaitResult; value_binding verifies', async () => {
    const { server, origin } = await startFixture()
    const { rpc, call, close } = await startRpc(origin, 'run-q29-autobind')
    try {
      // Control: literal value with NO seal never yields consumed capabilities.
      const pre = await call('http.send', { method: 'GET', path: `/api/orders/${ORDER_ID}/receipt`, sessionGroupRole: 'probe' })
      assert.equal(pre.ok, true, pre.error ?? "")
      assert.equal((pre.result as { consumedCapabilities?: string[] }).consumedCapabilities, undefined)

      const ctrl = await call('http.send', { method: 'GET', path: '/api/orders/ord_unknown_0000/receipt', sessionGroupRole: 'control' })
      assert.equal((ctrl.result as { status: number }).status, 403)
      const ctrlId = (ctrl.result as { exchangeId: string }).exchangeId

      const create = await call('http.send', { method: 'POST', path: '/api/orders', body: '{}', headers: { 'content-type': 'application/json' }, sessionGroupRole: 'probe' })
      assert.equal(create.ok, true, create.error ?? "")
      const createId = (create.result as { exchangeId: string }).exchangeId
      const seal = await call('capability.seal', { exchangeId: createId, hopReceiptId: '1', slot: 'order_id', jsonPath: '$.order_id' })
      assert.equal(seal.ok, true, seal.error ?? "")
      const orderHandle = (seal.result as { handle: string }).handle
      assert.equal(orderHandle, 'cap:hop_1:order_id')
      // Current seal contract: short / low-entropy values (<6 chars) are refused at seal time (fail closed), so they
      // can never be auto-bound either.
      const shortSeal = await call('capability.seal', { exchangeId: createId, hopReceiptId: '1', slot: 'code', jsonPath: '$.code' })
      assert.equal(shortSeal.ok, false, 'short/trivial value must not be sealable')

      // http.send with LITERAL order_id in path (+ short sealed value in query, which must not bind).
      const term = await call('http.send', { method: 'GET', path: `/api/orders/${ORDER_ID}/receipt?code=ab12`, sessionGroupRole: 'probe' })
      assert.equal(term.ok, true, term.error ?? "")
      const termOut = term.result as { exchangeId: string; status: number; consumedCapabilities?: string[]; body: string }
      assert.equal(termOut.status, 200)
      assert.deepEqual(termOut.consumedCapabilities, [orderHandle])
      assert.equal(termOut.body.includes(ORDER_ID), false, 'echoed sealed value must remain scrubbed')

      // race with LITERAL order_id in every body.
      const raceReqs = Array.from({ length: 6 }, () => ({ method: 'POST', path: '/api/settle', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ order_id: ORDER_ID }) }))
      const race = await call('race', { requests: raceReqs })
      assert.equal(race.ok, true, race.error ?? "")
      const raceResults = (race.result as { results: Array<{ exchangeId: string; status: number; consumedCapabilities?: string[] }> }).results
      assert.equal(raceResults.length, 6)
      assert.equal(raceResults.filter(r => r.status === 200).length, 2)
      assert.equal(raceResults.filter(r => r.status === 409).length, 4)
      for (const r of raceResults) assert.deepEqual(r.consumedCapabilities, [orderHandle])

      // prove.race also surfaces per-exchange consumedCapabilities.
      const proveRace = await call('prove.race', { requests: raceReqs.slice(0, 2) })
      assert.equal(proveRace.ok, true, proveRace.error ?? "")
      const proveEx = (proveRace.result as { exchanges: Array<{ consumedCapabilities?: string[] }> }).exchanges
      assert.equal(proveEx.length, 2)
      for (const ex of proveEx) assert.deepEqual(ex.consumedCapabilities, [orderHandle])

      // async.awaitResult with LITERAL value in query.
      const poll = await call('async.awaitResult', {
        pollRequest: { method: 'GET', path: `/api/status?id=${ORDER_ID}` },
        matchPredicate: { status: 200 },
        timeoutMs: 2000, intervalMs: 50, maxAttempts: 5,
      })
      assert.equal(poll.ok, true, poll.error ?? "")
      const pollOut = poll.result as { exchange: { consumedCapabilities?: string[] } }
      assert.deepEqual(pollOut.exchange.consumedCapabilities, [orderHandle])

      // Host-signed transcript records consumedCapabilities + injectedRequestDigests on every burst exchange.
      const transcript = rpc.buildHostSignedTranscript()
      const byId = new Map((transcript.entries ?? []).map(e => [e.exchangeId, e]))
      const preEntry = byId.get((pre.result as { exchangeId: string }).exchangeId)!
      assert.equal(preEntry.consumedCapabilities, undefined)
      for (const id of [termOut.exchangeId, ...raceResults.map(r => r.exchangeId)]) {
        const entry = byId.get(id)!
        assert.deepEqual(entry.consumedCapabilities, [orderHandle])
        assert.ok((entry.injectedRequestDigests ?? []).length > 0)
      }

      // value_binding Hop 1 (order created) -> Hop 2 (race settle burst).
      // R2-C-3: the worker-facing composite.verify result is coarse (no stage/edge feedback), so edge verification is
      // asserted on the host-side verdict for the exact same receipt.
      const raceReceiptIn = {
        chainId: 'chain-q29-race-binding',
        terminalVulnClass: 'race_double_spend',
        hops: [
          { hopId: 'hop_1', surface: 'http', target: { origin, method: 'POST', pathAndQuery: '/api/orders' }, exchangeIds: [createId], producedCapabilities: [orderHandle], claimedDelta: 'Created order and sealed order_id.' },
          { hopId: 'hop_2', surface: 'http', target: { origin, method: 'POST', pathAndQuery: '/api/settle' }, exchangeIds: raceResults.map(r => r.exchangeId), consumedCapabilities: [orderHandle], claimedDelta: 'Concurrent settle burst on the same order.' },
        ],
        causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: orderHandle }],
        terminalImpact: { terminalHopId: 'hop_2', summary: 'Order settled twice.', terminalExchangeId: raceResults.find(r => r.status === 200)!.exchangeId, preChainControlExchangeIds: [ctrlId] },
        replayMode: 'fresh_clean_replay',
      }
      const raceReceipt = await call('composite.verify', { receipt: raceReceiptIn })
      assert.equal(raceReceipt.ok, true, raceReceipt.error ?? "")
      const raceVerdict = rpc.verifyComposite(raceReceiptIn)
      assert.notEqual(raceVerdict.failedStage, 'edge_binding', raceVerdict.reason)
      assert.equal(raceVerdict.verifiedEdges.find(e => e.kind === 'value_binding')?.verified, true, raceVerdict.reason)

      // Full confirmation on the http.send path.
      const httpReceiptIn = {
        chainId: 'chain-q29-http-binding',
        terminalVulnClass: 'dual_tenant_abac',
        hops: [
          { hopId: 'hop_1', surface: 'http', target: { origin, method: 'POST', pathAndQuery: '/api/orders' }, exchangeIds: [createId], producedCapabilities: [orderHandle], claimedDelta: 'Sealed order_id.' },
          { hopId: 'hop_2', surface: 'http', target: { origin, method: 'GET', pathAndQuery: '/api/orders/x/receipt' }, exchangeIds: [termOut.exchangeId], consumedCapabilities: [orderHandle], claimedDelta: 'Read receipt with literal order_id.' },
        ],
        causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: orderHandle }],
        terminalImpact: { terminalHopId: 'hop_2', summary: 'Foreign receipt exposed.', terminalExchangeId: termOut.exchangeId, preChainControlExchangeIds: [ctrlId] },
        replayMode: 'fresh_clean_replay',
      }
      const httpReceipt = await call('composite.verify', { receipt: httpReceiptIn })
      assert.equal(httpReceipt.ok, true, httpReceipt.error ?? "")
      const httpVerdict = rpc.verifyComposite(httpReceiptIn)
      assert.notEqual(httpVerdict.failedStage, 'edge_binding', httpVerdict.reason)
      assert.equal(httpVerdict.verifiedEdges.find(e => e.kind === 'value_binding')?.verified, true, httpVerdict.reason)
    } finally {
      await close()
      server.closeAllConnections()
      server.close()
    }
  })

  test('literal derived JWT and HMAC signature in headers attest derived_crypto_binding via the merged consumed list', async () => {
    const { server, origin } = await startFixture()
    const { call, close } = await startRpc(origin, 'run-q29-crypto')
    try {
      const create = await call('http.send', { method: 'POST', path: '/api/orders', body: '{}', headers: { 'content-type': 'application/json' } })
      const createId = (create.result as { exchangeId: string }).exchangeId
      const seal = await call('capability.seal', { exchangeId: createId, hopReceiptId: '1', slot: 'sign_key', jsonPath: '$.signingKey', kind: 'hmac_key' })
      assert.equal(seal.ok, true, seal.error ?? "")
      const signHandle = (seal.result as { handle: string }).handle

      const jwt = await call('crypto.jwtSign', { secretHandle: signHandle, claims: { sub: 'svc' }, alg: 'HS256', hopReceiptId: '2', slot: 'svc_jwt' })
      assert.equal(jwt.ok, true, jwt.error ?? "")
      const jwtHandle = (jwt.result as { derivedHandle: string }).derivedHandle
      // Derived JWT handle in a custom header: merged consumed list drives jwt crypto attestation.
      const viaInline = await call('http.send', { method: 'GET', path: '/api/signed', headers: { 'X-Signature': jwtHandle } })
      assert.equal(viaInline.ok, true, viaInline.error ?? "")
      assert.equal((viaInline.result as { status: number }).status, 200, 'host must interpolate the real derived JWT on the wire')

      const hmac = await call('crypto.hmacSign', { secretHandle: signHandle, payload: 'GET /api/signed', alg: 'sha256', encoding: 'hex' })
      assert.equal(hmac.ok, true, hmac.error ?? "")
      // Current custody contract (R2-C-4): a sealed-key HMAC returns only an opaque derived `cap:` handle — the raw
      // signature never reaches the worker — and the host interpolates the real signature on the wire.
      const hmacOut = hmac.result as { signature?: string; handle: string; derivedHandle: string }
      assert.equal(hmacOut.signature, undefined, 'raw derived signature must never be returned for a sealed key')
      assert.ok(hmacOut.handle.startsWith('cap:hop_'), hmacOut.handle)
      assert.equal(JSON.stringify(hmac.result).includes(SIGNING_SECRET), false, 'raw signing key must never be returned')
      const signed = await call('http.send', { method: 'GET', path: '/api/signed', headers: { 'X-Signature': hmacOut.handle } })
      assert.equal(signed.ok, true, signed.error ?? "")
      const out = signed.result as { status: number; derivedFromCapabilityIds?: string[] }
      assert.equal(out.status, 200)
      assert.deepEqual(out.derivedFromCapabilityIds, [signHandle])

      const viaOut = viaInline.result as { consumedCapabilities?: string[]; derivedFromCapabilityIds?: string[] }
      assert.deepEqual(viaOut.consumedCapabilities, [jwtHandle])
      assert.deepEqual(viaOut.derivedFromCapabilityIds, [signHandle])
    } finally {
      await close()
      server.closeAllConnections()
      server.close()
    }
  })

  test('http2 path applies capability resolution and literal auto-binding', async () => {
    const h2 = createH2Server()
    h2.on('stream', (stream: ServerHttp2Stream, headers) => {
      const path = String(headers[':path'] ?? '/')
      stream.respond({ ':status': 200, 'content-type': 'application/json' })
      stream.end(JSON.stringify({ path, ok: true }))
    })
    h2.listen(0, '127.0.0.1')
    await once(h2, 'listening')
    const origin = `http://127.0.0.1:${(h2.address() as { port: number }).port}`
    const { rpc, vault, call, close } = await startRpc(origin, 'run-q29-h2')
    try {
      const meta = vault.seal({ hopReceiptId: '1', slot: 'order_id', rawValue: ORDER_ID })
      const res = await call('http2', { method: 'GET', path: `/api/orders/${ORDER_ID}` })
      assert.equal(res.ok, true, res.error ?? "")
      const out = res.result as { exchangeId: string; consumedCapabilities?: string[]; body: string }
      assert.deepEqual(out.consumedCapabilities, [meta.handle])
      assert.equal(out.body.includes(ORDER_ID), false)
      const inline = await call('http2', { method: 'GET', path: `/api/orders/${meta.handle}` })
      assert.equal(inline.ok, true, inline.error ?? "")
      assert.deepEqual((inline.result as { consumedCapabilities?: string[] }).consumedCapabilities, [meta.handle])
      const entry = (rpc.buildHostSignedTranscript().entries ?? []).find(e => e.exchangeId === out.exchangeId)!
      assert.deepEqual(entry.consumedCapabilities, [meta.handle])
    } finally {
      await close()
      h2.close()
    }
  })

  test('LOC ceilings and anti-contamination hold', () => {
    for (const f of ['src/server/verify/rpc/verify-rpc.ts', 'src/server/verify-prove-handlers.ts']) {
      const loc = readFileSync(join(REPO_ROOT, f), 'utf8').trimEnd().split('\n').length
      assert.ok(loc <= 2300, `${f} is ${loc} LOC (ceiling <= 2300)`)
    }
    // Real-repo v8 contamination scan: asserted once in tests/v8-contamination.test.ts and by scripts/check-v8-contamination.ts (worker-gate + CI).
  })
})

// Consolidated from tests/v6-determinism.test.ts.
describe('deterministic engine determinism contract', () => {
  /**
   * v6 determinism contract: identical inputs produce the identical probe plan/confirmation set.
   *
   * The floor is measured by repeating the same cell and comparing confirmed site ids; at the unit
   * level that reduces to canonical ordering:
   *  - endpoint ranking / phase-0 plan selection / variant collapse are total orders that never
   *    inherit store row order (SQLite breaks risk ties on random row ids);
   *  - persona pairs and harvested object ids are canonical, so probe payloads are byte-identical;
   *  - `det_lead` upgrade selection is severity/identity ordered, not fact-row ordered;
   */

    type Internals = {
    recordFloorMetrics: (runId: string, reason: string) => void
  }

  function internals(execution: Execution): Internals {
    return execution as unknown as Internals
  }

  function endpoint(overrides: Partial<EngineEndpoint> & Pick<EngineEndpoint, 'id' | 'method' | 'pathTemplate'>): EngineEndpoint {
    return {
      origin: 'http://127.0.0.1:4100',
      params: [],
      riskScore: 40,
      ...overrides,
    }
  }

  function permutations<T>(items: readonly T[]): T[][] {
    return [[...items], [...items].reverse(), [...items].sort((a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b)))]
  }

  test('endpoint ranking is a total order independent of store arrival order', () => {
    const endpoints: EngineEndpoint[] = [
      endpoint({ id: 'e1', method: 'GET', pathTemplate: '/api/invoices' }),
      endpoint({ id: 'e2', method: 'POST', pathTemplate: '/api/invoices' }),
      endpoint({ id: 'e3', method: 'GET', pathTemplate: '/api/invoices' }),
      endpoint({ id: 'e4', method: 'DELETE', pathTemplate: '/api/invoices' }),
      endpoint({ id: 'e5', method: 'GET', pathTemplate: '/api/orders' }),
    ]
    const keys = permutations(endpoints).map(order =>
      rankEndpoints(order).map(ep => `${ep.origin}|${ep.method.toUpperCase()}|${ep.pathTemplate}`))
    assert.deepEqual(keys[1], keys[0])
    assert.deepEqual(keys[2], keys[0])
    assert.equal(keys[0].length, endpoints.length, 'no endpoint is dropped by ranking')
  })

  test('phase-0 probe-plan selection and route collapse never depend on input order', () => {
    const endpoints: EngineEndpoint[] = [
      endpoint({ id: 'a', method: 'GET', pathTemplate: '/api/items', riskScore: 50 }),
      endpoint({ id: 'b', method: 'POST', pathTemplate: '/api/items', riskScore: 50 }),
      endpoint({ id: 'c', method: 'GET', pathTemplate: '/api/items/:id', riskScore: 50 }),
      endpoint({ id: 'd', method: 'GET', pathTemplate: '/api/items/:itemId', riskScore: 50 }),
      endpoint({ id: 'e', method: 'GET', pathTemplate: '/api/users/:id', riskScore: 50 }),
    ]
    const plan = { totalRoutes: 5, sample: ['GET /api/items', 'GET /api/users/:id'] }
    const selected = permutations(endpoints).map(order =>
      selectRankedProbeTargets(order, plan, { cap: 3 }).targets.map(ep => `${ep.method} ${ep.pathTemplate}`))
    assert.deepEqual(selected[1], selected[0])
    assert.deepEqual(selected[2], selected[0])
    assert.deepEqual(selected[0].slice(0, 2), ['GET /api/items', 'GET /api/users/:id'])
    // Fill order is the canonical total order, never the caller's array order.
    assert.deepEqual(selected[0][2], 'GET /api/items/:id')

    const collapsed = permutations(endpoints).map(order =>
      collapseRouteVariants(order).map(ep => `${ep.method} ${ep.pathTemplate}`).sort())
    assert.deepEqual(collapsed[1], collapsed[0])
    assert.deepEqual(collapsed[2], collapsed[0])
  })

  test('enumeration, persona pairs and harvested ids are canonical', () => {
    const endpoints: EngineEndpoint[] = [
      endpoint({
        id: 'ep-invoice',
        method: 'GET',
        pathTemplate: '/api/invoices/:id',
        riskScore: 55,
        params: [{ name: 'id', location: 'path', declaredType: 'integer' }],
      }),
      endpoint({
        id: 'ep-search',
        method: 'GET',
        pathTemplate: '/api/search',
        riskScore: 45,
        params: [
          { name: 'q', location: 'query', declaredType: 'string' },
          { name: 'sort', location: 'query', declaredType: 'string' },
        ],
      }),
    ]
    const harvests = new Map<string, EndpointHarvest>([
      ['ep-invoice', {
        ownerIds: ['10', '2', '7'],
        otherIds: ['11', '3'],
        fields: ['id', 'total', 'status'],
        values: { total: ['42'], status: ['paid'] },
        otherValues: {},
        seedValues: ['invoice'],
        activeQueryParams: [],
        viewerIds: ['12', '4'],
      }],
      ['ep-search', {
        ownerIds: [],
        otherIds: [],
        fields: [],
        values: {},
        otherValues: {},
        seedValues: [],
        activeQueryParams: ['q'],
        viewerIds: [],
      }],
    ])
    const personas = [
      { handle: 'zara', roleLabel: 'member (beta)', privilege: 'member' as const, tenant: 'beta' },
      { handle: 'alice', roleLabel: 'member (acme)', privilege: 'member' as const, tenant: 'acme' },
      { handle: 'bob', roleLabel: 'viewer (acme)', privilege: 'viewer' as const, tenant: 'acme' },
      { handle: 'root', roleLabel: 'admin', privilege: 'admin' as const },
    ]
    const run = (order: readonly EngineEndpoint[], harvestOrder: EndpointHarvest[]) => enumerateHypotheses(
      rankEndpoints(collapseRouteVariants(order)),
      new Map([
        ['ep-invoice', harvestOrder[0]!],
        ['ep-search', harvestOrder[1]!],
      ]),
      { tier: 3, personas: [...personas].reverse() },
    ).map(hyp => ({
      key: hyp.key,
      probeClass: hyp.probeClass,
      path: hyp.pathAndQuery,
      owner: hyp.ownerPersona ?? null,
      other: hyp.otherPersona ?? null,
      ids: hyp.resourceIds ?? [],
    }))

    const a = run(endpoints, [...harvests.values()])
    const b = run([...endpoints].reverse(), [...harvests.values()])
    assert.deepEqual(b, a, 'permuted endpoint order produces the identical hypothesis set')
    assert.ok(a.length > 0)
    assert.ok(a.some(hyp => hyp.ids.length > 0), 'object-level hypotheses carry harvested ids')
  })

  test('parameter ranking is stable on equal scores', () => {
    const params: EngineParam[] = [
      { name: 'zeta', location: 'query', declaredType: 'string' },
      { name: 'alpha', location: 'query', declaredType: 'string' },
      { name: 'beta', location: 'query', declaredType: 'string' },
    ]
    const a = rankEngineParams(params).map(item => item.param.name)
    const b = rankEngineParams([...params].reverse()).map(item => item.param.name)
    assert.deepEqual(a, ['alpha', 'beta', 'zeta'])
    assert.deepEqual(b, a)
  })

  test('program-graph leads are severity/identity ordered, not fact-row ordered', () => {
    const facts = [
      { origin: 'http://b.example', data: { kind: 'det_lead', source: 'program_graph', method: 'GET', endpoint: '/b', severity: 'medium' } },
      { origin: 'http://a.example', data: { kind: 'det_lead', source: 'program_graph', method: 'POST', endpoint: '/z', severity: 'critical' } },
      { origin: 'http://a.example', data: { kind: 'det_lead', source: 'program_graph', method: 'GET', endpoint: '/a', severity: 'high' } },
    ]
    const a = graphLeadTargets(facts).map(target => `${target.method} ${target.origin}${target.pathTemplate}`)
    const b = graphLeadTargets([...facts].reverse()).map(target => `${target.method} ${target.origin}${target.pathTemplate}`)
    assert.deepEqual(a, ['POST http://a.example/z', 'GET http://a.example/a', 'GET http://b.example/b'])
    assert.deepEqual(b, a)
  })

  test('floor summary metrics survive event-log pagination (deep floor emits >3k events)', async (t) => {
    const { storage } = makeStore(t)
    const { runId } = await setupApprovedRun(storage, { budgetRequests: 2_000 })
    storage.updateRun(runId, { phase: 'investigation', status: 'running' })
    const execution = new Execution(storage)
    t.after(() => execution.stop())

    for (let i = 0; i < 3_500; i += 1) storage.event(runId, 'deterministic_engine.probe', `probe ${i}`, { i })
    storage.event(runId, 'deterministic_engine.summary', 'floor summary', { requestsUsed: 1_161, confirmed: 9, stoppedReason: 'complete' })
    storage.event(runId, 'deterministic_engine.lead', 'lead', { endpoint: '/api/x' })

    internals(execution).recordFloorMetrics(runId, 'phase3')
    const summary = storage.eventsAfter(runId, 0, 5_000).filter(event => event.kind === 'deterministic_floor.summary').at(-1)
    assert.ok(summary, 'summary emitted after a >3k-event floor')
    const detail = summary!.detail as Record<string, unknown>
    assert.equal(detail.floorRequests, 1_161)
    assert.equal(detail.floorStandaloneExpected, 9)
    assert.equal(detail.floorLeadsEmitted, 1)
  })
})

// Consolidated from tests/v8-q31-fp-fix.test.ts.
describe('causal fingerprints and verify-claims budgets', () => {
  /**
   * Regression suite for v8 Q31 (`verify-claims.ts` causalFingerprints + `derived-custody.ts` LOC budget):
   *
   *  1. `jsonpath` with `equals === undefined` (exists/matches/presence) fingerprints
   *     `{ passed, exists, valueType }` so dynamic balances, counters, timestamps, or freshly
   *     minted IDs agree across two independently passing fresh runs, while type mismatches or
   *     oracle failures still fail closed.
   *  2. `jsonpath` with `equals !== undefined` keeps normalized observed value comparison.
   *  3. `structural_diff` fingerprints `{ passed, separated, minRounds }` rather than raw
   *     drifting token deltas/similarity floats.
   *  4. `body_contains` fingerprints `{ passed, absent }` rather than raw body slices.
   *  5. End-to-end `verifyScript` confirms dual passing runs and still rejects when one run fails.
   */

    function recordHttp(
    store: TranscriptStore,
    input: { method: string; pathAndQuery: string; status: number; body: string; nonce: string },
  ) {
    return store.record({
      op: 'http',
      startedAt: Date.now(),
      durationMs: 3,
      request: {
        origin: 'http://127.0.0.1:9999',
        method: input.method,
        pathAndQuery: input.pathAndQuery,
        headers: {},
        bodyBytes: 0,
        bodySha256: 'req000',
        nonce: input.nonce,
      },
      response: {
        status: input.status,
        mediaType: 'application/json',
        headers: { 'content-type': 'application/json' },
        bodyBytes: Buffer.byteLength(input.body),
        bodySha256: `sha_${input.status}_${Buffer.byteLength(input.body)}_${input.pathAndQuery}`,
      },
      body: input.body,
    })
  }

  function makeMockOpenAttempt(
    runFn: (transcript: TranscriptStore, attempt: 1 | 2, nonce: string) => AttemptExecution,
  ) {
    return async ({ attempt, nonce }: { attempt: 1 | 2; nonce: string }): Promise<VerifyAttemptSession> => {
      const transcript = new TranscriptStore()
      return {
        nonce,
        transcript,
        async execute() { return runFn(transcript, attempt, nonce) },
        async close() { /* no-op */ },
      }
    }
  }

  const dummyCandidate = {
    name: 'q31-fp-fix.ts',
    runtime: 'ts' as const,
    code: '// mock',
    title: 'Q31 fingerprint regression',
  }

  test('jsonpath without equals fingerprints { passed, exists, valueType } and agrees across dynamic balances/counters/tokens', () => {
    const s1 = new TranscriptStore()
    const s2 = new TranscriptStore()
    const r1 = recordHttp(s1, { method: 'GET', pathAndQuery: '/api/accounts/acc_101', status: 200, body: '{"balance":1000,"counter":1,"items":["a","b"],"token":"tok_alpha"}', nonce: 'n1' })
    const r2 = recordHttp(s2, { method: 'GET', pathAndQuery: '/api/accounts/acc_202', status: 200, body: '{"balance":2000,"counter":2,"items":["x","y","z"],"token":"tok_beta"}', nonce: 'n2' })

    const fpNum1 = causalFingerprints(s1, [{
      claim: { kind: 'jsonpath', exchangeId: r1.exchangeId, path: 'balance', exists: true },
      passed: true,
      detail: 'balance exists',
      observed: { value: 1000 },
    }], 'n1')[0]!
    const fpNum2 = causalFingerprints(s2, [{
      claim: { kind: 'jsonpath', exchangeId: r2.exchangeId, path: 'balance', exists: true },
      passed: true,
      detail: 'balance exists',
      observed: { value: 2000 },
    }], 'n2')[0]!
    assert.deepEqual(fpNum1, fpNum2)
    assert.deepEqual(fpNum1.observed, { passed: true, exists: true, valueType: 'number' })

    const fpRegex1 = causalFingerprints(s1, [{
      claim: { kind: 'jsonpath', exchangeId: r1.exchangeId, path: 'token', matches: '^tok_' },
      passed: true,
      detail: 'token matches',
      observed: { value: 'tok_alpha' },
    }], 'n1')[0]!
    const fpRegex2 = causalFingerprints(s2, [{
      claim: { kind: 'jsonpath', exchangeId: r2.exchangeId, path: 'token', matches: '^tok_' },
      passed: true,
      detail: 'token matches',
      observed: { value: 'tok_beta' },
    }], 'n2')[0]!
    assert.deepEqual(fpRegex1, fpRegex2)
    assert.deepEqual(fpRegex1.observed, { passed: true, exists: true, valueType: 'string' })

    const fpArr1 = causalFingerprints(s1, [{
      claim: { kind: 'jsonpath', exchangeId: r1.exchangeId, path: 'items', exists: true },
      passed: true,
      detail: 'items exists',
      observed: { value: ['a', 'b'] },
    }], 'n1')[0]!
    const fpArr2 = causalFingerprints(s2, [{
      claim: { kind: 'jsonpath', exchangeId: r2.exchangeId, path: 'items', exists: true },
      passed: true,
      detail: 'items exists',
      observed: { value: ['x', 'y', 'z'] },
    }], 'n2')[0]!
    assert.deepEqual(fpArr1, fpArr2)
    assert.deepEqual(fpArr1.observed, { passed: true, exists: true, valueType: 'array' })

    // Type drift (number vs string) MUST still disagree.
    const fpWrongType = causalFingerprints(s2, [{
      claim: { kind: 'jsonpath', exchangeId: r2.exchangeId, path: 'balance', exists: true },
      passed: true,
      detail: 'balance exists',
      observed: { value: '2000' },
    }], 'n2')[0]!
    assert.notDeepEqual(fpNum1, fpWrongType)

    // Missing value reports exists=false, valueType='null'.
    const fpMissing = causalFingerprints(s1, [{
      claim: { kind: 'jsonpath', exchangeId: r1.exchangeId, path: 'secret', exists: false },
      passed: true,
      detail: 'secret missing',
      observed: { value: null },
    }], 'n1')[0]!
    assert.deepEqual(fpMissing.observed, { passed: true, exists: false, valueType: 'null' })
  })

  test('jsonpath WITH equals keeps normalized observed value comparison', () => {
    const s1 = new TranscriptStore()
    const s2 = new TranscriptStore()
    const r1 = recordHttp(s1, { method: 'GET', pathAndQuery: '/api/status', status: 200, body: '{"role":"admin"}', nonce: 'n1' })
    const r2 = recordHttp(s2, { method: 'GET', pathAndQuery: '/api/status', status: 200, body: '{"role":"member"}', nonce: 'n2' })

    const fpAdmin = causalFingerprints(s1, [{
      claim: { kind: 'jsonpath', exchangeId: r1.exchangeId, path: 'role', equals: 'admin' },
      passed: true,
      detail: 'role matches',
      observed: { value: 'admin' },
    }], 'n1')[0]!
    const fpMember = causalFingerprints(s2, [{
      claim: { kind: 'jsonpath', exchangeId: r2.exchangeId, path: 'role', equals: 'admin' },
      passed: false,
      detail: 'role differs',
      observed: { value: 'member' },
    }], 'n2')[0]!
    assert.deepEqual(fpAdmin.observed, { value: 'admin' })
    assert.deepEqual(fpMember.observed, { value: 'member' })
    assert.notDeepEqual(fpAdmin, fpMember)
  })

  test('structural_diff and body_contains fingerprint structural summaries instead of drifting tokens or body slices', () => {
    const s1 = new TranscriptStore()
    const s2 = new TranscriptStore()
    const v1 = recordHttp(s1, { method: 'GET', pathAndQuery: '/api/search?q=one', status: 200, body: '{"hits":["item-a"]}', nonce: 'n1' })
    const v2 = recordHttp(s2, { method: 'GET', pathAndQuery: '/api/search?q=two', status: 200, body: '{"hits":["item-b","item-c"]}', nonce: 'n2' })

    const sdCheck1: VerifyClaimCheck = {
      claim: { kind: 'structural_diff', controlIds: ['c1', 'c2', 'c3'], variantIds: [v1.exchangeId, 'v1b', 'v1c'], minRounds: 3 },
      passed: true,
      detail: 'diff ok',
      observed: { stableDelta: ['tok_a', 'tok_b'], similarity: 0.6123, rounds: 3, stableControl: true, stableVariant: true },
    }
    const sdCheck2: VerifyClaimCheck = {
      claim: { kind: 'structural_diff', controlIds: ['d1', 'd2', 'd3'], variantIds: [v2.exchangeId, 'v2b', 'v2c'], minRounds: 3 },
      passed: true,
      detail: 'diff ok',
      observed: { stableDelta: ['tok_x', 'tok_y', 'tok_z'], similarity: 0.7841, rounds: 4, stableControl: true, stableVariant: true },
    }
    const sdFp1 = causalFingerprints(s1, [sdCheck1], 'n1')[0]!
    const sdFp2 = causalFingerprints(s2, [sdCheck2], 'n2')[0]!
    assert.deepEqual(sdFp1, sdFp2)
    assert.deepEqual(sdFp1.observed, { passed: true, separated: true, minRounds: 3 })

    // Failing structural_diff disagrees with passing one.
    const sdFail = causalFingerprints(s2, [{ ...sdCheck2, passed: false }], 'n2')[0]!
    assert.deepEqual(sdFail.observed, { passed: false, separated: false, minRounds: 3 })
    assert.notDeepEqual(sdFp1, sdFail)

    // body_contains ignores raw body slices in observed while preserving passed + absent.
    const bcFp1 = causalFingerprints(s1, [{
      claim: { kind: 'body_contains', exchangeId: v1.exchangeId, text: 'marker' },
      passed: true,
      detail: 'present',
      observed: { snippet: 'run-1 balance=1000 marker ...' },
    }], 'n1')[0]!
    const bcFp2 = causalFingerprints(s2, [{
      claim: { kind: 'body_contains', exchangeId: v2.exchangeId, text: 'marker' },
      passed: true,
      detail: 'present',
      observed: { snippet: 'run-2 balance=2000 marker ...' },
    }], 'n2')[0]!
    assert.deepEqual(bcFp1, bcFp2)
    assert.deepEqual(bcFp1.observed, { passed: true, absent: false })

    const bcAbsent = causalFingerprints(s2, [{
      claim: { kind: 'body_contains', exchangeId: v2.exchangeId, text: 'marker', absent: true },
      passed: true,
      detail: 'absent',
    }], 'n2')[0]!
    assert.deepEqual(bcAbsent.observed, { passed: true, absent: true })
    assert.notDeepEqual(bcFp1, bcAbsent)
  })

  test('verifyScript confirms dual fresh runs with dynamic jsonpath/structural_diff/body_contains and fails closed if one run fails', async () => {
    const verdict = await verifyScript({
      candidate: dummyCandidate,
      doubleReplay: true,
      openAttempt: makeMockOpenAttempt((transcript, attempt, nonce) => {
        const id = attempt === 1 ? 'acc_101' : 'acc_202'
        const balance = attempt === 1 ? 1000 : 2500
        const controls = [0, 1, 2].map(i => recordHttp(transcript, {
          method: 'GET', pathAndQuery: `/api/items/${id}?r=${i}`, status: 200,
          body: `{"items":["base"],"balance":${balance},"marker":"ok"}`, nonce,
        }).exchangeId)
        const variants = [0, 1, 2].map(i => recordHttp(transcript, {
          method: 'GET', pathAndQuery: `/api/items/${id}?r=${i}&extra=1`, status: 200,
          body: attempt === 1
            ? `{"items":["base","extra_alpha"],"balance":${balance},"marker":"ok"}`
            : `{"items":["base","extra_beta","extra_gamma"],"balance":${balance},"marker":"ok"}`,
          nonce,
        }).exchangeId)
        return {
          result: {
            sdk: 'kovo_verify.ts',
            nonce,
            title: `Account ${id} dynamic verification`,
            claims: [
              { kind: 'jsonpath', exchangeId: variants[0]!, path: 'balance', exists: true },
              { kind: 'structural_diff', controlIds: controls, variantIds: variants, minRounds: 3 },
              { kind: 'body_contains', exchangeId: variants[0]!, text: 'ok' },
            ],
          },
          stdout: '',
          stderr: '',
          exitCode: 0,
          durationMs: 6,
        }
      }),
    })
    assert.equal(verdict.confirmed, true, `expected confirmed=true, got ${verdict.reason}: ${verdict.detail} (${verdict.disagreements.join('; ')})`)
    assert.equal(verdict.reason, 'confirmed')
    assert.deepEqual(verdict.disagreements, [])

    // Fail closed if Run 2 fails a host oracle check!
    const oneFails = await verifyScript({
      candidate: dummyCandidate,
      doubleReplay: true,
      openAttempt: makeMockOpenAttempt((transcript, attempt, nonce) => {
        const ex = recordHttp(transcript, {
          method: 'GET', pathAndQuery: '/api/items/acc_101', status: 200,
          body: attempt === 1 ? '{"balance":1000,"marker":"ok"}' : '{"marker":"missing_balance"}',
          nonce,
        })
        return {
          result: {
            sdk: 'kovo_verify.ts',
            nonce,
            title: 'Account balance check',
            claims: [
              { kind: 'jsonpath', exchangeId: ex.exchangeId, path: 'balance', exists: true },
              { kind: 'body_contains', exchangeId: ex.exchangeId, text: 'ok' },
            ],
          },
          stdout: '',
          stderr: '',
          exitCode: 0,
          durationMs: 5,
        }
      }),
    })
    assert.equal(oneFails.confirmed, false)
    assert.equal(oneFails.reason, 'oracle_failed')
  })

  test('LOC budgets: verify-claims.ts <= 2300 and derived-custody.ts <= 645', () => {
    const vcLines = readFileSync(new URL('../src/server/verify-claims.ts', import.meta.url), 'utf8').trimEnd().split('\n').length
    const dcLines = readFileSync(new URL(`../${resolveCanonicalPath('src/server/derived-custody.ts', loadRepoMoveLedger(fileURLToPath(new URL('..', import.meta.url))))}`, import.meta.url), 'utf8').trimEnd().split('\n').length
    assert.ok(vcLines <= 2300, `verify-claims.ts is ${vcLines} LOC (> 2300)`)
    assert.ok(dcLines <= 645, `derived-custody.ts is ${dcLines} LOC (> 645)`)
  })
})
