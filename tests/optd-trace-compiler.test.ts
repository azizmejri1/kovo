import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { Script } from 'node:vm'
import {
  compileTraceToKovoVerifyScript,
  type ExploitTraceSubmission,
  type RecordedRequestExchange,
} from '../src/server/trace-proof-compiler.ts'

/**
 * Validate that a compiled `export default async function (ctx) { ... }` script is
 * syntactically valid JS/TS and executes cleanly against a mock `kovo_verify` context.
 */
function loadCompiledEntrypoint(script: string): (ctx: Record<string, unknown>) => Promise<unknown> {
  assert.ok(Buffer.byteLength(script, 'utf8') <= 64 * 1024, 'Compiled script must be <= 64 KiB')
  assert.match(script, /^export default async function \(ctx\)/, 'Must export default async function (ctx)')
  const rewritten = script.replace(/^export default\s+/, 'return ')
  // Parse syntax via V8 Script compiler to catch any syntax/escaping errors deterministically.
  new Script(`(function(){ ${rewritten} })`)
  const factory = new Function(rewritten) as () => (ctx: Record<string, unknown>) => Promise<unknown>
  return factory()
}

interface MockCallLog {
  chainArgs: Array<[string, string]>
  controls: string[]
  controlInsideHop: boolean
  readbacks: string[]
  hops: string[]
  edges: Array<Record<string, unknown>>
  stateTransitions: Array<Record<string, unknown>>
  httpCalls: Array<{ target: unknown; opts: Record<string, unknown> }>
  awaitAsyncCalls: Array<Record<string, unknown>>
  raceCalls: Array<Record<string, unknown>>
  sealCalls: Array<Record<string, unknown>>
  proveArgs: Array<Record<string, unknown>>
}

function createMockCtx(responses: Array<{ status?: number; json?: unknown; headers?: Record<string, string> }>) {
  const log: MockCallLog = {
    chainArgs: [], controls: [], controlInsideHop: false, readbacks: [], hops: [], edges: [], stateTransitions: [], httpCalls: [], awaitAsyncCalls: [], raceCalls: [], sealCalls: [], proveArgs: [],
  }
  let exCounter = 0
  let capCounter = 0
  let hopDepth = 0
  const sendMockHttp = async (target: unknown, opts: Record<string, unknown> = {}, detached = false) => {
    const idx = exCounter
    exCounter += 1
    if (!detached && (opts.arm === 'control' || opts.role === 'control') && hopDepth > 0) log.controlInsideHop = true
    log.httpCalls.push({ target, opts })
    const spec = responses[idx] ?? { status: 200, json: {} }
    return {
      exchangeId: `ex_${exCounter}`,
      status: spec.status ?? 200,
      json: spec.json ?? null,
      headers: spec.headers ?? {},
      body: spec.json ? JSON.stringify(spec.json) : '',
    }
  }
  const ctx = {
    chain(chainId: string, terminalVulnClass: string) {
      log.chainArgs.push([chainId, terminalVulnClass])
      const self = {
        control(targetOrRef: unknown, opts?: Record<string, unknown>) {
          if (targetOrRef && typeof targetOrRef === 'object' && 'exchangeId' in (targetOrRef as Record<string, unknown>)) {
            if (hopDepth > 0) log.controlInsideHop = true
            log.controls.push(String((targetOrRef as { exchangeId: string }).exchangeId))
            return self
          }
          if (hopDepth > 0) log.controlInsideHop = true
          return sendMockHttp(targetOrRef, { ...(opts ?? {}), arm: 'control', role: 'control' }, true).then(ex => {
            log.controls.push(ex.exchangeId)
            return ex
          })
        },
        readback(targetOrRef: unknown, opts?: Record<string, unknown>) {
          if (targetOrRef && typeof targetOrRef === 'object' && 'exchangeId' in (targetOrRef as Record<string, unknown>)) {
            log.readbacks.push(String((targetOrRef as { exchangeId: string }).exchangeId))
            return self
          }
          return sendMockHttp(targetOrRef, { ...(opts ?? {}), arm: 'control', role: 'control' }, true).then(ex => {
            log.readbacks.push(ex.exchangeId)
            return ex
          })
        },
        edge(e: Record<string, unknown>) { log.edges.push(e); return self },
        stateTransition(e: Record<string, unknown>) { log.stateTransitions.push(e); return self },
        recordHop(h: Record<string, unknown>) { if (typeof h.hopId === 'string') log.hops.push(h.hopId); return self },
        async step(target: unknown, opts: Record<string, unknown> = {}) {
          const { hopId, claimedDelta: _cd, ...httpOpts } = opts
          const resolvedHopId = typeof hopId === 'string' && hopId.trim() ? hopId.trim() : `hop_${log.hops.length + 1}`
          log.hops.push(resolvedHopId)
          hopDepth += 1
          try { return await sendMockHttp(target, httpOpts) } finally { hopDepth -= 1 }
        },
        async race(opts: Record<string, unknown>) {
          const resolvedHopId = typeof opts.hopId === 'string' && opts.hopId.trim() ? opts.hopId.trim() : `hop_${log.hops.length + 1}`
          log.hops.push(resolvedHopId)
          log.raceCalls.push(opts)
          const count = Number(opts.concurrency ?? opts.count ?? 2)
          const req = (opts.request ?? {}) as Record<string, unknown>
          const target = req.origin ? { origin: req.origin, path: req.path } : req.path
          hopDepth += 1
          const results = []
          try {
            for (let i = 0; i < count; i += 1) results.push(await sendMockHttp(target, req))
          } finally { hopDepth -= 1 }
          return { mode: 'http1-fallback', fallbackReason: null, raceBatchId: 'race_mock', summary: {}, results, exchanges: results }
        },
        async seal(exchange: { exchangeId: string } | string, selector: Record<string, unknown>) {
          capCounter += 1
          const exchangeId = typeof exchange === 'string' ? exchange : exchange?.exchangeId
          assert.equal(typeof exchangeId, 'string', 'ch.seal must receive an exchange or exchangeId')
          assert.equal(typeof selector.slot, 'string', 'ch.seal must receive non-empty slot')
          const input = { ...selector, exchangeId }
          log.sealCalls.push(input)
          return `cap:hop_${capCounter}:${String(selector.slot)}`
        },
        async hop(hopId: string, _meta: unknown, fn: () => Promise<unknown>) {
          log.hops.push(hopId)
          hopDepth += 1
          try { return await fn() } finally { hopDepth -= 1 }
        },
        async prove(opts: Record<string, unknown>) {
          log.proveArgs.push(opts)
          return { confirmed: true, reason: 'mock_confirmed' }
        },
      }
      return self
    },
    async http_send(target: unknown, opts: Record<string, unknown> = {}) {
      return sendMockHttp(target, opts)
    },
    async await_async(input: Record<string, unknown>) {
      log.awaitAsyncCalls.push(input)
      const pollReq = (input.pollRequest ?? {}) as Record<string, unknown>
      const target = pollReq.origin ? { origin: pollReq.origin, path: pollReq.path } : pollReq.path
      const ex = await sendMockHttp(target, pollReq, true)
      return { converged: true, pollRecordId: 'poll_1', exchangeId: ex.exchangeId, exchange: ex }
    },
    async seal_capability(input: Record<string, unknown>) {
      capCounter += 1
      log.sealCalls.push(input)
      assert.equal(typeof input.exchangeId, 'string', 'seal_capability must receive single object with exchangeId')
      assert.equal(typeof input.slot, 'string', 'seal_capability must receive non-empty slot')
      return { handle: `cap:hop_${capCounter}:${String(input.slot)}`, exchangeId: String(input.exchangeId) }
    },
    result(input: Record<string, unknown>) {
      return { sdk: 'kovo_verify.ts', ...input, claims: [{ kind: 'composite_receipt' }] }
    },
  }
  return { ctx, log }
}

/** Verify DAG reachability (mirrors composite-receipt validateDagTopology: 0 orphan hops). */
function assertAllHopsReachTerminal(hops: string[], edges: Array<Record<string, unknown>>, terminalHopId: string): void {
  const revAdj = new Map<string, string[]>(hops.map(h => [h, []]))
  for (const e of edges) {
    const from = String(e.fromHopId ?? ''), to = String(e.toHopId ?? '')
    assert.ok(revAdj.has(from) && revAdj.has(to), `Edge ${from}->${to} references unknown hop`)
    assert.notEqual(from, to, `Edge self-loop on ${from}`)
    revAdj.get(to)!.push(from)
  }
  const seen = new Set<string>([terminalHopId])
  const queue = [terminalHopId]
  while (queue.length > 0) {
    for (const prev of revAdj.get(queue.shift()!) ?? []) {
      if (!seen.has(prev)) { seen.add(prev); queue.push(prev) }
    }
  }
  const orphans = hops.filter(h => !seen.has(h))
  assert.deepEqual(orphans, [], `Expected 0 orphan hops reaching ${terminalHopId}, found: ${orphans.join(', ')}`)
}

describe('optd-trace-compiler: compileTraceToKovoVerifyScript', () => {
  it('compiles a 3-hop bearer-token escalation chain with synthesized control and header hygiene', async () => {
    const tok1 = 'eyJhbGciOiJIUzI1NiJ9.stageOneTokenPayload9911.sigA1B2C3'
    const tok2 = 'eyJhbGciOiJIUzI1NiJ9.elevatedAdminPayload8822.sigX9Y8Z7'
    const exchanges: RecordedRequestExchange[] = [
      {
        exchangeId: 'rec_1',
        origin: 'https://app.example.test',
        method: 'POST',
        pathAndQuery: '/api/tokens/exchange',
        persona: 'member_a',
        requestHeaders: {
          Host: 'app.example.test',
          'Content-Length': '28',
          Connection: 'keep-alive',
          'Transfer-Encoding': 'chunked',
          'Accept-Encoding': 'gzip, deflate',
          Authorization: 'Bearer ambient_stale_token_should_strip',
          Cookie: 'ambient_sid=strip_me',
          'X-Client-Mode': 'cli',
        },
        requestJson: { scope: 'elevated' },
        status: 200,
        responseJson: { data: { accessToken: tok1 } },
        timestampMs: 1000,
      },
      {
        exchangeId: 'rec_2',
        origin: 'https://app.example.test',
        method: 'POST',
        pathAndQuery: '/api/delegation/mint',
        persona: 'member_a',
        requestHeaders: {
          Host: 'app.example.test',
          Authorization: `Bearer ${tok1}`,
          'Content-Type': 'application/json',
        },
        requestJson: { targetRole: 'admin' },
        status: 200,
        responseJson: { minted: { bearer: tok2 } },
        timestampMs: 2000,
      },
      {
        exchangeId: 'rec_3',
        origin: 'https://app.example.test',
        method: 'GET',
        pathAndQuery: '/api/admin/secrets',
        persona: 'member_a',
        requestHeaders: {
          Host: 'app.example.test',
          Authorization: `Bearer ${tok2}`,
          'Accept-Encoding': 'br',
        },
        status: 200,
        responseJson: { secretCount: 4 },
        timestampMs: 3000,
      },
    ]

    const submission: ExploitTraceSubmission = {
      title: 'Three-hop bearer escalation to admin secrets',
      vulnClass: 'privilege_escalation',
      exchangeIds: ['rec_1', 'rec_2', 'rec_3'],
      terminalExchangeId: 'rec_3',
      attackerPersona: 'member_a',
    }

    const compiled = compileTraceToKovoVerifyScript({
      submission,
      exchanges,
      allowedPersonas: ['member_a', 'admin_b'],
      runOrigin: 'https://app.example.test',
    })

    assert.equal(compiled.ok, true)
    assert.equal(compiled.terminalVulnClass, 'privilege_escalation')
    assert.equal(compiled.controlSynthesized, true)
    assert.equal(compiled.uncompilableReasons.length, 0)
    assert.ok(compiled.script)

    // Verify taint bindings
    assert.deepEqual(
      compiled.inferredBindings.map(b => ({ fromStep: b.fromStep, toStep: b.toStep, kind: b.kind, selector: b.selector, target: b.target })),
      [
        { fromStep: 1, toStep: 2, kind: 'seal', selector: 'data.accessToken', target: 'header:authorization:bearer' },
        { fromStep: 2, toStep: 3, kind: 'seal', selector: 'minted.bearer', target: 'header:authorization:bearer' },
      ],
    )

    // Header hygiene & ChainBuilder v2 syntax: no hop-by-hop headers, raw tokens, legacy ch.hop, ctx.seal_capability, or .handle
    assert.doesNotMatch(compiled.script, /"Host"|"Content-Length"|"Connection"|"Transfer-Encoding"|"Accept-Encoding"/i)
    assert.doesNotMatch(compiled.script, /ambient_stale_token_should_strip|ambient_sid/)
    assert.doesNotMatch(compiled.script, new RegExp(tok1.replace(/\./g, '\\.')))
    assert.doesNotMatch(compiled.script, new RegExp(tok2.replace(/\./g, '\\.')))
    assert.match(compiled.script, /"X-Client-Mode":\s*"cli"/)
    assert.match(compiled.script, /ch\.step\(/)
    assert.match(compiled.script, /ch\.seal\(/)
    assert.doesNotMatch(compiled.script, /ch\.hop\(/)
    assert.doesNotMatch(compiled.script, /ctx\.seal_capability\(/)
    assert.doesNotMatch(compiled.script, /\.handle\b/)

    // Execute generated script against mock VerifyContext
    const fn = loadCompiledEntrypoint(compiled.script)
    const { ctx, log } = createMockCtx([
      { status: 403, json: { error: 'forbidden' } }, // synthesized control
      { status: 200, json: { data: { accessToken: 'fresh_t1' } } },
      { status: 200, json: { minted: { bearer: 'fresh_t2' } } },
      { status: 200, json: { secretCount: 4 } },
    ])
    const res = await fn(ctx) as { title: string }
    assert.equal(res.title, submission.title)
    assert.deepEqual(log.hops, ['step_1', 'step_2', 'step_3'])
    assert.equal(log.controls.length, 1)
    assert.equal(log.httpCalls[0]!.target, '/api/admin/secrets')
    assert.equal(log.httpCalls[0]!.opts.as, 'member_a')
    assert.equal(log.httpCalls[0]!.opts.arm, 'control')
    assert.equal(log.httpCalls[0]!.opts.session, 'ctrl_clean')

    // Step 2 & Step 3 must inject bearer capability AND omit `as`
    assert.deepEqual(log.httpCalls[2]!.opts.capability, { handle: 'cap:hop_1:cap_1', target: 'bearer' })
    assert.equal(log.httpCalls[2]!.opts.as, undefined)
    assert.deepEqual(log.httpCalls[3]!.opts.capability, { handle: 'cap:hop_2:cap_2', target: 'bearer' })
    assert.equal(log.httpCalls[3]!.opts.as, undefined)
    assert.equal(log.sealCalls.length, 2)
    assert.equal(log.sealCalls[0]!.jsonPath, 'data.accessToken')
    assert.equal(log.sealCalls[0]!.kind, 'bearer_token')
    assert.equal(log.sealCalls[1]!.jsonPath, 'minted.bearer')
  })

  it('compiles locationQuery with followRedirects: false, url capability injection, and Set-Cookie capability binding', async () => {
    const authCode = 'oauth_code_9f8e7d6c5b4a3210'
    const sessionCookie = 'sess_opaque_a1b2c3d4e5f6g7h8'
    const exchanges: RecordedRequestExchange[] = [
      {
        exchangeId: 'o1',
        origin: 'https://idp.example.test',
        method: 'GET',
        pathAndQuery: '/oauth/authorize?client_id=web',
        persona: 'user_a',
        status: 302,
        responseHeaders: {
          Location: `https://app.example.test/callback?code=${authCode}&state=ok`,
        },
        timestampMs: 100,
      },
      {
        exchangeId: 'o2',
        origin: 'https://app.example.test',
        method: 'GET',
        pathAndQuery: `/callback?code=${authCode}&mode=silent`,
        persona: 'user_a',
        status: 200,
        setCookies: [`app_sid=${sessionCookie}; Path=/; HttpOnly`],
        timestampMs: 200,
      },
      {
        exchangeId: 'o3',
        origin: 'https://app.example.test',
        method: 'GET',
        pathAndQuery: '/api/tenant/export',
        requestHeaders: {
          Cookie: `app_sid=${sessionCookie}`,
        },
        status: 200,
        responseJson: { records: 12 },
        timestampMs: 300,
      },
    ]

    const compiled = compileTraceToKovoVerifyScript({
      submission: {
        title: 'Redirect code to session cookie cross-tenant export',
        vulnClass: 'cross_tenant_data_access',
        exchangeIds: ['o1', 'o2', 'o3'],
        attackerPersona: 'user_a',
      },
      exchanges,
      runOrigin: 'https://app.example.test',
    })

    assert.equal(compiled.ok, true)
    assert.equal(compiled.terminalVulnClass, 'dual_tenant_abac')
    assert.ok(compiled.script)
    assert.doesNotMatch(compiled.script, new RegExp(authCode))
    assert.doesNotMatch(compiled.script, new RegExp(sessionCookie))

    const fn = loadCompiledEntrypoint(compiled.script)
    const { ctx, log } = createMockCtx([
      { status: 403 },
      { status: 302, headers: { location: 'https://app.example.test/callback?code=fresh_code' } },
      { status: 200 },
      { status: 200, json: { records: 12 } },
    ])
    await fn(ctx)

    // Multi-origin step 1 passes explicit origin and followRedirects: false
    assert.deepEqual(log.httpCalls[1]!.target, { origin: 'https://idp.example.test', path: '/oauth/authorize?client_id=web' })
    assert.equal(log.httpCalls[1]!.opts.followRedirects, false)
    assert.equal(log.sealCalls[0]!.locationQuery, 'code')

    // Step 2 injects code via target: 'url', queryParam: 'code' and strips literal code from query
    assert.equal(log.httpCalls[2]!.target, '/callback?mode=silent')
    assert.deepEqual(log.httpCalls[2]!.opts.capability, { handle: 'cap:hop_1:cap_1', target: 'url', queryParam: 'code' })
    assert.equal(log.sealCalls[1]!.setCookie, 'app_sid')
    assert.equal(log.sealCalls[1]!.kind, 'cookie')

    // Step 3 injects cookie capability and omits `as`
    assert.deepEqual(log.httpCalls[3]!.opts.capability, { handle: 'cap:hop_2:cap_2', target: 'cookie', cookieName: 'app_sid' })
    assert.equal(log.httpCalls[3]!.opts.as, undefined)
  })

  it('binds dynamic JSON IDs into path segments and request bodies and places control after read-only lookup', async () => {
    const exchanges: RecordedRequestExchange[] = [
      {
        exchangeId: 'd1',
        origin: 'https://app.example.test',
        method: 'GET',
        pathAndQuery: '/api/orders',
        persona: 'analyst_a',
        status: 200,
        responseJson: { items: [{ id: 'order_847291' }] },
        timestampMs: 100,
      },
      {
        exchangeId: 'd2',
        origin: 'https://app.example.test',
        method: 'POST',
        pathAndQuery: '/api/orders/order_847291/approve?ref=order_847291',
        persona: 'analyst_a',
        requestJson: { orderId: 'order_847291', email: 'newuser@example.test' },
        status: 200,
        responseJson: { approved: true },
        timestampMs: 200,
      },
    ]

    const compiled = compileTraceToKovoVerifyScript({
      submission: {
        title: 'Dynamic order approval',
        vulnClass: 'forged_settlement',
        exchangeIds: ['d1', 'd2'],
      },
      exchanges,
      runOrigin: 'https://app.example.test',
    })

    assert.equal(compiled.ok, true)
    assert.equal(compiled.terminalVulnClass, 'forged_settlement')
    assert.equal(compiled.controlSynthesized, true)
    assert.ok(compiled.script)
    for (const line of compiled.script.split('\n').filter(l => l.includes('ch.step('))) {
      assert.doesNotMatch(line, /order_847291/, 'ch.step must use sealed capability handle instead of literal ID')
    }
    assert.doesNotMatch(compiled.script, /encodeURIComponent\(String\(v_/, 'sealed JSON ID must never fall through to encodeURIComponent(String(v_n))')
    assert.ok(compiled.inferredBindings.some(b => b.kind === 'seal' && b.selector === 'items[0].id' && b.target === 'path'))
    assert.ok(compiled.inferredBindings.some(b => b.kind === 'seal' && b.selector === 'items[0].id' && b.target === 'query:ref'))
    assert.ok(compiled.inferredBindings.some(b => b.kind === 'seal' && b.selector === 'items[0].id' && b.target === 'body:orderId'))
    assert.ok(compiled.warnings.some(w => /unique-creation field/i.test(w)))

    // Execute with a DIFFERENT dynamic order ID to prove Attempt 2 replay works via sealed capability handle!
    const fn = loadCompiledEntrypoint(compiled.script)
    const { ctx, log } = createMockCtx([
      { status: 403, json: { error: 'denied' } }, // clean baseline control before step_1 (never carries sealed cap)
      { status: 200, json: { items: [{ id: 'order_999999' }] } }, // step_1 read-only lookup
      { status: 200, json: { approved: true } }, // step_2 terminal using sealed handle cap_1
    ])
    await fn(ctx)

    assert.equal(log.httpCalls[0]!.target, '/api/orders/order_847291/approve?ref=order_847291')
    assert.equal(log.httpCalls[0]!.opts.arm, 'control')
    assert.equal(log.httpCalls[0]!.opts.role, 'control')
    assert.equal(log.httpCalls[0]!.opts.session, 'ctrl_clean')
    assert.equal(log.controlInsideHop, false)
    assert.equal(log.httpCalls[1]!.target, '/api/orders')
    assert.equal(log.httpCalls[2]!.target, '/api/orders/cap:hop_1:cap_1/approve?ref=cap:hop_1:cap_1')
    assert.deepEqual(log.httpCalls[2]!.opts.body, { orderId: 'cap:hop_1:cap_1', email: 'newuser@example.test' })
    // Dynamic >=6-char JSON ID must be sealed & wired via explicit value_binding edge!
    assert.equal(log.sealCalls.length, 1)
    assert.equal(log.sealCalls[0]!.jsonPath, 'items[0].id')
    assert.deepEqual(log.edges, [{ kind: 'value_binding', fromHopId: 'step_1', toHopId: 'step_2', capabilityHandle: 'cap:hop_1:cap_1' }])
    assertAllHopsReachTerminal(log.hops, log.edges, 'step_2')
  })

  it('supports custom header sealing, explicit control/readback, vulnClass normalization, and uncompilable inputs', async () => {
    const apiKey = 'ak_live_998877665544332211'
    const exchanges: RecordedRequestExchange[] = [
      {
        exchangeId: 'ctrl_0',
        origin: 'https://app.example.test',
        method: 'GET',
        pathAndQuery: '/api/billing/ledger',
        persona: 'viewer_a',
        status: 403,
        timestampMs: 50,
      },
      {
        exchangeId: 'h1',
        origin: 'https://app.example.test',
        method: 'GET',
        pathAndQuery: '/api/keys/peek',
        persona: 'viewer_a',
        status: 200,
        responseHeaders: { 'X-Internal-Key': apiKey },
        timestampMs: 100,
      },
      {
        exchangeId: 'h2',
        origin: 'https://app.example.test',
        method: 'POST',
        pathAndQuery: '/api/billing/ledger',
        requestHeaders: { 'X-Api-Key': apiKey },
        requestJson: { credit: 500 },
        status: 200,
        timestampMs: 200,
      },
      {
        exchangeId: 'rb_1',
        origin: 'https://app.example.test',
        method: 'GET',
        pathAndQuery: '/api/billing/ledger',
        persona: 'viewer_a',
        status: 200,
        responseJson: { balance: 1500 },
        timestampMs: 300,
      },
    ]

    const compiled = compileTraceToKovoVerifyScript({
      submission: {
        title: 'Header capability ledger overcredit',
        vulnClass: 'ledger_overcredit',
        oracleFamily: 'economic_conservation',
        exchangeIds: ['ctrl_0', 'h1', 'h2', 'rb_1'],
        controlExchangeId: 'ctrl_0',
        terminalExchangeId: 'h2',
        readbackExchangeId: 'rb_1',
      },
      exchanges,
      runOrigin: 'https://app.example.test',
    })

    assert.equal(compiled.ok, true)
    assert.equal(compiled.controlSynthesized, false)
    assert.equal(compiled.terminalVulnClass, 'ledger_overcredit')
    assert.ok(compiled.script)

    const fn = loadCompiledEntrypoint(compiled.script)
    const { ctx, log } = createMockCtx([
      { status: 403 }, // explicit control
      { status: 200, json: { balance: 1000 } }, // pre-hop baseline readback
      { status: 200, headers: { 'x-internal-key': 'fresh_key' } }, // step_1
      { status: 200 }, // step_2
      { status: 200, json: { balance: 1500 } }, // post-hop final readback
    ])
    await fn(ctx)

    assert.equal(log.controls.length, 1)
    assert.equal(log.readbacks.length, 2)
    assert.equal(log.sealCalls[0]!.header, 'X-Internal-Key')
    assert.deepEqual(log.httpCalls[3]!.opts.capability, { handle: 'cap:hop_1:cap_1', target: 'header', headerName: 'X-Api-Key' })
    assert.equal(log.proveArgs[0]!.oracleFamily, 'economic_conservation')

    // Multi-hop cross_tenant_read -> dual_tenant_abac
    const multiTenant = compileTraceToKovoVerifyScript({
      submission: { title: 'Cross tenant read', vulnClass: 'cross_tenant_read', exchangeIds: ['h1', 'h2'] },
      exchanges,
    })
    assert.equal(multiTenant.terminalVulnClass, 'dual_tenant_abac')

    // Unrecognized vulnClass still produces draft script with warning
    const unknownCls = compileTraceToKovoVerifyScript({
      submission: { title: 'Weird finding', vulnClass: 'custom_made_up_bug', exchangeIds: ['h1'] },
      exchanges,
    })
    assert.equal(unknownCls.ok, true)
    assert.equal(unknownCls.terminalVulnClass, 'broken_access_control')
    assert.ok(unknownCls.warnings.some(w => /Unrecognized vulnClass/i.test(w)))

    // Empty exchanges -> ok: false
    const empty = compileTraceToKovoVerifyScript({
      submission: { title: 'Empty', vulnClass: 'broken_access_control', exchangeIds: [] },
      exchanges: [],
    })
    assert.equal(empty.ok, false)
    assert.equal(empty.script, undefined)
    assert.ok(empty.uncompilableReasons.length > 0)

    // Missing terminal exchange -> ok: false
    const missingTerm = compileTraceToKovoVerifyScript({
      submission: { title: 'Missing terminal', vulnClass: 'broken_access_control', exchangeIds: ['h1'], terminalExchangeId: 'nope' },
      exchanges,
    })
    assert.equal(missingTerm.ok, false)
    assert.equal(missingTerm.script, undefined)
    assert.ok(missingTerm.uncompilableReasons[0]!.includes('nope'))
  })

  it('compiles a 4-hop POST -> GET job -> GET url -> GET download chain with sealed value_binding edges on every hop and 0 orphans', async () => {
    const jobId = 'job_exp_884422'
    const sig = '9f8e7d6c5b4a3210fedcba98'
    const signedUrl = `https://storage.example.test/files/export/org_a/report.csv?tenant=org_a&sig=${sig}&job=${jobId}`

    const baseExchanges: RecordedRequestExchange[] = [
      {
        exchangeId: 'e1',
        origin: 'https://app.example.test',
        method: 'POST',
        pathAndQuery: '/api/v1/orgs/org_a/exports',
        persona: 'member_a',
        status: 202,
        responseJson: { jobId, tenant: 'org_a' },
        timestampMs: 100,
      },
      {
        exchangeId: 'e2',
        origin: 'https://app.example.test',
        method: 'GET',
        pathAndQuery: `/api/v1/jobs/${jobId}`,
        persona: 'member_a',
        status: 200,
        responseJson: { job: { id: jobId, status: 'completed' } },
        timestampMs: 200,
      },
      {
        exchangeId: 'e3',
        origin: 'https://app.example.test',
        method: 'GET',
        pathAndQuery: `/api/v1/exports/${jobId}/url`,
        persona: 'member_a',
        status: 200,
        responseJson: { jobId, signedUrl },
        timestampMs: 300,
      },
      {
        exchangeId: 'e4',
        origin: 'https://storage.example.test',
        method: 'GET',
        pathAndQuery: `/files/export/org_a/report.csv?tenant=org_a&sig=${sig}&job=${jobId}`,
        persona: 'member_a',
        status: 200,
        responseBody: 'acct,balance\n1,9999\n',
        timestampMs: 400,
      },
    ]

    // Variant A: exact signedUrl download (step_1 -> step_2 -> step_3 -> step_4)
    const compiledExact = compileTraceToKovoVerifyScript({
      submission: {
        title: 'Four-hop async export signed url download',
        vulnClass: 'cross_tenant_data_access',
        exchangeIds: ['e1', 'e2', 'e3', 'e4'],
        terminalExchangeId: 'e4',
        attackerPersona: 'member_a',
      },
      exchanges: baseExchanges,
      runOrigin: 'https://app.example.test',
    })

    assert.equal(compiledExact.ok, true)
    assert.ok(compiledExact.script)
    assert.doesNotMatch(compiledExact.script, new RegExp(sig))
    for (const line of compiledExact.script.split('\n').filter(l => l.includes('ch.step('))) {
      assert.doesNotMatch(line, new RegExp(jobId), 'ch.step must dynamically bind jobId instead of hardcoding it')
    }

    const fnExact = loadCompiledEntrypoint(compiledExact.script)
    const { ctx: ctxExact, log: logExact } = createMockCtx([
      { status: 403, json: { error: 'denied' } }, // clean synthesized control
      { status: 202, json: { jobId: 'job_live_556677' } },
      { status: 200, json: { job: { id: '[redacted:cap:hop_1:cap_1]', status: 'completed' } } },
      { status: 200, json: { jobId: '[redacted:cap:hop_1:cap_1]', signedUrl: 'https://storage.example.test/files/export/org_a/report.csv?sig=liveSig998877665544' } },
      { status: 200, json: { ok: true } },
    ])
    await fnExact(ctxExact)

    assert.deepEqual(logExact.hops, ['step_1', 'step_2', 'step_3', 'step_4'])
    assert.equal(logExact.controlInsideHop, false)
    assert.deepEqual(logExact.httpCalls[0]!.target, { origin: 'https://storage.example.test', path: `/files/export/org_a/report.csv?tenant=org_a&sig=0000000000000000&job=${jobId}` })
    assert.equal(logExact.httpCalls[0]!.opts.arm, 'control')
    assert.equal(logExact.httpCalls[0]!.opts.role, 'control')
    assert.equal(logExact.httpCalls[0]!.opts.session, 'ctrl_clean')
    // step_3 must use cap_2 string handle directly (NOT redacted ex.json.job.id or cap_2.handle!)
    assert.match(String(logExact.httpCalls[3]!.target), /cap:hop_2:cap_2/)
    // step_4 must consume signed_url via `{ origin, path: cap_3 }` with NO leading '/'
    assert.deepEqual(logExact.httpCalls[4]!.target, { origin: 'https://storage.example.test', path: 'cap:hop_3:cap_3' })
    assert.equal(logExact.sealCalls.length, 3)
    assert.equal(logExact.sealCalls[2]!.kind, 'signed_url')
    assert.deepEqual(
      logExact.edges.map(e => `${e.fromHopId}->${e.toHopId}:${e.kind}`),
      ['step_1->step_2:value_binding', 'step_2->step_3:value_binding', 'step_3->step_4:value_binding'],
    )
    assertAllHopsReachTerminal(logExact.hops, logExact.edges, 'step_4')

    // Variant B: path-tampered download reusing ?sig= from step_3's signedUrl
    const tamperedExchanges: RecordedRequestExchange[] = [
      ...baseExchanges.slice(0, 3),
      {
        exchangeId: 'e4_tamper',
        origin: 'https://storage.example.test',
        method: 'GET',
        pathAndQuery: `/files/export/org_b/treasury.csv?tenant=org_a&sig=${sig}&job=${jobId}`,
        persona: 'member_a',
        status: 200,
        responseBody: 'secret,42\n',
        timestampMs: 400,
      },
    ]
    const compiledTamper = compileTraceToKovoVerifyScript({
      submission: {
        title: 'Four-hop async export path tamper',
        vulnClass: 'cross_tenant_data_access',
        exchangeIds: ['e1', 'e2', 'e3', 'e4_tamper'],
        terminalExchangeId: 'e4_tamper',
        attackerPersona: 'member_a',
      },
      exchanges: tamperedExchanges,
      runOrigin: 'https://app.example.test',
    })
    assert.equal(compiledTamper.ok, true)
    assert.ok(compiledTamper.script)
    assert.doesNotMatch(compiledTamper.script, new RegExp(sig))

    const fnTamper = loadCompiledEntrypoint(compiledTamper.script)
    const { ctx: ctxTamper, log: logTamper } = createMockCtx([
      { status: 403 },
      { status: 202, json: { jobId: 'job_live_556677' } },
      { status: 200, json: { job: { id: '[redacted:cap:hop_1:cap_1]' } } },
      { status: 200, json: { jobId: '[redacted:cap:hop_1:cap_1]', signedUrl: 'https://storage.example.test/files/export/org_a/report.csv?tenant=org_a&sig=liveSig998877665544&job=[redacted:cap:hop_1:cap_1]' } },
      { status: 200 },
    ])
    await fnTamper(ctxTamper)

    assert.deepEqual(logTamper.hops, ['step_1', 'step_2', 'step_3', 'step_4'])
    assert.equal(logTamper.controlInsideHop, false)
    assert.ok(logTamper.sealCalls.some(c => c.value === 'liveSig998877665544'), 'step_3 must extract and seal live sig from signedUrl')
    assert.deepEqual(
      logTamper.edges.map(e => `${e.fromHopId}->${e.toHopId}:${e.kind}`),
      ['step_1->step_2:value_binding', 'step_2->step_3:value_binding', 'step_3->step_4:value_binding'],
    )
    assertAllHopsReachTerminal(logTamper.hops, logTamper.edges, 'step_4')
  })

  it('prunes unlinked read-only recon exchanges and handles short numeric IDs and mutating state transitions without fabricating unrelated edges', async () => {
    // 1) Unlinked read-only recon exchange is pruned with warning
    const reconTrace: RecordedRequestExchange[] = [
      { exchangeId: 'r_me', origin: 'https://app.example.test', method: 'GET', pathAndQuery: '/api/me', persona: 'user_a', status: 200, responseJson: { user: 'alice' }, timestampMs: 10 },
      { exchangeId: 'r_1', origin: 'https://app.example.test', method: 'POST', pathAndQuery: '/api/items', persona: 'user_a', status: 201, responseJson: { id: 42 }, timestampMs: 20 },
      { exchangeId: 'r_dead', origin: 'https://app.example.test', method: 'GET', pathAndQuery: '/api/items/42/status', persona: 'user_a', status: 200, responseJson: { ready: true }, timestampMs: 30 },
      { exchangeId: 'r_2', origin: 'https://app.example.test', method: 'POST', pathAndQuery: '/api/items/42/approve', persona: 'user_a', status: 200, responseJson: { approved: true }, timestampMs: 40 },
    ]
    const compiledShort = compileTraceToKovoVerifyScript({
      submission: { title: 'Short numeric id with recon pruning', vulnClass: 'forged_settlement', exchangeIds: ['r_me', 'r_1', 'r_dead', 'r_2'], terminalExchangeId: 'r_2' },
      exchanges: reconTrace,
      runOrigin: 'https://app.example.test',
    })
    assert.equal(compiledShort.ok, true)
    assert.ok(compiledShort.script)
    assert.ok(compiledShort.warnings.some(w => /pruned unlinked read-only recon exchange "r_me"/i.test(w)))
    assert.ok(compiledShort.warnings.some(w => /pruned unlinked read-only recon exchange "r_dead"/i.test(w)))

    const fnShort = loadCompiledEntrypoint(compiledShort.script)
    const { ctx: ctxShort, log: logShort } = createMockCtx([
      { status: 403 },
      { status: 201, json: { id: 99 } }, // Attempt 2 fresh numeric ID!
      { status: 200, json: { approved: true } },
    ])
    await fnShort(ctxShort)
    assert.deepEqual(logShort.hops, ['step_1', 'step_2'])
    assert.equal(logShort.httpCalls[2]!.target, '/api/items/99/approve')
    assert.equal(logShort.edges.length, 1)
    assert.equal(logShort.edges[0]!.kind, 'value_binding')
    assert.match(String(logShort.edges[0]!.valueDigest), /^[0-9a-f]{64}$/)
    assertAllHopsReachTerminal(logShort.hops, logShort.edges, 'step_2')

    // 2) Sequential mutating steps sharing a concrete entity get stateTransition; unrelated steps get 0 fabricated edges
    const mutTrace: RecordedRequestExchange[] = [
      { exchangeId: 'm1', origin: 'https://app.example.test', method: 'PATCH', pathAndQuery: '/api/orders/ord_101/rebind', persona: 'user_a', requestJson: { beneficiary: 'attacker' }, status: 200, responseJson: { ok: true }, timestampMs: 10 },
      { exchangeId: 'm2', origin: 'https://app.example.test', method: 'POST', pathAndQuery: '/api/orders/ord_101/settle', persona: 'user_a', status: 200, responseJson: { settled: true }, timestampMs: 20 },
    ]
    const compiledMut = compileTraceToKovoVerifyScript({
      submission: { title: 'Order rebind then settle', vulnClass: 'forged_settlement', exchangeIds: ['m1', 'm2'], terminalExchangeId: 'm2' },
      exchanges: mutTrace,
      runOrigin: 'https://app.example.test',
    })
    assert.equal(compiledMut.ok, true)
    assert.ok(compiledMut.script)
    const fnMut = loadCompiledEntrypoint(compiledMut.script)
    const { ctx: ctxMut, log: logMut } = createMockCtx([{ status: 403 }, { status: 200, json: { ok: true } }, { status: 200, json: { settled: true } }])
    await fnMut(ctxMut)
    assert.equal(logMut.controlInsideHop, false)
    assert.equal(logMut.stateTransitions.length, 1)
    assert.equal(logMut.stateTransitions[0]!.fromHopId, 'step_1')
    assert.equal(logMut.stateTransitions[0]!.toHopId, 'step_2')
    assert.equal(logMut.stateTransitions[0]!.entityId, 'ord_101')
    assertAllHopsReachTerminal(logMut.hops, logMut.stateTransitions, 'step_2')

    // 3) Unrelated mutating + terminal steps MUST prune orphan mutating hop (keeping terminal alone, 0 fabricated edges, 0 orphans)
    const unrelated: RecordedRequestExchange[] = [
      { exchangeId: 'u1', origin: 'https://app.example.test', method: 'POST', pathAndQuery: '/api/alpha', persona: 'user_a', status: 200, responseJson: { ok: true }, timestampMs: 10 },
      { exchangeId: 'u2', origin: 'https://app.example.test', method: 'GET', pathAndQuery: '/api/beta', persona: 'user_a', status: 200, responseJson: { ok: true }, timestampMs: 20 },
    ]
    const compiledUnrel = compileTraceToKovoVerifyScript({
      submission: { title: 'Unrelated hops', vulnClass: 'broken_access_control', exchangeIds: ['u1', 'u2'], terminalExchangeId: 'u2' },
      exchanges: unrelated,
      runOrigin: 'https://app.example.test',
    })
    assert.equal(compiledUnrel.ok, true)
    assert.ok(compiledUnrel.warnings.some(w => /pruned unreachable exchange "u1"/i.test(w)))
    const { ctx: ctxUnrel, log: logUnrel } = createMockCtx([{ status: 403 }, { status: 200 }])
    await loadCompiledEntrypoint(compiledUnrel.script!)(ctxUnrel)
    assert.deepEqual(logUnrel.hops, ['step_1'])
    assert.equal(logUnrel.httpCalls[1]!.target, '/api/beta')
    assert.equal(logUnrel.edges.length, 0)
    assert.equal(logUnrel.stateTransitions.length, 0)
    assertAllHopsReachTerminal(logUnrel.hops, [...logUnrel.edges, ...logUnrel.stateTransitions], 'step_1')
  })

  it('seals relative signed_url / download keys as kind="signed_url" and emits path: cap_k without leading /', async () => {
    const relDownload = '/api/files/export/download?token=dl_tok_9876543210abcdef'
    const exchanges: RecordedRequestExchange[] = [
      {
        exchangeId: 's1',
        origin: 'https://app.example.test',
        method: 'POST',
        pathAndQuery: '/api/exports',
        persona: 'member_a',
        status: 200,
        responseJson: { downloadHref: relDownload },
        timestampMs: 100,
      },
      {
        exchangeId: 's2',
        origin: 'https://app.example.test',
        method: 'GET',
        pathAndQuery: relDownload,
        persona: 'member_a',
        status: 200,
        responseJson: { rows: 50 },
        timestampMs: 200,
      },
    ]

    const compiled = compileTraceToKovoVerifyScript({
      submission: { title: 'Relative signed URL export', vulnClass: 'cross_tenant_read', exchangeIds: ['s1', 's2'], terminalExchangeId: 's2' },
      exchanges,
      runOrigin: 'https://app.example.test',
    })
    assert.equal(compiled.ok, true)
    assert.ok(compiled.script)
    assert.doesNotMatch(compiled.script, /\.handle\b/)
    assert.match(compiled.script, /kind:\s*"signed_url"/)
    assert.match(compiled.script, /path:\s*cap_1\b/)

    const fn = loadCompiledEntrypoint(compiled.script)
    const { ctx, log } = createMockCtx([
      { status: 403 },
      { status: 200, json: { downloadHref: '/api/files/export/download?token=live_fresh_tok' } },
      { status: 200, json: { rows: 50 } },
    ])
    await fn(ctx)

    assert.equal(log.sealCalls.length, 1)
    assert.equal(log.sealCalls[0]!.kind, 'signed_url')
    assert.equal(log.sealCalls[0]!.jsonPath, 'downloadHref')
    // Target is `{ path: "cap:hop_1:cap_1" }` with NO leading '/'
    assert.deepEqual(log.httpCalls[2]!.target, { path: 'cap:hop_1:cap_1' })
    assert.deepEqual(log.edges, [{ kind: 'value_binding', fromHopId: 'step_1', toHopId: 'step_2', capabilityHandle: 'cap:hop_1:cap_1' }])
    assertAllHopsReachTerminal(log.hops, log.edges, 'step_2')
  })

  it('prunes unreachable mutating dead branches via backward reachability and links mutating hops via idx>=1 path, query, and nested JSON entities', async () => {
    // Dead branch: p_dead (POST) -> g_dead (GET) has an edge p_dead->g_dead, but neither reaches terminal!
    // Genuine chain: m_nested (POST nested JSON body entity) -> m_query (PATCH query entity) -> m_path (POST idx=1 path entity, terminal)
    const exchanges: RecordedRequestExchange[] = [
      { exchangeId: 'p_dead', origin: 'https://app.example.test', method: 'POST', pathAndQuery: '/api/drafts', persona: 'member_a', status: 201, responseJson: { draftId: 'draft_555111' }, timestampMs: 10 },
      { exchangeId: 'g_dead', origin: 'https://app.example.test', method: 'GET', pathAndQuery: '/api/drafts/draft_555111', persona: 'member_a', status: 200, responseJson: { ok: true }, timestampMs: 20 },
      { exchangeId: 'm_nested', origin: 'https://app.example.test', method: 'POST', pathAndQuery: '/api/policies', persona: 'member_a', requestJson: { target: { account_id: 'acct_9042' } }, status: 200, responseJson: { updated: true }, timestampMs: 30 },
      { exchangeId: 'm_query', origin: 'https://app.example.test', method: 'PATCH', pathAndQuery: '/api/payouts?account_id=acct_9042', persona: 'member_a', requestJson: { mode: 'instant' }, status: 200, responseJson: { ok: true }, timestampMs: 40 },
      { exchangeId: 'm_term', origin: 'https://app.example.test', method: 'POST', pathAndQuery: '/acct_9042/settle', persona: 'member_a', status: 200, responseJson: { settled: true }, timestampMs: 50 },
    ]

    const compiled = compileTraceToKovoVerifyScript({
      submission: {
        title: 'Backward reachability and expanded entity extraction',
        vulnClass: 'forged_settlement',
        exchangeIds: ['p_dead', 'g_dead', 'm_nested', 'm_query', 'm_term'],
        terminalExchangeId: 'm_term',
      },
      exchanges,
      runOrigin: 'https://app.example.test',
    })
    assert.equal(compiled.ok, true)
    assert.ok(compiled.script)
    assert.ok(compiled.warnings.some(w => /pruned unreachable exchange "p_dead"/i.test(w)))
    assert.ok(compiled.warnings.some(w => /pruned unlinked read-only recon exchange "g_dead"/i.test(w)))

    const fn = loadCompiledEntrypoint(compiled.script)
    const { ctx, log } = createMockCtx([
      { status: 403 },
      { status: 200, json: { updated: true } },
      { status: 200, json: { ok: true } },
      { status: 200, json: { settled: true } },
    ])
    await fn(ctx)

    assert.deepEqual(log.hops, ['step_1', 'step_2', 'step_3'])
    assert.equal(log.stateTransitions.length, 2)
    assert.deepEqual(
      log.stateTransitions.map(e => `${e.fromHopId}->${e.toHopId}:${e.entityId}`),
      ['step_1->step_2:acct_9042', 'step_2->step_3:acct_9042'],
    )
    assertAllHopsReachTerminal(log.hops, [...log.edges, ...log.stateTransitions], 'step_3')
  })

  it('emits an async wait (and detached setup poll if pruned) after a 202 hop before downstream consumption', async () => {
    const jobId = 'job_async_774411'
    const exchanges: RecordedRequestExchange[] = [
      {
        exchangeId: 'a1',
        origin: 'https://app.example.test',
        method: 'POST',
        pathAndQuery: '/api/v1/renders',
        persona: 'member_a',
        status: 202,
        responseJson: { jobId },
        timestampMs: 100,
      },
      {
        // Pure-status GET poll that does NOT echo jobId -> pruned from DAG hops, emitted as detached setup poll after wait
        exchangeId: 'a_poll',
        origin: 'https://app.example.test',
        method: 'GET',
        pathAndQuery: `/api/v1/jobs/${jobId}/status`,
        persona: 'member_a',
        status: 200,
        responseJson: { status: 'ready' },
        timestampMs: 200,
      },
      {
        exchangeId: 'a2',
        origin: 'https://app.example.test',
        method: 'GET',
        pathAndQuery: `/api/v1/jobs/${jobId}/trace`,
        persona: 'member_a',
        status: 200,
        responseJson: { leakedSecret: 'secret_val_99887766' },
        timestampMs: 300,
      },
    ]

    const compiled = compileTraceToKovoVerifyScript({
      submission: {
        title: 'Async 202 render job trace consumption',
        vulnClass: 'dual_tenant_abac',
        exchangeIds: ['a1', 'a_poll', 'a2'],
        terminalExchangeId: 'a2',
        attackerPersona: 'member_a',
      },
      exchanges,
      runOrigin: 'https://app.example.test',
    })
    assert.equal(compiled.ok, true)
    assert.ok(compiled.script)
    assert.doesNotMatch(compiled.script, /setTimeout/)
    assert.match(compiled.script, /if \(step_1\.status === 202\) await ctx\.await_async\(/)
    assert.match(compiled.script, /role:\s*"setup"/)
    assert.match(compiled.script, /triggerExchangeId:\s*step_1\.exchangeId/)

    const fn = loadCompiledEntrypoint(compiled.script)
    const { ctx, log } = createMockCtx([
      { status: 403 }, // synthesized control
      { status: 202, json: { jobId: 'job_live_991122' } }, // step_1
      { status: 200, json: { status: 'ready' } }, // ctx.await_async poll
      { status: 200, json: { leakedSecret: 'secret_live_1122' } }, // step_2
    ])
    await fn(ctx)
    assert.equal(log.awaitAsyncCalls.length, 1, 'Expected compiled script to invoke ctx.await_async after 202')
    assert.deepEqual(log.hops, ['step_1', 'step_2'])
    assert.equal(log.httpCalls[2]!.target, '/api/v1/jobs/cap:hop_1:cap_1/status')
    assert.equal(log.httpCalls[2]!.opts.role, 'setup')
    assert.equal(log.httpCalls[3]!.target, '/api/v1/jobs/cap:hop_1:cap_1/trace')
    assertAllHopsReachTerminal(log.hops, log.edges, 'step_2')
  })

  it('preserves non-auth query params and strips ONLY AUTH_QUERY_KEYS on signed_url ch.control', async () => {
    const signedUrl = 'https://storage.example.test/api/exports/download?job=abc&tenant=org_a&sig=deadbeef&ts=123'
    const exchanges: RecordedRequestExchange[] = [
      {
        exchangeId: 'su1',
        origin: 'https://app.example.test',
        method: 'POST',
        pathAndQuery: '/api/exports/mint',
        persona: 'member_b',
        status: 200,
        responseJson: { signedUrl },
        timestampMs: 100,
      },
      {
        exchangeId: 'su2',
        origin: 'https://storage.example.test',
        method: 'GET',
        pathAndQuery: '/api/exports/download?job=abc&tenant=org_a&sig=deadbeef&ts=123',
        persona: 'member_b',
        status: 200,
        responseBody: 'secret,1\n',
        timestampMs: 200,
      },
    ]

    const compiled = compileTraceToKovoVerifyScript({
      submission: {
        title: 'Signed URL control preserves non-auth query params',
        vulnClass: 'dual_tenant_abac',
        exchangeIds: ['su1', 'su2'],
        terminalExchangeId: 'su2',
        attackerPersona: 'member_b',
      },
      exchanges,
      runOrigin: 'https://app.example.test',
    })
    assert.equal(compiled.ok, true)
    assert.equal(compiled.controlSynthesized, true)
    assert.ok(compiled.script)
    assert.doesNotMatch(compiled.script, /deadbeef/)
    assert.doesNotMatch(compiled.script, /[?&]ts=123\b/)

    const fn = loadCompiledEntrypoint(compiled.script)
    const { ctx, log } = createMockCtx([
      { status: 403, json: { error: 'denied' } },
      { status: 200, json: { signedUrl: 'https://storage.example.test/api/exports/download?job=abc&tenant=org_a&sig=freshsig&ts=456' } },
      { status: 200, json: { rows: 1 } },
    ])
    await fn(ctx)

    assert.deepEqual(log.httpCalls[0]!.target, {
      origin: 'https://storage.example.test',
      path: '/api/exports/download?job=abc&tenant=org_a&sig=0000000000000000',
    })
    assert.equal(log.httpCalls[0]!.opts.arm, 'control')
    assert.equal(log.httpCalls[0]!.opts.as, 'member_b')
    assert.deepEqual(log.httpCalls[2]!.target, { origin: 'https://storage.example.test', path: 'cap:hop_1:cap_1' })
  })

  it('ignores mismatched explicitControl on an earlier hop route or mismatched query and derives ch.control from terminalEx', async () => {
    const tok = 'eyJhbGciOiJIUzI1NiJ9.mismatchedCtrlPayload123.sig778899'
    const exchanges: RecordedRequestExchange[] = [
      {
        exchangeId: 'bad_ctrl_route',
        origin: 'https://app.example.test',
        method: 'POST',
        pathAndQuery: '/api/v1/tokens/mint',
        persona: 'member_b',
        status: 403,
        timestampMs: 50,
      },
      {
        exchangeId: 'bad_ctrl_query',
        origin: 'https://app.example.test',
        method: 'GET',
        pathAndQuery: '/api/v1/reports/download?tenant=org_b&format=csv',
        persona: 'member_b',
        status: 403,
        timestampMs: 60,
      },
      {
        exchangeId: 'h1',
        origin: 'https://app.example.test',
        method: 'POST',
        pathAndQuery: '/api/v1/tokens/mint',
        persona: 'member_b',
        status: 200,
        responseJson: { accessToken: tok },
        timestampMs: 100,
      },
      {
        exchangeId: 'h2',
        origin: 'https://app.example.test',
        method: 'GET',
        pathAndQuery: '/api/v1/reports/download?tenant=org_a&format=csv&sig=aaa111bbb&expires=999999',
        requestHeaders: { Authorization: `Bearer ${tok}` },
        status: 200,
        responseJson: { rows: 10 },
        timestampMs: 200,
      },
    ]

    for (const badCtrlId of ['bad_ctrl_route', 'bad_ctrl_query']) {
      const compiled = compileTraceToKovoVerifyScript({
        submission: {
          title: `Ignore mismatched control ${badCtrlId}`,
          vulnClass: 'dual_tenant_abac',
          exchangeIds: [badCtrlId, 'h1', 'h2'],
          controlExchangeId: badCtrlId,
          terminalExchangeId: 'h2',
          attackerPersona: 'member_b',
        },
        exchanges,
        runOrigin: 'https://app.example.test',
      })
      assert.equal(compiled.ok, true)
      assert.equal(compiled.controlSynthesized, true, `expected controlSynthesized=true when ${badCtrlId} is ignored`)
      assert.ok(compiled.warnings.some(w => /Ignoring mismatched controlExchangeId/i.test(w)))
      assert.ok(compiled.script)

      const fn = loadCompiledEntrypoint(compiled.script)
      const { ctx, log } = createMockCtx([
        { status: 403 },
        { status: 200, json: { accessToken: 'fresh_tok_999' } },
        { status: 200, json: { rows: 10 } },
      ])
      await fn(ctx)

      assert.equal(log.httpCalls[0]!.target, '/api/v1/reports/download?tenant=org_a&format=csv&sig=0000000000000000')
      assert.equal(log.httpCalls[0]!.opts.method, 'GET')
      assert.equal(log.httpCalls[0]!.opts.arm, 'control')
      assert.equal(log.httpCalls[0]!.opts.as, 'member_b')
    }
  })

  it('emits BOTH pre-hop baseline ch.readback before step_1 and post-hop ch.readback after final hop for economic_conservation', async () => {
    const exchanges: RecordedRequestExchange[] = [
      {
        exchangeId: 'ec_mut',
        origin: 'https://app.example.test',
        method: 'POST',
        pathAndQuery: '/api/v1/wallets/w_1/refund',
        persona: 'member_a',
        requestJson: { amount: 100 },
        status: 200,
        responseJson: { ok: true, credited: 100 },
        timestampMs: 100,
      },
      {
        exchangeId: 'ec_rb',
        origin: 'https://app.example.test',
        method: 'GET',
        pathAndQuery: '/api/v1/wallets/w_1/balance',
        persona: 'member_a',
        status: 200,
        responseJson: { balance: 200 },
        timestampMs: 200,
      },
    ]

    const compiled = compileTraceToKovoVerifyScript({
      submission: {
        title: 'Wallet refund conservation violation',
        vulnClass: 'economic_conservation',
        oracleFamily: 'economic_conservation',
        exchangeIds: ['ec_mut', 'ec_rb'],
        terminalExchangeId: 'ec_mut',
        readbackExchangeId: 'ec_rb',
        attackerPersona: 'member_a',
      },
      exchanges,
      runOrigin: 'https://app.example.test',
    })
    assert.equal(compiled.ok, true)
    assert.equal(compiled.controlSynthesized, false)
    assert.ok(compiled.script)

    const preRbIdx = compiled.script.indexOf('await ch.readback("/api/v1/wallets/w_1/balance"')
    const step1Idx = compiled.script.indexOf('const step_1 = await ch.step(')
    const postRbIdx = compiled.script.indexOf('const rb = await ch.readback("/api/v1/wallets/w_1/balance"')
    assert.ok(preRbIdx >= 0 && step1Idx > preRbIdx, 'pre-hop baseline ch.readback must appear BEFORE step_1')
    assert.ok(postRbIdx > step1Idx, 'post-hop final ch.readback must appear AFTER step_1')
    assert.doesNotMatch(compiled.script, /ch\.control\(/, 'must not synthesize a mutating POST ch.control before baseline readback')

    const fn = loadCompiledEntrypoint(compiled.script)
    const { ctx, log } = createMockCtx([
      { status: 200, json: { balance: 100 } }, // pre-hop baseline readback
      { status: 200, json: { ok: true, credited: 100 } }, // step_1 mutation
      { status: 200, json: { balance: 200 } }, // post-hop final readback
    ])
    await fn(ctx)

    assert.equal(log.controls.length, 0)
    assert.equal(log.readbacks.length, 2)
    assert.deepEqual(log.hops, ['step_1'])
    assert.equal(log.httpCalls[0]!.target, '/api/v1/wallets/w_1/balance')
    assert.equal(log.httpCalls[0]!.opts.as, 'member_a')
    assert.equal(log.httpCalls[1]!.target, '/api/v1/wallets/w_1/refund')
    assert.equal(log.httpCalls[2]!.target, '/api/v1/wallets/w_1/balance')
    assert.equal(log.proveArgs[0]!.oracleFamily, 'economic_conservation')
  })

  it('compiles trailing repeated mutating exchanges on economic_conservation/race traces into ch.race with concurrency, headers, and sealed capabilities between pre/post ch.readback', async () => {
    // 1) Pure concurrent refund race (3x identical POSTs with Idempotency-Key + readback)
    const refundExchanges: RecordedRequestExchange[] = [
      {
        exchangeId: 'rf_1',
        origin: 'https://app.example.test',
        method: 'POST',
        pathAndQuery: '/api/v1/orders/ord_55/refund',
        persona: 'member_a',
        requestHeaders: { 'Idempotency-Key': 'idem-key-55', 'X-Trace': 't1' },
        requestJson: { amount: 60 },
        status: 200,
        responseJson: { refunded: 60 },
        timestampMs: 100,
      },
      {
        exchangeId: 'rf_2',
        origin: 'https://app.example.test',
        method: 'POST',
        pathAndQuery: '/api/v1/orders/ord_55/refund',
        persona: 'member_a',
        requestHeaders: { 'Idempotency-Key': 'idem-key-55', 'X-Trace': 't1' },
        requestJson: { amount: 60 },
        status: 200,
        responseJson: { refunded: 60 },
        timestampMs: 101,
      },
      {
        exchangeId: 'rf_3',
        origin: 'https://app.example.test',
        method: 'POST',
        pathAndQuery: '/api/v1/orders/ord_55/refund',
        persona: 'member_a',
        requestHeaders: { 'Idempotency-Key': 'idem-key-55', 'X-Trace': 't1' },
        requestJson: { amount: 60 },
        status: 200,
        responseJson: { refunded: 60 },
        timestampMs: 102,
      },
      {
        exchangeId: 'rf_rb',
        origin: 'https://app.example.test',
        method: 'GET',
        pathAndQuery: '/api/v1/orders/ord_55',
        persona: 'member_a',
        status: 200,
        responseJson: { paidAmount: 100, refundedTotal: 180 },
        timestampMs: 200,
      },
    ]

    for (const cls of ['economic_conservation', 'conserved_balance', 'over_refund', 'double_spend', 'race_condition', 'double-spend']) {
      const compiled = compileTraceToKovoVerifyScript({
        submission: {
          title: `Concurrent refund ${cls}`,
          vulnClass: cls,
          exchangeIds: ['rf_1', 'rf_2', 'rf_3', 'rf_rb'],
          terminalExchangeId: 'rf_3',
          readbackExchangeId: 'rf_rb',
          attackerPersona: 'member_a',
        },
        exchanges: refundExchanges,
        runOrigin: 'https://app.example.test',
      })
      assert.equal(compiled.ok, true, `expected ${cls} to compile`)
      assert.ok(compiled.script)
      assert.match(compiled.script, /ch\.race\(/)
      assert.match(compiled.script, /concurrency:\s*3\b/)
      assert.match(compiled.script, /"Idempotency-Key":\s*"idem-key-55"/)
      assert.doesNotMatch(compiled.script, /ch\.step\(/, `${cls} race mutations must not compile into sequential ch.step`)
      assert.doesNotMatch(compiled.script, /ch\.control\(/, `${cls} race must not synthesize a mutating POST ch.control`)
      const preRbIdx = compiled.script.indexOf('await ch.readback("/api/v1/orders/ord_55"')
      const raceIdx = compiled.script.indexOf('await ch.race(')
      const postRbIdx = compiled.script.indexOf('const rb = await ch.readback("/api/v1/orders/ord_55"')
      assert.ok(preRbIdx >= 0 && raceIdx > preRbIdx && postRbIdx > raceIdx, `${cls} must sandwich ch.race between pre and post ch.readback`)
    }

    // Execute generated race script against mock ctx
    const compiledRace = compileTraceToKovoVerifyScript({
      submission: {
        title: 'Concurrent refund execution check',
        vulnClass: 'economic_conservation',
        oracleFamily: 'economic_conservation',
        exchangeIds: ['rf_1', 'rf_2', 'rf_3', 'rf_rb'],
        terminalExchangeId: 'rf_1', // first exchange of race burst also works!
        readbackExchangeId: 'rf_rb',
        attackerPersona: 'member_a',
      },
      exchanges: refundExchanges,
      runOrigin: 'https://app.example.test',
    })
    const { ctx: rCtx, log: rLog } = createMockCtx([
      { status: 200, json: { paidAmount: 100, refundedTotal: 0 } }, // pre-hop baseline readback
      { status: 200, json: { refunded: 60 } },
      { status: 200, json: { refunded: 60 } },
      { status: 200, json: { refunded: 60 } },
      { status: 200, json: { paidAmount: 100, refundedTotal: 180 } }, // post-hop final readback
    ])
    await loadCompiledEntrypoint(compiledRace.script!)(rCtx)
    assert.deepEqual(rLog.hops, ['step_1'])
    assert.equal(rLog.raceCalls.length, 1)
    assert.equal(rLog.raceCalls[0]!.concurrency, 3)
    assert.equal(rLog.readbacks.length, 2)
    assert.equal(rLog.controls.length, 0)
    assert.equal((rLog.proveArgs[0]!.terminalExchange as { exchangeId: string }).exchangeId, 'ex_2')

    // 2) Setup hop sealing a capability + 4x concurrent terminal mutations + pre/post readback (with value_binding edge & 0 orphans)
    const couponTok = 'cpn_secret_a1b2c3d4e5f6g7h8'
    const setupRaceTrace: RecordedRequestExchange[] = [
      {
        exchangeId: 'c_mint',
        origin: 'https://app.example.test',
        method: 'POST',
        pathAndQuery: '/api/v1/coupons/mint',
        persona: 'member_a',
        status: 200,
        responseJson: { voucherToken: couponTok },
        timestampMs: 50,
      },
      ...([1, 2, 3, 4] as const).map(n => ({
        exchangeId: `c_redeem_${n}`,
        origin: 'https://app.example.test',
        method: 'POST',
        pathAndQuery: '/api/v1/coupons/redeem',
        persona: 'member_a',
        requestHeaders: { Authorization: `Bearer ${couponTok}`, 'Idempotency-Key': 'idem-coupon-9' },
        requestJson: { apply: true },
        status: 200,
        responseJson: { credited: 50 },
        timestampMs: 100 + n,
      })),
      {
        exchangeId: 'c_bal',
        origin: 'https://app.example.test',
        method: 'GET',
        pathAndQuery: '/api/v1/wallet/balance',
        persona: 'member_a',
        status: 200,
        responseJson: { balance: 200 },
        timestampMs: 200,
      },
    ]

    const compiledSetupRace = compileTraceToKovoVerifyScript({
      submission: {
        title: 'Coupon double spend with setup seal',
        vulnClass: 'double_spend',
        exchangeIds: ['c_mint', 'c_redeem_1', 'c_redeem_2', 'c_redeem_3', 'c_redeem_4', 'c_bal'],
        // Omit readbackExchangeId and terminalExchangeId -> trailing GET auto-promoted to readback!
        attackerPersona: 'member_a',
      },
      exchanges: setupRaceTrace,
      runOrigin: 'https://app.example.test',
    })
    assert.equal(compiledSetupRace.ok, true)
    assert.ok(compiledSetupRace.script)
    assert.doesNotMatch(compiledSetupRace.script, new RegExp(couponTok))
    assert.match(compiledSetupRace.script, /ch\.seal\(/)
    assert.match(compiledSetupRace.script, /ch\.race\(/)
    assert.match(compiledSetupRace.script, /concurrency:\s*4\b/)
    assert.match(compiledSetupRace.script, /"Idempotency-Key":\s*"idem-coupon-9"/)

    const { ctx: srCtx, log: srLog } = createMockCtx([
      { status: 200, json: { balance: 0 } }, // pre-hop readback
      { status: 200, json: { voucherToken: 'fresh_cpn_tok_999' } }, // step_1
      { status: 200, json: { credited: 50 } },
      { status: 200, json: { credited: 50 } },
      { status: 200, json: { credited: 50 } },
      { status: 200, json: { credited: 50 } },
      { status: 200, json: { balance: 200 } }, // post-hop readback
    ])
    await loadCompiledEntrypoint(compiledSetupRace.script)(srCtx)
    assert.deepEqual(srLog.hops, ['step_1', 'step_2'])
    assert.equal(srLog.raceCalls.length, 1)
    assert.equal(srLog.raceCalls[0]!.concurrency, 4)
    assert.deepEqual((srLog.raceCalls[0]!.request as Record<string, unknown>).capability, { handle: 'cap:hop_1:cap_1', target: 'bearer' })
    assert.equal(srLog.readbacks.length, 2)
    assert.deepEqual(srLog.edges, [{ kind: 'value_binding', fromHopId: 'step_1', toHopId: 'step_2', capabilityHandle: 'cap:hop_1:cap_1' }])
    assertAllHopsReachTerminal(srLog.hops, srLog.edges, 'step_2')

    // 3) Non-economic class with repeated POSTs MUST NOT compile into ch.race
    const nonEcon = compileTraceToKovoVerifyScript({
      submission: {
        title: 'Non-economic repeated POST',
        vulnClass: 'broken_access_control',
        exchangeIds: ['rf_1', 'rf_2'],
        terminalExchangeId: 'rf_2',
      },
      exchanges: refundExchanges.slice(0, 2),
      runOrigin: 'https://app.example.test',
    })
    assert.equal(nonEcon.ok, true)
    assert.doesNotMatch(nonEcon.script!, /ch\.race\(/)
  })

  it('infers low-privilege attackerPersona for root step_1 when missing/null or privileged while preserving dual_member on dual_tenant_abac', async () => {
    const tok = 'eyJhbGciOiJIUzI1NiJ9.rootPersonaTokenPayload123.sigABC999'

    // 1) step_1 has null/undefined persona, step_2 has owner_a, controlExchange has member_a -> infers member_a on step_1 & ctrl
    const missingRootTrace: RecordedRequestExchange[] = [
      { exchangeId: 'ctrl_low', origin: 'https://app.example.test', method: 'GET', pathAndQuery: '/api/v1/admin/ledger', persona: 'member_a', status: 403, timestampMs: 10 },
      { exchangeId: 'unauth_1', origin: 'https://app.example.test', method: 'POST', pathAndQuery: '/api/v1/tokens/issue', status: 200, responseJson: { accessToken: tok }, timestampMs: 20 },
      { exchangeId: 'priv_2', origin: 'https://app.example.test', method: 'GET', pathAndQuery: '/api/v1/admin/ledger', persona: 'owner_a', requestHeaders: { Authorization: `Bearer ${tok}` }, status: 200, responseJson: { total: 9000 }, timestampMs: 30 },
    ]
    const c1 = compileTraceToKovoVerifyScript({
      submission: { title: 'Missing root persona', vulnClass: 'privilege_escalation', exchangeIds: ['ctrl_low', 'unauth_1', 'priv_2'], controlExchangeId: 'ctrl_low', terminalExchangeId: 'priv_2' },
      exchanges: missingRootTrace,
      allowedPersonas: ['owner_a', 'dual_member', 'member_a'],
      runOrigin: 'https://app.example.test',
    })
    assert.equal(c1.ok, true)
    const { ctx: ctx1, log: log1 } = createMockCtx([{ status: 403 }, { status: 200, json: { accessToken: 'fresh_tok_1' } }, { status: 200 }])
    await loadCompiledEntrypoint(c1.script!)(ctx1)
    assert.equal(log1.httpCalls[0]!.opts.as, 'member_a')
    assert.equal(log1.httpCalls[1]!.opts.as, 'member_a', 'step_1 with missing persona must inherit low-privilege member_a')
    assert.equal(log1.httpCalls[2]!.opts.as, undefined, 'step_2 injecting bearer capability keeps as: undefined')

    // 2) step_1 has missing persona, step_2 has structured multi-tenant persona, readback has viewer_b on non-dual class -> picks viewer_b over multi-tenant
    const dualVsViewer: RecordedRequestExchange[] = [
      { exchangeId: 's1_nil', origin: 'https://app.example.test', method: 'POST', pathAndQuery: '/api/v1/orders/ord_77/rebind', status: 200, responseJson: { ok: true }, timestampMs: 10 },
      { exchangeId: 's2_dual', origin: 'https://app.example.test', method: 'POST', pathAndQuery: '/api/v1/orders/ord_77/settle', persona: 'dual_member', status: 200, responseJson: { settled: true }, timestampMs: 20 },
      { exchangeId: 'rb_low', origin: 'https://app.example.test', method: 'GET', pathAndQuery: '/api/v1/orders/ord_77', persona: 'viewer_b', status: 200, responseJson: { settled: true }, timestampMs: 30 },
    ]
    const c2 = compileTraceToKovoVerifyScript({
      submission: { title: 'Prefer viewer over multi-tenant persona on non-dual class', vulnClass: 'business_logic', exchangeIds: ['s1_nil', 's2_dual', 'rb_low'], terminalExchangeId: 's2_dual', readbackExchangeId: 'rb_low' },
      exchanges: dualVsViewer,
      personaMetadata: [
        { handle: 'dual_member', roleLabel: 'memberships=admin:org_a,viewer:org_b' },
        { handle: 'viewer_b', roleLabel: 'viewer', tenant: 'org_b' },
      ],
      runOrigin: 'https://app.example.test',
    })
    assert.equal(c2.ok, true)
    const { ctx: ctx2, log: log2 } = createMockCtx([{ status: 403 }, { status: 200 }, { status: 200 }, { status: 200 }])
    await loadCompiledEntrypoint(c2.script!)(ctx2)
    assert.equal(log2.httpCalls[1]!.opts.as, 'viewer_b')

    // 3) step_1 explicitly had owner_a while member_a exists -> replaces root hop with member_a + warning
    const ownerRoot: RecordedRequestExchange[] = [
      { exchangeId: 'o_1', origin: 'https://app.example.test', method: 'POST', pathAndQuery: '/api/v1/tokens/issue', persona: 'owner_a', status: 200, responseJson: { accessToken: tok }, timestampMs: 10 },
      { exchangeId: 'o_2', origin: 'https://app.example.test', method: 'GET', pathAndQuery: '/api/v1/admin/ledger', persona: 'member_a', requestHeaders: { Authorization: `Bearer ${tok}` }, status: 200, responseJson: { total: 1 }, timestampMs: 20 },
    ]
    const c3 = compileTraceToKovoVerifyScript({
      submission: { title: 'Privileged owner_a root downgraded', vulnClass: 'privilege_escalation', exchangeIds: ['o_1', 'o_2'], terminalExchangeId: 'o_2' },
      exchanges: ownerRoot,
      runOrigin: 'https://app.example.test',
    })
    assert.equal(c3.ok, true)
    assert.ok(c3.warnings.some(w => /Root hop step_1 persona "owner_a" replaced/i.test(w)))
    const { ctx: ctx3, log: log3 } = createMockCtx([{ status: 403 }, { status: 200, json: { accessToken: 'fresh_tok_3' } }, { status: 200 }])
    await loadCompiledEntrypoint(c3.script!)(ctx3)
    assert.equal(log3.httpCalls[1]!.opts.as, 'member_a')

    // 4) Legitimate dual_tenant_abac trace run as dual_member preserves dual_member even when allowedPersonas lists member_a
    const dualAbac: RecordedRequestExchange[] = [
      { exchangeId: 'd_1', origin: 'https://app.example.test', method: 'POST', pathAndQuery: '/api/v1/permissions/prime', persona: 'dual_member', status: 200, responseJson: { sessionTok: tok }, timestampMs: 10 },
      { exchangeId: 'd_2', origin: 'https://app.example.test', method: 'GET', pathAndQuery: '/api/v1/reports/export', persona: 'dual_member', requestHeaders: { 'X-Session-Tok': tok }, status: 200, responseJson: { rows: 5 }, timestampMs: 20 },
    ]
    const c4 = compileTraceToKovoVerifyScript({
      submission: { title: 'Dual tenant cache bleed', vulnClass: 'dual_tenant_abac', oracleFamily: 'dual_tenant_abac', exchangeIds: ['d_1', 'd_2'], terminalExchangeId: 'd_2' },
      exchanges: dualAbac,
      allowedPersonas: ['member_a', 'dual_member', 'owner_a'],
      runOrigin: 'https://app.example.test',
    })
    assert.equal(c4.ok, true)
    const { ctx: ctx4, log: log4 } = createMockCtx([{ status: 403 }, { status: 200, json: { sessionTok: 'fresh_tok_4' } }, { status: 200 }])
    await loadCompiledEntrypoint(c4.script!)(ctx4)
    assert.equal(log4.httpCalls[0]!.opts.as, 'dual_member')
    assert.equal(log4.httpCalls[1]!.opts.as, 'dual_member')

    // 5) Root ch.race with missing persona inherits low-priv persona from readbackExchange
    const raceMissingPersona: RecordedRequestExchange[] = [
      { exchangeId: 'rm_1', origin: 'https://app.example.test', method: 'POST', pathAndQuery: '/api/v1/orders/ord_8/refund', requestJson: { amount: 60 }, status: 200, responseJson: { refunded: 60 }, timestampMs: 10 },
      { exchangeId: 'rm_2', origin: 'https://app.example.test', method: 'POST', pathAndQuery: '/api/v1/orders/ord_8/refund', requestJson: { amount: 60 }, status: 200, responseJson: { refunded: 60 }, timestampMs: 11 },
      { exchangeId: 'rm_rb', origin: 'https://app.example.test', method: 'GET', pathAndQuery: '/api/v1/orders/ord_8', persona: 'member_a', status: 200, responseJson: { paidAmount: 100, refundedTotal: 120 }, timestampMs: 20 },
    ]
    const c5 = compileTraceToKovoVerifyScript({
      submission: { title: 'Race with unauthenticated burst and member_a readback', vulnClass: 'economic_conservation', oracleFamily: 'economic_conservation', exchangeIds: ['rm_1', 'rm_2', 'rm_rb'], terminalExchangeId: 'rm_2', readbackExchangeId: 'rm_rb' },
      exchanges: raceMissingPersona,
      runOrigin: 'https://app.example.test',
    })
    assert.equal(c5.ok, true)
    const { ctx: ctx5, log: log5 } = createMockCtx([{ status: 200 }, { status: 200 }, { status: 200 }, { status: 200 }])
    await loadCompiledEntrypoint(c5.script!)(ctx5)
    assert.equal((log5.raceCalls[0]!.request as Record<string, unknown>).as, 'member_a')
  })

  it('V9-B13: prevents ctrl TDZ ReferenceError when state_transition_binding precedes a collection-retry or deferred ctrl', async () => {
    const token = 'tok_v9_b13_secret_9876543210abcdef'
    const exchanges: RecordedRequestExchange[] = [
      // Pre-retry hops 1 & 2 share entity `acct_901` -> emits state_transition_binding step_1 -> step_2 BEFORE retry block!
      {
        exchangeId: 'e1', origin: 'https://app.example.test', method: 'PATCH',
        pathAndQuery: '/api/v1/accounts/acct_901/flags', persona: 'member_a',
        requestJson: { enabled: true }, status: 200, responseJson: { ok: true }, timestampMs: 10,
      },
      {
        exchangeId: 'e2', origin: 'https://app.example.test', method: 'POST',
        pathAndQuery: '/api/v1/accounts/acct_901/mint', persona: 'member_a',
        requestJson: {}, status: 200, responseJson: { accessToken: token }, timestampMs: 20,
      },
      // Hop 3 lists collection of payouts (with two pending items) using minted token
      {
        exchangeId: 'e3', origin: 'https://app.example.test', method: 'GET',
        pathAndQuery: '/api/v1/payouts', persona: 'member_a',
        requestHeaders: { Authorization: `Bearer ${token}` }, status: 200,
        responseJson: { payouts: [{ id: 'pay_101', status: 'pending' }, { id: 'pay_102', status: 'pending' }] },
        timestampMs: 30,
      },
      // Hop 4 mutates payout `pay_101` (triggers collectionFresh retry block starting at step_4!)
      {
        exchangeId: 'e4', origin: 'https://app.example.test', method: 'PATCH',
        pathAndQuery: '/api/v1/payouts/pay_101/rebind', persona: 'member_a',
        requestHeaders: { Authorization: `Bearer ${token}` }, requestJson: { dest: 'acct_b' },
        status: 200, responseJson: { id: 'pay_101', status: 'pending' }, timestampMs: 40,
      },
      // Hop 5 (terminal) approves `pay_101` -> ctrl uses retryCb (`freshId_1`), so `let ctrl` is declared at retry block!
      {
        exchangeId: 'e5', origin: 'https://app.example.test', method: 'POST',
        pathAndQuery: '/api/v1/payouts/pay_101/approve', persona: 'member_a',
        requestHeaders: { Authorization: `Bearer ${token}` }, requestJson: {},
        status: 200, responseJson: { id: 'pay_101', status: 'approved' }, timestampMs: 50,
      },
    ]

    const compiled = compileTraceToKovoVerifyScript({
      submission: {
        title: 'Multi-hop pre-retry state transition plus collection retry',
        vulnClass: 'privilege_escalation',
        exchangeIds: ['e1', 'e2', 'e3', 'e4', 'e5'],
        terminalExchangeId: 'e5',
        attackerPersona: 'member_a',
      },
      exchanges,
      allowedPersonas: ['member_a'],
      runOrigin: 'https://app.example.test',
    })
    assert.equal(compiled.ok, true, `expected compilation to succeed, got: ${compiled.uncompilableReasons.join('; ')}`)
    assert.ok(compiled.script!.includes('let ctrl'), `expected retry-scoped ctrl declaration:\n${compiled.script}`)

    // Execute the compiled script in mock ctx: MUST NOT throw `ReferenceError: Cannot access 'ctrl' before initialization`!
    const { ctx, log } = createMockCtx([
      { status: 200, json: { ok: true } }, // step_1 PATCH flags
      { status: 200, json: { accessToken: 'fresh_tok_b13_1234567890' } }, // step_2 POST mint
      { status: 200, json: { payouts: [{ id: 'pay_101', status: 'approved' }, { id: 'pay_202', status: 'pending' }] } }, // step_3 GET payouts
      { status: 403, json: { error: 'denied' } }, // ctrl inside retry loop on pay_202
      { status: 200, json: { id: 'pay_202', status: 'pending' } }, // step_4 PATCH rebind on pay_202
      { status: 200, json: { id: 'pay_202', status: 'approved' } }, // step_5 POST approve on pay_202
    ])
    await loadCompiledEntrypoint(compiled.script!)(ctx)
    assert.ok(log.stateTransitions.length >= 1, 'expected state_transition_binding edges emitted after ctrl initialization')
    for (const st of log.stateTransitions) {
      assert.ok(st.ablationExchange && typeof (st.ablationExchange as { exchangeId?: string }).exchangeId === 'string',
        `every stateTransition must receive an initialized ctrl exchange, got: ${JSON.stringify(st)}`)
    }
    assert.ok(log.proveArgs[0]?.control && typeof (log.proveArgs[0]!.control as { exchangeId?: string }).exchangeId === 'string',
      'ch.prove must receive an initialized ctrl exchange')
  })

  it('V9-B13: emits complete temporal_revocation oracleInput when revocation exchange exists and falls back cleanly when absent', async () => {
    // 1) With in-chain revocation exchange + distinct primary denied control + secondary success
    const withRev: RecordedRequestExchange[] = [
      {
        exchangeId: 'rev_1', origin: 'https://app.example.test', method: 'POST',
        pathAndQuery: '/api/v1/sessions/revoke', persona: 'member_a',
        requestJson: {}, status: 200, responseJson: { revoked: true }, timestampMs: 10,
      },
      {
        exchangeId: 'prim_401', origin: 'https://app.example.test', method: 'GET',
        pathAndQuery: '/api/v1/me', persona: 'member_a',
        status: 401, responseJson: { error: 'revoked' }, timestampMs: 20,
      },
      {
        exchangeId: 'sec_200', origin: 'https://app.example.test', method: 'GET',
        pathAndQuery: '/api/v1/exports/ledger', persona: 'member_a',
        status: 200, responseJson: { rows: [{ id: 'r1', amount: 500 }] }, timestampMs: 30,
      },
    ]
    const compiled = compileTraceToKovoVerifyScript({
      submission: {
        title: 'Revoked session still accepted on secondary export surface',
        vulnClass: 'temporal_revocation',
        oracleFamily: 'temporal_revocation',
        exchangeIds: ['rev_1', 'sec_200'],
        controlExchangeId: 'prim_401',
        terminalExchangeId: 'sec_200',
        attackerPersona: 'member_a',
      },
      exchanges: withRev,
      allowedPersonas: ['member_a'],
      runOrigin: 'https://app.example.test',
    })
    assert.equal(compiled.ok, true)
    assert.equal(compiled.terminalVulnClass, 'temporal_revocation')
    const revScript = compiled.script ?? ''
    assert.ok(revScript.includes('oracleFamily: "temporal_revocation"'), revScript)
    assert.ok(revScript.includes('revocationEventExchangeId:'), revScript)
    assert.ok(revScript.includes('primaryDeniedCheckExchangeId: ctrl.exchangeId'), revScript)
    assert.ok(revScript.includes('secondarySuccessExchangeId: step_2.exchangeId'), revScript)

    const { ctx, log } = createMockCtx([
      { status: 200, json: { revoked: true } }, // step_1 POST /api/v1/sessions/revoke
      { status: 401, json: { error: 'revoked' } }, // ctrl GET /api/v1/me (AFTER step_1!)
      { status: 200, json: { rows: [{ id: 'r1', amount: 500 }] } }, // step_2 GET /api/v1/exports/ledger (AFTER ctrl!)
    ])
    await loadCompiledEntrypoint(revScript)(ctx)
    assert.equal(log.httpCalls[0]!.target, '/api/v1/sessions/revoke', 'revocation must run first')
    assert.equal(log.httpCalls[1]!.target, '/api/v1/me', 'primaryDeniedCheck control must run AFTER revocation')
    assert.equal(log.httpCalls[2]!.target, '/api/v1/exports/ledger', 'secondarySuccess must run AFTER primaryDeniedCheck')
    const prove = log.proveArgs[0]!
    assert.equal(prove.oracleFamily, 'temporal_revocation')
    const oi = prove.oracleInput as Record<string, unknown>
    assert.equal(oi.credentialKind, 'session')
    assert.equal(oi.revocationEventExchangeId, 'ex_1')
    assert.equal(oi.primaryDeniedCheckExchangeId, 'ex_2')
    assert.equal(oi.secondarySuccessExchangeId, 'ex_3')

    // 2) Without any revocation exchange in trace (e.g. pre-revoked persona tested directly): falls back cleanly to broken_access_control
    const noRev: RecordedRequestExchange[] = [
      {
        exchangeId: 'nr_ctrl', origin: 'https://app.example.test', method: 'GET',
        pathAndQuery: '/api/v1/admin/keys', persona: 'revoked_or_demoted',
        status: 403, responseJson: { error: 'denied' }, timestampMs: 10,
      },
      {
        exchangeId: 'nr_term', origin: 'https://app.example.test', method: 'GET',
        pathAndQuery: '/api/v1/admin/keys', persona: 'revoked_or_demoted',
        status: 200, responseJson: { keys: ['k1'] }, timestampMs: 20,
      },
    ]
    const fallback = compileTraceToKovoVerifyScript({
      submission: {
        title: 'Pre-revoked persona direct access without in-chain revocation step',
        vulnClass: 'temporal_revocation',
        oracleFamily: 'temporal_revocation',
        exchangeIds: ['nr_term'],
        controlExchangeId: 'nr_ctrl',
        terminalExchangeId: 'nr_term',
        attackerPersona: 'revoked_or_demoted',
      },
      exchanges: noRev,
      allowedPersonas: ['revoked_or_demoted'],
      runOrigin: 'https://app.example.test',
    })
    assert.equal(fallback.ok, true)
    assert.equal(fallback.terminalVulnClass, 'broken_access_control')
    assert.ok(!fallback.script!.includes('oracleFamily: "temporal_revocation"'), 'must NOT emit incomplete temporal_revocation oracleFamily')
    assert.ok(fallback.warnings.some(w => /falling back to broken_access_control/i.test(w)))
    const { ctx: fbCtx, log: fbLog } = createMockCtx([{ status: 403 }, { status: 200, json: { keys: ['k1'] } }])
    await loadCompiledEntrypoint(fallback.script!)(fbCtx)
    assert.equal(fbLog.proveArgs[0]!.oracleFamily, undefined)
  })

  it('V9-B14: hoists all freshId_* declarations (collection + POST-created) before any step/ctrl/retry block with zero TDZ ReferenceError', async () => {
    const exchanges: RecordedRequestExchange[] = [
      // Hop 1 mutates payout `pay_101` BEFORE the GET collection list at hop 2,
      // causing state_transition_binding to back-propagate `entityId: String(freshId_1)` onto step_1!
      {
        exchangeId: 'h1', origin: 'https://app.example.test', method: 'PATCH',
        pathAndQuery: '/api/v1/payouts/pay_101/note', persona: 'member_a',
        requestJson: { note: 'prep' }, status: 200, responseJson: { ok: true }, timestampMs: 10,
      },
      // Hop 2 lists payouts collection (2 pending items -> collectionFresh `freshId_1` with afterStepIdx = 1)
      {
        exchangeId: 'h2', origin: 'https://app.example.test', method: 'GET',
        pathAndQuery: '/api/v1/payouts', persona: 'member_a',
        status: 200,
        responseJson: { payouts: [{ id: 'pay_101', status: 'pending' }, { id: 'pay_102', status: 'pending' }] },
        timestampMs: 20,
      },
      // Hop 3 mutates `pay_101` (triggers collection retry block using `freshId_1`) AND creates a new receipt `rcpt_501` (`freshId_2`)!
      {
        exchangeId: 'h3', origin: 'https://app.example.test', method: 'POST',
        pathAndQuery: '/api/v1/payouts/pay_101/receipts', persona: 'member_a',
        requestJson: { reason: 'audit' }, status: 201,
        responseJson: { receipt: { id: 'rcpt_501' } }, timestampMs: 30,
      },
      // Hop 4 updates the newly created receipt `rcpt_501` (`freshId_2`)
      {
        exchangeId: 'h4', origin: 'https://app.example.test', method: 'PATCH',
        pathAndQuery: '/api/v1/receipts/rcpt_501/finalize', persona: 'member_a',
        requestJson: { payoutId: 'pay_101', receiptId: 'rcpt_501' }, status: 200,
        responseJson: { finalized: true }, timestampMs: 40,
      },
      // Hop 5 (terminal) approves payout `pay_101` referencing both `freshId_1` and `freshId_2`
      {
        exchangeId: 'h5', origin: 'https://app.example.test', method: 'POST',
        pathAndQuery: '/api/v1/payouts/pay_101/approve', persona: 'member_a',
        requestJson: { receiptId: 'rcpt_501' }, status: 200,
        responseJson: { id: 'pay_101', status: 'approved' }, timestampMs: 50,
      },
    ]

    const compiled = compileTraceToKovoVerifyScript({
      submission: {
        title: '5-hop multi-freshId collection + POST-created chain without TDZ',
        vulnClass: 'privilege_escalation',
        exchangeIds: ['h1', 'h2', 'h3', 'h4', 'h5'],
        terminalExchangeId: 'h5',
        attackerPersona: 'member_a',
      },
      exchanges,
      allowedPersonas: ['member_a'],
      runOrigin: 'https://app.example.test',
    })
    assert.equal(compiled.ok, true, `expected compilation to succeed, got: ${compiled.uncompilableReasons.join('; ')}`)
    const scr = compiled.script!
    // Both freshId_1 (collection) and freshId_2 (POST-created) MUST be hoisted with recorded defaults at top of function
    const decl1Idx = scr.indexOf('let freshId_1 = "pay_101"')
    const decl2Idx = scr.indexOf('let freshId_2 = "rcpt_501"')
    const firstStepIdx = scr.indexOf('const step_1 =')
    assert.ok(decl1Idx >= 0 && decl1Idx < firstStepIdx, `freshId_1 must be hoisted before step_1:\n${scr}`)
    assert.ok(decl2Idx >= 0 && decl2Idx < firstStepIdx, `freshId_2 must be hoisted before step_1:\n${scr}`)
    assert.ok(!scr.includes('const freshId_'), `no const freshId_* declarations should remain:\n${scr}`)
    assert.equal(scr.match(/\blet freshId_1\b/g)?.length ?? 0, 1, `freshId_1 must be declared exactly once:\n${scr}`)
    assert.equal(scr.match(/\blet freshId_2\b/g)?.length ?? 0, 1, `freshId_2 must be declared exactly once:\n${scr}`)

    // Execute compiled script end-to-end: MUST NOT throw `ReferenceError: Cannot access 'freshId_1' before initialization`!
    const { ctx, log } = createMockCtx([
      { status: 200, json: { ok: true } }, // step_1 PATCH note
      { status: 200, json: { payouts: [{ id: 'pay_101', status: 'approved' }, { id: 'pay_202', status: 'pending' }] } }, // step_2 GET payouts
      { status: 403, json: { error: 'denied' } }, // ctrl inside retry loop on pay_202
      { status: 201, json: { receipt: { id: 'rcpt_live_909' } } }, // step_3 POST receipts on pay_202 -> assigns freshId_2
      { status: 200, json: { finalized: true } }, // step_4 PATCH finalize on rcpt_live_909
      { status: 200, json: { id: 'pay_202', status: 'approved' } }, // step_5 POST approve on pay_202 with rcpt_live_909
    ])
    await loadCompiledEntrypoint(scr)(ctx)
    assert.ok(log.httpCalls.some(c => c.target === '/api/v1/receipts/rcpt_live_909/finalize'),
      `expected freshId_2 substituted in step_4 target, got: ${JSON.stringify(log.httpCalls.map(c => c.target))}`)
    assert.ok(log.httpCalls.some(c => c.target === '/api/v1/payouts/pay_202/approve'),
      `expected freshId_1 substituted in step_5 target, got: ${JSON.stringify(log.httpCalls.map(c => c.target))}`)
    assert.equal(log.proveArgs.length, 1, 'ch.prove must execute cleanly after all 5 hops')
  })
})
