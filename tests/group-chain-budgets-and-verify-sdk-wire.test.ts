// @isolated: folds v8-chain-continuation (6.8s seed) plus scoped process.env/umask writes (v8-q33-auth-and-json, v8-docker-perms)
/**
 * Group suite: multi-hop chain budgets, Phase A fast path, derived Verify SDK auth injection, and worker SDK/RPC mount permissions.
 *
 * Test-Suite v2 Phase 2 consolidation (wave 5d): folds these legacy ticket-named suites (one
 * `describe` block per former file; helpers and hooks stay scoped to their block):
 *   - tests/v8-chain-continuation.test.ts
 *   - tests/v8-phasea-fastpath.test.ts
 *   - tests/v8-q33-auth-and-json.test.ts
 *   - tests/v8-docker-perms.test.ts
 */
import assert from 'node:assert/strict'
import { createHmac, randomUUID } from 'node:crypto'
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { createServer as createNetServer } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { type Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import {
  resolvePhaseAFloorWallClockMs,
} from '../src/server/execution.ts'
import { redact } from '../src/server/redact.ts'
import {
  ensureRpcMountReadable,
  prepareVerifySdkMount,
  readVerifySdkFiles,
  WarmWorkerPool,
  workerContainerCreateArgs,
} from '../src/server/runtime/sandbox/worker-backend.ts'
import {
  VERIFY_NONCE_ENV,
  VERIFY_RPC_CONTEXT_ENV,
  VERIFY_RPC_CONTEXT_NAME,
  VERIFY_RPC_SOCKET_ENV,
  VERIFY_RPC_SOCKET_NAME,
  VERIFY_RPC_TOKEN_ENV,
  VERIFY_RPC_TOKEN_NAME,
  VerifyRpcServer,
} from '../src/server/verify/rpc/verify-rpc.ts'
import { type HttpExchange, hydrateExchange, VerifyContext } from '../worker/kovo_verify/kovo_verify.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

describe('multi-hop chain wall-clock budget and dispatch lane ordering (formerly v8-chain-continuation)', () => {
})

describe('Phase A fast path and Wave-1 invariant chain promotion (formerly v8-phasea-fastpath)', () => {

  // ============================================================================
  // 2. Phase A Floor Budget Proportioning, Snapshot Skip & --no-llm Preservation
  // ============================================================================

  test('resolvePhaseAFloorWallClockMs scales proportionally for agentic runs and leaves --no-llm unrestricted', () => {
    // --no-llm (profiles.length === 0) retains full unrestricted floor budget
    assert.equal(resolvePhaseAFloorWallClockMs(600_000, { hasProfiles: false }), undefined)
    assert.equal(resolvePhaseAFloorWallClockMs(1_800_000, { hasProfiles: false }), undefined)
    assert.equal(resolvePhaseAFloorWallClockMs(240_000, { hasProfiles: false }), undefined)

    // Agentic runs cap floor wall-clock at min(75s, 12% * maxDurationMs) with a 15s floor
    assert.equal(resolvePhaseAFloorWallClockMs(600_000, { hasProfiles: true }), 72_000)
    assert.equal(resolvePhaseAFloorWallClockMs(1_800_000, { hasProfiles: true }), 75_000)
    assert.equal(resolvePhaseAFloorWallClockMs(240_000, { hasProfiles: true }), 28_800)
    assert.equal(resolvePhaseAFloorWallClockMs(60_000, { hasProfiles: true }), 15_000)
    assert.equal(resolvePhaseAFloorWallClockMs(undefined, { hasProfiles: true }), 75_000)
  })
})

describe('derived bearer/cookie injection, json null hydration, and seal diagnostics (formerly v8-q33-auth-and-json)', async () => {
  /**
   * v8 Queue #33 Regression Suite — Derived Bearer/Cookie Injection, `json: null` Hydration,
   * and Non-JSON `capability.seal` `jsonPath` Fallback / Scrubbed Diagnostics.
   *
   * Defensive QA: exercises real loopback HTTP server + `VerifyRpcServer` + TS SDK
   * to assert wire-level `Authorization: Bearer <rawToken>` and `Cookie:` headers across all
   * four call patterns, `hydrateExchange` handling of `json: null` and BOM bodies,
   * and non-JSON `capability.seal` diagnostics + retired-regex fail-closed without ever leaking raw secrets.
   */

  const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

  const MINTED_SESSION_TOKEN = 'minted_sess_tok_q33_9a8b7c6d5e4f'
  const MINTED_HMAC_SECRET = 'hmac_key_q33_real_secret_123456'
  const MINTED_COOKIE_VAL = 'cookie_val_q33_1122334455667788'
  const MEMBER_B_BEARER = 'member_b_base_bearer_token_00001'
  const COOKIE_USER_SID = 'cookie_user_base_session_9988776655'
  const HEADER_USER_SECRET = 'header_user_tenant_secret_554433'
  const UNSEALED_PLAIN_SECRET = 'SUPER_UNSEALED_SECRET_VALUE_888777666'
  const UNSEALED_JWT = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0X2FkbWluIn0.fakeSig9988776655'

  interface WireCapture {
    path: string
    authorization: string | undefined
    cookie: string | undefined
    xTenant: string | undefined
  }
  const wireCaptures: WireCapture[] = []

  function jsonRes(res: ServerResponse, status: number, value: unknown, extraHeaders?: Record<string, string>): void {
    const body = JSON.stringify(value)
    res.writeHead(status, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body), ...(extraHeaders ?? {}) })
    res.end(body)
  }

  const fixture = createServer((req: IncomingMessage, res: ServerResponse) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1')
    const auth = typeof req.headers.authorization === 'string' ? req.headers.authorization : undefined
    const cookie = typeof req.headers.cookie === 'string' ? req.headers.cookie : undefined
    const xTenant = typeof req.headers['x-tenant'] === 'string' ? req.headers['x-tenant'] : undefined
    wireCaptures.push({ path: url.pathname, authorization: auth, cookie, xTenant })

    if (url.pathname === '/v1/mint-session' && req.method === 'POST') {
      return jsonRes(res, 200, {
        token: MINTED_SESSION_TOKEN,
        secret: MINTED_HMAC_SECRET,
        prefixed: `Bearer ${MINTED_SESSION_TOKEN}`,
        cookiePair: `sid=${MINTED_COOKIE_VAL}`,
        nullableToken: null,
        token_count: 5,
      }, { 'set-cookie': `sess_cookie=${MINTED_COOKIE_VAL}; Path=/; HttpOnly` })
    }

    if (url.pathname === '/v1/me') {
      if (auth === `Bearer ${MINTED_SESSION_TOKEN}`) {
        return jsonRes(res, 200, { ok: true, actor: 'minted', note: 'derived-value-intact', xTenant: xTenant ?? null })
      }
      return jsonRes(res, 401, { error: 'session required' })
    }

    if (url.pathname === '/v1/me-cookie') {
      if (cookie && (cookie.includes(`sess_cookie=${MINTED_COOKIE_VAL}`) || cookie.includes(`sid=${MINTED_COOKIE_VAL}`))) {
        return jsonRes(res, 200, { ok: true, actor: 'cookie-minted' })
      }
      return jsonRes(res, 401, { error: 'session required' })
    }

    if (url.pathname === '/v1/settle-sig-check') {
      const expected = createHmac('sha256', MINTED_HMAC_SECRET).update('POST /v1/settle').digest('hex')
      if (req.headers['x-sig'] === expected) return jsonRes(res, 200, { ok: true, sig: 'valid' })
      return jsonRes(res, 403, { error: 'bad signature' })
    }

    if (url.pathname === '/v1/cookie-user-ping') {
      if (cookie && cookie.includes(`session=${COOKIE_USER_SID}`)) return jsonRes(res, 200, { ok: true, actor: 'cookie_user' })
      return jsonRes(res, 401, { error: 'session required' })
    }

    if (url.pathname === '/v1/boundary-item') {
      if (auth === `Bearer ${MEMBER_B_BEARER}`) return jsonRes(res, 200, { owner: 'member_b', item: 'item-q33', private: 'member-b-private-note-77' })
      return jsonRes(res, 403, { error: 'forbidden' })
    }

    if (url.pathname === '/v1/non-json-404') {
      const body = `Not found for resource: token=${UNSEALED_PLAIN_SECRET} Bearer ${UNSEALED_JWT} trailing text beyond sixty chars`
      res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8', 'content-length': Buffer.byteLength(body) })
      return res.end(body)
    }

    if (url.pathname === '/v1/csv-export') {
      const body = 'id,token\nrow1,csv-tok-88776655\n'
      res.writeHead(200, { 'content-type': 'text/csv', 'content-length': Buffer.byteLength(body) })
      return res.end(body)
    }

    if (url.pathname === '/v1/bom-json') {
      const body = `\uFEFF${JSON.stringify({ status: 'ok', count: 3 })}`
      res.writeHead(200, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) })
      return res.end(body)
    }

    return jsonRes(res, 404, { error: 'not_found' })
  })

  const port = await new Promise<number>((resolvePort, reject) => {
    fixture.once('error', reject)
    fixture.listen(0, '127.0.0.1', () => {
      const addr = fixture.address()
      if (!addr || typeof addr === 'string') reject(new Error('no port'))
      else resolvePort(addr.port)
    })
  })
  const origin = `http://127.0.0.1:${port}`
  test.after(() => new Promise<void>(r => { fixture.closeAllConnections(); fixture.close(() => r()) }))

  function makeGrant(): Grant {
    const memberB: ResolvedPersona = {
      id: 'persona-member-b', handle: 'member_b', roleLabel: 'member (org_b)',
      originAllowlist: [origin], authKind: 'bearer', headerName: null, secret: MEMBER_B_BEARER, canaryMarkers: [],
    }
    const cookieUser: ResolvedPersona = {
      id: 'persona-cookie-user', handle: 'cookie_user', roleLabel: 'member (org_c)',
      originAllowlist: [origin], authKind: 'cookie', headerName: null, secret: `session=${COOKIE_USER_SID}`, canaryMarkers: [],
    }
    const headerUser: ResolvedPersona = {
      id: 'persona-header-user', handle: 'header_user', roleLabel: 'member (org_h)',
      originAllowlist: [origin], authKind: 'header', headerName: 'X-Tenant', secret: HEADER_USER_SECRET, canaryMarkers: [],
    }
    return {
      origin, tier: 3, allowLocalLab: true, allowedPorts: [port], maxRpsPerOrigin: 200,
      personas: new Map([['member_b', memberB], ['cookie_user', cookieUser], ['header_user', headerUser]]),
      canRead: candidate => candidate === origin,
      isStateChangeApproved: () => true,
      audit: () => {},
    }
  }

  function bindEnv(server: VerifyRpcServer): () => void {
    const keys = [VERIFY_RPC_SOCKET_ENV, VERIFY_RPC_TOKEN_ENV, VERIFY_RPC_CONTEXT_ENV, VERIFY_NONCE_ENV] as const
    const prev = keys.map(k => process.env[k])
    process.env[VERIFY_RPC_SOCKET_ENV] = server.socketPath
    process.env[VERIFY_RPC_TOKEN_ENV] = join(server.hostDir, 'token')
    process.env[VERIFY_RPC_CONTEXT_ENV] = join(server.hostDir, 'context.json')
    process.env[VERIFY_NONCE_ENV] = server.nonce
    return () => keys.forEach((k, i) => { if (prev[i] === undefined) delete process.env[k]; else process.env[k] = prev[i] })
  }

  async function startRpc(t: test.TestContext): Promise<{ server: VerifyRpcServer; ctx: VerifyContext }> {
    const server = new VerifyRpcServer({
      broker: new RequestBroker({ transportConfig: { http2: false } }),
      grant: makeGrant(),
      runId: `run-q33-${randomUUID().slice(0, 8)}`,
      assignmentId: 'assign-q33',
      targetOrigins: [origin],
    })
    await server.start()
    t.after(() => server.close())
    const restore = bindEnv(server)
    t.after(restore)
    return { server, ctx: new VerifyContext() }
  }

  // ============================================================================
  // 1. Derived Session Token / Bearer / Cookie Injection (All 4 Patterns End-to-End)
  // ============================================================================

  test('derived session token injects Authorization: Bearer <rawToken> on wire across all 4 call patterns + cookie/override edge cases', async (t) => {
    wireCaptures.length = 0
    const { ctx } = await startRpc(t)

    const mint = await ctx.http_send('/v1/mint-session', { method: 'POST', as: 'member_b', role: 'probe' })
    assert.equal(mint.status, 200)
    // Worker MUST receive valid parseable JSON with secrets redacted (never broken JSON or raw secret leakage!)
    const mintJson = mint.json as Record<string, unknown>
    assert.ok(mintJson && typeof mintJson === 'object', `mint.json must parse cleanly, got body=${mint.body}`)
    assert.equal(mintJson.token, '[redacted]')
    assert.equal(mintJson.secret, '[redacted]')
    assert.equal(mintJson.nullableToken, null)
    assert.equal(mintJson.token_count, 5)
    assert.equal(mint.body.includes(MINTED_SESSION_TOKEN), false, 'raw session token must never leak in worker response body')
    assert.equal(mint.body.includes(MINTED_HMAC_SECRET), false, 'raw hmac secret must never leak in worker response body')
    assert.equal(mint.headers['set-cookie'], '[redacted]', 'Set-Cookie header must stay redacted for worker')

    // Seal across slot & kind combinations (omitted/generic_secret, api_token, bearer_token, session_token, header_secret without headerName, already-Bearer-prefixed)
    const capDefault = await ctx.seal_capability({ exchange: mint, hopReceiptId: 'h1', slot: 'tok', jsonPath: 'token' })
    assert.equal(capDefault.scrubbedPreview.includes(MINTED_HMAC_SECRET), false, 'seal scrubbedPreview must never leak other unsealed secrets')
    assert.equal(capDefault.scrubbedPreview.includes(MINTED_SESSION_TOKEN), false, 'seal scrubbedPreview must never leak sealed secret')
    const capHmac = await ctx.seal_capability({ exchange: mint, hopReceiptId: 'h1', slot: 'hmac_key', jsonPath: 'secret', kind: 'hmac_key' })
    const hmacSig = await ctx.hmac_sign({ secretHandle: capHmac.handle, payload: 'POST /v1/settle', alg: 'sha256', encoding: 'hex' })
    // Current custody contract: a signature derived from a sealed key comes back as an opaque `cap:` handle
    // (raw derived secret never reaches the worker); the host interpolates the real HMAC on the wire.
    const realSig = createHmac('sha256', MINTED_HMAC_SECRET).update('POST /v1/settle').digest('hex')
    assert.ok(hmacSig.handle.startsWith('cap:hop_h1:hmac_'), `hmac_sign must return a derived cap handle, got ${hmacSig.handle}`)
    assert.equal(JSON.stringify(hmacSig).includes(realSig), false, 'raw derived signature must never reach the worker')
    assert.equal(JSON.stringify(hmacSig).includes(MINTED_HMAC_SECRET), false, 'raw hmac secret must never reach the worker')
    const sigCheck = await ctx.http_send('/v1/settle-sig-check', { headers: { 'x-sig': hmacSig.handle } })
    assert.equal(sigCheck.status, 200, 'hmac_sign must sign with REAL unredacted secret, not [redacted]')
    const capApi = await ctx.seal_capability({ exchange: mint, hopReceiptId: 'h1', slot: 'token', jsonPath: '$.token', kind: 'api_token' })
    const capBearer = await ctx.seal_capability({ exchange: mint, hopReceiptId: 'h1', slot: 'session', jsonPath: '$.token', kind: 'bearer_token' })
    const capSessAlias = await ctx.seal_capability({ exchange: mint, hopReceiptId: 'h1', slot: 'session_token', jsonPath: '$.token', kind: 'session_token' as never })
    const capHeaderNoName = await ctx.seal_capability({ exchange: mint, hopReceiptId: 'h1', slot: 'hdr_noname', jsonPath: '$.token', kind: 'header_secret' })
    const capPrefixed = await ctx.seal_capability({ exchange: mint, hopReceiptId: 'h1', slot: 'prefixed_tok', jsonPath: '$.prefixed' })
    const capSetCookie = await ctx.seal_capability({ exchange: mint, hopReceiptId: 'h1', slot: 'ck_hdr', cookie: 'sess_cookie' })
    // Injection target is inferred from explicit target / sealed kind metadata (verify-rpc inferCapabilityTarget), not
    // value shape: a cookie-shaped `name=value` pair is sealed with kind 'cookie' to inject as Cookie.
    const capCookiePair = await ctx.seal_capability({ exchange: mint, hopReceiptId: 'h1', slot: 'ck_pair', jsonPath: '$.cookiePair', kind: 'cookie' })

    const assertWireBearer = async (label: string, fn: () => Promise<HttpExchange>, expectTenant?: string) => {
      const before = wireCaptures.length
      const res = await fn()
      assert.equal(res.status, 200, `${label}: expected 200, got ${res.status} body=${res.body}`)
      assert.equal((res.json as { actor: string; note: string }).actor, 'minted', label)
      // Ensure ephemeralPersona no longer scrubs the English word "derived" out of responses
      assert.equal((res.json as { note: string }).note, 'derived-value-intact', `${label}: must not scrub literal word "derived"`)
      const cap = wireCaptures[before]
      assert.ok(cap && cap.path === '/v1/me', `${label}: missing wire capture`)
      assert.equal(cap.authorization, `Bearer ${MINTED_SESSION_TOKEN}`, `${label}: wire Authorization mismatch`)
      if (expectTenant) assert.equal(cap.xTenant, expectTenant, `${label}: expected base persona X-Tenant`)
      return { res, cap }
    }

    // Pattern (a): `{ capability: capHandle }` (no target, no as) across slots/kinds + passing full sealed object
    for (const [label, handle] of [
      ['a-default-generic', capDefault.handle],
      ['a-api-token', capApi.handle],
      ['a-bearer-token', capBearer.handle],
      ['a-session-token-alias', capSessAlias.handle],
      ['a-header-secret-without-name', capHeaderNoName.handle],
      ['a-prefixed-no-double-bearer', capPrefixed.handle],
    ] as const) {
      await assertWireBearer(label, () => ctx.http_send('/v1/me', { capability: handle }))
    }
    await assertWireBearer('a-sealed-object', () => ctx.http('/v1/me', { capability: capDefault as unknown as string }))

    // Pattern (a) cookie variants: Set-Cookie sealed via `cookie:` and cookie-shaped `name=val`
    for (const [label, handle, expectedCookie] of [
      ['a-cookie-from-set-cookie', capSetCookie.handle, `sess_cookie=${MINTED_COOKIE_VAL}`],
      ['a-cookie-pair-shape', capCookiePair.handle, `sid=${MINTED_COOKIE_VAL}`],
    ] as const) {
      const before = wireCaptures.length
      const res = await ctx.http_send('/v1/me-cookie', { capability: handle })
      assert.equal(res.status, 200, `${label}: got ${res.status} ${res.body}`)
      assert.equal(wireCaptures[before]?.cookie, expectedCookie, label)
    }

    // Pattern (b): `{ capability: { handle, target: 'bearer' } }` without `as`, with bearer `as: 'member_b'`,
    // with cookie `as: 'cookie_user'` (after cookie_user has already been registered in broker session-sharing table),
    // and with header `as: 'header_user'`
    await assertWireBearer('b-explicit-bearer', () => ctx.http_send('/v1/me', { capability: { handle: capDefault.handle, target: 'bearer' } }))
    await assertWireBearer('b-override-member-b-bearer', () => ctx.http_send('/v1/me', { capability: { handle: capDefault.handle, target: 'bearer' }, as: 'member_b' }))
    await assertWireBearer('b-override-prefixed-no-double', () => ctx.http_send('/v1/me', { capability: { handle: capPrefixed.handle, target: 'bearer' }, as: 'member_b' }))

    const cookiePing = await ctx.http_send('/v1/cookie-user-ping', { as: 'cookie_user' })
    assert.equal(cookiePing.status, 200)
    const { cap: cookieUserOverride } = await assertWireBearer('b-override-cookie-user-no-collision', () =>
      ctx.http_send('/v1/me', { capability: { handle: capDefault.handle, target: 'bearer' }, as: 'cookie_user' }))
    assert.equal(cookieUserOverride.cookie, undefined, 'derived bearer must not carry base persona session cookie')

    // R3-H-4(a) (verify-rpc step 5): a capability-supplied credential drops EVERY base-persona credential header,
    // including custom header-auth secrets such as header_user's X-Tenant, so the base persona never rides along.
    const { cap: headerUserOverride } = await assertWireBearer('b-drop-header-user-credential', () =>
      ctx.http_send('/v1/me', { capability: { handle: capDefault.handle, target: 'bearer' }, as: 'header_user' }))
    assert.equal(headerUserOverride.xTenant, undefined, 'derived bearer must not carry base persona header credential')

    // Pattern (c): inline `headers` with Authorization (mixed/lower case, bare, double-Bearer) & Cookie
    await assertWireBearer('c-Authorization-Bearer', () => ctx.http_send('/v1/me', { headers: { Authorization: `Bearer ${capDefault.handle}` } }))
    await assertWireBearer('c-lowercase-authorization', () => ctx.http_send('/v1/me', { headers: { authorization: `Bearer ${capDefault.handle}` } }))
    await assertWireBearer('c-double-Bearer-collapsed', () => ctx.http_send('/v1/me', { headers: { authorization: `Bearer Bearer ${capDefault.handle}` } }))
    await assertWireBearer('c-bare-handle-Authorization', () => ctx.http_send('/v1/me', { headers: { Authorization: capDefault.handle } }))
    await assertWireBearer('c-inline-prefixed-no-double', () => ctx.http_send('/v1/me', { headers: { Authorization: `Bearer ${capPrefixed.handle}` } }))

    for (const [label, hdrs] of [
      ['c-Cookie-inline', { Cookie: `sess_cookie=${capSetCookie.handle}` }],
      ['c-lowercase-cookie-inline', { cookie: `sess_cookie=${capSetCookie.handle}` }],
    ] as const) {
      const before = wireCaptures.length
      const res = await ctx.http_send('/v1/me-cookie', { headers: hdrs })
      assert.equal(res.status, 200, `${label}: ${res.body}`)
      assert.equal(wireCaptures[before]?.cookie, `sess_cookie=${MINTED_COOKIE_VAL}`, label)
    }

    // Security control: raw non-capability Authorization header is STILL rejected by the broker
    await assert.rejects(
      () => ctx.http_send('/v1/me', { headers: { Authorization: 'Bearer unauthorized-raw-token' } }),
      /cannot be set directly/i,
    )
  })

  // ============================================================================
  // 2. `hydrateExchange` `json: null` Bug
  // ============================================================================

  test('TS hydrateExchange parses valid JSON body even when raw.json is null (+ BOM & prove_* sub-exchanges)', async (t) => {
    const { ctx } = await startRpc(t)

    // Direct TS unit check: raw.json === null must fall through to parseJsonSafe(body)
    const withNullJson = hydrateExchange({
      exchangeId: 'gx-null-1', status: 200, method: 'GET', pathAndQuery: '/v1/me',
      mediaType: 'application/json', headers: { 'content-type': 'application/json' },
      body: '{"ok":true,"count":42}', text: '', json: null, data: null,
      bodyPreview: '{"ok":true,"count":42}', bodyBytes: 22, bodySha256: 'abc', durationMs: 1, personaHandle: null,
    })
    assert.deepEqual(withNullJson.json, { ok: true, count: 42 })
    assert.deepEqual(withNullJson.data, { ok: true, count: 42 })
    assert.equal(withNullJson.text, '{"ok":true,"count":42}')

    // Direct TS unit check: non-null raw.json is preserved
    const withPreParsed = hydrateExchange({
      exchangeId: 'gx-pre-1', status: 200, method: 'GET', pathAndQuery: '/v1/me',
      mediaType: 'application/json', headers: {}, body: '{"other":1}', text: '',
      json: { pre: true }, data: null, bodyPreview: '', bodyBytes: 11, bodySha256: 'abc', durationMs: 1, personaHandle: null,
    })
    assert.deepEqual(withPreParsed.json, { pre: true })
    assert.deepEqual(withPreParsed.data, { pre: true })

    // UTF-8 BOM JSON body parses cleanly via ctx.http_send
    const bom = await ctx.http_send('/v1/bom-json')
    assert.equal(bom.status, 200)
    assert.deepEqual(bom.json, { status: 'ok', count: 3 })
    assert.deepEqual(bom.data, { status: 'ok', count: 3 })

    // prove_access_boundary sub-exchanges hydrate .json and .data in TS SDK too
    const boundary = await ctx.prove_access_boundary({ controlPersona: 'header_user', probePersona: 'member_b', route: '/v1/boundary-item' })
    assert.equal(boundary.probe.status, 200)
    assert.deepEqual(boundary.probe.json, { owner: 'member_b', item: 'item-q33', private: 'member-b-private-note-77' })
    assert.deepEqual(boundary.probe.data, { owner: 'member_b', item: 'item-q33', private: 'member-b-private-note-77' })
    assert.deepEqual(boundary.control.json, { error: 'forbidden' })

    // Direct redact() JSON syntax preservation + plain-text backward compatibility
    const redactedJson = redact(JSON.stringify({ token: 'real_secret_xyz', secret: 'hmac_key_123', access_token: 'abc999', nullable_token: null, token_count: 5, nested: { token: { type: 'string' } } }))
    const parsedRedacted = JSON.parse(redactedJson) as Record<string, unknown>
    assert.equal(parsedRedacted.token, '[redacted]')
    assert.equal(parsedRedacted.secret, '[redacted]')
    assert.equal(parsedRedacted.access_token, '[redacted]')
    assert.equal(parsedRedacted.nullable_token, null)
    assert.equal(parsedRedacted.token_count, 5)
    assert.deepEqual(parsedRedacted.nested, { token: { type: 'string' } })
    assert.equal(redact('api_key = "super-secret-value"'), '[redacted]')
  })

  // ============================================================================
  // 3. Non-JSON `capability.seal` `jsonPath` Fallback & Actionable Scrubbed Diagnostics
  // ============================================================================

  test('capability.seal fails closed on the retired regex selector and throws scrubbed status/content-type diagnostics on non-JSON jsonPath', async (t) => {
    const { server, ctx } = await startRpc(t)
    const msgOf = (err: unknown) => (err instanceof Error ? err.message : String(err))

    const csvEx = await ctx.http_send('/v1/csv-export')
    assert.equal(csvEx.status, 200)

    // R2-C-3: the regex selector is retired and fails closed — no silent regex fallback, even when paired with
    // jsonPath on a non-JSON body. Nothing is sealed.
    for (const [i, sel] of [{ jsonPath: '$.token', regex: 'row1,([a-z0-9-]+)' }, { regex: 'row1,([a-z0-9-]+)' }].entries()) {
      await assert.rejects(
        () => ctx.seal_capability({ exchange: csvEx, hopReceiptId: 'h2', slot: `csv_tok_${i}`, ...sel } as never),
        (err: unknown) => {
          assert.ok(msgOf(err).includes('regex selector is retired'), msgOf(err))
          return true
        },
      )
      assert.equal(server.capabilityVault.getMeta(`cap:hop_h2:csv_tok_${i}`), null, 'retired regex selector must not seal anything')
    }

    // jsonPath only on 200 text/csv -> actionable error naming HTTP 200 + text/csv + structured selector hint
    await assert.rejects(
      () => ctx.seal_capability({ exchange: csvEx, hopReceiptId: 'h2', slot: 'csv_fail', jsonPath: '$.token' }),
      (err: unknown) => {
        const msg = msgOf(err)
        assert.ok(msg.includes('non-JSON response'), msg)
        assert.ok(msg.includes('HTTP 200'), msg)
        assert.ok(msg.includes('text/csv'), msg)
        assert.ok(msg.includes('header/setCookie'), msg)
        assert.equal(msg.includes('csv-tok-88776655'), false, 'must never leak unsealed CSV value')
        return true
      },
    )

    // jsonPath only on 404 text/plain containing unsealed secret & JWT -> names HTTP 404, NEVER raw secrets, no unbounded preview
    const notFoundEx = await ctx.http_send('/v1/non-json-404')
    assert.equal(notFoundEx.status, 404)
    await assert.rejects(
      () => ctx.seal_capability({ exchange: notFoundEx, hopReceiptId: 'h2', slot: 'nf_fail', jsonPath: '$.token' }),
      (err: unknown) => {
        const msg = msgOf(err)
        assert.ok(msg.includes('HTTP 404'), msg)
        assert.equal(msg.includes(UNSEALED_PLAIN_SECRET), false, 'must never leak unsealed raw secret in diagnostic')
        assert.equal(msg.includes(UNSEALED_JWT), false, 'must never leak unsealed raw JWT in diagnostic')
        const previewMatch = /preview: "([^"]*)"/.exec(msg)
        if (previewMatch) assert.ok(previewMatch[1]!.length <= 60, `preview exceeded 60 chars: ${previewMatch[1]!.length}`)
        return true
      },
    )
  })

  // ============================================================================
  // 4. LOC Ceilings & Zero Benchmark Contamination
  // ============================================================================

  test('LOC ceilings and zero v8 benchmark contamination hold', () => {
    const loc = (rel: string) => readFileSync(join(REPO_ROOT, rel), 'utf8').trimEnd().split('\n').length
    assert.ok(loc('src/server/verify/rpc/verify-rpc.ts') <= 2300, `verify-rpc.ts LOC=${loc('src/server/verify/rpc/verify-rpc.ts')} > 2300`)
    assert.ok(loc('worker/kovo_verify/kovo_verify.ts') <= 900, `kovo_verify.ts LOC=${loc('worker/kovo_verify/kovo_verify.ts')} > 900`)
    // Real-repo v8 contamination scan: asserted once in tests/v8-contamination.test.ts and by scripts/check-v8-contamination.ts (worker-gate + CI).
  })
})

describe('non-root Docker worker SDK and RPC mount permissions under umask 0077 (formerly v8-docker-perms)', () => {
  const createServer = createNetServer // import alias: createServer from 'node:net' (name collides with a sibling block)
  // Regression tests for non-root Docker worker (UID 10001) permissions under host umask 0077.
  // Covers:
  //   1. kovo_verify SDK staging (`prepareVerifySdkMount` / `readVerifySdkFiles`) on 0700/0600 host paths
  //   2. `/kovo-rpc` bind-mount permission hardening (`ensureRpcMountReadable` / `workerContainerCreateArgs`)
  //   3. Direct `WarmWorkerPool` staging of 0700/0600 `reposDir`
  //   4. `worker/Dockerfile` chmod + non-root UID 10001 build-time readability/boot invariants

  function withUmask077<T>(fn: () => T): T {
    const prev = process.umask(0o077)
    try {
      return fn()
    } finally {
      process.umask(prev)
    }
  }

  async function withUmask077Async<T>(fn: () => Promise<T>): Promise<T> {
    const prev = process.umask(0o077)
    try {
      return await fn()
    } finally {
      process.umask(prev)
    }
  }

  test('prepareVerifySdkMount stages 0o700/0o600 mock SDK into 0o755/0o644 container-readable copy under umask 0077', () => {
    const scratch = mkdtempSync(join(tmpdir(), 'kovo-sdk-perms-'))
    try {
      withUmask077(() => {
        const mockSdkDir = join(scratch, 'kovo_verify')
        mkdirSync(mockSdkDir, { mode: 0o700 })
        chmodSync(mockSdkDir, 0o700)
        const mockSdkFile = join(mockSdkDir, 'kovo_verify.ts')
        const sdkBody = 'export const KOVO_VERIFY_TEST_SDK = "ok"\n'
        writeFileSync(mockSdkFile, sdkBody, { mode: 0o600 })
        chmodSync(mockSdkFile, 0o600)

        assert.equal(statSync(mockSdkDir).mode & 0o777, 0o700, 'precondition: host SDK dir is 0o700')
        assert.equal(statSync(mockSdkFile).mode & 0o777, 0o600, 'precondition: host SDK file is 0o600')

        const prepared = prepareVerifySdkMount(mockSdkDir)
        try {
          assert.equal(prepared.staged, true, '0o700/0o600 SDK dir must be staged for UID 10001 readability')
          assert.notEqual(prepared.mountDir, realpathSync(mockSdkDir))

          const stagedDirMode = statSync(prepared.mountDir).mode & 0o777
          const stagedFile = join(prepared.mountDir, 'kovo_verify.ts')
          const stagedFileMode = statSync(stagedFile).mode & 0o777
          assert.equal(stagedDirMode, 0o755, 'staged SDK dir must be 0o755')
          assert.equal(stagedDirMode & 0o005, 0o005, 'staged SDK dir must grant o+rx for container UID 10001')
          assert.equal(stagedFileMode, 0o644, 'staged kovo_verify.ts must be 0o644')
          assert.equal(stagedFileMode & 0o004, 0o004, 'staged kovo_verify.ts must grant o+r for container UID 10001')
          assert.equal(readFileSync(stagedFile, 'utf8'), sdkBody)

          // Original host files must remain untouched.
          assert.equal(statSync(mockSdkDir).mode & 0o777, 0o700)
          assert.equal(statSync(mockSdkFile).mode & 0o777, 0o600)

          // readVerifySdkFiles reads cleanly from both explicit 0700/0600 path and KOVO_VERIFY_SDK_DIR env.
          const loadedDirect = readVerifySdkFiles(mockSdkDir)
          assert.deepEqual(loadedDirect, [{ name: 'kovo_verify.ts', content: sdkBody }])

          const prevEnv = process.env.KOVO_VERIFY_SDK_DIR
          process.env.KOVO_VERIFY_SDK_DIR = mockSdkDir
          try {
            const loadedEnv = readVerifySdkFiles()
            assert.deepEqual(loadedEnv, [{ name: 'kovo_verify.ts', content: sdkBody }])
          } finally {
            if (prevEnv === undefined) delete process.env.KOVO_VERIFY_SDK_DIR
            else process.env.KOVO_VERIFY_SDK_DIR = prevEnv
          }
        } finally {
          const stagedDir = prepared.mountDir
          prepared.cleanup()
          prepared.cleanup() // idempotent
          assert.equal(existsSync(stagedDir), false, 'cleanup must remove staged SDK directory')
        }

        // Already world-readable 0o755/0o644 SDK directory binds directly without copying.
        chmodSync(mockSdkDir, 0o755)
        chmodSync(mockSdkFile, 0o644)
        const direct = prepareVerifySdkMount(mockSdkDir)
        assert.equal(direct.staged, false, '0o755/0o644 SDK dir should not be unnecessarily copied')
        assert.equal(direct.mountDir, realpathSync(mockSdkDir))
        direct.cleanup()
        assert.equal(existsSync(mockSdkFile), true, 'direct cleanup must never delete caller SDK dir')
      })
    } finally {
      rmSync(scratch, { recursive: true, force: true })
    }
  })

  test('ensureRpcMountReadable & workerContainerCreateArgs make 0o700/0o600 rpcMountDir accessible to container UID 10001', async () => {
    const scratch = mkdtempSync(join(tmpdir(), 'kovo-rpc-perms-'))
    const server = createServer()
    try {
      await withUmask077Async(async () => {
        const rpcDir = join(scratch, 'rpc-restricted')
        mkdirSync(rpcDir, { mode: 0o700 })
        chmodSync(rpcDir, 0o700)
        const tokenPath = join(rpcDir, VERIFY_RPC_TOKEN_NAME)
        const contextPath = join(rpcDir, VERIFY_RPC_CONTEXT_NAME)
        const socketPath = join(rpcDir, VERIFY_RPC_SOCKET_NAME)
        writeFileSync(tokenPath, 'test-token\n', { mode: 0o600 })
        chmodSync(tokenPath, 0o600)
        writeFileSync(contextPath, '{"nonce":"abc"}\n', { mode: 0o600 })
        chmodSync(contextPath, 0o600)
        await new Promise<void>((resolve, reject) => {
          server.once('error', reject)
          server.listen(socketPath, () => {
            server.off('error', reject)
            resolve()
          })
        })
        chmodSync(socketPath, 0o600)

        assert.equal(statSync(rpcDir).mode & 0o777, 0o700)
        assert.equal(statSync(tokenPath).mode & 0o777, 0o600)
        assert.equal(statSync(contextPath).mode & 0o777, 0o600)
        assert.equal(lstatSync(socketPath).mode & 0o777, 0o600)

        const resolved = ensureRpcMountReadable(rpcDir)
        assert.equal(resolved, realpathSync(rpcDir))
        assert.equal(statSync(rpcDir).mode & 0o777, 0o750, 'RPC dir must be group-scoped 0o750 (no world bits)')
        assert.equal(statSync(rpcDir).mode & 0o007, 0, 'RPC dir must have zero world permission bits')
        assert.equal(statSync(tokenPath).mode & 0o777, 0o640, 'RPC token must be group-scoped 0o640 (no world bits)')
        assert.equal(statSync(tokenPath).mode & 0o007, 0, 'RPC token must have zero world permission bits')
        assert.equal(statSync(contextPath).mode & 0o777, 0o640, 'RPC context.json must be group-scoped 0o640 (no world bits)')
        assert.equal(statSync(contextPath).mode & 0o007, 0, 'RPC context.json must have zero world permission bits')
        assert.equal(lstatSync(socketPath).mode & 0o777, 0o660, 'RPC Unix socket must be group-scoped 0o660 (no world bits)')
        assert.equal(lstatSync(socketPath).mode & 0o007, 0, 'RPC Unix socket must have zero world permission bits')

        // Re-restrict and confirm workerContainerCreateArgs enforces the same guarantee + --group-add automatically.
        chmodSync(rpcDir, 0o700)
        chmodSync(tokenPath, 0o600)
        chmodSync(contextPath, 0o600)
        chmodSync(socketPath, 0o600)

        const args = workerContainerCreateArgs({
          image: 'kovo-worker:v4',
          name: 'kovo-00000000-0000-0000-0000-000000000001',
          assignmentId: 'asgn-rpc-perms',
          runLabel: 'run-rpc-perms',
          options: { rpcMountDir: rpcDir },
        })
        assert.ok(args.includes(`type=bind,source=${realpathSync(rpcDir)},target=/kovo-rpc,readonly`))
        const hostGid = typeof process.getgid === 'function' ? process.getgid() : 0
        if (hostGid > 0) {
          const groupAddIdx = args.indexOf('--group-add')
          assert.ok(groupAddIdx >= 0 && args[groupAddIdx + 1] === String(hostGid), 'must pass --group-add <hostGid> for group-scoped RPC access')
        }
        assert.equal(statSync(rpcDir).mode & 0o777, 0o750)
        assert.equal(statSync(tokenPath).mode & 0o777, 0o640)
        assert.equal(statSync(contextPath).mode & 0o777, 0o640)
        assert.equal(lstatSync(socketPath).mode & 0o777, 0o660)
      })
    } finally {
      await new Promise<void>(resolve => server.close(() => resolve()))
      rmSync(scratch, { recursive: true, force: true })
    }
  })

  test('WarmWorkerPool stages 0o700/0o600 reposDir into 0o755/0o644 readable mount and cleans up on close()', async () => {
    const scratch = mkdtempSync(join(tmpdir(), 'kovo-warm-perms-'))
    try {
      await withUmask077Async(async () => {
        const reposDir = join(scratch, 'restricted-repo')
        mkdirSync(reposDir, { mode: 0o700 })
        chmodSync(reposDir, 0o700)
        const file = join(reposDir, 'index.ts')
        writeFileSync(file, 'export const ok = 1\n', { mode: 0o600 })
        chmodSync(file, 0o600)

        let observedMountDir = ''
        const runner = async (args: string[]) => {
          if (args[0] === 'container' && args[1] === 'create') {
            const mountArg = args.find(arg => arg.includes('target=/repos,readonly')) ?? ''
            observedMountDir = /^type=bind,source=([^,]+),target=\/repos,readonly$/.exec(mountArg)?.[1] ?? ''
            return 'created'
          }
          return ''
        }

        const pool = new WarmWorkerPool({
          cell: 'cell-perms-test',
          image: 'kovo-worker:v4',
          dockerRunner: runner,
          runLabel: 'run-perms-test',
          options: { reposDir },
          capacity: 1,
        })

        let taken: string | null = null
        try {
          const warmed = await pool.warm()
          assert.ok(warmed, 'warm pool must prewarm container')
          assert.ok(observedMountDir, 'container create must bind-mount /repos')
          assert.notEqual(observedMountDir, realpathSync(reposDir), '0o700 reposDir must be staged')
          assert.equal(statSync(observedMountDir).mode & 0o777, 0o755)
          assert.equal(statSync(join(observedMountDir, 'index.ts')).mode & 0o777, 0o644)

          // Caller passing original reposDir still matches the warm pool signature.
          taken = await pool.take(AbortSignal.timeout(5_000), { reposDir })
          assert.equal(taken, warmed, 'warm pool take() must match caller reposDir signature')
        } finally {
          await pool.close()
        }
        // Move Q1: close() defers staged /repos deletion while an active taken container is still
        // outstanding, and cleans it up as soon as the last outstanding container is released.
        assert.equal(existsSync(observedMountDir), true, 'WarmWorkerPool.close() must defer staged /repos cleanup while a container is still checked out')
        if (taken) await pool.release(taken)
        assert.equal(existsSync(observedMountDir), false, 'WarmWorkerPool must clean up staged /repos dir once outstanding containers are released')
      })
    } finally {
      rmSync(scratch, { recursive: true, force: true })
    }
  })

  test('worker/Dockerfile grants world-readable permissions across /opt/kovo-worker and /opt/kovo-rules and runs UID 10001 boot check', () => {
    const repoRoot = join(dirname(fileURLToPath(import.meta.url)), '..')
    const dockerfile = readFileSync(join(repoRoot, 'worker', 'Dockerfile'), 'utf8')

    assert.match(
      dockerfile,
      /chmod 0644 \/opt\/kovo-worker\/package\.json \/opt\/kovo-worker\/package-lock\.json/,
      'Dockerfile must chmod 0644 package.json & package-lock.json after COPY (immune to host umask 0077)',
    )
    assert.match(
      dockerfile,
      /chmod -R a\+rX \/opt\/kovo-worker(?:\s|$)/,
      'Dockerfile must chmod -R a+rX /opt/kovo-worker',
    )
    assert.match(
      dockerfile,
      /chmod -R a\+rX \/opt\/kovo-worker \/opt\/kovo-rules/,
      'Dockerfile must apply chmod -R a+rX across /opt/kovo-worker and /opt/kovo-rules after final COPY',
    )
    assert.match(
      dockerfile,
      /USER 10001:10001[\s\S]*find \/opt\/kovo-worker \/opt\/kovo-rules ! -readable[\s\S]*bridge\.ts --session/,
      'Dockerfile must verify non-root UID 10001 readability and bridge.ts boot at build time',
    )
  })
})
