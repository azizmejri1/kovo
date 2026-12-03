/**
 * v8 Bucket 3 — SDK Strict camelCase Option & Canonical Surface Tests.
 *
 * Defensive QA: verifies that `worker/kovo_verify/kovo_verify.ts` removes dead v6/v7 shims
 * (`httpSend`, `http2`, `timing`, `TimingResult`) and legacy dual `snake_case` option-key
 * translators while preserving the canonical RPC wire contract (`http_send`, `seal_capability`,
 * `hmac_sign`, `jwt_sign`, `await_async`, `prove_composite`, `prove_*`) and strict camelCase
 * option interfaces, and that `src/skills/multihop-chains.md` and `src/server/agent-prompts.ts`
 * match the single canonical surface with zero contamination.
 */
import assert from 'node:assert/strict'
import { createHmac, randomUUID } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { dirname, join, resolve } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  VERIFY_NONCE_ENV,
  VERIFY_RPC_CONTEXT_ENV,
  VERIFY_RPC_SOCKET_ENV,
  VERIFY_RPC_TOKEN_ENV,
  VerifyRpcServer,
} from '../src/server/verify/rpc/verify-rpc.ts'
import { VerifyContext } from '../worker/kovo_verify/kovo_verify.ts'
import { loadRepoMoveLedger, resolveCanonicalPath } from '../scripts/lib/path-aliases.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SDK_PATH = join(REPO_ROOT, 'worker/kovo_verify/kovo_verify.ts')
const PLAYBOOK_PATH = join(REPO_ROOT, 'src/skills/multihop-chains.md')
const PROMPTS_PATH = join(REPO_ROOT, resolveCanonicalPath('src/server/agent-prompts.ts', loadRepoMoveLedger(REPO_ROOT)))

const MEMBER_SECRET = 'strict-camel-member-secret-01'
const SIGNING_KEY = 'strict-camel-signing-key-01'

function json(res: ServerResponse, status: number, value: unknown): void {
  const body = JSON.stringify(value)
  res.writeHead(status, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) })
  res.end(body)
}

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = []
  for await (const chunk of req) chunks.push(Buffer.from(chunk))
  return Buffer.concat(chunks).toString('utf8')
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

test('kovo_verify.ts drops dead v6/v7 shims and all redundant snake_case option aliases', () => {
  const sdk = readFileSync(SDK_PATH, 'utf8')
  const loc = sdk.trimEnd().split('\n').length
  assert.ok(loc <= 800, `kovo_verify.ts should stay <= 800 LOC after strict camelCase cleanup, got ${loc}`)

  const removedTokens = [
    'httpSend(',
    'async http2(',
    'readonly timing =',
    'interface TimingResult',
    'capability_target',
    'capability_header_name',
    'capability_cookie_name',
    'capability_query_param',
    'hop_receipt_id',
    'hop_id',
    'ttl_ms',
    'default_header_name',
    'default_cookie_name',
    'allowed_origins',
    'key_handle',
    'poll_request',
    'match_predicate',
    'expect_status',
    'timeout_ms',
    'interval_ms',
    'max_attempts?:',
    'r.max_attempts',
    'trigger_exchange_id',
    't_trigger_ms',
    'correlation_id',
    'correlation_ids',
    'entity_id',
    'body_matches',
    'expect_delta',
    'immediate_ms',
    'window_ms',
  ]
  for (const token of removedTokens) {
    assert.equal(sdk.includes(token), false, `legacy alias/shim "${token}" must be removed from kovo_verify.ts`)
  }
  // Contract update: a small set of call-shape aliases was deliberately reintroduced by the SDK preflight /
  // alias-normalization layer (commits ac312c7e "align kovo_verify SDK ... (R3 lever 3)" and 8d154c4f
  // "hmac_sign / hash argument-alias normalization"): `exchange_id` (EXCHANGE_ARG_KEYS), `secret_handle`
  // (HMAC_HANDLE_KEYS, runtime mirror of rpc-contract normalizeHmacSignArgs), capability-injection
  // `json_path` / `cap_id`, and the `hopId` seal alias. They are pinned to those normalizer tables rather than
  // scattered option translators. Live coverage: tests/recall-r3-sdk-skills.test.ts,
  // tests/v8-q27-fix-sdk-ergo.test.ts, tests/sdk-hash-and-redacted-preflight.test.ts.
  assert.ok(sdk.includes("EXCHANGE_ARG_KEYS = ['exchangeId', 'exchange', 'exchange_id',"), 'exchange_id must only appear as an EXCHANGE_ARG_KEYS normalizer alias')
  assert.ok(sdk.includes("HMAC_HANDLE_KEYS = ['secretHandle', 'handle', 'capability', 'keyHandle', 'secret', 'key', 'secret_handle']"), 'secret_handle must only appear as a HMAC_HANDLE_KEYS normalizer alias')
})

test('canonical strict camelCase options work end-to-end and legacy snake_case options fail closed', async (t) => {
  let pollCount = 0
  const fixture = createServer(async (req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1')
    if (url.pathname === '/api/v1/key') return json(res, 200, { signingKey: SIGNING_KEY })
    if (url.pathname === '/api/v1/trigger' && req.method === 'POST') {
      const body = await readBody(req)
      const expected = createHmac('sha256', SIGNING_KEY).update(body).digest('hex')
      if (req.headers['x-signature'] !== expected) return json(res, 403, { error: 'bad signature' })
      return json(res, 200, { ok: true, jobId: 'job-strict-1' })
    }
    if (url.pathname === '/api/v1/jobs/job-strict-1') {
      pollCount += 1
      if (pollCount < 2) return json(res, 202, { state: 'pending' })
      return json(res, 200, { state: 'ready', token: 'strict-export-tok' })
    }
    return json(res, 404, { error: 'not found' })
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
  t.after(() => new Promise<void>(r => { fixture.closeAllConnections(); fixture.close(() => r()) }))

  const member: ResolvedPersona = {
    id: 'persona-member',
    handle: 'member_b',
    roleLabel: 'member (org_b)',
    originAllowlist: [origin],
    authKind: 'header',
    headerName: 'X-User',
    secret: MEMBER_SECRET,
    canaryMarkers: [],
  }
  const grant: Grant = {
    origin,
    tier: 2,
    allowLocalLab: true,
    allowedPorts: [port],
    maxRpsPerOrigin: 200,
    personas: new Map([['member_b', member]]),
    canRead: candidate => candidate === origin,
    isStateChangeApproved: () => true,
    audit: () => {},
  }
  const server = new VerifyRpcServer({
    broker: new RequestBroker({ transportConfig: { http2: false } }),
    grant,
    runId: `run-strict-camel-${randomUUID().slice(0, 8)}`,
    assignmentId: 'assign-strict-camel',
    targetOrigins: [origin],
  })
  await server.start()
  t.after(() => server.close())
  const restore = bindEnv(server)
  t.after(restore)

  const ctx = new VerifyContext()
  const h1 = await ctx.http_send('/api/v1/key', { as: 'member_b', role: 'probe' })
  const keyCap = await ctx.seal_capability({
    exchange: h1,
    hopReceiptId: 'h1',
    slot: 'signing_key',
    jsonPath: '$.signingKey',
    kind: 'hmac_key',
  })
  assert.equal(keyCap.handle, 'cap:hop_h1:signing_key')

  // Legacy snake_case selector keys on seal_capability still fail closed (no silent translation of the
  // load-bearing `json_path` selector). `exchange_id` is now a documented EXCHANGE_ARG_KEYS alias, so the
  // host rejects on the missing selector instead of the missing exchange.
  await assert.rejects(
    () => ctx.seal_capability({ exchange_id: h1.exchangeId, slot: 'bad', json_path: '$.signingKey' } as unknown as Parameters<VerifyContext['seal_capability']>[0]),
    /requires a selector/i,
  )
  // A seal call with no exchange at all fails fast in SDK preflight.
  await assert.rejects(
    () => ctx.seal_capability({ slot: 'bad2', jsonPath: '$.signingKey' }),
    /requires exchangeId/i,
  )

  // Canonical camelCase object + positional forms (used by seam1 golden E2E) both succeed.
  // R2-C-4: Sealed-key HMAC returns an opaque derived handle (never raw signature bytes).
  const payload = JSON.stringify({ action: 'export' })
  const sigObj = await ctx.hmac_sign({ secretHandle: keyCap.handle, payload, alg: 'sha256', encoding: 'hex' })
  const sigPos = await ctx.hmac_sign(keyCap.handle, payload)
  // Current SDK contract: `.signature` mirrors the opaque derived handle (so workers can interpolate it);
  // the raw HMAC bytes never reach the worker.
  const rawSig = createHmac('sha256', SIGNING_KEY).update(payload).digest('hex')
  assert.equal(sigObj.signature, sigObj.derivedHandle)
  assert.equal(sigPos.signature, sigPos.derivedHandle)
  assert.equal(JSON.stringify(sigObj).includes(rawSig), false, 'raw HMAC signature must never reach the worker')
  assert.equal(JSON.stringify(sigPos).includes(rawSig), false, 'raw HMAC signature must never reach the worker')
  assert.match(sigObj.derivedHandle, /^cap:hop_/)
  assert.match(sigPos.derivedHandle, /^cap:hop_/)

  // `secret_handle` is now a documented host-parity alias (8d154c4f: HMAC_HANDLE_KEYS mirrors
  // rpc-contract normalizeHmacSignArgs) and still returns only an opaque derived handle; a blank
  // handle fails fast in SDK preflight instead of being silently sent.
  const sigSnake = await ctx.hmac_sign({ secret_handle: keyCap.handle, payload } as unknown as Parameters<VerifyContext['hmac_sign']>[0])
  assert.equal(sigSnake.signature, sigSnake.derivedHandle)
  assert.equal(JSON.stringify(sigSnake).includes(rawSig), false, 'raw HMAC signature must never reach the worker')
  assert.ok(sigSnake.derivedHandle.startsWith('cap:hop_'))
  await assert.rejects(
    () => ctx.hmac_sign({ secretHandle: '', payload }),
    /empty_secret_handle/,
  )

  // Canonical camelCase jwt_sign + positional form both succeed.
  const jwtObj = await ctx.jwt_sign({ secretHandle: keyCap.handle, claims: { sub: 'svc' }, alg: 'HS256', hopReceiptId: 'h2', slot: 'jwt_a' })
  const jwtPos = await ctx.jwt_sign(keyCap.handle, { sub: 'svc' }, { hopReceiptId: 'h2b', slot: 'jwt_b' })
  assert.match(jwtObj.derivedHandle, /^cap:hop_/)
  assert.match(jwtPos.derivedHandle, /^cap:hop_/)

  // Canonical camelCase await_async converges cleanly.
  const trig = await ctx.http_send('/api/v1/trigger', {
    method: 'POST',
    as: 'member_b',
    role: 'probe',
    headers: { 'x-signature': sigObj.derivedHandle, 'content-type': 'application/json' },
    body: payload,
  })
  assert.equal(trig.status, 200)
  const pol = await ctx.await_async({
    pollRequest: { path: '/api/v1/jobs/job-strict-1', as: 'member_b', role: 'probe' },
    matchPredicate: { status: 200, jsonPath: '$.state', equals: 'ready' },
    triggerExchangeId: trig.exchangeId,
    correlationId: 'job-strict-1',
    timeoutMs: 3000,
    intervalMs: 20,
  })
  assert.equal(pol.converged, true)
  assert.equal(pol.exchange?.status, 200)
})

test('multihop-chains.md and agent-prompts.ts align with canonical surface, budgets, and zero contamination', () => {
  const playbook = readFileSync(PLAYBOOK_PATH, 'utf8')
  const prompts = readFileSync(PROMPTS_PATH, 'utf8')

  assert.equal(playbook.includes('hopId?'), false, 'multihop-chains.md must not advertise removed seal_capability hopId? alias')
  assert.equal(playbook.includes('ctx.httpSend'), false)
  assert.equal(playbook.includes('ctx.http2'), false)
  assert.equal(playbook.includes('ctx.timing'), false)
  assert.equal(prompts.includes('ctx.httpSend'), false)
  assert.equal(prompts.includes('ctx.http2'), false)
  assert.equal(prompts.includes('ctx.timing'), false)
  // Real-repo v8 contamination scan: asserted once in tests/v8-contamination.test.ts and by scripts/check-v8-contamination.ts (worker-gate + CI).
})
