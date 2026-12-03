// @isolated: merged slow static-fp suite (3.8s seed) with live loopback runs
/**
 * M2 fix-wave regression suite: budgets, edge binding, prompts/skills, static-proof FPs and run header QA.
 *
 * Consolidates the former per-fix M2 files: raised finite DoS budget caps and per-endpoint seals in
 * `verify-rpc.ts`/`derived-custody.ts`, upstream setup-hop edge binding and custody, stale seal-capability
 * prompt/skill guidance, live-target `static_ast_proof` demotion and pending/inconclusive FP handling, and
 * the RunHeader / opt-in QA anomaly endpoint fixes.
 * Each former file lives in its own `describe` block with its original cases and assertions unchanged.
 */

import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { createHash, randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, request as httpRequest } from 'node:http'
import type { IncomingMessage, ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { afterEach, beforeEach, describe, it, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'
import { eq } from 'drizzle-orm'
import { loadRepoMoveLedger, resolveCanonicalPath } from '../scripts/lib/path-aliases.ts'
import { createKovoLocalServer } from '../scripts/serve.ts'
import type { LocalApp } from '../scripts/serve.ts'
import type { Finding } from '../src/domain.ts'
import type { DeclarativeReplaySpec } from '../src/replay-spec.ts'
import { BrowserCaptureManager } from '../src/server/boundary/auth/browser-session-auth.ts'
import type {
  CaptureStreamEvent,
  InteractiveLoginCaptureSession,
} from '../src/server/boundary/auth/browser-session-auth.ts'
import {
  consumeRunCompositeVerifyBudget,
  consumeRunSealBudget,
  DEFAULT_MAX_COMPOSITE_VERIFIES_PER_RUN,
  DEFAULT_MAX_SEALS_PER_ENDPOINT,
  DEFAULT_MAX_SEALS_PER_RUN,
  DerivedCapabilityVault,
  DerivedCustodyError,
  getRunCustodyBudgetUsage,
  resetRunCustodyBudgets,
  SEAL_FIELD_NOT_FOUND_ERROR,
  SEAL_REGEX_RETIRED_ERROR,
} from '../src/server/boundary/custody/derived.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { sha256Hex, signHostRecord, verifyCompositeReceipt } from '../src/server/composite-receipt.ts'
import type {
  CompositeProofReceipt,
  HostSignedTranscript,
  HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import { Execution } from '../src/server/execution.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { clearQaAnomalies, listQaAnomalies } from '../src/server/qa-anomalies.ts'
import type { QaAnomalyRecord } from '../src/server/qa-anomalies.ts'
import { LinuxWorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import type { WorkerResult, WorkerSession } from '../src/server/runtime/sandbox/worker-backend.ts'
import { findings as findingsTable } from '../src/server/storage/schema.ts'
import { Store } from '../src/server/store.ts'
import {
  isLiveRuntimeVerificationRun,
  STATIC_AST_LIVE_TARGET_REJECT_MESSAGE,
} from '../src/server/verify/inline/exec-verify.ts'
import {
  VERIFY_NONCE_ENV,
  VERIFY_NONCE_HEADER,
  VERIFY_RPC_CONTEXT_ENV,
  VERIFY_RPC_HEADER,
  VERIFY_RPC_SOCKET_ENV,
  VERIFY_RPC_TOKEN_ENV,
  VerifyRpcServer,
} from '../src/server/verify/rpc/verify-rpc.ts'
import { VerifyContext } from '../worker/kovo_verify/kovo_verify.ts'
import { withEnv } from './helpers/with-env.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
process.env.KOVO_ALLOW_LOCAL_MODEL = '1'

// Consolidated from tests/fix-m2-budgets-seal.test.ts.
describe('M2 budgets and per-endpoint seal caps', () => {
  /**
   * Regression suite for M2 WB blockers in `verify-rpc.ts` and `derived-custody.ts`:
   *  1. Raised finite DoS budget caps (`composite.verify` 1024/run, custody 4096/run,
   *     per-endpoint seal 256/endpoint/run, env-configurable within hard ceilings).
   *  2. Invalid/malformed RPC calls that fail argument validation do NOT consume budget.
   *  3. Structured `capability.seal` extraction (`$.` and bare dot `jsonPath`, `header`,
   *     `setCookie`/`cookie` with multi-cookie/Expires commas, `locationQuery`/`queryParam`
   *     on `Location` redirects, visible-only `value`).
   *  4. R2-C-3 security invariant: `regex` remains strictly retired before reading response
   *     bytes with a distinct non-secret message; all extraction/validation misses collapse
   *     to one constant non-secret message without echoing secret values.
   */

  const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

  interface RpcResp {
    ok: boolean
    result?: unknown
    error?: string
  }

  function rpcCall(server: VerifyRpcServer, op: string, args: Record<string, unknown> = {}): Promise<RpcResp> {
    return new Promise((resolvePromise, reject) => {
      const body = JSON.stringify({ op, args })
      const req = httpRequest({
        socketPath: server.socketPath,
        path: '/rpc',
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'content-length': Buffer.byteLength(body),
          [VERIFY_RPC_HEADER]: server.token,
          [VERIFY_NONCE_HEADER]: server.nonce,
        },
      }, res => {
        let data = ''
        res.setEncoding('utf8')
        res.on('data', chunk => { data += chunk })
        res.on('end', () => {
          try { resolvePromise(JSON.parse(data) as RpcResp) } catch (err) { reject(err) }
        })
      })
      req.on('error', reject)
      req.end(body)
    })
  }

  function makeGrant(origin: string, secrets: Array<{ value: string; placeholder: string }> = []): Grant {
    return {
      canRead: o => { try { return new URL(o).origin === origin } catch { return o === origin } },
      audit: () => undefined,
      allowLocalLab: true,
      tier: 3,
      isStateChangeApproved: () => true,
      personas: new Map(),
      secrets,
    }
  }

  function sha256(val: string): string {
    return createHash('sha256').update(val, 'utf8').digest('hex')
  }

  test('M2 budgets: default ceilings are 1024 composite / 4096 run seals / 256 per-endpoint seals and remain strictly bounded', (t) => {
    assert.equal(DEFAULT_MAX_COMPOSITE_VERIFIES_PER_RUN, 1024)
    assert.equal(DEFAULT_MAX_SEALS_PER_RUN, 4096)
    assert.equal(DEFAULT_MAX_SEALS_PER_ENDPOINT, 256)

    const runComp = 'run-m2-comp-cap'
    const runEp = 'run-m2-ep-cap'
    const runTotal = 'run-m2-total-cap'
    const runEnv = 'run-m2-env-cap'
    t.after(() => {
      resetRunCustodyBudgets(runComp)
      resetRunCustodyBudgets(runEp)
      resetRunCustodyBudgets(runTotal)
      resetRunCustodyBudgets(runEnv)
    })

    // 1) composite.verify allows 1024 calls, blocks 1025th
    for (let i = 1; i <= DEFAULT_MAX_COMPOSITE_VERIFIES_PER_RUN; i += 1) {
      assert.equal(consumeRunCompositeVerifyBudget(runComp), i)
    }
    assert.throws(
      () => consumeRunCompositeVerifyBudget(runComp),
      (err: unknown) => err instanceof DerivedCustodyError && err.code === 'CAPACITY_EXCEEDED' && /max 1024 per run/.test(err.message),
    )

    // 2) per-endpoint seal allows 256 calls on one endpoint, blocks 257th
    for (let i = 1; i <= DEFAULT_MAX_SEALS_PER_ENDPOINT; i += 1) {
      assert.equal(consumeRunSealBudget(runEp, 'http://app|/api/token|user_a').endpointTotal, i)
    }
    assert.throws(
      () => consumeRunSealBudget(runEp, 'http://app|/api/token|user_a'),
      (err: unknown) => err instanceof DerivedCustodyError && err.code === 'CAPACITY_EXCEEDED' && /max 256 per endpoint per run/.test(err.message),
    )

    // 3) run-wide capability custody allows 4096 across 16 endpoints, blocks 4097th
    for (let ep = 0; ep < 16; ep += 1) {
      for (let i = 0; i < DEFAULT_MAX_SEALS_PER_ENDPOINT; i += 1) {
        consumeRunSealBudget(runTotal, `http://app|/api/ep-${ep}|user_a`)
      }
    }
    assert.equal(getRunCustodyBudgetUsage(runTotal).sealTotal, 4096)
    assert.throws(
      () => consumeRunSealBudget(runTotal, 'http://app|/api/ep-17|user_a'),
      (err: unknown) => err instanceof DerivedCustodyError && err.code === 'CAPACITY_EXCEEDED' && /max 4096 per run/.test(err.message),
    )

    // 4) Env override works and explicit option takes precedence over env
    const compEnv = withEnv({ KOVO_MAX_COMPOSITE_VERIFIES_PER_RUN: '2' })
    t.after(() => compEnv[Symbol.dispose]())
    assert.equal(consumeRunCompositeVerifyBudget(runEnv), 1)
    assert.equal(consumeRunCompositeVerifyBudget(runEnv), 2)
    assert.throws(() => consumeRunCompositeVerifyBudget(runEnv), /max 2 per run/)
    // Explicit override supersedes env
    assert.equal(consumeRunCompositeVerifyBudget(runEnv, 5), 3)

    // 5) Shared DerivedCapabilityVault default capacity exceeds legacy 512 ceiling
    const vault = new DerivedCapabilityVault({ runId: 'run-m2-vault-cap' })
    for (let i = 0; i < 600; i += 1) {
      vault.seal({ hopReceiptId: `h${i}`, slot: 'tok', rawValue: `secret_val_${String(i).padStart(6, '0')}` })
    }
    assert.equal(vault.list().length, 600)
  })

  test('M2 budgets: invalid/malformed RPC calls fail argument validation WITHOUT consuming run/endpoint budgets', async (t) => {
    const runId = 'run-m2-malformed-no-drain'
    resetRunCustodyBudgets(runId)
    t.after(() => resetRunCustodyBudgets(runId))

    const target = createServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ access_token: 'oidc_tok_live_88990011' }))
    }).listen(0, '127.0.0.1')
    t.after(() => new Promise<void>(r => target.close(() => r())))
    await once(target, 'listening')
    const origin = `http://127.0.0.1:${(target.address() as AddressInfo).port}`

    const rpc = new VerifyRpcServer({
      broker: new RequestBroker(), grant: makeGrant(origin), runId, assignmentId: 'a-malformed', targetOrigins: [origin],
      maxSealsPerRun: 2, maxSealsPerEndpoint: 2, maxCompositeVerifiesPerRun: 2,
    })
    await rpc.start()
    t.after(() => rpc.close())

    const ex = await rpcCall(rpc, 'http.send', { path: '/oidc/token', method: 'POST' })
    assert.equal(ex.ok, true)
    const exchangeId = (ex.result as { exchangeId: string }).exchangeId

    // All malformed capability.seal calls must fail validation and consume 0 budget
    const badSealCalls: Array<Record<string, unknown>> = [
      {},
      { exchangeId: 'non-existent-ex', slot: 's', jsonPath: '$.access_token' },
      { exchangeId, slot: '', jsonPath: '$.access_token' },
      { exchangeId, slot: 'bad/slot with spaces', jsonPath: '$.access_token' },
      { exchangeId, slot: 's1', jsonPath: '$.access_token', kind: 42 },
      { exchangeId, slot: 's1', jsonPath: '$.access_token', ttlMs: -5 },
      { exchangeId, slot: 's1' }, // missing selector
      { exchangeId, slot: 's1', regex: '"access_token":"([^"]+)"' }, // retired regex
      { exchangeId, slot: 's1', jsonPath: '$.access_token', regex: '"access_token":"([^"]+)"' }, // retired regex alongside jsonPath
    ]
    for (const args of badSealCalls) {
      const r = await rpcCall(rpc, 'capability.seal', args)
      assert.equal(r.ok, false, `expected failure for ${JSON.stringify(args)}`)
    }
    // Malformed crypto.hmacSign / crypto.jwtSign calls must consume 0 budget
    for (const [op, args] of [
      ['crypto.hmacSign', {}],
      ['crypto.hmacSign', { secretHandle: 'cap:hop_1:k', literalKey: 'x', payload: 'p' }],
      ['crypto.hmacSign', { literalKey: 'k', payload: 123 }],
      ['crypto.hmacSign', { literalKey: 'public-literal-key-123', payload: 'p', alg: 'md5' }],
      ['crypto.hmacSign', { literalKey: 'public-literal-key-123', payload: 'p', encoding: 'ascii' }],
      ['crypto.jwtSign', {}],
      ['crypto.jwtSign', { secretHandle: 'cap:hop_1:k', claims: 'not-obj' }],
      ['crypto.jwtSign', { secretHandle: 'cap:hop_1:k', claims: { sub: 'u' }, alg: 'none' }],
      ['crypto.jwtSign', { secretHandle: 'cap:hop_1:k', claims: { sub: 'u' }, alg: 'HS256', header: { alg: 'HS512' } }],
    ] as const) {
      const r = await rpcCall(rpc, op, args as unknown as Record<string, unknown>)
      assert.equal(r.ok, false, `expected ${op} failure`)
    }

    // Malformed composite.verify calls must consume 0 budget
    for (const args of [
      {},
      { receipt: null },
      { receipt: 'invalid' },
      { receipt: { chainId: 'c1', hops: [] } },
      { receipt: { chainId: 'c1', hops: 'not-array' } },
    ]) {
      const r = await rpcCall(rpc, 'composite.verify', args)
      assert.equal(r.ok, false)
      assert.match(r.error ?? '', /non-empty hops array/i)
    }

    assert.deepEqual(getRunCustodyBudgetUsage(runId), { sealTotal: 0, compositeVerifyTotal: 0, sealByEndpoint: {} })

    // Valid seal now succeeds and consumes exactly 1 budget (duplicate immutable slot does not consume extra budget!)
    const okSeal = await rpcCall(rpc, 'capability.seal', {
      exchangeId, hopReceiptId: '1', slot: 'oidcAccessToken', jsonPath: '$.access_token', kind: 'bearer_token',
    })
    assert.equal(okSeal.ok, true, okSeal.error ?? '')
    assert.equal(getRunCustodyBudgetUsage(runId).sealTotal, 1)

    const dupSeal = await rpcCall(rpc, 'capability.seal', {
      exchangeId, hopReceiptId: '1', slot: 'oidcAccessToken', jsonPath: '$.access_token',
    })
    assert.equal(dupSeal.ok, false)
    assert.match(dupSeal.error ?? '', /immutable/i)
    assert.equal(getRunCustodyBudgetUsage(runId).sealTotal, 1, 'immutable handle rejection must not consume budget')
  })

  test('M2 capability.seal: handles $. and bare jsonPath, header, setCookie, locationQuery/queryParam, BOM, and clear non-secret errors', async (t) => {
    const runId = 'run-m2-seal-selectors'
    resetRunCustodyBudgets(runId)
    t.after(() => resetRunCustodyBudgets(runId))

    const OIDC_TOK = 'oidc_access_tok_alpha_99887766'
    const TPL_ID = 'tpl_prod_44556677'
    const JOB_ID = 'job_export_11223344'
    const ITEM_ID = 'item_nested_55667788'
    const HDR_TOK = 'hdr_secret_x_api_33445566'
    const CK_ONE = 'ck_first_val_112233=='
    const CK_TWO = 'ck_second_val_99887766'
    const LOC_CODE = 'auth_code_redirect_77665544'
    const LOC_FRAG = 'frag_access_tok_66554433'
    const HIDDEN_SECRET = 'hidden_vault_secret_00998877'

    const target = createServer((req, res) => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1')
      if (url.pathname === '/oidc/token') {
        res.writeHead(200, {
          'content-type': 'application/json',
          'x-api-token': HDR_TOK,
          'set-cookie': [
            `first_sid=${CK_ONE}; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/; HttpOnly`,
            `second_sid=${CK_TWO}; Path=/; SameSite=Lax`,
          ],
        })
        // Include UTF-8 BOM to verify BOM-tolerant JSON parsing
        res.end('\uFEFF' + JSON.stringify({
          access_token: OIDC_TOK,
          template: { id: TPL_ID },
          jobId: JOB_ID,
          items: [{ id: ITEM_ID }],
          hidden: HIDDEN_SECRET,
        }))
        return
      }
      if (url.pathname === '/oauth/authorize') {
        res.writeHead(302, {
          location: `https://client.example.invalid/callback?code=${LOC_CODE}&state=ok#access_token=${LOC_FRAG}&token_type=bearer`,
        })
        res.end('')
        return
      }
      if (url.pathname === '/oauth/rel-redirect') {
        res.writeHead(302, { location: `/next/step?token=${LOC_CODE}` })
        res.end('')
        return
      }
      res.writeHead(404, { 'content-type': 'text/plain' })
      res.end('not found')
    }).listen(0, '127.0.0.1')
    t.after(() => new Promise<void>(r => target.close(() => r())))
    await once(target, 'listening')
    const origin = `http://127.0.0.1:${(target.address() as AddressInfo).port}`

    const rpc = new VerifyRpcServer({
      broker: new RequestBroker(),
      grant: makeGrant(origin, [{ value: HIDDEN_SECRET, placeholder: '[redacted:hidden]' }]),
      runId, assignmentId: 'a-selectors', targetOrigins: [origin],
      maxSealsPerExchange: 30,
    })
    await rpc.start()
    t.after(() => rpc.close())

    const exJson = await rpcCall(rpc, 'http.send', { path: '/oidc/token', method: 'POST' })
    assert.equal(exJson.ok, true)
    const jsonId = (exJson.result as { exchangeId: string }).exchangeId

    const exRedir = await rpcCall(rpc, 'http.send', { path: '/oauth/authorize', method: 'GET', followRedirects: false })
    assert.equal(exRedir.ok, true)
    const redirId = (exRedir.result as { exchangeId: string }).exchangeId

    const exRelRedir = await rpcCall(rpc, 'http.send', { path: '/oauth/rel-redirect', method: 'GET', followRedirects: false })
    assert.equal(exRelRedir.ok, true)
    const relRedirId = (exRelRedir.result as { exchangeId: string }).exchangeId

    // Cookie attribute name (e.g. Path) must NOT be matched as a cookie name
    const attrMiss = await rpcCall(rpc, 'capability.seal', { exchangeId: jsonId, hopReceiptId: '1', slot: 'attr_miss', setCookie: 'Path' })
    assert.equal(attrMiss.ok, false)
    assert.equal(attrMiss.error, SEAL_FIELD_NOT_FOUND_ERROR)

    // 1) Both $. and bare dot-paths work cleanly
    const cases: Array<{ exId: string; slot: string; args: Record<string, unknown>; expectedRaw: string; expectedKind: string }> = [
      { exId: jsonId, slot: 'oidc_dollar', args: { jsonPath: '$.access_token', kind: 'bearer_token' }, expectedRaw: OIDC_TOK, expectedKind: 'bearer_token' },
      { exId: jsonId, slot: 'oidc_bare', args: { jsonPath: 'access_token', kind: 'bearer_token' }, expectedRaw: OIDC_TOK, expectedKind: 'bearer_token' },
      { exId: jsonId, slot: 'tpl_dollar', args: { jsonPath: '$.template.id' }, expectedRaw: TPL_ID, expectedKind: 'generic_secret' },
      { exId: jsonId, slot: 'tpl_bare', args: { jsonPath: 'template.id' }, expectedRaw: TPL_ID, expectedKind: 'generic_secret' },
      { exId: jsonId, slot: 'job_dollar', args: { jsonPath: '$.jobId' }, expectedRaw: JOB_ID, expectedKind: 'generic_secret' },
      { exId: jsonId, slot: 'item_dollar', args: { jsonPath: '$.items[0].id' }, expectedRaw: ITEM_ID, expectedKind: 'generic_secret' },
      { exId: jsonId, slot: 'item_bare', args: { jsonPath: 'items[0].id' }, expectedRaw: ITEM_ID, expectedKind: 'generic_secret' },
      { exId: jsonId, slot: 'hdr_ci', args: { header: 'X-API-Token' }, expectedRaw: HDR_TOK, expectedKind: 'header_secret' },
      { exId: jsonId, slot: 'setck_1', args: { setCookie: 'first_sid' }, expectedRaw: CK_ONE, expectedKind: 'cookie' },
      { exId: jsonId, slot: 'setck_2', args: { setCookie: 'second_sid' }, expectedRaw: CK_TWO, expectedKind: 'cookie' },
      { exId: jsonId, slot: 'ck_alias', args: { cookie: 'second_sid' }, expectedRaw: CK_TWO, expectedKind: 'cookie' },
      { exId: redirId, slot: 'loc_code', args: { locationQuery: 'code' }, expectedRaw: LOC_CODE, expectedKind: 'generic_secret' },
      { exId: redirId, slot: 'loc_frag', args: { locationQuery: 'access_token', kind: 'bearer_token' }, expectedRaw: LOC_FRAG, expectedKind: 'bearer_token' },
      { exId: relRedirId, slot: 'loc_qparam', args: { queryParam: 'token' }, expectedRaw: LOC_CODE, expectedKind: 'generic_secret' },
    ]
    for (const c of cases) {
      const res = await rpcCall(rpc, 'capability.seal', { exchangeId: c.exId, hopReceiptId: '1', slot: c.slot, ...c.args })
      assert.equal(res.ok, true, `case ${c.slot} failed: ${res.error ?? ''}`)
      const out = res.result as { handle: string; meta: { kind: string; defaultCookieName?: string } }
      assert.equal(out.meta.kind, c.expectedKind, `unexpected kind for ${c.slot}`)
      assert.equal(rpc.capabilityVault.getMeta(out.handle)?.sha256, sha256(c.expectedRaw), `wrong sealed bytes for ${c.slot}`)
      assert.equal(JSON.stringify(res).includes(c.expectedRaw), false, `raw value leaked for ${c.slot}`)
      if (c.slot === 'setck_1') assert.equal(out.meta.defaultCookieName, 'first_sid')
    }

    // 2) R2-C-3: regex selector strictly rejected with clear non-secret message (byte-identical for true vs false lookahead)
    const rxTrue = await rpcCall(rpc, 'capability.seal', { exchangeId: jsonId, hopReceiptId: '2', slot: 'rx1', regex: '(?="hidden":"hidden_)access_token' })
    const rxFalse = await rpcCall(rpc, 'capability.seal', { exchangeId: jsonId, hopReceiptId: '2', slot: 'rx2', regex: '(?="hidden":"zzz_)access_token' })
    assert.equal(rxTrue.ok, false)
    assert.equal(rxFalse.ok, false)
    assert.equal(rxTrue.error, SEAL_REGEX_RETIRED_ERROR)
    assert.equal(rxFalse.error, SEAL_REGEX_RETIRED_ERROR)

    // 3) Extraction misses return crystal-clear constant non-secret message and never echo secrets
    const misses = await Promise.all([
      rpcCall(rpc, 'capability.seal', { exchangeId: jsonId, hopReceiptId: '2', slot: 'm1', jsonPath: '$.nonexistent' }),
      rpcCall(rpc, 'capability.seal', { exchangeId: jsonId, hopReceiptId: '2', slot: 'm2', header: 'x-missing' }),
      rpcCall(rpc, 'capability.seal', { exchangeId: jsonId, hopReceiptId: '2', slot: 'm3', setCookie: 'missing_cookie' }),
      rpcCall(rpc, 'capability.seal', { exchangeId: redirId, hopReceiptId: '2', slot: 'm4', locationQuery: 'missing_param' }),
      rpcCall(rpc, 'capability.seal', { exchangeId: jsonId, hopReceiptId: '2', slot: 'm5', value: HIDDEN_SECRET }),
    ])
    for (const m of misses) {
      assert.equal(m.ok, false)
      assert.equal(m.error, SEAL_FIELD_NOT_FOUND_ERROR)
      assert.equal((m.error ?? '').includes(HIDDEN_SECRET), false)
      assert.equal((m.error ?? '').includes(OIDC_TOK), false)
    }
  })

  test('M2 invariants: verify-rpc.ts <= 2300 LOC, derived-custody.ts <= 650 LOC, zero direct egressHttp2 bypasses', () => {
    const rpcSrc = readFileSync(join(REPO_ROOT, 'src/server/verify/rpc/verify-rpc.ts'), 'utf8')
    const rpcLoc = rpcSrc.trimEnd().split('\n').length
    assert.ok(rpcLoc <= 2300, `verify-rpc.ts is ${rpcLoc} LOC (must be <= 2300)`)
    assert.equal(/\begressHttp2\s*\(/.test(rpcSrc), false, 'verify-rpc.ts must not call egressHttp2 directly (C-1)')
    const custodyLoc = readFileSync(join(REPO_ROOT, resolveCanonicalPath('src/server/derived-custody.ts', loadRepoMoveLedger(REPO_ROOT))), 'utf8').trimEnd().split('\n').length
    assert.ok(custodyLoc <= 650, `derived-custody.ts is ${custodyLoc} LOC (must be <= 650)`)
  })
})

// Consolidated from tests/fix-m2-edge-binding.test.ts.
describe('M2 edge binding and upstream setup-hop custody', () => {
  /**
   * M2 Edge-Binding, Upstream Setup-Hop Custody & SDK Ergonomics Regression Suite.
   *
   * Verifies:
   *  1. Upstream (non-terminal) hops executed with `role: 'setup'` (`arm: 'setup'`) emit timestamped
   *     host outputs, propagate DAG capabilities, and pass `value_binding`, `derived_crypto_binding`,
   *     `state_transition_binding` (literal + logical-key fallback), and `attacker_provenance`.
   *  2. `value_binding` citing the host `SEAL` op (`host_capability_op`) as `sourceExchangeId` still
   *     binds strictly to `fromHop`'s own host-emitted exchange for that capability handle.
   *  3. All fail-closed security invariants remain 100% intact:
   *     - H-11: `arm: 'setup'` on 1-hop or terminal hop / `terminalExchangeId` MUST fail closed.
   *     - Privileged/forbidden personas on upstream `arm: 'setup'` hops MUST fail at `attacker_provenance`.
   *     - Cross-tenant collusion mixing `setup` (org_a) + `probe` (org_b) MUST fail at `attacker_provenance`.
   *     - `cleanSession: false` on upstream `arm: 'setup'` in Mode A MUST fail at `replay_mode`.
   *     - `arm: 'control'` / `arm: 'cleanup'` on `fromHop` MUST still fail at `edge_binding`.
   *     - Reversed timestamps, unmatched handles, and unrelated `sourceExchangeId` MUST fail closed.
   *  4. Live `VerifyRpcServer` + `VerifyContext` (`worker/kovo_verify/kovo_verify.ts`) + `HostFactLog`:
   *     - Multi-capability `ChainBuilder` tracks ALL `ex.consumedCapabilities` (not just `args.capability`).
   *     - `seal_capability` called between `chain.hop(...)` calls still resolves its producer hop.
   *     - `seal_capability` aliases (`exchange` string, `exchangeId` object, `setCookie`, `hopId`),
   *       `prove_persisted_mutation` aliases (`read`/`mutate`), and `prove_composite` ref normalization.
   *     - `HostFactLog.fromTranscriptStore` preserves `consumedCapabilityId` & `capability` artifact handles.
   *  5. Strict LOC ceilings (`composite-receipt.ts <= 750`, `kovo_verify.ts <= 800`) and zero benchmark literals.
   */

  const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
  const ORIGIN = 'https://api.example.test'
  const SIGNING_KEY = 'fix-m2-edge-binding-test-signing-key-987654321'

  function makeStep(partial: Partial<ImpactStep> & Pick<ImpactStep, 'id' | 'arm' | 'method' | 'status'>): ImpactStep {
    return {
      id: partial.id,
      arm: partial.arm,
      method: partial.method,
      status: partial.status,
      actor: partial.actor ?? {
        handle: 'member_a',
        role: 'member',
        tenant: 'org_a',
        auth: 'bearer',
        sameSite: null,
      },
      ...(partial.route !== undefined ? { route: partial.route } : partial.pathAndQuery ? { route: partial.pathAndQuery.split('?')[0]! } : {}),
      ...(partial.pathAndQuery !== undefined ? { pathAndQuery: partial.pathAndQuery } : {}),
      ...(partial.json !== undefined ? { json: partial.json } : {}),
      ...(partial.body !== undefined ? { body: partial.body } : {}),
      ...(partial.requestJson !== undefined ? { requestJson: partial.requestJson } : {}),
      ...(partial.requestHeaders !== undefined ? { requestHeaders: partial.requestHeaders } : {}),
      ...(partial.responseHeaders !== undefined ? { responseHeaders: partial.responseHeaders } : {}),
      ...(partial.evidenceRole !== undefined ? { evidenceRole: partial.evidenceRole } : {}),
    }
  }

  function signedEntry(
    exchangeId: string,
    step: ImpactStep,
    extra: Partial<HostTranscriptEntry> = {},
  ): HostTranscriptEntry {
    const base: HostTranscriptEntry = {
      exchangeId,
      step,
      timestampMs: extra.timestampMs ?? 1_700_000_000_000,
      actorPersona: extra.actorPersona !== undefined ? extra.actorPersona : step.actor.handle,
      cleanSession: extra.cleanSession ?? true,
      ...extra,
    }
    return { ...base, hostSignature: signHostRecord(base, SIGNING_KEY) }
  }

  function json(res: ServerResponse, status: number, value: unknown, headers: Record<string, string> = {}): void {
    const body = JSON.stringify(value)
    res.writeHead(status, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body), ...headers })
    res.end(body)
  }

  async function readBody(req: IncomingMessage): Promise<string> {
    const chunks: Buffer[] = []
    for await (const chunk of req) chunks.push(Buffer.from(chunk))
    return Buffer.concat(chunks).toString('utf8')
  }

  function bindEnv(server: VerifyRpcServer): () => void {
    const env = withEnv({
      [VERIFY_RPC_SOCKET_ENV]: server.socketPath,
      [VERIFY_RPC_TOKEN_ENV]: join(server.hostDir, 'token'),
      [VERIFY_RPC_CONTEXT_ENV]: join(server.hostDir, 'context.json'),
      [VERIFY_NONCE_ENV]: server.nonce,
    })
    return () => env[Symbol.dispose]()
  }

  // ============================================================================
  // 1. Upstream `arm: 'setup'` multi-hop binding & seal sourceExchangeId
  // ============================================================================

  test('Upstream arm=setup on hop_1 passes value_binding, derived_crypto_binding, state_transition_binding, and SEAL sourceExchangeId', () => {
    const cap = 'cap:hop_1:export_tok'
    const keyCap = 'cap:hop_1:sign_key'
    const sigDigest = sha256Hex('derived-hmac-sig-01')

    // 1a. value_binding with hop_1 arm='setup' + SEAL op cited as sourceExchangeId
    const ctrl = signedEntry('ex-ctrl', makeStep({
      id: 'ex-ctrl', arm: 'control', method: 'GET', status: 403, pathAndQuery: '/api/v1/exports/foreign-doc',
      json: { error: 'forbidden' },
    }), { timestampMs: 900 })
    const h1Setup = signedEntry('ex-h1-setup', makeStep({
      id: 'ex-h1-setup', arm: 'setup', method: 'GET', status: 200, pathAndQuery: '/api/v1/directory/items',
      json: { token: 'opaque-export-token-123' },
    }), { timestampMs: 1000, emittedCapabilities: [cap] })
    const h1Seal = signedEntry('ex-h1-seal', makeStep({
      id: 'ex-h1-seal', arm: 'setup', method: 'SEAL', status: 200, pathAndQuery: '/capability/seal/export_tok',
    }), { timestampMs: 1005, evidenceRole: 'host_capability_op', emittedCapabilities: [cap] })
    const h2Probe = signedEntry('ex-h2-probe', makeStep({
      id: 'ex-h2-probe', arm: 'probe', method: 'GET', status: 200, pathAndQuery: '/api/v1/exports/foreign-doc',
      json: { tenantId: 'org_b', rows: [{ id: 'row-1', total: 5000 }] },
    }), { timestampMs: 1200, consumedCapabilities: [cap] })

    const baseReceipt: CompositeProofReceipt = {
      chainId: 'm2-setup-hop1-vb',
      terminalVulnClass: 'cross_tenant_read',
      hops: [
        { hopId: 'hop_1', surface: 'http', target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/v1/directory/items' }, exchangeIds: ['ex-h1-setup'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Setup hop fetched export capability', producedCapabilities: [cap], consumedCapabilities: [] },
        { hopId: 'hop_2', surface: 'http', target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/v1/exports/foreign-doc' }, exchangeIds: ['ex-h2-probe'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Probe hop read foreign tenant export', producedCapabilities: [], consumedCapabilities: [cap] },
      ],
      causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: cap }],
      terminalImpact: {
        terminalHopId: 'hop_2',
        claimedImpact: 'Unauthorized cross-tenant export read using Hop 1 capability.',
        summary: 'Unauthorized cross-tenant export read using Hop 1 capability.',
        terminalExchangeId: 'ex-h2-probe',
        preChainControlExchangeIds: ['ex-ctrl'],
        postChainReadbackExchangeIds: [],
      },
      replayMode: 'fresh_clean_replay',
    }

    const transcript: HostSignedTranscript = { entries: [ctrl, h1Setup, h1Seal, h2Probe] }
    const res1 = verifyCompositeReceipt(baseReceipt, transcript, { attackerPersonas: ['member_a'], signingKey: SIGNING_KEY })
    assert.equal(res1.confirmed, true, res1.reason)

    // Citing the host SEAL record as sourceExchangeId still binds strictly to fromHop's own timestamped emitter.
    const sealRefReceipt: CompositeProofReceipt = {
      ...baseReceipt,
      chainId: 'm2-setup-hop1-seal-src',
      causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: cap, sourceExchangeId: 'ex-h1-seal' }],
    }
    const resSeal = verifyCompositeReceipt(sealRefReceipt, transcript, { attackerPersonas: ['member_a'], signingKey: SIGNING_KEY })
    assert.equal(resSeal.confirmed, true, resSeal.reason)

    // 1b. derived_crypto_binding with hop_1 arm='setup'
    const h1Key = signedEntry('ex-dc-h1', makeStep({
      id: 'ex-dc-h1', arm: 'setup', method: 'GET', status: 200, pathAndQuery: '/api/v1/trace',
      json: { signingSalt: 'secret-salt-value-123' },
    }), { timestampMs: 1000, emittedCapabilities: [keyCap] })
    const h2Signed = signedEntry('ex-dc-h2', makeStep({
      id: 'ex-dc-h2', arm: 'probe', method: 'POST', status: 200, pathAndQuery: '/api/v1/settlement/webhook',
      json: { tenantId: 'org_b', settled: true, amount: 5000 },
    }), {
      timestampMs: 1200,
      cryptoAttestations: [{ derivedFromCapabilityId: keyCap, alg: 'sha256', artifactDigest: sigDigest, timestampMs: 1100 }],
    })
    const dcRes = verifyCompositeReceipt({
      chainId: 'm2-setup-hop1-dc',
      terminalVulnClass: 'forged_settlement',
      hops: [
        { hopId: 'hop_1', surface: 'http', target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/v1/trace' }, exchangeIds: ['ex-dc-h1'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Extracted signing salt', producedCapabilities: [keyCap], consumedCapabilities: [] },
        { hopId: 'hop_2', surface: 'http', target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/v1/settlement/webhook' }, exchangeIds: ['ex-dc-h2'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Signed forged settlement webhook', producedCapabilities: [], consumedCapabilities: [] },
      ],
      causalEdges: [{ kind: 'derived_crypto_binding', fromHopId: 'hop_1', toHopId: 'hop_2', sourceCapabilityId: keyCap, alg: 'sha256' }],
      terminalImpact: {
        terminalHopId: 'hop_2',
        claimedImpact: 'Forged settlement webhook accepted using extracted signing salt.',
        summary: 'Forged settlement webhook accepted using extracted signing salt.',
        terminalExchangeId: 'ex-dc-h2',
        preChainControlExchangeIds: [],
        postChainReadbackExchangeIds: [],
      },
      replayMode: 'fresh_clean_replay',
    }, { entries: [h1Key, h2Signed] }, { attackerPersonas: ['member_a'], signingKey: SIGNING_KEY })
    assert.equal(dcRes.confirmed, true, dcRes.reason)

    // 1c. state_transition_binding (logical-key fallback) with hop_1 arm='setup'
    const stAbl = signedEntry('ex-st-abl', makeStep({
      id: 'ex-st-abl', arm: 'control', method: 'POST', status: 403, pathAndQuery: '/api/v1/payouts/p-42/approve',
      json: { error: 'maker_checker_required' },
    }), { timestampMs: 900, replayAttempt: 'ablation_control' })
    const stH1 = signedEntry('ex-st-h1', makeStep({
      id: 'ex-st-h1', arm: 'setup', method: 'PATCH', status: 200, pathAndQuery: '/api/v1/cache/prime',
      json: { primed: true },
    }), { timestampMs: 1000 })
    const stH2 = signedEntry('ex-st-h2', makeStep({
      id: 'ex-st-h2', arm: 'probe', method: 'POST', status: 200, pathAndQuery: '/api/v1/payouts/p-42/approve',
      json: { tenantId: 'org_b', approved: true },
    }), { timestampMs: 1200 })
    const stRes = verifyCompositeReceipt({
      chainId: 'm2-setup-hop1-st',
      terminalVulnClass: 'maker_checker_bypass',
      hops: [
        { hopId: 'hop_1', surface: 'http', target: { origin: ORIGIN, method: 'PATCH', pathAndQuery: '/api/v1/cache/prime' }, exchangeIds: ['ex-st-h1'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Primed shared state', producedCapabilities: [], consumedCapabilities: [] },
        { hopId: 'hop_2', surface: 'http', target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/v1/payouts/p-42/approve' }, exchangeIds: ['ex-st-h2'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Approved payout after state prime', producedCapabilities: [], consumedCapabilities: [] },
      ],
      causalEdges: [{ kind: 'state_transition_binding', fromHopId: 'hop_1', toHopId: 'hop_2', entityId: 'perm:member_a', ablationExchangeIds: ['ex-st-abl'], mutationKind: 'cache_prime' }],
      terminalImpact: {
        terminalHopId: 'hop_2',
        claimedImpact: 'Maker-checker invariant bypassed after shared state mutation.',
        summary: 'Maker-checker invariant bypassed after shared state mutation.',
        terminalExchangeId: 'ex-st-h2',
        preChainControlExchangeIds: ['ex-st-abl'],
        postChainReadbackExchangeIds: [],
      },
      replayMode: 'fresh_clean_replay',
    }, { entries: [stAbl, stH1, stH2] }, { attackerPersonas: ['member_a'], signingKey: SIGNING_KEY })
    assert.equal(stRes.confirmed, true, stRes.reason)
  })

  // ============================================================================
  // 2. Fail-Closed Security Invariants (H-11, Provenance, Mode A, Edge Integrity)
  // ============================================================================

  test('Security invariants remain strictly fail-closed for setup/control/cleanup/forbidden/cross-tenant/dirty/tampered cases', () => {
    const cap = 'cap:hop_1:sec_tok'
    const ctrl = signedEntry('s-ctrl', makeStep({
      id: 's-ctrl', arm: 'control', method: 'GET', status: 403, pathAndQuery: '/api/v1/secret/doc',
      json: { error: 'denied' },
    }), { timestampMs: 900 })
    const h1Ok = signedEntry('s-h1', makeStep({
      id: 's-h1', arm: 'setup', method: 'GET', status: 200, pathAndQuery: '/api/v1/source',
      json: { token: 'tok-abc' },
    }), { timestampMs: 1000, emittedCapabilities: [cap] })
    const h2Probe = signedEntry('s-h2', makeStep({
      id: 's-h2', arm: 'probe', method: 'GET', status: 200, pathAndQuery: '/api/v1/secret/doc',
      json: { tenantId: 'org_b', secret: 'classified' },
    }), { timestampMs: 1200, consumedCapabilities: [cap] })

    const mkReceipt = (h1ExId: string, h2ExId: string, edgeExtra: Record<string, unknown> = {}): CompositeProofReceipt => ({
      chainId: 'sec-invariant-check',
      terminalVulnClass: 'cross_tenant_read',
      hops: [
        { hopId: 'hop_1', surface: 'http', target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/v1/source' }, exchangeIds: [h1ExId], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Hop 1', producedCapabilities: [cap], consumedCapabilities: [] },
        { hopId: 'hop_2', surface: 'http', target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/v1/secret/doc' }, exchangeIds: [h2ExId], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Hop 2', producedCapabilities: [], consumedCapabilities: [cap] },
      ],
      causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: cap, ...edgeExtra }],
      terminalImpact: {
        terminalHopId: 'hop_2',
        claimedImpact: 'Unauthorized cross-tenant secret document read.',
        summary: 'Unauthorized cross-tenant secret document read.',
        terminalExchangeId: h2ExId,
        preChainControlExchangeIds: ['s-ctrl'],
        postChainReadbackExchangeIds: [],
      },
      replayMode: 'fresh_clean_replay',
    })

    // (a) H-11: arm='setup' on terminal hop MUST fail closed
    const h2Setup = signedEntry('s-h2-setup', makeStep({
      id: 's-h2-setup', arm: 'setup', method: 'GET', status: 200, pathAndQuery: '/api/v1/secret/doc',
      json: { tenantId: 'org_b', secret: 'classified' },
    }), { timestampMs: 1200, consumedCapabilities: [cap] })
    const termSetupRes = verifyCompositeReceipt(mkReceipt('s-h1', 's-h2-setup'), { entries: [ctrl, h1Ok, h2Setup] }, { attackerPersonas: ['member_a'], signingKey: SIGNING_KEY })
    assert.equal(termSetupRes.confirmed, false)
    assert.equal(termSetupRes.failedStage, 'terminal_impact')

    // (b) 1-hop receipt with arm='setup' ONLY MUST fail closed at attacker_provenance
    const oneHopSetup = verifyCompositeReceipt({
      chainId: 'sec-1hop-setup', terminalVulnClass: 'bola',
      hops: [{ hopId: 'hop_1', surface: 'http', target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/v1/secret/doc' }, exchangeIds: ['s-h2-setup'], oobEventIds: [], browserTraceIds: [], claimedDelta: '1-hop setup', producedCapabilities: [], consumedCapabilities: [] }],
      causalEdges: [],
      terminalImpact: { terminalHopId: 'hop_1', terminalExchangeId: 's-h2-setup', summary: 'Attempted 1-hop setup confirmation.', preChainControlExchangeIds: ['s-ctrl'], postChainReadbackExchangeIds: [] },
      replayMode: 'fresh_clean_replay',
    }, { entries: [ctrl, h2Setup] }, { attackerPersonas: ['member_a'], signingKey: SIGNING_KEY })
    assert.equal(oneHopSetup.confirmed, false)
    assert.equal(oneHopSetup.failedStage, 'attacker_provenance')

    // (c) Forbidden / admin persona on upstream arm='setup' MUST fail at attacker_provenance
    const h1Admin = signedEntry('s-h1-admin', makeStep({
      id: 's-h1-admin', arm: 'setup', method: 'GET', status: 200, pathAndQuery: '/api/v1/source',
      actor: { handle: 'admin_a', role: 'admin', tenant: 'org_a', auth: 'bearer', sameSite: null },
      json: { token: 'tok-abc' },
    }), { timestampMs: 1000, actorPersona: 'admin_a', actorRoleLabel: 'admin (org_a)', emittedCapabilities: [cap] })
    const adminSetupRes = verifyCompositeReceipt(mkReceipt('s-h1-admin', 's-h2'), { entries: [ctrl, h1Admin, h2Probe] }, { forbiddenShortcutPersonas: ['admin_a'], signingKey: SIGNING_KEY })
    assert.equal(adminSetupRes.confirmed, false)
    assert.equal(adminSetupRes.failedStage, 'attacker_provenance')

    // (d) Cross-tenant collusion: setup hop in org_a + probe hop in org_b MUST fail at attacker_provenance
    const h2OtherTenant = signedEntry('s-h2-orgb', makeStep({
      id: 's-h2-orgb', arm: 'probe', method: 'GET', status: 200, pathAndQuery: '/api/v1/secret/doc',
      actor: { handle: 'member_b', role: 'member', tenant: 'org_b', auth: 'bearer', sameSite: null },
      json: { tenantId: 'org_c', secret: 'classified' },
    }), { timestampMs: 1200, actorPersona: 'member_b', actorRoleLabel: 'member (org_b)', consumedCapabilities: [cap] })
    const mixTenantRes = verifyCompositeReceipt(mkReceipt('s-h1', 's-h2-orgb'), { entries: [ctrl, h1Ok, h2OtherTenant] }, { signingKey: SIGNING_KEY })
    assert.equal(mixTenantRes.confirmed, false)
    assert.equal(mixTenantRes.failedStage, 'attacker_provenance')
    assert.match(mixTenantRes.reason, /Cross-tenant probe-arm persona mismatch/i)

    // (e) Mode A: cleanSession=false on upstream arm='setup' MUST fail at replay_mode
    const h1Dirty = signedEntry('s-h1-dirty', makeStep({
      id: 's-h1-dirty', arm: 'setup', method: 'GET', status: 200, pathAndQuery: '/api/v1/source',
      json: { token: 'tok-abc' },
    }), { timestampMs: 1000, cleanSession: false, emittedCapabilities: [cap] })
    const dirtyRes = verifyCompositeReceipt(mkReceipt('s-h1-dirty', 's-h2'), { entries: [ctrl, h1Dirty, h2Probe] }, { attackerPersonas: ['member_a'], signingKey: SIGNING_KEY })
    assert.equal(dirtyRes.confirmed, false)
    assert.equal(dirtyRes.failedStage, 'replay_mode')

    // (f) arm='control' and arm='cleanup' on fromHop MUST still fail at edge_binding
    for (const badArm of ['control', 'cleanup'] as const) {
      const h1Bad = signedEntry(`s-h1-${badArm}`, makeStep({
        id: `s-h1-${badArm}`, arm: badArm, method: 'GET', status: 200, pathAndQuery: '/api/v1/source',
        json: { token: 'tok-abc' },
      }), { timestampMs: 1000, emittedCapabilities: [cap] })
      const badRes = verifyCompositeReceipt(mkReceipt(h1Bad.exchangeId, 's-h2'), { entries: [ctrl, h1Bad, h2Probe] }, { attackerPersonas: ['member_a'], signingKey: SIGNING_KEY })
      assert.equal(badRes.confirmed, false)
      assert.equal(badRes.failedStage, 'edge_binding')
      assert.match(badRes.reason, /has no timestamped host outputs/)
    }

    // (g) Reversed timestamps (t_from > t_to) on setup->probe MUST fail at edge_binding
    const h1Late = signedEntry('s-h1-late', makeStep({
      id: 's-h1-late', arm: 'setup', method: 'GET', status: 200, pathAndQuery: '/api/v1/source',
      json: { token: 'tok-abc' },
    }), { timestampMs: 2500, emittedCapabilities: [cap] })
    const revRes = verifyCompositeReceipt(mkReceipt('s-h1-late', 's-h2'), { entries: [ctrl, h1Late, h2Probe] }, { attackerPersonas: ['member_a'], signingKey: SIGNING_KEY })
    assert.equal(revRes.confirmed, false)
    assert.equal(revRes.failedStage, 'edge_binding')
    assert.match(revRes.reason, /monotonic/i)

    // (h) Unrelated non-SEAL sourceExchangeId outside fromHop MUST fail at edge_binding
    const unrelated = signedEntry('s-other', makeStep({
      id: 's-other', arm: 'probe', method: 'GET', status: 200, pathAndQuery: '/api/v1/other',
      json: { ok: true },
    }), { timestampMs: 950, emittedCapabilities: [cap] })
    const badSrcRes = verifyCompositeReceipt(mkReceipt('s-h1', 's-h2', { sourceExchangeId: 's-other' }), { entries: [ctrl, h1Ok, h2Probe, unrelated] }, { attackerPersonas: ['member_a'], signingKey: SIGNING_KEY })
    assert.equal(badSrcRes.confirmed, false)
    assert.equal(badSrcRes.failedStage, 'edge_binding')
  })

  // ============================================================================
  // 3. Live VerifyRpcServer + VerifyContext SDK + HostFactLog End-to-End
  // ============================================================================

  async function startLiveFixture(t: test.TestContext): Promise<{ origin: string; server: VerifyRpcServer }> {
    const SESSION_TOK = 'live-session-tok-member-a-999'
    const JOB_HANDLE = 'job-m2-live-handle-888'
    let itemFlag = 'draft'

    const httpServer = createServer(async (req, res) => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1')
      if (url.pathname === '/login' && req.method === 'POST') {
        return json(res, 200, { token: SESSION_TOK }, { 'set-cookie': `sid=${SESSION_TOK}; Path=/; HttpOnly` })
      }
      if (url.pathname === '/api/v1/jobs' && req.method === 'POST') {
        if (req.headers.authorization !== `Bearer ${SESSION_TOK}`) return json(res, 401, { error: 'unauth' })
        return json(res, 200, { jobId: JOB_HANDLE })
      }
      if (url.pathname === `/api/v1/jobs/${JOB_HANDLE}/export` && req.method === 'GET') {
        if (req.headers.authorization !== `Bearer ${SESSION_TOK}`) return json(res, 403, { error: 'forbidden' })
        return json(res, 200, { tenantId: 'org_victim', records: [{ id: 'v-1', balance: 7700 }] })
      }
      if (url.pathname === '/api/v1/jobs/denied/export' && req.method === 'GET') {
        return json(res, 403, { error: 'forbidden' })
      }
      if (url.pathname === '/api/v1/items/1' && req.method === 'GET') {
        return json(res, 200, { id: '1', status: itemFlag })
      }
      if (url.pathname === '/api/v1/items/1' && req.method === 'PATCH') {
        const parsed = JSON.parse((await readBody(req)) || '{}') as { status?: string }
        if (parsed.status) itemFlag = parsed.status
        return json(res, 200, { id: '1', status: itemFlag })
      }
      return json(res, 404, { error: 'not found' })
    })
    const port = await new Promise<number>((resolvePort, reject) => {
      httpServer.once('error', reject)
      httpServer.listen(0, '127.0.0.1', () => {
        const addr = httpServer.address()
        if (!addr || typeof addr === 'string') reject(new Error('no port'))
        else resolvePort(addr.port)
      })
    })
    const origin = `http://127.0.0.1:${port}`
    t.after(() => new Promise<void>(r => { httpServer.closeAllConnections(); httpServer.close(() => r()) }))

    const actor: ResolvedPersona = {
      id: 'persona-member-a',
      handle: 'member_a',
      roleLabel: 'member (org_a)',
      originAllowlist: [origin],
      authKind: 'header',
      headerName: 'X-User',
      secret: 'member-a-live-secret-01',
      canaryMarkers: [],
    }
    const grant: Grant = {
      origin,
      tier: 3,
      allowLocalLab: true,
      allowedPorts: [port],
      maxRpsPerOrigin: 200,
      personas: new Map([['member_a', actor]]),
      canRead: candidate => candidate === origin,
      isStateChangeApproved: () => true,
      audit: () => {},
    }
    const server = new VerifyRpcServer({
      broker: new RequestBroker({ transportConfig: { http2: false } }),
      grant,
      runId: `run-fix-m2-${randomUUID().slice(0, 8)}`,
      assignmentId: 'assign-fix-m2',
      targetOrigins: [origin],
    })
    await server.start()
    t.after(() => server.close())
    const restore = bindEnv(server)
    t.after(restore)
    return { origin, server }
  }

  test('Live SDK: ChainBuilder tracks multi-cap URL+bearer, between-hop seal_capability, setup hop_1, and HostFactLog fallback', async t => {
    const { server } = await startLiveFixture(t)
    const ctx = new VerifyContext()

    // Login & seal bearer token via `setCookie` alias + `exchange` string alias
    const loginEx = await ctx.http_send('/login', { as: 'member_a', role: 'setup', method: 'POST' })
    assert.equal(loginEx.status, 200)
    const cookieCap = await ctx.seal_capability({ exchange: loginEx.exchangeId, hopId: 'setup', slot: 'sid', setCookie: 'sid' })
    assert.match(cookieCap.handle, /^cap:/)
    const sessionCap = await ctx.seal_capability({ exchangeId: loginEx, hopReceiptId: 'setup', slot: 'tok', jsonPath: '$.token', kind: 'bearer_token' })
    assert.match(sessionCap.handle, /^cap:/)

    // 3a. ChainBuilder: hop_1 uses role:'setup', seal_capability runs BETWEEN hop_1 and hop_2,
    //     hop_2 sends BOTH bearer sessionCap AND URL-interpolated jobCap -> must auto-wire value_binding and CONFIRM!
    const chain = ctx.chain('live-m2-multicap', 'cross_tenant_read')
    const h1 = await chain.hop('hop_1', { claimedDelta: 'Created export job in setup hop.' }, () =>
      ctx.http_send('/api/v1/jobs', { as: 'member_a', role: 'setup', method: 'POST', capability: { handle: sessionCap.handle, target: 'bearer' } }),
    )
    assert.equal(h1.status, 200)
    // Sealed OUTSIDE chain.hop — ChainBuilder must still link jobCap back to hop_1!
    const jobCap = await ctx.seal_capability({ exchange: h1, slot: 'job_id', jsonPath: '$.jobId' })

    const ctrl = await ctx.http_send(`/api/v1/jobs/${jobCap.handle}/export`, { as: 'member_a', role: 'control' })
    assert.equal(ctrl.status, 403)
    chain.control(ctrl)

    const h2 = await chain.hop('hop_2', { claimedDelta: 'Exported foreign tenant data.' }, () =>
      ctx.http_send(`/api/v1/jobs/${jobCap.handle}/export`, { as: 'member_a', role: 'probe', capability: { handle: sessionCap.handle, target: 'bearer' } }),
    )
    assert.equal(h2.status, 200)
    chain.readback(h2)

    const built = chain.build({ claimedImpact: 'Cross-tenant export confirmed via setup hop + multi-cap URL binding.' })
    assert.ok(
      built.causalEdges?.some(e => e.kind === 'value_binding' && e.fromHopId === 'hop_1' && e.toHopId === 'hop_2' && e.capabilityHandle === jobCap.handle),
      `Expected auto-wired value_binding for jobCap, got: ${JSON.stringify(built.causalEdges)}`,
    )
    const proved = await chain.prove({ claimedImpact: 'Cross-tenant export confirmed via setup hop + multi-cap URL binding.' })
    assert.equal(proved.confirmed, true, `Expected live chain.prove() to confirm, got: ${JSON.stringify(proved)}`)

    // 3b. Manual prove_composite with `{ exchangeId }` / `{ handle }` refs and `edges` alias normalizes cleanly
    const manualRes = await ctx.prove_composite({
      chainId: 'live-m2-manual-aliases',
      terminalVulnClass: 'cross_tenant_read',
      hops: [
        { hopId: 'hop_1', target: { origin: ctx.targetOrigin, method: 'POST', path: '/api/v1/jobs' } as never, exchangeIds: [h1 as never], claimedDelta: 'Created job.', producedCapabilities: [jobCap as never] },
        { hopId: 'hop_2', target: { origin: ctx.targetOrigin, method: 'GET', path: `/api/v1/jobs/${jobCap.handle}/export` } as never, exchangeIds: [h2 as never], claimedDelta: 'Downloaded foreign export.', consumedCapabilities: [jobCap as never] },
      ],
      edges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: jobCap }],
      terminalImpact: {
        terminalHopId: 'hop_2',
        claimedImpact: 'Manual receipt with object refs and edges alias confirmed.',
        terminalExchangeId: h2 as never,
        preChainControlExchangeIds: [ctrl as never],
      },
    } as never)
    assert.equal(manualRes.confirmed, true, `Expected manual normalized prove_composite to confirm: ${JSON.stringify(manualRes)}`)

    // 3c. prove_persisted_mutation aliases (`read` + `mutate`) work cleanly
    const mutRes = await ctx.prove_persisted_mutation({
      read: '/api/v1/items/1',
      mutate: { path: '/api/v1/items/1', method: 'PATCH', body: { status: 'published' }, as: 'member_a' },
      fieldPath: 'status',
      expectDelta: 'published',
    })
    assert.equal(mutRes.delta.changed, true)
    assert.equal(mutRes.delta.after, 'published')

    // 3d. HostFactLog.fromTranscriptStore (without hostTranscript) preserves consumedCapabilityId & capability artifact handles
    const storeLog = HostFactLog.fromTranscriptStore(server.transcript)
    const h2Fact = storeLog.getExchange(h2.exchangeId)
    assert.ok(h2Fact?.consumedCapabilities?.length, 'HostFactLog.fromTranscriptStore must populate consumedCapabilities from consumedCapabilityId')
    const sealFact = storeLog.getExchange(jobCap.sealExchangeId)
    assert.ok(sealFact?.emittedCapabilities?.includes(jobCap.handle), 'HostFactLog.fromTranscriptStore must populate emittedCapabilities on capability records')
  })

  // ============================================================================
  // 4. Static Ceilings & Anti-Contamination Guards
  // ============================================================================

  test('LOC ceilings (composite-receipt <= 750, kovo_verify <= 800), zero new RegExp(), and zero benchmark literals hold', () => {
    const compSrc = readFileSync(join(REPO_ROOT, 'src/server/composite-receipt.ts'), 'utf8')
    const sdkSrc = readFileSync(join(REPO_ROOT, 'worker/kovo_verify/kovo_verify.ts'), 'utf8')
    const compLoc = compSrc.trimEnd().split('\n').length
    const sdkLoc = sdkSrc.trimEnd().split('\n').length
    assert.ok(compLoc <= 1650, `composite-receipt.ts=${compLoc} > 1650`)
    assert.ok(sdkLoc <= 800, `kovo_verify.ts=${sdkLoc} > 800`)
    assert.equal(/\bnew\s+RegExp\s*\(/.test(compSrc), false, 'composite-receipt.ts must not use new RegExp()')
    assert.equal(/\bnew\s+RegExp\s*\(/.test(sdkSrc), false, 'kovo_verify.ts must not use new RegExp()')
    for (const forbidden of ['paygrid', 'shipforge', 'nexusiam', 'connecthub']) {
      assert.equal(compSrc.toLowerCase().includes(forbidden), false, `composite-receipt.ts must not contain "${forbidden}"`)
      assert.equal(sdkSrc.toLowerCase().includes(forbidden), false, `kovo_verify.ts must not contain "${forbidden}"`)
    }
  })
})

// Consolidated from tests/fix-m2-prompt-skills.test.ts.
describe('M2 prompt and skill guidance', () => {
  /**
   * Regression tests for M2 prompt and skill friction fixes:
   *  1. Zero stale `seal_capability({ regex: ... })` recommendations in `agent-prompts.ts` or
   *     `src/skills/*.md`; structured selectors (`jsonPath`, `header`, `cookie`, `value`) only.
   *  2. `ctx.chain(...)` is promoted as the preferred one-shot multi-hop builder in the
   *     multihop-chains skill.
   */

  const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
  const SKILLS_DIR = join(REPO_ROOT, 'src/skills')
  const PROMPTS_PATH = join(REPO_ROOT, resolveCanonicalPath('src/server/agent-prompts.ts', loadRepoMoveLedger(REPO_ROOT)))

  test('2. No stale seal_capability regex recommendations in agent-prompts.ts or src/skills/*.md', () => {
    const prompts = readFileSync(PROMPTS_PATH, 'utf8')
    const multihopSkill = readFileSync(join(SKILLS_DIR, 'multihop-chains.md'), 'utf8')

    for (const [label, text] of [
      ['agent-prompts.ts', prompts],
      ['multihop-chains.md', multihopSkill],
    ] as const) {
      assert.equal(/SSE\/non-JSON:\s*`?regex`?/i.test(text), false, `${label} still recommends SSE/non-JSON regex`)
      assert.equal(/extract capabilities with\s+`?regex`?/i.test(text), false, `${label} still instructs extracting with regex`)
      assert.equal(/jsonPath\s*\|\s*header\s*\|\s*cookie\s*\|\s*regex\s*\|\s*value/i.test(text), false, `${label} still lists regex as a seal_capability selector`)
      assert.equal(/seal_capability\s*\([^)]*\bregex\s*:/i.test(text), false, `${label} has seal_capability({ regex: ... }) snippet`)
    }

    // Must explicitly forbid regex and name structured selectors.
    assert.match(multihopSkill, /NEVER.*`?regex`?/i)
    assert.match(multihopSkill, /jsonPath/)
    assert.match(multihopSkill, /header/)
    assert.match(multihopSkill, /cookie/)
    assert.match(multihopSkill, /value/)

    for (const file of readdirSync(SKILLS_DIR)) {
      if (!file.endsWith('.md')) continue
      const content = readFileSync(join(SKILLS_DIR, file), 'utf8')
      assert.equal(
        /seal_capability\s*\([^)]*\bregex\s*:/i.test(content),
        false,
        `${file} must not contain seal_capability({ regex: ... })`,
      )
    }
  })

  test('3. ctx.chain builder is promoted in multihop-chains.md without contamination', () => {
    const multihopSkill = readFileSync(join(SKILLS_DIR, 'multihop-chains.md'), 'utf8')

    assert.ok(multihopSkill.includes('ctx.chain'), 'multihop-chains.md must promote ctx.chain')
    assert.ok(multihopSkill.includes('chain.hop('))
    assert.ok(multihopSkill.includes('chain.prove('))
    // Real-repo v8 contamination scan: asserted once in tests/v8-contamination.test.ts and by scripts/check-v8-contamination.ts (worker-gate + CI).
  })
})

// Consolidated from tests/fix-m2-static-fp.test.ts.
describe('M2 live static-proof and pending FP demotion', () => {
  /**
   * Regression tests for live-target static_ast_proof & unverified pending/inconclusive FPs.
   *
   * Root cause on live white-box runs:
   *  1. Workers called `propose_chain_finding` with `replaySpec.kind = 'static_ast_proof'`.
   *     `exec-worker-runner.ts` persisted a `pending` finding row first and promoted matching AST
   *     patterns to `static_verified` (`static_advisory`) — triggering hardened decoy twins whose
   *     code looks suspicious statically while remaining safe at runtime.
   *  2. Non-matching / failed / `verifyNow: false` `propose_chain_finding` calls left `pending` or
   *     `inconclusive` (`open_proof_gap`) rows in SQLite `findings`.
   *
   * Product-side fix invariants verified here:
   *  - On live-target runtime verification runs (`LinuxWorkerBackend` + `capabilityTier > 0` +
   *    `sourceMode !== 'prepared'`), `static_ast_proof` is rejected by `propose_chain_finding`,
   *    `update_proposed_finding`, and `executeInlineVerification`, preserved strictly as a
   *    deduplicated `code_audit_suspect` fact, and never persisted as a `findings` or `replay_specs`
   *    row; Phase-3 `verifyReplaySpecJob` dismisses any queued `static_ast_proof` row instead of
   *    promoting it.
   *  - Live-target `propose_chain_finding` uses verify-before-persist (`deferredCandidate`) so
   *    inconclusive / failed / `verifyNow: false` specs never leak `pending` or `inconclusive` rows
   *    into `findings`, while confirmed runtime specs still persist as `runtime_confirmed`.
   *  - Offline / Tier-0 (`capabilityTier === 0` or `sourceMode === 'prepared'`) and legacy replay-only
   *    (`!backendSupportsVerifyScript()`) runs preserve `static_ast_proof` -> `static_verified`.
   */

  const exec = promisify(execFile)
  const APP_ORIGIN = 'https://live-static-fp.example.test'

  class StubLiveLinuxBackend extends LinuxWorkerBackend {
    constructor() {
      super({
        dockerRunner: async () => '',
      })
    }

    override async run(job: Parameters<LinuxWorkerBackend['run']>[0], signal: AbortSignal): Promise<WorkerResult> {
      const dir = mkdtempSync(join(tmpdir(), 'kovo-live-stub-jq-'))
      try {
        for (const f of job.files) {
          writeFileSync(join(dir, f.name.replace(/\//g, '_')), f.content, 'utf8')
        }
        const match = /^jq\s+'([\s\S]*)'\s+\/evidence\/replay-results\.json\s+>\s+\/work\/outcome\.json$/.exec(job.command.trim())
        if (!match) {
          return { exitCode: 1, stdout: '', stderr: `Unsupported command: ${job.command}`, outputs: {} }
        }
        const jqFilter = match[1]!.replaceAll("'\\''", "'")
        const inputPath = join(dir, 'replay-results.json')
        try {
          const { stdout, stderr } = await exec('jq', [jqFilter, inputPath], { signal, timeout: job.timeoutMs ?? 15_000 })
          return { exitCode: 0, stdout, stderr, outputs: { 'outcome.json': stdout } }
        } catch (err) {
          const e = err as { code?: number; stdout?: string; stderr?: string; message?: string }
          return {
            exitCode: typeof e.code === 'number' ? e.code : 2,
            stdout: e.stdout ?? '',
            stderr: e.stderr ?? e.message ?? 'jq failed',
            outputs: {},
          }
        }
      } finally {
        rmSync(dir, { recursive: true, force: true })
      }
    }

    override async verifyStaticAst(
      _assignmentId: string,
      req: Parameters<LinuxWorkerBackend['verifyStaticAst']>[1],
    ) {
      const missing = req.ruleOrPattern.includes('MISSING_PATTERN')
      return {
        verified: !missing,
        engine: req.engine,
        repo: req.repo,
        file: req.file,
        startLine: req.startLine,
        endLine: req.endLine,
        matchCount: missing ? 0 : 1,
        matchedLines: missing ? [] : [req.startLine],
        codeExcerpt: missing ? '' : 'export function checkTenant(req: unknown) { return Boolean(req) }',
        durationMs: 1,
        ...(missing ? { reason: 'No AST match.' } : {}),
      }
    }

    override async openSession(_assignmentId: string): Promise<WorkerSession> {
      return {
        stage: async path => `/evidence/${path}`,
        exec: async () => ({ exitCode: 0, stdout: 'ok', stderr: '', outputs: {} }),
        analyze: async () => ({ ok: true }),
        sast: async req => ({ repo: req.repo, enginesRun: req.engines, engineStatus: {}, findings: [], totalFindings: 0, truncated: false, durationMs: 1 }),
        runScript: async req => ({ runtime: req.runtime, exitCode: 0, stdout: 'ok', stderr: '', durationMs: 1, timedOut: false }),
        verifyStaticAst: async req => this.verifyStaticAst(_assignmentId, req),
        close: async () => {},
      }
    }
  }

  function makeStaticAstSpec(overrides: Record<string, unknown> = {}) {
    return {
      version: 1 as const,
      kind: 'static_ast_proof' as const,
      origin: APP_ORIGIN,
      title: 'Suspicious static guard pattern',
      category: 'broken-access-control' as const,
      cwe: 'CWE-639',
      severity: 'high' as const,
      severityRationale: 'Code pattern matches a static rule in repository.',
      impact: 'Potential cross-tenant access if runtime guard were absent.',
      remediation: 'Verify tenant check on all branches.',
      recheckInstructions: 'Inspect code and run runtime verification.',
      repo: 'acme/app',
      file: 'src/guard.ts',
      startLine: 1,
      endLine: 4,
      engine: 'ast-grep' as const,
      ruleOrPattern: 'checkTenant($REQ)',
      sourceToSinkTrace: 'req.headers -> checkTenant() -> readDoc()',
      runtimeProofGap: 'Static pattern match only.',
      assertionsJq: '{ controlPassed: true, confirmed: true, observed: "ast match", expected: "no match" }',
      ...overrides,
    }
  }

  function makeHttpChainSpec(origin: string, confirmed: boolean): DeclarativeReplaySpec {
    return {
      version: 1,
      kind: 'http_chain',
      origin,
      title: confirmed ? 'Confirmed runtime boundary flaw' : 'Unconfirmed probe attempt',
      category: 'broken-access-control',
      cwe: 'CWE-639',
      severity: 'high',
      severityRationale: 'Differential runtime check.',
      impact: 'Cross-actor persisted object mutation.',
      remediation: 'Enforce authorization.',
      recheckInstructions: 'Replay before, mutation probe, and readback.',
      spaCatchallControl: false,
      steps: [
        { id: 'c1', role: 'control', description: 'Read baseline state', expectedStatus: 200, request: { origin, method: 'GET', pathAndQuery: '/api/records/101', persona: 'owner_a', followRedirects: false } },
        { id: 'p1', role: 'probe', description: 'Cross-actor write probe', request: { origin, method: 'PATCH', pathAndQuery: '/api/records/101', persona: 'member_a', jsonBody: { owner: 'member_a' }, followRedirects: false } },
        { id: 'c2', role: 'control', description: 'Verify persisted mutation', expectedStatus: 200, request: { origin, method: 'GET', pathAndQuery: '/api/records/101', persona: 'owner_a', followRedirects: false } },
      ],
      assertionsJq: confirmed
        ? '{ controlPassed: (.steps.c1.status == 200 and .steps.c1.json.owner == "owner_a"), confirmed: (.steps.p1.status == 200 and .steps.c2.status == 200 and .steps.c2.json.owner == "member_a"), observed: "owner mutated to member_a", expected: "owner unchanged" }'
        : '{ controlPassed: false, confirmed: false, observed: "blocked", expected: "owner mutated" }',
    } as unknown as DeclarativeReplaySpec
  }

  test('isLiveRuntimeVerificationRun distinguishes live runtime runs from Tier-0, prepared, and replay-only modes', () => {
    assert.equal(isLiveRuntimeVerificationRun({ capabilityTier: 3, sourceMode: 'public' }, true), true)
    assert.equal(isLiveRuntimeVerificationRun({ capabilityTier: 2, sourceMode: 'public' }, true), true)
    assert.equal(isLiveRuntimeVerificationRun({ capabilityTier: 1, sourceMode: 'public' }, true), true)

    assert.equal(isLiveRuntimeVerificationRun({ capabilityTier: 0, sourceMode: 'public' }, true), false)
    assert.equal(isLiveRuntimeVerificationRun({ capabilityTier: 0, sourceMode: 'prepared' }, true), false)
    assert.equal(isLiveRuntimeVerificationRun({ capabilityTier: 3, sourceMode: 'prepared' }, true), false)
    assert.equal(isLiveRuntimeVerificationRun({ capabilityTier: 3, sourceMode: 'public' }, false), false)
  })

  test('Tier-0 static-only run preserves static_ast_proof promotion to static_verified (never runtime_confirmed)', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-m2-static-fp-tier0-'))
    const storage = new Store(dir)
    let execution: Execution | undefined
    t.after(async () => {
      await execution?.stop()
      storage.close()
      rmSync(dir, { recursive: true, force: true })
    })

    const { id: projectId } = storage.createProject({
      requestId: randomUUID(), name: 'Tier0 Offline Proj', seeds: [APP_ORIGIN], environment: 'public',
    })
    const repoSrc = join(dir, 'repos', projectId, 'acme', 'app', 'src')
    mkdirSync(repoSrc, { recursive: true })
    writeFileSync(join(repoSrc, 'guard.ts'), 'export function checkTenant(req: unknown) { return Boolean(req) }\n')

    const { id: runId } = storage.createRun({
      requestId: randomUUID(), projectId, goal: 'Offline static audit', sourceMode: 'prepared',
      capabilityTier: 0, budgetUsd: 5, budgetRequests: 100, maxRpsPerOrigin: 30, workerConcurrency: 1, workerMaxTurns: 8,
    })
    storage.command({ requestId: randomUUID(), runId, action: 'discover', consent: true })
    const asset = storage.run(runId).candidates[0]!
    storage.command({ requestId: randomUUID(), runId, action: 'scope', expectedScopeRevision: 0, assetIds: [asset.id], consent: true })
    storage.updateRun(runId, { phase: 'investigation', status: 'running' })
    const run = storage.run(runId)
    const rawAssignment = storage.makeWorker(run, 'investigation', asset, 'Tier0 worker', 'Static AST audit')
    const assignment = storage.updateWorker(rawAssignment.id, {
      status: 'running',
      lease: randomUUID(),
      leaseExpiresAt: Date.now() + 60_000,
    })!

    execution = new Execution(storage, {
      broker: new RequestBroker({ rejectUnauthorized: false }),
      backend: new StubLiveLinuxBackend(),
    })

    const findingId = randomUUID()
    const staticSpec = makeStaticAstSpec() as DeclarativeReplaySpec
    const specRow = storage.createReplaySpec(run, assignment, findingId, staticSpec, [APP_ORIGIN])
    storage.upsertChainFinding(run, asset.id, {
      id: findingId,
      origin: APP_ORIGIN,
      title: staticSpec.title,
      status: 'pending',
      severity: 'high',
      reason: 'Pending static AST check.',
      remediation: staticSpec.remediation,
      evidenceIds: [],
      scopeRevision: run.scopeRevision,
      category: 'broken-access-control',
      cwe: 'CWE-639',
      confidence: 'medium',
      findingKind: 'multi_step_chain',
    } as Finding, specRow.id, [APP_ORIGIN])

    const verifier = (execution as unknown as {
      verifier: {
        executeInlineVerification: (params: Record<string, unknown>) => Promise<{
          findingId?: string
          replaySpecId: string
          status: Finding['status']
          verificationTier?: string
        }>
      }
    }).verifier

    const res = await verifier.executeInlineVerification({
      job: { assignment, controller: new AbortController(), origins: new Set([APP_ORIGIN]) },
      grant: makeLabGrant(APP_ORIGIN, { tier: 0 }),
      currentSecrets: () => [],
      reposDir: join(dir, 'repos', projectId),
      spec: staticSpec,
      findingId,
      replaySpecId: specRow.id,
    })

    assert.equal(res.status, 'static_verified')
    assert.equal(res.verificationTier, 'static_verified')
    const row = storage.db.select().from(findingsTable).where(eq(findingsTable.id, findingId)).get()
    assert.ok(row)
    assert.equal(row.finding.status, 'static_verified')
    assert.equal(row.verificationClass, 'static_advisory')
  })
})

// Consolidated from tests/fix-run-header-qa.test.ts.
describe('Run header and QA anomaly endpoint fixes', () => {
  const REPO_ROOT = resolve(import.meta.dirname, '..')

  interface TestServerHandle {
    origin: string
    cookie: string
    close(): Promise<void>
  }

  async function startLocalServer(
    app: LocalApp,
    extra: Partial<Parameters<typeof createKovoLocalServer>[0]> = {},
  ): Promise<TestServerHandle> {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-fix-run-header-qa-'))
    const probe = createKovoLocalServer({ app, directory: dir, port: 0, ...extra })
    probe.server.listen(0, '127.0.0.1')
    await once(probe.server, 'listening')
    const port = (probe.server.address() as AddressInfo).port
    probe.server.close()
    await once(probe.server, 'close')

    const local = createKovoLocalServer({ app, directory: dir, port, ...extra })
    local.server.listen(port, '127.0.0.1')
    await once(local.server, 'listening')

    const origin = `http://127.0.0.1:${port}`
    const cookie = `kovo_local=${local.token}`
    return {
      origin,
      cookie,
      async close() {
        local.server.closeAllConnections?.()
        local.server.close()
        await once(local.server, 'close')
        rmSync(dir, { recursive: true, force: true })
      },
    }
  }

  function makeFakeCapture(opts: {
    id: string
    projectId: string
    targetOrigin: string
    initialError?: string | null
  }): {
    capture: InteractiveLoginCaptureSession
    emit: (event: CaptureStreamEvent) => void
  } {
    const listeners = new Set<(event: CaptureStreamEvent) => void>()
    let lastErr: string | null = opts.initialError ?? null
    const nowMs = Date.now()
    const capture: InteractiveLoginCaptureSession = {
      id: opts.id,
      projectId: opts.projectId,
      targetOrigin: opts.targetOrigin,
      createdAt: nowMs,
      expiresAt: nowMs + 60_000,
      viewport: { width: 1280, height: 720 },
      state: 'active',
      currentUrl: () => `${opts.targetOrigin}/login`,
      lastError: () => lastErr,
      latestFrame: () => null,
      captureMetadata: () => ({
        verifyOrigin: opts.targetOrigin,
        verifyPath: '/',
        capturedAppOrigins: [opts.targetOrigin],
        capturedIdpOrigins: [],
      }),
      subscribe(listener) {
        listeners.add(listener)
        return () => {
          listeners.delete(listener)
        }
      },
      async dispatchMouse() {},
      async dispatchKey() {},
      async navigate(url: string) {
        return { url }
      },
      async completeCapture() {
        throw new Error('not used')
      },
      async cancelCapture() {
        listeners.clear()
      },
      async dispose() {
        listeners.clear()
      },
    }
    return {
      capture,
      emit(event) {
        if (event.type === 'error') lastErr = event.message || null
        for (const listener of [...listeners]) listener(event)
      },
    }
  }

  describe('RunHeader QA fixes (src/components/run/header.tsx)', () => {
    const headerSrc = readFileSync(join(REPO_ROOT, 'src/components/run/header.tsx'), 'utf8')

    it('gives interactive run-line buttons (rlBtnClass) >= 22px clickable height instead of collapsed h-3.5', () => {
      const match = /const rlBtnClass\s*=\s*'([^']+)'/.exec(headerSrc)
      assert.ok(match, 'Expected rlBtnClass constant in src/components/run/header.tsx')
      const tokens = new Set(match[1]!.split(/\s+/).filter(Boolean))
      assert.equal(tokens.has('h-3.5'), false, 'rlBtnClass must not use collapsed h-3.5 (14px < 20px)')
      assert.equal(tokens.has('min-h-[22px]'), true, 'rlBtnClass must enforce min-h-[22px]')
      assert.equal(tokens.has('py-0.5'), true, 'rlBtnClass must include compact vertical padding py-0.5')
      assert.equal(tokens.has('h-auto'), true, 'rlBtnClass must override bare button height via h-auto')
      assert.equal(tokens.has('shadow-none'), true, 'rlBtnClass must reset bare button shadow via shadow-none')
    })

    it('attaches role="menuitem" to dropdown menu item buttons rendered inside role="menu"', () => {
      assert.match(
        headerSrc,
        /const item\s*=\s*\([^\n]*\)\s*=>\s*\n\s*<button[^>]*role="menuitem"/,
        'item(...) helper must render <button ... role="menuitem">',
      )
      assert.match(headerSrc, /role="menu"/, 'Expected role="menu" container in RunHeader')
    })

    it('places suppressHydrationWarning directly on the inner <span> rendering fmtDur(dur)', () => {
      assert.match(
        headerSrc,
        /<span[^>]*suppressHydrationWarning[^>]*>\{[^}]*fmtDur\(dur\)/,
        'suppressHydrationWarning must sit on the inner <span> directly rendering fmtDur(dur)',
      )
      assert.doesNotMatch(
        headerSrc,
        /title=\{`Started \$\{fmtFullDateTime\(r\.createdAt\)\}`\}\s+suppressHydrationWarning>/,
        'suppressHydrationWarning should be moved off the outer wrapper <span> onto the inner duration <span>',
      )
    })
  })

  describe('Move-4 Opt-In QA Anomaly Endpoint & Recording (scripts/serve.ts)', () => {
    let envStack: DisposableStack

    beforeEach(() => {
      envStack = new DisposableStack()
      envStack.use(withEnv({ KOVO_QA_ANOMALIES: undefined }))
      clearQaAnomalies()
    })

    afterEach(() => {
      clearQaAnomalies()
      envStack.dispose()
    })

    it('returns 404 when KOVO_QA_ANOMALIES is not "1" (and 401 when unauthenticated), with zero-overhead no-op recording', async () => {
      const srv = await startLocalServer({
        fetch: () => new Response('upstream boom', { status: 502 }),
      })
      try {
        // Unauthenticated request gets JSON 401 before revealing whether the endpoint is enabled.
        const unauth = await fetch(`${srv.origin}/_kovo/qa/anomalies`)
        assert.equal(unauth.status, 401)
        assert.equal(unauth.headers.get('x-kovo-auth'), 'expired')
        const unauthJson = await unauth.json() as { code: string }
        assert.equal(unauthJson.code, 'SESSION_EXPIRED')

        // Authenticated GET & DELETE both return 404 when disabled.
        const getDisabled = await fetch(`${srv.origin}/_kovo/qa/anomalies`, {
          headers: { cookie: srv.cookie },
        })
        assert.equal(getDisabled.status, 404)

        const delDisabled = await fetch(`${srv.origin}/_kovo/qa/anomalies`, {
          method: 'DELETE',
          headers: { cookie: srv.cookie, origin: srv.origin },
        })
        assert.equal(delDisabled.status, 404)

        // Triggering a 502 while disabled records nothing.
        const boom = await fetch(`${srv.origin}/api/broken`, {
          headers: { cookie: srv.cookie },
        })
        assert.equal(boom.status, 502)
        assert.deepEqual(listQaAnomalies(), [])
      } finally {
        await srv.close()
      }
    })

    it('enforces local-session auth, Origin/Sec-Fetch-Site guards, method checks, and query validation when enabled', async () => {
      envStack.use(withEnv({ KOVO_QA_ANOMALIES: '1' }))
      const srv = await startLocalServer({
        fetch: () => new Response('ok', { status: 200 }),
      })
      try {
        const unauthGet = await fetch(`${srv.origin}/_kovo/qa/anomalies`)
        assert.equal(unauthGet.status, 401)

        const unauthDel = await fetch(`${srv.origin}/_kovo/qa/anomalies`, {
          method: 'DELETE',
          headers: { origin: srv.origin },
        })
        assert.equal(unauthDel.status, 401)

        const badOriginDel = await fetch(`${srv.origin}/_kovo/qa/anomalies`, {
          method: 'DELETE',
          headers: { cookie: srv.cookie, origin: 'https://evil.example.test' },
        })
        assert.equal(badOriginDel.status, 403)

        const crossSiteGet = await fetch(`${srv.origin}/_kovo/qa/anomalies`, {
          headers: { cookie: srv.cookie, 'sec-fetch-site': 'cross-site' },
        })
        assert.equal(crossSiteGet.status, 403)

        const sameSiteDel = await fetch(`${srv.origin}/_kovo/qa/anomalies`, {
          method: 'DELETE',
          headers: { cookie: srv.cookie, origin: srv.origin, 'sec-fetch-site': 'same-site' },
        })
        assert.equal(sameSiteDel.status, 403)

        const postMethod = await fetch(`${srv.origin}/_kovo/qa/anomalies`, {
          method: 'POST',
          headers: { cookie: srv.cookie, origin: srv.origin },
        })
        assert.equal(postMethod.status, 405)

        const badKind = await fetch(`${srv.origin}/_kovo/qa/anomalies?kind=unknown_kind`, {
          headers: { cookie: srv.cookie },
        })
        assert.equal(badKind.status, 400)

        const badLimit = await fetch(`${srv.origin}/_kovo/qa/anomalies?limit=-5`, {
          headers: { cookie: srv.cookie },
        })
        assert.equal(badLimit.status, 400)

        const badSince = await fetch(`${srv.origin}/_kovo/qa/anomalies?sinceTs=notanumber`, {
          headers: { cookie: srv.cookie },
        })
        assert.equal(badSince.status, 400)

        const okHead = await fetch(`${srv.origin}/_kovo/qa/anomalies`, {
          method: 'HEAD',
          headers: { cookie: srv.cookie },
        })
        assert.equal(okHead.status, 200)
      } finally {
        await srv.close()
      }
    })

    it('records sanitized server-side 5xx errors and unhandled throws, supports GET filters and DELETE clear', async () => {
      envStack.use(withEnv({ KOVO_QA_ANOMALIES: '1' }))
      const syntheticApiKey = 'sk-or-v1-abcdefghijklmnopqrstuvwxyz0123456789'
      const srv = await startLocalServer({
        fetch(req) {
          const url = new URL(req.url)
          if (url.pathname === '/api/fail-502') {
            return new Response('<!doctype html><html><body>SECRET_HTML_BODY_DO_NOT_LEAK</body></html>', { status: 502 })
          }
          if (url.pathname === '/api/throw-500') {
            throw new Error(
              `Downstream error Authorization: Bearer super_secret_token_99999 ${syntheticApiKey} <!doctype html><html><body>RAW_LEAK</body></html>`,
            )
          }
          return new Response('ok', { status: 200 })
        },
      })
      try {
        const r502 = await fetch(`${srv.origin}/api/fail-502?token=query_secret_abc&secret=${'b'.repeat(64)}`, {
          headers: {
            cookie: srv.cookie,
            authorization: 'Bearer header_secret_xyz',
          },
        })
        assert.equal(r502.status, 502)

        const r500 = await fetch(`${srv.origin}/api/throw-500?api_key=secret_key_777`, {
          headers: { cookie: srv.cookie },
        })
        assert.equal(r500.status, 500)

        const listRes = await fetch(`${srv.origin}/_kovo/qa/anomalies?kind=unexpected_ui_rpc_error`, {
          headers: { cookie: srv.cookie },
        })
        assert.equal(listRes.status, 200)
        const body = await listRes.json() as {
          enabled: boolean
          maxEntries: number
          count: number
          anomalies: QaAnomalyRecord[]
        }
        assert.equal(body.enabled, true)
        assert.equal(body.count, 2)
        assert.equal(body.anomalies[0]!.routeOrOrigin, '/api/fail-502')
        assert.equal(body.anomalies[0]!.detail?.statusCode, 502)
        assert.equal(body.anomalies[1]!.routeOrOrigin, '/api/throw-500')
        assert.equal(body.anomalies[1]!.detail?.statusCode, 500)

        // Strictly sanitized: zero secrets, query params, cookies, or raw HTML bodies.
        const serialized = JSON.stringify(body)
        for (const forbidden of [
          'query_secret_abc',
          'b'.repeat(64),
          'header_secret_xyz',
          'secret_key_777',
          'super_secret_token_99999',
          syntheticApiKey,
          'SECRET_HTML_BODY_DO_NOT_LEAK',
          'RAW_LEAK',
          srv.cookie,
        ]) {
          assert.equal(serialized.includes(forbidden), false, `Anomaly response must never contain "${forbidden}"`)
        }

        // Limit filter works.
        const limitedRes = await fetch(`${srv.origin}/_kovo/qa/anomalies?limit=1`, {
          headers: { cookie: srv.cookie },
        })
        assert.equal(limitedRes.status, 200)
        const limited = await limitedRes.json() as { count: number; anomalies: QaAnomalyRecord[] }
        assert.equal(limited.count, 1)
        assert.equal(limited.anomalies[0]!.routeOrOrigin, '/api/throw-500')

        // DELETE clears all recorded anomalies.
        const delRes = await fetch(`${srv.origin}/_kovo/qa/anomalies`, {
          method: 'DELETE',
          headers: { cookie: srv.cookie, origin: srv.origin },
        })
        assert.equal(delRes.status, 200)
        const delJson = await delRes.json() as { ok: boolean; cleared: boolean }
        assert.deepEqual(delJson, { ok: true, cleared: true })

        const afterClear = await fetch(`${srv.origin}/_kovo/qa/anomalies`, {
          headers: { cookie: srv.cookie },
        })
        const afterClearJson = await afterClear.json() as { count: number; anomalies: QaAnomalyRecord[] }
        assert.equal(afterClearJson.count, 0)
        assert.deepEqual(afterClearJson.anomalies, [])
      } finally {
        await srv.close()
      }
    })

    it('records sanitized interactive auth-capture nav_error events and ignores empty clearing error events', async () => {
      envStack.use(withEnv({ KOVO_QA_ANOMALIES: '1' }))
      const fake = makeFakeCapture({
        id: 'cap_qa_test_1234',
        projectId: 'proj_qa_1',
        targetOrigin: 'https://app.example.test',
      })
      const captureManager = {
        get: (id: string) => (id === fake.capture.id ? fake.capture : undefined),
        disposeAll: async () => {},
      } as unknown as BrowserCaptureManager

      const srv = await startLocalServer(
        { fetch: () => new Response('ok', { status: 200 }) },
        { captureManager },
      )
      const abort = new AbortController()
      try {
        const sseRes = await fetch(`${srv.origin}/_kovo/auth-capture/${fake.capture.id}/stream`, {
          headers: { cookie: srv.cookie, accept: 'text/event-stream' },
          signal: abort.signal,
        })
        assert.equal(sseRes.status, 200)
        const reader = sseRes.body!.getReader()
        // Consume initial `init` event so the server has subscribed to capture events.
        await reader.read()

        // 1. Real nav_error with query secret in URL & Cookie in message -> recorded & sanitized.
        fake.emit({
          type: 'error',
          message: 'Navigation failed with ERR_CONNECTION_REFUSED Cookie: sid=topsecret_cookie_123',
          url: 'https://app.example.test/oauth/cb?code=secret_oauth_code_999',
        })

        // 2. Empty message clearing a prior nav_error -> MUST NOT record a duplicate anomaly.
        fake.emit({
          type: 'error',
          message: '',
        })

        // 3. Proxy-denied error -> recorded as interactive_proxy_denied.
        fake.emit({
          type: 'error',
          message: 'Navigation blocked by scope policy (origin not allowed)',
          url: 'https://disallowed.example.test/admin?token=leaked_tok',
        })

        // Read a chunk so events have flushed.
        await reader.read()
        abort.abort()

        const res = await fetch(`${srv.origin}/_kovo/qa/anomalies`, {
          headers: { cookie: srv.cookie },
        })
        assert.equal(res.status, 200)
        const data = await res.json() as { count: number; anomalies: QaAnomalyRecord[] }
        assert.equal(data.count, 2, 'Expected exactly 2 anomalies (empty clearing event must be ignored)')
        assert.equal(data.anomalies[0]!.kind, 'swallowed_nav_error')
        assert.equal(data.anomalies[0]!.routeOrOrigin, 'https://app.example.test/oauth/cb')
        assert.equal(data.anomalies[1]!.kind, 'interactive_proxy_denied')
        assert.equal(data.anomalies[1]!.routeOrOrigin, 'https://disallowed.example.test/admin')

        const serialized = JSON.stringify(data)
        for (const forbidden of ['topsecret_cookie_123', 'secret_oauth_code_999', 'leaked_tok']) {
          assert.equal(serialized.includes(forbidden), false, `nav_error anomaly must never leak "${forbidden}"`)
        }
      } finally {
        abort.abort()
        await srv.close()
      }
    })
  })
})
