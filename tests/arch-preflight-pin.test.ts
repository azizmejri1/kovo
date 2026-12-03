import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { VerifyContext } from '../worker/kovo_verify/kovo_verify.ts'

const API_ORIGIN = 'https://api.preflight-guard.example'
const SAMPLE_JWT = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyXzEiLCJyb2xlIjoiYWRtaW4ifQ.sigVal9876543210abcd'

async function withMockVerifyRpc(
  t: TestContext,
  handler: (op: string, args: Record<string, unknown>) => unknown,
): Promise<{ ctx: VerifyContext; rpcOps: string[] }> {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-verify-preflight-'))
  const socketPath = join(dir, 'verify.sock')
  const tokenFile = join(dir, 'token')
  const contextFile = join(dir, 'context.json')
  writeFileSync(tokenFile, 'test-rpc-token', 'utf8')
  writeFileSync(contextFile, JSON.stringify({
    nonce: 'nonce-preflight-1',
    runId: 'run-preflight-1',
    targetOrigins: [API_ORIGIN],
    sdkVersion: 'kovo_verify/v8',
  }), 'utf8')

  const rpcOps: string[] = []
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    let raw = ''
    req.setEncoding('utf8')
    req.on('data', chunk => { raw += chunk })
    req.on('end', () => {
      try {
        const parsed = JSON.parse(raw) as { op: string; args: Record<string, unknown> }
        rpcOps.push(parsed.op)
        const result = handler(parsed.op, parsed.args)
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ ok: true, result }))
      } catch (err) {
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ ok: false, error: err instanceof Error ? err.message : String(err) }))
      }
    })
  })
  await new Promise<void>(resolve => server.listen(socketPath, resolve))

  const prev = {
    socket: process.env.KOVO_RPC_SOCKET,
    token: process.env.KOVO_RPC_TOKEN_FILE,
    ctx: process.env.KOVO_RPC_CONTEXT_FILE,
    nonce: process.env.KOVO_VERIFY_NONCE,
  }
  process.env.KOVO_RPC_SOCKET = socketPath
  process.env.KOVO_RPC_TOKEN_FILE = tokenFile
  process.env.KOVO_RPC_CONTEXT_FILE = contextFile
  process.env.KOVO_VERIFY_NONCE = 'nonce-preflight-1'

  t.after(async () => {
    if (prev.socket === undefined) delete process.env.KOVO_RPC_SOCKET
    else process.env.KOVO_RPC_SOCKET = prev.socket
    if (prev.token === undefined) delete process.env.KOVO_RPC_TOKEN_FILE
    else process.env.KOVO_RPC_TOKEN_FILE = prev.token
    if (prev.ctx === undefined) delete process.env.KOVO_RPC_CONTEXT_FILE
    else process.env.KOVO_RPC_CONTEXT_FILE = prev.ctx
    if (prev.nonce === undefined) delete process.env.KOVO_VERIFY_NONCE
    else process.env.KOVO_VERIFY_NONCE = prev.nonce
    await new Promise<void>(resolve => server.close(() => resolve()))
    rmSync(dir, { recursive: true, force: true })
  })

  return { ctx: new VerifyContext(), rpcOps }
}

describe('Move B: <1ms Pre-Flight Rejection and Literal Token Carry-Over Guard (kovo_verify SDK)', () => {
  test('worker/kovo_verify/kovo_verify.ts stays <= 800 LOC and short-circuits non-2xx terminals and literal token carry-over before composite.verify RPC', async (t: TestContext) => {
    const sdkSrc = readFileSync(join(process.cwd(), 'worker/kovo_verify/kovo_verify.ts'), 'utf8')
    const sdkLoc = sdkSrc.trimEnd().split('\n').length
    assert.ok(sdkLoc <= 800, `worker/kovo_verify/kovo_verify.ts must be <= 800 LOC, got ${sdkLoc}`)
    assert.equal(/\bnew\s+RegExp\s*\(/.test(sdkSrc), false, 'kovo_verify.ts must not use new RegExp()')

    let seq = 0
    const { ctx, rpcOps } = await withMockVerifyRpc(t, (op, args) => {
      if (op === 'http.send' || op === 'http') {
        seq += 1
        const path = String(args.path ?? '/')
        if (path === '/v1/denied') {
          return { exchangeId: `ex-${seq}`, status: 403, method: 'GET', pathAndQuery: path, mediaType: 'application/json', headers: { 'content-type': 'application/json' }, body: '{"error":"denied"}', bodyPreview: '{"error":"denied"}', bodyBytes: 18, bodySha256: 's1', durationMs: 2, personaHandle: 'member_a' }
        }
        if (path === '/v1/mint') {
          const body = JSON.stringify({ access_token: SAMPLE_JWT })
          return { exchangeId: `ex-${seq}`, status: 200, method: 'POST', pathAndQuery: path, mediaType: 'application/json', headers: { 'content-type': 'application/json' }, body, bodyPreview: body, bodyBytes: body.length, bodySha256: 's2', durationMs: 2, personaHandle: 'member_a' }
        }
        return { exchangeId: `ex-${seq}`, status: 200, method: 'GET', pathAndQuery: path, mediaType: 'application/json', headers: { 'content-type': 'application/json' }, body: '{"ok":true}', bodyPreview: '{"ok":true}', bodyBytes: 11, bodySha256: 's3', durationMs: 2, personaHandle: 'member_a', ...(args.capability ? { consumedCapabilityId: String(args.capability) } : {}) }
      }
      if (op === 'capability.seal') {
        return { handle: 'cap:hop_1:tok', meta: {}, exchangeId: String(args.exchangeId), sealExchangeId: 'ex-seal-1', scrubbedPreview: '<redacted>' }
      }
      if (op === 'composite.verify') {
        return { confirmed: true, ok: true, verified: true, chainId: 'c-ok', terminalVulnClass: 'bfla', replayMode: 'fresh_clean_replay', modeBVerified: true, hopCount: 2, verifiedEdges: [], reason: 'confirmed' }
      }
      throw new Error(`Unexpected op ${op}`)
    })

    // 1. Non-2xx terminal in ChainBuilder.prove short-circuits BEFORE composite.verify RPC
    const ch403 = ctx.chain('c-403', 'bfla')
    const denied = await ch403.step('GET /v1/denied', { as: 'member_a' })
    const res403 = await ch403.prove({ terminalExchange: denied, claimedImpact: 'read denied' })
    assert.equal(res403.confirmed, false)
    assert.equal(res403.failedStage, 'preflight')
    assert.equal(res403.rejectedBy, 'terminal_exchange_not_succeeding')
    assert.equal((res403.evidence as { negativeEdge?: { status?: number; path?: string } })?.negativeEdge?.status, 403)
    assert.equal(rpcOps.includes('composite.verify'), false, 'must NOT call composite.verify RPC on non-2xx terminal')
    assert.equal(ctx.claims.length, 0, 'failed preflight must not poison ctx.claims')
    assert.equal(ctx.effectiveClaims().length, 0, 'failed preflight must not fabricate an unsigned composite_receipt claim in effectiveClaims()')

    // 2. Multi-hop literal token carry-over without ch.seal short-circuits BEFORE composite.verify RPC
    const chCarry = ctx.chain('c-carry', 'privilege_escalation')
    const h1 = await chCarry.step('POST /v1/mint', { as: 'member_a' })
    const rawTok = (h1.json as { access_token: string }).access_token
    await chCarry.step('GET /v1/vault', { headers: { Authorization: `Bearer ${rawTok}` } })
    const resCarry = await chCarry.prove({ claimedImpact: 'vault read with raw literal' })
    assert.equal(resCarry.confirmed, false)
    assert.equal(resCarry.failedStage, 'preflight')
    assert.equal(resCarry.rejectedBy, 'literal_token_carryover')
    assert.match(resCarry.reason, /ch\.seal\(\.\.\.\).*cap: handle/i)
    assert.equal(rpcOps.includes('composite.verify'), false, 'must NOT call composite.verify RPC on literal token carry-over')

    // 3. Proper ch.seal + cap: handle passes pre-flight and calls composite.verify RPC!
    const chGood = ctx.chain('c-good', 'privilege_escalation')
    const g1 = await chGood.step('POST /v1/mint', { as: 'member_a' })
    const cap = await chGood.seal(g1, 'access_token')
    await chGood.step('GET /v1/vault', { capability: cap })
    const resGood = await chGood.prove({ claimedImpact: 'vault read via sealed cap' })
    assert.equal(resGood.confirmed, true)
    assert.equal(rpcOps.filter(op => op === 'composite.verify').length, 1)
  })
})
