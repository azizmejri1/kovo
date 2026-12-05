/**
 * Sandbox SDK exposure of the universal host-settled proofs: `ctx.prove.{headerContract,revocation,conservation}` and
 * `ctx.promoteCapability` driven by a REAL Mode-D `verify_finding({ script })` through the live chain
 * `executeVerifyFinding` -> `submitVerifyScript` (oracle-tool-handlers) -> `runAgentScriptProof` -> worker bridge running
 * the staged `kovo_verify.ts` SDK -> `VerifyRpcServer` -> universal impact kernel -> run `FindingSink` -> `Store`.
 *
 * Every vulnerable loopback route has a clean twin that must stay unconfirmed and persist nothing (0 FP). A host
 * confirmation persists exactly once (no re-adjudication double count), and a script that throws after a confirmed
 * `ctx.prove.*` keeps its finding (no silent drop).
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, test } from 'node:test'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import type { LiveRunGraph, V9LiveMetrics } from '../src/server/engine/live-adapters.ts'
import { createV9LiveOracleHandlers } from '../src/server/engine/oracle-tool-handlers.ts'
import {
  executeVerifyFinding,
  VERIFY_FINDING_PROMPT_RULE,
  type VerifyFindingOutcome,
} from '../src/server/engine/tools/verify-finding.ts'
import {
  readVerifySdkFiles,
  type VerifyScriptResult,
  type WorkerBackend,
  type WorkerSession,
  type WorkerSessionOptions,
} from '../src/server/runtime/sandbox/worker-backend.ts'
import { Store } from '../src/server/store.ts'
import { createHostFactLog } from '../src/server/verify/compiler/trace-to-kernel.ts'
import { createFindingSink, type FindingSink } from '../src/server/verify/finding-sink.ts'
import {
  VERIFY_RPC_CONTEXT_NAME,
  VERIFY_RPC_SOCKET_NAME,
  VERIFY_RPC_TOKEN_NAME,
} from '../src/server/verify/rpc/verify-rpc.ts'
import {
  UNIVERSAL_PROVE_SDK_METHODS,
  VERIFY_FINDING_MODE_D_PROVE_GUIDE,
} from '../src/server/verify/script/plain-reproducer-shim.ts'
import { prepareVerifyScript } from '../src/server/verify/script/verify-runner.ts'
import { runVerifyScript } from '../worker/bridge.ts'
import { UNIVERSAL_PROVE_OPS } from '../worker/kovo_verify/kovo_verify.ts'
import { createReproducerContext, REPRODUCER_PROVE_OPS } from '../worker/kovo_verify/reproducer.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ALICE_BASIC = `Basic ${Buffer.from('alice:looking-glass-2c8e').toString('base64')}`
const BOB_TOKEN = 'tok-bob-a41c07e9d3'
const DAVE_TOKEN = 'tok-dave-5e92b1f0c6'
const CAROL_TOKEN = 'tok-carol-d7b30a4e18'
const PRIVATE: Record<string, { email: string; account: string }> = {
  alice: { email: 'alice.private@corp.test', account: 'acct-alice-4d2c9e' },
  bob: { email: 'bob.private@corp.test', account: 'acct-bob-6a01f7' },
  dave: { email: 'dave.private@corp.test', account: 'acct-dave-b83e15' },
  leaked: { email: 'svc.private@corp.test', account: 'acct-svc-0c7d42' },
}
const revoked = new Set<string>()
/** Each debug-session leak mints a fresh service token, so every promote scenario owns its own revocation event. */
const leakedTokens = new Set<string>()
const coupons = { vuln: 0, clean: 0 }

function json(res: ServerResponse, status: number, body: unknown, h: Record<string, string> = {}) {
  res.writeHead(status, { 'content-type': 'application/json', ...h }).end(JSON.stringify(body))
}
function whoAmI(req: IncomingMessage, allowRevoked: boolean): string | null {
  const auth = req.headers.authorization ?? ''
  if (auth === ALICE_BASIC) return 'alice'
  const tok = auth.startsWith('Bearer ') ? auth.slice(7) : ''
  if (!allowRevoked && revoked.has(tok)) return null
  const byToken: Record<string, string> = {
    [BOB_TOKEN]: 'bob',
    [DAVE_TOKEN]: 'dave',
    [CAROL_TOKEN]: 'carol',
  }
  return byToken[tok] ?? (leakedTokens.has(tok) ? 'leaked' : null)
}
const reflectCors = (req: IncomingMessage): Record<string, string> =>
  req.headers.origin
    ? {
        'access-control-allow-origin': req.headers.origin,
        'access-control-allow-credentials': 'true',
      }
    : {}

async function route(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const url = new URL(req.url ?? '/', 'http://loopback')
  const p = url.pathname
  if (p === '/api/cors/me' || p === '/api/cors-strict/me') {
    const who = whoAmI(req, true)
    const cors = p === '/api/cors/me' ? reflectCors(req) : {}
    if (!who) return json(res, 401, { error: 'unauthorized' }, cors)
    return json(res, 200, { profile: PRIVATE[who] }, cors)
  }
  if (p === '/go' || p === '/go-safe') {
    const next = url.searchParams.get('next') ?? '/'
    const safe = next.startsWith('/') && !next.startsWith('//') ? next : '/home'
    res.writeHead(302, { location: p === '/go' ? next : safe }).end()
    return
  }
  if (p === '/api/v1/me' || p === '/api/v2/me' || p === '/api/v3/service/me') {
    const who = whoAmI(req, p !== '/api/v2/me')
    if (!who) return json(res, 401, { error: 'unauthorized' })
    return json(res, 200, { profile: PRIVATE[who] })
  }
  if (p === '/api/v1/logout' || p === '/api/v2/logout' || p === '/api/v3/service/logout') {
    const auth = req.headers.authorization ?? ''
    if (auth.startsWith('Bearer ')) revoked.add(auth.slice(7))
    return json(res, 200, { loggedOut: true })
  }
  if (p === '/api/debug/session') {
    const token = `leak-${(leakedTokens.size + 1).toString(16).padStart(4, '0')}9b2e4c7a1d0f`
    leakedTokens.add(token)
    return json(res, 200, { session: { token, kind: 'service' } })
  }
  const coupon = /^\/api\/(vuln|clean)\/coupon(\/redeem|\/reset)?$/.exec(p)
  if (coupon && whoAmI(req, false) === 'carol') {
    const key = coupon[1] as 'vuln' | 'clean'
    if (coupon[2] === '/reset') return ((coupons[key] = 0), json(res, 200, { reset: true }))
    if (!coupon[2]) return json(res, 200, { coupon: { redemptions: coupons[key] } })
    if (coupons[key] >= 1) return json(res, 409, { error: 'already_redeemed' })
    if (key === 'vuln') await new Promise(r => setTimeout(r, 40)) // check-then-act window under test
    coupons[key] += 1
    return json(res, 200, { redeemed: true })
  }
  return json(res, 404, { error: 'not_found' })
}

const server = createServer((req, res) => {
  req.resume()
  req.on('end', () => void route(req, res))
})

let origin = ''
let dir = ''
let storage: Store
let runId = ''
let confirmCalls = 0
let verifyFinding: (script: string) => Promise<VerifyFindingOutcome>

function persona(
  handle: string,
  authKind: ResolvedPersona['authKind'],
  secret: string,
  headerName: string | null = null,
): ResolvedPersona {
  return {
    id: `p-${handle}`,
    handle,
    roleLabel: 'member',
    originAllowlist: [origin],
    authKind,
    headerName,
    secret,
    canaryMarkers: [],
  }
}

/** Backend that runs the prepared script through the real worker bridge against the host's verify RPC socket. */
function realBridgeBackend(): WorkerBackend {
  const unused = async (): Promise<never> => {
    throw new Error('unused')
  }
  return {
    run: unused,
    verifyStaticAst: unused,
    async openSession(
      _id: string,
      _signal: AbortSignal,
      opts?: WorkerSessionOptions,
    ): Promise<WorkerSession> {
      const rpcDir = opts?.rpcMountDir ?? ''
      return {
        stage: unused,
        exec: unused,
        analyze: unused,
        sast: unused,
        runScript: unused,
        verifyStaticAst: unused,
        async verifyScript(req): Promise<VerifyScriptResult> {
          return runVerifyScript({
            runtime: 'ts',
            nonce: req.nonce,
            code: prepareVerifyScript(req.code, 'ts', req.title),
            sdkFiles: readVerifySdkFiles(),
            rpcSocket: join(rpcDir, VERIFY_RPC_SOCKET_NAME),
            rpcTokenFile: join(rpcDir, VERIFY_RPC_TOKEN_NAME),
            rpcContextFile: join(rpcDir, VERIFY_RPC_CONTEXT_NAME),
          } as Parameters<typeof runVerifyScript>[0])
        },
        async close() {
          /* noop */
        },
      }
    },
  }
}

before(async () => {
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  dir = mkdtempSync(join(tmpdir(), 'kovo-universal-prove-sdk-'))
  storage = new Store(dir)
  ;({ runId } = await setupApprovedRun(storage, {
    seeds: [origin],
    environment: 'local-lab',
    tier: 3,
  }))
  const run = storage.run(runId)
  const assignment = storage.makeWorker(
    run,
    'investigation',
    run.candidates[0]!,
    'universal prove',
    'Mode D',
  )
  const personas = new Map([
    ['alice', persona('alice', 'header', ALICE_BASIC, 'Authorization')],
    ['bob', persona('bob', 'bearer', BOB_TOKEN)],
    ['dave', persona('dave', 'bearer', DAVE_TOKEN)],
    ['carol', persona('carol', 'bearer', CAROL_TOKEN)],
  ])
  const grant: Grant = {
    canRead: o => {
      try {
        return new URL(o).origin === origin
      } catch {
        return o === origin
      }
    },
    audit: () => undefined,
    allowLocalLab: true,
    maxRpsPerOrigin: 500,
    tier: 3,
    isStateChangeApproved: () => true,
    personas,
    secrets: [],
  }
  const metrics: V9LiveMetrics = {
    probesSent: 0,
    costUsd: 0,
    tokens: 0,
    confirmedPersisted: 0,
    startedAt: Date.now(),
    terminationReason: 'completed',
  }
  const realSink = createFindingSink({ storage, run, assignment, secrets: [], metrics })
  const countingSink: FindingSink = {
    confirm: outcome => ((confirmCalls += 1), realSink.confirm(outcome)),
    adoptPersisted: ref => realSink.adoptPersisted(ref),
    get confirmedPersisted() {
      return realSink.confirmedPersisted
    },
  }
  const host = {
    storage,
    broker: new RequestBroker({ transportConfig: { http2: false } }),
    canaryBroker: undefined,
    signal: new AbortController().signal,
  } as unknown as LiveRunGraph
  const handlers = createV9LiveOracleHandlers({
    host,
    run,
    assignment,
    grant,
    secrets: [],
    metrics,
    approvedOrigins: [origin],
    verifyBackend: realBridgeBackend(),
    findingSink: countingSink,
  })
  const submit = handlers.submitVerifyScript!
  verifyFinding = script =>
    executeVerifyFinding(
      { script },
      {
        factLog: createHostFactLog(),
        personas,
        runId,
        transport: async () => {
          throw new Error('Mode D never uses the choreography transport')
        },
        runScriptProof: async req => {
          const res = await submit({
            script: req.script,
            vulnClass: req.vulnClass,
            ...(req.title ? { title: req.title } : {}),
          })
          return {
            confirmed: res.confirmed,
            reason: res.reason,
            ...(res.vulnClass ? { vulnClass: res.vulnClass } : {}),
            ...(res.findingId ? { findingId: res.findingId } : {}),
            ...(res.failedStage ? { failedStage: res.failedStage } : {}),
            ...(res.rejectedBy ? { rejectedBy: res.rejectedBy } : {}),
          }
        },
        sink: countingSink,
      },
    )
})

after(async () => {
  storage?.close()
  if (dir) rmSync(dir, { recursive: true, force: true })
  await new Promise<void>(r => server.close(() => r()))
})

const findingCount = (): number => storage.queryFindings(runId, {}).length
const modeD = (body: string): string =>
  [
    'export default async function (ctx) {',
    body,
    "  return ctx.summary({ title: 'universal prove' })",
    '}',
  ].join('\n')

/** Run a Mode-D script; assert the confirm/persist delta (exactly one finding per confirmation, none per clean twin). */
async function expectModeD(body: string, confirmed: boolean): Promise<VerifyFindingOutcome> {
  const findingsBefore = findingCount()
  const callsBefore = confirmCalls
  const out = await verifyFinding(modeD(body))
  assert.equal(out.mode, 'D')
  assert.equal(
    out.verified,
    confirmed,
    out.verified ? out.reason : `${out.failureCode}: ${out.reason}`,
  )
  assert.equal(
    confirmCalls - callsBefore,
    confirmed ? 1 : 0,
    'host confirmation reaches the FindingSink exactly once',
  )
  assert.equal(findingCount() - findingsBefore, confirmed ? 1 : 0)
  if (out.verified) {
    assert.ok(out.findingId)
    const row = storage.queryFindings(runId, {}).find(f => f.id === out.findingId)
    assert.equal(row?.status, 'confirmed')
  }
  return out
}

test(
  'Mode D ctx.prove.headerContract: credentialed CORS read confirms; a non-reflecting clean twin is 0 FP',
  { timeout: 90_000 },
  async () => {
    const vuln = await expectModeD(
      "  await ctx.prove.headerContract({ mode: 'cors_credentialed_read', path: '/api/cors/me', persona: 'alice' })",
      true,
    )
    assert.equal(vuln.verified && vuln.vulnClass, 'cors_misconfiguration')
    await expectModeD(
      "  await ctx.prove.headerContract({ mode: 'cors_credentialed_read', path: '/api/cors-strict/me', persona: 'alice' })",
      false,
    )
  },
)

test(
  'Mode D ctx.prove.headerContract open_redirect: a script that throws after confirming keeps its finding; safe twin is 0 FP',
  { timeout: 90_000 },
  async () => {
    await expectModeD(
      "  await ctx.prove.headerContract({ mode: 'open_redirect', path: '/go', param: 'next' })\n  throw new Error('script crashed after the host verdict')",
      true,
    )
    await expectModeD(
      "  await ctx.prove.headerContract({ mode: 'open_redirect', path: '/go-safe', param: 'next' })",
      false,
    )
  },
)

test(
  'Mode D ctx.prove.revocation: post-logout reuse confirms; an enforced revocation is 0 FP',
  { timeout: 90_000 },
  async () => {
    await expectModeD(
      "  await ctx.prove.revocation({ persona: 'dave', readRoute: '/api/v2/me', revocation: { method: 'POST', path: '/api/v2/logout' } })",
      false,
    )
    await expectModeD(
      "  await ctx.prove.revocation({ persona: 'bob', readRoute: '/api/v1/me', revocation: { method: 'POST', path: '/api/v1/logout' }, revocationKind: 'logout', effectRoute: '/api/v2/me' })",
      true,
    )
  },
)

test(
  'Mode D ctx.prove.conservation: concurrent over-admission confirms; the atomic clean twin is 0 FP',
  { timeout: 120_000 },
  async () => {
    await expectModeD(
      [
        "  const r = await ctx.prove.conservation({ persona: 'carol', readRoute: '/api/clean/coupon', leafPath: 'json:$.coupon.redemptions',",
        "    mutation: { method: 'POST', path: '/api/clean/coupon/redeem' }, reset: { method: 'POST', path: '/api/clean/coupon/reset' }, count: 3 })",
      ].join('\n'),
      false,
    )
    const vuln = await expectModeD(
      [
        "  const r = await ctx.prove.conservation({ persona: 'carol', readRoute: '/api/vuln/coupon', leafPath: 'json:$.coupon.redemptions',",
        "    mutation: { method: 'POST', path: '/api/vuln/coupon/redeem' }, reset: { method: 'POST', path: '/api/vuln/coupon/reset' }, count: 3 })",
      ].join('\n'),
      true,
    )
    assert.equal(vuln.verified && vuln.vulnClass, 'race_condition')
  },
)

test(
  'Mode D ctx.promoteCapability: leaked token -> promoted arm -> revocation impact confirms; the promoted arm on an enforcing twin is 0 FP',
  { timeout: 120_000 },
  async () => {
    const promote = [
      "  const leak = await ctx.http('/api/debug/session')",
      "  const arm = await ctx.promoteCapability({ exchange: leak, leafPath: 'json:$.session.token', target: 'bearer' })",
      "  if (!String(arm.arm).startsWith('cap:') || JSON.stringify(arm).includes('leak-')) throw new Error('promoted arm must stay in host custody')",
    ].join('\n')
    await expectModeD(
      `${promote}\n  await ctx.prove.revocation({ arm, readRoute: '/api/v2/me', revocation: { method: 'POST', path: '/api/v2/logout' } })`,
      false,
    )
    await expectModeD(
      `${promote}\n  await ctx.prove.revocation({ arm, readRoute: '/api/v3/service/me', revocation: { method: 'POST', path: '/api/v3/service/logout' }, effectRoute: '/api/v2/me' })`,
      true,
    )
    const raw = await verifyFinding(
      modeD(
        `  await ctx.promoteCapability({ value: '${'x'.repeat(16)}', leafPath: 'json:$.t', target: 'bearer' })`,
      ),
    )
    assert.equal(
      raw.verified,
      false,
      'a raw caller-supplied credential is refused before any proof',
    )
  },
)

test('SDK surface parity: the staged-SDK bridge, the plain reproducer runtime and the Mode D prompt teach the same ctx.prove.* methods', async () => {
  assert.equal(
    REPRODUCER_PROVE_OPS,
    UNIVERSAL_PROVE_OPS,
    'the reproducer reuses the staged SDK op table',
  )
  for (const m of UNIVERSAL_PROVE_SDK_METHODS) {
    assert.equal(UNIVERSAL_PROVE_OPS[m], `prove.${m}`, `ctx.prove.${m} forwards to prove.${m}`)
    assert.ok(
      VERIFY_FINDING_MODE_D_PROVE_GUIDE.includes(`ctx.prove.${m}(`),
      `Mode D guide teaches ctx.prove.${m}`,
    )
  }
  assert.ok(VERIFY_FINDING_MODE_D_PROVE_GUIDE.includes('ctx.promoteCapability('))
  assert.ok(VERIFY_FINDING_PROMPT_RULE.endsWith(VERIFY_FINDING_MODE_D_PROVE_GUIDE))
  assert.equal(
    VERIFY_FINDING_MODE_D_PROVE_GUIDE.split('\n').length,
    6,
    'the Mode D guide stays a concise 6-line rule',
  )
  const calls: Array<{ op: string; args: Record<string, unknown> }> = []
  const { ctx } = createReproducerContext({
    context: { runId: 'run-parity', targetOrigins: ['http://127.0.0.1:9'] },
    rpc: async (op, args) => (calls.push({ op, args }), { ok: true, arm: 'cap:hop_x:promoted_1' }),
  })
  for (const m of UNIVERSAL_PROVE_SDK_METHODS) await ctx.prove[m]({ path: '/x' })
  await ctx.promoteCapability({
    exchange: { exchangeId: 'ex-1' } as never,
    leafPath: 'json:$.token',
  })
  assert.deepEqual(
    calls.map(c => c.op),
    [...UNIVERSAL_PROVE_SDK_METHODS.map(m => `prove.${m}`), 'promoteCapability'],
  )
  assert.equal(calls.at(-1)!.args.exchangeId, 'ex-1')
  assert.equal('exchange' in calls.at(-1)!.args, false)
})

test('reproducer ctx.prove.isolation / mutation share the staged SDK claim-recording contract (normalize, hydrate, keep-on-ok)', async () => {
  const claim = (id: string) => ({ kind: 'status', exchangeId: id, expected: [200] }) as never
  let verdict = true
  const calls: Array<{ op: string; args: Record<string, unknown> }> = []
  const { ctx, collectOutput } = createReproducerContext({
    context: { runId: 'run-claims', targetOrigins: ['http://127.0.0.1:9'] },
    rpc: async (op, args) => {
      calls.push({ op, args })
      const n = calls.length
      return op === 'prove.mutation'
        ? {
            ok: verdict,
            claim: claim(`ex-m${n}`),
            delta: { before: 1, after: 2 },
            missingEvidence: [],
          }
        : {
            ok: verdict,
            control: { exchangeId: `ex-c${n}`, body: '{"a":1}' },
            claims: [claim(`ex-i${n}`)],
          }
    },
  })
  verdict = false
  await ctx.prove.isolation({ route: '/a', probePersona: 'bob' })
  assert.deepEqual(
    collectOutput().proofClaims?.map(c => (c as { exchangeId?: string }).exchangeId),
    ['ex-i1'],
    'a rejected proof only explains itself',
  )
  verdict = true
  const iso = await ctx.prove.isolation({
    route: '/a',
    probePersona: 'bob',
    probe: { capability: { handle: ' cap:h1 ' } },
  })
  assert.equal(
    (iso.control as { json?: unknown }).json !== undefined,
    true,
    'control/probe arms are hydrated',
  )
  assert.equal(
    (calls[1]!.args.probe as { capability: unknown }).capability,
    'cap:h1',
    'capabilities are normalized',
  )
  await ctx.prove.mutation({ read: '/r', mutate: { method: 'POST', path: '/w' }, fieldPath: 'x' })
  assert.equal(calls[2]!.op, 'prove.mutation')
  assert.equal(calls[2]!.args.readRoute, '/r', 'persisted-mutation route aliases apply')
  assert.deepEqual(calls[2]!.args.mutation, { method: 'POST', path: '/w' })
  assert.deepEqual(
    collectOutput().proofClaims?.map(c => (c as { exchangeId?: string }).exchangeId),
    ['ex-i2', 'ex-m3'],
    'accepted proofs record their claims',
  )
  await assert.rejects(() => ctx.prove.isolation([] as never), /requires an argument object/)
})
