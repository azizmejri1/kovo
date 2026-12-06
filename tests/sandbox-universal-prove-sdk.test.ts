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
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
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
import { scriptProveVulnClass } from '../src/server/engine/tools/verify-finding-script-hint.ts'
import {
  readVerifySdkFiles,
  type VerifyScriptResult,
  type WorkerBackend,
  type WorkerSession,
  type WorkerSessionOptions,
} from '../src/server/runtime/sandbox/worker-backend.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { HostCanaryMintRecord } from '../src/server/kernel/index.ts'
import { Store } from '../src/server/store.ts'
import {
  adjudicateScriptProofTranscript,
  identityBindingClaimFromTranscript,
  scriptKernelOracleFor,
  scriptProofAdjudicationTrigger,
  type ScriptProofTranscriptView,
} from '../src/server/verify/adjudicator/script-proof-adjudication.ts'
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
import { UNIVERSAL_PROVE_OPS, VerifyContext } from '../worker/kovo_verify/kovo_verify.ts'
import { createReproducerContext } from '../worker/kovo_verify/reproducer.ts'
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

/** Identity-binding loopback state: per-persona profile bio + the vulnerable connect flow's session -> profile binding. */
const idProfiles = new Map<string, string>()
const idBindings = new Map<string, string>()
let lastProfileWriter = ''
/** A JWT whose header declares `alg: none` (benign fixture; the vulnerable twin accepts it as the baseline principal). */
const UNSIGNED_JWT = `${Buffer.from('{"alg":"none","typ":"JWT"}').toString('base64url')}.${Buffer.from('{"sub":"bob"}').toString('base64url')}.`

function identityRoute(
  req: IncomingMessage,
  res: ServerResponse,
  p: string,
  body: string,
): boolean {
  if (p === '/api/jwt/profile' || p === '/api/jwt-strict/profile') {
    const forged =
      req.headers.authorization === `Bearer ${UNSIGNED_JWT}` && p === '/api/jwt/profile'
    const who = forged ? 'bob' : whoAmI(req, false)
    if (!who) return (json(res, 401, { error: 'unauthorized' }), true)
    return (json(res, 200, { profile: PRIVATE[who] ?? { email: '', account: '' } }), true)
  }
  if (!p.startsWith('/api/id')) return false
  const who = whoAmI(req, false)
  if (!who) return (json(res, 401, { error: 'unauthorized' }), true)
  if (p === '/api/id/profile' && req.method === 'PUT') {
    idProfiles.set(who, String((JSON.parse(body || '{}') as { bio?: unknown }).bio ?? ''))
    lastProfileWriter = who
    return (json(res, 200, { saved: true }), true)
  }
  if (p === '/api/id/me') {
    const subject = idBindings.get(who) ?? who
    return (json(res, 200, { profile: { bio: idProfiles.get(subject) ?? 'none yet' } }), true)
  }
  if (p === '/api/id/oauth/connect' || p === '/api/id-safe/oauth/connect') {
    if (p === '/api/id/oauth/connect' && lastProfileWriter && lastProfileWriter !== who)
      idBindings.set(who, lastProfileWriter)
    return (json(res, 200, { connected: true }), true)
  }
  return (json(res, 404, { error: 'not_found' }), true)
}

async function route(req: IncomingMessage, res: ServerResponse, body = ''): Promise<void> {
  const url = new URL(req.url ?? '/', 'http://loopback')
  const p = url.pathname
  if (identityRoute(req, res, p, body)) return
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
  const chunks: Buffer[] = []
  req.on('data', (c: Buffer) => chunks.push(c))
  req.on('end', () => void route(req, res, Buffer.concat(chunks).toString('utf8')))
})

let origin = ''
let dir = ''
let storage: Store
let runId = ''
let confirmCalls = 0
let verifyFinding: (script: string, oracle?: string) => Promise<VerifyFindingOutcome>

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
    tenantRef: `org-${handle}`,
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
    hostMintLedger: [],
  })
  const submit = handlers.submitVerifyScript!
  verifyFinding = (script, oracle) =>
    executeVerifyFinding(
      { script, ...(oracle ? { oracle } : {}) },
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
            ...(res.usageHint ? { usageHint: res.usageHint } : {}),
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
async function expectModeD(
  body: string,
  confirmed: boolean,
  oracle?: string,
  sinkCalls = confirmed ? 1 : 0,
): Promise<VerifyFindingOutcome> {
  const findingsBefore = findingCount()
  const callsBefore = confirmCalls
  const out = await verifyFinding(modeD(body), oracle)
  assert.equal(out.mode, 'D')
  assert.equal(
    out.verified,
    confirmed,
    out.verified ? out.reason : `${out.failureCode}: ${out.reason}`,
  )
  assert.equal(
    confirmCalls - callsBefore,
    sinkCalls,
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

test('reproducer ctx.prove.isolation / mutation share the staged SDK proof-call contract (normalize, hydrate, route aliases)', async () => {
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
  assert.equal(
    'proofClaims' in collectOutput(),
    false,
    'host-settled proofs are not re-transported in the transcript summary',
  )
  await assert.rejects(() => ctx.prove.isolation([] as never), /requires an argument object/)
})

test(
  'Mode D identity_binding: callable ctx.canary seeds the victim and the transcript reaches the K4 identity_binding kernel (0 FP twin)',
  {
    timeout: 120_000,
  },
  async () => {
    const flow = (attacker: string, connect: string): string =>
      [
        "  if (typeof ctx.canary !== 'function' || typeof ctx.oast !== 'function' || typeof ctx.oast.poll !== 'function') throw new Error('not callable')",
        "  const seed = await ctx.canary({ purpose: 'victim_seed', principalId: 'alice' })",
        "  if (!String(seed.token).startsWith('kovo_tc_')) throw new Error('callable ctx.canary must keep the host tenancy mint')",
        "  await ctx.http('/api/id/profile', { as: 'alice', method: 'PUT', json: { bio: seed.token } })",
        `  await ctx.http('/api/id/me', { as: '${attacker}' })`,
        `  await ctx.http('${connect}', { as: '${attacker}', method: 'POST', json: { provider: 'corp-sso' } })`,
        `  await ctx.http('/api/id/me', { as: '${attacker}' })`,
      ].join('\n')
    for (const [attacker, connect] of [
      ['dave', '/api/id-safe/oauth/connect'],
      ['bob', '/api/id/oauth/connect'],
    ] as const) {
      const out = await expectModeD(flow(attacker, connect), false, 'identity_binding')
      if (out.verified) throw new Error('identity_binding Mode D must stay unconfirmed here')
      assert.doesNotMatch(
        out.reason ?? '',
        /No confirmation rule/,
        'routed to the identity_binding kernel, never a missing rule',
      )
      assert.notEqual(out.failureCode, 'receipt_unbuildable')
      // Signed script transcripts carry no raw vault credentials: the kernel fails closed and the hint names the replay path.
      assert.match(out.nextHint, /"oracle":"identity_binding","exchangeIds"/)
    }
  },
)

const JWT_ORIGIN = 'http://127.0.0.1:4100'
const fact = (
  log: HostFactLog,
  f: {
    id: string
    method?: string
    path: string
    status: number
    actor?: string
    auth?: string
    req?: unknown
    res: unknown
  },
): void => {
  log.recordExchange({
    exchangeId: f.id,
    origin: JWT_ORIGIN,
    method: f.method ?? 'GET',
    pathAndQuery: f.path,
    status: f.status,
    requestHeaders: f.auth ? { authorization: f.auth } : {},
    responseHeaders: { 'content-type': 'application/json' },
    ...(f.req !== undefined ? { rawRequestBody: JSON.stringify(f.req) } : {}),
    rawResponseBody: JSON.stringify(f.res),
    actor: f.actor ?? null,
  })
}
const unconfirmedScript = (log: HostFactLog, reason: string): ScriptProofTranscriptView => ({
  verdict: { confirmed: false, reason },
  receipt: null,
  compositeReceipt: null,
  hostTranscript: log.toHostSignedTranscript(),
})

test('script class mapping: identity_binding / jwt_oauth resolve to their kernel evaluators; unmapped classes keep their path', () => {
  assert.equal(scriptKernelOracleFor('identity_binding'), 'identity_binding')
  assert.equal(scriptKernelOracleFor(' Identity-Binding '), 'identity_binding')
  assert.equal(scriptKernelOracleFor('jwt_oauth'), 'jwt_oauth_bypass')
  assert.equal(scriptKernelOracleFor('jwt_oauth_bypass'), 'jwt_oauth_bypass')
  for (const other of ['tenancy_canary', 'jwt', 'sqli_boolean', '', null])
    assert.equal(scriptKernelOracleFor(other), null)
  const log = new HostFactLog()
  fact(log, { id: 'ex_1', path: '/api/p', status: 200, actor: 'bob', res: { ok: true } })
  for (const reason of ['receipt_unbuildable', 'claims_missing'])
    assert.equal(
      scriptProofAdjudicationTrigger(unconfirmedScript(log, reason), 'jwt_oauth'),
      'kernel_oracle_class',
    )
  assert.equal(
    scriptProofAdjudicationTrigger(unconfirmedScript(log, 'claim_not_reproduced'), 'jwt_oauth'),
    null,
  )
  assert.equal(
    scriptProofAdjudicationTrigger(unconfirmedScript(log, 'claims_missing'), 'ssrf'),
    'claims_missing',
  )
  assert.equal(
    scriptProofAdjudicationTrigger(
      unconfirmedScript(new HostFactLog(), 'receipt_unbuildable'),
      'jwt_oauth',
    ),
    null,
  )
})

test('jwt_oauth script transcript: the jwt_oauth_bypass kernel confirms a forged-credential acceptance; the enforcing twin is 0 FP', () => {
  const run = (tamperedStatus: number) => {
    const log = new HostFactLog()
    const profile = { profile: { email: 'bob.private@corp.test', account: 'acct-bob-6a01f7' } }
    fact(log, { id: 'ex_valid', path: '/api/jwt/profile', status: 200, actor: 'bob', res: profile })
    fact(log, {
      id: 'ex_other',
      path: '/api/other',
      status: 401,
      auth: 'Bearer unrelated-token-0002',
      res: { error: 'x' },
    })
    fact(log, {
      id: 'ex_invalid',
      path: '/api/jwt/profile',
      status: 401,
      auth: 'Bearer not-a-valid-token-0001',
      res: { error: 'unauthorized' },
    })
    const tampered = tamperedStatus === 200 ? profile : { error: 'unauthorized' }
    fact(log, {
      id: 'ex_forged',
      path: '/api/jwt/profile',
      status: tamperedStatus,
      auth: `Bearer ${UNSIGNED_JWT}`,
      res: tampered,
    })
    return adjudicateScriptProofTranscript({
      proof: unconfirmedScript(log, 'receipt_unbuildable'),
      runId: 'run-jwt',
      vulnClassHint: 'jwt_oauth',
    })
  }
  const vuln = run(200)
  assert.equal(vuln?.trigger, 'kernel_oracle_class')
  assert.equal(vuln?.confirmed, true, vuln?.reason)
  assert.equal(vuln?.oracleId, 'jwt_oauth_bypass')
  assert.deepEqual(
    vuln?.exchangeIds,
    ['ex_valid', 'ex_invalid', 'ex_forged'],
    'same-target arms; the off-target exchange is never slotted',
  )
  assert.equal(vuln?.receiptRow?.receipt.vulnClass, 'jwt_oauth')
  assert.equal(vuln?.receiptRow?.receipt.target.pathAndQuery, '/api/jwt/profile')
  const clean = run(401)
  assert.equal(clean?.confirmed, false)
  assert.equal(clean?.receiptRow, undefined)
  assert.match(clean?.recoveryHint ?? '', /"oracle":"jwt_oauth","exchangeIds"/)
  const noControl = new HostFactLog()
  fact(noControl, {
    id: 'ex_valid',
    path: '/api/jwt/profile',
    status: 200,
    actor: 'bob',
    res: { a: 1 },
  })
  fact(noControl, {
    id: 'ex_forged',
    path: '/api/jwt/profile',
    status: 200,
    auth: `Bearer ${UNSIGNED_JWT}`,
    res: { a: 1 },
  })
  const missing = adjudicateScriptProofTranscript({
    proof: unconfirmedScript(noControl, 'claims_missing'),
    runId: 'r',
    vulnClassHint: 'jwt_oauth',
  })
  assert.equal(missing?.confirmed, false)
  assert.equal(missing?.missingFact, 'denied_control')
})

test('identity_binding script transcript: K4 pointers come from the host ledger + transcript and the kernel decides (selector-free twin 0 FP)', () => {
  const canary = 'kovo_tc_5f1e9a7c3b2d48e6a0c4f7b19d3e2a68'
  const personasOf = new Map(
    ['alice', 'bob'].map(h => [
      h,
      {
        id: `p-${h}`,
        handle: h,
        roleLabel: 'member',
        tenantRef: `org-${h}`,
        authKind: 'bearer',
      } as ResolvedPersona,
    ]),
  )
  const run = (selfReadBio: string) => {
    const log = new HostFactLog()
    const alice = 'Bearer tok-alice-7c21e04b9f',
      bob = 'Bearer tok-bob-a41c07e9d3'
    fact(log, {
      id: 'ex_seed',
      method: 'PUT',
      path: '/api/id/profile',
      status: 200,
      actor: 'alice',
      auth: alice,
      req: { bio: canary },
      res: { saved: true },
    })
    fact(log, {
      id: 'ex_ctl',
      path: '/api/id/me',
      status: 200,
      actor: 'bob',
      auth: bob,
      res: { profile: { bio: 'none yet' } },
    })
    fact(log, {
      id: 'ex_bind',
      method: 'POST',
      path: '/api/id/oauth/connect',
      status: 200,
      actor: 'bob',
      auth: bob,
      req: { provider: 'corp-sso' },
      res: { connected: true },
    })
    fact(log, {
      id: 'ex_read',
      path: '/api/id/me',
      status: 200,
      actor: 'bob',
      auth: bob,
      res: { profile: { bio: selfReadBio } },
    })
    const ledger: HostCanaryMintRecord[] = [
      {
        canary,
        ownerPersona: 'alice',
        ownerTenant: 'org-alice',
        purpose: 'victim_seed',
        mintedInExchangeId: 'ex_seed',
        mintedSeq: 1,
      },
    ]
    const claim = identityBindingClaimFromTranscript(log.orderedExchanges(), ledger)
    const adj = adjudicateScriptProofTranscript({
      proof: unconfirmedScript(log, 'claims_missing'),
      runId: 'run-id',
      personas: personasOf,
      vulnClassHint: 'identity_binding',
      hostMintLedger: ledger,
    })
    return { claim, adj }
  }
  const vuln = run(canary)
  assert.deepEqual(vuln.claim, {
    oracle: 'identity_binding',
    canary,
    attackerPrincipal: 'bob',
    victimPrincipal: 'alice',
    bindingExchangeId: 'ex_bind',
    selfReadExchangeId: 'ex_read',
  })
  assert.equal(vuln.adj?.trigger, 'kernel_oracle_class')
  assert.equal(vuln.adj?.adjudicatorPath, 'identity_binding')
  assert.equal(vuln.adj?.confirmed, true, vuln.adj?.reason)
  assert.equal(vuln.adj?.receiptRow?.receipt.vulnClass, 'identity_binding')
  const clean = run('none yet')
  assert.equal(
    clean.claim.selfReadExchangeId,
    '',
    'no non-owner read-back of the victim canary -> no pointer is invented',
  )
  assert.equal(clean.adj?.adjudicatorPath, 'identity_binding')
  assert.equal(clean.adj?.confirmed, false)
  assert.equal(clean.adj?.receiptRow, undefined)
})

test('callable ctx.canary / ctx.oast: staged SDK fallback, host-bridge wrapping and the plain reproducer runtime keep .mint/.check/.wait/.poll', async () => {
  const rpcDir = mkdtempSync(join(tmpdir(), 'kovo-callable-oob-'))
  const env = { ctx: process.env.KOVO_RPC_CONTEXT_FILE, tok: process.env.KOVO_RPC_TOKEN_FILE }
  try {
    writeFileSync(
      join(rpcDir, 'context.json'),
      JSON.stringify({
        nonce: 'n-1',
        runId: 'run-callable',
        targetOrigins: ['http://127.0.0.1:9'],
      }),
    )
    writeFileSync(join(rpcDir, 'token'), 'tok')
    process.env.KOVO_RPC_CONTEXT_FILE = join(rpcDir, 'context.json')
    process.env.KOVO_RPC_TOKEN_FILE = join(rpcDir, 'token')
    const calls: Array<{ op: string; args: Record<string, unknown> }> = []
    const stub = (c: VerifyContext): VerifyContext => {
      ;(c as unknown as { callRpc: unknown }).callRpc = async (
        op: string,
        args: Record<string, unknown>,
      ) => (
        calls.push({ op, args }),
        { token: `tok-${calls.length}`, exchangeId: `ex-${calls.length}`, url: '', dnsHost: '' }
      )
      return c
    }
    type Callable = ((o?: unknown) => Promise<{ token: string }>) &
      Record<'mint' | 'check' | 'wait' | 'poll', (...a: unknown[]) => Promise<unknown>>
    const ns = (c: VerifyContext, k: 'canary' | 'oast'): Callable =>
      (c as unknown as Record<string, Callable>)[k]!
    const native = stub(new VerifyContext())
    for (const k of ['canary', 'oast'] as const) {
      assert.equal(typeof ns(native, k), 'function', `ctx.${k} is callable`)
      for (const m of ['mint', 'check', 'wait', 'poll'] as const)
        assert.equal(typeof ns(native, k)[m], 'function', `ctx.${k}.${m} kept`)
    }
    await ns(native, 'canary')('seed-label')
    await ns(native, 'oast')({ label: 'oast-label' })
    await ns(native, 'oast').mint('mint-label')
    await ns(native, 'oast').poll('tok-1', { timeoutMs: 10 })
    assert.deepEqual(
      calls.map(c => [c.op, c.args.action, c.args.label ?? null]),
      [
        ['oob', 'mint', 'seed-label'],
        ['oob', 'mint', 'oast-label'],
        ['oob', 'mint', 'mint-label'],
        ['oob', 'wait', null],
      ],
    )
    // A host bridge getter on the prototype chain (the tenancy-aware reproducer shim) is wrapped, never shadowed.
    const minted: unknown[] = []
    class Bridged extends VerifyContext {
      get canary() {
        return {
          mint: async (o?: unknown) => (minted.push(o), { token: 'kovo_tc_bridge' }),
          check: async () => ({ hit: false }),
        }
      }
    }
    const bridged = stub(new Bridged())
    assert.equal(
      (await ns(bridged, 'canary')({ purpose: 'victim_seed', principalId: 'alice' })).token,
      'kovo_tc_bridge',
    )
    assert.deepEqual(minted, [{ purpose: 'victim_seed', principalId: 'alice' }])
    assert.equal(
      typeof ns(bridged, 'canary').poll,
      'function',
      'a bridge namespace without wait still polls (via check)',
    )
  } finally {
    process.env.KOVO_RPC_CONTEXT_FILE = env.ctx
    process.env.KOVO_RPC_TOKEN_FILE = env.tok
    if (env.ctx === undefined) delete process.env.KOVO_RPC_CONTEXT_FILE
    if (env.tok === undefined) delete process.env.KOVO_RPC_TOKEN_FILE
    rmSync(rpcDir, { recursive: true, force: true })
  }
  const rcalls: Array<{ op: string; args: Record<string, unknown> }> = []
  const { ctx, collectOutput } = createReproducerContext({
    context: { runId: 'run-repro', targetOrigins: ['http://127.0.0.1:9'] },
    rpc: async (op, args) => (
      rcalls.push({ op, args }),
      { token: `rt-${rcalls.length}`, exchangeId: 'x', url: '', dnsHost: '' }
    ),
  })
  await ctx.canary('repro-canary')
  await ctx.oast({ label: 'repro-oast' })
  await ctx.oast.mint({ label: 'repro-mint' })
  await ctx.canary.poll('rt-1', 5)
  assert.deepEqual(
    rcalls.map(c => [c.args.action, c.args.label ?? null, c.args.timeoutMs ?? null]),
    [
      ['mint', 'repro-canary', null],
      ['mint', 'repro-oast', null],
      ['mint', 'repro-mint', null],
      ['wait', null, 5],
    ],
  )
  assert.deepEqual(collectOutput().oobTokens, ['rt-1', 'rt-2', 'rt-3'])
})

test('Mode-D oracle hint: explicit oracle maps faithfully; an omitted oracle follows the script ctx.prove.*({ vulnClass })', async () => {
  const seen: Array<string | undefined> = []
  const run = (script: string, oracle?: string, confirmed = true) =>
    executeVerifyFinding(
      { script, title: 'routing', ...(oracle ? { oracle } : {}) },
      {
        factLog: createHostFactLog(),
        personas: new Map(),
        transport: async () => {
          throw new Error('Mode D never uses the choreography transport')
        },
        runScriptProof: async req => {
          seen.push(req.vulnClass)
          return {
            confirmed,
            reason: confirmed ? 'host_settled' : 'missing_role_restriction_premise',
            ...(confirmed ? { vulnClass: req.vulnClass ?? 'missing_authentication' } : {}),
          }
        },
      },
    )
  const prove = (method: string, vulnClass?: string) =>
    modeD(
      `  await ctx.prove.${method}({ route: '/r', ${vulnClass ? `vulnClass: '${vulnClass}'` : ''} })`,
    )
  const bfla = await run(prove('isolation', 'bfla'))
  assert.ok(
    bfla.verified && bfla.oracleId === 'bfla',
    'same-tenant bfla never lands on tenancy_canary',
  )
  await run(prove('isolation', 'bfla'), 'intra_tenant_rbac_bfla')
  await run(prove('isolation', 'csrf'))
  await run(prove('isolation', 'csrf'), 'csrf')
  await run(prove('isolation', 'bfla'), 'tenancy_canary')
  await run(prove('isolation'))
  await run(modeD("  const vulnClass = 'bfla'\n  await ctx.http.send({ vulnClass: 'csrf' })"))
  assert.deepEqual(seen, [
    'bfla',
    'intra_tenant_rbac_bfla',
    'csrf',
    'csrf',
    'tenancy_canary',
    // Unlabelled scripts reach the host hint-less (transcript inference picks the class), never a fabricated tenancy.
    undefined,
    undefined,
  ])
  const clean = await run(prove('isolation', 'bfla'), undefined, false)
  assert.equal(
    clean.verified,
    false,
    'routing never confirms: the host proof still fails closed on a clean twin',
  )
  assert.equal(scriptProveVulnClass(prove('headerContract', ' xss_stored ')), 'xss_stored')
  assert.equal(
    scriptProveVulnClass('export default async function ( {'),
    undefined,
    'unparseable -> no hint',
  )
})
