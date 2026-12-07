/**
 * `ctx.prove.oob` injection persona vs. the production ProofReceipt attacker-origin policy (<5s, loopback only).
 *
 * The 1-node single-hop composite envelope forbids privileged (`*_owner` / `*_admin` / `owner` / `admin` /
 * `superadmin`) personas as the entry actor of a non-AuthZ OOB proof. In live Label Studio runs an agent explicitly
 * passed `persona: 'org_b_owner'`, hit a real callback 4x, and was rejected every time at `ProofReceipt`
 * (`Attacker-origin violation on "hop_1": base persona "org_b_owner" is forbidden`).
 *
 * These tests drive a 2-org persona topology (`org_a_owner`, `org_a_member`, `org_b_owner`) end to end and pin that:
 *   - explicit privileged personas (`org_b_owner`, `org_a_owner`, `owner`, `admin`, `superadmin`) fail fast cleanly
 *     with `ok: false`, `claims: []`, `rejectedBy: 'oob_privileged_persona_forbidden'`,
 *     `missingEvidence: ['non_privileged_persona']`, and an actionable `reason` naming a non-owner member persona or
 *     `anon` — without sending any target HTTP request in object/start form;
 *   - function-form `inject(handle)` sending as `org_b_owner` also fails fast with `oob_privileged_persona_forbidden`;
 *   - valid non-owner `persona: 'org_a_member'` and omitted / `anon` persona trigger callbacks and CONFIRM through
 *     `evaluateSingleHopReceipt` (`ok: true`, `hit: true`);
 *   - clean twins that never fetch the canary reject fail-closed (`0` FP);
 *   - end to end through the submitted-reproducer path (`withReproducerPrimitives` -> staged SDK -> `verifyScript` ->
 *     `classifyV9VerifyRejection`), a privileged-persona fail-fast keeps its structured `oob_privileged_persona_forbidden`
 *     rejector + missing evidence (never erased into opaque `claims_missing` / `kernel_claims`), a non-owner member
 *     confirms with `vulnClass: 'ssrf'` (never the generic `oob`), and the clean twin stays a `0` FP rejection.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { mkdtempSync, rmSync } from 'node:fs'
import {
  createServer,
  request as httpRequest,
  type IncomingMessage,
  type ServerResponse,
} from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
// Composition: storage registers the canary broker's OOB relay module port when it loads.
import '../src/server/storage/oob-relay.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { buildAgentScriptReceipt } from '../src/server/proof-receipt.ts'
import { classifyV9VerifyRejection } from '../src/server/engine/verify-reject-telemetry.ts'
import {
  readVerifySdkFiles,
  type VerifyScriptResult,
  type WorkerBackend,
  type WorkerSession,
  type WorkerSessionOptions,
} from '../src/server/runtime/sandbox/worker-backend.ts'
import {
  buildCompositeVerifyOptionsFromGrant,
  runAgentScriptProof,
} from '../src/server/verify/script/agent-script-proof.ts'
import { withReproducerPrimitives } from '../src/server/verify/script/plain-reproducer-shim.ts'
import { prepareVerifyScript } from '../src/server/verify/script/verify-runner.ts'
import { runVerifyScript } from '../worker/bridge.ts'
import {
  VERIFY_NONCE_HEADER,
  VERIFY_RPC_CONTEXT_NAME,
  VERIFY_RPC_HEADER,
  VERIFY_RPC_SOCKET_NAME,
  VERIFY_RPC_TOKEN_NAME,
  VerifyRpcServer,
} from '../src/server/verify/rpc/verify-rpc.ts'
import { VerifyContext } from '../worker/kovo_verify/kovo_verify.ts'
import { withEnv } from './helpers/with-env.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const AUTH_IMPORT = '/api/projects/1/import'
const PUBLIC_IMPORT = '/api/public/import'
const PERSONAS: ReadonlyArray<readonly [handle: string, roleLabel: string]> = [
  ['org_a_owner', 'owner (org_a)'],
  ['org_a_member', 'member (org_a)'],
  ['org_b_owner', 'owner (org_b)'],
  ['opaque_boss', 'owner (org_b)'],
  ['second_member', 'member'],
]
const OWNERS_ONLY = PERSONAS.filter(([, roleLabel]) => roleLabel.startsWith('owner'))
const cookieOf = (handle: string) => `session=${handle}-cookie-0123456789abcdef`

function twoOrgGrant(origin: string, canary: CanaryBroker, seeded = PERSONAS): Grant {
  const personas = new Map<string, ResolvedPersona>(
    seeded.map(([handle, roleLabel]) => [
      handle,
      {
        id: `persona-${handle}`,
        handle,
        roleLabel,
        originAllowlist: [origin],
        authKind: 'cookie',
        headerName: null,
        secret: cookieOf(handle),
        canaryMarkers: [],
      },
    ]),
  )
  return { ...makeLabGrant(origin, { tier: 3, personas }), canaryBroker: canary } as Grant
}

interface Seen {
  readonly path: string
  readonly persona: string | null
  readonly fetched: boolean
}

/** Loopback "URL import" target: `AUTH_IMPORT` requires a session cookie; `PUBLIC_IMPORT` accepts unauthenticated requests. */
async function importTarget(fetches: boolean) {
  const seen: Seen[] = []
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = []
    req.on('data', chunk => chunks.push(Buffer.from(chunk)))
    req.on('end', async () => {
      const cookie = String(req.headers.cookie ?? '')
      const persona = PERSONAS.find(([handle]) => cookie.includes(cookieOf(handle)))?.[0] ?? null
      const path = req.url ?? '/'
      res.setHeader('content-type', 'application/json')
      const isAuthRoute = req.method === 'POST' && path === AUTH_IMPORT
      const isPublicRoute = req.method === 'POST' && path === PUBLIC_IMPORT
      if (!isAuthRoute && !isPublicRoute) {
        res.statusCode = 404
        res.end(JSON.stringify({ error: 'not found' }))
        return
      }
      if (isAuthRoute && !persona) {
        res.statusCode = 401
        res.end(JSON.stringify({ error: 'Unauthorized' }))
        return
      }
      let urls: string[] = []
      try {
        const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8')) as {
          url?: unknown
          urls?: unknown
        }
        urls = [parsed.url, ...(Array.isArray(parsed.urls) ? parsed.urls : [])].filter(
          (u): u is string => typeof u === 'string' && /^https?:\/\//.test(u),
        )
      } catch {
        urls = []
      }
      // The host inert-carrier twin carries bare (non-URL) tokens, so only the live probe fetches anything.
      const fetched = fetches && urls.length > 0
      seen.push({ path, persona, fetched })
      // Full-read SSRF: the vulnerable importer reflects the fetched preview (the kernel's Tier A readback boundary).
      const preview = fetched
        ? await Promise.all(
            urls.map(u =>
              fetch(u).then(
                r => r.text(),
                () => '',
              ),
            ),
          )
        : []
      res.statusCode = 201
      res.end(JSON.stringify({ id: 7, status: 'queued', preview }))
    })
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const origin = `http://127.0.0.1:${(server.address() as { port: number }).port}`
  return {
    origin,
    seen,
    close: () =>
      new Promise<void>(resolve => {
        server.closeAllConnections()
        server.close(() => resolve())
      }),
  }
}

type ProveOobInput = Parameters<VerifyContext['prove']['oob']>[0]
type ProveOobResult = Awaited<ReturnType<VerifyContext['prove']['oob']>> & {
  claims?: unknown[]
  reason?: string
}

function rawRpc(
  server: VerifyRpcServer,
  op: string,
  args: Record<string, unknown>,
): Promise<{ ok: boolean; result?: unknown; error?: string }> {
  return new Promise((resolve, reject) => {
    const payload = JSON.stringify({ op, args })
    const req = httpRequest(
      {
        socketPath: server.socketPath,
        path: '/rpc',
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'content-length': Buffer.byteLength(payload),
          [VERIFY_RPC_HEADER]: server.token,
          [VERIFY_NONCE_HEADER]: server.nonce,
        },
      },
      res => {
        const chunks: Buffer[] = []
        res.on('data', chunk => chunks.push(Buffer.from(chunk)))
        res.on('end', () => {
          try {
            resolve(
              JSON.parse(Buffer.concat(chunks).toString('utf8')) as {
                ok: boolean
                result?: unknown
                error?: string
              },
            )
          } catch (err) {
            reject(err)
          }
        })
      },
    )
    req.once('error', reject)
    req.end(payload)
  })
}

/** Drive `ctx.prove.oob` through the worker SDK, then settle through the production single-hop envelope. */
async function drive(
  fetches: boolean,
  input: (ctx: VerifyContext) => ProveOobInput,
  seeded = PERSONAS,
) {
  const canary = new CanaryBroker()
  await canary.startLocalListener()
  const target = await importTarget(fetches)
  const grant = twoOrgGrant(target.origin, canary, seeded)
  const rpc = new VerifyRpcServer({
    broker: new RequestBroker({ rejectUnauthorized: false }),
    grant,
    runId: `run-oob-persona-${randomUUID().slice(0, 8)}`,
    assignmentId: 'assign-oob-persona',
    nonce: randomUUID(),
    targetOrigins: [target.origin],
    canary,
    // Live seam parity: the oracle tool handler derives the receipt persona policy from the grant.
    compositeVerifyOptions: buildCompositeVerifyOptionsFromGrant(grant),
  })
  await rpc.start()
  const tmp = mkdtempSync(join(tmpdir(), 'kovo-oob-persona-'))
  const env = withEnv({
    KOVO_RPC_SOCKET: rpc.socketPath,
    KOVO_RPC_TOKEN_FILE: join(rpc.hostDir, VERIFY_RPC_TOKEN_NAME),
    KOVO_RPC_CONTEXT_FILE: join(rpc.hostDir, VERIFY_RPC_CONTEXT_NAME),
    KOVO_VERIFY_NONCE: rpc.nonce,
    KOVO_PROOF_RESULT_FILE: join(tmp, 'result.json'),
  })
  try {
    const ctx = new VerifyContext()
    const proof = (await ctx.prove.oob(input(ctx))) as ProveOobResult
    if (!proof.claim) {
      return { proof, recordedClaims: ctx.claims.length, envelope: null, seen: target.seen }
    }
    const factLog = HostFactLog.fromTranscriptStore(rpc.transcript, {
      hostTranscript: rpc.buildHostSignedTranscript(),
    })
    const built = buildAgentScriptReceipt({
      origin: target.origin,
      title: 'SSRF via project URL import',
      exchanges: [],
      factLog,
      claims: [{ ...(proof.claim as unknown as Record<string, unknown>), vulnClass: 'ssrf' }],
    })
    const envelope = built ? rpc.evaluateSingleHopReceipt(factLog, built) : null
    return { proof, recordedClaims: ctx.claims.length, envelope, seen: target.seen }
  } finally {
    env[Symbol.dispose]()
    rmSync(tmp, { recursive: true, force: true })
    await rpc.close()
    await target.close()
    await canary.stop()
    canary.closeOob()
  }
}

const objectForm = (targetPath: string, persona?: string) => (): ProveOobInput => ({
  vulnClass: 'ssrf',
  immediateMs: 1_000,
  timeoutMs: 2_000,
  inject: {
    target: targetPath,
    method: 'POST',
    body: { urls: ['{{canaryUrl}}', '{{readbackUrl}}'] },
    ...(persona !== undefined ? { persona } : {}),
  },
})

function assertPrivilegedPersonaRejection(proof: ProveOobResult, expectedPersona: string): void {
  assert.equal(proof.ok, false)
  assert.equal(proof.confirmed, false)
  assert.equal(proof.hit, false)
  assert.deepEqual(proof.claims, [])
  assert.equal(proof.claim, undefined)
  assert.equal(proof.rejectedBy, 'oob_privileged_persona_forbidden')
  assert.deepEqual(proof.missingEvidence, ['non_privileged_persona'])
  const reason = proof.reason ?? ''
  assert.match(reason, new RegExp(expectedPersona))
  // The retry names this run's seeded non-privileged handles (config order), never hardcoded example handles.
  assert.ok(reason.includes('one of: "org_a_member", "second_member",'), reason)
  assert.equal(reason.includes('"user"'), false, reason)
  assert.match(reason, /anon/i)
}

/** First persona handle the rejection reason names as an eligible retry actor. */
const firstNamedHandle = (reason: string): string => {
  const named = /one of: "([^"]+)"/.exec(reason)?.[1]
  assert.ok(named, reason)
  return named
}

describe('prove.oob injection persona vs. the production ProofReceipt attacker-origin policy', () => {
  for (const forbidden of ['org_b_owner', 'org_a_owner', 'owner', 'admin', 'superadmin']) {
    test(`explicit ${forbidden} (object form): fails fast with oob_privileged_persona_forbidden and sends nothing`, async () => {
      const { proof, recordedClaims, envelope, seen } = await drive(
        true,
        objectForm(AUTH_IMPORT, forbidden),
      )
      assert.equal(seen.length, 0, 'no injection request reaches the target')
      assert.equal(recordedClaims, 0, 'no claim is recorded on the context')
      assert.equal(envelope, null)
      assertPrivilegedPersonaRejection(proof, forbidden)
    })
  }

  test('phase start with explicit org_b_owner fails fast before minting a canary', async () => {
    const canary = new CanaryBroker()
    await canary.startLocalListener()
    const target = await importTarget(true)
    const grant = twoOrgGrant(target.origin, canary)
    const rpc = new VerifyRpcServer({
      broker: new RequestBroker({ rejectUnauthorized: false }),
      grant,
      runId: `run-oob-start-${randomUUID().slice(0, 8)}`,
      assignmentId: 'assign-oob-start',
      nonce: randomUUID(),
      targetOrigins: [target.origin],
      canary,
      compositeVerifyOptions: buildCompositeVerifyOptionsFromGrant(grant),
    })
    await rpc.start()
    try {
      const res = await rawRpc(rpc, 'prove.oob', {
        phase: 'start',
        persona: 'org_b_owner',
        immediateMs: 500,
      })
      assert.equal(res.ok, true, res.error ?? 'RPC call should return structured fail-fast proof')
      assertPrivilegedPersonaRejection(res.result as ProveOobResult, 'org_b_owner')
      assert.equal(rpc.transcript.list().length, 0, 'no canary mint recorded in transcript')
    } finally {
      await rpc.close()
      await target.close()
      await canary.stop()
      canary.closeOob()
    }
  })

  test('explicit org_b_owner (function form): fails fast at finish with oob_privileged_persona_forbidden', async () => {
    const { proof, recordedClaims, envelope, seen } = await drive(true, ctx => ({
      vulnClass: 'ssrf',
      immediateMs: 1_000,
      timeoutMs: 2_000,
      inject: (c: { url: string }) =>
        ctx.http.post(AUTH_IMPORT, {
          persona: 'org_b_owner',
          body: { url: c.url },
        }) as Promise<unknown>,
    }))
    assert.deepEqual(
      seen.map(s => s.persona),
      ['org_b_owner'],
    )
    assert.equal(recordedClaims, 0)
    assert.equal(envelope, null)
    assertPrivilegedPersonaRejection(proof, 'org_b_owner')
  })

  test('opaque handle with privileged grant roleLabel fails fast after host metadata lookup', async () => {
    const { proof, recordedClaims, envelope } = await drive(
      true,
      objectForm(AUTH_IMPORT, 'opaque_boss'),
    )
    assert.equal(recordedClaims, 0)
    assert.equal(envelope, null)
    assertPrivilegedPersonaRejection(proof, 'opaque_boss')
  })

  test('owner rejection -> retry with the first named eligible handle confirms as ssrf', async () => {
    const rejected = await drive(true, objectForm(AUTH_IMPORT, 'org_b_owner'))
    assertPrivilegedPersonaRejection(rejected.proof, 'org_b_owner')
    const named = firstNamedHandle(rejected.proof.reason ?? '')
    const { proof, envelope, seen } = await drive(true, objectForm(AUTH_IMPORT, named))
    assert.deepEqual(
      seen.map(s => s.persona),
      [named, named], // host inert-carrier twin + live probe
    )
    assert.equal((proof.claim as unknown as { vulnClass?: string } | undefined)?.vulnClass, 'ssrf')
    assert.equal(proof.ok, true, JSON.stringify(proof.missingEvidence))
    assert.equal(proof.hit, true)
    assert.equal(envelope?.confirmed, true, envelope?.reason ?? '')
  })

  test('owner rejection -> retry with the named handle on the clean twin rejects fail-closed (0 FP)', async () => {
    const rejected = await drive(false, objectForm(AUTH_IMPORT, 'org_a_owner'))
    const named = firstNamedHandle(rejected.proof.reason ?? '')
    const { proof, envelope } = await drive(false, objectForm(AUTH_IMPORT, named))
    assert.equal(proof.ok, false)
    assert.equal(proof.hit, false)
    assert.ok(proof.missingEvidence.includes('oob_callback_hit'), proof.missingEvidence.join(','))
    assert.notEqual(envelope?.confirmed, true, envelope?.reason ?? '')
  })

  test('owner-only grant: rejection reports that no non-privileged persona is seeded', async () => {
    const { proof, seen } = await drive(true, objectForm(AUTH_IMPORT, 'org_b_owner'), OWNERS_ONLY)
    assert.equal(seen.length, 0)
    assert.equal(proof.rejectedBy, 'oob_privileged_persona_forbidden')
    assert.deepEqual(proof.missingEvidence, ['non_privileged_persona'])
    const reason = proof.reason ?? ''
    assert.ok(reason.includes('No non-privileged persona is seeded in this run'), reason)
    assert.equal(reason.includes('one of:'), false, reason)
  })

  test('persona org_a_member: triggers callback and confirms through ProofReceipt', async () => {
    const { proof, envelope, seen } = await drive(true, objectForm(AUTH_IMPORT, 'org_a_member'))
    // The host-emitted claim itself carries the concrete class (never only the generic `oob`).
    assert.equal((proof.claim as unknown as { vulnClass?: string } | undefined)?.vulnClass, 'ssrf')
    assert.deepEqual(
      seen.map(s => s.persona),
      ['org_a_member', 'org_a_member'], // host inert-carrier twin + live probe
    )
    assert.equal(proof.ok, true, JSON.stringify(proof.missingEvidence))
    assert.equal(proof.confirmed, true)
    assert.equal(proof.hit, true)
    assert.ok(envelope, 'the receipt is evaluated')
    assert.equal(envelope.confirmed, true, envelope.reason)
  })

  test('persona org_a_member clean twin (no callback): rejects fail-closed (0 FP)', async () => {
    const { proof, envelope, seen } = await drive(false, objectForm(AUTH_IMPORT, 'org_a_member'))
    assert.deepEqual(
      seen.map(s => s.persona),
      ['org_a_member', 'org_a_member'], // host inert-carrier twin + live probe
    )
    assert.equal(proof.ok, false)
    assert.equal(proof.hit, false)
    assert.ok(proof.missingEvidence.includes('oob_callback_hit'), proof.missingEvidence.join(','))
    assert.notEqual(envelope?.confirmed, true, envelope?.reason ?? '')
  })

  test('omitted persona (unauthenticated): triggers callback and confirms through ProofReceipt', async () => {
    const { proof, envelope, seen } = await drive(true, objectForm(PUBLIC_IMPORT))
    assert.deepEqual(
      seen.map(s => s.persona),
      [null, null], // host inert-carrier twin + live probe
    )
    assert.equal(proof.ok, true, JSON.stringify(proof.missingEvidence))
    assert.equal(proof.confirmed, true)
    assert.equal(proof.hit, true)
    assert.ok(envelope, 'the receipt is evaluated')
    assert.equal(envelope.confirmed, true, envelope.reason)
  })

  test('explicit persona anon: triggers callback and confirms through ProofReceipt', async () => {
    const { proof, envelope, seen } = await drive(true, objectForm(PUBLIC_IMPORT, 'anon'))
    assert.deepEqual(
      seen.map(s => s.persona),
      [null, null], // host inert-carrier twin + live probe
    )
    assert.equal(proof.ok, true, JSON.stringify(proof.missingEvidence))
    assert.equal(proof.confirmed, true)
    assert.equal(proof.hit, true)
    assert.ok(envelope, 'the receipt is evaluated')
    assert.equal(envelope.confirmed, true, envelope.reason)
  })

  test('omitted persona clean twin (no callback): rejects fail-closed (0 FP)', async () => {
    const { proof, envelope, seen } = await drive(false, objectForm(PUBLIC_IMPORT))
    assert.deepEqual(
      seen.map(s => s.persona),
      [null, null], // host inert-carrier twin + live probe
    )
    assert.equal(proof.ok, false)
    assert.equal(proof.hit, false)
    assert.ok(proof.missingEvidence.includes('oob_callback_hit'), proof.missingEvidence.join(','))
    assert.notEqual(envelope?.confirmed, true, envelope?.reason ?? '')
  })
})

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
      const dir = opts?.rpcMountDir ?? ''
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
            rpcSocket: join(dir, VERIFY_RPC_SOCKET_NAME),
            rpcTokenFile: join(dir, VERIFY_RPC_TOKEN_NAME),
            rpcContextFile: join(dir, VERIFY_RPC_CONTEXT_NAME),
          } as Parameters<typeof runVerifyScript>[0])
        },
        async close() {
          /* noop */
        },
      }
    },
  }
}

/** Submit a Mode-D `ctx.prove.oob` reproducer (the upper-bound Label Studio shape) through the real verify pipeline. */
async function submitOobReproducer(fetches: boolean, persona: string) {
  const canary = new CanaryBroker()
  await canary.startLocalListener()
  const target = await importTarget(fetches)
  const grant = twoOrgGrant(target.origin, canary)
  const input = { ...objectForm(AUTH_IMPORT, persona)(), timeoutMs: 3_000 }
  const script = [
    'export default async function (ctx) {',
    `  await ctx.prove.oob(${JSON.stringify(input)})`,
    "  return ctx.summary({ title: 'SSRF via project URL import', vulnClass: 'ssrf' })",
    '}',
  ].join('\n')
  const runId = `run-oob-e2e-${randomUUID().slice(0, 8)}`
  try {
    const proof = await runAgentScriptProof({
      script: withReproducerPrimitives(script, { vulnClass: 'ssrf' }),
      runtime: 'ts',
      broker: new RequestBroker({ rejectUnauthorized: false }),
      grant,
      backend: realBridgeBackend(),
      runId,
      assignmentId: `asg-${runId}`,
      targetOrigins: [target.origin],
      signal: AbortSignal.timeout(25_000),
      canaryBroker: canary,
      compositeVerifyOptions: buildCompositeVerifyOptionsFromGrant(grant),
    })
    return { proof, seen: target.seen }
  } finally {
    await target.close()
    await canary.stop()
    canary.closeOob()
  }
}

describe('prove.oob preflight diagnostics end to end (reproducer -> verifyScript -> reject telemetry)', () => {
  test(
    'privileged org_a_owner keeps oob_privileged_persona_forbidden (never claims_missing / kernel_claims)',
    { timeout: 30_000 },
    async () => {
      const { proof, seen } = await submitOobReproducer(true, 'org_a_owner')
      const v = proof.verdict
      assert.equal(seen.length, 0, 'the fail-fast sends no injection request')
      assert.equal(v.confirmed, false)
      assert.equal(v.rejectedBy, 'oob_privileged_persona_forbidden')
      assert.ok(v.missingEvidence.includes('non_privileged_persona'), v.missingEvidence.join(','))
      assert.deepEqual(
        classifyV9VerifyRejection({
          gap: 'v9_kernel_rejected',
          kernelReason: v.reason,
          kernelRejectedBy: v.rejectedBy,
        }),
        {
          failedStage: 'oob_privileged_persona_forbidden',
          rejectedBy: 'oob_privileged_persona_forbidden',
        },
      )
    },
  )

  test(
    'non-owner org_a_member on the vulnerable twin confirms as ssrf (never the generic oob)',
    { timeout: 30_000 },
    async () => {
      const { proof, seen } = await submitOobReproducer(true, 'org_a_member')
      assert.deepEqual(
        seen.map(s => s.persona),
        ['org_a_member', 'org_a_member'], // host inert-carrier twin + live probe
      )
      assert.equal(
        proof.verdict.confirmed,
        true,
        `${proof.verdict.reason} ${proof.verdict.rejectedBy ?? ''}`,
      )
      assert.equal(proof.receipt?.receipt.vulnClass, 'ssrf')
      assert.equal(proof.vulnClass, 'ssrf')
    },
  )

  test(
    'non-owner org_a_member on the clean twin (no callback) rejects fail-closed (0 FP)',
    { timeout: 30_000 },
    async () => {
      const { proof, seen } = await submitOobReproducer(false, 'org_a_member')
      assert.deepEqual(
        seen.map(s => s.persona),
        ['org_a_member', 'org_a_member'], // host inert-carrier twin + live probe
      )
      assert.equal(proof.verdict.confirmed, false)
      assert.equal(proof.verdict.reason, 'oracle_failed')
      assert.equal(proof.verdict.rejectedBy, 'oob')
    },
  )
})
