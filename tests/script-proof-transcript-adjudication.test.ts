/**
 * Retire `claims_missing`: `submit_verify_script` -> HostTranscriptAdjudicator (one authoritative seam).
 *
 * Defensive QA verification (control vs. variant, benign canary markers only):
 *   1. End-to-end on a loopback app through the REAL worker runtime (`worker/bridge.ts runVerifyScript` + staged
 *      `kovo_verify.ts`), real `VerifyRpcServer`, real `RequestBroker`, and the live `submit_verify_script` handler:
 *      a plain 5-primitive reproducer with ZERO `claims[]` confirms a cross-tenant read on the vulnerable twin and
 *      rejects the clean twin with typed `missingFacts` — never `claims_missing` (0 FP).
 *   2. The appended reproducer shim maps `ctx.canary` / `ctx.oast` / `ctx.race` / `ctx.deriveCredential` /
 *      `{ credential }` / `ctx.summary` onto existing SDK RPC ops on the staged SDK (no new op, zero claims).
 *   3. `scriptProofAdjudicationTrigger` admits only claim-less transcripts and single-boundary composite
 *      `edge_binding` rejections; multi-hop edge failures, bad claims, and transcript-less runs stay final.
 *   4. Adjudicated rejections get enum codes from the typed missing fact, and ProofSynthesizer repair feedback
 *      carries `missingFacts`.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { eq } from 'drizzle-orm'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { HostSignedTranscript } from '../src/server/composite-receipt.ts'
import type { V9LiveMetrics, LiveRunGraph } from '../src/server/engine/live-adapters.ts'
import { createV9LiveOracleHandlers } from '../src/server/engine/oracle-tool-handlers.ts'
import { escalateStuckLead } from '../src/server/engine/proof-synthesizer.ts'
import { VERIFY_REJECT_CODE_RE } from '../src/server/engine/verify-reject-telemetry.ts'
import { readVerifySdkFiles, type WorkerBackend, type WorkerSession, type WorkerSessionOptions } from '../src/server/runtime/sandbox/worker-backend.ts'
import { findings } from '../src/server/storage/schema.ts'
import { Store } from '../src/server/store.ts'
import {
  scriptAdjudicationRejectCodes,
  scriptProofAdjudicationTrigger,
  type ScriptProofTranscriptView,
} from '../src/server/verify/adjudicator/script-proof-adjudication.ts'
import { VERIFY_RPC_CONTEXT_NAME, VERIFY_RPC_SOCKET_NAME, VERIFY_RPC_TOKEN_NAME } from '../src/server/verify/rpc/verify-rpc.ts'
import { prepareVerifyScript } from '../src/server/verify/script/verify-runner.ts'
import { runVerifyScript } from '../worker/bridge.ts'
import { REPRODUCER_SHIM_MARKER, withReproducerPrimitives } from '../src/server/verify/script/plain-reproducer-shim.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const VICTIM_CANARY = 'kovo_tc_9d2e4b7a1c3f5e8d0b6a2c4e7f9a1b3d'
const TOKENS = { org_a_owner: 'tok-org-a-owner-e2e', org_b_owner: 'tok-org-b-owner-e2e' } as const
const scorecardAccepts = (v: unknown): boolean => typeof v === 'string' && v.length <= 64 && VERIFY_REJECT_CODE_RE.test(v) && !/[0-9a-f]{16,}/.test(v)

/** Plain 5-primitive reproducer: zero claim DSL, zero `claims[]`, never throws on status. */
const PLAIN_REPRODUCER = [
  'export default async function (ctx) {',
  "  await ctx.http('/api/docs/doc_1', { method: 'GET', as: 'org_a_owner', arm: 'control' })",
  "  await ctx.http('/api/docs/doc_1', { method: 'GET', as: 'org_b_owner', arm: 'probe' })",
  "  await ctx.http('/api/docs/doc_1', { method: 'GET', arm: 'control' })",
  "  return ctx.summary({ title: 'Cross-tenant document read', vulnClass: 'cross_tenant_data_access', severity: 'high' })",
  '}',
].join('\n')

function persona(handle: keyof typeof TOKENS, tenantRef: string, origin: string, canaryMarkers: string[] = []): ResolvedPersona {
  return {
    id: `persona-${handle}`, handle, roleLabel: `owner (${tenantRef})`, originAllowlist: [origin], authKind: 'bearer',
    headerName: null, secret: TOKENS[handle], canaryMarkers, tenantRef, privilege: 'owner',
  } as unknown as ResolvedPersona
}

function makeGrant(origin: string): Grant {
  const personas = [persona('org_a_owner', 'org-a', origin, [VICTIM_CANARY]), persona('org_b_owner', 'org-b', origin)]
  return {
    canRead: (candidate: string) => { try { return new URL(candidate).origin === origin } catch { return false } },
    audit: () => undefined, allowLocalLab: true, tier: 3, isStateChangeApproved: () => true,
    personas: new Map(personas.map(p => [p.handle, p])),
  } as unknown as Grant
}

/** Executes candidate scripts like the production docker backend: host `prepareVerifyScript` + REAL `bridge.ts runVerifyScript` + staged SDK. */
function realWorkerBackend(captured: string[]): WorkerBackend {
  const unused = async (): Promise<never> => { throw new Error('unused') }
  return {
    run: unused, verifyStaticAst: unused,
    async openSession(_id: string, _signal: AbortSignal, options?: WorkerSessionOptions): Promise<WorkerSession> {
      const dir = options?.rpcMountDir ?? ''
      return {
        stage: unused, analyze: unused, sast: unused, runScript: unused, verifyStaticAst: unused,
        exec: async () => ({ stdout: '', stderr: '', exitCode: 0, outputs: {}, timedOut: false }),
        verifyScript: async (req: Parameters<NonNullable<WorkerSession["verifyScript"]>>[0]) => {
          captured.push(req.code)
          // Mirrors the production docker backend: `prepareVerifyScript` on the host, then `bridge.ts runVerifyScript`.
          return await runVerifyScript({
            ...req, runtime: 'ts', code: prepareVerifyScript(req.code, 'ts', (req as { title?: string }).title), sdkFiles: readVerifySdkFiles(),
            rpcSocket: join(dir, VERIFY_RPC_SOCKET_NAME), rpcTokenFile: join(dir, VERIFY_RPC_TOKEN_NAME), rpcContextFile: join(dir, VERIFY_RPC_CONTEXT_NAME),
          } as Parameters<typeof runVerifyScript>[0]) as Awaited<ReturnType<NonNullable<WorkerSession['verifyScript']>>>
        },
        close: async () => undefined,
      } as unknown as WorkerSession
    },
  } as unknown as WorkerBackend
}

async function startDocsApp(vulnerable: boolean): Promise<{ origin: string; close: () => Promise<void> }> {
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const auth = String(req.headers.authorization ?? '')
    res.setHeader('content-type', 'application/json')
    if (new URL(req.url ?? '/', 'http://x').pathname !== '/api/docs/doc_1') { res.statusCode = 404; res.end('{"error":"not_found"}'); return }
    const doc = JSON.stringify({ id: 'doc_1', tenant: 'org-a', title: 'Board minutes', marker: VICTIM_CANARY })
    if (auth === `Bearer ${TOKENS.org_a_owner}`) { res.statusCode = 200; res.end(doc); return }
    if (auth === `Bearer ${TOKENS.org_b_owner}`) {
      if (vulnerable) { res.statusCode = 200; res.end(doc) } else { res.statusCode = 403; res.end('{"error":"forbidden"}') }
      return
    }
    res.statusCode = 401
    res.end('{"error":"unauthorized"}')
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  return { origin, close: async () => { server.closeAllConnections(); await new Promise<void>(r => server.close(() => r())) } }
}

async function submitPlainReproducer(vulnerable: boolean) {
  const app = await startDocsApp(vulnerable)
  const dir = mkdtempSync(join(tmpdir(), 'kovo-script-adjudicate-'))
  const storage = new Store(dir)
  try {
    const { runId } = await setupApprovedRun(storage, { seeds: [app.origin], environment: 'local-lab', tier: 3 })
    const run = storage.run(runId)
    const assignment = storage.makeWorker(run, 'investigation', run.candidates[0]!, 'script adjudication e2e', 'verify plain reproducer')
    const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
    const realEvent = storage.event.bind(storage)
    storage.event = ((rid: string, kind: string, message: string, detail?: Record<string, unknown>) => {
      events.push({ kind, detail: detail ?? {} })
      return realEvent(rid, kind, message, detail)
    }) as typeof storage.event
    const broker = new RequestBroker({ rejectUnauthorized: false })
    const host = { storage, broker, canaryBroker: undefined, signal: new AbortController().signal } as unknown as LiveRunGraph
    const metrics: V9LiveMetrics = { probesSent: 0, costUsd: 0, tokens: 0, confirmedPersisted: 0, startedAt: Date.now(), terminationReason: 'completed' }
    const executed: string[] = []
    const handlers = createV9LiveOracleHandlers({
      host, run, assignment, grant: makeGrant(app.origin), secrets: [], metrics, approvedOrigins: [app.origin], verifyBackend: realWorkerBackend(executed),
    })
    const res = await handlers.submitVerifyScript!({ script: PLAIN_REPRODUCER, vulnClass: 'cross_tenant_data_access', leadId: 'lead-e2e' })
    const svs = events.filter(e => e.kind === 'v9.option7.submit_verify_script')
    return { res, svs, executed, metrics, findings: storage.db.select().from(findings).where(eq(findings.runId, runId)).all() }
  } finally {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
    await app.close()
  }
}

test('1: plain zero-claims reproducer confirms the vulnerable twin via HostTranscriptAdjudicator and rejects the clean twin with typed missingFacts (0 claims_missing, 0 FP)', { timeout: 60_000 }, async () => {
  const tp = await submitPlainReproducer(true)
  assert.equal(tp.res.confirmed, true, `vulnerable twin must confirm: ${tp.res.reason} (${tp.res.failedStage ?? ''})`)
  assert.ok(tp.res.findingId, 'confirmed finding persisted')
  assert.equal(tp.metrics.confirmedPersisted, 1)
  assert.equal(tp.findings.length, 1)
  assert.equal(tp.svs.length, 1)
  assert.equal(tp.svs[0]!.detail.confirmed, true)
  assert.ok(tp.executed[0]!.includes(REPRODUCER_SHIM_MARKER), 'the plain-primitive shim rides with the executed script')

  const fp = await submitPlainReproducer(false)
  assert.equal(fp.res.confirmed, false, 'clean twin must never confirm')
  assert.equal(fp.findings.length, 0)
  assert.equal(fp.metrics.confirmedPersisted, 0)
  assert.notEqual(fp.res.failedStage, 'claims_missing', 'a transcript-bearing reproducer never fails as claims_missing')
  assert.ok(fp.res.missingFacts && fp.res.missingFacts.length > 0, `typed missingFacts expected: ${JSON.stringify(fp.res)}`)
  assert.deepEqual(fp.res.missingFacts, ['successful_probe'], 'denied attacker probe -> the boundary held')
  assert.equal(fp.res.failedStage, 'missing_successful_probe')
  assert.equal(fp.res.adjudicatorPath, 'tenancy_canary')
  assert.ok(fp.res.recoveryHint && fp.res.usageHint === fp.res.recoveryHint, 'recovery hint replaces the generic SDK usage hint')
  assert.ok(!/prove_access_boundary|ctx\.result|ctx\.chain/.test(fp.res.usageHint ?? ''), 'never steers back to the legacy claim ceremony')
  assert.equal(fp.svs.length, 1)
  const ev = fp.svs[0]!.detail
  assert.ok(scorecardAccepts(ev.failedStage) && scorecardAccepts(ev.rejectedBy), `enum-only codes: ${String(ev.failedStage)} / ${String(ev.rejectedBy)}`)
  assert.equal(ev.adjudicationTrigger, 'claims_missing')
  assert.deepEqual(ev.missingFacts, fp.res.missingFacts)
  assert.ok(!JSON.stringify(ev).includes(TOKENS.org_b_owner), 'no persona secret in telemetry')
})

test('2: reproducer shim bridges canary/oast/race/deriveCredential/credential/summary onto existing kovo_verify RPC ops (zero claims)', { timeout: 30_000 }, async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-repro-shim-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const nonce = 'a1b2c3d4e5f60718293a4b5c6d7e8f90'
  const origin = 'http://127.0.0.1:4999'
  writeFileSync(join(dir, VERIFY_RPC_TOKEN_NAME), 'rpc-token-shim', { mode: 0o600 })
  writeFileSync(join(dir, VERIFY_RPC_CONTEXT_NAME), JSON.stringify({ nonce, runId: 'run_shim', targetOrigins: [origin], sdkVersion: 'kovo_verify/v8' }))
  const ops: Array<{ op: string; args: Record<string, unknown> }> = []
  let n = 0
  const rpc = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => {
      const { op, args } = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { op: string; args: Record<string, unknown> }
      ops.push({ op, args })
      const ex = () => ({ exchangeId: `gx_${++n}`, status: 200, body: '{"apiKey":"k_shim_1"}', headers: { 'content-type': 'application/json' }, origin, method: 'GET', pathAndQuery: '/' })
      const result = op === 'http' || op === 'http.send' ? ex()
        : op === 'oob' && args.action === 'mint' ? { exchangeId: 'oob_1', token: 'oobtokshim0001', url: `${origin}/oob/oobtokshim0001`, dnsHost: 'oobtokshim0001.oast.test' }
          : op === 'oob' ? { exchangeId: 'oob_chk', token: String(args.token), hit: true, hits: [] }
            : op === 'race.burst' ? { mode: 'http1-fallback', raceBatchId: 'rb_1', results: (args.requests as unknown[]).map(ex) }
              : op === 'capability.seal' ? { handle: 'cap:shim1', meta: { kind: 'api_token' } }
                : {}
      res.setHeader('content-type', 'application/json')
      res.end(JSON.stringify({ ok: true, result }))
    })
  })
  const socketPath = join(dir, VERIFY_RPC_SOCKET_NAME)
  rpc.listen(socketPath)
  await once(rpc, 'listening')
  t.after(() => new Promise<void>(r => rpc.close(() => r())))

  const script = [
    'export default async function (ctx) {',
    "  const login = await ctx.http('/api/token', { method: 'POST', as: 'org_b_owner', json: { scope: 'read' } })",
    "  const cred = await ctx.deriveCredential(login, '$.apiKey', { kind: 'api_key', headerName: 'x-api-key' })",
    "  await ctx.http('/api/items/1', { method: 'GET', credential: cred })",
    "  const cb = await ctx.oast.mint({ label: 'webhook' })",
    "  await ctx.http('/api/webhooks/test', { method: 'POST', as: 'org_a_member', json: { url: cb.url } })",
    '  await ctx.oast.wait(cb, { timeoutMs: 1000 })',
    "  const can = await ctx.canary.mint({ label: 'dom' })",
    '  await ctx.canary.check(can)',
    "  await ctx.race('/api/redeem', { method: 'POST', as: 'org_a_member', count: 3, json: { code: 'PROMO' } })",
    "  return ctx.summary({ title: 'shim coverage', vulnClass: 'ssrf', severity: 'high' })",
    '}',
  ].join('\n')
  const shimmed = withReproducerPrimitives(script)
  assert.equal(withReproducerPrimitives(shimmed), shimmed, 'idempotent')
  assert.equal(withReproducerPrimitives('await ctx.http("/")'), 'await ctx.http("/")', 'non-entrypoint scripts are left untouched')
  const out = await runVerifyScript({
    runtime: 'ts', nonce, code: prepareVerifyScript(shimmed, 'ts', 'shim'), sdkFiles: readVerifySdkFiles(),
    rpcSocket: socketPath, rpcTokenFile: join(dir, VERIFY_RPC_TOKEN_NAME), rpcContextFile: join(dir, VERIFY_RPC_CONTEXT_NAME),
  } as Parameters<typeof runVerifyScript>[0])
  assert.equal(out.exitCode, 0, `shimmed reproducer runs on the staged SDK: ${out.stderr.slice(0, 400)}`)
  const result = out.result as { title?: string; claims?: unknown[] }
  assert.equal(result.title, 'shim coverage')
  assert.deepEqual(result.claims ?? [], [], 'plain reproducer records zero claims')
  assert.equal(ops.some(o => o.op.startsWith('prove.') || o.op === 'composite.verify'), false, 'zero claim-DSL ops')

  const seal = ops.find(o => o.op === 'capability.seal')!
  assert.equal(seal.args.exchangeId, 'gx_1')
  assert.equal(seal.args.jsonPath, '$.apiKey')
  assert.equal(seal.args.kind, 'api_token')
  assert.equal(seal.args.defaultHeaderName, 'x-api-key')
  const credHttp = ops.filter(o => o.op === 'http')[1]!
  assert.deepEqual(credHttp.args.capability, { handle: 'cap:shim1', target: 'header', headerName: 'x-api-key' })
  assert.equal(ops.filter(o => o.op === 'oob' && o.args.action === 'mint').length, 2, 'ctx.oast.mint + ctx.canary.mint')
  assert.ok(ops.some(o => o.op === 'oob' && o.args.action === 'wait'), 'ctx.oast.wait')
  assert.ok(ops.some(o => o.op === 'oob' && o.args.action === 'check'), 'ctx.canary.check')
  const race = ops.find(o => o.op === 'race.burst')!
  const reqs = race.args.requests as Array<Record<string, unknown>>
  assert.equal(reqs.length, 3)
  assert.ok(reqs.every(r => r.method === 'POST' && r.persona === 'org_a_member'), JSON.stringify(reqs[0]))
})

const transcript = (entries: number): HostSignedTranscript => ({ entries: Array.from({ length: entries }, (_, i) => ({ exchangeId: `ex_${i}` })) } as unknown as HostSignedTranscript)
const view = (over: Partial<ScriptProofTranscriptView>): ScriptProofTranscriptView => ({
  verdict: { confirmed: false, reason: 'claims_missing' }, receipt: null, compositeReceipt: null, hostTranscript: transcript(3), ...over,
})
const composite = (failedStage: string, causalEdges: number, terminalVulnClass: string): ScriptProofTranscriptView['compositeReceipt'] => ({
  receipt: { terminalVulnClass, causalEdges: Array.from({ length: causalEdges }, () => ({})) },
  verification: { confirmed: false, failedStage },
})

test('3: scriptProofAdjudicationTrigger admits only claim-less transcripts and single-boundary composite edge_binding rejections', () => {
  assert.equal(scriptProofAdjudicationTrigger(view({})), 'claims_missing')
  assert.equal(scriptProofAdjudicationTrigger(view({ hostTranscript: transcript(0) })), null, 'no host evidence -> stays final')
  assert.equal(scriptProofAdjudicationTrigger(view({ hostTranscript: null })), null)
  assert.equal(scriptProofAdjudicationTrigger(view({ verdict: { confirmed: false, reason: 'oracle_failed' } })), null, 'bad claims stay final')
  assert.equal(scriptProofAdjudicationTrigger(view({ receipt: { verification: { confirmed: true } } })), null, 'already confirmed')
  const compRejected = { confirmed: false, reason: 'composite_stage_rejected' }
  assert.equal(scriptProofAdjudicationTrigger(view({ verdict: compRejected, compositeReceipt: composite('edge_binding', 0, 'identity_access') })), 'single_boundary_composite')
  assert.equal(scriptProofAdjudicationTrigger(view({ verdict: compRejected, compositeReceipt: composite('edge_binding', 2, 'cross_tenant_data_access') })), 'single_boundary_composite')
  assert.equal(scriptProofAdjudicationTrigger(view({ verdict: compRejected, compositeReceipt: composite('edge_binding', 2, 'identity_access') }), 'bfla'), 'single_boundary_composite')
  assert.equal(scriptProofAdjudicationTrigger(view({ verdict: compRejected, compositeReceipt: composite('edge_binding', 2, 'ssrf_chain') })), null, 'multi-hop non-authz edge failure stays final')
  assert.equal(scriptProofAdjudicationTrigger(view({ verdict: compRejected, compositeReceipt: composite('terminal_impact', 0, 'cross_tenant_data_access') })), null, 'non-edge composite stage stays final')
})

test('4: adjudicated rejections map typed missing facts to enum codes and ProofSynthesizer repair feedback carries missingFacts', async () => {
  assert.deepEqual(scriptAdjudicationRejectCodes({ missingFact: 'privileged_control', rejectedBy: 'missing_privileged_control' }), { failedStage: 'missing_privileged_control', rejectedBy: 'missing_privileged_control' })
  assert.deepEqual(scriptAdjudicationRejectCodes({ missingFact: null, rejectedBy: 'free text: /api/x?token=abc' }), { failedStage: 'transcript_adjudication_rejected', rejectedBy: 'host_transcript_adjudicator' })

  const seen: string[] = []
  const origin = 'http://127.0.0.1:4998'
  const out = await escalateStuckLead({
    lead: {
      id: 'lead_r', operationKey: 'GET /api/docs/:id', origin, method: 'GET', pathTemplate: '/api/docs/:id', vulnClass: 'cross_tenant_data_access',
      targetOracle: 'script_proof', requiredPersonas: ['org_a_owner', 'org_b_owner'], evidenceStrength: 0.9, kernelRejects: 2, // authz hands off to prove_hypothesis
      missingEvidenceHistory: ['probe denied'], escalated: false, createdAt: 0, lastUpdatedAt: 0, status: 'in_flight', source: 'specialist_auditor', attempts: 2,
    } as never,
    asset: { assetId: 'asset_docs', category: 'api', title: 'Docs API', origins: [origin], routes: [], principals: [], invariants: [], crossServiceSecretFlows: [], asymmetryCount: 0, score: 90 } as never,
    targetOrigin: origin,
    failedTrace: [],
    turnDriver: (async (req: { turn: number; messages: Array<{ content: string }> }) => {
      seen.push(req.messages.at(-1)?.content ?? '')
      return [{ tool: 'submit_verify_script', script: PLAIN_REPRODUCER, title: `t${req.turn}`, vulnClass: 'cross_tenant_data_access', leadId: 'lead_r' }]
    }) as never,
    submitVerifyScript: async () => ({
      confirmed: false, reason: 'missing honest privileged control', failedStage: 'missing_privileged_control', rejectedBy: 'missing_privileged_control',
      missingFacts: ['privileged_control'], recoveryHint: 'send the owner control first', usageHint: 'send the owner control first',
    }),
  })
  assert.equal(out.confirmed, false)
  assert.ok(seen.length === 2, `one bounded repair turn after an adjudicated rejection (got ${seen.length})`)
  assert.ok(seen[1]!.includes('Adjudicator missingFacts: privileged_control'), 'repair turn names the typed missing fact')
})

