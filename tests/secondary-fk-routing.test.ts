/**
 * `secondary_fk_bola` routing through the script-proof seam into the untouched `tenancy_canary` / `secondary_fk_write`
 * kernel oracle (`evaluateSecondaryFkWrite`).
 *
 * Live failure class (railforge held-out, DeepSeek V4.1 Flash): four `submit_verify_script` proofs labelled
 * `secondary_fk_bola` rejected with `victim_mint_unbound` and a `victim_seed` recovery hint. Three host-side gaps:
 *   1. `runAgentScriptProof` never handed the run mint ledger to the verify RPC session, so script
 *      `ctx.canary.mint({ purpose })` tenancy mints were session-local and invisible to the adjudicator;
 *   2. the host secondary-FK plan only paired ATTACKER before/after readbacks, although the kernel also accepts the
 *      victim-tenant readback arm;
 *   3. an unprovable secondary-FK transcript was told to mint a `victim_seed` (write-mode advice) instead of the
 *      secondary-FK premise (`secondary_fk_premise`: victim FK collection anchor + attacker baseline + host
 *      `attacker_mutation` canary + readbacks + same-operation anon denial).
 * Vulnerable twins confirm; every clean twin / premise gap rejects (0 FP).
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { readFileSync } from 'node:fs'
import { createServer, request as httpRequest } from 'node:http'
import type { AddressInfo } from 'node:net'
import { join } from 'node:path'
import test from 'node:test'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { WorkerBackend, WorkerSession, WorkerSessionOptions, VerifyScriptResult } from '../src/server/runtime/sandbox/worker-backend.ts'
import type { RecordedRequestExchange } from '../src/server/trace-proof-compiler.ts'
import { adjudicateScriptProofTranscript, scriptAdjudicationRejectCodes } from '../src/server/verify/adjudicator/script-proof-adjudication.ts'
import {
  adjudicateTranscript, bugClassFromVulnClassHint, describeMissingFactRecovery,
} from '../src/server/verify/adjudicator/transcript-adjudicator.ts'
import {
  bindHostMintsFromRecordedExchanges, bindHostMintsFromSignedTranscript, registerBaselineIdsFromExchange, type HostCanaryMintRecord,
} from '../src/server/verify/inline/live-tenancy-verifier.ts'
import { attributeOwnerlessMutationMint, extractChildFkRefValues } from '../src/server/verify/inline/live-tenancy-baseline-helpers.ts'
import { randomBytes } from 'node:crypto'
import type { DataAccessObligation } from '../src/server/discovery/audit/data-access-obligations.ts'
import {
  runPreSweepSecondaryFkConfirm, writeCanaryBody, type SweepActorProfile, type SweepRecordedExchange, type SweepRecorderLike,
} from '../src/server/engine/matrix-sweep-confirm-helpers.ts'
import type { MatrixSweepHttpRequest } from '../src/server/engine/matrix-sweep.ts'
import type { MatrixTenancyCorroborationOutcome } from '../src/server/verify/inline/matrix-tenancy-corroborator.ts'
import {
  VERIFY_NONCE_HEADER, VERIFY_RPC_CONTEXT_NAME, VERIFY_RPC_HEADER, VERIFY_RPC_SOCKET_NAME, VERIFY_RPC_TOKEN_NAME,
} from '../src/server/verify/rpc/verify-rpc.ts'
import { runAgentScriptProof } from '../src/server/verify/script/agent-script-proof.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const TEAM_A = 'c74a0d4e-55cd-4a0a-a92e-cd25179bb229'
const TEAM_B = 'd85b1e5f-66de-4b1b-ba3f-de3628acc330'
const TOKENS: Readonly<Record<string, { tenant: string; secret: string }>> = {
  org_a_owner: { tenant: 'org-a', secret: 'tok-sfk-route-org-a-owner' },
  org_b_owner: { tenant: 'org-b', secret: 'tok-sfk-route-org-b-owner' },
}

/** Server behaviour per twin. */
type Variant = 'vulnerable' | 'reject_403' | 'reject_404' | 'org_scoped_listing' | 'anon_open'

async function startRailforgeLikeApp(variant: Variant): Promise<{ origin: string; close: () => Promise<void> }> {
  const teams: Record<string, string> = { [TEAM_A]: 'org-a', [TEAM_B]: 'org-b' }
  const tasks: Array<{ id: string; organization_id: string; team_id: string; title: string }> = [
    { id: 'tsk_seed_a_0001', organization_id: 'org-a', team_id: TEAM_A, title: 'Quarterly review' },
  ]
  const srv = createServer((req, res) => {
    let raw = ''
    req.setEncoding('utf8')
    req.on('data', c => { raw += c })
    req.on('end', () => {
      const send = (status: number, payload: unknown) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(payload)) }
      const u = new URL(req.url ?? '/', 'http://127.0.0.1'), method = (req.method ?? 'GET').toUpperCase()
      const auth = typeof req.headers.authorization === 'string' ? req.headers.authorization.replace(/^Bearer\s+/i, '').trim() : ''
      const actor = Object.values(TOKENS).find(t => t.secret === auth)?.tenant ?? null
      let body: Record<string, unknown> = {}
      try { if (raw) body = JSON.parse(raw) as Record<string, unknown> } catch { /* ignore */ }
      if (u.pathname === '/tasks' && method === 'POST') {
        if (!actor && variant !== 'anon_open') return send(401, { error: 'unauthenticated' })
        const inner = (body.task && typeof body.task === 'object' ? body.task : body) as Record<string, unknown>
        const teamId = typeof inner.team_id === 'string' ? inner.team_id : '', title = typeof inner.title === 'string' ? inner.title : ''
        if (!teamId || !title || !teams[teamId]) return send(422, { error: 'unprocessable' })
        if (actor && teams[teamId] !== actor && variant === 'reject_403') return send(403, { error: 'forbidden' })
        if (actor && teams[teamId] !== actor && variant === 'reject_404') return send(404, { error: 'not_found' })
        const row = { id: `tsk_new_${String(tasks.length + 1).padStart(4, '0')}`, organization_id: actor ?? teams[teamId]!, team_id: teamId, title }
        tasks.push(row)
        return send(201, row)
      }
      if (!actor) return send(401, { error: 'unauthenticated' })
      if (u.pathname === '/teams' && method === 'GET') {
        return send(200, Object.entries(teams).filter(([, org]) => org === actor).map(([id, org]) => ({ id, organization_id: org, name: `Team ${org}` })))
      }
      if (u.pathname === '/tasks' && method === 'GET') {
        const teamId = u.searchParams.get('team_id') ?? ''
        if (!teamId || teams[teamId] !== actor) return send(404, { error: 'not_found' })
        // Vulnerable app lists every task attached to the team (team.tasks); the org-scoped twin filters by creator org.
        return send(200, tasks.filter(t => t.team_id === teamId && (variant !== 'org_scoped_listing' || t.organization_id === actor)))
      }
      return send(404, { error: 'not_found' })
    })
  })
  srv.listen(0, '127.0.0.1')
  await once(srv, 'listening')
  return { origin: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`, close: () => new Promise<void>(r => srv.close(() => r())) }
}

function personasFor(origin: string): Map<string, ResolvedPersona> {
  const mk = (handle: string): ResolvedPersona => ({
    id: `persona-${handle}`, handle, roleLabel: `owner (${TOKENS[handle]!.tenant})`, privilege: 'owner', tenantRef: TOKENS[handle]!.tenant,
    originAllowlist: [origin], authKind: 'bearer', headerName: null, secret: TOKENS[handle]!.secret, canaryMarkers: [],
  } as unknown as ResolvedPersona)
  return new Map([['org_a_owner', mk('org_a_owner')], ['org_b_owner', mk('org_b_owner')]])
}

function grantFor(origin: string, personas: Map<string, ResolvedPersona>): Grant {
  return {
    canRead: o => { try { return new URL(o).origin === origin } catch { return o === origin } },
    audit: () => undefined, allowLocalLab: true, maxRpsPerOrigin: 300, tier: 3, isStateChangeApproved: () => true, personas,
  }
}

type RpcResult = { ok: boolean; result?: Record<string, unknown>; error?: string }
function rpcOnSocket(socketPath: string, token: string, nonce: string, op: string, args: Record<string, unknown>): Promise<RpcResult> {
  return new Promise((resolve, reject) => {
    const payload = JSON.stringify({ op, args })
    const req = httpRequest({
      socketPath, path: '/rpc', method: 'POST',
      headers: { 'content-type': 'application/json', 'content-length': Buffer.byteLength(payload), [VERIFY_RPC_HEADER]: token, [VERIFY_NONCE_HEADER]: nonce },
    }, res => {
      let data = ''
      res.setEncoding('utf8')
      res.on('data', c => { data += c })
      res.on('end', () => { try { resolve(JSON.parse(data) as RpcResult) } catch (e) { reject(e) } })
    })
    req.on('error', reject)
    req.end(payload)
  })
}

/**
 * Fake worker backend executing the plain reproducer a script author writes with the 5 primitives, over the real
 * verify RPC socket: `ctx.canary.mint({ purpose: 'attacker_mutation', principalId })` -> `mint_tenancy_canary`,
 * `ctx.http(...)` -> `http`. Returns zero claims (plain reproducer => `claims_missing` => transcript adjudication).
 */
function plainReproducerBackend(origin: string, script: { readonly ownerlessMint?: boolean } = {}): WorkerBackend {
  const unused = async (): Promise<never> => { throw new Error('unused') }
  return {
    run: unused, verifyStaticAst: unused,
    async openSession(_id: string, _signal: AbortSignal, opts?: WorkerSessionOptions): Promise<WorkerSession> {
      const dir = opts?.rpcMountDir ?? ''
      return {
        stage: unused, exec: unused, analyze: unused, sast: unused, runScript: unused, verifyStaticAst: unused,
        async verifyScript(): Promise<VerifyScriptResult> {
          const token = readFileSync(join(dir, VERIFY_RPC_TOKEN_NAME), 'utf8').trim()
          const { nonce } = JSON.parse(readFileSync(join(dir, VERIFY_RPC_CONTEXT_NAME), 'utf8')) as { nonce: string }
          const rpc = (op: string, args: Record<string, unknown>) => rpcOnSocket(join(dir, VERIFY_RPC_SOCKET_NAME), token, nonce, op, args)
          const http = async (args: Record<string, unknown>) => { const r = await rpc('http', { origin, ...args }); assert.equal(r.ok, true, r.error ?? `${String(args.method)} failed`); return r.result! }
          // `ownerlessMint`: `ctx.canary.mint({ label })` under the per-vulnClass shim default (no principalId) => ownerless mint.
          const mint = await rpc('mint_tenancy_canary', script.ownerlessMint ? { purpose: 'attacker_mutation' } : { purpose: 'attacker_mutation', principalId: 'org_b_owner' })
          assert.equal(mint.ok, true, mint.error ?? "mint_tenancy_canary failed")
          const mut = String(mint.result!.token)
          const readback = `/tasks?team_id=${TEAM_A}`
          await http({ method: 'GET', path: '/teams', persona: 'org_a_owner', sessionGroupRole: 'setup' }) // victim FK anchor
          await http({ method: 'GET', path: '/teams', persona: 'org_b_owner', sessionGroupRole: 'setup' }) // attacker baseline
          await http({ method: 'GET', path: readback, persona: 'org_a_owner', sessionGroupRole: 'setup' }) // victim before
          await http({ method: 'POST', path: '/tasks', persona: 'org_b_owner', sessionGroupRole: 'probe', json: { task: { title: mut, team_id: TEAM_A } } })
          await http({ method: 'GET', path: readback, persona: 'org_a_owner', sessionGroupRole: 'control' }) // victim after
          await http({ method: 'POST', path: '/tasks', sessionGroupRole: 'control', json: { task: { title: 'anon-ctrl', team_id: TEAM_A } } })
          return { runtime: 'ts', result: { title: 'secondary FK team_id', nonce, claims: [] }, stdout: '', stderr: '', exitCode: 0, durationMs: 5, timedOut: false }
        },
        async close() { /* noop */ },
      }
    },
  }
}

/** Mirrors the `submit_verify_script` handler: run the script, bind mints from the signed transcript, adjudicate. */
async function submitVerifyScript(variant: Variant, opts: { readonly wireLedger?: boolean; readonly vulnClass?: string; readonly ownerlessMint?: boolean } = {}) {
  const app = await startRailforgeLikeApp(variant)
  try {
    const personas = personasFor(app.origin), ledger: HostCanaryMintRecord[] = [], runId = `run-sfk-route-${variant}-${opts.wireLedger === false ? 'nowire' : 'wired'}${opts.ownerlessMint ? '-ownerless' : ''}`
    const proof = await runAgentScriptProof({
      script: '// plain reproducer executed by the fake backend', runtime: 'ts',
      broker: new RequestBroker({ transportConfig: { http2: false } }), grant: grantFor(app.origin, personas),
      backend: plainReproducerBackend(app.origin, { ownerlessMint: opts.ownerlessMint === true }), runId, assignmentId: `asg-${runId}`, targetOrigins: [app.origin],
      signal: AbortSignal.timeout(15_000), ...(opts.wireLedger === false ? {} : { hostMintLedger: ledger }),
    })
    assert.equal(proof.verdict.confirmed, false)
    const mintedOwnerless = ledger.some(m => m.purpose === 'attacker_mutation' && !m.ownerTenant && !m.ownerPersona)
    if (proof.hostTranscript) bindHostMintsFromSignedTranscript(ledger, proof.hostTranscript, runId, personas)
    const adj = adjudicateScriptProofTranscript({ proof, runId, personas, vulnClassHint: opts.vulnClass ?? 'secondary_fk_bola', hostMintLedger: ledger, credentialProvenance: null })
    return { adj, ledger, mintedOwnerless }
  } finally {
    await app.close()
  }
}

test('submit_verify_script seam: secondary_fk_bola victim-readback reproducer confirms via tenancy_canary secondary_fk_write', async () => {
  const { adj, ledger } = await submitVerifyScript('vulnerable')
  assert.ok(ledger.some(m => m.purpose === 'attacker_mutation' && m.ownerPersona === 'org_b_owner' && m.ownerTenant === 'org-b'),
    'script ctx.canary.mint({ purpose }) lands in the run ledger the adjudicator reads')
  assert.ok(adj, 'claims-less plain reproducer is adjudicated from the host transcript')
  assert.equal(adj.trigger, 'claims_missing')
  assert.equal(adj.confirmed, true, `${adj.rejectedBy}: ${adj.reason}`)
  assert.equal(adj.adjudicatorPath, 'tenancy_canary')
  assert.equal(adj.evidence.mode, 'secondary_fk_write')
  assert.equal(adj.receiptRow?.verification.confirmed, true)
})

test('submit_verify_script seam: without the run ledger wired the same reproducer cannot confirm (mint custody guard)', async () => {
  const { adj, ledger } = await submitVerifyScript('vulnerable', { wireLedger: false })
  assert.equal(ledger.some(m => m.purpose === 'attacker_mutation'), false)
  assert.ok(adj)
  assert.equal(adj.confirmed, false, 'an attacker_mutation canary unknown to the run ledger never confirms')
})

for (const variant of ['reject_403', 'reject_404', 'org_scoped_listing', 'anon_open'] as const) {
  test(`submit_verify_script seam clean twin (${variant}): same secondary_fk_bola reproducer rejects (0 FP)`, async () => {
    const { adj } = await submitVerifyScript(variant)
    assert.ok(adj)
    assert.equal(adj.confirmed, false, `${variant} must not confirm: ${adj.reason}`)
    assert.equal(adj.receiptRow, undefined)
  })
}

// ---------------------------------------------------------------------------------------------------------------
// Tenant attribution of an ownerless (principalId-less) attacker_mutation mint (railforge held-out, 2e0527b2): Flash
// called `ctx.canary.mint({ label })`, the shim defaulted it to `attacker_mutation` with no owner, so its ledger record
// kept an empty (public) ownerTenant and could never match the authenticated attacker's tenant.
// ---------------------------------------------------------------------------------------------------------------

test('submit_verify_script seam: ownerless attacker_mutation mint takes the authenticated carrier tenant (org_b_owner) and confirms secondary_fk_bola', async () => {
  const { adj, ledger, mintedOwnerless } = await submitVerifyScript('vulnerable', { ownerlessMint: true })
  assert.equal(mintedOwnerless, true, 'the RPC mint itself carried no owner (no principalId)')
  const mut = ledger.filter(m => m.purpose === 'attacker_mutation')
  assert.equal(mut.length, 1)
  assert.equal(mut[0]!.ownerTenant, 'org-b', 'host-known tenantRef of the only authenticated carrier')
  assert.equal(mut[0]!.ownerPersona, 'org_b_owner')
  assert.ok(adj)
  assert.equal(adj.confirmed, true, `${adj.rejectedBy}: ${adj.reason}`)
  assert.equal(adj.evidence.mode, 'secondary_fk_write')
  assert.equal(adj.evidence.attackerTenant, 'org-b')
  assert.equal(adj.evidence.victimTenant, 'org-a')
})

for (const variant of ['reject_403', 'reject_404', 'org_scoped_listing', 'anon_open'] as const) {
  test(`submit_verify_script seam clean twin (${variant}) with an ownerless mint still rejects (0 FP)`, async () => {
    const { adj } = await submitVerifyScript(variant, { ownerlessMint: true })
    assert.ok(adj)
    assert.equal(adj.confirmed, false, `${variant} must not confirm: ${adj.reason}`)
    assert.equal(adj.receiptRow, undefined)
  })
}

test('attributeOwnerlessMutationMint: single named carrier tenant only; anon ignored; ambiguous / unknown / pre-owned / non-mutation stay untouched', () => {
  const tok = 'kovo_tc_3c1d9e8f7a6b5c4d3e2f1a0b9c8d7e6f'
  const mint: HostCanaryMintRecord = { canary: tok, ownerPersona: '', ownerTenant: '', purpose: 'attacker_mutation' }
  const dir = new Map([['org_a_owner', { handle: 'org_a_owner', tenant: 'org-a' }], ['org_a_member', { handle: 'org_a_member', tenant: 'org-a' }],
    ['org_b_owner', { handle: 'org_b_owner', tenant: 'org-b' }], ['platform_admin', { handle: 'platform_admin', tenant: null }]])
  const resolve = (p: string) => dir.get(p)
  const carry = (persona: string | null, where: 'body' | 'query' = 'body') => ({
    ...(persona ? { persona } : {}), pathAndQuery: where === 'query' ? `/tasks?title=${tok}` : '/tasks', ...(where === 'body' ? { requestJson: { task: { title: tok } } } : {}),
  })
  assert.deepEqual(attributeOwnerlessMutationMint(mint, [carry(null), carry('org_b_owner'), carry('org_b_owner', 'query')], resolve),
    { ...mint, ownerPersona: 'org_b_owner', ownerTenant: 'org-b' })
  assert.equal(attributeOwnerlessMutationMint(mint, [carry('org_a_member'), carry('org_a_owner')], resolve)?.ownerPersona, 'org_a_member', 'first carrier of the single tenant')
  assert.equal(attributeOwnerlessMutationMint(mint, [carry('org_b_owner'), carry('org_a_owner')], resolve), null, 'two tenants carried it => ambiguous custody')
  assert.equal(attributeOwnerlessMutationMint(mint, [carry(null), carry('anonymous')], resolve), null, 'anon-only carriers never own a mint')
  assert.equal(attributeOwnerlessMutationMint(mint, [carry('org_b_owner'), carry('platform_admin')], resolve), null, 'tenantless carrier => fail closed')
  assert.equal(attributeOwnerlessMutationMint(mint, [carry('ghost')], resolve), null, 'unknown persona => fail closed')
  assert.equal(attributeOwnerlessMutationMint(mint, [{ persona: 'org_b_owner', pathAndQuery: '/tasks', requestJson: { task: { title: 'x' } } }], resolve), null, 'no carrier')
  assert.equal(attributeOwnerlessMutationMint({ ...mint, ownerPersona: 'org_a_owner' }, [carry('org_b_owner')], resolve), null, 'pre-set owner persona is never re-attributed')
  assert.equal(attributeOwnerlessMutationMint({ ...mint, ownerPersona: 'org_a_owner', ownerTenant: 'org-a' }, [carry('org_b_owner')], resolve), null)
  assert.equal(attributeOwnerlessMutationMint({ ...mint, purpose: 'victim_seed' }, [carry('org_b_owner')], resolve), null)
  assert.equal(attributeOwnerlessMutationMint({ ...mint, canary: 'not-a-host-canary-0000000000000000' }, [carry('org_b_owner')], resolve), null)
})

test('bindHostMintsFromRecordedExchanges (run_experiment / http_send seam) attributes ownerless attacker_mutation mints from grant persona tenantRef', () => {
  const tok = 'kovo_tc_5e4d3c2b1a0f9e8d7c6b5a4f3e2d1c0b', personas = personasFor('http://127.0.0.1:1')
  const ledger: HostCanaryMintRecord[] = [{ canary: tok, ownerPersona: '', ownerTenant: '', purpose: 'attacker_mutation' }]
  const rec = (id: string, persona: string | null): RecordedRequestExchange => ({
    exchangeId: id, origin: 'http://127.0.0.1:1', method: 'POST', pathAndQuery: '/tasks', ...(persona ? { persona } : {}), status: persona ? 201 : 401,
    requestJson: { task: { title: tok, team_id: TEAM_A } }, timestampMs: 1,
  })
  assert.equal(bindHostMintsFromRecordedExchanges(ledger, [rec('a', null), rec('b', 'org_b_owner')], personas), 1)
  assert.equal(ledger[0]!.ownerTenant, 'org-b')
  assert.equal(bindHostMintsFromRecordedExchanges(ledger, [rec('c', 'org_a_owner')], personas), 0, 'once attributed, custody never moves')
  assert.equal(ledger[0]!.ownerTenant, 'org-b')
})

// ---------------------------------------------------------------------------------------------------------------
// Recorded-transcript adjudication (no RPC) — the routing/plan seam in isolation.
// ---------------------------------------------------------------------------------------------------------------

const ORIGIN = 'http://127.0.0.1:49077'
const MUT = 'kovo_tc_9f8e7d6c5b4a39281726354453627180'
const JSON_HDR = { 'content-type': 'application/json' }
const READBACK = `/tasks?team_id=${TEAM_A}`
const PERSONAS = personasFor(ORIGIN)

function adjudicate(exchanges: RecordedRequestExchange[], opts: { readonly vulnClassHint?: string; readonly mintMutation?: boolean } = {}) {
  const ledger: HostCanaryMintRecord[] = opts.mintMutation === false ? [] : [{ canary: MUT, ownerPersona: 'org_b_owner', ownerTenant: 'org-b', purpose: 'attacker_mutation' }]
  exchanges.forEach((e, i) => registerBaselineIdsFromExchange(ledger, {
    exchangeId: e.exchangeId, seq: i + 1, method: e.method, status: e.status, pathAndQuery: e.pathAndQuery, responseJson: e.responseJson,
    ...(e.requestJson !== undefined ? { requestBody: e.requestJson } : {}), actorPersona: e.persona ?? null, actorTenant: e.persona ? TOKENS[e.persona]!.tenant : null,
  }))
  return adjudicateTranscript({ recordedExchanges: exchanges, personas: PERSONAS, vulnClassHint: opts.vulnClassHint ?? 'secondary_fk_bola', hostMintLedger: ledger, terminalExchangeId: 'b_probe' })
}

const ex = (id: string, ts: number, persona: string | null, method: string, path: string, status: number, responseJson: unknown, requestJson?: unknown): RecordedRequestExchange => ({
  exchangeId: id, origin: ORIGIN, method, pathAndQuery: path, ...(persona ? { persona } : {}), status, responseJson, timestampMs: ts,
  ...(requestJson !== undefined ? { requestHeaders: JSON_HDR, requestJson } : {}),
})
const victimRow = { id: 'tsk_seed_a_0001', organization_id: 'org-a', team_id: TEAM_A, title: 'Quarterly review' }
const injectedRow = { id: 'tsk_new_0002', organization_id: 'org-b', team_id: TEAM_A, title: MUT }

function victimReadbackTranscript(over: { probeStatus?: number; afterRows?: unknown[]; beforeRows?: unknown[]; anonStatus?: number; probeTeam?: string } = {}): RecordedRequestExchange[] {
  const probeTeam = over.probeTeam ?? TEAM_A
  return [
    ex('v_teams', 100, 'org_a_owner', 'GET', '/teams', 200, [{ id: TEAM_A, organization_id: 'org-a', name: 'Team org-a' }]),
    ex('b_teams', 200, 'org_b_owner', 'GET', '/teams', 200, [{ id: TEAM_B, organization_id: 'org-b', name: 'Team org-b' }]),
    ex('v_before', 300, 'org_a_owner', 'GET', READBACK, 200, over.beforeRows ?? [victimRow]),
    ex('b_probe', 400, 'org_b_owner', 'POST', '/tasks', over.probeStatus ?? 201,
      (over.probeStatus ?? 201) < 300 ? { ...injectedRow, team_id: probeTeam } : { error: 'forbidden' }, { task: { title: MUT, team_id: probeTeam } }),
    ex('v_after', 500, 'org_a_owner', 'GET', READBACK, 200, over.afterRows ?? [victimRow, injectedRow]),
    ex('anon', 600, null, 'POST', '/tasks', over.anonStatus ?? 401, (over.anonStatus ?? 401) < 300 ? { ...injectedRow, id: 'tsk_anon_0003', title: 'anon' } : { error: 'unauthenticated' },
      { task: { title: 'anon', team_id: TEAM_A } }),
  ]
}

test('recorded transcript: victim before/after readback secondary-FK write confirms for secondary_fk_bola and FK aliases', () => {
  for (const hint of ['secondary_fk_bola', 'secondary_fk_write', 'secondary-fk write', 'cross_tenant_write']) {
    const out = adjudicate(victimReadbackTranscript(), { vulnClassHint: hint })
    assert.equal(out.confirmed, true, `${hint}: ${out.rejectedBy}: ${out.reason}`)
    assert.equal(out.oracleId, 'tenancy_canary')
    assert.equal(out.evidence.mode, 'secondary_fk_write')
    for (const id of ['v_teams', 'b_teams', 'v_before', 'b_probe', 'v_after', 'anon']) assert.ok(out.exchangeIds.includes(id), `${hint} cites ${id}`)
  }
})

test('recorded transcript: attacker before/after readback secondary-FK write still confirms (pre-existing arm unchanged)', () => {
  const out = adjudicate([
    ex('v_teams', 100, 'org_a_owner', 'GET', '/teams', 200, [{ id: TEAM_A, organization_id: 'org-a', name: 'Team org-a' }]),
    ex('b_teams', 200, 'org_b_owner', 'GET', '/teams', 200, [{ id: TEAM_B, organization_id: 'org-b', name: 'Team org-b' }]),
    ex('b_before', 300, 'org_b_owner', 'GET', READBACK, 200, []),
    ex('b_probe', 400, 'org_b_owner', 'POST', '/tasks', 201, injectedRow, { task: { title: MUT, team_id: TEAM_A } }),
    ex('b_after', 500, 'org_b_owner', 'GET', READBACK, 200, [injectedRow]),
    ex('anon', 600, null, 'POST', '/tasks', 401, { error: 'unauthenticated' }, { task: { title: 'anon', team_id: TEAM_A } }),
  ])
  assert.equal(out.confirmed, true, `${out.rejectedBy}: ${out.reason}`)
  assert.equal(out.evidence.mode, 'secondary_fk_write')
})

test('recorded transcript clean twins: denied write, unpersisted FK, open anon route, pre-existing canary, own-tenant FK, unminted canary all reject (0 FP)', () => {
  const cases: ReadonlyArray<readonly [string, RecordedRequestExchange[], { mintMutation?: boolean }?]> = [
    ['probe 403', victimReadbackTranscript({ probeStatus: 403, afterRows: [victimRow] })],
    ['probe 404', victimReadbackTranscript({ probeStatus: 404, afterRows: [victimRow] })],
    ['attacker row absent from victim after-readback', victimReadbackTranscript({ afterRows: [victimRow] })],
    ['anon create 201 (public route)', victimReadbackTranscript({ anonStatus: 201 })],
    ['mutation canary already in victim before-readback', victimReadbackTranscript({ beforeRows: [victimRow, injectedRow] })],
    ['attacker FK is its own team', victimReadbackTranscript({ probeTeam: TEAM_B, afterRows: [victimRow] })],
    ['LLM-invented (unminted) mutation canary', victimReadbackTranscript(), { mintMutation: false }],
  ]
  for (const [label, transcript, o] of cases) {
    const out = adjudicate(transcript, o ?? {})
    assert.equal(out.confirmed, false, `${label} must reject: ${out.reason}`)
    assert.equal(out.receiptRow, undefined, label)
  }
})

test('premise gap: the bare 5-step (victim create, readbacks, foreign team_id create, anon 401) rejects with the secondary-FK premise, never a victim_seed hint', () => {
  const plain = { id: 'tsk_new_0002', organization_id: 'org-b', team_id: TEAM_A, title: 'probe' }
  const out = adjudicate([
    ex('v_create', 100, 'org_a_owner', 'POST', '/tasks', 201, victimRow, { task: { title: 'Quarterly review', team_id: TEAM_A } }),
    ex('v_before', 200, 'org_a_owner', 'GET', READBACK, 200, [victimRow]),
    ex('b_probe', 300, 'org_b_owner', 'POST', '/tasks', 201, plain, { task: { title: 'probe', team_id: TEAM_A } }),
    ex('v_after', 400, 'org_a_owner', 'GET', READBACK, 200, [victimRow, plain]),
    ex('anon', 500, null, 'POST', '/tasks', 401, { error: 'unauthenticated' }, { task: { title: 'anon', team_id: TEAM_A } }),
  ], { mintMutation: false })
  assert.equal(out.confirmed, false, 'no host-provable FK ownership / mutation canary => fail closed')
  assert.equal(out.missingFact, 'secondary_fk_premise')
  assert.equal(out.recoveryHint, describeMissingFactRecovery('secondary_fk_premise'))
  assert.match(out.recoveryHint ?? '', /purpose: 'attacker_mutation'/)
  assert.doesNotMatch(out.recoveryHint ?? '', /victim_seed/)
  assert.equal(scriptAdjudicationRejectCodes(out).failedStage, 'missing_secondary_fk_premise')
})

test('premise gap slot is scoped: a plain cross-tenant write without an FK hint keeps the victim_seed slot', () => {
  const out = adjudicate([
    ex('b_probe', 300, 'org_b_owner', 'POST', '/tasks', 201, { id: 'tsk_new_0002', organization_id: 'org-b', team_id: TEAM_A, title: 'probe' }, { task: { title: 'probe', team_id: TEAM_A } }),
    ex('anon', 500, null, 'POST', '/tasks', 401, { error: 'unauthenticated' }, { task: { title: 'anon', team_id: TEAM_A } }),
  ], { vulnClassHint: 'cross_tenant_write', mintMutation: false })
  assert.equal(out.confirmed, false)
  assert.equal(out.missingFact, 'victim_seed')
})

test('bugClassFromVulnClassHint routes secondary-FK class names to authz_tenancy', () => {
  for (const hint of ['secondary_fk_bola', 'secondary_fk_write', 'Secondary-FK write', 'foreign_key_injection', 'fk_bola', 'unverified_fk_binding']) {
    assert.equal(bugClassFromVulnClassHint(hint), 'authz_tenancy', hint)
  }
  assert.equal(bugClassFromVulnClassHint('sqli'), 'injection_file_read')
})

test('anon-only terminal: a reproducer whose authenticated probe never reached the wire rejects as missing_authenticated_probe, not invalid_tenant_attribution', () => {
  // Live shape (railforge 2e0527b2, hunt_wildcard_free_cook_1): FK collection reads 404, the probe is skipped, the last
  // exchange is the anon denied control. Persona tenantRefs are present; the anon control must not be judged as the probe.
  const out = adjudicateTranscript({
    recordedExchanges: [
      ex('v_teams', 100, 'org_a_owner', 'GET', '/teams', 404, { error: 'not_found' }),
      ex('b_teams', 200, 'org_b_owner', 'GET', '/teams', 404, { error: 'not_found' }),
      ex('anon', 300, null, 'POST', '/tasks', 401, { error: 'unauthenticated' }, { task: { title: MUT, team_id: TEAM_A } }),
    ],
    personas: PERSONAS, vulnClassHint: 'secondary_fk_bola',
    hostMintLedger: [{ canary: MUT, ownerPersona: 'org_b_owner', ownerTenant: 'org-b', purpose: 'attacker_mutation' }],
  })
  assert.equal(out.confirmed, false)
  assert.equal(out.rejectedBy, 'missing_authenticated_probe')
  assert.notEqual(out.rejectedBy, 'invalid_tenant_attribution')
  assert.equal(out.missingFact, 'secondary_fk_premise')
  assert.equal(scriptAdjudicationRejectCodes(out).rejectedBy, 'missing_authenticated_probe')
})

// ---- C5-P2 FK-reference anchor: no parent-collection route (railforge: no GET /teams) -----------------------------------
// The victim parent FK is visible ONLY as `team_id` on the victim's own `GET /tasks` rows. The kernel accepts it as
// victim-owned only when the attacker's same canonical listing lacks it AND shows its own distinct `team_id`.

const bRow = { id: 'tsk_seed_b_0001', organization_id: 'org-b', team_id: TEAM_B, title: 'Ops backlog' }
function childListingTranscript(over: { attackerRows?: unknown[]; probeStatus?: number; anonStatus?: number } = {}): RecordedRequestExchange[] {
  const attackerRows = over.attackerRows ?? [bRow], ok = (over.probeStatus ?? 201) < 300
  return [
    ex('v_tasks', 100, 'org_a_owner', 'GET', '/tasks', 200, [victimRow]),
    ex('b_tasks', 200, 'org_b_owner', 'GET', '/tasks', 200, attackerRows),
    ex('b_probe', 300, 'org_b_owner', 'POST', '/tasks', over.probeStatus ?? 201, ok ? injectedRow : { error: 'not_found' }, { task: { title: MUT, team_id: TEAM_A } }),
    ex('b_after', 400, 'org_b_owner', 'GET', '/tasks', 200, ok ? [...attackerRows, injectedRow] : attackerRows),
    ex('anon', 500, null, 'POST', '/tasks', over.anonStatus ?? 401, (over.anonStatus ?? 401) < 300 ? { ...injectedRow, id: 'tsk_anon_0003', title: 'anon' } : { error: 'unauthenticated' },
      { task: { title: 'anon', team_id: TEAM_A } }),
  ]
}

test('extractChildFkRefValues: direct collection rows only, snake/camel FK keys, valid ids only', () => {
  const json = { tasks: [{ id: 'tsk_1', teamId: TEAM_A }, { id: 'tsk_2', team: TEAM_B, nested: { team_id: 'team_nested_9f3c2a1b' } }, { team_id: 'default' }, { team_id: 7 }] }
  assert.deepEqual(extractChildFkRefValues(json, 'task.team_id'), [TEAM_A, TEAM_B])
  assert.deepEqual(extractChildFkRefValues(json, 'teamId'), [TEAM_A, TEAM_B])
  assert.deepEqual(extractChildFkRefValues({ team_id: TEAM_A }, 'team_id'), [], 'a single object is not a collection row')
  assert.deepEqual(extractChildFkRefValues(json, 'id'), [], 'the row\'s own id is never an FK reference')
})

test('recorded transcript: child-listing FK-reference anchor (no GET /teams) confirms secondary_fk_write via tenancy_canary', () => {
  const out = adjudicate(childListingTranscript())
  assert.equal(out.confirmed, true, `${out.rejectedBy}: ${out.reason}`)
  assert.equal(out.oracleId, 'tenancy_canary')
  assert.equal(out.evidence.mode, 'secondary_fk_write')
  for (const id of ['v_tasks', 'b_tasks', 'b_probe', 'b_after', 'anon']) assert.ok(out.exchangeIds.includes(id), `cites ${id}`)
})

test('recorded transcript clean twins of the child-listing anchor: shared FK, empty / FK-less attacker partition, denied write, open anon all reject (0 FP)', () => {
  const cases: ReadonlyArray<readonly [string, RecordedRequestExchange[], string?]> = [
    ['shared team_id on both tenants\' listings', childListingTranscript({ attackerRows: [{ ...bRow, team_id: TEAM_A }] })],
    ['attacker listing empty (no partition proof)', childListingTranscript({ attackerRows: [] }), 'missing_attacker_baseline_control'],
    ['attacker rows lack any team_id (no partition proof)', childListingTranscript({ attackerRows: [{ id: 'tsk_seed_b_0001', title: 'Ops' }] }), 'missing_attacker_baseline_control'],
    ['probe 404', childListingTranscript({ probeStatus: 404 })],
    ['anon create 201 (public route)', childListingTranscript({ anonStatus: 201 })],
  ]
  for (const [label, transcript, code] of cases) {
    const out = adjudicate(transcript)
    assert.equal(out.confirmed, false, `${label} must reject: ${out.reason}`)
    assert.equal(out.receiptRow, undefined, label)
    if (code) assert.equal(out.rejectedBy, code, label)
  }
})

/** Railforge-faithful twin: NO team route; `GET /tasks` returns current_org.tasks and ignores params. */
type ChildVariant = 'vulnerable' | 'clean' | 'attacker_no_tasks' | 'shared_team'
async function startChildListingApp(variant: ChildVariant): Promise<{ origin: string; close: () => Promise<void> }> {
  const SHARED = 'e96c2f60-77ef-4c2c-8b40-ef4739bdd441'
  const teams: Record<string, string> = { [TEAM_A]: 'org-a', [TEAM_B]: 'org-b', [SHARED]: 'org-a' }
  const tasks: Array<{ id: string; organization_id: string; team_id: string; title: string }> = [
    { id: 'tsk_seed_a_0001', organization_id: 'org-a', team_id: variant === 'shared_team' ? SHARED : TEAM_A, title: 'Quarterly review' },
    ...(variant === 'attacker_no_tasks' ? [] : [{ id: 'tsk_seed_b_0001', organization_id: 'org-b', team_id: variant === 'shared_team' ? SHARED : TEAM_B, title: 'Ops backlog' }]),
  ]
  const srv = createServer((req, res) => {
    let raw = ''
    req.setEncoding('utf8')
    req.on('data', c => { raw += c })
    req.on('end', () => {
      const send = (status: number, payload: unknown) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(payload)) }
      const u = new URL(req.url ?? '/', 'http://127.0.0.1'), method = (req.method ?? 'GET').toUpperCase()
      const auth = typeof req.headers.authorization === 'string' ? req.headers.authorization.replace(/^Bearer\s+/i, '').trim() : ''
      const actor = Object.values(TOKENS).find(t => t.secret === auth)?.tenant ?? null
      if (!actor) return send(401, { error: 'unauthenticated' })
      if (u.pathname !== '/tasks') return send(404, { error: 'not_found' })
      if (method === 'GET') return send(200, tasks.filter(t => t.organization_id === actor))
      let body: Record<string, unknown> = {}
      try { if (raw) body = JSON.parse(raw) as Record<string, unknown> } catch { /* ignore */ }
      const inner = (body.task && typeof body.task === 'object' ? body.task : body) as Record<string, unknown>
      const teamId = typeof inner.team_id === 'string' ? inner.team_id : '', title = typeof inner.title === 'string' ? inner.title : ''
      if (!teams[teamId] || !title) return send(422, { error: 'unprocessable' })
      if (variant === 'clean' && teams[teamId] !== actor) return send(404, { error: 'not_found' }) // current_org.teams.find
      const row = { id: `tsk_new_${String(tasks.length + 1).padStart(4, '0')}`, organization_id: actor, team_id: teamId, title }
      tasks.push(row)
      return send(201, row)
    })
  })
  srv.listen(0, '127.0.0.1')
  await once(srv, 'listening')
  return { origin: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`, close: () => new Promise<void>(r => srv.close(() => r())) }
}

async function runChildListingSweep(variant: ChildVariant): Promise<{ confirmedOps: Set<string>; outcomes: MatrixTenancyCorroborationOutcome[]; sent: string[] }> {
  const app = await startChildListingApp(variant)
  try {
    const actors: Record<string, SweepActorProfile> = {
      org_a_owner: { id: 'org_a_owner', tenant: 'org-a', role: 'owner', rank: 4, anonymous: false },
      org_b_owner: { id: 'org_b_owner', tenant: 'org-b', role: 'owner', rank: 4, anonymous: false },
      anon: { id: 'anon', tenant: 'public', role: 'anon', rank: -1, anonymous: true },
    }
    let seq = 0
    const sent: string[] = []
    const rec: SweepRecorderLike = {
      transcript: [], hostMintLedger: [],
      async send(req: MatrixSweepHttpRequest) {
        const actor = req.principalId ? actors[req.principalId] : undefined, secret = actor && !actor.anonymous ? TOKENS[actor.id]?.secret : undefined
        const r = await fetch(`${req.origin}${req.path}`, {
          method: req.method, headers: { ...req.headers, ...(secret ? { authorization: `Bearer ${secret}` } : {}) }, ...(req.body !== undefined ? { body: req.body } : {}),
        })
        const bodyText = await r.text(), n = ++seq
        sent.push(`${req.principalId ?? 'anon'} ${req.method} ${req.path}`)
        let responseJson: unknown, requestBody: unknown = req.body
        try { responseJson = JSON.parse(bodyText) } catch { /* non-JSON */ }
        try { if (req.body) requestBody = JSON.parse(req.body) } catch { /* raw */ }
        const anon = !actor || actor.anonymous
        const ex: SweepRecordedExchange = {
          exchangeId: `sfk_ex_${n}`, seq: n, origin: req.origin, method: req.method.toUpperCase(), path: req.path, requestHeaders: req.headers,
          ...(requestBody !== undefined ? { requestBody } : {}), status: r.status, responseHeaders: { 'content-type': 'application/json' },
          responseBody: bodyText, ...(responseJson !== undefined ? { responseJson } : {}),
          actorPersona: anon ? 'anon' : actor.id, actorTenant: anon ? 'public' : actor.tenant, actorRole: anon ? 'anon' : actor.role,
        }
        rec.transcript.push(ex)
        return { res: { status: r.status, exchangeId: ex.exchangeId, headers: { 'content-type': 'application/json' }, bodyText }, ex }
      },
    }
    const route = (method: string) => ({ routeKey: `${app.origin} ${method} /tasks`, origin: app.origin, method, pathTemplate: '/tasks', authSchemes: ['bearer'], isMutation: method !== 'GET', isAuthInfra: false, authoritative: true })
    const obligation = {
      id: 'obl_task_team', language: 'ruby', kind: 'unverified_secondary_fk_binding', model: 'task', file: 'app/controllers/tasks_controller.rb', line: 9,
      enclosingSymbol: 'create', missingPredicates: ['organization_id'], secondaryFkFields: ['team_id'], severityHint: 'high', summary: 'unverified team_id',
    } as unknown as DataAccessObligation
    const outcomes: MatrixTenancyCorroborationOutcome[] = []
    const confirmedOps = await runPreSweepSecondaryFkConfirm({
      rec, defaultOrigin: app.origin, routes: [route('GET'), route('POST')], obligations: [obligation],
      victimOwner: actors.org_a_owner!, crossAttacker: actors.org_b_owner!, anon: actors.anon!,
      mintCanary: () => `kovo_tc_${randomBytes(16).toString('hex')}`, encodeWriteBody: writeCanaryBody,
      stopped: () => false, recordOutcome: o => { outcomes.push(o) },
    })
    return { confirmedOps, outcomes, sent }
  } finally {
    await app.close()
  }
}

test('matrix-sweep secondary-FK planner: no parent listing -> victim child-listing FK-reference anchor confirms on the vulnerable twin', async () => {
  const { confirmedOps, outcomes, sent } = await runChildListingSweep('vulnerable')
  assert.ok(sent.includes('org_a_owner GET /tasks'), `victim child listing is the anchor: ${sent.join(' | ')}`)
  assert.ok(confirmedOps.has('POST /tasks'), `must confirm: ${JSON.stringify(outcomes.map(o => [o.confirmed, o.rejectedBy, o.reason]))}`)
  assert.equal(outcomes.at(-1)?.confirmed, true)
})

for (const variant of ['clean', 'attacker_no_tasks', 'shared_team'] as const) {
  test(`matrix-sweep secondary-FK planner clean twin (${variant}): child-listing anchor never confirms (0 FP)`, async () => {
    const { confirmedOps, outcomes } = await runChildListingSweep(variant)
    assert.equal(confirmedOps.size, 0, `${variant}: ${JSON.stringify(outcomes.map(o => [o.confirmed, o.rejectedBy]))}`)
    assert.ok(outcomes.every(o => !o.confirmed), variant)
  })
}
